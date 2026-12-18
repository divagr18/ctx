#![forbid(unsafe_code)]

//! Windows tray shell controller, eager clipboard output, and inspect-only
//! deep link handler (RFC-CTX-001 Phase 6.1–6.2).

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex;

use ctx_policy::{DisclosurePolicy, EffectiveAccess, Operation, RevisionScope};
use ctx_projection::redaction::RedactionConfig;
use ctx_projection::renderer::{project_capsule, ProjectionRequest, RenderFormat};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::uri::CtxUri;
use ctx_store::bundle::{export_ctxpack, ExportOptions, ExportReport};
use ctx_store::vault::{CapsuleSummary, ReadActivity, VaultStore};
use ctx_transfer::codes::ShareCode;
use ctx_transfer::handoff::{
    evaluate_scanned_qr, notification_for_event, DesktopShareCard, QrInvitation, QrMode,
    QrScanOutcome, SafeNotification, TrustedServiceProfile,
};
use ctx_transfer::session::{freeze_and_stage_snapshot, TransferEvent};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Explicit clipboard output modes (Phase 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardAction {
    CopyReference,
    CopyText,
    CopyMasked,
}

/// Eagerly rendered clipboard snapshot containing plain text, sanitized HTML,
/// and a credential-free private pointer bound to one approved revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardSnapshot {
    pub capsule_id: String,
    pub revision_id: String,
    pub plain_text: String,
    pub sanitized_html: String,
    pub private_pointer: String,
    pub exclude_from_history: bool,
    pub sha256_text: String,
}

/// Abstract clipboard sink (Win32 clipboard in desktop binary; deterministic mock in tests).
pub trait ClipboardSink: Send + Sync + std::fmt::Debug {
    fn write_snapshot(&self, snapshot: &ClipboardSnapshot) -> Result<(), ProtocolError>;
    fn read_plain_text(&self) -> Result<Option<String>, ProtocolError>;
    fn clear(&self) -> Result<(), ProtocolError>;
}

/// Thread-safe in-memory clipboard sink for deterministic automated verification.
#[derive(Debug, Default)]
pub struct MemoryClipboard {
    current: Mutex<Option<ClipboardSnapshot>>,
}

impl MemoryClipboard {
    pub fn current(&self) -> Option<ClipboardSnapshot> {
        self.current.lock().ok().and_then(|g| g.clone())
    }

    /// Simulates an external application replacing the clipboard content.
    pub fn simulate_external_copy(&self, text: &str) {
        if let Ok(mut g) = self.current.lock() {
            *g = Some(ClipboardSnapshot {
                capsule_id: String::new(),
                revision_id: String::new(),
                plain_text: text.to_string(),
                sanitized_html: String::new(),
                private_pointer: String::new(),
                exclude_from_history: false,
                sha256_text: hex::encode(Sha256::digest(text.as_bytes())),
            });
        }
    }
}

impl ClipboardSink for MemoryClipboard {
    fn write_snapshot(&self, snapshot: &ClipboardSnapshot) -> Result<(), ProtocolError> {
        let mut g = self
            .current
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "clipboard lock poisoned"))?;
        *g = Some(snapshot.clone());
        Ok(())
    }

    fn read_plain_text(&self) -> Result<Option<String>, ProtocolError> {
        let g = self
            .current
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "clipboard lock poisoned"))?;
        Ok(g.as_ref().map(|s| s.plain_text.clone()))
    }

    fn clear(&self) -> Result<(), ProtocolError> {
        let mut g = self
            .current
            .lock()
            .map_err(|_| ProtocolError::new(ErrorCode::InternalError, "clipboard lock poisoned"))?;
        *g = None;
        Ok(())
    }
}

/// Inspect-only deep link action (NEVER connects to peers, runs commands, or discloses private content).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeepLinkInspectAction {
    pub capsule_id: String,
    pub revision_id: String,
    pub node_id: Option<String>,
    pub canonical_uri: String,
}

/// Tray shell controller coordinating quick search, deep links, eager clipboard output, and bundle export.
#[derive(Debug)]
pub struct TrayController<'a> {
    store: &'a VaultStore,
    clipboard: &'a dyn ClipboardSink,
    last_ephemeral_hash: Mutex<Option<String>>,
}

impl<'a> TrayController<'a> {
    pub fn new(store: &'a VaultStore, clipboard: &'a dyn ClipboardSink) -> Self {
        Self {
            store,
            clipboard,
            last_ephemeral_hash: Mutex::new(None),
        }
    }

    /// Quick search over local capsules (matches alias or FTS5 indexed text).
    pub fn quick_search(&self, query: &str) -> Result<Vec<CapsuleSummary>, ProtocolError> {
        let q = query.trim().to_ascii_lowercase();
        let all = self.store.list_capsules(false)?;
        if q.is_empty() {
            return Ok(all);
        }

        let mut matched_ids = BTreeSet::new();
        for cap in &all {
            if cap
                .alias
                .as_deref()
                .is_some_and(|a| a.to_ascii_lowercase().contains(&q))
                || cap.id.contains(&q)
            {
                matched_ids.insert(cap.id.clone());
            }
        }
        if let Ok(fts_hits) = self.store.search_fts(query) {
            for (cid, _) in fts_hits {
                matched_ids.insert(cid);
            }
        }
        Ok(all
            .into_iter()
            .filter(|c| matched_ids.contains(&c.id))
            .collect())
    }

    /// Handles an OS `ctx://` deep link strictly as inspect-only (Phase 6.1).
    pub fn handle_deep_link(&self, raw_uri: &str) -> Result<DeepLinkInspectAction, ProtocolError> {
        let parsed = CtxUri::parse_with_fallback(raw_uri)?;
        let resolved = self.store.resolve_uri(&parsed.to_canonical_string())?;
        Ok(DeepLinkInspectAction {
            capsule_id: resolved.capsule_id,
            revision_id: resolved.revision_id,
            node_id: resolved.node_id,
            canonical_uri: parsed.to_canonical_string(),
        })
    }

    /// Eagerly renders and copies one approved revision to the clipboard.
    /// Foreground window detection may suggest a default action in UI, never authorize disclosure.
    pub fn copy_to_clipboard(
        &self,
        capsule_id: &str,
        action: ClipboardAction,
        ephemeral: bool,
    ) -> Result<ClipboardSnapshot, ProtocolError> {
        let summary = self.store.get_capsule_summary(capsule_id)?;
        let manifest = self.store.inspect_capsule(
            capsule_id,
            Some(&summary.head_revision),
            ReadActivity::User,
        )?;
        let canonical = summary.alias.as_deref().map_or_else(
            || format!("ctx://local/id/{}?rev={}", summary.id, manifest.revision),
            |a| format!("ctx://local/{a}?rev={}", manifest.revision),
        );
        // Credential-free private pointer (no bearer token, no secret!)
        let private_pointer = format!("CTX[{canonical}]");

        let (plain_text, sanitized_html) = match action {
            ClipboardAction::CopyReference => (
                private_pointer.clone(),
                format!("<a href=\"{canonical}\">{private_pointer}</a>"),
            ),
            ClipboardAction::CopyText | ClipboardAction::CopyMasked => {
                let require_masking = action == ClipboardAction::CopyMasked;
                let access = EffectiveAccess {
                    capsule_id: summary.id.clone(),
                    allowed_operations: BTreeSet::from([
                        Operation::Inspect,
                        Operation::ReadPayload,
                    ]),
                    visible_nodes: None,
                    hidden_nodes: BTreeSet::new(),
                    revision_scope: RevisionScope::PinnedRevision {
                        revision_id: manifest.revision.clone(),
                    },
                    disclosure: DisclosurePolicy {
                        allow_external_export: true,
                        require_masking,
                        denied_media_types: BTreeSet::new(),
                        max_payload_bytes: None,
                    },
                };
                let redaction = if require_masking {
                    RedactionConfig {
                        redact_secrets: true,
                        redact_paths: true,
                        redact_pii: true,
                        strip_sensitive_url_params: true,
                    }
                } else {
                    RedactionConfig {
                        redact_secrets: false,
                        redact_paths: false,
                        redact_pii: false,
                        strip_sensitive_url_params: true,
                    }
                };
                let plain = project_capsule(
                    self.store,
                    &ProjectionRequest {
                        capsule_id: summary.id.clone(),
                        revision_id: manifest.revision.clone(),
                        format: RenderFormat::PlainText,
                        lens: None,
                        token_budget: None,
                        byte_budget: None,
                        mandatory_node_ids: BTreeSet::new(),
                        range: None,
                        redaction: redaction.clone(),
                        isolate_external_data: false,
                        destination: Some("clipboard:local".to_string()),
                        create_reversible_map: false,
                        policy_version: "tray-v1".to_string(),
                    },
                    &access,
                    None,
                )?;
                let html = project_capsule(
                    self.store,
                    &ProjectionRequest {
                        capsule_id: summary.id.clone(),
                        revision_id: manifest.revision.clone(),
                        format: RenderFormat::SanitizedHtml,
                        lens: None,
                        token_budget: None,
                        byte_budget: None,
                        mandatory_node_ids: BTreeSet::new(),
                        range: None,
                        redaction,
                        isolate_external_data: false,
                        destination: Some("clipboard:local".to_string()),
                        create_reversible_map: false,
                        policy_version: "tray-v1".to_string(),
                    },
                    &access,
                    None,
                )?;
                (
                    plain.output.output_text.unwrap_or_default(),
                    html.output.output_text.unwrap_or_default(),
                )
            }
        };

        let sha256_text = hex::encode(Sha256::digest(plain_text.as_bytes()));
        let snapshot = ClipboardSnapshot {
            capsule_id: summary.id,
            revision_id: manifest.revision,
            plain_text,
            sanitized_html,
            private_pointer,
            exclude_from_history: ephemeral || action == ClipboardAction::CopyMasked,
            sha256_text: sha256_text.clone(),
        };

        self.clipboard.write_snapshot(&snapshot)?;
        if let Ok(mut g) = self.last_ephemeral_hash.lock() {
            *g = if ephemeral { Some(sha256_text) } else { None };
        }
        Ok(snapshot)
    }

    /// Clears ephemeral clipboard output ONLY if the clipboard still contains that exact copy.
    pub fn clear_ephemeral_if_unchanged(&self) -> Result<bool, ProtocolError> {
        let mut guard = self.last_ephemeral_hash.lock().map_err(|_| {
            ProtocolError::new(ErrorCode::InternalError, "ephemeral state lock poisoned")
        })?;
        let Some(expected_hash) = guard.as_deref() else {
            return Ok(false);
        };
        let current = self.clipboard.read_plain_text()?;
        let matches = current
            .as_deref()
            .is_some_and(|t| hex::encode(Sha256::digest(t.as_bytes())) == expected_hash);
        if matches {
            self.clipboard.clear()?;
            *guard = None;
            return Ok(true);
        }
        Ok(false)
    }

    /// Exports a portable `.ctxpack` bundle from the tray shell.
    pub fn export_bundle(
        &self,
        capsule_id: &str,
        out_path: &Path,
    ) -> Result<ExportReport, ProtocolError> {
        export_ctxpack(self.store, capsule_id, out_path, &ExportOptions::default())
    }

    /// Prepares a desktop share card (QR + manual 4-word fallback + content scope + expiry)
    /// for Phase 11 desktop handoff UI.
    pub fn prepare_live_share_card(
        &self,
        capsule_id: &str,
        service_id: &str,
        endpoint: &str,
        code: &ShareCode,
        expires_in_secs: u64,
    ) -> Result<DesktopShareCard, ProtocolError> {
        let summary = self.store.get_capsule_summary(capsule_id)?;
        let (_staging, _path, report) = freeze_and_stage_snapshot(
            self.store,
            capsule_id,
            &summary.head_revision,
            ctx_store::bundle::DEFAULT_SHARE_MAX_PACKED_BYTES,
            None,
        )?;
        let qr = QrInvitation::for_live(service_id, endpoint, code)?;
        Ok(DesktopShareCard {
            mode: QrMode::Live,
            service_id: service_id.to_string(),
            qr_payload: qr.encode(),
            manual_fallback_code: Some(code.expose_display()),
            item_count: report.node_count,
            packed_bytes: report.packed_bytes,
            expires_in_secs,
            original_content_warning: true,
            exclude_from_clipboard_history: true,
        })
    }

    /// Copies a temporary 4-word share code to the clipboard with OS clipboard-history exclusion
    /// enabled and ephemeral auto-clear tracking.
    pub fn copy_share_code_safely(
        &self,
        code: &ShareCode,
    ) -> Result<ClipboardSnapshot, ProtocolError> {
        let plain_text = code.expose_display();
        let sha256_text = hex::encode(Sha256::digest(plain_text.as_bytes()));
        let snapshot = ClipboardSnapshot {
            capsule_id: String::new(),
            revision_id: String::new(),
            plain_text,
            sanitized_html: String::new(),
            private_pointer: String::new(),
            exclude_from_history: true,
            sha256_text: sha256_text.clone(),
        };
        self.clipboard.write_snapshot(&snapshot)?;
        if let Ok(mut g) = self.last_ephemeral_hash.lock() {
            *g = Some(sha256_text);
        }
        Ok(snapshot)
    }

    /// Evaluates a scanned QR payload against trusted service profiles (never auto-imports).
    pub fn evaluate_qr_invitation(
        &self,
        raw_qr: &str,
        trusted: &[TrustedServiceProfile],
    ) -> Result<QrScanOutcome, ProtocolError> {
        evaluate_scanned_qr(raw_qr, trusted)
    }

    /// Produces a secret-free OS notification for any transfer lifecycle event.
    pub fn safe_transfer_notification(&self, event: &TransferEvent) -> SafeNotification {
        notification_for_event(event)
    }
}
