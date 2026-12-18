#![forbid(unsafe_code)]

//! Chromium Native Messaging bridge (RFC-CTX-001 Phase 6.3–6.4).
//!
//! Enforces explicit user gestures, excludes private/incognito windows,
//! strips sensitive query parameters, labels excerpts accurately, and
//! pins extension IDs in the generated host manifest.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use ctx_policy::{DisclosurePolicy, EffectiveAccess, Operation, RevisionScope};
use ctx_projection::redaction::{sanitize_url, RedactionConfig};
use ctx_projection::renderer::{project_capsule, ProjectionRequest, RenderFormat};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{CaptureKind, Node, OriginRecord, PayloadDescriptor};
use ctx_protocol::operations::CommitOperation;
use ctx_store::vault::{RetentionClass, VaultStore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// Maximum Chrome Native Messaging response message size (1 MiB per Chromium spec).
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 1024 * 1024;

/// Reads a single 4-byte little-endian length-prefixed JSON message from `reader`.
pub fn read_native_message<R: Read>(reader: &mut R) -> Result<Option<Value>, ProtocolError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("native messaging read failed: {e}"),
            ));
        }
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MESSAGE_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::LimitExceeded,
            format!("native message length {len} outside 1..={MAX_NATIVE_MESSAGE_BYTES}"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).map_err(|e| {
        ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("truncated native message: {e}"),
        )
    })?;
    let val: Value = serde_json::from_slice(&payload).map_err(|e| {
        ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("invalid native JSON: {e}"),
        )
    })?;
    Ok(Some(val))
}

/// Writes a single 4-byte little-endian length-prefixed JSON message to `writer`.
pub fn write_native_message<W: Write>(writer: &mut W, msg: &Value) -> Result<(), ProtocolError> {
    let payload = serde_json::to_vec(msg).map_err(|e| {
        ProtocolError::new(
            ErrorCode::InternalError,
            format!("native encode failed: {e}"),
        )
    })?;
    if payload.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::LimitExceeded,
            "native response exceeds 1 MiB Chromium limit",
        ));
    }
    let len_bytes = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len_bytes).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("native write failed: {e}"),
        )
    })?;
    writer.write_all(&payload).map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("native write failed: {e}"),
        )
    })?;
    writer.flush().map_err(|e| {
        ProtocolError::new(
            ErrorCode::StorageUnavailable,
            format!("native flush failed: {e}"),
        )
    })?;
    Ok(())
}

/// Single browser tab capture payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapturedTab {
    pub tab_id: i64,
    pub frame_id: i64,
    pub origin: String,
    pub url: String,
    pub title: String,
    pub text: String,
    pub is_incognito: bool,
    pub is_excerpt: bool,
}

/// Generates a Chromium Native Messaging host manifest pinned strictly to `allowed_extension_ids`.
pub fn generate_host_manifest(
    host_executable_path: &str,
    allowed_extension_ids: &[String],
) -> Result<Value, ProtocolError> {
    if allowed_extension_ids.is_empty() {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "at least one pinned Chromium extension ID is required",
        ));
    }
    let origins: Vec<String> = allowed_extension_ids
        .iter()
        .map(|id| format!("chrome-extension://{id}/"))
        .collect();
    Ok(json!({
        "name": "com.ctx.native_host",
        "description": "Universal Context Bus local browser bridge",
        "path": host_executable_path,
        "type": "stdio",
        "allowed_origins": origins
    }))
}

/// Processes a single browser extension request against the local encrypted vault.
pub fn handle_browser_message(store: &VaultStore, req: &Value) -> Value {
    match dispatch_browser_message(store, req) {
        Ok(data) => json!({ "ok": true, "result": data }),
        Err(err) => json!({ "ok": false, "error": err.into_envelope(None) }),
    }
}

fn dispatch_browser_message(store: &VaultStore, req: &Value) -> Result<Value, ProtocolError> {
    let action = req["action"]
        .as_str()
        .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing action"))?;

    match action {
        "ping" => Ok(json!({ "status": "ok", "host": "com.ctx.native_host" })),
        "capture_tabs" => {
            if req["userGesture"].as_bool() != Some(true) {
                return Err(ProtocolError::new(
                    ErrorCode::PolicyBlocked,
                    "browser capture requires an explicit user gesture",
                ));
            }
            let tabs: Vec<CapturedTab> =
                serde_json::from_value(req["tabs"].clone()).map_err(|e| {
                    ProtocolError::new(
                        ErrorCode::InvalidRequest,
                        format!("invalid tabs payload: {e}"),
                    )
                })?;

            let mut nodes = Vec::new();
            let mut skipped_tabs = Vec::new();

            for tab in tabs {
                // Allowlist strictly http:// or https:// (case-insensitive) and exclude private windows.
                let lower_url = tab.url.to_ascii_lowercase();
                let allowed_scheme =
                    lower_url.starts_with("http://") || lower_url.starts_with("https://");
                if tab.is_incognito || !allowed_scheme {
                    skipped_tabs.push(json!({
                        "tabId": tab.tab_id,
                        "reason": if tab.is_incognito { "private_window_excluded" } else { "restricted_scheme" }
                    }));
                    continue;
                }

                let sanitized_url = sanitize_url(&tab.url);
                // Cap origin.imported_from safely at <= 256 UTF-8 bytes so long URLs never fail validation.
                let mut imported_tag = String::new();
                for ch in sanitized_url.chars() {
                    if imported_tag.len() + ch.len_utf8() > 256 {
                        break;
                    }
                    imported_tag.push(ch);
                }
                let mut exts = BTreeMap::new();
                exts.insert(
                    "ctx.capture.web.v1".to_string(),
                    json!({
                        "url": sanitized_url,
                        "origin": tab.origin,
                        "title": tab.title,
                        "tabId": tab.tab_id,
                        "frameId": tab.frame_id,
                        "partialExcerpt": tab.is_excerpt,
                    }),
                );

                nodes.push(Node {
                    id: format!("tab-{}-{}", tab.tab_id, Uuid::now_v7().simple()),
                    media_type: "text/plain; charset=utf-8".to_string(),
                    payload: PayloadDescriptor::Inline {
                        base64: STANDARD.encode(tab.text.as_bytes()),
                    },
                    origin: OriginRecord {
                        actor: "browser:chromium-native-host".to_string(),
                        observed_at: Utc::now().to_rfc3339(),
                        authenticated: Some(false), // Page-supplied text stays untrusted external data!
                        capture_kind: Some(if tab.is_excerpt {
                            CaptureKind::Excerpt
                        } else {
                            CaptureKind::Verbatim
                        }),
                        imported_from: Some(imported_tag),
                        extra: BTreeMap::new(),
                    },
                    schema_uri: None,
                    extensions: Some(exts),
                    extra: BTreeMap::new(),
                });
            }

            if nodes.is_empty() {
                return Err(ProtocolError::new(
                    ErrorCode::PolicyBlocked,
                    "all requested tabs were skipped by privacy rules",
                ));
            }

            let target_uri = req["targetUri"].as_str();
            let (capsule_id, revision_id, alias) = if let Some(uri) = target_uri {
                let resolved = store.resolve_uri(uri)?;
                let ops: Vec<CommitOperation> = nodes
                    .into_iter()
                    .map(|node| CommitOperation::UpsertNode { node })
                    .collect();
                let committed = store.commit_revision(
                    "browser:chromium-native-host",
                    &resolved.capsule_id,
                    &resolved.revision_id,
                    &format!("br-{}", Uuid::now_v7().simple()),
                    &ops,
                )?;
                let summary = store.get_capsule_summary(&resolved.capsule_id)?;
                (summary.id, committed.revision, summary.alias)
            } else {
                let created = store.create_capsule(
                    "browser:chromium-native-host",
                    None,
                    "local",
                    None,
                    nodes,
                    Vec::new(),
                    RetentionClass::Active,
                )?;
                (created.id, created.head_revision, created.alias)
            };

            let canonical_uri = alias.as_deref().map_or_else(
                || format!("ctx://local/id/{capsule_id}"),
                |a| format!("ctx://{a}"),
            );

            Ok(json!({
                "capsuleId": capsule_id,
                "revisionId": revision_id,
                "uri": canonical_uri,
                "skippedTabs": skipped_tabs,
            }))
        }
        "preview_insert" => {
            if req["userGesture"].as_bool() != Some(true) {
                return Err(ProtocolError::new(
                    ErrorCode::PolicyBlocked,
                    "insertion preview requires an explicit user gesture",
                ));
            }
            let uri = req["uri"]
                .as_str()
                .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing uri"))?;
            let origin = req["origin"]
                .as_str()
                .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing origin"))?;
            let (capsule_id, parsed_uri) = store.resolve_capsule_id_only(uri)?;
            let head = store
                .inspect_capsule(
                    &capsule_id,
                    None,
                    ctx_store::vault::ReadActivity::Background,
                )?
                .revision;

            let access = EffectiveAccess {
                capsule_id: capsule_id.clone(),
                allowed_operations: BTreeSet::from([Operation::Inspect, Operation::ReadPayload]),
                visible_nodes: None,
                hidden_nodes: BTreeSet::new(),
                revision_scope: RevisionScope::LiveHeadOnly,
                disclosure: DisclosurePolicy {
                    allow_external_export: true,
                    require_masking: true, // Always mask secrets/paths before browser page insertion!
                    denied_media_types: BTreeSet::new(),
                    max_payload_bytes: Some(256 * 1024),
                },
            };
            // Strictly enforce LiveHeadOnly revision scope (rejects historical ?rev=!).
            let authorized_rev = access.authorize_revision(parsed_uri.rev.as_deref(), &head)?;

            let proj = project_capsule(
                store,
                &ProjectionRequest {
                    capsule_id,
                    revision_id: authorized_rev,
                    format: RenderFormat::PlainText,
                    lens: Some("compact".to_string()),
                    token_budget: Some(2000),
                    byte_budget: Some(32_768),
                    mandatory_node_ids: BTreeSet::new(),
                    range: None,
                    redaction: RedactionConfig::default(),
                    isolate_external_data: true,
                    destination: Some(format!("web:{origin}")),
                    create_reversible_map: false,
                    policy_version: "browser-v1".to_string(),
                },
                &access,
                None,
            )?;

            Ok(json!({
                "destination": proj.output.destination,
                "text": proj.output.output_text.unwrap_or_default(),
                "omittedNodes": proj.output.omitted_visible_nodes,
                "redactions": proj.output.redactions,
                "residualRisks": proj.output.residual_risks,
                "autosubmit": false,
            }))
        }
        other => Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("unknown native host action '{other}'"),
        )),
    }
}
