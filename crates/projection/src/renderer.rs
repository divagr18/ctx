use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::sync::Mutex;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Duration;
use ctx_policy::EffectiveAccess;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Manifest, Node, PayloadDescriptor};
use ctx_store::vault::VaultStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::isolation::{escape_html, isolate_external_content, sanitize_html};
use crate::redaction::{
    redact_text_with_counter, sanitize_url, RedactionConfig, RedactionEvent, ReversibleRedactionMap,
};

/// Current renderer version included in cache keys.
pub const RENDERER_VERSION: &str = "ctx-renderer-1.0.0";

/// Deterministic tokenizer name recorded on every projection response.
pub const TOKENIZER_NAME: &str = "ctx-wordpiece-approx";

/// Deterministic tokenizer version recorded on every projection response.
pub const TOKENIZER_VERSION: &str = "1.0.0";

/// Output representation formats required by Phase 5.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenderFormat {
    OriginalBytes,
    ManifestJson,
    PlainText,
    Markdown,
    SanitizedHtml,
}

/// Request specifying how to project an authorized capsule revision.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)]
pub struct ProjectionRequest {
    pub capsule_id: String,
    pub revision_id: String,
    pub format: RenderFormat,
    #[serde(default)]
    pub lens: Option<String>,
    #[serde(default)]
    pub token_budget: Option<usize>,
    #[serde(default)]
    pub byte_budget: Option<usize>,
    #[serde(default)]
    pub mandatory_node_ids: BTreeSet<String>,
    /// Optional byte slice `(offset, length)` applied strictly AFTER full logical redaction.
    #[serde(default)]
    pub range: Option<(usize, usize)>,
    #[serde(default)]
    pub redaction: RedactionConfig,
    #[serde(default = "default_true")]
    pub isolate_external_data: bool,
    #[serde(default)]
    pub destination: Option<String>,
    #[serde(default)]
    pub create_reversible_map: bool,
    #[serde(default = "default_policy_version")]
    pub policy_version: String,
}

fn default_true() -> bool {
    true
}

fn default_policy_version() -> String {
    "policy-v1".to_string()
}

/// Deterministic token estimator (`ctx-wordpiece-approx` v1.0.0).
pub fn count_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let mut tokens = 0usize;
    for word in text.split_whitespace() {
        let chars = word.chars().count();
        tokens += chars.div_ceil(4).max(1);
    }
    tokens.max(1)
}

/// Preview and metadata bound to a revision and policy version.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectionOutput {
    pub export_id: String,
    pub capsule_id: String,
    pub revision_id: String,
    pub format: RenderFormat,
    pub renderer_version: String,
    pub tokenizer_name: String,
    pub tokenizer_version: String,
    pub policy_version: String,
    pub destination: Option<String>,
    pub output_bytes: Vec<u8>,
    pub output_text: Option<String>,
    pub token_count: usize,
    pub byte_count: usize,
    /// Number of visible/authorized nodes omitted (never counts hidden/unauthorized nodes!).
    pub omitted_visible_nodes: usize,
    pub redactions: Vec<RedactionEvent>,
    pub residual_risks: Vec<String>,
    pub cache_hit: bool,
}

/// Full result including optional local encrypted reversible redaction map.
#[derive(Debug)]
pub struct ProjectionResult {
    pub output: ProjectionOutput,
    pub reversible_map: Option<ReversibleRedactionMap>,
}

/// Policy- and access-scope-partitioned projection cache preventing cross-client reuse.
#[derive(Debug, Default)]
pub struct ProjectionCache {
    entries: Mutex<HashMap<String, ProjectionOutput>>,
}

impl ProjectionCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn compute_key(req: &ProjectionRequest, access: &EffectiveAccess) -> String {
        let scope_json = serde_json::json!({
            "reqCapsuleId": req.capsule_id,
            "accessCapsuleId": access.capsule_id,
            "revisionScope": access.revision_scope,
            "visibleNodes": access.visible_nodes,
            "hiddenNodes": access.hidden_nodes,
            "disclosure": access.disclosure,
            "revision": req.revision_id,
            "renderer": RENDERER_VERSION,
            "format": req.format,
            "lens": req.lens,
            "tokenBudget": req.token_budget,
            "byteBudget": req.byte_budget,
            "mandatory": req.mandatory_node_ids,
            "range": req.range,
            "redaction": req.redaction,
            "isolate": req.isolate_external_data,
            "destination": req.destination,
            "policyVersion": req.policy_version,
        });
        let raw = serde_json::to_vec(&scope_json).unwrap_or_default();
        hex::encode(Sha256::digest(&raw))
    }

    pub fn get(&self, key: &str) -> Option<ProjectionOutput> {
        self.entries
            .lock()
            .ok()
            .and_then(|map| map.get(key).cloned())
    }

    pub fn insert(&self, key: String, output: ProjectionOutput) {
        if let Ok(mut map) = self.entries.lock() {
            if map.len() >= 512 {
                map.clear();
            }
            map.insert(key, output);
        }
    }
}

/// Projects an authorized capsule revision according to `req` and `access`.
///
/// Pipeline (Phase 5.1–5.3):
/// 1. Pin revision & select authorized nodes via `EffectiveAccess::filter_manifest`.
/// 2. Apply mandatory redaction filters across full logical content (never skipped!).
/// 3. Render into requested format safely (sanitizing HTML, safe descriptors for binaries).
/// 4. Enforce token and byte budgets (rejecting `BUDGET_IMPOSSIBLE` if mandatory nodes overflow).
/// 5. Apply optional byte range slice strictly AFTER full redaction.
/// 6. Cache by `(revision, renderer_version, options, access_scope, policy_version)`.
pub fn project_capsule(
    store: &VaultStore,
    req: &ProjectionRequest,
    access: &EffectiveAccess,
    cache: Option<&ProjectionCache>,
) -> Result<ProjectionResult, ProtocolError> {
    if req.capsule_id != access.capsule_id {
        return Err(ProtocolError::new(
            ErrorCode::Forbidden,
            "projection capsule_id does not match authorized EffectiveAccess scope",
        ));
    }

    // Enforce mandatory masking from policy/grant regardless of caller flags.
    let mut effective_redaction = req.redaction.clone();
    if access.disclosure.require_masking {
        effective_redaction.redact_secrets = true;
        effective_redaction.redact_paths = true;
        effective_redaction.strip_sensitive_url_params = true;
    }

    let mut effective_req = req.clone();
    effective_req.redaction = effective_redaction;

    let cache_key = ProjectionCache::compute_key(&effective_req, access);
    if !effective_req.create_reversible_map {
        if let Some(c) = cache {
            if let Some(mut hit) = c.get(&cache_key) {
                hit.cache_hit = true;
                return Ok(ProjectionResult {
                    output: hit,
                    reversible_map: None,
                });
            }
        }
    }

    let raw_manifest = store.inspect_capsule(
        &effective_req.capsule_id,
        Some(&effective_req.revision_id),
        ctx_store::vault::ReadActivity::Background,
    )?;
    let visible_manifest = access.filter_manifest(&raw_manifest);

    // Handle OriginalBytes format for single-node raw output when allowed.
    if effective_req.format == RenderFormat::OriginalBytes {
        if access.disclosure.require_masking {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "original binary bytes are blocked under mandatory masking policy",
            ));
        }
        let target_node = visible_manifest.nodes.first().ok_or_else(|| {
            ProtocolError::new(ErrorCode::NotFound, "no visible node for original bytes")
        })?;
        let raw_bytes = store.read_payload(
            &visible_manifest.id,
            &visible_manifest.revision,
            &target_node.id,
        )?;
        if let Some(max_b) = access.disclosure.max_payload_bytes {
            if raw_bytes.len() as u64 > max_b {
                return Err(ProtocolError::new(
                    ErrorCode::PolicyBlocked,
                    "original bytes exceed disclosure max_payload_bytes policy",
                ));
            }
        }
        let sliced = apply_range(&raw_bytes, effective_req.range);
        if let Some(max_b) = effective_req.byte_budget {
            if sliced.len() > max_b {
                return Err(ProtocolError::new(
                    ErrorCode::BudgetImpossible,
                    "original bytes exceed requested byte budget",
                ));
            }
        }
        let output = ProjectionOutput {
            export_id: Uuid::now_v7().hyphenated().to_string(),
            capsule_id: visible_manifest.id,
            revision_id: visible_manifest.revision,
            format: RenderFormat::OriginalBytes,
            renderer_version: RENDERER_VERSION.to_string(),
            tokenizer_name: TOKENIZER_NAME.to_string(),
            tokenizer_version: TOKENIZER_VERSION.to_string(),
            policy_version: effective_req.policy_version.clone(),
            destination: effective_req.destination.clone(),
            byte_count: sliced.len(),
            token_count: 0,
            output_bytes: sliced,
            output_text: None,
            omitted_visible_nodes: visible_manifest.nodes.len().saturating_sub(1),
            redactions: Vec::new(),
            residual_risks: vec![
                "Destination receiving raw bytes can retain them indefinitely.".to_string(),
            ],
            cache_hit: false,
        };
        if let Some(c) = cache {
            c.insert(cache_key, output.clone());
        }
        return Ok(ProjectionResult {
            output,
            reversible_map: None,
        });
    }

    // Build redacted per-node rendered segments with a single shared monotonic placeholder counter.
    // Buffer each section's redaction events & mappings so omitted nodes NEVER leak metadata or
    // get sealed into ReversibleRedactionMap!
    let mut counter = 0usize;
    let mut all_events: Vec<RedactionEvent> = Vec::new();
    let mut all_mappings: BTreeMap<String, String> = BTreeMap::new();
    let mut omitted_visible = 0usize;
    let mut rendered_sections = Vec::new();

    if effective_req.format == RenderFormat::ManifestJson {
        let mut sec_events = Vec::new();
        let mut sec_mappings = BTreeMap::new();
        let (manifest_str, omitted) = render_redacted_manifest_json(
            &visible_manifest,
            &effective_req.redaction,
            access.disclosure.require_masking,
            &mut counter,
            &mut sec_events,
            &mut sec_mappings,
        )?;
        omitted_visible += omitted;
        rendered_sections.push((true, manifest_str, sec_events, sec_mappings));
    } else {
        // Order: mandatory visible nodes first, then remaining visible nodes.
        let mut ordered_nodes: Vec<&Node> = Vec::with_capacity(visible_manifest.nodes.len());
        for n in &visible_manifest.nodes {
            if effective_req.mandatory_node_ids.contains(&n.id) {
                ordered_nodes.push(n);
            }
        }
        for n in &visible_manifest.nodes {
            if !effective_req.mandatory_node_ids.contains(&n.id) {
                ordered_nodes.push(n);
            }
        }

        for node in ordered_nodes {
            let is_mandatory = effective_req.mandatory_node_ids.contains(&node.id);
            let mut sec_events = Vec::new();
            let mut sec_mappings = BTreeMap::new();
            let section_opt = render_single_node(
                store,
                &visible_manifest,
                node,
                effective_req.format,
                &effective_req.redaction,
                access.disclosure.require_masking,
                access.disclosure.max_payload_bytes,
                effective_req.isolate_external_data,
                &mut counter,
                &mut sec_events,
                &mut sec_mappings,
            )?;

            if let Some(sec) = section_opt {
                rendered_sections.push((is_mandatory, sec, sec_events, sec_mappings));
            } else {
                if is_mandatory {
                    return Err(ProtocolError::new(
                        ErrorCode::PolicyBlocked,
                        format!(
                            "mandatory node '{}' is an unsupported binary format under mandatory masking",
                            node.id
                        ),
                    ));
                }
                omitted_visible += 1;
            }
        }
    }

    // Assemble output respecting mandatory sections and token/byte budgets.
    let separator = match effective_req.format {
        RenderFormat::SanitizedHtml => "\n<hr/>\n",
        _ => "\n\n",
    };

    let mut assembled = String::new();
    for (is_mandatory, section, sec_events, sec_mappings) in rendered_sections {
        let candidate = if assembled.is_empty() {
            section.clone()
        } else {
            format!("{assembled}{separator}{section}")
        };
        let fits_tokens = effective_req
            .token_budget
            .is_none_or(|tb| count_tokens(&candidate) <= tb);
        let fits_bytes = effective_req
            .byte_budget
            .is_none_or(|bb| candidate.len() <= bb);

        if fits_tokens && fits_bytes {
            assembled = candidate;
            all_events.extend(sec_events);
            all_mappings.extend(sec_mappings);
        } else if is_mandatory {
            return Err(ProtocolError::new(
                ErrorCode::BudgetImpossible,
                "mandatory content cannot fit within requested token/byte budget",
            ));
        } else {
            omitted_visible += 1;
        }
    }

    // Final post-render redaction safety pass across combined boundaries (catches secrets split across nodes/chunks!).
    let final_pass = redact_text_with_counter(
        &assembled,
        "rendered_output",
        &effective_req.redaction,
        &mut counter,
    );
    all_events.extend(final_pass.events);
    all_mappings.extend(final_pass.raw_mappings);
    let mut full_logical_text = final_pass.text;

    let over_tokens = effective_req
        .token_budget
        .is_some_and(|tb| count_tokens(&full_logical_text) > tb);
    let over_bytes = effective_req
        .byte_budget
        .is_some_and(|bb| full_logical_text.len() > bb);
    if over_tokens || over_bytes {
        if !effective_req.mandatory_node_ids.is_empty()
            || effective_req.format == RenderFormat::ManifestJson
        {
            return Err(ProtocolError::new(
                ErrorCode::BudgetImpossible,
                "redacted mandatory content exceeds requested token/byte budget",
            ));
        }
        // Optional content expanded by final_pass placeholders: clamp safely to requested budgets.
        if let Some(bb) = effective_req.byte_budget {
            if full_logical_text.len() > bb {
                let mut end = bb;
                while end > 0 && !full_logical_text.is_char_boundary(end) {
                    end -= 1;
                }
                full_logical_text.truncate(end);
            }
        }
        if let Some(tb) = effective_req.token_budget {
            while count_tokens(&full_logical_text) > tb && !full_logical_text.is_empty() {
                let mut end = full_logical_text.len().saturating_sub(1);
                while end > 0 && !full_logical_text.is_char_boundary(end) {
                    end -= 1;
                }
                full_logical_text.truncate(end);
            }
        }
    }

    // Apply optional byte range slice strictly AFTER full logical redaction!
    let final_bytes = apply_range(full_logical_text.as_bytes(), effective_req.range);
    let final_text = String::from_utf8_lossy(&final_bytes).into_owned();
    let token_count = count_tokens(&final_text);
    let byte_count = final_bytes.len();

    let export_id = Uuid::now_v7().hyphenated().to_string();
    let reversible_map = if effective_req.create_reversible_map && !all_mappings.is_empty() {
        let dest = effective_req.destination.clone().ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                "create_reversible_map requires an explicit approved destination",
            )
        })?;
        Some(ReversibleRedactionMap::seal(
            export_id.clone(),
            dest,
            Duration::minutes(15),
            &all_mappings,
        )?)
    } else {
        None
    };

    let mut residual_risks =
        vec!["Destination receiving readable text can retain it after disclosure.".to_string()];
    if !effective_req.redaction.redact_pii {
        residual_risks.push("Optional PII detection was disabled for this projection.".to_string());
    }
    if omitted_visible > 0 {
        residual_risks.push(format!(
            "{omitted_visible} visible node(s) omitted due to budget or masking policy."
        ));
    }

    let output = ProjectionOutput {
        export_id,
        capsule_id: visible_manifest.id,
        revision_id: visible_manifest.revision,
        format: effective_req.format,
        renderer_version: RENDERER_VERSION.to_string(),
        tokenizer_name: TOKENIZER_NAME.to_string(),
        tokenizer_version: TOKENIZER_VERSION.to_string(),
        policy_version: effective_req.policy_version,
        destination: effective_req.destination,
        output_bytes: final_bytes,
        output_text: Some(final_text),
        token_count,
        byte_count,
        omitted_visible_nodes: omitted_visible,
        redactions: all_events,
        residual_risks,
        cache_hit: false,
    };

    if !effective_req.create_reversible_map {
        if let Some(c) = cache {
            c.insert(cache_key, output.clone());
        }
    }

    Ok(ProjectionResult {
        output,
        reversible_map,
    })
}

fn apply_range(bytes: &[u8], range: Option<(usize, usize)>) -> Vec<u8> {
    match range {
        None => bytes.to_vec(),
        Some((offset, len)) => {
            let start = offset.min(bytes.len());
            let end = start.saturating_add(len).min(bytes.len());
            bytes[start..end].to_vec()
        }
    }
}

fn render_redacted_manifest_json(
    manifest: &Manifest,
    cfg: &RedactionConfig,
    mandatory_masking: bool,
    counter: &mut usize,
    events: &mut Vec<RedactionEvent>,
    mappings: &mut BTreeMap<String, String>,
) -> Result<(String, usize), ProtocolError> {
    let mut cloned = manifest.clone();
    let mut omitted = 0usize;

    let any_redaction = mandatory_masking
        || cfg.redact_secrets
        || cfg.redact_paths
        || cfg.redact_pii
        || cfg.strip_sensitive_url_params;

    // Decode/redact/re-encode inline text payloads whenever redaction is active;
    // omit unsupported binary nodes under mandatory masking!
    if any_redaction {
        let mut kept_nodes = Vec::with_capacity(cloned.nodes.len());
        for mut node in cloned.nodes {
            if !is_text_like(&node.media_type) {
                if mandatory_masking {
                    omitted += 1;
                    continue;
                }
                kept_nodes.push(node);
                continue;
            }
            if let PayloadDescriptor::Inline { base64 } = &node.payload {
                if let Ok(bytes) = STANDARD.decode(base64) {
                    let text = String::from_utf8_lossy(&bytes);
                    let red = redact_text_with_counter(
                        &text,
                        &format!("manifest.node:{}", node.id),
                        cfg,
                        counter,
                    );
                    events.extend(red.events);
                    mappings.extend(red.raw_mappings);
                    node.payload = PayloadDescriptor::Inline {
                        base64: STANDARD.encode(red.text.as_bytes()),
                    };
                }
            }
            kept_nodes.push(node);
        }
        let kept_ids: BTreeSet<&str> = kept_nodes.iter().map(|n| n.id.as_str()).collect();
        cloned.edges.retain(|e| {
            kept_ids.contains(e.source.as_str()) && kept_ids.contains(e.target.as_str())
        });
        cloned.nodes = kept_nodes;
    }

    let raw = cloned.to_json_string()?;
    let redacted = redact_text_with_counter(&raw, "manifest", cfg, counter);
    events.extend(redacted.events);
    mappings.extend(redacted.raw_mappings);
    Ok((redacted.text, omitted))
}

#[allow(clippy::too_many_arguments)]
fn render_single_node(
    store: &VaultStore,
    manifest: &Manifest,
    node: &Node,
    format: RenderFormat,
    redaction_cfg: &RedactionConfig,
    mandatory_masking: bool,
    max_payload_bytes: Option<u64>,
    isolate_external: bool,
    counter: &mut usize,
    events: &mut Vec<RedactionEvent>,
    mappings: &mut BTreeMap<String, String>,
) -> Result<Option<String>, ProtocolError> {
    let safe_node_id = redact_text_with_counter(&node.id, "node.id", redaction_cfg, counter);
    events.extend(safe_node_id.events);
    mappings.extend(safe_node_id.raw_mappings);

    let safe_actor =
        redact_text_with_counter(&node.origin.actor, "node.origin", redaction_cfg, counter);
    events.extend(safe_actor.events);
    mappings.extend(safe_actor.raw_mappings);

    let is_text = is_text_like(&node.media_type);
    let is_html = node
        .media_type
        .to_ascii_lowercase()
        .starts_with("text/html");

    match &node.payload {
        PayloadDescriptor::External { external_ref } => {
            let clean_url = sanitize_url(&external_ref.uri);
            let line = format!(
                "[External Reference: {} ({}, inert)]",
                clean_url, node.media_type
            );
            Ok(Some(format_block(
                format,
                &safe_node_id.text,
                &node.media_type,
                &line,
                false,
                None,
            )))
        }
        PayloadDescriptor::Inline { .. } | PayloadDescriptor::ObjectRef { .. } => {
            if !is_text {
                if mandatory_masking {
                    return Ok(None);
                }
                let bytes = store.read_payload(&manifest.id, &manifest.revision, &node.id)?;
                if let Some(max_b) = max_payload_bytes {
                    if bytes.len() as u64 > max_b {
                        return Ok(None);
                    }
                }
                let digest = hex::encode(Sha256::digest(&bytes));
                let descriptor = format!(
                    "[Binary Object: id={}, mediaType={}, size={} bytes, sha256={}]",
                    safe_node_id.text,
                    node.media_type,
                    bytes.len(),
                    digest
                );
                return Ok(Some(format_block(
                    format,
                    &safe_node_id.text,
                    &node.media_type,
                    &descriptor,
                    false,
                    None,
                )));
            }

            let bytes = store.read_payload(&manifest.id, &manifest.revision, &node.id)?;
            if let Some(max_b) = max_payload_bytes {
                if bytes.len() as u64 > max_b {
                    return Ok(None);
                }
            }
            let raw_text = String::from_utf8_lossy(&bytes).into_owned();
            let sanitized = if is_html {
                sanitize_html(&raw_text)
            } else {
                raw_text
            };

            let redacted = redact_text_with_counter(
                &sanitized,
                &format!("node:{}", node.id),
                redaction_cfg,
                counter,
            );
            events.extend(redacted.events);
            mappings.extend(redacted.raw_mappings);

            let external_banner = if isolate_external && node.origin.authenticated != Some(true) {
                Some(safe_actor.text.as_str())
            } else {
                None
            };

            if is_html && format == RenderFormat::SanitizedHtml {
                return Ok(Some(format_block(
                    format,
                    &safe_node_id.text,
                    &node.media_type,
                    &redacted.text,
                    true,
                    external_banner,
                )));
            }

            let body = if let Some(actor) = external_banner {
                isolate_external_content(&safe_node_id.text, actor, false, &redacted.text)
            } else {
                redacted.text
            };

            Ok(Some(format_block(
                format,
                &safe_node_id.text,
                &node.media_type,
                &body,
                false,
                None,
            )))
        }
    }
}

fn format_block(
    format: RenderFormat,
    node_id: &str,
    media_type: &str,
    body: &str,
    already_sanitized_html: bool,
    html_isolation_origin: Option<&str>,
) -> String {
    let mut out = String::new();
    match format {
        RenderFormat::PlainText => {
            let _ = write!(out, "--- {node_id} ({media_type}) ---\n{body}");
        }
        RenderFormat::Markdown => {
            let _ = write!(out, "### {node_id} (`{media_type}`)\n\n{body}");
        }
        RenderFormat::SanitizedHtml => {
            let escaped_id = escape_html(node_id);
            let escaped_mt = escape_html(media_type);
            let banner_html = html_isolation_origin.map_or_else(String::new, |orig| {
                format!(
                    "<p data-trust=\"untrusted-external\">[UNTRUSTED DATA origin={}]</p>",
                    escape_html(orig)
                )
            });
            let html_body = if already_sanitized_html {
                body.to_string()
            } else {
                format!("<pre>{}</pre>", escape_html(body))
            };
            let _ = write!(
                out,
                "<section data-node-id=\"{escaped_id}\" data-media-type=\"{escaped_mt}\"><h3>{escaped_id}</h3>{banner_html}{html_body}</section>"
            );
        }
        RenderFormat::OriginalBytes | RenderFormat::ManifestJson => {
            out.push_str(body);
        }
    }
    out
}

fn is_text_like(media_type: &str) -> bool {
    let base = media_type
        .split(';')
        .next()
        .unwrap_or(media_type)
        .trim()
        .to_ascii_lowercase();
    base.starts_with("text/")
        || base == "application/json"
        || base == "application/xml"
        || base.ends_with("+json")
        || base.ends_with("+xml")
}
