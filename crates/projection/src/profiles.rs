//! Optional declarative profile packages, replaceable lenses, and deterministic
//! derived state extraction (RFC-CTX-001 Phase 8).

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{
    CaptureKind, DerivedRepresentation, Manifest, Node, OriginRecord, PayloadDescriptor,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

/// Declarative optional profile manifest (executable code forbidden until sandboxed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfilePackage {
    pub namespace: String,
    pub version: String,
    pub protocol_range: String,
    pub declarative_only: bool,
    pub requires_text_fields: bool,
    #[serde(default)]
    pub accepted_media_types: Vec<String>,
    #[serde(default)]
    pub optional_fields: Vec<String>,
    pub recommended_lens: String,
    #[serde(default)]
    pub mcp_tools_when_enabled: Vec<String>,
}

impl ProfilePackage {
    /// Parses and validates a declarative profile package JSON.
    /// Rejects executable profile packages (`declarativeOnly != true`) by policy.
    pub fn from_json_str(raw: &str) -> Result<Self, ProtocolError> {
        let pkg: Self = serde_json::from_str(raw).map_err(|e| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("invalid profile JSON: {e}"),
            )
        })?;
        if !pkg.declarative_only {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "arbitrary executable profile extensions are blocked; profiles must be declarativeOnly",
            ));
        }
        if pkg.namespace.is_empty() || pkg.version.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "profile namespace and version are required",
            ));
        }
        Ok(pkg)
    }
}

/// Replaceable lens descriptor declaring priorities, mandatory sections, and overflow behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensDescriptor {
    pub name: String,
    pub version: String,
    pub default_token_budget: usize,
    pub priority_media_types: Vec<String>,
    pub overflow_behavior: String,
}

/// Returns the five built-in replaceable lens descriptors (`compact`, `general`, `coding`, `research`, `executive`).
pub fn builtin_lenses() -> Vec<LensDescriptor> {
    vec![
        LensDescriptor {
            name: "compact".to_string(),
            version: "1.0.0".to_string(),
            default_token_budget: 800,
            priority_media_types: vec!["text/plain".into(), "text/markdown".into()],
            overflow_behavior: "omit_lowest_priority_visible".into(),
        },
        LensDescriptor {
            name: "general".to_string(),
            version: "1.0.0".to_string(),
            default_token_budget: 2000,
            priority_media_types: vec![
                "text/markdown".into(),
                "text/plain".into(),
                "application/json".into(),
            ],
            overflow_behavior: "omit_lowest_priority_visible".into(),
        },
        LensDescriptor {
            name: "coding".to_string(),
            version: "1.0.0".to_string(),
            default_token_budget: 4000,
            priority_media_types: vec![
                "text/plain".into(),
                "text/markdown".into(),
                "application/json".into(),
            ],
            overflow_behavior: "fail_on_mandatory_overflow".into(),
        },
        LensDescriptor {
            name: "research".to_string(),
            version: "1.0.0".to_string(),
            default_token_budget: 4000,
            priority_media_types: vec![
                "text/markdown".into(),
                "text/plain".into(),
                "application/pdf".into(),
            ],
            overflow_behavior: "preserve_contradictions_first".into(),
        },
        LensDescriptor {
            name: "executive".to_string(),
            version: "1.0.0".to_string(),
            default_token_budget: 600,
            priority_media_types: vec!["text/markdown".into(), "text/plain".into()],
            overflow_behavior: "summarize_visible_only".into(),
        },
    ]
}

/// Deterministic offline derived extraction creating a linked derived node + metadata record.
/// Never calls any cloud model or mutates source nodes.
pub fn derive_deterministic_outline(manifest: &Manifest) -> (Node, DerivedRepresentation) {
    let mut input_ids = Vec::new();
    let mut lines = vec![format!(
        "# Deterministic Outline (source rev {})",
        manifest.revision
    )];

    for node in &manifest.nodes {
        input_ids.push(node.id.clone());
        let snippet = match &node.payload {
            PayloadDescriptor::Inline { base64 } if node.media_type.starts_with("text/") => {
                let raw = STANDARD.decode(base64).unwrap_or_default();
                let txt = String::from_utf8_lossy(&raw);
                let first_line = txt
                    .lines()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take(80)
                    .collect::<String>();
                format!("- {} ({}): {}", node.id, node.media_type, first_line)
            }
            PayloadDescriptor::ObjectRef { size, .. } => {
                format!("- {} ({}, {} bytes binary)", node.id, node.media_type, size)
            }
            PayloadDescriptor::External { external_ref } => {
                format!("- {} (inert ref: {})", node.id, external_ref.uri)
            }
            PayloadDescriptor::Inline { .. } => {
                format!("- {} ({}, inline binary)", node.id, node.media_type)
            }
        };
        lines.push(snippet);
    }

    let output_id = format!("derived-outline-{}", Uuid::now_v7().simple());
    let summary_text = lines.join("\n");

    let node = Node {
        id: output_id.clone(),
        media_type: "text/markdown".to_string(),
        payload: PayloadDescriptor::Inline {
            base64: STANDARD.encode(summary_text.as_bytes()),
        },
        origin: OriginRecord {
            actor: "local:deterministic-extractor".to_string(),
            observed_at: Utc::now().to_rfc3339(),
            authenticated: Some(true),
            capture_kind: Some(CaptureKind::Derived),
            imported_from: None,
            extra: BTreeMap::new(),
        },
        schema_uri: None,
        extensions: Some(BTreeMap::from([(
            "ctx.derived.endorsement.v1".to_string(),
            json!({ "humanEndorsed": false }),
        )])),
        extra: BTreeMap::new(),
    };

    let meta = DerivedRepresentation {
        id: format!("drv-{}", Uuid::now_v7().simple()),
        source_revision: manifest.revision.clone(),
        input_node_ids: input_ids,
        transform: "ctx.deterministic.outline".to_string(),
        transform_version: "1.0.0".to_string(),
        output_node_id: output_id,
        stale: Some(false),
        extra: BTreeMap::new(),
    };

    (node, meta)
}

/// Checks whether a derived representation is stale relative to the capsule's current revision.
pub fn is_derived_stale(derived: &DerivedRepresentation, current_revision: &str) -> bool {
    derived.source_revision != current_revision
}

/// Records explicit human endorsement separately on a derived node without mutating source nodes.
pub fn record_human_endorsement(node: &mut Node, endorser: &str) {
    let exts = node.extensions.get_or_insert_with(BTreeMap::new);
    exts.insert(
        "ctx.derived.endorsement.v1".to_string(),
        Value::Object(serde_json::Map::from_iter([
            ("humanEndorsed".to_string(), json!(true)),
            ("endorsedBy".to_string(), json!(endorser)),
            ("endorsedAt".to_string(), json!(Utc::now().to_rfc3339())),
        ])),
    );
}
