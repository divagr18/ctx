use std::collections::{BTreeMap, HashSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Number, Value};
use sha2::{Digest, Sha256};

use crate::error::{ErrorCode, ProtocolError};
use crate::uri::{parse_canonical_uuid, validate_safe_id};
use crate::{
    MAX_EDGES_PER_MANIFEST, MAX_INLINE_PAYLOAD_BYTES, MAX_JSON_DEPTH, MAX_NODES_PER_MANIFEST,
    MAX_SAFE_INTEGER, MIN_SAFE_INTEGER, PROTOCOL_VERSION,
};

/// Supported `requiredFeatures` tokens in v1.0 core (none required for basic graphs).
pub const SUPPORTED_REQUIRED_FEATURES: &[&str] = &[];

/// Capture classification for lossless vs. excerpt vs. derived content (ADR-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureKind {
    Verbatim,
    Excerpt,
    Derived,
}

/// Provenance assertion with explicit issuer (ADR-004).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OriginRecord {
    pub actor: String,
    pub observed_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_kind: Option<CaptureKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_from: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Inert external reference descriptor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalRef {
    pub uri: String,
    pub resolved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Payload descriptor for a node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PayloadDescriptor {
    Inline {
        base64: String,
    },
    ObjectRef {
        #[serde(rename = "objectId")]
        object_id: String,
        digest: String,
        size: u64,
    },
    External {
        #[serde(rename = "externalRef")]
        external_ref: ExternalRef,
    },
}

/// Node in a capsule revision graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    pub id: String,
    pub media_type: String,
    pub payload: PayloadDescriptor,
    pub origin: OriginRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<BTreeMap<String, Value>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Directed edge between two nodes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Edge {
    pub id: String,
    pub source: String,
    pub relation: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<OriginRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<BTreeMap<String, Value>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Kind of tombstoned entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TombstoneKind {
    Node,
    Edge,
}

/// Deletion marker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tombstone {
    pub id: String,
    pub kind: TombstoneKind,
    pub deleted_at: String,
    pub actor: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Inert reference to a detached source document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetachedSource {
    pub id: String,
    pub uri: String,
    pub resolved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Metadata tracking a derived representation node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DerivedRepresentation {
    pub id: String,
    pub source_revision: String,
    pub input_node_ids: Vec<String>,
    pub transform: String,
    pub transform_version: String,
    pub output_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// CTX v1.0 Exchange Manifest (`spec/ENVELOPE.md`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub version: String,
    pub id: String,
    pub revision: String,
    pub parents: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_features: Option<Vec<String>>,
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tombstones: Option<Vec<Tombstone>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detached_sources: Option<Vec<DetachedSource>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_representations: Option<Vec<DerivedRepresentation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<BTreeMap<String, Value>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Per-node payload digest summary returned for interoperability checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadDigestSummary {
    pub node_id: String,
    pub kind: String,
    pub digest: Option<String>,
    pub size: Option<u64>,
}

impl Manifest {
    /// Parses a JSON string into a `Manifest` and runs full normative validation.
    pub fn from_json_str(raw: &str) -> Result<Self, ProtocolError> {
        let raw_val: Value = serde_json::from_str(raw).map_err(|e| {
            ProtocolError::new(ErrorCode::InvalidManifest, format!("invalid JSON: {e}"))
        })?;

        validate_json_value_limits(&raw_val, 0)?;

        // Check version & requiredFeatures before full deserialization so error codes are exact.
        let obj = raw_val.as_object().ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::InvalidManifest,
                "manifest root must be an object",
            )
        })?;

        match obj.get("version").and_then(Value::as_str) {
            Some(PROTOCOL_VERSION) => {}
            Some(other) => {
                return Err(ProtocolError::new(
                    ErrorCode::UnsupportedVersion,
                    format!(
                        "unsupported manifest version '{other}'; expected '{PROTOCOL_VERSION}'"
                    ),
                ));
            }
            None => {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    "missing or non-string manifest 'version'",
                ));
            }
        }

        if let Some(req_val) = obj.get("requiredFeatures") {
            let arr = req_val.as_array().ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    "requiredFeatures must be an array of strings",
                )
            })?;
            for item in arr {
                let feat = item.as_str().ok_or_else(|| {
                    ProtocolError::new(
                        ErrorCode::InvalidManifest,
                        "requiredFeatures entries must be strings",
                    )
                })?;
                if !SUPPORTED_REQUIRED_FEATURES.contains(&feat) {
                    return Err(ProtocolError::new(
                        ErrorCode::UnsupportedRequiredFeature,
                        format!("unsupported required feature '{feat}'"),
                    ));
                }
            }
        }

        // Strict payload object key check before untagged enum deserialization.
        if let Some(nodes_val) = obj.get("nodes").and_then(Value::as_array) {
            for (idx, node_val) in nodes_val.iter().enumerate() {
                let Some(payload_obj) = node_val.get("payload").and_then(Value::as_object) else {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidManifest,
                        format!("nodes[{idx}].payload must be an object"),
                    ));
                };
                validate_payload_shape(payload_obj, idx)?;
            }
        }

        let manifest: Self = serde_json::from_value(raw_val).map_err(|e| {
            ProtocolError::new(
                ErrorCode::InvalidManifest,
                format!("manifest schema error: {e}"),
            )
        })?;

        manifest.validate()?;
        Ok(manifest)
    }

    /// Serializes this manifest to JSON after validation.
    pub fn to_json_string(&self) -> Result<String, ProtocolError> {
        self.validate()?;
        serde_json::to_string_pretty(self).map_err(|e| {
            ProtocolError::new(
                ErrorCode::InternalError,
                format!("failed to serialize manifest: {e}"),
            )
        })
    }

    /// Validates all structural, referential, cryptographic format, and numeric invariants.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.validate_header()?;
        let node_ids = self.validate_nodes()?;
        self.validate_edges(&node_ids)?;
        self.validate_aux_sections(&node_ids)?;
        if let Some(ext) = &self.extensions {
            validate_extensions(ext)?;
        }
        for v in self.extra.values() {
            validate_json_value_limits(v, 1)?;
        }
        if let Some(d) = &self.derived_representations {
            for item in d {
                for v in item.extra.values() {
                    validate_json_value_limits(v, 1)?;
                }
            }
        }
        if let Some(t) = &self.tombstones {
            for item in t {
                for v in item.extra.values() {
                    validate_json_value_limits(v, 1)?;
                }
            }
        }
        if let Some(ds) = &self.detached_sources {
            for item in ds {
                for v in item.extra.values() {
                    validate_json_value_limits(v, 1)?;
                }
            }
        }
        for node in &self.nodes {
            if let PayloadDescriptor::External { external_ref } = &node.payload {
                for v in external_ref.extra.values() {
                    validate_json_value_limits(v, 1)?;
                }
            }
        }
        Ok(())
    }

    fn validate_header(&self) -> Result<(), ProtocolError> {
        if self.version != PROTOCOL_VERSION {
            return Err(ProtocolError::new(
                ErrorCode::UnsupportedVersion,
                format!("unsupported manifest version '{}'", self.version),
            ));
        }

        if let Some(features) = &self.required_features {
            for feat in features {
                if !SUPPORTED_REQUIRED_FEATURES.contains(&feat.as_str()) {
                    return Err(ProtocolError::new(
                        ErrorCode::UnsupportedRequiredFeature,
                        format!("unsupported required feature '{feat}'"),
                    ));
                }
            }
        }

        let canonical_id = parse_canonical_uuid(&self.id, ErrorCode::InvalidManifest)?;
        if canonical_id != self.id {
            return Err(ProtocolError::new(
                ErrorCode::InvalidManifest,
                "capsule id must be lowercase canonical UUID",
            ));
        }

        let canonical_rev = parse_canonical_uuid(&self.revision, ErrorCode::InvalidManifest)?;
        if canonical_rev != self.revision {
            return Err(ProtocolError::new(
                ErrorCode::InvalidManifest,
                "revision id must be lowercase canonical UUID",
            ));
        }

        let mut seen_parents = HashSet::new();
        for p in &self.parents {
            let canonical_p = parse_canonical_uuid(p, ErrorCode::InvalidManifest)?;
            if canonical_p != *p {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    "parent revision id must be lowercase canonical UUID",
                ));
            }
            if p == &self.revision {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    "revision cannot list itself as a parent",
                ));
            }
            if !seen_parents.insert(p.as_str()) {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    format!("duplicate parent revision '{p}'"),
                ));
            }
        }

        if self.nodes.len() > MAX_NODES_PER_MANIFEST {
            return Err(ProtocolError::new(
                ErrorCode::LimitExceeded,
                "node count exceeds MAX_NODES_PER_MANIFEST",
            ));
        }
        if self.edges.len() > MAX_EDGES_PER_MANIFEST {
            return Err(ProtocolError::new(
                ErrorCode::LimitExceeded,
                "edge count exceeds MAX_EDGES_PER_MANIFEST",
            ));
        }
        Ok(())
    }

    fn validate_nodes(&self) -> Result<HashSet<&str>, ProtocolError> {
        let mut node_ids = HashSet::with_capacity(self.nodes.len());
        for node in &self.nodes {
            validate_safe_id(&node.id, ErrorCode::InvalidManifest)?;
            if !node_ids.insert(node.id.as_str()) {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    format!("duplicate node id '{}'", node.id),
                ));
            }
            validate_media_type(&node.media_type)?;
            validate_origin(&node.origin)?;
            validate_payload(&node.payload)?;
            if let Some(s) = &node.schema_uri {
                if s.is_empty() || s.len() > 2048 {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidManifest,
                        "schemaUri length out of bounds",
                    ));
                }
            }
            if let Some(ext) = &node.extensions {
                validate_extensions(ext)?;
            }
            for v in node.extra.values() {
                validate_json_value_limits(v, 1)?;
            }
        }
        Ok(node_ids)
    }

    fn validate_edges(&self, node_ids: &HashSet<&str>) -> Result<(), ProtocolError> {
        let mut edge_ids = HashSet::with_capacity(self.edges.len());
        for edge in &self.edges {
            validate_safe_id(&edge.id, ErrorCode::InvalidManifest)?;
            if !edge_ids.insert(edge.id.as_str()) {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    format!("duplicate edge id '{}'", edge.id),
                ));
            }
            if !node_ids.contains(edge.source.as_str()) {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    format!(
                        "edge '{}' references unknown source '{}'",
                        edge.id, edge.source
                    ),
                ));
            }
            if !node_ids.contains(edge.target.as_str()) {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    format!(
                        "edge '{}' references unknown target '{}'",
                        edge.id, edge.target
                    ),
                ));
            }
            if edge.relation.is_empty() || edge.relation.len() > 256 {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    "edge relation must be 1..=256 characters",
                ));
            }
            if let Some(orig) = &edge.origin {
                validate_origin(orig)?;
            }
            if let Some(ext) = &edge.extensions {
                validate_extensions(ext)?;
            }
            for v in edge.extra.values() {
                validate_json_value_limits(v, 1)?;
            }
        }
        Ok(())
    }

    fn validate_aux_sections(&self, node_ids: &HashSet<&str>) -> Result<(), ProtocolError> {
        if let Some(tombstones) = &self.tombstones {
            for t in tombstones {
                validate_safe_id(&t.id, ErrorCode::InvalidManifest)?;
                validate_rfc3339(&t.deleted_at)?;
                if t.actor.is_empty() || t.actor.len() > 256 {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidManifest,
                        "tombstone actor must be 1..=256 chars",
                    ));
                }
            }
        }

        if let Some(detached) = &self.detached_sources {
            for d in detached {
                validate_safe_id(&d.id, ErrorCode::InvalidManifest)?;
                if d.uri.is_empty() || d.uri.len() > 2048 {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidManifest,
                        "detached source uri length out of bounds",
                    ));
                }
                if d.resolved {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidManifest,
                        "detached sources must remain inert (resolved: false)",
                    ));
                }
                if let Some(mt) = &d.media_type {
                    validate_media_type(mt)?;
                }
                if let Some(dg) = &d.digest {
                    validate_sha256_digest(dg)?;
                }
                if let Some(sz) = d.size {
                    validate_safe_u64(sz)?;
                }
                if let Some(ts) = &d.captured_at {
                    validate_rfc3339(ts)?;
                }
            }
        }

        if let Some(derived) = &self.derived_representations {
            for d in derived {
                validate_safe_id(&d.id, ErrorCode::InvalidManifest)?;
                let canonical_src =
                    parse_canonical_uuid(&d.source_revision, ErrorCode::InvalidManifest)?;
                if canonical_src != d.source_revision {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidManifest,
                        "derivedRepresentation.sourceRevision must be lowercase canonical UUID",
                    ));
                }
                if !node_ids.contains(d.output_node_id.as_str()) {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidManifest,
                        format!(
                            "derived representation references unknown output node '{}'",
                            d.output_node_id
                        ),
                    ));
                }
                for inp in &d.input_node_ids {
                    validate_safe_id(inp, ErrorCode::InvalidManifest)?;
                }
                if d.transform.is_empty() || d.transform.len() > 256 {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidManifest,
                        "derived representation transform must be 1..=256 chars",
                    ));
                }
                if d.transform_version.is_empty() || d.transform_version.len() > 64 {
                    return Err(ProtocolError::new(
                        ErrorCode::InvalidManifest,
                        "derived representation transformVersion must be 1..=64 chars",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Computes SHA-256 digests and sizes for all node payloads, sorted by `node_id`.
    pub fn payload_hashes(&self) -> Result<Vec<PayloadDigestSummary>, ProtocolError> {
        let mut sorted_nodes: Vec<&Node> = self.nodes.iter().collect();
        sorted_nodes.sort_by(|a, b| a.id.cmp(&b.id));

        let mut out = Vec::with_capacity(sorted_nodes.len());
        for node in sorted_nodes {
            match &node.payload {
                PayloadDescriptor::Inline { base64 } => {
                    let bytes = STANDARD.decode(base64).map_err(|_| {
                        ProtocolError::new(ErrorCode::InvalidManifest, "invalid base64 payload")
                    })?;
                    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
                    out.push(PayloadDigestSummary {
                        node_id: node.id.clone(),
                        kind: "inline".to_string(),
                        digest: Some(digest),
                        size: Some(bytes.len() as u64),
                    });
                }
                PayloadDescriptor::ObjectRef { digest, size, .. } => {
                    out.push(PayloadDigestSummary {
                        node_id: node.id.clone(),
                        kind: "objectRef".to_string(),
                        digest: Some(digest.clone()),
                        size: Some(*size),
                    });
                }
                PayloadDescriptor::External { external_ref } => {
                    out.push(PayloadDigestSummary {
                        node_id: node.id.clone(),
                        kind: "externalRef".to_string(),
                        digest: external_ref.digest.clone(),
                        size: external_ref.size,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Computes the deterministic cross-language canonical graph identity SHA-256 hex digest.
    pub fn graph_identity(&self) -> Result<String, ProtocolError> {
        self.validate()?;
        let mut val = serde_json::to_value(self).map_err(|e| {
            ProtocolError::new(ErrorCode::InternalError, format!("serialize failed: {e}"))
        })?;

        if let Some(root) = val.as_object_mut() {
            if let Some(Value::Array(parents)) = root.get_mut("parents") {
                parents.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
            if let Some(Value::Array(nodes)) = root.get_mut("nodes") {
                for node in nodes.iter_mut() {
                    if let Some(node_obj) = node.as_object_mut() {
                        if let Some(Value::Object(payload)) = node_obj.get_mut("payload") {
                            if let Some(Value::String(b64)) = payload.get("base64") {
                                let bytes = STANDARD.decode(b64).map_err(|_| {
                                    ProtocolError::new(
                                        ErrorCode::InvalidManifest,
                                        "invalid base64 payload",
                                    )
                                })?;
                                let digest =
                                    format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
                                *payload = Map::from_iter([
                                    ("inlineDigest".to_string(), json!(digest)),
                                    ("inlineSize".to_string(), json!(bytes.len() as u64)),
                                ]);
                            }
                        }
                    }
                }
                nodes.sort_by(|a, b| {
                    let left_id = a.get("id").and_then(Value::as_str);
                    let right_id = b.get("id").and_then(Value::as_str);
                    left_id.cmp(&right_id)
                });
            }
            if let Some(Value::Array(edges)) = root.get_mut("edges") {
                edges.sort_by(|a, b| {
                    let left_id = a.get("id").and_then(Value::as_str);
                    let right_id = b.get("id").and_then(Value::as_str);
                    left_id.cmp(&right_id)
                });
            }
        }

        let canonical = canonicalize_json(&val);
        let bytes = serde_json::to_vec(&canonical).map_err(|e| {
            ProtocolError::new(
                ErrorCode::InternalError,
                format!("canonical encode failed: {e}"),
            )
        })?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        Value::Number(n) => {
            // Normalize integer-valued floats (e.g. 1.0 -> 1, -0.0 -> 0) for JS/Rust canonical parity.
            if let Some(i) = n.as_i64() {
                Value::Number(Number::from(i))
            } else if let Some(u) = n.as_u64() {
                Value::Number(Number::from(u))
            } else if let Some(f) = n.as_f64() {
                if f == 0.0 {
                    Value::Number(Number::from(0))
                } else if f.is_finite()
                    && f.fract() == 0.0
                    && (-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&f)
                {
                    Value::Number(Number::from(f as i64))
                } else {
                    Value::Number(n.clone())
                }
            } else {
                val.clone()
            }
        }
        _ => val.clone(),
    }
}

fn validate_payload_shape(obj: &Map<String, Value>, idx: usize) -> Result<(), ProtocolError> {
    let keys: HashSet<&str> = obj.keys().map(String::as_str).collect();
    let is_inline = keys.len() == 1 && keys.contains("base64");
    let is_obj_ref = keys.len() == 3
        && keys.contains("objectId")
        && keys.contains("digest")
        && keys.contains("size");
    let is_external = keys.len() == 1 && keys.contains("externalRef");

    if !is_inline && !is_obj_ref && !is_external {
        return Err(ProtocolError::new(
            ErrorCode::InvalidManifest,
            format!("nodes[{idx}].payload must be exactly one of base64, objectId+digest+size, or externalRef"),
        ));
    }
    Ok(())
}

fn validate_payload(payload: &PayloadDescriptor) -> Result<(), ProtocolError> {
    match payload {
        PayloadDescriptor::Inline { base64 } => {
            let bytes = STANDARD.decode(base64).map_err(|_| {
                ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    "invalid standard base64 payload",
                )
            })?;
            if bytes.len() > MAX_INLINE_PAYLOAD_BYTES {
                return Err(ProtocolError::new(
                    ErrorCode::LimitExceeded,
                    "inline payload exceeds MAX_INLINE_PAYLOAD_BYTES",
                ));
            }
            Ok(())
        }
        PayloadDescriptor::ObjectRef {
            object_id,
            digest,
            size,
        } => {
            validate_safe_id(object_id, ErrorCode::InvalidManifest)?;
            validate_sha256_digest(digest)?;
            validate_safe_u64(*size)?;
            Ok(())
        }
        PayloadDescriptor::External { external_ref } => {
            if external_ref.uri.is_empty() || external_ref.uri.len() > 2048 {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    "externalRef.uri length out of bounds",
                ));
            }
            if external_ref.resolved {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidManifest,
                    "externalRef.resolved must be false in exchange manifests",
                ));
            }
            if let Some(mt) = &external_ref.media_type {
                validate_media_type(mt)?;
            }
            if let Some(dg) = &external_ref.digest {
                validate_sha256_digest(dg)?;
            }
            if let Some(sz) = external_ref.size {
                validate_safe_u64(sz)?;
            }
            Ok(())
        }
    }
}

fn validate_origin(origin: &OriginRecord) -> Result<(), ProtocolError> {
    if origin.actor.is_empty() || origin.actor.len() > 256 {
        return Err(ProtocolError::new(
            ErrorCode::InvalidManifest,
            "origin.actor must be 1..=256 characters",
        ));
    }
    validate_rfc3339(&origin.observed_at)?;
    if let Some(imp) = &origin.imported_from {
        if imp.is_empty() || imp.len() > 256 {
            return Err(ProtocolError::new(
                ErrorCode::InvalidManifest,
                "origin.importedFrom must be 1..=256 characters",
            ));
        }
    }
    for v in origin.extra.values() {
        validate_json_value_limits(v, 1)?;
    }
    Ok(())
}

fn validate_rfc3339(ts: &str) -> Result<(), ProtocolError> {
    if !ts.contains('T') && !ts.contains('t') {
        return Err(ProtocolError::new(
            ErrorCode::InvalidManifest,
            format!("invalid RFC 3339 timestamp '{ts}' (missing 'T' separator)"),
        ));
    }
    DateTime::parse_from_rfc3339(ts).map_err(|_| {
        ProtocolError::new(
            ErrorCode::InvalidManifest,
            format!("invalid RFC 3339 timestamp '{ts}'"),
        )
    })?;
    Ok(())
}

fn validate_sha256_digest(digest: &str) -> Result<(), ProtocolError> {
    let Some(hex_part) = digest.strip_prefix("sha256:") else {
        return Err(ProtocolError::new(
            ErrorCode::InvalidManifest,
            format!("digest '{digest}' must start with 'sha256:'"),
        ));
    };
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ProtocolError::new(
            ErrorCode::InvalidManifest,
            "sha256 digest must be 64 lowercase hex characters",
        ));
    }
    Ok(())
}

fn validate_media_type(mt: &str) -> Result<(), ProtocolError> {
    let mut parts = mt.split(';');
    let main = parts.next().unwrap_or("").trim();
    let Some((ty, sub)) = main.split_once('/') else {
        return Err(ProtocolError::new(
            ErrorCode::InvalidManifest,
            format!("invalid mediaType '{mt}'"),
        ));
    };
    if !is_mime_token(ty) || !is_mime_token(sub) {
        return Err(ProtocolError::new(
            ErrorCode::InvalidManifest,
            format!("invalid mediaType token in '{mt}'"),
        ));
    }
    for param in parts {
        let p = param.trim();
        let Some((k, v)) = p.split_once('=') else {
            return Err(ProtocolError::new(
                ErrorCode::InvalidManifest,
                format!("invalid mediaType parameter '{p}'"),
            ));
        };
        if !is_mime_token(k.trim()) || v.trim().is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::InvalidManifest,
                format!("invalid mediaType parameter '{p}'"),
            ));
        }
    }
    Ok(())
}

fn is_mime_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                )
        })
}

fn validate_extensions(ext: &BTreeMap<String, Value>) -> Result<(), ProtocolError> {
    for (k, v) in ext {
        if k.is_empty()
            || k.len() > 128
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(ProtocolError::new(
                ErrorCode::InvalidManifest,
                format!("invalid extension namespace key '{k}'"),
            ));
        }
        validate_json_value_limits(v, 1)?;
    }
    Ok(())
}

fn validate_safe_u64(val: u64) -> Result<(), ProtocolError> {
    if val > MAX_SAFE_INTEGER as u64 {
        return Err(ProtocolError::new(
            ErrorCode::NumericOutOfRange,
            format!("unsigned integer {val} exceeds IEEE 754 safe integer limit"),
        ));
    }
    Ok(())
}

fn validate_json_value_limits(val: &Value, depth: usize) -> Result<(), ProtocolError> {
    if depth > MAX_JSON_DEPTH {
        return Err(ProtocolError::new(
            ErrorCode::LimitExceeded,
            "JSON nesting depth exceeds maximum limit",
        ));
    }
    match val {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) {
                    return Err(ProtocolError::new(
                        ErrorCode::NumericOutOfRange,
                        format!("integer {i} exceeds IEEE 754 safe integer range"),
                    ));
                }
            } else if let Some(u) = n.as_u64() {
                validate_safe_u64(u)?;
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(ProtocolError::new(
                        ErrorCode::NumericOutOfRange,
                        "non-finite floating point number",
                    ));
                }
                if f.fract() == 0.0
                    && !(-9_007_199_254_740_991.0..=9_007_199_254_740_991.0).contains(&f)
                {
                    return Err(ProtocolError::new(
                        ErrorCode::NumericOutOfRange,
                        format!("integer-valued float {f} exceeds IEEE 754 safe integer range"),
                    ));
                }
            } else {
                return Err(ProtocolError::new(
                    ErrorCode::NumericOutOfRange,
                    "unrepresentable JSON number",
                ));
            }
        }
        Value::Array(arr) => {
            for item in arr {
                validate_json_value_limits(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                validate_json_value_limits(v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}
