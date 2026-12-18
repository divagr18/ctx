use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{ErrorCode, ProtocolError};
use crate::manifest::{Edge, Node};
use crate::uri::validate_safe_id;

/// Protocol negotiation handshake request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeRequest {
    pub protocol_version: String,
    #[serde(default)]
    pub supported_features: Vec<String>,
    pub client_name: String,
}

/// Protocol negotiation handshake response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeResponse {
    pub negotiated_version: String,
    #[serde(default)]
    pub enabled_features: Vec<String>,
}

/// Atomic graph mutation operation inside `capsule.commit`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum CommitOperation {
    UpsertNode { node: Node },
    RemoveNode { node_id: String },
    UpsertEdge { edge: Edge },
    RemoveEdge { edge_id: String },
    SetExtension { namespace: String, value: Value },
}

/// Request payload for `capsule.commit`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitRequest {
    pub request_id: String,
    pub capsule_id: String,
    pub base_revision: String,
    pub idempotency_key: String,
    pub operations: Vec<CommitOperation>,
}

/// Subscription notification event with opaque cursor and explicit gap resync flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevisionEvent {
    pub cursor: String,
    pub capsule_id: String,
    pub revision: String,
    pub resync_required: bool,
}

/// Validates a relative archive path inside a `.ctxpack` portable bundle.
/// Rejects absolute paths, Windows drive letters, backslashes, `..`, and non-contract entries.
pub fn validate_bundle_entry_path(entry_path: &str) -> Result<(), ProtocolError> {
    if entry_path.is_empty()
        || entry_path.starts_with('/')
        || entry_path.contains('\\')
        || entry_path.contains(':')
        || entry_path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ProtocolError::new(
            ErrorCode::BundleInvalid,
            format!("unsafe bundle entry path '{entry_path}'"),
        ));
    }

    if entry_path == "manifest.json" {
        return Ok(());
    }

    if let Some(obj_id) = entry_path.strip_prefix("objects/") {
        if obj_id.contains('/') {
            return Err(ProtocolError::new(
                ErrorCode::BundleInvalid,
                format!("nested directory inside objects/ is forbidden: '{entry_path}'"),
            ));
        }
        validate_safe_id(obj_id, ErrorCode::BundleInvalid)?;
        let stem = obj_id
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        ) {
            return Err(ProtocolError::new(
                ErrorCode::BundleInvalid,
                format!("Windows reserved device name forbidden in bundle path '{entry_path}'"),
            ));
        }
        return Ok(());
    }

    Err(ProtocolError::new(
        ErrorCode::BundleInvalid,
        format!(
            "unexpected bundle entry '{entry_path}'; only manifest.json and objects/<id> allowed"
        ),
    ))
}
