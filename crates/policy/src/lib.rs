#![forbid(unsafe_code)]

//! Local authority policy engine, grant intersection, manifest filtering,
//! enterprise managed configuration, and minimal content-free audit logging
//! (RFC-CTX-001 Phases 3.2–3.3 & 15).

pub mod enterprise;

use std::collections::BTreeSet;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::Manifest;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Principal classes defined in RFC-CTX-001 Section 3.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    OwnerUi,
    McpHost,
    BrowserPage,
    Renderer,
    Peer,
}

impl PrincipalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OwnerUi => "owner_ui",
            Self::McpHost => "mcp_host",
            Self::BrowserPage => "browser_page",
            Self::Renderer => "renderer",
            Self::Peer => "peer",
        }
    }

    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        match s {
            "owner_ui" => Ok(Self::OwnerUi),
            "mcp_host" => Ok(Self::McpHost),
            "browser_page" => Ok(Self::BrowserPage),
            "renderer" => Ok(Self::Renderer),
            "peer" => Ok(Self::Peer),
            other => Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("unknown principal kind '{other}'"),
            )),
        }
    }
}

/// Authorized operation classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    List,
    Inspect,
    InspectHistory,
    ReadPayload,
    Commit,
    AttachPayload,
    Subscribe,
    Export,
    Admin,
}

impl Operation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Inspect => "inspect",
            Self::InspectHistory => "inspect_history",
            Self::ReadPayload => "read_payload",
            Self::Commit => "commit",
            Self::AttachPayload => "attach_payload",
            Self::Subscribe => "subscribe",
            Self::Export => "export",
            Self::Admin => "admin",
        }
    }

    pub fn is_mutating_or_admin(self) -> bool {
        matches!(self, Self::Commit | Self::AttachPayload | Self::Admin)
    }
}

/// Revision visibility bound on a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum RevisionScope {
    LiveHeadOnly,
    PinnedRevision { revision_id: String },
    FullHistory,
}

/// Disclosure constraints intersected across managed policy, owner policy, grant, and request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisclosurePolicy {
    pub allow_external_export: bool,
    pub require_masking: bool,
    #[serde(default)]
    pub denied_media_types: BTreeSet<String>,
    #[serde(default)]
    pub max_payload_bytes: Option<u64>,
}

impl Default for DisclosurePolicy {
    fn default() -> Self {
        Self {
            allow_external_export: true,
            require_masking: false,
            denied_media_types: BTreeSet::new(),
            max_payload_bytes: None,
        }
    }
}

/// Normalizes a MIME media type to lowercase `type/subtype` without parameters.
pub fn normalize_media_type(media_type: &str) -> String {
    media_type
        .split(';')
        .next()
        .unwrap_or(media_type)
        .trim()
        .to_ascii_lowercase()
}

impl DisclosurePolicy {
    /// Computes the stricter intersection of two disclosure policies (normalizing MIME entries).
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        let mut denied_media_types: BTreeSet<String> = self
            .denied_media_types
            .iter()
            .map(|m| normalize_media_type(m))
            .collect();
        denied_media_types.extend(
            other
                .denied_media_types
                .iter()
                .map(|m| normalize_media_type(m)),
        );

        let max_payload_bytes = match (self.max_payload_bytes, other.max_payload_bytes) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        Self {
            allow_external_export: self.allow_external_export && other.allow_external_export,
            require_masking: self.require_masking || other.require_masking,
            denied_media_types,
            max_payload_bytes,
        }
    }
}

/// Managed or owner policy layer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyLayer {
    #[serde(default)]
    pub blocked_operations: BTreeSet<Operation>,
    #[serde(default)]
    pub blocked_capsule_ids: BTreeSet<String>,
    #[serde(default)]
    pub disclosure: DisclosurePolicy,
    #[serde(default)]
    pub allow_public_relay: bool,
}

/// Server-stored authorization grant bound to a client session and capsule (ADR-007).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    pub grant_id: String,
    pub client_id: String,
    pub capsule_id: String,
    pub allowed_operations: BTreeSet<Operation>,
    /// If `Some`, only these node IDs are visible.
    #[serde(default)]
    pub visible_nodes: Option<BTreeSet<String>>,
    /// Explicitly withheld node IDs (always hidden even if `visible_nodes` is `None`).
    #[serde(default)]
    pub hidden_nodes: BTreeSet<String>,
    pub revision_scope: RevisionScope,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// For `BrowserPage` grants, binds access strictly to one verified origin.
    #[serde(default)]
    pub origin_binding: Option<String>,
    #[serde(default)]
    pub disclosure: DisclosurePolicy,
}

impl Grant {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }

    pub fn matches_origin(&self, request_origin: Option<&str>) -> bool {
        match &self.origin_binding {
            None => true,
            Some(bound) => request_origin == Some(bound.as_str()),
        }
    }
}

/// Caller-supplied request mask that may ONLY narrow effective access (ADR-007).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestMask {
    #[serde(default)]
    pub node_ids: Option<BTreeSet<String>>,
    #[serde(default)]
    pub require_masking: bool,
    #[serde(default)]
    pub max_payload_bytes: Option<u64>,
}

/// Authenticated client session context held by the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSession {
    pub client_id: String,
    pub principal: PrincipalKind,
    pub display_name: String,
    pub origin: Option<String>,
    pub peer_pid: Option<u32>,
    pub peer_image: Option<String>,
}

/// Effective intersected authorization decision for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveAccess {
    pub capsule_id: String,
    pub allowed_operations: BTreeSet<Operation>,
    pub visible_nodes: Option<BTreeSet<String>>,
    pub hidden_nodes: BTreeSet<String>,
    pub revision_scope: RevisionScope,
    pub disclosure: DisclosurePolicy,
}

impl EffectiveAccess {
    /// Checks whether a specific node ID and media type are visible under this effective decision.
    pub fn is_node_visible(&self, node_id: &str, media_type: &str) -> bool {
        if self.hidden_nodes.contains(node_id) {
            return false;
        }
        if let Some(allow) = &self.visible_nodes {
            if !allow.contains(node_id) {
                return false;
            }
        }
        let base_media = normalize_media_type(media_type);
        if self
            .disclosure
            .denied_media_types
            .iter()
            .any(|d| normalize_media_type(d) == base_media)
        {
            return false;
        }
        true
    }

    /// Validates whether `requested_revision` (compared to `head_revision`) is permitted.
    /// Returns `NOT_FOUND` on unauthorized revision access to avoid an existence oracle.
    pub fn authorize_revision(
        &self,
        requested_revision: Option<&str>,
        head_revision: &str,
    ) -> Result<String, ProtocolError> {
        match &self.revision_scope {
            RevisionScope::FullHistory => {
                Ok(requested_revision.unwrap_or(head_revision).to_string())
            }
            RevisionScope::LiveHeadOnly => match requested_revision {
                None => Ok(head_revision.to_string()),
                Some(rev) if rev == head_revision => Ok(rev.to_string()),
                Some(_) => Err(ProtocolError::new(
                    ErrorCode::NotFound,
                    "revision not found",
                )),
            },
            RevisionScope::PinnedRevision { revision_id } => match requested_revision {
                None => Ok(revision_id.clone()),
                Some(rev) if rev == revision_id => Ok(rev.to_string()),
                Some(_) => Err(ProtocolError::new(
                    ErrorCode::NotFound,
                    "revision not found",
                )),
            },
        }
    }

    /// Filters a manifest so withheld nodes, dangling edges, and hidden references cannot leak.
    pub fn filter_manifest(&self, manifest: &Manifest) -> Manifest {
        let mut out = manifest.clone();
        out.nodes
            .retain(|n| self.is_node_visible(&n.id, &n.media_type));
        let kept_ids: BTreeSet<&str> = out.nodes.iter().map(|n| n.id.as_str()).collect();
        out.edges.retain(|e| {
            kept_ids.contains(e.source.as_str()) && kept_ids.contains(e.target.as_str())
        });

        // Strip parent revision IDs unless caller has FullHistory access!
        if !matches!(self.revision_scope, RevisionScope::FullHistory) {
            out.parents.clear();
        }

        if let Some(tombstones) = &mut out.tombstones {
            tombstones.retain(|t| {
                !self.hidden_nodes.contains(&t.id)
                    && self
                        .visible_nodes
                        .as_ref()
                        .is_none_or(|allow| allow.contains(&t.id))
            });
            if tombstones.is_empty() {
                out.tombstones = None;
            }
        }
        if let Some(derived) = &mut out.derived_representations {
            derived.retain(|d| {
                kept_ids.contains(d.output_node_id.as_str())
                    && d.input_node_ids
                        .iter()
                        .all(|inp| kept_ids.contains(inp.as_str()))
                    && matches!(self.revision_scope, RevisionScope::FullHistory)
            });
            if derived.is_empty() {
                out.derived_representations = None;
            }
        }
        out
    }
}

/// Evaluates `managed_policy ∩ owner_policy ∩ grant ∩ request_mask` for a session and operation.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_access(
    session: &ClientSession,
    capsule_id: &str,
    operation: Operation,
    grants: &[Grant],
    managed_policy: &PolicyLayer,
    owner_policy: &PolicyLayer,
    request_mask: &RequestMask,
    now: DateTime<Utc>,
) -> Result<EffectiveAccess, ProtocolError> {
    if managed_policy.blocked_operations.contains(&operation) {
        return Err(ProtocolError::new(
            ErrorCode::PolicyBlocked,
            "operation blocked by managed policy",
        ));
    }

    let base_disclosure = managed_policy
        .disclosure
        .intersect(&owner_policy.disclosure);

    // Owner UI can manage unlocked vault subject to managed policy.
    if session.principal == PrincipalKind::OwnerUi {
        if managed_policy.blocked_capsule_ids.contains(capsule_id) {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "capsule blocked by managed policy",
            ));
        }
        let mut all_ops = BTreeSet::from([
            Operation::List,
            Operation::Inspect,
            Operation::InspectHistory,
            Operation::ReadPayload,
            Operation::Commit,
            Operation::AttachPayload,
            Operation::Subscribe,
            Operation::Export,
            Operation::Admin,
        ]);
        for blocked in &managed_policy.blocked_operations {
            all_ops.remove(blocked);
        }

        let mask_disclosure = DisclosurePolicy {
            allow_external_export: true,
            require_masking: request_mask.require_masking,
            denied_media_types: BTreeSet::new(),
            max_payload_bytes: request_mask.max_payload_bytes,
        };
        let eff_disclosure = base_disclosure.intersect(&mask_disclosure);
        if operation == Operation::Export && !eff_disclosure.allow_external_export {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "external export blocked by policy",
            ));
        }

        return Ok(EffectiveAccess {
            capsule_id: capsule_id.to_string(),
            allowed_operations: all_ops,
            visible_nodes: request_mask.node_ids.clone(),
            hidden_nodes: BTreeSet::new(),
            revision_scope: RevisionScope::FullHistory,
            disclosure: eff_disclosure,
        });
    }

    if managed_policy.blocked_capsule_ids.contains(capsule_id)
        || owner_policy.blocked_capsule_ids.contains(capsule_id)
        || owner_policy.blocked_operations.contains(&operation)
    {
        // Hide existence of blocked capsules from non-owner callers (zero existence oracle!).
        return Err(ProtocolError::new(ErrorCode::NotFound, "capsule not found"));
    }

    // Non-owner principals are strictly default-deny: locate matching active grants (supporting multiple grants!).
    let matching_grants: Vec<&Grant> = grants
        .iter()
        .filter(|g| {
            g.client_id == session.client_id
                && g.capsule_id == capsule_id
                && !g.is_expired(now)
                && g.matches_origin(session.origin.as_deref())
        })
        .collect();
    if matching_grants.is_empty() {
        return Err(ProtocolError::new(ErrorCode::NotFound, "capsule not found"));
    }

    // BrowserPage grants MUST be origin-bound: filter to bound grants first so an unbound grant
    // cannot shadow a valid bound grant, and fail closed with PolicyBlocked if none are bound.
    let candidate_grants: Vec<&Grant> = if session.principal == PrincipalKind::BrowserPage {
        let bound: Vec<&Grant> = matching_grants
            .iter()
            .copied()
            .filter(|g| g.origin_binding.is_some())
            .collect();
        if bound.is_empty() {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "browser page grants must be origin-bound",
            ));
        }
        bound
    } else {
        matching_grants
    };

    // Prefer a matching grant that specifically authorizes `operation`; fallback to first for Forbidden/NotFound error.
    let grant = candidate_grants
        .iter()
        .copied()
        .find(|g| g.allowed_operations.contains(&operation))
        .unwrap_or(candidate_grants[0]);

    if !grant.allowed_operations.contains(&operation) {
        if operation.is_mutating_or_admin() {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                format!("operation '{}' not granted", operation.as_str()),
            ));
        }
        return Err(ProtocolError::new(
            ErrorCode::NotFound,
            "resource not found",
        ));
    }

    let req_disclosure = DisclosurePolicy {
        allow_external_export: true,
        require_masking: request_mask.require_masking,
        denied_media_types: BTreeSet::new(),
        max_payload_bytes: request_mask.max_payload_bytes,
    };
    let eff_disclosure = base_disclosure
        .intersect(&grant.disclosure)
        .intersect(&req_disclosure);

    if operation == Operation::Export && !eff_disclosure.allow_external_export {
        return Err(ProtocolError::new(
            ErrorCode::PolicyBlocked,
            "external export blocked by disclosure policy",
        ));
    }

    // Intersect visible nodes: request mask can ONLY narrow grant visibility, NEVER widen it!
    let effective_visible = match (&grant.visible_nodes, &request_mask.node_ids) {
        (Some(g_set), Some(r_set)) => Some(g_set.intersection(r_set).cloned().collect()),
        (Some(g_set), None) => Some(g_set.clone()),
        (None, Some(r_set)) => Some(r_set.clone()),
        (None, None) => None,
    };

    let mut allowed_ops = grant.allowed_operations.clone();
    for b in &managed_policy.blocked_operations {
        allowed_ops.remove(b);
    }
    for b in &owner_policy.blocked_operations {
        allowed_ops.remove(b);
    }

    Ok(EffectiveAccess {
        capsule_id: capsule_id.to_string(),
        allowed_operations: allowed_ops,
        visible_nodes: effective_visible,
        hidden_nodes: grant.hidden_nodes.clone(),
        revision_scope: grant.revision_scope.clone(),
        disclosure: eff_disclosure,
    })
}

/// Generates a 256-bit random bearer session token (hex-encoded, 64 chars).
pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Computes SHA-256 hex digest of a session token for storage/lookup (tokens are never stored raw).
pub fn hash_session_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Minimal content-free audit event record (RFC-CTX-001 Section 3.3).
/// Strictly excludes payload content, tokens, file paths, and URLs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    pub timestamp: String,
    pub request_id: String,
    pub client_id: String,
    pub principal: String,
    pub operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capsule_id: Option<String>,
    pub duration_ms: u64,
    pub outcome: String,
}

/// In-memory bounded audit sink recording minimal structured events.
#[derive(Debug)]
pub struct AuditLog {
    max_entries: usize,
    entries: Mutex<Vec<AuditRecord>>,
}

impl AuditLog {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: Mutex::new(Vec::new()),
        }
    }

    pub fn record(&self, entry: AuditRecord) {
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= self.max_entries {
                guard.remove(0);
            }
            guard.push(entry);
        }
    }

    pub fn snapshot(&self) -> Vec<AuditRecord> {
        self.entries.lock().map(|g| g.clone()).unwrap_or_default()
    }
}
