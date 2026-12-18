//! Local branching, deterministic conflict resolution, and order-independent
//! multi-writer replica convergence (RFC-CTX-001 Phase 11).

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Edge, Manifest, Node, PayloadDescriptor, Tombstone, TombstoneKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Local branch pointer (kept local unless intentionally shared).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalBranch {
    pub name: String,
    pub capsule_id: String,
    pub head_revision: String,
    pub abandoned: bool,
}

/// Differences between two revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevisionDiff {
    pub added_nodes: Vec<String>,
    pub removed_nodes: Vec<String>,
    pub modified_nodes: Vec<String>,
    pub added_edges: Vec<String>,
    pub removed_edges: Vec<String>,
}

/// Explicit conflict classifications per RFC Section 11.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum MergeConflict {
    CompetingOpaqueBytes {
        node_id: String,
        left_revision: String,
        right_revision: String,
        preserved_alternative_node_id: String,
    },
    DeleteVsUpdate {
        node_id: String,
        deleted_in: String,
        preserved_recoverable_node_id: String,
    },
    OverlappingTextEdit {
        node_id: String,
        left_revision: String,
        right_revision: String,
    },
}

/// Outcome of a three-way deterministic merge over immutable parent revisions.
#[derive(Debug, Clone)]
pub struct MergeOutcome {
    pub merged_manifest: Manifest,
    pub conflicts: Vec<MergeConflict>,
}

/// Compares `left` and `right` revisions by node ID, payload/metadata hash, and edge ID.
pub fn compare_revisions(left: &Manifest, right: &Manifest) -> RevisionDiff {
    let left_nodes: BTreeMap<&str, &Node> = left.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let right_nodes: BTreeMap<&str, &Node> =
        right.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let mut added_nodes = Vec::new();
    let mut removed_nodes = Vec::new();
    let mut modified_nodes = Vec::new();

    for (id, r_node) in &right_nodes {
        match left_nodes.get(id) {
            None => added_nodes.push((*id).to_string()),
            Some(l_node) if *l_node != *r_node => modified_nodes.push((*id).to_string()),
            Some(_) => {}
        }
    }
    for id in left_nodes.keys() {
        if !right_nodes.contains_key(id) {
            removed_nodes.push((*id).to_string());
        }
    }

    let left_edges: BTreeSet<&str> = left.edges.iter().map(|e| e.id.as_str()).collect();
    let right_edges: BTreeSet<&str> = right.edges.iter().map(|e| e.id.as_str()).collect();
    let added_edges = right_edges
        .difference(&left_edges)
        .map(|s| (*s).to_string())
        .collect();
    let removed_edges = left_edges
        .difference(&right_edges)
        .map(|s| (*s).to_string())
        .collect();

    RevisionDiff {
        added_nodes,
        removed_nodes,
        modified_nodes,
        added_edges,
        removed_edges,
    }
}

/// Performs deterministic 3-way merge following all Section 11.2 rules:
/// - Independent additions: preserve both
/// - Competing opaque bytes: preserve both alternatives and record conflict
/// - Delete vs. update: keep deletion tombstone visible AND retain recoverable conflicting node
/// - Concurrent compatible text: merge cleanly if one side unchanged, or preserve both with markers
/// - Contradictory claims / edges: preserve both with provenance
pub fn merge_three_way(
    base: &Manifest,
    left: &Manifest,
    right: &Manifest,
) -> Result<MergeOutcome, ProtocolError> {
    if left.id != right.id || base.id != left.id {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "cannot merge revisions belonging to different capsules",
        ));
    }

    let base_map: BTreeMap<&str, &Node> = base.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let left_map: BTreeMap<&str, &Node> = left.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let right_map: BTreeMap<&str, &Node> = right.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    let mut all_ids = BTreeSet::new();
    all_ids.extend(base_map.keys().copied());
    all_ids.extend(left_map.keys().copied());
    all_ids.extend(right_map.keys().copied());

    let mut merged_nodes: Vec<Node> = Vec::new();
    let mut tombstones: Vec<Tombstone> = Vec::new();
    let mut conflicts: Vec<MergeConflict> = Vec::new();
    let mut used_node_ids: BTreeSet<String> = all_ids.iter().map(|s| (*s).to_string()).collect();

    for id in all_ids {
        let b = base_map.get(id).copied();
        let l = left_map.get(id).copied();
        let r = right_map.get(id).copied();

        match (b, l, r) {
            // Identical or only one side added/modified -> clean resolution
            (_, Some(ln), Some(rn)) if ln == rn => merged_nodes.push(ln.clone()),
            (None, Some(ln), None) => merged_nodes.push(ln.clone()),
            (None, None, Some(rn)) => merged_nodes.push(rn.clone()),
            (Some(bn), Some(ln), Some(rn)) if ln == bn => merged_nodes.push(rn.clone()),
            (Some(bn), Some(ln), Some(rn)) if rn == bn => merged_nodes.push(ln.clone()),

            // Both sides deleted or unchanged-deleted
            (Some(bn), None, Some(rn)) if rn == bn => {
                tombstones.push(Tombstone {
                    id: id.to_string(),
                    kind: TombstoneKind::Node,
                    deleted_at: Utc::now().to_rfc3339(),
                    actor: "merge:left".to_string(),
                    extra: BTreeMap::new(),
                });
            }
            (Some(bn), Some(ln), None) if ln == bn => {
                tombstones.push(Tombstone {
                    id: id.to_string(),
                    kind: TombstoneKind::Node,
                    deleted_at: Utc::now().to_rfc3339(),
                    actor: "merge:right".to_string(),
                    extra: BTreeMap::new(),
                });
            }
            (Some(_) | None, None, None) => {}

            // Delete vs Update: keep deletion visible AND preserve recoverable conflicting work!
            (Some(_), None, Some(rn)) => {
                tombstones.push(Tombstone {
                    id: id.to_string(),
                    kind: TombstoneKind::Node,
                    deleted_at: Utc::now().to_rfc3339(),
                    actor: "merge:left".to_string(),
                    extra: BTreeMap::new(),
                });
                let mut recovered = rn.clone();
                let alt_id = allocate_conflict_id(id, ".conflict-recover", &mut used_node_ids);
                recovered.id.clone_from(&alt_id);
                merged_nodes.push(recovered);
                conflicts.push(MergeConflict::DeleteVsUpdate {
                    node_id: id.to_string(),
                    deleted_in: left.revision.clone(),
                    preserved_recoverable_node_id: alt_id,
                });
            }
            (Some(_), Some(ln), None) => {
                tombstones.push(Tombstone {
                    id: id.to_string(),
                    kind: TombstoneKind::Node,
                    deleted_at: Utc::now().to_rfc3339(),
                    actor: "merge:right".to_string(),
                    extra: BTreeMap::new(),
                });
                let mut recovered = ln.clone();
                let alt_id = allocate_conflict_id(id, ".conflict-recover", &mut used_node_ids);
                recovered.id.clone_from(&alt_id);
                merged_nodes.push(recovered);
                conflicts.push(MergeConflict::DeleteVsUpdate {
                    node_id: id.to_string(),
                    deleted_in: right.revision.clone(),
                    preserved_recoverable_node_id: alt_id,
                });
            }

            // Concurrent modification of same node ID on both branches
            (_, Some(ln), Some(rn)) => {
                let compatible_text =
                    ln.media_type.starts_with("text/") && rn.media_type.starts_with("text/");
                if compatible_text {
                    if let (
                        PayloadDescriptor::Inline { base64: lb },
                        PayloadDescriptor::Inline { base64: rb },
                    ) = (&ln.payload, &rn.payload)
                    {
                        let lt = String::from_utf8_lossy(&STANDARD.decode(lb).unwrap_or_default())
                            .into_owned();
                        let rt = String::from_utf8_lossy(&STANDARD.decode(rb).unwrap_or_default())
                            .into_owned();
                        // Deterministic canonical ordering so merge(L, R) == merge(R, L)
                        let (first, second) = if lt <= rt { (lt, rt) } else { (rt, lt) };
                        let combined = format!(
                            "<<<<<<< conflict-a\n{first}\n=======\n{second}\n>>>>>>> conflict-b"
                        );
                        let canonical_meta = if node_hash(ln) <= node_hash(rn) {
                            ln
                        } else {
                            rn
                        };
                        let mut merged = canonical_meta.clone();
                        merged.payload = PayloadDescriptor::Inline {
                            base64: STANDARD.encode(combined.as_bytes()),
                        };
                        merged_nodes.push(merged);
                        conflicts.push(MergeConflict::OverlappingTextEdit {
                            node_id: id.to_string(),
                            left_revision: left.revision.clone(),
                            right_revision: right.revision.clone(),
                        });
                        continue;
                    }
                }

                // Competing opaque bytes -> preserve BOTH alternatives deterministically!
                let (primary, alt) = if node_hash(ln) <= node_hash(rn) {
                    (ln, rn)
                } else {
                    (rn, ln)
                };
                merged_nodes.push(primary.clone());
                let mut alt_node = alt.clone();
                let alt_id = allocate_conflict_id(id, ".conflict-alt", &mut used_node_ids);
                alt_node.id.clone_from(&alt_id);
                merged_nodes.push(alt_node);
                conflicts.push(MergeConflict::CompetingOpaqueBytes {
                    node_id: id.to_string(),
                    left_revision: left.revision.clone(),
                    right_revision: right.revision.clone(),
                    preserved_alternative_node_id: alt_id,
                });
            }
        }
    }

    // True 3-way merge on edges whose endpoints survived:
    // - Deleted edges stay deleted (unless modified on the other side)
    // - Independent additions and contradictory edges are preserved deterministically
    let surviving_ids: BTreeSet<&str> = merged_nodes.iter().map(|n| n.id.as_str()).collect();
    let base_edges: BTreeMap<&str, &Edge> = base.edges.iter().map(|e| (e.id.as_str(), e)).collect();
    let left_edges: BTreeMap<&str, &Edge> = left.edges.iter().map(|e| (e.id.as_str(), e)).collect();
    let right_edges: BTreeMap<&str, &Edge> =
        right.edges.iter().map(|e| (e.id.as_str(), e)).collect();
    let mut all_edge_ids = BTreeSet::new();
    all_edge_ids.extend(base_edges.keys().copied());
    all_edge_ids.extend(left_edges.keys().copied());
    all_edge_ids.extend(right_edges.keys().copied());
    let mut used_edge_ids: BTreeSet<String> =
        all_edge_ids.iter().map(|s| (*s).to_string()).collect();

    let mut edge_map: BTreeMap<String, Edge> = BTreeMap::new();
    let mut push_edge_if_valid = |edge: Edge| {
        if surviving_ids.contains(edge.source.as_str())
            && surviving_ids.contains(edge.target.as_str())
        {
            edge_map.insert(edge.id.clone(), edge);
        }
    };

    for eid in all_edge_ids {
        let be = base_edges.get(eid).copied();
        let le = left_edges.get(eid).copied();
        let re = right_edges.get(eid).copied();
        match (be, le, re) {
            (_, Some(l), Some(r)) if l == r => push_edge_if_valid(l.clone()),
            (Some(b), Some(l), Some(r)) if l == b => push_edge_if_valid(r.clone()),
            (Some(b), Some(l), Some(r)) if r == b => push_edge_if_valid(l.clone()),
            // Clean deletion on one side, unchanged on the other -> stays deleted.
            (Some(b), None, Some(r)) if r == b => {}
            (Some(b), Some(l), None) if l == b => {}
            (Some(_) | None, None, None) => {}
            // Single-side addition or Update vs Delete -> preserve surviving edge.
            (Some(_) | None, None, Some(r)) => push_edge_if_valid(r.clone()),
            (Some(_) | None, Some(l), None) => push_edge_if_valid(l.clone()),
            // Competing edge edits -> preserve BOTH deterministically!
            (_, Some(l), Some(r)) => {
                let (primary, alt) = if edge_hash(l) <= edge_hash(r) {
                    (l, r)
                } else {
                    (r, l)
                };
                push_edge_if_valid(primary.clone());
                let mut alt_edge = alt.clone();
                alt_edge.id = allocate_conflict_id(eid, ".conflict-alt", &mut used_edge_ids);
                push_edge_if_valid(alt_edge);
            }
        }
    }

    let merged_extensions = merge_extensions(
        base.extensions.as_ref(),
        left.extensions.as_ref(),
        right.extensions.as_ref(),
    );

    let mut parents = vec![left.revision.clone(), right.revision.clone()];
    parents.sort();
    parents.dedup();

    let merged_manifest = Manifest {
        version: ctx_protocol::PROTOCOL_VERSION.to_string(),
        id: left.id.clone(),
        revision: Uuid::now_v7().hyphenated().to_string(),
        parents,
        required_features: None,
        nodes: merged_nodes,
        edges: edge_map.into_values().collect(),
        tombstones: if tombstones.is_empty() {
            None
        } else {
            Some(tombstones)
        },
        detached_sources: None,
        derived_representations: None,
        extensions: merged_extensions,
        extra: BTreeMap::new(),
    };
    merged_manifest.validate()?;

    Ok(MergeOutcome {
        merged_manifest,
        conflicts,
    })
}

fn node_hash(n: &Node) -> String {
    let raw = serde_json::to_vec(n).unwrap_or_default();
    hex::encode(Sha256::digest(&raw))
}

fn edge_hash(e: &Edge) -> String {
    let raw = serde_json::to_vec(e).unwrap_or_default();
    hex::encode(Sha256::digest(&raw))
}

fn allocate_conflict_id(base_id: &str, suffix: &str, used_ids: &mut BTreeSet<String>) -> String {
    const MAX_ID_LEN: usize = 128;
    let max_prefix = MAX_ID_LEN.saturating_sub(suffix.len());
    let prefix = truncate_ascii(base_id, max_prefix);
    let candidate = format!("{prefix}{suffix}");
    if used_ids.insert(candidate.clone()) {
        return candidate;
    }
    let mut counter = 2usize;
    loop {
        let numbered_suffix = format!("{suffix}-{counter}");
        let prefix = truncate_ascii(base_id, MAX_ID_LEN.saturating_sub(numbered_suffix.len()));
        let cand = format!("{prefix}{numbered_suffix}");
        if used_ids.insert(cand.clone()) {
            return cand;
        }
        counter += 1;
    }
}

fn truncate_ascii(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn merge_extensions(
    base: Option<&BTreeMap<String, serde_json::Value>>,
    left: Option<&BTreeMap<String, serde_json::Value>>,
    right: Option<&BTreeMap<String, serde_json::Value>>,
) -> Option<BTreeMap<String, serde_json::Value>> {
    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    if let Some(m) = base {
        all_keys.extend(m.keys().map(String::as_str));
    }
    if let Some(m) = left {
        all_keys.extend(m.keys().map(String::as_str));
    }
    if let Some(m) = right {
        all_keys.extend(m.keys().map(String::as_str));
    }
    if all_keys.is_empty() {
        return None;
    }

    let mut out = BTreeMap::new();
    for k in all_keys {
        let b = base.and_then(|m| m.get(k));
        let l = left.and_then(|m| m.get(k));
        let r = right.and_then(|m| m.get(k));
        match (b, l, r) {
            (_, Some(lv), Some(rv)) if lv == rv => {
                out.insert(k.to_string(), lv.clone());
            }
            (Some(bv), Some(lv), Some(rv)) if lv == bv => {
                out.insert(k.to_string(), rv.clone());
            }
            (Some(bv), Some(lv), Some(rv)) if rv == bv => {
                out.insert(k.to_string(), lv.clone());
            }
            (Some(bv), None, Some(rv)) if rv == bv => {}
            (Some(bv), Some(lv), None) if lv == bv => {}
            (Some(_) | None, None, None) => {}
            (Some(_) | None, None, Some(rv)) => {
                out.insert(k.to_string(), rv.clone());
            }
            (Some(_) | None, Some(lv), None) => {
                out.insert(k.to_string(), lv.clone());
            }
            (_, Some(lv), Some(rv)) => {
                let ls = serde_json::to_string(lv).unwrap_or_default();
                let rs = serde_json::to_string(rv).unwrap_or_default();
                let chosen = if ls <= rs { lv } else { rv };
                out.insert(k.to_string(), chosen.clone());
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Authenticated, causally ordered replica operation for order-independent convergence (Phase 11.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplicaOp {
    pub op_id: String,
    pub author_device_id: String,
    /// Lamport logical clock (never relies on wall clock alone for authority!).
    pub lamport: u64,
    pub kind: ReplicaOpKind,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ReplicaOpKind {
    PutNode { node: Node },
    DeleteNode { node_id: String },
    PutEdge { edge: Edge },
}

/// Order-independent convergent replica state with tombstone retention & compaction epoch.
#[derive(Debug, Clone, Default)]
pub struct ReplicaState {
    pub capsule_id: String,
    pub authorized_authors: BTreeSet<String>,
    pub applied_ops: BTreeMap<String, ReplicaOp>,
    pub compacted_before_lamport: u64,
    /// Permanent deletion tombstones (`node_id -> max delete lamport`) preventing resurrection!
    pub deleted_nodes: BTreeMap<String, u64>,
}

impl ReplicaState {
    pub fn new(capsule_id: impl Into<String>, authorized_authors: BTreeSet<String>) -> Self {
        Self {
            capsule_id: capsule_id.into(),
            authorized_authors,
            applied_ops: BTreeMap::new(),
            compacted_before_lamport: 0,
            deleted_nodes: BTreeMap::new(),
        }
    }

    /// Applies an incoming operation idempotently, validating author rights first.
    pub fn apply(&mut self, op: ReplicaOp) -> Result<bool, ProtocolError> {
        self.apply_with_peer_horizon(op, 0)
    }

    /// Applies an incoming synced operation, permitting compacted surviving winners from an
    /// already-compacted peer without tripping a false `ResyncRequired` deadlock while still
    /// rejecting stale uncompacted ops below `compacted_before_lamport`.
    pub fn apply_with_peer_horizon(
        &mut self,
        op: ReplicaOp,
        peer_compacted_horizon: u64,
    ) -> Result<bool, ProtocolError> {
        if !self.authorized_authors.contains(&op.author_device_id) {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                format!("unauthorized replica author '{}'", op.author_device_id),
            ));
        }
        if op.lamport < self.compacted_before_lamport {
            let is_compacted_winner = peer_compacted_horizon > op.lamport
                && matches!(
                    op.kind,
                    ReplicaOpKind::PutNode { .. } | ReplicaOpKind::PutEdge { .. }
                );
            if !is_compacted_winner {
                return Err(ProtocolError::new(
                    ErrorCode::ResyncRequired,
                    "incoming operation precedes compaction horizon; stale replica must rebootstrap",
                ));
            }
        }
        if self.applied_ops.contains_key(&op.op_id) {
            return Ok(false); // Duplicate delivery ignored idempotently.
        }
        if let ReplicaOpKind::DeleteNode { node_id } = &op.kind {
            let entry = self.deleted_nodes.entry(node_id.clone()).or_insert(0);
            *entry = (*entry).max(op.lamport);
        }
        self.applied_ops.insert(op.op_id.clone(), op);
        Ok(true)
    }

    /// Compacts operations up to `safe_lamport` after peer acknowledgment while retaining
    /// deletion tombstones so deleted nodes can NEVER resurrect!
    pub fn compact_up_to(&mut self, safe_lamport: u64) {
        self.compacted_before_lamport = self.compacted_before_lamport.max(safe_lamport);
        // Retain only the latest surviving PutNode/PutEdge ops + all deletion tombstones.
        let latest_materialized = self.materialize_nodes();
        self.applied_ops.retain(|_, op| {
            if op.lamport >= safe_lamport {
                return true;
            }
            match &op.kind {
                ReplicaOpKind::PutNode { node } => latest_materialized
                    .get(&node.id)
                    .is_some_and(|(winner_op_id, _)| winner_op_id == &op.op_id),
                ReplicaOpKind::DeleteNode { .. } => false, // Tracked in `deleted_nodes` tombstones!
                ReplicaOpKind::PutEdge { .. } => true,
            }
        });
    }

    /// Deterministically computes the visible node map (identical across all delivery orders!).
    pub fn materialize_nodes(&self) -> BTreeMap<String, (String, Node)> {
        // Order all ops strictly by deterministic total order `(lamport, op_id)`.
        let mut ordered: Vec<&ReplicaOp> = self.applied_ops.values().collect();
        ordered.sort_by(|a, b| (a.lamport, &a.op_id).cmp(&(b.lamport, &b.op_id)));

        let mut winners: BTreeMap<String, (u64, String, Node)> = BTreeMap::new();
        for op in ordered {
            if let ReplicaOpKind::PutNode { node } = &op.kind {
                // If deleted at >= this lamport (delete-wins tie-break), node stays deleted!
                if let Some(&del_ts) = self.deleted_nodes.get(&node.id) {
                    if del_ts >= op.lamport {
                        continue;
                    }
                }
                winners.insert(
                    node.id.clone(),
                    (op.lamport, op.op_id.clone(), node.clone()),
                );
            }
        }
        winners
            .into_iter()
            .map(|(k, (_, oid, n))| (k, (oid, n)))
            .collect()
    }
}
