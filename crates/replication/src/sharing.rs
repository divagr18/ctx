//! Scoped snapshot builder & dedicated live-sharing graph isolation (RFC-CTX-001 Phase 13.1 & 13.3).

use std::collections::{BTreeMap, BTreeSet};

use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Manifest, Node};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Constructs a clean, self-contained scoped snapshot manifest (Phase 13.1) containing ONLY
/// explicitly allowed nodes and edges.
///
/// Rewrites to fresh snapshot IDs, drops dangling edges, strips history (`parents`),
/// tombstones, detached sources, derived refs to excluded nodes, and private metadata.
pub fn build_scoped_snapshot(
    source: &Manifest,
    allowed_node_ids: &BTreeSet<String>,
) -> Result<Manifest, ProtocolError> {
    let mut nodes: Vec<Node> = source
        .nodes
        .iter()
        .filter(|n| allowed_node_ids.contains(&n.id))
        .cloned()
        .collect();

    // Scrub private/local origin fields, extensions, and extra metadata so local device
    // paths, internal actors, or private profile metadata never leak in scoped snapshots.
    for node in &mut nodes {
        node.origin.authenticated = Some(false);
        node.origin.imported_from = None;
        node.origin.actor = "shared:snapshot".to_string();
        node.origin.extra.clear();
        node.extensions = None;
        node.extra.clear();
    }

    let kept: BTreeSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    let mut edges: Vec<_> = source
        .edges
        .iter()
        .filter(|e| kept.contains(e.source.as_str()) && kept.contains(e.target.as_str()))
        .cloned()
        .collect();
    for edge in &mut edges {
        edge.origin = None;
        edge.extensions = None;
        edge.extra.clear();
    }

    let snapshot = Manifest {
        version: ctx_protocol::PROTOCOL_VERSION.to_string(),
        id: Uuid::now_v7().hyphenated().to_string(),
        revision: Uuid::now_v7().hyphenated().to_string(),
        parents: Vec::new(), // History stripped!
        required_features: None,
        nodes,
        edges,
        tombstones: None,       // Deletion history stripped!
        detached_sources: None, // Private source URLs stripped!
        derived_representations: None,
        extensions: None,
        extra: BTreeMap::new(),
    };
    snapshot.validate()?;
    Ok(snapshot)
}

/// Dedicated live-sharing graph strictly isolated from the owner's private capsule (Phase 13.3).
/// Never transmits a private replica log with a visual filter!
#[derive(Debug, Clone)]
pub struct LiveShareSpace {
    pub share_id: String,
    pub source_private_capsule_id: String,
    pub shared_manifest: Manifest,
    pub peer_write_grants: BTreeSet<String>,
    pub active: bool,
}

/// Preview shown to the owner before promoting peer edits back into their private graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PromotionPreview {
    pub share_id: String,
    pub candidate_node_ids: Vec<String>,
    pub requires_owner_confirmation: bool,
}

impl LiveShareSpace {
    /// Creates a new isolated live-sharing graph containing ONLY publishable nodes.
    pub fn publish_from_private(
        private_manifest: &Manifest,
        publishable_node_ids: &BTreeSet<String>,
        writable_peers: BTreeSet<String>,
    ) -> Result<Self, ProtocolError> {
        let shared_manifest = build_scoped_snapshot(private_manifest, publishable_node_ids)?;
        Ok(Self {
            share_id: format!("share-{}", Uuid::now_v7().simple()),
            source_private_capsule_id: private_manifest.id.clone(),
            shared_manifest,
            peer_write_grants: writable_peers,
            active: true,
        })
    }

    /// Accepts an incoming peer node write ONLY if the share is active and the peer holds a write grant.
    pub fn apply_peer_write(&mut self, peer_id: &str, mut node: Node) -> Result<(), ProtocolError> {
        if !self.active {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "live share has been revoked/closed",
            ));
        }
        if !self.peer_write_grants.contains(peer_id) {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                "peer does not hold write permission on this live share",
            ));
        }
        node.origin.authenticated = Some(false);
        node.origin.actor = format!("peer:{peer_id}");
        let mut candidate = self.shared_manifest.clone();
        if let Some(pos) = candidate.nodes.iter().position(|n| n.id == node.id) {
            candidate.nodes[pos] = node;
        } else {
            candidate.nodes.push(node);
        }
        candidate.parents = vec![candidate.revision.clone()];
        candidate.revision = Uuid::now_v7().hyphenated().to_string();
        candidate.validate()?;
        self.shared_manifest = candidate;
        Ok(())
    }

    /// Generates an owner promotion preview before merging peer changes back to the private capsule.
    pub fn preview_promotion(&self) -> PromotionPreview {
        PromotionPreview {
            share_id: self.share_id.clone(),
            candidate_node_ids: self
                .shared_manifest
                .nodes
                .iter()
                .map(|n| n.id.clone())
                .collect(),
            requires_owner_confirmation: true,
        }
    }

    /// Stops live sharing immediately on policy change or revocation.
    pub fn revoke_all(&mut self) {
        self.active = false;
        self.peer_write_grants.clear();
    }
}
