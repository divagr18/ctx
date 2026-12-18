use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ctx_protocol::error::ErrorCode;
use ctx_protocol::manifest::{Edge, Manifest, Node, OriginRecord, PayloadDescriptor};
use ctx_replication::branch::{
    compare_revisions, merge_three_way, MergeConflict, ReplicaOp, ReplicaOpKind, ReplicaState,
};
use ctx_replication::sharing::{build_scoped_snapshot, LiveShareSpace};
use ctx_replication::sync::{
    build_sync_packet, compute_pairing_sas, receive_sync_packet, DeviceRegistry,
};

fn node(id: &str, media_type: &str, bytes: &[u8]) -> Node {
    Node {
        id: id.to_string(),
        media_type: media_type.to_string(),
        payload: PayloadDescriptor::Inline {
            base64: STANDARD.encode(bytes),
        },
        origin: OriginRecord {
            actor: "local:device".to_string(),
            observed_at: "2026-12-17T10:00:00Z".to_string(),
            authenticated: Some(true),
            capture_kind: None,
            imported_from: None,
            extra: BTreeMap::new(),
        },
        schema_uri: None,
        extensions: None,
        extra: BTreeMap::new(),
    }
}

fn manifest(id: &str, rev: &str, nodes: Vec<Node>, edges: Vec<Edge>) -> Manifest {
    Manifest {
        version: "1.0".to_string(),
        id: id.to_string(),
        revision: rev.to_string(),
        parents: Vec::new(),
        required_features: None,
        nodes,
        edges,
        tombstones: None,
        detached_sources: None,
        derived_representations: None,
        extensions: None,
        extra: BTreeMap::new(),
    }
}

#[test]
fn three_way_merge_handles_all_section_11_2_conflict_rules() {
    let cap = "01958d27-59d0-7000-8000-000000001000";
    let base = manifest(
        cap,
        "01958d27-59d0-7000-8000-000000001001",
        vec![
            node("opaque", "application/octet-stream", &[1, 2, 3]),
            node("del-vs-upd", "text/plain", b"original"),
            node("txt", "text/plain", b"base text"),
        ],
        vec![],
    );

    let left = manifest(
        cap,
        "01958d27-59d0-7000-8000-000000001002",
        vec![
            node("opaque", "application/octet-stream", &[9, 9, 9]),
            // del-vs-upd deleted in left!
            node("txt", "text/plain", b"left edit"),
            node("left-only", "text/plain", b"added left"),
        ],
        vec![],
    );

    let right = manifest(
        cap,
        "01958d27-59d0-7000-8000-000000001003",
        vec![
            node("opaque", "application/octet-stream", &[7, 7, 7]),
            node("del-vs-upd", "text/plain", b"updated right"),
            node("txt", "text/plain", b"right edit"),
            node("right-only", "text/plain", b"added right"),
        ],
        vec![],
    );

    let diff = compare_revisions(&base, &left);
    assert_eq!(diff.added_nodes, vec!["left-only"]);
    assert_eq!(diff.removed_nodes, vec!["del-vs-upd"]);

    let outcome = merge_three_way(&base, &left, &right).expect("merge");
    let ids: BTreeSet<&str> = outcome
        .merged_manifest
        .nodes
        .iter()
        .map(|n| n.id.as_str())
        .collect();

    // Independent additions preserved.
    assert!(ids.contains("left-only"));
    assert!(ids.contains("right-only"));
    // Competing opaque bytes preserved both alternatives.
    assert!(ids.contains("opaque"));
    assert!(ids.contains("opaque.conflict-alt"));
    // Delete vs update kept tombstone AND preserved recoverable conflicting work.
    assert!(outcome.merged_manifest.tombstones.is_some());
    assert!(ids.contains("del-vs-upd.conflict-recover"));
    // Conflicts reported explicitly.
    assert_eq!(outcome.conflicts.len(), 3);
    assert!(outcome
        .conflicts
        .iter()
        .any(|c| matches!(c, MergeConflict::CompetingOpaqueBytes { .. })));
    assert!(outcome
        .conflicts
        .iter()
        .any(|c| matches!(c, MergeConflict::DeleteVsUpdate { .. })));
    assert!(outcome
        .conflicts
        .iter()
        .any(|c| matches!(c, MergeConflict::OverlappingTextEdit { .. })));
}

#[test]
fn replica_convergence_compaction_non_resurrection_and_lan_sync_with_revocation() {
    let cap_id = "01958d27-59d0-7000-8000-000000002000";
    let authors = BTreeSet::from(["laptop-a".to_string(), "laptop-b".to_string()]);
    let mut rep_a = ReplicaState::new(cap_id, authors.clone());
    let mut rep_b = ReplicaState::new(cap_id, authors);

    let ops = vec![
        ReplicaOp {
            op_id: "op-1".into(),
            author_device_id: "laptop-a".into(),
            lamport: 1,
            kind: ReplicaOpKind::PutNode {
                node: node("n1", "text/plain", b"hello from A"),
            },
        },
        ReplicaOp {
            op_id: "op-2".into(),
            author_device_id: "laptop-b".into(),
            lamport: 2,
            kind: ReplicaOpKind::PutNode {
                node: node("n2", "text/plain", b"hello from B"),
            },
        },
        ReplicaOp {
            op_id: "op-3".into(),
            author_device_id: "laptop-a".into(),
            lamport: 3,
            kind: ReplicaOpKind::DeleteNode {
                node_id: "n1".into(),
            },
        },
    ];

    // Apply in forward order on A, reverse + duplicated order on B -> must converge identically!
    for op in &ops {
        rep_a.apply(op.clone()).expect("apply A");
    }
    for op in ops.iter().rev() {
        rep_b.apply(op.clone()).expect("apply B rev");
        rep_b.apply(op.clone()).expect("apply B dup");
    }
    assert_eq!(rep_a.materialize_nodes(), rep_b.materialize_nodes());
    assert!(
        !rep_a.materialize_nodes().contains_key("n1"),
        "deleted node must stay deleted"
    );

    // Unauthorized author rejected.
    let unauth = rep_a
        .apply(ReplicaOp {
            op_id: "op-evil".into(),
            author_device_id: "rogue-device".into(),
            lamport: 4,
            kind: ReplicaOpKind::PutNode {
                node: node("evil", "text/plain", b"pwn"),
            },
        })
        .expect_err("rogue device must be rejected");
    assert_eq!(unauth.code, ErrorCode::Forbidden);

    // Compact up to lamport 4 -> stale op at lamport 1 must fail with RESYNC_REQUIRED (no resurrection!).
    rep_a.compact_up_to(4);
    let stale_err = rep_a
        .apply(ReplicaOp {
            op_id: "op-stale-resurrect".into(),
            author_device_id: "laptop-b".into(),
            lamport: 1,
            kind: ReplicaOpKind::PutNode {
                node: node("n1", "text/plain", b"resurrected"),
            },
        })
        .expect_err("stale op below compaction horizon must request resync");
    assert_eq!(stale_err.code, ErrorCode::ResyncRequired);

    // Paired-device LAN sync + SAS verification + revocation.
    let shared_secret = [0x42u8; 32];
    assert_eq!(
        compute_pairing_sas("laptop-a", "laptop-b", &shared_secret),
        compute_pairing_sas("laptop-b", "laptop-a", &shared_secret)
    );

    let mut devices_a = DeviceRegistry::default();
    let mut devices_b = DeviceRegistry::default();
    let allowed = BTreeSet::from([cap_id.to_string()]);
    devices_a.enroll_paired_device("laptop-b", "Laptop B", shared_secret, allowed.clone());
    devices_b.enroll_paired_device("laptop-a", "Laptop A", shared_secret, allowed);

    // Laptop A adds a new op at lamport 5 and syncs encrypted packet to Laptop B.
    rep_a
        .apply(ReplicaOp {
            op_id: "op-5".into(),
            author_device_id: "laptop-a".into(),
            lamport: 5,
            kind: ReplicaOpKind::PutNode {
                node: node("n5", "text/plain", b"synced over LAN"),
            },
        })
        .expect("apply 5");

    let b_known: BTreeSet<String> = rep_b.applied_ops.keys().cloned().collect();
    let pkt = build_sync_packet(&devices_a, "laptop-b", "laptop-a", &rep_a, &b_known)
        .expect("build sync pkt");
    let applied = receive_sync_packet(&devices_b, &mut rep_b, &pkt).expect("receive sync pkt");
    assert_eq!(applied, 1);
    assert!(rep_b.materialize_nodes().contains_key("n5"));

    // Revoking Laptop B blocks future sync packets!
    devices_a.revoke_device("laptop-b");
    let rev_err = build_sync_packet(&devices_a, "laptop-b", "laptop-a", &rep_a, &b_known)
        .expect_err("revoked peer must not receive sync");
    assert_eq!(rev_err.code, ErrorCode::Unauthorized);
}

#[test]
fn scoped_snapshot_has_zero_withheld_leakage_and_live_share_is_isolated() {
    let private_manifest = manifest(
        "01958d27-59d0-7000-8000-000000003000",
        "01958d27-59d0-7000-8000-000000003002",
        vec![
            node("share-me", "text/plain", b"Public collaboration section"),
            node(
                "secret-salary-pdf",
                "application/pdf",
                b"WITHHELD_SALARY_DATA_888",
            ),
        ],
        vec![Edge {
            id: "e-secret".to_string(),
            source: "share-me".to_string(),
            relation: "links".to_string(),
            target: "secret-salary-pdf".to_string(),
            origin: None,
            extensions: None,
            extra: BTreeMap::new(),
        }],
    );

    let allowed = BTreeSet::from(["share-me".to_string()]);
    let snap = build_scoped_snapshot(&private_manifest, &allowed).expect("scoped snapshot");
    let serialized = snap.to_json_string().expect("serialize");

    // Byte-level inspection: ZERO leakage of withheld node ID, data, private capsule ID, or dangling edge!
    assert!(!serialized.contains("secret-salary-pdf"));
    assert!(!serialized.contains("WITHHELD_SALARY_DATA_888"));
    assert!(!serialized.contains("e-secret"));
    assert!(!serialized.contains(&private_manifest.id));
    assert!(snap.parents.is_empty());

    // Isolated LiveShareSpace validates peer write grants, previews promotion, and enforces revocation.
    let mut share = LiveShareSpace::publish_from_private(
        &private_manifest,
        &allowed,
        BTreeSet::from(["peer-bob".to_string()]),
    )
    .expect("publish live share");

    let denied = share
        .apply_peer_write("peer-eve", node("pwn", "text/plain", b"no"))
        .expect_err("ungranted peer must fail");
    assert_eq!(denied.code, ErrorCode::Forbidden);

    share
        .apply_peer_write("peer-bob", node("bob-note", "text/plain", b"Bob comment"))
        .expect("bob write");
    let preview = share.preview_promotion();
    assert!(preview.requires_owner_confirmation);
    assert!(preview.candidate_node_ids.contains(&"bob-note".to_string()));

    share.revoke_all();
    let after_revoke = share
        .apply_peer_write("peer-bob", node("late", "text/plain", b"too late"))
        .expect_err("revoked share must reject writes");
    assert_eq!(after_revoke.code, ErrorCode::PolicyBlocked);
}

#[test]
fn audit_regressions_3way_edge_deletion_commutativity_and_compacted_tombstone_sync() {
    let cap = "01958d27-59d0-7000-8000-000000004000";
    let long_id = "n".repeat(124);
    let edge_ab = Edge {
        id: "e-del".to_string(),
        source: "a".to_string(),
        relation: "refs".to_string(),
        target: "b".to_string(),
        origin: None,
        extensions: None,
        extra: BTreeMap::new(),
    };
    let base = manifest(
        cap,
        "01958d27-59d0-7000-8000-000000004001",
        vec![
            node("a", "text/plain", b"base"),
            node("b", "text/plain", b"b"),
            node(&long_id, "application/octet-stream", &[1]),
        ],
        vec![edge_ab.clone()],
    );
    let left = manifest(
        cap,
        "01958d27-59d0-7000-8000-000000004002",
        vec![
            node("a", "text/plain", b"left"),
            node("b", "text/plain", b"b"),
            node(&long_id, "application/octet-stream", &[2]),
        ],
        vec![], // Deleted edge_ab on left!
    );
    let right = manifest(
        cap,
        "01958d27-59d0-7000-8000-000000004003",
        vec![
            node("a", "text/plain", b"right"),
            node("b", "text/plain", b"b"),
            node(&long_id, "application/octet-stream", &[3]),
        ],
        vec![edge_ab], // Unchanged on right
    );

    let m_lr = merge_three_way(&base, &left, &right).expect("merge LR");
    let m_rl = merge_three_way(&base, &right, &left).expect("merge RL");
    // Deleted edge stays deleted (not resurrected!).
    assert!(m_lr.merged_manifest.edges.is_empty());
    assert!(m_rl.merged_manifest.edges.is_empty());
    // Commutative node payloads & metadata.
    assert_eq!(m_lr.merged_manifest.nodes, m_rl.merged_manifest.nodes);
    // Long node ID conflict stays <= 128 bytes and valid.
    assert!(m_lr.merged_manifest.nodes.iter().all(|n| n.id.len() <= 128));

    // Compacted deletion tombstone propagates over LAN sync so peer B converges!
    let authors = BTreeSet::from(["dev-a".to_string(), "dev-b".to_string()]);
    let mut a = ReplicaState::new(cap, authors.clone());
    let mut b = ReplicaState::new(cap, authors);
    let put_op = ReplicaOp {
        op_id: "op-put".into(),
        author_device_id: "dev-a".into(),
        lamport: 1,
        kind: ReplicaOpKind::PutNode {
            node: node("victim", "text/plain", b"will be deleted"),
        },
    };
    a.apply(put_op.clone()).unwrap();
    b.apply(put_op).unwrap();
    a.apply(ReplicaOp {
        op_id: "op-del".into(),
        author_device_id: "dev-a".into(),
        lamport: 2,
        kind: ReplicaOpKind::DeleteNode {
            node_id: "victim".into(),
        },
    })
    .unwrap();
    // Compact A BEFORE syncing to B -> DeleteNode op is removed from applied_ops, only in deleted_nodes!
    a.compact_up_to(3);

    let secret = [0x99u8; 32];
    let allowed = BTreeSet::from([cap.to_string()]);
    let mut reg_a = DeviceRegistry::default();
    let mut reg_b = DeviceRegistry::default();
    reg_a.enroll_paired_device("dev-b", "B", secret, allowed.clone());
    reg_b.enroll_paired_device("dev-a", "A", secret, allowed);

    let b_known: BTreeSet<String> = b.applied_ops.keys().cloned().collect();
    let pkt = build_sync_packet(&reg_a, "dev-b", "dev-a", &a, &b_known).expect("pkt");
    receive_sync_packet(&reg_b, &mut b, &pkt).expect("recv");
    assert!(
        !b.materialize_nodes().contains_key("victim"),
        "compacted deletion tombstone MUST propagate over LAN sync"
    );

    // Stale key_generation rejected after rotation!
    reg_b
        .rotate_device_key("dev-a", [0xAAu8; 32])
        .expect("rotate");
    let stale_key = receive_sync_packet(&reg_b, &mut b, &pkt)
        .expect_err("stale key generation must be rejected");
    assert_eq!(stale_key.code, ErrorCode::Unauthorized);
}
