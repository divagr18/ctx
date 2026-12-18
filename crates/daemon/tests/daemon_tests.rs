#![cfg(windows)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{Duration as ChronoDuration, Utc};
use ctx_daemon::client::DaemonClient;
use ctx_daemon::framing::StreamFrame;
use ctx_daemon::server::start_windows_daemon;
use ctx_daemon::service::LocalAuthorityService;
use ctx_policy::{DisclosurePolicy, Grant, Operation, RevisionScope};
use ctx_protocol::error::ErrorCode;
use ctx_protocol::manifest::{Node, OriginRecord, PayloadDescriptor};
use ctx_protocol::operations::CommitOperation;
use ctx_store::crypto::PassphraseKeyProtector;
use ctx_store::vault::{VaultConfig, VaultStore};
use serde_json::json;
use tempfile::tempdir;
use uuid::Uuid;

fn test_pipe_name(label: &str) -> String {
    format!(r"\\.\pipe\ctx-test-{label}-{}", Uuid::now_v7().simple())
}

fn make_node(id: &str, media_type: &str, content: &[u8]) -> Node {
    Node {
        id: id.to_string(),
        media_type: media_type.to_string(),
        payload: PayloadDescriptor::Inline {
            base64: STANDARD.encode(content),
        },
        origin: OriginRecord {
            actor: "local:owner".to_string(),
            observed_at: Utc::now().to_rfc3339(),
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

#[tokio::test]
async fn two_clients_scopes_removed_filters_revocation_audit_and_path_rejection() {
    let dir = tempdir().expect("tempdir");
    let prot = PassphraseKeyProtector::for_testing("daemon-test-pass");
    let store =
        Arc::new(VaultStore::open(dir.path(), &prot, VaultConfig::default()).expect("open vault"));
    let service = Arc::new(LocalAuthorityService::new(Arc::clone(&store)));
    let (_owner_id, owner_token) = service
        .bootstrap_owner_session("Owner Tray UI")
        .expect("bootstrap owner");

    let pipe = test_pipe_name("authz");
    let handle = start_windows_daemon(&pipe, Arc::clone(&service)).expect("start daemon");

    let mut owner = DaemonClient::connect(&pipe, Duration::from_secs(3))
        .await
        .expect("connect owner");

    // 1. Version negotiation & unauthenticated rejection.
    let bad_hs = owner
        .call(
            "handshake",
            json!({ "protocolVersion": "9.9", "clientName": "bad" }),
        )
        .await
        .expect("rpc");
    assert!(!bad_hs.ok);
    assert_eq!(bad_hs.error.unwrap().code, ErrorCode::UnsupportedVersion);

    let ok_hs = owner
        .call(
            "handshake",
            json!({ "protocolVersion": "1.0", "clientName": "owner-ui" }),
        )
        .await
        .expect("rpc");
    assert!(ok_hs.ok);

    let unauth = owner.call("capsule.list", json!({})).await.expect("rpc");
    assert!(!unauth.ok);
    assert_eq!(unauth.error.unwrap().code, ErrorCode::Unauthorized);

    // Authenticate owner.
    let auth_resp = owner
        .call("auth.authenticate", json!({ "token": owner_token }))
        .await
        .expect("auth");
    assert!(auth_resp.ok);

    // 2. Owner creates capsule Rev 1 with secret draft + withheld PDF attachment, then commits Rev 2.
    let secret_payload = b"TOP_SECRET_SALARY_999";
    let create_resp = owner
        .call(
            "capsule.create",
            json!({
                "alias": "cedar.glass.orbit",
                "idempotencyKey": "c-1",
                "nodes": [
                    make_node("draft-note", "text/plain", b"Sensitive internal draft v1"),
                    make_node("secret-salary-table", "application/pdf", secret_payload)
                ],
                "edges": []
            }),
        )
        .await
        .expect("create");
    assert!(create_resp.ok, "create failed: {create_resp:?}");
    let cap_id = create_resp.result.as_ref().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let rev1 = create_resp.result.as_ref().unwrap()["headRevision"]
        .as_str()
        .unwrap()
        .to_string();

    let commit_r2 = owner
        .call(
            "capsule.commit",
            json!({
                "capsuleId": cap_id,
                "baseRevision": rev1,
                "idempotencyKey": "commit-r2",
                "operations": [
                    CommitOperation::UpsertNode {
                        node: make_node("public-note", "text/plain", b"Shareable summary v2")
                    }
                ]
            }),
        )
        .await
        .expect("commit r2");
    assert!(commit_r2.ok);
    let rev2 = commit_r2.result.as_ref().unwrap()["revision"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Reject arbitrary local filesystem path in payload.attach.
    let path_err = owner
        .call(
            "payload.attach",
            json!({
                "capsuleId": cap_id,
                "baseRevision": rev2,
                "idempotencyKey": "bad-path",
                "nodeId": "stolen",
                "mediaType": "text/plain",
                "path": "C:\\Windows\\win.ini"
            }),
        )
        .await
        .expect("rpc");
    assert!(!path_err.ok);
    assert_eq!(path_err.error.unwrap().code, ErrorCode::Forbidden);

    // 4. Enroll Client A (full read+write+history) and Client B (restricted MCP: pinned rev2, hidden attachment, read-only).
    let enroll_a = owner
        .call(
            "admin.enroll_client",
            json!({ "principal": "mcp_host", "displayName": "Trusted IDE A" }),
        )
        .await
        .expect("enroll A");
    let trusted_client_id = enroll_a.result.as_ref().unwrap()["clientId"]
        .as_str()
        .unwrap()
        .to_string();
    let token_a = enroll_a.result.as_ref().unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    let enroll_b = owner
        .call(
            "admin.enroll_client",
            json!({ "principal": "mcp_host", "displayName": "Restricted Agent B" }),
        )
        .await
        .expect("enroll B");
    let restricted_client_id = enroll_b.result.as_ref().unwrap()["clientId"]
        .as_str()
        .unwrap()
        .to_string();
    let token_b = enroll_b.result.as_ref().unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    let grant_a = Grant {
        grant_id: "grant-a".to_string(),
        client_id: trusted_client_id.clone(),
        capsule_id: cap_id.clone(),
        allowed_operations: BTreeSet::from([
            Operation::List,
            Operation::Inspect,
            Operation::InspectHistory,
            Operation::ReadPayload,
            Operation::Commit,
            Operation::Subscribe,
        ]),
        visible_nodes: None,
        hidden_nodes: BTreeSet::new(),
        revision_scope: RevisionScope::FullHistory,
        expires_at: Some(Utc::now() + ChronoDuration::hours(1)),
        origin_binding: None,
        disclosure: DisclosurePolicy::default(),
    };
    let grant_b = Grant {
        grant_id: "grant-b".to_string(),
        client_id: restricted_client_id.clone(),
        capsule_id: cap_id.clone(),
        allowed_operations: BTreeSet::from([
            Operation::List,
            Operation::Inspect,
            Operation::ReadPayload,
            Operation::Subscribe,
        ]),
        visible_nodes: Some(BTreeSet::from(["public-note".to_string()])),
        hidden_nodes: BTreeSet::from(["secret-salary-table".to_string()]),
        revision_scope: RevisionScope::PinnedRevision {
            revision_id: rev2.clone(),
        },
        expires_at: Some(Utc::now() + ChronoDuration::hours(1)),
        origin_binding: None,
        disclosure: DisclosurePolicy {
            allow_external_export: false,
            require_masking: true,
            denied_media_types: BTreeSet::from(["application/pdf".to_string()]),
            max_payload_bytes: Some(4096),
        },
    };
    assert!(
        owner
            .call("grant.issue", serde_json::to_value(&grant_a).unwrap())
            .await
            .unwrap()
            .ok
    );
    assert!(
        owner
            .call("grant.issue", serde_json::to_value(&grant_b).unwrap())
            .await
            .unwrap()
            .ok
    );

    // Connect Client A & Client B.
    let mut client_a = DaemonClient::connect(&pipe, Duration::from_secs(3))
        .await
        .expect("connect A");
    assert!(
        client_a
            .call("auth.authenticate", json!({ "token": token_a }))
            .await
            .unwrap()
            .ok
    );

    let mut client_b = DaemonClient::connect(&pipe, Duration::from_secs(3))
        .await
        .expect("connect B");
    assert!(
        client_b
            .call("auth.authenticate", json!({ "token": token_b }))
            .await
            .unwrap()
            .ok
    );

    // Client A inspects full capsule & reads withheld attachment + full history.
    let a_inspect = client_a
        .call("capsule.inspect", json!({ "capsuleId": cap_id }))
        .await
        .unwrap();
    assert!(a_inspect.ok);
    assert_eq!(
        a_inspect.result.unwrap()["nodes"].as_array().unwrap().len(),
        3
    );

    let a_hist = client_a
        .call("capsule.history", json!({ "capsuleId": cap_id }))
        .await
        .unwrap();
    assert!(a_hist.ok);
    assert_eq!(
        a_hist.result.unwrap()["revisions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Client B inspects WITHOUT any request filter (cannot widen access!).
    let b_inspect = client_b
        .call("capsule.inspect", json!({ "capsuleId": cap_id }))
        .await
        .unwrap();
    assert!(b_inspect.ok);
    let b_manifest = b_inspect.result.unwrap();
    let b_nodes = b_manifest["nodes"].as_array().unwrap();
    assert_eq!(b_nodes.len(), 1);
    assert_eq!(b_nodes[0]["id"], "public-note");
    assert!(
        b_manifest["parents"].as_array().unwrap().is_empty(),
        "pinned grant must not leak earlier parent revision IDs"
    );

    // Client B cannot read withheld attachment, earlier rev 1, history, or mutate!
    let b_secret_read = client_b
        .call(
            "payload.read",
            json!({ "capsuleId": cap_id, "nodeId": "secret-salary-table" }),
        )
        .await
        .unwrap();
    assert!(!b_secret_read.ok);
    assert_eq!(b_secret_read.error.unwrap().code, ErrorCode::NotFound);

    let b_rev1 = client_b
        .call(
            "capsule.inspect",
            json!({ "capsuleId": cap_id, "revision": rev1 }),
        )
        .await
        .unwrap();
    assert!(!b_rev1.ok);
    assert_eq!(b_rev1.error.unwrap().code, ErrorCode::NotFound);

    let b_hist = client_b
        .call("capsule.history", json!({ "capsuleId": cap_id }))
        .await
        .unwrap();
    assert!(!b_hist.ok);
    assert_eq!(b_hist.error.unwrap().code, ErrorCode::NotFound);

    let b_mutate = client_b
        .call(
            "capsule.commit",
            json!({
                "capsuleId": cap_id,
                "baseRevision": rev2,
                "idempotencyKey": "b-try-write",
                "operations": []
            }),
        )
        .await
        .unwrap();
    assert!(!b_mutate.ok);
    assert_eq!(b_mutate.error.unwrap().code, ErrorCode::Forbidden);

    // 5. Live subscription + concurrent grant revocation immediately terminates stream!
    let mut sub_b = DaemonClient::connect(&pipe, Duration::from_secs(3))
        .await
        .expect("connect sub B");
    assert!(
        sub_b
            .call("auth.authenticate", json!({ "token": token_b }))
            .await
            .unwrap()
            .ok
    );
    let sub_ack = sub_b
        .call(
            "events.subscribe",
            json!({ "capsuleId": cap_id, "cursor": 0 }),
        )
        .await
        .unwrap();
    assert!(sub_ack.ok);

    // Drain initial backlog events (created + rev2).
    let ev1 = sub_b
        .next_stream_frame(Duration::from_secs(2))
        .await
        .unwrap()
        .expect("ev1");
    assert!(matches!(ev1, StreamFrame::Event { .. }));
    let ev2 = sub_b
        .next_stream_frame(Duration::from_secs(2))
        .await
        .unwrap()
        .expect("ev2");
    assert!(matches!(ev2, StreamFrame::Event { .. }));

    // Client A commits Rev 3 -> sub_b receives live Event!
    let commit_r3 = client_a
        .call(
            "capsule.commit",
            json!({
                "capsuleId": cap_id,
                "baseRevision": rev2,
                "idempotencyKey": "commit-r3",
                "operations": [
                    CommitOperation::UpsertNode {
                        node: make_node("public-note", "text/plain", b"Updated summary v3")
                    }
                ]
            }),
        )
        .await
        .unwrap();
    assert!(commit_r3.ok);

    let live_ev = sub_b
        .next_stream_frame(Duration::from_secs(2))
        .await
        .unwrap()
        .expect("live event");
    assert!(matches!(
        live_ev,
        StreamFrame::Event {
            event_kind,
            ..
        } if event_kind == "capsule.revised"
    ));

    // Owner revokes grant-b concurrently -> sub_b receives StreamFrame::Revoked immediately!
    let rev_grant = owner
        .call("grant.revoke", json!({ "grantId": "grant-b" }))
        .await
        .unwrap();
    assert!(rev_grant.ok);

    let revoked_frame = sub_b
        .next_stream_frame(Duration::from_secs(2))
        .await
        .unwrap()
        .expect("revoked frame");
    assert!(matches!(revoked_frame, StreamFrame::Revoked { .. }));

    // Subsequent Client B inspect fails with NOT_FOUND.
    let b_after = client_b
        .call("capsule.inspect", json!({ "capsuleId": cap_id }))
        .await
        .unwrap();
    assert!(!b_after.ok);
    assert_eq!(b_after.error.unwrap().code, ErrorCode::NotFound);

    // 6. Revoking Client A session makes stale session fail with UNAUTHORIZED.
    assert!(
        owner
            .call(
                "admin.revoke_client",
                json!({ "clientId": trusted_client_id }),
            )
            .await
            .unwrap()
            .ok
    );
    let a_stale = client_a
        .call("capsule.inspect", json!({ "capsuleId": cap_id }))
        .await
        .unwrap();
    assert!(!a_stale.ok);
    assert_eq!(a_stale.error.unwrap().code, ErrorCode::Unauthorized);

    // 7. Verify minimal content-free audit log: ZERO content, tokens, paths, or URLs.
    let audit_json = serde_json::to_string(&service.audit_log().snapshot()).unwrap();
    assert!(!audit_json.contains("TOP_SECRET_SALARY_999"));
    assert!(!audit_json.contains("Sensitive internal draft"));
    assert!(!audit_json.contains(&owner_token));
    assert!(!audit_json.contains(&token_a));
    assert!(!audit_json.contains(&token_b));
    assert!(!audit_json.contains("win.ini"));
    assert!(!audit_json.contains("secret-salary-table"));

    handle.shutdown().await;
}

#[tokio::test]
async fn outbox_gap_resync_and_daemon_restart_reconnection() {
    let dir = tempdir().expect("tempdir");
    let prot = PassphraseKeyProtector::for_testing("restart-pass");
    let pipe = test_pipe_name("restart");

    let (owner_token, cap_id) = {
        let store = Arc::new(
            VaultStore::open(dir.path(), &prot, VaultConfig::default()).expect("open vault 1"),
        );
        let service = Arc::new(LocalAuthorityService::new(Arc::clone(&store)));
        let (_oid, token) = service
            .bootstrap_owner_session("Owner 1")
            .expect("bootstrap");
        let handle = start_windows_daemon(&pipe, Arc::clone(&service)).expect("start daemon 1");

        let mut cli = DaemonClient::connect(&pipe, Duration::from_secs(3))
            .await
            .expect("connect");
        assert!(
            cli.call("auth.authenticate", json!({ "token": token }))
                .await
                .unwrap()
                .ok
        );

        // Create 4 events so we can prune and trigger a real outbox gap.
        let c = cli
            .call(
                "capsule.create",
                json!({
                    "alias": "maple.quartz.river",
                    "nodes": [make_node("n1", "text/plain", b"persists across restart")],
                    "edges": []
                }),
            )
            .await
            .unwrap();
        assert!(c.ok);
        let cap_id = c.result.as_ref().unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let mut head = c.result.as_ref().unwrap()["headRevision"]
            .as_str()
            .unwrap()
            .to_string();

        for i in 1..=3 {
            let r = cli
                .call(
                    "capsule.commit",
                    json!({
                        "capsuleId": cap_id,
                        "baseRevision": head,
                        "idempotencyKey": format!("k-{i}"),
                        "operations": [
                            CommitOperation::UpsertNode {
                                node: make_node(&format!("n-{i}"), "text/plain", b"step")
                            }
                        ]
                    }),
                )
                .await
                .unwrap();
            assert!(r.ok);
            head = r.result.unwrap()["revision"].as_str().unwrap().to_string();
        }

        // Prune outbox keeping only last 1 event -> cursor 1 must trigger resyncRequired!
        store.prune_outbox(1).expect("prune outbox");

        let resume = cli
            .call("events.resume", json!({ "cursor": 1 }))
            .await
            .unwrap();
        assert!(resume.ok);
        assert_eq!(resume.result.unwrap()["resyncRequired"], true);

        // Live subscribe with stale cursor 1 also receives explicit StreamFrame::ResyncRequired.
        let sub_ack = cli
            .call("events.subscribe", json!({ "cursor": 1 }))
            .await
            .unwrap();
        assert!(sub_ack.ok);
        let gap_frame = cli
            .next_stream_frame(Duration::from_secs(2))
            .await
            .unwrap()
            .expect("resync frame");
        assert!(matches!(gap_frame, StreamFrame::ResyncRequired { .. }));

        // Shut down daemon 1 completely.
        handle.shutdown().await;
        (token, cap_id)
    };

    // Start fresh daemon 2 on the same vault directory and pipe name.
    let store2 = Arc::new(
        VaultStore::open(dir.path(), &prot, VaultConfig::default()).expect("open vault 2"),
    );
    let service2 = Arc::new(LocalAuthorityService::new(Arc::clone(&store2)));
    let handle2 = start_windows_daemon(&pipe, Arc::clone(&service2)).expect("start daemon 2");

    let mut reconnected = DaemonClient::connect(&pipe, Duration::from_secs(3))
        .await
        .expect("reconnect after restart");
    assert!(
        reconnected
            .call("auth.authenticate", json!({ "token": owner_token }))
            .await
            .unwrap()
            .ok
    );

    let resolved = reconnected
        .call(
            "capsule.resolve",
            json!({ "uri": "ctx://maple.quartz.river" }),
        )
        .await
        .unwrap();
    assert!(resolved.ok);
    assert_eq!(resolved.result.unwrap()["capsuleId"], cap_id);

    let payload = reconnected
        .call(
            "payload.read",
            json!({ "capsuleId": cap_id, "nodeId": "n1" }),
        )
        .await
        .unwrap();
    assert!(payload.ok);
    let decoded = STANDARD
        .decode(payload.result.unwrap()["base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded, b"persists across restart");

    handle2.shutdown().await;
}
