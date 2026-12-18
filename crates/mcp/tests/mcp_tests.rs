use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{Duration, Utc};
use ctx_mcp::{validate_loopback_http_request, McpServer, MCP_PROTOCOL_VERSION};
use ctx_policy::{
    ClientSession, DisclosurePolicy, Grant, Operation, PolicyLayer, PrincipalKind, RevisionScope,
};
use ctx_protocol::manifest::{Node, OriginRecord, PayloadDescriptor};
use ctx_protocol::operations::CommitOperation;
use ctx_store::crypto::PassphraseKeyProtector;
use ctx_store::vault::{RetentionClass, VaultConfig, VaultStore};
use serde_json::json;
use tempfile::tempdir;

#[test]
fn mcp_readonly_agent_cannot_mutate_and_resource_subscriptions_emit_notifications() {
    let dir = tempdir().expect("tempdir");
    let prot = PassphraseKeyProtector::for_testing("mcp-pass");
    let store = VaultStore::open(dir.path(), &prot, VaultConfig::default()).expect("open");

    let cap = store
        .create_capsule(
            "owner",
            None,
            "local",
            Some("maple.river.slate"),
            vec![Node {
                id: "note-1".to_string(),
                media_type: "text/plain".to_string(),
                payload: PayloadDescriptor::Inline {
                    base64: STANDARD.encode(b"Project spec with AKIA1234567890ABCDEF"),
                },
                origin: OriginRecord {
                    actor: "local:owner".to_string(),
                    observed_at: "2026-12-17T10:00:00Z".to_string(),
                    authenticated: Some(true),
                    capture_kind: None,
                    imported_from: None,
                    extra: BTreeMap::new(),
                },
                schema_uri: None,
                extensions: None,
                extra: BTreeMap::new(),
            }],
            vec![],
            RetentionClass::Active,
        )
        .expect("create");

    let readonly_grant = Grant {
        grant_id: "g-ro".to_string(),
        client_id: "mcp-ro".to_string(),
        capsule_id: cap.id.clone(),
        allowed_operations: BTreeSet::from([
            Operation::List,
            Operation::Inspect,
            Operation::ReadPayload,
            Operation::Subscribe,
        ]),
        visible_nodes: None,
        hidden_nodes: BTreeSet::new(),
        revision_scope: RevisionScope::LiveHeadOnly,
        expires_at: Some(Utc::now() + Duration::hours(1)),
        origin_binding: None,
        disclosure: DisclosurePolicy {
            allow_external_export: false,
            require_masking: true,
            denied_media_types: BTreeSet::new(),
            max_payload_bytes: None,
        },
    };

    let session = ClientSession {
        client_id: "mcp-ro".to_string(),
        principal: PrincipalKind::McpHost,
        display_name: "ReadOnly Agent".to_string(),
        origin: None,
        peer_pid: None,
        peer_image: None,
    };

    let mut srv = McpServer::new(
        &store,
        session,
        vec![readonly_grant],
        PolicyLayer::default(),
        PolicyLayer::default(),
    );

    // 1. Handshake
    let init = srv.handle_jsonrpc(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}));
    assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

    // 2. Resource read applies redaction automatically!
    let res_read = srv.handle_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "resources/read",
        "params": { "uri": format!("ctx://local/id/{}", cap.id) }
    }));
    let md = res_read["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(!md.contains("AKIA1234567890ABCDEF"));

    // 3. Read-only agent CANNOT mutate via ctx_append!
    let mut_attempt = srv.handle_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "ctx_append",
            "arguments": { "capsuleId": cap.id, "text": "unauthorized mutation" }
        }
    }));
    assert_eq!(mut_attempt["error"]["data"]["ctxCode"], "FORBIDDEN");

    // 4. Subscribe to resource, commit externally, verify notifications/resources/updated emitted!
    let sub = srv.handle_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/subscribe",
        "params": { "uri": format!("ctx://local/id/{}", cap.id) }
    }));
    assert_eq!(sub["result"]["subscribed"], true);

    store
        .commit_revision(
            "owner",
            &cap.id,
            &cap.head_revision,
            "ext-upd-1",
            &[CommitOperation::UpsertNode {
                node: Node {
                    id: "note-2".to_string(),
                    media_type: "text/plain".to_string(),
                    payload: PayloadDescriptor::Inline {
                        base64: STANDARD.encode(b"Updated externally"),
                    },
                    origin: OriginRecord {
                        actor: "local:owner".to_string(),
                        observed_at: "2026-12-17T10:05:00Z".to_string(),
                        authenticated: Some(true),
                        capture_kind: None,
                        imported_from: None,
                        extra: BTreeMap::new(),
                    },
                    schema_uri: None,
                    extensions: None,
                    extra: BTreeMap::new(),
                },
            }],
        )
        .expect("external commit");

    let notifs = srv.drain_resource_notifications();
    assert_eq!(notifs.len(), 1);
    assert_eq!(notifs[0]["method"], "notifications/resources/updated");

    // 5. Loopback HTTP DNS-rebinding & CSRF protection tests.
    assert!(validate_loopback_http_request("127.0.0.1:4190", None, Some("tok"), "tok").is_ok());
    assert!(validate_loopback_http_request("evil.example:4190", None, Some("tok"), "tok").is_err());
    assert!(validate_loopback_http_request(
        "127.0.0.1:4190",
        Some("https://evil.example"),
        Some("tok"),
        "tok"
    )
    .is_err());
    assert!(validate_loopback_http_request("127.0.0.1:4190", None, Some("wrong"), "tok").is_err());

    // 6. Strict DNS-rebinding & userinfo host/origin checks + ReadPayload & require_masking enforcement.
    assert!(
        validate_loopback_http_request("localhost.evil.test:4190", None, Some("tok"), "tok")
            .is_err()
    );
    assert!(
        validate_loopback_http_request("127.0.0.1.evil.test:4190", None, Some("tok"), "tok")
            .is_err()
    );
    assert!(validate_loopback_http_request(
        "127.0.0.1:4190",
        Some("http://localhost.evil.test"),
        Some("tok"),
        "tok"
    )
    .is_err());
    assert!(validate_loopback_http_request(
        "127.0.0.1:4190",
        Some("http://localhost:8080@evil.test"),
        Some("tok"),
        "tok"
    )
    .is_err());
    assert!(validate_loopback_http_request(
        "[::1]:4190",
        Some("http://[::1]:3000"),
        Some("tok"),
        "tok"
    )
    .is_ok());

    // Raw ctx_read_payload MUST be blocked when grant requires masking!
    let raw_read = srv.handle_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "ctx_read_payload",
            "arguments": { "capsuleId": cap.id, "nodeId": "note-1" }
        }
    }));
    assert_eq!(raw_read["error"]["data"]["ctxCode"], "POLICY_BLOCKED");

    // Inspect-only grant MUST NOT read payloads via resources/read or ctx_project!
    let inspect_only_grant = Grant {
        grant_id: "g-insp".to_string(),
        client_id: "mcp-insp".to_string(),
        capsule_id: cap.id.clone(),
        allowed_operations: BTreeSet::from([Operation::Inspect]),
        visible_nodes: None,
        hidden_nodes: BTreeSet::new(),
        revision_scope: RevisionScope::LiveHeadOnly,
        expires_at: Some(Utc::now() + Duration::hours(1)),
        origin_binding: None,
        disclosure: DisclosurePolicy::default(),
    };
    let mut srv_insp = McpServer::new(
        &store,
        ClientSession {
            client_id: "mcp-insp".to_string(),
            principal: PrincipalKind::McpHost,
            display_name: "InspectOnly".to_string(),
            origin: None,
            peer_pid: None,
            peer_image: None,
        },
        vec![inspect_only_grant],
        PolicyLayer::default(),
        PolicyLayer::default(),
    );
    let denied_res = srv_insp.handle_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "resources/read",
        "params": { "uri": format!("ctx://local/id/{}", cap.id) }
    }));
    // Non-mutating unauthorized ReadPayload returns NOT_FOUND (anti-existence-oracle policy).
    assert_eq!(denied_res["error"]["data"]["ctxCode"], "NOT_FOUND");
}
