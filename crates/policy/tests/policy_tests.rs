use std::collections::{BTreeMap, BTreeSet};

use chrono::{Duration, Utc};
use ctx_policy::{
    evaluate_access, ClientSession, DisclosurePolicy, Grant, Operation, PolicyLayer, PrincipalKind,
    RequestMask, RevisionScope,
};
use ctx_protocol::error::ErrorCode;
use ctx_protocol::manifest::{Edge, Manifest, Node, OriginRecord, PayloadDescriptor};

fn sample_manifest() -> Manifest {
    let origin = OriginRecord {
        actor: "local:test".to_string(),
        observed_at: "2026-12-17T10:00:00Z".to_string(),
        authenticated: Some(true),
        capture_kind: None,
        imported_from: None,
        extra: BTreeMap::new(),
    };
    Manifest {
        version: "1.0".to_string(),
        id: "01958d27-59d0-7000-8000-000000000111".to_string(),
        revision: "01958d27-59d0-7000-8000-000000000222".to_string(),
        parents: vec!["01958d27-59d0-7000-8000-000000000100".to_string()],
        required_features: None,
        nodes: vec![
            Node {
                id: "public-note".to_string(),
                media_type: "text/plain".to_string(),
                payload: PayloadDescriptor::Inline {
                    base64: "SGVsbG8=".to_string(),
                },
                origin: origin.clone(),
                schema_uri: None,
                extensions: None,
                extra: BTreeMap::new(),
            },
            Node {
                id: "secret-pdf".to_string(),
                media_type: "application/pdf".to_string(),
                payload: PayloadDescriptor::Inline {
                    base64: "U0VDUkVU".to_string(),
                },
                origin,
                schema_uri: None,
                extensions: None,
                extra: BTreeMap::new(),
            },
        ],
        edges: vec![Edge {
            id: "e1".to_string(),
            source: "public-note".to_string(),
            relation: "references".to_string(),
            target: "secret-pdf".to_string(),
            origin: None,
            extensions: None,
            extra: BTreeMap::new(),
        }],
        tombstones: None,
        detached_sources: None,
        derived_representations: None,
        extensions: None,
        extra: BTreeMap::new(),
    }
}

#[test]
fn non_owner_is_default_deny_and_returns_not_found_without_oracle() {
    let mcp = ClientSession {
        client_id: "mcp-1".to_string(),
        principal: PrincipalKind::McpHost,
        display_name: "IDE MCP".to_string(),
        origin: None,
        peer_pid: Some(1234),
        peer_image: None,
    };

    let err = evaluate_access(
        &mcp,
        "01958d27-59d0-7000-8000-000000000111",
        Operation::Inspect,
        &[],
        &PolicyLayer::default(),
        &PolicyLayer::default(),
        &RequestMask::default(),
        Utc::now(),
    )
    .expect_err("default deny must reject");
    assert_eq!(err.code, ErrorCode::NotFound);
}

#[test]
fn removing_request_mask_cannot_widen_grant_and_withheld_nodes_are_filtered() {
    let cap_id = "01958d27-59d0-7000-8000-000000000111";
    let rev2 = "01958d27-59d0-7000-8000-000000000222";
    let rev1 = "01958d27-59d0-7000-8000-000000000100";

    let mcp = ClientSession {
        client_id: "mcp-1".to_string(),
        principal: PrincipalKind::McpHost,
        display_name: "IDE MCP".to_string(),
        origin: None,
        peer_pid: None,
        peer_image: None,
    };

    let grant = Grant {
        grant_id: "g1".to_string(),
        client_id: "mcp-1".to_string(),
        capsule_id: cap_id.to_string(),
        allowed_operations: BTreeSet::from([Operation::Inspect, Operation::ReadPayload]),
        visible_nodes: Some(BTreeSet::from(["public-note".to_string()])),
        hidden_nodes: BTreeSet::from(["secret-pdf".to_string()]),
        revision_scope: RevisionScope::PinnedRevision {
            revision_id: rev2.to_string(),
        },
        expires_at: Some(Utc::now() + Duration::minutes(10)),
        origin_binding: None,
        disclosure: DisclosurePolicy {
            allow_external_export: false,
            require_masking: true,
            denied_media_types: BTreeSet::new(),
            max_payload_bytes: Some(1024),
        },
    };

    // Request asks for BOTH public-note and secret-pdf and require_masking=false (attempting to widen).
    let attempt_widen = RequestMask {
        node_ids: Some(BTreeSet::from([
            "public-note".to_string(),
            "secret-pdf".to_string(),
        ])),
        require_masking: false,
        max_payload_bytes: Some(999_999),
    };

    let eff = evaluate_access(
        &mcp,
        cap_id,
        Operation::Inspect,
        &[grant.clone()],
        &PolicyLayer::default(),
        &PolicyLayer::default(),
        &attempt_widen,
        Utc::now(),
    )
    .expect("inspect allowed");

    // Masking stays true, byte limit stays 1024, secret-pdf stays invisible.
    assert!(eff.disclosure.require_masking);
    assert_eq!(eff.disclosure.max_payload_bytes, Some(1024));
    assert!(eff.is_node_visible("public-note", "text/plain"));
    assert!(!eff.is_node_visible("secret-pdf", "application/pdf"));

    // Filtered manifest strips secret-pdf, dangling edge e1, and earlier parent revision IDs!
    let filtered = eff.filter_manifest(&sample_manifest());
    assert_eq!(filtered.nodes.len(), 1);
    assert_eq!(filtered.nodes[0].id, "public-note");
    assert!(filtered.edges.is_empty());
    assert!(filtered.parents.is_empty());

    // Earlier revision 1 is hidden with NOT_FOUND.
    let rev_err = eff
        .authorize_revision(Some(rev1), rev2)
        .expect_err("earlier revision must be hidden");
    assert_eq!(rev_err.code, ErrorCode::NotFound);

    // Even if request passes empty RequestMask (removing all request filters), access cannot widen.
    let no_mask_eff = evaluate_access(
        &mcp,
        cap_id,
        Operation::Inspect,
        &[grant],
        &PolicyLayer::default(),
        &PolicyLayer::default(),
        &RequestMask::default(),
        Utc::now(),
    )
    .expect("inspect allowed");
    assert!(!no_mask_eff.is_node_visible("secret-pdf", "application/pdf"));
    assert!(no_mask_eff.disclosure.require_masking);
}

#[test]
fn browser_origin_binding_and_expired_grants_enforced() {
    let cap_id = "01958d27-59d0-7000-8000-000000000111";
    let grant = Grant {
        grant_id: "g-browser".to_string(),
        client_id: "ext-1".to_string(),
        capsule_id: cap_id.to_string(),
        allowed_operations: BTreeSet::from([Operation::Inspect]),
        visible_nodes: None,
        hidden_nodes: BTreeSet::new(),
        revision_scope: RevisionScope::LiveHeadOnly,
        expires_at: Some(Utc::now() + Duration::minutes(5)),
        origin_binding: Some("https://docs.example.test".to_string()),
        disclosure: DisclosurePolicy::default(),
    };

    let wrong_origin = ClientSession {
        client_id: "ext-1".to_string(),
        principal: PrincipalKind::BrowserPage,
        display_name: "Chromium".to_string(),
        origin: Some("https://evil.example.test".to_string()),
        peer_pid: None,
        peer_image: None,
    };
    let err = evaluate_access(
        &wrong_origin,
        cap_id,
        Operation::Inspect,
        &[grant.clone()],
        &PolicyLayer::default(),
        &PolicyLayer::default(),
        &RequestMask::default(),
        Utc::now(),
    )
    .expect_err("wrong origin rejected");
    assert_eq!(err.code, ErrorCode::NotFound);

    let right_origin = ClientSession {
        origin: Some("https://docs.example.test".to_string()),
        ..wrong_origin
    };
    assert!(evaluate_access(
        &right_origin,
        cap_id,
        Operation::Inspect,
        &[grant.clone()],
        &PolicyLayer::default(),
        &PolicyLayer::default(),
        &RequestMask::default(),
        Utc::now(),
    )
    .is_ok());

    // After expiry, grant fails.
    let exp_err = evaluate_access(
        &right_origin,
        cap_id,
        Operation::Inspect,
        &[grant],
        &PolicyLayer::default(),
        &PolicyLayer::default(),
        &RequestMask::default(),
        Utc::now() + Duration::minutes(6),
    )
    .expect_err("expired grant rejected");
    assert_eq!(exp_err.code, ErrorCode::NotFound);
}

#[test]
fn enterprise_managed_policy_fail_closed_last_valid_retention_and_fleet_blocks() {
    use ctx_policy::enterprise::{ManagedPolicyManager, RelayMode};

    let mut mgr = ManagedPolicyManager::new_unestablished();
    assert!(!mgr.is_established());
    // Fail-closed before policy established: blocks public relay and unapproved destinations.
    assert_eq!(
        mgr.authorize_relay(true).unwrap_err().code,
        ErrorCode::PolicyBlocked
    );
    assert_eq!(
        mgr.authorize_destination("web:random.example")
            .unwrap_err()
            .code,
        ErrorCode::PolicyBlocked
    );

    // Apply valid enterprise fleet policy: self-hosted relay only, approved internal editor.
    let fleet_json = r#"{
      "schemaVersion": "1.0",
      "policyId": "corp-fleet-2026-v1",
      "relayMode": "self_hosted_only",
      "approvedDestinations": ["editor:corp-vscode", "relay:ctx.corp.internal"],
      "requireMandatoryMasks": true,
      "deniedMediaTypes": ["application/x-msdownload"],
      "captureExclusions": ["1password.exe", "keepass.exe"],
      "permittedExtensions": ["ctx-official-ext"],
      "allowDeviceEnrollment": true,
      "auditRetentionDays": 180
    }"#;
    mgr.apply_update_json(fleet_json)
        .expect("valid policy applies");
    assert!(mgr.is_established());
    assert_eq!(mgr.effective().relay_mode, RelayMode::SelfHostedOnly);
    assert!(mgr.authorize_relay(false).is_ok()); // self-hosted OK
    assert_eq!(
        mgr.authorize_relay(true).unwrap_err().code,
        ErrorCode::PolicyBlocked
    ); // public relay BLOCKED
    assert!(mgr.authorize_destination("editor:corp-vscode").is_ok());
    assert_eq!(
        mgr.authorize_destination("web:unapproved.ai")
            .unwrap_err()
            .code,
        ErrorCode::PolicyBlocked
    );

    // Invalid policy update MUST be rejected while retaining last valid policy!
    let bad = mgr.apply_update_json(r#"{"schemaVersion":"99.0","policyId":"bad"}"#);
    assert!(bad.is_err());
    assert_eq!(mgr.effective().policy_id, "corp-fleet-2026-v1");
    assert!(mgr.authorize_destination("editor:corp-vscode").is_ok());
}
