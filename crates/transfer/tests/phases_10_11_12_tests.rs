#![allow(clippy::similar_names)]

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use ctx_protocol::error::ErrorCode;
use ctx_protocol::manifest::{CaptureKind, Node, OriginRecord, PayloadDescriptor};
use ctx_store::crypto::PassphraseKeyProtector;
use ctx_store::vault::{ReadActivity, RetentionClass, VaultConfig, VaultStore};
use ctx_transfer::async_pickup::{
    download_pickup_link, revoke_pickup_link, stat_pickup_link, upload_pickup_link,
    PickupCapability, PickupUploadOptions,
};
use ctx_transfer::codes::{PublicSlot, ShareCode};
use ctx_transfer::handoff::{
    evaluate_scanned_qr, notification_for_event, QrInvitation, QrScanOutcome, TrustedServiceProfile,
};
use ctx_transfer::live_collab::{
    LiveCollabOwner, LiveCollabPeer, LivePeerRole, PeerDeviceIdentity,
};
use ctx_transfer::server::{start_share_server, ShareServerConfig};
use ctx_transfer::session::TransferEvent;
use sha2::{Digest, Sha256};
use tempfile::tempdir;

fn open_test_vault(dir: &std::path::Path, pass: &str) -> VaultStore {
    let protector = PassphraseKeyProtector::for_testing(pass);
    VaultStore::open(dir, &protector, VaultConfig::default()).expect("open test vault")
}

fn make_node(id: &str, media_type: &str, bytes: &[u8]) -> Node {
    Node {
        id: id.to_string(),
        media_type: media_type.to_string(),
        payload: PayloadDescriptor::Inline {
            base64: STANDARD.encode(bytes),
        },
        origin: OriginRecord {
            actor: "local:owner".to_string(),
            observed_at: Utc::now().to_rfc3339(),
            authenticated: Some(true),
            capture_kind: Some(CaptureKind::Verbatim),
            imported_from: None,
            extra: BTreeMap::new(),
        },
        schema_uri: None,
        extensions: None,
        extra: BTreeMap::new(),
    }
}

#[tokio::test]
async fn phase10_async_pickup_link_upload_nonconsuming_preview_download_burn_revoke_and_storage_audit(
) {
    let tmp = tempdir().unwrap();
    let vault_a = open_test_vault(&tmp.path().join("vault-a"), "p1");
    let vault_b = open_test_vault(&tmp.path().join("vault-b"), "p2");

    let canary_secret = "CANARY_ASYNC_LINK_PAYLOAD_778899";
    let bin_bytes: Vec<u8> = (0..10_240u32)
        .map(|i| ((i * 29 + 11) % 251) as u8)
        .collect();
    let expected_bin_sha = hex::encode(Sha256::digest(&bin_bytes));

    let cap = vault_a
        .create_capsule(
            "local:alice",
            None,
            "local",
            Some("maple.cloud.frost"),
            vec![
                make_node("note-1", "text/plain", canary_secret.as_bytes()),
                make_node("payload.bin", "application/octet-stream", &bin_bytes),
            ],
            Vec::new(),
            RetentionClass::Active,
        )
        .unwrap();

    let server = start_share_server("127.0.0.1:0", ShareServerConfig::default())
        .await
        .unwrap();
    let ws_url = server.ws_url();

    // 1. Upload offline pickup link (max_downloads = 1) and exit sender completely.
    let created = upload_pickup_link(
        &vault_a,
        &cap.id,
        &cap.head_revision,
        PickupUploadOptions {
            rendezvous_url: ws_url.clone(),
            ttl_secs: 3600,
            max_downloads: 1,
            ..PickupUploadOptions::default()
        },
    )
    .await
    .expect("upload pickup link");

    assert!(created.link_uri.starts_with("ctxlink://v1/"));
    let parsed_cap = PickupCapability::parse(&created.link_uri).unwrap();
    assert!(!format!("{parsed_cap:?}").contains(&created.link_uri));

    // 2. Audit server ciphertext storage: zero plaintext, zero alias, zero key fragment stored!
    let (entries, raw_store) = server.audit_pickup_storage();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].committed);
    assert_eq!(entries[0].remaining_downloads, 1);
    assert!(!raw_store.contains(canary_secret));
    assert!(!raw_store.contains("maple.cloud.frost"));
    assert!(!raw_store.contains("payload.bin"));

    // 3. Non-consuming preview (link preview bots or consent checks MUST NOT burn download count).
    let prev1 = stat_pickup_link(&ws_url, &parsed_cap).await.unwrap();
    let prev2 = stat_pickup_link(&ws_url, &parsed_cap).await.unwrap();
    assert_eq!(prev1.remaining_downloads, 1);
    assert_eq!(prev2.remaining_downloads, 1);
    assert_eq!(prev1.header.item_count, 2);

    // Declining download does NOT consume remaining_downloads.
    let declined = download_pickup_link(&vault_b, &ws_url, &parsed_cap, 16 * 1024 * 1024, |_| {
        Ok(false)
    })
    .await
    .unwrap();
    assert!(declined.is_none());
    assert_eq!(
        stat_pickup_link(&ws_url, &parsed_cap)
            .await
            .unwrap()
            .remaining_downloads,
        1
    );

    // 4. Tampered fragment key fails decryption cleanly.
    let mut bad_uri = created.link_uri.clone();
    let idx = bad_uri.find("#k=").unwrap();
    let flip = if bad_uri.as_bytes()[idx + 3] == b'A' {
        "B"
    } else {
        "A"
    };
    bad_uri.replace_range(idx + 3..idx + 4, flip);
    let bad_cap = PickupCapability::parse(&bad_uri).unwrap();
    assert_eq!(
        stat_pickup_link(&ws_url, &bad_cap).await.unwrap_err().code,
        ErrorCode::IntegrityMismatch
    );

    // 5. Accepted download recovers exact snapshot + binary + durable receipt, then burns link.
    let done = download_pickup_link(&vault_b, &ws_url, &parsed_cap, 16 * 1024 * 1024, |_| {
        Ok(true)
    })
    .await
    .unwrap()
    .expect("downloaded");
    assert_eq!(done.item_count, 2);
    assert_eq!(done.remaining_downloads, 0);
    assert!(!done.already_imported);
    assert!(vault_b
        .get_transfer_receipt(&done.transfer_id)
        .unwrap()
        .is_some());

    let manifest = vault_b
        .inspect_capsule(&done.capsule.id, None, ReadActivity::User)
        .unwrap();
    let got_bin = vault_b
        .read_payload(&done.capsule.id, &manifest.revision, "payload.bin")
        .unwrap();
    assert_eq!(hex::encode(Sha256::digest(&got_bin)), expected_bin_sha);

    // Burned link cannot be downloaded again.
    assert_eq!(
        stat_pickup_link(&ws_url, &parsed_cap)
            .await
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    // 6. Explicit owner revocation deletes ciphertext immediately (wrong revoke token rejected).
    let created2 = upload_pickup_link(
        &vault_a,
        &cap.id,
        &cap.head_revision,
        PickupUploadOptions {
            rendezvous_url: ws_url.clone(),
            ttl_secs: 3600,
            max_downloads: 5,
            ..PickupUploadOptions::default()
        },
    )
    .await
    .unwrap();
    let cap2 = PickupCapability::parse(&created2.link_uri).unwrap();
    assert_eq!(
        revoke_pickup_link(&ws_url, &created2.pickup_id, "wrong-revoke-token")
            .await
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    revoke_pickup_link(&ws_url, &created2.pickup_id, &created2.revoke_token)
        .await
        .expect("revoke succeeded");
    assert_eq!(
        stat_pickup_link(&ws_url, &cap2).await.unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(server.stats().active_pickups, 0);

    server.shutdown();
}

#[test]
fn phase11_qr_handoff_trusted_profiles_and_secret_free_notifications() {
    let slot = PublicSlot::from_u16(42).unwrap();
    let code = ShareCode::generate_for_slot(slot);
    let secret_words = code.secret().words();

    let qr = QrInvitation::for_live("corp-relay", "wss://share.corp.example", &code).unwrap();
    let encoded = qr.encode();
    assert!(encoded.starts_with("ctx-qr:v1|live|corp-relay|wss://share.corp.example|"));

    // Debug output MUST redact invitation secrets.
    let dbg = format!("{qr:?}");
    for sw in secret_words {
        assert!(!dbg.contains(sw), "QrInvitation Debug leaked {sw}: {dbg}");
    }

    let trusted = vec![TrustedServiceProfile {
        service_id: "corp-relay".to_string(),
        endpoint: "wss://share.corp.example".to_string(),
    }];

    let ok_scan = evaluate_scanned_qr(&encoded, &trusted).unwrap();
    assert!(matches!(
        ok_scan,
        QrScanOutcome::TrustedReady {
            manual_fallback_available: true,
            ..
        }
    ));

    // Unfamiliar endpoint MUST require explicit confirmation.
    let untrusted_scan = evaluate_scanned_qr(&encoded, &[]).unwrap();
    assert!(matches!(
        untrusted_scan,
        QrScanOutcome::RequiresEndpointConfirmation { .. }
    ));

    // OS notification formatting MUST NEVER leak the 4-word code or secrets!
    let ev = TransferEvent::CodeReady {
        code: code.expose_display(),
        expires_in_secs: 600,
    };
    let notif = notification_for_event(&ev);
    assert!(!notif.body.contains(&code.expose_display()));
    for sw in secret_words {
        assert!(!notif.body.contains(sw), "notification leaked {sw}");
    }
}

#[tokio::test]
async fn phase12_live_collab_isolation_readonly_enforcement_multiwriter_conflict_revocation_and_promotion(
) {
    let tmp = tempdir().unwrap();
    let vault_owner = open_test_vault(&tmp.path().join("vault-owner"), "owner-pass");

    let cap = vault_owner
        .create_capsule(
            "local:owner",
            None,
            "local",
            Some("cedar.glass.orbit"),
            vec![
                make_node("public-spec", "text/plain", b"Shared architecture spec v1"),
                make_node("private-diary", "text/plain", b"PRIVATE_OWNER_ONLY_SECRET"),
            ],
            Vec::new(),
            RetentionClass::Active,
        )
        .unwrap();

    let server = start_share_server("127.0.0.1:0", ShareServerConfig::default())
        .await
        .unwrap();
    let ws_url = server.ws_url();

    // 1. Open isolated live collaboration room publishing ONLY `public-spec`.
    let owner_dev = PeerDeviceIdentity::generate("Owner PC");
    let reader_dev = PeerDeviceIdentity::generate("Reader Laptop");
    let writer_dev = PeerDeviceIdentity::generate("Writer Laptop");

    let mut owner = LiveCollabOwner::create_from_vault(
        &vault_owner,
        &cap.id,
        &BTreeSet::from(["public-spec".to_string()]),
        owner_dev,
        &ws_url,
    )
    .await
    .expect("open live room");

    let reader_creds = owner
        .enroll_peer(&reader_dev, LivePeerRole::ReadOnly)
        .await
        .unwrap();
    let writer_creds = owner
        .enroll_peer(&writer_dev, LivePeerRole::Writer)
        .await
        .unwrap();

    let mut reader = LiveCollabPeer::new(reader_creds);
    let mut writer = LiveCollabPeer::new(writer_creds);

    // 2. Reader sees ONLY `public-spec` (zero private history / private-diary leakage!) and CANNOT write.
    let r_frames = reader.pull().await.unwrap();
    assert_eq!(r_frames.len(), 1);
    let r_manifest = reader.latest_manifest.as_ref().unwrap();
    assert_eq!(r_manifest.nodes.len(), 1);
    assert_eq!(r_manifest.nodes[0].id, "public-spec");
    assert!(r_manifest.parents.is_empty());

    let denied_write = reader
        .push_node(make_node("ro-illegal", "text/plain", b"should fail"))
        .await
        .unwrap_err();
    assert_eq!(denied_write.code, ErrorCode::Unauthorized);

    // 3. Authorized writer pulls, pushes a new node AND modifies `public-spec` (conflict recorded!).
    let _ = writer.pull().await.unwrap();
    writer
        .push_node(make_node(
            "peer-contrib",
            "text/plain",
            b"Writer benchmark notes",
        ))
        .await
        .unwrap();
    writer
        .push_node(make_node(
            "public-spec",
            "text/plain",
            b"Shared architecture spec v2",
        ))
        .await
        .unwrap();

    let applied = owner.pull_updates().await.unwrap();
    assert_eq!(applied, 2);
    assert_eq!(owner.conflicts.len(), 1);
    assert_eq!(owner.conflicts[0].node_id, "public-spec");

    // 4. Revoke writer -> epoch increments (1 -> 2), room key rotates, returning writer is BLOCKED!
    let new_epoch = owner.revoke_peer(&writer_dev.device_id).await.unwrap();
    assert_eq!(new_epoch, 2);
    assert_eq!(writer.pull().await.unwrap_err().code, ErrorCode::Forbidden);
    assert_eq!(
        writer
            .push_node(make_node("revoked-attempt", "text/plain", b"blocked"))
            .await
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );
    assert_eq!(
        owner.refresh_peer_key(&mut writer.creds).unwrap_err().code,
        ErrorCode::Forbidden
    );

    // Remaining authorized reader refreshes key and pulls epoch 2 cleanly!
    owner.refresh_peer_key(&mut reader.creds).unwrap();
    let r_epoch2 = reader.pull().await.unwrap();
    assert!(!r_epoch2.is_empty());
    assert!(reader
        .latest_manifest
        .as_ref()
        .unwrap()
        .nodes
        .iter()
        .any(|n| n.id == "peer-contrib"));

    // 5. Promotion back to private capsule requires explicit owner confirmation!
    let preview = owner.preview_promotion();
    assert!(preview.requires_owner_confirmation);
    assert!(preview
        .candidate_node_ids
        .contains(&"peer-contrib".to_string()));
    assert_eq!(
        owner
            .promote_to_private_vault(&vault_owner, false)
            .unwrap_err()
            .code,
        ErrorCode::PolicyBlocked
    );

    let promoted_rev = owner
        .promote_to_private_vault(&vault_owner, true)
        .expect("confirmed promotion");
    let final_private = vault_owner
        .inspect_capsule(&cap.id, Some(&promoted_rev), ReadActivity::User)
        .unwrap();
    let ids: BTreeSet<&str> = final_private.nodes.iter().map(|n| n.id.as_str()).collect();
    assert!(ids.contains("private-diary"));
    assert!(ids.contains("public-spec"));
    assert!(ids.contains("peer-contrib"));

    server.shutdown();
}
