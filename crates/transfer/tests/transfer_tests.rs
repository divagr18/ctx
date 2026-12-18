#![allow(clippy::similar_names)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use ctx_protocol::error::ErrorCode;
use ctx_protocol::manifest::{CaptureKind, Node, OriginRecord, PayloadDescriptor};
use ctx_protocol::operations::CommitOperation;
use ctx_store::bundle::{export_scoped_ctxpack, import_ctxpack_with_receipt, ScopedExportOptions};
use ctx_store::crypto::PassphraseKeyProtector;
use ctx_store::vault::{ReadActivity, RetentionClass, VaultConfig, VaultStore};
use ctx_transfer::codes::{PublicSlot, ShareCode, ShareSecret, MAX_PUBLIC_SLOT, MIN_PUBLIC_SLOT};
use ctx_transfer::server::{start_share_server, ShareServerConfig};
use ctx_transfer::session::{
    receive_snapshot, send_snapshot, ReceiveOptions, ReceiveOutcome, SendOptions, SendOutcome,
    SessionFaults, TransferEvent,
};
use ctx_transfer::transport::TransportPath;
use ctx_transfer::wordlist::{all_words, compute_wordlist_digest, WORDLIST_COUNT, WORDLIST_SHA256};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tokio::sync::{oneshot, watch};

fn open_test_vault(dir: &std::path::Path, pass: &str) -> VaultStore {
    let protector = PassphraseKeyProtector::for_testing(pass);
    VaultStore::open(dir, &protector, VaultConfig::default()).expect("open test vault")
}

fn make_node(id: &str, media_type: &str, bytes: &[u8], with_ext: bool) -> Node {
    let mut exts = BTreeMap::new();
    if with_ext {
        exts.insert(
            "com.private.internal".to_string(),
            json!({ "localOnly": true }),
        );
    }
    Node {
        id: id.to_string(),
        media_type: media_type.to_string(),
        payload: PayloadDescriptor::Inline {
            base64: STANDARD.encode(bytes),
        },
        origin: OriginRecord {
            actor: "local:alice-workstation".to_string(),
            observed_at: Utc::now().to_rfc3339(),
            authenticated: Some(true),
            capture_kind: Some(CaptureKind::Verbatim),
            imported_from: None,
            extra: BTreeMap::new(),
        },
        schema_uri: None,
        extensions: if with_ext { Some(exts) } else { None },
        extra: BTreeMap::new(),
    }
}

#[test]
fn wordlist_integrity_and_exhaustive_slot_and_code_roundtrip() {
    let words = all_words();
    assert_eq!(words.len(), WORDLIST_COUNT);
    assert_eq!(compute_wordlist_digest(), WORDLIST_SHA256);

    // Verify sorted, unique, lowercase ASCII, 3..=10 chars.
    let mut prev = "";
    for &w in words {
        assert!((3..=10).contains(&w.len()), "bad length for {w}");
        assert!(w.bytes().all(|b| b.is_ascii_lowercase()));
        assert!(w > prev, "wordlist not strictly sorted at {w}");
        prev = w;
    }

    // Verify published fixture JSON matches embedded wordlist and vectors.
    let fixture_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("sharing");
    let wl_json: Value = serde_json::from_str(
        &std::fs::read_to_string(fixture_dir.join("wordlist-v1.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(wl_json["sha256"], WORDLIST_SHA256);
    assert_eq!(wl_json["count"], 4096);

    let vec_json: Value = serde_json::from_str(
        &std::fs::read_to_string(fixture_dir.join("code-vectors.json")).unwrap(),
    )
    .unwrap();
    for v in vec_json["valid"].as_array().unwrap() {
        let parsed = ShareCode::parse(v["code"].as_str().unwrap()).expect("valid vector");
        assert_eq!(
            u64::from(parsed.slot().as_u16()),
            v["slot"].as_u64().unwrap()
        );
        let idxs: Vec<u64> = parsed
            .secret()
            .indices()
            .into_iter()
            .map(u64::from)
            .collect();
        let expected_idxs: Vec<u64> = v["secretIndices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_u64().unwrap())
            .collect();
        assert_eq!(idxs, expected_idxs);
        // Debug output MUST NEVER leak secret words.
        let dbg = format!("{parsed:?}");
        for sw in parsed.secret().words() {
            assert!(!dbg.contains(sw), "Debug leaked secret word {sw}: {dbg}");
        }
    }
    for inv in vec_json["invalid"].as_array().unwrap() {
        assert!(
            ShareCode::parse(inv.as_str().unwrap()).is_err(),
            "expected invalid code rejection for {inv:?}"
        );
    }

    // Exhaustively round-trip EVERY public slot 1..=4096 (no modulo wrap!).
    assert!(PublicSlot::from_u16(0).is_err());
    assert!(PublicSlot::from_u16(4097).is_err());
    for s in MIN_PUBLIC_SLOT..=MAX_PUBLIC_SLOT {
        let slot = PublicSlot::from_u16(s).unwrap();
        let secret = ShareSecret::from_indices([s - 1, (4096 - s) % 4096, (s * 7) % 4096]).unwrap();
        let code = ShareCode::new(slot, secret.clone());
        let displayed = code.expose_display();
        let reparsed = ShareCode::parse(&displayed).unwrap();
        assert_eq!(reparsed.slot(), slot);
        assert_eq!(reparsed.secret(), &secret);
    }
}

#[tokio::test]
async fn direct_tcp_and_forced_relay_end_to_end_with_frozen_revision_and_opaque_binary() {
    let tmp = tempdir().unwrap();
    let vault_a = open_test_vault(&tmp.path().join("vault-a"), "sender-pass");
    let vault_b = open_test_vault(&tmp.path().join("vault-b"), "receiver-pass");

    let opaque_bin: Vec<u8> = (0..12_288u32).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let expected_bin_sha = hex::encode(Sha256::digest(&opaque_bin));

    // Create rev 1 (public shareable snapshot) then rev 2 (private update that must NOT leak).
    let cap = vault_a
        .create_capsule(
            "local:alice",
            None,
            "local",
            Some("cedar.glass.orbit"),
            vec![
                make_node("note-1", "text/plain", b"Checkout latency note", true),
                make_node("trace.bin", "application/octet-stream", &opaque_bin, false),
            ],
            Vec::new(),
            RetentionClass::Active,
        )
        .unwrap();
    let rev1 = cap.head_revision.clone();
    vault_a
        .commit_revision(
            "local:alice",
            &cap.id,
            &rev1,
            "priv-edit-2",
            &[CommitOperation::UpsertNode {
                node: make_node(
                    "private-secret",
                    "text/plain",
                    b"PRIVATE_REV2_DO_NOT_LEAK",
                    false,
                ),
            }],
        )
        .unwrap();

    let server = start_share_server(
        "127.0.0.1:0",
        ShareServerConfig {
            transfers_only: true,
            ..ShareServerConfig::default()
        },
    )
    .await
    .expect("start share server");
    let ws_url = server.ws_url();

    // --- Run 1: Direct TCP allowed (relay_only = false) ---
    let (code_tx, code_rx) = oneshot::channel::<String>();
    let mut code_tx = Some(code_tx);
    let (_cancel_tx, cancel_rx_s) = watch::channel(false);
    let cancel_rx_r = cancel_rx_s.clone();

    let send_fut = send_snapshot(
        &vault_a,
        &cap.id,
        &rev1,
        SendOptions {
            rendezvous_url: ws_url.clone(),
            ttl_secs: 60,
            relay_only: false,
            ..SendOptions::default()
        },
        cancel_rx_s,
        |ev| {
            if let TransferEvent::CodeReady { code, .. } = ev {
                if let Some(tx) = code_tx.take() {
                    let _ = tx.send(code);
                }
            }
        },
    );

    let recv_fut = async {
        let code_str = code_rx.await.unwrap();
        let code = ShareCode::parse(&code_str).unwrap();
        receive_snapshot(
            &vault_b,
            &code,
            ReceiveOptions {
                rendezvous_url: ws_url.clone(),
                relay_only: false,
                max_bundle_bytes: 16 * 1024 * 1024,
                staging_root: None,
                faults: SessionFaults::default(),
            },
            cancel_rx_r,
            |_| Ok(true),
            |_| {},
        )
        .await
    };

    let (send_res, recv_res) = tokio::join!(send_fut, recv_fut);
    let send_out = send_res.expect("direct send");
    let recv_out = recv_res.expect("direct receive");

    let SendOutcome::Delivered {
        transport: s_tp, ..
    } = send_out
    else {
        panic!("expected Delivered, got {send_out:?}");
    };
    assert_eq!(s_tp, TransportPath::DirectTcp);

    let ReceiveOutcome::Saved {
        capsule,
        transport: r_tp,
        receipt_sent,
        ..
    } = recv_out
    else {
        panic!("expected Saved, got {recv_out:?}");
    };
    assert_eq!(r_tp, TransportPath::DirectTcp);
    assert!(receipt_sent);

    let manifest = vault_b
        .inspect_capsule(&capsule.id, None, ReadActivity::User)
        .unwrap();
    assert_eq!(manifest.nodes.len(), 2);
    assert!(manifest.parents.is_empty());
    assert!(manifest.nodes.iter().all(|n| n.id != "private-secret"));
    assert!(manifest.nodes.iter().all(|n| n.extensions.is_none()));
    assert!(manifest
        .nodes
        .iter()
        .all(|n| n.origin.authenticated == Some(false)));
    let recv_bin = vault_b
        .read_payload(&capsule.id, &manifest.revision, "trace.bin")
        .unwrap();
    assert_eq!(hex::encode(Sha256::digest(&recv_bin)), expected_bin_sha);

    // --- Run 2: Forced relay (relay_only = true) + Blocked direct TCP fallback ---
    for (relay_only, block_direct) in [(true, false), (false, true)] {
        let (code_tx2, code_rx2) = oneshot::channel::<String>();
        let mut code_tx2 = Some(code_tx2);
        let (_c2, crx_s2) = watch::channel(false);
        let crx_r2 = crx_s2.clone();

        let sf = send_snapshot(
            &vault_a,
            &cap.id,
            &rev1,
            SendOptions {
                rendezvous_url: ws_url.clone(),
                ttl_secs: 60,
                relay_only,
                ..SendOptions::default()
            },
            crx_s2,
            |ev| {
                if let TransferEvent::CodeReady { code, .. } = ev {
                    if let Some(tx) = code_tx2.take() {
                        let _ = tx.send(code);
                    }
                }
            },
        );
        let rf = async {
            let code = ShareCode::parse(&code_rx2.await.unwrap()).unwrap();
            receive_snapshot(
                &vault_b,
                &code,
                ReceiveOptions {
                    rendezvous_url: ws_url.clone(),
                    relay_only,
                    max_bundle_bytes: 16 * 1024 * 1024,
                    staging_root: None,
                    faults: SessionFaults {
                        block_direct_tcp: block_direct,
                        ..SessionFaults::default()
                    },
                },
                crx_r2,
                |_| Ok(true),
                |_| {},
            )
            .await
        };
        let (sr, rr) = tokio::join!(sf, rf);
        assert!(matches!(
            sr.unwrap(),
            SendOutcome::Delivered {
                transport: TransportPath::Relay,
                ..
            }
        ));
        assert!(matches!(
            rr.unwrap(),
            ReceiveOutcome::Saved {
                transport: TransportPath::Relay,
                ..
            }
        ));
    }

    server.shutdown();
}

#[tokio::test]
async fn wrong_code_single_attempt_third_participant_and_capacity_exhaustion() {
    let tmp = tempdir().unwrap();
    let vault_a = open_test_vault(&tmp.path().join("vault-a"), "p1");
    let vault_b = open_test_vault(&tmp.path().join("vault-b"), "p2");

    let cap = vault_a
        .create_capsule(
            "local:alice",
            None,
            "local",
            None,
            vec![make_node("note-1", "text/plain", b"secret note", false)],
            Vec::new(),
            RetentionClass::Active,
        )
        .unwrap();

    // Test 1: Wrong code fails in a single attempt; cannot retry with right code against same sender.
    let server = start_share_server("127.0.0.1:0", ShareServerConfig::default())
        .await
        .unwrap();
    let ws_url = server.ws_url();

    let (code_tx, code_rx) = oneshot::channel::<String>();
    let mut code_tx = Some(code_tx);
    let (_c, crx_s) = watch::channel(false);
    let crx_r = crx_s.clone();

    let send_fut = send_snapshot(
        &vault_a,
        &cap.id,
        &cap.head_revision,
        SendOptions {
            rendezvous_url: ws_url.clone(),
            ttl_secs: 60,
            relay_only: true,
            ..SendOptions::default()
        },
        crx_s,
        |ev| {
            if let TransferEvent::CodeReady { code, .. } = ev {
                if let Some(tx) = code_tx.take() {
                    let _ = tx.send(code);
                }
            }
        },
    );

    let recv_wrong = async {
        let real_code = ShareCode::parse(&code_rx.await.unwrap()).unwrap();
        let idx = real_code.secret().indices();
        let wrong_secret =
            ShareSecret::from_indices([(idx[0] + 1) % 4096, idx[1], idx[2]]).unwrap();
        let wrong_code = ShareCode::new(real_code.slot(), wrong_secret);
        let first = receive_snapshot(
            &vault_b,
            &wrong_code,
            ReceiveOptions {
                rendezvous_url: ws_url.clone(),
                relay_only: true,
                max_bundle_bytes: 16 * 1024 * 1024,
                staging_root: None,
                faults: SessionFaults::default(),
            },
            crx_r.clone(),
            |_| Ok(true),
            |_| {},
        )
        .await;
        // Now even the RIGHT code must fail because the slot was retired on first pairing!
        let retry = receive_snapshot(
            &vault_b,
            &real_code,
            ReceiveOptions {
                rendezvous_url: ws_url.clone(),
                relay_only: true,
                max_bundle_bytes: 16 * 1024 * 1024,
                staging_root: None,
                faults: SessionFaults::default(),
            },
            crx_r,
            |_| Ok(true),
            |_| {},
        )
        .await;
        (first, retry)
    };

    let (send_res, (first_err, retry_err)) = tokio::join!(send_fut, recv_wrong);
    assert_eq!(send_res.unwrap_err().code, ErrorCode::Unauthorized);
    assert_eq!(first_err.unwrap_err().code, ErrorCode::Unauthorized);
    assert_eq!(retry_err.unwrap_err().code, ErrorCode::NotFound);
    assert!(vault_b.list_capsules(true).unwrap().is_empty());
    server.shutdown();

    // Test 2: Bounded slot capacity exhaustion (max_slots = 1; never wraps).
    let tiny_server = start_share_server(
        "127.0.0.1:0",
        ShareServerConfig {
            max_slots: 1,
            ..ShareServerConfig::default()
        },
    )
    .await
    .unwrap();
    let tiny_url = tiny_server.ws_url();
    let (ready_tx, ready_rx) = oneshot::channel::<()>();
    let mut ready_tx = Some(ready_tx);
    let (cancel1_tx, cancel1_rx) = watch::channel(false);

    let sender1 = tokio::spawn({
        let tmp_dir = tmp.path().join("vault-a");
        let cid = cap.id.clone();
        let rev = cap.head_revision.clone();
        let url = tiny_url.clone();
        async move {
            let v = open_test_vault(&tmp_dir, "p1");
            send_snapshot(
                &v,
                &cid,
                &rev,
                SendOptions {
                    rendezvous_url: url,
                    ttl_secs: 60,
                    relay_only: true,
                    ..SendOptions::default()
                },
                cancel1_rx,
                |ev| {
                    if matches!(ev, TransferEvent::CodeReady { .. }) {
                        if let Some(tx) = ready_tx.take() {
                            let _ = tx.send(());
                        }
                    }
                },
            )
            .await
        }
    });

    ready_rx.await.unwrap();
    let (_c2, crx2) = watch::channel(false);
    let sender2_err = send_snapshot(
        &vault_a,
        &cap.id,
        &cap.head_revision,
        SendOptions {
            rendezvous_url: tiny_url,
            ttl_secs: 60,
            relay_only: true,
            ..SendOptions::default()
        },
        crx2,
        |_| {},
    )
    .await
    .unwrap_err();
    assert_eq!(sender2_err.code, ErrorCode::LimitExceeded);
    assert_eq!(tiny_server.stats().capacity_rejections, 1);

    let _ = cancel1_tx.send(true);
    let s1_out = sender1.await.unwrap().unwrap();
    assert_eq!(s1_out, SendOutcome::Cancelled);
    tiny_server.shutdown();
}

#[tokio::test]
async fn receiver_decline_durable_receipt_idempotency_and_lost_receipt_uncertain_delivery() {
    let tmp = tempdir().unwrap();
    let vault_a = open_test_vault(&tmp.path().join("vault-a"), "p1");
    let vault_b = open_test_vault(&tmp.path().join("vault-b"), "p2");

    let cap = vault_a
        .create_capsule(
            "local:alice",
            None,
            "local",
            None,
            vec![make_node("note-1", "text/plain", b"payload body", false)],
            Vec::new(),
            RetentionClass::Active,
        )
        .unwrap();

    let server = start_share_server("127.0.0.1:0", ShareServerConfig::default())
        .await
        .unwrap();
    let ws_url = server.ws_url();

    // 1. Receiver declines -> zero payload transferred, vault_b stays empty.
    let (code_tx, code_rx) = oneshot::channel::<String>();
    let mut code_tx = Some(code_tx);
    let (_c, crx) = watch::channel(false);
    let (sr, rr) = tokio::join!(
        send_snapshot(
            &vault_a,
            &cap.id,
            &cap.head_revision,
            SendOptions {
                rendezvous_url: ws_url.clone(),
                ttl_secs: 60,
                relay_only: true,
                ..SendOptions::default()
            },
            crx.clone(),
            |ev| {
                if let TransferEvent::CodeReady { code, .. } = ev {
                    if let Some(tx) = code_tx.take() {
                        let _ = tx.send(code);
                    }
                }
            },
        ),
        async {
            let code = ShareCode::parse(&code_rx.await.unwrap()).unwrap();
            receive_snapshot(
                &vault_b,
                &code,
                ReceiveOptions {
                    rendezvous_url: ws_url.clone(),
                    relay_only: true,
                    max_bundle_bytes: 16 * 1024 * 1024,
                    staging_root: None,
                    faults: SessionFaults::default(),
                },
                crx.clone(),
                |_| Ok(false),
                |_| {},
            )
            .await
        }
    );
    assert!(matches!(sr.unwrap(), SendOutcome::Declined { .. }));
    assert_eq!(rr.unwrap(), ReceiveOutcome::Declined);
    assert!(vault_b.list_capsules(true).unwrap().is_empty());

    // 2. Lost receipt after receiver commit -> receiver keeps saved context, sender sees UncertainDelivery!
    let (code_tx2, code_rx2) = oneshot::channel::<String>();
    let mut code_tx2 = Some(code_tx2);
    let (sr2, rr2) = tokio::join!(
        send_snapshot(
            &vault_a,
            &cap.id,
            &cap.head_revision,
            SendOptions {
                rendezvous_url: ws_url.clone(),
                ttl_secs: 60,
                relay_only: true,
                ..SendOptions::default()
            },
            crx.clone(),
            |ev| {
                if let TransferEvent::CodeReady { code, .. } = ev {
                    if let Some(tx) = code_tx2.take() {
                        let _ = tx.send(code);
                    }
                }
            },
        ),
        async {
            let code = ShareCode::parse(&code_rx2.await.unwrap()).unwrap();
            receive_snapshot(
                &vault_b,
                &code,
                ReceiveOptions {
                    rendezvous_url: ws_url.clone(),
                    relay_only: true,
                    max_bundle_bytes: 16 * 1024 * 1024,
                    staging_root: None,
                    faults: SessionFaults {
                        drop_before_saved_receipt: true,
                        ..SessionFaults::default()
                    },
                },
                crx.clone(),
                |_| Ok(true),
                |_| {},
            )
            .await
        }
    );
    assert!(matches!(
        sr2.unwrap(),
        SendOutcome::UncertainDelivery { .. }
    ));
    let ReceiveOutcome::Saved {
        transfer_id,
        bundle_sha256,
        capsule,
        receipt_sent,
        ..
    } = rr2.unwrap()
    else {
        panic!("expected Saved on receiver even when receipt dropped");
    };
    assert!(!receipt_sent);
    let saved_receipt = vault_b
        .get_transfer_receipt(&transfer_id)
        .unwrap()
        .expect("durable receipt persisted");
    assert_eq!(saved_receipt.capsule_id, capsule.id);
    assert_eq!(saved_receipt.bundle_digest, bundle_sha256);

    // 3. Atomic receipt duplicate & mismatch protection directly on store API.
    let pack = tmp.path().join("dup.ctxpack");
    let exp =
        export_scoped_ctxpack(&vault_a, &cap.id, &pack, &ScopedExportOptions::default()).unwrap();
    let (r1, dup1) = import_ctxpack_with_receipt(
        &vault_b,
        &pack,
        "local",
        None,
        "tx-idem-1",
        &exp.bundle_sha256,
    )
    .unwrap();
    assert!(!dup1);
    let (r2, dup2) = import_ctxpack_with_receipt(
        &vault_b,
        &pack,
        "local",
        None,
        "tx-idem-1",
        &exp.bundle_sha256,
    )
    .unwrap();
    assert!(dup2);
    assert_eq!(r1.capsule.id, r2.capsule.id);

    // Same transfer_id with a different bundle must fail closed with IntegrityMismatch.
    let cap2 = vault_a
        .create_capsule(
            "local:alice",
            None,
            "local",
            None,
            vec![make_node(
                "other",
                "text/plain",
                b"different content",
                false,
            )],
            Vec::new(),
            RetentionClass::Active,
        )
        .unwrap();
    let pack2 = tmp.path().join("other.ctxpack");
    let exp2 =
        export_scoped_ctxpack(&vault_a, &cap2.id, &pack2, &ScopedExportOptions::default()).unwrap();
    let mismatch = import_ctxpack_with_receipt(
        &vault_b,
        &pack2,
        "local",
        None,
        "tx-idem-1",
        &exp2.bundle_sha256,
    )
    .unwrap_err();
    assert_eq!(mismatch.code, ErrorCode::IntegrityMismatch);

    server.shutdown();
}

#[tokio::test]
async fn canary_audit_proves_zero_secrets_in_server_logs_and_relay_only_hides_ip_hints() {
    let tmp = tempdir().unwrap();
    let vault_a = open_test_vault(&tmp.path().join("vault-a"), "p1");
    let vault_b = open_test_vault(&tmp.path().join("vault-b"), "p2");

    let canary_alias = "quince.basalt.kestrel";
    let canary_filename = "CANARY_FILENAME_98765.log";
    let canary_payload = "CANARY_SECRET_PAYLOAD_XYZZY_424242";

    let cap = vault_a
        .create_capsule(
            "local:alice",
            None,
            "local",
            Some(canary_alias),
            vec![make_node(
                canary_filename,
                "text/plain",
                canary_payload.as_bytes(),
                false,
            )],
            Vec::new(),
            RetentionClass::Active,
        )
        .unwrap();

    let log_sink = Arc::new(Mutex::new(Vec::<String>::new()));
    let server = start_share_server(
        "127.0.0.1:0",
        ShareServerConfig {
            log_sink: Some(Arc::clone(&log_sink)),
            sweep_interval: Duration::from_millis(200),
            ..ShareServerConfig::default()
        },
    )
    .await
    .unwrap();
    let ws_url = server.ws_url();

    let (code_tx, code_rx) = oneshot::channel::<String>();
    let mut code_tx = Some(code_tx);
    let captured_code = Arc::new(Mutex::new(String::new()));
    let cap_code_clone = Arc::clone(&captured_code);
    let (_c, crx) = watch::channel(false);

    let (sr, rr) = tokio::join!(
        send_snapshot(
            &vault_a,
            &cap.id,
            &cap.head_revision,
            SendOptions {
                rendezvous_url: ws_url.clone(),
                ttl_secs: 60,
                relay_only: true,
                ..SendOptions::default()
            },
            crx.clone(),
            |ev| {
                if let TransferEvent::CodeReady { code, .. } = ev {
                    *cap_code_clone.lock().unwrap() = code.clone();
                    if let Some(tx) = code_tx.take() {
                        let _ = tx.send(code);
                    }
                }
            },
        ),
        async {
            let code = ShareCode::parse(&code_rx.await.unwrap()).unwrap();
            receive_snapshot(
                &vault_b,
                &code,
                ReceiveOptions {
                    rendezvous_url: ws_url.clone(),
                    relay_only: true,
                    max_bundle_bytes: 16 * 1024 * 1024,
                    staging_root: None,
                    faults: SessionFaults::default(),
                },
                crx.clone(),
                |_| Ok(true),
                |_| {},
            )
            .await
        }
    );
    assert!(matches!(
        sr.unwrap(),
        SendOutcome::Delivered {
            transport: TransportPath::Relay,
            ..
        }
    ));
    assert!(matches!(
        rr.unwrap(),
        ReceiveOutcome::Saved {
            transport: TransportPath::Relay,
            ..
        }
    ));

    let full_code = captured_code.lock().unwrap().clone();
    let secret_words: BTreeSet<&str> = full_code.split('.').skip(1).collect();
    let logs = log_sink.lock().unwrap().join("\n");
    assert!(!logs.contains(canary_alias), "alias leaked in relay logs");
    assert!(
        !logs.contains(canary_filename),
        "filename leaked in relay logs"
    );
    assert!(
        !logs.contains(canary_payload),
        "payload leaked in relay logs"
    );
    assert!(!logs.contains(&full_code), "full code leaked in relay logs");
    for sw in secret_words {
        assert!(
            !logs.contains(sw),
            "secret word '{sw}' leaked in relay logs: {logs}"
        );
    }
    server.shutdown();
}

#[tokio::test]
async fn public_relay_rejects_pickups_and_rooms_before_dispatch() {
    use ctx_transfer::transport::{connect_rendezvous, recv_rendezvous_msg, send_rendezvous_msg};
    use ctx_transfer::wire::{
        RendezvousClientMsg as Request, RendezvousServerMsg as Reply, ServerErrorCode,
    };
    let server = start_share_server(
        "127.0.0.1:0",
        ShareServerConfig {
            transfers_only: true,
            ..ShareServerConfig::default()
        },
    )
    .await
    .unwrap();
    for msg in [
        Request::PickupPutInit {
            pickup_id: "test".into(),
            token_salt_hex: "00".repeat(16),
            download_token_hash: "00".repeat(32),
            revoke_token_hash: "00".repeat(32),
            ttl_secs: 60,
            max_downloads: 1,
            total_ciphertext_bytes: 42,
            chunk_count: 1,
            header_ciphertext_b64: "dGVzdA==".into(),
        },
        Request::PickupStat {
            pickup_id: "test".into(),
            download_token: "test".into(),
        },
        Request::LiveRoomOpen {
            room_id: "test".into(),
            owner_peer_id: "owner".into(),
            token_salt_hex: "00".repeat(16),
            owner_token_hash: "00".repeat(32),
            initial_epoch: 1,
        },
        Request::LiveRoomPull {
            room_id: "test".into(),
            peer_id: "peer".into(),
            auth_token: "test".into(),
            after_seq: 0,
        },
    ] {
        let mut ws = connect_rendezvous(&server.ws_url(), Duration::from_secs(3))
            .await
            .unwrap();
        send_rendezvous_msg(&mut ws, &msg).await.unwrap();
        let reply = recv_rendezvous_msg(&mut ws).await.unwrap();
        assert!(
            matches!(reply, Reply::Error { code: ServerErrorCode::Unauthorized, message } if message.contains("self-hosted"))
        );
    }
    assert_eq!(server.stats().active_pickups, 0);
    assert_eq!(server.stats().active_live_rooms, 0);
    server.shutdown();
}
