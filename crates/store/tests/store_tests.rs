use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{Duration as ChronoDuration, Utc};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Node, OriginRecord, PayloadDescriptor};
use ctx_protocol::operations::CommitOperation;
use ctx_store::crypto::{KeyProtector, PassphraseKeyProtector};
use ctx_store::schema::{configure_connection, migrate_with_hook};
use ctx_store::vault::{ReadActivity, RetentionClass, VaultConfig, VaultStore};
use rusqlite::Connection;
use tempfile::tempdir;

#[cfg(windows)]
use ctx_store::crypto::DpapiKeyProtector;

fn make_node(id: &str, media_type: &str, bytes: &[u8]) -> Node {
    Node {
        id: id.to_string(),
        media_type: media_type.to_string(),
        payload: PayloadDescriptor::Inline {
            base64: STANDARD.encode(bytes),
        },
        origin: OriginRecord {
            actor: "local:test".to_string(),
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

#[cfg(windows)]
#[test]
fn windows_dpapi_protector_roundtrip_and_vault_reopen() {
    let dir = tempdir().expect("tempdir");
    let dpapi = DpapiKeyProtector;

    let wrapped = dpapi
        .wrap(b"super-secret-32-byte-master-key!")
        .expect("dpapi wrap");
    assert_ne!(wrapped, b"super-secret-32-byte-master-key!");
    let unwrapped = dpapi.unwrap(&wrapped).expect("dpapi unwrap");
    assert_eq!(unwrapped, b"super-secret-32-byte-master-key!");

    let cap_id = {
        let store = VaultStore::open(dir.path(), &dpapi, VaultConfig::default()).expect("open");
        let summary = store
            .create_capsule(
                "owner",
                Some("dpapi-create-1"),
                "local",
                Some("cedar.glass.orbit"),
                vec![make_node("n1", "text/plain", b"hello dpapi vault")],
                vec![],
                RetentionClass::Active,
            )
            .expect("create");
        summary.id
    };

    // Reopen fresh from disk using Windows DPAPI.
    let reopened = VaultStore::open(dir.path(), &dpapi, VaultConfig::default()).expect("reopen");
    let resolved = reopened
        .resolve_uri("ctx://cedar.glass.orbit")
        .expect("resolve");
    assert_eq!(resolved.capsule_id, cap_id);
    let raw = reopened
        .read_payload(&cap_id, &resolved.revision_id, "n1")
        .expect("read");
    assert_eq!(raw, b"hello dpapi vault");
}

#[test]
fn transactions_conflicts_idempotency_and_outbox() {
    let dir = tempdir().expect("tempdir");
    let prot = PassphraseKeyProtector::for_testing("test-passphrase");
    let store = VaultStore::open(dir.path(), &prot, VaultConfig::default()).expect("open");

    let initial_node = make_node("n1", "text/plain", b"initial text");
    let created = store
        .create_capsule(
            "client-a",
            Some("idem-create-1"),
            "local",
            None,
            vec![initial_node.clone()],
            vec![],
            RetentionClass::Active,
        )
        .expect("create");

    // Replaying identical idempotency key returns identical summary.
    let replayed = store
        .create_capsule(
            "client-a",
            Some("idem-create-1"),
            "local",
            None,
            vec![initial_node],
            vec![],
            RetentionClass::Active,
        )
        .expect("replay");
    assert_eq!(created.id, replayed.id);

    // Reusing idempotency key with different payload fails with IDEMPOTENCY_CONFLICT.
    let conflict = store
        .create_capsule(
            "client-a",
            Some("idem-create-1"),
            "local",
            None,
            vec![make_node("n1", "text/plain", b"DIFFERENT text")],
            vec![],
            RetentionClass::Active,
        )
        .expect_err("expected idempotency conflict");
    assert_eq!(conflict.code, ErrorCode::IdempotencyConflict);

    // Commit rev 2 atomically.
    let rev2 = store
        .commit_revision(
            "client-a",
            &created.id,
            &created.head_revision,
            "idem-commit-2",
            &[CommitOperation::UpsertNode {
                node: make_node("n2", "text/plain", b"second node searchable"),
            }],
        )
        .expect("commit rev 2");
    assert_eq!(rev2.parents, vec![created.head_revision.clone()]);

    // Stale base revision returns REVISION_CONFLICT.
    let stale = store
        .commit_revision(
            "client-a",
            &created.id,
            &created.head_revision,
            "idem-commit-stale",
            &[CommitOperation::UpsertNode {
                node: make_node("n3", "text/plain", b"stale"),
            }],
        )
        .expect_err("expected revision conflict");
    assert_eq!(stale.code, ErrorCode::RevisionConflict);

    // Outbox recorded both create and revise events with monotonic cursors.
    let poll = store.poll_outbox_since(0, 50).expect("poll");
    assert!(!poll.resync_required);
    assert_eq!(poll.events.len(), 2);
    assert_eq!(poll.events[0].event_kind, "capsule.created");
    assert_eq!(poll.events[1].event_kind, "capsule.revised");

    // FTS5 search finds indexed text and survives rebuild.
    let hits = store.search_fts("searchable").expect("fts search");
    assert_eq!(hits, vec![(created.id.clone(), "n2".to_string())]);
    let rebuilt = store.rebuild_fts_index().expect("rebuild fts");
    assert_eq!(rebuilt, 2);
}

#[test]
fn large_blob_dedup_corruption_detection_and_orphan_gc() {
    let dir = tempdir().expect("tempdir");
    let prot = PassphraseKeyProtector::for_testing("blob-pass");
    let store = VaultStore::open(dir.path(), &prot, VaultConfig::default()).expect("open");

    let large_bytes = vec![0xABu8; 12_000]; // Exceeds 4 KiB inline threshold
    let created = store
        .create_capsule(
            "owner",
            None,
            "local",
            None,
            vec![make_node("big1", "application/octet-stream", &large_bytes)],
            vec![],
            RetentionClass::Active,
        )
        .expect("create");

    // Adding identical bytes as a second node in the same capsule deduplicates to 1 blob on disk.
    let rev2 = store
        .commit_revision(
            "owner",
            &created.id,
            &created.head_revision,
            "dedup-commit",
            &[CommitOperation::UpsertNode {
                node: make_node("big2", "application/octet-stream", &large_bytes),
            }],
        )
        .expect("commit dedup");

    let obj_id_1 = match &rev2.nodes[0].payload {
        PayloadDescriptor::ObjectRef { object_id, .. } => object_id.clone(),
        other => panic!("expected ObjectRef, got {other:?}"),
    };
    let obj_id_2 = match &rev2.nodes[1].payload {
        PayloadDescriptor::ObjectRef { object_id, .. } => object_id.clone(),
        other => panic!("expected ObjectRef, got {other:?}"),
    };
    assert_eq!(
        obj_id_1, obj_id_2,
        "per-capsule dedup should reuse object_id"
    );
    assert_eq!(
        store
            .read_payload(&created.id, &rev2.revision, "big2")
            .expect("read"),
        large_bytes
    );

    // Simulate power-loss abandoned staging file + orphaned blob and reclaim.
    fs::write(
        store.blob_vault().staging_dir().join("crash.tmp"),
        b"partial",
    )
    .expect("write tmp");
    fs::write(store.blob_vault().objects_dir().join("orphan.enc"), b"junk").expect("write orphan");
    let reclaimed = store.gc_orphans(Duration::ZERO).expect("gc");
    assert_eq!(reclaimed, 2);

    // Corrupt a byte of the real encrypted blob and verify explicit damaged reporting.
    let blob_path = store.blob_vault().object_path(&obj_id_1);
    let mut corrupted = fs::read(&blob_path).expect("read blob");
    corrupted[20] ^= 0xFF;
    fs::write(&blob_path, &corrupted).expect("write corrupted");

    let read_err = store
        .read_payload(&created.id, &rev2.revision, "big1")
        .expect_err("corrupt blob must fail");
    assert_eq!(read_err.code, ErrorCode::IntegrityMismatch);

    let health = store.verify_vault().expect("verify vault");
    assert_eq!(health.damaged_objects, vec![obj_id_1]);
    assert!(health.damaged_revisions.is_empty());
}

#[test]
fn retention_background_reads_archive_delete_and_retired_alias() {
    let dir = tempdir().expect("tempdir");
    let prot = PassphraseKeyProtector::for_testing("ret-pass");
    let store = VaultStore::open(dir.path(), &prot, VaultConfig::default()).expect("open");

    let eph = store
        .create_capsule(
            "owner",
            None,
            "local",
            Some("amber.brook.cedar"),
            vec![make_node("n1", "text/plain", b"ephemeral secret token xyz")],
            vec![],
            RetentionClass::Ephemeral,
        )
        .expect("create ephemeral");

    let pinned = store
        .create_capsule(
            "owner",
            None,
            "local",
            None,
            vec![make_node("n1", "text/plain", b"pinned forever")],
            vec![],
            RetentionClass::Ephemeral,
        )
        .expect("create pinned");
    store.set_pinned(&pinned.id, true).expect("pin");

    let archived = store
        .create_capsule(
            "owner",
            None,
            "local",
            None,
            vec![make_node("n1", "text/plain", b"archived readonly")],
            vec![],
            RetentionClass::Active,
        )
        .expect("create archived");
    store.set_archived(&archived.id, true).expect("archive");

    // Archived capsule rejects writes.
    let arch_err = store
        .commit_revision(
            "owner",
            &archived.id,
            &archived.head_revision,
            "arch-write",
            &[CommitOperation::UpsertNode {
                node: make_node("n2", "text/plain", b"nope"),
            }],
        )
        .expect_err("archived must reject write");
    assert_eq!(arch_err.code, ErrorCode::Forbidden);

    // Put derived cache on ephemeral capsule and do a background read (must NOT extend retention).
    store
        .put_derived_cache("k1", &eph.id, &eph.head_revision, b"cached")
        .expect("put cache");
    let _ = store
        .inspect_capsule(&eph.id, None, ReadActivity::Background)
        .expect("bg inspect");

    // Sweep at now + 25 hours: ephemeral expires, pinned & archived survive.
    let future = Utc::now() + ChronoDuration::hours(25);
    let swept = store.sweep_expired(future).expect("sweep");
    assert_eq!(swept, vec![eph.id.clone()]);

    // Deleted capsule is gone from FTS and inspect, and its alias is retired (cannot be silently reused).
    assert!(store.search_fts("xyz").expect("fts").is_empty());
    assert!(store.resolve_uri("ctx://amber.brook.cedar").is_err());
    let reuse_err = store
        .create_capsule(
            "owner",
            None,
            "local",
            Some("amber.brook.cedar"),
            vec![],
            vec![],
            RetentionClass::Active,
        )
        .expect_err("retired alias must remain reserved");
    assert_eq!(reuse_err.code, ErrorCode::AliasCollision);

    let remaining = store.list_capsules(true).expect("list");
    assert_eq!(remaining.len(), 2);
}

#[test]
fn key_rotation_lock_unlock_and_encrypted_backup_restore() {
    let dir1 = tempdir().expect("dir1");
    let dir2 = tempdir().expect("dir2");
    let backup_file = dir1.path().join("recovery.ctxbackup");
    let prot1 = PassphraseKeyProtector::for_testing("device-1-key");
    let prot2 = PassphraseKeyProtector::for_testing("device-2-clean-profile");

    let store = VaultStore::open(dir1.path(), &prot1, VaultConfig::default()).expect("open");
    let payload_bytes = vec![0x5Au8; 9000];
    let created = store
        .create_capsule(
            "owner",
            None,
            "local",
            Some("coral.delta.ember"),
            vec![make_node(
                "blob",
                "application/octet-stream",
                &payload_bytes,
            )],
            vec![],
            RetentionClass::Active,
        )
        .expect("create");

    // Rotate master key to v2 and verify blob still decrypts and health passes.
    let new_ver = store.rotate_master_key(&prot1).expect("rotate");
    assert_eq!(new_ver, 2);
    let health = store.verify_vault().expect("verify after rotate");
    assert_eq!(health.active_key_version, 2);
    assert!(health.damaged_objects.is_empty());

    // Lock vault -> operations must fail with STORAGE_UNAVAILABLE; unlock restores access.
    store.lock().expect("lock");
    assert!(store.is_locked());
    let locked_err = store
        .list_capsules(true)
        .expect_err("locked vault must fail");
    assert_eq!(locked_err.code, ErrorCode::StorageUnavailable);
    store.unlock(&prot1).expect("unlock");
    assert!(!store.is_locked());

    // Create encrypted backup independent of device-1 key.
    store
        .create_encrypted_backup(&backup_file, "user-recovery-phrase-2026", true)
        .expect("create backup");

    // Wrong recovery passphrase fails cleanly.
    let wrong_err = VaultStore::restore_encrypted_backup(
        &backup_file,
        dir2.path().join("bad"),
        "wrong-passphrase",
        &prot2,
        VaultConfig::default(),
        true,
    )
    .expect_err("wrong passphrase must fail");
    assert_eq!(wrong_err.code, ErrorCode::Unauthorized);

    // Restore into clean profile on "device 2" and verify payload bytes & alias match bit-for-bit.
    let restored = VaultStore::restore_encrypted_backup(
        &backup_file,
        dir2.path().join("clean"),
        "user-recovery-phrase-2026",
        &prot2,
        VaultConfig::default(),
        true,
    )
    .expect("restore backup");
    let resolved = restored
        .resolve_uri("ctx://coral.delta.ember")
        .expect("resolve restored");
    assert_eq!(resolved.capsule_id, created.id);
    let restored_bytes = restored
        .read_payload(&created.id, &resolved.revision_id, "blob")
        .expect("read restored blob");
    assert_eq!(restored_bytes, payload_bytes);
    let restored_health = restored.verify_vault().expect("verify restored");
    assert!(restored_health.damaged_objects.is_empty());
    assert!(restored_health.damaged_revisions.is_empty());
}

#[test]
fn failed_migration_rolls_back_atomically() {
    let dir = tempdir().expect("dir");
    let db_path = dir.path().join("mig.sqlite");
    let mut conn = Connection::open(&db_path).expect("open");
    configure_connection(&conn).expect("configure");

    let err = migrate_with_hook(&mut conn, |_| {
        Err(ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "simulated crash mid-migration",
        ))
    })
    .expect_err("injected fault should fail migration");
    assert_eq!(err.code, ErrorCode::StorageUnavailable);

    // Because migration ran inside a transaction, schema_meta must not exist after rollback.
    let table_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_meta'",
            [],
            |r| r.get(0),
        )
        .expect("query sqlite_master");
    assert_eq!(table_count, 0, "failed migration must roll back cleanly");
}

#[test]
fn audit_regressions_plaintext_free_sqlite_blob_traversal_forged_ref_and_grant_resurrection() {
    use ctx_protocol::manifest::{Node, OriginRecord, PayloadDescriptor};
    use ctx_store::blob_vault::BlobVault;

    let dir = tempdir().expect("dir");
    let prot = PassphraseKeyProtector::for_testing("audit-pass");
    let store = VaultStore::open(dir.path(), &prot, VaultConfig::default()).expect("open");

    // 1. Plaintext-free vault.sqlite + in-memory search (including >4 KiB text blob).
    let sentinel = "SUPER_SECRET_SENTINEL_AUDIT_998877";
    let large_text = format!("{sentinel}\n{}", "x".repeat(5000));
    let cap_a = store
        .create_capsule(
            "owner",
            None,
            "local",
            None,
            vec![make_node("big-text", "text/plain", large_text.as_bytes())],
            vec![],
            RetentionClass::Active,
        )
        .expect("create cap_a");

    let sqlite_bytes = std::fs::read(dir.path().join("vault.sqlite")).expect("read sqlite");
    assert!(
        !sqlite_bytes
            .windows(sentinel.len())
            .any(|w| w == sentinel.as_bytes()),
        "vault.sqlite must NEVER contain plaintext node text on disk"
    );
    let hits = store
        .search_fts("SUPER_SECRET_SENTINEL_AUDIT_998877")
        .expect("search");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].0, cap_a.id);

    // Locked vault clears in-memory index and refuses search.
    store.lock().expect("lock");
    let locked_err = store
        .search_fts("SUPER_SECRET_SENTINEL_AUDIT_998877")
        .expect_err("locked search must fail");
    assert_eq!(locked_err.code, ErrorCode::StorageUnavailable);
    store.unlock(&prot).expect("unlock");
    assert_eq!(
        store
            .search_fts("SUPER_SECRET_SENTINEL_AUDIT_998877")
            .expect("search after unlock")
            .len(),
        1
    );

    // 2. BlobVault rejects path traversal & Windows reserved device names.
    let bv = BlobVault::open(dir.path()).expect("bv");
    let master = ctx_store::crypto::VaultMasterKey::generate();
    let kr = ctx_store::crypto::VaultKeyring::new(1, &master);
    for bad_id in ["../escape", "a/b", "CON", "NUL.txt", "COM1"] {
        let err = bv
            .stage_verify_publish_with_id(&cap_a.id, bad_id, b"data", &kr)
            .expect_err("bad object_id must be rejected");
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    // 3. Forged caller ObjectRef targeting another capsule's blob is rejected!
    let cap_a_manifest = store
        .inspect_capsule(&cap_a.id, None, ReadActivity::Background)
        .expect("inspect cap_a");
    let cap_a_obj_ref = cap_a_manifest.nodes[0].payload.clone();
    assert!(matches!(cap_a_obj_ref, PayloadDescriptor::ObjectRef { .. }));

    let cap_b = store
        .create_capsule(
            "owner",
            None,
            "local",
            None,
            vec![],
            vec![],
            RetentionClass::Active,
        )
        .expect("create cap_b");
    let forged_node = Node {
        id: "steal".to_string(),
        media_type: "text/plain".to_string(),
        payload: cap_a_obj_ref,
        origin: OriginRecord {
            actor: "attacker".to_string(),
            observed_at: "2026-12-17T10:00:00Z".to_string(),
            authenticated: Some(false),
            capture_kind: None,
            imported_from: None,
            extra: BTreeMap::new(),
        },
        schema_uri: None,
        extensions: None,
        extra: BTreeMap::new(),
    };
    let forge_err = store
        .commit_revision(
            "attacker",
            &cap_b.id,
            &cap_b.head_revision,
            "forge-1",
            &[CommitOperation::UpsertNode { node: forged_node }],
        )
        .expect_err("forged ObjectRef must be rejected");
    assert_eq!(forge_err.code, ErrorCode::Forbidden);

    // 4. Revoked grant cannot be resurrected by reusing its grant_id.
    let client = ctx_store::vault::StoredClient {
        client_id: "c1".to_string(),
        principal_kind: "mcp".to_string(),
        display_name: "Client 1".to_string(),
        token_hash: "hash1".to_string(),
        origin_binding: None,
        revoked: false,
        created_at: "2026-12-17T10:00:00Z".to_string(),
    };
    store.save_client(&client).expect("save client");
    let grant_row = ctx_store::vault::StoredGrantRow {
        grant_id: "g-1".to_string(),
        client_id: "c1".to_string(),
        capsule_id: cap_a.id.clone(),
        grant_json: "{\"grant\":1}".to_string(),
        revoked: false,
        expires_at: None,
        created_at: "2026-12-17T10:00:00Z".to_string(),
    };
    store.save_grant(&grant_row).expect("save grant");
    assert!(store.revoke_grant("g-1").expect("revoke"));
    let resurrect_err = store
        .save_grant(&grant_row)
        .expect_err("duplicate/revoked grant_id must not be resurrected");
    assert_eq!(resurrect_err.code, ErrorCode::RevisionConflict);
}
