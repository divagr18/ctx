# Phases 2 & 3 Exit Evidence (Durable Storage + Local Daemon & Permissions)

**RFC:** RFC-CTX-001 · **Status:** PASSED · **Date:** 2026-12-18

## Phase 2 — Durable Local Storage (`crates/store`)

| Requirement | Implementation | Verified By |
|---|---|---|
| Single-writer SQLite WAL + snapshot reads (`synchronous=FULL`) | `crates/store/src/schema.rs`, `crates/store/src/vault.rs` | `transactions_conflicts_idempotency_and_outbox` |
| All required tables (capsules, aliases, revisions, parent_links, operations, node/edge indexes, object_references, grants, clients, tombstones, idempotency_keys, event_outbox, derived_caches, rebuildable FTS5) | `crates/store/src/schema.rs` | `transactions_conflicts_idempotency_and_outbox`, `retention_background_reads_archive_delete_and_retired_alias` |
| Platform keystore protection + versioned key envelopes + HKDF separate DB & object keys | `DpapiKeyProtector` (Windows `CryptProtectData`/`CryptUnprotectData`), `VaultKeyring` in `crates/store/src/crypto.rs` | `windows_dpapi_protector_roundtrip_and_vault_reopen`, `key_rotation_lock_unlock_and_encrypted_backup_restore` |
| Per-capsule dedup, plaintext digests inside encrypted vault, 4 KiB threshold, staged AEAD publish + digest verify | `crates/store/src/blob_vault.rs`, `crates/store/src/vault.rs` | `large_blob_dedup_corruption_detection_and_orphan_gc` |
| Fault simulation: orphaned staging/blobs GC, damaged object explicit marking, atomic migration rollback | `BlobVault::reclaim_orphans`, `VaultStore::verify_vault`, `schema::migrate_with_hook` | `large_blob_dedup_corruption_detection_and_orphan_gc`, `failed_migration_rolls_back_atomically` |
| Retention (24h ephemeral / 30d active), user vs background read separation, pin, read-only archive, full deletion, retired alias reservation | `VaultStore::sweep_expired`, `delete_capsule`, `set_pinned`, `set_archived` | `retention_background_reads_archive_delete_and_retired_alias` |
| Key rotation, lock/unlock, device-independent encrypted backup & clean-profile restore | `rotate_master_key`, `lock`/`unlock`, `create_encrypted_backup`, `restore_encrypted_backup` | `key_rotation_lock_unlock_and_encrypted_backup_restore` |

## Phase 3 — Local Daemon & Permissions (`crates/policy`, `crates/daemon`)

| Requirement | Implementation | Verified By |
|---|---|---|
| Per-user restricted Windows named pipe (`D:P(A;;GA;;;<user-sid>)`), `reject_remote_clients`, peer PID probe, zero network listeners | `crates/daemon/src/ipc_windows.rs`, `crates/daemon/src/server.rs` | `two_clients_scopes_removed_filters_revocation_audit_and_path_rejection` |
| Versioned length-prefixed framing (4 MiB limit), handshake negotiation, timeouts, health check, reconnect | `crates/daemon/src/framing.rs`, `crates/daemon/src/client.rs` | `outbox_gap_resync_and_daemon_restart_reconnection` |
| Trusted UI client enrollment, principal default-deny, `managed ∩ owner ∩ grant ∩ mask` intersection, no widening when filters removed | `crates/policy/src/lib.rs`, `crates/daemon/src/service.rs` | `policy_tests` (3/3), `two_clients_scopes_removed_filters_revocation_audit_and_path_rejection` |
| Indistinguishable `NOT_FOUND` for withheld nodes/revisions/history, arbitrary local filesystem path rejection | `handle_capsule_inspect`, `handle_payload_read`, `handle_payload_attach` | `two_clients_scopes_removed_filters_revocation_audit_and_path_rejection` |
| Live outbox subscriptions with cursor replay, explicit `ResyncRequired` on gaps, instant mid-stream revocation, transient presence | `run_subscription_stream`, `handle_events_resume`, `handle_presence` | `two_clients_scopes_removed_filters_revocation_audit_and_path_rejection`, `outbox_gap_resync_and_daemon_restart_reconnection` |
| Minimal content-free audit log (no payloads, tokens, paths, or URLs) | `AuditLog` / `AuditRecord` in `crates/policy/src/lib.rs` | `two_clients_scopes_removed_filters_revocation_audit_and_path_rejection` |
| Daemon shutdown, restart, and client reconnection preserving vault + grants | `DaemonHandle::shutdown`, `DaemonClient::connect` | `outbox_gap_resync_and_daemon_restart_reconnection` |
