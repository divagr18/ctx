# Security checklist

This checklist maps each security invariant in [spec/THREAT_MODEL.md](../spec/THREAT_MODEL.md) to
the code and automated tests that enforce it.

## 1. Storage & cryptography

| Invariant | Enforced in | Verified by |
|---|---|---|
| Zero plaintext payloads in `vault.sqlite` on disk | `crates/store/src/vault.rs`, `crates/store/src/schema.rs` | `store_tests::audit_regressions_plaintext_free_sqlite_blob_traversal_forged_ref_and_grant_resurrection` |
| HKDF-separated DB and object AES-256-GCM keys with length-prefixed AADs | `crates/store/src/crypto.rs`, `crates/store/src/blob_vault.rs` | `store_tests::key_rotation_lock_unlock_and_encrypted_backup_restore` |
| Windows DPAPI & Argon2id passphrase wrapping with `Zeroizing` secrets | `crates/store/src/crypto.rs` | `store_tests::windows_dpapi_protector_roundtrip_and_vault_reopen` |
| Crash-safe atomic key rotation across all blobs & encrypted SQLite tables | `crates/store/src/vault.rs` (`rotate_master_key`) | `store_tests::key_rotation_lock_unlock_and_encrypted_backup_restore` |
| Exact `(object_id, digest, size)` verification blocks forged/cross-capsule `ObjectRef`s | `crates/store/src/vault.rs` (`commit_revision`) | `store_tests::audit_regressions_plaintext_free_sqlite_blob_traversal_forged_ref_and_grant_resurrection` |
| Path traversal & Windows reserved device names blocked on all object IDs | `crates/store/src/blob_vault.rs`, `crates/protocol/src/operations.rs` | `store_tests::audit_regressions_*`, `protocol_tests::portable_bundle_entry_paths_enforced` |

## 2. Authorization, IPC & MCP

| Invariant | Enforced in | Verified by |
|---|---|---|
| Non-owner principals are strictly default-deny with zero existence oracles | `crates/policy/src/lib.rs` | `policy_tests::non_owner_is_default_deny_and_returns_not_found_without_oracle` |
| Removing a request mask can never widen a grant | `crates/policy/src/lib.rs` | `policy_tests::removing_request_mask_cannot_widen_grant_and_withheld_nodes_are_filtered` |
| Revoked `grant_id`s cannot be resurrected; live revocation disconnects streams | `crates/store/src/vault.rs`, `crates/daemon/src/service.rs`, `crates/daemon/src/server.rs` | `daemon_tests::two_clients_scopes_removed_filters_revocation_audit_and_path_rejection` |
| Windows user-SID SDDL named pipes (no network listeners) | `crates/daemon/src/ipc_windows.rs` | `daemon_tests::outbox_gap_resync_and_daemon_restart_reconnection` |
| `ctx-mcp` enforces `ReadPayload`, `require_masking`, live grant reload & strict loopback HTTP | `crates/mcp/src/lib.rs`, `crates/mcp/src/main.rs` | `mcp_tests::mcp_readonly_agent_cannot_mutate_and_resource_subscriptions_emit_notifications` |
| Enterprise managed policy fails closed and retains last valid snapshot | `crates/policy/src/enterprise.rs` | `policy_tests::enterprise_managed_policy_fail_closed_last_valid_retention_and_fleet_blocks` |

## 3. Projection, redaction & browser isolation

| Invariant | Enforced in | Verified by |
|---|---|---|
| Secrets, quoted JSON tokens, local paths, URL fragments/userinfo & PII redacted idempotently | `crates/projection/src/redaction.rs` | `projection_tests::audit_regressions_xss_sanitization_quoted_secrets_and_manifest_json_masking` |
| Reversible redaction maps are AEAD-encrypted, destination-bound, TTL-limited, and non-cascading | `crates/projection/src/redaction.rs` | `projection_tests::redacts_secrets_paths_urls_split_range_and_enforces_reversible_destination` |
| Allowlist HTML tokenizer blocks unquoted attributes, entity-encoded `javascript:`, and `origin.actor` XSS | `crates/projection/src/isolation.rs`, `crates/projection/src/renderer.rs` | `projection_tests::audit_regressions_xss_sanitization_quoted_secrets_and_manifest_json_masking` |
| Browser capture excludes incognito & non-HTTP(S) tabs; Web Bridge keyed by `(tabId, frameId)` | `crates/native-host/src/lib.rs`, `apps/browser-ext/shared/capture-core.ts`, `apps/browser-ext/popup.js` | `native_host_tests`, `apps/browser-ext/shared/capture-core.test.ts` |

## 4. Portable bundles, VFS, replication & relay

| Invariant | Enforced in | Verified by |
|---|---|---|
| `.ctxpack` & standalone exit reader reject traversal, symlinks, encrypted entries, ZIP64 & zip bombs | `crates/store/src/bundle.rs`, `tools/export-reader/read-ctxpack.mjs` | `cli_g1_tests::rejects_malformed_and_adversarial_ctxpack_bundles`, `tools/export-reader/read-ctxpack.test.mjs` |
| Virtual folder excludes restricted capsules by default; desktop capture fails closed on sensitive/unknown surfaces | `crates/vfs/src/lib.rs` | `vfs_tests::vfs_sanitization_restricted_exclusion_reversible_md_conflict_and_capture_guard` |
| Scoped snapshots leak zero withheld nodes/history; LAN sync rejects revoked peers, stale keys & unauthorized tombstones | `crates/replication/src/sharing.rs`, `crates/replication/src/sync.rs` | `replication_tests::scoped_snapshot_has_zero_withheld_leakage_and_live_share_is_isolated`, `replication_tests::audit_regressions_*` |
| Rendezvous relay holds zero plaintext, enforces one-time claim, expiry, lockout, and quotas | `relay/src/lib.rs` | `relay_tests::relay_enforces_independent_mailbox_expiry_one_time_replay_and_attempt_lockout` |

## Verifying downloads

Both installers compare the downloaded archive's SHA-256 digest with the release manifest.
The [release page](https://github.com/divagr18/ctx/releases/latest) also provides individual
`.sha256` files and `SHA256SUMS`. To verify the build provenance separately, download the
archive and run the GitHub CLI with its filename. For example, on Windows x64 run

```powershell
gh attestation verify ctx-x86_64-pc-windows-msvc.zip --repo divagr18/ctx --signer-workflow divagr18/ctx/.github/workflows/release.yml
```

To regenerate the inventory and checksums for a local build, run

```powershell
node packaging/release-verify.mjs
```
