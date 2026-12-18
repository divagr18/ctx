# Operating, Upgrade, Rollback & Recovery Runbooks (Phases 15–17)

**Document ID:** CTX-OPS-001 · **Date:** 2026-12-18

## 1. Migration & Rollback Procedure (Phase 16.2)

1. Before any incompatible schema migration, run `ctx backup --out pre-upgrade.ctxbackup --recovery-passphrase <passphrase>` and verify it restores cleanly into a temporary directory.
2. Run migration atomically (`schema::migrate` executes inside a SQLite transaction); on error, SQLite rolls back cleanly without altering `schema_version`.
3. Never point an older `ctx` executable at a newer vault schema (`UnsupportedVersion` guard rejects opening vaults with `schema_version > CURRENT_SCHEMA_VERSION`).
4. If new writes occurred after upgrade and rollback is required, export affected capsules to `.ctxpack` before switching back to the pre-upgrade vault backup.

## 2. Quarterly Restore Drill & Vault Integrity Check (Phase 17.2)

```powershell
# 1. Verify active vault integrity
ctx health --json

# 2. Export device-independent encrypted backup
ctx backup --out .\drill.ctxbackup --recovery-passphrase "<recovery-phrase>"

# 3. Restore into a clean temporary vault and verify every revision & blob hash
ctx --vault "$env:TEMP\ctx-restore-drill" restore .\drill.ctxbackup --recovery-passphrase "<recovery-phrase>" --json
```

## 3. Leaving the Ecosystem (Standalone Reader)

Users can always export capsules via `ctx export <uri> --out my-data.ctxpack` and read/verify them without `ctx` installed using the zero-dependency standalone reader:

```powershell
node tools/export-reader/read-ctxpack.mjs .\my-data.ctxpack
```

## 4. Enterprise Incident & Revocation Response (Phase 15.2)

- **Revoking a compromised client/agent:** Run `admin.revoke_client` (immediately terminates live subscription streams with `StreamFrame::Revoked` and rejects subsequent requests with `UNAUTHORIZED`).
- **Revoking a lost paired device:** Call `DeviceRegistry::revoke_device(device_id)` — stops all future sync deltas; document clearly to users that revocation prevents *future* access and cannot remotely erase already-synced copies on an unreachable device.
- **Public relay block:** Deploy `packaging/enterprise/managed-policy.example.json` with `"relayMode": "self_hosted_only"` or `"disabled"`. Invalid policy updates are rejected while retaining the last valid policy; unestablished required policies fail closed.
