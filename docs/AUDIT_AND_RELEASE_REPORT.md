# Universal Context Bus (RFC-CTX-001) — Full Implementation, Security Audit & Release Report

**Date:** 2026-12-18  
**Scope:** Phases 0–17 + Full Adversarial Security & Correctness Audit  
**Workspace:** `D:\ctx` (`rustc 1.87.0`, `node v24.11.1`, Windows PowerShell 5.1)

---

## 1. Delivered System Architecture (Phases 0–17)

| Phase | Gate / Milestone | Delivered Artifacts |
|---|---|---|
| **0** | Repo Controls, Specs & Windows Spikes | `Cargo.toml`, `package.json`, `rust-toolchain.toml`, `.github/workflows/ci.yml`, `docs/ACCEPTANCE_JOURNEYS.md`, `spec/THREAT_MODEL.md`, `spec/decisions/ADR-001..008`, `docs/PHASE0_SPIKE_REPORT.md` |
| **1** | **Gate G0 · Contract** | `spec/URI.md`, `spec/ENVELOPE.md`, `spec/OPERATIONS.md`, `spec/schemas/manifest-v1.schema.json`, `crates/protocol`, `sdk/ts`, `fixtures/*`, `tests/conformance/run-conformance.mjs`, `docs/G0_EXIT_EVIDENCE.md` |
| **2** | Local Vault, Encryption & `.ctxpack` | `crates/store` (SQLite WAL + Windows DPAPI & Argon2id protectors, HKDF key separation, AEAD blob vault, `.ctxpack` export/verify/import, retention, encrypted backups, atomic key rotation) |
| **3** | Policy Engine, Audit Log & Windows IPC Daemon | `crates/policy`, `crates/daemon` (default-deny principal engine, grant intersection, minimal content-free audit log, Windows user-SID SDDL named-pipe IPC, framed RPC, live subscriptions & revocation) |
| **4** | **Gate G1 · Local Alpha** | `crates/cli` (`ctx` offline binary + safe hex/text inspector), `docs/PHASE2_3_EXIT_EVIDENCE.md`, `docs/G1_EXIT_EVIDENCE.md` |
| **5** | Projection, Redaction & Prompt Isolation | `crates/projection` (deterministic token budgets, secret/path/URL/PII redaction, encrypted reversible redaction maps, allowlist HTML tokenizer, prompt-injection isolation) |
| **6** | Tray Shell, Native Host & Browser Extensions | `apps/windows-tray`, `crates/native-host`, `apps/browser-ext/{chrome,firefox,safari,shared}` (eager clipboard, inspect-only deep links, incognito-excluding capture, origin+tab-bound Web Bridge) |
| **7** | MCP Server & TypeScript Client SDK | `crates/mcp` (stdio JSON-RPC 2.0, tools, resources, `notifications/resources/updated`, strict loopback HTTP guard), `sdk/ts/src/client.ts` |
| **8–9** | Optional Profiles, Lenses & WebMCP Adapter | `profiles/{debugging,research,creative}`, `crates/projection/src/profiles.rs` (5 replaceable lenses, deterministic derived extraction), `apps/browser-ext/shared/capture-core.ts` |
| **10** | Virtual Folder Projection & Desktop Capture Guard | `crates/vfs` (restricted capsule exclusion, cross-platform filename sanitization, reversible editable Markdown reconciliation, fail-closed desktop capture guard) |
| **11–13** | Branching, Convergence, LAN Sync & E2EE Relay | `crates/replication` (3-way merge, convergent replica log with tombstone compaction, SAS + AEAD LAN sync, scoped snapshots, isolated `LiveShareSpace`), `relay` (zero-plaintext rendezvous mailbox) |
| **14–17** | Mobile Companion, Enterprise Policy, Packaging & Exit Tools | `apps/mobile-companion`, `crates/policy/src/enterprise.rs`, `packaging/release-verify.mjs`, `tools/export-reader/read-ctxpack.mjs`, `docs/RUNBOOKS.md` |

---

## 2. Adversarial Bug & Security Audit Fixes

Two independent adversarial audit passes (Security/Policy Auditor + Correctness/Edge-Case Auditor) reviewed the entire codebase, followed by 4 waves of fixes plus regression tests:

### Wave 1 — Protocol & SDK Parity (`crates/protocol`, `sdk/ts`)
- **Cross-language canonical hash parity:** Normalized integer-valued floats (`1.0 -> 1`, `-0.0 -> 0`) and rejected out-of-range integer-valued floats (`1e20`) in Rust; switched TS key sorting to exact Unicode code-point order.
- **Prototype pollution hardening:** Hardened TS `canonicalizeValue()` with `Object.create(null)` and `Object.defineProperty` so `__proto__` keys never mutate prototypes.
- **Strict validation parity:** Added calendar date validation in TS (rejecting `2024-02-30` rollover), required `T`/`t` separator in Rust RFC 3339 timestamps, required lowercase UUID on `derivedRepresentations[].sourceRevision`, validated `extra` fields on auxiliary structs, removed `'` from TS URI fragments, and returned `LIMIT_EXCEEDED` on fragments/`x_*` > 256 bytes.
- **Abort listener cleanup:** Fixed `withSafeRetry` in `sdk/ts/src/client.ts` to check `signal?.aborted` before timer creation and remove the `"abort"` listener on settlement.

### Wave 2 — Vault Storage, Cryptography & `.ctxpack` Bundles (`crates/store`)
- **Eliminated plaintext at rest in SQLite:** Removed unencrypted `fts_nodes` FTS5 table from `vault.sqlite`; replaced with strictly in-memory search index populated only while unlocked, cleared on `lock()`/`delete_capsule()`, and indexing >4 KiB text `ObjectRef`s as well.
- **Path traversal & Windows device name defense:** Enforced `validate_object_id()` across all `BlobVault` operations and pre-disk in `restore_encrypted_backup()`.
- **Crash-safe atomic key rotation:** Reordered `rotate_master_key()` to persist the new `key_envelopes` version (initially `active=0`) and load it into the keyring *before* re-encrypting blobs and SQLite rows, preventing unrecoverable vaults on crash; aborts if vault is locked.
- **Cross-capsule blob reference & grant protections:** Blocked forged caller `ObjectRef`s pointing to foreign blobs (`FORBIDDEN`), switched `save_grant()` to `INSERT`-only (preventing revoked grant resurrection), purged `idempotency_keys` on `delete_capsule()`, zeroized passphrase memory (`Zeroizing<String>`), and adopted unambiguous length-prefixed AADs everywhere.
- **Zip-bomb & export hardening:** Hardened `bundle.rs` against zero-compressed-size / global-ratio zip bombs, capped reads to remaining total budget, filtered `derived_representations.input_node_ids` on `exclude_nodes`, and unconditionally overwrote `origin.imported_from` on import.

### Wave 3 — Policy, Projection, Daemon, MCP, Native Host & Browser Extension
- **HTML/XSS & Prompt Injection:** Replaced regex HTML sanitizer with a strict tokenizer-based allowlist parser (blocking unquoted attributes, entity-encoded `javascript:` schemes, and nested tags); HTML-escaped `origin.actor` banners in `SanitizedHtml`; neutralized case-insensitive delimiter injection.
- **Redaction completeness & multi-pass idempotency:** Extended `kv_secret` to catch quoted/JSON secrets and standalone `token=` values, stripped URL fragments (`#access_token=...`) and Basic Auth userinfo, handled case-insensitive/forward-slash Windows paths, prevented multi-node placeholder collisions via a shared monotonic counter, made multi-pass redaction strictly idempotent (never double-redacting `[REDACTED:...]`), and masked inline text / omitted binaries in `ManifestJson` when `require_masking` is active.
- **Policy & anti-oracle enforcement:** Fixed multi-grant selection per operation, normalized `denied_media_types` parameters, cleared `parents` under `LiveHeadOnly`, enforced `Operation::ReadPayload` + `require_masking` + `max_payload_bytes` consistently across Daemon and MCP, bound browser `origin_binding` server-side at enrollment, added `resolve_capsule_id_only` to prevent `?rev=` existence oracles, paginated `events.resume`/`events.subscribe`, and ran RPCs via `spawn_blocking`.
- **MCP & Browser security:** Replaced permissive `contains("localhost")` checks with strict host/origin parsing + constant-time token comparison; restricted `capture_tabs` to `http://`/`https://`; added `"scripting"` permission to all 3 browser manifests, validated `sender.id` & action allowlist in `background.js`, wired confirmation in `popup.js`, and keyed `WebBridgeGuard` + `revokeForNavigation` by `(tabId, frameId)`.

### Wave 4 — VFS, Replication, Relay, Tray, CLI, Mobile & Standalone Reader
- **VFS (`crates/vfs`):** Fixed UTF-8 multi-byte filename truncation panics (`is_char_boundary`), caught `"CON .txt"` reserved stems, handled UTF-8 BOM & CRLF in reversible Markdown saves, and converted empty/stale-race commits into recoverable conflict drafts.
- **Replication & Relay (`crates/replication`, `relay`):** Implemented true 3-way merge for edges (preventing deleted-edge resurrection) and extensions, made overlapping text merges commutative, bounded conflict node/edge IDs to `<= 128` bytes, propagated compacted deletion tombstones in `EncryptedSyncPacket`, verified `key_generation` + atomic staging on sync receive, validated `LiveShareSpace` writes on a cloned candidate, scrubbed edge/extra metadata in `build_scoped_snapshot`, and added mailbox quotas, TTL bounds, `create_public_mailbox` policy gating, and unified pre-auth errors to `RendezvousRelay`.
- **Tray, CLI, Mobile & Standalone Reader:** Fixed `TrayController` ephemeral clipboard hash clearing & lock scope; fixed `ctx inspect` historical `local_seq` display, `ctx follow` filtered pagination, case-insensitive URI resolution, and `--target-node` validation; serialized `MobileCompanionClient::flushQueue` with mid-flush revocation checks and lock-after-revocation enforcement; hardened `tools/export-reader/read-ctxpack.mjs` with EOCD comment validation, bounds checks, CRC-32 + uncompressed size checks, ZIP64/encryption rejection, and strict entry allowlisting.

---

## 3. Final Verification Results

All automated checks pass with zero warnings and zero failures:

- `cargo fmt --all -- --check` — **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings` — **PASS (0 warnings across all 10 Rust workspace crates)**
- `cargo test --workspace` — **PASS (37/37 integration tests across all 10 crates, including adversarial audit regression suites)**
- `node --test sdk/ts/src/protocol.test.ts apps/browser-ext/shared/capture-core.test.ts apps/mobile-companion/mobile-client.test.ts tools/export-reader/read-ctxpack.test.mjs` — **PASS (9/9 tests)**
- `node tests/conformance/run-conformance.mjs` — **PASS (52/52 Rust ↔ TypeScript ↔ Rust checks)**
- `node packaging/release-verify.mjs` — **PASS (SBOM + SHA-256 checksums generated for 170 packages and 5 binaries)**
