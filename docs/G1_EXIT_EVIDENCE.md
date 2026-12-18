# Gate G1 · Local Alpha Exit Evidence

**RFC:** RFC-CTX-001 (Phases 2–4) · **Status:** PASSED · **Date:** 2026-12-18

## 1. Exit Criteria Verification

| Requirement | Implementation | Verified By |
|---|---|---|
| Phase 2: Durable encrypted local storage (SQLite WAL + DPAPI + AEAD blobs + retention + backups) | `crates/store` | `store_tests` (6/6), [PHASE2_3_EXIT_EVIDENCE.md](PHASE2_3_EXIT_EVIDENCE.md) |
| Phase 3: Local per-user Windows named-pipe daemon, grant intersection, live subscriptions, audit | `crates/policy`, `crates/daemon` | `policy_tests` (3/3), `daemon_tests` (2/2) |
| Phase 4.1: Offline `ctx` CLI vertical slice (`create`, `list`, `add`, `inspect`, `read`, `follow`, `pin`, `archive`, `export`, `verify`, `import`, `delete`, `backup`, `restore`, `health`) | `crates/cli/src/main.rs` | `g1_vertical_slice_inspector_lifecycle_and_smoke_flow` + live Section 4.1 PowerShell smoke test |
| Phase 4.2: Portable `.ctxpack` exchange validation (rejects traversal, symlinks, duplicates, zip bombs, missing/extra objects, hash mismatch; distinguishes `--as-copy`, `--restore`, `--merge`; never overwrites existing ID) | `crates/store/src/bundle.rs` | `rejects_malformed_and_adversarial_ctxpack_bundles`, `g1_journeys_1_2_3_and_backup_restore_hash_parity` |
| Phase 4.3: Safe inspector (graph relationships, revision history, media types, provenance, byte sizes, safe text preview, hex dump for unknown binary, inert `schemaUri`/`externalRef`) | `crates/cli/src/inspector.rs` | `g1_vertical_slice_inspector_lifecycle_and_smoke_flow` |
| G1 Exit: First three acceptance journeys via CLI & files offline + encrypted backup/restore hash parity + zero profiles installed | `crates/cli/tests/cli_g1_tests.rs` | `g1_journeys_1_2_3_and_backup_restore_hash_parity` |

## 2. Verification Summary

- `cargo fmt --all -- --check` — **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings` — **PASS** (0 warnings)
- `cargo test --workspace` — **21/21 passed** (`ctx-protocol`: 7, `ctx-store`: 6, `ctx-policy`: 3, `ctx-daemon`: 2, `ctx-cli`: 3)
- `node --test sdk/ts/src/protocol.test.ts` — **4/4 passed**
- `node tests/conformance/run-conformance.mjs` — **52/52 cross-language checks passed**
- Section 4.1 PowerShell smoke test with Windows DPAPI — **PASS**

## 3. Next Gate: G2 · Developer Preview (Phases 5–7)

- **Phase 5 (`crates/projection`):** Safe rendering, token/byte budgets, secret scanning, path removal, reversible local redaction maps, prompt-injection isolation.
- **Phase 6 (`apps/windows-tray`, `crates/native-host`, `apps/browser-ext`):** Windows tray app, clipboard output, Chromium MV3 capture & previewed insertion.
- **Phase 7 (`crates/mcp`, `sdk/`):** Stdio MCP server, Rust/TS client SDKs, examples, and field trials.
