# Gate G0 · Contract Exit Evidence

**RFC:** RFC-CTX-001 · **Status:** PASSED · **Date:** 2026-12-17

## 1. Exit Criteria Verification

| Requirement | Artifact / Proof | Status |
|---|---|---|
| Four acceptance journeys defined (synthetic) | [ACCEPTANCE_JOURNEYS.md](ACCEPTANCE_JOURNEYS.md) | Complete |
| Threat model & trust boundaries | [THREAT_MODEL.md](../spec/THREAT_MODEL.md) | Complete |
| All 8 explicit RFC decisions recorded as ADRs | [spec/decisions/README.md](../spec/decisions/README.md) (`ADR-001`..`ADR-008`) | Complete |
| Engineering controls, CI, compatibility matrix | [COMPATIBILITY_MATRIX.md](COMPATIBILITY_MATRIX.md), [.github/workflows/ci.yml](../.github/workflows/ci.yml) | Complete |
| Normative URI, Envelope, Operations & Error specs + JSON Schema | [URI.md](../spec/URI.md), [ENVELOPE.md](../spec/ENVELOPE.md), [OPERATIONS.md](../spec/OPERATIONS.md), [manifest-v1.schema.json](../spec/schemas/manifest-v1.schema.json) | Complete |
| Independent Rust codec (`crates/protocol`) | `cargo test --workspace` (7/7), `cargo clippy -- -D warnings` (0 warnings, `#![forbid(unsafe_code)]`) | Passing |
| Independent TypeScript codec (`sdk/ts`) | `node --test sdk/ts/src/protocol.test.ts` (4/4, zero external npm dependencies) | Passing |
| Rust -> TypeScript -> Rust round-trip & negative vector parity with zero profiles | `node tests/conformance/run-conformance.mjs` (**52/52 checks passed**) | Passing |
| Phase 0.2 platform & storage spikes + risk register | [PHASE0_SPIKE_REPORT.md](PHASE0_SPIKE_REPORT.md) | Complete |

## 2. Reproducible Conformance Command

Run from repository root (`D:\ctx`):

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
node --test sdk/ts/src/protocol.test.ts
node tests/conformance/run-conformance.mjs
```

## 3. Readiness for Gate G1 (Phases 2–4)

With the G0 contract frozen and verified across independent Rust and TypeScript implementations, the next critical-path milestone is **G1 · Local Alpha**:
- **Phase 2 (`crates/store`):** Encrypted SQLite + AEAD blob vault, transactions, idempotency keys, outbox, retention, and backups.
- **Phase 3 (`crates/policy` + `crates/daemon`):** Per-user Windows named pipe IPC, trusted enrollment, grant intersection, outbox subscriptions, and minimal content-free audit logging.
- **Phase 4 (`crates/cli`):** Offline `ctx` CLI vertical slice (`create`, `add`, `inspect`, `follow`, `pin`, `archive`, `export`, `verify`, `import`, `delete`, vault health) and `.ctxpack` bundle exchange.
