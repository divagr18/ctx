# Compatibility Matrix & Engineering Controls

**Document ID:** CTX-ENG-001 · **Gate:** G0 · **Date:** 2026-12-17

## 1. Supported Platform Matrix (G0–G2 Initial Target)

| Surface | Supported target | Minimum version | Notes |
|---|---|---|---|
| Desktop OS (primary) | Windows 11 (x64) | 23H2+ (build 22631+) | Named pipes (`\\.\pipe\ctx-v1-<sid>`), DPAPI/CNG key protection, tray shell |
| Desktop OS (Phase 9) | macOS (arm64, x64) | 14.0+ (Sonoma) | Deferred to G3; protocol crate remains OS-independent |
| Primary browsers | Google Chrome, Microsoft Edge | Current stable + N-1 | Native Messaging bridge, Manifest V3 |
| Additional browsers (Phase 9) | Firefox, Safari | Current stable | Deferred to G3; shared TS capture core |
| Rust toolchain | `rustc` / `cargo` | 1.87.0 (edition 2021) | `#![forbid(unsafe_code)]` in protocol crate |
| Node.js runtime (TS SDK/tests) | Node.js | 24.x LTS/Current (>= 22.0.0) | Native TypeScript strip-types execution (`node --test`), zero external runtime deps in core TS codec |

## 2. Dependency Review & Security Policy

1. **Zero mandatory external dependencies in core TS codec:** `sdk/ts` uses only built-in Web/Node APIs (`node:crypto`, `Buffer`, `TextEncoder`) so it can act as a truly independent reference reader/writer with minimal supply-chain surface.
2. **Minimal audited Rust dependencies in `crates/protocol`:** Only widely reviewed crates (`serde`, `serde_json`, `sha2`, `base64`, `hex`, `uuid`, `chrono`, `thiserror`, `percent-encoding`, `rand`). No network, filesystem, OS, database, or model dependencies are permitted in `crates/protocol`.
3. **Lockfile pinning:** `Cargo.lock` is committed once generated; all CI runs validate against locked dependencies.
4. **Synthetic fixtures only:** No real personal data, credentials, private URLs, or proprietary third-party files may enter `fixtures/`.

## 3. Quality Gates

Every change must pass:
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `node --test sdk/ts/src/*.test.ts`
- `node tests/conformance/run-conformance.mjs` (Rust -> TypeScript -> Rust round-trip + negative corpus)
