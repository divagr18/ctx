# Changelog

All notable changes to ctx. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, minor versions may
change the CLI; the `ctx://` URI grammar and v1.0 manifest contract are frozen.

## [0.1.0] - 2026-12-18

The first release.

### Protocol & cross-language contract
- Frozen `ctx://` URI grammar (`spec/URI.md`), version 1.0 manifest envelope (`spec/ENVELOPE.md`),
  and core operations (`spec/OPERATIONS.md`), with JSON Schema validation and unknown-field
  preservation.
- Independent Rust (`crates/protocol`) and TypeScript (`sdk/ts`) codecs verified by a 52-check
  bidirectional conformance suite (`Rust <-> TypeScript <-> Rust`) with zero profile dependency.

### Encrypted local vault & portable `.ctxpack` bundles
- Local SQLite WAL + AEAD-encrypted blob vault (`crates/store`) with Windows DPAPI and Argon2id
  passphrase protectors, HKDF domain-separated DB and object keys, and zero plaintext payload data
  stored in `vault.sqlite` on disk.
- Atomic, crash-safe master key rotation across all blobs and encrypted SQLite tables, device-independent
  encrypted `.ctxbackup` export/restore, orphan blob GC, and retention sweeps (`active`, `ephemeral`,
  `pinned`, `archived`).
- Portable `.ctxpack` export, verification, and import (`--as-copy`, `--restore`, `--merge`) with
  strict entry allowlisting, zip-bomb ratio/budget enforcement, and a standalone zero-dependency
  Node.js exit reader (`tools/export-reader/read-ctxpack.mjs`).

### Default-deny policy, local IPC daemon & MCP server
- Default-deny principal policy engine (`crates/policy`) with grant intersection, anti-existence-oracle
  `NOT_FOUND` enforcement, browser origin binding, minimal content-free audit logging, and fail-closed
  enterprise managed policy loading.
- Local-only Windows user-SID SDDL named-pipe daemon (`ctx-daemon`) with framed RPC, live event
  subscriptions, immediate revocation disconnects, and `--bootstrap-owner` session bootstrapping.
- Stdio MCP JSON-RPC 2.0 server (`ctx-mcp`) exposing 8 scoped tools, subscribed resources with
  `notifications/resources/updated`, live per-request grant reload, and strict loopback HTTP guards.

### Projection, redaction, desktop, VFS & replication
- Deterministic token/byte-budgeted projection engine (`crates/projection`) with secret, local path,
  URL parameter/fragment/userinfo, and PII redaction, destination-bound encrypted reversible redaction
  maps, tokenizer-based allowlist HTML sanitization, and prompt-injection isolation.
- Optional declarative profiles (`debugging`, `research`, `creative`) and 5 replaceable lenses.
- Windows tray controller (`apps/windows-tray`), Chromium Native Messaging host (`ctx-native-host`),
  MV3 Chrome/Firefox/Safari browser extension shell (`apps/browser-ext`) with `(tabId, frameId)`
  Web Bridge guards, virtual folder projection & reversible Markdown reconciliation (`crates/vfs`),
  3-way merge & convergent LAN sync (`crates/replication`), zero-plaintext E2EE rendezvous relay
  (`relay`), and mobile companion offline queue (`apps/mobile-companion`).

[0.1.0]: https://github.com/divagr18/ctx/releases/tag/v0.1.0
