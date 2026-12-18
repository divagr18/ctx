<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">
    <img alt="ctx: three words to carry your context anywhere" src="docs/assets/banner-light.png" width="100%">
  </picture>
</p>

<p align="center"><b>Three words to move all your context anywhere and everywhere, securely.</b></p>

<p align="center">
  <a href="https://github.com/divagr18/ctx/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/divagr18/ctx/actions/workflows/ci.yml/badge.svg"></a>
  <a href="#license"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-ff5b35"></a>
  <img alt="Rust 1.87+" src="https://img.shields.io/badge/rust-1.87%2B-121212">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-121212">
</p>

<p align="center">
  <a href="#what-is-ctx">What is ctx</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#surfaces">Where it works</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="docs/guide.md">User &amp; testing guide</a>
</p>

---

## What is ctx?

`ctx` is a local-first context container for everything you are working on right now: notes, terminal
logs, screenshots, binary traces, browser tabs, and the links between them.

Pack them into one encrypted **capsule** and `ctx` gives it a **3-word address** like
`cedar.glass.orbit` (or `ctx://cedar.glass.orbit`). Instead of copy-pasting five things and
re-explaining your problem every time you switch tools, pass those three words to your terminal,
Claude or Cursor (via MCP), your browser, or another PC. Your entire working context moves with you,
versioned locally and with secrets like API keys and local file paths redacted automatically.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/context-compare-dark.png">
    <img alt="Comparing manual copy-paste across tools against ctx's three-word context capsules" src="docs/assets/context-compare-light.png" width="100%">
  </picture>
</p>

<p align="center"><sub>Pack notes, files, logs, and tabs once. Address them with three words across your CLI, AI agents, browser, virtual folders, and paired machines.</sub></p>

## Highlights

- **Three words instead of copy-paste:** every capsule gets a human-readable 3-word address like
  `cedar.glass.orbit` backed by a permanent UUIDv7, plus a plain-text fallback
  `CTX[ctx://cedar.glass.orbit]` that works in any chat, PR, or ticket.
- **One container for mixed work:** store plain text, Markdown, JSON, screenshots, PDFs, opaque
  binary dumps, browser excerpts, and typed edges linking them together, all tracked in immutable
  revisions.
- **Plugs straight into your tools:** ships with an offline CLI (`ctx`), a stdio MCP server for AI
  agents (`ctx-mcp`), a local Windows named-pipe daemon (`ctx-daemon`), a browser extension bridge
  (Chrome, Firefox, Safari), virtual folders, and a TypeScript SDK.
- **Secure by default, out of your way:** everything stays on your machine in an encrypted SQLite +
  AEAD blob vault (Windows DPAPI or Argon2id passphrase). External tools are default-deny and only
  see capsules, nodes, and revisions you grant, with API keys, tokens, local paths, and URL secrets
  scrubbed automatically.
- **Moves across machines with zero lock-in:** deterministic 3-way merge, paired-device LAN sync
  with SAS verification, scoped snapshots, an optional zero-plaintext E2EE rendezvous relay, and
  standard `.ctxpack` ZIP bundles you can read forever with zero dependencies.

## Installation

```powershell
# Windows (release installer)
powershell -ExecutionPolicy ByPass -c "irm https://raw.githubusercontent.com/divagr18/ctx/main/install.ps1 | iex"
```

```sh
# Linux (release installer)
curl -LsSf https://raw.githubusercontent.com/divagr18/ctx/main/install.sh | sh
```

Or build and install straight from source (Rust 1.87+):

```powershell
# Windows local build + per-user PATH install
cargo build --workspace --release
powershell -ExecutionPolicy Bypass -File packaging\install-windows.ps1
```

The release scripts verify the download's SHA-256 checksum (and its
[build provenance](docs/security.md#verifying-downloads) when the GitHub CLI is installed). Set
`CTX_VERSION` to pin a version or `CTX_INSTALL_DIR` to choose where it goes.

## Quick start

**1. Create a capsule.** `ctx` gives it a 3-word address (auto-generated, or pick your own):

```powershell
ctx create --alias cedar.glass.orbit
```

**2. Pack anything into it: notes, logs, binary files, and edges linking them together:**

```powershell
"Latency spike on checkout-api; trace attached." | ctx add cedar.glass.orbit --stdin --node-id note-1
ctx add cedar.glass.orbit --file .\trace.bin --node-id trace-1 --relation explains --target-node note-1
```

**3. Use those 3 words anywhere: inspect in terminal, hand to Claude/Cursor via `ctx-mcp`, or export a portable `.ctxpack`:**

```powershell
ctx inspect cedar.glass.orbit --history
ctx export cedar.glass.orbit --out .\incident.ctxpack
ctx verify .\incident.ctxpack
ctx health
```

<p align="center">
  <img alt="Terminal: ctx create, ctx add, ctx inspect, ctx export, ctx verify, and ctx health" src="docs/assets/demo-terminal.png" width="100%">
</p>

<p align="center"><sub>Creating, linking, inspecting, and exporting a 3-word capsule offline in seconds.</sub></p>

### More examples

```powershell
ctx list                                                        # list your capsules and revision counts
ctx read cedar.glass.orbit note-1                               # pipe raw verified bytes anywhere
ctx follow cedar.glass.orbit --cursor 0                         # stream live committed changes
ctx import .\incident.ctxpack --as-copy                         # fork a shared bundle with fresh IDs
ctx backup --out .\vault.ctxbackup --recovery-passphrase "..."  # encrypted backup for another machine
ctx restore .\vault.ctxbackup --recovery-passphrase "..."       # restore & verify on a clean PC
```

Want a full hands-on walkthrough for CLI, `ctx-mcp`, `ctx-daemon`, browser capture, and `.ctxpack`
exit reading? See the [user & testing guide](docs/guide.md).

## Surfaces

| Where you work | Binary / Package | What it does |
|---|---|---|
| Terminal & scripts | `ctx` (`crates/cli`) | Create 3-word capsules, add text/files/edges, inspect (safe text + hex), read, follow, pin, archive, export, import, backup, restore |
| AI agents (Claude, Cursor, IDEs) | `ctx-mcp` (`crates/mcp`) | Stdio MCP JSON-RPC 2.0 server with 8 scoped tools, live resource subscriptions, token budgets, and automatic secret redaction |
| Local background bus | `ctx-daemon` (`crates/daemon`) | Local-only Windows user-SID named-pipe RPC, client enrollment, live event streams, instant grant revocation |
| Browser (Chrome, Firefox, Safari) | `ctx-native-host` + `apps/browser-ext` | Explicit tab/selection capture, incognito exclusion, preview-before-insert, and tab+origin-bound Web Bridge |
| Smart projections & lenses | `crates/projection` | Render any capsule to budgeted Markdown, PlainText, SanitizedHtml, or JSON with 5 lenses, auto-redaction, and reversible maps |
| Filesystem & desktop | `crates/vfs` + `apps/windows-tray` | Revision-pinned virtual folders, reversible editable Markdown sync, eager masked clipboard, inspect-only `ctx://` deep links |
| Multi-device & sharing | `crates/replication` + `relay` | 3-way merge, convergent replica log, paired-device LAN sync (SAS + AEAD), scoped snapshots, isolated live shares, E2EE relay |
| TypeScript & mobile | `sdk/ts` + `apps/mobile-companion` | Independent TypeScript URI/manifest codec, safe retry client, and biometric-gated offline mobile capture queue |
| Zero-lock-in exit | `tools/export-reader/read-ctxpack.mjs` | Zero-dependency Node.js verifier/reader for `.ctxpack` files even if you uninstall ctx |

## How it works

You throw heterogeneous working context into one capsule. `ctx` hashes, encrypts, and versions it
locally, then lets you pull the exact slice any tool needs using three words:

```text
┌───────────────────────────┐     ┌─────────────────────────┐     ┌────────────────────────┐
│ Everything you're using   │     │ ctx://cedar.glass.orbit │     │ Everywhere you work    │
│                           │     │                         │     │                        │
│ • Notes, code, logs       │ ──► │ • Local encrypted vault │ ──► │ • Terminal (`ctx`)     │
│ • Screenshots & binaries  │     │ • Immutable revisions   │     │ • AI agents (`ctx-mcp`)│
│ • Browser tabs & links    │     │ • Per-tool grant scope  │     │ • Browser / VFS / Tray │
│ • Typed graph edges       │     │ • Auto secret redaction │     │ • Other PCs / .ctxpack │
└───────────────────────────┘     └─────────────────────────┘     └────────────────────────┘
```

The [protocol specs](spec/) (`URI.md`, `ENVELOPE.md`, `OPERATIONS.md`) freeze the 3-word `ctx://`
URI grammar and v1.0 manifest format independently of any UI or profile.

## Safety built in

Security runs automatically underneath so you can move context everywhere without second-guessing
what is inside:

- **Zero plaintext in SQLite:** every manifest, op, grant, and blob over 4 KiB is AEAD-encrypted
  with HKDF-separated keys wrapped by Windows DPAPI or Argon2id. Full-text search lives in memory
  only while unlocked.
- **Default-deny for external tools:** AI agents and browser tabs see nothing until granted access
  to specific capsules, nodes, or revisions, with uniform `NOT_FOUND` responses and instant live
  revocation.
- **Auto-redaction & prompt isolation:** API keys, PEM keys, tokens, local paths, and URL secrets
  are scrubbed automatically (with optional destination-bound reversible maps). Untrusted external
  text is isolated and HTML passes through a strict allowlist tokenizer.
- **Hostile-input hardened:** `.ctxpack` and `.ctxbackup` reject path traversal, Windows device
  names, symlinks, ZIP64 tricks, and zip bombs before writing to disk.

The [security checklist](docs/security.md) maps every invariant to the code and test that enforces
it.

## When not to use it

- **You want a hosted cloud team wiki:** `ctx` is local-first by design. Even the optional relay
  only moves transient opaque E2EE envelopes.
- **You want background screen or clipboard scraping:** `ctx` never scrapes in the background.
  Every capture is triggered explicitly by you.
- **You want Google Docs style concurrent keystroke co-editing:** `ctx` uses immutable revisions,
  explicit 3-way merge, and isolated live-share spaces with owner confirmation.

## FAQ

**What is `cedar.glass.orbit`?** It is an example 3-word capsule address. When you run `ctx create`,
`ctx` assigns a memorable 3-word handle (from a curated wordlist) that maps to a permanent UUIDv7
underneath. Instead of pasting a 36-character UUID or re-uploading six files every time you switch
tools, you just reference those three words.

**Where does my data live?** Locally on your machine (`%LOCALAPPDATA%\ctx\vault` on Windows by
default, or any folder via `--vault` / `CTX_VAULT_DIR`). No account, no cloud database, no open
network ports.

**Can an AI agent connected over `ctx-mcp` read everything?** No. `ctx-mcp` checks active grants on
every request and only exposes capsules, nodes, and revisions you explicitly granted, automatically
redacted and fitted to its token budget.

**What if I stop using ctx?** Run `ctx export` to save standard `.ctxpack` ZIP bundles. Any ZIP
tool, or the bundled zero-dependency `tools/export-reader/read-ctxpack.mjs`, reads and verifies
them forever.

## Verification

Measured locally on Windows 11 (x64 NVMe SSD, `rustc 1.87.0`, `node v24.11.1`):

| Suite | Result |
|---|---|
| Rust workspace (`cargo clippy --all-targets -D warnings`, `cargo test --workspace`) | **37/37** integration & audit regression tests passing, **0 warnings** |
| TypeScript & Node suites (`sdk/ts`, `browser-ext`, `mobile-companion`, `export-reader`) | **9/9** tests passing |
| Cross-language conformance (`tests/conformance/run-conformance.mjs`) | **52/52** `Rust <-> TypeScript <-> Rust` checks passing |
| Storage baseline spike (`tests/spikes/spike_storage_baseline.mjs`, 10,000 capsules) | **< 2 ms** indexed lookups |

<details>
<summary>Run every check locally</summary>

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm run test:ts
npm run conformance
npm run sbom
```

</details>

## Documentation

- [User & testing guide](docs/guide.md): full hands-on testing flow, CLI cheat sheet, MCP & daemon setup
- [Security checklist](docs/security.md): threat invariants mapped to code and tests, plus download verification
- [Protocol specs](spec/): `URI.md`, `ENVELOPE.md`, `OPERATIONS.md`, `THREAT_MODEL.md`, and JSON Schema
- [Architecture decisions](spec/decisions/): ADRs 001 to 008
- [Operating runbooks](docs/RUNBOOKS.md): recovery, key rotation, enterprise policy, and incident playbooks
- [Launch kit](docs/assets/launch/): social launch cards, platform banners, and contact sheet (`docs/assets/launch-options.png`)
- [Changelog](CHANGELOG.md)

## Platform support

Windows (x64, NTFS, DPAPI + user-SID named pipes) ships with every feature including `ctx-daemon`,
the Windows tray controller, and Chromium Native Messaging. Linux (x64) builds and runs the CLI,
protocol/store/policy/projection/VFS/replication crates, `ctx-mcp`, `ctx-native-host`, TypeScript
SDK, and standalone `.ctxpack` reader.

## Contributing

Issues and pull requests are welcome. Before opening a PR, please run `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and
`npm run conformance`.

To build from source, you need Rust 1.87+ (plus MSVC build tools on Windows) and Node.js 22+:

```powershell
cargo build --workspace --release
```

<details>
<summary><b>Repository layout</b></summary>

| Path | What |
|---|---|
| `crates/protocol` | Frozen 3-word `ctx://` URI parser, v1.0 manifest codec, canonical JSON & graph identity |
| `crates/store` | SQLite WAL + DPAPI/Argon2id keyring, HKDF key separation, AEAD blob vault, `.ctxpack` & `.ctxbackup` |
| `crates/policy` | Default-deny principal policy engine, grant intersection, content-free audit log, enterprise policy |
| `crates/daemon` | Windows user-SID SDDL named-pipe IPC server, framed RPC, live subscriptions & revocation |
| `crates/cli` | The offline `ctx` command and safe text/hex inspector |
| `crates/projection` | Token/byte-budgeted renderers, secret/path/URL/PII redaction, reversible maps, HTML tokenizer, lenses |
| `crates/mcp` | Stdio MCP JSON-RPC 2.0 server, resource subscriptions, and loopback HTTP guard |
| `crates/native-host` | Chromium Native Messaging 4-byte framed bridge with gesture & incognito guards |
| `crates/vfs` | Virtual folder projection, filename sanitization, reversible editable Markdown, desktop capture guard |
| `crates/replication` | 3-way merge, convergent replica log, SAS + AEAD LAN sync, scoped snapshots & live sharing |
| `relay/` | Zero-plaintext self-hosted E2EE rendezvous mailbox service |
| `apps/windows-tray` | Windows tray controller, eager clipboard output, and inspect-only deep link handler |
| `apps/browser-ext` | MV3 Chrome/Firefox/Safari extension manifests, popup UI, and `(tabId, frameId)` Web Bridge |
| `apps/mobile-companion` | Mobile companion client with biometric lock, offline queue, metered deferral, and revocation wipe |
| `sdk/ts` | Independent TypeScript protocol codec and safe retry client |
| `tools/export-reader` | Zero-dependency standalone Node.js `.ctxpack` verifier & reader |
| `profiles/` | Optional declarative profiles (`debugging`, `research`, `creative`) |
| `docs/assets/launch` | Full generative launch graphics suite (6 card styles + social headers + contact sheet) |
| `spec/` & `fixtures/` | Formal RFC-CTX-001 specs, ADRs, JSON Schema, and shared cross-language test corpus |

</details>

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT),
at your option.

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion
in this work, as defined in the Apache-2.0 license, shall be dual licensed as above, without any
additional terms or conditions.

<p align="center"><sub>Made by <a href="https://github.com/divagr18">Divyansh Agrawal</a>.</sub></p>
