<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.png">
    <img alt="ctx: Move your context anywhere in three words" src="docs/assets/banner-light.png" width="100%">
  </picture>
</p>

<p align="center"><b>Three words to capture, recall, and securely transfer all your working context anywhere.</b></p>

<p align="center">
  <a href="https://github.com/divagr18/ctx/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/divagr18/ctx/actions/workflows/ci.yml/badge.svg"></a>
  <a href="#license"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-ff5b35"></a>
  <img alt="Rust 1.87+" src="https://img.shields.io/badge/rust-1.87%2B-121212">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-121212">
</p>

<p align="center">
  <a href="#what-is-ctx">What is ctx?</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#everyday-commands">Commands</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#four-surfaces">Where it works</a> ·
  <a href="#faq">FAQ</a> ·
  <a href="docs/guide.md">Guide</a>
</p>

---

## What is `ctx`?

**`ctx` is a local-first context manager and encrypted transfer bus for your terminal, browser, desktop, and AI tools.**

When you debug an incident, review a PR, or hand off work to an AI agent or teammate, your real working context is scattered across terminal logs, diffs, screenshots, URLs, and notes. Re-gathering and pasting it into every tool wastes time and leaks API keys or local paths.

`ctx` bundles everything about a task into one encrypted local context with a memorable **three-word address** (like `cedar.glass.orbit`), so you can:

- **Capture & recall locally:** Save notes, files, screenshots, directories, URLs, or piped output in one command, stored in an OS-keyring-encrypted local vault with zero cloud or account required.
- **Move across tools & AI agents:** Recall by three words anywhere, copy privacy-filtered Markdown (`ctx copy` auto-redacts secrets and local paths), or wire directly into Claude Desktop, Cursor, VS Code, Codex, and Chrome (`ctx connect`).
- **Transfer securely across machines.** Use a temporary four-word code while both people are online, or export a `.ctxpack` file for offline use. [Self-hosted relays](deploy/sharing/README.md) also support pickup links and live rooms.

## Quick start

Works right after install with no account, no cloud setup, and no pre-existing files:

```powershell
# 1. Save a note locally.
ctx "Checkout latency jumped after deploy"
# ✓ cedar.glass.orbit

# 2. Recall it by those three words.
ctx cedar.glass.orbit

# 3. Append piped output or any file to the active context.
git diff | ctx add
ctx add .\trace.log .\screenshot.png

# 4. Copy privacy-filtered Markdown (secrets & paths auto-redacted).
ctx copy
```

Save notes, files, images, URLs, or piped output together under a **three-word local address** (`cedar.glass.orbit`).
Use `ctx link` to copy a local `ctx://cedar.glass.orbit` reference, `ctx copy` for a filtered pasteable summary, or `ctx share` to send an encrypted snapshot (4 temporary words online, or 3 words in a local folder).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/context-compare-dark.png">
    <img alt="Save a note and trace.log together, then type ctx cedar.glass.orbit to recall both" src="docs/assets/context-compare-light.png" width="100%">
  </picture>
</p>

## Three actions: capture, recall, share

### 1. Capture: just give it something

```powershell
ctx "checkout latency issue"
# ✓ cedar.glass.orbit

ctx .\trace.log
ctx .\screenshot.png .\trace.log "Something's broken here"
git diff | ctx
ctx https://github.com/divagr18/ctx/issues/42
ctx .
```

No `create`, no `--stdin`, no MIME types. `ctx .` captures the current directory while automatically
skipping `.git`, `target`, `node_modules`, and hidden files. Every new capture becomes the active
context for your current project directory so separate projects never collide.

### 2. Recall and continue

```powershell
ctx cedar.glass.orbit
```

```text
  cedar.glass.orbit                         2m ago

  [note]  Investigating a bug
  [file]  trace.log                         14 KB
  [img]   screenshot.png                    218 KB

  3 items · 232 KB
```

Keep adding to the active context without repeating the address:

```powershell
ctx add "Found the root cause"
ctx add .\fix.patch
git diff | ctx add
ctx use amber.brook.cedar   # switch active context for this project
```

### 3. Copy and share

```powershell
ctx copy                    # copy privacy-filtered Markdown (secrets & paths auto-redacted)
ctx copy --raw              # copy unredacted content
ctx link                    # copy only ctx://cedar.glass.orbit
```

Share a frozen snapshot across networks using a temporary **four-word** PAKE invitation (no account
or shared drive required; both peers stay online until saved):

```powershell
# Opt in to the hosted public relay (one-time) or point to your own self-hosted relay
ctx config use-public-relay
# Or self-hosted: ctx config set rendezvous-url wss://share.yourdomain.example
ctx config check

# On sender (use --preview to inspect item count & size locally first)
ctx share --internet
#   Sharing cedar.glass.orbit
#   3 items · 232 KB · original content (may contain secrets)
#   Code   amber.velvet.north.river
#   Waiting up to 10m · Ctrl+C cancels
#   ✓ Saved by recipient

# On recipient (omit code for a hidden prompt, or pass --code-stdin)
ctx receive amber.velvet.north.river
#   3 items · 232 KB
#   Save as a new context? [Y/n]
#   ✓ Saved as quiet.river.stone
#   ✓ Active in this project
```

Trusted-folder sharing (`ctx share --folder <path>`, or `CTX_SHARE_DIR`) with legacy three-word
codes remains supported offline with zero network traffic. See
[sharing guide](docs/guide.md#3-sharing-between-two-vaults-or-machines) and
[privacy & operations](docs/sharing/PRIVACY_AND_OPERATIONS.md).

### 4. Discover: just type `ctx`

Run **`ctx`** in a terminal and start typing. **Enter** saves your first note and shows its
three-word address. Later notes go to the context shown at the top. Type **`@`** to attach
a file, **`/`** to explore commands, or **Ctrl+F** to switch contexts. Try **`/copy`**
for a filtered preview or **`/share`** to choose a transfer method.
[Composer shortcuts](docs/guide.md#the-interactive-composer)

<p align="center">
  <img alt="Terminal: ctx capture, recall, add, copy, and share" src="docs/assets/demo-terminal.png" width="100%">
</p>

<p align="center"><sub>Capture, append, recall, redact-on-copy, and share in seconds with zero flags to memorize.</sub></p>

## Everyday commands

| Command | Action |
|---|---|
| `ctx` | Open the interactive Composer |
| `ctx "anything"` | Capture text |
| `ctx file.pdf` | Capture a file |
| `ctx .` | Capture the current directory |
| `anything \| ctx` | Capture piped output |
| `ctx cedar.glass.orbit` | View context |
| `ctx add ...` | Append to the active context |
| `ctx use <name>` | Switch active context for this project |
| `ctx copy` | Copy privacy-filtered content to clipboard |
| `ctx link` | Copy `ctx://<name>` reference to clipboard |
| `ctx paste` | Explicitly capture clipboard text or PNG screenshot |
| `ctx diff [name]` | Compare revisions without mutating head |
| `ctx share --internet` | Send a four-word invitation while both peers are online. Add `--qr` for a terminal QR code. |
| `ctx share --link` / `ctx share --live` | Self-hosted relays only. Create an offline pickup link or start a live room. |
| `ctx receive [code \| link \| qr]` | Receive via hidden prompt, 4-word code, `ctxlink://`, `ctx-qr:v1`, or 3-word folder |
| `ctx config set / show / check / use-public-relay` | Configure share mode, hosted or self-hosted relay, and connectivity check |
| `ctx connect [client]` / `ctx disconnect <client>` | Connect or disconnect Claude Desktop, Cursor, Claude Code, VS Code, Codex, Chrome, or Edge |
| `ctx doctor` (`--fix`, `--report`, `--online`) | Local installation diagnostics, safe metadata repair, and redacted support report |
| `ctx update` / `ctx completions <shell>` | Channel-aware upgrade guidance and static shell completions |
| `ctx migrate-vault` | Safely migrate a legacy working-directory vault |
| `ctx find "query"` | Search across contexts |
| `ctx undo` | Undo the last change |
| `ctx rm <name>` | Move context to trash (`--permanent` to erase) |
| `ctx text "..."` / `ctx file ...` | Explicit capture overrides |

### Predictable argument resolution

When you run `ctx <arg>`, it resolves in a strict 5-step order:

1. Explicit commands and flags (`add`, `copy`, `share`, `--help`, etc.).
2. Existing filesystem paths (files or directories).
3. Valid registered context aliases (`cedar.glass.orbit`, `ctx://...`, or UUIDs).
4. URLs (`http://` or `https://`).
5. Literal text.

If you pass an unresolved 3-word alias (like `red.blue.green`) or a missing file-like path (like
`report.pdf`), `ctx` refuses to silently create a junk context and suggests `ctx text "..."` or
`ctx find` instead.

Explicit scripting commands (`ctx create`, `ctx inspect`, `ctx read`, `ctx follow`, `ctx export`,
`ctx verify`, `ctx import`, `ctx pin`, `ctx archive`, `ctx backup`, `ctx restore`, `ctx health`,
plus `--json` on every command) remain available for automation and deterministic pipelines.

## Installation

```powershell
# Windows (release installer)
powershell -ExecutionPolicy ByPass -c "irm https://raw.githubusercontent.com/divagr18/ctx/main/install.ps1 | iex"
```

```sh
# macOS or Linux (release installer)
curl -LsSf https://raw.githubusercontent.com/divagr18/ctx/main/install.sh | sh
```

The installers verify the archive's SHA-256 checksum. Set `CTX_INSTALL_DIR` to choose a
location. To pin a release, pass `-Version 0.1.0` to the downloaded PowerShell script or
`--version 0.1.0` to the shell script. You can also
[verify the build provenance](docs/security.md#verifying-downloads).

### Package managers

| Channel | Install |
| --- | --- |
| [Homebrew](https://github.com/divagr18/homebrew-tap) | `brew install divagr18/tap/ctx` |
| [npm](https://www.npmjs.com/package/@divagr18/ctx) | `npm install -g @divagr18/ctx` |

WinGet is [under review](https://github.com/microsoft/winget-pkgs/pull/510295).
On Windows you can use the PowerShell installer above.

### Build from source

With Rust 1.87 or newer, run the following from the repository root on Windows.

```powershell
cargo build --workspace --release
powershell -ExecutionPolicy Bypass -File packaging\install-windows.ps1
```

## Four surfaces, one mental model

The terminal is only one way in. Every surface shares the same encrypted local store and 3-word
addresses:

| Intent | Terminal (`ctx`) | Desktop (`apps/windows-tray` + VFS) | Browser (`apps/browser-ext`) | AI agent (`ctx-mcp`) |
|---|---|---|---|---|
| Capture | `ctx file.pdf` | Tray capture & virtual folders | Select text or tab -> Save to ctx | Scoped MCP write tools |
| Recall | `ctx cedar.glass.orbit` | Inspect-only `ctx://` deep links | Open `ctx://...` preview | Read via MCP resources |
| Append | `ctx add` | Reversible editable Markdown sync | Add to active context | Commit via MCP |
| Copy | `ctx copy` | Eager masked clipboard | Preview-before-insert | Token-budgeted projection |
| Share | `ctx share` / `ctx receive` | LAN sync (SAS + AEAD) & `.ctxpack` | Copy `ctx://` link | Default-deny grant check |

## Safety built in, invisible until you need it

Everything runs locally and safely underneath without getting in your way:

- **Zero plaintext in SQLite:** every manifest, edit, grant, and blob over 4 KiB is AEAD-encrypted
  with HKDF-separated keys wrapped by Windows DPAPI or Argon2id. Full-text search stays in memory
  only while unlocked.
- **Auto-redaction on copy and projection:** API keys, PEM keys, tokens, local paths, and URL
  secrets are scrubbed automatically before leaving your vault (`ctx copy --raw` opts out locally).
- **Default-deny for AI agents & browser tabs:** `ctx-mcp` and `ctx-native-host` expose zero data
  until you grant access to specific contexts, nodes, or revisions, with instant live revocation.
- **Zero lock-in:** `ctx export` writes standard `.ctxpack` ZIP bundles verified against traversal,
  symlinks, and zip bombs, readable forever with the bundled zero-dependency
  `tools/export-reader/read-ctxpack.mjs`.

See the [security checklist](docs/security.md) for every invariant mapped to code and tests, or
[spec/](spec/) for the formal RFC-CTX-001 wire specification.

## FAQ

**What is `cedar.glass.orbit`?** It is a generated 3-word address for a saved context. Underneath,
`ctx` stores a permanent UUIDv7 and immutable revision history, so you never have to copy-paste
UUIDs or re-upload files when switching tools.

**Where does my data live?** Locally on your machine (`%LOCALAPPDATA%\ctx\vault` on Windows by
default, or any folder via `--vault` / `CTX_VAULT_DIR`). No account, no cloud database, no open
network ports.

**Can an AI agent connected over `ctx-mcp` read everything?** No. `ctx-mcp` checks active grants on
every request and only exposes contexts, items, and revisions you explicitly granted, automatically
redacted and fitted to its token budget.

**What if I accidentally delete or edit something?** `ctx undo` rolls back the last change
non-destructively, and `ctx rm` moves a context to trash (recoverable with
`ctx archive --unarchive <alias>`) unless you pass `--permanent`.

## Verification

Measured locally on Windows 11 (x64 NVMe SSD, `rustc 1.87.0`, `node v24.11.1`):

| Suite | Result |
|---|---|
| Rust workspace (`cargo clippy --all-targets --locked -D warnings`, `cargo test --workspace --locked`) | See the latest CI run for passing tests and lint results |
| TypeScript & Node suites (`sdk/ts`, `browser-ext`, `mobile-companion`, `export-reader`, `link-receiver`) | **11/11** tests passing |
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

- [User & testing guide](docs/guide.md): hands-on testing flow, everyday & scripting cheat sheets, MCP & daemon setup
- [Security checklist](docs/security.md): threat invariants mapped to code and tests, plus download verification
- [Protocol specs](spec/): `URI.md`, `ENVELOPE.md`, `OPERATIONS.md`, `THREAT_MODEL.md`, and JSON Schema
- [Architecture decisions](spec/decisions/): ADRs 001 to 008
- [Sharing privacy & operations](docs/sharing/PRIVACY_AND_OPERATIONS.md): threat boundary, canary audit, self-hosting (`deploy/sharing/`), and incident runbook
- [Operating runbooks](docs/RUNBOOKS.md): recovery, key rotation, enterprise policy, and incident playbooks
- [Launch kit](docs/assets/launch/): social launch cards, platform banners, and contact sheet (`docs/assets/launch-options.png`)
- [Changelog](CHANGELOG.md)

## Contributing

Issues and pull requests are welcome. Before opening a PR, please run `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and
`npm run conformance`.

<details>
<summary><b>Repository layout</b></summary>

| Path | What |
|---|---|
| `crates/cli` | Everyday `ctx` CLI, smart capture/recall, interactive Composer, clipboard copy/link, ephemeral share/receive |
| `crates/protocol` | Frozen 3-word `ctx://` URI parser, v1.0 manifest codec, canonical JSON & graph identity |
| `crates/store` | SQLite WAL + DPAPI/Argon2id keyring, HKDF key separation, AEAD blob vault, `.ctxpack` & `.ctxbackup` |
| `crates/policy` | Default-deny principal policy engine, grant intersection, content-free audit log, enterprise policy |
| `crates/daemon` | Windows user-SID SDDL named-pipe IPC server, framed RPC, live subscriptions & revocation |
| `crates/projection` | Token/byte-budgeted renderers, secret/path/URL/PII redaction, reversible maps, HTML tokenizer, lenses |
| `crates/mcp` | Stdio MCP JSON-RPC 2.0 server, resource subscriptions, and loopback HTTP guard |
| `crates/native-host` | Chromium Native Messaging 4-byte framed bridge with gesture & incognito guards |
| `crates/vfs` | Virtual folder projection, filename sanitization, reversible editable Markdown, desktop capture guard |
| `crates/replication` | 3-way merge, convergent replica log, SAS + AEAD LAN sync, scoped snapshots & live sharing |
| `crates/transfer` | Four-word SPAKE2 PAKE pairing, offline `--link` pickup, live collaboration rooms, QR handoff, `ctx-share-server`, legacy folder adapter |
| `deploy/sharing` | Reproducible Dockerfile, Compose stack, and Prometheus alerts for self-hosting `ctx-share-server` |
| `tools/link-receiver` | Zero-dependency WebCrypto receiver for `ctxlink://v1/...#k=...` offline pickup links |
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
