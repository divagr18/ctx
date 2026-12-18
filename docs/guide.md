# User & Testing Guide

This guide walks you through using `ctx` day-to-day in under 2 minutes, then testing the installed
AI agent MCP server (`ctx-mcp`), local daemon (`ctx-daemon`), browser extension, and portable
`.ctxpack` / `.ctxbackup` tools.

---

## 1. Verify your installation

Open a PowerShell terminal and run `ctx --version`, then `ctx`. You can capture and recall
notes locally without connecting any other tool. Check `ctx health` if you suspect a vault problem.
The MCP server, daemon and browser host are only needed for their respective integrations.

### The interactive Composer

Press **F1** for a quick guide, even while writing. **Esc** returns to your draft.
You can also type `/help` in an empty editor. Use Page Up and Page Down in shorter windows.

Start with a note and press **Enter**. Its new address appears at the top. Keep typing to append to
that address. Use **Ctrl+N** or `/new` for a separate context. The project selection changes when
you save the new context. **Ctrl+F** or `/find` opens recent contexts with fuzzy title and alias search.

| Keys or command | Behavior |
|---|---|
| `/` on an empty line | Filter commands. Arrows move, Enter selects and Esc goes back. |
| `@` at a word boundary or `/add` | Filter the current folder, enter subfolders and choose files. Repeat for more attachments. Backspace with an empty note detaches the last file. |
| Ctrl+J or Alt+Enter | Insert a newline where the terminal supports it. Bracketed pastes stay literal. |
| `//` or `@@` | Enter a literal leading slash or at sign. |
| `/copy` and `/link` | Review filtered Markdown before copying, or copy the local address. |
| `/history`, `/undo`, `/pin` | Browse read-only revisions, confirm undo or toggle pinning. |
| `/share`, `/share-link`, `/share-live` | Review the original snapshot before starting a transfer. Pickup links and live rooms require a self-hosted relay. |
| `/receive` | Leave the Composer for the CLI's private code prompt. |
| `/export` | Confirm a portable archive in the current folder. An existing file is never overwritten. |
| `/doctor`, `/connect`, `/settings` | Check vault integrity, view manual MCP setup, or inspect the saved sharing configuration. |
| `/theme`, `/help`, `/quit` | Change session accent, see shortcuts or leave. |

Use **Esc** or **Ctrl+C** to back out of a menu or leave an empty editor. With a draft, press Esc twice to discard.
**Ctrl+D** exits, with a second press required to discard a draft. Save a draft before switching
contexts or sending a snapshot. The sender and receiver use the regular terminal prompts after
handoff. Run `ctx` again to return. Piped input and `ctx --json` skip the Composer.

By default, `ctx` stores your encrypted vault at `%LOCALAPPDATA%\ctx\vault` using Windows DPAPI.
To experiment in an isolated sandbox without touching your personal vault, set `$env:CTX_VAULT_DIR`
(or pass `--vault <dir>`).

---

## 2. Everyday 2-minute hands-on flow

Copy and paste this into PowerShell to try capture, recall, append, copy (with secret redaction),
link, share/receive, find, undo, trash, and the interactive Composer:

```powershell
$demo = Join-Path $env:TEMP "ctx-playground"
New-Item -ItemType Directory -Force -Path $demo | Out-Null
$env:CTX_VAULT_DIR = Join-Path $demo "vault"
Set-Location $demo

# Create sample files
"ERROR 504 timeout on /checkout`nkey=AKIAIOSFODNN7EXAMPLE" | Set-Content .\trace.log
[System.IO.File]::WriteAllBytes(".\screenshot.png", [byte[]](1..512 | ForEach-Object { $_ % 251 }))

# 1. Save anything (returns a 3-word address and sets it active for this directory)
ctx "Investigating checkout latency" .\trace.log .\screenshot.png

# 2. Add more without repeating the address
ctx add "Found the retry bug"
# Pipe to a specific context without switching the active one
# git diff | ctx add cedar.glass.orbit
"diff --git a/checkout.rs b/checkout.rs`n+retry()" | ctx add

# 3. Recall by typing the three words (replace with the 3 words printed above)
# ctx cedar.glass.orbit

# 4. Copy privacy-filtered Markdown to clipboard (AKIAIOSFODNN7EXAMPLE is redacted!)
ctx copy
Get-Clipboard

# Copy only the ctx:// reference link
ctx link
Get-Clipboard

# 5. Search and undo the last change
ctx find "checkout"
ctx undo

# 6. Open the interactive Composer (/ commands, @ files, Ctrl+F search, Esc back)
ctx

# Clean up sandbox env var when finished
Remove-Item Env:CTX_VAULT_DIR
```

---

## 3. Sharing between two vaults or machines

`ctx` supports three distinct transfer paths with zero silent fallback between them:

### Live internet transfer (4-word PAKE code)

Keep three words for contexts you own, and use four fresh words (`slot.w2.w3.w4`) for a temporary
one-shot invitation across networks. Both peers stay online until the recipient saves the snapshot.
Edits on the sender after code creation never alter the frozen snapshot, and sender only sees
`Saved by recipient` after the receiver commits a durable transactional receipt.

```powershell
# 1. On both computers, opt in to the public relay for four-word transfers
ctx config use-public-relay

# 2. Check the connection
ctx config check

# 3. Preview what will be shared locally (zero network traffic)
ctx share --preview

# 4. Sender creates a temporary 4-word invitation (add --relay-only to hide direct IP hints)
ctx share --internet

# 5. Recipient receives (omit the code for a hidden prompt, or pass --code-stdin)
ctx receive amber.velvet.north.river
```

### Self-hosted sharing

The public relay at `share.divagr.com` accepts four-word transfers only. To use pickup
links or live rooms, [run your own relay](../deploy/sharing/README.md) and configure each
participant with `ctx config set rendezvous-url wss://your-host`. The local `ctx link`
command only copies a context address and works without a relay.

#### Offline pickup links (`ctx share --link`)

Send an encrypted snapshot when the recipient is offline. The 256-bit AES-256-GCM content key stays
in the URL fragment (`#k=...`) and is never sent to the relay. Previewing metadata never consumes
the download count:

```powershell
# Upload (add --qr to also emit a ctx-qr:v1 payload for desktop/mobile handoff)
ctx share --link --max-downloads 1 --qr

# Recipient (CLI or zero-dependency tools/link-receiver/index.html)
ctx receive "ctxlink://v1/...#k=...&t=..."

# Owner revocation (deletes ciphertext on server immediately)
ctx share --revoke-link <pickup_id> --revoke-token <revoke_token>
```

#### Live collaboration (`ctx share --live`)

Opens an encrypted collaboration room built strictly from approved nodes (zero private history or
local device metadata) with read-only default peer access, epoch key rotation on peer revocation,
and explicit owner confirmation before promoting peer edits back into your private capsule:

```powershell
ctx share --live
```

### Trusted-folder sharing (3-word legacy code)

When both machines share a trusted directory, pass `--folder <path>` (or legacy `--relay-dir` /
`CTX_SHARE_DIR`). Three-word codes are always handled locally and never contact a network relay:

```powershell
# Sender
ctx share --folder \\server\trusted-share
#   Ready to share
#   amber.velvet.north
#   Expires in 10 minutes

# Recipient
ctx receive amber.velvet.north --folder \\server\trusted-share
```

### Offline portable `.ctxpack` bundles (zero lock-in)

```powershell
ctx export <alias> --out .\incident.ctxpack
ctx verify .\incident.ctxpack
node "$env:LOCALAPPDATA\ctx\tools\read-ctxpack.mjs" .\incident.ctxpack
ctx import .\incident.ctxpack --as-copy
```

---

## 4. Testing `ctx-mcp` (AI Agent MCP Server)

`ctx-mcp` speaks standard MCP JSON-RPC 2.0 over stdio and enforces default-deny per-client grants.

```powershell
@(
  '{"jsonrpc":"2.0","id":1,"method":"initialize"}'
  '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
  '{"jsonrpc":"2.0","id":3,"method":"resources/list"}'
) -join "`n" | ctx-mcp
```

Notice:
- `notifications/initialized` produces no response (per JSON-RPC 2.0 §4.1).
- `resources/list` returns `[]` for an ungranted `CTX_MCP_CLIENT_ID` (strict default-deny).

Wire into Claude Desktop, Cursor, or any MCP host:

```json
{
  "mcpServers": {
    "ctx": {
      "command": "ctx-mcp",
      "env": {
        "CTX_MCP_CLIENT_ID": "my-agent-client"
      }
    }
  }
}
```

---

## 5. Testing `ctx-daemon` and the Browser Extension

### Local Windows named-pipe daemon

```powershell
$owner = (ctx-daemon --bootstrap-owner | ConvertFrom-Json)
$owner
ctx-daemon
```

`ctx-daemon` binds strictly to your Windows user SID via SDDL with zero network ports opened. Press
`Ctrl+C` to stop it.

### Browser extension (`apps/browser-ext`)

1. Open `chrome://extensions` (or `edge://extensions`), enable **Developer mode**, and click **Load unpacked**.
2. Select `D:\ctx\apps\browser-ext\chrome` (or `firefox` / `safari`).
3. Click the extension popup on any `http://` or `https://` tab to test explicit capture, masked insertion preview, and copy fallback. Incognito and internal browser pages are excluded automatically.

---

## 6. Running the full automated test & conformance suite

From `D:\ctx`:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm run test:ts
npm run conformance
npm run sbom
```

---

## 7. Command cheat sheet

### Everyday commands

| Command | Action |
|---|---|
| `ctx` | Open interactive Composer |
| `ctx "note" file.log` | Capture text, files, URLs, or directories |
| `ctx .` | Capture current directory (skips `.git`, `target`, `node_modules`) |
| `git diff \| ctx` | Capture piped output |
| `ctx <alias>` | View a context |
| `ctx add ...` / `pipe \| ctx add` | Append to the active context |
| `ctx use <alias>` | Switch active context for current project |
| `ctx copy [alias] [--raw]` | Copy privacy-filtered Markdown (`--raw` skips redaction) |
| `ctx link [alias]` | Copy `ctx://<alias>` |
| `ctx share [alias] [--ttl 10]` | Share through a trusted folder |
| `ctx receive <code>` | Claim a shared context |
| `ctx find "query"` | Search across contexts |
| `ctx undo [alias]` | Undo the last change |
| `ctx rm <alias> [--permanent]` | Move to trash (or permanently erase) |
| `ctx text "..."` / `ctx file ...` | Explicit capture overrides |

### Deterministic scripting & vault commands

| Command | Action |
|---|---|
| `ctx create [--alias a.b.c] [--retention ephemeral]` | Create an empty capsule |
| `ctx list [--archived]` | List capsules |
| `ctx inspect <target> [--history]` | Full graph, provenance, hex preview, and revision log |
| `ctx read <target> <node-id>` | Stream raw verified payload bytes to stdout |
| `ctx follow [target] --cursor 0` | Tail committed outbox events |
| `ctx pin <target> [--unpin]` | Pin against retention expiry |
| `ctx archive <target> [--unarchive]` | Archive or restore from trash |
| `ctx export <target> [--out file.ctxpack]` | Export portable `.ctxpack` bundle |
| `ctx verify <bundle.ctxpack>` | Verify bundle integrity & safety |
| `ctx import <bundle> --as-copy \| --restore \| --merge <t>` | Import bundle |
| `ctx backup --out b.ctxbackup --recovery-passphrase <p>` | Create encrypted full-vault backup |
| `ctx restore b.ctxbackup --recovery-passphrase <p>` | Restore backup into `--vault` |
| `ctx health` | Run full cryptographic integrity check |

Add `--json` to any command for machine-readable output.
