# User & Testing Guide

This guide walks you through testing every installed component of `ctx` hands-on on Windows (or
Linux) and using it day-to-day across your CLI, AI agents (`ctx-mcp`), local daemon (`ctx-daemon`),
browser extension, and portable `.ctxpack` bundles.

---

## 1. Verify your installation

Open any PowerShell terminal and verify the 4 installed executables resolve on `PATH`:

```powershell
Get-Command ctx, ctx-daemon, ctx-mcp, ctx-native-host | Select-Object Name, Source
ctx --version
ctx health
```

By default, `ctx` stores your encrypted vault at `%LOCALAPPDATA%\ctx\vault` using Windows DPAPI
(`CryptProtectData`). To run isolated experiments without touching your personal vault, pass
`--vault <dir>` (or set `$env:CTX_VAULT_DIR`).

---

## 2. Full hands-on testing flow (5 minutes)

Run this copy-pasteable PowerShell flow to test the entire local lifecycle in a clean sandbox vault:

```powershell
$demo = Join-Path $env:TEMP "ctx-playground"
New-Item -ItemType Directory -Force -Path $demo | Out-Null
$vault = Join-Path $demo "vault"

# 1. Create a capsule with a readable 3-word alias
$cap = (ctx --vault $vault create --alias cedar.glass.orbit --json | ConvertFrom-Json)
$cap

# 2. Add a text note (including a synthetic secret to verify encryption at rest)
"Checkout latency 420ms. Synthetic key: AKIAIOSFODNN7EXAMPLE" |
  ctx --vault $vault add $cap.uri --stdin --node-id incident-note

# 3. Add a binary attachment (>4 KiB so it offloads into an AEAD-encrypted blob)
$bin = Join-Path $demo "trace.bin"
[System.IO.File]::WriteAllBytes($bin, [byte[]](1..8192 | ForEach-Object { $_ % 251 }))
ctx --vault $vault add $cap.uri --file $bin --node-id trace-1 --relation explains --target-node incident-note

# 4. Inspect nodes, edges, provenance, safe previews, and revision history
ctx --vault $vault inspect $cap.uri --history

# 5. Prove ZERO plaintext is stored in vault.sqlite on disk!
$dbBytes = [System.IO.File]::ReadAllBytes((Join-Path $vault "vault.sqlite"))
$dbText = [System.Text.Encoding]::ASCII.GetString($dbBytes)
"Plaintext leaked in SQLite? " + $dbText.Contains("AKIAIOSFODNN7EXAMPLE")  # MUST be False!

# 6. Read back raw verified bytes of a node
ctx --vault $vault read $cap.uri incident-note

# 7. Tail committed outbox events from cursor 0
ctx --vault $vault follow $cap.uri --cursor 0

# 8. Export a portable .ctxpack bundle, verify it with ctx AND the zero-dependency exit reader
$pack = Join-Path $demo "incident.ctxpack"
ctx --vault $vault export $cap.uri --out $pack
ctx verify $pack
node "$env:LOCALAPPDATA\ctx\tools\read-ctxpack.mjs" $pack

# 9. Import as a fresh copy (fork) and pin it against retention expiry
$fork = (ctx --vault $vault import $pack --as-copy --json | ConvertFrom-Json)
ctx --vault $vault pin $fork.capsuleId
ctx --vault $vault list

# 10. Create a device-independent encrypted backup & restore into a brand-new vault
$bak = Join-Path $demo "vault.ctxbackup"
$restoredVault = Join-Path $demo "restored-vault"
ctx --vault $vault backup --out $bak --recovery-passphrase "my-strong-recovery-pass"
ctx --vault $restoredVault restore $bak --recovery-passphrase "my-strong-recovery-pass"
ctx --vault $restoredVault health
```

---

## 3. Testing `ctx-mcp` (AI Agent MCP Server)

`ctx-mcp` speaks standard MCP JSON-RPC 2.0 over stdio and enforces default-deny per-client grants.

### Quick stdio handshake test

```powershell
$env:CTX_VAULT_DIR = $vault
@(
  '{"jsonrpc":"2.0","id":1,"method":"initialize"}'
  '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
  '{"jsonrpc":"2.0","id":3,"method":"resources/list"}'
) -join "`n" | ctx-mcp
Remove-Item Env:CTX_VAULT_DIR
```

Notice:
- `notifications/initialized` produces **no** JSON-RPC response (per JSON-RPC 2.0 §4.1).
- `resources/list` returns `[]` for an ungranted `CTX_MCP_CLIENT_ID` (strict default-deny).

### Wiring into an MCP host (Claude Desktop, Cursor, Antigravity, etc.)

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

## 4. Testing `ctx-daemon` (Local Windows Named-Pipe Authority)

1. Bootstrap an initial `OwnerUi` session token on a vault:

```powershell
$env:CTX_VAULT_DIR = $vault
$owner = (ctx-daemon --bootstrap-owner | ConvertFrom-Json)
$owner
```

2. Start the local-only Windows named-pipe daemon (binds strictly to your Windows user SID via SDDL; zero network ports opened):

```powershell
ctx-daemon
```

Press `Ctrl+C` to shut it down cleanly.

---

## 5. Testing the Browser Extension (`apps/browser-ext`)

1. Open `chrome://extensions` (or `edge://extensions`), enable **Developer mode**, and click **Load unpacked**.
2. Select `D:\ctx\apps\browser-ext\chrome` (for Firefox use `apps/browser-ext/firefox`, for Safari use `apps/browser-ext/safari`).
3. Click the extension popup on any `http://` or `https://` tab to test explicit selection capture, masked insertion preview, and copy fallback. Incognito and internal `chrome://` tabs are excluded automatically.

---

## 6. Running the full automated test & conformance suite

From `D:\ctx`:

```powershell
# Rust formatting, strict pedantic Clippy, and all 37 integration & audit regression tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# TypeScript SDK, browser extension core, mobile companion, and standalone .ctxpack reader (9 tests)
node --test sdk/ts/src/protocol.test.ts apps/browser-ext/shared/capture-core.test.ts apps/mobile-companion/mobile-client.test.ts tools/export-reader/read-ctxpack.test.mjs

# Cross-language bidirectional conformance (52 Rust <-> TypeScript <-> Rust checks)
node tests/conformance/run-conformance.mjs

# Regenerate CycloneDX-style SBOM & SHA-256 binary checksums
node packaging/release-verify.mjs
```

---

## 7. Daily CLI cheat sheet

| Task | Command |
|---|---|
| Create a capsule | `ctx create` (or `--alias word1.word2.word3`, `--retention ephemeral`) |
| List active capsules | `ctx list` (add `--archived` to include archived) |
| Add note from stdin | `"text" \| ctx add <uri> --stdin --node-id <id>` |
| Add file & link edge | `ctx add <uri> --file <path> --relation <rel> --target-node <id>` |
| Safe inspect + history | `ctx inspect <uri> --history` |
| Read raw verified bytes | `ctx read <uri> <node-id>` |
| Tail outbox changes | `ctx follow [uri] --cursor 0` |
| Pin / archive / delete | `ctx pin <uri>`, `ctx archive <uri>`, `ctx delete <uri>` |
| Export / verify / import | `ctx export <uri> --out a.ctxpack`, `ctx verify a.ctxpack`, `ctx import a.ctxpack --as-copy` |
| Encrypted backup / restore | `ctx backup --out b.ctxbackup --recovery-passphrase <p>`, `ctx restore b.ctxbackup --recovery-passphrase <p>` |
| Vault integrity check | `ctx health` |

Add `--json` to any command for machine-readable output.
