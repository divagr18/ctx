# ctx Installation & Everyday Use Baseline (Phase 0)

Recorded: 2026-12-18 · Workspace version: `0.1.0` · Repository: `divagr18/ctx`

## 1. Anonymous Release Truth Probe (`node scripts/verify-release-truth.mjs`)

| Endpoint | HTTP Status | Diagnosis |
|---|---:|---|
| `https://api.github.com/repos/divagr18/ctx/releases/latest` | `404` | Private repository, no public release published yet |
| `https://raw.githubusercontent.com/divagr18/ctx/main/packaging/install.ps1` | `404` | Private repository (not anonymously reachable until repo or public release mirror is published) |
| `https://raw.githubusercontent.com/divagr18/ctx/main/packaging/install.sh` | `404` | Private repository (not anonymously reachable until repo or public release mirror is published) |
| `https://share.divagr.com/health` | `200` | Live Frankfurt Lightsail relay (`wss://share.divagr.com`), TLS verified via Let's Encrypt |

Repository visibility is intentionally preserved as private until the owner explicitly authorizes public release or publishes artifacts to a separate public release channel.

## 2. Baseline Inventory & Historical Discrepancies Found

1. **Non-Windows shared fallback passphrase (Fixed in Phase 1):** `ctx`, `ctx-mcp`, and `ctx-native-host` previously shared a hardcoded non-Windows fallback passphrase (`"local-default-vault-key"`). Replaced by centralized `ctx_store::vault_access` with per-vault random OS keyring material (Windows DPAPI, macOS Keychain, Linux `secret-tool`), external secret-provider support (`CTX_VAULT_PASSPHRASE_FILE`, `CTX_VAULT_KEY_CMD`), fail-closed non-interactive behavior, and safe `ctx migrate-vault`.
2. **Inconsistent vault default path on non-Windows (Fixed in Phase 1):** Previously fell back to `./.ctx-vault/ctx/vault` in the current working directory. Standardized across all executables to `%LOCALAPPDATA%\ctx\vault` (Windows), `~/Library/Application Support/ctx/vault` (macOS), and `$XDG_DATA_HOME/ctx/vault` or `~/.local/share/ctx/vault` (Linux).
3. **Divergent Windows install destinations (Fixed in Phase 2-3):** Source installs copied to `%USERPROFILE%\.cargo\bin` and `%LOCALAPPDATA%\ctx\bin`, while release archives had no unified per-user root or install manifest. Consolidated release installs onto `%LOCALAPPDATA%\Programs\ctx` with side-by-side version staging, `install-manifest.json`, PATH conflict detection, and safe uninstall across both current and historical layouts.
4. **Release matrix coverage (Fixed in Phase 2):** Expanded `.github/workflows/release.yml` from 2 targets (`windows-x64`, `linux-x64`) to 6 explicit targets (`windows-x64`, `windows-arm64`, `linux-x64`, `linux-arm64`, `macos-arm64`, `macos-x64`) with separate customer and operator (`ctx-share-server`) archives, version-pinned `release-manifest.json`, and per-target SBOMs.
5. **Diagnostics, integrations, and offline-first sharing UX (Fixed in Phases 6-10):** Added `ctx doctor` (`--fix`, `--report`), `ctx connect` / `ctx disconnect`, `ctx completions`, `ctx update`, `ctx migrate-vault`, `ctx paste`, `ctx diff`, terminal QR rendering, global `--plain` output mode, and clean-machine acceptance suite (`tests/install/acceptance-journey.mjs`).

## 3. Clean-Machine Scenarios Covered (`tests/install/acceptance-journey.mjs`)

- Fresh user install in isolated disposable profile (zero touch to real `%USERPROFILE%` / `%LOCALAPPDATA%`)
- Paths with spaces and non-ASCII characters (`C:\...\ctx test café\`)
- Non-administrator execution, no `gh` CLI, offline network (zero relay required)
- Receiver-first user (receives via folder/bundle without creating any context first)
- Automation-only `--json` user (machine-readable stdout, zero prompts)
- Secret canary test (`CTX_VAULT_PASSPHRASE` never leaks in `--help`, `-h`, subcommand help, completions, or `ctx doctor --report`)
- Full lifecycle: install -> same-shell version check -> capture note + file -> recall -> append piped input -> filtered copy -> reopen -> upgrade -> uninstall -> reinstall -> verify original vault data survived intact.
