# Phase 0.2 Platform Spike Report & Risk Register

**Document ID:** CTX-SPIKE-001 · **Gate:** G0 · **Date:** 2026-12-17

## 1. Measurement Hardware & Environment

- **OS:** Microsoft Windows 10 Home (Build 19045) — *note: Windows 11 23H2+ remains the G2 target matrix; Phase 0 spikes executed locally on Windows 10 Build 19045.*
- **CPU:** AMD Ryzen 5 5600T 6-Core Processor (12 logical cores)
- **RAM:** 15.9 GB
- **Toolchains:** `rustc 1.87.0`, `node v24.11.1`
- **Browsers detected (HKCU read-only check):** Google Chrome (present), Microsoft Edge (present)
- **Reproducible spike scripts:**
  - `tests/spikes/spike_windows_platform.ps1`
  - `tests/spikes/spike_storage_baseline.mjs`

## 2. Spike Results & Measured Baselines

### 2.1 Windows Named Pipes & Client Identity Signals
- **Per-user ACL:** Created `NamedPipeServerStream` restricted to current user SID (`S-1-5-21-...-1001`) with `PipeAccessRights.FullControl`.
- **Available OS peer identity signals:** `GetNamedPipeClientProcessId` succeeded reliably (`True`), resolving peer PID and executable image path (`Get-Process -Id $clientPid`).
- **Implication:** Same-user pipe access + PID/image path is useful **defense-in-depth**, NOT sole app authentication (a same-user process could spawn or proxy through a shell). Phase 3 daemon MUST require trusted-UI enrollment + short-lived session tokens bound to explicit grants (per ADR-007 & Threat Model TB-3).
- **Measured IPC round-trip (50 framed messages):** `p50 = 0.103 ms`, `p95 = 0.464 ms` (well below the 80 ms mint / 100 ms local path targets).

### 2.2 Standard URI Parser & Copyable Fallback
- **Validated in `.NET System.Uri`, Rust `ctx-protocol`, and TypeScript `sdk/ts`:**
  - All 4 candidate forms (`ctx://cedar.glass.orbit`, `ctx://local/cedar.glass.orbit?rev=...`, `ctx://local/id/<uuid>/nodes/n1`, `ctx://team-eng/cedar.glass.orbit?lens=compact&budget=800`) round-trip cleanly.
  - **Empirical proof against legacy `@rev`:** `[System.Uri]::new('ctx://cedar.glass.orbit@12')` parses `host='12'` and `userInfo='cedar.glass.orbit'`, confirming ADR-001's move to `?rev=<uuid>`.
- **Fallback for apps stripping custom schemes:** `CTX[ctx://...]` plain-text wrapper implemented and tested in both Rust and TypeScript (`parse_with_fallback` / `parseCtxUriWithFallback`).

### 2.3 Encrypted Storage & Durability Baseline (SQLite WAL + AES-256-GCM)
Measured via `tests/spikes/spike_storage_baseline.mjs` (`PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;`):

| Metric | Measured Result | Draft Target / Note |
|---|---|---|
| Cold start + schema init | `57.09 ms` | Well under interactive budget |
| Single-node durable encrypted commit (`p50` / `p95`) | `2.32 ms` / `2.57 ms` | Leaves >75 ms headroom under 80 ms mint target |
| 100-node batch commit | `2.62 ms` | Single transaction |
| 1,000-node batch commit | `3.64 ms` | Single transaction |
| 10 MiB streamed AEAD stage -> decrypt-verify -> publish | `85.86 ms` | Streaming staged writes keep DB lock short |
| WAL checkpoint + backup copy | `8.34 ms` | Fast local backup |
| Orphaned partial staging file recovery | `true` (1 detected, 0 remaining) | Staging dir cleanly isolated from committed blobs |
| Peak RSS (Node.js spike runtime) | `108.13 MB` | Native Rust daemon in Phase 3 expected well below 35 MB idle target |

### 2.4 Clipboard & Chromium Native Messaging Risk Assessment (Design Validated, Runtime Integration Deferred to Phase 6)
- **Windows Clipboard:** Delayed rendering (`WM_RENDERFORMAT`) breaks when clipboard managers immediately eagerly read all formats, during RDP sync, or on process exit before paste. **Decision:** Start Phase 6 with eager rendering for text/HTML/private pointer; test delayed rendering only behind an opt-in experiment; exclude ephemeral copies from Windows Clipboard History where supported (`ExcludeClipboardContentFromMonitorProcessing` / `CanIncludeInClipboardHistory`).
- **Chromium Native Messaging & Web Insertion:** Rich editors (ContentEditable, ProseMirror, Monaco, Shadow DOM) frequently intercept synthetic paste/input events and fail silently. **Fallback:** Extension-controlled preview modal always offers one-click "Copy snapshot" and "Export `.ctxpack`" if direct insertion fails or page navigates.

## 3. Prioritized Risk Register

| Priority | Risk | Mitigation & Usable Fallback |
|---|---|---|
| P0 | Same-user process spoofing on local named pipe | Combine user-SID pipe ACL + PID/image checks with trusted-UI enrollment and scoped session tokens; deny-by-default for MCP/external clients. |
| P0 | Accidental disclosure via clipboard history, OS indexing, or rich editors | Explicit user gesture + preview; eager safe rendering; exclude sensitive capsules from virtual folders by default. |
| P1 | Cross-language numeric/canonical drift (Rust `i64`/`f64` vs JS IEEE 754 `number`) | Enforced `[-2^53+1, 2^53-1]` safe integer limits with Node `JSON.parse` `context.source` check + canonical graph identity SHA-256 tested in CI. |
| P1 | Chromium MV3 service worker sleep/restart dropping native host port | Stateless request/response reconnect wrapper in TS SDK; manual CLI/tray fallback works offline with zero browser bridge. |
| P2 | SQLite + blob partial write corruption on power loss | Single writer queue, `WAL` + `synchronous=FULL`, AEAD staging with SHA-256 verification before commit, grace-period GC for orphaned blobs. |
| P2 | Custom `ctx://` scheme stripped by chat/web apps | Standardized copyable plain-text fallback `CTX[ctx://...]` supported by CLI and tray resolver. |
