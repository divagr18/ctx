# Threat Model & Trust Boundaries

**Document ID:** CTX-SEC-001 · **Gate:** G0 · **Date:** 2026-12-17

## 1. Data-Flow Diagram

```mermaid
flowchart LR
    WebPage["Untrusted Web Page"] -->|DOM selection| Ext["Browser Extension (MV3)"]
    Ext -->|Native Messaging stdin/stdout| NativeHost["Native Host Bridge"]
    NativeHost -->|Restricted Local IPC| Daemon["Local Authority Daemon"]
    CLI["CLI / SDK / MCP Host"] -->|Restricted Local IPC| Daemon
    Tray["Trusted Owner UI (Tray)"] -->|Restricted Local IPC| Daemon

    Daemon -->|Policy & Grant Check| Policy["Policy Engine & Audit"]
    Daemon -->|Encrypted SQLite + AEAD Blobs| Vault["Local Encrypted Vault"]
    Daemon -->|Safe Projection & Redaction| Proj["Projection & Masking"]

    Proj -->|Explicit User Action| Clipboard["OS Clipboard"]
    Proj -->|Explicit User Action| Export[".ctxpack Portable Bundle"]
    Vault -->|User-Controlled Recovery Key| Backup["Encrypted Backup"]
    Daemon -->|Authenticated E2EE Sync - Phase 12+| Peer["Paired Device / Relay"]
```

## 2. Trust Boundaries

| # | Boundary | Untrusted / Lower-Trust Side | Higher-Trust Side | Controls |
|---|---|---|---|---|
| TB-1 | Web Page -> Extension | Arbitrary DOM, JS, hostile prompt-injection text, malicious URLs | Browser Extension | Explicit user gesture only; narrow host permissions; strip sensitive query params; isolate page claims as untrusted data; never let page content approve actions or grants. |
| TB-2 | Extension -> Native Host | Extension messages | Native Messaging Host | Pin exact allowed extension IDs in Windows registry manifest; validate message size & framing; revalidate tab/origin/gesture. |
| TB-3 | Local Client -> Daemon IPC | Any same-user process connecting to pipe/socket | Local Daemon & Vault | Restrict ACL to current user SID (`\\.\pipe\ctx-v1-<sid>`); never treat pipe connection alone as app identity; require trusted-UI client enrollment + session tokens; query OS peer PID/image path as defense-in-depth; deny-by-default for MCP/external clients. |
| TB-4 | Daemon -> Renderer / Projection | Untrusted capsule payloads (HTML, binary, adversarial text) | Projection output | Renderers receive only authorized inputs with no ambient file/network access; sanitize HTML; label quoted external data with origin; apply mandatory masks before range slicing; never skip required filters for latency. |
| TB-5 | Daemon -> OS Clipboard / External Apps | External apps, clipboard managers, OS history, RDP | Vault confidentiality | Explicit user disclosure action; foreground app detection may only suggest format, never authorize disclosure; private pointer contains no credentials; document that once plaintext leaves the daemon, the recipient can retain it. |
| TB-6 | Portable Bundle Import (`.ctxpack`) | Arbitrary untrusted archive from disk/network | Local Vault | Stage imports in isolated temp directory; validate archive entries (no path traversal, symlinks, duplicate names, zip bombs); verify SHA-256 & byte lengths before commit; reject unsupported `requiredFeatures`; never overwrite existing capsule IDs; mark imported provenance separately from local auth. |
| TB-7 | Vault at Rest & Backups | Offline disk theft, unprivileged processes | User vault keys | Platform keystore (Windows DPAPI/CNG) protects master key; separate DB and object keys via versioned key envelopes; AEAD encryption for blobs; plaintext digests kept inside encrypted vault; backups use independent user-controlled recovery key. |
| TB-8 | Audit & Diagnostic Logs | Log readers, bug reports | Sensitive user content | Log only request IDs, operation classes, timings, error codes, and outcomes; strictly forbid logging capsule payloads, tokens, file paths, or URLs. |
| TB-9 | Paired Devices & WAN Relay (Phase 12–13) | Untrusted LAN/WAN networks, honest-but-curious relay | Capsule confidentiality & integrity | Device identity via platform keystore; user-verified pairing; E2EE before relay; random mailbox ID independent of auth secret; dedicated shared graph for live sharing (never transmit private replica logs with visual filters). |

## 3. Core Security Invariants

1. **No existence oracle:** Unauthorized access to a private capsule, revision, or node returns `NOT_FOUND` indistinguishable from non-existence.
2. **Masks never widen grants:** Effective access is always `managed_policy ∩ owner_policy ∩ client_grant ∩ request_mask`. Removing a request mask cannot grant access not present in the grant.
3. **No implicit network or code execution:** Parsing a URI (`ctx://unknown-ns/...`), reading a `schemaUri`, or inspecting an unknown `mediaType` must NEVER trigger network lookups, schema fetches, or code execution.
4. **No secret leakage in bundles or logs:** Default portable `.ctxpack` bundles strip grants, session tokens, local file paths, redaction reverse-maps, and unreferenced objects.
5. **Residual risk disclosure (compromised user account):** Same-user malware on Windows can observe screen/clipboard or inject into user processes. The daemon reduces accidental cross-app leakage via explicit enrollment and session grants, not OS-level rootkit containment.
