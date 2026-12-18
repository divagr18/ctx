# Internet Sharing Privacy, Threat Model & Operations Runbook

Companion to `SHARING_IMPLEMENTATION_PLAN.md` (Phases 7 and 13) and `spec/decisions/ADR-009-internet-transfer-transport.md`.

## 1. Trust & Metadata Exposure Matrix

| Actor | Can observe | Cannot observe |
|---|---|---|
| Sender | Selected revision, frozen snapshot bytes, temporary 4-word code, delivery receipt outcome | Receiver's local alias, vault ID, local paths |
| Receiver | Offered item count/size, frozen snapshot contents after accepting, local import alias | Sender's private revision history, tombstones, local grants, excluded nodes, permanent alias |
| Rendezvous & transit relay | Client IP addresses, connection timestamps, app ID (`ctx.share.v1`), public slot (`1..=4096`), opaque SPAKE2/AEAD frame sizes and counts | Secret words (words 2 to 4), SPAKE2 session keys, permanent aliases, capsule titles, filenames, node contents, plaintext payloads |
| Network observer (TLS) | TLS SNI / destination IP, coarse packet timing and volume | Public slot, SPAKE2 frames, encrypted payload, application messages |
| Peer (direct TCP enabled) | Peer's reachable direct TCP socket hint (only inside authenticated session when `relay_only == false`) | Direct IP when either side enables `--relay-only` or `ctx config set relay-only true` |

### Important Security Boundaries

- **Original content warning:** `ctx share` sends the original frozen snapshot bytes (not clipboard-masked
  Markdown). Payloads can contain secrets. Always inspect with `ctx share --preview` when unsure.
- **Possession of a code:** Anyone who obtains a valid 4-word code before it is claimed can attempt
  to pair. Deliver codes over a private channel; use `ctx receive` (hidden prompt) or `--code-stdin`
  to keep codes out of shell history and process listings.
- **Single-attempt PAKE:** Each invitation permits one pairing attempt. Wrong words or a third
  participant fail immediately on SPAKE2 key confirmation and close the session; a fresh attempt
  requires generating new words.
- **Uncertain delivery:** Sender prints `Saved by recipient` only after receiving an authenticated
  `Saved` receipt with matching `transfer_id` and `bundle_sha256` committed atomically in the
  receiver's vault. If the connection drops after `Finish` before `Saved`, sender reports
  `UncertainDelivery` rather than false success.

## 2. Repeatable Privacy Canary Audit

Run `cargo test -p ctx-transfer --locked` to execute the automated canary audit test
(`canary_audit_proves_zero_secrets_in_server_logs_and_relay_only_hides_ip_hints`):

1. Seeds synthetic canary strings in capsule title, filename, payload body, and secret words.
2. Runs a full forced-relay transfer against an instrumented `ShareServer` with a `log_sink`.
3. Asserts zero occurrences of the secret words, permanent alias, filename, or payload canary in
   all server operational logs.

## 3. Operational Incident Runbook (Phase 13.2)

| Event | Immediate response | Recovery verification |
|---|---|---|
| Rendezvous unavailable | Pause new allocations (`set_accepting_new(false)` or maintenance page); local CLI, folder mode, and `.ctxpack` remain unaffected | Fresh `ctx config check` + forced-relay transfer succeeds |
| Capacity exhausted (`1..=4096` slots full) | Enforce `CTX_SHARE_MAX_PER_IP`, shorten abandoned wait TTL, verify sweeper runs every 2s | Zero duplicate slot assignment under load; `CapacityExhausted` clears once slots expire |
| Suspected disclosure or secret in logs | Halt log collection on affected sink, invalidate active sessions by restarting relay, audit with canary test | Canary test passes across every log sink before resuming |
| Service upgrade failure | Drain active sessions and roll back container image to previous pinned tag | Current and previous clients complete verified imports |
| Managed policy disable | Set `ctx config set disable-internet true` or `CTX_DISABLE_INTERNET_SHARE=1` | `ctx share --internet` and 4-word `ctx receive` fail closed locally with `PolicyBlocked` |
