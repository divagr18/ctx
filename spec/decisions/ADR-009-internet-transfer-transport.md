# ADR-009: Internet Transfer Transport & Pairing Architecture

- **Status:** Accepted
- **Date:** 2026-12-18
- **Companion Plan:** `SHARING_IMPLEMENTATION_PLAN.md` (Phases 0 to 13)

## Context

`ctx share` requires a live, accountless, cross-network one-shot snapshot transfer between two
terminals (and later desktop and mobile clients) using a temporary four-word invitation
(`<public-slot>.<w2>.<w3>.<w4>`):

- Word 1 encodes a public rendezvous slot strictly bounded to `1..=4096` (never modulo-wrapped).
- Words 2 to 4 encode 36 bits of independently sampled CSPRNG secret entropy (`4096^3`), used only
  as an online PAKE password with single-attempt enforcement.
- The sender must report `Saved by recipient` **only** after the receiver verifies the staged
  `.ctxpack`, commits it transactionally with a durable receipt, and returns an authenticated
  `Saved` message containing the matching transfer ID and bundle SHA-256 digest.
- Both direct transfer (when permitted) and forced-relay transfer (suppressing direct peer address
  disclosure) must be production-supported on our declared **Rust 1.87** MSRV and compliant with
  `deny.toml` (`MIT OR Apache-2.0` permissive allowlist).

## Candidate Evaluation (Phase 0.2)

All crate metadata, MSRV, feature gates, and source APIs were inspected directly against crates.io
archives and RustSec advisories on 2026-12-18:

| Criterion | `magic-wormhole` (0.7.7 / 0.8.1) | `iroh` 0.95.1 (Rust 1.85+) | `iroh` 1.7.0 (current 1.x) | `cloak-send` 0.6.0 | Native `ctx-transfer` (`spake2 0.4` + `tokio-tungstenite 0.26` + `aes-gcm`) |
|---|---|---|---|---|---|
| License vs `deny.toml` | **EUPL-1.2 (blocked)** | `MIT OR Apache-2.0` (+ BSD-3) | `MIT OR Apache-2.0` (+ BSD-3) | `MIT` | `MIT OR Apache-2.0` / `MIT` |
| Actual Rust MSRV (baseline: **1.87**) | 1.85 | 1.85 | **1.91 (incompatible)** | Unknown (`edition = "2024"`) | **1.60 / 1.63 (compatible)** |
| Async runtime | `async-std` (second runtime) | `tokio` | `tokio` | `tokio` | Single workspace `tokio` |
| Production forced-relay (zero direct IP disclosure) | Partial | **Not production-supported** (`PathSelection::RelayOnly` is `#[cfg(any(test, feature = "test-utils"))]`) | **Yes** (`clear_ip_transports()` + `AddrFilter::relay_only()`) | Relay-only (no direct path) | **Yes** (`relay_only` suppresses all peer address hints at wire level) |
| Encrypted NAT traversal / relay fallback | Relay + TCP hints | QUIC + UDP hole punch + `iroh-relay` | QUIC + UDP hole punch + `iroh-relay` | WSS relay only (or Cloak VPN) | WSS encrypted relay (universal WAN) + optional direct TCP (LAN/reachable) |
| Custom 4-word PAKE (36-bit, `1..=4096` slots) | Unbounded numeric nameplates | Needs separate PAKE + slot rendezvous | Needs separate PAKE + slot rendezvous | Hard-coded 2-word / 1,295-word (~20.7 bits), `u32` channel guess | Native 4,096-word list, exact `1..=4096` bounded allocator |
| Custom `Offer -> Data -> Finish -> Saved` receipt | High-level helper closes on transport ACK | Full custom QUIC stream support | Full custom QUIC stream support | Closed `Kind` enum (tunnelable in `Offer`/`Done`, but coupled to 2-word `Code`) | First-class encrypted protocol behind `EncryptedChannel` trait |
| Security advisory & crypto stability | Older deps | Pre-release crypto (`aead 0.6.0-rc.2`, `ed25519-dalek 3.0.0-pre.1`); pre-1.x `quinn-proto` DoS/OOM advisories (`RUSTSEC-2026-0037`, `0185`, `0338`-`0343`, `0523`-`0524`) | Upstream `quinn-proto` fixes rolled into 1.x (`noq`) | Pulls `snow 0.10.3` (`RUSTSEC-2026-0626`), duplicate `sha2 0.11`, `boringtun` + `smoltcp` VPN stack | **Zero active RUSTSEC advisories** on `spake2 0.4.0` + `aes-gcm` + `tokio-tungstenite 0.26.2` |
| Dependency & binary footprint | Large (`async-std` + `tar`) | Very large (~200+ crates: `quinn`, `pkarr`, `portmapper`, `hickory-dns`, `hyper`) | Very large (~200+ crates + ML-KEM) | Large (`cloak-reqwest` drags in WireGuard `boringtun`, `smoltcp`, `reqwest`, `age`, `tar`) | **Minimal (24 crates added)** |

### Detailed Findings

1. **Iroh (`0.95.1` vs `1.7.0`) and PAKE EndpointId Binding**
   - Iroh's QUIC stack, UDP NAT hole punching, and self-hostable `iroh-relay` are strong for WAN
     peer-to-peer streaming.
   - However, `iroh 0.95.1` (the highest release compatible with our Rust 1.87 baseline) gates
     `PathSelection::RelayOnly` behind `#[cfg(any(test, feature = "test-utils"))]`
     (`iroh-0.95.1/src/endpoint.rs:83`), which drags in `axum`, `rcgen`, and
     `insecure_skip_relay_cert_verify`. It also depends on pre-release crypto crates and pre-1.x
     `quinn-proto`.
   - `iroh 1.7.0` solves both issues with production `Endpoint::builder().clear_ip_transports()`
     (`iroh-1.7.0/src/endpoint.rs:511`), `AddrFilter::relay_only()`, and patched QUIC (`noq`), but
     requires **Rust 1.91**.
   - Even with Iroh, four-word short-code pairing still requires a bounded 4,096-slot rendezvous
     and SPAKE2 PAKE. Binding Iroh endpoint identities to our PAKE is cryptographically clean:
     inside the SPAKE2-authenticated rendezvous exchange, sender and receiver swap ephemeral
     Ed25519 `EndpointId`s (and relay URLs), verify a PAKE-derived channel-binding token over the
     TLS 1.3-authenticated QUIC stream, and run our application protocol unchanged.
2. **`cloak-send` (`0.6.0`)**
   - `cloak-send` uses a sound `spake2` + Noise `NNpsk0` over WebSocket relay design and exposes
     `Session::send(Kind, &[u8])` / `Session::recv() -> (Kind, Vec<u8>)`.
   - However, `Session::establish()` is coupled to `cloak_send::Code` (2 secret words from a
     1,295-word list = ~20.7 secret bits and unbounded `u32` channel probing), `Kind` is a closed
     10-variant enum, and the crate unconditionally depends on `cloak-reqwest` (`boringtun`
     WireGuard + `smoltcp` userspace TCP/IP + `reqwest`), `age`, `tar`, and `snow` (which had
     `RUSTSEC-2026-0626`), while offering no direct NAT traversal.
3. **Engineering Maintenance Cost Trade-off (Native TCP Traversal vs Iroh)**
   - Maintaining custom WAN UDP hole punching across symmetric/carrier NATs in-house is high-effort
     and fragile. We deliberately **do not** build custom UDP NAT traversal.
   - Instead, our Rust 1.87 transport uses **WSS encrypted relay transit** as the universal WAN
     data path (guaranteed reachability through NATs/firewalls and zero peer IP disclosure in
     `relay_only` mode) plus an optional, simple **direct TCP shortcut** for LAN / directly
     reachable peers (bounded timeout with automatic fallback to relay inside the authenticated
     session).
   - Because the application protocol and durable receipts live cleanly behind an
     `EncryptedChannel` transport trait, adopting **Iroh 1.x** (`clear_ip_transports()` + QUIC hole
     punching) later when the workspace MSRV moves to Rust 1.91+ is a localized transport-adapter
     swap with zero changes to four-word codes, SPAKE2 pairing, scoped bundles, or receipt
     semantics.

## Decision

1. **Decouple application protocol from transport:** In `crates/transfer`, define a transport-
   agnostic `EncryptedChannel` trait (`send_message` / `recv_message` / `transport_kind` / `close`).
   The sender and receiver state machines (`Capabilities -> Offer -> Accept/Decline -> Data ->
   Finish -> Saved`), scoped snapshot freezing, staging, and atomic SQLite receipts depend ONLY on
   `EncryptedChannel`.
2. **Ship Rust 1.87 transport on `spake2 0.4.0` + `tokio-tungstenite 0.26.2` + `aes-gcm`:**
   - **PAKE:** `spake2::Spake2::<Ed25519Group>` with explicit sender/receiver identities,
     HKDF-SHA256 directional AEAD keys, and mandatory mutual key confirmation (single-attempt
     enforcement).
   - **Rendezvous & Transit:** `ctx-share-server` (WebSocket rendezvous with exact `1..=4096`
     bounded slot pool, independent expiry, 3rd-peer rejection, and opaque encrypted relay transit)
     plus optional direct TCP encrypted transit when `relay_only == false`.
   - **Per-frame AEAD:** AES-256-GCM with directional keys and monotonic 64-bit sequence numbers
     bound in AAD (`MAX_FRAME_BYTES = 256 KiB`).
3. **Revisit Iroh 1.x adapter on Rust 1.91+ MSRV bump:** Track `iroh >= 1.7` (`clear_ip_transports`
   + `AddrFilter::relay_only`) as an optional `EncryptedChannel` backend once the workspace MSRV
   advances to Rust 1.91+ and direct WAN hole punching justifies the ~200-crate footprint.
4. **Preserve Legacy Trusted-Folder Mode:** Keep the v2 trusted-folder adapter (`--folder`,
   `--relay-dir`, `CTX_SHARE_DIR`, 3-word folder codes) isolated in `crates/transfer/src/folder.rs`
   with zero silent fallback between folder and network modes.

## Observable Metadata & Privacy Boundary

The rendezvous and transit service never observes permanent aliases, capsule titles, filenames,
secret words, encryption keys, or payload plaintext. It transiently observes client IP addresses,
connection timestamps, application ID, public slot (`1..=4096`), opaque frame byte counts, and
(only when both peers allow direct transit) direct peer TCP endpoint hints. When `relay_only` is
enabled on either peer, zero direct address hints are gathered or sent.
