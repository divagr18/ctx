#![forbid(unsafe_code)]

//! Internet and trusted-folder snapshot transfer engine for `ctx share` / `ctx receive`.
//!
//! Architecture (see `spec/decisions/ADR-009-internet-transfer-transport.md`):
//! - [`wordlist`]: Frozen 4,096-word ASCII vocabulary (`ctx-share-v1-4096`).
//! - [`codes`]: Distinct `PublicSlot` (`1..=4096`), `ShareSecret` (36-bit, redacted `Debug`),
//!   and `ShareCode` (`word1.word2.word3.word4`).
//! - [`pake`]: Single-attempt SPAKE2 (Ed25519) + HKDF-SHA256 directional keys + AES-256-GCM frames.
//! - [`wire`]: Versioned rendezvous and encrypted application messages (`Offer -> Accept -> Data -> Finish -> Saved`).
//! - [`transport`]: Transport-agnostic [`transport::EncryptedChannel`] (WSS relay + optional direct TCP).
//! - [`server`]: Bounded 4,096-slot WebSocket rendezvous and opaque encrypted transit server.
//! - [`staging`]: Private per-session staging, bounded streaming writes, and symlink-safe cleanup.
//! - [`session`]: Cancellable sender and receiver state machines with durable post-commit receipts.
//! - [`config`]: Local profile, endpoint resolution, and fail-closed managed policy guards.
//! - [`folder`]: Isolated legacy v2 trusted-folder adapter (`--folder`, `--relay-dir`, `CTX_SHARE_DIR`).

pub mod async_pickup;
pub mod codes;
pub mod config;
pub mod folder;
pub mod handoff;
pub mod live_collab;
pub mod pake;
pub mod server;
pub mod session;
pub mod staging;
pub mod transport;
pub mod wire;
pub mod wordlist;
