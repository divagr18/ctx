//! Local authority daemon for Universal Context Bus (RFC-CTX-001 Phase 3).
//!
//! Provides per-user restricted Windows named-pipe IPC (zero network listeners),
//! trusted client enrollment, strict policy/grant intersection across every endpoint,
//! live outbox subscriptions with instant revocation and gap resync, and minimal
//! content-free audit logging.

pub mod client;
pub mod framing;
pub mod ipc_windows;
pub mod server;
pub mod service;
