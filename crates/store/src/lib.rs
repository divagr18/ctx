//! Durable local storage engine for Universal Context Bus (RFC-CTX-001 Phase 2).
//!
//! Combines single-writer `SQLite` WAL transactions, versioned key envelopes (Windows DPAPI +
//! Argon2id recovery passphrase), HKDF-separated database and payload keys, per-capsule
//! deduplication, staged AEAD blob persistence, retention lifecycle, and encrypted backups.

pub mod blob_vault;
pub mod bundle;
pub mod crypto;
pub mod schema;
pub mod vault;
pub mod vault_access;
