#![forbid(unsafe_code)]

//! Universal Context Bus (RFC-CTX-001) protocol types, URI grammar, manifest codec,
//! validation, alias generator, and canonical graph identity computation.
//!
//! This crate is intentionally independent of OS APIs, databases, networking,
//! AI models, and domain profile vocabularies.

pub mod alias;
pub mod error;
pub mod manifest;
pub mod operations;
pub mod uri;

/// Supported protocol and manifest version string.
pub const PROTOCOL_VERSION: &str = "1.0";

/// Default maximum URI byte length.
pub const MAX_URI_LEN: usize = 2048;

/// Default maximum inline decoded payload size (16 MiB).
pub const MAX_INLINE_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum JSON nesting depth.
pub const MAX_JSON_DEPTH: usize = 64;

/// Default maximum nodes per manifest.
pub const MAX_NODES_PER_MANIFEST: usize = 100_000;

/// Default maximum edges per manifest.
pub const MAX_EDGES_PER_MANIFEST: usize = 250_000;

/// IEEE 754 safe integer upper bound (`2^53 - 1`).
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// IEEE 754 safe integer lower bound (`-(2^53 - 1)`).
pub const MIN_SAFE_INTEGER: i64 = -9_007_199_254_740_991;
