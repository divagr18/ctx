#![forbid(unsafe_code)]

//! Safe representation rendering, budgets, disclosure redaction, reversible local
//! redaction maps, and external-data prompt-injection isolation (RFC-CTX-001 Phase 5).

pub mod isolation;
pub mod profiles;
pub mod redaction;
pub mod renderer;
