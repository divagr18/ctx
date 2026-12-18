#![forbid(unsafe_code)]

//! Branching, deterministic conflict resolution, multi-writer convergence,
//! paired-device LAN sync, scoped snapshots, and isolated live sharing (RFC-CTX-001 Phases 11–13).

pub mod branch;
pub mod sharing;
pub mod sync;
