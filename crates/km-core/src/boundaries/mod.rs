//! Centralized filesystem and subprocess trust boundaries for `keeper-manifest-rs`.
//!
//! Production code outside `km-schema` and `km-core::boundaries` must not call
//! `std::fs`, `tokio::fs`, or `std::process::Command` / `tokio::process::Command`
//! directly (enforced by `scripts/rust_boundary_gate.py`).

pub mod exec;
pub mod fs;
