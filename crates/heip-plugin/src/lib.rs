//! Process-based plugin sandboxing for HEIP. See `manifest` (API
//! versioning + capability declarations), `signature` (Ed25519 signing/
//! verification), and `host` (subprocess isolation, resource limits,
//! crash containment) for the pieces; `tests/sandboxing.rs` proves
//! containment against a real fixture plugin that deliberately panics,
//! hangs, and exits nonzero.

pub mod host;
pub mod manifest;
pub mod signature;
