//! Safe, ergonomic homomorphic-encryption API layer.
//!
//! This is the only crate application code (CLI, GUI, benchmarking, ML)
//! should depend on for cryptographic operations — `heip-ffi` and OpenFHE
//! stay behind it.

mod authenticated;
mod ciphertext;
mod context;
mod error;
pub mod verify;

pub use authenticated::DataKey;
pub use ciphertext::Ciphertext;
pub use context::{
    CkksParams, Context, ContextBundle, ContextEstimate, ContextParams, IntSchemeParams, Preset,
    SchemeKind, SecurityLevel,
};
pub use error::{HeipError, Result};
