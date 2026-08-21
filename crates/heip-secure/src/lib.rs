//! HEIP's own application security architecture — how the *application*
//! protects secrets on disk (encrypted project storage, key handling,
//! audit logging, OS keychain, file permissions), as distinct from the
//! HE cryptography itself (that's `heip-core`/`heip-ffi`). See
//! [`mode::SecurityMode`] for the explicit demo-vs-production distinction
//! this crate expects callers to declare rather than assume.

pub mod audit_log;
pub mod keychain;
pub mod keystore;
pub mod mode;
pub mod permissions;
