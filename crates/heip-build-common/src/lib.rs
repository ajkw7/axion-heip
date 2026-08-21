//! Small helpers shared by every crate's `build.rs` that needs to locate
//! or link against an OpenFHE install. Kept dependency-free (std only) so
//! it adds negligible build time as a `build-dependencies` entry.
//!
//! Cargo sets `CARGO_CFG_TARGET_OS`/`CARGO_CFG_TARGET_ENV` for build
//! scripts based on the *target* triple, not the host — so cross-compiles
//! (e.g. building for Windows from Linux) still resolve correctly here.

use std::env;
use std::path::PathBuf;

/// Resolve the OpenFHE install root: `OPENFHE_ROOT` if set, otherwise
/// `<home>/.local/openfhe`, where `<home>` is `$HOME` on Unix/macOS and
/// `%USERPROFILE%` on Windows (mirroring the two platforms' usual
/// per-user install locations).
pub fn openfhe_root() -> PathBuf {
    if let Ok(root) = env::var("OPENFHE_ROOT") {
        return PathBuf::from(root);
    }
    let home_var = if target_is_windows() { "USERPROFILE" } else { "HOME" };
    let home = env::var(home_var).unwrap_or_else(|_| {
        panic!("{home_var} not set; pass OPENFHE_ROOT explicitly")
    });
    PathBuf::from(home).join(".local").join("openfhe")
}

/// Resolve the Microsoft SEAL install root: `SEAL_ROOT` if set, otherwise
/// `<home>/.local/seal`, mirroring [`openfhe_root`]'s convention.
pub fn seal_root() -> PathBuf {
    if let Ok(root) = env::var("SEAL_ROOT") {
        return PathBuf::from(root);
    }
    let home_var = if target_is_windows() { "USERPROFILE" } else { "HOME" };
    let home = env::var(home_var).unwrap_or_else(|_| panic!("{home_var} not set; pass SEAL_ROOT explicitly"));
    PathBuf::from(home).join(".local").join("seal")
}

/// True when compiling for a Windows target (any environment: MSVC or GNU).
pub fn target_is_windows() -> bool {
    env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
}

/// True when compiling for the MSVC ABI specifically (`cl.exe`/`link.exe`
/// semantics), as opposed to Unix or windows-gnu (MinGW, GNU-style flags).
pub fn target_is_msvc() -> bool {
    env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
}

/// Emit the linker arg that lets a *binary* target resolve OpenFHE's
/// shared libraries at runtime from their non-system install prefix.
///
/// Unix only: Windows has no rpath equivalent — the resulting .dll must
/// instead be on `PATH` or copied next to the binary (see each crate's
/// build.rs doc comment for why this can't live in heip-ffi's build.rs).
pub fn emit_openfhe_rpath(root: &std::path::Path) {
    if target_is_windows() {
        return;
    }
    println!(
        "cargo:rustc-link-arg=-Wl,--disable-new-dtags,-rpath,{}",
        root.join("lib").display()
    );
}
