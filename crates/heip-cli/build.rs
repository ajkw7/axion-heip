use heip_build_common::{emit_openfhe_rpath, openfhe_root};

/// heip-ffi links OpenFHE's shared libraries from a non-system prefix
/// (typically ~/.local/openfhe/lib), so the final binary needs an rpath
/// pointing at them. This has to live here (not in heip-ffi's build.rs):
/// `cargo:rustc-link-arg` only applies to the crate that produces the
/// bin target, not to libraries it depends on.
///
/// No-op on Windows: there's no rpath equivalent for the PE loader, so
/// OpenFHE's .dlls must be on `PATH` or next to the exe instead — see
/// heip-build-common::emit_openfhe_rpath.
fn main() {
    emit_openfhe_rpath(&openfhe_root());
    println!("cargo:rerun-if-env-changed=OPENFHE_ROOT");
}
