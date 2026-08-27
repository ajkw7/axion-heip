use heip_build_common::{emit_openfhe_rpath, openfhe_root};

/// See heip-core/build.rs / heip-server/build.rs for the full rationale:
/// OpenFHE's .so files live in a non-system prefix with no rpath of
/// their own, and `heip-ppml`'s own test binaries need to resolve them
/// directly — that doesn't propagate from heip-ffi, which is a lib target.
/// No-op on Windows; see heip-build-common::emit_openfhe_rpath.
fn main() {
    emit_openfhe_rpath(&openfhe_root());
    println!("cargo:rerun-if-env-changed=OPENFHE_ROOT");
}
