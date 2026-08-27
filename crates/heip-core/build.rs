use heip_build_common::{emit_openfhe_rpath, openfhe_root};

/// Same rationale as heip-server/build.rs: OpenFHE's .so files live in a
/// non-system prefix and carry no rpath of their own, and `heip-core`'s
/// own test binaries need to resolve them directly (this doesn't apply
/// transitively from heip-ffi, which is a lib target). No-op on Windows,
/// which has no rpath equivalent — see heip-build-common.
fn main() {
    emit_openfhe_rpath(&openfhe_root());
    println!("cargo:rerun-if-env-changed=OPENFHE_ROOT");
}
