use heip_build_common::{emit_openfhe_rpath, openfhe_root};

fn main() {
    emit_openfhe_rpath(&openfhe_root());
    println!("cargo:rerun-if-env-changed=OPENFHE_ROOT");
}
