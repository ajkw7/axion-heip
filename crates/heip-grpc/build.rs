use heip_build_common::{emit_openfhe_rpath, openfhe_root};

fn main() {
    // protoc-bin-vendored supplies a prebuilt protoc binary — no system
    // install (and so no sudo) needed, unlike a plain `apt-get install
    // protobuf-compiler`.
    std::env::set_var(
        "PROTOC",
        protoc_bin_vendored::protoc_bin_path().expect("bundled protoc binary"),
    );

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&["proto/heip.proto"], &["proto"])
        .expect("failed to compile heip.proto");

    emit_openfhe_rpath(&openfhe_root());
    println!("cargo:rerun-if-changed=proto/heip.proto");
    println!("cargo:rerun-if-env-changed=OPENFHE_ROOT");
}
