fn main() {
    heip_build_common::emit_openfhe_rpath(&heip_build_common::openfhe_root());
    println!("cargo:rerun-if-env-changed=OPENFHE_ROOT");

    if let Ok(output) =
        std::process::Command::new(std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string()))
            .arg("--version")
            .output()
    {
        if let Ok(version) = String::from_utf8(output.stdout) {
            println!("cargo:rustc-env=HEIP_RUSTC_VERSION={}", version.trim());
        }
    }
}
