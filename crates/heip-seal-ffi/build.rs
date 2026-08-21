use heip_build_common::{seal_root, target_is_msvc};
use std::env;

fn main() {
    let root = seal_root();
    // SEAL's own install layout nests headers under a versioned dir
    // (SEAL-<major>.<minor>) rather than directly under include/ — this
    // glob keeps the build working across SEAL point releases without a
    // hardcoded "4.1".
    let include = std::fs::read_dir(root.join("include"))
        .unwrap_or_else(|e| panic!("SEAL include dir not found at {} ({e}); set SEAL_ROOT to override", root.join("include").display()))
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.file_name().and_then(|n| n.to_str()).map(|n| n.starts_with("SEAL-")).unwrap_or(false))
        .unwrap_or_else(|| panic!("no SEAL-<version> directory found under {}", root.join("include").display()));

    let libdir = root.join("lib");
    let msvc = target_is_msvc();

    let mut build = cxx_build::bridge("src/lib.rs");
    build.file("cpp/shim.cpp").include("cpp").warnings(true);

    // SEAL's headers are third-party; add them as a system include
    // (-isystem / MSVC's /external:I) so their warnings are suppressed
    // without silencing warnings from our own cpp/shim.cpp above.
    let include_display = include.display();
    if msvc {
        build.flag(format!("/external:I{include_display}"));
    } else {
        build.flag(format!("-isystem{include_display}"));
    }

    if msvc {
        build
            .flag("/std:c++17")
            .flag("/O2")
            .flag("/experimental:external")
            .flag("/external:W0");
    } else {
        // See heip-ffi/build.rs: MSVC's /O2 has no /O3 equivalent, but
        // GCC/Clang do, so bump to -O3 for release to match Rust's
        // opt-level = 3 there.
        let opt = if env::var("PROFILE").as_deref() == Ok("release") { "-O3" } else { "-O2" };
        build.flag_if_supported("-std=c++17").flag_if_supported(opt);
    }

    build.compile("heip-seal-ffi-shim");

    println!("cargo:rustc-link-search=native={}", libdir.display());
    // Static libs (SEAL and its bundled zstd) — no rpath needed, unlike
    // heip-ffi's OpenFHE dynamic libs, since static linking embeds them
    // directly into the final binary.
    println!("cargo:rustc-link-lib=static=seal-4.1");
    println!("cargo:rustc-link-lib=static=zstd");
    if !msvc {
        println!("cargo:rustc-link-lib=dylib=pthread");
    }

    println!("cargo:rerun-if-changed=cpp/shim.h");
    println!("cargo:rerun-if-changed=cpp/shim.cpp");
    println!("cargo:rerun-if-changed=src/lib.rs");
    println!("cargo:rerun-if-env-changed=SEAL_ROOT");
}
