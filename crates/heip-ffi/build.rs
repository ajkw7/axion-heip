use heip_build_common::{openfhe_root, target_is_msvc, target_is_windows};
use std::env;

fn main() {
    // OpenFHE's own headers stop with `#error "MSVC COMPILER IS NOT SUPPORTED"`,
    // so say what to do instead of failing deep inside a C++ build log.
    if target_is_msvc() {
        panic!(
            "OpenFHE does not support MSVC. On Windows, build for x86_64-pc-windows-gnu with \
             MinGW-w64 (scripts/setup-windows.sh), or use WSL"
        );
    }

    let root = openfhe_root();
    let include = root.join("include/openfhe");
    let libdir = root.join("lib");

    if !include.exists() {
        panic!(
            "OpenFHE headers not found at {} (set OPENFHE_ROOT to override)",
            include.display()
        );
    }

    let mut build = cxx_build::bridge("src/lib.rs");
    build
        .file("cpp/shim.cpp")
        .include("cpp")
        .define("MATHBACKEND", "4")
        .warnings(true);

    // OpenFHE's own headers trigger warnings (e.g. -Wunused-parameter deep
    // in template instantiations) that we can't fix since we don't own
    // that code. Adding them as system includes (-isystem) suppresses warnings from *their* headers
    // specifically, while keeping full warnings on for cpp/shim.cpp above.
    for dir in [
        include.clone(),
        include.join("core"),
        include.join("pke"),
        include.join("binfhe"),
    ] {
        build.flag(format!("-isystem{}", dir.display()));
    }

    // MinGW's <cmath> hides M_PI/M_E under strict -std=c++17 unless asked;
    // OpenFHE's headers use both.
    if target_is_windows() {
        build.define("_USE_MATH_DEFINES", None);
    }

    // -O3 for release builds and -O2 elsewhere, to match Rust's own
    // dev/release opt-level split.
    let opt = if env::var("PROFILE").as_deref() == Ok("release") {
        "-O3"
    } else {
        "-O2"
    };
    build
        .flag_if_supported("-std=c++17")
        .flag_if_supported("-fopenmp")
        .flag_if_supported(opt);

    build.compile("heip-ffi-shim");

    println!("cargo:rustc-link-search=native={}", libdir.display());
    println!("cargo:rustc-link-lib=dylib=OPENFHEcore");
    println!("cargo:rustc-link-lib=dylib=OPENFHEpke");
    println!("cargo:rustc-link-lib=dylib=OPENFHEbinfhe");
    // `cargo:rustc-link-arg=-fopenmp` only applies to binaries built by
    // *this* crate; since heip-ffi is a lib, downstream bins never see it.
    // Link libgomp directly instead, which does propagate transitively.
    println!("cargo:rustc-link-lib=dylib=gomp");
    // rpath likewise only applies to bin-producing crates; each binary
    // crate (e.g. heip-server) sets it in its own build.rs. Windows has no
    // rpath equivalent (see heip-build-common) so that step is skipped
    // there entirely.

    println!("cargo:rerun-if-changed=cpp/shim.h");
    println!("cargo:rerun-if-changed=cpp/shim.cpp");
    println!("cargo:rerun-if-changed=cpp/bounded_archive.h");
    println!("cargo:rerun-if-changed=src/lib.rs");
    println!("cargo:rerun-if-env-changed=OPENFHE_ROOT");
}
