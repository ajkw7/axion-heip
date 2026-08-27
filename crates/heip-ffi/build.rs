use heip_build_common::{openfhe_root, target_is_msvc};
use std::env;

fn main() {
    let root = openfhe_root();
    let include = root.join("include/openfhe");
    let libdir = root.join("lib");

    if !include.exists() {
        panic!(
            "OpenFHE headers not found at {} (set OPENFHE_ROOT to override)",
            include.display()
        );
    }

    let msvc = target_is_msvc();

    let mut build = cxx_build::bridge("src/lib.rs");
    build
        .file("cpp/shim.cpp")
        .include("cpp")
        .define("MATHBACKEND", "4")
        .warnings(true);

    // OpenFHE's own headers trigger warnings (e.g. -Wunused-parameter deep
    // in template instantiations) that we can't fix since we don't own
    // that code. Adding them as system includes (-isystem, MSVC's
    // /external:I equivalent) suppresses warnings from *their* headers
    // specifically, while keeping full warnings on for cpp/shim.cpp above.
    for dir in [include.clone(), include.join("core"), include.join("pke"), include.join("binfhe")] {
        let dir = dir.display();
        if msvc {
            build.flag(format!("/external:I{dir}"));
        } else {
            build.flag(format!("-isystem{dir}"));
        }
    }

    if msvc {
        // cl.exe: no GNU-style -std=/-fopenmp/-O2. /openmp both enables
        // OpenMP pragmas *and* auto-links vcomp, so no separate "link
        // libgomp" step is needed on this path (unlike GCC/Clang below).
        // /external:W0 silences warnings from /external:I paths above;
        // requires /experimental:external on MSVC toolsets before it
        // became default (VS 2019 16.10+).
        build
            .flag("/std:c++17")
            .flag("/openmp")
            .flag("/O2")
            .flag("/experimental:external")
            .flag("/external:W0");
    } else {
        // MSVC's /O2 above is already its highest optimization level (no
        // /O3 equivalent); GCC/Clang have a genuine -O3 step up, so use it
        // for release builds and keep -O2 elsewhere to match Rust's own
        // dev/release opt-level split.
        let opt = if env::var("PROFILE").as_deref() == Ok("release") { "-O3" } else { "-O2" };
        build
            .flag_if_supported("-std=c++17")
            .flag_if_supported("-fopenmp")
            .flag_if_supported(opt);
    }

    build.compile("heip-ffi-shim");

    println!("cargo:rustc-link-search=native={}", libdir.display());
    println!("cargo:rustc-link-lib=dylib=OPENFHEcore");
    println!("cargo:rustc-link-lib=dylib=OPENFHEpke");
    println!("cargo:rustc-link-lib=dylib=OPENFHEbinfhe");
    // `cargo:rustc-link-arg=-fopenmp` only applies to binaries built by
    // *this* crate; since heip-ffi is a lib, downstream bins never see it.
    // Link libgomp directly instead, which does propagate transitively.
    // MSVC's /openmp above auto-links vcomp.lib instead, so skip this.
    if !msvc {
        println!("cargo:rustc-link-lib=dylib=gomp");
    }
    // rpath likewise only applies to bin-producing crates; each binary
    // crate (e.g. heip-server) sets it in its own build.rs. Windows has no
    // rpath equivalent (see heip-build-common) so that step is skipped
    // there entirely.

    println!("cargo:rerun-if-changed=cpp/shim.h");
    println!("cargo:rerun-if-changed=cpp/shim.cpp");
    println!("cargo:rerun-if-changed=src/lib.rs");
    println!("cargo:rerun-if-env-changed=OPENFHE_ROOT");
}
