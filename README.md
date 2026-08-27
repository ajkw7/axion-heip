# Axion

HEIP — Homomorphic Encryption Intelligence Platform
A safe Rust wrapper around [OpenFHE](https://github.com/openfheorg/openfhe-development)
for exploring, benchmarking, and demonstrating homomorphic-encryption
workflows (CKKS/BFV/BGV) and privacy-preserving ML, exposed via a
Tauri desktop dashboard backed by an HTTP compute server.

## Layout

- `crates/heip-ffi` — low-level `cxx`-bridge FFI surface over OpenFHE (C++ shim in `cpp/`).
- `crates/heip-core` — safe, ergonomic Rust API (`Context`, `Ciphertext`, presets, serialization). Everything else depends on this, never on `heip-ffi` directly.
- `crates/heip-ppml` — privacy-preserving ML models with matched plaintext/encrypted prediction paths: linear regression, logistic regression (sigmoid via a degree-3 polynomial approximation — HE has no native `exp`/division), and a small dense-layer neural net.
- `crates/heip-server` — the `heip-server` binary: an HTTP compute backend (context/ciphertext ops, benchmarks, experiments) that `heip-gui` talks to over plain HTTP.
- `crates/heip-gui` — the `heip-gui` binary: a Tauri desktop dashboard covering the same context/arithmetic/PPML workflows, reached via `heip-server`.
- `crates/heip-build-common` — shared `build.rs` helpers (OpenFHE root resolution, MSVC/Windows vs. Unix detection).
- `native/heip-qt` — a standalone Qt6/C++ "inspector" proving the C++ core works without the Rust/cxx stack. A secondary demo, not a maintained second front-end.

## Setup

You need an OpenFHE install (headers + shared libs) at `OPENFHE_ROOT`
(default `~/.local/openfhe` on Unix/WSL, `%USERPROFILE%\.local\openfhe`
on Windows), containing `include/openfhe/` and `lib/`.

**Debian/Ubuntu/WSL**: `scripts/setup.sh` walks through this interactively
— base build tools, optionally the Tauri GUI's GTK3/WebKitGTK headers, and
building + installing OpenFHE from source — skipping whatever's already
in place, so it's safe to re-run. `scripts/setup.sh --check` reports
status without installing or building anything.

**Native Windows/MSVC**: not proven yet — build.rs and CMake support the
MSVC toolchain, but nobody has actually built OpenFHE itself for MSVC
here. OpenFHE's Windows support is known to be finicky (DLL symbol
exports, OpenMP), so treat it as a from-source project of its own if you
want to try it.

**WSL (recommended, known-working)**: if OpenFHE is already installed
inside your WSL distro at `~/.local/openfhe`, everything just builds:

```
wsl
cd /mnt/c/path/to/Axion
cargo build --workspace
```

## Running

Start the compute server, then the desktop dashboard, which talks to it
over plain HTTP (`heip-server` never receives a secret key from the GUI
process, and neither persists anything beyond the running process):

```
# terminal 1 — HTTP compute backend (defaults to port 8787)
cargo run -p heip-server --bin heip-server

# terminal 2 — Tauri dashboard
cargo run -p heip-gui --bin heip-gui
```

## Tests

```
cargo test --workspace
```
