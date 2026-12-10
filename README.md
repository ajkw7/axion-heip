# Axion HEIP

Homomorphic Encryption Intelligence Platform: Rust wrapper around [OpenFHE](https://github.com/openfheorg/openfhe-development) for CKKS, BFV, and BGV workflows and encrypted machine learning, served over HTTP to an Iced desktop app.

## Quick Start

Requires OpenFHE headers (`include/openfhe/`) and shared libraries (`lib/`) at `OPENFHE_ROOT` (defaults to `~/.local/openfhe` on Unix/WSL, `%USERPROFILE%\.local\openfhe` on Windows).

- **Debian/Ubuntu/WSL (recommended)**: run `scripts/setup.sh` (interactive, idempotent) to install build tools and OpenFHE from source; run `scripts/setup.sh --check` for status only.
- **Build, run, and test**:

```sh
cargo build --workspace
cargo run -p heip-server --bin heip-server   # Terminal 1: HTTP compute server (default :8787)
cargo run -p heip-gui --bin heip-gui         # Terminal 2: Iced desktop app
cargo test --workspace
```

`heip-server` never receives secret keys from `heip-gui`, and neither process persists state after exit.

## Layout

- `crates/heip-ffi` — low-level `cxx` bindings to OpenFHE (`cpp/` C++ shim).
- `crates/heip-core` — safe Rust API (`Context`, `Ciphertext`, presets, serialization); all higher crates depend on this, not `heip-ffi`.
- `crates/heip-ppml` — encrypted/plaintext ML models: linear regression, logistic regression (degree-3 polynomial sigmoid approximation, since homomorphic encryption lacks native `exp`/division), and a small dense neural network.
- `crates/heip-server` — HTTP compute server (`heip-server`) for context/ciphertext operations, benchmarks, and experiments.
- `crates/heip-gui` — Iced desktop app (`heip-gui`) talking to `heip-server` over HTTP.
- `crates/heip-build-common` — shared `build.rs` helpers for locating OpenFHE across Windows/MSVC and Unix.
- `native/heip-qt` — standalone Qt6/C++ inspector demo (secondary, not a maintained front-end).

## Limits

- **Native Windows/MSVC**: `build.rs` and CMake support MSVC, but building OpenFHE itself on MSVC is untested here (DLL exports and OpenMP require manual setup).
