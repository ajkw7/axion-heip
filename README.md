# Axion

HEIP — Homomorphic Encryption Intelligence Platform
A safe Rust wrapper around [OpenFHE](https://github.com/openfheorg/openfhe-development)
for exploring, benchmarking, and demonstrating homomorphic-encryption
workflows (CKKS/BFV/BGV) and privacy-preserving ML, exposed via a CLI
first and a Slint GUI dashboard second.

## Layout

- `crates/heip-ffi` — low-level `cxx`-bridge FFI surface over OpenFHE (C++ shim in `cpp/`).
- `crates/heip-core` — safe, ergonomic Rust API (`Context`, `Ciphertext`, presets, serialization). Everything else depends on this, never on `heip-ffi` directly.
- `crates/heip-ppml` — privacy-preserving ML models with matched plaintext/encrypted prediction paths: linear regression, logistic regression (sigmoid via a degree-3 polynomial approximation — HE has no native `exp`/division), and a small dense-layer neural net.
- `crates/heip-cli` — the `heip` binary: scheme benchmarks, a real two-process client/server demo, and PPML demos.
- `crates/heip-gui` — the `heip-gui` binary: a Slint desktop dashboard covering the same context/arithmetic/PPML workflows.
- `crates/heip-build-common` — shared `build.rs` helpers (OpenFHE root resolution, MSVC/Windows vs. Unix detection).
- `native/heip-qt` — a standalone Qt6/C++ "inspector" proving the C++ core works without the Rust/cxx stack. A secondary demo, not a maintained second front-end.

## Setup

You need an OpenFHE install (headers + shared libs) at `OPENFHE_ROOT`
(default `~/.local/openfhe` on Unix/WSL, `%USERPROFILE%\.local\openfhe`
on Windows), containing `include/openfhe/` and `lib/`.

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

The workspace has two binaries, so specify one:

```
cargo run -p heip-cli --bin heip -- <subcommand>
cargo run -p heip-gui --bin heip-gui
```

CLI subcommands (`cargo run -p heip-cli --bin heip -- --help` for the
full list with descriptions):

| Command | What it does |
|---|---|
| `presets` | List built-in context parameter presets (size/security/depth tradeoffs). |
| `ckks` / `bfv` / `bgv` | Benchmark + correctness-check add/mul/scalar-mul for each scheme. |
| `cloud-sim` | Client/server split simulated within one process. |
| `serve` / `connect` | A **real** two-process client/server split over TCP — `serve` never receives a secret key and can't decrypt; `connect` builds the encrypted vectors and decrypts the results. Run `serve` in one terminal, `connect` in another. |
| `ppml-linear` / `ppml-logistic` / `ppml-nn` | Encrypted inference demos for each PPML model, compared against plaintext. |

Example:

```
# terminal 1
cargo run -p heip-cli --bin heip -- serve --port 7878
# terminal 2
cargo run -p heip-cli --bin heip -- connect --server 127.0.0.1:7878 --vector-len 8
```

## Tests

```
cargo test --workspace
```
