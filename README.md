# Axion HEIP

Rust wrapper around [OpenFHE](https://github.com/openfheorg/openfhe-development) for CKKS, BFV, and BGV workflows and encrypted ML, with an HTTP compute server (`heip-server`) and Iced desktop UI (`heip-gui`).

Requires OpenFHE headers (`include/openfhe/`) and libraries (`lib/`) at `OPENFHE_ROOT` (defaults to `~/.local/openfhe` on Unix/WSL, `%USERPROFILE%\.local\openfhe` on Windows). On Debian/Ubuntu/WSL, run `scripts/setup.sh` (or `scripts/setup.sh --check`).

```sh
cargo build --workspace
cargo run -p heip-server --bin heip-server   # default :8787
cargo run -p heip-gui --bin heip-gui
cargo test --workspace
```

`heip-server` never receives secret keys from `heip-gui`, and neither process persists state after exit.

- `crates/heip-ffi` — `cxx` bindings to OpenFHE (`cpp/`).
- `crates/heip-core` — safe Rust API (`Context`, `Ciphertext`, presets, serialization).
- `crates/heip-ppml` — linear regression, logistic regression (degree-3 polynomial sigmoid), and a small dense NN.
- `crates/heip-server`, `crates/heip-gui`, `crates/heip-build-common`.
- `native/heip-qt` — standalone Qt6/C++ demo (unmaintained).

Building OpenFHE itself on native Windows/MSVC is untested here.
