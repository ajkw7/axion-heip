#!/usr/bin/env bash
# Build OpenFHE natively on Windows with MinGW-w64, then check that Rust can use it.
# Run from Git Bash or an MSYS2 shell.
#
#   scripts/setup-windows.sh             build + install OpenFHE (skipped if already installed)
#   scripts/setup-windows.sh --test      ... then run the workspace tests against it
#
# MSVC is not an option: OpenFHE's headers reject it (#error "MSVC COMPILER IS NOT SUPPORTED").
#
# Needs: MSYS2 with `pacman -S mingw-w64-ucrt-x86_64-{gcc,cmake,ninja}`, git, and
# `rustup toolchain install stable-x86_64-pc-windows-gnu`.
# Environment: MINGW_BIN     (default /c/msys64/ucrt64/bin)
#              OPENFHE_ROOT  (default %USERPROFILE%\.local\openfhe)
#              OPENFHE_BUILD (default C:\ofhe-build; keep it short, object paths get long)
set -euo pipefail

MINGW_BIN="${MINGW_BIN:-/c/msys64/ucrt64/bin}"
ROOT="$(cygpath -m "${OPENFHE_ROOT:-$USERPROFILE/.local/openfhe}")"
WORK="$(cygpath -m "${OPENFHE_BUILD:-C:/ofhe-build}")"
VERSION=v1.6.2 # the version this was tested with; keep in step with setup.sh and .github/workflows

[ -x "$MINGW_BIN/g++.exe" ] || { echo "no g++ in $MINGW_BIN (set MINGW_BIN)" >&2; exit 1; }
export PATH="$MINGW_BIN:$PATH"

if [ -f "$ROOT/lib/libOPENFHEpke.dll.a" ]; then
    echo "OpenFHE already installed at $ROOT"
else
    [ -d "$WORK/src/.git" ] || git clone --depth 1 --branch "$VERSION" \
        https://github.com/openfheorg/openfhe-development.git "$WORK/src"
    cmake -S "$WORK/src" -B "$WORK/build" -G Ninja \
        -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ \
        -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$ROOT" \
        -DMATHBACKEND=4 -DWITH_OPENMP=ON -DBUILD_SHARED=ON -DBUILD_STATIC=OFF \
        -DBUILD_UNITTESTS=OFF -DBUILD_EXAMPLES=OFF -DBUILD_BENCHMARKS=OFF
    cmake --build "$WORK/build"
    cmake --install "$WORK/build"
fi

cat <<MSG

To build Axion HEIP natively, in this kind of shell:
  export PATH="$MINGW_BIN:$(cygpath -u "$ROOT")/bin:\$PATH"   # Windows finds the DLLs through PATH
  export OPENFHE_ROOT="$ROOT" RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnu CC=gcc CXX=g++
  cargo build --workspace
MSG

if [ "${1:-}" = --test ]; then
    export PATH="$(cygpath -u "$ROOT")/bin:$PATH" OPENFHE_ROOT="$ROOT"
    export RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnu CC=gcc CXX=g++
    cd "$(dirname "$0")/.."
    cargo test --workspace
fi
