#!/usr/bin/env bash
# Interactive dev-environment setup for Axion (HEIP) on Debian/Ubuntu,
# including WSL — the "known-working" path documented in README.md.
#
# Walks through, in order: base build tools (git/gcc/g++/make/cmake/
# pkg-config), optionally the Tauri GUI's GTK3/WebKitGTK dev headers, and
# building + installing OpenFHE from source into $OPENFHE_ROOT (default
# ~/.local/openfhe). Each step is skipped if already satisfied, so it's
# safe to re-run.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OPENFHE_VERSION=v1.6.2 # keep in step with setup-windows.sh and .github/workflows

if [ -t 1 ]; then
    BOLD=$'\033[1m'; DIM=$'\033[2m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'; RED=$'\033[31m'; RESET=$'\033[0m'
else
    BOLD=""; DIM=""; GREEN=""; YELLOW=""; RED=""; RESET=""
fi

ASSUME_YES=0
CHECK_ONLY=0
NO_GUI=0
NO_OPENFHE=0
NO_BUILD=0
for arg in "$@"; do
    case "$arg" in
        -y|--yes) ASSUME_YES=1 ;;
        --check) CHECK_ONLY=1 ;;
        --no-gui) NO_GUI=1 ;;
        --no-openfhe) NO_OPENFHE=1 ;;
        --no-build) NO_BUILD=1 ;;
        -h|--help)
            cat <<'EOF'
Usage: scripts/setup.sh [--yes] [--check] [--no-gui] [--no-openfhe] [--no-build]

Interactive setup for building Axion (HEIP) on Debian/Ubuntu (incl. WSL).

  -y, --yes      assume "yes" to every prompt (non-interactive)
  --check        report status only; installs and builds nothing
  --no-gui       never offer/install the Tauri GUI's GTK3/WebKitGTK deps
  --no-openfhe   never offer to build/install OpenFHE from source
  --no-build     never offer to run cargo build at the end

The skip flags exist so a non-interactive caller (e.g. a GUI wrapper) can
pin which steps run without needing a TTY for prompts.
EOF
            exit 0
            ;;
        *)
            echo "unknown argument: $arg (see --help)" >&2
            exit 1
            ;;
    esac
done

say()  { printf '%s\n' "${BOLD}==>${RESET} $*"; }
info() { printf '%s\n' "${DIM}    $*${RESET}"; }
ok()   { printf '%s\n' "${GREEN}    ok:${RESET} $*"; }
warn() { printf '%s\n' "${YELLOW}    warn:${RESET} $*"; }
err()  { printf '%s\n' "${RED}    error:${RESET} $*" >&2; }

have() { command -v "$1" >/dev/null 2>&1; }

SUDO="sudo"
[ "$(id -u)" = "0" ] && SUDO=""

confirm() {
    local prompt="$1"
    [ "$ASSUME_YES" = 1 ] && return 0
    if [ ! -t 0 ]; then
        warn "no TTY for prompt, defaulting to no: $prompt"
        return 1
    fi
    local reply
    read -r -p "$prompt [y/N] " reply </dev/tty || return 1
    case "$reply" in [yY]|[yY][eE][sS]) return 0 ;; *) return 1 ;; esac
}

# apt-get install via sudo, but fails fast with a clear message instead
# of hanging when sudo needs a password and there's no terminal to prompt
# on (e.g. this script launched hidden from launch.ps1's runhidden Run
# entry) — sudo blocking forever on an unreachable password prompt is a
# silent hang from the caller's point of view.
sudo_install() {
    if [ -n "$SUDO" ] && ! sudo -n true 2>/dev/null; then
        if [ ! -t 0 ] || [ ! -t 1 ]; then
            err "sudo needs a password to install packages ($*), but no terminal is attached to prompt for one."
            err "run this once from an interactive terminal: sudo apt-get install -y $*"
            return 1
        fi
    fi
    $SUDO apt-get update && $SUDO apt-get install -y "$@"
}

# Prints the first package name (from the given candidates) that exists
# in the configured apt sources — package names for the same library
# (webkit2gtk, libsoup) differ across Ubuntu/Debian releases.
pick_pkg() {
    local pkg
    for pkg in "$@"; do
        if apt-cache show "$pkg" >/dev/null 2>&1; then
            echo "$pkg"
            return 0
        fi
    done
    return 1
}

say "Checking platform"
if ! have apt-get; then
    err "This installer only supports Debian/Ubuntu (apt-get not found)."
    err "See README.md for manual setup steps on other platforms."
    exit 1
fi
ok "apt-based system detected"

say "Checking Rust toolchain"
if have cargo && have rustc; then
    ok "cargo $(cargo --version | cut -d' ' -f2), rustc $(rustc --version | cut -d' ' -f2)"
else
    err "cargo/rustc not found. Install Rust first: https://rustup.rs"
    exit 1
fi

say "Checking base build tools"
declare -A TOOL_PKG=( [gcc]=build-essential [g++]=build-essential [make]=build-essential [cmake]=cmake [pkg-config]=pkg-config [git]=git )
missing_pkgs=()
for tool in gcc g++ make cmake pkg-config git; do
    if have "$tool"; then
        ok "$tool"
    else
        warn "$tool not found"
        missing_pkgs+=("${TOOL_PKG[$tool]}")
    fi
done
if [ "${#missing_pkgs[@]}" -gt 0 ]; then
    mapfile -t missing_pkgs < <(printf '%s\n' "${missing_pkgs[@]}" | sort -u)
    info "packages needed: ${missing_pkgs[*]}"
    if [ "$CHECK_ONLY" = 1 ]; then
        warn "(--check) would install: ${missing_pkgs[*]}"
    elif confirm "Install missing build tools via apt (${missing_pkgs[*]})?"; then
        sudo_install "${missing_pkgs[@]}" || exit 1
    else
        warn "skipping — later steps may fail without these"
    fi
else
    ok "all base build tools present"
fi

say "Tauri GUI dependencies (optional)"
do_gui=0
if [ "$NO_GUI" = 1 ]; then
    info "skipped (--no-gui)"
elif [ "$CHECK_ONLY" = 1 ]; then
    info "(--check) skipping interactive prompt"
elif confirm "Set up GTK3/WebKitGTK dev headers for the Tauri GUI? (skip if you only need heip-server)"; then
    do_gui=1
fi

if [ "$do_gui" = 1 ]; then
    webkit_pkg=$(pick_pkg libwebkit2gtk-4.1-dev libwebkit2gtk-4.0-dev) || { err "no libwebkit2gtk-dev package found in apt sources"; webkit_pkg=""; }
    jsc_pkg=$(pick_pkg libjavascriptcoregtk-4.1-dev libjavascriptcoregtk-4.0-dev) || jsc_pkg=""
    soup_pkg=$(pick_pkg libsoup-3.0-dev libsoup2.4-dev) || soup_pkg=""
    gui_pkgs=(pkg-config libgtk-3-dev librsvg2-dev libxdo-dev libssl-dev)
    [ -n "$webkit_pkg" ] && gui_pkgs+=("$webkit_pkg")
    [ -n "$jsc_pkg" ] && gui_pkgs+=("$jsc_pkg")
    [ -n "$soup_pkg" ] && gui_pkgs+=("$soup_pkg")

    missing_gui=()
    for pkg in "${gui_pkgs[@]}"; do
        if dpkg -s "$pkg" >/dev/null 2>&1; then
            ok "$pkg"
        else
            warn "$pkg not found"
            missing_gui+=("$pkg")
        fi
    done
    if [ "${#missing_gui[@]}" -gt 0 ]; then
        info "packages needed: ${missing_gui[*]}"
        if [ "$CHECK_ONLY" = 1 ]; then
            warn "(--check) would install: ${missing_gui[*]}"
        else
            sudo_install "${missing_gui[@]}" || exit 1
        fi
    else
        ok "all GUI dependencies present"
    fi
else
    info "skipped (heip-server and the non-GUI crates don't need these)"
fi

say "OpenFHE"
root="${OPENFHE_ROOT:-$HOME/.local/openfhe}"
info "expected at: $root"

if [ -d "$root/include/openfhe" ] && compgen -G "$root/lib/libOPENFHEcore*" >/dev/null 2>&1; then
    installed="$(sed -n 's/^set(PACKAGE_VERSION "\(.*\)")$/\1/p' "$root/lib/OpenFHE/OpenFHEConfigVersion.cmake" 2>/dev/null || true)"
    if [ -z "$installed" ] || [ "v$installed" = "$OPENFHE_VERSION" ]; then
        ok "OpenFHE already installed at $root"
    else
        warn "OpenFHE v$installed is installed at $root, but this project is built against $OPENFHE_VERSION"
        info "to replace it, remove $root and run this script again"
    fi
else
    warn "OpenFHE not found at $root"
    if [ "$NO_OPENFHE" = 1 ]; then
        info "skipped (--no-openfhe)"
    elif [ "$CHECK_ONLY" = 1 ]; then
        info "(--check) would clone, build, and install OpenFHE $OPENFHE_VERSION (~10-20 min)"
    elif confirm "Clone, build, and install OpenFHE $OPENFHE_VERSION from source into $root now? This takes roughly 10-20 minutes"; then
        src_dir="$HOME/src/openfhe-development"
        mkdir -p "$HOME/src"
        if [ -d "$src_dir/.git" ]; then
            info "reusing existing clone at $src_dir"
            git -C "$src_dir" fetch --depth 1 origin "refs/tags/$OPENFHE_VERSION:refs/tags/$OPENFHE_VERSION"
            git -C "$src_dir" checkout --detach "$OPENFHE_VERSION"
        else
            git clone --depth 1 --branch "$OPENFHE_VERSION" https://github.com/openfheorg/openfhe-development.git "$src_dir"
        fi
        mkdir -p "$src_dir/build"
        (
            cd "$src_dir/build"
            # stdbuf -oL: line-buffer cmake/make's own stdout even though
            # it's redirected to a file, not a tty — otherwise glibc's
            # default full-buffering (a few KB at a time) sits on this
            # step's output long enough that a caller tailing the log live
            # (scripts/launch.ps1, when run from installer/Axion-Setup.iss)
            # sees nothing new for stretches of this ~10-20 minute build,
            # indistinguishable from a hang.
            stdbuf -oL -eL cmake .. \
                -DCMAKE_INSTALL_PREFIX="$root" \
                -DCMAKE_BUILD_TYPE=Release \
                -DMATHBACKEND=4 \
                -DWITH_OPENMP=ON \
                -DBUILD_SHARED=ON \
                -DBUILD_STATIC=OFF \
                -DBUILD_UNITTESTS=OFF \
                -DBUILD_EXAMPLES=OFF \
                -DBUILD_BENCHMARKS=OFF
            stdbuf -oL -eL make -j"$(nproc)"
            stdbuf -oL -eL make install
        )
        if [ -d "$root/include/openfhe" ]; then
            ok "OpenFHE installed at $root"
        else
            err "install finished but headers are missing at $root/include/openfhe — check the build log above"
            exit 1
        fi
    else
        warn "skipping — crates depending on heip-core/heip-ffi won't build without this"
    fi
fi

say "Build"
if [ "$NO_BUILD" = 1 ]; then
    info "skipped (--no-build)"
elif [ "$CHECK_ONLY" = 1 ]; then
    info "(--check) skipping build"
elif confirm "Run 'cargo build' now to confirm everything works?"; then
    if [ "$do_gui" = 1 ]; then
        (cd "$REPO_ROOT" && stdbuf -oL -eL cargo build --workspace)
    else
        (cd "$REPO_ROOT" && stdbuf -oL -eL cargo build -p heip-server)
    fi
else
    info "skipped — run 'cargo build --workspace' (or -p heip-server) yourself when ready"
fi

say "Done"
