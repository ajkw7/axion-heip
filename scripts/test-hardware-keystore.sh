#!/usr/bin/env bash
# Runs the hardware key-store round trip against a software TPM and a software HSM.
# Needs swtpm and SoftHSM2 (Debian/Ubuntu: apt install swtpm softhsm2). No root, no real hardware touched.
# SOFTHSM2_MODULE overrides the path of libsofthsm2.so.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d)
swtpm_pid=
cleanup() {
    [ -z "$swtpm_pid" ] || kill "$swtpm_pid" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

round_trip() { cargo test -q -p heip-secure --test hardware_keystore -- --ignored --nocapture; }

echo "== TPM 2.0 (swtpm)"
mkdir "$work/tpm"
swtpm socket --tpm2 --tpmstate dir="$work/tpm" --server type=unixio,path="$work/tpm.sock" \
    --flags not-need-init,startup-clear &
swtpm_pid=$!
for _ in $(seq 50); do [ -S "$work/tpm.sock" ] && break; sleep 0.1; done
(
    unset HEIP_PKCS11_MODULE
    export HEIP_TPM2_DEVICE="$work/tpm.sock" HEIP_TPM2_KEY_DIR="$work/keys"
    round_trip
)

echo "== PKCS#11 (SoftHSM2)"
module=${SOFTHSM2_MODULE:-$(ls /usr/lib/softhsm/libsofthsm2.so /usr/lib*/*/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so 2>/dev/null | head -1)}
[ -n "$module" ] || { echo "libsofthsm2.so not found; set SOFTHSM2_MODULE" >&2; exit 1; }
mkdir "$work/tokens"
echo "directories.tokendir = $work/tokens" > "$work/softhsm2.conf"
printf '4321\n' > "$work/pin"
export SOFTHSM2_CONF="$work/softhsm2.conf"
softhsm2-util --module "$module" --init-token --free --label heip-test --so-pin 1234 --pin 4321
(
    export HEIP_PKCS11_MODULE="$module" HEIP_PKCS11_TOKEN=heip-test HEIP_PKCS11_PIN_FILE="$work/pin"
    round_trip
)
