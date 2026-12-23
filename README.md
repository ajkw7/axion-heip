# Axion HEIP

Rust wrapper around [OpenFHE](https://github.com/openfheorg/openfhe-development) for CKKS, BFV, and BGV workflows and encrypted ML, with an HTTP compute server (`heip-server`) and Iced desktop UI (`heip-gui`).

## Requirements

OpenFHE headers (`include/openfhe/`) and libraries (`lib/`) at `OPENFHE_ROOT` (defaults to `~/.local/openfhe` on Unix/WSL, `%USERPROFILE%\.local\openfhe` on Windows). On Debian/Ubuntu/WSL, run `scripts/setup.sh` (or `scripts/setup.sh --check`). The setup scripts and CI all build OpenFHE v1.6.2.

On native Windows, OpenFHE rejects MSVC, so build with MinGW-w64 and the `x86_64-pc-windows-gnu` Rust toolchain: `scripts/setup-windows.sh` (Git Bash) builds OpenFHE v1.6.2 and prints the environment to set. The workspace tests pass this way.

## Quick start

```sh
cargo build --workspace
cargo run -p heip-server --bin heip-server   # default 127.0.0.1:8787
cargo run -p heip-gui --bin heip-gui
```

## What stays private

The server and GUI are a demo of encrypted computation, not of keeping data from the server: `heip-server` generates the keys, encrypts what `heip-gui` sends it as plaintext, and decrypts the results. To keep data private, encrypt and decrypt with `heip-core` on the client and send the server only a `Context::save_public` bundle and ciphertexts; `heip-server` has no API for that yet. Neither process persists state after exit.

## Server access

`heip-server` and `heip-grpc-server` listen on loopback only. To use another address, set `HEIP_SERVER_BIND` and a `HEIP_SERVER_TOKEN` of at least 16 characters (`HEIP_GRPC_BIND` and `HEIP_GRPC_TOKEN` for gRPC); clients send it as `Authorization: Bearer <token>`, and `heip-gui` reads the same `HEIP_SERVER_TOKEN`. Neither server encrypts its traffic, so put TLS in front of it on an untrusted network.

Without a token, `heip-server` also refuses requests that a web page could have sent: any with an `Origin` header, and any whose `Host` is not `localhost` or a loopback address. Set a token to use it from a browser or under another name.

To keep the token out of the environment, store it in the OS keychain with `cargo run -p heip-secure --bin heip-token -- store <name>` (it reads the token from standard input; `delete <name>` removes it) and set `HEIP_SERVER_TOKEN_KEY=<name>` for `heip-server` and `heip-gui`. On Linux this is the kernel keyring, which is emptied at reboot.

## Limits and errors

`heip-server` keeps contexts in memory only, drops them after 30 minutes without use, and limits request sizes. `heip-grpc-server` runs one benchmark at a time, with at most 100 iterations and vectors of up to 32768 values.

An OpenFHE calculation can't be interrupted, so both servers run it in a process of its own (the same program, started with `--heip-worker`) and end that process if the calculation takes too long. The limit is 300 seconds; `HEIP_SERVER_TIMEOUT` and `HEIP_GRPC_TIMEOUT` set another number of seconds, up to 86400. In `heip-server`, each context has its own process, which holds its keys and ciphertexts, so there can be up to 16 of them and one more for requests that need no context. Keys are only ever in that process's memory, and data passes through pipes. A process ends with its server, even if the server is killed.

What a client of `heip-server` sees:

- `503`: other calculations kept the request waiting for 5 minutes, or there are too many connections. Nothing was done; try again later.
- `504`: the calculation took too long and was stopped. If it used a context, that context is gone with its keys and ciphertexts; other contexts are not affected.
- `500`: the calculation failed. If its process crashed, its context is gone too, and the message says so.
- `410`: the context was lost earlier in one of these ways. Create a new one.

`heip-grpc-server` answers `DEADLINE_EXCEEDED` when a benchmark takes too long, and also stops it when the client gives up. The processes contain crashes and endless calculations; they are not a sandbox, because they run as the same user as the server.

## Audit log

`HEIP_AUDIT_LOG=<file>` makes `heip-server` record every key generation and decryption, before it runs, in a log that only its own user can read; use one file per server. It needs a key: at least 32 random bytes as hexadecimal digits in `HEIP_AUDIT_KEY`, or a keychain entry named by `HEIP_AUDIT_KEY_ENTRY`. `heip-token generate <name>` creates such an entry without showing it. (The release packages contain `heip-token` and `heip-audit`.) On Linux, where the keyring is emptied at reboot, make the key yourself (`openssl rand -hex 32`), keep it somewhere safe, and `heip-token store` it after each boot: without its key a log can't be verified or continued.

Each entry has an HMAC-SHA-256 tag that covers the entry before it, so changing, reordering or removing entries is detected. Entries cut off the end, an older copy put back, or a removed file are only detected with an anchor (below). An operation that can't be logged is refused, and the server won't start without the key or with a log that fails the check, has an incomplete last line, or uses the earlier format without a key. It never repairs or replaces such a file: move it away to start a new log.

### Anchor

`HEIP_AUDIT_ANCHOR=<file>` adds an anchor: a second file with the number of entries and the last tag, authenticated with the same key. It is optional, also in production mode, and leaves the log's format as it is. Put it on storage that whoever can change the log can't, and use one per log. Make it once, as the server's user and before the server first starts with it:

```sh
export HEIP_AUDIT_LOG=/var/log/heip/audit.log HEIP_AUDIT_ANCHOR=/mnt/other/heip-audit.anchor HEIP_AUDIT_KEY_ENTRY=heip-audit
cargo run -p heip-secure --bin heip-audit -- init-anchor   # trusts the log as it is now; also works before there is one
cargo run -p heip-server --bin heip-server
cargo run -p heip-secure --bin heip-audit -- verify        # any time the server isn't running
```

- The server then won't start, and `verify` fails, if the log was cut short or replaced by an older copy, is another log, or is missing, or if the anchor is missing, invalid, or more than one entry behind. A missing anchor is never made automatically: `init-anchor` would hide whatever was removed, so first find out why it is gone.
- Each entry is on disk before the anchor counts it. After a crash in between, the log is one entry ahead; the server accepts that and updates the anchor. Until then that entry could be cut off unnoticed, but its operation never returned a result. A crash in the middle of writing an entry still leaves an incomplete last line, which is refused as described above.
- If the anchor can't be written, the operation is refused, and so is every other one until it can. The refused operation stays in the log.
- Every entry costs a second small file written, flushed and renamed, so slow anchor storage slows down each key generation and decryption. On one Windows PC with a local anchor, that was about 25 ms instead of 3 ms per entry. The server needs permission to create files in the anchor's folder, and in production mode a file system that supports owner-only permissions.
- To start a new log, move both files away and run `init-anchor` again.
- It doesn't protect against someone who can change both files, for instance by taking over the server's account: they can put back old copies that match. Someone with the key can forge both. Copies of the anchor on storage that keeps old versions help against the first.

## Production mode

`HEIP_SECURITY_MODE=production` makes the token, the audit log and its owner-only permissions mandatory; the default, `demo`, requires none of them.

## Loading saved data

Loading a damaged or incomplete bundle or ciphertext returns an error. Sizes in the data are checked against the data that is left and against fixed limits before memory is allocated, and a reference to an object of another type is refused. The limits are 2^20 elements in a list, 512 moduli, 2^24 for the ring dimension times the number of moduli, 2^20 for the number of key switching digits times the square of the number of moduli, and one set of encryption parameters in each piece of data. A root of unity that OpenFHE wouldn't choose itself is refused too, because it would spoil later calculations with the same modulus in the whole process, and so are settings that OpenFHE doesn't know.

Still, load only data from sources you trust: values that are well-formed but chosen to do harm reach OpenFHE's own calculations, and `heip-core` runs those in your program's process. They can also just take long: a context with 240 moduli has 14 kB and takes about 5 seconds to load, and the time grows faster than the square of the number of moduli. If the data crosses a network or storage that others can write to, use the authenticated format, which refuses changed data before OpenFHE sees it:

```rust
let key = DataKey::from_hex(&hex)?; // the same secret on both sides
let bytes = ciphertext.to_authenticated_bytes(&key, "job 7, input 2")?;
let ciphertext = Ciphertext::from_authenticated_bytes(&bytes, &key, "job 7, input 2")?;
let bytes = context.save_public()?.to_authenticated_bytes(&key, "job 7, keys");
let context = Context::load(&ContextBundle::from_authenticated_bytes(&bytes, &key, "job 7, keys")?)?;
```

- The key is at least 32 random bytes and used for nothing else. `heip-token generate <name>` creates one in the OS keychain, and `heip_secure::keychain::load_secret` reads it.
- An HMAC-SHA-256 tag covers the data, its kind, the purpose (the text at the end), and what the plain format leaves to the caller: the vector length, the scheme, the depth and the security level.
- Whoever has the key is trusted completely, so don't share one key with parties that don't trust each other.
- An older copy written for the same purpose is accepted. Put something unique, such as a job number, in the purpose if that matters.
- Nothing is encrypted: a `save_full` bundle still contains the readable secret key.
- `to_bytes` and `from_bytes` work as before, and data saved with them stays readable. To convert it, load it once from where you trust it and save it again. `from_authenticated_bytes` never accepts data without a tag.

## Hardware keys

On Unix, `heip-secure` can seal keys with hardware:

- TPM 2.0 (default): `HEIP_TPM2_DEVICE` overrides the device, `HEIP_TPM2_KEY_DIR` the directory for sealed blobs.
- PKCS#11 token: set `HEIP_PKCS11_MODULE` to the vendor library and `HEIP_PKCS11_PIN_FILE` or `HEIP_PKCS11_PIN`; `HEIP_PKCS11_TOKEN` picks a token by label when there are several.

`scripts/test-hardware-keystore.sh` tests both against software devices (swtpm, SoftHSM2). Neither has been tried on a physical TPM or HSM.

## Layout

- `crates/heip-ffi` — `cxx` bindings to OpenFHE (`cpp/`).
- `crates/heip-core` — safe Rust API (`Context`, `Ciphertext`, presets, serialization).
- `crates/heip-plugin` — runs plugins as separate processes. `host::invoke` only runs a plugin that is signed with one of the Ed25519 keys the caller trusts, and runs it from a temporary copy.
- `crates/heip-ppml` — linear regression, logistic regression (degree-3 polynomial sigmoid), and a small dense NN.
- `crates/heip-worker` — runs calculations in a process that can be stopped, for both servers.
- `crates/heip-server`, `crates/heip-gui`, `crates/heip-build-common`.

## Testing

```sh
cargo test --workspace
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
