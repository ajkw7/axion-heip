//! A genuine two-process client/server split over CKKS, in contrast to
//! `cloud-sim` which simulates the split within a single process (see its
//! doc comment in `main.rs` for why: OpenFHE's key registries are
//! process-global, so a real client and server need separate processes
//! anyway — this is that, over a plain TCP socket).
//!
//! Wire format is hand-rolled (length-prefixed frames over `TcpStream`)
//! rather than pulling in a serialization crate, since every payload is
//! already either a fixed-width integer or an opaque `Vec<u8>` blob
//! (OpenFHE's own binary serialization, produced by `heip-core`).
//!
//! Protocol, one request per connection:
//!   client -> server: u8 scheme_id, u32 mult_depth, u64 vector_len,
//!     frame(context_bytes), frame(public_key_bytes),
//!     frame(eval_mult_key_bytes), frame(eval_rotation_key_bytes),
//!     frame(ct_a_bytes), frame(ct_b_bytes)
//!   server -> client: 3x [u8 ok, frame(payload)] for add, mul, dot_product
//!     in that order — `ok=0`'s payload is a UTF-8 error message instead
//!     of ciphertext bytes (e.g. depth exhausted), so one op failing
//!     doesn't abort the other two.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};

use heip_core::{Ciphertext, Context, ContextBundle, SchemeKind};

fn write_frame(stream: &mut impl Write, data: &[u8]) -> io::Result<()> {
    stream.write_all(&(data.len() as u32).to_le_bytes())?;
    stream.write_all(data)
}

/// Frames larger than this are rejected before allocating: `run_server`
/// accepts connections from anyone who can reach the port (no auth), so a
/// length prefix must be validated before it's trusted as an allocation
/// size — otherwise a single malformed 4-byte prefix (e.g. `0xFFFFFFFF`)
/// can trigger a multi-gigabyte allocation attempt and abort the process.
/// 256 MiB comfortably covers any real ciphertext/key blob this protocol
/// ever sends.
const MAX_FRAME_LEN: u32 = 256 * 1024 * 1024;

fn read_frame(stream: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf);
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} exceeds max {MAX_FRAME_LEN}"),
        ));
    }
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_u8(stream: &mut impl Write, v: u8) -> io::Result<()> {
    stream.write_all(&[v])
}

fn read_u8(stream: &mut impl Read) -> io::Result<u8> {
    let mut b = [0u8; 1];
    stream.read_exact(&mut b)?;
    Ok(b[0])
}

fn write_u32(stream: &mut impl Write, v: u32) -> io::Result<()> {
    stream.write_all(&v.to_le_bytes())
}

fn read_u32(stream: &mut impl Read) -> io::Result<u32> {
    let mut b = [0u8; 4];
    stream.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn write_u64(stream: &mut impl Write, v: u64) -> io::Result<()> {
    stream.write_all(&v.to_le_bytes())
}

fn read_u64(stream: &mut impl Read) -> io::Result<u64> {
    let mut b = [0u8; 8];
    stream.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn scheme_id(scheme: SchemeKind) -> u8 {
    match scheme {
        SchemeKind::Ckks => 0,
        SchemeKind::Bfv => 1,
        SchemeKind::Bgv => 2,
    }
}

/// Runs a server that accepts connections one at a time (this is a demo,
/// not a production service — no concurrency, no auth, no TLS), and for
/// each one: loads a public-only context (never receives a secret key),
/// deserializes two ciphertexts, computes add/mul/dot_product, and sends
/// the results back. It genuinely never has the means to decrypt.
pub fn run_server(port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("bind failed: {e}"))?;
    println!("[server] listening on 127.0.0.1:{port} (Ctrl+C to stop)");

    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[server] connection error: {e}");
                continue;
            }
        };
        if let Err(e) = handle_connection(stream) {
            eprintln!("[server] request failed: {e}");
        }
    }
    Ok(())
}

fn handle_connection(mut stream: TcpStream) -> io::Result<()> {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    println!("[server] connection from {peer}");

    let scheme = match read_u8(&mut stream)? {
        0 => SchemeKind::Ckks,
        1 => SchemeKind::Bfv,
        2 => SchemeKind::Bgv,
        other => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("unknown scheme id {other}"))),
    };
    let mult_depth = read_u32(&mut stream)?;
    let vector_len = read_u64(&mut stream)? as usize;
    let context_bytes = read_frame(&mut stream)?;
    let public_key_bytes = read_frame(&mut stream)?;
    let eval_mult_key_bytes = read_frame(&mut stream)?;
    let eval_rotation_key_bytes = read_frame(&mut stream)?;
    let ct_a_bytes = read_frame(&mut stream)?;
    let ct_b_bytes = read_frame(&mut stream)?;

    // security_level doesn't round-trip over this protocol (it's only
    // used client-side, to size the context originally) — Classic128 is
    // a harmless placeholder since Context::load doesn't re-derive
    // parameters from it, only carries it for bookkeeping.
    let bundle = ContextBundle {
        context: context_bytes,
        public_key: public_key_bytes,
        secret_key: Vec::new(),
        eval_mult_key: eval_mult_key_bytes,
        eval_rotation_keys: eval_rotation_key_bytes,
        scheme,
        mult_depth,
        security_level: heip_core::SecurityLevel::Classic128,
    };

    let respond = |stream: &mut TcpStream, result: heip_core::Result<Ciphertext>| -> io::Result<()> {
        match result {
            Ok(ct) => match ct.to_bytes() {
                Ok(bytes) => {
                    write_u8(stream, 1)?;
                    write_frame(stream, &bytes)
                }
                Err(e) => {
                    write_u8(stream, 0)?;
                    write_frame(stream, e.to_string().as_bytes())
                }
            },
            Err(e) => {
                write_u8(stream, 0)?;
                write_frame(stream, e.to_string().as_bytes())
            }
        }
    };

    let ctx = match Context::load(&bundle) {
        Ok(ctx) => ctx,
        Err(e) => {
            let msg = format!("server: failed to load context: {e}");
            write_u8(&mut stream, 0)?;
            write_frame(&mut stream, msg.as_bytes())?;
            write_u8(&mut stream, 0)?;
            write_frame(&mut stream, msg.as_bytes())?;
            write_u8(&mut stream, 0)?;
            write_frame(&mut stream, msg.as_bytes())?;
            return Ok(());
        }
    };
    let ct_a = Ciphertext::from_bytes(&ct_a_bytes, vector_len);
    let ct_b = Ciphertext::from_bytes(&ct_b_bytes, vector_len);
    let (ct_a, ct_b) = match (ct_a, ct_b) {
        (Ok(a), Ok(b)) => (a, b),
        _ => {
            let msg = "server: failed to deserialize ciphertexts".to_string();
            write_u8(&mut stream, 0)?;
            write_frame(&mut stream, msg.as_bytes())?;
            write_u8(&mut stream, 0)?;
            write_frame(&mut stream, msg.as_bytes())?;
            write_u8(&mut stream, 0)?;
            write_frame(&mut stream, msg.as_bytes())?;
            return Ok(());
        }
    };

    println!("[server] computing add / mul / dot_product (never sees plaintext or secret key)…");
    respond(&mut stream, ctx.add(&ct_a, &ct_b))?;
    respond(&mut stream, ctx.mul(&ct_a, &ct_b))?;
    respond(&mut stream, ctx.dot_product(&ct_a, &ct_b))?;

    println!("[server] done, connection closed.");
    Ok(())
}

pub struct ClientRequest {
    pub server_addr: String,
    pub mult_depth: u32,
    pub scale_mod_size: u32,
    pub batch_size: u32,
    pub vector_len: usize,
    /// Artificial one-way delay applied before sending the request and
    /// before reading each response, to approximate a real network's RTT.
    pub latency_ms: u64,
}

/// The client half: builds its own context and keeps the secret key
/// entirely local, sends a public bundle plus two encrypted vectors to
/// the server, and decrypts whatever comes back.
pub fn run_client(req: &ClientRequest) -> Result<(), String> {
    let a: Vec<f64> = (0..req.vector_len).map(|i| (i as f64 + 1.0) * 0.5).collect();
    let b: Vec<f64> = (0..req.vector_len).map(|i| (i as f64 + 1.0) * 0.25).collect();

    let mut ctx = Context::new(heip_core::ContextParams::Ckks(heip_core::CkksParams {
        mult_depth: req.mult_depth,
        scale_mod_size: req.scale_mod_size,
        batch_size: req.batch_size,
        ..Default::default()
    }))
    .map_err(|e| format!("context creation failed: {e}"))?;
    ctx.key_gen().map_err(|e| format!("key_gen failed: {e}"))?;

    let ct_a = ctx.encrypt_real(&a).map_err(|e| format!("encrypt a failed: {e}"))?;
    let ct_b = ctx.encrypt_real(&b).map_err(|e| format!("encrypt b failed: {e}"))?;
    let public_bundle = ctx.save_public().map_err(|e| format!("save_public failed: {e}"))?;

    println!("[client] connecting to {}…", req.server_addr);
    let mut stream = TcpStream::connect(&req.server_addr).map_err(|e| format!("connect failed: {e}"))?;

    simulate_latency(req.latency_ms);
    write_u8(&mut stream, scheme_id(public_bundle.scheme)).map_err(|e| e.to_string())?;
    write_u32(&mut stream, public_bundle.mult_depth).map_err(|e| e.to_string())?;
    write_u64(&mut stream, req.vector_len as u64).map_err(|e| e.to_string())?;
    write_frame(&mut stream, &public_bundle.context).map_err(|e| e.to_string())?;
    write_frame(&mut stream, &public_bundle.public_key).map_err(|e| e.to_string())?;
    write_frame(&mut stream, &public_bundle.eval_mult_key).map_err(|e| e.to_string())?;
    write_frame(&mut stream, &public_bundle.eval_rotation_keys).map_err(|e| e.to_string())?;
    write_frame(&mut stream, &ct_a.to_bytes().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    write_frame(&mut stream, &ct_b.to_bytes().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    println!("[client] sent public context + 2 encrypted vectors; awaiting results…");

    let expected_add: Vec<f64> = a.iter().zip(&b).map(|(x, y)| x + y).collect();
    let expected_mul: Vec<f64> = a.iter().zip(&b).map(|(x, y)| x * y).collect();
    let expected_dot: f64 = a.iter().zip(&b).map(|(x, y)| x * y).sum();

    print_op_result(&mut stream, &ctx, "add", req.vector_len, req.latency_ms, |dec| {
        format!("max_abs_error = {:.3e}", heip_core::verify::max_abs_error(&expected_add, dec))
    })?;
    print_op_result(&mut stream, &ctx, "mul", req.vector_len, req.latency_ms, |dec| {
        format!("max_abs_error = {:.3e}", heip_core::verify::max_abs_error(&expected_mul, dec))
    })?;
    print_op_result(&mut stream, &ctx, "dot_product", 1, req.latency_ms, |dec| {
        format!("abs_error = {:.3e}", (dec.first().copied().unwrap_or(f64::NAN) - expected_dot).abs())
    })?;

    Ok(())
}

fn simulate_latency(latency_ms: u64) {
    if latency_ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(latency_ms));
    }
}

fn print_op_result(
    stream: &mut TcpStream,
    ctx: &Context,
    name: &str,
    length: usize,
    latency_ms: u64,
    describe: impl FnOnce(&[f64]) -> String,
) -> Result<(), String> {
    simulate_latency(latency_ms);
    let ok = read_u8(stream).map_err(|e| e.to_string())? == 1;
    let payload = read_frame(stream).map_err(|e| e.to_string())?;
    if !ok {
        let msg = String::from_utf8_lossy(&payload);
        println!("[client] {name}: server reported an error — {msg}");
        return Ok(());
    }
    let ct = Ciphertext::from_bytes(&payload, length).map_err(|e| format!("{name}: failed to deserialize result: {e}"))?;
    let decoded = ctx.decrypt_real(&ct).map_err(|e| format!("{name}: decrypt failed: {e}"))?;
    // Fixed precision, not `{:?}`'s full f64 precision — CKKS's inherent
    // approximation noise (already surfaced via max_abs_error in
    // `describe`) would otherwise print as a wall of trailing digits.
    let formatted: Vec<String> = decoded.iter().map(|v| format!("{v:.4}")).collect();
    println!("[client] {name}: [{}]  ({})", formatted.join(", "), describe(&decoded));
    Ok(())
}
