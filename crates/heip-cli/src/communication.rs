//! Communication analysis: a real client/server round trip (its own
//! small protocol, separate from `net.rs`'s `serve`/`connect` — kept
//! independent so this doesn't risk regressing that already-verified
//! wire format) instrumented end-to-end, reporting the exact latency
//! breakdown requested: encryption, upload, server compute, download,
//! decryption, total — plus plaintext/ciphertext size and serialization/
//! deserialization time.
//!
//! "Server compute" is a real, separately-measured number, not a
//! network-time guess: the server times its own `add` call with
//! `Instant::now()` and reports the nanoseconds back over the wire before
//! the payload frame, so the client can subtract it from the round trip
//! to get real network overhead too.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use heip_core::{CkksParams, Context, ContextParams};

fn write_frame(stream: &mut impl Write, data: &[u8]) -> io::Result<()> {
    stream.write_all(&(data.len() as u32).to_le_bytes())?;
    stream.write_all(data)
}

// Same bound as `net.rs`'s `read_frame` and for the same reason: a length
// prefix must be validated before it's trusted as an allocation size.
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

fn write_u64(stream: &mut impl Write, v: u64) -> io::Result<()> {
    stream.write_all(&v.to_le_bytes())
}

fn read_u64(stream: &mut impl Read) -> io::Result<u64> {
    let mut b = [0u8; 8];
    stream.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

/// One-shot server: accepts exactly one connection, reads a context
/// bundle + one ciphertext, computes `ct + ct` (timed), sends the
/// compute time and the result back, then returns. Meant to be spawned
/// on a background thread by [`run_analysis`] itself, not run standalone.
fn serve_once(listener: TcpListener) -> io::Result<()> {
    let (mut stream, _) = listener.accept()?;

    let bundle_bytes = read_frame(&mut stream)?;
    let ct_bytes = read_frame(&mut stream)?;
    let vector_len = read_u64(&mut stream)? as usize;

    let bundle: heip_core::ContextBundle = deserialize_bundle(&bundle_bytes);
    let ctx = Context::load(&bundle).map_err(io::Error::other)?;
    let ct = heip_core::Ciphertext::from_bytes(&ct_bytes, vector_len).map_err(io::Error::other)?;

    let t = Instant::now();
    let result = ctx.add(&ct, &ct).map_err(io::Error::other)?;
    let compute_ns = t.elapsed().as_nanos() as u64;

    let result_bytes = result.to_bytes().map_err(io::Error::other)?;
    write_u64(&mut stream, compute_ns)?;
    write_frame(&mut stream, &result_bytes)?;
    Ok(())
}

// Minimal bespoke bundle framing for this module's own tiny protocol —
// not `net.rs`'s wire format, so a length-prefixed concatenation is fine.
fn serialize_bundle(b: &heip_core::ContextBundle) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [&b.context, &b.public_key, &b.eval_mult_key, &b.eval_rotation_keys] {
        out.extend_from_slice(&(part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn deserialize_bundle(bytes: &[u8]) -> heip_core::ContextBundle {
    let mut parts = Vec::new();
    let mut i = 0;
    for _ in 0..4 {
        let len = u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
        i += 4;
        parts.push(bytes[i..i + len].to_vec());
        i += len;
    }
    heip_core::ContextBundle {
        context: parts[0].clone(),
        public_key: parts[1].clone(),
        secret_key: Vec::new(),
        eval_mult_key: parts[2].clone(),
        eval_rotation_keys: parts[3].clone(),
        scheme: heip_core::SchemeKind::Ckks,
        mult_depth: 2,
        security_level: heip_core::SecurityLevel::Classic128,
    }
}

#[derive(Debug, Clone)]
pub struct LatencyBreakdown {
    pub plaintext_bytes: usize,
    pub ciphertext_bytes: usize,
    pub encryption_ns: u64,
    pub serialization_ns: u64,
    pub upload_ns: u64,
    pub server_compute_ns: u64,
    pub network_overhead_ns: u64,
    pub download_ns: u64,
    pub deserialization_ns: u64,
    pub decryption_ns: u64,
    pub total_ns: u64,
    pub simulated_one_way_latency_ms: u64,
}

/// Runs one real instrumented round trip against a same-process server
/// (spawned on its own thread, one real `TcpListener` and one real
/// `TcpStream` — genuinely separate socket I/O, not an in-memory
/// shortcut). `simulated_latency_ms` adds an artificial one-way delay
/// before each socket write (same convention as `net.rs`'s `--latency-ms`)
/// so the demo has a non-trivial "network" component on loopback, where
/// real latency would otherwise round to ~0.
pub fn run_analysis(vector_len: usize, simulated_latency_ms: u64) -> Result<LatencyBreakdown, String> {
    let values: Vec<f64> = (0..vector_len).map(|i| (i as f64 + 1.0) * 0.5).collect();
    let plaintext_bytes = vector_len * std::mem::size_of::<f64>();
    let batch_size = vector_len.max(2).next_power_of_two() as u32;

    // Everything that needs the client's full-key Context happens in this
    // scope, which ends (dropping the Context) before the server thread
    // ever calls Context::load on a bundle sharing the same key tag.
    // heip-ffi's HeContext registers keys in OpenFHE's process-global
    // registry by tag, and only one live HeContext per tag is safe at a
    // time within one process (see multi_client.rs's doc comment, and
    // crates/heip-core/tests/serialization.rs's own
    // public_bundle_can_compute_but_never_decrypt test, which documents
    // the same constraint). An earlier version of this function kept the
    // client's Context alive on the main thread for the whole round trip
    // while the server thread concurrently loaded a bundle from the same
    // tag — confirmed to hang indefinitely (~0% CPU, unkillable by
    // `timeout`/SIGTERM, needed manual `kill -9`) before this rewrite.
    let (full_bundle, bundle_bytes, ct_bytes, encryption_ns, serialization_ns, ciphertext_bytes) = {
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams { mult_depth: 2, batch_size, ..Default::default() })).map_err(|e| e.to_string())?;
        ctx.key_gen().map_err(|e| e.to_string())?;

        let t = Instant::now();
        let ct = ctx.encrypt_real(&values).map_err(|e| e.to_string())?;
        let encryption_ns = t.elapsed().as_nanos() as u64;
        let ciphertext_bytes = ct.serialized_size().map_err(|e| e.to_string())?;

        let t = Instant::now();
        let full_bundle = ctx.save_full().map_err(|e| e.to_string())?;
        let public_bundle = ctx.save_public().map_err(|e| e.to_string())?;
        let bundle_bytes = serialize_bundle(&public_bundle);
        let ct_bytes = ct.to_bytes().map_err(|e| e.to_string())?;
        let serialization_ns = t.elapsed().as_nanos() as u64;

        (full_bundle, bundle_bytes, ct_bytes, encryption_ns, serialization_ns, ciphertext_bytes)
    };

    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let server_thread = std::thread::spawn(move || serve_once(listener));

    if simulated_latency_ms > 0 {
        std::thread::sleep(Duration::from_millis(simulated_latency_ms));
    }
    let mut stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;

    let t = Instant::now();
    write_frame(&mut stream, &bundle_bytes).map_err(|e| e.to_string())?;
    write_frame(&mut stream, &ct_bytes).map_err(|e| e.to_string())?;
    write_u64(&mut stream, vector_len as u64).map_err(|e| e.to_string())?;
    let upload_ns = t.elapsed().as_nanos() as u64;

    let round_trip_start = Instant::now();
    if simulated_latency_ms > 0 {
        std::thread::sleep(Duration::from_millis(simulated_latency_ms));
    }
    let server_compute_ns = read_u64(&mut stream).map_err(|e| e.to_string())?;

    let t = Instant::now();
    let result_bytes = read_frame(&mut stream).map_err(|e| e.to_string())?;
    let download_ns = t.elapsed().as_nanos() as u64;
    let round_trip_ns = round_trip_start.elapsed().as_nanos() as u64;
    let network_overhead_ns = round_trip_ns.saturating_sub(server_compute_ns).saturating_sub(download_ns);

    let t = Instant::now();
    let result_ct = heip_core::Ciphertext::from_bytes(&result_bytes, vector_len).map_err(|e| e.to_string())?;
    let deserialization_ns = t.elapsed().as_nanos() as u64;

    // Join the server thread — and with it, the guarantee that its
    // loaded (same-tag) Context has already been dropped — before
    // reconstructing a Context from the full bundle to decrypt. This is
    // the second half of the non-overlapping-lifetime discipline
    // described above: the client's *original* Context was already
    // dropped before the server thread started; now we wait for the
    // server's Context to be gone too before bringing a same-tag Context
    // back for the final decrypt.
    server_thread.join().map_err(|_| "server thread panicked".to_string())?.map_err(|e| e.to_string())?;

    let t = Instant::now();
    let decrypt_ctx = Context::load(&full_bundle).map_err(|e| e.to_string())?;
    let decoded = decrypt_ctx.decrypt_real(&result_ct).map_err(|e| e.to_string())?;
    let decryption_ns = t.elapsed().as_nanos() as u64;

    let expected: Vec<f64> = values.iter().map(|v| v * 2.0).collect();
    let max_abs_error = heip_core::verify::max_abs_error(&expected, &decoded);
    if max_abs_error > 1e-3 {
        return Err(format!("result verification failed: max_abs_error={max_abs_error:.3e}"));
    }

    let total_ns = encryption_ns + serialization_ns + upload_ns + server_compute_ns + network_overhead_ns + download_ns + deserialization_ns + decryption_ns;

    Ok(LatencyBreakdown {
        plaintext_bytes,
        ciphertext_bytes,
        encryption_ns,
        serialization_ns,
        upload_ns,
        server_compute_ns,
        network_overhead_ns,
        download_ns,
        deserialization_ns,
        decryption_ns,
        total_ns,
        simulated_one_way_latency_ms: simulated_latency_ms,
    })
}

pub fn render_text(b: &LatencyBreakdown) -> String {
    let ms = |ns: u64| ns as f64 / 1e6;
    format!(
        "communication analysis (simulated one-way latency: {}ms)\n\
         plaintext size:  {}B\n\
         ciphertext size: {}B  ({:.1}x expansion)\n\n\
         Total latency\n\
         Encryption        {:>8.2} ms\n\
         Serialization     {:>8.2} ms\n\
         Upload            {:>8.2} ms\n\
         Server compute    {:>8.2} ms  (measured server-side, not inferred)\n\
         Network overhead  {:>8.2} ms  (round trip minus server compute minus download)\n\
         Download          {:>8.2} ms\n\
         Deserialization   {:>8.2} ms\n\
         Decryption        {:>8.2} ms\n\
         ──────────────────────────────\n\
         Total             {:>8.2} ms\n",
        b.simulated_one_way_latency_ms,
        b.plaintext_bytes,
        b.ciphertext_bytes,
        b.ciphertext_bytes as f64 / b.plaintext_bytes.max(1) as f64,
        ms(b.encryption_ns),
        ms(b.serialization_ns),
        ms(b.upload_ns),
        ms(b.server_compute_ns),
        ms(b.network_overhead_ns),
        ms(b.download_ns),
        ms(b.deserialization_ns),
        ms(b.decryption_ns),
        ms(b.total_ns),
    )
}
