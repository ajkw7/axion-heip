//! Bootstrapping laboratory: runs the same mul/rotate/add/mul sequence a
//! [`crate::Tracer`] traced through `Tracer::bootstrap` would use to reach
//! the edge of this small demo context's usable depth, then bootstraps and
//! measures latency, memory
//! delta, precision after, throughput, and how much depth was actually
//! restored — real, measured numbers against the working bootstrap recipe
//! in `heip_core::Context::new_ckks_bootstrap`.
//!
//! Deliberately does NOT decrypt right before bootstrapping to report a
//! "precision before" number: under this recipe's small ring dimension
//! (chosen for demo speed, not security), decoding a ciphertext that's
//! already at the edge of its usable depth can itself fail ("approximation
//! error too high") rather than just being imprecise — bootstrapping
//! exists specifically so you never have to decrypt in that state. That
//! failure mode is real and was hit while building this module; working
//! around it by decrypting anyway would misrepresent what bootstrapping is
//! for.

use std::time::Instant;

use heip_core::{Context, Result, SecurityLevel};
use serde::Serialize;
use sysinfo::System;

#[derive(Debug, Clone, Serialize)]
pub struct BootstrapLabReport {
    pub ring_dimension: u32,
    pub slots: usize,
    pub mult_depth: u32,
    pub level_before_bootstrap: u32,
    pub bootstrap_latency_ns: u64,
    pub throughput_bootstraps_per_sec: f64,
    pub memory_rss_delta_bytes: i64,
    pub level_after_bootstrap: u32,
    pub max_abs_error_after: f64,
    pub depth_restored: u32,
}

pub fn run() -> Result<BootstrapLabReport> {
    let mut ctx = Context::new_ckks_bootstrap(2, [1, 1], SecurityLevel::Classic128, 1 << 12)?;
    ctx.key_gen()?;
    ctx.gen_rotation_keys(&[1])?;

    let ring_dimension = ctx.estimate().ring_dimension;
    let slots = (ring_dimension / 2) as usize;
    let mult_depth = ctx.mult_depth();

    // Same mul -> rotate -> add -> mul sequence `Tracer::bootstrap` traces
    // to reach the edge of this recipe's usable depth.
    let values: Vec<f64> = (0..slots).map(|i| (i as f64 + 1.0) * 0.1).collect();
    let ct1 = ctx.encrypt_real(&values)?;
    let ct2 = ctx.mul(&ct1, &ct1)?;
    let ct3 = ctx.rotate(&ct2, 1)?;
    let ct4 = ctx.add(&ct3, &ct2)?;
    let ct = ctx.mul(&ct4, &ct1)?;

    let sq: Vec<f64> = values.iter().map(|v| v * v).collect();
    let rotated: Vec<f64> = (0..slots).map(|i| sq[(i + 1) % slots]).collect();
    let combined: Vec<f64> = rotated.iter().zip(&sq).map(|(a, b)| a + b).collect();
    let plain: Vec<f64> = combined.iter().zip(&values).map(|(a, b)| a * b).collect();

    let level_before_bootstrap = ct.level();

    let mut sys = System::new();
    let pid = sysinfo::get_current_pid().expect("current pid must be resolvable");
    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]));
    let mem_before = sys.process(pid).map(|p| p.memory()).unwrap_or(0) as i64;

    let start = Instant::now();
    let refreshed = ctx.bootstrap(&ct)?;
    let latency = start.elapsed();

    sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]));
    let mem_after = sys.process(pid).map(|p| p.memory()).unwrap_or(0) as i64;

    let decoded_after = ctx.decrypt_real(&refreshed)?;
    let max_abs_error_after = decoded_after
        .iter()
        .zip(&plain)
        .map(|(d, p)| (d - p).abs())
        .fold(0.0, |max: f64, err| {
            // `f64::max` would drop a NaN.
            if max.is_nan() || err.is_nan() {
                f64::NAN
            } else {
                max.max(err)
            }
        });

    let level_after_bootstrap = refreshed.level();
    let depth_restored = mult_depth.saturating_sub(level_after_bootstrap);

    Ok(BootstrapLabReport {
        ring_dimension,
        slots,
        mult_depth,
        level_before_bootstrap,
        bootstrap_latency_ns: latency.as_nanos() as u64,
        throughput_bootstraps_per_sec: if latency.as_secs_f64() > 0.0 {
            1.0 / latency.as_secs_f64()
        } else {
            0.0
        },
        memory_rss_delta_bytes: mem_after - mem_before,
        level_after_bootstrap,
        max_abs_error_after,
        depth_restored,
    })
}

pub fn render_text(r: &BootstrapLabReport) -> String {
    format!(
        "bootstrapping laboratory\n\
         ring_dimension={} slots={} mult_depth={}\n\
         reached level {} before bootstrap (precision not measured here — see module docs for why)\n\
         bootstrap: latency={:.1}ms throughput={:.2}/sec memory_delta={}B\n\
         after bootstrap: level={} (depth restored: {}) max_abs_error={:.3e}\n",
        r.ring_dimension,
        r.slots,
        r.mult_depth,
        r.level_before_bootstrap,
        r.bootstrap_latency_ns as f64 / 1e6,
        r.throughput_bootstraps_per_sec,
        r.memory_rss_delta_bytes,
        r.level_after_bootstrap,
        r.depth_restored,
        r.max_abs_error_after,
    )
}
