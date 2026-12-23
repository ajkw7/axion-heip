//! Side-channel research mode: measures real execution-time distributions
//! for the same HE operation run over different classes of encrypted
//! input (e.g. all-zero vs. large-magnitude), to check whether timing
//! empirically correlates with the plaintext content of a ciphertext.
//!
//! This is explicitly not an exploit tool — it doesn't try to recover any
//! secret. Its purpose is educational: HE arithmetic is supposed to be
//! oblivious to plaintext content (every ciphertext of a given scheme/
//! parameter set goes through the same polynomial operations regardless
//! of what it encrypts), but "supposed to be" is a claim worth measuring,
//! not just asserting — and the measured system noise floor itself is the
//! real lesson for anyone building a timing-sensitive HE service.
//!
//! Deliberately NOT measured here: cache-miss counts and detailed
//! allocation traces would need hardware performance counters
//! (`perf_event_open`) or an allocator shim, neither of which is reliable
//! inside WSL2 — faking those numbers would be worse than omitting them.
//! Only wall-clock timing and process RSS (both genuinely measurable
//! cross-platform) are reported.

use std::time::Instant;

use heip_core::{CkksParams, Context, ContextParams, Preset, Result};
use serde::Serialize;
use sysinfo::System;

#[derive(Debug, Clone, Serialize)]
pub struct ClassStats {
    pub input_class: String,
    pub n: usize,
    pub mean_ns: f64,
    pub stddev_ns: f64,
    pub ci95_low_ns: f64,
    pub ci95_high_ns: f64,
    pub mean_rss_delta_bytes: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SideChannelReport {
    pub op: String,
    pub classes: Vec<ClassStats>,
    pub timing_distinguishable_at_95pct: bool,
}

fn stats_for(op: &str, class: &str, samples_ns: &[u64], rss_deltas: &[i64]) -> ClassStats {
    let n = samples_ns.len();
    let mean = samples_ns.iter().sum::<u64>() as f64 / n as f64;
    let variance = samples_ns
        .iter()
        .map(|&x| (x as f64 - mean).powi(2))
        .sum::<f64>()
        / n as f64;
    let stddev = variance.sqrt();
    let margin = 1.96 * stddev / (n as f64).sqrt();
    let mean_rss_delta = rss_deltas.iter().sum::<i64>() as f64 / n as f64;
    let _ = op;
    ClassStats {
        input_class: class.to_string(),
        n,
        mean_ns: mean,
        stddev_ns: stddev,
        ci95_low_ns: (mean - margin).max(0.0),
        ci95_high_ns: mean + margin,
        mean_rss_delta_bytes: mean_rss_delta,
    }
}

fn overlaps(a: &ClassStats, b: &ClassStats) -> bool {
    a.ci95_low_ns <= b.ci95_high_ns && b.ci95_low_ns <= a.ci95_high_ns
}

/// Times `op` (one of "encrypt", "add", "mul", "rotate") `trials` times
/// (after `warmup` discarded iterations) for each of two input classes —
/// an all-zero vector and a large-magnitude random-ish vector — under a
/// fixed CKKS context, and reports whether the resulting timing
/// distributions are statistically distinguishable at 95% confidence.
pub fn run(op: &str, vector_len: usize, trials: u32, warmup: u32) -> Result<SideChannelReport> {
    if trials == 0 {
        return Err(heip_core::HeipError::InvalidParameter(
            "trials must be at least 1".to_string(),
        ));
    }
    let slots = vector_len.max(2).next_power_of_two();
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
        batch_size: slots as u32,
        mult_depth: 2,
        ..Preset::Balanced.ckks()
    }))?;
    ctx.key_gen()?;
    ctx.gen_rotation_keys(&[1])?;

    let zero_values = vec![0.0f64; slots];
    let large_values: Vec<f64> = (0..slots)
        .map(|i| 1.0e6 * ((i as f64 + 1.0) * 0.618_034).fract() - 5.0e5)
        .collect();

    let mut sys = System::new();
    let pid = sysinfo::get_current_pid().expect("current pid must be resolvable");

    let mut time_class = |values: &[f64]| -> Result<(Vec<u64>, Vec<i64>)> {
        let ct_a = ctx.encrypt_real(values)?;
        let ct_b = ctx.encrypt_real(values)?;

        for _ in 0..warmup {
            run_once(&ctx, op, values, &ct_a, &ct_b)?;
        }

        let mut ns_samples = Vec::with_capacity(trials as usize);
        let mut rss_deltas = Vec::with_capacity(trials as usize);
        for _ in 0..trials {
            sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]));
            let rss_before = sys.process(pid).map(|p| p.memory()).unwrap_or(0) as i64;

            let start = Instant::now();
            run_once(&ctx, op, values, &ct_a, &ct_b)?;
            ns_samples.push(start.elapsed().as_nanos() as u64);

            sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[pid]));
            let rss_after = sys.process(pid).map(|p| p.memory()).unwrap_or(0) as i64;
            rss_deltas.push(rss_after - rss_before);
        }
        Ok((ns_samples, rss_deltas))
    };

    let (zero_ns, zero_rss) = time_class(&zero_values)?;
    let (large_ns, large_rss) = time_class(&large_values)?;

    let zero_stats = stats_for(op, "all-zero", &zero_ns, &zero_rss);
    let large_stats = stats_for(op, "large-magnitude", &large_ns, &large_rss);
    let distinguishable = !overlaps(&zero_stats, &large_stats);

    Ok(SideChannelReport {
        op: op.to_string(),
        classes: vec![zero_stats, large_stats],
        timing_distinguishable_at_95pct: distinguishable,
    })
}

fn run_once(
    ctx: &Context,
    op: &str,
    values: &[f64],
    ct_a: &heip_core::Ciphertext,
    ct_b: &heip_core::Ciphertext,
) -> Result<()> {
    match op {
        "encrypt" => {
            ctx.encrypt_real(values)?;
        }
        "add" => {
            ctx.add(ct_a, ct_b)?;
        }
        "mul" => {
            ctx.mul(ct_a, ct_b)?;
        }
        "rotate" => {
            ctx.rotate(ct_a, 1)?;
        }
        other => {
            return Err(heip_core::HeipError::InvalidParameter(format!(
                "unknown op '{other}' (expected encrypt/add/mul/rotate)"
            )));
        }
    }
    Ok(())
}

pub fn render_text(report: &SideChannelReport) -> String {
    let mut out = format!("side-channel timing analysis: op={}\n", report.op);
    for c in &report.classes {
        out.push_str(&format!(
            "  {:<18} n={:<5} mean={:.1}us stddev={:.1}us 95%_ci=[{:.1}, {:.1}]us mean_rss_delta={:.0}B\n",
            c.input_class,
            c.n,
            c.mean_ns / 1000.0,
            c.stddev_ns / 1000.0,
            c.ci95_low_ns / 1000.0,
            c.ci95_high_ns / 1000.0,
            c.mean_rss_delta_bytes
        ));
    }
    if report.timing_distinguishable_at_95pct {
        out.push_str("\n⚠ timing distributions do NOT overlap at 95% confidence — this specific measurement setup showed a detectable difference; re-run with more trials/warmup before treating it as a real leak (system noise, JIT/allocator warmup, and thermal effects are common false positives, not proof of a cryptographic timing side channel)\n");
    } else {
        out.push_str("\n✓ timing distributions overlap at 95% confidence — no statistically detectable timing difference between input classes for this op, consistent with HE arithmetic being applied uniformly regardless of plaintext content. This does not prove the implementation is constant-time in general — only that this specific measurement found no evidence otherwise.\n");
    }
    out
}
