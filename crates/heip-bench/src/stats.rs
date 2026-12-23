use std::time::{Duration, Instant};

use heip_core::{Context, Result, SchemeKind};
use serde::Serialize;

use crate::runner::build_context;

#[derive(Debug, Clone, Serialize)]
pub struct TimingStats {
    pub op: String,
    pub iterations: u32,
    pub warmup: u32,
    pub mean_ns: u64,
    pub median_ns: u64,
    pub stddev_ns: u64,
    pub min_ns: u64,
    pub max_ns: u64,
    pub p95_ns: u64,
    /// 95% confidence interval on the mean, via the normal approximation
    /// (`mean ± 1.96 * stddev / sqrt(n)`) — a reasonable default for
    /// n ≥ ~30, but not a substitute for a real bootstrap CI at small n.
    pub ci95_low_ns: u64,
    pub ci95_high_ns: u64,
    /// Count of samples further than 3 standard deviations from the mean.
    pub outlier_count: u32,
}

/// Computes summary statistics over a set of per-call durations. `warmup`
/// samples (already excluded from `durations`, by convention — see
/// [`run_op_stats`]) are not part of this.
pub fn describe(op: &str, warmup: u32, durations: &[Duration]) -> TimingStats {
    assert!(
        !durations.is_empty(),
        "describe() requires at least one duration; callers must validate iterations >= 1"
    );
    let mut ns: Vec<u64> = durations.iter().map(|d| d.as_nanos() as u64).collect();
    ns.sort_unstable();

    let n = ns.len();
    // Float mean, not truncated integer division: the same mean feeds
    // variance/stddev/CI/outlier-detection below, so truncating it here
    // would bias every one of those downstream figures.
    let mean_f64 = ns.iter().sum::<u64>() as f64 / n as f64;
    let mean = mean_f64.round() as u64;
    let median = if n.is_multiple_of(2) {
        (ns[n / 2 - 1] + ns[n / 2]) / 2
    } else {
        ns[n / 2]
    };
    let variance = ns
        .iter()
        .map(|&v| {
            let d = v as f64 - mean_f64;
            d * d
        })
        .sum::<f64>()
        / n as f64;
    let stddev = variance.sqrt();
    let p95_index = ((n as f64 - 1.0) * 0.95).round() as usize;

    let margin = 1.96 * stddev / (n as f64).sqrt();
    let ci95_low_ns = (mean_f64 - margin).max(0.0) as u64;
    let ci95_high_ns = (mean_f64 + margin) as u64;
    let outlier_count = ns
        .iter()
        .filter(|&&v| (v as f64 - mean_f64).abs() > 3.0 * stddev)
        .count() as u32;

    TimingStats {
        op: op.to_string(),
        iterations: n as u32,
        warmup,
        mean_ns: mean,
        median_ns: median,
        stddev_ns: stddev as u64,
        min_ns: ns[0],
        max_ns: ns[n - 1],
        p95_ns: ns[p95_index],
        ci95_low_ns,
        ci95_high_ns,
        outlier_count,
    }
}

/// Times a single named operation `iterations` times (after `warmup`
/// untimed runs to let key material/caches settle), returning full
/// distribution statistics rather than just a mean — useful when a single
/// average isn't enough to trust a result (see `heip-experiment`'s report
/// output for where this feeds in).
pub fn run_op_stats(
    scheme: SchemeKind,
    preset: heip_core::Preset,
    vector_len: usize,
    op: &str,
    iterations: u32,
    warmup: u32,
) -> Result<TimingStats> {
    if iterations == 0 {
        return Err(heip_core::HeipError::InvalidParameter(
            "iterations must be at least 1".to_string(),
        ));
    }
    let (mut ctx, len) = build_context(scheme, preset, vector_len)?;
    ctx.key_gen()?;
    ctx.gen_rotation_keys(&[1])?;

    let values: Vec<f64> = (0..len).map(|i| (i as f64 + 1.0) * 0.1).collect();
    let ct_a = ctx.encrypt_real(&values)?;
    let ct_b = ctx.encrypt_real(&values)?;

    let run_once = |ctx: &Context| -> Result<Duration> {
        let start = Instant::now();
        match op {
            "encrypt" => {
                ctx.encrypt_real(&values)?;
            }
            "decrypt" => {
                ctx.decrypt_real(&ct_a)?;
            }
            "add" => {
                ctx.add(&ct_a, &ct_b)?;
            }
            "mul" => {
                ctx.mul(&ct_a, &ct_b)?;
            }
            "rotate" => {
                ctx.rotate(&ct_a, 1)?;
            }
            "dot_product" => {
                ctx.dot_product(&ct_a, &ct_b)?;
            }
            other => {
                return Err(heip_core::HeipError::InvalidParameter(format!(
                    "unknown op '{other}' (expected encrypt/decrypt/add/mul/rotate/dot_product)"
                )))
            }
        }
        Ok(start.elapsed())
    };

    for _ in 0..warmup {
        run_once(&ctx)?;
    }
    let mut durations = Vec::with_capacity(iterations as usize);
    for _ in 0..iterations {
        durations.push(run_once(&ctx)?);
    }

    Ok(describe(op, warmup, &durations))
}

pub fn render_text(stats: &TimingStats) -> String {
    format!(
        "{}: n={} warmup={}  mean={}  median={}  stddev={}  min={}  max={}  p95={}\n  95% CI on mean: [{}, {}]  outliers(>3σ): {}",
        stats.op,
        stats.iterations,
        stats.warmup,
        fmt_ns(stats.mean_ns),
        fmt_ns(stats.median_ns),
        fmt_ns(stats.stddev_ns),
        fmt_ns(stats.min_ns),
        fmt_ns(stats.max_ns),
        fmt_ns(stats.p95_ns),
        fmt_ns(stats.ci95_low_ns),
        fmt_ns(stats.ci95_high_ns),
        stats.outlier_count,
    )
}

fn fmt_ns(ns: u64) -> String {
    if ns < 1_000 {
        format!("{ns}ns")
    } else if ns < 1_000_000 {
        format!("{:.1}us", ns as f64 / 1_000.0)
    } else {
        format!("{:.1}ms", ns as f64 / 1_000_000.0)
    }
}
