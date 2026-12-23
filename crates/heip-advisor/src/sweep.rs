//! Parameter sweep engine: the general-purpose building block behind
//! security-level comparison, sensitivity analysis, and Pareto frontiers.
//! Every point is a *real* constructed-and-measured `heip_core::Context`
//! (ring dimension, security bits, ciphertext size all come from
//! `Context::estimate()`; key-gen/encrypt/mul timings are real wall-clock
//! measurements) — nothing here is estimated or interpolated between
//! points that weren't actually run.

use std::time::Instant;

use heip_core::{CkksParams, Context, ContextParams, SecurityLevel};

#[derive(Debug, Clone)]
pub struct SweepPoint {
    pub mult_depth: u32,
    pub scale_mod_size: u32,
    pub security_level: SecurityLevel,
    pub ring_dimension: u32,
    pub security_bits: u32,
    pub ciphertext_bytes: u64,
    pub keygen_ns: u64,
    pub encrypt_ns: u64,
    pub mul_ns: u64,
    pub failed: Option<String>,
}

fn measure_point(
    mult_depth: u32,
    scale_mod_size: u32,
    security_level: SecurityLevel,
    vector_len: usize,
) -> SweepPoint {
    let batch_size = vector_len.max(2).next_power_of_two() as u32;
    let params = ContextParams::Ckks(CkksParams {
        mult_depth,
        scale_mod_size,
        batch_size,
        security_level,
        ring_dim: 0,
    });

    let mut ctx = match Context::new(params) {
        Ok(c) => c,
        Err(e) => {
            return SweepPoint {
                mult_depth,
                scale_mod_size,
                security_level,
                ring_dimension: 0,
                security_bits: security_level.bits(),
                ciphertext_bytes: 0,
                keygen_ns: 0,
                encrypt_ns: 0,
                mul_ns: 0,
                failed: Some(e.to_string()),
            }
        }
    };

    let t_keygen = Instant::now();
    if let Err(e) = ctx.key_gen() {
        return SweepPoint {
            mult_depth,
            scale_mod_size,
            security_level,
            ring_dimension: ctx.estimate().ring_dimension,
            security_bits: security_level.bits(),
            ciphertext_bytes: 0,
            keygen_ns: 0,
            encrypt_ns: 0,
            mul_ns: 0,
            failed: Some(e.to_string()),
        };
    }
    let keygen_ns = t_keygen.elapsed().as_nanos() as u64;

    let values: Vec<f64> = (0..vector_len).map(|i| (i as f64 + 1.0) * 0.1).collect();
    let t_encrypt = Instant::now();
    let ct = match ctx.encrypt_real(&values) {
        Ok(c) => c,
        Err(e) => {
            let est = ctx.estimate();
            return SweepPoint {
                mult_depth,
                scale_mod_size,
                security_level,
                ring_dimension: est.ring_dimension,
                security_bits: est.security_bits,
                ciphertext_bytes: 0,
                keygen_ns,
                encrypt_ns: 0,
                mul_ns: 0,
                failed: Some(e.to_string()),
            };
        }
    };
    let encrypt_ns = t_encrypt.elapsed().as_nanos() as u64;
    let ciphertext_bytes = ct.serialized_size().unwrap_or(0) as u64;

    let t_mul = Instant::now();
    let mul_ns = match ctx.mul(&ct, &ct) {
        Ok(_) => t_mul.elapsed().as_nanos() as u64,
        Err(_) => 0, // depth 0 can't multiply; not a sweep failure, just N/A
    };

    let est = ctx.estimate();
    SweepPoint {
        mult_depth,
        scale_mod_size,
        security_level,
        ring_dimension: est.ring_dimension,
        security_bits: est.security_bits,
        ciphertext_bytes,
        keygen_ns,
        encrypt_ns,
        mul_ns,
        failed: None,
    }
}

/// The full cross-product of `mult_depths x scale_mod_sizes x security_levels`,
/// each one a real constructed-and-measured point. `O(n^3)` in the input
/// sizes — every point is a real `key_gen`, so keep the lists short (this
/// is a sweep across *configurations*, not a benchmark's iteration count).
pub fn sweep(
    mult_depths: &[u32],
    scale_mod_sizes: &[u32],
    security_levels: &[SecurityLevel],
    vector_len: usize,
) -> Vec<SweepPoint> {
    let mut points = Vec::new();
    for &depth in mult_depths {
        for &scale in scale_mod_sizes {
            for &sec in security_levels {
                points.push(measure_point(depth, scale, sec, vector_len));
            }
        }
    }
    points
}

/// Sensitivity analysis: same sweep engine, but varying exactly one axis
/// (mult_depth) while holding the others fixed — shows how sensitive the
/// measured metrics are to that one parameter in isolation.
pub fn sensitivity_over_depth(
    depths: &[u32],
    scale_mod_size: u32,
    security_level: SecurityLevel,
    vector_len: usize,
) -> Vec<SweepPoint> {
    sweep(depths, &[scale_mod_size], &[security_level], vector_len)
}

pub fn sensitivity_over_scale(
    mult_depth: u32,
    scale_mod_sizes: &[u32],
    security_level: SecurityLevel,
    vector_len: usize,
) -> Vec<SweepPoint> {
    sweep(
        &[mult_depth],
        scale_mod_sizes,
        &[security_level],
        vector_len,
    )
}

/// Computes the Pareto frontier over two metrics extracted by `x`/`y`,
/// both minimized (the common case here: smaller ciphertext, lower
/// latency). A point is on the frontier iff no *other* point is <= it on
/// both axes with at least one strictly less — real dominance, not a
/// convex-hull approximation. Failed points are excluded.
pub fn pareto_frontier_min_min(
    points: &[SweepPoint],
    x: impl Fn(&SweepPoint) -> f64,
    y: impl Fn(&SweepPoint) -> f64,
) -> Vec<usize> {
    let candidates: Vec<usize> = (0..points.len())
        .filter(|&i| points[i].failed.is_none())
        .collect();
    let mut frontier = Vec::new();
    for &i in &candidates {
        let (xi, yi) = (x(&points[i]), y(&points[i]));
        let dominated = candidates.iter().any(|&j| {
            if i == j {
                return false;
            }
            let (xj, yj) = (x(&points[j]), y(&points[j]));
            xj <= xi && yj <= yi && (xj < xi || yj < yi)
        });
        if !dominated {
            frontier.push(i);
        }
    }
    frontier
}

pub fn render_table(points: &[SweepPoint]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:<6} {:<6} {:<10} {:<10} {:<10} {:<10} {:<10} {:<10}\n",
        "depth", "scale", "security", "ring_dim", "ct_bytes", "keygen_us", "encrypt_us", "mul_us"
    ));
    for p in points {
        if let Some(err) = &p.failed {
            out.push_str(&format!(
                "{:<6} {:<6} {:<10} FAILED: {err}\n",
                p.mult_depth, p.scale_mod_size, p.security_bits
            ));
            continue;
        }
        out.push_str(&format!(
            "{:<6} {:<6} {:<10} {:<10} {:<10} {:<10.1} {:<10.1} {:<10.1}\n",
            p.mult_depth,
            p.scale_mod_size,
            format!("{}-bit", p.security_bits),
            p.ring_dimension,
            p.ciphertext_bytes,
            p.keygen_ns as f64 / 1000.0,
            p.encrypt_ns as f64 / 1000.0,
            p.mul_ns as f64 / 1000.0,
        ));
    }
    out
}

pub fn render_pareto(
    points: &[SweepPoint],
    frontier: &[usize],
    x_label: &str,
    y_label: &str,
) -> String {
    let mut out = format!(
        "Pareto frontier ({x_label} vs {y_label}, both minimized) — {}/{} points non-dominated:\n",
        frontier.len(),
        points.iter().filter(|p| p.failed.is_none()).count()
    );
    let mut sorted = frontier.to_vec();
    sorted.sort_by_key(|&i| points[i].ciphertext_bytes);
    for i in sorted {
        let p = &points[i];
        out.push_str(&format!("  depth={:<3} scale={:<3} security={}-bit  ring_dim={:<7} ct_bytes={:<8} mul_us={:.1}\n", p.mult_depth, p.scale_mod_size, p.security_bits, p.ring_dimension, p.ciphertext_bytes, p.mul_ns as f64 / 1000.0));
    }
    out
}
