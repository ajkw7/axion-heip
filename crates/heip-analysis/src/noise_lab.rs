//! Noise/error laboratory: unlike `analyze --error-report` (which compares
//! only the final decrypted output against plaintext), this decrypts and
//! compares against a plaintext reference computation after *every* step
//! of a user-specified op sequence — the per-step "plot noise/error after
//! every operation" view. Changing `--ops` immediately produces a full new
//! per-step report, so different circuits can be compared directly.
//!
//! Decrypting mid-pipeline is only meaningful as a research/debugging
//! tool: a real client never gets to see intermediate ciphertexts
//! decrypted, since only it holds the secret key. This module exists to
//! let *that* client inspect its own pipeline before deploying it.

use heip_core::{Ciphertext, Context, Result};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct NoiseLabStep {
    pub op: String,
    pub level: u32,
    pub remaining_depth: u32,
    pub ciphertext_size_bytes: u64,
    pub max_abs_error: f64,
    pub max_rel_error: f64,
}

fn record(ctx: &Context, ct: &Ciphertext, plain: &[f64], op: &str) -> Result<NoiseLabStep> {
    let decoded = ctx.decrypt_real(ct)?;
    let mut max_abs = 0.0f64;
    let mut max_rel = 0.0f64;
    for (d, p) in decoded.iter().zip(plain) {
        let abs_err = (d - p).abs();
        max_abs = if max_abs.is_nan() || abs_err.is_nan() {
            f64::NAN
        } else {
            max_abs.max(abs_err)
        };
        if p.abs() > 1e-9 {
            let rel_err = abs_err / p.abs();
            max_rel = if max_rel.is_nan() || rel_err.is_nan() {
                f64::NAN
            } else {
                max_rel.max(rel_err)
            };
        }
    }
    Ok(NoiseLabStep {
        op: op.to_string(),
        level: ct.level(),
        remaining_depth: ctx.mult_depth().saturating_sub(ct.level()),
        ciphertext_size_bytes: ct.serialized_size().unwrap_or(0) as u64,
        max_abs_error: max_abs,
        max_rel_error: max_rel,
    })
}

/// Supported ops: `mul_self` (x*x), `add_self` (x+x), `rotate1` (rotate by
/// 1 slot). Each is applied to both the ciphertext (via `ctx`) and a
/// parallel plaintext reference so every step's measured error is against
/// ground truth, not against the previous (already-approximate) step.
pub fn run(ctx: &Context, initial: &[f64], ops: &[String]) -> Result<Vec<NoiseLabStep>> {
    let mut ct = ctx.encrypt_real(initial)?;
    let mut plain = initial.to_vec();
    let mut out = vec![record(ctx, &ct, &plain, "encrypt")?];

    for op in ops {
        match op.as_str() {
            "mul_self" => {
                ct = ctx.mul(&ct, &ct)?;
                plain = plain.iter().map(|v| v * v).collect();
            }
            "add_self" => {
                ct = ctx.add(&ct, &ct)?;
                plain = plain.iter().map(|v| v * 2.0).collect();
            }
            "rotate1" => {
                ct = ctx.rotate(&ct, 1)?;
                let n = plain.len();
                plain = (0..n).map(|i| plain[(i + 1) % n]).collect();
            }
            other => {
                return Err(heip_core::HeipError::InvalidParameter(format!(
                    "unknown op '{other}' (expected mul_self/add_self/rotate1)"
                )))
            }
        }
        out.push(record(ctx, &ct, &plain, op)?);
    }
    Ok(out)
}

pub fn render_text(steps: &[NoiseLabStep]) -> String {
    let mut out = String::from("noise/error after every operation:\n");
    out.push_str(&format!(
        "{:<12} {:<7} {:<9} {:<10} {:<14} {:<14}\n",
        "op", "level", "rem_depth", "size_B", "max_abs_err", "max_rel_err"
    ));
    for s in steps {
        out.push_str(&format!(
            "{:<12} {:<7} {:<9} {:<10} {:<14.3e} {:<14.3e}\n",
            s.op,
            s.level,
            s.remaining_depth,
            s.ciphertext_size_bytes,
            s.max_abs_error,
            s.max_rel_error
        ));
    }
    out
}
