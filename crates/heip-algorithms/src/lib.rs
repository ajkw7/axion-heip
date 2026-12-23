//! A small library of reusable encrypted-statistics algorithms, each
//! built purely from `heip_core::Context`'s existing primitives
//! (`add`/`sub`/`mul`/`mul_scalar_real`/`dot_product`). Every function
//! documents its multiplicative depth cost and rotation requirements so
//! callers can size a context correctly before running it.
//!
//! `Context::dot_product` (already used by [`crate::mean_encrypted`]/[`crate::variance_encrypted`])
//! and `Context::matvec` (see `heip_core::Context::matvec`) cover dot
//! product and matrix-vector multiplication; `heip_ppml::Conv1DLayer`
//! covers convolution; `heip_ppml::poly::evaluate_encrypted` covers
//! polynomial evaluation — those aren't duplicated here.

use heip_core::{Ciphertext, Context, Result};

pub mod analytics;
pub mod database;
pub mod multi_client;

pub fn sum_plaintext(x: &[f64]) -> f64 {
    x.iter().sum()
}

/// Encrypted aggregation: `sum(x)` via `dot_product(x, ones)`. Result
/// lands in slot 0. Costs 1 multiplicative level; no rotation keys needed
/// (the eval-sum key `dot_product` needs comes from `key_gen`).
pub fn sum_encrypted(ctx: &Context, x_ct: &Ciphertext, n: usize) -> Result<Ciphertext> {
    let ones_ct = ctx.encrypt_real(&vec![1.0; n])?;
    ctx.dot_product(x_ct, &ones_ct)
}

pub fn weighted_sum_plaintext(x: &[f64], weights: &[f64]) -> f64 {
    x.iter().zip(weights).map(|(v, w)| v * w).sum()
}

/// A weighted aggregation (e.g. a scored/weighted average's numerator):
/// `sum(x[i] * weights[i])` via `dot_product(x, weights)`. Costs 1
/// multiplicative level.
pub fn weighted_sum_encrypted(
    ctx: &Context,
    x_ct: &Ciphertext,
    weights: &[f64],
) -> Result<Ciphertext> {
    let weights_ct = ctx.encrypt_real(weights)?;
    ctx.dot_product(x_ct, &weights_ct)
}

/// Requires `key_gen` (for the eval-sum key `dot_product` needs) and at
/// least 1 multiplicative level. No rotation keys needed.
pub fn mean_plaintext(x: &[f64]) -> f64 {
    x.iter().sum::<f64>() / x.len() as f64
}

/// Encrypted mean via `dot_product(x, ones) / n`. Result lands in slot 0,
/// like `dot_product`. Costs 1 multiplicative level.
pub fn mean_encrypted(ctx: &Context, x_ct: &Ciphertext, n: usize) -> Result<Ciphertext> {
    let ones_ct = ctx.encrypt_real(&vec![1.0; n])?;
    let sum_ct = ctx.dot_product(x_ct, &ones_ct)?;
    ctx.mul_scalar_real(&sum_ct, 1.0 / n as f64)
}

pub fn variance_plaintext(x: &[f64]) -> f64 {
    let m = mean_plaintext(x);
    x.iter().map(|v| (v - m).powi(2)).sum::<f64>() / x.len() as f64
}

/// `variance = mean(x^2) - mean(x)^2`, computed as two `dot_product`s (one
/// against an all-ones vector for `sum(x)`, one against `x` itself for
/// `sum(x^2)`) plus one more `mul` to square the mean. Costs 2
/// multiplicative levels total (the `dot_product`s' levels don't stack —
/// they run on the same fresh `x_ct` — but the final `mul(mean, mean)`
/// runs on their already-1-level-deep outputs).
pub fn variance_encrypted(ctx: &Context, x_ct: &Ciphertext, n: usize) -> Result<Ciphertext> {
    let ones_ct = ctx.encrypt_real(&vec![1.0; n])?;
    let sum_ct = ctx.dot_product(x_ct, &ones_ct)?;
    let mean_ct = ctx.mul_scalar_real(&sum_ct, 1.0 / n as f64)?;

    let sumsq_ct = ctx.dot_product(x_ct, x_ct)?;
    let mean_sq_ct = ctx.mul_scalar_real(&sumsq_ct, 1.0 / n as f64)?;

    let mean_squared_ct = ctx.mul(&mean_ct, &mean_ct)?;
    ctx.sub(&mean_sq_ct, &mean_squared_ct)
}

pub fn l2_distance_squared_plaintext(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| (x - y).powi(2)).sum()
}

/// `sum((a - b)^2)`, computed as `dot_product(a - b, a - b)`. Costs 1
/// multiplicative level. No rotation keys needed.
pub fn l2_distance_squared_encrypted(
    ctx: &Context,
    a_ct: &Ciphertext,
    b_ct: &Ciphertext,
) -> Result<Ciphertext> {
    let diff_ct = ctx.sub(a_ct, b_ct)?;
    ctx.dot_product(&diff_ct, &diff_ct)
}

#[cfg(test)]
mod tests {
    use super::*;
    use heip_core::{CkksParams, ContextParams, Preset};

    fn test_ctx(mult_depth: u32) -> Context {
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth,
            ..Preset::Balanced.ckks()
        }))
        .unwrap();
        ctx.key_gen().unwrap();
        ctx
    }

    #[test]
    fn sum_matches_plaintext() {
        let ctx = test_ctx(1);
        let x = vec![1.0, 2.0, 3.0, 4.0];
        let x_ct = ctx.encrypt_real(&x).unwrap();
        let result = ctx
            .decrypt_real(&sum_encrypted(&ctx, &x_ct, x.len()).unwrap())
            .unwrap();
        assert!((result[0] - sum_plaintext(&x)).abs() < 1e-6);
    }

    #[test]
    fn weighted_sum_matches_plaintext() {
        let ctx = test_ctx(1);
        let x = vec![1.0, 2.0, 3.0, 4.0];
        let weights = vec![0.5, 1.5, -1.0, 2.0];
        let x_ct = ctx.encrypt_real(&x).unwrap();
        let result = ctx
            .decrypt_real(&weighted_sum_encrypted(&ctx, &x_ct, &weights).unwrap())
            .unwrap();
        assert!((result[0] - weighted_sum_plaintext(&x, &weights)).abs() < 1e-6);
    }

    #[test]
    fn mean_matches_plaintext() {
        let ctx = test_ctx(2);
        let x = vec![1.0, 2.0, 3.0, 4.0];
        let x_ct = ctx.encrypt_real(&x).unwrap();
        let result = ctx
            .decrypt_real(&mean_encrypted(&ctx, &x_ct, x.len()).unwrap())
            .unwrap();
        assert!((result[0] - mean_plaintext(&x)).abs() < 1e-6);
    }

    #[test]
    fn variance_matches_plaintext() {
        let ctx = test_ctx(3);
        let x = vec![1.0, 2.0, 3.0, 4.0];
        let x_ct = ctx.encrypt_real(&x).unwrap();
        let result = ctx
            .decrypt_real(&variance_encrypted(&ctx, &x_ct, x.len()).unwrap())
            .unwrap();
        assert!(
            (result[0] - variance_plaintext(&x)).abs() < 1e-6,
            "got {} expected {}",
            result[0],
            variance_plaintext(&x)
        );
    }

    #[test]
    fn l2_distance_matches_plaintext() {
        let ctx = test_ctx(2);
        let a = vec![1.0, 2.0, 3.0, 4.0];
        let b = vec![4.0, 3.0, 2.0, 1.0];
        let a_ct = ctx.encrypt_real(&a).unwrap();
        let b_ct = ctx.encrypt_real(&b).unwrap();
        let result = ctx
            .decrypt_real(&l2_distance_squared_encrypted(&ctx, &a_ct, &b_ct).unwrap())
            .unwrap();
        assert!((result[0] - l2_distance_squared_plaintext(&a, &b)).abs() < 1e-6);
    }
}
