//! Encrypted analytics laboratory: covariance, correlation, and ranking
//! approximations, benchmarked against plaintext. Builds on
//! [`crate::mean_encrypted`]/[`crate::variance_encrypted`] rather than
//! duplicating them.
//!
//! Correlation and cosine similarity both need a division and a square
//! root — neither natively supported by HE. Rather than reach for an
//! unverified polynomial 1/sqrt approximation (the same call this
//! project made earlier for encrypted `stddev`/min/max — skipped for the
//! same reason), [`correlation_parts_encrypted`] computes the exact
//! encrypted covariance and both variances and stops there: the caller
//! decrypts three real numbers and finishes the ratio in plaintext. This
//! is the standard real-world pattern for HE analytics — encrypt the part
//! that scales with dataset size and is worth protecting, decrypt-and-
//! finish the cheap non-linear part — not a limitation specific to this
//! implementation.

use heip_core::{Ciphertext, Context, Result};

pub fn covariance_plaintext(x: &[f64], y: &[f64]) -> f64 {
    let mean_x = crate::mean_plaintext(x);
    let mean_y = crate::mean_plaintext(y);
    x.iter()
        .zip(y)
        .map(|(xi, yi)| (xi - mean_x) * (yi - mean_y))
        .sum::<f64>()
        / x.len() as f64
}

/// `cov(x,y) = mean(x*y) - mean(x)*mean(y)`, computed as one
/// `dot_product(x,y)` (for `sum(x*y)`) plus the existing `mean_encrypted`
/// machinery for each side. Costs 2 multiplicative levels: 1 for the
/// `dot_product`, 1 more for the final `mean(x)*mean(y)` multiply.
pub fn covariance_encrypted(
    ctx: &Context,
    x_ct: &Ciphertext,
    y_ct: &Ciphertext,
    n: usize,
) -> Result<Ciphertext> {
    if n == 0 {
        return Err(heip_core::HeipError::InvalidParameter(
            "covariance_encrypted requires n >= 1".to_string(),
        ));
    }
    let xy_sum_ct = ctx.dot_product(x_ct, y_ct)?;
    let mean_xy_ct = ctx.mul_scalar_real(&xy_sum_ct, 1.0 / n as f64)?;

    let mean_x_ct = crate::mean_encrypted(ctx, x_ct, n)?;
    let mean_y_ct = crate::mean_encrypted(ctx, y_ct, n)?;
    let mean_product_ct = ctx.mul(&mean_x_ct, &mean_y_ct)?;

    ctx.sub(&mean_xy_ct, &mean_product_ct)
}

pub fn correlation_plaintext(x: &[f64], y: &[f64]) -> f64 {
    let cov = covariance_plaintext(x, y);
    let std_x = crate::variance_plaintext(x).sqrt();
    let std_y = crate::variance_plaintext(y).sqrt();
    cov / (std_x * std_y)
}

pub struct CorrelationParts {
    pub covariance_ct: Ciphertext,
    pub variance_x_ct: Ciphertext,
    pub variance_y_ct: Ciphertext,
}

/// The three encrypted quantities correlation needs; combine them after
/// decrypting: `cov / (var_x.sqrt() * var_y.sqrt())`.
pub fn correlation_parts_encrypted(
    ctx: &Context,
    x_ct: &Ciphertext,
    y_ct: &Ciphertext,
    n: usize,
) -> Result<CorrelationParts> {
    Ok(CorrelationParts {
        covariance_ct: covariance_encrypted(ctx, x_ct, y_ct, n)?,
        variance_x_ct: crate::variance_encrypted(ctx, x_ct, n)?,
        variance_y_ct: crate::variance_encrypted(ctx, y_ct, n)?,
    })
}

/// Finishes the ratio after the caller has decrypted `CorrelationParts`'
/// three ciphertexts — the one place this module does a division/sqrt,
/// deliberately in plaintext.
pub fn finish_correlation(covariance: f64, variance_x: f64, variance_y: f64) -> f64 {
    covariance / (variance_x.sqrt() * variance_y.sqrt())
}

pub fn rank_plaintext(values: &[f64], index: usize) -> f64 {
    values.iter().filter(|&&v| v < values[index]).count() as f64
}

/// Approximate rank of `values[index]` within `values`: the count of
/// elements smaller than it, approximated as
/// `sum_j sigmoid(steepness * (x_index - x_j))` — the same soft-threshold
/// technique `heip_algorithms::database::soft_filter_encrypted` uses,
/// applied pairwise. Each term is close to 1 when `x_index > x_j`, close
/// to 0 otherwise, and ~0.5 at a tie — summing approximates a count.
/// Real HE work: `values.len()` polynomial evaluations, each costing the
/// same depth as `database::soft_filter_encrypted`'s (5 levels).
pub fn rank_approx_encrypted(
    ctx: &Context,
    values_ct: &[Ciphertext],
    index: usize,
    steepness: f64,
) -> Result<Ciphertext> {
    let target_ct = values_ct.get(index).ok_or_else(|| {
        heip_core::HeipError::InvalidParameter(format!(
            "rank index {index} out of bounds for {} ciphertexts",
            values_ct.len()
        ))
    })?;
    let coeffs = heip_ppml::poly::sigmoid_approx_coeffs();
    let mut acc: Option<Ciphertext> = None;
    for (j, other_ct) in values_ct.iter().enumerate() {
        if j == index {
            continue;
        }
        let diff_ct = ctx.sub(target_ct, other_ct)?;
        let scaled_ct = ctx.mul_scalar_real(&diff_ct, steepness)?;
        let indicator_ct = heip_ppml::poly::evaluate_encrypted(ctx, &scaled_ct, &coeffs)?;
        acc = Some(match acc {
            Some(a) => ctx.add(&a, &indicator_ct)?,
            None => indicator_ct,
        });
    }
    acc.ok_or_else(|| {
        heip_core::HeipError::InvalidParameter("need at least 2 values to rank".to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use heip_core::{CkksParams, ContextParams, Preset};

    fn test_ctx(mult_depth: u32) -> Context {
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth,
            ..Preset::DeepCircuit.ckks()
        }))
        .unwrap();
        ctx.key_gen().unwrap();
        ctx
    }

    #[test]
    fn covariance_matches_plaintext() {
        // dot_product (1) + mul_scalar (1) = 2 for mean_xy; mean_x/mean_y
        // each need 2 fresh levels, then multiplying them together needs
        // one more on top of that (level 3) — depth 2 exhausts here.
        let ctx = test_ctx(4);
        let x = vec![1.0, 2.0, 3.0, 4.0];
        let y = vec![2.0, 1.0, 4.0, 3.0];
        let x_ct = ctx.encrypt_real(&x).unwrap();
        let y_ct = ctx.encrypt_real(&y).unwrap();
        let result = ctx
            .decrypt_real(&covariance_encrypted(&ctx, &x_ct, &y_ct, x.len()).unwrap())
            .unwrap();
        assert!(
            (result[0] - covariance_plaintext(&x, &y)).abs() < 1e-6,
            "got {} expected {}",
            result[0],
            covariance_plaintext(&x, &y)
        );
    }

    #[test]
    fn correlation_parts_combine_to_match_plaintext() {
        let ctx = test_ctx(4);
        let x = vec![1.0, 2.0, 3.0, 4.0];
        let y = vec![2.0, 1.0, 4.0, 3.0];
        let x_ct = ctx.encrypt_real(&x).unwrap();
        let y_ct = ctx.encrypt_real(&y).unwrap();
        let parts = correlation_parts_encrypted(&ctx, &x_ct, &y_ct, x.len()).unwrap();
        let cov = ctx.decrypt_real(&parts.covariance_ct).unwrap()[0];
        let var_x = ctx.decrypt_real(&parts.variance_x_ct).unwrap()[0];
        let var_y = ctx.decrypt_real(&parts.variance_y_ct).unwrap()[0];
        let correlation = finish_correlation(cov, var_x, var_y);
        assert!(
            (correlation - correlation_plaintext(&x, &y)).abs() < 1e-4,
            "got {correlation} expected {}",
            correlation_plaintext(&x, &y)
        );
    }

    #[test]
    fn rank_approximation_orders_values_correctly() {
        let ctx = test_ctx(5);
        let values = [30.0, 10.0, 40.0, 20.0];
        let values_ct: Vec<Ciphertext> = values
            .iter()
            .map(|&v| ctx.encrypt_real(&[v]).unwrap())
            .collect();

        // steepness=1.0 on raw values up to 30 apart would push
        // steepness*diff well outside the sigmoid polynomial's valid fit
        // domain (~[-8,8] — see database.rs's soft_filter module, which
        // hit the identical issue), producing exactly the kind of wildly
        // diverging garbage that mistake caused there too. 0.2 keeps the
        // worst case (diff=30) at 6, inside the domain.
        let mut approx_ranks = Vec::new();
        for i in 0..values.len() {
            let rank_ct = rank_approx_encrypted(&ctx, &values_ct, i, 0.2).unwrap();
            approx_ranks.push(ctx.decrypt_real(&rank_ct).unwrap()[0]);
        }
        // Exact ranks for [30,10,40,20] are [2,0,3,1] — the encrypted
        // approximation won't be bit-exact, but the *order* it induces
        // must match: whichever plaintext value is smallest should get
        // the smallest approx-rank, etc.
        let mut order: Vec<usize> = (0..values.len()).collect();
        order.sort_by(|&a, &b| approx_ranks[a].total_cmp(&approx_ranks[b]));
        assert_eq!(order, vec![1, 3, 0, 2], "approx-rank ordering should match ascending value order [10,20,30,40] -> indices [1,3,0,2], got ranks {approx_ranks:?}");
    }
}
