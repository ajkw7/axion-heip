//! Correctness verification: comparing decrypted results against the
//! equivalent plaintext computation, as required for every encrypted
//! operation in the platform.

/// Largest absolute difference between two equal-length real vectors.
/// Propagates `NaN` if any element difference is `NaN` (unlike `f64::max`,
/// which would silently drop `NaN` per IEEE 754 `maxNum`).
pub fn max_abs_error(expected: &[f64], actual: &[f64]) -> f64 {
    expected
        .iter()
        .zip(actual.iter())
        .map(|(e, a)| (e - a).abs())
        .fold(0.0_f64, |acc, d| {
            if acc.is_nan() || d.is_nan() {
                f64::NAN
            } else {
                acc.max(d)
            }
        })
}

/// Whether every element of `actual` is within `tolerance` of `expected`.
/// CKKS is an approximate scheme, so exact equality is never the right
/// check for it.
pub fn approx_eq(expected: &[f64], actual: &[f64], tolerance: f64) -> bool {
    expected.len() == actual.len() && max_abs_error(expected, actual) <= tolerance
}

/// Exact equality for BFV/BGV results, which should match plaintext
/// arithmetic (mod the plaintext modulus) precisely.
pub fn exact_eq(expected: &[i64], actual: &[i64]) -> bool {
    expected == actual
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nan_in_actual_is_not_masked_by_approx_eq() {
        assert!(!approx_eq(&[1.0, 2.0], &[1.0, f64::NAN], 1e-3));
        assert!(max_abs_error(&[1.0, 2.0], &[1.0, f64::NAN]).is_nan());
    }
}
