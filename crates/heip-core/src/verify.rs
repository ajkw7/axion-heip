//! Correctness verification: comparing decrypted results against the
//! equivalent plaintext computation, as required for every encrypted
//! operation in the platform.

/// Largest absolute difference between two equal-length real vectors.
pub fn max_abs_error(expected: &[f64], actual: &[f64]) -> f64 {
    expected
        .iter()
        .zip(actual.iter())
        .map(|(e, a)| (e - a).abs())
        .fold(0.0_f64, f64::max)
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
