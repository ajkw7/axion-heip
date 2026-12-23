use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ErrorReport {
    pub max_abs_error: f64,
    pub mean_abs_error: f64,
    pub max_rel_error: f64,
    pub mean_rel_error: f64,
}

/// Measured (not estimated) error between a decrypted result and its
/// exact plaintext-computed equivalent — the ground truth this compares
/// against has to come from the caller (there's no way to derive it from
/// the trace alone), unlike `Step::estimated_precision_bits`/
/// `estimated_noise_bits`, which are a heuristic model applied uniformly
/// regardless of what the circuit actually computed.
pub fn compare_to_plaintext(decoded: &[f64], expected: &[f64]) -> ErrorReport {
    let n = decoded.len().min(expected.len()).max(1);
    let mut max_abs = 0.0_f64;
    let mut sum_abs = 0.0_f64;
    let mut max_rel = 0.0_f64;
    let mut sum_rel = 0.0_f64;

    for i in 0..decoded.len().min(expected.len()) {
        let abs_err = (decoded[i] - expected[i]).abs();
        max_abs = if max_abs.is_nan() || abs_err.is_nan() {
            f64::NAN
        } else {
            max_abs.max(abs_err)
        };
        sum_abs += abs_err;
        let rel_err = if expected[i].abs() > 1e-12 {
            abs_err / expected[i].abs()
        } else {
            0.0
        };
        max_rel = if max_rel.is_nan() || rel_err.is_nan() {
            f64::NAN
        } else {
            max_rel.max(rel_err)
        };
        sum_rel += rel_err;
    }

    ErrorReport {
        max_abs_error: max_abs,
        mean_abs_error: sum_abs / n as f64,
        max_rel_error: max_rel,
        mean_rel_error: sum_rel / n as f64,
    }
}

pub fn render_text(r: &ErrorReport) -> String {
    format!(
        "max_abs_error={:.3e}  mean_abs_error={:.3e}  max_rel_error={:.3e}  mean_rel_error={:.3e}",
        r.max_abs_error, r.mean_abs_error, r.max_rel_error, r.mean_rel_error
    )
}
