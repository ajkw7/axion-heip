//! Approximation compiler: fits a real least-squares polynomial to an
//! arbitrary target function over a range, for use where HE has no native
//! support (exp, log, sqrt, sin, cos, comparison, ...) — generalizing
//! `heip_ppml::poly`'s two hand-picked fits (sigmoid, tanh) into a
//! function that can fit *any* target function, at any requested degree,
//! over any range.
//!
//! Method: ordinary least squares via the normal equations
//! (`(AᵀA) c = Aᵀy`, solved by Gaussian elimination with partial
//! pivoting) — a standard, verifiable numerical method, not a
//! from-scratch approximation scheme. `sample_points` evaluated points
//! from the target function feed a Vandermonde design matrix `A`; the
//! fitted coefficients are checked against the target function's own
//! values afterward (see `fit_error`), so callers get a real measured
//! error, not just an assumption that the fit is good.

/// Solves `Ax = b` for a square, invertible `n x n` system via Gaussian
/// elimination with partial pivoting. Returns `None` if the system is
/// singular (or too close to it to solve reliably).
fn solve_linear_system(mut a: Vec<Vec<f64>>, mut b: Vec<f64>) -> Option<Vec<f64>> {
    let n = b.len();
    for col in 0..n {
        let mut pivot_row = col;
        let mut pivot_val = a[col][col].abs();
        for (row, arow) in a.iter().enumerate().skip(col + 1) {
            if arow[col].abs() > pivot_val {
                pivot_row = row;
                pivot_val = arow[col].abs();
            }
        }
        if pivot_val < 1e-12 {
            return None;
        }
        a.swap(col, pivot_row);
        b.swap(col, pivot_row);

        // Two different rows (`row` > `col`) are read and written in the
        // same step, so this can't be flattened into a single iterator
        // without an extra clone of the pivot row.
        #[allow(clippy::needless_range_loop)]
        for row in (col + 1)..n {
            let factor = a[row][col] / a[col][col];
            for k in col..n {
                a[row][k] -= factor * a[col][k];
            }
            b[row] -= factor * b[col];
        }
    }

    let mut x = vec![0.0; n];
    for row in (0..n).rev() {
        let mut sum = b[row];
        for col in (row + 1)..n {
            sum -= a[row][col] * x[col];
        }
        x[row] = sum / a[row][row];
    }
    Some(x)
}

/// Fits a degree-`degree` polynomial (returns `degree + 1` coefficients,
/// lowest order first — same convention as `heip_ppml::poly`) to
/// `target` sampled at `num_points` evenly-spaced points across
/// `[range_low, range_high]`. None if `target` isn't finite at all of them.
pub fn fit_polynomial(
    target: impl Fn(f64) -> f64,
    range_low: f64,
    range_high: f64,
    degree: u32,
    num_points: usize,
) -> Option<Vec<f64>> {
    let num_points = num_points.max(degree as usize + 1);
    let xs: Vec<f64> = (0..num_points)
        .map(|i| range_low + (range_high - range_low) * i as f64 / (num_points - 1) as f64)
        .collect();
    let ys: Vec<f64> = xs.iter().map(|&x| target(x)).collect();
    if ys.iter().any(|y| !y.is_finite()) {
        return None;
    }

    let n_coeffs = degree as usize + 1;
    // Design matrix A (num_points x n_coeffs): A[i][j] = xs[i]^j
    let design: Vec<Vec<f64>> = xs
        .iter()
        .map(|&x| (0..n_coeffs).map(|j| x.powi(j as i32)).collect())
        .collect();

    // Normal equations: (AᵀA) c = Aᵀy
    let mut ata = vec![vec![0.0; n_coeffs]; n_coeffs];
    let mut aty = vec![0.0; n_coeffs];
    for (row, &y) in design.iter().zip(&ys) {
        for j in 0..n_coeffs {
            aty[j] += row[j] * y;
            for k in 0..n_coeffs {
                ata[j][k] += row[j] * row[k];
            }
        }
    }

    solve_linear_system(ata, aty)
}

pub fn eval_polynomial(coeffs: &[f64], x: f64) -> f64 {
    coeffs
        .iter()
        .enumerate()
        .map(|(i, c)| c * x.powi(i as i32))
        .sum()
}

/// Real measured max-absolute-error of `coeffs` against `target` over
/// `range`, sampled at `num_points` — the honest check that a fit
/// actually fits, not just an assumption. NaN if `target` is NaN at any of them.
pub fn fit_error(
    coeffs: &[f64],
    target: impl Fn(f64) -> f64,
    range_low: f64,
    range_high: f64,
    num_points: usize,
) -> f64 {
    (0..num_points)
        .map(|i| {
            let x =
                range_low + (range_high - range_low) * i as f64 / (num_points - 1).max(1) as f64;
            (eval_polynomial(coeffs, x) - target(x)).abs()
        })
        .fold(0.0, |max: f64, err| {
            // `f64::max` would drop a NaN.
            if max.is_nan() || err.is_nan() {
                f64::NAN
            } else {
                max.max(err)
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fits_a_known_polynomial_exactly() {
        // x^2 + 2x + 1, degree 2 — a degree-2 fit should recover this
        // essentially exactly (least squares with n points == n
        // coefficients for a perfectly-representable function).
        let coeffs = fit_polynomial(|x| x * x + 2.0 * x + 1.0, -5.0, 5.0, 2, 5).unwrap();
        assert!((coeffs[0] - 1.0).abs() < 1e-6, "c0={}", coeffs[0]);
        assert!((coeffs[1] - 2.0).abs() < 1e-6, "c1={}", coeffs[1]);
        assert!((coeffs[2] - 1.0).abs() < 1e-6, "c2={}", coeffs[2]);
    }

    #[test]
    fn a_target_that_is_undefined_in_the_range_has_no_fit() {
        assert_eq!(fit_polynomial(f64::ln, -1.0, 1.0, 2, 30), None);
        assert_eq!(fit_polynomial(|x| 1.0 / x, 0.0, 1.0, 2, 30), None);
        // The undefined points come first, in the middle and last.
        for undefined in [-1.0..-0.9, -0.1..0.1, 0.9..1.1] {
            let target = |x: f64| if undefined.contains(&x) { f64::NAN } else { x };
            let error = fit_error(&[0.0, 1.0], target, -1.0, 1.0, 200);
            assert!(error.is_nan(), "{undefined:?}: {error}");
        }
    }

    #[test]
    fn fits_exp_with_decreasing_error_as_degree_increases() {
        let err_deg2 = {
            let c = fit_polynomial(f64::exp, -1.0, 1.0, 2, 30).unwrap();
            fit_error(&c, f64::exp, -1.0, 1.0, 200)
        };
        let err_deg6 = {
            let c = fit_polynomial(f64::exp, -1.0, 1.0, 6, 30).unwrap();
            fit_error(&c, f64::exp, -1.0, 1.0, 200)
        };
        assert!(
            err_deg6 < err_deg2,
            "higher degree should fit exp better: deg2={err_deg2} deg6={err_deg6}"
        );
        assert!(
            err_deg6 < 0.01,
            "degree 6 over [-1,1] should fit exp tightly, got {err_deg6}"
        );
    }
}
