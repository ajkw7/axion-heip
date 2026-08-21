use heip_core::{Ciphertext, Context, Result};

/// Evaluates the real polynomial `sum_i coeffs[i] * x^i` on an encrypted
/// scalar. `x_ct` must be meaningful in slot 0 only — the convention
/// every ciphertext returned by `Context::dot_product` follows — and the
/// result is meaningful in slot 0 too.
///
/// HE has no native transcendental functions (no `exp`, `ln`, comparison,
/// or division), so activations like sigmoid or tanh have to be swapped
/// for a low-degree polynomial that approximates them over the input
/// range the model actually produces. See [`sigmoid_approx_coeffs`] /
/// [`tanh_approx_coeffs`] for ready-made fits.
///
/// Costs `coeffs.len() - 1` multiplicative levels: `mul_scalar_real` is an
/// `EvalMult` under the hood and consumes a level exactly like `mul`
/// does, so both forming `x^k` (`k - 1` multiplications by `x_ct`) *and*
/// scaling the highest-degree term by its coefficient count towards the
/// total. Check `Context::remaining_depth` before calling if the budget
/// is tight.
pub fn evaluate_encrypted(ctx: &Context, x_ct: &Ciphertext, coeffs: &[f64]) -> Result<Ciphertext> {
    assert!(
        !coeffs.is_empty(),
        "polynomial must have at least a constant term"
    );

    let mut acc = ctx.encrypt_real(&[coeffs[0]])?;
    if coeffs.len() == 1 {
        return Ok(acc);
    }

    if coeffs[1] != 0.0 {
        acc = ctx.add(&acc, &ctx.mul_scalar_real(x_ct, coeffs[1])?)?;
    }
    if coeffs.len() == 2 {
        return Ok(acc);
    }

    // x^2 onward by repeated multiplication by x_ct. Starting from
    // `mul(x_ct, x_ct)` rather than cloning x_ct first (e.g. via
    // `mul_scalar_real(x_ct, 1.0)`) avoids wasting a level on a no-op
    // scale — Ciphertext has no Clone (it wraps a cxx UniquePtr, not
    // cheaply cloneable at the FFI boundary), but we don't need one here.
    let mut power = ctx.mul(x_ct, x_ct)?;
    if coeffs[2] != 0.0 {
        acc = ctx.add(&acc, &ctx.mul_scalar_real(&power, coeffs[2])?)?;
    }

    for coeff in &coeffs[3..] {
        power = ctx.mul(&power, x_ct)?;
        if *coeff != 0.0 {
            acc = ctx.add(&acc, &ctx.mul_scalar_real(&power, *coeff)?)?;
        }
    }

    Ok(acc)
}

/// Degree-3 least-squares fit of the logistic sigmoid `1 / (1 + e^-x)`
/// over roughly `x in [-8, 8]`, the standard low-degree approximation
/// used in HE logistic-regression papers (odd polynomial, since sigmoid
/// is odd around its `(0, 0.5)` inflection point once centered).
/// Accuracy degrades outside that range — features/weights should be
/// scaled so the linear score `dot(w, x) + b` mostly stays within it.
pub fn sigmoid_approx_coeffs() -> [f64; 4] {
    [0.5, 0.1966, 0.0, -0.001_707_58]
}

/// Degree-3 least-squares fit of `tanh(x)` over roughly `x in [-4, 4]`.
pub fn tanh_approx_coeffs() -> [f64; 4] {
    [0.0, 0.9491, 0.0, -0.061_53]
}

/// Plaintext reference sigmoid, for comparing encrypted (polynomial
/// approximation) predictions against the true function rather than only
/// against the polynomial's own plaintext evaluation.
pub fn sigmoid_exact(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

#[cfg(test)]
mod tests {
    use super::*;
    use heip_core::{CkksParams, ContextParams};

    fn test_ctx(mult_depth: u32) -> Context {
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth,
            scale_mod_size: 50,
            batch_size: 8,
            ..Default::default()
        }))
        .unwrap();
        ctx.key_gen().unwrap();
        ctx
    }

    #[test]
    fn evaluate_encrypted_matches_plaintext_polynomial() {
        // degree-3 poly needs 3 levels; +1 margin, same convention as
        // heip-ppml's other tests.
        let ctx = test_ctx(4);
        let coeffs = sigmoid_approx_coeffs();
        let x: f64 = 1.25;

        let expected: f64 = coeffs
            .iter()
            .enumerate()
            .map(|(i, c)| c * x.powi(i as i32))
            .sum();

        let x_ct = ctx.encrypt_real(&[x]).unwrap();
        let result_ct = evaluate_encrypted(&ctx, &x_ct, &coeffs).unwrap();
        let decoded = ctx.decrypt_real(&result_ct).unwrap();

        assert!((decoded[0] - expected).abs() < 1e-4);
    }

    #[test]
    fn constant_only_polynomial_ignores_input() {
        let ctx = test_ctx(1);
        let x_ct = ctx.encrypt_real(&[42.0]).unwrap();
        let result_ct = evaluate_encrypted(&ctx, &x_ct, &[3.5]).unwrap();
        let decoded = ctx.decrypt_real(&result_ct).unwrap();
        assert!((decoded[0] - 3.5).abs() < 1e-6);
    }
}
