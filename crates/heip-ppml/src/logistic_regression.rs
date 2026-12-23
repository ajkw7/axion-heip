use heip_core::{Ciphertext, Context, HeipError, Result};

use crate::poly::{self, sigmoid_approx_coeffs, sigmoid_exact};

/// Binary logistic regression: `predict(x) = sigmoid(dot(weights, x) + bias)`.
///
/// Same server-holds-the-model / client-holds-the-data split as
/// [`crate::LinearRegression`]. The one HE-specific wrinkle: sigmoid
/// isn't a polynomial, so [`LogisticRegression::predict_encrypted`]
/// evaluates a degree-3 polynomial approximation of it instead (see
/// [`poly::sigmoid_approx_coeffs`]) — the returned probability is
/// therefore an approximation, not bit-exact with [`LogisticRegression::predict_plaintext`].
#[derive(Debug, Clone)]
pub struct LogisticRegression {
    pub weights: Vec<f64>,
    pub bias: f64,
}

impl LogisticRegression {
    pub fn new(weights: Vec<f64>, bias: f64) -> Self {
        Self { weights, bias }
    }

    /// Exact prediction using the true sigmoid function.
    pub fn predict_plaintext(&self, x: &[f64]) -> f64 {
        let z = self
            .weights
            .iter()
            .zip(x)
            .map(|(w, xi)| w * xi)
            .sum::<f64>()
            + self.bias;
        sigmoid_exact(z)
    }

    /// Runs inference on an already-encrypted feature vector, returning
    /// an approximate sigmoid probability (meaningful in slot 0, same
    /// convention as `Context::dot_product`). Consumes 1 level for the
    /// dot product plus `sigmoid_approx_coeffs().len() - 1` levels for
    /// the polynomial — check `Context::remaining_depth` beforehand if
    /// unsure the context has enough budget (e.g. use `Preset::DeepCircuit`).
    pub fn predict_encrypted(&self, ctx: &Context, x_ct: &Ciphertext) -> Result<Ciphertext> {
        if x_ct.len() != self.weights.len() {
            return Err(HeipError::InvalidParameter(format!(
                "feature vector has {} slots but the model has {} weights",
                x_ct.len(),
                self.weights.len()
            )));
        }
        let weights_ct = ctx.encrypt_real(&self.weights)?;
        let dot = ctx.dot_product(x_ct, &weights_ct)?;
        let bias_ct = ctx.encrypt_real(&[self.bias])?;
        let z = ctx.add(&dot, &bias_ct)?;
        poly::evaluate_encrypted(ctx, &z, &sigmoid_approx_coeffs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heip_core::{CkksParams, ContextParams, Preset};

    #[test]
    fn encrypted_approximates_plaintext_prediction() {
        let model = LogisticRegression::new(vec![0.4, -0.3, 0.6], 0.1);
        let x = vec![1.0, 2.0, -0.5];
        let expected = model.predict_plaintext(&x);

        // 1 level for dot_product + 3 for the degree-3 sigmoid poly = 4;
        // +1 margin, same convention as heip-ppml's other tests.
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth: 5,
            ..Preset::DeepCircuit.ckks()
        }))
        .unwrap();
        ctx.key_gen().unwrap();

        let x_ct = ctx.encrypt_real(&x).unwrap();
        let result_ct = model.predict_encrypted(&ctx, &x_ct).unwrap();
        let decoded = ctx.decrypt_real(&result_ct).unwrap();

        // Polynomial approximation, not exact sigmoid — looser tolerance
        // than LinearRegression's roundtrip test.
        assert!((decoded[0] - expected).abs() < 0.05);
    }
}
