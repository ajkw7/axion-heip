use heip_core::{Ciphertext, Context, HeipError};

/// A linear regression model: `predict(x) = dot(weights, x) + bias`.
///
/// The model (weights, bias) is plaintext — this represents the common
/// PPML setup where a server holds a trained model and a client wants a
/// prediction on private input without revealing that input. The client
/// encrypts `x`; the server (which never sees the client's secret key)
/// runs [`LinearRegression::predict_encrypted`] and returns an encrypted
/// result only the client can decrypt.
#[derive(Debug, Clone)]
pub struct LinearRegression {
    pub weights: Vec<f64>,
    pub bias: f64,
}

impl LinearRegression {
    pub fn new(weights: Vec<f64>, bias: f64) -> Self {
        Self { weights, bias }
    }

    pub fn predict_plaintext(&self, x: &[f64]) -> f64 {
        self.weights
            .iter()
            .zip(x)
            .map(|(w, xi)| w * xi)
            .sum::<f64>()
            + self.bias
    }

    /// Runs inference on an already-encrypted feature vector. The
    /// returned ciphertext decrypts to a single-element vector (the
    /// prediction lands in slot 0, same convention as `Context::dot_product`).
    pub fn predict_encrypted(
        &self,
        ctx: &Context,
        x_ct: &Ciphertext,
    ) -> heip_core::Result<Ciphertext> {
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
        ctx.add(&dot, &bias_ct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heip_core::{CkksParams, ContextParams};

    #[test]
    fn encrypted_matches_plaintext_prediction() {
        let model = LinearRegression::new(vec![0.5, -1.5, 2.0], 1.0);
        let x = vec![2.0, 1.0, 0.5];
        let expected = model.predict_plaintext(&x);

        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth: 2,
            scale_mod_size: 50,
            batch_size: 8,
            ..Default::default()
        }))
        .unwrap();
        ctx.key_gen().unwrap();

        let x_ct = ctx.encrypt_real(&x).unwrap();
        let result_ct = model.predict_encrypted(&ctx, &x_ct).unwrap();
        let decoded = ctx.decrypt_real(&result_ct).unwrap();

        assert!((decoded[0] - expected).abs() < 1e-6);
    }
}
