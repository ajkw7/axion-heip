use heip_core::{Ciphertext, Context, HeipError, Result};

use crate::neural_net::Activation;

/// A 1D convolution: `output[p] = activation(dot(kernel, x[p*stride .. p*stride+K]) + bias)`.
///
/// Unlike [`crate::DenseLayer`], the same `kernel` is reused (weight-shared)
/// across every output position rather than one weight row per output —
/// the defining property of a convolution. Real 2D image convolution over
/// HE needs an im2col/diagonal packing scheme well beyond this; this is
/// the 1D building block, still genuinely homomorphic (no per-position
/// weight leaks anything about the input).
#[derive(Debug, Clone)]
pub struct Conv1DLayer {
    pub kernel: Vec<f64>,
    pub bias: f64,
    pub stride: usize,
    pub activation: Activation,
}

impl Conv1DLayer {
    pub fn new(kernel: Vec<f64>, bias: f64, stride: usize, activation: Activation) -> Self {
        assert!(!kernel.is_empty(), "kernel must be non-empty");
        assert!(stride >= 1, "stride must be at least 1");
        Self {
            kernel,
            bias,
            stride,
            activation,
        }
    }

    pub fn output_len(&self, input_len: usize) -> usize {
        if input_len < self.kernel.len() {
            0
        } else {
            (input_len - self.kernel.len()) / self.stride + 1
        }
    }

    pub fn forward_plaintext(&self, x: &[f64]) -> Vec<f64> {
        (0..self.output_len(x.len()))
            .map(|p| {
                let start = p * self.stride;
                let z = self
                    .kernel
                    .iter()
                    .zip(&x[start..start + self.kernel.len()])
                    .map(|(k, v)| k * v)
                    .sum::<f64>()
                    + self.bias;
                self.activation.apply_plaintext(z)
            })
            .collect()
    }

    /// `x_ct` must hold exactly `input_len` packed slots. For each output
    /// position, the window is aligned to slot 0 via `Context::rotate`
    /// (so `gen_rotation_keys` must already cover every multiple of
    /// `stride` up to `(output_len - 1) * stride`), then reduced against
    /// the kernel (zero-padded to `input_len`, encrypted once and reused
    /// across positions) with `Context::dot_product`.
    pub fn forward_encrypted(
        &self,
        ctx: &Context,
        x_ct: &Ciphertext,
        input_len: usize,
    ) -> Result<Vec<Ciphertext>> {
        if x_ct.len() != input_len {
            return Err(HeipError::InvalidParameter(format!(
                "input has {} slots but forward_encrypted was called with input_len {input_len}",
                x_ct.len()
            )));
        }
        let out_len = self.output_len(input_len);
        if out_len == 0 {
            return Err(HeipError::InvalidParameter(format!(
                "input_len {input_len} is shorter than kernel length {}",
                self.kernel.len()
            )));
        }

        let mut padded_kernel = self.kernel.clone();
        padded_kernel.resize(input_len, 0.0);
        let kernel_ct = ctx.encrypt_real(&padded_kernel)?;
        let bias_ct = ctx.encrypt_real(&[self.bias])?;

        (0..out_len)
            .map(|p| {
                let start = p * self.stride;
                let rotated;
                let window_ref: &Ciphertext = if start == 0 {
                    x_ct
                } else {
                    rotated = ctx.rotate(x_ct, start as i32)?;
                    &rotated
                };
                let dot = ctx.dot_product(window_ref, &kernel_ct)?;
                let z = ctx.add(&dot, &bias_ct)?;
                self.activation.apply_encrypted(ctx, &z)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heip_core::{CkksParams, ContextParams, Preset};

    #[test]
    fn encrypted_matches_plaintext_convolution() {
        let layer = Conv1DLayer::new(vec![0.5, -0.25, 1.0], 0.1, 1, Activation::Linear);
        let x = vec![1.0, 2.0, 3.0, 4.0, 5.0];
        let expected = layer.forward_plaintext(&x);
        assert_eq!(expected.len(), 3);

        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth: 2,
            scale_mod_size: 50,
            batch_size: 8,
            ..Preset::Balanced.ckks()
        }))
        .unwrap();
        ctx.key_gen().unwrap();
        ctx.gen_rotation_keys(&[1, 2]).unwrap();

        let x_ct = ctx.encrypt_real(&x).unwrap();
        let result_cts = layer.forward_encrypted(&ctx, &x_ct, x.len()).unwrap();

        assert_eq!(result_cts.len(), expected.len());
        for (ct, exp) in result_cts.iter().zip(&expected) {
            let decoded = ctx.decrypt_real(ct).unwrap();
            assert!(
                (decoded[0] - exp).abs() < 1e-6,
                "got {} expected {exp}",
                decoded[0]
            );
        }
    }
}
