use heip_core::{Ciphertext, Context, HeipError, Result};

use crate::poly::{self, sigmoid_approx_coeffs, sigmoid_exact};

/// A per-neuron activation function. HE can only evaluate polynomials, so
/// anything nonlinear here is a low-degree approximation — see
/// `crate::poly` for the tradeoffs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Activation {
    /// No nonlinearity; used for regression outputs or to compose with
    /// an explicit polynomial elsewhere.
    Linear,
    /// Degree-3 polynomial approximation of the logistic sigmoid, for
    /// hidden layers or binary-classification outputs.
    Sigmoid,
}

impl Activation {
    pub(crate) fn apply_plaintext(self, z: f64) -> f64 {
        match self {
            Activation::Linear => z,
            Activation::Sigmoid => sigmoid_exact(z),
        }
    }

    pub(crate) fn apply_encrypted(self, ctx: &Context, z_ct: &Ciphertext) -> Result<Ciphertext> {
        match self {
            // mul_scalar_real(_, 1.0) rather than returning z_ct itself:
            // callers own the result, and Ciphertext has no Clone (see
            // poly::evaluate_encrypted for the same trick/rationale).
            Activation::Linear => ctx.mul_scalar_real(z_ct, 1.0),
            Activation::Sigmoid => poly::evaluate_encrypted(ctx, z_ct, &sigmoid_approx_coeffs()),
        }
    }
}

/// One fully-connected layer: `output[j] = activation(dot(weights[j], input) + biases[j])`.
///
/// `weights` is row-major, one row per output neuron: `weights[j][i]` is
/// the weight from input `i` to output neuron `j`. As with
/// [`crate::LinearRegression`]/[`crate::LogisticRegression`], the layer's
/// weights are plaintext (the server's trained model); only the network's
/// input is ever encrypted.
#[derive(Debug, Clone)]
pub struct DenseLayer {
    pub weights: Vec<Vec<f64>>,
    pub biases: Vec<f64>,
    pub activation: Activation,
}

impl DenseLayer {
    pub fn new(weights: Vec<Vec<f64>>, biases: Vec<f64>, activation: Activation) -> Self {
        assert_eq!(
            weights.len(),
            biases.len(),
            "one bias per output neuron: {} weight rows vs. {} biases",
            weights.len(),
            biases.len()
        );
        Self {
            weights,
            biases,
            activation,
        }
    }

    pub fn num_inputs(&self) -> usize {
        self.weights.first().map_or(0, |row| row.len())
    }

    pub fn num_outputs(&self) -> usize {
        self.weights.len()
    }

    fn forward_plaintext(&self, x: &[f64]) -> Vec<f64> {
        self.weights
            .iter()
            .zip(&self.biases)
            .map(|(row, bias)| {
                let z = row.iter().zip(x).map(|(w, xi)| w * xi).sum::<f64>() + bias;
                self.activation.apply_plaintext(z)
            })
            .collect()
    }

    /// Encrypted forward pass when the input is a single packed
    /// ciphertext (i.e. this is the network's first layer, fed directly
    /// from the client's `Context::encrypt_real(&features)`).
    fn forward_encrypted_packed(
        &self,
        ctx: &Context,
        x_ct: &Ciphertext,
    ) -> Result<Vec<Ciphertext>> {
        if x_ct.len() != self.num_inputs() {
            return Err(HeipError::InvalidParameter(format!(
                "input has {} slots but this layer expects {}",
                x_ct.len(),
                self.num_inputs()
            )));
        }
        self.weights
            .iter()
            .zip(&self.biases)
            .map(|(row, bias)| {
                let row_ct = ctx.encrypt_real(row)?;
                let dot = ctx.dot_product(x_ct, &row_ct)?;
                let bias_ct = ctx.encrypt_real(&[*bias])?;
                let z = ctx.add(&dot, &bias_ct)?;
                self.activation.apply_encrypted(ctx, &z)
            })
            .collect()
    }

    /// Encrypted forward pass when the input is the previous layer's
    /// per-neuron scalar outputs (one ciphertext each, meaningful in
    /// slot 0). Since the weights are plaintext, each output is just a
    /// scalar-weighted sum of those ciphertexts — no slot-packing/rotation
    /// needed, unlike combining a client's *encrypted* vector.
    fn forward_encrypted_scalars(
        &self,
        ctx: &Context,
        inputs: &[Ciphertext],
    ) -> Result<Vec<Ciphertext>> {
        if inputs.len() != self.num_inputs() {
            return Err(HeipError::InvalidParameter(format!(
                "input has {} neurons but this layer expects {}",
                inputs.len(),
                self.num_inputs()
            )));
        }
        self.weights
            .iter()
            .zip(&self.biases)
            .map(|(row, bias)| {
                let mut acc = ctx.encrypt_real(&[*bias])?;
                for (w, input_ct) in row.iter().zip(inputs) {
                    if *w != 0.0 {
                        acc = ctx.add(&acc, &ctx.mul_scalar_real(input_ct, *w)?)?;
                    }
                }
                self.activation.apply_encrypted(ctx, &acc)
            })
            .collect()
    }
}

/// A small feed-forward network: a stack of [`DenseLayer`]s, evaluated in
/// order. Demonstrates encrypted multi-layer inference — e.g. one
/// `Sigmoid` hidden layer followed by a `Linear` or `Sigmoid` output
/// layer for regression or binary classification.
///
/// The first layer costs at least 1 level for its dot product; every
/// later layer costs at least 1 level for the scalar-weighted combine of
/// the previous layer's per-neuron ciphertexts (`mul_scalar_real` is an
/// `EvalMult` too, so it consumes a level exactly like `mul` does) —
/// plus, for every layer, whatever its activation costs on top (0 for
/// `Linear`, 3 for the default `Sigmoid` fit). Pick a context depth
/// (e.g. `Preset::DeepCircuit`) that covers the sum across every layer.
#[derive(Debug, Clone)]
pub struct NeuralNet {
    pub layers: Vec<DenseLayer>,
}

impl NeuralNet {
    pub fn new(layers: Vec<DenseLayer>) -> Self {
        assert!(!layers.is_empty(), "a network needs at least one layer");
        for pair in layers.windows(2) {
            assert_eq!(
                pair[0].num_outputs(),
                pair[1].num_inputs(),
                "layer output/input size mismatch: {} outputs feeding a layer expecting {} inputs",
                pair[0].num_outputs(),
                pair[1].num_inputs()
            );
        }
        Self { layers }
    }

    pub fn num_inputs(&self) -> usize {
        self.layers[0].num_inputs()
    }

    pub fn predict_plaintext(&self, x: &[f64]) -> Vec<f64> {
        let mut activations = x.to_vec();
        for layer in &self.layers {
            activations = layer.forward_plaintext(&activations);
        }
        activations
    }

    /// Runs inference on an already-encrypted feature vector, returning
    /// one ciphertext per output neuron (each meaningful in slot 0).
    pub fn predict_encrypted(&self, ctx: &Context, x_ct: &Ciphertext) -> Result<Vec<Ciphertext>> {
        let mut layers = self.layers.iter();
        let first = layers.next().expect("a network needs at least one layer");
        let mut activations = first.forward_encrypted_packed(ctx, x_ct)?;
        for layer in layers {
            activations = layer.forward_encrypted_scalars(ctx, &activations)?;
        }
        Ok(activations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heip_core::{CkksParams, ContextParams, Preset};

    fn xor_style_net() -> NeuralNet {
        // Not a trained XOR solver — just a fixed 3->2->1 topology with
        // arbitrary weights, enough to exercise a genuine two-layer
        // encrypted forward pass (packed input -> scalar activations ->
        // scalar-weighted combine).
        let hidden = DenseLayer::new(
            vec![vec![0.6, -0.4, 0.2], vec![-0.3, 0.5, 0.1]],
            vec![0.05, -0.1],
            Activation::Sigmoid,
        );
        let output = DenseLayer::new(vec![vec![0.8, -0.7]], vec![0.02], Activation::Linear);
        NeuralNet::new(vec![hidden, output])
    }

    #[test]
    fn encrypted_approximates_plaintext_prediction() {
        let net = xor_style_net();
        let x = vec![1.0, -0.5, 0.25];
        let expected = net.predict_plaintext(&x);

        // hidden layer: 1 (dot_product) + 3 (degree-3 sigmoid poly) = 4;
        // output layer: +1 for the scalar-weighted combine (Linear
        // activation itself costs 0) = 5 total; +1 margin.
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth: 6,
            ..Preset::DeepCircuit.ckks()
        }))
        .unwrap();
        ctx.key_gen().unwrap();

        let x_ct = ctx.encrypt_real(&x).unwrap();
        let result_ct = net.predict_encrypted(&ctx, &x_ct).unwrap();

        assert_eq!(result_ct.len(), expected.len());
        for (ct, exp) in result_ct.iter().zip(&expected) {
            let decoded = ctx.decrypt_real(ct).unwrap();
            assert!((decoded[0] - exp).abs() < 0.05);
        }
    }

    #[test]
    #[should_panic(expected = "layer output/input size mismatch")]
    fn mismatched_layer_shapes_panic_at_construction() {
        let bad_output = DenseLayer::new(vec![vec![1.0, 1.0, 1.0]], vec![0.0], Activation::Linear);
        let hidden = DenseLayer::new(
            vec![vec![1.0], vec![1.0]],
            vec![0.0, 0.0],
            Activation::Linear,
        );
        NeuralNet::new(vec![hidden, bad_output]);
    }
}
