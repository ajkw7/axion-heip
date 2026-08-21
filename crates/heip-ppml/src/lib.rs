//! Privacy-preserving machine learning examples.
//!
//! Each model here exposes both a plaintext and an encrypted prediction
//! path so callers can directly compare accuracy, latency, and (via
//! `Ciphertext::serialized_size`) memory footprint between the two.
//! Anything beyond linear operations (sigmoid, tanh, ...) is a
//! low-degree polynomial approximation — see the [`poly`] module — since
//! HE has no native transcendental functions.

pub mod conv1d;
pub mod linear_regression;
pub mod logistic_regression;
pub mod neural_net;
pub mod poly;

pub use conv1d::Conv1DLayer;
pub use linear_regression::LinearRegression;
pub use logistic_regression::LogisticRegression;
pub use neural_net::{Activation, DenseLayer, NeuralNet};
