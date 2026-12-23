use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExperimentSpec {
    pub parameters: Parameters,
    #[serde(default)]
    pub dataset: Dataset,
    #[serde(default)]
    pub operations: Operations,
    #[serde(default)]
    pub benchmarks: Benchmarks,
    #[serde(default)]
    pub charts: Charts,
    #[serde(default)]
    pub logs: Logs,
    #[serde(default)]
    pub reports: Reports,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Parameters {
    #[serde(default = "default_scheme")]
    pub scheme: String,
    #[serde(default = "default_preset")]
    pub preset: String,
    #[serde(default = "default_vector_lens")]
    pub vector_lens: Vec<usize>,
    #[serde(default = "default_iterations")]
    pub iterations: u32,
}

fn default_scheme() -> String {
    "ckks".to_string()
}
fn default_preset() -> String {
    "balanced".to_string()
}
fn default_vector_lens() -> Vec<usize> {
    vec![4, 8, 16]
}
fn default_iterations() -> u32 {
    5
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Dataset {
    #[serde(default = "default_num_features")]
    pub num_features: usize,
    #[serde(default = "default_hidden_size")]
    pub hidden_size: usize,
    #[serde(default = "default_num_samples")]
    pub num_samples: usize,
    /// Seeds the synthetic dataset generator (`heip_bench::ml`'s
    /// splitmix64-based sampler) — same seed, same data, every run, so an
    /// experiment's results are exactly reproducible from the `.heip` file
    /// alone (deterministic replay).
    #[serde(default = "default_seed")]
    pub seed: u64,
}

fn default_num_features() -> usize {
    4
}
fn default_hidden_size() -> usize {
    4
}
fn default_num_samples() -> usize {
    20
}
fn default_seed() -> u64 {
    42
}

impl Default for Dataset {
    fn default() -> Self {
        Self {
            num_features: default_num_features(),
            hidden_size: default_hidden_size(),
            num_samples: default_num_samples(),
            seed: default_seed(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Operations {
    #[serde(default = "default_models")]
    pub models: Vec<String>,
}

fn default_models() -> Vec<String> {
    vec![
        "linear_regression".to_string(),
        "logistic_regression".to_string(),
        "neural_net".to_string(),
    ]
}

impl Default for Operations {
    fn default() -> Self {
        Self {
            models: default_models(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Benchmarks {
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

impl Default for Benchmarks {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Charts {
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for Charts {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Logs {
    pub path: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Reports {
    pub json: Option<String>,
    pub csv: Option<String>,
    pub sqlite: Option<String>,
    pub pdf: Option<String>,
}
