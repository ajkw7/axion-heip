#[derive(Debug, thiserror::Error)]
pub enum ExperimentError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse experiment file: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("benchmark error: {0}")]
    Bench(#[from] heip_bench::BenchError),
    #[error("crypto error: {0}")]
    Crypto(#[from] heip_core::HeipError),
    #[error("invalid experiment spec: {0}")]
    InvalidSpec(String),
}

pub type Result<T> = std::result::Result<T, ExperimentError>;
