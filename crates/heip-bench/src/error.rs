#[derive(Debug, thiserror::Error)]
pub enum BenchError {
    #[error("cryptographic operation failed: {0}")]
    Crypto(#[from] heip_core::HeipError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),

    #[error("CSV serialization failed: {0}")]
    Csv(#[from] ::csv::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
}

pub type BenchResult<T> = std::result::Result<T, BenchError>;
