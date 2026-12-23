/// All fallible operations in `heip-core` return this error type.
///
/// The `Crypto` variant wraps an exception raised inside OpenFHE (bad
/// parameters, missing rotation keys, exceeded multiplicative depth, ...)
/// and carries OpenFHE's own message through unchanged.
#[derive(Debug, thiserror::Error)]
pub enum HeipError {
    #[error("cryptographic operation failed: {0}")]
    Crypto(#[from] cxx::Exception),

    #[error("the data was changed, or was not written with this key for this purpose")]
    NotAuthentic,

    #[error("invalid parameter: {0}")]
    InvalidParameter(String),

    #[error(
        "multiplicative depth exhausted: ciphertext is at level {level}, context was configured for mult_depth {mult_depth}; this operation would produce an undecryptable result"
    )]
    DepthExhausted { level: u32, mult_depth: u32 },
}

pub type Result<T> = std::result::Result<T, HeipError>;
