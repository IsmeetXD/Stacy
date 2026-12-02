use thiserror::Error;

pub type Result<T> = std::result::Result<T, StacyError>;

#[derive(Debug, Error)]
pub enum StacyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid URL: {0}")]
    Url(#[from] url::ParseError),

    #[error("Invalid path (unsafe or malformed): {0}")]
    InvalidPath(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("Bencode parse error: {0}")]
    Bencode(String),

    #[error("Metalink parse error: {0}")]
    Metalink(String),

    #[error("Authentication failed: {0}")]
    Auth(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Job not found: {0}")]
    NotFound(String),

    #[error("Cancelled")]
    Cancelled,
}
