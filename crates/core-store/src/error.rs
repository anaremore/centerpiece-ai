use thiserror::Error;

/// Errors returned by `core-store` repository implementations.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("connection pool error: {0}")]
    Pool(#[from] r2d2::Error),
    #[error("background task join error: {0}")]
    Join(#[from] tokio::task::JoinError),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("encryption/decryption error: {0}")]
    Crypto(String),
    #[error("invalid persisted data: {0}")]
    InvalidData(String),
    #[error("record not found: {0}")]
    NotFound(String),
    /// A bounded collection is full (e.g. `MAX_ACTIVE_GOALS`); the caller can act on it.
    #[error("limit reached: {0}")]
    LimitReached(String),
    /// A row's authentication tag is missing or does not match its columns: it was changed
    /// outside the store (or written before tags existed). Callers must refuse to act on it.
    #[error("integrity check failed: {0}")]
    Integrity(String),
}

pub type StoreResult<T> = Result<T, StoreError>;
