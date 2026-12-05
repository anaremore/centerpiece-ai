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
}

pub type StoreResult<T> = Result<T, StoreError>;
