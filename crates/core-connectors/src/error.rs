use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by `core-connectors` ingestion engines and parsers.
#[derive(Debug, Error)]
pub enum ConnectorError {
    #[error("invalid source configuration: {0}")]
    InvalidConfig(String),
    #[error("unknown ingest source slug: {0}")]
    UnknownSource(String),
    #[error("ingest source '{0}' is disabled")]
    SourceDisabled(String),
    #[error("unauthorized ingest token")]
    Unauthorized,
    #[error("payload size {size} bytes exceeds maximum allowed {max_bytes} bytes")]
    PayloadTooLarge { size: usize, max_bytes: usize },
    #[error("file '{path}' size {size} bytes exceeds maximum allowed {max_bytes} bytes")]
    FileTooLarge {
        path: PathBuf,
        size: u64,
        max_bytes: u64,
    },
    #[error("symlink escapes configured watch root: {0}")]
    SymlinkEscape(PathBuf),
    #[error("failed to parse ingest payload: {0}")]
    ParseError(String),
    #[error("HTTP connector error: {0}")]
    Http(String),
    #[error("IMAP connector error: {0}")]
    Imap(String),
    /// The account behind a pull connector needs to be reconnected (revoked or expired grant,
    /// disconnected account, or a scope no longer granted). Polling stops until it is.
    #[error("the account must be reconnected ({0})")]
    ReauthRequired(&'static str),
    #[error("connector request timed out")]
    Timeout,
    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store error: {0}")]
    Store(#[from] core_store::StoreError),
}
