use core_router::RouterError;
use core_store::StoreError;
use thiserror::Error;

/// Errors returned by the proactive heartbeat engine, consolidator, and push dispatcher.
#[derive(Debug, Error)]
pub enum HeartbeatError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("router error: {0}")]
    Router(#[from] RouterError),

    #[error("duplicate rule id registered: {0}")]
    DuplicateRuleId(String),

    #[error("invalid push endpoint: {reason}")]
    InvalidPushEndpoint { reason: String },

    #[error("invalid push topic: {reason}")]
    InvalidPushTopic { reason: String },

    #[error("push relay attempted redirect (HTTP {status}); redirects are forbidden")]
    PushRedirectBlocked { status: u16 },

    #[error("push relay HTTP error: {0}")]
    PushHttp(String),

    #[error("push relay returned unexpected HTTP status {status}")]
    PushStatus { status: u16 },

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("invalid schedule: {0}")]
    InvalidSchedule(String),
}

/// Convenience result alias for `core-heartbeat`.
pub type HeartbeatResult<T> = Result<T, HeartbeatError>;
