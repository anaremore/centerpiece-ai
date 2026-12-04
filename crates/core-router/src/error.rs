use std::collections::BTreeSet;

use core_store::StoreError;
use core_types::{DomainTag, TrustTaint};
use thiserror::Error;
use uuid::Uuid;

/// Result alias for router operations.
pub type RouterResult<T> = Result<T, RouterError>;

/// Errors produced by `core-router`.
///
/// Never embeds raw `LocalOnly` message plaintext or API keys in error messages.
#[derive(Debug, Error)]
pub enum RouterError {
    /// Cloud routing requires explicit user consent for `AskBeforeCloud` domains.
    #[error(
        "cloud consent required for thread {thread_id} (domains: {domains:?}, trust: {trust}, est_cost_usd: {est_cost_usd:.4})"
    )]
    ConsentRequired {
        request_id: Uuid,
        thread_id: Uuid,
        domains: BTreeSet<DomainTag>,
        trust: TrustTaint,
        preview_summary: String,
        est_cost_usd: f64,
    },

    /// Cloud routing was explicitly requested but blocked by `LocalOnly` policy,
    /// server-authoritative thread lock, or `background_allow_cloud = false`.
    #[error("cloud routing blocked by privacy policy ({reason}; domains: {domains:?})")]
    PrivacyBlocked {
        reason: String,
        domains: BTreeSet<DomainTag>,
    },

    /// Local provider endpoint failed loopback verification.
    #[error("invalid local endpoint: {reason}")]
    InvalidLocalEndpoint { reason: String },

    /// Local model tag appears to be a cloud-passthrough alias (e.g. `:cloud` or `-cloud`).
    #[error("rejected cloud-passthrough local model tag: {model}")]
    CloudPassthroughModelRejected { model: String },

    /// Cloud routing was forced but no cloud provider is configured.
    #[error("cloud provider is not configured")]
    CloudNotConfigured,

    /// A subscription CLI backend was configured with an unsafe model or executable.
    #[error("invalid subscription CLI configuration: {0}")]
    InvalidCliConfig(String),

    /// A subscription CLI is missing, not signed in, or failed. Carries only fixed wording and
    /// exit codes: CLI output can echo the prompt, so it is never copied in here.
    #[error("subscription CLI error: {0}")]
    SubscriptionCli(String),

    /// Target chat thread was not found in `ThreadStore`.
    #[error("chat thread not found: {0}")]
    ThreadNotFound(Uuid),

    /// Persistent store error (`ThreadStore` / `AuditStore`).
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    /// Upstream HTTP transport or non-2xx status error (sanitized).
    #[error("provider http error: {0}")]
    Http(String),

    /// Upstream SSE streaming or wire protocol parse error.
    #[error("provider stream error: {0}")]
    ProviderStream(String),

    /// JSON serialization/deserialization error.
    #[error("serialization error: {0}")]
    Serialization(String),
}
