use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use core_store::StoreError;
use core_types::{DomainTag, TrustTaint};
use thiserror::Error;
use uuid::Uuid;

use crate::cooldown::{CooldownHint, CooldownKind};

/// Why a subscription CLI turn failed, decided from fixed markers in the CLI's output.
///
/// Only the category is kept: the output itself can quote the prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliFailureKind {
    /// A rate, usage or quota limit of the account was reached (`429`, "usage limit", ...).
    RateLimited,
    /// The CLI is not signed in, or its sign-in was refused.
    NotAuthenticated,
    /// Any other failure.
    FailedTurn,
}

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

    /// A subscription CLI turn failed. `message` is fixed wording plus at most an exit status.
    /// `hint` is what a limit message said about its reset, as structure only (zero-echo).
    #[error("subscription CLI error: {message}")]
    SubscriptionCliFailed {
        kind: CliFailureKind,
        message: String,
        hint: Option<CooldownHint>,
    },

    /// A cloud HTTP API answered `429` or `529`. Only the status and the `Retry-After` time are
    /// kept, never the body.
    #[error("cloud provider is rate-limited or overloaded (HTTP {status})")]
    CloudRateLimited { status: u16, hint: CooldownHint },

    /// Every configured cloud profile is cooling down, so nothing was sent.
    #[error("every configured cloud profile is cooling down (usage limit, rate limit or sign-in)")]
    CloudExhausted {
        /// When the first profile is usable again.
        until: Option<DateTime<Utc>>,
    },

    /// The local server does not have the requested model installed (HTTP 404 from Ollama).
    #[error("local model '{model}' was not found on the local server (check installed models)")]
    LocalModelNotFound { model: String },

    /// The local model cannot read images (Issues #45, #95): either Ollama's `/api/show` reported
    /// a text-only model with no local vision sibling installed, or the local server refused an
    /// image turn. Only the model name is kept, never the server's answer.
    #[error(
        "Your local model '{model}' is text-only and cannot read images. Install or pick a local \
         vision model (such as qwen2.5vl or gemma3) — image messages stay on this machine."
    )]
    LocalVisionUnsupported { model: String },

    /// Issue #66: nothing answered on the local model server's port (connection refused, or the
    /// connection could not be opened in time): Ollama or `llama-server` is not running. Fixed
    /// plain-English wording only, never the transport error (it names sockets and addresses).
    #[error(
        "Local model server isn't reachable. Make sure Ollama (or your local server) is running, \
         or pick another model in Settings → Models & Voice."
    )]
    LocalServerUnreachable,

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

impl RouterError {
    /// Whether this is a turn that hit an account or rate limit, or found every cloud profile
    /// cooling down.
    #[must_use]
    pub const fn is_rate_limited(&self) -> bool {
        matches!(
            self,
            Self::SubscriptionCliFailed {
                kind: CliFailureKind::RateLimited,
                ..
            } | Self::CloudRateLimited { .. }
                | Self::CloudExhausted { .. }
        )
    }

    /// Whether every cloud profile is cooling down.
    #[must_use]
    pub const fn is_cloud_exhausted(&self) -> bool {
        matches!(self, Self::CloudExhausted { .. })
    }

    /// The cooldown this error asks for, if it is one that puts a profile aside: a usage or rate
    /// limit, or a CLI that is not signed in. Built from structure only.
    #[must_use]
    pub const fn cooldown_hint(&self) -> Option<CooldownHint> {
        match self {
            Self::SubscriptionCliFailed {
                kind: CliFailureKind::RateLimited,
                hint,
                ..
            } => match hint {
                Some(hint) => Some(*hint),
                None => Some(CooldownHint::new(CooldownKind::RateLimited)),
            },
            Self::SubscriptionCliFailed {
                kind: CliFailureKind::NotAuthenticated,
                ..
            } => Some(CooldownHint::new(CooldownKind::AuthError)),
            Self::CloudRateLimited { hint, .. } => Some(*hint),
            _ => None,
        }
    }
}
