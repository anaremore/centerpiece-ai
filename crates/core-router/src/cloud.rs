use std::sync::Arc;

use async_trait::async_trait;
use core_types::{CloudCleared, EffortSupport};
use serde::Serialize;

use crate::config::{validate_cloud_endpoint, CloudProviderConfig, CloudProviderKind};
use crate::effort::claude_model_takes_effort;
use crate::error::RouterResult;
use crate::ledger::RateLimitBook;
use crate::prompt::PreparedRequest;
use crate::providers::{cloud_provider_kind, dispatch_cloud_observed, ProviderStream};
use crate::subscription_cli::FailoverCloudDispatcher;

/// Issue #63a: whether one subscription CLI profile answers `--version` (no tokens, no model
/// call). Metadata only: the configured label, the provider kind and a sanitized version line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CloudProbe {
    pub label: String,
    pub provider: &'static str,
    pub available: bool,
    pub version: Option<String>,
}

/// What the router needs to know about a cloud backend before anything is sent to it.
#[derive(Debug, Clone, PartialEq)]
pub struct CloudBackendInfo {
    /// Stable identifier recorded in audit events.
    pub provider_kind: &'static str,
    /// Model name shown to the user and recorded on the assistant message.
    pub model: String,
    /// USD per 1M input tokens (`0.0` for flat-rate subscriptions).
    pub input_cost_per_million_usd: f64,
    /// USD per 1M output tokens (`0.0` for flat-rate subscriptions).
    pub output_cost_per_million_usd: f64,
    /// Whether router-supplied tool definitions can be passed through.
    pub supports_tools: bool,
}

/// An outbound cloud LLM sink.
///
/// **Compile-Time Privacy Gate:** `dispatch` accepts ONLY `CloudCleared<PreparedRequest>`.
#[async_trait]
pub trait CloudDispatcher: Send + Sync {
    fn info(&self) -> CloudBackendInfo;

    /// How far this backend's reasoning can be controlled (Issue #12e), for the client's quiet
    /// effort picker. Metadata only.
    fn effort_support(&self) -> EffortSupport {
        EffortSupport::None
    }

    /// Every model a turn may end up with, for telling cloud answers from local ones.
    fn models(&self) -> Vec<String> {
        vec![self.info().model]
    }

    /// Cheap check that the backend is usable, made before the turn is persisted. Sees no prompt
    /// data, and must not spawn a process or touch the network.
    fn preflight(&self) -> RouterResult<()>;

    /// Like [`Self::preflight`], and may also consult async state such as the monthly budget of a
    /// paid fallback, for the cost of `request`. Only sizes `request` (token estimate, max
    /// tokens); sends nothing.
    async fn check_ready(&self, _request: &PreparedRequest) -> RouterResult<()> {
        self.preflight()
    }

    /// The failover dispatcher behind this sink, if it is one: for its cooldowns and health.
    fn as_failover(&self) -> Option<&FailoverCloudDispatcher> {
        None
    }

    /// Issue #63a: a zero-token availability check (a subscription CLI's `--version`), or `None`
    /// for a backend that has none. Never sends a prompt or calls a model.
    async fn probe(&self) -> Option<RouterResult<String>> {
        None
    }

    async fn dispatch(
        &self,
        cleared: CloudCleared<PreparedRequest>,
    ) -> RouterResult<ProviderStream>;
}

/// API-key HTTP backend (the optional fallback under ADR-012).
pub struct HttpCloudDispatcher {
    client: reqwest::Client,
    config: CloudProviderConfig,
    /// Where the official rate-limit headers of its responses are kept (Issue #63a).
    limits: Option<Arc<RateLimitBook>>,
}

impl HttpCloudDispatcher {
    #[must_use]
    pub const fn new(client: reqwest::Client, config: CloudProviderConfig) -> Self {
        Self {
            client,
            config,
            limits: None,
        }
    }

    /// Keeps the documented rate-limit headers of every response in `limits`.
    #[must_use]
    pub fn with_rate_limits(mut self, limits: Arc<RateLimitBook>) -> Self {
        self.limits = Some(limits);
        self
    }
}

#[async_trait]
impl CloudDispatcher for HttpCloudDispatcher {
    fn info(&self) -> CloudBackendInfo {
        CloudBackendInfo {
            // Matches the serde names of `CloudProviderKind` already present in audit logs.
            provider_kind: cloud_provider_kind(self.config.kind),
            model: self.config.model.clone(),
            input_cost_per_million_usd: self.config.input_cost_per_million_usd,
            output_cost_per_million_usd: self.config.output_cost_per_million_usd,
            supports_tools: true,
        }
    }

    /// Both wire formats get an effort (a `400` for it is retried without), except Haiku.
    fn effort_support(&self) -> EffortSupport {
        match self.config.kind {
            CloudProviderKind::Anthropic if !claude_model_takes_effort(Some(&self.config.model)) => {
                EffortSupport::None
            }
            CloudProviderKind::Anthropic | CloudProviderKind::OpenAiCompatible => {
                EffortSupport::Levels
            }
        }
    }

    fn preflight(&self) -> RouterResult<()> {
        validate_cloud_endpoint(&self.config.base_url).map(|_| ())
    }

    async fn dispatch(
        &self,
        cleared: CloudCleared<PreparedRequest>,
    ) -> RouterResult<ProviderStream> {
        dispatch_cloud_observed(&self.client, &self.config, cleared, self.limits.as_deref()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_provider_kind_matches_existing_audit_values() {
        for kind in [
            CloudProviderKind::OpenAiCompatible,
            CloudProviderKind::Anthropic,
        ] {
            let dispatcher = HttpCloudDispatcher::new(
                reqwest::Client::new(),
                CloudProviderConfig::new(kind, "https://example.com", "m", "k"),
            );
            assert_eq!(
                serde_json::to_value(kind).expect("serialize kind"),
                dispatcher.info().provider_kind
            );
        }
    }
}
