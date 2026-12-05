use async_trait::async_trait;
use core_types::{CloudCleared, EffortSupport};

use crate::config::{validate_cloud_endpoint, CloudProviderConfig, CloudProviderKind};
use crate::effort::claude_model_takes_effort;
use crate::error::RouterResult;
use crate::prompt::PreparedRequest;
use crate::providers::{dispatch_cloud, ProviderStream};
use crate::subscription_cli::FailoverCloudDispatcher;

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

    async fn dispatch(
        &self,
        cleared: CloudCleared<PreparedRequest>,
    ) -> RouterResult<ProviderStream>;
}

/// API-key HTTP backend (the optional fallback under ADR-012).
pub struct HttpCloudDispatcher {
    client: reqwest::Client,
    config: CloudProviderConfig,
}

impl HttpCloudDispatcher {
    #[must_use]
    pub const fn new(client: reqwest::Client, config: CloudProviderConfig) -> Self {
        Self { client, config }
    }
}

#[async_trait]
impl CloudDispatcher for HttpCloudDispatcher {
    fn info(&self) -> CloudBackendInfo {
        CloudBackendInfo {
            // Matches the serde names of `CloudProviderKind` already present in audit logs.
            provider_kind: match self.config.kind {
                CloudProviderKind::OpenAiCompatible => "open_ai_compatible",
                CloudProviderKind::Anthropic => "anthropic",
            },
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
        dispatch_cloud(&self.client, &self.config, cleared).await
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
