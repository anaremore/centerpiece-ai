use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::error::{RouterError, RouterResult};

/// Local inference runtime backend flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalBackendKind {
    /// `llama.cpp` `llama-server` (supports `id_slot`, `cache_prompt: true`, GBNF `json_schema`).
    LlamaServer,
    /// Ollama, spoken to over its OpenAI-compatible `/v1/chat/completions` endpoint.
    ///
    /// The router adds `keep_alive` and `options.num_ctx` to every request body, but Ollama's
    /// OpenAI-compatible endpoint **ignores both** (measured on Ollama 0.17.1, Issue #73): the model
    /// loads with the server's default context (`OLLAMA_CONTEXT_LENGTH`, 4096 there) and unloads
    /// after the server's default `keep_alive` (`OLLAMA_KEEP_ALIVE`, 5 minutes). Only the native
    /// `/api/chat` endpoint honours them (Issue #74).
    Ollama,
}

/// Capabilities descriptor for local backends (keeps `mistral.rs` pluggable later).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendCapabilities {
    pub supports_slot_pinning: bool,
    pub supports_cache_prompt: bool,
    pub supports_json_schema: bool,
    /// The backend reloads the model when `num_ctx` changes between requests, so it must be sent
    /// as a constant (Ollama's native `/api/chat`; see [`LocalBackendKind::Ollama`] for what the
    /// OpenAI-compatible endpoint does with it today).
    pub requires_fixed_num_ctx: bool,
}

impl LocalBackendKind {
    #[must_use]
    pub const fn capabilities(self) -> BackendCapabilities {
        match self {
            Self::LlamaServer => BackendCapabilities {
                supports_slot_pinning: true,
                supports_cache_prompt: true,
                supports_json_schema: true,
                requires_fixed_num_ctx: false,
            },
            Self::Ollama => BackendCapabilities {
                supports_slot_pinning: false,
                supports_cache_prompt: false,
                supports_json_schema: true,
                requires_fixed_num_ctx: true,
            },
        }
    }
}

/// Local inference endpoint configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProviderConfig {
    pub backend: LocalBackendKind,
    pub base_url: String,
    pub model: String,
    /// Must remain `false` unless the user explicitly opts into a non-loopback LAN/Tailscale host.
    pub allow_non_loopback: bool,
    /// Maximum concurrent in-flight local requests (default `1` for zero GPU prefill contention).
    pub max_concurrency: usize,
    /// Ollama `keep_alive` sent with every local request (e.g. `"-1"` or `"30m"`).
    ///
    /// Not honoured yet: the OpenAI-compatible endpoint the router uses drops it, so the server's
    /// own default applies (see [`LocalBackendKind::Ollama`]). Meaningful once requests go to the
    /// native `/api/chat` (Issue #74).
    pub ollama_keep_alive: String,
    /// Ollama `options.num_ctx` sent with every local request.
    ///
    /// Not honoured yet: the OpenAI-compatible endpoint the router uses drops it, so the model runs
    /// with the server's default context (see [`LocalBackendKind::Ollama`]). On the native
    /// `/api/chat` it must stay constant across requests: a different `num_ctx` reloads the model
    /// and discards its KV cache (a measured 4.5 s reload of `qwen3:8b` on Ollama 0.17.1).
    pub ollama_num_ctx: u32,
}

impl Default for LocalProviderConfig {
    fn default() -> Self {
        Self {
            backend: LocalBackendKind::LlamaServer,
            base_url: "http://127.0.0.1:8080".to_owned(),
            model: "qwen3.5:9b".to_owned(),
            allow_non_loopback: false,
            max_concurrency: 1,
            ollama_keep_alive: "-1".to_owned(),
            ollama_num_ctx: 32_768,
        }
    }
}

/// Supported cloud LLM wire protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudProviderKind {
    /// OpenAI Chat Completions SSE (`/v1/chat/completions`, also used by Gemini OpenAI-compat).
    OpenAiCompatible,
    /// Anthropic Messages API SSE (`/v1/messages`).
    Anthropic,
}

/// Cloud provider endpoint & credentials configuration.
///
/// `api_key` is zeroized on drop and redacted from `Debug` output.
#[derive(Clone)]
pub struct CloudProviderConfig {
    pub kind: CloudProviderKind,
    pub base_url: String,
    pub model: String,
    pub api_key: Zeroizing<String>,
    /// Approximate USD per 1M input tokens (used for `ConsentRequired::est_cost_usd`).
    pub input_cost_per_million_usd: f64,
    /// Approximate USD per 1M output tokens (used for `ConsentRequired::est_cost_usd`).
    pub output_cost_per_million_usd: f64,
}

impl fmt::Debug for CloudProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudProviderConfig")
            .field("kind", &self.kind)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &"[REDACTED]")
            .field(
                "input_cost_per_million_usd",
                &self.input_cost_per_million_usd,
            )
            .field(
                "output_cost_per_million_usd",
                &self.output_cost_per_million_usd,
            )
            .finish()
    }
}

impl CloudProviderConfig {
    #[must_use]
    pub fn new(
        kind: CloudProviderKind,
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            base_url: base_url.into(),
            model: model.into(),
            api_key: Zeroizing::new(api_key.into()),
            input_cost_per_million_usd: 3.0,
            output_cost_per_million_usd: 15.0,
        }
    }
}

/// Top-level router configuration.
#[derive(Debug, Clone)]
pub struct RouterConfig {
    pub local: LocalProviderConfig,
    pub cloud: Option<CloudProviderConfig>,
    /// Per-read HTTP timeout in seconds (applied as `read_timeout`, NOT whole-stream timeout).
    pub request_timeout_secs: u64,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            local: LocalProviderConfig::default(),
            cloud: None,
            request_timeout_secs: 120,
        }
    }
}

/// Caller routing preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteTarget {
    /// Prefer cloud when configured and permitted by privacy policy; automatically fall back
    /// to local when `LocalOnly` or `background_allow_cloud = false` blocks cloud.
    /// Returns `RouterError::ConsentRequired` when `AskBeforeCloud` needs approval.
    #[default]
    Auto,
    /// Always execute locally (never touches cloud).
    ForceLocal,
    /// Require cloud execution; returns `RouterError::PrivacyBlocked` if blocked by policy.
    ForceCloud,
}

/// Priority class for local inference scheduling and `llama-server` slot pinning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalPriority {
    /// Interactive user chat (`id_slot = 0`, preempts background queue).
    #[default]
    Interactive,
    /// Background consolidation / heartbeat (`id_slot = 1`, yields to interactive turns).
    Background,
}

impl LocalPriority {
    /// `llama-server` KV slot index (`0` = interactive chat, `1` = background).
    #[must_use]
    pub const fn llama_slot_id(self) -> u32 {
        match self {
            Self::Interactive => 0,
            Self::Background => 1,
        }
    }
}

/// Structured output format supported by both local (`llama-server` / Ollama) and cloud models.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResponseFormat {
    #[default]
    Text,
    JsonSchema {
        name: String,
        schema: serde_json::Value,
    },
}

impl fmt::Debug for ResponseFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text => f.write_str("Text"),
            Self::JsonSchema { .. } => f
                .debug_struct("JsonSchema")
                .field("name", &"[REDACTED]")
                .field("schema", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Tool schema exposed in Zone 1 (sorted alphabetically; capped at `<= 4` for local models).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

impl fmt::Debug for ToolDefinition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolDefinition")
            .field("name", &self.name)
            .field("description", &"[REDACTED]")
            .field("parameters", &"[REDACTED]")
            .finish()
    }
}

fn is_strict_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => *ip == Ipv4Addr::LOCALHOST,
        Host::Ipv6(ip) => *ip == Ipv6Addr::LOCALHOST,
    }
}

/// Validates that a local inference endpoint URL is strictly loopback (`127.0.0.1`, `localhost`,
/// or `::1`) unless `allow_non_loopback` is explicitly enabled.
///
/// Rejects sneaky hosts like `http://localhost.evil.com`, embedded userinfo (`http://localhost@evil.com`),
/// query strings (`?`), fragments (`#`), and non-HTTP(S) schemes.
pub fn validate_local_endpoint(base_url: &str, allow_non_loopback: bool) -> RouterResult<Url> {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return Err(RouterError::InvalidLocalEndpoint {
            reason: "local base_url is empty".to_owned(),
        });
    }

    let parsed = Url::parse(trimmed).map_err(|err| RouterError::InvalidLocalEndpoint {
        reason: format!("malformed URL: {err}"),
    })?;

    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(RouterError::InvalidLocalEndpoint {
                reason: format!("unsupported scheme '{scheme}'; only http/https allowed"),
            });
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RouterError::InvalidLocalEndpoint {
            reason: "userinfo credentials are not allowed in local endpoint URLs".to_owned(),
        });
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(RouterError::InvalidLocalEndpoint {
            reason: "query parameters and fragments are not allowed in local endpoint URLs"
                .to_owned(),
        });
    }

    let Some(host) = parsed.host() else {
        return Err(RouterError::InvalidLocalEndpoint {
            reason: "local endpoint URL has no host".to_owned(),
        });
    };

    if !allow_non_loopback && !is_strict_loopback_host(&host) {
        return Err(RouterError::InvalidLocalEndpoint {
            reason: format!(
                "host '{host}' is not loopback (only 127.0.0.1, localhost, or ::1 permitted unless allow_non_loopback=true)"
            ),
        });
    }

    Ok(parsed)
}

/// Validates a cloud provider `base_url`:
/// - Requires `https://` unless the host is strict loopback (`127.0.0.1`, `::1`, `localhost`),
///   in which case `http://` is permitted for local test mock servers.
/// - Rejects embedded userinfo, `?query`, `#fragment`, and non-HTTP(S) schemes.
pub fn validate_cloud_endpoint(base_url: &str) -> RouterResult<Url> {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return Err(RouterError::Http("cloud base_url is empty".to_owned()));
    }

    let parsed =
        Url::parse(trimmed).map_err(|err| RouterError::Http(format!("malformed cloud URL: {err}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RouterError::Http(
            "userinfo credentials are not allowed in cloud endpoint URLs".to_owned(),
        ));
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(RouterError::Http(
            "query parameters and fragments are not allowed in cloud endpoint URLs".to_owned(),
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(RouterError::Http(
            "cloud endpoint URL has no host".to_owned(),
        ));
    };

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_strict_loopback_host(&host) => Ok(parsed),
        "http" => Err(RouterError::Http(format!(
            "cloud endpoint host '{host}' must use https:// (plaintext http:// is only allowed for loopback)"
        ))),
        scheme => Err(RouterError::Http(format!(
            "unsupported cloud URL scheme '{scheme}'; only https:// allowed"
        ))),
    }
}

/// Longest local model name accepted anywhere.
pub const MAX_LOCAL_MODEL_TAG_LEN: usize = 256;

/// Rejects cloud-passthrough local model tags by splitting on `:`, `-`, `_`, `/`, and whitespace
/// and rejecting any case-insensitive token segment equal to `"cloud"`.
///
/// Also requires 1 to [`MAX_LOCAL_MODEL_TAG_LEN`] bytes of printable, non-space ASCII (after
/// trimming), so a name can carry no control, bidi or formatting characters into a request, a log
/// or an audit record. Such a name is reported as `<invalid>`, never echoed.
pub fn validate_local_model_tag(model: &str) -> RouterResult<()> {
    let trimmed = model.trim();
    if trimmed.is_empty() {
        return Err(RouterError::CloudPassthroughModelRejected {
            model: "<empty>".to_owned(),
        });
    }
    if trimmed.len() > MAX_LOCAL_MODEL_TAG_LEN || !trimmed.chars().all(|c| c.is_ascii_graphic()) {
        return Err(RouterError::CloudPassthroughModelRejected {
            model: "<invalid>".to_owned(),
        });
    }

    let has_cloud_segment = trimmed
        .split(|c: char| matches!(c, ':' | '-' | '_' | '/') || c.is_whitespace())
        .any(|seg| seg.eq_ignore_ascii_case("cloud"));

    if has_cloud_segment {
        return Err(RouterError::CloudPassthroughModelRejected {
            model: trimmed.to_owned(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_validation_accepts_strict_loopback_and_rejects_bypasses() {
        assert!(validate_local_endpoint("http://127.0.0.1:8080", false).is_ok());
        assert!(validate_local_endpoint("http://localhost:11434", false).is_ok());
        assert!(validate_local_endpoint("http://LOCALHOST:11434/v1", false).is_ok());
        assert!(validate_local_endpoint("http://[::1]:8080", false).is_ok());
        assert!(validate_local_endpoint("https://127.0.0.1:8443", false).is_ok());

        // Sneaky, query/fragment, & remote bypass attempts
        for bad in [
            "http://localhost.evil.com:8080",
            "http://evil-localhost:8080",
            "http://127.0.0.1.evil.com:8080",
            "http://localhost@10.0.0.5:8080",
            "http://10.0.0.5:8080",
            "http://192.168.1.50:11434",
            "http://127.0.0.2:8080",
            "http://[::ffff:127.0.0.1]:8080",
            "http://127.0.0.1:8080?key=1",
            "http://127.0.0.1:8080#frag",
            "file:///etc/passwd",
            "",
        ] {
            assert!(
                validate_local_endpoint(bad, false).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        // Explicit opt-in permits non-loopback HTTP(S), still rejects non-HTTP schemes & query/fragment
        assert!(validate_local_endpoint("http://10.0.0.5:8080", true).is_ok());
        assert!(validate_local_endpoint("http://10.0.0.5:8080?x=1", true).is_err());
        assert!(validate_local_endpoint("file:///etc/passwd", true).is_err());
    }

    #[test]
    fn cloud_endpoint_requires_https_except_loopback_and_rejects_query_or_fragment() {
        assert!(validate_cloud_endpoint("https://api.anthropic.com").is_ok());
        assert!(validate_cloud_endpoint("https://api.openai.com/v1").is_ok());
        assert!(validate_cloud_endpoint("http://127.0.0.1:9999").is_ok());
        assert!(validate_cloud_endpoint("http://localhost:9999").is_ok());
        assert!(validate_cloud_endpoint("http://[::1]:9999").is_ok());

        for bad in [
            "http://api.openai.com",
            "http://10.0.0.5:8080",
            "http://localhost.evil.com",
            "https://api.openai.com/v1?foo=bar",
            "https://api.openai.com/v1#frag",
            "https://user:pass@api.openai.com",
            "ftp://api.openai.com",
            "",
        ] {
            assert!(
                validate_cloud_endpoint(bad).is_err(),
                "expected cloud URL '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn local_model_tag_rejects_all_cloud_token_segments() {
        assert!(validate_local_model_tag("qwen3.5:9b").is_ok());
        assert!(validate_local_model_tag("gemma4:26b-a4b-q4_k_m").is_ok());
        assert!(validate_local_model_tag("llama3.3:70b-instruct").is_ok());
        assert!(validate_local_model_tag("  qwen3:8b  ").is_ok());
        assert!(validate_local_model_tag(&"m".repeat(MAX_LOCAL_MODEL_TAG_LEN)).is_ok());
        assert!(validate_local_model_tag(&"m".repeat(MAX_LOCAL_MODEL_TAG_LEN + 1)).is_err());
        assert!(matches!(
            validate_local_model_tag("evil\u{202e}name"),
            Err(RouterError::CloudPassthroughModelRejected { model }) if model == "<invalid>"
        ));

        for bad in [
            "deepseek-v3.1:671b-cloud",
            "qwen3:cloud",
            "qwen3:CLOUD",
            "gpt-oss:120b-cloud",
            "model-cloud:latest",
            "cloud/qwen3",
            "cloud:latest",
            "qwen3:cloud-preview",
            "qwen3_cloud",
            "provider/cloud",
            "cloud",
            "  ",
            "qwen3\u{202e}b8",
            "qwen3\u{200b}:8b",
            "qwen3 8b",
            "qwen3:8b\nINJECTED",
            "qwen\u{1b}[31m",
            "qwén3:8b",
        ] {
            assert!(
                validate_local_model_tag(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn cloud_config_debug_redacts_api_key() {
        let cfg = CloudProviderConfig::new(
            CloudProviderKind::Anthropic,
            "https://api.anthropic.com",
            "claude-sonnet-4-20250514",
            "sk-ant-super-secret-999",
        );
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("sk-ant-super-secret-999"));
        assert!(dbg.contains("[REDACTED]"));
    }
}
