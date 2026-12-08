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
    /// Ollama, spoken to over its native `/api/chat` (NDJSON streaming, Issue #74).
    ///
    /// Only the native endpoint honours `keep_alive`, `options.num_ctx` and `think` and reports
    /// `prompt_eval_duration` / `eval_duration`: the OpenAI-compatible `/v1/chat/completions`
    /// ignores the first two (measured on Ollama 0.17.1, Issue #73), so a model there ran with the
    /// server's default context (`OLLAMA_CONTEXT_LENGTH`, 4096) and unloaded after 5 minutes.
    Ollama,
}

/// Capabilities descriptor for local backends (keeps `mistral.rs` pluggable later).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendCapabilities {
    pub supports_slot_pinning: bool,
    pub supports_cache_prompt: bool,
    pub supports_json_schema: bool,
    /// The backend reloads the model when `num_ctx` changes between requests, so it must be sent
    /// as a constant (Ollama's native `/api/chat`).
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
    /// Ollama `keep_alive` sent with every native `/api/chat` request (e.g. `"30m"`, `"-1"` to
    /// keep the model loaded for good). See [`validate_ollama_keep_alive`].
    pub ollama_keep_alive: String,
    /// Ollama `options.num_ctx` sent with every native `/api/chat` request. It must stay constant
    /// across requests: a different `num_ctx` reloads the model and discards its KV cache (a
    /// measured 4.5 s reload of `qwen3:8b` on Ollama 0.17.1). The daemon sizes it to the GPU
    /// ([`ollama_num_ctx_for_memory`]) unless `[daemon] local_num_ctx` sets it.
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
            ollama_keep_alive: DEFAULT_OLLAMA_KEEP_ALIVE.to_owned(),
            ollama_num_ctx: DEFAULT_OLLAMA_NUM_CTX,
        }
    }
}

/// Issue #74: how long Ollama keeps the chat model loaded after a request. Long enough that a
/// conversation never waits for a reload, short enough that an idle machine gets its VRAM back.
pub const DEFAULT_OLLAMA_KEEP_ALIVE: &str = "30m";

/// Issue #95: how long Ollama keeps an auto-routed sibling vision model loaded after an image
/// turn, so it does not permanently evict the daily text model on 8–12 GB GPUs.
pub const VISION_SIBLING_KEEP_ALIVE: &str = "2m";

/// Issue #95: upper bound on `options.num_ctx` for an auto-routed sibling vision model.
pub const VISION_SIBLING_MAX_NUM_CTX: u32 = 16_384;

/// Issue #95: default VRAM-safe Ollama vision model tag when hardware memory is unknown or `< 8 GiB`.
pub const DEFAULT_RECOMMENDED_VISION_MODEL: &str = "gemma3:4b";

/// Issue #74: Ollama `num_ctx` when the GPU is unknown: room for a full local prompt (Zone 1
/// with tools, about 6,000 tokens of Zone 2, Zone 3 and the answer).
pub const DEFAULT_OLLAMA_NUM_CTX: u32 = 16_384;

/// Smallest and largest `num_ctx` accepted from the configuration.
pub const OLLAMA_NUM_CTX_RANGE: std::ops::RangeInclusive<u32> = 2_048..=262_144;

/// Issue #74: the Ollama `num_ctx` for the memory a model can use (GiB of VRAM, or the usable
/// share of unified memory; `None` when unknown). Tiered like the recommended models (ADR-031):
/// the KV cache of a context this long fits next to the model the tier recommends.
///
/// - `>= 24 GiB` (`qwen3:30b-a3b`): 32,768
/// - `>= 12 GiB` (`qwen3:14b` / `qwen3:8b`): 16,384
/// - `< 12 GiB` (`qwen3:8b` on 8 GiB, small models): 12,288
/// - unknown: [`DEFAULT_OLLAMA_NUM_CTX`]
#[must_use]
pub fn ollama_num_ctx_for_memory(usable_gib: Option<f64>) -> u32 {
    match usable_gib {
        Some(gib) if gib >= 24.0 => 32_768,
        Some(gib) if gib >= 12.0 => 16_384,
        Some(_) => 12_288,
        None => DEFAULT_OLLAMA_NUM_CTX,
    }
}

/// Issue #74: an Ollama `keep_alive`: a whole number of seconds (`"-1"` keeps the model loaded,
/// `"0"` unloads it at once) or a Go duration such as `"30m"`, `"1h30m"` or `"90s"`. At most
/// 16 characters.
pub fn validate_ollama_keep_alive(value: &str) -> RouterResult<()> {
    let invalid = || RouterError::InvalidLocalEndpoint {
        reason: format!(
            "keep_alive {value:?} is not a number of seconds or a duration such as \"30m\""
        ),
    };
    if value.is_empty() || value.len() > 16 {
        return Err(invalid());
    }
    let unsigned = value.strip_prefix('-').unwrap_or(value);
    if !unsigned.is_empty() && unsigned.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(());
    }
    // Go duration: one or more `<number><unit>`.
    let mut rest = unsigned;
    if rest.is_empty() {
        return Err(invalid());
    }
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let number = &rest[..digits];
        if number.is_empty() || number.starts_with('.') || number.matches('.').count() > 1 {
            return Err(invalid());
        }
        rest = &rest[digits..];
        // Two-letter units first, so `ms` is never read as `m` followed by `s`.
        let unit = ["ns", "us", "ms", "s", "m", "h"]
            .into_iter()
            .find(|unit| rest.starts_with(unit))
            .ok_or_else(invalid)?;
        rest = &rest[unit.len()..];
    }
    Ok(())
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

    /// Issue #74: `num_ctx` follows the usable model memory, and unknown hardware gets the default.
    #[test]
    fn ollama_num_ctx_is_tiered_by_usable_memory() {
        assert_eq!(ollama_num_ctx_for_memory(None), DEFAULT_OLLAMA_NUM_CTX);
        assert_eq!(ollama_num_ctx_for_memory(Some(4.0)), 12_288);
        assert_eq!(ollama_num_ctx_for_memory(Some(11.9)), 12_288);
        assert_eq!(ollama_num_ctx_for_memory(Some(12.0)), 16_384);
        assert_eq!(ollama_num_ctx_for_memory(Some(23.9)), 16_384);
        assert_eq!(ollama_num_ctx_for_memory(Some(24.0)), 32_768);
        assert_eq!(ollama_num_ctx_for_memory(Some(80.0)), 32_768);
        for tier in [12_288, 16_384, 32_768, DEFAULT_OLLAMA_NUM_CTX] {
            assert!(OLLAMA_NUM_CTX_RANGE.contains(&tier));
        }
    }

    #[test]
    fn ollama_keep_alive_takes_seconds_or_go_durations_only() {
        for good in [
            "-1",
            "0",
            "300",
            "30m",
            "1h30m",
            "90s",
            "1.5h",
            "500ms",
            DEFAULT_OLLAMA_KEEP_ALIVE,
        ] {
            assert!(validate_ollama_keep_alive(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "-",
            "forever",
            "30 m",
            "30x",
            "m",
            ".5m",
            "1..5m",
            "1h-",
            "\"30m\"",
            "12345678901234567",
        ] {
            assert!(validate_ollama_keep_alive(bad).is_err(), "{bad}");
        }
    }
}
