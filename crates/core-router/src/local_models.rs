//! Finding out which models the local inference server has installed (Issue #9d).
//!
//! Only the verified local endpoint is asked, through a client that ignores proxy settings and
//! follows no redirect, with a short deadline and a bounded answer. Cloud-passthrough tags are
//! never listed, so they cannot be picked.

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::Duration;

use core_types::EffortSupport;
use futures_util::stream::{self, StreamExt};
use serde::Serialize;
use serde_json::{json, Value};

use crate::config::{
    validate_local_endpoint, validate_local_model_tag, LocalBackendKind, LocalProviderConfig,
};
use crate::error::{RouterError, RouterResult};

/// Deadline for the whole model list request.
pub const LOCAL_MODELS_TIMEOUT: Duration = Duration::from_secs(3);
/// Largest model list read from the local server.
pub const MAX_LOCAL_MODELS_BODY_BYTES: usize = 256 * 1024;
const MAX_LISTED_MODELS: usize = 512;
/// Largest `/api/show` answer read (Issue #12e). Not 64 KiB: Ollama returns the whole chat template
/// and license even with `verbose: false`, about 76 KiB for `qwen3:32b`.
pub const MAX_SHOW_BODY_BYTES: usize = 1024 * 1024;
/// Models probed at once, and per listing, for `GET /api/v1/models/local`.
const SHOW_PROBE_CONCURRENCY: usize = 4;
const MAX_SHOW_PROBES_PER_LISTING: usize = 16;
/// Cached capabilities. Cleared entirely when full: re-probing is cheap.
const MAX_CACHED_CAPABILITIES: usize = 256;

/// An installed local model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalModelInfo {
    pub name: String,
    /// Size on disk, if the server says (Ollama does).
    pub size_bytes: Option<u64>,
    /// How far its reasoning can be controlled (Issue #12e). `none` when unknown.
    pub effort_support: EffortSupport,
}

/// The client [`list_local_models`] expects: no proxy, no redirects, a 3 s deadline.
pub fn local_models_client() -> RouterResult<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(LOCAL_MODELS_TIMEOUT)
        .timeout(LOCAL_MODELS_TIMEOUT)
        .build()
        .map_err(|err| {
            RouterError::Http(format!(
                "failed to build local HTTP client: {}",
                err.without_url()
            ))
        })
}

/// Lists the models of the local server: Ollama's `GET /api/tags`, or the OpenAI-compatible
/// `GET /v1/models` of `llama-server`.
///
/// The endpoint is checked like a chat request's. Errors carry the status or failure class, never
/// the answer.
pub async fn list_local_models(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
) -> RouterResult<Vec<LocalModelInfo>> {
    Ok(parse_model_list(&fetch_model_list(client, config).await?))
}

/// Checks, before a turn is stored or sent, that `model` really runs on this machine.
///
/// A syntactic check is not enough for Ollama: it can serve a cloud model under a name without
/// `cloud` in it, and marks such entries in `/api/tags` with `remote_host` or `remote_model`.
/// - `chosen` (a model the client picked for this turn) must be listed as a local model. If the
///   list cannot be read, it is refused: the choice cannot be verified.
/// - The configured default is refused only if the list marks it as remote. An unreachable server
///   is left to fail the turn itself.
///
/// `llama-server` serves the one model file it was started with, so only the syntax is checked.
/// Errors are `CloudPassthroughModelRejected`.
pub async fn verify_local_model(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
    model: &str,
    chosen: bool,
) -> RouterResult<()> {
    validate_local_model_tag(model)?;
    if config.backend != LocalBackendKind::Ollama {
        return Ok(());
    }
    let rejected = || {
        Err(RouterError::CloudPassthroughModelRejected {
            model: model.trim().to_owned(),
        })
    };
    let parsed = match fetch_model_list(client, config).await {
        Ok(parsed) => parsed,
        Err(_) if chosen => return rejected(),
        Err(_) => return Ok(()),
    };
    let wanted = with_latest(model.trim());
    if remote_model_names(&parsed)
        .iter()
        .any(|name| with_latest(name) == wanted)
    {
        return rejected();
    }
    if chosen && !is_local_model_installed(&parse_model_list(&parsed), model) {
        return rejected();
    }
    Ok(())
}

async fn fetch_model_list(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
) -> RouterResult<Value> {
    let base_url = validate_local_endpoint(&config.base_url, config.allow_non_loopback)?;
    let url = models_url(base_url.as_str(), config.backend);
    let response = client.get(&url).send().await.map_err(|err| {
        RouterError::Http(format!(
            "local model list request failed: {}",
            err.without_url()
        ))
    })?;
    let status = response.status();
    // A redirect is not followed, and so ends up here as well.
    if !status.is_success() {
        return Err(RouterError::Http(format!(
            "local server answered the model list with HTTP {status}"
        )));
    }
    let body = read_bounded(response, MAX_LOCAL_MODELS_BODY_BYTES, "local model list").await?;
    serde_json::from_slice(&body)
        .map_err(|_| RouterError::ProviderStream("local model list is not valid JSON".to_owned()))
}

fn models_url(base_url: &str, backend: LocalBackendKind) -> String {
    let trimmed = base_url.trim_end_matches('/');
    match backend {
        LocalBackendKind::Ollama => {
            let root = trimmed.strip_suffix("/v1").unwrap_or(trimmed);
            format!("{root}/api/tags")
        }
        LocalBackendKind::LlamaServer => {
            if trimmed.ends_with("/v1") {
                format!("{trimmed}/models")
            } else {
                format!("{trimmed}/v1/models")
            }
        }
    }
}

async fn read_bounded(
    mut response: reqwest::Response,
    limit: usize,
    what: &str,
) -> RouterResult<Vec<u8>> {
    let too_large = || RouterError::ProviderStream(format!("{what} is larger than {limit} bytes"));
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        RouterError::Http(format!("{what} could not be read: {}", err.without_url()))
    })? {
        if body.len() + chunk.len() > limit {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn list_entries(parsed: &Value) -> &[Value] {
    let ollama = parsed.get("models").and_then(Value::as_array);
    let openai = parsed.get("data").and_then(Value::as_array);
    ollama.or(openai).map_or(&[][..], Vec::as_slice)
}

/// Newer Ollama versions describe cloud models with the host or model that runs them.
fn is_remote_entry(entry: &Value) -> bool {
    ["remote_host", "remote_model"]
        .iter()
        .any(|key| entry.get(*key).is_some_and(|value| !value.is_null()))
}

/// Every name a remote entry goes by.
fn remote_model_names(parsed: &Value) -> Vec<&str> {
    list_entries(parsed)
        .iter()
        .filter(|entry| is_remote_entry(entry))
        .flat_map(|entry| {
            ["name", "model", "id"]
                .into_iter()
                .filter_map(|key| entry.get(key).and_then(Value::as_str))
        })
        .collect()
}

/// Reads both shapes, whichever the server sent, and keeps only usable local names.
fn parse_model_list(parsed: &Value) -> Vec<LocalModelInfo> {
    let mut seen = BTreeSet::new();
    list_entries(parsed)
        .iter()
        .filter(|entry| !is_remote_entry(entry))
        .filter_map(|entry| {
            let name = ["name", "model", "id"]
                .iter()
                .find_map(|key| entry.get(*key).and_then(Value::as_str))?;
            let usable = validate_local_model_tag(name).is_ok() && name.trim() == name;
            (usable && seen.insert(name.to_owned())).then(|| LocalModelInfo {
                name: name.to_owned(),
                size_bytes: entry.get("size").and_then(Value::as_u64),
                effort_support: EffortSupport::None,
            })
        })
        .take(MAX_LISTED_MODELS)
        .collect()
}

/// Whether `model` is among `installed`. Ollama lists `llama3` as `llama3:latest`.
#[must_use]
pub fn is_local_model_installed(installed: &[LocalModelInfo], model: &str) -> bool {
    let wanted = with_latest(model.trim());
    installed
        .iter()
        .any(|info| with_latest(&info.name) == wanted)
}

fn with_latest(name: &str) -> String {
    if name.contains(':') {
        name.to_owned()
    } else {
        format!("{name}:latest")
    }
}

/// Chooses a chat model to use instead of `preferred` when `preferred` is not installed.
///
/// Returns `None` if `preferred` is installed or nothing suitable is. Embedding models are passed
/// over. A model of the same family comes first (`qwen2.5:7b` for `qwen2.5:14b`, then any `qwen`),
/// otherwise the first one listed, which for Ollama is the most recently used.
#[must_use]
pub fn pick_installed_local_model(installed: &[LocalModelInfo], preferred: &str) -> Option<String> {
    if is_local_model_installed(installed, preferred) {
        return None;
    }
    let candidates: Vec<&str> = installed
        .iter()
        .map(|info| info.name.as_str())
        .filter(|name| !name.to_ascii_lowercase().contains("embed"))
        .filter(|name| validate_local_model_tag(name).is_ok())
        .collect();
    let family = preferred.split(':').next().unwrap_or_default();
    let stem: String = family
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .collect();
    let starting_with = |prefix: &str| {
        candidates
            .iter()
            .find(|name| !prefix.is_empty() && name.starts_with(prefix))
            .copied()
    };
    starting_with(&format!("{family}:"))
        .or_else(|| starting_with(&stem))
        .or_else(|| candidates.first().copied())
        .map(str::to_owned)
}

fn show_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    let root = trimmed.strip_suffix("/v1").unwrap_or(trimmed);
    format!("{root}/api/show")
}

/// Reads how far a model's reasoning can be controlled from an Ollama `/api/show` answer.
///
/// - `levels`: explicit levels (`thinking.values` with `low`/`medium`/`high`, or a template that
///   uses `ThinkLevel`, as `gpt-oss` does).
/// - `toggle`: the `thinking` capability without levels (`qwen3`).
/// - `none`: anything else (`qwen2.5`).
#[must_use]
pub fn parse_effort_support(show: &Value) -> EffortSupport {
    let level_names = ["low", "medium", "high"];
    let explicit_levels = ["thinking", "think"]
        .iter()
        .filter_map(|key| show.get(*key))
        .filter_map(|thinking| thinking.get("values").or(thinking.get("levels")))
        .filter_map(Value::as_array)
        .any(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .any(|v| level_names.contains(&v.to_ascii_lowercase().as_str()))
        });
    let template_levels = show
        .get("template")
        .and_then(Value::as_str)
        .is_some_and(|t| t.contains("ThinkLevel"));
    let thinking = show
        .get("capabilities")
        .and_then(Value::as_array)
        .is_some_and(|caps| caps.iter().any(|c| c.as_str() == Some("thinking")));
    if explicit_levels || (thinking && template_levels) {
        EffortSupport::Levels
    } else if thinking {
        EffortSupport::Toggle
    } else {
        EffortSupport::None
    }
}

/// Whether a local model supports a given feature (Issue #95), from Ollama's `/api/show`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Supported,
    Unsupported,
    #[default]
    Unknown,
}

/// Capabilities parsed from a single Ollama `/api/show` response (Issues #12e, #95).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LocalModelCaps {
    pub effort: EffortSupport,
    pub vision: Capability,
    pub tools: Capability,
}

/// Reads effort, vision, and tool capabilities from a single Ollama `/api/show` answer
/// (Issues #12e, #95).
///
/// - When `capabilities` is a JSON array (Ollama >= 0.6): `vision` is [`Capability::Supported`]
///   iff `"vision"` is listed, else [`Capability::Unsupported`]; `tools` is
///   [`Capability::Supported`] iff `"tools"` is listed, else [`Capability::Unsupported`].
/// - Without `capabilities` (older Ollama): `vision` is [`Capability::Supported`] if
///   `projector_info` is a JSON object, else [`Capability::Unknown`]; `tools` is
///   [`Capability::Unknown`].
#[must_use]
pub fn parse_model_capabilities(show: &Value) -> LocalModelCaps {
    let effort = parse_effort_support(show);
    let (vision, tools) = match show.get("capabilities").and_then(Value::as_array) {
        Some(caps) => {
            let has = |wanted: &str| {
                caps.iter()
                    .any(|c| c.as_str().is_some_and(|s| s.eq_ignore_ascii_case(wanted)))
            };
            (
                if has("vision") {
                    Capability::Supported
                } else {
                    Capability::Unsupported
                },
                if has("tools") {
                    Capability::Supported
                } else {
                    Capability::Unsupported
                },
            )
        }
        None => {
            let vision = if show.get("projector_info").is_some_and(Value::is_object) {
                Capability::Supported
            } else {
                Capability::Unknown
            };
            (vision, Capability::Unknown)
        }
    };
    LocalModelCaps {
        effort,
        vision,
        tools,
    }
}

/// Asks Ollama's `/api/show` about `model`, through the same isolated client and endpoint checks as
/// the model list, reading at most [`MAX_SHOW_BODY_BYTES`]. `llama-server` has no such endpoint and
/// reports [`LocalModelCaps::default`] (`effort: none`, `vision: unknown`, `tools: unknown`).
/// Errors never carry the answer.
pub async fn probe_model_capabilities(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
    model: &str,
) -> RouterResult<LocalModelCaps> {
    validate_local_model_tag(model)?;
    if config.backend != LocalBackendKind::Ollama {
        return Ok(LocalModelCaps::default());
    }
    let base_url = validate_local_endpoint(&config.base_url, config.allow_non_loopback)?;
    let response = client
        .post(show_url(base_url.as_str()))
        .json(&json!({ "model": model.trim(), "verbose": false }))
        .send()
        .await
        .map_err(|err| {
            RouterError::Http(format!("local model details request failed: {}", err.without_url()))
        })?;
    let status = response.status();
    if !status.is_success() {
        return Err(RouterError::Http(format!(
            "local server answered the model details with HTTP {status}"
        )));
    }
    let body = read_bounded(response, MAX_SHOW_BODY_BYTES, "local model details").await?;
    let parsed: Value = serde_json::from_slice(&body).map_err(|_| {
        RouterError::ProviderStream("local model details are not valid JSON".to_owned())
    })?;
    Ok(parse_model_capabilities(&parsed))
}

/// Asks Ollama's `/api/show` about `model` for its reasoning control alone (Issue #12e).
pub async fn probe_effort_support(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
    model: &str,
) -> RouterResult<EffortSupport> {
    probe_model_capabilities(client, config, model)
        .await
        .map(|caps| caps.effort)
}

/// Deadline for Ollama's `/api/ps` loaded-model check (Issue #28). It runs right before a local
/// turn is dispatched, so it must never hold the turn up noticeably.
pub const LOCAL_PS_TIMEOUT: Duration = Duration::from_millis(200);
/// Largest `/api/ps` answer read.
pub const MAX_PS_BODY_BYTES: usize = 256 * 1024;

fn ps_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    let root = trimmed.strip_suffix("/v1").unwrap_or(trimmed);
    format!("{root}/api/ps")
}

/// Whether an Ollama `/api/ps` answer lists `model` as loaded in memory. `llama3` matches
/// `llama3:latest`. `None` if the answer does not have the expected shape.
#[must_use]
pub fn parse_model_loaded(ps: &Value, model: &str) -> Option<bool> {
    let entries = ps.get("models")?.as_array()?;
    let wanted = with_latest(model.trim());
    Some(entries.iter().any(|entry| {
        ["name", "model"]
            .iter()
            .filter_map(|key| entry.get(*key).and_then(Value::as_str))
            .any(|name| with_latest(name.trim()).eq_ignore_ascii_case(&wanted))
    }))
}

/// Asks Ollama's `GET /api/ps` whether `model` is already loaded in memory (Issue #28).
///
/// Fail-open: `Some(true)` if it is loaded, `Some(false)` if Ollama answered cleanly and it is not
/// (the next turn will wait for it to load), and `None` for any other backend, an invalid tag or
/// endpoint, an error, an unexpected answer, or no answer within [`LOCAL_PS_TIMEOUT`]. Same
/// isolated client and endpoint checks as the model list, at most [`MAX_PS_BODY_BYTES`] read.
pub async fn probe_local_model_loaded(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
    model: &str,
) -> Option<bool> {
    if config.backend != LocalBackendKind::Ollama || validate_local_model_tag(model).is_err() {
        return None;
    }
    let base_url = validate_local_endpoint(&config.base_url, config.allow_non_loopback).ok()?;
    let probe = async {
        let response = client
            .get(ps_url(base_url.as_str()))
            .timeout(LOCAL_PS_TIMEOUT)
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let body = read_bounded(response, MAX_PS_BODY_BYTES, "local loaded-model list")
            .await
            .ok()?;
        let parsed: Value = serde_json::from_slice(&body).ok()?;
        parse_model_loaded(&parsed, model)
    };
    tokio::time::timeout(LOCAL_PS_TIMEOUT, probe)
        .await
        .ok()
        .flatten()
}

/// Per-model capabilities (reasoning effort, vision, tools), keyed by endpoint and tag, probed
/// once from a single `/api/show` call and remembered (Issues #12e, #95).
///
/// A failed probe is not remembered (the server may just be starting) and returns
/// [`LocalModelCaps::default`] (unknown vision/tools, `none` effort). A model that answers `400`
/// to `reasoning_effort` / `think` updates its remembered effort to `none` without discarding its
/// remembered vision/tool capabilities.
#[derive(Debug, Default)]
pub struct ModelCapabilities {
    known: Mutex<HashMap<String, LocalModelCaps>>,
}

/// Compatibility alias for [`ModelCapabilities`].
pub type EffortCapabilities = ModelCapabilities;

impl ModelCapabilities {
    fn key(config: &LocalProviderConfig, model: &str) -> String {
        format!(
            "{}|{}",
            config.base_url.trim_end_matches('/'),
            with_latest(model.trim())
        )
    }

    fn known(&self) -> std::sync::MutexGuard<'_, HashMap<String, LocalModelCaps>> {
        self.known
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The remembered capabilities of `model`, without asking the server.
    #[must_use]
    pub fn cached(&self, config: &LocalProviderConfig, model: &str) -> Option<LocalModelCaps> {
        self.known().get(&Self::key(config, model)).copied()
    }

    /// Remembers `caps` for `model`.
    pub fn remember(&self, config: &LocalProviderConfig, model: &str, caps: LocalModelCaps) {
        let mut known = self.known();
        if known.len() >= MAX_CACHED_CAPABILITIES {
            known.clear();
        }
        known.insert(Self::key(config, model), caps);
    }

    /// Updates only the remembered reasoning `effort` of `model`, preserving cached vision/tools.
    /// Does not insert a stub entry if `model` is not cached (prevents bypassing vision probe).
    pub fn remember_effort(&self, config: &LocalProviderConfig, model: &str, effort: EffortSupport) {
        let mut known = self.known();
        let key = Self::key(config, model);
        if let Some(existing) = known.get_mut(&key) {
            existing.effort = effort;
        }
    }

    /// The capabilities of `model`: remembered, or probed now from a single `/api/show` call.
    /// Non-Ollama backends immediately return [`LocalModelCaps::default`] without caching.
    pub async fn caps(
        &self,
        client: &reqwest::Client,
        config: &LocalProviderConfig,
        model: &str,
    ) -> LocalModelCaps {
        if config.backend != LocalBackendKind::Ollama {
            return LocalModelCaps::default();
        }
        if let Some(known) = self.cached(config, model) {
            return known;
        }
        match probe_model_capabilities(client, config, model).await {
            Ok(caps) => {
                self.remember(config, model, caps);
                caps
            }
            Err(err) => {
                tracing::debug!(error = %err, "local model capabilities unknown");
                LocalModelCaps::default()
            }
        }
    }

    /// The reasoning support of `model`: remembered, or probed now.
    pub async fn support(
        &self,
        client: &reqwest::Client,
        config: &LocalProviderConfig,
        model: &str,
    ) -> EffortSupport {
        self.caps(client, config, model).await.effort
    }

    /// Finds the first locally installed Ollama model (other than `current_model`) whose `/api/show`
    /// reports `vision == Capability::Supported` (Issue #95).
    ///
    /// Strictly rejects any cloud-passthrough entry (`remote_host`, `remote_model`, or `:cloud` /
    /// `-cloud` tags) before probing. Bounded to [`MAX_SHOW_PROBES_PER_LISTING`] uncached probes.
    pub async fn find_vision_sibling(
        &self,
        client: &reqwest::Client,
        config: &LocalProviderConfig,
        current_model: &str,
    ) -> Option<(String, LocalModelCaps)> {
        if config.backend != LocalBackendKind::Ollama {
            return None;
        }
        let parsed = fetch_model_list(client, config).await.ok()?;
        let remote_names: BTreeSet<String> = remote_model_names(&parsed)
            .into_iter()
            .map(with_latest)
            .collect();
        let skip = with_latest(current_model.trim());
        // Issue #95 review S2: prefer smaller local models first (unknown size last) so an 8–12 GB
        // GPU picks `gemma3:4b` ahead of a 72B vision model listed more recently in `/api/tags`.
        let mut candidates = parse_model_list(&parsed);
        candidates.sort_by_key(|info| info.size_bytes.unwrap_or(u64::MAX));
        let mut uncached_probes = 0usize;
        for info in candidates {
            let normalized = with_latest(&info.name);
            if normalized == skip || remote_names.contains(&normalized) {
                continue;
            }
            if info.name.to_ascii_lowercase().contains("embed") {
                continue;
            }
            if validate_local_model_tag(&info.name).is_err() {
                continue;
            }
            let caps = if let Some(cached) = self.cached(config, &info.name) {
                cached
            } else {
                if uncached_probes >= MAX_SHOW_PROBES_PER_LISTING {
                    break;
                }
                uncached_probes += 1;
                self.caps(client, config, &info.name).await
            };
            if caps.vision == Capability::Supported {
                return Some((info.name, caps));
            }
        }
        None
    }

    /// Fills in `effort_support` for a model listing: remembered values, plus a bounded number of
    /// concurrent probes for the rest (which also warms cached vision and tool capabilities).
    pub async fn annotate(
        &self,
        client: &reqwest::Client,
        config: &LocalProviderConfig,
        models: &mut [LocalModelInfo],
    ) {
        let wanted: Vec<String> = models
            .iter()
            .filter(|info| self.cached(config, &info.name).is_none())
            .take(MAX_SHOW_PROBES_PER_LISTING)
            .map(|info| info.name.clone())
            .collect();
        stream::iter(wanted)
            .map(|name| async move { self.caps(client, config, &name).await })
            .buffer_unordered(SHOW_PROBE_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;
        for info in models {
            info.effort_support = self
                .cached(config, &info.name)
                .map_or(EffortSupport::None, |caps| caps.effort);
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn names(list: &[LocalModelInfo]) -> Vec<&str> {
        list.iter().map(|info| info.name.as_str()).collect()
    }

    fn info(name: &str) -> LocalModelInfo {
        LocalModelInfo {
            name: name.to_owned(),
            size_bytes: None,
            effort_support: EffortSupport::None,
        }
    }

    #[test]
    fn both_list_shapes_are_read_and_cloud_models_left_out() {
        let ollama = json!({"models": [
            {"name": "qwen3:8b", "model": "qwen3:8b", "size": 5_200_000_000_u64},
            {"name": "gpt-oss:120b-cloud", "size": 384},
            {"name": "kimi-k2:1t-cloud"},
            {"name": "deepseek-v3.1:671b", "remote_host": "https://ollama.com:443"},
            {"name": "qwen3:8b"},
            {"name": "bad\u{1b}[31m"},
            {"name": ""},
            {"size": 1},
            {"name": "llama3.2:3b", "size": 2_000_000_000_u64},
        ]});
        let listed = parse_model_list(&ollama);
        assert_eq!(names(&listed), ["qwen3:8b", "llama3.2:3b"]);
        assert_eq!(listed[0].size_bytes, Some(5_200_000_000));

        let openai = json!({"object": "list", "data": [
            {"id": "gemma-3-12b-it-Q4_K_M.gguf", "object": "model"},
            {"id": "model:cloud"},
        ]});
        assert_eq!(
            names(&parse_model_list(&openai)),
            ["gemma-3-12b-it-Q4_K_M.gguf"]
        );
        assert!(parse_model_list(&json!({"unexpected": true})).is_empty());
    }

    #[test]
    fn urls_follow_the_backend() {
        use LocalBackendKind::{LlamaServer, Ollama};
        for (base, backend, url) in [
            (
                "http://127.0.0.1:11434",
                Ollama,
                "http://127.0.0.1:11434/api/tags",
            ),
            (
                "http://127.0.0.1:11434/v1/",
                Ollama,
                "http://127.0.0.1:11434/api/tags",
            ),
            (
                "http://127.0.0.1:8080",
                LlamaServer,
                "http://127.0.0.1:8080/v1/models",
            ),
            (
                "http://127.0.0.1:8080/v1",
                LlamaServer,
                "http://127.0.0.1:8080/v1/models",
            ),
        ] {
            assert_eq!(models_url(base, backend), url);
        }
    }

    #[test]
    fn a_missing_default_is_replaced_by_a_similar_installed_model() {
        let installed = [
            info("nomic-embed-text:latest"),
            info("llama3.2:3b"),
            info("qwen3:8b"),
            info("qwen2.5:7b"),
        ];
        assert_eq!(
            pick_installed_local_model(&installed, "qwen2.5:14b").as_deref(),
            Some("qwen2.5:7b")
        );
        assert_eq!(
            pick_installed_local_model(&installed[..3], "qwen2.5:14b").as_deref(),
            Some("qwen3:8b")
        );
        assert_eq!(
            pick_installed_local_model(&installed[..2], "qwen2.5:14b").as_deref(),
            Some("llama3.2:3b")
        );
        assert_eq!(
            pick_installed_local_model(&installed[..1], "qwen2.5:14b"),
            None
        );
        assert_eq!(pick_installed_local_model(&installed, "qwen3:8b"), None);
        assert_eq!(pick_installed_local_model(&[], "qwen3:8b"), None);
        // A cloud tag that somehow got in is never picked.
        assert_eq!(
            pick_installed_local_model(&[info("qwen3:480b-cloud")], "qwen2.5:14b"),
            None
        );
        assert!(is_local_model_installed(&[info("llama3:latest")], "llama3"));
        assert!(!is_local_model_installed(&[info("llama3:8b")], "llama3"));
    }

    #[test]
    fn ps_answers_say_whether_a_model_is_loaded() {
        let ps = json!({"models": [
            {"name": "qwen2.5:latest", "model": "qwen2.5:latest", "size_vram": 5_000_000_000_u64},
            {"name": "Llama3.2:3B", "model": "llama3.2:3b"},
        ]});
        // `:latest` normalization in both directions.
        assert_eq!(parse_model_loaded(&ps, "qwen2.5"), Some(true));
        assert_eq!(parse_model_loaded(&ps, "qwen2.5:latest"), Some(true));
        assert_eq!(parse_model_loaded(&ps, " qwen2.5 "), Some(true));
        assert_eq!(parse_model_loaded(&ps, "llama3.2:3b"), Some(true));
        // Cold: another tag of the same family is not this model.
        assert_eq!(parse_model_loaded(&ps, "qwen2.5:14b"), Some(false));
        assert_eq!(parse_model_loaded(&ps, "qwen3.5:9b"), Some(false));
        assert_eq!(parse_model_loaded(&json!({"models": []}), "qwen2.5"), Some(false));
        let bare = json!({"models": [{"name": "qwen3"}]});
        assert_eq!(parse_model_loaded(&bare, "qwen3:latest"), Some(true));
        // An unexpected shape is unknown, not cold.
        assert_eq!(parse_model_loaded(&json!({"error": "x"}), "qwen2.5"), None);
        assert_eq!(parse_model_loaded(&json!({"models": {}}), "qwen2.5"), None);
        assert_eq!(parse_model_loaded(&json!([]), "qwen2.5"), None);
        assert_eq!(
            ps_url("http://127.0.0.1:11434/v1/"),
            "http://127.0.0.1:11434/api/ps"
        );
    }

    /// A one-route stand-in for Ollama's `/api/ps`, answering after `delay`.
    async fn ps_server(status: u16, body: &'static str, delay: Duration) -> String {
        use axum::{http::StatusCode, routing::get, Router};
        let app = Router::new().route(
            "/api/ps",
            get(move || async move {
                tokio::time::sleep(delay).await;
                (StatusCode::from_u16(status).expect("status"), body)
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    }

    fn ollama_at(base_url: &str) -> LocalProviderConfig {
        LocalProviderConfig {
            backend: LocalBackendKind::Ollama,
            base_url: base_url.to_owned(),
            ..LocalProviderConfig::default()
        }
    }

    #[tokio::test]
    async fn the_ps_probe_is_fail_open() {
        let client = local_models_client().expect("client");
        let loaded = r#"{"models":[{"name":"qwen2.5:latest","model":"qwen2.5:latest"}]}"#;
        let url = ps_server(200, loaded, Duration::ZERO).await;
        let config = ollama_at(&url);
        assert_eq!(probe_local_model_loaded(&client, &config, "qwen2.5").await, Some(true));
        assert_eq!(probe_local_model_loaded(&client, &config, "qwen3:8b").await, Some(false));
        // A cloud tag or a malformed one is never asked about.
        assert_eq!(probe_local_model_loaded(&client, &config, "gpt-oss:120b-cloud").await, None);

        // Only Ollama has `/api/ps`.
        let llama = LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            ..ollama_at(&url)
        };
        assert_eq!(probe_local_model_loaded(&client, &llama, "qwen2.5").await, None);

        // Errors, garbage and slowness are all unknown.
        let error = ps_server(500, loaded, Duration::ZERO).await;
        assert_eq!(probe_local_model_loaded(&client, &ollama_at(&error), "qwen2.5").await, None);
        let garbage = ps_server(200, "not json", Duration::ZERO).await;
        assert_eq!(probe_local_model_loaded(&client, &ollama_at(&garbage), "qwen2.5").await, None);
        let slow = ps_server(200, loaded, Duration::from_secs(2)).await;
        let started = std::time::Instant::now();
        assert_eq!(probe_local_model_loaded(&client, &ollama_at(&slow), "qwen2.5").await, None);
        assert!(started.elapsed() < Duration::from_secs(1), "gave up after {:?}", started.elapsed());
        let closed = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            format!("http://{}", listener.local_addr().expect("addr"))
        };
        assert_eq!(probe_local_model_loaded(&client, &ollama_at(&closed), "qwen2.5").await, None);
        // A non-loopback endpoint is refused before any request.
        assert_eq!(
            probe_local_model_loaded(&client, &ollama_at("http://192.0.2.1:11434"), "qwen2.5").await,
            None
        );
    }

    #[test]
    fn show_answers_map_to_effort_support() {
        let qwen25 = json!({"capabilities": ["completion", "tools"], "template": "{{ .Prompt }}"});
        let qwen3 = json!({
            "capabilities": ["completion", "tools", "thinking"],
            "template": "{{- if .Think }}<think>{{ end }}",
        });
        let gpt_oss_values = json!({
            "capabilities": ["completion", "thinking"],
            "thinking": {"values": ["low", "medium", "high"]},
        });
        let gpt_oss_template = json!({
            "capabilities": ["completion", "tools", "thinking"],
            "template": "Reasoning: {{ .ThinkLevel }}",
        });
        assert_eq!(parse_effort_support(&qwen25), EffortSupport::None);
        assert_eq!(parse_effort_support(&qwen3), EffortSupport::Toggle);
        assert_eq!(parse_effort_support(&gpt_oss_values), EffortSupport::Levels);
        assert_eq!(parse_effort_support(&gpt_oss_template), EffortSupport::Levels);
        // A template mentioning levels does not invent the capability.
        let no_cap = json!({"template": "{{ .ThinkLevel }}"});
        assert_eq!(parse_effort_support(&no_cap), EffortSupport::None);
        assert_eq!(parse_effort_support(&json!([])), EffortSupport::None);
        assert_eq!(
            show_url("http://127.0.0.1:11434/v1/"),
            "http://127.0.0.1:11434/api/show"
        );
    }

    #[test]
    fn show_answers_map_to_vision_and_tool_capabilities() {
        // Ollama >= 0.6: capabilities array is authoritative.
        let text_tools = json!({"capabilities": ["completion", "tools"]});
        assert_eq!(
            parse_model_capabilities(&text_tools),
            LocalModelCaps {
                effort: EffortSupport::None,
                vision: Capability::Unsupported,
                tools: Capability::Supported,
            }
        );

        let vision_no_tools = json!({"capabilities": ["completion", "vision"]});
        assert_eq!(
            parse_model_capabilities(&vision_no_tools),
            LocalModelCaps {
                effort: EffortSupport::None,
                vision: Capability::Supported,
                tools: Capability::Unsupported,
            }
        );

        let full = json!({"capabilities": ["completion", "tools", "thinking", "vision"]});
        assert_eq!(
            parse_model_capabilities(&full),
            LocalModelCaps {
                effort: EffortSupport::Toggle,
                vision: Capability::Supported,
                tools: Capability::Supported,
            }
        );

        // Older Ollama without capabilities array: projector_info object signals vision; else Unknown.
        let legacy_vision = json!({"projector_info": {"general.architecture": "clip"}});
        assert_eq!(
            parse_model_capabilities(&legacy_vision),
            LocalModelCaps {
                effort: EffortSupport::None,
                vision: Capability::Supported,
                tools: Capability::Unknown,
            }
        );
        let legacy_unknown = json!({"details": {"family": "llama"}});
        assert_eq!(
            parse_model_capabilities(&legacy_unknown),
            LocalModelCaps::default()
        );
        let legacy_null_projector = json!({"projector_info": null});
        assert_eq!(
            parse_model_capabilities(&legacy_null_projector),
            LocalModelCaps::default()
        );
    }

    #[tokio::test]
    async fn llama_server_returns_unknown_and_failed_ollama_probe_is_not_cached() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use axum::{http::StatusCode, routing::post, Json, Router};

        let client = local_models_client().expect("client");
        let caps_cache = ModelCapabilities::default();

        // llama-server never calls /api/show and always reports Unknown.
        let llama = LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: "http://127.0.0.1:9".to_owned(),
            ..LocalProviderConfig::default()
        };
        assert_eq!(
            caps_cache.caps(&client, &llama, "gemma3:4b").await,
            LocalModelCaps::default()
        );
        assert!(caps_cache.cached(&llama, "gemma3:4b").is_none());

        // First call returns 500 -> Unknown, NOT cached; second call returns 200 -> cached!
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let app = Router::new().route(
            "/api/show",
            post(move || {
                let hits = Arc::clone(&hits_clone);
                async move {
                    if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                        (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "starting"})))
                    } else {
                        (
                            StatusCode::OK,
                            Json(json!({"capabilities": ["completion", "tools", "thinking"]})),
                        )
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });

        let cfg = ollama_at(&url);
        assert_eq!(
            caps_cache.caps(&client, &cfg, "qwen3:8b").await,
            LocalModelCaps::default()
        );
        assert!(caps_cache.cached(&cfg, "qwen3:8b").is_none());

        let probed = caps_cache.caps(&client, &cfg, "qwen3:8b").await;
        assert_eq!(
            probed,
            LocalModelCaps {
                effort: EffortSupport::Toggle,
                vision: Capability::Unsupported,
                tools: Capability::Supported,
            }
        );
        // Remembering effort=None preserves vision and tools.
        caps_cache.remember_effort(&cfg, "qwen3:8b", EffortSupport::None);
        assert_eq!(
            caps_cache.cached(&cfg, "qwen3:8b"),
            Some(LocalModelCaps {
                effort: EffortSupport::None,
                vision: Capability::Unsupported,
                tools: Capability::Supported,
            })
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2, "cached after success");
    }
}
