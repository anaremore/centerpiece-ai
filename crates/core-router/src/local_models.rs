//! Finding out which models the local inference server has installed (Issue #9d).
//!
//! Only the verified local endpoint is asked, through a client that ignores proxy settings and
//! follows no redirect, with a short deadline and a bounded answer. Cloud-passthrough tags are
//! never listed, so they cannot be picked.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use crate::config::{
    validate_local_endpoint, validate_local_model_tag, LocalBackendKind, LocalProviderConfig,
};
use crate::error::{RouterError, RouterResult};

/// Deadline for the whole model list request.
pub const LOCAL_MODELS_TIMEOUT: Duration = Duration::from_secs(3);
/// Largest model list read from the local server.
pub const MAX_LOCAL_MODELS_BODY_BYTES: usize = 256 * 1024;
const MAX_LISTED_MODELS: usize = 512;

/// An installed local model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalModelInfo {
    pub name: String,
    /// Size on disk, if the server says (Ollama does).
    pub size_bytes: Option<u64>,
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
    let body = read_bounded(response).await?;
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

async fn read_bounded(mut response: reqwest::Response) -> RouterResult<Vec<u8>> {
    let too_large = || {
        RouterError::ProviderStream(format!(
            "local model list is larger than {MAX_LOCAL_MODELS_BODY_BYTES} bytes"
        ))
    };
    if response
        .content_length()
        .is_some_and(|len| len > MAX_LOCAL_MODELS_BODY_BYTES as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        RouterError::Http(format!(
            "local model list could not be read: {}",
            err.without_url()
        ))
    })? {
        if body.len() + chunk.len() > MAX_LOCAL_MODELS_BODY_BYTES {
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
}
