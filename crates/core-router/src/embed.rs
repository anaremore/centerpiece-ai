//! Loopback-only local embeddings for semantic memory recall (Issue #41, ADR-027).
//!
//! [`LocalEmbedder`] asks the local Ollama server, and nothing else, for embeddings:
//! - the endpoint must be strict loopback (`127.0.0.1`, `[::1]`, `localhost`) whatever
//!   `allow_non_loopback` says for chat, and only the Ollama backend is used;
//! - the client ignores proxy settings and follows no redirect, every request has a short
//!   deadline and every answer a size cap;
//! - the model must be a plain local tag (no `:cloud`/`-cloud`) that the same server lists in
//!   `/api/tags` as one of its own (not marked `remote_host`/`remote_model`). The answer is
//!   cached for [`EMBED_MODEL_CACHE_TTL`].
//!
//! Every failure is `None`: recall falls back to the lexical leg and a memory write never fails.
//! Neither the text nor the vector is ever logged.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use core_store::QueryEmbedding;
use serde_json::{json, Value};
use url::Url;
use zeroize::{Zeroize as _, Zeroizing};

use crate::config::{validate_local_endpoint, validate_local_model_tag, LocalBackendKind, LocalProviderConfig};
use crate::error::{RouterError, RouterResult};
use crate::local_models::{is_local_model_installed, list_local_models, LocalModelInfo};

/// Deadline for embedding a chat prompt: a turn never waits longer for recall.
pub const QUERY_EMBED_TIMEOUT: Duration = Duration::from_secs(2);
/// Deadline for embedding a stored memory, off the request path.
pub const MEMORY_EMBED_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the chosen embedding model (or its absence) is remembered.
pub const EMBED_MODEL_CACHE_TTL: Duration = Duration::from_secs(60);
/// Largest `/api/embed` answer read. 8192 floats as JSON stay well below it.
pub const MAX_EMBED_BODY_BYTES: usize = 1024 * 1024;
/// GPU layers Ollama may give the embedding model: none (Issue #53), so it stays on the CPU and
/// leaves the VRAM to the chat model.
pub(crate) const EMBED_NUM_GPU: u32 = 0;
/// Longest text sent to be embedded, in characters; the rest is cut (Ollama also truncates).
pub const MAX_EMBED_INPUT_CHARS: usize = 8_000;
/// Largest embedding accepted from the server.
pub const MAX_EMBED_DIMS: usize = core_store::sqlite::MAX_EMBEDDING_DIMS;
/// Embedding model families picked when none is configured, best first.
pub const PREFERRED_EMBEDDING_MODELS: &[&str] = &[
    "nomic-embed-text",
    "mxbai-embed-large",
    "snowflake-arctic-embed2",
    "snowflake-arctic-embed",
    "bge-m3",
    "qwen3-embedding",
    "embeddinggemma",
    "all-minilm",
];
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug)]
struct CachedChoice {
    base_url: String,
    at: Instant,
    model: Option<String>,
}

/// See the module documentation.
#[derive(Debug)]
pub struct LocalEmbedder {
    client: reqwest::Client,
    /// An embedding model the user chose. Used only if the local server has it installed.
    configured: Option<String>,
    cache: Mutex<Option<CachedChoice>>,
}

/// The strict loopback Ollama root (`http://127.0.0.1:11434`) of `local`, or why not.
///
/// `allow_non_loopback` is ignored on purpose: embeddings carry the text of every memory.
pub fn embedder_root(local: &LocalProviderConfig) -> RouterResult<Url> {
    if local.backend != LocalBackendKind::Ollama {
        return Err(RouterError::InvalidLocalEndpoint {
            reason: "local embeddings need the Ollama backend".to_owned(),
        });
    }
    let mut url = validate_local_endpoint(&local.base_url, false)?;
    let path = url.path().trim_end_matches('/');
    let root = path.strip_suffix("/v1").unwrap_or(path).to_owned();
    url.set_path(&root);
    Ok(url)
}

fn endpoint(root: &Url, path: &str) -> String {
    format!("{}{path}", root.as_str().trim_end_matches('/'))
}

/// The installed embedding model to use: `configured` if installed, otherwise the first family
/// of [`PREFERRED_EMBEDDING_MODELS`] that is installed. Cloud tags are never chosen.
#[must_use]
pub fn choose_embedding_model(installed: &[LocalModelInfo], configured: Option<&str>) -> Option<String> {
    let usable = |name: &str| validate_local_model_tag(name).is_ok();
    if let Some(wanted) = configured.map(str::trim).filter(|m| usable(m)) {
        if is_local_model_installed(installed, wanted) {
            // The exact installed name, so the stored model tag is stable (`x` is `x:latest`).
            let tagged = if wanted.contains(':') { wanted.to_owned() } else { format!("{wanted}:latest") };
            return installed
                .iter()
                .find(|info| {
                    info.name == wanted
                        || info.name == tagged
                        || format!("{}:latest", info.name) == tagged
                })
                .map(|info| info.name.clone());
        }
    }
    PREFERRED_EMBEDDING_MODELS.iter().find_map(|family| {
        installed
            .iter()
            .map(|info| info.name.as_str())
            .filter(|name| usable(name))
            .find(|name| name.split(':').next() == Some(*family))
            .map(str::to_owned)
    })
}

impl LocalEmbedder {
    /// `configured`: an embedding model the user named, if any.
    pub fn new(configured: Option<String>) -> RouterResult<Self> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(MEMORY_EMBED_TIMEOUT)
            .build()
            .map_err(|err| {
                RouterError::Http(format!(
                    "failed to build local embedding client: {}",
                    err.without_url()
                ))
            })?;
        Ok(Self {
            client,
            configured: configured.filter(|m| !m.trim().is_empty()),
            cache: Mutex::new(None),
        })
    }

    /// The local embedding model in use for `local`, if any. Asks `/api/tags` at most once per
    /// [`EMBED_MODEL_CACHE_TTL`] per endpoint; an unreachable server counts as "none".
    pub async fn model(&self, local: &LocalProviderConfig) -> Option<String> {
        let root = embedder_root(local).ok()?;
        let key = root.as_str().to_owned();
        if let Some(cached) = self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .filter(|c| c.base_url == key && c.at.elapsed() < EMBED_MODEL_CACHE_TTL)
        {
            return cached.model.clone();
        }
        // Ask exactly the validated root, never the configured URL as typed.
        let strict = LocalProviderConfig {
            backend: LocalBackendKind::Ollama,
            base_url: key.clone(),
            allow_non_loopback: false,
            ..local.clone()
        };
        let model = match list_local_models(&self.client, &strict).await {
            Ok(installed) => choose_embedding_model(&installed, self.configured.as_deref()),
            Err(_) => None,
        };
        *self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(CachedChoice {
            base_url: key,
            at: Instant::now(),
            model: model.clone(),
        });
        model
    }

    /// Forgets the cached model choice, e.g. after the local endpoint or its models changed.
    pub fn forget_model(&self) {
        *self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Embeds `text` with the local embedding model, within `deadline`. `None` if there is no
    /// usable local model, the endpoint is not loopback Ollama, or anything at all goes wrong.
    pub async fn embed(
        &self,
        local: &LocalProviderConfig,
        text: &str,
        deadline: Duration,
    ) -> Option<QueryEmbedding> {
        self.try_embed(local, text, deadline).await.ok()
    }

    /// [`Self::embed`], saying why it failed (Issue #100): a background pass stops at once when the
    /// server is gone ([`EmbedFailure::Unreachable`], [`EmbedFailure::Unavailable`]) but only counts
    /// a failure against the record's own budget when that one input failed
    /// ([`EmbedFailure::Failed`]).
    pub async fn try_embed(
        &self,
        local: &LocalProviderConfig,
        text: &str,
        deadline: Duration,
    ) -> Result<QueryEmbedding, EmbedFailure> {
        if text.trim().is_empty() {
            return Err(EmbedFailure::Unavailable);
        }
        let started = Instant::now();
        let root = embedder_root(local).map_err(|_| EmbedFailure::Unavailable)?;
        let model = tokio::time::timeout(deadline, self.model(local))
            .await
            .map_err(|_| EmbedFailure::Unreachable)?
            .ok_or(EmbedFailure::Unavailable)?;
        let remaining = deadline
            .checked_sub(started.elapsed())
            .ok_or(EmbedFailure::Failed)?;
        let input: Zeroizing<String> = Zeroizing::new(text.chars().take(MAX_EMBED_INPUT_CHARS).collect());
        // Issue #53 (`ADR-031`): `num_gpu: 0` runs the embedding model on the CPU, so loading it
        // never evicts the resident GPU chat model or thrashes its KV cache on an 8-12 GB card.
        let body = Zeroizing::new(
            serde_json::to_vec(&json!({
                "model": model,
                "input": input.as_str(),
                "truncate": true,
                "options": { "num_gpu": EMBED_NUM_GPU },
            }))
            .map_err(|_| EmbedFailure::Failed)?,
        );
        let request = self
            .client
            .post(endpoint(&root, "/api/embed"))
            .timeout(remaining)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_vec());
        let outcome = tokio::time::timeout(remaining, async {
            let response = match request.send().await {
                Ok(response) => response,
                // Nothing listening (or refused): the server is gone, not this input.
                Err(err) if err.is_connect() => return Err(EmbedFailure::Unreachable),
                Err(_) => return Err(EmbedFailure::Failed),
            };
            // A redirect is not followed and so ends up here as a failure as well.
            if !response.status().is_success() {
                tracing::debug!(status = %response.status(), "local embedding request refused");
                return Err(EmbedFailure::Failed);
            }
            let raw = read_bounded(response).await.ok_or(EmbedFailure::Failed)?;
            parse_embedding(&raw).ok_or(EmbedFailure::Failed)
        })
        .await;
        let vector = outcome.map_err(|_| EmbedFailure::Failed)??;
        Ok(QueryEmbedding::new(model, vector))
    }
}

/// Why [`LocalEmbedder::try_embed`] gave no vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmbedFailure {
    /// Nothing to do: empty text, not loopback Ollama, or no local embedding model.
    Unavailable,
    /// The server could not be reached (connection refused, or its model list timed out).
    Unreachable,
    /// This one request failed: refused, timed out, malformed or oversized answer.
    Failed,
}

async fn read_bounded(mut response: reqwest::Response) -> Option<Zeroizing<Vec<u8>>> {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_EMBED_BODY_BYTES as u64)
    {
        return None;
    }
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > MAX_EMBED_BODY_BYTES {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}

/// The first vector of an `/api/embed` answer (`{"embeddings": [[...]]}`), if it is non-empty,
/// at most [`MAX_EMBED_DIMS`] long and entirely finite.
///
/// The raw answer is zeroized by the caller; the transient `serde_json` tree is not.
fn parse_embedding(raw: &[u8]) -> Option<Vec<f32>> {
    let parsed: Value = serde_json::from_slice(raw).ok()?;
    let values = parsed.get("embeddings")?.get(0)?.as_array()?;
    if values.is_empty() || values.len() > MAX_EMBED_DIMS {
        return None;
    }
    let mut out = Vec::with_capacity(values.len());
    for value in values {
        #[allow(clippy::cast_possible_truncation)]
        let v = value.as_f64()? as f32;
        if !v.is_finite() {
            out.zeroize();
            return None;
        }
        out.push(v);
    }
    Some(out)
}

#[cfg(test)]
#[path = "embed_tests.rs"]
mod tests;
