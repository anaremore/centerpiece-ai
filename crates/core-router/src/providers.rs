use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use bytes::Bytes;
use core_types::{ChatRole, CloudCleared, EffectiveEffort, EffortSupport};
use eventsource_stream::Eventsource;
use futures_util::stream::{self, Stream, StreamExt};
use reqwest::header::{HeaderValue, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::OwnedSemaphorePermit;

use crate::attachments::{
    content_with_images, ollama_images, wipe_image_urls, wipe_ollama_images, AttachedImage,
};
use crate::config::{
    validate_cloud_endpoint, validate_local_endpoint, validate_local_model_tag,
    CloudProviderConfig, CloudProviderKind, LocalBackendKind, LocalProviderConfig, ResponseFormat,
};
use crate::cooldown::{retry_after_from_headers, CooldownHint, CooldownKind};
use crate::effort::{
    claude_effort_level, claude_model_takes_effort, local_reasoning_effort, ollama_think,
    openai_cloud_reasoning_effort,
};
use crate::error::{RouterError, RouterResult};
use crate::ledger::{parse_rate_limit_headers, RateLimitBook};
use crate::prompt::{PreparedRequest, ToolChoice};

/// Hard per-line byte cap for incoming SSE streams (`1 MiB`) to prevent OOM from
/// a misbehaving or malicious server sending an unbounded newline-free chunk.
pub const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Token and KV-cache telemetry emitted by local (`llama-server` / Ollama) or cloud providers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageMetrics {
    /// Every input token, cached ones included (Anthropic's `input_tokens` plus its cache reads
    /// and writes).
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    /// Cached prefix tokens reused: `llama-server` `timings.cache_n`, OpenAI
    /// `usage.prompt_tokens_details.cached_tokens` or Anthropic `cache_read_input_tokens`.
    pub cache_n: Option<u64>,
    /// `llama-server` `timings.prompt_n` (newly evaluated prompt tokens).
    pub prompt_n: Option<u64>,
    /// Issue #74: Ollama native `prompt_eval_duration`, in milliseconds: the time spent reading the
    /// prompt. Ollama reports no cached-token count (`prompt_eval_count` counts the whole prompt,
    /// cached tokens included, measured on 0.17.1), so this is its KV-cache reuse signal: the
    /// same 90-token prompt took 269 ms cold and 12 ms when its prefix was cached.
    #[serde(default)]
    pub prompt_eval_ms: Option<u64>,
    /// Issue #74: Ollama native `eval_duration`, in milliseconds: the time spent generating.
    #[serde(default)]
    pub eval_ms: Option<u64>,
    /// Issue #74: Ollama native `load_duration`, in milliseconds: the time spent loading the model.
    #[serde(default)]
    pub load_ms: Option<u64>,
}

/// Incremental tool-call delta streamed by a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallDelta {
    pub index: usize,
    pub id: Option<String>,
    pub name: Option<String>,
    pub arguments_delta: Option<String>,
}

/// A failover dispatcher moved the turn to another backend before anything was shown. Consumed by
/// `RoutedStream`, which audits it and records the backend that really answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSwitch {
    pub provider_kind: &'static str,
    pub model: String,
    /// The configured profile label.
    pub profile: String,
    /// For a pay-per-token fallback: the estimated cost of the turn, in millionths of a USD, so
    /// that the audit trail (and so the monthly budget) counts it.
    pub est_cost_micro_usd: Option<u64>,
}

/// Issue #63a: the cloud profile whose answer a failover turn kept, set once when it commits (its
/// first visible chunk, or its end). Read by `RoutedStream` for the usage ledger even when the
/// first profile answered and no [`BackendSwitch`] was ever sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedProfile {
    /// The configured profile label (never a path).
    pub label: String,
    pub provider_kind: &'static str,
    pub model: String,
}

/// Where a failover dispatcher records its [`CommittedProfile`].
pub type CommitCell = Arc<OnceLock<CommittedProfile>>;

/// A single event emitted by a streaming LLM provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamChunk {
    TextDelta(String),
    /// What a thinking model writes before its answer (`delta.reasoning` or
    /// `delta.reasoning_content`). Shown as progress, never stored as part of the answer.
    ReasoningDelta(String),
    /// See [`BackendSwitch`]. Never reaches a `RoutedStream` caller.
    BackendSwitched(BackendSwitch),
    ToolCallDelta(ToolCallDelta),
    Usage(UsageMetrics),
    /// Issue #96 (`ADR-058`): a subscription CLI started one of its own server-side web searches
    /// (only ever on a turn the router allowed it for). Carries nothing the search was about.
    /// Never reaches a `RoutedStream` caller: the router shows "Searching the web…" and marks the
    /// reply `UntrustedExternal`.
    WebSearch,
    Done,
}

/// Provider SSE stream that holds an optional local concurrency semaphore permit
/// until the stream completes or is dropped.
pub struct ProviderStream {
    inner: Pin<Box<dyn Stream<Item = RouterResult<StreamChunk>> + Send>>,
    _permit: Option<OwnedSemaphorePermit>,
    committed: Option<CommitCell>,
    initial_paid_cost_micro_usd: Option<u64>,
}

impl ProviderStream {
    /// A stream that has ended, holding nothing (no GPU permit).
    pub(crate) fn ended() -> Self {
        Self::new(Box::pin(stream::empty()), None)
    }

    pub(crate) fn new(
        inner: Pin<Box<dyn Stream<Item = RouterResult<StreamChunk>> + Send>>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            inner,
            _permit: permit,
            committed: None,
            initial_paid_cost_micro_usd: None,
        }
    }

    /// Issue #63a: a stream whose answering profile is recorded in `cell` once it commits.
    #[must_use]
    pub fn with_commit_cell(mut self, cell: CommitCell) -> Self {
        self.committed = Some(cell);
        self
    }

    /// Issue #63a: records the estimated paid-API cost at dispatch time so even a stream dropped
    /// before its first `next_chunk()` reserves and records the paid spend.
    #[must_use]
    pub fn with_initial_paid_cost(mut self, cost: Option<u64>) -> Self {
        self.initial_paid_cost_micro_usd = cost;
        self
    }

    #[must_use]
    pub const fn initial_paid_cost_micro_usd(&self) -> Option<u64> {
        self.initial_paid_cost_micro_usd
    }

    /// Issue #74: the stream without any tool call: the dispatcher of a [`ToolChoice::None`]
    /// round drops whatever call the model makes anyway (Ollama's native `/api/chat` has no
    /// `tool_choice`), so nothing a follow-up round proposes is ever run.
    #[must_use]
    pub(crate) fn without_tool_calls(mut self) -> Self {
        let inner = std::mem::replace(&mut self.inner, Box::pin(stream::empty()));
        self.inner = Box::pin(inner.filter(|item| {
            let call = matches!(item, Ok(StreamChunk::ToolCallDelta(_)));
            if call {
                tracing::debug!("dropped a tool call from an answer-only (tool_choice none) round");
            }
            std::future::ready(!call)
        }));
        self
    }

    /// The profile whose answer this stream kept, once known. `None` for a single backend.
    #[must_use]
    pub fn committed_profile(&self) -> Option<&CommittedProfile> {
        self.committed.as_ref().and_then(|cell| cell.get())
    }
}

impl Stream for ProviderStream {
    type Item = RouterResult<StreamChunk>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

/// Byte-stream wrapper placed BEFORE `eventsource_stream::Eventsource` that:
/// 1. Strips a leading UTF-8 BOM (`\xEF\xBB\xBF`), even if split across chunks
///    (prevents `eventsource-stream 0.2.3` slice panic on BOM-prefixed responses).
/// 2. Enforces `MAX_SSE_LINE_BYTES` per line so unbounded chunks cannot OOM the daemon.
/// 3. Strips URLs from `reqwest::Error` via `without_url()`.
struct SanitizedByteStream<S> {
    inner: Pin<Box<S>>,
    bom_buf: Option<Vec<u8>>,
    current_line_bytes: usize,
    max_line_bytes: usize,
    terminated: bool,
}

impl<S> SanitizedByteStream<S> {
    fn new(inner: S, max_line_bytes: usize) -> Self {
        Self {
            inner: Box::pin(inner),
            bom_buf: Some(Vec::with_capacity(3)),
            current_line_bytes: 0,
            max_line_bytes,
            terminated: false,
        }
    }

    fn check_line_cap(&mut self, data: &[u8]) -> Result<(), io::Error> {
        for &b in data {
            if b == b'\n' || b == b'\r' {
                self.current_line_bytes = 0;
            } else {
                self.current_line_bytes += 1;
                if self.current_line_bytes > self.max_line_bytes {
                    self.terminated = true;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "SSE line exceeded maximum allowed size of {} bytes",
                            self.max_line_bytes
                        ),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl<S> Stream for SanitizedByteStream<S>
where
    S: Stream<Item = Result<Bytes, reqwest::Error>> + Send,
{
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.terminated {
            return Poll::Ready(None);
        }

        loop {
            match self.inner.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.terminated = true;
                    // Flush any partial non-BOM prefix buffered before EOF.
                    if let Some(buf) = self.bom_buf.take() {
                        if !buf.is_empty() {
                            if let Err(err) = self.check_line_cap(&buf) {
                                return Poll::Ready(Some(Err(err)));
                            }
                            return Poll::Ready(Some(Ok(Bytes::from(buf))));
                        }
                    }
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Err(err))) => {
                    self.terminated = true;
                    return Poll::Ready(Some(Err(io::Error::other(err.without_url().to_string()))));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }

                    let out = if let Some(mut buf) = self.bom_buf.take() {
                        let mut rest = chunk;
                        loop {
                            let need = 3usize.saturating_sub(buf.len());
                            let take = need.min(rest.len());
                            buf.extend_from_slice(&rest[..take]);
                            rest = rest.slice(take..);

                            if !UTF8_BOM.starts_with(&buf) {
                                // Definitely not a BOM: emit buffered bytes + rest of chunk.
                                buf.extend_from_slice(&rest);
                                break Some(Bytes::from(buf));
                            } else if buf.len() < 3 {
                                // Still matches BOM prefix; wait for more bytes.
                                self.bom_buf = Some(buf);
                                break None;
                            } else {
                                // Exact 3-byte UTF-8 BOM matched and stripped; keep checking
                                // for consecutive/double BOMs.
                                buf.clear();
                                if rest.is_empty() {
                                    self.bom_buf = Some(buf);
                                    break None;
                                }
                            }
                        }
                    } else {
                        Some(chunk)
                    };

                    let Some(out) = out else {
                        continue;
                    };

                    if let Err(err) = self.check_line_cap(&out) {
                        return Poll::Ready(Some(Err(err)));
                    }
                    return Poll::Ready(Some(Ok(out)));
                }
            }
        }
    }
}

/// A started local answer, and whether the model refused the `reasoning_effort` field.
pub struct LocalDispatch {
    pub stream: ProviderStream,
    /// The server answered `400` to a request with `reasoning_effort` and accepted the same request
    /// without it: the model should be treated as [`EffortSupport::None`] from now on.
    pub effort_rejected: bool,
}

/// Dispatches a verified local request: to `llama-server` over OpenAI-compatible SSE
/// (`/v1/chat/completions`), or to Ollama over its native NDJSON `/api/chat` (Issue #74), the only
/// Ollama endpoint that honours `options.num_ctx`, `keep_alive` and `think` and reports
/// `prompt_eval_duration` / `eval_duration`.
///
/// Enforces loopback URL validation and `:cloud` / `-cloud` model tag rejection BEFORE
/// any network call is attempted.
///
/// `support` is the model's reasoning control (Issue #12e): `llama-server` gets `reasoning_effort`
/// only as [`local_reasoning_effort`] allows (left out entirely for `none`), Ollama gets `think` as
/// [`ollama_think`] allows. If the server answers `400` before streaming anything to a request
/// that carried either, the request is sent once more without it and
/// [`LocalDispatch::effort_rejected`] is set.
///
/// A request with [`ToolChoice::None`] (a tool follow-up round, Issue #74) never yields a tool call:
/// any the model makes anyway is dropped here.
pub async fn dispatch_local(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
    request: PreparedRequest,
    permit: OwnedSemaphorePermit,
    support: EffortSupport,
) -> RouterResult<LocalDispatch> {
    dispatch_local_with_images(client, config, request, permit, support, &[]).await
}

/// [`dispatch_local`] with a turn's attached images (Issue #45) for a local multimodal model: base64
/// `image_url` parts of the last user message (`llama-server`), or that message's `images`
/// (Ollama's native `/api/chat`). Only ever called by the router's local path: a [`CloudCleared`]
/// payload has no place for images at all.
///
/// If the server refuses a request that carried images, the error says that the model cannot
/// read images ([`RouterError::LocalVisionUnsupported`]). The image data in the request body is
/// wiped once it was sent.
pub async fn dispatch_local_with_images(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
    request: PreparedRequest,
    permit: OwnedSemaphorePermit,
    support: EffortSupport,
    images: &[AttachedImage],
) -> RouterResult<LocalDispatch> {
    let base_url = validate_local_endpoint(&config.base_url, config.allow_non_loopback)?;
    validate_local_model_tag(&request.model)?;

    let answer_only = request.tool_choice == Some(ToolChoice::None);
    let has_images = !images.is_empty();
    let mut dispatched = match config.backend {
        LocalBackendKind::Ollama => {
            let endpoint = ollama_chat_url(base_url.as_str());
            let think = request
                .effort
                .and_then(|effort| ollama_think(support, effort));
            let mut body = build_ollama_chat_body(&request, config, think, images);
            let result =
                send_ollama(client, config, &endpoint, &request, &mut body, has_images).await;
            wipe_ollama_images(&mut body);
            let (response, effort_rejected) = result?;
            LocalDispatch {
                stream: parse_ollama_ndjson_stream(response, Some(permit)),
                effort_rejected,
            }
        }
        LocalBackendKind::LlamaServer => {
            let endpoint = openai_chat_completions_url(base_url.as_str());
            let mut body = build_openai_request_body(&request);
            if has_images {
                if let (Some(at), Some(messages)) = (
                    last_user_message(&request),
                    body.get_mut("messages").and_then(Value::as_array_mut),
                ) {
                    if let Some(slot) = messages.get_mut(at) {
                        slot["content"] = content_with_images(&request.messages[at], images);
                    }
                }
            }
            let result = send_local(
                client, config, &endpoint, &request, &mut body, support, has_images,
            )
            .await;
            wipe_image_urls(&mut body);
            let (response, effort_rejected) = result?;
            LocalDispatch {
                stream: parse_openai_sse_stream(response, Some(permit)),
                effort_rejected,
            }
        }
    };
    if answer_only {
        dispatched.stream = dispatched.stream.without_tool_calls();
    }
    Ok(dispatched)
}

/// Index of the last user message (Zone 3), where a turn's images go.
fn last_user_message(request: &PreparedRequest) -> Option<usize> {
    request
        .messages
        .iter()
        .rposition(|m| m.role == ChatRole::User)
}

/// Issue #74: Ollama's native chat endpoint for a configured base URL (with or without `/v1`).
fn ollama_chat_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    let root = trimmed.strip_suffix("/v1").unwrap_or(trimmed);
    format!("{root}/api/chat")
}

/// Issue #74: the native Ollama `/api/chat` body of a local request: the same messages and tools
/// as the OpenAI-compatible body, plus what only the native endpoint honours: `keep_alive`,
/// `options.num_ctx` (constant for every request: a change reloads the model),
/// `options.temperature` / `options.num_predict`, `format` (a JSON schema) and `think`. Images go
/// on the last user message as plain base64. `tool_choice` has no native equivalent and is not
/// sent.
pub(crate) fn build_ollama_chat_body(
    request: &PreparedRequest,
    config: &LocalProviderConfig,
    think: Option<Value>,
    images: &[AttachedImage],
) -> Value {
    let mut messages: Vec<Value> = request
        .messages
        .iter()
        .map(|m| {
            json!({
                "role": m.role.as_str(),
                "content": m.content,
            })
        })
        .collect();
    if !images.is_empty() {
        if let Some(slot) = last_user_message(request).and_then(|at| messages.get_mut(at)) {
            slot["images"] = ollama_images(images);
        }
    }

    let mut options = serde_json::Map::new();
    options.insert("num_ctx".to_owned(), Value::from(config.ollama_num_ctx));
    if let Some(temp) = request.temperature {
        options.insert("temperature".to_owned(), json!(temp));
    }
    if let Some(max_tokens) = request.max_tokens {
        options.insert("num_predict".to_owned(), json!(max_tokens));
    }

    let mut map = serde_json::Map::new();
    map.insert("model".to_owned(), Value::String(request.model.clone()));
    map.insert("messages".to_owned(), Value::Array(messages));
    map.insert("stream".to_owned(), Value::Bool(true));
    map.insert(
        "keep_alive".to_owned(),
        Value::String(config.ollama_keep_alive.clone()),
    );
    map.insert("options".to_owned(), Value::Object(options));
    if !request.tools.is_empty() {
        map.insert("tools".to_owned(), openai_tools(request));
    }
    if let ResponseFormat::JsonSchema { schema, .. } = &request.response_format {
        map.insert("format".to_owned(), schema.clone());
    }
    if let Some(think) = think {
        map.insert("think".to_owned(), think);
    }
    Value::Object(map)
}

/// Issue #74: sends a native Ollama request, once more without `think` if the server refuses it
/// (a model without thinking refuses `think: true`, a toggle model a level). Returns the
/// successful response and whether `think` was refused.
async fn send_ollama(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
    endpoint: &str,
    request: &PreparedRequest,
    body: &mut Value,
    has_images: bool,
) -> RouterResult<(reqwest::Response, bool)> {
    let send = |body: &Value| {
        let pending = client.post(endpoint).json(body).send();
        async move { pending.await.map_err(local_send_error) }
    };
    let mut response = send(body).await?;
    let mut effort_rejected = false;
    if response.status() == reqwest::StatusCode::BAD_REQUEST && body.get("think").is_some() {
        if let Some(obj) = body.as_object_mut() {
            obj.remove("think");
        }
        response = send(body).await?;
        effort_rejected = response.status().is_success();
        if effort_rejected {
            tracing::info!(
                model = %request.model,
                "local model refused think; sending without it from now on"
            );
        }
    }
    if !response.status().is_success() {
        return Err(local_failure(
            response.status(),
            config,
            request,
            has_images,
        ));
    }
    Ok((response, effort_rejected))
}

/// Sends an OpenAI-compatible local request (`llama-server`), once more without `reasoning_effort`
/// if the server refuses it. Returns the successful response and whether the effort was refused.
async fn send_local(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
    endpoint: &str,
    request: &PreparedRequest,
    body: &mut Value,
    support: EffortSupport,
    has_images: bool,
) -> RouterResult<(reqwest::Response, bool)> {
    let caps = config.backend.capabilities();
    let wire_effort = request
        .effort
        .and_then(|effort| local_reasoning_effort(support, effort));
    if let Some(obj) = body.as_object_mut() {
        if caps.supports_cache_prompt {
            obj.insert("cache_prompt".to_owned(), Value::Bool(true));
        }
        if caps.supports_slot_pinning {
            obj.insert(
                "id_slot".to_owned(),
                Value::from(request.priority.llama_slot_id()),
            );
        }
        if let Some(level) = wire_effort {
            obj.insert("reasoning_effort".to_owned(), Value::from(level));
        }
        // Issue #48: only with tools to choose from; `required` without tools is refused.
        if let Some(choice) = request.tool_choice.filter(|_| !request.tools.is_empty()) {
            obj.insert("tool_choice".to_owned(), Value::from(choice.as_str()));
        }
    }

    let send = |body: &Value| {
        let pending = client.post(endpoint).json(body).send();
        async move {
            pending.await.map_err(local_send_error)
        }
    };
    let mut response = send(body).await?;
    let mut effort_rejected = false;
    if response.status() == reqwest::StatusCode::BAD_REQUEST && wire_effort.is_some() {
        if let Some(obj) = body.as_object_mut() {
            obj.remove("reasoning_effort");
        }
        response = send(body).await?;
        effort_rejected = response.status().is_success();
        if effort_rejected {
            tracing::info!(
                model = %request.model,
                "local model refused reasoning_effort; sending without it from now on"
            );
        }
    }
    // Issue #63a: a server that does not know `stream_options` refuses it before streaming: once
    // more without it (the turn then has no reported usage, only estimates). Only when its answer
    // names the field, so any other `400` fails as before, without a second request.
    if response.status() == reqwest::StatusCode::BAD_REQUEST && body.get("stream_options").is_some()
    {
        let status = response.status();
        if !refuses_stream_options(response).await {
            return Err(local_failure(status, config, request, has_images));
        }
        strip_stream_options(body);
        response = send(body).await?;
    }

    if !response.status().is_success() {
        return Err(local_failure(response.status(), config, request, has_images));
    }

    Ok((response, effort_rejected))
}

/// The error of a local request that got no answer at all. Issue #66: a connection that was
/// refused or could not be opened in time (the server is not running) is
/// [`RouterError::LocalServerUnreachable`], in plain English; anything else keeps the transport's
/// failure class, without its URL.
fn local_send_error(err: reqwest::Error) -> RouterError {
    if err.is_connect() {
        return RouterError::LocalServerUnreachable;
    }
    RouterError::Http(format!("local request failed: {}", err.without_url()))
}

/// The error of a local request the server refused with `status`.
fn local_failure(
    status: reqwest::StatusCode,
    config: &LocalProviderConfig,
    request: &PreparedRequest,
    has_images: bool,
) -> RouterError {
    // Ollama answers 404 for a model that is not installed. The body is not read: the model
    // name is the only detail worth giving, and it is ours.
    if status == reqwest::StatusCode::NOT_FOUND && config.backend == LocalBackendKind::Ollama {
        return RouterError::LocalModelNotFound {
            model: request.model.clone(),
        };
    }
    // A text-only model refuses image parts (Ollama: "does not support images"). The body is
    // not read for this (only searched for `stream_options`, `refuses_stream_options`): it can
    // quote the prompt.
    if has_images {
        return RouterError::LocalVisionUnsupported {
            model: request.model.clone(),
        };
    }
    RouterError::Http(format!("local provider returned HTTP {status}"))
}

/// Dispatches a cloud request to the configured cloud provider.
///
/// **Compile-Time Privacy Gate:** Accepts ONLY `CloudCleared<PreparedRequest>`, making it
/// impossible to pass a `TaintedContext<PreparedRequest>` or raw `PreparedRequest` directly.
pub async fn dispatch_cloud(
    client: &reqwest::Client,
    config: &CloudProviderConfig,
    cleared: CloudCleared<PreparedRequest>,
) -> RouterResult<ProviderStream> {
    dispatch_cloud_observed(client, config, cleared, None).await
}

/// [`dispatch_cloud`] that also keeps the response's official rate-limit headers in `limits`
/// (Issue #63a), whether the request succeeded or was refused.
pub(crate) async fn dispatch_cloud_observed(
    client: &reqwest::Client,
    config: &CloudProviderConfig,
    cleared: CloudCleared<PreparedRequest>,
    limits: Option<&RateLimitBook>,
) -> RouterResult<ProviderStream> {
    match config.kind {
        CloudProviderKind::OpenAiCompatible => {
            send_cloud_openai(client, config, cleared, limits).await
        }
        CloudProviderKind::Anthropic => send_cloud_anthropic(client, config, cleared, limits).await,
    }
}

/// The provider kind a cloud config is recorded under (rate limits, audit).
pub(crate) const fn cloud_provider_kind(kind: CloudProviderKind) -> &'static str {
    match kind {
        CloudProviderKind::OpenAiCompatible => "open_ai_compatible",
        CloudProviderKind::Anthropic => "anthropic",
    }
}

/// Keeps the response's documented rate-limit headers, if there is a book to keep them in.
fn observe_limits(
    limits: Option<&RateLimitBook>,
    kind: CloudProviderKind,
    response: &reqwest::Response,
) {
    if let Some(book) = limits {
        if let Some(snapshot) = parse_rate_limit_headers(
            cloud_provider_kind(kind),
            response.headers(),
            chrono::Utc::now(),
        ) {
            book.record(snapshot);
        }
    }
}

/// Removes `stream_options` from a request body. Whether there was one.
fn strip_stream_options(body: &mut Value) -> bool {
    body.as_object_mut()
        .is_some_and(|obj| obj.remove("stream_options").is_some())
}

/// Most bytes of a `400` answer read to see whether it refuses `stream_options`.
const MAX_REFUSAL_PEEK_BYTES: usize = 4096;

/// Issue #63a: whether a `400` answer names `stream_options` (an endpoint that does not know
/// `include_usage`). Reads at most [`MAX_REFUSAL_PEEK_BYTES`], only looks for that word, and wipes
/// what it read: the answer is never logged, kept or shown, since it can quote the prompt.
async fn refuses_stream_options(mut response: reqwest::Response) -> bool {
    const NEEDLE: &[u8] = b"stream_options";
    let mut seen = zeroize::Zeroizing::new(Vec::with_capacity(MAX_REFUSAL_PEEK_BYTES));
    while seen.len() < MAX_REFUSAL_PEEK_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let take = chunk.len().min(MAX_REFUSAL_PEEK_BYTES - seen.len());
                seen.extend_from_slice(&chunk[..take]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    seen.windows(NEEDLE.len())
        .any(|window| window.eq_ignore_ascii_case(NEEDLE))
}

/// Dispatches a `CloudCleared<PreparedRequest>` to an OpenAI-compatible cloud endpoint
/// (OpenAI, Gemini OpenAI-compat, etc.) via direct SSE streaming.
///
/// Passing an uncleared `TaintedContext<PreparedRequest>` or raw `PreparedRequest` fails to compile:
///
/// ```compile_fail
/// use core_router::{
///     dispatch_cloud_openai, CloudProviderConfig, CloudProviderKind, PreparedRequest,
/// };
/// use core_types::{DomainTag, TaintedContext, TrustTaint};
///
/// async fn cannot_send_tainted(
///     client: &reqwest::Client,
///     cfg: &CloudProviderConfig,
///     tainted: TaintedContext<PreparedRequest>,
/// ) {
///     let _ = dispatch_cloud_openai(client, cfg, tainted).await;
/// }
/// ```
pub async fn dispatch_cloud_openai(
    client: &reqwest::Client,
    config: &CloudProviderConfig,
    cleared: CloudCleared<PreparedRequest>,
) -> RouterResult<ProviderStream> {
    send_cloud_openai(client, config, cleared, None).await
}

async fn send_cloud_openai(
    client: &reqwest::Client,
    config: &CloudProviderConfig,
    mut cleared: CloudCleared<PreparedRequest>,
    limits: Option<&RateLimitBook>,
) -> RouterResult<ProviderStream> {
    let base_url = validate_cloud_endpoint(&config.base_url)?;
    // The router has done this already; other callers of this public sink may not have.
    let _ = cleared.scrub_hard_pii();
    let mut request = cleared.into_inner();
    // The configured model is authoritative: a failover turn was prepared for another backend.
    request.model.clone_from(&config.model);
    let endpoint = openai_chat_completions_url(base_url.as_str());
    let mut body = build_openai_request_body(&request);
    let wire_effort = request.effort.and_then(openai_cloud_reasoning_effort);
    if let (Some(level), Some(obj)) = (wire_effort, body.as_object_mut()) {
        obj.insert("reasoning_effort".to_owned(), Value::from(level));
    }

    let mut auth_val = HeaderValue::from_str(&format!("Bearer {}", config.api_key.as_str()))
        .map_err(|_| RouterError::Http("invalid cloud API key header characters".to_owned()))?;
    auth_val.set_sensitive(true);

    let send = |body: &Value| {
        let pending = client
            .post(&endpoint)
            .header(AUTHORIZATION, auth_val.clone())
            .json(body)
            .send();
        async move {
            pending.await.map_err(|err| {
                RouterError::Http(format!("cloud OpenAI request failed: {}", err.without_url()))
            })
        }
    };
    let mut response = send(&body).await?;
    // A model without reasoning control refuses the field before streaming: once more without it.
    if response.status() == reqwest::StatusCode::BAD_REQUEST && wire_effort.is_some() {
        if let Some(obj) = body.as_object_mut() {
            obj.remove("reasoning_effort");
        }
        response = send(&body).await?;
    }
    // Issue #63a: likewise for `stream_options.include_usage` on an endpoint whose refusal names
    // it. Any other `400` fails as before.
    if response.status() == reqwest::StatusCode::BAD_REQUEST && body.get("stream_options").is_some()
    {
        observe_limits(limits, config.kind, &response);
        let status = response.status();
        if !refuses_stream_options(response).await {
            return Err(RouterError::Http(format!(
                "cloud OpenAI provider returned HTTP {status}"
            )));
        }
        strip_stream_options(&mut body);
        response = send(&body).await?;
    }
    observe_limits(limits, config.kind, &response);

    if !response.status().is_success() {
        if let Some(limited) = rate_limited(&response) {
            return Err(limited);
        }
        let status = response.status();
        return Err(RouterError::Http(format!(
            "cloud OpenAI provider returned HTTP {status}"
        )));
    }

    Ok(parse_openai_sse_stream(response, None))
}

/// Dispatches a `CloudCleared<PreparedRequest>` to the Anthropic Messages API (`/v1/messages`)
/// via direct SSE streaming.
pub async fn dispatch_cloud_anthropic(
    client: &reqwest::Client,
    config: &CloudProviderConfig,
    cleared: CloudCleared<PreparedRequest>,
) -> RouterResult<ProviderStream> {
    send_cloud_anthropic(client, config, cleared, None).await
}

async fn send_cloud_anthropic(
    client: &reqwest::Client,
    config: &CloudProviderConfig,
    mut cleared: CloudCleared<PreparedRequest>,
    limits: Option<&RateLimitBook>,
) -> RouterResult<ProviderStream> {
    let base_url = validate_cloud_endpoint(&config.base_url)?;
    // The router has done this already; other callers of this public sink may not have.
    let _ = cleared.scrub_hard_pii();
    let mut request = cleared.into_inner();
    // The configured model is authoritative: a failover turn was prepared for another backend.
    request.model.clone_from(&config.model);
    let endpoint = anthropic_messages_url(base_url.as_str());
    let body = build_anthropic_request_body(&request);
    let with_effort = anthropic_effort_applies(&request);

    let mut api_key_val = HeaderValue::from_str(config.api_key.as_str())
        .map_err(|_| RouterError::Http("invalid Anthropic API key header characters".to_owned()))?;
    api_key_val.set_sensitive(true);

    let send = |body: &Value| {
        let pending = client
            .post(&endpoint)
            .header("x-api-key", api_key_val.clone())
            .header("anthropic-version", "2023-06-01")
            .json(body)
            .send();
        async move {
            pending.await.map_err(|err| {
                RouterError::Http(format!(
                    "cloud Anthropic request failed: {}",
                    err.without_url()
                ))
            })
        }
    };
    let mut response = send(&body).await?;
    // A model without effort or adaptive thinking refuses them before streaming: once more as
    // before Issue #12e.
    if response.status() == reqwest::StatusCode::BAD_REQUEST && with_effort {
        request.effort = None;
        response = send(&build_anthropic_request_body(&request)).await?;
    }
    observe_limits(limits, config.kind, &response);

    if !response.status().is_success() {
        if let Some(limited) = rate_limited(&response) {
            return Err(limited);
        }
        let status = response.status();
        return Err(RouterError::Http(format!(
            "cloud Anthropic provider returned HTTP {status}"
        )));
    }

    Ok(parse_anthropic_sse_stream(response))
}

/// `429 Too Many Requests` and `529 Overloaded` become [`RouterError::CloudRateLimited`], with the
/// `Retry-After` time as structure. The body is never read.
fn rate_limited(response: &reqwest::Response) -> Option<RouterError> {
    let status = response.status().as_u16();
    if status != 429 && status != 529 {
        return None;
    }
    let reset_at = retry_after_from_headers(response.headers(), chrono::Utc::now());
    Some(RouterError::CloudRateLimited {
        status,
        hint: CooldownHint {
            kind: CooldownKind::RateLimited,
            reset_at,
        },
    })
}

fn openai_chat_completions_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/v1") {
        format!("{trimmed}/chat/completions")
    } else {
        format!("{trimmed}/v1/chat/completions")
    }
}

fn anthropic_messages_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/v1") {
        format!("{trimmed}/messages")
    } else {
        format!("{trimmed}/v1/messages")
    }
}

pub(crate) fn build_openai_request_body(request: &PreparedRequest) -> Value {
    let messages: Vec<Value> = request
        .messages
        .iter()
        .map(|m| {
            json!({
                "role": m.role.as_str(),
                "content": m.content,
            })
        })
        .collect();

    let mut map = serde_json::Map::new();
    map.insert("model".to_owned(), Value::String(request.model.clone()));
    map.insert("messages".to_owned(), Value::Array(messages));
    map.insert("stream".to_owned(), Value::Bool(true));
    // Issue #63a: the final chunk reports the turn's token usage. Removed and the request sent once
    // more if a server refuses it (see `strip_stream_options`).
    map.insert(
        "stream_options".to_owned(),
        json!({ "include_usage": true }),
    );

    if !request.tools.is_empty() {
        map.insert("tools".to_owned(), openai_tools(request));
    }

    if let ResponseFormat::JsonSchema { name, schema } = &request.response_format {
        map.insert(
            "response_format".to_owned(),
            json!({
                "type": "json_schema",
                "json_schema": {
                    "name": name,
                    "strict": true,
                    "schema": schema,
                }
            }),
        );
    }

    if let Some(temp) = request.temperature {
        map.insert("temperature".to_owned(), json!(temp));
    }
    if let Some(max_tokens) = request.max_tokens {
        map.insert("max_tokens".to_owned(), json!(max_tokens));
    }

    Value::Object(map)
}

/// The OpenAI-style `tools` array (`{"type": "function", "function": {...}}`), which Ollama's native
/// `/api/chat` takes as well.
fn openai_tools(request: &PreparedRequest) -> Value {
    Value::Array(
        request
            .tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    }
                })
            })
            .collect(),
    )
}

pub(crate) fn build_anthropic_request_body(request: &PreparedRequest) -> Value {
    let mut messages: Vec<Value> = request
        .messages
        .iter()
        .filter(|m| m.role != ChatRole::System)
        .map(|m| {
            let role = match m.role {
                ChatRole::Assistant => "assistant",
                ChatRole::User | ChatRole::Tool | ChatRole::System => "user",
            };
            json!({
                "role": role,
                "content": m.content,
            })
        })
        .collect();

    // Multi-turn Zone 2 prompt-cache breakpoint: when a thread has prior turns (`len >= 3`),
    // mark the last Zone 2 history message with `cache_control: { "type": "ephemeral" }` so
    // Anthropic reuses the entire Zone 1 + Zone 2 conversation prefix across turns.
    if messages.len() >= 3 {
        let penult_idx = messages.len() - 2;
        if let Some(text) = messages[penult_idx]
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
        {
            messages[penult_idx]["content"] = json!([{
                "type": "text",
                "text": text,
                "cache_control": { "type": "ephemeral" },
            }]);
        }
    }

    let mut map = serde_json::Map::new();
    map.insert("model".to_owned(), Value::String(request.model.clone()));
    map.insert(
        "max_tokens".to_owned(),
        Value::from(request.max_tokens.unwrap_or(4096)),
    );
    map.insert("stream".to_owned(), Value::Bool(true));
    // Issue #96 (`ADR-058`): Zone 1 is the stable prefix of every turn, so it is marked as a
    // prompt-cache breakpoint; `cache_read_input_tokens` (read in `parse_anthropic_sse_payload`)
    // then reports the reuse. An empty text block is refused by the API, so an empty system
    // prompt stays a plain (empty) string.
    let system = if request.system_prompt.is_empty() {
        Value::String(String::new())
    } else {
        json!([{
            "type": "text",
            "text": request.system_prompt,
            "cache_control": { "type": "ephemeral" },
        }])
    };
    map.insert("system".to_owned(), system);
    map.insert("messages".to_owned(), Value::Array(messages));

    if !request.tools.is_empty() {
        let tools: Vec<Value> = request
            .tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.parameters,
                })
            })
            .collect();
        map.insert("tools".to_owned(), Value::Array(tools));
    }

    // `output_config` carries both the structured format and the effort; neither replaces the other.
    let mut output_config = serde_json::Map::new();
    if let ResponseFormat::JsonSchema { schema, .. } = &request.response_format {
        output_config.insert(
            "format".to_owned(),
            json!({
                "type": "json_schema",
                "schema": schema,
            }),
        );
    }
    let claude_level = request
        .effort
        .and_then(|eff| claude_effort_level(Some(&request.model), eff));
    if let (Some(effort), Some(level)) = (request.effort, claude_level) {
        output_config.insert("effort".to_owned(), Value::from(level));
        if matches!(effort, EffectiveEffort::Medium | EffectiveEffort::High) {
            map.insert("thinking".to_owned(), json!({ "type": "adaptive" }));
        }
    }
    if !output_config.is_empty() {
        map.insert("output_config".to_owned(), Value::Object(output_config));
    }

    // Models that support effort/thinking refuse sampling parameters even when effort is omitted.
    let drop_temp = request.effort.is_some() && claude_model_takes_effort(Some(&request.model));
    if let Some(temp) = request.temperature.filter(|_| !drop_temp) {
        map.insert("temperature".to_owned(), json!(temp));
    }

    Value::Object(map)
}

/// Whether the Anthropic request carries an effort (false for Haiku, and for Opus at Off/Low).
fn anthropic_effort_applies(request: &PreparedRequest) -> bool {
    request
        .effort
        .and_then(|eff| claude_effort_level(Some(&request.model), eff))
        .is_some()
}

fn parse_openai_sse_stream(
    response: reqwest::Response,
    permit: Option<OwnedSemaphorePermit>,
) -> ProviderStream {
    let sanitized = SanitizedByteStream::new(response.bytes_stream(), MAX_SSE_LINE_BYTES);
    let sse = sanitized.eventsource();
    let chunk_stream = sse.flat_map(|event_res| {
        let items: Vec<RouterResult<StreamChunk>> = match event_res {
            Err(err) => vec![Err(RouterError::ProviderStream(format!(
                "SSE transport error: {err}"
            )))],
            Ok(ev) => {
                let data = ev.data.trim();
                if data.is_empty() {
                    Vec::new()
                } else if data == "[DONE]" {
                    vec![Ok(StreamChunk::Done)]
                } else {
                    parse_openai_sse_payload(data)
                }
            }
        };
        stream::iter(items)
    });

    ProviderStream::new(Box::pin(chunk_stream), permit)
}

fn parse_openai_sse_payload(data: &str) -> Vec<RouterResult<StreamChunk>> {
    let val: Value = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(err) => {
            return vec![Err(RouterError::ProviderStream(format!(
                "invalid OpenAI SSE JSON chunk: {err}"
            )))];
        }
    };

    if let Some(err_val) = val.get("error").filter(|e| !e.is_null()) {
        let msg = err_val
            .get("message")
            .and_then(Value::as_str)
            .or_else(|| err_val.as_str())
            .unwrap_or("upstream OpenAI-compatible stream error");
        return vec![Err(RouterError::ProviderStream(msg.to_owned()))];
    }

    let mut out = Vec::new();

    if let Some(choices) = val.get("choices").and_then(Value::as_array) {
        if let Some(choice) = choices.first() {
            if let Some(delta) = choice.get("delta") {
                // Ollama uses `reasoning`, llama-server and vLLM `reasoning_content`.
                let reasoning = ["reasoning", "reasoning_content"]
                    .into_iter()
                    .find_map(|key| delta.get(key).and_then(Value::as_str))
                    .filter(|text| !text.is_empty());
                if let Some(text) = reasoning {
                    out.push(Ok(StreamChunk::ReasoningDelta(text.to_owned())));
                }
                if let Some(text) = delta.get("content").and_then(Value::as_str) {
                    if !text.is_empty() {
                        out.push(Ok(StreamChunk::TextDelta(text.to_owned())));
                    }
                }
                if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                    for tc in tool_calls {
                        let index = tc
                            .get("index")
                            .and_then(Value::as_u64)
                            .unwrap_or(0) as usize;
                        let id = tc.get("id").and_then(Value::as_str).map(str::to_owned);
                        let func = tc.get("function");
                        let name = func
                            .and_then(|f| f.get("name"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let arguments_delta = func
                            .and_then(|f| f.get("arguments"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        out.push(Ok(StreamChunk::ToolCallDelta(ToolCallDelta {
                            index,
                            id,
                            name,
                            arguments_delta,
                        })));
                    }
                }
            }
        }
    }

    // Parse usage and llama-server KV-cache telemetry (`timings.cache_n` / `timings.prompt_n`).
    // With `include_usage`, every chunk but the last carries `"usage": null`.
    let usage_obj = val.get("usage").filter(|usage| usage.is_object());
    let timings_obj = val.get("timings").filter(|timings| timings.is_object());
    if usage_obj.is_some() || timings_obj.is_some() || val.get("prompt_eval_count").is_some() {
        let metrics = UsageMetrics {
            prompt_tokens: usage_obj
                .and_then(|u| u.get("prompt_tokens"))
                .and_then(Value::as_u64)
                .or_else(|| val.get("prompt_eval_count").and_then(Value::as_u64)),
            completion_tokens: usage_obj
                .and_then(|u| u.get("completion_tokens"))
                .and_then(Value::as_u64)
                .or_else(|| val.get("eval_count").and_then(Value::as_u64)),
            cache_n: timings_obj
                .and_then(|t| t.get("cache_n"))
                .and_then(Value::as_u64)
                .or_else(|| {
                    usage_obj
                        .and_then(|u| u.get("prompt_tokens_details"))
                        .and_then(|d| d.get("cached_tokens"))
                        .and_then(Value::as_u64)
                }),
            prompt_n: timings_obj
                .and_then(|t| t.get("prompt_n"))
                .and_then(Value::as_u64),
            ..UsageMetrics::default()
        };
        tracing::debug!(
            prompt_tokens = ?metrics.prompt_tokens,
            completion_tokens = ?metrics.completion_tokens,
            cache_n = ?metrics.cache_n,
            prompt_n = ?metrics.prompt_n,
            "model usage/cache telemetry"
        );
        out.push(Ok(StreamChunk::Usage(metrics)));
    }

    out
}

/// Issue #74: splits a sanitized byte stream (BOM stripped, lines capped at
/// [`MAX_SSE_LINE_BYTES`]) into newline-terminated lines; a last line without a newline counts too.
/// Ends after the first transport error.
fn ndjson_lines<S>(bytes: S) -> impl Stream<Item = Result<Vec<u8>, io::Error>> + Send
where
    S: Stream<Item = Result<Bytes, io::Error>> + Send + 'static,
{
    stream::unfold(
        (Box::pin(bytes), Vec::new(), false),
        |(mut bytes, mut buf, mut done)| async move {
            loop {
                if let Some(at) = buf.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=at).collect();
                    return Some((Ok(line), (bytes, buf, done)));
                }
                if done {
                    if buf.is_empty() {
                        return None;
                    }
                    let line = std::mem::take(&mut buf);
                    return Some((Ok(line), (bytes, buf, done)));
                }
                match bytes.next().await {
                    Some(Ok(chunk)) => buf.extend_from_slice(&chunk),
                    Some(Err(err)) => {
                        buf.clear();
                        return Some((Err(err), (bytes, buf, true)));
                    }
                    None => done = true,
                }
            }
        },
    )
}

/// What a native Ollama stream has said so far.
#[derive(Debug, Default)]
struct OllamaStreamState {
    /// Index of the next tool call: Ollama sends each call whole, in one line.
    next_tool_index: usize,
    /// The `done: true` line arrived; anything after it is ignored.
    finished: bool,
}

/// Issue #74: a native Ollama `/api/chat` NDJSON stream as [`StreamChunk`]s.
fn parse_ollama_ndjson_stream(
    response: reqwest::Response,
    permit: Option<OwnedSemaphorePermit>,
) -> ProviderStream {
    let sanitized = SanitizedByteStream::new(response.bytes_stream(), MAX_SSE_LINE_BYTES);
    ProviderStream::new(Box::pin(ollama_chunks(sanitized)), permit)
}

fn ollama_chunks<S>(bytes: S) -> impl Stream<Item = RouterResult<StreamChunk>> + Send
where
    S: Stream<Item = Result<Bytes, io::Error>> + Send + 'static,
{
    ndjson_lines(bytes)
        .scan(OllamaStreamState::default(), |state, line| {
            let items = match line {
                Err(err) => vec![Err(RouterError::ProviderStream(format!(
                    "Ollama stream transport error: {err}"
                )))],
                Ok(line) => parse_ollama_chat_line(&line, state),
            };
            std::future::ready(Some(stream::iter(items)))
        })
        .flatten()
}

/// Whole milliseconds of an Ollama duration in nanoseconds.
fn ollama_ms(value: Option<&Value>) -> Option<u64> {
    value.and_then(Value::as_u64).map(|ns| ns / 1_000_000)
}

/// Issue #74: one line of a native Ollama `/api/chat` stream: `message.thinking` (reasoning),
/// `message.content` (answer), `message.tool_calls` (each call whole, its `arguments` an object),
/// and on the last line (`done: true`) the counts and durations, then [`StreamChunk::Done`].
fn parse_ollama_chat_line(
    line: &[u8],
    state: &mut OllamaStreamState,
) -> Vec<RouterResult<StreamChunk>> {
    let line = line.trim_ascii();
    if line.is_empty() || state.finished {
        return Vec::new();
    }
    let val: Value = match serde_json::from_slice(line) {
        Ok(v) => v,
        Err(err) => {
            return vec![Err(RouterError::ProviderStream(format!(
                "invalid Ollama NDJSON chunk: {err}"
            )))];
        }
    };
    if let Some(err_val) = val.get("error").filter(|e| !e.is_null()) {
        let msg = err_val
            .as_str()
            .or_else(|| err_val.get("message").and_then(Value::as_str))
            .unwrap_or("upstream Ollama stream error");
        state.finished = true;
        return vec![Err(RouterError::ProviderStream(
            msg.chars().take(300).collect(),
        ))];
    }

    let mut out = Vec::new();
    if let Some(message) = val.get("message") {
        if let Some(text) = message
            .get("thinking")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
        {
            out.push(Ok(StreamChunk::ReasoningDelta(text.to_owned())));
        }
        if let Some(text) = message
            .get("content")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
        {
            out.push(Ok(StreamChunk::TextDelta(text.to_owned())));
        }
        for call in message
            .get("tool_calls")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let function = call.get("function");
            let arguments = function
                .and_then(|f| f.get("arguments"))
                .map(|args| match args {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                });
            out.push(Ok(StreamChunk::ToolCallDelta(ToolCallDelta {
                index: state.next_tool_index,
                id: call.get("id").and_then(Value::as_str).map(str::to_owned),
                name: function
                    .and_then(|f| f.get("name"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                arguments_delta: arguments,
            })));
            state.next_tool_index += 1;
        }
    }

    if val.get("done").and_then(Value::as_bool) == Some(true) {
        state.finished = true;
        let metrics = UsageMetrics {
            // The whole prompt, cached tokens included (measured on Ollama 0.17.1).
            prompt_tokens: val.get("prompt_eval_count").and_then(Value::as_u64),
            completion_tokens: val.get("eval_count").and_then(Value::as_u64),
            cache_n: None,
            prompt_n: None,
            prompt_eval_ms: ollama_ms(val.get("prompt_eval_duration")),
            eval_ms: ollama_ms(val.get("eval_duration")),
            load_ms: ollama_ms(val.get("load_duration")),
        };
        tracing::debug!(
            prompt_tokens = ?metrics.prompt_tokens,
            completion_tokens = ?metrics.completion_tokens,
            prompt_eval_ms = ?metrics.prompt_eval_ms,
            eval_ms = ?metrics.eval_ms,
            load_ms = ?metrics.load_ms,
            "Ollama usage/timing telemetry"
        );
        out.push(Ok(StreamChunk::Usage(metrics)));
        out.push(Ok(StreamChunk::Done));
    }
    out
}

fn parse_anthropic_sse_stream(response: reqwest::Response) -> ProviderStream {
    let sanitized = SanitizedByteStream::new(response.bytes_stream(), MAX_SSE_LINE_BYTES);
    let sse = sanitized.eventsource();
    let chunk_stream = sse.flat_map(|event_res| {
        let items: Vec<RouterResult<StreamChunk>> = match event_res {
            Err(err) => vec![Err(RouterError::ProviderStream(format!(
                "Anthropic SSE transport error: {err}"
            )))],
            Ok(ev) => {
                let data = ev.data.trim();
                if data.is_empty() {
                    Vec::new()
                } else {
                    parse_anthropic_sse_payload(ev.event.as_str(), data)
                }
            }
        };
        stream::iter(items)
    });

    ProviderStream::new(Box::pin(chunk_stream), None)
}

fn parse_anthropic_sse_payload(event_name: &str, data: &str) -> Vec<RouterResult<StreamChunk>> {
    let val: Value = match serde_json::from_str(data) {
        Ok(v) => v,
        Err(err) => {
            return vec![Err(RouterError::ProviderStream(format!(
                "invalid Anthropic SSE JSON chunk: {err}"
            )))];
        }
    };

    let kind = if !event_name.is_empty() && event_name != "message" {
        event_name
    } else {
        val.get("type").and_then(Value::as_str).unwrap_or("")
    };

    match kind {
        "content_block_delta" => {
            let Some(delta) = val.get("delta") else {
                return Vec::new();
            };
            let delta_type = delta.get("type").and_then(Value::as_str).unwrap_or("");
            match delta_type {
                "text_delta" => {
                    if let Some(text) = delta.get("text").and_then(Value::as_str) {
                        if !text.is_empty() {
                            return vec![Ok(StreamChunk::TextDelta(text.to_owned()))];
                        }
                    }
                    Vec::new()
                }
                "thinking_delta" => {
                    // Progress only, like `ReasoningDelta` everywhere else. Empty when the API
                    // omits the thinking text (its default on current models).
                    match delta.get("thinking").and_then(Value::as_str) {
                        Some(text) if !text.is_empty() => {
                            vec![Ok(StreamChunk::ReasoningDelta(text.to_owned()))]
                        }
                        _ => Vec::new(),
                    }
                }
                "input_json_delta" => {
                    let index = val.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                    let partial = delta
                        .get("partial_json")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    vec![Ok(StreamChunk::ToolCallDelta(ToolCallDelta {
                        index,
                        id: None,
                        name: None,
                        arguments_delta: partial,
                    }))]
                }
                _ => Vec::new(),
            }
        }
        "content_block_start" => {
            if let Some(block) = val.get("content_block") {
                if block.get("type").and_then(Value::as_str) == Some("tool_use") {
                    let index = val.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                    return vec![Ok(StreamChunk::ToolCallDelta(ToolCallDelta {
                        index,
                        id: block.get("id").and_then(Value::as_str).map(str::to_owned),
                        name: block.get("name").and_then(Value::as_str).map(str::to_owned),
                        arguments_delta: None,
                    }))];
                }
            }
            Vec::new()
        }
        "message_start" => {
            let usage = val.get("message").and_then(|m| m.get("usage"));
            let field = |name: &str| usage.and_then(|u| u.get(name)).and_then(Value::as_u64);
            let input_tokens = field("input_tokens");
            let cache_read = field("cache_read_input_tokens");
            let cache_write = field("cache_creation_input_tokens");
            if input_tokens.is_some() {
                // `input_tokens` leaves out the cached prefix: the turn's whole prompt is all three.
                vec![Ok(StreamChunk::Usage(UsageMetrics {
                    prompt_tokens: input_tokens.map(|tokens| {
                        tokens
                            .saturating_add(cache_read.unwrap_or(0))
                            .saturating_add(cache_write.unwrap_or(0))
                    }),
                    completion_tokens: None,
                    cache_n: cache_read,
                    prompt_n: None,
                    ..UsageMetrics::default()
                }))]
            } else {
                Vec::new()
            }
        }
        "message_delta" => {
            let output_tokens = val
                .get("usage")
                .and_then(|u| u.get("output_tokens"))
                .and_then(Value::as_u64);
            if output_tokens.is_some() {
                vec![Ok(StreamChunk::Usage(UsageMetrics {
                    prompt_tokens: None,
                    completion_tokens: output_tokens,
                    cache_n: None,
                    prompt_n: None,
                    ..UsageMetrics::default()
                }))]
            } else {
                Vec::new()
            }
        }
        "message_stop" => vec![Ok(StreamChunk::Done)],
        "error" => {
            let msg = val
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("unknown Anthropic stream error");
            vec![Err(RouterError::ProviderStream(msg.to_owned()))]
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunks(data: &str) -> Vec<StreamChunk> {
        parse_openai_sse_payload(data)
            .into_iter()
            .map(|item| item.expect("chunk"))
            .collect()
    }

    #[test]
    fn reasoning_is_kept_apart_from_the_answer() {
        for key in ["reasoning", "reasoning_content"] {
            let data = json!({"choices": [{"delta": {key: "Let me think", "content": ""}}]});
            assert_eq!(
                chunks(&data.to_string()),
                [StreamChunk::ReasoningDelta("Let me think".to_owned())],
                "{key}"
            );
        }
        let both = json!({"choices": [{"delta": {"reasoning": "hmm", "content": "Answer"}}]});
        assert_eq!(
            chunks(&both.to_string()),
            [
                StreamChunk::ReasoningDelta("hmm".to_owned()),
                StreamChunk::TextDelta("Answer".to_owned())
            ]
        );
        let empty = json!({"choices": [{"delta": {"reasoning": "", "reasoning_content": null}}]});
        assert!(chunks(&empty.to_string()).is_empty());
    }

    /// Issue #63a: with `include_usage`, every chunk carries `"usage": null` and only the last one
    /// (with no choices) the counts, cached prefix included.
    #[test]
    fn include_usage_chunks_report_usage_once() {
        let delta = json!({"choices": [{"delta": {"content": "Hi"}}], "usage": null});
        assert_eq!(
            chunks(&delta.to_string()),
            [StreamChunk::TextDelta("Hi".to_owned())],
            "a null usage is no usage"
        );
        let last = json!({
            "choices": [],
            "usage": {
                "prompt_tokens": 1200,
                "completion_tokens": 40,
                "prompt_tokens_details": {"cached_tokens": 1024}
            }
        });
        assert_eq!(
            chunks(&last.to_string()),
            [StreamChunk::Usage(UsageMetrics {
                prompt_tokens: Some(1200),
                completion_tokens: Some(40),
                cache_n: Some(1024),
                prompt_n: None,
                ..UsageMetrics::default()
            })]
        );
    }

    /// Issue #96 (`ADR-058`): the Zone 1 system prompt is sent as one text block marked as an
    /// ephemeral prompt-cache breakpoint, and an empty one stays a plain empty string (the API
    /// refuses an empty text block). Fails without the fix: `system` was a bare string.
    #[test]
    fn anthropic_zone1_system_block_is_cached() {
        let mut request = bare_request("claude-sonnet-5-5");
        request.system_prompt = "Zone 1: who you are.".to_owned();
        let body = build_anthropic_request_body(&request);
        assert_eq!(
            body["system"],
            json!([{
                "type": "text",
                "text": "Zone 1: who you are.",
                "cache_control": { "type": "ephemeral" },
            }])
        );
        let empty = build_anthropic_request_body(&bare_request("claude-sonnet-5-5"));
        assert_eq!(empty["system"], json!(""));
    }

    #[test]
    fn anthropic_zone2_history_breakpoint_is_cached_on_multi_turn() {
        let mut request = bare_request("claude-sonnet-5-5");
        request.messages = vec![
            crate::PromptMessage {
                role: ChatRole::User,
                content: "first question".to_owned(),
            },
            crate::PromptMessage {
                role: ChatRole::Assistant,
                content: "first answer".to_owned(),
            },
            crate::PromptMessage {
                role: ChatRole::User,
                content: "follow-up".to_owned(),
            },
        ];
        let body = build_anthropic_request_body(&request);
        assert_eq!(body["messages"][0]["content"], json!("first question"));
        assert_eq!(
            body["messages"][1]["content"],
            json!([{
                "type": "text",
                "text": "first answer",
                "cache_control": { "type": "ephemeral" },
            }])
        );
        assert_eq!(body["messages"][2]["content"], json!("follow-up"));
    }

    #[test]
    fn anthropic_prompt_tokens_include_the_cached_prefix() {
        let start = json!({"type": "message_start", "message": {"usage": {
            "input_tokens": 20, "cache_read_input_tokens": 1000, "cache_creation_input_tokens": 5
        }}});
        let parsed: Vec<StreamChunk> = parse_anthropic_sse_payload("message_start", &start.to_string())
            .into_iter()
            .map(|item| item.expect("chunk"))
            .collect();
        assert_eq!(
            parsed,
            [StreamChunk::Usage(UsageMetrics {
                prompt_tokens: Some(1025),
                completion_tokens: None,
                cache_n: Some(1000),
                prompt_n: None,
                ..UsageMetrics::default()
            })]
        );
    }

    fn bare_request(model: &str) -> PreparedRequest {
        PreparedRequest {
            model: model.to_owned(),
            system_prompt: String::new(),
            messages: Vec::new(),
            tools: Vec::new(),
            response_format: ResponseFormat::Text,
            temperature: None,
            max_tokens: None,
            priority: crate::config::LocalPriority::Interactive,
            effort: None,
            tool_choice: None,
            allow_web_search: false,
        }
    }

    /// Issue #66: a local server that is not running (nothing listens on its loopback port) is
    /// `LocalServerUnreachable` with fixed wording: no socket, address, port or `reqwest` text.
    /// Fails without the fix (it was `Http("local request failed: error sending request ...")`).
    #[tokio::test]
    async fn a_dead_local_server_is_unreachable_in_plain_english() {
        // A port that was free a moment ago: bound, then released, so the connect is refused.
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.local_addr().expect("addr").port()
        };
        for backend in [LocalBackendKind::Ollama, LocalBackendKind::LlamaServer] {
            let config = LocalProviderConfig {
                backend,
                base_url: format!("http://127.0.0.1:{port}"),
                model: "qwen3:8b".to_owned(),
                ..LocalProviderConfig::default()
            };
            let client = reqwest::Client::builder().no_proxy().build().expect("client");
            let permit = Arc::new(tokio::sync::Semaphore::new(1))
                .acquire_owned()
                .await
                .expect("permit");
            let Err(err) = dispatch_local(
                &client,
                &config,
                bare_request("qwen3:8b"),
                permit,
                EffortSupport::None,
            )
            .await
            else {
                panic!("a dead server cannot answer");
            };
            assert!(matches!(err, RouterError::LocalServerUnreachable), "{backend:?}: {err:?}");
            let text = err.to_string();
            assert!(text.contains("Settings → Models & Voice"), "{text}");
            for leak in ["127.0.0.1", &port.to_string(), "tcp", "error sending request", "os error"] {
                assert!(!text.to_lowercase().contains(leak), "{leak} in {text}");
            }
        }
    }

    /// A server that answers, even with a refusal, is reachable: its status decides the error.
    #[tokio::test]
    async fn a_live_server_that_refuses_is_not_unreachable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 64 * 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let config = LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: format!("http://127.0.0.1:{port}"),
            ..LocalProviderConfig::default()
        };
        let client = reqwest::Client::builder().no_proxy().build().expect("client");
        let permit = Arc::new(tokio::sync::Semaphore::new(1))
            .acquire_owned()
            .await
            .expect("permit");
        let Err(err) =
            dispatch_local(&client, &config, bare_request("m"), permit, EffortSupport::None).await
        else {
            panic!("a 500 is a failure");
        };
        assert!(matches!(err, RouterError::Http(_)), "{err:?}");
    }

    #[test]
    fn openai_bodies_ask_for_usage_and_can_drop_it() {
        let request = PreparedRequest {
            model: "m".to_owned(),
            system_prompt: String::new(),
            messages: Vec::new(),
            tools: Vec::new(),
            response_format: ResponseFormat::Text,
            temperature: None,
            max_tokens: None,
            priority: crate::config::LocalPriority::Interactive,
            effort: None,
            tool_choice: None,
            allow_web_search: false,
        };
        let mut body = build_openai_request_body(&request);
        assert_eq!(body["stream_options"], json!({ "include_usage": true }));
        assert!(strip_stream_options(&mut body));
        assert!(body.get("stream_options").is_none());
        assert!(!strip_stream_options(&mut body), "only once");
    }
}
