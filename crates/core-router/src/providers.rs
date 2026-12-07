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

use crate::config::{
    validate_cloud_endpoint, validate_local_endpoint, validate_local_model_tag,
    CloudProviderConfig, CloudProviderKind, LocalBackendKind, LocalProviderConfig, ResponseFormat,
};
use crate::cooldown::{retry_after_from_headers, CooldownHint, CooldownKind};
use crate::effort::{claude_model_takes_effort, local_reasoning_effort, openai_cloud_reasoning_effort};
use crate::error::{RouterError, RouterResult};
use crate::attachments::{content_with_images, wipe_image_urls, AttachedImage};
use crate::ledger::{parse_rate_limit_headers, RateLimitBook};
use crate::prompt::PreparedRequest;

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

/// Dispatches a verified local request to `llama-server` or Ollama via OpenAI-compatible SSE.
///
/// Enforces loopback URL validation and `:cloud` / `-cloud` model tag rejection BEFORE
/// any network call is attempted.
///
/// `support` is the model's reasoning control (Issue #12e): `reasoning_effort` is sent only as
/// [`local_reasoning_effort`] allows, and left out entirely for `none`. If the server answers `400`
/// before streaming anything to a request that carried it, the request is sent once more without
/// it and [`LocalDispatch::effort_rejected`] is set.
pub async fn dispatch_local(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
    request: PreparedRequest,
    permit: OwnedSemaphorePermit,
    support: EffortSupport,
) -> RouterResult<LocalDispatch> {
    dispatch_local_with_images(client, config, request, permit, support, &[]).await
}

/// [`dispatch_local`] with a turn's attached images (Issue #45) as base64 `image_url` parts of the
/// last user message, for a local multimodal model. Only ever called by the router's local path:
/// a [`CloudCleared`] payload has no place for images at all.
///
/// If the server refuses a request that carried images, the error says that the model cannot
/// read images ([`RouterError::LocalVisionUnsupported`]). The data URIs in the request body are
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

    let endpoint = openai_chat_completions_url(base_url.as_str());
    let mut body = build_openai_request_body(&request);
    if !images.is_empty() {
        let last_user = request
            .messages
            .iter()
            .rposition(|m| m.role == ChatRole::User);
        if let (Some(at), Some(messages)) = (
            last_user,
            body.get_mut("messages").and_then(Value::as_array_mut),
        ) {
            if let Some(slot) = messages.get_mut(at) {
                slot["content"] = content_with_images(&request.messages[at], images);
            }
        }
    }
    let has_images = !images.is_empty();
    let result =
        send_local(client, config, &endpoint, &request, &mut body, support, has_images).await;
    wipe_image_urls(&mut body);
    let (response, effort_rejected) = result?;
    Ok(LocalDispatch {
        stream: parse_openai_sse_stream(response, Some(permit)),
        effort_rejected,
    })
}

/// Sends a local request, once more without `reasoning_effort` if the server refuses it. Returns
/// the successful response and whether the effort was refused.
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
        if config.backend == LocalBackendKind::Ollama {
            obj.insert(
                "keep_alive".to_owned(),
                Value::String(config.ollama_keep_alive.clone()),
            );
            obj.insert(
                "options".to_owned(),
                json!({ "num_ctx": config.ollama_num_ctx }),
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
        let tools: Vec<Value> = request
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
            .collect();
        map.insert("tools".to_owned(), Value::Array(tools));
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

pub(crate) fn build_anthropic_request_body(request: &PreparedRequest) -> Value {
    let messages: Vec<Value> = request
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

    let mut map = serde_json::Map::new();
    map.insert("model".to_owned(), Value::String(request.model.clone()));
    map.insert(
        "max_tokens".to_owned(),
        Value::from(request.max_tokens.unwrap_or(4096)),
    );
    map.insert("stream".to_owned(), Value::Bool(true));
    map.insert(
        "system".to_owned(),
        Value::String(request.system_prompt.clone()),
    );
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
    let effort = request.effort.filter(|_| anthropic_effort_applies(request));
    if let Some(effort) = effort {
        output_config.insert("effort".to_owned(), Value::from(effort.as_level()));
        if matches!(effort, EffectiveEffort::Medium | EffectiveEffort::High) {
            map.insert("thinking".to_owned(), json!({ "type": "adaptive" }));
        }
    }
    if !output_config.is_empty() {
        map.insert("output_config".to_owned(), Value::Object(output_config));
    }

    // Models that take an effort think, and thinking refuses sampling parameters.
    if let Some(temp) = request.temperature.filter(|_| effort.is_none()) {
        map.insert("temperature".to_owned(), json!(temp));
    }

    Value::Object(map)
}

/// Whether the Anthropic request carries an effort: one was resolved and the model is not Haiku.
fn anthropic_effort_applies(request: &PreparedRequest) -> bool {
    request.effort.is_some() && claude_model_takes_effort(Some(&request.model))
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
            })]
        );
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
        };
        let mut body = build_openai_request_body(&request);
        assert_eq!(body["stream_options"], json!({ "include_usage": true }));
        assert!(strip_stream_options(&mut body));
        assert!(body.get("stream_options").is_none());
        assert!(!strip_stream_options(&mut body), "only once");
    }
}
