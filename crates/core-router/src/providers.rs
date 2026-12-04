use std::pin::Pin;
use std::task::{Context, Poll};

use core_types::{ChatRole, CloudCleared};
use eventsource_stream::Eventsource;
use futures_util::stream::{self, Stream, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::OwnedSemaphorePermit;

use crate::config::{
    validate_local_endpoint, validate_local_model_tag, CloudProviderConfig, CloudProviderKind,
    LocalBackendKind, LocalProviderConfig, ResponseFormat,
};
use crate::error::{RouterError, RouterResult};
use crate::prompt::PreparedRequest;

/// Token and KV-cache telemetry emitted by local (`llama-server` / Ollama) or cloud providers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageMetrics {
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    /// `llama-server` `timings.cache_n` (cached prefix tokens reused).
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

/// A single event emitted by a streaming LLM provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamChunk {
    TextDelta(String),
    ToolCallDelta(ToolCallDelta),
    Usage(UsageMetrics),
    Done,
}

/// Provider SSE stream that holds an optional local concurrency semaphore permit
/// until the stream completes or is dropped.
pub struct ProviderStream {
    inner: Pin<Box<dyn Stream<Item = RouterResult<StreamChunk>> + Send>>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl ProviderStream {
    fn new(
        inner: Pin<Box<dyn Stream<Item = RouterResult<StreamChunk>> + Send>>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            inner,
            _permit: permit,
        }
    }
}

impl Stream for ProviderStream {
    type Item = RouterResult<StreamChunk>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

/// Dispatches a verified local request to `llama-server` or Ollama via OpenAI-compatible SSE.
///
/// Enforces loopback URL validation and `:cloud` / `-cloud` model tag rejection BEFORE
/// any network call is attempted.
pub async fn dispatch_local(
    client: &reqwest::Client,
    config: &LocalProviderConfig,
    request: PreparedRequest,
    permit: OwnedSemaphorePermit,
) -> RouterResult<ProviderStream> {
    let base_url = validate_local_endpoint(&config.base_url, config.allow_non_loopback)?;
    validate_local_model_tag(&request.model)?;

    let endpoint = openai_chat_completions_url(base_url.as_str());
    let mut body = build_openai_request_body(&request);

    let caps = config.backend.capabilities();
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
    }

    let response = client
        .post(&endpoint)
        .json(&body)
        .send()
        .await
        .map_err(|err| RouterError::Http(format!("local request failed: {err}")))?;

    if !response.status().is_success() {
        let status = response.status();
        return Err(RouterError::Http(format!(
            "local provider returned HTTP {status}"
        )));
    }

    Ok(parse_openai_sse_stream(response, Some(permit)))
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
    match config.kind {
        CloudProviderKind::OpenAiCompatible => dispatch_cloud_openai(client, config, cleared).await,
        CloudProviderKind::Anthropic => dispatch_cloud_anthropic(client, config, cleared).await,
    }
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
    let request = cleared.into_inner();
    let endpoint = openai_chat_completions_url(&config.base_url);
    let body = build_openai_request_body(&request);

    let response = client
        .post(&endpoint)
        .bearer_auth(config.api_key.as_str())
        .json(&body)
        .send()
        .await
        .map_err(|err| RouterError::Http(format!("cloud OpenAI request failed: {err}")))?;

    if !response.status().is_success() {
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
    let request = cleared.into_inner();
    let endpoint = anthropic_messages_url(&config.base_url);
    let body = build_anthropic_request_body(&request);

    let response = client
        .post(&endpoint)
        .header("x-api-key", config.api_key.as_str())
        .header("anthropic-version", "2023-06-01")
        .json(&body)
        .send()
        .await
        .map_err(|err| RouterError::Http(format!("cloud Anthropic request failed: {err}")))?;

    if !response.status().is_success() {
        let status = response.status();
        return Err(RouterError::Http(format!(
            "cloud Anthropic provider returned HTTP {status}"
        )));
    }

    Ok(parse_anthropic_sse_stream(response))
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

    if let ResponseFormat::JsonSchema { name, schema } = &request.response_format {
        map.insert(
            "output_config".to_owned(),
            json!({
                "format": {
                    "type": "json_schema",
                    "name": name,
                    "schema": schema,
                }
            }),
        );
    }

    if let Some(temp) = request.temperature {
        map.insert("temperature".to_owned(), json!(temp));
    }

    Value::Object(map)
}

fn parse_openai_sse_stream(
    response: reqwest::Response,
    permit: Option<OwnedSemaphorePermit>,
) -> ProviderStream {
    let sse = response.bytes_stream().eventsource();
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

    let mut out = Vec::new();

    if let Some(choices) = val.get("choices").and_then(Value::as_array) {
        if let Some(choice) = choices.first() {
            if let Some(delta) = choice.get("delta") {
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
    let usage_obj = val.get("usage");
    let timings_obj = val.get("timings");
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
                .and_then(Value::as_u64),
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
    let sse = response.bytes_stream().eventsource();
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
            let input_tokens = val
                .get("message")
                .and_then(|m| m.get("usage"))
                .and_then(|u| u.get("input_tokens"))
                .and_then(Value::as_u64);
            if input_tokens.is_some() {
                vec![Ok(StreamChunk::Usage(UsageMetrics {
                    prompt_tokens: input_tokens,
                    completion_tokens: None,
                    cache_n: None,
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
