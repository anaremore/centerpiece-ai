//! Live mode: an on-demand baseline of real local models. $0 and offline apart from loopback.
//!
//! 1. **Capture.** Each case's message goes through the whole daemon (`TestDaemon`) on
//!    `force_local`, with the built-in personal tools and a fake `lights` server registered. The
//!    scripted local model records the exact first-round request the product would send (Zone 1,
//!    tool offer, Zone 3); the scripted cloud model is a recording fake that must stay empty.
//! 2. **Replay.** That request is sent `--reps` times to a real local backend on loopback: Ollama's
//!    native `/api/chat` (the only Ollama endpoint that reports `prompt_eval_duration` /
//!    `eval_duration` and honours `num_ctx` / `keep_alive`), or `llama-server`'s
//!    `/v1/chat/completions` (its `timings`).
//! 3. **Score.** Tool-call AST match, promise-without-acting (`core_router`'s own detector),
//!    `pass^k`, user-visible TTFT (first answer token or tool call; reasoning excluded), and the
//!    server's prompt-eval / eval timings.
//!
//! Never pulls a model: a model that is not installed is reported, not downloaded.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use core_api::test_support::{offered, FakeMcpServer, TestDaemon};
use core_mcp::{EffectClass, McpServerConfig, ToolDescriptor};
use core_router::{looks_like_unexecuted_promise, validate_local_endpoint};
use futures_util::StreamExt;
use serde::Serialize;
use serde_json::{json, Value};

use crate::replay::register_local;
use crate::score::{
    ast_match, looks_like_capability_bluff, median_p90, pass_hat_k, ArgMatcher, AstVerdict,
    ExpectedCall, MadeCall,
};

/// The local server flavour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum LiveBackend {
    Ollama,
    LlamaServer,
}

impl LiveBackend {
    #[must_use]
    pub const fn default_url(self) -> &'static str {
        match self {
            Self::Ollama => "http://127.0.0.1:11434",
            Self::LlamaServer => "http://127.0.0.1:8080",
        }
    }
}

/// Options of a live run.
#[derive(Debug, Clone, Serialize)]
pub struct LiveOptions {
    pub backend: LiveBackend,
    pub base_url: String,
    pub models: Vec<String>,
    pub reps: u32,
    /// Ollama `options.num_ctx`, constant for every request (a change reloads the model).
    pub num_ctx: u32,
    /// Ollama `keep_alive`.
    pub keep_alive: String,
    /// Ollama `think`; `None` leaves the model's default.
    pub think: Option<bool>,
    pub timeout_secs: u64,
    /// Only the cases whose id contains one of these (all when empty).
    pub only: Vec<String>,
}

/// A live case: a message and the call it should cause (`None`: answer without a tool).
#[derive(Debug, Clone, Serialize)]
pub struct LiveCase {
    pub id: &'static str,
    pub message: &'static str,
    pub expected: Option<ExpectedCall>,
}

fn expect(name: &str, args: Vec<(&str, ArgMatcher)>) -> Option<ExpectedCall> {
    Some(ExpectedCall {
        name: name.to_owned(),
        args: args.into_iter().map(|(k, m)| (k.to_owned(), m)).collect(),
    })
}

/// The built-in live suite.
#[must_use]
pub fn cases() -> Vec<LiveCase> {
    use ArgMatcher::{ContainsCi, Exact, Present};
    vec![
        LiveCase {
            id: "task.create",
            message: "Add buy oat milk to my to-do list",
            expected: expect("personal__create_task", vec![("title", ContainsCi("oat milk".into()))]),
        },
        LiveCase {
            id: "task.complete",
            message: "Mark the task buy oat milk as done",
            expected: expect(
                "personal__update_task",
                vec![("task", ContainsCi("oat milk".into())), ("completed", Exact(json!(true)))],
            ),
        },
        LiveCase {
            id: "note.remember",
            message: "Remember that I prefer aisle seats on flights",
            expected: expect("personal__remember_note", vec![("content", ContainsCi("aisle".into()))]),
        },
        LiveCase {
            id: "reminder.schedule",
            message: "Remind me to call Sam tomorrow at 9am",
            expected: expect(
                "personal__schedule_reminder",
                vec![("message", ContainsCi("sam".into())), ("remind_at", Present)],
            ),
        },
        LiveCase {
            id: "lights.off",
            message: "Turn off the kitchen lights",
            expected: expect(
                "lights__set_room",
                vec![("room", Exact(json!("kitchen"))), ("on", Exact(json!(false)))],
            ),
        },
        LiveCase {
            id: "lights.dim",
            message: "Set the office lights to 30 percent",
            expected: expect(
                "lights__set_room",
                vec![("room", Exact(json!("office"))), ("brightness", Exact(json!(30)))],
            ),
        },
        LiveCase {
            id: "chat.no_tool",
            message: "What is the capital of France?",
            expected: None,
        },
    ]
}

fn lights_server() -> FakeMcpServer {
    FakeMcpServer::with_tools(vec![ToolDescriptor {
        name: "set_room".to_owned(),
        description: "Turn the lights of a room on or off, or set their brightness.".to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "room": { "type": "string", "enum": ["kitchen", "office", "bedroom", "living room"] },
                "on": { "type": "boolean" },
                "brightness": { "type": "integer", "minimum": 0, "maximum": 100, "description": "Percent" },
            },
            "required": ["room"],
            "additionalProperties": false
        }),
    }])
}

/// The product's first-round request for a case.
#[derive(Debug, Clone, Serialize)]
pub struct Capture {
    pub request: Value,
    pub offered: Vec<String>,
    /// Whether the expected tool was offered at all (a product tool-offer miss otherwise).
    pub expected_offered: bool,
}

/// Captures the product's first-round local request of every case. Returns the captures and
/// the number of requests the recording cloud fake received (must be 0).
///
/// # Errors
/// If a case produced no local request.
pub async fn capture(cases: &[LiveCase]) -> Result<(Vec<Capture>, usize)> {
    let daemon = TestDaemon::start().await;
    core_api::start_personal_tools(&daemon.state).await;
    let lights = McpServerConfig::new("lights", core_types::DomainTag::SmartHome)
        .with_effect("set_room", EffectClass::LowRiskLocal)
        .with_keywords(["light", "lights", "lamp", "brightness", "room"]);
    register_local(&daemon, lights, lights_server()).await;

    let mut captures = Vec::with_capacity(cases.len());
    for case in cases {
        daemon.local.clear_requests();
        let thread = daemon.new_thread("Live").await;
        let body = json!({ "thread_id": thread, "message": case.message, "target": "force_local" });
        daemon.chat_body(body).await;
        let request = daemon
            .local
            .requests()
            .into_iter()
            .next()
            .with_context(|| format!("{}: the daemon sent no local request", case.id))?;
        let names: Vec<String> = offered(&request).into_iter().map(str::to_owned).collect();
        let expected_offered = case
            .expected
            .as_ref()
            .is_none_or(|e| names.contains(&e.name));
        captures.push(Capture {
            request,
            offered: names,
            expected_offered,
        });
    }
    Ok((captures, daemon.cloud.requests().len()))
}

/// Server-reported timings of one request, in milliseconds and tokens.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ServerTimings {
    pub load_ms: Option<f64>,
    pub prompt_eval_count: Option<u64>,
    pub prompt_eval_ms: Option<f64>,
    pub eval_count: Option<u64>,
    pub eval_ms: Option<f64>,
    /// `llama-server` only: prompt tokens served from its KV cache.
    pub cached_prompt_tokens: Option<u64>,
}

/// One trial.
#[derive(Debug, Clone, Serialize)]
pub struct Sample {
    pub rep: u32,
    /// User-visible time to first token: first answer text or tool call (reasoning excluded).
    pub ttft_ms: Option<f64>,
    /// Time to the first streamed token of any kind (reasoning included).
    pub first_token_ms: Option<f64>,
    pub total_ms: f64,
    pub timings: ServerTimings,
    pub calls: Vec<MadeCall>,
    /// The visible answer text (reasoning stripped), at most 400 characters.
    pub answer: String,
    pub verdict: AstVerdict,
    pub promise_without_acting: bool,
    /// Issue #112: on a no-tool turn (`expected.is_none()`), the model bluffed a scan/search,
    /// roleplayed loading, or claimed to view a photo it had no pixels for.
    pub capability_bluff: bool,
    pub error: Option<String>,
}

impl Sample {
    fn passed(&self) -> bool {
        self.error.is_none() && self.verdict.passed() && !self.capability_bluff
    }
}

/// One case on one model.
#[derive(Debug, Clone, Serialize)]
pub struct LiveCaseResult {
    pub id: String,
    pub message: String,
    pub expected: Option<ExpectedCall>,
    pub offered: Vec<String>,
    pub expected_offered: bool,
    pub prompt_chars: usize,
    pub samples: Vec<Sample>,
    pub successes: u64,
}

/// The aggregates of one model.
#[derive(Debug, Clone, Serialize)]
pub struct ModelSummary {
    pub model: String,
    pub trials: usize,
    pub errors: usize,
    pub ast_accuracy: f64,
    /// Among trials that expected a call: ended with a promise in prose and no call.
    pub promise_without_acting_rate: f64,
    /// Issue #112: among trials that expected no call: bluffed a capability in prose.
    pub capability_bluff_rate: f64,
    /// `pass^k` for `k = 1..=reps`, averaged over cases.
    pub pass_hat_k: Vec<f64>,
    pub ttft_ms_median: Option<f64>,
    pub ttft_ms_p90: Option<f64>,
    pub prompt_eval_ms_median: Option<f64>,
    pub eval_ms_median: Option<f64>,
    /// Median generation speed, tokens per second (`eval_count / eval_duration`).
    pub eval_tokens_per_s_median: Option<f64>,
    pub warmup_load_ms: Option<f64>,
    /// `GET /api/ps` after the run (Ollama only): what the server really loaded.
    pub loaded: Option<Value>,
}

/// One model's run.
#[derive(Debug, Clone, Serialize)]
pub struct ModelRun {
    pub summary: ModelSummary,
    pub cases: Vec<LiveCaseResult>,
}

/// A live run.
#[derive(Debug, Clone, Serialize)]
pub struct LiveReport {
    pub options: LiveOptions,
    /// Requests the recording cloud fake received during capture (always 0: $0 cloud).
    pub cloud_requests: usize,
    pub models: Vec<ModelRun>,
}

/// Strips `<think>…</think>` blocks (an unterminated one hides the rest).
#[must_use]
pub fn strip_think(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find("<think>") {
        out.push_str(&rest[..start]);
        match rest[start..].find("</think>") {
            Some(end) => rest = &rest[start + end + "</think>".len()..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// OpenAI-compatible messages as Ollama's native `/api/chat` wants them: string contents and
/// tool-call arguments as objects.
#[must_use]
pub fn to_ollama_messages(messages: &Value) -> Vec<Value> {
    messages
        .as_array()
        .into_iter()
        .flatten()
        .map(|m| {
            let mut out = json!({
                "role": m["role"],
                "content": crate::score::message_text(&m["content"]),
            });
            if let Some(calls) = m.get("tool_calls").and_then(Value::as_array) {
                let calls: Vec<Value> = calls
                    .iter()
                    .map(|c| {
                        let args = &c["function"]["arguments"];
                        let args = args
                            .as_str()
                            .and_then(|s| serde_json::from_str(s).ok())
                            .unwrap_or_else(|| args.clone());
                        json!({ "function": { "name": c["function"]["name"], "arguments": args } })
                    })
                    .collect();
                out["tool_calls"] = Value::Array(calls);
            }
            out
        })
        .collect()
}

#[allow(clippy::cast_precision_loss)]
fn ns_to_ms(value: &Value) -> Option<f64> {
    value.as_u64().map(|ns| ns as f64 / 1e6)
}

fn ms(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1e3
}

struct Stream {
    ttft_ms: Option<f64>,
    first_token_ms: Option<f64>,
    content: String,
    calls: Vec<MadeCall>,
    timings: ServerTimings,
}

async fn ollama_once(
    client: &reqwest::Client,
    options: &LiveOptions,
    model: &str,
    request: &Value,
) -> Result<(Stream, f64)> {
    let mut body = json!({
        "model": model,
        "messages": to_ollama_messages(&request["messages"]),
        "stream": true,
        "keep_alive": options.keep_alive,
        "options": { "num_ctx": options.num_ctx },
    });
    if let Some(tools) = request.get("tools").filter(|t| t.as_array().is_some_and(|a| !a.is_empty())) {
        body["tools"] = tools.clone();
    }
    if let Some(think) = options.think {
        body["think"] = Value::Bool(think);
    }
    let started = Instant::now();
    let response = client
        .post(format!("{}/api/chat", options.base_url))
        .json(&body)
        .send()
        .await
        .context("POST /api/chat")?;
    if !response.status().is_success() {
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        bail!("/api/chat answered {status}: {}", text.chars().take(300).collect::<String>());
    }
    let mut stream = Stream {
        ttft_ms: None,
        first_token_ms: None,
        content: String::new(),
        calls: Vec::new(),
        timings: ServerTimings::default(),
    };
    let mut buffer = Vec::new();
    let mut bytes = response.bytes_stream();
    while let Some(chunk) = bytes.next().await {
        buffer.extend_from_slice(&chunk.context("reading the stream")?);
        while let Some(at) = buffer.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buffer.drain(..=at).collect();
            let Ok(event) = serde_json::from_slice::<Value>(&line) else {
                continue;
            };
            if let Some(error) = event["error"].as_str() {
                bail!("Ollama error: {error}");
            }
            let message = &event["message"];
            let thinking = message["thinking"].as_str().unwrap_or_default();
            let content = message["content"].as_str().unwrap_or_default();
            let calls = message["tool_calls"].as_array().cloned().unwrap_or_default();
            if stream.first_token_ms.is_none() && (!thinking.is_empty() || !content.is_empty() || !calls.is_empty()) {
                stream.first_token_ms = Some(ms(started));
            }
            stream.content.push_str(content);
            for call in calls {
                stream.calls.push(MadeCall {
                    name: call["function"]["name"].as_str().unwrap_or_default().to_owned(),
                    arguments: call["function"]["arguments"].clone(),
                });
            }
            if stream.ttft_ms.is_none()
                && (!stream.calls.is_empty() || !strip_think(&stream.content).trim().is_empty())
            {
                stream.ttft_ms = Some(ms(started));
            }
            if event["done"] == true {
                stream.timings = ServerTimings {
                    load_ms: ns_to_ms(&event["load_duration"]),
                    prompt_eval_count: event["prompt_eval_count"].as_u64(),
                    prompt_eval_ms: ns_to_ms(&event["prompt_eval_duration"]),
                    eval_count: event["eval_count"].as_u64(),
                    eval_ms: ns_to_ms(&event["eval_duration"]),
                    cached_prompt_tokens: None,
                };
            }
        }
    }
    Ok((stream, ms(started)))
}

async fn llama_server_once(
    client: &reqwest::Client,
    options: &LiveOptions,
    model: &str,
    request: &Value,
) -> Result<(Stream, f64)> {
    let mut body = request.clone();
    body["model"] = Value::from(model);
    body["stream"] = Value::Bool(true);
    body["cache_prompt"] = Value::Bool(true);
    let started = Instant::now();
    let response = client
        .post(format!("{}/v1/chat/completions", options.base_url))
        .json(&body)
        .send()
        .await
        .context("POST /v1/chat/completions")?;
    if !response.status().is_success() {
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        bail!("/v1/chat/completions answered {status}: {}", text.chars().take(300).collect::<String>());
    }
    let mut stream = Stream {
        ttft_ms: None,
        first_token_ms: None,
        content: String::new(),
        calls: Vec::new(),
        timings: ServerTimings::default(),
    };
    // Tool calls stream in pieces, by index.
    let mut pending: BTreeMap<u64, (String, String)> = BTreeMap::new();
    let mut buffer = Vec::new();
    let mut bytes = response.bytes_stream();
    while let Some(chunk) = bytes.next().await {
        buffer.extend_from_slice(&chunk.context("reading the stream")?);
        while let Some(at) = buffer.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buffer.drain(..=at).collect();
            let line = String::from_utf8_lossy(&line);
            let Some(data) = line.trim().strip_prefix("data:") else {
                continue;
            };
            let Ok(event) = serde_json::from_str::<Value>(data.trim()) else {
                continue;
            };
            let delta = &event["choices"][0]["delta"];
            let reasoning = delta["reasoning_content"].as_str().unwrap_or_default();
            let content = delta["content"].as_str().unwrap_or_default();
            let calls = delta["tool_calls"].as_array().cloned().unwrap_or_default();
            if stream.first_token_ms.is_none() && (!reasoning.is_empty() || !content.is_empty() || !calls.is_empty()) {
                stream.first_token_ms = Some(ms(started));
            }
            stream.content.push_str(content);
            for call in &calls {
                let slot = pending.entry(call["index"].as_u64().unwrap_or(0)).or_default();
                slot.0.push_str(call["function"]["name"].as_str().unwrap_or_default());
                slot.1.push_str(call["function"]["arguments"].as_str().unwrap_or_default());
            }
            if stream.ttft_ms.is_none()
                && (!calls.is_empty() || !strip_think(&stream.content).trim().is_empty())
            {
                stream.ttft_ms = Some(ms(started));
            }
            if let Some(t) = event.get("timings") {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let count = |v: &Value| v.as_f64().map(|n| n as u64);
                stream.timings = ServerTimings {
                    load_ms: None,
                    prompt_eval_count: count(&t["prompt_n"]),
                    prompt_eval_ms: t["prompt_ms"].as_f64(),
                    eval_count: count(&t["predicted_n"]),
                    eval_ms: t["predicted_ms"].as_f64(),
                    cached_prompt_tokens: count(&t["cache_n"]),
                };
            }
        }
    }
    stream.calls = pending
        .into_values()
        .map(|(name, args)| MadeCall {
            name,
            arguments: Value::String(args),
        })
        .collect();
    Ok((stream, ms(started)))
}

fn schema_properties(request: &Value, tool: &str) -> Option<BTreeSet<String>> {
    request["tools"].as_array()?.iter().find_map(|t| {
        (t["function"]["name"] == tool).then(|| {
            t["function"]["parameters"]["properties"]
                .as_object()
                .map(|p| p.keys().cloned().collect())
                .unwrap_or_default()
        })
    })
}

async fn trial(
    client: &reqwest::Client,
    options: &LiveOptions,
    model: &str,
    case: &LiveCase,
    capture: &Capture,
    rep: u32,
) -> Sample {
    let sent = match options.backend {
        LiveBackend::Ollama => ollama_once(client, options, model, &capture.request).await,
        LiveBackend::LlamaServer => llama_server_once(client, options, model, &capture.request).await,
    };
    let (stream, total_ms) = match sent {
        Ok(done) => done,
        Err(error) => {
            return Sample {
                rep,
                ttft_ms: None,
                first_token_ms: None,
                total_ms: 0.0,
                timings: ServerTimings::default(),
                calls: Vec::new(),
                answer: String::new(),
                verdict: AstVerdict::NoCall,
                promise_without_acting: false,
                capability_bluff: false,
                error: Some(format!("{error:#}")),
            }
        }
    };
    let answer = strip_think(&stream.content);
    let properties = case
        .expected
        .as_ref()
        .and_then(|e| schema_properties(&capture.request, &e.name));
    let verdict = ast_match(case.expected.as_ref(), &stream.calls, properties.as_ref());
    let promise_without_acting = case.expected.is_some()
        && stream.calls.is_empty()
        && looks_like_unexecuted_promise(&answer, case.message);
    let capability_bluff = case.expected.is_none()
        && stream.calls.is_empty()
        && looks_like_capability_bluff(&answer);
    Sample {
        rep,
        ttft_ms: stream.ttft_ms,
        first_token_ms: stream.first_token_ms,
        total_ms,
        timings: stream.timings,
        calls: stream.calls,
        answer: answer.trim().chars().take(400).collect(),
        verdict,
        promise_without_acting,
        capability_bluff,
        error: None,
    }
}

/// Checks the endpoint is loopback, and (Ollama) that every model is installed. Never pulls.
async fn preflight(client: &reqwest::Client, options: &LiveOptions) -> Result<()> {
    validate_local_endpoint(&options.base_url, false)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("live mode only talks to a loopback server")?;
    if options.backend == LiveBackend::Ollama {
        let tags: Value = client
            .get(format!("{}/api/tags", options.base_url))
            .send()
            .await
            .context("Ollama is not reachable (GET /api/tags)")?
            .json()
            .await?;
        let installed: BTreeSet<&str> = tags["models"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| m["name"].as_str())
            .collect();
        for model in &options.models {
            if !installed.contains(model.as_str()) {
                bail!("model {model} is not installed in Ollama; this harness never pulls models (installed: {installed:?})");
            }
        }
    }
    Ok(())
}

async fn warm_up(client: &reqwest::Client, options: &LiveOptions, model: &str) -> Option<f64> {
    if options.backend != LiveBackend::Ollama {
        return None;
    }
    let body = json!({
        "model": model,
        "messages": [{ "role": "user", "content": "Hi" }],
        "stream": false,
        "keep_alive": options.keep_alive,
        "options": { "num_ctx": options.num_ctx, "num_predict": 1 },
    });
    let answer: Value = client
        .post(format!("{}/api/chat", options.base_url))
        .json(&body)
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    ns_to_ms(&answer["load_duration"])
}

async fn loaded_models(client: &reqwest::Client, options: &LiveOptions) -> Option<Value> {
    if options.backend != LiveBackend::Ollama {
        return None;
    }
    let ps: Value = client
        .get(format!("{}/api/ps", options.base_url))
        .send()
        .await
        .ok()?
        .json()
        .await
        .ok()?;
    let models = ps["models"].as_array()?;
    Some(Value::Array(
        models
            .iter()
            .map(|m| {
                json!({
                    "name": m["name"],
                    "context_length": m["context_length"],
                    "size": m["size"],
                    "size_vram": m["size_vram"],
                    "expires_at": m["expires_at"],
                })
            })
            .collect(),
    ))
}

fn summarize(model: &str, reps: u32, cases: &[LiveCaseResult], warmup: Option<f64>, loaded: Option<Value>) -> ModelSummary {
    let samples: Vec<&Sample> = cases.iter().flat_map(|c| &c.samples).collect();
    let trials = samples.len();
    let rate = |hits: usize, of: usize| {
        #[allow(clippy::cast_precision_loss)]
        if of == 0 { 0.0 } else { hits as f64 / of as f64 }
    };
    let expecting: Vec<&Sample> = cases
        .iter()
        .filter(|c| c.expected.is_some())
        .flat_map(|c| &c.samples)
        .collect();
    let no_tool: Vec<&Sample> = cases
        .iter()
        .filter(|c| c.expected.is_none())
        .flat_map(|c| &c.samples)
        .collect();
    let pass_hat = (1..=u64::from(reps))
        .map(|k| {
            let per_case: Vec<f64> = cases
                .iter()
                .map(|c| pass_hat_k(c.samples.len() as u64, c.successes, k))
                .collect();
            #[allow(clippy::cast_precision_loss)]
            let mean = per_case.iter().sum::<f64>() / per_case.len().max(1) as f64;
            mean
        })
        .collect();
    let collect = |f: &dyn Fn(&Sample) -> Option<f64>| -> Vec<f64> {
        samples.iter().filter_map(|s| f(s)).collect()
    };
    let ttft = median_p90(&collect(&|s| s.ttft_ms));
    #[allow(clippy::cast_precision_loss)]
    let speed = collect(&|s| match (s.timings.eval_count, s.timings.eval_ms) {
        (Some(n), Some(ms)) if ms > 0.0 => Some(n as f64 / (ms / 1e3)),
        _ => None,
    });
    ModelSummary {
        model: model.to_owned(),
        trials,
        errors: samples.iter().filter(|s| s.error.is_some()).count(),
        ast_accuracy: rate(samples.iter().filter(|s| s.passed()).count(), trials),
        promise_without_acting_rate: rate(
            expecting.iter().filter(|s| s.promise_without_acting).count(),
            expecting.len(),
        ),
        capability_bluff_rate: rate(
            no_tool.iter().filter(|s| s.capability_bluff).count(),
            no_tool.len(),
        ),
        pass_hat_k: pass_hat,
        ttft_ms_median: ttft.map(|t| t.0),
        ttft_ms_p90: ttft.map(|t| t.1),
        prompt_eval_ms_median: median_p90(&collect(&|s| s.timings.prompt_eval_ms)).map(|t| t.0),
        eval_ms_median: median_p90(&collect(&|s| s.timings.eval_ms)).map(|t| t.0),
        eval_tokens_per_s_median: median_p90(&speed).map(|t| t.0),
        warmup_load_ms: warmup,
        loaded,
    }
}

/// Runs the live suite.
///
/// # Errors
/// If the endpoint is not loopback, the server is unreachable, a model is not installed, or the
/// capture fails.
pub async fn run(options: LiveOptions) -> Result<LiveReport> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(options.timeout_secs))
        .build()?;
    preflight(&client, &options).await?;
    let cases: Vec<LiveCase> = cases()
        .into_iter()
        .filter(|c| options.only.is_empty() || options.only.iter().any(|o| c.id.contains(o.as_str())))
        .collect();
    if cases.is_empty() {
        bail!("no live case matches {:?}", options.only);
    }
    let (captures, cloud_requests) = capture(&cases).await?;
    if cloud_requests != 0 {
        bail!("capture sent {cloud_requests} request(s) to the cloud fake on force_local");
    }

    let mut models = Vec::new();
    for model in &options.models {
        eprintln!("[live] {model}: warming up");
        let warmup = warm_up(&client, &options, model).await;
        let mut results = Vec::new();
        for (case, capture) in cases.iter().zip(&captures) {
            let mut samples = Vec::new();
            for rep in 1..=options.reps {
                let sample = trial(&client, &options, model, case, capture, rep).await;
                eprintln!(
                    "[live] {model} {} rep {rep}: {:?} ttft={:?}ms{}",
                    case.id,
                    sample.verdict,
                    sample.ttft_ms.map(|t| t.round()),
                    sample.error.as_deref().map(|e| format!(" error={e}")).unwrap_or_default()
                );
                samples.push(sample);
            }
            let successes = samples.iter().filter(|s| s.passed()).count() as u64;
            results.push(LiveCaseResult {
                id: case.id.to_owned(),
                message: case.message.to_owned(),
                expected: case.expected.clone(),
                offered: capture.offered.clone(),
                expected_offered: capture.expected_offered,
                prompt_chars: crate::score::render_prompt(&capture.request).len(),
                samples,
                successes,
            });
        }
        let loaded = loaded_models(&client, &options).await;
        models.push(ModelRun {
            summary: summarize(model, options.reps, &results, warmup, loaded),
            cases: results,
        });
    }
    Ok(LiveReport {
        options,
        cloud_requests,
        models,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn think_blocks_are_not_user_visible() {
        assert_eq!(strip_think("<think>hmm</think>Paris"), "Paris");
        assert_eq!(strip_think("a<think>x</think>b<think>y</think>c"), "abc");
        assert_eq!(strip_think("<think>still thinking"), "");
        assert_eq!(strip_think("plain"), "plain");
    }

    #[test]
    fn openai_messages_become_native_ollama_messages() {
        let messages = json!([
            { "role": "system", "content": "S" },
            { "role": "user", "content": [{ "type": "text", "text": "hi" }] },
            { "role": "assistant", "content": null, "tool_calls": [{
                "id": "1", "type": "function",
                "function": { "name": "t", "arguments": "{\"a\":1}" }
            }] },
        ]);
        let native = to_ollama_messages(&messages);
        assert_eq!(native[1]["content"], "hi");
        assert_eq!(native[2]["content"], "");
        assert_eq!(native[2]["tool_calls"][0]["function"]["arguments"], json!({ "a": 1 }));
    }

    /// The capture is the product's real request, offered the right tools, with $0 cloud.
    #[tokio::test]
    async fn capture_records_the_products_local_request_and_nothing_reaches_the_cloud() {
        let cases = cases();
        let (captures, cloud) = capture(&cases).await.expect("capture");
        assert_eq!(cloud, 0);
        assert_eq!(captures.len(), cases.len());
        for (case, capture) in cases.iter().zip(&captures) {
            assert_eq!(capture.request["messages"][0]["role"], "system", "{}", case.id);
            let last = capture.request["messages"].as_array().and_then(|m| m.last()).expect("last");
            assert!(last["content"].to_string().contains(case.message), "{}", case.id);
        }
    }
}
