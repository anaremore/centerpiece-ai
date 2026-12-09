//! Issue #74: Ollama is spoken to over its native `/api/chat` (NDJSON), the only Ollama endpoint
//! that honours `options.num_ctx`, `keep_alive` and `think` and reports its timings; `llama-server`
//! keeps the OpenAI-compatible `/v1/chat/completions`. A tool follow-up round keeps the tool block
//! (KV cache) but never yields a tool call, and states its first round's time.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Duration, FixedOffset, TimeZone, Utc};
use core_router::{
    dispatch_local, dispatch_local_with_images, AttachedImage, Clock, LocalBackendKind,
    LocalPriority, LocalProviderConfig, ModelRouter, PreparedRequest, PromptMessage,
    ResponseFormat, RouteRequest, RouteTarget, RouterConfig, RouterError, StreamChunk, ToolChoice,
    ToolDefinition, UsageMetrics, MAX_PROMPT_TIME_AGE_SECS, TOOL_RESULTS_ANSWER_DIRECTIVE,
    TOOL_USE_GUARDRAIL,
};
use core_store::{SqliteStore, StoreKey, ThreadStore};
use core_types::{ChatRole, ChatThread, DomainTag, EffortSupport, PrivacyPolicy, TrustTaint};
use futures_util::StreamExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;
use zeroize::Zeroizing;

/// A loopback server that records every chat body by path and answers `/api/chat` with NDJSON
/// lines and `/v1/chat/completions` with SSE.
#[derive(Clone, Default)]
struct Server {
    native: Arc<Mutex<Vec<Value>>>,
    openai: Arc<Mutex<Vec<Value>>>,
    hits: Arc<AtomicUsize>,
    ndjson: Arc<String>,
    sse: Arc<String>,
}

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    format!("http://{addr}")
}

fn ndjson(lines: &[Value]) -> String {
    lines.iter().map(|line| format!("{line}\n")).collect()
}

/// A thinking model that calls a tool, then answers, as Ollama 0.17.1 streams it (shapes measured
/// against a live `qwen3:8b`).
fn native_script() -> Vec<Value> {
    vec![
        json!({"model": "qwen3:8b", "message": {"role": "assistant", "content": "", "thinking": "The lamp. "}, "done": false}),
        json!({"model": "qwen3:8b", "message": {"role": "assistant", "content": "", "tool_calls": [
            {"id": "call_gwdrpwk7", "function": {"index": 0, "name": "home__set_light", "arguments": {"on": true, "room": "kitchen"}}}
        ]}, "done": false}),
        json!({"model": "qwen3:8b", "message": {"role": "assistant", "content": "Done"}, "done": false}),
        json!({"model": "qwen3:8b", "message": {"role": "assistant", "content": "."}, "done": false}),
        json!({"model": "qwen3:8b", "message": {"role": "assistant", "content": ""}, "done": true,
            "done_reason": "stop", "total_duration": 739_592_500_u64, "load_duration": 70_430_900_u64,
            "prompt_eval_count": 151, "prompt_eval_duration": 393_058_200_u64,
            "eval_count": 28, "eval_duration": 267_587_400_u64}),
        // Nothing after `done` counts.
        json!({"message": {"role": "assistant", "content": "ignored"}, "done": false}),
    ]
}

fn openai_script() -> String {
    let mut sse = String::new();
    for delta in [
        json!({"tool_calls": [{"index": 0, "id": "c1", "function": {"name": "home__set_light", "arguments": "{\"on\":true}"}}]}),
        json!({"content": "Done."}),
    ] {
        sse.push_str(&format!(
            "data: {}\n\n",
            json!({"choices": [{"delta": delta}]})
        ));
    }
    sse.push_str("data: [DONE]\n\n");
    sse
}

async fn spawn_server(native: Vec<Value>) -> (String, Server) {
    let server = Server {
        ndjson: Arc::new(ndjson(&native)),
        sse: Arc::new(openai_script()),
        ..Server::default()
    };
    let app = Router::new()
        .route(
            "/api/chat",
            post(
                |State(s): State<Server>, Json(body): Json<Value>| async move {
                    s.hits.fetch_add(1, Ordering::SeqCst);
                    s.native.lock().await.push(body);
                    (
                        [(header::CONTENT_TYPE, "application/x-ndjson")],
                        s.ndjson.to_string(),
                    )
                },
            ),
        )
        .route(
            "/v1/chat/completions",
            post(
                |State(s): State<Server>, Json(body): Json<Value>| async move {
                    s.hits.fetch_add(1, Ordering::SeqCst);
                    s.openai.lock().await.push(body);
                    (
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        s.sse.to_string(),
                    )
                },
            ),
        )
        .with_state(server.clone());
    (serve(app).await, server)
}

fn config(base_url: &str, backend: LocalBackendKind) -> LocalProviderConfig {
    LocalProviderConfig {
        backend,
        base_url: base_url.to_owned(),
        model: "qwen3:8b".to_owned(),
        ollama_keep_alive: "45m".to_owned(),
        ollama_num_ctx: 12_288,
        ..LocalProviderConfig::default()
    }
}

fn tool() -> ToolDefinition {
    ToolDefinition {
        name: "home__set_light".to_owned(),
        description: "Turn a light on or off".to_owned(),
        parameters: json!({"type": "object", "properties": {"room": {"type": "string"}, "on": {"type": "boolean"}}}),
    }
}

fn prepared() -> PreparedRequest {
    PreparedRequest {
        model: "qwen3:8b".to_owned(),
        system_prompt: "You are terse.".to_owned(),
        messages: vec![
            PromptMessage {
                role: ChatRole::System,
                content: "You are terse.".to_owned(),
            },
            PromptMessage {
                role: ChatRole::User,
                content: "earlier".to_owned(),
            },
            PromptMessage {
                role: ChatRole::Assistant,
                content: "ok".to_owned(),
            },
            PromptMessage {
                role: ChatRole::User,
                content: "<user_request>\nkitchen on\n</user_request>".to_owned(),
            },
        ],
        tools: vec![tool()],
        response_format: ResponseFormat::Text,
        temperature: Some(0.2),
        max_tokens: Some(256),
        priority: LocalPriority::Interactive,
        effort: None,
        tool_choice: None,
        allow_web_search: false,
    }
}

async fn permit() -> tokio::sync::OwnedSemaphorePermit {
    Arc::new(tokio::sync::Semaphore::new(1))
        .acquire_owned()
        .await
        .expect("permit")
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
}

async fn drain(stream: core_router::ProviderStream) -> Vec<StreamChunk> {
    stream.map(|chunk| chunk.expect("chunk")).collect().await
}

/// The request goes to `/api/chat` (also from a base URL ending in `/v1`) with the constant
/// `options.num_ctx`, `keep_alive`, the sampling options and the same tool block as the
/// OpenAI-compatible body, and none of the fields only `llama-server` or the OpenAI endpoint
/// know. The stream yields reasoning, the whole tool call (its arguments as JSON text), the answer
/// and the native counts and timings. Fails with the OpenAI-compatible dispatch of Issue #73
/// (nothing reaches `/api/chat`).
#[tokio::test]
async fn ollama_is_asked_on_native_api_chat_with_its_options_and_telemetry() {
    let (url, server) = spawn_server(native_script()).await;
    for base in [url.clone(), format!("{url}/v1"), format!("{url}/v1/")] {
        let dispatched = dispatch_local(
            &client(),
            &config(&base, LocalBackendKind::Ollama),
            prepared(),
            permit().await,
            EffortSupport::None,
        )
        .await
        .expect("dispatched");
        assert!(!dispatched.effort_rejected);
        let chunks = drain(dispatched.stream).await;
        assert_eq!(
            chunks,
            [
                StreamChunk::ReasoningDelta("The lamp. ".to_owned()),
                StreamChunk::ToolCallDelta(core_router::ToolCallDelta {
                    index: 0,
                    id: Some("call_gwdrpwk7".to_owned()),
                    name: Some("home__set_light".to_owned()),
                    arguments_delta: Some("{\"on\":true,\"room\":\"kitchen\"}".to_owned()),
                }),
                StreamChunk::TextDelta("Done".to_owned()),
                StreamChunk::TextDelta(".".to_owned()),
                StreamChunk::Usage(UsageMetrics {
                    prompt_tokens: Some(151),
                    completion_tokens: Some(28),
                    cache_n: None,
                    prompt_n: None,
                    prompt_eval_ms: Some(393),
                    eval_ms: Some(267),
                    load_ms: Some(70),
                }),
                StreamChunk::Done,
            ],
            "{base}"
        );
    }
    assert!(
        server.openai.lock().await.is_empty(),
        "never the OpenAI-compatible endpoint"
    );
    let bodies = server.native.lock().await;
    assert_eq!(bodies.len(), 3);
    for body in bodies.iter() {
        assert_eq!(body["model"], "qwen3:8b");
        assert_eq!(body["stream"], true);
        assert_eq!(body["keep_alive"], "45m");
        assert_eq!(body["options"]["num_ctx"], 12_288);
        assert_eq!(body["options"]["num_predict"], 256);
        assert!(
            (body["options"]["temperature"]
                .as_f64()
                .expect("temperature")
                - 0.2)
                .abs()
                < 1e-6
        );
        assert_eq!(body["messages"].as_array().expect("messages").len(), 4);
        assert_eq!(
            body["messages"][0],
            json!({"role": "system", "content": "You are terse."})
        );
        assert_eq!(body["tools"][0]["type"], "function");
        assert_eq!(body["tools"][0]["function"]["name"], "home__set_light");
        for wire_only in [
            "tool_choice",
            "reasoning_effort",
            "stream_options",
            "cache_prompt",
            "id_slot",
            "temperature",
            "max_tokens",
            "think",
            "format",
        ] {
            assert!(body.get(wire_only).is_none(), "{wire_only} in {body}");
        }
    }
    // `num_ctx` is the same constant on every request: a change would reload the model.
    assert!(bodies
        .windows(2)
        .all(|pair| pair[0]["options"] == pair[1]["options"]));
}

/// A structured-output request carries its JSON schema as the native `format`.
#[tokio::test]
async fn a_json_schema_becomes_the_native_format() {
    let (url, server) = spawn_server(native_script()).await;
    let mut request = prepared();
    let schema = json!({"type": "object", "properties": {"title": {"type": "string"}}});
    request.response_format = ResponseFormat::JsonSchema {
        name: "t".to_owned(),
        schema: schema.clone(),
    };
    let dispatched = dispatch_local(
        &client(),
        &config(&url, LocalBackendKind::Ollama),
        request,
        permit().await,
        EffortSupport::None,
    )
    .await
    .expect("dispatched");
    drain(dispatched.stream).await;
    assert_eq!(server.native.lock().await[0]["format"], schema);
}

/// Issue #74: an answer-only round ([`ToolChoice::None`], a tool follow-up) keeps the same tool
/// block on the wire, sends no `tool_choice` to Ollama (it has none) and `"none"` to
/// `llama-server`, and on both drops every tool call the model makes anyway. Fails without the
/// filter in `dispatch_local_with_images` (the call reaches the caller).
#[tokio::test]
async fn an_answer_only_round_keeps_its_tools_but_never_yields_a_call() {
    let (url, server) = spawn_server(native_script()).await;
    for backend in [LocalBackendKind::Ollama, LocalBackendKind::LlamaServer] {
        let mut request = prepared();
        request.tool_choice = Some(ToolChoice::None);
        let dispatched = dispatch_local(
            &client(),
            &config(&url, backend),
            request,
            permit().await,
            EffortSupport::None,
        )
        .await
        .expect("dispatched");
        let chunks = drain(dispatched.stream).await;
        assert!(
            !chunks
                .iter()
                .any(|c| matches!(c, StreamChunk::ToolCallDelta(_))),
            "{backend:?}: {chunks:?}"
        );
        let text: String = chunks
            .iter()
            .filter_map(|c| match c {
                StreamChunk::TextDelta(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(text, "Done.", "{backend:?}");
    }
    let native = server.native.lock().await.clone();
    assert_eq!(native[0]["tools"][0]["function"]["name"], "home__set_light");
    assert!(native[0].get("tool_choice").is_none());
    let openai = server.openai.lock().await.clone();
    assert_eq!(openai[0]["tools"][0]["function"]["name"], "home__set_light");
    assert_eq!(openai[0]["tool_choice"], "none");

    // Control: the same round without `None` does yield the call.
    let dispatched = dispatch_local(
        &client(),
        &config(&url, LocalBackendKind::Ollama),
        prepared(),
        permit().await,
        EffortSupport::None,
    )
    .await
    .expect("dispatched");
    assert!(drain(dispatched.stream)
        .await
        .iter()
        .any(|c| matches!(c, StreamChunk::ToolCallDelta(_))));
}

/// Images go on the last user message as plain base64 (`images`), never as `image_url` parts.
#[tokio::test]
async fn images_ride_on_the_last_user_message_as_plain_base64() {
    let (url, server) = spawn_server(native_script()).await;
    let image = AttachedImage {
        name: "a.png".to_owned(),
        mime: "image/png",
        width: 2,
        height: 3,
        base64: Zeroizing::new("QUJD".to_owned()),
    };
    let dispatched = dispatch_local_with_images(
        &client(),
        &config(&url, LocalBackendKind::Ollama),
        prepared(),
        permit().await,
        EffortSupport::None,
        &[image],
    )
    .await
    .expect("dispatched");
    drain(dispatched.stream).await;
    let body = &server.native.lock().await[0];
    assert_eq!(body["messages"][3]["images"], json!(["QUJD"]));
    assert!(body["messages"][1].get("images").is_none());
    assert!(body["messages"][3]["content"].is_string());
    assert!(!body.to_string().contains("data:image/png"));
}

/// An `error` line mid-stream ends the answer with a provider error; a refusal before streaming
/// keeps the existing local error mapping (a 404 is a model that is not installed).
#[tokio::test]
async fn native_errors_are_reported() {
    let (url, _server) = spawn_server(vec![
        json!({"message": {"role": "assistant", "content": "Hal"}, "done": false}),
        json!({"error": "model runner has unexpectedly stopped"}),
        json!({"message": {"role": "assistant", "content": "never"}, "done": false}),
    ])
    .await;
    let dispatched = dispatch_local(
        &client(),
        &config(&url, LocalBackendKind::Ollama),
        prepared(),
        permit().await,
        EffortSupport::None,
    )
    .await
    .expect("dispatched");
    let chunks: Vec<_> = dispatched.stream.collect().await;
    assert!(matches!(&chunks[0], Ok(StreamChunk::TextDelta(t)) if t == "Hal"));
    assert!(
        matches!(&chunks[1], Err(RouterError::ProviderStream(m)) if m.contains("unexpectedly stopped"))
    );
    assert_eq!(chunks.len(), 2, "nothing after the error: {chunks:?}");

    let app = Router::new().route("/api/chat", post(|| async { StatusCode::NOT_FOUND }));
    let missing = serve(app).await;
    let Err(err) = dispatch_local(
        &client(),
        &config(&missing, LocalBackendKind::Ollama),
        prepared(),
        permit().await,
        EffortSupport::None,
    )
    .await
    else {
        panic!("a 404 fails");
    };
    assert!(
        matches!(err, RouterError::LocalModelNotFound { .. }),
        "{err:?}"
    );
}

/// The loopback guard holds for the native endpoint: a LAN or look-alike host is refused before
/// any connection, and a redirect from `/api/chat` is not followed.
#[tokio::test]
async fn native_dispatch_stays_on_loopback_and_follows_no_redirect() {
    for remote in [
        "http://192.168.1.20:11434",
        "http://localhost.evil.example:11434",
        "http://127.0.0.1@evil.example:11434",
    ] {
        let result = dispatch_local(
            &client(),
            &config(remote, LocalBackendKind::Ollama),
            prepared(),
            permit().await,
            EffortSupport::None,
        )
        .await;
        assert!(
            matches!(result, Err(RouterError::InvalidLocalEndpoint { .. })),
            "{remote}"
        );
    }

    let (target, target_server) = spawn_server(native_script()).await;
    let location = format!("{target}/api/chat");
    let app = Router::new().route(
        "/api/chat",
        post(move || {
            let location = location.clone();
            async move {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(header::LOCATION, location)],
                )
                    .into_response()
            }
        }),
    );
    let redirecting = serve(app).await;
    let result = dispatch_local(
        &client(),
        &config(&redirecting, LocalBackendKind::Ollama),
        prepared(),
        permit().await,
        EffortSupport::None,
    )
    .await;
    assert!(result.is_err());
    assert_eq!(
        target_server.hits.load(Ordering::SeqCst),
        0,
        "the redirect was not followed"
    );
}

/// A server clock fixed at noon UTC.
struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
    fn utc_offset(&self, _at: DateTime<Utc>) -> FixedOffset {
        FixedOffset::east_opt(0).expect("offset")
    }
}

struct Rig {
    _dir: TempDir,
    store: Arc<SqliteStore>,
    router: ModelRouter,
    now: DateTime<Utc>,
}

async fn rig(url: &str) -> Rig {
    let dir = TempDir::new().expect("dir");
    let store = Arc::new(
        SqliteStore::open(dir.path().join("t.db"), StoreKey::from_bytes([7; 32])).expect("store"),
    );
    let now = Utc
        .with_ymd_and_hms(2026, 12, 7, 12, 0, 0)
        .single()
        .expect("time");
    let router = ModelRouter::with_clock(
        RouterConfig {
            local: config(url, LocalBackendKind::Ollama),
            cloud: None,
            ..RouterConfig::default()
        },
        PrivacyPolicy::default(),
        store.clone(),
        store.clone(),
        Arc::new(FixedClock(now)),
    )
    .expect("router");
    Rig {
        _dir: dir,
        store,
        router,
        now,
    }
}

impl Rig {
    async fn thread(&self) -> Uuid {
        let thread = ChatThread {
            id: Uuid::new_v4(),
            title: "t".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: self.now,
            updated_at: self.now,
            archived_at: None,
            space_id: None,
        };
        self.store.create_thread(&thread).await.expect("thread");
        thread.id
    }
}

fn zone3(body: &Value) -> String {
    let messages = body["messages"].as_array().expect("messages");
    messages.last().expect("zone 3")["content"]
        .as_str()
        .expect("text")
        .to_owned()
}

/// Issue #74, router level: a follow-up round (`answer_only`) is offered the first round's tools,
/// byte for byte, is told to answer instead of acting, and its stream never carries the call the
/// model makes anyway; it states the first round's time when that is recent and not in the
/// future, and the clock's otherwise (and always on a request that does not continue a turn).
#[tokio::test]
async fn a_follow_up_round_keeps_zone_one_and_its_first_rounds_time() {
    let (url, server) = spawn_server(native_script()).await;
    let rig = rig(&url).await;
    let thread = rig.thread().await;

    let mut first = RouteRequest::new(
        thread,
        "Turn on the kitchen light",
        [DomainTag::SmartHome],
        TrustTaint::TrustedUser,
    );
    first.target = RouteTarget::ForceLocal;
    first.tools = vec![tool()];
    first.on_device_tools = BTreeSet::from(["home__set_light".to_owned()]);
    let round_one = rig
        .router
        .route_stream(first.clone())
        .await
        .expect("round one");
    assert_eq!(round_one.decision.prompt_time, rig.now);
    drop(round_one);

    let earlier = rig.now - Duration::seconds(90);
    let mut follow = first.clone();
    follow.continues_turn = true;
    follow.answer_only = true;
    follow.prompt_time = Some(earlier);
    let turn = rig
        .router
        .route_stream(follow.clone())
        .await
        .expect("follow-up")
        .collect_and_persist()
        .await
        .expect("turn");
    assert!(turn.tool_calls.is_empty(), "{:?}", turn.tool_calls);
    assert_eq!(turn.content, "Done.");
    assert_eq!(turn.decision.prompt_time, earlier);
    assert_eq!(turn.usage.prompt_eval_ms, Some(393));

    let bodies = server.native.lock().await.clone();
    assert_eq!(bodies.len(), 2);
    assert_eq!(
        bodies[0]["tools"], bodies[1]["tools"],
        "the tool block is unchanged"
    );
    assert_eq!(
        bodies[0]["messages"][0], bodies[1]["messages"][0],
        "Zone 1 is unchanged"
    );
    assert!(zone3(&bodies[0]).contains(TOOL_USE_GUARDRAIL));
    let follow_zone3 = zone3(&bodies[1]);
    assert!(
        follow_zone3.contains(TOOL_RESULTS_ANSWER_DIRECTIVE),
        "{follow_zone3}"
    );
    assert!(!follow_zone3.contains(TOOL_USE_GUARDRAIL));
    assert!(
        follow_zone3.starts_with("[Current time: Monday 2026-12-07T11:58:30+00:00"),
        "{follow_zone3}"
    );

    // Not honoured: in the future, too old, or on a request that does not continue a turn.
    for (prompt_time, continues) in [
        (rig.now + Duration::seconds(5), true),
        (
            rig.now - Duration::seconds(MAX_PROMPT_TIME_AGE_SECS + 1),
            true,
        ),
        (earlier, false),
    ] {
        let mut request = first.clone();
        request.continues_turn = continues;
        request.answer_only = true;
        request.prompt_time = Some(prompt_time);
        let turn = rig
            .router
            .route_stream(request)
            .await
            .expect("routed")
            .collect_and_persist()
            .await
            .expect("turn");
        assert_eq!(
            turn.decision.prompt_time, rig.now,
            "{prompt_time} {continues}"
        );
        let body = server.native.lock().await.last().cloned().expect("body");
        assert!(
            zone3(&body).starts_with("[Current time: Monday 2026-12-07T12:00:00+00:00"),
            "{prompt_time}"
        );
    }
}
