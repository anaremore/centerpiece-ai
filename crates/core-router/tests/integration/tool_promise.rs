//! Issue #48: a local model that promises an action in prose without calling a tool is held back
//! and retried once with `tool_choice: "required"`; Zone 3 states the user's local wall-clock time.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, FixedOffset, TimeZone, Utc};
use core_router::{
    Clock, LocalBackendKind, LocalProviderConfig, ModelRouter, RouteRequest, RouterConfig,
    StreamChunk, ToolDefinition, TOOL_RETRY_NUDGE, TRAILING_GUARDRAIL_INSTRUCTION,
    UNEXECUTED_ACTION_NOTE,
};
use core_store::{SqliteStore, StoreKey, ThreadStore};
use core_types::{ChatRole, ChatThread, DomainTag, PrivacyPolicy, TrustTaint, TurnSurface};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

/// One scripted answer of the local server: an HTTP status and an SSE body.
#[derive(Clone)]
struct Reply(StatusCode, String);

fn text(content: &str) -> Reply {
    let chunk = json!({ "choices": [{ "delta": { "content": content } }] });
    Reply(StatusCode::OK, format!("data: {chunk}\n\ndata: [DONE]\n\n"))
}

fn tool_call_after(chatter: Option<&str>) -> Reply {
    let mut sse = String::new();
    if let Some(chatter) = chatter {
        let chunk = json!({ "choices": [{ "delta": { "content": chatter } }] });
        sse.push_str(&format!("data: {chunk}\n\n"));
    }
    let call = json!({ "choices": [{ "delta": { "tool_calls": [{
        "index": 0,
        "id": "call-1",
        "function": { "name": "hue__set_room_light", "arguments": "{\"room\":\"Office\",\"color\":\"purple\"}" },
    }] } }] });
    sse.push_str(&format!("data: {call}\n\ndata: [DONE]\n\n"));
    Reply(StatusCode::OK, sse)
}

#[derive(Clone, Default)]
struct Local {
    script: Arc<Mutex<VecDeque<Reply>>>,
    bodies: Arc<Mutex<Vec<Value>>>,
}

impl Local {
    async fn spawn(script: Vec<Reply>) -> (String, Self) {
        let local = Self {
            script: Arc::new(Mutex::new(script.into())),
            bodies: Arc::default(),
        };
        let app = Router::new()
            .route("/v1/chat/completions", post(Self::complete))
            .with_state(local.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move { axum::serve(listener, app).await });
        (format!("http://{addr}"), local)
    }

    async fn complete(State(local): State<Self>, Json(body): Json<Value>) -> Response {
        local.bodies.lock().await.push(body);
        let Reply(status, sse) = local
            .script
            .lock()
            .await
            .pop_front()
            .unwrap_or_else(|| text("unscripted"));
        (status, [("content-type", "text/event-stream")], sse).into_response()
    }

    async fn bodies(&self) -> Vec<Value> {
        self.bodies.lock().await.clone()
    }
}

/// 2026-12-06 23:34:34 UTC, a Sunday, for a user at UTC-6.
struct CentralClock;

impl Clock for CentralClock {
    fn now(&self) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 6, 23, 34, 34).unwrap()
    }
    fn utc_offset(&self, _at: DateTime<Utc>) -> FixedOffset {
        FixedOffset::west_opt(6 * 3600).unwrap()
    }
}

struct Rig {
    router: ModelRouter,
    store: Arc<SqliteStore>,
    local: Local,
    _dir: TempDir,
}

async fn start(script: Vec<Reply>) -> Rig {
    let dir = TempDir::new().expect("tempdir");
    let store = Arc::new(
        SqliteStore::open(dir.path().join("t.db"), StoreKey::from_bytes([0x48; 32])).expect("store"),
    );
    let (url, local) = Local::spawn(script).await;
    let config = RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: url,
            model: "qwen3:8b".to_owned(),
            ..Default::default()
        },
        cloud: None,
        request_timeout_secs: 30,
    };
    let router = ModelRouter::with_clock(
        config,
        PrivacyPolicy::default(),
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
        Arc::new(CentralClock),
    )
    .expect("router");
    Rig {
        router,
        store,
        local,
        _dir: dir,
    }
}

async fn thread(store: &SqliteStore) -> Uuid {
    let id = Uuid::new_v4();
    let now = Utc::now();
    store
        .create_thread(&ChatThread {
            id,
            title: "t".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("thread");
    id
}

fn request(thread_id: Uuid, message: &str) -> RouteRequest {
    let mut req = RouteRequest::new(thread_id, message, [DomainTag::SmartHome], TrustTaint::TrustedUser);
    req.surface = TurnSurface::QuickChat;
    req.tools.push(ToolDefinition {
        name: "hue__set_room_light".to_owned(),
        description: "Sets the lights of a room".to_owned(),
        parameters: json!({ "type": "object" }),
    });
    req
}

/// What one turn hands its caller (the SSE relay, and so the UI and text-to-speech): the text,
/// whether a tool call came, and the stored assistant reply.
struct Turn {
    text: String,
    called: bool,
    stored: Vec<String>,
}

async fn run(rig: &Rig, req: RouteRequest) -> Turn {
    let thread_id = req.thread_id;
    let mut stream = rig.router.route_stream(req).await.expect("route");
    let mut text = String::new();
    let mut called = false;
    while let Some(chunk) = stream.next_chunk().await {
        match chunk.expect("chunk") {
            StreamChunk::TextDelta(delta) => text.push_str(&delta),
            StreamChunk::ToolCallDelta(_) => called = true,
            StreamChunk::Done => break,
            _ => {}
        }
    }
    if !text.is_empty() {
        stream.persist_turn().await.expect("persist");
    }
    let stored = rig
        .store
        .list_messages(thread_id, None)
        .await
        .expect("messages")
        .into_iter()
        .filter(|m| m.role == ChatRole::Assistant)
        .map(|m| m.content)
        .collect();
    Turn { text, called, stored }
}

fn zone3(body: &Value) -> String {
    let messages = body["messages"].as_array().expect("messages");
    messages.last().expect("zone 3")["content"]
        .as_str()
        .expect("content")
        .to_owned()
}

/// Fails without the fix: the promise streams out (and is spoken and stored), and no retry is sent.
#[tokio::test]
async fn a_promise_without_a_tool_call_is_never_shown_and_is_retried_once_with_tool_choice_required() {
    let rig = start(vec![text("Sure! I'll turn the office lights purple."), tool_call_after(None)]).await;
    let thread_id = thread(&rig.store).await;
    let turn = run(&rig, request(thread_id, "office lights purple")).await;

    assert!(turn.called, "the retry's tool call reaches the caller");
    assert_eq!(turn.text, "", "the promise is never handed out");
    assert!(turn.stored.is_empty(), "nor stored: {:?}", turn.stored);

    let bodies = rig.local.bodies().await;
    assert_eq!(bodies.len(), 2);
    // The first request is untouched.
    assert!(bodies[0].get("tool_choice").is_none(), "{}", bodies[0]);
    assert!(!zone3(&bodies[0]).contains(TOOL_RETRY_NUDGE));
    // The retry: tool_choice required, temperature 0, the nudge before the guardrails (last).
    assert_eq!(bodies[1]["tool_choice"], "required");
    assert_eq!(bodies[1]["temperature"], json!(0.0));
    assert_eq!(bodies[1]["tools"], bodies[0]["tools"]);
    assert_eq!(bodies[1].get("reasoning_effort"), bodies[0].get("reasoning_effort"));
    let retry = zone3(&bodies[1]);
    assert!(retry.contains(TOOL_RETRY_NUDGE), "{retry}");
    assert!(retry.ends_with(TRAILING_GUARDRAIL_INSTRUCTION), "{retry}");
    assert_eq!(
        retry.replace(&format!("{TOOL_RETRY_NUDGE} "), ""),
        zone3(&bodies[0]),
        "nothing else of the prompt changes"
    );
}

/// A retry that promises again, or that the server refuses, is answered with an honest note: never
/// a second retry, never the promise.
#[tokio::test]
async fn a_failed_retry_shows_an_honest_note_and_never_loops() {
    for second in [
        text("I've turned the office lights purple."),
        Reply(StatusCode::BAD_REQUEST, String::new()),
    ] {
        let rig = start(vec![text("I'll turn them purple."), second, tool_call_after(None)]).await;
        let thread_id = thread(&rig.store).await;
        let turn = run(&rig, request(thread_id, "office lights purple")).await;
        assert!(!turn.called);
        assert_eq!(turn.text, UNEXECUTED_ACTION_NOTE);
        assert_eq!(turn.stored, [UNEXECUTED_ACTION_NOTE]);
        assert_eq!(rig.local.bodies().await.len(), 2, "exactly one retry");
    }
}

/// Text before a tool call is chatter: dropped, and no retry.
#[tokio::test]
async fn chatter_before_a_tool_call_is_dropped() {
    let rig = start(vec![tool_call_after(Some("I'll turn the lights purple. "))]).await;
    let thread_id = thread(&rig.store).await;
    let turn = run(&rig, request(thread_id, "office lights purple")).await;
    assert!(turn.called);
    assert_eq!(turn.text, "");
    assert_eq!(rig.local.bodies().await.len(), 1);
}

/// An honest answer, a read-only question and a follow-up round stream as before, with one request.
#[tokio::test]
async fn honest_answers_read_only_questions_and_follow_ups_are_untouched() {
    let rig = start(vec![text("Which room do you mean: Office or Office 2?")]).await;
    let thread_id = thread(&rig.store).await;
    let turn = run(&rig, request(thread_id, "office lights purple")).await;
    assert_eq!(turn.text, "Which room do you mean: Office or Office 2?");
    assert_eq!(turn.stored, std::slice::from_ref(&turn.text));
    assert_eq!(rig.local.bodies().await.len(), 1);

    // A read-only question is never held back or retried, whatever the reply says.
    let rig = start(vec![text("I've turned them off.")]).await;
    let thread_id = thread(&rig.store).await;
    let turn = run(&rig, request(thread_id, "which lights are on?")).await;
    assert_eq!(turn.text, "I've turned them off.");
    assert_eq!(rig.local.bodies().await.len(), 1);

    // Nor is the second round of a turn (the answer to tool results).
    let rig = start(vec![text("I've turned the office lights purple.")]).await;
    let thread_id = thread(&rig.store).await;
    let mut req = request(thread_id, "office lights purple");
    req.continues_turn = true;
    let turn = run(&rig, req).await;
    assert_eq!(turn.text, "I've turned the office lights purple.");
    assert_eq!(rig.local.bodies().await.len(), 1);
}

/// Fails without the fix: Zone 3 said only `[Current UTC time: ...]`, so "tomorrow at 9am" was
/// scheduled at 09:00 UTC (3am for this user).
#[tokio::test]
async fn zone3_states_the_local_wall_clock_time_weekday_and_offset() {
    let rig = start(vec![text("Okay.")]).await;
    let thread_id = thread(&rig.store).await;
    let mut req = request(thread_id, "remind me tomorrow at 9am to call mom");
    req.tools.clear();
    run(&rig, req).await;
    let zone3 = zone3(&rig.local.bodies().await[0]);
    assert!(
        zone3.starts_with(
            "[Current time: Sunday 2026-12-06T17:34:34-06:00 (UTC: 2026-12-06T23:34:34Z)]\n"
        ),
        "{zone3}"
    );
}
