//! Issue #70: while one of the model's tool calls runs, the client is told which one, before it
//! runs, with a label that never carries the call's arguments.

use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    routing::post,
    Router,
};
use core_mcp::{
    EffectClass, LocalMcpTransport, McpResult, McpServerConfig, McpToolCall, McpToolOutput,
    ToolDescriptor,
};
use core_router::{LocalBackendKind, LocalProviderConfig, ModelRouter, RouterConfig};
use core_store::{SqliteStore, StoreKey};
use core_types::{DomainTag, PrivacyPolicy};
use serde_json::{json, Value};
use tokio::sync::Notify;
use tokio_stream::StreamExt;
use tower::ServiceExt;

use crate::AppState;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
/// What the user said, and what the model put in the call's arguments: neither may be in a status.
const SECRET: &str = "SSN 123-45-6789";
const PROMPTLY: Duration = Duration::from_secs(10);

/// An OpenAI-compatible local model: its first answer is a call of `home__paint_lamp` with
/// [`SECRET`] in the arguments, every later one is plain text.
async fn tool_calling_model() -> String {
    let hits = Arc::new(AtomicUsize::new(0));
    let model = Router::new().route(
        "/v1/chat/completions",
        post(move || {
            let hits = Arc::clone(&hits);
            async move {
                let chunk = if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                    json!({ "choices": [{ "delta": { "tool_calls": [{
                        "index": 0,
                        "id": "call-1",
                        "function": {
                            "name": "home__paint_lamp",
                            "arguments": json!({ "color": SECRET }).to_string(),
                        },
                    }] } }] })
                } else {
                    json!({ "choices": [{ "delta": { "content": "Painted." } }] })
                };
                (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    format!("data: {chunk}\n\ndata: [DONE]\n\n"),
                )
                    .into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, model).await });
    url
}

/// A local `home` server whose `paint_lamp` waits until `release` is notified.
struct GatedLamp {
    release: Arc<Notify>,
    ran: Arc<AtomicBool>,
}

#[async_trait]
impl LocalMcpTransport for GatedLamp {
    fn fingerprint(&self) -> String {
        "gated-lamp".to_owned()
    }
    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Ok(vec![ToolDescriptor {
            name: "paint_lamp".to_owned(),
            description: "Paints a lamp".to_owned(),
            input_schema: json!({ "type": "object", "properties": { "color": { "type": "string" } } }),
        }])
    }
    async fn call_tool(&self, _call: &McpToolCall) -> McpResult<McpToolOutput> {
        self.release.notified().await;
        self.ran.store(true, Ordering::SeqCst);
        Ok(McpToolOutput { content: Vec::new(), structured_content: None, is_error: false })
    }
}

fn request(method: Method, uri: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("request")
}

/// The tool waits until the test has read the `running_tool` status off the stream, so the
/// status must come before the tool runs. Fails without the fix: no status is sent, the test
/// never releases the tool, and it times out.
#[tokio::test]
async fn a_running_tool_status_comes_before_the_tool_runs_and_carries_no_arguments() {
    let url = tool_calling_model().await;
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([70; 32])).expect("store"));
    let config = RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: url,
            ..LocalProviderConfig::default()
        },
        ..RouterConfig::default()
    };
    let router = ModelRouter::new(config, PrivacyPolicy::default(), Arc::clone(&store) as _, Arc::clone(&store) as _)
        .expect("router");
    let pairing = crate::PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
    let devices = crate::DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
    let access = crate::AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
    let state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access);
    let release = Arc::new(Notify::new());
    let ran = Arc::new(AtomicBool::new(false));
    let mcp = state.mcp();
    mcp.register_local(
        McpServerConfig::new("home", DomainTag::SmartHome).with_effect("paint_lamp", EffectClass::LowRiskLocal),
        Arc::new(GatedLamp { release: Arc::clone(&release), ran: Arc::clone(&ran) }),
    )
    .expect("home");
    mcp.refresh_tools("home").await.expect("home tools");

    let api = crate::app(state.clone());
    let response = api
        .clone()
        .oneshot(request(Method::POST, "/api/v1/threads", &json!({ "title": "t" })))
        .await
        .expect("thread");
    let thread: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX).await.expect("body"),
    )
    .expect("json");
    let body = json!({
        "thread_id": thread["id"],
        "message": format!("paint the lamp, my {SECRET}"),
        "domains": ["smart_home"],
        "use_memory": false,
    });
    let response = api.oneshot(request(Method::POST, "/api/v1/chat", &body)).await.expect("chat");
    assert_eq!(response.status(), StatusCode::OK);
    let mut stream = response.into_body().into_data_stream();

    let mut seen = String::new();
    let found = tokio::time::timeout(PROMPTLY, async {
        while !seen.contains("\"running_tool\"") {
            let Some(bytes) = stream.next().await else { return };
            seen.push_str(std::str::from_utf8(&bytes.expect("bytes")).expect("utf-8"));
        }
    })
    .await;
    assert!(found.is_ok() && seen.contains("\"running_tool\""), "no running_tool status: {seen}");
    assert!(!ran.load(Ordering::SeqCst), "the status came after the tool ran");
    release.notify_one();
    tokio::time::timeout(PROMPTLY, async {
        while let Some(bytes) = stream.next().await {
            seen.push_str(std::str::from_utf8(&bytes.expect("bytes")).expect("utf-8"));
        }
    })
    .await
    .expect("the turn did not end");
    assert!(ran.load(Ordering::SeqCst), "the tool ran: {seen}");

    let statuses: Vec<Value> = seen
        .split("\n\n")
        .filter(|frame| frame.contains("event: status"))
        .filter_map(|frame| frame.lines().find_map(|line| line.strip_prefix("data: ")))
        .map(|data| serde_json::from_str(data).expect("status json"))
        .collect();
    assert_eq!(
        statuses,
        [json!({ "phase": "running_tool", "label": "Running home · paint_lamp…" })],
        "{seen}"
    );
    assert!(seen.contains("Painted."), "{seen}");
    // Only the user's own message echo could hold the secret, and the stream never echoes it.
    assert!(!seen.contains("123-45-6789"), "{seen}");
}
