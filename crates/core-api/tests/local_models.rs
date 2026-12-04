//! Issue #9d over real HTTP: the local model list, choosing a local model per turn, reasoning
//! progress, and the error for a model that is not installed.
//!
//! Needs `npm run build` in `apps/web` before compiling, like any build that should contain the UI.

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use core_api::{AccessPolicy, AppState, DeviceService, PairingConfig};
use core_router::{LocalBackendKind, LocalProviderConfig, ModelRouter, RouterConfig};
use core_store::{SqliteStore, StoreKey, ThreadStore};
use reqwest::Method;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";

/// An Ollama stand-in whose model thinks before it answers.
#[derive(Clone, Default)]
struct Ollama {
    hits: Arc<AtomicUsize>,
    models_seen: Arc<Mutex<Vec<String>>>,
}

impl Ollama {
    async fn spawn() -> (String, Self) {
        let mock = Self::default();
        let app = Router::new()
            .route("/v1/chat/completions", post(Self::complete))
            .route("/api/tags", get(Self::tags))
            .with_state(mock.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        (url, mock)
    }

    async fn tags() -> Json<Value> {
        Json(json!({"models": [
            {"name": "qwen3:8b", "size": 5_225_388_164_u64},
            {"name": "gpt-oss:120b-cloud", "size": 384},
            {"name": "llama3.2:3b", "size": 2_019_393_189_u64},
        ]}))
    }

    async fn complete(
        State(mock): State<Self>,
        Json(body): Json<Value>,
    ) -> axum::response::Response {
        mock.hits.fetch_add(1, Ordering::SeqCst);
        let model = body["model"].as_str().unwrap_or_default().to_owned();
        mock.models_seen.lock().expect("lock").push(model.clone());
        if model == "missing:1b" {
            return (
                StatusCode::NOT_FOUND,
                Json(
                    json!({"error": format!("model \"{model}\" not found, try pulling it first")}),
                ),
            )
                .into_response();
        }
        let mut sse = String::new();
        for delta in [
            json!({"reasoning": "SECRET_THOUGHT considering. "}),
            json!({"reasoning": "Done thinking."}),
            json!({"content": "Hello"}),
            json!({"content": " there!"}),
        ] {
            sse.push_str(&format!(
                "data: {}\n\n",
                json!({"choices": [{"delta": delta}]})
            ));
        }
        sse.push_str("data: [DONE]\n\n");
        ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

struct Daemon {
    addr: SocketAddr,
    http: reqwest::Client,
    store: Arc<SqliteStore>,
    _dir: TempDir,
}

impl Daemon {
    async fn start(local_url: &str) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let store = Arc::new(
            SqliteStore::open(dir.path().join("t.db"), StoreKey::from_bytes([9; 32]))
                .expect("store"),
        );
        let config = RouterConfig {
            local: LocalProviderConfig {
                backend: LocalBackendKind::Ollama,
                base_url: local_url.to_owned(),
                model: "qwen3:8b".to_owned(),
                ..LocalProviderConfig::default()
            },
            cloud: None,
            ..RouterConfig::default()
        };
        let router = ModelRouter::new(
            config,
            core_types::PrivacyPolicy::default(),
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        let devices = DeviceService::load(
            Arc::clone(&store),
            PairingConfig {
                app_url: "https://app.example".to_owned(),
                relay_url: None,
            },
        )
        .await
        .expect("devices");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let state = AppState::new(
            Arc::clone(&store),
            Arc::new(router),
            Arc::new(devices),
            AccessPolicy::new(TOKEN, addr).expect("token"),
            None,
        );
        tokio::spawn(async move { axum::serve(listener, core_api::app(state)).await });
        Self {
            addr,
            http: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(20))
                .build()
                .expect("client"),
            store,
            _dir: dir,
        }
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(TOKEN)
    }

    async fn new_thread(&self) -> Uuid {
        let response = self
            .request(Method::POST, "/api/v1/threads")
            .json(&json!({ "title": "Chat" }))
            .send()
            .await
            .expect("thread");
        let body: Value = response.json().await.expect("json");
        body["id"].as_str().expect("id").parse().expect("uuid")
    }

    async fn chat(&self, data: &Value) -> (reqwest::StatusCode, Vec<(String, Value)>) {
        let response = self
            .request(Method::POST, "/api/v1/chat")
            .json(data)
            .send()
            .await
            .expect("chat");
        let status = response.status();
        let text = response.text().await.expect("stream");
        let events = text
            .split("\n\n")
            .filter_map(|block| {
                let (event, data) = block.split_once('\n')?;
                Some((
                    event.strip_prefix("event: ")?.to_owned(),
                    serde_json::from_str(data.strip_prefix("data: ")?).ok()?,
                ))
            })
            .collect();
        (status, events)
    }
}

fn names(events: &[(String, Value)]) -> Vec<&str> {
    events.iter().map(|(name, _)| name.as_str()).collect()
}

#[tokio::test]
async fn installed_local_models_are_listed_without_cloud_tags() {
    let (url, _ollama) = Ollama::spawn().await;
    let daemon = Daemon::start(&url).await;
    let response = daemon
        .request(Method::GET, "/api/v1/models/local")
        .send()
        .await
        .expect("models");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.expect("json");
    assert_eq!(
        body,
        json!({
            "reachable": true,
            "default_model": "qwen3:8b",
            "models": [
                {"name": "qwen3:8b", "size_bytes": 5_225_388_164_u64},
                {"name": "llama3.2:3b", "size_bytes": 2_019_393_189_u64},
            ],
        })
    );
}

#[tokio::test]
async fn an_offline_local_server_gives_an_empty_list_not_an_error() {
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        format!("http://{}", listener.local_addr().expect("addr"))
    };
    let daemon = Daemon::start(&closed).await;
    let response = daemon
        .request(Method::GET, "/api/v1/models/local")
        .send()
        .await
        .expect("models");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.expect("json");
    assert_eq!(
        body,
        json!({"reachable": false, "default_model": "qwen3:8b", "models": []})
    );
}

#[tokio::test]
async fn reasoning_is_streamed_as_its_own_event_and_never_stored() {
    let (url, _ollama) = Ollama::spawn().await;
    let daemon = Daemon::start(&url).await;
    let thread = daemon.new_thread().await;
    let (status, events) = daemon
        .chat(&json!({ "thread_id": thread, "message": "hi", "target": "force_local" }))
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        names(&events),
        ["start", "reasoning", "reasoning", "delta", "delta", "done"]
    );
    assert_eq!(events[1].1, json!({"text": "SECRET_THOUGHT considering. "}));

    let messages = daemon
        .store
        .list_messages(thread, None)
        .await
        .expect("messages");
    assert_eq!(messages.last().expect("answer").content, "Hello there!");
    assert!(!messages
        .iter()
        .any(|m| m.content.contains("SECRET_THOUGHT")));
}

#[tokio::test]
async fn a_turn_can_choose_an_installed_local_model() {
    let (url, ollama) = Ollama::spawn().await;
    let daemon = Daemon::start(&url).await;
    let thread = daemon.new_thread().await;
    let (_, events) = daemon
        .chat(&json!({
            "thread_id": thread, "message": "hi", "target": "force_local",
            "local_model": "llama3.2:3b",
        }))
        .await;
    assert_eq!(events[0].0, "start");
    assert_eq!(events[0].1["model"], "llama3.2:3b");
    assert_eq!(events.last().expect("last").0, "done");
    assert_eq!(*ollama.models_seen.lock().expect("lock"), ["llama3.2:3b"]);

    let messages = daemon
        .store
        .list_messages(thread, None)
        .await
        .expect("messages");
    assert_eq!(
        messages.last().expect("answer").model_used.as_deref(),
        Some("llama3.2:3b")
    );
}

#[tokio::test]
async fn cloud_passthrough_or_malformed_local_models_are_refused_before_anything_runs() {
    let (url, ollama) = Ollama::spawn().await;
    let daemon = Daemon::start(&url).await;
    let thread = daemon.new_thread().await;
    for bad in [
        "gpt-oss:120b-cloud",
        "kimi-k2:1t-cloud",
        "x:CLOUD",
        "",
        "a\nb",
    ] {
        let (status, _) = daemon
            .chat(&json!({
                "thread_id": thread, "message": "hi", "target": "force_local",
                "local_model": bad,
            }))
            .await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{bad:?}");
    }
    assert_eq!(ollama.hits(), 0);
    let messages = daemon
        .store
        .list_messages(thread, None)
        .await
        .expect("messages");
    assert!(messages.is_empty());
}

#[tokio::test]
async fn a_model_that_is_not_installed_gets_an_actionable_error() {
    let (url, _ollama) = Ollama::spawn().await;
    let daemon = Daemon::start(&url).await;
    let thread = daemon.new_thread().await;
    let (_, events) = daemon
        .chat(&json!({
            "thread_id": thread, "message": "hi", "target": "force_local",
            "local_model": "missing:1b",
        }))
        .await;
    let (name, data) = events.last().expect("an event");
    assert_eq!(name, "error");
    assert_eq!(data["code"], "model_not_found");
    assert_eq!(
        data["message"],
        "local model 'missing:1b' was not found on the local server (check installed models)"
    );
    assert!(!data.to_string().contains("try pulling"));
}
