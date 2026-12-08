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

use async_trait::async_trait;
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use core_api::{AccessPolicy, AppState, DeviceService, PairingConfig};
use core_router::{
    CloudBackendInfo, CloudDispatcher, LocalBackendKind, LocalProviderConfig, ModelRouter,
    PreparedRequest, ProviderStream, RouterConfig, RouterError, RouterResult,
};
use core_store::{SqliteStore, StoreKey, ThreadStore};
use core_types::CloudCleared;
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
    /// What `/api/ps` lists as loaded (Issue #28). `None` answers 404, like an old server.
    loaded: Arc<Mutex<Option<Vec<String>>>>,
}

impl Ollama {
    async fn spawn() -> (String, Self) {
        let mock = Self::default();
        let app = Router::new()
            .route("/api/chat", post(Self::complete))
            .route("/api/tags", get(Self::tags))
            .route("/api/ps", get(Self::ps))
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
            // Run by Ollama on someone else's servers, although its name does not say so.
            {"name": "deepseek-v3.1:671b", "remote_host": "https://ollama.com:443",
             "remote_model": "deepseek-v3.1:671b", "size": 384},
        ]}))
    }

    async fn ps(State(mock): State<Self>) -> axum::response::Response {
        match mock.loaded.lock().expect("lock").clone() {
            Some(names) => {
                let models: Vec<Value> = names
                    .iter()
                    .map(|name| json!({"name": name, "model": name, "size_vram": 1}))
                    .collect();
                Json(json!({ "models": models })).into_response()
            }
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }

    fn set_loaded(&self, names: &[&str]) {
        *self.loaded.lock().expect("lock") =
            Some(names.iter().map(|name| (*name).to_owned()).collect());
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
        // Issue #74: Ollama's native `/api/chat` stream (NDJSON).
        let mut ndjson = String::new();
        for message in [
            json!({"role": "assistant", "content": "", "thinking": "SECRET_THOUGHT considering. "}),
            json!({"role": "assistant", "content": "", "thinking": "Done thinking."}),
            json!({"role": "assistant", "content": "Hello"}),
            json!({"role": "assistant", "content": " there!"}),
        ] {
            ndjson.push_str(&format!("{}\n", json!({"message": message, "done": false})));
        }
        ndjson.push_str(&format!(
            "{}\n",
            json!({"done": true, "prompt_eval_count": 9, "eval_count": 2})
        ));
        ([(header::CONTENT_TYPE, "application/x-ndjson")], ndjson).into_response()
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
        Self::start_with(local_url, "qwen3:8b").await
    }

    async fn start_with(local_url: &str, default_model: &str) -> Self {
        Self::start_full(local_url, default_model, None).await
    }

    async fn start_full(
        local_url: &str,
        default_model: &str,
        cloud: Option<Arc<dyn CloudDispatcher>>,
    ) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let store = Arc::new(
            SqliteStore::open(dir.path().join("t.db"), StoreKey::from_bytes([9; 32]))
                .expect("store"),
        );
        let config = RouterConfig {
            local: LocalProviderConfig {
                backend: LocalBackendKind::Ollama,
                base_url: local_url.to_owned(),
                model: default_model.to_owned(),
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
        let router = match cloud {
            Some(cloud) => router.with_cloud_dispatcher(cloud),
            None => router,
        };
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
        )
        // Issue #99: these tests count the local model's requests; the intent router's own
        // `/api/chat` call is not what they are about.
        .with_intent_classifier(Arc::new(core_api::OfflineIntent));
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
    let recommended = body["recommended_vision_model"]
        .as_str()
        .expect("recommended_vision_model");
    assert!(
        matches!(recommended, "qwen2.5vl:7b" | "gemma3:4b"),
        "unexpected recommended_vision_model: {recommended}"
    );
    assert_eq!(
        body,
        json!({
            "reachable": true,
            "default_model": "qwen3:8b",
            // This server has no `/api/show`: nothing is known about thinking (Issue #12e).
            "models": [
                {"name": "qwen3:8b", "size_bytes": 5_225_388_164_u64, "effort_support": "none"},
                {"name": "llama3.2:3b", "size_bytes": 2_019_393_189_u64, "effort_support": "none"},
            ],
            "effort_support": "none",
            "backend": "ollama",
            "recommended_vision_model": recommended,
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
    let recommended = body["recommended_vision_model"]
        .as_str()
        .expect("recommended_vision_model");
    assert!(
        matches!(recommended, "qwen2.5vl:7b" | "gemma3:4b"),
        "unexpected recommended_vision_model: {recommended}"
    );
    assert_eq!(
        body,
        json!({
            "reachable": false,
            "default_model": "qwen3:8b",
            "models": [],
            "effort_support": "none",
            "backend": "ollama",
            "recommended_vision_model": recommended,
        })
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
async fn a_remote_ollama_model_is_refused_although_its_name_has_no_cloud_tag() {
    let (url, ollama) = Ollama::spawn().await;
    let daemon = Daemon::start(&url).await;
    let thread = daemon.new_thread().await;
    // Remote, or not installed at all: neither may be chosen as a local model.
    for model in ["deepseek-v3.1:671b", "deepseek-v3.1:671b ", "mistral:7b"] {
        let (status, events) = daemon
            .chat(&json!({
                "thread_id": thread, "message": "hi", "target": "force_local",
                "local_model": model,
            }))
            .await;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{model:?}");
        assert!(events.is_empty(), "{model:?}: no stream was started");
    }
    assert_eq!(ollama.hits(), 0, "no prompt reached any model");
    let messages = daemon
        .store
        .list_messages(thread, None)
        .await
        .expect("messages");
    assert!(messages.is_empty());

    // Not listed: the picker never offers it.
    let body: Value = daemon
        .request(Method::GET, "/api/v1/models/local")
        .send()
        .await
        .expect("models")
        .json()
        .await
        .expect("json");
    assert!(!body.to_string().contains("deepseek"), "{body}");
}

#[tokio::test]
async fn a_model_that_is_not_installed_gets_an_actionable_error() {
    let (url, _ollama) = Ollama::spawn().await;
    // A default model that was removed after the daemon started: only the server can tell.
    let daemon = Daemon::start_with(&url, "missing:1b").await;
    let thread = daemon.new_thread().await;
    let (_, events) = daemon
        .chat(&json!({ "thread_id": thread, "message": "hi", "target": "force_local" }))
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

/// A cloud backend with two accounts, the first of which can be put aside like a failover
/// profile that hit its limit.
struct TwoAccounts {
    first_limited: Mutex<bool>,
}

#[async_trait]
impl CloudDispatcher for TwoAccounts {
    fn info(&self) -> CloudBackendInfo {
        let limited = *self.first_limited.lock().expect("lock");
        CloudBackendInfo {
            provider_kind: if limited { "codex_cli" } else { "claude_cli" },
            model: if limited { "gpt-5" } else { "sonnet" }.to_owned(),
            input_cost_per_million_usd: 0.0,
            output_cost_per_million_usd: 0.0,
            supports_tools: false,
        }
    }

    fn models(&self) -> Vec<String> {
        vec!["sonnet".to_owned(), "gpt-5".to_owned()]
    }

    fn preflight(&self) -> RouterResult<()> {
        Ok(())
    }

    async fn dispatch(&self, _: CloudCleared<PreparedRequest>) -> RouterResult<ProviderStream> {
        Err(RouterError::CloudNotConfigured)
    }
}

#[tokio::test]
async fn pulse_names_the_cloud_model_in_use_now_and_every_one_that_may_answer() {
    let (url, _ollama) = Ollama::spawn().await;
    let cloud = Arc::new(TwoAccounts {
        first_limited: Mutex::new(false),
    });
    let daemon = Daemon::start_full(&url, "qwen3:8b", Some(Arc::clone(&cloud) as _)).await;
    let pulse = |daemon: &Daemon| {
        let request = daemon.request(Method::GET, "/api/v1/pulse");
        async move {
            let body: Value = request
                .send()
                .await
                .expect("pulse")
                .json()
                .await
                .expect("json");
            body
        }
    };

    let body = pulse(&daemon).await;
    assert_eq!(body["cloud_model"], "sonnet");
    assert_eq!(body["cloud_models"], json!(["sonnet", "gpt-5"]));

    // The first account is put aside while the daemon runs: the next turn goes elsewhere.
    *cloud.first_limited.lock().expect("lock") = true;
    let body = pulse(&daemon).await;
    assert_eq!(body["cloud_model"], "gpt-5");
    assert_eq!(body["cloud_models"], json!(["sonnet", "gpt-5"]));
}

/// Issue #28: a cold local model is announced with `event: status` before the turn starts, and a
/// warm one (or a server without `/api/ps`) is not.
#[tokio::test]
async fn a_cold_local_model_is_announced_as_loading() {
    let (url, ollama) = Ollama::spawn().await;
    let daemon = Daemon::start(&url).await;
    let thread = daemon.new_thread().await;
    let turn = json!({ "thread_id": thread, "message": "hi", "target": "force_local" });

    // Cold: something else is loaded.
    ollama.set_loaded(&["llama3.2:3b"]);
    let (status, events) = daemon.chat(&turn).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        names(&events),
        ["status", "start", "reasoning", "reasoning", "delta", "delta", "done"]
    );
    assert_eq!(
        events[0].1,
        json!({"phase": "loading_model", "model": "qwen3:8b"})
    );

    // A chosen model is the one asked about.
    let (_, events) = daemon
        .chat(&json!({
            "thread_id": thread, "message": "hi", "target": "force_local",
            "local_model": "llama3.2:3b",
        }))
        .await;
    assert_eq!(events[0].0, "start", "llama3.2:3b is warm");

    // Warm.
    ollama.set_loaded(&["qwen3:8b"]);
    let (_, events) = daemon.chat(&turn).await;
    assert!(!names(&events).contains(&"status"), "{events:?}");

    // Unknown (no `/api/ps`): nothing is said.
    *ollama.loaded.lock().expect("lock") = None;
    let (_, events) = daemon.chat(&turn).await;
    assert!(!names(&events).contains(&"status"), "{events:?}");
}
