//! Issue #12c over real HTTP: chat turns announce every backend switch as `event: failover`,
//! `GET /api/v1/pulse` carries the cloud pool status, and the opt-in exhaustion push is sent once
//! per cooldown window with metadata only.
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
    body::Bytes,
    extract::State,
    http::header,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use core_api::{AccessPolicy, AppState, DeviceService, PairingConfig};
use core_heartbeat::{NtfyConfig, CLOUD_EXHAUSTED_BODY};
use core_router::{
    CliFailureKind, CloudBackendInfo, CloudDispatcher, CloudProviderConfig, CloudProviderKind,
    CooldownHint, CooldownKind, FailoverCloudDispatcher, HttpCloudDispatcher, LocalBackendKind,
    LocalProviderConfig, ModelRouter, PreparedRequest, ProviderStream, RouterConfig, RouterError,
    RouterResult,
};
use core_store::{SqliteStore, StoreKey};
use core_types::CloudCleared;
use reqwest::Method;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";
/// Would only ever show up if raw CLI output leaked into an event.
const SECRET_STDERR: &str = "SECRET_STDERR_sk-ant-0000";

/// An OpenAI-compatible server (a cloud API) that answers `answer`, also on Ollama's native
/// `/api/chat` (the local Ollama, Issue #74).
#[derive(Clone)]
struct Llm {
    hits: Arc<AtomicUsize>,
    answer: &'static str,
}

impl Llm {
    async fn spawn(answer: &'static str) -> (String, Self) {
        let mock = Self {
            hits: Arc::default(),
            answer,
        };
        let app = Router::new()
            .route("/v1/chat/completions", post(Self::complete))
            .route("/api/chat", post(Self::complete_native))
            .route("/api/tags", get(Self::tags))
            .with_state(mock.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        (url, mock)
    }

    async fn tags() -> Json<Value> {
        Json(json!({"models": [{"name": "qwen3:8b", "size": 5_225_388_164_u64}]}))
    }

    async fn complete(State(mock): State<Self>) -> axum::response::Response {
        mock.hits.fetch_add(1, Ordering::SeqCst);
        let mut sse = format!(
            "data: {}\n\n",
            json!({"choices": [{"delta": {"content": mock.answer}}]})
        );
        sse.push_str("data: [DONE]\n\n");
        ([(header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
    }

    async fn complete_native(State(mock): State<Self>) -> axum::response::Response {
        mock.hits.fetch_add(1, Ordering::SeqCst);
        let ndjson = format!(
            "{}\n{}\n",
            json!({"message": {"role": "assistant", "content": mock.answer}, "done": false}),
            json!({"message": {"role": "assistant", "content": ""}, "done": true}),
        );
        ([(header::CONTENT_TYPE, "application/x-ndjson")], ndjson).into_response()
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

/// A subscription CLI profile that has hit its weekly cap: it fails before saying anything,
/// with CLI output that must never reach a client.
struct Capped;

#[async_trait]
impl CloudDispatcher for Capped {
    fn info(&self) -> CloudBackendInfo {
        CloudBackendInfo {
            provider_kind: "claude_cli",
            model: "sonnet".to_owned(),
            input_cost_per_million_usd: 0.0,
            output_cost_per_million_usd: 0.0,
            supports_tools: false,
        }
    }

    fn models(&self) -> Vec<String> {
        vec!["sonnet".to_owned()]
    }

    fn preflight(&self) -> RouterResult<()> {
        Ok(())
    }

    async fn dispatch(&self, _: CloudCleared<PreparedRequest>) -> RouterResult<ProviderStream> {
        Err(RouterError::SubscriptionCliFailed {
            kind: CliFailureKind::RateLimited,
            message: SECRET_STDERR.to_owned(),
            hint: Some(CooldownHint::new(CooldownKind::WeeklyCap)),
        })
    }
}

/// An ntfy stand-in that keeps every body it receives.
#[derive(Clone, Default)]
struct Ntfy {
    bodies: Arc<Mutex<Vec<String>>>,
}

impl Ntfy {
    async fn spawn() -> (String, Self) {
        let mock = Self::default();
        let app = Router::new()
            .route("/pool_alerts", post(Self::publish))
            .with_state(mock.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        (url, mock)
    }

    async fn publish(State(mock): State<Self>, body: Bytes) -> &'static str {
        let body = String::from_utf8_lossy(&body).into_owned();
        mock.bodies.lock().expect("lock").push(body);
        "ok"
    }

    fn bodies(&self) -> Vec<String> {
        self.bodies.lock().expect("lock").clone()
    }
}

struct Daemon {
    addr: SocketAddr,
    http: reqwest::Client,
    local: Llm,
    _dir: TempDir,
}

/// What the cloud pool looks like.
enum Pool {
    None,
    /// `Claude-1` is capped, `Claude-2` (an API on loopback) answers.
    FirstCapped,
    /// Both profiles are capped.
    AllCapped,
}

impl Daemon {
    async fn start(pool: Pool, push: Option<(&str, bool)>) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let store = Arc::new(
            SqliteStore::open(dir.path().join("t.db"), StoreKey::from_bytes([3; 32]))
                .expect("store"),
        );
        let (local_url, local) = Llm::spawn("local answer").await;
        let config = RouterConfig {
            local: LocalProviderConfig {
                backend: LocalBackendKind::Ollama,
                base_url: local_url,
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
        let second: Arc<dyn CloudDispatcher> = match pool {
            Pool::FirstCapped => {
                let (cloud_url, _cloud) = Llm::spawn("cloud answer").await;
                Arc::new(HttpCloudDispatcher::new(
                    reqwest::Client::builder()
                        .no_proxy()
                        .build()
                        .expect("client"),
                    CloudProviderConfig::new(
                        CloudProviderKind::OpenAiCompatible,
                        &cloud_url,
                        "gpt-5",
                        "cloud-key",
                    ),
                ))
            }
            _ => Arc::new(Capped),
        };
        let router = match pool {
            Pool::None => router,
            _ => router.with_cloud_dispatcher(Arc::new(
                FailoverCloudDispatcher::from_dispatchers(vec![
                    (
                        "Claude-1".to_owned(),
                        Arc::new(Capped) as Arc<dyn CloudDispatcher>,
                    ),
                    ("Claude-2".to_owned(), second),
                ])
                .expect("profiles"),
            )),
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
        let mut state = AppState::new(
            Arc::clone(&store),
            Arc::new(router),
            Arc::new(devices),
            AccessPolicy::new(TOKEN, addr).expect("token"),
        )
        // Issue #99: these tests count the local model's requests; the intent router's own
        // `/api/chat` call is not what they are about.
        .with_intent_classifier(Arc::new(core_api::OfflineIntent));
        if let Some((url, alert)) = push {
            state = state
                .with_push(NtfyConfig::new(url, "pool_alerts").as_cloud_relay())
                .expect("push");
            if alert {
                state = state.with_cloud_exhaustion_alert();
            }
        }
        tokio::spawn(async move { axum::serve(listener, core_api::app(state)).await });
        Self {
            addr,
            http: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(20))
                .build()
                .expect("client"),
            local,
            _dir: dir,
        }
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(TOKEN)
    }

    async fn get(&self, path: &str) -> Value {
        let response = self.request(Method::GET, path).send().await.expect("get");
        assert!(response.status().is_success(), "{path}");
        response.json().await.expect("json")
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

    /// Every event of one public-domain turn, and the raw stream.
    async fn chat(&self, target: &str) -> (Vec<(String, Value)>, String) {
        let thread = self.new_thread().await;
        let response = self
            .request(Method::POST, "/api/v1/chat")
            .json(
                &json!({ "thread_id": thread, "message": "How does X25519 work?",
                           "target": target }),
            )
            .send()
            .await
            .expect("chat");
        assert!(response.status().is_success());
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
        (events, text)
    }
}

fn names(events: &[(String, Value)]) -> Vec<&str> {
    events.iter().map(|(name, _)| name.as_str()).collect()
}

fn find<'a>(events: &'a [(String, Value)], name: &str) -> &'a Value {
    &events
        .iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("no {name} in {events:?}"))
        .1
}

#[tokio::test]
async fn a_capped_profile_is_announced_as_failover_before_the_answer() {
    let daemon = Daemon::start(Pool::FirstCapped, None).await;
    let (events, raw) = daemon.chat("force_cloud").await;
    assert_eq!(
        names(&events),
        ["start", "failover", "delta", "done"],
        "{events:?}"
    );
    let failover = find(&events, "failover");
    assert_eq!(failover["from_profile"], "Claude-1");
    assert_eq!(failover["to_profile"], "Claude-2");
    assert_eq!(failover["to_model"], "gpt-5");
    assert_eq!(failover["to_backend"], "cloud");
    assert_eq!(failover["reason"], "weekly_cap");
    assert!(failover["resets_at"].is_string(), "{failover}");
    assert_eq!(find(&events, "done")["model"], "gpt-5");
    assert!(!raw.contains(SECRET_STDERR), "CLI output leaked: {raw}");

    // The next turn starts on Claude-2: nothing to announce.
    let (events, _) = daemon.chat("force_cloud").await;
    assert_eq!(names(&events), ["start", "delta", "done"], "{events:?}");
}

#[tokio::test]
async fn an_exhausted_pool_is_announced_as_failover_to_the_local_model() {
    let daemon = Daemon::start(Pool::AllCapped, None).await;
    let (events, raw) = daemon.chat("auto").await;
    assert_eq!(
        names(&events),
        ["start", "failover", "delta", "done"],
        "{events:?}"
    );
    let failover = find(&events, "failover");
    assert_eq!(failover["to_backend"], "local");
    assert_eq!(failover["to_model"], "qwen3:8b");
    assert_eq!(failover["reason"], "cloud_exhausted");
    assert_eq!(find(&events, "delta")["text"], "local answer");
    assert_eq!(daemon.local.hits(), 1);
    assert!(!raw.contains(SECRET_STDERR), "CLI output leaked: {raw}");

    // Every profile is known to be cooling down now: the turn goes local before any CLI starts,
    // and says so too. No profile was active, so there is none to name.
    let (events, _) = daemon.chat("auto").await;
    assert_eq!(
        names(&events),
        ["start", "failover", "delta", "done"],
        "{events:?}"
    );
    let failover = find(&events, "failover");
    assert_eq!(failover["to_backend"], "local");
    assert_eq!(failover["reason"], "cloud_exhausted");
    assert!(failover.get("from_profile").is_none(), "{failover}");
    assert_eq!(daemon.local.hits(), 2);
}

#[tokio::test]
async fn pulse_carries_the_cloud_pool_status() {
    // Local only: an empty list, so the web app shows no pool strip at all.
    let daemon = Daemon::start(Pool::None, None).await;
    assert_eq!(daemon.get("/api/v1/pulse").await["cloud_health"], json!([]));

    let daemon = Daemon::start(Pool::FirstCapped, None).await;
    let pulse = daemon.get("/api/v1/pulse").await;
    let health = pulse["cloud_health"].as_array().expect("cloud_health");
    assert_eq!(health.len(), 2, "{pulse}");
    assert_eq!(health[0]["label"], "Claude-1");
    assert_eq!(health[0]["state"], "active");
    assert_eq!(health[1]["state"], "standby");

    let _ = daemon.chat("force_cloud").await;
    let pulse = daemon.get("/api/v1/pulse").await;
    let health = &pulse["cloud_health"];
    assert_eq!(health[0]["state"], "cooldown");
    assert_eq!(health[0]["kind"], "weekly_cap");
    assert!(health[0]["cooldown_until"].is_string());
    assert_eq!(health[1]["label"], "Claude-2");
    assert_eq!(health[1]["state"], "active");
    assert!(!pulse.to_string().contains(SECRET_STDERR));
}

/// Waits for the background check that follows a turn.
async fn settle(ntfy: &Ntfy, at_least: usize) -> Vec<String> {
    for _ in 0..50 {
        if ntfy.bodies().len() >= at_least {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Long enough for a duplicate to arrive, if one were sent.
    tokio::time::sleep(Duration::from_millis(300)).await;
    ntfy.bodies()
}

#[tokio::test]
async fn an_exhausted_pool_pushes_one_metadata_only_alert_when_opted_in() {
    let (url, ntfy) = Ntfy::spawn().await;
    let daemon = Daemon::start(Pool::AllCapped, Some((&url, true))).await;
    for _ in 0..3 {
        let (events, _) = daemon.chat("auto").await;
        assert!(names(&events).contains(&"done"), "{events:?}");
    }
    let bodies = settle(&ntfy, 1).await;
    assert_eq!(bodies.len(), 1, "repeated turns must not spam: {bodies:?}");
    assert!(bodies[0].contains(CLOUD_EXHAUSTED_BODY), "{bodies:?}");
    for secret in [SECRET_STDERR, "How does X25519", "Claude-1", "sonnet"] {
        assert!(!bodies[0].contains(secret), "{secret} in {bodies:?}");
    }
}

#[tokio::test]
async fn an_exhausted_pool_pushes_nothing_unless_opted_in() {
    let (url, ntfy) = Ntfy::spawn().await;
    let daemon = Daemon::start(Pool::AllCapped, Some((&url, false))).await;
    let _ = daemon.chat("auto").await;
    assert!(settle(&ntfy, 1).await.is_empty());
}
