//! Issue #41 (Tier A) over real HTTP: memories embedded on a loopback Ollama stand-in, recalled
//! by meaning with no word in common, still carrying their stored domain, so a `LocalOnly`
//! memory keeps its turn local and never reaches the cloud. Without a usable embedding model
//! everything works as before, lexically.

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
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use chrono::Utc;
use core_api::{AccessPolicy, AppState, DeviceService, PairingConfig};
use core_router::{
    CloudProviderConfig, CloudProviderKind, LocalBackendKind, LocalProviderConfig, ModelRouter,
    RouterConfig,
};
use core_store::{MemoryFilter, MemoryStore, SqliteStore, StoreKey};
use core_types::{DomainTag, MemoryEntry, PrivacyPolicy, TrustTaint};
use reqwest::Method;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";
const EMBED_MODEL: &str = "nomic-embed-text:latest";
const SECRET: &str = "Meniscus surgery booked with Dr. Okafor";

/// A loopback Ollama: chat over its native `/api/chat` (Issue #74), `/api/tags` and `/api/embed`.
/// Embeddings are a toy semantic space: anything about the knee/leg points one way.
#[derive(Clone)]
struct Ollama {
    embed_status: u16,
    chat_hits: Arc<AtomicUsize>,
    embed_hits: Arc<AtomicUsize>,
    last_chat: Arc<Mutex<String>>,
    /// Every input sent to be embedded.
    embedded: Arc<Mutex<Vec<String>>>,
}

fn toy_vector(text: &str) -> [f32; 3] {
    let lower = text.to_lowercase();
    if ["meniscus", "acl", "knee", "leg"].iter().any(|w| lower.contains(w)) {
        if lower.contains("meniscus") {
            [0.95, 0.05, 0.0]
        } else {
            [0.9, 0.12, 0.03]
        }
    } else if lower.contains("passport") {
        [0.0, 1.0, 0.0]
    } else {
        [0.0, 0.1, 1.0]
    }
}

impl Ollama {
    async fn spawn(embed_status: u16) -> (Self, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let mock = Self {
            embed_status,
            chat_hits: Arc::default(),
            embed_hits: Arc::default(),
            last_chat: Arc::default(),
            embedded: Arc::default(),
        };
        let app = Router::new()
            .route("/api/chat", post(Self::chat))
            .route("/api/tags", get(Self::tags))
            .route("/api/embed", post(Self::embed))
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        (mock, url)
    }

    async fn tags() -> impl IntoResponse {
        let body = json!({ "models": [{ "name": "qwen3:8b" }, { "name": EMBED_MODEL }] });
        ([(header::CONTENT_TYPE, "application/json")], body.to_string())
    }

    async fn embed(State(mock): State<Self>, body: String) -> Response {
        mock.embed_hits.fetch_add(1, Ordering::SeqCst);
        if mock.embed_status != 200 {
            return StatusCode::from_u16(mock.embed_status).expect("status").into_response();
        }
        let request: Value = serde_json::from_str(&body).expect("embed json");
        assert_eq!(request["model"], EMBED_MODEL);
        let input = request["input"].as_str().expect("input").to_owned();
        if input.contains("FAIL_EMBED") {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let vector = toy_vector(&input);
        mock.embedded.lock().expect("lock").push(input);
        let answer = json!({ "model": EMBED_MODEL, "embeddings": [vector] });
        ([(header::CONTENT_TYPE, "application/json")], answer.to_string()).into_response()
    }

    async fn chat(State(mock): State<Self>, body: String) -> impl IntoResponse {
        mock.chat_hits.fetch_add(1, Ordering::SeqCst);
        *mock.last_chat.lock().expect("lock") = body;
        let ndjson = format!(
            "{}\n{}\n",
            json!({"message": {"role": "assistant", "content": "local answer"}, "done": false}),
            json!({"done": true}),
        );
        ([(header::CONTENT_TYPE, "application/x-ndjson")], ndjson)
    }
}

/// An OpenAI-compatible cloud that remembers everything it was sent.
#[derive(Clone, Default)]
struct Cloud {
    hits: Arc<AtomicUsize>,
    bodies: Arc<Mutex<Vec<String>>>,
}

impl Cloud {
    async fn spawn() -> (Self, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let mock = Self::default();
        let app = Router::new()
            .route("/v1/chat/completions", post(Self::chat))
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        (mock, url)
    }

    async fn chat(State(mock): State<Self>, body: String) -> impl IntoResponse {
        mock.hits.fetch_add(1, Ordering::SeqCst);
        mock.bodies.lock().expect("lock").push(body);
        sse("cloud answer")
    }

    fn saw(&self, needle: &str) -> bool {
        self.bodies
            .lock()
            .expect("lock")
            .iter()
            .any(|body| body.to_lowercase().contains(&needle.to_lowercase()))
    }
}

fn sse(text: &str) -> impl IntoResponse {
    let chunk = json!({ "choices": [{ "delta": { "content": text } }] });
    (
        [(header::CONTENT_TYPE, "text/event-stream")],
        format!("data: {chunk}\n\ndata: [DONE]\n\n"),
    )
}

struct Daemon {
    addr: SocketAddr,
    http: reqwest::Client,
    state: AppState,
    store: Arc<SqliteStore>,
    ollama: Ollama,
    cloud: Cloud,
    _dir: TempDir,
}

impl Daemon {
    async fn start(embed_status: u16) -> Self {
        Self::start_at(embed_status, false).await
    }

    /// `unreachable`: the local endpoint is a closed loopback port instead of the stand-in.
    async fn start_at(embed_status: u16, unreachable: bool) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let store = Arc::new(
            SqliteStore::open(dir.path().join("test.db"), StoreKey::generate()).expect("store"),
        );
        let (ollama, mut ollama_url) = Ollama::spawn(embed_status).await;
        if unreachable {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            ollama_url = format!("http://{}", listener.local_addr().expect("address"));
        }
        let (cloud, cloud_url) = Cloud::spawn().await;
        let config = RouterConfig {
            local: LocalProviderConfig {
                backend: LocalBackendKind::Ollama,
                base_url: ollama_url,
                model: "qwen3:8b".to_owned(),
                ..LocalProviderConfig::default()
            },
            cloud: Some(CloudProviderConfig::new(
                CloudProviderKind::OpenAiCompatible,
                &cloud_url,
                "cloud-model",
                "cloud-key",
            )),
            ..RouterConfig::default()
        };
        let router = ModelRouter::new(
            config,
            PrivacyPolicy::default(),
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
        );
        let app_state = state.clone();
        tokio::spawn(async move { axum::serve(listener, core_api::app(app_state)).await });
        Self {
            addr,
            http: reqwest::Client::builder().no_proxy().build().expect("client"),
            state,
            store,
            ollama,
            cloud,
            _dir: dir,
        }
    }

    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("http://{}{path}", self.addr))
            .bearer_auth(TOKEN)
            .timeout(Duration::from_secs(20))
    }

    async fn post(&self, path: &str, data: Value) -> (reqwest::StatusCode, Value) {
        let response = self.request(Method::POST, path).json(&data).send().await.expect("send");
        let status = response.status();
        (status, response.json().await.expect("json"))
    }

    async fn chat(&self, data: &Value) -> Vec<(String, Value)> {
        let response = self.request(Method::POST, "/api/v1/chat").json(data).send().await.expect("send");
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let text = response.text().await.expect("stream");
        text.split("\n\n")
            .filter_map(|block| {
                let (event, data) = block.split_once('\n')?;
                Some((
                    event.strip_prefix("event: ")?.to_owned(),
                    serde_json::from_str(data.strip_prefix("data: ")?).expect("event data"),
                ))
            })
            .collect()
    }

    async fn new_thread(&self) -> Value {
        self.post("/api/v1/threads", json!({ "title": "Chat" })).await.1["id"].clone()
    }

    async fn seed(&self, title: &str, content: &str, domain: DomainTag) -> Uuid {
        let now = Utc::now();
        let entry = MemoryEntry {
            id: Uuid::new_v4(),
            title: title.to_owned(),
            content: content.to_owned(),
            domain,
            trust: TrustTaint::TrustedUser,
            source_refs: Vec::new(),
            embedding: None,
            created_at: now,
            updated_at: now,
        };
        self.store.upsert_memory(&entry).await.expect("memory");
        entry.id
    }
}

/// Issue #41: "anything new about my leg?" shares no word with the stored health memory, yet it
/// is recalled by meaning, the turn is health, answered locally and pinned, and a forced cloud
/// turn about it is refused: not one byte of it reaches the cloud model.
///
/// Fails without semantic recall (`retrieved_count` 0, the memory missing from the local prompt),
/// and fails if a semantically recalled memory lost its stored `health` domain (it would ride
/// along to the cloud on the forced turn).
#[tokio::test]
async fn a_local_only_memory_recalled_by_meaning_never_reaches_the_cloud() {
    let daemon = Daemon::start(200).await;
    daemon.seed("ACL repair", SECRET, DomainTag::Health).await;
    daemon.seed("Passport", "Renew the passport before June", DomainTag::Notes).await;
    assert_eq!(daemon.state.memory_embeddings().backfill_once().await, 2);
    // Only the memory text went to the loopback embedder.
    assert!(daemon.ollama.embedded.lock().expect("lock").iter().any(|i| i.contains(SECRET)));

    // The store alone: zero lexical overlap, recalled through the sealed embedding.
    let query = daemon
        .state
        .memory_embeddings()
        .embed_query("anything new about my leg?")
        .await
        .expect("query vector");
    let lexical = daemon
        .store
        .search_memories_salient("anything new about my leg", &MemoryFilter::default())
        .await
        .expect("salient");
    assert!(lexical.is_empty(), "the test needs zero lexical overlap");
    let hits = daemon
        .store
        .search_memories_hybrid("", Some(&query), &MemoryFilter::default())
        .await
        .expect("hybrid");
    assert_eq!(hits.len(), 1, "the unrelated memory is below the similarity floor");
    assert_eq!(hits[0].entry.content, SECRET);
    assert_eq!(hits[0].entry.domain, DomainTag::Health);

    let thread = daemon.new_thread().await;
    let events = daemon
        .chat(&json!({ "thread_id": thread, "message": "anything new about my leg?" }))
        .await;
    assert_eq!(events[0].0, "start", "{events:?}");
    assert_eq!(events[0].1["backend"], "local", "{events:?}");
    assert_eq!(events[0].1["retrieved_count"], 1, "{events:?}");
    assert!(events[0].1["domains"]
        .as_array()
        .expect("domains")
        .contains(&json!("health")));
    assert_eq!(events[0].1["pinned_local"], true);
    assert!(daemon.ollama.last_chat.lock().expect("lock").contains(SECRET));

    // Forcing the cloud on the same kind of question: refused, nothing sent.
    let forced = json!({
        "thread_id": daemon.new_thread().await,
        "message": "anything new about my leg?",
        "target": "force_cloud",
    });
    let events = daemon.chat(&forced).await;
    let refused = events.iter().any(|(name, data)| name == "error" && data["code"] == "privacy_blocked");
    let stayed_local = events[0].1["backend"] == "local";
    assert!(refused || stayed_local, "{events:?}");
    assert!(!daemon.cloud.saw("Meniscus"), "a LocalOnly memory reached the cloud");
    assert!(!daemon.cloud.saw("Okafor"), "a LocalOnly memory reached the cloud");
}

/// Issue #41: with the embedder failing (`500`), creating a memory still succeeds at once, chat
/// still answers, and recall is lexical as before.
#[tokio::test]
async fn a_failing_embedder_changes_nothing_but_recall_by_meaning() {
    let daemon = Daemon::start(500).await;
    let (status, created) = daemon
        .post(
            "/api/v1/memory",
            json!({ "title": "ACL repair", "content": SECRET, "domain": "health" }),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{created}");
    assert_eq!(daemon.state.memory_embeddings().backfill_once().await, 0);
    assert!(daemon.state.memory_embeddings().embed_query("my leg").await.is_none());

    let thread = daemon.new_thread().await;
    // No word in common: nothing recalled, and no error.
    let events = daemon
        .chat(&json!({ "thread_id": thread, "message": "anything new about my leg?" }))
        .await;
    assert_eq!(events[0].1["retrieved_count"], 0, "{events:?}");
    assert!(events.iter().all(|(name, _)| name != "error"), "{events:?}");
    // A shared word still finds it.
    let events = daemon
        .chat(&json!({ "thread_id": thread, "message": "when is the meniscus surgery?" }))
        .await;
    assert_eq!(events[0].1["retrieved_count"], 1, "{events:?}");
    assert_eq!(events[0].1["backend"], "local", "{events:?}");
}

/// Issue #41: with no Ollama listening at all, a memory write still succeeds and nothing is
/// embedded or waited on.
#[tokio::test]
async fn an_unreachable_ollama_changes_nothing() {
    let daemon = Daemon::start_at(500, true).await;
    let (status, _) = daemon
        .post("/api/v1/memory", json!({ "title": "Note", "content": "Buy oat milk" }))
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    let started = std::time::Instant::now();
    assert_eq!(daemon.state.memory_embeddings().backfill_once().await, 0);
    assert!(daemon.state.memory_embeddings().embed_query("oat milk").await.is_none());
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    assert_eq!(daemon.ollama.embed_hits.load(Ordering::SeqCst), 0);
}

/// Review S2: one memory that fails to embed must not starve older memories in the same batch.
#[tokio::test]
async fn one_failing_memory_does_not_block_older_memories_in_backfill() {
    let daemon = Daemon::start(200).await;
    let now = chrono::Utc::now();
    // Insert directly into the store (no `nudge()` race) with the failing row newer than the healthy one.
    let older = core_types::MemoryEntry {
        id: uuid::Uuid::new_v4(),
        title: "Older".to_owned(),
        content: "passport renewal".to_owned(),
        domain: core_types::DomainTag::Notes,
        trust: core_types::TrustTaint::TrustedUser,
        source_refs: Vec::new(),
        embedding: None,
        created_at: now - chrono::Duration::seconds(10),
        updated_at: now - chrono::Duration::seconds(10),
    };
    let poison = core_types::MemoryEntry {
        id: uuid::Uuid::new_v4(),
        title: "Poison".to_owned(),
        content: "FAIL_EMBED note".to_owned(),
        domain: core_types::DomainTag::Notes,
        trust: core_types::TrustTaint::TrustedUser,
        source_refs: Vec::new(),
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    daemon.store.upsert_memory(&older).await.expect("older");
    daemon.store.upsert_memory(&poison).await.expect("poison");

    let embedded = daemon.state.memory_embeddings().backfill_once().await;
    assert_eq!(embedded, 1, "older healthy memory must still be embedded despite newer failure");
    let remaining = daemon
        .store
        .list_unembedded_memories(EMBED_MODEL, 10)
        .await
        .expect("list");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].title, "Poison");
}
