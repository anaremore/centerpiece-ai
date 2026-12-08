//! Issue #41 (Tier A): the local embedder talks to loopback Ollama only, uses only a genuinely
//! local embedding model, follows no redirect and fails open.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;

use super::*;
use crate::config::LocalProviderConfig;
use crate::local_models::LocalModelInfo;
use core_types::EffortSupport;

/// How the mock answers `/api/embed`.
#[derive(Clone)]
enum EmbedReply {
    Vector(&'static str),
    Status(u16),
    RedirectTo(String),
    Slow(Duration),
    Raw(&'static str),
    Huge,
}

#[derive(Clone)]
struct Mock {
    tags: Arc<Mutex<(u16, String)>>,
    tags_redirect: Option<String>,
    embed: EmbedReply,
    tags_hits: Arc<AtomicUsize>,
    embed_hits: Arc<AtomicUsize>,
    last_body: Arc<Mutex<String>>,
}

struct MockServer {
    url: String,
    mock: Mock,
}

impl MockServer {
    fn tags_hits(&self) -> usize {
        self.mock.tags_hits.load(Ordering::SeqCst)
    }
    fn embed_hits(&self) -> usize {
        self.mock.embed_hits.load(Ordering::SeqCst)
    }
    fn hits(&self) -> usize {
        self.tags_hits() + self.embed_hits()
    }
}

const TAGS: &str = r#"{"models":[{"name":"qwen3:8b"},{"name":"nomic-embed-text:latest"}]}"#;
const VECTOR: &str = r#"{"model":"nomic-embed-text:latest","embeddings":[[0.25,-0.5,0.75]]}"#;

async fn tags(State(mock): State<Mock>) -> Response {
    mock.tags_hits.fetch_add(1, Ordering::SeqCst);
    if let Some(to) = &mock.tags_redirect {
        return (StatusCode::FOUND, [(header::LOCATION, to.clone())]).into_response();
    }
    let (status, body) = mock.tags.lock().expect("lock").clone();
    (StatusCode::from_u16(status).expect("status"), body).into_response()
}

async fn embed(State(mock): State<Mock>, body: String) -> Response {
    mock.embed_hits.fetch_add(1, Ordering::SeqCst);
    *mock.last_body.lock().expect("lock") = body;
    match mock.embed {
        EmbedReply::Vector(v) | EmbedReply::Raw(v) => (StatusCode::OK, v).into_response(),
        EmbedReply::Status(code) => StatusCode::from_u16(code).expect("status").into_response(),
        EmbedReply::RedirectTo(to) => {
            (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, to)]).into_response()
        }
        EmbedReply::Slow(delay) => {
            tokio::time::sleep(delay).await;
            (StatusCode::OK, VECTOR).into_response()
        }
        EmbedReply::Huge => {
            let filler = "0.1,".repeat(MAX_EMBED_BODY_BYTES / 4 + 10);
            (StatusCode::OK, format!(r#"{{"embeddings":[[{filler}0.1]]}}"#)).into_response()
        }
    }
}

async fn spawn_with(tags_body: &str, embed_reply: EmbedReply, tags_redirect: Option<String>) -> MockServer {
    let mock = Mock {
        tags: Arc::new(Mutex::new((200, tags_body.to_owned()))),
        tags_redirect,
        embed: embed_reply,
        tags_hits: Arc::default(),
        embed_hits: Arc::default(),
        last_body: Arc::default(),
    };
    let app = Router::new()
        .route("/api/tags", get(tags))
        .route("/api/embed", post(embed))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await });
    MockServer { url, mock }
}

async fn spawn(embed_reply: EmbedReply) -> MockServer {
    spawn_with(TAGS, embed_reply, None).await
}

fn ollama(base_url: &str) -> LocalProviderConfig {
    LocalProviderConfig {
        backend: LocalBackendKind::Ollama,
        base_url: base_url.to_owned(),
        ..LocalProviderConfig::default()
    }
}

fn info(name: &str) -> LocalModelInfo {
    LocalModelInfo {
        name: name.to_owned(),
        size_bytes: None,
        effort_support: EffortSupport::None,
    }
}

#[tokio::test]
async fn embeds_with_an_installed_local_model_and_caches_the_choice() {
    let server = spawn(EmbedReply::Vector(VECTOR)).await;
    let embedder = LocalEmbedder::new(None).expect("embedder");
    // `/v1` (the OpenAI-compatible root) is stripped for the native API.
    let local = ollama(&format!("{}/v1", server.url));

    let first = embedder.embed(&local, "my knee hurts", QUERY_EMBED_TIMEOUT).await.expect("vector");
    assert_eq!(first.model(), "nomic-embed-text:latest");
    assert_eq!(first.vector(), &[0.25, -0.5, 0.75]);
    let sent: Value = serde_json::from_str(&server.mock.last_body.lock().expect("lock")).expect("json");
    assert_eq!(sent["model"], "nomic-embed-text:latest");
    assert_eq!(sent["input"], "my knee hurts");
    // Issue #53 (`ADR-031`): pinned to the CPU, so the GPU chat model is never evicted.
    assert_eq!(sent["options"]["num_gpu"], 0, "{sent}");
    assert_eq!(sent["options"].as_object().expect("options").len(), 1, "{sent}");

    let second = embedder.embed(&local, "again", QUERY_EMBED_TIMEOUT).await.expect("vector");
    assert_eq!(second.model(), first.model());
    assert_eq!(server.tags_hits(), 1, "the model choice is cached");
    assert_eq!(server.embed_hits(), 2);

    // Long input is cut before it is sent.
    let long = "x".repeat(MAX_EMBED_INPUT_CHARS + 500);
    embedder.embed(&local, &long, QUERY_EMBED_TIMEOUT).await.expect("vector");
    let sent: Value = serde_json::from_str(&server.mock.last_body.lock().expect("lock")).expect("json");
    assert_eq!(sent["input"].as_str().expect("input").len(), MAX_EMBED_INPUT_CHARS);
}

#[tokio::test]
async fn non_loopback_endpoints_are_refused_before_any_request() {
    let embedder = LocalEmbedder::new(None).expect("embedder");
    for url in [
        "https://evil.example",
        "http://192.168.1.5:11434",
        "http://169.254.169.254",
        "http://10.0.0.1:11434/v1",
        "http://localhost.evil.com:11434",
        "http://user@127.0.0.1:11434",
        "http://127.0.0.1:11434/?x=1",
        "file:///etc/passwd",
    ] {
        // Even with the chat endpoint's LAN opt-in: embeddings carry every memory's text.
        let local = LocalProviderConfig {
            allow_non_loopback: true,
            ..ollama(url)
        };
        assert!(embedder_root(&local).is_err(), "{url}");
        let started = Instant::now();
        assert!(embedder.embed(&local, "secret memory text", QUERY_EMBED_TIMEOUT).await.is_none(), "{url}");
        assert!(embedder.model(&local).await.is_none(), "{url}");
        // No connection was even attempted (a blackholed address would take the 2 s connect).
        assert!(started.elapsed() < Duration::from_millis(500), "{url}: {:?}", started.elapsed());
    }

    // llama-server has no embedding API here: refused, the server is never asked.
    let server = spawn(EmbedReply::Vector(VECTOR)).await;
    let llama = LocalProviderConfig {
        backend: LocalBackendKind::LlamaServer,
        base_url: server.url.clone(),
        ..LocalProviderConfig::default()
    };
    assert!(embedder.embed(&llama, "text", QUERY_EMBED_TIMEOUT).await.is_none());
    assert_eq!(server.hits(), 0);
}

#[tokio::test]
async fn redirects_are_never_followed() {
    // A second loopback server stands in for wherever a redirect would lead.
    let elsewhere = spawn(EmbedReply::Vector(VECTOR)).await;

    let server = spawn(EmbedReply::RedirectTo(format!("{}/api/embed", elsewhere.url))).await;
    let embedder = LocalEmbedder::new(None).expect("embedder");
    assert!(embedder.embed(&ollama(&server.url), "text", QUERY_EMBED_TIMEOUT).await.is_none());
    assert_eq!(server.embed_hits(), 1);

    let tags_redirect = spawn_with(TAGS, EmbedReply::Vector(VECTOR), Some(format!("{}/api/tags", elsewhere.url))).await;
    let embedder = LocalEmbedder::new(None).expect("embedder");
    assert!(embedder.embed(&ollama(&tags_redirect.url), "text", QUERY_EMBED_TIMEOUT).await.is_none());
    assert_eq!(tags_redirect.embed_hits(), 0);

    assert_eq!(elsewhere.hits(), 0, "a redirect was followed");
}

#[tokio::test]
async fn cloud_and_remote_models_are_never_used() {
    // Only cloud-tagged or remote-marked embedding models: nothing is embedded, nothing sent.
    let tags = r#"{"models":[
        {"name":"qwen3-embedding:8b-cloud"},
        {"name":"nomic-embed-text:latest","remote_host":"https://ollama.com:443"},
        {"name":"mxbai-embed-large:latest","remote_model":"mxbai-embed-large"}
    ]}"#;
    let server = spawn_with(tags, EmbedReply::Vector(VECTOR), None).await;
    let embedder = LocalEmbedder::new(None).expect("embedder");
    assert!(embedder.embed(&ollama(&server.url), "text", QUERY_EMBED_TIMEOUT).await.is_none());
    assert_eq!(server.embed_hits(), 0);

    // A configured cloud tag is ignored even if the server lists it as local.
    let tags = r#"{"models":[{"name":"nomic-embed-text:cloud"},{"name":"all-minilm:latest"}]}"#;
    let server = spawn_with(tags, EmbedReply::Vector(VECTOR), None).await;
    let embedder = LocalEmbedder::new(Some("nomic-embed-text:cloud".to_owned())).expect("embedder");
    assert_eq!(embedder.model(&ollama(&server.url)).await.as_deref(), Some("all-minilm:latest"));
}

#[tokio::test]
async fn every_failure_is_none_and_fast() {
    let embedder = || LocalEmbedder::new(None).expect("embedder");
    for reply in [
        EmbedReply::Status(404),
        EmbedReply::Status(500),
        EmbedReply::Raw("not json"),
        EmbedReply::Raw(r#"{"embeddings":[]}"#),
        EmbedReply::Raw(r#"{"embeddings":[[]]}"#),
        EmbedReply::Raw(r#"{"embeddings":[["a","b"]]}"#),
        // Overflows `f32`: not finite.
        EmbedReply::Raw(r#"{"embeddings":[[1e39,0.5]]}"#),
        EmbedReply::Huge,
    ] {
        let server = spawn(reply).await;
        assert!(embedder().embed(&ollama(&server.url), "text", QUERY_EMBED_TIMEOUT).await.is_none());
    }

    // Too slow: given up at the deadline.
    let server = spawn(EmbedReply::Slow(Duration::from_secs(5))).await;
    let started = Instant::now();
    assert!(embedder().embed(&ollama(&server.url), "text", Duration::from_millis(300)).await.is_none());
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());

    // No embedding model installed, or `/api/tags` failing.
    let server = spawn_with(r#"{"models":[{"name":"qwen3:8b"}]}"#, EmbedReply::Vector(VECTOR), None).await;
    assert!(embedder().embed(&ollama(&server.url), "text", QUERY_EMBED_TIMEOUT).await.is_none());
    assert_eq!(server.embed_hits(), 0);
    let server = spawn(EmbedReply::Vector(VECTOR)).await;
    *server.mock.tags.lock().expect("lock") = (500, String::new());
    assert!(embedder().embed(&ollama(&server.url), "text", QUERY_EMBED_TIMEOUT).await.is_none());
    assert_eq!(server.embed_hits(), 0);

    // Nothing listening.
    let closed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        format!("http://{}", listener.local_addr().expect("addr"))
    };
    assert!(embedder().embed(&ollama(&closed), "text", QUERY_EMBED_TIMEOUT).await.is_none());

    // Empty text is never sent.
    let server = spawn(EmbedReply::Vector(VECTOR)).await;
    assert!(embedder().embed(&ollama(&server.url), "  ", QUERY_EMBED_TIMEOUT).await.is_none());
    assert_eq!(server.hits(), 0);
}

/// Issue #100 review: a background pass must tell "this input failed" from "the server is gone".
/// Fails if a refused request reads as unreachable (a bad record would stop every table), or a
/// closed port as a per-record failure (an offline server would be retried record after record).
#[tokio::test]
async fn failures_say_whether_the_input_or_the_server_failed() {
    let embedder = LocalEmbedder::new(None).expect("embedder");
    let server = spawn(EmbedReply::Status(500)).await;
    let local = ollama(&server.url);
    assert_eq!(
        embedder.try_embed(&local, "text", MEMORY_EMBED_TIMEOUT).await.err(),
        Some(EmbedFailure::Failed)
    );
    assert_eq!(
        embedder.try_embed(&local, "   ", MEMORY_EMBED_TIMEOUT).await.err(),
        Some(EmbedFailure::Unavailable)
    );
    // The model choice is cached; then the server goes away (a port nothing listens on).
    let closed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("addr")
    };
    let gone = spawn(EmbedReply::Vector(VECTOR)).await;
    let cached = LocalEmbedder::new(None).expect("embedder");
    assert!(cached.try_embed(&ollama(&gone.url), "text", MEMORY_EMBED_TIMEOUT).await.is_ok());
    *cached.cache.lock().expect("lock") = Some(CachedChoice {
        base_url: format!("http://{closed}/"),
        at: Instant::now(),
        model: Some("nomic-embed-text:latest".to_owned()),
    });
    assert_eq!(
        cached.try_embed(&ollama(&format!("http://{closed}")), "text", MEMORY_EMBED_TIMEOUT).await.err(),
        Some(EmbedFailure::Unreachable)
    );
    // No embedding model at all.
    let bare = spawn_with(r#"{"models":[{"name":"qwen3:8b"}]}"#, EmbedReply::Vector(VECTOR), None).await;
    assert_eq!(
        embedder.try_embed(&ollama(&bare.url), "text", MEMORY_EMBED_TIMEOUT).await.err(),
        Some(EmbedFailure::Unavailable)
    );
}

#[test]
fn the_configured_model_wins_then_the_preferred_families() {
    let installed = [info("qwen3:8b"), info("all-minilm:l6-v2"), info("mxbai-embed-large:latest")];
    assert_eq!(choose_embedding_model(&installed, None).as_deref(), Some("mxbai-embed-large:latest"));
    assert_eq!(
        choose_embedding_model(&installed, Some("all-minilm:l6-v2")).as_deref(),
        Some("all-minilm:l6-v2")
    );
    // `x` means `x:latest`, stored under the installed name.
    assert_eq!(
        choose_embedding_model(&installed, Some("mxbai-embed-large")).as_deref(),
        Some("mxbai-embed-large:latest")
    );
    // Configured but not installed: the preferred families still apply.
    assert_eq!(
        choose_embedding_model(&installed, Some("bge-m3")).as_deref(),
        Some("mxbai-embed-large:latest")
    );
    // A chat model is never picked as an embedder.
    assert_eq!(choose_embedding_model(&[info("qwen3:8b")], None), None);
    assert_eq!(choose_embedding_model(&[info("nomic-embed-text:v1.5-cloud")], None), None);
}
