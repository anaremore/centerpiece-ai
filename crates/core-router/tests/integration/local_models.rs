//! Issue #9d: local model discovery and choice, reasoning progress, and actionable local errors.
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use core_router::{
    list_local_models, local_models_client, LocalBackendKind, LocalProviderConfig, ModelRouter,
    RouteRequest, RouteTarget, RouterConfig, RouterError, SelectedBackend, StreamChunk,
    MAX_LOCAL_MODELS_BODY_BYTES,
};
use core_store::{SqliteStore, StoreKey, ThreadStore};
use core_types::{ChatThread, DomainTag, PrivacyPolicy, TrustTaint};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Clone, Default)]
struct Mock {
    hits: Arc<AtomicUsize>,
    bodies: Arc<Mutex<Vec<Value>>>,
}

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    format!("http://{addr}")
}

/// A local server whose chat answer thinks first, and which lists some models.
async fn thinking_server(models: Value) -> (String, Mock) {
    let mock = Mock::default();
    let mut sse = String::new();
    for delta in [
        json!({"reasoning": "The user greets me. "}),
        json!({"reasoning_content": "I should greet back."}),
        json!({"content": "Hello"}),
        json!({"content": " there!"}),
    ] {
        sse.push_str(&format!(
            "data: {}\n\n",
            json!({"choices": [{"delta": delta}]})
        ));
    }
    sse.push_str("data: [DONE]\n\n");
    // Issue #74: the same answer as Ollama's native `/api/chat` streams it (NDJSON).
    let mut ndjson = String::new();
    for message in [
        json!({"role": "assistant", "content": "", "thinking": "The user greets me. "}),
        json!({"role": "assistant", "content": "", "thinking": "I should greet back."}),
        json!({"role": "assistant", "content": "Hello"}),
        json!({"role": "assistant", "content": " there!"}),
    ] {
        ndjson.push_str(&format!("{}\n", json!({"message": message, "done": false})));
    }
    ndjson.push_str(&format!(
        "{}\n",
        json!({"done": true, "prompt_eval_count": 12, "eval_count": 3})
    ));
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(
                move |State(mock): State<Mock>, Json(body): Json<Value>| async move {
                    mock.hits.fetch_add(1, Ordering::SeqCst);
                    mock.bodies.lock().await.push(body);
                    ([("content-type", "text/event-stream")], sse.clone())
                },
            ),
        )
        .route(
            "/api/chat",
            post(
                move |State(mock): State<Mock>, Json(body): Json<Value>| async move {
                    mock.hits.fetch_add(1, Ordering::SeqCst);
                    mock.bodies.lock().await.push(body);
                    ([("content-type", "application/x-ndjson")], ndjson.clone())
                },
            ),
        )
        .route(
            "/api/tags",
            get(move |State(mock): State<Mock>| {
                let models = models.clone();
                async move {
                    mock.hits.fetch_add(1, Ordering::SeqCst);
                    Json(models)
                }
            }),
        )
        .with_state(mock.clone());
    (serve(app).await, mock)
}

struct Harness {
    _dir: TempDir,
    store: Arc<SqliteStore>,
    router: ModelRouter,
}

fn local(base_url: &str, backend: LocalBackendKind) -> LocalProviderConfig {
    LocalProviderConfig {
        backend,
        base_url: base_url.to_owned(),
        model: "qwen3:8b".to_owned(),
        ..Default::default()
    }
}

fn harness(config: LocalProviderConfig) -> Harness {
    let dir = TempDir::new().expect("dir");
    let store = Arc::new(
        SqliteStore::open(dir.path().join("t.db"), StoreKey::from_bytes([3; 32])).expect("store"),
    );
    let router = ModelRouter::new(
        RouterConfig {
            local: config,
            cloud: None,
            ..Default::default()
        },
        PrivacyPolicy::default(),
        store.clone(),
        store.clone(),
    )
    .expect("router");
    Harness {
        _dir: dir,
        store,
        router,
    }
}

/// Another router over the same store, with a different local configuration.
fn harness_with_store(config: LocalProviderConfig, harness: &Harness) -> ModelRouter {
    ModelRouter::new(
        RouterConfig {
            local: config,
            cloud: None,
            ..Default::default()
        },
        PrivacyPolicy::default(),
        harness.store.clone(),
        harness.store.clone(),
    )
    .expect("router")
}

impl Harness {
    async fn request(&self) -> RouteRequest {
        let now = Utc::now();
        let thread = ChatThread {
            id: Uuid::new_v4(),
            title: "t".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        };
        self.store.create_thread(&thread).await.expect("thread");
        let mut request =
            RouteRequest::new(thread.id, "hi", [DomainTag::Notes], TrustTaint::TrustedUser);
        request.target = RouteTarget::ForceLocal;
        request
    }
}

#[tokio::test]
async fn reasoning_streams_as_progress_and_is_not_stored() {
    let (url, _mock) = thinking_server(json!({"models": []})).await;
    let harness = harness(local(&url, LocalBackendKind::Ollama));
    let request = harness.request().await;
    let thread_id = request.thread_id;

    let mut stream = harness.router.route_stream(request).await.expect("routed");
    let mut reasoning = String::new();
    let mut answer = String::new();
    while let Some(chunk) = stream.next_chunk().await {
        match chunk.expect("chunk") {
            StreamChunk::ReasoningDelta(text) => {
                assert!(answer.is_empty(), "thinking comes first");
                reasoning.push_str(&text);
            }
            StreamChunk::TextDelta(text) => answer.push_str(&text),
            StreamChunk::Done => break,
            _ => {}
        }
    }
    assert_eq!(reasoning, "The user greets me. I should greet back.");
    assert_eq!(answer, "Hello there!");
    assert_eq!(stream.accumulated_text(), "Hello there!");
    stream.persist_turn().await.expect("persist");

    let stored = harness
        .store
        .list_messages(thread_id, None)
        .await
        .expect("messages");
    assert_eq!(stored.last().expect("answer").content, "Hello there!");
    assert!(!stored.iter().any(|m| m.content.contains("greet back")));
}

#[tokio::test]
async fn a_turn_can_pick_another_installed_model_but_never_a_cloud_tag() {
    let tags = json!({"models": [{"name": "qwen3:8b"}, {"name": "llama3.2:3b"}]});
    let (url, mock) = thinking_server(tags).await;
    let harness = harness(local(&url, LocalBackendKind::Ollama));

    let mut request = harness.request().await;
    request.local_model = Some("llama3.2:3b".to_owned());
    let turn = harness
        .router
        .route_stream(request)
        .await
        .expect("routed")
        .collect_and_persist()
        .await
        .expect("reply");
    assert_eq!(turn.decision.backend, SelectedBackend::Local);
    assert_eq!(turn.decision.model, "llama3.2:3b");
    assert_eq!(mock.bodies.lock().await[0]["model"], "llama3.2:3b");

    // Without a choice, the configured model is used.
    let request = harness.request().await;
    let turn = harness
        .router
        .route_stream(request)
        .await
        .expect("routed")
        .collect_and_persist()
        .await
        .expect("reply");
    assert_eq!(turn.decision.model, "qwen3:8b");
    assert_eq!(mock.bodies.lock().await[1]["model"], "qwen3:8b");

    for cloud in ["gpt-oss:120b-cloud", "qwen3-coder:480b-cloud", "x:cloud"] {
        let mut request = harness.request().await;
        request.local_model = Some(cloud.to_owned());
        assert!(matches!(
            harness.router.route_stream(request).await,
            Err(RouterError::CloudPassthroughModelRejected { .. })
        ));
    }
    assert_eq!(
        mock.bodies.lock().await.len(),
        2,
        "only the two good turns ran"
    );
}

/// Ollama marks models it runs on someone else's servers with `remote_host` / `remote_model`,
/// whatever they are called. Such a model is a cloud model and is never used as a local one.
const TAGS_WITH_REMOTE_MODELS: &str = r#"{"models": [
    {"name": "qwen3:8b"},
    {"name": "llama3.2:3b"},
    {"name": "deepseek-v3.1:671b", "remote_host": "https://ollama.com:443", "remote_model": "deepseek-v3.1:671b"},
    {"name": "glm-4.6", "model": "glm-4.6", "remote_model": "glm-4.6"}
]}"#;

#[tokio::test]
async fn a_model_ollama_runs_remotely_is_refused_before_anything_is_stored() {
    let tags: Value = serde_json::from_str(TAGS_WITH_REMOTE_MODELS).expect("tags");
    let (url, mock) = thinking_server(tags).await;
    let harness = harness(local(&url, LocalBackendKind::Ollama));

    // Chosen for a turn: remote ones (with or without `:latest`) and ones that are not installed.
    for model in [
        "deepseek-v3.1:671b",
        "glm-4.6",
        "glm-4.6:latest",
        "mistral:7b",
    ] {
        let mut request = harness.request().await;
        let thread_id = request.thread_id;
        request.local_model = Some(model.to_owned());
        let result = harness.router.route_stream(request).await;
        assert!(
            matches!(
                result,
                Err(RouterError::CloudPassthroughModelRejected { .. })
            ),
            "{model}"
        );
        let stored = harness
            .store
            .list_messages(thread_id, None)
            .await
            .expect("messages");
        assert!(stored.is_empty(), "{model}: nothing stored");
    }
    // The installed one still works.
    let mut request = harness.request().await;
    request.local_model = Some("llama3.2:3b".to_owned());
    harness
        .router
        .route_stream(request)
        .await
        .expect("installed model")
        .collect_and_persist()
        .await
        .expect("reply");
    let bodies = mock.bodies.lock().await;
    assert_eq!(
        bodies.len(),
        1,
        "only the installed model was ever sent a prompt"
    );
    assert_eq!(bodies[0]["model"], "llama3.2:3b");
    drop(bodies);

    // Configured as the default, a remote model is refused too.
    let mut config = local(&url, LocalBackendKind::Ollama);
    config.model = "deepseek-v3.1:671b".to_owned();
    let remote_default = harness_with_store(config, &harness);
    let request = harness.request().await;
    assert!(matches!(
        remote_default.route_stream(request).await,
        Err(RouterError::CloudPassthroughModelRejected { .. })
    ));
    assert_eq!(mock.bodies.lock().await.len(), 1);
}

#[tokio::test]
async fn a_chosen_model_is_refused_when_ollama_cannot_be_asked_about_it() {
    // Answers chats, but has no model list.
    let mock = Mock::default();
    let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}

data: [DONE]

";
    let ndjson = "{\"message\":{\"role\":\"assistant\",\"content\":\"ok\"},\"done\":false}\n{\"done\":true}\n";
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(
                move |State(mock): State<Mock>, Json(body): Json<Value>| async move {
                    mock.bodies.lock().await.push(body);
                    ([("content-type", "text/event-stream")], sse)
                },
            ),
        )
        .route(
            "/api/chat",
            post(
                move |State(mock): State<Mock>, Json(body): Json<Value>| async move {
                    mock.bodies.lock().await.push(body);
                    ([("content-type", "application/x-ndjson")], ndjson)
                },
            ),
        )
        .with_state(mock.clone());
    let url = serve(app).await;
    let harness = harness(local(&url, LocalBackendKind::Ollama));

    let mut request = harness.request().await;
    request.local_model = Some("llama3.2:3b".to_owned());
    assert!(matches!(
        harness.router.route_stream(request).await,
        Err(RouterError::CloudPassthroughModelRejected { .. })
    ));
    assert!(mock.bodies.lock().await.is_empty());

    // The configured model was checked when the daemon started, so it keeps working.
    let request = harness.request().await;
    harness
        .router
        .route_stream(request)
        .await
        .expect("default model")
        .collect_and_persist()
        .await
        .expect("reply");
    assert_eq!(mock.bodies.lock().await.len(), 1);
}

#[tokio::test]
async fn a_model_ollama_does_not_have_gets_an_actionable_error() {
    let not_found = || async {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "model \"qwen3:8b\" not found, try pulling it first"})),
        )
    };
    // Issue #74: Ollama is asked on its native `/api/chat`, `llama-server` on the OpenAI route.
    let app = Router::new()
        .route("/api/chat", post(not_found))
        .route("/v1/chat/completions", post(not_found));
    let url = serve(app).await;

    let ollama = harness(local(&url, LocalBackendKind::Ollama));
    let request = ollama.request().await;
    let Err(err) = ollama.router.route_stream(request).await else {
        panic!("a missing model must fail");
    };
    assert!(matches!(err, RouterError::LocalModelNotFound { .. }));
    assert_eq!(
        err.to_string(),
        "local model 'qwen3:8b' was not found on the local server (check installed models)"
    );

    // llama-server serves one model whatever the name says: a 404 there means something else.
    let llama = harness(local(&url, LocalBackendKind::LlamaServer));
    let request = llama.request().await;
    let Err(err) = llama.router.route_stream(request).await else {
        panic!("must fail");
    };
    assert!(matches!(err, RouterError::Http(_)), "{err}");
}

#[tokio::test]
async fn installed_models_are_listed_without_cloud_tags() {
    let models = json!({"models": [
        {"name": "qwen3:8b", "size": 5_225_388_164_u64},
        {"name": "gpt-oss:120b-cloud", "size": 384},
        {"name": "qwen3-coder:480b-cloud"},
        {"name": "deepseek-v3.1:671b", "remote_host": "https://ollama.com:443"},
        {"name": "llama3.2:3b", "size": 2_019_393_189_u64},
    ]});
    let (url, _mock) = thinking_server(models).await;
    let client = local_models_client().expect("client");
    let listed = list_local_models(&client, &local(&url, LocalBackendKind::Ollama))
        .await
        .expect("listed");
    let names: Vec<&str> = listed.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["qwen3:8b", "llama3.2:3b"]);
    assert_eq!(listed[0].size_bytes, Some(5_225_388_164));

    let harness = harness(local(&url, LocalBackendKind::Ollama));
    let report = harness.router.local_models().await;
    assert!(report.reachable);
    assert_eq!(report.default_model, "qwen3:8b");
    assert_eq!(report.models, listed);

    // llama-server's OpenAI-compatible list.
    let app = Router::new().route(
        "/v1/models",
        get(|| async { Json(json!({"data": [{"id": "gemma3-12b.gguf"}, {"id": "x:cloud"}]})) }),
    );
    let url = serve(app).await;
    let listed = list_local_models(&client, &local(&url, LocalBackendKind::LlamaServer))
        .await
        .expect("listed");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "gemma3-12b.gguf");
}

#[tokio::test]
async fn listing_stays_on_loopback_follows_no_redirect_and_reads_a_bounded_answer() {
    let client = local_models_client().expect("client");

    // A redirect to a server that would answer is not followed.
    let (target, target_mock) = thinking_server(json!({"models": [{"name": "qwen3:8b"}]})).await;
    let location = format!("{target}/api/tags");
    let app = Router::new().route(
        "/api/tags",
        get(move || {
            let location = location.clone();
            async move { (StatusCode::FOUND, [(header::LOCATION, location)]) }
        }),
    );
    let redirecting = serve(app).await;
    let err = list_local_models(&client, &local(&redirecting, LocalBackendKind::Ollama))
        .await
        .expect_err("redirect refused");
    assert!(err.to_string().contains("302"), "{err}");
    assert_eq!(target_mock.hits.load(Ordering::SeqCst), 0);

    // Not loopback: refused before any connection is made.
    for remote in ["http://192.168.1.20:11434", "http://ollama.example:11434"] {
        assert!(matches!(
            list_local_models(&client, &local(remote, LocalBackendKind::Ollama)).await,
            Err(RouterError::InvalidLocalEndpoint { .. })
        ));
    }

    // An oversized answer is cut off, with or without a declared length.
    let huge = "x".repeat(MAX_LOCAL_MODELS_BODY_BYTES + 1);
    let app = Router::new().route(
        "/api/tags",
        get(move || {
            let huge = huge.clone();
            async move { huge }
        }),
    );
    let url = serve(app).await;
    let err = list_local_models(&client, &local(&url, LocalBackendKind::Ollama))
        .await
        .expect_err("too large");
    assert!(err.to_string().contains("larger than"), "{err}");

    let app = Router::new().route(
        "/api/tags",
        get(|| async {
            let chunks = (0..300).map(|_| Ok::<_, std::io::Error>(vec![b' '; 1024]));
            axum::body::Body::from_stream(futures_util::stream::iter(chunks)).into_response()
        }),
    );
    let url = serve(app).await;
    let err = list_local_models(&client, &local(&url, LocalBackendKind::Ollama))
        .await
        .expect_err("too large");
    assert!(err.to_string().contains("larger than"), "{err}");

    // A server that is not running gives an empty, unreachable report, not an error.
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        format!("http://{}", listener.local_addr().expect("addr"))
    };
    let harness = harness(local(&closed, LocalBackendKind::Ollama));
    let report = harness.router.local_models().await;
    assert!(!report.reachable);
    assert!(report.models.is_empty());
}

/// Issue #9e (ADR-014): the local endpoint changes live, for the next turn, and only to a loopback
/// endpoint with a local model tag.
#[tokio::test]
async fn the_local_endpoint_is_replaced_live_and_only_with_a_loopback_one() {
    let tags = json!({"models": [{"name": "qwen3:8b"}]});
    let (first_url, first) = thinking_server(tags.clone()).await;
    let (second_url, second) = thinking_server(tags).await;
    let harness = harness(local(&first_url, LocalBackendKind::Ollama));

    let turn = harness.router.route_stream(harness.request().await).await;
    turn.expect("routed").collect_and_persist().await.expect("turn");
    let first_hits = first.hits.load(Ordering::SeqCst);
    assert!(first_hits > 0);

    harness
        .router
        .update_local_config(local(&second_url, LocalBackendKind::Ollama))
        .expect("loopback endpoint");
    let turn = harness.router.route_stream(harness.request().await).await;
    turn.expect("routed").collect_and_persist().await.expect("turn");
    assert!(second.hits.load(Ordering::SeqCst) > 0, "the new endpoint answers");
    assert_eq!(first.hits.load(Ordering::SeqCst), first_hits, "the old one is left alone");

    for bad in [
        local("http://10.0.0.5:11434", LocalBackendKind::Ollama),
        local("http://localhost.evil.example:11434", LocalBackendKind::Ollama),
        LocalProviderConfig {
            model: "gpt-oss:120b-cloud".to_owned(),
            ..local(&second_url, LocalBackendKind::Ollama)
        },
    ] {
        assert!(harness.router.update_local_config(bad).is_err());
    }
    assert_eq!(harness.router.local_config().base_url, second_url);
    assert_eq!(harness.router.local_models().await.default_model, "qwen3:8b");
}
