//! Issue #63a (`ADR-040`): `stream_options.include_usage` with its `400` fallback, official BYOK
//! rate-limit headers, and one zero-PII `usage_events` row per settled turn.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{Duration, Utc};
use core_router::{
    CloudProviderConfig, CloudProviderKind, LocalBackendKind, LocalProviderConfig, ModelRouter,
    RouteRequest, RouteTarget, RouterConfig, SelectedBackend,
};
use core_store::{
    SqliteStore, StoreKey, ThreadStore, UsageLane, UsageStore, UsageSummary,
};
use core_types::{ChatThread, DomainTag, PrivacyPolicy, TrustTaint};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

/// One scripted answer: status, extra headers and body.
#[derive(Clone)]
struct Reply(StatusCode, Vec<(&'static str, &'static str)>, String);

fn sse(chunks: &[Value]) -> String {
    let mut out = String::new();
    for chunk in chunks {
        out.push_str(&format!("data: {chunk}\n\n"));
    }
    out.push_str("data: [DONE]\n\n");
    out
}

fn answer(text: &str, usage: Option<Value>) -> Reply {
    let mut chunks = vec![json!({ "choices": [{ "delta": { "content": text } }], "usage": null })];
    if let Some(usage) = usage {
        chunks.push(json!({ "choices": [], "usage": usage }));
    }
    Reply(StatusCode::OK, Vec::new(), sse(&chunks))
}

#[derive(Clone, Default)]
struct Server {
    script: Arc<Mutex<VecDeque<Reply>>>,
    bodies: Arc<Mutex<Vec<Value>>>,
}

impl Server {
    async fn spawn(script: Vec<Reply>) -> (String, Self) {
        let server = Self {
            script: Arc::new(Mutex::new(script.into())),
            bodies: Arc::default(),
        };
        let app = Router::new()
            .route("/v1/chat/completions", post(Self::complete))
            .with_state(server.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move { axum::serve(listener, app).await });
        (format!("http://{addr}"), server)
    }

    async fn complete(State(server): State<Self>, Json(body): Json<Value>) -> Response {
        server.bodies.lock().await.push(body);
        let Reply(status, headers, body) = server
            .script
            .lock()
            .await
            .pop_front()
            .unwrap_or_else(|| answer("unscripted", None));
        let mut map = HeaderMap::new();
        map.insert("content-type", HeaderValue::from_static("text/event-stream"));
        for (name, value) in headers {
            map.insert(name, HeaderValue::from_static(value));
        }
        (status, map, body).into_response()
    }

    async fn bodies(&self) -> Vec<Value> {
        self.bodies.lock().await.clone()
    }
}

struct Rig {
    router: ModelRouter,
    store: Arc<SqliteStore>,
    local: Server,
    cloud: Server,
}

async fn rig(local: Vec<Reply>, cloud: Vec<Reply>) -> Rig {
    let store =
        Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([0x63; 32])).expect("store"));
    let (local_url, local_server) = Server::spawn(local).await;
    let (cloud_url, cloud_server) = Server::spawn(cloud).await;
    let config = RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: local_url,
            model: "qwen3:8b".to_owned(),
            ..Default::default()
        },
        cloud: Some(CloudProviderConfig::new(
            CloudProviderKind::OpenAiCompatible,
            cloud_url,
            "gpt-test",
            "sk-test",
        )),
        request_timeout_secs: 30,
    };
    let policy = PrivacyPolicy {
        monthly_cloud_budget_usd: 10.0,
        ..PrivacyPolicy::default()
    };
    let router = ModelRouter::new(config, policy, Arc::clone(&store) as _, Arc::clone(&store) as _)
        .expect("router");
    router.set_usage_store(Arc::clone(&store) as _);
    Rig {
        router,
        store,
        local: local_server,
        cloud: cloud_server,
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

fn request(thread_id: Uuid, target: RouteTarget) -> RouteRequest {
    let mut req = RouteRequest::new(
        thread_id,
        "What is the tallest mountain?",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    req.target = target;
    req
}

async fn summary(store: &SqliteStore) -> UsageSummary {
    store
        .query_usage_summary(Utc::now() - Duration::days(1), 3600)
        .await
        .expect("summary")
}

/// A local server that refuses `stream_options` by name gets the turn once more without it; the
/// turn is recorded with estimated tokens. Fails without the fallback: the turn errors.
#[tokio::test]
async fn a_server_refusing_stream_options_gets_the_turn_without_it() {
    let refusal = Reply(
        StatusCode::BAD_REQUEST,
        Vec::new(),
        json!({ "error": { "message": "Unrecognized request argument supplied: stream_options" } })
            .to_string(),
    );
    let rig = rig(vec![refusal, answer("Everest.", None)], Vec::new()).await;
    let thread_id = thread(&rig.store).await;
    let turn = rig
        .router
        .route_stream(request(thread_id, RouteTarget::ForceLocal))
        .await
        .expect("route")
        .collect_and_persist()
        .await
        .expect("turn");
    assert_eq!(turn.content, "Everest.");
    assert_eq!(turn.decision.profile_label, None);

    let bodies = rig.local.bodies().await;
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0]["stream_options"], json!({ "include_usage": true }));
    assert!(bodies[1].get("stream_options").is_none(), "{}", bodies[1]);

    let summary = summary(&rig.store).await;
    assert_eq!(summary.totals.turns, 1);
    let local = summary.lane(UsageLane::Local);
    assert_eq!(local.estimated_turns, 1);
    assert!(local.prompt_tokens > 0, "estimated from the prompt");
    assert_eq!(summary.by_profile[0].provider_kind, "llama_server");
    assert_eq!(summary.by_profile[0].profile_label, "local");
}

/// Any other `400` fails as before, with no second request. Fails with a blind retry: the second
/// (scripted) answer would be taken.
#[tokio::test]
async fn any_other_bad_request_is_not_retried() {
    let refusal = Reply(
        StatusCode::BAD_REQUEST,
        Vec::new(),
        json!({ "error": { "message": "context window exceeded" } }).to_string(),
    );
    let rig = rig(vec![refusal, answer("should not be sent", None)], Vec::new()).await;
    let thread_id = thread(&rig.store).await;
    let routed = rig
        .router
        .route_stream(request(thread_id, RouteTarget::ForceLocal))
        .await;
    assert!(routed.is_err());
    assert_eq!(rig.local.bodies().await.len(), 1);
}

/// A BYOK cloud turn: the reported usage (with its cached prefix) and the official rate-limit
/// headers are kept; the ledger row is priced from the reported tokens and names the backend.
#[tokio::test]
async fn a_byok_turn_keeps_reported_usage_and_official_rate_limits() {
    let mut reply = answer(
        "Mount Everest.",
        Some(json!({
            "prompt_tokens": 1200,
            "completion_tokens": 40,
            "prompt_tokens_details": { "cached_tokens": 1000 }
        })),
    );
    reply.1 = vec![
        ("x-ratelimit-limit-requests", "60"),
        ("x-ratelimit-remaining-requests", "59"),
        ("x-ratelimit-reset-requests", "1s"),
        ("x-ratelimit-limit-tokens", "150000"),
        ("x-ratelimit-remaining-tokens", "148760"),
        ("x-ratelimit-reset-tokens", "6m0s"),
        // Not a rate-limit header: never read.
        ("x-request-id", "req_secret_123"),
    ];
    let rig = rig(Vec::new(), vec![reply]).await;
    let thread_id = thread(&rig.store).await;
    let before = Utc::now();
    let turn = rig
        .router
        .route_stream(request(thread_id, RouteTarget::ForceCloud))
        .await
        .expect("route")
        .collect_and_persist()
        .await
        .expect("turn");
    assert_eq!(turn.decision.backend, SelectedBackend::Cloud);
    assert_eq!(turn.decision.profile_label.as_deref(), Some("open_ai_compatible"));
    assert_eq!(
        rig.cloud.bodies().await[0]["stream_options"],
        json!({ "include_usage": true })
    );

    let limits = rig.router.official_rate_limits();
    assert_eq!(limits.len(), 1);
    let limit = &limits[0];
    assert_eq!(limit.provider, "open_ai_compatible");
    assert_eq!(limit.requests_remaining, Some(59));
    assert_eq!(limit.tokens_limit, Some(150_000));
    assert!(limit.tokens_reset_at.expect("reset") >= before + Duration::minutes(6));
    assert!(!serde_json::to_string(limit).expect("json").contains("req_secret"));

    let summary = summary(&rig.store).await;
    let cloud = summary.lane(UsageLane::CloudApi);
    assert_eq!(cloud.turns, 1);
    assert_eq!(cloud.prompt_tokens, 1200);
    assert_eq!(cloud.cached_tokens, 1000);
    assert_eq!(cloud.completion_tokens, 40);
    assert_eq!(cloud.estimated_turns, 0);
    // $3 / $15 per million tokens: 1200 * 3 + 40 * 15 micro-USD.
    assert_eq!(cloud.cost_micro_usd, 4_200);
    assert_eq!(summary.by_profile[0].profile_label, "open_ai_compatible");
    let spent = rig.router.spent_this_month().await.expect("spent");
    assert!((spent - 0.0042).abs() < 1e-9, "{spent}");
}

/// A turn the caller drops without settling (a client that hung up) still gets its one row, from
/// `Drop`; a settled turn is never recorded twice.
#[tokio::test]
async fn a_dropped_turn_is_still_recorded_once() {
    let rig = rig(
        vec![answer("one", None), answer("two", None)],
        Vec::new(),
    )
    .await;
    let thread_id = thread(&rig.store).await;
    let mut stream = rig
        .router
        .route_stream(request(thread_id, RouteTarget::ForceLocal))
        .await
        .expect("route");
    let _ = stream.next_chunk().await;
    drop(stream);
    let mut settled = rig
        .router
        .route_stream(request(thread_id, RouteTarget::ForceLocal))
        .await
        .expect("route");
    while let Some(chunk) = settled.next_chunk().await {
        if chunk.is_err() {
            break;
        }
    }
    settled.settle_usage().await;
    settled.settle_usage().await;
    drop(settled);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let turns = summary(&rig.store).await.totals.turns;
        if turns == 2 {
            break;
        }
        assert!(turns < 2, "never twice");
        assert!(std::time::Instant::now() < deadline, "the dropped turn was never recorded");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let summary = summary(&rig.store).await;
    assert_eq!(
        summary.by_profile.len(),
        1,
        "both are the same local profile: {:?}",
        summary.by_profile
    );
}
