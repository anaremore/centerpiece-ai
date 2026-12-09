//! Issue #12d: Living System Prompts through the real router.
use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, TimeZone, Utc};
use core_router::{
    Clock, CloudProviderConfig, CloudProviderKind, LocalBackendKind, LocalProviderConfig,
    ModelRouter, RouteRequest, RouterConfig, SelectedBackend,
};
use core_store::{ProfileStore, SqliteStore, StoreKey, ThreadStore};
use core_types::{
    ChatThread, DomainTag, OsTopology, PrivacyPolicy, TrustTaint, TrustedProposalSource, APP_NAME,
};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

/// A clock the test moves between turns.
struct StepClock(std::sync::Mutex<DateTime<Utc>>);

impl Clock for StepClock {
    fn now(&self) -> DateTime<Utc> {
        let mut now = self.0.lock().unwrap();
        *now += chrono::Duration::seconds(97);
        *now
    }
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<Value>>>);

async fn handler(State(captured): State<Captured>, Json(body): Json<Value>) -> Response {
    captured.0.lock().await.push(body);
    let chunk = json!({ "choices": [{ "delta": { "content": "ok" } }] });
    (
        StatusCode::OK,
        [("content-type", "text/event-stream")],
        format!("data: {chunk}\n\ndata: [DONE]\n\n"),
    )
        .into_response()
}

async fn mock() -> (String, Captured) {
    let captured = Captured::default();
    let app = Router::new()
        .route("/v1/chat/completions", post(handler))
        .with_state(captured.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    (format!("http://{addr}"), captured)
}

fn store() -> Arc<SqliteStore> {
    Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([9; 32])).expect("store"))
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

fn witness() -> TrustedProposalSource {
    TrustedProposalSource::from_loopback_chat(TrustTaint::TrustedUser).expect("trusted")
}

async fn seed_profile(store: &SqliteStore) {
    let now = Utc::now();
    store
        .add_style_directive(&witness(), "Keep QuickChat answers brief", now)
        .await
        .unwrap();
    store
        .create_user_goal(
            &witness(),
            DomainTag::Finance,
            "keep dining out under $400/mo",
            now,
        )
        .await
        .unwrap();
    store
        .create_user_goal(&witness(), DomainTag::Health, "walk 8000 steps a day", now)
        .await
        .unwrap();
}

fn content(body: &Value, index: usize) -> String {
    body["messages"][index]["content"]
        .as_str()
        .expect("content")
        .to_owned()
}

fn last_content(body: &Value) -> String {
    let messages = body["messages"].as_array().expect("messages");
    messages.last().expect("last")["content"]
        .as_str()
        .expect("content")
        .to_owned()
}

/// Invariant (#12d): Zone 1 is byte-identical across consecutive turns (warm KV-cache prefix),
/// although the clock, the history and the user message all change.
#[tokio::test]
async fn zone1_is_byte_stable_across_turns() {
    let store = store();
    seed_profile(&store).await;
    let (local_url, captured) = mock().await;
    let config = RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: local_url,
            model: "qwen3.5:9b".to_owned(),
            ..Default::default()
        },
        cloud: None,
        request_timeout_secs: 30,
    };
    let clock = Arc::new(StepClock(std::sync::Mutex::new(
        Utc.with_ymd_and_hms(2026, 12, 4, 8, 0, 0).unwrap(),
    )));
    let router = ModelRouter::with_clock(
        config,
        PrivacyPolicy::default(),
        store.clone(),
        store.clone(),
        clock,
    )
    .expect("router");
    router.set_profile_store(store.clone());
    router.set_os_topology(OsTopology {
        connector_domains: BTreeSet::from([DomainTag::Calendar, DomainTag::Finance]),
        scheduler: true,
        mcp_tool_domains: BTreeSet::from([DomainTag::Notes]),
        local_stt: true,
    });

    let thread_id = thread(&store).await;
    for message in [
        "How should I plan dinner tonight?",
        "And tomorrow, any budget tips?",
    ] {
        router
            .route_stream(RouteRequest::new(
                thread_id,
                message,
                [DomainTag::Finance],
                TrustTaint::TrustedUser,
            ))
            .await
            .expect("route")
            .collect_and_persist()
            .await
            .expect("turn");
    }

    let bodies = captured.0.lock().await;
    assert_eq!(bodies.len(), 2);
    let (first, second) = (content(&bodies[0], 0), content(&bodies[1], 0));
    assert_eq!(
        first.as_bytes(),
        second.as_bytes(),
        "Zone 1 changed between turns"
    );
    assert!(first.contains(APP_NAME));
    assert!(first.contains("Connected sources: finance, calendar."));
    assert!(first.contains("- Keep QuickChat answers brief"));
    assert!(!first.contains("2026"));
    // Goals are Zone 3 only, never Zone 1.
    assert!(!first.contains("dining"));
    assert!(last_content(&bodies[1])
        .contains("<active_goals>\n- [finance] keep dining out under $400/mo\n</active_goals>"));
}

/// Invariant (#12d): goals never widen a turn. A `Public` thread stays cloud-eligible and
/// unlocked, and the cloud never sees a private goal.
#[tokio::test]
async fn public_turns_stay_public_and_never_carry_private_goals() {
    let store = store();
    seed_profile(&store).await;
    let (local_url, local) = mock().await;
    let (cloud_url, cloud) = mock().await;
    let config = RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: local_url,
            model: "qwen3.5:9b".to_owned(),
            ..Default::default()
        },
        cloud: Some(CloudProviderConfig::new(
            CloudProviderKind::OpenAiCompatible,
            cloud_url,
            "gpt-4.1",
            "sk-test-key",
        )),
        request_timeout_secs: 30,
    };
    let router = ModelRouter::new(
        config,
        PrivacyPolicy::default(),
        store.clone(),
        store.clone(),
    )
    .expect("router");
    router.set_profile_store(store.clone());

    let public_thread = thread(&store).await;
    let turn = router
        .route_stream(RouteRequest::new(
            public_thread,
            "What is the capital of France?",
            [DomainTag::Public],
            TrustTaint::TrustedUser,
        ))
        .await
        .expect("route")
        .collect_and_persist()
        .await
        .expect("turn");
    assert_eq!(turn.decision.backend, SelectedBackend::Cloud);
    assert_eq!(turn.decision.domains, BTreeSet::from([DomainTag::Public]));
    assert!(!turn.decision.locked_local);
    let stored = store.get_thread(public_thread).await.unwrap().unwrap();
    assert_eq!(stored.taint_domains, BTreeSet::from([DomainTag::Public]));
    assert!(!stored.locked_local);

    let bodies = cloud.0.lock().await;
    assert_eq!(bodies.len(), 1);
    let sent = bodies[0].to_string();
    assert!(!sent.contains("active_goals"));
    assert!(!sent.contains("dining"));
    assert!(!sent.contains("8000 steps"));
    // The approved style is Zone 1 and goes everywhere; it was validated as public text.
    assert!(sent.contains("Keep QuickChat answers brief"));
    drop(bodies);
    assert!(local.0.lock().await.is_empty());

    // A health turn sees the health goal only, and stays local.
    let health_thread = thread(&store).await;
    let turn = router
        .route_stream(RouteRequest::new(
            health_thread,
            "How was my walking this week?",
            [DomainTag::Health],
            TrustTaint::TrustedUser,
        ))
        .await
        .expect("route")
        .collect_and_persist()
        .await
        .expect("turn");
    assert_eq!(turn.decision.backend, SelectedBackend::Local);
    assert_eq!(turn.decision.domains, BTreeSet::from([DomainTag::Health]));
    let bodies = local.0.lock().await;
    let zone3 = last_content(&bodies[0]);
    assert!(zone3.contains("- [health] walk 8000 steps a day"));
    assert!(!zone3.contains("dining"));
}

/// The diagnostic preview shows what prompts carry, per domain, within budget.
#[tokio::test]
async fn prompt_preview_lists_zone1_and_per_domain_goals() {
    let store = store();
    seed_profile(&store).await;
    let router = ModelRouter::new(
        RouterConfig::default(),
        PrivacyPolicy::default(),
        store.clone(),
        store.clone(),
    )
    .expect("router");
    router.set_profile_store(store.clone());
    let preview = router.prompt_preview().await;
    assert!(preview.zone1.contains("Keep QuickChat answers brief"));
    assert!(preview.zone1_chars <= core_types::ZONE1_MAX_CHARS);
    let domains: Vec<DomainTag> = preview.zone3.iter().map(|z| z.domain).collect();
    assert_eq!(domains, vec![DomainTag::Health, DomainTag::Finance]);
    assert!(preview
        .zone3
        .iter()
        .all(|z| z.chars <= core_types::ZONE3_GOALS_MAX_CHARS));
}
