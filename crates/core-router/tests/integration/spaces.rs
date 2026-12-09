//! Direct `core-router` integration tests for Issue #107 (`ADR-072`): Taint-Scoped "Spaces".
//!
//! All tests construct `RouteRequest::new(...)` directly with `force_local_only = false`,
//! bypassing `core-api::chat::request::build_request_with`, to prove `ModelRouter::route_stream`
//! enforces Space invariants independently under its per-thread lock.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use core_router::{
    CloudProviderConfig, CloudProviderKind, LocalBackendKind, LocalProviderConfig, ModelRouter,
    RetrievedContext, RouteRequest, RouteTarget, RouterConfig, RouterError, SelectedBackend,
    SPACE_BRIEF_SOURCE_PREFIX,
};
use core_store::{SpaceStore, SqliteStore, StoreError, StoreKey, StoreResult, ThreadStore};
use core_types::{
    ChatThread, CreateSpace, DomainPolicy, DomainTag, PrivacyPolicy, Space, TrustTaint,
    UpdateSpace,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Clone)]
struct MockLlm {
    hits: Arc<AtomicUsize>,
    bodies: Arc<Mutex<Vec<Value>>>,
    reply: String,
}

impl MockLlm {
    fn new(reply: impl Into<String>) -> Self {
        Self {
            hits: Arc::new(AtomicUsize::new(0)),
            bodies: Arc::new(Mutex::new(Vec::new())),
            reply: reply.into(),
        }
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    async fn bodies(&self) -> Vec<Value> {
        self.bodies.lock().await.clone()
    }
}

async fn mock_openai_handler(State(state): State<MockLlm>, Json(body): Json<Value>) -> Response {
    state.hits.fetch_add(1, Ordering::SeqCst);
    state.bodies.lock().await.push(body);
    let sse = format!(
        "data: {}\n\ndata: [DONE]\n\n",
        json!({ "choices": [{ "delta": { "content": state.reply } }] })
    );
    (StatusCode::OK, [("content-type", "text/event-stream")], sse).into_response()
}

async fn spawn_mock_openai(reply: &str) -> (String, MockLlm) {
    let state = MockLlm::new(reply);
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_openai_handler))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve");
    });
    (format!("http://{addr}"), state)
}

fn open_test_store() -> (TempDir, Arc<SqliteStore>) {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("vault.db");
    let store = SqliteStore::open(&path, StoreKey::from_bytes([0x42; 32])).expect("open store");
    (dir, Arc::new(store))
}

fn build_router(
    store: &Arc<SqliteStore>,
    local_url: String,
    cloud_url: String,
    policy: PrivacyPolicy,
) -> ModelRouter {
    let config = RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: local_url,
            model: "local-test-model".to_owned(),
            ..Default::default()
        },
        cloud: Some(CloudProviderConfig::new(
            CloudProviderKind::OpenAiCompatible,
            cloud_url,
            "cloud-test-model",
            "sk-test",
        )),
        request_timeout_secs: 15,
    };
    ModelRouter::new(
        config,
        policy,
        Arc::clone(store) as _,
        Arc::clone(store) as _,
    )
    .expect("router")
}

async fn create_thread_with_space(store: &SqliteStore, space_id: Option<Uuid>) -> Uuid {
    let id = Uuid::new_v4();
    let now = Utc::now();
    store
        .create_thread(&ChatThread {
            id,
            title: "Direct Router Test".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id,
        })
        .await
        .expect("create thread");
    id
}

/// Stub `SpaceStore` that returns a scripted outcome for `get_space`.
struct FaultySpaceStore {
    mode: FaultMode,
}

enum FaultMode {
    Missing,
    CryptoError,
}

#[async_trait]
impl SpaceStore for FaultySpaceStore {
    async fn create_space(&self, _input: &CreateSpace) -> StoreResult<Space> {
        unreachable!()
    }
    async fn get_space(&self, _id: Uuid) -> StoreResult<Option<Space>> {
        match self.mode {
            FaultMode::Missing => Ok(None),
            FaultMode::CryptoError => Err(StoreError::Crypto("simulated AEAD tamper".to_owned())),
        }
    }
    async fn list_spaces(&self) -> StoreResult<Vec<Space>> {
        unreachable!()
    }
    async fn update_space(&self, _id: Uuid, _patch: &UpdateSpace) -> StoreResult<Option<Space>> {
        unreachable!()
    }
    async fn delete_space(&self, _id: Uuid) -> StoreResult<bool> {
        unreachable!()
    }
    async fn set_thread_space(
        &self,
        _thread_id: Uuid,
        _space_id: Option<Uuid>,
    ) -> StoreResult<Option<ChatThread>> {
        unreachable!()
    }
    async fn list_pinnable_sources(&self) -> StoreResult<Vec<String>> {
        unreachable!()
    }
}

/// Direct `core-router` test 1: a real Space with `local_only_floor = true` (even on `Public`
/// with `CloudAllowed` and `RouteRequest.force_local_only = false`) MUST route Local on `Auto`
/// and reject `ForceCloud` with `PrivacyBlocked`.
#[tokio::test]
async fn direct_router_enforces_local_only_space_floor_without_host_flag() {
    let (_dir, store) = open_test_store();
    let (local_url, local) = spawn_mock_openai("local answer").await;
    let (cloud_url, cloud) = spawn_mock_openai("cloud answer").await;

    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    let router = build_router(&store, local_url, cloud_url, policy);
    router.set_space_store(Arc::clone(&store) as _);

    let space = store
        .create_space(&CreateSpace {
            name: "Local Vault".to_owned(),
            brief: "Keep strictly local.".to_owned(),
            domain: DomainTag::Public,
            local_only_floor: true,
            pinned_sources: Vec::new(),
        })
        .await
        .expect("create space");
    let thread_id = create_thread_with_space(&store, Some(space.id)).await;

    // 1. Auto with `force_local_only = false` MUST still route strictly Local.
    let req_auto = RouteRequest::new(
        thread_id,
        "what is 2+2?",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    assert!(!req_auto.force_local_only);
    let stream = router.route_stream(req_auto).await.expect("route auto");
    assert_eq!(stream.decision.backend, SelectedBackend::Local);
    assert!(stream.decision.pinned_local);
    assert!(stream.decision.locked_local);
    assert_eq!(local.hits(), 1);
    assert_eq!(cloud.hits(), 0);

    // 2. ForceCloud with `force_local_only = false` MUST fail with PrivacyBlocked.
    let mut req_fc = RouteRequest::new(
        thread_id,
        "what is 2+2?",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    req_fc.target = RouteTarget::ForceCloud;
    assert!(!req_fc.force_local_only);
    match router.route_stream(req_fc).await {
        Err(RouterError::PrivacyBlocked { .. }) => {}
        Err(other) => panic!("expected PrivacyBlocked, got {other:?}"),
        Ok(_) => panic!("ForceCloud must be rejected in a LocalOnly Space"),
    }
    assert_eq!(cloud.hits(), 0);
}

/// Direct `core-router` test 2: if `thread.space_id` is `Some(...)` and `get_space` returns
/// `Ok(None)` (missing Space row), the router MUST fail CLOSED (route Local on Auto, reject
/// ForceCloud with PrivacyBlocked).
#[tokio::test]
async fn direct_router_fails_closed_when_space_row_is_missing() {
    let (_dir, store) = open_test_store();
    let (local_url, local) = spawn_mock_openai("local fallback").await;
    let (cloud_url, cloud) = spawn_mock_openai("cloud leak").await;

    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    let router = build_router(&store, local_url, cloud_url, policy);

    let space = store
        .create_space(&CreateSpace {
            name: "Ephemeral".to_owned(),
            brief: String::new(),
            domain: DomainTag::Public,
            local_only_floor: false,
            pinned_sources: Vec::new(),
        })
        .await
        .expect("create space");
    let thread_id = create_thread_with_space(&store, Some(space.id)).await;

    // Swap in a SpaceStore that reports `Ok(None)` for the thread's `space_id`.
    router.set_space_store(Arc::new(FaultySpaceStore {
        mode: FaultMode::Missing,
    }));

    let req_auto = RouteRequest::new(
        thread_id,
        "public question",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    let stream = router.route_stream(req_auto).await.expect("route auto");
    assert_eq!(stream.decision.backend, SelectedBackend::Local);
    assert!(stream.decision.pinned_local);
    assert_eq!(local.hits(), 1);
    assert_eq!(cloud.hits(), 0);

    let mut req_fc = RouteRequest::new(
        thread_id,
        "public question",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    req_fc.target = RouteTarget::ForceCloud;
    match router.route_stream(req_fc).await {
        Err(RouterError::PrivacyBlocked { .. }) => {}
        Err(other) => panic!("expected PrivacyBlocked on missing Space, got {other:?}"),
        Ok(_) => panic!("ForceCloud must fail closed when Space row is missing"),
    }
    assert_eq!(cloud.hits(), 0);
}

/// Direct `core-router` test 3: if `get_space` returns `Err(StoreError::Crypto)` (tampered Space
/// row), `route_stream` MUST fail CLOSED with `RouterError::Store(StoreError::Crypto(_))`.
#[tokio::test]
async fn direct_router_fails_closed_on_tampered_space_crypto_error() {
    let (_dir, store) = open_test_store();
    let (local_url, local) = spawn_mock_openai("local").await;
    let (cloud_url, cloud) = spawn_mock_openai("cloud").await;

    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    let router = build_router(&store, local_url, cloud_url, policy);

    let space = store
        .create_space(&CreateSpace {
            name: "Tampered".to_owned(),
            brief: String::new(),
            domain: DomainTag::Public,
            local_only_floor: true,
            pinned_sources: Vec::new(),
        })
        .await
        .expect("create space");
    let thread_id = create_thread_with_space(&store, Some(space.id)).await;

    router.set_space_store(Arc::new(FaultySpaceStore {
        mode: FaultMode::CryptoError,
    }));

    let req = RouteRequest::new(
        thread_id,
        "public question",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    match router.route_stream(req).await {
        Err(RouterError::Store(StoreError::Crypto(_))) => {}
        Err(other) => panic!("expected StoreError::Crypto, got {other:?}"),
        Ok(_) => panic!("tampered Space must fail closed"),
    }
    assert_eq!(local.hits(), 0);
    assert_eq!(cloud.hits(), 0);
}

/// Direct `core-router` test 4: if `thread.space_id` is `Some(...)` and NO `space_store` is
/// configured on `ModelRouter`, the router MUST fail CLOSED (route Local, reject ForceCloud).
#[tokio::test]
async fn direct_router_fails_closed_when_space_store_not_configured() {
    let (_dir, store) = open_test_store();
    let (local_url, local) = spawn_mock_openai("local").await;
    let (cloud_url, cloud) = spawn_mock_openai("cloud").await;

    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    // Deliberately do NOT call `router.set_space_store(...)`.
    let router = build_router(&store, local_url, cloud_url, policy);

    let space = store
        .create_space(&CreateSpace {
            name: "Unwired".to_owned(),
            brief: String::new(),
            domain: DomainTag::Public,
            local_only_floor: false,
            pinned_sources: Vec::new(),
        })
        .await
        .expect("create space");
    let thread_id = create_thread_with_space(&store, Some(space.id)).await;

    let req_auto = RouteRequest::new(
        thread_id,
        "public question",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    let stream = router.route_stream(req_auto).await.expect("route auto");
    assert_eq!(stream.decision.backend, SelectedBackend::Local);
    assert!(stream.decision.pinned_local);
    assert_eq!(local.hits(), 1);
    assert_eq!(cloud.hits(), 0);

    let mut req_fc = RouteRequest::new(
        thread_id,
        "public question",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    req_fc.target = RouteTarget::ForceCloud;
    match router.route_stream(req_fc).await {
        Err(RouterError::PrivacyBlocked { .. }) => {}
        Err(other) => panic!("expected PrivacyBlocked without space_store, got {other:?}"),
        Ok(_) => panic!("ForceCloud must fail closed when space_store is absent"),
    }
    assert_eq!(cloud.hits(), 0);
}

/// Regression test (Carbon SF2 / Claude N-3): `ModelRouter::route_stream` MUST strip any stale
/// `space_brief:*` item from `req.retrieved_memories` before re-injecting the live Space's brief,
/// so a redeemed consent request never leaks a detached or edited Space brief.
#[tokio::test]
async fn direct_router_strips_stale_space_brief_on_detached_or_edited_space() {
    let (_dir, store) = open_test_store();
    let (local_url, _local) = spawn_mock_openai("local").await;
    let (cloud_url, cloud) = spawn_mock_openai("cloud").await;

    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    let router = build_router(&store, local_url, cloud_url, policy);
    router.set_space_store(Arc::clone(&store) as _);

    // 1. Thread with NO Space (detached), yet request still carries a stale `space_brief:*` item.
    let detached_thread = create_thread_with_space(&store, None).await;
    let mut req_detached = RouteRequest::new(
        detached_thread,
        "hello",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    req_detached.target = RouteTarget::ForceCloud;
    req_detached.retrieved_memories.push(RetrievedContext {
        content: "Active Space project brief (Old Space): STALE DETACHED SECRET".to_owned(),
        domain: DomainTag::Public,
        trust: TrustTaint::TrustedUser,
        source_ref: Some(format!("{SPACE_BRIEF_SOURCE_PREFIX}{}", Uuid::new_v4())),
    });

    let stream = router
        .route_stream(req_detached)
        .await
        .expect("route detached");
    assert_eq!(stream.decision.backend, SelectedBackend::Cloud);
    let bodies = cloud.bodies().await;
    assert_eq!(bodies.len(), 1);
    let wire = bodies[0].to_string();
    assert!(
        !wire.contains("STALE DETACHED SECRET"),
        "stale detached space_brief must be stripped before dispatch: {wire}"
    );

    // 2. Thread in a Space whose brief was edited: stale brief replaced by live brief.
    let space = store
        .create_space(&CreateSpace {
            name: "Public Research".to_owned(),
            brief: "FRESH LIVE BRIEF".to_owned(),
            domain: DomainTag::Public,
            local_only_floor: false,
            pinned_sources: Vec::new(),
        })
        .await
        .expect("create space");
    let attached_thread = create_thread_with_space(&store, Some(space.id)).await;
    let mut req_edited = RouteRequest::new(
        attached_thread,
        "hello again",
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    );
    req_edited.target = RouteTarget::ForceCloud;
    req_edited.retrieved_memories.push(RetrievedContext {
        content: "Active Space project brief (Public Research): OLD PRE-EDIT BRIEF".to_owned(),
        domain: DomainTag::Public,
        trust: TrustTaint::TrustedUser,
        source_ref: Some(format!("{SPACE_BRIEF_SOURCE_PREFIX}{}", space.id)),
    });

    let stream2 = router.route_stream(req_edited).await.expect("route edited");
    assert_eq!(stream2.decision.backend, SelectedBackend::Cloud);
    let bodies2 = cloud.bodies().await;
    assert_eq!(bodies2.len(), 2);
    let wire2 = bodies2[1].to_string();
    assert!(
        !wire2.contains("OLD PRE-EDIT BRIEF"),
        "old pre-edit space_brief must be stripped: {wire2}"
    );
    assert!(
        wire2.contains("FRESH LIVE BRIEF"),
        "live space_brief must be injected: {wire2}"
    );
}
