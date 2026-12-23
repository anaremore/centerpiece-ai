//! Issue #38: per-turn hybrid local/cloud routing inside one thread.
//!
//! Every test drives the real `ModelRouter` and `SqliteStore` against loopback mock servers and
//! reads what the cloud mock was really sent.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use chrono::{Duration, Utc};
use core_router::{
    CloudProviderConfig, CloudProviderKind, CompletedTurn, LocalBackendKind, LocalProviderConfig,
    ModelRouter, RetrievedContext, RouteRequest, RouteTarget, RouterConfig, RouterError,
    SelectedBackend, ToolDefinition,
};
use core_store::{SqliteStore, StoreKey, ThreadStore, VaultCipher};
use core_types::{
    ChatMessage, ChatRole, ChatThread, DomainPolicy, DomainTag, PrivacyPolicy, TrustTaint,
    TurnSurface,
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

const KEY: [u8; 32] = [0x38; 32];
const A1C: &str = "A1C_SECRET_64";
const BAL: &str = "BAL_98765";

/// An OpenAI-compatible mock that answers `reply` and keeps every request body.
#[derive(Clone)]
struct Mock {
    reply: String,
    hits: Arc<AtomicUsize>,
    bodies: Arc<Mutex<Vec<Value>>>,
    url: String,
}

impl Mock {
    async fn spawn(reply: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mock = Self {
            reply: reply.to_owned(),
            hits: Arc::default(),
            bodies: Arc::default(),
            url: format!("http://{}", listener.local_addr().expect("addr")),
        };
        let app = Router::new()
            .route("/v1/chat/completions", post(Self::complete))
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        mock
    }

    async fn complete(State(mock): State<Self>, Json(body): Json<Value>) -> impl IntoResponse {
        mock.hits.fetch_add(1, Ordering::SeqCst);
        mock.bodies.lock().expect("lock").push(body);
        let chunk = json!({ "choices": [{ "delta": { "content": mock.reply } }] });
        let sse = format!("data: {chunk}\n\ndata: [DONE]\n\n");
        ([(header::CONTENT_TYPE, "text/event-stream")], sse)
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn last(&self) -> Value {
        self.bodies.lock().expect("lock").last().cloned().expect("a request")
    }
}

struct Rig {
    _dir: TempDir,
    store: Arc<SqliteStore>,
    router: ModelRouter,
    local: Mock,
    cloud: Mock,
}

fn config(local: &Mock, cloud: &Mock) -> RouterConfig {
    RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: local.url.clone(),
            model: "qwen3.5:9b".to_owned(),
            ..Default::default()
        },
        cloud: Some(CloudProviderConfig::new(
            CloudProviderKind::OpenAiCompatible,
            &cloud.url,
            "gpt-4.1",
            "sk-test-key",
        )),
        request_timeout_secs: 30,
    }
}

/// Health, Finance, Audio and Smart Home `LocalOnly`, Email asks first, the rest may go to the cloud.
fn open_policy() -> PrivacyPolicy {
    let mut policy = PrivacyPolicy::from_preset(core_types::PrivacyPreset::OpenDefault);
    for domain in [DomainTag::Health, DomainTag::Finance, DomainTag::Audio, DomainTag::SmartHome] {
        policy.set_policy(domain, DomainPolicy::LocalOnly);
    }
    for domain in [DomainTag::Public, DomainTag::Notes, DomainTag::Media] {
        policy.set_policy(domain, DomainPolicy::CloudAllowed);
    }
    policy.set_policy(DomainTag::Email, DomainPolicy::AskBeforeCloud);
    policy
}

async fn rig_at(dir: TempDir, local_reply: &str, policy: PrivacyPolicy) -> Rig {
    let store =
        Arc::new(SqliteStore::open(dir.path().join("hybrid.db"), StoreKey::from_bytes(KEY)).expect("store"));
    let local = Mock::spawn(local_reply).await;
    let cloud = Mock::spawn("cloud answer").await;
    let router = ModelRouter::new(config(&local, &cloud), policy, store.clone(), store.clone())
        .expect("router");
    Rig { _dir: dir, store, router, local, cloud }
}

async fn rig(local_reply: &str) -> Rig {
    rig_at(TempDir::new().expect("tempdir"), local_reply, open_policy()).await
}

async fn new_thread(store: &SqliteStore) -> Uuid {
    let id = Uuid::new_v4();
    let now = Utc::now();
    store
        .create_thread(&ChatThread {
            id,
            title: "Hybrid".to_owned(),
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

fn request(thread: Uuid, text: &str, domains: &[DomainTag], target: RouteTarget) -> RouteRequest {
    let mut req = RouteRequest::new(thread, text, domains.iter().copied(), TrustTaint::TrustedUser);
    req.target = target;
    req
}

async fn turn(rig: &Rig, req: RouteRequest) -> CompletedTurn {
    rig.router
        .route_stream(req)
        .await
        .expect("route")
        .collect_and_persist()
        .await
        .expect("collect")
}

/// The roles of a request body's messages.
fn roles(body: &Value) -> Vec<String> {
    body["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .map(|m| m["role"].as_str().expect("role").to_owned())
        .collect()
}

/// Strictly `system, user, assistant, user, ..., user`.
fn assert_alternating(body: &Value) {
    let roles = roles(body);
    assert_eq!(roles[0], "system", "{roles:?}");
    assert_eq!(roles.last().map(String::as_str), Some("user"), "{roles:?}");
    for (i, role) in roles[1..].iter().enumerate() {
        let want = if i % 2 == 0 { "user" } else { "assistant" };
        assert_eq!(role, want, "{roles:?}");
    }
}

/// Clean-room cloud projection: Public → Health (LocalOnly) → Finance (LocalOnly) → Public/Auto.
/// The last turn goes to the cloud with turn 1 and not one byte of turns 2 or 3, user message
/// or local reply alike. Fails if the cloud prompt carries the raw history, or if the thread
/// is latched local after turn 2.
#[tokio::test]
async fn cloud_turns_carry_only_cloud_cleared_history() {
    let rig = rig(&format!("Noted {A1C} and {BAL}.")).await;
    let thread = new_thread(&rig.store).await;

    let t1 = turn(&rig, request(thread, "What is the capital of France?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert_eq!(t1.decision.backend, SelectedBackend::Cloud);

    let t2 = turn(&rig, request(thread, &format!("My A1C is {A1C}"), &[DomainTag::Health], RouteTarget::Auto)).await;
    assert_eq!(t2.decision.backend, SelectedBackend::Local);
    assert!(t2.decision.locked_local);

    let mut t3 = request(thread, "How much is in checking?", &[DomainTag::Public], RouteTarget::Auto);
    t3.retrieved_memories.push(RetrievedContext {
        content: format!("Checking balance {BAL}"),
        domain: DomainTag::Finance,
        trust: TrustTaint::TrustedUser,
        source_ref: Some("ledger:1".to_owned()),
    });
    let t3 = turn(&rig, t3).await;
    assert_eq!(t3.decision.backend, SelectedBackend::Local);
    assert!(t3.decision.locked_local);
    assert_eq!(rig.cloud.hits(), 1);

    let t4 = turn(&rig, request(thread, "Who painted the Mona Lisa?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert_eq!(t4.decision.backend, SelectedBackend::Cloud);
    assert_eq!(t4.decision.omitted_turns, 2);
    assert!(!t4.decision.locked_local);
    assert_eq!(t4.decision.domains, BTreeSet::from([DomainTag::Public]));
    assert_eq!(rig.cloud.hits(), 2);

    let body = rig.cloud.last();
    let sent = body.to_string();
    assert!(sent.contains("What is the capital of France?"), "{sent}");
    assert!(sent.contains("Who painted the Mona Lisa?"), "{sent}");
    for secret in [A1C, BAL, "My A1C is", "How much is in checking?", "Noted"] {
        assert!(!sent.contains(secret), "{secret} reached the cloud: {sent}");
    }
    assert_alternating(&body);
    assert_eq!(roles(&body), ["system", "user", "assistant", "user"]);

    // Each message is stored with its own turn's domains, not the thread's union.
    let stored = rig.store.list_messages(thread, None).await.expect("messages");
    assert_eq!(stored.len(), 8);
    assert_eq!(stored[6].domains, BTreeSet::from([DomainTag::Public]));
    assert_eq!(stored[2].domains, BTreeSet::from([DomainTag::Health]));
    let pins: Vec<bool> = stored.iter().map(|m| m.pinned_local).collect();
    assert_eq!(pins, [false, false, true, true, true, true, false, false]);
    let thread_row = rig.store.get_thread(thread).await.expect("get").expect("thread");
    assert!(!thread_row.locked_local);
}

/// Transitive laundering: a local model that saw turn 1 (`health`) echoes it into turn 2 ("What
/// is 2+2?", `ForceLocal`). Turn 2 is pinned, so turn 3 ("What is 3+3?", `Auto`) goes to the
/// cloud without it. Fails if turn 2 is stored unpinned.
#[tokio::test]
async fn a_local_model_cannot_launder_private_data_into_a_later_cloud_turn() {
    let rig = rig(&format!("Your earlier value {A1C}; 2+2 is 4")).await;
    let thread = new_thread(&rig.store).await;

    turn(&rig, request(thread, &format!("My A1C is {A1C}"), &[DomainTag::Health], RouteTarget::Auto)).await;
    let t2 = turn(&rig, request(thread, "What is 2+2?", &[DomainTag::Public], RouteTarget::ForceLocal)).await;
    assert_eq!(t2.decision.backend, SelectedBackend::Local);
    assert!(t2.decision.locked_local, "turn 2 saw turn 1");
    assert!(t2.content.contains(A1C));
    let stored = rig.store.list_messages(thread, None).await.expect("messages");
    assert!(stored[2].pinned_local && stored[3].pinned_local, "turn 2 must be pinned");

    let t3 = turn(&rig, request(thread, "What is 3+3?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert_eq!(t3.decision.backend, SelectedBackend::Cloud);
    assert_eq!(t3.decision.omitted_turns, 2);
    let sent = rig.cloud.last().to_string();
    assert!(!sent.contains(A1C), "{sent}");
    assert!(!sent.contains("2+2"), "{sent}");
    assert_eq!(rig.cloud.hits(), 1);

    // A ForceLocal turn on a clean thread is not pinned, and its pair may go to the cloud later.
    let clean = new_thread(&rig.store).await;
    let local = turn(&rig, request(clean, "What is 5+5?", &[DomainTag::Public], RouteTarget::ForceLocal)).await;
    assert!(!local.decision.locked_local);
}

/// Back-reference guard: after a local-only turn (Layer A domains, Layer B records, or Keep
/// Local), a follow-up that leans on it stays local, even with an explicit `public` and
/// `force_cloud`. Zero cloud requests in all. Fails without `back_reference` in `route_stream`.
#[tokio::test]
async fn follow_ups_about_a_local_only_turn_fail_closed() {
    let rig = rig("local answer").await;
    let follow_ups = [
        "why so high?",
        "Can you summarize that in three short bullet points?",
        "Draft an email about that",
        "Summarize our conversation so far",
    ];

    // The three ways a turn becomes local-only.
    let layer_a = |thread| request(thread, "My A1C is 6.4", &[DomainTag::Health], RouteTarget::Auto);
    let layer_b = |thread| {
        let mut req = request(thread, "lipid panel results?", &[DomainTag::Public], RouteTarget::Auto);
        req.retrieved_memories.push(RetrievedContext {
            content: "LDL 190".to_owned(),
            domain: DomainTag::Health,
            trust: TrustTaint::TrustedUser,
            source_ref: Some("memory:1".to_owned()),
        });
        req
    };
    // Keep Local on an `ask_before_cloud` turn.
    let keep_local = |thread| request(thread, "I had a fight with my boss today", &[DomainTag::Email], RouteTarget::ForceLocal);
    let firsts: [&dyn Fn(Uuid) -> RouteRequest; 3] = [&layer_a, &layer_b, &keep_local];

    for first in firsts {
        for follow_up in follow_ups {
            let thread = new_thread(&rig.store).await;
            let t1 = turn(&rig, first(thread)).await;
            assert!(t1.decision.pinned_local, "{follow_up}");

            let auto = turn(&rig, request(thread, follow_up, &[DomainTag::Public], RouteTarget::Auto)).await;
            assert_eq!(auto.decision.backend, SelectedBackend::Local, "{follow_up}");
            assert!(auto.decision.locked_local, "{follow_up}");

            let forced = rig
                .router
                .route_stream(request(thread, follow_up, &[DomainTag::Public], RouteTarget::ForceCloud))
                .await;
            assert!(
                matches!(forced, Err(RouterError::PrivacyBlocked { ref reason, .. }) if reason == "back_reference_to_local_turn"),
                "{follow_up}: {:?}",
                forced.err()
            );
        }
    }
    assert_eq!(rig.cloud.hits(), 0);
}

/// Mid-thread policy changes are applied live, per stored turn. Loosening `health` lets a new
/// health turn use the cloud while the pinned one stays out; tightening `notes` drops an earlier
/// cloud turn from the next cloud prompt.
#[tokio::test]
async fn policy_changes_mid_thread_apply_to_every_stored_turn() {
    let rig = rig("local answer").await;

    // Loosening.
    let thread = new_thread(&rig.store).await;
    turn(&rig, request(thread, &format!("My A1C is {A1C}"), &[DomainTag::Health], RouteTarget::Auto)).await;
    rig.router.set_domain_policy(DomainTag::Health, DomainPolicy::CloudAllowed).await;
    let t2 = turn(&rig, request(thread, "Is fasting glucose of 99 normal for adults?", &[DomainTag::Health], RouteTarget::Auto)).await;
    assert_eq!(t2.decision.backend, SelectedBackend::Cloud);
    assert_eq!(t2.decision.omitted_turns, 1);
    let sent = rig.cloud.last().to_string();
    assert!(sent.contains("fasting glucose"), "{sent}");
    assert!(!sent.contains(A1C) && !sent.contains("local answer"), "{sent}");
    rig.router.set_domain_policy(DomainTag::Health, DomainPolicy::LocalOnly).await;

    // Tightening.
    let thread = new_thread(&rig.store).await;
    let t1 = turn(&rig, request(thread, "NOTE_SECRET_11 is my shopping list", &[DomainTag::Notes], RouteTarget::Auto)).await;
    assert_eq!(t1.decision.backend, SelectedBackend::Cloud);
    let t2 = turn(&rig, request(thread, "What is the boiling point of water?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert_eq!(t2.decision.backend, SelectedBackend::Cloud);
    assert!(rig.cloud.last().to_string().contains("NOTE_SECRET_11"), "still allowed");
    rig.router.set_domain_policy(DomainTag::Notes, DomainPolicy::LocalOnly).await;
    let t3 = turn(&rig, request(thread, "What is the melting point of iron?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert_eq!(t3.decision.backend, SelectedBackend::Cloud);
    // Turn 1 is out, and turn 2 too: its reply carries the `notes` taint of what it saw.
    assert_eq!(t3.decision.omitted_turns, 2);
    let body = rig.cloud.last();
    assert!(!body.to_string().contains("NOTE_SECRET_11"), "{body}");
    assert_alternating(&body);
    assert_eq!(rig.cloud.hits(), 4);
}

fn tool(name: &str) -> ToolDefinition {
    ToolDefinition {
        name: name.to_owned(),
        description: format!("{name} tool"),
        parameters: json!({ "type": "object", "properties": {} }),
    }
}

/// A router on `store` with no cloud configured: every turn is answered by `local`.
fn local_only_router(store: &Arc<SqliteStore>, local: &Mock) -> ModelRouter {
    let mut cfg = config(local, local);
    cfg.cloud = None;
    ModelRouter::new(cfg, open_policy(), store.clone(), store.clone()).expect("router")
}

/// A cloud-eligible turn answered locally that offers a tool on a remote server (Spotify) keeps
/// the clean room, unpinned, with the decision's domains limited to what it carried, so the tool
/// may still run. Also when a local tool is offered next to it. Fails without the remote-tool
/// check of Issue #49 (the turn would see `HUE_SECRET` and be pinned, and Spotify could never run).
#[tokio::test]
async fn locally_answered_turns_offering_a_remote_tool_keep_the_clean_room() {
    let dir = TempDir::new().expect("tempdir");
    let store =
        Arc::new(SqliteStore::open(dir.path().join("local.db"), StoreKey::from_bytes(KEY)).expect("store"));
    let local = Mock::spawn("local answer").await;
    let router = local_only_router(&store, &local);

    for on_device in [&[][..], &["hue__setLightState"][..]] {
        let thread = new_thread(&store).await;
        let hue = request(thread, "turn off the HUE_SECRET lights", &[DomainTag::SmartHome], RouteTarget::Auto);
        let hue = router.route_stream(hue).await.expect("route").collect_and_persist().await.expect("hue");
        assert!(hue.decision.locked_local && hue.decision.pinned_local);

        let mut media = request(thread, "what's playing on spotify?", &[DomainTag::Media], RouteTarget::Auto);
        media.tools = vec![tool("spotify__status"), tool("hue__setLightState")];
        media.on_device_tools = on_device.iter().map(|n| (*n).to_owned()).collect();
        assert!(media.offers_remote_tool());
        let media = router.route_stream(media).await.expect("route").collect_and_persist().await.expect("media");
        assert_eq!(media.decision.backend, SelectedBackend::Local);
        assert!(!media.decision.locked_local && !media.decision.pinned_local);
        assert_eq!(media.decision.domains, BTreeSet::from([DomainTag::Media]));
        assert_eq!(media.decision.omitted_turns, 1);
        let sent = local.last().to_string();
        assert!(!sent.contains("HUE_SECRET"), "{on_device:?}: {sent}");
        let stored = store.list_messages(thread, None).await.expect("messages");
        assert!(!stored[2].pinned_local && !stored[3].pinned_local, "{on_device:?}");
    }
}

/// Issue #49 (local context amnesia): with no cloud, a turn after a `LocalOnly` Hue turn that
/// offers no remote tool sees the whole thread, so the local model remembers turn 1, also for a
/// question with no back-reference cue at all. Because it saw turn 1 it is stored pinned, and a
/// later cloud turn in the same thread carries 0 bytes of turn 1, turn 2 or their replies. Fails
/// without the fix (the local model got `history = []`), and fails if turn 2 is not pinned.
#[tokio::test]
async fn local_turns_remember_local_only_turns_and_are_pinned_for_later_cloud_turns() {
    let dir = TempDir::new().expect("tempdir");
    let store =
        Arc::new(SqliteStore::open(dir.path().join("amnesia.db"), StoreKey::from_bytes(KEY)).expect("store"));
    let local = Mock::spawn("You asked for the HUE_SECRET office lights in purple.").await;
    let cloud = Mock::spawn("cloud answer").await;
    let offline = local_only_router(&store, &local);
    let online = ModelRouter::new(config(&local, &cloud), open_policy(), store.clone(), store.clone())
        .expect("router");

    for (question, local_tools) in [
        // The reported question (a back-reference since Issue #49 as well).
        ("do you have context of what we just asked?", &[][..]),
        // No cue: only the router change gives it the thread.
        ("How tall is Mount Everest?", &[][..]),
        // A local tool only (Hue on the LAN): still nothing can leave.
        ("How tall is Mount Everest?", &["hue__setLightState"][..]),
    ] {
        assert_eq!(
            core_types::back_reference("How tall is Mount Everest?"),
            core_types::BackReference::None,
            "the cue-free question must not be kept local by the back-reference guard"
        );
        let thread = new_thread(&store).await;
        let t1 = request(thread, "office lights HUE_SECRET purple", &[DomainTag::SmartHome], RouteTarget::Auto);
        let t1 = offline.route_stream(t1).await.expect("route").collect_and_persist().await.expect("t1");
        assert!(t1.decision.pinned_local);

        let mut t2 = request(thread, question, &[DomainTag::Public], RouteTarget::Auto);
        t2.tools = local_tools.iter().map(|n| tool(n)).collect();
        t2.on_device_tools = local_tools.iter().map(|n| (*n).to_owned()).collect();
        let t2 = offline.route_stream(t2).await.expect("route").collect_and_persist().await.expect("t2");
        assert_eq!(t2.decision.backend, SelectedBackend::Local, "{question}");
        let seen = local.last().to_string();
        assert!(seen.contains("office lights HUE_SECRET purple"), "{question}: {seen}");
        assert!(t2.decision.pinned_local && t2.decision.locked_local, "{question}");
        assert_eq!(t2.decision.omitted_turns, 0);
        let stored = store.list_messages(thread, None).await.expect("messages");
        assert_eq!(stored.len(), 4);
        assert!(stored.iter().all(|m| m.pinned_local), "{question}");

        let cloud_before = cloud.hits();
        let t3 = request(thread, "what is the capital of France?", &[DomainTag::Public], RouteTarget::Auto);
        let t3 = online.route_stream(t3).await.expect("route").collect_and_persist().await.expect("t3");
        assert_eq!(t3.decision.backend, SelectedBackend::Cloud, "{question}");
        assert_eq!(t3.decision.omitted_turns, 2);
        assert_eq!(cloud.hits(), cloud_before + 1);
        let sent = cloud.last().to_string();
        assert!(sent.contains("capital of France"), "{sent}");
        for secret in ["HUE_SECRET", "office lights", question, "You asked for"] {
            assert!(!sent.contains(secret), "{secret} reached the cloud: {sent}");
        }
        assert_eq!(roles(&cloud.last()), ["system", "user"]);
    }
}

/// Issue #49: a cloud-eligible turn whose clean room leaves nothing out is answered locally as
/// before, unpinned: the whole thread and the clean room are the same turns.
#[tokio::test]
async fn local_turns_on_a_clean_thread_stay_unpinned() {
    let dir = TempDir::new().expect("tempdir");
    let store =
        Arc::new(SqliteStore::open(dir.path().join("clean.db"), StoreKey::from_bytes(KEY)).expect("store"));
    let local = Mock::spawn("local answer").await;
    let router = local_only_router(&store, &local);
    let thread = new_thread(&store).await;
    for text in ["What is the capital of France?", "do you have context of what we just asked?"] {
        let req = request(thread, text, &[DomainTag::Public], RouteTarget::Auto);
        let done = router.route_stream(req).await.expect("route").collect_and_persist().await.expect("turn");
        assert_eq!(done.decision.backend, SelectedBackend::Local);
        assert!(!done.decision.pinned_local && !done.decision.locked_local, "{text}");
    }
    assert!(local.last().to_string().contains("What is the capital of France?"));
    let stored = store.list_messages(thread, None).await.expect("messages");
    assert!(stored.iter().all(|m| !m.pinned_local));
}

/// Issue #49: the new back-reference phrases are pairs, so a public question that only contains
/// "context" after a `LocalOnly` turn still goes to the cloud, without the local-only turn, while
/// the reported meta-question stays local with it. Fails if "context" alone were a cue.
#[tokio::test]
async fn context_questions_route_by_meaning_after_a_local_only_turn() {
    let rig = rig("local answer").await;
    let thread = new_thread(&rig.store).await;
    turn(&rig, request(thread, "office lights HUE_SECRET purple", &[DomainTag::SmartHome], RouteTarget::Auto)).await;

    let os = turn(&rig, request(thread, "what is context switching in an OS?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert_eq!(os.decision.backend, SelectedBackend::Cloud);
    assert!(!os.decision.pinned_local);
    assert_eq!(os.decision.omitted_turns, 1);
    let sent = rig.cloud.last().to_string();
    assert!(sent.contains("context switching"), "{sent}");
    assert!(!sent.contains("HUE_SECRET"), "{sent}");

    let meta = turn(&rig, request(thread, "do you have context of what we just asked?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert_eq!(meta.decision.backend, SelectedBackend::Local);
    assert!(meta.decision.pinned_local && meta.decision.locked_local);
    assert!(rig.local.last().to_string().contains("HUE_SECRET"));
    assert_eq!(rig.cloud.hits(), 1);

    let forced = rig
        .router
        .route_stream(request(thread, "do you have context of what we just asked?", &[DomainTag::Public], RouteTarget::ForceCloud))
        .await;
    assert!(
        matches!(forced, Err(RouterError::PrivacyBlocked { ref reason, .. }) if reason == "back_reference_to_local_turn"),
        "{:?}",
        forced.err()
    );
    assert_eq!(rig.cloud.hits(), 1);
}

/// Only a SQLCipher build needs the page key; plain SQLite ignores the pragma.
fn open_raw(path: &Path) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(path).expect("open raw");
    conn.execute_batch(&StoreKey::from_bytes(KEY).to_sqlcipher_key_pragma())
        .expect("page key");
    conn
}

/// Builds a version-9 database: the full schema without `MIGRATION_V10`, a thread that the old
/// latch locked with `aad_version = 0` rows, and an unlocked one.
fn write_version_9_database(path: &Path) -> (Uuid, Uuid) {
    drop(SqliteStore::open(path, StoreKey::from_bytes(KEY)).expect("create"));
    let conn = open_raw(path);
    conn.execute_batch(
        "ALTER TABLE chat_messages DROP COLUMN aad_version;
         ALTER TABLE chat_messages DROP COLUMN pinned_local;
         DELETE FROM schema_migrations WHERE version = 10;",
    )
    .expect("back to v9");
    let cipher = VaultCipher::new(StoreKey::from_bytes(KEY));
    let now = Utc::now();
    let ts = |offset: i64| (now + Duration::seconds(offset)).to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    let mut threads = Vec::new();
    for (locked, domains, user, reply) in [
        (1, r#"["health"]"#, format!("My A1C is {A1C}"), format!("Noted {A1C}")),
        (0, r#"["public"]"#, "What is the capital of Peru?".to_owned(), "Lima.".to_owned()),
    ] {
        let thread = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO chat_threads (id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'trusted_user', ?4, ?5, ?5)",
            rusqlite::params![
                thread,
                cipher.encrypt_str(&format!("chat_threads:title:{thread}"), "Old chat").expect("title"),
                domains,
                locked,
                ts(0)
            ],
        )
        .expect("thread");
        for (n, (role, content)) in [("user", &user), ("assistant", &reply)].into_iter().enumerate() {
            let id = Uuid::new_v4().to_string();
            let aad = format!("chat_messages:content:{id}:{thread}:trusted_user");
            conn.execute(
                "INSERT INTO chat_messages (id, thread_id, role, content_enc, domains_json, trust, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'trusted_user', ?6)",
                rusqlite::params![
                    id,
                    thread,
                    role,
                    cipher.encrypt_str(&aad, content).expect("content"),
                    domains,
                    ts(n as i64 + 1)
                ],
            )
            .expect("message");
        }
        threads.push(Uuid::parse_str(&thread).expect("uuid"));
    }
    (threads[0], threads[1])
}

/// `MIGRATION_V10`: the messages of a thread the old latch locked are pinned and still decrypt
/// (`aad_version = 0`); the latch is released, so a new turn of that thread uses the cloud while
/// the old messages stay out of it. Fails without the backfill.
#[tokio::test]
async fn version_9_locked_threads_are_pinned_and_released_on_upgrade() {
    let dir = TempDir::new().expect("tempdir");
    let (locked, unlocked) = write_version_9_database(&dir.path().join("hybrid.db"));
    let rig = rig_at(dir, "local answer", open_policy()).await;

    let old = rig.store.list_messages(locked, None).await.expect("old rows decrypt");
    assert_eq!(old.len(), 2);
    assert!(old.iter().all(|m| m.pinned_local), "{old:?}");
    assert_eq!(old[0].content, format!("My A1C is {A1C}"));
    let clean = rig.store.list_messages(unlocked, None).await.expect("clean rows");
    assert!(clean.iter().all(|m| !m.pinned_local));
    let raw = open_raw(&rig._dir.path().join("hybrid.db"));
    let versions: Vec<i64> = raw
        .prepare("SELECT DISTINCT aad_version FROM chat_messages")
        .expect("prepare")
        .query_map([], |r| r.get(0))
        .expect("query")
        .collect::<Result<_, _>>()
        .expect("rows");
    assert_eq!(versions, [0]);
    assert!(!rig.store.get_thread(locked).await.expect("get").expect("thread").locked_local);

    let next = turn(&rig, request(locked, "What is the tallest mountain?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert_eq!(next.decision.backend, SelectedBackend::Cloud);
    assert_eq!(next.decision.omitted_turns, 1);
    let sent = rig.cloud.last().to_string();
    assert!(!sent.contains(A1C), "{sent}");
    // The unlocked thread's old turn is carried as before.
    turn(&rig, request(unlocked, "And of Chile?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert!(rig.cloud.last().to_string().contains("capital of Peru"));
    let new_rows: i64 = raw
        .query_row("SELECT count(*) FROM chat_messages WHERE aad_version = 1", [], |r| r.get(0))
        .expect("count");
    assert_eq!(new_rows, 4);
    assert_eq!(rig.local.hits(), 0);
}

/// A cloud dispatcher whose profiles are all cooling down before dispatch (`cloud_exhausted`).
struct ExhaustedCloud;

#[async_trait::async_trait]
impl core_router::CloudDispatcher for ExhaustedCloud {
    fn info(&self) -> core_router::CloudBackendInfo {
        core_router::CloudBackendInfo {
            provider_kind: "open_ai_compatible",
            model: "gpt-4.1".to_owned(),
            input_cost_per_million_usd: 0.0,
            output_cost_per_million_usd: 0.0,
            supports_tools: true,
        }
    }

    fn preflight(&self) -> core_router::RouterResult<()> {
        Err(RouterError::CloudExhausted { until: None })
    }

    async fn dispatch(
        &self,
        _cleared: core_types::CloudCleared<core_router::PreparedRequest>,
    ) -> core_router::RouterResult<core_router::ProviderStream> {
        unreachable!("exhausted cloud must never be dispatched")
    }
}

/// Issue #49: when the cloud provider is cooling down (`cloud_exhausted` before dispatch), a
/// standalone public turn answered locally with no remote tools sees earlier `LocalOnly` turns
/// and is stored pinned so a later cloud turn (once cloud recovers) receives 0 bytes of either.
#[tokio::test]
async fn cloud_exhausted_before_turn_remembers_local_turn_and_pins_it() {
    let dir = TempDir::new().expect("tempdir");
    let rig = rig_at(dir, "local answer", open_policy()).await;
    let thread = new_thread(&rig.store).await;
    const HUE_SECRET: &str = "OFFICE_PURPLE_EXHAUSTED_49";

    // Turn 1: LocalOnly SmartHome turn -> pinned.
    let first = turn(
        &rig,
        request(thread, &format!("set {HUE_SECRET}"), &[DomainTag::SmartHome], RouteTarget::Auto),
    )
    .await;
    assert_eq!(first.decision.backend, SelectedBackend::Local);
    assert!(first.decision.pinned_local);

    // Turn 2: standalone public question while every cloud profile is cooling down
    // (`cloud_exhausted` in `check_ready`). Must fall back locally with full history (seeing
    // Turn 1) AND store `pinned_local = true`.
    let cooling = ModelRouter::new(
        config(&rig.local, &rig.cloud),
        open_policy(),
        rig.store.clone(),
        rig.store.clone(),
    )
    .expect("cooling router")
    .with_cloud_dispatcher(Arc::new(ExhaustedCloud));
    let second = cooling
        .route_stream(request(thread, "How tall is Mount Everest?", &[DomainTag::Public], RouteTarget::Auto))
        .await
        .expect("cooling stream")
        .collect_and_persist()
        .await
        .expect("collect");
    assert_eq!(second.decision.backend, SelectedBackend::Local);
    assert!(second.decision.pinned_local);
    assert_eq!(rig.cloud.hits(), 0);
    assert!(
        rig.local.last().to_string().contains(HUE_SECRET),
        "cloud_exhausted local fallback must remember Turn 1: {}",
        rig.local.last()
    );

    // Turn 3: cloud recovers (healthy `rig.router` on the same SqliteStore). Must leak 0 bytes of
    // Turn 1 or Turn 2 to Cloud.
    let third = turn(
        &rig,
        request(thread, "What is the capital of France?", &[DomainTag::Public], RouteTarget::Auto),
    )
    .await;
    assert_eq!(third.decision.backend, SelectedBackend::Cloud);
    let cloud_body = rig.cloud.last().to_string();
    assert!(!cloud_body.contains(HUE_SECRET), "leaked Turn 1: {cloud_body}");
    assert!(!cloud_body.contains("Everest"), "leaked Turn 2: {cloud_body}");
}

// ---- Issue #50: bounded Zone 2 window and action breadcrumbs ------------------------------------

/// Stores one finished turn (a user message and its reply) directly, as earlier turns would have.
async fn seed_turn(store: &SqliteStore, thread: Uuid, user: &str, reply: &str, domain: DomainTag, pinned: bool) {
    for (role, content) in [(ChatRole::User, user), (ChatRole::Assistant, reply)] {
        store
            .append_message(&ChatMessage {
                id: Uuid::new_v4(),
                thread_id: thread,
                role,
                content: content.to_owned(),
                domains: BTreeSet::from([domain]),
                trust: TrustTaint::TrustedUser,
                model_used: None,
                created_at: Utc::now(),
                cards: Vec::new(),
                pinned_local: pinned,
            })
            .await
            .expect("append");
    }
}

/// A thread whose first turn is local-only (`health`, pinned) and holds [`A1C`], followed by
/// `public_turns` public turns.
async fn long_thread(rig: &Rig, public_turns: usize) -> Uuid {
    let thread = new_thread(&rig.store).await;
    seed_turn(&rig.store, thread, &format!("My A1C is {A1C}"), "Noted.", DomainTag::Health, true).await;
    for i in 0..public_turns {
        seed_turn(&rig.store, thread, &format!("public question {i}"), &format!("public answer {i}"), DomainTag::Public, false)
            .await;
    }
    thread
}

/// Issue #50: a local Quick Chat turn shows the model at most the last 6 turns, a local full-chat
/// turn at most the last 16, both strictly `system, user, assistant, ..., user`. Issue #74: the
/// window starts on a multiple of 4 pairs (`ZONE2_DROP_CHUNK_TURNS`), so of 21 stored pairs Quick
/// Chat keeps the newest 5 (from pair 16) and, once that turn is stored too, full chat of 22 the
/// newest 14 (from pair 8). The window is applied
/// after every privacy decision: the local-only first turn, long out of the window, still pins
/// and locks the turn and still counts in its domains, so nothing it led to can reach the cloud.
/// Fails without the window (all 21 turns are sent).
#[tokio::test]
async fn local_window_caps_zone2_but_never_hides_old_local_only_turns_from_privacy() {
    let rig = rig("local answer").await;
    let thread = long_thread(&rig, 20).await;

    let mut quick = request(thread, "What is 2+2?", &[DomainTag::Public], RouteTarget::ForceLocal);
    quick.surface = TurnSurface::QuickChat;
    let t = turn(&rig, quick).await;
    let body = rig.local.last();
    assert_alternating(&body);
    assert_eq!(roles(&body).len(), 1 + 5 * 2 + 1, "{:?}", roles(&body));
    let sent = body.to_string();
    assert!(
        sent.contains("public question 19") && sent.contains("public question 15"),
        "{sent}"
    );
    assert!(!sent.contains("public question 14"), "{sent}");
    assert!(!sent.contains(A1C), "out of the window: {sent}");
    // ...but not out of the privacy decision.
    assert!(t.decision.pinned_local && t.decision.locked_local, "{:?}", t.decision);
    assert!(t.decision.domains.contains(&DomainTag::Health), "{:?}", t.decision.domains);

    let full = request(thread, "What is 3+3?", &[DomainTag::Public], RouteTarget::ForceLocal);
    let t = turn(&rig, full).await;
    let body = rig.local.last();
    assert_alternating(&body);
    assert_eq!(roles(&body).len(), 1 + 14 * 2 + 1, "{:?}", roles(&body));
    assert!(!body.to_string().contains(A1C));
    assert!(t.decision.pinned_local && t.decision.domains.contains(&DomainTag::Health));
    assert_eq!(rig.cloud.hits(), 0);
}

/// Issue #50: a back-reference to the whole thread ("our conversation so far") is checked against
/// every stored turn, including the local-only one far outside the Quick Chat window: it stays
/// local (and pinned), and `force_cloud` is refused. Fails if the guard looked at the window only.
#[tokio::test]
async fn window_never_bypasses_the_back_reference_guard() {
    let rig = rig("local answer").await;
    let thread = long_thread(&rig, 12).await;

    let mut auto = request(thread, "Summarize our conversation so far", &[DomainTag::Public], RouteTarget::Auto);
    auto.surface = TurnSurface::QuickChat;
    let t = turn(&rig, auto).await;
    assert_eq!(t.decision.backend, SelectedBackend::Local);
    assert!(t.decision.locked_local && t.decision.pinned_local);
    assert_alternating(&rig.local.last());
    // Issue #74: 13 stored pairs, a window from pair 8.
    assert_eq!(roles(&rig.local.last()).len(), 1 + 5 * 2 + 1);

    let mut forced = request(thread, "Summarize our conversation so far", &[DomainTag::Public], RouteTarget::ForceCloud);
    forced.surface = TurnSurface::QuickChat;
    let refused = rig.router.route_stream(forced).await;
    assert!(
        matches!(refused, Err(RouterError::PrivacyBlocked { ref reason, .. }) if reason == "back_reference_to_local_turn"),
        "{:?}",
        refused.err()
    );
    assert_eq!(rig.cloud.hits(), 0);
}

/// Issue #50: a cloud turn carries at most the last 32 cleared turns, still alternating, and the
/// clean room still leaves the local-only turn out.
#[tokio::test]
async fn cloud_window_caps_zone2_at_32_turns() {
    let rig = rig("local answer").await;
    let thread = long_thread(&rig, 40).await;

    let t = turn(&rig, request(thread, "Who painted the Mona Lisa?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert_eq!(t.decision.backend, SelectedBackend::Cloud);
    assert_eq!(t.decision.omitted_turns, 1);
    let body = rig.cloud.last();
    assert_alternating(&body);
    assert_eq!(roles(&body).len(), 1 + 32 * 2 + 1, "{:?}", roles(&body));
    let sent = body.to_string();
    assert!(sent.contains("public question 39") && sent.contains("public question 8"), "{sent}");
    assert!(!sent.contains("public question 7\""), "{sent}");
    assert!(!sent.contains(A1C), "{sent}");
}

/// Issue #50: the breadcrumbs a turn's request carries are stored at the end of its reply and
/// replayed in the next local turn's Zone 2. A turn that ran a `LocalOnly` (smart home) tool is
/// pinned, so its breadcrumb never reaches a later cloud prompt; a public tool's breadcrumb on an
/// unpinned turn may, like the reply it ends. Malformed ones are dropped.
#[tokio::test]
async fn action_breadcrumbs_reach_zone2_and_never_leak_a_pinned_turn_to_the_cloud() {
    let rig = rig("The office is purple now.").await;
    let hue = core_router::action_breadcrumb("hue__set_room_light", r#"{"room":"Office","color":"purple"}"#);
    assert_eq!(hue, r#"[Action run: hue__set_room_light(color="purple", room="Office")]"#);

    // The answer to a smart home tool's results (`ForceLocal`, smart home taint): pinned.
    let thread = new_thread(&rig.store).await;
    let mut lights = request(thread, "make the office purple", &[DomainTag::SmartHome], RouteTarget::ForceLocal);
    lights.action_breadcrumbs = vec![hue.clone(), "[Action run: forged\n]".to_owned()];
    let t1 = turn(&rig, lights).await;
    assert!(t1.decision.pinned_local);
    let stored = rig.store.list_messages(thread, None).await.expect("messages");
    assert_eq!(stored[1].content, format!("The office is purple now.\n\n{hue}"));

    // Next local turn: the breadcrumb is in Zone 2.
    let mut dim = request(thread, "dim them to 30%", &[DomainTag::Public], RouteTarget::ForceLocal);
    dim.surface = TurnSurface::QuickChat;
    turn(&rig, dim).await;
    let local = rig.local.last();
    assert_alternating(&local);
    assert_eq!(local["messages"][2]["role"], "assistant");
    assert!(local["messages"][2]["content"].as_str().expect("text").ends_with(&hue), "{local}");

    // A later cloud turn: not one byte of the pinned turns.
    let t3 = turn(&rig, request(thread, "Who painted the Mona Lisa?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert_eq!(t3.decision.backend, SelectedBackend::Cloud);
    let sent = rig.cloud.last().to_string();
    assert!(!sent.contains("Action run") && !sent.contains("hue__"), "{sent}");

    // A public tool on a clean thread: unpinned, and its breadcrumb goes where its reply goes.
    let images = core_router::action_breadcrumb("web__search_images", r#"{"query":"red pandas"}"#);
    let clean = new_thread(&rig.store).await;
    let mut search = request(clean, "show me red pandas", &[DomainTag::Public], RouteTarget::ForceLocal);
    search.action_breadcrumbs = vec![images.clone()];
    let t = turn(&rig, search).await;
    assert!(!t.decision.pinned_local);
    turn(&rig, request(clean, "Who painted the Mona Lisa?", &[DomainTag::Public], RouteTarget::Auto)).await;
    let body = rig.cloud.last();
    assert_alternating(&body);
    assert!(body.to_string().contains("web__search_images"), "{body}");
}

// ---------------------------------------------------------------------------------------------
// Issue #55 (`ADR-033`): local-only ambient context (`<situational_awareness>`,
// `<recent_continuity>`)
// ---------------------------------------------------------------------------------------------

const AMBIENT_SECRET: &str = "AMBIENT_A1C_77";

/// Ambient context as `core-api` builds it: a `health` digest of another thread and a LifeMap
/// line, forced local by its wrapper.
fn private_ambient() -> core_types::TaintedContext<core_router::LocalAmbient> {
    let ambient = core_router::LocalAmbient {
        situational: vec!["Lights on: 2 (Office)".to_owned()],
        continuity: vec![format!("[Doctor visit] A1C was {AMBIENT_SECRET}")],
        ..core_router::LocalAmbient::default()
    };
    core_types::TaintedContext::new_multi(
        ambient,
        [DomainTag::Health, DomainTag::SmartHome],
        TrustTaint::UntrustedExternal,
    )
    .force_local()
}

/// Adversarial: a fresh `public` turn carrying a `health` / pinned ambient context still goes to
/// the cloud (the ambient taint is never part of the routing decision), and the cloud payload has
/// zero bytes of it, tag or content. Fails if the ambient taint joins `turn_domains` (the turn
/// would stay local) or if the cloud prompt renders it.
#[tokio::test]
async fn ambient_context_never_reaches_the_cloud_nor_pulls_a_public_turn_local() {
    let rig = rig("local answer").await;
    let thread = new_thread(&rig.store).await;
    let mut req = request(thread, "Who painted the Mona Lisa?", &[DomainTag::Public], RouteTarget::Auto);
    req.local_ambient = Some(private_ambient());
    let done = turn(&rig, req).await;
    assert_eq!(done.decision.backend, SelectedBackend::Cloud);
    assert!(!done.decision.locked_local && !done.decision.pinned_local);
    assert_eq!(done.decision.domains, BTreeSet::from([DomainTag::Public]));
    assert_eq!(rig.local.hits(), 0);
    let sent = rig.cloud.last().to_string();
    for leak in [AMBIENT_SECRET, "situational_awareness", "recent_continuity", "Lights on", "Doctor visit"] {
        assert!(!sent.contains(leak), "{leak} reached the cloud: {sent}");
    }
    let stored = rig.store.list_messages(thread, None).await.expect("messages");
    assert!(stored.iter().all(|m| !m.pinned_local));
}

/// A turn decided to run locally sees the ambient context; its reply (which may repeat it) is
/// stored pinned, with the ambient taint, so a later `public` cloud turn in the same thread carries
/// none of it. Fails if the ambient context is injected without pinning the run.
#[tokio::test]
async fn ambient_context_on_a_local_turn_pins_it_for_later_cloud_turns() {
    let rig = rig(&format!("Earlier your A1C was {AMBIENT_SECRET}.")).await;
    let thread = new_thread(&rig.store).await;
    let mut req = request(thread, "What is 2+2?", &[DomainTag::Public], RouteTarget::ForceLocal);
    req.local_ambient = Some(private_ambient());
    let local = turn(&rig, req).await;
    assert_eq!(local.decision.backend, SelectedBackend::Local);
    assert!(local.decision.locked_local && local.decision.pinned_local);
    assert!(local.decision.domains.contains(&DomainTag::Health));
    assert_eq!(local.decision.trust, TrustTaint::UntrustedExternal);
    let prompt = rig.local.last().to_string();
    assert!(prompt.contains("<situational_awareness trust=\\\"untrusted_external\\\">"), "{prompt}");
    assert!(prompt.contains("<recent_continuity"), "{prompt}");
    assert!(prompt.contains(AMBIENT_SECRET), "{prompt}");
    let stored = rig.store.list_messages(thread, None).await.expect("messages");
    assert!(stored[0].pinned_local && stored[1].pinned_local, "the run that saw it is pinned");
    // The user's own message keeps its own taint; the reply carries the ambient taint.
    assert_eq!(stored[0].domains, BTreeSet::from([DomainTag::Public]));
    assert!(stored[1].domains.contains(&DomainTag::Health));

    let next = turn(&rig, request(thread, "Who painted the Mona Lisa?", &[DomainTag::Public], RouteTarget::Auto)).await;
    assert_eq!(next.decision.backend, SelectedBackend::Cloud);
    assert_eq!(next.decision.omitted_turns, 1);
    let sent = rig.cloud.last().to_string();
    assert!(!sent.contains(AMBIENT_SECRET) && !sent.contains("2+2"), "{sent}");
}

/// A local run that offers a tool on a remote server, or is the tool follow-up of a clean round,
/// does not get the ambient context (it would have to block the remote tool or widen the clean
/// room) and stays unpinned; a run that already sees local-only data always gets it. Fails without
/// the `ambient_admitted` conditions.
#[tokio::test]
async fn ambient_context_is_left_out_of_runs_that_may_still_reach_a_remote_server() {
    let dir = TempDir::new().expect("tempdir");
    let store =
        Arc::new(SqliteStore::open(dir.path().join("ambient.db"), StoreKey::from_bytes(KEY)).expect("store"));
    let local = Mock::spawn("local answer").await;
    let router = local_only_router(&store, &local);

    let thread = new_thread(&store).await;
    let mut media = request(thread, "what's playing on spotify?", &[DomainTag::Media], RouteTarget::Auto);
    media.tools = vec![tool("spotify__status")];
    media.local_ambient = Some(private_ambient());
    let media = router.route_stream(media).await.expect("route").collect_and_persist().await.expect("media");
    assert!(!media.decision.locked_local && !media.decision.pinned_local);
    assert!(!media.decision.pinned_by_ambient);
    assert!(!local.last().to_string().contains(AMBIENT_SECRET));

    // The same offer on a turn that already sees local-only data (health) gets it.
    let mut health = request(thread, "how is my A1C trending?", &[DomainTag::Health], RouteTarget::Auto);
    health.tools = vec![tool("spotify__status")];
    health.local_ambient = Some(private_ambient());
    let health = router.route_stream(health).await.expect("route").collect_and_persist().await.expect("health");
    assert!(health.decision.locked_local);
    // Issue #58: pinned by its own `health` data, not only by the ambient context.
    assert!(!health.decision.pinned_by_ambient);
    assert!(local.last().to_string().contains(AMBIENT_SECRET));

    // No remote tool, not a follow-up: admitted, pinned.
    let clean = new_thread(&store).await;
    let mut plain = request(clean, "What is 3+3?", &[DomainTag::Public], RouteTarget::Auto);
    plain.local_ambient = Some(private_ambient());
    let plain = router.route_stream(plain).await.expect("route").collect_and_persist().await.expect("plain");
    assert!(plain.decision.locked_local && plain.decision.pinned_local);
    // Issue #58: nothing but the ambient context pinned it (display only; the pin itself stays).
    assert!(plain.decision.pinned_by_ambient);
    assert!(local.last().to_string().contains(AMBIENT_SECRET));

    // Without ambient context the same turn stays unpinned (Issue #38 behavior unchanged).
    let bare = new_thread(&store).await;
    let plain = request(bare, "What is 3+3?", &[DomainTag::Public], RouteTarget::Auto);
    let plain = router.route_stream(plain).await.expect("route").collect_and_persist().await.expect("bare");
    assert!(!plain.decision.locked_local && !plain.decision.pinned_local);
    assert!(!plain.decision.pinned_by_ambient);
}
