//! Issue #100 (Tier A, `ADR-061`): semantic recall of vault captures and tasks in a chat turn.
//!
//! Each test names what it fails without: the `Full` semantic leg over captures, the `TrustedUser`
//! filter of `Filtered` before the top-K, the `PublicOnly` exclusion, the one-embedding-per-turn
//! rule, the bounded backfill input, or the write-time embedding of a task.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use chrono::Utc;
use core_router::{LocalBackendKind, LocalProviderConfig};
use core_store::{MemoryStore, QueryEmbedding, RawCaptureStore, TaskStore, VaultRecallStore};
use core_types::{DomainTag, MemoryEntry, RawCapture, TaskItem, TaskStatus, TrustTaint};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use uuid::Uuid;

use super::retrieval::{retrieve_turn_context_embedded, retrieve_turn_context_with, RecallMode};
use crate::test_support::TestDaemon;
use crate::{Intent, IntentVerdict, ScriptedIntent};

const MODEL: &str = "nomic-embed-text:latest";
const FLIGHT: &str = "Subject: Delta flight to Denver confirmed for Friday\nFrom: Delta <no-reply@delta.example>\n\nYour booking CANARY_FLIGHT_100 is confirmed.";
const COLORADO: &str = "when is my Colorado trip?";

/// A toy semantic space: anything about the trip points one way, everything else another.
fn toy_vector(text: &str) -> [f32; 3] {
    let lower = text.to_lowercase();
    if ["denver", "colorado", "trip", "flight"].iter().any(|w| lower.contains(w)) {
        [0.9, 0.1, 0.0]
    } else {
        [0.0, 0.1, 1.0]
    }
}

fn query(vector: [f32; 3]) -> QueryEmbedding {
    QueryEmbedding::new(MODEL, vector.to_vec()).with_min_similarity(crate::SEMANTIC_MIN_SIMILARITY)
}

fn capture(content: &str, domain: DomainTag, trust: TrustTaint, days_ago: i64) -> RawCapture {
    let now = Utc::now();
    RawCapture {
        id: Uuid::new_v4(),
        source: "imap:personal".to_owned(),
        content: content.to_owned(),
        domain,
        trust,
        metadata_json: None,
        captured_at: now - chrono::Duration::days(days_ago),
        expires_at: now + chrono::Duration::days(30),
        consolidated: false,
    }
}

fn task(title: &str, trust: TrustTaint) -> TaskItem {
    let now = Utc::now();
    TaskItem {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        notes: None,
        status: TaskStatus::Open,
        priority: 1,
        due_at: None,
        domain: DomainTag::Tasks,
        trust,
        source_ref: None,
        created_at: now,
        updated_at: now,
    }
}

async fn sealed_capture(daemon: &TestDaemon, c: &RawCapture, vector: [f32; 3]) {
    daemon.store.insert_raw_capture(c).await.expect("capture");
    assert!(daemon.store.set_capture_embedding(c.id, MODEL, &vector).await.expect("seal"));
}

async fn sealed_task(daemon: &TestDaemon, t: &TaskItem, vector: [f32; 3]) {
    daemon.store.upsert_task(t).await.expect("task");
    assert!(daemon
        .store
        .set_task_embedding_if_unchanged(t.id, MODEL, &vector, t.updated_at)
        .await
        .expect("seal"));
}

/// "when is my Colorado trip?" (Stage 3: `email`, `calendar`) recalls the flight email in `Full`
/// although they share no word, with the email's own domain and trust; without a query vector it
/// does not, and an explicit `public` choice never recalls it by meaning. Fails without the
/// semantic leg over captures, or if `PublicOnly` runs it.
#[tokio::test]
async fn paraphrased_flight_email_is_recalled_in_full_mode_only_with_a_vector() {
    let daemon = TestDaemon::start().await;
    let flight = capture(FLIGHT, DomainTag::Email, TrustTaint::UntrustedExternal, 5);
    sealed_capture(&daemon, &flight, [0.9, 0.1, 0.0]).await;
    let personal = BTreeSet::from([DomainTag::Email, DomainTag::Calendar]);
    let q = query(toy_vector(COLORADO));

    let full = retrieve_turn_context_embedded(&daemon.state, COLORADO, &personal, RecallMode::Full, Some(q.clone()))
        .await
        .expect("recall");
    let hit = full
        .iter()
        .find(|c| c.content.contains("CANARY_FLIGHT_100"))
        .unwrap_or_else(|| panic!("flight email not recalled: {full:?}"));
    assert_eq!((hit.domain, hit.trust), (DomainTag::Email, TrustTaint::UntrustedExternal));
    assert_eq!(hit.source_ref.as_deref(), Some(flight.id.to_string().as_str()));

    let lexical = retrieve_turn_context_embedded(&daemon.state, COLORADO, &personal, RecallMode::Full, None)
        .await
        .expect("recall");
    assert!(lexical.iter().all(|c| !c.content.contains("CANARY_FLIGHT_100")), "{lexical:?}");

    // Scoped to the turn's domains: a `finance` turn does not pull the email in by meaning.
    let finance = BTreeSet::from([DomainTag::Finance]);
    let other = retrieve_turn_context_embedded(&daemon.state, COLORADO, &finance, RecallMode::Full, Some(q.clone()))
        .await
        .expect("recall");
    assert!(other.iter().all(|c| !c.content.contains("CANARY_FLIGHT_100")), "{other:?}");

    // `PublicOnly`: never by meaning, even for a capture stored as `public`.
    let public_flight = capture(FLIGHT, DomainTag::Public, TrustTaint::TrustedUser, 5);
    sealed_capture(&daemon, &public_flight, [0.9, 0.1, 0.0]).await;
    let public = BTreeSet::from([DomainTag::Public]);
    let public_turn = retrieve_turn_context_embedded(&daemon.state, COLORADO, &public, RecallMode::PublicOnly, Some(q))
        .await
        .expect("recall");
    assert!(public_turn.iter().all(|c| !c.content.contains("CANARY_FLIGHT_100")), "{public_turn:?}");
}

/// A `Filtered` `world` turn: a newsletter and an imported task with a perfect (1.0) cosine never
/// reach it, while the user's own note (0.8) does, so the semantic leg did run. Fails if the
/// `TrustedUser` filter is dropped or applied after the top-K.
#[tokio::test]
async fn untrusted_newsletter_with_a_perfect_vector_never_taints_a_filtered_turn() {
    let daemon = TestDaemon::start().await;
    for n in 0..60 {
        let newsletter = capture(&format!("Weekly travel deals CANARY_NEWS_{n}"), DomainTag::Email, TrustTaint::UntrustedExternal, 1);
        sealed_capture(&daemon, &newsletter, [1.0, 0.0, 0.0]).await;
    }
    sealed_task(&daemon, &task("Imported CANARY_IMPORTED_TASK", TrustTaint::UntrustedExternal), [1.0, 0.0, 0.0]).await;
    let own = capture("Own voice note CANARY_OWN_NOTE", DomainTag::Notes, TrustTaint::TrustedUser, 1);
    sealed_capture(&daemon, &own, [0.8, 0.6, 0.0]).await;

    let world = BTreeSet::from([DomainTag::Public]);
    let recalled = retrieve_turn_context_embedded(
        &daemon.state,
        "how do volcanoes form?",
        &world,
        RecallMode::Filtered,
        Some(query([1.0, 0.0, 0.0])),
    )
    .await
    .expect("recall");
    assert!(recalled.iter().any(|c| c.content.contains("CANARY_OWN_NOTE")), "{recalled:?}");
    assert!(recalled.iter().all(|c| c.trust == TrustTaint::TrustedUser), "{recalled:?}");
    assert!(
        recalled.iter().all(|c| !c.content.contains("CANARY_NEWS") && !c.content.contains("CANARY_IMPORTED")),
        "{recalled:?}"
    );
}

/// A loopback Ollama stand-in: `/api/tags` lists the embedding model, `/api/embed` answers with
/// [`toy_vector`] and counts its calls and inputs.
#[derive(Clone, Default)]
struct Ollama {
    embed_hits: Arc<AtomicUsize>,
    inputs: Arc<Mutex<Vec<String>>>,
}

impl Ollama {
    async fn spawn() -> (Self, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let mock = Self::default();
        let app = Router::new()
            .route("/api/tags", get(Self::tags))
            .route("/api/embed", post(Self::embed))
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        (mock, url)
    }

    async fn tags() -> impl IntoResponse {
        let body = json!({ "models": [{ "name": "qwen3:8b" }, { "name": MODEL }] });
        ([(header::CONTENT_TYPE, "application/json")], body.to_string())
    }

    async fn embed(State(mock): State<Self>, body: String) -> impl IntoResponse {
        mock.embed_hits.fetch_add(1, Ordering::SeqCst);
        let request: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        // Issue #53: the embedding model always runs on the CPU.
        if request["options"]["num_gpu"] != 0 {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let input = request["input"].as_str().unwrap_or_default().to_owned();
        if input.contains("FAIL_EMBED") {
            mock.inputs.lock().expect("lock").push(input);
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let vector = toy_vector(&input);
        mock.inputs.lock().expect("lock").push(input);
        let answer = json!({ "model": MODEL, "embeddings": [vector] });
        ([(header::CONTENT_TYPE, "application/json")], answer.to_string()).into_response()
    }

    fn hits(&self) -> usize {
        self.embed_hits.load(Ordering::SeqCst)
    }
}

async fn daemon_with_ollama() -> (TestDaemon, Ollama) {
    daemon_with_ollama_and(ScriptedIntent::offline()).await
}

async fn daemon_with_ollama_and(intent: ScriptedIntent) -> (TestDaemon, Ollama) {
    let intent = Arc::new(intent);
    let daemon = TestDaemon::with_setup(core_types::PrivacyPolicy::default(), false, move |state| {
        state.with_intent_classifier(intent)
    })
    .await;
    let (ollama, url) = Ollama::spawn().await;
    daemon
        .state
        .router
        .update_local_config(LocalProviderConfig {
            backend: LocalBackendKind::Ollama,
            base_url: url,
            model: "qwen3:8b".to_owned(),
            ..LocalProviderConfig::default()
        })
        .expect("local config");
    (daemon, ollama)
}

async fn remember(daemon: &TestDaemon, title: &str, trust: TrustTaint) {
    remember_text(daemon, title, "Colorado trip notes", trust).await;
}

async fn remember_text(daemon: &TestDaemon, title: &str, content: &str, trust: TrustTaint) {
    let now = Utc::now();
    daemon
        .store
        .upsert_memory(&MemoryEntry {
            id: Uuid::new_v4(),
            title: title.to_owned(),
            content: content.to_owned(),
            domain: DomainTag::Notes,
            trust,
            source_refs: Vec::new(),
            embedding: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("memory");
}

/// The backfill embeds memories, tasks and captures over loopback with bounded input; then a
/// `Full` turn that reads memories, tasks and captures in both trust legs asks `/api/embed`
/// exactly once, and still recalls the flight email by meaning. Fails if a leg embeds the turn
/// again (before Issue #100 the two memory legs each did), or if the backfill skips captures or
/// tasks, or sends a whole blob.
#[tokio::test]
async fn one_turn_embeds_its_text_once_for_memories_tasks_and_captures() {
    let (daemon, ollama) = daemon_with_ollama().await;
    remember(&daemon, "Trip packing list", TrustTaint::TrustedUser).await;
    remember(&daemon, "Ski resort newsletter", TrustTaint::UntrustedExternal).await;
    daemon.store.upsert_task(&task("Book Denver hotel", TrustTaint::TrustedUser)).await.expect("task");
    daemon.store.upsert_task(&task("Imported reminder", TrustTaint::UntrustedExternal)).await.expect("task");
    let flight = capture(FLIGHT, DomainTag::Email, TrustTaint::UntrustedExternal, 5);
    daemon.store.insert_raw_capture(&flight).await.expect("flight");
    let huge = format!("Subject: Minutes\n\n{}", "lorem ipsum ".repeat(5_000));
    daemon
        .store
        .insert_raw_capture(&capture(&huge, DomainTag::Notes, TrustTaint::TrustedUser, 1))
        .await
        .expect("huge");

    let embedded = daemon.state.memory_embeddings().backfill_once().await;
    assert_eq!(embedded, 6, "2 memories + 2 tasks + 2 captures");
    assert!(daemon.store.list_unembedded_captures(MODEL, 10).await.expect("captures").is_empty());
    assert!(daemon.store.list_unembedded_tasks(MODEL, 10).await.expect("tasks").is_empty());
    let longest = ollama.inputs.lock().expect("lock").iter().map(|i| i.chars().count()).max();
    assert!(longest.is_some_and(|n| n <= crate::MAX_VAULT_EMBED_CHARS), "{longest:?}");

    let before = ollama.hits();
    let personal = BTreeSet::from([DomainTag::Email, DomainTag::Calendar]);
    let recalled = retrieve_turn_context_with(&daemon.state, COLORADO, &[], &personal, RecallMode::Full)
        .await
        .expect("recall");
    assert_eq!(ollama.hits() - before, 1, "one /api/embed call per turn");
    assert!(recalled.iter().any(|c| c.content.contains("CANARY_FLIGHT_100")), "{recalled:?}");
    assert!(recalled.iter().any(|c| c.content.contains("Book Denver hotel")), "{recalled:?}");
}

/// Creating a task over HTTP embeds it in the background (write-time, best effort) without
/// holding the answer. Fails without the nudge on task writes.
#[tokio::test]
async fn a_created_task_is_embedded_in_the_background() {
    let (daemon, _ollama) = daemon_with_ollama().await;
    let (status, created) = daemon
        .post("tasks", json!({ "title": "Renew passport before the Denver trip" }))
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{created}");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let pending = daemon.store.list_unembedded_tasks(MODEL, 10).await.expect("pending");
        if pending.is_empty() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "the new task was never embedded");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Review B1 (`Filtered ⊆ Full`): through real turns (`build_request`, a scripted Stage 3, the
/// prompt embedded by the loopback stand-in), every `TrustedUser` record the fallback (`Filtered`)
/// recalls by meaning, a `TrustedUser` audio capture and a `health` task outside the turn's
/// domains, is recalled by every Stage 3 answer, including `personal: ["email"]` and
/// `action: ["smart_home"]`. Fails if the user's own semantic leg is narrowed to the turn's
/// domains in `Full`.
#[tokio::test]
async fn every_stage_3_answer_recalls_the_users_own_records_the_fallback_recalls_by_meaning() {
    let (daemon, _ollama) = daemon_with_ollama().await;
    let audio = capture("Voice memo: pack the ski boots for Denver", DomainTag::Audio, TrustTaint::TrustedUser, 1);
    daemon.store.insert_raw_capture(&audio).await.expect("audio");
    let mut health = task("Altitude pills for the Denver ski week", TrustTaint::TrustedUser);
    health.domain = DomainTag::Health;
    daemon.store.upsert_task(&health).await.expect("health task");
    let newsletter = capture("Subject: Flight deals to Denver this Friday", DomainTag::Email, TrustTaint::UntrustedExternal, 1);
    daemon.store.insert_raw_capture(&newsletter).await.expect("newsletter");
    assert_eq!(daemon.state.memory_embeddings().backfill_once().await, 3);

    let thread = daemon.new_thread("t").await;
    let body = |message: &str| -> super::ChatRequest {
        serde_json::from_value(json!({ "thread_id": thread, "message": message })).expect("body")
    };
    let own = |request: &core_router::RouteRequest| -> BTreeSet<String> {
        request
            .retrieved_memories
            .iter()
            .filter(|m| m.trust == TrustTaint::TrustedUser)
            .filter_map(|m| m.source_ref.clone())
            .collect()
    };
    let answers = [
        IntentVerdict::new(Intent::World, false, &[]),
        IntentVerdict::new(Intent::Chat, false, &[]),
        IntentVerdict::new(Intent::Personal, false, &[]),
        IntentVerdict::new(Intent::Personal, true, &[DomainTag::Email]),
        IntentVerdict::new(Intent::Personal, true, &[DomainTag::Email, DomainTag::Calendar]),
        IntentVerdict::new(Intent::Action, false, &[DomainTag::SmartHome]),
    ];
    let mut checked = 0;
    for message in [COLORADO, "how long is the flight to colorado?"] {
        let (fallback, _) = super::build_request(&daemon.state, &body(message)).await.expect("fallback");
        let fallback = own(&fallback);
        // The property is not vacuous: the fallback recalls both by meaning alone.
        assert!(fallback.contains(&audio.id.to_string()), "{message}: {fallback:?}");
        assert!(fallback.contains(&health.id.to_string()), "{message}: {fallback:?}");
        for answer in &answers {
            let state = daemon
                .state
                .clone()
                .with_intent_classifier(Arc::new(ScriptedIntent::answering(answer.clone())));
            let (request, _) = super::build_request(&state, &body(message)).await.expect("answered");
            let got = own(&request);
            let missing: Vec<&String> = fallback.difference(&got).collect();
            assert!(missing.is_empty(), "{message} / {answer:?}: lost {missing:?}");
            checked += 1;
        }
    }
    assert_eq!(checked, 2 * answers.len());

    // The same at the retrieval level, mode by mode: `Filtered` (a `world` turn) ⊆ `Full` with
    // any domains a Stage 3 answer can bring.
    let ids = |out: &[core_router::RetrievedContext]| -> BTreeSet<String> {
        out.iter()
            .filter(|c| c.trust == TrustTaint::TrustedUser)
            .filter_map(|c| c.source_ref.clone())
            .collect()
    };
    let q = query(toy_vector(COLORADO));
    let world = BTreeSet::from([DomainTag::Public]);
    let filtered = retrieve_turn_context_embedded(&daemon.state, COLORADO, &world, RecallMode::Filtered, Some(q.clone()))
        .await
        .expect("filtered");
    let filtered = ids(&filtered);
    assert!(filtered.contains(&audio.id.to_string()) && filtered.contains(&health.id.to_string()), "{filtered:?}");
    for domains in [
        BTreeSet::from([DomainTag::Email]),
        BTreeSet::from([DomainTag::SmartHome]),
        BTreeSet::from([DomainTag::Email, DomainTag::Calendar]),
        BTreeSet::from([DomainTag::Notes]),
        BTreeSet::from([DomainTag::Public]),
        BTreeSet::new(),
    ] {
        let full = retrieve_turn_context_embedded(&daemon.state, COLORADO, &domains, RecallMode::Full, Some(q.clone()))
            .await
            .expect("full");
        let full = ids(&full);
        assert!(filtered.is_subset(&full), "{domains:?}: {filtered:?} not in {full:?}");
    }
}

/// Review SF1: a `Full` turn that names no personal domain (a locked thread, attachments, an
/// `action` naming none) never searches `UntrustedExternal` captures or tasks by meaning, even
/// one with a perfect vector; the user's own still are. Fails if an empty narrowing reads as
/// "every domain" on the untrusted leg.
#[tokio::test]
async fn a_full_turn_naming_no_personal_domain_never_recalls_untrusted_records_by_meaning() {
    let daemon = TestDaemon::start().await;
    let newsletter = capture("Weekly deals CANARY_UNTRUSTED_MAIL", DomainTag::Email, TrustTaint::UntrustedExternal, 1);
    sealed_capture(&daemon, &newsletter, [1.0, 0.0, 0.0]).await;
    sealed_task(&daemon, &task("Imported CANARY_UNTRUSTED_TASK", TrustTaint::UntrustedExternal), [1.0, 0.0, 0.0]).await;
    let own = capture("Own note CANARY_OWN_FULL", DomainTag::Notes, TrustTaint::TrustedUser, 1);
    sealed_capture(&daemon, &own, [0.9, 0.1, 0.0]).await;
    for domains in [BTreeSet::from([DomainTag::Public]), BTreeSet::new()] {
        let recalled = retrieve_turn_context_embedded(
            &daemon.state,
            "how do volcanoes form?",
            &domains,
            RecallMode::Full,
            Some(query([1.0, 0.0, 0.0])),
        )
        .await
        .expect("recall");
        assert!(recalled.iter().any(|c| c.content.contains("CANARY_OWN_FULL")), "{domains:?}: {recalled:?}");
        assert!(
            recalled.iter().all(|c| !c.content.contains("CANARY_UNTRUSTED")),
            "{domains:?}: {recalled:?}"
        );
    }
    // Named personal domains: the untrusted leg searches by meaning within them.
    let email = BTreeSet::from([DomainTag::Email]);
    let scoped = retrieve_turn_context_embedded(&daemon.state, "how do volcanoes form?", &email, RecallMode::Full, Some(query([1.0, 0.0, 0.0])))
        .await
        .expect("recall");
    assert!(scoped.iter().any(|c| c.content.contains("CANARY_UNTRUSTED_MAIL")), "{scoped:?}");
}

/// Review SF1/SF2 (backfill): failing memories never starve tasks or captures (each kind has its
/// own failure budget), blank text is skipped without counting as a failure, and a memory is cut
/// to `MAX_VAULT_EMBED_CHARS` like a task or capture. Fails with one shared budget, with blank
/// text counted (or ending the pass), or with uncapped memory text.
#[tokio::test]
async fn failing_memories_and_blank_captures_never_starve_the_other_kinds() {
    let (daemon, ollama) = daemon_with_ollama().await;
    for n in 0..4 {
        remember_text(&daemon, &format!("Broken {n}"), "FAIL_EMBED", TrustTaint::TrustedUser).await;
    }
    let long = format!("Meeting minutes {}", "lorem ipsum ".repeat(2_000));
    remember_text(&daemon, "Long", &long, TrustTaint::TrustedUser).await;
    let pending_task = task("Book Denver hotel", TrustTaint::TrustedUser);
    daemon.store.upsert_task(&pending_task).await.expect("task");
    let real = capture(FLIGHT, DomainTag::Email, TrustTaint::UntrustedExternal, 5);
    daemon.store.insert_raw_capture(&real).await.expect("capture");
    // Newer than the real capture, so listed (and tried) first.
    for _ in 0..4 {
        daemon.store.insert_raw_capture(&capture("   \n\t ", DomainTag::Notes, TrustTaint::TrustedUser, 1)).await.expect("blank");
    }

    let stored = daemon.state.memory_embeddings().backfill_once().await;
    assert!(daemon.store.list_unembedded_tasks(MODEL, 10).await.expect("tasks").is_empty(), "tasks starved");
    let left: Vec<Uuid> = daemon.store.list_unembedded_captures(MODEL, 10).await.expect("captures").iter().map(|c| c.id).collect();
    assert!(!left.contains(&real.id), "the real capture was starved by blank ones");
    assert_eq!(stored, 3, "the long memory, the task and the real capture");
    let inputs = ollama.inputs.lock().expect("lock").clone();
    assert!(inputs.iter().all(|i| !i.trim().is_empty()), "blank text was sent");
    let longest = inputs.iter().map(|i| i.chars().count()).max().unwrap_or_default();
    assert!(longest <= crate::MAX_VAULT_EMBED_CHARS, "{longest}");
}
