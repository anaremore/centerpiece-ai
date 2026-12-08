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
    let daemon = TestDaemon::start().await;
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
    let now = Utc::now();
    daemon
        .store
        .upsert_memory(&MemoryEntry {
            id: Uuid::new_v4(),
            title: title.to_owned(),
            content: "Colorado trip notes".to_owned(),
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
