//! Issue #80 (Tier A, ADR-050): the sleep-time contradiction judge.
//!
//! Every test runs the judge against a real `ModelRouter` whose local backend is a loopback mock
//! llama-server and — where it matters — whose cloud backend is a second loopback mock that
//! counts every request it gets. Each test names the invariant it guards and fails without it.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use chrono::Duration as ChronoDuration;
use core_router::{
    CloudProviderConfig, CloudProviderKind, LocalBackendKind, LocalProviderConfig, RouterConfig,
};
use core_store::{AuditFilter, SqliteStore, StoreKey, ThreadArchiveFilter};
use core_types::lifecycle::ConflictStatus;
use core_types::{DomainTag, PrivacyPolicy};
use serde_json::Value;
use tokio::net::TcpListener;

use super::*;

const T: TrustTaint = TrustTaint::TrustedUser;
const U: TrustTaint = TrustTaint::UntrustedExternal;

struct TestClock(std::sync::Mutex<DateTime<Utc>>);

impl TestClock {
    fn new(at: DateTime<Utc>) -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::new(at)))
    }
    fn advance(&self, by: ChronoDuration) {
        let mut now = self.0.lock().expect("clock");
        *now += by;
    }
}

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().expect("clock")
    }
}

/// A loopback mock llama-server: answers each request with `reply(body)`, keeps every body.
struct MockLocal {
    url: String,
    bodies: Arc<std::sync::Mutex<Vec<Value>>>,
}

impl MockLocal {
    fn count(&self) -> usize {
        self.bodies.lock().expect("bodies").len()
    }
    fn bodies(&self) -> Vec<Value> {
        self.bodies.lock().expect("bodies").clone()
    }
}

async fn spawn_local(
    reply: impl Fn(&str) -> String + Send + Sync + 'static,
    delay: std::time::Duration,
) -> MockLocal {
    let bodies: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
    let kept = Arc::clone(&bodies);
    let reply = Arc::new(reply);
    let app = Router::new().route(
        "/v1/chat/completions",
        post(move |body: axum::body::Bytes| {
            let kept = Arc::clone(&kept);
            let reply = Arc::clone(&reply);
            async move {
                let text = String::from_utf8_lossy(&body).into_owned();
                kept.lock()
                    .expect("bodies")
                    .push(serde_json::from_str(&text).unwrap_or(Value::Null));
                tokio::time::sleep(delay).await;
                let chunk = json!({ "choices": [{ "delta": { "content": reply(&text) } }] });
                let sse = format!("data: {chunk}\n\ndata: [DONE]\n\n");
                (StatusCode::OK, [("content-type", "text/event-stream")], sse)
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve local");
    });
    MockLocal {
        url: format!("http://{addr}"),
        bodies,
    }
}

/// A loopback "cloud" that counts every request on any path and answers like an OpenAI server.
async fn spawn_cloud() -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&hits);
    let app = Router::new().fallback(move || {
        let counted = Arc::clone(&counted);
        async move {
            counted.fetch_add(1, Ordering::SeqCst);
            let chunk = json!({ "choices": [{ "delta": { "content": "{\"label\":\"contradicts\"}" } }] });
            let sse = format!("data: {chunk}\n\ndata: [DONE]\n\n");
            (StatusCode::OK, [("content-type", "text/event-stream")], sse)
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind cloud");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve cloud");
    });
    (format!("http://{addr}/v1"), hits)
}

fn store() -> Arc<SqliteStore> {
    Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([80; 32])).expect("store"))
}

fn router(
    store: &Arc<SqliteStore>,
    local_url: &str,
    cloud_url: Option<&str>,
    clock: Arc<dyn Clock>,
) -> Arc<ModelRouter> {
    router_with_policy(store, local_url, cloud_url, clock, PrivacyPolicy::default())
}

/// The most permissive policy there is: `notes` may go to the cloud and so may background work.
fn open_policy() -> PrivacyPolicy {
    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Notes, core_types::DomainPolicy::CloudAllowed);
    policy.background_allow_cloud = true;
    policy
}

fn router_with_policy(
    store: &Arc<SqliteStore>,
    local_url: &str,
    cloud_url: Option<&str>,
    clock: Arc<dyn Clock>,
    policy: PrivacyPolicy,
) -> Arc<ModelRouter> {
    Arc::new(
        ModelRouter::with_clock(
            RouterConfig {
                local: LocalProviderConfig {
                    backend: LocalBackendKind::LlamaServer,
                    base_url: local_url.to_owned(),
                    model: "qwen3.5:9b".to_owned(),
                    ..Default::default()
                },
                cloud: cloud_url.map(|url| {
                    CloudProviderConfig::new(
                        CloudProviderKind::OpenAiCompatible,
                        url,
                        "cloud-model",
                        "cloud-key",
                    )
                }),
                request_timeout_secs: 30,
            },
            policy,
            Arc::clone(store) as _,
            Arc::clone(store) as _,
            clock,
        )
        .expect("router"),
    )
}

fn judge(
    store: &Arc<SqliteStore>,
    router: Option<Arc<ModelRouter>>,
    clock: Arc<dyn Clock>,
    config: ContradictionJudgeConfig,
) -> ContradictionJudge {
    let judge = ContradictionJudge::new(
        config,
        Arc::clone(store) as _,
        Arc::clone(store) as _,
        Arc::clone(store) as _,
        clock,
    );
    match router {
        Some(router) => judge.with_local_router(router),
        None => judge,
    }
}

fn enabled() -> ContradictionJudgeConfig {
    ContradictionJudgeConfig {
        enabled: true,
        ..ContradictionJudgeConfig::default()
    }
}

async fn remember(
    store: &SqliteStore,
    title: &str,
    content: &str,
    domain: DomainTag,
    trust: TrustTaint,
    age_minutes: i64,
) -> MemoryEntry {
    let at = Utc::now() - ChronoDuration::minutes(age_minutes);
    let entry = MemoryEntry {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        content: content.to_owned(),
        domain,
        trust,
        source_refs: Vec::new(),
        embedding: None,
        created_at: at,
        updated_at: at,
    };
    store.upsert_memory(&entry).await.expect("memory");
    store.get_memory(entry.id).await.expect("get").expect("stored")
}

const IDLE: &(dyn Fn() -> bool + Send + Sync) = &|| true;

/// Label by marker words in the request body (the memory text is in the prompt).
fn by_marker(body: &str) -> String {
    if body.contains("penicillin") {
        r#"{"label":"contradicts"}"#.to_owned()
    } else if body.contains("Tuesday") {
        r#"{"label":"same"}"#.to_owned()
    } else {
        r#"{"label":"unrelated"}"#.to_owned()
    }
}

/// The closed schema: exactly `{"label": one of three}`, optionally in one code fence. Prose,
/// other labels, other casing, extra or duplicate keys, several objects, trailing text and
/// oversized replies are all refused. Fails if the parser is loosened to a substring match.
#[test]
fn only_the_closed_schema_is_accepted() {
    for (raw, want) in [
        (r#"{"label":"same"}"#, JudgeLabel::Same),
        (r#"  {"label": "contradicts"}  "#, JudgeLabel::Contradicts),
        ("```json\n{\"label\":\"unrelated\"}\n```", JudgeLabel::Unrelated),
        ("```\n{\"label\":\"same\"}\n```", JudgeLabel::Same),
    ] {
        assert_eq!(parse_judge_reply(raw), Some(want), "{raw}");
    }
    let oversized = format!(r#"{{"label":"same"{}}}"#, " ".repeat(300));
    for raw in [
        "",
        "same",
        "They contradict each other.",
        r#"{"label":"maybe"}"#,
        r#"{"label":"SAME"}"#,
        r#"{"label":"same","reason":"both say Tuesday"}"#,
        r#"{"label":"same","label":"unrelated"}"#,
        r#"{"label":"same"}{"label":"contradicts"}"#,
        r#"{"label":"same"} because"#,
        r#"["same"]"#,
        r#"{"verdict":"same"}"#,
        r#"{"label":null}"#,
        "```json\n{\"label\":\"same\"}",
        oversized.as_str(),
    ] {
        assert_eq!(parse_judge_reply(raw), None, "{raw}");
    }
}

/// Zero bytes to the cloud: with a cloud model configured, the most permissive policy (`notes`
/// and `public` cloud-allowed, background cloud use allowed) and memories in those domains as
/// well as a `LocalOnly` one (`health`), every pair goes to the local mock, in the background slot
/// (`id_slot = 1`), and the cloud mock gets no request. The scratch threads are gone afterwards.
/// Fails if the judge routes `Auto` on an unlocked scratch thread (the `notes` and `public` pairs
/// then go to the cloud) or keeps its scratch threads.
#[tokio::test]
async fn pairs_go_only_to_the_local_model_even_with_a_cloud_configured() {
    let store = store();
    let clock = TestClock::new(Utc::now());
    let local = spawn_local(by_marker, std::time::Duration::ZERO).await;
    let (cloud_url, cloud_hits) = spawn_cloud().await;
    let router = router_with_policy(&store, &local.url, Some(&cloud_url), clock.clone(), open_policy());
    remember(&store, "Gym schedule", "Gym class every Tuesday morning", DomainTag::Notes, T, 30).await;
    remember(&store, "Gym class day", "The gym class moved to Tuesday morning", DomainTag::Notes, T, 10).await;
    remember(&store, "Ferry", "Ferry leaves the harbor Tuesday noon", DomainTag::Public, T, 35).await;
    remember(&store, "Ferry times", "The harbor ferry leaves Tuesday noon", DomainTag::Public, T, 15).await;
    remember(&store, "Allergy", "Allergic to penicillin since childhood", DomainTag::Health, T, 40).await;
    remember(&store, "Allergy update", "No penicillin allergy since childhood test", DomainTag::Health, U, 5).await;

    let report = judge(&store, Some(router), clock.clone(), enabled())
        .judge_once(IDLE)
        .await
        .expect("cycle");
    assert_eq!(cloud_hits.load(Ordering::SeqCst), 0, "a pair reached the cloud");
    assert_eq!(report.pairs_judged, 3, "{report:?}");
    assert_eq!(report.flagged.len(), 3, "{report:?}");
    assert_eq!(local.count(), 3);
    for body in local.bodies() {
        assert_eq!(body["id_slot"], json!(1), "background slot only");
    }
    let threads = store
        .list_threads_filtered(50, ThreadArchiveFilter::All)
        .await
        .expect("threads");
    assert!(threads.is_empty(), "scratch threads kept: {}", threads.len());
}

/// `same` and `contradicts` open one `open` conflict each (older memory first, judged kind), and
/// nothing else changes: a `TrustedUser` memory next to an untrusted one stays active, so does
/// the untrusted one. The audit event names ids, kind and domain, and no memory text. Fails if
/// the judge supersedes on a verdict or puts text in the audit trail.
#[tokio::test]
async fn verdicts_open_conflicts_and_never_supersede_a_trusted_memory() {
    let store = store();
    let clock = TestClock::new(Utc::now());
    let local = spawn_local(by_marker, std::time::Duration::ZERO).await;
    let router = router(&store, &local.url, None, clock.clone());
    let trusted = remember(&store, "Allergy", "Allergic to penicillin since childhood", DomainTag::Health, T, 60).await;
    let untrusted = remember(&store, "Allergy update", "No penicillin allergy since childhood test", DomainTag::Health, U, 5).await;
    let gym_a = remember(&store, "Gym schedule", "Gym class every Tuesday morning", DomainTag::Notes, T, 30).await;
    let gym_b = remember(&store, "Gym class day", "The gym class moved to Tuesday morning", DomainTag::Notes, T, 10).await;

    let report = judge(&store, Some(router), clock.clone(), enabled())
        .judge_once(IDLE)
        .await
        .expect("cycle");
    assert_eq!(report.flagged.len(), 2, "{report:?}");

    let conflicts = store
        .list_memory_conflicts(Some(ConflictStatus::Open), 10)
        .await
        .expect("conflicts");
    assert_eq!(conflicts.len(), 2);
    let allergy = conflicts
        .iter()
        .find(|c| c.kind == ConflictKind::JudgedContradicts)
        .expect("contradiction");
    assert_eq!((allergy.old_memory_id, allergy.new_memory_id), (trusted.id, untrusted.id));
    let gym = conflicts
        .iter()
        .find(|c| c.kind == ConflictKind::JudgedSame)
        .expect("same");
    assert_eq!((gym.old_memory_id, gym.new_memory_id), (gym_a.id, gym_b.id));

    let lifecycles = store
        .memory_lifecycles(&[trusted.id, untrusted.id, gym_a.id, gym_b.id])
        .await
        .expect("lifecycles");
    assert_eq!(lifecycles.len(), 4);
    assert!(lifecycles.values().all(core_store::MemoryLifecycle::is_active), "{lifecycles:?}");

    let events = store
        .query_audit_events(&AuditFilter {
            event_type: Some(CONTRADICTION_JUDGE_FLAGGED_EVENT.to_owned()),
            ..AuditFilter::default()
        })
        .await
        .expect("audit");
    assert_eq!(events.len(), 2);
    for event in &events {
        let text = format!("{} {} {}", event.detail_json, event.outcome, event.actor);
        for word in ["penicillin", "Allergy", "Gym", "Tuesday", "childhood"] {
            assert!(!text.contains(word), "memory text in audit: {word}");
        }
        let detail: Value = serde_json::from_str(&event.detail_json).expect("json");
        let keys: BTreeSet<&str> = detail.as_object().expect("object").keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            BTreeSet::from(["conflict_id", "domain", "kind", "new_memory_id", "old_memory_id"])
        );
    }
    let health = events
        .iter()
        .find(|e| e.domains.contains(&DomainTag::Health))
        .expect("health event");
    assert_eq!(health.trust, U, "the pair's joined trust");
}

/// The budget: with far more candidates than 20 and a configuration asking for 100, one cycle
/// sends exactly 20 pairs; a second call within 5 minutes sends none (even with a clock that went
/// back); after 5 minutes the next 20 are new pairs, never one judged before. Fails without the
/// hard cap or the cooldown.
#[tokio::test]
async fn at_most_twenty_pairs_per_five_minute_cycle() {
    let store = store();
    let clock = TestClock::new(Utc::now());
    let local = spawn_local(|_| r#"{"label":"unrelated"}"#.to_owned(), std::time::Duration::ZERO).await;
    let router = router(&store, &local.url, None, clock.clone());
    for i in 0..12 {
        remember(&store, &format!("Garden note {i}"), "Water the tomato garden beds", DomainTag::Notes, T, i).await;
    }
    let judge = judge(
        &store,
        Some(router),
        clock.clone(),
        ContradictionJudgeConfig {
            max_pairs_per_cycle: 100,
            ..enabled()
        },
    );

    let first = judge.judge_once(IDLE).await.expect("first");
    assert_eq!(first.candidates, 66, "12 choose 2");
    assert_eq!(first.pairs_judged, MAX_PAIRS_PER_CYCLE);
    assert_eq!(local.count(), MAX_PAIRS_PER_CYCLE);

    clock.advance(ChronoDuration::seconds(JUDGE_CYCLE_SECS - 1));
    let again = judge.judge_once(IDLE).await.expect("again");
    assert_eq!(again.skipped, Some(JudgeSkip::Cooldown));
    clock.advance(ChronoDuration::seconds(-600));
    assert_eq!(judge.judge_once(IDLE).await.expect("back").skipped, Some(JudgeSkip::Cooldown));
    assert_eq!(local.count(), MAX_PAIRS_PER_CYCLE);

    clock.advance(ChronoDuration::seconds(601));
    let second = judge.judge_once(IDLE).await.expect("second");
    assert_eq!(second.pairs_judged, MAX_PAIRS_PER_CYCLE);
    // No pair was asked twice.
    let prompts: Vec<String> = local
        .bodies()
        .iter()
        .map(|b| b["messages"].to_string())
        .collect();
    let distinct: BTreeSet<&String> = prompts.iter().collect();
    assert_eq!(distinct.len(), prompts.len(), "a pair was judged twice");
}

/// `unrelated` is remembered: the next cycle does not ask about the pair again. An edit of either
/// memory makes it a new pair that is judged again.
#[tokio::test]
async fn unrelated_pairs_are_not_judged_again_until_edited() {
    let store = store();
    let clock = TestClock::new(Utc::now());
    let local = spawn_local(|_| r#"{"label":"unrelated"}"#.to_owned(), std::time::Duration::ZERO).await;
    let router = router(&store, &local.url, None, clock.clone());
    let a = remember(&store, "Bike", "Bike tires need air pressure check", DomainTag::Notes, T, 20).await;
    remember(&store, "Car", "Car tires need air pressure check", DomainTag::Notes, T, 10).await;
    let judge = judge(&store, Some(router), clock.clone(), enabled());

    assert_eq!(judge.judge_once(IDLE).await.expect("first").unrelated, 1);
    clock.advance(ChronoDuration::seconds(JUDGE_CYCLE_SECS));
    let second = judge.judge_once(IDLE).await.expect("second");
    assert_eq!((second.candidates, second.pairs_judged), (1, 0));
    assert_eq!(local.count(), 1);

    let mut edited = a.clone();
    edited.content = "Bike tires need air pressure check weekly".to_owned();
    edited.updated_at = a.updated_at + ChronoDuration::seconds(1);
    store.upsert_memory(&edited).await.expect("edit");
    clock.advance(ChronoDuration::seconds(JUDGE_CYCLE_SECS));
    assert_eq!(judge.judge_once(IDLE).await.expect("third").pairs_judged, 1);
    assert!(store.list_memory_conflicts(None, 10).await.expect("list").is_empty());
}

/// Fail closed: replies outside the closed schema (prose naming a label, extra keys, an unknown
/// label) open nothing and are counted as malformed; the cycle goes on to the next pair.
#[tokio::test]
async fn malformed_replies_open_nothing() {
    let store = store();
    let clock = TestClock::new(Utc::now());
    let replies = [
        "These contradicts each other: {\"label\":\"contradicts\"}",
        r#"{"label":"contradicts","note":"x"}"#,
        r#"{"label":"conflict"}"#,
    ];
    let next = Arc::new(AtomicUsize::new(0));
    let local = spawn_local(
        move |_| replies[next.fetch_add(1, Ordering::SeqCst) % replies.len()].to_owned(),
        std::time::Duration::ZERO,
    )
    .await;
    let router = router(&store, &local.url, None, clock.clone());
    remember(&store, "Rent", "Rent is due on the first", DomainTag::Finance, T, 30).await;
    remember(&store, "Rent date", "Rent is due on the fifth", DomainTag::Finance, T, 20).await;
    remember(&store, "Rent amount", "Rent is due monthly at 1200", DomainTag::Finance, T, 10).await;

    let report = judge(&store, Some(router), clock, enabled())
        .judge_once(IDLE)
        .await
        .expect("cycle");
    assert_eq!((report.pairs_judged, report.malformed), (3, 3), "{report:?}");
    assert!(report.flagged.is_empty());
    assert!(store.list_memory_conflicts(None, 10).await.expect("list").is_empty());
}

/// Fail closed: a local model that is offline, or slower than the timeout, ends the cycle with
/// nothing opened, and the pair is judged later when the model answers.
#[tokio::test]
async fn an_offline_or_slow_local_model_ends_the_cycle_quietly() {
    // Offline: a port nothing listens on.
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        format!("http://{addr}")
    };
    let slow = spawn_local(|_| r#"{"label":"contradicts"}"#.to_owned(), std::time::Duration::from_secs(5)).await;
    for url in [closed, slow.url.clone()] {
        let store = store();
        let clock = TestClock::new(Utc::now());
        let router = router(&store, &url, None, clock.clone());
        remember(&store, "Coffee", "Coffee order is oat latte", DomainTag::Notes, T, 30).await;
        remember(&store, "Coffee order", "Coffee order is black americano", DomainTag::Notes, T, 10).await;
        let config = ContradictionJudgeConfig { llm_timeout_secs: 1, ..enabled() };
        let judge = judge(&store, Some(router), clock.clone(), config);
        let started = std::time::Instant::now();
        let report = judge.judge_once(IDLE).await.expect("cycle");
        assert!(started.elapsed() < std::time::Duration::from_secs(4), "bails out fast");
        assert!(report.local_unavailable, "{report:?}");
        assert!(report.flagged.is_empty());
        assert!(store.list_memory_conflicts(None, 10).await.expect("list").is_empty());
        // Not remembered as judged: the next cycle asks again.
        clock.advance(ChronoDuration::seconds(JUDGE_CYCLE_SECS));
        assert_eq!(judge.judge_once(IDLE).await.expect("retry").pairs_judged, 1);
        let threads = store.list_threads_filtered(50, ThreadArchiveFilter::All).await.expect("threads");
        assert!(threads.is_empty(), "scratch threads kept");
    }
}

/// Idle only: a busy daemon sends nothing (and keeps its budget for when it is idle); a chat that
/// starts mid-cycle ends the cycle before the next pair. Off by default; without a router nothing
/// runs; pairs across domains are never candidates.
#[tokio::test]
async fn idle_only_opt_in_and_same_domain_only() {
    let store = store();
    let clock = TestClock::new(Utc::now());
    let local = spawn_local(|_| r#"{"label":"unrelated"}"#.to_owned(), std::time::Duration::ZERO).await;
    let router = router(&store, &local.url, None, clock.clone());
    for i in 0..4 {
        remember(&store, &format!("Dentist {i}"), "Dentist appointment cleaning visit", DomainTag::Health, T, i).await;
    }
    // Shares every word with the health notes, but another domain: never paired with them.
    remember(&store, "Dentist bill", "Dentist appointment cleaning visit", DomainTag::Finance, T, 50).await;

    let off = judge(&store, Some(Arc::clone(&router)), clock.clone(), ContradictionJudgeConfig::default());
    assert_eq!(off.judge_once(IDLE).await.expect("off").skipped, Some(JudgeSkip::Disabled));
    let no_router = judge(&store, None, clock.clone(), enabled());
    assert_eq!(no_router.judge_once(IDLE).await.expect("none").skipped, Some(JudgeSkip::NoLocalRouter));

    let judge = judge(&store, Some(router), clock.clone(), enabled());
    let busy: &(dyn Fn() -> bool + Send + Sync) = &|| false;
    assert_eq!(judge.judge_once(busy).await.expect("busy").skipped, Some(JudgeSkip::NotIdle));
    assert_eq!(local.count(), 0);

    // Idle when the cycle starts and for the first pair, then a chat starts.
    let asked = AtomicUsize::new(0);
    let chat_starts: &(dyn Fn() -> bool + Send + Sync) = &|| asked.fetch_add(1, Ordering::SeqCst) < 2;
    let report = judge.judge_once(chat_starts).await.expect("cycle");
    assert_eq!(report.candidates, 6, "4 health notes: 6 pairs; finance never paired");
    assert_eq!(report.pairs_judged, 1);
    assert!(report.yielded_to_chat);
    assert_eq!(local.count(), 1);
    for body in local.bodies() {
        assert!(!body.to_string().contains("Dentist bill"), "cross-domain pair sent");
    }
}
