//! Issue #80 (Tier A, ADR-050): the contradiction judge as the daemon wires it.
//!
//! Runs against a [`TestDaemon`], whose router has a scripted local model *and* a scripted cloud
//! model, under the most permissive policy (`public` and `notes` cloud-allowed, background cloud
//! use allowed). Fails if the wiring builds the judge enabled by default, routes anything to the
//! cloud, or if a judged conflict does not reach the "Possible conflicts" API of #79.

use chrono::{Duration, Utc};
use core_heartbeat::{JudgeSkip, CONTRADICTION_JUDGE_FLAGGED_EVENT};
use core_store::{AuditFilter, AuditStore, MemoryStore, SqliteStore};
use core_types::{DomainPolicy, DomainTag, MemoryEntry, PrivacyPolicy, TrustTaint};
use serde_json::json;
use uuid::Uuid;

use crate::test_support::TestDaemon;

fn open_policy() -> PrivacyPolicy {
    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Notes, DomainPolicy::CloudAllowed);
    policy.background_allow_cloud = true;
    policy
}

async fn remember(store: &SqliteStore, title: &str, content: &str, age_minutes: i64) -> Uuid {
    let at = Utc::now() - Duration::minutes(age_minutes);
    let entry = MemoryEntry {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        content: content.to_owned(),
        domain: DomainTag::Public,
        trust: TrustTaint::TrustedUser,
        source_refs: Vec::new(),
        embedding: None,
        created_at: at,
        updated_at: at,
    };
    store.upsert_memory(&entry).await.expect("memory");
    entry.id
}

const IDLE: &(dyn Fn() -> bool + Send + Sync) = &|| true;

/// Off unless the owner turns it on: a default daemon's judge asks no model.
#[tokio::test]
async fn the_judge_is_off_by_default() {
    let daemon = TestDaemon::with_policy(open_policy()).await;
    remember(&daemon.store, "Library", "Library closes at eight on Fridays", 30).await;
    remember(&daemon.store, "Library hours", "Library closes at nine on Fridays", 10).await;
    let report = daemon.state.contradiction_judge().judge_once(IDLE).await.expect("cycle");
    assert_eq!(report.skipped, Some(JudgeSkip::Disabled));
    assert!(daemon.local.requests().is_empty());
    assert!(daemon.cloud.requests().is_empty());
}

/// Turned on, a contradicting pair of cloud-allowed memories is asked of the local model only —
/// the cloud model gets nothing — and shows up in `GET /memory/conflicts` with both memories and
/// the judged kind; the user's "keep both" settles it, and both memories stay. The audit event
/// carries ids, kind and domain only.
#[tokio::test]
async fn a_judged_conflict_reaches_the_possible_conflicts_card_without_touching_the_cloud() {
    let daemon =
        TestDaemon::with_policy_and(open_policy(), |state| state.with_contradiction_judge(true)).await;
    let old = remember(&daemon.store, "Library", "Library closes at eight on Fridays", 30).await;
    let new = remember(&daemon.store, "Library hours", "Library closes at nine on Fridays", 10).await;
    daemon.local.will_say(r#"{"label":"contradicts"}"#);

    let report = daemon.state.contradiction_judge().judge_once(IDLE).await.expect("cycle");
    assert_eq!(report.flagged.len(), 1, "{report:?}");
    assert!(daemon.cloud.requests().is_empty(), "the cloud model was asked");
    let local = daemon.local.requests();
    assert_eq!(local.len(), 1);
    assert_eq!(local[0]["id_slot"], json!(1), "background slot");

    let listed = daemon.get("memory/conflicts").await;
    let conflicts = listed["conflicts"].as_array().expect("conflicts");
    assert_eq!(conflicts.len(), 1, "{listed}");
    let conflict = &conflicts[0];
    assert_eq!(conflict["kind"], json!("judged_contradicts"));
    assert_eq!(conflict["status"], json!("open"));
    assert_eq!(conflict["old"]["id"], json!(old));
    assert_eq!(conflict["new"]["id"], json!(new));

    let id = conflict["id"].as_str().expect("id");
    let (status, _) = daemon
        .post(&format!("memory/conflicts/{id}/resolve"), json!({ "keep": "both" }))
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    for id in [old, new] {
        let life = daemon.store.memory_lifecycles(&[id]).await.expect("life");
        assert!(life[&id].is_active());
    }

    let events = daemon
        .store
        .query_audit_events(&AuditFilter {
            event_type: Some(CONTRADICTION_JUDGE_FLAGGED_EVENT.to_owned()),
            ..AuditFilter::default()
        })
        .await
        .expect("audit");
    assert_eq!(events.len(), 1);
    assert!(!events[0].detail_json.contains("Library"), "memory text in audit");
    assert!(events[0].detail_json.contains(&old.to_string()));
}
