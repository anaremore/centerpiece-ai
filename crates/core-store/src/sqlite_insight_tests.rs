//! Issue #69: snoozing Pulse insights and "Mark done" with a linked task.
//!
//! Each test fails if a snoozed insight still lists as active, never comes back, or if completing
//! an insight leaves its linked task open, touches an unrelated task, or fails without a link.

use chrono::{DateTime, Duration, Utc};
use core_types::{DomainTag, InsightSeverity, ProactiveInsight, TaskItem, TaskStatus, TrustTaint};
use uuid::Uuid;

use super::SqliteStore;
use crate::crypto::StoreKey;
use crate::traits::{InsightCompletion, InsightFilter, InsightStore, TaskStore};

fn store() -> SqliteStore {
    SqliteStore::open_in_memory(StoreKey::from_bytes([69; 32])).expect("store")
}

fn insight(task_id: Option<Uuid>, created_at: DateTime<Utc>) -> ProactiveInsight {
    ProactiveInsight {
        id: Uuid::new_v4(),
        fingerprint: format!("fp:{}", Uuid::new_v4()),
        title: "1 overdue task".to_owned(),
        body: "Open tasks past their due time:\n- Refill prescription".to_owned(),
        redacted_summary: "You have overdue tasks — open app to view".to_owned(),
        domain: DomainTag::Health,
        trust: TrustTaint::TrustedUser,
        severity: InsightSeverity::Info,
        acknowledged: false,
        created_at,
        snoozed_until: None,
        task_id,
        expires_at: None,
        resolution_reason: None,
    }
}

fn task(status: TaskStatus) -> TaskItem {
    let now = Utc::now();
    TaskItem {
        id: Uuid::new_v4(),
        title: "Refill prescription".to_owned(),
        notes: Some("pharmacy".to_owned()),
        status,
        priority: 1,
        due_at: Some(now - Duration::hours(2)),
        domain: DomainTag::Health,
        trust: TrustTaint::TrustedUser,
        source_ref: None,
        created_at: now,
        updated_at: now,
    }
}

fn active(at: DateTime<Utc>) -> InsightFilter {
    InsightFilter { unacknowledged_only: true, active_at: Some(at), ..InsightFilter::default() }
}

async fn ids(store: &SqliteStore, filter: &InsightFilter) -> Vec<Uuid> {
    store.list_insights(filter).await.expect("list").into_iter().map(|i| i.id).collect()
}

/// A snoozed insight is hidden from `active_at` listings until its snooze ends, then comes back
/// on its own (no write needed), still unacknowledged and with its `snoozed_until`.
#[tokio::test]
async fn a_snoozed_insight_is_hidden_until_the_snooze_ends() {
    let store = store();
    let now = Utc::now();
    let snoozed = insight(None, now - Duration::minutes(5));
    let other = insight(None, now - Duration::minutes(4));
    store.insert_insight(&snoozed).await.expect("insert");
    store.insert_insight(&other).await.expect("insert");

    let until = now + Duration::hours(1);
    assert!(store.snooze_insight(snoozed.id, until).await.expect("snooze"));

    assert_eq!(ids(&store, &active(now)).await, vec![other.id]);
    assert_eq!(ids(&store, &active(until - Duration::nanoseconds(1))).await, vec![other.id]);

    let back = store.list_insights(&active(until)).await.expect("list");
    assert_eq!(back.iter().map(|i| i.id).collect::<Vec<_>>(), vec![other.id, snoozed.id]);
    let again = back.iter().find(|i| i.id == snoozed.id).expect("resurfaced");
    assert_eq!(again.snoozed_until, Some(until));
    assert!(!again.acknowledged);

    // Without `active_at` (e.g. jobs that read every open insight), snoozing hides nothing.
    let all = InsightFilter { unacknowledged_only: true, ..InsightFilter::default() };
    assert_eq!(ids(&store, &all).await.len(), 2);
}

/// Snoozing an unknown insight changes nothing and says so.
#[tokio::test]
async fn snoozing_an_unknown_insight_is_false() {
    let store = store();
    assert!(!store.snooze_insight(Uuid::new_v4(), Utc::now()).await.expect("snooze"));
}

/// "Mark done" acknowledges the insight and completes its linked open task in one step; a second
/// call changes nothing; an unrelated task is untouched; the task's sealed title still opens.
#[tokio::test]
async fn completing_an_insight_completes_its_linked_task() {
    let store = store();
    let linked = task(TaskStatus::Open);
    let unrelated = task(TaskStatus::Open);
    store.upsert_task(&linked).await.expect("task");
    store.upsert_task(&unrelated).await.expect("task");
    let item = insight(Some(linked.id), Utc::now());
    store.insert_insight(&item).await.expect("insert");

    let now = Utc::now();
    let done = store.complete_insight(item.id, now).await.expect("complete");
    assert_eq!(
        done,
        Some(InsightCompletion { newly_acknowledged: true, task_id: Some(linked.id), task_completed: true })
    );
    let after = store.get_task(linked.id).await.expect("get").expect("task");
    assert_eq!(after.status, TaskStatus::Done);
    assert_eq!(after.title, linked.title, "the sealed title still decrypts");
    assert_eq!(after.notes, linked.notes);
    assert_eq!(after.updated_at, now);
    let other = store.get_task(unrelated.id).await.expect("get").expect("task");
    assert_eq!(other.status, TaskStatus::Open);
    assert!(ids(&store, &active(now)).await.is_empty());

    let again = store.complete_insight(item.id, now).await.expect("complete");
    assert_eq!(
        again,
        Some(InsightCompletion { newly_acknowledged: false, task_id: Some(linked.id), task_completed: false })
    );
}

/// Without a linked task, or with one that is gone, cancelled or already done, "Mark done" only
/// acknowledges the insight; an unknown insight is `None`.
#[tokio::test]
async fn completing_an_insight_without_an_open_task_only_acknowledges_it() {
    let store = store();
    let now = Utc::now();

    let plain = insight(None, now);
    store.insert_insight(&plain).await.expect("insert");
    assert_eq!(
        store.complete_insight(plain.id, now).await.expect("complete"),
        Some(InsightCompletion { newly_acknowledged: true, task_id: None, task_completed: false })
    );

    let cancelled = task(TaskStatus::Cancelled);
    store.upsert_task(&cancelled).await.expect("task");
    let to_cancelled = insight(Some(cancelled.id), now);
    store.insert_insight(&to_cancelled).await.expect("insert");
    let done = store.complete_insight(to_cancelled.id, now).await.expect("complete").expect("exists");
    assert!(done.newly_acknowledged && !done.task_completed);
    assert_eq!(
        store.get_task(cancelled.id).await.expect("get").expect("task").status,
        TaskStatus::Cancelled
    );

    let missing_task = insight(Some(Uuid::new_v4()), now);
    store.insert_insight(&missing_task).await.expect("insert");
    let done = store.complete_insight(missing_task.id, now).await.expect("complete").expect("exists");
    assert!(done.newly_acknowledged && !done.task_completed);

    assert_eq!(store.complete_insight(Uuid::new_v4(), now).await.expect("complete"), None);
    assert!(ids(&store, &active(now)).await.is_empty());
}

/// An in-progress task counts as not done yet.
#[tokio::test]
async fn completing_an_insight_completes_an_in_progress_task() {
    let store = store();
    let linked = task(TaskStatus::InProgress);
    store.upsert_task(&linked).await.expect("task");
    let item = insight(Some(linked.id), Utc::now());
    store.insert_insight(&item).await.expect("insert");
    let done = store.complete_insight(item.id, Utc::now()).await.expect("complete").expect("exists");
    assert!(done.task_completed);
    assert_eq!(store.get_task(linked.id).await.expect("get").expect("task").status, TaskStatus::Done);
}

/// Issue #72: an insight's fingerprint (the fatigue guard's rule id) reads without its text, and
/// an unknown id is `None`.
#[tokio::test]
async fn insight_fingerprint_reads_the_namespaced_rule() {
    let store = store();
    let stored = insight(None, Utc::now());
    store.insert_insight(&stored).await.expect("insert");
    assert_eq!(
        store.insight_fingerprint(stored.id).await.expect("read"),
        Some(stored.fingerprint.clone())
    );
    assert_eq!(store.insight_fingerprint(Uuid::new_v4()).await.expect("read"), None);
}

/// Issue #104 (`ADR-066`): `list_active_insights` hides expired insights immediately (at or past
/// `expires_at`), and `expire_stale_insights(now)` resolves them with `Expired` without touching
/// future-expiring, non-expiring, or already-resolved insights.
#[tokio::test]
async fn expired_insights_are_hidden_immediately_and_swept_with_expired_reason() {
    use core_types::InsightResolutionReason;

    let store = store();
    let now = Utc::now();

    let mut expired_past = insight(None, now - Duration::hours(2));
    expired_past.expires_at = Some(now - Duration::seconds(1));

    let mut expired_exact = insight(None, now - Duration::hours(1));
    expired_exact.expires_at = Some(now);

    let mut future = insight(None, now - Duration::minutes(30));
    future.expires_at = Some(now + Duration::minutes(30));

    let permanent = insight(None, now - Duration::minutes(10));

    let mut already_done = insight(None, now - Duration::hours(3));
    already_done.expires_at = Some(now - Duration::hours(1));
    already_done.acknowledged = true;
    already_done.resolution_reason = Some(InsightResolutionReason::Done);

    for item in [&expired_past, &expired_exact, &future, &permanent, &already_done] {
        store.insert_insight(item).await.expect("insert");
    }

    // `list_active_insights` hides both expired rows BEFORE any sweep runs.
    let active_now = store
        .list_active_insights(now, None)
        .await
        .expect("list active");
    let active_ids: Vec<Uuid> = active_now.iter().map(|i| i.id).collect();
    assert_eq!(active_ids, vec![permanent.id, future.id]);

    // Sweep marks only active expired rows as `Expired`.
    let swept = store.expire_stale_insights(now).await.expect("expire");
    assert_eq!(swept, 2);
    assert_eq!(
        store.expire_stale_insights(now).await.expect("second sweep"),
        0
    );

    let all = store
        .list_insights(&InsightFilter::default())
        .await
        .expect("list all");
    let by_id = |id: Uuid| all.iter().find(|i| i.id == id).expect("row");

    for id in [expired_past.id, expired_exact.id] {
        let row = by_id(id);
        assert!(row.acknowledged);
        assert_eq!(row.resolution_reason, Some(InsightResolutionReason::Expired));
    }
    for id in [future.id, permanent.id] {
        let row = by_id(id);
        assert!(!row.acknowledged);
        assert_eq!(row.resolution_reason, None);
    }
    assert_eq!(
        by_id(already_done.id).resolution_reason,
        Some(InsightResolutionReason::Done),
        "already-resolved row must keep its original resolution_reason"
    );
}

/// Issue #104 (`ADR-066`): `resolve_insights_by_task`, `resolve_insights_by_fingerprint`, and
/// `resolve_insights_by_dedup_prefix` (escaping LIKE wildcards `%`/`_`/`\` and enforcing
/// case-sensitive prefix matching), plus `acknowledge_insight` -> `Dismissed` and
/// `complete_insight` -> `Done`.
#[tokio::test]
async fn resolve_helpers_record_exact_reasons_and_escape_like_wildcards() {
    use core_types::InsightResolutionReason;

    let store = store();
    let now = Utc::now();

    // 1. `resolve_insights_by_task` resolves only active insights for that task.
    let task_a = Uuid::new_v4();
    let task_b = Uuid::new_v4();
    let a1 = insight(Some(task_a), now - Duration::minutes(5));
    let a2 = insight(Some(task_a), now - Duration::minutes(4));
    let b1 = insight(Some(task_b), now - Duration::minutes(3));
    for item in [&a1, &a2, &b1] {
        store.insert_insight(item).await.expect("insert");
    }
    let resolved = store
        .resolve_insights_by_task(task_a, InsightResolutionReason::ResolvedInChat)
        .await
        .expect("resolve task");
    assert_eq!(resolved, 2);
    assert_eq!(
        store
            .resolve_insights_by_task(task_a, InsightResolutionReason::Done)
            .await
            .expect("repeat"),
        0
    );

    // 2. `resolve_insights_by_dedup_prefix` escapes `%`, `_`, `\` and is case-sensitive.
    let mut wildcard_hit = insight(None, now - Duration::minutes(2));
    wildcard_hit.fingerprint = "acct_100%\\a:card".to_owned();
    let mut wildcard_underscore_miss = insight(None, now - Duration::minutes(2));
    wildcard_underscore_miss.fingerprint = "acctX100%\\a:card".to_owned();
    let mut wildcard_percent_miss = insight(None, now - Duration::minutes(2));
    wildcard_percent_miss.fingerprint = "acct_100ZZ\\a:card".to_owned();
    let mut case_miss = insight(None, now - Duration::minutes(2));
    case_miss.fingerprint = "ACCT_100%\\a:card".to_owned();
    for item in [
        &wildcard_hit,
        &wildcard_underscore_miss,
        &wildcard_percent_miss,
        &case_miss,
    ] {
        store.insert_insight(item).await.expect("insert");
    }

    // Empty prefix is a no-op (never wipes all insights).
    assert_eq!(
        store
            .resolve_insights_by_dedup_prefix("", InsightResolutionReason::OauthHealed)
            .await
            .expect("empty prefix"),
        0
    );
    let prefix_resolved = store
        .resolve_insights_by_dedup_prefix("acct_100%\\a:", InsightResolutionReason::OauthHealed)
        .await
        .expect("wildcard prefix");
    assert_eq!(prefix_resolved, 1);

    // 3. `acknowledge_insight` -> `Dismissed`, `complete_insight` -> `Done`.
    let dismissed = insight(None, now - Duration::minutes(1));
    let completed = insight(None, now);
    store.insert_insight(&dismissed).await.expect("insert");
    store.insert_insight(&completed).await.expect("insert");
    assert!(store.acknowledge_insight(dismissed.id).await.expect("ack"));
    store.complete_insight(completed.id, now).await.expect("done");

    let all = store
        .list_insights(&InsightFilter::default())
        .await
        .expect("list all");
    let by_id = |id: Uuid| all.iter().find(|i| i.id == id).expect("row");

    assert_eq!(
        by_id(a1.id).resolution_reason,
        Some(InsightResolutionReason::ResolvedInChat)
    );
    assert_eq!(
        by_id(a2.id).resolution_reason,
        Some(InsightResolutionReason::ResolvedInChat)
    );
    assert!(!by_id(b1.id).acknowledged);
    assert_eq!(
        by_id(wildcard_hit.id).resolution_reason,
        Some(InsightResolutionReason::OauthHealed)
    );
    assert!(!by_id(wildcard_underscore_miss.id).acknowledged);
    assert!(!by_id(wildcard_percent_miss.id).acknowledged);
    assert!(!by_id(case_miss.id).acknowledged);
    assert_eq!(
        by_id(dismissed.id).resolution_reason,
        Some(InsightResolutionReason::Dismissed)
    );
    assert_eq!(
        by_id(completed.id).resolution_reason,
        Some(InsightResolutionReason::Done)
    );
}
