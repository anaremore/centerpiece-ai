//! Issue #81: the calm proactive rules through `HeartbeatEngine::tick` with the built-in registry
//! (the engine's namespaced fingerprints and cooldowns are what keep them calm).

use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone, Utc};
use core_heartbeat::{
    DayZone, HeartbeatEngine, RuleRegistry, BUSY_DAY_SHORT_NIGHT_RULE_ID, LOW_SLEEP_RULE_ID,
    WEEKLY_STALE_TASKS_RULE_ID,
};
use core_router::Clock;
use core_store::{RawCaptureStore, SqliteStore, StoreKey, TaskStore, TimeSeriesStore};
use core_types::{
    DomainTag, HealthMetric, ProactiveInsight, RawCapture, TaskItem, TaskStatus, TrustTaint,
};
use serde_json::json;
use uuid::Uuid;

struct TestClock(std::sync::Mutex<DateTime<Utc>>);

impl TestClock {
    fn set(&self, at: DateTime<Utc>) {
        *self.0.lock().expect("clock") = at;
    }
}

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().expect("clock")
    }
}

/// Monday 2026-12-07 07:30 UTC.
fn monday_morning() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 7, 7, 30, 0)
        .single()
        .expect("time")
}

fn engine(now: DateTime<Utc>) -> (Arc<SqliteStore>, Arc<TestClock>, HeartbeatEngine) {
    let store =
        Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([0x81; 32])).expect("store"));
    let clock = Arc::new(TestClock(std::sync::Mutex::new(now)));
    let engine = HeartbeatEngine::with_store_and_clock(
        Arc::clone(&store),
        RuleRegistry::with_builtin_defaults(),
        None,
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .with_day_zone(DayZone::utc());
    (store, clock, engine)
}

async fn short_night(store: &SqliteStore, now: DateTime<Utc>) {
    store
        .insert_health_metric(&HealthMetric {
            id: Uuid::new_v4(),
            metric_type: "sleep_minutes".to_owned(),
            value: 290.0,
            unit: "min".to_owned(),
            source: "google:me:health".to_owned(),
            recorded_at: now - Duration::hours(1),
            domain: DomainTag::Health,
            trust: TrustTaint::UntrustedExternal,
        })
        .await
        .expect("sleep");
}

fn event(
    event_id: &str,
    start: DateTime<Utc>,
    cancelled: bool,
    captured_at: DateTime<Utc>,
) -> RawCapture {
    RawCapture {
        id: Uuid::new_v4(),
        source: "google:me:calendar".to_owned(),
        content: "Private appointment".to_owned(),
        domain: DomainTag::Calendar,
        trust: TrustTaint::UntrustedExternal,
        metadata_json: Some(
            json!({
                "calendar_id": "primary",
                "event_id": event_id,
                "cancelled": cancelled,
                "summary": "Private appointment",
                "start_utc": start.to_rfc3339(),
                "all_day": false,
            })
            .to_string(),
        ),
        captured_at,
        expires_at: captured_at + Duration::days(30),
        consolidated: false,
    }
}

async fn add_events(store: &SqliteStore, ids: std::ops::Range<usize>, now: DateTime<Utc>) {
    for i in ids {
        store
            .insert_raw_capture(&event(
                &format!("e{i}"),
                now + Duration::hours(2 + i as i64),
                false,
                now,
            ))
            .await
            .expect("event");
    }
}

fn sleep_related(insights: &[ProactiveInsight]) -> Vec<&str> {
    insights
        .iter()
        .map(|i| i.fingerprint.as_str())
        .filter(|fp| {
            fp.starts_with(LOW_SLEEP_RULE_ID) || fp.starts_with(BUSY_DAY_SHORT_NIGHT_RULE_ID)
        })
        .collect()
}

/// Fail-without-fix: a short night before a busy day is one insight (the busy-day one), not a
/// low-sleep note plus a busy-day note. Without `LowSleepRecoveryRule::defer_to_busy_day` in the
/// built-in registry this tick emits both.
#[tokio::test]
async fn short_night_before_a_busy_day_is_one_insight() {
    let now = monday_morning();
    let (store, clock, engine) = engine(now);
    short_night(&store, now).await;
    add_events(&store, 0..5, now).await;

    let report = engine.tick().await.expect("tick");
    assert!(report.rule_errors.is_empty(), "{:?}", report.rule_errors);
    let fired = sleep_related(&report.emitted_insights);
    assert_eq!(
        fired,
        vec![format!(
            "{BUSY_DAY_SHORT_NIGHT_RULE_ID}:busy_short_night:2026-12-07"
        )],
        "{fired:?}"
    );

    // Later the same morning: still nothing more, even with fewer events (one cancelled).
    store
        .insert_raw_capture(&event(
            "e0",
            now + Duration::hours(2),
            true,
            now + Duration::minutes(5),
        ))
        .await
        .expect("tombstone");
    store
        .insert_raw_capture(&event(
            "e1",
            now + Duration::hours(3),
            true,
            now + Duration::minutes(5),
        ))
        .await
        .expect("tombstone");
    clock.set(now + Duration::minutes(30));
    let report = engine.tick().await.expect("tick");
    assert!(
        sleep_related(&report.emitted_insights).is_empty(),
        "{:?}",
        report.emitted_insights
    );
}

/// The other order: the low-sleep note went out on a quiet-looking morning; events synced later
/// make the day busy, and the busy-day rule stays quiet for that night.
#[tokio::test]
async fn busy_day_stays_quiet_when_the_low_sleep_note_already_went_out() {
    let now = monday_morning();
    let (store, clock, engine) = engine(now);
    short_night(&store, now).await;
    add_events(&store, 0..2, now).await;

    let report = engine.tick().await.expect("tick");
    let fired = sleep_related(&report.emitted_insights);
    assert_eq!(
        fired,
        vec![format!("{LOW_SLEEP_RULE_ID}:sleep:2026-12-07")],
        "{fired:?}"
    );

    add_events(&store, 2..6, now).await;
    clock.set(now + Duration::minutes(20));
    let report = engine.tick().await.expect("tick");
    assert!(
        sleep_related(&report.emitted_insights).is_empty(),
        "{:?}",
        report.emitted_insights
    );
}

fn stale_task(title: &str, now: DateTime<Utc>) -> TaskItem {
    TaskItem {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        notes: None,
        status: TaskStatus::Open,
        priority: 1,
        due_at: None,
        domain: DomainTag::Tasks,
        trust: TrustTaint::TrustedUser,
        source_ref: None,
        created_at: now - Duration::days(21),
        updated_at: now - Duration::days(21),
    }
}

fn weekly(insights: &[ProactiveInsight]) -> Vec<&str> {
    insights
        .iter()
        .map(|i| i.fingerprint.as_str())
        .filter(|fp| fp.starts_with(WEEKLY_STALE_TASKS_RULE_ID))
        .collect()
}

/// Fail-without-fix: the weekly review is one insight per ISO week however often the heartbeat
/// ticks, and the next week gets its own.
#[tokio::test]
async fn weekly_stale_task_review_is_once_per_week() {
    let now = monday_morning();
    let (store, clock, engine) = engine(now);
    store
        .upsert_task(&stale_task("Call the plumber", now))
        .await
        .expect("task");
    store
        .upsert_task(&stale_task("Sort the garage", now))
        .await
        .expect("task");

    let first = engine.tick().await.expect("tick");
    assert_eq!(
        weekly(&first.emitted_insights),
        vec![format!("{WEEKLY_STALE_TASKS_RULE_ID}:stale_tasks:2026-W50")]
    );
    let mut later = Vec::new();
    for hours in [1, 6, 30, 100, 160] {
        clock.set(now + Duration::hours(hours));
        let report = engine.tick().await.expect("tick");
        later.extend(
            weekly(&report.emitted_insights)
                .into_iter()
                .map(str::to_owned),
        );
    }
    assert!(later.is_empty(), "same week again: {later:?}");

    clock.set(now + Duration::days(7));
    let next = engine.tick().await.expect("tick");
    assert_eq!(
        weekly(&next.emitted_insights),
        vec![format!("{WEEKLY_STALE_TASKS_RULE_ID}:stale_tasks:2026-W51")]
    );
}
