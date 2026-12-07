//! Issue #63a (`ADR-040`): the zero-PII, append-only usage ledger.

use chrono::{DateTime, Duration, TimeZone, Utc};
use core_store::{
    ForgetStore, PrivacyClass, SqliteStore, StoreKey, UsageEvent, UsageLane, UsageStore,
    UsageSurface, UNKNOWN_USAGE_LABEL,
};
use uuid::Uuid;

fn store() -> SqliteStore {
    SqliteStore::open_in_memory(StoreKey::from_bytes([7; 32])).expect("store")
}

fn row(lane: UsageLane, at: DateTime<Utc>, cost_micro_usd: u64) -> UsageEvent {
    UsageEvent {
        id: Uuid::new_v4(),
        created_at: at,
        lane,
        provider_kind: match lane {
            UsageLane::Reflex => "reflex",
            UsageLane::Local => "ollama",
            UsageLane::CloudCli => "claude_cli",
            UsageLane::CloudApi => "anthropic",
        }
        .to_owned(),
        profile_label: match lane {
            UsageLane::Reflex => "reflex",
            UsageLane::Local => "local",
            UsageLane::CloudCli => "work",
            UsageLane::CloudApi => "paid-api",
        }
        .to_owned(),
        model: "m-1".to_owned(),
        surface: UsageSurface::Full,
        privacy_class: match lane {
            UsageLane::Reflex => PrivacyClass::ReflexLocal,
            UsageLane::Local => PrivacyClass::PinnedLocal,
            UsageLane::CloudCli | UsageLane::CloudApi => PrivacyClass::CloudCleared,
        },
        prompt_tokens: 100,
        cached_tokens: 40,
        completion_tokens: 10,
        tokens_estimated: lane == UsageLane::CloudCli,
        cost_micro_usd,
        omitted_turns: 2,
        redaction_count: 1,
        failover_hops: u32::from(lane == UsageLane::CloudApi),
        duration_ms: 30,
    }
}

/// The attack this guards against: a paired device calls `POST /privacy/forget-recent` after
/// spending, to make the month look cheaper and get more paid fallback turns. The ledger is
/// untouched by `forget_since` (and refuses deletes outright), so the spend stays counted.
#[tokio::test]
async fn forget_since_never_lowers_what_this_month_cost() {
    let store = store();
    let now = Utc::now();
    store
        .record_usage_event(&row(UsageLane::CloudApi, now - Duration::minutes(5), 4_500_000))
        .await
        .expect("record");
    store
        .record_usage_event(&row(UsageLane::CloudCli, now - Duration::minutes(1), 0))
        .await
        .expect("record");
    let month = now - Duration::days(1);
    assert_eq!(
        store.sum_cost_micro_usd_since(month).await.expect("sum"),
        4_500_000
    );

    store
        .forget_since(now - Duration::hours(1))
        .await
        .expect("forget");

    assert_eq!(
        store.sum_cost_micro_usd_since(month).await.expect("sum"),
        4_500_000,
        "forget-recent must not reset monthly_cloud_budget_usd"
    );
    let summary = store
        .query_usage_summary(month, 3600)
        .await
        .expect("summary");
    assert_eq!(summary.totals.turns, 2, "every row survives");
}

#[tokio::test]
async fn labels_are_cleaned_and_paths_never_stored() {
    let store = store();
    let now = Utc::now();
    let mut event = row(UsageLane::CloudCli, now, 0);
    event.profile_label = "C:\\Users\\me\\.claude-work".to_owned();
    event.model = "/home/me/models/x.gguf".to_owned();
    event.cached_tokens = 10_000;
    store.record_usage_event(&event).await.expect("record");
    let summary = store
        .query_usage_summary(now - Duration::minutes(1), 60)
        .await
        .expect("summary");
    assert_eq!(summary.by_profile.len(), 1);
    assert_eq!(summary.by_profile[0].profile_label, UNKNOWN_USAGE_LABEL);
    assert_eq!(
        summary.totals.cached_tokens, summary.totals.prompt_tokens,
        "cached tokens never exceed prompt tokens"
    );
}

#[tokio::test]
async fn the_summary_is_aggregated_per_lane_profile_and_bucket() {
    let store = store();
    let since = Utc.with_ymd_and_hms(2026, 12, 7, 0, 0, 0).unwrap();
    // Before the window: never counted.
    store
        .record_usage_event(&row(UsageLane::CloudApi, since - Duration::seconds(1), 9_000_000))
        .await
        .expect("record");
    for (lane, minutes, cost) in [
        (UsageLane::Reflex, 1, 0),
        (UsageLane::Reflex, 2, 0),
        (UsageLane::Local, 20, 0),
        (UsageLane::CloudCli, 21, 0),
        (UsageLane::CloudApi, 50, 1_250),
    ] {
        let mut event = row(lane, since + Duration::minutes(minutes), cost);
        if lane == UsageLane::Reflex {
            event.duration_ms = if minutes == 1 { 10 } else { 20 };
        }
        store.record_usage_event(&event).await.expect("record");
    }

    let summary = store
        .query_usage_summary(since, 15 * 60)
        .await
        .expect("summary");
    assert_eq!(summary.totals.turns, 5);
    assert_eq!(summary.totals.cost_micro_usd, 1_250);
    assert_eq!(summary.lane(UsageLane::Reflex).turns, 2);
    assert_eq!(summary.lane(UsageLane::CloudCli).estimated_turns, 1);
    assert_eq!(summary.lane(UsageLane::Local).omitted_turns, 2);
    assert_eq!(summary.avg_reflex_ms, Some(15));
    let buckets: Vec<(i64, UsageLane, u64)> = summary
        .buckets
        .iter()
        .map(|b| ((b.start - since).num_minutes(), b.lane, b.turns))
        .collect();
    assert_eq!(
        buckets,
        [
            (0, UsageLane::Reflex, 2),
            (15, UsageLane::Local, 1),
            (15, UsageLane::CloudCli, 1),
            (45, UsageLane::CloudApi, 1),
        ]
    );
    assert_eq!(summary.recent_failovers.len(), 1);
    assert_eq!(summary.recent_failovers[0].profile_label, "paid-api");
    let labels: Vec<&str> = summary
        .by_profile
        .iter()
        .map(|p| p.profile_label.as_str())
        .collect();
    assert_eq!(labels, ["reflex", "local", "work", "paid-api"]);

    assert!(store.query_usage_summary(since, 0).await.is_err());
    assert!(store
        .usage_ledger_started_at()
        .await
        .expect("started")
        .is_some());
}
