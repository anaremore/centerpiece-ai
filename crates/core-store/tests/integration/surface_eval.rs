//! Issue #83 (ADR-051): the read-only surface evaluator and its exact row-level taint join.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, TimeZone, Utc};
use core_store::{
    evaluate_surface, LedgerStore, MemoryStore, SqliteStore, StoreKey, SurfaceEvalError, TaskStore,
    TimeSeriesStore, MAX_SURFACE_SCAN_ROWS,
};
use core_types::{
    CloudGateError, DateRange, DomainTag, EvaluatedSurface, HealthMetric, LedgerTransaction,
    MemoryEntry, ParamValues, PrivacyPolicy, PrivacyPreset, QueryResult, ResultRow, SurfaceSpec,
    TaintedContext, TaskItem, TaskStatus, TrustTaint, WidgetData,
};
use serde_json::{json, Value};
use uuid::Uuid;

use TrustTaint::{TrustedUser as Trusted, UntrustedExternal as Untrusted};

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0)
        .single()
        .expect("now")
}

fn store() -> SqliteStore {
    SqliteStore::open_in_memory(StoreKey::generate()).expect("store")
}

/// Everyday domains may go to the cloud; health and finance never.
fn open_policy() -> PrivacyPolicy {
    PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault)
}

fn memory(domain: DomainTag, trust: TrustTaint, at: DateTime<Utc>) -> MemoryEntry {
    MemoryEntry {
        id: Uuid::new_v4(),
        title: "t".to_owned(),
        content: "c".to_owned(),
        domain,
        trust,
        source_refs: Vec::new(),
        embedding: None,
        created_at: at,
        updated_at: at,
    }
}

fn task(domain: DomainTag, trust: TrustTaint, status: TaskStatus, at: DateTime<Utc>) -> TaskItem {
    TaskItem {
        id: Uuid::new_v4(),
        title: "t".to_owned(),
        notes: None,
        status,
        priority: 1,
        due_at: None,
        domain,
        trust,
        source_ref: None,
        created_at: at,
        updated_at: at,
    }
}

fn metric(kind: &str, value: f64, trust: TrustTaint, at: DateTime<Utc>) -> HealthMetric {
    HealthMetric {
        id: Uuid::new_v4(),
        metric_type: kind.to_owned(),
        value,
        unit: "count".to_owned(),
        source: "watch".to_owned(),
        recorded_at: at,
        domain: DomainTag::Health,
        trust,
    }
}

fn txn(
    cents: i64,
    currency: &str,
    category: &str,
    trust: TrustTaint,
    at: DateTime<Utc>,
) -> LedgerTransaction {
    LedgerTransaction {
        id: Uuid::new_v4(),
        account: "acct".to_owned(),
        merchant: "shop".to_owned(),
        amount_cents: cents,
        currency: currency.to_owned(),
        category: Some(category.to_owned()),
        memo: None,
        transacted_at: at,
        domain: DomainTag::Finance,
        trust,
    }
}

fn surface(widgets: Value) -> SurfaceSpec {
    SurfaceSpec::from_json(
        &json!({
            "title": "Test",
            "$params": [{"id": "period", "label": "Period", "kind": "date_range",
                         "default": {"last_days": 30}}],
            "widgets": widgets
        })
        .to_string(),
    )
    .expect("valid spec")
}

fn tasks_and_memories() -> SurfaceSpec {
    surface(json!([
        {"type": "stat_grid", "id": "tasks", "title": "Tasks", "stats": [
            {"label": "All", "query": {"source": "tasks", "range": {"$param": "period"}, "aggregate": "count"}}]},
        {"type": "donut_chart", "id": "mix", "title": "Mix", "query": {
            "source": "memories", "range": {"$param": "period"}, "group_by": "domain",
            "aggregate": "count", "limit": 12}}
    ]))
}

async fn eval(store: &SqliteStore, spec: &SurfaceSpec) -> TaintedContext<EvaluatedSurface> {
    evaluate_surface(
        store,
        spec,
        Trusted,
        &ParamValues::new(),
        &open_policy(),
        now(),
    )
    .await
    .expect("evaluate")
}

fn series(surface: &EvaluatedSurface, index: usize) -> &QueryResult {
    match &surface.widgets[index].data {
        WidgetData::TimeSeriesChart { series }
        | WidgetData::BarChart { series }
        | WidgetData::DonutChart { series }
        | WidgetData::DataTable { series } => series,
        WidgetData::StatGrid { stats } => &stats[0].result,
        WidgetData::ScatterChart { x, .. } => x,
    }
}

fn domains(list: &[DomainTag]) -> BTreeSet<DomainTag> {
    list.iter().copied().collect()
}

/// Seeds 40 trusted notes memories and 10 trusted tasks, then the one row under test, which is
/// the oldest (read last) and sits in the second widget, so a join that looks only at the first
/// row, the newest row or the first widget misses it.
async fn seeded_with(extra: Option<MemoryEntry>) -> SqliteStore {
    let store = store();
    for i in 0..40 {
        store
            .upsert_memory(&memory(
                DomainTag::Notes,
                Trusted,
                now() - Duration::hours(i),
            ))
            .await
            .expect("memory");
    }
    for i in 0..10 {
        store
            .upsert_task(&task(
                DomainTag::Tasks,
                Trusted,
                TaskStatus::Open,
                now() - Duration::hours(i),
            ))
            .await
            .expect("task");
    }
    if let Some(extra) = extra {
        store.upsert_memory(&extra).await.expect("extra");
    }
    store
}

#[tokio::test]
async fn a_clean_surface_carries_only_its_rows_domains_and_may_be_cloud_cleared() {
    let store = seeded_with(None).await;
    let result = eval(&store, &tasks_and_memories()).await;
    assert_eq!(
        result.domains(),
        &domains(&[DomainTag::Notes, DomainTag::Tasks])
    );
    assert_eq!(result.trust(), Trusted);
    assert!(!result.is_force_local_only());
    assert_eq!(
        series(result.as_local_ref(), 1).rows,
        [ResultRow {
            key: Some("notes".to_owned()),
            value: Some(40.0)
        }]
    );
    assert_eq!(series(result.as_local_ref(), 0).rows[0].value, Some(10.0));
    // The baseline really is clearable, so the tests below prove the single row is what blocks.
    result
        .try_into_cloud_payload_at(&open_policy(), None, now())
        .expect("everyday domains under the open preset");
}

/// One `Health` row among fifty taints the whole surface and locks it local.
#[tokio::test]
async fn one_health_row_taints_the_entire_surface() {
    let oldest = now() - Duration::days(29);
    let store = seeded_with(Some(memory(DomainTag::Health, Trusted, oldest))).await;
    let result = eval(&store, &tasks_and_memories()).await;
    assert!(result.domains().contains(&DomainTag::Health));
    assert!(result.is_force_local_only());
    assert!(matches!(
        result.try_into_cloud_payload_at(&open_policy(), None, now()),
        Err(CloudGateError::BlockedLocalOnly { .. })
    ));
}

/// One `Finance` row among fifty taints the whole surface, and the lock holds even if the policy
/// is later relaxed to let finance out (`force_local` is sticky).
#[tokio::test]
async fn one_finance_row_taints_the_entire_surface_and_stays_local() {
    let oldest = now() - Duration::days(29);
    let store = seeded_with(Some(memory(DomainTag::Finance, Trusted, oldest))).await;
    let result = eval(&store, &tasks_and_memories()).await;
    assert!(result.domains().contains(&DomainTag::Finance));
    assert!(result.is_force_local_only());
    let mut relaxed = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
    relaxed.set_policy(DomainTag::Finance, core_types::DomainPolicy::CloudAllowed);
    assert!(result
        .try_into_cloud_payload_at(&relaxed, None, now())
        .is_err());
}

/// One `UntrustedExternal` row among fifty makes the whole surface untrusted, so a consent grant
/// without `allow_untrusted` can no longer clear it.
#[tokio::test]
async fn one_untrusted_row_taints_the_entire_surface() {
    let oldest = now() - Duration::days(29);
    let store = seeded_with(Some(memory(DomainTag::Notes, Untrusted, oldest))).await;
    let result = eval(&store, &tasks_and_memories()).await;
    assert_eq!(result.trust(), Untrusted);
    assert_eq!(
        result.domains(),
        &domains(&[DomainTag::Notes, DomainTag::Tasks])
    );
    let balanced = PrivacyPolicy::from_preset(PrivacyPreset::BalancedAsk);
    let grant = core_types::CloudConsentGrant::new(
        [DomainTag::Notes, DomainTag::Tasks],
        now() - Duration::minutes(1),
        now() + Duration::minutes(10),
    );
    assert!(matches!(
        result.try_into_cloud_payload_at(&balanced, Some(&grant), now()),
        Err(CloudGateError::ConsentRequired {
            trust: Untrusted,
            ..
        })
    ));
}

/// A row outside the range, or excluded by a filter, contributes nothing and taints nothing: the
/// join is exact, not "everything in the table".
#[tokio::test]
async fn rows_the_query_does_not_match_do_not_taint() {
    let store = seeded_with(Some(memory(
        DomainTag::Health,
        Untrusted,
        now() - Duration::days(31),
    )))
    .await;
    let result = eval(&store, &tasks_and_memories()).await;
    assert_eq!(
        result.domains(),
        &domains(&[DomainTag::Notes, DomainTag::Tasks])
    );
    assert_eq!(result.trust(), Trusted);

    // An untrusted EUR transaction is excluded by a USD currency filter.
    let store = self::store();
    store
        .insert_transaction(&txn(500, "USD", "food", Trusted, now()))
        .await
        .expect("usd");
    store
        .insert_transaction(&txn(900, "EUR", "food", Untrusted, now()))
        .await
        .expect("eur");
    let spec = surface(
        json!([{"type": "stat_grid", "id": "s", "title": "S", "stats": [
        {"label": "USD", "query": {"source": "ledger_transactions", "range": {"last_days": 7},
                                   "filter": {"currency": "USD"}, "aggregate": "sum"}}]}]),
    );
    let result = eval(&store, &spec).await;
    assert_eq!(result.trust(), Trusted);
    let usd = series(result.as_local_ref(), 0);
    assert_eq!(
        (usd.rows[0].value, usd.matched_rows, &usd.units[..]),
        (Some(500.0), 1, &["USD".to_owned()][..])
    );
}

/// A task row's own domain joins in, as does an untrusted task.
#[tokio::test]
async fn task_rows_join_their_own_domain_and_trust() {
    let store = store();
    store
        .upsert_task(&task(
            DomainTag::Email,
            Untrusted,
            TaskStatus::Open,
            now() - Duration::days(1),
        ))
        .await
        .expect("task");
    store
        .upsert_task(&task(
            DomainTag::Tasks,
            Trusted,
            TaskStatus::Done,
            now() - Duration::days(1),
        ))
        .await
        .expect("task");
    let spec = surface(
        json!([{"type": "data_table", "id": "t", "title": "T", "query": {
        "source": "tasks", "range": {"last_days": 7}, "filter": {"task_status": "done"},
        "group_by": "domain", "aggregate": "count"}}]),
    );
    let result = eval(&store, &spec).await;
    // The open Email task does not match `done`.
    assert_eq!(
        (result.domains(), result.trust()),
        (&domains(&[DomainTag::Tasks]), Trusted)
    );
    let spec = surface(
        json!([{"type": "data_table", "id": "t", "title": "T", "query": {
        "source": "tasks", "range": {"last_days": 7}, "group_by": "domain", "aggregate": "count"}}]),
    );
    let result = eval(&store, &spec).await;
    assert_eq!(
        result.domains(),
        &domains(&[DomainTag::Email, DomainTag::Tasks])
    );
    assert_eq!(result.trust(), Untrusted);
}

/// An empty health answer still says something about the user's health: it is Health-tainted.
/// An empty answer with no domain at all fails closed (local only).
#[tokio::test]
async fn empty_answers_keep_their_source_domain_or_fail_closed() {
    let store = store();
    let spec = surface(
        json!([{"type": "stat_grid", "id": "s", "title": "S", "stats": [
        {"label": "Steps", "query": {"source": "health_metrics", "range": {"last_days": 7},
                                     "filter": {"metric_type": "steps"}, "aggregate": "avg"}}]}]),
    );
    let result = eval(&store, &spec).await;
    assert_eq!(result.domains(), &domains(&[DomainTag::Health]));
    assert!(result.is_force_local_only());
    assert_eq!(
        series(result.as_local_ref(), 0).rows[0].value,
        None,
        "avg of nothing"
    );

    let spec = surface(
        json!([{"type": "stat_grid", "id": "s", "title": "S", "stats": [
        {"label": "Memories", "query": {"source": "memories", "range": {"last_days": 7}, "aggregate": "count"}}]}]),
    );
    let result = eval(&store, &spec).await;
    assert!(result.domains().is_empty());
    assert!(result.is_force_local_only());
    assert_eq!(series(result.as_local_ref(), 0).rows[0].value, Some(0.0));

    // Whoever wrote the spec taints it too: its titles are in the result.
    let result = evaluate_surface(
        &store,
        &spec,
        Untrusted,
        &ParamValues::new(),
        &open_policy(),
        now(),
    )
    .await
    .expect("evaluate");
    assert_eq!(result.trust(), Untrusted);
}

#[tokio::test]
async fn aggregates_groups_limits_and_scatter_joins_are_correct() {
    let store = store();
    let day = |d: i64| now() - Duration::days(d);
    for (d, v) in [(1, 1000.0), (1, 3000.0), (2, 5000.0), (3, 7000.0)] {
        store
            .insert_health_metric(&metric("steps", v, Trusted, day(d)))
            .await
            .expect("m");
    }
    store
        .insert_health_metric(&metric("heart_rate", 60.0, Trusted, day(1)))
        .await
        .expect("m");
    for (cents, cat, d) in [
        (1250, "food", 1),
        (750, "food", 2),
        (99_00, "rent", 2),
        (300, "fuel", 3),
        (100, "misc", 1),
    ] {
        store
            .insert_transaction(&txn(cents, "USD", cat, Trusted, day(d)))
            .await
            .expect("t");
    }
    let spec = surface(json!([
        {"type": "time_series_chart", "id": "steps", "title": "Steps", "query": {
            "source": "health_metrics", "range": {"$param": "period"},
            "filter": {"metric_type": "steps"}, "group_by": "day", "aggregate": "sum"}},
        {"type": "bar_chart", "id": "spend", "title": "Spend", "query": {
            "source": "ledger_transactions", "range": {"last_days": 30},
            "group_by": "category", "aggregate": "sum", "limit": 2}},
        {"type": "stat_grid", "id": "stats", "title": "Stats", "stats": [
            {"label": "Max", "query": {"source": "health_metrics", "range": {"last_days": 30},
                                       "filter": {"metric_type": "steps"}, "aggregate": "max"}},
            {"label": "Avg", "query": {"source": "health_metrics", "range": {"last_days": 30},
                                       "filter": {"metric_type": "steps"}, "aggregate": "avg"}}]},
        {"type": "scatter_chart", "id": "xy", "title": "Steps vs spend",
            "x": {"source": "health_metrics", "range": {"last_days": 30},
                  "filter": {"metric_type": "steps"}, "group_by": "day", "aggregate": "sum"},
            "y": {"source": "ledger_transactions", "range": {"last_days": 30},
                  "group_by": "day", "aggregate": "sum"}}
    ]));
    let result = eval(&store, &spec).await;
    assert_eq!(
        result.domains(),
        &domains(&[DomainTag::Finance, DomainTag::Health])
    );
    assert!(result.is_force_local_only());
    let s = result.as_local_ref();

    let steps = series(s, 0);
    let keys: Vec<(&str, Option<f64>)> = steps
        .rows
        .iter()
        .map(|r| (r.key.as_deref().expect("key"), r.value))
        .collect();
    assert_eq!(
        keys,
        [
            ("2026-12-04", Some(7000.0)),
            ("2026-12-05", Some(5000.0)),
            ("2026-12-06", Some(4000.0))
        ]
    );
    assert_eq!((steps.matched_rows, steps.truncated), (4, false));

    let spend = series(s, 1);
    let keys: Vec<(&str, Option<f64>)> = spend
        .rows
        .iter()
        .map(|r| (r.key.as_deref().expect("key"), r.value))
        .collect();
    assert_eq!(
        keys,
        [("rent", Some(9900.0)), ("food", Some(2000.0))],
        "largest first, cut at limit"
    );
    assert!(spend.truncated);

    let WidgetData::StatGrid { stats } = &s.widgets[2].data else {
        panic!("stats")
    };
    assert_eq!(stats[0].result.rows[0].value, Some(7000.0));
    assert_eq!(stats[1].result.rows[0].value, Some(4000.0));

    let WidgetData::ScatterChart { points, .. } = &s.widgets[3].data else {
        panic!("scatter")
    };
    let pts: Vec<(&str, f64, f64)> = points.iter().map(|p| (p.key.as_str(), p.x, p.y)).collect();
    assert_eq!(
        pts,
        [
            ("2026-12-04", 7000.0, 300.0),
            ("2026-12-05", 5000.0, 10650.0),
            ("2026-12-06", 4000.0, 1350.0)
        ]
    );

    // The viewer's period param narrows the series.
    let mut params = ParamValues::new();
    params.insert("period".to_owned(), DateRange::LastDays(2));
    let narrowed = evaluate_surface(&store, &spec, Trusted, &params, &open_policy(), now())
        .await
        .expect("evaluate");
    assert_eq!(series(narrowed.as_local_ref(), 0).rows.len(), 2);
    params.insert("period".to_owned(), DateRange::LastDays(10_000));
    assert!(matches!(
        evaluate_surface(&store, &spec, Trusted, &params, &open_policy(), now()).await,
        Err(SurfaceEvalError::Spec(_))
    ));
}

#[tokio::test]
async fn invalid_specs_are_refused_before_any_read() {
    let store = store();
    let mut spec = tasks_and_memories();
    spec.widgets = vec![spec.widgets[0].clone(); 13];
    assert!(matches!(
        evaluate_surface(
            &store,
            &spec,
            Trusted,
            &ParamValues::new(),
            &open_policy(),
            now()
        )
        .await,
        Err(SurfaceEvalError::Spec(_))
    ));
}

/// The scan cap reads one row more than it keeps. That sentinel row (the oldest, read last) is
/// untrusted: the answer is marked truncated and the whole surface is untrusted, because the
/// truncation itself is derived from it.
#[tokio::test]
async fn the_scan_cap_is_flagged_and_its_sentinel_row_still_taints() {
    let store = store();
    let start = now() - Duration::days(20);
    let mut rows: Vec<HealthMetric> = (0..MAX_SURFACE_SCAN_ROWS)
        .map(|i| {
            let offset = i64::try_from(i).expect("small");
            metric("steps", 1.0, Trusted, start + Duration::seconds(offset + 1))
        })
        .collect();
    rows.push(metric("steps", 1.0, Untrusted, start));
    store
        .insert_health_metrics_batch(&rows)
        .await
        .expect("batch");
    let spec = surface(
        json!([{"type": "stat_grid", "id": "s", "title": "S", "stats": [
        {"label": "Count", "query": {"source": "health_metrics", "range": {"last_days": 30},
                                     "aggregate": "count"}}]}]),
    );
    let result = eval(&store, &spec).await;
    let count = series(result.as_local_ref(), 0);
    assert!(count.truncated);
    assert_eq!(
        count.matched_rows,
        u64::try_from(MAX_SURFACE_SCAN_ROWS).expect("fits")
    );
    assert_eq!(result.trust(), Untrusted);
}
