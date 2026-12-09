//! Issue #69: actionable Pulse insights. `POST /insights/:id/snooze` and `POST /insights/:id/done`
//! from this machine and from paired devices alike, `GET /pulse` hiding snoozed insights until
//! their snooze ends, and "Mark done" completing the linked task.

use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use chrono::{Duration, Utc};
use core_router::{ModelRouter, RouterConfig};
use core_store::{AuditFilter, AuditStore, InsightStore, SqliteStore, StoreKey, TaskStore};
use core_types::{
    DomainTag, InsightSeverity, PrivacyPolicy, ProactiveInsight, TaskItem, TaskStatus, TrustTaint,
};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use crate::{auth, AppState};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const SECRET: &str = "Refill the lithium prescription";

async fn state() -> AppState {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([69; 32])).expect("store"));
    let router = ModelRouter::new(
        RouterConfig::default(),
        PrivacyPolicy::default(),
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )
    .expect("router");
    let pairing = crate::PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
    let devices = crate::DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
    let access = crate::AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
    AppState::new(store, Arc::new(router), Arc::new(devices), access)
}

/// Where a request comes from: the browser on this machine, or a paired device's E2EE session.
#[derive(Clone, Copy, Debug)]
enum Caller {
    Local,
    Device(Uuid),
}

async fn call(state: &AppState, from: Caller, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(path);
    if matches!(from, Caller::Local) {
        request = request
            .header(header::HOST, "127.0.0.1:8420")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    }
    let body = match body {
        Some(body) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    let mut request = request.body(body).expect("request");
    let app = match from {
        Caller::Local => crate::app(state.clone()),
        Caller::Device(id) => {
            request.extensions_mut().insert(auth::RemoteDevice(id));
            crate::remote_app(state.clone())
        }
    };
    let response = app.oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn callers() -> [Caller; 2] {
    [Caller::Local, Caller::Device(Uuid::new_v4())]
}

fn insight(task_id: Option<Uuid>) -> ProactiveInsight {
    ProactiveInsight {
        id: Uuid::new_v4(),
        fingerprint: format!("builtin.overdue_tasks:overdue_tasks:health:{}", Uuid::new_v4()),
        title: "1 overdue task".to_owned(),
        body: format!("Open tasks past their due time:\n- {SECRET}"),
        redacted_summary: "You have overdue tasks — open app to view".to_owned(),
        domain: DomainTag::Health,
        trust: TrustTaint::TrustedUser,
        severity: InsightSeverity::Info,
        acknowledged: false,
        created_at: Utc::now(),
        snoozed_until: None,
        task_id,
        expires_at: None,
        resolution_reason: None,
    }
}

fn task() -> TaskItem {
    let now = Utc::now();
    TaskItem {
        id: Uuid::new_v4(),
        title: SECRET.to_owned(),
        notes: None,
        status: TaskStatus::Open,
        priority: 1,
        due_at: Some(now - Duration::hours(1)),
        domain: DomainTag::Health,
        trust: TrustTaint::TrustedUser,
        source_ref: None,
        created_at: now,
        updated_at: now,
    }
}

async fn pulse_ids(state: &AppState, from: Caller) -> Vec<String> {
    let (status, body) = call(state, from, Method::GET, "/api/v1/pulse", None).await;
    assert_eq!(status, StatusCode::OK, "{from:?} {body}");
    body["insights"]
        .as_array()
        .expect("insights")
        .iter()
        .map(|i| i["id"].as_str().expect("id").to_owned())
        .collect()
}

async fn audit(state: &AppState, event_type: &str) -> Vec<core_types::AuditEvent> {
    state
        .store
        .query_audit_events(&AuditFilter { event_type: Some(event_type.to_owned()), ..AuditFilter::default() })
        .await
        .expect("audit")
}

/// Snoozing hides the insight from `GET /pulse`, here and on paired devices; once the snooze
/// ends it is listed again without anyone touching it. The audit event has no insight text.
#[tokio::test]
async fn a_snoozed_insight_leaves_pulse_and_comes_back_after_the_snooze() {
    for from in callers() {
        let state = state().await;
        let item = insight(None);
        state.store.insert_insight(&item).await.expect("insert");
        assert_eq!(pulse_ids(&state, from).await, vec![item.id.to_string()]);

        let before = Utc::now();
        let path = format!("/api/v1/insights/{}/snooze", item.id);
        let (status, body) = call(&state, from, Method::POST, &path, Some(json!({ "minutes": 60 }))).await;
        assert_eq!(status, StatusCode::OK, "{from:?} {body}");
        let until: chrono::DateTime<Utc> =
            serde_json::from_value(body["snoozed_until"].clone()).expect("snoozed_until");
        assert!(until >= before + Duration::minutes(60) && until <= Utc::now() + Duration::minutes(60));
        assert!(pulse_ids(&state, from).await.is_empty(), "{from:?}: snoozed insight still in Pulse");

        // The hour passes (moved back in the store): the insight is back on its own.
        assert!(state.store.snooze_insight(item.id, Utc::now() - Duration::seconds(1)).await.expect("expire"));
        assert_eq!(pulse_ids(&state, from).await, vec![item.id.to_string()], "{from:?}");

        let events = audit(&state, "insight_snoozed").await;
        assert_eq!(events.len(), 1);
        assert!(!events[0].detail_json.contains("lithium"), "{}", events[0].detail_json);
        assert!(events[0].detail_json.contains("\"minutes\":60"), "{}", events[0].detail_json);
    }
}

/// `{}` snoozes for an hour; minutes outside 1 to 7 days are `400`, malformed bodies (negative,
/// unknown fields) the usual `422`, and neither changes anything; an unknown id is `404`.
#[tokio::test]
async fn snooze_minutes_are_validated() {
    let state = state().await;
    let item = insight(None);
    state.store.insert_insight(&item).await.expect("insert");
    let path = format!("/api/v1/insights/{}/snooze", item.id);

    for bad in [json!({ "minutes": 0 }), json!({ "minutes": 10_081 }), json!({ "minutes": -5 }), json!({ "hours": 1 })] {
        let (status, body) = call(&state, Caller::Local, Method::POST, &path, Some(bad.clone())).await;
        assert!(
            [StatusCode::BAD_REQUEST, StatusCode::UNPROCESSABLE_ENTITY].contains(&status),
            "{bad} {status} {body}"
        );
        assert_eq!(body["error"]["code"], "invalid_request", "{bad} {body}");
    }
    assert_eq!(pulse_ids(&state, Caller::Local).await.len(), 1, "a refused snooze hides nothing");

    let (status, body) = call(&state, Caller::Local, Method::POST, &path, Some(json!({ "minutes": 10_080 }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = call(&state, Caller::Local, Method::POST, &path, Some(json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let until: chrono::DateTime<Utc> = serde_json::from_value(body["snoozed_until"].clone()).expect("until");
    let minutes = (until - Utc::now()).num_minutes();
    assert!((58..=60).contains(&minutes), "default snooze is an hour, got {minutes} minutes");

    let unknown = format!("/api/v1/insights/{}/snooze", Uuid::new_v4());
    let (status, _) = call(&state, Caller::Local, Method::POST, &unknown, Some(json!({ "minutes": 5 }))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// "Mark done" on an insight about one task completes that task and removes the insight from
/// Pulse, here and on paired devices. Repeating it is `200` and changes nothing more.
#[tokio::test]
async fn mark_done_completes_the_linked_task_from_anywhere() {
    for from in callers() {
        let state = state().await;
        let linked = task();
        let unrelated = task();
        state.store.upsert_task(&linked).await.expect("task");
        state.store.upsert_task(&unrelated).await.expect("task");
        let item = insight(Some(linked.id));
        state.store.insert_insight(&item).await.expect("insert");

        let path = format!("/api/v1/insights/{}/done", item.id);
        let (status, body) = call(&state, from, Method::POST, &path, None).await;
        assert_eq!(status, StatusCode::OK, "{from:?} {body}");
        assert_eq!(body["acknowledged"], true);
        assert_eq!(body["task_completed"], true, "{from:?} {body}");
        assert_eq!(body["task_id"], linked.id.to_string());
        assert_eq!(state.store.get_task(linked.id).await.expect("get").expect("task").status, TaskStatus::Done);
        assert_eq!(state.store.get_task(unrelated.id).await.expect("get").expect("task").status, TaskStatus::Open);
        assert!(pulse_ids(&state, from).await.is_empty());

        let (status, body) = call(&state, from, Method::POST, &path, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["task_completed"], false);

        let events = audit(&state, "insight_done").await;
        assert_eq!(events.len(), 1, "a repeat writes no second event");
        assert!(!events[0].detail_json.contains("lithium"), "{}", events[0].detail_json);
    }
}

/// Without a linked task, "Mark done" only acknowledges the insight (no task changes) and says
/// so; an unknown id is `404`.
#[tokio::test]
async fn mark_done_without_a_linked_task_only_acknowledges() {
    let state = state().await;
    let bystander = task();
    state.store.upsert_task(&bystander).await.expect("task");
    let item = insight(None);
    state.store.insert_insight(&item).await.expect("insert");

    let (status, body) = call(&state, Caller::Local, Method::POST, &format!("/api/v1/insights/{}/done", item.id), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["task_completed"], false);
    assert_eq!(body["task_id"], Value::Null);
    assert_eq!(state.store.get_task(bystander.id).await.expect("get").expect("task").status, TaskStatus::Open);
    assert!(pulse_ids(&state, Caller::Local).await.is_empty());

    let (status, _) =
        call(&state, Caller::Local, Method::POST, &format!("/api/v1/insights/{}/done", Uuid::new_v4()), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Issue #104 (`ADR-066`): completing, cancelling, or deleting a task via REST auto-resolves its
/// linked active Pulse insights with `Done` (without touching unrelated tasks' insights),
/// `POST /insights/:id/done` sets `Done`, `POST /insights/:id/acknowledge` sets `Dismissed`, and
/// `GET /pulse` hides expired insights immediately.
#[tokio::test]
async fn rest_task_resolution_and_pulse_expiry_lifecycles() {
    use core_store::InsightFilter;
    use core_types::InsightResolutionReason;

    let state = state().await;
    let t_done = task();
    let t_cancel = task();
    let t_delete = task();
    let t_keep = task();
    for t in [&t_done, &t_cancel, &t_delete, &t_keep] {
        state.store.upsert_task(t).await.expect("task");
    }

    let i_done = insight(Some(t_done.id));
    let i_cancel = insight(Some(t_cancel.id));
    let i_delete = insight(Some(t_delete.id));
    let i_keep = insight(Some(t_keep.id));
    let mut i_expired = insight(None);
    i_expired.expires_at = Some(Utc::now() - Duration::seconds(5));
    let i_dismiss = insight(None);
    let i_mark_done = insight(None);
    for item in [
        &i_done,
        &i_cancel,
        &i_delete,
        &i_keep,
        &i_expired,
        &i_dismiss,
        &i_mark_done,
    ] {
        state.store.insert_insight(item).await.expect("insert");
    }

    // Expired insight is hidden from `GET /pulse` immediately.
    let initial_pulse = pulse_ids(&state, Caller::Local).await;
    assert!(
        !initial_pulse.contains(&i_expired.id.to_string()),
        "expired insight must not appear in Pulse: {initial_pulse:?}"
    );
    assert!(initial_pulse.contains(&i_done.id.to_string()));

    // `PATCH /tasks/:id` -> done resolves `i_done`.
    let (status, _) = call(
        &state,
        Caller::Local,
        Method::PATCH,
        &format!("/api/v1/tasks/{}", t_done.id),
        Some(json!({ "status": "done" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // `PATCH /tasks/:id` -> cancelled resolves `i_cancel`.
    let (status, _) = call(
        &state,
        Caller::Local,
        Method::PATCH,
        &format!("/api/v1/tasks/{}", t_cancel.id),
        Some(json!({ "status": "cancelled" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // `DELETE /tasks/:id` resolves `i_delete`.
    let (status, _) = call(
        &state,
        Caller::Local,
        Method::DELETE,
        &format!("/api/v1/tasks/{}", t_delete.id),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Explicit dismiss -> `Dismissed`, Mark done -> `Done`.
    let (status, _) = call(
        &state,
        Caller::Local,
        Method::POST,
        &format!("/api/v1/insights/{}/acknowledge", i_dismiss.id),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        &state,
        Caller::Local,
        Method::POST,
        &format!("/api/v1/insights/{}/done", i_mark_done.id),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Only `i_keep` remains active in Pulse.
    assert_eq!(pulse_ids(&state, Caller::Local).await, vec![i_keep.id.to_string()]);

    let all = state
        .store
        .list_insights(&InsightFilter::default())
        .await
        .expect("list all");
    let reason_of = |id: Uuid| all.iter().find(|i| i.id == id).expect("row").resolution_reason;
    assert_eq!(reason_of(i_done.id), Some(InsightResolutionReason::Done));
    assert_eq!(reason_of(i_cancel.id), Some(InsightResolutionReason::Done));
    assert_eq!(reason_of(i_delete.id), Some(InsightResolutionReason::Done));
    assert_eq!(reason_of(i_mark_done.id), Some(InsightResolutionReason::Done));
    assert_eq!(reason_of(i_dismiss.id), Some(InsightResolutionReason::Dismissed));
    assert_eq!(reason_of(i_keep.id), None);
}

/// Issue #104 (`ADR-066`): scheduled `MorningBriefing` announcements expire after 24h and
/// `WeeklyReview` announcements expire after 7d.
#[tokio::test]
async fn briefing_announcements_set_expected_expires_at() {
    use core_types::{JobAction, JobStatus, MisfirePolicy, ScheduledJob, TriggerSpec};

    let state = state().await;
    let now = Utc::now();
    let job = |action: JobAction| ScheduledJob {
        id: Uuid::new_v4(),
        name: "Briefing".to_owned(),
        trigger: TriggerSpec::Interval { every_secs: 3600 },
        action,
        misfire_policy: MisfirePolicy::CoalesceOnce,
        allow_cloud: false,
        mutating_actions_require_approval: true,
        status: JobStatus::default(),
        created_at: now,
        updated_at: now,
        created_trust: TrustTaint::TrustedUser,
        origin_domains: std::collections::BTreeSet::new(),
        origin_local_only: false,
    };

    let morning = crate::jobs::announce_briefing(
        state.store.as_ref(),
        None,
        &job(JobAction::MorningBriefing),
        now,
    )
    .await
    .expect("morning")
    .expect("emitted");
    assert_eq!(morning.expires_at, Some(now + Duration::hours(24)));

    let weekly = crate::jobs::announce_briefing(
        state.store.as_ref(),
        None,
        &job(JobAction::WeeklyReview),
        now,
    )
    .await
    .expect("weekly")
    .expect("emitted");
    assert_eq!(weekly.expires_at, Some(now + Duration::days(7)));
}
