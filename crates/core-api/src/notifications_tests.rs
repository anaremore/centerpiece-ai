//! Issue #72: `GET/PUT /notifications/prefs`, `notify_at` on Pulse and the fatigue guard, from
//! this machine and from paired devices alike.

use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use chrono::{DateTime, Duration, Utc};
use core_router::{ModelRouter, RouterConfig};
use core_store::{AuditFilter, AuditStore, InsightStore, SecretVaultStore, SqliteStore, StoreKey};
use core_types::{DomainTag, InsightSeverity, PrivacyPolicy, ProactiveInsight, TrustTaint};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use super::NOTIFICATION_PREFS_KEY;
use crate::{auth, AppState};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const OVERDUE: &str = "builtin.overdue_tasks";
const SLEEP: &str = "builtin.low_sleep_recovery";
const SECRET: &str = "Refill the lithium prescription";

async fn state() -> AppState {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([72; 32])).expect("store"));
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

#[derive(Clone, Copy, Debug)]
enum Caller {
    Local,
    Device(Uuid),
}

fn callers() -> [Caller; 2] {
    [Caller::Local, Caller::Device(Uuid::new_v4())]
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

async fn put(state: &AppState, from: Caller, body: Value) -> (StatusCode, Value) {
    call(state, from, Method::PUT, "/api/v1/notifications/prefs", Some(body)).await
}

fn insight(rule: &str, severity: InsightSeverity, created_at: DateTime<Utc>) -> ProactiveInsight {
    ProactiveInsight {
        id: Uuid::new_v4(),
        fingerprint: format!("{rule}:{}", Uuid::new_v4()),
        title: "1 overdue task".to_owned(),
        body: format!("Open tasks past their due time:\n- {SECRET}"),
        redacted_summary: "You have overdue tasks — open app to view".to_owned(),
        domain: DomainTag::Health,
        trust: TrustTaint::TrustedUser,
        severity,
        acknowledged: false,
        created_at,
        snoozed_until: None,
        task_id: None,
        expires_at: None,
        resolution_reason: None,
    }
}

async fn stored(state: &AppState, rule: &str, severity: InsightSeverity, created_at: DateTime<Utc>) -> Uuid {
    let insight = insight(rule, severity, created_at);
    state.store.insert_insight(&insight).await.expect("insert");
    insight.id
}

async fn pulse(state: &AppState, from: Caller) -> Value {
    let (status, body) = call(state, from, Method::GET, "/api/v1/pulse", None).await;
    assert_eq!(status, StatusCode::OK, "{from:?} {body}");
    body
}

fn pulse_insight(pulse: &Value, id: Uuid) -> Option<&Value> {
    pulse["insights"].as_array().expect("insights").iter().find(|i| i["id"] == id.to_string())
}

async fn audit(state: &AppState, event_type: &str) -> Vec<core_types::AuditEvent> {
    state
        .store
        .query_audit_events(&AuditFilter { event_type: Some(event_type.to_owned()), ..AuditFilter::default() })
        .await
        .expect("audit")
}

#[tokio::test]
async fn get_answers_the_defaults_and_the_registered_rules_everywhere() {
    let state = state().await;
    for from in callers() {
        let (status, body) = call(&state, from, Method::GET, "/api/v1/notifications/prefs", None).await;
        assert_eq!(status, StatusCode::OK, "{from:?} {body}");
        let prefs = &body["prefs"];
        assert_eq!(prefs["enabled"], true);
        assert_eq!(prefs["urgent_only"], false);
        assert_eq!(prefs["quiet_hours_enabled"], true);
        assert_eq!(prefs["quiet_start"], "22:00");
        assert_eq!(prefs["quiet_end"], "07:00");
        assert_eq!(prefs["allow_urgent_in_quiet"], true);
        assert_eq!(prefs["daily_cap"], 8);
        let ids: Vec<&str> = body["rules"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert!(ids.contains(&OVERDUE) && ids.contains(&SLEEP), "{ids:?}");
        assert_eq!(body["policy"]["daily_cap_max"], 50);
        assert_eq!(body["policy"]["fatigue_dismissals"], 3);
    }
}

/// A partial update changes only the fields it names, from either caller, persists in the vault,
/// and the audit event names the fields, never their values.
#[tokio::test]
async fn put_is_a_partial_update_audited_by_field_name_only() {
    let state = state().await;
    let [local, device] = callers();
    let (status, body) = put(&state, local, json!({ "quiet_start": "23:15", "daily_cap": 12 })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["prefs"]["quiet_start"], "23:15");
    assert_eq!(body["prefs"]["daily_cap"], 12);
    assert_eq!(body["prefs"]["quiet_end"], "07:00", "untouched");

    let (status, body) = put(&state, device, json!({ "rule_overrides": { OVERDUE: "digest" }, "urgent_only": true })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["prefs"]["quiet_start"], "23:15", "kept from the first update");
    assert_eq!(body["prefs"]["rule_overrides"][OVERDUE], "digest");
    // `null` clears an override.
    let (status, body) = put(&state, device, json!({ "rule_overrides": { OVERDUE: null } })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["prefs"]["rule_overrides"].get(OVERDUE).is_none(), "{body}");

    let saved = crate::notifications::load_prefs(&state.store).await.expect("load");
    assert_eq!(saved.quiet_start.to_string(), "23:15");
    assert!(saved.urgent_only);
    // Stored encrypted in the vault under its own key.
    assert!(state.store.get_secret(NOTIFICATION_PREFS_KEY).await.expect("vault").is_some());

    let events = audit(&state, "notification_prefs_updated").await;
    assert_eq!(events.len(), 3);
    let details: Vec<Value> = events.iter().map(|e| serde_json::from_str(&e.detail_json).unwrap()).collect();
    let all = details.iter().map(Value::to_string).collect::<String>();
    for value in ["23:15", "12", "digest", "true"] {
        assert!(!all.contains(value), "{value:?} leaked into the audit log: {all}");
    }
    let mut fields: Vec<String> = details
        .iter()
        .flat_map(|d| d["fields"].as_array().unwrap().iter().map(|f| f.as_str().unwrap().to_owned()))
        .collect();
    fields.sort();
    assert_eq!(fields, ["daily_cap", "quiet_start", "rule_overrides", "rule_overrides", "urgent_only"]);
    assert!(events.iter().any(|e| e.actor.starts_with("device:")));
}

/// Malformed times, a cap outside 1–50, unregistered rule ids, unknown fields (including any
/// attempt to put content into notifications or to write the fatigue state) and empty patches
/// are all refused, and a refused patch changes nothing, not even its valid fields.
#[tokio::test]
async fn put_refuses_invalid_patches_and_changes_nothing() {
    let state = state().await;
    for from in callers() {
        for bad in [
            json!({ "quiet_start": "7:00" }),
            json!({ "quiet_end": "24:00" }),
            json!({ "quiet_end": "07:60" }),
            json!({ "quiet_start": 700 }),
            json!({ "daily_cap": 0 }),
            json!({ "daily_cap": 51 }),
            json!({ "daily_cap": -1 }),
            json!({ "enabled": false, "daily_cap": 500 }),
            json!({ "enabled": false, "rule_overrides": { "builtin.nope": "now" } }),
            json!({ "rule_overrides": { OVERDUE: "loud" } }),
            json!({ "show_content": true }),
            // Unknown fields next to a valid one: refused whole, not silently dropped.
            json!({ "enabled": false, "show_content": true }),
            json!({ "enabled": false, "fatigue": {} }),
            json!({ "notification_body": "{title}" }),
            json!({ "include_titles": true }),
            json!({ "fatigue": { OVERDUE: { "consecutive_dismissals": 0 } } }),
            json!({}),
        ] {
            let (status, body) = put(&state, from, bad.clone()).await;
            assert!(status.is_client_error(), "{from:?} {bad} answered {status} {body}");
        }
    }
    let saved = crate::notifications::load_prefs(&state.store).await.expect("load");
    assert_eq!(saved, core_heartbeat::NotificationPrefs::default());
    assert!(audit(&state, "notification_prefs_updated").await.is_empty());
    // The cap's bounds themselves are accepted.
    for cap in [1, 50] {
        let (status, body) = put(&state, Caller::Local, json!({ "daily_cap": cap })).await;
        assert_eq!(status, StatusCode::OK, "{cap} {body}");
    }
}

/// Every Pulse insight carries `notify_at`; `pulse_only` makes it `null`; `off` hides the
/// insight from Pulse altogether; the master switch silences everything.
#[tokio::test]
async fn pulse_carries_notify_at_and_honours_rule_overrides() {
    let state = state().await;
    let created = Utc::now() - Duration::minutes(5);
    let overdue = stored(&state, OVERDUE, InsightSeverity::Urgent, created).await;
    let sleep = stored(&state, SLEEP, InsightSeverity::Urgent, created + Duration::seconds(1)).await;
    for from in callers() {
        let body = pulse(&state, from).await;
        // Urgent and allowed in quiet hours: due at once, whatever the local time is now.
        let listed = pulse_insight(&body, overdue).unwrap();
        assert!(listed["notify_at"].is_string(), "{listed}");
        assert_eq!(listed["notify_at"], listed["created_at"]);
        assert!(body["demoted_rules"].as_array().unwrap().is_empty());
    }
    let (status, _) = put(&state, Caller::Local, json!({ "rule_overrides": { OVERDUE: "pulse_only", SLEEP: "off" } })).await;
    assert_eq!(status, StatusCode::OK);
    for from in callers() {
        let body = pulse(&state, from).await;
        assert_eq!(pulse_insight(&body, overdue).expect("still in Pulse")["notify_at"], Value::Null);
        assert!(pulse_insight(&body, sleep).is_none(), "an `off` rule is hidden from Pulse");
    }
    let (status, _) = put(&state, Caller::Local, json!({ "rule_overrides": { OVERDUE: null, SLEEP: null }, "enabled": false })).await;
    assert_eq!(status, StatusCode::OK);
    let body = pulse(&state, Caller::Local).await;
    assert_eq!(pulse_insight(&body, overdue).unwrap()["notify_at"], Value::Null);
    assert_eq!(pulse_insight(&body, sleep).unwrap()["notify_at"], Value::Null);
}

/// The daily cap counts acknowledged insights of the day too, so dismissing one never frees a
/// slot for another (and `notify_at`s do not move between polls).
#[tokio::test]
async fn pulse_counts_the_cap_across_acknowledged_insights() {
    let state = state().await;
    let (status, _) = put(&state, Caller::Local, json!({ "daily_cap": 1, "quiet_hours_enabled": false, "rule_overrides": { OVERDUE: "now" } })).await;
    assert_eq!(status, StatusCode::OK);
    // Both a few seconds ago (same local day unless the test runs across midnight).
    let now = Utc::now();
    let first = stored(&state, OVERDUE, InsightSeverity::Info, now - Duration::seconds(20)).await;
    let second = stored(&state, OVERDUE, InsightSeverity::Info, now - Duration::seconds(10)).await;
    let before = pulse(&state, Caller::Local).await;
    if chrono::Local::now().date_naive() != (now - Duration::seconds(20)).with_timezone(&chrono::Local).date_naive() {
        return; // Ran across local midnight; the cap is per local day.
    }
    assert!(pulse_insight(&before, first).unwrap()["notify_at"].is_string());
    assert_eq!(pulse_insight(&before, second).unwrap()["notify_at"], Value::Null, "over the cap");
    // Dismissing the first does not let the second through.
    let (status, _) = call(&state, Caller::Local, Method::POST, &format!("/api/v1/insights/{first}/acknowledge"), None).await;
    assert_eq!(status, StatusCode::OK);
    let after = pulse(&state, Caller::Local).await;
    assert!(pulse_insight(&after, first).is_none());
    assert_eq!(pulse_insight(&after, second).unwrap()["notify_at"], Value::Null);
}

/// Three dismissals in a row demote the rule to Pulse only (audited), Pulse lists it for undo and
/// its insights stop notifying; undo (from a paired device too) restores it. "Mark done" breaks
/// a streak.
#[tokio::test]
async fn three_dismissals_demote_a_rule_and_undo_restores_it() {
    let state = state().await;
    let device = Caller::Device(Uuid::new_v4());
    let dismiss = |id: Uuid| {
        let state = state.clone();
        async move {
            let (status, body) = call(&state, device, Method::POST, &format!("/api/v1/insights/{id}/acknowledge"), None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    };
    let now = Utc::now() - Duration::minutes(30);
    // Two dismissals, then "Mark done": the streak starts over.
    for _ in 0..2 {
        dismiss(stored(&state, OVERDUE, InsightSeverity::Urgent, now).await).await;
    }
    let done = stored(&state, OVERDUE, InsightSeverity::Urgent, now).await;
    let (status, _) = call(&state, device, Method::POST, &format!("/api/v1/insights/{done}/done"), None).await;
    assert_eq!(status, StatusCode::OK);
    for _ in 0..2 {
        dismiss(stored(&state, OVERDUE, InsightSeverity::Urgent, now).await).await;
    }
    // Acknowledging an already acknowledged insight is not another dismissal.
    let (status, _) = call(&state, device, Method::POST, &format!("/api/v1/insights/{done}/acknowledge"), None).await;
    assert_eq!(status, StatusCode::OK);
    let pending = stored(&state, OVERDUE, InsightSeverity::Urgent, now + Duration::minutes(1)).await;
    let body = pulse(&state, Caller::Local).await;
    assert!(body["demoted_rules"].as_array().unwrap().is_empty(), "two in a row is not enough: {body}");
    assert!(pulse_insight(&body, pending).unwrap()["notify_at"].is_string());

    // The third in a row demotes.
    dismiss(stored(&state, OVERDUE, InsightSeverity::Urgent, now).await).await;
    let body = pulse(&state, Caller::Local).await;
    let demoted = body["demoted_rules"].as_array().unwrap();
    assert_eq!(demoted.len(), 1, "{body}");
    assert_eq!(demoted[0]["rule_id"], OVERDUE);
    assert_eq!(pulse_insight(&body, pending).unwrap()["notify_at"], Value::Null);
    let events = audit(&state, "notification_rule_demoted").await;
    assert_eq!(events.len(), 1);
    assert!(!events[0].detail_json.contains("lithium"));
    let (_, prefs) = call(&state, Caller::Local, Method::GET, "/api/v1/notifications/prefs", None).await;
    let rule = prefs["rules"].as_array().unwrap().iter().find(|r| r["id"] == OVERDUE).unwrap();
    assert_eq!(rule["mode"], "pulse_only");
    assert!(rule["demoted_at"].is_string());

    // Undo, from the paired device.
    let path = format!("/api/v1/notifications/fatigue/{OVERDUE}/undo");
    let (status, body) = call(&state, device, Method::POST, &path, None).await;
    assert_eq!((status, body["undone"].clone()), (StatusCode::OK, Value::Bool(true)), "{body}");
    let (status, body) = call(&state, device, Method::POST, &path, None).await;
    assert_eq!((status, body["undone"].clone()), (StatusCode::OK, Value::Bool(false)));
    let body = pulse(&state, Caller::Local).await;
    assert!(body["demoted_rules"].as_array().unwrap().is_empty());
    assert!(pulse_insight(&body, pending).unwrap()["notify_at"].is_string());
    assert_eq!(audit(&state, "notification_fatigue_undone").await.len(), 1);

    let (status, _) = call(&state, device, Method::POST, "/api/v1/notifications/fatigue/builtin.nope/undo", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A rule the user chose explicitly is never demoted by the fatigue guard.
#[tokio::test]
async fn dismissals_never_demote_an_explicit_choice() {
    let state = state().await;
    let (status, _) = put(&state, Caller::Local, json!({ "rule_overrides": { OVERDUE: "now" } })).await;
    assert_eq!(status, StatusCode::OK);
    for _ in 0..4 {
        let id = stored(&state, OVERDUE, InsightSeverity::Info, Utc::now()).await;
        let (status, _) = call(&state, Caller::Local, Method::POST, &format!("/api/v1/insights/{id}/acknowledge"), None).await;
        assert_eq!(status, StatusCode::OK);
    }
    let saved = crate::notifications::load_prefs(&state.store).await.expect("load");
    assert!(saved.fatigue.is_empty(), "{saved:?}");
    assert!(audit(&state, "notification_rule_demoted").await.is_empty());
}

/// Issue #81: the calm rules are listed in Settings -> Notifications with their names, so the
/// user can set them like any other; overrides naming them are accepted.
#[tokio::test]
async fn calm_rules_are_listed_and_can_be_set() {
    let state = state().await;
    let calm = [
        (core_heartbeat::BUSY_DAY_SHORT_NIGHT_RULE_ID, "Busy Day After a Short Night"),
        (core_heartbeat::RECURRING_CHARGE_CHANGED_RULE_ID, "Recurring Charge Changed"),
        (core_heartbeat::MEETING_PREP_RULE_ID, "Meeting Prep"),
        (core_heartbeat::WEEKLY_STALE_TASKS_RULE_ID, "Weekly Stale Task Review"),
    ];
    for from in callers() {
        let (status, body) = call(&state, from, Method::GET, "/api/v1/notifications/prefs", None).await;
        assert_eq!(status, StatusCode::OK, "{from:?} {body}");
        let rules = body["rules"].as_array().unwrap();
        for (id, name) in calm {
            let rule = rules.iter().find(|r| r["id"] == id).unwrap_or_else(|| panic!("{id} not listed: {body}"));
            assert_eq!(rule["name"], name);
            assert_eq!(rule["mode"], "auto");
            assert_eq!(rule["default_mode"], Value::Null);
        }
    }
    let overrides: serde_json::Map<String, Value> = calm.iter().map(|(id, _)| ((*id).to_owned(), json!("digest"))).collect();
    let (status, body) = put(&state, Caller::Local, json!({ "rule_overrides": overrides })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (id, _) in calm {
        let rule = body["rules"].as_array().unwrap().iter().find(|r| r["id"] == id).unwrap();
        assert_eq!(rule["mode"], "digest", "{rule}");
    }
}

/// Issue #81: the general spending-anomaly rule is Pulse only by default — listed as such, never
/// notified, its dismissals not counted as fatigue — and the user's choice still wins.
#[tokio::test]
async fn spending_anomaly_is_pulse_only_by_default() {
    const SPEND: &str = core_heartbeat::SPENDING_ANOMALY_RULE_ID;
    let state = state().await;
    let (_, body) = call(&state, Caller::Local, Method::GET, "/api/v1/notifications/prefs", None).await;
    let rule = body["rules"].as_array().unwrap().iter().find(|r| r["id"] == SPEND).unwrap().clone();
    assert_eq!(rule["mode"], "pulse_only", "{rule}");
    assert_eq!(rule["default_mode"], "pulse_only", "{rule}");
    assert_eq!(rule["override"], Value::Null, "{rule}");
    assert!(body["prefs"].get("rule_defaults").is_none(), "defaults are not prefs: {body}");

    let created = Utc::now() - Duration::minutes(5);
    let spend = stored(&state, SPEND, InsightSeverity::Urgent, created).await;
    let overdue = stored(&state, OVERDUE, InsightSeverity::Urgent, created).await;
    for from in callers() {
        let body = pulse(&state, from).await;
        assert_eq!(pulse_insight(&body, spend).expect("in Pulse")["notify_at"], Value::Null);
        assert!(pulse_insight(&body, overdue).unwrap()["notify_at"].is_string());
    }
    // Dismissing it is not fatigue: it is already quiet.
    for _ in 0..3 {
        let id = stored(&state, SPEND, InsightSeverity::Info, created).await;
        let (status, _) = call(&state, Caller::Local, Method::POST, &format!("/api/v1/insights/{id}/acknowledge"), None).await;
        assert_eq!(status, StatusCode::OK);
    }
    let saved = crate::notifications::load_prefs(&state.store).await.expect("load");
    assert!(saved.fatigue.is_empty(), "{saved:?}");

    let (status, _) = put(&state, Caller::Local, json!({ "rule_overrides": { SPEND: "now" } })).await;
    assert_eq!(status, StatusCode::OK);
    let body = pulse(&state, Caller::Local).await;
    assert!(pulse_insight(&body, spend).unwrap()["notify_at"].is_string(), "the user's choice wins");
}

/// Issue #104 (`ADR-066`): expiring or auto-resolving 5+ insights of the same registered rule
/// (`Expired`, `ResolvedInChat`, `OauthHealed`, `ApprovalExecuted`, `Done`) NEVER increments the
/// `#72` dismissal fatigue streak or demotes the rule — even if a stale client subsequently sends
/// `POST /insights/:id/acknowledge` for an already auto-resolved insight. Three explicit user
/// dismissals of active insights still demote the rule as before.
#[tokio::test]
async fn expiry_and_auto_resolution_never_trip_notification_fatigue_guard() {
    use core_types::InsightResolutionReason;

    let state = state().await;
    let now = Utc::now();

    // 1. Expire 5 insights of `builtin.meeting_prep` via `expire_stale_insights`.
    let mut expired_ids = Vec::new();
    for i in 0..5 {
        let mut item = insight(
            core_heartbeat::MEETING_PREP_RULE_ID,
            InsightSeverity::Info,
            now - Duration::hours(2) + Duration::seconds(i),
        );
        item.expires_at = Some(now - Duration::seconds(1));
        state.store.insert_insight(&item).await.expect("insert");
        expired_ids.push(item.id);
    }
    assert_eq!(state.store.expire_stale_insights(now).await.expect("expire"), 5);

    // 2. Auto-resolve 5 insights of `builtin.overdue_tasks` across non-dismissal reasons.
    let mut resolved_ids = Vec::new();
    for (idx, reason) in [
        InsightResolutionReason::ResolvedInChat,
        InsightResolutionReason::ResolvedInChat,
        InsightResolutionReason::OauthHealed,
        InsightResolutionReason::ApprovalExecuted,
        InsightResolutionReason::Done,
    ]
    .into_iter()
    .enumerate()
    {
        let id = stored(
            &state,
            OVERDUE,
            InsightSeverity::Info,
            now - Duration::minutes(10) + Duration::seconds(idx as i64),
        )
        .await;
        assert!(state.store.resolve_insight(id, reason).await.expect("resolve"));
        resolved_ids.push(id);
    }

    // Even a stale dismiss request against an already auto-resolved/expired insight MUST NOT
    // increment the fatigue streak!
    for id in [expired_ids[0], resolved_ids[0], resolved_ids[1], resolved_ids[2]] {
        let (status, _) = call(
            &state,
            Caller::Local,
            Method::POST,
            &format!("/api/v1/insights/{id}/acknowledge"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let prefs = crate::notifications::load_prefs(&state.store).await.expect("load");
    assert!(
        prefs.fatigue.is_empty(),
        "non-dismissal lifecycles must never increment fatigue: {prefs:?}"
    );
    assert!(audit(&state, "notification_rule_demoted").await.is_empty());
    let body = pulse(&state, Caller::Local).await;
    assert_eq!(body["demoted_rules"], json!([]));

    // Contrast: 3 explicit user dismissals of ACTIVE insights still demote the rule (#72 intact).
    for i in 0..3 {
        let id = stored(
            &state,
            OVERDUE,
            InsightSeverity::Info,
            now - Duration::minutes(5) + Duration::seconds(i),
        )
        .await;
        let (status, _) = call(
            &state,
            Caller::Local,
            Method::POST,
            &format!("/api/v1/insights/{id}/acknowledge"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let prefs = crate::notifications::load_prefs(&state.store).await.expect("load");
    assert!(prefs.is_demoted(OVERDUE), "3 explicit dismissals must still demote");
}
