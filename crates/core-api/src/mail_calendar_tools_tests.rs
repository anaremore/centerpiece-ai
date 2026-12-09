//! Tier A unit & integration tests for Issue #115a (`ADR-063`):
//! - `calendar__list_events` & `email__search_messages` local ReadOnly execution, date-range
//!   conversion, cross-connector dedup, sanitization, and monotonic `UntrustedExternal` +
//!   `force_local_only` taint propagation (even under `OpenDefault`).
//! - Tool offering in `chat::build_request`: follow-ups like `"what about next month?"` /
//!   `"and the week after?"` offer `calendar__list_events`; zero cloud exposure on `ForceCloud`
//!   or purely `Public` turns.
//! - Write-intent & reminder-creation card suppression (`"send an email to Sam saying I'm running
//!   late"`, `"Remind me every weekday at 7:30am to check my calendar"`) while preserving domain
//!   classification and privacy taint.
//! - Breadcrumb PII redaction (`query`, `from`) in `tools::follow_up`.

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{Duration, Local, NaiveDate, TimeZone, Utc};
use core_mcp::{EffectClass, GateContext, McpHost, McpInvokeOutcome, McpToolCall};
use core_router::{
    CloudProviderConfig, CloudProviderKind, ModelRouter, RouteRequest, RouteTarget, RouterConfig,
};
use core_store::{
    CalendarEventStore, EmailStore, SqliteStore, StoreKey, ThreadStore,
};
use core_types::{
    CalendarEventRecord, CalendarEventStatus, ChatMessage, ChatRole, ChatThread, DomainTag,
    EmailRecord, PrivacyPolicy, PrivacyPreset, TaintedContext, TrustTaint,
};
use serde_json::json;
use uuid::Uuid;

use super::*;
use crate::{
    chat::{build_request, ChatRequest},
    tools, AccessPolicy, AppState, DeviceService, PairingConfig,
};

fn make_event(
    ext: &str,
    title: &str,
    starts_at: DateTime<Utc>,
    ends_at: DateTime<Utc>,
    all_day: bool,
    local_date: Option<&str>,
    status: CalendarEventStatus,
) -> CalendarEventRecord {
    CalendarEventRecord {
        id: Uuid::new_v4(),
        source: "google:me:calendar".to_owned(),
        external_id: ext.to_owned(),
        calendar_id: "primary".to_owned(),
        starts_at,
        ends_at,
        all_day,
        local_date: local_date.map(str::to_owned),
        tzid: None,
        status,
        trust: TrustTaint::UntrustedExternal,
        title: title.to_owned(),
        location: Some("Conference Room A".to_owned()),
        description_preview: Some("Notes".to_owned()),
        attendees: vec!["sam@example.com".to_owned()],
        organizer: Some("alex@example.com".to_owned()),
        html_link: None,
        recurrence_id: None,
        updated_at: Utc::now(),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_email(
    source: &str,
    ext: &str,
    from: &str,
    subject: &str,
    snippet: &str,
    received_at: DateTime<Utc>,
    is_unread: bool,
    message_id: Option<&str>,
) -> EmailRecord {
    EmailRecord {
        id: Uuid::new_v4(),
        source: source.to_owned(),
        external_id: ext.to_owned(),
        thread_key: None,
        message_id: message_id.map(str::to_owned),
        from: from.to_owned(),
        to: vec!["me@example.com".to_owned()],
        cc: vec![],
        subject: subject.to_owned(),
        snippet: snippet.to_owned(),
        body_preview: snippet.to_owned(),
        labels: vec!["INBOX".to_owned()],
        account_label: Some("me".to_owned()),
        received_at,
        is_unread,
        has_attachment: false,
        trust: TrustTaint::UntrustedExternal,
        updated_at: received_at,
        deleted_at: None,
    }
}

async fn test_state() -> AppState {
    let store =
        Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([115; 32])).expect("store"));
    let config = RouterConfig {
        cloud: Some(CloudProviderConfig::new(
            CloudProviderKind::OpenAiCompatible,
            "https://cloud.example/v1",
            "cloud-model",
            "cloud-key",
        )),
        ..RouterConfig::default()
    };
    let router = ModelRouter::new(
        config,
        PrivacyPolicy::default(),
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )
    .expect("router");
    let pairing = PairingConfig {
        app_url: "https://app.example".to_owned(),
        relay_url: None,
    };
    let devices = DeviceService::load(Arc::clone(&store), pairing)
        .await
        .expect("devices");
    let access = AccessPolicy::new(
        "0123456789abcdef0123456789abcdef",
        "127.0.0.1:8420".parse().expect("address"),
    )
    .expect("access");
    let state = AppState::new(store, Arc::new(router), Arc::new(devices), access);
    start_mail_calendar_tools(&state).await;
    crate::start_schedule_tools(&state).await;
    state
}

async fn fresh_thread(state: &AppState) -> Uuid {
    let now = Utc::now();
    let thread = ChatThread {
        id: Uuid::new_v4(),
        title: "Test".to_owned(),
        taint_domains: BTreeSet::new(),
        trust: TrustTaint::TrustedUser,
        locked_local: false,
        created_at: now,
        updated_at: now,
        archived_at: None,
    };
    state.store.create_thread(&thread).await.expect("thread");
    thread.id
}

fn chat_body(thread_id: Uuid, message: &str, target: &str) -> ChatRequest {
    serde_json::from_value(json!({
        "thread_id": thread_id,
        "message": message,
        "target": target,
        "use_memory": true,
    }))
    .expect("ChatRequest")
}

#[tokio::test]
async fn calendar_and_email_tools_query_ranges_dedup_and_enforce_untrusted_force_local_under_open_default() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([63; 32])).expect("store"));
    let mcp = McpHost::new(Arc::clone(&store));
    assert!(register_calendar_tools(&mcp, Arc::clone(&store)).await.expect("reg cal"));
    assert!(register_email_tools(&mcp, Arc::clone(&store)).await.expect("reg email"));

    assert_eq!(mcp.effect_class(CALENDAR_SERVER_ID, LIST_EVENTS), Some(EffectClass::ReadOnly));
    assert_eq!(mcp.effect_class(EMAIL_SERVER_ID, SEARCH_MESSAGES), Some(EffectClass::ReadOnly));

    // Seed events across Jan 2027 (next month) and Dec 2026, plus a cancelled one.
    let jan15 = NaiveDate::from_ymd_opt(2027, 1, 15).expect("d");
    let jan15_start = Local
        .from_local_datetime(&jan15.and_hms_opt(10, 0, 0).expect("hms"))
        .earliest()
        .unwrap()
        .with_timezone(&Utc);
    let jan20 = NaiveDate::from_ymd_opt(2027, 1, 20).expect("d");
    let dec10 = NaiveDate::from_ymd_opt(2026, 12, 10).expect("d");
    let dec10_start = Local
        .from_local_datetime(&dec10.and_hms_opt(14, 0, 0).expect("hms"))
        .earliest()
        .unwrap()
        .with_timezone(&Utc);

    store
        .upsert_calendar_events(&[
            make_event(
                "ev-jan15",
                "Dentist Checkup",
                jan15_start,
                jan15_start + Duration::hours(1),
                false,
                Some("2027-01-15"),
                CalendarEventStatus::Confirmed,
            ),
            make_event(
                "ev-jan20",
                "MLK Day",
                jan20.and_hms_opt(0, 0, 0).expect("hms").and_utc(),
                (jan20 + Duration::days(1)).and_hms_opt(0, 0, 0).expect("hms").and_utc(),
                true,
                Some("2027-01-20"),
                CalendarEventStatus::Confirmed,
            ),
            make_event(
                "ev-cancelled",
                "Cancelled Meeting",
                jan15_start + Duration::hours(2),
                jan15_start + Duration::hours(3),
                false,
                Some("2027-01-15"),
                CalendarEventStatus::Cancelled,
            ),
            make_event(
                "ev-dec10",
                "December Review",
                dec10_start,
                dec10_start + Duration::hours(1),
                false,
                Some("2026-12-10"),
                CalendarEventStatus::Confirmed,
            ),
        ])
        .await
        .expect("seed events");

    // Invoke under `OpenDefault` policy (most permissive!) — output MUST STILL be
    // `UntrustedExternal`, `DomainTag::Calendar`, and `force_local_only = true`!
    let open_policy = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
    let gate = GateContext {
        policy: &open_policy,
        consent: None,
        is_unattended: false,
    };
    let cal_args = json!({ "from": "2027-01-01", "to": "2027-01-31" })
        .as_object()
        .unwrap()
        .clone();
    let cal_call = McpToolCall::new(CALENDAR_SERVER_ID, LIST_EVENTS, &cal_args).expect("call");
    let tainted_cal = TaintedContext::new(cal_call.clone(), DomainTag::Calendar, TrustTaint::TrustedUser);
    let McpInvokeOutcome::Completed { output: cal_out } =
        mcp.invoke(tainted_cal, gate).await.expect("invoke cal")
    else {
        panic!("ReadOnly calendar__list_events must complete without approval");
    };
    assert_eq!(cal_out.trust(), TrustTaint::UntrustedExternal);
    assert!(cal_out.domains().contains(&DomainTag::Calendar));
    assert!(
        cal_out.is_force_local_only(),
        "calendar__list_events output must be force_local_only even under OpenDefault"
    );
    let cal_text = cal_out.as_local_ref().text();
    assert!(cal_text.contains("Dentist Checkup"), "{cal_text}");
    assert!(cal_text.contains("MLK Day"), "{cal_text}");
    assert!(!cal_text.contains("Cancelled Meeting"), "{cal_text}");
    assert!(!cal_text.contains("December Review"), "{cal_text}");

    // Seed emails including an overlapping duplicate across two connectors.
    let now = Utc::now();
    store
        .upsert_emails(&[
            make_email(
                "google:me:gmail",
                "g-1",
                "Sam <sam@example.com>",
                "Project Orion Invoice",
                "Attached is the invoice for Q1.",
                now - Duration::hours(2),
                true,
                Some("<orion-1@example.com>"),
            ),
            make_email(
                "imap:me",
                "imap-1",
                "Sam <sam@example.com>",
                "Project Orion Invoice",
                "Attached is the invoice for Q1.",
                now - Duration::hours(2),
                true,
                Some("<orion-1@example.com>"),
            ),
            make_email(
                "google:me:gmail",
                "g-2",
                "News <news@example.com>",
                "Weekly Digest",
                "Read digest.",
                now - Duration::hours(5),
                false,
                Some("<news-2@example.com>"),
            ),
        ])
        .await
        .expect("seed emails");

    let email_args = json!({
        "query": "Orion",
        "from": "sam@example.com",
        "unread_only": true
    })
    .as_object()
    .unwrap()
    .clone();
    let email_call = McpToolCall::new(EMAIL_SERVER_ID, SEARCH_MESSAGES, &email_args).expect("call");
    let tainted_email = TaintedContext::new(email_call.clone(), DomainTag::Email, TrustTaint::TrustedUser);
    let McpInvokeOutcome::Completed { output: email_out } =
        mcp.invoke(tainted_email, gate).await.expect("invoke email")
    else {
        panic!("ReadOnly email__search_messages must complete without approval");
    };
    assert_eq!(email_out.trust(), TrustTaint::UntrustedExternal);
    assert!(email_out.domains().contains(&DomainTag::Email));
    assert!(
        email_out.is_force_local_only(),
        "email__search_messages output must be force_local_only even under OpenDefault"
    );
    let structured = email_out
        .as_local_ref()
        .structured_content
        .as_ref()
        .expect("structured");
    assert_eq!(
        structured["messages"].as_array().unwrap().len(),
        1,
        "overlapping connector duplicate must be deduplicated"
    );
    assert_eq!(structured["messages"][0]["subject"], "Project Orion Invoice");

    // Verify `tools::follow_up` redacts `query` and `from` PII from stored breadcrumbs and
    // propagates `force_local_only = true` + `UntrustedExternal`!
    let base_req = RouteRequest::new(
        Uuid::new_v4(),
        "check sam's invoice",
        BTreeSet::from([DomainTag::Email]),
        TrustTaint::TrustedUser,
    );
    let cal_args_with_query = json!({
        "from": "2027-01-01",
        "to": "2027-01-31",
        "query": "SECRET_THERAPIST_NAME"
    })
    .as_object()
    .unwrap()
    .clone();
    let cal_call_q =
        McpToolCall::new(CALENDAR_SERVER_ID, LIST_EVENTS, &cal_args_with_query).expect("call");
    let follow = tools::follow_up(
        &mcp,
        &base_req,
        now,
        vec![(cal_call_q, cal_out), (email_call, email_out)],
    );
    assert!(follow.force_local_only);
    assert_eq!(follow.input_trust, TrustTaint::UntrustedExternal);
    assert!(follow.input_domains.contains(&DomainTag::Calendar));
    assert!(follow.input_domains.contains(&DomainTag::Email));
    let crumbs = follow.action_breadcrumbs.join("\n");
    assert!(!crumbs.contains("SECRET_THERAPIST_NAME"), "calendar query leaked: {crumbs}");
    assert!(!crumbs.contains("Orion"), "email query leaked: {crumbs}");
    assert!(!crumbs.contains("sam@example.com"), "email from leaked: {crumbs}");
    assert!(crumbs.contains("2027-01-01"), "safe ISO date kept: {crumbs}");

    // Review SF1: extreme chrono boundary dates / 5-digit years MUST return clean `is_error`
    // tool outputs (never panic!) while still carrying `force_local_only` + `UntrustedExternal`.
    for bad_cal in [
        json!({ "from": "+262142-01-01" }),
        json!({ "to": "9999-12-31" }),
        json!({ "from": "2027-01-01", "to": "+262142-12-31" }),
        json!({ "from": "1969-12-31" }),
    ] {
        let map = bad_cal.as_object().unwrap().clone();
        let call = McpToolCall::new(CALENDAR_SERVER_ID, LIST_EVENTS, &map).expect("call");
        let tainted = TaintedContext::new(call, DomainTag::Calendar, TrustTaint::TrustedUser);
        let McpInvokeOutcome::Completed { output } =
            mcp.invoke(tainted, gate).await.expect("invoke bad cal")
        else {
            panic!("expected completed error output");
        };
        assert!(output.as_local_ref().is_error, "expected error for {bad_cal}");
        assert!(output.is_force_local_only());
        assert_eq!(output.trust(), TrustTaint::UntrustedExternal);
    }
    for bad_mail in [
        json!({ "since": "+262142-01-01" }),
        json!({ "until": "9999-12-31" }),
    ] {
        let map = bad_mail.as_object().unwrap().clone();
        let call = McpToolCall::new(EMAIL_SERVER_ID, SEARCH_MESSAGES, &map).expect("call");
        let tainted = TaintedContext::new(call, DomainTag::Email, TrustTaint::TrustedUser);
        let McpInvokeOutcome::Completed { output } =
            mcp.invoke(tainted, gate).await.expect("invoke bad mail")
        else {
            panic!("expected completed error output");
        };
        assert!(output.as_local_ref().is_error, "expected error for {bad_mail}");
        assert!(output.is_force_local_only());
        assert_eq!(output.trust(), TrustTaint::UntrustedExternal);
    }
}

#[tokio::test]
async fn calendar_followup_offers_tool_and_never_exposes_to_cloud_and_suppresses_write_intent_cards() {
    let state = test_state().await;

    let now = Utc::now();
    state
        .store
        .upsert_calendar_events(&[make_event(
            "ev-next-month",
            "Dentist in January",
            now + Duration::days(25),
            now + Duration::days(25) + Duration::hours(1),
            false,
            None,
            CalendarEventStatus::Confirmed,
        )])
        .await
        .expect("seed event");
    state
        .store
        .upsert_emails(&[make_email(
            "google:me:gmail",
            "m-1",
            "sam@example.com",
            "Running late",
            "See you soon",
            now - Duration::hours(1),
            true,
            None,
        )])
        .await
        .expect("seed email");

    // 1. Seed a thread with an earlier Calendar turn. Under `StrictLocal` (`stays_local == true`),
    //    short follow-ups `"what about next month?"` and `"and the week after?"` offer
    //    `calendar__list_events` and pin local!
    state
        .router
        .update_policy(PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal))
        .await;
    let thread_id = fresh_thread(&state).await;
    state
        .store
        .append_message(&ChatMessage {
            id: Uuid::new_v4(),
            thread_id,
            role: ChatRole::User,
            content: "what's on my calendar this week?".to_owned(),
            domains: BTreeSet::from([DomainTag::Calendar]),
            trust: TrustTaint::TrustedUser,
            model_used: None,
            created_at: now - Duration::minutes(2),
            cards: vec![],
            pinned_local: true,
        })
        .await
        .expect("user msg");

    for followup in ["what about next month?", "and the week after?"] {
        let (req, _) = build_request(&state, &chat_body(thread_id, followup, "auto"))
            .await
            .expect("req");
        let tool_names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
        assert!(
            tool_names.contains(&"calendar__list_events"),
            "follow-up {followup:?} must offer calendar__list_events on local turn: {tool_names:?}"
        );
        assert_eq!(req.target, RouteTarget::ForceLocal);
    }

    // 2. Email read turn & SF5 noun-phrase `"email from Sam"` offer `email__search_messages`
    //    (and keep EMAIL card!) on local turns.
    for msg in ["search my emails from Sam", "email from Sam"] {
        let email_thread = fresh_thread(&state).await;
        let (email_req, _) = build_request(&state, &chat_body(email_thread, msg, "auto"))
            .await
            .expect("req");
        let email_tools: Vec<&str> = email_req.tools.iter().map(|t| t.name.as_str()).collect();
        assert!(
            email_tools.contains(&"email__search_messages"),
            "{msg:?} must offer email__search_messages: {email_tools:?}"
        );
        assert!(
            email_req
                .verified_cards
                .iter()
                .any(|c| c.domain == DomainTag::Email),
            "{msg:?} must NOT suppress EMAIL card"
        );
        assert_eq!(email_req.target, RouteTarget::ForceLocal);
    }

    // 3. Review B4: under `BalancedAsk` (`AskBeforeCloud`) and `OpenDefault` (`CloudAllowed`)
    //    with a cloud configured, `Auto` turns MUST NOT be hijacked to `ForceLocal` by
    //    `email__search_messages` / `calendar__list_events` (so `BalancedAsk` still emits
    //    `event: consent_required` and `OpenDefault` still routes to cloud unless `ForceLocal`
    //    or `stays_local`).
    for preset in [PrivacyPreset::BalancedAsk, PrivacyPreset::OpenDefault] {
        state
            .router
            .update_policy(PrivacyPolicy::from_preset(preset))
            .await;
        let t = fresh_thread(&state).await;
        let (req, _) = build_request(&state, &chat_body(t, "whats my latest email?", "auto"))
            .await
            .expect("req");
        assert_eq!(
            req.target,
            RouteTarget::Auto,
            "{preset:?} Auto turn must not be hijacked to ForceLocal"
        );
        assert!(
            req.tools
                .iter()
                .all(|t| t.name != "email__search_messages" && t.name != "calendar__list_events"),
            "{preset:?} Auto turn must not carry local-only query tools to cloud: {:?}",
            req.tools
        );
        // Explicit `ForceLocal` under the same preset DOES offer `email__search_messages`.
        let (local_req, _) =
            build_request(&state, &chat_body(t, "whats my latest email?", "force_local"))
                .await
                .expect("local req");
        assert!(
            local_req.tools.iter().any(|t| t.name == "email__search_messages"),
            "{preset:?} ForceLocal turn must offer email__search_messages"
        );
    }

    // 4. `ForceCloud` NEVER offers `calendar__list_events` or `email__search_messages`.
    let (cloud_cal, _) = build_request(
        &state,
        &chat_body(thread_id, "what about next month?", "force_cloud"),
    )
    .await
    .expect("req");
    assert!(
        cloud_cal
            .tools
            .iter()
            .all(|t| t.name != "calendar__list_events" && t.name != "email__search_messages"),
        "{:?}",
        cloud_cal.tools
    );

    // 5. Purely `Public` turn on `Auto` NEVER gets calendar/email tools and stays `Auto`.
    let pub_thread = fresh_thread(&state).await;
    let (pub_req, _) = build_request(
        &state,
        &chat_body(pub_thread, "Compare Postgres vs SQLite", "auto"),
    )
    .await
    .expect("req");
    assert!(
        pub_req
            .tools
            .iter()
            .all(|t| t.name != "calendar__list_events" && t.name != "email__search_messages"),
        "{:?}",
        pub_req.tools
    );
    assert_eq!(pub_req.target, RouteTarget::Auto);

    // 6. Write-intent card suppression through `build_request`:
    //    "send an email to Sam saying I'm running late" -> NO EMAIL card, STILL Email-tainted,
    //    and under `StrictLocal` (where Email is `LocalOnly`) stays local (never cloud)!
    state
        .router
        .update_policy(PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal))
        .await;
    let write_thread = fresh_thread(&state).await;
    let (write_req, _) = build_request(
        &state,
        &chat_body(
            write_thread,
            "send an email to Sam saying I'm running late",
            "auto",
        ),
    )
    .await
    .expect("req");
    assert!(
        write_req.verified_cards.is_empty(),
        "inbox EMAIL card must be suppressed for send-email write intent: {:?}",
        write_req.verified_cards
    );
    assert!(
        write_req.input_domains.contains(&DomainTag::Email),
        "privacy taint MUST remain Email: {:?}",
        write_req.input_domains
    );
    assert!(
        crate::chat::turn_stays_local(
            &PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal),
            &write_req,
            false,
        ),
        "write-intent email turn MUST stay local when Email is LocalOnly"
    );
    assert!(
        write_req
            .tools
            .iter()
            .all(|t| t.name != "email__search_messages"),
        "email__search_messages should not distract write-intent turn"
    );

    // 6. Recurring reminder creation through `build_request`:
    //    "Remind me every weekday at 7:30am to check my calendar" -> NO CALENDAR/TASKS card,
    //    STILL Calendar + Tasks tainted, and offers `schedules__create_schedule` on local turns!
    let rem_thread = fresh_thread(&state).await;
    let (rem_req, _) = build_request(
        &state,
        &chat_body(
            rem_thread,
            "Remind me every weekday at 7:30am to check my calendar",
            "force_local",
        ),
    )
    .await
    .expect("req");
    assert!(
        rem_req.verified_cards.is_empty(),
        "CALENDAR/TASKS cards must be suppressed for recurring reminder creation: {:?}",
        rem_req.verified_cards
    );
    assert!(rem_req.input_domains.contains(&DomainTag::Calendar));
    assert!(rem_req.input_domains.contains(&DomainTag::Tasks));
    let rem_tools: Vec<&str> = rem_req.tools.iter().map(|t| t.name.as_str()).collect();
    assert!(
        rem_tools.contains(&"schedules__create_schedule"),
        "expected schedules__create_schedule: {rem_tools:?}"
    );
    assert!(
        !rem_tools.contains(&"calendar__list_events"),
        "calendar__list_events should not distract schedule creation: {rem_tools:?}"
    );
}

#[tokio::test]
async fn connector_disconnect_routes_erase_encrypted_emails_and_calendar_events() {
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use core_store::{
        CalendarEventFilter, EmailFilter, RawCaptureFilter, RawCaptureStore, SecretVaultStore,
    };
    use core_types::RawCapture;
    use tower::ServiceExt;

    let state = test_state().await;
    let now = Utc::now();

    // Seed matching legacy `raw_captures` too to verify disconnect erases them AND restart
    // backfill never resurrects disconnected rows (B2a).
    state
        .store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "imap:workmail".to_owned(),
            content: "Subject: Status\nFrom: boss@work.example\n\nHi".to_owned(),
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(json!({ "subject": "Status", "from": "boss@work.example", "received_at": now.to_rfc3339() }).to_string()),
            captured_at: now,
            expires_at: now + Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("imap raw capture");
    state
        .store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "caldav:workcal".to_owned(),
            content: "Work Cal".to_owned(),
            domain: DomainTag::Calendar,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(json!({ "calendar_id": "primary", "event_id": "ev-workcal", "summary": "Work Cal", "start_utc": (now + Duration::hours(3)).to_rfc3339(), "end_utc": (now + Duration::hours(4)).to_rfc3339() }).to_string()),
            captured_at: now,
            expires_at: now + Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("caldav raw capture");

    // Seed stored vault secrets + first-class rows for Google, IMAP, and CalDAV connectors.
    state
        .store
        .put_secret(
            &crate::connectors::connector_vault_key(crate::connectors::ConnectorKind::Imap, "workmail"),
            br#"{"preset":"custom"}"#,
        )
        .await
        .expect("imap secret");
    state
        .store
        .put_secret(
            &crate::connectors::connector_vault_key(crate::connectors::ConnectorKind::Caldav, "workcal"),
            br#"{"preset":"custom"}"#,
        )
        .await
        .expect("caldav secret");
    state
        .store
        .upsert_emails(&[
            make_email(
                "imap:workmail",
                "m-imap",
                "boss@work.example",
                "Status",
                "Hi",
                now,
                false,
                None,
            ),
            make_email(
                "google:personal:gmail",
                "m-gmail",
                "friend@example.com",
                "Lunch",
                "Noon",
                now,
                false,
                None,
            ),
        ])
        .await
        .expect("seed emails");
    state
        .store
        .upsert_calendar_events(&[
            make_event(
                "ev-caldav",
                "CalDAV Meeting",
                now + Duration::hours(1),
                now + Duration::hours(2),
                false,
                None,
                CalendarEventStatus::Confirmed,
            ),
            CalendarEventRecord {
                source: "caldav:workcal".to_owned(),
                external_id: "ev-workcal".to_owned(),
                ..make_event(
                    "ev-workcal",
                    "Work Cal",
                    now + Duration::hours(3),
                    now + Duration::hours(4),
                    false,
                    None,
                    CalendarEventStatus::Confirmed,
                )
            },
        ])
        .await
        .expect("seed events");

    let app = crate::app(state.clone());
    let req_del = |path: &str| {
        Request::builder()
            .method(Method::DELETE)
            .uri(path)
            .header("host", "127.0.0.1:8420")
            .header("authorization", "Bearer 0123456789abcdef0123456789abcdef")
            .body(Body::empty())
            .expect("req")
    };

    let res = app
        .clone()
        .oneshot(req_del("/api/v1/connectors/imap/workmail"))
        .await
        .expect("imap delete");
    assert_eq!(res.status(), StatusCode::OK);
    let emails_after = state.store.list_emails(&EmailFilter::default()).await.expect("emails");
    assert_eq!(emails_after.len(), 1);
    assert_eq!(emails_after[0].source, "google:personal:gmail");

    let res = app
        .clone()
        .oneshot(req_del("/api/v1/connectors/caldav/workcal"))
        .await
        .expect("caldav delete");
    assert_eq!(res.status(), StatusCode::OK);
    let events_after = state
        .store
        .list_calendar_events(&CalendarEventFilter::default())
        .await
        .expect("events");
    assert_eq!(events_after.len(), 1);
    assert_eq!(events_after[0].source, "google:me:calendar");

    // Verify matching `raw_captures` were erased and restart backfill resurrects 0 rows (B2a).
    let raw_imap = state
        .store
        .list_raw_captures(&RawCaptureFilter {
            source: Some("imap:workmail".to_owned()),
            ..RawCaptureFilter::default()
        })
        .await
        .expect("raw imap");
    assert!(raw_imap.is_empty(), "disconnect must erase imap raw_captures");
    let raw_caldav = state
        .store
        .list_raw_captures(&RawCaptureFilter {
            source: Some("caldav:workcal".to_owned()),
            ..RawCaptureFilter::default()
        })
        .await
        .expect("raw caldav");
    assert!(raw_caldav.is_empty(), "disconnect must erase caldav raw_captures");

    state
        .store
        .backfill_email_and_calendar_from_raw_captures()
        .await
        .expect("restart backfill");
    assert_eq!(
        state.store.list_emails(&EmailFilter::default()).await.expect("emails").len(),
        1,
        "restart backfill must not resurrect disconnected imap emails"
    );
    assert_eq!(
        state
            .store
            .list_calendar_events(&CalendarEventFilter::default())
            .await
            .expect("events")
            .len(),
        1,
        "restart backfill must not resurrect disconnected caldav events"
    );
}
