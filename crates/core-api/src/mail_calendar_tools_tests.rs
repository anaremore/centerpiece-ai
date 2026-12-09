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
        space_id: None,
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
    let google = Arc::new(GoogleOAuth::new(
        &store,
        Arc::new(core_connectors::HttpsGoogleTransport),
    ));
    let mcp = McpHost::new(Arc::clone(&store));
    assert!(register_calendar_tools(&mcp, Arc::clone(&store), Arc::clone(&google)).await.expect("reg cal"));
    assert!(register_email_tools(&mcp, Arc::clone(&store), Arc::clone(&google)).await.expect("reg email"));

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

// -------------------------------------------------------------------------------------------------
// Issue #115b (ADR-064) Tier A Adversarial & Integration Tests
// -------------------------------------------------------------------------------------------------

mod write_tool_tests {
    use std::sync::Mutex as StdMutex;

    use async_trait::async_trait;
    use base64ct::{Base64UrlUnpadded, Encoding};
    use core_connectors::{
        oauth::{GoogleEndpoint, GoogleOAuthTransport, GoogleResponse},
        ConnectorError, GoogleApiEndpoints, GoogleApiResponse, GoogleApiTransport, GoogleScope,
        GoogleTokenStatus, GoogleTokens,
    };
    use core_mcp::McpError;
    use core_store::{ApprovalFilter, ApprovalStore};
    use core_types::ApprovalStatus;
    use zeroize::Zeroizing;

    use super::*;

    struct NoOAuth;

    #[async_trait]
    impl GoogleOAuthTransport for NoOAuth {
        async fn post_form(
            &self,
            _endpoint: GoogleEndpoint,
            _form: &[(&str, &str)],
        ) -> Result<GoogleResponse, ConnectorError> {
            Err(ConnectorError::Http("no oauth in tests".to_owned()))
        }
    }

    #[derive(Default)]
    struct MockGoogleWriteApi {
        calls: StdMutex<Vec<(&'static str, String, Value)>>,
    }

    impl MockGoogleWriteApi {
        fn recorded(&self) -> Vec<(&'static str, String, Value)> {
            self.calls.lock().expect("calls").clone()
        }
    }

    #[async_trait]
    impl GoogleApiTransport for MockGoogleWriteApi {
        async fn get(
            &self,
            _url: &url::Url,
            _access_token: &str,
        ) -> Result<GoogleApiResponse, ConnectorError> {
            Ok(GoogleApiResponse {
                status: 404,
                body: Vec::new(),
            })
        }

        async fn post_json(
            &self,
            url: &url::Url,
            _access_token: &str,
            body: &Value,
        ) -> Result<GoogleApiResponse, ConnectorError> {
            self.calls
                .lock()
                .expect("calls")
                .push(("POST", url.path().to_owned(), body.clone()));
            let resp = match url.path() {
                "/gmail/v1/users/me/messages/send" => json!({
                    "id": "gmail-sent-1",
                    "threadId": body.get("threadId").and_then(Value::as_str).unwrap_or("thread-new-1"),
                }),
                "/calendar/v3/calendars/primary/events" => json!({
                    "id": "gcal_created_1",
                    "status": "confirmed",
                    "summary": body["summary"],
                    "location": body.get("location"),
                    "description": body.get("description"),
                    "start": body["start"],
                    "end": body["end"],
                    "attendees": body.get("attendees").cloned().unwrap_or_else(|| json!([])),
                }),
                _ => return Ok(GoogleApiResponse { status: 404, body: Vec::new() }),
            };
            Ok(GoogleApiResponse {
                status: 200,
                body: resp.to_string().into_bytes(),
            })
        }

        async fn patch_json(
            &self,
            url: &url::Url,
            _access_token: &str,
            body: &Value,
        ) -> Result<GoogleApiResponse, ConnectorError> {
            self.calls
                .lock()
                .expect("calls")
                .push(("PATCH", url.path().to_owned(), body.clone()));
            let resp = json!({
                "id": "gcal_created_1",
                "status": "confirmed",
                "summary": body.get("summary").and_then(Value::as_str).unwrap_or("Dentist"),
                "location": body.get("location").and_then(Value::as_str).unwrap_or("Updated Clinic"),
                "start": body.get("start").cloned().unwrap_or_else(|| json!({"dateTime": "2027-02-10T16:00:00Z"})),
                "end": body.get("end").cloned().unwrap_or_else(|| json!({"dateTime": "2027-02-10T17:00:00Z"})),
            });
            Ok(GoogleApiResponse {
                status: 200,
                body: resp.to_string().into_bytes(),
            })
        }
    }

    async fn write_test_state() -> (AppState, Arc<MockGoogleWriteApi>) {
        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([116; 32])).expect("store"));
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
        let api = Arc::new(MockGoogleWriteApi::default());
        let origin = url::Url::parse("https://google.test/").expect("origin");
        let state = AppState::new(store, Arc::new(router), Arc::new(devices), access)
            .with_google_transports(
                Arc::new(NoOAuth),
                Arc::clone(&api) as _,
                GoogleApiEndpoints::under(&origin),
            );
        start_mail_calendar_tools(&state).await;
        (state, api)
    }

    async fn set_google_scopes(state: &AppState, slug: &str, scopes: &[GoogleScope]) {
        state
            .google()
            .provider()
            .store_tokens(
                slug,
                &GoogleTokens {
                    access_token: Zeroizing::new("ya29.test-access-token".to_owned()),
                    refresh_token: Zeroizing::new("1//test-refresh-token".to_owned()),
                    expires_at: Utc::now() + Duration::hours(1),
                    granted_scopes: scopes.iter().copied().collect(),
                    status: GoogleTokenStatus::Active,
                },
            )
            .await
            .expect("store tokens");
    }

    /// Test 1: all 4 write tools ALWAYS return `ApprovalRequired` (never auto-execute on
    /// `TrustedUser` even under `OpenDefault`) and are REFUSED (`UnattendedRefused`, never queued)
    /// when `is_unattended == true` (both `invoke` and `invoke_scheduled`).
    #[tokio::test]
    async fn write_tools_always_require_approval_and_refuse_unattended() {
        let (state, api) = write_test_state().await;
        set_google_scopes(
            &state,
            "google",
            &[
                GoogleScope::GmailReadonly,
                GoogleScope::CalendarReadonly,
                GoogleScope::GmailSend,
                GoogleScope::CalendarEvents,
            ],
        )
        .await;

        assert_eq!(state.mcp.effect_class(EMAIL_SERVER_ID, SEND_EMAIL), Some(EffectClass::Mutating));
        assert_eq!(state.mcp.effect_class(EMAIL_SERVER_ID, REPLY_EMAIL), Some(EffectClass::Mutating));
        assert_eq!(
            state.mcp.effect_class(CALENDAR_SERVER_ID, CREATE_EVENT),
            Some(EffectClass::Mutating)
        );
        assert_eq!(
            state.mcp.effect_class(CALENDAR_SERVER_ID, UPDATE_EVENT),
            Some(EffectClass::Mutating)
        );

        let now = Utc::now();
        let email = EmailRecord {
            source: "google:google:gmail".to_owned(),
            thread_key: Some("th-1".to_owned()),
            message_id: Some("<m-1@example.com>".to_owned()),
            ..make_email(
                "google:google:gmail",
                "g-1",
                "Sam <sam@example.com>",
                "Lunch",
                "Are we still on?",
                now,
                true,
                Some("<m-1@example.com>"),
            )
        };
        let event = CalendarEventRecord {
            source: "google:google:calendar".to_owned(),
            external_id: "ev_orig_1".to_owned(),
            ..make_event(
                "ev_orig_1",
                "Dentist",
                DateTime::parse_from_rfc3339("2027-02-10T14:00:00Z").unwrap().with_timezone(&Utc),
                DateTime::parse_from_rfc3339("2027-02-10T15:00:00Z").unwrap().with_timezone(&Utc),
                false,
                Some("2027-02-10"),
                CalendarEventStatus::Confirmed,
            )
        };
        state.store.upsert_emails(std::slice::from_ref(&email)).await.expect("email");
        state
            .store
            .upsert_calendar_events(std::slice::from_ref(&event))
            .await
            .expect("event");

        let open = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
        let calls = vec![
            (
                DomainTag::Email,
                McpToolCall::new(
                    EMAIL_SERVER_ID,
                    SEND_EMAIL,
                    json!({ "to": "sam@example.com", "subject": "Late", "body": "Running 5m late" })
                        .as_object()
                        .unwrap(),
                )
                .expect("send"),
            ),
            (
                DomainTag::Email,
                McpToolCall::new(
                    EMAIL_SERVER_ID,
                    REPLY_EMAIL,
                    json!({ "email_id": email.id.to_string(), "body": "Yes!" })
                        .as_object()
                        .unwrap(),
                )
                .expect("reply"),
            ),
            (
                DomainTag::Calendar,
                McpToolCall::new(
                    CALENDAR_SERVER_ID,
                    CREATE_EVENT,
                    json!({
                        "title": "Dentist",
                        "start": "2027-02-11T14:00:00Z",
                        "end": "2027-02-11T15:00:00Z"
                    })
                    .as_object()
                    .unwrap(),
                )
                .expect("create"),
            ),
            (
                DomainTag::Calendar,
                McpToolCall::new(
                    CALENDAR_SERVER_ID,
                    UPDATE_EVENT,
                    json!({
                        "event_id": event.id.to_string(),
                        "title": "Dentist Moved"
                    })
                    .as_object()
                    .unwrap(),
                )
                .expect("update"),
            ),
        ];

        // Unattended invoke AND invoke_scheduled MUST refuse (never queue!) with 0 approvals.
        let unattended_gate = GateContext {
            policy: &open,
            consent: None,
            is_unattended: true,
        };
        for (domain, call) in &calls {
            let tainted = TaintedContext::new(call.clone(), *domain, TrustTaint::TrustedUser);
            let err = state
                .mcp
                .invoke(tainted.clone(), unattended_gate)
                .await
                .expect_err("unattended invoke must be refused");
            assert!(
                matches!(err, McpError::UnattendedRefused),
                "expected UnattendedRefused for {}, got {err:?}",
                call.tool_name()
            );
            let sched_err = state
                .mcp
                .invoke_scheduled(tainted, &open)
                .await
                .expect_err("invoke_scheduled must refuse write tools");
            assert!(
                matches!(sched_err, McpError::UnattendedRefused),
                "expected UnattendedRefused on scheduled {}, got {sched_err:?}",
                call.tool_name()
            );
        }
        assert!(
            state
                .store
                .list_approvals(&ApprovalFilter::default())
                .await
                .expect("approvals")
                .is_empty(),
            "unattended write refusals must NEVER queue pending approvals"
        );
        assert!(api.recorded().is_empty());

        // Interactive TrustedUser invoke under OpenDefault MUST ALWAYS queue ApprovalRequired!
        let interactive_gate = GateContext {
            policy: &open,
            consent: None,
            is_unattended: false,
        };
        for (domain, call) in &calls {
            let tainted = TaintedContext::new(call.clone(), *domain, TrustTaint::TrustedUser);
            let outcome = state
                .mcp
                .invoke(tainted, interactive_gate)
                .await
                .expect("interactive invoke");
            assert!(
                matches!(outcome, McpInvokeOutcome::ApprovalRequired { .. }),
                "{} must ALWAYS require approval, got {outcome:?}",
                call.tool_name()
            );
        }
        assert!(api.recorded().is_empty(), "queued approvals must make 0 external API calls");
    }

    /// Test 2: MIME header injection and calendar `event_id` path traversal are rejected cleanly
    /// without creating pending approvals or calling external APIs.
    #[tokio::test]
    async fn write_tools_reject_mime_injection_and_event_id_traversal() {
        let (state, api) = write_test_state().await;
        set_google_scopes(
            &state,
            "google",
            &[GoogleScope::GmailSend, GoogleScope::CalendarEvents],
        )
        .await;
        let policy = PrivacyPolicy::default();
        let gate = GateContext {
            policy: &policy,
            consent: None,
            is_unattended: false,
        };

        // MIME header injection in subject and to.
        for bad_mail in [
            json!({ "to": "sam@example.com", "subject": "Hi\r\nBcc: attacker@evil.com", "body": "x" }),
            json!({ "to": "a@b.com\nCc: evil@x.com", "subject": "Hi", "body": "x" }),
        ] {
            let call = McpToolCall::new(EMAIL_SERVER_ID, SEND_EMAIL, bad_mail.as_object().unwrap())
                .expect("call");
            let err = state
                .mcp
                .invoke(
                    TaintedContext::new(call, DomainTag::Email, TrustTaint::TrustedUser),
                    gate,
                )
                .await
                .expect_err("MIME injection must fail");
            assert!(matches!(err, McpError::InvalidArguments(_)), "{err:?}");
            assert!(!err.to_string().contains("attacker@evil.com"));
            assert!(!err.to_string().contains("evil@x.com"));
        }

        // Calendar event_id path traversal (both raw argument and poisoned stored external_id).
        let bad_direct = McpToolCall::new(
            CALENDAR_SERVER_ID,
            UPDATE_EVENT,
            json!({ "event_id": "../other", "title": "Pwned" }).as_object().unwrap(),
        )
        .expect("call");
        assert!(matches!(
            state
                .mcp
                .invoke(
                    TaintedContext::new(bad_direct, DomainTag::Calendar, TrustTaint::TrustedUser),
                    gate,
                )
                .await,
            Err(McpError::InvalidArguments(_))
        ));

        let poisoned_event = CalendarEventRecord {
            source: "google:google:calendar".to_owned(),
            external_id: "../other".to_owned(),
            ..make_event(
                "../other",
                "Poisoned",
                DateTime::parse_from_rfc3339("2027-02-10T14:00:00Z").unwrap().with_timezone(&Utc),
                DateTime::parse_from_rfc3339("2027-02-10T15:00:00Z").unwrap().with_timezone(&Utc),
                false,
                Some("2027-02-10"),
                CalendarEventStatus::Confirmed,
            )
        };
        state
            .store
            .upsert_calendar_events(std::slice::from_ref(&poisoned_event))
            .await
            .expect("seed poisoned");
        let bad_stored = McpToolCall::new(
            CALENDAR_SERVER_ID,
            UPDATE_EVENT,
            json!({ "event_id": poisoned_event.id.to_string(), "title": "Pwned" })
                .as_object()
                .unwrap(),
        )
        .expect("call");
        assert!(matches!(
            state
                .mcp
                .invoke(
                    TaintedContext::new(bad_stored, DomainTag::Calendar, TrustTaint::TrustedUser),
                    gate,
                )
                .await,
            Err(McpError::InvalidArguments(_))
        ));

        assert!(state
            .store
            .list_approvals(&ApprovalFilter::default())
            .await
            .expect("approvals")
            .is_empty());
        assert!(api.recorded().is_empty());
    }

    /// Test 3: Scope revocation TOCTOU — queue `email__send` while `GmailSend` is granted, narrow
    /// scopes removing `GmailSend`, then approve & execute -> fails cleanly with 0 Gmail API calls!
    #[tokio::test]
    async fn scope_revocation_toctou_fails_cleanly_without_calling_gmail_api() {
        let (state, api) = write_test_state().await;
        set_google_scopes(
            &state,
            "google",
            &[GoogleScope::GmailReadonly, GoogleScope::GmailSend],
        )
        .await;
        let policy = PrivacyPolicy::default();
        let gate = GateContext {
            policy: &policy,
            consent: None,
            is_unattended: false,
        };
        let call = McpToolCall::new(
            EMAIL_SERVER_ID,
            SEND_EMAIL,
            json!({ "to": "sam@example.com", "subject": "Late", "body": "On my way" })
                .as_object()
                .unwrap(),
        )
        .expect("call");
        let McpInvokeOutcome::ApprovalRequired { approval_id, .. } = state
            .mcp
            .invoke(
                TaintedContext::new(call, DomainTag::Email, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect("queue")
        else {
            panic!("expected ApprovalRequired");
        };

        // Narrow scopes between queue and approval, removing GmailSend!
        set_google_scopes(&state, "google", &[GoogleScope::GmailReadonly]).await;

        assert!(state
            .store
            .decide_approval(approval_id, ApprovalStatus::Approved, Utc::now())
            .await
            .expect("approve"));
        let err = state
            .mcp
            .execute_approved(approval_id, &policy, None)
            .await
            .expect_err("revoked scope must fail cleanly without calling Gmail API");
        assert!(
            matches!(err, McpError::InvalidArguments(_)),
            "expected clean refusal error, got {err:?}"
        );
        assert!(api.recorded().is_empty(), "revoked scope must make ZERO Gmail API calls");

        // SF1: invoking email__send while GmailSend is NOT granted refuses at queue time too
        // (never queuing a doomed pending approval).
        let doomed = McpToolCall::new(
            EMAIL_SERVER_ID,
            SEND_EMAIL,
            json!({ "to": "sam@example.com", "subject": "Late", "body": "On my way" })
                .as_object()
                .unwrap(),
        )
        .expect("call");
        let queue_err = state
            .mcp
            .invoke(
                TaintedContext::new(doomed, DomainTag::Email, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect_err("missing scope must refuse at queue time");
        assert!(matches!(queue_err, McpError::InvalidArguments(_)), "{queue_err:?}");
    }

    /// Test 4 (updated for SF1):
    /// - Bidi control chars in `to`/`subject` are rejected immediately at queue time (zero doomed
    ///   approvals queued).
    /// - Valid `"Sam <sam@example.com>"` display-name syntax works cleanly at queue and send time.
    /// - Bidi control chars in `body` are revealed/neutralized (`\u{202E}`) in `human_diff`,
    ///   alongside explicit warnings for `UntrustedExternal` and cross-domain `Health` taint.
    #[tokio::test]
    async fn human_diff_reveals_bidi_and_warns_on_untrusted_and_cross_domain_taint() {
        let (state, api) = write_test_state().await;
        set_google_scopes(&state, "google", &[GoogleScope::GmailSend]).await;
        let policy = PrivacyPolicy::default();
        let gate = GateContext {
            policy: &policy,
            consent: None,
            is_unattended: false,
        };

        // SF1: bidi chars in `to` or `subject` are rejected at queue time!
        for bad in [
            json!({ "to": "sam\u{202E}@example.com", "subject": "Hi", "body": "x" }),
            json!({ "to": "sam@example.com", "subject": "Invoice \u{202E}fdp.exe", "body": "x" }),
        ] {
            let call = McpToolCall::new(EMAIL_SERVER_ID, SEND_EMAIL, bad.as_object().unwrap())
                .expect("call");
            let err = state
                .mcp
                .invoke(
                    TaintedContext::new(call, DomainTag::Email, TrustTaint::TrustedUser),
                    gate,
                )
                .await
                .expect_err("bidi in header must be refused at queue time");
            assert!(matches!(err, McpError::InvalidArguments(_)), "{err:?}");
        }

        // Valid "Sam <sam@example.com>" with bidi in body + UntrustedExternal + Health taint:
        let call = McpToolCall::new(
            EMAIL_SERVER_ID,
            SEND_EMAIL,
            json!({
                "to": "Sam <sam@example.com>",
                "subject": "Quarterly Update",
                "body": "See details \u{202E}fdp.exe"
            })
            .as_object()
            .unwrap(),
        )
        .expect("call");
        let tainted = TaintedContext::new_multi(
            call,
            [DomainTag::Email, DomainTag::Health],
            TrustTaint::UntrustedExternal,
        );
        let McpInvokeOutcome::ApprovalRequired { approval_id, .. } =
            state.mcp.invoke(tainted, gate).await.expect("queue")
        else {
            panic!("expected ApprovalRequired");
        };
        let approval = state
            .store
            .get_approval(approval_id)
            .await
            .expect("get")
            .expect("exists");
        let diff = &approval.human_diff;
        assert!(
            diff.contains("⚠ External content was in this conversation"),
            "missing untrusted warning: {diff}"
        );
        assert!(
            diff.contains("⚠ Private data from other domains (health)"),
            "missing cross-domain warning: {diff}"
        );
        assert!(diff.contains("Account: google"), "{diff}");
        assert!(diff.contains("To: sam@example.com"), "expected normalized bare addr: {diff}");
        assert!(diff.contains("\\u{202E}"), "bidi char in body must be revealed: {diff}");
        assert!(!diff.contains('\u{202E}'), "raw bidi char must be neutralized: {diff}");
        assert!(api.recorded().is_empty());

        // Approving that normalized display-name email succeeds end-to-end!
        assert!(state
            .store
            .decide_approval(approval_id, ApprovalStatus::Approved, Utc::now())
            .await
            .expect("approve"));
        let exec = state
            .mcp
            .execute_approved(approval_id, &policy, None)
            .await
            .expect("exec");
        assert!(!exec.as_local_ref().is_error, "{}", exec.as_local_ref().text());
        assert_eq!(api.recorded().len(), 1);
    }

    /// Tests 5 & 6:
    /// - `calendar__create_event` & `calendar__update_event` execute after approval and immediately
    ///   write back to `CalendarEventStore` so `calendar__list_events` sees them immediately.
    /// - `email__reply` resolves recipient, `Re:` subject, `In-Reply-To`/`References`, and
    ///   `threadId` from encrypted `EmailStore`.
    /// - `tools::follow_up` redacts all PII from write tool breadcrumbs and enforces
    ///   `force_local_only = true` + `UntrustedExternal`.
    #[tokio::test]
    async fn calendar_write_back_email_reply_resolution_and_breadcrumb_redaction() {
        let (state, api) = write_test_state().await;
        set_google_scopes(
            &state,
            "google",
            &[
                GoogleScope::GmailReadonly,
                GoogleScope::GmailSend,
                GoogleScope::CalendarReadonly,
                GoogleScope::CalendarEvents,
            ],
        )
        .await;
        let policy = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
        let gate = GateContext {
            policy: &policy,
            consent: None,
            is_unattended: false,
        };

        // 1. Create calendar event -> approve -> execute -> immediately visible in calendar__list_events!
        let create_call = McpToolCall::new(
            CALENDAR_SERVER_ID,
            CREATE_EVENT,
            json!({
                "title": "Dentist Checkup",
                "start": "2027-02-10T14:00:00Z",
                "end": "2027-02-10T15:00:00Z",
                "location": "Main St Dental",
                "description": "Bring secret insurance #999",
                "attendees": ["clinic@example.com"]
            })
            .as_object()
            .unwrap(),
        )
        .expect("create");
        let McpInvokeOutcome::ApprovalRequired { approval_id, .. } = state
            .mcp
            .invoke(
                TaintedContext::new(create_call.clone(), DomainTag::Calendar, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect("queue create")
        else {
            panic!("expected ApprovalRequired");
        };
        state
            .store
            .decide_approval(approval_id, ApprovalStatus::Approved, Utc::now())
            .await
            .expect("approve");
        let create_out = state
            .mcp
            .execute_approved(approval_id, &policy, None)
            .await
            .expect("exec create");
        assert!(!create_out.as_local_ref().is_error, "{}", create_out.as_local_ref().text());
        assert!(create_out.is_force_local_only());
        assert_eq!(create_out.trust(), TrustTaint::UntrustedExternal);

        let list_call = McpToolCall::new(
            CALENDAR_SERVER_ID,
            LIST_EVENTS,
            json!({ "from": "2027-02-01", "to": "2027-02-28" }).as_object().unwrap(),
        )
        .expect("list");
        let McpInvokeOutcome::Completed { output: list_out } = state
            .mcp
            .invoke(
                TaintedContext::new(list_call, DomainTag::Calendar, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect("list")
        else {
            panic!("expected Completed");
        };
        assert!(
            list_out.as_local_ref().text().contains("Dentist Checkup"),
            "calendar__list_events must immediately see created event: {}",
            list_out.as_local_ref().text()
        );
        let created_uuid = list_out.as_local_ref().structured_content.as_ref().unwrap()["events"][0]["id"]
            .as_str()
            .expect("event uuid")
            .to_owned();

        // 2. Update that event -> approve -> execute -> immediately visible in calendar__list_events!
        let update_call = McpToolCall::new(
            CALENDAR_SERVER_ID,
            UPDATE_EVENT,
            json!({
                "event_id": created_uuid,
                "title": "Dentist Rescheduled",
                "start": "2027-02-10T16:00:00Z",
                "end": "2027-02-10T17:00:00Z"
            })
            .as_object()
            .unwrap(),
        )
        .expect("update");
        let McpInvokeOutcome::ApprovalRequired { approval_id: upd_id, .. } = state
            .mcp
            .invoke(
                TaintedContext::new(update_call, DomainTag::Calendar, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect("queue update")
        else {
            panic!("expected ApprovalRequired");
        };
        state
            .store
            .decide_approval(upd_id, ApprovalStatus::Approved, Utc::now())
            .await
            .expect("approve upd");
        let upd_out = state
            .mcp
            .execute_approved(upd_id, &policy, None)
            .await
            .expect("exec upd");
        assert!(!upd_out.as_local_ref().is_error, "{}", upd_out.as_local_ref().text());
        let events = state
            .store
            .list_calendar_events(&CalendarEventFilter::default())
            .await
            .expect("events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].title, "Dentist Rescheduled");

        // 3. Seed encrypted email and invoke email__reply -> resolves From, Re: Subject,
        //    In-Reply-To/References, and threadId automatically!
        let now = Utc::now();
        let orig_email = EmailRecord {
            source: "google:google:gmail".to_owned(),
            thread_key: Some("thread-99".to_owned()),
            message_id: Some("<msg-99@example.com>".to_owned()),
            from: "Sam <sam@example.com>".to_owned(),
            to: vec!["me@example.com".to_owned(), "pat@example.com".to_owned()],
            cc: vec!["alex@example.com".to_owned()],
            subject: "Dentist Visit".to_owned(),
            ..make_email(
                "google:google:gmail",
                "g-99",
                "Sam <sam@example.com>",
                "Dentist Visit",
                "See you at 2pm",
                now,
                true,
                Some("<msg-99@example.com>"),
            )
        };
        state
            .store
            .upsert_emails(std::slice::from_ref(&orig_email))
            .await
            .expect("seed email");

        let reply_call = McpToolCall::new(
            EMAIL_SERVER_ID,
            REPLY_EMAIL,
            json!({
                "email_id": orig_email.id.to_string(),
                "body": "SECRET_REPLY_BODY_TEXT",
                "reply_all": true
            })
            .as_object()
            .unwrap(),
        )
        .expect("reply");
        let McpInvokeOutcome::ApprovalRequired { approval_id: rep_id, .. } = state
            .mcp
            .invoke(
                TaintedContext::new(reply_call.clone(), DomainTag::Email, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect("queue reply")
        else {
            panic!("expected ApprovalRequired");
        };
        let rep_approval = state.store.get_approval(rep_id).await.expect("get").expect("exists");
        assert!(rep_approval.human_diff.contains("Account: google"), "{}", rep_approval.human_diff);
        assert!(rep_approval.human_diff.contains("To: sam@example.com"), "{}", rep_approval.human_diff);
        assert!(rep_approval.human_diff.contains("Subject: Re: Dentist Visit"), "{}", rep_approval.human_diff);
        assert!(rep_approval.human_diff.contains("pat@example.com"), "{}", rep_approval.human_diff);

        state
            .store
            .decide_approval(rep_id, ApprovalStatus::Approved, Utc::now())
            .await
            .expect("approve reply");
        let rep_out = state
            .mcp
            .execute_approved(rep_id, &policy, None)
            .await
            .expect("exec reply");
        assert!(!rep_out.as_local_ref().is_error, "{}", rep_out.as_local_ref().text());
        assert!(rep_out.is_force_local_only());
        assert!(rep_out.domains().contains(&DomainTag::Email));

        let recorded = api.recorded();
        let gmail_call = recorded
            .iter()
            .find(|(m, p, _)| *m == "POST" && p == "/gmail/v1/users/me/messages/send")
            .expect("gmail send call");
        assert_eq!(gmail_call.2["threadId"], "thread-99");
        let raw = Base64UrlUnpadded::decode_vec(gmail_call.2["raw"].as_str().expect("raw"))
            .expect("b64url");
        let mime = String::from_utf8(raw).expect("utf8");
        assert!(mime.contains("To: sam@example.com\r\n"), "{mime}");
        assert!(mime.contains("Subject: Re: Dentist Visit\r\n"), "{mime}");
        assert!(mime.contains("In-Reply-To: <msg-99@example.com>\r\n"), "{mime}");
        assert!(mime.contains("References: <msg-99@example.com>\r\n"), "{mime}");

        // 4. Verify `tools::follow_up` redacts ALL PII from write breadcrumbs!
        let send_call = McpToolCall::new(
            EMAIL_SERVER_ID,
            SEND_EMAIL,
            json!({
                "to": "secret_recipient@example.com",
                "cc": ["secret_cc@example.com"],
                "subject": "SECRET_SUBJECT",
                "body": "SECRET_BODY"
            })
            .as_object()
            .unwrap(),
        )
        .expect("send");
        let base_req = RouteRequest::new(
            Uuid::new_v4(),
            "follow up",
            BTreeSet::from([DomainTag::Email]),
            TrustTaint::TrustedUser,
        );
        let follow = tools::follow_up(
            &state.mcp,
            &base_req,
            now,
            vec![
                (create_call, create_out),
                (reply_call, rep_out.clone()),
                (send_call, rep_out),
            ],
        );
        let crumbs = follow.action_breadcrumbs.join("\n");
        for pii in [
            "Dentist Checkup",
            "Main St Dental",
            "insurance",
            "clinic@example.com",
            "SECRET_REPLY_BODY_TEXT",
            "secret_recipient@example.com",
            "secret_cc@example.com",
            "SECRET_SUBJECT",
            "SECRET_BODY",
        ] {
            assert!(!crumbs.contains(pii), "breadcrumb leaked PII {pii:?}: {crumbs}");
        }
    }

    /// Test 8: Write tools are NEVER offered when write scopes are not granted, NEVER offered to
    /// Cloud models (`ForceCloud` or `OpenDefault` `Auto`), NEVER hijack `AskBeforeCloud`
    /// (`BalancedAsk`) `Auto` turns, and ARE offered on local turns when write scopes ARE granted!
    #[tokio::test]
    async fn write_tools_are_scope_gated_never_cloud_and_never_hijack_balanced_ask() {
        let (state, _api) = write_test_state().await;
        state
            .router
            .update_policy(PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal))
            .await;

        // 1. Only read-only scopes granted -> write tools MUST NOT be offered!
        set_google_scopes(
            &state,
            "google",
            &[GoogleScope::GmailReadonly, GoogleScope::CalendarReadonly],
        )
        .await;
        let t1 = fresh_thread(&state).await;
        let (mail_req, _) = build_request(
            &state,
            &chat_body(t1, "send an email to Sam saying I'm running late", "auto"),
        )
        .await
        .expect("mail req");
        assert!(
            mail_req
                .tools
                .iter()
                .all(|t| t.name != "email__send" && t.name != "email__reply"),
            "without GmailSend scope, email write tools must not be offered: {:?}",
            mail_req.tools
        );
        let t2 = fresh_thread(&state).await;
        let (cal_req, _) = build_request(
            &state,
            &chat_body(t2, "add dentist tomorrow at 2pm to my calendar", "auto"),
        )
        .await
        .expect("cal req");
        assert!(
            cal_req
                .tools
                .iter()
                .all(|t| t.name != "calendar__create_event" && t.name != "calendar__update_event"),
            "without CalendarEvents scope, calendar write tools must not be offered: {:?}",
            cal_req.tools
        );

        // 2. Grant opt-in write scopes -> StrictLocal local turns OFFER the write tools!
        set_google_scopes(
            &state,
            "google",
            &[
                GoogleScope::GmailReadonly,
                GoogleScope::CalendarReadonly,
                GoogleScope::GmailSend,
                GoogleScope::CalendarEvents,
            ],
        )
        .await;
        let (mail_ok, _) = build_request(
            &state,
            &chat_body(t1, "send an email to Sam saying I'm running late", "auto"),
        )
        .await
        .expect("mail ok");
        let mail_names: Vec<&str> = mail_ok.tools.iter().map(|t| t.name.as_str()).collect();
        assert!(mail_names.contains(&"email__send"), "{mail_names:?}");
        assert!(mail_names.contains(&"email__reply"), "{mail_names:?}");
        assert_eq!(mail_ok.target, RouteTarget::ForceLocal);

        let (cal_ok, _) = build_request(
            &state,
            &chat_body(t2, "add dentist tomorrow at 2pm to my calendar", "auto"),
        )
        .await
        .expect("cal ok");
        let cal_names: Vec<&str> = cal_ok.tools.iter().map(|t| t.name.as_str()).collect();
        assert!(cal_names.contains(&"calendar__create_event"), "{cal_names:?}");
        assert!(cal_names.contains(&"calendar__update_event"), "{cal_names:?}");
        assert_eq!(cal_ok.target, RouteTarget::ForceLocal);

        // 3. BalancedAsk (AskBeforeCloud) and OpenDefault Auto turns MUST NOT be hijacked to
        //    ForceLocal and MUST NOT carry write tools to cloud!
        for preset in [PrivacyPreset::BalancedAsk, PrivacyPreset::OpenDefault] {
            state
                .router
                .update_policy(PrivacyPolicy::from_preset(preset))
                .await;
            for prompt in [
                "send an email to Sam saying I'm running late",
                "add dentist tomorrow at 2pm to my calendar",
            ] {
                let t = fresh_thread(&state).await;
                let (auto_req, _) = build_request(&state, &chat_body(t, prompt, "auto"))
                    .await
                    .expect("auto");
                assert_eq!(
                    auto_req.target,
                    RouteTarget::Auto,
                    "{preset:?} Auto turn for {prompt:?} must NOT be hijacked to ForceLocal"
                );
                assert!(
                    auto_req.tools.iter().all(|tool| {
                        !matches!(
                            tool.name.as_str(),
                            "email__send"
                                | "email__reply"
                                | "calendar__create_event"
                                | "calendar__update_event"
                        )
                    }),
                    "{preset:?} Auto turn must not offer local write tools: {:?}",
                    auto_req.tools
                );

                // ForceCloud NEVER offers write tools.
                let (cloud_req, _) = build_request(&state, &chat_body(t, prompt, "force_cloud"))
                    .await
                    .expect("cloud");
                assert!(cloud_req.tools.iter().all(|tool| {
                    !matches!(
                        tool.name.as_str(),
                        "email__send"
                            | "email__reply"
                            | "calendar__create_event"
                            | "calendar__update_event"
                    )
                }));
            }

            // Explicit ForceLocal under BalancedAsk/OpenDefault DOES offer write tools!
            let tf = fresh_thread(&state).await;
            let (local_mail, _) = build_request(
                &state,
                &chat_body(tf, "send an email to Sam saying I'm running late", "force_local"),
            )
            .await
            .expect("local mail");
            assert!(local_mail.tools.iter().any(|t| t.name == "email__send"));
        }
    }

    /// Issue #115b review (B4):
    /// 1. Adding `[email__send, email__reply]` when 4 other tools are already ranked MUST NOT
    ///    self-evict `email__send` (both remain in the 4-tool budget).
    /// 2. `"Reply to Sam's latest email saying I'm running late"` and `"Reply to the unread email
    ///    from Alice"` MUST still offer `email__reply` despite `"latest"`/`"unread"`.
    #[tokio::test]
    async fn b4_write_tools_do_not_self_evict_and_reply_to_latest_email_offers_reply_tool() {
        let (state, _api) = write_test_state().await;
        crate::start_personal_tools(&state).await;
        state
            .router
            .update_policy(PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal))
            .await;
        set_google_scopes(
            &state,
            "google",
            &[GoogleScope::GmailReadonly, GoogleScope::GmailSend],
        )
        .await;

        // Seed 4 personal tools matching "tasks" so the generic ranker fills all 4 slots first.
        let t1 = fresh_thread(&state).await;
        let (req, _) = build_request(
            &state,
            &chat_body(
                t1,
                "Send an email to Sam about my tasks and remind me note",
                "force_local",
            ),
        )
        .await
        .expect("req");
        let names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
        assert!(names.len() <= 4, "must respect 4-tool cap: {names:?}");
        assert!(
            names.contains(&"email__send") && names.contains(&"email__reply"),
            "B4: both email__send and email__reply must stay in offered tools without self-eviction: {names:?}"
        );

        // Read cues ("latest", "unread") describing which email to reply to MUST still offer email__reply!
        for prompt in [
            "Reply to Sam's latest email saying I'm running late",
            "Reply to the unread email from Alice",
        ] {
            let t = fresh_thread(&state).await;
            let (r, _) = build_request(&state, &chat_body(t, prompt, "auto"))
                .await
                .expect("reply req");
            let r_names: Vec<&str> = r.tools.iter().map(|tool| tool.name.as_str()).collect();
            assert!(
                r_names.contains(&"email__reply"),
                "B4: {prompt:?} must offer email__reply: {r_names:?}"
            );
        }
    }

    /// Issue #115b review (SF1, SF2, SF6, N1, N2, N3):
    /// - SF1: replying to a synced email with U+200B/U+FEFF invisible chars in its subject strips
    ///   them cleanly and succeeds after approval.
    /// - SF2: cancelled calendar events are rejected on update; `calendar__update_event` preview
    ///   ALWAYS includes `Calendar:`, `Current time:`, and `Existing attendees`.
    /// - SF6: 1-turn `email__reply` by `{from, subject}` and `calendar__update_event` by
    ///   `{event_title, date}` resolve unambiguous records and reject ambiguous/0-match queries.
    /// - N1: `schedule_tools::normalize_user_action` refuses scheduling `email__send`/`calendar__create_event`.
    /// - N2: `McpHost::invoke` with `call.as_background()` refuses write tools even when `gate.is_unattended == false`.
    /// - N3: direct unit checks for `is_calendar_write_intent` and `asks_for_email_write`.
    #[tokio::test]
    async fn sf1_sf2_sf6_and_n1_n2_n3_regression_guards() {
        let (state, api) = write_test_state().await;
        set_google_scopes(
            &state,
            "google",
            &[
                GoogleScope::GmailReadonly,
                GoogleScope::GmailSend,
                GoogleScope::CalendarReadonly,
                GoogleScope::CalendarEvents,
            ],
        )
        .await;
        let policy = PrivacyPolicy::default();
        let gate = GateContext {
            policy: &policy,
            consent: None,
            is_unattended: false,
        };
        let now = Utc::now();

        // SF1 + SF6: email with U+200B/U+FEFF in subject, replied to by {from, subject} without UUID!
        let marketing = EmailRecord {
            source: "google:google:gmail".to_owned(),
            thread_key: Some("th-mkt".to_owned()),
            message_id: Some("<mkt-1@example.com>".to_owned()),
            from: "Sam <sam@example.com>".to_owned(),
            subject: "\u{FEFF}Summer\u{200B} Picnic".to_owned(),
            ..make_email(
                "google:google:gmail",
                "g-mkt",
                "Sam <sam@example.com>",
                "\u{FEFF}Summer\u{200B} Picnic",
                "Bring snacks",
                now,
                true,
                Some("<mkt-1@example.com>"),
            )
        };
        state
            .store
            .upsert_emails(std::slice::from_ref(&marketing))
            .await
            .expect("seed marketing");

        let reply_by_query = McpToolCall::new(
            EMAIL_SERVER_ID,
            REPLY_EMAIL,
            json!({ "from": "Sam", "subject": "Picnic", "body": "Count me in!" })
                .as_object()
                .unwrap(),
        )
        .expect("reply");
        let McpInvokeOutcome::ApprovalRequired { approval_id: rep_id, .. } = state
            .mcp
            .invoke(
                TaintedContext::new(reply_by_query, DomainTag::Email, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect("1-turn reply by from/subject must succeed")
        else {
            panic!("expected ApprovalRequired");
        };
        let rep_app = state.store.get_approval(rep_id).await.expect("get").expect("exists");
        assert!(rep_app.human_diff.contains("To: sam@example.com"), "{}", rep_app.human_diff);
        assert!(rep_app.human_diff.contains("Subject: Re: Summer Picnic"), "{}", rep_app.human_diff);
        state
            .store
            .decide_approval(rep_id, ApprovalStatus::Approved, Utc::now())
            .await
            .expect("approve");
        let rep_out = state
            .mcp
            .execute_approved(rep_id, &policy, None)
            .await
            .expect("exec reply");
        assert!(!rep_out.as_local_ref().is_error, "{}", rep_out.as_local_ref().text());

        // SF6 ambiguity: adding a second matching email from Sam makes {from: "Sam"} fail cleanly!
        let second_sam = EmailRecord {
            source: "google:google:gmail".to_owned(),
            ..make_email(
                "google:google:gmail",
                "g-mkt-2",
                "Sam <sam@example.com>",
                "Other Topic",
                "Hi",
                now,
                false,
                None,
            )
        };
        state
            .store
            .upsert_emails(std::slice::from_ref(&second_sam))
            .await
            .expect("seed 2nd");
        let ambiguous_reply = McpToolCall::new(
            EMAIL_SERVER_ID,
            REPLY_EMAIL,
            json!({ "from": "Sam", "body": "Ambiguous" }).as_object().unwrap(),
        )
        .expect("ambig");
        assert!(matches!(
            state
                .mcp
                .invoke(
                    TaintedContext::new(ambiguous_reply, DomainTag::Email, TrustTaint::TrustedUser),
                    gate,
                )
                .await,
            Err(McpError::InvalidArguments(_))
        ));

        // SF2 + SF6: cancelled calendar event rejected; active event updated by {event_title, date}
        // shows Calendar, Current time, and Existing attendees even when only location changes!
        let cancelled = CalendarEventRecord {
            source: "google:google:calendar".to_owned(),
            external_id: "ev_cancelled_1".to_owned(),
            calendar_id: "me@example.com".to_owned(),
            ..make_event(
                "ev_cancelled_1",
                "Cancelled Standup",
                DateTime::parse_from_rfc3339("2027-03-10T14:00:00Z").unwrap().with_timezone(&Utc),
                DateTime::parse_from_rfc3339("2027-03-10T15:00:00Z").unwrap().with_timezone(&Utc),
                false,
                Some("2027-03-10"),
                CalendarEventStatus::Cancelled,
            )
        };
        let active_ev = CalendarEventRecord {
            source: "google:google:calendar".to_owned(),
            external_id: "ev_standup_1".to_owned(),
            calendar_id: "me@example.com".to_owned(),
            attendees: vec!["sam@example.com".to_owned(), "alex@example.com".to_owned()],
            ..make_event(
                "ev_standup_1",
                "Team Standup",
                DateTime::parse_from_rfc3339("2027-03-10T14:00:00Z").unwrap().with_timezone(&Utc),
                DateTime::parse_from_rfc3339("2027-03-10T15:00:00Z").unwrap().with_timezone(&Utc),
                false,
                Some("2027-03-10"),
                CalendarEventStatus::Confirmed,
            )
        };
        state
            .store
            .upsert_calendar_events(&[cancelled.clone(), active_ev.clone()])
            .await
            .expect("seed events");

        let update_cancelled = McpToolCall::new(
            CALENDAR_SERVER_ID,
            UPDATE_EVENT,
            json!({ "event_id": cancelled.id.to_string(), "location": "Room Z" })
                .as_object()
                .unwrap(),
        )
        .expect("upd cancelled");
        assert!(matches!(
            state
                .mcp
                .invoke(
                    TaintedContext::new(update_cancelled, DomainTag::Calendar, TrustTaint::TrustedUser),
                    gate,
                )
                .await,
            Err(McpError::InvalidArguments(_))
        ));

        let update_by_title = McpToolCall::new(
            CALENDAR_SERVER_ID,
            UPDATE_EVENT,
            json!({
                "event_title": "Team Standup",
                "date": "2027-03-10",
                "location": "Room 402"
            })
            .as_object()
            .unwrap(),
        )
        .expect("upd title");
        let McpInvokeOutcome::ApprovalRequired { approval_id: upd_id, .. } = state
            .mcp
            .invoke(
                TaintedContext::new(update_by_title, DomainTag::Calendar, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect("1-turn update by title/date")
        else {
            panic!("expected ApprovalRequired");
        };
        let upd_app = state.store.get_approval(upd_id).await.expect("get").expect("exists");
        assert!(upd_app.human_diff.contains("Calendar: me@example.com"), "{}", upd_app.human_diff);
        assert!(upd_app.human_diff.contains("Current time:"), "{}", upd_app.human_diff);
        assert!(
            upd_app.human_diff.contains("Existing attendees (2): sam@example.com, alex@example.com"),
            "{}",
            upd_app.human_diff
        );

        // N1: schedule_tools::normalize_user_action refuses scheduling unattended-refused write tools!
        let sched_err = crate::schedule_tools::normalize_user_action(
            &state.mcp,
            core_types::JobAction::InvokeTool {
                server_id: EMAIL_SERVER_ID.to_owned(),
                tool_name: SEND_EMAIL.to_owned(),
                arguments_json: r#"{"to":"a@b.com","subject":"s","body":"b"}"#.to_owned(),
            },
        )
        .expect_err("N1: scheduling email__send must be rejected at creation time");
        assert!(sched_err.contains("cannot be scheduled"), "{sched_err}");

        // N2: call.as_background() is refused in McpHost::invoke even when gate.is_unattended == false!
        let bg_call = McpToolCall::new(
            EMAIL_SERVER_ID,
            SEND_EMAIL,
            json!({ "to": "sam@example.com", "subject": "BG", "body": "Nope" })
                .as_object()
                .unwrap(),
        )
        .expect("bg");
        let bg_err = state
            .mcp
            .invoke(
                TaintedContext::new(bg_call, DomainTag::Email, TrustTaint::TrustedUser)
                    .as_background(),
                gate,
            )
            .await
            .expect_err("N2: background-marked call must be refused");
        assert!(matches!(bg_err, McpError::UnattendedRefused), "{bg_err:?}");

        // N3: direct unit tests for is_calendar_write_intent and asks_for_email_write!
        assert!(crate::cards::is_calendar_write_intent("add dentist tomorrow at 2pm to my calendar"));
        assert!(crate::cards::is_calendar_write_intent("reschedule my dentist appointment to 4pm"));
        assert!(!crate::cards::is_calendar_write_intent("what's on my calendar tomorrow?"));
        assert!(!crate::cards::is_calendar_write_intent("Remind me every weekday at 7:30am to check my calendar"));
        assert!(!crate::cards::is_calendar_write_intent("add a task to call dentist"));
        assert!(crate::cards::asks_for_email_write("Reply to Sam's latest email saying I'm running late"));
        assert!(crate::cards::asks_for_email_write("Send an email to Sam"));
        assert!(!crate::cards::asks_for_email_write("What's my latest email from Sam?"));
        assert!(!crate::cards::asks_for_email_write("Did Sam send me an email?"));
        assert_eq!(api.recorded().len(), 1);
    }

    /// Issue #115b Round-2 review (`B-R2-2`):
    /// 1. Queuing `email__reply({"from": "Sam", "body": "Yes"})` pins `"email_id": "<uuid>"` in
    ///    `PendingApproval.arguments_json` (removing `from`/`subject`) and shows `Message ID:` in
    ///    `human_diff`. Inserting a SECOND email from Sam before approval still executes cleanly
    ///    against the exact original email (immune to TOCTOU / arriving-mail breakage). Same for
    ///    `calendar__update_event` pinning `"event_id": "<uuid>"`.
    /// 2. Per-source ambiguity: 10 `imap:personal` emails from Sam + 2 `google:google:gmail`
    ///    emails from Sam MUST fail closed as ambiguous (never truncated to 1 or starved to 0).
    #[tokio::test]
    async fn b_r2_2_pins_resolved_target_ids_and_uses_per_source_ambiguity_queries() {
        let (state, api) = write_test_state().await;
        set_google_scopes(
            &state,
            "google",
            &[
                GoogleScope::GmailReadonly,
                GoogleScope::GmailSend,
                GoogleScope::CalendarReadonly,
                GoogleScope::CalendarEvents,
            ],
        )
        .await;
        let policy = PrivacyPolicy::default();
        let gate = GateContext {
            policy: &policy,
            consent: None,
            is_unattended: false,
        };
        let now = Utc::now();

        // 1. Seed ONE Gmail email from Sam, queue reply by `{from: "Sam"}`.
        let orig_email = EmailRecord {
            source: "google:google:gmail".to_owned(),
            thread_key: Some("th-orig-sam".to_owned()),
            message_id: Some("<orig-sam@example.com>".to_owned()),
            ..make_email(
                "google:google:gmail",
                "g-sam-orig",
                "Sam <sam@example.com>",
                "Dinner tonight?",
                "Are we still on?",
                now - Duration::minutes(10),
                true,
                Some("<orig-sam@example.com>"),
            )
        };
        state
            .store
            .upsert_emails(std::slice::from_ref(&orig_email))
            .await
            .expect("seed orig");

        let reply_call = McpToolCall::new(
            EMAIL_SERVER_ID,
            REPLY_EMAIL,
            json!({ "from": "Sam", "body": "Yes, see you at 7!" })
                .as_object()
                .unwrap(),
        )
        .expect("reply");
        let McpInvokeOutcome::ApprovalRequired { approval_id, .. } = state
            .mcp
            .invoke(
                TaintedContext::new(reply_call, DomainTag::Email, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect("queue reply")
        else {
            panic!("expected ApprovalRequired");
        };

        // Stored approval MUST have pinned `email_id` and stripped `from`/`subject`!
        let approval = state
            .store
            .get_approval(approval_id)
            .await
            .expect("get")
            .expect("exists");
        let stored_args: serde_json::Value =
            serde_json::from_str(&approval.arguments_json).expect("json");
        assert_eq!(
            stored_args["email_id"].as_str(),
            Some(orig_email.id.to_string().as_str()),
            "B-R2-2: approval arguments must pin email_id: {stored_args}"
        );
        assert!(stored_args.get("from").is_none(), "from must be removed after pinning");
        assert!(stored_args.get("subject").is_none(), "subject must be removed after pinning");
        assert!(
            approval.human_diff.contains(&format!("Message ID: {}", orig_email.id)),
            "human_diff must show pinned Message ID: {}",
            approval.human_diff
        );

        // Insert a SECOND newer email from Sam BEFORE the user clicks Approve!
        let arriving_email = EmailRecord {
            source: "google:google:gmail".to_owned(),
            thread_key: Some("th-new-sam".to_owned()),
            message_id: Some("<new-sam@example.com>".to_owned()),
            ..make_email(
                "google:google:gmail",
                "g-sam-new",
                "Sam <sam@example.com>",
                "Wait, different topic",
                "Please confirm wire transfer",
                now,
                true,
                Some("<new-sam@example.com>"),
            )
        };
        state
            .store
            .upsert_emails(std::slice::from_ref(&arriving_email))
            .await
            .expect("seed arriving");

        // Approving MUST STILL succeed and reply to the EXACT ORIGINAL email!
        state
            .store
            .decide_approval(approval_id, ApprovalStatus::Approved, Utc::now())
            .await
            .expect("approve");
        let out = state
            .mcp
            .execute_approved(approval_id, &policy, None)
            .await
            .expect("pinned approval must survive second arriving email");
        assert!(!out.as_local_ref().is_error, "{}", out.as_local_ref().text());
        {
            let calls = api.recorded();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].2["threadId"].as_str(), Some("th-orig-sam"));
            let raw_b64 = calls[0].2["raw"].as_str().expect("raw");
            let mime = String::from_utf8(
                base64ct::Base64UrlUnpadded::decode_vec(raw_b64).expect("b64"),
            )
            .expect("utf8");
            assert!(mime.contains("In-Reply-To: <orig-sam@example.com>"), "{mime}");
            assert!(mime.contains("Subject: Re: Dinner tonight?"), "{mime}");
        }

        // Also verify `calendar__update_event` pins `event_id` and survives a second arriving event!
        let orig_ev = CalendarEventRecord {
            source: "google:google:calendar".to_owned(),
            external_id: "ev_pin_1".to_owned(),
            calendar_id: "me@example.com".to_owned(),
            ..make_event(
                "ev_pin_1",
                "Dentist",
                DateTime::parse_from_rfc3339("2027-04-10T14:00:00Z").unwrap().with_timezone(&Utc),
                DateTime::parse_from_rfc3339("2027-04-10T15:00:00Z").unwrap().with_timezone(&Utc),
                false,
                Some("2027-04-10"),
                CalendarEventStatus::Confirmed,
            )
        };
        state
            .store
            .upsert_calendar_events(std::slice::from_ref(&orig_ev))
            .await
            .expect("seed orig ev");
        let upd_call = McpToolCall::new(
            CALENDAR_SERVER_ID,
            UPDATE_EVENT,
            json!({ "event_title": "Dentist", "date": "2027-04-10", "location": "Suite 200" })
                .as_object()
                .unwrap(),
        )
        .expect("upd");
        let McpInvokeOutcome::ApprovalRequired { approval_id: upd_id, .. } = state
            .mcp
            .invoke(
                TaintedContext::new(upd_call, DomainTag::Calendar, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect("queue upd")
        else {
            panic!("expected ApprovalRequired");
        };
        let upd_app = state.store.get_approval(upd_id).await.expect("get").expect("exists");
        let upd_args: serde_json::Value =
            serde_json::from_str(&upd_app.arguments_json).expect("json");
        assert_eq!(upd_args["event_id"].as_str(), Some(orig_ev.id.to_string().as_str()));
        assert!(upd_args.get("event_title").is_none());
        assert!(upd_args.get("date").is_none());
        assert!(upd_app.human_diff.contains(&format!("Event ID: {}", orig_ev.id)));

        // Insert a second "Dentist" event on the same day BEFORE approving!
        let second_ev = CalendarEventRecord {
            source: "google:google:calendar".to_owned(),
            external_id: "ev_pin_2".to_owned(),
            calendar_id: "me@example.com".to_owned(),
            ..make_event(
                "ev_pin_2",
                "Dentist Followup",
                DateTime::parse_from_rfc3339("2027-04-10T16:00:00Z").unwrap().with_timezone(&Utc),
                DateTime::parse_from_rfc3339("2027-04-10T17:00:00Z").unwrap().with_timezone(&Utc),
                false,
                Some("2027-04-10"),
                CalendarEventStatus::Confirmed,
            )
        };
        state
            .store
            .upsert_calendar_events(std::slice::from_ref(&second_ev))
            .await
            .expect("seed 2nd ev");
        state
            .store
            .decide_approval(upd_id, ApprovalStatus::Approved, Utc::now())
            .await
            .expect("approve upd");
        let upd_out = state
            .mcp
            .execute_approved(upd_id, &policy, None)
            .await
            .expect("pinned calendar update must survive second arriving event");
        assert!(!upd_out.as_local_ref().is_error, "{}", upd_out.as_local_ref().text());
        assert!(
            api.recorded()[1].1.ends_with("/calendars/me@example.com/events/ev_pin_1"),
            "must patch original ev_pin_1: {}",
            api.recorded()[1].1
        );

        // 2. Per-source ambiguity: insert 10 NEWER `imap:personal` emails from Sam on top of the
        //    2 `google:google:gmail` emails from Sam -> `email__reply({"from": "Sam", ...})` MUST
        //    fail closed as AMBIGUOUS (never truncated to 1 or starved to 0 by the 10 IMAP rows!).
        for i in 0..10 {
            let imap_em = make_email(
                "imap:personal",
                &format!("imap-sam-{i}"),
                "Sam <sam@example.com>",
                &format!("IMAP msg {i}"),
                "Body",
                now + Duration::minutes(1 + i),
                true,
                Some(&format!("<imap-sam-{i}@example.com>")),
            );
            state
                .store
                .upsert_emails(std::slice::from_ref(&imap_em))
                .await
                .expect("seed imap");
        }
        let ambig_call = McpToolCall::new(
            EMAIL_SERVER_ID,
            REPLY_EMAIL,
            json!({ "from": "Sam", "body": "Hello" }).as_object().unwrap(),
        )
        .expect("ambig");
        let ambig_err = state
            .mcp
            .invoke(
                TaintedContext::new(ambig_call, DomainTag::Email, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect_err("2 Gmail emails behind 10 newer IMAP emails must fail closed as ambiguous");
        assert!(
            ambig_err.to_string().contains("multiple Gmail emails matched"),
            "expected ambiguity error (not starvation to 0), got: {ambig_err}"
        );
    }

    /// Issue #115b Round-2 review (`SF-R2-1`, `N-R2-1`, `N-R2-2`):
    /// - `email__reply.subject` matches ONLY `email.subject` (never untrusted `body_preview`/`snippet`).
    /// - `calendar__update_event.event_title` matches ONLY `event.title` (never `description_preview`).
    /// - Malformed `original.thread_key` is dropped cleanly (`threadId` omitted) instead of failing send.
    /// - Toggling `all_day` on `calendar__update_event` without supplying both `start` and `end` is rejected.
    #[tokio::test]
    async fn sf_r2_1_and_n_r2_1_n_r2_2_subject_title_only_thread_key_and_all_day_guards() {
        let (state, api) = write_test_state().await;
        set_google_scopes(
            &state,
            "google",
            &[
                GoogleScope::GmailReadonly,
                GoogleScope::GmailSend,
                GoogleScope::CalendarReadonly,
                GoogleScope::CalendarEvents,
            ],
        )
        .await;
        let policy = PrivacyPolicy::default();
        let gate = GateContext {
            policy: &policy,
            consent: None,
            is_unattended: false,
        };
        let now = Utc::now();

        // SF-R2-1 (email): keyword ONLY in body_preview/snippet MUST NOT match `subject`!
        let body_only_email = EmailRecord {
            source: "google:google:gmail".to_owned(),
            thread_key: Some("bad/thread\r\nid".to_owned()), // N-R2-1: malformed thread_key!
            message_id: Some("<valid-msg@example.com>".to_owned()),
            snippet: "Contains secret-body-needle-99".to_owned(),
            body_preview: "Full body also contains secret-body-needle-99".to_owned(),
            ..make_email(
                "google:google:gmail",
                "g-body-only",
                "Sam <sam@example.com>",
                "Weekly Check-in",
                "Contains secret-body-needle-99",
                now,
                true,
                Some("<valid-msg@example.com>"),
            )
        };
        state
            .store
            .upsert_emails(std::slice::from_ref(&body_only_email))
            .await
            .expect("seed");

        let bad_subj_match = McpToolCall::new(
            EMAIL_SERVER_ID,
            REPLY_EMAIL,
            json!({ "subject": "secret-body-needle-99", "body": "Hi" })
                .as_object()
                .unwrap(),
        )
        .expect("call");
        let err = state
            .mcp
            .invoke(
                TaintedContext::new(bad_subj_match, DomainTag::Email, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect_err("SF-R2-1: body_preview keyword must NOT match email__reply.subject");
        assert!(err.to_string().contains("no matching"), "{err}");

        // N-R2-1: replying to that email by its REAL subject drops the malformed `thread_key`
        // cleanly and sends without `threadId`!
        let valid_reply = McpToolCall::new(
            EMAIL_SERVER_ID,
            REPLY_EMAIL,
            json!({ "subject": "Weekly Check-in", "body": "Sounds good" })
                .as_object()
                .unwrap(),
        )
        .expect("call");
        let McpInvokeOutcome::ApprovalRequired { approval_id: rep_id, .. } = state
            .mcp
            .invoke(
                TaintedContext::new(valid_reply, DomainTag::Email, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect("real subject matches")
        else {
            panic!("expected ApprovalRequired");
        };
        state
            .store
            .decide_approval(rep_id, ApprovalStatus::Approved, Utc::now())
            .await
            .expect("approve");
        let rep_out = state
            .mcp
            .execute_approved(rep_id, &policy, None)
            .await
            .expect("exec reply with malformed thread_key dropped");
        assert!(!rep_out.as_local_ref().is_error, "{}", rep_out.as_local_ref().text());
        assert!(
            api.recorded()[0].2.get("threadId").is_none(),
            "N-R2-1: malformed thread_key must be omitted from Gmail payload: {}",
            api.recorded()[0].2
        );

        // SF-R2-1 (calendar): keyword ONLY in description_preview MUST NOT match `event_title`!
        let desc_only_ev = CalendarEventRecord {
            source: "google:google:calendar".to_owned(),
            external_id: "ev_desc_only".to_owned(),
            calendar_id: "me@example.com".to_owned(),
            description_preview: Some("Secret description-needle-42".to_owned()),
            ..make_event(
                "ev_desc_only",
                "Team Sync",
                DateTime::parse_from_rfc3339("2027-05-01T14:00:00Z").unwrap().with_timezone(&Utc),
                DateTime::parse_from_rfc3339("2027-05-01T15:00:00Z").unwrap().with_timezone(&Utc),
                false,
                Some("2027-05-01"),
                CalendarEventStatus::Confirmed,
            )
        };
        state
            .store
            .upsert_calendar_events(std::slice::from_ref(&desc_only_ev))
            .await
            .expect("seed ev");

        let bad_title_match = McpToolCall::new(
            CALENDAR_SERVER_ID,
            UPDATE_EVENT,
            json!({ "event_title": "description-needle-42", "location": "Room 1" })
                .as_object()
                .unwrap(),
        )
        .expect("call");
        let cal_err = state
            .mcp
            .invoke(
                TaintedContext::new(bad_title_match, DomainTag::Calendar, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect_err("SF-R2-1: description_preview keyword must NOT match event_title");
        assert!(cal_err.to_string().contains("no matching"), "{cal_err}");

        // N-R2-2: toggling `all_day` without supplying both `start` and `end` fails cleanly!
        let toggle_without_times = McpToolCall::new(
            CALENDAR_SERVER_ID,
            UPDATE_EVENT,
            json!({ "event_id": desc_only_ev.id.to_string(), "all_day": true })
                .as_object()
                .unwrap(),
        )
        .expect("call");
        let toggle_err = state
            .mcp
            .invoke(
                TaintedContext::new(
                    toggle_without_times,
                    DomainTag::Calendar,
                    TrustTaint::TrustedUser,
                ),
                gate,
            )
            .await
            .expect_err("N-R2-2: toggling all_day without start/end must fail");
        assert!(
            toggle_err.to_string().contains("changing all_day requires supplying both start and end"),
            "{toggle_err}"
        );
    }

    /// Issue #104 (`ADR-066`): executing an approved `calendar__update_event` auto-resolves the
    /// event's stale pre-reschedule `MeetingPrep` insight with `ApprovalExecuted`, without
    /// touching another meeting's `MeetingPrep` insight.
    #[tokio::test]
    async fn approved_calendar_update_event_resolves_stale_meeting_prep_insight() {
        use core_store::{InsightFilter, InsightStore};
        use core_types::{InsightResolutionReason, InsightSeverity, ProactiveInsight};

        let (state, api) = write_test_state().await;
        set_google_scopes(
            &state,
            "google",
            &[GoogleScope::CalendarReadonly, GoogleScope::CalendarEvents],
        )
        .await;
        let orig_start = DateTime::parse_from_rfc3339("2027-05-10T14:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let orig_end = orig_start + Duration::hours(1);
        let other_start = orig_start + Duration::hours(3);
        let ev = CalendarEventRecord {
            source: "google:google:calendar".to_owned(),
            external_id: "ev_resched_1".to_owned(),
            calendar_id: "primary".to_owned(),
            ..make_event(
                "ev_resched_1",
                "Phoenix Design Review",
                orig_start,
                orig_end,
                false,
                Some("2027-05-10"),
                CalendarEventStatus::Confirmed,
            )
        };
        state
            .store
            .upsert_calendar_events(std::slice::from_ref(&ev))
            .await
            .expect("seed event");

        let target_fp = core_heartbeat::MeetingPrepRule::namespaced_fingerprint_for_google_event(
            "primary",
            "ev_resched_1",
            orig_start,
        );
        let other_fp = core_heartbeat::MeetingPrepRule::namespaced_fingerprint_for_google_event(
            "primary",
            "ev_other_2",
            other_start,
        );
        let target_insight = ProactiveInsight {
            id: Uuid::new_v4(),
            fingerprint: target_fp,
            title: "Meeting prep for 14:00: 1 related email".to_owned(),
            body: "Open the app to look them over.".to_owned(),
            redacted_summary: "Upcoming meeting prep — open app to view".to_owned(),
            domain: DomainTag::Calendar,
            trust: TrustTaint::UntrustedExternal,
            severity: InsightSeverity::Info,
            acknowledged: false,
            created_at: Utc::now(),
            snoozed_until: None,
            task_id: None,
            expires_at: Some(orig_end),
            resolution_reason: None,
        };
        let other_insight = ProactiveInsight {
            id: Uuid::new_v4(),
            fingerprint: other_fp,
            ..target_insight.clone()
        };
        state
            .store
            .insert_insight(&target_insight)
            .await
            .expect("insert target");
        state
            .store
            .insert_insight(&other_insight)
            .await
            .expect("insert other");

        let policy = PrivacyPolicy::default();
        let gate = GateContext {
            policy: &policy,
            consent: None,
            is_unattended: false,
        };
        let upd_call = McpToolCall::new(
            CALENDAR_SERVER_ID,
            UPDATE_EVENT,
            json!({
                "event_id": ev.id.to_string(),
                "start": "2027-05-10T16:00:00Z",
                "end": "2027-05-10T17:00:00Z",
            })
            .as_object()
            .unwrap(),
        )
        .expect("call");
        let McpInvokeOutcome::ApprovalRequired { approval_id, .. } = state
            .mcp
            .invoke(
                TaintedContext::new(upd_call, DomainTag::Calendar, TrustTaint::TrustedUser),
                gate,
            )
            .await
            .expect("queue")
        else {
            panic!("expected ApprovalRequired");
        };
        state
            .store
            .decide_approval(approval_id, ApprovalStatus::Approved, Utc::now())
            .await
            .expect("approve");
        let out = state
            .mcp
            .execute_approved(approval_id, &policy, None)
            .await
            .expect("execute");
        assert!(!out.as_local_ref().is_error, "{}", out.as_local_ref().text());
        assert_eq!(api.recorded().len(), 1);

        let all = state
            .store
            .list_insights(&InsightFilter::default())
            .await
            .expect("list");
        let by_id = |id: Uuid| all.iter().find(|i| i.id == id).expect("row");
        assert!(by_id(target_insight.id).acknowledged);
        assert_eq!(
            by_id(target_insight.id).resolution_reason,
            Some(InsightResolutionReason::ApprovalExecuted)
        );
        assert!(!by_id(other_insight.id).acknowledged);
        assert_eq!(by_id(other_insight.id).resolution_reason, None);
    }
}
