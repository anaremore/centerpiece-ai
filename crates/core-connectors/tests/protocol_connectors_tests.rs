use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use core_connectors::{
    CaldavConfig, CaldavPoller, ConnectorError, IngestSink, IngestSourceConfig, JmapMailConfig,
    JmapMailPoller, SimplefinConfig, SimplefinPoller,
};
use core_store::{
    LedgerFilter, LedgerStore, RawCaptureFilter, RawCaptureStore, SqliteStore, StoreKey,
    SyncCursorStore,
};
use core_types::{DomainTag, TrustTaint};
use serde_json::{json, Value};
use tokio::net::TcpListener;

async fn spawn_mock_server(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn caldav_ics_parses_folded_vevents_persists_tainted_and_handles_304() {
    #[derive(Default)]
    struct CaldavMockState {
        if_none_match_headers: Vec<Option<String>>,
    }

    let state = Arc::new(Mutex::new(CaldavMockState::default()));
    let ics_body = concat!(
        "BEGIN:VCALENDAR\r\n",
        "VERSION:2.0\r\n",
        "PRODID:-//Test//Calendar//EN\r\n",
        "BEGIN:VEVENT\r\n",
        "UID:evt-folded-1@example.com\r\n",
        "SUMMARY:Architecture Review\r\n",
        "  with Core Team\r\n",
        "DTSTART:20261210T140000Z\r\n",
        "DTEND:20261210T150000Z\r\n",
        "LOCATION:Conf Room A\\, Floor 3\r\n",
        "DESCRIPTION:Review sync cursors\\nDiscuss\r\n",
        "\tJMAP pagination.\r\n",
        "BEGIN:VALARM\r\n",
        "ACTION:DISPLAY\r\n",
        "SUMMARY:SHOULD NOT OVERWRITE SUMMARY\r\n",
        "END:VALARM\r\n",
        "END:VEVENT\r\n",
        "BEGIN:VEVENT\r\n",
        "UID:evt-cancelled-2@example.com\r\n",
        "SUMMARY:Offsite Workshop\r\n",
        "DTSTART;VALUE=DATE:20261220\r\n",
        "DTEND;VALUE=DATE:20261221\r\n",
        "STATUS:CANCELLED\r\n",
        "END:VEVENT\r\n",
        "END:VCALENDAR\r\n"
    );

    let etag_value = "\"etag-cal-v1\"";

    let app = Router::new()
        .route(
            "/calendar.ics",
            get(
                move |State(st): State<Arc<Mutex<CaldavMockState>>>, headers: HeaderMap| async move {
                    let inm = headers
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    st.lock().expect("lock").if_none_match_headers.push(inm.clone());

                    if inm.as_deref() == Some(etag_value) {
                        return (StatusCode::NOT_MODIFIED, HeaderMap::new(), String::new());
                    }

                    let mut resp_headers = HeaderMap::new();
                    resp_headers.insert(header::ETAG, etag_value.parse().unwrap());
                    resp_headers.insert(
                        header::CONTENT_TYPE,
                        "text/calendar; charset=utf-8".parse().unwrap(),
                    );
                    (StatusCode::OK, resp_headers, ics_body.to_owned())
                },
            ),
        )
        .route(
            "/redirect.ics",
            get(|| async {
                let mut h = HeaderMap::new();
                h.insert(header::LOCATION, "/calendar.ics".parse().unwrap());
                (StatusCode::FOUND, h, String::new())
            }),
        )
        .with_state(Arc::clone(&state));

    let base_url = spawn_mock_server(app).await;

    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));

    let source = IngestSourceConfig {
        slug: "proton-cal".to_owned(),
        display_name: "Personal Calendar".to_owned(),
        domain: DomainTag::Calendar,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };

    let cfg = CaldavConfig::new(source.clone(), format!("{base_url}/calendar.ics"))
        .expect("caldav config");
    let poller = CaldavPoller::new(cfg, Arc::clone(&sink)).expect("poller");

    // First poll: ingests 2 events and stores ETag in sync_cursors.
    let stats1 = poller.poll().await.expect("first poll");
    assert_eq!(stats1.items_seen, 2);
    assert_eq!(stats1.items_ingested, 2);
    assert_eq!(stats1.items_skipped_duplicate, 0);
    assert!(stats1.errors.is_empty());

    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Calendar),
            trust: Some(TrustTaint::UntrustedExternal),
            ..Default::default()
        })
        .await
        .expect("list captures");
    assert_eq!(captures.len(), 2);
    assert!(captures
        .iter()
        .any(|c| c.content.contains("Architecture Review with Core Team")
            && c.content.contains("Conf Room A, Floor 3")
            && c.content.contains("DiscussJMAP pagination.")
            && !c.content.contains("SHOULD NOT OVERWRITE")));
    assert!(captures
        .iter()
        .any(|c| c.content.contains("[CANCELLED] Offsite Workshop")));

    let saved_cursor = store
        .get_sync_cursor("proton-cal")
        .await
        .expect("get cursor")
        .expect("cursor saved");
    assert!(saved_cursor.cursor.contains("etag-cal-v1"));
    assert!(
        saved_cursor.etag.is_none(),
        "ETag should be stored inside encrypted cursor payload, not plaintext etag column"
    );

    // Second poll: sends If-None-Match and receives 304 Not Modified cleanly.
    let stats2 = poller.poll().await.expect("second poll");
    assert_eq!(stats2.items_seen, 0);
    assert_eq!(stats2.items_ingested, 0);
    assert!(stats2.errors.is_empty());

    let seen_headers = state.lock().expect("lock").if_none_match_headers.clone();
    assert_eq!(seen_headers, vec![None, Some(etag_value.to_owned())]);

    // Redirects must NOT be followed (Policy::none()).
    let redir_cfg =
        CaldavConfig::new(source.clone(), format!("{base_url}/redirect.ics")).expect("redir cfg");
    let redir_poller = CaldavPoller::new(redir_cfg, Arc::clone(&sink)).expect("redir poller");
    let redir_err = redir_poller.poll().await.expect_err("redirect must fail");
    assert!(matches!(redir_err, ConnectorError::Http(_)));

    // Payload size cap must reject oversized responses cleanly.
    let tiny_cfg = CaldavConfig::new(
        IngestSourceConfig {
            slug: "proton-cal-tiny".to_owned(),
            ..source
        },
        format!("{base_url}/calendar.ics"),
    )
    .expect("tiny cfg")
    .with_max_payload_bytes(32);
    let tiny_poller = CaldavPoller::new(tiny_cfg, sink).expect("tiny poller");
    let size_err = tiny_poller.poll().await.expect_err("must reject oversized");
    assert!(matches!(size_err, ConnectorError::PayloadTooLarge { .. }));
}

#[tokio::test]
async fn simplefin_parses_multi_account_cents_idempotent_and_redacts_credentials() {
    #[derive(Default)]
    struct SimplefinMockState {
        auth_headers: Vec<Option<String>>,
        start_dates: Vec<Option<String>>,
    }

    let state = Arc::new(Mutex::new(SimplefinMockState::default()));
    let expected_user = "sf_test_user_99";
    let expected_pass = "sf_super_secret_pass_42";

    let app = Router::new()
        .route(
            "/simplefin/accounts",
            get(
                move |State(st): State<Arc<Mutex<SimplefinMockState>>>,
                      headers: HeaderMap,
                      Query(params): Query<HashMap<String, String>>| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let start_date = params.get("start-date").cloned();
                    {
                        let mut guard = st.lock().expect("lock");
                        guard.auth_headers.push(auth.clone());
                        guard.start_dates.push(start_date);
                    }

                    // Basic auth for "sf_test_user_99:sf_super_secret_pass_42"
                    if auth.as_deref()
                        != Some("Basic c2ZfdGVzdF91c2VyXzk5OnNmX3N1cGVyX3NlY3JldF9wYXNzXzQy")
                    {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"errors": ["unauthorized"]})))
                            .into_response();
                    }

                    let body = json!({
                        "errors": [],
                        "accounts": [
                            {
                                "id": "ACT-CHK-1",
                                "name": "Primary Checking",
                                "currency": "USD",
                                "transactions": [
                                    {
                                        "id": "TX-100",
                                        "posted": 1733300000,
                                        "transacted_at": 1733299000,
                                        "amount": "-42.50",
                                        "payee": "Blue Bottle Coffee",
                                        "description": "BLUE BOTTLE #12",
                                        "memo": "Morning espresso"
                                    },
                                    {
                                        "id": "TX-101",
                                        "posted": 1733350000,
                                        "amount": "2500.00",
                                        "description": "ACME PAYROLL"
                                    }
                                ]
                            },
                            {
                                "id": "ACT-CC-2",
                                "name": "Travel Card",
                                "currency": "EUR",
                                "transactions": [
                                    {
                                        "id": "TX-200",
                                        "posted": 1733400000,
                                        "amount": "-19.99",
                                        "payee": "Bookshop",
                                        "description": "BOOKSHOP PARIS"
                                    }
                                ]
                            }
                        ]
                    });
                    (StatusCode::OK, Json(body)).into_response()
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let base_url = spawn_mock_server(app).await;
    let host_port = base_url.strip_prefix("http://").expect("http prefix");

    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));

    let source = IngestSourceConfig {
        slug: "simplefin-banks".to_owned(),
        display_name: "SimpleFIN Bridge".to_owned(),
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };

    // Non-loopback http:// must be rejected without leaking credentials.
    let remote_http = format!(
        "http://{expected_user}:{expected_pass}@bridge.simplefin.org/simplefin"
    );
    let err = SimplefinConfig::new(source.clone(), remote_http).expect_err("reject non-loopback");
    assert!(!err.to_string().contains(expected_user));
    assert!(!err.to_string().contains(expected_pass));

    // Loopback http:// with Basic Auth credentials in Access URL.
    let access_url = format!("http://{expected_user}:{expected_pass}@{host_port}/simplefin");
    let cfg = SimplefinConfig::new(source.clone(), access_url).expect("valid loopback access url");
    let poller = SimplefinPoller::new(cfg, Arc::clone(&sink)).expect("poller");

    // Debug output must redact credentials.
    let poller_dbg = format!("{poller:?}");
    assert!(!poller_dbg.contains(expected_user));
    assert!(!poller_dbg.contains(expected_pass));

    // First poll ingests all 3 transactions with exact integer cents.
    let stats1 = poller.poll().await.expect("first poll");
    assert_eq!(stats1.items_seen, 3);
    assert_eq!(stats1.items_ingested, 3);
    assert_eq!(stats1.items_skipped_duplicate, 0);
    assert!(stats1.errors.is_empty());

    let txs = store
        .query_transactions(&LedgerFilter {
            domain: Some(DomainTag::Finance),
            trust: Some(TrustTaint::UntrustedExternal),
            ..Default::default()
        })
        .await
        .expect("query txs");
    assert_eq!(txs.len(), 3);

    let coffee = txs
        .iter()
        .find(|t| t.merchant == "Blue Bottle Coffee")
        .expect("coffee tx");
    assert_eq!(coffee.amount_cents, -4250);
    assert_eq!(coffee.currency, "USD");
    assert_eq!(coffee.account, "Primary Checking");
    assert_eq!(coffee.memo.as_deref(), Some("Morning espresso"));

    let payroll = txs
        .iter()
        .find(|t| t.merchant == "ACME PAYROLL")
        .expect("payroll tx");
    assert_eq!(payroll.amount_cents, 250_000);

    let bookshop = txs
        .iter()
        .find(|t| t.merchant == "Bookshop")
        .expect("bookshop tx");
    assert_eq!(bookshop.amount_cents, -1999);
    assert_eq!(bookshop.currency, "EUR");
    assert_eq!(bookshop.account, "Travel Card");

    // Cursor should advance to max transaction epoch (1733400000).
    let cursor = store
        .get_sync_cursor("simplefin-banks")
        .await
        .expect("cursor")
        .expect("exists");
    assert!(cursor.cursor.contains("1733400000"));

    // Second poll sends ?start-date=1733400000 and is 100% idempotent.
    let stats2 = poller.poll().await.expect("second poll");
    assert_eq!(stats2.items_seen, 3);
    assert_eq!(stats2.items_ingested, 0);
    assert_eq!(stats2.items_skipped_duplicate, 3);
    assert!(stats2.errors.is_empty());

    let seen_dates = state.lock().expect("lock").start_dates.clone();
    assert_eq!(seen_dates, vec![None, Some("1733400000".to_owned())]);

    // Wrong password returns HTTP 401 without leaking credentials in the error.
    let bad_access_url = format!("http://{expected_user}:WRONG_PASS_SECRET@{host_port}/simplefin");
    let bad_cfg = SimplefinConfig::new(source, bad_access_url).expect("cfg");
    let bad_poller = SimplefinPoller::new(bad_cfg, sink).expect("bad poller");
    let auth_err = bad_poller.poll().await.expect_err("must fail 401");
    let auth_err_str = auth_err.to_string();
    assert!(!auth_err_str.contains(expected_user));
    assert!(!auth_err_str.contains("WRONG_PASS_SECRET"));
}

#[tokio::test]
async fn jmap_mail_polls_query_and_changes_without_duplicates() {
    #[derive(Default)]
    struct JmapMockState {
        call_count: usize,
        observed_methods: Vec<Vec<String>>,
        observed_since_states: Vec<Option<String>>,
    }

    let state = Arc::new(Mutex::new(JmapMockState::default()));
    let bearer_secret = "jmap-secret-token-777";

    let app = Router::new()
        .route(
            "/jmap",
            post(
                move |State(st): State<Arc<Mutex<JmapMockState>>>,
                      headers: HeaderMap,
                      Json(body): Json<Value>| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    if auth != format!("Bearer {bearer_secret}") {
                        return (StatusCode::UNAUTHORIZED, Json(json!({}))).into_response();
                    }

                    let calls = body["methodCalls"].as_array().cloned().unwrap_or_default();
                    let methods: Vec<String> = calls
                        .iter()
                        .filter_map(|c| c.get(0).and_then(Value::as_str).map(str::to_owned))
                        .collect();
                    let since_state = calls.first().and_then(|c| {
                        c.get(1)
                            .and_then(|args| args.get("sinceState"))
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                    });

                    let call_idx = {
                        let mut guard = st.lock().expect("lock");
                        guard.call_count += 1;
                        guard.observed_methods.push(methods.clone());
                        guard.observed_since_states.push(since_state.clone());
                        guard.call_count
                    };

                    if methods.first().map(String::as_str) == Some("Email/query") {
                        let resp = json!({
                            "methodResponses": [
                                [
                                    "Email/query",
                                    {
                                        "accountId": "u1234",
                                        "queryState": "state-1",
                                        "ids": ["M1", "M2"]
                                    },
                                    "q1"
                                ],
                                [
                                    "Email/get",
                                    {
                                        "accountId": "u1234",
                                        "state": "state-1",
                                        "list": [
                                            {
                                                "id": "M1",
                                                "threadId": "T1",
                                                "subject": "Flight Confirmation",
                                                "from": [{"name": "Airline", "email": "notify@airline.example"}],
                                                "to": [{"email": "me@example.com"}],
                                                "receivedAt": "2026-12-04T08:00:00Z",
                                                "preview": "Your boarding pass is ready.",
                                                "hasAttachment": true
                                            },
                                            {
                                                "id": "M2",
                                                "threadId": "T2",
                                                "subject": "Weekly Digest",
                                                "from": [{"email": "digest@news.example"}],
                                                "to": [{"email": "me@example.com"}],
                                                "receivedAt": "2026-12-04T09:00:00Z",
                                                "preview": "Top stories this week.",
                                                "hasAttachment": false
                                            }
                                        ]
                                    },
                                    "g1"
                                ]
                            ]
                        });
                        return (StatusCode::OK, Json(resp)).into_response();
                    }

                    // Call 2: Email/changes succeeds with 1 new message (M3) + 1 already-ingested (M2).
                    if call_idx == 2 {
                        let resp = json!({
                            "methodResponses": [
                                [
                                    "Email/changes",
                                    {
                                        "accountId": "u1234",
                                        "oldState": since_state.unwrap_or_default(),
                                        "newState": "state-2",
                                        "hasMoreChanges": false,
                                        "created": ["M2", "M3"],
                                        "updated": [],
                                        "destroyed": []
                                    },
                                    "c1"
                                ],
                                [
                                    "Email/get",
                                    {
                                        "accountId": "u1234",
                                        "state": "state-2",
                                        "list": [
                                            {
                                                "id": "M2",
                                                "threadId": "T2",
                                                "subject": "Weekly Digest",
                                                "from": [{"email": "digest@news.example"}],
                                                "to": [{"email": "me@example.com"}],
                                                "receivedAt": "2026-12-04T09:00:00Z",
                                                "preview": "Top stories this week.",
                                                "hasAttachment": false
                                            },
                                            {
                                                "id": "M3",
                                                "threadId": "T3",
                                                "subject": "Utility Bill Ready",
                                                "from": [{"name": "City Power", "email": "billing@power.example"}],
                                                "to": [{"email": "me@example.com"}],
                                                "receivedAt": "2026-12-04T10:30:00Z",
                                                "preview": "Amount due: $84.20",
                                                "hasAttachment": false
                                            }
                                        ]
                                    },
                                    "g1"
                                ]
                            ]
                        });
                        return (StatusCode::OK, Json(resp)).into_response();
                    }

                    // Call 3: Server returns cannotCalculateChanges, triggering fallback to Email/query.
                    let resp = json!({
                        "methodResponses": [
                            [
                                "error",
                                { "type": "cannotCalculateChanges" },
                                "c1"
                            ]
                        ]
                    });
                    (StatusCode::OK, Json(resp)).into_response()
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let base_url = spawn_mock_server(app).await;

    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));

    let source = IngestSourceConfig {
        slug: "fastmail-inbox".to_owned(),
        display_name: "Fastmail Inbox".to_owned(),
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };

    let cfg = JmapMailConfig::new(source, format!("{base_url}/jmap"), "u1234", bearer_secret)
        .expect("jmap config")
        .with_max_messages_per_poll(50);
    let poller = JmapMailPoller::new(cfg, sink).expect("jmap poller");

    // Poll 1: Email/query + Email/get -> 2 messages ingested, state-1 saved.
    let stats1 = poller.poll().await.expect("poll 1");
    assert_eq!(stats1.items_seen, 2);
    assert_eq!(stats1.items_ingested, 2);
    assert_eq!(stats1.items_skipped_duplicate, 0);
    assert!(stats1.errors.is_empty());

    let cursor1 = store
        .get_sync_cursor("fastmail-inbox")
        .await
        .expect("cursor 1")
        .expect("exists");
    assert!(cursor1.cursor.contains("state-1"));

    // Poll 2: Email/changes(sinceState="state-1") + Email/get -> 1 new (M3), 1 dup (M2).
    let stats2 = poller.poll().await.expect("poll 2");
    assert_eq!(stats2.items_seen, 2);
    assert_eq!(stats2.items_ingested, 1);
    assert_eq!(stats2.items_skipped_duplicate, 1);
    assert!(stats2.errors.is_empty());

    let cursor2 = store
        .get_sync_cursor("fastmail-inbox")
        .await
        .expect("cursor 2")
        .expect("exists");
    assert!(cursor2.cursor.contains("state-2"));

    // Poll 3: cannotCalculateChanges falls back cleanly to Email/query without duplicating.
    let stats3 = poller.poll().await.expect("poll 3");
    assert_eq!(stats3.items_seen, 2);
    assert_eq!(stats3.items_ingested, 0);
    assert_eq!(stats3.items_skipped_duplicate, 2);
    assert!(stats3.errors.is_empty());

    // Verify stored RawCaptures have Email domain + UntrustedExternal taint + extracted headers/preview.
    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Email),
            trust: Some(TrustTaint::UntrustedExternal),
            ..Default::default()
        })
        .await
        .expect("list captures");
    assert_eq!(captures.len(), 3);
    assert!(captures.iter().any(|c| c.content.contains("Subject: Flight Confirmation")
        && c.content.contains("From: Airline <notify@airline.example>")
        && c.content.contains("Your boarding pass is ready.")));
    assert!(captures
        .iter()
        .any(|c| c.content.contains("Subject: Utility Bill Ready")
            && c.content.contains("Amount due: $84.20")));

    // Verify exact JMAP method sequence observed by mock server.
    let st = state.lock().expect("lock");
    assert_eq!(st.observed_methods[0], vec!["Email/query", "Email/get"]);
    assert_eq!(st.observed_methods[1], vec!["Email/changes", "Email/get"]);
    assert_eq!(st.observed_since_states[1].as_deref(), Some("state-1"));
    assert_eq!(st.observed_methods[2], vec!["Email/changes", "Email/get"]);
    assert_eq!(st.observed_since_states[2].as_deref(), Some("state-2"));
    assert_eq!(st.observed_methods[3], vec!["Email/query", "Email/get"]);
}
