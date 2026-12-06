use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration as ChronoDuration, Utc};
use core_connectors::{
    parse_ics_events, CaldavConfig, CaldavPoller, ConnectorError, IngestSink, IngestSourceConfig,
    JmapMailConfig, JmapMailPoller, SimplefinConfig, SimplefinPoller, MAX_POLL_ERRORS,
    SIMPLEFIN_LOOKBACK_SECS,
};
use core_store::{
    LedgerFilter, LedgerStore, RawCaptureFilter, RawCaptureStore, SqliteStore, StoreKey,
    SyncCursor, SyncCursorStore,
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
async fn caldav_ics_parses_folded_vevents_tzid_rrule_persists_tainted_and_handles_304() {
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
        "DTSTART;TZID=America/New_York:20230102T093000\r\n",
        "DTEND;TZID=America/New_York:20230102T103000\r\n",
        "RRULE:FREQ=WEEKLY;BYDAY=MO\r\n",
        "EXDATE:20230109T143000Z\r\n",
        "RDATE:20230110T143000Z\r\n",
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
        "BEGIN:VEVENT\r\n",
        "UID:evt-floating-3@example.com\r\n",
        "SUMMARY:Local Walk\r\n",
        "DTSTART:20261206T080000\r\n",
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
            "/calendar-alt.ics",
            get(
                move |State(st): State<Arc<Mutex<CaldavMockState>>>, headers: HeaderMap| async move {
                    let inm = headers
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    st.lock().expect("lock").if_none_match_headers.push(inm);
                    let mut resp_headers = HeaderMap::new();
                    resp_headers.insert(header::ETAG, "\"etag-alt\"".parse().unwrap());
                    (StatusCode::OK, resp_headers, ics_body.to_owned())
                },
            ),
        )
        .route(
            "/html-login",
            get(|| async {
                let mut h = HeaderMap::new();
                h.insert(header::ETAG, "\"etag-html\"".parse().unwrap());
                (
                    StatusCode::OK,
                    h,
                    "<html><body>Sign in to continue</body></html>".to_owned(),
                )
            }),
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

    // First poll: ingests 3 events and stores ETag in encrypted sync_cursors.
    let stats1 = poller.poll().await.expect("first poll");
    assert_eq!(stats1.items_seen, 3);
    assert_eq!(stats1.items_ingested, 3);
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
    assert_eq!(captures.len(), 3);
    assert!(captures.iter().any(|c| c.content.contains("Architecture Review with Core Team")
        && c.content.contains("2023-01-02T14:30:00+00:00")
        && c.content.contains("Recurrence: FREQ=WEEKLY;BYDAY=MO")
        && c.content.contains("Exdates: 20230109T143000Z")
        && c.content.contains("Rdates: 20230110T143000Z")
        && c.content.contains("Conf Room A, Floor 3")
        && c.content.contains("DiscussJMAP pagination.")
        && !c.content.contains("SHOULD NOT OVERWRITE")));
    assert!(captures
        .iter()
        .any(|c| c.content.contains("[CANCELLED] Offsite Workshop")));
    // B3: Floating local time is explicitly labeled as floating, not UTC `+00:00`.
    assert!(captures
        .iter()
        .any(|c| c.content.contains("Start (floating): 20261206T080000")));

    let saved_cursor = store
        .get_sync_cursor("proton-cal")
        .await
        .expect("get cursor")
        .expect("cursor saved");
    assert!(saved_cursor.cursor.contains("etag-cal-v1"));

    // Second poll: sends If-None-Match and receives 304 Not Modified cleanly.
    let stats2 = poller.poll().await.expect("second poll");
    assert_eq!(stats2.items_seen, 0);
    assert_eq!(stats2.items_ingested, 0);
    assert!(stats2.errors.is_empty());

    // SF7: Changing endpoint URL under the same slug must NOT send the stale ETag.
    let alt_cfg =
        CaldavConfig::new(source.clone(), format!("{base_url}/calendar-alt.ics")).expect("alt");
    let alt_poller = CaldavPoller::new(alt_cfg, Arc::clone(&sink)).expect("alt poller");
    let _ = alt_poller.poll().await.expect("alt poll");

    let seen_headers = state.lock().expect("lock").if_none_match_headers.clone();
    assert_eq!(seen_headers, vec![None, Some(etag_value.to_owned()), None]);

    // SF2: HTML login page returning HTTP 200 must be rejected without saving ETag.
    let html_source = IngestSourceConfig {
        slug: "proton-cal-html".to_owned(),
        ..source.clone()
    };
    let html_cfg =
        CaldavConfig::new(html_source, format!("{base_url}/html-login")).expect("html cfg");
    let html_poller = CaldavPoller::new(html_cfg, Arc::clone(&sink)).expect("html poller");
    let html_err = html_poller.poll().await.expect_err("must reject HTML");
    assert!(matches!(html_err, ConnectorError::ParseError(_)));
    assert!(store
        .get_sync_cursor("proton-cal-html")
        .await
        .expect("cursor")
        .is_none());

    // SF3: Truncation at max_items_per_poll must NOT advance ETag.
    let cap_source = IngestSourceConfig {
        slug: "proton-cal-capped".to_owned(),
        ..source.clone()
    };
    let cap_cfg = CaldavConfig::new(cap_source, format!("{base_url}/calendar.ics"))
        .expect("cap cfg")
        .with_max_items_per_poll(1);
    let cap_poller = CaldavPoller::new(cap_cfg, Arc::clone(&sink)).expect("cap poller");
    let cap_stats = cap_poller.poll().await.expect("cap poll");
    assert_eq!(cap_stats.items_seen, 1);
    assert!(!cap_stats.errors.is_empty());
    assert!(store
        .get_sync_cursor("proton-cal-capped")
        .await
        .expect("cursor")
        .is_none());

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
        start_dates: Vec<Option<i64>>,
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
                    let start_date = params.get("start-date").and_then(|s| s.parse::<i64>().ok());
                    st.lock().expect("lock").start_dates.push(start_date);

                    if auth.as_deref()
                        != Some("Basic c2ZfdGVzdF91c2VyXzk5OnNmX3N1cGVyX3NlY3JldF9wYXNzXzQy")
                    {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"errors": ["unauthorized"]})))
                            .into_response();
                    }

                    let all_chk = vec![
                        json!({
                            "id": "TX-100",
                            "posted": 1733300000_i64,
                            "transacted_at": 1733299000_i64,
                            "amount": "-42.50",
                            "payee": "Blue Bottle Coffee",
                            "description": "BLUE BOTTLE #12",
                            "memo": "Morning espresso"
                        }),
                        json!({
                            "id": "TX-101",
                            "posted": 1733350000_i64,
                            "amount": "2500.00",
                            "description": "ACME PAYROLL"
                        }),
                    ];
                    let all_cc = vec![json!({
                        "id": "TX-200",
                        "posted": 1733400000_i64,
                        "amount": "-19.99",
                        "payee": "Bookshop",
                        "description": "BOOKSHOP PARIS"
                    })];

                    let filter_txs = |txs: Vec<Value>| -> Vec<Value> {
                        txs.into_iter()
                            .filter(|t| {
                                start_date.is_none_or(|sd| t["posted"].as_i64().unwrap_or(0) >= sd)
                            })
                            .collect()
                    };

                    let body = json!({
                        "errors": [],
                        "accounts": [
                            {
                                "id": "ACT-CHK-1",
                                "name": "Primary Checking",
                                "currency": "USD",
                                "transactions": filter_txs(all_chk)
                            },
                            {
                                "id": "ACT-CC-2",
                                "name": "Travel Card",
                                "currency": "EUR",
                                "transactions": filter_txs(all_cc)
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

    // Second poll sends ?start-date=(1733400000 - 7 days) and is 100% idempotent.
    let stats2 = poller.poll().await.expect("second poll");
    assert_eq!(stats2.items_seen, 3);
    assert_eq!(stats2.items_ingested, 0);
    assert_eq!(stats2.items_skipped_duplicate, 3);
    assert!(stats2.errors.is_empty());

    let seen_dates = state.lock().expect("lock").start_dates.clone();
    assert_eq!(
        seen_dates,
        vec![None, Some(1733400000 - SIMPLEFIN_LOOKBACK_SECS)]
    );

    // Wrong password returns HTTP 401 without leaking credentials in the error.
    let bad_access_url = format!("http://{expected_user}:WRONG_PASS_SECRET@{host_port}/simplefin");
    let bad_cfg = SimplefinConfig::new(source, bad_access_url).expect("cfg");
    let bad_poller = SimplefinPoller::new(bad_cfg, sink).expect("bad poller");
    let auth_err = bad_poller.poll().await.expect_err("must fail 401");
    let auth_err_str = auth_err.to_string();
    assert!(!auth_err_str.contains(expected_user));
    assert!(!auth_err_str.contains("WRONG_PASS_SECRET"));
}

/// Issue #13a: each account's balance, available balance, balance date and institution become
/// one `Finance` / `UntrustedExternal` memory with a stable `source_ref`, which a re-poll updates
/// in place instead of duplicating. An account without a balance gets none, and an odd balance
/// never costs the account's transactions. Fails without the balance parsing.
#[tokio::test]
async fn simplefin_account_balances_become_one_memory_per_account_updated_in_place() {
    use core_store::{MemoryFilter, MemoryStore};

    let balance = Arc::new(Mutex::new("1523.40".to_owned()));
    let shared = Arc::clone(&balance);
    let app = Router::new().route(
        "/simplefin/accounts",
        get(move || {
            let balance = shared.lock().expect("lock").clone();
            async move {
                Json(json!({
                    "errors": [],
                    "accounts": [
                        {
                            "id": "ACT-BOA-1",
                            "name": "Advantage Checking",
                            "currency": "usd",
                            "balance": balance,
                            "available-balance": "1400.00",
                            "balance-date": 1764806400_i64,
                            "org": { "name": "Bank of America", "domain": "bankofamerica.com" },
                            "transactions": [{
                                "id": "TX-1",
                                "posted": 1764806400_i64,
                                "amount": "-12.00",
                                "payee": "Coffee"
                            }]
                        },
                        {
                            "id": "ACT-NO-BAL",
                            "name": "Savings",
                            "transactions": []
                        },
                        {
                            "id": "ACT-ODD",
                            "name": "Odd",
                            "balance": { "not": "a number" },
                            "transactions": [{
                                "id": "TX-2",
                                "posted": 1764806400_i64,
                                "amount": "-1.00",
                                "payee": "Still kept"
                            }]
                        }
                    ]
                }))
            }
        }),
    );
    let base_url = spawn_mock_server(app).await;
    let host_port = base_url.strip_prefix("http://").expect("http");
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let source = IngestSourceConfig {
        slug: "bank".to_owned(),
        display_name: "Bank".to_owned(),
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };
    let cfg = SimplefinConfig::new(source, format!("http://u:p@{host_port}/simplefin")).expect("cfg");
    let poller = SimplefinPoller::new(cfg, sink).expect("poller");

    let stats = poller.poll().await.expect("poll");
    assert_eq!(stats.items_ingested, 2, "{:?}", stats.errors);
    let memories = store
        .list_memories(&MemoryFilter::default())
        .await
        .expect("memories");
    assert_eq!(memories.len(), 1, "only the account with a balance");
    let memory = &memories[0];
    assert_eq!(memory.domain, DomainTag::Finance);
    assert_eq!(memory.trust, TrustTaint::UntrustedExternal);
    assert_eq!(
        memory.source_refs,
        [core_connectors::simplefin_balance_ref("bank", "ACT-BOA-1")]
    );
    assert!(core_connectors::is_simplefin_balance_ref(&memory.source_refs[0]));
    assert_eq!(
        memory.title,
        "Account balance: Bank of America / Advantage Checking"
    );
    assert!(memory.content.contains("(USD)"), "{}", memory.content);
    assert!(memory.content.contains("Balance: 1523.40"), "{}", memory.content);
    assert!(memory.content.contains("Available: 1400.00"), "{}", memory.content);
    assert!(memory.content.contains("Updated: 2025-12-04"), "{}", memory.content);

    // The next poll updates the same memory.
    *balance.lock().expect("lock") = "99.01".to_owned();
    poller.poll().await.expect("second poll");
    let memories = store
        .list_memories(&MemoryFilter::default())
        .await
        .expect("memories");
    assert_eq!(memories.len(), 1);
    assert_eq!(memories[0].id, memory.id);
    assert_eq!(memories[0].created_at, memory.created_at);
    assert!(memories[0].content.contains("Balance: 99.01"), "{}", memories[0].content);
}

#[tokio::test]
async fn b1_simplefin_millisecond_epoch_and_null_description_do_not_poison_store() {
    let app = Router::new().route(
        "/simplefin/accounts",
        get(|| async {
            Json(json!({
                "errors": [],
                "accounts": [{
                    "id": "ACT-1",
                    "name": "Checking",
                    "currency": "USD",
                    "transactions": [
                        {
                            "id": "TX-MS-BAD-SECRET-ID",
                            "posted": 1733300000000_i64,
                            "amount": "-10.00",
                            "description": "Millisecond epoch row"
                        },
                        {
                            "id": "TX-NULL-DESC",
                            "posted": 1733300000_i64,
                            "amount": "-15.25",
                            "payee": "Null Desc Merchant",
                            "description": null
                        },
                        {
                            "id": "TX-MALFORMED-NO-AMOUNT",
                            "posted": 1733300000_i64
                        },
                        {
                            "id": "TX-HEALTHY",
                            "posted": 1733300100_i64,
                            "amount": "-5.00",
                            "description": "Healthy Sibling"
                        }
                    ]
                }]
            }))
        }),
    );

    let base_url = spawn_mock_server(app).await;
    let host_port = base_url.strip_prefix("http://").expect("http");

    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let source = IngestSourceConfig {
        slug: "sf-b1".to_owned(),
        display_name: "SF B1".to_owned(),
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };

    let cfg = SimplefinConfig::new(source, format!("http://u:p@{host_port}/simplefin")).expect("cfg");
    let poller = SimplefinPoller::new(cfg, sink).expect("poller");
    let stats = poller.poll().await.expect("poll");

    // Healthy sibling + null-description row must both ingest; bad rows skipped individually.
    assert_eq!(stats.items_ingested, 2);
    assert_eq!(stats.errors.len(), 2);
    // SF5: Errors must NOT echo remote tx_id.
    assert!(stats.errors.iter().all(|e| !e.contains("TX-MS-BAD-SECRET-ID")));

    // Store must remain 100% readable (no +56896-... timestamp written to SQLite!).
    let txs = store
        .query_transactions(&LedgerFilter::default())
        .await
        .expect("store must remain readable");
    assert_eq!(txs.len(), 2);
    assert!(txs.iter().any(|t| t.merchant == "Null Desc Merchant" && t.amount_cents == -1525));
    assert!(txs.iter().any(|t| t.merchant == "Healthy Sibling" && t.amount_cents == -500));

    // Cursor must NOT advance when errors occurred.
    assert!(store.get_sync_cursor("sf-b1").await.expect("cursor").is_none());
}

#[tokio::test]
async fn b2_simplefin_lookback_recovers_lagging_bank_b_empty_first_sync_and_upstream_errors() {
    #[derive(Default)]
    struct LaggingMockState {
        poll_num: usize,
    }

    let state = Arc::new(Mutex::new(LaggingMockState::default()));
    let bank_a_ts: i64 = 1733500000;
    let bank_b_lagging_ts: i64 = bank_a_ts - 3 * 24 * 60 * 60; // 3 days earlier (within 7d lookback)
    let bank_a_later_ts: i64 = bank_a_ts + 3600;

    let app = Router::new()
        .route(
            "/simplefin/accounts",
            get(
                move |State(st): State<Arc<Mutex<LaggingMockState>>>,
                      Query(params): Query<HashMap<String, String>>| async move {
                    let poll_num = {
                        let mut guard = st.lock().expect("lock");
                        guard.poll_num += 1;
                        guard.poll_num
                    };
                    let start_date = params.get("start-date").and_then(|s| s.parse::<i64>().ok());

                    match poll_num {
                        // Poll 1: Empty first sync -> must NOT create a cursor!
                        1 => Json(json!({ "errors": [], "accounts": [] })),
                        // Poll 2: Bank A posts at T; Bank B has not settled yet.
                        2 => Json(json!({
                            "errors": [],
                            "accounts": [{
                                "id": "BANK-A",
                                "name": "Bank A",
                                "currency": "USD",
                                "transactions": [{
                                    "id": "A-1",
                                    "posted": bank_a_ts,
                                    "amount": "-20.00",
                                    "description": "Bank A Coffee"
                                }]
                            }]
                        })),
                        // Poll 3: Bank B settles lagging tx at T - 3d. Server honors start-date!
                        3 => {
                            let mut bank_b_txs = Vec::new();
                            if start_date.is_none_or(|sd| bank_b_lagging_ts >= sd) {
                                bank_b_txs.push(json!({
                                    "id": "B-LAGGING-1",
                                    "posted": bank_b_lagging_ts,
                                    "amount": "-99.00",
                                    "description": "Bank B Lagging Settlement"
                                }));
                            }
                            Json(json!({
                                "errors": [],
                                "accounts": [{
                                    "id": "BANK-B",
                                    "name": "Bank B",
                                    "currency": "USD",
                                    "transactions": bank_b_txs
                                }]
                            }))
                        }
                        // Poll 4: Upstream error reported -> must NOT advance cursor!
                        _ => Json(json!({
                            "errors": ["Connection to Bank B needs re-authentication"],
                            "accounts": [{
                                "id": "BANK-A",
                                "name": "Bank A",
                                "currency": "USD",
                                "transactions": [{
                                    "id": "A-2",
                                    "posted": bank_a_later_ts,
                                    "amount": "-12.00",
                                    "description": "Bank A Later"
                                }]
                            }]
                        })),
                    }
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let base_url = spawn_mock_server(app).await;
    let host_port = base_url.strip_prefix("http://").expect("http");

    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let source = IngestSourceConfig {
        slug: "sf-b2".to_owned(),
        display_name: "SF B2".to_owned(),
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };
    let cfg = SimplefinConfig::new(source, format!("http://u:p@{host_port}/simplefin")).expect("cfg");
    let poller = SimplefinPoller::new(cfg, sink).expect("poller");

    // Poll 1: Empty first sync must NOT create a cursor.
    let s1 = poller.poll().await.expect("poll 1");
    assert_eq!(s1.items_ingested, 0);
    assert!(s1.errors.is_empty());
    assert!(
        store.get_sync_cursor("sf-b2").await.expect("cursor").is_none(),
        "empty first sync must not create a cursor"
    );

    // Poll 2: Bank A ingests and creates cursor at bank_a_ts.
    let s2 = poller.poll().await.expect("poll 2");
    assert_eq!(s2.items_ingested, 1);
    let c2 = store
        .get_sync_cursor("sf-b2")
        .await
        .expect("cursor")
        .expect("exists");
    assert!(c2.cursor.contains(&bank_a_ts.to_string()));

    // Poll 3: 7-day lookback recovers Bank B's lagging tx settled 3 days before Bank A's watermark.
    let s3 = poller.poll().await.expect("poll 3");
    assert_eq!(s3.items_ingested, 1);
    let txs = store
        .query_transactions(&LedgerFilter::default())
        .await
        .expect("query");
    assert!(txs
        .iter()
        .any(|t| t.merchant == "Bank B Lagging Settlement" && t.amount_cents == -9900));

    // Poll 4: Non-empty payload.errors surfaces sanitized error and holds cursor at bank_a_ts.
    let s4 = poller.poll().await.expect("poll 4");
    assert!(!s4.errors.is_empty());
    assert!(s4
        .errors
        .iter()
        .any(|e| e.contains("1 upstream error(s)")));
    let c4 = store
        .get_sync_cursor("sf-b2")
        .await
        .expect("cursor")
        .expect("exists");
    assert!(
        c4.cursor.contains(&bank_a_ts.to_string()),
        "cursor must not advance when payload.errors is non-empty"
    );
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
                                        "queryState": "q-only-state",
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

                    // Call 3: SF6 — server omits Email/get response; must fail without advancing cursor!
                    let resp = json!({
                        "methodResponses": [
                            [
                                "Email/changes",
                                {
                                    "accountId": "u1234",
                                    "oldState": since_state.unwrap_or_default(),
                                    "newState": "state-3-should-not-save",
                                    "hasMoreChanges": false,
                                    "created": ["M4"]
                                },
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

    // Poll 3 (SF6): Missing Email/get must return an error and keep cursor at state-2.
    assert!(poller.poll().await.is_err());
    let cursor3 = store
        .get_sync_cursor("fastmail-inbox")
        .await
        .expect("cursor 3")
        .expect("exists");
    assert!(cursor3.cursor.contains("state-2"));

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

    let st = state.lock().expect("lock");
    assert_eq!(st.observed_methods[0], vec!["Email/query", "Email/get"]);
    assert_eq!(st.observed_methods[1], vec!["Email/changes", "Email/get"]);
    assert_eq!(st.observed_since_states[1].as_deref(), Some("state-1"));
}

#[tokio::test]
async fn b1_jmap_extreme_received_at_overflow_skipped_without_poisoning_store() {
    let app = Router::new().route(
        "/jmap",
        post(|| async {
            Json(json!({
                "methodResponses": [
                    [
                        "Email/query",
                        { "accountId": "u1", "ids": ["BAD-TS", "GOOD-TS"] },
                        "q1"
                    ],
                    [
                        "Email/get",
                        {
                            "accountId": "u1",
                            "state": "s-overflow",
                            "list": [
                                {
                                    "id": "BAD-TS",
                                    "subject": "Year 10000 Overflow",
                                    "receivedAt": "9999-12-31T23:59:59-23:00",
                                    "preview": "Normalizes to 10000-01-01T22:59:59Z"
                                },
                                {
                                    "id": "GOOD-TS",
                                    "subject": "Healthy Email",
                                    "receivedAt": "2026-12-04T12:00:00Z",
                                    "preview": "Normal body"
                                }
                            ]
                        },
                        "g1"
                    ]
                ]
            }))
        }),
    );

    let base_url = spawn_mock_server(app).await;
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let source = IngestSourceConfig {
        slug: "jmap-b1".to_owned(),
        display_name: "JMAP B1".to_owned(),
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };

    let cfg = JmapMailConfig::new(source, format!("{base_url}/jmap"), "u1", "tok-1").expect("cfg");
    let poller = JmapMailPoller::new(cfg, sink).expect("poller");
    let stats = poller.poll().await.expect("poll");

    assert_eq!(stats.items_ingested, 1);
    assert_eq!(stats.errors.len(), 1);

    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Email),
            ..Default::default()
        })
        .await
        .expect("store must remain readable");
    assert_eq!(captures.len(), 1);
    assert!(captures[0].content.contains("Healthy Email"));

    // Cursor must not advance on errored batch.
    assert!(store.get_sync_cursor("jmap-b1").await.expect("cursor").is_none());
}

#[tokio::test]
async fn b4_jmap_cannot_calculate_changes_backfill_500_messages_and_has_more_changes_pagination() {
    struct PaginatedMailServer {
        /// All emails ordered newest-first (`receivedAt` descending).
        emails: Vec<Value>,
        /// Incremental changelog: `(state_after, email_id)`
        changes_mode_expired: bool,
    }

    let now = Utc::now();
    // Initial 1 message at T - 24h so we establish state "s-0".
    let initial_email = json!({
        "id": "INIT-0",
        "subject": "Initial Message",
        "receivedAt": (now - ChronoDuration::hours(24)).to_rfc3339(),
        "preview": "Before offline window"
    });

    let server_state = Arc::new(Mutex::new(PaginatedMailServer {
        emails: vec![initial_email],
        changes_mode_expired: false,
    }));

    let app = Router::new()
        .route(
            "/jmap",
            post(
                move |State(st): State<Arc<Mutex<PaginatedMailServer>>>,
                      Json(body): Json<Value>| async move {
                    let calls = body["methodCalls"].as_array().cloned().unwrap_or_default();
                    let first_method = calls
                        .first()
                        .and_then(|c| c.get(0))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let first_args = calls.first().and_then(|c| c.get(1)).cloned().unwrap_or(json!({}));

                    let guard = st.lock().expect("lock");
                    let total = guard.emails.len();

                    if first_method == "Email/query" {
                        let position = first_args
                            .get("position")
                            .and_then(Value::as_u64)
                            .unwrap_or(0) as usize;
                        let limit = first_args
                            .get("limit")
                            .and_then(Value::as_u64)
                            .unwrap_or(50) as usize;

                        let page: Vec<Value> = guard
                            .emails
                            .iter()
                            .skip(position)
                            .take(limit)
                            .cloned()
                            .collect();
                        let ids: Vec<String> = page
                            .iter()
                            .filter_map(|e| e["id"].as_str().map(str::to_owned))
                            .collect();

                        return Json(json!({
                            "methodResponses": [
                                [
                                    "Email/query",
                                    {
                                        "accountId": "u1",
                                        "position": position,
                                        "ids": ids
                                    },
                                    "q1"
                                ],
                                [
                                    "Email/get",
                                    {
                                        "accountId": "u1",
                                        "state": format!("s-{total}"),
                                        "list": page
                                    },
                                    "g1"
                                ]
                            ]
                        }));
                    }

                    if first_method == "Email/changes" {
                        if guard.changes_mode_expired {
                            return Json(json!({
                                "methodResponses": [
                                    [
                                        "error",
                                        { "type": "cannotCalculateChanges" },
                                        "c1"
                                    ]
                                ]
                            }));
                        }

                        let since_state = first_args
                            .get("sinceState")
                            .and_then(Value::as_str)
                            .unwrap_or("s-0");
                        let max_changes = first_args
                            .get("maxChanges")
                            .and_then(Value::as_u64)
                            .unwrap_or(50) as usize;

                        let prev_count: usize = since_state
                            .strip_prefix("s-")
                            .and_then(|n| n.parse().ok())
                            .unwrap_or(0);
                        let remaining = total.saturating_sub(prev_count);
                        let take_count = remaining.min(max_changes);
                        let new_count = prev_count + take_count;
                        let has_more = new_count < total;

                        // Emails are stored newest-first; the newly added slice since `prev_count`
                        // corresponds to indices `[total - new_count .. total - prev_count]`.
                        let start_idx = total - new_count;
                        let end_idx = total - prev_count;
                        let slice: Vec<Value> = guard.emails[start_idx..end_idx].to_vec();
                        let created: Vec<String> = slice
                            .iter()
                            .filter_map(|e| e["id"].as_str().map(str::to_owned))
                            .collect();

                        return Json(json!({
                            "methodResponses": [
                                [
                                    "Email/changes",
                                    {
                                        "accountId": "u1",
                                        "oldState": since_state,
                                        "newState": format!("s-{new_count}"),
                                        "hasMoreChanges": has_more,
                                        "created": created,
                                        "updated": [],
                                        "destroyed": []
                                    },
                                    "c1"
                                ],
                                [
                                    "Email/get",
                                    {
                                        "accountId": "u1",
                                        "state": format!("s-{new_count}"),
                                        "list": slice
                                    },
                                    "g1"
                                ]
                            ]
                        }));
                    }

                    Json(json!({ "methodResponses": [] }))
                },
            ),
        )
        .with_state(Arc::clone(&server_state));

    let base_url = spawn_mock_server(app).await;
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let source = IngestSourceConfig {
        slug: "jmap-b4".to_owned(),
        display_name: "JMAP B4".to_owned(),
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };

    let cfg = JmapMailConfig::new(source, format!("{base_url}/jmap"), "u1", "tok-b4")
        .expect("cfg")
        .with_max_messages_per_poll(50);
    let poller = JmapMailPoller::new(cfg, sink).expect("poller");

    // Step 1: Initial poll establishes cursor at "s-1".
    let s1 = poller.poll().await.expect("initial poll");
    assert_eq!(s1.items_ingested, 1);

    // Step 2 (hasMoreChanges pagination): 125 new messages arrive -> 3 pages of 50, 50, 25.
    {
        let mut guard = server_state.lock().expect("lock");
        let mut new_msgs = Vec::with_capacity(125);
        for i in (0..125).rev() {
            new_msgs.push(json!({
                "id": format!("INC-{i}"),
                "subject": format!("Incremental #{i}"),
                "receivedAt": (now - ChronoDuration::minutes(125 - i)).to_rfc3339(),
                "preview": "hasMoreChanges test"
            }));
        }
        new_msgs.append(&mut guard.emails);
        guard.emails = new_msgs;
    }

    let s2 = poller.poll().await.expect("hasMoreChanges poll");
    assert_eq!(s2.items_ingested, 125);
    assert!(s2.errors.is_empty());
    let c2 = store
        .get_sync_cursor("jmap-b4")
        .await
        .expect("cursor")
        .expect("exists");
    assert!(c2.cursor.contains("\"s-126\""));

    // Step 3 (B4 cannotCalculateChanges backfill): 500 new messages arrive while offline and state expires.
    {
        let mut guard = server_state.lock().expect("lock");
        let mut offline_msgs = Vec::with_capacity(500);
        for i in (0..500).rev() {
            offline_msgs.push(json!({
                "id": format!("BACKFILL-{i}"),
                "subject": format!("Backfill #{i}"),
                "receivedAt": (now + ChronoDuration::seconds(i + 1)).to_rfc3339(),
                "preview": "cannotCalculateChanges backfill"
            }));
        }
        offline_msgs.append(&mut guard.emails);
        guard.emails = offline_msgs;
        guard.changes_mode_expired = true;
    }

    let s3 = poller.poll().await.expect("backfill poll");
    assert_eq!(
        s3.items_ingested, 500,
        "all 500 offline messages must be recovered with 0 dropped"
    );
    assert!(s3.errors.is_empty());

    let c3 = store
        .get_sync_cursor("jmap-b4")
        .await
        .expect("cursor")
        .expect("exists");
    assert!(c3.cursor.contains("\"s-626\""));

    let total_stored = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Email),
            limit: Some(1000),
            ..Default::default()
        })
        .await
        .expect("list");
    assert_eq!(total_stored.len(), 626);
}

#[tokio::test]
async fn b4_r1_jmap_backfill_handles_server_capped_page_size() {
    struct CappedQueryServer {
        emails: Vec<Value>,
        expired: bool,
    }

    let now = Utc::now();
    let initial = json!({
        "id": "INIT-CAP",
        "subject": "Initial",
        "receivedAt": (now - ChronoDuration::hours(12)).to_rfc3339(),
        "preview": "initial"
    });
    let state = Arc::new(Mutex::new(CappedQueryServer {
        emails: vec![initial],
        expired: false,
    }));

    let app = Router::new()
        .route(
            "/jmap",
            post(
                move |State(st): State<Arc<Mutex<CappedQueryServer>>>,
                      Json(body): Json<Value>| async move {
                    let calls = body["methodCalls"].as_array().cloned().unwrap_or_default();
                    let method = calls
                        .first()
                        .and_then(|c| c.get(0))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let args = calls.first().and_then(|c| c.get(1)).cloned().unwrap_or(json!({}));
                    let guard = st.lock().expect("lock");
                    let total = guard.emails.len();

                    if method == "Email/changes" && guard.expired {
                        return Json(json!({
                            "methodResponses": [[ "error", { "type": "cannotCalculateChanges" }, "c1" ]]
                        }));
                    }

                    let position = args.get("position").and_then(Value::as_u64).unwrap_or(0) as usize;
                    // RFC 8620 §5.5: Server caps page size to 25 even when client requests 50,
                    // and omits `total` so client must keep paging until empty page or cutoff.
                    let server_cap = 25usize;
                    let req_limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
                    let page_size = req_limit.min(server_cap);

                    let page: Vec<Value> = guard
                        .emails
                        .iter()
                        .skip(position)
                        .take(page_size)
                        .cloned()
                        .collect();
                    let ids: Vec<String> = page
                        .iter()
                        .filter_map(|e| e["id"].as_str().map(str::to_owned))
                        .collect();

                    Json(json!({
                        "methodResponses": [
                            ["Email/query", { "accountId": "u1", "position": position, "ids": ids }, "q1"],
                            ["Email/get", { "accountId": "u1", "state": format!("sc-{total}"), "list": page }, "g1"]
                        ]
                    }))
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let base_url = spawn_mock_server(app).await;
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let source = IngestSourceConfig {
        slug: "jmap-b4-r1".to_owned(),
        display_name: "JMAP B4-R1".to_owned(),
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };

    let cfg = JmapMailConfig::new(source, format!("{base_url}/jmap"), "u1", "tok-r1")
        .expect("cfg")
        .with_max_messages_per_poll(50);
    let poller = JmapMailPoller::new(cfg, sink).expect("poller");

    assert_eq!(poller.poll().await.expect("initial").items_ingested, 1);

    // 110 messages arrive while offline and state expires; server caps query pages to 25.
    {
        let mut guard = state.lock().expect("lock");
        let mut msgs = Vec::with_capacity(110);
        for i in (0..110).rev() {
            msgs.push(json!({
                "id": format!("CAP-{i}"),
                "subject": format!("Capped #{i}"),
                "receivedAt": (now + ChronoDuration::seconds(i + 1)).to_rfc3339(),
                "preview": "server-capped page test"
            }));
        }
        msgs.append(&mut guard.emails);
        guard.emails = msgs;
        guard.expired = true;
    }

    let stats = poller.poll().await.expect("backfill with server cap");
    assert_eq!(
        stats.items_ingested, 110,
        "all 110 messages must be recovered even when server caps page size to 25"
    );
    assert!(stats.errors.is_empty());
}

#[tokio::test]
async fn b4_r2_interrupted_has_more_changes_preserves_last_synced_at_for_backfill() {
    struct InterruptedServer {
        emails: Vec<Value>,
        changes_calls: usize,
        expired: bool,
    }

    let now = Utc::now();
    // Pre-seed cursor with `last_synced_at` = 6 hours ago.
    let old_synced_at = now - ChronoDuration::hours(6);

    // 40 messages arrived between 5h ago and 2h ago (all newer than old_synced_at,
    // all OLDER than `now - 1h`!).
    // Page 1 of Email/changes returns the newest 20 (3h..2h ago) with hasMoreChanges=true.
    // Page 2 of Email/changes fails with HTTP 503.
    // On the next poll, state has expired (`cannotCalculateChanges`).
    // If page 1 had overwritten `last_synced_at` with `now`, the cutoff `now - 1h` would
    // stop backfill before reaching the remaining 20 messages from 5h..4h ago!
    let mut emails = Vec::with_capacity(40);
    for i in (0..40).rev() {
        // i = 39 -> 2h ago (newest), i = 0 -> 5h15m ago (oldest)
        let mins_ago = 120 + (39 - i) * 5;
        emails.push(json!({
            "id": format!("INT-{i}"),
            "subject": format!("Interrupted #{i}"),
            "receivedAt": (now - ChronoDuration::minutes(mins_ago)).to_rfc3339(),
            "preview": "interrupted pagination test"
        }));
    }

    let server_state = Arc::new(Mutex::new(InterruptedServer {
        emails,
        changes_calls: 0,
        expired: false,
    }));

    let app = Router::new()
        .route(
            "/jmap",
            post(
                move |State(st): State<Arc<Mutex<InterruptedServer>>>,
                      Json(body): Json<Value>| async move {
                    let calls = body["methodCalls"].as_array().cloned().unwrap_or_default();
                    let method = calls
                        .first()
                        .and_then(|c| c.get(0))
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let args = calls.first().and_then(|c| c.get(1)).cloned().unwrap_or(json!({}));

                    let mut guard = st.lock().expect("lock");
                    if method == "Email/changes" {
                        if guard.expired {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "methodResponses": [[ "error", { "type": "cannotCalculateChanges" }, "c1" ]]
                                })),
                            )
                                .into_response();
                        }
                        guard.changes_calls += 1;
                        if guard.changes_calls == 1 {
                            let slice = guard.emails[0..20].to_vec();
                            let created: Vec<String> = slice
                                .iter()
                                .filter_map(|e| e["id"].as_str().map(str::to_owned))
                                .collect();
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "methodResponses": [
                                        [
                                            "Email/changes",
                                            {
                                                "accountId": "u1",
                                                "oldState": "s-old",
                                                "newState": "s-mid",
                                                "hasMoreChanges": true,
                                                "created": created
                                            },
                                            "c1"
                                        ],
                                        [
                                            "Email/get",
                                            { "accountId": "u1", "state": "s-mid", "list": slice },
                                            "g1"
                                        ]
                                    ]
                                })),
                            )
                                .into_response();
                        }
                        // Page 2 fails with 503 and expires state for the next poll.
                        guard.expired = true;
                        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({}))).into_response();
                    }

                    // Backfill Email/query + Email/get
                    let position = args.get("position").and_then(Value::as_u64).unwrap_or(0) as usize;
                    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
                    let page: Vec<Value> = guard
                        .emails
                        .iter()
                        .skip(position)
                        .take(limit)
                        .cloned()
                        .collect();
                    let ids: Vec<String> = page
                        .iter()
                        .filter_map(|e| e["id"].as_str().map(str::to_owned))
                        .collect();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "methodResponses": [
                                ["Email/query", { "accountId": "u1", "position": position, "ids": ids, "total": guard.emails.len() }, "q1"],
                                ["Email/get", { "accountId": "u1", "state": "s-recovered", "list": page }, "g1"]
                            ]
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .with_state(Arc::clone(&server_state));

    let base_url = spawn_mock_server(app).await;
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let source = IngestSourceConfig {
        slug: "jmap-b4-r2".to_owned(),
        display_name: "JMAP B4-R2".to_owned(),
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };

    let cfg = JmapMailConfig::new(source.clone(), format!("{base_url}/jmap"), "u1", "tok-r2")
        .expect("cfg")
        .with_max_messages_per_poll(20);
    let poller = JmapMailPoller::new(cfg, Arc::clone(&sink)).expect("poller");

    // Seed initial cursor via a quick poll, then backdate its `last_synced_at` to 6h ago.
    // To get the exact scope_hash, run a helper initial state by directly backdating after setting up
    // a matching cursor from a temporary seed poll — or simply seed with a matching initial poll!
    // Here we compute the cursor by running poll() with expired=false? Wait: let's insert a cursor
    // via a 1-step initial poll against a tiny helper or backdate after poll 1!
    // Even simpler: start with a seeded cursor from a first poll on an empty server? No, we can
    // seed using `poller` by first setting `expired = true`? No, without a cursor `poller` calls Email/query!
    // So let's let poll 0 run when `emails` is empty, then populate `emails` and backdate `last_synced_at`!
    let saved_emails = {
        let mut guard = server_state.lock().expect("lock");
        std::mem::take(&mut guard.emails)
    };
    let _ = poller.poll().await.expect("seed cursor");
    // Backdate cursor `last_synced_at` to 6 hours ago and restore the 40 offline emails.
    let mut seeded = store
        .get_sync_cursor("jmap-b4-r2")
        .await
        .expect("get")
        .expect("seeded");
    seeded.last_synced_at = old_synced_at;
    store.upsert_sync_cursor(&seeded).await.expect("backdate");
    {
        let mut guard = server_state.lock().expect("lock");
        guard.emails = saved_emails;
    }

    // Poll 1: page 1 succeeds (20 msgs, hasMoreChanges=true), page 2 fails with 503.
    assert!(poller.poll().await.is_err());

    // Verify `last_synced_at` was preserved at `old_synced_at` (NOT overwritten with `now`)!
    let mid_cursor = store
        .get_sync_cursor("jmap-b4-r2")
        .await
        .expect("get mid")
        .expect("mid exists");
    assert!(mid_cursor.cursor.contains("\"s-mid\""));
    assert_eq!(mid_cursor.last_synced_at, old_synced_at);

    // Poll 2: `cannotCalculateChanges` triggers backfill using preserved `old_synced_at`.
    // All remaining 20 older messages must be recovered (total 40 stored, 0 dropped).
    let stats = poller.poll().await.expect("backfill recovery");
    assert_eq!(stats.items_ingested, 20);
    assert!(stats.errors.is_empty());

    let stored = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Email),
            limit: Some(100),
            ..Default::default()
        })
        .await
        .expect("list");
    assert_eq!(stored.len(), 40);
}

#[tokio::test]
async fn sf_a_simplefin_future_clamp_64_error_cap_scope_hash_resets_and_ics_bom() {
    // 1. UTF-8 BOM-prefixed .ics parses cleanly.
    let bom_ics = "\u{feff}BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:bom-1\r\nSUMMARY:BOM Event\r\nDTSTART:20261205T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let bom_events = parse_ics_events(bom_ics).expect("BOM .ics must parse");
    assert_eq!(bom_events.len(), 1);
    assert_eq!(bom_events[0].summary, "BOM Event");

    // 2. SimpleFIN future-epoch clamp (<= now), 64-error cap, and scope_hash mismatch reset.
    let seen_start_dates = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let future_epoch = (Utc::now() + ChronoDuration::days(365)).timestamp();

    let app = Router::new()
        .route(
            "/sf-future/accounts",
            get(
                move |State(dates): State<Arc<Mutex<Vec<Option<String>>>>>,
                      Query(params): Query<HashMap<String, String>>| async move {
                    dates.lock().expect("lock").push(params.get("start-date").cloned());
                    Json(json!({
                        "errors": [],
                        "accounts": [{
                            "id": "ACT-F",
                            "name": "Future Bank",
                            "currency": "USD",
                            "transactions": [{
                                "id": "TX-FUT-1",
                                "posted": future_epoch,
                                "amount": "-10.00",
                                "description": "Future Dated"
                            }]
                        }]
                    }))
                },
            ),
        )
        .route(
            "/sf-errors/accounts",
            get(|| async {
                let mut txs = Vec::new();
                for i in 0..70 {
                    txs.push(json!({
                        "id": format!("BAD-{i}"),
                        "posted": 1733300000_i64,
                        "amount": "not-a-number"
                    }));
                }
                Json(json!({
                    "errors": [],
                    "accounts": [{
                        "id": "ACT-ERR",
                        "name": "Err Bank",
                        "currency": "USD",
                        "transactions": txs
                    }]
                }))
            }),
        )
        .route(
            "/jmap-scope",
            post(|Json(body): Json<Value>| async move {
                let method = body["methodCalls"][0][0].as_str().unwrap_or_default();
                assert_eq!(
                    method, "Email/query",
                    "mismatched account_id must reset cursor and run Email/query, not Email/changes"
                );
                Json(json!({
                    "methodResponses": [
                        ["Email/query", { "accountId": "u-new", "ids": [] }, "q1"],
                        ["Email/get", { "accountId": "u-new", "state": "s-new", "list": [] }, "g1"]
                    ]
                }))
            }),
        )
        .with_state(Arc::clone(&seen_start_dates));

    let base_url = spawn_mock_server(app).await;
    let host_port = base_url.strip_prefix("http://").expect("http");
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));

    // Future epoch must be clamped to <= now in sync_cursors.
    let sf_source = IngestSourceConfig {
        slug: "sf-scope".to_owned(),
        display_name: "SF Scope".to_owned(),
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };
    let before_poll = Utc::now().timestamp();
    let cfg1 = SimplefinConfig::new(
        sf_source.clone(),
        format!("http://user1:pass1@{host_port}/sf-future"),
    )
    .expect("cfg1");
    let poller1 = SimplefinPoller::new(cfg1, Arc::clone(&sink)).expect("poller1");
    let stats1 = poller1.poll().await.expect("poll1");
    let after_poll = Utc::now().timestamp();
    assert_eq!(stats1.items_ingested, 1);

    let cursor1 = store
        .get_sync_cursor("sf-scope")
        .await
        .expect("cursor")
        .expect("exists");
    let parsed_cursor: Value = serde_json::from_str(&cursor1.cursor).expect("json");
    let saved_start = parsed_cursor["start_date"].as_i64().expect("start_date");
    assert!(
        saved_start >= before_poll && saved_start <= after_poll,
        "future epoch {future_epoch} must be clamped to <= now ({before_poll}..={after_poll}), got {saved_start}"
    );

    // Changing SimpleFIN credentials/scope under same slug must ignore stale cursor (no ?start-date).
    let cfg2 = SimplefinConfig::new(
        sf_source.clone(),
        format!("http://user2:pass2@{host_port}/sf-future"),
    )
    .expect("cfg2");
    let poller2 = SimplefinPoller::new(cfg2, Arc::clone(&sink)).expect("poller2");
    let _ = poller2.poll().await.expect("poll2");
    let recorded_dates = seen_start_dates.lock().expect("lock").clone();
    assert_eq!(recorded_dates, vec![None, None]);

    // 70 bad rows must be capped at MAX_POLL_ERRORS (64) + 1 suppression summary = 65.
    let err_source = IngestSourceConfig {
        slug: "sf-err-cap".to_owned(),
        ..sf_source
    };
    let err_cfg = SimplefinConfig::new(
        err_source,
        format!("http://u:p@{host_port}/sf-errors"),
    )
    .expect("err cfg");
    let err_poller = SimplefinPoller::new(err_cfg, Arc::clone(&sink)).expect("err poller");
    let err_stats = err_poller.poll().await.expect("err poll");
    assert_eq!(err_stats.errors.len(), MAX_POLL_ERRORS + 1);
    assert!(err_stats
        .errors
        .last()
        .expect("summary")
        .contains("6 additional error(s) suppressed"));

    // JMAP scope_hash mismatch reset: pre-seed cursor for account "u-old", poll with "u-new".
    let jmap_source = IngestSourceConfig {
        slug: "jmap-scope".to_owned(),
        display_name: "JMAP Scope".to_owned(),
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };
    let now = Utc::now();
    store
        .upsert_sync_cursor(&SyncCursor {
            source_slug: "jmap-scope".to_owned(),
            cursor: r#"{"kind":"jmap","scope_hash":"stale-hash-from-u-old","state":"s-old"}"#
                .to_owned(),
            last_synced_at: now,
            updated_at: now,
        })
        .await
        .expect("seed stale jmap cursor");

    let jmap_cfg = JmapMailConfig::new(
        jmap_source,
        format!("{base_url}/jmap-scope"),
        "u-new",
        "tok-scope",
    )
    .expect("jmap cfg");
    let jmap_poller = JmapMailPoller::new(jmap_cfg, sink).expect("jmap poller");
    let jmap_stats = jmap_poller.poll().await.expect("jmap poll with reset");
    assert!(jmap_stats.errors.is_empty());
}

#[tokio::test]
async fn jmap_session_poller_discovers_api_url_and_polls_messages() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use core_connectors::{JmapSessionConfig, JmapSessionPoller};

    let session_hits = Arc::new(AtomicUsize::new(0));
    let session_hits_clone = Arc::clone(&session_hits);
    let api_url_slot = Arc::new(tokio::sync::RwLock::new(String::new()));
    let api_url_for_session = Arc::clone(&api_url_slot);

    let app = Router::new()
        .route(
            "/jmap/session",
            get(move |headers: axum::http::HeaderMap| {
                let hits = Arc::clone(&session_hits_clone);
                let api_url_slot = Arc::clone(&api_url_for_session);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok());
                    if auth != Some("Bearer session-tok") {
                        return (StatusCode::UNAUTHORIZED, Json(json!({}))).into_response();
                    }
                    let api_url = api_url_slot.read().await.clone();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "apiUrl": api_url,
                            "primaryAccounts": {
                                "urn:ietf:params:jmap:mail": "acct-primary"
                            }
                        })),
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/jmap/api",
            post(|| async {
                Json(json!({
                    "methodResponses": [
                        ["Email/query", {
                            "accountId": "acct-primary",
                            "queryState": "q1",
                            "ids": ["m1"]
                        }, "c0"],
                        ["Email/get", {
                            "accountId": "acct-primary",
                            "state": "state-1",
                            "list": [{
                                "id": "m1",
                                "threadId": "t1",
                                "subject": "Hello via Session Discovery",
                                "from": [{"name": "Alice", "email": "alice@example.com"}],
                                "to": [{"name": "Bob", "email": "bob@example.com"}],
                                "receivedAt": "2026-12-04T12:00:00Z",
                                "preview": "Discovered cleanly",
                                "hasAttachment": false
                            }]
                        }, "c1"]
                    ]
                }))
            }),
        );

    let base_url = spawn_mock_server(app).await;
    *api_url_slot.write().await = format!("{base_url}/jmap/api");

    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("store"));
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let source = IngestSourceConfig {
        slug: "jmap-session-test".to_owned(),
        display_name: "JMAP Session Test".to_owned(),
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        enabled: true,
    };
    let cfg = JmapSessionConfig::new(source, format!("{base_url}/jmap/session"), "session-tok")
        .expect("cfg");
    let poller = JmapSessionPoller::new(cfg, sink).expect("poller");

    let stats = poller.poll().await.expect("poll 1");
    assert_eq!(stats.items_ingested, 1);
    assert!(stats.errors.is_empty());
    assert_eq!(session_hits.load(Ordering::SeqCst), 1);

    // Cursor was persisted and appears in list_sync_cursor_statuses.
    let statuses = store.list_sync_cursor_statuses().await.expect("statuses");
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].source_slug, "jmap-session-test");
}
