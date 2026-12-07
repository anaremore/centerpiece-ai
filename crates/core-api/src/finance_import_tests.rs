//! Issue #76: `POST /api/v1/finance/import`, from this machine and from paired devices.

use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use core_connectors::MAX_FINANCE_IMPORT_BYTES;
use core_router::{ModelRouter, RouterConfig};
use core_store::{AuditFilter, AuditStore, LedgerFilter, LedgerStore, MemoryFilter, MemoryStore, SqliteStore, StoreKey};
use core_types::{DomainTag, PrivacyPolicy, TrustTaint};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use crate::{auth, AppState};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const PATH: &str = "/api/v1/finance/import";

const OFX: &str = "OFXHEADER:100\nDATA:OFXSGML\nVERSION:102\n\n\
<OFX><SIGNONMSGSRSV1><SONRS><FI><ORG>Test Bank</FI></SONRS></SIGNONMSGSRSV1>\
<BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>USD<BANKACCTFROM><BANKID>1<ACCTID>99887766<ACCTTYPE>SAVINGS</BANKACCTFROM>\
<BANKTRANLIST><STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20261103<TRNAMT>-12.50<FITID>f-1<NAME>BOOKSHOP</STMTTRN>\
<STMTTRN><TRNTYPE>CREDIT<DTPOSTED>20261104<TRNAMT>40.00<FITID>f-2<NAME>INTEREST</STMTTRN></BANKTRANLIST>\
<LEDGERBAL><BALAMT>1000.00<DTASOF>20261130</LEDGERBAL></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>";

async fn state() -> AppState {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([76; 32])).expect("store"));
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

async fn post_raw(state: &AppState, from: Caller, body: String) -> (StatusCode, Value) {
    let mut request = Request::builder().method(Method::POST).uri(PATH).header(header::CONTENT_TYPE, "application/json");
    if matches!(from, Caller::Local) {
        request = request
            .header(header::HOST, "127.0.0.1:8420")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    }
    let mut request = request.body(Body::from(body)).expect("request");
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

async fn post(state: &AppState, from: Caller, body: Value) -> (StatusCode, Value) {
    post_raw(state, from, body.to_string()).await
}

/// Fails without the route (404). An OFX statement is stored as Finance + untrusted transactions
/// and a balance memory; importing it again stores nothing; the audit event has counts only.
#[tokio::test]
async fn an_ofx_statement_is_imported_once_as_untrusted_finance() {
    let state = state().await;
    let (status, body) = post(&state, Caller::Local, json!({ "filename": "savings.qfx", "content": OFX })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["format"], "ofx");
    assert_eq!(body["transactions"], 2);
    assert_eq!(body["balances"], 1);
    assert_eq!(body["stored"], 3);
    assert_eq!(body["duplicates"], 0);

    let txs = state.store.query_transactions(&LedgerFilter::default()).await.expect("ledger");
    assert_eq!(txs.len(), 2);
    for tx in &txs {
        assert_eq!(tx.domain, DomainTag::Finance);
        assert_eq!(tx.trust, TrustTaint::UntrustedExternal);
        assert_eq!(tx.account, "Test Bank savings \u{2022}\u{2022}7766");
    }
    let memories = state.store.list_memories(&MemoryFilter::default()).await.expect("memories");
    assert_eq!(memories.len(), 1);
    assert_eq!(memories[0].domain, DomainTag::Finance);
    assert_eq!(memories[0].trust, TrustTaint::UntrustedExternal);

    let (status, again) = post(&state, Caller::Local, json!({ "content": OFX })).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["stored"], 0);
    assert_eq!(again["duplicates"], 3);

    let events = state
        .store
        .query_audit_events(&AuditFilter { event_type: Some("finance_import".to_owned()), ..AuditFilter::default() })
        .await
        .expect("audit");
    assert_eq!(events.len(), 2);
    for event in &events {
        assert_eq!(event.trust, TrustTaint::UntrustedExternal);
        for secret in ["BOOKSHOP", "99887766", "7766", "1000.00"] {
            assert!(!event.detail_json.contains(secret), "{}", event.detail_json);
        }
    }
}

/// A split Debit/Credit bank CSV from a paired device lands in the named account with signed cents.
#[tokio::test]
async fn a_split_debit_credit_csv_imports_from_a_paired_device() {
    let state = state().await;
    let device = Caller::Device(Uuid::new_v4());
    let csv = "Date,Description,Withdrawals,Deposits\n11/02/2026,Gym,30.00,\n11/03/2026,Refund,,12.34\n";
    let (status, body) = post(&state, device, json!({ "filename": "export.csv", "content": csv, "account": "Joint" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["format"], "bank_csv");
    assert_eq!(body["stored"], 2);
    let txs = state.store.query_transactions(&LedgerFilter::default()).await.expect("ledger");
    let gym = txs.iter().find(|t| t.merchant == "Gym").expect("gym");
    assert_eq!(gym.amount_cents, -3000);
    assert_eq!(gym.account, "Joint");
    assert_eq!(gym.trust, TrustTaint::UntrustedExternal);
    assert_eq!(txs.iter().find(|t| t.merchant == "Refund").unwrap().amount_cents, 1234);
}

/// Nothing a caller sends can widen what is stored: extra fields (a domain, a trust), health
/// exports, empty, unreadable and oversized bodies are refused and store nothing.
#[tokio::test]
async fn refusals_store_nothing() {
    let state = state().await;
    let mfp = "Date,Meal,Calories\n2026-11-02,Lunch,500\n";
    for (body, expected) in [
        (json!({ "content": OFX, "trust": "trusted_user" }), StatusCode::BAD_REQUEST),
        (json!({ "content": OFX, "domain": "notes" }), StatusCode::BAD_REQUEST),
        (json!({ "content": mfp, "filename": "Nutrition-Summary.csv" }), StatusCode::BAD_REQUEST),
        (json!({ "content": "   " }), StatusCode::BAD_REQUEST),
        (json!({ "content": "hello,world\n1,2\n" }), StatusCode::BAD_REQUEST),
        (json!({ "content": "date,description,amount\nnot-a-date,x,1\n" }), StatusCode::BAD_REQUEST),
        (json!({ "filename": 7, "content": OFX }), StatusCode::BAD_REQUEST),
        (json!({ "content": OFX, "account": "x".repeat(65) }), StatusCode::BAD_REQUEST),
        (json!({ "content": "a".repeat(MAX_FINANCE_IMPORT_BYTES + 1) }), StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let (status, answer) = post(&state, Caller::Local, body.clone()).await;
        assert_eq!(status, expected, "{answer}");
    }
    let (status, _) = post_raw(&state, Caller::Local, "{not json".to_owned()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Bigger than the route's body limit: refused before it is buffered.
    let huge = format!("{{\"content\":\"{}\"}}", "a".repeat(super::MAX_FINANCE_IMPORT_BODY_BYTES));
    let (status, _) = post_raw(&state, Caller::Local, huge).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    assert!(state.store.query_transactions(&LedgerFilter::default()).await.expect("ledger").is_empty());
    assert!(state.store.list_memories(&MemoryFilter::default()).await.expect("memories").is_empty());
}

/// Issue #76: the read-only local folder / git repository connector has no MCP tool. Every tool
/// the daemon registers by itself is listed here; none may name a repository, a git operation or a
/// watched folder, so an injected README can never find a tool that edits, deletes or commits.
#[tokio::test]
async fn no_built_in_tool_touches_a_watched_folder_or_repository() {
    let state = state().await;
    crate::os_tools::register_personal_tools(state.mcp(), Arc::clone(&state.store)).await.expect("personal");
    crate::hue_tools::register_hue_tools(state.mcp(), Arc::clone(&state.hue)).await.expect("hue");
    crate::web_images::register_web_tools(state.mcp(), Arc::clone(&state.web_images), Arc::clone(&state.store))
        .await
        .expect("web");
    let tools = state.mcp.tools();
    assert!(!tools.is_empty(), "the built-in tools are registered");
    for tool in &tools {
        let name = format!("{}__{}", tool.server_id, tool.name).to_ascii_lowercase();
        for word in ["repo", "git", "folder", "directory", "write_file", "delete_file", "commit", "local_repo"] {
            assert!(!name.contains(word), "built-in tool {name} mentions {word}");
        }
    }
}
