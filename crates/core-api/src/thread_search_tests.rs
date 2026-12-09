//! Issue #68: `GET /api/v1/threads/search` and the cursor pages of `GET /api/v1/threads`, on this
//! machine and for paired devices (the E2EE relay's router, `remote_app`).

use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, Mutex as StdMutex};

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use core_router::{ModelRouter, RouterConfig};
use core_store::{AuditFilter, AuditStore, SqliteStore, StoreKey, ThreadStore};
use core_types::{ChatMessage, ChatRole, ChatThread, DomainTag, PrivacyPolicy, TrustTaint};
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

use super::*;

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const SECRET_QUERY: &str = "QuerySentinelMarmalade";

async fn state() -> (AppState, Arc<SqliteStore>) {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([0x68; 32])).expect("store"));
    let router = ModelRouter::new(
        RouterConfig::default(),
        PrivacyPolicy::default(),
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )
    .expect("router");
    let devices = DeviceService::load(
        Arc::clone(&store),
        PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: None,
        },
    )
    .await
    .expect("devices");
    let access = AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
    (
        AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access),
        store,
    )
}

/// `GET path` on this machine (bearer) or as a paired device (through `remote_app`).
async fn get(app: &Router, remote: bool, path: &str) -> (StatusCode, Value) {
    let mut request = Request::builder().method(Method::GET).uri(path);
    if !remote {
        request = request
            .header(header::HOST, "127.0.0.1:8420")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    }
    let mut request = request.body(Body::empty()).expect("request");
    if remote {
        request.extensions_mut().insert(auth::RemoteDevice(Uuid::new_v4()));
    }
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.expect("body");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

async fn thread(store: &SqliteStore, title: &str, minutes_ago: i64) -> ChatThread {
    let at = Utc::now() - Duration::minutes(minutes_ago);
    let thread = ChatThread {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        taint_domains: BTreeSet::new(),
        trust: TrustTaint::TrustedUser,
        locked_local: false,
        created_at: at,
        updated_at: at,
        archived_at: None,
        space_id: None,
    };
    store.create_thread(&thread).await.expect("thread");
    thread
}

async fn say(store: &SqliteStore, thread: &ChatThread, role: ChatRole, content: &str) -> Uuid {
    let message = ChatMessage {
        id: Uuid::new_v4(),
        thread_id: thread.id,
        role,
        content: content.to_owned(),
        domains: BTreeSet::from([DomainTag::Notes]),
        trust: TrustTaint::TrustedUser,
        model_used: None,
        created_at: thread.updated_at,
        cards: Vec::new(),
        pinned_local: false,
    };
    store.append_message(&message).await.expect("message");
    message.id
}

#[derive(Clone, Default)]
struct Logs(Arc<StdMutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("logs").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Search finds a message's content and a title, with the hit's fields, the same here and on a
/// paired device; and it writes no audit row and logs nothing of the query.
#[tokio::test]
async fn search_finds_messages_here_and_on_paired_devices_without_logging_the_query() {
    let (state, store) = state().await;
    let trip = thread(&store, "Trip to Lisbon", 5).await;
    let message = say(
        &store,
        &trip,
        ChatRole::Assistant,
        &format!("Book the tram tour; ask about {SECRET_QUERY}.\n[Action run: personal__create_task()]"),
    )
    .await;
    let local = app(state.clone());
    let remote = remote_app(state.clone());

    let logs = Logs::default();
    let sink = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .finish();
    let path = format!("/api/v1/threads/search?q={}", SECRET_QUERY.to_lowercase());
    let (here, there) = {
        let _guard = tracing::subscriber::set_default(subscriber);
        (get(&local, false, &path).await, get(&remote, true, &path).await)
    };
    assert_eq!(here.0, StatusCode::OK, "{}", here.1);
    assert_eq!(there, here, "a paired device gets the same hits");
    let hits = here.1["hits"].as_array().expect("hits");
    assert_eq!(hits.len(), 1, "{hits:?}");
    let hit = &hits[0];
    assert_eq!(hit["thread_id"], trip.id.to_string());
    assert_eq!(hit["thread_title"], "Trip to Lisbon");
    assert_eq!(hit["message_id"], message.to_string());
    assert_eq!(hit["role"], "assistant");
    assert_eq!(hit["archived"], false);
    assert_eq!(hit["pinned_local"], false);
    let snippet = hit["snippet"].as_str().expect("snippet");
    assert!(snippet.contains(SECRET_QUERY) && !snippet.contains("Action run"), "{snippet}");

    let logs = String::from_utf8(logs.0.lock().expect("logs").clone()).expect("utf8");
    assert!(!logs.to_lowercase().contains(&SECRET_QUERY.to_lowercase()), "{logs}");
    let audit = store.query_audit_events(&AuditFilter::default()).await.expect("audit");
    assert!(audit.is_empty(), "{audit:?}");

    let (status, body) = get(&local, false, "/api/v1/threads/search?q=lisbon").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["hits"][0]["message_id"], Value::Null, "a title hit");
}

/// Short queries find nothing, long ones and bad limits are refused, limits are capped, and the
/// archive filter defaults to both.
#[tokio::test]
async fn search_validates_its_query_limit_and_archive_filter() {
    let (state, store) = state().await;
    let kept = thread(&store, "Kept", 3).await;
    let gone = thread(&store, "Gone", 2).await;
    for n in 0..30 {
        say(&store, &kept, ChatRole::User, &format!("apricot {n}")).await;
    }
    say(&store, &gone, ChatRole::User, "apricot jam").await;
    store.set_thread_archived(gone.id, Some(Utc::now())).await.expect("archive");
    let local = app(state);

    for q in ["", "a", "%20a%20%20"] {
        let (status, body) = get(&local, false, &format!("/api/v1/threads/search?q={q}")).await;
        assert_eq!(status, StatusCode::OK, "{q}");
        assert_eq!(body["hits"], Value::Array(Vec::new()), "{q}");
    }
    let long = "x".repeat(chat::MAX_SEARCH_CHARS + 1);
    for bad in [
        format!("/api/v1/threads/search?q={long}"),
        "/api/v1/threads/search?q=apricot&limit=0".to_owned(),
        "/api/v1/threads/search?q=apricot&limit=lots".to_owned(),
        "/api/v1/threads/search?q=apricot&archived=maybe".to_owned(),
        "/api/v1/threads/search?q=apricot&sort=new".to_owned(),
    ] {
        let (status, _) = get(&local, false, &bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    // Exactly the longest query is fine.
    let longest = "x".repeat(chat::MAX_SEARCH_CHARS);
    let (status, _) = get(&local, false, &format!("/api/v1/threads/search?q={longest}")).await;
    assert_eq!(status, StatusCode::OK);

    let threads_of = |body: &Value| -> HashSet<String> {
        body["hits"]
            .as_array()
            .expect("hits")
            .iter()
            .map(|hit| hit["thread_id"].as_str().expect("id").to_owned())
            .collect()
    };
    let (_, all) = get(&local, false, "/api/v1/threads/search?q=apricot").await;
    assert_eq!(threads_of(&all), HashSet::from([kept.id.to_string(), gone.id.to_string()]));
    let (_, active) = get(&local, false, "/api/v1/threads/search?q=apricot&archived=false").await;
    assert_eq!(threads_of(&active), HashSet::from([kept.id.to_string()]));
    let (_, archived) = get(&local, false, "/api/v1/threads/search?q=apricot&archived=true").await;
    assert_eq!(threads_of(&archived), HashSet::from([gone.id.to_string()]));
    assert_eq!(archived["hits"][0]["archived"], true);

    // More than the cap is capped, not refused.
    let (_, capped) = get(&local, false, "/api/v1/threads/search?q=apricot&limit=500").await;
    assert!(capped["hits"].as_array().expect("hits").len() <= chat::MAX_SEARCH_HITS);
}

/// `GET /threads` pages with an opaque cursor: no thread twice, none missing, even with equal
/// timestamps; old callers still get `threads`; a forged cursor is refused. Same for devices.
#[tokio::test]
async fn thread_list_pages_with_a_cursor_here_and_on_paired_devices() {
    let (state, store) = state().await;
    let at = Utc::now() - Duration::minutes(1);
    let mut created = HashSet::new();
    for n in 0..7 {
        let thread = ChatThread {
            id: Uuid::new_v4(),
            title: format!("Chat {n}"),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: at,
            // Four share one instant.
            updated_at: if n < 4 { at } else { at - Duration::seconds(n) },
            archived_at: None,
            space_id: None,
        };
        store.create_thread(&thread).await.expect("thread");
        created.insert(thread.id.to_string());
    }
    for (app, remote) in [(app(state.clone()), false), (remote_app(state.clone()), true)] {
        let (status, first) = get(&app, remote, "/api/v1/threads").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["threads"].as_array().expect("threads").len(), 7);
        assert_eq!((first["has_more"].clone(), first["next_cursor"].clone()), (Value::Bool(false), Value::Null));

        let mut seen = Vec::new();
        let mut path = "/api/v1/threads?limit=3".to_owned();
        loop {
            let (status, page) = get(&app, remote, &path).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            let threads = page["threads"].as_array().expect("threads");
            assert!(threads.len() <= 3);
            seen.extend(threads.iter().map(|t| t["id"].as_str().expect("id").to_owned()));
            match page["next_cursor"].as_str() {
                Some(cursor) => {
                    assert_eq!(page["has_more"], true);
                    // As a client sends it: percent-encoded.
                    let encoded: String = cursor
                        .bytes()
                        .map(|b| match b {
                            b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'-' | b'.' => (b as char).to_string(),
                            _ => format!("%{b:02X}"),
                        })
                        .collect();
                    path = format!("/api/v1/threads?limit=3&before={encoded}");
                }
                None => break,
            }
        }
        assert_eq!(seen.len(), 7, "no duplicates: {seen:?}");
        assert_eq!(seen.iter().cloned().collect::<HashSet<_>>(), created);

        for bad in ["/api/v1/threads?before=nope", "/api/v1/threads?before=2026-01-01T00:00:00Z~x"] {
            let (status, _) = get(&app, remote, bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }
        // The page size is capped, not refused.
        let (status, _) = get(&app, remote, "/api/v1/threads?limit=100000").await;
        assert_eq!(status, StatusCode::OK);
    }
}
