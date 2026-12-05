//! Google Photos Picker client against a fake Google: no test reaches the network.

use std::sync::Arc;

use core_store::{MemoryFilter, MemoryStore, SqliteStore};

use super::*;
use crate::google_test_support::{any, connected, FakeGoogleApi, ACCESS, ACCOUNT, REFRESH};
use crate::oauth::GoogleTokenStatus;

const SESSIONS: &str = "/photospicker/v1/sessions";
const ITEMS: &str = "/photospicker/v1/mediaItems";
const SESSION: &str = "a1b2c3-session_9";
const BASE_URL: &str = "https://lh3.googleusercontent.com/SECRET-PIXELS-LINK";

struct Harness {
    store: Arc<SqliteStore>,
    sink: IngestSink<SqliteStore>,
    api: Arc<FakeGoogleApi>,
    client: GooglePhotosPickerClient,
}

impl Harness {
    async fn new(scopes: &[GoogleScope], status: GoogleTokenStatus) -> Self {
        let (store, provider) = connected(scopes, status).await;
        let api = Arc::new(FakeGoogleApi::default());
        let origin = Url::parse("https://google.test/").expect("origin");
        let client = GooglePhotosPickerClient::new(
            ACCOUNT,
            provider,
            Arc::clone(&api) as _,
            &GoogleApiEndpoints::under(&origin),
        )
        .expect("client");
        Self {
            sink: IngestSink::new(Arc::clone(&store)),
            store,
            api,
            client,
        }
    }

    async fn picker() -> Self {
        Self::new(&[GoogleScope::PhotosPicker], GoogleTokenStatus::Active).await
    }

    async fn memories(&self) -> Vec<MemoryEntry> {
        self.store
            .list_memories(&MemoryFilter {
                source_ref_prefix: Some(google_photos_source(ACCOUNT)),
                ..MemoryFilter::default()
            })
            .await
            .expect("memories")
    }
}

fn session_json(uri: &str, set: bool) -> String {
    json!({
        "id": SESSION,
        "pickerUri": uri,
        "pollingConfig": { "pollInterval": "5s", "timeoutIn": "1799.5s" },
        "expireTime": "2030-01-01T00:00:00Z",
        "mediaItemsSet": set
    })
    .to_string()
}

fn media_item(id: &str, filename: &str) -> serde_json::Value {
    json!({
        "id": id,
        "createTime": "2026-07-04T18:30:00Z",
        "type": "PHOTO",
        "mediaFile": {
            "baseUrl": BASE_URL,
            "mimeType": "image/jpeg",
            "filename": filename,
            "mediaFileMetadata": { "width": 4032, "height": 3024, "cameraMake": "Google", "cameraModel": "Pixel 9" }
        }
    })
}

#[tokio::test]
async fn create_session_returns_a_checked_picker_link() {
    let h = Harness::picker().await;
    h.api.on("POST", SESSIONS, any, 200, session_json("https://photos.google.com/picker/abc", false));
    let session = h.client.create_session().await.expect("session");
    assert_eq!(session.session_id, SESSION);
    assert_eq!(session.picker_uri, "https://photos.google.com/picker/abc");
    assert_eq!(session.polling_config.poll_interval_secs, Some(5));
    assert_eq!(session.polling_config.timeout_in_secs, Some(1800));
    let calls = h.api.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].token, ACCESS);
    assert_eq!(
        calls[0].body.as_ref().expect("body")["pickingConfig"]["maxItemCount"],
        MAX_PICKED_ITEMS.to_string()
    );
}

/// A `pickerUri` outside Google Photos never reaches the web app.
#[tokio::test]
async fn a_foreign_picker_link_is_refused() {
    let h = Harness::picker().await;
    for uri in [
        "https://evil.example/picker",
        "http://photos.google.com/picker",
        "https://photos.google.com.evil.example/x",
        "https://user@photos.google.com/x",
        "https://photos.google.com:444/x",
        "javascript:alert(1)",
        "",
        " https://photos.google.com/picker",
        "https://photos.google.com/picker\n",
        "https://photos.google.com/pi\tcker",
        "https://photos.google.com/pi\r\ncker",
        "https://photos.google.com/a b",
    ] {
        h.api.on("POST", SESSIONS, any, 200, session_json(uri, false));
        let err = h.client.create_session().await.expect_err(uri);
        assert!(matches!(err, ConnectorError::ParseError(_)), "{uri}: {err}");
        assert!(!err.to_string().contains("evil"), "{err}");
    }
    assert!(valid_picker_uri("https://photospicker.google.com/x?y=1"));
}

#[tokio::test]
async fn poll_reports_whether_items_were_picked() {
    let h = Harness::picker().await;
    let path = format!("{SESSIONS}/{SESSION}");
    h.api.on("GET", &path, any, 200, session_json("https://photos.google.com/p", false));
    assert!(!h.client.poll_session(SESSION).await.expect("pending"));
    h.api.on("GET", &path, any, 200, session_json("https://photos.google.com/p", true));
    assert!(h.client.poll_session(SESSION).await.expect("set"));
    // Ids that could change the path are refused before any request.
    let before = h.api.calls().len();
    for bad in ["../x", "a/b", "a b", "", &"a".repeat(129)] {
        assert!(h.client.poll_session(bad).await.is_err(), "{bad}");
    }
    assert_eq!(h.api.calls().len(), before);
}

/// Picked items become untrusted Vision memories, deduplicated by media item id, with no pixel
/// link anywhere, at most `MAX_PICKED_ITEMS` per session.
#[tokio::test]
async fn picked_items_are_ingested_untrusted_capped_and_deduplicated() {
    let h = Harness::picker().await;
    let first: Vec<_> = (0..100).map(|i| media_item(&format!("item-{i}"), &format!("IMG_{i}.jpg"))).collect();
    let mut second: Vec<_> = (100..250).map(|i| media_item(&format!("item-{i}"), "IMG.jpg")).collect();
    second.push(media_item("bad:id", "x.jpg"));
    second.push(media_item("item-0", "duplicate.jpg"));
    h.api.on("GET", ITEMS, any, 200, json!({ "mediaItems": first, "nextPageToken": "p2" }).to_string());
    h.api.on(
        "GET",
        ITEMS,
        |q| q.get("pageToken").is_some_and(|t| t == "p2"),
        200,
        json!({ "mediaItems": second, "nextPageToken": "p3" }).to_string(),
    );
    let stats = h.client.list_and_ingest_media_items(SESSION, &h.sink).await.expect("import");
    assert_eq!(stats.items_ingested, MAX_PICKED_ITEMS, "{stats:?}");
    assert_eq!(h.api.calls_to("GET", ITEMS).len(), 2, "the cap stops paging");
    assert!(h.api.calls_to("GET", ITEMS).iter().all(|q| q["sessionId"] == SESSION));

    let memories = h.memories().await;
    assert_eq!(memories.len(), MAX_PICKED_ITEMS);
    for memory in &memories {
        assert_eq!(memory.domain, DomainTag::Vision);
        assert_eq!(memory.trust, TrustTaint::UntrustedExternal);
        assert!(memory.source_refs[0].starts_with("google:photos:acct:item-"));
        assert!(!memory.content.contains("SECRET-PIXELS-LINK") && !memory.content.contains("googleusercontent"));
    }
    let one = memories.iter().find(|m| m.title == "IMG_7.jpg").expect("item 7");
    assert!(one.content.contains("Camera: Google Pixel 9"), "{}", one.content);
    assert!(one.content.contains("Size: 4032x3024") && one.content.contains("Type: image/jpeg"));
    assert!(one.content.contains("Taken: 2026-07-04T18:30:00+00:00"));

    // Importing the same session again stores nothing new.
    let again = h.client.list_and_ingest_media_items(SESSION, &h.sink).await.expect("again");
    assert_eq!(again.items_ingested, 0);
    assert_eq!(h.memories().await.len(), MAX_PICKED_ITEMS);
}

#[tokio::test]
async fn delete_session_is_best_effort() {
    let h = Harness::picker().await;
    let path = format!("{SESSIONS}/{SESSION}");
    h.api.on("DELETE", &path, any, 200, "{}");
    h.client.delete_session(SESSION).await.expect("deleted");
    h.api.on("DELETE", &path, any, 404, "{}");
    h.client.delete_session(SESSION).await.expect("already gone");
    h.api.on("DELETE", &path, any, 500, format!("{{\"e\":\"{ACCESS}\"}}"));
    let err = h.client.delete_session(SESSION).await.expect_err("500");
    assert!(!err.to_string().contains(ACCESS));
    assert_eq!(h.api.calls_to("DELETE", &path).len(), 3);
}

/// Without the Picker scope, or when the grant needs reconnecting, nothing is sent.
#[tokio::test]
async fn the_picker_needs_its_own_scope_and_an_active_grant() {
    let h = Harness::new(&[GoogleScope::GmailReadonly, GoogleScope::HealthReadonly], GoogleTokenStatus::Active).await;
    let err = h.client.create_session().await.expect_err("scope");
    assert!(matches!(err, ConnectorError::ReauthRequired("scope_not_granted")), "{err}");
    let h2 = Harness::new(&[GoogleScope::PhotosPicker], GoogleTokenStatus::ReauthRequired).await;
    let err = h2.client.create_session().await.expect_err("reauth");
    assert!(matches!(err, ConnectorError::ReauthRequired(_)), "{err}");
    assert!(h.api.calls().is_empty() && h2.api.calls().is_empty());
}

/// No token, response body or pixel link in errors or `Debug`.
#[tokio::test]
async fn no_secret_leaks_into_errors() {
    let h = Harness::picker().await;
    let echo = format!("{{\"error\":\"{ACCESS} {REFRESH} {BASE_URL} SECRET-BODY\"}}");
    let mut seen = Vec::new();
    for status in [500, 403, 401, 404, 200] {
        h.api.on("POST", SESSIONS, any, status, echo.clone());
        h.api.on("GET", ITEMS, any, status, echo.clone());
        let a = h.client.create_session().await.expect_err("session");
        seen.extend([a.to_string(), format!("{a:?}")]);
        // A 2xx body without items is an empty page, not an error.
        if let Err(b) = h.client.list_and_ingest_media_items(SESSION, &h.sink).await {
            seen.extend([b.to_string(), format!("{b:?}")]);
        } else {
            assert_eq!(status, 200);
        }
    }
    seen.push(format!("{:?}", h.client));
    for text in &seen {
        for secret in [ACCESS, REFRESH, "SECRET-BODY", "SECRET-PIXELS-LINK", "google.test"] {
            assert!(!text.contains(secret), "leaked {secret} in {text}");
        }
    }
}

/// Exactly `MAX_PICKED_ITEMS` on the first page: the next page is not fetched.
#[tokio::test]
async fn no_page_is_fetched_past_the_cap() {
    let h = Harness::picker().await;
    let items: Vec<_> = (0..MAX_PICKED_ITEMS).map(|i| media_item(&format!("item-{i}"), "IMG.jpg")).collect();
    h.api.on("GET", ITEMS, any, 200, json!({ "mediaItems": items, "nextPageToken": "p2" }).to_string());
    let stats = h.client.list_and_ingest_media_items(SESSION, &h.sink).await.expect("import");
    assert_eq!(stats.items_ingested, MAX_PICKED_ITEMS);
    assert_eq!(h.api.calls_to("GET", ITEMS).len(), 1);
}
