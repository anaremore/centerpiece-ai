//! Google Photos Picker client against a fake Google: no test reaches the network.

use std::sync::Arc;

use core_store::{MemoryFilter, MemoryStore, SqliteStore, VaultPhotoFilter, VaultPhotoStore};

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

fn minimal_png(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(33);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(b"IHDR");
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&[8, 2, 0, 0, 0]); // bit depth, color type, etc.
    out.extend_from_slice(&[0, 0, 0, 0]); // CRC placeholder
    out
}

fn minimal_jpeg(width: u16, height: u16) -> Vec<u8> {
    let mut out = vec![
        0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08,
    ];
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&[0x03, 0x01, 0x11, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01, 0xFF, 0xD9]);
    out
}

/// Issue #114 (`ADR-067`): live Picker import fetches `baseUrl=w1280-h1280` with Bearer auth,
/// validates magic bytes & dimensions, and seals the thumbnail into `vault_photos` while never
/// persisting `baseUrl` in memories, errors, or `Debug`.
#[tokio::test]
async fn picker_import_downloads_validates_and_encrypts_thumbnail() {
    let h = Harness::picker().await;
    let png = minimal_png(1280, 960);
    h.api.on(
        "GET",
        ITEMS,
        any,
        200,
        json!({ "mediaItems": [media_item("photo-1", "IMG_BEACH.png")] }).to_string(),
    );
    h.api.on_bytes(
        "GET_PHOTO",
        "/SECRET-PIXELS-LINK=w1280-h1280",
        any,
        200,
        png.clone(),
    );

    let stats = h
        .client
        .list_and_ingest_media_items(SESSION, &h.sink)
        .await
        .expect("import");
    assert_eq!(stats.items_ingested, 1);
    assert!(stats.errors.is_empty(), "unexpected errors: {:?}", stats.errors);

    // Confirm `=w1280-h1280` suffix and Bearer token were sent.
    let photo_calls: Vec<_> = h
        .api
        .calls()
        .into_iter()
        .filter(|c| c.method == "GET_PHOTO")
        .collect();
    assert_eq!(photo_calls.len(), 1);
    assert_eq!(
        photo_calls[0].url.as_str(),
        "https://lh3.googleusercontent.com/SECRET-PIXELS-LINK=w1280-h1280"
    );
    assert_eq!(photo_calls[0].token, ACCESS);

    // Confirm `vault_photos` holds the decrypted thumbnail with magic-byte MIME (`image/png`,
    // overriding the JSON's claimed `image/jpeg`!) and real header dimensions.
    let photos = h
        .store
        .list_vault_photos(&VaultPhotoFilter::default())
        .await
        .expect("list");
    assert_eq!(photos.len(), 1);
    assert_eq!(photos[0].filename, "IMG_BEACH.png");
    assert_eq!(photos[0].mime_type, "image/png");
    assert_eq!((photos[0].width, photos[0].height), (1280, 960));
    assert_eq!(photos[0].camera.as_deref(), Some("Google Pixel 9"));
    assert_eq!((photos[0].original_width, photos[0].original_height), (Some(4032), Some(3024)));
    assert_eq!(photos[0].trust, TrustTaint::UntrustedExternal);

    let blob = h
        .store
        .get_vault_photo_blob(photos[0].id)
        .await
        .expect("blob")
        .expect("some");
    assert_eq!(blob.mime_type, "image/png");
    assert_eq!(blob.bytes.as_slice(), png.as_slice());

    // Confirm `baseUrl` never leaked into the metadata memory.
    let memories = h.memories().await;
    assert_eq!(memories.len(), 1);
    assert!(!memories[0].content.contains("SECRET-PIXELS-LINK"));
    assert!(!memories[0].content.contains("googleusercontent"));

    // Existing `=` sizing suffix is preserved, not doubled.
    let already_sized = photo_thumbnail_url("https://lh3.googleusercontent.com/abc=s512").expect("sized");
    assert_eq!(already_sized.as_str(), "https://lh3.googleusercontent.com/abc=s512");
    assert!(validate_google_photo_url("https://lh3.ggpht.com/xyz").is_ok());
}

/// Issue #114 (`ADR-067`): SSRF defense refuses every non-Google host, bare suffix, `http://`,
/// explicit port, userinfo, private IP literal, and control/whitespace URL BEFORE touching the
/// transport (0 network calls!), while still importing metadata cleanly with non-PII errors.
#[tokio::test]
async fn ssrf_base_urls_are_refused_with_zero_transport_calls() {
    let h = Harness::picker().await;
    let bad_urls = [
        "https://evil.example/img",
        "http://lh3.googleusercontent.com/img",
        "https://googleusercontent.com/img",
        "https://ggpht.com/img",
        "https://evil-googleusercontent.com/img",
        "https://lh3.googleusercontent.com.evil.example/img",
        "https://lh3.googleusercontent.com:8443/img",
        "https://user:pass@lh3.googleusercontent.com/img",
        "https://127.0.0.1/img",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/img",
        "https://10.0.0.1/img",
        "https://lh3.googleusercontent.com/a b",
        "https://lh3.googleusercontent.com/img\n",
        "https://lh3.googleusercontent.com/img#frag",
    ];
    let items: Vec<_> = bad_urls
        .iter()
        .enumerate()
        .map(|(i, url)| {
            json!({
                "id": format!("ssrf-{i}"),
                "createTime": "2026-07-04T18:30:00Z",
                "type": "PHOTO",
                "mediaFile": {
                    "baseUrl": url,
                    "mimeType": "image/jpeg",
                    "filename": format!("SSRF_{i}.jpg")
                }
            })
        })
        .collect();
    h.api.on("GET", ITEMS, any, 200, json!({ "mediaItems": items }).to_string());

    let stats = h
        .client
        .list_and_ingest_media_items(SESSION, &h.sink)
        .await
        .expect("import");
    // Metadata memories still import, zero photo downloads attempted, zero vault_photos written.
    assert_eq!(stats.items_ingested, bad_urls.len());
    assert_eq!(
        h.api.calls().into_iter().filter(|c| c.method == "GET_PHOTO").count(),
        0,
        "SSRF URLs must be rejected before any transport call"
    );
    assert!(h
        .store
        .list_vault_photos(&VaultPhotoFilter::default())
        .await
        .expect("list")
        .is_empty());
    // Errors never leak URLs or filenames.
    for err in &stats.errors {
        assert!(!err.contains("evil.example") && !err.contains("169.254") && !err.contains("SSRF_"), "{err}");
    }
}

/// Issue #114 (`ADR-067`): > 1 MiB bodies, fake `Content-Type: image/jpeg` containing HTML/SVG,
/// and pixel-bomb dimensions (> 4096x4096) are ALL refused before touching `vault_photos`.
#[tokio::test]
async fn oversized_non_raster_and_pixel_bomb_thumbnails_are_refused() {
    let h = Harness::picker().await;
    let cases: [(&str, Vec<u8>); 4] = [
        ("oversized", vec![0xFF; MAX_PHOTO_THUMB_BYTES + 1]),
        ("html-spoof", b"<html><script>alert(1)</script></html>".to_vec()),
        ("svg-spoof", b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>".to_vec()),
        ("pixel-bomb", minimal_jpeg(4097, 4097)),
    ];
    let items: Vec<_> = cases
        .iter()
        .map(|(id, _)| {
            json!({
                "id": id,
                "createTime": "2026-07-04T18:30:00Z",
                "type": "PHOTO",
                "mediaFile": {
                    "baseUrl": format!("https://lh3.googleusercontent.com/{id}"),
                    "mimeType": "image/jpeg",
                    "filename": format!("{id}.jpg")
                }
            })
        })
        .collect();
    h.api.on("GET", ITEMS, any, 200, json!({ "mediaItems": items }).to_string());
    for (id, bytes) in cases {
        h.api.on_bytes("GET_PHOTO", &format!("/{id}=w1280-h1280"), any, 200, bytes);
    }

    let stats = h
        .client
        .list_and_ingest_media_items(SESSION, &h.sink)
        .await
        .expect("import");
    assert_eq!(stats.items_ingested, 4);
    assert_eq!(stats.errors.len(), 4, "{:?}", stats.errors);
    assert!(
        h.store
            .list_vault_photos(&VaultPhotoFilter::default())
            .await
            .expect("list")
            .is_empty(),
        "no rejected thumbnail may enter vault_photos"
    );
}

/// Issue #114 (`SF-1`): re-picking an already-imported photo makes zero additional `GET_PHOTO`
/// requests and preserves the original `ingested_at` timestamp so `forget_since` does not erase
/// older thumbnails.
#[tokio::test]
async fn repicking_existing_photo_skips_redownload_and_preserves_ingested_at() {
    use core_store::ForgetStore;

    let h = Harness::picker().await;
    let png = minimal_png(800, 600);
    let source = google_photos_source(ACCOUNT);
    let thumb_key = compute_dedup_key(&source, "google_photos_thumb", b"already-imported");
    let photo_id = deterministic_uuid(&thumb_key);
    let old_ingested = Utc::now() - chrono::Duration::hours(4);

    h.store
        .upsert_vault_photo(
            &VaultPhotoRecord {
                id: photo_id,
                source,
                external_id: "already-imported".to_owned(),
                filename: "IMG_KEEP.png".to_owned(),
                taken_at: Utc::now() - chrono::Duration::days(10),
                ingested_at: old_ingested,
                mime_type: "image/png".to_owned(),
                byte_len: u32::try_from(png.len()).expect("len"),
                width: 800,
                height: 600,
                camera: Some("Google Pixel 9".to_owned()),
                original_width: Some(4032),
                original_height: Some(3024),
                trust: TrustTaint::UntrustedExternal,
            },
            &png,
        )
        .await
        .expect("seed existing photo");

    h.api.on(
        "GET",
        ITEMS,
        any,
        200,
        json!({ "mediaItems": [media_item("already-imported", "IMG_KEEP.png")] }).to_string(),
    );
    h.api.on_bytes(
        "GET_PHOTO",
        "/SECRET-PIXELS-LINK=w1280-h1280",
        any,
        200,
        png.clone(),
    );

    let stats = h
        .client
        .list_and_ingest_media_items(SESSION, &h.sink)
        .await
        .expect("re-import");
    assert!(stats.errors.is_empty(), "{:?}", stats.errors);

    let photo_calls = h
        .api
        .calls()
        .into_iter()
        .filter(|c| c.method == "GET_PHOTO")
        .count();
    assert_eq!(photo_calls, 0, "already-stored thumbnail must not be re-downloaded");

    let stored = h
        .store
        .list_vault_photos(&VaultPhotoFilter::default())
        .await
        .expect("list");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].ingested_at.timestamp(), old_ingested.timestamp());

    let counts = h
        .store
        .forget_since(Utc::now() - chrono::Duration::minutes(15))
        .await
        .expect("forget");
    assert_eq!(counts.vault_photos, 0);
    assert!(h.store.get_vault_photo_blob(photo_id).await.expect("get").is_some());
}
