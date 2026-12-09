//! Route tests of [`super`]. Nothing here reaches Spotify.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{Method, Request},
    Router,
};
use core_connectors::{
    spotify_oauth::{SpotifyApiResponse, SpotifyResponse},
    ConnectorError,
};
use core_router::{ModelRouter, RouterConfig};
use core_store::{AuditFilter, StoreKey};
use core_types::PrivacyPolicy;
use tower::ServiceExt;

use super::*;
use crate::{AccessPolicy, DeviceService, PairingConfig};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const CLIENT_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_CLIENT_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ACCESS: &str = "BQ-access-do-not-leak";
const REFRESH: &str = "AQ-refresh-do-not-leak";

#[derive(Default)]
struct FakeSpotify {
    forms: StdMutex<Vec<HashMap<String, String>>>,
    /// Counts token exchanges, so every grant has its own refresh token.
    issued: StdMutex<usize>,
}

impl FakeSpotify {
    fn forms(&self) -> Vec<HashMap<String, String>> {
        self.forms.lock().expect("forms").clone()
    }
}

#[async_trait]
impl SpotifyOAuthTransport for FakeSpotify {
    async fn post_token_form(&self, form: &[(&str, &str)]) -> Result<SpotifyResponse, ConnectorError> {
        self.forms.lock().expect("forms").push(
            form.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        let n = {
            let mut issued = self.issued.lock().expect("issued");
            *issued += 1;
            *issued
        };
        let body = format!(
            r#"{{"access_token":"{ACCESS}","token_type":"Bearer","expires_in":3600,"refresh_token":"{REFRESH}-{n}","scope":"user-read-playback-state user-modify-playback-state"}}"#
        );
        Ok(SpotifyResponse {
            status: 200,
            body: Zeroizing::new(body.into_bytes()),
        })
    }
}

struct NoApi;

#[async_trait]
impl SpotifyApiTransport for NoApi {
    async fn send(
        &self,
        _method: reqwest::Method,
        _url: &url::Url,
        _access_token: &str,
        _body: Option<&serde_json::Value>,
    ) -> Result<SpotifyApiResponse, ConnectorError> {
        Ok(SpotifyApiResponse { status: 204, body: Vec::new() })
    }
}

async fn setup() -> (AppState, Arc<FakeSpotify>, Arc<SqliteStore>) {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([4; 32])).expect("store"));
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
    let fake = Arc::new(FakeSpotify::default());
    let state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access)
        .with_spotify_transports(Arc::clone(&fake) as _, Arc::new(NoApi));
    (state, fake, store)
}

async fn send(app: &Router, method: Method, uri: &str, body: Option<String>) -> (StatusCode, String) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    let request = request
        .body(body.map_or_else(Body::empty, Body::from))
        .expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// The callback as Spotify's redirect makes it: cross-site navigation, no token, no cookie.
async fn callback(app: &Router, query: &str) -> (StatusCode, String) {
    let request = Request::builder()
        .uri(format!("{SPOTIFY_CALLBACK_PATH}?{query}"))
        .header(header::HOST, "127.0.0.1:8420")
        .header("sec-fetch-site", "cross-site")
        .header("sec-fetch-mode", "navigate")
        .body(Body::empty())
        .expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).map(|v| v.as_bytes()),
        Some(&b"no-store"[..])
    );
    let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn start(app: &Router, body: serde_json::Value) -> (StatusCode, String) {
    send(app, Method::POST, "/api/v1/connectors/spotify/oauth/start", Some(body.to_string())).await
}

fn query_of(text: &str) -> HashMap<String, String> {
    let response: serde_json::Value = serde_json::from_str(text).expect("json");
    url::Url::parse(response["auth_url"].as_str().expect("url"))
        .expect("url")
        .query_pairs()
        .into_owned()
        .collect()
}

fn assert_no_secrets(text: &str) {
    for secret in [ACCESS, REFRESH] {
        assert!(!text.contains(secret), "leaked {secret} in {text}");
    }
}

async fn spotify_keys(store: &SqliteStore) -> Vec<String> {
    store
        .list_secret_keys()
        .await
        .expect("keys")
        .into_iter()
        .filter(|key| key.starts_with("connector:spotify:"))
        .collect()
}

#[tokio::test]
async fn connect_status_and_disconnect_end_to_end() {
    let (state, fake, store) = setup().await;
    let app = crate::app(state);

    let (status, text) = start(&app, json!({ "client_id": CLIENT_ID })).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(!text.contains("code_verifier"));
    let response: serde_json::Value = serde_json::from_str(&text).expect("json");
    let redirect = format!("http://127.0.0.1:8420{SPOTIFY_CALLBACK_PATH}");
    assert_eq!(response["redirect_uri"], redirect);
    assert_eq!(response["slug"], "spotify");
    let query = query_of(&text);
    assert_eq!(query["redirect_uri"], redirect);
    assert_eq!(query["client_id"], CLIENT_ID);
    assert_eq!(query["code_challenge_method"], "S256");
    assert!(!query.contains_key("client_secret"));
    let oauth_state = query["state"].clone();

    // Started, not authorized: nothing stored yet.
    let (_, text) = send(&app, Method::GET, "/api/v1/connectors/spotify/status", None).await;
    let listed: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(listed["accounts"], json!([]));
    assert_eq!(listed["redirect_uri"], redirect);
    assert!(spotify_keys(&store).await.is_empty());

    // A forged state is refused and exchanges nothing.
    let (status, page) = callback(&app, "code=attacker&state=forged").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(page.contains("Link expired"));
    assert!(fake.forms().is_empty());

    let (status, page) = callback(&app, &format!("code=AQ-good&state={oauth_state}")).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_no_secrets(&page);
    assert!(!page.contains("AQ-good") && !page.contains(&oauth_state));
    let form = fake.forms().remove(0);
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code"], "AQ-good");
    assert_eq!(form["code_verifier"].len(), 43);
    assert_eq!(form["redirect_uri"], redirect);
    assert_eq!(form["client_id"], CLIENT_ID);
    assert!(!form.contains_key("client_secret"));

    // Replaying the same state: burned.
    let (status, _) = callback(&app, &format!("code=AQ-good&state={oauth_state}")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(fake.forms().len(), 1);

    let (status, text) = send(&app, Method::GET, "/api/v1/connectors/spotify/status", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_no_secrets(&text);
    assert!(!text.contains(CLIENT_ID));
    let listed: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(
        listed["accounts"],
        json!([{
            "slug": "spotify",
            "status": "active",
            "scopes": ["user_read_playback_state", "user_modify_playback_state"],
            "redirect_uri": redirect,
        }])
    );
    let mut keys = spotify_keys(&store).await;
    keys.sort();
    assert_eq!(keys, ["connector:spotify:spotify:client", "connector:spotify:spotify:tokens"]);

    let (status, text) = send(&app, Method::DELETE, "/api/v1/connectors/spotify/spotify", None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(spotify_keys(&store).await.is_empty());
    let (status, _) = send(&app, Method::DELETE, "/api/v1/connectors/spotify/spotify", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let events = store
        .query_audit_events(&AuditFilter {
            event_type: Some("spotify_oauth".to_owned()),
            ..AuditFilter::default()
        })
        .await
        .expect("audit");
    let outcomes: BTreeSet<&str> = events.iter().map(|e| e.outcome.as_str()).collect();
    assert_eq!(outcomes, BTreeSet::from(["started", "connected", "spotify_disconnected"]));
    for event in &events {
        assert_no_secrets(&event.detail_json);
        assert!(!event.detail_json.contains(CLIENT_ID), "{}", event.detail_json);
        let detail: serde_json::Value = serde_json::from_str(&event.detail_json).expect("json");
        let keys: BTreeSet<&str> = detail.as_object().expect("object").keys().map(String::as_str).collect();
        assert_eq!(keys, BTreeSet::from(["slug", "scopes", "outcome"]));
    }
}

/// Starting again with another app and abandoning its consent leaves the connected account (its
/// client and its tokens) exactly as it was; an abandoned first login stores nothing at all.
#[tokio::test]
async fn an_abandoned_start_never_overwrites_an_existing_account() {
    let (state, fake, store) = setup().await;
    let provider_state = state.clone();
    let app = crate::app(state);
    let (_, text) = start(&app, json!({ "client_id": CLIENT_ID })).await;
    let (status, _) = callback(&app, &format!("code=a&state={}", query_of(&text)["state"])).await;
    assert_eq!(status, StatusCode::OK);
    let provider = provider_state.spotify().provider();
    let before = store
        .get_secret("connector:spotify:spotify:tokens")
        .await
        .expect("get")
        .expect("tokens");

    // Abandoned: a new app for the same account, and a brand-new account.
    let (status, second) = start(&app, json!({ "client_id": OTHER_CLIENT_ID })).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = start(&app, json!({ "slug": "work", "client_id": OTHER_CLIENT_ID })).await;
    assert_eq!(status, StatusCode::OK);

    let client = provider.load_client("spotify").await.expect("load").expect("client");
    assert_eq!(client.client_id, CLIENT_ID);
    let after = store
        .get_secret("connector:spotify:spotify:tokens")
        .await
        .expect("get")
        .expect("tokens");
    assert_eq!(before.as_slice(), after.as_slice());
    assert!(provider.load_client("work").await.expect("load").is_none());
    let mut keys = spotify_keys(&store).await;
    keys.sort();
    assert_eq!(keys, ["connector:spotify:spotify:client", "connector:spotify:spotify:tokens"]);
    assert_eq!(fake.forms().len(), 1);

    // A denied consent burns the state and changes nothing either.
    let (status, page) = callback(&app, &format!("error=access_denied&state={}", query_of(&second)["state"])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(page.contains("did not grant"));
    let (status, _) = callback(&app, &format!("code=late&state={}", query_of(&second)["state"])).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        provider.load_client("spotify").await.expect("load").expect("client").client_id,
        CLIENT_ID
    );
    assert_eq!(fake.forms().len(), 1);

    // Completing another app's consent later replaces client and tokens together.
    let (_, third) = start(&app, json!({ "client_id": OTHER_CLIENT_ID })).await;
    let (status, _) = callback(&app, &format!("code=b&state={}", query_of(&third)["state"])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        provider.load_client("spotify").await.expect("load").expect("client").client_id,
        OTHER_CLIENT_ID
    );
    let replaced = store
        .get_secret("connector:spotify:spotify:tokens")
        .await
        .expect("get")
        .expect("tokens");
    assert_ne!(before.as_slice(), replaced.as_slice());
}

/// Malformed client IDs, unknown fields (an endpoint or a secret slipped in) and bad slugs are
/// refused without quoting the body, and store nothing.
#[tokio::test]
async fn start_rejects_bad_input_without_echoing_it() {
    let (state, _fake, store) = setup().await;
    let app = crate::app(state);
    for (body, expected) in [
        (json!({ "client_id": "not-a-client-id-SECRETVALUE" }), StatusCode::BAD_REQUEST),
        (json!({ "client_id": CLIENT_ID, "slug": "Not A Slug" }), StatusCode::BAD_REQUEST),
        (json!({ "client_id": CLIENT_ID, "slug": "oauth" }), StatusCode::BAD_REQUEST),
        (json!({ "client_id": CLIENT_ID, "scopes": [] }), StatusCode::BAD_REQUEST),
        (
            json!({ "client_id": CLIENT_ID, "token_url": "https://evil.example/SECRETVALUE" }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "client_id": CLIENT_ID, "client_secret": "SECRETVALUE" }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "client_id": CLIENT_ID, "redirect_uri": "http://localhost:8420/SECRETVALUE" }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            json!({ "client_id": CLIENT_ID, "scopes": ["streaming-SECRETVALUE"] }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let (status, text) = start(&app, body.clone()).await;
        assert_eq!(status, expected, "{body} {text}");
        assert!(!text.contains("SECRETVALUE") && !text.contains("evil.example"), "{text}");
    }
    assert!(spotify_keys(&store).await.is_empty());
}

/// Even when the web app is reached as `localhost`, Spotify is sent to the loopback IP literal.
#[tokio::test]
async fn the_redirect_uri_is_never_localhost() {
    let (state, _fake, _store) = setup().await;
    let app = crate::app(state);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/connectors/spotify/oauth/start")
        .header(header::HOST, "localhost:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "client_id": CLIENT_ID }).to_string()))
        .expect("request");
    let response = app.oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    let text = String::from_utf8_lossy(&bytes);
    let query = query_of(&text);
    assert!(query["redirect_uri"].starts_with("http://127.0.0.1:8420/"), "{text}");
    assert!(!text.contains("localhost"), "{text}");
}

/// Nothing from the query string reaches the page.
#[tokio::test]
async fn the_callback_page_echoes_nothing() {
    let (state, _fake, _store) = setup().await;
    let app = crate::app(state);
    for query in [
        "state=%3Cscript%3Ealert(1)%3C%2Fscript%3E&code=%3Cimg%20src%3Dx%3E",
        "error=%3Cscript%3Ex%3C%2Fscript%3E&state=%22%3E%3Cb%3E",
        "",
    ] {
        let (status, page) = callback(&app, query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!page.contains("<script") && !page.contains("<img") && !page.contains("<b>"), "{page}");
    }
}

/// Paired devices cannot reach any Spotify route; locally they exist and need the token, except
/// the callback, which needs its `state` and a known Host.
#[tokio::test]
async fn spotify_routes_are_loopback_only() {
    let (state, _fake, _store) = setup().await;
    let routes = [
        (Method::POST, "/api/v1/connectors/spotify/oauth/start"),
        (Method::GET, "/api/v1/connectors/spotify/status"),
        (Method::DELETE, "/api/v1/connectors/spotify/spotify"),
        (Method::GET, "/api/v1/connectors/spotify/oauth/callback?code=c&state=s"),
    ];
    let remote = crate::remote_app(state.clone());
    for (method, path) in &routes {
        let mut request = Request::builder()
            .method(method.clone())
            .uri(*path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "client_id": CLIENT_ID }).to_string()))
            .expect("request");
        request
            .extensions_mut()
            .insert(crate::auth::RemoteDevice(uuid::Uuid::new_v4()));
        let response = remote.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
    }
    let local = crate::app(state);
    for (method, path) in &routes[..3] {
        let request = Request::builder()
            .method(method.clone())
            .uri(*path)
            .header(header::HOST, "127.0.0.1:8420")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "client_id": CLIENT_ID }).to_string()))
            .expect("request");
        let response = local.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    // A foreign Host never reaches the callback (DNS rebinding).
    let request = Request::builder()
        .uri(routes[3].1)
        .header(header::HOST, "evil.example:8420")
        .body(Body::empty())
        .expect("request");
    let response = local.oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// Issue #104 (`ADR-066`): completing Spotify OAuth `finish()` for slug `"spotify"` auto-resolves
/// `"spotify_reauth:spotify"` with `OauthHealed` while leaving `"spotify_reauth:spotify-2"` active.
#[tokio::test]
async fn oauth_finish_auto_resolves_only_reconnected_accounts_reauth_insight() {
    use core_store::InsightFilter;
    use core_types::{DomainTag, InsightSeverity, ProactiveInsight, TrustTaint};

    let (state, _fake, store) = setup().await;
    let now = Utc::now();
    let make_reauth = |slug: &str| ProactiveInsight {
        id: uuid::Uuid::new_v4(),
        fingerprint: format!("spotify_reauth:{slug}"),
        title: "Reconnect your Spotify account".to_owned(),
        body: format!("Account {slug} needs reconnect"),
        redacted_summary: "A connected account needs to be reconnected.".to_owned(),
        domain: DomainTag::Media,
        trust: TrustTaint::TrustedUser,
        severity: InsightSeverity::Warning,
        acknowledged: false,
        created_at: now,
        snoozed_until: None,
        task_id: None,
        expires_at: None,
        resolution_reason: None,
    };
    let target = make_reauth("spotify");
    let other = make_reauth("spotify-2");
    store.insert_insight(&target).await.expect("insert target");
    store.insert_insight(&other).await.expect("insert other");

    let app = crate::app(state);
    let (status, text) = start(&app, json!({ "client_id": CLIENT_ID, "slug": "spotify" })).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let oauth_state = query_of(&text)["state"].clone();
    let (cb_status, _) = callback(&app, &format!("code=AQ-heal&state={oauth_state}")).await;
    assert_eq!(cb_status, StatusCode::OK);

    let all = store
        .list_insights(&InsightFilter::default())
        .await
        .expect("list");
    let by_id = |id: uuid::Uuid| all.iter().find(|i| i.id == id).expect("row");
    assert!(by_id(target.id).acknowledged);
    assert_eq!(
        by_id(target.id).resolution_reason,
        Some(InsightResolutionReason::OauthHealed)
    );
    assert!(!by_id(other.id).acknowledged);
    assert_eq!(by_id(other.id).resolution_reason, None);
}
