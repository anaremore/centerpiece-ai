//! Route and lifecycle tests of [`super`]. Nothing here reaches Spotify.

use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request},
    Router,
};
use core_connectors::spotify::fake::{connect_account, FakeSpotifyWeb, NoTokenEndpoint};
use core_router::{ModelRouter, RouterConfig};
use core_store::StoreKey;
use core_types::{DomainTag, PrivacyPolicy};
use tower::ServiceExt;

use super::*;
use crate::{AccessPolicy, DeviceService, PairingConfig, SPOTIFY_SERVER_ID};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

const PLAYER: &str = r#"{
  "is_playing": true, "progress_ms": 1000,
  "device": {"id": "dev1", "name": "Office", "type": "Computer", "is_active": true, "volume_percent": 20},
  "item": {"uri": "spotify:track:4uLU6hMCjMI75M1A2tKUQC", "name": "Song", "duration_ms": 200000,
           "artists": [{"name": "Band"}], "album": {"name": "Album", "images": [{"url": "https://i.scdn.co/image/x"}]}}
}"#;
const DEVICES: &str = r#"{"devices": [
  {"id": "dev1", "name": "Office", "type": "Computer", "is_active": true, "volume_percent": 20},
  {"id": "dev2", "name": "Kitchen", "type": "Speaker", "is_active": false}
]}"#;

async fn setup() -> (AppState, Arc<FakeSpotifyWeb>) {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([2; 32])).expect("store"));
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
    let web = FakeSpotifyWeb::new();
    web.on("GET", "/v1/me/player", 200, PLAYER);
    web.on("GET", "/v1/me/player/devices", 200, DEVICES);
    for (method, path) in [
        ("PUT", "/v1/me/player/play"),
        ("PUT", "/v1/me/player/pause"),
        ("PUT", "/v1/me/player"),
        ("POST", "/v1/me/player/next"),
        ("POST", "/v1/me/player/previous"),
    ] {
        web.on(method, path, 204, "");
    }
    let state = AppState::new(store, Arc::new(router), Arc::new(devices), access)
        .with_spotify_transports(Arc::new(NoTokenEndpoint), Arc::clone(&web) as _);
    (state, web)
}

async fn send(app: &Router, method: Method, uri: &str, body: Option<serde_json::Value>) -> (StatusCode, serde_json::Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    let request = request
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value)
}

/// Without a connected account the player is `connected: false` and the controls are `200`
/// no-ops, on this machine and for paired devices alike. Nothing is sent.
#[tokio::test]
async fn disconnected_player_is_a_quiet_no_op() {
    let (state, web) = setup().await;
    for app in [crate::app(state.clone()), crate::remote_app(state.clone())] {
        let (status, body) = send(&app, Method::GET, "/api/v1/spotify/player", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["connected"], false);
        assert_eq!(body["is_playing"], false);
        assert_eq!(body["devices"], json!([]));
        let (status, body) = send(&app, Method::POST, "/api/v1/spotify/player/pause", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], false);
    }
    assert!(web.seen().is_empty());
}

#[tokio::test]
async fn connected_player_reads_state_and_runs_controls() {
    let (state, web) = setup().await;
    connect_account(state.spotify().provider(), "spotify").await;
    let app = crate::app(state.clone());
    let remote = crate::remote_app(state.clone());

    let (status, body) = send(&remote, Method::GET, "/api/v1/spotify/player", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["connected"], true);
    assert_eq!(body["is_playing"], true);
    assert_eq!(body["track_name"], "Song");
    assert_eq!(body["artists"], json!(["Band"]));
    assert_eq!(body["album_name"], "Album");
    assert_eq!(body["device_name"], "Office");
    assert_eq!(body["volume_percent"], 20);
    assert_eq!(body["devices"][1]["name"], "Kitchen");
    assert_eq!(body["premium_required"], false);
    let text = body.to_string();
    assert!(!text.contains("scdn") && !text.contains("https"), "{text}");

    let (status, body) = send(&app, Method::POST, "/api/v1/spotify/player/pause", Some(json!({ "device_id": "dev1" }))).await;
    assert_eq!((status, body["ok"].clone()), (StatusCode::OK, json!(true)));
    for action in ["play", "next", "previous"] {
        let (status, body) = send(&remote, Method::POST, &format!("/api/v1/spotify/player/{action}"), None).await;
        assert_eq!((status, body["ok"].clone()), (StatusCode::OK, json!(true)), "{action}");
    }
    let (status, _) = send(&app, Method::POST, "/api/v1/spotify/player/transfer", Some(json!({ "device_id": "dev2", "play": false }))).await;
    assert_eq!(status, StatusCode::OK);
    let writes = web.writes();
    let paths: Vec<&str> = writes.iter().map(|w| w.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/v1/me/player/pause?device_id=dev1",
            "/v1/me/player/play",
            "/v1/me/player/next",
            "/v1/me/player/previous",
            "/v1/me/player",
        ]
    );
    assert_eq!(writes[4].body, Some(json!({ "device_ids": ["dev2"], "play": false })));

    // Bad input never reaches Spotify.
    let (status, _) = send(&app, Method::POST, "/api/v1/spotify/player/transfer", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = send(&app, Method::POST, "/api/v1/spotify/player/pause", Some(json!({ "device_id": "../x" }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = send(&app, Method::POST, "/api/v1/spotify/player/volume", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(web.writes().len(), 5);

    // Premium required: plain English, and the status shows on the player.
    web.on(
        "PUT",
        "/v1/me/player/pause",
        403,
        r#"{"error":{"status":403,"message":"Premium required","reason":"PREMIUM_REQUIRED"}}"#,
    );
    let (status, body) = send(&app, Method::POST, "/api/v1/spotify/player/pause", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "premium_required", "{body}");
    let (_, body) = send(&app, Method::GET, "/api/v1/spotify/player", None).await;
    assert_eq!(body["premium_required"], true);
}

/// The preferred speaker is set on this machine only and shows on the player.
#[tokio::test]
async fn preferred_device_is_loopback_only() {
    let (state, _web) = setup().await;
    connect_account(state.spotify().provider(), "spotify").await;
    let app = crate::app(state.clone());
    let remote = crate::remote_app(state.clone());
    let (status, _) = send(&remote, Method::PUT, "/api/v1/spotify/preferred-device", Some(json!({ "device_name": "Kitchen" }))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = send(&app, Method::PUT, "/api/v1/spotify/preferred-device", Some(json!({ "device_name": "  Kitchen\n" }))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["preferred_device_name"], "Kitchen");
    let (_, body) = send(&app, Method::GET, "/api/v1/spotify/player", None).await;
    assert_eq!(body["preferred_device_name"], "Kitchen");
    let (status, _) = send(&app, Method::PUT, "/api/v1/spotify/preferred-device", Some(json!({ "device_name": "x".repeat(101) }))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, body) = send(&app, Method::PUT, "/api/v1/spotify/preferred-device", Some(json!({ "device_name": null }))).await;
    assert_eq!(body["preferred_device_name"], serde_json::Value::Null);
}

/// Connecting starts the history poller and adds the `spotify` tools; `Sync now` wakes it;
/// disconnecting stops the poller, forgets its cursor and removes the tools.
#[tokio::test]
async fn connect_and_disconnect_drive_the_poller_and_the_tools() {
    let (state, _web) = setup().await;
    let app = crate::app(state.clone());
    start_spotify_accounts(&state).await.expect("start");
    assert!(state.mcp().locality(SPOTIFY_SERVER_ID).is_none());

    connect_account(state.spotify().provider(), "spotify").await;
    sync_spotify_live(&state, "spotify", true).await;
    assert_eq!(state.mcp().domain(SPOTIFY_SERVER_ID), Some(DomainTag::Media));
    assert_eq!(state.mcp().tools().len(), 4);
    assert_eq!(state.connectors().sources_for(DomainTag::Media), ["spotify:spotify"]);
    let (_, listed) = send(&app, Method::GET, "/api/v1/connectors/status", None).await;
    let text = listed.to_string();
    assert!(text.contains("\"kind\":\"spotify\""), "{text}");
    let (status, body) = send(&app, Method::POST, "/api/v1/connectors/spotify/sync", None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (status, _) = send(&app, Method::POST, "/api/v1/connectors/spotify/sync", None).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    let (status, body) = send(&app, Method::DELETE, "/api/v1/connectors/spotify/spotify", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(state.mcp().locality(SPOTIFY_SERVER_ID).is_none());
    assert!(state.connectors().sources_for(DomainTag::Media).is_empty());
    let (status, _) = send(&app, Method::POST, "/api/v1/connectors/spotify/sync", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The status lists the exact redirect URI to register, with no guesswork.
#[tokio::test]
async fn status_carries_the_redirect_uri() {
    let (state, _web) = setup().await;
    let app = crate::app(state);
    let (_, body) = send(&app, Method::GET, "/api/v1/connectors/spotify/status", None).await;
    assert_eq!(
        body["redirect_uri"],
        "http://127.0.0.1:8420/api/v1/connectors/spotify/oauth/callback"
    );
}

/// A `media` turn card: live Now Playing and devices, no URL anywhere; with nothing playing
/// (`204`), the plays the poller stored remain. Untrusted, since Spotify names the tracks.
#[tokio::test]
async fn media_card_is_live_and_falls_back_to_recent_plays() {
    use core_connectors::{IngestSink, SpotifyHistoryPoller};
    use core_types::{ResponseCard, TrustTaint};

    let (state, web) = setup().await;
    // Not connected: a `not_connected` card with nothing in it.
    let none = crate::cards::hydrate_turn_cards(&state, "what's playing?", &[DomainTag::Media].into())
        .await
        .expect("cards");
    assert_eq!(none.len(), 1);
    assert_eq!(none[0].sync.as_str(), "not_connected");
    assert!(none[0].card.is_empty());

    connect_account(state.spotify().provider(), "spotify").await;
    let cards = crate::cards::hydrate_turn_cards(&state, "what's playing?", &[DomainTag::Media].into())
        .await
        .expect("cards");
    let card = &cards[0];
    assert_eq!(card.trust, TrustTaint::UntrustedExternal);
    let ResponseCard::Media { now_playing, device_name, devices, is_playing, .. } = &card.card else {
        panic!("media card");
    };
    assert!(*is_playing);
    assert_eq!(now_playing.as_ref().expect("track").name, "Song");
    assert_eq!(device_name.as_deref(), Some("Office"));
    assert_eq!(devices.len(), 2);
    let wire = serde_json::to_string(&cards).expect("json");
    assert!(!wire.contains("scdn") && !wire.contains("https") && !wire.contains("spotify:track"), "{wire}");

    // Nothing playing now: the stored history is the card.
    web.on("GET", "/v1/me/player", 204, "");
    web.on(
        "GET",
        "/v1/me/player/recently-played",
        200,
        r#"{"items":[{"played_at":"2026-12-01T10:00:00Z","track":{"uri":"spotify:track:aaa","name":"Earlier","artists":[{"name":"Band"}]}}]}"#,
    );
    let sink = Arc::new(IngestSink::new(Arc::clone(&state.store)));
    SpotifyHistoryPoller::new(Arc::clone(&state.spotify.provider), "spotify", sink)
        .poll()
        .await
        .expect("poll");
    let cards = crate::cards::hydrate_turn_cards(&state, "what did I listen to", &[DomainTag::Media].into())
        .await
        .expect("cards");
    let ResponseCard::Media { now_playing, recent, .. } = &cards[0].card else {
        panic!("media card");
    };
    assert!(now_playing.is_none());
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].name, "Earlier");
}

/// Issue #37: "play it" after a `media` turn stays `media`. The generic verb "play" matches no
/// stored record, so a "Google Play" email is neither retrieved nor shown as an `email` card.
/// Fails without the fix: "play it" alone classifies as `public`, Layer B matches "play" in the
/// email, and the email card is promoted into the turn. (Issue #52: on a hub with Spotify; `media`
/// is a capability-gated domain.)
#[tokio::test]
async fn play_it_after_a_media_turn_stays_media_and_never_pulls_google_play_mail() {
    use core_store::{RawCaptureStore, ThreadStore};
    use core_types::{ChatMessage, ChatRole, ChatThread, RawCapture, TrustTaint};

    let (state, _web) = setup().await;
    connect_account(state.spotify().provider(), "spotify").await;
    let now = chrono::Utc::now();
    let thread_id = uuid::Uuid::new_v4();
    state
        .store
        .create_thread(&ChatThread {
            id: thread_id,
            title: "t".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("thread");
    state
        .store
        .append_message(&ChatMessage {
            id: uuid::Uuid::new_v4(),
            thread_id,
            role: ChatRole::User,
            content: "play some jazz on spotify".to_owned(),
            domains: BTreeSet::from([DomainTag::Media]),
            trust: TrustTaint::TrustedUser,
            model_used: None,
            created_at: now,
            cards: Vec::new(),
            pinned_local: false,
        })
        .await
        .expect("message");
    state
        .store
        .insert_raw_capture(&RawCapture {
            id: uuid::Uuid::new_v4(),
            source: "google:me:gmail".to_owned(),
            content: "Your Google Play order receipt: play pass monthly".to_owned(),
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: None,
            captured_at: now,
            expires_at: now + chrono::Duration::days(30),
            consolidated: false,
        })
        .await
        .expect("capture");

    let body: crate::chat::ChatRequest =
        serde_json::from_value(json!({ "thread_id": thread_id, "message": "play it" })).expect("body");
    let (request, _) = crate::chat::build_request(&state, &body).await.expect("request");
    assert_eq!(request.input_domains, BTreeSet::from([DomainTag::Media]));
    assert!(
        request.retrieved_memories.iter().all(|c| c.domain != DomainTag::Email),
        "{:?}",
        request.retrieved_memories.iter().map(|c| &c.content).collect::<Vec<_>>()
    );
    // Issue #57: no card at all. Not the email card, and not the `media` card either: a topic a
    // short follow-up only carries hydrates no read-only card (a Spotify tool that runs still
    // refreshes the `media` card after it).
    let cards: Vec<DomainTag> = request.verified_cards.iter().map(|c| c.domain).collect();
    assert_eq!(cards, []);

    // A message with its own topic is left alone.
    let body: crate::chat::ChatRequest =
        serde_json::from_value(json!({ "thread_id": thread_id, "message": "what is the capital of australia?" }))
            .expect("body");
    let (request, _) = crate::chat::build_request(&state, &body).await.expect("request");
    assert!(!request.input_domains.contains(&DomainTag::Media), "{:?}", request.input_domains);
}

/// A smart home MCP server (as a `config.toml` Home Assistant server would be) with one tool.
struct SmartHomeServer;

#[async_trait::async_trait]
impl core_mcp::LocalMcpTransport for SmartHomeServer {
    fn fingerprint(&self) -> String {
        "smart-home".to_owned()
    }
    async fn list_tools(&self) -> core_mcp::McpResult<Vec<core_mcp::ToolDescriptor>> {
        Ok(vec![core_mcp::ToolDescriptor {
            name: "set_light".to_owned(),
            description: "Sets a light".to_owned(),
            input_schema: json!({ "type": "object" }),
        }])
    }
    async fn call_tool(
        &self,
        _call: &core_mcp::McpToolCall,
    ) -> core_mcp::McpResult<core_mcp::McpToolOutput> {
        Ok(core_mcp::McpToolOutput {
            content: Vec::new(),
            structured_content: None,
            is_error: false,
        })
    }
}

/// Issue #49: a natural 6-word correction ("actually make them warm white instead") after a Hue
/// turn keeps the `smart_home` topic, end to end through `build_request`. Fails with the old
/// 5-word limit (the turn was `public`, so it could go to the cloud and was offered no Hue tool).
/// (Issue #52: on a hub with a smart home server; `smart_home` is a capability-gated domain.)
#[tokio::test]
async fn a_six_word_correction_after_a_hue_turn_stays_smart_home() {
    use core_store::ThreadStore;
    use core_types::{ChatMessage, ChatRole, ChatThread, TrustTaint};

    let (state, _web) = setup().await;
    state
        .mcp()
        .register_local(
            core_mcp::McpServerConfig::new("home", DomainTag::SmartHome),
            Arc::new(SmartHomeServer),
        )
        .expect("home");
    state.mcp().refresh_tools("home").await.expect("home tools");
    let now = chrono::Utc::now();
    let thread_id = uuid::Uuid::new_v4();
    state
        .store
        .create_thread(&ChatThread {
            id: thread_id,
            title: "t".to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("thread");
    state
        .store
        .append_message(&ChatMessage {
            id: uuid::Uuid::new_v4(),
            thread_id,
            role: ChatRole::User,
            content: "office lights purple".to_owned(),
            domains: BTreeSet::from([DomainTag::SmartHome]),
            trust: TrustTaint::TrustedUser,
            model_used: None,
            created_at: now,
            cards: Vec::new(),
            pinned_local: true,
        })
        .await
        .expect("message");

    for message in ["actually make them warm white instead", "wait, make them a bit warmer please"] {
        let body: crate::chat::ChatRequest =
            serde_json::from_value(json!({ "thread_id": thread_id, "message": message })).expect("body");
        let (request, _) = crate::chat::build_request(&state, &body).await.expect("request");
        assert!(request.input_domains.contains(&DomainTag::SmartHome), "{message}: {:?}", request.input_domains);
        assert!(!request.input_domains.contains(&DomainTag::Public), "{message}: {:?}", request.input_domains);
    }
}
