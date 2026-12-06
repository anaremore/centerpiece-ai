use std::sync::Arc;

use core_store::{RawCaptureFilter, RawCaptureStore, SqliteStore, StoreKey, SyncCursorStore};
use core_types::{DomainTag, TrustTaint};
use serde_json::json;

use super::fake::{connected_provider, FakeSpotifyWeb};
use super::*;
use crate::spotify_oauth::SpotifyTokenStatus;

fn store() -> Arc<SqliteStore> {
    Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([9; 32])).expect("store"))
}

const PLAYER: &str = r#"{
  "is_playing": true,
  "progress_ms": 61000,
  "shuffle_state": false,
  "repeat_state": "off",
  "device": {"id": "dev1", "name": "Kitchen\u0007 speaker", "type": "Speaker", "is_active": true, "volume_percent": 140},
  "item": {
    "uri": "spotify:track:4uLU6hMCjMI75M1A2tKUQC",
    "name": "Song",
    "duration_ms": 200000,
    "artists": [{"name": "Band"}, {"name": "Guest"}],
    "album": {"name": "Album", "images": [{"url": "https://i.scdn.co/image/abc", "height": 640}]}
  }
}"#;

#[test]
fn playback_parses_bounded_plain_text_and_drops_images() {
    let playback = parse_playback(200, PLAYER.as_bytes()).expect("parse").expect("some");
    assert!(playback.is_playing);
    let track = playback.track.expect("track");
    assert_eq!(track.name, "Song");
    assert_eq!(track.artists_text(), "Band, Guest");
    assert_eq!(track.album.as_deref(), Some("Album"));
    assert_eq!(track.uri.as_deref(), Some("spotify:track:4uLU6hMCjMI75M1A2tKUQC"));
    let device = playback.device.expect("device");
    // Control characters are dropped and the volume is capped.
    assert_eq!(device.name, "Kitchen speaker");
    assert_eq!(device.volume_percent, Some(100));
    let printed = format!("{:?}", parse_playback(200, PLAYER.as_bytes()).expect("parse"));
    assert!(!printed.contains("scdn") && !printed.contains("https"), "{printed}");
}

/// `204 No Content` (and an empty `200`) means nothing is playing, not an error.
#[test]
fn no_content_is_nothing_playing() {
    assert_eq!(parse_playback(204, b"").expect("204"), None);
    assert_eq!(parse_playback(200, b"  ").expect("empty"), None);
    assert!(parse_playback(200, b"<html>").is_err());
}

#[test]
fn uris_and_ids_are_validated() {
    assert!(valid_spotify_uri("spotify:track:4uLU6hMCjMI75M1A2tKUQC"));
    assert!(valid_spotify_uri("spotify:playlist:37i9dQZF1DXcBWIGoYBM5M"));
    for bad in [
        "spotify:track:",
        "spotify:user:abc",
        "spotify:track:abc:def",
        "https://open.spotify.com/track/abc",
        "spotify:track:abc/../x",
        "spotify:track:a b",
    ] {
        assert!(!valid_spotify_uri(bad), "{bad}");
    }
    assert!(valid_spotify_id("74ASZWbe4lXaubB36ztrGX"));
    assert!(!valid_spotify_id("a/b"));
    assert!(!valid_spotify_id(""));
}

/// Search asks for at most 10 results (Feb 2026 Development Mode cap), encodes the query, and
/// keeps only valid URIs.
#[tokio::test]
async fn search_is_capped_at_ten_and_encoded() {
    let store = store();
    let web = FakeSpotifyWeb::new();
    web.on(
        "GET",
        "/v1/search",
        200,
        r#"{"tracks":{"items":[
            {"uri":"spotify:track:aaa","name":"One","artists":[{"name":"A"}]},
            {"uri":"https://evil.example/x","name":"Bad"},
            null
        ]}}"#,
    );
    let api = SpotifyWebApi::new(connected_provider(&store, &web).await);
    let hits = api
        .search("spotify", "jazz & blues #1", SpotifySearchKind::Track, 50)
        .await
        .expect("search");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].uri, "spotify:track:aaa");
    assert_eq!(hits[0].by, "A");
    let seen = web.seen();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].path.ends_with("&type=track&limit=10"), "{}", seen[0].path);
    assert!(seen[0].path.contains("q=jazz+%26+blues+%231"), "{}", seen[0].path);
}

/// The Feb 2026 endpoints: `/v1/me/library?uris=` and `/v1/playlists/{id}/items`, never the
/// deprecated `/v1/me/tracks` or `/v1/playlists/{id}/tracks`.
#[tokio::test]
async fn library_and_playlist_use_the_current_endpoints() {
    let store = store();
    let web = FakeSpotifyWeb::new();
    web.on("PUT", "/v1/me/library", 200, "");
    web.on("DELETE", "/v1/me/library", 200, "");
    web.on("POST", "/v1/playlists/pl1/items", 201, r#"{"snapshot_id":"x"}"#);
    let api = SpotifyWebApi::new(connected_provider(&store, &web).await);
    let uri = "spotify:track:4uLU6hMCjMI75M1A2tKUQC";
    api.set_saved("spotify", uri, true).await.expect("save");
    api.set_saved("spotify", uri, false).await.expect("remove");
    api.add_to_playlist("spotify", "pl1", uri).await.expect("add");
    let writes = web.writes();
    let paths: Vec<(&str, &str)> = writes.iter().map(|w| (w.method.as_str(), w.path.as_str())).collect();
    assert_eq!(
        paths,
        [
            ("PUT", "/v1/me/library?uris=spotify%3Atrack%3A4uLU6hMCjMI75M1A2tKUQC"),
            ("DELETE", "/v1/me/library?uris=spotify%3Atrack%3A4uLU6hMCjMI75M1A2tKUQC"),
            ("POST", "/v1/playlists/pl1/items"),
        ]
    );
    assert_eq!(writes[2].body, Some(json!({ "uris": [uri] })));
    for w in &writes {
        assert!(!w.path.contains("/v1/me/tracks") && !w.path.ends_with("/tracks"), "{}", w.path);
    }
    // A hostile playlist id or URI never reaches a request.
    assert!(api.add_to_playlist("spotify", "../me", uri).await.is_err());
    assert!(api.set_saved("spotify", "spotify:track:x/../y", true).await.is_err());
    assert_eq!(web.writes().len(), 3);
}

/// `403 PREMIUM_REQUIRED` is persisted; the next playback command that succeeds lifts it back to
/// `active` (#26a Note 5). Fails without `note_playback_ok`.
#[tokio::test]
async fn premium_required_is_lifted_by_a_successful_command() {
    let store = store();
    let web = FakeSpotifyWeb::new();
    web.on(
        "PUT",
        "/v1/me/player/pause",
        403,
        r#"{"error":{"status":403,"message":"Player command failed: Premium required","reason":"PREMIUM_REQUIRED"}}"#,
    );
    let provider = connected_provider(&store, &web).await;
    let api = SpotifyWebApi::new(Arc::clone(&provider));
    assert!(matches!(api.pause("spotify", None).await, Err(SpotifyError::PremiumRequired)));
    let status = provider.summary("spotify").await.expect("summary").expect("some").status;
    assert_eq!(status, SpotifyTokenStatus::PremiumRequired);

    web.on("PUT", "/v1/me/player/pause", 204, "");
    api.pause("spotify", None).await.expect("pause");
    let status = provider.summary("spotify").await.expect("summary").expect("some").status;
    assert_eq!(status, SpotifyTokenStatus::Active);
}

#[tokio::test]
async fn commands_clamp_volume_and_target_devices() {
    let store = store();
    let web = FakeSpotifyWeb::new();
    for (method, path) in [
        ("PUT", "/v1/me/player/volume"),
        ("PUT", "/v1/me/player/play"),
        ("PUT", "/v1/me/player"),
        ("PUT", "/v1/me/player/shuffle"),
        ("PUT", "/v1/me/player/repeat"),
        ("POST", "/v1/me/player/next"),
        ("POST", "/v1/me/player/previous"),
    ] {
        web.on(method, path, 204, "");
    }
    let api = SpotifyWebApi::new(connected_provider(&store, &web).await);
    api.set_volume("spotify", 250).await.expect("volume");
    api.play("spotify", &PlayTarget::Context("spotify:album:abc".to_owned()), Some("dev1"))
        .await
        .expect("play");
    api.transfer("spotify", "dev2", true).await.expect("transfer");
    api.shuffle("spotify", true).await.expect("shuffle");
    api.repeat("spotify", SpotifyRepeat::Track).await.expect("repeat");
    api.next("spotify").await.expect("next");
    api.previous("spotify").await.expect("previous");
    assert!(api.play("spotify", &PlayTarget::Resume, Some("dev?x=1")).await.is_err());
    assert!(api.transfer("spotify", "", true).await.is_err());
    let writes = web.writes();
    let paths: Vec<&str> = writes.iter().map(|w| w.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/v1/me/player/volume?volume_percent=100",
            "/v1/me/player/play?device_id=dev1",
            "/v1/me/player",
            "/v1/me/player/shuffle?state=true",
            "/v1/me/player/repeat?state=track",
            "/v1/me/player/next",
            "/v1/me/player/previous",
        ]
    );
    assert_eq!(writes[1].body, Some(json!({ "context_uri": "spotify:album:abc" })));
    assert_eq!(writes[2].body, Some(json!({ "device_ids": ["dev2"], "play": true })));
}

fn history(items: &[(&str, &str)]) -> String {
    let items: Vec<serde_json::Value> = items
        .iter()
        .map(|(played_at, name)| {
            json!({
                "played_at": played_at,
                "track": {
                    "uri": "spotify:track:4uLU6hMCjMI75M1A2tKUQC",
                    "name": name,
                    "artists": [{"name": "Band"}],
                    "album": {"name": "Album", "images": [{"url": "https://i.scdn.co/image/x"}]}
                }
            })
        })
        .collect();
    json!({ "items": items }).to_string()
}

/// Plays become `media` captures of `untrusted_external` trust, deduplicated; the cursor moves to
/// the newest play and is sent as `after`; no image URL is stored.
#[tokio::test]
async fn history_poller_ingests_media_captures_with_a_cursor() {
    let store = store();
    let web = FakeSpotifyWeb::new();
    web.on(
        "GET",
        "/v1/me/player/recently-played",
        200,
        &history(&[("2026-12-01T10:05:00.000Z", "Two"), ("2026-12-01T10:00:00.000Z", "One")]),
    );
    let provider = connected_provider(&store, &web).await;
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let poller = SpotifyHistoryPoller::new(provider, "spotify", Arc::clone(&sink));
    let stats = poller.poll().await.expect("poll");
    assert_eq!(stats.items_ingested, 2, "{stats:?}");
    assert_eq!(web.seen()[0].path, "/v1/me/player/recently-played?limit=20");

    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Media),
            ..RawCaptureFilter::default()
        })
        .await
        .expect("captures");
    assert_eq!(captures.len(), 2);
    for capture in &captures {
        assert_eq!(capture.domain, DomainTag::Media);
        assert_eq!(capture.trust, TrustTaint::UntrustedExternal);
        assert_eq!(capture.source, "spotify:spotify");
        let all = format!("{} {}", capture.content, capture.metadata_json.as_deref().unwrap_or_default());
        assert!(!all.contains("scdn") && !all.contains("https"), "{all}");
        let play = play_of_capture(capture).expect("play metadata");
        assert_eq!(play.artists, "Band");
    }
    let cursor = store.get_sync_cursor("spotify:spotify").await.expect("cursor").expect("some");
    let after: serde_json::Value = serde_json::from_str(&cursor.cursor).expect("json");
    let newest = DateTime::parse_from_rfc3339("2026-12-01T10:05:00Z").expect("time").timestamp_millis();
    assert_eq!(after["after_ms"], newest);

    // The next poll asks only for later plays; an overlapping answer stores nothing twice.
    let stats = poller.poll().await.expect("poll again");
    assert_eq!(stats.items_ingested, 0, "{stats:?}");
    let history_paths: Vec<String> = web
        .seen()
        .into_iter()
        .map(|r| r.path)
        .filter(|p| p.starts_with("/v1/me/player/recently-played"))
        .collect();
    assert_eq!(history_paths[1], format!("/v1/me/player/recently-played?limit=20&after={newest}"));
}

const EPISODE_PLAYER: &str = r#"{
  "is_playing": true,
  "progress_ms": 1000,
  "currently_playing_type": "episode",
  "item": {
    "type": "episode",
    "uri": "spotify:episode:512ojhOuo1ktJprKbVcKyQ",
    "name": "Episode 12: Tides",
    "duration_ms": 3600000,
    "images": [{"url": "https://i.scdn.co/image/ep"}],
    "show": {"name": "Ocean Pod", "publisher": "Sea", "images": [{"url": "https://i.scdn.co/image/show"}]}
  }
}"#;

/// Issue #37: the player is asked for episodes too, and an episode shows its title and show,
/// without any image URL.
#[tokio::test]
async fn playback_asks_for_and_parses_podcast_episodes() {
    let parsed = parse_playback(200, EPISODE_PLAYER.as_bytes()).expect("parse").expect("some");
    let track = parsed.track.expect("episode");
    assert!(track.is_episode);
    assert_eq!(track.name, "Episode 12: Tides");
    assert_eq!(track.artists_text(), "Ocean Pod");
    assert_eq!(track.album, None);
    let printed = format!("{track:?}");
    assert!(!printed.contains("scdn") && !printed.contains("https"), "{printed}");
    let music = parse_playback(200, PLAYER.as_bytes()).expect("parse").expect("some");
    assert!(!music.track.expect("track").is_episode);

    let store = store();
    let web = FakeSpotifyWeb::new();
    web.on("GET", "/v1/me/player", 200, EPISODE_PLAYER);
    let api = SpotifyWebApi::new(connected_provider(&store, &web).await);
    let playback = api.playback("spotify").await.expect("playback").expect("some");
    assert!(playback.track.expect("episode").is_episode);
    assert_eq!(web.seen()[0].path, "/v1/me/player?additional_types=track,episode");
}

const SAVED_EPISODES: &str = r#"{"items": [
  {"added_at": "2026-12-01T09:00:00Z", "episode": {"id": "512ojhOuo1ktJprKbVcKyQ", "uri": "spotify:episode:512ojhOuo1ktJprKbVcKyQ",
    "name": "Episode 12: Tides", "images": [{"url": "https://i.scdn.co/image/ep"}],
    "resume_point": {"fully_played": false, "resume_position_ms": 120000},
    "show": {"name": "Ocean Pod", "images": [{"url": "https://i.scdn.co/image/show"}]}}},
  {"added_at": "2026-11-30T09:00:00Z", "episode": {"id": "0Q86acNRm6V9GYx55SXKwf", "name": "Pilot",
    "resume_point": {"fully_played": true, "resume_position_ms": 0}, "show": {"name": "Other Show"}}},
  {"added_at": "2026-11-29T09:00:00Z", "episode": null},
  {"added_at": "2026-11-29T09:00:00Z", "episode": {"id": "bad/id", "name": "Steered"}}
]}"#;

/// Issue #37: saved podcast episodes become `media` captures of `untrusted_external` trust, in
/// plain text, deduplicated by episode id and progress, with no image URL.
#[tokio::test]
async fn history_poller_stores_saved_episodes_once() {
    let store = store();
    let web = FakeSpotifyWeb::new();
    web.on("GET", "/v1/me/player/recently-played", 200, r#"{"items":[]}"#);
    web.on("GET", "/v1/me/episodes", 200, SAVED_EPISODES);
    let provider = connected_provider(&store, &web).await;
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let poller = SpotifyHistoryPoller::new(provider, "spotify", Arc::clone(&sink));
    let stats = poller.poll().await.expect("poll");
    assert_eq!(stats.items_ingested, 2, "{stats:?}");
    assert!(web.seen().iter().any(|r| r.path == "/v1/me/episodes?limit=20"));
    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Media),
            ..RawCaptureFilter::default()
        })
        .await
        .expect("captures");
    let mut contents: Vec<&str> = captures.iter().map(|c| c.content.as_str()).collect();
    contents.sort_unstable();
    assert_eq!(
        contents,
        [
            "Episode: Episode 12: Tides — Ocean Pod (in progress) on Spotify",
            "Episode: Pilot — Other Show (played) on Spotify",
        ]
    );
    for capture in &captures {
        assert_eq!(capture.trust, TrustTaint::UntrustedExternal);
        let all = format!("{} {}", capture.content, capture.metadata_json.as_deref().unwrap_or_default());
        assert!(!all.contains("scdn") && !all.contains("https"), "{all}");
        assert!(play_of_capture(capture).is_none(), "an episode is not a play");
    }
    let stats = poller.poll().await.expect("poll again");
    assert_eq!(stats.items_ingested, 0, "{stats:?}");
    assert_eq!(stats.items_skipped_duplicate, 2, "{stats:?}");
}

/// Issue #37: a grant made before `user-library-read` was asked for gets `403` from
/// `/v1/me/episodes`. The poll still succeeds, the plays are stored, and the account is neither
/// `reauth_required` nor `premium_required`.
#[tokio::test]
async fn saved_episodes_403_is_skipped_quietly() {
    let store = store();
    let web = FakeSpotifyWeb::new();
    web.on(
        "GET",
        "/v1/me/player/recently-played",
        200,
        &history(&[("2026-12-01T10:00:00.000Z", "One")]),
    );
    web.on(
        "GET",
        "/v1/me/episodes",
        403,
        r#"{"error":{"status":403,"message":"Insufficient client scope"}}"#,
    );
    let provider = connected_provider(&store, &web).await;
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let poller = SpotifyHistoryPoller::new(Arc::clone(&provider), "spotify", sink);
    let stats = poller.poll().await.expect("a 403 on episodes is not fatal");
    assert_eq!(stats.items_ingested, 1, "{stats:?}");
    assert!(stats.errors.is_empty(), "{stats:?}");
    let summary = provider.summary("spotify").await.expect("summary").expect("some");
    assert_eq!(summary.status, SpotifyTokenStatus::Active);
}

/// A refused grant stops the poller as `ReauthRequired` and saves no cursor.
#[tokio::test]
async fn history_poller_stops_when_not_connected() {
    let store = store();
    let web = FakeSpotifyWeb::new();
    let provider = connected_provider(&store, &web).await;
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let poller = SpotifyHistoryPoller::new(provider, "someone-else", sink);
    assert!(matches!(poller.poll().await, Err(ConnectorError::ReauthRequired(_))));
    assert!(store.get_sync_cursor("spotify:someone-else").await.expect("cursor").is_none());
    assert!(web.seen().is_empty());
}
