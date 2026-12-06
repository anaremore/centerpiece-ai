//! The Spotify Web API (Issue #26b): playback state and Connect control, library and playlist
//! changes, and [`SpotifyHistoryPoller`], the pull sync of recently played tracks.
//!
//! Every request goes through [`SpotifyTokenProvider::api_request`] (Issue #26a): `https://` to
//! `api.spotify.com` only, through a client whose resolver knows no other name, resolved to public
//! addresses, without redirects or proxy, with bounded response bodies and `Zeroizing` tokens.
//!
//! What comes back is parsed into small, bounded, plain-text types. Images (`i.scdn.co`) and every
//! other URL Spotify sends are never parsed, stored or passed on: the web app's CSP allows
//! `img-src 'self' data: blob:` only, and nothing here gives it a reason to change.
//!
//! February 2026 Web API: library changes use `/v1/me/library` with a `uris` query parameter and
//! playlist additions `/v1/playlists/{id}/items` (never the deprecated `/v1/me/tracks` or
//! `/v1/playlists/{id}/tracks`), and a search asks for at most [`MAX_SEARCH_LIMIT`] results, the
//! Development Mode cap.
//!
//! A `403 PREMIUM_REQUIRED` is persisted by the provider as the account's `premium_required`
//! status; any playback command that succeeds lifts it back to `active`
//! ([`SpotifyTokenProvider::note_playback_ok`]).

use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_store::{SyncCursor, SyncCursorStore};
use core_types::{DomainTag, RawCapture, TrustTaint};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::ConnectorError;
use crate::google_workspace::capture_expiry;
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestItem, IngestRecord, IngestSink, IngestStats,
    IngestStore,
};
use crate::spotify_oauth::{SpotifyError, SpotifyTokenProvider};

/// Spotify's Development Mode cap on `limit` for `/v1/search` (February 2026).
pub const MAX_SEARCH_LIMIT: u8 = 10;
/// Recently played tracks asked for per poll (Spotify's maximum is 50).
pub const RECENTLY_PLAYED_LIMIT: u8 = 20;
/// Saved podcast episodes asked for per poll (Issue #37).
pub const SAVED_EPISODES_LIMIT: u8 = 20;
/// The player path: `additional_types` makes Spotify describe a podcast episode that plays (it
/// otherwise answers `item: null` for one).
pub const PLAYER_PATH: &str = "/v1/me/player?additional_types=track,episode";
/// Longest text field kept from a Spotify answer, in characters.
const MAX_TEXT_CHARS: usize = 200;
/// Most artists kept per track.
const MAX_ARTISTS: usize = 6;
/// Most Connect devices kept.
pub const MAX_DEVICES: usize = 16;
/// Longest search query sent, in characters.
pub const MAX_QUERY_CHARS: usize = 200;
/// Playlists of the user read to find one by name.
const PLAYLIST_PAGE: u8 = 50;

/// Plain text: control characters dropped, whitespace collapsed, at most [`MAX_TEXT_CHARS`].
#[must_use]
pub fn clean_text(raw: &str) -> String {
    raw.split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MAX_TEXT_CHARS)
        .collect()
}

/// `spotify:<type>:<base62 id>` with a known type, as Spotify uses them. Anything else is
/// refused, so no URI from an answer can steer a request elsewhere.
#[must_use]
pub fn valid_spotify_uri(uri: &str) -> bool {
    let mut parts = uri.split(':');
    let (Some("spotify"), Some(kind), Some(id), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    matches!(kind, "track" | "album" | "playlist" | "artist" | "episode" | "show")
        && valid_spotify_id(id)
}

/// A Spotify base62 id (tracks, albums, playlists) or a device id: ASCII letters and digits, 1
/// to 128 of them.
#[must_use]
pub fn valid_spotify_id(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn query_value(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

// ---------------------------------------------------------------------------------------------
// What the Web API answers, bounded
// ---------------------------------------------------------------------------------------------

/// A track (or podcast episode). Plain text and a validated URI: no image, no other URL.
///
/// For an episode, `artists` holds the show's name and `album` is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpotifyTrack {
    pub uri: Option<String>,
    pub name: String,
    pub artists: Vec<String>,
    pub album: Option<String>,
    pub duration_ms: Option<u64>,
    /// A podcast episode rather than a music track.
    pub is_episode: bool,
}

impl SpotifyTrack {
    /// Artist names joined with `, `.
    #[must_use]
    pub fn artists_text(&self) -> String {
        self.artists.join(", ")
    }
}

/// A Spotify Connect device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpotifyDevice {
    /// `None` for a device Spotify gives no id (it cannot be targeted then).
    pub id: Option<String>,
    pub name: String,
    pub device_type: String,
    pub is_active: bool,
    /// Spotify refuses commands to it.
    pub is_restricted: bool,
    pub volume_percent: Option<u8>,
}

/// The playback state of the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpotifyPlayback {
    pub is_playing: bool,
    pub progress_ms: Option<u64>,
    pub track: Option<SpotifyTrack>,
    pub device: Option<SpotifyDevice>,
    pub shuffle: Option<bool>,
    pub repeat: Option<String>,
}

/// A recently played track.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpotifyPlay {
    pub track: SpotifyTrack,
    pub played_at: DateTime<Utc>,
}

/// A search result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpotifySearchHit {
    pub uri: String,
    pub name: String,
    /// Artists of a track or album, the owner of a playlist, empty for an artist.
    pub by: String,
}

/// What a search looks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpotifySearchKind {
    Track,
    Album,
    Playlist,
    Artist,
}

impl SpotifySearchKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Track => "track",
            Self::Album => "album",
            Self::Playlist => "playlist",
            Self::Artist => "artist",
        }
    }

    const fn plural(self) -> &'static str {
        match self {
            Self::Track => "tracks",
            Self::Album => "albums",
            Self::Playlist => "playlists",
            Self::Artist => "artists",
        }
    }
}

/// Repeat modes of `/v1/me/player/repeat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpotifyRepeat {
    Track,
    Context,
    Off,
}

impl SpotifyRepeat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Track => "track",
            Self::Context => "context",
            Self::Off => "off",
        }
    }
}

fn text_of(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(clean_text)
        .filter(|text| !text.is_empty())
}

fn parse_track(value: &Value) -> Option<SpotifyTrack> {
    let name = text_of(value, "name")?;
    let uri = value
        .get("uri")
        .and_then(Value::as_str)
        .filter(|uri| valid_spotify_uri(uri))
        .map(str::to_owned);
    let is_episode = value.get("type").and_then(Value::as_str) == Some("episode")
        || uri.as_deref().is_some_and(|u| u.starts_with("spotify:episode:"));
    let mut artists: Vec<String> = value
        .get("artists")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(|a| text_of(a, "name")).take(MAX_ARTISTS).collect())
        .unwrap_or_default();
    // A podcast episode has a show instead of artists.
    if artists.is_empty() {
        if let Some(show) = value.get("show").and_then(|show| text_of(show, "name")) {
            artists.push(show);
        }
    }
    let album = value.get("album").and_then(|album| text_of(album, "name"));
    Some(SpotifyTrack {
        uri,
        name,
        artists,
        album,
        duration_ms: value.get("duration_ms").and_then(Value::as_u64),
        is_episode,
    })
}

fn percent(value: &Value) -> Option<u8> {
    value
        .as_u64()
        .map(|v| u8::try_from(v.min(100)).unwrap_or(100))
}

fn parse_device(value: &Value) -> Option<SpotifyDevice> {
    Some(SpotifyDevice {
        id: value
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| valid_spotify_id(id))
            .map(str::to_owned),
        name: text_of(value, "name")?,
        device_type: text_of(value, "type").unwrap_or_else(|| "Unknown".to_owned()),
        is_active: value.get("is_active").and_then(Value::as_bool).unwrap_or(false),
        is_restricted: value.get("is_restricted").and_then(Value::as_bool).unwrap_or(false),
        volume_percent: value.get("volume_percent").and_then(percent),
    })
}

fn parse_json(body: &[u8]) -> Result<Value, SpotifyError> {
    serde_json::from_slice(body).map_err(|_| {
        SpotifyError::Connector(ConnectorError::ParseError(
            "unexpected answer from the Spotify Web API".to_owned(),
        ))
    })
}

/// `GET /v1/me/player`. `204 No Content` (or an empty body) means nothing is loaded anywhere.
pub fn parse_playback(status: u16, body: &[u8]) -> Result<Option<SpotifyPlayback>, SpotifyError> {
    if status == 204 || body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let value = parse_json(body)?;
    Ok(Some(SpotifyPlayback {
        is_playing: value.get("is_playing").and_then(Value::as_bool).unwrap_or(false),
        progress_ms: value.get("progress_ms").and_then(Value::as_u64),
        track: value.get("item").and_then(parse_track),
        device: value.get("device").and_then(parse_device),
        shuffle: value.get("shuffle_state").and_then(Value::as_bool),
        repeat: value
            .get("repeat_state")
            .and_then(Value::as_str)
            .filter(|r| matches!(*r, "off" | "track" | "context"))
            .map(str::to_owned),
    }))
}

/// `GET /v1/me/player/devices`.
pub fn parse_devices(body: &[u8]) -> Result<Vec<SpotifyDevice>, SpotifyError> {
    let value = parse_json(body)?;
    Ok(value
        .get("devices")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(parse_device).take(MAX_DEVICES).collect())
        .unwrap_or_default())
}

/// `GET /v1/me/player/recently-played`, newest first as Spotify sends them.
pub fn parse_recently_played(body: &[u8]) -> Result<Vec<SpotifyPlay>, SpotifyError> {
    let value = parse_json(body)?;
    Ok(value
        .get("items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let played_at = item
                        .get("played_at")
                        .and_then(Value::as_str)
                        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())?
                        .with_timezone(&Utc);
                    let track = item.get("track").and_then(parse_track)?;
                    Some(SpotifyPlay { track, played_at })
                })
                .take(usize::from(RECENTLY_PLAYED_LIMIT) * 2)
                .collect()
        })
        .unwrap_or_default())
}

/// A saved podcast episode (`GET /v1/me/episodes`, Issue #37). Plain text and a validated id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpotifySavedEpisode {
    pub id: String,
    pub uri: Option<String>,
    pub name: String,
    pub show: Option<String>,
    /// When the user saved it.
    pub added_at: DateTime<Utc>,
    pub progress: EpisodeProgress,
}

/// How far the user got through an episode, from its `resume_point`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpisodeProgress {
    Played,
    InProgress,
    /// Saved but not started (or Spotify did not say).
    Saved,
}

impl EpisodeProgress {
    #[must_use]
    pub const fn as_text(self) -> &'static str {
        match self {
            Self::Played => "played",
            Self::InProgress => "in progress",
            Self::Saved => "saved",
        }
    }
}

/// `GET /v1/me/episodes`, as Spotify lists them (most recently saved first).
pub fn parse_saved_episodes(body: &[u8]) -> Result<Vec<SpotifySavedEpisode>, SpotifyError> {
    let value = parse_json(body)?;
    Ok(value
        .get("items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let added_at = item
                        .get("added_at")
                        .and_then(Value::as_str)
                        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())?
                        .with_timezone(&Utc);
                    let episode = item.get("episode").filter(|e| e.is_object())?;
                    let id = episode
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|id| valid_spotify_id(id))?
                        .to_owned();
                    let name = text_of(episode, "name")?;
                    let uri = episode
                        .get("uri")
                        .and_then(Value::as_str)
                        .filter(|uri| valid_spotify_uri(uri))
                        .map(str::to_owned);
                    let show = episode.get("show").and_then(|show| text_of(show, "name"));
                    let resume = episode.get("resume_point");
                    let fully_played = resume
                        .and_then(|r| r.get("fully_played"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let position = resume
                        .and_then(|r| r.get("resume_position_ms"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let progress = if fully_played {
                        EpisodeProgress::Played
                    } else if position > 0 {
                        EpisodeProgress::InProgress
                    } else {
                        EpisodeProgress::Saved
                    };
                    Some(SpotifySavedEpisode { id, uri, name, show, added_at, progress })
                })
                .take(usize::from(SAVED_EPISODES_LIMIT) * 2)
                .collect()
        })
        .unwrap_or_default())
}

/// `GET /v1/search`.
pub fn parse_search(kind: SpotifySearchKind, body: &[u8]) -> Result<Vec<SpotifySearchHit>, SpotifyError> {
    let value = parse_json(body)?;
    Ok(value
        .get(kind.plural())
        .and_then(|page| page.get("items"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                // Spotify sends `null` for playlists it cannot show.
                .filter(|item| item.is_object())
                .filter_map(|item| {
                    let uri = item
                        .get("uri")
                        .and_then(Value::as_str)
                        .filter(|uri| valid_spotify_uri(uri))?
                        .to_owned();
                    let name = text_of(item, "name")?;
                    let by = match kind {
                        SpotifySearchKind::Track | SpotifySearchKind::Album => item
                            .get("artists")
                            .and_then(Value::as_array)
                            .map(|list| {
                                list.iter()
                                    .filter_map(|a| text_of(a, "name"))
                                    .take(MAX_ARTISTS)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            })
                            .unwrap_or_default(),
                        SpotifySearchKind::Playlist => item
                            .get("owner")
                            .and_then(|owner| text_of(owner, "display_name"))
                            .unwrap_or_default(),
                        SpotifySearchKind::Artist => String::new(),
                    };
                    Some(SpotifySearchHit { uri, name, by })
                })
                .take(usize::from(MAX_SEARCH_LIMIT))
                .collect()
        })
        .unwrap_or_default())
}

/// `(id, name)` of the user's playlists, from `GET /v1/me/playlists`.
pub fn parse_playlists(body: &[u8]) -> Result<Vec<(String, String)>, SpotifyError> {
    let value = parse_json(body)?;
    Ok(value
        .get("items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let id = item
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|id| valid_spotify_id(id))?
                        .to_owned();
                    Some((id, text_of(item, "name")?))
                })
                .collect()
        })
        .unwrap_or_default())
}

// ---------------------------------------------------------------------------------------------
// The Web API client
// ---------------------------------------------------------------------------------------------

/// What `play` starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlayTarget {
    /// Resume what is loaded.
    Resume,
    /// One track (or episode).
    Track(String),
    /// An album, playlist or artist.
    Context(String),
}

/// Requests for one connected account, through the pinned, token-refreshing provider.
#[derive(Clone)]
pub struct SpotifyWebApi {
    provider: Arc<SpotifyTokenProvider>,
}

impl std::fmt::Debug for SpotifyWebApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpotifyWebApi").finish_non_exhaustive()
    }
}

fn with_device(path: &str, device_id: Option<&str>) -> Result<String, SpotifyError> {
    match device_id {
        None => Ok(path.to_owned()),
        Some(id) if valid_spotify_id(id) => {
            let joiner = if path.contains('?') { '&' } else { '?' };
            Ok(format!("{path}{joiner}device_id={id}"))
        }
        Some(_) => Err(SpotifyError::Connector(ConnectorError::InvalidConfig(
            "not a Spotify device id".to_owned(),
        ))),
    }
}

impl SpotifyWebApi {
    #[must_use]
    pub fn new(provider: Arc<SpotifyTokenProvider>) -> Self {
        Self { provider }
    }

    #[must_use]
    pub fn provider(&self) -> &Arc<SpotifyTokenProvider> {
        &self.provider
    }

    async fn get(&self, slug: &str, path: &str) -> Result<crate::spotify_oauth::SpotifyApiResponse, SpotifyError> {
        self.provider
            .api_request(slug, Method::GET, path, None, Utc::now())
            .await
    }

    /// A playback command. On success a persisted `premium_required` is lifted again.
    async fn command(
        &self,
        slug: &str,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(), SpotifyError> {
        self.provider
            .api_request(slug, method, path, body, Utc::now())
            .await?;
        if let Err(err) = self.provider.note_playback_ok(slug).await {
            tracing::warn!(%slug, error = %err, "could not lift the Spotify premium_required status");
        }
        Ok(())
    }

    /// `GET /v1/me/player` (tracks and podcast episodes): `None` when nothing is loaded on any
    /// device (`204`).
    pub async fn playback(&self, slug: &str) -> Result<Option<SpotifyPlayback>, SpotifyError> {
        let response = self.get(slug, PLAYER_PATH).await?;
        parse_playback(response.status, &response.body)
    }

    /// `GET /v1/me/player/devices`.
    pub async fn devices(&self, slug: &str) -> Result<Vec<SpotifyDevice>, SpotifyError> {
        let response = self.get(slug, "/v1/me/player/devices").await?;
        if response.status == 204 {
            return Ok(Vec::new());
        }
        parse_devices(&response.body)
    }

    /// `GET /v1/search` with `limit` at most [`MAX_SEARCH_LIMIT`].
    pub async fn search(
        &self,
        slug: &str,
        query: &str,
        kind: SpotifySearchKind,
        limit: u8,
    ) -> Result<Vec<SpotifySearchHit>, SpotifyError> {
        let query: String = clean_text(query).chars().take(MAX_QUERY_CHARS).collect();
        if query.is_empty() {
            return Ok(Vec::new());
        }
        let limit = limit.clamp(1, MAX_SEARCH_LIMIT);
        let path = format!(
            "/v1/search?q={}&type={}&limit={limit}",
            query_value(&query),
            kind.as_str()
        );
        let response = self.get(slug, &path).await?;
        parse_search(kind, &response.body)
    }

    /// `PUT /v1/me/player/play`, on `device_id` or the active device.
    pub async fn play(
        &self,
        slug: &str,
        target: &PlayTarget,
        device_id: Option<&str>,
    ) -> Result<(), SpotifyError> {
        let body = match target {
            PlayTarget::Resume => None,
            PlayTarget::Track(uri) if valid_spotify_uri(uri) => Some(json!({ "uris": [uri] })),
            PlayTarget::Context(uri) if valid_spotify_uri(uri) => Some(json!({ "context_uri": uri })),
            _ => {
                return Err(SpotifyError::Connector(ConnectorError::InvalidConfig(
                    "not a Spotify URI".to_owned(),
                )))
            }
        };
        let path = with_device("/v1/me/player/play", device_id)?;
        self.command(slug, Method::PUT, &path, body.as_ref()).await
    }

    /// `PUT /v1/me/player/pause`.
    pub async fn pause(&self, slug: &str, device_id: Option<&str>) -> Result<(), SpotifyError> {
        let path = with_device("/v1/me/player/pause", device_id)?;
        self.command(slug, Method::PUT, &path, None).await
    }

    /// `POST /v1/me/player/next`.
    pub async fn next(&self, slug: &str) -> Result<(), SpotifyError> {
        self.command(slug, Method::POST, "/v1/me/player/next", None).await
    }

    /// `POST /v1/me/player/previous`.
    pub async fn previous(&self, slug: &str) -> Result<(), SpotifyError> {
        self.command(slug, Method::POST, "/v1/me/player/previous", None).await
    }

    /// `PUT /v1/me/player/volume`, clamped to `0..=100`.
    pub async fn set_volume(&self, slug: &str, percent: u8) -> Result<(), SpotifyError> {
        let path = format!("/v1/me/player/volume?volume_percent={}", percent.min(100));
        self.command(slug, Method::PUT, &path, None).await
    }

    /// `PUT /v1/me/player`: moves playback to `device_id`.
    pub async fn transfer(&self, slug: &str, device_id: &str, play: bool) -> Result<(), SpotifyError> {
        if !valid_spotify_id(device_id) {
            return Err(SpotifyError::Connector(ConnectorError::InvalidConfig(
                "not a Spotify device id".to_owned(),
            )));
        }
        let body = json!({ "device_ids": [device_id], "play": play });
        self.command(slug, Method::PUT, "/v1/me/player", Some(&body)).await
    }

    /// `PUT /v1/me/player/shuffle`.
    pub async fn shuffle(&self, slug: &str, on: bool) -> Result<(), SpotifyError> {
        let path = format!("/v1/me/player/shuffle?state={on}");
        self.command(slug, Method::PUT, &path, None).await
    }

    /// `PUT /v1/me/player/repeat`.
    pub async fn repeat(&self, slug: &str, mode: SpotifyRepeat) -> Result<(), SpotifyError> {
        let path = format!("/v1/me/player/repeat?state={}", mode.as_str());
        self.command(slug, Method::PUT, &path, None).await
    }

    /// `PUT` (save) or `DELETE` (remove) `/v1/me/library?uris=<uri>`.
    pub async fn set_saved(&self, slug: &str, uri: &str, saved: bool) -> Result<(), SpotifyError> {
        if !valid_spotify_uri(uri) {
            return Err(SpotifyError::Connector(ConnectorError::InvalidConfig(
                "not a Spotify URI".to_owned(),
            )));
        }
        let method = if saved { Method::PUT } else { Method::DELETE };
        let path = format!("/v1/me/library?uris={}", query_value(uri));
        self.provider
            .api_request(slug, method, &path, None, Utc::now())
            .await?;
        Ok(())
    }

    /// `GET /v1/me/playlists`: `(id, name)` of the first page.
    pub async fn playlists(&self, slug: &str) -> Result<Vec<(String, String)>, SpotifyError> {
        let path = format!("/v1/me/playlists?limit={PLAYLIST_PAGE}");
        let response = self.get(slug, &path).await?;
        parse_playlists(&response.body)
    }

    /// `POST /v1/playlists/{id}/items`.
    pub async fn add_to_playlist(&self, slug: &str, playlist_id: &str, uri: &str) -> Result<(), SpotifyError> {
        if !valid_spotify_id(playlist_id) || !valid_spotify_uri(uri) {
            return Err(SpotifyError::Connector(ConnectorError::InvalidConfig(
                "not a Spotify playlist or URI".to_owned(),
            )));
        }
        let path = format!("/v1/playlists/{playlist_id}/items");
        let body = json!({ "uris": [uri] });
        self.provider
            .api_request(slug, Method::POST, &path, Some(&body), Utc::now())
            .await?;
        Ok(())
    }

    /// `GET /v1/me/episodes`: the saved podcast episodes. Needs `user-library-read`; a grant
    /// made before Issue #37 lacks it and gets `Api(403)`, which callers treat as "no episodes".
    pub async fn saved_episodes(&self, slug: &str) -> Result<Vec<SpotifySavedEpisode>, SpotifyError> {
        let path = format!("/v1/me/episodes?limit={SAVED_EPISODES_LIMIT}");
        let response = self.get(slug, &path).await?;
        if response.status == 204 {
            return Ok(Vec::new());
        }
        parse_saved_episodes(&response.body)
    }

    /// `GET /v1/me/player/recently-played`, after `after_ms` if given.
    pub async fn recently_played(
        &self,
        slug: &str,
        after_ms: Option<i64>,
    ) -> Result<Vec<SpotifyPlay>, SpotifyError> {
        let mut path = format!("/v1/me/player/recently-played?limit={RECENTLY_PLAYED_LIMIT}");
        if let Some(after) = after_ms.filter(|ms| *ms > 0) {
            path.push_str(&format!("&after={after}"));
        }
        let response = self.get(slug, &path).await?;
        if response.status == 204 {
            return Ok(Vec::new());
        }
        parse_recently_played(&response.body)
    }
}

// ---------------------------------------------------------------------------------------------
// The history poller
// ---------------------------------------------------------------------------------------------

/// The sync cursor slug of an account's history: `spotify:<slug>`.
#[must_use]
pub fn spotify_cursor_slug(account: &str) -> String {
    format!("spotify:{account}")
}

/// The record kind of a play, in capture metadata.
pub const SPOTIFY_PLAY_KIND: &str = "spotify_play";
/// The record kind of a saved podcast episode, in capture metadata (Issue #37).
pub const SPOTIFY_EPISODE_KIND: &str = "spotify_episode";

#[derive(Serialize, Deserialize, Default)]
struct HistoryCursor {
    /// Unix milliseconds of the newest play stored.
    after_ms: i64,
}

/// The metadata of a stored play: plain text and the track URI, never an image or URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpotifyPlayMetadata {
    pub kind: String,
    pub track_name: String,
    pub artists: String,
    #[serde(default)]
    pub album: Option<String>,
    #[serde(default)]
    pub track_uri: Option<String>,
    pub played_at: DateTime<Utc>,
}

/// The metadata of a stored saved episode: plain text and the episode id, never an image or URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpotifyEpisodeMetadata {
    pub kind: String,
    pub episode_id: String,
    pub episode_name: String,
    #[serde(default)]
    pub show: Option<String>,
    pub progress: EpisodeProgress,
    pub added_at: DateTime<Utc>,
}

fn connector_error(err: SpotifyError) -> ConnectorError {
    match err {
        SpotifyError::ReauthRequired => ConnectorError::ReauthRequired("Spotify needs reconnecting"),
        SpotifyError::NotConnected => ConnectorError::ReauthRequired("Spotify is not connected"),
        SpotifyError::Connector(err) => err,
        SpotifyError::Api(401) => ConnectorError::Unauthorized,
        SpotifyError::Api(status) => ConnectorError::Http(format!("Spotify answered HTTP {status}")),
        SpotifyError::PremiumRequired => ConnectorError::Http("Spotify answered HTTP 403".to_owned()),
        SpotifyError::Refused(_) => ConnectorError::Http("Spotify refused the request".to_owned()),
    }
}

/// Pull sync of an account's recently played tracks into `raw_captures`, as `media` records of
/// `untrusted_external` trust. The cursor (`spotify:<slug>`, in the encrypted store) holds the
/// newest `played_at`; each poll asks only for later plays. Plays are deduplicated by time and
/// track, so an overlapping answer stores nothing twice.
pub struct SpotifyHistoryPoller<S: IngestStore + SyncCursorStore> {
    api: SpotifyWebApi,
    account: String,
    cursor_slug: String,
    sink: Arc<IngestSink<S>>,
}

impl<S: IngestStore + SyncCursorStore> SpotifyHistoryPoller<S> {
    #[must_use]
    pub fn new(provider: Arc<SpotifyTokenProvider>, account: &str, sink: Arc<IngestSink<S>>) -> Self {
        Self {
            api: SpotifyWebApi::new(provider),
            account: account.to_owned(),
            cursor_slug: spotify_cursor_slug(account),
            sink,
        }
    }

    #[must_use]
    pub fn cursor_slug(&self) -> &str {
        &self.cursor_slug
    }

    async fn load_cursor(&self) -> Result<HistoryCursor, ConnectorError> {
        Ok(self
            .sink
            .store()
            .get_sync_cursor(&self.cursor_slug)
            .await?
            .and_then(|row| serde_json::from_str(&row.cursor).ok())
            .unwrap_or_default())
    }

    async fn save_cursor(&self, cursor: &HistoryCursor) -> Result<(), ConnectorError> {
        let now = Utc::now();
        let cursor = serde_json::to_string(cursor)
            .map_err(|_| ConnectorError::ParseError("cursor encode failed".to_owned()))?;
        self.sink
            .store()
            .upsert_sync_cursor(&SyncCursor {
                source_slug: self.cursor_slug.clone(),
                cursor,
                last_synced_at: now,
                updated_at: now,
            })
            .await?;
        Ok(())
    }

    /// One sync. A grant Spotify refused ends it with `ReauthRequired` and saves nothing.
    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        let mut cursor = self.load_cursor().await?;
        let plays = self
            .api
            .recently_played(&self.account, Some(cursor.after_ms))
            .await
            .map_err(connector_error)?;
        let now = Utc::now();
        // Spotify lists newest first: compare with the cursor as it was, not as it moves.
        let since = cursor.after_ms;
        let mut stats = IngestStats::default();
        for play in plays {
            // Never a play from the future, and never one older than the cursor.
            if play.played_at > now + chrono::Duration::minutes(5)
                || play.played_at.timestamp_millis() <= since
            {
                continue;
            }
            stats.items_seen += 1;
            match self.sink.persist_item(self.item(&play, now)).await {
                Ok(true) => {
                    stats.items_ingested += 1;
                    cursor.after_ms = cursor.after_ms.max(play.played_at.timestamp_millis());
                }
                Ok(false) => {
                    stats.items_skipped_duplicate += 1;
                    cursor.after_ms = cursor.after_ms.max(play.played_at.timestamp_millis());
                }
                Err(err) => stats.errors.push(err.to_string()),
            }
        }
        self.save_cursor(&cursor).await?;
        self.poll_episodes(now, &mut stats).await;
        Ok(stats)
    }

    /// Issue #37: the saved podcast episodes, as `media` captures deduplicated by episode id and
    /// progress (an episode stored as "in progress" is stored again once "played"). Never fatal:
    /// a grant without `user-library-read` (made before #37) answers `403` and is skipped
    /// quietly, without touching the account's status, and so is any other failure.
    async fn poll_episodes(&self, now: DateTime<Utc>, stats: &mut IngestStats) {
        let episodes = match self.api.saved_episodes(&self.account).await {
            Ok(episodes) => episodes,
            Err(SpotifyError::Api(403)) => {
                tracing::debug!(account = %self.account, "Spotify saved episodes need user-library-read; skipped");
                return;
            }
            Err(err) => {
                let status = match &err {
                    SpotifyError::Api(status) => Some(*status),
                    _ => None,
                };
                tracing::warn!(account = %self.account, status, "Spotify saved episodes could not be read; skipped");
                return;
            }
        };
        for episode in episodes {
            if episode.added_at > now + chrono::Duration::minutes(5) {
                continue;
            }
            stats.items_seen += 1;
            match self.sink.persist_item(self.episode_item(&episode, now)).await {
                Ok(true) => stats.items_ingested += 1,
                Ok(false) => stats.items_skipped_duplicate += 1,
                Err(err) => stats.errors.push(err.to_string()),
            }
        }
    }

    fn episode_item(&self, episode: &SpotifySavedEpisode, now: DateTime<Utc>) -> IngestItem {
        let identity = format!("episode|{}|{}", episode.id, episode.progress.as_text());
        let dedup_key = compute_dedup_key(&self.cursor_slug, SPOTIFY_EPISODE_KIND, identity.as_bytes());
        let mut content = format!("Episode: {}", episode.name);
        if let Some(show) = &episode.show {
            content.push_str(&format!(" — {show}"));
        }
        content.push_str(&format!(" ({}) on Spotify", episode.progress.as_text()));
        let metadata = SpotifyEpisodeMetadata {
            kind: SPOTIFY_EPISODE_KIND.to_owned(),
            episode_id: episode.id.clone(),
            episode_name: episode.name.clone(),
            show: episode.show.clone(),
            progress: episode.progress,
            added_at: episode.added_at,
        };
        IngestItem::new(
            dedup_key.clone(),
            IngestRecord::RawCapture(RawCapture {
                id: deterministic_uuid(&dedup_key),
                source: self.cursor_slug.clone(),
                content,
                domain: DomainTag::Media,
                trust: TrustTaint::UntrustedExternal,
                metadata_json: serde_json::to_string(&metadata).ok(),
                captured_at: episode.added_at,
                expires_at: capture_expiry(episode.added_at, now),
                consolidated: false,
            }),
        )
    }

    fn item(&self, play: &SpotifyPlay, now: DateTime<Utc>) -> IngestItem {
        let track = &play.track;
        let identity = format!(
            "{}|{}|{}",
            play.played_at.timestamp_millis(),
            track.uri.as_deref().unwrap_or_default(),
            track.name
        );
        let dedup_key = compute_dedup_key(&self.cursor_slug, SPOTIFY_PLAY_KIND, identity.as_bytes());
        let artists = track.artists_text();
        let mut content = format!("Listened to \"{}\"", track.name);
        if !artists.is_empty() {
            content.push_str(&format!(" by {artists}"));
        }
        if let Some(album) = &track.album {
            content.push_str(&format!(" from {album}"));
        }
        content.push_str(&format!(" on Spotify at {}", play.played_at.format("%Y-%m-%d %H:%M UTC")));
        let metadata = SpotifyPlayMetadata {
            kind: SPOTIFY_PLAY_KIND.to_owned(),
            track_name: track.name.clone(),
            artists,
            album: track.album.clone(),
            track_uri: track.uri.clone(),
            played_at: play.played_at,
        };
        IngestItem::new(
            dedup_key.clone(),
            IngestRecord::RawCapture(RawCapture {
                id: deterministic_uuid(&dedup_key),
                source: self.cursor_slug.clone(),
                content,
                domain: DomainTag::Media,
                trust: TrustTaint::UntrustedExternal,
                metadata_json: serde_json::to_string(&metadata).ok(),
                captured_at: play.played_at,
                expires_at: capture_expiry(play.played_at, now),
                consolidated: false,
            }),
        )
    }
}

/// The plays stored by the poller, from capture metadata, newest first. Anything else is skipped.
#[must_use]
pub fn play_of_capture(capture: &RawCapture) -> Option<SpotifyPlayMetadata> {
    let metadata: SpotifyPlayMetadata = serde_json::from_str(capture.metadata_json.as_deref()?).ok()?;
    (metadata.kind == SPOTIFY_PLAY_KIND).then_some(metadata)
}

/// A stand-in Spotify Web API and connected-account helper, for the tests of this and dependent
/// crates.
#[cfg(any(test, feature = "test-support"))]
#[path = "spotify_fake.rs"]
pub mod fake;

#[cfg(test)]
#[path = "spotify_tests.rs"]
mod tests;
