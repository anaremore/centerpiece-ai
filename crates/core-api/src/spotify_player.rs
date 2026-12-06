//! Spotify playback for the web app and the live lifecycle of a connected account (Issue #26b).
//!
//! - `GET /spotify/player` (this machine and paired devices): the live playback state and the
//!   Connect devices of the connected account, plain text only (never an image or other URL).
//!   Without a connected account it answers `200` with `connected: false`.
//! - `POST /spotify/player/{pause,play,next,previous,transfer}` (this machine and paired devices):
//!   the deterministic 1-tap controls of the `Now Playing` card. No model is involved. Without a
//!   connected account they answer `200` with `ok: false` and send nothing.
//! - `PUT /spotify/preferred-device` (this machine only): `{ device_name }` or `null`, the speaker
//!   `spotify__play` targets when none is named, kept in the encrypted vault under
//!   [`PREFERRED_DEVICE_KEY`].
//!
//! Connecting or disconnecting an account starts or stops its listening-history poller and adds
//! or removes the built-in `spotify` tools ([`sync_spotify_live`]); the daemon does the same for
//! the accounts connected at start ([`start_spotify_accounts`]).

use std::collections::BTreeSet;
use std::time::Duration;

use axum::{
    body::Bytes,
    extract::State,
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use core_connectors::spotify_oauth::{spotify_of_vault_key, SpotifyTokenStatus, SpotifyVaultPart};
use core_connectors::{spotify_cursor_slug, PlayTarget, SpotifyDevice, SpotifyError};
use core_store::{SecretVaultStore, SqliteStore, StoreResult, SyncCursorStore};
use serde::Deserialize;
use serde_json::json;
use tracing::{info, warn};

use crate::{
    connectors::LiveSource,
    error::{ApiError, ApiPath},
    spotify_tools, AppState,
};

/// Vault key of the preferred speaker's name.
pub const PREFERRED_DEVICE_KEY: &str = "spotify_preferred_device_v1";
/// The account name the first Spotify account gets, and the one playback prefers.
const DEFAULT_SLUG: &str = "spotify";
/// Longest preferred-speaker name.
const MAX_DEVICE_NAME_CHARS: usize = 100;
/// How long one read of the player may take before the card or route gives up.
pub(crate) const PLAYER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Connected Spotify accounts (those with tokens), sorted.
pub(crate) async fn connected_slugs(store: &SqliteStore) -> StoreResult<Vec<String>> {
    let slugs: BTreeSet<String> = store
        .list_secret_keys()
        .await?
        .iter()
        .filter_map(|key| match spotify_of_vault_key(key) {
            Some((slug, SpotifyVaultPart::Tokens)) => Some(slug.to_owned()),
            _ => None,
        })
        .collect();
    Ok(slugs.into_iter().collect())
}

/// The account playback uses: `spotify` if connected, else the first connected one.
pub(crate) async fn primary_slug(store: &SqliteStore) -> StoreResult<Option<String>> {
    let slugs = connected_slugs(store).await?;
    Ok(if slugs.iter().any(|s| s == DEFAULT_SLUG) {
        Some(DEFAULT_SLUG.to_owned())
    } else {
        slugs.into_iter().next()
    })
}

/// The preferred speaker's name, if one is set.
pub(crate) async fn preferred_device(store: &SqliteStore) -> StoreResult<Option<String>> {
    Ok(store
        .get_secret(PREFERRED_DEVICE_KEY)
        .await?
        .and_then(|raw| serde_json::from_slice::<Option<String>>(&raw).ok())
        .flatten()
        .filter(|name| !name.trim().is_empty()))
}

/// Starts the history pollers of the accounts connected now and adds the `spotify` tools if any
/// is. At daemon start. Logs slugs only.
pub async fn start_spotify_accounts(state: &AppState) -> StoreResult<()> {
    for slug in connected_slugs(&state.store).await? {
        start_poller(state, &slug);
    }
    spotify_tools::sync_spotify_tools(state).await;
    Ok(())
}

fn start_poller(state: &AppState, slug: &str) {
    let source = LiveSource::spotify(slug, std::sync::Arc::clone(&state.spotify.provider));
    if let Err(err) = state.connectors.start(source) {
        warn!(%slug, reason = crate::poll_error_kind(&err), "the Spotify history poller cannot start");
    }
}

/// After `slug` was connected (`true`) or disconnected (`false`): starts or stops its history
/// poller (a disconnect also forgets its sync cursor) and adds or removes the `spotify` tools.
pub(crate) async fn sync_spotify_live(state: &AppState, slug: &str, connected: bool) {
    if connected {
        start_poller(state, slug);
    } else {
        let key = spotify_cursor_slug(slug);
        state.connectors.stop(&key);
        if let Err(err) = state.store.delete_sync_cursor(&key).await {
            warn!(%slug, error = %err, "could not forget the Spotify sync cursor");
        }
    }
    spotify_tools::sync_spotify_tools(state).await;
}

/// How a Web API failure is answered: plain English, never Spotify's own text.
///
/// Issue #37: an HTTP status from Spotify is logged (the status only: never a token, a query or
/// Spotify's answer), so an unexpected one such as `411` shows in the logs at once.
pub(crate) fn api_error(err: &SpotifyError) -> ApiError {
    if let SpotifyError::Api(status) = err {
        warn!(status = *status, "Spotify playback command failed");
    }
    match err {
        SpotifyError::PremiumRequired => ApiError::new(
            StatusCode::FORBIDDEN,
            "premium_required",
            "Spotify Premium is needed for playback control — listening history still syncs.",
        ),
        SpotifyError::ReauthRequired => ApiError::new(
            StatusCode::CONFLICT,
            "reauth_required",
            "Spotify needs to be reconnected. Open Setup and connect Spotify again.",
        ),
        SpotifyError::NotConnected => ApiError::new(
            StatusCode::CONFLICT,
            "not_connected",
            "Spotify is not connected. Connect it in Setup.",
        ),
        SpotifyError::Api(404) => ApiError::new(
            StatusCode::CONFLICT,
            "no_active_device",
            "No Spotify device is awake. Open Spotify on a phone, computer or speaker, then try again.",
        ),
        SpotifyError::Api(429) => ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Spotify is busy. Try again in a moment.",
        ),
        SpotifyError::Api(403) => ApiError::new(
            StatusCode::FORBIDDEN,
            "spotify_refused",
            "Spotify refused this. Reconnect Spotify in Setup to grant the missing permission.",
        ),
        _ => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "spotify_unavailable",
            "Spotify could not be reached. Try again in a moment.",
        ),
    }
}

fn device_json(device: &SpotifyDevice) -> serde_json::Value {
    json!({
        "id": device.id,
        "name": device.name,
        "device_type": device.device_type,
        "is_active": device.is_active,
        "volume_percent": device.volume_percent,
    })
}

fn disconnected() -> serde_json::Value {
    json!({
        "connected": false,
        "status": "not_connected",
        "is_playing": false,
        "track_uri": null,
        "track_name": null,
        "artists": [],
        "album_name": null,
        "progress_ms": null,
        "duration_ms": null,
        "device_id": null,
        "device_name": null,
        "device_type": null,
        "volume_percent": null,
        "preferred_device_name": null,
        "devices": [],
        "premium_required": false,
    })
}

/// `GET /spotify/player`.
pub async fn player(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let Some(slug) = primary_slug(&state.store).await? else {
        return Ok(Json(disconnected()));
    };
    let status = state
        .spotify
        .provider
        .summary(&slug)
        .await
        .map_err(ApiError::internal)?
        .map(|summary| summary.status);
    let Some(status) = status else {
        return Ok(Json(disconnected()));
    };
    let preferred = preferred_device(&state.store).await?;
    let api = &state.spotify.api;
    let read = async { tokio::join!(api.playback(&slug), api.devices(&slug)) };
    let (playback, devices) = tokio::time::timeout(PLAYER_READ_TIMEOUT, read)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "spotify_unavailable",
                "Spotify did not answer in time. Try again in a moment.",
            )
        })?;
    let playback = playback.map_err(|err| api_error(&err))?;
    let devices = devices.map_err(|err| api_error(&err))?;
    // A PREMIUM_REQUIRED seen meanwhile is persisted: read it again.
    let premium_required = status == SpotifyTokenStatus::PremiumRequired
        || matches!(
            state.spotify.provider.summary(&slug).await,
            Ok(Some(summary)) if summary.status == SpotifyTokenStatus::PremiumRequired
        );
    let track = playback.as_ref().and_then(|p| p.track.as_ref());
    let device = playback.as_ref().and_then(|p| p.device.as_ref());
    Ok(Json(json!({
        "connected": true,
        "status": status.as_str(),
        "is_playing": playback.as_ref().is_some_and(|p| p.is_playing),
        "track_uri": track.and_then(|t| t.uri.clone()),
        "track_name": track.map(|t| t.name.clone()),
        "artists": track.map(|t| t.artists.clone()).unwrap_or_default(),
        "album_name": track.and_then(|t| t.album.clone()),
        "progress_ms": playback.as_ref().and_then(|p| p.progress_ms),
        "duration_ms": track.and_then(|t| t.duration_ms),
        "device_id": device.and_then(|d| d.id.clone()),
        "device_name": device.map(|d| d.name.clone()),
        "device_type": device.map(|d| d.device_type.clone()),
        "volume_percent": device.and_then(|d| d.volume_percent),
        "preferred_device_name": preferred,
        "devices": devices.iter().map(device_json).collect::<Vec<_>>(),
        "premium_required": premium_required,
    })))
}

/// The optional body of the player controls.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ControlBody {
    device_id: Option<String>,
    play: Option<bool>,
}

fn control_body(raw: &Bytes) -> Result<ControlBody, ApiError> {
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(ControlBody::default());
    }
    let body: ControlBody = serde_json::from_slice(raw)
        .map_err(|_| ApiError::invalid("The request body is not a valid player command."))?;
    if body
        .device_id
        .as_deref()
        .is_some_and(|id| !core_connectors::spotify::valid_spotify_id(id))
    {
        return Err(ApiError::invalid("device_id is not a Spotify device id"));
    }
    Ok(body)
}

/// `POST /spotify/player/:action` with `action` one of `pause`, `play`, `next`, `previous`,
/// `transfer`.
pub async fn control(
    State(state): State<AppState>,
    ApiPath(action): ApiPath<String>,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    if !matches!(action.as_str(), "pause" | "play" | "next" | "previous" | "transfer") {
        return Err(ApiError::not_found("player command"));
    }
    let body = control_body(&body)?;
    let Some(slug) = primary_slug(&state.store).await? else {
        return Ok(Json(json!({ "ok": false, "connected": false })));
    };
    let api = &state.spotify.api;
    let device = body.device_id.as_deref();
    let result = match action.as_str() {
        "pause" => api.pause(&slug, device).await,
        "play" => api.play(&slug, &PlayTarget::Resume, device).await,
        "next" => api.next(&slug).await,
        "previous" => api.previous(&slug).await,
        _ => {
            let Some(device) = device else {
                return Err(ApiError::invalid("transfer needs a device_id"));
            };
            api.transfer(&slug, device, body.play.unwrap_or(true)).await
        }
    };
    match result {
        Ok(()) => Ok(Json(json!({ "ok": true, "connected": true }))),
        Err(SpotifyError::NotConnected) => Ok(Json(json!({ "ok": false, "connected": false }))),
        Err(err) => Err(api_error(&err)),
    }
}

/// `PUT /spotify/preferred-device`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreferredDeviceRequest {
    device_name: Option<String>,
}

pub async fn put_preferred_device(
    State(state): State<AppState>,
    Json(request): Json<PreferredDeviceRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let name = match request.device_name {
        None => None,
        Some(raw) => {
            let name = core_connectors::spotify::clean_text(&raw);
            if name.is_empty() {
                None
            } else if name.chars().count() > MAX_DEVICE_NAME_CHARS {
                return Err(ApiError::invalid("device_name is too long"));
            } else {
                Some(name)
            }
        }
    };
    let bytes = serde_json::to_vec(&name).map_err(ApiError::internal)?;
    state.store.put_secret(PREFERRED_DEVICE_KEY, &bytes).await?;
    info!(set = name.is_some(), "Spotify preferred speaker saved");
    Ok(Json(json!({ "preferred_device_name": name })))
}

#[cfg(test)]
#[path = "spotify_player_tests.rs"]
mod tests;
