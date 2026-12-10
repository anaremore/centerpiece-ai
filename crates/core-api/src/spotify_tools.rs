//! Built-in Spotify Connect tools (Issue #26b), registered on the [`McpHost`] as the **remote**
//! server `spotify` with domain `media`. Spotify is a third party, so every call has to clear the
//! privacy gate (`TaintedContext` -> `CloudCleared`) under the owner's `media` policy, and the
//! `LowRisk` gate of #26a (`ADR-022`) decides what runs at once.
//!
//! | Tool | Effect | Runs |
//! |---|---|---|
//! | `spotify__status` | `ReadOnly` | at once, once the call clears the privacy gate |
//! | `spotify__play` | `LowRisk` | at once for the user in person when it clears the gate without consent; else approval |
//! | `spotify__control` | `LowRisk` | the same |
//! | `spotify__library` | `Mutating` | always after a 1-tap approval |
//!
//! Four tools, so all of them fit the four-tool budget of a local turn. Device and playlist names
//! are matched against what Spotify lists now (case and spacing ignored; a unique partial match is
//! accepted). Answers are plain text and never carry an image or other URL.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use core_connectors::{
    PlayTarget, SpotifyDevice, SpotifyError, SpotifyRepeat, SpotifySearchKind, SpotifyWebApi,
};
use core_mcp::{
    EffectClass, McpHost, McpResult, McpServerConfig, McpToolCall, McpToolOutput,
    RemoteMcpTransport, ToolDescriptor,
};
use core_store::SqliteStore;
use core_types::{CloudCleared, DomainTag};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::spotify_player::{preferred_device, primary_slug};
use crate::AppState;

/// The server id: tools are offered as `spotify__<tool>`.
pub const SPOTIFY_SERVER_ID: &str = "spotify";

tokio::task_local! {
    /// Per-turn preferred Spotify speaker name or device ID (Issue #116: set for voice turns
    /// originating from a room satellite, overriding the global `PREFERRED_DEVICE_KEY` when set).
    static TURN_PREFERRED_SPOTIFY_DEVICE: Option<String>;
}

/// Runs `future` with `preferred_device` scoped as the turn's room-specific preferred Spotify
/// device (device ID or speaker name).
pub(crate) async fn with_turn_spotify_device<F, T>(
    preferred_device: Option<String>,
    future: F,
) -> T
where
    F: std::future::Future<Output = T>,
{
    TURN_PREFERRED_SPOTIFY_DEVICE
        .scope(preferred_device, future)
        .await
}

/// Returns the current turn's room-specific preferred Spotify device, if one is scoped.
pub(crate) fn current_turn_spotify_device() -> Option<String> {
    TURN_PREFERRED_SPOTIFY_DEVICE
        .try_with(Clone::clone)
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
}

/// Finds a usable (non-restricted, with id) device matching `wanted` either by exact Spotify
/// device ID or by normalized device name.
fn match_preferred_device<'a>(
    devices: &'a [SpotifyDevice],
    wanted: &str,
) -> Option<&'a SpotifyDevice> {
    let trimmed = wanted.trim();
    if trimmed.is_empty() {
        return None;
    }
    let wanted_norm = normalize(trimmed);
    devices.iter().find(|d| {
        !d.is_restricted
            && d.id.is_some()
            && (d.id.as_deref() == Some(trimmed) || normalize(&d.name) == wanted_norm)
    })
}

pub(crate) const STATUS: &str = "status";
pub(crate) const PLAY: &str = "play";
pub(crate) const CONTROL: &str = "control";
const LIBRARY: &str = "library";
/// Results a `play` search asks for (at most `MAX_SEARCH_LIMIT`, 10).
const PLAY_SEARCH_LIMIT: u8 = 5;
/// Most names listed when a name is unknown or ambiguous.
const MAX_LISTED_NAMES: usize = 8;

/// The tools' effects: what may run at once and what always asks.
#[must_use]
pub fn spotify_server_config() -> McpServerConfig {
    McpServerConfig::new(SPOTIFY_SERVER_ID, DomainTag::Media)
        .with_effect(STATUS, EffectClass::ReadOnly)
        .with_effect(PLAY, EffectClass::LowRisk)
        .with_effect(CONTROL, EffectClass::LowRisk)
        .with_effect(LIBRARY, EffectClass::Mutating)
        .with_keywords([
            "spotify", "music", "song", "songs", "track", "album", "artist", "playlist", "play",
            "playing", "pause", "resume", "skip", "next", "previous", "volume", "louder",
            "quieter", "speaker", "shuffle", "repeat", "save", "like", "podcast", "episode",
        ])
}

/// Issue #59 (`ADR-036`): the playback commands that make a turn a Spotify turn without a `media`
/// word ("play some jazz" is `public` to the classifier, where an ambiguous verb only counts next
/// to a media word).
const PLAYBACK_VERBS: [&str; 3] = ["play", "shuffle", "queue"];
/// Short bare transport commands ("pause", "skip", "resume", "louder") that carry no `media` noun.
const SHORT_TRANSPORT_VERBS: [&str; 8] = [
    "pause", "resume", "unpause", "skip", "next", "previous", "louder", "quieter",
];
/// Words that open a request politely before its command.
const POLITE_OPENERS: [&str; 8] = ["please", "can", "could", "would", "will", "you", "hey", "just"];
/// Words after the verb that make it no playback command ("play around with rust", "shuffle a deck").
const NOT_PLAYBACK: [&str; 14] = [
    "around", "with", "along", "by", "devil's", "dumb", "fair", "games", "chess", "is", "was",
    "are", "deck", "cards",
];

/// Issue #59: whether `message` opens with a playback command ("play some jazz", "pause", "skip"),
/// so the built-in `spotify` tools may be offered to a turn that has no `media` domain. Rejects
/// questions (`?`) and long prose so general-knowledge turns reach text-only cloud CLIs.
pub(crate) fn asks_for_playback(message: &str) -> bool {
    let normalized = message.replace(['\u{2018}', '\u{2019}'], "'");
    let words: Vec<String> = normalized
        .split(|c: char| !c.is_alphanumeric() && c != '\'')
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect();
    if words.is_empty() || words.len() > 10 {
        return false;
    }
    let Some(start) = words.iter().position(|w| !POLITE_OPENERS.contains(&w.as_str())) else {
        return false;
    };
    if words.len() <= 4 && !message.contains('?') && SHORT_TRANSPORT_VERBS.contains(&words[start].as_str()) {
        return true;
    }
    if words.get(start).map(String::as_str) == Some("put")
        && words.get(start + 1).map(String::as_str) == Some("on")
        && words.len() > start + 2
        && !message.contains('?')
    {
        let rest = &words[start + 2..];
        let has_non_music = rest.iter().any(|w| {
            matches!(
                w.as_str(),
                "light" | "lights" | "lamp" | "lamps" | "timer" | "alarm" | "heat" | "fan"
                    | "shoes" | "jacket" | "coat" | "clothes" | "kettle" | "coffee"
            )
        });
        let looks_musical = matches!(
            rest.first().map(String::as_str),
            Some("some" | "music" | "spotify" | "playlist" | "album" | "artist" | "my")
        ) || rest.iter().any(|w| {
            matches!(
                w.as_str(),
                "music" | "spotify" | "song" | "songs" | "track" | "tracks" | "playlist"
                    | "album" | "artist" | "jazz" | "rock" | "pop" | "classical" | "lofi"
                    | "chill" | "blues" | "country" | "metal" | "indie" | "beats" | "radio"
                    | "podcast"
            )
        });
        if !has_non_music && looks_musical {
            return true;
        }
    }
    PLAYBACK_VERBS.contains(&words[start].as_str())
        && words.get(start + 1).is_none_or(|next| {
            !NOT_PLAYBACK.contains(&next.as_str())
                && !words.iter().any(|w| matches!(w.as_str(), "deck" | "cards" | "algorithm"))
        })
}

/// Adds the tools when a Spotify account is connected and removes them when none is, unless a
/// server with the id `spotify` comes from `config.toml` (left alone).
pub async fn sync_spotify_tools(state: &AppState) {
    let connected = match primary_slug(&state.store).await {
        Ok(slug) => slug.is_some(),
        Err(err) => {
            tracing::warn!(error = %err, "could not read the connected Spotify accounts");
            return;
        }
    };
    let ours = &state.spotify.tools_registered;
    if !connected {
        if ours.swap(false, Ordering::SeqCst) {
            state.mcp.remove_server(SPOTIFY_SERVER_ID);
            state.refresh_mcp_tool_topology();
            tracing::info!("Spotify tools removed");
        }
        return;
    }
    if ours.load(Ordering::SeqCst) {
        return;
    }
    match register_spotify_tools(&state.mcp, state.spotify.api.clone(), Arc::clone(&state.store)).await {
        Ok(true) => {
            ours.store(true, Ordering::SeqCst);
            state.refresh_mcp_tool_topology();
        }
        Ok(false) => {}
        Err(err) => {
            tracing::warn!(error = %err, "the Spotify tools could not be added");
        }
    }
}

/// Registers the tools on `mcp` and lists them, unless a server with the id `spotify` exists
/// already (one from `config.toml` is left alone). Returns `Ok(true)` only when this call
/// registered the built-in server.
pub async fn register_spotify_tools(
    mcp: &McpHost,
    api: SpotifyWebApi,
    store: Arc<SqliteStore>,
) -> McpResult<bool> {
    if mcp.locality(SPOTIFY_SERVER_ID).is_some() {
        tracing::warn!("an MCP server named spotify is configured; the built-in Spotify tools are not added");
        return Ok(false);
    }
    mcp.register_remote(spotify_server_config(), Arc::new(SpotifyTools { api, store }))?;
    mcp.refresh_tools(SPOTIFY_SERVER_ID).await?;
    Ok(true)
}

/// The in-process transport behind the `spotify` tools.
pub struct SpotifyTools {
    api: SpotifyWebApi,
    store: Arc<SqliteStore>,
}

fn descriptors() -> Vec<ToolDescriptor> {
    let tool = |name: &str, description: &str, schema: Value| ToolDescriptor {
        name: name.to_owned(),
        description: description.to_owned(),
        input_schema: schema,
    };
    let device = json!({ "type": "string", "description": "Spotify Connect device name, e.g. Kitchen" });
    vec![
        tool(
            STATUS,
            "What plays on Spotify now, and the Spotify Connect devices (speakers, phones, computers) that are awake.",
            json!({ "type": "object", "properties": {}, "additionalProperties": false }),
        ),
        tool(
            PLAY,
            "Play a song, album, playlist or artist on Spotify, optionally on a named speaker. Without a query (or for \"something\" or \"a random song\") it resumes what is loaded, or plays a track from the recent listening history.",
            json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "What to play, e.g. Kind of Blue" },
                    "kind": { "type": "string", "enum": ["track", "album", "playlist", "artist"], "description": "Defaults to track" },
                    "device_name": device,
                },
                "additionalProperties": false
            }),
        ),
        tool(
            CONTROL,
            "Control Spotify playback: pause, resume, next, previous, volume (0-100 or a change), transfer to a speaker, shuffle, repeat.",
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["pause", "resume", "next", "previous", "volume", "transfer", "shuffle", "repeat"] },
                    "volume_percent": { "type": "integer", "minimum": 0, "maximum": 100 },
                    "volume_change": { "type": "integer", "minimum": -100, "maximum": 100, "description": "Relative change, e.g. -10" },
                    "device_name": device,
                    "on": { "type": "boolean", "description": "For shuffle" },
                    "mode": { "type": "string", "enum": ["track", "context", "off"], "description": "For repeat" },
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        ),
        tool(
            LIBRARY,
            "Save or remove a track/episode or add to a playlist (write-only — do NOT use to check listening history or search). Acts on what plays now and always asks the user to approve first.",
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["save_current_track", "remove_current_track", "add_to_playlist"] },
                    "playlist": { "type": "string", "description": "Playlist name, for add_to_playlist" },
                },
                "required": ["action"],
                "additionalProperties": false
            }),
        ),
    ]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlayArgs {
    query: Option<String>,
    kind: Option<SpotifySearchKind>,
    device_name: Option<String>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ControlAction {
    Pause,
    Resume,
    Next,
    Previous,
    Volume,
    Transfer,
    Shuffle,
    Repeat,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlArgs {
    action: ControlAction,
    volume_percent: Option<f64>,
    volume_change: Option<f64>,
    device_name: Option<String>,
    on: Option<bool>,
    mode: Option<SpotifyRepeat>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum LibraryAction {
    SaveCurrentTrack,
    RemoveCurrentTrack,
    AddToPlaylist,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LibraryArgs {
    action: LibraryAction,
    playlist: Option<String>,
}

type ToolResult = Result<String, String>;

fn answer(text: impl Into<String>, is_error: bool) -> McpToolOutput {
    McpToolOutput {
        content: vec![json!({ "type": "text", "text": text.into() })],
        structured_content: None,
        is_error,
    }
}

fn parse<T: for<'de> Deserialize<'de>>(call: &McpToolCall) -> Result<T, String> {
    serde_json::from_str(call.arguments_json())
        .map_err(|_| format!("The arguments of {} are not valid.", call.tool_name()))
}

/// What a Web API failure tells the model. Plain English, never Spotify's text. An HTTP status
/// is logged (the status only), so an unexpected one shows in the logs (Issue #37).
fn say(err: &SpotifyError) -> String {
    if let SpotifyError::Api(status) = err {
        tracing::warn!(status = *status, "Spotify playback command failed");
    }
    match err {
        SpotifyError::PremiumRequired => {
            "Spotify Premium is needed for playback control. Listening history still syncs.".to_owned()
        }
        SpotifyError::ReauthRequired => {
            "Spotify needs to be reconnected. The user can do it in Setup.".to_owned()
        }
        SpotifyError::NotConnected => {
            "Spotify is not connected. The user can connect it in Setup.".to_owned()
        }
        SpotifyError::Api(404) => no_device().to_owned(),
        SpotifyError::Api(429) => "Spotify is busy. Try again in a moment.".to_owned(),
        SpotifyError::Api(403) => "Spotify refused this. The user may need to reconnect Spotify in Setup to grant the permission.".to_owned(),
        SpotifyError::Api(status) => format!("Spotify did not do it (HTTP {status})."),
        _ => "Spotify could not be reached.".to_owned(),
    }
}

/// A `play` query that names nothing to search for: empty, or only words like "something",
/// "random", "a song", "music" (Issue #37).
fn is_vague_query(query: &str) -> bool {
    const FILLER: &[&str] = &[
        "a", "an", "any", "anything", "me", "music", "random", "randomly", "some", "something",
        "song", "songs", "the", "track", "tracks", "tune", "tunes", "please", "spotify", "on",
        "play", "else", "whatever",
    ];
    normalize(query)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .all(|w| FILLER.contains(&w))
}

const fn no_device() -> &'static str {
    "No Spotify Connect device is awake. Ask the user to open Spotify on a phone, computer or speaker first."
}

/// Lowercase and single-spaced.
fn normalize(name: &str) -> String {
    name.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

fn listed<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let mut names: Vec<&str> = names.filter(|n| !n.is_empty()).collect();
    names.sort_unstable();
    names.dedup();
    if names.is_empty() {
        return "none".to_owned();
    }
    let more = names.len().saturating_sub(MAX_LISTED_NAMES);
    let mut text = names
        .into_iter()
        .take(MAX_LISTED_NAMES)
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(", ");
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}

/// The one of `candidates` named `wanted`: an exact (normalized) match, else a unique partial one.
fn pick<'a, T>(candidates: &'a [(String, T)], wanted: &str, what: &str) -> Result<&'a T, String> {
    let wanted = normalize(wanted);
    if wanted.is_empty() {
        return Err(format!("Name the {what}."));
    }
    let exact: Vec<&(String, T)> = candidates.iter().filter(|(n, _)| normalize(n) == wanted).collect();
    let matches = if exact.is_empty() {
        let partial: Vec<&(String, T)> = candidates
            .iter()
            .filter(|(n, _)| {
                let n = normalize(n);
                !n.is_empty() && (n.contains(&wanted) || wanted.contains(&n))
            })
            .collect();
        if partial.is_empty() && what == "Spotify device" {
            // Strip conversational filler ("my office speaker" -> "office") so spoken device
            // aliases resolve to Spotify Connect names like "Office" or "Centerpiece Office".
            let stripped: String = wanted
                .split_whitespace()
                .filter(|w| !matches!(*w, "my" | "the" | "this" | "speaker" | "speakers" | "satellite"))
                .collect::<Vec<_>>()
                .join(" ");
            if stripped.is_empty() || stripped == wanted {
                partial
            } else {
                candidates
                    .iter()
                    .filter(|(n, _)| {
                        let n = normalize(n);
                        !n.is_empty() && (n.contains(&stripped) || stripped.contains(&n))
                    })
                    .collect()
            }
        } else {
            partial
        }
    } else {
        exact
    };
    match matches.as_slice() {
        [(_, one)] => Ok(one),
        [] => Err(format!(
            "No {what} is named \"{wanted}\". There are: {}.",
            listed(candidates.iter().map(|(n, _)| n.as_str()))
        )),
        many => Err(format!(
            "More than one {what} matches \"{wanted}\": {}. Say which one.",
            listed(many.iter().map(|(n, _)| n.as_str()))
        )),
    }
}

/// A finite number clamped to `lo..=hi`, rounded, or why not.
fn whole(value: f64, lo: i64, hi: i64, what: &str) -> Result<i64, String> {
    if !value.is_finite() {
        return Err(format!("{what} must be a number."));
    }
    // Clamped into `lo..=hi` (both within i64 and tiny), so the cast is exact.
    #[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
    let clamped = value.round().clamp(lo as f64, hi as f64) as i64;
    Ok(clamped)
}

/// The new volume: an absolute percentage, or the current one moved by a change, always 0–100.
fn target_volume(args: &ControlArgs, current: Option<u8>) -> Result<u8, String> {
    let level = match (args.volume_percent, args.volume_change) {
        (Some(pct), _) => whole(pct, 0, 100, "volume_percent")?,
        (None, Some(change)) => {
            let Some(current) = current else {
                return Err("The current volume is unknown; give volume_percent instead.".to_owned());
            };
            let change = whole(change, -100, 100, "volume_change")?;
            (i64::from(current) + change).clamp(0, 100)
        }
        (None, None) => return Err("Give volume_percent (0-100) or volume_change.".to_owned()),
    };
    Ok(u8::try_from(level.clamp(0, 100)).unwrap_or(100))
}

fn named_devices(devices: &[SpotifyDevice]) -> Vec<(String, SpotifyDevice)> {
    devices
        .iter()
        .filter(|d| d.id.is_some())
        .map(|d| (d.name.clone(), d.clone()))
        .collect()
}

fn usable(device: &SpotifyDevice) -> Result<String, String> {
    if device.is_restricted {
        return Err(format!("{} does not accept commands from Spotify's Web API.", device.name));
    }
    device
        .id
        .clone()
        .ok_or_else(|| format!("{} cannot be chosen from here.", device.name))
}

fn duration(ms: u64) -> String {
    let secs = ms / 1000;
    format!("{}:{:02}", secs / 60, secs % 60)
}

impl SpotifyTools {
    async fn slug(&self) -> Result<String, String> {
        primary_slug(&self.store)
            .await
            .map_err(|_| "Spotify accounts could not be read.".to_owned())?
            .ok_or_else(|| say(&SpotifyError::NotConnected))
    }

    async fn status(&self, call: &McpToolCall) -> ToolResult {
        let NoArgs {} = parse(call)?;
        let slug = self.slug().await?;
        let (playback, devices) = tokio::join!(self.api.playback(&slug), self.api.devices(&slug));
        let playback = playback.map_err(|e| say(&e))?;
        let devices = devices.map_err(|e| say(&e))?;
        let mut lines = Vec::new();
        match playback.as_ref().and_then(|p| p.track.as_ref().map(|t| (p, t))) {
            Some((p, track)) => {
                let mut line = format!(
                    "{} \"{}\"",
                    if p.is_playing { "Now playing" } else { "Paused:" },
                    track.name
                );
                if track.is_episode && !track.artists.is_empty() {
                    line.push_str(&format!(", an episode of {}", track.artists_text()));
                } else if !track.artists.is_empty() {
                    line.push_str(&format!(" by {}", track.artists_text()));
                }
                if let Some(album) = &track.album {
                    line.push_str(&format!(" from {album}"));
                }
                if let (Some(at), Some(total)) = (p.progress_ms, track.duration_ms) {
                    line.push_str(&format!(", {} of {}", duration(at), duration(total)));
                }
                if let Some(device) = &p.device {
                    line.push_str(&format!(", on {}", device.name));
                    if let Some(volume) = device.volume_percent {
                        line.push_str(&format!(" at {volume}% volume"));
                    }
                }
                line.push('.');
                lines.push(line);
            }
            None => lines.push("Nothing is playing on Spotify.".to_owned()),
        }
        if devices.is_empty() {
            lines.push("No Spotify Connect device is awake.".to_owned());
        } else {
            let names: Vec<String> = devices
                .iter()
                .map(|d| {
                    let mut text = format!("{} ({}", d.name, d.device_type);
                    if d.is_active {
                        text.push_str(", active");
                    }
                    if let Some(v) = d.volume_percent {
                        text.push_str(&format!(", {v}%"));
                    }
                    text.push(')');
                    text
                })
                .collect();
            lines.push(format!("Devices: {}.", names.join(", ")));
        }
        if let Ok(Some(preferred)) = preferred_device(&self.store).await {
            lines.push(format!("Preferred speaker: {preferred}."));
        }
        Ok(lines.join("\n"))
    }

    /// The device to play on: the one named, else the turn's room-scoped speaker (Issue #116),
    /// else the global preferred speaker if it is awake, else Spotify's active device (`None`). An
    /// error if no device is awake at all.
    async fn play_device(
        &self,
        devices: &[SpotifyDevice],
        named: Option<&str>,
    ) -> Result<(Option<String>, Option<String>), String> {
        if devices.is_empty() {
            return Err(no_device().to_owned());
        }
        let all = named_devices(devices);
        if let Some(name) = named.filter(|n| !n.trim().is_empty()) {
            let device = pick(&all, name, "Spotify device")?;
            return Ok((Some(usable(device)?), Some(device.name.clone())));
        }
        if let Some(room_preferred) = current_turn_spotify_device() {
            if let Some(device) = match_preferred_device(devices, &room_preferred) {
                return Ok((device.id.clone(), Some(device.name.clone())));
            }
        }
        if let Ok(Some(preferred)) = preferred_device(&self.store).await {
            if let Some(device) = match_preferred_device(devices, &preferred) {
                return Ok((device.id.clone(), Some(device.name.clone())));
            }
        }
        let active = devices.iter().find(|d| d.is_active);
        match active {
            Some(device) => Ok((None, Some(device.name.clone()))),
            // Awake but none active: the first one that accepts commands.
            None => {
                let device = devices
                    .iter()
                    .find(|d| d.id.is_some() && !d.is_restricted)
                    .ok_or_else(|| no_device().to_owned())?;
                Ok((device.id.clone(), Some(device.name.clone())))
            }
        }
    }

    /// Issue #37: no query (or a vague one: "something", "a random song") resumes what is
    /// loaded; with nothing loaded it plays a track from the recent listening history, so "play
    /// something" never fails for want of a search term.
    async fn play_anything(&self, slug: &str, device_id: Option<&str>, on: &str) -> ToolResult {
        let loaded = self
            .api
            .playback(slug)
            .await
            .map_err(|e| say(&e))?
            .is_some_and(|p| p.track.is_some());
        if !loaded {
            let recent = self.api.recently_played(slug, None).await.map_err(|e| say(&e))?;
            let mut tracks: Vec<_> = recent
                .into_iter()
                .map(|play| play.track)
                .filter(|t| !t.is_episode && t.uri.is_some())
                .collect();
            tracks.dedup_by(|a, b| a.uri == b.uri);
            if !tracks.is_empty() {
                // Not cryptographic: just not always the newest one.
                let nanos = usize::try_from(Utc::now().timestamp_subsec_nanos()).unwrap_or(0);
                let track = tracks.swap_remove(nanos % tracks.len());
                let uri = track.uri.clone().unwrap_or_default();
                self.api
                    .play(slug, &PlayTarget::Track(uri), device_id)
                    .await
                    .map_err(|e| say(&e))?;
                let by = if track.artists.is_empty() {
                    String::new()
                } else {
                    format!(" by {}", track.artists_text())
                };
                return Ok(format!(
                    "Playing \"{}\"{by}{on}, from your recent listening.",
                    track.name
                ));
            }
        }
        self.api
            .play(slug, &PlayTarget::Resume, device_id)
            .await
            .map_err(|e| say(&e))?;
        Ok(format!("Resumed playback{on}."))
    }

    async fn play(&self, call: &McpToolCall) -> ToolResult {
        let args: PlayArgs = parse(call)?;
        let slug = self.slug().await?;
        let devices = self.api.devices(&slug).await.map_err(|e| say(&e))?;
        let (device_id, device_name) = self.play_device(&devices, args.device_name.as_deref()).await?;
        let on = device_name.map(|n| format!(" on {n}")).unwrap_or_default();
        let query = args.query.as_deref().map(str::trim).unwrap_or_default();
        if is_vague_query(query) {
            return self.play_anything(&slug, device_id.as_deref(), &on).await;
        }
        let kind = args.kind.unwrap_or(SpotifySearchKind::Track);
        let hits = self
            .api
            .search(&slug, query, kind, PLAY_SEARCH_LIMIT)
            .await
            .map_err(|e| say(&e))?;
        let Some(hit) = hits.first() else {
            return Err(format!("Spotify found nothing for \"{query}\"."));
        };
        let target = match kind {
            SpotifySearchKind::Track => PlayTarget::Track(hit.uri.clone()),
            _ => PlayTarget::Context(hit.uri.clone()),
        };
        self.api
            .play(&slug, &target, device_id.as_deref())
            .await
            .map_err(|e| say(&e))?;
        let by = if hit.by.is_empty() { String::new() } else { format!(" by {}", hit.by) };
        Ok(format!("Playing \"{}\"{by}{on}.", hit.name))
    }

    async fn control(&self, call: &McpToolCall) -> ToolResult {
        let args: ControlArgs = parse(call)?;
        let slug = self.slug().await?;
        let api = &self.api;
        let room_device_id = match args.action {
            // Pause targets the room speaker ONLY if it is currently active; otherwise pass `None`
            // so Spotify pauses whatever device is actually playing instead of failing on an idle
            // room speaker.
            ControlAction::Pause => {
                if let Some(room_preferred) = current_turn_spotify_device() {
                    api.devices(&slug).await.ok().and_then(|devices| {
                        match_preferred_device(&devices, &room_preferred)
                            .filter(|d| d.is_active)
                            .and_then(|d| d.id.clone())
                    })
                } else {
                    None
                }
            }
            ControlAction::Resume => {
                if let Some(room_preferred) = current_turn_spotify_device() {
                    api.devices(&slug).await.ok().and_then(|devices| {
                        match_preferred_device(&devices, &room_preferred)
                            .and_then(|d| d.id.clone())
                    })
                } else {
                    None
                }
            }
            _ => None,
        };
        match args.action {
            ControlAction::Pause => api
                .pause(&slug, room_device_id.as_deref())
                .await
                .map(|()| "Paused.".to_owned()),
            ControlAction::Resume => api
                .play(&slug, &PlayTarget::Resume, room_device_id.as_deref())
                .await
                .map(|()| "Resumed.".to_owned()),
            ControlAction::Next => api.next(&slug).await.map(|()| "Skipped to the next track.".to_owned()),
            ControlAction::Previous => api
                .previous(&slug)
                .await
                .map(|()| "Went back to the previous track.".to_owned()),
            ControlAction::Volume => {
                let current = if args.volume_percent.is_none() {
                    api.playback(&slug)
                        .await
                        .map_err(|e| say(&e))?
                        .and_then(|p| p.device)
                        .and_then(|d| d.volume_percent)
                } else {
                    None
                };
                let level = target_volume(&args, current)?;
                api.set_volume(&slug, level)
                    .await
                    .map(|()| format!("Set the volume to {level}%."))
            }
            ControlAction::Transfer => {
                let Some(name) = args.device_name.as_deref() else {
                    return Err("Name the device to move playback to (device_name).".to_owned());
                };
                let devices = api.devices(&slug).await.map_err(|e| say(&e))?;
                if devices.is_empty() {
                    return Err(no_device().to_owned());
                }
                let all = named_devices(&devices);
                let device = pick(&all, name, "Spotify device")?;
                let id = usable(device)?;
                api.transfer(&slug, &id, true)
                    .await
                    .map(|()| format!("Moved playback to {}.", device.name))
            }
            ControlAction::Shuffle => {
                let Some(on) = args.on else {
                    return Err("Say whether shuffle should be on (on: true or false).".to_owned());
                };
                api.shuffle(&slug, on)
                    .await
                    .map(|()| format!("Shuffle is {}.", if on { "on" } else { "off" }))
            }
            ControlAction::Repeat => {
                let Some(mode) = args.mode else {
                    return Err("Say the repeat mode: track, context or off.".to_owned());
                };
                api.repeat(&slug, mode)
                    .await
                    .map(|()| format!("Repeat is {}.", mode.as_str()))
            }
        }
        .map_err(|e| say(&e))
    }

    async fn library(&self, call: &McpToolCall) -> ToolResult {
        let args: LibraryArgs = parse(call)?;
        let slug = self.slug().await?;
        let playback = self.api.playback(&slug).await.map_err(|e| say(&e))?;
        let Some(track) = playback.and_then(|p| p.track) else {
            return Err("Nothing is playing on Spotify, so there is no current track.".to_owned());
        };
        let Some(uri) = track.uri.clone() else {
            return Err(format!("\"{}\" cannot be saved from here.", track.name));
        };
        match args.action {
            LibraryAction::SaveCurrentTrack => self
                .api
                .set_saved(&slug, &uri, true)
                .await
                .map(|()| format!("Saved \"{}\" to the library.", track.name))
                .map_err(|e| say(&e)),
            LibraryAction::RemoveCurrentTrack => self
                .api
                .set_saved(&slug, &uri, false)
                .await
                .map(|()| format!("Removed \"{}\" from the library.", track.name))
                .map_err(|e| say(&e)),
            LibraryAction::AddToPlaylist => {
                let Some(name) = args.playlist.as_deref() else {
                    return Err("Name the playlist (playlist).".to_owned());
                };
                let playlists = self.api.playlists(&slug).await.map_err(|e| say(&e))?;
                let named: Vec<(String, String)> =
                    playlists.into_iter().map(|(id, n)| (n, id)).collect();
                let id = pick(&named, name, "playlist")?;
                let shown = named.iter().find(|(_, i)| i == id).map_or(name, |(n, _)| n.as_str());
                self.api
                    .add_to_playlist(&slug, id, &uri)
                    .await
                    .map(|()| format!("Added \"{}\" to {shown}.", track.name))
                    .map_err(|e| say(&e))
            }
        }
    }
}

#[async_trait]
impl RemoteMcpTransport for SpotifyTools {
    fn fingerprint(&self) -> String {
        // Built in: the same across restarts, and changes when the tools' contract does.
        "in-process:spotify-web-api:v1".to_owned()
    }

    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Ok(descriptors())
    }

    async fn call_tool(&self, call: CloudCleared<McpToolCall>) -> McpResult<McpToolOutput> {
        let call = call.payload();
        let result = match call.tool_name() {
            STATUS => self.status(call).await,
            PLAY => self.play(call).await,
            CONTROL => self.control(call).await,
            LIBRARY => self.library(call).await,
            _ => return Err(core_mcp::McpError::UnknownTool),
        };
        Ok(match result {
            Ok(text) => answer(text, false),
            Err(text) => answer(text, true),
        })
    }
}

#[cfg(test)]
#[path = "spotify_tools_tests.rs"]
mod tests;
