//! Echo-style music ducking for Quick Chat Push-to-Talk (Issue #26c).
//!
//! When the user presses Push-to-Talk while Spotify is playing, the music pauses so the assistant
//! can hear them; when the voice turn ends, the music comes back unless the turn itself was about
//! music. No settings: it works as soon as Spotify is connected on the local daemon, and does
//! nothing at all otherwise.
//!
//! **Fail-open.** Every daemon call has a [`DUCK_REQUEST_TIMEOUT`] budget and runs on a spawned
//! task, never on the Push-to-Talk path. A `404` (daemon without the Spotify routes), a timeout,
//! a refused connection or a malformed reply means "do nothing".
//!
//! **Restore policy.**
//! - Cancelled turn (Escape, hide, empty or failed transcription): resume at once.
//! - Completed turn that did not touch media: resume once spoken replies have drained.
//! - Completed turn that touched media, or Spotify already playing / on another track: leave it,
//!   just forget the duck.
//! - A duck older than [`DUCK_TTL`] is forgotten without resuming, so music never starts by
//!   surprise minutes later.
//!
//! A resume only ever happens when the daemon reports Spotify connected, paused, and on the same
//! track that was ducked.

use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::Deserialize;

use crate::daemon::DaemonHandle;

/// Per-request budget for every ducking call to the daemon.
pub const DUCK_REQUEST_TIMEOUT: Duration = Duration::from_millis(400);
/// A duck older than this is forgotten without resuming.
pub const DUCK_TTL: Duration = Duration::from_secs(120);
/// `GET` the current Spotify playback state.
pub const PLAYER_PATH: &str = "/api/v1/spotify/player";
/// `POST { "device_id": .. }` to pause.
pub const PAUSE_PATH: &str = "/api/v1/spotify/player/pause";
/// `POST { "device_id": .. }` to resume.
pub const PLAY_PATH: &str = "/api/v1/spotify/player/play";

/// The fields of `GET /api/v1/spotify/player` that ducking needs. Unknown fields are ignored and
/// missing booleans read as `false`, so any shape the daemon does not promise means "do nothing".
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct PlayerState {
    #[serde(default)]
    pub connected: bool,
    #[serde(default)]
    pub is_playing: bool,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub track_uri: Option<String>,
}

/// Spotify playback control through the local daemon. Every method is fail-open: `None` / `false`
/// on any error, never a panic, and never slower than the implementation's timeout.
pub trait MediaTransport: Send + Sync + 'static {
    fn player(&self) -> impl Future<Output = Option<PlayerState>> + Send;
    fn pause(&self, device_id: Option<String>) -> impl Future<Output = bool> + Send;
    fn play(&self, device_id: Option<String>) -> impl Future<Output = bool> + Send;
}

impl DaemonHandle {
    async fn spotify_post(&self, path: &str, device_id: Option<String>) -> bool {
        let Ok(token) = self.settings().read_token() else {
            return false;
        };
        let url = format!("{}{path}", self.settings().base_url());
        self.http_client()
            .post(url)
            .bearer_auth(token.as_str())
            .timeout(DUCK_REQUEST_TIMEOUT)
            .json(&serde_json::json!({ "device_id": device_id }))
            .send()
            .await
            .is_ok_and(|resp| resp.status().is_success())
    }
}

impl MediaTransport for DaemonHandle {
    async fn player(&self) -> Option<PlayerState> {
        let token = self.settings().read_token().ok()?;
        let url = format!("{}{PLAYER_PATH}", self.settings().base_url());
        let response = self
            .http_client()
            .get(url)
            .bearer_auth(token.as_str())
            .timeout(DUCK_REQUEST_TIMEOUT)
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        // The body read shares the same per-request timeout.
        response.json::<PlayerState>().await.ok()
    }

    async fn pause(&self, device_id: Option<String>) -> bool {
        self.spotify_post(PAUSE_PATH, device_id).await
    }

    async fn play(&self, device_id: Option<String>) -> bool {
        self.spotify_post(PLAY_PATH, device_id).await
    }
}

/// Music this agent paused for a voice turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuckedSession {
    pub device_id: Option<String>,
    pub track_uri: Option<String>,
    /// When the music was paused, refreshed by each new Push-to-Talk press while it stays paused.
    pub ducked_at: Instant,
}

impl DuckedSession {
    fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.ducked_at) > DUCK_TTL
    }
}

#[derive(Debug, Default)]
struct Inner {
    /// Bumped by every press and every cancel; a duck or a deferred resume started under an older
    /// turn gives up.
    turn: u64,
    session: Option<DuckedSession>,
    /// Some caller said the current turn changed the music. Sticky until the duck is restored or a
    /// new turn begins, so `true` wins whichever completion signal lands first.
    altered_media: bool,
}

/// What a voice turn ended with, for [`MusicDucker::restore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnEnd {
    /// Cancelled, or transcription empty or failed: resume now.
    Cancelled,
    /// Completed; `altered_media` when the turn itself paused, played or changed music.
    Completed { altered_media: bool },
}

/// What [`MusicDucker::restore`] did, for logs and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    /// Nothing was ducked.
    NothingDucked,
    /// The duck was older than [`DUCK_TTL`]; forgotten.
    Expired,
    /// The turn changed the music; forgotten.
    AlteredMedia,
    /// Spotify is playing, on another track, disconnected, or did not answer; forgotten.
    LeftAlone,
    /// Playback resumed.
    Resumed,
    /// The resume request failed; forgotten.
    ResumeFailed,
}

/// Pauses Spotify for Push-to-Talk and resumes it after the turn. See the module docs.
pub struct MusicDucker<T: MediaTransport> {
    transport: Arc<T>,
    inner: Mutex<Inner>,
    /// Serializes ducks and restores, so a resume never races a pause that is still in flight.
    op: tokio::sync::Mutex<()>,
}

impl<T: MediaTransport> MusicDucker<T> {
    pub fn new(transport: Arc<T>) -> Self {
        Self {
            transport,
            inner: Mutex::new(Inner::default()),
            op: tokio::sync::Mutex::new(()),
        }
    }

    fn with_inner<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        // A poisoned lock only means another thread panicked mid-update of plain data.
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut guard)
    }

    /// The current duck, if any.
    pub fn session(&self) -> Option<DuckedSession> {
        self.with_inner(|inner| inner.session.clone())
    }

    /// The current turn number; pass it to [`Self::duck`] or [`Self::finish_turn`].
    pub fn current_turn(&self) -> u64 {
        self.with_inner(|inner| inner.turn)
    }

    /// Push-to-Talk pressed: starts a new turn and returns it. Synchronous and lock-only, so the
    /// microphone never waits on it. Music still paused from an earlier turn stays paused, and
    /// its clock restarts; an expired duck is forgotten.
    pub fn begin_turn(&self) -> u64 {
        let now = Instant::now();
        self.with_inner(|inner| {
            inner.turn = inner.turn.wrapping_add(1);
            inner.altered_media = false;
            if inner.session.as_ref().is_some_and(|s| s.expired(now)) {
                inner.session = None;
            }
            if let Some(session) = inner.session.as_mut() {
                session.ducked_at = now;
            }
            inner.turn
        })
    }

    /// Pauses Spotify if it is connected and playing, unless turn `turn` was cancelled or
    /// superseded meanwhile. Returns whether it paused.
    pub async fn duck(&self, turn: u64) -> bool {
        let _op = self.op.lock().await;
        let still_current = |inner: &mut Inner| inner.turn == turn && inner.session.is_none();
        if !self.with_inner(still_current) {
            return false;
        }
        let Some(state) = self.transport.player().await else {
            return false;
        };
        if !(state.connected && state.is_playing) {
            return false;
        }
        if !self.with_inner(still_current) {
            return false;
        }
        if !self.transport.pause(state.device_id.clone()).await {
            return false;
        }
        self.with_inner(|inner| {
            inner.session = Some(DuckedSession {
                device_id: state.device_id,
                track_uri: state.track_uri,
                ducked_at: Instant::now(),
            });
        });
        // A cancel that arrived during the pause is waiting on `op` and will resume it.
        true
    }

    /// Cancelled turn: invalidates any duck still in flight and returns the turn to restore.
    pub fn cancel_turn(&self) -> u64 {
        self.with_inner(|inner| {
            inner.turn = inner.turn.wrapping_add(1);
            inner.turn
        })
    }

    /// Cancels only if `expected` is still the active turn (used when a slow empty/failed
    /// transcription finishes after a newer Push-to-Talk press has already started).
    pub fn cancel_turn_if(&self, expected: u64) -> Option<u64> {
        self.with_inner(|inner| {
            if inner.turn != expected {
                return None;
            }
            inner.turn = inner.turn.wrapping_add(1);
            Some(inner.turn)
        })
    }

    /// Completed turn: waits for `drained` (spoken replies finished, or nothing to say), then
    /// restores unless a new Push-to-Talk turn began meanwhile. If several callers finish the same
    /// turn, the first restore wins and any `altered_media: true` among them is honoured.
    pub async fn finish_turn(
        &self,
        turn: u64,
        altered_media: bool,
        drained: impl Future<Output = ()>,
    ) -> Option<RestoreOutcome> {
        // Nothing ducked: nothing to wait for.
        self.session()?;
        self.with_inner(|inner| {
            if inner.turn == turn {
                inner.altered_media |= altered_media;
            }
        });
        drained.await;
        // A new press during the reply owns the resume now.
        let altered_media =
            self.with_inner(|inner| (inner.turn == turn).then_some(inner.altered_media))?;
        Some(
            self.restore_turn(turn, TurnEnd::Completed { altered_media })
                .await,
        )
    }

    /// Applies the restore policy only if `expected_turn` is still current, preventing a late
    /// cancel or completed turn from resuming Spotify during a newly started Push-to-Talk press.
    pub async fn restore_turn(&self, expected_turn: u64, end: TurnEnd) -> RestoreOutcome {
        self.restore_inner(Some(expected_turn), end).await
    }

    /// Applies the restore policy and forgets the duck.
    pub async fn restore(&self, end: TurnEnd) -> RestoreOutcome {
        self.restore_inner(None, end).await
    }

    async fn restore_inner(&self, expected_turn: Option<u64>, end: TurnEnd) -> RestoreOutcome {
        let _op = self.op.lock().await;
        let Some(session) = self.with_inner(|inner| {
            if let Some(expected) = expected_turn {
                if inner.turn != expected {
                    return None;
                }
            }
            inner.altered_media = false;
            inner.session.take()
        }) else {
            return RestoreOutcome::NothingDucked;
        };
        if session.expired(Instant::now()) {
            return RestoreOutcome::Expired;
        }
        if matches!(
            end,
            TurnEnd::Completed {
                altered_media: true
            }
        ) {
            return RestoreOutcome::AlteredMedia;
        }
        let Some(state) = self.transport.player().await else {
            return RestoreOutcome::LeftAlone;
        };
        let same_track = match (&state.track_uri, &session.track_uri) {
            (Some(now), Some(then)) => now == then,
            (None, None) => true,
            _ => false,
        };
        if !state.connected || state.is_playing || !same_track {
            return RestoreOutcome::LeftAlone;
        }
        if self.transport.play(session.device_id).await {
            RestoreOutcome::Resumed
        } else {
            RestoreOutcome::ResumeFailed
        }
    }

    #[cfg(test)]
    fn age_session(&self, by: Duration) {
        self.with_inner(|inner| {
            if let Some(session) = inner.session.as_mut() {
                session.ducked_at = session.ducked_at.checked_sub(by).expect("instant");
            }
        });
    }
}

/// Spoken replies count as finished after this long with nothing queued, synthesizing or playing
/// (covers the gap between streamed sentences and the last ~250 ms in the output ring).
pub const SPEECH_QUIET: Duration = Duration::from_millis(700);
/// Longest wait for spoken replies to finish before restoring anyway (the TTL still applies).
pub const MAX_SPEECH_WAIT: Duration = Duration::from_secs(90);
const SPEECH_POLL: Duration = Duration::from_millis(50);

/// Waits until `busy()` has stayed `false` for `quiet`, or `max` has passed.
pub async fn wait_until_quiet(busy: impl Fn() -> bool, quiet: Duration, max: Duration) {
    let started = Instant::now();
    let mut idle_since: Option<Instant> = None;
    loop {
        let now = Instant::now();
        if busy() {
            idle_since = None;
        } else if now.saturating_duration_since(*idle_since.get_or_insert(now)) >= quiet {
            return;
        }
        if now.saturating_duration_since(started) >= max {
            return;
        }
        tokio::time::sleep(SPEECH_POLL).await;
    }
}

/// Whether one chat stream event (`{ type, data }`, see [`crate::ipc::parse_sse_block`]) shows the
/// turn touched music: a `media` card, or a Spotify tool asking for consent or approval. Model
/// text (`delta`, `reasoning`) is never inspected. Errs towards "touched", since a missed resume
/// is better than restarting music the user just asked to stop.
pub fn event_touches_media(event: &serde_json::Value) -> bool {
    match event["type"].as_str() {
        Some("delta" | "reasoning") | None => false,
        Some(_) => value_mentions_media(&event["data"], 0),
    }
}

fn value_mentions_media(value: &serde_json::Value, depth: usize) -> bool {
    const MAX_DEPTH: usize = 12;
    if depth > MAX_DEPTH {
        return false;
    }
    match value {
        serde_json::Value::String(s) => s.starts_with("spotify__"),
        serde_json::Value::Array(items) => items.iter().any(|v| value_mentions_media(v, depth + 1)),
        serde_json::Value::Object(map) => map.iter().any(|(key, v)| {
            (matches!(key.as_str(), "kind" | "domain") && v.as_str() == Some("media"))
                || value_mentions_media(v, depth + 1)
        }),
        _ => false,
    }
}

#[cfg(test)]
#[path = "ducking_tests.rs"]
mod tests;
