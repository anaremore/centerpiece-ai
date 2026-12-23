//! Issue #92 (`ADR-057`): live voice turns on paired ESPHome voice satellites.
//!
//! A satellite (an ESP32-S3 with a microphone and a speaker running ESPHome) is paired on this
//! machine with its LAN address, MAC and 32-byte Noise key. Its configuration is one JSON value in
//! the encrypted `SecretVaultStore` under `satellite:esphome:<id>` ([`core_satellites::registry`]);
//! the key is never returned by the API, logged or audited.
//!
//! For each paired satellite a **supervisor** task dials it on the LAN only
//! ([`core_satellites::SatelliteClient::connect_lan`]), verifies the MAC inside the encrypted
//! session on **every** dial ([`core_satellites::connect_verified`]), subscribes to its voice
//! assistant and runs the **voice loop** over a full-duplex session
//! ([`core_satellites::spawn_session`]). A lost connection is redialed with exponential backoff;
//! after repeated failures an mDNS browse may heal a DHCP move, adopting a new address only after
//! the handshake and the MAC check pass there ([`core_satellites::registry::heal_address_with`]).
//! Nothing runs when no satellite is paired.
//!
//! One voice turn, started by the device's `VoiceAssistantRequest` (wake word heard):
//!
//! 1. `VoiceAssistantResponse` (audio over this API connection), `RunStart`, `SttStart`.
//! 2. The device streams 16 kHz 16-bit mono PCM (`VoiceAssistantAudio`) into a RAM buffer
//!    preallocated at [`MAX_CAPTURE_BYTES`] (30 s), so it is never reallocated (no stray copies)
//!    and wiped when dropped. More than 30 s fails closed with an `Error` event. The turn starts
//!    at `end = true`, or after [`VoiceTimings::capture_idle`] without audio.
//! 3. The PCM, wrapped as a WAV, is transcribed by the local STT in RAM (`SttEnd`). **Audio is
//!    RAM-only**: no byte of it is written to disk or SQLite, and every buffer holding it (the
//!    capture, the WAV, decrypted frames, TTS PCM) is wiped when dropped. **Text is not**: a
//!    local chat turn (step 4) stores the transcript and the reply as messages of the satellite's
//!    encrypted `locked_local` thread, like any chat, so forget-recent (`forget_since`) or
//!    deleting the thread removes them; a reflex turn stores no text (its audit event names only
//!    the outcome).
//! 4. `IntentStart`: the transcript, first rewritten with the satellite's trusted room
//!    ([`room_hinted`]: "turn off the lights" -> "turn off the kitchen lights"), goes to the
//!    deterministic reflex fast path ([`crate::reflex`]); otherwise to a **local-only** chat turn:
//!    `TaintedContext::force_local()`, `RouteTarget::ForceLocal` on a `locked_local` thread, and
//!    the answer is refused unless the router's decision is `Local` and `pinned_local`. Room audio
//!    and spoken commands never leave the LAN. `IntentEnd`.
//! 5. The reply is spoken by the local TTS sentence by sentence (24 kHz WAV, resampled to 16 kHz
//!    with an anti-aliasing filter) and streamed back as `VoiceAssistantAudio` chunks between
//!    `TtsStart`/`TtsStreamStart` and `TtsStreamEnd`/`TtsEnd`, paced to real time after a short
//!    prebuffer. `RunEnd`.
//!
//! **Barge-in**: a new `VoiceAssistantRequest` while a turn is still running (most often while
//! its reply is streaming) aborts that turn at once (its synthesis tasks too), sends `RunEnd`
//! for it, and starts the new run cleanly. A transcription already running on its blocking thread
//! finishes there and keeps the single STT slot until it does.
//!
//! **Stopping** (`DELETE`, daemon shutdown) is graceful: the supervisor is signalled, the active
//! run gets its `RunEnd`, the device a `DisconnectRequest`, and the socket is closed before
//! `SatelliteManager::stop` returns; the task is aborted only after a bounded wait.
//!
//! The management routes (`/satellites`, `/satellites/:id`, `/satellites/:id/test-chime`) are for
//! the browser on this machine only: they are not part of the API paired devices reach (which
//! answers `404`), and the handlers refuse a paired device with `403` as well.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
#[cfg(test)]
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex as StdMutex, PoisonError, RwLock as StdRwLock, Weak,
};
use std::time::Duration;

use async_trait::async_trait;
use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use core_audio::{
    EndpointState, EndpointerConfig, SentenceChunker, SpeechEndpointer, DEFAULT_SENTENCE_MAX_CHARS,
};
use core_mcp::{GateContext, McpInvokeOutcome, McpServerLocality, McpToolCall};
use core_router::{RouteRequest, RouteTarget, SelectedBackend, StreamChunk, ToolCallDelta};
use core_satellites::{
    audio::{
        pcm16_16k_wav, pcm_chunks, test_chime_pcm, thinking_cue_pcm, tts_wav_to_satellite_pcm,
        SATELLITE_BYTES_PER_SECOND, TTS_CHUNK_BYTES,
    },
    bridge_speaker_name,
    proto::{
        MediaPlayerState, SubscribeVoiceAssistantRequest, VoiceAssistantAudio,
        VoiceAssistantEvent, VoiceAssistantEventData, VoiceAssistantEventResponse,
        VoiceAssistantResponse, MAX_STRING_LEN, VOICE_ASSISTANT_SUBSCRIBE_API_AUDIO,
    },
    registry::{id_of_vault_key, vault_key, DiscoveredSatellite, HEAL_TIMEOUT},
    spawn_session_with_media_player, Message, SatelliteClient, SatelliteConfig, SatelliteError,
    SatellitePsk, SatelliteResult, SatelliteVaultAccess, SessionReceiver, SessionSender,
    DEFAULT_PORT,
};
use core_store::{AuditStore, SecretVaultStore, SqliteStore, StoreResult, ThreadStore};
use core_types::{
    ActiveCapabilities, ChatThread, DomainTag, ReasoningEffort, TaintedContext, TrustTaint,
    TurnSurface, APP_NAME,
};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinError, JoinHandle};
use tokio::time::Instant;
use tracing::{info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    auth::Actor,
    error::{ApiError, ApiPath},
    records::audit_event,
    satellite_audio::{
        AudioStreamFormat, LibrespotBridgeControl, NoopLibrespotBridge, SatelliteAudioBridge,
    },
    to_completion, AppState,
};

/// Most satellites that can be paired.
pub const MAX_SATELLITES: usize = 16;
/// Longest microphone capture of one turn: 30 s of 16 kHz 16-bit mono PCM (960 000 bytes). The
/// buffer is preallocated at this size, so it never reallocates and is wiped on drop.
pub const MAX_CAPTURE_BYTES: usize = 30 * SATELLITE_BYTES_PER_SECOND;
/// Longest reply a satellite speaks, in characters (longer replies are cut).
pub const MAX_SPOKEN_CHARS: usize = 1200;
/// Bound on a local chat answer for a satellite (brief spoken answers so clause 1 starts TTS fast).
const MAX_CHAT_TOKENS: u32 = 180;
/// Bound on an isolated `DomainTag::Public` cloud voice answer (1-2 crisp spoken sentences).
const MAX_VOICE_CLOUD_TOKENS: u32 = 120;
/// Concise spoken-output system prompt for local voice satellite turns.
const VOICE_LOCAL_SYSTEM_PROMPT: &str = "You are answering aloud on a home voice speaker. Reply in 1 to 2 short spoken sentences with the direct answer in the first clause. Plain English only: no markdown, no bullets, no URLs, and no filler.";
/// Strict spoken-output system prompt for isolated `DomainTag::Public` cloud voice queries
/// (stocks, sports schedules, foreign-city weather, store hours, open-world facts).
const VOICE_CLOUD_SYSTEM_PROMPT: &str = "You are answering aloud on a home voice speaker. Use web search whenever the question asks for live or current facts (stock prices, sports schedules or scores, store hours, weather, news). Reply in 1 to 2 short spoken sentences (under 35 words). Put the direct answer in the first clause. Plain English only: no markdown, no bullets, no URLs, no Sources section, no citations, and no disclaimers.";
/// Longest text put into one pipeline event (the codec's string limit, with room to spare).
const MAX_EVENT_TEXT_BYTES: usize = MAX_STRING_LEN - 24;
/// Bound on waiting for the voice loop to start a test chime.
const CHIME_START_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound on a session task's goodbye (`DisconnectRequest` and the socket close) once the voice
/// loop ended; the task is aborted after it.
const SESSION_CLOSE_TIMEOUT: Duration = Duration::from_secs(3);
/// Bound on a stopping supervisor (its run's `RunEnd` plus [`SESSION_CLOSE_TIMEOUT`]); it is
/// aborted after it.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// A session that lasted this long resets the backoff.
const STABLE_SESSION: Duration = Duration::from_secs(30);
/// Every this many failed dials in a row, an mDNS browse may heal a DHCP move.
const HEAL_EVERY: u32 = 3;
/// How long the heal's mDNS browse listens.
#[cfg_attr(test, allow(dead_code))]
const HEAL_BROWSE_WINDOW: Duration = Duration::from_secs(3);

/// The timings of the voice loop and the supervisor (shorter in tests).
#[derive(Debug, Clone, Copy)]
pub(crate) struct VoiceTimings {
    /// A capture with no audio for this long ends: with audio it becomes a turn, without it fails.
    pub capture_idle: Duration,
    /// A capture this old ends whatever arrives (the byte cap usually ends it first).
    pub capture_max: Duration,
    /// How often the capture timers are checked.
    pub tick: Duration,
    /// How often we ping the satellite.
    pub keepalive: Duration,
    /// Nothing at all from the satellite for this long ends the session (it is redialed).
    pub dead_after: Duration,
    /// How far TTS audio may run ahead of real time.
    pub tts_prebuffer: Duration,
    /// Optional delay after `SttEnd` before playing a subtle in-RAM thinking cue on non-reflex
    /// turns when the first real spoken PCM is not ready yet. `None` disables the cue.
    pub backchannel_delay: Option<Duration>,
    /// First and largest pause between redials.
    pub backoff_min: Duration,
    pub backoff_max: Duration,
}

impl Default for VoiceTimings {
    fn default() -> Self {
        Self {
            capture_idle: Duration::from_secs(3),
            capture_max: Duration::from_secs(35),
            tick: Duration::from_millis(100),
            keepalive: Duration::from_secs(20),
            dead_after: Duration::from_secs(65),
            tts_prebuffer: Duration::from_millis(500),
            backchannel_delay: Some(Duration::from_millis(1_200)),
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// What a turn needs from the hub
// ---------------------------------------------------------------------------------------------

/// The key of a speaker's running conversation and of its follow-up memory. A speaker has one for
/// each vault access, so what was said to it while it was personal is not there once it is shared
/// (ADR-078).
fn conversation_key(satellite: &SatelliteContext) -> String {
    format!("{}/{}", satellite.vault_access.as_str(), satellite.id)
}

/// The satellite a turn runs on, as the voice loop sees it now (a rename or a new room applies to
/// the next turn).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SatelliteContext {
    pub id: String,
    pub name: String,
    /// Trusted: set by the owner on this machine, validated by
    /// [`core_satellites::valid_room`].
    pub room: Option<String>,
    pub host_ip: IpAddr,
    pub spotify_device_id: Option<String>,
    pub spotify_bridge_enabled: bool,
    pub vault_access: SatelliteVaultAccess,
}

impl SatelliteContext {
    fn of(config: &SatelliteConfig) -> Self {
        Self {
            id: config.id().to_owned(),
            name: config.name().to_owned(),
            room: config.room().map(str::to_owned),
            host_ip: config.host_ip(),
            spotify_device_id: config.spotify_device_id().map(str::to_owned),
            spotify_bridge_enabled: config.spotify_bridge_enabled(),
            vault_access: config.vault_access(),
        }
    }
}

/// Returns `true` if `domain` is personal vault data blocked on `Household`-only satellites.
fn is_personal_vault_domain(domain: DomainTag) -> bool {
    !matches!(
        domain,
        DomainTag::Public | DomainTag::SmartHome | DomainTag::Media | DomainTag::Audio
    )
}

/// Resolves the per-room preferred Spotify Connect speaker name or device ID for a voice turn
/// originating from `satellite` (Issue #116):
/// 1. When `spotify_bridge_enabled` is `true` (or `spotify_device_id == Some("bridge")`): returns
///    the satellite's bridge speaker name (`"<Room> Speaker"` or `"<Name> Speaker"`).
/// 2. Else if `spotify_device_id` is configured: returns that device ID / speaker name.
/// 3. Else `None` (caller falls back to the global preferred Spotify speaker).
#[must_use]
pub(crate) fn resolve_satellite_spotify_device(satellite: &SatelliteContext) -> Option<String> {
    if satellite.spotify_bridge_enabled
        || satellite
            .spotify_device_id
            .as_deref()
            .is_some_and(|d| d.eq_ignore_ascii_case("bridge"))
    {
        return Some(bridge_speaker_name(
            &satellite.name,
            satellite.room.as_deref(),
        ));
    }
    satellite
        .spotify_device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Whether `transcript` explicitly asks to pause or stop playback so ducked media stays paused.
fn is_pause_or_stop_utterance(transcript: &str) -> bool {
    let lower = transcript
        .trim()
        .to_lowercase()
        .replace('\u{2019}', "'");
    let body = lower.trim_end_matches(['.', '!']).trim();
    let body = body.strip_prefix("please ").unwrap_or(body);
    let body = body.strip_suffix(" please").unwrap_or(body).trim();
    matches!(
        body,
        "pause"
            | "pause music"
            | "pause the music"
            | "pause spotify"
            | "pause playback"
            | "stop"
            | "stop music"
            | "stop the music"
            | "stop playing"
            | "stop spotify"
            | "stop playback"
            | "mute"
    )
}

/// Why a turn failed. The code goes to the device in the `Error` event; nothing here carries
/// audio, a transcript or a reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TurnError {
    AudioTooLong,
    NoAudio,
    SttUnavailable,
    SttFailed,
    NothingHeard,
    ChatFailed,
    /// The local-only guard refused the answer (defense in depth; never expected).
    NotLocal,
    NothingToSay,
    TtsUnavailable,
    TtsFailed,
    Session,
}

impl TurnError {
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::AudioTooLong => "audio-too-long",
            Self::NoAudio => "no-audio",
            Self::SttUnavailable => "stt-unavailable",
            Self::SttFailed => "stt-failed",
            Self::NothingHeard => "stt-no-text-recognized",
            Self::ChatFailed => "intent-failed",
            Self::NotLocal => "local-only",
            Self::NothingToSay => "nothing-to-say",
            Self::TtsUnavailable => "tts-unavailable",
            Self::TtsFailed => "tts-failed",
            Self::Session => "session-closed",
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::AudioTooLong => "The request was longer than 30 seconds.",
            Self::NoAudio => "No audio arrived.",
            Self::SttUnavailable => "Speech recognition is not set up on the hub.",
            Self::SttFailed => "Speech recognition failed.",
            Self::NothingHeard => "Nothing was understood.",
            Self::ChatFailed => "The hub could not answer.",
            Self::NotLocal => "This satellite only answers on the hub.",
            Self::NothingToSay => "There was nothing to say.",
            Self::TtsUnavailable => "Speech output is not set up on the hub.",
            Self::TtsFailed => "Speech output failed.",
            Self::Session => "The connection closed.",
        }
    }
}

/// What a satellite turn asks of the hub: local STT, the reflex fast path, a local-only chat turn
/// and local TTS. Production is [`StateBrain`]; tests script it.
#[async_trait]
pub(crate) trait SatelliteBrain: Send + Sync {
    /// Transcribes a 16 kHz mono WAV in RAM.
    async fn transcribe(&self, wav: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, TurnError>;
    /// Runs `utterance` as a reflex if it is one; `Some(what to say)` then.
    async fn reflex(&self, utterance: &str, satellite: &SatelliteContext) -> Option<String>;
    /// A local-only chat answer to `transcript`.
    async fn chat_local(
        &self,
        transcript: &str,
        satellite: &SatelliteContext,
    ) -> Result<String, TurnError>;
    /// Streams a local-only chat answer as incremental text deltas so sentence 1 can enter TTS
    /// before the full reply finishes. Defaults to forwarding [`Self::chat_local`].
    async fn chat_local_stream(
        &self,
        transcript: &str,
        satellite: &SatelliteContext,
        deltas: mpsc::Sender<String>,
    ) -> Result<(), TurnError> {
        let reply = self.chat_local(transcript, satellite).await?;
        let _ = deltas.send(reply).await;
        Ok(())
    }
    /// One sentence as a WAV (any rate the satellite helpers accept; Kokoro answers 24 kHz).
    async fn synthesize(&self, sentence: &str) -> Result<Zeroizing<Vec<u8>>, TurnError>;
    /// One sentence directly as 16 kHz mono 16-bit LE PCM for a satellite. Defaults to
    /// [`Self::synthesize`] + off-thread resampling; production caches short static reflex
    /// confirmations in RAM (only when `cacheable` is `true`, never private LLM text) for 0 ms
    /// repeat TTS latency.
    async fn synthesize_pcm(
        &self,
        sentence: &str,
        _cacheable: bool,
    ) -> Result<Zeroizing<Vec<u8>>, TurnError> {
        let wav = self.synthesize(sentence).await?;
        tokio::task::spawn_blocking(move || tts_wav_to_satellite_pcm(&wav))
            .await
            .map_err(|_| TurnError::TtsFailed)?
            .map_err(|_| TurnError::TtsFailed)
    }
    /// Records how a turn ended (metadata only).
    async fn record(&self, _satellite: &SatelliteContext, _outcome: &'static str) {}
}

/// Words that end a light target ("the lights").
const LIGHT_WORDS: &[&str] = &["lights", "light", "lamps"];
/// Words that, right before a light word, leave it bare ("turn off the lights", "lights off").
const BARE_BEFORE_LIGHTS: &[&str] = &[
    "the", "my", "please", "off", "on", "turn", "switch", "shut", "dim", "brighten", "make", "set",
];

/// The satellite's room put into a bare command, or `None` when there is nothing to add:
/// "turn off the lights" -> "turn off the kitchen lights", "lights off" -> "kitchen lights off",
/// "dim the lights to 30%" -> "dim the kitchen lights to 30%", "activate relax" -> "activate
/// relax in kitchen". A command that already names a target ("turn off the office lights"),
/// names the room, or has more than one light word is left alone. The result still has to pass
/// the reflex's own strict, exact-name grammar; an unknown room simply does not match.
pub(crate) fn room_hinted(transcript: &str, room: &str) -> Option<String> {
    if !core_satellites::valid_room(room) {
        return None;
    }
    let room = room.trim().to_lowercase();
    let room_words: Vec<&str> = room.split_whitespace().collect();
    let lower = transcript.trim().to_lowercase().replace('\u{2019}', "'");
    let body = lower.trim_end_matches(['.', '!']).trim_end().replace(',', " ");
    let words: Vec<&str> = body.split_whitespace().collect();
    if words.is_empty() || room_words.is_empty() {
        return None;
    }
    if words.windows(room_words.len()).any(|w| w == room_words.as_slice()) {
        return None;
    }
    let lights: Vec<usize> = words
        .iter()
        .enumerate()
        .filter(|(_, w)| LIGHT_WORDS.contains(w))
        .map(|(i, _)| i)
        .collect();
    let mut out: Vec<&str> = Vec::with_capacity(words.len() + room_words.len() + 1);
    match lights.as_slice() {
        [at] => {
            let at = *at;
            if at > 0 && !BARE_BEFORE_LIGHTS.contains(&words[at - 1]) {
                return None;
            }
            out.extend_from_slice(&words[..at]);
            out.extend_from_slice(&room_words);
            out.extend_from_slice(&words[at..]);
        }
        [] if words[0] == "activate" && words.len() > 1 && !words.contains(&"in") => {
            out.extend_from_slice(&words);
            out.push("in");
            out.extend_from_slice(&room_words);
        }
        [] if matches!(words.as_slice(), ["dim"] | ["dimmer"] | ["make", "it", "dimmer"]) => {
            out.push("dim");
            out.extend_from_slice(&room_words);
        }
        [] if matches!(words.as_slice(), ["brighten"] | ["brighter"] | ["make", "it", "brighter"]) => {
            out.push("brighten");
            out.extend_from_slice(&room_words);
        }
        [] if matches!(words[0], "dim" | "brighten")
            && words.len() >= 3
            && matches!(words[1], "to" | "by") =>
        {
            out.push(words[0]);
            out.extend_from_slice(&room_words);
            out.extend_from_slice(&words[1..]);
        }
        [] if words.len() >= 3 && words[0] == "make" && words[1] == "it" => {
            out.push("make");
            out.extend_from_slice(&room_words);
            out.extend_from_slice(&words[2..]);
        }
        [] if words.len() >= 3 && words[0] == "set" && words[1] == "to" => {
            out.push("set");
            out.extend_from_slice(&room_words);
            out.extend_from_slice(&words[1..]);
        }
        [] if words.len() >= 2 && words.last() == Some(&"mode") && !words.contains(&"in") => {
            out.extend_from_slice(&words);
            out.push("in");
            out.extend_from_slice(&room_words);
        }
        _ => return None,
    }
    Some(out.join(" "))
}

/// Lane 0 with the room hint first, then the transcript as said.
async fn try_reflex(
    brain: &dyn SatelliteBrain,
    transcript: &str,
    satellite: &SatelliteContext,
) -> Option<(String, &'static str)> {
    if let Some(room) = satellite.room.as_deref() {
        if let Some(hinted) = room_hinted(transcript, room) {
            if let Some(reply) = brain.reflex(&hinted, satellite).await {
                return Some((reply, "reflex_room"));
            }
        }
    }
    if let Some(reply) = brain.reflex(transcript, satellite).await {
        return Some((reply, "reflex"));
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Pipeline events
// ---------------------------------------------------------------------------------------------

/// `text` cut to at most `max` bytes on a character boundary.
fn cut_bytes(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn pipeline_event(event_type: VoiceAssistantEvent, data: &[(&str, &str)]) -> Message {
    Message::VoiceAssistantEventResponse(VoiceAssistantEventResponse {
        event_type,
        data: data
            .iter()
            .map(|(name, value)| VoiceAssistantEventData {
                name: (*name).to_owned(),
                value: cut_bytes(value, MAX_EVENT_TEXT_BYTES).to_owned(),
            })
            .collect(),
    })
}

async fn send_event(
    sender: &SessionSender,
    event_type: VoiceAssistantEvent,
    data: &[(&str, &str)],
) -> Result<(), TurnError> {
    sender
        .send(pipeline_event(event_type, data))
        .await
        .map_err(|_| TurnError::Session)
}

async fn send_error(sender: &SessionSender, err: TurnError) {
    let _ = send_event(
        sender,
        VoiceAssistantEvent::Error,
        &[("code", err.code()), ("message", err.message())],
    )
    .await;
}

// ---------------------------------------------------------------------------------------------
// The voice loop
// ---------------------------------------------------------------------------------------------

/// A task aborted when this handle is dropped (a barge-in or a stopped supervisor drops it).
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T: Send + 'static> AbortOnDrop<T> {
    fn spawn(future: impl std::future::Future<Output = T> + Send + 'static) -> Self {
        Self(tokio::spawn(future))
    }

    /// Waits for the task to finish on its own.
    async fn join(mut self) -> Result<T, JoinError> {
        (&mut self.0).await
    }

    /// Aborts the task and waits until it is gone. `Ok` if it had already finished on its own.
    async fn abort_and_join(mut self) -> Result<T, JoinError> {
        self.0.abort();
        (&mut self.0).await
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        // A no-op once the task finished.
        self.0.abort();
    }
}

/// One microphone capture, in a preallocated RAM buffer, with server-side adaptive VAD endpointing.
///
/// ESPHome `voice_assistant` streams 16 kHz mono i16 LE PCM with `end = false` continuously until
/// the hub emits `SttVadEnd` (ESPHome `voice_assistant.cpp`). `Capture` feeds incoming frames into
/// [`SpeechEndpointer`] so the hub emits `SttVadStart` on speech onset, `SttVadEnd` on trailing
/// silence (~1.1 s after speech), and `NothingHeard` after ~5 s of initial silence.
struct Capture {
    audio: Zeroizing<Vec<u8>>,
    endpointer: SpeechEndpointer,
    vad_started: bool,
    pending_byte: Option<u8>,
    started: Instant,
    last_audio: Instant,
}

/// Outcome of feeding one incoming `VoiceAssistantAudio` chunk into [`Capture`].
struct CaptureStep {
    /// Emit `VoiceAssistantEvent::SttVadStart` (transitioned into `Speaking` for the first time).
    vad_start: bool,
    /// Emit `VoiceAssistantEvent::SttVadEnd` (hub ended microphone streaming).
    vad_end: bool,
    /// Terminal outcome when capture is done (`Ok(())` = transcribe; `Err` = fail run).
    finished: Option<Result<(), TurnError>>,
}

/// Satellite room-mic endpointer parameters:
/// - `min_speech_ms = 180`: ignore brief clicks/pops.
/// - `trailing_silence_ms = 550`: crisp endpointing for voice commands (saves 150 ms per turn vs
///   the previous 700 ms and 550 ms vs 1 100 ms while staying above natural intra-word pauses).
/// - `max_utterance_ms = 30_000`: aligns with `MAX_CAPTURE_BYTES` (30 s at 16 kHz i16).
/// - `max_initial_silence_ms = 5_000`: cleanly close false wake-word triggers in 5 s.
/// - `min_rms_threshold = 0.0025`: far-field ES7210 room-mic floor (`~82` / `32768`, ~4–5× above
///   the Waveshare ESP32-S3-Audio-Board idle noise floor of `14–20`, with adaptive `2.5×` noise
///   tracking so noisier rooms automatically raise the floor).
fn satellite_endpointer() -> SpeechEndpointer {
    let config = EndpointerConfig {
        sample_rate_hz: 16_000,
        min_speech_ms: 180,
        trailing_silence_ms: 550,
        max_utterance_ms: 30_000,
        max_initial_silence_ms: 5_000,
        min_rms_threshold: 0.0025,
        speech_multiplier: 2.5,
    };
    SpeechEndpointer::new(config).expect("valid static satellite endpointer config")
}

/// Applies bounded peak normalization in-place to captured 16-bit LE satellite PCM so quiet
/// far-field ES7210 room speech (typically `-35` to `-40 dBFS` after SpeexDSP AEC) reaches
/// Parakeet STT at a healthy level (`-6 dBFS` target, max `+24 dB` gain), while leaving pure
/// silence (`peak < 64` ≈ `-54 dBFS`) untouched.
fn normalize_satellite_pcm16_le_in_place(pcm_le: &mut [u8]) {
    const TARGET_PEAK: f32 = 16_384.0; // -6 dBFS
    const MIN_PEAK: u32 = 64; // ~ -54 dBFS: leave silence untouched
    const MAX_GAIN: f32 = 16.0; // +24 dB ceiling

    let mut peak: u32 = 0;
    for chunk in pcm_le.as_chunks::<2>().0 {
        let sample = i16::from_le_bytes(*chunk);
        peak = peak.max(sample.unsigned_abs() as u32);
    }
    if peak < MIN_PEAK || (peak as f32) >= TARGET_PEAK {
        return;
    }
    let gain = (TARGET_PEAK / peak as f32).min(MAX_GAIN);
    for chunk in pcm_le.as_chunks_mut::<2>().0 {
        let sample = i16::from_le_bytes(*chunk);
        let scaled = (f32::from(sample) * gain)
            .round()
            .clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16;
        *chunk = scaled.to_le_bytes();
    }
}

impl Capture {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            // Never grows past this, so never reallocates: no unwiped copy is left behind.
            audio: Zeroizing::new(Vec::with_capacity(MAX_CAPTURE_BYTES)),
            endpointer: satellite_endpointer(),
            vad_started: false,
            pending_byte: None,
            started: now,
            last_audio: now,
        }
    }

    /// Appends `data` into the preallocated RAM buffer and advances the server-side VAD endpointer.
    fn push(&mut self, data: &[u8], explicit_end: bool) -> CaptureStep {
        if data.len() > MAX_CAPTURE_BYTES - self.audio.len() {
            if self.endpointer.speech_detected() && !self.audio.is_empty() {
                return CaptureStep {
                    vad_start: false,
                    vad_end: true,
                    finished: Some(Ok(())),
                };
            }
            return CaptureStep {
                vad_start: false,
                vad_end: false,
                finished: Some(Err(TurnError::AudioTooLong)),
            };
        }

        self.audio.extend_from_slice(data);
        self.last_audio = Instant::now();

        let was_speaking = self.vad_started;
        self.feed_endpointer(data);
        let now_speaking = self.endpointer.speech_detected();
        let vad_start = !was_speaking && now_speaking;
        if vad_start {
            self.vad_started = true;
        }

        match self.endpointer.state() {
            EndpointState::Endpointed { .. } => CaptureStep {
                vad_start,
                vad_end: true,
                finished: Some(Ok(())),
            },
            EndpointState::NoSpeechTimeout => CaptureStep {
                vad_start,
                vad_end: true,
                finished: Some(Err(TurnError::NothingHeard)),
            },
            EndpointState::WaitingForSpeech | EndpointState::Speaking => {
                if explicit_end {
                    CaptureStep {
                        vad_start,
                        vad_end: self.vad_started,
                        finished: Some(Ok(())),
                    }
                } else {
                    CaptureStep {
                        vad_start,
                        vad_end: false,
                        finished: None,
                    }
                }
            }
        }
    }

    /// Decodes 16-bit LE PCM frames on the stack (zero heap allocations) into [`SpeechEndpointer`].
    fn feed_endpointer(&mut self, mut bytes: &[u8]) {
        const FRAME_SAMPLES: usize = 320; // 20 ms at 16 kHz
        let mut frame = Zeroizing::new([0i16; FRAME_SAMPLES]);
        let mut len = 0usize;

        if let Some(lo) = self.pending_byte.take() {
            if let Some((&hi, rest)) = bytes.split_first() {
                frame[0] = i16::from_le_bytes([lo, hi]);
                len = 1;
                bytes = rest;
            } else {
                self.pending_byte = Some(lo);
                return;
            }
        }

        let (pairs, rem) = bytes.as_chunks::<2>();
        if let Some(&b) = rem.first() {
            self.pending_byte = Some(b);
        }

        for &pair in pairs {
            frame[len] = i16::from_le_bytes(pair);
            len += 1;
            if len == FRAME_SAMPLES {
                let state = self.endpointer.push_i16(&frame[..len]);
                len = 0;
                if matches!(
                    state,
                    EndpointState::Endpointed { .. } | EndpointState::NoSpeechTimeout
                ) {
                    return;
                }
            }
        }
        if len > 0 {
            let _ = self.endpointer.push_i16(&frame[..len]);
        }
    }

    fn timed_out(&self, timings: &VoiceTimings) -> bool {
        self.last_audio.elapsed() >= timings.capture_idle
            || self.started.elapsed() >= timings.capture_max
    }
}

enum Phase {
    Idle,
    Capturing(Capture),
    /// A turn (or a test chime) is running; `run` names it for its completion notice.
    Responding {
        run: u64,
        task: AbortOnDrop<()>,
    },
}

/// What the voice loop can be asked from outside.
pub(crate) enum Control {
    /// Plays the test chime over the voice assistant pipeline (`Err("busy")` if active).
    Chime(oneshot::Sender<Result<(), &'static str>>),
    /// Plays a chime followed by a spoken TTS announcement (e.g. an expired local timer).
    Announce(Announcement),
    /// Plays a RAM-only 400 ms dual-tone sine chime WAV via the satellite's ESPHome `media_player`.
    TestMedia(oneshot::Sender<Result<(), &'static str>>),
    /// Starts streaming the satellite's `librespot` bridge audio URL to its `media_player` (or
    /// queues resume if ducked behind an active voice turn).
    PlayBridgeStream,
    /// Stops any active `librespot` bridge stream on the satellite's `media_player`.
    StopBridgeStream,
}

/// What to announce. The speaker's vault access is read when it speaks, because the owner may
/// have changed it since the announcement was planned (ADR-078).
#[derive(Debug, Clone)]
pub(crate) struct Announcement {
    pub personal: String,
    /// The words on a shared `Household` speaker, or `None` to stay silent there.
    pub household: Option<String>,
}

impl Announcement {
    fn for_access(self, access: core_satellites::SatelliteVaultAccess) -> Option<String> {
        match access {
            core_satellites::SatelliteVaultAccess::Personal => Some(self.personal),
            core_satellites::SatelliteVaultAccess::Household => self.household,
        }
    }
}

/// Completion notice from a spawned voice turn or chime task.
struct TurnDone {
    run: u64,
    keep_paused: bool,
}

/// Why the voice loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoopEnd {
    /// The session task ended (the device went away or broke the protocol).
    SessionEnded,
    /// Nothing arrived for [`VoiceTimings::dead_after`].
    KeepaliveLost,
    /// The supervisor was asked to stop (`DELETE`, daemon shutdown).
    Stopped,
}

/// Resolves once a stop is requested, or once the stop sender is gone (which means the same).
async fn stop_requested(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

/// Sleeps for `pause`; `true` if a stop was requested first.
async fn pause_or_stop(stop: &mut watch::Receiver<bool>, pause: Duration) -> bool {
    tokio::select! {
        biased;
        () = stop_requested(stop) => true,
        () = tokio::time::sleep(pause) => false,
    }
}

/// Everything a running turn shares with the loop.
#[derive(Clone)]
struct TurnParts {
    sender: SessionSender,
    brain: Arc<dyn SatelliteBrain>,
    done: mpsc::Sender<TurnDone>,
    timings: VoiceTimings,
}

/// Ends whatever run is active: a capture is dropped (its audio wiped), a running turn is aborted
/// at once. `RunEnd` is sent unless the turn had already finished on its own (and sent it).
async fn end_active_run(sender: &SessionSender, phase: &mut Phase) {
    match std::mem::replace(phase, Phase::Idle) {
        Phase::Idle => {}
        Phase::Capturing(capture) => {
            drop(capture);
            let _ = send_event(sender, VoiceAssistantEvent::RunEnd, &[]).await;
        }
        Phase::Responding { task, .. } => {
            if task.abort_and_join().await.is_err() {
                let _ = send_event(sender, VoiceAssistantEvent::RunEnd, &[]).await;
            }
        }
    }
}

/// Starts a run: audio over this connection, `RunStart`, `SttStart`.
async fn begin_run(sender: &SessionSender) -> Result<(), TurnError> {
    sender
        .send(Message::VoiceAssistantResponse(VoiceAssistantResponse {
            port: 0,
            error: false,
        }))
        .await
        .map_err(|_| TurnError::Session)?;
    send_event(sender, VoiceAssistantEvent::RunStart, &[]).await?;
    send_event(sender, VoiceAssistantEvent::SttStart, &[]).await
}

/// Fails the current run: `Error`, then `RunEnd`.
async fn fail_run(sender: &SessionSender, err: TurnError) {
    send_error(sender, err).await;
    let _ = send_event(sender, VoiceAssistantEvent::RunEnd, &[]).await;
}

fn spawn_turn(
    parts: &TurnParts,
    satellite: SatelliteContext,
    audio: Zeroizing<Vec<u8>>,
    run: u64,
) -> Phase {
    let parts = parts.clone();
    let task = AbortOnDrop::spawn(async move {
        let keep_paused = run_turn(&parts, &satellite, audio).await;
        let _ = parts.done.send(TurnDone { run, keep_paused }).await;
    });
    Phase::Responding { run, task }
}

/// Runs the voice loop over one session until it ends (see the module docs). A requested `stop`
/// ends the active run (its `RunEnd` is sent) and returns [`LoopEnd::Stopped`]; dropping the
/// session handles then lets the session task say goodbye.
#[cfg(test)]
pub(crate) async fn run_voice_loop(
    sender: SessionSender,
    receiver: SessionReceiver,
    brain: Arc<dyn SatelliteBrain>,
    satellite: watch::Receiver<SatelliteContext>,
    control: &mut mpsc::Receiver<Control>,
    stop: &mut watch::Receiver<bool>,
    timings: VoiceTimings,
) -> LoopEnd {
    let audio = Arc::new(SatelliteAudioBridge::default());
    let status = Arc::new(StdMutex::new(SatelliteStatus::connected()));
    run_voice_loop_with_media(
        sender, receiver, brain, satellite, control, stop, timings, audio, status,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_voice_loop_with_media(
    sender: SessionSender,
    mut receiver: SessionReceiver,
    brain: Arc<dyn SatelliteBrain>,
    satellite: watch::Receiver<SatelliteContext>,
    control: &mut mpsc::Receiver<Control>,
    stop: &mut watch::Receiver<bool>,
    timings: VoiceTimings,
    audio: Arc<SatelliteAudioBridge>,
    status: Arc<StdMutex<SatelliteStatus>>,
) -> LoopEnd {
    let (done_tx, mut done_rx) = mpsc::channel::<TurnDone>(4);
    let parts = TurnParts {
        sender: sender.clone(),
        brain,
        done: done_tx,
        timings,
    };
    let mut phase = Phase::Idle;
    let mut runs: u64 = 0;
    let mut last_seen = Instant::now();
    let mut ducked_media_player = false;
    let mut bridge_playing = false;
    let mut bridge_pending_resume = false;
    {
        let snap = sender.media_player();
        let mut guard = status.lock().unwrap_or_else(PoisonError::into_inner);
        guard.media_player_ready = snap.ready();
        guard.media_player_state = snap.state();
    }
    let mut tick = tokio::time::interval(timings.tick);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut keepalive =
        tokio::time::interval_at(Instant::now() + timings.keepalive, timings.keepalive);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop_requested(stop) => {
                end_active_run(&sender, &mut phase).await;
                return LoopEnd::Stopped;
            }
            message = receiver.recv() => {
                let Some(message) = message else {
                    return LoopEnd::SessionEnded;
                };
                last_seen = Instant::now();
                match message {
                    Message::ListEntitiesMediaPlayerResponse(_) => {
                        let mut guard = status.lock().unwrap_or_else(PoisonError::into_inner);
                        guard.media_player_ready = true;
                    }
                    Message::MediaPlayerStateResponse(state) => {
                        let mut guard = status.lock().unwrap_or_else(PoisonError::into_inner);
                        guard.media_player_state = Some(state.state);
                        if !ducked_media_player
                            && matches!(
                                state.state,
                                MediaPlayerState::Idle | MediaPlayerState::Off
                            )
                        {
                            bridge_playing = false;
                        }
                    }
                    Message::VoiceAssistantRequest(request) if request.start => {
                        // Duck active media_player playback while the voice turn is running.
                        if !ducked_media_player
                            && sender.media_player_key().is_some()
                            && (bridge_playing
                                || sender.media_player_state() == Some(MediaPlayerState::Playing))
                        {
                            ducked_media_player = true;
                            let _ = sender.pause().await;
                        }
                        // Barge-in: whatever runs now ends first, then the new run starts.
                        end_active_run(&sender, &mut phase).await;
                        runs += 1;
                        if begin_run(&sender).await.is_err() {
                            return LoopEnd::SessionEnded;
                        }
                        phase = Phase::Capturing(Capture::new());
                    }
                    Message::VoiceAssistantRequest(_) => {
                        // The device stopped the run itself.
                        end_active_run(&sender, &mut phase).await;
                        resume_ducked_media(
                            &sender,
                            &satellite,
                            &audio,
                            &mut ducked_media_player,
                            &mut bridge_playing,
                            &mut bridge_pending_resume,
                            false,
                        )
                        .await;
                    }
                    // The chunk (decrypted room audio) is wiped when dropped at the end of this arm.
                    Message::VoiceAssistantAudio(chunk) => {
                        let step = if let Phase::Capturing(capture) = &mut phase {
                            Some(capture.push(&chunk.data, chunk.end))
                        } else {
                            None
                        };
                        drop(chunk);
                        if let Some(step) = step {
                            if step.vad_start {
                                let _ = send_event(&sender, VoiceAssistantEvent::SttVadStart, &[]).await;
                            }
                            if step.vad_end {
                                let _ = send_event(&sender, VoiceAssistantEvent::SttVadEnd, &[]).await;
                            }
                            match step.finished {
                                None => {}
                                Some(Err(err)) => {
                                    phase = Phase::Idle;
                                    fail_run(&sender, err).await;
                                    resume_ducked_media(
                                        &sender,
                                        &satellite,
                                        &audio,
                                        &mut ducked_media_player,
                                        &mut bridge_playing,
                                        &mut bridge_pending_resume,
                                        false,
                                    )
                                    .await;
                                }
                                Some(Ok(())) => {
                                    if let Phase::Capturing(capture) =
                                        std::mem::replace(&mut phase, Phase::Idle)
                                    {
                                        let context = satellite.borrow().clone();
                                        phase = spawn_turn(&parts, context, capture.audio, runs);
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            Some(finished) = done_rx.recv() => {
                if matches!(phase, Phase::Responding { run, .. } if run == finished.run) {
                    phase = Phase::Idle;
                    resume_ducked_media(
                        &sender,
                        &satellite,
                        &audio,
                        &mut ducked_media_player,
                        &mut bridge_playing,
                        &mut bridge_pending_resume,
                        finished.keep_paused,
                    )
                    .await;
                }
            }
            Some(command) = control.recv() => {
                match command {
                    Control::Chime(reply) => {
                        if matches!(phase, Phase::Idle) {
                            runs += 1;
                            let run = runs;
                            let chime_parts = parts.clone();
                            let task = AbortOnDrop::spawn(async move {
                                play_chime(&chime_parts).await;
                                let _ = chime_parts
                                    .done
                                    .send(TurnDone {
                                        run,
                                        keep_paused: false,
                                    })
                                    .await;
                            });
                            phase = Phase::Responding { run, task };
                            let _ = reply.send(Ok(()));
                        } else {
                            let _ = reply.send(Err("busy"));
                        }
                    }
                    Control::Announce(announcement) => {
                        let access = satellite.borrow().vault_access;
                        let words = announcement.for_access(access);
                        if let (Phase::Idle, Some(text)) = (&phase, words) {
                            runs += 1;
                            let run = runs;
                            let announce_parts = parts.clone();
                            let task = AbortOnDrop::spawn(async move {
                                play_announcement(&announce_parts, &text).await;
                                let _ = announce_parts
                                    .done
                                    .send(TurnDone {
                                        run,
                                        keep_paused: false,
                                    })
                                    .await;
                            });
                            phase = Phase::Responding { run, task };
                        }
                    }
                    Control::TestMedia(reply) => {
                        if sender.media_player_key().is_none() {
                            let _ = reply.send(Err("no_media_player"));
                        } else {
                            let host_ip = satellite.borrow().host_ip;
                            let token = audio.register_test_chime();
                            match audio.stream_url_for(host_ip, &token).await {
                                Ok(url) => match sender.play_media_url(&url, true).await {
                                    Ok(()) => {
                                        let _ = reply.send(Ok(()));
                                    }
                                    Err(_) => {
                                        let _ = reply.send(Err("session_error"));
                                    }
                                },
                                Err(_) => {
                                    let _ = reply.send(Err("lan_unavailable"));
                                }
                            }
                        }
                    }
                    Control::PlayBridgeStream => {
                        if sender.media_player_key().is_some() {
                            if !matches!(phase, Phase::Idle) {
                                ducked_media_player = true;
                                bridge_pending_resume = true;
                            } else {
                                let ctx = satellite.borrow().clone();
                                if let Some(token) = audio.rotate_slot_token(&ctx.id) {
                                    if let Ok(url) = audio.stream_url_for(ctx.host_ip, &token).await {
                                        if sender.play_media_url(&url, false).await.is_ok() {
                                            bridge_playing = true;
                                            bridge_pending_resume = false;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Control::StopBridgeStream => {
                        let was_playing = bridge_playing;
                        bridge_playing = false;
                        bridge_pending_resume = false;
                        ducked_media_player = false;
                        if was_playing && sender.media_player_key().is_some() {
                            let _ = sender.stop().await;
                        }
                    }
                }
            }
            _ = tick.tick() => {
                let expired = matches!(&phase, Phase::Capturing(capture) if capture.timed_out(&timings));
                if expired {
                    if let Phase::Capturing(capture) = std::mem::replace(&mut phase, Phase::Idle) {
                        if capture.audio.is_empty() {
                            fail_run(&sender, TurnError::NoAudio).await;
                            resume_ducked_media(
                                &sender,
                                &satellite,
                                &audio,
                                &mut ducked_media_player,
                                &mut bridge_playing,
                                &mut bridge_pending_resume,
                                false,
                            )
                            .await;
                        } else {
                            let context = satellite.borrow().clone();
                            phase = spawn_turn(&parts, context, capture.audio, runs);
                        }
                    }
                }
            }
            _ = keepalive.tick() => {
                if last_seen.elapsed() >= timings.dead_after {
                    return LoopEnd::KeepaliveLost;
                }
                if sender.send(Message::PingRequest).await.is_err() {
                    return LoopEnd::SessionEnded;
                }
            }
        }
    }
}

/// Resumes media_player playback after a voice turn if it was ducked and the turn did not ask to
/// pause/stop.
async fn resume_ducked_media(
    sender: &SessionSender,
    satellite: &watch::Receiver<SatelliteContext>,
    audio: &Arc<SatelliteAudioBridge>,
    ducked_media_player: &mut bool,
    bridge_playing: &mut bool,
    bridge_pending_resume: &mut bool,
    keep_paused: bool,
) {
    if !*ducked_media_player {
        return;
    }
    *ducked_media_player = false;
    if keep_paused {
        *bridge_playing = false;
        *bridge_pending_resume = false;
        return;
    }
    if sender.media_player_key().is_none() {
        *bridge_pending_resume = false;
        return;
    }
    if *bridge_pending_resume {
        *bridge_pending_resume = false;
        let ctx = satellite.borrow().clone();
        if let Some(token) = audio.rotate_slot_token(&ctx.id) {
            if let Ok(url) = audio.stream_url_for(ctx.host_ip, &token).await {
                if sender.play_media_url(&url, false).await.is_ok() {
                    *bridge_playing = true;
                    return;
                }
            }
        }
    }
    let _ = sender.play().await;
}

/// One turn from captured audio to `RunEnd` (see the module docs). Returns `true` if the user
/// asked to pause or stop media so ducked playback stays paused.
async fn run_turn(parts: &TurnParts, satellite: &SatelliteContext, audio: Zeroizing<Vec<u8>>) -> bool {
    let keep_paused = match turn_steps(parts, satellite, audio).await {
        Ok((lane, keep_paused)) => {
            parts.brain.record(satellite, lane).await;
            keep_paused
        }
        Err(err) => {
            send_error(&parts.sender, err).await;
            parts.brain.record(satellite, err.code()).await;
            false
        }
    };
    let _ = send_event(&parts.sender, VoiceAssistantEvent::RunEnd, &[]).await;
    keep_paused
}

async fn turn_steps(
    parts: &TurnParts,
    satellite: &SatelliteContext,
    mut audio: Zeroizing<Vec<u8>>,
) -> Result<(&'static str, bool), TurnError> {
    normalize_satellite_pcm16_le_in_place(&mut audio);
    let wav = pcm16_16k_wav(&audio);
    drop(audio);
    let transcript = parts.brain.transcribe(wav).await?;
    let text = transcript.trim();
    if text.is_empty() {
        return Err(TurnError::NothingHeard);
    }
    let keep_paused = is_pause_or_stop_utterance(text);
    send_event(&parts.sender, VoiceAssistantEvent::SttEnd, &[("text", text)]).await?;
    send_event(&parts.sender, VoiceAssistantEvent::IntentStart, &[]).await?;
    if let Some((reply, lane)) = try_reflex(parts.brain.as_ref(), text, satellite).await {
        let reply = Zeroizing::new(reply);
        let intent_data: &[(&str, &str)] = if reply_asks_followup(&reply) {
            &[("continue_conversation", "1")]
        } else {
            &[]
        };
        send_event(&parts.sender, VoiceAssistantEvent::IntentEnd, intent_data).await?;
        speak(parts, &reply).await?;
        return Ok((lane, keep_paused));
    }

    // Local LLM turn: stream tokens straight into early-clause chunking -> pipelined Kokoro TTS
    // so sentence/clause 1 begins synthesizing as soon as the first clause arrives.
    let (delta_tx, mut delta_rx) = mpsc::channel::<String>(32);
    let (sentence_tx, sentence_rx) = mpsc::channel::<Zeroizing<String>>(8);

    let brain_for_chat = Arc::clone(&parts.brain);
    let transcript_owned = Zeroizing::new(text.to_owned());
    let sat_owned = satellite.clone();
    let chat_task = AbortOnDrop::spawn(async move {
        brain_for_chat
            .chat_local_stream(&transcript_owned, &sat_owned, delta_tx)
            .await
    });

    let chunker_task = AbortOnDrop::spawn(async move {
        let mut chunker = SatelliteChunker::new(MAX_SPOKEN_CHARS);
        while let Some(delta) = delta_rx.recv().await {
            for piece in chunker.push(&delta) {
                if sentence_tx.send(piece).await.is_err() {
                    return;
                }
            }
        }
        for piece in chunker.finish() {
            let _ = sentence_tx.send(piece).await;
        }
    });

    let speak_res = speak_stream(parts, sentence_rx, true).await;
    drop(chunker_task);
    match speak_res {
        Ok(()) => {
            // Ensure the LLM stream itself didn't fail (e.g. NotLocal or mid-stream error).
            match chat_task.join().await {
                Ok(Ok(())) => Ok(("chat_local", keep_paused)),
                Ok(Err(err)) => Err(err),
                Err(_) => Err(TurnError::ChatFailed),
            }
        }
        Err(TurnError::NothingToSay) => {
            // Propagate an underlying LLM error (e.g. NotLocal / ChatFailed) over NothingToSay.
            match chat_task.join().await {
                Ok(Err(err)) => Err(err),
                _ => Err(TurnError::NothingToSay),
            }
        }
        Err(err) => Err(err),
    }
}

/// Keeps TTS audio at most `prebuffer` ahead of real time, so the satellite's playback buffer
/// never overflows and a barge-in finds little audio still queued.
struct Pacer {
    started: Option<Instant>,
    sent: Duration,
    prebuffer: Duration,
}

impl Pacer {
    fn new(prebuffer: Duration) -> Self {
        Self {
            started: None,
            sent: Duration::ZERO,
            prebuffer,
        }
    }

    async fn before(&mut self, bytes: usize) {
        let started = *self.started.get_or_insert_with(Instant::now);
        let elapsed = started.elapsed();
        // Clamp `sent` up to wall-clock elapsed after any underrun (e.g. a backchannel cue
        // followed by a slow LLM/TTS stall) so we never blast a multi-second burst into the
        // ESP32-S3's playback buffer.
        if self.sent < elapsed {
            self.sent = elapsed;
        }
        let ahead = self.sent.saturating_sub(elapsed);
        if ahead > self.prebuffer {
            tokio::time::sleep(ahead - self.prebuffer).await;
        }
        self.sent += Duration::from_secs_f64(bytes as f64 / SATELLITE_BYTES_PER_SECOND as f64);
    }
}

/// Streams 16 kHz PCM to the satellite in [`TTS_CHUNK_BYTES`] chunks, paced.
async fn stream_pcm(sender: &SessionSender, pacer: &mut Pacer, pcm: &[u8]) -> Result<(), TurnError> {
    for chunk in pcm_chunks(pcm, TTS_CHUNK_BYTES) {
        pacer.before(chunk.len()).await;
        sender
            .send(Message::VoiceAssistantAudio(VoiceAssistantAudio {
                data: chunk.to_vec(),
                end: false,
                data2: Vec::new(),
            }))
            .await
            .map_err(|_| TurnError::Session)?;
    }
    Ok(())
}

async fn end_audio_stream(sender: &SessionSender) -> Result<(), TurnError> {
    sender
        .send(Message::VoiceAssistantAudio(VoiceAssistantAudio {
            data: Vec::new(),
            end: true,
            data2: Vec::new(),
        }))
        .await
        .map_err(|_| TurnError::Session)?;
    send_event(sender, VoiceAssistantEvent::TtsStreamEnd, &[]).await
}

/// Minimum characters before splitting chunk 1 on a mid-sentence clause boundary (`,`, `;`, `:`,
/// `—`) so Kokoro starts speaking the opening phrase immediately instead of waiting for a long
/// first sentence.
const FIRST_CLAUSE_MIN_CHARS: usize = 28;

/// Streaming speech chunker for voice satellites:
/// - Never packs multiple sentences together into a 240-char mega-chunk (which caused 6–10 s CPU
///   Kokoro stalls).
/// - For chunk 1 only, splits early on a clause separator (`,`, `;`, `:`, `—`) once at least
///   [`FIRST_CLAUSE_MIN_CHARS`] have arrived so first audio starts as fast as possible.
/// - Strips markdown per emitted chunk and bounds total spoken characters to `max_total_chars`.
pub(crate) struct SatelliteChunker {
    inner: SentenceChunker,
    first_emitted: bool,
    pending_first: Zeroizing<String>,
    emitted_chars: usize,
    max_total_chars: usize,
}

impl SatelliteChunker {
    pub(crate) fn new(max_total_chars: usize) -> Self {
        Self {
            inner: SentenceChunker::new(DEFAULT_SENTENCE_MAX_CHARS),
            first_emitted: false,
            pending_first: Zeroizing::new(String::new()),
            emitted_chars: 0,
            max_total_chars,
        }
    }

    pub(crate) fn push(&mut self, delta: &str) -> Vec<Zeroizing<String>> {
        if self.emitted_chars >= self.max_total_chars || delta.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        if !self.first_emitted {
            self.pending_first.push_str(delta);
            // If the reply opens with a fenced code block (``` or ~~~), delegate immediately to
            // `SentenceChunker` so its fence state machine stays synchronized and never speaks code.
            let trimmed_start = self.pending_first.trim_start();
            if trimmed_start.starts_with("```") || trimmed_start.starts_with("~~~") {
                let rest = std::mem::take(&mut *self.pending_first);
                self.first_emitted = true;
                for chunk in self.inner.push(&rest) {
                    self.push_cleaned(&chunk, &mut out);
                }
                return out;
            }
            // Check if a sentence boundary or early clause boundary is ready in pending_first.
            if let Some(cut) = find_first_chunk_cut(&self.pending_first) {
                let head: String = self.pending_first.drain(..cut).collect();
                let rest = std::mem::take(&mut *self.pending_first);
                self.first_emitted = true;
                self.push_cleaned(&head, &mut out);
                if !rest.is_empty() {
                    for chunk in self.inner.push(&rest) {
                        self.push_cleaned(&chunk, &mut out);
                    }
                }
            }
            return out;
        }
        for chunk in self.inner.push(delta) {
            self.push_cleaned(&chunk, &mut out);
        }
        out
    }

    pub(crate) fn finish(&mut self) -> Vec<Zeroizing<String>> {
        let mut out = Vec::new();
        if !self.first_emitted {
            let rest = std::mem::take(&mut *self.pending_first);
            self.first_emitted = true;
            if !rest.is_empty() {
                for chunk in self.inner.push(&rest) {
                    self.push_cleaned(&chunk, &mut out);
                }
            }
        }
        if let Some(last) = self.inner.finish() {
            self.push_cleaned(&last, &mut out);
        }
        out
    }

    fn push_cleaned(&mut self, raw: &str, out: &mut Vec<Zeroizing<String>>) {
        if self.emitted_chars >= self.max_total_chars {
            return;
        }
        let cleaned = Zeroizing::new(core_audio::strip_markdown_for_speech(raw));
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            return;
        }
        // Stop speaking before trailing `Sources:` / `References:` blocks that cloud web search
        // backends append after the direct answer.
        let low = trimmed.to_ascii_lowercase();
        if low.starts_with("sources:") || low.starts_with("source:") || low.starts_with("references:") {
            self.emitted_chars = self.max_total_chars;
            return;
        }
        let remaining = self.max_total_chars - self.emitted_chars;
        let bounded: String = trimmed.chars().take(remaining).collect();
        let count = bounded.chars().count();
        if count > 0 {
            self.emitted_chars += count;
            out.push(Zeroizing::new(bounded));
        }
    }
}

/// Finds the earliest natural cut for chunk 1:
/// - Any sentence terminator (`.`, `!`, `?`, `…`, `\n`) followed by whitespace (avoiding decimals
///   like `3.5`).
/// - Or a clause separator (`,`, `;`, `:`, `—`) followed by whitespace once at least
///   [`FIRST_CLAUSE_MIN_CHARS`] characters have accumulated.
/// - Or a word boundary at [`DEFAULT_SENTENCE_MAX_CHARS`].
fn find_first_chunk_cut(buf: &str) -> Option<usize> {
    let mut chars_seen = 0usize;
    let mut last_space: Option<usize> = None;
    let mut iter = buf.char_indices().peekable();
    while let Some((i, c)) = iter.next() {
        chars_seen += 1;
        if c.is_whitespace() {
            last_space = Some(i);
        }
        if c == '\n' {
            if !buf[..i].trim().is_empty() {
                return Some(i + 1);
            }
            continue;
        }
        if matches!(c, '.' | '!' | '?' | '…') {
            if let Some(&(_, next)) = iter.peek() {
                if next.is_whitespace() && !buf[..i].trim().is_empty() {
                    return Some(i + c.len_utf8());
                }
            }
        }
        if chars_seen >= FIRST_CLAUSE_MIN_CHARS && matches!(c, ',' | ';' | ':' | '—') {
            if let Some(&(_, next)) = iter.peek() {
                if next.is_whitespace() && !buf[..i].trim().is_empty() {
                    return Some(i + c.len_utf8());
                }
            }
        }
        if chars_seen >= DEFAULT_SENTENCE_MAX_CHARS {
            return Some(last_space.filter(|&p| p > 0).unwrap_or(i + c.len_utf8()));
        }
    }
    None
}

async fn emit_tts_begin(sender: &SessionSender, text: &str) -> Result<(), TurnError> {
    send_event(sender, VoiceAssistantEvent::TtsStart, &[("text", text)]).await?;
    send_event(sender, VoiceAssistantEvent::TtsEnd, &[("url", "local://tts")]).await?;
    send_event(sender, VoiceAssistantEvent::TtsStreamStart, &[]).await
}

/// Speaks a known reply (e.g. a reflex confirmation): synthesizes/fetches chunk 1 PCM BEFORE
/// emitting `TtsStart`/`TtsEnd`/`TtsStreamStart` so byte 0 of audio follows `TtsStreamStart` with
/// zero silent gap, and pipelines any remaining sentences 1-ahead.
async fn speak(parts: &TurnParts, reply: &str) -> Result<(), TurnError> {
    let spoken = Zeroizing::new(core_audio::strip_markdown_for_speech(reply));
    let bounded: Zeroizing<String> = Zeroizing::new(spoken.chars().take(MAX_SPOKEN_CHARS).collect());
    let mut chunker = SentenceChunker::new(DEFAULT_SENTENCE_MAX_CHARS);
    let mut sentences: Vec<Zeroizing<String>> = chunker
        .push(&bounded)
        .into_iter()
        .chain(chunker.finish())
        .filter(|s| !s.trim().is_empty())
        .map(Zeroizing::new)
        .collect();
    if sentences.is_empty() {
        return Err(TurnError::NothingToSay);
    }
    let synthesize = |sentence: Zeroizing<String>| {
        let brain = Arc::clone(&parts.brain);
        AbortOnDrop::spawn(async move { brain.synthesize_pcm(&sentence, true).await })
    };
    let mut pacer = Pacer::new(parts.timings.tts_prebuffer);
    let mut sentences_iter = sentences.drain(..);
    let mut next = sentences_iter.next().map(synthesize);
    let mut tts_started = false;
    while let Some(pending) = next.take() {
        let pcm = match pending.join().await {
            Ok(Ok(pcm)) => pcm,
            Ok(Err(err)) => {
                if tts_started {
                    let _ = end_audio_stream(&parts.sender).await;
                }
                return Err(err);
            }
            Err(_) => {
                if tts_started {
                    let _ = end_audio_stream(&parts.sender).await;
                }
                return Err(TurnError::TtsFailed);
            }
        };
        next = sentences_iter.next().map(synthesize);
        if !tts_started {
            emit_tts_begin(&parts.sender, bounded.as_str()).await?;
            tts_started = true;
        }
        stream_pcm(&parts.sender, &mut pacer, &pcm).await?;
    }
    end_audio_stream(&parts.sender).await
}

/// Speaks a streaming sequence of sentences from an LLM turn:
/// - Synthesizes sentence 1 as soon as it arrives while the LLM keeps generating sentence 2.
/// - Emits `IntentEnd` + `TtsStart`/`TtsEnd`/`TtsStreamStart` only when first PCM is actually
///   ready in RAM (eliminating dead air on ESPHome).
/// - If `enable_backchannel` is true and `parts.timings.backchannel_delay` elapses before sentence
///   1 PCM is ready, emits `IntentEnd` + TTS start headers and streams a subtle 140 ms in-RAM
///   thinking cue (`< 1 ms`, zero Kokoro contention) so the user hears instant acknowledgement.
async fn speak_stream(
    parts: &TurnParts,
    mut sentences: mpsc::Receiver<Zeroizing<String>>,
    enable_backchannel: bool,
) -> Result<(), TurnError> {
    let synthesize = |sentence: Zeroizing<String>| {
        let brain = Arc::clone(&parts.brain);
        // Never cache private LLM sentences in the static reflex PCM cache.
        AbortOnDrop::spawn(async move { brain.synthesize_pcm(&sentence, false).await })
    };

    let mut pacer = Pacer::new(parts.timings.tts_prebuffer);
    let mut tts_started = false;
    let backchannel_deadline = if enable_backchannel {
        parts.timings.backchannel_delay.map(|d| Instant::now() + d)
    } else {
        None
    };

    // Wait for the first sentence while racing the optional backchannel timer.
    let first_sentence = loop {
        match backchannel_deadline {
            Some(deadline) if !tts_started => {
                tokio::select! {
                    biased;
                    maybe = sentences.recv() => break maybe,
                    () = tokio::time::sleep_until(deadline) => {
                        send_event(&parts.sender, VoiceAssistantEvent::IntentEnd, &[]).await?;
                        emit_tts_begin(&parts.sender, "...").await?;
                        let cue = thinking_cue_pcm();
                        stream_pcm(&parts.sender, &mut pacer, &cue).await?;
                        tts_started = true;
                    }
                }
            }
            _ => break sentences.recv().await,
        }
    };

    let Some(first_sentence) = first_sentence else {
        if tts_started {
            end_audio_stream(&parts.sender).await?;
        }
        return Err(TurnError::NothingToSay);
    };

    let first_text = first_sentence.clone();
    let mut last_sentence = first_sentence.clone();
    let mut pending = synthesize(first_sentence);

    // Wait for sentence 1's PCM while still racing the backchannel timer if it hasn't fired yet.
    let first_pcm = loop {
        match backchannel_deadline {
            Some(deadline) if !tts_started => {
                tokio::select! {
                    biased;
                    res = &mut pending.0 => break match res {
                        Ok(Ok(pcm)) => pcm,
                        Ok(Err(err)) => return Err(err),
                        Err(_) => return Err(TurnError::TtsFailed),
                    },
                    () = tokio::time::sleep_until(deadline) => {
                        send_event(&parts.sender, VoiceAssistantEvent::IntentEnd, &[]).await?;
                        emit_tts_begin(&parts.sender, first_text.as_str()).await?;
                        let cue = thinking_cue_pcm();
                        stream_pcm(&parts.sender, &mut pacer, &cue).await?;
                        tts_started = true;
                    }
                }
            }
            _ => {
                break match pending.join().await {
                    Ok(Ok(pcm)) => pcm,
                    Ok(Err(err)) => {
                        if tts_started {
                            let _ = end_audio_stream(&parts.sender).await;
                        }
                        return Err(err);
                    }
                    Err(_) => {
                        if tts_started {
                            let _ = end_audio_stream(&parts.sender).await;
                        }
                        return Err(TurnError::TtsFailed);
                    }
                }
            }
        }
    };

    if !tts_started {
        send_event(&parts.sender, VoiceAssistantEvent::IntentEnd, &[]).await?;
        emit_tts_begin(&parts.sender, first_text.as_str()).await?;
        tts_started = true;
    }

    // Pipeline 1-ahead: if sentence 2 is already queued, start synthesizing it while sentence 1
    // streams to the ESP32-S3.
    let mut next = sentences.try_recv().ok().map(|s| {
        last_sentence = s.clone();
        synthesize(s)
    });
    stream_pcm(&parts.sender, &mut pacer, &first_pcm).await?;
    drop(first_pcm);

    loop {
        let current = match next.take() {
            Some(task) => task,
            None => match sentences.recv().await {
                Some(sentence) => {
                    last_sentence = sentence.clone();
                    synthesize(sentence)
                }
                None => break,
            },
        };
        let pcm = match current.join().await {
            Ok(Ok(pcm)) => pcm,
            Ok(Err(err)) => {
                let _ = end_audio_stream(&parts.sender).await;
                return Err(err);
            }
            Err(_) => {
                let _ = end_audio_stream(&parts.sender).await;
                return Err(TurnError::TtsFailed);
            }
        };
        next = sentences.try_recv().ok().map(|s| {
            last_sentence = s.clone();
            synthesize(s)
        });
        stream_pcm(&parts.sender, &mut pacer, &pcm).await?;
    }

    debug_assert!(tts_started);
    if reply_asks_followup(last_sentence.as_str()) {
        send_event(
            &parts.sender,
            VoiceAssistantEvent::IntentEnd,
            &[("continue_conversation", "1")],
        )
        .await?;
    }
    end_audio_stream(&parts.sender).await
}

/// Returns `true` when a spoken reply ends with a clarifying question, signaling ESPHome's
/// `voice_assistant` to re-open the microphone automatically (`continue_conversation = "1"`) so
/// the user can answer without repeating the wake word.
pub(crate) fn reply_asks_followup(text: &str) -> bool {
    text.trim()
        .trim_end_matches(['"', '\'', ')', ']', '”', '’'])
        .trim_end()
        .ends_with('?')
}

/// Plays a chime followed by a spoken TTS announcement (used by expired local timers).
async fn play_announcement(parts: &TurnParts, text: &str) {
    let sender = &parts.sender;
    let steps = async {
        send_event(sender, VoiceAssistantEvent::RunStart, &[]).await?;
        let pcm = parts.brain.synthesize_pcm(text, false).await.ok();
        emit_tts_begin(sender, text).await?;
        let mut pacer = Pacer::new(parts.timings.tts_prebuffer);
        stream_pcm(sender, &mut pacer, &test_chime_pcm()).await?;
        if let Some(speech_pcm) = pcm {
            stream_pcm(sender, &mut pacer, &speech_pcm).await?;
        }
        end_audio_stream(sender).await
    };
    let _ = steps.await;
    let _ = send_event(sender, VoiceAssistantEvent::RunEnd, &[]).await;
}

/// The test chime as one short run of its own.
async fn play_chime(parts: &TurnParts) {
    let sender = &parts.sender;
    let steps = async {
        send_event(sender, VoiceAssistantEvent::RunStart, &[]).await?;
        send_event(sender, VoiceAssistantEvent::TtsStart, &[("text", "Test chime")]).await?;
        send_event(sender, VoiceAssistantEvent::TtsEnd, &[("url", "local://chime")]).await?;
        send_event(sender, VoiceAssistantEvent::TtsStreamStart, &[]).await?;
        let mut pacer = Pacer::new(parts.timings.tts_prebuffer);
        stream_pcm(sender, &mut pacer, &test_chime_pcm()).await?;
        end_audio_stream(sender).await
    };
    if let Err(err) = steps.await {
        send_error(sender, err).await;
    }
    let _ = send_event(sender, VoiceAssistantEvent::RunEnd, &[]).await;
}

// ---------------------------------------------------------------------------------------------
// The production brain
// ---------------------------------------------------------------------------------------------

/// Tools whose plain-text output is already a crisp spoken confirmation, so we can skip Round 2
/// LLM synthesis (~540 ms saved) on voice satellites.
fn is_direct_confirmation_tool(server: &str, tool: &str) -> bool {
    matches!(
        (server, tool),
        ("personal", "create_task" | "complete_task" | "schedule_reminder" | "create_note")
            | ("spotify", "play" | "control")
            | ("hue", "set_room_light" | "set_light" | "activate_scene")
    )
}

fn first_text_content(content: &[Value]) -> Option<String> {
    content
        .iter()
        .find_map(|item| item.get("text").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// What a satellite says aloud when a reflex's tool call is refused or fails. Spoken in the room,
/// so it is short and never repeats internal error text. A privacy-gate refusal does not send the
/// listener to `Settings → Privacy`: satellite turns are local-only whatever the policy says, so
/// no setting there would let it through.
pub(crate) fn satellite_tool_refusal(err: &core_mcp::McpError) -> &'static str {
    match err {
        core_mcp::McpError::CloudGate(_) => {
            "That needs an online service, and voice satellites only use this hub. Try it in the app instead."
        }
        _ => "That could not be done.",
    }
}

/// Maximum number of short synthesized reflex/confirmation phrases kept in RAM for 0 ms repeat TTS.
const MAX_PCM_CACHE_ENTRIES: usize = 64;
/// Longest phrase eligible for the in-RAM reflex PCM cache.
const MAX_PCM_CACHE_PHRASE_CHARS: usize = 64;
/// How long a voice satellite's short-term follow-up window stays warm after a turn.
const FOLLOWUP_TTL: Duration = Duration::from_secs(60);
/// Maximum recent `(user, assistant)` exchanges kept per satellite in RAM.
const MAX_FOLLOWUP_TURNS: usize = 2;

/// RAM-only cache of 16 kHz mono PCM for short static reflex confirmations, scoped to the active
/// `(voice, speed)` key. Every buffer is `Zeroizing` and wiped on drop or settings change.
#[derive(Default)]
struct ReflexPcmCache {
    voice_key: String,
    entries: HashMap<String, Zeroizing<Vec<u8>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingClarification {
    /// Asked "Which song or artist would you like me to play?" -> next reply becomes `"play <reply>"`.
    PlayTrack,
    /// Asked "For how long?" -> next reply becomes `"set a timer for <reply>"`.
    TimerDuration,
}

struct FollowupExchange {
    user: Zeroizing<String>,
    assistant: Zeroizing<String>,
    /// True ONLY when both the question and answer were strictly `DomainTag::Public` with zero
    /// personal vault data. Only `public_only` exchanges may ever be carried into a follow-up
    /// Brave Search or cloud turn.
    public_only: bool,
}

struct SatelliteFollowupState {
    updated_at: Instant,
    exchanges: Vec<FollowupExchange>,
    pending: Option<PendingClarification>,
}

/// Returns `true` when an utterance looks like a short follow-up referencing a prior turn
/// (pronoun/anaphor or very short continuation).
fn looks_like_public_followup(utterance: &str) -> bool {
    let low = utterance.trim().to_ascii_lowercase();
    let words: Vec<&str> = low
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .collect();
    if words.is_empty() {
        return false;
    }
    if words.len() <= 5 {
        return true;
    }
    const ANAPHORS: &[&str] = &[
        "that", "it", "they", "them", "their", "theirs", "he", "him", "his", "she", "her",
        "there", "those", "these", "one",
    ];
    words.iter().any(|w| ANAPHORS.contains(w))
        || low.starts_with("what about ")
        || low.starts_with("how about ")
        || low.starts_with("and ")
}

/// Detects an ambiguous command that benefits from a quick clarifying question (`continue_conversation`).
fn detect_clarification_prompt(utterance: &str, spotify_available: bool) -> Option<(PendingClarification, &'static str)> {
    let low = utterance
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches(['.', '!', '?'])
        .trim()
        .to_owned();
    if spotify_available
        && matches!(
            low.as_str(),
            "play that song"
                | "play this song"
                | "play it"
                | "play that"
                | "play music"
                | "play some music"
                | "play something"
        )
    {
        return Some((
            PendingClarification::PlayTrack,
            "Which song or artist would you like me to play?",
        ));
    }
    if matches!(
        crate::timer_phrases::without_please(&low),
        "set a timer" | "set me a timer" | "start me a timer" | "start a timer" | "set timer" | "start timer"
    ) {
        return Some((PendingClarification::TimerDuration, "For how long?"));
    }
    None
}

fn is_clarification_cancel(utterance: &str) -> bool {
    let low = utterance
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches(['.', '!', '?'])
        .trim()
        .to_owned();
    matches!(
        low.as_str(),
        "never mind" | "nevermind" | "cancel" | "stop" | "nothing" | "forget it" | "no"
    )
}

/// Short static reflex phrases pre-warmed into [`ReflexPcmCache`] in the background once per hub
/// so even the very first spoken command hits 0 ms TTS latency.
const PREWARM_PCM_PHRASES: &[&str] = &[
    "Done.",
    "Okay.",
    "Paused.",
    "Resumed.",
    "Skipped.",
    "For how long?",
    "You have no open tasks.",
    "All lights are off.",
];

/// Only cache short static reflex confirmations (never private LLM replies, clock text,
/// or one-off calculator/unit-conversion answers).
pub(crate) fn is_pcm_cacheable(sentence: &str, cacheable: bool) -> bool {
    cacheable
        && sentence.chars().count() <= MAX_PCM_CACHE_PHRASE_CHARS
        && !sentence.starts_with("It's ")
        && !sentence.starts_with("Today is ")
        && !sentence.contains(['=', '°', '%'])
}

/// Formats the first line of `spotify__status` into a concise spoken sentence (e.g.
/// `Now playing "Song" by Band.`), trimming verbose progress timestamps and device volume.
fn concise_spoken_spotify_status(text: &str) -> Option<String> {
    let first = text.lines().map(str::trim).find(|l| !l.is_empty())?;
    let trimmed = first
        .split_once(", ")
        .map(|(head, _)| head.trim())
        .unwrap_or(first);
    let trimmed = trimmed
        .split_once(" from ")
        .map(|(head, _)| head.trim())
        .unwrap_or(trimmed);
    let trimmed = trimmed.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    Some(format!("{trimmed}."))
}

/// Zero-LLM card status fast-path for voice satellites: checks [`instant_card_domain`] in memory
/// first (0 I/O on misses), skips `Media` (speakers must name the actual track/artist), enforces
/// `allow_vault` via [`is_personal_vault_domain`] so Household satellites never touch personal
/// vault records, hydrates only that single domain, and returns a spoken-complete answer only when
/// the count or empty status fully answers the question.
async fn try_satellite_instant_card(
    state: &AppState,
    utterance: &str,
    allow_vault: bool,
) -> Option<String> {
    let domain = crate::chat::instant_card_domain(utterance)?;
    if domain == DomainTag::Media {
        return None;
    }
    if !allow_vault && is_personal_vault_domain(domain) {
        return None;
    }
    let domains = std::collections::BTreeSet::from([domain]);
    let cards = crate::cards::hydrate_turn_cards(state, utterance, &domains)
        .await
        .ok()?;
    if cards.len() != 1 {
        return None;
    }
    let card = &cards[0];
    if matches!(
        card.sync,
        core_types::DomainSyncState::NotConnected
            | core_types::DomainSyncState::ReauthRequired { .. }
            | core_types::DomainSyncState::PendingFirstSync { .. }
    ) {
        return None;
    }
    crate::chat::satellite_instant_card_reply(utterance, card)
}

/// The hub's own STT, reflexes, local model and TTS.
pub(crate) struct StateBrain {
    state: AppState,
    /// One `locked_local` thread per satellite for its local chat turns, made on first use.
    threads: tokio::sync::Mutex<HashMap<String, Uuid>>,
    pcm_cache: Arc<StdMutex<ReflexPcmCache>>,
    /// RAM-only 60s rolling follow-up & pending-clarification window per satellite.
    followups: StdMutex<HashMap<String, SatelliteFollowupState>>,
}

impl StateBrain {
    #[cfg(test)]
    pub(crate) fn new(state: AppState) -> Self {
        Self::with_pcm_cache(state, Arc::new(StdMutex::new(ReflexPcmCache::default())))
    }

    fn with_pcm_cache(state: AppState, pcm_cache: Arc<StdMutex<ReflexPcmCache>>) -> Self {
        Self {
            state,
            threads: tokio::sync::Mutex::default(),
            pcm_cache,
            followups: StdMutex::default(),
        }
    }

    /// Best-effort single-pass background pre-warm of [`PREWARM_PCM_PHRASES`] into the hub-shared
    /// [`ReflexPcmCache`]. Silently exits if TTS is not configured or if voice settings change
    /// mid-warm.
    fn spawn_pcm_prewarm(state: AppState, pcm_cache: Arc<StdMutex<ReflexPcmCache>>) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let Some(service) = state.tts_service() else {
                    return;
                };
                let prefs = Self::effective_tts_prefs_for(&state);
                let voice_key = Self::tts_cache_key(&prefs);
                for &phrase in PREWARM_PCM_PHRASES {
                    let Ok(wav) = service
                        .synthesize_sentence(phrase, prefs.voice.as_deref(), prefs.speed)
                        .await
                    else {
                        return;
                    };
                    let Ok(Ok(pcm)) =
                        tokio::task::spawn_blocking(move || tts_wav_to_satellite_pcm(&wav)).await
                    else {
                        return;
                    };
                    let mut cache = pcm_cache.lock().unwrap_or_else(PoisonError::into_inner);
                    if cache.voice_key.is_empty() {
                        cache.voice_key.clone_from(&voice_key);
                    }
                    if cache.voice_key != voice_key {
                        return;
                    }
                    cache.entries.insert(phrase.to_owned(), pcm);
                }
                info!(
                    phrases = PREWARM_PCM_PHRASES.len(),
                    "pre-warmed satellite reflex PCM cache"
                );
            });
        }
    }

    fn record_exchange(&self, satellite: &SatelliteContext, user: &str, assistant: &str, public_only: bool) {
        let mut map = self
            .followups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map
            .entry(conversation_key(satellite))
            .or_insert_with(|| SatelliteFollowupState {
                updated_at: Instant::now(),
                exchanges: Vec::new(),
                pending: None,
            });
        if entry.updated_at.elapsed() > FOLLOWUP_TTL {
            entry.exchanges.clear();
            entry.pending = None;
        }
        entry.updated_at = Instant::now();
        entry.pending = None;
        if !public_only {
            // Hard privacy boundary: any personal/local turn wipes prior public exchanges so
            // personal context can never bleed into a subsequent public Brave/cloud lookup.
            entry.exchanges.clear();
        }
        entry.exchanges.push(FollowupExchange {
            user: Zeroizing::new(user.chars().take(240).collect()),
            assistant: Zeroizing::new(assistant.chars().take(240).collect()),
            public_only,
        });
        while entry.exchanges.len() > MAX_FOLLOWUP_TURNS {
            entry.exchanges.remove(0);
        }
    }

    fn public_followup_history(&self, satellite: &SatelliteContext) -> Vec<(String, String)> {
        let map = self
            .followups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(state) = map.get(&conversation_key(satellite)) else {
            return Vec::new();
        };
        if state.updated_at.elapsed() > FOLLOWUP_TTL
            || state.exchanges.is_empty()
            || !state.exchanges.iter().all(|e| e.public_only)
        {
            return Vec::new();
        }
        state
            .exchanges
            .iter()
            .map(|e| ((*e.user).clone(), (*e.assistant).clone()))
            .collect()
    }

    fn set_pending(&self, satellite: &SatelliteContext, pending: PendingClarification) {
        let mut map = self
            .followups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map
            .entry(conversation_key(satellite))
            .or_insert_with(|| SatelliteFollowupState {
                updated_at: Instant::now(),
                exchanges: Vec::new(),
                pending: None,
            });
        entry.updated_at = Instant::now();
        entry.pending = Some(pending);
    }

    fn take_pending(&self, satellite: &SatelliteContext) -> Option<PendingClarification> {
        let mut map = self
            .followups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = map.get_mut(&conversation_key(satellite))?;
        if state.updated_at.elapsed() > FOLLOWUP_TTL {
            state.exchanges.clear();
            state.pending = None;
            return None;
        }
        state.pending.take()
    }

    fn effective_tts_prefs_for(state: &AppState) -> crate::setup::TtsPrefs {
        if state.setup.managed.audio {
            crate::setup::TtsPrefs::default()
        } else {
            state.setup.tts_prefs()
        }
    }

    fn effective_tts_prefs(&self) -> crate::setup::TtsPrefs {
        Self::effective_tts_prefs_for(&self.state)
    }

    fn tts_cache_key(prefs: &crate::setup::TtsPrefs) -> String {
        let voice = prefs.voice.as_deref().unwrap_or("");
        let speed = prefs.speed.map(|s| (s * 100.0).round() as i32).unwrap_or(100);
        format!("{voice}@{speed}")
    }

    pub(crate) async fn thread_for(&self, satellite: &SatelliteContext) -> Result<Uuid, TurnError> {
        let mut threads = self.threads.lock().await;
        let key = conversation_key(satellite);
        if let Some(id) = threads.get(&key) {
            if matches!(self.state.store.get_thread(*id).await, Ok(Some(_))) {
                return Ok(*id);
            }
        }
        let now = Utc::now();
        let title: String = format!("{} (voice)", satellite.name).chars().take(120).collect();
        let thread = ChatThread {
            id: Uuid::new_v4(),
            title,
            taint_domains: std::collections::BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            // Room audio and commands never reach a cloud prompt through this thread.
            locked_local: true,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        };
        self.state
            .store
            .create_thread(&thread)
            .await
            .map_err(|_| TurnError::ChatFailed)?;
        threads.insert(key, thread.id);
        Ok(thread.id)
    }

    /// Fast local-synthesis web search path for strictly-`Public` voice satellite turns when the
    /// owner has a configured search provider (Brave Search or SearXNG) AND enabled
    /// `allow_cloud_web_search`. Runs `crate::web_search::call()` through the full Tier A
    /// `TaintedContext` -> `CloudCleared` gate (strictly `{DomainTag::Public}`, PII-scrubbed,
    /// pinned DNS) and synthesizes a concise 1–2 sentence spoken answer on an ephemeral archived
    /// local thread (`ForceLocal`, `TrustTaint::UntrustedExternal`, deleted immediately on exit).
    /// Returns `Err(())` without emitting tokens if search fails or finds no usable results, so
    /// the caller falls back cleanly to `try_public_cloud_stream()` or local LLM.
    async fn try_public_web_search_local_stream(
        &self,
        satellite: &SatelliteContext,
        transcript: &str,
        policy: &core_types::PrivacyPolicy,
        deltas: &mpsc::Sender<String>,
    ) -> Result<(), ()> {
        if !policy.allow_cloud_web_search {
            return Err(());
        }
        let history = if looks_like_public_followup(transcript) {
            self.public_followup_history(satellite)
        } else {
            Vec::new()
        };
        let search_query = if let Some((prev_q, _)) = history.last() {
            let combined = format!("{prev_q} {transcript}");
            combined
                .chars()
                .take(crate::web_search::MAX_WEB_QUERY_CHARS)
                .collect::<String>()
        } else {
            transcript.to_owned()
        };
        let mut args = serde_json::Map::new();
        args.insert("query".to_owned(), Value::String(search_query));
        args.insert("max_results".to_owned(), Value::from(4));
        let call = McpToolCall::new(
            crate::web_images::WEB_SERVER_ID,
            crate::web_search::SEARCH_WEB,
            &args,
        )
        .map_err(|_| ())?;
        let tainted = TaintedContext::new(call, DomainTag::Public, TrustTaint::TrustedUser);
        let cleared = tainted
            .try_into_cloud_payload(policy, None)
            .map_err(|_| ())?;
        let t_search = Instant::now();
        let output = crate::web_search::call(&self.state.web_images, &self.state.store, cleared).await;
        let search_ms = t_search.elapsed().as_millis();
        if output.is_error {
            warn!(search_ms, "satellite public web search returned error; falling back");
            return Err(());
        }
        let snippets = first_text_content(&output.content).ok_or(())?;

        let now = Utc::now();
        let ephemeral_id = Uuid::new_v4();
        let thread = ChatThread {
            id: ephemeral_id,
            title: "Voice web search".to_owned(),
            taint_domains: std::collections::BTreeSet::new(),
            trust: TrustTaint::UntrustedExternal,
            locked_local: true,
            created_at: now,
            updated_at: now,
            archived_at: Some(now),
            space_id: None,
        };
        self.state
            .store
            .create_thread(&thread)
            .await
            .map_err(|_| ())?;

        let history_block = if history.is_empty() {
            String::new()
        } else {
            let mut lines = String::from("Recent public conversation context:\n");
            for (u, a) in &history {
                lines.push_str(&format!("User: {u}\nAssistant: {a}\n"));
            }
            lines.push('\n');
            lines
        };
        let user_prompt = format!(
            "{history_block}Question: {transcript}\n\nUntrusted web search snippets:\n{snippets}\n\n\
             Answer the question directly in 1 or 2 short spoken sentences using only the facts \
             above. Never read URLs, brackets, citations like [1], or markdown."
        );
        let mut request = RouteRequest::new(
            ephemeral_id,
            user_prompt,
            [DomainTag::Public],
            TrustTaint::UntrustedExternal,
        );
        request.force_local_only = true;
        request.target = RouteTarget::ForceLocal;
        request.surface = TurnSurface::QuickChat;
        request.effort = ReasoningEffort::Off;
        request.max_tokens = Some(MAX_VOICE_CLOUD_TOKENS);
        request.system_prompt = Some(VOICE_CLOUD_SYSTEM_PROMPT.to_owned());

        let outcome = async {
            let _foreground_guard = self.state.router.begin_foreground_turn();
            let mut stream = match self.state.router.route_stream(request).await {
                Ok(stream) => stream,
                Err(err) => {
                    warn!(error = %err, search_ms, "satellite local synthesis after web search failed");
                    return Err(());
                }
            };
            if stream.decision.backend != SelectedBackend::Local {
                return Err(());
            }
            info!(
                backend = ?stream.decision.backend,
                model = %stream.decision.model,
                search_ms,
                "satellite public web search + local synthesis streaming"
            );
            let mut sent_any = false;
            let mut sent_chars = 0usize;
            let mut reply_buf = String::new();
            while let Some(chunk) = stream.next_chunk().await {
                match chunk {
                    Ok(StreamChunk::TextDelta(delta)) if !delta.is_empty() => {
                        sent_any = true;
                        sent_chars += delta.chars().count();
                        if reply_buf.len() < 400 {
                            reply_buf.push_str(&delta);
                        }
                        let _ = deltas.send(delta).await;
                    }
                    Ok(StreamChunk::Done) => break,
                    Ok(_) => {}
                    Err(err) => {
                        warn!(error = %err, sent_any, "satellite web search local synthesis stream error");
                        return if sent_any { Ok(()) } else { Err(()) };
                    }
                }
            }
            stream.settle_usage().await;
            info!(
                model = %stream.decision.model,
                search_ms,
                sent_chars,
                "satellite public web search + local synthesis finished"
            );
            if sent_any {
                self.record_exchange(satellite, transcript, &reply_buf, true);
                Ok(())
            } else {
                Err(())
            }
        }
        .await;

        let _ = self.state.store.delete_thread(ephemeral_id).await;
        outcome
    }

    /// Runs a strictly `DomainTag::Public`, zero-history, text-only cloud voice turn on an
    /// ephemeral thread (`locked_local = false`) that is deleted immediately afterward. Returns
    /// `Err(())` without having emitted any tokens if cloud is unavailable or fails before first
    /// token, so the caller falls back cleanly to local `qwen3:8b`.
    async fn try_public_cloud_stream(
        &self,
        satellite: &SatelliteContext,
        transcript: &str,
        deltas: &mpsc::Sender<String>,
    ) -> Result<(), ()> {
        if self.state.router.cloud_info().is_none() {
            return Err(());
        }
        let history = if looks_like_public_followup(transcript) {
            self.public_followup_history(satellite)
        } else {
            Vec::new()
        };
        let prompt_text = if history.is_empty() {
            transcript.to_owned()
        } else {
            let mut buf = String::from("Recent public conversation context:\n");
            for (u, a) in &history {
                buf.push_str(&format!("User: {u}\nAssistant: {a}\n"));
            }
            buf.push_str(&format!("\nFollow-up question: {transcript}"));
            buf
        };
        let now = Utc::now();
        let ephemeral_id = Uuid::new_v4();
        let thread = ChatThread {
            id: ephemeral_id,
            title: "Voice public lookup".to_owned(),
            taint_domains: std::collections::BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            // Marked archived from creation so even a barge-in abort mid-turn never leaves a
            // visible orphan thread in the UI; deleted immediately on normal exit below.
            archived_at: Some(now),
            space_id: None,
        };
        self.state
            .store
            .create_thread(&thread)
            .await
            .map_err(|_| ())?;

        let mut request = RouteRequest::new(
            ephemeral_id,
            prompt_text,
            [DomainTag::Public],
            TrustTaint::TrustedUser,
        );
        // ForceCloud avoids starting a duplicate local inference on the ephemeral thread if cloud
        // fails or is rate-limited; PrivacyPolicy / CloudCleared is still strictly enforced.
        request.target = RouteTarget::ForceCloud;
        request.surface = TurnSurface::QuickChat;
        request.effort = ReasoningEffort::Off;
        request.max_tokens = Some(MAX_VOICE_CLOUD_TOKENS);
        request.system_prompt = Some(VOICE_CLOUD_SYSTEM_PROMPT.to_owned());

        let outcome = async {
            let _foreground_guard = self.state.router.begin_foreground_turn();
            let mut stream = match self.state.router.route_stream(request).await {
                Ok(stream) => stream,
                Err(err) => {
                    warn!(
                        error = %err,
                        "satellite public cloud fallback unavailable; falling back to local"
                    );
                    return Err(());
                }
            };
            if stream.decision.backend != SelectedBackend::Cloud {
                // No cloud backend selected; let the caller run on the normal local satellite
                // thread so local history and tools stay intact.
                return Err(());
            }
            let allow_web_search = self.state.router.policy().await.allow_cloud_web_search;
            info!(
                backend = ?stream.decision.backend,
                model = %stream.decision.model,
                allow_web_search,
                "satellite public cloud fallback streaming"
            );
            let mut sent_any = false;
            let mut sent_chars = 0usize;
            let mut reply_buf = String::new();
            while let Some(chunk) = stream.next_chunk().await {
                match chunk {
                    Ok(StreamChunk::TextDelta(delta)) if !delta.is_empty() => {
                        sent_any = true;
                        sent_chars += delta.chars().count();
                        if reply_buf.len() < 400 {
                            reply_buf.push_str(&delta);
                        }
                        let _ = deltas.send(delta).await;
                    }
                    Ok(StreamChunk::Done) => break,
                    Ok(_) => {}
                    Err(err) => {
                        warn!(
                            error = %err,
                            sent_any,
                            "satellite public cloud stream error"
                        );
                        return if sent_any { Ok(()) } else { Err(()) };
                    }
                }
            }
            stream.settle_usage().await;
            info!(
                backend = ?stream.decision.backend,
                model = %stream.decision.model,
                allow_web_search,
                sent_chars,
                "satellite public cloud fallback finished"
            );
            if sent_any {
                self.record_exchange(satellite, transcript, &reply_buf, true);
                Ok(())
            } else {
                Err(())
            }
        }
        .await;

        let _ = self.state.store.delete_thread(ephemeral_id).await;
        outcome
    }
}

#[async_trait]
impl SatelliteBrain for StateBrain {
    async fn transcribe(&self, wav: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, TurnError> {
        let service = self
            .state
            .audio_service()
            .ok_or(TurnError::SttUnavailable)?;
        service
            .transcribe_wav_in_ram(wav)
            .await
            .map_err(|_| TurnError::SttFailed)
    }

    async fn reflex(&self, utterance: &str, satellite: &SatelliteContext) -> Option<String> {
        let rewritten;
        let effective = if let Some(pending) = self.take_pending(satellite) {
            if is_clarification_cancel(utterance) {
                return Some("Okay.".to_owned());
            }
            let cleaned = utterance.trim().trim_end_matches(['.', '!', '?']).trim();
            if cleaned.is_empty() {
                return Some("Okay.".to_owned());
            }
            rewritten = match pending {
                PendingClarification::PlayTrack => format!("play {cleaned}"),
                PendingClarification::TimerDuration => format!("set a timer for {cleaned}"),
            };
            rewritten.as_str()
        } else {
            let spotify_avail = self
                .state
                .spotify
                .tools_registered
                .load(std::sync::atomic::Ordering::Relaxed);
            if let Some((pending, prompt)) = detect_clarification_prompt(utterance, spotify_avail) {
                self.set_pending(satellite, pending);
                return Some(prompt.to_owned());
            }
            utterance
        };

        if let Some(local_reply) = crate::reflex::match_local_reply(effective) {
            return Some(local_reply);
        }
        let allow_vault =
            satellite.vault_access == core_satellites::SatelliteVaultAccess::Personal;
        let origin = crate::timers::CommandOrigin::spoken(effective, !allow_vault);
        if let Some(timer_reply) = crate::timers::try_handle_timer(
            &self.state,
            effective,
            Some(satellite.id.clone()),
            &origin,
        ) {
            return Some(timer_reply.text);
        }
        if let Some(alarm_reply) =
            crate::timers::try_handle_alarm_or_reminder(&self.state, effective, allow_vault, &origin)
                .await
        {
            return Some(alarm_reply.text);
        }
        if let Some(briefing_reply) =
            crate::timers::try_handle_briefing(&self.state, effective, allow_vault, &origin).await
        {
            return Some(briefing_reply.text);
        }
        // Zero-LLM in-RAM Hue status queries ("which lights are on?", "are the kitchen lights on?").
        // Respects the owner's `hue.builtin_tools` toggle just like `match_for_state`.
        if self.state.hue.builtin_tools.load(Ordering::SeqCst) {
            let hue_snapshots: Vec<_> = self
                .state
                .hue
                .bridges()
                .into_iter()
                .map(|b| b.snapshot)
                .collect();
            if let Some(hue_status) =
                crate::reflex::match_hue_status_reply(effective, &hue_snapshots)
            {
                return Some(hue_status);
            }
        }
        if let Some(card_reply) =
            try_satellite_instant_card(&self.state, effective, allow_vault).await
        {
            return Some(card_reply);
        }
        let preferred_spotify = resolve_satellite_spotify_device(satellite);
        crate::spotify_tools::with_turn_spotify_device(preferred_spotify, async {
            let action = if let Some(action) =
                crate::reflex::match_for_state(&self.state, effective)
            {
                action
            } else if crate::reflex::is_spotify_status_query(effective)
                && self.state.spotify.tools_registered.load(Ordering::SeqCst)
                && self
                    .state
                    .mcp
                    .locality(crate::spotify_tools::SPOTIFY_SERVER_ID)
                    .is_some()
            {
                crate::reflex::ReflexAction {
                    server: crate::spotify_tools::SPOTIFY_SERVER_ID,
                    tool: crate::spotify_tools::STATUS,
                    arguments: serde_json::Map::new(),
                    confirmation: "Nothing is playing on Spotify.".to_owned(),
                }
            } else {
                return None;
            };
            let Ok(call) = McpToolCall::new(action.server, action.tool, &action.arguments) else {
                return Some("That command could not be run.".to_owned());
            };
            let mut domains =
                crate::chat::turn_domains(effective, None, ActiveCapabilities::ALL);
            if let Some(domain) = self.state.mcp.domain(action.server) {
                domains.insert(domain);
            }
            // ADR-057: satellite commands are local-only, with one narrow owner-governed exception
            // for built-in Spotify (`DomainTag::Media`) reflexes so room satellites can play/control
            // Spotify when `Settings -> Privacy -> Media` is `CloudAllowed` (room audio, transcripts,
            // LLM turns, and every other domain remain strictly `force_local()`).
            let mut tainted = TaintedContext::new_multi(call, domains, TrustTaint::TrustedUser);
            if action.server != crate::spotify_tools::SPOTIFY_SERVER_ID {
                tainted = tainted.force_local();
            }
            let policy = self.state.router.policy().await;
            let gate = GateContext {
                policy: &policy,
                consent: None,
                is_unattended: false,
            };
            Some(match self.state.mcp.invoke(tainted, gate).await {
                Ok(McpInvokeOutcome::Completed { output }) => {
                    if output.as_local_ref().is_error {
                        if action.server == crate::spotify_tools::SPOTIFY_SERVER_ID
                            && action.tool == crate::spotify_tools::STATUS
                        {
                            output
                                .as_local_ref()
                                .content
                                .iter()
                                .find_map(|item| item.get("text").and_then(Value::as_str))
                                .and_then(concise_spoken_spotify_status)
                                .unwrap_or_else(|| "That could not be done.".to_owned())
                        } else {
                            "That could not be done.".to_owned()
                        }
                    } else if action.server == crate::spotify_tools::SPOTIFY_SERVER_ID
                        && matches!(
                            action.tool,
                            crate::spotify_tools::PLAY | crate::spotify_tools::STATUS
                        )
                    {
                        let spoken = output
                            .as_local_ref()
                            .content
                            .iter()
                            .find_map(|item| item.get("text").and_then(Value::as_str))
                            .and_then(|text| {
                                if action.tool == crate::spotify_tools::STATUS {
                                    concise_spoken_spotify_status(text)
                                } else {
                                    let t = text.trim();
                                    (!t.is_empty()).then(|| t.to_owned())
                                }
                            });
                        spoken.unwrap_or(action.confirmation)
                    } else {
                        action.confirmation
                    }
                }
                Ok(McpInvokeOutcome::ApprovalRequired { .. }) => {
                    "That needs your approval in the app first.".to_owned()
                }
                Err(err) => satellite_tool_refusal(&err).to_owned(),
            })
        })
        .await
    }

    async fn chat_local(
        &self,
        transcript: &str,
        satellite: &SatelliteContext,
    ) -> Result<String, TurnError> {
        let preferred_spotify = resolve_satellite_spotify_device(satellite);
        crate::spotify_tools::with_turn_spotify_device(preferred_spotify, async {
            let thread_id = self.thread_for(satellite).await?;
            let mut domains = crate::chat::turn_domains(transcript, None, ActiveCapabilities::ALL);
            domains.insert(DomainTag::Audio);
            // Room audio and spoken commands never leave the LAN: locked before anything routes it.
            let context = TaintedContext::new_multi(
                transcript.to_owned(),
                domains,
                TrustTaint::TrustedUser,
            )
            .with_thread_id(thread_id)
            .force_local();
            if !context.is_force_local_only() {
                return Err(TurnError::NotLocal);
            }
            let mut request = RouteRequest::new(
                thread_id,
                context.as_local_ref().clone(),
                context.domains().iter().copied(),
                context.trust(),
            );
            request.target = RouteTarget::ForceLocal;
            request.surface = TurnSurface::QuickChat;
            request.effort = ReasoningEffort::Off;
            request.max_tokens = Some(MAX_CHAT_TOKENS);
            if request.system_prompt.is_none() {
                request.system_prompt = Some(VOICE_LOCAL_SYSTEM_PROMPT.to_owned());
            }
            let request = crate::weather::with_satellite_weather_card(&self.state, request).await;
            let _foreground_guard = self.state.router.begin_foreground_turn();
            let mut stream = self
                .state
                .router
                .route_stream(request)
                .await
                .map_err(|_| TurnError::ChatFailed)?;
            // Fail closed if the router ever decided otherwise: nothing is read, stored or spoken.
            if stream.decision.backend != SelectedBackend::Local || !stream.decision.pinned_local {
                return Err(TurnError::NotLocal);
            }
            while let Some(chunk) = stream.next_chunk().await {
                match chunk {
                    Ok(StreamChunk::Done) => break,
                    Ok(_) => {}
                    Err(_) => return Err(TurnError::ChatFailed),
                }
            }
            stream.settle_usage().await;
            let answer = stream.accumulated_text().trim().to_owned();
            if answer.is_empty() {
                return Err(TurnError::ChatFailed);
            }
            if let Err(err) = stream.persist_turn().await {
                warn!(error = %err, "could not store a satellite turn");
            }
            Ok(answer)
        })
        .await
    }

    async fn chat_local_stream(
        &self,
        transcript: &str,
        satellite: &SatelliteContext,
        deltas: mpsc::Sender<String>,
    ) -> Result<(), TurnError> {
        let preferred_spotify = resolve_satellite_spotify_device(satellite);
        crate::spotify_tools::with_turn_spotify_device(preferred_spotify, async {
            let thread_id = self.thread_for(satellite).await?;
            let allow_vault = satellite.vault_access == SatelliteVaultAccess::Personal;
            // Unify voice turn preparation with chat's shared pipeline (Stage 1 floor + Stage 2
            // vault entity index + Stage 3 local intent + Layer B memory/task/calendar/email
            // retrieval + verified cards + shared tool offering + local ambient context).
            // On `Household` satellites (`allow_vault == false`), `use_memory` is forced false.
            let (request, needs_web_search) =
                crate::chat::prepare_voice_request(&self.state, thread_id, transcript, allow_vault)
                    .await
                    .map_err(|_| TurnError::ChatFailed)?;

            // Enforce per-satellite `vault_access` strictly in code (never prompts): a `Household`
            // satellite refuses personal vault domains immediately without invoking the LLM or
            // reading personal records.
            if !allow_vault
                && request
                    .input_domains
                    .iter()
                    .any(|d| is_personal_vault_domain(*d))
            {
                let _ = deltas
                    .send("Personal vault access isn't enabled on this speaker.".to_owned())
                    .await;
                drop(deltas);
                return Ok(());
            }

            let mut request =
                crate::weather::with_satellite_weather_card(&self.state, request).await;
            if !allow_vault {
                request.retrieved_memories.clear();
                request.local_ambient = None;
            }

            let policy = self.state.router.policy().await;
            let allow_spotify = policy.policy_for(DomainTag::Media)
                == core_types::DomainPolicy::CloudAllowed;
            // Filter the shared tool offer down to tools permitted on voice satellites (ADR-057):
            // on-device LocalStdio tools (excluding tabular CSV buffers) plus Spotify when Media
            // is CloudAllowed. Remote web/weather tools are dropped here (home weather uses the
            // pre-hydrated card above; open-world public queries use the isolated cloud fallback).
            // For non-builtin personal servers, require their domain to be in `input_domains` so
            // stopword overlap ("the", "in") never leaks personal tools into pure `Public` turns.
            let offer_domains = request.input_domains.clone();
            request.tools.retain(|tool| {
                let Some((server_id, _)) = tool.name.split_once("__") else {
                    return false;
                };
                if server_id == crate::tabular::DATA_SERVER_ID
                    || server_id == crate::web_images::WEB_SERVER_ID
                    || server_id == crate::weather::WEATHER_SERVER_ID
                {
                    return false;
                }
                if !allow_vault
                    && matches!(
                        server_id,
                        crate::os_tools::PERSONAL_SERVER_ID
                            | crate::schedule_tools::SCHEDULES_SERVER_ID
                            | "calendar"
                            | "email"
                    )
                {
                    return false;
                }
                let is_local =
                    self.state.mcp.locality(server_id) == Some(McpServerLocality::LocalStdio);
                let is_allowed_spotify =
                    allow_spotify && server_id == crate::spotify_tools::SPOTIFY_SERVER_ID;
                if !(is_local || is_allowed_spotify) {
                    return false;
                }
                let is_explicit_builtin = matches!(
                    server_id,
                    crate::hue_tools::HUE_SERVER_ID
                        | crate::spotify_tools::SPOTIFY_SERVER_ID
                        | crate::schedule_tools::SCHEDULES_SERVER_ID
                );
                if is_explicit_builtin {
                    return true;
                }
                if server_id == crate::os_tools::PERSONAL_SERVER_ID {
                    return offer_domains.contains(&DomainTag::Tasks)
                        || offer_domains.contains(&DomainTag::Notes);
                }
                self.state
                    .mcp
                    .domain(server_id)
                    .is_some_and(|d| offer_domains.contains(&d))
            });
            request.on_device_tools =
                crate::tools::on_device_tools(&self.state.mcp, &request.tools);

            // Isolated `DomainTag::Public` cloud voice fallback (ADR-057 Public amendment):
            // Fires ONLY when the unified 3-stage pipeline + Layer B retrieval agree the turn
            // touches strictly `{DomainTag::Public}` (zero personal domains, zero personal vault
            // memories, zero local tools, zero verified cards), `Public == CloudAllowed`, and
            // `public_search_blocked` is false. Runs on an ephemeral zero-history archived thread.
            let pure_public = !request.input_domains.is_empty()
                && request.input_domains.iter().all(|d| *d == DomainTag::Public);
            let no_private_memories = request
                .retrieved_memories
                .iter()
                .all(|m| m.domain == DomainTag::Public);
            if pure_public
                && needs_web_search
                && no_private_memories
                && !request.force_local_only
                && !request.public_search_blocked
                && policy.policy_for(DomainTag::Public) == core_types::DomainPolicy::CloudAllowed
                && request.tools.is_empty()
                && request.verified_cards.is_empty()
            {
                if policy.allow_cloud_web_search
                    && self.state.web_images.search.configured(&self.state.store).await
                {
                    if let Ok(()) = self
                        .try_public_web_search_local_stream(satellite, transcript, &policy, &deltas)
                        .await
                    {
                        drop(deltas);
                        return Ok(());
                    }
                }
                if let Ok(()) = self
                    .try_public_cloud_stream(satellite, transcript, &deltas)
                    .await
                {
                    drop(deltas);
                    return Ok(());
                }
            }

            // Personal / local turn: establish a hard privacy boundary in the follow-up window
            // so prior or current private context never leaks into a subsequent public turn.
            self.record_exchange(satellite, transcript, "", false);

            // Room audio and spoken commands stay strictly local (ADR-057).
            let mut local_domains = request.input_domains.clone();
            local_domains.insert(DomainTag::Audio);
            let context = TaintedContext::new_multi(
                transcript.to_owned(),
                local_domains.clone(),
                TrustTaint::TrustedUser,
            )
            .with_thread_id(thread_id)
            .force_local();
            if !context.is_force_local_only() {
                return Err(TurnError::NotLocal);
            }
            request.input_domains = local_domains;
            request.force_local_only = true;
            request.target = RouteTarget::ForceLocal;
            request.surface = TurnSurface::QuickChat;
            request.effort = ReasoningEffort::Off;
            request.max_tokens = Some(MAX_CHAT_TOKENS);
            if request.system_prompt.is_none() {
                request.system_prompt = Some(VOICE_LOCAL_SYSTEM_PROMPT.to_owned());
            }

            let _foreground_guard = self.state.router.begin_foreground_turn();
            let mut stream = self
                .state
                .router
                .route_stream(request.clone())
                .await
                .map_err(|_| TurnError::ChatFailed)?;
            // Fail closed if the router ever decided otherwise: nothing is read, stored or spoken.
            if stream.decision.backend != SelectedBackend::Local || !stream.decision.pinned_local {
                return Err(TurnError::NotLocal);
            }
            let prompt_time = stream.decision.prompt_time;
            let mut tool_deltas: Vec<ToolCallDelta> = Vec::new();
            while let Some(chunk) = stream.next_chunk().await {
                match chunk {
                    Ok(StreamChunk::TextDelta(delta))
                        if !delta.is_empty() && tool_deltas.is_empty() =>
                    {
                        let _ = deltas.send(delta).await;
                    }
                    Ok(StreamChunk::ToolCallDelta(td)) => {
                        tool_deltas.push(td);
                    }
                    Ok(StreamChunk::Done) => break,
                    Ok(_) => {}
                    Err(_) => return Err(TurnError::ChatFailed),
                }
            }
            stream.settle_usage().await;

            // Phase 2: execute requested local/allowed MCP tool calls instead of hallucinating.
            if !tool_deltas.is_empty() {
                // CRITICAL: release Round 1's `stream` (and its per-thread `thread_guard` mutex)
                // BEFORE Round 2 calls `route_stream(follow)` on the same `thread_id`, otherwise
                // Round 2 deadlocks forever waiting for the thread lock.
                drop(stream);
                let calls = crate::tools::requested_calls(&tool_deltas, &request.tools);
                let mut results = Vec::new();
                let mut needs_approval = false;
                let mut direct_confirmations: Vec<String> = Vec::new();
                let mut all_direct_write = true;

                for call_res in calls {
                    let Ok(call) = call_res else {
                        all_direct_write = false;
                        continue;
                    };
                    let mut call_domains = context.domains().clone();
                    if let Some(d) = self.state.mcp.domain(call.server_id()) {
                        call_domains.insert(d);
                    }
                    let mut tainted = TaintedContext::new_multi(
                        call.clone(),
                        call_domains,
                        TrustTaint::TrustedUser,
                    )
                    .with_thread_id(thread_id);
                    if call.server_id() != crate::spotify_tools::SPOTIFY_SERVER_ID {
                        tainted = tainted.force_local();
                    }
                    let gate = GateContext {
                        policy: &policy,
                        consent: None,
                        is_unattended: false,
                    };
                    match self.state.mcp.invoke(tainted, gate).await {
                        Ok(McpInvokeOutcome::Completed { output }) => {
                            let is_direct = !output.as_local_ref().is_error
                                && is_direct_confirmation_tool(call.server_id(), call.tool_name());
                            if is_direct {
                                if let Some(text) = first_text_content(&output.as_local_ref().content)
                                {
                                    direct_confirmations.push(text);
                                } else {
                                    all_direct_write = false;
                                }
                            } else {
                                all_direct_write = false;
                            }
                            results.push((call, output));
                        }
                        Ok(McpInvokeOutcome::ApprovalRequired { .. }) => {
                            needs_approval = true;
                            all_direct_write = false;
                        }
                        Err(_) => {
                            all_direct_write = false;
                        }
                    }
                }

                if needs_approval && results.is_empty() {
                    let _ = deltas
                        .send("That needs your approval in the app first.".to_owned())
                        .await;
                    drop(deltas);
                    return Ok(());
                }

                // If the model requested tools but none succeeded (e.g. invalid args or refused),
                // fail cleanly with a spoken notice rather than an opaque `intent-failed` error.
                if results.is_empty() {
                    let _ = deltas.send("That could not be done.".to_owned()).await;
                    drop(deltas);
                    return Ok(());
                }

                // Skip Round 2 LLM synthesis for fast deterministic write/control tool calls
                // (saves ~540 ms).
                if all_direct_write && !direct_confirmations.is_empty() {
                    let _ = deltas.send(direct_confirmations.join(" ")).await;
                    drop(deltas);
                    return Ok(());
                }

                let mut follow = crate::tools::follow_up(
                    &self.state.mcp,
                    &request,
                    prompt_time,
                    results,
                );
                follow.effort = ReasoningEffort::Off;
                let mut stream2 = self
                    .state
                    .router
                    .route_stream(follow)
                    .await
                    .map_err(|_| TurnError::ChatFailed)?;
                if stream2.decision.backend != SelectedBackend::Local
                    || !stream2.decision.pinned_local
                {
                    return Err(TurnError::NotLocal);
                }
                while let Some(chunk) = stream2.next_chunk().await {
                    match chunk {
                        Ok(StreamChunk::TextDelta(delta)) if !delta.is_empty() => {
                            let _ = deltas.send(delta).await;
                        }
                        Ok(StreamChunk::Done) => break,
                        Ok(_) => {}
                        Err(_) => return Err(TurnError::ChatFailed),
                    }
                }
                drop(deltas);
                stream2.settle_usage().await;
                if let Err(err) = stream2.persist_turn().await {
                    warn!(error = %err, "could not store a satellite follow-up turn");
                }
                return Ok(());
            }

            drop(deltas);
            let answer = stream.accumulated_text().trim().to_owned();
            if answer.is_empty() {
                return Err(TurnError::ChatFailed);
            }
            if let Err(err) = stream.persist_turn().await {
                warn!(error = %err, "could not store a satellite turn");
            }
            Ok(())
        })
        .await
    }

    async fn synthesize(&self, sentence: &str) -> Result<Zeroizing<Vec<u8>>, TurnError> {
        let service = self.state.tts_service().ok_or(TurnError::TtsUnavailable)?;
        let prefs = self.effective_tts_prefs();
        service
            .synthesize_sentence(sentence, prefs.voice.as_deref(), prefs.speed)
            .await
            .map_err(|_| TurnError::TtsFailed)
    }

    async fn synthesize_pcm(
        &self,
        sentence: &str,
        cacheable: bool,
    ) -> Result<Zeroizing<Vec<u8>>, TurnError> {
        let prefs = self.effective_tts_prefs();
        let voice_key = Self::tts_cache_key(&prefs);
        let eligible = is_pcm_cacheable(sentence, cacheable);
        if eligible {
            let mut cache = self.pcm_cache.lock().unwrap_or_else(PoisonError::into_inner);
            if cache.voice_key != voice_key {
                cache.entries.clear();
                cache.voice_key.clone_from(&voice_key);
            } else if let Some(hit) = cache.entries.get(sentence).cloned() {
                return Ok(hit);
            }
        }
        let service = self.state.tts_service().ok_or(TurnError::TtsUnavailable)?;
        let wav = service
            .synthesize_sentence(sentence, prefs.voice.as_deref(), prefs.speed)
            .await
            .map_err(|_| TurnError::TtsFailed)?;
        let pcm = tokio::task::spawn_blocking(move || tts_wav_to_satellite_pcm(&wav))
            .await
            .map_err(|_| TurnError::TtsFailed)?
            .map_err(|_| TurnError::TtsFailed)?;
        if eligible {
            let mut cache = self.pcm_cache.lock().unwrap_or_else(PoisonError::into_inner);
            if cache.voice_key != voice_key {
                cache.entries.clear();
                cache.voice_key = voice_key;
            }
            if cache.entries.len() >= MAX_PCM_CACHE_ENTRIES {
                cache.entries.clear();
            }
            cache.entries.insert(sentence.to_owned(), pcm.clone());
        }
        Ok(pcm)
    }

    async fn record(&self, satellite: &SatelliteContext, outcome: &'static str) {
        let mut event = audit_event(
            Actor::LocalUser,
            "satellite_turn",
            outcome,
            json!({ "satellite_id": satellite.id }),
        );
        event.domains.insert(DomainTag::Audio);
        if let Err(err) = self.state.store.append_audit_event(&event).await {
            warn!(error = %err, "could not record a satellite turn");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Dialing and the supervisor
// ---------------------------------------------------------------------------------------------

/// How satellites are reached. Production dials the LAN only and browses mDNS for heals.
#[derive(Debug, Clone, Default)]
pub struct SatelliteNet {
    /// For tests: where a LAN address actually connects (an in-process mock on loopback).
    #[cfg(test)]
    test_dials: BTreeMap<IpAddr, SocketAddr>,
    /// For tests: what an mDNS browse finds.
    #[cfg(test)]
    test_scan: Vec<DiscoveredSatellite>,
}

impl SatelliteNet {
    /// For tests only: routes LAN addresses to loopback mocks. Not compiled into production.
    #[cfg(test)]
    pub(crate) fn for_tests(
        dials: impl IntoIterator<Item = (IpAddr, SocketAddr)>,
        scan: Vec<DiscoveredSatellite>,
    ) -> Self {
        Self {
            test_dials: dials.into_iter().collect(),
            test_scan: scan,
        }
    }

    async fn dial_addr(
        &self,
        addr: std::net::SocketAddr,
        psk: &SatellitePsk,
    ) -> SatelliteResult<SatelliteClient> {
        #[cfg(test)]
        {
            let Some(target) = self.test_dials.get(&addr.ip()) else {
                return Err(SatelliteError::ConnectionClosed { truncated: false });
            };
            SatelliteClient::connect_loopback_for_test(
                *target,
                psk,
                APP_NAME,
                core_satellites::HANDSHAKE_TIMEOUT,
            )
            .await
        }
        #[cfg(not(test))]
        {
            SatelliteClient::connect_lan(addr, psk, APP_NAME).await
        }
    }

    /// Dials `config` and verifies its MAC inside the session (every dial).
    async fn dial(&self, config: &SatelliteConfig) -> SatelliteResult<SatelliteClient> {
        let psk = config.psk();
        core_satellites::connect_verified_with(config, |addr| self.dial_addr(addr, psk)).await
    }

    async fn scan(&self) -> Vec<DiscoveredSatellite> {
        #[cfg(test)]
        {
            self.test_scan.clone()
        }
        #[cfg(not(test))]
        {
            core_satellites::registry::mdns::browse(HEAL_BROWSE_WINDOW).await
        }
    }

    /// A verified session at a healed address, if a device announcing `config`'s MAC proves it.
    async fn heal(&self, config: &SatelliteConfig) -> Option<(SatelliteConfig, SatelliteClient)> {
        let discovered = self.scan().await;
        if discovered.is_empty() {
            return None;
        }
        let psk = config.psk();
        core_satellites::registry::heal_address_with(config, &discovered, HEAL_TIMEOUT, |addr| {
            self.dial_addr(addr, psk)
        })
        .await
    }
}

/// Live connection state of a satellite supervisor, shown in `GET /satellites`.
/// Never carries PSK material, device text or internal socket details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SatelliteStatus {
    state: &'static str,
    last_error: Option<String>,
    media_player_ready: bool,
    media_player_state: Option<MediaPlayerState>,
}

impl SatelliteStatus {
    const fn connecting() -> Self {
        Self {
            state: "connecting",
            last_error: None,
            media_player_ready: false,
            media_player_state: None,
        }
    }

    const fn connected() -> Self {
        Self {
            state: "connected",
            last_error: None,
            media_player_ready: false,
            media_player_state: None,
        }
    }

    const fn disconnected() -> Self {
        Self {
            state: "disconnected",
            last_error: None,
            media_player_ready: false,
            media_player_state: None,
        }
    }

    fn error(message: &'static str) -> Self {
        Self {
            state: "error",
            last_error: Some(message.to_owned()),
            media_player_ready: false,
            media_player_state: None,
        }
    }
}

/// Maps a satellite client error to a fixed, user-readable message for the UI.
/// Never echoes device text, OS details, or key material.
const fn safe_satellite_error(err: &SatelliteError) -> &'static str {
    match err {
        SatelliteError::AuthenticationFailed | SatelliteError::Decrypt => {
            "Authentication failed — check the encryption key."
        }
        SatelliteError::MacMismatch => "Device MAC address did not match the paired satellite.",
        SatelliteError::PlaintextRefused => "Device does not have Noise encryption enabled.",
        SatelliteError::Timeout(_) => "Connection timed out.",
        SatelliteError::Io(_) => "Could not reach the satellite on the LAN.",
        SatelliteError::ConnectionClosed { .. }
        | SatelliteError::Disconnected
        | SatelliteError::Closed => "Connection closed by satellite.",
        SatelliteError::ApiVersionMismatch(_) | SatelliteError::UnsupportedProtocol(_) => {
            "Unsupported ESPHome API version."
        }
        SatelliteError::InvalidPassword => "Device rejected the API password.",
        _ => "Connection error.",
    }
}

struct RunningSatellite {
    context: watch::Sender<SatelliteContext>,
    control: mpsc::Sender<Control>,
    connected: Arc<AtomicBool>,
    status: Arc<StdMutex<SatelliteStatus>>,
    /// `true` asks the supervisor to end its session politely and return (review SF1).
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl RunningSatellite {
    /// Asks the supervisor to stop and waits until it did: its run gets `RunEnd`, the device a
    /// `DisconnectRequest`, and the socket is closed. Aborted only after [`STOP_TIMEOUT`].
    async fn close(self) {
        let Self { stop, mut task, .. } = self;
        stop.send_replace(true);
        if tokio::time::timeout(STOP_TIMEOUT, &mut task).await.is_err() {
            warn!("a voice satellite supervisor did not stop in time; aborted");
            task.abort();
            let _ = task.await;
        }
    }
}

/// The supervisors of every paired satellite.
pub struct SatelliteManager {
    net: SatelliteNet,
    running: StdMutex<BTreeMap<String, RunningSatellite>>,
    /// Keeps vault read-modify-writes (pair, rename, remove, heal) in order.
    write: tokio::sync::Mutex<()>,
    timings: VoiceTimings,
    /// For tests: a scripted brain instead of [`StateBrain`].
    brain: StdRwLock<Option<Arc<dyn SatelliteBrain>>>,
    /// RAM-only LAN WAV streaming hub for ESPHome `media_player` playback (Issue #116).
    audio: Arc<SatelliteAudioBridge>,
    /// Optional local `librespot` child supervisor (never auto-downloaded; Issue #116).
    librespot: StdRwLock<Arc<dyn LibrespotBridgeControl>>,
    /// Hub-shared PCM cache for short static reflex confirmations so N satellites share one warm
    /// cache instead of synthesizing N× copies.
    pcm_cache: Arc<StdMutex<ReflexPcmCache>>,
    /// Ensures background PCM pre-warming runs at most once per hub.
    pcm_prewarm_started: AtomicBool,
}

impl std::fmt::Debug for SatelliteManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SatelliteManager")
            .field("running", &self.running_ids())
            .field("librespot_available", &self.librespot_available())
            .finish_non_exhaustive()
    }
}

impl Default for SatelliteManager {
    fn default() -> Self {
        Self::new(SatelliteNet::default(), VoiceTimings::default())
    }
}

impl SatelliteManager {
    pub(crate) fn new(net: SatelliteNet, timings: VoiceTimings) -> Self {
        Self {
            net,
            running: StdMutex::default(),
            write: tokio::sync::Mutex::default(),
            timings,
            brain: StdRwLock::default(),
            audio: Arc::new(SatelliteAudioBridge::default()),
            librespot: StdRwLock::new(Arc::new(NoopLibrespotBridge)),
            pcm_cache: Arc::new(StdMutex::new(ReflexPcmCache::default())),
            pcm_prewarm_started: AtomicBool::new(false),
        }
    }

    /// Returns the shared RAM-only LAN audio stream bridge.
    #[must_use]
    pub fn audio_bridge(&self) -> Arc<SatelliteAudioBridge> {
        Arc::clone(&self.audio)
    }

    /// Installs the daemon's local `librespot` supervisor (called at startup before satellites
    /// start).
    pub fn set_librespot(&self, bridge: Arc<dyn LibrespotBridgeControl>) {
        *self
            .librespot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = bridge;
    }

    /// Configures an explicit LAN audio stream port (`0` for ephemeral, or `>= 1024`).
    pub fn set_audio_port(&self, port: u16) {
        self.audio.set_configured_port(port);
    }

    fn librespot_bridge(&self) -> Arc<dyn LibrespotBridgeControl> {
        Arc::clone(
            &self
                .librespot
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Whether a local `librespot` binary was detected on this machine (never auto-downloaded).
    #[must_use]
    pub fn librespot_available(&self) -> bool {
        self.librespot_bridge().is_available()
    }

    /// Whether satellite `id` has discovered an ESPHome `media_player` entity on its live session.
    #[must_use]
    pub fn is_media_player_ready(&self, id: &str) -> bool {
        self.status_of(id).media_player_ready
    }

    /// Synchronizes the optional local `librespot` bridge process for `config`.
    async fn sync_librespot(self: &Arc<Self>, config: &SatelliteConfig) {
        let librespot = self.librespot_bridge();
        let id = config.id().to_owned();
        if config.spotify_bridge_enabled() && librespot.is_available() {
            let speaker_name = config.bridge_speaker_name();
            let _token = self
                .audio
                .ensure_slot(&id, AudioStreamFormat::LIBRESPOT_PCM);
            let weak: Weak<Self> = Arc::downgrade(self);
            let sat_id = id.clone();
            let on_activity: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                if let Some(manager) = weak.upgrade() {
                    if let Some((control, connected)) = manager.control(&sat_id) {
                        if connected {
                            let _ = control.try_send(Control::PlayBridgeStream);
                        }
                    }
                }
            });
            if let Err(err) = librespot
                .ensure_running(&id, &speaker_name, Arc::clone(&self.audio), on_activity)
                .await
            {
                warn!(%id, reason = %err, "could not start local librespot bridge for satellite");
            }
        } else {
            librespot.stop(&id).await;
            self.audio.remove_slot(&id);
            if let Some((control, connected)) = self.control(&id) {
                if connected {
                    let _ = control.try_send(Control::StopBridgeStream);
                }
            }
        }
    }

    /// For tests: turns run on `brain` instead of the hub's own engines.
    #[cfg(test)]
    pub(crate) fn set_brain(&self, brain: Arc<dyn SatelliteBrain>) {
        *self.brain.write().unwrap_or_else(PoisonError::into_inner) = Some(brain);
    }

    fn running(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, RunningSatellite>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The ids of the satellites with a supervisor.
    #[must_use]
    pub fn running_ids(&self) -> Vec<String> {
        self.running().keys().cloned().collect()
    }

    /// Whether satellite `id` has a verified, subscribed session now.
    #[must_use]
    pub fn is_connected(&self, id: &str) -> bool {
        self.running()
            .get(id)
            .is_some_and(|running| running.connected.load(Ordering::SeqCst))
    }

    fn status_of(&self, id: &str) -> SatelliteStatus {
        self.running().get(id).map_or_else(
            SatelliteStatus::disconnected,
            |running| {
                running
                    .status
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            },
        )
    }

    async fn discover(&self) -> Vec<DiscoveredSatellite> {
        self.net.scan().await
    }

    /// Triggers a single hub-wide background pre-warm of [`PREWARM_PCM_PHRASES`] once both a
    /// paired satellite supervisor is active and a TTS service is online.
    pub(crate) fn prewarm_pcm_if_ready(&self, state: &AppState) {
        if state.tts_service().is_none() || self.running().is_empty() {
            return;
        }
        if self
            .pcm_prewarm_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            StateBrain::spawn_pcm_prewarm(state.clone(), Arc::clone(&self.pcm_cache));
        }
    }

    fn brain_for(&self, state: &AppState) -> Arc<dyn SatelliteBrain> {
        self.brain
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| {
                Arc::new(StateBrain::with_pcm_cache(
                    state.clone(),
                    Arc::clone(&self.pcm_cache),
                ))
            })
    }

    /// Starts (or restarts) the supervisor of `config`.
    fn start(self: &Arc<Self>, state: &AppState, config: SatelliteConfig) {
        let (context_tx, context_rx) = watch::channel(SatelliteContext::of(&config));
        let (control_tx, control_rx) = mpsc::channel(4);
        let (stop_tx, stop_rx) = watch::channel(false);
        let connected = Arc::new(AtomicBool::new(false));
        let status = Arc::new(StdMutex::new(SatelliteStatus::connecting()));
        let id = config.id().to_owned();
        let supervisor = Supervisor {
            manager: Arc::clone(self),
            store: Arc::clone(&state.store),
            brain: self.brain_for(state),
            connected: Arc::clone(&connected),
            status: Arc::clone(&status),
        };
        let task = tokio::spawn(supervisor.run(config, context_rx, control_rx, stop_rx));
        let old = self.running().insert(
            id,
            RunningSatellite {
                context: context_tx,
                control: control_tx,
                connected,
                status,
                stop: stop_tx,
                task,
            },
        );
        if let Some(old) = old {
            tokio::spawn(old.close());
        }
        self.prewarm_pcm_if_ready(state);
    }

    /// Stops the supervisor of `id` and waits until its session said goodbye and closed (bounded
    /// by [`STOP_TIMEOUT`]). `false` if none ran. Also stops any `librespot` bridge for `id`.
    pub(crate) async fn stop(&self, id: &str) -> bool {
        self.librespot_bridge().stop(id).await;
        self.audio.remove_slot(id);
        let Some(running) = self.running().remove(id) else {
            return false;
        };
        running.close().await;
        true
    }

    /// Stops every supervisor at once (at daemon shutdown), each as [`Self::stop`] does, then
    /// stops all `librespot` bridges and the LAN audio stream listener.
    pub async fn shutdown(&self) {
        let all: Vec<RunningSatellite> =
            std::mem::take(&mut *self.running()).into_values().collect();
        futures_util::future::join_all(all.into_iter().map(RunningSatellite::close)).await;
        self.librespot_bridge().shutdown().await;
        self.audio.shutdown().await;
    }

    fn relabel(&self, config: &SatelliteConfig) {
        if let Some(running) = self.running().get(config.id()) {
            running.context.send_replace(SatelliteContext::of(config));
        }
    }

    fn control(&self, id: &str) -> Option<(mpsc::Sender<Control>, bool)> {
        self.running().get(id).map(|running| {
            (
                running.control.clone(),
                running.connected.load(Ordering::SeqCst),
            )
        })
    }

    /// Plays a chime + spoken TTS announcement on satellite `id` if it is connected and idle.
    pub(crate) fn announce(&self, id: &str, announcement: Announcement) {
        if let Some((control, true)) = self.control(id) {
            let _ = control.try_send(Control::Announce(announcement));
        }
    }

    /// Plays a chime + spoken TTS announcement on every connected satellite with
    /// [`SatelliteVaultAccess::Personal`] (never on shared `Household` speakers).
    pub(crate) fn announce_personal(&self, text: &str) {
        let targets: Vec<mpsc::Sender<Control>> = self
            .running()
            .values()
            .filter(|r| {
                r.connected.load(Ordering::SeqCst)
                    && r.context.borrow().vault_access
                        == core_satellites::SatelliteVaultAccess::Personal
            })
            .map(|r| r.control.clone())
            .collect();
        for control in targets {
            let _ = control.try_send(Control::Announce(Announcement {
                personal: text.to_owned(),
                household: None,
            }));
        }
    }
}

/// Clears the connected flag however the session ends (including an abort).
struct ConnectedGuard {
    connected: Arc<AtomicBool>,
    status: Arc<StdMutex<SatelliteStatus>>,
}

impl ConnectedGuard {
    fn new(connected: &Arc<AtomicBool>, status: &Arc<StdMutex<SatelliteStatus>>) -> Self {
        connected.store(true, Ordering::SeqCst);
        *status.lock().unwrap_or_else(PoisonError::into_inner) = SatelliteStatus::connected();
        Self {
            connected: Arc::clone(connected),
            status: Arc::clone(status),
        }
    }
}

impl Drop for ConnectedGuard {
    fn drop(&mut self) {
        self.connected.store(false, Ordering::SeqCst);
        let mut guard = self.status.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.state == "connected" {
            *guard = SatelliteStatus::disconnected();
        }
    }
}

struct Supervisor {
    manager: Arc<SatelliteManager>,
    store: Arc<SqliteStore>,
    brain: Arc<dyn SatelliteBrain>,
    connected: Arc<AtomicBool>,
    status: Arc<StdMutex<SatelliteStatus>>,
}

impl Supervisor {
    fn set_status(&self, next: SatelliteStatus) {
        *self.status.lock().unwrap_or_else(PoisonError::into_inner) = next;
    }

    fn backoff(&self, failures: u32) -> Duration {
        let timings = &self.manager.timings;
        let factor = 1u32 << failures.saturating_sub(1).min(16);
        timings
            .backoff_min
            .saturating_mul(factor)
            .min(timings.backoff_max)
    }

    /// Dials, runs sessions and redials until `stop` (every wait races it: a dial, a heal, a
    /// backoff pause and the voice loop itself).
    async fn run(
        self,
        mut config: SatelliteConfig,
        context: watch::Receiver<SatelliteContext>,
        mut control: mpsc::Receiver<Control>,
        mut stop: watch::Receiver<bool>,
    ) {
        let id = config.id().to_owned();
        let mut failures: u32 = 0;
        loop {
            let dialed = tokio::select! {
                biased;
                () = stop_requested(&mut stop) => return,
                dialed = self.manager.net.dial(&config) => dialed,
            };
            let client = match dialed {
                Ok(client) => client,
                Err(err) => {
                    failures = failures.saturating_add(1);
                    warn!(%id, reason = %err, failures, "voice satellite not reachable");
                    self.set_status(SatelliteStatus::error(safe_satellite_error(&err)));
                    let healed = if failures.is_multiple_of(HEAL_EVERY) {
                        tokio::select! {
                            biased;
                            () = stop_requested(&mut stop) => return,
                            healed = self.manager.net.heal(&config) => healed,
                        }
                    } else {
                        None
                    };
                    let adopted = match healed {
                        // The vault write lock may be held by a `DELETE` that is waiting for this
                        // supervisor to stop, so the wait for it races the stop as well.
                        Some((healed, client)) => tokio::select! {
                            biased;
                            () = stop_requested(&mut stop) => return,
                            adopted = self.adopt(&id, &healed) => adopted.map(|a| a.map(|a| (a, client))),
                        },
                        None => Err(()),
                    };
                    match adopted {
                        Ok(Some((adopted, client))) => {
                            info!(%id, "voice satellite found at a new LAN address");
                            config = adopted;
                            client
                        }
                        Ok(None) => return,
                        Err(()) => {
                            if pause_or_stop(&mut stop, self.backoff(failures)).await {
                                return;
                            }
                            continue;
                        }
                    }
                }
            };
            let started = Instant::now();
            match self.session(client, &context, &mut control, &mut stop).await {
                Ok(LoopEnd::Stopped) => {
                    info!(%id, "voice satellite session closed");
                    return;
                }
                Ok(end) => {
                    info!(%id, ?end, "voice satellite session ended");
                    self.set_status(SatelliteStatus::disconnected());
                }
                Err(err) => {
                    warn!(%id, reason = %err, "voice satellite session failed");
                    self.set_status(SatelliteStatus::error(safe_satellite_error(&err)));
                }
            }
            if started.elapsed() >= STABLE_SESSION {
                failures = 0;
            }
            failures = failures.saturating_add(1);
            if pause_or_stop(&mut stop, self.backoff(failures)).await {
                return;
            }
        }
    }

    /// Subscribes to the voice assistant and runs the voice loop until the session ends or `stop`
    /// is requested; either way the device gets a bounded `DisconnectRequest` and the socket is
    /// closed before this returns.
    async fn session(
        &self,
        mut client: SatelliteClient,
        context: &watch::Receiver<SatelliteContext>,
        control: &mut mpsc::Receiver<Control>,
        stop: &mut watch::Receiver<bool>,
    ) -> SatelliteResult<LoopEnd> {
        // Legacy authentication (a no-op on ESPHome 2026.1+), entity discovery for any
        // `media_player`, then voice assistant audio over this connection.
        let setup = tokio::select! {
            biased;
            () = stop_requested(stop) => None,
            setup = async {
                client.connect().await?;
                let media_player = client.list_media_players().await?.into_iter().next();
                client.send_message(&Message::SubscribeStatesRequest).await?;
                client
                    .send_message(&Message::SubscribeVoiceAssistantRequest(
                        SubscribeVoiceAssistantRequest {
                            subscribe: true,
                            flags: VOICE_ASSISTANT_SUBSCRIBE_API_AUDIO,
                        },
                    ))
                    .await?;
                Ok::<_, SatelliteError>(media_player)
            } => Some(setup),
        };
        let media_player = match setup {
            None => {
                let _ = client.disconnect().await;
                return Ok(LoopEnd::Stopped);
            }
            Some(setup) => setup?,
        };
        let (sender, receiver, mut task) = spawn_session_with_media_player(client, media_player);
        let _connected = ConnectedGuard::new(&self.connected, &self.status);
        let end = run_voice_loop_with_media(
            sender,
            receiver,
            Arc::clone(&self.brain),
            context.clone(),
            control,
            stop,
            self.manager.timings,
            self.manager.audio_bridge(),
            Arc::clone(&self.status),
        )
        .await;
        // Every sender is gone with the loop, so the session task says goodbye and ends.
        if tokio::time::timeout(SESSION_CLOSE_TIMEOUT, &mut task).await.is_err() {
            task.abort();
        }
        Ok(end)
    }

    /// Seals the healed address, keeping the vault's current labels. `Ok(None)` if the satellite
    /// was removed meanwhile (the supervisor then ends).
    async fn adopt(&self, id: &str, healed: &SatelliteConfig) -> Result<Option<SatelliteConfig>, ()> {
        let _ordered = self.manager.write.lock().await;
        let current = match read_config(&self.store, id).await {
            Ok(Some(current)) => current,
            Ok(None) => return Ok(None),
            Err(_) => return Err(()),
        };
        let moved = current.with_host_ip(healed.host_ip()).map_err(|_| ())?;
        let sealed = moved.to_vault_bytes().map_err(|_| ())?;
        self.store
            .put_secret(&vault_key(id), &sealed)
            .await
            .map_err(|_| ())?;
        Ok(Some(moved))
    }
}

// ---------------------------------------------------------------------------------------------
// The vault store
// ---------------------------------------------------------------------------------------------

/// The satellite sealed under `id`, if any. One whose payload names another id is refused: a
/// value moved between vault keys must not take over another satellite's room.
async fn read_config(store: &SqliteStore, id: &str) -> StoreResult<Option<SatelliteConfig>> {
    let Some(value) = store.get_secret(&vault_key(id)).await? else {
        return Ok(None);
    };
    Ok(open_sealed(id, &value))
}

fn open_sealed(id: &str, value: &[u8]) -> Option<SatelliteConfig> {
    match SatelliteConfig::from_vault_bytes(value) {
        Ok(config) if config.id() == id => Some(config),
        Ok(_) => {
            warn!(%id, "a sealed voice satellite names another id; left out");
            None
        }
        Err(err) => {
            warn!(%id, reason = %err, "a sealed voice satellite is not usable; left out");
            None
        }
    }
}

/// Every usable satellite in the vault, by id.
pub(crate) async fn load_configs(store: &SqliteStore) -> StoreResult<Vec<SatelliteConfig>> {
    let mut out = Vec::new();
    for key in store.list_secret_keys().await? {
        let Some(id) = id_of_vault_key(&key) else {
            continue;
        };
        let Some(value) = store.get_secret(&key).await? else {
            continue;
        };
        if let Some(config) = open_sealed(id, &value) {
            out.push(config);
        }
    }
    Ok(out)
}

/// Starts the supervisor of every satellite paired in the vault and returns how many. With none
/// paired nothing is spawned.
pub async fn start_satellites(state: &AppState) -> StoreResult<usize> {
    let _ordered = state.satellites.write.lock().await;
    let configs = load_configs(&state.store).await?;
    for config in &configs {
        info!(id = %config.id(), "following the paired voice satellite");
        state.satellites.start(state, config.clone());
        state.satellites.sync_librespot(config).await;
    }
    Ok(configs.len())
}

// ---------------------------------------------------------------------------------------------
// Routes (this machine only)
// ---------------------------------------------------------------------------------------------

fn this_machine_only(actor: Actor) -> Result<(), ApiError> {
    match actor {
        Actor::Device(_) => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this_machine_only",
            "Voice satellites are managed on this machine only.",
        )),
        Actor::LocalUser | Actor::ConfigFile => Ok(()),
    }
}

/// A body error that never echoes the body (it may hold the key).
fn body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    body.map(|Json(value)| value).map_err(|rejection| {
        ApiError::new(
            rejection.status(),
            "invalid_request",
            "The request body is not a valid satellite request.",
        )
    })
}

fn config_error(err: &SatelliteError) -> ApiError {
    match err {
        SatelliteError::AddressNotAllowed(_) => ApiError::new(
            StatusCode::BAD_REQUEST,
            "not_lan",
            "host_ip must be the satellite's private LAN address, such as 192.168.1.40.",
        ),
        SatelliteError::PortNotAllowed(_) => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_port",
            "port must be 1024 or above (ESPHome uses 6053).",
        ),
        SatelliteError::InvalidPsk => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_psk",
            "The encryption key must be the 44-character base64 key from the device's ESPHome configuration.",
        ),
        SatelliteError::InvalidConfig(field) => ApiError::invalid(format!(
            "{field} is not valid (the room must be at most 64 characters of plain text)"
        )),
        other => ApiError::internal(other),
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= core_satellites::registry::MAX_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// A lowercase slug of `name` ("Kitchen Satellite" -> `kitchen-satellite`).
fn slug_of(name: &str) -> String {
    let mut slug = String::new();
    for c in name.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            slug.push(c);
        } else if !slug.ends_with('-') && !slug.is_empty() {
            slug.push('-');
        }
    }
    let slug: String = slug.trim_end_matches('-').chars().take(32).collect();
    let slug = slug.trim_end_matches('-').to_owned();
    if slug.is_empty() {
        "satellite".to_owned()
    } else {
        slug
    }
}

/// What the API shows of a satellite. Never the key.
fn public_view(
    config: &SatelliteConfig,
    status: &SatelliteStatus,
    librespot_available: bool,
) -> Value {
    json!({
        "id": config.id(),
        "name": config.name(),
        "room": config.room(),
        "host_ip": config.host_ip(),
        "port": config.port(),
        "mac": config.mac(),
        "connected": status.state == "connected",
        "state": status.state,
        "last_error": status.last_error,
        "media_player_ready": status.media_player_ready,
        "media_player_state": status.media_player_state.map(MediaPlayerState::as_str),
        "spotify_device_id": config.spotify_device_id(),
        "spotify_bridge_enabled": config.spotify_bridge_enabled(),
        "spotify_bridge_speaker_name": config.bridge_speaker_name(),
        "librespot_available": librespot_available,
        "vault_access": config.vault_access().as_str(),
    })
}

async fn audit(state: &AppState, actor: Actor, outcome: &str, id: &str) -> Result<(), ApiError> {
    let event = audit_event(actor, "voice_satellite", outcome, json!({ "id": id }));
    state.store.append_audit_event(&event).await?;
    Ok(())
}

/// `GET /satellites`: the paired satellites and their live connection status. Never the key.
pub async fn list(State(state): State<AppState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    this_machine_only(actor)?;
    let configs = load_configs(&state.store).await?;
    let librespot_available = state.satellites.librespot_available();
    let satellites: Vec<Value> = configs
        .iter()
        .map(|config| {
            public_view(
                config,
                &state.satellites.status_of(config.id()),
                librespot_available,
            )
        })
        .collect();
    Ok(Json(json!({
        "satellites": satellites,
        "librespot_available": librespot_available,
    })))
}

/// `POST /satellites/discover`: browses `_esphomelib._tcp.local.` on private LAN interfaces and
/// returns the discovered ESPHome devices. Unauthenticated mDNS hints only.
pub async fn discover(
    State(state): State<AppState>,
    actor: Actor,
) -> Result<Json<Value>, ApiError> {
    this_machine_only(actor)?;
    let discovered = state.satellites.discover().await;
    let satellites: Vec<Value> = discovered
        .into_iter()
        .filter_map(|device| {
            let host_ip = device
                .addresses
                .iter()
                .find(|ip| ip.is_ipv4())
                .or_else(|| device.addresses.first())
                .copied()?;
            Some(json!({
                "instance": device.instance,
                "mac": device.mac,
                "host_ip": host_ip,
                "addresses": device.addresses,
                "port": device.port,
                "noise": device.noise,
            }))
        })
        .collect();
    Ok(Json(json!({ "satellites": satellites })))
}

/// `POST /satellites`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewSatellite {
    /// A lowercase slug; made from `name` when left out.
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(default)]
    room: Option<String>,
    host_ip: String,
    /// ESPHome's 6053 when left out.
    #[serde(default)]
    port: Option<u16>,
    mac: String,
    /// The 44-character base64 `api: encryption: key:`. Wiped when dropped; never echoed.
    #[serde(with = "crate::connectors::zstr")]
    psk: Zeroizing<String>,
    #[serde(default)]
    spotify_device_id: Option<String>,
    #[serde(default)]
    spotify_bridge_enabled: bool,
    #[serde(default)]
    vault_access: SatelliteVaultAccess,
}

/// `POST /satellites`: validates (LAN unicast address, port of at least 1024, canonical base64
/// key that is not all zeros, plain-text room), seals into the vault and starts the supervisor.
pub async fn create(
    State(state): State<AppState>,
    actor: Actor,
    request: Result<Json<NewSatellite>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    this_machine_only(actor)?;
    let request = body(request)?;
    let host_ip: IpAddr = request
        .host_ip
        .trim()
        .parse()
        .map_err(|_| config_error(&SatelliteError::InvalidConfig("host_ip")))?;
    let psk = SatellitePsk::from_base64(&request.psk).map_err(|err| config_error(&err))?;
    drop(request.psk);
    let id = match request.id.as_deref() {
        Some(id) if valid_id(id) => id.to_owned(),
        Some(_) => return Err(ApiError::invalid("id must be a lowercase slug of letters, digits, - and _")),
        None => slug_of(&request.name),
    };
    let config = SatelliteConfig::new(
        &id,
        request.name.trim(),
        request.room.as_deref().map(str::trim),
        host_ip,
        request.port.unwrap_or(DEFAULT_PORT),
        &request.mac,
        psk,
    )
    .and_then(|cfg| {
        cfg.with_spotify(
            request
                .spotify_device_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            request.spotify_bridge_enabled,
        )
    })
    .map(|cfg| cfg.with_vault_access(request.vault_access))
    .map_err(|err| config_error(&err))?;
    to_completion(async move {
        let _ordered = state.satellites.write.lock().await;
        let key = vault_key(config.id());
        if state.store.get_secret(&key).await?.is_some() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "id_taken",
                "A voice satellite is already paired under this id. Remove it first.",
            ));
        }
        let paired = load_configs(&state.store).await?;
        if paired.len() >= MAX_SATELLITES {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "too_many",
                "Too many voice satellites are paired.",
            ));
        }
        if paired.iter().any(|other| other.mac() == config.mac()) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "already_paired",
                "This voice satellite is already paired.",
            ));
        }
        let sealed = config.to_vault_bytes().map_err(|err| config_error(&err))?;
        state.store.put_secret(&key, &sealed).await?;
        drop(sealed);
        state.satellites.start(&state, config.clone());
        state.satellites.sync_librespot(&config).await;
        audit(&state, actor, "satellite_paired", config.id()).await?;
        info!(id = %config.id(), "voice satellite paired");
        let status = state.satellites.status_of(config.id());
        let librespot_available = state.satellites.librespot_available();
        Ok((
            StatusCode::CREATED,
            Json(public_view(&config, &status, librespot_available)),
        ))
    })
    .await
}

/// `Some(value)` for a present field, also `null` (`Some(None)`); absent stays `None`.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

/// `PATCH /satellites/:id`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SatellitePatch {
    #[serde(default)]
    name: Option<String>,
    /// `null` clears the room.
    #[serde(default, deserialize_with = "present")]
    room: Option<Option<String>>,
    /// `null` clears the room's Spotify speaker override (falls back to global preferred speaker).
    #[serde(default, deserialize_with = "present")]
    spotify_device_id: Option<Option<String>>,
    /// Opt-in on-device Spotify Connect bridge via local `librespot` → ESPHome `media_player`.
    #[serde(default)]
    spotify_bridge_enabled: Option<bool>,
    /// Per-satellite vault access (`household` default fail-closed, or `personal` opt-in).
    #[serde(default)]
    vault_access: Option<SatelliteVaultAccess>,
}

/// `PATCH /satellites/:id`: updates name, room, Spotify speaker routing, or vault access; takes effect live.
pub async fn update(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<String>,
    request: Result<Json<SatellitePatch>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    this_machine_only(actor)?;
    if !valid_id(&id) {
        return Err(ApiError::not_found("voice satellite"));
    }
    let patch = body(request)?;
    if patch.name.is_none()
        && patch.room.is_none()
        && patch.spotify_device_id.is_none()
        && patch.spotify_bridge_enabled.is_none()
        && patch.vault_access.is_none()
    {
        return Err(ApiError::invalid(
            "at least one of name, room, spotify_device_id, spotify_bridge_enabled or vault_access must be given",
        ));
    }
    to_completion(async move {
        let _ordered = state.satellites.write.lock().await;
        let current = read_config(&state.store, &id)
            .await?
            .ok_or_else(|| ApiError::not_found("voice satellite"))?;
        let name = patch.name.as_deref().map_or(current.name(), str::trim);
        let room = match &patch.room {
            None => current.room(),
            Some(room) => room.as_deref().map(str::trim),
        };
        let spotify_device_id = match &patch.spotify_device_id {
            None => current.spotify_device_id(),
            Some(dev) => dev
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        };
        let spotify_bridge_enabled = patch
            .spotify_bridge_enabled
            .unwrap_or_else(|| current.spotify_bridge_enabled());
        let vault_access = patch.vault_access.unwrap_or_else(|| current.vault_access());
        let updated = current
            .with_labels(name, room)
            .and_then(|cfg| cfg.with_spotify(spotify_device_id, spotify_bridge_enabled))
            .map(|cfg| cfg.with_vault_access(vault_access))
            .map_err(|err| config_error(&err))?;
        let sealed = updated.to_vault_bytes().map_err(|err| config_error(&err))?;
        state.store.put_secret(&vault_key(&id), &sealed).await?;
        drop(sealed);
        state.satellites.relabel(&updated);
        state.satellites.sync_librespot(&updated).await;
        audit(&state, actor, "satellite_updated", &id).await?;
        let status = state.satellites.status_of(&id);
        let librespot_available = state.satellites.librespot_available();
        Ok(Json(public_view(&updated, &status, librespot_available)))
    })
    .await
}

/// `DELETE /satellites/:id`: stops the supervisor and wipes the satellite from the vault.
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<String>,
) -> Result<Json<Value>, ApiError> {
    this_machine_only(actor)?;
    if !valid_id(&id) {
        return Err(ApiError::not_found("voice satellite"));
    }
    to_completion(async move {
        let _ordered = state.satellites.write.lock().await;
        let stopped = state.satellites.stop(&id).await;
        let existed = state.store.delete_secret(&vault_key(&id)).await?;
        if !existed && !stopped {
            return Err(ApiError::not_found("voice satellite"));
        }
        audit(&state, actor, "satellite_removed", &id).await?;
        info!(%id, "voice satellite removed");
        Ok(Json(json!({ "deleted": true, "id": id })))
    })
    .await
}

/// `POST /satellites/:id/test-chime`: plays a short synthesized chime over the live session.
pub async fn test_chime(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<String>,
) -> Result<impl IntoResponse, ApiError> {
    this_machine_only(actor)?;
    if !valid_id(&id) {
        return Err(ApiError::not_found("voice satellite"));
    }
    let not_connected = || {
        ApiError::new(
            StatusCode::CONFLICT,
            "not_connected",
            "The voice satellite is not connected right now.",
        )
    };
    let (control, connected) = state
        .satellites
        .control(&id)
        .ok_or_else(|| ApiError::not_found("voice satellite"))?;
    if !connected {
        return Err(not_connected());
    }
    let (reply, started) = oneshot::channel();
    control
        .send(Control::Chime(reply))
        .await
        .map_err(|_| not_connected())?;
    match tokio::time::timeout(CHIME_START_TIMEOUT, started).await {
        Ok(Ok(Ok(()))) => Ok((StatusCode::ACCEPTED, Json(json!({ "status": "playing" })))),
        Ok(Ok(Err(_busy))) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "busy",
            "The voice satellite is answering right now. Try again in a moment.",
        )),
        _ => Err(not_connected()),
    }
}

/// `POST /satellites/:id/test-media`: plays a pure-Rust 400 ms dual-tone sine chime WAV in RAM
/// via the satellite's discovered ESPHome `media_player` entity (loopback-only).
pub async fn test_media(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<String>,
) -> Result<impl IntoResponse, ApiError> {
    this_machine_only(actor)?;
    if !valid_id(&id) {
        return Err(ApiError::not_found("voice satellite"));
    }
    let not_connected = || {
        ApiError::new(
            StatusCode::CONFLICT,
            "not_connected",
            "The voice satellite is not connected right now.",
        )
    };
    let (control, connected) = state
        .satellites
        .control(&id)
        .ok_or_else(|| ApiError::not_found("voice satellite"))?;
    if !connected {
        return Err(not_connected());
    }
    let (reply, started) = oneshot::channel();
    control
        .send(Control::TestMedia(reply))
        .await
        .map_err(|_| not_connected())?;
    match tokio::time::timeout(CHIME_START_TIMEOUT, started).await {
        Ok(Ok(Ok(()))) => Ok((StatusCode::ACCEPTED, Json(json!({ "status": "playing" })))),
        Ok(Ok(Err("no_media_player"))) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "media_player_unavailable",
            "This satellite does not expose an ESPHome media_player entity.",
        )),
        Ok(Ok(Err("lan_unavailable"))) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "lan_audio_unavailable",
            "Could not bind a private LAN interface to stream test audio to this satellite.",
        )),
        _ => Err(not_connected()),
    }
}
