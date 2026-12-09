//! `POST /api/v1/audio/memo`: Lane-2 voice memos (Issue #7b).
//!
//! Quick dictation (Lane 1) needs no route of its own: the phone keyboard's dictation types into the
//! chat and capture routes. Long or private memos are uploaded here as audio, decoded in RAM by
//! `core-audio`, transcribed by the local ASR engine and stored as `raw_captures` under
//! [`DomainTag::Audio`]. Nothing is written to disk but the transcripts.
//!
//! The request names its format in `Content-Type`:
//!
//! | Content-Type | Format |
//! |---|---|
//! | `audio/wav` (`audio/wave`, `audio/x-wav`) | 16-bit PCM WAV, mono or stereo, 8–48 kHz |
//! | `audio/l16; rate=16000` | raw 16 kHz mono PCM, big-endian as RFC 2586 says |
//! | `audio/l16; rate=16000; endianness=little-endian` | the same, little-endian |
//! | `audio/ogg` (`audio/opus`, `; codecs=opus`) | Ogg/Opus, only if the daemon has an Opus codec |
//!
//! `X-Audio-Source: user_mic | meeting_feed` (default `user_mic`) sets the trust of the captures:
//! a recorded meeting holds other people's words and is stored as `UntrustedExternal`.
//!
//! The body may be up to [`MAX_AUDIO_MEMO_BYTES`], so this route has its own body limit in
//! [`crate::app`], [`crate::remote_app`] and [`crate::rpc`]; every other route keeps the small one.
//!
//! `POST /api/v1/audio/tts` (Issue #11b, this machine only) speaks a reply through the local
//! text-to-speech server: `{ text, voice?, speed? }` in, `audio/wav` out. The text is stripped of
//! markdown, cut into sentence chunks and synthesized chunk by chunk by [`LocalHttpTtsEngine`].

use std::{fmt, sync::Arc};

use async_trait::async_trait;
use axum::{
    body::Bytes,
    extract::{FromRequest, Request, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use core_audio::{
    builtin_decoder, concat_wav_pcm16, pack_chunks, strip_markdown_for_speech,
    transcribe_memo_ephemeral, AsrEngine, AudioError, AudioMemoFormat, AudioPipeline,
    AudioPipelineConfig, AudioResult, AudioSource, EphemeralTranscriptSummary, LocalHttpTtsEngine,
    MemoIngestSummary, OpusDecoderFactory, SentenceChunker, VadEngine, DEFAULT_SENTENCE_MAX_CHARS,
    MAX_AUDIO_MEMO_BYTES, MAX_TTS_INPUT_CHARS,
};
use core_store::{AuditStore, RawCaptureStore};
use core_types::DomainTag;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Semaphore;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson},
    records::audit_event,
    to_completion, AppState,
};

/// Header naming where a memo's audio came from.
pub const AUDIO_SOURCE_HEADER: &str = "x-audio-source";

/// Memos transcribed at once. ASR is CPU-bound, and each memo holds its decoded chunks in RAM.
const MAX_RUNNING_MEMOS: usize = 1;
/// Memos admitted at once, daemon-wide: the one being transcribed plus those waiting for it, each
/// holding up to [`MAX_AUDIO_MEMO_BYTES`]. Further uploads are refused with `429` before their body
/// is read.
pub const MAX_ADMITTED_MEMOS: usize = 2;

/// Runs one memo through a fresh pipeline. Object-safe face of the generic [`AudioPipeline`].
#[async_trait]
trait MemoTranscriber: Send + Sync {
    async fn transcribe(
        &self,
        format: AudioMemoFormat,
        memo: &[u8],
        source: AudioSource,
        received_at: DateTime<Utc>,
    ) -> AudioResult<MemoIngestSummary>;

    fn transcribe_ephemeral(
        &self,
        format: AudioMemoFormat,
        memo: &[u8],
        received_at: DateTime<Utc>,
    ) -> AudioResult<EphemeralTranscriptSummary>;
}

struct PipelineTranscriber<V, A> {
    config: AudioPipelineConfig,
    vad: V,
    asr: Arc<A>,
    store: Arc<dyn RawCaptureStore>,
    opus: Option<Arc<dyn OpusDecoderFactory>>,
}

#[async_trait]
impl<V, A> MemoTranscriber for PipelineTranscriber<V, A>
where
    V: VadEngine + Clone + Sync + 'static,
    A: AsrEngine + 'static,
{
    async fn transcribe(
        &self,
        format: AudioMemoFormat,
        memo: &[u8],
        source: AudioSource,
        received_at: DateTime<Utc>,
    ) -> AudioResult<MemoIngestSummary> {
        // A pipeline per memo: its dedup window and segmenters see only this memo, and its summary
        // lists only this memo's captures.
        let mut pipeline = AudioPipeline::new(
            self.config.clone(),
            self.vad.clone(),
            Arc::clone(&self.asr),
            Arc::clone(&self.store),
        )?;
        let decoder = builtin_decoder(format, self.opus.clone());
        pipeline
            .ingest_memo(decoder.as_ref(), memo, source, received_at)
            .await
    }

    fn transcribe_ephemeral(
        &self,
        format: AudioMemoFormat,
        memo: &[u8],
        received_at: DateTime<Utc>,
    ) -> AudioResult<EphemeralTranscriptSummary> {
        let decoder = builtin_decoder(format, self.opus.clone());
        transcribe_memo_ephemeral(
            &self.config.segmenter,
            self.vad.clone(),
            self.asr.as_ref(),
            decoder.as_ref(),
            memo,
            received_at,
        )
    }
}

/// Local speech-to-text for uploaded memos. Without one in [`AppState`], the route answers `503`.
#[derive(Clone)]
pub struct AudioMemoService {
    transcriber: Arc<dyn MemoTranscriber>,
    has_opus: bool,
    /// Taken before the body is read, released once the memo is answered or dropped.
    admission: Arc<Semaphore>,
    /// Taken by the memo being transcribed.
    running: Arc<Semaphore>,
}

impl fmt::Debug for AudioMemoService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioMemoService")
            .field("has_opus", &self.has_opus)
            .finish_non_exhaustive()
    }
}

impl AudioMemoService {
    /// `vad` is cloned for every memo. `opus` is the native Opus codec, if this build has one;
    /// without it Ogg/Opus memos are refused with `415`.
    pub fn new<V, A>(
        config: AudioPipelineConfig,
        vad: V,
        asr: Arc<A>,
        store: Arc<dyn RawCaptureStore>,
        opus: Option<Arc<dyn OpusDecoderFactory>>,
    ) -> AudioResult<Self>
    where
        V: VadEngine + Clone + Sync + 'static,
        A: AsrEngine + 'static,
    {
        config.validate()?;
        Ok(Self {
            has_opus: opus.is_some(),
            transcriber: Arc::new(PipelineTranscriber {
                config,
                vad,
                asr,
                store,
                opus,
            }),
            admission: Arc::new(Semaphore::new(MAX_ADMITTED_MEMOS)),
            running: Arc::new(Semaphore::new(MAX_RUNNING_MEMOS)),
        })
    }

    /// Memos admitted right now: being received, waiting, or being transcribed.
    #[must_use]
    pub fn memos_admitted(&self) -> usize {
        MAX_ADMITTED_MEMOS - self.admission.available_permits()
    }

    fn decodes(&self, format: AudioMemoFormat) -> bool {
        format != AudioMemoFormat::OpusOgg || self.has_opus
    }

    /// Issue #92: transcribes a voice satellite's 16 kHz mono WAV in RAM only, like
    /// `POST /audio/transcribe` (nothing is stored), and one at a time with the memos
    /// ([`MAX_RUNNING_MEMOS`]). The WAV is wiped when the transcription ends.
    ///
    /// The running permit moves into the blocking job (review S1): a satellite barge-in drops this
    /// future, but the CPU-bound transcription it started keeps running on its blocking thread, so
    /// the slot is freed only when that job really ends, never while it still holds the engine.
    pub(crate) async fn transcribe_wav_in_ram(
        &self,
        wav: Zeroizing<Vec<u8>>,
    ) -> AudioResult<Zeroizing<String>> {
        let turn = Arc::clone(&self.running)
            .acquire_owned()
            .await
            .map_err(|_| AudioError::AsrError("transcription queue closed".to_owned()))?;
        let transcriber = Arc::clone(&self.transcriber);
        let received_at = Utc::now();
        let summary = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            let result =
                transcriber.transcribe_ephemeral(AudioMemoFormat::WavPcm16, &wav, received_at);
            drop(wav);
            result
        })
        .await
        .map_err(|_| AudioError::AsrError("transcription panicked".to_owned()))??;
        let mut transcripts = summary.transcripts;
        let text = Zeroizing::new(transcripts.join(" "));
        transcripts.iter_mut().for_each(Zeroize::zeroize);
        Ok(text)
    }
}

/// Maps `Content-Type` to a memo format. `None` for anything else.
fn memo_format(headers: &HeaderMap) -> Option<AudioMemoFormat> {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let mut parts = value.split(';').map(str::trim);
    let essence = parts.next()?.to_ascii_lowercase();
    let mut params = Vec::new();
    for part in parts.filter(|part| !part.is_empty()) {
        let (name, value) = part.split_once('=')?;
        let value = value.trim().trim_matches('"').to_ascii_lowercase();
        params.push((name.trim().to_ascii_lowercase(), value));
    }
    let param = |name: &str| {
        params
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    match essence.as_str() {
        "audio/wav" | "audio/wave" | "audio/x-wav" | "audio/vnd.wave" => {
            Some(AudioMemoFormat::WavPcm16)
        }
        "audio/l16" => {
            // RFC 2586: `rate` is required; one channel unless `channels` says otherwise.
            if param("rate")? != "16000" || param("channels").is_some_and(|c| c != "1") {
                return None;
            }
            match param("endianness") {
                None | Some("big-endian") => Some(AudioMemoFormat::RawPcm16Be16k),
                Some("little-endian") => Some(AudioMemoFormat::RawPcm16Le16k),
                Some(_) => None,
            }
        }
        "audio/ogg" | "audio/opus" => match param("codecs") {
            None | Some("opus") => Some(AudioMemoFormat::OpusOgg),
            Some(_) => None,
        },
        _ => None,
    }
}

/// Reads `X-Audio-Source`. `Err` if it is repeated or names anything but the two memo sources.
fn memo_source(headers: &HeaderMap) -> Result<AudioSource, ApiError> {
    let mut values = headers.get_all(AUDIO_SOURCE_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(AudioSource::UserMic);
    };
    let invalid = || ApiError::invalid("X-Audio-Source must be user_mic or meeting_feed");
    if values.next().is_some() {
        return Err(invalid());
    }
    match value.to_str().map(str::trim) {
        Ok("user_mic") => Ok(AudioSource::UserMic),
        Ok("meeting_feed") => Ok(AudioSource::MeetingFeed),
        _ => Err(invalid()),
    }
}

fn too_large() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "invalid_request",
        "The request body is too large.",
    )
}

fn unsupported(message: impl Into<String>) -> ApiError {
    ApiError::new(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "unsupported_media_type",
        message,
    )
}

/// Client-facing error for a memo that could not be ingested. Never contains audio or transcripts.
fn memo_error(err: &AudioError) -> ApiError {
    match err {
        AudioError::MalformedMemo(_) | AudioError::InvalidSampleRate { .. } => {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid_audio", err.to_string())
        }
        AudioError::UnsupportedMemoFormat(_) => unsupported(err.to_string()),
        AudioError::MemoTooLarge { .. } => too_large(),
        AudioError::MemoTooLong { .. } => ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "audio_too_long",
            err.to_string(),
        ),
        _ => ApiError::internal(err),
    }
}

/// Copies the body into memory we wipe, and wipes the transport's copy where we hold the only
/// reference to it. Buffers inside the HTTP stack are beyond reach; this is best effort.
fn take_body(body: Bytes) -> Zeroizing<Vec<u8>> {
    let memo = Zeroizing::new(body.to_vec());
    if let Ok(mut original) = body.try_into_mut() {
        original.zeroize();
    }
    memo
}

/// Checks everything that needs no body first, so refused uploads are never buffered.
pub async fn memo(State(state): State<AppState>, actor: Actor, request: Request) -> Response {
    match receive(state, actor, request, false).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

/// Ephemeral voice transcription (`POST /api/v1/audio/transcribe`): runs the same RAM-only
/// segmenter, ASR engine, and deterministic tidying as [`memo`] **without** writing to
/// `raw_captures`, returning `{ text, duration_ms, segments }`.
pub async fn transcribe(State(state): State<AppState>, actor: Actor, request: Request) -> Response {
    match receive(state, actor, request, true).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn receive(
    state: AppState,
    actor: Actor,
    request: Request,
    ephemeral: bool,
) -> Result<Response, ApiError> {
    let Some(service) = state.audio_service() else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "audio_unavailable",
            "This daemon has no local speech-to-text engine configured.",
        ));
    };
    let format = memo_format(request.headers()).ok_or_else(|| {
        unsupported("Content-Type must be audio/wav, audio/l16; rate=16000 or audio/ogg")
    })?;
    if !service.decodes(format) {
        return Err(unsupported(
            "Ogg/Opus memos need a native Opus decoder, which this daemon lacks.",
        ));
    }
    let source = memo_source(request.headers())?;
    let declared_len = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared_len.is_some_and(|len| len > MAX_AUDIO_MEMO_BYTES as u64) {
        return Err(too_large());
    }
    // Bounds the memo buffers held daemon-wide, whoever sends them and however they are cancelled.
    let admitted = Arc::clone(&service.admission)
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                "Too many voice memos are being processed. Try again shortly.",
            )
        })?;
    let body = match Bytes::from_request(request, &()).await {
        Ok(body) => body,
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return Err(too_large())
        }
        Err(_) => return Err(ApiError::invalid("the request body is incomplete")),
    };
    let memo = take_body(body);
    if memo.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_audio",
            "The memo is empty.",
        ));
    }

    // Waits outside `to_completion`: a memo cancelled while it waits (device reset, hang-up) is
    // dropped here, wiping its buffer and freeing its admission, and is never transcribed.
    let turn = Arc::clone(&service.running)
        .acquire_owned()
        .await
        .map_err(|_| ApiError::internal("memo queue closed"))?;

    // Once transcription starts it runs to its end even if the client hangs up, so the audit log
    // matches what was processed or stored.
    to_completion(async move {
        let _admitted = admitted;
        let _turn = turn;
        let bytes = memo.len();
        let received_at = Utc::now();
        let transcriber = Arc::clone(&service.transcriber);
        let trust = source.trust_taint();

        if ephemeral {
            let result = tokio::task::spawn_blocking(move || {
                let result = transcriber.transcribe_ephemeral(format, &memo, received_at);
                drop(memo);
                result
            })
            .await
            .map_err(|_| ApiError::internal("audio transcription panicked"))?;

            let (outcome, detail) = match &result {
                Ok(summary) => (
                    "transcribed",
                    json!({
                        "format": format.as_str(),
                        "source": source.as_str(),
                        "bytes": bytes,
                        "duration_ms": summary.decoded_duration_ms,
                        "segments": summary.segments_transcribed,
                        "asr_errors": summary.asr_errors,
                    }),
                ),
                Err(err) => (
                    "rejected",
                    json!({
                        "format": format.as_str(),
                        "source": source.as_str(),
                        "bytes": bytes,
                        "error": error_kind(err),
                    }),
                ),
            };
            let mut event = audit_event(actor, "audio_transcribe", outcome, detail);
            event.domains.insert(DomainTag::Audio);
            event.trust = trust;
            state.store.append_audit_event(&event).await?;

            let summary = result.map_err(|err| memo_error(&err))?;
            return Ok(Json(json!({
                "text": summary.transcripts.join("\n"),
                "duration_ms": summary.decoded_duration_ms,
                "segments": summary.segments_transcribed,
            }))
            .into_response());
        }

        let handle = tokio::runtime::Handle::current();
        // ASR is CPU-bound and may block for seconds per segment, so it runs off the async workers.
        let result = tokio::task::spawn_blocking(move || {
            let result =
                handle.block_on(transcriber.transcribe(format, &memo, source, received_at));
            drop(memo);
            result
        })
        .await
        .map_err(|_| ApiError::internal("memo transcription panicked"))?;

        let (outcome, detail) = match &result {
            Ok(summary) => (
                "ingested",
                json!({
                    "format": format.as_str(),
                    "source": source.as_str(),
                    "bytes": bytes,
                    "decoded_duration_ms": summary.decoded_duration_ms,
                    "segments_transcribed": summary.segments_transcribed,
                    "asr_errors": summary.asr_errors,
                    "captures_persisted": summary.captures_persisted,
                }),
            ),
            Err(err) => (
                "rejected",
                json!({
                    "format": format.as_str(),
                    "source": source.as_str(),
                    "bytes": bytes,
                    "error": error_kind(err),
                }),
            ),
        };
        let mut event = audit_event(actor, "audio_memo", outcome, detail);
        event.domains.insert(DomainTag::Audio);
        event.trust = trust;
        state.store.append_audit_event(&event).await?;

        let summary = result.map_err(|err| memo_error(&err))?;
        Ok(Json(json!({
            "format": summary.format.as_str(),
            "source": summary.source.as_str(),
            "trust": trust,
            "decoded_duration_ms": summary.decoded_duration_ms,
            "segments_transcribed": summary.segments_transcribed,
            "asr_errors": summary.asr_errors,
            "captures_persisted": summary.captures_persisted,
            "capture_ids": summary.capture_ids,
            "transcript": summary.transcripts.join("\n"),
        }))
        .into_response())
    })
    .await
}

/// Error class for the audit log: no message text, which could quote the input.
fn error_kind(err: &AudioError) -> &'static str {
    match err {
        AudioError::MalformedMemo(_) => "malformed",
        AudioError::UnsupportedMemoFormat(_) => "unsupported_format",
        AudioError::MemoTooLarge { .. } => "too_large",
        AudioError::MemoTooLong { .. } => "too_long",
        AudioError::InvalidSampleRate { .. } => "invalid_sample_rate",
        AudioError::Store(_) => "store",
        _ => "internal",
    }
}

/// Spoken replies synthesized at once, daemon-wide. Further requests are refused with `429`.
pub const MAX_RUNNING_TTS: usize = 2;
/// Largest WAV answered by `POST /audio/tts`: [`MAX_TTS_INPUT_CHARS`] of speech at 24 kHz is
/// about 13 MiB.
pub const MAX_TTS_RESPONSE_BYTES: usize = 24 * 1024 * 1024;

/// Local text-to-speech for spoken replies. Without one in [`AppState`], `/audio/tts` answers `503`.
#[derive(Clone)]
pub struct TtsService {
    engine: Arc<LocalHttpTtsEngine>,
    running: Arc<Semaphore>,
}

impl fmt::Debug for TtsService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TtsService")
            .field("engine", &self.engine)
            .finish_non_exhaustive()
    }
}

impl TtsService {
    #[must_use]
    pub fn new(engine: LocalHttpTtsEngine) -> Self {
        Self {
            engine: Arc::new(engine),
            running: Arc::new(Semaphore::new(MAX_RUNNING_TTS)),
        }
    }

    #[must_use]
    pub(crate) fn default_voice(&self) -> &str {
        self.engine.voice()
    }

    #[must_use]
    pub(crate) fn default_speed(&self) -> f32 {
        self.engine.speed()
    }
}

impl TtsService {
    /// Issue #92 / #108a: speaks one sentence for a voice satellite, waiting for a slot among
    /// [`MAX_RUNNING_TTS`] instead of refusing (a satellite turn has nobody to retry). Uses the
    /// caller-provided `voice`/`speed` overrides when present, else the engine's defaults.
    pub(crate) async fn synthesize_sentence(
        &self,
        text: &str,
        voice: Option<&str>,
        speed: Option<f32>,
    ) -> AudioResult<Zeroizing<Vec<u8>>> {
        let _slot = Arc::clone(&self.running)
            .acquire_owned()
            .await
            .map_err(|_| AudioError::TtsError("speech queue closed".to_owned()))?;
        self.engine.synthesize(text, voice, speed).await
    }
}

/// Body of `POST /audio/tts`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TtsRequest {
    pub text: String,
    pub voice: Option<String>,
    pub speed: Option<f32>,
}

/// Splits stripped text into sentence chunks packed up to the chunker's limit.
pub(crate) fn speech_chunks(spoken: &str) -> Vec<String> {
    let mut chunker = SentenceChunker::new(DEFAULT_SENTENCE_MAX_CHARS);
    let mut chunks = chunker.push(spoken);
    chunks.extend(chunker.finish());
    pack_chunks(chunks, DEFAULT_SENTENCE_MAX_CHARS)
}

/// `POST /api/v1/audio/tts`: speaks `text` through the local TTS server and answers `audio/wav`.
/// Nothing is stored. Errors name the failure class, never the text.
pub async fn tts(
    State(state): State<AppState>,
    ApiJson(request): ApiJson<TtsRequest>,
) -> Result<Response, ApiError> {
    let Some(service) = state.tts_service() else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "tts_unavailable",
            "This daemon has no local text-to-speech engine configured.",
        ));
    };
    let text = Zeroizing::new(request.text);
    if text.chars().count() > MAX_TTS_INPUT_CHARS {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request",
            format!("text must be at most {MAX_TTS_INPUT_CHARS} characters"),
        ));
    }
    let external_tts = crate::setup::lock_voice(&state)
        .tts
        .as_ref()
        .is_some_and(|endpoint| endpoint.source != crate::discovery::VoiceSource::Managed);
    if let Some(voice) = &request.voice {
        let trimmed = voice.trim();
        if external_tts {
            core_audio::validate_tts_voice(trimmed)
                .map_err(|err| ApiError::invalid(err.to_string()))?;
        } else {
            let pack_voices = state.setup.installed_pack_voices();
            core_voice::validate_kokoro_voice_id(trimmed, pack_voices.as_deref())
                .map_err(|err| ApiError::invalid(err.to_string()))?;
        }
    }
    if let Some(speed) = request.speed {
        core_voice::validate_kokoro_speed(speed)
            .map_err(|err| ApiError::invalid(err.to_string()))?;
    }
    let saved = if state.setup.managed.audio {
        crate::setup::TtsPrefs::default()
    } else {
        state.setup.tts_prefs()
    };
    let effective_voice = request
        .voice
        .as_deref()
        .map(str::trim)
        .or(saved.voice.as_deref())
        .or_else(|| (!state.setup.managed.audio).then_some(core_voice::DEFAULT_TTS_VOICE));
    let effective_speed = request
        .speed
        .or(saved.speed)
        .or_else(|| (!state.setup.managed.audio).then_some(core_voice::DEFAULT_KOKORO_SPEED));
    let spoken = Zeroizing::new(strip_markdown_for_speech(&text));
    drop(text);
    let chunks = speech_chunks(&spoken);
    if chunks.is_empty() {
        return Err(ApiError::invalid("there is nothing to speak"));
    }
    let _turn = Arc::clone(&service.running)
        .try_acquire_owned()
        .map_err(|_| {
            ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                "Too many spoken replies are being prepared. Try again shortly.",
            )
        })?;

    tracing::debug!(
        voice = effective_voice.unwrap_or(service.default_voice()),
        speed_bucket = core_voice::speed_bucket(effective_speed.unwrap_or(service.default_speed())),
        chunks = chunks.len(),
        "synthesizing spoken reply"
    );

    let mut parts = Vec::with_capacity(chunks.len());
    for chunk in chunks.into_iter().map(Zeroizing::new) {
        let audio = service
            .engine
            .synthesize(&chunk, effective_voice, effective_speed)
            .await
            .map_err(|err| tts_error(&err))?;
        parts.push(audio);
    }
    let wav = if parts.len() == 1 {
        parts.pop().unwrap_or_default()
    } else {
        concat_wav_pcm16(&parts, MAX_TTS_RESPONSE_BYTES).map_err(|err| tts_error(&err))?
    };
    drop(parts);
    let body = axum::body::Body::from(wav.to_vec());
    drop(wav);
    Ok((
        [
            (header::CONTENT_TYPE, "audio/wav"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response())
}

/// Client-facing error for a failed synthesis. Messages carry the failure class only.
fn tts_error(err: &AudioError) -> ApiError {
    match err {
        AudioError::InvalidConfig(_) => ApiError::invalid(err.to_string()),
        AudioError::TtsError(_) => {
            ApiError::new(StatusCode::BAD_GATEWAY, "tts_failed", err.to_string())
        }
        _ => ApiError::internal(err),
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn with(name: header::HeaderName, value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_str(value).expect("header"));
        headers
    }

    #[test]
    fn content_types_map_to_formats() {
        let cases = [
            ("audio/wav", Some(AudioMemoFormat::WavPcm16)),
            ("Audio/X-WAV", Some(AudioMemoFormat::WavPcm16)),
            (
                "audio/l16; rate=16000",
                Some(AudioMemoFormat::RawPcm16Be16k),
            ),
            (
                "audio/L16;rate=16000;channels=1;endianness=little-endian",
                Some(AudioMemoFormat::RawPcm16Le16k),
            ),
            ("audio/ogg; codecs=opus", Some(AudioMemoFormat::OpusOgg)),
            ("audio/ogg", Some(AudioMemoFormat::OpusOgg)),
            ("audio/l16", None),
            ("audio/l16; rate=44100", None),
            ("audio/l16; rate=16000; channels=2", None),
            ("audio/l16; rate=16000; endianness=middle", None),
            ("audio/ogg; codecs=vorbis", None),
            ("audio/mpeg", None),
            ("application/json", None),
            ("audio/wav; junk", None),
        ];
        for (value, expected) in cases {
            assert_eq!(
                memo_format(&with(header::CONTENT_TYPE, value)),
                expected,
                "{value}"
            );
        }
        assert_eq!(memo_format(&HeaderMap::new()), None);
    }

    /// Speech-to-text that holds every transcription until it is opened (bounded, so a
    /// regression fails instead of hanging).
    #[derive(Default)]
    struct GatedAsr {
        calls: std::sync::atomic::AtomicUsize,
        open: std::sync::Mutex<bool>,
        opened: std::sync::Condvar,
    }

    impl AsrEngine for GatedAsr {
        fn transcribe(&self, pcm_16k: &[f32]) -> AudioResult<core_audio::TranscriptResult> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let open = self.open.lock().expect("gate");
            let _open = self
                .opened
                .wait_timeout_while(open, std::time::Duration::from_secs(30), |open| !*open)
                .expect("gate");
            Ok(core_audio::TranscriptResult {
                text: "hello".to_owned(),
                language: None,
                confidence: Some(0.9),
                duration_ms: (pcm_16k.len() / 16) as u64,
            })
        }

        fn model_name(&self) -> &str {
            "gated"
        }
    }

    async fn until(mut done: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "timed out");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Issue #92 review S1: a satellite barge-in drops `transcribe_wav_in_ram` while the blocking
    /// STT job it started is still running. The single transcription slot must stay taken until
    /// that job really ends, or a second transcription would run beside it on the CPU.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_satellite_transcription_keeps_the_slot_until_the_engine_returns() {
        let asr = Arc::new(GatedAsr::default());
        let store = Arc::new(
            core_store::SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([5; 32]))
                .expect("store"),
        );
        let service = AudioMemoService::new(
            AudioPipelineConfig::default(),
            core_audio::EnergyVad::default(),
            Arc::clone(&asr),
            store as Arc<dyn RawCaptureStore>,
            None,
        )
        .expect("service");
        let tone: Vec<i16> = (0..32_000)
            .map(|i| {
                let t = i as f32 / 16_000.0;
                ((2.0 * std::f32::consts::PI * 330.0 * t).sin() * 11_000.0) as i16
            })
            .collect();
        let wav = core_satellites::audio::pcm16_wav(&tone, 16_000);
        let turn = {
            let service = service.clone();
            tokio::spawn(async move { service.transcribe_wav_in_ram(wav).await })
        };
        until(|| asr.calls.load(std::sync::atomic::Ordering::SeqCst) > 0).await;
        // Barge-in: the turn is aborted while the engine is busy.
        turn.abort();
        assert!(turn.await.is_err_and(|err| err.is_cancelled()));
        assert_eq!(
            service.running.available_permits(),
            0,
            "the slot stays taken while the blocking transcription still runs"
        );
        *asr.open.lock().expect("gate") = true;
        asr.opened.notify_all();
        until(|| service.running.available_permits() == MAX_RUNNING_MEMOS).await;
    }

    #[test]
    fn audio_source_header_defaults_to_the_microphone() {
        assert_eq!(
            memo_source(&HeaderMap::new()).ok(),
            Some(AudioSource::UserMic)
        );
        let name = header::HeaderName::from_static(AUDIO_SOURCE_HEADER);
        assert_eq!(
            memo_source(&with(name.clone(), "meeting_feed")).ok(),
            Some(AudioSource::MeetingFeed)
        );
        for bad in ["system_loopback", "USER_MIC", ""] {
            assert!(memo_source(&with(name.clone(), bad)).is_err(), "{bad}");
        }
    }
}
