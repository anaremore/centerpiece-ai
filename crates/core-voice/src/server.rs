//! The sidecar's OpenAI-compatible HTTP server, on loopback only.
//!
//! - `GET /health` → `{"status":"ok"}`
//! - `GET /v1/models` → the installed models ([`PARAKEET_MODEL_ID`], [`KOKORO_MODEL_ID`])
//! - `GET /v1/audio/voices` → `{"voices":[…]}` (only with text-to-speech installed)
//! - `POST /v1/audio/transcriptions` → `{"text":…}` from a multipart WAV of at most
//!   [`MAX_TRANSCRIPTION_BYTES`]
//! - `POST /v1/audio/speech` → a 24 kHz mono WAV
//!
//! Requests must name a loopback host (`127.0.0.1`, `[::1]` or `localhost`) and carry no `Origin`,
//! so that no web page can reach the server, not even through DNS rebinding. One transcription and
//! one synthesis run at a time; audio is held in [`Zeroizing`] buffers and never written to disk.

use std::{
    io::Write as _,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Multipart, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use core_audio::{MAX_TTS_AUDIO_BYTES, MAX_TTS_INPUT_CHARS};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Semaphore;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::{
    catalog::{
        kokoro_voices_for_pack, validate_kokoro_speed, DEFAULT_KOKORO_SPEED,
    },
    decode_wav_16k, encode_wav_pcm16_mono,
    layout::{VoiceComponent, VoiceLayout},
    parse_voice_mix, KokoroEngine, ParakeetEngine, PiperEngine, SpeechToText, TextToSpeech,
    VoiceError, VoiceResult, DEFAULT_TTS_VOICE, PIPER_DEFAULT_VOICE,
};

/// The speech-to-text model id in `/v1/models` (`discovery` counts `parakeet` as speech-to-text).
pub const PARAKEET_MODEL_ID: &str = "parakeet-tdt-0.6b-v3";
/// The text-to-speech model id in `/v1/models` (`discovery` counts `kokoro` as text-to-speech).
pub const KOKORO_MODEL_ID: &str = "kokoro-82m";
/// Largest WAV file accepted for one transcription (the daemon's voice memo limit).
pub const MAX_TRANSCRIPTION_BYTES: usize = core_audio::MAX_AUDIO_MEMO_BYTES;
/// Largest `POST /v1/audio/speech` body.
pub const MAX_SPEECH_BODY_BYTES: usize = 64 * 1024;
/// The line the sidecar prints on standard output once it listens: `READY http://127.0.0.1:<port>`.
pub const READY_PREFIX: &str = "READY ";

/// Room for the multipart framing and the small fields around the file.
const MULTIPART_OVERHEAD: usize = 64 * 1024;
const MAX_FORM_FIELDS: usize = 16;
const MAX_TEXT_FIELD_BYTES: usize = 1024;
const MAX_MODEL_CHARS: usize = 128;
/// How long a request waits for the engine another request is using.
const QUEUE_WAIT: Duration = Duration::from_secs(60);

type SharedStt = Arc<StdMutex<Box<dyn SpeechToText>>>;
type SharedTts = Arc<StdMutex<Box<dyn TextToSpeech>>>;

/// What the handlers share: the engines that are installed, each behind a single permit.
#[derive(Clone)]
pub struct VoiceServerState {
    stt: Option<SharedStt>,
    tts: Option<SharedTts>,
    fast_tts: Option<SharedTts>,
    voices: Arc<Vec<String>>,
    tts_rate: u32,
    fast_tts_rate: u32,
    stt_permit: Arc<Semaphore>,
    tts_permit: Arc<Semaphore>,
    fast_tts_permit: Arc<Semaphore>,
}

impl VoiceServerState {
    #[must_use]
    pub fn new(stt: Option<Box<dyn SpeechToText>>, tts: Option<Box<dyn TextToSpeech>>) -> Self {
        let voices = tts.as_ref().map(|tts| tts.voices()).unwrap_or_default();
        let tts_rate = tts.as_ref().map_or(0, |tts| tts.sample_rate_hz());
        Self {
            stt: stt.map(|stt| Arc::new(StdMutex::new(stt))),
            tts: tts.map(|tts| Arc::new(StdMutex::new(tts))),
            fast_tts: None,
            voices: Arc::new(voices),
            tts_rate,
            fast_tts_rate: 0,
            stt_permit: Arc::new(Semaphore::new(1)),
            tts_permit: Arc::new(Semaphore::new(1)),
            fast_tts_permit: Arc::new(Semaphore::new(1)),
        }
    }

    /// Attaches an optional fast CPU TTS engine (e.g. Piper VITS ONNX) used for the default voice
    /// and `piper_lessac` requests (~30-40x faster than CPU Kokoro, 0 MB GPU VRAM).
    #[must_use]
    pub fn with_fast_tts(mut self, fast_tts: Option<Box<dyn TextToSpeech>>) -> Self {
        if let Some(engine) = fast_tts {
            let mut voices = (*self.voices).clone();
            for v in engine.voices() {
                if !voices.contains(&v) {
                    voices.push(v);
                }
            }
            self.voices = Arc::new(voices);
            self.fast_tts_rate = engine.sample_rate_hz();
            self.fast_tts = Some(Arc::new(StdMutex::new(engine)));
        }
        self
    }
}

/// The sidecar's routes, behind the loopback host check.
pub fn router(state: VoiceServerState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/models", get(models))
        .route("/v1/audio/voices", get(voices))
        .route(
            "/v1/audio/transcriptions",
            post(transcriptions).layer(DefaultBodyLimit::max(
                MAX_TRANSCRIPTION_BYTES + MULTIPART_OVERHEAD,
            )),
        )
        .route(
            "/v1/audio/speech",
            post(speech).layer(DefaultBodyLimit::max(MAX_SPEECH_BODY_BYTES)),
        )
        .fallback(|| async { error(StatusCode::NOT_FOUND, "not_found", "no such endpoint") })
        .layer(middleware::from_fn(loopback_only))
        .with_state(state)
}

fn error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({ "error": { "type": code, "message": message } })),
    )
        .into_response()
}

fn invalid(message: &str) -> Response {
    error(StatusCode::BAD_REQUEST, "invalid_request_error", message)
}

/// Only requests that name a loopback host and come from no web page.
async fn loopback_only(request: Request, next: Next) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !is_loopback_host(host) {
        return error(StatusCode::FORBIDDEN, "forbidden", "unknown host");
    }
    if request.headers().contains_key(header::ORIGIN) {
        return error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "browsers may not call this server",
        );
    }
    next.run(request).await
}

/// `Host` is `name`, `name:port`, `[v6]` or `[v6]:port`, and nothing else.
fn is_loopback_host(host: &str) -> bool {
    let valid_port = |port: &str| port.parse::<u16>().is_ok();
    let name = match host.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((inside, "")) => inside,
            Some((inside, after)) if after.strip_prefix(':').is_some_and(valid_port) => inside,
            _ => return false,
        },
        None => match host.rsplit_once(':') {
            Some((name, port)) if valid_port(port) => name,
            Some(_) => return false,
            None => host,
        },
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok" }))
}

async fn models(State(state): State<VoiceServerState>) -> Json<serde_json::Value> {
    let mut data = Vec::new();
    if state.stt.is_some() {
        data.push(json!({ "id": PARAKEET_MODEL_ID, "object": "model", "owned_by": "local" }));
    }
    if state.tts.is_some() {
        data.push(json!({ "id": KOKORO_MODEL_ID, "object": "model", "owned_by": "local" }));
    }
    Json(json!({ "object": "list", "data": data }))
}

async fn voices(State(state): State<VoiceServerState>) -> Response {
    if state.tts.is_none() {
        return error(
            StatusCode::NOT_FOUND,
            "not_installed",
            "text-to-speech is not installed",
        );
    }
    Json(json!({
        "voices": *state.voices,
        "catalog": kokoro_voices_for_pack(&state.voices),
    }))
    .into_response()
}

async fn transcriptions(State(state): State<VoiceServerState>, mut form: Multipart) -> Response {
    let Some(stt) = state.stt.clone() else {
        return error(
            StatusCode::NOT_FOUND,
            "not_installed",
            "speech-to-text is not installed",
        );
    };
    let mut wav: Option<Zeroizing<Vec<u8>>> = None;
    let mut text_format = false;
    let mut fields = 0;
    loop {
        let mut field = match form.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => return invalid("the form is malformed or too large"),
        };
        fields += 1;
        if fields > MAX_FORM_FIELDS {
            return invalid("the form has too many fields");
        }
        let name = field.name().unwrap_or_default().to_owned();
        if name == "file" {
            if wav.is_some() {
                return invalid("only one file may be sent");
            }
            let mut data = Zeroizing::new(Vec::with_capacity(64 * 1024));
            loop {
                match field.chunk().await {
                    Ok(Some(chunk)) => {
                        if data.len() + chunk.len() > MAX_TRANSCRIPTION_BYTES {
                            return error(
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "file_too_large",
                                "the file is larger than 2 MiB",
                            );
                        }
                        append_bytes(&mut data, &chunk);
                    }
                    Ok(None) => break,
                    Err(_) => return invalid("the form is malformed or too large"),
                }
            }
            wav = Some(data);
            continue;
        }
        let mut value = Vec::new();
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    if value.len() + chunk.len() > MAX_TEXT_FIELD_BYTES {
                        return invalid("a form field is too long");
                    }
                    value.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(_) => return invalid("the form is malformed or too large"),
            }
        }
        let value = String::from_utf8_lossy(&value);
        match name.as_str() {
            "model" if value.chars().count() > MAX_MODEL_CHARS => {
                return invalid("model is too long")
            }
            "response_format" => match value.trim() {
                "" | "json" | "verbose_json" => text_format = false,
                "text" => text_format = true,
                _ => return invalid("response_format must be json or text"),
            },
            // `model`, `language`, `temperature`, `prompt` and the like do not change anything.
            _ => {}
        }
    }
    let Some(wav) = wav else {
        return invalid("a WAV file is required in the `file` field");
    };
    // The permit moves into the blocking task: a client that hangs up cannot free it while the
    // inference still runs, so blocking jobs never pile up behind the engine.
    let Ok(Ok(permit)) =
        tokio::time::timeout(QUEUE_WAIT, Arc::clone(&state.stt_permit).acquire_owned()).await
    else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "speech-to-text is busy",
        );
    };
    let result = tokio::task::spawn_blocking(move || -> VoiceResult<String> {
        let _permit = permit;
        let pcm = decode_wav_16k(&wav)?;
        drop(wav);
        let mut engine = stt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        engine.transcribe(&pcm)
    })
    .await;
    match result {
        Ok(Ok(text)) if text_format => {
            ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text).into_response()
        }
        Ok(Ok(text)) => Json(json!({ "text": text })).into_response(),
        Ok(Err(VoiceError::Invalid(message))) => invalid(&message),
        Ok(Err(err)) => {
            warn!(error = %err, "a transcription failed");
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "the transcription failed",
            )
        }
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "the transcription failed",
        ),
    }
}

fn append_bytes(buffer: &mut Zeroizing<Vec<u8>>, more: &[u8]) {
    if buffer.capacity() - buffer.len() < more.len() {
        let mut grown = Zeroizing::new(Vec::with_capacity(
            (buffer.len() + more.len()).max(buffer.capacity() * 2),
        ));
        grown.extend_from_slice(buffer);
        *buffer = grown;
    }
    buffer.extend_from_slice(more);
}

/// `POST /v1/audio/speech`, as OpenAI and `Kokoro-FastAPI` take it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpeechRequest {
    #[serde(default)]
    model: Option<String>,
    input: String,
    #[serde(default)]
    voice: Option<String>,
    #[serde(default)]
    response_format: Option<String>,
    #[serde(default)]
    speed: Option<f32>,
}

/// The checked text, voice and speed of a speech request.
fn validate_speech(
    request: &SpeechRequest,
    voices: &[String],
) -> Result<(String, String, f32), String> {
    if request
        .model
        .as_deref()
        .is_some_and(|model| model.chars().count() > MAX_MODEL_CHARS)
    {
        return Err("model is too long".to_owned());
    }
    let input = request.input.trim();
    if input.is_empty() {
        return Err("input must not be empty".to_owned());
    }
    if input.chars().count() > MAX_TTS_INPUT_CHARS {
        return Err(format!(
            "input must be at most {MAX_TTS_INPUT_CHARS} characters"
        ));
    }
    match request.response_format.as_deref().map(str::trim) {
        None | Some("wav") => {}
        Some(_) => return Err("response_format must be wav".to_owned()),
    }
    let speed = validate_kokoro_speed(request.speed.unwrap_or(DEFAULT_KOKORO_SPEED))
        .map_err(|err| err.to_string())?;
    let voice = request
        .voice
        .as_deref()
        .map(str::trim)
        .filter(|voice| !voice.is_empty())
        .unwrap_or(DEFAULT_TTS_VOICE);
    let mix = parse_voice_mix(voice).map_err(|err| err.to_string())?;
    if mix.parts.iter().any(|(name, _)| !voices.contains(name)) {
        return Err("voice: unknown voice name".to_owned());
    }
    Ok((input.to_owned(), voice.to_owned(), speed))
}

async fn speech(State(state): State<VoiceServerState>, body: Bytes) -> Response {
    if state.tts.is_none() && state.fast_tts.is_none() {
        return error(
            StatusCode::NOT_FOUND,
            "not_installed",
            "text-to-speech is not installed",
        );
    }
    let Ok(request) = serde_json::from_slice::<SpeechRequest>(&body) else {
        return invalid("the body must be {model, input, voice, response_format, speed} JSON");
    };
    drop(body);
    let (text, voice, speed) = match validate_speech(&request, &state.voices) {
        Ok(checked) => checked,
        Err(message) => return invalid(&message),
    };
    drop(Zeroizing::new(request.input));
    let text = Zeroizing::new(text);

    // Prefer the fast CPU Piper engine when installed for the default voice or explicit
    // `piper_lessac`, while preserving Kokoro for any explicitly chosen Kokoro voice.
    let use_fast = state.fast_tts.is_some()
        && (voice == PIPER_DEFAULT_VOICE || voice == DEFAULT_TTS_VOICE || state.tts.is_none());
    let (tts, permit_sem, rate) = if use_fast {
        (
            state.fast_tts.clone().expect("checked above"),
            Arc::clone(&state.fast_tts_permit),
            state.fast_tts_rate,
        )
    } else {
        let Some(tts) = state.tts.clone() else {
            return error(
                StatusCode::NOT_FOUND,
                "not_installed",
                "text-to-speech is not installed",
            );
        };
        (tts, Arc::clone(&state.tts_permit), state.tts_rate)
    };

    let Ok(Ok(permit)) = tokio::time::timeout(QUEUE_WAIT, permit_sem.acquire_owned()).await else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "text-to-speech is busy",
        );
    };
    let result = tokio::task::spawn_blocking(move || -> VoiceResult<Zeroizing<Vec<u8>>> {
        let _permit = permit;
        let mut engine = tts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let samples = engine.synthesize(&text, &voice, speed)?;
        encode_wav_pcm16_mono(&samples, rate, MAX_TTS_AUDIO_BYTES)
            .ok_or_else(|| VoiceError::invalid("the text is too long to speak at once"))
    })
    .await;
    match result {
        Ok(Ok(mut wav)) => {
            // Moved, not copied, into the response.
            let bytes = Bytes::from(std::mem::take(&mut *wav));
            ([(header::CONTENT_TYPE, "audio/wav")], Body::from(bytes)).into_response()
        }
        Ok(Err(VoiceError::Invalid(message))) => invalid(&message),
        Ok(Err(err)) => {
            warn!(error = %err, "a synthesis failed");
            error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "the synthesis failed",
            )
        }
        Err(_) => error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "the synthesis failed",
        ),
    }
}

/// `bind` if it is a loopback address. Anything else is refused: the sidecar is never reachable
/// from the network.
pub fn loopback_bind(bind: SocketAddr) -> VoiceResult<SocketAddr> {
    if bind.ip().is_loopback() {
        Ok(bind)
    } else {
        Err(VoiceError::NonLoopbackBind)
    }
}

/// `READY http://<addr>\n`.
#[must_use]
pub fn ready_line(addr: SocketAddr) -> String {
    format!("{READY_PREFIX}http://{addr}\n")
}

/// Runs the sidecar: loads ONNX Runtime from `<voice_dir>/lib/`, the installed engines, listens on
/// `bind` (loopback only), prints [`ready_line`] on standard output and serves until SIGINT,
/// SIGTERM or, with `stop_on_stdin_close`, the end of standard input.
pub async fn serve_voice(
    voice_dir: PathBuf,
    bind: SocketAddr,
    stop_on_stdin_close: bool,
) -> VoiceResult<()> {
    let bind = loopback_bind(bind)?;
    let layout = VoiceLayout::new(voice_dir);
    let dylib = layout.ort_dylib();
    if !std::fs::symlink_metadata(&dylib).is_ok_and(|meta| meta.file_type().is_file()) {
        return Err(VoiceError::Missing("the ONNX runtime library".to_owned()));
    }
    let loaded = tokio::task::spawn_blocking(move || -> VoiceResult<_> {
        crate::init_runtime(&dylib)?;
        let stt: Option<Box<dyn SpeechToText>> = if layout.has_component(VoiceComponent::Stt) {
            Some(Box::new(ParakeetEngine::load(&layout)?))
        } else {
            None
        };
        let tts: Option<Box<dyn TextToSpeech>> = if layout.has_component(VoiceComponent::Tts) {
            Some(Box::new(KokoroEngine::load(&layout)?))
        } else {
            None
        };
        let fast_tts: Option<Box<dyn TextToSpeech>> = PiperEngine::load_optional(layout.root())?
            .map(|engine| Box::new(engine) as Box<dyn TextToSpeech>);
        Ok((stt, tts, fast_tts))
    })
    .await
    .map_err(|_| VoiceError::Runtime("loading the models panicked".to_owned()))??;
    let (stt, tts, fast_tts) = loaded;
    if stt.is_none() && tts.is_none() && fast_tts.is_none() {
        return Err(VoiceError::Missing(
            "no voice model is installed".to_owned(),
        ));
    }
    info!(
        stt = stt.is_some(),
        tts = tts.is_some(),
        fast_tts = fast_tts.is_some(),
        "voice models loaded"
    );
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(ready_line(addr).as_bytes())?;
        stdout.flush()?;
    }
    let state = VoiceServerState::new(stt, tts).with_fast_tts(fast_tts);
    // Warm up fast Piper TTS (if installed) or Kokoro in the background right after `READY`
    // so the first live wake-word turn pays zero cold-start penalty without delaying startup.
    if let Some(fast_engine) = state.fast_tts.clone() {
        let permit_sem = Arc::clone(&state.fast_tts_permit);
        tokio::spawn(async move {
            let Ok(permit) = permit_sem.acquire_owned().await else {
                return;
            };
            let _ = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let mut engine = fast_engine
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = engine.synthesize("Hi.", PIPER_DEFAULT_VOICE, DEFAULT_KOKORO_SPEED);
            })
            .await;
        });
    } else if let (Some(tts_engine), Some(voice)) = (
        state.tts.clone(),
        state
            .voices
            .iter()
            .find(|v| v.as_str() == DEFAULT_TTS_VOICE)
            .or_else(|| state.voices.first())
            .cloned(),
    ) {
        let permit_sem = Arc::clone(&state.tts_permit);
        tokio::spawn(async move {
            let Ok(permit) = permit_sem.acquire_owned().await else {
                return;
            };
            let _ = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let mut engine = tts_engine
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = engine.synthesize("Hi.", &voice, DEFAULT_KOKORO_SPEED);
            })
            .await;
        });
    }
    axum::serve(listener, router(state))
        .with_graceful_shutdown(stop_signal(stop_on_stdin_close))
        .await?;
    Ok(())
}

async fn stop_signal(stop_on_stdin_close: bool) {
    tokio::select! {
        () = interrupted() => {}
        () = stdin_closed(), if stop_on_stdin_close => {}
    }
}

/// Reads on a thread of its own, because a blocked read would keep the runtime from shutting down.
async fn stdin_closed() {
    let (closed, wait) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        use std::io::Read as _;
        let mut buffer = [0; 256];
        let mut stdin = std::io::stdin().lock();
        while !matches!(stdin.read(&mut buffer), Ok(0) | Err(_)) {}
        drop(closed);
    });
    let _ = wait.await;
}

#[cfg(unix)]
async fn interrupted() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(not(unix))]
async fn interrupted() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use axum::http::Method;
    use tower::ServiceExt;

    use super::*;

    /// Echoes the sample count; records the largest input it saw.
    struct FakeStt;

    impl SpeechToText for FakeStt {
        fn transcribe(&mut self, pcm_16k: &[f32]) -> VoiceResult<String> {
            Ok(format!("{} samples", pcm_16k.len()))
        }
    }

    struct FakeTts;

    impl TextToSpeech for FakeTts {
        fn voices(&self) -> Vec<String> {
            vec![
                "af_bella".to_owned(),
                "af_heart".to_owned(),
                "af_sky".to_owned(),
            ]
        }

        fn sample_rate_hz(&self) -> u32 {
            24_000
        }

        fn synthesize(
            &mut self,
            text: &str,
            _voice: &str,
            _speed: f32,
        ) -> VoiceResult<Zeroizing<Vec<f32>>> {
            Ok(Zeroizing::new(vec![0.25; text.len() * 10]))
        }
    }

    #[test]
    fn the_host_header_must_be_exactly_a_loopback_name_and_port() {
        for good in [
            "127.0.0.1",
            "127.0.0.1:8080",
            "localhost",
            "LOCALHOST:1",
            "[::1]",
            "[::1]:8080",
        ] {
            assert!(is_loopback_host(good), "{good}");
        }
        for bad in [
            "[::1]evil.example",
            "[::1]:evil",
            "[::1]:8080x",
            "[::1]:99999",
            "[::1",
            "127.0.0.1:",
            "127.0.0.1:port",
            "evil.example",
            "evil.example:80",
            "10.0.0.1:80",
            "",
        ] {
            assert!(!is_loopback_host(bad), "{bad}");
        }
    }

    /// Takes `delay` per call and counts the calls that reached the engine.
    struct SlowTts {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        delay: std::time::Duration,
    }

    impl TextToSpeech for SlowTts {
        fn voices(&self) -> Vec<String> {
            vec!["af_heart".to_owned()]
        }

        fn sample_rate_hz(&self) -> u32 {
            24_000
        }

        fn synthesize(
            &mut self,
            _text: &str,
            _voice: &str,
            _speed: f32,
        ) -> VoiceResult<Zeroizing<Vec<f32>>> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(self.delay);
            Ok(Zeroizing::new(vec![0.0; 240]))
        }
    }

    /// Clients that hang up while a synthesis runs must not leave blocking jobs queued behind the
    /// engine: the permit is held by the running job, not by the request.
    #[tokio::test]
    async fn clients_that_hang_up_do_not_queue_blocking_jobs() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let app = router(VoiceServerState::new(
            None,
            Some(Box::new(SlowTts {
                calls: Arc::clone(&calls),
                delay: std::time::Duration::from_millis(800),
            })),
        ));
        let speak = || {
            let app = app.clone();
            tokio::spawn(async move {
                let request = req(Method::POST, "/v1/audio/speech")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"input":"hello"}"#))
                    .unwrap();
                let _ = app.oneshot(request).await;
            })
        };
        let first = speak();
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        first.abort();
        for _ in 0..5 {
            let next = speak();
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            next.abort();
        }
        // Long enough for every queued job to have run.
        tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    fn app(stt: bool, tts: bool) -> Router {
        router(VoiceServerState::new(
            stt.then(|| Box::new(FakeStt) as Box<dyn SpeechToText>),
            tts.then(|| Box::new(FakeTts) as Box<dyn TextToSpeech>),
        ))
    }

    fn req(method: Method, path: &str) -> axum::http::request::Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "127.0.0.1:4321")
    }

    async fn send(app: Router, request: Request) -> (StatusCode, Vec<u8>, Option<String>) {
        let response = app.oneshot(request).await.expect("response");
        let status = response.status();
        let kind = response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap().to_owned());
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, body.to_vec(), kind)
    }

    fn json_of(body: &[u8]) -> serde_json::Value {
        serde_json::from_slice(body).expect("json")
    }

    fn multipart(wav: &[u8], extra: &[(&str, &str)]) -> (Vec<u8>, String) {
        let boundary = "voice-test-boundary";
        let mut body = Vec::new();
        for (name, value) in extra {
            body.extend_from_slice(
                format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
                    .as_bytes(),
            );
        }
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\nContent-Type: audio/wav\r\n\r\n")
                .as_bytes(),
        );
        body.extend_from_slice(wav);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        (body, format!("multipart/form-data; boundary={boundary}"))
    }

    #[tokio::test]
    async fn health_models_and_voices_answer_like_an_openai_speech_server() {
        let (status, body, _) = send(
            app(true, true),
            req(Method::GET, "/health").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json_of(&body), json!({"status": "ok"}));
        let (_, body, _) = send(
            app(true, true),
            req(Method::GET, "/v1/models").body(Body::empty()).unwrap(),
        )
        .await;
        let ids: Vec<String> = json_of(&body)["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["id"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(ids, vec![PARAKEET_MODEL_ID, KOKORO_MODEL_ID]);
        let (_, body, _) = send(
            app(true, true),
            req(Method::GET, "/v1/audio/voices")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let voices_json = json_of(&body);
        assert_eq!(voices_json["voices"].as_array().unwrap().len(), 3);
        let catalog_ids: Vec<&str> = voices_json["catalog"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["id"].as_str().unwrap())
            .collect();
        assert_eq!(catalog_ids, vec!["af_heart", "af_bella", "af_sky"]);
        // Only what is installed is listed.
        let (_, body, _) = send(
            app(true, false),
            req(Method::GET, "/v1/models").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(json_of(&body)["data"].as_array().unwrap().len(), 1);
        let (status, _, _) = send(
            app(true, false),
            req(Method::GET, "/v1/audio/voices")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn web_pages_and_foreign_hosts_are_refused() {
        for host in [
            "evil.example:4321",
            "127.0.0.1.evil.example",
            "10.0.0.2:4321",
            "",
        ] {
            let request = Request::builder()
                .uri("/health")
                .header(header::HOST, host)
                .body(Body::empty())
                .unwrap();
            let (status, _, _) = send(app(true, true), request).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{host}");
        }
        for host in ["127.0.0.1:1", "localhost:1", "[::1]:1", "LOCALHOST"] {
            let request = Request::builder()
                .uri("/health")
                .header(header::HOST, host)
                .body(Body::empty())
                .unwrap();
            let (status, _, _) = send(app(true, true), request).await;
            assert_eq!(status, StatusCode::OK, "{host}");
        }
        let request = req(Method::GET, "/health")
            .header(header::ORIGIN, "https://evil.example")
            .body(Body::empty())
            .unwrap();
        let (status, _, _) = send(app(true, true), request).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_wav_upload_is_transcribed_and_bounded() {
        let wav = encode_wav_pcm16_mono(&vec![0.1; 16_000], 16_000, usize::MAX).unwrap();
        let (body, kind) = multipart(&wav, &[("model", "whisper-1"), ("response_format", "json")]);
        let request = req(Method::POST, "/v1/audio/transcriptions")
            .header(header::CONTENT_TYPE, kind)
            .body(Body::from(body))
            .unwrap();
        let (status, body, _) = send(app(true, true), request).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(json_of(&body), json!({"text": "16000 samples"}));

        // Plain text on request.
        let (body, kind) = multipart(&wav, &[("response_format", "text")]);
        let request = req(Method::POST, "/v1/audio/transcriptions")
            .header(header::CONTENT_TYPE, kind)
            .body(Body::from(body))
            .unwrap();
        let (status, body, kind) = send(app(true, true), request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"16000 samples");
        assert!(kind.unwrap().starts_with("text/plain"));

        // One byte over 2 MiB is refused, whatever the container says.
        let big = vec![0_u8; MAX_TRANSCRIPTION_BYTES + 1];
        let (body, kind) = multipart(&big, &[]);
        let request = req(Method::POST, "/v1/audio/transcriptions")
            .header(header::CONTENT_TYPE, kind)
            .body(Body::from(body))
            .unwrap();
        let (status, _, _) = send(app(true, true), request).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

        // Not a WAV file, no file, a bad format, or nothing installed.
        for (wav, extra, expected) in [
            (b"garbage".to_vec(), vec![], StatusCode::BAD_REQUEST),
            (
                wav.to_vec(),
                vec![("response_format", "srt")],
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (body, kind) = multipart(&wav, &extra);
            let request = req(Method::POST, "/v1/audio/transcriptions")
                .header(header::CONTENT_TYPE, kind)
                .body(Body::from(body))
                .unwrap();
            let (status, _, _) = send(app(true, true), request).await;
            assert_eq!(status, expected);
        }
        let (body, kind) = multipart(&wav, &[]);
        let request = req(Method::POST, "/v1/audio/transcriptions")
            .header(header::CONTENT_TYPE, kind)
            .body(Body::from(body))
            .unwrap();
        let (status, _, _) = send(app(false, true), request).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn speech_requests_are_validated_and_answered_with_wav() {
        let good = json!({"model": "tts-1", "input": "Hi there.", "voice": "af_bella(2)+af_sky(1)", "response_format": "wav", "speed": 1.0});
        let request = req(Method::POST, "/v1/audio/speech")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(good.to_string()))
            .unwrap();
        let (status, body, kind) = send(app(true, true), request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(kind.as_deref(), Some("audio/wav"));
        assert_eq!(&body[0..4], b"RIFF");
        assert_eq!(u32::from_le_bytes(body[24..28].try_into().unwrap()), 24_000);
        assert_eq!(body.len(), 44 + "Hi there.".len() * 10 * 2);

        for bad in [
            json!({"input": ""}),
            json!({"input": "x".repeat(MAX_TTS_INPUT_CHARS + 1)}),
            json!({"input": "hi", "voice": "jf_alpha"}),
            json!({"input": "hi", "voice": "af_bella(0)"}),
            json!({"input": "hi", "speed": 9.0}),
            json!({"input": "hi", "speed": 0.0}),
            json!({"input": "hi", "speed": 0.1}),
            json!({"input": "hi", "speed": 0.74}),
            json!({"input": "hi", "speed": 1.51}),
            json!({"input": "hi", "speed": 5.0}),
            json!({"input": "hi", "voice": "../etc/passwd"}),
            json!({"input": "hi", "voice": "unknown_voice"}),
            json!({"input": "hi", "response_format": "mp3"}),
            json!({"input": "hi", "model": "m".repeat(MAX_MODEL_CHARS + 1)}),
            json!({"input": "hi", "api_key": "x"}),
            json!({"voice": "af_heart"}),
        ] {
            let request = req(Method::POST, "/v1/audio/speech")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(bad.to_string()))
                .unwrap();
            let (status, _, _) = send(app(true, true), request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }
        // The default voice is used when none is named.
        let request = req(Method::POST, "/v1/audio/speech")
            .body(Body::from(json!({"input": "hi"}).to_string()))
            .unwrap();
        let (status, _, _) = send(app(true, true), request).await;
        assert_eq!(status, StatusCode::OK);
        // Bodies over the limit never reach the parser.
        let request = req(Method::POST, "/v1/audio/speech")
            .body(Body::from(vec![b' '; MAX_SPEECH_BODY_BYTES + 1]))
            .unwrap();
        let (status, _, _) = send(app(true, true), request).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let request = req(Method::POST, "/v1/audio/speech")
            .body(Body::from(json!({"input": "hi"}).to_string()))
            .unwrap();
        let (status, _, _) = send(app(true, false), request).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn only_loopback_binds_are_accepted() {
        for good in ["127.0.0.1:0", "127.0.0.1:8123", "[::1]:0", "127.1.2.3:0"] {
            assert!(loopback_bind(good.parse().unwrap()).is_ok(), "{good}");
        }
        for bad in [
            "0.0.0.0:0",
            "[::]:0",
            "192.168.1.5:0",
            "10.0.0.1:8000",
            "8.8.8.8:53",
        ] {
            assert!(
                matches!(
                    loopback_bind(bad.parse().unwrap()),
                    Err(VoiceError::NonLoopbackBind)
                ),
                "{bad}"
            );
        }
        assert_eq!(
            ready_line("127.0.0.1:5555".parse().unwrap()),
            "READY http://127.0.0.1:5555\n"
        );
    }

    #[tokio::test]
    async fn serve_voice_refuses_a_non_loopback_bind_before_touching_anything() {
        let dir = tempfile::tempdir().unwrap();
        let err = serve_voice(dir.path().to_owned(), "0.0.0.0:0".parse().unwrap(), false)
            .await
            .expect_err("refused");
        assert!(matches!(err, VoiceError::NonLoopbackBind));
        // Without the runtime library it stops before loading anything.
        let err = serve_voice(dir.path().to_owned(), "127.0.0.1:0".parse().unwrap(), false)
            .await
            .expect_err("missing");
        assert!(matches!(err, VoiceError::Missing(_)));
    }
}
