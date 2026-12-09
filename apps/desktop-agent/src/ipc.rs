//! Tauri IPC command handlers bridging the zero-CORS WebView (`apps/web`) to the loopback daemon.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU32, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use futures_util::StreamExt;
use serde::Serialize;
use tauri::{ipc::Channel, menu::MenuItem, AppHandle, Manager, Runtime, State, Wry};
use tauri_plugin_global_shortcut::{GlobalShortcut, GlobalShortcutExt};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::{
    daemon::{DaemonHandle, EphemeralTranscript, TauriApiResponse},
    ducking::{
        event_touches_media, wait_until_quiet, MusicDucker, TurnEnd, MAX_SPEECH_WAIT, SPEECH_QUIET,
    },
    ptt::{AudioLevel, LevelCallback, PttRecorder, MIN_PREVIEW_PCM_BYTES, PTT_CONTENT_TYPE},
    shortcut::{Accelerator, HotkeyBackend, QuickChatShortcut, ShortcutStatus},
    speech::{SpeechPlayer, MAX_QUEUED_CLIPS},
};

/// Window label for the single pre-warmed Quick Chat spotlight WebView (`tauri.conf.json`).
pub const QUICK_CHAT_WINDOW: &str = "quick-chat";
/// Longest sentence accepted by `tts_speak` (the daemon strips and re-chunks it anyway).
pub const MAX_SPEAK_CHARS: usize = 4096;

/// One sentence to synthesize, and the playback generation it belongs to.
pub struct SpeakJob {
    pub generation: u64,
    pub text: Zeroizing<String>,
}

/// Shared application state managed by Tauri.
pub struct AgentState {
    pub daemon: Arc<DaemonHandle>,
    pub ptt: Arc<PttRecorder>,
    pub speech: Arc<SpeechPlayer>,
    pub streams: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>,
    /// Pauses Spotify while the user talks and resumes it after the turn (Issue #26c).
    pub ducker: Arc<MusicDucker<DaemonHandle>>,
    /// Sentences accepted by `tts_speak` and not yet synthesized or skipped by [`speech_worker`].
    pub speech_pending: Arc<AtomicUsize>,
    speak_tx: mpsc::Sender<SpeakJob>,
    speak_rx: Mutex<Option<mpsc::Receiver<SpeakJob>>>,
}

impl AgentState {
    pub fn new(daemon: Arc<DaemonHandle>) -> Self {
        let (speak_tx, speak_rx) = mpsc::channel(MAX_QUEUED_CLIPS);
        Self {
            ducker: Arc::new(MusicDucker::new(Arc::clone(&daemon))),
            daemon,
            ptt: Arc::new(PttRecorder::new()),
            speech: Arc::new(SpeechPlayer::new()),
            streams: Arc::new(Mutex::new(HashMap::new())),
            speech_pending: Arc::new(AtomicUsize::new(0)),
            speak_tx,
            speak_rx: Mutex::new(Some(speak_rx)),
        }
    }

    /// Takes the receiving end of the sentence queue for [`speech_worker`]. `None` after the
    /// first call.
    pub fn take_speak_queue(&self) -> Option<mpsc::Receiver<SpeakJob>> {
        self.speak_rx.lock().ok().and_then(|mut rx| rx.take())
    }

    /// Stops speaking and cancels any recording, for Escape, hide and close. The cancel is recorded
    /// now; releasing the microphone happens on a blocking thread and cannot affect a recording
    /// started after this call.
    pub fn interrupt(&self) {
        self.speech.stop_speaking();
        let ptt = Arc::clone(&self.ptt);
        let through = ptt.request_cancel();
        tauri::async_runtime::spawn_blocking(move || ptt.cancel_through(through));
        self.cancel_voice_turn();
    }

    /// Push-to-Talk pressed: pauses Spotify in the background if it is playing. Never waits.
    fn begin_voice_turn(&self) {
        let ducker = Arc::clone(&self.ducker);
        let turn = ducker.begin_turn();
        tauri::async_runtime::spawn(async move {
            ducker.duck(turn).await;
        });
    }

    /// Cancelled turn (Escape, hide, empty or failed transcription): resumes ducked music now.
    fn cancel_voice_turn(&self) {
        let ducker = Arc::clone(&self.ducker);
        let turn = ducker.cancel_turn();
        tauri::async_runtime::spawn(async move {
            let outcome = ducker.restore_turn(turn, TurnEnd::Cancelled).await;
            tracing::debug!(?outcome, "voice turn cancelled");
        });
    }

    /// Cancels only if `expected_turn` is still current (so a slow empty/failed `ptt_stop`
    /// cannot clobber a newer Push-to-Talk press).
    fn cancel_voice_turn_if(&self, expected_turn: u64) {
        let ducker = Arc::clone(&self.ducker);
        let Some(turn) = ducker.cancel_turn_if(expected_turn) else {
            return;
        };
        tauri::async_runtime::spawn(async move {
            let outcome = ducker.restore_turn(turn, TurnEnd::Cancelled).await;
            tracing::debug!(?outcome, "voice turn cancelled");
        });
    }

    /// Completed turn `turn`: once spoken replies drain, resumes ducked music unless the turn
    /// changed it. Never waits.
    fn complete_voice_turn(&self, turn: u64, altered_media: bool) {
        if self.ducker.session().is_none() {
            return;
        }
        let ducker = Arc::clone(&self.ducker);
        let speech = Arc::clone(&self.speech);
        let pending = Arc::clone(&self.speech_pending);
        tauri::async_runtime::spawn(async move {
            let drained = wait_until_quiet(
                move || pending.load(Ordering::Acquire) > 0 || speech.is_speaking(),
                SPEECH_QUIET,
                MAX_SPEECH_WAIT,
            );
            let outcome = ducker.finish_turn(turn, altered_media, drained).await;
            tracing::debug!(?outcome, altered_media, "voice turn finished");
        });
    }
}

/// Counts one accepted sentence as handled when dropped, whichever way [`speech_worker`] ends it.
struct PendingSpeech(Arc<AtomicUsize>);

impl Drop for PendingSpeech {
    fn drop(&mut self) {
        // Paired with exactly one increment in `tts_speak`.
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Synthesizes queued sentences one at a time, in order, and hands the audio to the player.
/// A sentence whose generation was cancelled (barge-in) is skipped, and one in flight is
/// abandoned the moment the generation changes.
pub async fn speech_worker(
    mut jobs: mpsc::Receiver<SpeakJob>,
    daemon: Arc<DaemonHandle>,
    player: Arc<SpeechPlayer>,
    pending: Arc<AtomicUsize>,
) {
    while let Some(job) = jobs.recv().await {
        let _handled = PendingSpeech(Arc::clone(&pending));
        if job.generation != player.generation() {
            continue;
        }
        let cancelled = async {
            while player.generation() == job.generation {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        };
        let wav = tokio::select! {
            wav = daemon.synthesize_speech(&job.text) => wav,
            () = cancelled => continue,
        };
        drop(job.text);
        match wav {
            Ok(wav) => {
                if let Err(err) = player.play_wav(job.generation, &wav) {
                    tracing::warn!(error = %err, "could not play a spoken reply");
                }
            }
            // Error strings name a status or failure class only, never the text.
            Err(err) => tracing::warn!(error = %err, "could not synthesize a spoken reply"),
        }
    }
}

/// Registers Quick Chat shortcuts through the Tauri global-shortcut plugin.
pub struct PluginBackend<'a, R: Runtime>(pub &'a GlobalShortcut<R>);

impl<R: Runtime> HotkeyBackend for PluginBackend<'_, R> {
    fn register(&self, accelerator: Accelerator) -> Result<(), String> {
        self.0
            .register(accelerator.to_shortcut())
            .map_err(|err| err.to_string())
    }

    fn unregister(&self, accelerator: Accelerator) -> Result<(), String> {
        self.0
            .unregister(accelerator.to_shortcut())
            .map_err(|err| err.to_string())
    }
}

/// The live Quick Chat shortcut and the tray menu item that names it.
pub struct ShortcutState {
    inner: Mutex<QuickChatShortcut>,
    active_id: Arc<AtomicU32>,
    menu_item: Mutex<Option<MenuItem<Wry>>>,
}

impl ShortcutState {
    pub fn new(shortcut: QuickChatShortcut) -> Self {
        let active_id = shortcut.active_id();
        Self {
            inner: Mutex::new(shortcut),
            active_id,
            menu_item: Mutex::new(None),
        }
    }

    /// Id of the active shortcut, for the global shortcut handler. Lock-free on purpose: the
    /// handler runs on the main thread, which registration waits on.
    pub fn active_id(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.active_id)
    }

    /// Registers the saved shortcut at startup and returns the tray label. Never fails: a
    /// conflict is recorded for Quick Chat to show.
    pub fn register_at_startup<R: Runtime>(&self, app: &AppHandle<R>) -> String {
        let Ok(mut inner) = self.inner.lock() else {
            return "Quick Chat".to_owned();
        };
        inner.register_at_startup(&PluginBackend(app.global_shortcut()));
        inner.menu_label()
    }

    pub fn set_menu_item(&self, item: MenuItem<Wry>) {
        if let Ok(mut slot) = self.menu_item.lock() {
            *slot = Some(item);
        }
    }

    pub fn status(&self) -> Result<ShortcutStatus, String> {
        self.inner
            .lock()
            .map(|inner| inner.status())
            .map_err(|_| "shortcut state lock poisoned".to_owned())
    }

    /// Validates, registers, saves, then releases the old shortcut; see
    /// [`QuickChatShortcut::rebind`]. Blocks on the main thread, so never call it from there.
    fn rebind<R: Runtime>(&self, app: &AppHandle<R>, text: &str) -> Result<ShortcutStatus, String> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| "shortcut state lock poisoned".to_owned())?;
        let status = inner.rebind(text, &PluginBackend(app.global_shortcut()))?;
        let label = inner.menu_label();
        drop(inner);
        if let Some(item) = self.menu_item.lock().ok().and_then(|slot| slot.clone()) {
            if let Err(err) = item.set_text(label) {
                tracing::warn!(error = %err, "could not update the Quick Chat tray label");
            }
        }
        Ok(status)
    }
}

/// Stream packet delivered to `apps/web/src/api.ts` over a Tauri IPC [`Channel`].
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TauriStreamPacket {
    Event { event: serde_json::Value },
    End,
    Error { code: String, message: String },
}

/// Parses one SSE block (`event: ...\ndata: ...`) into the `{ type, data }` JSON object
/// expected by `apps/web/src/api.ts`.
pub fn parse_sse_block(block: &str) -> Option<serde_json::Value> {
    let mut event_type = String::new();
    let mut data = String::new();

    for raw_line in block.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("event: ") {
            event_type = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("data: ") {
            data.push_str(rest);
        }
    }

    if event_type.is_empty() || data.is_empty() {
        return None;
    }

    let parsed: serde_json::Value = serde_json::from_str(&data).ok()?;
    Some(serde_json::json!({
        "type": event_type,
        "data": parsed,
    }))
}

/// Finds the earliest SSE frame delimiter (`\n\n` or `\r\n\r\n`) in `buf`, returning
/// `(frame_end, delimiter_len)`.
fn find_sse_delimiter(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some((i, 2));
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some((i, 4));
        }
        i += 1;
    }
    None
}

/// Drains all complete SSE frames from a raw byte buffer, decoding UTF-8 only at frame
/// boundaries so split multi-byte characters across TCP chunks are never corrupted.
pub fn drain_sse_frames(buf: &mut Vec<u8>) -> Vec<serde_json::Value> {
    let mut events = Vec::new();
    while let Some((end, delim_len)) = find_sse_delimiter(buf) {
        let frame_bytes: Vec<u8> = buf.drain(..end + delim_len).collect();
        let frame_text = String::from_utf8_lossy(&frame_bytes[..end]);
        if let Some(event) = parse_sse_block(&frame_text) {
            events.push(event);
        }
    }
    events
}

struct StreamGuard {
    streams: Arc<Mutex<HashMap<String, oneshot::Sender<()>>>>,
    request_id: String,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.streams.lock() {
            map.remove(&self.request_id);
        }
    }
}

#[tauri::command]
pub async fn api_request(
    state: State<'_, AgentState>,
    method: String,
    path: String,
    body: Option<serde_json::Value>,
) -> Result<TauriApiResponse, String> {
    state.daemon.api_request(&method, &path, body).await
}

/// What [`media_image`] fails with for an image the daemon no longer holds; the web app reads it
/// as "expired" (`null`), not as an error.
pub const MEDIA_NOT_FOUND: &str = "not_found";

/// One cached web image (Issue #39b) as raw bytes (an `ArrayBuffer` in the WebView), so the Quick
/// Chat can show it from a `blob:` URL. `api_request` carries JSON text only.
#[tauri::command]
pub async fn media_image(
    state: State<'_, AgentState>,
    id: String,
) -> Result<tauri::ipc::Response, String> {
    match state.daemon.media_image(&id).await? {
        Some(bytes) => Ok(tauri::ipc::Response::new(bytes)),
        None => Err(MEDIA_NOT_FOUND.to_owned()),
    }
}

/// One decrypted imported vault photo thumbnail (Issue #114, ADR-067) as raw bytes so Quick Chat
/// can display it from a `blob:` URL.
#[tauri::command]
pub async fn media_vault_photo(
    state: State<'_, AgentState>,
    id: String,
) -> Result<tauri::ipc::Response, String> {
    match state.daemon.media_vault_photo(&id).await? {
        Some(bytes) => Ok(tauri::ipc::Response::new(bytes)),
        None => Err(MEDIA_NOT_FOUND.to_owned()),
    }
}

/// `POST /api/v1/chat` for one turn, the WebView's `ChatRequest` forwarded as it came.
///
/// Issue #51: the request is never parsed, filtered or size-capped here. Its `attachments`
/// (Issue #45) reach the loopback daemon unchanged, and the daemon alone enforces the per-file,
/// per-turn and body limits and keeps such a turn on this machine; a second, tighter cap here
/// would refuse files the daemon accepts from the browser.
pub fn chat_stream_request(
    client: &reqwest::Client,
    base_url: &str,
    token: &str,
    request: &serde_json::Value,
) -> reqwest::Result<reqwest::Request> {
    client
        .post(format!("{base_url}/api/v1/chat"))
        .bearer_auth(token)
        .json(request)
        .build()
}

#[tauri::command]
pub async fn api_chat_stream(
    state: State<'_, AgentState>,
    request_id: String,
    request: serde_json::Value,
    on_event: Channel<TauriStreamPacket>,
) -> Result<(), String> {
    // A press during the reply starts a new turn, which then owns the resume.
    let turn = state.ducker.current_turn();
    let mut touched_media = false;
    let result = run_chat_stream(&state, request_id, request, on_event, &mut touched_media).await;
    state.complete_voice_turn(turn, touched_media);
    result
}

async fn run_chat_stream(
    state: &AgentState,
    request_id: String,
    request: serde_json::Value,
    on_event: Channel<TauriStreamPacket>,
    touched_media: &mut bool,
) -> Result<(), String> {
    let token = match state.daemon.settings().read_token() {
        Ok(token) => token,
        Err(message) => {
            let _ = on_event.send(TauriStreamPacket::Error {
                code: "unreachable".to_owned(),
                message,
            });
            return Ok(());
        }
    };

    let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
    {
        let mut map = state
            .streams
            .lock()
            .map_err(|_| "stream registry lock poisoned".to_owned())?;
        map.insert(request_id.clone(), cancel_tx);
    }
    let _guard = StreamGuard {
        streams: Arc::clone(&state.streams),
        request_id,
    };

    let client = state.daemon.stream_client();
    let built = chat_stream_request(
        client,
        &state.daemon.settings().base_url(),
        token.as_str(),
        &request,
    );
    // The JSON (with any base64 `attachments`) is already serialized into `built`; drop it before `.await`.
    drop(request);
    let sent = match built {
        Ok(built) => client.execute(built).await,
        Err(err) => Err(err),
    };
    let response = match sent {
        Ok(resp) => resp,
        Err(_) => {
            let _ = on_event.send(TauriStreamPacket::Error {
                code: "unreachable".to_owned(),
                message: "The daemon is not answering. Check that it is running.".to_owned(),
            });
            return Ok(());
        }
    };

    if !response.status().is_success() {
        let status = response.status().as_u16();
        let text = response.text().await.unwrap_or_default();
        let (code, message) = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .map(|payload| {
                let code = payload["error"]["code"]
                    .as_str()
                    .unwrap_or("http")
                    .to_owned();
                let message = payload["error"]["message"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("The daemon answered with status {status}."));
                (code, message)
            })
            .unwrap_or_else(|| {
                (
                    "http".to_owned(),
                    format!("The daemon answered with status {status}."),
                )
            });
        let _ = on_event.send(TauriStreamPacket::Error { code, message });
        return Ok(());
    }

    let mut stream = response.bytes_stream();
    let mut buffer: Vec<u8> = Vec::new();

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                break;
            }
            next = stream.next() => {
                let Some(chunk) = next else {
                    break;
                };
                match chunk {
                    Ok(bytes) => {
                        buffer.extend_from_slice(&bytes);
                        for event in drain_sse_frames(&mut buffer) {
                            *touched_media |= event_touches_media(&event);
                            if on_event.send(TauriStreamPacket::Event { event }).is_err() {
                                return Ok(());
                            }
                        }
                    }
                    Err(_) => {
                        let _ = on_event.send(TauriStreamPacket::Error {
                            code: "unreachable".to_owned(),
                            message: "The connection to the daemon was lost.".to_owned(),
                        });
                        return Ok(());
                    }
                }
            }
        }
    }

    let _ = on_event.send(TauriStreamPacket::End);
    Ok(())
}

#[tauri::command]
pub fn api_chat_cancel(state: State<'_, AgentState>, request_id: String) -> Result<(), String> {
    if let Ok(mut map) = state.streams.lock() {
        if let Some(tx) = map.remove(&request_id) {
            let _ = tx.send(());
        }
    }
    Ok(())
}

#[tauri::command]
pub async fn ptt_start(
    state: State<'_, AgentState>,
    on_level: Channel<AudioLevel>,
) -> Result<(), String> {
    // Barge-in: the user starts talking, so the assistant stops at once.
    state.speech.stop_speaking();
    // Music pauses alongside the microphone opening, never in front of it.
    state.begin_voice_turn();
    let ptt = Arc::clone(&state.ptt);
    let levels: LevelCallback = Box::new(move |level| {
        let _ = on_level.send(level);
    });
    let started = tokio::task::spawn_blocking(move || ptt.start(Some(levels)))
        .await
        .map_err(|_| "push-to-talk start task panicked".to_owned())
        .and_then(|started| started.map(|_| ()));
    if started.is_err() {
        state.cancel_voice_turn();
    }
    started
}

/// Live transcription preview of the recording in progress. `None` when there is nothing to
/// show: under 1.5 s of audio, another preview still in flight, a failed request, or a recording
/// that was released or cancelled while this one was being transcribed.
#[tauri::command]
pub async fn ptt_preview(
    state: State<'_, AgentState>,
) -> Result<Option<EphemeralTranscript>, String> {
    let ptt = Arc::clone(&state.ptt);
    let Some(slot) = ptt.try_begin_preview() else {
        return Ok(None);
    };
    let snap_ptt = Arc::clone(&ptt);
    let snapshot = tokio::task::spawn_blocking(move || snap_ptt.snapshot(MIN_PREVIEW_PCM_BYTES))
        .await
        .map_err(|_| "push-to-talk preview task panicked".to_owned())?;
    let Some(snapshot) = snapshot else {
        return Ok(None);
    };
    let (id, cancel_generation) = (snapshot.id, snapshot.cancel_generation);
    let result = state
        .daemon
        .transcribe_pcm16_le(snapshot.pcm, PTT_CONTENT_TYPE)
        .await;
    drop(slot);
    match result {
        Ok(transcript) if ptt.is_current(id, cancel_generation) => Ok(Some(transcript)),
        _ => Ok(None),
    }
}

#[tauri::command]
pub async fn ptt_stop(state: State<'_, AgentState>) -> Result<EphemeralTranscript, String> {
    let turn = state.ducker.current_turn();
    let result = stop_and_transcribe(&state).await;
    // Nothing to answer: the turn is over, so ducked music comes back now (unless a newer press
    // already started while transcription was in flight).
    if result.as_ref().map_or(true, |t| t.text.trim().is_empty()) {
        state.cancel_voice_turn_if(turn);
    }
    result
}

async fn stop_and_transcribe(state: &AgentState) -> Result<EphemeralTranscript, String> {
    let empty = EphemeralTranscript {
        text: String::new(),
        duration_ms: 0,
        segments: 0,
    };
    let ptt = Arc::clone(&state.ptt);
    let stopped = tokio::task::spawn_blocking(move || ptt.stop())
        .await
        .map_err(|_| "push-to-talk stop task panicked".to_owned())??;
    let Some(stopped) = stopped else {
        return Ok(empty);
    };
    // Cancelled between release and now: the audio is wiped, never posted.
    if state.ptt.cancelled_since(stopped.cancel_generation) {
        return Ok(empty);
    }
    let transcript = state
        .daemon
        .transcribe_pcm16_le(stopped.pcm, PTT_CONTENT_TYPE)
        .await?;
    // Cancelled while transcribing: a stale result must not land in the composer.
    if state.ptt.cancelled_since(stopped.cancel_generation) {
        return Ok(empty);
    }
    Ok(transcript)
}

#[tauri::command]
pub fn hide_quick_chat(app: AppHandle, state: State<'_, AgentState>) -> Result<(), String> {
    state.interrupt();
    if let Some(window) = app.get_webview_window(QUICK_CHAT_WINDOW) {
        window
            .hide()
            .map_err(|err| format!("failed to hide Quick Chat window: {err}"))?;
    }
    Ok(())
}

/// Queues one sentence of a spoken reply. Synchronous on purpose: Tauri runs synchronous
/// commands one at a time, so sentences keep the order the WebView sent them in. Returns whether
/// the sentence was queued.
#[tauri::command]
pub fn tts_speak(state: State<'_, AgentState>, text: String) -> Result<bool, String> {
    let text = Zeroizing::new(text);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    if trimmed.chars().count() > MAX_SPEAK_CHARS {
        return Err("The sentence is too long to speak.".to_owned());
    }
    let job = SpeakJob {
        generation: state.speech.generation(),
        text: Zeroizing::new(trimmed.to_owned()),
    };
    state.speech_pending.fetch_add(1, Ordering::AcqRel);
    state.speak_tx.try_send(job).map(|()| true).map_err(|_| {
        drop(PendingSpeech(Arc::clone(&state.speech_pending)));
        "Too much is waiting to be spoken.".to_owned()
    })
}

/// Ends a voice turn for ducking: once spoken replies drain, resumes music that Push-to-Talk paused
/// unless `altered_media` (the turn itself played, paused or changed music). Returns at once.
/// Optional: the end of every chat stream already does this, with `altered_media` inferred from
/// the stream's media cards and Spotify tool approvals. `altered_media: true` from either wins.
#[tauri::command]
pub fn finish_voice_turn(state: State<'_, AgentState>, altered_media: bool) -> Result<(), String> {
    state.complete_voice_turn(state.ducker.current_turn(), altered_media);
    Ok(())
}

/// Stops speaking now and discards everything queued or being synthesized (barge-in).
#[tauri::command]
pub fn tts_stop(state: State<'_, AgentState>) -> Result<(), String> {
    state.speech.stop_speaking();
    Ok(())
}

/// The Quick Chat shortcut, whether it is registered, and why not.
#[tauri::command]
pub async fn get_quick_chat_shortcut(app: AppHandle) -> Result<ShortcutStatus, String> {
    // Runs off the main thread so it can never deadlock with `set_quick_chat_shortcut`, which holds
    // `ShortcutState.inner` while hotkey registration dispatches back to the main thread.
    tauri::async_runtime::spawn_blocking(move || app.state::<ShortcutState>().status())
        .await
        .map_err(|_| "shortcut task panicked".to_owned())?
}

/// Changes the Quick Chat shortcut live. On any failure the previous shortcut stays active.
#[tauri::command]
pub async fn set_quick_chat_shortcut(
    app: AppHandle,
    shortcut: String,
) -> Result<ShortcutStatus, String> {
    // Registration waits on the main thread, so it runs on a blocking worker, never on it.
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<ShortcutState>().rebind(&app, &shortcut)
    })
    .await
    .map_err(|_| "shortcut task panicked".to_owned())?
}

#[tauri::command]
pub async fn open_control_plane(state: State<'_, AgentState>) -> Result<(), String> {
    state.daemon.open_control_plane().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sse_block_extracts_event_and_json_payload() {
        let block = "event: delta\ndata: {\"text\":\"hello\"}";
        let parsed = parse_sse_block(block).expect("valid SSE block");
        assert_eq!(parsed["type"], "delta");
        assert_eq!(parsed["data"]["text"], "hello");
    }

    #[test]
    fn parse_sse_block_ignores_comments_and_incomplete_frames() {
        assert!(parse_sse_block(": keep-alive").is_none());
        assert!(parse_sse_block("event: delta").is_none());
        assert!(parse_sse_block("data: {\"text\":\"x\"}").is_none());
        assert!(parse_sse_block("event: delta\ndata: not-json").is_none());
    }

    #[test]
    fn drain_sse_frames_preserves_multibyte_utf8_split_across_chunks() {
        let raw = "event: delta\r\ndata: {\"text\":\"héllo 👋 日本語\"}\r\n\r\n".as_bytes();
        // Split right in the middle of the 4-byte emoji sequence.
        let emoji_start = raw
            .windows(4)
            .position(|w| w == "👋".as_bytes())
            .expect("emoji bytes");
        let split_at = emoji_start + 2;

        let mut buf = Vec::new();
        buf.extend_from_slice(&raw[..split_at]);
        assert!(drain_sse_frames(&mut buf).is_empty());

        buf.extend_from_slice(&raw[split_at..]);
        let events = drain_sse_frames(&mut buf);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["type"], "delta");
        assert_eq!(events[0]["data"]["text"], "héllo 👋 日本語");
        assert!(buf.is_empty());
    }

    /// Issue #51: a Quick Chat turn with the most files the daemon accepts (4 files, 8 MiB in
    /// all, about 11.2 MB of base64) reaches `POST /api/v1/chat` byte for byte: the desktop
    /// neither drops `attachments` nor caps the body below the daemon's own limit.
    #[test]
    fn chat_stream_request_forwards_attachments_unchanged() {
        const MIB: usize = 1024 * 1024;
        // base64 of `n` bytes, without allocating them twice.
        let base64_of = |n: usize, fill: char| fill.to_string().repeat(n.div_ceil(3) * 4);
        let attachments: Vec<serde_json::Value> = [
            ("photo.png", "image/png", 4 * MIB, 'A'),
            ("scan.jpg", "image/jpeg", 4 * MIB - 512 * 1024, 'B'),
            ("notes.md", "text/markdown", 256 * 1024, 'C'),
            ("data.csv", "text/csv", 256 * 1024, 'D'),
        ]
        .into_iter()
        .map(|(name, mime, size, fill)| {
            serde_json::json!({ "name": name, "mime_type": mime, "data_base64": base64_of(size, fill) })
        })
        .collect();
        let request = serde_json::json!({
            "thread_id": "t-1",
            "message": "",
            "target": "auto",
            "use_memory": true,
            "surface": "quick",
            "attachments": attachments,
        });

        let built = chat_stream_request(
            &reqwest::Client::new(),
            "http://127.0.0.1:7878",
            "tok",
            &request,
        )
        .expect("the request builds");
        assert_eq!(built.method(), reqwest::Method::POST);
        assert_eq!(built.url().as_str(), "http://127.0.0.1:7878/api/v1/chat");
        assert_eq!(built.headers()["authorization"], "Bearer tok");
        assert_eq!(built.headers()["content-type"], "application/json");
        let body = built
            .body()
            .and_then(reqwest::Body::as_bytes)
            .expect("a buffered JSON body");
        assert!(
            body.len() > 11 * 1_000_000,
            "the body holds every file: {} bytes",
            body.len()
        );
        let sent: serde_json::Value = serde_json::from_slice(body).expect("the body is JSON");
        assert_eq!(sent, request, "the turn reaches the daemon unchanged");
        assert_eq!(sent["attachments"].as_array().map(Vec::len), Some(4));
    }
}
