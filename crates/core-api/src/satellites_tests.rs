//! Issue #92 (`ADR-057`): live satellite voice turns, end to end against the in-process mock
//! ESPHome device (`core_satellites::test_support`) over real loopback TCP and the real Noise
//! session; and the loopback-only, key-free management API.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use core_router::{ModelRouter, RouterConfig};
use core_satellites::{
    audio::{pcm16_wav, wav_to_pcm16_mono, MAX_CHUNK_BYTES},
    proto::{
        ListEntitiesMediaPlayerResponse, MediaPlayerCommand, MediaPlayerState,
        MediaPlayerStateResponse, VoiceAssistantAudio, VoiceAssistantEvent,
        VoiceAssistantEventResponse, VoiceAssistantRequest, VOICE_ASSISTANT_SUBSCRIBE_API_AUDIO,
    },
    registry::{vault_key, DiscoveredSatellite},
    test_support::{MockConn, MockSession},
    Message, SatelliteClient, SatelliteConfig, SatellitePsk,
};
use core_store::{SecretVaultStore, SqliteStore, StoreKey, ThreadStore};
use core_types::{DomainPolicy, DomainTag, PrivacyPolicy};
use serde_json::{json, Value};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use zeroize::Zeroizing;

use crate::satellite_audio::{
    is_allowed_audio_peer, pick_lan_ip_for_target, satellite_audio_router, AudioStreamFormat,
    SatelliteAudioBridge, AUDIO_CHANNEL_CAPACITY, MAX_PCM_CHUNK_BYTES,
};
use crate::satellites::{
    resolve_satellite_spotify_device, room_hinted, run_voice_loop, satellite_tool_refusal, LoopEnd,
    SatelliteBrain, SatelliteContext, SatelliteManager, SatelliteNet, StateBrain, TurnError,
    VoiceTimings, MAX_CAPTURE_BYTES,
};
use crate::{auth, AccessPolicy, AppState, DeviceService, PairingConfig};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const PSK_BYTES: [u8; 32] = [
    0x5a, 0x11, 0x2b, 0x9c, 0x07, 0xe4, 0x3d, 0x88, 0x61, 0xf0, 0x1a, 0xc3, 0x4e, 0x92, 0x27, 0xb5,
    0x0d, 0x73, 0xae, 0x19, 0x64, 0xcf, 0x38, 0x81, 0xd6, 0x2f, 0x95, 0x4a, 0xe7, 0x0c, 0xb1, 0x56,
];
const MAC: &str = "AA:BB:CC:DD:EE:FF";
const LONG: Duration = Duration::from_secs(10);

fn psk_base64() -> String {
    SatellitePsk::from_bytes(Zeroizing::new(PSK_BYTES))
        .expect("psk")
        .to_base64()
        .to_string()
}

/// Every textual form of the PSK a leak could take.
fn assert_no_psk(text: &str) {
    let base64 = psk_base64();
    let hex: String = PSK_BYTES.iter().map(|b| format!("{b:02x}")).collect();
    for form in [base64.as_str(), &base64[..12], hex.as_str(), &hex[..16]] {
        assert!(!text.contains(form), "PSK material leaked into: {text}");
    }
}

fn lan(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, last))
}

fn timings() -> VoiceTimings {
    VoiceTimings {
        capture_idle: Duration::from_millis(400),
        capture_max: Duration::from_secs(8),
        tick: Duration::from_millis(20),
        keepalive: Duration::from_secs(60),
        dead_after: Duration::from_secs(120),
        tts_prebuffer: Duration::from_millis(100),
        backchannel_delay: None,
        backoff_min: Duration::from_millis(30),
        backoff_max: Duration::from_millis(120),
    }
}

async fn base_state() -> AppState {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([3; 32])).expect("store"));
    let router = ModelRouter::new(
        RouterConfig::default(),
        PrivacyPolicy::default(),
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )
    .expect("router");
    let pairing = PairingConfig {
        app_url: "https://app.example".to_owned(),
        relay_url: None,
    };
    let devices = DeviceService::load(Arc::clone(&store), pairing)
        .await
        .expect("devices");
    let access =
        AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
    AppState::new(store, Arc::new(router), Arc::new(devices), access)
}

/// A hub whose satellites at `dials` connect to loopback mocks, with `brain` and short timings.
async fn state_with(
    dials: Vec<(IpAddr, SocketAddr)>,
    scan: Vec<DiscoveredSatellite>,
    brain: Arc<ScriptedBrain>,
) -> AppState {
    let manager = SatelliteManager::new(SatelliteNet::for_tests(dials, scan), timings());
    manager.set_brain(brain);
    base_state().await.with_satellites(manager)
}

/// A request to the local app with the bootstrap token; the answer's status and JSON.
async fn call(
    app: &Router,
    method: Method,
    path: &str,
    body: Option<Value>,
    device: bool,
) -> (StatusCode, Value, String) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    let body = match body {
        Some(body) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    let mut request = request.body(body).expect("request");
    if device {
        request
            .extensions_mut()
            .insert(auth::RemoteDevice(uuid::Uuid::new_v4()));
    }
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let text = String::from_utf8_lossy(&bytes).into_owned();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), text)
}

fn pairing(ip: &str, room: Option<&str>) -> Value {
    json!({
        "id": "kitchen",
        "name": "Kitchen Satellite",
        "room": room,
        "host_ip": ip,
        "mac": MAC,
        "psk": psk_base64(),
    })
}

async fn wait_for(mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + LONG;
    while !done() {
        assert!(std::time::Instant::now() < deadline, "timed out");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------------------------
// A scripted brain
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct BrainLog {
    transcribed_wav_bytes: Vec<usize>,
    reflex_utterances: Vec<String>,
    chats: Vec<(String, Option<String>)>,
    spoken: Vec<String>,
    outcomes: Vec<&'static str>,
}

/// STT answers `transcript`; the reflex answers only `reflexes`; chat answers `chat_reply`; TTS
/// answers a 24 kHz WAV of `tts_ms` per sentence.
struct ScriptedBrain {
    transcript: String,
    reflexes: Vec<(&'static str, &'static str)>,
    chat_reply: String,
    tts_ms: usize,
    log: StdMutex<BrainLog>,
}

impl ScriptedBrain {
    fn new(transcript: &str, chat_reply: &str, tts_ms: usize) -> Arc<Self> {
        Arc::new(Self {
            transcript: transcript.to_owned(),
            reflexes: vec![("turn off the kitchen lights", "Kitchen lights are off.")],
            chat_reply: chat_reply.to_owned(),
            tts_ms,
            log: StdMutex::default(),
        })
    }

    fn log<T>(&self, read: impl FnOnce(&BrainLog) -> T) -> T {
        read(&self.log.lock().expect("log"))
    }
}

#[async_trait]
impl SatelliteBrain for ScriptedBrain {
    async fn transcribe(&self, wav: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, TurnError> {
        let pcm = wav_to_pcm16_mono(&wav).expect("the STT gets a valid WAV");
        assert_eq!(pcm.sample_rate, 16_000, "the STT gets 16 kHz audio");
        self.log.lock().expect("log").transcribed_wav_bytes.push(wav.len());
        Ok(Zeroizing::new(self.transcript.clone()))
    }

    async fn reflex(&self, utterance: &str, _satellite: &SatelliteContext) -> Option<String> {
        self.log
            .lock()
            .expect("log")
            .reflex_utterances
            .push(utterance.to_owned());
        self.reflexes
            .iter()
            .find(|(said, _)| *said == utterance)
            .map(|(_, reply)| (*reply).to_owned())
    }

    async fn chat_local(
        &self,
        transcript: &str,
        satellite: &SatelliteContext,
    ) -> Result<String, TurnError> {
        self.log
            .lock()
            .expect("log")
            .chats
            .push((transcript.to_owned(), satellite.room.clone()));
        Ok(self.chat_reply.clone())
    }

    async fn synthesize(&self, sentence: &str) -> Result<Zeroizing<Vec<u8>>, TurnError> {
        self.log.lock().expect("log").spoken.push(sentence.to_owned());
        let samples = 24 * self.tts_ms;
        let tone: Vec<i16> = (0..samples)
            .map(|i| ((i as f64 * 0.1).sin() * 8000.0) as i16)
            .collect();
        Ok(pcm16_wav(&tone, 24_000))
    }

    async fn record(&self, _satellite: &SatelliteContext, outcome: &'static str) {
        self.log.lock().expect("log").outcomes.push(outcome);
    }
}

// ---------------------------------------------------------------------------------------------
// The mock device's side
// ---------------------------------------------------------------------------------------------

/// Accepts the supervisor's dial, completes the Noise handshake and plays the device side of the
/// setup (hello, device info with `mac`, legacy connect, voice subscription).
async fn accept_device(listener: &TcpListener, mac: &str) -> MockSession<TcpStream> {
    let (stream, _) = tokio::time::timeout(LONG, listener.accept())
        .await
        .expect("the supervisor dials")
        .expect("accept");
    let mut session = MockConn::new(stream)
        .handshake(&PSK_BYTES)
        .await
        .ok()
        .expect("handshake");
    let flags = tokio::time::timeout(LONG, session.serve_setup(mac))
        .await
        .expect("setup in time")
        .expect("the supervisor subscribes");
    assert_eq!(flags, VOICE_ASSISTANT_SUBSCRIBE_API_AUDIO, "audio over the API connection");
    session
}

async fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    (listener, addr)
}

fn wake() -> Message {
    Message::VoiceAssistantRequest(VoiceAssistantRequest {
        start: true,
        conversation_id: String::new(),
        flags: 0,
        audio_settings: None,
        wake_word_phrase: "okay nabu".into(),
        wake_word_id: String::new(),
    })
}

fn mic(bytes: usize, end: bool) -> Message {
    Message::VoiceAssistantAudio(VoiceAssistantAudio {
        data: vec![0x11; bytes],
        end,
        data2: Vec::new(),
    })
}

/// The next message that is not a keepalive.
async fn next(device: &mut MockSession<TcpStream>) -> Message {
    loop {
        let message = tokio::time::timeout(LONG, device.recv_message())
            .await
            .expect("the hub answers in time");
        match message {
            Message::PingRequest => device.send_message(&Message::PingResponse).await,
            other => return other,
        }
    }
}

fn event_of(message: &Message) -> Option<&VoiceAssistantEventResponse> {
    match message {
        Message::VoiceAssistantEventResponse(event) => Some(event),
        _ => None,
    }
}

fn data<'a>(event: &'a VoiceAssistantEventResponse, name: &str) -> Option<&'a str> {
    event
        .data
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.value.as_str())
}

/// Starts a run and expects `VoiceAssistantResponse` (port 0), `RunStart`, `SttStart`.
async fn start_run(device: &mut MockSession<TcpStream>) {
    device.send_message(&wake()).await;
    let Message::VoiceAssistantResponse(response) = next(device).await else {
        panic!("expected VoiceAssistantResponse");
    };
    assert_eq!(response.port, 0, "audio over this API connection");
    assert!(!response.error);
    for expected in [VoiceAssistantEvent::RunStart, VoiceAssistantEvent::SttStart] {
        let message = next(device).await;
        assert_eq!(event_of(&message).map(|e| e.event_type), Some(expected), "{message:?}");
    }
}

/// Every message until `RunEnd` (included).
async fn until_run_end(device: &mut MockSession<TcpStream>) -> Vec<Message> {
    let mut out = Vec::new();
    loop {
        let message = next(device).await;
        let end = event_of(&message).is_some_and(|e| e.event_type == VoiceAssistantEvent::RunEnd);
        out.push(message);
        if end {
            return out;
        }
    }
}

fn events(messages: &[Message]) -> Vec<VoiceAssistantEvent> {
    messages.iter().filter_map(event_of).map(|e| e.event_type).collect()
}

fn audio_bytes(messages: &[Message]) -> usize {
    messages
        .iter()
        .map(|m| match m {
            Message::VoiceAssistantAudio(a) => a.data.len(),
            _ => 0,
        })
        .sum()
}

/// Pairs the kitchen satellite (room `Kitchen`) through the API, served by a mock on loopback.
async fn paired_kitchen(brain: Arc<ScriptedBrain>) -> (AppState, Router, MockSession<TcpStream>) {
    let (listener, addr) = listener().await;
    let state = state_with(vec![(lan(50), addr)], Vec::new(), brain).await;
    let app = crate::app(state.clone());
    let (status, body, text) =
        call(&app, Method::POST, "/api/v1/satellites", Some(pairing("192.168.1.50", Some("Kitchen"))), false).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_no_psk(&text);
    let device = accept_device(&listener, MAC).await;
    wait_for(|| state.satellites().is_connected("kitchen")).await;
    (state, app, device)
}

// ---------------------------------------------------------------------------------------------
// Voice turns
// ---------------------------------------------------------------------------------------------

/// The whole turn: wake word -> 16 kHz PCM into RAM -> STT -> the bare "turn off the lights"
/// resolved to the satellite's room by the reflex -> 24 kHz TTS resampled to 16 kHz chunks ->
/// `SttEnd`, `TtsStart`, audio, `TtsEnd`, `RunEnd`. No chat turn, no error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_full_voice_turn_uses_the_room_and_streams_16k_audio() {
    let brain = ScriptedBrain::new("Turn off the lights.", "unused", 500);
    let (state, app, mut device) = paired_kitchen(Arc::clone(&brain)).await;
    let (_, listed, _) = call(&app, Method::GET, "/api/v1/satellites", None, false).await;
    assert_eq!(listed["satellites"][0]["connected"], true);

    start_run(&mut device).await;
    for _ in 0..9 {
        device.send_message(&mic(3200, false)).await; // 100 ms each
    }
    device.send_message(&mic(3200, true)).await;
    let turn = until_run_end(&mut device).await;

    assert_eq!(
        events(&turn),
        vec![
            VoiceAssistantEvent::SttVadStart,
            VoiceAssistantEvent::SttVadEnd,
            VoiceAssistantEvent::SttEnd,
            VoiceAssistantEvent::IntentStart,
            VoiceAssistantEvent::IntentEnd,
            VoiceAssistantEvent::TtsStart,
            VoiceAssistantEvent::TtsEnd,
            VoiceAssistantEvent::TtsStreamStart,
            VoiceAssistantEvent::TtsStreamEnd,
            VoiceAssistantEvent::RunEnd,
        ]
    );
    let stt_end = turn.iter().filter_map(event_of).find(|e| e.event_type == VoiceAssistantEvent::SttEnd);
    assert_eq!(stt_end.and_then(|e| data(e, "text")), Some("Turn off the lights."));
    let tts_start = turn.iter().filter_map(event_of).find(|e| e.event_type == VoiceAssistantEvent::TtsStart);
    assert_eq!(tts_start.and_then(|e| data(e, "text")), Some("Kitchen lights are off."));

    // Audio sits between TtsStreamStart and TtsStreamEnd, in bounded chunks, ending with `end`.
    let start = turn.iter().position(|m| event_of(m).is_some_and(|e| e.event_type == VoiceAssistantEvent::TtsStreamStart)).expect("stream start");
    let stop = turn.iter().position(|m| event_of(m).is_some_and(|e| e.event_type == VoiceAssistantEvent::TtsStreamEnd)).expect("stream end");
    let chunks: Vec<&VoiceAssistantAudio> = turn[start + 1..stop]
        .iter()
        .map(|m| match m {
            Message::VoiceAssistantAudio(a) => a,
            other => panic!("only audio inside the stream: {other:?}"),
        })
        .collect();
    assert!(chunks.iter().all(|c| c.data.len() <= MAX_CHUNK_BYTES && c.data.len() % 2 == 0));
    assert!(chunks.last().is_some_and(|c| c.end && c.data.is_empty()), "the stream ends with end=true");
    // 500 ms of 24 kHz speech is 500 ms of 16 kHz audio: 16 000 bytes, not 24 000.
    assert_eq!(audio_bytes(&turn), 16_000);

    brain.log(|log| {
        // 10 x 100 ms of microphone audio, wrapped as one 16 kHz WAV.
        assert_eq!(log.transcribed_wav_bytes, vec![44 + 32_000]);
        assert_eq!(log.reflex_utterances, vec!["turn off the kitchen lights"]);
        assert!(log.chats.is_empty(), "a reflex needs no chat turn");
        assert_eq!(log.spoken, vec!["Kitchen lights are off."]);
        assert_eq!(log.outcomes, vec!["reflex_room"]);
    });
    state.satellites().shutdown().await;
}

/// A wake word while the reply is still streaming aborts that turn at once (no `TtsEnd`, far
/// less than its audio), sends its `RunEnd`, and the new turn runs cleanly to its own end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_barge_in_cancels_the_streaming_reply() {
    // Three seconds of reply audio: it streams paced to real time.
    let brain = ScriptedBrain::new("Tell me a story", "Once upon a time. The end.", 3000);
    let (state, _app, mut device) = paired_kitchen(Arc::clone(&brain)).await;

    start_run(&mut device).await;
    device.send_message(&mic(3200, true)).await;
    // Wait until the reply is audibly streaming.
    let mut first = Vec::new();
    while audio_bytes(&first) < 8 * 2048 {
        first.push(next(&mut device).await);
    }
    assert!(events(&first).contains(&VoiceAssistantEvent::TtsStreamStart));

    // Barge in.
    device.send_message(&wake()).await;
    let mut rest = Vec::new();
    loop {
        let message = next(&mut device).await;
        if matches!(message, Message::VoiceAssistantResponse(_)) {
            break;
        }
        rest.push(message);
    }
    assert_eq!(events(&rest), vec![VoiceAssistantEvent::RunEnd], "only RunEnd closes turn 1: {rest:?}");
    let turn1_audio = audio_bytes(&first) + audio_bytes(&rest);
    assert!(turn1_audio < 3 * 32_000, "turn 1 was cut short, not played out: {turn1_audio} bytes");
    for expected in [VoiceAssistantEvent::RunStart, VoiceAssistantEvent::SttStart] {
        assert_eq!(event_of(&next(&mut device).await).map(|e| e.event_type), Some(expected));
    }

    // Turn 2 runs to its end.
    device.send_message(&mic(3200, true)).await;
    let second = until_run_end(&mut device).await;
    assert!(events(&second).contains(&VoiceAssistantEvent::TtsEnd));
    // Turn 2 runs to its end: each sentence is synthesized individually for lowest TTFA
    // ("Once upon a time." then "The end."), so two 3 s chunks play out in full.
    assert_eq!(audio_bytes(&second), 6 * 32_000, "turn 2 plays its reply in full");
    brain.log(|log| {
        assert_eq!(
            log.spoken.first().map(String::as_str),
            Some("Once upon a time."),
            "turn 1 starts with sentence 1 alone"
        );
        assert!(
            log.spoken.ends_with(&["Once upon a time.".to_owned(), "The end.".to_owned()]),
            "turn 2 speaks both sentences in order: {:?}",
            log.spoken
        );
        assert_eq!(log.chats.len(), 2, "both turns reached the local chat");
        assert_eq!(log.chats[0], ("Tell me a story".to_owned(), Some("Kitchen".to_owned())));
        assert_eq!(log.outcomes, vec!["chat_local"], "turn 1 was aborted, not finished");
    });
    state.satellites().shutdown().await;
}

/// Review B1: a wake word followed at once by more microphone frames than the session's inbound
/// queue holds (80 > 64), all buffered before the voice loop reads any of them. The loop answers
/// the wake word by sending (and waiting for the write) before it reads on; before the fix the
/// session task was parked on its full inbound queue and never wrote, so both hung for good. Now
/// the whole turn runs to `RunEnd` and every frame is transcribed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_voice_loop_survives_a_burst_larger_than_the_session_queue() {
    const FRAMES: usize = core_satellites::session::SESSION_INBOUND_CAPACITY + 16;
    const FRAME_BYTES: usize = 640; // 20 ms
    let brain = ScriptedBrain::new("Turn off the lights.", "unused", 100);
    let (listener, addr) = listener().await;
    let (burst_sent, burst_done) = tokio::sync::oneshot::channel();
    let device = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut device = MockConn::new(stream).handshake(&PSK_BYTES).await.ok().expect("handshake");
        device.send_message(&wake()).await;
        for i in 0..FRAMES {
            device.send_message(&mic(FRAME_BYTES, i + 1 == FRAMES)).await;
        }
        let _ = burst_sent.send(());
        let Message::VoiceAssistantResponse(_) = next(&mut device).await else {
            panic!("expected VoiceAssistantResponse");
        };
        let turn = until_run_end(&mut device).await;
        (events(&turn), device)
    });
    let psk = SatellitePsk::from_bytes(Zeroizing::new(PSK_BYTES)).expect("psk");
    let client = SatelliteClient::connect_loopback_for_test(addr, &psk, "test", LONG)
        .await
        .expect("dial");
    let (sender, receiver, session) = core_satellites::spawn_session(client);
    burst_done.await.expect("the device sent its burst");
    // Let the session task fill its inbound queue before the loop reads anything.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (_context_tx, context) = tokio::sync::watch::channel(SatelliteContext {
        id: "kitchen".to_owned(),
        name: "Kitchen Satellite".to_owned(),
        room: Some("Kitchen".to_owned()),
        host_ip: lan(50),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: core_satellites::SatelliteVaultAccess::Personal,
    });
    let (_control_tx, mut control) = tokio::sync::mpsc::channel(1);
    let (stop_tx, mut stop) = tokio::sync::watch::channel(false);
    let loop_brain: Arc<dyn SatelliteBrain> = Arc::clone(&brain) as _;
    let voice = tokio::spawn(async move {
        run_voice_loop(sender, receiver, loop_brain, context, &mut control, &mut stop, timings()).await
    });

    let (turn, mut device) = tokio::time::timeout(LONG, device)
        .await
        .expect("the turn completes instead of deadlocking")
        .expect("device");
    assert_eq!(
        turn,
        vec![
            VoiceAssistantEvent::RunStart,
            VoiceAssistantEvent::SttStart,
            VoiceAssistantEvent::SttVadStart,
            VoiceAssistantEvent::SttVadEnd,
            VoiceAssistantEvent::SttEnd,
            VoiceAssistantEvent::IntentStart,
            VoiceAssistantEvent::IntentEnd,
            VoiceAssistantEvent::TtsStart,
            VoiceAssistantEvent::TtsEnd,
            VoiceAssistantEvent::TtsStreamStart,
            VoiceAssistantEvent::TtsStreamEnd,
            VoiceAssistantEvent::RunEnd,
        ]
    );
    brain.log(|log| {
        assert_eq!(log.transcribed_wav_bytes, vec![44 + FRAMES * FRAME_BYTES], "every frame heard");
        assert_eq!(log.outcomes, vec!["reflex_room"]);
    });

    // A requested stop ends the loop; the session then says goodbye.
    stop_tx.send_replace(true);
    let end = tokio::time::timeout(LONG, voice).await.expect("bounded").expect("joined");
    assert_eq!(end, LoopEnd::Stopped);
    assert!(matches!(next(&mut device).await, Message::DisconnectRequest(_)));
    device.send_message(&Message::DisconnectResponse).await;
    let closed = tokio::time::timeout(LONG, session).await.expect("bounded").expect("joined");
    assert!(closed.is_ok(), "{closed:?}");
}

/// Review SF1: `DELETE` stops the supervisor gracefully and only then answers. The streaming
/// run is closed with `RunEnd`, the device gets a `DisconnectRequest`, and the socket is closed,
/// all before the response. Before the fix the supervisor was aborted: no `RunEnd`, and the
/// goodbye (if any) came from a detached task after `DELETE` had already returned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_delete_closes_the_session_before_it_answers() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let brain = ScriptedBrain::new("Tell me a story", "Once upon a time. The end.", 3000);
    let (state, app, mut device) = paired_kitchen(brain).await;
    start_run(&mut device).await;
    device.send_message(&mic(3200, true)).await;
    let mut streaming = Vec::new();
    while audio_bytes(&streaming) < 4 * 2048 {
        streaming.push(next(&mut device).await);
    }

    let said_goodbye = Arc::new(AtomicBool::new(false));
    let device_side = {
        let said_goodbye = Arc::clone(&said_goodbye);
        tokio::spawn(async move {
            let mut seen = Vec::new();
            loop {
                match next(&mut device).await {
                    Message::DisconnectRequest(_) => {
                        said_goodbye.store(true, Ordering::SeqCst);
                        device.send_message(&Message::DisconnectResponse).await;
                        break;
                    }
                    other => seen.push(other),
                }
            }
            let after = tokio::time::timeout(LONG, device.try_recv_message())
                .await
                .expect("the hub closes the socket");
            (seen, after)
        })
    };
    let started = std::time::Instant::now();
    let (status, _, _) = call(&app, Method::DELETE, "/api/v1/satellites/kitchen", None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(said_goodbye.load(Ordering::SeqCst), "the device was told goodbye before DELETE answered");
    assert!(started.elapsed() < Duration::from_secs(3), "no stop timeout was needed");
    let (seen, after) = tokio::time::timeout(Duration::from_secs(2), device_side)
        .await
        .expect("the socket was already closing")
        .expect("device");
    let seen_events = events(&seen);
    assert_eq!(seen_events.last(), Some(&VoiceAssistantEvent::RunEnd), "the active run is closed: {seen_events:?}");
    assert!(!seen_events.contains(&VoiceAssistantEvent::TtsStreamEnd), "the reply was cut, not finished");
    assert!(after.is_none(), "nothing after the goodbye; the socket is closed");
    assert!(state.satellites().running_ids().is_empty());
    assert!(!state.satellites().is_connected("kitchen"));
}

/// Review N1: a reflex the privacy gate refuses is answered aloud with a satellite-specific
/// sentence, not the chat's "change Settings → Privacy" advice (no setting lets a satellite turn
/// reach a cloud service), and no internal error text is ever spoken.
#[test]
fn satellite_tool_refusals_are_spoken_plainly() {
    use core_mcp::McpError;
    use core_types::CloudGateError;
    let blocked = McpError::CloudGate(CloudGateError::BlockedLocalOnly {
        domains: std::collections::BTreeSet::from([DomainTag::Media]),
    });
    let spoken = satellite_tool_refusal(&blocked);
    assert!(spoken.contains("only use this hub"), "{spoken}");
    assert!(!spoken.contains("Settings") && !spoken.contains("Privacy"), "{spoken}");
    let other = McpError::InvalidConfig("secret-internal-detail".to_owned());
    assert_eq!(satellite_tool_refusal(&other), "That could not be done.");
}

/// A continuous `end: false` ESPHome PCM stream (matching real ESPHome `voice_assistant.cpp`
/// firmware, which never sets `end: true`) emits `SttVadStart` on speech onset, emits `SttVadEnd`
/// after trailing silence, and completes a full STT -> response -> TTS turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_continuous_end_false_stream_endpoints_on_trailing_silence() {
    let brain = ScriptedBrain::new("Office lights purple", "Office lights set to purple.", 100);
    let (state, _app, mut device) = paired_kitchen(Arc::clone(&brain)).await;
    let silence = |bytes: usize| {
        Message::VoiceAssistantAudio(VoiceAssistantAudio {
            data: vec![0u8; bytes],
            end: false,
            data2: Vec::new(),
        })
    };

    start_run(&mut device).await;
    // 100 ms of quiet room noise (establishes noise floor).
    for _ in 0..5 {
        device.send_message(&silence(640)).await;
    }
    // 600 ms of speech-level 440 Hz tone (~0.25 amplitude, well above RMS floor), all `end: false`.
    let mut speech_frame = Vec::with_capacity(640);
    for i in 0..320 {
        let sample = ((i as f32 * 440.0 * std::f32::consts::TAU / 16_000.0).sin() * 8_000.0) as i16;
        speech_frame.extend_from_slice(&sample.to_le_bytes());
    }
    for _ in 0..30 {
        device
            .send_message(&Message::VoiceAssistantAudio(VoiceAssistantAudio {
                data: speech_frame.clone(),
                end: false,
                data2: Vec::new(),
            }))
            .await;
    }
    // 1.3 s of trailing silence (`end: false`) triggers `SttVadEnd` and dispatches the turn.
    for _ in 0..65 {
        device.send_message(&silence(640)).await;
    }

    let turn = until_run_end(&mut device).await;
    let evs = events(&turn);
    assert!(
        evs.contains(&VoiceAssistantEvent::SttVadStart),
        "expected SttVadStart on speech onset: {evs:?}"
    );
    assert!(
        evs.contains(&VoiceAssistantEvent::SttVadEnd),
        "expected SttVadEnd on trailing silence: {evs:?}"
    );
    assert!(
        evs.contains(&VoiceAssistantEvent::SttEnd) && evs.contains(&VoiceAssistantEvent::TtsEnd),
        "expected full STT -> TTS turn without ever sending end=true: {evs:?}"
    );
    brain.log(|log| {
        assert_eq!(log.transcribed_wav_bytes.len(), 1);
        assert!(log.transcribed_wav_bytes[0] > 44);
    });
    state.satellites().shutdown().await;
}

/// Wake-word trigger followed by ~5 s of silence (`end: false`) cleanly closes the mic with
/// `SttVadEnd` and `stt-no-text-recognized` instead of hanging for 30 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_initial_silence_times_out_with_nothing_heard() {
    let brain = ScriptedBrain::new("unused", "unused", 100);
    let (state, _app, mut device) = paired_kitchen(Arc::clone(&brain)).await;

    start_run(&mut device).await;
    // 5.2 s of silence (`end: false`).
    for _ in 0..26 {
        device
            .send_message(&Message::VoiceAssistantAudio(VoiceAssistantAudio {
                data: vec![0u8; 6_400],
                end: false,
                data2: Vec::new(),
            }))
            .await;
    }
    let failed = until_run_end(&mut device).await;
    assert_eq!(
        events(&failed),
        vec![
            VoiceAssistantEvent::SttVadEnd,
            VoiceAssistantEvent::Error,
            VoiceAssistantEvent::RunEnd,
        ]
    );
    let err_ev = failed
        .iter()
        .filter_map(event_of)
        .find(|e| e.event_type == VoiceAssistantEvent::Error)
        .expect("error event");
    assert_eq!(data(err_ev, "code"), Some("stt-no-text-recognized"));
    brain.log(|log| assert!(log.transcribed_wav_bytes.is_empty()));
    state.satellites().shutdown().await;
}

/// Continuous speech reaching the 30 s capture cap emits `SttVadEnd` and transcribes what was
/// captured rather than discarding the utterance; an oversized silent burst still fails closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_audio_over_30_seconds_transcribes_speech_and_caps_buffer() {
    let brain = ScriptedBrain::new("Long utterance", "Got it.", 100);
    let (state, _app, mut device) = paired_kitchen(Arc::clone(&brain)).await;

    // 1. Continuous speech hitting 30 s cap -> SttVadEnd + transcribe (not dropped!).
    start_run(&mut device).await;
    let mut loud_second = Vec::with_capacity(32_000);
    for i in 0..16_000 {
        let sample = ((i as f32 * 440.0 * std::f32::consts::TAU / 16_000.0).sin() * 8_000.0) as i16;
        loud_second.extend_from_slice(&sample.to_le_bytes());
    }
    for _ in 0..31 {
        device
            .send_message(&Message::VoiceAssistantAudio(VoiceAssistantAudio {
                data: loud_second.clone(),
                end: false,
                data2: Vec::new(),
            }))
            .await;
    }
    assert_eq!(MAX_CAPTURE_BYTES, 30 * 32_000);
    let turn = until_run_end(&mut device).await;
    let evs = events(&turn);
    assert!(evs.contains(&VoiceAssistantEvent::SttVadStart), "{evs:?}");
    assert!(evs.contains(&VoiceAssistantEvent::SttVadEnd), "{evs:?}");
    assert!(evs.contains(&VoiceAssistantEvent::TtsEnd), "{evs:?}");
    brain.log(|log| {
        assert_eq!(log.transcribed_wav_bytes, vec![44 + MAX_CAPTURE_BYTES]);
    });

    // 2. Next turn still works cleanly.
    start_run(&mut device).await;
    device.send_message(&mic(3200, true)).await;
    let ok = until_run_end(&mut device).await;
    assert!(!events(&ok).contains(&VoiceAssistantEvent::Error), "{ok:?}");
    state.satellites().shutdown().await;
}

/// A wake word followed by silence on the wire ends with a `no-audio` error, not a hang.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_capture_without_audio_times_out() {
    let brain = ScriptedBrain::new("unused", "unused", 100);
    let (state, _app, mut device) = paired_kitchen(Arc::clone(&brain)).await;
    start_run(&mut device).await;
    let failed = until_run_end(&mut device).await;
    assert_eq!(events(&failed), vec![VoiceAssistantEvent::Error, VoiceAssistantEvent::RunEnd]);
    assert_eq!(data(event_of(&failed[0]).expect("error"), "code"), Some("no-audio"));
    state.satellites().shutdown().await;
}

/// `POST /satellites/:id/test-chime` plays the synthesized chime as one short run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_test_chime_plays_over_the_session() {
    let brain = ScriptedBrain::new("unused", "unused", 100);
    let (state, app, mut device) = paired_kitchen(brain).await;
    let (status, body, _) = call(&app, Method::POST, "/api/v1/satellites/kitchen/test-chime", None, false).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let chime = until_run_end(&mut device).await;
    assert_eq!(
        events(&chime),
        vec![
            VoiceAssistantEvent::RunStart,
            VoiceAssistantEvent::TtsStart,
            VoiceAssistantEvent::TtsEnd,
            VoiceAssistantEvent::TtsStreamStart,
            VoiceAssistantEvent::TtsStreamEnd,
            VoiceAssistantEvent::RunEnd,
        ]
    );
    assert_eq!(audio_bytes(&chime), 2 * 2400 * 2, "300 ms of 16 kHz chime");
    let (status, _, _) = call(&app, Method::POST, "/api/v1/satellites/nobody/test-chime", None, false).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    state.satellites().shutdown().await;
}

/// The supervisor checks the MAC inside the session on every dial: a device holding the shared
/// PSK but reporting another MAC (DHCP gave it this satellite's address) never gets a voice
/// subscription and the satellite never shows as connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_supervisor_refuses_a_device_with_another_mac() {
    let (listener, addr) = listener().await;
    let state = state_with(vec![(lan(50), addr)], Vec::new(), ScriptedBrain::new("", "", 1)).await;
    let app = crate::app(state.clone());
    let (status, _, _) = call(&app, Method::POST, "/api/v1/satellites", Some(pairing("192.168.1.50", None)), false).await;
    assert_eq!(status, StatusCode::CREATED);
    for _ in 0..2 {
        let (stream, _) = tokio::time::timeout(LONG, listener.accept()).await.expect("dial").expect("accept");
        let mut impostor = MockConn::new(stream).handshake(&PSK_BYTES).await.ok().expect("handshake");
        let subscribed = tokio::time::timeout(LONG, impostor.serve_setup("AA:BB:CC:DD:EE:00"))
            .await
            .expect("bounded");
        assert_eq!(subscribed, None, "the hub hangs up before subscribing");
        assert!(!state.satellites().is_connected("kitchen"));
    }
    state.satellites().shutdown().await;
}

/// After repeated failed dials at the sealed address, an mDNS answer with the satellite's MAC is
/// tried; only after the handshake and the in-session MAC check pass there is the new address
/// sealed in the vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_supervisor_heals_a_dhcp_move() {
    let (listener, addr) = listener().await;
    let moved = DiscoveredSatellite::from_mdns("kitchen-satellite", 6053, vec![lan(77)], Some(MAC), None)
        .expect("discovered");
    // Nothing answers at .50 (no route); .77 is the mock.
    let state = state_with(vec![(lan(77), addr)], vec![moved], ScriptedBrain::new("", "", 1)).await;
    let app = crate::app(state.clone());
    let (status, _, _) = call(&app, Method::POST, "/api/v1/satellites", Some(pairing("192.168.1.50", Some("Kitchen"))), false).await;
    assert_eq!(status, StatusCode::CREATED);
    let _device = accept_device(&listener, MAC).await;
    wait_for(|| state.satellites().is_connected("kitchen")).await;
    let (_, listed, _) = call(&app, Method::GET, "/api/v1/satellites", None, false).await;
    assert_eq!(listed["satellites"][0]["host_ip"], "192.168.1.77");
    assert_eq!(listed["satellites"][0]["room"], "Kitchen", "the heal keeps the labels");
    state.satellites().shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// The management API
// ---------------------------------------------------------------------------------------------

/// Pairing validates every field, never echoes the key, and the list never contains it.
#[tokio::test]
async fn satellite_api_validates_and_never_returns_the_psk() {
    let state = state_with(Vec::new(), Vec::new(), ScriptedBrain::new("", "", 1)).await;
    let app = crate::app(state.clone());
    let zero_key = "A".repeat(43) + "=";
    let cases: Vec<(Value, &str)> = vec![
        (pairing("127.0.0.1", None), "not_lan"),
        (pairing("8.8.8.8", None), "not_lan"),
        (pairing("169.254.1.2", None), "not_lan"),
        (pairing("100.64.0.1", None), "not_lan"),
        (pairing("::1", None), "not_lan"),
        (pairing("not an ip", None), "invalid_request"),
        ({ let mut b = pairing("192.168.1.50", None); b["port"] = json!(80); b }, "invalid_port"),
        ({ let mut b = pairing("192.168.1.50", None); b["psk"] = json!(zero_key); b }, "invalid_psk"),
        ({ let mut b = pairing("192.168.1.50", None); b["psk"] = json!("not-base64"); b }, "invalid_psk"),
        ({ let mut b = pairing("192.168.1.50", None); b["psk"] = json!(psk_base64().replace('=', "A")); b }, "invalid_psk"),
        (pairing("192.168.1.50", Some("<script>Kitchen")), "invalid_request"),
        (pairing("192.168.1.50", Some(&"r".repeat(65))), "invalid_request"),
        ({ let mut b = pairing("192.168.1.50", None); b["mac"] = json!("nope"); b }, "invalid_request"),
        ({ let mut b = pairing("192.168.1.50", None); b["id"] = json!("Bad Id"); b }, "invalid_request"),
        ({ let mut b = pairing("192.168.1.50", None); b["extra"] = json!(1); b }, "invalid_request"),
    ];
    for (request, code) in cases {
        let (status, body, text) = call(&app, Method::POST, "/api/v1/satellites", Some(request.clone()), false).await;
        // Field checks answer 400; a body that does not deserialize keeps axum's 400/422 split
        // (the same as the connector routes), always with `invalid_request`.
        let expected = if code == "invalid_request" {
            [StatusCode::BAD_REQUEST, StatusCode::UNPROCESSABLE_ENTITY]
        } else {
            [StatusCode::BAD_REQUEST; 2]
        };
        assert!(expected.contains(&status), "{request} -> {status} {body}");
        assert_eq!(body["error"]["code"], code, "{request} -> {body}");
        assert_no_psk(&text);
    }
    assert!(state.satellites().running_ids().is_empty(), "nothing invalid starts");

    let (status, created, text) = call(&app, Method::POST, "/api/v1/satellites", Some(pairing("10.0.0.20", Some("Kitchen"))), false).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_no_psk(&text);
    assert_eq!(created["mac"], "aabbccddeeff");
    assert_eq!(created["port"], 6053);
    assert_eq!(state.satellites().running_ids(), vec!["kitchen".to_owned()]);
    // The key is sealed in the vault, and only there.
    let sealed = state.store.get_secret(&vault_key("kitchen")).await.expect("vault").expect("sealed");
    assert!(String::from_utf8_lossy(&sealed).contains(&psk_base64()));

    let (status, listed, text) = call(&app, Method::GET, "/api/v1/satellites", None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_no_psk(&text);
    let entry = &listed["satellites"][0];
    let mut keys: Vec<&str> = entry.as_object().expect("object").keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "connected",
            "host_ip",
            "id",
            "last_error",
            "librespot_available",
            "mac",
            "media_player_ready",
            "media_player_state",
            "name",
            "port",
            "room",
            "spotify_bridge_enabled",
            "spotify_bridge_speaker_name",
            "spotify_device_id",
            "state",
            "vault_access",
        ]
    );

    // The same id or the same MAC again is a conflict.
    let (status, body, _) = call(&app, Method::POST, "/api/v1/satellites", Some(pairing("10.0.0.21", None)), false).await;
    assert_eq!((status, body["error"]["code"].clone()), (StatusCode::CONFLICT, json!("id_taken")));
    let mut other = pairing("10.0.0.22", None);
    other["id"] = json!("den");
    let (status, body, _) = call(&app, Method::POST, "/api/v1/satellites", Some(other), false).await;
    assert_eq!((status, body["error"]["code"].clone()), (StatusCode::CONFLICT, json!("already_paired")));
    state.satellites().shutdown().await;
}

/// Renaming and moving rooms reseal the vault and apply to the running supervisor; removing stops
/// it and wipes the vault entry.
#[tokio::test]
async fn satellite_api_updates_and_removes() {
    let state = state_with(Vec::new(), Vec::new(), ScriptedBrain::new("", "", 1)).await;
    let app = crate::app(state.clone());
    let (status, _, _) = call(&app, Method::POST, "/api/v1/satellites", Some(pairing("10.0.0.20", Some("Kitchen"))), false).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body, text) = call(&app, Method::PATCH, "/api/v1/satellites/kitchen", Some(json!({ "room": "Den", "name": "Den Satellite" })), false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["room"].clone(), body["name"].clone()), (json!("Den"), json!("Den Satellite")));
    assert_no_psk(&text);
    let sealed = state.store.get_secret(&vault_key("kitchen")).await.expect("vault").expect("sealed");
    let reopened = SatelliteConfig::from_vault_bytes(&sealed).expect("still valid");
    assert_eq!(reopened.room(), Some("Den"));
    assert_eq!(reopened.psk().to_base64().as_str(), psk_base64(), "the key is kept");

    let (status, body, _) = call(&app, Method::PATCH, "/api/v1/satellites/kitchen", Some(json!({ "room": null })), false).await;
    assert_eq!((status, body["room"].clone()), (StatusCode::OK, Value::Null));
    for bad in [json!({}), json!({ "room": "<b>" }), json!({ "room": "" }), json!({ "psk": psk_base64() })] {
        let (status, _, _) = call(&app, Method::PATCH, "/api/v1/satellites/kitchen", Some(bad.clone()), false).await;
        assert!(matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY), "{bad} -> {status}");
    }
    let (status, _, _) = call(&app, Method::PATCH, "/api/v1/satellites/nobody", Some(json!({ "room": "Den" })), false).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _, _) = call(&app, Method::DELETE, "/api/v1/satellites/kitchen", None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(state.store.get_secret(&vault_key("kitchen")).await.expect("vault").is_none());
    assert!(state.satellites().running_ids().is_empty());
    let (status, _, _) = call(&app, Method::DELETE, "/api/v1/satellites/kitchen", None, false).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Paired devices never reach the satellite routes: the remote API has none (`404`), and the
/// handlers refuse a paired device's request with `403` even if one reached them.
#[tokio::test]
async fn satellite_api_is_for_this_machine_only() {
    let state = state_with(Vec::new(), Vec::new(), ScriptedBrain::new("", "", 1)).await;
    let routes = [
        (Method::GET, "/api/v1/satellites"),
        (Method::POST, "/api/v1/satellites"),
        (Method::POST, "/api/v1/satellites/discover"),
        (Method::PATCH, "/api/v1/satellites/kitchen"),
        (Method::DELETE, "/api/v1/satellites/kitchen"),
        (Method::POST, "/api/v1/satellites/kitchen/test-chime"),
    ];
    let remote = crate::remote_app(state.clone());
    let local = crate::app(state.clone());
    for (method, path) in &routes {
        let body = Some(pairing("10.0.0.20", Some("Kitchen")));
        let (status, _, _) = call(&remote, method.clone(), path, body.clone(), true).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "remote {method} {path}");
        let (status, body, _) = call(&local, method.clone(), path, body, true).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "device {method} {path}");
        assert_eq!(body["error"]["code"], "this_machine_only");
    }
    assert!(state.satellites().running_ids().is_empty());
    assert!(state.store.get_secret(&vault_key("kitchen")).await.expect("vault").is_none());
}

/// A vault value whose inner id differs from its key's suffix is refused on read: a sealed value
/// moved between keys never takes over another satellite (or its room).
#[tokio::test]
async fn satellite_vault_entry_must_match_its_key() {
    let state = state_with(Vec::new(), Vec::new(), ScriptedBrain::new("", "", 1)).await;
    let psk = SatellitePsk::from_bytes(Zeroizing::new(PSK_BYTES)).expect("psk");
    let kitchen = SatelliteConfig::new("kitchen", "Kitchen", Some("Kitchen"), lan(50), 6053, MAC, psk)
        .expect("config");
    let sealed = kitchen.to_vault_bytes().expect("seal");
    state.store.put_secret(&vault_key("den"), &sealed).await.expect("put");
    state.store.put_secret(&vault_key("broken"), b"{not json").await.expect("put");
    assert_eq!(crate::start_satellites(&state).await.expect("start"), 0);
    assert!(state.satellites().running_ids().is_empty());
    let app = crate::app(state.clone());
    let (_, listed, _) = call(&app, Method::GET, "/api/v1/satellites", None, false).await;
    assert_eq!(listed["satellites"], json!([]));
}

/// With nothing paired, starting the satellites spawns nothing.
#[tokio::test]
async fn satellite_start_with_none_paired_is_free() {
    let state = base_state().await;
    assert_eq!(crate::start_satellites(&state).await.expect("start"), 0);
    assert!(state.satellites().running_ids().is_empty());
}

/// `POST /api/v1/satellites/discover` returns LAN-filtered mDNS hints on this machine.
#[tokio::test]
async fn satellite_discover_returns_lan_devices() {
    let device = DiscoveredSatellite::from_mdns(
        "kitchen-satellite",
        6053,
        vec![lan(40)],
        Some(MAC),
        Some("Noise_NNpsk0_25519_ChaChaPoly_SHA256"),
    )
    .expect("discovered");
    let state = state_with(Vec::new(), vec![device], ScriptedBrain::new("", "", 1)).await;
    let app = crate::app(state);
    let (status, body, text) = call(&app, Method::POST, "/api/v1/satellites/discover", None, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_no_psk(&text);
    assert_eq!(
        body["satellites"],
        json!([{
            "instance": "kitchen-satellite",
            "mac": "aabbccddeeff",
            "host_ip": "192.168.1.40",
            "addresses": ["192.168.1.40"],
            "port": 6053,
            "noise": true,
        }])
    );
}

/// Live status transitions from `connecting` to `connected` (clearing `last_error`), and a MAC
/// mismatch reports `error` with a sanitized message and never leaks the PSK.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_status_reports_connected_and_sanitized_errors() {
    let (listener, addr) = listener().await;
    let state = state_with(vec![(lan(50), addr)], Vec::new(), ScriptedBrain::new("", "", 1)).await;
    let app = crate::app(state.clone());
    let (status, created, text) =
        call(&app, Method::POST, "/api/v1/satellites", Some(pairing("192.168.1.50", Some("Kitchen"))), false).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_no_psk(&text);
    assert_eq!(created["state"], "connecting");
    assert_eq!(created["last_error"], Value::Null);

    // First dial: wrong MAC -> sanitized error state.
    let (stream, _) = tokio::time::timeout(LONG, listener.accept()).await.expect("dial").expect("accept");
    let mut impostor = MockConn::new(stream).handshake(&PSK_BYTES).await.ok().expect("handshake");
    assert_eq!(tokio::time::timeout(LONG, impostor.serve_setup("AA:BB:CC:DD:EE:00")).await.expect("bounded"), None);

    // Wait until the error shows up on GET /api/v1/satellites.
    let deadline = std::time::Instant::now() + LONG;
    loop {
        let (_, listed, raw) = call(&app, Method::GET, "/api/v1/satellites", None, false).await;
        assert_no_psk(&raw);
        if listed["satellites"][0]["state"] == "error" {
            let msg = listed["satellites"][0]["last_error"].as_str().unwrap_or("");
            assert!(msg.contains("MAC"), "expected sanitized MAC error, got: {msg}");
            assert_eq!(listed["satellites"][0]["connected"], false);
            break;
        }
        assert!(std::time::Instant::now() < deadline, "timed out waiting for error status: {listed}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Second dial: real device with matching MAC -> connected, last_error cleared.
    let _device = accept_device(&listener, MAC).await;
    wait_for(|| state.satellites().is_connected("kitchen")).await;
    let (_, listed, raw) = call(&app, Method::GET, "/api/v1/satellites", None, false).await;
    assert_no_psk(&raw);
    assert_eq!(listed["satellites"][0]["connected"], true);
    assert_eq!(listed["satellites"][0]["state"], "connected");
    assert_eq!(listed["satellites"][0]["last_error"], Value::Null);
    state.satellites().shutdown().await;
}

// ---------------------------------------------------------------------------------------------
// The room hint and the local-only chat turn
// ---------------------------------------------------------------------------------------------

#[test]
fn satellite_room_hint_fills_bare_commands_only() {
    let cases = [
        ("turn off the lights", Some("turn off the kitchen lights")),
        ("Turn off the lights.", Some("turn off the kitchen lights")),
        ("turn the lights on", Some("turn the kitchen lights on")),
        ("lights off", Some("kitchen lights off")),
        ("turn on lights", Some("turn on kitchen lights")),
        ("dim the lights to 30%", Some("dim the kitchen lights to 30%")),
        ("make the light purple", Some("make the kitchen light purple")),
        ("activate relax", Some("activate relax in kitchen")),
        ("turn off the office lights", None),
        ("turn off the kitchen lights", None),
        ("activate relax in den", None),
        ("what time is it", None),
        ("turn off the lights and the lamps", None),
        ("", None),
    ];
    for (said, expected) in cases {
        assert_eq!(room_hinted(said, "Kitchen").as_deref(), expected, "{said}");
    }
    assert_eq!(
        room_hinted("turn off the lights", "Living Room").as_deref(),
        Some("turn off the living room lights")
    );
    assert_eq!(room_hinted("turn off the lights", "<b>"), None, "an invalid room adds nothing");
    assert_eq!(room_hinted("turn off the lights", "   "), None);
}

fn open_policy() -> PrivacyPolicy {
    let mut policy = PrivacyPolicy::default();
    for domain in DomainTag::ALL {
        policy.set_policy(domain, DomainPolicy::CloudAllowed);
    }
    policy
}

/// The production chat fallback stays on this machine even when the privacy policy would send
/// the very same words to the cloud: the local model answers, the cloud gets nothing, and the
/// turn is stored only in a `locked_local` thread with pinned messages. The control turn shows
/// that this policy really does send an ordinary chat turn to the cloud.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_chat_turn_is_local_only_even_when_the_policy_allows_cloud() {
    let daemon = crate::test_support::TestDaemon::with_policy(open_policy()).await;
    let question = "what is the capital of france";

    // Control: an ordinary chat turn with this policy goes to the cloud.
    daemon.cloud.will_say("Paris (cloud).");
    let thread = daemon.new_thread("control").await;
    let _ = daemon
        .chat_body(json!({ "thread_id": thread, "message": question, "target": "force_cloud" }))
        .await;
    assert!(!daemon.cloud.requests().is_empty(), "the control turn reached the cloud");
    daemon.cloud.clear_requests();
    daemon.local.clear_requests();

    daemon.local.will_say("Paris.");
    let brain = StateBrain::new(daemon.state.clone());
    let satellite = SatelliteContext {
        id: "kitchen".to_owned(),
        name: "Kitchen Satellite".to_owned(),
        room: Some("Kitchen".to_owned()),
        host_ip: lan(50),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: core_satellites::SatelliteVaultAccess::Personal,
    };
    let answer = brain.chat_local(question, &satellite).await.expect("local answer");
    assert_eq!(answer, "Paris.");
    assert!(daemon.cloud.requests().is_empty(), "nothing of a satellite turn reaches the cloud");
    assert_eq!(daemon.local.requests().len(), 1);

    let threads = daemon.store.list_threads(50).await.expect("threads");
    let voice = threads.iter().find(|t| t.title == "Kitchen Satellite (voice)").expect("voice thread");
    assert!(voice.locked_local, "the satellite's thread is locked local");
    let messages = daemon.store.list_messages(voice.id, None).await.expect("messages");
    assert_eq!(messages.len(), 2);
    assert!(messages.iter().all(|m| m.pinned_local), "every stored message is pinned local");

    // A second turn reuses the same thread.
    daemon.local.will_say("About two million.");
    brain.chat_local("how many people live there", &satellite).await.expect("answer");
    assert!(daemon.cloud.requests().is_empty());
    let messages = daemon.store.list_messages(voice.id, None).await.expect("messages");
    assert_eq!(messages.len(), 4);
}

/// Without a local STT or TTS engine the production brain fails with the matching code instead
/// of reaching for anything else.
#[tokio::test]
async fn satellite_brain_without_engines_fails_closed() {
    let state = base_state().await;
    let brain = StateBrain::new(state);
    let wav = Zeroizing::new(core_satellites::audio::pcm16_16k_wav(&[0; 320]).to_vec());
    assert_eq!(brain.transcribe(wav).await.err(), Some(TurnError::SttUnavailable));
    assert_eq!(brain.synthesize("Hello.").await.err(), Some(TurnError::TtsUnavailable));
    let satellite = SatelliteContext {
        id: "k".into(),
        name: "K".into(),
        room: None,
        host_ip: lan(50),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: core_satellites::SatelliteVaultAccess::Personal,
    };
    assert_eq!(brain.reflex("turn off the lights", &satellite).await, None, "no Hue, no reflex");
}

// ---------------------------------------------------------------------------------------------
// Issue #116 (ADR-073): MediaPlayer, RAM-only LAN audio bridge, room Spotify routing & ducking
// ---------------------------------------------------------------------------------------------

async fn accept_device_with_media_player(
    listener: &TcpListener,
    mac: &str,
    mp_key: u32,
) -> MockSession<TcpStream> {
    let (stream, _) = tokio::time::timeout(LONG, listener.accept())
        .await
        .expect("the supervisor dials")
        .expect("accept");
    let mut session = MockConn::new(stream)
        .handshake(&PSK_BYTES)
        .await
        .ok()
        .expect("handshake");
    let entity = ListEntitiesMediaPlayerResponse {
        object_id: "speaker_media_player".into(),
        key: mp_key,
        name: "Kitchen Speaker".into(),
        unique_id: "kitchen-mp".into(),
        supports_pause: true,
        feature_flags: 0x3f,
    };
    let flags = tokio::time::timeout(
        LONG,
        session.serve_setup_with_media_player(mac, Some(entity)),
    )
    .await
    .expect("setup in time")
    .expect("the supervisor subscribes");
    assert_eq!(flags, VOICE_ASSISTANT_SUBSCRIBE_API_AUDIO);
    session
}

#[tokio::test]
async fn satellite_audio_bridge_enforces_lan_peer_and_constant_time_token() {
    let bridge = Arc::new(SatelliteAudioBridge::default());
    let token = bridge.register_test_chime();
    let app = satellite_audio_router(Arc::clone(&bridge));

    // Missing ConnectInfo fails closed with 403.
    let req = Request::builder()
        .uri(format!("/lan/satellite-audio/{}", token.as_str()))
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Public, CGNAT, link-local, and IPv4-mapped IPv6 peers are rejected with 403.
    for bad_ip in [
        "8.8.8.8",
        "100.64.0.1",
        "169.254.1.1",
        "fe80::1",
        "::ffff:192.168.1.40",
    ] {
        let ip: IpAddr = bad_ip.parse().expect("ip");
        assert!(!is_allowed_audio_peer(ip), "must reject {bad_ip}");
        let mut req = Request::builder()
            .uri(format!("/lan/satellite-audio/{}", token.as_str()))
            .body(Body::empty())
            .expect("req");
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip, 55000)));
        let resp = app.clone().oneshot(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "peer {bad_ip}");
    }

    // Wrong token from LAN peer is rejected with 401.
    let mut bad_tok = token.as_str().to_owned();
    bad_tok.pop();
    bad_tok.push(if token.ends_with('A') { 'B' } else { 'A' });
    let mut req = Request::builder()
        .uri(format!("/lan/satellite-audio/{bad_tok}"))
        .body(Body::empty())
        .expect("req");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(lan(40), 55000)));
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Valid token from LAN peer returns 200 audio/flac with Cache-Control: no-store and valid FLAC.
    let mut req = Request::builder()
        .uri(format!("/lan/satellite-audio/{}", token.as_str()))
        .body(Body::empty())
        .expect("req");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(lan(40), 55000)));
    let resp = app.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(header::CONTENT_TYPE).unwrap(), "audio/flac");
    assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .expect("flac body");
    assert!(body.len() > core_satellites::audio::FLAC_STREAMINFO_LEN + 12_800);
    assert_eq!(&body[0..4], b"fLaC");
    assert_eq!(body[4], 0x80, "STREAMINFO must be the final metadata block");
    assert_eq!(
        &body[core_satellites::audio::FLAC_STREAMINFO_LEN
            ..core_satellites::audio::FLAC_STREAMINFO_LEN + 2],
        &[0xFF, 0xF9],
        "first FLAC frame sync"
    );

    // N-2: one-shot chime token is removed on first fetch (replaying it returns 401).
    let mut replay = Request::builder()
        .uri(format!("/lan/satellite-audio/{}", token.as_str()))
        .body(Body::empty())
        .expect("req");
    replay
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(lan(40), 55000)));
    let replay_resp = app.clone().oneshot(replay).await.expect("resp");
    assert_eq!(
        replay_resp.status(),
        StatusCode::UNAUTHORIZED,
        "one-shot chime token must not replay"
    );
}

#[tokio::test]
async fn satellite_audio_bridge_streams_live_wav_and_drops_lagged_frames() {
    let bridge = Arc::new(SatelliteAudioBridge::default());
    let token = bridge.ensure_slot("kitchen", AudioStreamFormat::LIBRESPOT_PCM);
    let app = satellite_audio_router(Arc::clone(&bridge));

    let mut req = Request::builder()
        .uri(format!("/lan/satellite-audio/{}", token.as_str()))
        .body(Body::empty())
        .expect("req");
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(lan(40), 55001)));
    let resp = app.oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(header::CONTENT_TYPE).unwrap(), "audio/flac");
    assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");

    // Flood more chunks than the bounded broadcast capacity so slow consumers drop oldest frames
    // without growing memory unboundedly.
    for i in 0..(AUDIO_CHANNEL_CAPACITY + 10) {
        let mut chunk = vec![0u8; MAX_PCM_CHUNK_BYTES];
        chunk[0] = (i % 251) as u8;
        assert!(bridge.publish_pcm("kitchen", &chunk));
    }
    // Removing the slot closes the HTTP stream cleanly.
    bridge.remove_slot("kitchen");

    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .expect("streamed body");
    assert!(bytes.len() > core_satellites::audio::FLAC_STREAMINFO_LEN);
    assert_eq!(&bytes[0..4], b"fLaC");
    assert_eq!(bytes[4], 0x80);
    assert_eq!(
        &bytes[core_satellites::audio::FLAC_STREAMINFO_LEN
            ..core_satellites::audio::FLAC_STREAMINFO_LEN + 2],
        &[0xFF, 0xF9]
    );
    // At most AUDIO_CHANNEL_CAPACITY chunks survived in the bounded channel (plus FLAC framing overhead).
    let payload_len = bytes.len() - core_satellites::audio::FLAC_STREAMINFO_LEN;
    assert!(payload_len > 0);
    assert!(
        payload_len <= AUDIO_CHANNEL_CAPACITY * (MAX_PCM_CHUNK_BYTES + 128),
        "RAM bound enforced: {payload_len}"
    );
}

#[tokio::test]
async fn satellite_audio_and_test_media_are_never_on_remote_app() {
    let state = base_state().await;
    let token = state.satellites().audio_bridge().register_test_chime();
    let remote = crate::remote_app(state);

    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/lan/satellite-audio/{}", token.as_str()))
        .body(Body::empty())
        .expect("req");
    let resp = remote.clone().oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/satellites/kitchen/test-media")
        .body(Body::empty())
        .expect("req");
    let resp = remote.oneshot(req).await.expect("resp");
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[test]
fn satellite_lan_ip_selection_prefers_same_subnet() {
    let candidates: Vec<IpAddr> = vec![
        "10.0.0.5".parse().unwrap(),
        "192.168.1.10".parse().unwrap(),
        "fd00::10".parse().unwrap(),
    ];
    assert_eq!(
        pick_lan_ip_for_target(&candidates, "192.168.1.40".parse().unwrap()),
        Some("192.168.1.10".parse().unwrap())
    );
    assert_eq!(
        pick_lan_ip_for_target(&candidates, "fd00::40".parse().unwrap()),
        Some("fd00::10".parse().unwrap())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_discovers_media_player_and_serves_test_media_chime() {
    const MP_KEY: u32 = 0x55aa_1122;
    let brain = ScriptedBrain::new("unused", "unused", 100);
    let (listener, addr) = listener().await;
    let state = state_with(vec![(lan(50), addr)], Vec::new(), brain).await;
    // Serve the audio bridge on a local loopback listener for this test.
    let audio_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind audio");
    let audio_addr = audio_listener.local_addr().expect("audio addr");
    state
        .satellites()
        .audio_bridge()
        .set_base_url_override(Some(format!("http://{audio_addr}")));
    let audio_router = satellite_audio_router(state.satellites().audio_bridge())
        .into_make_service_with_connect_info::<SocketAddr>();
    let audio_task = tokio::spawn(async move {
        let _ = axum::serve(audio_listener, audio_router).await;
    });

    let app = crate::app(state.clone());
    let (status, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/satellites",
        Some(pairing("192.168.1.50", Some("Kitchen"))),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let mut device = accept_device_with_media_player(&listener, MAC, MP_KEY).await;
    wait_for(|| state.satellites().is_media_player_ready("kitchen")).await;

    // GET /satellites reports media_player_ready and librespot_available.
    let (status, listed, _) = call(&app, Method::GET, "/api/v1/satellites", None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["librespot_available"], false);
    assert_eq!(listed["satellites"][0]["media_player_ready"], true);
    assert_eq!(
        listed["satellites"][0]["spotify_bridge_speaker_name"],
        "Kitchen Speaker"
    );

    // Paired remote device is refused with 403 on test-media.
    let (status, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/satellites/kitchen/test-media",
        None,
        true,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Local browser triggers test-media -> satellite receives MediaPlayerCommandRequest with URL.
    let (status, body, _) = call(
        &app,
        Method::POST,
        "/api/v1/satellites/kitchen/test-media",
        None,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    let Message::MediaPlayerCommandRequest(cmd) = next(&mut device).await else {
        panic!("expected MediaPlayerCommandRequest for test-media");
    };
    assert_eq!(cmd.key, MP_KEY);
    assert!(cmd.has_media_url);
    assert!(cmd.has_announcement && cmd.announcement);
    assert!(cmd.media_url.starts_with(&format!("http://{audio_addr}/lan/satellite-audio/")));

    // Fetch the exact URL sent to the satellite and verify it returns the RAM-only FLAC chime.
    let flac_resp = reqwest::get(&cmd.media_url).await.expect("fetch chime");
    assert_eq!(flac_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        flac_resp.headers().get(reqwest::header::CONTENT_TYPE).unwrap(),
        "audio/flac"
    );
    let flac_bytes = flac_resp.bytes().await.expect("flac bytes");
    assert_eq!(&flac_bytes[0..4], b"fLaC");
    assert!(flac_bytes.len() > core_satellites::audio::FLAC_STREAMINFO_LEN + 12_800);

    // PATCH updates spotify_device_id and spotify_bridge_enabled persistently.
    let (status, patched, _) = call(
        &app,
        Method::PATCH,
        "/api/v1/satellites/kitchen",
        Some(json!({
            "spotify_device_id": "Kitchen Sonos",
            "spotify_bridge_enabled": true,
        })),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["spotify_device_id"], "Kitchen Sonos");
    assert_eq!(patched["spotify_bridge_enabled"], true);

    audio_task.abort();
    state.satellites().shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_voice_turn_ducks_and_resumes_media_player() {
    const MP_KEY: u32 = 0x9988_7766;
    let brain = ScriptedBrain::new("Turn off the lights.", "unused", 100);
    let (listener, addr) = listener().await;
    let state = state_with(vec![(lan(50), addr)], Vec::new(), brain).await;
    let app = crate::app(state.clone());
    let (status, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/satellites",
        Some(pairing("192.168.1.50", Some("Kitchen"))),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let mut device = accept_device_with_media_player(&listener, MAC, MP_KEY).await;
    wait_for(|| state.satellites().is_media_player_ready("kitchen")).await;

    // Report that the satellite's media_player is currently playing music (only emitted if the
    // supervisor sent SubscribeStatesRequest during setup — SF-1 fail-without-fix).
    assert!(
        device.states_subscribed,
        "supervisor must send SubscribeStatesRequest during session setup"
    );
    assert!(
        device
            .send_media_player_state(&MediaPlayerStateResponse {
                key: MP_KEY,
                state: MediaPlayerState::Playing,
                volume: 0.7,
                muted: false,
            })
            .await
    );
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Wake word arrives -> hub must immediately duck (Pause) before VoiceAssistantResponse.
    device.send_message(&wake()).await;
    let Message::MediaPlayerCommandRequest(duck) = next(&mut device).await else {
        panic!("expected MediaPlayerCommand::Pause duck before voice turn");
    };
    assert_eq!(duck.key, MP_KEY);
    assert!(duck.has_command && duck.command == MediaPlayerCommand::Pause);

    let Message::VoiceAssistantResponse(_) = next(&mut device).await else {
        panic!("expected VoiceAssistantResponse");
    };
    for expected in [VoiceAssistantEvent::RunStart, VoiceAssistantEvent::SttStart] {
        assert_eq!(event_of(&next(&mut device).await).map(|e| e.event_type), Some(expected));
    }

    // Complete the voice turn ("Turn off the lights.").
    device.send_message(&mic(3200, true)).await;
    let _turn = until_run_end(&mut device).await;

    // After the non-pause voice turn ends, the hub resumes playback on media_player!
    let Message::MediaPlayerCommandRequest(resume) = next(&mut device).await else {
        panic!("expected MediaPlayerCommand::Play resume after voice turn");
    };
    assert_eq!(resume.key, MP_KEY);
    assert!(resume.has_command && resume.command == MediaPlayerCommand::Play);

    state.satellites().shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_voice_turn_does_not_resume_when_user_asked_to_pause() {
    const MP_KEY: u32 = 0x1122_3344;
    let brain = ScriptedBrain::new("Pause music.", "Paused.", 100);
    let (listener, addr) = listener().await;
    let state = state_with(vec![(lan(50), addr)], Vec::new(), brain).await;
    let app = crate::app(state.clone());
    let (status, _, _) = call(
        &app,
        Method::POST,
        "/api/v1/satellites",
        Some(pairing("192.168.1.50", Some("Kitchen"))),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let mut device = accept_device_with_media_player(&listener, MAC, MP_KEY).await;
    wait_for(|| state.satellites().is_media_player_ready("kitchen")).await;

    assert!(
        device.states_subscribed,
        "supervisor must send SubscribeStatesRequest during session setup"
    );
    assert!(
        device
            .send_media_player_state(&MediaPlayerStateResponse {
                key: MP_KEY,
                state: MediaPlayerState::Playing,
                volume: 0.7,
                muted: false,
            })
            .await
    );
    tokio::time::sleep(Duration::from_millis(50)).await;

    device.send_message(&wake()).await;
    let Message::MediaPlayerCommandRequest(duck) = next(&mut device).await else {
        panic!("expected duck Pause");
    };
    assert_eq!(duck.command, MediaPlayerCommand::Pause);
    let Message::VoiceAssistantResponse(_) = next(&mut device).await else {
        panic!("expected VoiceAssistantResponse");
    };
    for expected in [VoiceAssistantEvent::RunStart, VoiceAssistantEvent::SttStart] {
        assert_eq!(event_of(&next(&mut device).await).map(|e| e.event_type), Some(expected));
    }
    device.send_message(&mic(3200, true)).await;
    let _turn = until_run_end(&mut device).await;

    // Must NOT send Play after a "Pause music." turn.
    let maybe_resume = tokio::time::timeout(Duration::from_millis(200), device.recv_message()).await;
    assert!(
        maybe_resume.is_err(),
        "must keep playback paused after pause command, got: {maybe_resume:?}"
    );
    state.satellites().shutdown().await;
}

#[test]
fn satellite_room_spotify_device_resolution_follows_precedence() {
    let base = SatelliteContext {
        id: "kitchen".into(),
        name: "Kitchen Satellite".into(),
        room: Some("Kitchen".into()),
        host_ip: lan(50),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: core_satellites::SatelliteVaultAccess::Personal,
    };
    // Neither configured -> None (falls back to global preferred speaker).
    assert_eq!(resolve_satellite_spotify_device(&base), None);

    // Explicit per-room Spotify speaker / device ID.
    let mut named = base.clone();
    named.spotify_device_id = Some("Kitchen Sonos".into());
    assert_eq!(
        resolve_satellite_spotify_device(&named).as_deref(),
        Some("Kitchen Sonos")
    );

    // Bridge enabled -> "<Room> Speaker" takes precedence.
    let mut bridge = named.clone();
    bridge.spotify_bridge_enabled = true;
    assert_eq!(
        resolve_satellite_spotify_device(&bridge).as_deref(),
        Some("Kitchen Speaker")
    );

    // Bridge enabled without room -> "<Name> Speaker".
    bridge.room = None;
    assert_eq!(
        resolve_satellite_spotify_device(&bridge).as_deref(),
        Some("Kitchen Satellite Speaker")
    );

    // Sentinel "bridge" device ID also resolves to "<Room> Speaker".
    let mut sentinel = base.clone();
    sentinel.spotify_device_id = Some("bridge".into());
    assert_eq!(
        resolve_satellite_spotify_device(&sentinel).as_deref(),
        Some("Kitchen Speaker")
    );
}

#[tokio::test]
async fn satellite_turn_spotify_device_overrides_global_preferred_speaker() {
    use core_connectors::spotify::fake::{connected_provider, FakeSpotifyWeb};
    use core_connectors::SpotifyWebApi;
    use core_mcp::{GateContext, McpHost, McpInvokeOutcome, McpToolCall};
    use core_types::{TaintedContext, TrustTaint};

    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([8; 32])).expect("store"));
    let web = FakeSpotifyWeb::new();
    web.on(
        "GET",
        "/v1/me/player",
        200,
        r#"{"is_playing":false,"item":{"uri":"spotify:track:4uLU6hMCjMI75M1A2tKUQC","name":"Song","duration_ms":200000,"artists":[{"name":"Band"}],"album":{"name":"Album"}}}"#,
    );
    web.on(
        "GET",
        "/v1/me/player/devices",
        200,
        r#"{"devices":[
          {"id":"devLiving1","name":"Living Room Sonos","type":"Speaker","is_active":true,"volume_percent":50},
          {"id":"devKitchen2","name":"Kitchen Speaker","type":"Speaker","is_active":false,"volume_percent":60}
        ]}"#,
    );
    web.on("PUT", "/v1/me/player/play", 204, "");
    let provider = connected_provider(&store, &web).await;
    let mcp = McpHost::new(Arc::clone(&store));
    crate::spotify_tools::register_spotify_tools(&mcp, SpotifyWebApi::new(provider), Arc::clone(&store))
        .await
        .expect("register");

    // Global preferred speaker is Living Room Sonos.
    store
        .put_secret(
            crate::spotify_player::PREFERRED_DEVICE_KEY,
            br#""Living Room Sonos""#,
        )
        .await
        .expect("put preferred");

    let kitchen = SatelliteContext {
        id: "kitchen".into(),
        name: "Kitchen Satellite".into(),
        room: Some("Kitchen".into()),
        host_ip: lan(50),
        spotify_device_id: None,
        spotify_bridge_enabled: true,
        vault_access: core_satellites::SatelliteVaultAccess::Personal,
    };
    let room_target = resolve_satellite_spotify_device(&kitchen);
    assert_eq!(room_target.as_deref(), Some("Kitchen Speaker"));

    let args = serde_json::Map::new();
    let call = McpToolCall::new(crate::spotify_tools::SPOTIFY_SERVER_ID, "play", &args).expect("call");
    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Media, DomainPolicy::CloudAllowed);
    let tainted = TaintedContext::new(call, DomainTag::Media, TrustTaint::TrustedUser);
    let gate = GateContext {
        policy: &policy,
        consent: None,
        is_unattended: false,
    };

    let outcome = crate::spotify_tools::with_turn_spotify_device(room_target, async {
        mcp.invoke(tainted, gate).await
    })
    .await
    .expect("invoke");
    let McpInvokeOutcome::Completed { output } = outcome else {
        panic!("expected completed outcome");
    };
    assert!(!output.as_local_ref().is_error, "{:?}", output.as_local_ref());
    let text = output.as_local_ref().text();
    assert!(
        text.contains("Kitchen Speaker"),
        "expected playback routed to Kitchen Speaker, got: {text}"
    );
    let writes = web.writes();
    assert!(
        writes
            .iter()
            .any(|req| req.path.contains("device_id=devKitchen2")),
        "Spotify PUT /play must target devKitchen2, got: {writes:?}"
    );
}

/// Issue #116 (N-1): rotating a live stream token invalidates the old token while preserving the
/// broadcast channel.
#[tokio::test]
async fn satellite_audio_live_token_rotation_invalidates_previous_token() {
    let bridge = Arc::new(SatelliteAudioBridge::default());
    let first = bridge.ensure_slot("kitchen", AudioStreamFormat::LIBRESPOT_PCM);
    let second = bridge
        .rotate_slot_token("kitchen")
        .expect("rotated token");
    assert_ne!(first.as_str(), second.as_str());
    assert!(
        bridge.lookup_token(&first).is_none(),
        "previous token must be invalidated after rotation"
    );
    assert!(
        bridge.lookup_token(&second).is_some(),
        "new rotated token must resolve to the live slot"
    );
}

/// Issue #116 (SF-4): the LAN audio listener bounds concurrent TCP connections at accept time
/// BEFORE spawning an HTTP handler, dropping excess connections until a permit is freed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_audio_listener_bounds_connections_at_accept_time() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{watch, Semaphore};

    let bridge = Arc::new(SatelliteAudioBridge::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let conn_slots = Arc::new(Semaphore::new(2));
    let (stop_tx, stop_rx) = watch::channel(false);
    let router = satellite_audio_router(Arc::clone(&bridge));
    let server = tokio::spawn(crate::satellite_audio::run_lan_audio_listeners_with(
        vec![(addr.ip(), listener)],
        router,
        Arc::clone(&conn_slots),
        Duration::from_secs(5),
        stop_rx,
    ));

    // Occupy all 2 accept-time permits with idle TCP connections sending no headers yet.
    let c1 = TcpStream::connect(addr).await.expect("c1");
    let c2 = TcpStream::connect(addr).await.expect("c2");
    wait_for(|| conn_slots.available_permits() == 0).await;

    // A 3rd connection must be dropped at accept time (cannot complete an HTTP request).
    let token = bridge.register_test_chime();
    let mut c3 = TcpStream::connect(addr).await.expect("c3");
    let _ = c3
        .write_all(
            format!(
                "GET /lan/satellite-audio/{} HTTP/1.1\r\nHost: localhost\r\n\r\n",
                token.as_str()
            )
            .as_bytes(),
        )
        .await;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), c3.read(&mut buf))
        .await
        .expect("dropped promptly")
        .unwrap_or(0);
    assert_eq!(n, 0, "excess connection beyond semaphore cap must be dropped before HTTP");

    // Releasing one idle connection frees a permit so a valid fetch succeeds.
    drop(c1);
    wait_for(|| conn_slots.available_permits() >= 1).await;
    let resp = reqwest::get(format!("http://{addr}/lan/satellite-audio/{}", token.as_str()))
        .await
        .expect("fetch after permit freed");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    drop(c2);
    stop_tx.send_replace(true);
    let _ = tokio::time::timeout(LONG, server).await;
}

/// Issue #116 (SF-4): slow/stalled unauthenticated LAN hosts sending incomplete HTTP headers are
/// disconnected after the header-read timeout and their connection permit is returned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_audio_listener_enforces_header_read_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{watch, Semaphore};

    let bridge = Arc::new(SatelliteAudioBridge::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let conn_slots = Arc::new(Semaphore::new(2));
    let (stop_tx, stop_rx) = watch::channel(false);
    let router = satellite_audio_router(Arc::clone(&bridge));
    let server = tokio::spawn(crate::satellite_audio::run_lan_audio_listeners_with(
        vec![(addr.ip(), listener)],
        router,
        Arc::clone(&conn_slots),
        Duration::from_millis(150),
        stop_rx,
    ));

    let mut slow = TcpStream::connect(addr).await.expect("slow connect");
    slow.write_all(b"GET /lan/satellite-audio/partial")
        .await
        .expect("partial write");
    let mut buf = [0u8; 64];
    let res = tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf))
        .await
        .expect("header-read timeout must close stalled socket");
    assert_eq!(res.unwrap_or(0), 0, "stalled client must see EOF/close");
    wait_for(|| conn_slots.available_permits() == 2).await;

    stop_tx.send_replace(true);
    let _ = tokio::time::timeout(LONG, server).await;
}

/// Issue #116 (N-7): empty `spotify_device_id: ""` normalizes to `null` consistently on both
/// `POST /api/v1/satellites` and `PATCH /api/v1/satellites/:id`.
#[tokio::test]
async fn satellite_create_and_patch_normalize_empty_spotify_device_id() {
    let state = state_with(Vec::new(), Vec::new(), ScriptedBrain::new("", "", 1)).await;
    let app = crate::app(state.clone());

    let mut body = pairing("192.168.1.50", Some("Kitchen"));
    body["spotify_device_id"] = json!("   ");
    let (status, created, _) = call(&app, Method::POST, "/api/v1/satellites", Some(body), false).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["spotify_device_id"], Value::Null);

    let (status, patched, _) = call(
        &app,
        Method::PATCH,
        "/api/v1/satellites/kitchen",
        Some(json!({ "spotify_device_id": "" })),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["spotify_device_id"], Value::Null);

    state.satellites().shutdown().await;
}

/// Issue #116 / `ADR-057` Media amendment: Spotify reflexes on voice satellites honor
/// `Settings -> Privacy -> Media`:
/// - When `Media` is `LocalOnly`, the remote Spotify Web API call is refused (zero outbound writes).
/// - When `Media` is `CloudAllowed`, the Spotify reflex runs and targets the satellite's room
///   speaker, while all room audio, transcripts, and LLM chat turns remain strictly `force_local()`.
#[tokio::test]
async fn satellite_reflex_enforces_local_only_boundary_for_remote_spotify() {
    use core_connectors::spotify::fake::{connect_account, FakeSpotifyWeb, NoTokenEndpoint};

    let satellite = SatelliteContext {
        id: "kitchen".into(),
        name: "Kitchen Satellite".into(),
        room: Some("Kitchen".into()),
        host_ip: lan(50),
        spotify_device_id: None,
        spotify_bridge_enabled: true,
        vault_access: core_satellites::SatelliteVaultAccess::Personal,
    };

    // 1. Media = LocalOnly -> refused, zero outbound Spotify requests.
    let mut local_media_policy = open_policy();
    local_media_policy.set_policy(DomainTag::Media, DomainPolicy::LocalOnly);
    let daemon = crate::test_support::TestDaemon::with_policy(local_media_policy).await;
    let web = FakeSpotifyWeb::new();
    web.on("PUT", "/v1/me/player/pause", 204, "");
    let state = daemon
        .state
        .clone()
        .with_spotify_transports(Arc::new(NoTokenEndpoint), Arc::clone(&web) as _);
    connect_account(state.spotify().provider(), "spotify").await;
    crate::spotify_tools::sync_spotify_tools(&state).await;

    let brain = StateBrain::new(state);
    let reply = brain
        .reflex("pause", &satellite)
        .await
        .expect("spotify reflex matched");
    assert!(
        reply.contains("only use this hub"),
        "LocalOnly media policy must refuse remote Spotify call: {reply}"
    );
    assert!(
        web.writes().is_empty(),
        "zero outbound Spotify HTTP requests when Media is LocalOnly"
    );

    // 2. Media = CloudAllowed -> Spotify reflex runs cleanly against the API.
    let daemon = crate::test_support::TestDaemon::with_policy(open_policy()).await;
    let web = FakeSpotifyWeb::new();
    web.on("PUT", "/v1/me/player/pause", 204, "");
    let state = daemon
        .state
        .clone()
        .with_spotify_transports(Arc::new(NoTokenEndpoint), Arc::clone(&web) as _);
    connect_account(state.spotify().provider(), "spotify").await;
    crate::spotify_tools::sync_spotify_tools(&state).await;

    let brain = StateBrain::new(state);
    let reply = brain
        .reflex("pause", &satellite)
        .await
        .expect("spotify reflex matched");
    assert_eq!(reply, "Paused.");
    assert_eq!(web.writes().len(), 1, "CloudAllowed media reflex calls Spotify");
}

/// Streaming LLM tokens into `SatelliteChunker` + pipelined Kokoro TTS must start synthesizing
/// and streaming sentence 1 BEFORE the LLM finishes generating sentence 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_streaming_llm_speaks_first_sentence_before_reply_finishes() {
    struct StreamingBrain {
        sent1_spoken: Arc<tokio::sync::Notify>,
        allow_sent2: Arc<tokio::sync::Notify>,
        spoken: Arc<StdMutex<Vec<String>>>,
    }

    #[async_trait]
    impl SatelliteBrain for StreamingBrain {
        async fn transcribe(&self, _wav: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, TurnError> {
            Ok(Zeroizing::new("Give me a coffee tip.".to_owned()))
        }
        async fn reflex(&self, _utterance: &str, _sat: &SatelliteContext) -> Option<String> {
            None
        }
        async fn chat_local(
            &self,
            _transcript: &str,
            _sat: &SatelliteContext,
        ) -> Result<String, TurnError> {
            unreachable!("streaming turn must use chat_local_stream")
        }
        async fn chat_local_stream(
            &self,
            _transcript: &str,
            _sat: &SatelliteContext,
            deltas: tokio::sync::mpsc::Sender<String>,
        ) -> Result<(), TurnError> {
            deltas.send("Use fresh beans. ".to_owned()).await.unwrap();
            // Block sentence 2 until sentence 1 has actually entered TTS!
            self.allow_sent2.notified().await;
            deltas.send("Grind them right before brewing.".to_owned()).await.unwrap();
            Ok(())
        }
        async fn synthesize(&self, sentence: &str) -> Result<Zeroizing<Vec<u8>>, TurnError> {
            self.spoken.lock().unwrap().push(sentence.to_owned());
            if sentence.contains("fresh beans") {
                self.sent1_spoken.notify_one();
            }
            let tone = vec![1000i16; 24 * 120];
            Ok(pcm16_wav(&tone, 24_000))
        }
    }

    let sent1_spoken = Arc::new(tokio::sync::Notify::new());
    let allow_sent2 = Arc::new(tokio::sync::Notify::new());
    let spoken = Arc::new(StdMutex::new(Vec::new()));
    let brain = Arc::new(StreamingBrain {
        sent1_spoken: Arc::clone(&sent1_spoken),
        allow_sent2: Arc::clone(&allow_sent2),
        spoken: Arc::clone(&spoken),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let manager = SatelliteManager::new(
        SatelliteNet::for_tests(vec![(lan(71), addr)], Vec::new()),
        timings(),
    );
    manager.set_brain(brain);
    let state = base_state().await.with_satellites(manager);
    let app = crate::app(state.clone());
    let (status, body, _) = call(
        &app,
        Method::POST,
        "/api/v1/satellites",
        Some(pairing("192.168.1.71", Some("Office"))),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let mut device = accept_device(&listener, MAC).await;

    start_run(&mut device).await;
    device.send_message(&mic(3200, true)).await;

    // Sentence 1 MUST enter TTS while sentence 2 is still blocked in the LLM stream!
    tokio::time::timeout(Duration::from_secs(3), sent1_spoken.notified())
        .await
        .expect("sentence 1 entered TTS before sentence 2 finished generating");
    allow_sent2.notify_one();

    let turn = until_run_end(&mut device).await;
    assert!(events(&turn).contains(&VoiceAssistantEvent::TtsStreamStart));
    assert!(events(&turn).contains(&VoiceAssistantEvent::TtsStreamEnd));
    assert_eq!(
        *spoken.lock().unwrap(),
        vec!["Use fresh beans.", "Grind them right before brewing."]
    );
    state.satellites().shutdown().await;
}

/// When `backchannel_delay` is configured and a non-reflex turn takes longer than that delay,
/// the satellite emits a subtle in-RAM thinking cue before the spoken answer streams. When the
/// turn is fast, zero thinking cue audio is added.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_backchannel_fires_only_on_slow_turns() {
    struct DelayedBrain {
        delay: Duration,
    }

    #[async_trait]
    impl SatelliteBrain for DelayedBrain {
        async fn transcribe(&self, _wav: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, TurnError> {
            Ok(Zeroizing::new("Explain quantum tunneling.".to_owned()))
        }
        async fn reflex(&self, _u: &str, _s: &SatelliteContext) -> Option<String> {
            None
        }
        async fn chat_local(&self, _t: &str, _s: &SatelliteContext) -> Result<String, TurnError> {
            tokio::time::sleep(self.delay).await;
            Ok("Particles can cross barriers.".to_owned())
        }
        async fn synthesize(&self, _sentence: &str) -> Result<Zeroizing<Vec<u8>>, TurnError> {
            let tone = vec![500i16; 24 * 100]; // 100 ms = 3200 bytes at 16 kHz
            Ok(pcm16_wav(&tone, 24_000))
        }
    }

    let cue_len = core_satellites::audio::thinking_cue_pcm().len();
    assert!(cue_len > 0);

    // 1. Slow turn (120 ms > 30 ms backchannel_delay): plays cue + spoken sentence.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut t = timings();
    t.backchannel_delay = Some(Duration::from_millis(30));
    let manager = SatelliteManager::new(
        SatelliteNet::for_tests(vec![(lan(72), addr)], Vec::new()),
        t,
    );
    manager.set_brain(Arc::new(DelayedBrain {
        delay: Duration::from_millis(120),
    }));
    let state = base_state().await.with_satellites(manager);
    let app = crate::app(state.clone());
    let (status, body, _) = call(
        &app,
        Method::POST,
        "/api/v1/satellites",
        Some(pairing("192.168.1.72", None)),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let mut device = accept_device(&listener, MAC).await;
    start_run(&mut device).await;
    device.send_message(&mic(3200, true)).await;
    let slow_turn = until_run_end(&mut device).await;
    assert_eq!(
        audio_bytes(&slow_turn),
        cue_len + 3200,
        "slow turn must emit thinking cue + spoken sentence"
    );
    state.satellites().shutdown().await;

    // 2. Fast turn (0 ms < 500 ms backchannel_delay): zero thinking cue.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut t = timings();
    t.backchannel_delay = Some(Duration::from_millis(500));
    let manager = SatelliteManager::new(
        SatelliteNet::for_tests(vec![(lan(73), addr)], Vec::new()),
        t,
    );
    manager.set_brain(Arc::new(DelayedBrain {
        delay: Duration::ZERO,
    }));
    let state = base_state().await.with_satellites(manager);
    let app = crate::app(state.clone());
    let (status, body, _) = call(
        &app,
        Method::POST,
        "/api/v1/satellites",
        Some(pairing("192.168.1.73", None)),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let mut device = accept_device(&listener, MAC).await;
    start_run(&mut device).await;
    device.send_message(&mic(3200, true)).await;
    let fast_turn = until_run_end(&mut device).await;
    assert_eq!(
        audio_bytes(&fast_turn),
        3200,
        "fast turn must NOT emit thinking cue"
    );
    state.satellites().shutdown().await;
}

/// Early clause-1 splitting breaks a long opening sentence on `,` after 28+ chars so Kokoro
/// starts speaking the opening phrase immediately, while never packing subsequent sentences.
#[test]
fn satellite_chunker_splits_first_clause_early_and_never_packs() {
    let mut chunker = crate::satellites::SatelliteChunker::new(1200);
    let first = chunker.push("To make better pour-over coffee, use a gooseneck kettle. ");
    assert_eq!(first.len(), 2);
    assert_eq!(first[0].as_str(), "To make better pour-over coffee,");
    assert_eq!(first[1].as_str(), "use a gooseneck kettle.");
    let rest = chunker.push("Keep water near 200 degrees.");
    let tail = chunker.finish();
    let all_rest: Vec<String> = rest.into_iter().chain(tail).map(|s| s.to_string()).collect();
    assert_eq!(all_rest, vec!["Keep water near 200 degrees."]);

    // Review SF-1: a reply starting with a fenced code block must drop the code and still speak
    // the prose that follows it (never inverting fence state).
    let mut fenced = crate::satellites::SatelliteChunker::new(1200);
    let mut spoken: Vec<String> = fenced
        .push("```python\nprint(\"hello\")\n```\nHere is the explanation.")
        .into_iter()
        .chain(fenced.finish())
        .map(|s| s.to_string())
        .collect();
    spoken.retain(|s| !s.is_empty());
    assert_eq!(spoken, vec!["Here is the explanation."]);
}

/// Tier A privacy invariants for isolated `DomainTag::Public` cloud voice fallback:
/// 1. Pure `Public` utterance with `Public = CloudAllowed` routes ONLY the isolated question to
///    cloud on a zero-history ephemeral thread that is deleted immediately afterward.
/// 2. Any personal-domain utterance (e.g. Calendar, Tasks, Finance, Email) NEVER reaches cloud
///    even when `Public = CloudAllowed` (and even with `open_policy()`).
/// 3. Pure `Public` utterance with `Public = LocalOnly` NEVER reaches cloud and falls back to
///    local.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_public_cloud_fallback_enforces_strict_privacy_isolation() {
    let satellite = SatelliteContext {
        id: "office".to_owned(),
        name: "Office Satellite".to_owned(),
        room: Some("Office".to_owned()),
        host_ip: lan(51),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: core_satellites::SatelliteVaultAccess::Personal,
    };

    // --- Case 1: Pure Public + Public=CloudAllowed -> isolated ephemeral cloud turn ---
    let mut public_only_cloud = PrivacyPolicy::default();
    public_only_cloud.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    let daemon = crate::test_support::TestDaemon::with_policy(public_only_cloud).await;
    let brain = StateBrain::new(daemon.state.clone());

    // Seed prior personal satellite history first to prove it is NOT leaked to cloud.
    daemon.local.will_say("You have a dentist appointment at 3 PM.");
    let _ = brain
        .chat_local("what is on my calendar today", &satellite)
        .await
        .expect("local calendar turn");
    assert!(daemon.cloud.requests().is_empty(), "calendar turn must stay local");
    daemon.local.clear_requests();
    daemon.cloud.clear_requests();

    // Now ask a pure Public open-world question via streaming satellite turn.
    daemon.cloud.will_say("NVIDIA is trading around 135 dollars.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    brain
        .chat_local_stream("what is nvidia trading at right now", &satellite, tx)
        .await
        .expect("public cloud stream");
    let mut spoken = String::new();
    while let Some(chunk) = rx.recv().await {
        spoken.push_str(&chunk);
    }
    assert_eq!(spoken, "NVIDIA is trading around 135 dollars.");
    assert_eq!(daemon.cloud.requests().len(), 1, "pure public turn uses cloud");
    assert!(daemon.local.requests().is_empty(), "local model was not invoked");

    // Verify zero prior satellite history leaked into the cloud request body.
    let cloud_req = format!("{:?}", daemon.cloud.requests()[0]);
    assert!(
        !cloud_req.contains("dentist"),
        "ephemeral cloud turn must NOT include prior satellite thread history: {cloud_req}"
    );

    // Verify ephemeral thread was deleted immediately after the turn.
    let threads = daemon.store.list_threads(50).await.expect("threads");
    assert!(
        !threads.iter().any(|t| t.title == "Voice public lookup"),
        "ephemeral public lookup thread must be deleted after turn"
    );

    // --- Case 2: Personal domain utterance NEVER goes to cloud even when Public=CloudAllowed ---
    daemon.cloud.clear_requests();
    daemon.local.clear_requests();
    daemon.local.will_say("Your next meeting is at 2 PM.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    brain
        .chat_local_stream("check my calendar for meetings", &satellite, tx)
        .await
        .expect("personal turn stays local");
    let mut personal_reply = String::new();
    while let Some(chunk) = rx.recv().await {
        personal_reply.push_str(&chunk);
    }
    assert_eq!(personal_reply, "Your next meeting is at 2 PM.");
    assert!(
        daemon.cloud.requests().is_empty(),
        "personal calendar turn must NEVER hit cloud"
    );
    assert_eq!(daemon.local.requests().len(), 1);

    // --- Case 3: Pure Public with Public=LocalOnly NEVER reaches cloud ---
    let mut strict_local = PrivacyPolicy::default();
    strict_local.set_policy(DomainTag::Public, DomainPolicy::LocalOnly);
    let local_daemon = crate::test_support::TestDaemon::with_policy(strict_local).await;
    let local_brain = StateBrain::new(local_daemon.state.clone());
    local_daemon.local.will_say("Paris is the capital of France.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    local_brain
        .chat_local_stream("what is the capital of france", &satellite, tx)
        .await
        .expect("strict local stream");
    let mut local_reply = String::new();
    while let Some(chunk) = rx.recv().await {
        local_reply.push_str(&chunk);
    }
    assert_eq!(local_reply, "Paris is the capital of France.");
    assert!(
        local_daemon.cloud.requests().is_empty(),
        "Public=LocalOnly must fail closed to local"
    );
    assert_eq!(local_daemon.local.requests().len(), 1);
}

/// Regression test: with built-in Spotify + Personal (`os_tools`) registered (just like the live
/// daemon), common words like "the" or "in" in pure `Public` questions ("What's the NVIDIA stock
/// price?", "What's the weather in Tokyo?") must NOT match Spotify/Personal tools, must NOT offer
/// music, and MUST route to the isolated `Public` cloud fallback when `Public = CloudAllowed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_public_cloud_not_hijacked_by_spotify_or_personal_tool_stopwords() {
    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    policy.set_policy(DomainTag::Media, DomainPolicy::CloudAllowed);
    let daemon = crate::test_support::TestDaemon::with_policy(policy).await;

    // Register real built-in Personal (`os_tools`) and Spotify MCP servers — the exact setup that
    // previously caused `"the"` in `"What's the NVIDIA stock price?"` to match Spotify/Personal
    // descriptions and block `try_public_cloud_stream()`.
    crate::os_tools::register_personal_tools(&daemon.state.mcp, daemon.state.store.clone())
        .await
        .expect("personal tools");
    crate::spotify_tools::register_spotify_tools(
        &daemon.state.mcp,
        daemon.state.spotify.api.clone(),
        daemon.state.store.clone(),
    )
    .await
    .expect("spotify tools");
    daemon
        .state
        .spotify
        .tools_registered
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let brain = StateBrain::new(daemon.state.clone());
    let satellite = SatelliteContext {
        id: "office".to_owned(),
        name: "Office Satellite".to_owned(),
        room: Some("Office".to_owned()),
        host_ip: lan(52),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: core_satellites::SatelliteVaultAccess::Personal,
    };

    for (prompt, expected_reply) in [
        (
            "What's the NVIDIA stock price?",
            "NVIDIA is trading at 135 dollars.",
        ),
        (
            "What's the weather in Tokyo?",
            "It is 62 degrees and clear in Tokyo.",
        ),
    ] {
        daemon.cloud.clear_requests();
        daemon.local.clear_requests();
        daemon.cloud.will_say(expected_reply);
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        brain
            .chat_local_stream(prompt, &satellite, tx)
            .await
            .expect("public cloud stream");
        let mut spoken = String::new();
        while let Some(chunk) = rx.recv().await {
            spoken.push_str(&chunk);
        }
        assert_eq!(spoken, expected_reply, "prompt={prompt}");
        assert_eq!(
            daemon.cloud.requests().len(),
            1,
            "pure public prompt `{prompt}` must reach cloud even with Spotify + Personal registered"
        );
        assert!(
            daemon.local.requests().is_empty(),
            "pure public prompt `{prompt}` must not fall back to local with Spotify tools"
        );
    }
}

/// Regression tests for the unified Chat+Voice turn-prep pipeline and Round-2 deadlock fix:
/// 1. Voice satellites retrieve personal vault memories via shared Layer B (`build_request_with`)
///    and include them in the local prompt (never sent to cloud).
/// 2. A non-direct-write MCP tool call that enters Round 2 (`route_stream(follow)`) completes
///    promptly without deadlocking on Round 1's per-thread mutex (`drop(stream)`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn satellite_unified_turn_prep_recalls_vault_and_round2_tool_followup_does_not_deadlock() {
    use core_store::MemoryStore;
    use core_types::{FactKey, MemoryEntry, TrustTaint};

    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    let daemon = crate::test_support::TestDaemon::with_policy(policy).await;

    // Seed a personal memory in the encrypted vault.
    let now = chrono::Utc::now();
    let mem = MemoryEntry {
        id: uuid::Uuid::new_v4(),
        title: "Home gate code".to_owned(),
        content: "The home gate code is 4829.".to_owned(),
        domain: DomainTag::Notes,
        trust: TrustTaint::TrustedUser,
        source_refs: vec!["user:note".to_owned()],
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    let key = FactKey::exact("Home gate code", "The home gate code is 4829.").expect("key");
    daemon
        .store
        .remember_memory(&mem, &key)
        .await
        .expect("remember");

    crate::os_tools::start_personal_tools(&daemon.state).await;

    let brain = StateBrain::new(daemon.state.clone());
    let satellite = SatelliteContext {
        id: "office".to_owned(),
        name: "Office Satellite".to_owned(),
        room: Some("Office".to_owned()),
        host_ip: lan(53),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: core_satellites::SatelliteVaultAccess::Personal,
    };

    // 1. Vault memory recall: "What's my gate code?" must retrieve "4829" locally and never hit cloud.
    daemon.local.will_say("Your gate code is 4829.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    brain
        .chat_local_stream("What's my gate code?", &satellite, tx)
        .await
        .expect("recall stream");
    let mut reply = String::new();
    while let Some(c) = rx.recv().await {
        reply.push_str(&c);
    }
    assert_eq!(reply, "Your gate code is 4829.");
    assert!(daemon.cloud.requests().is_empty(), "vault recall stays local");
    let local_req_str = format!("{:?}", daemon.local.requests()[0]);
    assert!(
        local_req_str.contains("4829"),
        "shared Layer B retrieval must inject vault memory into voice prompt: {local_req_str}"
    );

    // 2. Round-2 tool follow-up deadlock regression:
    // Round 1 calls `personal__search_conversations` (a ReadOnly tool, NOT a direct-write skip),
    // which enters Round 2 `route_stream(follow)`. Without `drop(stream)`, this deadlocked forever!
    daemon.local.clear_requests();
    daemon.local.will_call(
        "personal__search_conversations",
        &json!({ "query": "gate code" }),
    );
    daemon.local.will_say("No earlier chats mentioned that.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    tokio::time::timeout(
        Duration::from_secs(5),
        brain.chat_local_stream("Search my past chats for gate code", &satellite, tx),
    )
    .await
    .expect("Round-2 tool follow-up must NOT deadlock on thread_guard")
    .expect("tool follow-up stream");
    let mut reply2 = String::new();
    while let Some(c) = rx.recv().await {
        reply2.push_str(&c);
    }
    assert_eq!(reply2, "No earlier chats mentioned that.");
    assert_eq!(daemon.local.requests().len(), 2, "Round 1 + Round 2 both ran");
}

/// Tier A privacy boundary: a `Household` (default) satellite MUST refuse personal vault queries
/// strictly in code without invoking the LLM, cloud, or reading vault records, while still
/// allowing household timers and public lookups. Also verifies `reply_asks_followup` detection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn household_satellite_blocks_personal_vault_and_allows_timers_and_followup_detection() {
    use core_satellites::SatelliteVaultAccess;
    use core_store::MemoryStore;
    use core_types::{FactKey, MemoryEntry, TrustTaint};

    assert!(crate::satellites::reply_asks_followup("Which speaker did you want?"));
    assert!(crate::satellites::reply_asks_followup("Did you mean \"Office\"?"));
    assert!(!crate::satellites::reply_asks_followup("Timer set for 5 minutes."));
    assert!(!crate::satellites::reply_asks_followup("Paused."));

    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    let daemon = crate::test_support::TestDaemon::with_policy(policy).await;

    let now = chrono::Utc::now();
    let mem = MemoryEntry {
        id: uuid::Uuid::new_v4(),
        title: "Home gate code".to_owned(),
        content: "The home gate code is 4829.".to_owned(),
        domain: DomainTag::Notes,
        trust: TrustTaint::TrustedUser,
        source_refs: vec!["user:note".to_owned()],
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    let key = FactKey::exact("Home gate code", "The home gate code is 4829.").expect("key");
    daemon.store.remember_memory(&mem, &key).await.expect("remember");

    let brain = StateBrain::new(daemon.state.clone());
    let living_room = SatelliteContext {
        id: "living-room".to_owned(),
        name: "Living Room".to_owned(),
        room: Some("Living Room".to_owned()),
        host_ip: lan(54),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: SatelliteVaultAccess::Household,
    };

    // 1. Personal vault query is refused strictly in code (zero LLM or cloud calls).
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    brain
        .chat_local_stream("Check my calendar for today", &living_room, tx)
        .await
        .expect("refused cleanly");
    let mut reply = String::new();
    while let Some(c) = rx.recv().await {
        reply.push_str(&c);
    }
    assert_eq!(reply, "Personal vault access isn't enabled on this speaker.");
    assert!(daemon.local.requests().is_empty(), "LLM must not be called on refused vault turn");
    assert!(daemon.cloud.requests().is_empty(), "cloud must not be called on refused vault turn");

    // 2. Household timer reflex works instantly (< 5ms) even on a Household satellite.
    let timer_reply = brain
        .reflex("Set a pasta timer for 8 minutes", &living_room)
        .await
        .expect("timer reflex");
    assert_eq!(timer_reply, "Set a pasta timer for 8 minutes.");
    let cancel_reply = brain
        .reflex("Cancel the pasta timer", &living_room)
        .await
        .expect("cancel reflex");
    assert_eq!(cancel_reply, "Cancelled your pasta timer.");
}

/// ADR-078 (Tier A): anyone in the room can talk to a shared speaker, so it neither names, counts
/// nor cancels a timer set in chat or on a personal speaker, and answers as if there were none.
/// Fails without the `may_reach` filter in `TimerRegistry::list` and `cancel`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_household_speaker_never_reveals_or_cancels_a_private_timer() {
    use core_satellites::SatelliteVaultAccess;

    let state = base_state().await;
    let app = crate::app(state.clone());
    let brain = StateBrain::new(state);
    let speaker = |id: &str, vault_access| SatelliteContext {
        id: id.to_owned(),
        name: id.to_owned(),
        room: None,
        host_ip: lan(54),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access,
    };
    let kitchen = speaker("kitchen", SatelliteVaultAccess::Household);
    let hall = speaker("hall", SatelliteVaultAccess::Household);
    let bedroom = speaker("bedroom", SatelliteVaultAccess::Personal);
    let ask = |at: &SatelliteContext, text: &'static str| {
        let (brain, at) = (&brain, at.clone());
        async move { brain.reflex(text, &at).await.expect(text) }
    };
    let questions = [
        ("What timers are running?", "No timers are running on the shared speakers."),
        ("How much time is left on my timer?", "No timers are running on the shared speakers."),
        ("Cancel all timers", "No timers are running on the shared speakers."),
        ("Cancel the timer", "No timers are running on the shared speakers."),
        ("Cancel the insulin timer", "I couldn't find a insulin timer to cancel."),
        ("How much time is left on the insulin timer?", "No timers are running on the shared speakers."),
    ];

    // The answers without any timer are the answers with private ones.
    for (text, answer) in questions {
        assert_eq!(ask(&kitchen, text).await, answer, "{text}");
    }
    ask(&bedroom, "Set an insulin timer for 20 minutes").await;
    let (status, thread, _) = call(&app, Method::POST, "/api/v1/threads", Some(json!({ "title": "Timers" })), false).await;
    assert!(status.is_success(), "{thread}");
    let message = json!({ "thread_id": thread["id"], "message": "Set a therapy timer for 5 minutes" });
    let (status, _, said) = call(&app, Method::POST, "/api/v1/chat", Some(message), false).await;
    assert!(status.is_success() && said.contains("therapy timer"), "{said}");
    for (text, answer) in questions {
        assert_eq!(ask(&kitchen, text).await, answer, "{text}");
    }

    // Shared speakers share theirs, also when a private one ends sooner, and "all" on one means
    // those only.
    ask(&hall, "Set a tea timer for 7 minutes").await;
    assert_eq!(ask(&kitchen, "Cancel the timer").await, "Cancelled your tea timer.");
    ask(&hall, "Set a pasta timer for 8 minutes").await;
    let one = ask(&kitchen, "What timers are running?").await;
    assert!(one.starts_with("You have ") && one.ends_with(" left on your pasta timer."), "{one}");
    assert_eq!(
        ask(&kitchen, "How much time is left on the insulin timer?").await,
        "I couldn't find a insulin timer."
    );
    let all = ask(&bedroom, "What timers are running?").await;
    assert!(["pasta", "insulin", "therapy"].iter().all(|label| all.contains(label)), "{all}");
    assert_eq!(ask(&kitchen, "Cancel all timers").await, "Cancelled your pasta timer.");
    assert_eq!(ask(&bedroom, "Cancel all timers").await, "Cancelled 2 timers.");

    // Private timers do not use up the shared limit, nor the other way round.
    for _ in 0..crate::timers::MAX_ACTIVE_TIMERS {
        assert_eq!(ask(&bedroom, "Set a timer for 9 minutes").await, "Timer set for 9 minutes.");
    }
    for _ in 0..crate::timers::MAX_ACTIVE_TIMERS {
        assert_eq!(ask(&kitchen, "Set a timer for 9 minutes").await, "Timer set for 9 minutes.");
    }
    for full in [&bedroom, &kitchen] {
        let refused = ask(full, "Set a timer for 9 minutes").await;
        assert!(refused.starts_with("You already have 16 timers running."), "{refused}");
    }
}

/// ADR-078 (Tier A): a speaker made shared while its private timer runs says that time is up, not
/// what the timer is called, says nothing of a private reminder, and starts a new conversation.
/// Fails when `Control::Announce` does
/// not look at the vault access, or the thread is kept by speaker id only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_speaker_made_shared_keeps_what_was_private_to_itself() {
    let voice = ScriptedBrain::new("", "", 1);
    let (state, app, mut device) = paired_kitchen(Arc::clone(&voice)).await;
    let set_access = |access: &'static str| {
        let app = app.clone();
        async move {
            let body = Some(json!({ "vault_access": access }));
            let (status, body, _) =
                call(&app, Method::PATCH, "/api/v1/satellites/kitchen", body, false).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    };
    let set_timer = |label: &str, secs: u32, household: bool| {
        let origin = crate::timers::CommandOrigin::spoken("", household);
        let said = format!("Set a {label} timer for {secs} seconds");
        crate::timers::try_handle_timer(&state, &said, Some("kitchen".to_owned()), &origin)
            .expect("timer");
    };
    let mut expected = Vec::new();
    // The speaker must be shared before the timer ends, also on a busy machine.
    for (access, label, secs, shared_timer, spoken) in [
        ("personal", "insulin", 1, false, "Time's up! Your insulin timer is done."),
        ("household", "insulin", 3, false, "Time's up!"),
        ("household", "pasta", 3, true, "Time's up! Your pasta timer is done."),
    ] {
        set_access("personal").await;
        set_timer(label, secs, shared_timer);
        set_access(access).await;
        if access == "household" {
            // A reminder that was on its way while the speaker was still personal.
            let personal = "Reminder: take your insulin.".to_owned();
            let reminder = crate::satellites::Announcement { personal, household: None };
            state.satellites().announce("kitchen", reminder);
        }
        until_run_end(&mut device).await;
        expected.push(spoken.to_owned());
        assert_eq!(voice.log(|log| log.spoken.clone()), expected, "{access} {label}");
    }

    let brain = StateBrain::new(state);
    let mut speaker = SatelliteContext {
        id: "bedroom".to_owned(),
        name: "Bedroom".to_owned(),
        room: None,
        host_ip: lan(54),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: core_satellites::SatelliteVaultAccess::Personal,
    };
    let private = brain.thread_for(&speaker).await.expect("thread");
    speaker.vault_access = core_satellites::SatelliteVaultAccess::Household;
    let shared = brain.thread_for(&speaker).await.expect("thread");
    assert_ne!(private, shared);
    assert_eq!(brain.thread_for(&speaker).await.ok(), Some(shared));
}

/// Tier A privacy & fast-path test: when Brave Search is configured and `allow_cloud_web_search`
/// is enabled on a `Public == CloudAllowed` policy, a pure-Public satellite query uses Brave
/// Search + local LLM synthesis (zero cloud LLM calls, zero orphan threads), while personal turns
/// or turns with `allow_cloud_web_search == false` NEVER touch Brave Search.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_brave_web_search_fast_path_respects_policy_and_synthesizes_locally() {
    use core_satellites::SatelliteVaultAccess;
    use core_store::SecretVaultStore;
    use std::sync::atomic::{AtomicUsize, Ordering};

    assert_eq!(
        VoiceTimings::default().backchannel_delay,
        Some(Duration::from_millis(1_200))
    );

    struct StubBraveNet {
        hits: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl crate::WebSearchNet for StubBraveNet {
        async fn get_json(
            &self,
            _url: &url::Url,
            _headers: &[(&'static str, Zeroizing<String>)],
        ) -> Result<serde_json::Value, crate::WebImageError> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            Ok(json!({
                "web": {
                    "results": [{
                        "title": "NVIDIA Stock Price",
                        "url": "https://finance.example.com/nvda",
                        "description": "NVIDIA (NVDA) is trading at $132.45 today."
                    }]
                }
            }))
        }

        async fn get_searxng_json(
            &self,
            _target: &crate::SearxngTarget,
            _url: &url::Url,
        ) -> Result<serde_json::Value, crate::WebImageError> {
            unreachable!("Brave path only")
        }
    }

    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    policy.allow_cloud_web_search = true;
    let daemon = crate::test_support::TestDaemon::with_policy(policy).await;
    let net = Arc::new(StubBraveNet {
        hits: AtomicUsize::new(0),
    });
    let state = daemon.state.clone().with_web_search_net(net.clone());
    daemon
        .store
        .put_secret(crate::BRAVE_VAULT_KEY, b"brave-test-key")
        .await
        .expect("put brave key");

    let brain = StateBrain::new(state);
    let office = SatelliteContext {
        id: "office".to_owned(),
        name: "Office".to_owned(),
        room: Some("Office".to_owned()),
        host_ip: lan(55),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: SatelliteVaultAccess::Personal,
    };

    // 1. Pure-Public query with Brave configured + allow_cloud_web_search = true -> hits Brave
    //    and synthesizes locally without calling the cloud LLM.
    daemon.local.will_say("NVIDIA is trading at $132.45 today.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    brain
        .chat_local_stream("What is the NVIDIA stock price?", &office, tx)
        .await
        .expect("brave fast path");
    let mut reply = String::new();
    while let Some(c) = rx.recv().await {
        reply.push_str(&c);
    }
    assert_eq!(reply, "NVIDIA is trading at $132.45 today.");
    assert_eq!(net.hits.load(Ordering::SeqCst), 1, "Brave Search must run once");
    assert!(
        daemon.cloud.requests().is_empty(),
        "cloud LLM must not be called when Brave + local synthesis succeeds"
    );
    let local_prompt = format!("{:?}", daemon.local.requests()[0]);
    assert!(
        local_prompt.contains("132.45"),
        "Brave snippet must be passed to local synthesizer: {local_prompt}"
    );

    // 2. Personal domain query ("Check my calendar") MUST NEVER hit Brave Search.
    daemon.local.clear_requests();
    daemon.local.will_say("You have no events.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    brain
        .chat_local_stream("Check my calendar for today", &office, tx)
        .await
        .expect("personal stays local");
    while rx.recv().await.is_some() {}
    assert_eq!(
        net.hits.load(Ordering::SeqCst),
        1,
        "personal query must never hit Brave Search"
    );
}

/// Tier A multi-turn voice follow-up & privacy firewall test:
/// 1. Ambiguous `"Set a timer"` asks `"For how long?"` (`reply_asks_followup == true`), and the
///    next reply (`"5 minutes"`) resolves cleanly into a live timer (or `"Never mind"` cancels).
/// 2. Public Brave follow-up (`"When do the Rockets play next?"` -> `"What channel is that on?"`)
///    carries the prior public topic into Brave Search + local synthesis.
/// 3. A personal turn (`"Check my calendar"`) wipes the follow-up window so private context NEVER
///    leaks into a subsequent public Brave/cloud query.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn voice_followup_memory_resolves_clarifications_and_enforces_privacy_firewall() {
    use core_satellites::SatelliteVaultAccess;
    use core_store::SecretVaultStore;
    use std::sync::Mutex as StdMutex;

    struct RecordingBraveNet {
        queries: StdMutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl crate::WebSearchNet for RecordingBraveNet {
        async fn get_json(
            &self,
            url: &url::Url,
            _headers: &[(&'static str, Zeroizing<String>)],
        ) -> Result<serde_json::Value, crate::WebImageError> {
            let q = url
                .query_pairs()
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
            self.queries.lock().unwrap().push(q);
            Ok(json!({
                "web": {
                    "results": [{
                        "title": "Rockets Broadcast",
                        "url": "https://sports.example.com/rockets",
                        "description": "Rockets play at Clippers tomorrow on Space City Home Network."
                    }]
                }
            }))
        }

        async fn get_searxng_json(
            &self,
            _target: &crate::SearxngTarget,
            _url: &url::Url,
        ) -> Result<serde_json::Value, crate::WebImageError> {
            unreachable!("Brave path only")
        }
    }

    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    policy.allow_cloud_web_search = true;
    let daemon = crate::test_support::TestDaemon::with_policy(policy).await;
    let net = Arc::new(RecordingBraveNet {
        queries: StdMutex::new(Vec::new()),
    });
    let state = daemon.state.clone().with_web_search_net(net.clone());
    daemon
        .store
        .put_secret(crate::BRAVE_VAULT_KEY, b"brave-test-key")
        .await
        .expect("put brave key");

    let brain = StateBrain::new(state);
    let office = SatelliteContext {
        id: "office".to_owned(),
        name: "Office".to_owned(),
        room: Some("Office".to_owned()),
        host_ip: lan(56),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: SatelliteVaultAccess::Personal,
    };

    // 1. Ambiguous timer clarification -> follow-up duration -> timer set.
    let ask = brain
        .reflex("Set a timer", &office)
        .await
        .expect("clarify timer");
    assert_eq!(ask, "For how long?");
    assert!(crate::satellites::reply_asks_followup(&ask));
    let set = brain
        .reflex("5 minutes", &office)
        .await
        .expect("resolved timer");
    assert_eq!(set, "Timer set for 5 minutes.");
    let _ = brain.reflex("Cancel all timers", &office).await;

    // Cancel path on pending clarification, however the timer was asked for.
    for said in ["Set a timer", "Please set a timer.", "Set me a timer, please"] {
        assert_eq!(
            brain.reflex(said, &office).await.as_deref(),
            Some("For how long?"),
            "{said}"
        );
        assert_eq!(
            brain.reflex("Never mind", &office).await.as_deref(),
            Some("Okay.")
        );
    }

    // 2. Public Brave follow-up carries prior public topic.
    daemon
        .local
        .will_say("The Rockets play tomorrow at the Clippers.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    brain
        .chat_local_stream("When do the Houston Rockets play next?", &office, tx)
        .await
        .expect("turn 1");
    while rx.recv().await.is_some() {}

    // The same speaker made shared remembers neither the topic nor the question it asked.
    let shared = SatelliteContext { vault_access: SatelliteVaultAccess::Household, ..office.clone() };
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    brain
        .chat_local_stream("What channel is that on?", &shared, tx)
        .await
        .expect("shared turn");
    while rx.recv().await.is_some() {}
    let query = net.queries.lock().unwrap().remove(1);
    assert!(!query.contains("Rockets"), "{query}");
    assert_eq!(brain.reflex("Set a timer", &office).await.as_deref(), Some("For how long?"));
    assert_eq!(brain.reflex("5 minutes", &shared).await, None);
    assert_eq!(brain.reflex("Never mind", &office).await.as_deref(), Some("Okay."));

    daemon.local.will_say("It's on Space City Home Network.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    brain
        .chat_local_stream("What channel is that on?", &office, tx)
        .await
        .expect("turn 2 followup");
    while rx.recv().await.is_some() {}
    {
        let qs = net.queries.lock().unwrap();
        assert_eq!(qs.len(), 2);
        assert!(
            qs[1].contains("Houston Rockets"),
            "public follow-up must carry prior public topic: {:?}",
            qs[1]
        );
    }

    // 3. Personal turn establishes a hard privacy firewall: subsequent public follow-up MUST NOT
    //    carry any personal utterance into Brave Search.
    daemon.local.will_say("You have a dentist appointment.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    brain
        .chat_local_stream("Check my calendar for dentist appointment", &office, tx)
        .await
        .expect("personal turn");
    while rx.recv().await.is_some() {}

    daemon.local.will_say("Tomorrow looks clear.");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    brain
        .chat_local_stream("What is the weather in Tokyo?", &office, tx)
        .await
        .expect("public turn after personal");
    while rx.recv().await.is_some() {}
    {
        let qs = net.queries.lock().unwrap();
        assert_eq!(qs.len(), 3);
        assert!(
            !qs[2].to_ascii_lowercase().contains("dentist")
                && !qs[2].to_ascii_lowercase().contains("calendar"),
            "personal turn must NEVER leak into subsequent public search: {:?}",
            qs[2]
        );
    }
}

#[tokio::test]
async fn satellite_instant_card_respects_vault_access_and_skips_llm() {
    use core_satellites::SatelliteVaultAccess;

    // Zero-I/O domain matcher checks.
    assert_eq!(
        crate::chat::instant_card_domain("which lights are on?"),
        Some(DomainTag::SmartHome)
    );
    assert_eq!(
        crate::chat::instant_card_domain("show my tasks"),
        Some(DomainTag::Tasks)
    );
    assert_eq!(
        crate::chat::instant_card_domain("whats on the calendar?"),
        Some(DomainTag::Calendar)
    );
    assert_eq!(
        crate::chat::instant_card_domain("what's playing?"),
        Some(DomainTag::Media)
    );
    assert_eq!(
        crate::chat::instant_card_domain("show my tasks and email bob"),
        None
    );

    let daemon = crate::test_support::TestDaemon::with_policy(PrivacyPolicy::default()).await;
    let now = chrono::Utc::now();
    use core_store::TaskStore;
    daemon
        .store
        .upsert_task(&core_types::TaskItem {
            id: uuid::Uuid::new_v4(),
            title: "Water the plants".to_owned(),
            notes: None,
            status: core_types::TaskStatus::Open,
            priority: 0,
            due_at: None,
            domain: DomainTag::Tasks,
            trust: core_types::TrustTaint::TrustedUser,
            source_ref: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("seed open task");
    let brain = StateBrain::new(daemon.state.clone());

    let guest = SatelliteContext {
        id: "guest".to_owned(),
        name: "Living Room".to_owned(),
        room: Some("Living Room".to_owned()),
        host_ip: lan(57),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: SatelliteVaultAccess::Household,
    };
    let personal = SatelliteContext {
        id: "office".to_owned(),
        name: "Office".to_owned(),
        room: Some("Office".to_owned()),
        host_ip: lan(58),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: SatelliteVaultAccess::Personal,
    };

    // Household satellites must NEVER touch personal Tasks records (non-vacuous: store has 1 task).
    assert_eq!(brain.reflex("how many tasks do i have?", &guest).await, None);
    assert_eq!(brain.reflex("show my tasks", &guest).await, None);

    // Personal satellites get an immediate zero-LLM reply for pure count queries, while non-empty
    // list queries ("show my tasks") fall through so the local LLM can read the tasks aloud.
    assert_eq!(
        brain
            .reflex("how many tasks do i have?", &personal)
            .await
            .as_deref(),
        Some("You have 1 open task.")
    );
    assert_eq!(brain.reflex("show my tasks", &personal).await, None);

    // Media status queries always fall through on satellites so the actual track/artist is spoken.
    assert_eq!(brain.reflex("what's playing?", &personal).await, None);
}

#[test]
fn pcm_cache_excludes_dynamic_clock_and_calculator_replies() {
    use crate::satellites::is_pcm_cacheable;

    for static_phrase in [
        "Done.",
        "Paused.",
        "You have no open tasks.",
        "Spotify is currently playing.",
        "All lights are off.",
    ] {
        assert!(
            is_pcm_cacheable(static_phrase, true),
            "expected static reflex phrase to be cacheable: {static_phrase}"
        );
        assert!(
            !is_pcm_cacheable(static_phrase, false),
            "non-reflex turn must never be cached: {static_phrase}"
        );
    }

    for dynamic_phrase in [
        "It's 2:04 PM.",
        "Today is Thursday, December 10.",
        "15% of 84 is 12.6.",
        "72°F is 22.2°C.",
        "12 × 4 = 48.",
    ] {
        assert!(
            !is_pcm_cacheable(dynamic_phrase, true),
            "dynamic reply must never pollute PCM cache: {dynamic_phrase}"
        );
    }
}

#[tokio::test]
async fn satellite_spotify_status_reflex_enforces_policy_and_speaks_concisely() {
    use core_connectors::spotify::fake::{connect_account, FakeSpotifyWeb, NoTokenEndpoint};
    use core_satellites::SatelliteVaultAccess;

    let player_json = r#"{
        "is_playing": true, "progress_ms": 63000,
        "device": {"id": "dev1", "name": "Centerpiece Office", "type": "Speaker", "is_active": true, "volume_percent": 40},
        "item": {"uri": "spotify:track:4uLU6hMCjMI75M1A2tKUQC", "name": "Time", "duration_ms": 275000,
                 "artists": [{"name": "Hans Zimmer"}], "album": {"name": "Inception", "images": []}}
    }"#;
    let devices_json = r#"{"devices":[{"id":"dev1","name":"Centerpiece Office","type":"Speaker","is_active":true,"volume_percent":40}]}"#;

    let office = SatelliteContext {
        id: "office".to_owned(),
        name: "Office".to_owned(),
        room: Some("Office".to_owned()),
        host_ip: lan(59),
        spotify_device_id: None,
        spotify_bridge_enabled: false,
        vault_access: SatelliteVaultAccess::Personal,
    };

    // 1. Under `LocalOnly`, `"what's playing?"` is refused without calling Spotify.
    let mut local_policy = PrivacyPolicy::default();
    local_policy.set_policy(DomainTag::Media, DomainPolicy::LocalOnly);
    let daemon_local = crate::test_support::TestDaemon::with_policy(local_policy).await;
    let web_local = FakeSpotifyWeb::new();
    web_local.on("GET", "/v1/me/player", 200, player_json);
    web_local.on("GET", "/v1/me/player/devices", 200, devices_json);
    let state_local = daemon_local
        .state
        .clone()
        .with_spotify_transports(Arc::new(NoTokenEndpoint), Arc::clone(&web_local) as _);
    connect_account(state_local.spotify().provider(), "spotify").await;
    crate::spotify_tools::sync_spotify_tools(&state_local).await;
    let brain_local = StateBrain::new(state_local);
    let refused = brain_local
        .reflex("What's playing?", &office)
        .await
        .expect("refusal message");
    assert!(
        !refused.contains("Hans Zimmer") && !refused.contains("Time"),
        "LocalOnly policy must block Spotify status read: {refused}"
    );

    // 2. Under `CloudAllowed`, `"what's playing?"` speaks concise `"Now playing \"Time\" by Hans Zimmer."`
    //    without verbose progress timestamps or device volume.
    let mut cloud_policy = PrivacyPolicy::default();
    cloud_policy.set_policy(DomainTag::Media, DomainPolicy::CloudAllowed);
    let daemon_cloud = crate::test_support::TestDaemon::with_policy(cloud_policy).await;
    let web_cloud = FakeSpotifyWeb::new();
    web_cloud.on("GET", "/v1/me/player", 200, player_json);
    web_cloud.on("GET", "/v1/me/player/devices", 200, devices_json);
    let state_cloud = daemon_cloud
        .state
        .clone()
        .with_spotify_transports(Arc::new(NoTokenEndpoint), Arc::clone(&web_cloud) as _);
    connect_account(state_cloud.spotify().provider(), "spotify").await;
    crate::spotify_tools::sync_spotify_tools(&state_cloud).await;
    let brain_cloud = StateBrain::new(state_cloud);
    let spoken = brain_cloud
        .reflex("What's playing?", &office)
        .await
        .expect("spoken status");
    assert_eq!(spoken, "Now playing \"Time\" by Hans Zimmer.");
}

#[test]
fn room_hinted_expands_bare_hue_echo_parity_commands() {
    for (said, expected) in [
        ("please lights off", "please kitchen lights off"),
        ("turn off my lights", "turn off my kitchen lights"),
        ("dim", "dim kitchen"),
        ("dimmer", "dim kitchen"),
        ("brighter", "brighten kitchen"),
        ("dim to 30%", "dim kitchen to 30%"),
        ("dim by 20%", "dim kitchen by 20%"),
        ("make it warmer", "make kitchen warmer"),
        ("make it purple", "make kitchen purple"),
        ("set to relax", "set kitchen to relax"),
        ("movie mode", "movie mode in kitchen"),
    ] {
        assert_eq!(
            room_hinted(said, "Kitchen").as_deref(),
            Some(expected),
            "{said}"
        );
    }
    // Must not hijack commands that already name a room, singular "lamp", or Spotify transport.
    assert_eq!(room_hinted("turn off the office lights", "Kitchen"), None);
    assert_eq!(room_hinted("turn off the lamp", "Kitchen"), None);
    assert_eq!(room_hinted("turn it up", "Kitchen"), None);
}
