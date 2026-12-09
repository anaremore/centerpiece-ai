//! Issue #92 (`ADR-057`): live satellite voice turns, end to end against the in-process mock
//! ESPHome device (`core_satellites::test_support`) over real loopback TCP and the real Noise
//! session; and the loopback-only, key-free management API.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use core_router::{ModelRouter, RouterConfig};
use core_satellites::{
    audio::{pcm16_wav, wav_to_pcm16_mono, MAX_CHUNK_BYTES},
    proto::{
        VoiceAssistantAudio, VoiceAssistantEvent, VoiceAssistantEventResponse,
        VoiceAssistantRequest, VOICE_ASSISTANT_SUBSCRIBE_API_AUDIO,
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

use crate::satellites::{
    room_hinted, run_voice_loop, satellite_tool_refusal, LoopEnd, SatelliteBrain,
    SatelliteContext, SatelliteManager, SatelliteNet, StateBrain, TurnError, VoiceTimings,
    MAX_CAPTURE_BYTES,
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
            VoiceAssistantEvent::TtsStreamStart,
            VoiceAssistantEvent::TtsStreamEnd,
            VoiceAssistantEvent::TtsEnd,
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
    // The short reply is synthesized as one 3 s chunk, played out in full this time.
    assert_eq!(audio_bytes(&second), 3 * 32_000, "turn 2 plays its reply in full");
    brain.log(|log| {
        assert_eq!(log.spoken, vec!["Once upon a time. The end."; 2]);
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
            VoiceAssistantEvent::TtsStreamStart,
            VoiceAssistantEvent::TtsStreamEnd,
            VoiceAssistantEvent::TtsEnd,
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
    assert!(!seen_events.contains(&VoiceAssistantEvent::TtsEnd), "the reply was cut, not finished");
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
            VoiceAssistantEvent::TtsStreamStart,
            VoiceAssistantEvent::TtsStreamEnd,
            VoiceAssistantEvent::TtsEnd,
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
        ["connected", "host_ip", "id", "last_error", "mac", "name", "port", "room", "state"]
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
    let satellite = SatelliteContext { id: "k".into(), name: "K".into(), room: None };
    assert_eq!(brain.reflex("turn off the lights", &satellite).await, None, "no Hue, no reflex");
}
