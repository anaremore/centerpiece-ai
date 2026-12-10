//! Tests of the reflex fast path (Issue #56, `ADR-034`): the pure matcher, and whole turns through
//! `POST /api/v1/chat` against the Hue stand-in bridge and a fake Spotify. Nothing here reaches a
//! real bridge, Spotify or a model.

use std::sync::{Arc, Mutex};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request},
    response::IntoResponse,
    routing::post,
};
use core_connectors::hue::test_bridge::{test_anchors, TestBridge, TestCert, SOFA_LAMP};
use core_connectors::spotify::fake::{connect_account, FakeSpotifyWeb, NoTokenEndpoint};
use core_connectors::hue::{HueGroup, HueLight, HueScene};
use core_connectors::HueSnapshot;
use core_router::{LocalBackendKind, LocalProviderConfig, ModelRouter, RouterConfig};
use core_store::{AuditFilter, AuditStore, SqliteStore, StoreKey, ThreadStore};
use core_types::{ChatRole, DomainPolicy, DomainTag, PrivacyPolicy};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use super::*;
use crate::chat::REFLEX_MODEL;
use crate::hue::HueNet;
use crate::hue_tools::register_hue_tools;

// --- The matcher ---------------------------------------------------------------------------

fn group(id: &str, name: &str) -> HueGroup {
    HueGroup {
        id: id.to_owned(),
        name: name.to_owned(),
        archetype: None,
        children: Vec::new(),
        grouped_light: None,
    }
}

fn lamp(id: &str, name: &str, plug: bool) -> HueLight {
    HueLight {
        id: id.to_owned(),
        name: name.to_owned(),
        archetype: plug.then(|| "plug".to_owned()),
        on: false,
        brightness: None,
        owner: None,
        supports_color: true,
        supports_color_temp: true,
    }
}

fn scene(id: &str, name: &str, group: &str) -> HueScene {
    HueScene {
        id: id.to_owned(),
        name: name.to_owned(),
        group: Some(group.to_owned()),
    }
}

/// Two bridges. "Den" is a zone and a light; "Kitchen" is a room on both bridges; "Office
/// light" is a lamp in a home with an "Office" room; "Relax" exists in two rooms.
fn home() -> Vec<HueSnapshot> {
    let mut first = HueSnapshot::default();
    for (id, name) in [("r1", "Office"), ("r2", "Living room"), ("r3", "Kitchen")] {
        first.rooms.insert(id.to_owned(), group(id, name));
    }
    for (id, name) in [("z1", "Upstairs"), ("z2", "Den")] {
        first.zones.insert(id.to_owned(), group(id, name));
    }
    for (id, name, plug) in [
        ("l1", "Desk lamp", false),
        ("l2", "Sofa lamp", false),
        ("l3", "Den", false),
        ("l4", "Office light", false),
        ("p1", "Coffee machine", true),
    ] {
        first.lights.insert(id.to_owned(), lamp(id, name, plug));
    }
    for (id, name, room) in [("s1", "Relax", "r2"), ("s2", "Relax", "r3"), ("s3", "Concentrate", "r1")] {
        first.scenes.insert(id.to_owned(), scene(id, name, room));
    }
    let mut second = HueSnapshot::default();
    for (id, name) in [("r8", "Garage"), ("r9", "Kitchen")] {
        second.rooms.insert(id.to_owned(), group(id, name));
    }
    vec![first, second]
}

fn sources(snapshots: &[HueSnapshot]) -> ReflexSources<'_> {
    ReflexSources {
        hue: Some(snapshots),
        spotify: true,
    }
}

fn args(value: Value) -> Map<String, Value> {
    value.as_object().expect("object").clone()
}

#[test]
fn unambiguous_hue_commands_match_live_names() {
    let home = home();
    let cases: &[(&str, &str, Value, &str)] = &[
        ("turn off the office lights", SET_ROOM_LIGHT, json!({"room": "Office", "on": false}), "Office lights are off."),
        ("Turn on Office", SET_ROOM_LIGHT, json!({"room": "Office", "on": true}), "Office lights are on."),
        ("office lights off", SET_ROOM_LIGHT, json!({"room": "Office", "on": false}), "Office lights are off."),
        ("living room lights on", SET_ROOM_LIGHT, json!({"room": "Living room", "on": true}), "Living room lights are on."),
        ("turn the office lights off", SET_ROOM_LIGHT, json!({"room": "Office", "on": false}), "Office lights are off."),
        ("switch off the living room", SET_ROOM_LIGHT, json!({"room": "Living room", "on": false}), "Living room lights are off."),
        ("Please turn off the office lights.", SET_ROOM_LIGHT, json!({"room": "Office", "on": false}), "Office lights are off."),
        ("dim office to 30%", SET_ROOM_LIGHT, json!({"room": "Office", "brightness": 30}), "Office lights are at 30%."),
        ("set living room brightness to 40%", SET_ROOM_LIGHT, json!({"room": "Living room", "brightness": 40}), "Living room lights are at 40%."),
        ("set the office to 40 percent", SET_ROOM_LIGHT, json!({"room": "Office", "brightness": 40}), "Office lights are at 40%."),
        ("office lights 50%", SET_ROOM_LIGHT, json!({"room": "Office", "brightness": 50}), "Office lights are at 50%."),
        ("make the office purple", SET_ROOM_LIGHT, json!({"room": "Office", "color": "purple"}), "Office lights are purple."),
        ("office lights warm white", SET_ROOM_LIGHT, json!({"room": "Office", "color": "warm white"}), "Office lights are warm white."),
        ("set upstairs to blue", SET_ROOM_LIGHT, json!({"room": "Upstairs", "color": "blue"}), "Upstairs lights are blue."),
        ("turn off the desk lamp", SET_LIGHT, json!({"light": "Desk lamp", "on": false}), "Desk lamp is off."),
        ("dim the desk lamp to 20%", SET_LIGHT, json!({"light": "Desk lamp", "brightness": 20}), "Desk lamp is at 20%."),
        ("make the sofa lamp red", SET_LIGHT, json!({"light": "Sofa lamp", "color": "red"}), "Sofa lamp is red."),
        ("activate concentrate", ACTIVATE_SCENE, json!({"scene": "Concentrate"}), "Concentrate is on."),
        ("activate relax in living room", ACTIVATE_SCENE, json!({"scene": "Relax", "room": "Living room"}), "Relax is on in Living room."),
        ("activate the relax scene in the living room", ACTIVATE_SCENE, json!({"scene": "Relax", "room": "Living room"}), "Relax is on in Living room."),
    ];
    for (message, tool, arguments, confirmation) in cases {
        let action = match_reflex(message, &sources(&home)).unwrap_or_else(|| panic!("{message}"));
        assert_eq!(action.server, HUE_SERVER_ID, "{message}");
        assert_eq!(action.tool, *tool, "{message}");
        assert_eq!(action.arguments, args(arguments.clone()), "{message}");
        assert_eq!(action.confirmation, *confirmation, "{message}");
    }
}

#[test]
fn exact_spotify_transport_commands_match() {
    let cases: &[(&str, Value, &str)] = &[
        ("pause", json!({"action": "pause"}), "Paused."),
        ("Pause music", json!({"action": "pause"}), "Paused."),
        ("resume", json!({"action": "resume"}), "Playing."),
        ("resume music", json!({"action": "resume"}), "Playing."),
        ("unpause", json!({"action": "resume"}), "Playing."),
        ("next", json!({"action": "next"}), "Skipped."),
        ("Next song!", json!({"action": "next"}), "Skipped."),
        ("skip", json!({"action": "next"}), "Skipped."),
        ("skip track", json!({"action": "next"}), "Skipped."),
        ("previous", json!({"action": "previous"}), "Back one track."),
        ("previous song", json!({"action": "previous"}), "Back one track."),
        ("volume 30", json!({"action": "volume", "volume_percent": 30}), "Volume is at 30%."),
        ("set volume to 45%", json!({"action": "volume", "volume_percent": 45}), "Volume is at 45%."),
        ("set the volume to 60 percent", json!({"action": "volume", "volume_percent": 60}), "Volume is at 60%."),
        ("volume 0", json!({"action": "volume", "volume_percent": 0}), "Volume is at 0%."),
    ];
    let none = ReflexSources { hue: None, spotify: true };
    for (message, arguments, confirmation) in cases {
        let action = match_reflex(message, &none).unwrap_or_else(|| panic!("{message}"));
        assert_eq!((action.server, action.tool), (SPOTIFY_SERVER_ID, CONTROL), "{message}");
        assert_eq!(action.arguments, args(arguments.clone()), "{message}");
        assert_eq!(action.confirmation, *confirmation, "{message}");
    }
}

/// Everything the reflex is not certain about goes to the model: plugs, ambiguous or unknown
/// names, compound, conditional, negated or timed commands, questions and mood phrasing.
#[test]
fn anything_uncertain_falls_through_to_the_model() {
    let home = home();
    for message in [
        // A smart plug is never switched by a reflex (it always asks through `set_plug`).
        "turn off the coffee machine",
        "turn on coffee machine",
        "make the coffee machine red",
        // A zone and a light share the name.
        "turn off the den",
        // A room on each of two bridges.
        "turn off the kitchen lights",
        // The "Office" room and the "Office light" lamp.
        "turn off the office light",
        // Unknown.
        "turn off the attic lights",
        "lights off",
        // Relax is in two rooms.
        "activate relax",
        "activate relax in the attic",
        // Compound.
        "turn off office lights and play jazz",
        "turn off the office lights, then dim the living room",
        "turn off the office lights then pause",
        "pause and skip",
        "also pause",
        // Questions.
        "are the office lights on?",
        "pause?",
        "is the office purple",
        // Mood and fuzzy phrasing.
        "make it cozy",
        "make it cozy in here",
        "make the office cozy",
        "set the mood",
        // Negated, timed, out of range, or not a named color.
        "don't turn off the office lights",
        "turn off the office lights in 10 minutes",
        "dim office to 0%",
        "dim office to 150%",
        "dim office to 30.5%",
        "volume 101",
        "make the office #ff00ff",
        // Not a playback/transport command.
        "play chess",
        "pause the office lights",
        "what's next",
        "",
        "   ",
    ] {
        assert_eq!(match_reflex(message, &sources(&home)), None, "{message:?}");
    }
    let long = format!("turn off the office lights {}", "x".repeat(MAX_REFLEX_CHARS));
    assert_eq!(match_reflex(&long, &sources(&home)), None);

    // ASR pause commas in verbless commands ("Office lights, purple.") match cleanly, while
    // multi-clause comma sentences still fall through to the model.
    for (msg, expected_color) in [
        ("Office lights purple.", "purple"),
        ("Office lights, purple.", "purple"),
        ("Office lights to purple.", "purple"),
    ] {
        let action = match_reflex(msg, &sources(&home)).expect(msg);
        assert_eq!(action.arguments["color"], json!(expected_color), "{msg}");
    }
    assert_eq!(
        match_reflex("turn off the office lights, play jazz", &sources(&home)),
        None
    );
}

/// No paired bridge, no built-in Hue tools, or no Spotify tools: no reflex for that device.
#[test]
fn no_reflex_without_a_bridge_or_spotify() {
    let home = home();
    let nothing = ReflexSources { hue: None, spotify: false };
    let no_bridge = ReflexSources { hue: Some(&[]), spotify: false };
    let hue_only = ReflexSources { hue: Some(&home), spotify: false };
    for message in ["turn off the office lights", "make the office purple", "activate concentrate"] {
        assert_eq!(match_reflex(message, &nothing), None, "{message}");
        assert_eq!(match_reflex(message, &no_bridge), None, "{message}");
        assert!(match_reflex(message, &hue_only).is_some(), "{message}");
    }
    for message in ["pause", "next song", "volume 30"] {
        assert_eq!(match_reflex(message, &hue_only), None, "{message}");
        assert_eq!(match_reflex(message, &no_bridge), None, "{message}");
    }
}

/// The matcher is in-memory work only: on a large home (24 rooms, 200 lights, 100 scenes) every
/// message, command or not, is decided far inside the 30 ms budget, even unoptimized.
#[test]
fn matching_a_large_home_stays_inside_the_budget() {
    let mut snapshot = HueSnapshot::default();
    for n in 0..24 {
        let id = format!("room{n}");
        snapshot.rooms.insert(id.clone(), group(&id, &format!("Room {n}")));
    }
    for n in 0..200 {
        let id = format!("light{n}");
        snapshot.lights.insert(id.clone(), lamp(&id, &format!("Lamp {n}"), n % 10 == 0));
    }
    for n in 0..100 {
        let id = format!("scene{n}");
        snapshot.scenes.insert(id.clone(), scene(&id, &format!("Scene {n}"), &format!("room{}", n % 24)));
    }
    let home = [snapshot];
    let messages = [
        "turn off room 7 lights",
        "dim lamp 123 to 40%",
        "make room 3 warm white",
        "activate scene 42",
        "what's on my calendar tomorrow",
        "turn off the attic",
    ];
    assert!(match_reflex("turn off room 7 lights", &sources(&home)).is_some());
    assert!(match_reflex("activate scene 42", &sources(&home)).is_some());
    for message in messages {
        let started = std::time::Instant::now();
        let _ = match_reflex(message, &sources(&home));
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_millis(30), "{message}: {elapsed:?}");
    }
}

// --- Whole turns through `POST /api/v1/chat` ------------------------------------------------

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const SPOTIFY_PLAYER: &str = r#"{
  "is_playing": true, "progress_ms": 1000,
  "device": {"id": "dev1", "name": "Office", "type": "Computer", "is_active": true, "volume_percent": 20},
  "item": {"uri": "spotify:track:4uLU6hMCjMI75M1A2tKUQC", "name": "Song", "duration_ms": 200000,
           "artists": [{"name": "Band"}], "album": {"name": "Album", "images": []}}
}"#;
const SPOTIFY_DEVICES: &str = r#"{"devices": [
  {"id": "dev1", "name": "Office", "type": "Computer", "is_active": true, "volume_percent": 20}
]}"#;

enum Hue {
    /// No built-in Hue tools.
    Off,
    /// The built-in tools, but no bridge paired.
    NoBridge,
    /// The stand-in bridge, paired.
    Paired,
}

struct Rig {
    app: axum::Router,
    state: AppState,
    store: Arc<SqliteStore>,
    /// Every request the local model received.
    model: Arc<Mutex<Vec<String>>>,
    bridge: Option<Arc<TestBridge>>,
    spotify: Option<Arc<FakeSpotifyWeb>>,
}

/// A local model that answers every request with plain text and keeps the request.
async fn model_server() -> (String, Arc<Mutex<Vec<String>>>) {
    let bodies: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&bodies);
    let model = axum::Router::new().route(
        "/v1/chat/completions",
        post(move |body: String| {
            let seen = Arc::clone(&seen);
            async move {
                seen.lock().expect("lock").push(body);
                let chunk = json!({ "choices": [{ "delta": { "content": "From the model." } }] });
                ([(header::CONTENT_TYPE, "text/event-stream")], format!("data: {chunk}\n\ndata: [DONE]\n\n"))
                    .into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, model).await });
    (url, bodies)
}

async fn rig(hue: Hue, spotify: bool, media: DomainPolicy) -> Rig {
    let (url, model) = model_server().await;
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([56; 32])).expect("store"));
    let config = RouterConfig {
        local: LocalProviderConfig {
            backend: LocalBackendKind::LlamaServer,
            base_url: url,
            ..LocalProviderConfig::default()
        },
        ..RouterConfig::default()
    };
    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Media, media);
    let router = ModelRouter::new(config, policy, Arc::clone(&store) as _, Arc::clone(&store) as _).expect("router");
    let pairing = crate::PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
    let devices = crate::DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
    let access = crate::AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
    let mut state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access);
    let bridge = match hue {
        Hue::Paired => Some(Arc::new(TestBridge::start(TestCert::SelfSigned).await)),
        Hue::Off | Hue::NoBridge => None,
    };
    if let Some(bridge) = &bridge {
        state = state.with_hue_net(HueNet::for_tests(test_anchors(), bridge.addr));
        state.hue.start_test_bridge("hue").await;
    }
    if !matches!(hue, Hue::Off) {
        register_hue_tools(state.mcp(), Arc::clone(&state.hue)).await.expect("register hue");
    }
    let web = spotify.then(|| {
        let web = FakeSpotifyWeb::new();
        web.on("GET", "/v1/me/player", 200, SPOTIFY_PLAYER);
        web.on("GET", "/v1/me/player/devices", 200, SPOTIFY_DEVICES);
        for (method, path) in [
            ("PUT", "/v1/me/player/play"),
            ("PUT", "/v1/me/player/pause"),
            ("PUT", "/v1/me/player/volume"),
            ("POST", "/v1/me/player/next"),
            ("POST", "/v1/me/player/previous"),
        ] {
            web.on(method, path, 204, "");
        }
        web
    });
    if let Some(web) = &web {
        state = state.with_spotify_transports(Arc::new(NoTokenEndpoint), Arc::clone(web) as _);
        connect_account(state.spotify().provider(), "spotify").await;
        crate::spotify_tools::sync_spotify_tools(&state).await;
        assert!(state.mcp().locality(SPOTIFY_SERVER_ID).is_some());
    }
    Rig {
        app: crate::app(state.clone()),
        state,
        store,
        model,
        bridge,
        spotify: web,
    }
}

fn request(uri: &str, body: &Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("request")
}

impl Rig {
    async fn thread(&self) -> Uuid {
        let response = self
            .app
            .clone()
            .oneshot(request("/api/v1/threads", &json!({ "title": "t" })))
            .await
            .expect("thread");
        let thread: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.expect("body")).expect("json");
        thread["id"].as_str().expect("id").parse().expect("uuid")
    }

    /// The turn's events as `(name, data)`, in order.
    async fn chat(&self, thread: Uuid, message: &str) -> Vec<(String, Value)> {
        let body = json!({ "thread_id": thread, "message": message });
        let response = self.app.clone().oneshot(request("/api/v1/chat", &body)).await.expect("chat");
        let sse = String::from_utf8(to_bytes(response.into_body(), usize::MAX).await.expect("body").to_vec())
            .expect("utf-8");
        sse.split("\n\n")
            .filter_map(|block| {
                let mut name = None;
                let mut data = None;
                for line in block.lines() {
                    if let Some(n) = line.strip_prefix("event: ") {
                        name = Some(n.to_owned());
                    } else if let Some(d) = line.strip_prefix("data: ") {
                        data = Some(serde_json::from_str(d).expect("event json"));
                    }
                }
                Some((name?, data?))
            })
            .collect()
    }

    fn model_calls(&self) -> usize {
        self.model.lock().expect("lock").len()
    }

    async fn shutdown(&self) {
        self.state.hue.shutdown().await;
    }
}

fn names(events: &[(String, Value)]) -> Vec<&str> {
    events.iter().map(|(name, _)| name.as_str()).collect()
}

fn data<'a>(events: &'a [(String, Value)], name: &str) -> &'a Value {
    &events.iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("no {name}: {events:?}")).1
}

/// The whole reflex turn: run through the MCP host (one bridge write, the plug in the room left
/// alone), no model request, `start` / `delta` / `cards` / `done`, both messages stored pinned with
/// the host's breadcrumb, the host's tool audit row plus a metadata-only reflex row, and the next
/// (model) turn sees the breadcrumb in its history. Fails without the reflex: the model answers.
#[tokio::test]
async fn a_hue_reflex_runs_through_the_host_without_a_model() {
    const EXPECTED: &str = r#"[Action run: hue__set_room_light(on=false, room="Living room")]"#;
    let rig = rig(Hue::Paired, false, DomainPolicy::AskBeforeCloud).await;
    let thread = rig.thread().await;
    let events = rig.chat(thread, "turn off the living room lights").await;

    assert_eq!(names(&events), ["start", "delta", "cards", "done"], "{events:?}");
    assert_eq!(rig.model_calls(), 0, "no model is asked");
    let start = data(&events, "start");
    assert_eq!(start["model"], REFLEX_MODEL);
    assert_eq!(start["pinned_local"], true);
    assert!(start["domains"].as_array().expect("domains").contains(&json!("smart_home")), "{start}");
    assert_eq!(data(&events, "delta")["text"], "Living room lights are off.");
    let cards = data(&events, "cards")["cards"].as_array().expect("cards").clone();
    assert!(cards.iter().any(|card| card["domain"] == "smart_home"), "{cards:?}");
    let writes = rig.bridge.as_ref().expect("bridge").writes();
    assert_eq!(writes.len(), 1, "{writes:?}");
    assert!(writes[0].0.contains(SOFA_LAMP), "the sofa lamp only, never the plug: {writes:?}");

    let stored = rig.store.list_messages(thread, None).await.expect("messages");
    assert_eq!(stored.len(), 2);
    assert_eq!((stored[0].role, stored[0].content.as_str()), (ChatRole::User, "turn off the living room lights"));
    assert_eq!(stored[1].role, ChatRole::Assistant);
    assert_eq!(stored[1].content, format!("Living room lights are off.\n\n{EXPECTED}"));
    assert_eq!(stored[1].model_used.as_deref(), Some(REFLEX_MODEL));
    assert!(stored.iter().all(|m| m.pinned_local), "nothing of this turn reaches a cloud prompt");
    assert!(!stored[1].cards.is_empty());
    assert_eq!(data(&events, "done")["message_id"], json!(stored[1].id));

    let audit = |event_type: &str| AuditFilter { event_type: Some(event_type.to_owned()), ..AuditFilter::default() };
    let tool_rows = rig.store.query_audit_events(&audit("mcp_tool_call")).await.expect("audit");
    let mut outcomes: Vec<&str> = tool_rows.iter().map(|row| row.outcome.as_str()).collect();
    outcomes.sort_unstable();
    assert_eq!(outcomes, ["dispatched", "succeeded"], "the call went through the host's audit log");
    assert!(tool_rows.iter().all(|row| row.detail_json.contains("set_room_light")), "{tool_rows:?}");
    let reflex_rows = rig.store.query_audit_events(&audit("chat_reflex")).await.expect("audit");
    assert_eq!(reflex_rows.len(), 1);
    assert_eq!(reflex_rows[0].outcome, "completed");
    assert!(!reflex_rows[0].detail_json.contains("living room"), "{}", reflex_rows[0].detail_json);

    // Issue #63a: one zero-token reflex row in the usage ledger, and nothing else yet.
    let usage = || async {
        core_store::UsageStore::query_usage_summary(
            rig.store.as_ref(),
            chrono::Utc::now() - chrono::Duration::hours(1),
            900,
        )
        .await
        .expect("usage")
    };
    let summary = usage().await;
    assert_eq!(summary.totals.turns, 1, "{summary:?}");
    let reflex = summary.lane(core_store::UsageLane::Reflex);
    assert_eq!((reflex.turns, reflex.prompt_tokens, reflex.cost_micro_usd), (1, 0, 0));
    assert_eq!(summary.by_profile[0].profile_label, REFLEX_MODEL);
    assert!(summary.avg_reflex_ms.is_some());

    // The next turn is not a reflex ("them" names nothing), and its model sees what was done.
    let events = rig.chat(thread, "dim them to 30%").await;
    assert_eq!(rig.model_calls(), 1, "{events:?}");
    let body: Value = serde_json::from_str(&rig.model.lock().expect("lock")[0]).expect("json");
    let replies: Vec<&str> = body["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .filter(|m| m["role"] == "assistant")
        .filter_map(|m| m["content"].as_str())
        .collect();
    assert!(replies.iter().any(|reply| reply.ends_with(EXPECTED)), "{replies:?}");
    // ... and the model turn is its own (local) row.
    let summary = usage().await;
    assert_eq!(summary.totals.turns, 2, "{summary:?}");
    assert_eq!(summary.lane(core_store::UsageLane::Local).turns, 1);
    rig.shutdown().await;
}

/// Plugs, compound commands, questions and mood phrasing reach the model as before, and the
/// reflex writes nothing to the bridge.
#[tokio::test]
async fn uncertain_messages_go_to_the_model() {
    let rig = rig(Hue::Paired, false, DomainPolicy::AskBeforeCloud).await;
    let messages = [
        "turn off the coffee machine",
        "turn off living room lights and play jazz",
        "are the living room lights on?",
        "make it cozy in here",
        "activate relax in the attic",
    ];
    for (n, message) in messages.iter().enumerate() {
        let thread = rig.thread().await;
        let events = rig.chat(thread, message).await;
        assert_eq!(rig.model_calls(), n + 1, "{message}: {events:?}");
        assert_ne!(data(&events, "start")["model"], REFLEX_MODEL, "{message}");
    }
    assert!(rig.bridge.as_ref().expect("bridge").writes().is_empty());
    rig.shutdown().await;
}

/// Hue tools without a paired bridge, or no Hue tools and no Spotify: no reflex.
#[tokio::test]
async fn no_reflex_without_a_paired_bridge_or_spotify() {
    let rig = rig(Hue::NoBridge, false, DomainPolicy::CloudAllowed).await;
    let thread = rig.thread().await;
    let events = rig.chat(thread, "turn off the living room lights").await;
    assert_eq!(rig.model_calls(), 1, "{events:?}");

    let rig = rig_without_devices().await;
    let thread = rig.thread().await;
    let events = rig.chat(thread, "pause").await;
    assert_eq!(rig.model_calls(), 1, "{events:?}");
    assert!(rig.spotify.is_none());
}

async fn rig_without_devices() -> Rig {
    rig(Hue::Off, false, DomainPolicy::CloudAllowed).await
}

/// Spotify commands run through the host (the privacy gate clears `media` for Spotify) with no
/// model, refresh the `media` card, and leave the host's breadcrumb.
#[tokio::test]
async fn spotify_reflexes_run_through_the_host() {
    let rig = rig(Hue::Off, true, DomainPolicy::CloudAllowed).await;
    let web = rig.spotify.clone().expect("spotify");
    let cases = [
        ("pause", "PUT", "/v1/me/player/pause", "Paused.", r#"[Action run: spotify__control(action="pause")]"#),
        ("next song", "POST", "/v1/me/player/next", "Skipped.", r#"[Action run: spotify__control(action="next")]"#),
        (
            "volume 30",
            "PUT",
            "/v1/me/player/volume?volume_percent=30",
            "Volume is at 30%.",
            r#"[Action run: spotify__control(action="volume", volume_percent=30)]"#,
        ),
    ];
    for (message, method, path, confirmation, breadcrumb) in cases {
        let thread = rig.thread().await;
        let before = web.writes().len();
        let events = rig.chat(thread, message).await;
        assert_eq!(names(&events), ["start", "delta", "cards", "done"], "{message}: {events:?}");
        assert_eq!(data(&events, "delta")["text"], confirmation);
        let cards = data(&events, "cards")["cards"].as_array().expect("cards").clone();
        assert!(cards.iter().any(|card| card["domain"] == "media"), "{cards:?}");
        let writes = web.writes();
        assert_eq!(writes.len(), before + 1, "{message}");
        let last = writes.last().expect("write");
        assert_eq!((last.method.as_str(), last.path.as_str()), (method, path), "{message}");
        let stored = rig.store.list_messages(thread, None).await.expect("messages");
        assert_eq!(stored.last().expect("reply").content, format!("{confirmation}\n\n{breadcrumb}"));
        assert!(stored.iter().all(|m| m.pinned_local));
    }
    assert_eq!(rig.model_calls(), 0);
}

/// Under the default `media` policy (ask before cloud), the reflex never bypasses the gate: the
/// call waits in the approval queue, the client gets the same `approval_required` event a model's
/// call produces, nothing reaches Spotify, and no breadcrumb claims it ran.
#[tokio::test]
async fn a_spotify_reflex_that_needs_approval_waits_for_it() {
    let rig = rig(Hue::Off, true, DomainPolicy::AskBeforeCloud).await;
    let thread = rig.thread().await;
    let events = rig.chat(thread, "pause").await;
    assert_eq!(names(&events), ["start", "approval_required", "delta", "done"], "{events:?}");
    let question = data(&events, "approval_required");
    assert_eq!((question["server_id"].as_str(), question["tool_name"].as_str()), (Some("spotify"), Some("control")));
    assert!(rig.spotify.as_ref().expect("spotify").writes().is_empty());
    assert_eq!(rig.model_calls(), 0);
    let stored = rig.store.list_messages(thread, None).await.expect("messages");
    let note = &stored.last().expect("note").content;
    assert_eq!(note, "Waiting for your approval: `control` on `spotify`.");
    assert!(!note.contains("[Action run:"));
}

#[test]
fn local_time_and_date_reflexes_answer_unambiguous_queries_and_skip_ambiguous_ones() {
    use chrono::TimeZone;
    let fixed = chrono::Local
        .with_ymd_and_hms(2026, 12, 9, 16, 5, 0)
        .single()
        .expect("valid local timestamp");

    for q in [
        "What time is it?",
        "what's the time",
        "Please tell me the time.",
        "current time",
    ] {
        assert_eq!(
            match_local_reply_at(q, fixed).as_deref(),
            Some("It's 4:05 PM."),
            "{q}"
        );
    }

    for q in [
        "What's the date?",
        "What day is it?",
        "what is today's date",
        "today's date please",
    ] {
        assert_eq!(
            match_local_reply_at(q, fixed).as_deref(),
            Some("Today is Wednesday, December 9."),
            "{q}"
        );
    }

    // Ambiguous / timezone / relative queries MUST fall through to the model.
    for q in [
        "What time is it in Tokyo?",
        "What day is tomorrow?",
        "Set a timer for 5 minutes",
        "What time is my next meeting?",
    ] {
        assert_eq!(match_local_reply_at(q, fixed), None, "{q}");
    }
}

#[test]
fn spotify_play_reflex_matches_queries_and_rejects_non_playback_idioms() {
    let sources = ReflexSources {
        hue: None,
        spotify: true,
    };

    let stones = match_reflex("Play the Rolling Stones on Spotify.", &sources)
        .expect("rolling stones matched");
    assert_eq!(stones.server, "spotify");
    assert_eq!(stones.tool, "play");
    assert_eq!(stones.arguments.get("query"), Some(&json!("the rolling stones")));
    assert_eq!(stones.arguments.get("device_name"), None);

    let on_speaker = match_reflex("Play The Rolling Stones on Office Speaker", &sources)
        .expect("rolling stones on office speaker matched");
    assert_eq!(on_speaker.tool, "play");
    assert_eq!(on_speaker.arguments.get("query"), Some(&json!("the rolling stones")));
    assert_eq!(on_speaker.arguments.get("device_name"), Some(&json!("office speaker")));

    let song_with_on = match_reflex("play knockin on heavens door", &sources)
        .expect("song with 'on' stays in query");
    assert_eq!(song_with_on.arguments.get("query"), Some(&json!("knockin on heavens door")));
    assert_eq!(song_with_on.arguments.get("device_name"), None);

    let playlist = match_reflex("play my chill vibes playlist", &sources)
        .expect("playlist matched");
    assert_eq!(playlist.tool, "play");
    assert_eq!(playlist.arguments.get("query"), Some(&json!("chill vibes")));
    assert_eq!(playlist.arguments.get("kind"), Some(&json!("playlist")));

    let bare = match_reflex("play some music", &sources).expect("bare music matched");
    assert_eq!(bare.tool, "play");
    assert!(bare.arguments.is_empty());

    for non_music in [
        "play chess",
        "play around with rust",
        "play games",
        "play that song",
        "play this song",
        "play it",
    ] {
        assert_eq!(match_reflex(non_music, &sources), None, "{non_music}");
    }

    let up = match_reflex("Turn the volume up", &sources).expect("volume up matched");
    assert_eq!(up.server, "spotify");
    assert_eq!(up.tool, "control");
    assert_eq!(up.arguments.get("action"), Some(&json!("volume")));
    assert_eq!(up.arguments.get("volume_change"), Some(&json!(15)));

    let down = match_reflex("turn the volume down", &sources).expect("volume down matched");
    assert_eq!(down.tool, "control");
    assert_eq!(down.arguments.get("volume_change"), Some(&json!(-15)));
}


#[test]
fn quick_calc_and_unit_conversions_match_deterministically() {
    assert_eq!(
        match_local_reply("15% of 84").as_deref(),
        Some("15% of 84 is 12.6.")
    );
    assert_eq!(
        match_local_reply("what is 20% of $150?").as_deref(),
        Some("20% of $150 is $30.00.")
    );
    assert_eq!(
        match_local_reply("72 F to C").as_deref(),
        Some("72°F is 22.2°C.")
    );
    assert_eq!(
        match_local_reply("convert 22°C to F").as_deref(),
        Some("22°C is 71.6°F.")
    );
    assert_eq!(
        match_local_reply("48 * 12").as_deref(),
        Some("48 × 12 = 576.")
    );
    assert_eq!(
        match_local_reply("1250 / 4").as_deref(),
        Some("1250 ÷ 4 = 312.5.")
    );
    // Division by zero, extreme magnitudes, sub-1e-4 precision, decimal commas, year ranges,
    // scientific notation, multi-step expressions, and non-math fall through to the model.
    assert_eq!(match_local_reply("0 * -1").as_deref(), Some("0 × -1 = 0."));
    for fallthrough in [
        "10 / 0",
        "2 + 2 * 3",
        "what is 15% of my budget?",
        "hello",
        "0.00001 * 3",
        "1 / 3000000",
        "1 - 1.00000001",
        "99999999999999999 + 1",
        "1.7e308 c to f",
        "1e300 * 2",
        "4,5 + 1",
        "2024 - 2025",
    ] {
        assert_eq!(match_local_reply(fallthrough), None, "{fallthrough}");
    }
}

/// Clock, date, and quick arithmetic reflexes run in Lane 0 on `POST /chat` with zero model calls.
#[tokio::test]
async fn text_chat_local_reflexes_bypass_the_model() {
    let rig = rig_without_devices().await;
    let thread = rig.thread().await;
    for msg in ["what time is it?", "15% of 84", "72 F to C"] {
        let events = rig.chat(thread, msg).await;
        assert_eq!(rig.model_calls(), 0, "{msg}: {events:?}");
        assert!(
            !data(&events, "delta")["text"].as_str().unwrap_or("").is_empty(),
            "{msg}: {events:?}"
        );
    }
}

#[test]
fn spotify_echo_parity_reflexes_cover_transport_volume_shuffle_repeat_transfer_and_play() {
    let sources = ReflexSources {
        hue: None,
        spotify: true,
    };

    // Transport, mute, Echo 1–10 volume scale vs explicit %, shuffle, repeat, transfer.
    let control_cases: &[(&str, Value, &str)] = &[
        ("stop", json!({"action": "pause"}), "Stopped."),
        ("stop playing", json!({"action": "pause"}), "Stopped."),
        ("continue", json!({"action": "resume"}), "Playing."),
        ("go back", json!({"action": "previous"}), "Back one track."),
        ("last song", json!({"action": "previous"}), "Back one track."),
        ("mute", json!({"action": "volume", "volume_percent": 0}), "Muted."),
        // Echo 1–10 scale without `%`: 4 -> 40%, 10 -> 100%; explicit `%` stays exact.
        ("volume 4", json!({"action": "volume", "volume_percent": 40}), "Volume is at 40%."),
        ("set volume to 10", json!({"action": "volume", "volume_percent": 100}), "Volume is at 100%."),
        ("volume 4%", json!({"action": "volume", "volume_percent": 4}), "Volume is at 4%."),
        ("volume 5 percent", json!({"action": "volume", "volume_percent": 5}), "Volume is at 5%."),
        ("shuffle", json!({"action": "shuffle", "on": true}), "Shuffle is on."),
        ("turn shuffle off", json!({"action": "shuffle", "on": false}), "Shuffle is off."),
        ("repeat this song", json!({"action": "repeat", "mode": "track"}), "Repeating this track."),
        ("loop this", json!({"action": "repeat", "mode": "track"}), "Repeating this track."),
        ("repeat playlist", json!({"action": "repeat", "mode": "context"}), "Repeat is on."),
        ("repeat off", json!({"action": "repeat", "mode": "off"}), "Repeat is off."),
        (
            "move music to the kitchen",
            json!({"action": "transfer", "device_name": "kitchen"}),
            "Moved playback to kitchen.",
        ),
        (
            "transfer spotify to my office speaker",
            json!({"action": "transfer", "device_name": "office speaker"}),
            "Moved playback to office speaker.",
        ),
        (
            "play this on my office speaker",
            json!({"action": "transfer", "device_name": "office speaker"}),
            "Moved playback to office speaker.",
        ),
    ];
    for (msg, expected_args, expected_confirm) in control_cases {
        let action = match_reflex(msg, &sources).unwrap_or_else(|| panic!("expected reflex: {msg}"));
        assert_eq!((action.server, action.tool), (SPOTIFY_SERVER_ID, CONTROL), "{msg}");
        assert_eq!(action.arguments, args(expected_args.clone()), "{msg}");
        assert_eq!(action.confirmation, *expected_confirm, "{msg}");
    }

    // Play expansions: `"my office speaker"` strips `"my "`, `"put on"`, `"play artist"`, `"by"`.
    let office_resume = match_reflex("Play Spotify on my office speaker.", &sources)
        .expect("play spotify on my office speaker");
    assert_eq!(office_resume.tool, crate::spotify_tools::PLAY);
    assert_eq!(
        office_resume.arguments,
        args(json!({"device_name": "office speaker"}))
    );

    let put_on = match_reflex("put on some chill jazz", &sources).expect("put on");
    assert_eq!(put_on.tool, crate::spotify_tools::PLAY);
    assert_eq!(put_on.arguments, args(json!({"query": "chill jazz"})));

    let artist = match_reflex("play artist miles davis", &sources).expect("artist");
    assert_eq!(
        artist.arguments,
        args(json!({"query": "miles davis", "kind": "artist"}))
    );

    let song_by = match_reflex("play bohemian rhapsody by queen", &sources).expect("song by artist");
    assert_eq!(
        song_by.arguments,
        args(json!({"query": "bohemian rhapsody queen"}))
    );
    // Song titles containing `"by <pronoun>"` are NOT mangled; `"stand by me by ben e king"`
    // only strips the final `" by "`.
    let stand_by_me = match_reflex("play stand by me", &sources).expect("stand by me");
    assert_eq!(stand_by_me.arguments, args(json!({"query": "stand by me"})));
    let stand_by_king = match_reflex("play stand by me by ben e king", &sources)
        .expect("stand by me by ben e king");
    assert_eq!(
        stand_by_king.arguments,
        args(json!({"query": "stand by me ben e king"}))
    );

    // `"play this on repeat"` / `"loop"` route to repeat, never transfer; bare `"repeat"` falls
    // through; non-musical `"put on ..."` phrases never hijack lights/timers/chat.
    let on_repeat = match_reflex("play this on repeat", &sources).expect("play this on repeat");
    assert_eq!(
        on_repeat.arguments,
        args(json!({"action": "repeat", "mode": "track"}))
    );
    for fallthrough in [
        "repeat",
        "put on the kitchen lights",
        "put on my shoes",
        "put on a timer",
        "play this on vinyl",
    ] {
        assert_eq!(match_reflex(fallthrough, &sources), None, "{fallthrough}");
    }

    // Now-playing spoken query helper.
    for q in [
        "What's playing?",
        "what song is this?",
        "Who sings this?",
        "what album is this",
    ] {
        assert!(crate::reflex::is_spotify_status_query(q), "{q}");
    }
    for non_q in ["who is this?", "what time is it?", "play some music"] {
        assert!(!crate::reflex::is_spotify_status_query(non_q), "{non_q}");
    }
}

#[test]
fn hue_echo_parity_reflexes_and_status_replies() {
    let home = home();
    let src = sources(&home);

    let cases: &[(&str, &str, Value)] = &[
        // Prepositional "lights in <room>", "shut X off", singular "lamp"
        ("turn off the lights in the office", SET_ROOM_LIGHT, json!({"room": "Office", "on": false})),
        ("shut the office lights off", SET_ROOM_LIGHT, json!({"room": "Office", "on": false})),
        ("desk lamp off", SET_LIGHT, json!({"light": "Desk lamp", "on": false})),
        // Relative dim/brighten
        ("dim office", SET_ROOM_LIGHT, json!({"room": "Office", "brightness_delta": -20})),
        ("brighten living room", SET_ROOM_LIGHT, json!({"room": "Living room", "brightness_delta": 20})),
        ("dim office by 30%", SET_ROOM_LIGHT, json!({"room": "Office", "brightness_delta": -30})),
        ("make office brighter", SET_ROOM_LIGHT, json!({"room": "Office", "brightness_delta": 20})),
        // Named brightness & flexible syntax
        ("set office to full brightness", SET_ROOM_LIGHT, json!({"room": "Office", "brightness": 100})),
        ("office half brightness", SET_ROOM_LIGHT, json!({"room": "Office", "brightness": 50})),
        ("set office 40%", SET_ROOM_LIGHT, json!({"room": "Office", "brightness": 40})),
        ("turn office down to 30%", SET_ROOM_LIGHT, json!({"room": "Office", "brightness": 30})),
        // Warmer / cooler / Kelvin / expanded colors
        ("make office warmer", SET_ROOM_LIGHT, json!({"room": "Office", "color": "warm white"})),
        ("make office cooler", SET_ROOM_LIGHT, json!({"room": "Office", "color": "cool white"})),
        ("set office to 2700k", SET_ROOM_LIGHT, json!({"room": "Office", "color_temp_k": 2700})),
        ("set office to 3500 kelvin", SET_ROOM_LIGHT, json!({"room": "Office", "color_temp_k": 3500})),
        ("change office to gold", SET_ROOM_LIGHT, json!({"room": "Office", "color": "gold"})),
        ("set office sky blue", SET_ROOM_LIGHT, json!({"room": "Office", "color": "sky blue"})),
        ("make office lavender", SET_ROOM_LIGHT, json!({"room": "Office", "color": "lavender"})),
        // Combined brightness + color in one call
        (
            "set office to warm white at 30%",
            SET_ROOM_LIGHT,
            json!({"room": "Office", "brightness": 30, "color": "warm white"}),
        ),
        (
            "make office purple at 50%",
            SET_ROOM_LIGHT,
            json!({"room": "Office", "brightness": 50, "color": "purple"}),
        ),
        // Whole-home all-lights-off (smart plugs strictly excluded).
        ("all lights off", ALL_LIGHTS_OFF, json!({})),
        ("turn off all the lights", ALL_LIGHTS_OFF, json!({})),
        ("lights out", ALL_LIGHTS_OFF, json!({})),
        // Natural scene triggers (resolved against live HueSnapshot scenes only)
        ("set living room to relax", ACTIVATE_SCENE, json!({"scene": "Relax", "room": "Living room"})),
        ("put living room on relax", ACTIVATE_SCENE, json!({"scene": "Relax", "room": "Living room"})),
        ("turn on concentrate", ACTIVATE_SCENE, json!({"scene": "Concentrate"})),
        ("concentrate mode", ACTIVATE_SCENE, json!({"scene": "Concentrate"})),
    ];

    for (msg, expected_tool, expected_args) in cases {
        let action = match_reflex(msg, &src).unwrap_or_else(|| panic!("expected Hue reflex: {msg}"));
        assert_eq!(action.server, HUE_SERVER_ID, "{msg}");
        assert_eq!(action.tool, *expected_tool, "{msg}");
        assert_eq!(action.arguments, args(expected_args.clone()), "{msg}");
    }

    // Zero-LLM Hue status replies directly from in-RAM HueSnapshot.
    let mut snap = HueSnapshot::default();
    snap.rooms.insert(
        "r1".to_owned(),
        HueGroup {
            id: "r1".to_owned(),
            name: "Office".to_owned(),
            archetype: None,
            children: vec![core_connectors::hue::HueRef {
                rid: "l1".to_owned(),
                rtype: "light".to_owned(),
            }],
            grouped_light: None,
        },
    );
    snap.lights.insert(
        "l1".to_owned(),
        HueLight {
            id: "l1".to_owned(),
            name: "Desk lamp".to_owned(),
            archetype: None,
            on: true,
            brightness: Some(60.0),
            owner: None,
            supports_color: true,
            supports_color_temp: true,
        },
    );
    snap.lights.insert(
        "p1".to_owned(),
        HueLight {
            id: "p1".to_owned(),
            name: "Coffee machine".to_owned(),
            archetype: Some("plug".to_owned()),
            on: true,
            brightness: None,
            owner: None,
            supports_color: false,
            supports_color_temp: false,
        },
    );
    let snaps = [snap];
    assert_eq!(
        crate::reflex::match_hue_status_reply("which lights are on?", &snaps).as_deref(),
        Some("Office lights are on.")
    );
    assert_eq!(
        crate::reflex::match_hue_status_reply("are the office lights on?", &snaps).as_deref(),
        Some("Office lights are on at 60%.")
    );
    assert_eq!(
        crate::reflex::match_hue_status_reply("is the desk lamp on?", &snaps).as_deref(),
        Some("Desk lamp is on at 60%.")
    );
    // Smart plugs are never exposed as lights.
    assert_eq!(
        crate::reflex::match_hue_status_reply("is the coffee machine on?", &snaps),
        None
    );

    // Plug-only room returns None instead of falsely saying "off".
    let mut plug_only = HueSnapshot::default();
    plug_only.rooms.insert(
        "r2".to_owned(),
        HueGroup {
            id: "r2".to_owned(),
            name: "Patio".to_owned(),
            archetype: None,
            children: vec![core_connectors::hue::HueRef {
                rid: "p2".to_owned(),
                rtype: "light".to_owned(),
            }],
            grouped_light: None,
        },
    );
    plug_only.lights.insert(
        "p2".to_owned(),
        HueLight {
            id: "p2".to_owned(),
            name: "Patio heater".to_owned(),
            archetype: Some("plug".to_owned()),
            on: true,
            brightness: None,
            owner: None,
            supports_color: false,
            supports_color_temp: false,
        },
    );
    assert_eq!(
        crate::reflex::match_hue_status_reply("are the patio lights on?", &[plug_only.clone()]),
        None
    );
    assert_eq!(
        crate::reflex::match_hue_status_reply("which lights are on?", &[plug_only]),
        None
    );

    // Negative/adversarial checks: invalid delta/kelvin, unhinted bare phrases, non-light status,
    // and singular "lamp" never widening "office lamp" to the whole "Office" room.
    for fallthrough in [
        "dim office by 0%",
        "set office to 1999k",
        "make it warmer",
        "turn off the office lamp",
    ] {
        assert_eq!(match_reflex(fallthrough, &src), None, "{fallthrough}");
    }
    assert_eq!(
        crate::reflex::match_hue_status_reply("is the music on?", &snaps),
        None
    );
    // Expanded named whites & colors from `core_connectors::hue::parse_hue_color`.
    for color in [
        "bright white",
        "natural white",
        "sunlight",
        "gold",
        "lavender",
        "sky blue",
        "turquoise",
        "coral",
        "hot pink",
    ] {
        assert!(
            core_connectors::hue::parse_hue_color(color).is_some(),
            "expected color: {color}"
        );
    }

    // Unique whole-word fallback: `"office lights purple"` resolves to `"Home Office"` when no
    // exact `"Office"` room exists, while partial-word `"off lights purple"` does not match.
    let mut home_office = HueSnapshot::default();
    home_office.rooms.insert(
        "r-ho".to_owned(),
        HueGroup {
            id: "r-ho".to_owned(),
            name: "Home Office".to_owned(),
            archetype: None,
            children: Vec::new(),
            grouped_light: None,
        },
    );
    let ho_snaps = [home_office];
    let ho_src = ReflexSources {
        hue: Some(&ho_snaps),
        spotify: false,
    };
    let ho_action =
        match_reflex("office lights purple", &ho_src).expect("office -> Home Office");
    assert_eq!(ho_action.tool, SET_ROOM_LIGHT);
    assert_eq!(
        ho_action.arguments,
        args(json!({"room": "Home Office", "color": "purple"}))
    );
    assert_eq!(match_reflex("off lights purple", &ho_src), None);
}
