//! Tests of the `spotify` tools. Nothing here reaches Spotify.

use core_connectors::spotify::fake::{connected_provider, FakeSpotifyWeb};
use core_mcp::{GateContext, McpInvokeOutcome, McpServerLocality};
use core_store::{ApprovalFilter, ApprovalStore, SecretVaultStore, StoreKey};
use core_types::{ApprovalStatus, DomainPolicy, PrivacyPolicy, TaintedContext, TrustTaint};

use super::*;
use crate::spotify_player::PREFERRED_DEVICE_KEY;

const PLAYER: &str = r#"{
  "is_playing": true, "progress_ms": 1000,
  "device": {"id": "dev1", "name": "Office", "type": "Computer", "is_active": true, "volume_percent": 20},
  "item": {"uri": "spotify:track:4uLU6hMCjMI75M1A2tKUQC", "name": "Song", "duration_ms": 200000,
           "artists": [{"name": "Band"}], "album": {"name": "Album", "images": [{"url": "https://i.scdn.co/image/x"}]}}
}"#;
const DEVICES: &str = r#"{"devices": [
  {"id": "dev1", "name": "Office", "type": "Computer", "is_active": true, "volume_percent": 20},
  {"id": "dev2", "name": "Kitchen", "type": "Speaker", "is_active": false, "volume_percent": 50}
]}"#;

struct Rig {
    web: Arc<FakeSpotifyWeb>,
    mcp: McpHost,
    store: Arc<SqliteStore>,
}

async fn rig() -> Rig {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([8; 32])).expect("store"));
    let web = FakeSpotifyWeb::new();
    web.on("GET", "/v1/me/player", 200, PLAYER);
    web.on("GET", "/v1/me/player/devices", 200, DEVICES);
    for (method, path) in [
        ("PUT", "/v1/me/player/play"),
        ("PUT", "/v1/me/player/pause"),
        ("PUT", "/v1/me/player/volume"),
        ("PUT", "/v1/me/player"),
        ("POST", "/v1/me/player/next"),
    ] {
        web.on(method, path, 204, "");
    }
    let provider = connected_provider(&store, &web).await;
    let mcp = McpHost::new(Arc::clone(&store));
    register_spotify_tools(&mcp, SpotifyWebApi::new(provider), Arc::clone(&store))
        .await
        .expect("register");
    Rig { web, mcp, store }
}

fn call(tool: &str, args: Value) -> McpToolCall {
    McpToolCall::new(SPOTIFY_SERVER_ID, tool, args.as_object().expect("object")).expect("call")
}

fn media_policy(policy: DomainPolicy) -> PrivacyPolicy {
    let mut p = PrivacyPolicy::default();
    p.set_policy(DomainTag::Media, policy);
    p
}

async fn invoke_as(
    mcp: &McpHost,
    tool: &str,
    args: Value,
    policy: &PrivacyPolicy,
    trust: TrustTaint,
) -> core_mcp::McpResult<McpInvokeOutcome> {
    let gate = GateContext { policy, consent: None, is_unattended: false };
    mcp.invoke(TaintedContext::new(call(tool, args), DomainTag::Media, trust), gate).await
}

/// The user asked in person, with `media` cleared for Spotify.
async fn run(rig: &Rig, tool: &str, args: Value) -> (String, bool) {
    let policy = media_policy(DomainPolicy::CloudAllowed);
    match invoke_as(&rig.mcp, tool, args, &policy, TrustTaint::TrustedUser).await.expect("invoke") {
        McpInvokeOutcome::Completed { output } => {
            let output = output.as_local_ref();
            (output.text(), output.is_error)
        }
        McpInvokeOutcome::ApprovalRequired { .. } => panic!("{tool} should have run at once"),
    }
}

#[tokio::test]
async fn four_remote_media_tools_with_their_effects() {
    let rig = rig().await;
    let mut tools: Vec<(String, EffectClass)> =
        rig.mcp.tools().into_iter().map(|t| (t.qualified_name(), t.effect)).collect();
    tools.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        tools,
        [
            ("spotify__control".to_owned(), EffectClass::LowRisk),
            ("spotify__library".to_owned(), EffectClass::Mutating),
            ("spotify__play".to_owned(), EffectClass::LowRisk),
            ("spotify__status".to_owned(), EffectClass::ReadOnly),
        ]
    );
    assert_eq!(rig.mcp.domain(SPOTIFY_SERVER_ID), Some(DomainTag::Media));
    assert_eq!(rig.mcp.locality(SPOTIFY_SERVER_ID), Some(McpServerLocality::RemoteCloud));
    let offered = rig.mcp.select_tools_for_turn("play some jazz on spotify", 4);
    assert!(offered.iter().any(|t| t.name == PLAY), "{offered:?}");
}

/// Status reads the player and devices; no image URL reaches the model.
#[tokio::test]
async fn status_reads_now_playing_without_urls() {
    let rig = rig().await;
    rig.store
        .put_secret(PREFERRED_DEVICE_KEY, br#""Kitchen""#)
        .await
        .expect("preferred");
    let (text, is_error) = run(&rig, STATUS, json!({})).await;
    assert!(!is_error, "{text}");
    assert!(text.contains("Now playing \"Song\" by Band from Album"), "{text}");
    assert!(text.contains("Kitchen (Speaker, 50%)") && text.contains("Preferred speaker: Kitchen"), "{text}");
    assert!(!text.contains("scdn") && !text.contains("https"), "{text}");
    assert!(rig.web.writes().is_empty());
}

/// `LowRisk` volume runs at once for the user, clamped to 0..=100, and a relative change
/// saturates. An untrusted call waits for approval and sends nothing.
#[tokio::test]
async fn volume_is_clamped_and_untrusted_calls_wait() {
    let rig = rig().await;
    let (text, _) = run(&rig, CONTROL, json!({ "action": "volume", "volume_percent": 250 })).await;
    assert_eq!(text, "Set the volume to 100%.");
    let (text, _) = run(&rig, CONTROL, json!({ "action": "volume", "volume_change": -90 })).await;
    assert_eq!(text, "Set the volume to 0%.");
    let (text, _) = run(&rig, CONTROL, json!({ "action": "volume", "volume_change": 15 })).await;
    assert_eq!(text, "Set the volume to 35%.");
    let paths: Vec<String> = rig.web.writes().into_iter().map(|w| w.path).collect();
    assert_eq!(
        paths,
        [
            "/v1/me/player/volume?volume_percent=100",
            "/v1/me/player/volume?volume_percent=0",
            "/v1/me/player/volume?volume_percent=35",
        ]
    );
    let (text, is_error) = run(&rig, CONTROL, json!({ "action": "volume" })).await;
    assert!(is_error && text.contains("volume_percent"), "{text}");

    let policy = media_policy(DomainPolicy::CloudAllowed);
    let outcome = invoke_as(&rig.mcp, CONTROL, json!({ "action": "pause" }), &policy, TrustTaint::UntrustedExternal)
        .await
        .expect("invoke");
    assert!(matches!(outcome, McpInvokeOutcome::ApprovalRequired { .. }));
    assert_eq!(rig.web.writes().len(), 3);
}

/// The `#26a` gate applies: under the default `ask_before_cloud` a `LowRisk` call waits for
/// approval, and under `local_only` it is refused outright. Nothing is sent either way.
#[tokio::test]
async fn the_media_policy_gates_every_call() {
    let rig = rig().await;
    let ask = media_policy(DomainPolicy::AskBeforeCloud);
    let outcome = invoke_as(&rig.mcp, CONTROL, json!({ "action": "next" }), &ask, TrustTaint::TrustedUser)
        .await
        .expect("invoke");
    assert!(matches!(outcome, McpInvokeOutcome::ApprovalRequired { .. }));
    let local = media_policy(DomainPolicy::LocalOnly);
    assert!(invoke_as(&rig.mcp, CONTROL, json!({ "action": "next" }), &local, TrustTaint::TrustedUser)
        .await
        .is_err());
    assert!(rig.web.writes().is_empty(), "{:?}", rig.web.writes());
}

/// Play searches with a limit of at most 10 and targets the preferred speaker when none is named.
#[tokio::test]
async fn play_searches_and_prefers_the_preferred_speaker() {
    let rig = rig().await;
    rig.web.on(
        "GET",
        "/v1/search",
        200,
        r#"{"albums":{"items":[{"uri":"spotify:album:abc","name":"Kind of Blue","artists":[{"name":"Miles Davis"}]}]}}"#,
    );
    rig.store
        .put_secret(PREFERRED_DEVICE_KEY, br#""kitchen""#)
        .await
        .expect("preferred");
    let (text, is_error) = run(&rig, PLAY, json!({ "query": "kind of blue", "kind": "album" })).await;
    assert!(!is_error, "{text}");
    assert_eq!(text, "Playing \"Kind of Blue\" by Miles Davis on Kitchen.");
    let search = rig.web.seen().into_iter().find(|r| r.path.starts_with("/v1/search")).expect("search");
    assert!(search.path.ends_with("&type=album&limit=5"), "{}", search.path);
    let writes = rig.web.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].path, "/v1/me/player/play?device_id=dev2");
    assert_eq!(writes[0].body, Some(json!({ "context_uri": "spotify:album:abc" })));

    // A named device wins, and an unknown one lists the devices there are.
    let (text, is_error) = run(&rig, PLAY, json!({ "device_name": "garage" })).await;
    assert!(is_error && text.contains("\"Kitchen\"") && text.contains("\"Office\""), "{text}");
    let (text, _) = run(&rig, PLAY, json!({ "device_name": "office" })).await;
    assert_eq!(text, "Resumed playback on Office.");
}

/// No Connect device awake: a clear message, and nothing is sent.
#[tokio::test]
async fn play_without_a_device_says_so() {
    let rig = rig().await;
    rig.web.on("GET", "/v1/me/player/devices", 200, r#"{"devices":[]}"#);
    let (text, is_error) = run(&rig, PLAY, json!({ "query": "jazz" })).await;
    assert!(is_error && text.contains("No Spotify Connect device is awake"), "{text}");
    assert!(rig.web.writes().is_empty());
}

/// `Mutating`: library changes always wait for a 1-tap approval, even for the user in person,
/// and then use `/v1/me/library`.
#[tokio::test]
async fn library_always_asks_and_uses_the_library_endpoint() {
    let rig = rig().await;
    rig.web.on("PUT", "/v1/me/library", 200, "");
    let policy = media_policy(DomainPolicy::CloudAllowed);
    let outcome = invoke_as(
        &rig.mcp,
        LIBRARY,
        json!({ "action": "save_current_track" }),
        &policy,
        TrustTaint::TrustedUser,
    )
    .await
    .expect("invoke");
    assert!(matches!(outcome, McpInvokeOutcome::ApprovalRequired { .. }));
    assert!(rig.web.writes().is_empty());
    let approvals = rig.store.list_approvals(&ApprovalFilter::default()).await.expect("approvals");
    assert_eq!(approvals.len(), 1);
    rig.store
        .decide_approval(approvals[0].id, ApprovalStatus::Approved, chrono::Utc::now())
        .await
        .expect("approve");
    let output = rig.mcp.execute_approved(approvals[0].id, &policy, None).await.expect("execute");
    assert_eq!(output.as_local_ref().text(), "Saved \"Song\" to the library.");
    let writes = rig.web.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].path, "/v1/me/library?uris=spotify%3Atrack%3A4uLU6hMCjMI75M1A2tKUQC");
}

#[test]
fn volume_math_is_bounded() {
    let args = |pct: Option<f64>, change: Option<f64>| ControlArgs {
        action: ControlAction::Volume,
        volume_percent: pct,
        volume_change: change,
        device_name: None,
        on: None,
        mode: None,
    };
    assert_eq!(target_volume(&args(Some(-5.0), None), None), Ok(0));
    assert_eq!(target_volume(&args(Some(49.6), None), None), Ok(50));
    assert!(target_volume(&args(Some(f64::NAN), None), None).is_err());
    assert_eq!(target_volume(&args(None, Some(1e12)), Some(90)), Ok(100));
    assert_eq!(target_volume(&args(None, Some(-1e12)), Some(10)), Ok(0));
    assert!(target_volume(&args(None, Some(5.0)), None).is_err());
}

/// Issue #37: "play something" / "a random song" never fails for want of a query. With a track
/// loaded it resumes; with nothing loaded it plays a track from the recent listening history.
#[tokio::test]
async fn play_without_a_real_query_resumes_or_picks_from_history() {
    assert!(is_vague_query(""));
    assert!(is_vague_query("a random song"));
    assert!(is_vague_query("Something"));
    assert!(is_vague_query("play anything please"));
    assert!(!is_vague_query("kind of blue"));
    assert!(!is_vague_query("random access memories"));

    let rig = rig().await;
    let (text, is_error) = run(&rig, PLAY, json!({ "query": "a random song" })).await;
    assert!(!is_error, "{text}");
    assert_eq!(text, "Resumed playback on Office.");
    assert!(rig.web.seen().iter().all(|r| !r.path.starts_with("/v1/search")));

    // Nothing loaded anywhere: a track from the recent history.
    rig.web.on("GET", "/v1/me/player", 204, "");
    rig.web.on(
        "GET",
        "/v1/me/player/recently-played",
        200,
        r#"{"items":[{"played_at":"2026-12-01T10:00:00Z","track":{"uri":"spotify:track:4uLU6hMCjMI75M1A2tKUQC","name":"Earlier","artists":[{"name":"Band"}]}}]}"#,
    );
    let (text, is_error) = run(&rig, PLAY, json!({})).await;
    assert!(!is_error, "{text}");
    assert_eq!(text, "Playing \"Earlier\" by Band on Office, from your recent listening.");
    let last = rig.web.writes().pop().expect("write");
    assert_eq!(last.path, "/v1/me/player/play");
    assert_eq!(last.body, Some(json!({ "uris": ["spotify:track:4uLU6hMCjMI75M1A2tKUQC"] })));
}

/// Issue #37: the library tool says it only writes, so a small model does not call it to read the
/// listening history.
#[test]
fn library_description_says_write_only() {
    let library = descriptors().into_iter().find(|d| d.name == LIBRARY).expect("library");
    assert!(library.description.contains("write-only"), "{}", library.description);
    assert!(library.description.contains("do NOT use to check listening history"), "{}", library.description);
}

/// Issue #37: a podcast episode that plays is described as an episode of its show.
#[tokio::test]
async fn status_describes_a_playing_episode() {
    let rig = rig().await;
    rig.web.on(
        "GET",
        "/v1/me/player",
        200,
        r#"{"is_playing": true, "item": {"type": "episode", "uri": "spotify:episode:512ojhOuo1ktJprKbVcKyQ",
            "name": "Tides", "show": {"name": "Ocean Pod", "images": [{"url": "https://i.scdn.co/image/x"}]}}}"#,
    );
    let (text, is_error) = run(&rig, STATUS, json!({})).await;
    assert!(!is_error, "{text}");
    assert!(text.contains("Now playing \"Tides\", an episode of Ocean Pod"), "{text}");
    assert!(!text.contains("scdn") && !text.contains("https"), "{text}");
}

/// The request bodies a mock model received, in order.
type Bodies = Arc<std::sync::Mutex<Vec<String>>>;

fn count(bodies: &Bodies) -> usize {
    bodies.lock().expect("lock").len()
}

fn last_body(bodies: &Bodies) -> String {
    bodies.lock().expect("lock").last().cloned().unwrap_or_default()
}

/// Issue #38: an OpenAI-compatible loopback model that answers `reply` and keeps every request.
async fn mock_model(reply: &'static str) -> (String, Bodies) {
    use axum::{extract::State, http::header, response::IntoResponse, routing::post, Router};
    let hits: Bodies = Arc::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(move |State(hits): State<Bodies>, body: String| async move {
                hits.lock().expect("lock").push(body);
                let chunk = json!({ "choices": [{ "delta": { "content": reply } }] });
                ([(header::CONTENT_TYPE, "text/event-stream")], format!("data: {chunk}\n\ndata: [DONE]\n\n"))
                    .into_response()
            }),
        )
        .with_state(Arc::clone(&hits));
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, hits)
}

/// `audio` stays on the device; `media` may use the cloud (and Spotify).
fn hybrid_policy() -> PrivacyPolicy {
    let mut policy = media_policy(DomainPolicy::CloudAllowed);
    policy.set_policy(DomainTag::Audio, DomainPolicy::LocalOnly);
    policy.set_policy(DomainTag::SmartHome, DomainPolicy::LocalOnly);
    policy
}

/// The router, and what its local and cloud models received.
async fn hybrid_router(store: &Arc<SqliteStore>, with_cloud: bool) -> (core_router::ModelRouter, Bodies, Bodies) {
    use core_router::{CloudProviderConfig, CloudProviderKind, LocalProviderConfig, ModelRouter, RouterConfig};
    let (local, local_bodies) = mock_model("local answer").await;
    let (cloud, cloud_bodies) = mock_model("cloud answer").await;
    let config = RouterConfig {
        local: LocalProviderConfig { base_url: local, ..LocalProviderConfig::default() },
        cloud: with_cloud.then(|| CloudProviderConfig::new(CloudProviderKind::OpenAiCompatible, &cloud, "cloud-model", "key")),
        ..RouterConfig::default()
    };
    let router = ModelRouter::new(config, hybrid_policy(), Arc::clone(store) as _, Arc::clone(store) as _).expect("router");
    (router, local_bodies, cloud_bodies)
}

async fn hybrid_thread(store: &SqliteStore) -> uuid::Uuid {
    use core_store::ThreadStore;
    let id = uuid::Uuid::new_v4();
    let now = Utc::now();
    store
        .create_thread(&core_types::ChatThread {
            id,
            title: "Quick".to_owned(),
            taint_domains: std::collections::BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("thread");
    id
}

/// A turn as `chat.rs` builds it: the classifier's domains, and the tools that fit the text with
/// the names of those that stay on this device (Issue #49).
fn chat_request(mcp: &McpHost, thread: uuid::Uuid, text: &str) -> core_router::RouteRequest {
    let domains = crate::chat::turn_domains(text, None, core_types::ActiveCapabilities::ALL);
    let mut req = core_router::RouteRequest::new(thread, text, domains, TrustTaint::TrustedUser);
    req.tools = crate::tools::offer(mcp, text, |_| true);
    req.on_device_tools = crate::tools::on_device_tools(mcp, &req.tools);
    req
}

async fn routed_turn(router: &core_router::ModelRouter, mcp: &McpHost, thread: uuid::Uuid, text: &str) -> core_router::RoutingDecision {
    let req = chat_request(mcp, thread, text);
    router
        .route_stream(req)
        .await
        .expect("route")
        .collect_and_persist()
        .await
        .expect("collect")
        .decision
}

async fn invoke_for(rig: &Rig, decision: &core_router::RoutingDecision, tool: &str, args: Value) -> core_mcp::McpResult<McpInvokeOutcome> {
    let policy = hybrid_policy();
    let gate = GateContext { policy: &policy, consent: None, is_unattended: false };
    rig.mcp.invoke(crate::chat::tainted_call(call(tool, args), decision), gate).await
}

/// Issue #38: one mixed turn ("summarize my voice memo and play jazz on spotify") keeps `audio`
/// in its decision, runs pinned local, and neither Spotify tool may run: 0 Spotify requests.
/// Fails if the turn's own `LocalOnly` domain is dropped from `decision.domains`.
#[tokio::test]
async fn a_mixed_audio_and_media_turn_can_reach_no_spotify_tool() {
    let rig = rig().await;
    let (router, _, cloud_hits) = hybrid_router(&rig.store, true).await;
    let thread = hybrid_thread(&rig.store).await;
    let text = "summarize my voice memo and play jazz on spotify";
    let domains = crate::chat::turn_domains(text, None, core_types::ActiveCapabilities::ALL);
    assert!(domains.contains(&DomainTag::Audio) && domains.contains(&DomainTag::Media), "{domains:?}");

    let decision = routed_turn(&router, &rig.mcp, thread, text).await;
    assert_eq!(decision.backend, core_router::SelectedBackend::Local);
    assert!(decision.domains.contains(&DomainTag::Audio));
    assert!(decision.locked_local);
    for (tool, args) in [(PLAY, json!({ "query": "jazz" })), (STATUS, json!({}))] {
        let outcome = invoke_for(&rig, &decision, tool, args).await;
        assert!(
            matches!(outcome, Err(core_mcp::McpError::CloudGate(core_types::CloudGateError::BlockedLocalOnly { .. }))),
            "{tool}: {:?}",
            outcome.map(|_| ())
        );
    }
    assert!(rig.web.seen().is_empty(), "{:?}", rig.web.seen());
    assert_eq!(count(&cloud_hits), 0);
}

/// Issue #49: only tools of a server on this device count as on-device; Spotify (remote), an
/// unknown server and a malformed name count as remote, so a turn offering them keeps the clean
/// room. Fails if a remote or unknown server is listed.
#[tokio::test]
async fn only_local_server_tools_are_on_device() {
    let rig = rig().await;
    assert!(crate::os_tools::register_personal_tools(&rig.mcp, Arc::clone(&rig.store)).await.expect("register"));
    let def = |name: &str| core_router::ToolDefinition {
        name: name.to_owned(),
        description: String::new(),
        parameters: json!({}),
    };
    let offered = [def("personal__create_task"), def("spotify__play"), def("nosuch__tool"), def("malformed")];
    let on_device = crate::tools::on_device_tools(&rig.mcp, &offered);
    assert_eq!(on_device, std::collections::BTreeSet::from(["personal__create_task".to_owned()]));

    let mut req = core_router::RouteRequest::new(uuid::Uuid::new_v4(), "x", [DomainTag::Public], TrustTaint::TrustedUser);
    req.tools = vec![def("personal__create_task")];
    req.on_device_tools = on_device.clone();
    assert!(!req.offers_remote_tool());
    req.tools.push(def("spotify__play"));
    assert!(req.offers_remote_tool());
    // The default (nothing listed) fails closed.
    req.on_device_tools.clear();
    req.tools = vec![def("personal__create_task")];
    assert!(req.offers_remote_tool());
}

/// Issue #38: a clean `media` turn right after a Hue (`smart_home`, `LocalOnly`) turn in the same
/// Quick Chat thread may use Spotify, whether the cloud or the local model answers it: the Hue turn
/// was left out of its prompt, so it is not part of the call's taint. Fails with the old
/// thread-wide taint.
#[tokio::test]
async fn a_clean_media_turn_after_a_hue_turn_may_use_spotify() {
    for with_cloud in [true, false] {
        let rig = rig().await;
        let (router, _, cloud_hits) = hybrid_router(&rig.store, with_cloud).await;
        let thread = hybrid_thread(&rig.store).await;

        let hue = routed_turn(&router, &rig.mcp, thread, "turn off the kitchen lights").await;
        assert!(hue.domains.contains(&DomainTag::SmartHome), "{:?}", hue.domains);
        assert!(hue.locked_local);

        // As in a chat, the turn offers the (remote) Spotify tools, so even the local model gets
        // the clean room (Issue #49).
        let media = routed_turn(&router, &rig.mcp, thread, "what's playing on spotify?").await;
        assert_eq!(media.domains, std::collections::BTreeSet::from([DomainTag::Media]), "{with_cloud}");
        assert!(!media.locked_local);
        assert_eq!(media.omitted_turns, 1);
        assert_eq!(count(&cloud_hits), usize::from(with_cloud));
        match invoke_for(&rig, &media, STATUS, json!({})).await.expect("status") {
            McpInvokeOutcome::Completed { output } => {
                assert!(output.as_local_ref().text().contains("Now playing"), "{with_cloud}");
            }
            McpInvokeOutcome::ApprovalRequired { .. } => panic!("status should run at once"),
        }
        assert!(!rig.web.seen().is_empty());
    }
}

/// Issue #38 (review S1): the tool follow-up round of a clean turn stays in the clean room. Turn 1
/// is a Hue turn (`smart_home`, `LocalOnly`, pinned). Turn 2 ("what's playing on spotify?") runs
/// clean, calls `spotify__status`, and its follow-up round (`tools::follow_up`: `ForceLocal`,
/// `continues_turn`) must neither see turn 1 nor pin turn 2, so turn 3 in the cloud carries turn 2
/// and not one byte of turn 1. Fails when the follow-up takes in the whole thread.
#[tokio::test]
async fn the_tool_follow_up_of_a_clean_turn_keeps_the_clean_room() {
    use core_store::ThreadStore;
    for with_cloud in [true, false] {
        let rig = rig().await;
        rig.web.on(
            "GET",
            "/v1/me/player",
            200,
            r#"{"is_playing": true, "item": {"type": "track", "uri": "spotify:track:6rqhFgbbKwnb9MLmUQDhG6",
                "name": "Blue in Green", "artists": [{"name": "Miles Davis"}]}}"#,
        );
        let (router, local, cloud) = hybrid_router(&rig.store, with_cloud).await;
        let thread = hybrid_thread(&rig.store).await;

        let hue = routed_turn(&router, &rig.mcp, thread, "turn off the kitchen lights").await;
        assert!(hue.pinned_local && hue.locked_local, "{with_cloud}");

        // Round 1: the model asks for a tool. As in `chat.rs`, a round that only asks for tools
        // stores nothing but the user message.
        let text = "what's playing on spotify?";
        let first = chat_request(&rig.mcp, thread, text);
        assert!(first.offers_remote_tool(), "{:?}", first.tools.iter().map(|t| &t.name).collect::<Vec<_>>());
        let round_one = router.route_stream(first.clone()).await.expect("route");
        let decision = round_one.decision.clone();
        drop(round_one);
        assert!(!decision.pinned_local && !decision.locked_local, "{with_cloud}");
        assert_eq!(decision.omitted_turns, 1, "{with_cloud}");

        let call = call(STATUS, json!({}));
        let output = match invoke_for(&rig, &decision, STATUS, json!({})).await.expect("status") {
            McpInvokeOutcome::Completed { output } => output,
            McpInvokeOutcome::ApprovalRequired { .. } => panic!("status should run at once"),
        };
        let next =
            crate::tools::follow_up(&rig.mcp, &first, decision.prompt_time, vec![(call, output)]);
        assert!(next.continues_turn && next.target == core_router::RouteTarget::ForceLocal);
        let local_before = count(&local);
        let round_two = router
            .route_stream(next)
            .await
            .expect("route")
            .collect_and_persist()
            .await
            .expect("collect")
            .decision;
        assert_eq!(round_two.backend, core_router::SelectedBackend::Local, "{with_cloud}");
        assert!(!round_two.pinned_local && !round_two.locked_local, "{with_cloud}: {round_two:?}");
        assert!(!round_two.domains.contains(&DomainTag::SmartHome), "{:?}", round_two.domains);
        assert_eq!(count(&local), local_before + 1);
        let seen = last_body(&local);
        assert!(seen.contains("Blue in Green"), "{seen}");
        assert!(!seen.contains("kitchen"), "{with_cloud}: {seen}");

        let stored = rig.store.list_messages(thread, None).await.expect("messages");
        let reply = stored.last().expect("reply");
        assert_eq!(reply.role, core_types::ChatRole::Assistant);
        assert!(!reply.pinned_local, "{with_cloud}");

        // Turn 3 offers a remote (Spotify) tool: in the cloud, or answered locally, it carries the
        // clean room, so turn 2 and not one byte of turn 1.
        let mut third = chat_request(&rig.mcp, thread, "Who painted the Mona Lisa?");
        third.tools = vec![crate::tools::offer(&rig.mcp, "play some jazz on spotify", |_| true)
            .into_iter()
            .find(|t| t.name == "spotify__play")
            .expect("spotify__play")];
        third.on_device_tools = crate::tools::on_device_tools(&rig.mcp, &third.tools);
        assert!(third.offers_remote_tool());
        let without_tool = third.clone();
        let third = router.route_stream(third).await.expect("route").collect_and_persist().await.expect("collect").decision;
        assert!(!third.pinned_local, "{with_cloud}");
        assert_eq!(third.omitted_turns, 1, "{with_cloud}");
        let sent = if with_cloud {
            assert_eq!(third.backend, core_router::SelectedBackend::Cloud);
            last_body(&cloud)
        } else {
            last_body(&local)
        };
        assert!(sent.contains("what's playing on spotify?"), "{with_cloud}: {sent}");
        assert!(!sent.contains("kitchen"), "{with_cloud}: {sent}");

        // Issue #49: the same question with no tool and no cloud leaves nothing to the cloud, so
        // the local model sees the whole thread, Hue turn included, and the turn is pinned.
        if !with_cloud {
            let mut fourth = without_tool;
            fourth.tools.clear();
            fourth.on_device_tools.clear();
            let fourth = router.route_stream(fourth).await.expect("route").collect_and_persist().await.expect("collect").decision;
            assert_eq!(fourth.backend, core_router::SelectedBackend::Local);
            assert!(fourth.pinned_local && fourth.locked_local, "{fourth:?}");
            assert_eq!(fourth.omitted_turns, 0);
            let sent = last_body(&local);
            assert!(sent.contains("what's playing on spotify?") && sent.contains("kitchen"), "{sent}");
        }
    }
}

/// Issue #59 (`ADR-036`): a message that opens with a playback command asks for Spotify even
/// without a `media` word; a public question, or "play" as anything but a command, does not.
#[test]
fn only_a_leading_playback_command_asks_for_playback() {
    for asks in [
        "play some jazz",
        "Play Miles Davis",
        "please play lofi beats",
        "can you play something relaxing?",
        "hey, shuffle my liked songs",
        "queue the new Radiohead album",
        "play",
    ] {
        assert!(asks_for_playback(asks), "{asks}");
    }
    for not in [
        "I'm trying to understand how heat pumps work in 2 sentences",
        "Compare Postgres vs SQLite",
        "play around with rust lifetimes",
        "can you play devil's advocate?",
        "how do kids play chess?",
        "what does display mean",
        "a queue in rust",
        "",
        "please",
    ] {
        assert!(!asks_for_playback(not), "{not}");
    }
}

/// Issue #116 (SF-3): `ControlAction::Pause` must only target the room speaker when that room
/// speaker is currently active; otherwise it passes `None` so Spotify pauses whatever device is
/// playing. `ControlAction::Resume` continues targeting the room speaker even when idle.
#[tokio::test]
async fn pause_targets_active_device_unless_room_speaker_is_active() {
    let rig = rig().await;
    // In `DEVICES`, `dev1` ("Office") is active and `dev2` ("Kitchen") is inactive.
    let (pause_text, pause_err) = with_turn_spotify_device(Some("Kitchen".to_owned()), async {
        run(&rig, CONTROL, json!({ "action": "pause" })).await
    })
    .await;
    assert!(!pause_err, "{pause_text}");
    assert_eq!(pause_text, "Paused.");
    let writes = rig.web.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(
        writes[0].path, "/v1/me/player/pause",
        "inactive room speaker must not be forced on pause: {:?}",
        writes[0].path
    );

    // Resume still targets the room speaker (`dev2`) even though it is not yet active.
    let (resume_text, resume_err) = with_turn_spotify_device(Some("Kitchen".to_owned()), async {
        run(&rig, CONTROL, json!({ "action": "resume" })).await
    })
    .await;
    assert!(!resume_err, "{resume_text}");
    assert_eq!(resume_text, "Resumed.");
    let writes = rig.web.writes();
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[1].path, "/v1/me/player/play?device_id=dev2");

    // When the room speaker IS active, Pause targets it explicitly.
    let (active_pause_text, active_pause_err) =
        with_turn_spotify_device(Some("Office".to_owned()), async {
            run(&rig, CONTROL, json!({ "action": "pause" })).await
        })
        .await;
    assert!(!active_pause_err, "{active_pause_text}");
    let writes = rig.web.writes();
    assert_eq!(writes.len(), 3);
    assert_eq!(writes[2].path, "/v1/me/player/pause?device_id=dev1");
}

#[tokio::test]
async fn speaker_pick_strips_conversational_filler_through_transfer_tool() {
    let candidates = vec![
        ("Centerpiece Office".to_owned(), "dev-office"),
        ("Kitchen Sonos".to_owned(), "dev-kitchen"),
    ];
    assert_eq!(
        pick(&candidates, "my office speaker", "Spotify device").ok().copied(),
        Some("dev-office")
    );
    assert_eq!(
        pick(&candidates, "office speaker", "Spotify device").ok().copied(),
        Some("dev-office")
    );
    assert_eq!(
        pick(&candidates, "the kitchen speaker", "Spotify device").ok().copied(),
        Some("dev-kitchen")
    );
    assert!(pick(&candidates, "my speaker", "Spotify device").is_err());

    // Exercise the real `spotify__control` transfer call site with `"my office speaker"`.
    let rig = rig().await;
    rig.web.on(
        "GET",
        "/v1/me/player/devices",
        200,
        r#"{"devices":[{"id":"dev1","name":"Centerpiece Office","type":"Speaker","is_active":false,"volume_percent":35}]}"#,
    );
    rig.web.on("PUT", "/v1/me/player", 204, "");
    let (text, is_err) = run(
        &rig,
        CONTROL,
        json!({ "action": "transfer", "device_name": "my office speaker" }),
    )
    .await;
    assert!(!is_err, "{text}");
    let writes = rig.web.writes();
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].path, "/v1/me/player");
}
