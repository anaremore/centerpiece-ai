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
