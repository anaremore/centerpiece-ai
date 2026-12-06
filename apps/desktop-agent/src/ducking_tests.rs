//! Ducking tests against a scripted loopback HTTP daemon, through the real [`DaemonHandle`]
//! transport (bearer token, JSON bodies, 400 ms timeout).

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use zeroize::Zeroizing;

use super::*;
use crate::daemon::{DaemonHandle, DaemonSettings};

const TOKEN: &str = "test-token-0123456789abcdef0123456789abcdef";

/// One request the mock daemon received.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    method: String,
    path: String,
    body: serde_json::Value,
}

/// Scripted Spotify state behind the mock daemon. `pause` / `play` flip `is_playing` like the
/// real routes would.
#[derive(Debug)]
struct Script {
    player_status: u16,
    connected: bool,
    is_playing: bool,
    device_id: Option<&'static str>,
    track_uri: Option<&'static str>,
    /// Delay before answering every request.
    delay: Duration,
    seen: Vec<Seen>,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            player_status: 200,
            connected: true,
            is_playing: true,
            device_id: Some("dev-kitchen"),
            track_uri: Some("spotify:track:abc"),
            delay: Duration::ZERO,
            seen: Vec::new(),
        }
    }
}

struct MockDaemon {
    addr: SocketAddr,
    script: Arc<Mutex<Script>>,
}

impl MockDaemon {
    fn start(script: Script) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let script = Arc::new(Mutex::new(script));
        let shared = Arc::clone(&script);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let shared = Arc::clone(&shared);
                thread::spawn(move || serve(stream, &shared));
            }
        });
        Self { addr, script }
    }

    fn handle(&self) -> Arc<DaemonHandle> {
        let settings = DaemonSettings {
            bind: self.addr,
            data_dir: PathBuf::from("unused"),
            token_file: PathBuf::from("unused.token"),
            env_token: Some(Zeroizing::new(TOKEN.to_owned())),
            daemon_bin_override: None,
        };
        Arc::new(DaemonHandle::new(settings).expect("client"))
    }

    fn ducker(&self) -> MusicDucker<DaemonHandle> {
        MusicDucker::new(self.handle())
    }

    fn set(&self, f: impl FnOnce(&mut Script)) {
        f(&mut self.script.lock().expect("script"));
    }

    fn seen(&self) -> Vec<(String, String)> {
        self.script
            .lock()
            .expect("script")
            .seen
            .iter()
            .map(|s| (s.method.clone(), s.path.clone()))
            .collect()
    }

    fn bodies(&self, path: &str) -> Vec<serde_json::Value> {
        self.script
            .lock()
            .expect("script")
            .seen
            .iter()
            .filter(|s| s.path == path)
            .map(|s| s.body.clone())
            .collect()
    }

    fn count(&self, path: &str) -> usize {
        self.seen().iter().filter(|(_, p)| p == path).count()
    }
}

fn serve(stream: TcpStream, script: &Mutex<Script>) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let mut content_length = 0usize;
    let mut authorized = false;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
        if line == format!("authorization: Bearer {TOKEN}")
            || line == format!("Authorization: Bearer {TOKEN}")
        {
            authorized = true;
        }
    }
    let mut body = vec![0u8; content_length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    let body = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);

    let (delay, status, payload) = {
        let mut s = script.lock().expect("script");
        s.seen.push(Seen {
            method: method.clone(),
            path: path.clone(),
            body,
        });
        let (status, payload) = if !authorized {
            (
                401,
                serde_json::json!({ "error": { "code": "unauthorized" } }),
            )
        } else {
            match (method.as_str(), path.as_str()) {
                ("GET", PLAYER_PATH) if s.player_status == 200 => (
                    200,
                    serde_json::json!({
                        "connected": s.connected,
                        "is_playing": s.is_playing,
                        "device_id": s.device_id,
                        "track_uri": s.track_uri,
                        "volume_percent": 40,
                    }),
                ),
                ("GET", PLAYER_PATH) => (s.player_status, serde_json::json!({})),
                ("POST", PAUSE_PATH) if s.player_status == 200 => {
                    s.is_playing = false;
                    (204, serde_json::Value::Null)
                }
                ("POST", PLAY_PATH) if s.player_status == 200 => {
                    s.is_playing = true;
                    (204, serde_json::Value::Null)
                }
                _ => (404, serde_json::json!({ "error": { "code": "not_found" } })),
            }
        };
        (s.delay, status, payload)
    };
    thread::sleep(delay);
    let body = if payload.is_null() {
        String::new()
    } else {
        payload.to_string()
    };
    let response = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = stream;
    let _ = stream.write_all(response.as_bytes());
}

async fn duck_now(ducker: &MusicDucker<DaemonHandle>) -> bool {
    let turn = ducker.begin_turn();
    ducker.duck(turn).await
}

#[tokio::test]
async fn ducks_playing_music_and_records_the_session() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();

    assert!(duck_now(&ducker).await);

    let session = ducker.session().expect("ducked");
    assert_eq!(session.device_id.as_deref(), Some("dev-kitchen"));
    assert_eq!(session.track_uri.as_deref(), Some("spotify:track:abc"));
    assert_eq!(
        mock.seen(),
        vec![
            ("GET".to_owned(), PLAYER_PATH.to_owned()),
            ("POST".to_owned(), PAUSE_PATH.to_owned()),
        ]
    );
    assert_eq!(
        mock.bodies(PAUSE_PATH),
        vec![serde_json::json!({ "device_id": "dev-kitchen" })]
    );
}

#[tokio::test]
async fn no_op_when_disconnected_paused_or_route_missing() {
    for script in [
        Script {
            connected: false,
            ..Script::default()
        },
        Script {
            is_playing: false,
            ..Script::default()
        },
        Script {
            player_status: 404,
            ..Script::default()
        },
        Script {
            player_status: 500,
            ..Script::default()
        },
    ] {
        let label = format!("{script:?}");
        let mock = MockDaemon::start(script);
        let ducker = mock.ducker();
        assert!(!duck_now(&ducker).await, "{label}");
        assert!(ducker.session().is_none(), "{label}");
        assert_eq!(mock.count(PAUSE_PATH), 0, "{label}");
        assert_eq!(
            ducker.restore(TurnEnd::Cancelled).await,
            RestoreOutcome::NothingDucked
        );
        assert_eq!(mock.count(PLAY_PATH), 0, "{label}");
    }
}

#[tokio::test]
async fn unreachable_daemon_is_a_quiet_no_op() {
    // Bind then drop: nothing listens on this port.
    let addr = TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr");
    let settings = DaemonSettings {
        bind: addr,
        data_dir: PathBuf::from("unused"),
        token_file: PathBuf::from("unused.token"),
        env_token: Some(Zeroizing::new(TOKEN.to_owned())),
        daemon_bin_override: None,
    };
    let ducker = MusicDucker::new(Arc::new(DaemonHandle::new(settings).expect("client")));
    assert!(!duck_now(&ducker).await);
    assert!(ducker.session().is_none());
}

#[tokio::test]
async fn slow_daemon_times_out_within_budget_and_fails_open() {
    let mock = MockDaemon::start(Script {
        delay: Duration::from_secs(3),
        ..Script::default()
    });
    let ducker = mock.ducker();

    let started = Instant::now();
    assert!(!duck_now(&ducker).await);
    let elapsed = started.elapsed();

    assert!(
        elapsed < DUCK_REQUEST_TIMEOUT + Duration::from_millis(300),
        "took {elapsed:?}"
    );
    assert!(ducker.session().is_none());
    assert_eq!(
        mock.count(PAUSE_PATH),
        0,
        "never pauses after a timed-out read"
    );
}

#[tokio::test]
async fn cancel_restores_playback_on_the_ducked_device() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    assert!(duck_now(&ducker).await);

    ducker.cancel_turn();
    assert_eq!(
        ducker.restore(TurnEnd::Cancelled).await,
        RestoreOutcome::Resumed
    );

    assert!(ducker.session().is_none());
    assert_eq!(
        mock.bodies(PLAY_PATH),
        vec![serde_json::json!({ "device_id": "dev-kitchen" })]
    );
    assert!(mock.script.lock().expect("script").is_playing);
}

#[tokio::test]
async fn cancel_before_the_duck_lands_never_pauses() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    let turn = ducker.begin_turn();
    ducker.cancel_turn();

    assert!(!ducker.duck(turn).await, "a superseded turn does not duck");
    assert_eq!(mock.count(PAUSE_PATH), 0);
    assert_eq!(mock.count(PLAYER_PATH), 0);
}

#[tokio::test]
async fn cancel_racing_an_in_flight_duck_still_restores() {
    let mock = MockDaemon::start(Script {
        delay: Duration::from_millis(120),
        ..Script::default()
    });
    let ducker = Arc::new(mock.ducker());
    let turn = ducker.begin_turn();
    let ducking = {
        let ducker = Arc::clone(&ducker);
        tokio::spawn(async move { ducker.duck(turn).await })
    };
    // Let the duck read the player and send its pause.
    tokio::time::sleep(Duration::from_millis(180)).await;
    ducker.cancel_turn();
    let outcome = ducker.restore(TurnEnd::Cancelled).await;
    let ducked = ducking.await.expect("join");

    assert!(ducked);
    assert_eq!(outcome, RestoreOutcome::Resumed);
    assert!(
        mock.script.lock().expect("script").is_playing,
        "music is never left paused"
    );
}

#[tokio::test]
async fn completed_turn_resumes_only_after_tts_drains() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    assert!(duck_now(&ducker).await);
    let turn = ducker.current_turn();

    let drained = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&drained);
    let outcome = ducker
        .finish_turn(turn, false, async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            *flag.lock().expect("flag") = true;
        })
        .await;

    assert_eq!(outcome, Some(RestoreOutcome::Resumed));
    assert!(*drained.lock().expect("flag"));
    assert_eq!(mock.count(PLAY_PATH), 1);
}

#[tokio::test]
async fn altered_media_turn_never_overwrites() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    assert!(duck_now(&ducker).await);
    let turn = ducker.current_turn();

    let outcome = ducker.finish_turn(turn, true, async {}).await;

    assert_eq!(outcome, Some(RestoreOutcome::AlteredMedia));
    assert!(ducker.session().is_none());
    assert_eq!(mock.count(PLAY_PATH), 0);
}

#[tokio::test]
async fn altered_media_from_any_completion_signal_wins() {
    let mock = MockDaemon::start(Script::default());
    let ducker = Arc::new(mock.ducker());
    assert!(duck_now(&ducker).await);
    let turn = ducker.current_turn();

    // The chat stream ends first and saw nothing about music; the WebView then reports that the
    // turn did change it, while spoken replies are still draining.
    let (release, drained) = tokio::sync::oneshot::channel::<()>();
    let native = {
        let ducker = Arc::clone(&ducker);
        tokio::spawn(async move {
            ducker
                .finish_turn(turn, false, async move {
                    let _ = drained.await;
                })
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    let from_webview = Arc::clone(&ducker);
    let webview = tokio::spawn(async move {
        from_webview
            .finish_turn(turn, true, async {
                tokio::time::sleep(Duration::from_secs(5)).await;
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let _ = release.send(());

    assert_eq!(
        native.await.expect("join"),
        Some(RestoreOutcome::AlteredMedia)
    );
    webview.abort();
    assert_eq!(mock.count(PLAY_PATH), 0);
}

#[tokio::test]
async fn already_playing_or_new_track_is_left_alone() {
    // The user (or another app) started music during the turn.
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    assert!(duck_now(&ducker).await);
    mock.set(|s| s.is_playing = true);
    let turn = ducker.current_turn();
    assert_eq!(
        ducker.finish_turn(turn, false, async {}).await,
        Some(RestoreOutcome::LeftAlone)
    );
    assert_eq!(mock.count(PLAY_PATH), 0);

    // Paused, but on a different track than the one ducked.
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    assert!(duck_now(&ducker).await);
    mock.set(|s| s.track_uri = Some("spotify:track:other"));
    let turn = ducker.current_turn();
    assert_eq!(
        ducker.finish_turn(turn, false, async {}).await,
        Some(RestoreOutcome::LeftAlone)
    );
    assert_eq!(mock.count(PLAY_PATH), 0);
    assert!(ducker.session().is_none());
}

#[tokio::test]
async fn session_older_than_ttl_is_cleared_without_resuming() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    assert!(duck_now(&ducker).await);
    ducker.age_session(DUCK_TTL + Duration::from_secs(1));

    assert_eq!(
        ducker.restore(TurnEnd::Cancelled).await,
        RestoreOutcome::Expired
    );
    assert!(ducker.session().is_none());
    assert_eq!(mock.count(PLAY_PATH), 0);
}

#[tokio::test]
async fn expired_session_is_dropped_on_the_next_press() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    assert!(duck_now(&ducker).await);
    ducker.age_session(DUCK_TTL + Duration::from_secs(1));
    ducker.begin_turn();
    assert!(ducker.session().is_none());
    assert_eq!(mock.count(PLAY_PATH), 0);
}

#[tokio::test]
async fn new_press_during_the_reply_defers_the_resume() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    assert!(duck_now(&ducker).await);
    let first = ducker.current_turn();

    // The user presses again while the reply is still speaking.
    let second = ducker.begin_turn();
    assert!(
        !ducker.duck(second).await,
        "already ducked: no second pause"
    );
    assert_eq!(ducker.finish_turn(first, false, async {}).await, None);
    assert_eq!(mock.count(PLAY_PATH), 0);
    assert_eq!(mock.count(PAUSE_PATH), 1);

    // The second turn finishing resumes once.
    assert_eq!(
        ducker.finish_turn(second, false, async {}).await,
        Some(RestoreOutcome::Resumed)
    );
    assert_eq!(mock.count(PLAY_PATH), 1);
}

#[tokio::test]
async fn finish_without_a_duck_does_nothing() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    let turn = ducker.current_turn();
    assert_eq!(ducker.finish_turn(turn, false, async {}).await, None);
    assert!(mock.seen().is_empty());
}

#[tokio::test]
async fn resume_after_spotify_stopped_answering_is_left_alone() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    assert!(duck_now(&ducker).await);
    mock.set(|s| s.player_status = 404);
    assert_eq!(
        ducker.restore(TurnEnd::Cancelled).await,
        RestoreOutcome::LeftAlone
    );
    assert_eq!(mock.count(PLAY_PATH), 0);
}

#[test]
fn media_events_are_detected_and_model_text_is_ignored() {
    let card = serde_json::json!({
        "type": "cards",
        "data": { "schema": "card.v1", "cards": [ { "domain": "media", "card": { "kind": "media" } } ] }
    });
    let approval = serde_json::json!({
        "type": "approval_required",
        "data": { "approval_id": "a", "server_name": "spotify", "tool_name": "spotify__library" }
    });
    let weather = serde_json::json!({
        "type": "cards",
        "data": { "schema": "card.v1", "cards": [ { "domain": "calendar", "card": { "kind": "calendar" } } ] }
    });
    let delta =
        serde_json::json!({ "type": "delta", "data": { "text": "spotify__play kind media" } });
    let done = serde_json::json!({ "type": "done", "data": { "message_id": "m" } });

    assert!(event_touches_media(&card));
    assert!(event_touches_media(&approval));
    assert!(!event_touches_media(&weather));
    assert!(!event_touches_media(&delta));
    assert!(!event_touches_media(&done));
}

#[test]
fn deeply_nested_events_are_bounded() {
    let mut value = serde_json::json!("spotify__play");
    for _ in 0..64 {
        value = serde_json::json!([value]);
    }
    let event = serde_json::json!({ "type": "cards", "data": value });
    assert!(!event_touches_media(&event));
}

#[tokio::test]
async fn quiet_wait_returns_only_after_a_continuous_quiet_window() {
    let started = Instant::now();
    // Busy for the first 200 ms (a sentence still playing), then idle.
    wait_until_quiet(
        || started.elapsed() < Duration::from_millis(200),
        Duration::from_millis(150),
        Duration::from_secs(5),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(350), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

#[tokio::test]
async fn quiet_wait_gives_up_at_the_cap() {
    let started = Instant::now();
    wait_until_quiet(
        || true,
        Duration::from_millis(50),
        Duration::from_millis(200),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(200), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

#[tokio::test]
async fn stale_cancel_does_not_unpause_a_new_ptt_turn() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    let t1 = ducker.begin_turn();
    assert!(ducker.duck(t1).await);

    // Path A: cancel races ahead of a quick re-press before restore_turn runs.
    let cancelled = ducker.cancel_turn();
    let t2 = ducker.begin_turn();
    assert_eq!(
        ducker.restore_turn(cancelled, TurnEnd::Cancelled).await,
        RestoreOutcome::NothingDucked
    );
    assert_eq!(mock.count(PLAY_PATH), 0);
    assert!(ducker.session().is_some(), "new turn keeps the ducked session");

    // Path B: slow empty/failed ptt_stop from t1 cannot cancel t2.
    assert_eq!(ducker.cancel_turn_if(t1), None);
    assert_eq!(ducker.current_turn(), t2);

    // Cancelling the current turn t2 still resumes normally.
    let c2 = ducker.cancel_turn_if(t2).expect("current turn cancels");
    assert_eq!(
        ducker.restore_turn(c2, TurnEnd::Cancelled).await,
        RestoreOutcome::Resumed
    );
    assert_eq!(mock.count(PLAY_PATH), 1);
}

#[tokio::test]
async fn dropped_track_context_is_left_alone_on_restore() {
    let mock = MockDaemon::start(Script::default());
    let ducker = mock.ducker();
    let t1 = ducker.begin_turn();
    assert!(ducker.duck(t1).await);

    // Spotify drops the active track context while paused.
    mock.script.lock().expect("script").track_uri = None;
    assert_eq!(
        ducker.restore(TurnEnd::Cancelled).await,
        RestoreOutcome::LeftAlone
    );
    assert_eq!(mock.count(PLAY_PATH), 0);
}
