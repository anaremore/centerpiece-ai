//! Integration tests for Issue #9a: pull-connector `check-config` validation, live background
//! polling, `sync_cursors` persistence, fast `<5s` shutdown under a slow upstream, and log hygiene.

use std::{
    env, fs,
    io::{BufRead, BufReader, Read},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use axum::{
    http::{header, StatusCode as AxumStatusCode},
    response::IntoResponse,
    routing::get,
    Router,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use core_store::{RawCaptureFilter, RawCaptureStore, SqliteStore, StoreKey};
use core_types::{env_var_name, DAEMON_NAME};
use reqwest::StatusCode;
use serde_json::Value;
use tokio::net::TcpListener;

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";
const CAP_TOKEN: &str = "CAPABILITY_SECRET_TOKEN_XYZ_987654";
const BEARER_SECRET: &str = "CALDAV_BEARER_SECRET_ABC_123456";
const EVENT_SUBJECT: &str = "CONFIDENTIAL_BOARD_MEETING_SUBJECT_777";
const ETAG_SECRET: &str = "\"ETAG_SECRET_BLOB_555\"";
const PATIENCE: Duration = Duration::from_secs(20);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn binary() -> PathBuf {
    let test = env::current_exe().expect("test executable");
    let dir = test.parent().and_then(|deps| deps.parent());
    dir.expect("target directory")
        .join(format!("{DAEMON_NAME}{}", env::consts::EXE_SUFFIX))
}

#[test]
fn check_config_rejects_inline_secrets_and_duplicate_slugs_and_prints_counts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let write = |name: &str, content: &str| {
        let p = dir.path().join(name);
        fs::write(&p, content).expect("write");
        p
    };
    let quoted = |p: &PathBuf| format!("{:?}", p.display().to_string());

    let ics_url = write("ics.url", "https://cal.example.com/private.ics\n");
    let sf_url = write("sf.url", "https://u:p@bridge.simplefin.org/simplefin\n");
    let jmap_tok = write("jmap.tok", "jmap-secret-token\n");
    let imap_pw = write("imap.pw", "imap-secret-password\n");
    let wh_tok = write("wh.tok", "0123456789abcdef0123456789abcdef\n");
    let key = dir.path().join("master.key");

    // Valid config passes and prints counts for all connector types.
    let valid_cfg = write(
        "valid.toml",
        &format!(
            "[daemon]\n\
             master_key_file = {key}\n\
             [[daemon.caldav]]\n\
             slug = \"cal-main\"\n\
             ics_url_file = {ics_url}\n\
             [[daemon.simplefin]]\n\
             slug = \"sf-main\"\n\
             access_url_file = {sf_url}\n\
             [[daemon.jmap]]\n\
             slug = \"jmap-main\"\n\
             session_url = \"https://api.fastmail.com/jmap/session\"\n\
             token_file = {jmap_tok}\n\
             [[daemon.imap]]\n\
             slug = \"imap-main\"\n\
             host = \"127.0.0.1\"\n\
             port = 1143\n\
             username = \"alice@example.com\"\n\
             password_file = {imap_pw}\n\
             allow_insecure_loopback = true\n",
            key = quoted(&key),
            ics_url = quoted(&ics_url),
            sf_url = quoted(&sf_url),
            jmap_tok = quoted(&jmap_tok),
            imap_pw = quoted(&imap_pw),
        ),
    );
    let out = Command::new(binary())
        .args(["check-config", "--config"])
        .arg(&valid_cfg)
        .output()
        .expect("run check-config");
    assert!(
        out.status.success(),
        "expected success, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("caldav      1"), "{stdout}");
    assert!(stdout.contains("simplefin   1"), "{stdout}");
    assert!(stdout.contains("jmap        1"), "{stdout}");
    assert!(stdout.contains("imap        1"), "{stdout}");

    // Inline secret field rejected.
    let inline_cfg = write(
        "inline.toml",
        "[[daemon.caldav]]\nslug = \"bad\"\nics_url = \"https://cal.example.com/inline.ics\"\n",
    );
    let out = Command::new(binary())
        .args(["check-config", "--config"])
        .arg(&inline_cfg)
        .output()
        .expect("run check-config");
    assert!(!out.status.success(), "inline ics_url must be rejected");

    // Duplicate slug across connector types rejected.
    let dup_cfg = write(
        "dup.toml",
        &format!(
            "[[daemon.webhooks]]\n\
             slug = \"shared-slug\"\n\
             preset = \"generic_note\"\n\
             token_file = {wh_tok}\n\
             [[daemon.caldav]]\n\
             slug = \"shared-slug\"\n\
             ics_url_file = {ics_url}\n",
            wh_tok = quoted(&wh_tok),
            ics_url = quoted(&ics_url),
        ),
    );
    let out = Command::new(binary())
        .args(["check-config", "--config"])
        .arg(&dup_cfg)
        .output()
        .expect("run check-config");
    assert!(
        !out.status.success(),
        "duplicate slug across webhook and caldav must be rejected"
    );
}

#[tokio::test]
async fn live_pull_connector_polls_persists_cursor_and_shuts_down_under_5s_without_leaks() {
    // 1. Fast loopback CalDAV mock server returning a valid VEVENT + ETag.
    let ics_body = format!(
        "BEGIN:VCALENDAR\r\n\
         VERSION:2.0\r\n\
         PRODID:-//Test//Test//EN\r\n\
         BEGIN:VEVENT\r\n\
         UID:evt-9a-1\r\n\
         DTSTART:20261205T150000Z\r\n\
         DTEND:20261205T160000Z\r\n\
         SUMMARY:{EVENT_SUBJECT}\r\n\
         END:VEVENT\r\n\
         END:VCALENDAR\r\n"
    );
    let fast_app = Router::new().route(
        &format!("/cal/{CAP_TOKEN}.ics"),
        get(move |headers: axum::http::HeaderMap| {
            let body = ics_body.clone();
            async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok());
                if auth != Some(&format!("Bearer {BEARER_SECRET}")) {
                    return (AxumStatusCode::UNAUTHORIZED, [(header::ETAG, "")], String::new())
                        .into_response();
                }
                (
                    AxumStatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "text/calendar; charset=utf-8"),
                        (header::ETAG, ETAG_SECRET),
                    ],
                    body,
                )
                    .into_response()
            }
        }),
    );
    let fast_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fast");
    let fast_addr = fast_listener.local_addr().expect("fast addr");
    tokio::spawn(async move {
        let _ = axum::serve(fast_listener, fast_app).await;
    });

    // 2. Slow/hanging loopback mock server to prove tokio::select! cancels in-flight polls cleanly.
    let slow_app = Router::new().route(
        "/hang.ics",
        get(|| async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            (AxumStatusCode::OK, "")
        }),
    );
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind slow");
    let slow_addr = slow_listener.local_addr().expect("slow addr");
    tokio::spawn(async move {
        let _ = axum::serve(slow_listener, slow_app).await;
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let path = |name: &str| dir.path().join(name);
    let quoted = |p: PathBuf| format!("{:?}", p.display().to_string());

    let fast_url_file = path("fast.url");
    fs::write(
        &fast_url_file,
        format!("http://{fast_addr}/cal/{CAP_TOKEN}.ics\n"),
    )
    .expect("fast url");
    let fast_bearer_file = path("fast.bearer");
    fs::write(&fast_bearer_file, format!("{BEARER_SECRET}\n")).expect("fast bearer");
    let slow_url_file = path("slow.url");
    fs::write(&slow_url_file, format!("http://{slow_addr}/hang.ics\n")).expect("slow url");

    let key_file = path("config").join("master.key");
    let data_dir = path("data");
    let cfg = format!(
        "[daemon]\n\
         master_key_file = {key}\n\
         tick_secs = 60\n\
         [[daemon.caldav]]\n\
         slug = \"cal-fast\"\n\
         ics_url_file = {fast_url}\n\
         bearer_token_file = {fast_bearer}\n\
         poll_secs = 60\n\
         [[daemon.caldav]]\n\
         slug = \"cal-slow\"\n\
         ics_url_file = {slow_url}\n\
         poll_secs = 60\n",
        key = quoted(key_file.clone()),
        fast_url = quoted(fast_url_file),
        fast_bearer = quoted(fast_bearer_file),
        slow_url = quoted(slow_url_file),
    );
    fs::write(path("config.toml"), cfg).expect("config");

    let mut daemon = Command::new(binary())
        .args(["serve", "--stop-on-stdin-close", "--bind", "127.0.0.1:0"])
        .arg("--config")
        .arg(path("config.toml"))
        .arg("--data-dir")
        .arg(&data_dir)
        .env(env_var_name("BOOTSTRAP_TOKEN"), TOKEN)
        .env_remove(env_var_name("CLOUD_API_KEY"))
        .env(env_var_name("LOG"), "debug")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map(Running)
        .expect("start daemon");

    let mut stderr = daemon.0.stderr.take().expect("stderr");
    let log_reader = std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = stderr.read_to_string(&mut buf);
        buf
    });
    let mut stdout = BufReader::new(daemon.0.stdout.take().expect("stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("greeting");
    let url = line
        .split_whitespace()
        .find(|w| w.starts_with("http://"))
        .unwrap_or_else(|| panic!("no address in {line:?}"))
        .to_owned();

    let http = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");

    // Wait for `cal-fast` to persist its sync cursor and appear on GET /api/v1/connectors/status.
    let deadline = Instant::now() + PATIENCE;
    let status_json: Value = loop {
        let resp = http
            .get(format!("{url}/api/v1/connectors/status"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .expect("status request");
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().await.expect("body");
        assert!(
            !text.contains(ETAG_SECRET),
            "connectors/status leaked cursor blob: {text}"
        );
        let parsed: Value = serde_json::from_str(&text).expect("json");
        if parsed["connectors"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|c| c["source_slug"] == "cal-fast"))
        {
            break parsed;
        }
        assert!(
            Instant::now() < deadline,
            "cal-fast never appeared in connectors/status: {text}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(status_json["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c.get("cursor").is_none()));

    // Issue #24: `config.toml` pollers run under the connector supervisor, so their live sync
    // health is listed and they can be synced now (at most once per cooldown).
    let fast = status_json["configured"]
        .as_array()
        .expect("configured")
        .iter()
        .find(|c| c["slug"] == "cal-fast")
        .cloned()
        .expect("cal-fast listed");
    assert_eq!(fast["origin"], "config");
    assert!(fast["last_synced_at"].is_string(), "{fast}");
    assert!(fast["syncing"].is_boolean(), "{fast}");
    for expected in [StatusCode::ACCEPTED, StatusCode::TOO_MANY_REQUESTS] {
        let resp = http
            .post(format!("{url}/api/v1/connectors/cal-fast/sync"))
            .bearer_auth(TOKEN)
            .send()
            .await
            .expect("sync request");
        assert_eq!(resp.status(), expected);
    }

    // Trigger shutdown while `cal-slow` is hanging on its 60s request, and assert exit in <5s.
    let shutdown_start = Instant::now();
    drop(daemon.0.stdin.take());
    let exit = tokio::task::spawn_blocking(move || daemon.0.wait())
        .await
        .expect("join wait")
        .expect("wait");
    let shutdown_elapsed = shutdown_start.elapsed();
    assert!(exit.success(), "daemon did not exit cleanly: {exit:?}");
    assert!(
        shutdown_elapsed < Duration::from_secs(3),
        "shutdown took {:?} (must be <3s even with hanging poller)",
        shutdown_elapsed
    );

    // Verify log hygiene: stderr must NEVER contain secrets, capability tokens, or event subjects.
    let logs = log_reader.join().expect("stderr thread");
    assert!(!logs.contains(CAP_TOKEN), "leaked capability URL token in logs:\n{logs}");
    assert!(!logs.contains(BEARER_SECRET), "leaked bearer token in logs:\n{logs}");
    assert!(!logs.contains(EVENT_SUBJECT), "leaked calendar subject in logs:\n{logs}");
    assert!(!logs.contains(ETAG_SECRET), "leaked ETag in logs:\n{logs}");
    assert!(logs.contains("cal-fast"), "expected safe source slug in logs:\n{logs}");

    // Verify the calendar event was actually ingested into the encrypted SQLite store.
    let key_text = fs::read_to_string(&key_file).expect("read master key");
    let key_bytes = Base64UrlUnpadded::decode_vec(key_text.trim()).expect("decode key");
    let store_key = StoreKey::from_bytes(key_bytes.try_into().expect("32 bytes"));
    let db_path = data_dir.join(format!("{}.db", core_types::SLUG));
    let store = SqliteStore::open(db_path, store_key).expect("open store");
    let captures = store
        .list_raw_captures(&RawCaptureFilter::default())
        .await
        .expect("list captures");
    assert!(
        captures.iter().any(|c| c.content.contains(EVENT_SUBJECT)),
        "expected ingested calendar event in raw_captures, found: {}",
        captures.len()
    );
}
