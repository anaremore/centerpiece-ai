//! Starts the real binary with a relay of its own.

use std::{
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

use core_e2ee::QrInvite;
use core_types::env_var_name;

use super::binary;

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn local_relay_makes_the_daemon_reachable_for_pairing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join("config.toml");
    let key = dir.path().join("config").join("master.key");
    let text = format!(
        "[daemon]\nmaster_key_file = {:?}\n",
        key.display().to_string()
    );
    std::fs::write(&config, text).expect("config");
    let mut daemon = Command::new(binary())
        .args(["serve", "--local-relay", "--bind", "127.0.0.1:0"])
        .arg("--config")
        .arg(&config)
        .arg("--data-dir")
        .arg(dir.path().join("data"))
        .env(env_var_name("BOOTSTRAP_TOKEN"), TOKEN)
        .stdout(Stdio::piped())
        .spawn()
        .map(Running)
        .expect("start the daemon");
    let mut line = String::new();
    BufReader::new(daemon.0.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("greeting");
    let url = line.split_whitespace().find(|w| w.starts_with("http://"));
    let url = url.unwrap_or_else(|| panic!("no address in {line:?}"));

    let offer = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
        .post(format!("{url}/api/v1/devices/pair/qr"))
        .bearer_auth(TOKEN)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .expect("response");
    assert!(offer.status().is_success(), "{}", offer.status());
    let offer = offer.text().await.expect("body");
    let offer: serde_json::Value = serde_json::from_str(&offer).expect("JSON");
    let now = std::time::UNIX_EPOCH.elapsed().expect("time").as_secs();
    let invite = QrInvite::parse(offer["url"].as_str().expect("url"), now).expect("invite");

    // The relay lets a device in only where a daemon is waiting.
    let room = format!("{}/v1/room/{}/client", invite.relay_url(), invite.room());
    tokio_tungstenite::connect_async(room)
        .await
        .expect("the daemon waits in the offer's room");
}

/// Writes a config file with a master key path inside `dir` and `extra` appended to `[daemon]`.
fn write_config(dir: &std::path::Path, extra: &str) -> PathBuf {
    let config = dir.join("config.toml");
    let key = dir.join("config").join("master.key");
    let text = format!(
        "[daemon]\nmaster_key_file = {:?}\n{extra}",
        key.display().to_string()
    );
    std::fs::write(&config, text).expect("config");
    config
}

fn check_config(config: &std::path::Path) -> std::process::Output {
    Command::new(binary())
        .arg("check-config")
        .arg("--config")
        .arg(config)
        .output()
        .expect("run check-config")
}

#[test]
fn check_config_reports_and_validates_local_speech_to_text() {
    let dir = tempfile::tempdir().expect("tempdir");

    let off = check_config(&write_config(dir.path(), ""));
    assert!(off.status.success(), "{off:?}");
    let stdout = String::from_utf8_lossy(&off.stdout);
    assert!(stdout.contains("audio STT   off"), "{stdout}");

    let on = write_config(
        dir.path(),
        "[daemon.audio]\nstt_base_url = \"http://127.0.0.1:8080\"\nmodel = \"large-v3-turbo\"\n",
    );
    let on = check_config(&on);
    assert!(on.status.success(), "{on:?}");
    let stdout = String::from_utf8_lossy(&on.stdout);
    assert!(
        stdout.contains("audio STT   configured (http://127.0.0.1:8080, model large-v3-turbo)"),
        "{stdout}"
    );

    for bad in [
        "stt_base_url = \"http://192.168.1.20:8080\"",
        "stt_base_url = \"https://stt.example\"",
        "stt_base_url = \"http://127.0.0.1:8080\"\nvad_rms_threshold = 0.0",
        "stt_base_url = \"http://127.0.0.1:8080\"\nunknown = 1",
    ] {
        let config = write_config(dir.path(), &format!("[daemon.audio]\n{bad}\n"));
        let output = check_config(&config);
        assert!(!output.status.success(), "{bad}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Unknown keys are reported by serde as "in `audio`", the rest as "in [daemon.audio]".
        assert!(stderr.contains("audio"), "{bad}: {stderr}");
    }
}

/// Writes `top` (top-level keys) and `daemon` (keys of `[daemon]` and its sub-tables).
fn write_full_config(dir: &std::path::Path, top: &str, daemon: &str) -> PathBuf {
    let config = dir.join("config.toml");
    let key = dir.join("config").join("master.key");
    let text = format!(
        "{top}\n[daemon]\nmaster_key_file = {:?}\n{daemon}",
        key.display().to_string()
    );
    std::fs::write(&config, text).expect("config");
    config
}

#[tokio::test(flavor = "multi_thread")]
async fn check_config_lists_cli_profiles_and_checks_installed_local_models() {
    use axum::{routing::get, Json, Router};

    let app = Router::new().route(
        "/api/tags",
        get(|| async {
            Json(serde_json::json!({"models": [
                {"name": "qwen3:8b"},
                {"name": "gpt-oss:120b-cloud"},
                {"name": "llama3.2:3b"},
            ]}))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let ollama = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await });
    let app = Router::new().route(
        "/api/tags",
        get(|| async { Json(serde_json::json!({"models": [{"name": "llama3.2:3b"}]})) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let without_default = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await });
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        format!("http://{}", listener.local_addr().expect("addr"))
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let work = dir.path().join("claude-work");
    let profiles = format!(
        "[[daemon.cloud_cli_profiles]]\nprovider = \"claude\"\nlabel = \"personal\"\n\
         [[daemon.cloud_cli_profiles]]\nprovider = \"claude\"\nlabel = \"work\"\nconfig_dir = {:?}\n",
        work.display().to_string()
    );
    let run = |top: String, daemon: &str| {
        let config = write_full_config(dir.path(), &top, daemon);
        let output = check_config(&config);
        assert!(output.status.success(), "{output:?}");
        String::from_utf8_lossy(&output.stdout).into_owned()
    };

    // Named in the file but not installed: a warning that lists what is, cloud tags left out.
    let stdout = run(
        format!("local_llm_base_url = {ollama:?}\nlocal_llm_model = \"qwen2.5:14b\""),
        &profiles,
    );
    assert!(
        stdout.contains(
            "warning: local model qwen2.5:14b is not installed on the local server. \
             Installed: qwen3:8b, llama3.2:3b"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "cloud model 2 subscription CLI profile(s) in failover order: \
             personal (claude-cli-default, claude_cli), work (claude-cli-default, claude_cli)"
        ),
        "{stdout}"
    );

    // The default is not installed and the file names none: an installed one will be used.
    let stdout = run(format!("local_llm_base_url = {without_default:?}"), "");
    assert!(
        stdout.contains("not installed; llama3.2:3b will be used at start"),
        "{stdout}"
    );

    let stdout = run(
        format!("local_llm_base_url = {ollama:?}\nlocal_llm_model = \"llama3.2:3b\""),
        "",
    );
    assert!(stdout.contains("installed on the local server"), "{stdout}");

    // An offline server never fails the check.
    let stdout = run(format!("local_llm_base_url = {closed:?}"), "");
    assert!(stdout.contains("local server not reachable"), "{stdout}");

    // Both ways of choosing a CLI at once are refused.
    let config = write_full_config(
        dir.path(),
        "",
        &format!("cloud_cli_provider = \"claude\"\n{profiles}"),
    );
    let output = check_config(&config);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("not both"),
        "{output:?}"
    );
}

/// 16 kHz mono 16-bit WAV of `secs` seconds of a 330 Hz tone.
fn wav_memo(secs: f32) -> Vec<u8> {
    let frames = (secs * 16_000.0) as usize;
    let data_len = (frames * 2) as u32;
    let mut out = Vec::with_capacity(44 + frames * 2);
    out.extend(b"RIFF");
    out.extend((36 + data_len).to_le_bytes());
    out.extend(b"WAVEfmt ");
    out.extend(16_u32.to_le_bytes());
    out.extend(1_u16.to_le_bytes());
    out.extend(1_u16.to_le_bytes());
    out.extend(16_000_u32.to_le_bytes());
    out.extend(32_000_u32.to_le_bytes());
    out.extend(2_u16.to_le_bytes());
    out.extend(16_u16.to_le_bytes());
    out.extend(b"data");
    out.extend(data_len.to_le_bytes());
    for i in 0..frames {
        let t = i as f32 / 16_000.0;
        let sample = ((2.0 * std::f32::consts::PI * 330.0 * t).sin() * 11_000.0) as i16;
        out.extend(sample.to_le_bytes());
    }
    out
}

async fn post_memo(config: &std::path::Path, data: &std::path::Path) -> reqwest::Response {
    let mut daemon = Command::new(binary())
        .args(["serve", "--bind", "127.0.0.1:0"])
        .arg("--config")
        .arg(config)
        .arg("--data-dir")
        .arg(data)
        .env(env_var_name("BOOTSTRAP_TOKEN"), TOKEN)
        .stdout(Stdio::piped())
        .spawn()
        .map(Running)
        .expect("start the daemon");
    let mut line = String::new();
    BufReader::new(daemon.0.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("greeting");
    let url = line.split_whitespace().find(|w| w.starts_with("http://"));
    let url = url.unwrap_or_else(|| panic!("no address in {line:?}"));
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
        .post(format!("{url}/api/v1/audio/memo"))
        .bearer_auth(TOKEN)
        .header("content-type", "audio/wav")
        .body(wav_memo(2.0))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .expect("response");
    drop(daemon);
    response
}

#[tokio::test]
async fn configured_speech_to_text_transcribes_voice_memos() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    let hits = Arc::new(AtomicUsize::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let stt_url = format!("http://{}", listener.local_addr().expect("address"));
    let counter = Arc::clone(&hits);
    let app = axum::Router::new().route(
        "/v1/audio/transcriptions",
        axum::routing::post(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            async { axum::Json(serde_json::json!({ "text": "pick up the dry cleaning" })) }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await });

    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(
        dir.path(),
        &format!("[daemon.audio]\nstt_base_url = {stt_url:?}\n"),
    );
    let response = post_memo(&config, &dir.path().join("data")).await;
    assert!(response.status().is_success(), "{}", response.status());
    let result: serde_json::Value = response.json().await.expect("JSON");
    assert_eq!(result["captures_persisted"], 1);
    assert!(result["transcript"]
        .as_str()
        .expect("transcript")
        .contains("dry cleaning"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Without [daemon.audio], memos stay off.
    let other = tempfile::tempdir().expect("tempdir");
    let config = write_config(other.path(), "");
    let response = post_memo(&config, &other.path().join("data")).await;
    assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// Starts `serve` on a free port with the generated token, and waits for its greeting.
fn serve_generated_token(
    config: &std::path::Path,
    data: &std::path::Path,
    extra: &[&str],
) -> (Running, u16) {
    serve_with(config, data, extra, None, 0)
}

/// Starts `serve` on a free port, with `env_token` as `BOOTSTRAP_TOKEN` or else the generated one.
fn serve_with(
    config: &std::path::Path,
    data: &std::path::Path,
    extra: &[&str],
    env_token: Option<&str>,
    port: u16,
) -> (Running, u16) {
    let mut command = Command::new(binary());
    command
        .args(["serve", "--no-open", "--bind", &format!("127.0.0.1:{port}")])
        .args(extra)
        .arg("--config")
        .arg(config)
        .arg("--data-dir")
        .arg(data)
        .env_remove(env_var_name("BOOTSTRAP_TOKEN"));
    if let Some(token) = env_token {
        command.env(env_var_name("BOOTSTRAP_TOKEN"), token);
    }
    let mut daemon = command
        .stdout(Stdio::piped())
        .spawn()
        .map(Running)
        .expect("start the daemon");
    let mut line = String::new();
    BufReader::new(daemon.0.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("greeting");
    // The token itself is never printed.
    if let Ok(token) = std::fs::read_to_string(data.join("bootstrap.token")) {
        assert!(!line.contains(token.trim()), "{line}");
    }
    let port = line
        .split_whitespace()
        .find_map(|word| word.strip_prefix("http://localhost:"))
        .and_then(|rest| {
            rest.trim_end_matches(|c: char| !c.is_ascii_digit())
                .parse()
                .ok()
        })
        .unwrap_or_else(|| panic!("no port in {line:?}"));
    (daemon, port)
}

fn cli(
    config: &std::path::Path,
    data: &std::path::Path,
    args: &[&str],
    port: u16,
) -> std::process::Output {
    Command::new(binary())
        .args(args)
        .args(["--bind", &format!("127.0.0.1:{port}")])
        .arg("--config")
        .arg(config)
        .arg("--data-dir")
        .arg(data)
        .env_remove(env_var_name("BOOTSTRAP_TOKEN"))
        .output()
        .expect("run the CLI")
}

async fn status_with_token(port: u16, token: &str) -> reqwest::StatusCode {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
        .get(format!("http://127.0.0.1:{port}/api/v1/tasks"))
        .bearer_auth(token)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn the_generated_token_survives_restarts_and_drives_open_and_pair() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path(), "");
    let data = dir.path().join("data");
    let token_file = data.join("bootstrap.token");

    let (first_run, port) = serve_generated_token(&config, &data, &["--local-relay"]);
    let token = std::fs::read_to_string(&token_file).expect("token file");
    assert!(token.len() >= 32);
    assert_eq!(
        status_with_token(port, &token).await,
        reqwest::StatusCode::OK
    );

    // A one-time link for a browser elsewhere, and pairing without a browser at all.
    let open = cli(&config, &data, &["open", "--print-url"], port);
    assert!(open.status.success(), "{open:?}");
    let url = String::from_utf8(open.stdout).expect("utf-8");
    let ticket = url
        .trim()
        .strip_prefix(&format!("http://localhost:{port}/#launch="))
        .unwrap_or_else(|| panic!("{url}"));
    assert!(core_api::is_secret_shaped(ticket), "{ticket}");
    assert!(!url.contains(token.trim()));

    let pin = cli(&config, &data, &["pair", "--pin"], port);
    assert!(pin.status.success(), "{pin:?}");
    assert!(String::from_utf8_lossy(&pin.stdout).contains("Pairing code: "));
    let qr = cli(&config, &data, &["pair"], port);
    assert!(qr.status.success(), "{qr:?}");
    let qr = String::from_utf8_lossy(&qr.stdout).into_owned();
    assert!(qr.lines().any(|line| line.starts_with("https://")), "{qr}");
    drop(first_run);

    let (second_run, port) = serve_generated_token(&config, &data, &[]);
    assert_eq!(std::fs::read_to_string(&token_file).expect("token"), token);
    assert_eq!(
        status_with_token(port, &token).await,
        reqwest::StatusCode::OK
    );
    drop(second_run);

    let (rotated_run, port) = serve_generated_token(&config, &data, &["--rotate-token"]);
    let rotated = std::fs::read_to_string(&token_file).expect("token");
    assert_ne!(rotated, token);
    assert_eq!(
        status_with_token(port, &token).await,
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status_with_token(port, &rotated).await,
        reqwest::StatusCode::OK
    );
    drop(rotated_run);

    // `open` against a daemon that does not run fails without printing the token.
    let offline = cli(&config, &data, &["open", "--print-url"], port);
    assert!(!offline.status.success());
    let stderr = String::from_utf8_lossy(&offline.stderr);
    assert!(!stderr.contains(rotated.trim()), "{stderr}");
}

#[test]
fn check_config_reports_push_without_its_topic() {
    let dir = tempfile::tempdir().expect("tempdir");
    let off = check_config(&write_config(dir.path(), ""));
    assert!(off.status.success(), "{off:?}");
    assert!(String::from_utf8_lossy(&off.stdout).contains("push        off"));

    let on = write_config(
        dir.path(),
        "[daemon.push]\nbase_url = \"https://ntfy.sh\"\ntopic = \"secret_topic_42\"\n",
    );
    let on = check_config(&on);
    assert!(on.status.success(), "{on:?}");
    let stdout = String::from_utf8_lossy(&on.stdout);
    assert!(
        stdout.contains("push        configured (https://ntfy.sh, redacted"),
        "{stdout}"
    );
    assert!(!stdout.contains("secret_topic_42"), "{stdout}");
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .build()
        .expect("client")
}

/// Signs a browser in the way the web app does, and returns its `name=value` cookie.
async fn browser_session(port: u16, token: &str) -> String {
    let base = format!("http://127.0.0.1:{port}/api/v1/auth");
    let ticket: serde_json::Value = http()
        .post(format!("{base}/launch-ticket"))
        .bearer_auth(token)
        .send()
        .await
        .expect("mint")
        .json()
        .await
        .expect("ticket");
    let claimed = http()
        .post(format!("{base}/claim-ticket"))
        .header("host", format!("localhost:{port}"))
        .header("origin", format!("http://localhost:{port}"))
        .header("sec-fetch-site", "same-origin")
        .header("x-cp-csrf", "1")
        .json(&serde_json::json!({ "ticket": ticket["ticket"] }))
        .send()
        .await
        .expect("claim");
    assert!(claimed.status().is_success(), "{}", claimed.status());
    let cookie = claimed.headers()["set-cookie"].to_str().expect("cookie");
    cookie.split(';').next().expect("pair").to_owned()
}

async fn browser_status(port: u16, cookie: &str) -> reqwest::StatusCode {
    http()
        .get(format!("http://127.0.0.1:{port}/api/v1/auth/session"))
        .header("host", format!("localhost:{port}"))
        .header("sec-fetch-site", "same-origin")
        .header("x-cp-csrf", "1")
        .header("cookie", cookie)
        .send()
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn browser_sessions_end_whenever_the_access_token_changes() {
    use reqwest::StatusCode;

    const OTHER: &str = "env-token-0123456789-0123456789-0123456789";
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path(), "");
    let data = dir.path().join("data");
    let token_file = data.join("bootstrap.token");
    let file_token = || std::fs::read_to_string(&token_file).expect("token file");
    // One port throughout: the cookie's name contains it.
    let fixed = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("free port");
        probe.local_addr().expect("address").port()
    };
    let serve_with = |extra: &[&str], env: Option<&str>| serve_with(&config, &data, extra, env, fixed);

    let (run, port) = serve_with(&[], None);
    let first = browser_session(port, &file_token()).await;
    assert_eq!(browser_status(port, &first).await, StatusCode::OK);
    drop(run);

    // Same token: the browser stays signed in across a restart.
    let (run, port) = serve_with(&[], None);
    assert_eq!(browser_status(port, &first).await, StatusCode::OK);
    drop(run);

    // A token from the environment instead.
    let (run, port) = serve_with(&[], Some(OTHER));
    assert_eq!(browser_status(port, &first).await, StatusCode::UNAUTHORIZED);
    let from_env = browser_session(port, OTHER).await;
    drop(run);

    // Back to the file.
    let (run, port) = serve_with(&[], None);
    assert_eq!(browser_status(port, &from_env).await, StatusCode::UNAUTHORIZED);
    let before_rotation = browser_session(port, &file_token()).await;
    drop(run);

    // `--rotate-token`.
    let (run, port) = serve_with(&["--rotate-token"], None);
    assert_eq!(browser_status(port, &before_rotation).await, StatusCode::UNAUTHORIZED);
    let before_deletion = browser_session(port, &file_token()).await;
    drop(run);

    // The token file deleted, so a new one is made.
    std::fs::remove_file(&token_file).expect("delete the token");
    let (run, port) = serve_with(&[], None);
    assert_eq!(browser_status(port, &before_deletion).await, StatusCode::UNAUTHORIZED);
    drop(run);
}

/// If another program holds `[::1]:<port>`, browsers would take `http://localhost:<port>` (and the
/// launch ticket in it) there. The daemon must not start on `127.0.0.1` alone then.
#[test]
fn serve_refuses_to_start_when_another_program_holds_the_ipv6_loopback_port() {
    let Ok(squatter) = std::net::TcpListener::bind("[::1]:0") else {
        eprintln!("skipped: this machine has no IPv6 loopback");
        return;
    };
    let port = squatter.local_addr().expect("address").port();
    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path(), "");
    let mut daemon = Command::new(binary())
        .args(["serve", "--no-open", "--bind", &format!("127.0.0.1:{port}")])
        .arg("--config")
        .arg(&config)
        .arg("--data-dir")
        .arg(dir.path().join("data"))
        .env(env_var_name("BOOTSTRAP_TOKEN"), TOKEN)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map(Running)
        .expect("start the daemon");
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = daemon.0.try_wait().expect("wait") {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the daemon started although [::1]:{port} is taken"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut daemon.0.stderr.take().expect("stderr"), &mut stderr)
        .expect("stderr");
    assert!(stderr.contains(&format!("[::1]:{port}")), "{stderr}");
    let mut stdout = String::new();
    std::io::Read::read_to_string(&mut daemon.0.stdout.take().expect("stdout"), &mut stdout)
        .expect("stdout");
    assert!(!stdout.contains("is running"), "{stdout}");
    drop(squatter);
}

/// Issue #9e (ADR-014): what the setup wizard saves lives in the vault, is applied again after a
/// restart, and gives way to whatever `config.toml` pins.
#[tokio::test(flavor = "multi_thread")]
async fn setup_settings_survive_restarts_and_config_toml_wins() {
    use axum::{routing::get, Json, Router};

    let app = Router::new().route(
        "/api/tags",
        get(|| async {
            Json(serde_json::json!({"models": [{"name": "qwen2.5:7b"}, {"name": "llama3.2:3b"}]}))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let ollama = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(listener, app).await });

    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    let config = write_config(dir.path(), "");
    let api = |port: u16, path: &str| format!("http://127.0.0.1:{port}/api/v1{path}");
    let token = |data: &std::path::Path| {
        std::fs::read_to_string(data.join("bootstrap.token"))
            .expect("token")
            .trim()
            .to_owned()
    };
    let status = |port: u16, token: String| async move {
        let response = http()
            .get(api(port, "/setup/status"))
            .bearer_auth(token)
            .send()
            .await
            .expect("status");
        assert!(response.status().is_success(), "{}", response.status());
        response.json::<serde_json::Value>().await.expect("json")
    };

    {
        let (_daemon, port) = serve_generated_token(&config, &data, &[]);
        let before = status(port, token(&data)).await;
        assert_eq!(before["completed"], false);
        assert_eq!(before["managed_by_config"]["local_model"], false);
        let saved = http()
            .post(api(port, "/setup/complete"))
            .bearer_auth(token(&data))
            .json(&serde_json::json!({
                "local_llm_backend": "ollama",
                "local_llm_base_url": ollama,
                "local_llm_model": "qwen2.5:7b",
                "cloud_cli_profiles": [],
            }))
            .send()
            .await
            .expect("complete");
        assert!(saved.status().is_success(), "{}", saved.status());
        let live = status(port, token(&data)).await;
        assert_eq!(live["effective"]["local_llm_model"], "qwen2.5:7b");
        assert_eq!(live["effective"]["local_llm_base_url"], ollama.as_str());
    }

    {
        let (_daemon, port) = serve_generated_token(&config, &data, &[]);
        let after = status(port, token(&data)).await;
        assert_eq!(after["completed"], true);
        assert_eq!(after["effective"]["local_llm_model"], "qwen2.5:7b");
        assert_eq!(after["effective"]["local_llm_base_url"], ollama.as_str());
    }

    // Pinned in the file: the file wins, and the wizard may not change it.
    let pinned = write_full_config(
        dir.path(),
        &format!("local_llm_base_url = {ollama:?}\nlocal_llm_model = \"llama3.2:3b\""),
        "",
    );
    let (_daemon, port) = serve_generated_token(&pinned, &data, &[]);
    let after = status(port, token(&data)).await;
    assert_eq!(after["managed_by_config"]["local_model"], true);
    assert_eq!(after["effective"]["local_llm_model"], "llama3.2:3b");
    let refused = http()
        .post(api(port, "/setup/complete"))
        .bearer_auth(token(&data))
        .json(&serde_json::json!({"local_llm_model": "qwen2.5:7b"}))
        .send()
        .await
        .expect("complete");
    assert_eq!(refused.status(), reqwest::StatusCode::CONFLICT);
}

/// Issue #10b: the recovery kit seals the key under a code printed once; `recover` reads the code
/// from standard input and puts the same key back, and refuses a wrong code or a different key.
/// The key is in a configured file here, so the test never touches the OS credential store.
#[test]
fn a_recovery_kit_brings_back_the_master_key() {
    use std::io::Write as _;
    use std::process::Stdio;

    let dir = tempfile::tempdir().expect("tempdir");
    let config = write_config(dir.path(), "");
    let data = dir.path().join("data");
    let key_file = dir.path().join("config").join("master.key");
    std::fs::create_dir_all(key_file.parent().expect("parent")).expect("dir");
    let key = "q2l1rDO9N8bFpNdWJ8mH0VbJ3o8ZxkI3aYyQe5H5Tn8";
    std::fs::write(&key_file, key).expect("key");

    let run = |args: &[&str], input: Option<&str>| {
        let mut child = Command::new(binary())
            .args(args)
            .arg("--config")
            .arg(&config)
            .arg("--data-dir")
            .arg(&data)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        let mut stdin = child.stdin.take().expect("stdin");
        if let Some(input) = input {
            stdin.write_all(input.as_bytes()).expect("write");
        }
        drop(stdin);
        child.wait_with_output().expect("output")
    };

    let made = run(&["recovery-kit"], None);
    assert!(made.status.success(), "{made:?}");
    let stdout = String::from_utf8_lossy(&made.stdout);
    let code = stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("Recovery code: "))
        .expect("code printed")
        .to_owned();
    assert_eq!(code.len(), 24 + 5, "{code}");
    let kit = std::fs::read(data.join("recovery_kit.enc")).expect("kit");
    assert!(!String::from_utf8_lossy(&kit).contains(key), "the key is sealed");
    assert!(!run(&["recovery-kit"], None).status.success(), "no silent overwrite");

    std::fs::remove_file(&key_file).expect("lose the key");
    let wrong = run(&["recover"], Some("0000-0000-0000-0000-0000-0000\n"));
    assert!(!wrong.status.success(), "{wrong:?}");
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("does not open this kit"), "{wrong:?}");
    assert!(!key_file.exists());

    let restored = run(&["recover"], Some(&format!("{}\n", code.to_lowercase())));
    assert!(restored.status.success(), "{restored:?}");
    assert_eq!(std::fs::read_to_string(&key_file).expect("key").trim(), key);

    std::fs::write(&key_file, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").expect("other key");
    let refused = run(&["recover"], Some(&format!("{code}\n")));
    assert!(!refused.status.success(), "a different key is replaced only with --force");
    let forced = run(&["recover", "--force"], Some(&format!("{code}\n")));
    assert!(forced.status.success(), "{forced:?}");
    assert_eq!(std::fs::read_to_string(&key_file).expect("key").trim(), key);
}
