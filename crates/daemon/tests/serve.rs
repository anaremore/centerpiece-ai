//! Starts the real binary with a relay of its own.

use std::{
    env,
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

use core_e2ee::QrInvite;
use core_types::{env_var_name, DAEMON_NAME};

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Cargo puts the package's binaries one level above its test executables. `CARGO_BIN_EXE_*` would need
/// the product's name in the source.
fn binary() -> PathBuf {
    let test = env::current_exe().expect("test executable");
    let dir = test.parent().and_then(|deps| deps.parent());
    dir.expect("target directory")
        .join(format!("{DAEMON_NAME}{}", env::consts::EXE_SUFFIX))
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
    let stdout = run(format!("local_llm_base_url = {ollama:?}"), "");
    assert!(
        stdout.contains("not installed; qwen3:8b will be used at start"),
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
    let mut daemon = Command::new(binary())
        .args(["serve", "--no-open", "--bind", "127.0.0.1:0"])
        .args(extra)
        .arg("--config")
        .arg(config)
        .arg("--data-dir")
        .arg(data)
        .env_remove(env_var_name("BOOTSTRAP_TOKEN"))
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
