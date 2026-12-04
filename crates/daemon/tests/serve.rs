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
