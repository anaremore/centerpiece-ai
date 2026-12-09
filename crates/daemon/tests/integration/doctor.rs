//! End-to-end CLI tests for `<daemon> doctor [--json]` (Issue #106, ADR-070).

use std::{env, fs, path::PathBuf};

use axum::{routing::get, Json, Router};
use base64ct::Encoding as _;
use core_api::{DoctorReport, DoctorStatus};
use core_store::{SqliteStore, StoreKey};
use core_types::{APP_NAME, DAEMON_NAME, SLUG};
use tokio::{net::TcpListener, process::Command};

fn binary() -> PathBuf {
    let test = env::current_exe().expect("test executable");
    let dir = test.parent().and_then(|deps| deps.parent());
    dir.expect("target directory")
        .join(format!("{DAEMON_NAME}{}", env::consts::EXE_SUFFIX))
}

#[tokio::test]
async fn cli_doctor_json_and_human_exit_codes_and_zero_pii() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = "eve-cli-doctor-home-6102";
    let data_dir = dir.path().join(marker);
    fs::create_dir_all(&data_dir).expect("mkdir");
    let db_path = data_dir.join(format!("{SLUG}.db"));
    let key_path = data_dir.join("master.key");

    // Create a valid encrypted vault + owner-only key file.
    let key = StoreKey::from_bytes([42; 32]);
    let encoded_key = base64ct::Base64UrlUnpadded::encode_string(key.as_bytes());
    fs::write(&key_path, &encoded_key).expect("write key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).expect("chmod dir");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod key");
    }
    {
        let store = SqliteStore::open(&db_path, key).expect("open store");
        store.checkpoint_wal().await.expect("checkpoint");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).expect("chmod db");
    }

    // 1. Fail case (exit code 2): non-loopback Ollama + plaintext ws:// remote relay.
    let bad_cfg = dir.path().join("bad.toml");
    fs::write(
        &bad_cfg,
        format!(
            r#"
bind_addr = "127.0.0.1:8420"
local_llm_base_url = "http://user:pw-secret-88@192.168.1.77:11434"
local_llm_model = "qwen3:cloud"
relay_url = "ws://relay.insecure.example:9000"

[daemon]
master_key_store = "file"
master_key_file = {:?}
"#,
            key_path.to_string_lossy()
        ),
    )
    .expect("write bad cfg");

    let fail_out = Command::new(binary())
        .args([
            "doctor",
            "--json",
            "--config",
            bad_cfg.to_str().expect("cfg"),
            "--data-dir",
            data_dir.to_str().expect("data"),
        ])
        .output()
        .await
        .expect("run doctor --json fail");
    assert_eq!(fail_out.status.code(), Some(2));
    let fail_stdout = String::from_utf8(fail_out.stdout).expect("utf8");
    let fail_report: DoctorReport =
        serde_json::from_str(&fail_stdout).expect("stdout must be pure DoctorReport JSON");
    assert_eq!(fail_report.summary.overall, DoctorStatus::Fail);
    assert_eq!(fail_report.checks.len(), 6);
    assert!(!fail_stdout.contains(marker), "path leaked: {fail_stdout}");
    assert!(!fail_stdout.contains("pw-secret-88"), "creds leaked: {fail_stdout}");
    assert!(!fail_stdout.contains(&encoded_key), "key leaked: {fail_stdout}");

    // 2. Warn case (exit code 1): loopback Ollama on closed port (unreachable -> Warn).
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let closed_addr = closed_listener.local_addr().expect("addr");
    drop(closed_listener);

    let warn_cfg = dir.path().join("warn.toml");
    fs::write(
        &warn_cfg,
        format!(
            r#"
bind_addr = "127.0.0.1:8420"
local_llm_base_url = "http://{closed_addr}"
local_llm_model = "qwen3:8b"

[daemon]
master_key_store = "file"
master_key_file = {:?}
"#,
            key_path.to_string_lossy()
        ),
    )
    .expect("write warn cfg");

    let warn_out = Command::new(binary())
        .args([
            "doctor",
            "--config",
            warn_cfg.to_str().expect("cfg"),
            "--data-dir",
            data_dir.to_str().expect("data"),
        ])
        .output()
        .await
        .expect("run doctor warn");
    let warn_stdout = String::from_utf8(warn_out.stdout).expect("utf8");
    assert!(warn_stdout.contains(APP_NAME));
    assert!(warn_stdout.contains("[WARN]"));
    assert!(warn_stdout.contains("Summary:"));
    assert!(!warn_stdout.contains(marker), "path leaked: {warn_stdout}");
    // On hosts where tempdir inherits clean owner-only ACLs, overall is Warn (exit 1).
    let warn_json_out = Command::new(binary())
        .args([
            "doctor",
            "--json",
            "--config",
            warn_cfg.to_str().expect("cfg"),
            "--data-dir",
            data_dir.to_str().expect("data"),
        ])
        .output()
        .await
        .expect("run doctor --json warn");
    let warn_report: DoctorReport =
        serde_json::from_slice(&warn_json_out.stdout).expect("warn json");
    assert_eq!(
        warn_json_out.status.code(),
        Some(i32::from(warn_report.summary.overall.exit_code()))
    );
    assert_eq!(
        warn_report
            .checks
            .iter()
            .find(|c| c.id == "ollama_isolation")
            .expect("ollama")
            .status,
        DoctorStatus::Warn
    );

    // 3. Pass case (exit code 0 when ACLs are clean): live mock loopback Ollama server.
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let mock_addr = mock_listener.local_addr().expect("mock addr");
    let mock_app = Router::new().route(
        "/api/tags",
        get(|| async { Json(serde_json::json!({ "models": [{ "name": "qwen3:8b" }] })) }),
    );
    let mock_task = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let ok_cfg = dir.path().join("ok.toml");
    fs::write(
        &ok_cfg,
        format!(
            r#"
bind_addr = "127.0.0.1:8420"
local_llm_base_url = "http://{mock_addr}"
local_llm_model = "qwen3:8b"
relay_url = "wss://relay.example.com"

[daemon]
master_key_store = "file"
master_key_file = {:?}
"#,
            key_path.to_string_lossy()
        ),
    )
    .expect("write ok cfg");

    let ok_out = Command::new(binary())
        .args([
            "doctor",
            "--json",
            "--config",
            ok_cfg.to_str().expect("cfg"),
            "--data-dir",
            data_dir.to_str().expect("data"),
        ])
        .output()
        .await
        .expect("run doctor --json ok");
    mock_task.abort();

    let ok_report: DoctorReport = serde_json::from_slice(&ok_out.stdout).expect("ok json");
    assert_eq!(
        ok_out.status.code(),
        Some(i32::from(ok_report.summary.overall.exit_code()))
    );
    for id in [
        "vault_encryption",
        "ollama_isolation",
        "mcp_posture",
        "transport_security",
        "privacy_mode",
    ] {
        assert_eq!(
            ok_report
                .checks
                .iter()
                .find(|c| c.id == id)
                .expect("check")
                .status,
            DoctorStatus::Pass,
            "expected {id} to pass"
        );
    }
    if ok_report
        .checks
        .iter()
        .find(|c| c.id == "vault_acl")
        .expect("vault_acl")
        .status
        == DoctorStatus::Pass
    {
        assert_eq!(ok_out.status.code(), Some(0));
    }
}
