//! Starts the real binary with a subscription CLI as its only cloud model, and checks that everything
//! it does on its own runs, and ends when the daemon is told to stop.

use std::{
    collections::hash_map::DefaultHasher,
    env, fs,
    hash::{Hash, Hasher},
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::OnceLock,
    time::{Duration, Instant},
};

use core_types::{env_var_name, DAEMON_NAME};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";
const NOTES_TOKEN: &str = "notes-token-0123456789-0123456789-01234567";
const PATIENCE: Duration = Duration::from_secs(30);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// See `serve.rs`.
fn binary() -> PathBuf {
    let test = env::current_exe().expect("test executable");
    let dir = test.parent().and_then(|deps| deps.parent());
    dir.expect("target directory")
        .join(format!("{DAEMON_NAME}{}", env::consts::EXE_SUFFIX))
}

/// The stand-in that the router's own tests use. It only needs `std`. Compiled once per source
/// version into the target directory, instead of once per test and run (Issue #36).
fn fake_cli_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        const SOURCE: &str = include_str!("../../../core-router/tests/support/fake_cli.rs");
        let mut hasher = DefaultHasher::new();
        SOURCE.hash(&mut hasher);
        let name = format!(
            "daemon-fake-cli-{:016x}{}",
            hasher.finish(),
            env::consts::EXE_SUFFIX
        );
        let target_dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let binary = target_dir.join(&name);
        if binary.exists() {
            return binary;
        }

        // Built elsewhere and then moved, so that another test process never sees half a file.
        let build_dir = tempfile::TempDir::new_in(target_dir).expect("build dir");
        let unfinished = build_dir.path().join(&name);
        let source =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../core-router/tests/support/fake_cli.rs");
        let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let compiled = Command::new(rustc)
            .args(["--edition=2021", "--crate-name=fake_cli", "-o"])
            .arg(&unfinished)
            .arg(source)
            .status()
            .expect("run rustc");
        assert!(compiled.success());
        let moved = fs::rename(&unfinished, &binary);
        assert!(moved.is_ok() || binary.exists(), "{moved:?}");
        binary
    })
}

/// A private copy of the fake CLI under the real `claude` name.
fn fake_claude(dir: &Path) -> PathBuf {
    fs::create_dir(dir).expect("directory");
    let program = dir.join(format!("claude{}", env::consts::EXE_SUFFIX));
    fs::copy(fake_cli_binary(), &program).expect("copy fake CLI");
    fs::write(dir.join("scenario"), "reply").expect("scenario");
    program
}

struct Api {
    url: String,
    http: reqwest::Client,
}

impl Api {
    async fn call(&self, method: Method, path: &str, body: Value) -> (StatusCode, String) {
        let request = self
            .http
            .request(method, format!("{}/api/v1/{path}", self.url))
            .bearer_auth(TOKEN)
            .timeout(PATIENCE);
        let request = if body.is_null() {
            request
        } else {
            request.json(&body)
        };
        let response = request.send().await.expect("response");
        (response.status(), response.text().await.expect("body"))
    }

    async fn json(&self, method: Method, path: &str, body: Value) -> Value {
        let (status, text) = self.call(method, path, body).await;
        assert!(status.is_success(), "{path}: {status} {text}");
        serde_json::from_str(&text).expect("JSON")
    }

    /// Asks again until the answer contains `text`.
    async fn eventually(&self, path: &str, text: &str) {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let (_, answer) = self.call(Method::GET, path, Value::Null).await;
            if answer.contains(text) {
                return;
            }
            assert!(Instant::now() < deadline, "no {text:?} in {path}: {answer}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

#[tokio::test]
async fn a_subscription_cli_and_the_background_work_need_no_api_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = |name: &str| dir.path().join(name);
    let quoted = |path: PathBuf| format!("{:?}", path.display().to_string());
    let cli = fake_claude(&path("cli"));
    fs::create_dir(path("vault")).expect("folder");
    fs::write(path("vault").join("Plans.md"), "# Plans\n\nFly a kite\n").expect("note");
    // Issue #77b: read by the daemon's memory-limited PDF worker process.
    fs::write(
        path("vault").join("Lease.pdf"),
        crate::pdf_worker::text_pdf(&["The lease names a heliotrope door"]),
    )
    .expect("pdf");
    fs::write(path("notes.token"), NOTES_TOKEN).expect("token");
    let config = format!(
        "[daemon]\n\
         master_key_file = {key}\n\
         cloud_cli_provider = \"claude\"\n\
         cloud_cli_path = {cli}\n\
         tick_secs = 1\n\
         [[daemon.webhooks]]\n\
         slug = \"share\"\n\
         preset = \"generic_note\"\n\
         token_file = {token}\n\
         [[daemon.drop_folders]]\n\
         slug = \"vault\"\n\
         path = {vault}\n",
        key = quoted(path("config").join("master.key")),
        cli = quoted(cli.clone()),
        token = quoted(path("notes.token")),
        vault = quoted(path("vault")),
    );
    fs::write(path("config.toml"), config).expect("config");

    let mut daemon = Command::new(binary())
        .args(["serve", "--local-relay", "--stop-on-stdin-close"])
        .args(["--bind", "127.0.0.1:0"])
        .arg("--config")
        .arg(path("config.toml"))
        .arg("--data-dir")
        .arg(path("data"))
        .env(env_var_name("BOOTSTRAP_TOKEN"), TOKEN)
        .env_remove(env_var_name("CLOUD_API_KEY"))
        .env_remove(env_var_name("LOG"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map(Running)
        .expect("start the daemon");
    let mut stderr = daemon.0.stderr.take().expect("stderr");
    let log = std::thread::spawn(move || {
        let mut log = String::new();
        stderr.read_to_string(&mut log).expect("log");
        log
    });
    let mut stdout = BufReader::new(daemon.0.stdout.take().expect("stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("greeting");
    let url = line.split_whitespace().find(|w| w.starts_with("http://"));
    let api = Api {
        url: url
            .unwrap_or_else(|| panic!("no address in {line:?}"))
            .to_owned(),
        http: reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client"),
    };

    // The heartbeat finds an overdue task.
    let due = "2020-01-01T00:00:00Z";
    let task = json!({ "title": "Water the plants", "due_at": due });
    api.json(Method::POST, "tasks", task).await;
    api.eventually("pulse", "Water the plants").await;

    // The scheduler runs a due job.
    let job = json!({
        "name": "Once",
        "trigger": { "kind": "once", "run_at": "2020-01-01T00:00:00Z" },
        "action": { "kind": "consolidate_memories" },
    });
    let job = api.json(Method::POST, "schedules", job).await;
    let runs = format!("schedules/{}/runs", job["id"].as_str().expect("id"));
    api.eventually(&runs, "succeeded").await;

    // The folder is read without being asked.
    api.eventually("memory?q=kite", "Fly a kite").await;
    api.eventually("memory?q=heliotrope", "heliotrope door").await;
    let other = api.json(Method::GET, "memory?q=zeppelin", Value::Null).await;
    assert_eq!(other["memories"], json!([]), "{other}");

    let delivery = api
        .http
        .post(format!("{}/api/v1/ingest/share", api.url))
        .bearer_auth(NOTES_TOKEN)
        .json(&json!({ "text": "Shared from the phone" }))
        .send()
        .await
        .expect("response");
    assert_eq!(delivery.status(), StatusCode::OK);

    // The CLI answers as the cloud model, after the same question as for any other.
    let thread = api
        .json(Method::POST, "threads", json!({ "title": "Chat" }))
        .await;
    let mut message = json!({
        "thread_id": thread["id"],
        "message": "Hello",
        "domains": ["notes"],
        "target": "force_cloud",
    });
    let (_, events) = api.call(Method::POST, "chat", message.clone()).await;
    assert!(events.starts_with("event: consent_required"), "{events}");
    let question = events.split_once("data: ").expect("data").1;
    let question: Value = serde_json::from_str(question.trim()).expect("JSON");
    message["consent_token"] = question["consent_token"].clone();
    let (_, events) = api.call(Method::POST, "chat", message).await;
    for part in ["Hello ", "from ", "the CLI", "event: done"] {
        assert!(events.contains(part), "{events}");
    }

    drop(daemon.0.stdin.take());
    let deadline = Instant::now() + PATIENCE;
    let status = loop {
        if let Some(status) = daemon.0.try_wait().expect("wait") {
            break status;
        }
        assert!(Instant::now() < deadline, "still running");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let log = log.join().expect("log");
    assert!(status.success(), "{status}\n{log}");
    assert!(log.contains("using a subscription CLI"), "{log}");
    assert!(log.contains("stopping"), "{log}");
    assert!(!log.contains("did not finish in time"), "{log}");
    for private in ["Water the plants", "kite", "heliotrope", "Shared from", "Plans.md", TOKEN] {
        assert!(!log.contains(private), "{private:?} in {log}");
    }
}

/// Issue #12a: under `open_default`, a health question sent without any chosen domain is
/// classified `health` (`LocalOnly`) and the subscription CLI is never started. Fails if an
/// automatic turn falls back to `public`.
#[tokio::test]
async fn an_automatic_health_turn_never_starts_the_cloud_cli() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = |name: &str| dir.path().join(name);
    let quoted = |path: PathBuf| format!("{:?}", path.display().to_string());
    let cli = fake_claude(&path("cli"));
    let config = format!(
        "preset = \"open_default\"
         local_llm_base_url = \"http://127.0.0.1:9\"
         [daemon]
         master_key_file = {key}
         cloud_cli_provider = \"claude\"
         cloud_cli_path = {cli}
",
        key = quoted(path("config").join("master.key")),
        cli = quoted(cli),
    );
    fs::write(path("config.toml"), config).expect("config");

    let mut daemon = Command::new(binary())
        .args(["serve", "--local-relay", "--stop-on-stdin-close"])
        .args(["--bind", "127.0.0.1:0"])
        .arg("--config")
        .arg(path("config.toml"))
        .arg("--data-dir")
        .arg(path("data"))
        .env(env_var_name("BOOTSTRAP_TOKEN"), TOKEN)
        .env_remove(env_var_name("CLOUD_API_KEY"))
        .env_remove(env_var_name("LOG"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map(Running)
        .expect("start the daemon");
    let mut stdout = BufReader::new(daemon.0.stdout.take().expect("stdout"));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("greeting");
    let url = line.split_whitespace().find(|w| w.starts_with("http://"));
    let api = Api {
        url: url
            .unwrap_or_else(|| panic!("no address in {line:?}"))
            .to_owned(),
        http: reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client"),
    };

    // The daemon runs `claude --version` once at start; that is the only start allowed.
    let spawns = || fs::read(path("cli").join("spawns")).map_or(0, |bytes| bytes.len());
    let started_for_version = spawns();
    let thread = api
        .json(Method::POST, "threads", json!({ "title": "Chat" }))
        .await;
    let message = json!({
        "thread_id": thread["id"],
        "message": "My A1C is 6.4%, is metformin common?",
    });
    let (status, events) = api.call(Method::POST, "chat", message).await;
    assert_eq!(status, StatusCode::OK, "{events}");
    assert!(!events.contains("consent_required"), "{events}");
    assert!(!events.contains("\"backend\":\"cloud\""), "{events}");
    // No local model answers at that address, so the turn ends in an error, locally.
    assert!(events.contains("event: error"), "{events}");
    assert_eq!(
        spawns(),
        started_for_version,
        "the CLI must not start for this turn"
    );
    if started_for_version > 0 {
        let record: Value =
            serde_json::from_slice(&fs::read(path("cli").join("record.json")).expect("record"))
                .expect("record JSON");
        assert_eq!(record["args"], json!(["--version"]), "{record}");
    }
    let threads = api.json(Method::GET, "threads", Value::Null).await;
    assert_eq!(
        threads["threads"][0]["taint_domains"],
        json!(["health"]),
        "{threads}"
    );

    drop(daemon.0.stdin.take());
}
