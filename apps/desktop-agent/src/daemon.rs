//! Local daemon supervision, loopback HTTP client, and `#launch=` browser handoff.
//!
//! Spawns `<daemon_name> serve --stop-on-stdin-close --no-open` when no daemon is already
//! listening on the configured loopback address, and keeps the child's `stdin` pipe open until
//! the desktop companion exits so the daemon shuts down cleanly without platform signals.

use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{ChildStdin, Command, Stdio},
    sync::Mutex,
    time::Duration,
};

use core_types::{config_file_path, data_dir, env_var_name, AppConfig, DAEMON_NAME};
use process_wrap::std::{ChildWrapper, CommandWrap};
use reqwest::{Method, Url};
use serde::Serialize;
use zeroize::Zeroizing;

/// Owner wrapper so [`bytes::Bytes::from_owner`] holds the [`Zeroizing`] buffer directly
/// without copying and wipes the memory when the last reference drops.
struct ZeroizedBytes(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for ZeroizedBytes {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// `http://localhost:<port>/#launch=<ticket>` with a 32-byte base64url ticket.
pub struct LaunchUrl(Zeroizing<String>);

/// The web app routes a launch link may open (Issue #69): the app's root and Pulse.
pub const LAUNCH_ROUTES: [&str; 2] = ["/", "/pulse"];

impl LaunchUrl {
    pub fn new(port: u16, ticket: &str) -> Option<Self> {
        Self::with_route(port, "/", ticket)
    }

    /// `http://localhost:<port><route>#launch=<ticket>`, for one of [`LAUNCH_ROUTES`] only. The
    /// web app takes the ticket out of the address and keeps the route (Issue #69).
    pub fn with_route(port: u16, route: &str, ticket: &str) -> Option<Self> {
        if port == 0 || !is_ticket_shaped(ticket) || !LAUNCH_ROUTES.contains(&route) {
            return None;
        }
        let host = if port == 80 {
            "localhost".to_owned()
        } else {
            format!("localhost:{port}")
        };
        Some(Self(Zeroizing::new(format!(
            "http://{host}{route}#launch={ticket}"
        ))))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 32 random bytes encoded as unpadded base64url is always 43 ASCII URL-safe characters.
pub fn is_ticket_shaped(ticket: &str) -> bool {
    ticket.len() == 43
        && ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Resolved loopback settings for talking to the local daemon.
#[derive(Debug, Clone)]
pub struct DaemonSettings {
    pub bind: SocketAddr,
    pub data_dir: PathBuf,
    pub token_file: PathBuf,
    pub env_token: Option<Zeroizing<String>>,
    pub daemon_bin_override: Option<PathBuf>,
}

impl DaemonSettings {
    pub fn load() -> Result<Self, String> {
        let config_path = config_file_path();
        let text = match fs::read_to_string(&config_path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(err) => {
                tracing::warn!(path = %config_path.display(), error = %err, "could not read config.toml; using defaults");
                String::new()
            }
        };
        Self::parse(&text, |suffix| {
            env::var(env_var_name(suffix))
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
    }

    pub fn parse(text: &str, env_lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let table: toml::Table = if text.trim().is_empty() {
            toml::Table::new()
        } else {
            text.parse()
                .map_err(|err| format!("invalid config.toml: {err}"))?
        };

        let default_app = AppConfig::default();
        let bind_str = env_lookup("BIND_ADDR")
            .or_else(|| {
                table
                    .get("bind_addr")
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or(default_app.bind_addr);

        let bind: SocketAddr = bind_str
            .parse()
            .map_err(|_| format!("bind address {bind_str:?} is not IP:PORT"))?;
        if !bind.ip().is_loopback() {
            return Err(format!(
                "refusing to connect to non-loopback address {bind}"
            ));
        }

        let resolved_data_dir = env_lookup("DATA_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                table
                    .get("data_dir")
                    .and_then(toml::Value::as_str)
                    .map(PathBuf::from)
            })
            .unwrap_or_else(data_dir);

        let token_file = table
            .get("daemon")
            .and_then(toml::Value::as_table)
            .and_then(|d| d.get("bootstrap_token_file"))
            .and_then(toml::Value::as_str)
            .map(PathBuf::from)
            .unwrap_or_else(|| resolved_data_dir.join("bootstrap.token"));

        let env_token = env_lookup("BOOTSTRAP_TOKEN").map(|t| Zeroizing::new(t.trim().to_owned()));
        let daemon_bin_override = env_lookup("DAEMON_BIN").map(PathBuf::from);

        Ok(Self {
            bind,
            data_dir: resolved_data_dir,
            token_file,
            env_token,
            daemon_bin_override,
        })
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.bind)
    }

    /// Reads the bearer token from `<ENV_PREFIX>_BOOTSTRAP_TOKEN` or `<data_dir>/bootstrap.token`.
    pub fn read_token(&self) -> Result<Zeroizing<String>, String> {
        if let Some(token) = &self.env_token {
            return Ok(token.clone());
        }
        let raw = fs::read_to_string(&self.token_file).map_err(|_| {
            format!(
                "The local daemon access token was not found at {}. Start `{DAEMON_NAME} serve` first.",
                self.token_file.display()
            )
        })?;
        let trimmed = raw.trim().to_owned();
        if trimmed.len() < 32 {
            return Err("The local daemon access token is shorter than 32 characters.".to_owned());
        }
        Ok(Zeroizing::new(trimmed))
    }

    /// Finds the daemon executable: the `<ENV_PREFIX>_DAEMON_BIN` override, else
    /// [`find_daemon_binary`] next to this executable.
    pub fn resolve_daemon_binary(&self) -> PathBuf {
        if let Some(path) = &self.daemon_bin_override {
            return path.clone();
        }
        let exe_dir = env::current_exe()
            .ok()
            .and_then(|current| current.parent().map(Path::to_path_buf));
        find_daemon_binary(exe_dir.as_deref(), BUILD_TARGET_TRIPLE)
    }
}

/// The Rust target triple this agent was built for (set by `build.rs`). Tauri names a bundled
/// sidecar `<name>-<target-triple>[.exe]` when it is staged under `binaries/` (Issue #87).
pub const BUILD_TARGET_TRIPLE: &str = env!("DESKTOP_AGENT_TARGET_TRIPLE");

/// File names the daemon may have next to the agent, in lookup order (Issue #87):
/// 1. `<daemon_name>[.exe]` — `dist/desktop` staging, and every Tauri installer (NSIS, MSI, DMG
///    `Contents/MacOS`, AppImage/deb `usr/bin`), whose bundler strips the triple from `externalBin`;
/// 2. `<daemon_name>-<target-triple>[.exe]` — a sidecar copied as staged under `binaries/`.
pub fn daemon_binary_names(target_triple: &str) -> [String; 2] {
    let suffix = env::consts::EXE_SUFFIX;
    [
        format!("{DAEMON_NAME}{suffix}"),
        format!("{DAEMON_NAME}-{target_triple}{suffix}"),
    ]
}

/// The first of [`daemon_binary_names`] that is a file in `exe_dir`; otherwise the bare
/// `<daemon_name>[.exe]`, which the OS resolves on `PATH` (a `cargo install`ed or dev daemon).
pub fn find_daemon_binary(exe_dir: Option<&Path>, target_triple: &str) -> PathBuf {
    let names = daemon_binary_names(target_triple);
    if let Some(dir) = exe_dir {
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    let [plain, _] = names;
    PathBuf::from(plain)
}

/// Validates that an IPC request path stays strictly under `/api/v1` and builds the full
/// loopback URL, rejecting traversal including percent-encoded dot segments (`/%2e%2e/`).
pub fn build_api_url(base_url: &str, path: &str) -> Result<Url, String> {
    let path = validate_api_path(path)?;
    let url = Url::parse(&format!("{base_url}/api/v1{path}"))
        .map_err(|_| "API path produced an invalid URL".to_owned())?;
    if !url.path().starts_with("/api/v1/") {
        return Err("API path must stay under /api/v1/".to_owned());
    }
    Ok(url)
}

/// Validates that an IPC request path stays strictly under `/api/v1`.
///
/// Traversal checks (`..`, `%2e`, `%2f`, `%5c`, `\`, `://`) apply to the URL *path* only: a
/// query value such as `?q=a%2Fb` or `?q=wait...` is data, not a path segment. Control characters
/// and fragments are refused anywhere.
pub fn validate_api_path(path: &str) -> Result<&str, String> {
    if !path.starts_with('/') || path.starts_with("//") {
        return Err("API path must start with a single '/'".to_owned());
    }
    if path.chars().any(char::is_control) || path.contains('#') {
        return Err("API path contains disallowed characters".to_owned());
    }
    let route = path.split_once('?').map_or(path, |(route, _)| route);
    let lower = route.to_ascii_lowercase();
    if route.contains("..")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || route.contains('\\')
        || route.contains("://")
    {
        return Err("API path contains disallowed characters".to_owned());
    }
    Ok(path)
}

/// Same limit as the daemon's `MAX_IMAGE_BYTES`: its image proxy never serves more.
pub const MAX_MEDIA_IMAGE_BYTES: usize = 1024 * 1024;

/// How long one cached web image may take to arrive over loopback.
const MEDIA_IMAGE_TIMEOUT: Duration = Duration::from_secs(15);

/// The `/api/v1` path of a cached web image (Issue #39b), or an error for an id that is not an
/// opaque cache id (`core_types::is_opaque_id`), so nothing else can be reached through it.
pub fn media_image_path(id: &str) -> Result<String, String> {
    if core_types::is_opaque_id(id) {
        Ok(format!("/media/image/{id}"))
    } else {
        Err("invalid image id".to_owned())
    }
}

/// Validates a canonical hyphenated UUID (`8-4-4-4-12` ASCII hex digits).
fn is_uuid(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, &b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// The `/api/v1` path of an encrypted imported vault photo (Issue #114, ADR-067), or an error
/// for anything that is not a canonical UUID.
pub fn vault_photo_path(id: &str) -> Result<String, String> {
    if is_uuid(id) {
        Ok(format!("/media/vault-photo/{id}"))
    } else {
        Err("invalid photo id".to_owned())
    }
}

/// Validates that an IPC HTTP method is one of the allowed REST verbs.
pub fn parse_api_method(method: &str) -> Result<Method, String> {
    match method.to_ascii_uppercase().as_str() {
        "GET" => Ok(Method::GET),
        "POST" => Ok(Method::POST),
        "PUT" => Ok(Method::PUT),
        "DELETE" => Ok(Method::DELETE),
        "PATCH" => Ok(Method::PATCH),
        other => Err(format!("unsupported HTTP method: {other}")),
    }
}

/// The daemon this agent spawned. On Windows it lives in a kill-on-close Job Object owned by
/// `child` (Issue #87), so Windows terminates it if this process dies without running `Drop`.
struct ManagedChild {
    stdin: Option<ChildStdin>,
    child: Box<dyn ChildWrapper>,
}

impl ManagedChild {
    fn shutdown(&mut self) {
        // Closing stdin triggers `--stop-on-stdin-close` inside the daemon.
        let _ = self.stdin.take();
        if self.wait_exit(20) {
            return;
        }
        // On Windows this terminates the whole job (the daemon and anything it started).
        let _ = self.child.start_kill();
        let _ = self.wait_exit(20);
    }

    /// Polls for exit up to `tries` x 50 ms.
    fn wait_exit(&mut self, tries: u32) -> bool {
        for _ in 0..tries {
            match self.child.try_wait() {
                Ok(Some(_)) => return true,
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(_) => return false,
            }
        }
        false
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Response returned by `api_request` IPC command.
#[derive(Debug, Clone, Serialize)]
pub struct TauriApiResponse {
    pub status: u16,
    pub body: String,
}

/// Response returned by `POST /api/v1/audio/transcribe` and `ptt_stop`.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct EphemeralTranscript {
    pub text: String,
    pub duration_ms: u64,
    pub segments: usize,
}

/// Supervises the local daemon (if we spawned it) and proxies authenticated loopback requests.
pub struct DaemonHandle {
    settings: DaemonSettings,
    http: reqwest::Client,
    stream_http: reqwest::Client,
    child: Mutex<Option<ManagedChild>>,
}

impl DaemonHandle {
    pub fn new(settings: DaemonSettings) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|err| format!("failed to build HTTP client: {err}"))?;
        let stream_http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| format!("failed to build streaming HTTP client: {err}"))?;
        Ok(Self {
            settings,
            http,
            stream_http,
            child: Mutex::new(None),
        })
    }

    pub fn settings(&self) -> &DaemonSettings {
        &self.settings
    }

    pub fn stream_client(&self) -> &reqwest::Client {
        &self.stream_http
    }

    /// The authenticated-loopback request client (no proxy, no redirects). Callers with a tighter
    /// latency budget set a per-request `timeout`.
    pub fn http_client(&self) -> &reqwest::Client {
        &self.http
    }

    /// Checks whether a local daemon is already healthy on the configured loopback address.
    pub async fn is_healthy(&self) -> bool {
        let url = format!("{}/api/v1/health", self.settings.base_url());
        match self
            .http
            .get(url)
            .timeout(Duration::from_millis(500))
            .send()
            .await
        {
            Ok(resp) => resp.status().is_success(),
            Err(_) => false,
        }
    }

    /// Attaches to an existing daemon if healthy, or spawns `<daemon_name> serve --stop-on-stdin-close --no-open`.
    pub async fn ensure_running(&self) {
        if self.is_healthy().await {
            tracing::info!(addr = %self.settings.bind, "attached to running local daemon");
            return;
        }

        let bin = self.settings.resolve_daemon_binary();
        match spawn_daemon(&bin) {
            Ok(managed) => {
                tracing::info!(bin = %bin.display(), "spawned managed local daemon");
                if let Ok(mut guard) = self.child.lock() {
                    *guard = Some(managed);
                }
                for _ in 0..35 {
                    if self.is_healthy().await {
                        tracing::info!(addr = %self.settings.bind, "managed local daemon is ready");
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                tracing::warn!(addr = %self.settings.bind, "managed daemon did not report healthy within 5s");
            }
            Err(err) => {
                tracing::warn!(
                    bin = %bin.display(),
                    error = %err,
                    "could not spawn local daemon; waiting for an externally started daemon"
                );
            }
        }
    }

    /// Shuts down the managed daemon child (if we spawned it). No-op if attached to an external daemon.
    pub fn shutdown_managed(&self) {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut managed) = guard.take() {
                managed.shutdown();
            }
        }
    }

    /// Proxies a JSON API request to `/api/v1{path}` using the loopback bearer token.
    pub async fn api_request(
        &self,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<TauriApiResponse, String> {
        let method = parse_api_method(method)?;
        let url = build_api_url(&self.settings.base_url(), path)?;
        let token = self.settings.read_token()?;

        let mut req = self.http.request(method, url).bearer_auth(token.as_str());
        if let Some(payload) = body {
            req = req.json(&payload);
        }

        let response = req
            .send()
            .await
            .map_err(|_| "The daemon is not answering. Check that it is running.".to_owned())?;
        let status = response.status().as_u16();
        let text = response
            .text()
            .await
            .map_err(|_| "Failed to read response from the daemon.".to_owned())?;
        Ok(TauriApiResponse { status, body: text })
    }

    /// Reads one cached web image from `GET /api/v1/media/image/:id` (Issue #39b), at most
    /// [`MAX_MEDIA_IMAGE_BYTES`]. `Ok(None)` when the daemon no longer holds it (`404`).
    pub async fn media_image(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        let path = media_image_path(id)?;
        self.fetch_bounded_media(&path).await
    }

    /// Reads one encrypted imported vault photo thumbnail from `GET /api/v1/media/vault-photo/:id`
    /// (Issue #114, ADR-067), at most [`MAX_MEDIA_IMAGE_BYTES`]. `Ok(None)` on `404`.
    pub async fn media_vault_photo(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        let path = vault_photo_path(id)?;
        self.fetch_bounded_media(&path).await
    }

    async fn fetch_bounded_media(&self, path: &str) -> Result<Option<Vec<u8>>, String> {
        let url = build_api_url(&self.settings.base_url(), path)?;
        let token = self.settings.read_token()?;
        let mut response = self
            .http
            .get(url)
            .bearer_auth(token.as_str())
            .timeout(MEDIA_IMAGE_TIMEOUT)
            .send()
            .await
            .map_err(|_| "The daemon is not answering. Check that it is running.".to_owned())?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!(
                "image request failed with status {}",
                status.as_u16()
            ));
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_MEDIA_IMAGE_BYTES as u64)
        {
            return Err("image is too large".to_owned());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "Failed to read the image.".to_owned())?
        {
            if bytes.len() + chunk.len() > MAX_MEDIA_IMAGE_BYTES {
                return Err("image is too large".to_owned());
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Some(bytes))
    }

    /// Uploads a RAM-only 16 kHz mono PCM16 LE recording to `POST /api/v1/audio/transcribe`.
    pub async fn transcribe_pcm16_le(
        &self,
        pcm: Zeroizing<Vec<u8>>,
        content_type: &str,
    ) -> Result<EphemeralTranscript, String> {
        if pcm.is_empty() {
            return Ok(EphemeralTranscript {
                text: String::new(),
                duration_ms: 0,
                segments: 0,
            });
        }
        let token = self.settings.read_token()?;
        let url = format!("{}/api/v1/audio/transcribe", self.settings.base_url());

        // Transfer ownership of the Zeroizing buffer directly into reqwest::Body without copying;
        // Zeroizing<Vec<u8>> wipes the raw microphone PCM when the last Bytes reference drops.
        let body = reqwest::Body::from(bytes::Bytes::from_owner(ZeroizedBytes(pcm)));

        let response = self
            .http
            .post(url)
            .bearer_auth(token.as_str())
            .header(reqwest::header::CONTENT_TYPE, content_type)
            .header("x-audio-source", "user_mic")
            .body(body)
            .send()
            .await
            .map_err(|_| "The daemon is not answering. Check that it is running.".to_owned())?;

        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|_| "Failed to read transcription response.".to_owned())?;

        if !status.is_success() {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                let code = val["error"]["code"].as_str().unwrap_or("http");
                let msg = val["error"]["message"]
                    .as_str()
                    .unwrap_or("Transcription failed.");
                return Err(format!("{code}: {msg}"));
            }
            return Err(format!("Transcription failed with status {status}."));
        }

        serde_json::from_str::<EphemeralTranscript>(&text)
            .map_err(|_| "The daemon returned a malformed transcript.".to_owned())
    }

    /// Speaks one sentence through `POST /api/v1/audio/tts` and returns its WAV audio, read up to
    /// [`crate::speech::MAX_CLIP_WAV_BYTES`]. Errors never include the text or the audio.
    pub async fn synthesize_speech(&self, text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        let token = self.settings.read_token()?;
        let url = format!("{}/api/v1/audio/tts", self.settings.base_url());
        let mut response = self
            .http
            .post(url)
            .bearer_auth(token.as_str())
            .json(&serde_json::json!({ "text": text }))
            .send()
            .await
            .map_err(|_| "The daemon is not answering. Check that it is running.".to_owned())?;
        let status = response.status();
        if !status.is_success() {
            let code = response
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|val| val["error"]["code"].as_str().map(str::to_owned))
                .unwrap_or_else(|| "http".to_owned());
            return Err(format!(
                "{code}: speech failed with status {}",
                status.as_u16()
            ));
        }
        let max = crate::speech::MAX_CLIP_WAV_BYTES;
        if response
            .content_length()
            .is_some_and(|len| len > max as u64)
        {
            return Err("speech audio is too large".to_owned());
        }
        let mut audio = Zeroizing::new(Vec::new());
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "Failed to read speech audio.".to_owned())?
        {
            if audio.len() + chunk.len() > max {
                return Err("speech audio is too large".to_owned());
            }
            audio.extend_from_slice(&chunk);
        }
        Ok(audio)
    }

    /// Requests a single-use `#launch=` ticket and opens the full control plane in the default browser.
    pub async fn open_control_plane(&self) -> Result<(), String> {
        self.open_web_route("/").await
    }

    /// Issue #69: opens Pulse (`/pulse`) in the default browser, signed in by a launch ticket.
    pub async fn open_pulse(&self) -> Result<(), String> {
        self.open_web_route("/pulse").await
    }

    /// Requests a single-use `#launch=` ticket and opens `route` (one of [`LAUNCH_ROUTES`]).
    async fn open_web_route(&self, route: &str) -> Result<(), String> {
        let token = self.settings.read_token()?;
        let url = format!("{}/api/v1/auth/launch-ticket", self.settings.base_url());
        let response = self
            .http
            .post(url)
            .bearer_auth(token.as_str())
            .send()
            .await
            .map_err(|_| "The daemon is not answering. Check that it is running.".to_owned())?;
        if !response.status().is_success() {
            return Err(format!(
                "Could not mint a launch link (HTTP {}).",
                response.status().as_u16()
            ));
        }
        let payload: serde_json::Value = response
            .json()
            .await
            .map_err(|_| "The daemon returned a malformed launch ticket.".to_owned())?;
        let ticket = payload["ticket"].as_str().unwrap_or_default();
        let launch_url = LaunchUrl::with_route(self.settings.bind.port(), route, ticket)
            .ok_or_else(|| "The daemon returned a malformed launch ticket.".to_owned())?;

        // Never surface the opener's error string, which may include the URL/ticket.
        open::that_detached(launch_url.as_str())
            .map_err(|_| "cannot start the web browser".to_owned())
    }

    /// Tightens the daemon's privacy policy to Strict Local (`POST /api/v1/privacy/strict-local`).
    pub async fn tighten_strict_local(&self) -> Result<(), String> {
        let resp = self
            .api_request("POST", "/privacy/strict-local", None)
            .await?;
        if (200..300).contains(&resp.status) {
            Ok(())
        } else {
            Err(format!(
                "Failed to enable Strict Local (HTTP {}).",
                resp.status
            ))
        }
    }
}

fn spawn_daemon(bin: &Path) -> Result<ManagedChild, std::io::Error> {
    let mut cmd = Command::new(bin);
    cmd.arg("serve")
        .arg("--stop-on-stdin-close")
        .arg("--no-open")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    spawn_managed(cmd)
}

/// Spawns `cmd` (with `stdin` piped) as a managed child, killed when dropped.
///
/// Windows (Issue #87): no console window, and inside a Job Object with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`process-wrap` sets it for `JobObject` + `KillOnDrop`).
/// The child is created suspended and resumed only once it is in the job, so neither it nor
/// anything it starts ever runs outside the job. The job handle is not inheritable and only this
/// process holds it: when the agent exits for any reason — including a crash or *End task* — the
/// kernel closes it and terminates every process in the job. If the job cannot be set up the
/// spawn fails (the suspended child is killed) rather than running a daemon that could be orphaned.
///
/// Elsewhere the child keeps this process's group (a terminal `Ctrl+C` reaches both), as before.
fn spawn_managed(cmd: Command) -> Result<ManagedChild, std::io::Error> {
    let mut wrap = CommandWrap::from(cmd);
    #[cfg(windows)]
    {
        use process_wrap::std::{CreationFlags, JobObject, KillOnDrop};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        wrap.wrap(CreationFlags(CREATE_NO_WINDOW));
        wrap.wrap(JobObject);
        // Last, so its drop guard kills through the Job Object and sets KILL_ON_JOB_CLOSE.
        // Kept Windows-only: on Unix `ManagedChild::drop` already closes stdin, reaps via
        // `try_wait`, and only signals while unreaped, avoiding post-reap `SIGKILL` PID reuse.
        wrap.wrap(KillOnDrop);
    }
    let mut child = wrap.spawn()?;
    let stdin = child.stdin().take();
    Ok(ManagedChild { stdin, child })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_refuse_non_loopback_bind() {
        let err = DaemonSettings::parse("bind_addr = \"0.0.0.0:8420\"", |_| None).unwrap_err();
        assert!(err.contains("non-loopback"));
    }

    #[test]
    fn settings_parse_defaults_and_overrides() {
        let settings = DaemonSettings::parse(
            "bind_addr = \"127.0.0.1:9100\"\ndata_dir = \"/tmp/ai-data\"\n[daemon]\nbootstrap_token_file = \"/tmp/custom.tok\"\n",
            |_| None,
        )
        .unwrap();
        assert_eq!(settings.bind, "127.0.0.1:9100".parse().unwrap());
        assert_eq!(settings.data_dir, PathBuf::from("/tmp/ai-data"));
        assert_eq!(settings.token_file, PathBuf::from("/tmp/custom.tok"));
    }

    #[test]
    fn validate_api_path_rejects_traversal_and_scheme() {
        assert!(build_api_url("http://127.0.0.1:8420", "/pulse").is_ok());
        assert!(build_api_url("http://127.0.0.1:8420", "/threads/abc/messages?limit=500").is_ok());
        assert!(build_api_url("http://127.0.0.1:8420", "pulse").is_err());
        assert!(build_api_url("http://127.0.0.1:8420", "//evil.com/pulse").is_err());
        assert!(build_api_url("http://127.0.0.1:8420", "/../etc/passwd").is_err());
        assert!(build_api_url("http://127.0.0.1:8420", "/%2e%2e/%2e%2e/secret").is_err());
        assert!(build_api_url("http://127.0.0.1:8420", "/%2E%2E/health").is_err());
        assert!(build_api_url("http://127.0.0.1:8420", "/foo\r\nBar: baz").is_err());
        assert!(build_api_url("http://127.0.0.1:8420", "/http://evil.com").is_err());
        assert!(build_api_url("http://127.0.0.1:8420", "/pulse#frag").is_err());
        assert!(build_api_url("http://127.0.0.1:8420", "/memory?q=x\ty").is_err());
    }

    #[test]
    fn traversal_guard_applies_to_the_path_not_query_values() {
        // Encoded slashes, dots and backslashes are data inside a query string.
        for ok in [
            "/memory?q=a%2Fb",
            "/memory?q=%2e%2e%2Fetc",
            "/memory?q=wait...what",
            "/memory?q=C:%5CUsers",
            "/memory?q=see%20https://example.com",
        ] {
            let url = build_api_url("http://127.0.0.1:8420", ok).expect(ok);
            assert_eq!(url.path(), "/api/v1/memory", "{ok}");
        }
        // ...but never in the path itself.
        for bad in [
            "/threads/a%2Fb/messages",
            "/threads/a%2fb?q=1",
            "/threads/..%2F?q=1",
            "/x%5c..?q=1",
            "/x\\y?q=1",
        ] {
            assert!(
                build_api_url("http://127.0.0.1:8420", bad).is_err(),
                "{bad}"
            );
        }
    }

    /// Issue #39b: the `media_image` command reaches only `/media/image/<opaque id>`; anything
    /// that could leave that route (traversal, a query, another scheme) is refused before a request.
    #[test]
    fn media_image_path_accepts_only_opaque_ids() {
        assert_eq!(
            media_image_path("a1_B-2").as_deref(),
            Ok("/media/image/a1_B-2")
        );
        assert!(media_image_path(&"x".repeat(64)).is_ok());
        let too_long = "x".repeat(65);
        for bad in [
            "",
            "../health",
            "..",
            "a/b",
            "a?b=1",
            "a#b",
            "a%2e",
            "a b",
            "a\\b",
            "https://evil.example/x.png",
            "\u{e9}",
            too_long.as_str(),
        ] {
            assert!(media_image_path(bad).is_err(), "accepted {bad:?}");
        }
        let url =
            build_api_url("http://127.0.0.1:4317", &media_image_path("abc").unwrap()).unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:4317/api/v1/media/image/abc");
    }

    /// Issue #114 (B1): the `media_vault_photo` command reaches only
    /// `/media/vault-photo/<canonical-uuid>`; non-UUIDs, traversal, and queries are refused.
    #[test]
    fn vault_photo_path_accepts_only_uuids() {
        let valid = "12345678-9abc-4def-8123-456789abcdef";
        assert_eq!(
            vault_photo_path(valid).as_deref(),
            Ok("/media/vault-photo/12345678-9abc-4def-8123-456789abcdef")
        );
        assert!(vault_photo_path("12345678-9ABC-4DEF-8123-456789ABCDEF").is_ok());
        for bad in [
            "",
            "abc",
            "123456789abc4def8123456789abcdef", // missing hyphens
            "12345678-9abc-4def-8123-456789abcdeg", // non-hex 'g'
            "12345678-9abc-4def-8123-456789abcdef0", // too long
            "../health",
            "12345678-9abc-4def-8123-456789abcdef?x=1",
            "12345678-9abc-4def-8123-456789abcdef#frag",
            "a/b",
            "a%2e",
            "https://evil.example/x.png",
        ] {
            assert!(vault_photo_path(bad).is_err(), "accepted {bad:?}");
        }
        let url =
            build_api_url("http://127.0.0.1:4317", &vault_photo_path(valid).unwrap()).unwrap();
        assert_eq!(
            url.as_str(),
            "http://127.0.0.1:4317/api/v1/media/vault-photo/12345678-9abc-4def-8123-456789abcdef"
        );
    }

    #[test]
    fn launch_url_requires_valid_43_char_ticket() {
        let valid = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234";
        let url = LaunchUrl::new(8420, valid).unwrap();
        assert_eq!(
            url.as_str(),
            format!("http://localhost:8420/#launch={valid}")
        );
        assert!(LaunchUrl::new(0, valid).is_none());
        assert!(LaunchUrl::new(8420, "short").is_none());
        assert!(LaunchUrl::new(8420, "bad!character!inside!a!43!char!ticket!01234").is_none());
    }

    /// Issue #69: a notification opens Pulse; no other route (and nothing that could become a
    /// different origin or carry a second fragment) is ever built into a launch link.
    #[test]
    fn launch_url_opens_only_known_routes() {
        let valid = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234";
        let url = LaunchUrl::with_route(8420, "/pulse", valid).unwrap();
        assert_eq!(
            url.as_str(),
            format!("http://localhost:8420/pulse#launch={valid}")
        );
        for bad in ["", "pulse", "//evil.example", "/pulse#x", "/pulse?x=1", "/settings", "@evil"] {
            assert!(LaunchUrl::with_route(8420, bad, valid).is_none(), "accepted {bad:?}");
        }
    }

    /// A fresh, empty scratch directory under the OS temp dir (no `tempfile` dependency).
    fn scratch_dir(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "desktop-agent-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    const TRIPLE: &str = "x86_64-pc-windows-msvc";

    /// Issue #87: `dist/desktop` staging and every installer put `<daemon>[.exe]` next to the agent.
    #[test]
    fn daemon_lookup_prefers_the_plain_sibling() {
        let dir = scratch_dir("sibling");
        let [plain, tripled] = daemon_binary_names(TRIPLE);
        fs::write(dir.join(&plain), b"").unwrap();
        fs::write(dir.join(&tripled), b"").unwrap();
        assert_eq!(find_daemon_binary(Some(&dir), TRIPLE), dir.join(&plain));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Issue #87: a sidecar copied as staged for Tauri (`<daemon>-<target-triple>[.exe]`) is found.
    #[test]
    fn daemon_lookup_finds_a_target_tripled_sidecar() {
        let dir = scratch_dir("tripled");
        let [plain, tripled] = daemon_binary_names(TRIPLE);
        assert_eq!(
            tripled,
            format!("{DAEMON_NAME}-{TRIPLE}{}", env::consts::EXE_SUFFIX)
        );
        fs::write(dir.join(&tripled), b"").unwrap();
        assert_eq!(find_daemon_binary(Some(&dir), TRIPLE), dir.join(&tripled));
        // A sidecar for another target is never picked.
        assert_eq!(
            find_daemon_binary(Some(&dir), "aarch64-apple-darwin"),
            PathBuf::from(&plain)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// With nothing next to the agent (a dev `cargo run`), the bare name is left to `PATH`; a
    /// directory with the daemon's name is not mistaken for the program.
    #[test]
    fn daemon_lookup_falls_back_to_path() {
        let dir = scratch_dir("fallback");
        let [plain, _] = daemon_binary_names(TRIPLE);
        fs::create_dir_all(dir.join(&plain)).unwrap();
        assert_eq!(
            find_daemon_binary(Some(&dir), TRIPLE),
            PathBuf::from(&plain)
        );
        assert_eq!(find_daemon_binary(None, TRIPLE), PathBuf::from(&plain));
        assert!(plain.starts_with(DAEMON_NAME));
        let _ = fs::remove_dir_all(&dir);
    }

    /// `<ENV_PREFIX>_DAEMON_BIN` wins over any sibling; the build triple is a real Rust triple.
    #[test]
    fn daemon_lookup_honours_the_override_and_build_triple() {
        let settings = DaemonSettings::parse("", |key| {
            (key == "DAEMON_BIN").then(|| "/opt/custom/daemon-bin".to_owned())
        })
        .unwrap();
        assert_eq!(
            settings.resolve_daemon_binary(),
            PathBuf::from("/opt/custom/daemon-bin")
        );
        assert!(
            BUILD_TARGET_TRIPLE.split('-').count() >= 3,
            "{BUILD_TARGET_TRIPLE}"
        );
        if cfg!(windows) {
            assert!(
                BUILD_TARGET_TRIPLE.contains("windows"),
                "{BUILD_TARGET_TRIPLE}"
            );
        }
    }

    /// A command that prints `ready`, runs until its stdin closes (like `--stop-on-stdin-close`)
    /// and then exits with code 7 — a code neither a kill nor a job termination (1) produces.
    fn exits_7_on_stdin_eof() -> Command {
        #[cfg(windows)]
        let mut cmd = {
            use std::os::windows::process::CommandExt;
            let mut cmd = Command::new("cmd");
            cmd.raw_arg("/D /C \"echo ready& findstr never-matches >NUL & exit 7\"");
            cmd
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", "echo ready; cat >/dev/null; exit 7"]);
            cmd
        };
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        cmd
    }

    /// The graceful path is unchanged: closing stdin lets the child exit by itself (code 7)
    /// within the grace period, rather than being killed by the fallback.
    #[test]
    fn shutdown_closes_stdin_and_reaps_the_child() {
        use std::io::{BufRead, BufReader};

        let mut managed = spawn_managed(exits_7_on_stdin_eof()).expect("spawn");
        assert!(managed.stdin.is_some(), "stdin is piped to the child");
        let stdout = managed.child.stdout().take().expect("stdout is piped");
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");
        assert!(
            managed.child.try_wait().unwrap().is_none(),
            "child is running"
        );
        managed.shutdown();
        let status = managed.child.try_wait().unwrap().expect("child exited");
        assert_eq!(status.code(), Some(7), "{status:?}");
    }

    /// Env var that turns `job_helper_holds_a_managed_child` into the helper process.
    #[cfg(windows)]
    const JOB_HELPER_ENV: &str = "DESKTOP_AGENT_JOB_HELPER";

    /// Whether a process with `pid` and image `image` still exists (`tasklist`, no unsafe code).
    #[cfg(windows)]
    fn process_alive(pid: u32, image: &str) -> bool {
        let out = std::process::Command::new("tasklist")
            .args([
                "/FI",
                &format!("PID eq {pid}"),
                "/FI",
                &format!("IMAGENAME eq {image}"),
                "/NH",
                "/FO",
                "CSV",
            ])
            .output()
            .expect("tasklist runs");
        String::from_utf8_lossy(&out.stdout).contains(&format!("\"{pid}\""))
    }

    /// Helper half of `managed_daemon_dies_when_the_agent_is_killed`: run in a separate test
    /// process, it spawns a long-lived stand-in daemon through `spawn_managed`, prints its pid and
    /// waits to be killed. A no-op unless `JOB_HELPER_ENV` is set.
    #[cfg(windows)]
    #[test]
    #[ignore = "helper process for managed_daemon_dies_when_the_agent_is_killed"]
    fn job_helper_holds_a_managed_child() {
        use std::io::Write;
        if env::var_os(JOB_HELPER_ENV).is_none() {
            return;
        }
        let mut cmd = Command::new("ping");
        cmd.args(["-n", "120", "127.0.0.1"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let managed = spawn_managed(cmd).expect("spawn the stand-in daemon");
        let pid = managed.child.id();
        println!("STAND_IN_PID={pid}");
        std::io::stdout().flush().unwrap();
        std::thread::sleep(Duration::from_secs(120));
        drop(managed);
    }

    /// Issue #87: killing the agent outright (`TerminateProcess`, what Task Manager's *End task*
    /// does, so no `Drop` runs) must take the managed daemon with it. Without the kill-on-close
    /// job the stand-in (`ping -n 120`) survives as an orphan and this test fails.
    #[cfg(windows)]
    #[test]
    fn managed_daemon_dies_when_the_agent_is_killed() {
        use std::io::{BufRead, BufReader};

        let mut helper = std::process::Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "daemon::tests::job_helper_holds_a_managed_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(JOB_HELPER_ENV, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the helper test process");
        let stdout = helper.stdout.take().unwrap();
        let pid: u32 = BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            // libtest prints `test <name> ... ` first, on the same line.
            .find_map(|line| {
                line.split_once("STAND_IN_PID=")
                    .map(|(_, pid)| pid.to_owned())
            })
            .expect("helper printed the stand-in pid")
            .trim()
            .parse()
            .unwrap();
        assert!(process_alive(pid, "PING.EXE"), "stand-in daemon is running");

        helper
            .kill()
            .expect("terminate the helper like Task Manager does");
        let _ = helper.wait();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut alive = true;
        while std::time::Instant::now() < deadline {
            alive = process_alive(pid, "PING.EXE");
            if !alive {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if alive {
            let _ = std::process::Command::new("taskkill")
                .args(["/F", "/PID", &pid.to_string()])
                .output();
        }
        assert!(!alive, "the managed child {pid} outlived its killed parent");
    }
}
