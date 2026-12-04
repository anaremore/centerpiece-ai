//! `GET /api/v1/setup/discovery` (Issue #9e, ADR-014 layer 3): what this machine already has.
//!
//! Every probe is read-only and local:
//! - local LLM servers and OpenAI-compatible audio servers on loopback ports, through a client that
//!   ignores proxy settings, follows no redirect and gives up after [`HTTP_PROBE_TIMEOUT`];
//! - the subscription CLIs, asked for `--version` only, never for a model call;
//! - the profile folders of those CLIs in the home directory, of which only the *existence* of the
//!   credentials file is checked. Nothing in those folders is ever opened or read;
//! - the GPU, best effort, with [`HARDWARE_PROBE_TIMEOUT`], to recommend a local model size.
//!
//! No probe can fail the discovery: one that does not answer reports `reachable: false` or nothing.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use axum::{extract::State, Json};
use core_router::{
    list_local_models, pick_installed_local_model, LocalBackendKind, LocalModelInfo,
    LocalProviderConfig, SubscriptionCliCloudDispatcher, SubscriptionCliConfig,
    SubscriptionCliProvider,
};
use serde::Serialize;

use crate::AppState;

/// Deadline of each loopback HTTP probe.
pub const HTTP_PROBE_TIMEOUT: Duration = Duration::from_millis(400);
/// Deadline of the GPU probe.
pub const HARDWARE_PROBE_TIMEOUT: Duration = Duration::from_millis(300);
/// Deadline of one CLI's `--version`. Node-based CLIs need more than an HTTP probe on a cold start.
pub const CLI_PROBE_TIMEOUT: Duration = Duration::from_millis(2500);
/// Deadline of the home directory scan for profile folders (a slow or network home directory).
pub const PROFILE_SCAN_TIMEOUT: Duration = Duration::from_millis(400);
/// Home directory entries looked at, at most, when looking for profile folders.
const MAX_HOME_ENTRIES: usize = 4096;
/// Profile folders reported per CLI, at most.
const MAX_PROFILES_PER_CLI: usize = 16;
const MAX_PROFILE_SUFFIX_LEN: usize = 48;

/// Where discovery looks. The defaults are the usual ports and the user's home directory; tests
/// point them at mock servers and temporary folders.
#[derive(Debug, Clone)]
pub struct DiscoveryTargets {
    pub ollama_url: String,
    pub lm_studio_url: String,
    pub llama_server_url: String,
    /// Loopback ports of OpenAI-compatible speech servers (`speaches`, `whisper-server`,
    /// `Kokoro-FastAPI`, …).
    pub audio_ports: Vec<u16>,
    /// `None`: profile folders are not looked for.
    pub home_dir: Option<PathBuf>,
    pub probe_clis: bool,
    pub probe_hardware: bool,
}

impl Default for DiscoveryTargets {
    fn default() -> Self {
        Self {
            ollama_url: "http://127.0.0.1:11434".to_owned(),
            lm_studio_url: "http://127.0.0.1:1234".to_owned(),
            llama_server_url: "http://127.0.0.1:8080".to_owned(),
            audio_ports: vec![8000, 8080, 8880, 5000],
            home_dir: home_dir(),
            probe_clis: true,
            probe_hardware: true,
        }
    }
}

impl DiscoveryTargets {
    /// Nothing but the given servers: no CLIs, no home folder, no GPU, no audio ports. For tests.
    #[must_use]
    pub fn offline() -> Self {
        Self {
            ollama_url: "http://127.0.0.1:9".to_owned(),
            lm_studio_url: "http://127.0.0.1:9".to_owned(),
            llama_server_url: "http://127.0.0.1:9".to_owned(),
            audio_ports: Vec::new(),
            home_dir: None,
            probe_clis: false,
            probe_hardware: false,
        }
    }
}

fn home_dir() -> Option<PathBuf> {
    ["HOME", "USERPROFILE"]
        .into_iter()
        .filter_map(std::env::var_os)
        .find(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

#[derive(Debug, Clone, Serialize)]
pub struct Discovery {
    pub local_servers: Vec<LocalServer>,
    pub audio_servers: Vec<AudioServer>,
    pub clis: Vec<CliStatus>,
    pub cli_profiles: Vec<CliProfile>,
    pub hardware: Hardware,
    pub recommendation: Recommendation,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalServer {
    /// `ollama`, `lm_studio` or `llama_server`.
    pub kind: &'static str,
    pub label: &'static str,
    /// The router backend that speaks to it.
    pub backend: LocalBackendKind,
    pub base_url: String,
    pub reachable: bool,
    /// Installed local models. Cloud-passthrough entries (`:cloud`, `-cloud`, `remote_host`,
    /// `remote_model`) are never listed.
    pub models: Vec<LocalModelInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AudioServer {
    pub port: u16,
    pub base_url: String,
    /// Something answered HTTP on the port.
    pub reachable: bool,
    /// It answered `GET /v1/models` with success.
    pub openai_compatible: bool,
    /// What servers on this port usually are: `tts` for 8880 (`Kokoro-FastAPI`), `stt` otherwise,
    /// and `llm` when a local LLM server answers on the same port.
    pub role_hint: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CliStatus {
    pub provider: &'static str,
    pub installed: bool,
    pub version: Option<String>,
}

/// A profile folder of a subscription CLI. Only whether a credentials file exists is known.
#[derive(Debug, Clone, Serialize)]
pub struct CliProfile {
    pub provider: &'static str,
    /// `.claude`, `.codex-work`, …
    pub folder: String,
    /// The folder to pass as `config_dir`, or `None` for the CLI's default sign-in.
    pub config_dir: Option<String>,
    pub is_default: bool,
    /// The credentials file exists. Some systems keep credentials in the OS keychain instead, so
    /// `false` does not prove the user is signed out.
    pub signed_in: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Hardware {
    pub gpu_name: Option<String>,
    /// Video memory, or on Apple Silicon the unified memory, in GiB.
    pub memory_gib: Option<f64>,
    pub unified_memory: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Recommendation {
    /// Ollama tags sized for the hardware, best first.
    pub models: Vec<String>,
    /// An installed model to preselect: a recommended one if installed, else the most suitable one.
    pub installed_pick: Option<String>,
    /// `<server kind>` of `installed_pick`.
    pub installed_on: Option<&'static str>,
}

pub async fn discovery(State(state): State<AppState>) -> Json<Discovery> {
    Json(discover(&state.setup.targets).await)
}

pub async fn discover(targets: &DiscoveryTargets) -> Discovery {
    let client = probe_client();
    let servers = async {
        let probes = [
            ("ollama", "Ollama", LocalBackendKind::Ollama, &targets.ollama_url),
            (
                "lm_studio",
                "LM Studio",
                LocalBackendKind::LlamaServer,
                &targets.lm_studio_url,
            ),
            (
                "llama_server",
                "llama-server",
                LocalBackendKind::LlamaServer,
                &targets.llama_server_url,
            ),
        ];
        futures_util::future::join_all(probes.into_iter().map(|(kind, label, backend, url)| {
            local_server(client.as_ref(), kind, label, backend, url)
        }))
        .await
    };
    let audio = futures_util::future::join_all(
        targets
            .audio_ports
            .iter()
            .map(|port| audio_server(client.as_ref(), *port)),
    );
    let clis = async {
        if targets.probe_clis {
            probe_clis().await
        } else {
            Vec::new()
        }
    };
    let hardware = async {
        if targets.probe_hardware {
            probe_hardware().await
        } else {
            Hardware::default()
        }
    };
    let home = targets.home_dir.clone();
    let profiles = async move {
        match home {
            Some(home) => tokio::time::timeout(
                PROFILE_SCAN_TIMEOUT,
                tokio::task::spawn_blocking(move || scan_profiles(&home)),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default(),
            None => Vec::new(),
        }
    };
    let (local_servers, mut audio_servers, clis, hardware, cli_profiles) =
        tokio::join!(servers, audio, clis, hardware, profiles);
    // `llama-server` and some speech servers share port 8080. One that lists chat models is an LLM
    // server, not speech-to-text.
    for audio in &mut audio_servers {
        let is_llm = local_servers
            .iter()
            .any(|server| server.reachable && same_port(&server.base_url, audio.port));
        if is_llm {
            audio.role_hint = "llm";
        }
    }
    let recommendation = recommend(&hardware, &local_servers);
    Discovery {
        local_servers,
        audio_servers,
        clis,
        cli_profiles,
        hardware,
        recommendation,
    }
}

fn same_port(base_url: &str, port: u16) -> bool {
    url::Url::parse(base_url)
        .ok()
        .and_then(|url| url.port_or_known_default())
        == Some(port)
}

/// No proxy, no redirects, [`HTTP_PROBE_TIMEOUT`]. `None` only if TLS cannot be set up at all.
fn probe_client() -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(HTTP_PROBE_TIMEOUT)
        .timeout(HTTP_PROBE_TIMEOUT)
        .build()
        .ok()
}

async fn local_server(
    client: Option<&reqwest::Client>,
    kind: &'static str,
    label: &'static str,
    backend: LocalBackendKind,
    base_url: &str,
) -> LocalServer {
    let config = LocalProviderConfig {
        backend,
        base_url: base_url.to_owned(),
        ..LocalProviderConfig::default()
    };
    // `list_local_models` checks that the URL is loopback before it sends anything.
    let listed = match client {
        Some(client) => list_local_models(client, &config).await.ok(),
        None => None,
    };
    LocalServer {
        kind,
        label,
        backend,
        base_url: base_url.to_owned(),
        reachable: listed.is_some(),
        models: listed.unwrap_or_default(),
    }
}

async fn audio_server(client: Option<&reqwest::Client>, port: u16) -> AudioServer {
    let base_url = format!("http://127.0.0.1:{port}");
    // A plain read of the model list. No audio is ever sent.
    let answered = match client {
        Some(client) => client
            .get(format!("{base_url}/v1/models"))
            .send()
            .await
            .ok()
            .map(|response| response.status().is_success()),
        None => None,
    };
    AudioServer {
        port,
        base_url,
        reachable: answered.is_some(),
        openai_compatible: answered.unwrap_or(false),
        role_hint: if port == 8880 { "tts" } else { "stt" },
    }
}

const PROVIDERS: [SubscriptionCliProvider; 3] = [
    SubscriptionCliProvider::Claude,
    SubscriptionCliProvider::Codex,
    SubscriptionCliProvider::Gemini,
];

async fn probe_clis() -> Vec<CliStatus> {
    futures_util::future::join_all(PROVIDERS.into_iter().map(|provider| async move {
        let version = match SubscriptionCliCloudDispatcher::new(SubscriptionCliConfig::new(provider))
        {
            Ok(cli) => tokio::time::timeout(CLI_PROBE_TIMEOUT, cli.probe_available())
                .await
                .ok()
                .and_then(Result::ok),
            Err(_) => None,
        };
        CliStatus {
            provider: provider.default_executable(),
            installed: version.is_some(),
            version: version.map(|version| printable(&version, 64)),
        }
    }))
    .await
}

/// The credentials file whose existence means "signed in", relative to the profile folder.
///
/// Gemini's `GEMINI_CLI_HOME` is a home directory, not the `.gemini` folder: a profile in
/// `~/.gemini-work` keeps its sign-in in `~/.gemini-work/.gemini/oauth_creds.json`.
fn credentials_file(provider: SubscriptionCliProvider, is_default: bool) -> PathBuf {
    match provider {
        SubscriptionCliProvider::Claude => PathBuf::from(".credentials.json"),
        SubscriptionCliProvider::Codex => PathBuf::from("auth.json"),
        SubscriptionCliProvider::Gemini if is_default => PathBuf::from("oauth_creds.json"),
        SubscriptionCliProvider::Gemini => Path::new(".gemini").join("oauth_creds.json"),
    }
}

/// `~/.claude`, `~/.claude-<name>`, `~/.codex`, `~/.codex-<name>`, `~/.gemini`, `~/.gemini-<name>`.
///
/// Only directory metadata and the existence of the credentials file are looked at. No file in a
/// profile folder is opened, so no OAuth secret is ever read or copied.
pub fn scan_profiles(home: &Path) -> Vec<CliProfile> {
    let Ok(entries) = std::fs::read_dir(home) else {
        return Vec::new();
    };
    let mut found: Vec<CliProfile> = Vec::new();
    for entry in entries.take(MAX_HOME_ENTRIES).flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Some((provider, is_default)) = profile_folder(&name) else {
            continue;
        };
        // A real folder only: a symbolic link could point anywhere, such as a network share.
        if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }
        let provider_name = provider.default_executable();
        if found
            .iter()
            .filter(|profile| profile.provider == provider_name)
            .count()
            >= MAX_PROFILES_PER_CLI
        {
            continue;
        }
        let path = entry.path();
        let signed_in = path
            .join(credentials_file(provider, is_default))
            .symlink_metadata()
            .is_ok_and(|meta| meta.is_file() || meta.file_type().is_symlink());
        found.push(CliProfile {
            provider: provider_name,
            folder: name,
            config_dir: (!is_default).then(|| path.to_string_lossy().into_owned()),
            is_default,
            signed_in,
        });
    }
    found.sort_by(|a, b| {
        (a.provider, !a.is_default, &a.folder).cmp(&(b.provider, !b.is_default, &b.folder))
    });
    found
}

/// The CLI a folder name belongs to, and whether it is the default folder.
fn profile_folder(name: &str) -> Option<(SubscriptionCliProvider, bool)> {
    PROVIDERS.into_iter().find_map(|provider| {
        let rest = name.strip_prefix('.')?.strip_prefix(provider.default_executable())?;
        if rest.is_empty() {
            return Some((provider, true));
        }
        let suffix = rest.strip_prefix('-')?;
        let ok = !suffix.is_empty()
            && suffix.len() <= MAX_PROFILE_SUFFIX_LEN
            && suffix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
        ok.then_some((provider, false))
    })
}

/// Printable ASCII only, at most `max` characters, for anything a local program printed.
fn printable(text: &str, max: usize) -> String {
    text.trim()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(max)
        .collect()
}

async fn run_probe(program: &str, args: &[&str]) -> Option<String> {
    let mut command = tokio::process::Command::new(program);
    command
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(HARDWARE_PROBE_TIMEOUT, command.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() || output.stdout.len() > 16 * 1024 {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// Best effort: `nvidia-smi`, or on macOS the unified memory of Apple Silicon.
async fn probe_hardware() -> Hardware {
    if let Some(out) = run_probe(
        "nvidia-smi",
        &[
            "--query-gpu=name,memory.total",
            "--format=csv,noheader,nounits",
        ],
    )
    .await
    {
        if let Some(hardware) = parse_nvidia_smi(&out) {
            return hardware;
        }
    }
    if cfg!(target_os = "macos") {
        let (brand, memory) = tokio::join!(
            run_probe("sysctl", &["-n", "machdep.cpu.brand_string"]),
            run_probe("sysctl", &["-n", "hw.memsize"]),
        );
        let brand = brand.map(|brand| printable(&brand, 64));
        if let (Some(brand), Some(memory)) = (brand, memory) {
            if brand.starts_with("Apple") {
                if let Ok(bytes) = memory.trim().parse::<u64>() {
                    return Hardware {
                        gpu_name: Some(brand),
                        memory_gib: Some(round_gib(bytes as f64 / GIB)),
                        unified_memory: true,
                    };
                }
            }
        }
    }
    Hardware::default()
}

const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

fn round_gib(gib: f64) -> f64 {
    (gib * 10.0).round() / 10.0
}

/// `NVIDIA GeForce RTX 4090, 24564` per GPU, memory in MiB. The GPU with the most memory counts.
pub fn parse_nvidia_smi(out: &str) -> Option<Hardware> {
    out.lines()
        .filter_map(|line| {
            let (name, mib) = line.rsplit_once(',')?;
            let mib: f64 = mib.trim().parse().ok()?;
            let name = printable(name, 64);
            (!name.is_empty() && mib > 0.0).then_some((name, mib))
        })
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(name, mib)| Hardware {
            gpu_name: Some(name),
            memory_gib: Some(round_gib(mib / 1024.0)),
            unified_memory: false,
        })
}

/// Ollama tags that fit the memory a model can use. Unified memory is shared with everything else,
/// so only three quarters of it count.
#[must_use]
pub fn recommended_models(hardware: &Hardware) -> Vec<String> {
    let usable = hardware.memory_gib.map(|gib| {
        if hardware.unified_memory {
            gib * 0.75
        } else {
            gib
        }
    });
    let tags: &[&str] = match usable {
        Some(gib) if gib >= 20.0 => &["qwen2.5:14b"],
        Some(gib) if gib >= 8.0 => &["qwen2.5:7b", "qwen3:8b"],
        Some(_) => &["qwen2.5:3b"],
        // Unknown hardware: something small that runs anywhere, then the common middle size.
        None => &["qwen2.5:3b", "qwen2.5:7b"],
    };
    tags.iter().map(|tag| (*tag).to_owned()).collect()
}

fn recommend(hardware: &Hardware, servers: &[LocalServer]) -> Recommendation {
    let models = recommended_models(hardware);
    let reachable = || servers.iter().filter(|server| server.reachable);
    let recommended_installed = models.iter().find_map(|tag| {
        reachable().find_map(|server| {
            core_router::is_local_model_installed(&server.models, tag)
                .then(|| (tag.clone(), server.kind))
        })
    });
    let pick = recommended_installed.or_else(|| {
        let preferred = models.first().map_or("qwen2.5:7b", String::as_str);
        reachable().find_map(|server| {
            pick_installed_local_model(&server.models, preferred).map(|name| (name, server.kind))
        })
    });
    Recommendation {
        models,
        installed_on: pick.as_ref().map(|(_, kind)| *kind),
        installed_pick: pick.map(|(name, _)| name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvidia_smi_output_is_read_and_the_biggest_gpu_counts() {
        let hardware = parse_nvidia_smi(
            "NVIDIA GeForce RTX 3060, 12288\nNVIDIA GeForce RTX 4090, 24564\n",
        )
        .expect("parsed");
        assert_eq!(hardware.gpu_name.as_deref(), Some("NVIDIA GeForce RTX 4090"));
        assert_eq!(hardware.memory_gib, Some(24.0));
        assert!(parse_nvidia_smi("garbage").is_none());
        assert!(parse_nvidia_smi("").is_none());
        // Control characters a broken driver might print never reach the page.
        let odd = parse_nvidia_smi("GPU\u{1b}[31m, 8192").expect("parsed");
        assert_eq!(odd.gpu_name.as_deref(), Some("GPU[31m"));
    }

    #[test]
    fn recommendations_follow_the_memory() {
        let gpu = |gib: f64, unified| Hardware {
            gpu_name: Some("x".to_owned()),
            memory_gib: Some(gib),
            unified_memory: unified,
        };
        assert_eq!(recommended_models(&gpu(24.0, false)), ["qwen2.5:14b"]);
        assert_eq!(recommended_models(&gpu(20.0, false)), ["qwen2.5:14b"]);
        assert_eq!(recommended_models(&gpu(12.0, false)), ["qwen2.5:7b", "qwen3:8b"]);
        assert_eq!(recommended_models(&gpu(8.0, false)), ["qwen2.5:7b", "qwen3:8b"]);
        assert_eq!(recommended_models(&gpu(6.0, false)), ["qwen2.5:3b"]);
        // 24 GiB of unified memory leaves 18 for a model.
        assert_eq!(recommended_models(&gpu(24.0, true)), ["qwen2.5:7b", "qwen3:8b"]);
        assert_eq!(recommended_models(&gpu(32.0, true)), ["qwen2.5:14b"]);
        assert_eq!(
            recommended_models(&Hardware::default()),
            ["qwen2.5:3b", "qwen2.5:7b"]
        );
        for tags in [
            recommended_models(&gpu(40.0, false)),
            recommended_models(&gpu(1.0, false)),
        ] {
            for tag in tags {
                core_router::validate_local_model_tag(&tag).expect("never a cloud tag");
            }
        }
    }

    #[test]
    fn only_cli_profile_folders_are_recognised() {
        use SubscriptionCliProvider::{Claude, Codex, Gemini};
        assert_eq!(profile_folder(".claude"), Some((Claude, true)));
        assert_eq!(profile_folder(".claude-work"), Some((Claude, false)));
        assert_eq!(profile_folder(".codex-2"), Some((Codex, false)));
        assert_eq!(profile_folder(".gemini"), Some((Gemini, true)));
        for other in [
            "claude",
            ".claude-",
            ".claudex",
            ".claude.json",
            ".claude-a b",
            ".config",
            ".codex-../x",
        ] {
            assert_eq!(profile_folder(other), None, "{other}");
        }
    }

    #[test]
    fn profile_scan_checks_only_that_credentials_exist() {
        let home = tempfile::tempdir().expect("home");
        let secret = "SECRET-OAUTH-REFRESH-TOKEN";
        for (folder, file) in [
            (".claude", Some(".credentials.json")),
            (".claude-work", None),
            (".codex-personal", Some("auth.json")),
            (".gemini", Some("oauth_creds.json")),
            // S1: a Gemini profile keeps its sign-in one level down, like `GEMINI_CLI_HOME`.
            (".gemini-work", Some(".gemini/oauth_creds.json")),
            (".gemini-flat", Some("oauth_creds.json")),
            (".config", Some("auth.json")),
        ] {
            let dir = home.path().join(folder);
            std::fs::create_dir(&dir).expect("dir");
            if let Some(file) = file {
                let file = dir.join(file);
                std::fs::create_dir_all(file.parent().expect("parent")).expect("dir");
                std::fs::write(file, secret).expect("file");
            }
        }
        // A file named like a profile is no profile.
        std::fs::write(home.path().join(".codex"), "x").expect("file");

        let profiles = scan_profiles(home.path());
        let summary: Vec<_> = profiles
            .iter()
            .map(|p| (p.provider, p.folder.as_str(), p.is_default, p.signed_in))
            .collect();
        assert_eq!(
            summary,
            [
                ("claude", ".claude", true, true),
                ("claude", ".claude-work", false, false),
                ("codex", ".codex-personal", false, true),
                ("gemini", ".gemini", true, true),
                ("gemini", ".gemini-flat", false, false),
                ("gemini", ".gemini-work", false, true),
            ]
        );
        assert_eq!(profiles[0].config_dir, None);
        let work = profiles[1].config_dir.as_deref().expect("dir");
        assert!(Path::new(work).is_absolute());
        let json = serde_json::to_string(&profiles).expect("json");
        assert!(!json.contains(secret));
    }

    /// S1: a symbolic link named like a profile is not followed.
    #[cfg(unix)]
    #[test]
    fn profile_scan_ignores_symlinked_folders() {
        let home = tempfile::tempdir().expect("home");
        let elsewhere = tempfile::tempdir().expect("elsewhere");
        std::fs::write(elsewhere.path().join(".credentials.json"), "x").expect("file");
        std::os::unix::fs::symlink(elsewhere.path(), home.path().join(".claude-linked"))
            .expect("link");
        assert!(scan_profiles(home.path()).is_empty());
    }

    /// S2: an LLM server on 8080 is not offered as speech-to-text.
    #[tokio::test]
    async fn an_llm_server_on_an_audio_port_is_not_speech_to_text() {
        use axum::{routing::get, Json, Router};
        let app = Router::new().route(
            "/v1/models",
            get(|| async { Json(serde_json::json!({"data": [{"id": "qwen2.5-7b"}]})) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let targets = DiscoveryTargets {
            llama_server_url: format!("http://127.0.0.1:{port}"),
            audio_ports: vec![port],
            ..DiscoveryTargets::offline()
        };
        let found = discover(&targets).await;
        assert!(found
            .local_servers
            .iter()
            .any(|server| server.kind == "llama_server" && server.reachable));
        assert_eq!(found.audio_servers[0].role_hint, "llm");
    }
}
