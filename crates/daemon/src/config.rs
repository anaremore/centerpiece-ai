use std::{
    env, fs,
    net::SocketAddr,
    path::PathBuf,
    time::Duration,
};

use anyhow::{bail, ensure, Context};
use core_api::{
    ActiveVoice, DetectedVoice, ManagedByConfig, PairingConfig, VaultSettings, VoiceEndpoint,
    VoiceSource,
};
use core_audio::{EnergyVad, LocalHttpAsrConfig, LocalHttpTtsConfig, MAX_CAPTURE_TTL_DAYS};
use core_heartbeat::{validate_ntfy_endpoint, NtfyConfig};
use core_router::{
    is_local_model_installed, list_local_models, local_models_client, pick_installed_local_model,
    validate_cloud_endpoint, validate_local_endpoint, validate_local_model_tag,
    validate_ollama_keep_alive, CloudProviderConfig, CloudProviderKind, FailoverCloudDispatcher,
    LocalBackendKind, LocalProviderConfig, RouterConfig, SubscriptionCliCloudDispatcher,
    SubscriptionCliConfig, SubscriptionCliProvider, DEFAULT_OLLAMA_KEEP_ALIVE,
    DEFAULT_OLLAMA_NUM_CTX, OLLAMA_NUM_CTX_RANGE,
};
use core_types::{env_var_name, AppConfig, DEFAULT_DOMAIN, SLUG};
use serde::Deserialize;
use toml::{Table, Value};
use zeroize::Zeroizing;

use crate::{
    background::Periods,
    integrations::{
        CaldavSection, DropFolderSection, ImapSection, Integrations, JmapSection, LocalRepoSection,
        McpServerSection,
        SimplefinSection, WebhookSection,
    },
    secrets::read_secret,
};

/// Validated settings from `config.toml` and the environment.
///
/// The file holds the keys of [`AppConfig`] at the top level and those of [`DaemonSection`] under
/// `[daemon]`. It never contains secrets, only paths to files that do.
pub struct Config {
    pub app: AppConfig,
    pub daemon: DaemonSection,
    pub bind: SocketAddr,
    pub data_dir: PathBuf,
    /// `None` means: use the generated `<data_dir>/bootstrap.token`.
    pub token: Option<Zeroizing<String>>,
    pub router: RouterConfig,
    /// Whether `local_llm_model` is in the file. If not, a missing default may be replaced by an
    /// installed model at start ([`check_local_model`]).
    pub local_model_explicit: bool,
    pub cloud_cli: CloudCli,
    pub integrations: Integrations,
    /// Local speech-to-text for voice memos. `None` leaves them off (`503 audio_unavailable`).
    pub audio: Option<AudioSettings>,
    /// Local text-to-speech for spoken replies (Issue #11b). `None` leaves them off
    /// (`503 tts_unavailable`).
    pub tts: Option<LocalHttpTtsConfig>,
    /// Redacted push notifications for new insights. `None` sends none.
    pub push: Option<NtfyConfig>,
    /// `[daemon.push] notify_on_cloud_exhausted`: also one push per cooldown window when every
    /// cloud profile is cooling down (Issue #12c). Off unless opted in.
    pub notify_on_cloud_exhausted: bool,
    /// The settings this file (or the environment) pins. They win over the web app's (ADR-014).
    pub managed: ManagedByConfig,
    /// Validated `daemon.quota_probe_cmd`. `None`: no external quota probe is ever spawned.
    pub quota_probe: Option<core_api::QuotaProbeCommand>,
}

/// Validated `[daemon.audio]`.
#[derive(Debug, Clone)]
pub struct AudioSettings {
    pub asr: LocalHttpAsrConfig,
    pub vad: EnergyVad,
    pub capture_ttl_hours: u32,
}

/// Which subscription CLI to use as the cloud model (ADR-012). It takes precedence over
/// `[daemon.cloud]`.
pub enum CloudCli {
    Off,
    /// Use this one, even if it does not seem to be installed. Falling back to an API key would spend
    /// money without being asked.
    Fixed(Box<SubscriptionCliCloudDispatcher>),
    /// Use the first one that is installed, or else `[daemon.cloud]`.
    Auto,
    /// `[[daemon.cloud_cli_profiles]]`: several accounts, tried in order when one reaches a usage
    /// limit. Used even if none seems installed, like `Fixed`.
    Profiles(Vec<SubscriptionCliCloudDispatcher>),
    /// The failover profiles saved in the web app's settings (ADR-014 layer 2).
    Vault(std::sync::Arc<dyn core_router::CloudDispatcher>),
}

/// A subscription CLI named in a profile. `auto` makes no sense there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliProviderName {
    Claude,
    Codex,
    Gemini,
}

impl From<CliProviderName> for SubscriptionCliProvider {
    fn from(name: CliProviderName) -> Self {
        match name {
            CliProviderName::Claude => Self::Claude,
            CliProviderName::Codex => Self::Codex,
            CliProviderName::Gemini => Self::Gemini,
        }
    }
}

/// One `[[daemon.cloud_cli_profiles]]` entry: a signed-in account of a subscription CLI.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudCliProfileSection {
    pub provider: CliProviderName,
    /// Name in logs and `check-config`. Defaults to `<provider>-<position>`.
    pub label: Option<String>,
    pub model: Option<String>,
    /// Name or absolute path of the CLI, if it is not found otherwise.
    pub path: Option<PathBuf>,
    /// Absolute path of this account's own CLI directory, passed as `CLAUDE_CONFIG_DIR`,
    /// `CODEX_HOME` or `GEMINI_CLI_HOME`. Without it the CLI's usual sign-in is used.
    pub config_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudCliChoice {
    Claude,
    Codex,
    Gemini,
    Auto,
}

/// `[daemon] master_key_store`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MasterKeyStore {
    #[default]
    Auto,
    Keyring,
    File,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonSection {
    /// `https` base URL of the web app that a remote device loads when it pairs.
    pub app_url: String,
    /// File with the database master key. Setting it keeps the key in this file, never in the OS
    /// credential store.
    pub master_key_file: Option<PathBuf>,
    /// Where the master key is kept: `auto` (the OS credential store where there is one, else the
    /// file), `keyring` (the OS credential store, or refuse to start) or `file`.
    pub master_key_store: MasterKeyStore,
    /// File with the access token for scripts and the CLI. Without this or the `BOOTSTRAP_TOKEN`
    /// variable, one is generated once into `<data_dir>/bootstrap.token` and kept across restarts
    /// (`serve --rotate-token` replaces it).
    pub bootstrap_token_file: Option<PathBuf>,
    pub local_llm_backend: LocalBackendKind,
    /// Issue #74: Ollama `options.num_ctx` for every chat request (2048 to 262144). Without it the
    /// daemon sizes it to the GPU at start (`core_router::ollama_num_ctx_for_memory`: 32768 from
    /// 24 GiB, 16384 from 12 GiB, else 12288; 16384 when the GPU is unknown).
    pub local_num_ctx: Option<u32>,
    /// Issue #74: Ollama `keep_alive` for every chat request: seconds (`"-1"` keeps the model
    /// loaded) or a duration such as `"30m"` (the default) or `"1h"`.
    pub local_keep_alive: Option<String>,
    /// Local Ollama embedding model for semantic memory recall (Issue #41), such as
    /// `nomic-embed-text`. Used only if that loopback server has it installed; without it, the
    /// first installed of the preferred embedding families is used, and with none, recall stays
    /// lexical. Never a cloud tag.
    pub local_embedding_model: Option<String>,
    /// Issue #80 (ADR-050): while nobody is chatting, ask the **local** model (never the cloud)
    /// whether pairs of memories in the same domain say the same thing or contradict each other,
    /// at most 20 pairs per 5 minutes, and list what it finds under "Possible conflicts" for the
    /// user to settle. Never changes a memory by itself. Off by default.
    pub enable_contradiction_judge: bool,
    /// Issue #99 (`ADR-060`): a dedicated local Ollama model for the Stage 3 intent router (for
    /// example a tiny classifier). Unset (the default): the local chat model answers it, with
    /// thinking off, temperature 0 and at most 48 tokens, within 800 ms. Always the loopback
    /// Ollama server; never a cloud tag.
    pub intent_router_model: Option<String>,
    /// Issue #99: run `intent_router_model` on the CPU only (`num_gpu: 0`), so it never takes VRAM
    /// from the chat model. Off by default.
    pub intent_router_cpu_only: bool,
    pub cloud: Option<CloudSection>,
    /// Signed-in CLI to use as the cloud model. Needs no API key.
    pub cloud_cli_provider: Option<CloudCliChoice>,
    pub cloud_cli_model: Option<String>,
    /// Name or absolute path of the CLI, if it is not found otherwise.
    pub cloud_cli_path: Option<PathBuf>,
    /// Several CLI accounts in failover order. Cannot be combined with `cloud_cli_provider`.
    pub cloud_cli_profiles: Vec<CloudCliProfileSection>,
    /// When every subscription CLI profile is cooling down, use the pay-per-token
    /// `[daemon.cloud]` API instead, within `monthly_cloud_budget_usd` and never with tools.
    /// Off by default: it spends money.
    pub allow_paid_api_fallback: bool,
    /// How often to look for due jobs and to check the heartbeat rules.
    pub tick_secs: u64,
    pub drop_folder_scan_secs: u64,
    pub webhooks: Vec<WebhookSection>,
    pub drop_folders: Vec<DropFolderSection>,
    /// Issue #76: strictly read-only local folders and git checkouts.
    pub local_repos: Vec<LocalRepoSection>,
    pub caldav: Vec<CaldavSection>,
    pub simplefin: Vec<SimplefinSection>,
    pub jmap: Vec<JmapSection>,
    pub imap: Vec<ImapSection>,
    pub mcp_servers: Vec<McpServerSection>,
    /// Local speech-to-text server for voice memos. Off unless present.
    pub audio: Option<AudioSection>,
    /// `ntfy` server for push notifications about new insights. Off unless present.
    pub push: Option<PushSection>,
    /// Issue #63a (`ADR-040`): an owner-supplied program, as `[absolute path, args...]`, whose
    /// JSON on stdout reports each CLI profile's remaining subscription quota for the Usage view.
    /// Off unless present: nothing is ever spawned without it. Run with an allowlisted environment, a
    /// 3 s timeout and a 16 KiB output cap, at most once a minute; anything malformed is ignored.
    pub quota_probe_cmd: Option<Vec<String>>,
    /// Issue #86 (ADR-052): LAN-direct for paired devices at home. Off unless `enabled = true`.
    pub lan: LanSection,
    /// Issue #97b (`ADR-059`): the provider of the daemon's `web__search`.
    pub web_search: WebSearchSection,
    /// Issue #116 (`ADR-073`): optional local `librespot` path and LAN audio port for voice satellites.
    pub satellites: SatellitesSection,
}

/// `[daemon.satellites]`: optional settings for ESPHome voice satellites and their local
/// `librespot` Spotify Connect audio bridge (embedded pure-Rust by default, with optional
/// external binary override; never auto-downloaded).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SatellitesSection {
    /// Optional explicit path to an external `librespot` binary. When omitted, the daemon uses its
    /// built-in pure-Rust `librespot` receiver (or searches `PATH` when built without
    /// `embedded-spotify-bridge`).
    pub librespot_path: Option<PathBuf>,
    /// Fixed port (`>= 1024`) for the LAN-only RAM audio stream HTTP server, or `0` for ephemeral.
    pub audio_port: u16,
}

/// `[daemon.web_search]`: an optional self-hosted SearXNG for `web__search`. It pins the address
/// over one saved in Settings. Only `http://` on loopback (`127.0.0.1`, `[::1]`, `localhost`) or
/// `http(s)://` on a private LAN IP literal, with an explicit port of 1024 or higher
/// (`core_api::parse_searxng_url`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebSearchSection {
    pub searxng_url: Option<String>,
}

/// `[daemon.lan]`: a TLS WebSocket listener on this machine's RFC 1918 / ULA addresses only,
/// speaking the same `core-e2ee` session as the relay, plus a zero-PII mDNS beacon. Never a
/// plaintext API, never a public address.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LanSection {
    pub enabled: bool,
    /// TCP port on each LAN address (1024 or higher). Devices find it by mDNS.
    pub port: u16,
}

impl Default for LanSection {
    fn default() -> Self {
        Self {
            enabled: false,
            port: core_api::DEFAULT_LAN_PORT,
        }
    }
}

impl Default for DaemonSection {
    fn default() -> Self {
        Self {
            app_url: format!("https://{DEFAULT_DOMAIN}"),
            master_key_file: None,
            master_key_store: MasterKeyStore::Auto,
            bootstrap_token_file: None,
            // Matches the default URL in `AppConfig`.
            local_llm_backend: LocalBackendKind::Ollama,
            local_num_ctx: None,
            local_keep_alive: None,
            local_embedding_model: None,
            enable_contradiction_judge: false,
            intent_router_model: None,
            intent_router_cpu_only: false,
            cloud: None,
            cloud_cli_provider: None,
            cloud_cli_model: None,
            cloud_cli_path: None,
            cloud_cli_profiles: Vec::new(),
            allow_paid_api_fallback: false,
            tick_secs: 30,
            drop_folder_scan_secs: 300,
            webhooks: Vec::new(),
            drop_folders: Vec::new(),
            local_repos: Vec::new(),
            caldav: Vec::new(),
            simplefin: Vec::new(),
            jmap: Vec::new(),
            imap: Vec::new(),
            mcp_servers: Vec::new(),
            audio: None,
            push: None,
            quota_probe_cmd: None,
            lan: LanSection::default(),
            web_search: WebSearchSection::default(),
            satellites: SatellitesSection::default(),
        }
    }
}

/// `[daemon.push]`: an `ntfy` server for push notifications about new insights.
///
/// Every notification passes the `TaintedContext -> CloudCleared` gate against the live privacy
/// policy; one that does not clear is sent as a redacted alert without its title or body. Only
/// `trusted_local_sink = true` on a loopback server skips the gate, for an `ntfy` that forwards
/// nowhere.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushSection {
    /// `https://` for any other host, `http://` allowed on loopback only.
    pub base_url: String,
    /// On public servers the topic name is all that protects it, so it is never printed.
    pub topic: String,
    /// File with the bearer token of a protected topic.
    pub token_file: Option<PathBuf>,
    #[serde(default)]
    pub trusted_local_sink: bool,
    /// One metadata-only push ("All cloud profiles are cooling down; answers are running
    /// locally.") per cooldown window when every cloud profile is cooling down. Off by default,
    /// so nobody gets a notification they did not ask for.
    #[serde(default)]
    pub notify_on_cloud_exhausted: bool,
}

impl PushSection {
    fn settings(&self) -> anyhow::Result<NtfyConfig> {
        let (base_url, topic) = (self.base_url.trim(), self.topic.trim());
        let (_, loopback) = validate_ntfy_endpoint(base_url, topic)?;
        ensure!(
            loopback || !self.trusted_local_sink,
            "trusted_local_sink is only allowed for an ntfy server on this machine"
        );
        let mut config = NtfyConfig::new(base_url, topic);
        if let Some(path) = &self.token_file {
            config = config.with_bearer_token(read_secret(path)?.as_str());
        }
        if self.trusted_local_sink {
            config = config.with_trusted_local_sink();
        }
        Ok(config)
    }
}

/// `[daemon.audio]`: an OpenAI-compatible `/v1/audio/transcriptions` server on this machine, such as
/// `whisper-server`, `speaches`, `parakeet-mlx` or `LocalAI`. The owner installs and starts it, with
/// weights of their choosing; the daemon downloads nothing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudioSection {
    /// Base URL without `/v1`, such as `http://127.0.0.1:8080`. Must be loopback.
    pub stt_base_url: String,
    #[serde(default = "default_stt_model")]
    pub model: String,
    /// RMS level above which a frame counts as speech, `(0, 1]`.
    pub vad_rms_threshold: Option<f32>,
    /// How long transcripts wait for consolidation. Defaults to `raw_capture_ttl_hours`.
    pub capture_ttl_hours: Option<u32>,
    /// Spoken replies (Issue #11b): an OpenAI-compatible `/v1/audio/speech` server on this
    /// machine (`Kokoro-FastAPI`, `speaches`, `Piper`), without `/v1`. Must be loopback.
    pub tts_base_url: Option<String>,
    pub tts_model: Option<String>,
    pub tts_voice: Option<String>,
    pub tts_speed: Option<f32>,
}

fn default_stt_model() -> String {
    "whisper-1".to_owned()
}

impl AudioSection {
    fn tts(&self) -> anyhow::Result<Option<LocalHttpTtsConfig>> {
        let Some(url) = &self.tts_base_url else {
            return Ok(None);
        };
        let mut tts = LocalHttpTtsConfig::new(url.trim());
        if let Some(model) = &self.tts_model {
            tts.model = model.trim().to_owned();
        }
        if let Some(voice) = &self.tts_voice {
            tts.voice = voice.trim().to_owned();
        }
        if let Some(speed) = self.tts_speed {
            tts.speed = speed;
        }
        tts.validate()?;
        Ok(Some(tts))
    }

    fn settings(&self, default_ttl_hours: u32) -> anyhow::Result<AudioSettings> {
        let asr = LocalHttpAsrConfig::new(self.stt_base_url.trim(), self.model.trim());
        asr.validate()?;
        let vad = match self.vad_rms_threshold {
            Some(threshold) => EnergyVad::new(threshold)?,
            None => EnergyVad::default(),
        };
        let capture_ttl_hours = self.capture_ttl_hours.unwrap_or(default_ttl_hours);
        let max_hours = u32::try_from(MAX_CAPTURE_TTL_DAYS * 24).unwrap_or(u32::MAX);
        ensure!(
            (1..=max_hours).contains(&capture_ttl_hours),
            "capture_ttl_hours must be 1 to {max_hours}"
        );
        Ok(AudioSettings {
            asr,
            vad,
            capture_ttl_hours,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudSection {
    pub kind: CloudProviderKind,
    pub base_url: String,
    pub model: String,
    /// File with the API key, unless the `CLOUD_API_KEY` variable is set.
    pub api_key_file: Option<PathBuf>,
    pub input_cost_per_million_usd: Option<f64>,
    pub output_cost_per_million_usd: Option<f64>,
}

/// Command-line settings, which win over the file.
#[derive(Debug, Default, clap::Args)]
pub struct Overrides {
    /// Configuration file. The default one may be missing, a file named here may not.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Loopback address to listen on.
    #[arg(long)]
    pub bind: Option<String>,
    /// Directory for the database.
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
}

impl Config {
    pub fn load(overrides: &Overrides) -> anyhow::Result<Self> {
        let path = overrides
            .config
            .clone()
            .unwrap_or_else(core_types::config_file_path);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err)
                if err.kind() == std::io::ErrorKind::NotFound && overrides.config.is_none() =>
            {
                String::new()
            }
            Err(err) => return Err(err).with_context(|| format!("cannot read {}", path.display())),
        };
        Self::parse(&text, overrides, |suffix| {
            env::var(env_var_name(suffix))
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
        .with_context(|| format!("invalid configuration ({})", path.display()))
    }

    fn parse(
        text: &str,
        overrides: &Overrides,
        env: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Self> {
        let mut table: Table = text.parse()?;
        let local_model_explicit = table.contains_key("local_llm_model");
        let daemon = table
            .remove("daemon")
            .unwrap_or_else(|| Value::Table(Table::new()));
        let backend_explicit = daemon
            .as_table()
            .is_some_and(|daemon| daemon.contains_key("local_llm_backend"));
        let local_pinned = local_model_explicit
            || table.contains_key("local_llm_base_url")
            || backend_explicit;
        let privacy_pinned = table.contains_key("preset") || table.contains_key("privacy");
        let daemon: DaemonSection = daemon.try_into().context("in [daemon]")?;
        let app: AppConfig = Value::Table(table).try_into()?;

        let bind = overrides.bind.as_ref().unwrap_or(&app.bind_addr);
        let bind: SocketAddr = bind
            .parse()
            .with_context(|| format!("bind address {bind:?} is not IP:PORT"))?;
        // The API is plain HTTP. Other machines connect through the encrypted relay protocol.
        ensure!(
            bind.ip().is_loopback(),
            "refusing to listen on {bind}: only loopback addresses are allowed"
        );
        let pairing = PairingConfig {
            app_url: daemon.app_url.clone(),
            relay_url: app.relay_url.clone(),
        };
        pairing.validate().context(
            "relay_url must be wss:// (or ws:// on this machine) and daemon.app_url must be https://",
        )?;

        let token = match (env("BOOTSTRAP_TOKEN"), &daemon.bootstrap_token_file) {
            (Some(token), _) => Some(Zeroizing::new(token.trim().to_owned())),
            (None, Some(path)) => Some(read_secret(path)?),
            (None, None) => None,
        };
        if let Some(token) = &token {
            core_api::AccessPolicy::new(token, bind)?;
        }

        validate_local_endpoint(&app.local_llm_base_url, false)?;
        validate_local_model_tag(&app.local_llm_model)?;
        if let Some(num_ctx) = daemon.local_num_ctx {
            ensure!(
                OLLAMA_NUM_CTX_RANGE.contains(&num_ctx),
                "daemon.local_num_ctx must be {} to {}",
                OLLAMA_NUM_CTX_RANGE.start(),
                OLLAMA_NUM_CTX_RANGE.end()
            );
        }
        ensure!(
            daemon.lan.port >= 1024,
            "daemon.lan.port must be 1024 or higher"
        );
        ensure!(
            daemon.satellites.audio_port == 0 || daemon.satellites.audio_port >= 1024,
            "daemon.satellites.audio_port must be 0 (ephemeral) or 1024 or higher"
        );
        if let Some(url) = &daemon.web_search.searxng_url {
            let target = core_api::parse_searxng_url(url).context("in [daemon.web_search]")?;
            // Issue #97b Fix R1 (SF-1): include every statically configured daemon/local-service
            // port so collisions fail fast at startup; live ports are checked again on every search.
            let mut own = std::collections::BTreeSet::from([
                bind.port(),
                daemon.lan.port,
                core_api::DEFAULT_LAN_PORT,
                11434,
            ]);
            if let Ok(parsed) = reqwest::Url::parse(&app.local_llm_base_url) {
                if let Some(port) = parsed.port_or_known_default() {
                    own.insert(port);
                }
            }
            if let Some(audio) = &daemon.audio {
                if let Ok(parsed) = reqwest::Url::parse(&audio.stt_base_url) {
                    if let Some(port) = parsed.port_or_known_default() {
                        own.insert(port);
                    }
                }
                if let Some(tts) = &audio.tts_base_url {
                    if let Ok(parsed) = reqwest::Url::parse(tts) {
                        if let Some(port) = parsed.port_or_known_default() {
                            own.insert(port);
                        }
                    }
                }
            }
            target
                .check_reserved(&own)
                .context("in [daemon.web_search]")?;
        }
        if let Some(keep_alive) = &daemon.local_keep_alive {
            validate_ollama_keep_alive(keep_alive.trim()).context("daemon.local_keep_alive")?;
        }
        if let Some(model) = &daemon.local_embedding_model {
            validate_local_model_tag(model).context("daemon.local_embedding_model")?;
        }
        if let Some(model) = &daemon.intent_router_model {
            validate_local_model_tag(model).context("daemon.intent_router_model")?;
        }
        // Issue #99 review (N1): CPU-only is for a dedicated intent model. Without one it would
        // move the shared chat model off the GPU.
        ensure!(
            !daemon.intent_router_cpu_only || daemon.intent_router_model.is_some(),
            "daemon.intent_router_cpu_only needs daemon.intent_router_model"
        );
        let cloud = match &daemon.cloud {
            Some(cloud) => Some(cloud_provider(cloud, &env)?),
            None => None,
        };
        let cloud_cli = cloud_cli(&daemon)?;
        let quota_probe = match &daemon.quota_probe_cmd {
            Some(argv) => Some(
                core_api::QuotaProbeCommand::new(argv)
                    .map_err(anyhow::Error::msg)
                    .context("daemon.quota_probe_cmd")?,
            ),
            None => None,
        };
        ensure!(
            !daemon.allow_paid_api_fallback || daemon.cloud.is_some(),
            "allow_paid_api_fallback needs a [daemon.cloud] API to fall back to"
        );
        for (name, secs) in [
            ("tick_secs", daemon.tick_secs),
            ("drop_folder_scan_secs", daemon.drop_folder_scan_secs),
        ] {
            ensure!((1..=3600).contains(&secs), "{name} must be 1 to 3600");
        }
        let integrations = Integrations::new(
            &daemon.webhooks,
            &daemon.drop_folders,
            &daemon.local_repos,
            &daemon.caldav,
            &daemon.simplefin,
            &daemon.jmap,
            &daemon.imap,
            &daemon.mcp_servers,
            app.raw_capture_ttl_hours,
        )?;
        let audio = daemon
            .audio
            .as_ref()
            .map(|audio| audio.settings(app.raw_capture_ttl_hours))
            .transpose()
            .context("in [daemon.audio]")?;
        let tts = daemon
            .audio
            .as_ref()
            .map(AudioSection::tts)
            .transpose()
            .context("in [daemon.audio]")?
            .flatten();
        let push = daemon
            .push
            .as_ref()
            .map(PushSection::settings)
            .transpose()
            .context("in [daemon.push]")?;
        let notify_on_cloud_exhausted = daemon
            .push
            .as_ref()
            .is_some_and(|push| push.notify_on_cloud_exhausted);
        let router = RouterConfig {
            local: LocalProviderConfig {
                backend: daemon.local_llm_backend,
                base_url: app.local_llm_base_url.clone(),
                model: app.local_llm_model.clone(),
                ollama_keep_alive: daemon.local_keep_alive.as_deref().map_or_else(
                    || DEFAULT_OLLAMA_KEEP_ALIVE.to_owned(),
                    |k| k.trim().to_owned(),
                ),
                ollama_num_ctx: daemon.local_num_ctx.unwrap_or(DEFAULT_OLLAMA_NUM_CTX),
                ..LocalProviderConfig::default()
            },
            cloud,
            ..RouterConfig::default()
        };

        let data_dir = overrides
            .data_dir
            .clone()
            .or_else(|| app.data_dir.clone())
            .unwrap_or_else(core_types::data_dir);
        let managed = ManagedByConfig {
            local_model: local_pinned,
            cloud: daemon.cloud.is_some()
                || daemon.cloud_cli_provider.is_some()
                || !daemon.cloud_cli_profiles.is_empty(),
            privacy: privacy_pinned,
            audio: daemon.audio.is_some(),
            relay: app.relay_url.is_some(),
        };
        Ok(Self {
            app,
            daemon,
            bind,
            data_dir,
            token,
            router,
            local_model_explicit,
            cloud_cli,
            integrations,
            audio,
            tts,
            push,
            notify_on_cloud_exhausted,
            managed,
            quota_probe,
        })
    }

    /// Applies the settings saved in the web app (ADR-014 layer 2) to everything this file does not
    /// pin. A saved setting that is no longer usable is left out, with the reason in the result;
    /// the daemon still starts.
    pub fn apply_vault(&mut self, settings: &VaultSettings) -> Vec<String> {
        let mut skipped = Vec::new();
        if !self.managed.local_model {
            if let Some(local) = settings.local_config(&self.router.local) {
                let valid = validate_local_endpoint(&local.base_url, false)
                    .and_then(|_| validate_local_model_tag(&local.model));
                match valid {
                    Ok(_) => {
                        self.local_model_explicit |= settings.local_llm_model.is_some();
                        self.router.local = local;
                    }
                    Err(err) => skipped.push(format!("saved local model: {err}")),
                }
            }
        }
        if !self.managed.cloud {
            match settings.cloud_dispatcher() {
                Ok(Some(Some(dispatcher))) => self.cloud_cli = CloudCli::Vault(dispatcher),
                Ok(Some(None)) => self.cloud_cli = CloudCli::Off,
                Ok(None) => {}
                Err(err) => skipped.push(format!("saved CLI profiles: {err}")),
            }
        }
        if !self.managed.audio {
            if let Some(url) = &settings.audio_stt_base_url {
                match stt_settings(url, self.app.raw_capture_ttl_hours) {
                    Ok(audio) => self.audio = Some(audio),
                    Err(err) => skipped.push(format!("saved speech-to-text: {err:#}")),
                }
            }
            if let Some(url) = &settings.audio_tts_base_url {
                let mut tts = LocalHttpTtsConfig::new(url.trim());
                if let Some(voice) = &settings.tts_voice {
                    let trimmed = voice.trim();
                    match core_voice::validate_kokoro_voice_id(trimmed, None) {
                        Ok(()) => tts.voice = trimmed.to_owned(),
                        Err(err) => skipped.push(format!("saved TTS voice: {err}")),
                    }
                }
                if let Some(speed) = settings.tts_speed {
                    match core_voice::validate_kokoro_speed(speed) {
                        Ok(valid) => tts.speed = valid,
                        Err(err) => skipped.push(format!("saved TTS speed: {err}")),
                    }
                }
                match tts.validate() {
                    Ok(_) => self.tts = Some(tts),
                    Err(err) => skipped.push(format!("saved text-to-speech: {err}")),
                }
            }
        }
        // Issue #42: the relay saved in Settings → Devices, checked again by the rules of
        // `core-e2ee`, so that a remote `ws://` never reaches the relay client.
        if !self.managed.relay {
            if let Some(url) = &settings.relay_url {
                let pairing = PairingConfig {
                    app_url: self.daemon.app_url.clone(),
                    relay_url: Some(url.trim().trim_end_matches('/').to_owned()),
                };
                match pairing.validate() {
                    Ok(()) => self.app.relay_url = pairing.relay_url,
                    Err(_) => skipped.push(
                        "saved relay: it must be wss:// (or ws:// on this machine)".to_owned(),
                    ),
                }
            }
        }
        skipped
    }

    /// Which speech endpoints this file (or the environment) sets. Read before
    /// [`Self::apply_vault`], so that the web app's can be told apart.
    pub fn voice_from_file(&self) -> VoiceFromFile {
        VoiceFromFile {
            stt: self.audio.is_some(),
            tts: self.tts.is_some(),
        }
    }

    /// Whether a speech endpoint is still unset after this file and the saved settings, so that
    /// detection is worth running.
    pub fn voice_unset(&self) -> bool {
        self.audio.is_none() || self.tts.is_none()
    }

    /// ADR-014 layer 3 for voice (Issue #16b): a speech server found running on loopback fills
    /// only an endpoint that neither this file nor the web app sets. Returns what is in use and
    /// where each came from; a detected server that is not usable is left out, with the reason.
    pub fn apply_detected_voice(
        &mut self,
        detected: &DetectedVoice,
        from_file: VoiceFromFile,
    ) -> (ActiveVoice, Vec<String>) {
        let mut skipped = Vec::new();
        let found = ActiveVoice::detected(detected);
        let mut voice = ActiveVoice::default();
        let source = |file: bool| {
            if file {
                VoiceSource::Config
            } else {
                VoiceSource::Settings
            }
        };
        match (&self.audio, &detected.stt) {
            (Some(audio), _) => {
                voice.stt = Some(VoiceEndpoint {
                    base_url: audio.asr.base_url.clone(),
                    source: source(from_file.stt),
                    server: None,
                });
            }
            (None, Some(server)) => {
                match stt_settings(&server.base_url, self.app.raw_capture_ttl_hours) {
                    Ok(audio) => {
                        self.audio = Some(audio);
                        voice.stt = found.stt;
                    }
                    Err(err) => skipped.push(format!("detected speech-to-text: {err:#}")),
                }
            }
            (None, None) => {}
        }
        match (&self.tts, &detected.tts) {
            (Some(tts), _) => {
                voice.tts = Some(VoiceEndpoint {
                    base_url: tts.base_url.clone(),
                    source: source(from_file.tts),
                    server: None,
                });
            }
            (None, Some(server)) => {
                let tts = LocalHttpTtsConfig::new(server.base_url.as_str());
                match tts.validate() {
                    Ok(_) => {
                        self.tts = Some(tts);
                        voice.tts = found.tts;
                    }
                    Err(err) => skipped.push(format!("detected text-to-speech: {err}")),
                }
            }
            (None, None) => {}
        }
        (voice, skipped)
    }

    pub fn periods(&self) -> Periods {
        Periods {
            tick: Duration::from_secs(self.daemon.tick_secs),
            drop_folder_scan: Duration::from_secs(self.daemon.drop_folder_scan_secs),
        }
    }

    pub fn database(&self) -> PathBuf {
        self.data_dir.join(format!("{SLUG}.db"))
    }

    /// Kept apart from the data directory, so that a copy of the data alone stays unreadable.
    pub fn master_key_file(&self) -> PathBuf {
        self.daemon
            .master_key_file
            .clone()
            .unwrap_or_else(|| core_types::config_dir().join("master.key"))
    }

    /// Where the master key lives, from `master_key_file` and `master_key_store`.
    pub fn master_key_location(&self) -> crate::keystore::KeyLocation {
        use crate::keystore::KeyLocation;
        let file = self.master_key_file();
        match (self.daemon.master_key_store, self.daemon.master_key_file.is_some()) {
            // A key file named in the configuration is where the key is: never the OS store.
            (MasterKeyStore::File, _) | (MasterKeyStore::Auto, true) => KeyLocation::File(file),
            (MasterKeyStore::Auto, false) => KeyLocation::Keyring {
                account: crate::keystore::keyring_account(&self.database()),
                file,
                required: false,
            },
            (MasterKeyStore::Keyring, _) => KeyLocation::Keyring {
                account: crate::keystore::keyring_account(&self.database()),
                file,
                required: true,
            },
        }
    }

    /// The sealed copy of the master key that `recovery-kit` writes.
    pub fn recovery_kit_file(&self) -> PathBuf {
        self.data_dir.join("recovery_kit.enc")
    }

    /// Where the generated access token is kept for the user, `<daemon> open` and scripts.
    pub fn generated_token_file(&self) -> PathBuf {
        self.data_dir.join("bootstrap.token")
    }
}

/// Which speech endpoints `config.toml` or the environment sets ([`Config::voice_from_file`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VoiceFromFile {
    pub stt: bool,
    pub tts: bool,
}

/// `[daemon.audio]` defaults for a loopback speech-to-text server chosen in the web app.
pub fn stt_settings(base_url: &str, default_ttl_hours: u32) -> anyhow::Result<AudioSettings> {
    AudioSection {
        stt_base_url: base_url.to_owned(),
        model: default_stt_model(),
        vad_rms_threshold: None,
        capture_ttl_hours: None,
        tts_base_url: None,
        tts_model: None,
        tts_voice: None,
        tts_speed: None,
    }
    .settings(default_ttl_hours)
}

fn cloud_cli(daemon: &DaemonSection) -> anyhow::Result<CloudCli> {
    if !daemon.cloud_cli_profiles.is_empty() {
        ensure!(
            daemon.cloud_cli_provider.is_none()
                && daemon.cloud_cli_model.is_none()
                && daemon.cloud_cli_path.is_none(),
            "use either cloud_cli_profiles or cloud_cli_provider/cloud_cli_model/cloud_cli_path, \
             not both"
        );
        return cloud_cli_profiles(&daemon.cloud_cli_profiles).map(CloudCli::Profiles);
    }
    let provider = match daemon.cloud_cli_provider {
        Some(CloudCliChoice::Claude) => SubscriptionCliProvider::Claude,
        Some(CloudCliChoice::Codex) => SubscriptionCliProvider::Codex,
        Some(CloudCliChoice::Gemini) => SubscriptionCliProvider::Gemini,
        choice => {
            if daemon.cloud_cli_model.is_some() || daemon.cloud_cli_path.is_some() {
                bail!("cloud_cli_model and cloud_cli_path need a cloud_cli_provider other than auto");
            }
            return Ok(match choice {
                Some(_) => CloudCli::Auto,
                None => CloudCli::Off,
            });
        }
    };
    let mut config = SubscriptionCliConfig::new(provider);
    if let Some(model) = &daemon.cloud_cli_model {
        config = config.with_model(model);
    }
    if let Some(path) = &daemon.cloud_cli_path {
        config = config.with_executable(path);
    }
    let dispatcher = SubscriptionCliCloudDispatcher::new(config)?;
    Ok(CloudCli::Fixed(Box::new(dispatcher)))
}

fn cloud_cli_profiles(
    sections: &[CloudCliProfileSection],
) -> anyhow::Result<Vec<SubscriptionCliCloudDispatcher>> {
    let mut labels = std::collections::BTreeSet::new();
    let mut profiles = Vec::new();
    for (index, section) in sections.iter().enumerate() {
        let provider = SubscriptionCliProvider::from(section.provider);
        let label = section
            .label
            .clone()
            .unwrap_or_else(|| format!("{}-{}", provider.default_executable(), index + 1));
        let mut config = SubscriptionCliConfig::new(provider).with_label(&label);
        if let Some(model) = &section.model {
            config = config.with_model(model);
        }
        if let Some(path) = &section.path {
            config = config.with_executable(path);
        }
        if let Some(dir) = &section.config_dir {
            config = config.with_config_dir(dir);
        }
        let profile = SubscriptionCliCloudDispatcher::new(config)
            .with_context(|| format!("in cloud_cli_profiles entry {}", index + 1))?;
        ensure!(
            labels.insert(label.clone()),
            "cloud_cli_profiles label {label:?} is used twice"
        );
        profiles.push(profile);
    }
    // Checks the count the same way the daemon will build it.
    FailoverCloudDispatcher::new(profiles.clone())?;
    Ok(profiles)
}

/// What the local server says about the configured local model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalModelCheck {
    /// The server did not answer, or not usefully. Nothing is changed and nothing fails.
    Unreachable,
    Installed,
    /// Not installed and not chosen in the file: `picked` is used instead.
    Replaced {
        picked: String,
    },
    /// Not installed, and either chosen in the file or nothing suitable is installed.
    Missing {
        installed: Vec<String>,
    },
}

/// Asks the local server (loopback only, 3 s) whether `local.model` is installed.
pub async fn check_local_model(local: &LocalProviderConfig, explicit: bool) -> LocalModelCheck {
    let Ok(client) = local_models_client() else {
        return LocalModelCheck::Unreachable;
    };
    let Ok(installed) = list_local_models(&client, local).await else {
        return LocalModelCheck::Unreachable;
    };
    if installed.is_empty() {
        return LocalModelCheck::Missing {
            installed: Vec::new(),
        };
    }
    if is_local_model_installed(&installed, &local.model) {
        return LocalModelCheck::Installed;
    }
    match pick_installed_local_model(&installed, &local.model) {
        Some(picked) if !explicit => LocalModelCheck::Replaced { picked },
        _ => LocalModelCheck::Missing {
            installed: installed.into_iter().map(|info| info.name).collect(),
        },
    }
}

fn cloud_provider(
    section: &CloudSection,
    env: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<CloudProviderConfig> {
    validate_cloud_endpoint(&section.base_url)?;
    let key = match (env("CLOUD_API_KEY"), &section.api_key_file) {
        (Some(key), _) => Zeroizing::new(key.trim().to_owned()),
        (None, Some(path)) => read_secret(path)?,
        (None, None) => anyhow::bail!(
            "[daemon.cloud] needs an API key: set {} or api_key_file",
            env_var_name("CLOUD_API_KEY")
        ),
    };
    let mut cloud = CloudProviderConfig::new(
        section.kind,
        &section.base_url,
        &section.model,
        key.as_str(),
    );
    if let Some(cost) = section.input_cost_per_million_usd {
        cloud.input_cost_per_million_usd = cost;
    }
    if let Some(cost) = section.output_cost_per_million_usd {
        cloud.output_cost_per_million_usd = cost;
    }
    Ok(cloud)
}

#[cfg(test)]
mod tests {
    use core_types::{DomainTag, PrivacyPolicy, PrivacyPreset, TrustTaint};

    use super::*;

    fn parse(text: &str) -> anyhow::Result<Config> {
        Config::parse(text, &Overrides::default(), |_| None)
    }

    /// Issue #86: LAN-direct is off unless asked for, and its section is strict.
    #[test]
    fn lan_direct_is_opt_in_with_a_checked_port() {
        let config = parse("").expect("defaults");
        assert!(!config.daemon.lan.enabled);
        assert_eq!(config.daemon.lan.port, core_api::DEFAULT_LAN_PORT);
        let on = parse("[daemon.lan]
enabled = true
port = 50000").expect("on");
        assert!(on.daemon.lan.enabled);
        assert_eq!(on.daemon.lan.port, 50000);
        for bad in [
            "[daemon.lan]
port = 0",
            "[daemon.lan]
port = 80",
            "[daemon.lan]
bind = \"0.0.0.0\"",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// Issue #97b: `[daemon.web_search] searxng_url` is optional and strict: loopback or a LAN IP
    /// literal with an explicit port of 1024 or higher, never the daemon's own ports.
    #[test]
    fn searxng_url_is_optional_and_checked() {
        assert!(parse("").expect("defaults").daemon.web_search.searxng_url.is_none());
        for good in ["http://127.0.0.1:8888", "http://localhost:8888/", "http://192.168.1.20:8080/searx"] {
            let text = format!("[daemon.web_search]
searxng_url = \"{good}\"");
            let config = parse(&text).unwrap_or_else(|err| panic!("{good}: {err:#}"));
            assert_eq!(config.daemon.web_search.searxng_url.as_deref(), Some(good));
        }
        for bad in [
            "https://searx.example.org:8888",
            "http://169.254.169.254:8888",
            "http://127.0.0.1",
            "http://127.0.0.1:80",
            "http://127.0.0.1:8420",
            "http://127.0.0.1:47480",
            "http://127.0.0.1:11434",
            "http://u:p@127.0.0.1:8888",
            "http://127.0.0.1:8888/?q=x",
        ] {
            let text = format!("[daemon.web_search]
searxng_url = \"{bad}\"");
            assert!(parse(&text).is_err(), "{bad}");
        }
        assert!(parse("[daemon.web_search]
brave = true").is_err(), "unknown keys are refused");
    }

    #[test]
    fn empty_file_gives_loopback_defaults_without_cloud() {
        let config = parse("").expect("defaults");
        assert_eq!(config.bind.to_string(), "127.0.0.1:8420");
        assert!(config.router.cloud.is_none());
        assert!(config.token.is_none());
        assert!(!config.app.privacy.background_allow_cloud);
    }

    #[test]
    fn push_is_off_by_default_and_validated_when_on() {
        assert!(parse("").expect("defaults").push.is_none());

        let dir = tempfile::tempdir().expect("tempdir");
        let token = dir.path().join("ntfy.token");
        fs::write(
            &token,
            "tk_push_secret
",
        )
        .expect("token");
        let token = format!("token_file = {:?}", token.display().to_string());
        let config = parse(&format!(
            "[daemon.push]
base_url = \"https://ntfy.sh\"
topic = \"alerts_1\"
{token}
"
        ))
        .expect("push");
        assert!(!config.notify_on_cloud_exhausted, "off unless opted in");
        let push = config.push.expect("configured");
        assert_eq!(push.base_url, "https://ntfy.sh");
        assert!(!push.trusted_local_sink);
        assert_eq!(
            push.bearer_token.as_deref().map(String::as_str),
            Some("tk_push_secret")
        );
        assert!(!format!("{push:?}").contains("tk_push_secret"));

        let local = parse(
            "[daemon.push]
base_url = \"http://127.0.0.1:8090\"
topic = \"t\"
trusted_local_sink = true
",
        )
        .expect("trusted local");
        assert!(local.push.expect("configured").trusted_local_sink);

        for bad in [
            "base_url = \"http://ntfy.sh\"
topic = \"t\"",
            "base_url = \"https://ntfy.sh\"
topic = \"a/b\"",
            "base_url = \"https://ntfy.sh\"
topic = \"t\"
trusted_local_sink = true",
            "base_url = \"https://ntfy.sh\"
topic = \"t\"
token = \"inline\"",
            "base_url = \"https://ntfy.sh\"",
        ] {
            assert!(
                parse(&format!(
                    "[daemon.push]
{bad}
"
                ))
                .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_cloud_exhaustion_alert_is_opt_in() {
        assert!(!parse("").expect("defaults").notify_on_cloud_exhausted);
        let config = parse(
            "[daemon.push]
base_url = \"http://127.0.0.1:8090\"
topic = \"t\"
notify_on_cloud_exhausted = true
",
        )
        .expect("opted in");
        assert!(config.notify_on_cloud_exhausted);
        assert!(config.push.is_some());
        assert!(parse(
            "[daemon.push]
base_url = \"http://127.0.0.1:8090\"
topic = \"t\"
notify_on_cloud_exhausted = \"yes\"
",
        )
        .is_err());
    }

    /// Issue #80 (ADR-050): the contradiction judge is opt-in; only a boolean turns it on.
    #[test]
    fn the_contradiction_judge_is_off_unless_turned_on() {
        assert!(!parse("[daemon]").expect("default").daemon.enable_contradiction_judge);
        // Issue #99: the intent router uses the chat model unless a local tag is named.
        let default = parse("[daemon]").expect("default");
        assert_eq!(default.daemon.intent_router_model, None);
        assert!(!default.daemon.intent_router_cpu_only);
        let dedicated = parse("[daemon]
intent_router_model = \"qwen3:0.6b\"
intent_router_cpu_only = true")
            .expect("dedicated");
        assert_eq!(dedicated.daemon.intent_router_model.as_deref(), Some("qwen3:0.6b"));
        assert!(dedicated.daemon.intent_router_cpu_only);
        assert!(parse("[daemon]
intent_router_model = \"gpt-oss:120b-cloud\"").is_err());
        // Review N1: CPU-only without a dedicated model is refused (it would evict the chat
        // model from the GPU).
        let Err(err) = parse("[daemon]
intent_router_cpu_only = true") else {
            panic!("cpu-only without a model must be refused");
        };
        assert!(format!("{err:#}").contains("intent_router_cpu_only"), "{err:#}");
        let on = parse("[daemon]
enable_contradiction_judge = true").expect("on");
        assert!(on.daemon.enable_contradiction_judge);
        assert!(parse("[daemon]
enable_contradiction_judge = \"yes\"").is_err());
    }

    #[test]
    fn a_privacy_preset_takes_effect() {
        let config = parse("preset = \"strict_local\"\n[daemon]").expect("preset");
        let strict = PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal);
        assert_eq!(config.app.privacy, strict);
        assert!(parse("preset = \"strict\"").is_err());
    }

    #[test]
    fn unsafe_or_mistyped_settings_are_refused() {
        for text in [
            "bind_addr = \"0.0.0.0:8420\"",
            "bind_addr = \"192.168.1.10:8420\"",
            "bind_adr = \"127.0.0.1:8420\"",
            "local_llm_base_url = \"http://llm.example\"",
            "local_llm_model = \"big-model:cloud\"",
            "relay_url = \"ws://relay.example\"",
            "relay_url = \"wss://relay.example\"\n[daemon]\napp_url = \"http://app.example\"",
            "[daemon]\ntoken = \"x\"",
            "[daemon.cloud]\nkind = \"anthropic\"\nbase_url = \"https://api.example\"\nmodel = \"m\"",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
        assert!(parse("relay_url = \"wss://relay.example\"").is_ok());
    }

    /// Issue #42: a relay saved in Settings is used at start unless `config.toml` pins one, and a
    /// saved relay that breaks the rules is left out instead of dialled.
    #[test]
    fn a_saved_relay_is_used_unless_the_file_pins_one() {
        let saved = |url: &str| VaultSettings {
            relay_url: Some(url.to_owned()),
            ..VaultSettings::default()
        };
        let mut open = parse("").expect("defaults");
        assert!(!open.managed.relay);
        assert!(open.apply_vault(&saved("wss://relay.example/")).is_empty());
        assert_eq!(open.app.relay_url.as_deref(), Some("wss://relay.example"));

        for bad in ["ws://relay.example", "http://relay.example", "wss://relay.example?x=1"] {
            let mut config = parse("").expect("defaults");
            let skipped = config.apply_vault(&saved(bad));
            assert_eq!(skipped.len(), 1, "{bad}");
            assert!(!skipped[0].contains("relay.example"), "the URL is not echoed");
            assert_eq!(config.app.relay_url, None, "{bad}");
        }

        let mut pinned = parse("relay_url = \"wss://pinned.example\"").expect("pinned");
        assert!(pinned.managed.relay);
        assert!(pinned.apply_vault(&saved("wss://relay.example")).is_empty());
        assert_eq!(pinned.app.relay_url.as_deref(), Some("wss://pinned.example"));
    }

    #[test]
    fn a_subscription_cli_needs_no_api_key() {
        let config = parse("[daemon]\ncloud_cli_provider = \"claude\"\ncloud_cli_model = \"opus\"")
            .expect("fixed");
        assert!(matches!(config.cloud_cli, CloudCli::Fixed(_)));
        assert!(config.router.cloud.is_none());
        let config = parse("[daemon]\ncloud_cli_provider = \"auto\"").expect("auto");
        assert!(matches!(config.cloud_cli, CloudCli::Auto));
        assert!(matches!(parse("").expect("off").cloud_cli, CloudCli::Off));
        for text in [
            "cloud_cli_provider = \"other\"",
            "cloud_cli_model = \"opus\"",
            "cloud_cli_provider = \"auto\"\ncloud_cli_model = \"opus\"",
            "cloud_cli_provider = \"claude\"\ncloud_cli_model = \"--flag\"",
            "cloud_cli_provider = \"claude\"\ncloud_cli_path = \"relative/claude\"",
        ] {
            assert!(parse(&format!("[daemon]\n{text}")).is_err(), "{text}");
        }
    }

    #[test]
    fn several_cli_accounts_can_be_configured_in_failover_order() {
        let dir = std::env::temp_dir().join("claude-work");
        let text = format!(
            "[daemon]\n\
             [[daemon.cloud_cli_profiles]]\nprovider = \"claude\"\nlabel = \"personal\"\n\
             [[daemon.cloud_cli_profiles]]\nprovider = \"claude\"\nlabel = \"work\"\nconfig_dir = {:?}\n\
             [[daemon.cloud_cli_profiles]]\nprovider = \"codex\"\nmodel = \"gpt-5.5\"\n",
            dir.display().to_string()
        );
        let config = parse(&text).expect("profiles");
        let CloudCli::Profiles(profiles) = &config.cloud_cli else {
            panic!("expected profiles");
        };
        let labels: Vec<&str> = profiles.iter().map(|p| p.label()).collect();
        assert_eq!(labels, ["personal", "work", "codex-3"]);

        let profile = |extra: &str| {
            format!("[daemon]\n[[daemon.cloud_cli_profiles]]\nprovider = \"claude\"\n{extra}")
        };
        for (text, why) in [
            (
                format!(
                    "[daemon]\ncloud_cli_provider = \"claude\"\n{}",
                    &profile("")[9..]
                ),
                "both ways at once",
            ),
            (
                format!(
                    "[daemon]\ncloud_cli_model = \"opus\"\n{}",
                    &profile("")[9..]
                ),
                "legacy model with profiles",
            ),
            (
                profile("config_dir = \"relative/dir\""),
                "relative config_dir",
            ),
            (profile("model = \"--yolo\""), "flag-like model"),
            (profile("token = \"x\""), "unknown key"),
            (profile("label = \"a\\nb\""), "control character in label"),
            (
                "[daemon]\n[[daemon.cloud_cli_profiles]]\nprovider = \"auto\"".to_owned(),
                "auto is not a profile",
            ),
            (
                format!(
                    "{}{}",
                    profile("label = \"x\"\n"),
                    &profile("label = \"x\"")[9..]
                ),
                "duplicate label",
            ),
            (
                (0..9).fold("[daemon]\n".to_owned(), |text, _| {
                    text + "[[daemon.cloud_cli_profiles]]\nprovider = \"gemini\"\n"
                }),
                "too many profiles",
            ),
        ] {
            assert!(parse(&text).is_err(), "{why}: {text}");
        }
        // The single-CLI settings are unchanged.
        assert!(matches!(
            parse("[daemon]\ncloud_cli_provider = \"codex\"")
                .expect("legacy")
                .cloud_cli,
            CloudCli::Fixed(_)
        ));
    }

    #[test]
    fn only_a_local_model_named_in_the_file_counts_as_chosen() {
        assert!(!parse("").expect("default").local_model_explicit);
        let config = parse("local_llm_model = \"qwen2.5:14b\"").expect("named");
        assert!(config.local_model_explicit);
    }

    #[tokio::test]
    async fn a_missing_default_local_model_is_replaced_only_if_the_file_names_none() {
        use axum::{routing::get, Json, Router};

        let app = Router::new().route(
            "/api/tags",
            get(|| async {
                Json(serde_json::json!({"models": [
                    {"name": "gpt-oss:120b-cloud"},
                    {"name": "qwen3:8b"},
                    {"name": "llama3.2:3b"},
                ]}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, app).await });
        let local = |model: &str| LocalProviderConfig {
            backend: LocalBackendKind::Ollama,
            base_url: url.clone(),
            model: model.to_owned(),
            ..LocalProviderConfig::default()
        };

        assert_eq!(
            check_local_model(&local("qwen2.5:14b"), false).await,
            LocalModelCheck::Replaced {
                picked: "qwen3:8b".to_owned()
            }
        );
        assert_eq!(
            check_local_model(&local("qwen2.5:14b"), true).await,
            LocalModelCheck::Missing {
                installed: vec!["qwen3:8b".to_owned(), "llama3.2:3b".to_owned()]
            }
        );
        assert_eq!(
            check_local_model(&local("llama3.2:3b"), false).await,
            LocalModelCheck::Installed
        );

        let closed = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            format!("http://{}", listener.local_addr().expect("addr"))
        };
        let offline = LocalProviderConfig {
            base_url: closed,
            ..local("qwen2.5:14b")
        };
        assert_eq!(
            check_local_model(&offline, false).await,
            LocalModelCheck::Unreachable
        );
    }

    /// Issue #76: `[[daemon.local_repos]]` is always untrusted (a `trust` key is refused), needs an
    /// absolute path, bounded caps and period, and a slug no other source uses; drop folders take
    /// `mfp_weight_unit`.
    #[test]
    fn local_repos_are_read_only_untrusted_and_checked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = format!("path = {:?}", dir.path().display().to_string());
        let repo = format!("[[daemon.local_repos]]
slug = \"code\"
{path}
");
        let config = parse(&format!("{repo}display_name = \"My code\"
scan_secs = 600
")).expect("valid");
        let found = &config.integrations.local_repos[0];
        assert_eq!(found.config.source.trust, TrustTaint::UntrustedExternal);
        assert_eq!(found.config.source.domain, DomainTag::Notes);
        assert_eq!(found.config.source.display_name, "My code");
        assert!(found.config.git_summary);
        assert_eq!(found.poll_secs, 600);

        let folder = format!("[[daemon.drop_folders]]
slug = \"f\"
{path}
mfp_weight_unit = \"kg\"
");
        let config = parse(&folder).expect("valid");
        assert_eq!(config.integrations.drop_folders[0].mfp_weight_unit, Some(core_connectors::WeightUnit::Kg));

        for text in [
            format!("{repo}trust = \"trusted_user\""),
            "[[daemon.local_repos]]
slug = \"code\"
path = \"relative\"".to_owned(),
            format!("{repo}scan_secs = 5"),
            format!("{repo}max_total_bytes = 0"),
            format!("{repo}{repo}"),
            format!("{repo}[[daemon.drop_folders]]
slug = \"code\"
{path}
"),
            format!("{repo}allow_writes = true"),
            format!("[[daemon.drop_folders]]
slug = \"f\"
{path}
mfp_weight_unit = \"stone\"
"),
        ] {
            assert!(parse(&text).is_err(), "{text}");
        }
    }

    #[test]
    fn sources_and_servers_are_checked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token = dir.path().join("token");
        fs::write(&token, "0123456789abcdef0123456789abcdef").expect("token");
        let token = format!("token_file = {:?}", token.display().to_string());
        let path = format!("path = {:?}", dir.path().display().to_string());
        let webhook = format!(
            "[[daemon.webhooks]]\nslug = \"s\"\npreset = \"generic_note\"\n{token}\n"
        );
        let folder = format!("[[daemon.drop_folders]]\nslug = \"f\"\n{path}\n");
        let server = "[[daemon.mcp_servers]]\nid = \"home\"\ndomain = \"public\"\n";
        let program = format!("home-mcp{}", env::consts::EXE_SUFFIX);
        let program = dir.path().join(program).display().to_string();
        let program = format!("{server}program = {program:?}\n");
        let effects = "[daemon.mcp_servers.tool_effects]\nread = \"read_only\"";

        let config = parse(&format!("{webhook}{folder}{program}{effects}")).expect("valid");
        let found = config.integrations;
        let untrusted = TrustTaint::UntrustedExternal;
        assert_eq!(found.webhooks[0].source.trust, untrusted);
        assert_eq!(found.drop_folders[0].source.trust, untrusted);
        assert_eq!(found.mcp_servers[0].id(), "home");

        for text in [
            format!("{webhook}{webhook}"),
            format!("{webhook}trust = \"trusted_user\""),
            webhook.replace("token_file", "token"),
            format!("{folder}{folder}"),
            "[[daemon.drop_folders]]\nslug = \"f\"\npath = \"relative\"".to_owned(),
            format!("{program}{program}"),
            server.to_owned(),
            format!("{program}url = \"https://mcp.example\""),
            format!("{server}url = \"http://mcp.example\""),
            format!("{server}url = \"https://mcp.example\"\nkeeps_data_local = true"),
            "[daemon]\ntick_secs = 0".to_owned(),
        ] {
            assert!(parse(&text).is_err(), "{text}");
        }
        assert!(parse(&format!("{server}url = \"https://mcp.example\"")).is_ok());
    }

    #[test]
    fn local_speech_to_text_is_off_unless_configured() {
        assert!(parse("").expect("defaults").audio.is_none());
        let config = parse(
            "[daemon.audio]
stt_base_url = \"http://127.0.0.1:8080\"",
        )
        .expect("minimal");
        let audio = config.audio.expect("audio");
        assert_eq!(audio.asr.base_url, "http://127.0.0.1:8080");
        assert_eq!(audio.asr.model, "whisper-1");
        assert_eq!(audio.capture_ttl_hours, config.app.raw_capture_ttl_hours);
        assert_eq!(audio.vad, EnergyVad::default());

        let config = parse(
            "raw_capture_ttl_hours = 12
[daemon.audio]
stt_base_url = \"http://[::1]:9000\"
             model = \"large-v3-turbo\"
vad_rms_threshold = 0.05",
        )
        .expect("full");
        let audio = config.audio.expect("audio");
        assert_eq!(audio.asr.model, "large-v3-turbo");
        assert_eq!(audio.capture_ttl_hours, 12);
        assert!((audio.vad.rms_threshold() - 0.05).abs() < f32::EPSILON);
        let config = parse(
            "[daemon.audio]
stt_base_url = \"http://localhost:9000\"
capture_ttl_hours = 6",
        )
        .expect("ttl");
        assert_eq!(config.audio.expect("audio").capture_ttl_hours, 6);
    }

    #[test]
    fn spoken_replies_are_off_unless_configured_and_stay_on_this_machine() {
        assert!(parse("").expect("defaults").tts.is_none());
        let audio = "[daemon.audio]
stt_base_url = \"http://127.0.0.1:8080\"
";
        assert!(parse(audio).expect("stt only").tts.is_none());
        let config = parse(&format!(
            "{audio}tts_base_url = \"http://127.0.0.1:8880\"
tts_voice = \"am_adam\"
tts_speed = 1.2"
        ))
        .expect("tts");
        let tts = config.tts.expect("tts");
        assert_eq!(tts.base_url, "http://127.0.0.1:8880");
        assert_eq!(tts.voice, "am_adam");
        assert_eq!(tts.model, core_audio::DEFAULT_TTS_MODEL);
        for bad in [
            "tts_base_url = \"http://192.168.1.5:8880\"",
            "tts_base_url = \"https://127.0.0.1:8880\"",
            "tts_base_url = \"http://127.0.0.1:8880\"
tts_speed = 10.0",
            "tts_base_url = \"http://127.0.0.1:8880\"
tts_voice = \"a b\"",
        ] {
            assert!(parse(&format!("{audio}{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn speech_to_text_must_stay_on_this_machine() {
        for body in [
            "stt_base_url = \"http://192.168.1.20:8080\"",
            "stt_base_url = \"http://stt.example:8080\"",
            "stt_base_url = \"https://127.0.0.1:8443\"",
            "stt_base_url = \"http://localhost@evil.example\"",
            "stt_base_url = \"http://127.0.0.1:8080?x=1\"",
            "stt_base_url = \"\"",
            "model = \"whisper-1\"",
            "stt_base_url = \"http://127.0.0.1:8080\"
model = \"\"",
            "stt_base_url = \"http://127.0.0.1:8080\"
vad_rms_threshold = 0.0",
            "stt_base_url = \"http://127.0.0.1:8080\"
vad_rms_threshold = -0.1",
            "stt_base_url = \"http://127.0.0.1:8080\"
vad_rms_threshold = nan",
            "stt_base_url = \"http://127.0.0.1:8080\"
vad_rms_threshold = inf",
            "stt_base_url = \"http://127.0.0.1:8080\"
capture_ttl_hours = 0",
            "stt_base_url = \"http://127.0.0.1:8080\"
capture_ttl_hours = 100000",
            "stt_base_url = \"http://127.0.0.1:8080\"
api_key = \"x\"",
        ] {
            assert!(
                parse(&format!(
                    "[daemon.audio]
{body}"
                ))
                .is_err(),
                "{body}"
            );
        }
    }

    /// Issue #74: Ollama's `num_ctx` and `keep_alive` come from `[daemon]` (validated), else the
    /// defaults (`num_ctx` is then sized to the GPU at start, in `main`).
    #[test]
    fn ollama_context_and_keep_alive_are_configurable_and_validated() {
        let config = parse("").expect("valid");
        assert_eq!(config.router.local.ollama_keep_alive, "30m");
        assert_eq!(config.router.local.ollama_num_ctx, 16_384);
        assert!(config.daemon.local_num_ctx.is_none());

        let config =
            parse("[daemon]\nlocal_num_ctx = 8192\nlocal_keep_alive = \" -1 \"\n").expect("valid");
        assert_eq!(config.router.local.ollama_num_ctx, 8192);
        assert_eq!(config.router.local.ollama_keep_alive, "-1");

        for bad in [
            "[daemon]\nlocal_num_ctx = 512\n",
            "[daemon]\nlocal_num_ctx = 1000000\n",
            "[daemon]\nlocal_keep_alive = \"forever\"\n",
            "[daemon]\nlocal_keep_alive = \"\"\n",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_quota_probe_is_off_unless_configured_and_must_be_an_absolute_program() {
        let none = |_: &str| None;
        let config = Config::parse("", &Overrides::default(), none).expect("valid");
        assert!(config.quota_probe.is_none(), "off by default: nothing is spawned");
        let program = if cfg!(windows) {
            r"C:\tools\quota.exe"
        } else {
            "/usr/local/bin/quota"
        };
        let text = format!("[daemon]
quota_probe_cmd = ['{program}', '--json']
");
        let config = Config::parse(&text, &Overrides::default(), none).expect("valid");
        assert!(config.quota_probe.is_some());
        for bad in [
            "[daemon]
quota_probe_cmd = []
",
            "[daemon]
quota_probe_cmd = [\"quota\"]
",
            "[daemon]
quota_probe_cmd = [\"../quota\"]
",
        ] {
            let Err(err) = Config::parse(bad, &Overrides::default(), none) else {
                panic!("accepted: {bad}");
            };
            assert!(format!("{err:#}").contains("quota_probe_cmd"), "{err:#}");
        }
    }

    #[test]
    fn the_paid_api_fallback_is_off_unless_asked_for_and_needs_an_api() {
        let env = |suffix: &str| (suffix == "CLOUD_API_KEY").then(|| "test-key".to_owned());
        let cloud = "[daemon.cloud]
kind = \"anthropic\"
base_url = \"https://api.example\"
model = \"m\"
";
        let profile = "[[daemon.cloud_cli_profiles]]
provider = \"claude\"
";
        let config =
            Config::parse(&format!("{cloud}{profile}"), &Overrides::default(), env).expect("valid");
        assert!(!config.daemon.allow_paid_api_fallback, "off by default");
        let opted = format!(
            "[daemon]
allow_paid_api_fallback = true
{cloud}{profile}"
        );
        let config = Config::parse(&opted, &Overrides::default(), env).expect("valid");
        assert!(config.daemon.allow_paid_api_fallback);
        let without_api = format!(
            "[daemon]
allow_paid_api_fallback = true
{profile}"
        );
        assert!(Config::parse(&without_api, &Overrides::default(), env).is_err());
    }

    #[test]
    fn secrets_come_from_the_environment() {
        let text = "[daemon.cloud]\nkind = \"anthropic\"\nbase_url = \"https://api.example\"\nmodel = \"m\"";
        let load = |token: &'static str| {
            Config::parse(text, &Overrides::default(), move |suffix| {
                match suffix {
                    "BOOTSTRAP_TOKEN" => Some(token),
                    "CLOUD_API_KEY" => Some("test-key"),
                    _ => None,
                }
                .map(str::to_owned)
            })
        };
        let config = load("0123456789abcdef0123456789abcdef").expect("valid");
        assert!(config.token.is_some());
        let cloud = config.router.cloud.expect("cloud");
        assert_eq!(cloud.api_key.as_str(), "test-key");
        assert!(load("short").is_err());
    }

    #[test]
    fn pull_connectors_are_validated_and_enforce_global_slug_uniqueness() {
        use core_types::DomainTag;

        let dir = tempfile::tempdir().expect("tempdir");
        let write_file = |name: &str, content: &str| {
            let p = dir.path().join(name);
            fs::write(&p, content).expect("write");
            format!("{:?}", p.display().to_string())
        };

        let ics_url_file = write_file("cal.url", "https://cal.example.com/secret-cap-token.ics\n");
        let bearer_file = write_file("cal.bearer", "cal-bearer-secret\n");
        let sf_url_file = write_file(
            "sf.url",
            "https://user-secret:pass-secret@bridge.simplefin.org/simplefin\n",
        );
        let jmap_token_file = write_file("jmap.token", "jmap-bearer-secret\n");
        let imap_pass_file = write_file("imap.pass", "imap-password-secret\n");
        let imap_oauth_file = write_file("imap.oauth", "imap-xoauth2-secret\n");
        let wh_token_file = write_file("wh.token", "0123456789abcdef0123456789abcdef\n");
        let folder_path = format!("{:?}", dir.path().display().to_string());

        let valid = format!(
            "[[daemon.webhooks]]\n\
             slug = \"wh\"\n\
             preset = \"generic_note\"\n\
             token_file = {wh_token_file}\n\
             [[daemon.drop_folders]]\n\
             slug = \"df\"\n\
             path = {folder_path}\n\
             [[daemon.caldav]]\n\
             slug = \"cal\"\n\
             ics_url_file = {ics_url_file}\n\
             bearer_token_file = {bearer_file}\n\
             [[daemon.simplefin]]\n\
             slug = \"fin\"\n\
             access_url_file = {sf_url_file}\n\
             [[daemon.jmap]]\n\
             slug = \"mail-jmap\"\n\
             session_url = \"https://api.fastmail.com/jmap/session\"\n\
             token_file = {jmap_token_file}\n\
             [[daemon.imap]]\n\
             slug = \"mail-imap\"\n\
             host = \"127.0.0.1\"\n\
             port = 1143\n\
             username = \"alice@example.com\"\n\
             password_file = {imap_pass_file}\n\
             allow_insecure_loopback = true\n\
             [[daemon.imap]]\n\
             slug = \"mail-imap-oauth\"\n\
             host = \"imap.example.com\"\n\
             username = \"bob@example.com\"\n\
             xoauth2_token_file = {imap_oauth_file}\n"
        );

        let config = parse(&valid).expect("valid pull connectors");
        let found = config.integrations;
        assert_eq!(found.caldav.len(), 1);
        assert_eq!(found.caldav[0].poll_secs, 900);
        assert_eq!(found.caldav[0].config.source.domain, DomainTag::Calendar);
        assert_eq!(
            found.caldav[0].config.source.trust,
            TrustTaint::UntrustedExternal
        );

        assert_eq!(found.simplefin.len(), 1);
        assert_eq!(found.simplefin[0].poll_secs, 14_400);
        assert_eq!(found.simplefin[0].config.source.domain, DomainTag::Finance);
        assert_eq!(
            found.simplefin[0].config.source.trust,
            TrustTaint::UntrustedExternal
        );

        assert_eq!(found.jmap.len(), 1);
        assert_eq!(found.jmap[0].poll_secs, 300);
        assert_eq!(found.jmap[0].config.source.domain, DomainTag::Email);
        assert_eq!(
            found.jmap[0].config.source.trust,
            TrustTaint::UntrustedExternal
        );

        assert_eq!(found.imap.len(), 2);
        assert_eq!(found.imap[0].poll_secs, 300);
        assert_eq!(found.imap[0].config.mailbox, "INBOX");
        assert_eq!(found.imap[1].config.port, 993);
        assert_eq!(found.imap[1].config.source.domain, DomainTag::Email);
        assert_eq!(
            found.imap[1].config.source.trust,
            TrustTaint::UntrustedExternal
        );

        // Inline secrets, invalid auth combinations, non-loopback insecure IMAP, bad poll_secs,
        // and cross-type duplicate slugs must all be rejected.
        for bad in [
            // Inline URLs / tokens rejected by deny_unknown_fields
            "[[daemon.caldav]]\nslug = \"c\"\nics_url = \"https://cal.example.com/a.ics\"\n"
                .to_owned(),
            format!(
                "[[daemon.caldav]]\nslug = \"c\"\nics_url_file = {ics_url_file}\nbearer_token = \"inline\"\n"
            ),
            "[[daemon.simplefin]]\nslug = \"s\"\naccess_url = \"https://u:p@bridge.simplefin.org\"\n"
                .to_owned(),
            "[[daemon.jmap]]\nslug = \"j\"\nsession_url = \"https://api.fastmail.com/jmap/session\"\ntoken = \"inline\"\n"
                .to_owned(),
            "[[daemon.imap]]\nslug = \"i\"\nhost = \"imap.example.com\"\nusername = \"a\"\npassword = \"inline\"\n"
                .to_owned(),
            // Fixed domain/trust cannot be overridden
            format!(
                "[[daemon.caldav]]\nslug = \"c\"\nics_url_file = {ics_url_file}\ndomain = \"notes\"\n"
            ),
            // IMAP auth mutually exclusive & required
            "[[daemon.imap]]\nslug = \"i\"\nhost = \"imap.example.com\"\nusername = \"a\"\n"
                .to_owned(),
            format!(
                "[[daemon.imap]]\nslug = \"i\"\nhost = \"imap.example.com\"\nusername = \"a\"\npassword_file = {imap_pass_file}\nxoauth2_token_file = {imap_oauth_file}\n"
            ),
            // allow_insecure_loopback forbidden on non-loopback host
            format!(
                "[[daemon.imap]]\nslug = \"i\"\nhost = \"imap.example.com\"\nusername = \"a\"\npassword_file = {imap_pass_file}\nallow_insecure_loopback = true\n"
            ),
            // poll_secs bounds
            format!(
                "[[daemon.caldav]]\nslug = \"c\"\nics_url_file = {ics_url_file}\npoll_secs = 0\n"
            ),
            format!(
                "[[daemon.simplefin]]\nslug = \"s\"\naccess_url_file = {sf_url_file}\npoll_secs = 86401\n"
            ),
            // Cross-type duplicate slugs
            format!(
                "[[daemon.webhooks]]\nslug = \"dup\"\npreset = \"generic_note\"\ntoken_file = {wh_token_file}\n\
                 [[daemon.caldav]]\nslug = \"dup\"\nics_url_file = {ics_url_file}\n"
            ),
            format!(
                "[[daemon.drop_folders]]\nslug = \"dup\"\npath = {folder_path}\n\
                 [[daemon.simplefin]]\nslug = \"dup\"\naccess_url_file = {sf_url_file}\n"
            ),
            format!(
                "[[daemon.jmap]]\nslug = \"dup\"\nsession_url = \"https://api.fastmail.com/jmap/session\"\ntoken_file = {jmap_token_file}\n\
                 [[daemon.imap]]\nslug = \"dup\"\nhost = \"imap.example.com\"\nusername = \"a\"\npassword_file = {imap_pass_file}\n"
            ),
        ] {
            assert!(parse(&bad).is_err(), "expected error for:\n{bad}");
        }

        // Error messages from bad secret URL files must never echo the secret URL/credentials.
        let bad_sf_file = write_file("bad_sf.url", "http://my-user:super-secret-pass@remote.example/sf\n");
        let err = parse(&format!(
            "[[daemon.simplefin]]\nslug = \"bad-sf\"\naccess_url_file = {bad_sf_file}\n"
        ))
        .err()
        .expect("must reject non-https remote simplefin url");
        let msg = format!("{err:#}");
        assert!(!msg.contains("super-secret-pass"), "leaked secret in: {msg}");
        assert!(!msg.contains("my-user"), "leaked user in: {msg}");
    }

    /// Issue #9e (ADR-014): each group the file sets is reported as pinned.
    #[test]
    fn settings_in_the_file_are_reported_as_pinned() {
        let none = parse("").expect("defaults").managed;
        assert_eq!(none, ManagedByConfig::default());
        for (text, local, cloud, privacy, audio) in [
            ("local_llm_model = \"qwen3:8b\"", true, false, false, false),
            ("local_llm_base_url = \"http://127.0.0.1:8080\"", true, false, false, false),
            ("[daemon]
local_llm_backend = \"llama_server\"", true, false, false, false),
            ("[daemon]
cloud_cli_provider = \"auto\"", false, true, false, false),
            ("preset = \"strict_local\"", false, false, true, false),
            (
                "[daemon.audio]
stt_base_url = \"http://127.0.0.1:8000\"",
                false,
                false,
                false,
                true,
            ),
        ] {
            let managed = parse(text).expect(text).managed;
            assert_eq!(
                (managed.local_model, managed.cloud, managed.privacy, managed.audio),
                (local, cloud, privacy, audio),
                "{text}"
            );
        }
    }

    fn detected(stt: &str, tts: &str) -> DetectedVoice {
        DetectedVoice {
            stt: Some(core_api::DetectedVoiceServer {
                base_url: stt.to_owned(),
                server: "speaches",
            }),
            tts: Some(core_api::DetectedVoiceServer {
                base_url: tts.to_owned(),
                server: "Kokoro-FastAPI",
            }),
        }
    }

    #[test]
    fn detected_voice_fills_only_what_neither_the_file_nor_the_web_app_sets() {
        let found = detected("http://127.0.0.1:8000", "http://127.0.0.1:8880");

        // Nothing set: both detected servers are used.
        let mut open = parse("").expect("defaults");
        let from_file = open.voice_from_file();
        assert!(open.voice_unset());
        let (voice, skipped) = open.apply_detected_voice(&found, from_file);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(
            open.audio.as_ref().map(|audio| audio.asr.base_url.as_str()),
            Some("http://127.0.0.1:8000")
        );
        assert_eq!(
            open.tts.as_ref().map(|tts| tts.base_url.as_str()),
            Some("http://127.0.0.1:8880")
        );
        let status = voice.status();
        assert_eq!(
            (status.stt_source, status.tts_source),
            (VoiceSource::AutoDetected, VoiceSource::AutoDetected)
        );
        assert_eq!(status.stt_server, Some("speaches"));

        // `[daemon.audio]` in the file always wins over detection; the unset TTS is still filled.
        let mut pinned = parse(
            "[daemon.audio]
stt_base_url = \"http://127.0.0.1:9000\"",
        )
        .expect("config");
        let from_file = pinned.voice_from_file();
        let (voice, _) = pinned.apply_detected_voice(&found, from_file);
        assert_eq!(
            pinned
                .audio
                .as_ref()
                .map(|audio| audio.asr.base_url.as_str()),
            Some("http://127.0.0.1:9000")
        );
        let status = voice.status();
        assert_eq!(
            status.stt_endpoint.as_deref(),
            Some("http://127.0.0.1:9000")
        );
        assert_eq!(status.stt_source, VoiceSource::Config);
        assert_eq!(status.tts_source, VoiceSource::AutoDetected);

        // A speech-to-text server saved in the web app wins too, and is reported as such.
        let mut saved = parse("").expect("defaults");
        let from_file = saved.voice_from_file();
        let settings = VaultSettings {
            audio_stt_base_url: Some("http://127.0.0.1:9100".to_owned()),
            audio_tts_base_url: Some("http://127.0.0.1:9200".to_owned()),
            ..VaultSettings::default()
        };
        assert!(saved.apply_vault(&settings).is_empty());
        assert!(!saved.voice_unset());
        let (voice, _) = saved.apply_detected_voice(&found, from_file);
        let status = voice.status();
        assert_eq!(
            (
                status.stt_endpoint.as_deref(),
                status.stt_source,
                status.tts_endpoint.as_deref(),
                status.tts_source
            ),
            (
                Some("http://127.0.0.1:9100"),
                VoiceSource::Settings,
                Some("http://127.0.0.1:9200"),
                VoiceSource::Settings
            )
        );

        // Nothing set and nothing running: the daemon starts with neither, and no error.
        let mut none = parse("").expect("defaults");
        let from_file = none.voice_from_file();
        let (voice, skipped) = none.apply_detected_voice(&DetectedVoice::default(), from_file);
        assert!(skipped.is_empty());
        assert!(none.audio.is_none() && none.tts.is_none());
        assert_eq!(voice, ActiveVoice::default());
    }

    #[test]
    fn saved_settings_apply_only_where_the_file_is_silent() {
        let saved = VaultSettings {
            completed: true,
            local_llm_backend: Some(LocalBackendKind::LlamaServer),
            local_llm_base_url: Some("http://127.0.0.1:1234".to_owned()),
            local_llm_model: Some("qwen2.5:7b".to_owned()),
            cloud_cli_profiles: Some(Vec::new()),
            audio_stt_base_url: Some("http://127.0.0.1:8000".to_owned()),
            audio_tts_base_url: Some("http://127.0.0.1:8880".to_owned()),
            ..VaultSettings::default()
        };

        let mut open = parse("[daemon]
cloud_cli_provider = \"auto\"").expect("config");
        open.managed.cloud = false;
        assert!(open.apply_vault(&saved).is_empty());
        assert_eq!(open.router.local.base_url, "http://127.0.0.1:1234");
        assert_eq!(open.router.local.model, "qwen2.5:7b");
        assert_eq!(open.router.local.backend, LocalBackendKind::LlamaServer);
        assert!(open.local_model_explicit);
        assert!(matches!(open.cloud_cli, CloudCli::Off));
        assert!(open.audio.is_some());
        assert_eq!(
            open.tts.as_ref().map(|tts| tts.base_url.as_str()),
            Some("http://127.0.0.1:8880")
        );

        let mut pinned = parse(
            "local_llm_model = \"llama3.2:3b\"
[daemon]
cloud_cli_provider = \"auto\"
             [daemon.audio]
stt_base_url = \"http://127.0.0.1:9000\"",
        )
        .expect("config");
        assert!(pinned.apply_vault(&saved).is_empty());
        assert_eq!(pinned.router.local.model, "llama3.2:3b");
        assert_eq!(pinned.router.local.base_url, "http://127.0.0.1:11434");
        assert!(matches!(pinned.cloud_cli, CloudCli::Auto));
        let audio = pinned.audio.as_ref().expect("audio");
        assert_eq!(audio.asr.base_url, "http://127.0.0.1:9000");
        // `[daemon.audio]` pins speech settings: the saved TTS server is not applied.
        assert!(pinned.tts.is_none());

        // A saved value that is no longer allowed is left out, and the start goes on.
        let tampered = VaultSettings {
            local_llm_base_url: Some("http://10.0.0.5:11434".to_owned()),
            local_llm_model: Some("qwen3:cloud".to_owned()),
            ..VaultSettings::default()
        };
        let mut config = parse("").expect("config");
        let skipped = config.apply_vault(&tampered);
        assert_eq!(skipped.len(), 1, "{skipped:?}");
        assert_eq!(config.router.local.base_url, "http://127.0.0.1:11434");
    }
}
