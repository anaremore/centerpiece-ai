//! First-run setup and live settings (Issue #9e, ADR-014).
//!
//! Settings come from three layers, the first that has one winning:
//! 1. `config.toml` and the environment, read-only. A field set there is *managed by config*: the
//!    web app shows it as such, and these routes refuse to change it ([`ManagedByConfig`]).
//! 2. [`VaultSettings`] in the encrypted `SecretVaultStore` under [`VAULT_SETTINGS_KEY`], written by
//!    the setup wizard and settings, applied live and again at every start.
//! 3. Auto-discovery ([`crate::discovery`]), which only ever *suggests*: nothing is used until the
//!    user saves it.
//!
//! Every route here is for the browser on this machine only: none of them is part of the API that
//! paired devices reach through the relay.

use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
    sync::{atomic::AtomicBool, Arc, Mutex as StdMutex, RwLock as StdRwLock},
    time::Duration,
};

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use core_router::{
    validate_local_endpoint, validate_local_model_tag, verify_local_model, CloudDispatcher,
    FailoverCloudDispatcher, LocalBackendKind, LocalProviderConfig, SubscriptionCliCloudDispatcher,
    SubscriptionCliConfig, SubscriptionCliProvider, MAX_CLI_PROFILES,
};
use core_audio::{LocalHttpTtsConfig, LocalHttpTtsEngine};
use core_store::{AuditStore, SecretVaultStore, SqliteStore, StoreResult};
use core_types::{PrivacyPolicy, PrivacyPreset, WeatherLocation};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{info, warn};

use crate::{
    audio::{AudioMemoService, TtsService},
    auth::Actor,
    connectors::{ConfiguredConnector, ConnectorTester, LiveConnectorTester},
    devices::{normalized_relay_url, MAX_RELAY_URL_LEN},
    discovery::{ActiveVoice, DetectedVoice, DiscoveryTargets, VoiceEndpoint, VoiceSource},
    error::{ApiError, ApiJson},
    records::{audit_event, save_policy},
    managed_voice::ManagedVoiceControl,
    simplefin_claim::{HttpsSimplefinClaimer, SimplefinClaimer},
    to_completion,
    voice_install::{ArtifactSource, HttpsArtifactSource, VoiceInstaller, VoicePins},
    AppState,
};

/// Vault key of the settings the web app saved.
pub const VAULT_SETTINGS_KEY: &str = "vault_settings_v1";
const MAX_URL_LEN: usize = 512;
const MAX_PATH_LEN: usize = 1024;

/// Which groups of settings `config.toml` (or the environment) sets. Those win over the vault.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ManagedByConfig {
    /// `local_llm_base_url`, `local_llm_model` or `[daemon] local_llm_backend`.
    pub local_model: bool,
    /// `[daemon] cloud`, `cloud_cli_provider` or `cloud_cli_profiles`.
    pub cloud: bool,
    /// `preset` or `[privacy]`.
    pub privacy: bool,
    /// `[daemon.audio]`.
    pub audio: bool,
    /// `relay_url`, or the daemon runs with `--local-relay` (Issue #42).
    pub relay: bool,
}

/// A signed-in subscription CLI account, in failover order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliProfileSetting {
    pub provider: CliProvider,
    pub label: Option<String>,
    /// The account's own CLI folder (`~/.claude-work`). `None`: the CLI's default sign-in.
    pub config_dir: Option<PathBuf>,
    /// Issue #96: the model this account runs (`sonnet`, `opus`, `gpt-5.5`). `None`: the CLI's
    /// own default. Checked like `[daemon] cloud_cli_model`, so it can never be read as a flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliProvider {
    Claude,
    Codex,
    Gemini,
}

impl From<CliProvider> for SubscriptionCliProvider {
    fn from(provider: CliProvider) -> Self {
        match provider {
            CliProvider::Claude => Self::Claude,
            CliProvider::Codex => Self::Codex,
            CliProvider::Gemini => Self::Gemini,
        }
    }
}

/// Layer 2: what the user chose in the web app. `None` leaves a setting to the layers below.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultSettings {
    /// The setup wizard was finished or skipped.
    #[serde(default)]
    pub completed: bool,
    pub local_llm_backend: Option<LocalBackendKind>,
    pub local_llm_base_url: Option<String>,
    pub local_llm_model: Option<String>,
    /// In failover order. Empty: no cloud model.
    pub cloud_cli_profiles: Option<Vec<CliProfileSetting>>,
    pub privacy_preset: Option<PrivacyPreset>,
    pub audio_stt_base_url: Option<String>,
    pub audio_tts_base_url: Option<String>,
    /// The managed local voice (Issue #35a). `None`: on whenever it is installed; `Some(false)`:
    /// turned off, so the sidecar is never started.
    #[serde(default)]
    pub voice_managed_enabled: Option<bool>,
    /// The relay for pairing and remote access, set in Settings → Devices (Issue #42). Validated
    /// before it is saved and again at every start.
    #[serde(default)]
    pub relay_url: Option<String>,
    /// Opt-in weather location for zero-key Open-Meteo forecasts (Issue #109). Never auto-GPS or
    /// IP-geolocated; only set explicitly in Settings.
    #[serde(default)]
    pub weather_location: Option<WeatherLocation>,
    /// Preferred Kokoro voice id (Issue #108a, ADR-068). `None`: default (`af_heart`).
    #[serde(default)]
    pub tts_voice: Option<String>,
    /// Preferred Kokoro speaking rate in `0.75..=1.50` (Issue #108a, ADR-068). `None`: `1.0`.
    #[serde(default)]
    pub tts_speed: Option<f32>,
}

impl VaultSettings {
    /// The local endpoint these settings describe, on top of `base`.
    #[must_use]
    pub fn local_config(&self, base: &LocalProviderConfig) -> Option<LocalProviderConfig> {
        if self.local_llm_base_url.is_none()
            && self.local_llm_model.is_none()
            && self.local_llm_backend.is_none()
        {
            return None;
        }
        let mut local = base.clone();
        if let Some(backend) = self.local_llm_backend {
            local.backend = backend;
        }
        if let Some(url) = &self.local_llm_base_url {
            local.base_url.clone_from(url);
        }
        if let Some(model) = &self.local_llm_model {
            local.model.clone_from(model);
        }
        // The vault never opens a LAN endpoint; only the configuration file can.
        local.allow_non_loopback = false;
        Some(local)
    }

    /// The failover dispatcher of the saved CLI profiles: `Some(None)` for "no cloud model",
    /// `None` if the vault has no say.
    pub fn cloud_dispatcher(&self) -> Result<Option<Option<Arc<dyn CloudDispatcher>>>, String> {
        let Some(profiles) = &self.cloud_cli_profiles else {
            return Ok(None);
        };
        if profiles.is_empty() {
            return Ok(Some(None));
        }
        if profiles.len() > MAX_CLI_PROFILES {
            return Err(format!("at most {MAX_CLI_PROFILES} CLI profiles can be used"));
        }
        let mut dispatchers = Vec::with_capacity(profiles.len());
        let mut labels = BTreeSet::new();
        for (index, profile) in profiles.iter().enumerate() {
            let provider = SubscriptionCliProvider::from(profile.provider);
            let label = profile
                .label
                .clone()
                .unwrap_or_else(|| format!("{}-{}", provider.default_executable(), index + 1));
            // The audit log and the failover names a profile by its label.
            if !labels.insert(label.clone()) {
                return Err(format!("CLI profile {}: the label is used twice", index + 1));
            }
            let mut config = SubscriptionCliConfig::new(provider).with_label(label);
            if let Some(dir) = &profile.config_dir {
                config = config.with_config_dir(dir);
            }
            if let Some(model) = &profile.model {
                config = config.with_model(model);
            }
            dispatchers.push(
                SubscriptionCliCloudDispatcher::new(config)
                    .map_err(|err| format!("CLI profile {}: {err}", index + 1))?,
            );
        }
        let failover = FailoverCloudDispatcher::new(dispatchers).map_err(|err| err.to_string())?;
        Ok(Some(Some(Arc::new(failover))))
    }
}

/// The settings the web app saved, if any.
pub async fn load_vault_settings(store: &SqliteStore) -> StoreResult<Option<VaultSettings>> {
    match store.get_secret(VAULT_SETTINGS_KEY).await? {
        Some(json) => Ok(Some(serde_json::from_slice(&json)?)),
        None => Ok(None),
    }
}

async fn save_vault_settings(store: &SqliteStore, settings: &VaultSettings) -> StoreResult<()> {
    store
        .put_secret(VAULT_SETTINGS_KEY, &serde_json::to_vec(settings)?)
        .await
}

/// Makes a voice memo service for a loopback speech-to-text base URL. The daemon supplies it,
/// because the voice activity and retention settings are its own.
pub type AudioFactory = Arc<dyn Fn(&str) -> Result<AudioMemoService, String> + Send + Sync>;

/// Everything the setup routes need besides the router and the store.
pub struct SetupOptions {
    pub managed: ManagedByConfig,
    /// The policy `config.toml` pins, when `managed.privacy`. The strict-local latch records it.
    pub pinned_policy: Option<PrivacyPolicy>,
    pub targets: DiscoveryTargets,
    pub audio_factory: Option<AudioFactory>,
    /// The speech endpoints the daemon started with, and where each came from (Issue #16b).
    pub voice: ActiveVoice,
    pub simplefin: Arc<dyn SimplefinClaimer>,
    /// Source slugs `config.toml` already uses; no vault connector may take one.
    pub taken_slugs: BTreeSet<String>,
    /// The pull connectors of `config.toml`, listed (without secrets) by `/connectors/status`.
    pub config_connectors: Vec<ConfiguredConnector>,
    /// Tries a mailbox or calendar before it is saved (Issue #13a).
    pub connector_tester: Arc<dyn ConnectorTester>,
    /// `<data_dir>/voice`, where the managed local voice is installed (Issue #35a). `None`: the
    /// managed voice is unavailable.
    pub voice_dir: Option<PathBuf>,
    /// The daemon's sidecar supervisor. `None`: installs work, nothing is started.
    pub voice_sidecar: Option<Arc<dyn ManagedVoiceControl>>,
    /// Where the installer downloads from: the pinned HTTPS hosts unless a test says otherwise.
    pub voice_source: Arc<dyn ArtifactSource>,
    /// The compiled-in pins for this platform, unless a test says otherwise.
    pub voice_pins: Option<VoicePins>,
    /// `voice_managed_enabled != Some(false)` in the saved settings.
    pub voice_managed_enabled: bool,
    /// Preferred Kokoro voice id loaded from `VaultSettings` (Issue #108a).
    pub tts_voice: Option<String>,
    /// Preferred Kokoro speaking rate loaded from `VaultSettings` (Issue #108a).
    pub tts_speed: Option<f32>,
}

impl Default for SetupOptions {
    fn default() -> Self {
        Self {
            managed: ManagedByConfig::default(),
            pinned_policy: None,
            targets: DiscoveryTargets::default(),
            audio_factory: None,
            voice: ActiveVoice::default(),
            simplefin: Arc::new(HttpsSimplefinClaimer),
            taken_slugs: BTreeSet::new(),
            config_connectors: Vec::new(),
            connector_tester: Arc::new(LiveConnectorTester),
            voice_dir: None,
            voice_sidecar: None,
            voice_source: Arc::new(HttpsArtifactSource),
            voice_pins: VoicePins::official(),
            voice_managed_enabled: true,
            tts_voice: None,
            tts_speed: None,
        }
    }
}

/// Live Kokoro voice and speaking-rate preferences (Issue #108a, ADR-068).
#[derive(Debug, Clone, Default)]
pub(crate) struct TtsPrefs {
    pub voice: Option<String>,
    pub speed: Option<f32>,
}

pub(crate) struct SetupContext {
    pub managed: ManagedByConfig,
    pub pinned_policy: Option<PrivacyPolicy>,
    pub targets: DiscoveryTargets,
    pub audio_factory: Option<AudioFactory>,
    pub(crate) voice: StdMutex<ActiveVoice>,
    pub simplefin: Arc<dyn SimplefinClaimer>,
    pub taken_slugs: BTreeSet<String>,
    pub config_connectors: Vec<ConfiguredConnector>,
    pub connector_tester: Arc<dyn ConnectorTester>,
    pub(crate) pull: StdMutex<Option<PullStatus>>,
    pub(crate) voice_install: VoiceInstaller,
    pub(crate) voice_sidecar: Option<Arc<dyn ManagedVoiceControl>>,
    pub(crate) voice_enabled: AtomicBool,
    /// Saved Kokoro voice id & speaking rate, updated live on `PUT /setup/settings` (Issue #108a).
    pub(crate) tts_prefs: StdRwLock<TtsPrefs>,
    /// Issue #95: cached hardware probe for VRAM-appropriate vision model recommendations.
    pub(crate) hardware: tokio::sync::OnceCell<crate::discovery::Hardware>,
}

impl SetupContext {
    pub(crate) async fn hardware(&self) -> crate::discovery::Hardware {
        self.hardware
            .get_or_init(|| async {
                if self.targets.probe_hardware {
                    crate::discovery::probe_hardware().await
                } else {
                    crate::discovery::Hardware::default()
                }
            })
            .await
            .clone()
    }

    /// English voice IDs present in the installed `voices-v1.0.bin` pack, if TTS is installed and
    /// the pack is readable.
    pub(crate) fn installed_pack_voices(&self) -> Option<Vec<String>> {
        self.voice_install
            .layout
            .as_ref()
            .and_then(core_voice::installed_voice_pack_ids)
    }

    /// Curated Kokoro voices available on this machine (filtered against the installed pack when
    /// present, or the curated catalog otherwise).
    pub(crate) fn available_kokoro_voices(&self) -> Vec<core_voice::KokoroVoiceInfo> {
        self.voice_install
            .layout
            .as_ref()
            .map_or_else(core_voice::kokoro_voice_catalog, core_voice::kokoro_voices_in_layout)
    }

    pub(crate) fn tts_prefs(&self) -> TtsPrefs {
        self.tts_prefs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set_tts_prefs(&self, voice: Option<String>, speed: Option<f32>) {
        let mut guard = self
            .tts_prefs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.voice = voice;
        guard.speed = speed;
    }
}

impl From<SetupOptions> for SetupContext {
    fn from(options: SetupOptions) -> Self {
        Self {
            managed: options.managed,
            pinned_policy: options.pinned_policy.filter(|_| options.managed.privacy),
            targets: options.targets,
            audio_factory: options.audio_factory,
            voice: StdMutex::new(options.voice),
            simplefin: options.simplefin,
            taken_slugs: options.taken_slugs,
            config_connectors: options.config_connectors,
            connector_tester: options.connector_tester,
            pull: StdMutex::new(None),
            voice_install: VoiceInstaller::new(
                options.voice_dir.map(core_voice::VoiceLayout::new),
                options.voice_pins,
                options.voice_source,
            ),
            voice_sidecar: options.voice_sidecar,
            voice_enabled: AtomicBool::new(options.voice_managed_enabled),
            tts_prefs: StdRwLock::new(TtsPrefs {
                voice: options.tts_voice,
                speed: options.tts_speed,
            }),
            hardware: tokio::sync::OnceCell::new(),
        }
    }
}

#[derive(Serialize)]
struct Effective {
    local_llm_backend: LocalBackendKind,
    local_llm_base_url: String,
    local_llm_model: String,
    cloud_models: Vec<String>,
    audio_stt: bool,
}

pub async fn status(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let settings = load_vault_settings(&state.store).await?.unwrap_or_default();
    let local = state.router.local_config();
    let policy = state.router.policy().await;
    let simplefin_connected = state.setup.taken_slugs.contains("simplefin")
        || state
            .store
            .list_secret_keys()
            .await?
            .iter()
            .any(|key| crate::simplefin_claim::simplefin_slug_of_vault_key(key).is_some());
    Ok(Json(json!({
        "completed": settings.completed,
        "active_preset": active_preset(&policy),
        "managed_by_config": state.setup.managed,
        "settings": settings,
        "effective": Effective {
            local_llm_backend: local.backend,
            local_llm_base_url: local.base_url,
            local_llm_model: local.model,
            cloud_models: state.cloud_models(),
            audio_stt: state.audio_service().is_some(),
        },
        "relay_configured": state.devices.relay_url().is_some(),
        // Issue #42: the relay in force, whether `config.toml` or `--local-relay` pins it, and how
        // its client is doing. Only on this machine: the setup routes are not in the relay API.
        "relay_url": state.devices.relay_url(),
        "relay_pinned": state.setup.managed.relay,
        "relay_state": state.devices.relay_state(),
        "simplefin_connected": simplefin_connected,
    })))
}

/// The preset the policy in force matches, or `custom`. The wizard starts from it, so that saving
/// without touching the privacy step never changes the policy.
fn active_preset(policy: &PrivacyPolicy) -> &'static str {
    [
        PrivacyPreset::StrictLocal,
        PrivacyPreset::BalancedAsk,
        PrivacyPreset::OpenDefault,
    ]
    .into_iter()
    .find(|preset| policy.matches_preset(*preset))
    .map_or("custom", PrivacyPreset::as_str)
}

/// Distinguishes a JSON field being omitted (`None`) from being explicitly `null` (`Some(None)`)
/// or set to a value (`Some(Some(value))`).
fn deserialize_optional_field<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// What the wizard or the settings page sends. Fields left out stay as they are.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsRequest {
    local_llm_backend: Option<LocalBackendKind>,
    local_llm_base_url: Option<String>,
    local_llm_model: Option<String>,
    cloud_cli_profiles: Option<Vec<CliProfileSetting>>,
    privacy_preset: Option<PrivacyPreset>,
    /// An empty string removes the setting.
    audio_stt_base_url: Option<String>,
    /// An empty string removes the setting.
    audio_tts_base_url: Option<String>,
    /// Turns the managed local voice on or off (Issue #35a).
    voice_managed_enabled: Option<bool>,
    /// The relay for pairing (Issue #42). An empty string removes it.
    relay_url: Option<String>,
    /// Opt-in weather location (Issue #109). `null` clears it; omitted leaves it unchanged.
    #[serde(default, deserialize_with = "deserialize_optional_field")]
    weather_location: Option<Option<WeatherLocation>>,
    /// Preferred Kokoro voice id (Issue #108a). An empty string resets to the default voice.
    tts_voice: Option<String>,
    /// Preferred Kokoro speaking rate in `0.75..=1.50` (Issue #108a). `null` resets to `1.0`.
    #[serde(default, deserialize_with = "deserialize_optional_field")]
    tts_speed: Option<Option<f32>>,
}

impl SettingsRequest {
    fn touches_local(&self) -> bool {
        self.local_llm_backend.is_some()
            || self.local_llm_base_url.is_some()
            || self.local_llm_model.is_some()
    }

    fn touches_audio(&self) -> bool {
        self.audio_stt_base_url.is_some()
            || self.audio_tts_base_url.is_some()
            || self.voice_managed_enabled.is_some()
            || self.tts_voice.is_some()
            || self.tts_speed.is_some()
    }

    /// Names of the fields sent, for the audit log. Never their values.
    fn field_names(&self) -> Vec<&'static str> {
        [
            ("local_llm_backend", self.local_llm_backend.is_some()),
            ("local_llm_base_url", self.local_llm_base_url.is_some()),
            ("local_llm_model", self.local_llm_model.is_some()),
            ("cloud_cli_profiles", self.cloud_cli_profiles.is_some()),
            ("privacy_preset", self.privacy_preset.is_some()),
            ("audio_stt_base_url", self.audio_stt_base_url.is_some()),
            ("audio_tts_base_url", self.audio_tts_base_url.is_some()),
            ("voice_managed_enabled", self.voice_managed_enabled.is_some()),
            ("relay_url", self.relay_url.is_some()),
            ("weather_location", self.weather_location.is_some()),
            ("tts_voice", self.tts_voice.is_some()),
            ("tts_speed", self.tts_speed.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, sent)| sent.then_some(name))
        .collect()
    }
}

pub(crate) fn managed_error(what: &str) -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "managed_by_config",
        format!("{what} is set in config.toml, which takes precedence. Change it there."),
    )
}

/// A loopback `http(s)` base URL, or an error that does not echo it.
fn loopback_url(field: &str, raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_URL_LEN || validate_local_endpoint(trimmed, false).is_err() {
        return Err(ApiError::invalid(format!(
            "{field} must be an http(s) URL on this machine (127.0.0.1, ::1 or localhost)"
        )));
    }
    Ok(trimmed.trim_end_matches('/').to_owned())
}

fn optional_loopback_url(field: &str, raw: &str) -> Result<Option<String>, ApiError> {
    if raw.trim().is_empty() {
        Ok(None)
    } else {
        loopback_url(field, raw).map(Some)
    }
}

fn valid_config_dir(dir: &Path) -> Result<(), ApiError> {
    let text = dir.to_string_lossy();
    let dotted = dir
        .components()
        .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
        || text
            .split(std::path::is_separator)
            .any(|segment| segment == "." || segment == "..");
    if !dir.is_absolute()
        || dotted
        || text.len() > MAX_PATH_LEN
        || text.chars().any(char::is_control)
    {
        return Err(ApiError::invalid(
            "config_dir must be an absolute path without '.' or '..' segments",
        ));
    }
    Ok(())
}

/// Issue #96: a CLI profile's model, checked by the same rule the dispatcher applies
/// (`SubscriptionCliConfig::with_model`), so a model can never be read as a flag.
fn valid_cli_model(provider: CliProvider, model: &str) -> Result<(), ApiError> {
    let config = SubscriptionCliConfig::new(provider.into()).with_model(model);
    SubscriptionCliCloudDispatcher::new(config).map(|_| ()).map_err(|_| {
        ApiError::invalid(
            "model must be a plain model id (letters, digits and ._:/@-[]), not starting with '-'",
        )
    })
}

/// Checks a request against the managed fields and the rules, and merges it into `current`.
#[cfg(test)]
fn merged(
    managed: ManagedByConfig,
    current: &VaultSettings,
    request: &SettingsRequest,
) -> Result<VaultSettings, ApiError> {
    merged_with_voices(managed, current, request, None)
}

fn merged_with_voices(
    managed: ManagedByConfig,
    current: &VaultSettings,
    request: &SettingsRequest,
    available_voices: Option<&[String]>,
) -> Result<VaultSettings, ApiError> {
    if managed.local_model && request.touches_local() {
        return Err(managed_error("The local model"));
    }
    if managed.cloud && request.cloud_cli_profiles.is_some() {
        return Err(managed_error("The cloud model"));
    }
    if managed.privacy && request.privacy_preset.is_some() {
        return Err(managed_error("The privacy policy"));
    }
    if managed.audio && request.touches_audio() {
        return Err(managed_error("Speech-to-text"));
    }
    if managed.relay && request.relay_url.is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "managed_by_config",
            "The relay is set in config.toml or by --local-relay, which take precedence. Change it there.",
        ));
    }
    let mut next = current.clone();
    if let Some(backend) = request.local_llm_backend {
        next.local_llm_backend = Some(backend);
    }
    if let Some(url) = &request.local_llm_base_url {
        next.local_llm_base_url = Some(loopback_url("local_llm_base_url", url)?);
    }
    if let Some(model) = &request.local_llm_model {
        let model = model.trim();
        validate_local_model_tag(model).map_err(|_| {
            ApiError::invalid(
                "local_llm_model must be a local model; cloud-passthrough tags are refused",
            )
        })?;
        next.local_llm_model = Some(model.to_owned());
    }
    if let Some(profiles) = &request.cloud_cli_profiles {
        let mut checked = Vec::with_capacity(profiles.len());
        for profile in profiles {
            if let Some(dir) = &profile.config_dir {
                valid_config_dir(dir)?;
            }
            let mut profile = profile.clone();
            // Issue #96: blank is the CLI's default; anything else must be a plain model id.
            profile.model = profile
                .model
                .as_deref()
                .map(str::trim)
                .filter(|model| !model.is_empty())
                .map(str::to_owned);
            if let Some(model) = &profile.model {
                valid_cli_model(profile.provider, model)?;
            }
            checked.push(profile);
        }
        next.cloud_cli_profiles = Some(checked);
    }
    if let Some(preset) = request.privacy_preset {
        next.privacy_preset = Some(preset);
    }
    if let Some(url) = &request.audio_stt_base_url {
        next.audio_stt_base_url = optional_loopback_url("audio_stt_base_url", url)?;
    }
    if let Some(url) = &request.audio_tts_base_url {
        next.audio_tts_base_url = optional_loopback_url("audio_tts_base_url", url)?;
    }
    if let Some(on) = request.voice_managed_enabled {
        next.voice_managed_enabled = Some(on);
    }
    if let Some(url) = &request.relay_url {
        // Checked against the rules of `core-e2ee` in [`prepare`], which knows the app URL.
        let url = normalized_relay_url(url);
        if url.len() > MAX_RELAY_URL_LEN {
            return Err(ApiError::invalid("relay_url is too long"));
        }
        next.relay_url = (!url.is_empty()).then_some(url);
    }
    if let Some(location) = &request.weather_location {
        next.weather_location = match location {
            None => None,
            Some(loc) => Some(
                loc.validated()
                    .map_err(|err| ApiError::invalid(err.to_string()))?,
            ),
        };
    }
    if let Some(voice) = &request.tts_voice {
        let trimmed = voice.trim();
        if trimmed.is_empty() {
            next.tts_voice = None;
        } else {
            core_voice::validate_kokoro_voice_id(trimmed, available_voices)
                .map_err(|err| ApiError::invalid(err.to_string()))?;
            next.tts_voice = Some(trimmed.to_owned());
        }
    }
    if let Some(speed) = request.tts_speed {
        next.tts_speed = match speed {
            None => None,
            Some(value) => Some(
                core_voice::validate_kokoro_speed(value)
                    .map_err(|err| ApiError::invalid(err.to_string()))?,
            ),
        };
    }
    Ok(next)
}

pub(crate) fn lock_voice(state: &AppState) -> std::sync::MutexGuard<'_, ActiveVoice> {
    state
        .setup
        .voice
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Records a speech endpoint saved in the web app. Turning off one that was on keeps
/// discovery from taking it back into use until the next start.
fn record_choice(slot: &mut Option<VoiceEndpoint>, turned_off: &mut bool, url: Option<&str>) {
    match url {
        Some(url) => {
            *slot = Some(VoiceEndpoint {
                base_url: url.to_owned(),
                source: VoiceSource::Settings,
                server: None,
            });
            *turned_off = false;
        }
        None => {
            *turned_off |= slot.is_some();
            *slot = None;
        }
    }
}

/// Takes detected speech servers into use where nothing is in use and the user has not turned it
/// off (ADR-014 layer 3: only ever under `config.toml` and the saved settings). Returns what is in
/// use afterwards.
pub(crate) fn adopt_detected_voice(state: &AppState, detected: &DetectedVoice) -> ActiveVoice {
    let mut voice = lock_voice(state);
    if voice.stt.is_none() && !voice.stt_turned_off && state.audio_service().is_none() {
        if let (Some(found), Some(factory)) = (&detected.stt, &state.setup.audio_factory) {
            match factory(&found.base_url) {
                Ok(service) => {
                    state.set_audio_service(Some(service));
                    info!(
                        endpoint = %found.base_url,
                        server = found.server,
                        "auto-detected a local speech-to-text server; voice memos use it"
                    );
                    voice.stt = ActiveVoice::detected(detected).stt;
                }
                Err(err) => warn!(%err, "an auto-detected speech-to-text server is not usable"),
            }
        }
    }
    if voice.tts.is_none() && !voice.tts_turned_off && state.tts_service().is_none() {
        if let Some(found) = &detected.tts {
            let mut config = LocalHttpTtsConfig::new(found.base_url.as_str());
            let prefs = state.setup.tts_prefs();
            if let Some(voice_id) = prefs.voice {
                config.voice = voice_id;
            }
            if let Some(speed) = prefs.speed {
                config.speed = speed;
            }
            match LocalHttpTtsEngine::new(&config) {
                Ok(engine) => {
                    state.set_tts_service(Some(TtsService::new(engine)));
                    info!(
                        endpoint = %found.base_url,
                        server = found.server,
                        "auto-detected a local text-to-speech server; spoken replies use it"
                    );
                    voice.tts = ActiveVoice::detected(detected).tts;
                }
                Err(err) => warn!(%err, "an auto-detected text-to-speech server is not usable"),
            }
        }
    }
    voice.clone()
}

/// Everything prepared before anything is saved, so that applying can no longer fail.
struct Prepared {
    local: Option<LocalProviderConfig>,
    cloud: Option<Option<Arc<dyn CloudDispatcher>>>,
    audio: Option<Option<AudioMemoService>>,
    tts: Option<Option<TtsService>>,
    policy: Option<PrivacyPolicy>,
    /// The relay to switch to (Issue #42), already checked.
    relay: Option<Option<String>>,
}

async fn prepare(
    state: &AppState,
    next: &VaultSettings,
    request: &SettingsRequest,
) -> Result<Prepared, ApiError> {
    let local = if request.touches_local() {
        let local = next
            .local_config(&state.router.local_config())
            .ok_or_else(|| ApiError::internal("local settings vanished"))?;
        validate_local_endpoint(&local.base_url, false).map_err(|_| {
            ApiError::invalid("local_llm_base_url must be an http(s) URL on this machine")
        })?;
        // Ollama can serve a cloud model under a name without `cloud` in it, and marks it in its
        // list. A model listed that way is refused; an unreachable server is no reason to refuse.
        let client = core_router::local_models_client().map_err(ApiError::internal)?;
        verify_local_model(&client, &local, &local.model, false)
            .await
            .map_err(|_| {
                ApiError::invalid(
                    "the local server marks this model as running in the cloud; choose a local one",
                )
            })?;
        Some(local)
    } else {
        None
    };
    let cloud = if request.cloud_cli_profiles.is_some() {
        next.cloud_dispatcher().map_err(ApiError::invalid)?
    } else {
        None
    };
    let audio = if request.audio_stt_base_url.is_some() {
        match (&next.audio_stt_base_url, &state.setup.audio_factory) {
            (None, _) => Some(None),
            (Some(url), Some(factory)) => Some(Some(factory(url).map_err(|_| {
                ApiError::invalid("audio_stt_base_url cannot be used for speech-to-text")
            })?)),
            (Some(_), None) => {
                return Err(ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "audio_unavailable",
                    "This daemon cannot set up speech-to-text at runtime.",
                ))
            }
        }
    } else {
        None
    };
    // Text-to-speech for spoken replies (Issue #11b): built here, so a bad URL is refused before
    // anything is saved.
    let tts = if request.audio_tts_base_url.is_some() {
        match &next.audio_tts_base_url {
            None => Some(None),
            Some(url) => {
                let mut config = LocalHttpTtsConfig::new(url.as_str());
                if let Some(voice) = &next.tts_voice {
                    config.voice.clone_from(voice);
                }
                if let Some(speed) = next.tts_speed {
                    config.speed = speed;
                }
                Some(Some(TtsService::new(
                    LocalHttpTtsEngine::new(&config).map_err(|_| {
                        ApiError::invalid("audio_tts_base_url cannot be used for text-to-speech")
                    })?,
                )))
            }
        }
    } else {
        None
    };
    // A preset decides what may leave the machine; the budget is not part of it and stays, and
    // so does the owner's web search choice (Issue #96), except that "strict local" turns it off.
    let current = state.router.policy().await;
    let policy = request.privacy_preset.map(|preset| PrivacyPolicy {
        monthly_cloud_budget_usd: current.monthly_cloud_budget_usd,
        allow_cloud_web_search: current.allow_cloud_web_search
            && preset != PrivacyPreset::StrictLocal,
        ..PrivacyPolicy::from_preset(preset)
    });
    // Never `ws://` to another machine, nor anything that is not a plain relay URL: refused here,
    // before anything is saved.
    let relay = if request.relay_url.is_some() {
        if let Some(url) = &next.relay_url {
            state.devices.check_relay_url(url)?;
        }
        Some(next.relay_url.clone())
    } else {
        None
    };
    Ok(Prepared {
        local,
        cloud,
        audio,
        tts,
        policy,
        relay,
    })
}

/// `POST /setup/complete`: saves the wizard's choices, applies them live and marks the setup done.
/// An empty body (`{}`) is the wizard's *Skip*.
pub async fn complete(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(request): ApiJson<SettingsRequest>,
) -> Result<impl IntoResponse, ApiError> {
    save(state, actor, request, true).await
}

/// `GET /setup/settings`: returns the saved vault settings (loopback-only).
pub async fn get_settings(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let settings = load_vault_settings(&state.store).await?.unwrap_or_default();
    Ok(Json(json!({ "completed": settings.completed, "settings": settings })))
}

/// `PUT /setup/settings`: like [`complete`], without touching whether the setup is done.
pub async fn put_settings(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(request): ApiJson<SettingsRequest>,
) -> Result<impl IntoResponse, ApiError> {
    save(state, actor, request, false).await
}

async fn save(
    state: AppState,
    actor: Actor,
    request: SettingsRequest,
    complete: bool,
) -> Result<Json<serde_json::Value>, ApiError> {
    to_completion(async move {
        // The same lock as the privacy policy routes, because a preset replaces the policy.
        let _ordered = state.policy_write.lock().await;
        let current = load_vault_settings(&state.store).await?.unwrap_or_default();
        let pack_voices = state.setup.installed_pack_voices();
        let mut next = merged_with_voices(
            state.setup.managed,
            &current,
            &request,
            pack_voices.as_deref(),
        )?;
        if complete {
            next.completed = true;
        }
        let prepared = prepare(&state, &next, &request).await?;

        // One write: the settings and the completed flag are saved together or not at all.
        save_vault_settings(&state.store, &next).await?;
        if let Some(policy) = &prepared.policy {
            save_policy(&state.store, policy).await?;
        }

        if let Some(local) = prepared.local {
            state
                .router
                .update_local_config(local)
                .map_err(ApiError::internal)?;
        }
        if let Some(cloud) = prepared.cloud {
            // Also restores the profiles' saved cooldowns and, if opted in, the paid fallback.
            state
                .router
                .install_cloud_dispatcher(cloud)
                .await
                .map_err(ApiError::internal)?;
        }
        {
            let mut guard = lock_voice(&state);
            let voice = &mut *guard;
            if let Some(audio) = prepared.audio {
                record_choice(
                    &mut voice.stt,
                    &mut voice.stt_turned_off,
                    next.audio_stt_base_url.as_deref(),
                );
                state.set_audio_service(audio);
            }
            if let Some(tts) = prepared.tts {
                record_choice(
                    &mut voice.tts,
                    &mut voice.tts_turned_off,
                    next.audio_tts_base_url.as_deref(),
                );
                state.set_tts_service(tts);
            }
        }
        if let Some(on) = request.voice_managed_enabled {
            crate::managed_voice::set_enabled(&state, on).await;
        }
        if request.tts_voice.is_some() || request.tts_speed.is_some() {
            state
                .setup
                .set_tts_prefs(next.tts_voice.clone(), next.tts_speed);
        }
        if let Some(relay) = prepared.relay {
            // Live: the relay client restarts on the new relay, or stops (Issue #42).
            crate::relay::apply_relay_url(&state, relay).await?;
        }
        if let Some(policy) = prepared.policy {
            state.router.update_policy(policy.clone()).await;
            if core_router::is_strict_local_policy(&policy) {
                state.ask_cloud_drafts.forget_all();
            }
            let event = audit_event(actor, "privacy_policy", "updated", json!(policy));
            state.store.append_audit_event(&event).await?;
        }

        let detail = json!({
            "fields": request.field_names(),
            "completed": next.completed,
            "cloud_cli_profiles": next.cloud_cli_profiles.as_ref().map(Vec::len),
            "privacy_preset": next.privacy_preset,
            "relay_configured": next.relay_url.is_some(),
            "weather_configured": next.weather_location.is_some(),
            "tts_voice": next.tts_voice,
            "tts_speed_bucket": next.tts_speed.map(core_voice::speed_bucket),
        });
        let outcome = if complete { "completed" } else { "updated" };
        let event = audit_event(actor, "setup_settings", outcome, detail);
        state.store.append_audit_event(&event).await?;
        info!(outcome, "setup settings saved and applied");
        Ok(Json(json!({ "completed": next.completed, "settings": next })))
    })
    .await
}

/// Ollama's progress of the one model download the user started.
#[derive(Debug, Clone, Serialize)]
pub struct PullStatus {
    model: String,
    /// `running`, `done` or `failed`.
    pub(crate) state: &'static str,
    /// Ollama's last status line, such as `pulling manifest`.
    detail: Option<String>,
    completed_bytes: Option<u64>,
    total_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullRequest {
    model: String,
}

const PULL_LINE_MAX: usize = 4096;

/// `POST /setup/ollama/pull`: downloads a model into the local Ollama, only ever when the user
/// clicked for it. The model must be a local tag; `:cloud` and the like are refused. One download at
/// a time; [`pull_status`] reports its progress.
pub async fn pull(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(request): ApiJson<PullRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let model = request.model.trim().to_owned();
    validate_local_model_tag(&model).map_err(|_| {
        ApiError::invalid("only local model tags can be installed; cloud tags are refused")
    })?;
    let base = loopback_url("ollama_url", &state.setup.targets.ollama_url)?;
    if pull_running(&state.setup) {
        return Err(pull_conflict());
    }
    // Recorded before the slot is taken: from here to the spawn nothing awaits, so neither a
    // failed audit write nor a client that goes away can leave the slot "running" for good.
    let event = audit_event(actor, "ollama_pull", "started", json!({ "model": model }));
    state.store.append_audit_event(&event).await?;
    {
        let mut slot = state
            .setup
            .pull
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if slot.as_ref().is_some_and(|status| status.state == "running") {
            return Err(pull_conflict());
        }
        *slot = Some(PullStatus {
            model: model.clone(),
            state: "running",
            detail: None,
            completed_bytes: None,
            total_bytes: None,
        });
    }
    let setup = Arc::clone(&state.setup);
    tokio::spawn(async move {
        let finished = run_pull(&setup, &base, &model).await;
        let mut slot = setup
            .pull
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(status) = slot.as_mut() {
            match finished {
                Ok(()) => status.state = "done",
                Err(detail) => {
                    warn!(%detail, "installing a local model failed");
                    status.state = "failed";
                    status.detail = Some(detail);
                }
            }
        }
    });
    let status = state
        .setup
        .pull
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    Ok((StatusCode::ACCEPTED, Json(json!({ "pull": status }))))
}

fn pull_running(setup: &SetupContext) -> bool {
    setup
        .pull
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .is_some_and(|status| status.state == "running")
}

fn pull_conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "pull_running",
        "A model is already being installed.",
    )
}

pub async fn pull_status(State(state): State<AppState>) -> impl IntoResponse {
    let status = state
        .setup
        .pull
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    Json(json!({ "pull": status }))
}

async fn run_pull(setup: &SetupContext, base: &str, model: &str) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .read_timeout(Duration::from_secs(300))
        .build()
        .map_err(|_| "cannot build the local HTTP client".to_owned())?;
    let response = client
        .post(format!("{base}/api/pull"))
        .json(&json!({ "model": model, "stream": true }))
        .send()
        .await
        .map_err(|_| "Ollama is not answering".to_owned())?;
    if !response.status().is_success() {
        return Err(format!("Ollama answered HTTP {}", response.status().as_u16()));
    }
    let mut stream = response.bytes_stream();
    let mut line = Vec::new();
    let mut success = false;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| "the download was interrupted".to_owned())?;
        for byte in chunk {
            if byte != b'\n' {
                if line.len() < PULL_LINE_MAX {
                    line.push(byte);
                }
                continue;
            }
            success |= progress(setup, &line)?;
            line.clear();
        }
    }
    success |= progress(setup, &line)?;
    if success {
        Ok(())
    } else {
        Err("Ollama ended the download without success".to_owned())
    }
}

/// Reads one NDJSON progress line. `Ok(true)` once Ollama reports success.
fn progress(setup: &SetupContext, line: &[u8]) -> Result<bool, String> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) else {
        return Ok(false);
    };
    if value.get("error").is_some() {
        return Err("Ollama refused the download".to_owned());
    }
    let detail = value
        .get("status")
        .and_then(serde_json::Value::as_str)
        .map(|text| {
            text.chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(80)
                .collect::<String>()
        });
    let mut slot = setup
        .pull
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(status) = slot.as_mut() {
        if detail.is_some() {
            status.detail.clone_from(&detail);
        }
        if let Some(total) = value.get("total").and_then(serde_json::Value::as_u64) {
            status.total_bytes = Some(total);
        }
        if let Some(done) = value.get("completed").and_then(serde_json::Value::as_u64) {
            status.completed_bytes = Some(done);
        }
    }
    Ok(detail.as_deref() == Some("success"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(json: serde_json::Value) -> SettingsRequest {
        serde_json::from_value(json).expect("request")
    }

    /// S5: labels name profiles in the audit log and the failover; two alike are refused, and so
    /// are more profiles than a failover takes.
    #[test]
    fn cli_profile_labels_are_unique_and_profiles_capped() {
        let profile = |label: Option<&str>| CliProfileSetting {
            provider: CliProvider::Claude,
            label: label.map(str::to_owned),
            config_dir: None,
            model: None,
        };
        let twice = VaultSettings {
            cloud_cli_profiles: Some(vec![profile(Some("work")), profile(Some("work"))]),
            ..VaultSettings::default()
        };
        assert!(twice.cloud_dispatcher().is_err());
        // An explicit label equal to another's default one is a clash too.
        let clash = VaultSettings {
            cloud_cli_profiles: Some(vec![profile(None), profile(Some("claude-1"))]),
            ..VaultSettings::default()
        };
        assert!(clash.cloud_dispatcher().is_err());
        let many = VaultSettings {
            cloud_cli_profiles: Some(
                (0..=MAX_CLI_PROFILES)
                    .map(|i| profile(Some(&format!("p{i}"))))
                    .collect(),
            ),
            ..VaultSettings::default()
        };
        assert!(many.cloud_dispatcher().is_err());
        let ok = VaultSettings {
            cloud_cli_profiles: Some(vec![profile(None), profile(Some("work"))]),
            ..VaultSettings::default()
        };
        assert!(ok.cloud_dispatcher().is_ok());
    }

    /// Issue #96: a profile's model is saved trimmed (blank: the CLI's default), reaches the
    /// dispatcher, and anything that could be read as a flag is refused before it is saved.
    #[test]
    fn cli_profile_models_are_checked_and_saved() {
        let none = ManagedByConfig::default();
        let current = VaultSettings::default();
        let saved = merged(
            none,
            &current,
            &request(json!({"cloud_cli_profiles": [
                {"provider": "claude", "model": " opus "},
                {"provider": "codex", "label": "work", "model": "gpt-5.5"},
                {"provider": "gemini", "label": "g", "model": "  "},
            ]})),
        )
        .expect("valid models");
        let profiles = saved.cloud_cli_profiles.clone().expect("profiles");
        let models: Vec<Option<&str>> = profiles.iter().map(|p| p.model.as_deref()).collect();
        assert_eq!(models, [Some("opus"), Some("gpt-5.5"), None]);
        assert!(saved.cloud_dispatcher().expect("dispatcher").is_some());
        // Without a model the field is left out, so older readers still load the settings.
        let json = serde_json::to_value(&profiles[2]).expect("json");
        assert!(json.get("model").is_none(), "{json}");

        for bad in [
            "--dangerously-skip-permissions",
            "-p",
            "opus --yolo",
            "opus
--tools",
            "sonnet;calc",
            "\"opus\"",
        ] {
            let body = json!({"cloud_cli_profiles": [{"provider": "claude", "model": bad}]});
            assert!(merged(none, &current, &request(body)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unknown_fields_are_refused() {
        assert!(serde_json::from_value::<SettingsRequest>(json!({"api_key": "x"})).is_err());
        assert!(serde_json::from_value::<SettingsRequest>(
            json!({"cloud_cli_profiles": [{"provider": "claude", "token": "x"}]})
        )
        .is_err());
    }

    #[test]
    fn urls_must_be_loopback_and_models_local() {
        let none = ManagedByConfig::default();
        let current = VaultSettings::default();
        for bad in [
            json!({"local_llm_base_url": "http://10.0.0.5:11434"}),
            json!({"local_llm_base_url": "http://localhost.evil.example:11434"}),
            json!({"local_llm_base_url": "http://localhost@evil.example"}),
            json!({"local_llm_base_url": "file:///etc/passwd"}),
            json!({"local_llm_model": "gpt-oss:120b-cloud"}),
            json!({"local_llm_model": "qwen3:cloud"}),
            json!({"audio_stt_base_url": "https://stt.example.com"}),
            json!({"audio_tts_base_url": "http://192.168.1.2:8880"}),
            json!({"cloud_cli_profiles": [{"provider": "claude", "config_dir": "relative/.claude-x"}]}),
            json!({"cloud_cli_profiles": [{"provider": "codex", "config_dir": "/home/u/../root/.codex"}]}),
        ] {
            assert!(merged(none, &current, &request(bad.clone())).is_err(), "{bad}");
        }
        let good = merged(
            none,
            &current,
            &request(json!({
                "local_llm_backend": "ollama",
                "local_llm_base_url": "http://127.0.0.1:11434/",
                "local_llm_model": "qwen3:8b",
                "audio_stt_base_url": "http://[::1]:8000",
            })),
        )
        .expect("valid");
        assert_eq!(good.local_llm_base_url.as_deref(), Some("http://127.0.0.1:11434"));
        assert_eq!(good.audio_stt_base_url.as_deref(), Some("http://[::1]:8000"));
        // An empty string clears a setting; a missing field keeps it.
        let cleared = merged(none, &good, &request(json!({"audio_stt_base_url": " "})))
            .expect("valid");
        assert_eq!(cleared.audio_stt_base_url, None);
        assert_eq!(cleared.local_llm_model.as_deref(), Some("qwen3:8b"));
    }

    #[test]
    fn fields_pinned_in_the_configuration_file_cannot_be_changed() {
        let managed = ManagedByConfig {
            local_model: true,
            cloud: true,
            privacy: true,
            audio: true,
            relay: true,
        };
        let current = VaultSettings::default();
        for pinned in [
            json!({"local_llm_model": "qwen3:8b"}),
            json!({"local_llm_backend": "ollama"}),
            json!({"cloud_cli_profiles": []}),
            json!({"privacy_preset": "open_default"}),
            json!({"audio_tts_base_url": ""}),
            json!({"relay_url": "wss://relay.example"}),
            json!({"relay_url": ""}),
        ] {
            let err = merged(managed, &current, &request(pinned.clone())).expect_err("managed");
            assert_eq!(err.code(), "managed_by_config", "{pinned}");
        }
        // Skipping the wizard touches nothing and is always allowed.
        assert!(merged(managed, &current, &request(json!({}))).is_ok());
    }

    #[test]
    fn vault_settings_never_open_a_lan_endpoint() {
        let base = LocalProviderConfig {
            allow_non_loopback: true,
            ..LocalProviderConfig::default()
        };
        let settings = VaultSettings {
            local_llm_model: Some("qwen3:8b".to_owned()),
            ..VaultSettings::default()
        };
        let local = settings.local_config(&base).expect("local");
        assert!(!local.allow_non_loopback);
        assert_eq!(local.model, "qwen3:8b");
        assert!(VaultSettings::default().local_config(&base).is_none());
    }

    #[tokio::test]
    async fn tts_voice_and_speed_round_trip_encrypted_in_vault_settings() {
        let store =
            SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([7; 32])).expect("store");
        // Legacy VaultSettings without tts_voice/tts_speed still deserializes cleanly.
        let legacy: VaultSettings =
            serde_json::from_value(json!({"completed": true})).expect("legacy");
        assert_eq!(legacy.tts_voice, None);
        assert_eq!(legacy.tts_speed, None);

        let saved = VaultSettings {
            completed: true,
            tts_voice: Some("bf_emma".to_owned()),
            tts_speed: Some(1.15),
            ..VaultSettings::default()
        };
        save_vault_settings(&store, &saved).await.expect("save");
        let loaded = load_vault_settings(&store)
            .await
            .expect("load")
            .expect("present");
        assert_eq!(loaded.tts_voice.as_deref(), Some("bf_emma"));
        assert_eq!(loaded.tts_speed, Some(1.15));
    }

    #[test]
    fn tts_voice_and_speed_validation_rejects_invalid_and_managed_values() {
        let none = ManagedByConfig::default();
        let current = VaultSettings::default();
        let ok = merged(
            none,
            &current,
            &request(json!({"tts_voice": "bm_george", "tts_speed": 1.25})),
        )
        .expect("valid voice & speed");
        assert_eq!(ok.tts_voice.as_deref(), Some("bm_george"));
        assert_eq!(ok.tts_speed, Some(1.25));

        // Resetting back to defaults via empty string / null works.
        let reset = merged(
            none,
            &ok,
            &request(json!({"tts_voice": " ", "tts_speed": null})),
        )
        .expect("reset");
        assert_eq!(reset.tts_voice, None);
        assert_eq!(reset.tts_speed, None);

        for bad in [
            json!({"tts_voice": "unknown_voice"}),
            json!({"tts_voice": "../etc/passwd"}),
            json!({"tts_voice": "AF_HEART"}),
            json!({"tts_voice": "af_bella(2)+af_sky(1)"}),
            json!({"tts_speed": 0.1}),
            json!({"tts_speed": 0.74}),
            json!({"tts_speed": 1.51}),
            json!({"tts_speed": 5.0}),
        ] {
            let err = merged(none, &current, &request(bad.clone())).expect_err("invalid");
            assert_eq!(err.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
        // Non-finite floats cannot come through JSON, verify directly against merged().
        for non_finite in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let req = SettingsRequest {
                tts_speed: Some(Some(non_finite)),
                ..SettingsRequest::default()
            };
            let err = merged(none, &current, &req).expect_err("non-finite");
            assert_eq!(err.status(), StatusCode::BAD_REQUEST);
        }

        // `[daemon.audio]` in config.toml pins voice & speed as managed_by_config (409).
        let managed = ManagedByConfig {
            audio: true,
            ..ManagedByConfig::default()
        };
        for body in [json!({"tts_voice": "bf_emma"}), json!({"tts_speed": 1.1})] {
            let err = merged(managed, &current, &request(body.clone())).expect_err("managed");
            assert_eq!(err.status(), StatusCode::CONFLICT, "{body}");
            assert_eq!(err.code(), "managed_by_config", "{body}");
        }
    }

    #[tokio::test]
    async fn put_settings_and_audio_tts_forward_saved_voice_and_speed_with_overrides() {
        use axum::{
            body::Body,
            http::{header, Method, Request},
            routing::post,
            Router,
        };
        use tower::ServiceExt;

        let seen: Arc<StdMutex<Vec<serde_json::Value>>> = Arc::new(StdMutex::new(Vec::new()));
        let seen_in = Arc::clone(&seen);
        // Tiny 24 kHz mono 16-bit PCM WAV with 4 samples.
        let mut wav_bytes = Vec::new();
        wav_bytes.extend_from_slice(b"RIFF");
        wav_bytes.extend_from_slice(&(36_u32 + 8).to_le_bytes());
        wav_bytes.extend_from_slice(b"WAVEfmt ");
        wav_bytes.extend_from_slice(&16_u32.to_le_bytes());
        wav_bytes.extend_from_slice(&1_u16.to_le_bytes());
        wav_bytes.extend_from_slice(&1_u16.to_le_bytes());
        wav_bytes.extend_from_slice(&24_000_u32.to_le_bytes());
        wav_bytes.extend_from_slice(&(24_000_u32 * 2).to_le_bytes());
        wav_bytes.extend_from_slice(&2_u16.to_le_bytes());
        wav_bytes.extend_from_slice(&16_u16.to_le_bytes());
        wav_bytes.extend_from_slice(b"data");
        wav_bytes.extend_from_slice(&8_u32.to_le_bytes());
        wav_bytes.extend_from_slice(&[0_u8; 8]);
        let wav_reply = Arc::new(wav_bytes);

        let mock_app = Router::new().route(
            "/v1/audio/speech",
            post({
                let seen_in = Arc::clone(&seen_in);
                let wav_reply = Arc::clone(&wav_reply);
                move |Json(payload): Json<serde_json::Value>| async move {
                    seen_in.lock().unwrap().push(payload);
                    (
                        [(header::CONTENT_TYPE, "audio/wav")],
                        (*wav_reply).clone(),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let tts_url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let store = Arc::new(
            SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([11; 32])).expect("store"),
        );
        let router = Arc::new(
            core_router::ModelRouter::new(
                core_router::RouterConfig::default(),
                PrivacyPolicy::default(),
                Arc::clone(&store) as _,
                Arc::clone(&store) as _,
            )
            .expect("router"),
        );
        let devices = Arc::new(
            crate::DeviceService::load(
                Arc::clone(&store),
                crate::PairingConfig {
                    app_url: "http://127.0.0.1:8420".to_owned(),
                    relay_url: None,
                },
            )
            .await
            .expect("devices"),
        );
        let token = "0123456789abcdef0123456789abcdef";
        let access = crate::AccessPolicy::new(token, "127.0.0.1:8420".parse().unwrap())
            .expect("access");
        let engine =
            LocalHttpTtsEngine::new(&LocalHttpTtsConfig::new(tts_url)).expect("tts engine");
        let state = AppState::new(Arc::clone(&store), router, devices, access)
            .with_tts(TtsService::new(engine));
        let app = crate::app(state);

        let send = |method: Method, path: &str, body: Option<serde_json::Value>| {
            let app = app.clone();
            let path = path.to_owned();
            async move {
                let builder = Request::builder()
                    .method(method)
                    .uri(&path)
                    .header(header::HOST, "127.0.0.1:8420")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"));
                let req = match body {
                    Some(val) => builder
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(val.to_string()))
                        .unwrap(),
                    None => builder.body(Body::empty()).unwrap(),
                };
                let resp = app.oneshot(req).await.expect("resp");
                let status = resp.status();
                let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                    .await
                    .expect("bytes");
                (status, bytes.to_vec())
            }
        };

        // 1. GET /setup/voice/status exposes the curated catalog and default prefs.
        let (status, body) = send(Method::GET, "/api/v1/setup/voice/status", None).await;
        assert_eq!(status, StatusCode::OK);
        let voice_status: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(voice_status["tts_voice"], "af_heart");
        assert_eq!(voice_status["tts_speed"], 1.0);
        assert_eq!(voice_status["voices"].as_array().unwrap().len(), 11);

        // 2. PUT /setup/settings rejects invalid voice/speed with 400.
        for bad in [
            json!({"tts_voice": "not_a_real_voice"}),
            json!({"tts_voice": "../etc/passwd"}),
            json!({"tts_speed": 0.1}),
            json!({"tts_speed": 5.0}),
        ] {
            let (status, _) = send(Method::PUT, "/api/v1/setup/settings", Some(bad.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }

        // 3. PUT /setup/settings saves valid Kokoro voice & speed encrypted and updates live state.
        let (status, _) = send(
            Method::PUT,
            "/api/v1/setup/settings",
            Some(json!({"tts_voice": "bf_emma", "tts_speed": 1.15})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let persisted = load_vault_settings(&store)
            .await
            .expect("load")
            .expect("vault");
        assert_eq!(persisted.tts_voice.as_deref(), Some("bf_emma"));
        assert_eq!(persisted.tts_speed, Some(1.15));

        let (status, body) = send(Method::GET, "/api/v1/setup/voice/status", None).await;
        assert_eq!(status, StatusCode::OK);
        let updated: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(updated["tts_voice"], "bf_emma");
        assert!((updated["tts_speed"].as_f64().unwrap() - 1.15).abs() < 1e-5);

        // 4. POST /audio/tts without overrides forwards saved voice & speed to TTS backend.
        let (status, _) = send(
            Method::POST,
            "/api/v1/audio/tts",
            Some(json!({"text": "Hello from saved settings."})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // 5. POST /audio/tts with per-request override previews immediately without saving.
        let (status, _) = send(
            Method::POST,
            "/api/v1/audio/tts",
            Some(json!({"text": "Previewing George.", "voice": "bm_george", "speed": 0.85})),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // 6. POST /audio/tts rejects invalid voice/speed override with 400 before calling backend.
        for bad in [
            json!({"text": "Hi.", "voice": "unknown_voice"}),
            json!({"text": "Hi.", "voice": "../etc/passwd"}),
            json!({"text": "Hi.", "speed": 0.1}),
            json!({"text": "Hi.", "speed": 5.0}),
        ] {
            let (status, _) = send(Method::POST, "/api/v1/audio/tts", Some(bad.clone())).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }

        let calls = seen.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0]["voice"], "bf_emma");
        assert!((calls[0]["speed"].as_f64().unwrap() - 1.15).abs() < 1e-5);
        assert_eq!(calls[1]["voice"], "bm_george");
        assert!((calls[1]["speed"].as_f64().unwrap() - 0.85).abs() < 1e-5);

        server.abort();
    }
}
