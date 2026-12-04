use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{bail, ensure, Context};
use core_api::PairingConfig;
use core_router::{
    validate_cloud_endpoint, validate_local_endpoint, validate_local_model_tag,
    CloudProviderConfig, CloudProviderKind, LocalBackendKind, LocalProviderConfig, RouterConfig,
    SubscriptionCliCloudDispatcher, SubscriptionCliConfig, SubscriptionCliProvider,
};
use core_types::{env_var_name, AppConfig, DEFAULT_DOMAIN, SLUG};
use serde::Deserialize;
use toml::{Table, Value};
use zeroize::Zeroizing;

use crate::{
    background::Periods,
    integrations::{DropFolderSection, Integrations, McpServerSection, WebhookSection},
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
    /// `None` means: make one up at every start.
    pub token: Option<Zeroizing<String>>,
    pub router: RouterConfig,
    pub cloud_cli: CloudCli,
    pub integrations: Integrations,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudCliChoice {
    Claude,
    Codex,
    Gemini,
    Auto,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonSection {
    /// `https` base URL of the web app that a remote device loads when it pairs.
    pub app_url: String,
    /// File with the database master key. Created on first start if this is not set.
    pub master_key_file: Option<PathBuf>,
    /// File with the web app's access token. A new token is made up at every start if neither this
    /// nor the `BOOTSTRAP_TOKEN` variable is set.
    pub bootstrap_token_file: Option<PathBuf>,
    pub local_llm_backend: LocalBackendKind,
    pub cloud: Option<CloudSection>,
    /// Signed-in CLI to use as the cloud model. Needs no API key.
    pub cloud_cli_provider: Option<CloudCliChoice>,
    pub cloud_cli_model: Option<String>,
    /// Name or absolute path of the CLI, if it is not found otherwise.
    pub cloud_cli_path: Option<PathBuf>,
    /// How often to look for due jobs and to check the heartbeat rules.
    pub tick_secs: u64,
    pub drop_folder_scan_secs: u64,
    pub webhooks: Vec<WebhookSection>,
    pub drop_folders: Vec<DropFolderSection>,
    pub mcp_servers: Vec<McpServerSection>,
}

impl Default for DaemonSection {
    fn default() -> Self {
        Self {
            app_url: format!("https://{DEFAULT_DOMAIN}"),
            master_key_file: None,
            bootstrap_token_file: None,
            // Matches the default URL in `AppConfig`.
            local_llm_backend: LocalBackendKind::Ollama,
            cloud: None,
            cloud_cli_provider: None,
            cloud_cli_model: None,
            cloud_cli_path: None,
            tick_secs: 30,
            drop_folder_scan_secs: 300,
            webhooks: Vec::new(),
            drop_folders: Vec::new(),
            mcp_servers: Vec::new(),
        }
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
        let daemon = table
            .remove("daemon")
            .unwrap_or_else(|| Value::Table(Table::new()));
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
        let cloud = match &daemon.cloud {
            Some(cloud) => Some(cloud_provider(cloud, &env)?),
            None => None,
        };
        let cloud_cli = cloud_cli(&daemon)?;
        for (name, secs) in [
            ("tick_secs", daemon.tick_secs),
            ("drop_folder_scan_secs", daemon.drop_folder_scan_secs),
        ] {
            ensure!((1..=3600).contains(&secs), "{name} must be 1 to 3600");
        }
        let integrations = Integrations::new(
            &daemon.webhooks,
            &daemon.drop_folders,
            &daemon.mcp_servers,
            app.raw_capture_ttl_hours,
        )?;
        let router = RouterConfig {
            local: LocalProviderConfig {
                backend: daemon.local_llm_backend,
                base_url: app.local_llm_base_url.clone(),
                model: app.local_llm_model.clone(),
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
        Ok(Self {
            app,
            daemon,
            bind,
            data_dir,
            token,
            router,
            cloud_cli,
            integrations,
        })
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

    /// Where a made-up access token is left for the user.
    pub fn generated_token_file(&self) -> PathBuf {
        self.data_dir.join("bootstrap.token")
    }
}

fn cloud_cli(daemon: &DaemonSection) -> anyhow::Result<CloudCli> {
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

/// True if the file exists and can be read; used by `check-config`, which must not create anything.
pub fn check_master_key(path: &Path) -> anyhow::Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    crate::secrets::read_master_key(path).map(|_| true)
}

#[cfg(test)]
mod tests {
    use core_types::{PrivacyPolicy, PrivacyPreset, TrustTaint};

    use super::*;

    fn parse(text: &str) -> anyhow::Result<Config> {
        Config::parse(text, &Overrides::default(), |_| None)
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
}
