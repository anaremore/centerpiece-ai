use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{ensure, Context};
use core_e2ee::{DeviceRegistry, Identity, QrOffer};
use core_router::{
    validate_cloud_endpoint, validate_local_endpoint, validate_local_model_tag,
    CloudProviderConfig, CloudProviderKind, LocalBackendKind, LocalProviderConfig, RouterConfig,
};
use core_types::{env_var_name, AppConfig, DEFAULT_DOMAIN, SLUG};
use rand::rngs::OsRng;
use serde::Deserialize;
use toml::{Table, Value};
use zeroize::Zeroizing;

use crate::secrets::read_secret;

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
        ensure!(
            app.relay_url.is_none() || pairing_urls_are_valid(&app, &daemon),
            "relay_url must be wss:// (or ws:// on this machine) and daemon.app_url must be https://"
        );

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
        })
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

/// Asks `core-e2ee`, which has the authoritative rules, by building a throwaway pairing URL.
fn pairing_urls_are_valid(app: &AppConfig, daemon: &DaemonSection) -> bool {
    let relay_url = app.relay_url.as_deref().unwrap_or_default();
    QrOffer::issue(&DeviceRegistry::new(), 0, &mut OsRng)
        .url(
            &daemon.app_url,
            relay_url,
            &Identity::generate(&mut OsRng).public_key(),
        )
        .is_ok()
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
