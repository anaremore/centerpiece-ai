use std::env;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

include!(concat!(env!("OUT_DIR"), "/brand_generated.rs"));

/// Serializable product brand metadata exposed via `/api/v1/brand`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandInfo {
    pub display_name: String,
    pub slug: String,
    pub daemon_name: String,
    pub cli_alias: String,
    pub env_prefix: String,
    pub bundle_id: String,
    pub default_domain: String,
    pub tagline: String,
}

impl BrandInfo {
    /// Returns the compile-time brand metadata generated from `brand.toml`.
    #[must_use]
    pub fn current() -> Self {
        Self {
            display_name: APP_NAME.to_owned(),
            slug: SLUG.to_owned(),
            daemon_name: DAEMON_NAME.to_owned(),
            cli_alias: CLI_ALIAS.to_owned(),
            env_prefix: ENV_PREFIX.to_owned(),
            bundle_id: BUNDLE_ID.to_owned(),
            default_domain: DEFAULT_DOMAIN.to_owned(),
            tagline: TAGLINE.to_owned(),
        }
    }
}

/// Builds a branded environment variable name: `{ENV_PREFIX}_{suffix}`.
#[must_use]
pub fn env_var_name(suffix: &str) -> String {
    format!("{ENV_PREFIX}_{suffix}")
}

/// Resolves the XDG-compliant configuration directory using `{ENV_PREFIX}_CONFIG_DIR`,
/// `XDG_CONFIG_HOME`, or platform defaults.
#[must_use]
pub fn config_dir() -> PathBuf {
    config_dir_with_env(|key| env::var(key).ok())
}

/// Resolves the XDG-compliant data directory using `{ENV_PREFIX}_DATA_DIR`,
/// `XDG_DATA_HOME`, or platform defaults.
#[must_use]
pub fn data_dir() -> PathBuf {
    data_dir_with_env(|key| env::var(key).ok())
}

/// Resolves the default configuration file path (`<config_dir>/config.toml`).
#[must_use]
pub fn config_file_path() -> PathBuf {
    config_dir().join("config.toml")
}

/// Resolves the default SQLite database file path (`<data_dir>/{SLUG}.db`).
#[must_use]
pub fn database_path() -> PathBuf {
    data_dir().join(format!("{SLUG}.db"))
}

/// Deterministic helper for resolving the config directory with a custom env lookup.
#[must_use]
pub fn config_dir_with_env<F>(get_env: F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    let branded_key = env_var_name("CONFIG_DIR");
    if let Some(dir) = non_empty(get_env(&branded_key)) {
        return PathBuf::from(dir);
    }
    if let Some(xdg) = non_empty(get_env("XDG_CONFIG_HOME")) {
        return PathBuf::from(xdg).join(SLUG);
    }
    if cfg!(windows) {
        if let Some(appdata) = non_empty(get_env("APPDATA")) {
            return PathBuf::from(appdata).join(SLUG);
        }
    }
    if let Some(home) = non_empty(get_env("HOME")).or_else(|| non_empty(get_env("USERPROFILE"))) {
        return PathBuf::from(home).join(".config").join(SLUG);
    }
    PathBuf::from(format!(".{SLUG}")).join("config")
}

/// Deterministic helper for resolving the data directory with a custom env lookup.
#[must_use]
pub fn data_dir_with_env<F>(get_env: F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    let branded_key = env_var_name("DATA_DIR");
    if let Some(dir) = non_empty(get_env(&branded_key)) {
        return PathBuf::from(dir);
    }
    if let Some(xdg) = non_empty(get_env("XDG_DATA_HOME")) {
        return PathBuf::from(xdg).join(SLUG);
    }
    if cfg!(windows) {
        if let Some(local_appdata) = non_empty(get_env("LOCALAPPDATA")) {
            return PathBuf::from(local_appdata).join(SLUG);
        }
    }
    if let Some(home) = non_empty(get_env("HOME")).or_else(|| non_empty(get_env("USERPROFILE"))) {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join(SLUG);
    }
    PathBuf::from(format!(".{SLUG}")).join("data")
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn brand_constants_loaded_from_toml() {
        let info = BrandInfo::current();
        assert!(!info.display_name.is_empty());
        assert!(!info.slug.is_empty());
        assert!(!info.daemon_name.is_empty());
        assert!(!info.cli_alias.is_empty());
        assert!(!info.env_prefix.is_empty());
        assert!(!info.bundle_id.is_empty());
        assert!(!info.default_domain.is_empty());
        assert!(!info.tagline.is_empty());
        assert_eq!(info.display_name, APP_NAME);
        assert_eq!(info.env_prefix, ENV_PREFIX);
    }

    #[test]
    fn env_override_takes_precedence_over_xdg() {
        let mut env_map = HashMap::new();
        env_map.insert(env_var_name("CONFIG_DIR"), "/custom/cfg".to_owned());
        env_map.insert("XDG_CONFIG_HOME".to_owned(), "/xdg/cfg".to_owned());
        env_map.insert(env_var_name("DATA_DIR"), "/custom/data".to_owned());
        env_map.insert("XDG_DATA_HOME".to_owned(), "/xdg/data".to_owned());

        assert_eq!(
            config_dir_with_env(|k| env_map.get(k).cloned()),
            PathBuf::from("/custom/cfg")
        );
        assert_eq!(
            data_dir_with_env(|k| env_map.get(k).cloned()),
            PathBuf::from("/custom/data")
        );
    }

    #[test]
    fn xdg_fallback_appends_slug() {
        let mut env_map = HashMap::new();
        env_map.insert("XDG_CONFIG_HOME".to_owned(), "/xdg/cfg".to_owned());
        env_map.insert("XDG_DATA_HOME".to_owned(), "/xdg/data".to_owned());

        assert_eq!(
            config_dir_with_env(|k| env_map.get(k).cloned()),
            PathBuf::from("/xdg/cfg").join(SLUG)
        );
        assert_eq!(
            data_dir_with_env(|k| env_map.get(k).cloned()),
            PathBuf::from("/xdg/data").join(SLUG)
        );
    }
}
