use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::privacy::{PrivacyPolicy, PrivacyPreset};

/// Daemon runtime configuration (non-secret settings only; secrets live in the encrypted vault).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "AppConfigFile")]
pub struct AppConfig {
    /// Local HTTP/WS bind address (loopback by default).
    pub bind_addr: String,
    /// Optional explicit data directory override; defaults to XDG data dir.
    pub data_dir: Option<PathBuf>,
    /// Named preset that `privacy` was filled in from, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset: Option<PrivacyPreset>,
    /// User-configurable domain privacy policy and cloud budget caps. Always the policy in effect:
    /// loading a file that names a `preset` sets this field accordingly.
    pub privacy: PrivacyPolicy,
    /// Local LLM endpoint (must be loopback unless explicitly opted in).
    pub local_llm_base_url: String,
    /// Default local LLM model identifier.
    pub local_llm_model: String,
    /// Optional zero-knowledge WSS relay URL for remote E2EE access.
    pub relay_url: Option<String>,
    /// Default TTL (in hours) for Stage-2 `raw_captures` staging rows.
    pub raw_capture_ttl_hours: u32,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8420".to_owned(),
            data_dir: None,
            preset: None,
            privacy: PrivacyPolicy::default(),
            local_llm_base_url: "http://127.0.0.1:11434".to_owned(),
            local_llm_model: "qwen2.5:14b".to_owned(),
            relay_url: None,
            raw_capture_ttl_hours: 48,
        }
    }
}

/// `AppConfig` as written by the user, before `preset` is resolved.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AppConfigFile {
    bind_addr: String,
    data_dir: Option<PathBuf>,
    preset: Option<PrivacyPreset>,
    privacy: Option<PrivacyPolicy>,
    local_llm_base_url: String,
    local_llm_model: String,
    relay_url: Option<String>,
    raw_capture_ttl_hours: u32,
}

impl Default for AppConfigFile {
    fn default() -> Self {
        let config = AppConfig::default();
        Self {
            bind_addr: config.bind_addr,
            data_dir: config.data_dir,
            preset: None,
            privacy: None,
            local_llm_base_url: config.local_llm_base_url,
            local_llm_model: config.local_llm_model,
            relay_url: config.relay_url,
            raw_capture_ttl_hours: config.raw_capture_ttl_hours,
        }
    }
}

impl TryFrom<AppConfigFile> for AppConfig {
    type Error = String;

    fn try_from(file: AppConfigFile) -> Result<Self, Self::Error> {
        let privacy = match (file.preset, file.privacy) {
            (None, privacy) => privacy.unwrap_or_default(),
            (Some(preset), None) => PrivacyPolicy::from_preset(preset),
            // Letting either one win could open a domain that the other one closes.
            (Some(preset), Some(privacy)) if !privacy.matches_preset(preset) => {
                return Err(format!(
                    "`preset = \"{preset}\"` contradicts the `privacy` section; remove one of them"
                ));
            }
            // Spells out domains that the file leaves out, so that saving writes a complete policy.
            (Some(preset), Some(privacy)) => PrivacyPolicy {
                monthly_cloud_budget_usd: privacy.monthly_cloud_budget_usd,
                allow_cloud_web_search: privacy.allow_cloud_web_search,
                ..PrivacyPolicy::from_preset(preset)
            },
        };
        Ok(Self {
            bind_addr: file.bind_addr,
            data_dir: file.data_dir,
            preset: file.preset,
            privacy,
            local_llm_base_url: file.local_llm_base_url,
            local_llm_model: file.local_llm_model,
            relay_url: file.relay_url,
            raw_capture_ttl_hours: file.raw_capture_ttl_hours,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::privacy::{DomainPolicy, DomainTag};

    fn load(value: Value) -> Result<AppConfig, serde_json::Error> {
        serde_json::from_value(value)
    }

    #[test]
    fn a_file_without_preset_behaves_as_before() {
        assert_eq!(load(json!({})).expect("empty"), AppConfig::default());
        assert_eq!(
            load(json!({"preset": null})).expect("null"),
            AppConfig::default()
        );
        let mut privacy = PrivacyPolicy::default();
        privacy.set_policy(DomainTag::Health, DomainPolicy::CloudAllowed);
        let config = load(json!({"privacy": privacy})).expect("custom policy");
        assert_eq!(config.privacy, privacy);
    }

    #[test]
    fn a_preset_sets_the_policy_in_effect_and_survives_a_round_trip() {
        for preset in PrivacyPreset::ALL {
            let config = load(json!({"preset": preset.as_str()})).expect("preset");
            assert_eq!(config.preset, Some(preset));
            assert_eq!(config.privacy, PrivacyPolicy::from_preset(preset));

            let saved = serde_json::to_value(&config).expect("serialize");
            assert_eq!(load(saved).expect("reload"), config);
        }
    }

    #[test]
    fn a_partial_policy_that_agrees_with_the_preset_is_completed() {
        // Domains that are missing are `LocalOnly`, as in the preset.
        let config = load(json!({
            "preset": "strict_local",
            "privacy": {
                "domain_policies": {"public": "ask_before_cloud"},
                "background_allow_cloud": false,
                "monthly_cloud_budget_usd": 2.5,
            },
        }))
        .expect("agrees with the preset");
        let strict = PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal);
        assert_eq!(config.privacy.domain_policies, strict.domain_policies);
        assert_eq!(config.privacy.monthly_cloud_budget_usd, 2.5);
        let saved = serde_json::to_value(&config).expect("serialize");
        let saved = saved["privacy"]["domain_policies"]
            .as_object()
            .map(|d| d.len());
        assert_eq!(saved, Some(DomainTag::ALL.len()));
    }

    #[test]
    fn misplaced_or_mistyped_keys_in_the_privacy_section_are_refused() {
        let privacy = serde_json::to_value(PrivacyPolicy::default()).expect("serialize");
        assert!(load(json!({"privacy": privacy})).is_ok());
        for key in ["preset", "backgrond_allow_cloud"] {
            let mut privacy = privacy.clone();
            privacy[key] = json!("strict_local");
            let err = load(json!({"privacy": privacy})).expect_err(key);
            assert!(err.to_string().contains(key), "{err}");
        }
    }

    #[test]
    fn contradictory_or_unknown_settings_are_refused() {
        let mut privacy = PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal);
        privacy.monthly_cloud_budget_usd = 1.0;
        let file = json!({"preset": "strict_local", "privacy": privacy});
        let config = load(file).expect("a budget does not contradict a preset");
        assert_eq!(config.privacy, privacy);

        privacy.set_policy(DomainTag::Notes, DomainPolicy::CloudAllowed);
        for file in [
            json!({"preset": "strict_local", "privacy": privacy}),
            json!({"preset": "strict"}),
            json!({"presets": "strict_local"}),
        ] {
            assert!(load(file.clone()).is_err(), "{file}");
        }
    }
}
