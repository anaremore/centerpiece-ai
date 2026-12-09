use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::privacy::{PrivacyPolicy, PrivacyPreset};

/// Longest accepted weather location label, in characters (Issue #109).
pub const MAX_WEATHER_LABEL_CHARS: usize = 80;

/// Temperature display unit for opt-in weather forecasts (Issue #109).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemperatureUnit {
    #[default]
    Fahrenheit,
    Celsius,
}

impl TemperatureUnit {
    /// Open-Meteo `temperature_unit` parameter value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fahrenheit => "fahrenheit",
            Self::Celsius => "celsius",
        }
    }

    /// Display symbol (`°F` or `°C`).
    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Fahrenheit => "°F",
            Self::Celsius => "°C",
        }
    }
}

/// Why an opt-in [`WeatherLocation`] was rejected. Never echoes user coordinates or labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WeatherLocationError {
    #[error("weather location label must be 1 to 80 printable characters")]
    InvalidLabel,
    #[error("weather latitude must be a finite number between -90 and 90")]
    InvalidLatitude,
    #[error("weather longitude must be a finite number between -180 and 180")]
    InvalidLongitude,
}

/// Opt-in weather location stored in encrypted `VaultSettings` (Issue #109).
///
/// Never derived from GPS or IP geolocation: only ever set explicitly by the user in Settings.
/// `Debug` redacts label and coordinates so location data never leaks into logs.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeatherLocation {
    pub label: String,
    pub latitude: f64,
    pub longitude: f64,
    #[serde(default)]
    pub units: TemperatureUnit,
}

impl WeatherLocation {
    /// Validates coordinates and label bounds, returning a normalized copy.
    ///
    /// # Errors
    /// [`WeatherLocationError`] if latitude, longitude, or label is out of bounds or malformed.
    pub fn validated(&self) -> Result<Self, WeatherLocationError> {
        if !self.latitude.is_finite() || !(-90.0..=90.0).contains(&self.latitude) {
            return Err(WeatherLocationError::InvalidLatitude);
        }
        if !self.longitude.is_finite() || !(-180.0..=180.0).contains(&self.longitude) {
            return Err(WeatherLocationError::InvalidLongitude);
        }
        if self.label.chars().any(char::is_control) {
            return Err(WeatherLocationError::InvalidLabel);
        }
        let label = self.label.trim();
        let len = label.chars().count();
        if len == 0 || len > MAX_WEATHER_LABEL_CHARS {
            return Err(WeatherLocationError::InvalidLabel);
        }
        Ok(Self {
            label: label.to_owned(),
            latitude: if self.latitude == 0.0 { 0.0 } else { self.latitude },
            longitude: if self.longitude == 0.0 { 0.0 } else { self.longitude },
            units: self.units,
        })
    }
}

impl fmt::Debug for WeatherLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WeatherLocation")
            .field("label", &"[REDACTED]")
            .field("latitude", &"[REDACTED]")
            .field("longitude", &"[REDACTED]")
            .field("units", &self.units)
            .finish()
    }
}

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

    #[test]
    fn weather_location_validation_and_redacted_debug() {
        let valid = WeatherLocation {
            label: "  Austin, Texas  ".to_owned(),
            latitude: 30.2672,
            longitude: -97.7431,
            units: TemperatureUnit::Fahrenheit,
        };
        let normalized = valid.validated().expect("valid location");
        assert_eq!(normalized.label, "Austin, Texas");
        assert_eq!(normalized.units, TemperatureUnit::Fahrenheit);

        // Boundary coordinates pass; -0.0 normalizes to 0.0.
        let poles = WeatherLocation {
            label: "South Pole".to_owned(),
            latitude: -90.0,
            longitude: 180.0,
            units: TemperatureUnit::Celsius,
        };
        assert!(poles.validated().is_ok());
        let zero = WeatherLocation {
            label: "Null Island".to_owned(),
            latitude: -0.0,
            longitude: -0.0,
            units: TemperatureUnit::Celsius,
        }
        .validated()
        .expect("zero");
        assert!(!zero.latitude.is_sign_negative());
        assert!(!zero.longitude.is_sign_negative());

        // Debug must never reveal coordinates or city label.
        let printed = format!("{normalized:?}");
        for secret in ["Austin", "Texas", "30.2672", "-97.7431"] {
            assert!(!printed.contains(secret), "{printed}");
        }
        assert!(printed.contains("Fahrenheit"), "{printed}");

        // Out-of-range or non-finite coordinates fail.
        for bad_lat in [-90.01, 90.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let loc = WeatherLocation {
                latitude: bad_lat,
                ..normalized.clone()
            };
            assert_eq!(loc.validated(), Err(WeatherLocationError::InvalidLatitude));
        }
        for bad_lon in [-180.01, 180.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let loc = WeatherLocation {
                longitude: bad_lon,
                ..normalized.clone()
            };
            assert_eq!(loc.validated(), Err(WeatherLocationError::InvalidLongitude));
        }

        // Empty, control-char, or over-80-char labels fail.
        for bad_label in ["", "   ", "Austin\nTX", &"a".repeat(MAX_WEATHER_LABEL_CHARS + 1)] {
            let loc = WeatherLocation {
                label: bad_label.to_owned(),
                ..normalized.clone()
            };
            assert_eq!(loc.validated(), Err(WeatherLocationError::InvalidLabel));
        }
        // Exactly 80 chars passes.
        let exact = WeatherLocation {
            label: "é".repeat(MAX_WEATHER_LABEL_CHARS),
            ..normalized
        };
        assert!(exact.validated().is_ok());
    }
}
