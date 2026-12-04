use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::privacy::PrivacyPolicy;

/// Daemon runtime configuration (non-secret settings only; secrets live in the encrypted vault).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    /// Local HTTP/WS bind address (loopback by default).
    pub bind_addr: String,
    /// Optional explicit data directory override; defaults to XDG data dir.
    pub data_dir: Option<PathBuf>,
    /// User-configurable domain privacy policy and cloud budget caps.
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
            privacy: PrivacyPolicy::default(),
            local_llm_base_url: "http://127.0.0.1:11434".to_owned(),
            local_llm_model: "qwen2.5:14b".to_owned(),
            relay_url: None,
            raw_capture_ttl_hours: 48,
        }
    }
}
