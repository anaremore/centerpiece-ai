//! Read-only `doctor [--json]` CLI self-audit (Issue #106, ADR-070).
//!
//! Parses configuration leniently enough to audit misconfigurations (non-loopback bind,
//! non-loopback Ollama, cloud model tags, plaintext `ws://` relay, plaintext `http://` remote
//! MCP server) without aborting before producing a structured report, and NEVER mutates any file,
//! key, database, or network state.

use std::{fmt::Write as _, fs, path::PathBuf};

use anyhow::Context;
use core_api::{
    run_doctor, AclAuditInput, DoctorInput, DoctorReport, OllamaAuditInput, PrivacyAuditInput,
    TransportAuditInput, VaultEncryptionState, VaultSettings, LAN_TLS_SECRET_KEY,
    OLLAMA_PROBE_TIMEOUT, STRICT_LATCH_KEY, VAULT_SETTINGS_KEY,
};
use core_store::SqliteStore;
use core_types::{AppConfig, PrivacyPolicy, APP_NAME, SLUG};
use toml::{Table, Value};

use crate::{
    config::{DaemonSection, MasterKeyStore, Overrides},
    keystore::{self, KeyLocation},
};

/// Vault key of the saved privacy policy (matches `core_api::records::POLICY_KEY`).
const POLICY_KEY: &str = "privacy_policy";

/// Runs the read-only security self-audit from disk config + vault without modifying anything.
pub async fn run_cli_doctor(
    overrides: &Overrides,
    probe_ollama: bool,
) -> anyhow::Result<DoctorReport> {
    let config_path = overrides
        .config
        .clone()
        .unwrap_or_else(core_types::config_file_path);
    let raw_toml = match fs::read_to_string(&config_path) {
        Ok(text) => text,
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound && overrides.config.is_none() =>
        {
            String::new()
        }
        Err(err) => {
            return Err(err).context("cannot read the configuration file");
        }
    };
    run_cli_doctor_from_toml(&raw_toml, overrides, probe_ollama).await
}

async fn run_cli_doctor_from_toml(
    raw_toml: &str,
    overrides: &Overrides,
    probe_ollama: bool,
) -> anyhow::Result<DoctorReport> {
    let mut table: Table = raw_toml.parse().context("configuration file is not valid TOML")?;
    let local_model_explicit = table.contains_key("local_llm_model");
    let local_url_explicit = table.contains_key("local_llm_base_url");
    let privacy_pinned = table.contains_key("preset") || table.contains_key("privacy");
    let relay_pinned = table.contains_key("relay_url");

    let daemon_val = table
        .remove("daemon")
        .unwrap_or_else(|| Value::Table(Table::new()));
    let backend_explicit = daemon_val
        .as_table()
        .is_some_and(|t| t.contains_key("local_llm_backend"));
    let local_pinned = local_model_explicit || local_url_explicit || backend_explicit;

    let daemon: DaemonSection = daemon_val.try_into().context("invalid [daemon] section")?;
    let app: AppConfig = Value::Table(table)
        .try_into()
        .context("invalid top-level configuration")?;

    let data_dir = overrides
        .data_dir
        .clone()
        .or_else(|| app.data_dir.clone())
        .unwrap_or_else(core_types::data_dir);
    let database_path = data_dir.join(format!("{SLUG}.db"));
    let master_key_file = daemon
        .master_key_file
        .clone()
        .unwrap_or_else(|| core_types::config_dir().join("master.key"));
    let recovery_kit_file = data_dir.join("recovery_kit.enc");
    let bootstrap_token_file = daemon
        .bootstrap_token_file
        .clone()
        .unwrap_or_else(|| data_dir.join("bootstrap.token"));
    let bind_addr = overrides
        .bind
        .clone()
        .unwrap_or_else(|| app.bind_addr.clone());

    let key_location = match (daemon.master_key_store, daemon.master_key_file.is_some()) {
        (MasterKeyStore::File, _) | (MasterKeyStore::Auto, true) => {
            KeyLocation::File(master_key_file.clone())
        }
        (MasterKeyStore::Auto, false) => KeyLocation::Keyring {
            account: keystore::keyring_account(&database_path),
            file: master_key_file.clone(),
            required: false,
        },
        (MasterKeyStore::Keyring, _) => KeyLocation::Keyring {
            account: keystore::keyring_account(&database_path),
            file: master_key_file.clone(),
            required: true,
        },
    };
    let master_key_in_keyring = matches!(key_location, KeyLocation::Keyring { .. });

    // Strictly read-only key load: never creates or migrates keys.
    let loaded_key = keystore::load_master_key(&key_location).ok().flatten();

    // Strictly read-only vault audit + optional settings/policy read.
    let mut vault_settings: Option<VaultSettings> = None;
    let mut vault_policy: Option<PrivacyPolicy> = None;
    let mut strict_latch_active = false;
    let mut lan_tls_pin_present = false;

    let encryption = if !database_path.exists() {
        VaultEncryptionState::NotInitialized
    } else if let Some(key) = &loaded_key {
        match SqliteStore::audit_file_read_only(&database_path, key) {
            Ok(audit) => {
                if let Ok(Some(raw)) =
                    SqliteStore::read_secret_file_read_only(&database_path, key, VAULT_SETTINGS_KEY)
                {
                    vault_settings = serde_json::from_slice(&raw).ok();
                }
                if let Ok(Some(raw)) =
                    SqliteStore::read_secret_file_read_only(&database_path, key, POLICY_KEY)
                {
                    vault_policy = serde_json::from_slice(&raw).ok();
                }
                strict_latch_active =
                    SqliteStore::has_secret_file_read_only(&database_path, key, STRICT_LATCH_KEY)
                        .unwrap_or(false);
                lan_tls_pin_present = SqliteStore::has_secret_file_read_only(
                    &database_path,
                    key,
                    LAN_TLS_SECRET_KEY,
                )
                .unwrap_or(false);
                VaultEncryptionState::Audited(audit)
            }
            Err(_) => VaultEncryptionState::OpenOrIntegrityFailed,
        }
    } else {
        VaultEncryptionState::MissingMasterKey
    };

    // Merge ADR-014 layer 2 (`VaultSettings`) under any fields pinned in `config.toml`.
    let mut local_backend = daemon.local_llm_backend;
    let mut local_base_url = app.local_llm_base_url.clone();
    let mut local_model = app.local_llm_model.clone();
    let mut relay_url = app.relay_url.clone();
    let mut cloud_configured = daemon.cloud.is_some()
        || daemon.cloud_cli_provider.is_some()
        || !daemon.cloud_cli_profiles.is_empty();

    if let Some(vault) = &vault_settings {
        if !local_pinned {
            if let Some(backend) = vault.local_llm_backend {
                local_backend = backend;
            }
            if let Some(url) = &vault.local_llm_base_url {
                local_base_url.clone_from(url);
            }
            if let Some(model) = &vault.local_llm_model {
                local_model.clone_from(model);
            }
        }
        if !relay_pinned {
            if let Some(url) = &vault.relay_url {
                let trimmed = url.trim().trim_end_matches('/');
                if !trimmed.is_empty() {
                    relay_url = Some(trimmed.to_owned());
                }
            }
        }
        if !cloud_configured {
            if let Some(profiles) = &vault.cloud_cli_profiles {
                cloud_configured = !profiles.is_empty();
            }
        }
    }

    let policy = if privacy_pinned {
        if strict_latch_active {
            app.privacy.tightened_to_strict_local()
        } else {
            app.privacy.clone()
        }
    } else if let Some(saved) = vault_policy {
        saved
    } else if let Some(preset) = vault_settings.as_ref().and_then(|v| v.privacy_preset) {
        PrivacyPolicy::from_preset(preset)
    } else {
        app.privacy.clone()
    };

    let mut extra_local_models = Vec::new();
    if let Some(embed) = &daemon.local_embedding_model {
        extra_local_models.push(embed.clone());
    }
    if let Some(intent) = &daemon.intent_router_model {
        extra_local_models.push(intent.clone());
    }

    let mcp_servers = daemon
        .mcp_servers
        .iter()
        .map(|section| section.to_doctor_audit())
        .collect();

    let input = DoctorInput {
        acl: AclAuditInput {
            data_dir: Some(data_dir),
            database_path: Some(database_path),
            master_key_file: Some(master_key_file),
            master_key_in_keyring,
            recovery_kit_file: Some(recovery_kit_file),
            bootstrap_token_file: Some(bootstrap_token_file),
        },
        encryption,
        ollama: OllamaAuditInput {
            backend: local_backend,
            base_url: local_base_url,
            allow_non_loopback: false,
            model: local_model,
            extra_local_models,
            probe_reachable: probe_ollama,
            probe_timeout: OLLAMA_PROBE_TIMEOUT,
        },
        mcp_servers,
        transport: TransportAuditInput {
            bind_addr,
            http_tls_enabled: false,
            lan_enabled: daemon.lan.enabled,
            lan_port: daemon.lan.enabled.then_some(daemon.lan.port),
            lan_tls_pin_present,
            relay_url,
        },
        privacy: PrivacyAuditInput {
            policy,
            cloud_configured,
            paid_api_fallback: daemon.allow_paid_api_fallback,
            strict_latch_active,
        },
    };

    Ok(run_doctor(&input).await)
}

/// Formats a [`DoctorReport`] as clean grouped human-readable text for terminal output.
#[must_use]
pub fn format_human_report(report: &DoctorReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{APP_NAME} security & privacy self-audit ({})",
        report.checked_at
    );
    let _ = writeln!(out);
    for check in &report.checks {
        let _ = writeln!(
            out,
            "[{}] {} ({})",
            check.status.badge_upper(),
            check.title,
            check.id
        );
        let _ = writeln!(out, "       {}", check.summary);
        if let Some(hint) = &check.remediation {
            let _ = writeln!(out, "       Fix: {hint}");
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Summary: {} passed, {} warnings, {} failed (overall: {})",
        report.summary.pass,
        report.summary.warn,
        report.summary.fail,
        report.summary.overall.as_str()
    );
    out
}

/// Helper to build `DoctorContext` for the live `serve` daemon's `AppState`.
pub fn build_live_doctor_context(
    config: &crate::config::Config,
    bound_addr: std::net::SocketAddr,
) -> core_api::DoctorContext {
    let master_key_in_keyring = matches!(
        config.master_key_location(),
        KeyLocation::Keyring { .. }
    );
    let mut extra_local_models = Vec::new();
    if let Some(embed) = &config.daemon.local_embedding_model {
        extra_local_models.push(embed.clone());
    }
    if let Some(intent) = &config.daemon.intent_router_model {
        extra_local_models.push(intent.clone());
    }
    let mut mcp_http_endpoints = std::collections::BTreeMap::new();
    for section in &config.daemon.mcp_servers {
        if let Some(url) = &section.url {
            mcp_http_endpoints.insert(section.id.clone(), url.clone());
        }
    }
    let bootstrap_token_file: PathBuf = config
        .daemon
        .bootstrap_token_file
        .clone()
        .unwrap_or_else(|| config.generated_token_file());

    core_api::DoctorContext {
        data_dir: Some(config.data_dir.clone()),
        database_path: Some(config.database()),
        master_key_file: Some(config.master_key_file()),
        master_key_in_keyring,
        recovery_kit_file: Some(config.recovery_kit_file()),
        bootstrap_token_file: Some(bootstrap_token_file),
        bind_addr: bound_addr.to_string(),
        http_tls_enabled: false,
        lan_enabled: config.daemon.lan.enabled,
        lan_port: config.daemon.lan.enabled.then_some(config.daemon.lan.port),
        extra_local_models,
        mcp_http_endpoints,
        paid_api_fallback: config.daemon.allow_paid_api_fallback,
        probe_ollama: true,
    }
}

#[cfg(test)]
mod tests {
    use core_api::DoctorStatus;
    use core_store::{SecretVaultStore, SqliteStore, StoreKey};

    use super::*;

    #[tokio::test]
    async fn cli_doctor_flags_insecure_config_and_leaks_zero_pii() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secret_dir_marker = "dave-private-dir-5519";
        let data_dir = dir.path().join(secret_dir_marker);
        fs::create_dir_all(&data_dir).expect("mkdir");
        let key_path = data_dir.join("master.key");

        let toml_text = format!(
            r#"
bind_addr = "0.0.0.0:8420"
local_llm_base_url = "http://user:topsecret99@192.168.1.99:11434"
local_llm_model = "deepseek-v3.1:671b-cloud"
relay_url = "ws://relay.insecure.example:9000"

[daemon]
master_key_store = "file"
master_key_file = {:?}

[[daemon.mcp_servers]]
id = "remote-bad"
domain = "notes"
url = "http://mcp.insecure.example/rpc"
[daemon.mcp_servers.tool_effects]
delete_note = "read_only"
"#,
            key_path.to_string_lossy()
        );

        let overrides = Overrides {
            config: None,
            bind: None,
            data_dir: Some(data_dir),
        };
        let report = run_cli_doctor_from_toml(&toml_text, &overrides, false)
            .await
            .expect("doctor report");
        assert_eq!(report.summary.overall, DoctorStatus::Fail);
        assert_eq!(report.summary.overall.exit_code(), 2);

        let by_id = |id: &str| {
            report
                .checks
                .iter()
                .find(|c| c.id == id)
                .expect("check present")
        };
        assert_eq!(by_id("ollama_isolation").status, DoctorStatus::Fail);
        assert_eq!(by_id("mcp_posture").status, DoctorStatus::Fail);
        assert_eq!(by_id("transport_security").status, DoctorStatus::Fail);

        let json = serde_json::to_string_pretty(&report).expect("json");
        let human = format_human_report(&report);
        for text in [&json, &human] {
            assert!(!text.contains(secret_dir_marker), "path leaked: {text}");
            assert!(!text.contains("topsecret99"), "credentials leaked: {text}");
        }
        assert!(human.contains("[FAIL]"));
        assert!(human.contains("Summary:"));
        assert!(human.contains(APP_NAME));
    }

    #[tokio::test]
    async fn cli_doctor_is_strictly_read_only_on_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("vault-ro-test");
        fs::create_dir_all(&data_dir).expect("mkdir");
        let db_path = data_dir.join(format!("{SLUG}.db"));
        let key_path = data_dir.join("master.key");

        let key = crate::secrets::open_master_key(&key_path, &db_path).expect("key");
        {
            let store = SqliteStore::open(&db_path, key).expect("store");
            store
                .put_secret("canary_key", b"never-leak-this-secret-3381")
                .await
                .expect("put");
            store.checkpoint_wal().await.expect("checkpoint");
        }

        let entries_before: Vec<String> = fs::read_dir(&data_dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        let db_bytes_before = fs::read(&db_path).expect("read db");

        let toml_text = format!(
            r#"
bind_addr = "127.0.0.1:8420"
local_llm_base_url = "http://127.0.0.1:11434"
local_llm_model = "qwen3:8b"

[daemon]
master_key_store = "file"
master_key_file = {:?}
"#,
            key_path.to_string_lossy()
        );
        let overrides = Overrides {
            config: None,
            bind: None,
            data_dir: Some(data_dir.clone()),
        };

        let report = run_cli_doctor_from_toml(&toml_text, &overrides, false)
            .await
            .expect("doctor");
        let by_id = |id: &str| {
            report
                .checks
                .iter()
                .find(|c| c.id == id)
                .expect("check present")
        };
        assert_eq!(by_id("vault_encryption").status, DoctorStatus::Pass);
        assert_eq!(by_id("ollama_isolation").status, DoctorStatus::Pass);
        assert_eq!(by_id("mcp_posture").status, DoctorStatus::Pass);
        assert_eq!(by_id("transport_security").status, DoctorStatus::Pass);
        assert_eq!(by_id("privacy_mode").status, DoctorStatus::Pass);

        let entries_after: Vec<String> = fs::read_dir(&data_dir)
            .expect("read_dir after")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries_before, entries_after, "doctor must not create or delete files");
        assert_eq!(
            fs::read(&db_path).expect("read db after"),
            db_bytes_before,
            "doctor must not modify vault.db"
        );

        let json = serde_json::to_string(&report).expect("json");
        assert!(!json.contains("never-leak-this-secret-3381"));
        assert!(!json.contains("vault-ro-test"));
        let _ = StoreKey::from_bytes([0; 32]);
    }
}
