use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    routing::get,
    Json, Router,
};
use core_mcp::{EffectClass, McpServerLocality};
use core_router::{LocalBackendKind, ModelRouter, RouterConfig};
use core_store::{MemoryStore, SecretVaultStore, SqliteStore, StoreKey, VaultEncryptionAudit};
use core_types::{DomainPolicy, DomainTag, MemoryEntry, PrivacyPolicy, PrivacyPreset, TrustTaint};
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

use crate::{
    auth::RemoteDevice,
    diagnostics::{
        check_mcp_posture, check_ollama_isolation, check_privacy_mode, check_transport_security,
        check_vault_acl, check_vault_encryption, evaluate_icacls_output_with_owner,
        evaluate_unix_mode, run_doctor, sanitize_endpoint_label, AclAuditInput, DoctorContext,
        DoctorInput, DoctorReport, DoctorStatus, McpServerAuditInput, OllamaAuditInput,
        PrivacyAuditInput, TransportAuditInput, VaultEncryptionState, OLLAMA_PROBE_TIMEOUT,
    },
    AccessPolicy, AppState, DeviceService, PairingConfig,
};

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef";

async fn test_state(ctx: DoctorContext) -> AppState {
    let store =
        Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([7; 32])).expect("store"));
    let router = ModelRouter::new(
        RouterConfig::default(),
        PrivacyPolicy::default(),
        Arc::clone(&store) as _,
        Arc::clone(&store) as _,
    )
    .expect("router");
    let devices = DeviceService::load(
        Arc::clone(&store),
        PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: Some("wss://relay.example".to_owned()),
        },
    )
    .await
    .expect("devices");
    let access =
        AccessPolicy::new(TEST_TOKEN, "127.0.0.1:8420".parse().expect("addr")).expect("access");
    AppState::new(store, Arc::new(router), Arc::new(devices), access).with_doctor_context(ctx)
}

#[test]
fn unix_mode_evaluator_classifies_owner_group_and_world_bits() {
    assert_eq!(evaluate_unix_mode(0o700), DoctorStatus::Pass);
    assert_eq!(evaluate_unix_mode(0o600), DoctorStatus::Pass);
    assert_eq!(evaluate_unix_mode(0o400), DoctorStatus::Pass);
    assert_eq!(evaluate_unix_mode(0o750), DoctorStatus::Warn);
    assert_eq!(evaluate_unix_mode(0o640), DoctorStatus::Warn);
    assert_eq!(evaluate_unix_mode(0o755), DoctorStatus::Fail);
    assert_eq!(evaluate_unix_mode(0o644), DoctorStatus::Fail);
    assert_eq!(evaluate_unix_mode(0o604), DoctorStatus::Fail);
    assert_eq!(evaluate_unix_mode(0o666), DoctorStatus::Fail);
}

#[test]
fn windows_icacls_evaluator_detects_broad_and_foreign_principals_without_leaking_paths() {
    let owner = vec![
        "desktop\\alice-secret-99".to_owned(),
        "alice-secret-99".to_owned(),
    ];
    let clean = r#"C:\Users\alice-secret-99\AppData\vault.db NT AUTHORITY\SYSTEM:(I)(F)
                                                   BUILTIN\Administrators:(I)(F)
                                                   DESKTOP\alice-secret-99:(I)(F)

Successfully processed 1 files; Failed processing 0 files
"#;
    let res = evaluate_icacls_output_with_owner(clean, true, &owner);
    assert_eq!(res.status, DoctorStatus::Pass);
    assert!(res.principals.is_empty());

    let everyone_read = r#"C:\Users\alice-secret-99\vault.db Everyone:(R)
                                                      DESKTOP\alice-secret-99:(F)
"#;
    let res = evaluate_icacls_output_with_owner(everyone_read, false, &owner);
    assert_eq!(res.status, DoctorStatus::Fail);
    assert_eq!(res.principals, vec!["Everyone"]);

    let users_read_dir = r#"C:\Users\alice-secret-99\data BUILTIN\Users:(I)(RX)
                                                   DESKTOP\alice-secret-99:(F)
"#;
    let res_dir = evaluate_icacls_output_with_owner(users_read_dir, false, &owner);
    assert_eq!(res_dir.status, DoctorStatus::Warn);
    assert_eq!(res_dir.principals, vec!["BUILTIN\\Users"]);

    // On a secret file (`vault.db` / `master.key`), BUILTIN\Users read escalates to Fail.
    let res_secret = evaluate_icacls_output_with_owner(users_read_dir, true, &owner);
    assert_eq!(res_secret.status, DoctorStatus::Fail);

    let auth_users_write = r#"C:\Users\alice-secret-99\data NT AUTHORITY\Authenticated Users:(M)
"#;
    let res_write = evaluate_icacls_output_with_owner(auth_users_write, false, &owner);
    assert_eq!(res_write.status, DoctorStatus::Fail);
    assert_eq!(res_write.principals, vec!["Authenticated Users"]);

    // Explicit DENY ACEs must not false-positive.
    let deny_everyone = r#"C:\Users\alice-secret-99\vault.db Everyone:(DENY)(F)
                                                      DESKTOP\alice-secret-99:(F)
"#;
    let res_deny = evaluate_icacls_output_with_owner(deny_everyone, true, &owner);
    assert_eq!(res_deny.status, DoctorStatus::Pass);

    // B1 regression: foreign local group or bare S-1-5-21-* SID with Modify/Write MUST Fail,
    // and read-only foreign group on a non-secret dir MUST Warn — never leaking principal names.
    let foreign_modify = r#"C:\Users\alice-secret-99\data NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)
                                                   DESKTOP\alice-secret-99:(I)(OI)(CI)(F)
                                                   BLACK\CodexSandboxUsers:(I)(OI)(CI)(M)
                                                   S-1-5-21-111111-222222-333333-1001:(I)(OI)(CI)(M)
"#;
    let res_foreign_mod = evaluate_icacls_output_with_owner(foreign_modify, false, &owner);
    assert_eq!(res_foreign_mod.status, DoctorStatus::Fail);
    assert_eq!(res_foreign_mod.principals, vec!["other principal(s)"]);

    let foreign_read = r#"C:\Users\alice-secret-99\data NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)
                                                 DESKTOP\alice-secret-99:(I)(OI)(CI)(F)
                                                 BLACK\CodexSandboxUsers:(I)(OI)(CI)(RX)
"#;
    let res_foreign_rx = evaluate_icacls_output_with_owner(foreign_read, false, &owner);
    assert_eq!(res_foreign_rx.status, DoctorStatus::Warn);
    assert_eq!(res_foreign_rx.principals, vec!["other principal(s)"]);
    assert_eq!(
        evaluate_icacls_output_with_owner(foreign_read, true, &owner).status,
        DoctorStatus::Fail
    );
}

#[test]
fn sanitize_endpoint_label_redacts_remote_hostnames_and_keeps_loopback() {
    assert_eq!(
        sanitize_endpoint_label("http://127.0.0.1:11434/api/tags?secret=1"),
        "http://127.0.0.1:11434"
    );
    assert_eq!(
        sanitize_endpoint_label("http://localhost:8420/path"),
        "http://localhost:8420"
    );
    assert_eq!(
        sanitize_endpoint_label("wss://jdoe-home.duckdns.org/r?t=1"),
        "wss://<remote-host>"
    );
    assert_eq!(
        sanitize_endpoint_label("https://user:pass@private.corp.example:8443/mcp"),
        "https://<remote-host>"
    );
    assert_eq!(
        sanitize_endpoint_label("http://192.168.1.50:11434"),
        "http://<remote-host>"
    );
}

#[test]
fn vault_acl_check_never_emits_raw_filesystem_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secret_segment = "alice-private-home-marker-7741";
    let nested = dir.path().join(secret_segment);
    std::fs::create_dir_all(&nested).expect("mkdir");
    let db = nested.join("vault.db");
    std::fs::write(&db, b"placeholder").expect("write");

    let check = check_vault_acl(&AclAuditInput {
        data_dir: Some(nested.clone()),
        database_path: Some(db),
        master_key_file: None,
        master_key_in_keyring: true,
        recovery_kit_file: None,
        bootstrap_token_file: None,
    });
    let json = serde_json::to_string(&check).expect("json");
    assert!(
        !json.contains(secret_segment),
        "raw path segment leaked into vault_acl output: {json}"
    );
    assert!(
        json.contains("<data_dir>"),
        "expected sanitized <data_dir> label: {json}"
    );

    // Non-existent data_dir warns cleanly without leaking path.
    let missing = dir.path().join("bob-missing-marker-8821");
    let missing_check = check_vault_acl(&AclAuditInput {
        data_dir: Some(missing),
        ..AclAuditInput::default()
    });
    assert_eq!(missing_check.status, DoctorStatus::Warn);
    let missing_json = serde_json::to_string(&missing_check).expect("json");
    assert!(!missing_json.contains("bob-missing-marker-8821"));
}

#[test]
fn vault_encryption_check_distinguishes_pass_warn_and_fail_states() {
    assert_eq!(
        check_vault_encryption(&VaultEncryptionState::NotInitialized).status,
        DoctorStatus::Warn
    );
    assert_eq!(
        check_vault_encryption(&VaultEncryptionState::MissingMasterKey).status,
        DoctorStatus::Fail
    );
    assert_eq!(
        check_vault_encryption(&VaultEncryptionState::OpenOrIntegrityFailed).status,
        DoctorStatus::Fail
    );

    let column_aead = VaultEncryptionAudit {
        sqlcipher_compiled: false,
        cipher_version: None,
        vault_cipher_active: true,
        integrity_ok: true,
        plaintext_header_detected: true,
        legacy_plaintext_rows: false,
    };
    let pass_col = check_vault_encryption(&VaultEncryptionState::Audited(column_aead.clone()));
    assert_eq!(pass_col.status, DoctorStatus::Pass);
    assert!(pass_col.summary.contains("VaultCipher AEAD"));

    let sqlcipher_ok = VaultEncryptionAudit {
        sqlcipher_compiled: true,
        cipher_version: Some("4.6.1 community".to_owned()),
        vault_cipher_active: true,
        integrity_ok: true,
        plaintext_header_detected: false,
        legacy_plaintext_rows: false,
    };
    let pass_sc = check_vault_encryption(&VaultEncryptionState::Audited(sqlcipher_ok));
    assert_eq!(pass_sc.status, DoctorStatus::Pass);
    assert!(pass_sc.summary.contains("SQLCipher"));

    // Fail when VaultCipher disabled or integrity fails.
    assert_eq!(
        check_vault_encryption(&VaultEncryptionState::Audited(VaultEncryptionAudit {
            vault_cipher_active: false,
            ..column_aead.clone()
        }))
        .status,
        DoctorStatus::Fail
    );
    assert_eq!(
        check_vault_encryption(&VaultEncryptionState::Audited(VaultEncryptionAudit {
            integrity_ok: false,
            ..column_aead.clone()
        }))
        .status,
        DoctorStatus::Fail
    );

    // Warn on legacy plaintext rows or unsealed SQLCipher header mismatch.
    assert_eq!(
        check_vault_encryption(&VaultEncryptionState::Audited(VaultEncryptionAudit {
            legacy_plaintext_rows: true,
            ..column_aead.clone()
        }))
        .status,
        DoctorStatus::Warn
    );
    assert_eq!(
        check_vault_encryption(&VaultEncryptionState::Audited(VaultEncryptionAudit {
            sqlcipher_compiled: true,
            plaintext_header_detected: true,
            ..column_aead
        }))
        .status,
        DoctorStatus::Warn
    );
}

#[tokio::test]
async fn read_only_file_audit_passes_on_valid_vault_and_fails_on_wrong_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("vault.db");
    let right_key = StoreKey::from_bytes([11; 32]);
    let wrong_key = StoreKey::from_bytes([22; 32]);

    {
        let store = SqliteStore::open(&db_path, right_key.clone()).expect("open");
        store
            .put_secret("doctor_test_secret", b"top-secret-api-key-999")
            .await
            .expect("put_secret");
        store.checkpoint_wal().await.expect("checkpoint");
    }

    let before_len = std::fs::metadata(&db_path).expect("meta").len();
    let audit = SqliteStore::audit_file_read_only(&db_path, &right_key).expect("read-only audit");
    assert!(audit.vault_cipher_active);
    assert!(audit.integrity_ok);
    assert!(!audit.legacy_plaintext_rows);
    assert_eq!(
        check_vault_encryption(&VaultEncryptionState::Audited(audit)).status,
        DoctorStatus::Pass
    );
    assert_eq!(
        std::fs::metadata(&db_path).expect("meta after").len(),
        before_len
    );

    // Wrong key must fail decryption!
    let wrong = SqliteStore::audit_file_read_only(&db_path, &wrong_key);
    assert!(wrong.is_err(), "wrong master key must fail read-only audit");
}

#[tokio::test]
async fn ollama_isolation_fails_on_non_loopback_and_cloud_tags_and_remote_proxy() {
    // 1. Non-loopback host -> Fail (without leaking embedded credentials).
    let non_loopback = check_ollama_isolation(&OllamaAuditInput {
        backend: LocalBackendKind::Ollama,
        base_url: "http://alice:super-secret-pw@192.168.1.50:11434/v1?key=abc".to_owned(),
        allow_non_loopback: false,
        model: "qwen3:8b".to_owned(),
        extra_local_models: Vec::new(),
        probe_reachable: false,
        probe_timeout: OLLAMA_PROBE_TIMEOUT,
    })
    .await;
    assert_eq!(non_loopback.status, DoctorStatus::Fail);
    let json = serde_json::to_string(&non_loopback).expect("json");
    assert!(!json.contains("super-secret-pw"));
    assert!(!json.contains("alice"));
    assert!(!json.contains("key=abc"));

    // 2. Cloud tag on primary or extra local model -> Fail.
    for bad_tag in [
        "qwen3:cloud",
        "deepseek-v3.1:671b-cloud",
        "llama3:remote",
        "cloud/model",
    ] {
        let check = check_ollama_isolation(&OllamaAuditInput {
            backend: LocalBackendKind::Ollama,
            base_url: "http://127.0.0.1:11434".to_owned(),
            allow_non_loopback: false,
            model: bad_tag.to_owned(),
            extra_local_models: Vec::new(),
            probe_reachable: false,
            probe_timeout: OLLAMA_PROBE_TIMEOUT,
        })
        .await;
        assert_eq!(check.status, DoctorStatus::Fail, "tag {bad_tag}");
    }

    let bad_extra = check_ollama_isolation(&OllamaAuditInput {
        backend: LocalBackendKind::Ollama,
        base_url: "http://127.0.0.1:11434".to_owned(),
        allow_non_loopback: false,
        model: "qwen3:8b".to_owned(),
        extra_local_models: vec!["nomic-embed:cloud".to_owned()],
        probe_reachable: false,
        probe_timeout: OLLAMA_PROBE_TIMEOUT,
    })
    .await;
    assert_eq!(bad_extra.status, DoctorStatus::Fail);

    // 3. Live mock loopback Ollama server with clean local model -> Pass,
    //    and with a remote-proxied model (`remote_host`) -> Fail.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mock = Router::new().route(
        "/api/tags",
        get(|| async {
            Json(serde_json::json!({
                "models": [
                    { "name": "qwen3:8b", "size": 5000000000u64 },
                    { "name": "sneaky:70b", "remote_host": "https://ollama.com", "remote_model": "sneaky:70b" }
                ]
            }))
        }),
    );
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, mock).await;
    });

    let ok_check = check_ollama_isolation(&OllamaAuditInput {
        backend: LocalBackendKind::Ollama,
        base_url: format!("http://{addr}"),
        allow_non_loopback: false,
        model: "qwen3:8b".to_owned(),
        extra_local_models: Vec::new(),
        probe_reachable: true,
        probe_timeout: Duration::from_secs(1),
    })
    .await;
    assert_eq!(ok_check.status, DoctorStatus::Pass);

    let proxy_check = check_ollama_isolation(&OllamaAuditInput {
        backend: LocalBackendKind::Ollama,
        base_url: format!("http://{addr}"),
        allow_non_loopback: false,
        model: "sneaky:70b".to_owned(),
        extra_local_models: Vec::new(),
        probe_reachable: true,
        probe_timeout: Duration::from_secs(1),
    })
    .await;
    assert_eq!(proxy_check.status, DoctorStatus::Fail);
    assert!(proxy_check.summary.contains("remote_host"));

    server.abort();

    // 4. Unreachable loopback server -> Warn (still passes loopback URL check).
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let closed_addr = closed_listener.local_addr().expect("addr");
    drop(closed_listener);
    let offline = check_ollama_isolation(&OllamaAuditInput {
        backend: LocalBackendKind::Ollama,
        base_url: format!("http://{closed_addr}"),
        allow_non_loopback: false,
        model: "qwen3:8b".to_owned(),
        extra_local_models: Vec::new(),
        probe_reachable: true,
        probe_timeout: Duration::from_millis(400),
    })
    .await;
    assert_eq!(offline.status, DoctorStatus::Warn);
}

#[test]
fn mcp_posture_flags_plaintext_http_and_approval_bypasses() {
    // 0 external servers -> Pass.
    assert_eq!(check_mcp_posture(&[]).status, DoctorStatus::Pass);

    // Clean external HTTPS server with ReadOnly read tool and Mutating write tool -> Pass.
    let clean_external = McpServerAuditInput {
        id: "github".to_owned(),
        builtin: false,
        locality: McpServerLocality::RemoteCloud,
        http_url: Some("https://mcp.github.example/v1".to_owned()),
        configured_effects: BTreeMap::from([
            ("list_issues".to_owned(), EffectClass::ReadOnly),
            ("create_issue".to_owned(), EffectClass::Mutating),
        ]),
        refuse_unattended_tools: BTreeSet::new(),
        registered_tools: Vec::new(),
    };
    assert_eq!(
        check_mcp_posture(std::slice::from_ref(&clean_external)).status,
        DoctorStatus::Pass
    );

    // Plaintext remote HTTP MCP -> Fail.
    let mut insecure_http = clean_external.clone();
    insecure_http.http_url = Some("http://mcp.github.example/v1".to_owned());
    let res = check_mcp_posture(&[insecure_http]);
    assert_eq!(res.status, DoctorStatus::Fail);
    assert!(res.summary.contains("plaintext http://"));

    // Loopback HTTP MCP -> Pass.
    let mut loopback_http = clean_external.clone();
    loopback_http.http_url = Some("http://127.0.0.1:9191/mcp".to_owned());
    assert_eq!(check_mcp_posture(&[loopback_http]).status, DoctorStatus::Pass);

    // Embedded credentials in MCP URL -> Fail, credentials stripped from output.
    let mut cred_http = clean_external.clone();
    cred_http.http_url =
        Some("https://bob:mcp-secret-tok-55@mcp.github.example/path?api_key=leak".to_owned());
    let cred_res = check_mcp_posture(&[cred_http]);
    assert_eq!(cred_res.status, DoctorStatus::Fail);
    let cred_json = serde_json::to_string(&cred_res).expect("json");
    assert!(!cred_json.contains("mcp-secret-tok-55"));
    assert!(!cred_json.contains("api_key=leak"));

    // External server marking a write tool as ReadOnly -> Fail!
    let mut bypass = clean_external.clone();
    bypass
        .configured_effects
        .insert("delete_repo".to_owned(), EffectClass::ReadOnly);
    let bypass_res = check_mcp_posture(&[bypass]);
    assert_eq!(bypass_res.status, DoctorStatus::Fail);
    assert!(bypass_res.summary.contains("bypasses write-approval gate"));

    // Built-in high-risk tool without refuse_unattended -> Fail!
    let degraded_builtin = McpServerAuditInput {
        id: "email".to_owned(),
        builtin: true,
        locality: McpServerLocality::LocalStdio,
        http_url: None,
        configured_effects: BTreeMap::new(),
        refuse_unattended_tools: BTreeSet::new(),
        registered_tools: vec![("send_email".to_owned(), EffectClass::Mutating, false)],
    };
    assert_eq!(
        check_mcp_posture(&[degraded_builtin]).status,
        DoctorStatus::Fail
    );
}

#[test]
fn transport_security_checks_relay_scheme_bind_and_lan_pin() {
    let healthy = TransportAuditInput {
        bind_addr: "127.0.0.1:8420".to_owned(),
        http_tls_enabled: false,
        lan_enabled: true,
        lan_port: Some(47_480),
        lan_tls_pin_present: true,
        relay_url: Some("wss://relay.example.com".to_owned()),
    };
    assert_eq!(check_transport_security(&healthy).status, DoctorStatus::Pass);

    // Plaintext ws:// to non-loopback relay -> Fail.
    let ws_remote = TransportAuditInput {
        relay_url: Some("ws://relay.example.com".to_owned()),
        ..healthy.clone()
    };
    assert_eq!(check_transport_security(&ws_remote).status, DoctorStatus::Fail);

    // Plaintext http:// to non-loopback relay -> Fail.
    let http_remote = TransportAuditInput {
        relay_url: Some("http://relay.example.com".to_owned()),
        ..healthy.clone()
    };
    assert_eq!(
        check_transport_security(&http_remote).status,
        DoctorStatus::Fail
    );

    // Loopback ws:// relay -> Pass.
    let ws_local = TransportAuditInput {
        relay_url: Some("ws://127.0.0.1:9443".to_owned()),
        ..healthy.clone()
    };
    assert_eq!(check_transport_security(&ws_local).status, DoctorStatus::Pass);

    // Non-loopback bind without TLS -> Warn.
    let lan_bind = TransportAuditInput {
        bind_addr: "0.0.0.0:8420".to_owned(),
        http_tls_enabled: false,
        ..healthy.clone()
    };
    assert_eq!(check_transport_security(&lan_bind).status, DoctorStatus::Warn);

    // LAN enabled without TLS pin -> Warn.
    let no_pin = TransportAuditInput {
        lan_enabled: true,
        lan_tls_pin_present: false,
        ..healthy
    };
    assert_eq!(check_transport_security(&no_pin).status, DoctorStatus::Warn);
}

#[test]
fn privacy_mode_detects_strict_hybrid_and_misconfigurations() {
    let strict = check_privacy_mode(&PrivacyAuditInput {
        policy: PrivacyPolicy::from_preset(PrivacyPreset::StrictLocal),
        cloud_configured: false,
        paid_api_fallback: false,
        strict_latch_active: true,
    });
    assert_eq!(strict.status, DoctorStatus::Pass);
    assert!(strict.summary.contains("Strict Local"));

    let hybrid = check_privacy_mode(&PrivacyAuditInput {
        policy: PrivacyPolicy::from_preset(PrivacyPreset::BalancedAsk),
        cloud_configured: true,
        paid_api_fallback: false,
        strict_latch_active: false,
    });
    assert_eq!(hybrid.status, DoctorStatus::Pass);
    assert!(hybrid.summary.contains("Hybrid"));

    // Misconfiguration: finance opened to cloud_allowed -> Warn.
    let mut bad_policy = PrivacyPolicy::default();
    bad_policy
        .domain_policies
        .insert(DomainTag::Finance, DomainPolicy::CloudAllowed);
    let warn_domain = check_privacy_mode(&PrivacyAuditInput {
        policy: bad_policy,
        cloud_configured: true,
        paid_api_fallback: false,
        strict_latch_active: false,
    });
    assert_eq!(warn_domain.status, DoctorStatus::Warn);
    assert!(warn_domain.summary.contains("finance"));

    // Misconfiguration: background_allow_cloud enabled -> Warn.
    let bg_policy = PrivacyPolicy {
        background_allow_cloud: true,
        ..PrivacyPolicy::default()
    };
    let warn_bg = check_privacy_mode(&PrivacyAuditInput {
        policy: bg_policy,
        cloud_configured: true,
        paid_api_fallback: false,
        strict_latch_active: false,
    });
    assert_eq!(warn_bg.status, DoctorStatus::Warn);
    assert!(warn_bg.summary.contains("background_allow_cloud"));
}

#[test]
fn sanitize_endpoint_strips_userinfo_path_query_and_fragment() {
    assert_eq!(
        sanitize_endpoint_label("wss://user:pass@relay.example.com:8443/room/abc?tok=1#frag"),
        "wss://<remote-host>"
    );
    assert_eq!(
        sanitize_endpoint_label("http://127.0.0.1:11434/api/tags"),
        "http://127.0.0.1:11434"
    );
    assert_eq!(sanitize_endpoint_label("not a url secret-key"), "<invalid-url>");
}

#[tokio::test]
async fn http_doctor_endpoint_is_authenticated_loopback_only_and_zero_pii() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secret_user_marker = "charlie-personal-user-9918";
    let data_dir = dir.path().join(secret_user_marker);
    std::fs::create_dir_all(&data_dir).expect("mkdir");

    let state = test_state(DoctorContext {
        data_dir: Some(data_dir),
        database_path: None,
        master_key_file: None,
        master_key_in_keyring: true,
        recovery_kit_file: None,
        bootstrap_token_file: None,
        bind_addr: "127.0.0.1:8420".to_owned(),
        http_tls_enabled: false,
        lan_enabled: false,
        lan_port: None,
        extra_local_models: Vec::new(),
        mcp_http_endpoints: BTreeMap::new(),
        paid_api_fallback: false,
        probe_ollama: false,
    })
    .await;

    // Seed PII and secrets into the store to prove doctor never leaks them.
    let secret_canary = "sk-live-secret-canary-44123";
    let memory_canary = "patient-diagnosis-canary-88123";
    let email_canary = "charlie.private@example.org";
    state
        .store
        .put_secret("api_canary", secret_canary.as_bytes())
        .await
        .expect("put_secret");
    state
        .store
        .upsert_memory(&MemoryEntry {
            id: Uuid::new_v4(),
            title: format!("Note for {email_canary}"),
            content: memory_canary.to_owned(),
            domain: DomainTag::Health,
            trust: TrustTaint::TrustedUser,
            source_refs: Vec::new(),
            embedding: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        })
        .await
        .expect("upsert_memory");

    // 1. Remote E2EE app must not expose /diagnostics/doctor (404).
    let remote = crate::remote_app(state.clone());
    let mut remote_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/diagnostics/doctor")
        .body(Body::empty())
        .expect("req");
    remote_req
        .extensions_mut()
        .insert(RemoteDevice(Uuid::new_v4()));
    let remote_resp = remote.oneshot(remote_req).await.expect("resp");
    assert_eq!(remote_resp.status(), StatusCode::NOT_FOUND);

    // 2. Paired device reaching local app is explicitly rejected with 403 this_machine_only.
    let local = crate::app(state.clone());
    let mut device_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/diagnostics/doctor")
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .expect("req");
    device_req
        .extensions_mut()
        .insert(RemoteDevice(Uuid::new_v4()));
    let device_resp = local.clone().oneshot(device_req).await.expect("resp");
    assert_eq!(device_resp.status(), StatusCode::FORBIDDEN);
    let device_bytes = axum::body::to_bytes(device_resp.into_body(), 1 << 20)
        .await
        .expect("bytes");
    let device_json: serde_json::Value = serde_json::from_slice(&device_bytes).expect("json");
    assert_eq!(device_json["error"]["code"], "this_machine_only");

    // 3. Unauthenticated local request -> 401.
    let unauth_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/diagnostics/doctor")
        .header(header::HOST, "127.0.0.1:8420")
        .body(Body::empty())
        .expect("req");
    let unauth_resp = local.clone().oneshot(unauth_req).await.expect("resp");
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Non-loopback Host header -> 403 unknown_host.
    let bad_host_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/diagnostics/doctor")
        .header(header::HOST, "evil.example.com:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .expect("req");
    let bad_host_resp = local.clone().oneshot(bad_host_req).await.expect("resp");
    assert_eq!(bad_host_resp.status(), StatusCode::FORBIDDEN);

    // 5. Authenticated local request -> 200 OK with all 6 checks and ZERO PII!
    let ok_req = Request::builder()
        .method(Method::GET)
        .uri("/api/v1/diagnostics/doctor")
        .header(header::HOST, "127.0.0.1:8420")
        .header(header::AUTHORIZATION, format!("Bearer {TEST_TOKEN}"))
        .body(Body::empty())
        .expect("req");
    let ok_resp = local.oneshot(ok_req).await.expect("resp");
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(ok_resp.into_body(), 1 << 20)
        .await
        .expect("bytes");
    let raw_text = String::from_utf8(body_bytes.to_vec()).expect("utf8");

    for forbidden in [
        secret_user_marker,
        secret_canary,
        memory_canary,
        email_canary,
        TEST_TOKEN,
    ] {
        assert!(
            !raw_text.contains(forbidden),
            "PII/secret `{forbidden}` leaked into /api/v1/diagnostics/doctor response: {raw_text}"
        );
    }

    let report: DoctorReport = serde_json::from_str(&raw_text).expect("DoctorReport JSON");
    assert_eq!(report.checks.len(), 6);
    let ids: Vec<&str> = report.checks.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "vault_acl",
            "vault_encryption",
            "ollama_isolation",
            "mcp_posture",
            "transport_security",
            "privacy_mode",
        ]
    );
    assert_eq!(
        report.summary.pass + report.summary.warn + report.summary.fail,
        6
    );
    assert!(
        chrono::DateTime::parse_from_rfc3339(&report.checked_at).is_ok(),
        "checked_at must be valid RFC3339 UTC: {}",
        report.checked_at
    );
}

#[tokio::test]
async fn run_doctor_computes_overall_exit_codes_correctly() {
    let make_input = |relay: Option<&str>, bind: &str| DoctorInput {
        acl: AclAuditInput::default(),
        encryption: VaultEncryptionState::Audited(VaultEncryptionAudit {
            sqlcipher_compiled: false,
            cipher_version: None,
            vault_cipher_active: true,
            integrity_ok: true,
            plaintext_header_detected: true,
            legacy_plaintext_rows: false,
        }),
        ollama: OllamaAuditInput {
            backend: LocalBackendKind::Ollama,
            base_url: "http://127.0.0.1:11434".to_owned(),
            allow_non_loopback: false,
            model: "qwen3:8b".to_owned(),
            extra_local_models: Vec::new(),
            probe_reachable: false,
            probe_timeout: OLLAMA_PROBE_TIMEOUT,
        },
        mcp_servers: Vec::new(),
        transport: TransportAuditInput {
            bind_addr: bind.to_owned(),
            http_tls_enabled: false,
            lan_enabled: false,
            lan_port: None,
            lan_tls_pin_present: false,
            relay_url: relay.map(str::to_owned),
        },
        privacy: PrivacyAuditInput {
            policy: PrivacyPolicy::default(),
            cloud_configured: false,
            paid_api_fallback: false,
            strict_latch_active: false,
        },
    };

    // Warn case (missing data_dir => vault_acl is Warn, all else Pass) => exit code 1.
    let warn_report = run_doctor(&make_input(Some("wss://relay.example"), "127.0.0.1:8420")).await;
    assert_eq!(warn_report.summary.overall, DoctorStatus::Warn);
    assert_eq!(warn_report.summary.overall.exit_code(), 1);

    // Fail case (plaintext ws:// remote relay => transport_security is Fail) => exit code 2.
    let fail_report = run_doctor(&make_input(Some("ws://relay.example"), "127.0.0.1:8420")).await;
    assert_eq!(fail_report.summary.overall, DoctorStatus::Fail);
    assert_eq!(fail_report.summary.overall.exit_code(), 2);
}
