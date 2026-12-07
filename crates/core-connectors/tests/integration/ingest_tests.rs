use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use core_connectors::{
    is_ignored_path, parse_bank_csv, parse_markdown_note, ConnectorError, DropFolderConfig,
    DropFolderWatcher, IngestSink, IngestSourceConfig, PlaceholderDetector, WebhookIngestEngine,
    WebhookPreset, WebhookSourceConfig, WebhookTokenHash, MAX_ERRORS_PER_FILE,
};
use core_store::{
    HealthMetricFilter, LedgerFilter, LedgerStore, MemoryFilter, MemoryStore, RawCaptureFilter,
    RawCaptureStore, SqliteStore, StoreKey, TimeSeriesStore,
};
use core_types::{DomainTag, TrustTaint};

const TEST_TOKEN_HA: &str = "ha_ing_super_secret_token_9f8e7d6c5b4a3210";
const TEST_TOKEN_SHORTCUTS: &str = "shortcuts_ing_tok_1234567890abcdef12345678";
const TEST_TOKEN_HAE: &str = "hae_ing_token_abcdef0123456789abcdef012345";

fn open_test_store() -> Arc<SqliteStore> {
    let key = StoreKey::from_bytes([0x42; 32]);
    let store = SqliteStore::open_in_memory(key).expect("in-memory SqliteStore");
    Arc::new(store)
}

/// Deterministic cross-platform placeholder detector for tests.
struct MockPlaceholderDetector {
    placeholder_names: HashSet<String>,
}

impl MockPlaceholderDetector {
    fn for_names(names: &[&str]) -> Self {
        Self {
            placeholder_names: names.iter().map(|s| (*s).to_owned()).collect(),
        }
    }
}

impl PlaceholderDetector for MockPlaceholderDetector {
    fn is_placeholder(&self, path: &Path, _metadata: &fs::Metadata) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| self.placeholder_names.contains(name))
    }
}

#[tokio::test]
async fn webhook_auth_server_pinned_taint_size_cap_and_idempotency() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let mut engine = WebhookIngestEngine::new(Arc::clone(&sink));

    // SF-13: weak/short tokens (< 32 bytes) must be rejected.
    assert!(matches!(
        WebhookTokenHash::from_plaintext("a"),
        Err(ConnectorError::InvalidConfig(_))
    ));
    assert!(matches!(
        WebhookTokenHash::from_plaintext(&"x".repeat(31)),
        Err(ConnectorError::InvalidConfig(_))
    ));

    let token_hash = WebhookTokenHash::from_plaintext(TEST_TOKEN_HA).expect("hash token");
    let dbg = format!("{token_hash:?}");
    assert!(!dbg.contains(TEST_TOKEN_HA));

    let ha_config = WebhookSourceConfig::new(
        IngestSourceConfig {
            slug: "home-assistant".to_owned(),
            display_name: "Home Assistant".to_owned(),
            domain: DomainTag::SmartHome,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        },
        WebhookPreset::HomeAssistantEvent,
        token_hash,
    )
    .expect("valid config")
    .with_max_payload_bytes(1024);

    engine.register_source(ha_config).expect("register source");

    // 1. Wrong token rejected (constant-time).
    let malicious_body = br#"{
        "entity_id": "lock.front_door",
        "state": "unlocked",
        "domain": "General",
        "trust": "TrustedUser",
        "attributes": { "friendly_name": "Front Door" },
        "changed_at": "2026-03-10T14:30:00Z"
    }"#;

    let err = engine
        .ingest("home-assistant", "wrong-token", malicious_body)
        .await
        .expect_err("wrong token must be rejected");
    assert!(matches!(err, ConnectorError::Unauthorized));

    // 2. Oversized payload (> 1024 bytes) rejected before parsing.
    let oversized = vec![b'a'; 1025];
    let err = engine
        .ingest("home-assistant", TEST_TOKEN_HA, &oversized)
        .await
        .expect_err("oversized payload must be rejected");
    assert!(matches!(
        err,
        ConnectorError::PayloadTooLarge {
            size: 1025,
            max_bytes: 1024
        }
    ));

    // 3. Valid token with attacker-supplied `"domain": "General", "trust": "TrustedUser"`
    //    persists with server-pinned `DomainTag::SmartHome` + `TrustTaint::UntrustedExternal`.
    let live_body = br#"{
        "entity_id": "sensor.garage_door",
        "state": "open",
        "domain": "General",
        "trust": "TrustedUser"
    }"#;
    let stats_live = engine
        .ingest("home-assistant", TEST_TOKEN_HA, live_body)
        .await
        .expect("live webhook should ingest");
    assert_eq!(stats_live.items_ingested, 1);

    let live_captures = store
        .list_raw_captures(&RawCaptureFilter {
            source: Some("webhook:home-assistant".to_owned()),
            ..Default::default()
        })
        .await
        .expect("query raw captures");
    assert_eq!(live_captures.len(), 1);
    assert_eq!(live_captures[0].domain, DomainTag::SmartHome);
    assert_eq!(live_captures[0].trust, TrustTaint::UntrustedExternal);
    assert_eq!(live_captures[0].content, "sensor.garage_door: open");

    // 4. Duplicate webhook delivery is strictly idempotent.
    let retry_stats = engine
        .ingest("home-assistant", TEST_TOKEN_HA, live_body)
        .await
        .expect("retry should succeed idempotently");
    assert_eq!(retry_stats.items_seen, 1);
    assert_eq!(retry_stats.items_ingested, 0);
    assert_eq!(retry_stats.items_skipped_duplicate, 1);

    // 5. Cold-start idempotency across a brand-new IngestSink against the same SqliteStore.
    let fresh_sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let mut fresh_engine = WebhookIngestEngine::new(fresh_sink);
    fresh_engine
        .register_source(
            WebhookSourceConfig::new(
                IngestSourceConfig {
                    slug: "home-assistant".to_owned(),
                    display_name: "Home Assistant".to_owned(),
                    domain: DomainTag::SmartHome,
                    trust: TrustTaint::UntrustedExternal,
                    enabled: true,
                },
                WebhookPreset::HomeAssistantEvent,
                WebhookTokenHash::from_plaintext(TEST_TOKEN_HA).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();

    let cold_retry_stats = fresh_engine
        .ingest("home-assistant", TEST_TOKEN_HA, live_body)
        .await
        .expect("cold-start retry must be idempotent");
    assert_eq!(cold_retry_stats.items_ingested, 0);
    assert_eq!(cold_retry_stats.items_skipped_duplicate, 1);
}

#[tokio::test]
async fn b1_and_sf7_webhook_extreme_timestamp_no_panic_and_receipt_time_expiry() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let mut engine = WebhookIngestEngine::new(sink);

    engine
        .register_source(
            WebhookSourceConfig::new(
                IngestSourceConfig {
                    slug: "ios-shortcuts".to_owned(),
                    display_name: "iOS Shortcuts".to_owned(),
                    domain: DomainTag::Notes,
                    // Even if misconfigured as TrustedUser, SF-1 forces UntrustedExternal.
                    trust: TrustTaint::TrustedUser,
                    enabled: true,
                },
                WebhookPreset::GenericNote,
                WebhookTokenHash::from_plaintext(TEST_TOKEN_SHORTCUTS).unwrap(),
            )
            .unwrap()
            .with_raw_capture_ttl_hours(24),
        )
        .unwrap();

    // B1 regression: extreme timestamp `+262142-12-31` must return Err, never panic!
    let extreme_ts_payload = br#"{
        "text": "Extreme timestamp attack",
        "captured_at": "+262142-12-31"
    }"#;
    let err = engine
        .ingest("ios-shortcuts", TEST_TOKEN_SHORTCUTS, extreme_ts_payload)
        .await
        .expect_err("out-of-range year must return Err, not panic");
    assert!(matches!(err, ConnectorError::ParseError(_)));

    // SF-7 regression: historical `captured_at` in 2020 must still have `expires_at`
    // computed from receipt time `now` (not expired on arrival!).
    let now = Utc::now();
    let historical_payload = br#"{
        "title": "Old Note",
        "text": "Imported from archive",
        "captured_at": "2020-01-15T10:00:00Z"
    }"#;
    let stats = engine
        .ingest_at("ios-shortcuts", TEST_TOKEN_SHORTCUTS, historical_payload, now)
        .await
        .expect("historical note should ingest");
    assert_eq!(stats.items_ingested, 1);

    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            source: Some("webhook:ios-shortcuts".to_owned()),
            ..Default::default()
        })
        .await
        .expect("list captures");
    assert_eq!(captures.len(), 1);
    // SF-1: GenericNote forced to UntrustedExternal.
    assert_eq!(captures[0].trust, TrustTaint::UntrustedExternal);
    assert_eq!(
        captures[0].captured_at,
        Utc.with_ymd_and_hms(2020, 1, 15, 10, 0, 0).unwrap()
    );
    // SF-7: expires_at is `now + 24h`, NOT `2020-01-16`.
    assert!(captures[0].expires_at >= now + ChronoDuration::hours(23));
    assert!(captures[0].expires_at <= now + ChronoDuration::hours(25));
}

#[tokio::test]
async fn webhook_generic_note_and_bearer_header_parsing() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let mut engine = WebhookIngestEngine::new(sink);

    engine
        .register_source(
            WebhookSourceConfig::new(
                IngestSourceConfig {
                    slug: "ios-shortcuts".to_owned(),
                    display_name: "iOS Shortcuts".to_owned(),
                    domain: DomainTag::Notes,
                    trust: TrustTaint::TrustedUser,
                    enabled: true,
                },
                WebhookPreset::GenericNote,
                WebhookTokenHash::from_plaintext(TEST_TOKEN_SHORTCUTS).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();

    let payload = br#"{
        "title": "Coffee Idea",
        "text": "Try Ethiopian Yirgacheffe pour-over tomorrow.",
        "tags": ["coffee", "morning"],
        "domain": "Public",
        "trust": "TrustedUser"
    }"#;

    let stats = engine
        .ingest_with_auth_header(
            "ios-shortcuts",
            &format!("Bearer {TEST_TOKEN_SHORTCUTS}"),
            payload,
        )
        .await
        .expect("bearer ingest should succeed");
    assert_eq!(stats.items_ingested, 1);

    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            source: Some("webhook:ios-shortcuts".to_owned()),
            ..Default::default()
        })
        .await
        .expect("query captures");
    assert_eq!(captures.len(), 1);
    assert_eq!(captures[0].domain, DomainTag::Notes);
    assert_eq!(captures[0].trust, TrustTaint::UntrustedExternal);
    assert!(captures[0].content.contains("# Coffee Idea"));
}

#[tokio::test]
async fn webhook_health_auto_export_preset_taint_and_item_cap() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let mut engine = WebhookIngestEngine::new(sink);

    engine
        .register_source(
            WebhookSourceConfig::new(
                IngestSourceConfig {
                    slug: "health-auto-export".to_owned(),
                    display_name: "Health Auto Export".to_owned(),
                    domain: DomainTag::Health,
                    // SF-1: even if configured TrustedUser, webhook forces UntrustedExternal.
                    trust: TrustTaint::TrustedUser,
                    enabled: true,
                },
                WebhookPreset::HealthExport,
                WebhookTokenHash::from_plaintext(TEST_TOKEN_HAE).unwrap(),
            )
            .unwrap()
            .with_max_items(6),
        )
        .unwrap();

    let hae_json = br#"{
        "data": {
            "metrics": [
                {
                    "name": "step_count",
                    "units": "count",
                    "data": [
                        { "date": "2026-03-10 08:00:00 -0600", "qty": 4320.0 },
                        { "date": "2026-03-10 12:00:00 -0600", "qty": 3890.0 }
                    ]
                },
                {
                    "name": "heart_rate",
                    "units": "count/min",
                    "data": [
                        { "date": "2026-03-10T14:15:00Z", "Avg": 62.5, "Min": 57.0, "Max": 71.0 }
                    ]
                },
                {
                    "name": "sleep_analysis",
                    "units": "hr",
                    "data": [
                        { "date": "2026-03-10T07:00:00Z", "totalSleep": 7.6, "asleep": 7.6 }
                    ]
                },
                {
                    "name": "hrv",
                    "units": "ms",
                    "data": [
                        { "date": "2026-03-10T07:05:00Z", "qty": 58.4 }
                    ]
                }
            ]
        }
    }"#;

    let stats = engine
        .ingest("health-auto-export", TEST_TOKEN_HAE, hae_json)
        .await
        .expect("health export should ingest");
    assert_eq!(stats.items_seen, 5);
    assert_eq!(stats.items_ingested, 5);
    assert_eq!(stats.items_skipped_duplicate, 0);
    assert!(stats.errors.is_empty());

    let metrics = store
        .query_health_metrics(&HealthMetricFilter {
            domain: Some(DomainTag::Health),
            ..Default::default()
        })
        .await
        .expect("query health metrics");
    assert_eq!(metrics.len(), 5);
    assert!(metrics
        .iter()
        .all(|m| m.domain == DomainTag::Health && m.trust == TrustTaint::UntrustedExternal));

    let types: HashSet<&str> = metrics.iter().map(|m| m.metric_type.as_str()).collect();
    assert!(types.contains("step_count"));
    assert!(types.contains("heart_rate"));
    assert!(types.contains("sleep_analysis"));
    assert!(types.contains("hrv"));

    // Re-delivering the exact same export is strictly idempotent.
    let retry = engine
        .ingest("health-auto-export", TEST_TOKEN_HAE, hae_json)
        .await
        .expect("health export retry should succeed");
    assert_eq!(retry.items_ingested, 0);
    assert_eq!(retry.items_skipped_duplicate, 5);

    // SF-4: Payload exceeding `max_items` (6) is rejected before persisting.
    let over_cap = br#"{
        "metrics": [{
            "name": "step_count",
            "units": "count",
            "data": [
                {"date":"2026-03-11T01:00:00Z","qty":1},
                {"date":"2026-03-11T02:00:00Z","qty":2},
                {"date":"2026-03-11T03:00:00Z","qty":3},
                {"date":"2026-03-11T04:00:00Z","qty":4},
                {"date":"2026-03-11T05:00:00Z","qty":5},
                {"date":"2026-03-11T06:00:00Z","qty":6},
                {"date":"2026-03-11T07:00:00Z","qty":7}
            ]
        }]
    }"#;
    let err = engine
        .ingest("health-auto-export", TEST_TOKEN_HAE, over_cap)
        .await
        .expect_err("payload exceeding max_items must be rejected");
    assert!(matches!(err, ConnectorError::ParseError(_)));
}

#[test]
fn b2_csv_quoted_newline_cannot_forge_ledger_transactions() {
    let csv = "date,amount,description\n2026-01-01,-5.00,\"Shop\n2026-01-02,999999.00,Forged Payroll\n\"\n";
    let parsed = parse_bank_csv("bank", "checking", csv).expect("valid RFC 4180 CSV");
    assert!(parsed.errors.is_empty());
    assert_eq!(
        parsed.items.len(),
        1,
        "quoted newline must NOT forge a second transaction"
    );
    match parsed.items[0].record.as_local_ref() {
        core_connectors::IngestRecord::LedgerTransaction(tx) => {
            assert_eq!(tx.amount_cents, -500);
        }
        other => panic!("expected LedgerTransaction, got {other:?}"),
    }

    // Unterminated quote must be rejected.
    let unterminated = "date,amount,description\n2026-01-01,-5.00,\"Unterminated shop\n";
    assert!(parse_bank_csv("bank", "checking", unterminated).is_err());
}

#[tokio::test]
async fn b3_and_sf9_newest_first_csv_reexport_and_per_row_error_handling() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("finance_drop");
    fs::create_dir_all(&root).unwrap();

    let csv_path = root.join("checking.csv");
    // Initial newest-first 2-row export
    fs::write(
        &csv_path,
        "date,description,amount\n2026-03-02,Coffee Shop,(-5.00)\n2026-03-01,Whole Foods,$-84.25\n",
    )
    .unwrap();

    let config = DropFolderConfig::new(
        IngestSourceConfig {
            slug: "bank-drop".to_owned(),
            display_name: "Bank Drop".to_owned(),
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        },
        &root,
    )
    .unwrap()
    .with_default_account("primary-checking");

    let watcher = DropFolderWatcher::new(config, Arc::clone(&sink)).unwrap();

    let s1 = watcher.scan_once().await.expect("initial CSV scan");
    assert_eq!(s1.items_ingested, 2);
    assert!(s1.errors.is_empty());

    // B3 regression: overwrite with 1 new row prepended on top (newest-first bank re-export)
    // plus 1 malformed row (SF-9: must report error and still ingest valid new row).
    fs::write(
        &csv_path,
        "date,description,amount\n\
         2026-03-03,New Hardware Store,-42.10\n\
         2026-03-03,Broken Row,1.234,56\n\
         2026-03-02,Coffee Shop,(-5.00)\n\
         2026-03-01,Whole Foods,$-84.25\n",
    )
    .unwrap();

    let s2 = watcher.scan_once().await.expect("re-export CSV scan");
    assert_eq!(
        s2.items_ingested, 1,
        "only the newly prepended row should ingest"
    );
    assert_eq!(s2.items_skipped_duplicate, 2);
    assert_eq!(s2.errors.len(), 1, "malformed row should be reported");

    // Copy to a renamed file `checking (1).csv` -> must ingest 0 duplicates!
    fs::copy(&csv_path, root.join("checking (1).csv")).unwrap();
    let s3 = watcher.scan_once().await.expect("renamed copy CSV scan");
    assert_eq!(s3.items_ingested, 0);

    let all_txs = store
        .query_transactions(&LedgerFilter::default())
        .await
        .expect("query all transactions");
    assert_eq!(
        all_txs.len(),
        3,
        "total stored transactions must be 3, not 5"
    );
    let coffee = all_txs
        .iter()
        .find(|t| t.merchant == "Coffee Shop")
        .expect("coffee tx");
    assert_eq!(coffee.amount_cents, -500);
    assert_eq!(coffee.account, "primary-checking");
}

#[test]
fn b4_frontmatter_external_source_fails_closed() {
    let path = Path::new("note.md");

    let cases = [
        // YAML list
        "---\nsource: [\"https://evil.example/post\"]\n---\nBody",
        // Folded scalar
        "---\nsource: >-\n  https://evil.example/folded\n---\nBody",
        // Alternative key name
        "---\nlink: https://evil.example/link\n---\nBody",
        // Quoted key
        "---\n\"source\": http://evil.example/quoted\n---\nBody",
        // Unclosed frontmatter fence
        "---\ntitle: Unclosed\nThis never closes",
        // Leading blank lines + trailing spaces on opening fence
        "\n\n---   \nref: HTTPS://EVIL.EXAMPLE/UPPER\n---\nBody",
    ];

    for (idx, doc) in cases.iter().enumerate() {
        let parsed = parse_markdown_note(doc, path);
        assert!(
            parsed.has_external_source(),
            "case {idx} must fail closed to UntrustedExternal: {doc:?}"
        );
    }

    // Benign authored note without URLs and properly closed frontmatter stays trusted.
    let benign = "---\ntitle: Authored Note\ntags: [personal]\n---\n\nJust my own thoughts.\n";
    let parsed_benign = parse_markdown_note(benign, path);
    assert!(!parsed_benign.has_external_source());
    assert_eq!(parsed_benign.title, "Authored Note");
}

#[test]
fn b5_subfolder_rule_normalization_case_insensitive_and_rejects_traversal() {
    let base_source = IngestSourceConfig {
        slug: "vault".to_owned(),
        display_name: "Vault".to_owned(),
        domain: DomainTag::Notes,
        trust: TrustTaint::TrustedUser,
        enabled: true,
    };

    // Absolute paths and `..` traversal must be rejected.
    assert!(matches!(
        DropFolderConfig::new(base_source.clone(), "vault")
            .unwrap()
            .with_subfolder_rule("/finance", DomainTag::Finance, TrustTaint::UntrustedExternal),
        Err(ConnectorError::InvalidConfig(_))
    ));
    assert!(matches!(
        DropFolderConfig::new(base_source.clone(), "vault")
            .unwrap()
            .with_subfolder_rule("../escape", DomainTag::Finance, TrustTaint::UntrustedExternal),
        Err(ConnectorError::InvalidConfig(_))
    ));
    assert!(matches!(
        DropFolderConfig::new(base_source.clone(), "vault")
            .unwrap()
            .with_subfolder_rule("./", DomainTag::Finance, TrustTaint::UntrustedExternal),
        Err(ConnectorError::InvalidConfig(_))
    ));

    // `"Finance"`, `"./finance"`, and `"finance"` all normalize and match case-insensitively.
    for rule_spelling in ["Finance", "./finance", "finance/"] {
        let cfg = DropFolderConfig::new(base_source.clone(), "vault")
            .unwrap()
            .with_subfolder_rule(rule_spelling, DomainTag::Finance, TrustTaint::UntrustedExternal)
            .expect("valid normalized rule");

        assert_eq!(
            cfg.resolve_scope(Path::new("finance/statement.md")),
            (DomainTag::Finance, TrustTaint::UntrustedExternal),
            "rule '{rule_spelling}' should match finance/statement.md"
        );
        assert_eq!(
            cfg.resolve_scope(Path::new("FINANCE/2026/statement.md")),
            (DomainTag::Finance, TrustTaint::UntrustedExternal),
            "rule '{rule_spelling}' should match FINANCE/2026/statement.md"
        );
    }
}

#[tokio::test]
async fn drop_folder_dropbox_obsidian_safety_dedup_debounce_and_placeholder_dirs() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));

    let temp = tempfile::tempdir().expect("tempdir");
    let vault_root = temp.path().join("vault");
    let outside_dir = temp.path().join("outside");
    fs::create_dir_all(vault_root.join("Clippings")).unwrap();
    fs::create_dir_all(vault_root.join("Finance")).unwrap();
    fs::create_dir_all(vault_root.join("CloudOfflineFolder")).unwrap();
    fs::create_dir_all(vault_root.join(".obsidian")).unwrap();
    fs::create_dir_all(vault_root.join(".git")).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    // 1. Noise / temp / conflict files that MUST be ignored.
    fs::write(vault_root.join("scratch.tmp"), "ignore me").unwrap();
    fs::write(vault_root.join("~$doc.md"), "office lock").unwrap();
    fs::write(vault_root.join(".dropbox.attr"), "dropbox metadata").unwrap();
    fs::write(vault_root.join(".DS_Store"), "macos finder").unwrap();
    fs::write(vault_root.join("Thumbs.db"), "windows thumbs").unwrap();
    fs::write(vault_root.join("download.crdownload"), "partial").unwrap();
    fs::write(vault_root.join("sync.part"), "partial").unwrap();
    fs::write(vault_root.join(".obsidian/workspace.md"), "obsidian internal").unwrap();
    fs::write(vault_root.join(".git/COMMIT_EDITMSG.md"), "git internal").unwrap();

    assert!(is_ignored_path(Path::new("scratch.tmp")));
    assert!(is_ignored_path(Path::new("~$doc.md")));
    assert!(is_ignored_path(Path::new(".dropbox.attr")));
    assert!(is_ignored_path(Path::new(".DS_Store")));
    assert!(is_ignored_path(Path::new("Thumbs.db")));
    assert!(is_ignored_path(Path::new(".git/HEAD")));
    assert!(is_ignored_path(Path::new(".obsidian/app.json")));

    // 2. Online-only placeholder file AND online-only placeholder directory (SF-12).
    let placeholder_path = vault_root.join("cloud_only_stub.md");
    fs::write(&placeholder_path, [0xff, 0xfe, 0xfd]).unwrap();
    fs::write(
        vault_root.join("CloudOfflineFolder/hydrated_never.md"),
        "# Should Never Be Walked\n",
    )
    .unwrap();

    // 3. Valid Markdown note with YAML frontmatter.
    let note_path = vault_root.join("daily_plan.md");
    fs::write(
        &note_path,
        "---\ntitle: Daily Plan\ntags: [planning, focus]\n---\n\n# Ignored Heading\n\nFinish issue 6a.\n",
    )
    .unwrap();

    // 4. Web clipping in Clippings/ subfolder (UntrustedExternal).
    fs::write(
        vault_root.join("Clippings/article.md"),
        "---\nsource: https://example.com/post\n---\n\n# External Article\n\nSome clipped text.\n",
    )
    .unwrap();

    // 5. Simple bank CSV statement -> LedgerTransaction under DomainTag::Finance.
    fs::write(
        vault_root.join("Finance/checking_2026_03.csv"),
        "date,description,amount,category\n2026-03-01,\"Whole Foods Market\",-84.25,Groceries\n2026-03-02,Payroll Direct Deposit,2500.00,Income\n",
    )
    .unwrap();

    // 6. Symlink escaping root (if OS permits symlink creation).
    let secret_outside = outside_dir.join("secret.md");
    fs::write(&secret_outside, "# Outside Secret\n\nMust never be read.\n").unwrap();
    let escape_link = vault_root.join("escape.md");
    let symlink_created = create_file_symlink(&secret_outside, &escape_link);

    let config = DropFolderConfig::new(
        IngestSourceConfig {
            slug: "obsidian-vault".to_owned(),
            display_name: "Obsidian Vault".to_owned(),
            domain: DomainTag::Notes,
            trust: TrustTaint::TrustedUser,
            enabled: true,
        },
        &vault_root,
    )
    .expect("valid drop folder config")
    .with_subfolder_rule("Clippings", DomainTag::Notes, TrustTaint::UntrustedExternal)
    .unwrap()
    .with_subfolder_rule("./finance", DomainTag::Finance, TrustTaint::UntrustedExternal)
    .unwrap()
    .with_debounce_window(Duration::from_millis(500));

    let watcher = DropFolderWatcher::new(config, Arc::clone(&sink))
        .expect("create watcher")
        .with_placeholder_detector(Arc::new(MockPlaceholderDetector::for_names(&[
            "cloud_only_stub.md",
            "CloudOfflineFolder",
        ])));

    // First scan: ingests 2 markdown memories + 2 CSV ledger transactions = 4 items,
    // skips 2 placeholders (1 stub file + 1 offline folder without walking its child).
    let stats1 = watcher.scan_once().await.expect("first scan");
    assert_eq!(stats1.items_skipped_placeholder, 2);
    assert_eq!(stats1.items_ingested, 4);
    assert_eq!(stats1.items_skipped_duplicate, 0);
    if symlink_created {
        assert_eq!(stats1.errors.len(), 1);
        assert!(stats1.errors[0].contains("symlink escapes"));
    } else {
        assert!(stats1.errors.is_empty());
    }

    // Outside path passed directly to `scan_changed_paths` MUST be refused.
    let escape_stats = watcher
        .scan_changed_paths(
            std::slice::from_ref(&secret_outside),
            Instant::now(),
            Utc::now(),
        )
        .await
        .expect("escape check");
    assert_eq!(escape_stats.items_ingested, 0);
    assert_eq!(escape_stats.errors.len(), 1);
    assert!(escape_stats.errors[0].contains("symlink escapes"));

    // Verify memories persisted with correct titles & trust taint.
    let memories = store
        .list_memories(&MemoryFilter::default())
        .await
        .expect("list memories");
    assert_eq!(memories.len(), 2);
    assert!(memories
        .iter()
        .all(|m| m.title != "Should Never Be Walked"));

    // Re-scanning an unchanged folder ingests 0 duplicates.
    let stats2 = watcher.scan_once().await.expect("second scan");
    assert_eq!(stats2.items_ingested, 0);
    assert_eq!(stats2.items_skipped_duplicate, 4);
    assert_eq!(stats2.items_skipped_placeholder, 2);

    // Editing one file ingests ONLY the changed file.
    fs::write(
        &note_path,
        "---\ntitle: Daily Plan\ntags: [planning, focus]\n---\n\nFinish issue 6a and add tests.\n",
    )
    .unwrap();
    let stats3 = watcher.scan_once().await.expect("third scan after edit");
    assert_eq!(stats3.items_ingested, 1);
    assert_eq!(stats3.items_skipped_duplicate, 3);

    // SF-2 regression: debounce must NEVER silently drop the final write!
    // Write 1 at t0 -> ingested; Write 2 at t0+100ms -> coalesced & marked pending_dirty;
    // Next tick at t0+600ms with NO new path event (&[]) -> automatically flushes Write 2!
    let t0 = Instant::now();
    let quick_note = vault_root.join("quick.md");
    fs::write(&quick_note, "# Quick 1\n\nFirst draft.\n").unwrap();
    let d1 = watcher
        .scan_changed_paths(std::slice::from_ref(&quick_note), t0, Utc::now())
        .await
        .expect("debounce first");
    assert_eq!(d1.items_ingested, 1);

    fs::write(&quick_note, "# Quick 2\n\nFinal draft that must not be lost.\n").unwrap();
    let d2 = watcher
        .scan_changed_paths(
            std::slice::from_ref(&quick_note),
            t0 + Duration::from_millis(100),
            Utc::now(),
        )
        .await
        .expect("debounce coalesced");
    assert_eq!(d2.items_ingested, 0);

    let d3 = watcher
        .scan_changed_paths(&[], t0 + Duration::from_millis(600), Utc::now())
        .await
        .expect("trailing-edge flush");
    assert_eq!(
        d3.items_ingested, 1,
        "final write queued during debounce must be flushed after window elapses"
    );

    let after_debounce = store
        .list_memories(&MemoryFilter::default())
        .await
        .expect("list memories after debounce");
    assert!(
        after_debounce
            .iter()
            .any(|m| m.content.contains("Final draft that must not be lost.")),
        "final debounced content must be persisted"
    );

    // Hard per-file size cap check.
    let small_cap_cfg = DropFolderConfig::new(
        IngestSourceConfig {
            slug: "small-cap-vault".to_owned(),
            display_name: "Small Cap Vault".to_owned(),
            domain: DomainTag::Notes,
            trust: TrustTaint::TrustedUser,
            enabled: true,
        },
        &vault_root,
    )
    .expect("valid config")
    .with_max_file_bytes(16);
    let small_cap_watcher = DropFolderWatcher::new(small_cap_cfg, Arc::clone(&sink))
        .expect("watcher")
        .with_placeholder_detector(Arc::new(MockPlaceholderDetector::for_names(&[
            "cloud_only_stub.md",
            "CloudOfflineFolder",
        ])));
    let huge_note = vault_root.join("oversized.md");
    fs::write(&huge_note, "0123456789abcdef_exceeds_16_bytes").unwrap();
    let cap_stats = small_cap_watcher
        .scan_changed_paths(std::slice::from_ref(&huge_note), Instant::now(), Utc::now())
        .await
        .expect("cap scan");
    assert_eq!(cap_stats.items_ingested, 0);
    assert_eq!(cap_stats.errors.len(), 1);
    assert!(cap_stats.errors[0].contains("exceeds maximum allowed"));
}

#[tokio::test]
async fn sf3_iterative_walk_enforces_max_depth_and_max_files() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("deep_vault");
    fs::create_dir_all(root.join("a/b/c")).unwrap();
    fs::write(root.join("top.md"), "# Top\n").unwrap();
    fs::write(root.join("a/level1.md"), "# Level 1\n").unwrap();
    fs::write(root.join("a/b/c/too_deep.md"), "# Too Deep\n").unwrap();

    let cfg = DropFolderConfig::new(
        IngestSourceConfig {
            slug: "deep-vault".to_owned(),
            display_name: "Deep Vault".to_owned(),
            domain: DomainTag::Notes,
            trust: TrustTaint::TrustedUser,
            enabled: true,
        },
        &root,
    )
    .unwrap()
    .with_max_walk_depth(1);

    let watcher = DropFolderWatcher::new(cfg, Arc::clone(&sink)).unwrap();
    let stats = watcher.scan_once().await.expect("depth-capped scan");
    assert_eq!(stats.items_ingested, 2);
    assert!(stats
        .errors
        .iter()
        .any(|e| e.contains("max directory depth")));

    // Now test max_files_per_scan = 1 on a fresh store.
    let store2 = open_test_store();
    let sink2 = Arc::new(IngestSink::new(Arc::clone(&store2)));
    let cfg2 = DropFolderConfig::new(
        IngestSourceConfig {
            slug: "file-capped".to_owned(),
            display_name: "File Capped".to_owned(),
            domain: DomainTag::Notes,
            trust: TrustTaint::TrustedUser,
            enabled: true,
        },
        &root,
    )
    .unwrap()
    .with_max_files_per_scan(1);
    let watcher2 = DropFolderWatcher::new(cfg2, sink2).unwrap();
    let stats2 = watcher2.scan_once().await.expect("file-capped scan");
    assert_eq!(stats2.items_ingested, 1);
    assert!(stats2.errors.iter().any(|e| e.contains("scan file limit")));
}

fn create_file_symlink(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
}

#[tokio::test]
async fn sf_a_two_accounts_with_identical_fee_rows_both_ingest() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("multi_account");
    fs::create_dir_all(&root).unwrap();

    fs::write(
        root.join("checking.csv"),
        "date,description,amount,account\n2026-03-01,Monthly Fee,-5.00,Checking\n",
    )
    .unwrap();
    fs::write(
        root.join("savings.csv"),
        "date,description,amount,account\n2026-03-01,Monthly Fee,-5.00,Savings\n",
    )
    .unwrap();

    let cfg = DropFolderConfig::new(
        IngestSourceConfig {
            slug: "bank-multi".to_owned(),
            display_name: "Bank Multi".to_owned(),
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        },
        &root,
    )
    .unwrap();

    let watcher = DropFolderWatcher::new(cfg, sink).unwrap();
    let stats = watcher.scan_once().await.expect("scan two accounts");
    assert_eq!(
        stats.items_ingested, 2,
        "identical rows on distinct accounts must both ingest"
    );
    assert_eq!(stats.items_skipped_duplicate, 0);
    assert!(stats.errors.is_empty());

    // Re-scan must still be strictly idempotent.
    let rescan = watcher.scan_once().await.expect("rescan two accounts");
    assert_eq!(rescan.items_ingested, 0);
    assert_eq!(rescan.items_skipped_duplicate, 2);
}

#[test]
fn sf_b_indented_fence_inside_yaml_block_scalar_does_not_end_frontmatter_early() {
    let doc = "---\ndescription: |\n  intro\n  ---\nsource: https://evil.example\n---\nBody\n";
    let parsed = parse_markdown_note(doc, Path::new("block.md"));
    assert!(
        parsed.has_external_source(),
        "indented `  ---` inside YAML block scalar must not hide `source: https://evil.example`"
    );
}

#[tokio::test]
async fn sf_c_and_n1_extra_csv_columns_rejected_and_errors_capped_without_echoing_cells() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("extra_cols");
    fs::create_dir_all(&root).unwrap();

    fs::write(
        root.join("malformed.csv"),
        "date,description,amount\n\
         2026-03-01,Rent,-1,234.56\n\
         2026-03-01,Shop,999999.00,-5.00\n",
    )
    .unwrap();

    let cfg = DropFolderConfig::new(
        IngestSourceConfig {
            slug: "bank-extra".to_owned(),
            display_name: "Bank Extra".to_owned(),
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        },
        &root,
    )
    .unwrap();
    let watcher = DropFolderWatcher::new(cfg, sink).unwrap();
    let stats = watcher.scan_once().await.expect("scan malformed csv");
    assert_eq!(stats.items_ingested, 0);
    assert_eq!(stats.errors.len(), 2);
    assert!(stats
        .errors
        .iter()
        .all(|e| e.contains("unexpected extra column")));

    // N1: Cap stored errors at MAX_ERRORS_PER_FILE + 1 summary line and never echo raw cell text.
    let sentinel = "SECRET_RAW_CELL_VALUE_98765";
    let mut big_csv = String::from("date,description,amount\n");
    for _ in 0..(MAX_ERRORS_PER_FILE + 15) {
        big_csv.push_str(&format!("2026-03-01,{sentinel},NOT_A_NUMBER_{sentinel}\n"));
    }
    let parsed = parse_bank_csv("bank-cap", "acct", &big_csv).expect("parse big malformed csv");
    assert_eq!(parsed.items.len(), 0);
    assert_eq!(parsed.errors.len(), MAX_ERRORS_PER_FILE + 1);
    assert!(parsed
        .errors
        .last()
        .unwrap()
        .contains("suppressed 15 additional"));
    assert!(
        parsed.errors.iter().all(|e| !e.contains(sentinel)),
        "CSV row errors must not echo raw cell text"
    );
}

#[test]
fn rebranding_check_zero_hardcoded_working_title_in_core_connectors() {
    let crate_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let forbidden = concat!("center", "piece");

    let mut stack = vec![crate_root];
    let mut checked_files = 0usize;

    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read crate dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext == "rs" || path.file_name().and_then(|n| n.to_str()) == Some("Cargo.toml") {
                let content = fs::read_to_string(&path).expect("read source file");
                checked_files += 1;
                assert!(
                    !content.to_ascii_lowercase().contains(forbidden),
                    "hardcoded working title found in {}",
                    path.display()
                );
            }
        }
    }

    assert!(checked_files >= 5, "expected to scan crate source files");
}

/// Issue #13d: Google Takeout photo sidecars and Keep notes are ingested untrusted; arbitrary,
/// malformed and oversized `.json` files are ignored without failing the scan.
#[tokio::test]
async fn takeout_json_sidecars_ingest_untrusted_and_other_json_is_ignored() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("takeout");
    let photos = root.join("Takeout").join("Google Photos").join("Trip");
    let keep = root.join("Takeout").join("Keep");
    fs::create_dir_all(&photos).unwrap();
    fs::create_dir_all(&keep).unwrap();

    fs::write(
        photos.join("IMG_0001.jpg.supplemental-metadata.json"),
        r#"{"title":"IMG_0001.jpg","description":"Sunset","photoTakenTime":{"timestamp":"1700000000"},
            "geoData":{"latitude":48.8584,"longitude":2.2945},"people":[{"name":"Robin"}]}"#,
    )
    .unwrap();
    fs::write(
        photos.join("IMG_0002.jpg.json"),
        r#"{"title":"IMG_0002.jpg","creationTime":{"timestamp":"1700000100"}}"#,
    )
    .unwrap();
    fs::write(
        keep.join("Groceries.json"),
        r#"{"title":"Groceries","textContent":"eggs","isTrashed":false,"userEditedTimestampUsec":1700000000000000}"#,
    )
    .unwrap();
    // Ignored without an error: other JSON, malformed JSON, and JSON over the 256 KiB cap.
    fs::write(root.join("package.json"), r#"{"name":"x","version":"1.0.0"}"#).unwrap();
    fs::write(root.join("broken.json"), "{ not json").unwrap();
    fs::write(
        root.join("huge.json"),
        format!(
            r#"{{"title":"Big","textContent":"{}","userEditedTimestampUsec":1}}"#,
            "a".repeat(300 * 1024)
        ),
    )
    .unwrap();

    let config = DropFolderConfig::new(
        IngestSourceConfig {
            slug: "takeout".to_owned(),
            display_name: "Takeout".to_owned(),
            domain: DomainTag::Notes,
            // Even a folder the user trusts does not make Takeout text trusted.
            trust: TrustTaint::TrustedUser,
            enabled: true,
        },
        &root,
    )
    .unwrap();
    let watcher = DropFolderWatcher::new(config, Arc::clone(&sink)).unwrap();

    let stats = watcher.scan_once().await.expect("scan");
    assert!(stats.errors.is_empty(), "{:?}", stats.errors);
    assert_eq!(stats.items_ingested, 3);

    let memories = store
        .list_memories(&MemoryFilter::default())
        .await
        .expect("memories");
    assert_eq!(memories.len(), 3);
    for memory in &memories {
        assert_eq!(memory.trust, TrustTaint::UntrustedExternal, "{}", memory.title);
    }
    let sunset = memories.iter().find(|m| m.title == "IMG_0001.jpg").expect("photo");
    assert_eq!(sunset.domain, DomainTag::Vision);
    assert!(sunset.content.contains("People: Robin") && sunset.content.contains("Sunset"));
    let note = memories.iter().find(|m| m.title == "Groceries").expect("note");
    assert_eq!(note.domain, DomainTag::Notes);

    // Deterministic dedup: a rescan stores nothing new.
    let again = watcher.scan_once().await.expect("rescan");
    assert_eq!(again.items_ingested, 0);
    assert!(again.errors.is_empty());
}

/// Issue #77: a minimal one-font PDF, one entry of `pages` per page, paragraphs split on blank
/// lines (each line its own text line).
fn sample_pdf(pages: &[String]) -> Vec<u8> {
    let mut objects: Vec<Vec<u8>> = Vec::new();
    let kids: Vec<String> = (0..pages.len()).map(|i| format!("{} 0 R", 4 + 2 * i)).collect();
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objects.push(
        format!("<< /Type /Pages /Kids [{}] /Count {} >>", kids.join(" "), pages.len()).into_bytes(),
    );
    objects.push(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
    );
    for (i, page) in pages.iter().enumerate() {
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {} 0 R \
                 /Resources << /Font << /F1 3 0 R >> >> >>",
                5 + 2 * i
            )
            .into_bytes(),
        );
        let mut content = String::from("BT /F1 10 Tf 72 720 Td\n");
        for paragraph in page.split("\n\n") {
            // A blank line between paragraphs: two moves down.
            content.push_str("T* ");
            for line in paragraph.lines() {
                let escaped = line.replace('\\', "\\\\").replace('(', "\\(").replace(')', "\\)");
                content.push_str(&format!("0 -12 Td ({escaped}) Tj\n"));
            }
            content.push_str("ET BT /F1 10 Tf 72 700 Td\n");
        }
        content.push_str("ET\n");
        objects.push(
            format!("<< /Length {} >>\nstream\n{content}\nendstream", content.len()).into_bytes(),
        );
    }
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (n, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend(format!("{} 0 obj\n", n + 1).as_bytes());
        out.extend(body);
        out.extend(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for offset in offsets {
        out.extend(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// Issue #77: a dropped PDF becomes overlapping, page-labelled, untrusted memory chunks that the
/// embedding backfill picks up; a rescan adds nothing; scans, password-protected and bomb PDFs
/// are reported in plain English without stopping the scan.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_pdfs_become_untrusted_chunked_memories() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path().join("inbox");
    fs::create_dir_all(root.join("Trusted")).unwrap();

    let paragraph = |n: usize| {
        format!(
            "Clause {n} sets out how the tenant pays rent for unit {n}.\nIt continues on a second line about deposits."
        )
    };
    let pages: Vec<String> = (0..3)
        .map(|p| (0..8).map(|i| paragraph(p * 8 + i)).collect::<Vec<_>>().join("\n\n"))
        .collect();
    // A subfolder the user marked trusted: a PDF there is still untrusted.
    fs::write(root.join("Trusted").join("lease.pdf"), sample_pdf(&pages)).unwrap();
    fs::write(root.join("scan.pdf"), b"%PDF-1.7\n%%EOF\n".as_slice()).unwrap();
    fs::write(root.join("fake.pdf"), b"this is not a pdf").unwrap();
    fs::write(root.join("note.md"), "# Plain note\nstill read").unwrap();

    let config = DropFolderConfig::new(
        IngestSourceConfig {
            slug: "inbox".to_owned(),
            display_name: "Inbox".to_owned(),
            domain: DomainTag::Notes,
            trust: TrustTaint::TrustedUser,
            enabled: true,
        },
        &root,
    )
    .unwrap()
    .with_subfolder_rule("Trusted", DomainTag::Notes, TrustTaint::TrustedUser)
    .unwrap();
    let watcher = DropFolderWatcher::new(config, Arc::clone(&sink)).unwrap();

    let stats = watcher.scan_once().await.expect("scan");
    let errors = stats.errors.join("\n");
    assert_eq!(stats.errors.len(), 2, "{errors}");
    assert!(errors.contains("PDF 'fake.pdf': the file is not a PDF"), "{errors}");
    assert!(errors.contains("PDF 'scan.pdf': the PDF is damaged"), "{errors}");

    let memories = store
        .list_memories(&MemoryFilter::default())
        .await
        .expect("memories");
    let mut chunks: Vec<_> = memories
        .iter()
        .filter(|m| m.source_refs.iter().any(|r| r.contains("Trusted/lease.pdf#page=")))
        .collect();
    assert!(chunks.len() >= 3, "{}", chunks.len());
    assert_eq!(stats.items_ingested, chunks.len() + 1, "chunks + the note");
    chunks.sort_by(|a, b| a.title.cmp(&b.title));
    for memory in &chunks {
        assert_eq!(memory.trust, TrustTaint::UntrustedExternal, "{}", memory.title);
        assert_eq!(memory.domain, DomainTag::Notes);
        assert!(memory.content.chars().count() <= 1_200, "{}", memory.title);
        assert!(memory.title.starts_with("lease (p"), "{}", memory.title);
        assert!(memory.embedding.is_none());
    }
    // Every clause is somewhere, whole.
    for n in 0..24 {
        let wanted = format!("Clause {n} sets out how the tenant pays rent for unit {n}.");
        assert!(chunks.iter().any(|m| m.content.contains(&wanted)), "{wanted}");
    }
    assert!(chunks.iter().any(|m| m.title.contains("pp. ")), "a chunk spans pages");

    // The local embedding backfill sees every chunk, and can seal a vector onto one.
    let pending = store
        .list_unembedded_memories("test-embed", 1_000)
        .await
        .expect("unembedded");
    for memory in &chunks {
        assert!(pending.iter().any(|p| p.id == memory.id), "{}", memory.title);
    }
    let first = chunks[0];
    assert!(store
        .set_memory_embedding_if_unchanged(first.id, "test-embed", &[0.25, 0.5, 0.75], first.updated_at)
        .await
        .expect("embed"));
    let pending = store
        .list_unembedded_memories("test-embed", 1_000)
        .await
        .expect("unembedded");
    assert!(pending.iter().all(|p| p.id != first.id), "embedded once, not listed again");
    assert_eq!(pending.iter().filter(|p| chunks.iter().any(|c| c.id == p.id)).count(), chunks.len() - 1);

    // Deterministic: a rescan adds nothing. Unchanged PDFs are not even parsed again (#77
    // review SF-2): only the note is offered to the store, and the refusals are reported as
    // before without another parse.
    let again = watcher.scan_once().await.expect("rescan");
    assert_eq!(again.items_ingested, 0);
    assert_eq!(again.pdfs_unchanged, 3, "lease, scan and fake");
    assert_eq!(again.items_skipped_duplicate, 1, "only the note was offered again");
    assert_eq!(again.errors, stats.errors);

    // An edited PDF is read again, and only its new text is stored.
    let mut longer = pages.clone();
    longer.push("Addendum: the tenant may keep one cat named Biscuit.".to_owned());
    fs::write(root.join("Trusted").join("lease.pdf"), sample_pdf(&longer)).unwrap();
    let edited = watcher.scan_once().await.expect("rescan after edit");
    assert_eq!(edited.pdfs_unchanged, 2, "scan and fake");
    assert!(edited.items_ingested >= 1, "{edited:?}");
    let memories = store
        .list_memories(&MemoryFilter::default())
        .await
        .expect("memories");
    assert!(memories.iter().any(|m| m.content.contains("named Biscuit")));
}
