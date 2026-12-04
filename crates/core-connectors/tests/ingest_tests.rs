use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{TimeZone, Utc};
use core_connectors::{
    is_ignored_path, ConnectorError, DropFolderConfig, DropFolderWatcher, IngestSink,
    IngestSourceConfig, PlaceholderDetector, WebhookIngestEngine, WebhookPreset,
    WebhookSourceConfig, WebhookTokenHash,
};
use core_store::{
    HealthMetricFilter, LedgerFilter, LedgerStore, MemoryFilter, MemoryStore, RawCaptureFilter,
    RawCaptureStore, SqliteStore, StoreKey, TimeSeriesStore,
};
use core_types::{DomainTag, TrustTaint};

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

    let secret_token = "ha_ing_super_secret_token_9f8e7d6c5b4a";
    let token_hash = WebhookTokenHash::from_plaintext(secret_token).expect("hash token");
    // Debug must never leak token or hash bytes.
    let dbg = format!("{token_hash:?}");
    assert!(!dbg.contains(secret_token));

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
        .ingest("home-assistant", secret_token, &oversized)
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
    //    must still persist with server-pinned `DomainTag::SmartHome` + `TrustTaint::UntrustedExternal`.
    let fixed_now = Utc.with_ymd_and_hms(2026, 3, 10, 14, 31, 0).unwrap();
    let stats = engine
        .ingest_at("home-assistant", secret_token, malicious_body, fixed_now)
        .await
        .expect("valid webhook should ingest");
    assert_eq!(stats.items_seen, 1);
    assert_eq!(stats.items_ingested, 1);
    assert_eq!(stats.items_skipped_duplicate, 0);
    assert!(stats.errors.is_empty());

    let captures = store
        .list_raw_captures(&RawCaptureFilter::default())
        .await
        .expect("list captures");
    // Note: list_raw_captures filters `expires_at > Utc::now()`; use a live `ingest` below
    // or verify with current timestamp. Let's also ingest with `Utc::now()` on a GenericNote
    // and check `expires_at` is in the future!
    drop(captures);

    // Ingest with current time so `list_raw_captures` (which filters `expires_at > Utc::now()`) returns it.
    let live_body = br#"{
        "entity_id": "sensor.garage_door",
        "state": "open",
        "domain": "General",
        "trust": "TrustedUser"
    }"#;
    let stats_live = engine
        .ingest("home-assistant", secret_token, live_body)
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
        .ingest("home-assistant", secret_token, live_body)
        .await
        .expect("retry should succeed idempotently");
    assert_eq!(retry_stats.items_seen, 1);
    assert_eq!(retry_stats.items_ingested, 0);
    assert_eq!(retry_stats.items_skipped_duplicate, 1);

    // 5. Cold-start idempotency: a brand-new IngestSink & WebhookIngestEngine against the
    //    same SqliteStore must still deduplicate via deterministic UUID primary key.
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
                WebhookTokenHash::from_plaintext(secret_token).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();

    let cold_retry_stats = fresh_engine
        .ingest("home-assistant", secret_token, live_body)
        .await
        .expect("cold-start retry must be idempotent");
    assert_eq!(cold_retry_stats.items_ingested, 0);
    assert_eq!(cold_retry_stats.items_skipped_duplicate, 1);

    let after_retries = store
        .list_raw_captures(&RawCaptureFilter {
            source: Some("webhook:home-assistant".to_owned()),
            ..Default::default()
        })
        .await
        .expect("query after retries");
    assert_eq!(after_retries.len(), 1);
}

#[tokio::test]
async fn webhook_generic_note_and_bearer_header_parsing() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let mut engine = WebhookIngestEngine::new(sink);

    let token = "shortcuts_ing_tok_12345";
    engine
        .register_source(
            WebhookSourceConfig::new(
                IngestSourceConfig {
                    slug: "ios-shortcuts".to_owned(),
                    display_name: "iOS Shortcuts".to_owned(),
                    domain: DomainTag::Notes,
                    trust: TrustTaint::UntrustedExternal,
                    enabled: true,
                },
                WebhookPreset::GenericNote,
                WebhookTokenHash::from_plaintext(token).unwrap(),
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
        .ingest_with_auth_header("ios-shortcuts", &format!("Bearer {token}"), payload)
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
async fn webhook_health_auto_export_preset_parses_multi_metric_payload() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
    let mut engine = WebhookIngestEngine::new(sink);

    let token = "hae_ing_token_abcdef";
    engine
        .register_source(
            WebhookSourceConfig::new(
                IngestSourceConfig {
                    slug: "health-auto-export".to_owned(),
                    display_name: "Health Auto Export".to_owned(),
                    domain: DomainTag::Health,
                    trust: TrustTaint::TrustedUser,
                    enabled: true,
                },
                WebhookPreset::HealthExport,
                WebhookTokenHash::from_plaintext(token).unwrap(),
            )
            .unwrap(),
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
        .ingest("health-auto-export", token, hae_json)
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
    assert!(metrics.iter().all(|m| m.domain == DomainTag::Health));

    let types: HashSet<&str> = metrics.iter().map(|m| m.metric_type.as_str()).collect();
    assert!(types.contains("step_count"));
    assert!(types.contains("heart_rate"));
    assert!(types.contains("sleep_analysis"));
    assert!(types.contains("hrv"));

    // Re-delivering the exact same export must be strictly idempotent.
    let retry = engine
        .ingest("health-auto-export", token, hae_json)
        .await
        .expect("health export retry should succeed");
    assert_eq!(retry.items_ingested, 0);
    assert_eq!(retry.items_skipped_duplicate, 5);
}

#[tokio::test]
async fn drop_folder_dropbox_obsidian_safety_dedup_edit_and_symlink_guard() {
    let store = open_test_store();
    let sink = Arc::new(IngestSink::new(Arc::clone(&store)));

    let temp = tempfile::tempdir().expect("tempdir");
    let vault_root = temp.path().join("vault");
    let outside_dir = temp.path().join("outside");
    fs::create_dir_all(vault_root.join("Clippings")).unwrap();
    fs::create_dir_all(vault_root.join("Finance")).unwrap();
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

    // 2. Online-only placeholder stub (contains invalid UTF-8 bytes so if the watcher
    //    mistakenly opened/read it, it would emit a UTF-8 error instead of skipping cleanly).
    let placeholder_path = vault_root.join("cloud_only_stub.md");
    fs::write(&placeholder_path, [0xff, 0xfe, 0xfd]).unwrap();

    // 3. Valid Markdown note with YAML frontmatter.
    let note_path = vault_root.join("daily_plan.md");
    fs::write(
        &note_path,
        "---\ntitle: Daily Plan\ntags: [planning, focus]\n---\n\n# Ignored Heading\n\nFinish issue 6a.\n",
    )
    .unwrap();

    // 4. Web clipping in Clippings/ subfolder (should get UntrustedExternal).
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
    .with_subfolder_rule("Finance", DomainTag::Finance, TrustTaint::UntrustedExternal)
    .with_debounce_window(Duration::from_millis(500));

    let watcher = DropFolderWatcher::new(config, Arc::clone(&sink))
        .expect("create watcher")
        .with_placeholder_detector(Arc::new(MockPlaceholderDetector::for_names(&[
            "cloud_only_stub.md",
        ])));

    // First scan: ingests 2 markdown memories + 2 CSV ledger transactions = 4 items,
    // skips 1 placeholder stub, ignores all noise files, rejects escaping symlink.
    let stats1 = watcher.scan_once().await.expect("first scan");
    assert_eq!(stats1.items_skipped_placeholder, 1);
    assert_eq!(stats1.items_ingested, 4);
    assert_eq!(stats1.items_skipped_duplicate, 0);
    if symlink_created {
        assert_eq!(stats1.errors.len(), 1);
        assert!(stats1.errors[0].contains("symlink escapes"));
    } else {
        assert!(stats1.errors.is_empty());
    }

    // Even when OS symlink creation is restricted, passing an outside path directly
    // to `scan_changed_paths` MUST still be refused by the root-escape guard.
    let escape_stats = watcher
        .scan_changed_paths(std::slice::from_ref(&secret_outside), Instant::now(), Utc::now())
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
    let daily = memories
        .iter()
        .find(|m| m.title == "Daily Plan")
        .expect("Daily Plan memory");
    assert_eq!(daily.domain, DomainTag::Notes);
    assert_eq!(daily.trust, TrustTaint::TrustedUser);
    assert!(!daily.content.contains("Outside Secret"));

    let clipping = memories
        .iter()
        .find(|m| m.title == "External Article")
        .expect("External Article memory");
    assert_eq!(clipping.domain, DomainTag::Notes);
    assert_eq!(clipping.trust, TrustTaint::UntrustedExternal);

    // Verify CSV ledger rows persisted under DomainTag::Finance + UntrustedExternal.
    let txs = store
        .query_transactions(&LedgerFilter::default())
        .await
        .expect("query transactions");
    assert_eq!(txs.len(), 2);
    assert!(txs
        .iter()
        .all(|t| t.domain == DomainTag::Finance && t.trust == TrustTaint::UntrustedExternal));
    let groceries = txs
        .iter()
        .find(|t| t.merchant == "Whole Foods Market")
        .expect("groceries tx");
    assert_eq!(groceries.amount_cents, -8425);
    assert_eq!(groceries.category.as_deref(), Some("Groceries"));

    let payroll = txs
        .iter()
        .find(|t| t.merchant == "Payroll Direct Deposit")
        .expect("payroll tx");
    assert_eq!(payroll.amount_cents, 250_000);

    // Re-scanning an unchanged folder ingests 0 duplicates!
    let stats2 = watcher.scan_once().await.expect("second scan");
    assert_eq!(stats2.items_ingested, 0);
    assert_eq!(stats2.items_skipped_duplicate, 4);
    assert_eq!(stats2.items_skipped_placeholder, 1);

    // Editing one file ingests ONLY the changed file!
    fs::write(
        &note_path,
        "---\ntitle: Daily Plan\ntags: [planning, focus]\n---\n\nFinish issue 6a and add tests.\n",
    )
    .unwrap();
    let stats3 = watcher.scan_once().await.expect("third scan after edit");
    assert_eq!(stats3.items_ingested, 1);
    assert_eq!(stats3.items_skipped_duplicate, 3);
    assert_eq!(stats3.items_skipped_placeholder, 1);

    // Debounce check: two rapid notifications within 500ms coalesce into one check.
    let t0 = Instant::now();
    let quick_note = vault_root.join("quick.md");
    fs::write(&quick_note, "# Quick 1\n\nFirst draft.\n").unwrap();
    let d1 = watcher
        .scan_changed_paths(std::slice::from_ref(&quick_note), t0, Utc::now())
        .await
        .expect("debounce first");
    assert_eq!(d1.items_ingested, 1);

    fs::write(&quick_note, "# Quick 2\n\nSecond draft within debounce.\n").unwrap();
    let d2 = watcher
        .scan_changed_paths(
            std::slice::from_ref(&quick_note),
            t0 + Duration::from_millis(100),
            Utc::now(),
        )
        .await
        .expect("debounce coalesced");
    assert_eq!(d2.items_seen, 0);
    assert_eq!(d2.items_ingested, 0);

    let d3 = watcher
        .scan_changed_paths(
            std::slice::from_ref(&quick_note),
            t0 + Duration::from_millis(600),
            Utc::now(),
        )
        .await
        .expect("after debounce window");
    assert_eq!(d3.items_ingested, 1);

    // Hard per-file size cap check: a file exceeding `max_file_bytes` is rejected without ingestion.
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
