use std::collections::BTreeSet;

use chrono::{Duration, Utc};
use core_store::{
    ApprovalFilter, ApprovalStore, AuditFilter, AuditStore, DeviceStore, HealthMetricFilter,
    InsightFilter, InsightStore, LedgerFilter, LedgerStore, MemoryFilter, MemoryStore,
    QueryEmbedding, RawCaptureFilter, RawCaptureStore, ScheduledJobStore, SecretVaultStore, SqliteStore, StoreKey,
    SyncCursor, SyncCursorStore, TaskFilter, TaskStore, ThreadStore, TimeSeriesStore,
};
use core_types::{
    ApprovalProvenance, ApprovalStatus, AuditEvent, ChatMessage, ChatRole, ChatThread, DomainTag,
    HealthMetric, InsightSeverity, JobAction, JobRun, JobRunOutcome, LedgerTransaction, MemoryEntry,
    MisfirePolicy, PairedDevice, PendingApproval, ProactiveInsight, RawCapture, ScheduledJob,
    TaskItem, TaskStatus, TriggerSpec, TrustTaint,
};
use tempfile::TempDir;
use uuid::Uuid;

#[tokio::test]
async fn wal_mode_and_encrypted_at_rest_roundtrip() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("test.db");
    let key = StoreKey::generate();
    let store = SqliteStore::open(&db_path, key.clone()).expect("open sqlite");

    let mode = store.journal_mode().await.expect("journal_mode");
    assert_eq!(mode.to_lowercase(), "wal");

    // Store a secret in the encrypted vault
    store
        .put_secret("openai_api_key", b"sk-super-secret-token-12345")
        .await
        .expect("put_secret");
    let loaded = store
        .get_secret("openai_api_key")
        .await
        .expect("get_secret")
        .expect("secret exists");
    assert_eq!(loaded.as_slice(), b"sk-super-secret-token-12345");

    // Verify raw SQLite blob does not contain plaintext (without sqlcipher, inspect column directly;
    // with sqlcipher, unkeyed raw open cannot even read the table).
    #[cfg(not(feature = "sqlcipher"))]
    {
        let raw_conn = rusqlite::Connection::open(&db_path).expect("raw open");
        let raw_blob: Vec<u8> = raw_conn
            .query_row(
                "SELECT value_enc FROM secrets_vault WHERE key = 'openai_api_key'",
                [],
                |r| r.get(0),
            )
            .expect("raw select");
        assert!(!raw_blob
            .windows(b"super-secret".len())
            .any(|w| w == b"super-secret"));
    }

    // Opening with a different StoreKey must fail (immediately at open under sqlcipher,
    // or at AEAD decryption without sqlcipher).
    #[cfg(feature = "sqlcipher")]
    {
        assert!(SqliteStore::open(&db_path, StoreKey::generate()).is_err());
    }
    #[cfg(not(feature = "sqlcipher"))]
    {
        let wrong_store =
            SqliteStore::open(&db_path, StoreKey::generate()).expect("reopen wrong key");
        assert!(wrong_store.get_secret("openai_api_key").await.is_err());
    }
}

#[tokio::test]
async fn sql_where_filtering_health_metrics_over_1200_rows() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let base = Utc::now() - Duration::hours(48);

    // Insert 1,250 rows: first 10 (oldest!) are our target `resting_hr` rows,
    // followed by 1,240 newer `steps` rows. Any LIMIT-1000-before-WHERE bug would miss them!
    let mut batch = Vec::with_capacity(1250);
    for i in 0..10_i64 {
        batch.push(HealthMetric {
            id: Uuid::new_v4(),
            metric_type: "resting_hr".to_owned(),
            value: 58.0 + (i as f64),
            unit: "bpm".to_owned(),
            source: "apple_watch".to_owned(),
            recorded_at: base + Duration::seconds(i),
            domain: DomainTag::Health,
            trust: TrustTaint::TrustedUser,
        });
    }
    for i in 10..1250_i64 {
        batch.push(HealthMetric {
            id: Uuid::new_v4(),
            metric_type: "steps".to_owned(),
            value: (i * 10) as f64,
            unit: "count".to_owned(),
            source: "phone".to_owned(),
            recorded_at: base + Duration::seconds(i),
            domain: DomainTag::Health,
            trust: TrustTaint::TrustedUser,
        });
    }

    let inserted = store
        .insert_health_metrics_batch(&batch)
        .await
        .expect("batch insert");
    assert_eq!(inserted, 1250);

    let results = store
        .query_health_metrics(&HealthMetricFilter {
            metric_type: Some("resting_hr".to_owned()),
            source: Some("apple_watch".to_owned()),
            domain: Some(DomainTag::Health),
            trust: Some(TrustTaint::TrustedUser),
            since: Some(base + Duration::seconds(2)),
            until: Some(base + Duration::seconds(7)),
            limit: Some(50),
        })
        .await
        .expect("query");

    // Seconds 2, 3, 4, 5, 6, 7 -> 6 rows, ordered DESC
    assert_eq!(results.len(), 6);
    assert!(results.iter().all(|m| m.metric_type == "resting_hr"));
    assert_eq!(results[0].value, 65.0);
    assert_eq!(results[5].value, 60.0);
}

#[tokio::test]
async fn sql_where_filtering_ledger_transactions_over_1200_rows() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let base = Utc::now() - Duration::days(30);

    // Insert 1,250 transactions: oldest 5 belong to `checking_primary`,
    // newer 1,245 belong to `credit_card_daily`.
    let mut batch = Vec::with_capacity(1250);
    for i in 0..5_i64 {
        batch.push(LedgerTransaction {
            id: Uuid::new_v4(),
            account: "checking_primary".to_owned(),
            merchant: format!("Utility Co #{i}"),
            amount_cents: -12_500 - i * 100,
            currency: "USD".to_owned(),
            category: Some("utilities".to_owned()),
            memo: Some(format!("encrypted memo {i}")),
            transacted_at: base + Duration::minutes(i),
            domain: DomainTag::Finance,
            trust: TrustTaint::TrustedUser,
        });
    }
    for i in 5..1250_i64 {
        batch.push(LedgerTransaction {
            id: Uuid::new_v4(),
            account: "credit_card_daily".to_owned(),
            merchant: "Coffee Shop".to_owned(),
            amount_cents: -550,
            currency: "USD".to_owned(),
            category: Some("dining".to_owned()),
            memo: None,
            transacted_at: base + Duration::minutes(i),
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
        });
    }

    store
        .insert_transactions_batch(&batch)
        .await
        .expect("batch insert");

    let txs = store
        .query_transactions(&LedgerFilter {
            account: Some("checking_primary".to_owned()),
            category: Some("utilities".to_owned()),
            domain: Some(DomainTag::Finance),
            trust: Some(TrustTaint::TrustedUser),
            since: Some(base),
            until: Some(base + Duration::minutes(10)),
            limit: Some(20),
            ..Default::default()
        })
        .await
        .expect("query ledger");

    assert_eq!(txs.len(), 5);
    assert!(txs.iter().all(|t| t.account == "checking_primary"));
    assert_eq!(txs[0].memo.as_deref(), Some("encrypted memo 4"));
}

#[tokio::test]
async fn fts5_bm25_and_hybrid_rrf_vector_search() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    let m_exact = MemoryEntry {
        id: Uuid::new_v4(),
        title: "Rust SQLite FTS5 Guide".to_owned(),
        content: "SQLite FTS5 uses BM25 ranking for fast full-text memory retrieval in Rust."
            .to_owned(),
        domain: DomainTag::Notes,
        trust: TrustTaint::TrustedUser,
        source_refs: vec!["note-1".to_owned()],
        embedding: Some(vec![0.9, 0.1, 0.0]),
        created_at: now,
        updated_at: now,
    };
    let m_partial = MemoryEntry {
        id: Uuid::new_v4(),
        title: "Grocery List".to_owned(),
        content: "Buy coffee beans, oat milk, and rust remover for the garage.".to_owned(),
        domain: DomainTag::Notes,
        trust: TrustTaint::TrustedUser,
        source_refs: vec!["note-2".to_owned()],
        embedding: Some(vec![0.0, 1.0, 0.0]),
        created_at: now,
        updated_at: now,
    };
    let m_semantic = MemoryEntry {
        id: Uuid::new_v4(),
        title: "Embedded Database Architecture".to_owned(),
        content: "Local-first storage uses WAL mode and encrypted tables on disk.".to_owned(),
        domain: DomainTag::Notes,
        trust: TrustTaint::TrustedUser,
        source_refs: vec!["note-3".to_owned()],
        embedding: Some(vec![0.95, 0.05, 0.0]),
        created_at: now,
        updated_at: now,
    };
    let m_other_domain = MemoryEntry {
        id: Uuid::new_v4(),
        title: "SQLite FTS5 Health Log".to_owned(),
        content: "Mentioned SQLite FTS5 BM25 during doctor visit.".to_owned(),
        domain: DomainTag::Health,
        trust: TrustTaint::TrustedUser,
        source_refs: vec![],
        embedding: Some(vec![1.0, 0.0, 0.0]),
        created_at: now,
        updated_at: now,
    };

    // Issue #41: `MemoryEntry::embedding` is never persisted; embeddings are sealed through
    // `set_memory_embedding`, tagged with the local model that made them.
    for m in [&m_exact, &m_partial, &m_semantic, &m_other_domain] {
        store.upsert_memory(m).await.expect("upsert memory");
        let vector = m.embedding.as_deref().expect("fixture vector");
        assert!(store
            .set_memory_embedding(m.id, "test-embed", vector)
            .await
            .expect("seal embedding"));
    }

    // FTS5 search filtered to Notes domain
    let fts_hits = store
        .search_memories_fts(
            "SQLite FTS5 BM25",
            &MemoryFilter {
                domain: Some(DomainTag::Notes),
                limit: Some(10),
                ..Default::default()
            },
        )
        .await
        .expect("fts search");

    assert_eq!(fts_hits.len(), 1);
    assert_eq!(fts_hits[0].entry.id, m_exact.id);
    assert_eq!(fts_hits[0].bm25_rank, Some(1));

    // Hybrid RRF search brings in both FTS5 match (m_exact) and strong vector match (m_semantic),
    // with m_exact ranked #1 because it scores high on BOTH BM25 and cosine similarity.
    let hybrid_hits = store
        .search_memories_hybrid(
            "SQLite FTS5",
            Some(&QueryEmbedding::new("test-embed", vec![1.0_f32, 0.0, 0.0])),
            &MemoryFilter {
                domain: Some(DomainTag::Notes),
                limit: Some(5),
                ..Default::default()
            },
        )
        .await
        .expect("hybrid search");

    assert!(hybrid_hits.len() >= 2);
    assert_eq!(hybrid_hits[0].entry.id, m_exact.id);
    assert!(hybrid_hits[0].bm25_rank.is_some());
    assert!(hybrid_hits[0].vector_rank.is_some());
    assert_eq!(hybrid_hits[1].entry.id, m_semantic.id);

    // Deleting a memory removes it from FTS5 via trigger
    assert!(store.delete_memory(m_exact.id).await.expect("delete"));
    let after_delete = store
        .search_memories_fts(
            "SQLite FTS5 BM25",
            &MemoryFilter {
                domain: Some(DomainTag::Notes),
                ..Default::default()
            },
        )
        .await
        .expect("fts after delete");
    assert!(after_delete.is_empty());
}

#[tokio::test]
async fn insight_fingerprints_deduplicate_within_cooldown() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let t0 = Utc::now();
    let cooldown = Duration::minutes(60);

    // First firing succeeds
    assert!(store
        .check_and_record_fingerprint("high_hr_alert:2026-12-03", t0, cooldown)
        .await
        .expect("first check"));

    // Within cooldown -> deduplicated (false)
    assert!(store
        .is_fingerprint_in_cooldown("high_hr_alert:2026-12-03", t0 + Duration::minutes(30))
        .await
        .expect("in cooldown"));
    assert!(!store
        .check_and_record_fingerprint(
            "high_hr_alert:2026-12-03",
            t0 + Duration::minutes(30),
            cooldown
        )
        .await
        .expect("dedup check"));

    // After cooldown expires -> allowed again (true)
    assert!(store
        .check_and_record_fingerprint(
            "high_hr_alert:2026-12-03",
            t0 + Duration::minutes(61),
            cooldown
        )
        .await
        .expect("post cooldown check"));

    // Also test inserting & acknowledging a ProactiveInsight
    let insight = ProactiveInsight {
        id: Uuid::new_v4(),
        fingerprint: "high_hr_alert:2026-12-03".to_owned(),
        title: "Elevated resting heart rate".to_owned(),
        body: "Resting HR averaged 82 bpm over the last 2 hours.".to_owned(),
        redacted_summary: "New Health Alert — open app to view".to_owned(),
        domain: DomainTag::Health,
        trust: TrustTaint::TrustedUser,
        severity: InsightSeverity::Warning,
        acknowledged: false,
        created_at: t0,
        snoozed_until: None,
        task_id: None,
        expires_at: None,
        resolution_reason: None,
    };
    store.insert_insight(&insight).await.expect("insert insight");
    let unack = store
        .list_insights(&InsightFilter {
            domain: Some(DomainTag::Health),
            unacknowledged_only: true,
            ..Default::default()
        })
        .await
        .expect("list");
    assert_eq!(unack.len(), 1);
    assert!(store.acknowledge_insight(insight.id).await.expect("ack"));
    let unack_after = store
        .list_insights(&InsightFilter {
            unacknowledged_only: true,
            ..Default::default()
        })
        .await
        .expect("list after ack");
    assert!(unack_after.is_empty());
}

#[tokio::test]
async fn chat_thread_persists_locked_local_monotonically() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("threads.db");
    let key = StoreKey::generate();
    let store = SqliteStore::open(&db_path, key.clone()).expect("open");

    let now = Utc::now();
    let thread_id = Uuid::new_v4();
    let thread = ChatThread {
        id: thread_id,
        title: "Personal check-in".to_owned(),
        taint_domains: BTreeSet::from([DomainTag::Public]),
        trust: TrustTaint::TrustedUser,
        locked_local: false,
        created_at: now,
        updated_at: now,
        archived_at: None,
        space_id: None,
    };
    store.create_thread(&thread).await.expect("create thread");

    // Touching Finance + UntrustedExternal locks the thread local
    let updated = store
        .update_thread_taint(
            thread_id,
            &BTreeSet::from([DomainTag::Finance]),
            TrustTaint::UntrustedExternal,
            true,
            now + Duration::seconds(5),
        )
        .await
        .expect("lock thread");
    assert!(updated.locked_local);
    assert_eq!(updated.trust, TrustTaint::UntrustedExternal);
    assert!(updated.taint_domains.contains(&DomainTag::Finance));

    // Attempting to update with lock_local=false and TrustedUser MUST NOT unlock or clear taint
    let still_locked = store
        .update_thread_taint(
            thread_id,
            &BTreeSet::from([DomainTag::Public]),
            TrustTaint::TrustedUser,
            false,
            now + Duration::seconds(10),
        )
        .await
        .expect("monotonic check");
    assert!(still_locked.locked_local);
    assert_eq!(still_locked.trust, TrustTaint::UntrustedExternal);

    // Append message and verify persistence across store reopen
    let msg = ChatMessage {
        id: Uuid::new_v4(),
        thread_id,
        role: ChatRole::User,
        content: "Summarize my checking balance".to_owned(),
        domains: BTreeSet::from([DomainTag::Finance]),
        trust: TrustTaint::TrustedUser,
        model_used: Some("qwen2.5:14b".to_owned()),
        created_at: now + Duration::seconds(11),
        cards: Vec::new(),
        pinned_local: false,
    };
    store.append_message(&msg).await.expect("append message");
    drop(store);

    let reopened = SqliteStore::open(&db_path, key).expect("reopen");
    let loaded = reopened
        .get_thread(thread_id)
        .await
        .expect("get_thread")
        .expect("exists");
    assert!(loaded.locked_local);
    assert!(loaded.taint_domains.contains(&DomainTag::Finance));
    assert_eq!(loaded.trust, TrustTaint::UntrustedExternal);

    let msgs = reopened
        .list_messages(thread_id, None)
        .await
        .expect("list_messages");
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].content, "Summarize my checking balance");
}

#[tokio::test]
async fn raw_captures_purge_since_and_ttl_expiry() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    let expired_old = RawCapture {
        id: Uuid::new_v4(),
        source: "audio_vad".to_owned(),
        content: "old utterance".to_owned(),
        domain: DomainTag::Audio,
        trust: TrustTaint::TrustedUser,
        metadata_json: None,
        captured_at: now - Duration::hours(50),
        expires_at: now - Duration::hours(2),
        consolidated: true,
    };
    let keep_mid = RawCapture {
        id: Uuid::new_v4(),
        source: "screen_ocr".to_owned(),
        content: "earlier window".to_owned(),
        domain: DomainTag::Vision,
        trust: TrustTaint::UntrustedExternal,
        metadata_json: Some("{\"app\":\"browser\"}".to_owned()),
        captured_at: now - Duration::minutes(90),
        expires_at: now + Duration::hours(24),
        consolidated: false,
    };
    let recent_panic = RawCapture {
        id: Uuid::new_v4(),
        source: "screen_ocr".to_owned(),
        content: "sensitive last 15 minutes".to_owned(),
        domain: DomainTag::Vision,
        trust: TrustTaint::UntrustedExternal,
        metadata_json: None,
        captured_at: now - Duration::minutes(5),
        expires_at: now + Duration::hours(24),
        consolidated: false,
    };

    for cap in [&expired_old, &keep_mid, &recent_panic] {
        store.insert_raw_capture(cap).await.expect("insert");
    }

    // 1. Panic "Forget Last 15m" deletes only `recent_panic`
    let forgotten = store
        .purge_since(now - Duration::minutes(15))
        .await
        .expect("purge_since");
    assert_eq!(forgotten, 1);

    // 2. TTL expiry deletes only `expired_old`
    let expired = store
        .purge_expired_raw_captures(now)
        .await
        .expect("purge_expired");
    assert_eq!(expired, 1);

    // 3. Only `keep_mid` remains
    let remaining = store
        .list_raw_captures(&RawCaptureFilter::default())
        .await
        .expect("list");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, keep_mid.id);
    assert_eq!(remaining[0].content, "earlier window");
}

#[tokio::test]
async fn devices_tasks_approvals_and_audit_stores_work_end_to_end() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    // PairedDevice & revocation
    let dev = PairedDevice {
        id: Uuid::new_v4(),
        name: "Pixel 9".to_owned(),
        device_public_key: "ed25519_pk_abc123".to_owned(),
        platform: "android".to_owned(),
        role: core_types::DeviceRole::Companion,
        paired_at: now,
        last_seen_at: None,
        revoked_at: None,
    };
    store.upsert_device(&dev).await.expect("upsert device");
    assert_eq!(store.list_devices(false).await.expect("list").len(), 1);
    assert!(store.revoke_device(dev.id, now).await.expect("revoke"));
    assert_eq!(store.list_devices(false).await.expect("active").len(), 0);
    assert_eq!(store.list_devices(true).await.expect("all").len(), 1);

    // TaskStore
    let task = TaskItem {
        id: Uuid::new_v4(),
        title: "Pay electric bill".to_owned(),
        notes: Some("Account #4421".to_owned()),
        status: TaskStatus::Open,
        priority: 2,
        due_at: Some(now + Duration::days(1)),
        domain: DomainTag::Tasks,
        trust: TrustTaint::TrustedUser,
        source_ref: None,
        created_at: now,
        updated_at: now,
    };
    store.upsert_task(&task).await.expect("upsert task");
    let open_tasks = store
        .list_tasks(&TaskFilter {
            status: Some(TaskStatus::Open),
            domain: Some(DomainTag::Tasks),
            ..Default::default()
        })
        .await
        .expect("list tasks");
    assert_eq!(open_tasks.len(), 1);
    assert_eq!(open_tasks[0].notes.as_deref(), Some("Account #4421"));

    // ApprovalStore
    let approval = PendingApproval {
        id: Uuid::new_v4(),
        tool_name: "send_email".to_owned(),
        server_name: "mail-mcp".to_owned(),
        arguments_json: "{\"to\":\"bob@example.com\"}".to_owned(),
        human_diff: "Send email to bob@example.com".to_owned(),
        status: ApprovalStatus::Pending,
        requested_at: now,
        decided_at: None,
        expires_at: now + Duration::minutes(10),
        provenance: None,
    };
    store
        .create_approval(&approval)
        .await
        .expect("create approval");
    assert!(store
        .decide_approval(approval.id, ApprovalStatus::Approved, now)
        .await
        .expect("decide"));
    let approved = store
        .list_approvals(&ApprovalFilter {
            status: Some(ApprovalStatus::Approved),
            limit: Some(10),
        })
        .await
        .expect("list approvals");
    assert_eq!(approved.len(), 1);

    // AuditStore with SQL json_each domain filter
    let evt = AuditEvent {
        id: Uuid::new_v4(),
        event_type: "cloud_gate_blocked".to_owned(),
        actor: "router".to_owned(),
        domains: BTreeSet::from([DomainTag::Health, DomainTag::Notes]),
        trust: TrustTaint::UntrustedExternal,
        outcome: "blocked_local_only".to_owned(),
        detail_json: "{\"reason\":\"health is local_only\"}".to_owned(),
        created_at: now,
    };
    store.append_audit_event(&evt).await.expect("append audit");
    let hits = store
        .query_audit_events(&AuditFilter {
            event_type: Some("cloud_gate_blocked".to_owned()),
            domain: Some(DomainTag::Health),
            trust: Some(TrustTaint::UntrustedExternal),
            ..Default::default()
        })
        .await
        .expect("query audit");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].detail_json, evt.detail_json);
}

#[tokio::test]
async fn upsert_refuses_domain_downgrade_and_merges_trust_monotonically_with_aad_binding() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("immutable_domain.db");
    let key = StoreKey::generate();
    let store = SqliteStore::open(&db_path, key.clone()).expect("open");
    let now = Utc::now();

    // 1. Memory: initial UntrustedExternal in Health
    let mem_id = Uuid::new_v4();
    let mut mem = MemoryEntry {
        id: mem_id,
        title: "Lab result".to_owned(),
        content: "Cholesterol normal".to_owned(),
        domain: DomainTag::Health,
        trust: TrustTaint::UntrustedExternal,
        source_refs: vec![],
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    store.upsert_memory(&mem).await.expect("initial insert");

    // Attempt to downgrade domain from Health -> Public must fail
    let mut downgraded_domain = mem.clone();
    downgraded_domain.domain = DomainTag::Public;
    assert!(store.upsert_memory(&downgraded_domain).await.is_err());

    // Attempt to downgrade trust from UntrustedExternal -> TrustedUser keeps UntrustedExternal
    mem.trust = TrustTaint::TrustedUser;
    mem.content = "Cholesterol normal (updated)".to_owned();
    store.upsert_memory(&mem).await.expect("update same domain");
    let loaded = store
        .get_memory(mem_id)
        .await
        .expect("get_memory")
        .expect("exists");
    assert_eq!(loaded.domain, DomainTag::Health);
    assert_eq!(loaded.trust, TrustTaint::UntrustedExternal);
    assert_eq!(loaded.content, "Cholesterol normal (updated)");

    // 2. Task: same immutability & monotonic trust guarantees
    let task_id = Uuid::new_v4();
    let mut task = TaskItem {
        id: task_id,
        title: "Review invoice".to_owned(),
        notes: Some("Invoice #901".to_owned()),
        status: TaskStatus::Open,
        priority: 1,
        due_at: None,
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
        source_ref: None,
        created_at: now,
        updated_at: now,
    };
    store.upsert_task(&task).await.expect("insert task");

    let mut bad_task = task.clone();
    bad_task.domain = DomainTag::Public;
    assert!(store.upsert_task(&bad_task).await.is_err());

    task.trust = TrustTaint::TrustedUser;
    store.upsert_task(&task).await.expect("update task");
    let loaded_task = store.get_task(task_id).await.expect("get").expect("exists");
    assert_eq!(loaded_task.trust, TrustTaint::UntrustedExternal);

    // 3. Direct DB tampering of domain column must break AAD authentication on read
    let raw_conn = rusqlite::Connection::open(&db_path).expect("raw open");
    #[cfg(feature = "sqlcipher")]
    raw_conn
        .execute_batch(&key.to_sqlcipher_key_pragma())
        .expect("key raw_conn");
    raw_conn
        .execute(
            "UPDATE memories SET domain = 'public' WHERE id = ?1",
            rusqlite::params![mem_id.to_string()],
        )
        .expect("tamper domain");
    assert!(store.get_memory(mem_id).await.is_err());
}

#[tokio::test]
async fn expired_approval_cannot_be_approved_and_pending_status_rejected() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    let expired = PendingApproval {
        id: Uuid::new_v4(),
        tool_name: "delete_file".to_owned(),
        server_name: "fs-mcp".to_owned(),
        arguments_json: "{}".to_owned(),
        human_diff: "Delete foo.txt".to_owned(),
        status: ApprovalStatus::Pending,
        requested_at: now - Duration::minutes(20),
        decided_at: None,
        expires_at: now - Duration::seconds(1),
        provenance: None,
    };
    store
        .create_approval(&expired)
        .await
        .expect("create approval");

    // Passing Pending to decide_approval must error
    assert!(store
        .decide_approval(expired.id, ApprovalStatus::Pending, now)
        .await
        .is_err());

    // Approving an expired approval must return Ok(false) and leave it unapproved
    let approved = store
        .decide_approval(expired.id, ApprovalStatus::Approved, now)
        .await
        .expect("decide expired");
    assert!(!approved);

    let loaded = store
        .get_approval(expired.id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(loaded.status, ApprovalStatus::Pending);
}

#[tokio::test]
async fn fingerprint_duration_max_returns_error_without_poisoning_writer() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    // Duration::MAX overflows DateTime<Utc> + Duration -> must return Err cleanly
    let err = store
        .check_and_record_fingerprint("overflow_fp", now, Duration::MAX)
        .await;
    assert!(err.is_err());

    // Subsequent normal writes must still succeed (mutex was not poisoned)
    assert!(store
        .check_and_record_fingerprint("normal_fp", now, Duration::minutes(10))
        .await
        .expect("normal fingerprint works after overflow error"));
}

#[tokio::test]
async fn append_message_atomically_taints_thread_and_list_messages_returns_newest_n() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let base = Utc::now();
    let thread_id = Uuid::new_v4();

    let thread = ChatThread {
        id: thread_id,
        title: "Atomic taint thread".to_owned(),
        taint_domains: BTreeSet::from([DomainTag::Public]),
        trust: TrustTaint::TrustedUser,
        locked_local: false,
        created_at: base,
        updated_at: base,
        archived_at: None,
        space_id: None,
    };
    store.create_thread(&thread).await.expect("create");

    // Append 5 messages; message #3 touches Health (LocalOnly) + UntrustedExternal
    for i in 1..=5_i64 {
        let (domains, trust) = if i == 3 {
            (BTreeSet::from([DomainTag::Health]), TrustTaint::UntrustedExternal)
        } else {
            (BTreeSet::from([DomainTag::Public]), TrustTaint::TrustedUser)
        };
        store
            .append_message(&ChatMessage {
                id: Uuid::new_v4(),
                thread_id,
                role: ChatRole::User,
                content: format!("message-{i}"),
                domains,
                trust,
                model_used: None,
                created_at: base + Duration::seconds(i),
                cards: Vec::new(),
                pinned_local: false,
            })
            .await
            .expect("append");
    }

    // The thread's taint summary gains Health and UntrustedExternal atomically. Issue #38: it is
    // NOT latched local: `append_message` used to derive the lock from `PrivacyPolicy::default()`
    // (not the live policy) and it could never be undone.
    let updated = store
        .get_thread(thread_id)
        .await
        .expect("get_thread")
        .expect("exists");
    assert!(!updated.locked_local);
    assert!(updated.taint_domains.contains(&DomainTag::Health));
    assert_eq!(updated.trust, TrustTaint::UntrustedExternal);

    // list_messages(Some(3)) must return the 3 NEWEST messages in chronological order
    let newest_three = store
        .list_messages(thread_id, Some(3))
        .await
        .expect("list newest 3");
    let contents: Vec<&str> = newest_three.iter().map(|m| m.content.as_str()).collect();
    assert_eq!(contents, vec!["message-3", "message-4", "message-5"]);
}

#[tokio::test]
async fn punctuated_and_hostile_fts5_queries_and_like_escaping() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    let mem = MemoryEntry {
        id: Uuid::new_v4(),
        title: "Self-hosted deployment 2026-12-03".to_owned(),
        content: "Contact bob@example.com about self-hosted setup on 2026-12-03.".to_owned(),
        domain: DomainTag::Notes,
        trust: TrustTaint::TrustedUser,
        source_refs: vec![],
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    store.upsert_memory(&mem).await.expect("upsert");

    for q in ["self-hosted", "2026-12-03", "bob@example.com"] {
        let hits = store
            .search_memories_fts(q, &MemoryFilter::default())
            .await
            .expect("punctuated fts query should succeed");
        assert_eq!(hits.len(), 1, "expected 1 hit for query '{q}'");
    }

    // Hostile FTS5 operator injection syntax must not error
    let hostile = store
        .search_memories_fts(
            "\"unclosed OR NOT title:* (foo) -bar ^baz",
            &MemoryFilter::default(),
        )
        .await
        .expect("hostile fts query must not fail");
    assert!(hostile.is_empty());

    // LIKE wildcard escaping in LedgerFilter::merchant_contains
    store
        .insert_transaction(&LedgerTransaction {
            id: Uuid::new_v4(),
            account: "checking".to_owned(),
            merchant: "100% Organic_Market".to_owned(),
            amount_cents: -4500,
            currency: "USD".to_owned(),
            category: None,
            memo: None,
            transacted_at: now,
            domain: DomainTag::Finance,
            trust: TrustTaint::TrustedUser,
        })
        .await
        .expect("insert 1");
    store
        .insert_transaction(&LedgerTransaction {
            id: Uuid::new_v4(),
            account: "checking".to_owned(),
            merchant: "1000 OrganicXMarket".to_owned(),
            amount_cents: -4500,
            currency: "USD".to_owned(),
            category: None,
            memo: None,
            transacted_at: now,
            domain: DomainTag::Finance,
            trust: TrustTaint::TrustedUser,
        })
        .await
        .expect("insert 2");

    let exact = store
        .query_transactions(&LedgerFilter {
            merchant_contains: Some("100% Organic_Market".to_owned()),
            ..Default::default()
        })
        .await
        .expect("query escaped like");
    assert_eq!(exact.len(), 1);
    assert_eq!(exact[0].merchant, "100% Organic_Market");

    // merchant_contains with limit: Some(0) must return empty vec
    let zero_limit = store
        .query_transactions(&LedgerFilter {
            merchant_contains: Some("100% Organic_Market".to_owned()),
            limit: Some(0),
            ..Default::default()
        })
        .await
        .expect("query with limit 0");
    assert!(zero_limit.is_empty());
}

#[tokio::test]
async fn list_raw_captures_filters_expired_rows_automatically() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    let expired = RawCapture {
        id: Uuid::new_v4(),
        source: "audio_vad".to_owned(),
        content: "already expired".to_owned(),
        domain: DomainTag::Audio,
        trust: TrustTaint::TrustedUser,
        metadata_json: None,
        captured_at: now - Duration::hours(72),
        expires_at: now - Duration::seconds(5),
        consolidated: false,
    };
    let active = RawCapture {
        id: Uuid::new_v4(),
        source: "audio_vad".to_owned(),
        content: "still active".to_owned(),
        domain: DomainTag::Audio,
        trust: TrustTaint::TrustedUser,
        metadata_json: None,
        captured_at: now - Duration::minutes(1),
        expires_at: now + Duration::hours(24),
        consolidated: false,
    };
    store.insert_raw_capture(&expired).await.expect("insert 1");
    store.insert_raw_capture(&active).await.expect("insert 2");

    // Without calling purge_expired_raw_captures, expired row is still excluded
    let listed = store
        .list_raw_captures(&RawCaptureFilter::default())
        .await
        .expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, active.id);
}

#[tokio::test]
async fn file_backed_concurrent_wal_readers_and_writers() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("concurrent_wal.db");
    let store = SqliteStore::open(&db_path, StoreKey::generate()).expect("open");
    assert_eq!(store.journal_mode().await.expect("wal").to_lowercase(), "wal");

    let mut handles = Vec::new();
    for w in 0..4_i64 {
        let s = store.clone();
        handles.push(tokio::spawn(async move {
            let base = Utc::now();
            for i in 0..25_i64 {
                s.insert_health_metric(&HealthMetric {
                    id: Uuid::new_v4(),
                    metric_type: "hr".to_owned(),
                    value: (w * 100 + i) as f64,
                    unit: "bpm".to_owned(),
                    source: format!("worker-{w}"),
                    recorded_at: base + Duration::milliseconds(i),
                    domain: DomainTag::Health,
                    trust: TrustTaint::TrustedUser,
                })
                .await
                .expect("concurrent insert");
            }
        }));
    }
    for _ in 0..4 {
        let s = store.clone();
        handles.push(tokio::spawn(async move {
            for _ in 0..25 {
                let _ = s
                    .query_health_metrics(&HealthMetricFilter {
                        metric_type: Some("hr".to_owned()),
                        limit: Some(10),
                        ..Default::default()
                    })
                    .await
                    .expect("concurrent read");
            }
        }));
    }

    for h in handles {
        h.await.expect("task join");
    }

    let total = store
        .query_health_metrics(&HealthMetricFilter {
            metric_type: Some("hr".to_owned()),
            ..Default::default()
        })
        .await
        .expect("final count");
    assert_eq!(total.len(), 100);
}

#[tokio::test]
async fn raw_disk_files_contain_zero_plaintext_sentinels() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("zero_plaintext.db");
    let key = StoreKey::generate();
    let store = SqliteStore::open(&db_path, key).expect("open");
    let now = Utc::now();

    let sentinels = [
        "SENTINEL_MEM_TITLE_8192",
        "SENTINEL_MEM_CONTENT_9371",
        "SENTINEL_THREAD_TITLE_4410",
        "SENTINEL_MSG_CONTENT_5529",
        "SENTINEL_TASK_TITLE_6638",
        "SENTINEL_TASK_NOTES_7747",
        "SENTINEL_INSIGHT_TITLE_1182",
        "SENTINEL_INSIGHT_BODY_2293",
        "SENTINEL_LEDGER_ACCOUNT_3304",
        "SENTINEL_LEDGER_MERCHANT_4415",
        "SENTINEL_LEDGER_MEMO_5526",
        "SENTINEL_HEALTH_SOURCE_6637",
        "SENTINEL_HEALTH_UNIT_7748",
        "SENTINEL_RAW_CAPTURE_CONTENT_8859",
        "SENTINEL_RAW_CAPTURE_META_9960",
        "SENTINEL_VAULT_SECRET_0071",
        "SENTINEL_APPROVAL_ARGS_1122",
        "SENTINEL_APPROVAL_DIFF_3344",
        "SENTINEL_AUDIT_DETAIL_5566",
        "SENTINEL_APPROVAL_PROVENANCE_6604",
    ];

    // 1. Memory (title + content)
    store
        .upsert_memory(&MemoryEntry {
            id: Uuid::new_v4(),
            title: sentinels[0].to_owned(),
            content: sentinels[1].to_owned(),
            domain: DomainTag::Notes,
            trust: TrustTaint::TrustedUser,
            source_refs: vec![],
            embedding: Some(vec![0.5, 0.5]),
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("upsert memory");

    // 2. Chat thread (title) + message (content)
    let thread_id = Uuid::new_v4();
    store
        .create_thread(&ChatThread {
            id: thread_id,
            title: sentinels[2].to_owned(),
            taint_domains: BTreeSet::from([DomainTag::Health]),
            trust: TrustTaint::TrustedUser,
            locked_local: true,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("create thread");
    store
        .append_message(&ChatMessage {
            id: Uuid::new_v4(),
            thread_id,
            role: ChatRole::User,
            content: sentinels[3].to_owned(),
            domains: BTreeSet::from([DomainTag::Health]),
            trust: TrustTaint::TrustedUser,
            model_used: None,
            created_at: now,
            cards: Vec::new(),
            pinned_local: false,
        })
        .await
        .expect("append message");

    // 3. Task (title + notes)
    store
        .upsert_task(&TaskItem {
            id: Uuid::new_v4(),
            title: sentinels[4].to_owned(),
            notes: Some(sentinels[5].to_owned()),
            status: TaskStatus::Open,
            priority: 1,
            due_at: None,
            domain: DomainTag::Tasks,
            trust: TrustTaint::TrustedUser,
            source_ref: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .expect("upsert task");

    // 4. Proactive insight (title + body)
    store
        .insert_insight(&ProactiveInsight {
            id: Uuid::new_v4(),
            fingerprint: "fp_sentinel".to_owned(),
            title: sentinels[6].to_owned(),
            body: sentinels[7].to_owned(),
            redacted_summary: "New alert".to_owned(),
            domain: DomainTag::Finance,
            trust: TrustTaint::TrustedUser,
            severity: InsightSeverity::Warning,
            acknowledged: false,
            created_at: now,
            snoozed_until: None,
            task_id: None,
            expires_at: None,
            resolution_reason: None,
        })
        .await
        .expect("insert insight");

    // 5. Ledger transaction (account + merchant + memo)
    store
        .insert_transaction(&LedgerTransaction {
            id: Uuid::new_v4(),
            account: sentinels[8].to_owned(),
            merchant: sentinels[9].to_owned(),
            amount_cents: -9900,
            currency: "USD".to_owned(),
            category: Some("misc".to_owned()),
            memo: Some(sentinels[10].to_owned()),
            transacted_at: now,
            domain: DomainTag::Finance,
            trust: TrustTaint::TrustedUser,
        })
        .await
        .expect("insert transaction");

    // 6. Health metric (source + unit)
    store
        .insert_health_metric(&HealthMetric {
            id: Uuid::new_v4(),
            metric_type: "hr".to_owned(),
            value: 64.0,
            unit: sentinels[12].to_owned(),
            source: sentinels[11].to_owned(),
            recorded_at: now,
            domain: DomainTag::Health,
            trust: TrustTaint::TrustedUser,
        })
        .await
        .expect("insert health metric");

    // 7. Raw capture (content + metadata)
    store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "screen_ocr".to_owned(),
            content: sentinels[13].to_owned(),
            domain: DomainTag::Vision,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(sentinels[14].to_owned()),
            captured_at: now,
            expires_at: now + Duration::hours(24),
            consolidated: false,
        })
        .await
        .expect("insert raw capture");

    // 8. Secrets vault
    store
        .put_secret("sentinel_key", sentinels[15].as_bytes())
        .await
        .expect("put secret");

    // 9. Pending approval (arguments + human_diff + provenance)
    store
        .create_approval(&PendingApproval {
            id: Uuid::new_v4(),
            tool_name: "send_mail".to_owned(),
            server_name: "mail-mcp".to_owned(),
            arguments_json: format!("{{\"body\":\"{}\"}}", sentinels[16]),
            human_diff: sentinels[17].to_owned(),
            status: ApprovalStatus::Pending,
            requested_at: now,
            decided_at: None,
            expires_at: now + Duration::minutes(10),
            provenance: Some(ApprovalProvenance {
                domains: BTreeSet::from([DomainTag::Health]),
                trust: TrustTaint::TrustedUser,
                is_background: false,
                force_local_only: false,
                thread_id: None,
                server_fingerprint: Some(sentinels[19].to_owned()),
            }),
        })
        .await
        .expect("create approval");

    // 10. Audit event (detail_json)
    store
        .append_audit_event(&AuditEvent {
            id: Uuid::new_v4(),
            event_type: "privacy_gate".to_owned(),
            actor: "router".to_owned(),
            domains: BTreeSet::from([DomainTag::Health]),
            trust: TrustTaint::TrustedUser,
            outcome: "blocked".to_owned(),
            detail_json: format!("{{\"note\":\"{}\"}}", sentinels[18]),
            created_at: now,
        })
        .await
        .expect("append audit");

    let wal_path = db_path.with_extension("db-wal");
    let shm_path = db_path.with_extension("db-shm");

    // Scan live WAL + DB BEFORE checkpointing and assert WAL exists and is non-empty!
    assert!(
        wal_path.exists(),
        "expected WAL file {} to exist before checkpoint",
        wal_path.display()
    );
    let pre_wal_bytes = std::fs::read(&wal_path).expect("read pre-checkpoint wal");
    assert!(
        !pre_wal_bytes.is_empty(),
        "expected WAL file to be non-empty before checkpoint"
    );
    for path in [&db_path, &wal_path, &shm_path] {
        if !path.exists() {
            continue;
        }
        let bytes = std::fs::read(path).expect("read raw pre-checkpoint artifact");
        for sentinel in sentinels {
            let needle = sentinel.as_bytes();
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "found plaintext sentinel '{sentinel}' in pre-checkpoint file {}",
                path.display()
            );
        }
    }

    // Force WAL checkpoint and close connections before scanning post-checkpoint disk bytes
    store.checkpoint_wal().await.expect("checkpoint_wal");
    drop(store);

    for path in [&db_path, &wal_path, &shm_path] {
        if !path.exists() {
            continue;
        }
        let bytes = std::fs::read(path).expect("read raw db artifact");
        for sentinel in sentinels {
            let needle = sentinel.as_bytes();
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "found plaintext sentinel '{sentinel}' in raw file {}",
                path.display()
            );
        }
    }

    // Under SQLCipher, an unkeyed connection must also fail to read sqlite_master.
    #[cfg(feature = "sqlcipher")]
    {
        let unkeyed = rusqlite::Connection::open(&db_path).expect("raw open");
        let res: Result<i64, _> =
            unkeyed.query_row("SELECT count(*) FROM sqlite_master;", [], |r| r.get(0));
        assert!(
            res.is_err(),
            "unkeyed connection must fail to query SQLCipher database"
        );
    }
}

#[tokio::test]
async fn upsert_device_preserves_revocation_and_immutable_public_key() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();

    let mut dev = PairedDevice {
        id: Uuid::new_v4(),
        name: "Work Laptop".to_owned(),
        device_public_key: "ed25519_pk_original".to_owned(),
        platform: "desktop".to_owned(),
        role: core_types::DeviceRole::Companion,
        paired_at: now,
        last_seen_at: None,
        revoked_at: None,
    };
    store.upsert_device(&dev).await.expect("initial upsert");

    // Revoke the device
    assert!(store.revoke_device(dev.id, now + Duration::seconds(5)).await.expect("revoke"));

    // Stale upsert with revoked_at = None MUST NOT un-revoke the device
    dev.name = "Work Laptop (renamed)".to_owned();
    dev.revoked_at = None;
    store.upsert_device(&dev).await.expect("stale upsert");

    let loaded = store
        .get_device(dev.id)
        .await
        .expect("get_device")
        .expect("exists");
    assert!(loaded.is_revoked(), "stale upsert must never un-revoke a device");
    assert_eq!(loaded.name, "Work Laptop (renamed)");

    // Attempting to overwrite device_public_key must be refused
    let mut swapped_pk = dev.clone();
    swapped_pk.device_public_key = "ed25519_pk_attacker".to_owned();
    assert!(store.upsert_device(&swapped_pk).await.is_err());
}

#[tokio::test]
async fn scheduled_jobs_crud_due_queries_and_at_rest_encryption() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("scheduler_at_rest.db");
    let store = SqliteStore::open(&db_path, StoreKey::generate()).expect("open sqlite");

    let t0 = Utc::now();
    let prompt_sentinel = "SCHED_CUSTOM_PROMPT_SENTINEL_X9Q7";
    let name_sentinel = "SCHED_JOB_NAME_SENTINEL_M4K2";
    let outcome_sentinel = "SCHED_OUTCOME_SENTINEL_P8V1";
    let summary_sentinel = "SCHED_RUN_SUMMARY_SENTINEL_R3N6";
    let error_sentinel = "SCHED_RUN_ERROR_SENTINEL_Z5W8";

    let mut due_job = ScheduledJob::new(
        name_sentinel,
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::CustomPrompt {
            prompt: prompt_sentinel.to_owned(),
            domains: vec![DomainTag::Health, DomainTag::Notes],
        },
        t0,
    );
    due_job.misfire_policy = MisfirePolicy::SkipIfStale {
        max_staleness_secs: 1800,
    };
    due_job.status.next_run_at = Some(t0 - Duration::minutes(5));
    due_job.status.last_outcome = Some(outcome_sentinel.to_owned());

    let mut future_job = ScheduledJob::new(
        "Future Job",
        TriggerSpec::Once {
            run_at: t0 + Duration::hours(2),
        },
        JobAction::MorningBriefing,
        t0,
    );
    future_job.status.next_run_at = Some(t0 + Duration::hours(2));

    let mut disabled_job = ScheduledJob::new(
        "Disabled Job",
        TriggerSpec::Interval { every_secs: 600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    disabled_job.status.enabled = false;
    disabled_job.status.next_run_at = Some(t0 - Duration::hours(1));

    store
        .upsert_scheduled_job(&due_job)
        .await
        .expect("upsert due_job");
    store
        .upsert_scheduled_job(&future_job)
        .await
        .expect("upsert future_job");
    store
        .upsert_scheduled_job(&disabled_job)
        .await
        .expect("upsert disabled_job");

    let loaded = store
        .get_scheduled_job(due_job.id)
        .await
        .expect("get job")
        .expect("exists");
    assert_eq!(loaded, due_job);
    assert!(!loaded.allow_cloud);
    assert!(loaded.mutating_actions_require_approval);

    let enabled_only = store.list_scheduled_jobs(true).await.expect("list enabled");
    assert_eq!(enabled_only.len(), 2);
    let all_jobs = store.list_scheduled_jobs(false).await.expect("list all");
    assert_eq!(all_jobs.len(), 3);

    let due = store.list_due_jobs(t0).await.expect("list due");
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].id, due_job.id);

    // Record a job run with sensitive summary and error sentinels
    let approval_id = Uuid::new_v4();
    let run = JobRun {
        id: Uuid::new_v4(),
        job_id: due_job.id,
        scheduled_for: t0 - Duration::minutes(5),
        started_at: t0,
        finished_at: t0 + Duration::seconds(2),
        outcome: JobRunOutcome::Failed,
        summary: Some(summary_sentinel.to_owned()),
        error: Some(error_sentinel.to_owned()),
        approval_ids: vec![approval_id],
        delivery_outcome: Some(core_types::DeliveryOutcome::Failed),
    };
    store.record_job_run(&run).await.expect("record run");

    let runs = store
        .list_job_runs(due_job.id, 10)
        .await
        .expect("list runs");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0], run);

    // Force WAL checkpoint and scan raw .db, -wal, -shm bytes for plaintext sentinels
    store.checkpoint_wal().await.expect("checkpoint");
    drop(store);

    let sentinels = [
        prompt_sentinel,
        name_sentinel,
        outcome_sentinel,
        summary_sentinel,
        error_sentinel,
    ];
    let wal_path = db_path.with_extension("db-wal");
    let shm_path = db_path.with_extension("db-shm");
    for path in [&db_path, &wal_path, &shm_path] {
        if !path.exists() {
            continue;
        }
        let bytes = std::fs::read(path).expect("read raw sqlite file");
        for sentinel in sentinels {
            let needle = sentinel.as_bytes();
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "found plaintext sentinel '{sentinel}' in raw file {}",
                path.display()
            );
        }
    }
}

#[tokio::test]
async fn approval_is_claimed_for_execution_at_most_once_and_only_while_approved() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let now = Utc::now();
    let approval = || PendingApproval {
        id: Uuid::new_v4(),
        tool_name: "set_budget".to_owned(),
        server_name: "budget".to_owned(),
        arguments_json: "{}".to_owned(),
        human_diff: "Set budget".to_owned(),
        status: ApprovalStatus::Pending,
        requested_at: now,
        decided_at: None,
        expires_at: now + Duration::minutes(10),
        provenance: Some(ApprovalProvenance {
            domains: BTreeSet::from([DomainTag::Finance]),
            trust: TrustTaint::UntrustedExternal,
            is_background: true,
            force_local_only: true,
            thread_id: Some(Uuid::new_v4()),
            server_fingerprint: Some("fingerprint".to_owned()),
        }),
    };

    let item = approval();
    store.create_approval(&item).await.expect("create");
    let loaded = store.get_approval(item.id).await.expect("get");
    assert_eq!(
        loaded.expect("exists").provenance,
        item.provenance,
        "provenance survives the round trip"
    );

    let claim = |id, at| store.claim_approval_for_execution(id, at);
    assert!(!claim(item.id, now).await.expect("claim pending"));
    // Only the claim itself may set `Executed`.
    assert!(store
        .decide_approval(item.id, ApprovalStatus::Executed, now)
        .await
        .is_err());
    assert!(store
        .decide_approval(item.id, ApprovalStatus::Approved, now)
        .await
        .expect("approve"));
    assert!(!claim(item.id, item.expires_at).await.expect("claim expired"));
    assert!(claim(item.id, now).await.expect("first claim"));
    assert!(!claim(item.id, now).await.expect("second claim"));
    assert!(!store
        .decide_approval(item.id, ApprovalStatus::Approved, now)
        .await
        .expect("re-approve"));

    let denied = approval();
    store.create_approval(&denied).await.expect("create");
    assert!(store
        .decide_approval(denied.id, ApprovalStatus::Denied, now)
        .await
        .expect("deny"));
    assert!(!claim(denied.id, now).await.expect("claim denied"));
    assert!(!claim(Uuid::new_v4(), now).await.expect("claim unknown"));
}

#[tokio::test]
async fn sync_cursors_crud_aad_binding_and_at_rest_encryption() {
    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("sync_cursors_at_rest.db");
    let key = StoreKey::generate();
    let store = SqliteStore::open(&db_path, key.clone()).expect("open sqlite");

    let t0 = Utc::now();
    let cursor_sentinel = "SYNC_CURSOR_SECRET_TOKEN_ETAG_9X4K2";
    let updated_sentinel = "SYNC_CURSOR_UPDATED_UIDNEXT_7M2P9";

    let cursor = SyncCursor {
        source_slug: "fastmail-inbox".to_owned(),
        cursor: format!(r#"{{"state":"{cursor_sentinel}"}}"#),
        last_synced_at: t0,
        updated_at: t0,
    };

    // Debug must redact cursor payload.
    let debug_str = format!("{cursor:?}");
    assert!(
        !debug_str.contains(cursor_sentinel),
        "SyncCursor Debug leaked cursor payload"
    );

    assert!(store
        .get_sync_cursor("fastmail-inbox")
        .await
        .expect("get missing")
        .is_none());

    store
        .upsert_sync_cursor(&cursor)
        .await
        .expect("upsert initial");

    let loaded = store
        .get_sync_cursor("fastmail-inbox")
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(loaded, cursor);

    // Update existing cursor
    let t1 = t0 + Duration::minutes(5);
    let updated = SyncCursor {
        source_slug: "fastmail-inbox".to_owned(),
        cursor: format!(r#"{{"state":"{updated_sentinel}"}}"#),
        last_synced_at: t1,
        updated_at: t1,
    };
    store
        .upsert_sync_cursor(&updated)
        .await
        .expect("upsert updated");

    let loaded2 = store
        .get_sync_cursor("fastmail-inbox")
        .await
        .expect("get updated")
        .expect("exists");
    assert_eq!(loaded2, updated);

    // Scan live WAL + DB BEFORE checkpointing and verify zero plaintext leaks.
    let wal_path = db_path.with_extension("db-wal");
    let shm_path = db_path.with_extension("db-shm");
    assert!(wal_path.exists(), "expected WAL file to exist");
    let sentinels = [cursor_sentinel, updated_sentinel];
    for path in [&db_path, &wal_path, &shm_path] {
        if !path.exists() {
            continue;
        }
        let bytes = std::fs::read(path).expect("read raw pre-checkpoint file");
        for sentinel in sentinels {
            let needle = sentinel.as_bytes();
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "found plaintext sentinel '{sentinel}' in pre-checkpoint file {}",
                path.display()
            );
        }
    }

    // Checkpoint WAL, close store, and verify post-checkpoint disk bytes too.
    store.checkpoint_wal().await.expect("checkpoint");
    drop(store);

    for path in [&db_path, &wal_path, &shm_path] {
        if !path.exists() {
            continue;
        }
        let bytes = std::fs::read(path).expect("read raw post-checkpoint file");
        for sentinel in sentinels {
            let needle = sentinel.as_bytes();
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle),
                "found plaintext sentinel '{sentinel}' in raw file {}",
                path.display()
            );
        }
    }

    // Verify AAD binding: copying cursor_enc to a different source_slug must fail decryption.
    #[cfg(not(feature = "sqlcipher"))]
    {
        let raw_conn = rusqlite::Connection::open(&db_path).expect("raw open");
        let blob: Vec<u8> = raw_conn
            .query_row(
                "SELECT cursor_enc FROM sync_cursors WHERE source_slug = 'fastmail-inbox'",
                [],
                |r| r.get(0),
            )
            .expect("select raw blob");
        raw_conn
            .execute(
                "INSERT INTO sync_cursors (source_slug, cursor_enc, last_synced_at, updated_at)
                 VALUES ('swapped-slug', ?1, ?2, ?2)",
                rusqlite::params![blob, t1.to_rfc3339()],
            )
            .expect("insert swapped row");
    }

    let reopened = SqliteStore::open(&db_path, key).expect("reopen");
    #[cfg(not(feature = "sqlcipher"))]
    {
        assert!(
            reopened.get_sync_cursor("swapped-slug").await.is_err(),
            "AAD mismatch across source_slug must fail decryption"
        );
    }

    // Delete works and is idempotent.
    assert!(reopened
        .delete_sync_cursor("fastmail-inbox")
        .await
        .expect("delete"));
    assert!(!reopened
        .delete_sync_cursor("fastmail-inbox")
        .await
        .expect("delete again"));
    assert!(reopened
        .get_sync_cursor("fastmail-inbox")
        .await
        .expect("get deleted")
        .is_none());
}

#[tokio::test]
async fn local_sessions_keep_only_the_hash_and_end_on_revocation_or_expiry() {
    use core_store::{LocalSession, LocalSessionStore};

    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("sessions.db");
    let store = SqliteStore::open(&db_path, StoreKey::generate()).expect("open");
    let now = Utc::now();
    let session = |label: &str| LocalSession {
        id: Uuid::new_v4(),
        label: label.to_owned(),
        created_at: now,
        expires_at: now + Duration::days(30),
        last_seen_at: now,
        revoked_at: None,
    };
    let (first, second) = (session("launch-ticket"), session("pasted-token"));
    let (hash_a, hash_b) = ([0xa1_u8; 32], [0xb2_u8; 32]);
    store
        .create_local_session(&first, &hash_a)
        .await
        .expect("first");
    store
        .create_local_session(&second, &hash_b)
        .await
        .expect("second");
    // The same hash can never name two sessions.
    assert!(store
        .create_local_session(&session("dup"), &hash_a)
        .await
        .is_err());

    let found = store
        .lookup_local_session_by_hash(&hash_a, now)
        .await
        .expect("lookup")
        .expect("active");
    assert_eq!(found, first);
    assert!(store
        .lookup_local_session_by_hash(&[0; 32], now)
        .await
        .expect("lookup")
        .is_none());
    // Expired sessions are not found, and touching moves the expiry.
    let later = now + Duration::days(31);
    assert!(store
        .lookup_local_session_by_hash(&hash_a, later)
        .await
        .expect("lookup")
        .is_none());
    assert!(store
        .touch_local_session(
            first.id,
            now + Duration::days(29),
            later + Duration::days(1)
        )
        .await
        .expect("touch"));
    assert!(store
        .lookup_local_session_by_hash(&hash_a, later)
        .await
        .expect("lookup")
        .is_some());

    // Revocation is immediate and cannot be undone by a touch.
    assert!(store
        .revoke_local_session(first.id, now)
        .await
        .expect("revoke"));
    assert!(!store
        .revoke_local_session(first.id, now)
        .await
        .expect("again"));
    assert!(store
        .lookup_local_session_by_hash(&hash_a, now)
        .await
        .expect("lookup")
        .is_none());
    assert!(!store
        .touch_local_session(first.id, now, later)
        .await
        .expect("touch revoked"));
    assert!(store
        .lookup_local_session_by_hash(&hash_a, now)
        .await
        .expect("lookup")
        .is_none());

    assert_eq!(
        store.list_local_sessions(false).await.expect("list").len(),
        1
    );
    assert_eq!(store.revoke_all_local_sessions(now).await.expect("all"), 1);
    assert!(store
        .lookup_local_session_by_hash(&hash_b, now)
        .await
        .expect("lookup")
        .is_none());
    let all = store.list_local_sessions(true).await.expect("list all");
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|s| s.revoked_at.is_some()));
    store.checkpoint_wal().await.expect("checkpoint");
    drop(store);

    // Only the 32-byte digest reaches the disk. (A SQLCipher build cannot be opened without the key.)
    if cfg!(feature = "sqlcipher") {
        return;
    }
    let conn = rusqlite::Connection::open(&db_path).expect("raw open");
    let hash: Vec<u8> = conn
        .query_row(
            "SELECT token_hash FROM local_sessions WHERE id = ?1",
            [first.id.to_string()],
            |row| row.get(0),
        )
        .expect("row");
    assert_eq!(hash, hash_a.to_vec());
}

fn salient_memory(title: &str, content: &str, domain: DomainTag) -> MemoryEntry {
    let now = Utc::now();
    MemoryEntry {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        content: content.to_owned(),
        domain,
        trust: TrustTaint::TrustedUser,
        source_refs: Vec::new(),
        embedding: None,
        created_at: now,
        updated_at: now,
    }
}

/// Issue #12a: a natural question full of stopwords still finds the memory it is about, which the
/// strict all-words FTS search does not. Fails without `search_memories_salient`'s `OR` matching.
#[tokio::test]
async fn salient_memory_search_ignores_stopwords_and_gates_overlap() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("s.db"), StoreKey::generate()).expect("open");
    let costco = salient_memory(
        "Costco run",
        "Spent 212 dollars on bulk groceries",
        DomainTag::Finance,
    );
    let unrelated = salient_memory("Garden", "Planted tomatoes and basil", DomainTag::Notes);
    store.upsert_memory(&costco).await.expect("upsert");
    store.upsert_memory(&unrelated).await.expect("upsert");

    let question = "What were the Costco totals last month?";
    let filter = MemoryFilter {
        limit: Some(4),
        ..MemoryFilter::default()
    };
    let strict = store
        .search_memories_fts(question, &filter)
        .await
        .expect("strict");
    assert!(strict.is_empty(), "the strict search stays all-words");

    let hits = store
        .search_memories_salient(question, &filter)
        .await
        .expect("salient");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].entry.id, costco.id);
    assert_eq!(hits[0].entry.domain, DomainTag::Finance);

    // Only stopwords: nothing to match, nothing returned.
    let none = store
        .search_memories_salient("what is the and how", &filter)
        .await
        .expect("salient");
    assert!(none.is_empty());

    // A long query needs more than one shared word: "groceries" alone is not enough.
    let long = "compare groceries prices across weekly flyers coupons";
    let gated = store
        .search_memories_salient(long, &filter)
        .await
        .expect("salient");
    assert!(gated.is_empty());

    // A domain filter restricts results (used for an explicit `Public` override).
    let public_only = MemoryFilter {
        domain: Some(DomainTag::Public),
        ..filter
    };
    let restricted = store
        .search_memories_salient(question, &public_only)
        .await
        .expect("salient");
    assert!(restricted.is_empty());
}

#[tokio::test]
async fn salient_ledger_search_matches_merchant_and_category_words() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("l.db"), StoreKey::generate()).expect("open");
    let tx = |merchant: &str, category: Option<&str>| LedgerTransaction {
        id: Uuid::new_v4(),
        account: "acct-1".to_owned(),
        merchant: merchant.to_owned(),
        amount_cents: -21_200,
        currency: "USD".to_owned(),
        category: category.map(str::to_owned),
        memo: None,
        transacted_at: Utc::now(),
        domain: DomainTag::Finance,
        trust: TrustTaint::TrustedUser,
    };
    store
        .insert_transaction(&tx("COSTCO WHOLESALE #481", Some("groceries")))
        .await
        .expect("insert");
    store
        .insert_transaction(&tx("Shell Oil", Some("fuel")))
        .await
        .expect("insert");

    let hits = store
        .search_transactions_salient(&core_store::salient_tokens("Costco totals?"), 5)
        .await
        .expect("search");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].merchant, "COSTCO WHOLESALE #481");

    let by_category = store
        .search_transactions_salient(&core_store::salient_tokens("fuel spending"), 5)
        .await
        .expect("search");
    assert_eq!(by_category.len(), 1);
    // Substrings are not words: "cost" does not match "COSTCO".
    let none = store
        .search_transactions_salient(&core_store::salient_tokens("cost of living"), 5)
        .await
        .expect("search");
    assert!(none.is_empty());

    store
        .insert_health_metric(&HealthMetric {
            id: Uuid::new_v4(),
            metric_type: "heart_rate".to_owned(),
            value: 61.0,
            unit: "bpm".to_owned(),
            source: "watch".to_owned(),
            recorded_at: Utc::now(),
            domain: DomainTag::Health,
            trust: TrustTaint::TrustedUser,
        })
        .await
        .expect("metric");
    assert_eq!(
        store.list_health_metric_types().await.expect("types"),
        ["heart_rate"]
    );
}
