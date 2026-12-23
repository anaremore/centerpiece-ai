//! Issue #10b: authenticated approval rows, device roles, forget-recent and passkeys.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use core_store::{
    ApprovalFilter, ApprovalStore, DeviceMetadataUpdate, DeviceStore, ForgetStore, LedgerStore,
    MemoryFilter, MemoryStore, PasskeyStore, ProfileStore, RawCaptureFilter, RawCaptureStore,
    SqliteStore, StoreError, StoreKey, StoredPasskey, ThreadStore, TimeSeriesStore, MAX_PASSKEYS,
};
use core_types::{
    ApprovalProvenance, ApprovalStatus, ChatMessage, ChatRole, ChatThread, DevicePlatform,
    DeviceRole, DomainTag, HealthMetric, LedgerTransaction, MemoryEntry, PairedDevice,
    PendingApproval, ProposalDraft, ProposalKind, RawCapture, TrustTaint, TrustedProposalSource,
};
use rusqlite::{params, Connection};
use tempfile::TempDir;
use uuid::Uuid;
use zeroize::Zeroizing;

fn open(dir: &TempDir) -> (SqliteStore, std::path::PathBuf) {
    let path = dir.path().join("store.db");
    let store = SqliteStore::open(&path, StoreKey::from_bytes([7; 32])).expect("open");
    (store, path)
}

/// Whoever can write the database file (in a SQLCipher build: past the page key too) but goes
/// around the store.
fn raw(path: &std::path::Path) -> Connection {
    crate::raw_open(path, [7; 32])
}

fn approval(status: ApprovalStatus) -> PendingApproval {
    let now = Utc::now();
    PendingApproval {
        id: Uuid::new_v4(),
        tool_name: "transfer".to_owned(),
        server_name: "bank".to_owned(),
        arguments_json: r#"{"amount":1000}"#.to_owned(),
        human_diff: "Transfer $1000".to_owned(),
        status,
        requested_at: now,
        decided_at: None,
        expires_at: now + Duration::minutes(30),
        provenance: Some(ApprovalProvenance {
            domains: [DomainTag::Finance].into(),
            trust: TrustTaint::UntrustedExternal,
            is_background: false,
            force_local_only: false,
            thread_id: None,
            server_fingerprint: Some("fp".to_owned()),
        }),
    }
}

fn is_integrity<T: std::fmt::Debug>(result: &Result<T, StoreError>) -> bool {
    matches!(result, Err(StoreError::Integrity(_)))
}

/// The tamper attack of the issue: flipping `status` to `approved` directly in SQLite must never
/// produce an executable approval. Without the integrity tag, `claim` would return `true` here.
#[tokio::test]
async fn an_approval_flipped_to_approved_in_sqlite_is_refused() {
    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    for start in [ApprovalStatus::Pending, ApprovalStatus::Denied] {
        let item = approval(ApprovalStatus::Pending);
        store.create_approval(&item).await.expect("create");
        if start == ApprovalStatus::Denied {
            assert!(store
                .decide_approval(item.id, ApprovalStatus::Denied, Utc::now())
                .await
                .expect("deny"));
        }
        let changed = raw(&path)
            .execute(
                "UPDATE pending_approvals SET status = 'approved', decided_at = ?1 WHERE id = ?2",
                params![Utc::now().to_rfc3339(), item.id.to_string()],
            )
            .expect("tamper");
        assert_eq!(changed, 1);

        assert!(is_integrity(&store.get_approval(item.id).await), "{start}");
        assert!(
            is_integrity(
                &store
                    .claim_approval_for_execution(item.id, Utc::now())
                    .await
            ),
            "{start}: a forged approval must never be claimed for execution"
        );
        assert!(is_integrity(
            &store
                .decide_approval(item.id, ApprovalStatus::Approved, Utc::now())
                .await
        ));
        // Left out of listings instead of shown as approved.
        let listed = store
            .list_approvals(&ApprovalFilter::default())
            .await
            .expect("list");
        assert!(listed.iter().all(|a| a.id != item.id));
        // Still `approved` in the file: the store refused without "repairing" anything.
        let status: String = raw(&path)
            .query_row(
                "SELECT status FROM pending_approvals WHERE id = ?1",
                params![item.id.to_string()],
                |r| r.get(0),
            )
            .expect("status");
        assert_eq!(status, "approved");
    }
}

/// Every other column a file writer might change, swap or drop is bound by the tag as well.
#[tokio::test]
async fn approval_columns_cannot_be_swapped_stretched_or_dropped() {
    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    let victim = approval(ApprovalStatus::Pending);
    let mut harmless = approval(ApprovalStatus::Pending);
    harmless.arguments_json = r#"{"amount":1}"#.to_owned();
    harmless.human_diff = "Transfer $1".to_owned();
    store.create_approval(&victim).await.expect("victim");
    store.create_approval(&harmless).await.expect("harmless");
    // The user approves the harmless one legitimately.
    assert!(store
        .decide_approval(harmless.id, ApprovalStatus::Approved, Utc::now())
        .await
        .expect("approve"));

    let tampers: &[&str] = &[
        // Stretch the deadline.
        "UPDATE pending_approvals SET expires_at = '2999-01-01T00:00:00.000000000Z' WHERE id = ?1",
        // Drop the provenance (would turn off the cloud gate's stored taint).
        "UPDATE pending_approvals SET provenance_enc = NULL WHERE id = ?1",
        // Remove the tag entirely.
        "UPDATE pending_approvals SET integrity_tag = NULL WHERE id = ?1",
        // Point the row at another tool.
        "UPDATE pending_approvals SET tool_name = 'wipe' WHERE id = ?1",
    ];
    for sql in tampers {
        let dir = TempDir::new().expect("tempdir");
        let (store, path) = open(&dir);
        let item = approval(ApprovalStatus::Pending);
        store.create_approval(&item).await.expect("create");
        assert!(store
            .decide_approval(item.id, ApprovalStatus::Approved, Utc::now())
            .await
            .expect("approve"));
        raw(&path)
            .execute(sql, params![item.id.to_string()])
            .expect("tamper");
        assert!(is_integrity(&store.get_approval(item.id).await), "{sql}");
        assert!(
            is_integrity(
                &store
                    .claim_approval_for_execution(item.id, Utc::now())
                    .await
            ),
            "{sql}"
        );
    }

    // Swap the approved row's tag and status onto the victim (copying a valid tag from another
    // row): the tag covers the id, so it does not transfer.
    let conn = raw(&path);
    let (tag, status, decided): (Vec<u8>, String, Option<String>) = conn
        .query_row(
            "SELECT integrity_tag, status, decided_at FROM pending_approvals WHERE id = ?1",
            params![harmless.id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("read");
    conn.execute(
        "UPDATE pending_approvals SET integrity_tag = ?1, status = ?2, decided_at = ?3 WHERE id = ?4",
        params![tag, status, decided, victim.id.to_string()],
    )
    .expect("swap tag");
    assert!(is_integrity(
        &store
            .claim_approval_for_execution(victim.id, Utc::now())
            .await
    ));

    // Swap the harmless arguments' ciphertext for the victim's (same tool and server): the AEAD
    // associated data and the tag both refuse it.
    let victim_args: Vec<u8> = conn
        .query_row(
            "SELECT arguments_enc FROM pending_approvals WHERE id = ?1",
            params![victim.id.to_string()],
            |r| r.get(0),
        )
        .expect("args");
    conn.execute(
        "UPDATE pending_approvals SET arguments_enc = ?1 WHERE id = ?2",
        params![victim_args, harmless.id.to_string()],
    )
    .expect("swap args");
    assert!(store.get_approval(harmless.id).await.is_err());
    assert!(store
        .claim_approval_for_execution(harmless.id, Utc::now())
        .await
        .is_err());
}

/// Untouched rows go through their whole life with the tag kept current at every step.
#[tokio::test]
async fn honest_approvals_still_work_and_rows_from_before_tags_fail_closed() {
    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    let item = approval(ApprovalStatus::Pending);
    store.create_approval(&item).await.expect("create");
    assert_eq!(
        store
            .get_approval(item.id)
            .await
            .expect("get")
            .expect("row")
            .status,
        ApprovalStatus::Pending
    );
    assert!(store
        .decide_approval(item.id, ApprovalStatus::Approved, Utc::now())
        .await
        .expect("approve"));
    assert!(store
        .claim_approval_for_execution(item.id, Utc::now())
        .await
        .expect("claim"));
    assert!(!store
        .claim_approval_for_execution(item.id, Utc::now())
        .await
        .expect("second claim"));
    let done = store
        .get_approval(item.id)
        .await
        .expect("get")
        .expect("row");
    assert_eq!(done.status, ApprovalStatus::Executed);
    assert!(done.decided_at.is_some());

    // Limit (documented): a whole earlier row version with its own valid tag can be put back by a
    // file writer who copied it while it was approved. `expires_at` is under the tag, so such a
    // replay dies with the approval's deadline.
    let replayed = approval(ApprovalStatus::Pending);
    store.create_approval(&replayed).await.expect("create");
    assert!(store
        .decide_approval(replayed.id, ApprovalStatus::Approved, Utc::now())
        .await
        .expect("approve"));
    let conn = raw(&path);
    let snapshot: (String, Option<String>, Vec<u8>) = conn
        .query_row(
            "SELECT status, decided_at, integrity_tag FROM pending_approvals WHERE id = ?1",
            params![replayed.id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("snapshot");
    assert!(store
        .claim_approval_for_execution(replayed.id, Utc::now())
        .await
        .expect("claim"));
    conn.execute(
        "UPDATE pending_approvals SET status = ?1, decided_at = ?2, integrity_tag = ?3 WHERE id = ?4",
        params![snapshot.0, snapshot.1, snapshot.2, replayed.id.to_string()],
    )
    .expect("restore");
    assert!(!store
        .claim_approval_for_execution(replayed.id, replayed.expires_at + Duration::seconds(1))
        .await
        .expect("after the deadline"));

    // A row written before tags existed (no tag) can be neither decided nor executed.
    let late = approval(ApprovalStatus::Pending);
    store.create_approval(&late).await.expect("create");
    raw(&path)
        .execute(
            "UPDATE pending_approvals SET integrity_tag = NULL WHERE id = ?1",
            params![late.id.to_string()],
        )
        .expect("strip");
    assert!(is_integrity(
        &store
            .decide_approval(late.id, ApprovalStatus::Denied, Utc::now())
            .await
    ));
}

fn device(seed: u8) -> PairedDevice {
    PairedDevice {
        id: Uuid::new_v4(),
        name: format!("Phone {seed}"),
        device_public_key: format!("pk-{seed}-{}", Uuid::new_v4()),
        platform: "unknown".to_owned(),
        role: DeviceRole::Companion,
        paired_at: Utc::now(),
        last_seen_at: None,
        revoked_at: None,
    }
}

#[tokio::test]
async fn device_metadata_changes_only_what_is_given_and_never_on_revoked_devices() {
    let dir = TempDir::new().expect("tempdir");
    let (store, _) = open(&dir);
    let phone = device(1);
    store.upsert_device(&phone).await.expect("upsert");
    assert_eq!(
        store
            .get_device(phone.id)
            .await
            .expect("get")
            .expect("row")
            .role,
        DeviceRole::Companion
    );

    let updated = store
        .update_device_metadata(
            phone.id,
            &DeviceMetadataUpdate {
                platform: Some(DevicePlatform::Android),
                role: Some(DeviceRole::VoiceSatellite),
                ..DeviceMetadataUpdate::default()
            },
        )
        .await
        .expect("update")
        .expect("device");
    assert_eq!(updated.name, "Phone 1");
    assert_eq!(updated.platform, "android");
    assert_eq!(updated.role, DeviceRole::VoiceSatellite);

    // Re-saving the device (as pairing does) does not reset its role.
    store.upsert_device(&phone).await.expect("upsert again");
    assert_eq!(
        store
            .get_device(phone.id)
            .await
            .expect("get")
            .expect("row")
            .role,
        DeviceRole::VoiceSatellite
    );

    store
        .revoke_device(phone.id, Utc::now())
        .await
        .expect("revoke");
    let rename = DeviceMetadataUpdate {
        name: Some("Stolen".to_owned()),
        ..DeviceMetadataUpdate::default()
    };
    assert!(store
        .update_device_metadata(phone.id, &rename)
        .await
        .expect("revoked")
        .is_none());
    assert!(store
        .update_device_metadata(Uuid::new_v4(), &rename)
        .await
        .expect("unknown")
        .is_none());
}

struct Seeded {
    old_thread: Uuid,
    old_message: Uuid,
}

/// One record of every kind at `at`.
async fn seed(store: &SqliteStore, at: DateTime<Utc>, word: &str) -> Seeded {
    store
        .insert_raw_capture(&RawCapture {
            id: Uuid::new_v4(),
            source: "companion:test".to_owned(),
            content: format!("{word} capture"),
            domain: DomainTag::Notes,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: None,
            captured_at: at,
            expires_at: Utc::now() + Duration::days(3),
            consolidated: false,
        })
        .await
        .expect("capture");
    store
        .upsert_memory(&MemoryEntry {
            id: Uuid::new_v4(),
            title: format!("{word} memory"),
            content: format!("{word} remembered"),
            domain: DomainTag::Notes,
            trust: TrustTaint::TrustedUser,
            source_refs: vec![],
            embedding: None,
            created_at: at,
            updated_at: at,
        })
        .await
        .expect("memory");
    store
        .insert_health_metric(&HealthMetric {
            id: Uuid::new_v4(),
            metric_type: "steps".to_owned(),
            value: 100.0,
            unit: "count".to_owned(),
            source: "test".to_owned(),
            recorded_at: at,
            domain: DomainTag::Health,
            trust: TrustTaint::UntrustedExternal,
        })
        .await
        .expect("metric");
    store
        .insert_transaction(&LedgerTransaction {
            id: Uuid::new_v4(),
            account: "acct".to_owned(),
            merchant: format!("{word} shop"),
            amount_cents: -100,
            currency: "USD".to_owned(),
            category: None,
            memo: None,
            transacted_at: at,
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
        })
        .await
        .expect("transaction");
    let thread = Uuid::new_v4();
    store
        .create_thread(&ChatThread {
            id: thread,
            title: format!("{word} thread"),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: at,
            updated_at: at,
            archived_at: None,
            space_id: None,
        })
        .await
        .expect("thread");
    let message = Uuid::new_v4();
    store
        .append_message(&ChatMessage {
            id: message,
            thread_id: thread,
            role: ChatRole::User,
            content: format!("{word} said"),
            domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            model_used: None,
            created_at: at,
            cards: Vec::new(),
            pinned_local: false,
        })
        .await
        .expect("message");
    Seeded {
        old_thread: thread,
        old_message: message,
    }
}

#[tokio::test]
async fn forget_since_removes_everything_recent_in_one_go_and_leaves_no_index_ghosts() {
    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    let now = Utc::now();
    let old = seed(&store, now - Duration::days(2), "archive").await;
    // These arrived long ago too.
    let conn = raw(&path);
    for table in [
        "raw_captures",
        "memories",
        "health_metrics",
        "ledger_transactions",
    ] {
        conn.execute(
            &format!("UPDATE {table} SET ingested_at = ?1"),
            params![(now - Duration::days(2)).to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)],
        )
        .expect("backdate");
    }
    seed(&store, now - Duration::minutes(5), "panic").await;
    // Dated yesterday but delivered just now (a phone back online): its capture, memory, metric
    // and transaction go too. Its chat thread and message are dated, not delivered, and stay.
    seed(&store, now - Duration::days(1), "late").await;
    // A message sent just now in an old thread goes; the old thread and its old message stay.
    let recent_in_old = Uuid::new_v4();
    store
        .append_message(&ChatMessage {
            id: recent_in_old,
            thread_id: old.old_thread,
            role: ChatRole::User,
            content: "panic in old thread".to_owned(),
            domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            model_used: None,
            created_at: now - Duration::minutes(1),
            cards: Vec::new(),
            pinned_local: false,
        })
        .await
        .expect("message");
    // An old health reading that was only just delivered goes as well (ingested now).
    store
        .insert_health_metric(&HealthMetric {
            id: Uuid::new_v4(),
            metric_type: "sleep_minutes".to_owned(),
            value: 420.0,
            unit: "min".to_owned(),
            source: "phone".to_owned(),
            recorded_at: now - Duration::days(1),
            domain: DomainTag::Health,
            trust: TrustTaint::UntrustedExternal,
        })
        .await
        .expect("late metric");
    let source =
        TrustedProposalSource::from_loopback_chat(TrustTaint::TrustedUser).expect("source");
    store
        .create_profile_proposal(
            &source,
            &ProposalDraft {
                kind: ProposalKind::Goal,
                domain: DomainTag::Finance,
                text: "save for a mortgage".to_owned(),
            },
            now - Duration::minutes(2),
        )
        .await
        .expect("proposal")
        .expect("created");

    let counts = store
        .forget_since(now - Duration::minutes(15))
        .await
        .expect("forget");
    assert_eq!(counts.raw_captures, 2);
    assert_eq!(counts.memories, 2);
    assert_eq!(counts.health_metrics, 3);
    assert_eq!(counts.ledger_transactions, 2);
    assert_eq!(counts.chat_threads, 1);
    assert_eq!(counts.chat_messages, 2);
    assert_eq!(counts.profile_proposals, 1);
    assert_eq!(counts.total(), 13);

    // What is left is exactly the old records.
    let memories = store
        .list_memories(&MemoryFilter::default())
        .await
        .expect("memories");
    assert_eq!(memories.len(), 1);
    assert!(memories[0].title.starts_with("archive"));
    let hits = store
        .search_memories_fts("panic", &MemoryFilter::default())
        .await
        .expect("search");
    assert!(hits.is_empty(), "no search hit survives the forget");
    let captures = store
        .list_raw_captures(&RawCaptureFilter::default())
        .await
        .expect("captures");
    assert_eq!(captures.len(), 1);
    let messages = store
        .list_messages(old.old_thread, None)
        .await
        .expect("messages");
    assert_eq!(
        messages.iter().map(|m| m.id).collect::<Vec<_>>(),
        [old.old_message]
    );
    assert!(store
        .list_profile_proposals(now, false)
        .await
        .expect("proposals")
        .is_empty());

    // The FTS5 index holds as many documents as the table, and is consistent.
    let docs: i64 = conn
        .query_row("SELECT count(*) FROM memories_fts_docsize", [], |r| {
            r.get(0)
        })
        .expect("docsize");
    assert_eq!(docs, 1);
    conn.execute(
        "INSERT INTO memories_fts(memories_fts, rank) VALUES ('integrity-check', 1)",
        [],
    )
    .expect("FTS5 integrity-check");

    // Nothing left to forget.
    let again = store
        .forget_since(now - Duration::minutes(15))
        .await
        .expect("again");
    assert_eq!(again.total(), 0);
}

fn passkey(label: &str, credential_id: &[u8]) -> StoredPasskey {
    StoredPasskey {
        id: Uuid::new_v4(),
        label: label.to_owned(),
        credential_id: credential_id.to_vec(),
        credential_json: Zeroizing::new(format!(r#"{{"cred":"{label}-public-key-material"}}"#)),
        created_at: Utc::now(),
        last_used_at: None,
    }
}

#[tokio::test]
async fn passkeys_are_encrypted_unique_bounded_and_deletable() {
    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    let first = passkey("Windows Hello", b"cred-1");
    store.create_passkey(&first).await.expect("create");
    assert!(
        store
            .create_passkey(&passkey("Copy", b"cred-1"))
            .await
            .is_err(),
        "a credential id is registered once"
    );

    let listed = store.list_passkeys().await.expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].label, "Windows Hello");
    assert_eq!(*listed[0].credential_json, *first.credential_json);

    // Nothing readable in the file.
    let conn = raw(&path);
    let (label, credential): (Vec<u8>, Vec<u8>) = conn
        .query_row("SELECT label_enc, credential_enc FROM passkeys", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .expect("row");
    assert!(!label.windows(7).any(|w| w == b"Windows"));
    assert!(!credential.windows(8).any(|w| w == b"material"));
    // A credential moved onto another row does not decrypt there.
    let second = passkey("YubiKey", b"cred-2");
    store.create_passkey(&second).await.expect("second");
    conn.execute(
        "UPDATE passkeys SET credential_enc = ?1 WHERE id = ?2",
        params![credential, second.id.to_string()],
    )
    .expect("move");
    assert!(store.list_passkeys().await.is_err());
    assert!(store.delete_passkey(second.id).await.expect("delete"));

    assert!(store
        .update_passkey_credential(first.id, r#"{"cred":"counter-2"}"#, Utc::now())
        .await
        .expect("update"));
    let listed = store.list_passkeys().await.expect("list");
    assert_eq!(&*listed[0].credential_json, r#"{"cred":"counter-2"}"#);
    assert!(listed[0].last_used_at.is_some());

    for n in 1..MAX_PASSKEYS {
        store
            .create_passkey(&passkey("k", format!("c{n}").as_bytes()))
            .await
            .expect("within the limit");
    }
    assert!(matches!(
        store.create_passkey(&passkey("k", b"over")).await,
        Err(StoreError::LimitReached(_))
    ));
    assert!(store.delete_passkey(first.id).await.expect("delete"));
    assert!(!store.delete_passkey(first.id).await.expect("gone"));
    assert!(!store
        .update_passkey_credential(first.id, "{}", Utc::now())
        .await
        .expect("deleted"));
}

/// Review S3: what was derived from the forgotten minutes goes with them — a task, a tool call
/// waiting for approval, a goal and its undo snapshot — while older ones stay.
#[tokio::test]
async fn forget_since_also_drops_tasks_approvals_and_goals_derived_since() {
    use core_store::{GoalFilter, TaskFilter, TaskStore};
    use core_types::{TaskItem, TaskStatus};

    let dir = TempDir::new().expect("tempdir");
    let (store, path) = open(&dir);
    let now = Utc::now();
    let task = |at: DateTime<Utc>, title: &str| TaskItem {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        notes: None,
        status: TaskStatus::Open,
        priority: 1,
        due_at: None,
        domain: DomainTag::Notes,
        trust: TrustTaint::UntrustedExternal,
        source_ref: None,
        created_at: at,
        updated_at: at,
    };
    let source =
        TrustedProposalSource::from_loopback_chat(TrustTaint::TrustedUser).expect("source");
    let old_at = now - Duration::days(2);
    let old_task = task(old_at, "renew passport");
    store.upsert_task(&old_task).await.expect("old task");
    let mut old_approval = approval(ApprovalStatus::Pending);
    old_approval.requested_at = old_at;
    old_approval.expires_at = now + Duration::days(1);
    store.create_approval(&old_approval).await.expect("old approval");
    store
        .create_user_goal(&source, DomainTag::Finance, "pay off the card", old_at)
        .await
        .expect("old goal")
        .expect("created");

    store
        .upsert_task(&task(now - Duration::minutes(3), "wire the money tonight"))
        .await
        .expect("new task");
    store
        .create_approval(&approval(ApprovalStatus::Pending))
        .await
        .expect("new approval");
    store
        .create_user_goal(&source, DomainTag::Finance, "move savings abroad", now - Duration::minutes(2))
        .await
        .expect("new goal")
        .expect("created");

    let counts = store
        .forget_since(now - Duration::minutes(15))
        .await
        .expect("forget");
    assert_eq!(counts.tasks, 1);
    assert_eq!(counts.pending_approvals, 1);
    assert_eq!(counts.user_goals, 1);
    assert_eq!(counts.profile_revisions, 1);
    assert_eq!(counts.total(), 4);

    let tasks = store.list_tasks(&TaskFilter::default()).await.expect("tasks");
    assert_eq!(tasks.iter().map(|t| t.id).collect::<Vec<_>>(), [old_task.id]);
    let approvals = store
        .list_approvals(&ApprovalFilter::default())
        .await
        .expect("approvals");
    assert_eq!(approvals.iter().map(|a| a.id).collect::<Vec<_>>(), [old_approval.id]);
    let goals = store
        .list_user_goals(&GoalFilter::default())
        .await
        .expect("goals");
    assert_eq!(goals.len(), 1);
    assert_eq!(goals[0].text, "pay off the card");
    let revisions: i64 = raw(&path)
        .query_row("SELECT count(*) FROM profile_revisions", [], |r| r.get(0))
        .expect("revisions");
    assert_eq!(revisions, 1);
}
