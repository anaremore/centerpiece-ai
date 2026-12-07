//! Issue #78 (Tier A, ADR-048): the memory lifecycle.
//!
//! Each test names the invariant it guards. They fail if recall stops being active-only in SQL,
//! if an untrusted memory can hide a trusted one (through the store, a stale witness, a later
//! trust join or raw SQL), if a supersession chain can loop, if deleting or forgetting a memory
//! leaves what it replaced hidden or its conflict rows behind, if `fact_key` holds plaintext, or
//! if task dedup folds a trusted task into an untrusted one.

use std::sync::Arc;

use chrono::{Duration, Utc};
use core_types::lifecycle::{
    ClassifiedMemory, ConflictKind, ConflictResolution, ConflictStatus, FactKey, SupersessionError,
    SupersessionWitness,
};
use core_types::{DomainTag, MemoryEntry, TaskItem, TaskStatus, TrustTaint};
use rusqlite::params;
use uuid::Uuid;

use super::SqliteStore;
use crate::crypto::StoreKey;
use crate::hardening::ForgetStore;
use crate::traits::{
    ConflictResolveOutcome, JudgedConflictOutcome, JudgedMemoryRef, MemoryFilter, MemoryStore, QueryEmbedding, TaskInsertOutcome,
    TaskStore,
};

const T: TrustTaint = TrustTaint::TrustedUser;
const U: TrustTaint = TrustTaint::UntrustedExternal;

fn store() -> Arc<SqliteStore> {
    Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([78; 32])).expect("store"))
}

fn memory(title: &str, content: &str, trust: TrustTaint) -> MemoryEntry {
    let now = Utc::now();
    MemoryEntry {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        content: content.to_owned(),
        domain: DomainTag::Notes,
        trust,
        source_refs: Vec::new(),
        embedding: None,
        created_at: now,
        updated_at: now,
    }
}

fn exact(entry: &MemoryEntry) -> FactKey {
    FactKey::exact(&entry.title, &entry.content).expect("key")
}

fn subject(entry: &MemoryEntry) -> FactKey {
    FactKey::subject(&entry.title).expect("key")
}

async fn active_ids(store: &SqliteStore) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = store
        .list_memories(&MemoryFilter::default())
        .await
        .expect("list")
        .into_iter()
        .map(|m| m.id)
        .collect();
    ids.sort();
    ids
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

/// Runs raw SQL on the writer, as something outside the store API would.
async fn raw(store: &SqliteStore, sql: &'static str, a: Uuid, b: Uuid) -> Result<usize, String> {
    store
        .with_writer(move |conn, _| Ok(conn.execute(sql, params![a.to_string(), b.to_string()])?))
        .await
        .map_err(|e| e.to_string())
}

async fn superseded_by(store: &SqliteStore, id: Uuid) -> Option<Uuid> {
    store
        .memory_lifecycles(&[id])
        .await
        .expect("lifecycle")
        .get(&id)
        .expect("exists")
        .superseded_by
}

#[tokio::test]
async fn recall_is_active_only_in_sql_on_every_read_path_unless_the_filter_opts_in() {
    let store = store();
    let old = memory("Wifi", "the wifi code is plum", T);
    let new = memory("Wifi", "the wifi code is plum!", T);
    let archived = memory("Garage", "the garage code is plum", T);
    let live = memory("Plum tree", "plum tree in the garden", T);
    for m in [&old, &new, &archived, &live] {
        store.upsert_memory(m).await.expect("upsert");
    }
    store.set_memory_embedding(old.id, "m", &[1.0, 0.0]).await.expect("embed");
    store.set_memory_embedding(archived.id, "m", &[1.0, 0.0]).await.expect("embed");
    store.set_memory_embedding(live.id, "m", &[0.9, 0.1]).await.expect("embed");

    let witness = SupersessionWitness::for_pair(
        &ClassifiedMemory::classify(new.id, T),
        &ClassifiedMemory::classify(old.id, T),
    )
    .expect("trusted over trusted");
    assert!(store.supersede_memory(witness, Utc::now()).await.expect("supersede"));
    assert!(store.archive_memory(archived.id, Utc::now()).await.expect("archive").is_some());

    let hidden = [old.id, archived.id];
    let all = MemoryFilter {
        include_superseded: true,
        include_archived: true,
        ..MemoryFilter::default()
    };
    let default = MemoryFilter::default();

    assert_eq!(active_ids(&store).await, sorted(vec![new.id, live.id]));
    let listed = store.list_memories(&all).await.expect("all");
    assert_eq!(listed.len(), 4);
    let only_superseded = MemoryFilter {
        include_superseded: true,
        ..MemoryFilter::default()
    };
    let listed: Vec<Uuid> = store.list_memories(&only_superseded).await.expect("x").iter().map(|m| m.id).collect();
    assert!(listed.contains(&old.id) && !listed.contains(&archived.id));

    for (name, hits) in [
        ("fts", store.search_memories_fts("plum", &default).await.expect("fts")),
        ("salient", store.search_memories_salient("plum code", &default).await.expect("salient")),
        (
            "hybrid",
            store
                .search_memories_hybrid("plum", Some(&QueryEmbedding::new("m", vec![1.0, 0.0])), &default)
                .await
                .expect("hybrid"),
        ),
    ] {
        let ids: Vec<Uuid> = hits.iter().map(|h| h.entry.id).collect();
        assert!(!ids.is_empty(), "{name}: something active is found");
        for id in hidden {
            assert!(!ids.contains(&id), "{name} leaked an inactive memory");
        }
    }
    // The semantic leg alone (no lexical match) is filtered in SQL too.
    let semantic = store
        .search_memories_hybrid("zzz", Some(&QueryEmbedding::new("m", vec![1.0, 0.0])), &default)
        .await
        .expect("semantic");
    assert_eq!(semantic.iter().map(|h| h.entry.id).collect::<Vec<_>>(), [live.id]);
    let semantic_all = store
        .search_memories_hybrid("zzz", Some(&QueryEmbedding::new("m", vec![1.0, 0.0])), &all)
        .await
        .expect("semantic");
    assert_eq!(semantic_all.len(), 3, "opt-in reaches the semantic leg");
    let fts_all = store.search_memories_fts("plum", &all).await.expect("fts all");
    assert_eq!(fts_all.len(), 4);
}

#[tokio::test]
async fn an_exact_duplicate_supersedes_the_older_copy_and_fact_key_holds_no_plaintext() {
    let store = store();
    let first = memory("Call Alex", "Remind me to call Alex.", T);
    let second = memory("call alex", "remind me to call alex", T);
    let r1 = store.remember_memory(&first, &exact(&first)).await.expect("first");
    assert_eq!(r1, Default::default());
    let r2 = store.remember_memory(&second, &exact(&second)).await.expect("second");
    assert_eq!(r2.superseded, [first.id]);
    assert_eq!(r2.duplicate_of, None);
    assert_eq!(active_ids(&store).await, [second.id]);
    assert_eq!(superseded_by(&store, first.id).await, Some(second.id));

    let keys: Vec<Option<String>> = store
        .with_reader(|conn, _| {
            let mut stmt = conn.prepare("SELECT fact_key FROM memories ORDER BY created_at")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        })
        .await
        .expect("keys");
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0], keys[1], "same normalized fact, same key");
    let key = keys[0].clone().expect("set");
    assert_eq!(key.len(), 64);
    assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(!key.to_lowercase().contains("alex"));

    // The key is bound to the vault key: another vault gets another index for the same fact.
    let other = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([79; 32])).expect("store"));
    other.remember_memory(&first, &exact(&first)).await.expect("other");
    let other_key: Option<String> = other
        .with_reader(|conn, _| Ok(conn.query_row("SELECT fact_key FROM memories", [], |r| r.get(0))?))
        .await
        .expect("key");
    assert_ne!(other_key, Some(key));

    // Editing the text drops the key: it no longer names this text.
    let mut edited = second.clone();
    edited.content = "call Alex about the boat".to_owned();
    store.upsert_memory(&edited).await.expect("edit");
    let after: Option<String> = store
        .with_reader(move |conn, _| {
            Ok(conn.query_row("SELECT fact_key FROM memories WHERE id = ?1", [second.id.to_string()], |r| r.get(0))?)
        })
        .await
        .expect("key");
    assert_eq!(after, None);
}

/// The headline Tier A rule through the dedup path: an untrusted exact copy of a trusted fact
/// never hides it; the trusted memory supersedes the untrusted one instead.
#[tokio::test]
async fn an_untrusted_duplicate_never_supersedes_a_trusted_memory() {
    let store = store();
    let trusted = memory("Wifi", "Code is plum", T);
    store.remember_memory(&trusted, &exact(&trusted)).await.expect("trusted");
    let injected = memory("WIFI", "code is plum.", U);
    let outcome = store.remember_memory(&injected, &exact(&injected)).await.expect("untrusted");
    assert_eq!(outcome.superseded, Vec::<Uuid>::new());
    assert_eq!(outcome.duplicate_of, Some(trusted.id));
    assert_eq!(active_ids(&store).await, [trusted.id]);
    assert_eq!(superseded_by(&store, trusted.id).await, None);
    assert_eq!(superseded_by(&store, injected.id).await, Some(trusted.id));

    // An untrusted memory can still replace an untrusted one.
    let store = self::store();
    let a = memory("Promo", "50% off", U);
    let b = memory("promo", "50 off", U);
    store.remember_memory(&a, &exact(&a)).await.expect("a");
    let outcome = store.remember_memory(&b, &exact(&b)).await.expect("b");
    assert_eq!(outcome.superseded, [a.id]);
}

/// Same subject, other content: a conflict candidate, both stay active — even when an untrusted
/// memory contradicts a trusted one. Nothing in the conflict row is text.
#[tokio::test]
async fn a_different_value_for_the_same_subject_opens_a_conflict_and_hides_nothing() {
    let store = store();
    let trusted = memory("Wifi password", "plum-42", T);
    store.remember_memory(&trusted, &subject(&trusted)).await.expect("trusted");
    let contradiction = memory("wifi password!", "attacker-value", U);
    let outcome = store
        .remember_memory(&contradiction, &subject(&contradiction))
        .await
        .expect("untrusted");
    assert!(outcome.superseded.is_empty() && outcome.duplicate_of.is_none());
    assert_eq!(outcome.conflicts.len(), 1);
    assert_eq!(active_ids(&store).await, sorted(vec![trusted.id, contradiction.id]));

    let open = store.list_memory_conflicts(Some(ConflictStatus::Open), 10).await.expect("list");
    assert_eq!(open.len(), 1);
    assert_eq!((open[0].old_memory_id, open[0].new_memory_id), (trusted.id, contradiction.id));
    let row: String = store
        .with_reader(|conn, _| {
            Ok(conn.query_row(
                "SELECT old_memory_id || new_memory_id || kind || status || coalesce(resolution, '') FROM memory_conflicts",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("row");
    assert!(!row.contains("plum") && !row.contains("attacker") && !row.to_lowercase().contains("wifi"));

    // Same subject and same content is a duplicate, not a conflict, and is not flagged again.
    let same = memory("Wifi password", "Plum 42", T);
    let outcome = store.remember_memory(&same, &subject(&same)).await.expect("same");
    assert_eq!(outcome.superseded, [trusted.id]);
    assert_eq!(outcome.conflicts.len(), 1, "it differs from the untrusted value");
}

/// Issue #79 (#78 review S1): a changed sign, currency or decimal separator is a different value,
/// so the same subject opens a conflict and both stay active — nothing is silently superseded.
#[tokio::test]
async fn amounts_that_differ_only_in_sign_currency_or_separator_conflict_instead_of_superseding() {
    for (old, new) in [("500", "-500"), ("$20", "€20"), ("1,000", "1.000")] {
        let store = store();
        let first = memory("Account balance", old, T);
        store.remember_memory(&first, &subject(&first)).await.expect("first");
        let second = memory("account balance", new, T);
        let outcome = store.remember_memory(&second, &subject(&second)).await.expect("second");
        assert!(outcome.superseded.is_empty(), "{old:?} -> {new:?} must not supersede");
        assert_eq!(outcome.conflicts.len(), 1, "{old:?} -> {new:?} opens a conflict");
        assert_eq!(active_ids(&store).await, sorted(vec![first.id, second.id]));
    }
}

/// "Keep old" on an untrusted-old / trusted-new pair would let the untrusted memory hide the
/// trusted one: refused, nothing changes. The allowed resolutions work and settle once.
#[tokio::test]
async fn conflict_resolution_obeys_the_trust_rule_and_settles_once() {
    let store = store();
    let old = memory("Alex phone", "555-0100", U);
    let new = memory("Alex phone", "555-0199", T);
    store.remember_memory(&old, &subject(&old)).await.expect("old");
    let id = store.remember_memory(&new, &subject(&new)).await.expect("new").conflicts[0];

    let refused = store
        .resolve_memory_conflict(id, ConflictResolution::KeepOld, Utc::now())
        .await
        .expect("resolve")
        .expect("exists");
    assert_eq!(refused, ConflictResolveOutcome::Refused(SupersessionError::UntrustedOverTrusted));
    assert_eq!(active_ids(&store).await, sorted(vec![old.id, new.id]));
    assert_eq!(store.get_memory_conflict(id).await.expect("get").expect("row").status, ConflictStatus::Open);

    let ConflictResolveOutcome::Resolved(done) = store
        .resolve_memory_conflict(id, ConflictResolution::KeepNew, Utc::now())
        .await
        .expect("resolve")
        .expect("exists")
    else {
        panic!("keep new is allowed");
    };
    assert_eq!(done.status, ConflictStatus::Resolved);
    assert_eq!(done.resolution, Some(ConflictResolution::KeepNew));
    assert!(done.resolved_at.is_some());
    assert_eq!(active_ids(&store).await, [new.id]);
    assert!(matches!(
        store.resolve_memory_conflict(id, ConflictResolution::KeepBoth, Utc::now()).await.expect("again"),
        Some(ConflictResolveOutcome::NotOpen(_))
    ));
    assert_eq!(
        store.resolve_memory_conflict(Uuid::new_v4(), ConflictResolution::KeepBoth, Utc::now()).await.expect("missing"),
        None
    );

    // Keep both dismisses; keep old (trusted old) supersedes the new one; an archived keeper is stale.
    let store = self::store();
    let a = memory("Car", "blue", T);
    let b = memory("car", "red", T);
    let c = memory("CAR", "green", T);
    store.remember_memory(&a, &subject(&a)).await.expect("a");
    let ab = store.remember_memory(&b, &subject(&b)).await.expect("b").conflicts[0];
    let conflicts_c = store.remember_memory(&c, &subject(&c)).await.expect("c").conflicts;
    assert_eq!(conflicts_c.len(), 2);
    let ConflictResolveOutcome::Resolved(dismissed) = store
        .resolve_memory_conflict(ab, ConflictResolution::KeepBoth, Utc::now())
        .await
        .expect("both")
        .expect("exists")
    else {
        panic!("keep both");
    };
    assert_eq!(dismissed.status, ConflictStatus::Dismissed);
    assert_eq!(active_ids(&store).await.len(), 3);

    let ac = store.list_memory_conflicts(Some(ConflictStatus::Open), 10).await.expect("open");
    let ac = ac.iter().find(|x| x.old_memory_id == a.id).expect("a vs c").id;
    store.archive_memory(a.id, Utc::now()).await.expect("archive");
    assert_eq!(
        store.resolve_memory_conflict(ac, ConflictResolution::KeepOld, Utc::now()).await.expect("stale"),
        Some(ConflictResolveOutcome::Stale)
    );
    store.restore_memory(a.id).await.expect("restore");
    assert!(matches!(
        store.resolve_memory_conflict(ac, ConflictResolution::KeepOld, Utc::now()).await.expect("old"),
        Some(ConflictResolveOutcome::Resolved(_))
    ));
    assert_eq!(superseded_by(&store, c.id).await, Some(a.id));
}

/// The SQLite triggers refuse what the witness forbids, even from raw SQL outside the store API.
#[tokio::test]
async fn the_database_refuses_untrusted_over_trusted_self_supersession_and_cycles() {
    let store = store();
    let trusted = memory("a", "a", T);
    let untrusted = memory("b", "b", U);
    let other = memory("c", "c", T);
    for m in [&trusted, &untrusted, &other] {
        store.upsert_memory(m).await.expect("upsert");
    }
    let set = "UPDATE memories SET superseded_by = ?2 WHERE id = ?1";
    let err = raw(&store, set, trusted.id, untrusted.id).await.expect_err("untrusted over trusted");
    assert!(err.contains("memory supersession refused"), "{err}");
    raw(&store, set, trusted.id, trusted.id).await.expect_err("itself");
    raw(&store, set, trusted.id, Uuid::new_v4()).await.expect_err("dangling successor");
    assert_eq!(active_ids(&store).await.len(), 3);

    // a -> c is fine; then c -> a would close a loop (a is not a sink any more): refused.
    raw(&store, set, trusted.id, other.id).await.expect("trusted over trusted");
    raw(&store, set, other.id, trusted.id).await.expect_err("cycle");
    // Inserting a pre-superseded row is checked too.
    let err = store
        .with_writer(move |conn, _| {
            Ok(conn.execute(
                "INSERT INTO memories (id, title_enc, fts_title, fts_body, content_enc, domain, trust, source_refs_json, created_at, updated_at, superseded_by)
                 VALUES ('x', x'00', '', '', x'00', 'notes', 'trusted_user', '[]', '1', '1', ?1)",
                [untrusted.id.to_string()],
            )?)
        })
        .await
        .expect_err("insert");
    assert!(err.to_string().contains("memory supersession refused"));
}

/// A witness checked when it was built is checked again when it is used: if the successor was
/// joined down to untrusted meanwhile, nothing is written.
#[tokio::test]
async fn a_stale_witness_writes_nothing_and_a_later_trust_join_brings_the_trusted_memory_back() {
    let store = store();
    let older = memory("note", "keep me", T);
    let newer = memory("note2", "newer", T);
    store.upsert_memory(&older).await.expect("older");
    store.upsert_memory(&newer).await.expect("newer");
    let witness = SupersessionWitness::for_pair(
        &ClassifiedMemory::classify(newer.id, T),
        &ClassifiedMemory::classify(older.id, T),
    )
    .expect("witness");
    let mut tainted = newer.clone();
    tainted.trust = U;
    store.upsert_memory(&tainted).await.expect("taint");
    assert!(!store.supersede_memory(witness, Utc::now()).await.expect("stale"));
    assert_eq!(active_ids(&store).await.len(), 2);

    // Now supersede while trusted, then taint the successor: the trusted predecessor returns.
    let store = self::store();
    store.upsert_memory(&older).await.expect("older");
    store.upsert_memory(&newer).await.expect("newer");
    let witness = SupersessionWitness::for_pair(
        &ClassifiedMemory::classify(newer.id, T),
        &ClassifiedMemory::classify(older.id, T),
    )
    .expect("witness");
    assert!(store.supersede_memory(witness, Utc::now()).await.expect("supersede"));
    assert_eq!(active_ids(&store).await, [newer.id]);
    store.upsert_memory(&tainted).await.expect("taint");
    assert_eq!(active_ids(&store).await, sorted(vec![older.id, newer.id]));
    let life = store.memory_lifecycles(&[older.id]).await.expect("life")[&older.id];
    assert_eq!((life.superseded_by, life.superseded_at), (None, None));
}

#[tokio::test]
async fn deleting_a_memory_restores_what_it_superseded_and_drops_its_conflicts() {
    let store = store();
    let first = memory("Alex", "call Alex", T);
    let second = memory("alex", "call alex", T);
    let third = memory("ALEX", "Alex moved to Oslo", T);
    store.remember_memory(&first, &subject(&first)).await.expect("1");
    store.remember_memory(&second, &subject(&second)).await.expect("2");
    let conflicts = store.remember_memory(&third, &subject(&third)).await.expect("3").conflicts;
    assert_eq!(conflicts.len(), 1, "only the active one is compared");
    assert_eq!(active_ids(&store).await, sorted(vec![second.id, third.id]));

    assert!(store.delete_memory(second.id).await.expect("delete"));
    assert_eq!(active_ids(&store).await, sorted(vec![first.id, third.id]), "first is back");
    let life = store.memory_lifecycles(&[first.id]).await.expect("life")[&first.id];
    assert!(life.is_active() && life.superseded_at.is_none());
    assert!(store.list_memory_conflicts(None, 10).await.expect("list").is_empty());
}

#[tokio::test]
async fn forgetting_recent_memories_restores_older_ones_and_removes_recent_conflicts() {
    let store = store();
    let mut older = memory("Wifi", "plum", T);
    older.created_at = Utc::now() - Duration::days(3);
    store.remember_memory(&older, &subject(&older)).await.expect("older");
    let dup = memory("wifi", "PLUM", T);
    let contra = memory("wifi", "pear", T);
    store.remember_memory(&dup, &subject(&dup)).await.expect("dup");
    // `older` is superseded now; the contradiction is compared with the active duplicate.
    store.remember_memory(&contra, &subject(&contra)).await.expect("contra");
    assert_eq!(store.list_memory_conflicts(None, 10).await.expect("list").len(), 1);
    // Backdate older's ingestion so that only the recent rows are in the window.
    store
        .with_writer(move |conn, _| {
            Ok(conn.execute(
                "UPDATE memories SET ingested_at = ?1 WHERE id = ?2",
                params![super::fmt_ts(Utc::now() - Duration::days(3)), older.id.to_string()],
            )?)
        })
        .await
        .expect("backdate");

    let counts = store.forget_since(Utc::now() - Duration::minutes(15)).await.expect("forget");
    assert_eq!(counts.memories, 2);
    assert_eq!(counts.memory_conflicts, 1);
    assert_eq!(active_ids(&store).await, [older.id], "the forgotten duplicate's predecessor is back");
    assert!(store.list_memory_conflicts(None, 10).await.expect("list").is_empty());
}

#[tokio::test]
async fn archive_and_restore_round_trip_and_restore_also_unsupersedes() {
    let store = store();
    let a = memory("a", "x", T);
    let b = memory("a", "x", T);
    store.remember_memory(&a, &exact(&a)).await.expect("a");
    store.remember_memory(&b, &exact(&b)).await.expect("b");
    let first = store.archive_memory(b.id, Utc::now()).await.expect("archive").expect("exists");
    let again = store
        .archive_memory(b.id, Utc::now() + Duration::hours(1))
        .await
        .expect("archive")
        .expect("exists");
    assert_eq!(first.archived_at, again.archived_at, "the first archive time stays");
    assert!(active_ids(&store).await.is_empty());
    let restored = store.restore_memory(a.id).await.expect("restore").expect("exists");
    assert!(restored.is_active());
    assert_eq!(active_ids(&store).await, [a.id]);
    assert!(store.restore_memory(b.id).await.expect("restore").expect("exists").is_active());
    assert_eq!(active_ids(&store).await, sorted(vec![a.id, b.id]));
    assert_eq!(store.archive_memory(Uuid::new_v4(), Utc::now()).await.expect("missing"), None);
    assert_eq!(store.restore_memory(Uuid::new_v4()).await.expect("missing"), None);

    // A memory written again while archived keeps its archive and is not deduplicated.
    store.archive_memory(a.id, Utc::now()).await.expect("archive");
    let outcome = store.remember_memory(&a, &exact(&a)).await.expect("again");
    assert_eq!(outcome, Default::default());
    assert_eq!(active_ids(&store).await, [b.id]);
}

fn task(title: &str, trust: TrustTaint, due: Option<chrono::DateTime<Utc>>) -> TaskItem {
    let now = Utc::now();
    TaskItem {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        notes: None,
        status: TaskStatus::Open,
        priority: 1,
        due_at: due,
        domain: DomainTag::Audio,
        trust,
        source_ref: None,
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn tasks_are_deduplicated_by_normalized_title_and_due_time_without_folding_trust_down() {
    let store = store();
    let first = task("call Alex", T, None);
    assert_eq!(store.insert_task_deduplicated(&first).await.expect("1"), TaskInsertOutcome::Stored);
    let again = task("Call Alex!", T, None);
    assert_eq!(
        store.insert_task_deduplicated(&again).await.expect("2"),
        TaskInsertOutcome::Duplicate(first.id)
    );
    // The same id written again is an update.
    assert_eq!(store.insert_task_deduplicated(&first).await.expect("same id"), TaskInsertOutcome::Stored);
    // Another due time or another domain is another task.
    let due = Utc::now() + Duration::days(1);
    assert_eq!(store.insert_task_deduplicated(&task("call alex", T, Some(due))).await.expect("due"), TaskInsertOutcome::Stored);
    assert_eq!(
        store.insert_task_deduplicated(&task("CALL ALEX", T, Some(due))).await.expect("due dup"),
        TaskInsertOutcome::Duplicate(store.list_tasks(&Default::default()).await.expect("l").iter().find(|t| t.due_at == Some(due)).expect("due task").id)
    );
    let mut notes = task("call alex", T, None);
    notes.domain = DomainTag::Notes;
    assert_eq!(store.insert_task_deduplicated(&notes).await.expect("domain"), TaskInsertOutcome::Stored);

    // Untrusted after trusted: folded. Trusted after untrusted: kept (never folded down).
    let store = self::store();
    let trusted = task("pay rent", T, None);
    store.insert_task_deduplicated(&trusted).await.expect("t");
    assert_eq!(
        store.insert_task_deduplicated(&task("Pay rent", U, None)).await.expect("u"),
        TaskInsertOutcome::Duplicate(trusted.id)
    );
    let untrusted = task("wire money", U, None);
    store.insert_task_deduplicated(&untrusted).await.expect("u");
    assert_eq!(
        store.insert_task_deduplicated(&task("Wire money", T, None)).await.expect("t"),
        TaskInsertOutcome::Stored
    );

    // A finished task does not swallow a new one.
    let mut done = trusted.clone();
    done.status = TaskStatus::Done;
    store.upsert_task(&done).await.expect("done");
    assert_eq!(store.insert_task_deduplicated(&task("pay rent", T, None)).await.expect("new"), TaskInsertOutcome::Stored);
}

fn seen(entry: &MemoryEntry) -> JudgedMemoryRef {
    JudgedMemoryRef { id: entry.id, updated_at: entry.updated_at }
}

/// Issue #80 (ADR-050): the judge's verdict becomes one `open` conflict, older memory first
/// whatever order it is given in, and never touches either memory's lifecycle (a trusted memory
/// stays active next to an untrusted one). The same pair is never recorded twice, in either
/// order or after the user dismissed it. Fails if `open_judged_conflict` supersedes, if it
/// ignores the existing row, or if it orders the pair by argument instead of age.
#[tokio::test]
async fn a_judged_conflict_is_recorded_once_and_never_supersedes() {
    let store = store();
    let mut older = memory("Allergies", "I am allergic to penicillin", T);
    older.created_at -= Duration::hours(1);
    let newer = memory("Medication", "Penicillin is fine for me", U);
    store.upsert_memory(&older).await.expect("older");
    store.upsert_memory(&newer).await.expect("newer");
    let (older, newer) = (
        store.get_memory(older.id).await.expect("get").expect("older"),
        store.get_memory(newer.id).await.expect("get").expect("newer"),
    );

    let at = Utc::now();
    let JudgedConflictOutcome::Opened(conflict) = store
        .open_judged_conflict(seen(&newer), seen(&older), ConflictKind::JudgedContradicts, at)
        .await
        .expect("open")
    else {
        panic!("not opened");
    };
    assert_eq!(conflict.old_memory_id, older.id);
    assert_eq!(conflict.new_memory_id, newer.id);
    assert_eq!(conflict.kind, ConflictKind::JudgedContradicts);
    assert_eq!(conflict.status, ConflictStatus::Open);
    assert_eq!(active_ids(&store).await, sorted(vec![older.id, newer.id]));
    assert!(store.has_memory_conflict(newer.id, older.id).await.expect("exists"));

    for (a, b) in [(&older, &newer), (&newer, &older)] {
        assert_eq!(
            store
                .open_judged_conflict(seen(a), seen(b), ConflictKind::JudgedSame, at)
                .await
                .expect("again"),
            JudgedConflictOutcome::AlreadyRecorded
        );
    }
    // Dismissed ("keep both") is final: the judge never raises the pair again.
    store
        .resolve_memory_conflict(conflict.id, ConflictResolution::KeepBoth, at)
        .await
        .expect("dismiss");
    assert_eq!(
        store
            .open_judged_conflict(seen(&older), seen(&newer), ConflictKind::JudgedSame, at)
            .await
            .expect("after dismiss"),
        JudgedConflictOutcome::AlreadyRecorded
    );
    assert_eq!(active_ids(&store).await, sorted(vec![older.id, newer.id]));
}

/// Issue #80: a verdict on text that changed, a memory archived, superseded or deleted since it
/// was read, or a pair across domains is never recorded; the judge cannot open a
/// `same_subject` conflict. Fails without the `updated_at`, active or domain re-check.
#[tokio::test]
async fn a_stale_or_cross_domain_judged_pair_is_refused() {
    let store = store();
    let a = memory("Gym", "Gym on Mondays", T);
    let b = memory("Gym days", "Gym on Tuesdays", T);
    let mut other_domain = memory("Gym bill", "Gym costs 40 a month", T);
    other_domain.domain = DomainTag::Finance;
    for m in [&a, &b, &other_domain] {
        store.upsert_memory(m).await.expect("write");
    }
    let read = |id| {
        let store = Arc::clone(&store);
        async move { store.get_memory(id).await.expect("get").expect("exists") }
    };
    let (a, b, other_domain) = (read(a.id).await, read(b.id).await, read(other_domain.id).await);
    let at = Utc::now();
    let kind = ConflictKind::JudgedContradicts;

    assert_eq!(
        store.open_judged_conflict(seen(&a), seen(&other_domain), kind, at).await.expect("cross"),
        JudgedConflictOutcome::Stale
    );
    assert_eq!(
        store.open_judged_conflict(seen(&a), seen(&a), kind, at).await.expect("self"),
        JudgedConflictOutcome::Stale
    );
    assert!(store
        .open_judged_conflict(seen(&a), seen(&b), ConflictKind::SameSubject, at)
        .await
        .is_err());

    // Edited after it was read.
    let mut edited = b.clone();
    edited.content = "Gym on Mondays and Tuesdays".to_owned();
    edited.updated_at = b.updated_at + Duration::seconds(5);
    store.upsert_memory(&edited).await.expect("edit");
    assert_eq!(
        store.open_judged_conflict(seen(&a), seen(&b), kind, at).await.expect("edited"),
        JudgedConflictOutcome::Stale
    );
    let b = read(b.id).await;

    // Archived after it was read.
    store.archive_memory(a.id, at).await.expect("archive");
    assert_eq!(
        store.open_judged_conflict(seen(&a), seen(&b), kind, at).await.expect("archived"),
        JudgedConflictOutcome::Stale
    );
    store.restore_memory(a.id).await.expect("restore");

    // Deleted after it was read.
    assert!(store.delete_memory(b.id).await.expect("delete"));
    assert_eq!(
        store.open_judged_conflict(seen(&a), seen(&b), kind, at).await.expect("deleted"),
        JudgedConflictOutcome::Stale
    );
    assert!(store.list_memory_conflicts(None, 10).await.expect("list").is_empty());
}
