//! Issue #100 (Tier A, `ADR-061`): AEAD-sealed embeddings for vault captures and tasks, and the
//! hybrid (lexical + semantic, RRF) search over them.
//!
//! Every test names what it fails without: plaintext vectors on disk, a lost row binding, a trust
//! or domain filter applied after the top-K, a stale vector served after an edit, an embedding
//! that survives erasure, or a semantic leg that runs without a query vector.

use chrono::{Duration, Utc};
use core_types::{DomainTag, MemoryEntry, RawCapture, TaskItem, TaskStatus, TrustTaint};
use rusqlite::params;
use tempfile::TempDir;
use uuid::Uuid;

use super::{open_embedding, seal_embedding, EmbeddedTable, SqliteStore};
use crate::crypto::StoreKey;
use crate::hardening::ForgetStore;
use crate::traits::{
    CaptureSearchFilter, MemoryStore, QueryEmbedding, RawCaptureStore, TaskSearchFilter,
    TaskStore, VaultRecallStore,
};

const MODEL: &str = "nomic-embed-text:latest";
const OTHER_MODEL: &str = "all-minilm:latest";
const FLIGHT: &str = "Subject: Delta flight to Denver confirmed for Friday\nFrom: Delta <no-reply@delta.example>";

fn capture(content: &str, domain: DomainTag, trust: TrustTaint) -> RawCapture {
    let now = Utc::now();
    RawCapture {
        id: Uuid::new_v4(),
        source: "imap:personal".to_owned(),
        content: content.to_owned(),
        domain,
        trust,
        metadata_json: None,
        captured_at: now - Duration::days(5),
        expires_at: now + Duration::days(30),
        consolidated: false,
    }
}

fn task(title: &str, domain: DomainTag, trust: TrustTaint) -> TaskItem {
    let now = Utc::now();
    TaskItem {
        id: Uuid::new_v4(),
        title: title.to_owned(),
        notes: None,
        status: TaskStatus::Open,
        priority: 1,
        due_at: None,
        domain,
        trust,
        source_ref: None,
        created_at: now,
        updated_at: now,
    }
}

fn tokens(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| (*w).to_owned()).collect()
}

fn query(vector: Vec<f32>) -> QueryEmbedding {
    QueryEmbedding::new(MODEL, vector).with_min_similarity(0.55)
}

async fn sql_exec(store: &SqliteStore, sql: &'static str, id: Uuid) {
    store
        .with_writer(move |conn, _| {
            conn.execute(sql, params![id.to_string()])?;
            Ok(())
        })
        .await
        .expect("raw sql");
}

async fn count(store: &SqliteStore, sql: &'static str) -> i64 {
    store
        .with_reader(move |conn, _| Ok(conn.query_row(sql, [], |r| r.get(0))?))
        .await
        .expect("count")
}

async fn blob(store: &SqliteStore, table: &'static str, id: Uuid) -> Option<Vec<u8>> {
    let sql = format!("SELECT embedding_enc FROM {table} WHERE id = ?1");
    store
        .with_reader(move |conn, _| {
            Ok(conn.query_row(&sql, params![id.to_string()], |r| r.get::<_, Option<Vec<u8>>>(0))?)
        })
        .await
        .expect("blob")
}

/// Ids the semantic leg ranked (vector-only: no tokens), best first.
async fn capture_ids(store: &SqliteStore, q: &QueryEmbedding, filter: &CaptureSearchFilter) -> Vec<Uuid> {
    store
        .search_captures_hybrid(&[], Some(q), filter)
        .await
        .expect("search")
        .into_iter()
        .filter(|hit| hit.vector_rank.is_some())
        .map(|hit| hit.capture.id)
        .collect()
}

async fn task_ids(store: &SqliteStore, q: &QueryEmbedding, filter: &TaskSearchFilter) -> Vec<Uuid> {
    store
        .search_tasks_hybrid(&[], Some(q), filter)
        .await
        .expect("search")
        .into_iter()
        .filter(|hit| hit.vector_rank.is_some())
        .map(|hit| hit.task.id)
        .collect()
}

fn disk_bytes(dir: &TempDir) -> Vec<u8> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(dir.path()).expect("dir") {
        let path = entry.expect("entry").path();
        if path.is_file() {
            all.extend(std::fs::read(&path).expect("read"));
        }
    }
    all
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Sealed, never plaintext, on disk; the AADs are exactly the documented row-bound strings.
/// Fails if a vector is written in the clear or under another AAD.
#[tokio::test]
async fn capture_and_task_embeddings_are_sealed_under_row_bound_aads() {
    let dir = TempDir::new().expect("tempdir");
    let key = StoreKey::generate();
    let store = SqliteStore::open(dir.path().join("vault.db"), key.clone()).expect("open");
    let marker = vec![1234.5_f32, -8765.25, 13.125, 271.75, 42.375, -0.007_812_5];
    let c = capture(FLIGHT, DomainTag::Email, TrustTaint::UntrustedExternal);
    let t = task("Pack ski boots", DomainTag::Tasks, TrustTaint::TrustedUser);
    store.insert_raw_capture(&c).await.expect("capture");
    store.upsert_task(&t).await.expect("task");
    assert!(store.set_capture_embedding(c.id, MODEL, &marker).await.expect("seal c"));
    assert!(store
        .set_task_embedding_if_unchanged(t.id, MODEL, &marker, t.updated_at)
        .await
        .expect("seal t"));

    let cipher = crate::crypto::VaultCipher::new(key);
    let cap_blob = blob(&store, "raw_captures", c.id).await.expect("capture blob");
    let task_blob = blob(&store, "tasks", t.id).await.expect("task blob");
    let cap_aad = format!("captures:embedding:{}:email:untrusted_external:{MODEL}", c.id);
    let task_aad = format!("tasks:embedding:{}:tasks:trusted_user:{MODEL}", t.id);
    assert_eq!(EmbeddedTable::Captures.aad(&c.id.to_string(), "email", "untrusted_external", MODEL), cap_aad);
    assert_eq!(EmbeddedTable::Tasks.aad(&t.id.to_string(), "tasks", "trusted_user", MODEL), task_aad);
    assert_eq!(open_embedding(&cipher, &cap_aad, &cap_blob).as_deref().map(Vec::as_slice), Some(&marker[..]));
    assert_eq!(open_embedding(&cipher, &task_aad, &task_blob).as_deref().map(Vec::as_slice), Some(&marker[..]));
    // A blob never opens under the other table's AAD for the same row labels.
    assert!(open_embedding(&cipher, &EmbeddedTable::Memories.aad(&c.id.to_string(), "email", "untrusted_external", MODEL), &cap_blob).is_none());

    store.checkpoint_wal().await.expect("checkpoint");
    let bytes = disk_bytes(&dir);
    let plain: Vec<u8> = marker.iter().flat_map(|v| v.to_le_bytes()).collect();
    for window in plain.chunks(8) {
        assert!(!contains(&bytes, window), "plaintext embedding bytes found on disk");
    }
}

/// Swapping sealed embeddings between rows, or relabelling a row's domain, trust or model in
/// SQLite, makes the vector unreadable, so the row is skipped. Fails without the row-bound AAD.
#[tokio::test]
async fn tampered_capture_and_task_embeddings_fail_to_open() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let a = capture("alpha", DomainTag::Email, TrustTaint::TrustedUser);
    let b = capture("beta", DomainTag::Email, TrustTaint::TrustedUser);
    for c in [&a, &b] {
        store.insert_raw_capture(c).await.expect("capture");
    }
    store.set_capture_embedding(a.id, MODEL, &[1.0, 0.0, 0.0]).await.expect("a");
    store.set_capture_embedding(b.id, MODEL, &[0.0, 1.0, 0.0]).await.expect("b");
    let all = CaptureSearchFilter::default();
    assert_eq!(capture_ids(&store, &query(vec![1.0, 0.1, 0.0]), &all).await, [a.id]);

    // 1. Swap the two blobs: neither row opens any more.
    store
        .with_writer(move |conn, _| {
            let ea: Vec<u8> = conn.query_row("SELECT embedding_enc FROM raw_captures WHERE id = ?1", params![a.id.to_string()], |r| r.get(0))?;
            let eb: Vec<u8> = conn.query_row("SELECT embedding_enc FROM raw_captures WHERE id = ?1", params![b.id.to_string()], |r| r.get(0))?;
            conn.execute("UPDATE raw_captures SET embedding_enc = ?1 WHERE id = ?2", params![eb, a.id.to_string()])?;
            conn.execute("UPDATE raw_captures SET embedding_enc = ?1 WHERE id = ?2", params![ea, b.id.to_string()])?;
            Ok(())
        })
        .await
        .expect("swap");
    assert!(capture_ids(&store, &query(vec![1.0, 0.0, 0.0]), &all).await.is_empty());
    assert!(capture_ids(&store, &query(vec![0.0, 1.0, 0.0]), &all).await.is_empty());

    // 2. Domain, trust, model relabelled: each makes the row unreadable.
    store.set_capture_embedding(a.id, MODEL, &[1.0, 0.0, 0.0]).await.expect("reseal");
    let probe = query(vec![1.0, 0.0, 0.0]);
    sql_exec(&store, "UPDATE raw_captures SET domain = 'calendar' WHERE id = ?1", a.id).await;
    assert!(capture_ids(&store, &probe, &all).await.is_empty());
    sql_exec(&store, "UPDATE raw_captures SET domain = 'email', trust = 'untrusted_external' WHERE id = ?1", a.id).await;
    assert!(capture_ids(&store, &probe, &all).await.is_empty());
    sql_exec(&store, "UPDATE raw_captures SET trust = 'trusted_user', embedding_model = 'all-minilm:latest' WHERE id = ?1", a.id).await;
    let other = QueryEmbedding::new(OTHER_MODEL, vec![1.0, 0.0, 0.0]);
    assert!(capture_ids(&store, &other, &all).await.is_empty());
    // Labels restored: it opens again, so only the labels were wrong.
    sql_exec(&store, "UPDATE raw_captures SET embedding_model = 'nomic-embed-text:latest' WHERE id = ?1", a.id).await;
    assert_eq!(capture_ids(&store, &probe, &all).await, [a.id]);

    // Tasks: the same binding.
    let t1 = task("one", DomainTag::Tasks, TrustTaint::TrustedUser);
    let t2 = task("two", DomainTag::Tasks, TrustTaint::TrustedUser);
    for t in [&t1, &t2] {
        store.upsert_task(t).await.expect("task");
        store.set_task_embedding_if_unchanged(t.id, MODEL, &[1.0, 0.0, 0.0], t.updated_at).await.expect("seal");
    }
    let tasks = TaskSearchFilter::default();
    assert_eq!(task_ids(&store, &probe, &tasks).await.len(), 2);
    store
        .with_writer(move |conn, _| {
            conn.execute(
                "UPDATE tasks SET embedding_enc = (SELECT embedding_enc FROM tasks WHERE id = ?1) WHERE id = ?2",
                params![t1.id.to_string(), t2.id.to_string()],
            )?;
            Ok(())
        })
        .await
        .expect("copy");
    assert_eq!(task_ids(&store, &probe, &tasks).await, [t1.id]);
    sql_exec(&store, "UPDATE tasks SET trust = 'untrusted_external' WHERE id = ?1", t1.id).await;
    assert!(task_ids(&store, &probe, &tasks).await.is_empty());
    sql_exec(&store, "UPDATE tasks SET trust = 'trusted_user', domain = 'email' WHERE id = ?1", t1.id).await;
    assert!(task_ids(&store, &probe, &tasks).await.is_empty());

    // A memory's sealed blob moved onto a capture row does not open either.
    let cipher = crate::crypto::VaultCipher::new(StoreKey::generate());
    let id = a.id.to_string();
    let sealed = seal_embedding(&cipher, &EmbeddedTable::Memories.aad(&id, "email", "trusted_user", MODEL), &[1.0, 0.0]).expect("seal");
    assert!(open_embedding(&cipher, &EmbeddedTable::Captures.aad(&id, "email", "trusted_user", MODEL), &sealed).is_none());
}

/// "when is my Colorado trip?" shares no word with the flight email, yet the semantic leg recalls
/// it; without a query vector the search is the lexical leg alone and finds nothing. Fails if the
/// semantic leg is dropped, or runs without a vector.
#[tokio::test]
async fn paraphrased_capture_is_recalled_by_meaning_only_with_a_query_vector() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let flight = capture(FLIGHT, DomainTag::Email, TrustTaint::UntrustedExternal);
    let unrelated = capture("Subject: Your weekly newsletter about gardening", DomainTag::Email, TrustTaint::UntrustedExternal);
    for c in [&flight, &unrelated] {
        store.insert_raw_capture(c).await.expect("capture");
    }
    store.set_capture_embedding(flight.id, MODEL, &[0.9, 0.1, 0.0]).await.expect("flight");
    store.set_capture_embedding(unrelated.id, MODEL, &[0.0, 0.1, 1.0]).await.expect("garden");

    let words = tokens(&["colorado", "trip"]);
    let filter = CaptureSearchFilter {
        domains: vec![DomainTag::Email, DomainTag::Calendar],
        trust: Some(TrustTaint::UntrustedExternal),
        min_overlap: 1,
        limit: Some(2),
        ..CaptureSearchFilter::default()
    };
    let q = query(vec![0.95, 0.05, 0.0]);
    let hits = store.search_captures_hybrid(&words, Some(&q), &filter).await.expect("hybrid");
    assert_eq!(hits.iter().map(|h| h.capture.id).collect::<Vec<_>>(), [flight.id], "the floor keeps the newsletter out");
    assert_eq!(hits[0].vector_rank, Some(1));
    assert_eq!(hits[0].lexical_rank, None);
    // The stored domain and trust come back unchanged.
    assert_eq!((hits[0].capture.domain, hits[0].capture.trust), (DomainTag::Email, TrustTaint::UntrustedExternal));

    let lexical = store.search_captures_hybrid(&words, None, &filter).await.expect("lexical");
    assert!(lexical.is_empty(), "no shared word: lexical-only finds nothing");

    // A lexical match ranks by RRF with the semantic one.
    let denver = store
        .search_captures_hybrid(&tokens(&["denver"]), Some(&q), &filter)
        .await
        .expect("both");
    assert_eq!(denver[0].capture.id, flight.id);
    assert_eq!((denver[0].lexical_rank, denver[0].vector_rank), (Some(1), Some(1)));
    // Without the vector it is exactly the lexical leg.
    let denver_lexical = store.search_captures_hybrid(&tokens(&["denver"]), None, &filter).await.expect("lex");
    assert_eq!(denver_lexical.len(), 1);
    assert_eq!((denver_lexical[0].lexical_rank, denver_lexical[0].vector_rank), (Some(1), None));
}

/// Review SF3 (Issue #99), extended to captures and tasks: the trust filter is applied in SQL
/// before the top-K, so sixty `UntrustedExternal` rows with a perfect cosine can never crowd out
/// the one `TrustedUser` row. Fails if the trust filter moves after the top-K.
#[tokio::test]
async fn trust_filter_applies_before_the_top_k() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let own = capture("my own note about the trip", DomainTag::Notes, TrustTaint::TrustedUser);
    store.insert_raw_capture(&own).await.expect("own");
    store.set_capture_embedding(own.id, MODEL, &[0.8, 0.6, 0.0]).await.expect("own seal");
    let own_task = task("Renew passport", DomainTag::Tasks, TrustTaint::TrustedUser);
    store.upsert_task(&own_task).await.expect("own task");
    store.set_task_embedding_if_unchanged(own_task.id, MODEL, &[0.8, 0.6, 0.0], own_task.updated_at).await.expect("seal");
    for n in 0..60 {
        let spam = capture(&format!("newsletter {n}"), DomainTag::Notes, TrustTaint::UntrustedExternal);
        store.insert_raw_capture(&spam).await.expect("spam");
        store.set_capture_embedding(spam.id, MODEL, &[1.0, 0.0, 0.0]).await.expect("spam seal");
        let spam_task = task(&format!("imported {n}"), DomainTag::Tasks, TrustTaint::UntrustedExternal);
        store.upsert_task(&spam_task).await.expect("spam task");
        store.set_task_embedding_if_unchanged(spam_task.id, MODEL, &[1.0, 0.0, 0.0], spam_task.updated_at).await.expect("seal");
    }
    let q = query(vec![1.0, 0.0, 0.0]);
    let trusted = CaptureSearchFilter {
        trust: Some(TrustTaint::TrustedUser),
        limit: Some(1),
        ..CaptureSearchFilter::default()
    };
    let hits = store.search_captures_hybrid(&[], Some(&q), &trusted).await.expect("captures");
    assert_eq!(hits.iter().map(|h| h.capture.id).collect::<Vec<_>>(), [own.id]);
    assert!(hits.iter().all(|h| h.capture.trust == TrustTaint::TrustedUser));
    let task_hits = store
        .search_tasks_hybrid(
            &[],
            Some(&q),
            &TaskSearchFilter {
                trust: Some(TrustTaint::TrustedUser),
                open_only: true,
                limit: Some(1),
                ..TaskSearchFilter::default()
            },
        )
        .await
        .expect("tasks");
    assert_eq!(task_hits.iter().map(|h| h.task.id).collect::<Vec<_>>(), [own_task.id]);
}

/// Domain filters (both legs) and the semantic-only narrowing apply in SQL; another model's
/// vectors and done tasks are never compared. Fails if any of them is ignored.
#[tokio::test]
async fn domains_models_and_status_are_filtered() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let mail = capture("mail", DomainTag::Email, TrustTaint::TrustedUser);
    let note = capture("note", DomainTag::Notes, TrustTaint::TrustedUser);
    let foreign = capture("other model", DomainTag::Email, TrustTaint::TrustedUser);
    for c in [&mail, &note, &foreign] {
        store.insert_raw_capture(c).await.expect("capture");
    }
    store.set_capture_embedding(mail.id, MODEL, &[1.0, 0.0]).await.expect("mail");
    store.set_capture_embedding(note.id, MODEL, &[1.0, 0.0]).await.expect("note");
    store.set_capture_embedding(foreign.id, OTHER_MODEL, &[1.0, 0.0]).await.expect("foreign");
    let q = query(vec![1.0, 0.0]);
    let mut all = capture_ids(&store, &q, &CaptureSearchFilter::default()).await;
    all.sort();
    let mut expected = vec![mail.id, note.id];
    expected.sort();
    assert_eq!(all, expected, "the other model's vector is never compared");
    let scoped = CaptureSearchFilter {
        semantic_domains: vec![DomainTag::Email, DomainTag::Calendar],
        ..CaptureSearchFilter::default()
    };
    assert_eq!(capture_ids(&store, &q, &scoped).await, [mail.id]);
    // The narrowing is semantic-only: the lexical leg still sees the note.
    let lexical = store.search_captures_hybrid(&tokens(&["note"]), Some(&q), &scoped).await.expect("lex");
    assert!(lexical.iter().any(|h| h.capture.id == note.id && h.vector_rank.is_none()));
    let both = CaptureSearchFilter {
        domains: vec![DomainTag::Notes],
        ..CaptureSearchFilter::default()
    };
    assert_eq!(capture_ids(&store, &q, &both).await, [note.id]);

    let open = task("open", DomainTag::Tasks, TrustTaint::TrustedUser);
    let mut done = task("done", DomainTag::Tasks, TrustTaint::TrustedUser);
    done.status = TaskStatus::Done;
    for t in [&open, &done] {
        store.upsert_task(t).await.expect("task");
        store.set_task_embedding_if_unchanged(t.id, MODEL, &[1.0, 0.0], t.updated_at).await.expect("seal");
    }
    let open_only = TaskSearchFilter { open_only: true, ..TaskSearchFilter::default() };
    assert_eq!(task_ids(&store, &q, &open_only).await, [open.id]);
    assert_eq!(task_ids(&store, &q, &TaskSearchFilter::default()).await.len(), 2);
}

/// `set_task_embedding_if_unchanged` refuses a stale `updated_at`; an edit of the title, the notes
/// or the trust clears the sealed vector in the same write, while a status-only update keeps it.
/// Fails without the CAS guard or the clearing in `upsert_task_tx`.
#[tokio::test]
async fn task_edits_clear_stale_embeddings_and_cas_rejects_stale_writes() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let mut t = task("Book Denver hotel", DomainTag::Tasks, TrustTaint::TrustedUser);
    store.upsert_task(&t).await.expect("task");
    let seen = t.updated_at;

    // An edit lands while the embedding is in flight: the stale vector is refused.
    t.title = "Book Boulder hotel".to_owned();
    t.updated_at = seen + Duration::seconds(1);
    store.upsert_task(&t).await.expect("edit");
    assert!(!store.set_task_embedding_if_unchanged(t.id, MODEL, &[1.0, 0.0], seen).await.expect("stale"));
    assert!(blob(&store, "tasks", t.id).await.is_none());
    assert!(store.set_task_embedding_if_unchanged(t.id, MODEL, &[1.0, 0.0], t.updated_at).await.expect("fresh"));
    // Unknown task: nothing written.
    assert!(!store.set_task_embedding_if_unchanged(Uuid::new_v4(), MODEL, &[1.0], t.updated_at).await.expect("none"));

    // Status-only update: same text and trust, the vector still describes the task.
    t.status = TaskStatus::InProgress;
    t.updated_at += Duration::seconds(1);
    store.upsert_task(&t).await.expect("status");
    assert!(blob(&store, "tasks", t.id).await.is_some(), "a status change keeps the vector");

    // Title edit clears it.
    t.title = "Book Denver hotel near Union Station".to_owned();
    t.updated_at += Duration::seconds(1);
    store.upsert_task(&t).await.expect("title");
    assert!(blob(&store, "tasks", t.id).await.is_none(), "a title edit clears the vector");
    let model: Option<String> = store
        .with_reader(move |conn, _| Ok(conn.query_row("SELECT embedding_model FROM tasks WHERE id = ?1", params![t.id.to_string()], |r| r.get(0))?))
        .await
        .expect("model");
    assert!(model.is_none());

    // Notes edit clears it.
    store.set_task_embedding_if_unchanged(t.id, MODEL, &[1.0, 0.0], t.updated_at).await.expect("reseal");
    t.notes = Some("ask for a quiet room".to_owned());
    t.updated_at += Duration::seconds(1);
    store.upsert_task(&t).await.expect("notes");
    assert!(blob(&store, "tasks", t.id).await.is_none(), "a notes edit clears the vector");

    // A trust downgrade (bound into the AAD) clears it.
    store.set_task_embedding_if_unchanged(t.id, MODEL, &[1.0, 0.0], t.updated_at).await.expect("reseal");
    t.trust = TrustTaint::UntrustedExternal;
    t.updated_at += Duration::seconds(1);
    store.upsert_task(&t).await.expect("trust");
    assert!(blob(&store, "tasks", t.id).await.is_none(), "a trust change clears the vector");

    // The domain cannot change at all.
    t.domain = DomainTag::Email;
    assert!(store.upsert_task(&t).await.is_err());
}

/// Deleting a task, pruning captures and forgetting the last minutes take the sealed embeddings
/// with the rows. Fails if an embedding outlives its row.
#[tokio::test]
async fn delete_prune_and_forget_erase_capture_and_task_embeddings() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let gone = task("delete me", DomainTag::Tasks, TrustTaint::TrustedUser);
    store.upsert_task(&gone).await.expect("task");
    store.set_task_embedding_if_unchanged(gone.id, MODEL, &[1.0], gone.updated_at).await.expect("seal");
    assert!(store.delete_task(gone.id).await.expect("delete"));
    assert_eq!(count(&store, "SELECT count(*) FROM tasks WHERE embedding_enc IS NOT NULL").await, 0);

    let mut expired = capture("old", DomainTag::Email, TrustTaint::UntrustedExternal);
    expired.expires_at = Utc::now() + Duration::milliseconds(1);
    store.insert_raw_capture(&expired).await.expect("expired");
    store.set_capture_embedding(expired.id, MODEL, &[1.0]).await.expect("seal");
    store.purge_expired_raw_captures(Utc::now() + Duration::seconds(1)).await.expect("purge");
    assert_eq!(count(&store, "SELECT count(*) FROM raw_captures WHERE embedding_enc IS NOT NULL").await, 0);

    let since = Utc::now() - Duration::minutes(15);
    let mut recent = capture("recent", DomainTag::Email, TrustTaint::UntrustedExternal);
    recent.captured_at = Utc::now();
    store.insert_raw_capture(&recent).await.expect("recent");
    store.set_capture_embedding(recent.id, MODEL, &[1.0]).await.expect("seal");
    let recent_task = task("recent task", DomainTag::Tasks, TrustTaint::TrustedUser);
    store.upsert_task(&recent_task).await.expect("task");
    store.set_task_embedding_if_unchanged(recent_task.id, MODEL, &[1.0], recent_task.updated_at).await.expect("seal");
    // An old email that only just arrived goes too (`ingested_at`).
    let late = capture("late arrival", DomainTag::Email, TrustTaint::UntrustedExternal);
    store.insert_raw_capture(&late).await.expect("late");
    store.set_capture_embedding(late.id, MODEL, &[1.0]).await.expect("seal");
    let counts = store.forget_since(since).await.expect("forget");
    assert_eq!((counts.raw_captures, counts.tasks), (2, 1));
    assert_eq!(count(&store, "SELECT count(*) FROM raw_captures WHERE embedding_enc IS NOT NULL").await, 0);
    assert_eq!(count(&store, "SELECT count(*) FROM tasks WHERE embedding_enc IS NOT NULL").await, 0);

    let mut purged = capture("purge since", DomainTag::Notes, TrustTaint::TrustedUser);
    purged.captured_at = Utc::now();
    store.insert_raw_capture(&purged).await.expect("purged");
    store.set_capture_embedding(purged.id, MODEL, &[1.0]).await.expect("seal");
    store.purge_since(since).await.expect("purge since");
    assert_eq!(count(&store, "SELECT count(*) FROM raw_captures WHERE embedding_enc IS NOT NULL").await, 0);
}

/// The backfill lists: unembedded (or other-model) unexpired captures and open tasks, newest
/// first; nothing already sealed by the model. Fails if done tasks, expired captures or embedded
/// rows are listed, or other-model rows are not.
#[tokio::test]
async fn unembedded_listings_are_bounded_and_model_aware() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let a = capture("a", DomainTag::Email, TrustTaint::UntrustedExternal);
    let mut b = capture("b", DomainTag::Calendar, TrustTaint::UntrustedExternal);
    b.captured_at = Utc::now() - Duration::days(1);
    let mut expired = capture("expired", DomainTag::Email, TrustTaint::UntrustedExternal);
    expired.expires_at = Utc::now() - Duration::seconds(1);
    for c in [&a, &b, &expired] {
        store.insert_raw_capture(c).await.expect("capture");
    }
    let listed: Vec<Uuid> = store.list_unembedded_captures(MODEL, 10).await.expect("list").iter().map(|c| c.id).collect();
    assert_eq!(listed, [b.id, a.id], "newest first, never an expired capture");
    store.set_capture_embedding(b.id, MODEL, &[1.0]).await.expect("seal b");
    store.set_capture_embedding(a.id, OTHER_MODEL, &[1.0]).await.expect("seal a other");
    let listed: Vec<Uuid> = store.list_unembedded_captures(MODEL, 10).await.expect("list").iter().map(|c| c.id).collect();
    assert_eq!(listed, [a.id]);
    assert!(store.list_unembedded_captures(MODEL, 0).await.expect("zero").is_empty());
    assert!(store.list_unembedded_captures("bad model", 10).await.expect("bad").is_empty());

    let open = task("open", DomainTag::Tasks, TrustTaint::TrustedUser);
    let mut done = task("done", DomainTag::Tasks, TrustTaint::TrustedUser);
    done.status = TaskStatus::Done;
    for t in [&open, &done] {
        store.upsert_task(t).await.expect("task");
    }
    let listed: Vec<Uuid> = store.list_unembedded_tasks(MODEL, 10).await.expect("list").iter().map(|t| t.id).collect();
    assert_eq!(listed, [open.id]);
    store.set_task_embedding_if_unchanged(open.id, MODEL, &[1.0], open.updated_at).await.expect("seal");
    assert!(store.list_unembedded_tasks(MODEL, 10).await.expect("list").is_empty());

    // Refuses malformed vectors and model names, like memories.
    assert!(store.set_capture_embedding(a.id, MODEL, &[]).await.is_err());
    assert!(store.set_capture_embedding(a.id, MODEL, &[f32::NAN]).await.is_err());
    assert!(store.set_capture_embedding(a.id, "bad model", &[1.0]).await.is_err());

    // A memory write still works through the shared sealed-write path.
    let now = Utc::now();
    let memory = MemoryEntry {
        id: Uuid::new_v4(),
        title: "m".to_owned(),
        content: "m".to_owned(),
        domain: DomainTag::Notes,
        trust: TrustTaint::TrustedUser,
        source_refs: Vec::new(),
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    store.upsert_memory(&memory).await.expect("memory");
    assert!(store.set_memory_embedding(memory.id, MODEL, &[1.0]).await.expect("memory seal"));
}

/// Review SF2 (defense in depth): a semantic winner is kept only if its decrypted row still
/// matches the filter: trust, both domain lists, `open_only` and expiry. Fails if any of those
/// checks is dropped from `capture_matches` / `task_matches`.
#[test]
fn semantic_winners_are_rechecked_against_the_filter() {
    use super::vault_search::{capture_matches, task_matches};
    let now = Utc::now();
    let filter = CaptureSearchFilter {
        domains: vec![DomainTag::Email, DomainTag::Calendar],
        semantic_domains: vec![DomainTag::Email],
        trust: Some(TrustTaint::TrustedUser),
        ..CaptureSearchFilter::default()
    };
    let ok = capture("x", DomainTag::Email, TrustTaint::TrustedUser);
    assert!(capture_matches(&filter, now, &ok));
    let mut wrong_trust = ok.clone();
    wrong_trust.trust = TrustTaint::UntrustedExternal;
    let mut outside_both = ok.clone();
    outside_both.domain = DomainTag::Health;
    let mut outside_semantic = ok.clone();
    outside_semantic.domain = DomainTag::Calendar;
    let mut expired = ok.clone();
    expired.expires_at = now - Duration::seconds(1);
    for bad in [&wrong_trust, &outside_both, &outside_semantic, &expired] {
        assert!(!capture_matches(&filter, now, bad), "{:?} {:?}", bad.domain, bad.trust);
    }
    assert!(capture_matches(&CaptureSearchFilter::default(), now, &outside_both));

    let filter = TaskSearchFilter {
        domains: vec![DomainTag::Tasks, DomainTag::Email],
        semantic_domains: vec![DomainTag::Tasks],
        trust: Some(TrustTaint::TrustedUser),
        open_only: true,
        ..TaskSearchFilter::default()
    };
    let ok = task("t", DomainTag::Tasks, TrustTaint::TrustedUser);
    assert!(task_matches(&filter, &ok));
    let mut done = ok.clone();
    done.status = TaskStatus::Done;
    let mut wrong_trust = ok.clone();
    wrong_trust.trust = TrustTaint::UntrustedExternal;
    let mut outside_semantic = ok.clone();
    outside_semantic.domain = DomainTag::Email;
    let mut outside_both = ok.clone();
    outside_both.domain = DomainTag::Health;
    for bad in [&done, &wrong_trust, &outside_semantic, &outside_both] {
        assert!(!task_matches(&filter, bad), "{:?} {:?} {:?}", bad.domain, bad.trust, bad.status);
    }
    let mut in_progress = ok.clone();
    in_progress.status = TaskStatus::InProgress;
    assert!(task_matches(&filter, &in_progress));
}
