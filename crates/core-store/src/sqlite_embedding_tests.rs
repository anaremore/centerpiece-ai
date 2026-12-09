//! Issue #41 (Tier A): AEAD-sealed memory embeddings and the semantic leg of hybrid recall.
//!
//! Every test here fails if embeddings go back to plaintext, lose their row binding, are
//! compared across models or lengths, survive a delete, or stop the lexical leg from working
//! without a query vector.

use chrono::{Duration, Utc};
use core_types::{DomainTag, MemoryEntry, TrustTaint};
use rusqlite::params;
use tempfile::TempDir;
use uuid::Uuid;

use super::{embedding_aad, open_embedding, seal_embedding, SqliteStore};
use crate::crypto::StoreKey;
use crate::hardening::ForgetStore;
use crate::traits::{MemoryFilter, MemoryStore, QueryEmbedding};

const MODEL: &str = "nomic-embed-text:latest";

/// A vector whose little-endian bytes are distinctive enough to grep a database file for.
fn marker_vector() -> Vec<f32> {
    vec![1234.5_f32, -8765.25, 13.125, 271.75, 42.375, -0.007_812_5]
}

fn le_bytes(vector: &[f32]) -> Vec<u8> {
    vector.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn memory(title: &str, content: &str, domain: DomainTag) -> MemoryEntry {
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

/// Every byte of the database, its WAL and its shared-memory file.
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

async fn sql_exec(store: &SqliteStore, sql: &'static str, id: Uuid) {
    store
        .with_writer(move |conn, _| {
            conn.execute(sql, params![id.to_string()])?;
            Ok(())
        })
        .await
        .expect("raw sql");
}

async fn sealed_blob(store: &SqliteStore, id: Uuid) -> Option<Vec<u8>> {
    store
        .with_reader(move |conn, _| {
            Ok(conn.query_row(
                "SELECT embedding_enc FROM memories WHERE id = ?1",
                params![id.to_string()],
                |r| r.get::<_, Option<Vec<u8>>>(0),
            )?)
        })
        .await
        .expect("blob")
}

async fn count(store: &SqliteStore, sql: &'static str) -> i64 {
    store
        .with_reader(move |conn, _| Ok(conn.query_row(sql, [], |r| r.get(0))?))
        .await
        .expect("count")
}

/// Vector-only search (no lexical leg): the ids the semantic leg ranked, best first.
async fn semantic_ids(store: &SqliteStore, model: &str, vector: Vec<f32>) -> Vec<Uuid> {
    let query = QueryEmbedding::new(model, vector);
    store
        .search_memories_hybrid("", Some(&query), &MemoryFilter::default())
        .await
        .expect("hybrid")
        .into_iter()
        .filter(|hit| hit.vector_rank.is_some())
        .map(|hit| hit.entry.id)
        .collect()
}

#[tokio::test]
async fn embeddings_are_sealed_and_never_plaintext_on_disk() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("sealed.db"), StoreKey::generate()).expect("open");
    let marker = marker_vector();

    // A caller-supplied `MemoryEntry::embedding` is ignored, never written as plaintext.
    let mut entry = memory("Knee", "ACL meniscus surgery in March", DomainTag::Health);
    entry.embedding = Some(marker.clone());
    store.upsert_memory(&entry).await.expect("upsert");
    assert!(store.set_memory_embedding(entry.id, MODEL, &marker).await.expect("seal"));

    assert_eq!(count(&store, "SELECT count(*) FROM memories WHERE embedding IS NOT NULL").await, 0);
    let blob = sealed_blob(&store, entry.id).await.expect("sealed embedding stored");
    assert!(!contains(&blob, &le_bytes(&marker)[..8]), "sealed blob holds plaintext floats");
    // XChaCha20-Poly1305: header and 24-byte nonce + ciphertext + 16-byte tag.
    assert!(blob.len() >= 24 + marker.len() * 4 + 16);
    let model: String = store
        .with_reader(move |conn, _| {
            Ok(conn.query_row(
                "SELECT embedding_model FROM memories WHERE id = ?1",
                params![entry.id.to_string()],
                |r| r.get(0),
            )?)
        })
        .await
        .expect("model");
    assert_eq!(model, MODEL);

    // Reads never hand the vector back, sealed or not.
    let read = store.get_memory(entry.id).await.expect("get").expect("row");
    assert!(read.embedding.is_none());

    store.checkpoint_wal().await.expect("checkpoint");
    let bytes = disk_bytes(&dir);
    let plain = le_bytes(&marker);
    for window in plain.chunks(8) {
        assert!(!contains(&bytes, window), "plaintext embedding bytes found on disk");
    }
}

#[tokio::test]
async fn row_bound_aad_rejects_moved_or_relabelled_embeddings() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let a = memory("A", "alpha", DomainTag::Notes);
    let b = memory("B", "beta", DomainTag::Notes);
    for m in [&a, &b] {
        store.upsert_memory(m).await.expect("upsert");
    }
    let va = vec![1.0_f32, 0.0, 0.0];
    let vb = vec![0.0_f32, 1.0, 0.0];
    store.set_memory_embedding(a.id, MODEL, &va).await.expect("seal a");
    store.set_memory_embedding(b.id, MODEL, &vb).await.expect("seal b");
    assert_eq!(semantic_ids(&store, MODEL, vec![1.0, 0.1, 0.0]).await, [a.id, b.id]);

    // The cipher itself: the right AAD opens it, any other field does not.
    let cipher = crate::crypto::VaultCipher::new(StoreKey::generate());
    let id = a.id.to_string();
    let aad = embedding_aad(&id, "notes", "trusted_user", MODEL);
    let sealed = seal_embedding(&cipher, &aad, &va).expect("seal");
    assert_eq!(open_embedding(&cipher, &aad, &sealed).as_deref().map(Vec::as_slice), Some(&va[..]));
    for wrong in [
        embedding_aad(&b.id.to_string(), "notes", "trusted_user", MODEL),
        embedding_aad(&id, "health", "trusted_user", MODEL),
        embedding_aad(&id, "notes", "untrusted_external", MODEL),
        embedding_aad(&id, "notes", "trusted_user", "all-minilm:latest"),
    ] {
        assert!(open_embedding(&cipher, &wrong, &sealed).is_none(), "{wrong}");
    }

    // 1. Copy A's sealed embedding onto B: B's row no longer opens, so it is skipped.
    store
        .with_writer(move |conn, _| {
            conn.execute(
                "UPDATE memories SET embedding_enc = (SELECT embedding_enc FROM memories WHERE id = ?1) WHERE id = ?2",
                params![a.id.to_string(), b.id.to_string()],
            )?;
            Ok(())
        })
        .await
        .expect("copy");
    assert_eq!(semantic_ids(&store, MODEL, vec![0.0, 1.0, 0.0]).await, Vec::<Uuid>::new());
    assert_eq!(semantic_ids(&store, MODEL, vec![1.0, 0.0, 0.0]).await, [a.id]);

    // 2. Flip A's domain, then its trust, then its model tag: each makes A unreadable.
    store.set_memory_embedding(b.id, MODEL, &vb).await.expect("reseal b");
    sql_exec(&store, "UPDATE memories SET domain = 'public' WHERE id = ?1", a.id).await;
    assert_eq!(semantic_ids(&store, MODEL, vec![1.0, 0.5, 0.0]).await, [b.id]);
    sql_exec(&store, "UPDATE memories SET domain = 'notes', trust = 'untrusted_external' WHERE id = ?1", a.id).await;
    assert_eq!(semantic_ids(&store, MODEL, vec![1.0, 0.5, 0.0]).await, [b.id]);
    sql_exec(&store, "UPDATE memories SET trust = 'trusted_user', embedding_model = 'all-minilm:latest' WHERE id = ?1", a.id).await;
    assert_eq!(semantic_ids(&store, "all-minilm:latest", vec![1.0, 0.5, 0.0]).await, Vec::<Uuid>::new());
    assert_eq!(semantic_ids(&store, MODEL, vec![1.0, 0.5, 0.0]).await, [b.id]);
    // Back to the original labels, it opens again: only the labels were wrong.
    sql_exec(&store, "UPDATE memories SET embedding_model = 'nomic-embed-text:latest' WHERE id = ?1", a.id).await;
    assert_eq!(semantic_ids(&store, MODEL, vec![1.0, 0.5, 0.0]).await, [a.id, b.id]);
}

#[tokio::test]
async fn paraphrase_with_zero_lexical_overlap_is_recalled_and_fused_by_rrf() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let surgery = memory("ACL repair", "Meniscus surgery scheduled with Dr. Lee", DomainTag::Health);
    let groceries = memory("Groceries", "Oat milk, coffee beans", DomainTag::Notes);
    let knee_brace = memory("Knee brace", "Ordered a knee brace for running", DomainTag::Health);
    for m in [&surgery, &groceries, &knee_brace] {
        store.upsert_memory(m).await.expect("upsert");
    }
    store.set_memory_embedding(surgery.id, MODEL, &[0.9, 0.1, 0.0]).await.expect("seal");
    store.set_memory_embedding(groceries.id, MODEL, &[0.0, 0.1, 0.9]).await.expect("seal");
    store.set_memory_embedding(knee_brace.id, MODEL, &[0.7, 0.3, 0.1]).await.expect("seal");

    // "my knee hurts" shares no word with the surgery memory.
    let query = QueryEmbedding::new(MODEL, vec![0.88, 0.15, 0.02]).with_min_similarity(0.5);
    let lexical_only = store
        .search_memories_hybrid("my knee hurts", None, &MemoryFilter::default())
        .await
        .expect("lexical");
    assert!(lexical_only.iter().all(|h| h.entry.id != surgery.id));

    let hits = store
        .search_memories_hybrid("knee", Some(&query), &MemoryFilter::default())
        .await
        .expect("hybrid");
    let ids: Vec<Uuid> = hits.iter().map(|h| h.entry.id).collect();
    // The brace matches both legs and wins the fusion; surgery is recalled semantically only;
    // groceries is below the similarity floor.
    assert_eq!(ids, [knee_brace.id, surgery.id], "{hits:?}");
    assert!(hits[0].bm25_rank.is_some() && hits[0].vector_rank == Some(2));
    assert_eq!(hits[1].bm25_rank, None);
    assert_eq!(hits[1].vector_rank, Some(1));
    let rrf = |r: usize| 1.0 / (60.0 + r as f64);
    assert!((hits[0].score - (rrf(1) + rrf(2))).abs() < 1e-12);
    assert!((hits[1].score - rrf(1)).abs() < 1e-12);

    // Filters reach the semantic leg in SQL: a `public`-only query sees no health memory.
    let public = store
        .search_memories_hybrid(
            "",
            Some(&query),
            &MemoryFilter {
                domain: Some(DomainTag::Public),
                ..MemoryFilter::default()
            },
        )
        .await
        .expect("public");
    assert!(public.is_empty());
}

#[tokio::test]
async fn other_models_wrong_lengths_and_non_finite_values_are_skipped() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let good = memory("good", "good", DomainTag::Notes);
    let other_model = memory("other", "other", DomainTag::Notes);
    let short = memory("short", "short", DomainTag::Notes);
    let nan = memory("nan", "nan", DomainTag::Notes);
    let garbage = memory("garbage", "garbage", DomainTag::Notes);
    for m in [&good, &other_model, &short, &nan, &garbage] {
        store.upsert_memory(m).await.expect("upsert");
    }
    store.set_memory_embedding(good.id, MODEL, &[1.0, 0.0, 0.0]).await.expect("good");
    store.set_memory_embedding(other_model.id, "all-minilm:latest", &[1.0, 0.0, 0.0]).await.expect("other");
    store.set_memory_embedding(short.id, MODEL, &[1.0, 0.0]).await.expect("short");

    // The store refuses to seal non-finite, empty, oversized vectors or a malformed model name.
    for bad in [vec![f32::NAN, 0.0, 0.0], vec![f32::INFINITY, 0.0, 0.0], Vec::new(), vec![0.5; super::MAX_EMBEDDING_DIMS + 1]] {
        assert!(store.set_memory_embedding(nan.id, MODEL, &bad).await.is_err());
    }
    for bad_model in ["", "has space", "x\u{202e}y"] {
        assert!(store.set_memory_embedding(nan.id, bad_model, &[1.0]).await.is_err());
    }
    assert!(!store.set_memory_embedding(Uuid::new_v4(), MODEL, &[1.0]).await.expect("missing row"));

    // Write a correctly sealed NaN vector and a garbage blob behind the store's back.
    let nan_id = nan.id;
    let garbage_id = garbage.id;
    store
        .with_writer(move |conn, cipher| {
            let id = nan_id.to_string();
            let sealed = seal_embedding(
                cipher,
                &embedding_aad(&id, "notes", "trusted_user", MODEL),
                &[f32::NAN, 1.0, 0.0],
            )?;
            conn.execute(
                "UPDATE memories SET embedding_enc = ?1, embedding_model = ?2 WHERE id = ?3",
                params![sealed, MODEL, id],
            )?;
            conn.execute(
                "UPDATE memories SET embedding_enc = x'00010203', embedding_model = ?1 WHERE id = ?2",
                params![MODEL, garbage_id.to_string()],
            )?;
            Ok(())
        })
        .await
        .expect("tamper");

    assert_eq!(semantic_ids(&store, MODEL, vec![1.0, 0.0, 0.0]).await, [good.id]);
    assert_eq!(semantic_ids(&store, "all-minilm:latest", vec![1.0, 0.0, 0.0]).await, [other_model.id]);

    // A non-finite or empty query vector only turns the semantic leg off.
    for bad in [vec![f32::NAN, 0.0, 0.0], Vec::new()] {
        let query = QueryEmbedding::new(MODEL, bad);
        let hits = store
            .search_memories_hybrid("good", Some(&query), &MemoryFilter::default())
            .await
            .expect("no error");
        assert!(hits.iter().all(|h| h.vector_rank.is_none()));
        assert_eq!(hits.iter().map(|h| h.entry.id).collect::<Vec<_>>(), [good.id]);
    }
}

#[tokio::test]
async fn without_a_query_vector_hybrid_is_the_lexical_leg() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let m = memory("Passport renewal", "Renew the passport before June", DomainTag::Notes);
    store.upsert_memory(&m).await.expect("upsert");
    store.set_memory_embedding(m.id, MODEL, &[1.0, 0.0]).await.expect("seal");

    let hits = store
        .search_memories_hybrid("passport", None, &MemoryFilter::default())
        .await
        .expect("lexical");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].entry.id, m.id);
    assert_eq!(hits[0].bm25_rank, Some(1));
    assert_eq!(hits[0].vector_rank, None);
    assert!(store
        .search_memories_hybrid("", None, &MemoryFilter::default())
        .await
        .expect("empty")
        .is_empty());
}

#[tokio::test]
async fn upsert_keeps_a_still_valid_embedding_and_drops_a_stale_one() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("open");
    let mut m = memory("Plan", "Run 5k on Saturday", DomainTag::Notes);
    store.upsert_memory(&m).await.expect("upsert");
    store.set_memory_embedding(m.id, MODEL, &[1.0, 0.0]).await.expect("seal");

    // Same text and trust: kept (a re-sync of the same item does not throw it away).
    m.updated_at += Duration::seconds(1);
    store.upsert_memory(&m).await.expect("same");
    assert_eq!(semantic_ids(&store, MODEL, vec![1.0, 0.0]).await, [m.id]);
    assert!(store.list_unembedded_memories(MODEL, 10).await.expect("list").is_empty());

    // New content: the old vector no longer describes it.
    m.content = "Run 10k on Sunday".to_owned();
    store.upsert_memory(&m).await.expect("changed");
    assert!(sealed_blob(&store, m.id).await.is_none());
    let pending = store.list_unembedded_memories(MODEL, 10).await.expect("list");
    assert_eq!(pending.iter().map(|e| e.id).collect::<Vec<_>>(), [m.id]);

    // Lowered trust: bound into the AAD, so the embedding is dropped rather than left unreadable.
    store.set_memory_embedding(m.id, MODEL, &[1.0, 0.0]).await.expect("reseal");
    m.trust = TrustTaint::UntrustedExternal;
    store.upsert_memory(&m).await.expect("trust");
    assert!(sealed_blob(&store, m.id).await.is_none());

    // Another model's embedding counts as missing for this model.
    store.set_memory_embedding(m.id, "all-minilm:latest", &[1.0, 0.0]).await.expect("other");
    assert_eq!(store.list_unembedded_memories(MODEL, 10).await.expect("list").len(), 1);
    assert!(store.list_unembedded_memories("all-minilm:latest", 10).await.expect("list").is_empty());
}

#[tokio::test]
async fn delete_and_forget_erase_sealed_embeddings() {
    let dir = TempDir::new().expect("tempdir");
    let store = SqliteStore::open(dir.path().join("erase.db"), StoreKey::generate()).expect("open");
    let old = memory("Old", "kept", DomainTag::Notes);
    let mut old = old;
    old.created_at -= Duration::days(3);
    let deleted = memory("Deleted", "deleted", DomainTag::Notes);
    let forgotten = memory("Forgotten", "forgotten", DomainTag::Notes);
    for m in [&old, &deleted, &forgotten] {
        store.upsert_memory(m).await.expect("upsert");
        store.set_memory_embedding(m.id, MODEL, &marker_vector()).await.expect("seal");
    }
    let deleted_blob = sealed_blob(&store, deleted.id).await.expect("blob");
    let forgotten_blob = sealed_blob(&store, forgotten.id).await.expect("blob");

    assert!(store.delete_memory(deleted.id).await.expect("delete"));
    // `ingested_at` is now for every row, so forget from a moment the old row predates only by
    // `created_at`: move its `ingested_at` back as well.
    sql_exec(&store, "UPDATE memories SET ingested_at = created_at WHERE id = ?1", old.id).await;
    let counts = store
        .forget_since(Utc::now() - Duration::hours(1))
        .await
        .expect("forget");
    assert_eq!(counts.memories, 1);

    assert_eq!(count(&store, "SELECT count(*) FROM memories WHERE embedding_enc IS NOT NULL").await, 1);
    assert!(sealed_blob(&store, old.id).await.is_some());
    store.checkpoint_wal().await.expect("checkpoint");
    let bytes = disk_bytes(&dir);
    assert!(!contains(&bytes, &deleted_blob[..32]), "deleted embedding still on disk");
    assert!(!contains(&bytes, &forgotten_blob[..32]), "forgotten embedding still on disk");
}

/// A database from before migration 11, with a plaintext embedding in `memories.embedding`,
/// loses it on upgrade: the column is wiped and the bytes are gone from the file.
#[tokio::test]
async fn migration_11_wipes_legacy_plaintext_embeddings_on_disk() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("legacy.db");
    let key = StoreKey::generate();
    let entry = memory("Legacy", "legacy row", DomainTag::Notes);
    {
        let store = SqliteStore::open(&path, key.clone()).expect("open");
        store.upsert_memory(&entry).await.expect("upsert");
        store.checkpoint_wal().await.expect("checkpoint");
    }
    // Turn the file back into a version-10 database holding a plaintext vector.
    let plain = le_bytes(&marker_vector());
    {
        let conn = rusqlite::Connection::open(&path).expect("raw open");
        #[cfg(feature = "sqlcipher")]
        {
            let pragma = key.to_sqlcipher_key_pragma();
            conn.execute_batch(&pragma).expect("sqlcipher key");
        }
        conn.execute_batch(
            "DROP INDEX idx_memories_embedding_model;
             ALTER TABLE memories DROP COLUMN embedding_enc;
             ALTER TABLE memories DROP COLUMN embedding_model;
             DELETE FROM schema_migrations WHERE version = 11;",
        )
        .expect("downgrade");
        conn.execute(
            "UPDATE memories SET embedding = ?1 WHERE id = ?2",
            params![plain, entry.id.to_string()],
        )
        .expect("legacy embedding");
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").expect("checkpoint");
    }
    #[cfg(not(feature = "sqlcipher"))]
    assert!(contains(&std::fs::read(&path).expect("read"), &plain), "fixture holds plaintext");

    let store = SqliteStore::open(&path, key).expect("upgrade");
    assert_eq!(count(&store, "SELECT count(*) FROM memories WHERE embedding IS NOT NULL").await, 0);
    assert_eq!(count(&store, "SELECT count(*) FROM schema_migrations WHERE version = 11").await, 1);
    // The memory itself survives and still reads.
    assert_eq!(store.get_memory(entry.id).await.expect("get").expect("row").title, "Legacy");
    store.checkpoint_wal().await.expect("checkpoint");
    let bytes = disk_bytes(&dir);
    for window in plain.chunks(8) {
        assert!(!contains(&bytes, window), "legacy plaintext embedding bytes survived migration");
    }
}

/// Review S1: a background backfill write computed for pre-edit text is refused once the memory
/// has been updated, leaving it pending so the edited text gets embedded on the next pass.
#[tokio::test]
async fn stale_embedding_after_edit_is_rejected() {
    let store = SqliteStore::open_in_memory(StoreKey::generate()).expect("store");
    let mut entry = memory("Original", "old text before edit", DomainTag::Notes);
    let listed_updated_at = entry.updated_at;
    store.upsert_memory(&entry).await.expect("insert");

    // User edits the memory while the embedder is still computing a vector for the old text.
    entry.content = "brand new text after edit".to_owned();
    entry.updated_at = listed_updated_at + chrono::Duration::seconds(1);
    store.upsert_memory(&entry).await.expect("edit");

    let wrote = store
        .set_memory_embedding_if_unchanged(entry.id, MODEL, &[1.0, 0.0, 0.0], listed_updated_at)
        .await
        .expect("cas write");
    assert!(!wrote, "stale embedding must not overwrite an edited memory");

    // Memory stays pending for the next backfill pass, and the old vector does not match it.
    let pending = store.list_unembedded_memories(MODEL, 10).await.expect("list");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, entry.id);

    let hits = store
        .search_memories_hybrid(
            "zzz",
            Some(&QueryEmbedding::new(MODEL, vec![1.0, 0.0, 0.0]).with_min_similarity(0.5)),
            &MemoryFilter::default(),
        )
        .await
        .expect("search");
    assert!(hits.is_empty(), "stale pre-edit vector must not steer recall");

    // Writing with the current `updated_at` succeeds.
    assert!(
        store
            .set_memory_embedding_if_unchanged(entry.id, MODEL, &[0.0, 1.0, 0.0], entry.updated_at)
            .await
            .expect("fresh write")
    );
    assert!(store.list_unembedded_memories(MODEL, 10).await.expect("list").is_empty());
}

/// Issue #55 (ADR-033): `exclude_source_ref_prefix` keeps sleep-time thread digests out of every
/// generic memory read (list, salient, full-text and the semantic leg), and only them. Fails
/// without the `NOT EXISTS` clause in any one of the four queries.
#[tokio::test]
async fn excluded_source_ref_prefix_hides_thread_digests_from_every_memory_read() {
    let store = SqliteStore::open_in_memory(StoreKey::from_bytes([55; 32])).expect("store");
    let mut digest = memory("Thread digest", "Costco receipt reconciled", DomainTag::Finance);
    digest.source_refs = vec!["thread_distill:abc".to_owned()];
    let mut plain = memory("Receipt", "Costco receipt filed", DomainTag::Finance);
    plain.source_refs = vec!["raw_capture:1".to_owned()];
    store.upsert_memory(&digest).await.expect("digest");
    store.upsert_memory(&plain).await.expect("plain");
    store.set_memory_embedding(digest.id, MODEL, &[1.0, 0.0, 0.0]).await.expect("seal digest");
    store.set_memory_embedding(plain.id, MODEL, &[1.0, 0.0, 0.0]).await.expect("seal plain");

    let filter = MemoryFilter {
        exclude_source_ref_prefix: Some("thread_distill:".to_owned()),
        ..MemoryFilter::default()
    };
    let ids = |entries: Vec<MemoryEntry>| entries.into_iter().map(|e| e.id).collect::<Vec<_>>();
    assert_eq!(ids(store.list_memories(&filter).await.expect("list")), [plain.id]);
    let hits = store.search_memories_salient("costco receipt", &filter).await.expect("salient");
    assert_eq!(ids(hits.into_iter().map(|h| h.entry).collect()), [plain.id]);
    let hits = store.search_memories_fts("costco", &filter).await.expect("fts");
    assert_eq!(ids(hits.into_iter().map(|h| h.entry).collect()), [plain.id]);
    let query = QueryEmbedding::new(MODEL, vec![1.0, 0.0, 0.0]).with_min_similarity(0.5);
    let hits = store.search_memories_hybrid("", Some(&query), &filter).await.expect("hybrid");
    assert_eq!(ids(hits.into_iter().map(|h| h.entry).collect()), [plain.id]);

    // Without the filter both are found, so the assertions above test the clause.
    let all = store.list_memories(&MemoryFilter::default()).await.expect("all");
    assert_eq!(all.len(), 2);
    let hits = store
        .search_memories_hybrid("", Some(&query), &MemoryFilter::default())
        .await
        .expect("hybrid all");
    assert_eq!(hits.len(), 2);
}
