use std::collections::HashMap;

use chrono::{DateTime, Utc};
use core_types::MemoryEntry;
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, TransactionBehavior};
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::fusion::rrf_fuse;
use crate::salient;
use crate::traits::{MemoryFilter, MemorySearchHit, QueryEmbedding};

use super::memories::{
    lifecycle_clauses, push_source_ref_prefix, read_memory_row, EXCLUDE_SOURCE_REF_CLAUSE,
    EXCLUDE_SOURCE_REF_CLAUSE_M,
};
use super::{fmt_ts, limit_to_i64, parse_ts, parse_uuid, SqliteStore};

/// Largest embedding stored or compared (Issue #41). Local embedding models stay far below it.
pub const MAX_EMBEDDING_DIMS: usize = 8192;
/// Longest embedding model name stored.
const MAX_EMBEDDING_MODEL_LEN: usize = 256;
/// Most sealed embeddings one semantic query decrypts, newest first.
pub(super) const MAX_VECTOR_SCAN_ROWS: usize = 50_000;

/// A table whose rows carry an AEAD-sealed embedding (`embedding_enc`) and the local model that
/// made it (`embedding_model`): memories (Issue #41, `ADR-027`), vault captures and tasks
/// (Issue #100, `ADR-061`). The SQL fragments below are fixed strings, never user input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EmbeddedTable {
    Memories,
    Captures,
    Tasks,
}

impl EmbeddedTable {
    const fn table(self) -> &'static str {
        match self {
            Self::Memories => "memories",
            Self::Captures => "raw_captures",
            Self::Tasks => "tasks",
        }
    }

    /// The first field of the row-bound AAD.
    const fn aad_prefix(self) -> &'static str {
        match self {
            Self::Memories => "memories",
            Self::Captures => "captures",
            Self::Tasks => "tasks",
        }
    }

    /// The column a write re-checks (compare-and-set) and the semantic scan's newest-first order.
    /// A capture is never updated in place, so its capture time stands in for a version.
    const fn version_column(self) -> &'static str {
        match self {
            Self::Memories | Self::Tasks => "updated_at",
            Self::Captures => "captured_at",
        }
    }

    const fn scan_order_column(self) -> &'static str {
        match self {
            Self::Memories => "created_at",
            Self::Captures => "captured_at",
            Self::Tasks => "updated_at",
        }
    }

    /// The associated data of a row's sealed embedding: moving the blob to another row or table,
    /// or changing the row's domain, trust or model tag in SQLite, makes it fail to decrypt.
    pub(super) fn aad(self, id: &str, domain: &str, trust: &str, model: &str) -> String {
        format!("{}:embedding:{id}:{domain}:{trust}:{model}", self.aad_prefix())
    }
}

/// `memories:embedding:{id}:{domain}:{trust}:{model}` ([`EmbeddedTable::aad`]).
#[cfg(test)]
pub(super) fn embedding_aad(id: &str, domain: &str, trust: &str, model: &str) -> String {
    EmbeddedTable::Memories.aad(id, domain, trust, model)
}

pub(super) fn is_valid_embedding_model(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= MAX_EMBEDDING_MODEL_LEN
        && model.chars().all(|c| c.is_ascii_graphic())
}

pub(super) fn is_valid_embedding(vector: &[f32]) -> bool {
    !vector.is_empty() && vector.len() <= MAX_EMBEDDING_DIMS && vector.iter().all(|v| v.is_finite())
}

/// Seals `vector` as little-endian `f32` bytes. The plaintext buffer is zeroized.
pub(super) fn seal_embedding(cipher: &VaultCipher, aad: &str, vector: &[f32]) -> StoreResult<Vec<u8>> {
    let mut plain = Zeroizing::new(Vec::with_capacity(vector.len() * 4));
    for &v in vector {
        plain.extend_from_slice(&v.to_le_bytes());
    }
    cipher.encrypt_bytes(aad, &plain)
}

/// Opens a sealed embedding. `None` if it does not decrypt under `aad` (moved, tampered or
/// relabelled), is not whole `f32`s, is empty or oversized, or holds a non-finite value.
pub(super) fn open_embedding(cipher: &VaultCipher, aad: &str, blob: &[u8]) -> Option<Zeroizing<Vec<f32>>> {
    let plain = cipher.decrypt_bytes(aad, blob).ok()?;
    if !plain.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(plain.len() / 4));
    for chunk in plain.as_chunks::<4>().0 {
        out.push(f32::from_le_bytes(*chunk));
    }
    is_valid_embedding(&out).then_some(out)
}

fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0_f64;
    let mut norm_a = 0.0_f64;
    let mut norm_b = 0.0_f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xf = f64::from(x);
        let yf = f64::from(y);
        dot += xf * yf;
        norm_a += xf * xf;
        norm_b += yf * yf;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        dot / denom
    }
}

/// Splits text into lowercase alphanumeric/underscore tokens, replacing punctuation
/// separators (`-`, `@`, `.`, `:`, quotes, operators) with spaces.
fn tokenize_text(input: &str) -> Vec<String> {
    let normalized: String = input
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '_' {
                c
            } else {
                ' '
            }
        })
        .collect();
    normalized
        .split_whitespace()
        .map(str::to_lowercase)
        .collect()
}

/// Replaces non-alphanumeric/non-underscore separators with spaces and quotes each token
/// so punctuated queries (`self-hosted`, `2026-12-03`, `bob@example.com`) match properly
/// while blocking FTS5 operator injection.
#[cfg(feature = "sqlcipher")]
fn sanitize_fts_query(query: &str) -> String {
    tokenize_text(query)
        .into_iter()
        .map(|tok| format!("\"{tok}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(not(feature = "sqlcipher"))]
fn score_decrypted_memory_tokens(entry: &MemoryEntry, query_tokens: &[String]) -> Option<f64> {
    if query_tokens.is_empty() {
        return None;
    }
    let title_tokens = tokenize_text(&entry.title);
    let body_tokens = tokenize_text(&entry.content);

    let mut total_score = 0.0_f64;
    for qtok in query_tokens {
        let title_hits = title_tokens.iter().filter(|t| *t == qtok).count();
        let body_hits = body_tokens.iter().filter(|t| *t == qtok).count();
        if title_hits == 0 && body_hits == 0 {
            return None;
        }
        total_score += (title_hits as f64) * 2.0 + (body_hits as f64);
    }
    Some(total_score)
}

impl SqliteStore {
    /// Seals `embedding` for row `id` of `table`, bound to the row's domain, trust and `model`
    /// ([`EmbeddedTable::aad`]). With `expected_version`, only while the row's version column
    /// ([`EmbeddedTable::version_column`]) still holds it. `Ok(false)` if the row is gone or
    /// changed; the domain, trust and version are re-checked in the same write transaction.
    pub(super) async fn write_sealed_embedding(
        &self,
        table: EmbeddedTable,
        id: Uuid,
        model: &str,
        embedding: &[f32],
        expected_version: Option<DateTime<Utc>>,
    ) -> StoreResult<bool> {
        if !is_valid_embedding_model(model) {
            return Err(StoreError::InvalidData(
                "embedding model must be 1-256 printable ASCII characters".to_owned(),
            ));
        }
        if !is_valid_embedding(embedding) {
            return Err(StoreError::InvalidData(format!(
                "embedding must have 1-{MAX_EMBEDDING_DIMS} finite values"
            )));
        }
        let model = model.to_owned();
        let vector = Zeroizing::new(embedding.to_vec());
        let (name, version) = (table.table(), table.version_column());
        // Memories also wipe the legacy plaintext column (always `NULL` since migration 11).
        let legacy = if table == EmbeddedTable::Memories {
            "embedding = NULL, "
        } else {
            ""
        };
        let select = format!("SELECT domain, trust, {version} FROM {name} WHERE id = ?1");
        let update = format!(
            "UPDATE {name} SET {legacy}embedding_enc = ?1, embedding_model = ?2
             WHERE id = ?3 AND domain = ?4 AND trust = ?5 AND {version} = ?6"
        );
        self.with_writer(move |conn, cipher| {
            let id_str = id.to_string();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let row: Option<(String, String, String)> = tx
                .query_row(&select, params![&id_str], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .optional()?;
            let Some((domain, trust, current)) = row else {
                return Ok(false);
            };
            if let Some(expected) = expected_version {
                if parse_ts(&current)? != expected {
                    return Ok(false);
                }
            }
            let sealed = seal_embedding(cipher, &table.aad(&id_str, &domain, &trust, &model), &vector)?;
            // Bound to the domain, trust and version just read, inside the same write transaction.
            let changed = tx.execute(&update, params![sealed, model, id_str, domain, trust, current])?;
            tx.commit()?;
            Ok(changed == 1)
        })
        .await
    }

    pub(super) async fn search_memories_fts_inner(
        &self,
        query: &str,
        filter: &MemoryFilter,
    ) -> StoreResult<Vec<MemorySearchHit>> {
        let query = query.to_owned();
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| fts_hits(conn, cipher, &query, &filter))
            .await
    }

    pub(super) async fn search_memories_salient_inner(
        &self,
        query: &str,
        filter: &MemoryFilter,
    ) -> StoreResult<Vec<MemorySearchHit>> {
        let tokens = salient::salient_tokens(query);
        let limit = filter.limit.unwrap_or(20);
        if tokens.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let need = salient::min_overlap(tokens.len());
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            #[cfg(feature = "sqlcipher")]
            let (mut sql, mut p) = {
                // `OR` instead of FTS5's implicit `AND`. Tokens are plain words, quoted.
                let fts_query = tokens
                    .iter()
                    .map(|tok| format!("\"{}\"", tok.replace('"', "")))
                    .collect::<Vec<_>>()
                    .join(" OR ");
                (
                    String::from(
                        "SELECT m.id, m.title_enc, m.content_enc, m.domain, m.trust, m.source_refs_json, m.embedding, m.created_at, m.updated_at
                         FROM memories_fts
                         JOIN memories m ON m.rowid = memories_fts.rowid
                         WHERE memories_fts MATCH ?",
                    ),
                    vec![Value::Text(fts_query)],
                )
            };
            #[cfg(not(feature = "sqlcipher"))]
            let (mut sql, mut p) = (
                String::from(
                    "SELECT m.id, m.title_enc, m.content_enc, m.domain, m.trust, m.source_refs_json, m.embedding, m.created_at, m.updated_at
                     FROM memories m WHERE 1 = 1",
                ),
                Vec::<Value>::new(),
            );
            for clause in lifecycle_clauses(&filter, "m.") {
                sql.push_str(" AND ");
                sql.push_str(&clause);
            }
            if let Some(domain) = filter.domain {
                sql.push_str(" AND m.domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                sql.push_str(" AND m.trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if let Some(since) = filter.since {
                sql.push_str(" AND m.created_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                sql.push_str(" AND m.created_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
            }
            if let Some(prefix) = filter.exclude_source_ref_prefix {
                sql.push_str(" AND ");
                sql.push_str(EXCLUDE_SOURCE_REF_CLAUSE_M);
                push_source_ref_prefix(&mut p, prefix);
            }
            #[cfg(feature = "sqlcipher")]
            sql.push_str(" ORDER BY bm25(memories_fts) ASC LIMIT ?");
            #[cfg(not(feature = "sqlcipher"))]
            sql.push_str(" ORDER BY m.created_at DESC LIMIT ?");
            p.push(Value::Integer(limit_to_i64(salient::MEMORY_SCAN_LIMIT)));

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            // (overlap, weighted hits) per matching memory; the same ranking in both modes.
            let mut scored: Vec<(MemoryEntry, usize, usize)> = Vec::new();
            while let Some(row) = rows.next()? {
                let entry = read_memory_row(row, cipher)?;
                let title = salient::tokenize(&entry.title);
                let body = salient::tokenize(&entry.content);
                let mut matched = 0;
                let mut weight = 0;
                for tok in &tokens {
                    let in_title = title.iter().filter(|w| salient::same_word(w, tok)).count();
                    let in_body = body.iter().filter(|w| salient::same_word(w, tok)).count();
                    if in_title + in_body > 0 {
                        matched += 1;
                        weight += in_title * 2 + in_body;
                    }
                }
                if matched >= need {
                    scored.push((entry, matched, weight));
                }
            }
            scored.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)));
            scored.truncate(limit);
            Ok(scored
                .into_iter()
                .enumerate()
                .map(|(idx, (entry, matched, weight))| MemorySearchHit {
                    entry,
                    score: (matched * 1_000 + weight) as f64,
                    bm25_rank: Some(idx + 1),
                    vector_rank: None,
                })
                .collect())
        })
        .await
    }

    pub(super) async fn search_memories_hybrid_inner(
        &self,
        query: &str,
        query_embedding: Option<&QueryEmbedding>,
        filter: &MemoryFilter,
    ) -> StoreResult<Vec<MemorySearchHit>> {
        let limit = filter.limit.unwrap_or(20);
        let top_k = limit.saturating_mul(3).max(50);

        let mut text_filter = filter.clone();
        text_filter.limit = Some(top_k);
        let query = query.to_owned();

        // A malformed query vector or model name only turns the semantic leg off.
        let query_embedding = query_embedding
            .filter(|q| is_valid_embedding_model(q.model()) && is_valid_embedding(q.vector()))
            .cloned();
        let filter = filter.clone();

        self.with_reader(move |conn, cipher| {
            // Issue #100 review: both legs and the fetch of the winners read one WAL snapshot, so
            // a concurrent relabel or delete cannot slip between them.
            let tx = conn.unchecked_transaction()?;
            let conn: &Connection = &tx;
            let text_hits = fts_hits(conn, cipher, &query, &text_filter)?;
            let mut entries_by_id: HashMap<Uuid, MemoryEntry> = HashMap::new();

            // 1. Lexical leg (FTS5 BM25 under sqlcipher, or encrypted-token rank without sqlcipher)
            let mut lexical: Vec<Uuid> = Vec::with_capacity(text_hits.len());
            for hit in text_hits {
                lexical.push(hit.entry.id);
                entries_by_id.insert(hit.entry.id, hit.entry);
            }

            // 2. Semantic leg: open only the sealed embeddings of the query's model (filters in
            //    SQL), score them, and decrypt the text of the top-K winners alone.
            let mut semantic: Vec<Uuid> = Vec::new();
            if let Some(query) = query_embedding.as_ref() {
                let scored = score_sealed_embeddings(conn, cipher, query, &filter, top_k)?;
                let mut fetch_stmt = conn.prepare(
                    "SELECT id, title_enc, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at
                     FROM memories WHERE id = ?1",
                )?;
                for (id, _sim) in scored {
                    if let std::collections::hash_map::Entry::Vacant(slot) = entries_by_id.entry(id)
                    {
                        let mut r = fetch_stmt.query(params![id.to_string()])?;
                        if let Some(row) = r.next()? {
                            slot.insert(read_memory_row(row, cipher)?);
                        }
                    }
                    // Defense in depth: the hydrated row must still match the filter.
                    let matches = entries_by_id.get(&id).is_some_and(|entry| {
                        filter.domain.is_none_or(|d| d == entry.domain)
                            && filter.trust.is_none_or(|t| t == entry.trust)
                    });
                    if matches {
                        semantic.push(id);
                    }
                }
            }

            // 3. Reciprocal Rank Fusion (RRF), shared with every hybrid search.
            let mut hits: Vec<MemorySearchHit> = rrf_fuse(lexical, semantic)
                .into_iter()
                .filter_map(|fused| {
                    entries_by_id.remove(&fused.key).map(|entry| MemorySearchHit {
                        entry,
                        score: fused.score,
                        bm25_rank: fused.lexical_rank,
                        vector_rank: fused.vector_rank,
                    })
                })
                .collect();
            hits.truncate(limit);
            tx.commit()?;
            Ok(hits)
        })
        .await
    }
}

/// The semantic leg of [`crate::traits::MemoryStore::search_memories_hybrid`]: `(id, cosine)` of the best
/// `top_k` rows embedded by `query.model()`, best first. A row whose sealed embedding does not
/// open under its own row-bound AAD, or whose length differs from the query's, is skipped.
fn score_sealed_embeddings(
    conn: &Connection,
    cipher: &VaultCipher,
    query: &QueryEmbedding,
    filter: &MemoryFilter,
    top_k: usize,
) -> StoreResult<Vec<(Uuid, f64)>> {
    let mut clauses = lifecycle_clauses(filter, "");
    let mut p: Vec<Value> = Vec::new();
    if let Some(domain) = filter.domain {
        clauses.push("domain = ?".to_owned());
        p.push(Value::Text(domain.as_str().to_owned()));
    }
    if let Some(trust) = filter.trust {
        clauses.push("trust = ?".to_owned());
        p.push(Value::Text(trust.as_str().to_owned()));
    }
    if let Some(since) = filter.since {
        clauses.push("created_at >= ?".to_owned());
        p.push(Value::Text(fmt_ts(since)));
    }
    if let Some(until) = filter.until {
        clauses.push("created_at <= ?".to_owned());
        p.push(Value::Text(fmt_ts(until)));
    }
    if let Some(prefix) = filter.exclude_source_ref_prefix.clone() {
        clauses.push(EXCLUDE_SOURCE_REF_CLAUSE.to_owned());
        push_source_ref_prefix(&mut p, prefix);
    }
    score_sealed_rows(conn, cipher, query, EmbeddedTable::Memories, &clauses, p, top_k)
}

/// The semantic leg of every hybrid search: `(id, cosine)` of the best `top_k` rows of `table`
/// embedded by `query.model()` that match `clauses` (SQL with `?` placeholders bound to `p`, in
/// order), best first. At most [`MAX_VECTOR_SCAN_ROWS`] rows are opened, newest first. A row
/// whose sealed embedding does not open under its own row-bound AAD ([`EmbeddedTable::aad`]),
/// whose length differs from the query's, or whose similarity is not above zero and at least
/// `query.min_similarity()`, is skipped. Every opened vector is zeroized when dropped.
pub(super) fn score_sealed_rows(
    conn: &Connection,
    cipher: &VaultCipher,
    query: &QueryEmbedding,
    table: EmbeddedTable,
    clauses: &[String],
    p: Vec<Value>,
    top_k: usize,
) -> StoreResult<Vec<(Uuid, f64)>> {
    let mut sql = format!(
        "SELECT id, domain, trust, embedding_enc FROM {}
         WHERE embedding_enc IS NOT NULL AND embedding_model = ?",
        table.table()
    );
    let mut params: Vec<Value> = Vec::with_capacity(p.len() + 2);
    params.push(Value::Text(query.model().to_owned()));
    params.extend(p);
    for clause in clauses {
        sql.push_str(" AND ");
        sql.push_str(clause);
    }
    sql.push_str(&format!(" ORDER BY {} DESC LIMIT ?", table.scan_order_column()));
    params.push(Value::Integer(limit_to_i64(MAX_VECTOR_SCAN_ROWS)));

    let qvec = query.vector();
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(params.iter()))?;
    let mut scored: Vec<(Uuid, f64)> = Vec::new();
    let mut skipped = 0_usize;
    while let Some(row) = rows.next()? {
        let id_str: String = row.get(0)?;
        let domain: String = row.get(1)?;
        let trust: String = row.get(2)?;
        let mut blob: Vec<u8> = row.get(3)?;
        let aad = table.aad(&id_str, &domain, &trust, query.model());
        let opened = open_embedding(cipher, &aad, &blob);
        blob.zeroize();
        let Some(emb) = opened.filter(|emb| emb.len() == qvec.len()) else {
            skipped += 1;
            continue;
        };
        let sim = cosine_similarity(qvec, &emb);
        if sim.is_finite() && sim > 0.0 && sim >= query.min_similarity() {
            scored.push((parse_uuid(&id_str)?, sim));
        }
    }
    if skipped > 0 {
        // Counts only: never a row's id or content.
        tracing::debug!(skipped, table = table.table(), "sealed embeddings skipped (model, length or integrity)");
    }
    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    scored.truncate(top_k);
    Ok(scored)
}

/// The body of [`crate::traits::MemoryStore::search_memories_fts`] on `conn`: also the lexical leg of
/// [`crate::traits::MemoryStore::search_memories_hybrid`], inside the same read transaction as its semantic leg.
fn fts_hits(
    conn: &Connection,
    cipher: &VaultCipher,
    query: &str,
    filter: &MemoryFilter,
) -> StoreResult<Vec<MemorySearchHit>> {
    #[cfg(feature = "sqlcipher")]
    {
        let fts_query = sanitize_fts_query(query);
        if fts_query.is_empty() {
            return Ok(Vec::new());
        }
        let filter = filter.clone();
        {
            let mut sql = String::from(
                "SELECT m.id, m.title_enc, m.content_enc, m.domain, m.trust, m.source_refs_json, m.embedding, m.created_at, m.updated_at, bm25(memories_fts) AS rank_score
                 FROM memories_fts
                 JOIN memories m ON m.rowid = memories_fts.rowid
                 WHERE memories_fts MATCH ?",
            );
            let mut p: Vec<Value> = vec![Value::Text(fts_query)];

            for clause in lifecycle_clauses(&filter, "m.") {
                sql.push_str(" AND ");
                sql.push_str(&clause);
            }
            if let Some(domain) = filter.domain {
                sql.push_str(" AND m.domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                sql.push_str(" AND m.trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if let Some(since) = filter.since {
                sql.push_str(" AND m.created_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                sql.push_str(" AND m.created_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
            }
            if let Some(prefix) = filter.exclude_source_ref_prefix {
                sql.push_str(" AND ");
                sql.push_str(EXCLUDE_SOURCE_REF_CLAUSE_M);
                push_source_ref_prefix(&mut p, prefix);
            }
            sql.push_str(" ORDER BY rank_score ASC");
            let limit = filter.limit.unwrap_or(20);
            sql.push_str(" LIMIT ?");
            p.push(Value::Integer(limit_to_i64(limit)));

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut hits = Vec::new();
            let mut idx = 1_usize;
            while let Some(row) = rows.next()? {
                let entry = read_memory_row(row, cipher)?;
                let bm25_raw: f64 = row.get(9)?;
                hits.push(MemorySearchHit {
                    entry,
                    score: -bm25_raw,
                    bm25_rank: Some(idx),
                    vector_rank: None,
                });
                idx += 1;
            }
            Ok(hits)
        }
    }

    #[cfg(not(feature = "sqlcipher"))]
    {
        let query_tokens = tokenize_text(query);
        if query_tokens.is_empty() {
            return Ok(Vec::new());
        }
        let filter = filter.clone();
        let limit = filter.limit.unwrap_or(20);
        {
            let mut sql = String::from(
                "SELECT id, title_enc, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at
                 FROM memories",
            );
            let mut clauses: Vec<String> = lifecycle_clauses(&filter, "");
            let mut p: Vec<Value> = Vec::new();

            if let Some(domain) = filter.domain {
                clauses.push("domain = ?".to_owned());
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                clauses.push("trust = ?".to_owned());
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if let Some(since) = filter.since {
                clauses.push("created_at >= ?".to_owned());
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                clauses.push("created_at <= ?".to_owned());
                p.push(Value::Text(fmt_ts(until)));
            }
            if let Some(prefix) = filter.exclude_source_ref_prefix {
                clauses.push(EXCLUDE_SOURCE_REF_CLAUSE.to_owned());
                push_source_ref_prefix(&mut p, prefix);
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut scored: Vec<(MemoryEntry, f64)> = Vec::new();
            while let Some(row) = rows.next()? {
                let entry = read_memory_row(row, cipher)?;
                if let Some(score) = score_decrypted_memory_tokens(&entry, &query_tokens) {
                    scored.push((entry, score));
                }
            }
            scored.sort_by(|a, b| b.1.total_cmp(&a.1));
            scored.truncate(limit);

            Ok(scored
                .into_iter()
                .enumerate()
                .map(|(idx, (entry, score))| MemorySearchHit {
                    entry,
                    score,
                    bm25_rank: Some(idx + 1),
                    vector_rank: None,
                })
                .collect())
        }
    }}
