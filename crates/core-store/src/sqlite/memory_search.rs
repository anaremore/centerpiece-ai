use std::collections::HashMap;

use chrono::{DateTime, Utc};
use core_types::{MemoryEntry, TrustTaint};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, TransactionBehavior};
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::fusion::{
    memory_source_key, mmr_rerank, rrf_fuse, FusedRank, MmrCandidate, MAX_CHUNKS_PER_SOURCE,
    MMR_LAMBDA,
};
use crate::salient;
use crate::traits::{MemoryFilter, MemorySearchHit, QueryEmbedding};

use super::memories::{
    lifecycle_clauses, push_source_ref_prefix, push_source_ref_prefixes_clause, read_memory_row,
    EXCLUDE_SOURCE_REF_CLAUSE, EXCLUDE_SOURCE_REF_CLAUSE_M, INCLUDE_SOURCE_REF_CLAUSE,
    INCLUDE_SOURCE_REF_CLAUSE_M,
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

/// Builds an FTS5 match clause for one normalized token, safely double-quoted and expanded with
/// its morphological stem (plus legacy `-s` singular and silent-`e` `-i*` participle prefix) so
/// SQLCipher FTS5 candidate scans rescue English inflections (`ADR-065`).
#[cfg(any(test, feature = "sqlcipher"))]
pub(super) fn fts_token_expr(tok: &str) -> String {
    let clean = tok.replace('"', "");
    if clean.is_empty() {
        return String::new();
    }
    let stem = salient::stem_token(&clean);
    let legacy = salient::legacy_singular(&clean);
    let mut terms = vec![format!("\"{clean}\"")];
    if stem != clean && !stem.is_empty() {
        terms.push(format!("\"{stem}\""));
    }
    if legacy != clean && legacy != stem && !legacy.is_empty() {
        terms.push(format!("\"{legacy}\""));
    }
    if stem.len() >= salient::MIN_SALIENT_LEN && stem.bytes().all(|b| b.is_ascii_alphabetic()) {
        // Emit bare `"stem"*` only when stemming actually shortened a longer word (`len >= 5`),
        // avoiding short-word prefix over-matching (`car`→`card`, `tax`→`taxonomy`, `art`→`article`)
        // since FTS5's `porter unicode61` tokenizer already covers regular inflections.
        if stem != clean && stem.len() >= 5 {
            terms.push(format!("\"{stem}\"*"));
        }
        if let Some(y_base) = stem.strip_suffix('y') {
            if y_base.len() >= 2 {
                terms.push(format!("\"{y_base}ie\"*"));
            }
        }
        if let Some(e_base) = stem.strip_suffix('e') {
            if e_base.len() >= 3 && !e_base.ends_with('e') {
                terms.push(format!("\"{e_base}i\"*"));
            }
        }
    }
    if terms.len() == 1 {
        terms.remove(0)
    } else {
        format!("({})", terms.join(" OR "))
    }
}

/// Replaces non-alphanumeric/non-underscore separators with spaces, quotes each token (expanding
/// morphological stems inside parenthesized `OR` groups), and joins token groups with explicit
/// `AND` so punctuated and multi-word queries (`self-hosted`, `2026-12-03`, `401k allergies`,
/// `café allergies`) are valid SQLite FTS5 syntax while blocking operator injection.
#[cfg(any(test, feature = "sqlcipher"))]
pub(super) fn sanitize_fts_query(query: &str) -> String {
    tokenize_text(query)
        .into_iter()
        .map(|tok| fts_token_expr(&tok))
        .filter(|expr| !expr.is_empty())
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// Joins salient token expressions with `OR` for `search_memories_salient`'s FTS5 candidate scan.
#[cfg(any(test, feature = "sqlcipher"))]
pub(super) fn sanitize_salient_fts_query(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|tok| fts_token_expr(tok))
        .filter(|expr| !expr.is_empty())
        .collect::<Vec<_>>()
        .join(" OR ")
}

/// FTS5's `porter` tokenizer stems even three-letter words (`bus` is indexed as `bu`, `gas` as
/// `ga`), so a query token of one or two letters also hits words it is only the start of. Such a
/// token must really occur in the entry, as in a build without FTS5.
#[cfg(any(test, feature = "sqlcipher"))]
pub(super) fn is_short_token(tok: &str) -> bool {
    tok.len() <= 2 && tok.bytes().all(|b| b.is_ascii_alphabetic())
}

/// Whether each of the short query tokens is a word of `text`. Words end where FTS5 ends them (also
/// at `_`), and one with an accent (`la` finds `là`) is left to FTS5, which folds it.
#[cfg(any(test, feature = "sqlcipher"))]
pub(super) fn short_tokens_match(text: &str, short_tokens: &[&String]) -> bool {
    let words: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
        .collect();
    short_tokens.iter().all(|tok| {
        words.iter().any(|word| {
            salient::same_word(word, tok)
                || (!word.is_ascii() && word.chars().count() == tok.len())
        })
    })
}

#[cfg(not(feature = "sqlcipher"))]
fn entry_matches_all_tokens(entry: &MemoryEntry, query_tokens: &[String]) -> Option<f64> {
    if query_tokens.is_empty() {
        return None;
    }
    let title_tokens = tokenize_text(&entry.title);
    let body_tokens = tokenize_text(&entry.content);

    let mut total_score = 0.0_f64;
    for qtok in query_tokens {
        let title_hits = title_tokens
            .iter()
            .filter(|t| salient::same_word(t, qtok))
            .count();
        let body_hits = body_tokens
            .iter()
            .filter(|t| salient::same_word(t, qtok))
            .count();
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
            let tx = conn.unchecked_transaction()?;
            let hits = if filter.trust.is_some() {
                search_memories_salient_single_trust(&tx, cipher, &tokens, need, &filter, limit)?
            } else {
                // Tier A trust isolation (ADR-065): run TrustedUser and UntrustedExternal legs
                // independently inside one WAL snapshot so untrusted chunks never crowd out
                // TrustedUser memories in SQL, scoring, or MMR.
                let trusted_filter = MemoryFilter {
                    trust: Some(TrustTaint::TrustedUser),
                    ..filter.clone()
                };
                let mut combined = search_memories_salient_single_trust(
                    &tx,
                    cipher,
                    &tokens,
                    need,
                    &trusted_filter,
                    limit,
                )?;
                let remaining = limit.saturating_sub(combined.len());
                if remaining > 0 {
                    let untrusted_filter = MemoryFilter {
                        trust: Some(TrustTaint::UntrustedExternal),
                        ..filter
                    };
                    let untrusted = search_memories_salient_single_trust(
                        &tx,
                        cipher,
                        &tokens,
                        need,
                        &untrusted_filter,
                        remaining,
                    )?;
                    combined.extend(untrusted);
                }
                combined
            };
            tx.commit()?;
            Ok(hits)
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
        if limit == 0 {
            return Ok(Vec::new());
        }
        let top_k = limit.saturating_mul(3).max(50);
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
            let hits = if filter.trust.is_some() {
                search_memories_hybrid_single_trust(
                    &tx,
                    cipher,
                    &query,
                    query_embedding.as_ref(),
                    &filter,
                    limit,
                    top_k,
                )?
            } else {
                // Tier A monotonicity & trust isolation (ADR-065): run TrustedUser and
                // UntrustedExternal legs completely independently (SQL top-K, RRF, MMR similarity
                // penalties, and per-source caps) inside the same WAL snapshot. UntrustedExternal
                // documents can NEVER demote, displace, or alter the MMR penalty of TrustedUser
                // records.
                let trusted_filter = MemoryFilter {
                    trust: Some(TrustTaint::TrustedUser),
                    ..filter.clone()
                };
                let mut combined = search_memories_hybrid_single_trust(
                    &tx,
                    cipher,
                    &query,
                    query_embedding.as_ref(),
                    &trusted_filter,
                    limit,
                    top_k,
                )?;
                let remaining = limit.saturating_sub(combined.len());
                if remaining > 0 {
                    let untrusted_filter = MemoryFilter {
                        trust: Some(TrustTaint::UntrustedExternal),
                        ..filter
                    };
                    let untrusted = search_memories_hybrid_single_trust(
                        &tx,
                        cipher,
                        &query,
                        query_embedding.as_ref(),
                        &untrusted_filter,
                        remaining,
                        top_k,
                    )?;
                    combined.extend(untrusted);
                }
                combined
            };
            tx.commit()?;
            Ok(hits)
        })
        .await
    }
}

/// Salient-token search for one trust leg, followed by post-scoring MMR diversity and strict
/// per-source capping (`ADR-065`).
fn search_memories_salient_single_trust(
    conn: &Connection,
    cipher: &VaultCipher,
    tokens: &[String],
    need: usize,
    filter: &MemoryFilter,
    limit: usize,
) -> StoreResult<Vec<MemorySearchHit>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    #[cfg(feature = "sqlcipher")]
    let (mut sql, mut p) = {
        // `OR` instead of FTS5's implicit `AND`, with stem-expanded quoted terms.
        let fts_query = sanitize_salient_fts_query(tokens);
        if fts_query.is_empty() {
            return Ok(Vec::new());
        }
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
    for clause in lifecycle_clauses(filter, "m.") {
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
    if let Some(prefix) = filter.source_ref_prefix.as_ref() {
        sql.push_str(" AND ");
        sql.push_str(INCLUDE_SOURCE_REF_CLAUSE_M);
        push_source_ref_prefix(&mut p, prefix.clone());
    }
    if let Some(clause) =
        push_source_ref_prefixes_clause("m.", &filter.source_ref_prefixes, &mut p)
    {
        sql.push_str(" AND ");
        sql.push_str(&clause);
    }
    if let Some(prefix) = filter.exclude_source_ref_prefix.as_ref() {
        sql.push_str(" AND ");
        sql.push_str(EXCLUDE_SOURCE_REF_CLAUSE_M);
        push_source_ref_prefix(&mut p, prefix.clone());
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
        for tok in tokens {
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
    scored.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then(b.2.cmp(&a.2))
            .then_with(|| b.0.updated_at.cmp(&a.0.updated_at))
            .then_with(|| a.0.id.cmp(&b.0.id))
    });
    if scored.is_empty() {
        return Ok(Vec::new());
    }

    let pool_cap = limit.saturating_mul(5).max(50);
    scored.truncate(pool_cap);

    let mut by_id: HashMap<Uuid, (MemoryEntry, f64)> = HashMap::with_capacity(scored.len());
    let mut candidates: Vec<MmrCandidate<'_, Uuid>> = Vec::with_capacity(scored.len());
    for (idx, (entry, matched, weight)) in scored.into_iter().enumerate() {
        let score = (matched * 1_000 + weight) as f64;
        let mmr_tokens =
            salient::stemmed_salient_tokens(&format!("{} {}", entry.title, entry.content));
        let source_key = memory_source_key(&entry.source_refs);
        let id = entry.id;
        by_id.insert(id, (entry, score));
        candidates.push(MmrCandidate {
            key: id,
            score,
            lexical_rank: Some(idx + 1),
            embedding: None,
            tokens: mmr_tokens,
            source_key,
        });
    }

    let selected = mmr_rerank(&candidates, limit, MMR_LAMBDA, MAX_CHUNKS_PER_SOURCE);
    Ok(selected
        .into_iter()
        .enumerate()
        .filter_map(|(idx, id)| {
            by_id.remove(&id).map(|(entry, score)| MemorySearchHit {
                entry,
                score,
                bm25_rank: Some(idx + 1),
                vector_rank: None,
            })
        })
        .collect())
}

/// Hybrid recall (lexical + semantic RRF, evergreen `1.0`, post-RRF MMR diversity & per-source
/// cap) for one trust leg inside an open WAL read transaction (`ADR-065`).
fn search_memories_hybrid_single_trust(
    conn: &Connection,
    cipher: &VaultCipher,
    query: &str,
    query_embedding: Option<&QueryEmbedding>,
    filter: &MemoryFilter,
    limit: usize,
    top_k: usize,
) -> StoreResult<Vec<MemorySearchHit>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut text_filter = filter.clone();
    text_filter.limit = Some(top_k);
    let text_hits = fts_hits(conn, cipher, query, &text_filter)?;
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
    if let Some(q) = query_embedding {
        let scored = score_sealed_embeddings(conn, cipher, q, filter, top_k)?;
        let mut fetch_stmt = conn.prepare(
            "SELECT id, title_enc, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at
             FROM memories WHERE id = ?1",
        )?;
        for (id, _sim) in scored {
            if let std::collections::hash_map::Entry::Vacant(slot) = entries_by_id.entry(id) {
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

    // 3. Reciprocal Rank Fusion (evergreen: 1.0 decay for durable memories).
    let fused = rrf_fuse(lexical, semantic);
    if fused.is_empty() {
        return Ok(Vec::new());
    }

    // 4. Open sealed embeddings for the fused candidates (zeroized on drop) when a query model is
    //    active, so MMR compares cosine similarity where available and Jaccard otherwise.
    let candidate_ids: Vec<Uuid> = fused.iter().map(|f| f.key).collect();
    let embeddings = match query_embedding {
        Some(q) => {
            load_candidate_embeddings(conn, cipher, EmbeddedTable::Memories, q.model(), &candidate_ids)?
        }
        None => HashMap::new(),
    };

    let mut fused_by_id: HashMap<Uuid, FusedRank<Uuid>> = HashMap::with_capacity(fused.len());
    let mut mmr_candidates: Vec<MmrCandidate<'_, Uuid>> = Vec::with_capacity(fused.len());
    for f in fused {
        if let Some(entry) = entries_by_id.get(&f.key) {
            let mmr_tokens =
                salient::stemmed_salient_tokens(&format!("{} {}", entry.title, entry.content));
            let source_key = memory_source_key(&entry.source_refs);
            let embedding = embeddings.get(&f.key).map(|v| v.as_slice());
            mmr_candidates.push(MmrCandidate {
                key: f.key,
                score: f.score,
                lexical_rank: f.lexical_rank,
                embedding,
                tokens: mmr_tokens,
                source_key,
            });
            fused_by_id.insert(f.key, f);
        }
    }

    // 5. Post-RRF MMR diversity & strict per-source crowding cap.
    let selected = mmr_rerank(&mmr_candidates, limit, MMR_LAMBDA, MAX_CHUNKS_PER_SOURCE);
    let hits = selected
        .into_iter()
        .filter_map(|id| {
            let entry = entries_by_id.remove(&id)?;
            let f = fused_by_id.remove(&id)?;
            Some(MemorySearchHit {
                entry,
                score: f.score,
                bm25_rank: f.lexical_rank,
                vector_rank: f.vector_rank,
            })
        })
        .collect();
    Ok(hits)
}

/// Opens sealed embeddings for a bounded set of candidate row `ids` under `model` (checking each
/// row's AAD and zeroizing encrypted blobs immediately). Every opened vector is wrapped in
/// [`Zeroizing`] and cleared from RAM on drop.
pub(super) fn load_candidate_embeddings(
    conn: &Connection,
    cipher: &VaultCipher,
    table: EmbeddedTable,
    model: &str,
    ids: &[Uuid],
) -> StoreResult<HashMap<Uuid, Zeroizing<Vec<f32>>>> {
    let mut out = HashMap::new();
    if ids.is_empty() || !is_valid_embedding_model(model) {
        return Ok(out);
    }
    let sql = format!(
        "SELECT domain, trust, embedding_enc FROM {}
         WHERE id = ?1 AND embedding_enc IS NOT NULL AND embedding_model = ?2",
        table.table()
    );
    let mut stmt = conn.prepare(&sql)?;
    for &id in ids {
        let id_str = id.to_string();
        let row: Option<(String, String, Vec<u8>)> = stmt
            .query_row(params![&id_str, model], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        if let Some((domain, trust, mut blob)) = row {
            let aad = table.aad(&id_str, &domain, &trust, model);
            let opened = open_embedding(cipher, &aad, &blob);
            blob.zeroize();
            if let Some(emb) = opened {
                out.insert(id, emb);
            }
        }
    }
    Ok(out)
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
    if let Some(prefix) = filter.source_ref_prefix.clone() {
        clauses.push(INCLUDE_SOURCE_REF_CLAUSE.to_owned());
        push_source_ref_prefix(&mut p, prefix);
    }
    if let Some(clause) =
        push_source_ref_prefixes_clause("memories.", &filter.source_ref_prefixes, &mut p)
    {
        clauses.push(clause);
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
        let query_tokens = tokenize_text(query);
        let short_tokens: Vec<&String> =
            query_tokens.iter().filter(|tok| is_short_token(tok)).collect();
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
            if let Some(prefix) = filter.source_ref_prefix {
                sql.push_str(" AND ");
                sql.push_str(INCLUDE_SOURCE_REF_CLAUSE_M);
                push_source_ref_prefix(&mut p, prefix);
            }
            if let Some(clause) =
                push_source_ref_prefixes_clause("m.", &filter.source_ref_prefixes, &mut p)
            {
                sql.push_str(" AND ");
                sql.push_str(&clause);
            }
            if let Some(prefix) = filter.exclude_source_ref_prefix {
                sql.push_str(" AND ");
                sql.push_str(EXCLUDE_SOURCE_REF_CLAUSE_M);
                push_source_ref_prefix(&mut p, prefix);
            }
            sql.push_str(" ORDER BY rank_score ASC, m.updated_at DESC, m.id ASC");
            let limit = filter.limit.unwrap_or(20);
            // With a short token the limit counts only the rows kept below, or stem lookalikes
            // (`his` for `hi`) could fill it and hide the real hits.
            if short_tokens.is_empty() {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut hits = Vec::new();
            let mut idx = 1_usize;
            while hits.len() < limit {
                let Some(row) = rows.next()? else { break };
                let entry = read_memory_row(row, cipher)?;
                if !short_tokens.is_empty() {
                    let text = format!("{} {}", entry.title, entry.content);
                    if !short_tokens_match(&text, &short_tokens) {
                        continue;
                    }
                }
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
            if let Some(prefix) = filter.source_ref_prefix {
                clauses.push(INCLUDE_SOURCE_REF_CLAUSE.to_owned());
                push_source_ref_prefix(&mut p, prefix);
            }
            if let Some(clause) =
                push_source_ref_prefixes_clause("memories.", &filter.source_ref_prefixes, &mut p)
            {
                clauses.push(clause);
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
                if let Some(score) = entry_matches_all_tokens(&entry, &query_tokens) {
                    scored.push((entry, score));
                }
            }
            scored.sort_by(|a, b| {
                b.1.total_cmp(&a.1)
                    .then_with(|| b.0.updated_at.cmp(&a.0.updated_at))
                    .then_with(|| a.0.id.cmp(&b.0.id))
            });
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
