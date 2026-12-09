//! Issue #100 (`ADR-061`): encrypted local semantic hybrid recall over vault captures and tasks.
//!
//! The same primitives as memories (Issue #41, `ADR-027`), reused rather than copied: the
//! row-bound AEAD seal ([`EmbeddedTable::aad`]), the bounded semantic scan
//! ([`score_sealed_rows`]), the compare-and-set write ([`SqliteStore::write_sealed_embedding`])
//! and Reciprocal Rank Fusion ([`rrf_fuse`]). Every filter (domain, trust, status, window) is a
//! SQL `WHERE` clause, so it applies before any top-K: rows of another trust can never crowd out
//! the rows a caller asked for. Each search runs in one deferred read transaction (one WAL
//! snapshot for both legs and the fetch of the winners), and every semantic winner is re-checked
//! against the filter after it is decrypted.

use std::collections::hash_map::Entry;
use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_types::{DomainTag, RawCapture, TaskItem, TaskStatus, TrustTaint};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection};
use uuid::Uuid;

use crate::crypto::VaultCipher;
use crate::error::StoreResult;
use crate::fusion::{
    capture_source_key, episodic_decay_factor, mmr_rerank, rrf_fuse, task_source_key, FusedRank,
    MmrCandidate, MAX_CHUNKS_PER_SOURCE, MMR_LAMBDA,
};
use crate::salient;
use crate::traits::{
    CaptureSearchFilter, CaptureSearchHit, QueryEmbedding, TaskSearchFilter, TaskSearchHit,
    VaultRecallStore,
};

use super::memory_search::{
    is_valid_embedding, is_valid_embedding_model, load_candidate_embeddings, score_sealed_rows,
    EmbeddedTable,
};
use super::raw_captures::{read_capture_row, CAPTURE_COLUMNS};
use super::tasks::{read_task_row, TASK_COLUMNS};
use super::{fmt_ts, limit_to_i64, SqliteStore};

/// Most captures the lexical leg decrypts and scans per search.
pub const MAX_CAPTURE_LEXICAL_SCAN: usize = 100;
/// Most tasks the lexical leg decrypts and scans per search.
pub const MAX_TASK_LEXICAL_SCAN: usize = 200;
const DEFAULT_LIMIT: usize = 20;

/// `column IN (?, ?, ...)` for `domains`, if any.
fn push_domains(clauses: &mut Vec<String>, p: &mut Vec<Value>, domains: &[DomainTag]) {
    if domains.is_empty() {
        return;
    }
    let marks = vec!["?"; domains.len()].join(", ");
    clauses.push(format!("domain IN ({marks})"));
    p.extend(domains.iter().map(|d| Value::Text(d.as_str().to_owned())));
}

/// The query vector, if it is well formed: a malformed one only turns the semantic leg off.
fn usable(query: Option<&QueryEmbedding>) -> Option<QueryEmbedding> {
    query
        .filter(|q| is_valid_embedding_model(q.model()) && is_valid_embedding(q.vector()))
        .cloned()
}

/// How many results the semantic leg keeps before fusion.
fn semantic_top_k(limit: usize) -> usize {
    limit.saturating_mul(3).max(50)
}

fn open_statuses() -> String {
    format!(
        "status IN ('{}', '{}')",
        TaskStatus::Open.as_str(),
        TaskStatus::InProgress.as_str()
    )
}

/// The clauses both legs of a capture search share, and their parameters.
fn capture_clauses(filter: &CaptureSearchFilter, now: DateTime<Utc>) -> (Vec<String>, Vec<Value>) {
    let mut clauses = vec!["expires_at > ?".to_owned()];
    let mut p = vec![Value::Text(fmt_ts(now))];
    push_domains(&mut clauses, &mut p, &filter.domains);
    if let Some(trust) = filter.trust {
        clauses.push("trust = ?".to_owned());
        p.push(Value::Text(trust.as_str().to_owned()));
    }
    (clauses, p)
}

/// The clauses both legs of a task search share, and their parameters.
fn task_clauses(filter: &TaskSearchFilter) -> (Vec<String>, Vec<Value>) {
    let mut clauses = Vec::new();
    let mut p = Vec::new();
    if filter.open_only {
        clauses.push(open_statuses());
    }
    push_domains(&mut clauses, &mut p, &filter.domains);
    if let Some(trust) = filter.trust {
        clauses.push("trust = ?".to_owned());
        p.push(Value::Text(trust.as_str().to_owned()));
    }
    (clauses, p)
}

fn where_sql(clauses: &[String]) -> String {
    if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    }
}

/// Fetches (decrypts) the rows of the semantic winners `ids` that `found` does not hold yet,
/// never the whole scan, and returns the winners, in order, whose row still satisfies `keep`.
/// The SQL already filtered them in the same read transaction; `keep` re-checks the filter on the
/// decrypted row as defense in depth, so a row can never be returned against its filter.
fn hydrate_semantic<T>(
    conn: &Connection,
    cipher: &VaultCipher,
    sql: &str,
    ids: Vec<Uuid>,
    found: &mut HashMap<Uuid, T>,
    read: impl Fn(&rusqlite::Row<'_>, &VaultCipher) -> StoreResult<T>,
    keep: impl Fn(&T) -> bool,
) -> StoreResult<Vec<Uuid>> {
    let mut stmt = conn.prepare(sql)?;
    let mut kept = Vec::with_capacity(ids.len());
    for id in ids {
        if let Entry::Vacant(slot) = found.entry(id) {
            let mut rows = stmt.query(params![id.to_string()])?;
            if let Some(row) = rows.next()? {
                slot.insert(read(row, cipher)?);
            }
        }
        if found.get(&id).is_some_and(&keep) {
            kept.push(id);
        }
    }
    Ok(kept)
}

fn in_domains(domains: &[DomainTag], domain: DomainTag) -> bool {
    domains.is_empty() || domains.contains(&domain)
}

/// Whether a capture the semantic leg found satisfies `filter` (both legs' clauses and the
/// semantic-only narrowing) at `now`.
pub(super) fn capture_matches(filter: &CaptureSearchFilter, now: DateTime<Utc>, capture: &RawCapture) -> bool {
    capture.expires_at > now
        && filter.trust.is_none_or(|t| t == capture.trust)
        && in_domains(&filter.domains, capture.domain)
        && in_domains(&filter.semantic_domains, capture.domain)
}

/// Whether a task the semantic leg found satisfies `filter`.
pub(super) fn task_matches(filter: &TaskSearchFilter, task: &TaskItem) -> bool {
    filter.trust.is_none_or(|t| t == task.trust)
        && in_domains(&filter.domains, task.domain)
        && in_domains(&filter.semantic_domains, task.domain)
        && (!filter.open_only || matches!(task.status, TaskStatus::Open | TaskStatus::InProgress))
}

fn search_captures(
    conn: &Connection,
    cipher: &VaultCipher,
    tokens: &[String],
    query: Option<&QueryEmbedding>,
    filter: &CaptureSearchFilter,
    now: DateTime<Utc>,
) -> StoreResult<Vec<CaptureSearchHit>> {
    let limit = filter.limit.unwrap_or(DEFAULT_LIMIT);
    if limit == 0 {
        return Ok(Vec::new());
    }
    let top_k = semantic_top_k(limit);
    if filter.trust.is_some() {
        return search_captures_single_trust(conn, cipher, tokens, query, filter, now, limit, top_k);
    }

    // Tier A monotonicity & trust isolation (ADR-065): run TrustedUser and UntrustedExternal legs
    // independently inside one WAL snapshot so untrusted captures never displace or alter the MMR
    // similarity penalty of TrustedUser captures.
    let trusted_filter = CaptureSearchFilter {
        trust: Some(TrustTaint::TrustedUser),
        ..filter.clone()
    };
    let mut combined =
        search_captures_single_trust(conn, cipher, tokens, query, &trusted_filter, now, limit, top_k)?;
    let remaining = limit.saturating_sub(combined.len());
    if remaining > 0 {
        let untrusted_filter = CaptureSearchFilter {
            trust: Some(TrustTaint::UntrustedExternal),
            ..filter.clone()
        };
        let untrusted = search_captures_single_trust(
            conn,
            cipher,
            tokens,
            query,
            &untrusted_filter,
            now,
            remaining,
            top_k,
        )?;
        combined.extend(untrusted);
    }
    Ok(combined)
}

#[allow(clippy::too_many_arguments)]
fn search_captures_single_trust(
    conn: &Connection,
    cipher: &VaultCipher,
    tokens: &[String],
    query: Option<&QueryEmbedding>,
    filter: &CaptureSearchFilter,
    now: DateTime<Utc>,
    limit: usize,
    top_k: usize,
) -> StoreResult<Vec<CaptureSearchHit>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let need = filter.min_overlap.max(1);
    let mut found: HashMap<Uuid, RawCapture> = HashMap::new();

    // 1. Lexical leg: the window's captures, oldest first, that contain enough of the tokens.
    let mut lexical: Vec<Uuid> = Vec::new();
    if !tokens.is_empty() {
        let (mut clauses, mut p) = capture_clauses(filter, now);
        if let Some(since) = filter.lexical_since {
            clauses.push("captured_at >= ?".to_owned());
            p.push(Value::Text(fmt_ts(since)));
        }
        if filter.lexical_unconsolidated_only {
            clauses.push("consolidated = 0".to_owned());
        }
        let sql = format!(
            "SELECT {CAPTURE_COLUMNS} FROM raw_captures{} ORDER BY captured_at ASC, rowid ASC LIMIT ?",
            where_sql(&clauses)
        );
        p.push(Value::Integer(limit_to_i64(MAX_CAPTURE_LEXICAL_SCAN)));
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(params_from_iter(p.iter()))?;
        while let Some(row) = rows.next()? {
            let capture = read_capture_row(row, cipher)?;
            if salient::overlap(tokens, &salient::tokenize(&capture.content)) >= need {
                lexical.push(capture.id);
                found.insert(capture.id, capture);
            }
        }
    }

    // 2. Semantic leg: sealed embeddings of the query's model only, filtered in SQL.
    let mut semantic: Vec<Uuid> = Vec::new();
    if let Some(query) = query {
        let (mut clauses, mut p) = capture_clauses(filter, now);
        push_domains(&mut clauses, &mut p, &filter.semantic_domains);
        let scored = score_sealed_rows(
            conn,
            cipher,
            query,
            EmbeddedTable::Captures,
            &clauses,
            p,
            top_k,
        )?;
        let ids = scored.into_iter().map(|(id, _)| id).collect();
        let sql = format!("SELECT {CAPTURE_COLUMNS} FROM raw_captures WHERE id = ?1");
        semantic = hydrate_semantic(conn, cipher, &sql, ids, &mut found, read_capture_row, |c| {
            capture_matches(filter, now, c)
        })?;
    }

    // 3. Reciprocal Rank Fusion + episodic temporal decay (45-day half-life, ADR-065).
    let fused = rrf_fuse(lexical, semantic);
    if fused.is_empty() {
        return Ok(Vec::new());
    }

    let candidate_ids: Vec<Uuid> = fused.iter().map(|f| f.key).collect();
    let embeddings = match query {
        Some(q) => {
            load_candidate_embeddings(conn, cipher, EmbeddedTable::Captures, q.model(), &candidate_ids)?
        }
        None => HashMap::new(),
    };

    let mut fused_by_id: HashMap<Uuid, (FusedRank<Uuid>, f64)> = HashMap::with_capacity(fused.len());
    let mut mmr_candidates: Vec<MmrCandidate<'_, Uuid>> = Vec::with_capacity(fused.len());
    for f in fused {
        if let Some(capture) = found.get(&f.key) {
            let decayed_score = f.score * episodic_decay_factor(capture.captured_at, now);
            let mmr_tokens = salient::stemmed_salient_tokens(&capture.content);
            let source_key =
                capture_source_key(&capture.source, capture.metadata_json.as_deref());
            let embedding = embeddings.get(&f.key).map(|v| v.as_slice());
            mmr_candidates.push(MmrCandidate {
                key: f.key,
                score: decayed_score,
                lexical_rank: f.lexical_rank,
                embedding,
                tokens: mmr_tokens,
                source_key,
            });
            fused_by_id.insert(f.key, (f, decayed_score));
        }
    }

    // 4. Post-RRF MMR diversity & strict per-source/thread cap. Each hit keeps its stored domain and trust.
    let selected = mmr_rerank(&mmr_candidates, limit, MMR_LAMBDA, MAX_CHUNKS_PER_SOURCE);
    let hits = selected
        .into_iter()
        .filter_map(|id| {
            let capture = found.remove(&id)?;
            let (f, decayed_score) = fused_by_id.remove(&id)?;
            Some(CaptureSearchHit {
                capture,
                score: decayed_score,
                lexical_rank: f.lexical_rank,
                vector_rank: f.vector_rank,
            })
        })
        .collect();
    Ok(hits)
}

fn search_tasks(
    conn: &Connection,
    cipher: &VaultCipher,
    tokens: &[String],
    query: Option<&QueryEmbedding>,
    filter: &TaskSearchFilter,
) -> StoreResult<Vec<TaskSearchHit>> {
    let limit = filter.limit.unwrap_or(DEFAULT_LIMIT);
    if limit == 0 {
        return Ok(Vec::new());
    }
    let top_k = semantic_top_k(limit);
    if filter.trust.is_some() {
        return search_tasks_single_trust(conn, cipher, tokens, query, filter, limit, top_k);
    }

    // Tier A monotonicity & trust isolation (ADR-065): run TrustedUser and UntrustedExternal legs
    // independently inside one WAL snapshot so untrusted tasks never displace or alter the MMR
    // similarity penalty of TrustedUser tasks.
    let trusted_filter = TaskSearchFilter {
        trust: Some(TrustTaint::TrustedUser),
        ..filter.clone()
    };
    let mut combined =
        search_tasks_single_trust(conn, cipher, tokens, query, &trusted_filter, limit, top_k)?;
    let remaining = limit.saturating_sub(combined.len());
    if remaining > 0 {
        let untrusted_filter = TaskSearchFilter {
            trust: Some(TrustTaint::UntrustedExternal),
            ..filter.clone()
        };
        let untrusted = search_tasks_single_trust(
            conn,
            cipher,
            tokens,
            query,
            &untrusted_filter,
            remaining,
            top_k,
        )?;
        combined.extend(untrusted);
    }
    Ok(combined)
}

fn search_tasks_single_trust(
    conn: &Connection,
    cipher: &VaultCipher,
    tokens: &[String],
    query: Option<&QueryEmbedding>,
    filter: &TaskSearchFilter,
    limit: usize,
    top_k: usize,
) -> StoreResult<Vec<TaskSearchHit>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let need = filter.min_overlap.max(1);
    let mut found: HashMap<Uuid, TaskItem> = HashMap::new();

    // 1. Lexical leg: titles, by priority then age, as the task list shows them.
    let mut lexical: Vec<Uuid> = Vec::new();
    if !tokens.is_empty() {
        let (clauses, mut p) = task_clauses(filter);
        let sql = format!(
            "SELECT {TASK_COLUMNS} FROM tasks{} ORDER BY priority DESC, created_at ASC LIMIT ?",
            where_sql(&clauses)
        );
        p.push(Value::Integer(limit_to_i64(MAX_TASK_LEXICAL_SCAN)));
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query(params_from_iter(p.iter()))?;
        while let Some(row) = rows.next()? {
            let task = read_task_row(row, cipher)?;
            if salient::overlap(tokens, &salient::tokenize(&task.title)) >= need {
                lexical.push(task.id);
                found.insert(task.id, task);
            }
        }
    }

    // 2. Semantic leg.
    let mut semantic: Vec<Uuid> = Vec::new();
    if let Some(query) = query {
        let (mut clauses, mut p) = task_clauses(filter);
        push_domains(&mut clauses, &mut p, &filter.semantic_domains);
        let scored = score_sealed_rows(
            conn,
            cipher,
            query,
            EmbeddedTable::Tasks,
            &clauses,
            p,
            top_k,
        )?;
        let ids = scored.into_iter().map(|(id, _)| id).collect();
        let sql = format!("SELECT {TASK_COLUMNS} FROM tasks WHERE id = ?1");
        semantic = hydrate_semantic(conn, cipher, &sql, ids, &mut found, read_task_row, |t| {
            task_matches(filter, t)
        })?;
    }

    // 3. Reciprocal Rank Fusion (evergreen: 1.0 decay for durable tasks).
    let fused = rrf_fuse(lexical, semantic);
    if fused.is_empty() {
        return Ok(Vec::new());
    }

    let candidate_ids: Vec<Uuid> = fused.iter().map(|f| f.key).collect();
    let embeddings = match query {
        Some(q) => {
            load_candidate_embeddings(conn, cipher, EmbeddedTable::Tasks, q.model(), &candidate_ids)?
        }
        None => HashMap::new(),
    };

    let mut fused_by_id: HashMap<Uuid, FusedRank<Uuid>> = HashMap::with_capacity(fused.len());
    let mut mmr_candidates: Vec<MmrCandidate<'_, Uuid>> = Vec::with_capacity(fused.len());
    for f in fused {
        if let Some(task) = found.get(&f.key) {
            let text = match task.notes.as_deref() {
                Some(notes) => format!("{} {notes}", task.title),
                None => task.title.clone(),
            };
            let mmr_tokens = salient::stemmed_salient_tokens(&text);
            let source_key = task_source_key(task.source_ref.as_deref());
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

    // 4. Post-RRF MMR diversity & strict per-source cap (evergreen).
    let selected = mmr_rerank(&mmr_candidates, limit, MMR_LAMBDA, MAX_CHUNKS_PER_SOURCE);
    let hits = selected
        .into_iter()
        .filter_map(|id| {
            let task = found.remove(&id)?;
            let f = fused_by_id.remove(&id)?;
            Some(TaskSearchHit {
                task,
                score: f.score,
                lexical_rank: f.lexical_rank,
                vector_rank: f.vector_rank,
            })
        })
        .collect();
    Ok(hits)
}

/// `embedding_enc` missing, or made by another model.
const UNEMBEDDED_CLAUSE: &str =
    "(embedding_enc IS NULL OR embedding_model IS NULL OR embedding_model <> ?)";

#[async_trait]
impl VaultRecallStore for SqliteStore {
    async fn search_captures_hybrid(
        &self,
        tokens: &[String],
        query_embedding: Option<&QueryEmbedding>,
        filter: &CaptureSearchFilter,
    ) -> StoreResult<Vec<CaptureSearchHit>> {
        let tokens = tokens.to_vec();
        let query = usable(query_embedding);
        let filter = filter.clone();
        let now = Utc::now();
        self.with_reader(move |conn, cipher| {
            // Issue #100 review: both legs and the fetch of the winners read one WAL snapshot.
            let tx = conn.unchecked_transaction()?;
            let hits = search_captures(&tx, cipher, &tokens, query.as_ref(), &filter, now)?;
            tx.commit()?;
            Ok(hits)
        })
        .await
    }

    async fn search_tasks_hybrid(
        &self,
        tokens: &[String],
        query_embedding: Option<&QueryEmbedding>,
        filter: &TaskSearchFilter,
    ) -> StoreResult<Vec<TaskSearchHit>> {
        let tokens = tokens.to_vec();
        let query = usable(query_embedding);
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let tx = conn.unchecked_transaction()?;
            let hits = search_tasks(&tx, cipher, &tokens, query.as_ref(), &filter)?;
            tx.commit()?;
            Ok(hits)
        })
        .await
    }

    async fn set_capture_embedding(&self, id: Uuid, model: &str, embedding: &[f32]) -> StoreResult<bool> {
        self.write_sealed_embedding(EmbeddedTable::Captures, id, model, embedding, None)
            .await
    }

    async fn set_task_embedding_if_unchanged(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
        expected_updated_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        self.write_sealed_embedding(
            EmbeddedTable::Tasks,
            id,
            model,
            embedding,
            Some(expected_updated_at),
        )
        .await
    }

    async fn list_unembedded_captures(&self, model: &str, limit: usize) -> StoreResult<Vec<RawCapture>> {
        if limit == 0 || !is_valid_embedding_model(model) {
            return Ok(Vec::new());
        }
        let model = model.to_owned();
        let now = Utc::now();
        self.with_reader(move |conn, cipher| {
            let sql = format!(
                "SELECT {CAPTURE_COLUMNS} FROM raw_captures
                 WHERE expires_at > ?1 AND {}
                 ORDER BY captured_at DESC, rowid DESC LIMIT ?3",
                UNEMBEDDED_CLAUSE.replace('?', "?2")
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params![fmt_ts(now), model, limit_to_i64(limit)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_capture_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn list_unembedded_tasks(&self, model: &str, limit: usize) -> StoreResult<Vec<TaskItem>> {
        if limit == 0 || !is_valid_embedding_model(model) {
            return Ok(Vec::new());
        }
        let model = model.to_owned();
        self.with_reader(move |conn, cipher| {
            let sql = format!(
                "SELECT {TASK_COLUMNS} FROM tasks
                 WHERE {} AND {}
                 ORDER BY updated_at DESC, rowid DESC LIMIT ?2",
                open_statuses(),
                UNEMBEDDED_CLAUSE.replace('?', "?1")
            );
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params![model, limit_to_i64(limit)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_task_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }
}
