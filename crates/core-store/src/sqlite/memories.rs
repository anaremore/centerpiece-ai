use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_types::lifecycle::{
    ConflictKind, ConflictResolution, ConflictStatus, FactKey, SupersessionWitness,
};
use core_types::{MemoryEntry, TrustTaint};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, OptionalExtension, Row, Transaction, TransactionBehavior};
use uuid::Uuid;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::traits::{
    ConflictResolveOutcome, JudgedConflictOutcome, JudgedMemoryRef, MemoryConflict, MemoryFilter,
    MemoryLifecycle, MemorySearchHit, MemoryStore, QueryEmbedding, RememberOutcome,
};

use super::memory_search::{is_valid_embedding_model, EmbeddedTable};
use super::{fmt_ts, limit_to_i64, parse_domain, parse_ts, parse_trust, parse_uuid, SqliteStore};

pub(super) fn read_memory_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<MemoryEntry> {
    let id_str: String = row.get(0)?;
    let title_enc: Vec<u8> = row.get(1)?;
    let content_enc: Vec<u8> = row.get(2)?;
    let domain_str: String = row.get(3)?;
    let trust_str: String = row.get(4)?;
    let source_refs_json: String = row.get(5)?;
    // Column 6 is the legacy plaintext `embedding`, always `NULL` since migration 11.
    let created_at_str: String = row.get(7)?;
    let updated_at_str: String = row.get(8)?;

    let title = cipher.decrypt_str(
        &format!("memories:title:{id_str}:{domain_str}:{trust_str}"),
        &title_enc,
    )?;
    let content = cipher.decrypt_str(
        &format!("memories:content:{id_str}:{domain_str}:{trust_str}"),
        &content_enc,
    )?;
    let source_refs: Vec<String> = serde_json::from_str(&source_refs_json)?;

    Ok(MemoryEntry {
        id: parse_uuid(&id_str)?,
        title,
        content,
        domain: parse_domain(&domain_str)?,
        trust: parse_trust(&trust_str)?,
        source_refs,
        embedding: None,
        created_at: parse_ts(&created_at_str)?,
        updated_at: parse_ts(&updated_at_str)?,
    })
}

#[async_trait]
impl MemoryStore for SqliteStore {
    async fn upsert_memory(&self, entry: &MemoryEntry) -> StoreResult<()> {
        let entry = entry.clone();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            upsert_memory_tx(&tx, cipher, &entry)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn get_memory(&self, id: Uuid) -> StoreResult<Option<MemoryEntry>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, title_enc, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at
                 FROM memories WHERE id = ?1",
            )?;
            let mut rows = stmt.query(params![id.to_string()])?;
            match rows.next()? {
                None => Ok(None),
                Some(row) => Ok(Some(read_memory_row(row, cipher)?)),
            }
        })
        .await
    }

    async fn delete_memory(&self, id: Uuid) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed =
                conn.execute("DELETE FROM memories WHERE id = ?1", params![id.to_string()])?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_memories(&self, filter: &MemoryFilter) -> StoreResult<Vec<MemoryEntry>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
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
            sql.push_str(" ORDER BY created_at DESC");
            if let Some(limit) = filter.limit {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_memory_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn search_memories_fts(
        &self,
        query: &str,
        filter: &MemoryFilter,
    ) -> StoreResult<Vec<MemorySearchHit>> {
        self.search_memories_fts_inner(query, filter).await
    }

    async fn search_memories_salient(
        &self,
        query: &str,
        filter: &MemoryFilter,
    ) -> StoreResult<Vec<MemorySearchHit>> {
        self.search_memories_salient_inner(query, filter).await
    }

    async fn search_memories_hybrid(
        &self,
        query: &str,
        query_embedding: Option<&QueryEmbedding>,
        filter: &MemoryFilter,
    ) -> StoreResult<Vec<MemorySearchHit>> {
        self.search_memories_hybrid_inner(query, query_embedding, filter)
            .await
    }

    async fn set_memory_embedding(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
    ) -> StoreResult<bool> {
        self.write_sealed_embedding(EmbeddedTable::Memories, id, model, embedding, None).await
    }

    async fn set_memory_embedding_if_unchanged(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
        expected_updated_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        self.write_sealed_embedding(EmbeddedTable::Memories, id, model, embedding, Some(expected_updated_at))
            .await
    }

    async fn list_unembedded_memories(
        &self,
        model: &str,
        limit: usize,
    ) -> StoreResult<Vec<MemoryEntry>> {
        if limit == 0 || !is_valid_embedding_model(model) {
            return Ok(Vec::new());
        }
        let model = model.to_owned();
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, title_enc, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at
                 FROM memories
                 WHERE superseded_by IS NULL AND archived_at IS NULL
                   AND (embedding_enc IS NULL OR embedding_model IS NULL OR embedding_model <> ?1)
                 ORDER BY created_at DESC LIMIT ?2",
            )?;
            let mut rows = stmt.query(params![model, limit_to_i64(limit)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_memory_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn remember_memory(&self, entry: &MemoryEntry, key: &FactKey) -> StoreResult<RememberOutcome> {
        let entry = entry.clone();
        let key = key.clone();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let outcome =
                crate::memory_lifecycle::remember_memory_tx(&tx, cipher, &entry, &key, Utc::now())?;
            tx.commit()?;
            Ok(outcome)
        })
        .await
    }

    async fn supersede_memory(&self, witness: SupersessionWitness, at: DateTime<Utc>) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let done = crate::memory_lifecycle::apply_supersession_tx(&tx, witness, at)?;
            tx.commit()?;
            Ok(done)
        })
        .await
    }

    async fn archive_memory(&self, id: Uuid, at: DateTime<Utc>) -> StoreResult<Option<MemoryLifecycle>> {
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = tx.execute(
                "UPDATE memories SET archived_at = COALESCE(archived_at, ?2) WHERE id = ?1",
                params![id.to_string(), fmt_ts(at)],
            )?;
            let life = if changed == 0 {
                None
            } else {
                crate::memory_lifecycle::read_lifecycle(&tx, id)?
            };
            tx.commit()?;
            Ok(life)
        })
        .await
    }

    async fn restore_memory(&self, id: Uuid) -> StoreResult<Option<MemoryLifecycle>> {
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = tx.execute(
                "UPDATE memories SET archived_at = NULL, superseded_by = NULL, superseded_at = NULL
                 WHERE id = ?1",
                params![id.to_string()],
            )?;
            let life = if changed == 0 {
                None
            } else {
                crate::memory_lifecycle::read_lifecycle(&tx, id)?
            };
            tx.commit()?;
            Ok(life)
        })
        .await
    }

    async fn memory_lifecycles(&self, ids: &[Uuid]) -> StoreResult<HashMap<Uuid, MemoryLifecycle>> {
        let ids = ids.to_vec();
        self.with_reader(move |conn, _| {
            let mut out = HashMap::with_capacity(ids.len());
            for id in ids {
                if let Some(life) = crate::memory_lifecycle::read_lifecycle(conn, id)? {
                    out.insert(id, life);
                }
            }
            Ok(out)
        })
        .await
    }

    async fn list_memory_conflicts(
        &self,
        status: Option<ConflictStatus>,
        limit: usize,
    ) -> StoreResult<Vec<MemoryConflict>> {
        self.with_reader(move |conn, _| {
            crate::memory_lifecycle::list_conflicts(conn, status, limit)
        })
        .await
    }

    async fn get_memory_conflict(&self, id: Uuid) -> StoreResult<Option<MemoryConflict>> {
        self.with_reader(move |conn, _| crate::memory_lifecycle::get_conflict(conn, id)).await
    }

    async fn resolve_memory_conflict(
        &self,
        id: Uuid,
        resolution: ConflictResolution,
        at: DateTime<Utc>,
    ) -> StoreResult<Option<ConflictResolveOutcome>> {
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let outcome = crate::memory_lifecycle::resolve_conflict_tx(&tx, id, resolution, at)?;
            tx.commit()?;
            Ok(outcome)
        })
        .await
    }

    async fn has_memory_conflict(&self, a: Uuid, b: Uuid) -> StoreResult<bool> {
        self.with_reader(move |conn, _| crate::memory_lifecycle::conflict_exists(conn, a, b))
            .await
    }

    async fn open_judged_conflict(
        &self,
        a: JudgedMemoryRef,
        b: JudgedMemoryRef,
        kind: ConflictKind,
        at: DateTime<Utc>,
    ) -> StoreResult<JudgedConflictOutcome> {
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let outcome = crate::memory_lifecycle::open_judged_conflict_tx(&tx, a, b, kind, at)?;
            tx.commit()?;
            Ok(outcome)
        })
        .await
    }
}

/// The body of [`MemoryStore::upsert_memory`], inside the caller's write transaction. Returns the
/// trust the row was stored with (the join of the stored and the given trust).
pub(crate) fn upsert_memory_tx(
    tx: &Transaction<'_>,
    cipher: &VaultCipher,
    entry: &MemoryEntry,
) -> StoreResult<TrustTaint> {
    let id_str = entry.id.to_string();
    let existing: Option<(String, String, Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT domain, trust, title_enc, content_enc FROM memories WHERE id = ?1",
            params![&id_str],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;

    // Issue #41: a sealed embedding survives an update only if it still describes the row and
    // still decrypts: same trust (bound into its AAD), same title and content. Issue #78: the
    // `fact_key` survives only the same title and content (it no longer names the new text).
    let mut keep_embedding = false;
    let mut keep_fact_key = false;
    let effective_trust = if let Some((existing_domain_s, existing_trust_s, old_title, old_content)) = existing {
        let existing_domain = parse_domain(&existing_domain_s)?;
        if existing_domain != entry.domain {
            return Err(StoreError::InvalidData(format!(
                "refusing to change immutable memory domain from {existing_domain} to {}",
                entry.domain
            )));
        }
        let existing_trust = parse_trust(&existing_trust_s)?;
        let effective = existing_trust.combine(entry.trust);
        let same_title = cipher
            .decrypt_str(
                &format!("memories:title:{id_str}:{existing_domain_s}:{existing_trust_s}"),
                &old_title,
            )
            .is_ok_and(|title| title == entry.title);
        let same_text = same_title
            && cipher
                .decrypt_str(
                    &format!("memories:content:{id_str}:{existing_domain_s}:{existing_trust_s}"),
                    &old_content,
                )
                .is_ok_and(|content| content == entry.content);
        keep_fact_key = same_text;
        keep_embedding = same_text && effective == existing_trust;
        effective
    } else {
        entry.trust
    };

    let title_enc = cipher.encrypt_str(
        &format!(
            "memories:title:{id_str}:{}:{}",
            entry.domain.as_str(),
            effective_trust.as_str()
        ),
        &entry.title,
    )?;
    let content_enc = cipher.encrypt_str(
        &format!(
            "memories:content:{id_str}:{}:{}",
            entry.domain.as_str(),
            effective_trust.as_str()
        ),
        &entry.content,
    )?;
    let source_refs_json = serde_json::to_string(&entry.source_refs)?;

    // Never write plaintext into `fts_title`/`fts_body` unless page-level SQLCipher is active.
    #[cfg(feature = "sqlcipher")]
    let (fts_title, fts_body) = (entry.title.as_str(), entry.content.as_str());
    #[cfg(not(feature = "sqlcipher"))]
    let (fts_title, fts_body) = ("", "");

    tx.execute(
        "INSERT INTO memories
            (id, title_enc, fts_title, fts_body, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at, ingested_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, ?10, ?11)
         ON CONFLICT(id) DO UPDATE SET
            title_enc = excluded.title_enc,
            fts_title = excluded.fts_title,
            fts_body = excluded.fts_body,
            content_enc = excluded.content_enc,
            trust = excluded.trust,
            source_refs_json = excluded.source_refs_json,
            embedding = NULL,
            embedding_enc = CASE WHEN ?12 THEN memories.embedding_enc ELSE NULL END,
            embedding_model = CASE WHEN ?12 THEN memories.embedding_model ELSE NULL END,
            fact_key = CASE WHEN ?13 THEN memories.fact_key ELSE NULL END,
            updated_at = excluded.updated_at",
        params![
            id_str,
            title_enc,
            fts_title,
            fts_body,
            content_enc,
            entry.domain.as_str(),
            effective_trust.as_str(),
            source_refs_json,
            fmt_ts(entry.created_at),
            fmt_ts(entry.updated_at),
            // Kept from the first insert: an update in place is not a new memory.
            fmt_ts(Utc::now()),
            keep_embedding,
            keep_fact_key,
        ],
    )?;
    Ok(effective_trust)
}

/// Issue #78 (ADR-048): the lifecycle conditions every memory read adds, unless the filter opts
/// in. `prefix` is the table alias with its dot (`"m."`) or empty.
pub(super) fn lifecycle_clauses(filter: &MemoryFilter, prefix: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(2);
    if !filter.include_superseded {
        out.push(format!("{prefix}superseded_by IS NULL"));
    }
    if !filter.include_archived {
        out.push(format!("{prefix}archived_at IS NULL"));
    }
    out
}

/// `MemoryFilter::source_ref_prefix` on an unaliased `memories` query.
pub(super) const INCLUDE_SOURCE_REF_CLAUSE: &str =
    "EXISTS (SELECT 1 FROM json_each(memories.source_refs_json) WHERE substr(value, 1, ?) = ?)";
/// The same on a query that names `memories` as `m`.
pub(super) const INCLUDE_SOURCE_REF_CLAUSE_M: &str =
    "EXISTS (SELECT 1 FROM json_each(m.source_refs_json) WHERE substr(value, 1, ?) = ?)";
/// Issue #55 (ADR-033): `MemoryFilter::exclude_source_ref_prefix` on an unaliased `memories`
/// query. `substr` compares the prefix literally (no LIKE wildcards to escape).
pub(super) const EXCLUDE_SOURCE_REF_CLAUSE: &str =
    "NOT EXISTS (SELECT 1 FROM json_each(memories.source_refs_json) WHERE substr(value, 1, ?) = ?)";
/// The same on a query that names `memories` as `m`.
pub(super) const EXCLUDE_SOURCE_REF_CLAUSE_M: &str =
    "NOT EXISTS (SELECT 1 FROM json_each(m.source_refs_json) WHERE substr(value, 1, ?) = ?)";

/// The two parameters of a source-ref prefix clause: its length in characters, then the prefix.
pub(super) fn push_source_ref_prefix(p: &mut Vec<Value>, prefix: String) {
    p.push(Value::Integer(
        i64::try_from(prefix.chars().count()).unwrap_or(i64::MAX),
    ));
    p.push(Value::Text(prefix));
}

/// Issue #107 (`ADR-072`): builds a single parameterized SQL `EXISTS (...)` predicate matching
/// `{alias}source_refs_json` against any slug in `prefixes` on an exact delimiter boundary
/// (`slug`, `slug:`, `slug/`, or `slug#`).
///
/// Evaluated in SQL before `LIMIT` / `MEMORY_SCAN_LIMIT` truncation so similarly prefixed sources
/// (e.g. `drop_folder:tax-archive:...`) can never starve `drop_folder:tax:...`, and all pinned
/// sources execute in a single SQL query per trust leg.
pub(super) fn push_source_ref_prefixes_clause(
    alias: &str,
    prefixes: &[String],
    p: &mut Vec<Value>,
) -> Option<String> {
    let mut terms = Vec::new();
    for slug in prefixes {
        if slug.is_empty() {
            continue;
        }
        terms.push("(value = ? OR substr(value, 1, ?) IN (?, ?, ?))".to_owned());
        p.push(Value::Text(slug.clone()));
        p.push(Value::Integer(
            i64::try_from(slug.chars().count().saturating_add(1)).unwrap_or(i64::MAX),
        ));
        p.push(Value::Text(format!("{slug}:")));
        p.push(Value::Text(format!("{slug}/")));
        p.push(Value::Text(format!("{slug}#")));
    }
    if terms.is_empty() {
        return None;
    }
    Some(format!(
        "EXISTS (SELECT 1 FROM json_each({alias}source_refs_json) WHERE {})",
        terms.join(" OR ")
    ))
}

