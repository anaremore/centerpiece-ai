//! Encrypted first-class email store (`emails`, Issue #115a, `ADR-063`).
//!
//! Every PII field (`external_id`, `thread_key`, `from`, `to`, `cc`, `subject`, `snippet`,
//! `body_preview`, `labels`, `account_label`, `message_id`) is sealed inside `payload_enc` via
//! [`VaultCipher`] under a row-bound AEAD AAD that binds all query-critical SQLite columns.
//! Lookup/uniqueness columns store only keyed HMAC-SHA256 `VaultCipher::blind_index` tokens
//! (`external_id_index`, `thread_key_index`). Query and sender filtering run strictly in RAM after
//! decryption — no plaintext PII or FTS copy ever touches SQLite.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_types::{EmailRecord, TrustTaint};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::traits::{EmailFilter, EmailStore};

use super::memory_search::{
    is_valid_embedding, is_valid_embedding_model, seal_embedding, MAX_EMBEDDING_DIMS,
};
use super::{fmt_ts, limit_to_i64, parse_trust, parse_ts, parse_uuid, SqliteStore};

/// Maximum email rows decrypted and scanned in RAM during a text/sender search.
pub const MAX_EMAIL_SEARCH_SCAN: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EmailPayload {
    external_id: String,
    #[serde(default)]
    thread_key: Option<String>,
    from: String,
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    subject: String,
    snippet: String,
    body_preview: String,
    #[serde(default)]
    labels: Vec<String>,
    #[serde(default)]
    account_label: Option<String>,
    #[serde(default)]
    message_id: Option<String>,
    #[serde(default)]
    has_attachment: bool,
}

/// Keyed HMAC-SHA256 blind index for `emails.external_id_index`.
pub(crate) fn email_external_id_index(cipher: &VaultCipher, external_id: &str) -> String {
    cipher.blind_index("emails:external_id", external_id)
}

/// Keyed HMAC-SHA256 blind index for `emails.thread_key_index`.
pub(crate) fn email_thread_key_index(
    cipher: &VaultCipher,
    thread_key: Option<&str>,
) -> Option<String> {
    thread_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|k| cipher.blind_index("emails:thread_key", k))
}

/// Row-bound AEAD AAD for `emails.payload_enc`. Binds all query-critical SQLite metadata columns
/// (`id`, `source`, `external_id_index`, `thread_key_index`, `received_at`, `is_unread`, `trust`,
/// `deleted_at`) with length prefixes on variable fields so tampering with any column or swapping
/// ciphertext across rows fails decryption.
#[allow(clippy::too_many_arguments)]
pub(crate) fn email_payload_aad(
    id: &str,
    source: &str,
    external_id_index: &str,
    thread_key_index: Option<&str>,
    received_at: &str,
    is_unread: i64,
    trust: &str,
    deleted_at: Option<&str>,
) -> String {
    let tk = thread_key_index.unwrap_or("");
    let del = deleted_at.unwrap_or("");
    format!(
        "emails:payload:v2:{id}:{}:{source}:{}:{external_id_index}:{}:{tk}:{}:{received_at}:{is_unread}:{trust}:{}:{del}",
        source.len(),
        external_id_index.len(),
        tk.len(),
        received_at.len(),
        del.len(),
    )
}

/// Row-bound AEAD AAD for `emails.embedding_enc`.
pub(crate) fn email_embedding_aad(id: &str, source: &str, trust: &str, model: &str) -> String {
    format!(
        "emails:embedding:{id}:{}:{source}:{trust}:{model}",
        source.len(),
    )
}

type ExistingEmailRow = (
    String,
    String,
    Option<String>,
    String,
    i64,
    String,
    Vec<u8>,
    Option<String>,
);

fn find_existing_email(
    tx: &rusqlite::Transaction<'_>,
    source: &str,
    external_id_idx: &str,
    fallback_id: &str,
) -> StoreResult<Option<ExistingEmailRow>> {
    let by_ext = tx
        .query_row(
            "SELECT id, external_id_index, thread_key_index, received_at, is_unread, trust,
                    payload_enc, deleted_at
             FROM emails WHERE source = ?1 AND external_id_index = ?2",
            params![source, external_id_idx],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()?;
    if by_ext.is_some() {
        return Ok(by_ext);
    }
    // Fallback by `(id, source)` prevents `UNIQUE constraint failed: emails.id` when legacy
    // backfill and live connector sync derive the same deterministic row `id` with a normalized
    // `external_id` (e.g. JMAP `{account_id}:{email_id}` vs `{email_id}` or trimmed IMAP mailbox).
    tx.query_row(
        "SELECT id, external_id_index, thread_key_index, received_at, is_unread, trust,
                payload_enc, deleted_at
         FROM emails WHERE id = ?1 AND source = ?2",
        params![fallback_id, source],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        },
    )
    .optional()
    .map_err(Into::into)
}

pub(crate) fn upsert_email_tx(
    tx: &rusqlite::Transaction<'_>,
    cipher: &VaultCipher,
    email: &EmailRecord,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    // Critical trust invariant: synced email is always UntrustedExternal.
    let trust = TrustTaint::UntrustedExternal;
    let trust_s = trust.as_str();
    let payload = EmailPayload {
        external_id: email.external_id.clone(),
        thread_key: email.thread_key.clone(),
        from: email.from.clone(),
        to: email.to.clone(),
        cc: email.cc.clone(),
        subject: email.subject.clone(),
        snippet: email.snippet.clone(),
        body_preview: email.body_preview.clone(),
        labels: email.labels.clone(),
        account_label: email.account_label.clone(),
        message_id: email.message_id.clone(),
        has_attachment: email.has_attachment,
    };

    let ext_idx = email_external_id_index(cipher, &email.external_id);
    let tk_idx = email_thread_key_index(cipher, email.thread_key.as_deref());
    let received_at_s = fmt_ts(email.received_at);
    let is_unread_i = i64::from(email.is_unread);
    let deleted_at_s = email.deleted_at.map(fmt_ts);
    let fallback_id = email.id.to_string();

    let existing = find_existing_email(tx, &email.source, &ext_idx, &fallback_id)?;

    if let Some((
        row_id,
        ex_ext_idx,
        ex_tk_idx,
        ex_received_at,
        ex_is_unread,
        ex_trust,
        ex_payload_enc,
        ex_deleted_at,
    )) = existing
    {
        let ex_aad = email_payload_aad(
            &row_id,
            &email.source,
            &ex_ext_idx,
            ex_tk_idx.as_deref(),
            &ex_received_at,
            ex_is_unread,
            &ex_trust,
            ex_deleted_at.as_deref(),
        );
        let ex_plain = cipher.decrypt_bytes(&ex_aad, &ex_payload_enc)?;
        let ex_payload: EmailPayload = serde_json::from_slice(&ex_plain)?;
        // If nothing changed on re-poll, skip the write so `ingested_at`, `updated_at`, and any
        // cached embedding remain intact (prevents `forget_since` from wiping unchanged mail).
        if ex_payload == payload
            && ex_ext_idx == ext_idx
            && ex_tk_idx == tk_idx
            && ex_received_at == received_at_s
            && ex_is_unread == is_unread_i
            && ex_trust == trust_s
            && ex_deleted_at == deleted_at_s
        {
            return Ok(());
        }

        let payload_json = Zeroizing::new(serde_json::to_vec(&payload)?);
        let aad = email_payload_aad(
            &row_id,
            &email.source,
            &ext_idx,
            tk_idx.as_deref(),
            &received_at_s,
            is_unread_i,
            trust_s,
            deleted_at_s.as_deref(),
        );
        let payload_enc = cipher.encrypt_bytes(&aad, &payload_json)?;
        tx.execute(
            "UPDATE emails
             SET external_id_index = ?1,
                 thread_key_index = ?2,
                 received_at = ?3,
                 is_unread = ?4,
                 trust = ?5,
                 payload_enc = ?6,
                 embedding_enc = NULL,
                 embedding_model = NULL,
                 updated_at = ?7,
                 deleted_at = ?8,
                 ingested_at = ?9
             WHERE id = ?10",
            params![
                ext_idx,
                tk_idx,
                received_at_s,
                is_unread_i,
                trust_s,
                payload_enc,
                fmt_ts(email.updated_at),
                deleted_at_s,
                fmt_ts(now),
                row_id,
            ],
        )?;
    } else {
        let payload_json = Zeroizing::new(serde_json::to_vec(&payload)?);
        let aad = email_payload_aad(
            &fallback_id,
            &email.source,
            &ext_idx,
            tk_idx.as_deref(),
            &received_at_s,
            is_unread_i,
            trust_s,
            deleted_at_s.as_deref(),
        );
        let payload_enc = cipher.encrypt_bytes(&aad, &payload_json)?;
        tx.execute(
            "INSERT INTO emails
                (id, source, external_id_index, thread_key_index, received_at, is_unread, trust,
                 payload_enc, updated_at, deleted_at, ingested_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                fallback_id,
                email.source,
                ext_idx,
                tk_idx,
                received_at_s,
                is_unread_i,
                trust_s,
                payload_enc,
                fmt_ts(email.updated_at),
                deleted_at_s,
                fmt_ts(now),
            ],
        )?;
    }
    Ok(())
}

fn read_email_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<EmailRecord> {
    let id_str: String = row.get(0)?;
    let source: String = row.get(1)?;
    let external_id_index: String = row.get(2)?;
    let thread_key_index: Option<String> = row.get(3)?;
    let received_at_s: String = row.get(4)?;
    let is_unread: i64 = row.get(5)?;
    let trust_s: String = row.get(6)?;
    let payload_enc: Vec<u8> = row.get(7)?;
    let updated_at_s: String = row.get(8)?;
    let deleted_at_s: Option<String> = row.get(9)?;

    let aad = email_payload_aad(
        &id_str,
        &source,
        &external_id_index,
        thread_key_index.as_deref(),
        &received_at_s,
        is_unread,
        &trust_s,
        deleted_at_s.as_deref(),
    );
    let plain = cipher.decrypt_bytes(&aad, &payload_enc)?;
    let payload: EmailPayload = serde_json::from_slice(&plain)?;

    Ok(EmailRecord {
        id: parse_uuid(&id_str)?,
        source,
        external_id: payload.external_id,
        thread_key: payload.thread_key,
        message_id: payload.message_id,
        from: payload.from,
        to: payload.to,
        cc: payload.cc,
        subject: payload.subject,
        snippet: payload.snippet,
        body_preview: payload.body_preview,
        labels: payload.labels,
        account_label: payload.account_label,
        received_at: parse_ts(&received_at_s)?,
        is_unread: is_unread != 0,
        has_attachment: payload.has_attachment,
        trust: parse_trust(&trust_s)?,
        updated_at: parse_ts(&updated_at_s)?,
        deleted_at: deleted_at_s.as_deref().map(parse_ts).transpose()?,
    })
}

fn query_terms(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().to_lowercase();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let words: Vec<String> = trimmed
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if words.is_empty() {
        vec![trimmed]
    } else {
        words
    }
}

fn matches_email_ram_filters(
    email: &EmailRecord,
    from_needle: Option<&str>,
    query_needles: &[String],
) -> bool {
    if let Some(needle) = from_needle {
        if !email.from.to_lowercase().contains(needle) {
            return false;
        }
    }
    if query_needles.is_empty() {
        return true;
    }
    let mut haystack = String::with_capacity(
        email.from.len() + email.subject.len() + email.snippet.len() + email.body_preview.len() + 32,
    );
    haystack.push_str(&email.from);
    haystack.push('\n');
    for addr in &email.to {
        haystack.push_str(addr);
        haystack.push(' ');
    }
    for addr in &email.cc {
        haystack.push_str(addr);
        haystack.push(' ');
    }
    haystack.push('\n');
    haystack.push_str(&email.subject);
    haystack.push('\n');
    haystack.push_str(&email.snippet);
    haystack.push('\n');
    haystack.push_str(&email.body_preview);
    let lower = haystack.to_lowercase();
    query_needles.iter().all(|term| lower.contains(term))
}

#[async_trait]
impl EmailStore for SqliteStore {
    async fn upsert_emails(&self, emails: &[EmailRecord]) -> StoreResult<usize> {
        if emails.is_empty() {
            return Ok(0);
        }
        let emails = emails.to_vec();
        let now = Utc::now();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            for email in &emails {
                upsert_email_tx(&tx, cipher, email, now)?;
            }
            tx.commit()?;
            Ok(emails.len())
        })
        .await
    }

    async fn get_email(&self, id: Uuid) -> StoreResult<Option<EmailRecord>> {
        let id_str = id.to_string();
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, source, external_id_index, thread_key_index, received_at, is_unread, trust,
                        payload_enc, updated_at, deleted_at
                 FROM emails WHERE id = ?1 AND deleted_at IS NULL",
            )?;
            let mut rows = stmt.query(params![id_str])?;
            match rows.next()? {
                Some(row) => Ok(Some(read_email_row(row, cipher)?)),
                None => Ok(None),
            }
        })
        .await
    }

    async fn list_emails(&self, filter: &EmailFilter) -> StoreResult<Vec<EmailRecord>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, source, external_id_index, thread_key_index, received_at, is_unread, trust,
                        payload_enc, updated_at, deleted_at
                 FROM emails WHERE 1 = 1",
            );
            let mut p: Vec<Value> = Vec::new();
            if !filter.include_deleted {
                sql.push_str(" AND deleted_at IS NULL");
            }
            if let Some(source) = &filter.source {
                sql.push_str(" AND source = ?");
                p.push(Value::Text(source.clone()));
            }
            if let Some(since) = filter.since {
                sql.push_str(" AND received_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                sql.push_str(" AND received_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
            }
            if filter.unread_only {
                sql.push_str(" AND is_unread = 1");
            }
            sql.push_str(" ORDER BY received_at DESC, id DESC");

            let from_needle = filter
                .from_filter
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_lowercase);
            let query_needles = filter
                .query
                .as_deref()
                .map(query_terms)
                .unwrap_or_default();
            let has_ram_filter = from_needle.is_some() || !query_needles.is_empty();

            if let Some(limit) = filter.limit {
                if limit == 0 {
                    return Ok(Vec::new());
                }
                if !has_ram_filter {
                    sql.push_str(" LIMIT ?");
                    p.push(Value::Integer(limit_to_i64(limit)));
                } else {
                    sql.push_str(" LIMIT ?");
                    p.push(Value::Integer(limit_to_i64(MAX_EMAIL_SEARCH_SCAN)));
                }
            } else if has_ram_filter {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(MAX_EMAIL_SEARCH_SCAN)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let email = read_email_row(row, cipher)?;
                if matches_email_ram_filters(&email, from_needle.as_deref(), &query_needles) {
                    out.push(email);
                    if let Some(limit) = filter.limit {
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
            }
            Ok(out)
        })
        .await
    }

    async fn delete_emails_by_source(&self, source: &str) -> StoreResult<u64> {
        let source = source.to_owned();
        self.with_writer(move |conn, _| {
            let deleted = conn.execute("DELETE FROM emails WHERE source = ?1", params![source])?;
            Ok(deleted as u64)
        })
        .await
    }

    async fn delete_emails_since(&self, since: DateTime<Utc>) -> StoreResult<u64> {
        self.with_writer(move |conn, _| {
            let since = fmt_ts(since);
            let deleted = conn.execute(
                "DELETE FROM emails WHERE received_at >= ?1 OR ingested_at >= ?1 OR updated_at >= ?1",
                params![since],
            )?;
            Ok(deleted as u64)
        })
        .await
    }

    async fn set_email_embedding_if_unchanged(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
        expected_updated_at: DateTime<Utc>,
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
        self.with_writer(move |conn, cipher| {
            let id_str = id.to_string();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let row: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT source, trust, updated_at FROM emails WHERE id = ?1",
                    params![&id_str],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((source, trust, current)) = row else {
                return Ok(false);
            };
            if parse_ts(&current)? != expected_updated_at {
                return Ok(false);
            }
            let aad = email_embedding_aad(&id_str, &source, &trust, &model);
            let sealed = seal_embedding(cipher, &aad, &vector)?;
            let changed = tx.execute(
                "UPDATE emails SET embedding_enc = ?1, embedding_model = ?2
                 WHERE id = ?3 AND source = ?4 AND trust = ?5 AND updated_at = ?6",
                params![sealed, model, id_str, source, trust, current],
            )?;
            tx.commit()?;
            Ok(changed == 1)
        })
        .await
    }
}
