use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_types::{ChatMessage, ChatRole, ChatThread, DomainTag, TrustTaint};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, Connection, Row, TransactionBehavior};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::search::{
    self, MessageSearchHit, SearchQuery, ThreadCursor, ThreadPage, MAX_HITS_PER_THREAD,
    MAX_SEARCH_SCAN_MESSAGES, MAX_SEARCH_SCAN_THREADS,
};
use crate::traits::{ThreadArchiveFilter, ThreadStore};

use super::{
    deserialize_domains, fmt_ts, limit_to_i64, parse_ts, parse_trust, parse_uuid,
    serialize_domains, SqliteStore,
};

fn read_thread_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<ChatThread> {
    let id_str: String = row.get(0)?;
    let title_enc: Vec<u8> = row.get(1)?;
    let domains_json: String = row.get(2)?;
    let trust_str: String = row.get(3)?;
    let locked_int: i64 = row.get(4)?;
    let created_at_str: String = row.get(5)?;
    let updated_at_str: String = row.get(6)?;
    let archived_ms: Option<i64> = row.get(7)?;
    let space_id_str: Option<String> = row.get(8)?;

    let title = cipher.decrypt_str(&thread_title_aad(&id_str), &title_enc)?;

    Ok(ChatThread {
        id: parse_uuid(&id_str)?,
        title,
        taint_domains: deserialize_domains(&domains_json)?,
        trust: parse_trust(&trust_str)?,
        locked_local: locked_int != 0,
        created_at: parse_ts(&created_at_str)?,
        updated_at: parse_ts(&updated_at_str)?,
        archived_at: archived_ms.map(parse_millis).transpose()?,
        space_id: space_id_str.as_deref().map(parse_uuid).transpose()?,
    })
}

/// The row-bound AAD of a thread's title: a title cannot be moved to another thread.
fn thread_title_aad(id: &str) -> String {
    format!("chat_threads:title:{id}")
}

/// `chat_threads.archived_at` is Unix time in milliseconds (`MIGRATION_V9`).
fn parse_millis(ms: i64) -> StoreResult<DateTime<Utc>> {
    DateTime::from_timestamp_millis(ms)
        .ok_or_else(|| StoreError::InvalidData(format!("invalid archived_at millis {ms}")))
}

/// Reads one thread by id inside `conn` (a connection or a transaction).
pub(super) fn select_thread(
    conn: &rusqlite::Connection,
    cipher: &VaultCipher,
    id: &str,
) -> StoreResult<Option<ChatThread>> {
    let mut stmt = conn.prepare(
        "SELECT id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at,
                archived_at, space_id
         FROM chat_threads WHERE id = ?1",
    )?;
    let mut rows = stmt.query(params![id])?;
    match rows.next()? {
        Some(row) => Ok(Some(read_thread_row(row, cipher)?)),
        None => Ok(None),
    }
}

#[async_trait]
impl ThreadStore for SqliteStore {
    async fn create_thread(&self, thread: &ChatThread) -> StoreResult<()> {
        let thread = thread.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = thread.id.to_string();
            let title_enc = cipher.encrypt_str(&thread_title_aad(&id_str), &thread.title)?;
            let domains_json = serialize_domains(&thread.taint_domains)?;
            conn.execute(
                "INSERT INTO chat_threads
                    (id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at,
                     archived_at, space_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    id_str,
                    title_enc,
                    domains_json,
                    thread.trust.as_str(),
                    i64::from(thread.locked_local),
                    fmt_ts(thread.created_at),
                    fmt_ts(thread.updated_at),
                    thread.archived_at.map(|at| at.timestamp_millis()),
                    thread.space_id.map(|sid| sid.to_string()),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_thread(&self, id: Uuid) -> StoreResult<Option<ChatThread>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at,
                        archived_at, space_id
                 FROM chat_threads WHERE id = ?1",
            )?;
            let mut rows = stmt.query(params![id.to_string()])?;
            match rows.next()? {
                Some(row) => Ok(Some(read_thread_row(row, cipher)?)),
                None => Ok(None),
            }
        })
        .await
    }

    async fn list_threads_filtered(
        &self,
        limit: usize,
        filter: ThreadArchiveFilter,
    ) -> StoreResult<Vec<ChatThread>> {
        let condition = match filter {
            ThreadArchiveFilter::Active => "WHERE archived_at IS NULL",
            ThreadArchiveFilter::Archived => "WHERE archived_at IS NOT NULL",
            ThreadArchiveFilter::All => "",
        };
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(&format!(
                "SELECT id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at,
                        archived_at, space_id
                 FROM chat_threads {condition} ORDER BY updated_at DESC, id DESC LIMIT ?1"
            ))?;
            let mut rows = stmt.query(params![limit_to_i64(limit)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_thread_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn list_threads_page(
        &self,
        limit: usize,
        filter: ThreadArchiveFilter,
        before: Option<ThreadCursor>,
    ) -> StoreResult<ThreadPage> {
        let limit = limit.max(1);
        self.with_reader(move |conn, cipher| {
            // Keyset pagination: `updated_at` is RFC 3339 text of one fixed format (`fmt_ts`), so
            // its text order is time order; `id` breaks ties between equal timestamps.
            let mut stmt = conn.prepare(&format!(
                "SELECT id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at,
                        archived_at, space_id
                 FROM chat_threads
                 WHERE {}
                   AND (?2 IS NULL OR updated_at < ?2 OR (updated_at = ?2 AND id < ?3))
                 ORDER BY updated_at DESC, id DESC LIMIT ?1",
                thread_archive_condition(filter, "archived_at")
            ))?;
            let (after_ts, after_id) = match &before {
                Some(cursor) => (Some(cursor.updated_at.clone()), Some(cursor.id.to_string())),
                None => (None, None),
            };
            // One more than asked, to know whether another page follows.
            let mut rows = stmt.query(params![
                limit_to_i64(limit.saturating_add(1)),
                after_ts,
                after_id
            ])?;
            let mut threads = Vec::new();
            let mut last_raw: Option<String> = None;
            let mut has_more = false;
            while let Some(row) = rows.next()? {
                if threads.len() == limit {
                    has_more = true;
                    break;
                }
                last_raw = Some(row.get(6)?);
                threads.push(read_thread_row(row, cipher)?);
            }
            let next_cursor = match (has_more, threads.last(), last_raw) {
                (true, Some(last), Some(updated_at)) => Some(ThreadCursor {
                    updated_at,
                    id: last.id,
                }),
                _ => None,
            };
            Ok(ThreadPage {
                threads,
                next_cursor,
            })
        })
        .await
    }

    async fn search_messages(
        &self,
        query: &str,
        filter: ThreadArchiveFilter,
        limit: usize,
    ) -> StoreResult<Vec<MessageSearchHit>> {
        let Some(query) = SearchQuery::parse(query) else {
            return Ok(Vec::new());
        };
        if limit == 0 {
            return Ok(Vec::new());
        }
        self.with_reader(move |conn, cipher| search_in(conn, cipher, &query, filter, limit))
            .await
    }

    async fn set_thread_archived(
        &self,
        id: Uuid,
        archived_at: Option<DateTime<Utc>>,
    ) -> StoreResult<Option<ChatThread>> {
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id_str = id.to_string();
            let changed = tx.execute(
                "UPDATE chat_threads SET archived_at = ?1 WHERE id = ?2",
                params![archived_at.map(|at| at.timestamp_millis()), &id_str],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            let thread = select_thread(&tx, cipher, &id_str)?;
            tx.commit()?;
            Ok(thread)
        })
        .await
    }

    async fn rename_thread(&self, id: Uuid, title: &str) -> StoreResult<Option<ChatThread>> {
        let title = title.to_owned();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id_str = id.to_string();
            let title_enc = cipher.encrypt_str(&thread_title_aad(&id_str), &title)?;
            let changed = tx.execute(
                "UPDATE chat_threads SET title_enc = ?1 WHERE id = ?2",
                params![title_enc, &id_str],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            let thread = select_thread(&tx, cipher, &id_str)?;
            tx.commit()?;
            Ok(thread)
        })
        .await
    }

    async fn delete_thread(&self, id: Uuid) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            // `PRAGMA foreign_keys = ON` (set on every connection) makes this cascade to the
            // thread's `chat_messages`, and with them their `cards_enc`.
            let deleted = conn.execute(
                "DELETE FROM chat_threads WHERE id = ?1",
                params![id.to_string()],
            )?;
            Ok(deleted > 0)
        })
        .await
    }

    async fn update_thread_taint(
        &self,
        id: Uuid,
        domains: &BTreeSet<DomainTag>,
        trust: TrustTaint,
        lock_local: bool,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<ChatThread> {
        let domains = domains.clone();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing = {
                let mut stmt = tx.prepare(
                    "SELECT id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at,
                        archived_at, space_id
                     FROM chat_threads WHERE id = ?1",
                )?;
                let mut rows = stmt.query(params![id.to_string()])?;
                match rows.next()? {
                    Some(row) => read_thread_row(row, cipher)?,
                    None => {
                        return Err(StoreError::NotFound(format!("chat_thread {id}")));
                    }
                }
            };

            let mut merged_domains = existing.taint_domains;
            merged_domains.extend(domains);
            let merged_trust = existing.trust.combine(trust);
            // Monotonic: once locked_local is true, it can never be reverted to false.
            let merged_locked = existing.locked_local || lock_local;
            let domains_json = serialize_domains(&merged_domains)?;

            tx.execute(
                "UPDATE chat_threads
                 SET taint_domains_json = ?1, trust = ?2, locked_local = ?3, updated_at = ?4
                 WHERE id = ?5",
                params![
                    domains_json,
                    merged_trust.as_str(),
                    i64::from(merged_locked),
                    fmt_ts(updated_at),
                    id.to_string(),
                ],
            )?;
            tx.commit()?;

            Ok(ChatThread {
                id: existing.id,
                title: existing.title,
                taint_domains: merged_domains,
                trust: merged_trust,
                locked_local: merged_locked,
                created_at: existing.created_at,
                updated_at,
                archived_at: existing.archived_at,
                space_id: existing.space_id,
            })
        })
        .await
    }

    async fn append_message(&self, message: &ChatMessage) -> StoreResult<()> {
        let message = message.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = message.id.to_string();
            let thread_id_str = message.thread_id.to_string();
            let domains_json = serialize_domains(&message.domains)?;
            // Issue #38: every new row is `aad_version = 1`, bound to its pin and exact domains.
            let row = MessageAad {
                version: MESSAGE_AAD_VERSION,
                id: &id_str,
                thread_id: &thread_id_str,
                trust: message.trust.as_str(),
                pinned_local: message.pinned_local,
                domains_json: &domains_json,
            };
            let content_enc = cipher.encrypt_str(&row.content()?, &message.content)?;
            let cards_enc = if message.cards.is_empty() {
                None
            } else {
                let cards_json = serde_json::to_string(&message.cards)
                    .map_err(|err| StoreError::InvalidData(err.to_string()))?;
                Some(cipher.encrypt_str(&row.cards()?, &cards_json)?)
            };

            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing = {
                let mut stmt = tx.prepare(
                    "SELECT id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at,
                        archived_at, space_id
                     FROM chat_threads WHERE id = ?1",
                )?;
                let mut rows = stmt.query(params![&thread_id_str])?;
                match rows.next()? {
                    Some(row) => read_thread_row(row, cipher)?,
                    None => {
                        return Err(StoreError::NotFound(format!(
                            "chat_thread {}",
                            message.thread_id
                        )));
                    }
                }
            };

            let mut merged_domains = existing.taint_domains;
            merged_domains.extend(message.domains.iter().copied());
            let merged_trust = existing.trust.combine(message.trust);
            let merged_domains_json = serialize_domains(&merged_domains)?;

            tx.execute(
                "INSERT INTO chat_messages
                    (id, thread_id, role, content_enc, domains_json, trust, model_used, created_at,
                     cards_enc, pinned_local, aad_version)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    id_str,
                    &thread_id_str,
                    message.role.as_str(),
                    content_enc,
                    domains_json,
                    message.trust.as_str(),
                    message.model_used,
                    fmt_ts(message.created_at),
                    cards_enc,
                    i64::from(message.pinned_local),
                    MESSAGE_AAD_VERSION,
                ],
            )?;
            // Issue #38: the thread's taint is a summary for display only; routing decides per
            // turn from each message's own domains and pin. `locked_local` is no longer derived
            // here (it used to be, from `PrivacyPolicy::default()` instead of the live policy,
            // and it could never be undone).
            tx.execute(
                "UPDATE chat_threads
                 SET taint_domains_json = ?1, trust = ?2, updated_at = ?3
                 WHERE id = ?4",
                params![
                    merged_domains_json,
                    merged_trust.as_str(),
                    fmt_ts(message.created_at),
                    &thread_id_str,
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn list_messages(
        &self,
        thread_id: Uuid,
        limit: Option<usize>,
    ) -> StoreResult<Vec<ChatMessage>> {
        self.with_reader(move |conn, cipher| {
            // When `limit` is specified, fetch the N most recent messages and reverse
            // so callers always receive messages in chronological (ASC) order.
            let (sql, p, needs_reverse) = if let Some(lim) = limit {
                (
                    "SELECT id, thread_id, role, content_enc, domains_json, trust, model_used, created_at,
                            cards_enc, pinned_local, aad_version
                     FROM chat_messages WHERE thread_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    vec![
                        Value::Text(thread_id.to_string()),
                        Value::Integer(limit_to_i64(lim)),
                    ],
                    true,
                )
            } else {
                (
                    "SELECT id, thread_id, role, content_enc, domains_json, trust, model_used, created_at,
                            cards_enc, pinned_local, aad_version
                     FROM chat_messages WHERE thread_id = ? ORDER BY created_at ASC, rowid ASC",
                    vec![Value::Text(thread_id.to_string())],
                    false,
                )
            };

            let mut stmt = conn.prepare(sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let id_str: String = row.get(0)?;
                let thread_id_str: String = row.get(1)?;
                let role_str: String = row.get(2)?;
                let content_enc: Vec<u8> = row.get(3)?;
                let domains_json: String = row.get(4)?;
                let trust_str: String = row.get(5)?;
                let model_used: Option<String> = row.get(6)?;
                let created_at_str: String = row.get(7)?;
                let cards_enc: Option<Vec<u8>> = row.get(8)?;
                let pinned_int: i64 = row.get(9)?;
                let aad_version: i64 = row.get(10)?;

                // Fails closed: content or cards moved to another row, or a row whose trust was
                // lowered, do not decrypt; nor (`aad_version = 1`, Issue #38) does a row whose
                // pin, domains or `aad_version` were changed outside the store.
                let aad = MessageAad {
                    version: aad_version,
                    id: &id_str,
                    thread_id: &thread_id_str,
                    trust: &trust_str,
                    pinned_local: pinned_int != 0,
                    domains_json: &domains_json,
                };
                let content = cipher.decrypt_str(&aad.content()?, &content_enc)?;
                let cards = match cards_enc {
                    None => Vec::new(),
                    Some(blob) => {
                        let json = cipher.decrypt_str(&aad.cards()?, &blob)?;
                        serde_json::from_str(&json)
                            .map_err(|err| StoreError::InvalidData(err.to_string()))?
                    }
                };
                out.push(ChatMessage {
                    id: parse_uuid(&id_str)?,
                    thread_id: parse_uuid(&thread_id_str)?,
                    role: ChatRole::from_str(&role_str)
                        .map_err(|err| StoreError::InvalidData(err.to_string()))?,
                    content,
                    domains: deserialize_domains(&domains_json)?,
                    trust: parse_trust(&trust_str)?,
                    model_used,
                    created_at: parse_ts(&created_at_str)?,
                    cards,
                    pinned_local: pinned_int != 0,
                });
            }
            if needs_reverse {
                out.reverse();
            }
            Ok(out)
        })
        .await
    }

    async fn create_scheduled_thread(&self, thread: &ChatThread, job_id: Uuid) -> StoreResult<()> {
        let thread = thread.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = thread.id.to_string();
            let title_enc = cipher.encrypt_str(&thread_title_aad(&id_str), &thread.title)?;
            let domains_json = serialize_domains(&thread.taint_domains)?;
            conn.execute(
                "INSERT INTO chat_threads
                    (id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at,
                     archived_at, scheduled_job_id, space_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    id_str,
                    title_enc,
                    domains_json,
                    thread.trust.as_str(),
                    i64::from(thread.locked_local),
                    fmt_ts(thread.created_at),
                    fmt_ts(thread.updated_at),
                    thread.archived_at.map(|at| at.timestamp_millis()),
                    job_id.to_string(),
                    thread.space_id.map(|sid| sid.to_string()),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn reap_scheduled_threads(
        &self,
        job_id: Uuid,
        keep_newest: usize,
    ) -> StoreResult<Vec<Uuid>> {
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let job_id_str = job_id.to_string();
            let candidate_ids: Vec<String> = {
                let mut stmt = tx.prepare(
                    "SELECT t.id
                     FROM (
                         SELECT id
                         FROM chat_threads
                         WHERE scheduled_job_id = ?1
                         ORDER BY created_at DESC, id DESC
                         LIMIT -1 OFFSET ?2
                     ) t
                     WHERE (
                         SELECT COUNT(*)
                         FROM chat_messages m
                         WHERE m.thread_id = t.id AND m.role = 'user'
                     ) <= 1",
                )?;
                let rows = stmt.query_map(
                    params![&job_id_str, limit_to_i64(keep_newest)],
                    |row| row.get::<_, String>(0),
                )?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            let mut deleted = Vec::with_capacity(candidate_ids.len());
            for id_str in candidate_ids {
                let changed = tx.execute(
                    "DELETE FROM chat_threads
                     WHERE id = ?1
                       AND scheduled_job_id = ?2
                       AND (
                           SELECT COUNT(*)
                           FROM chat_messages
                           WHERE thread_id = ?1 AND role = 'user'
                       ) <= 1",
                    params![&id_str, &job_id_str],
                )?;
                if changed > 0 {
                    deleted.push(parse_uuid(&id_str)?);
                }
            }
            tx.commit()?;
            Ok(deleted)
        })
        .await
    }
}

/// The SQL condition of an archive filter on `column` (a `chat_threads.archived_at`).
fn thread_archive_condition(filter: ThreadArchiveFilter, column: &str) -> String {
    match filter {
        ThreadArchiveFilter::Active => format!("{column} IS NULL"),
        ThreadArchiveFilter::Archived => format!("{column} IS NOT NULL"),
        ThreadArchiveFilter::All => "1 = 1".to_owned(),
    }
}

/// A thread as a search needs it.
struct SearchThread {
    title: String,
    updated_at: DateTime<Utc>,
    archived: bool,
    locked_local: bool,
}

impl From<ChatThread> for SearchThread {
    fn from(thread: ChatThread) -> Self {
        Self {
            title: thread.title,
            updated_at: thread.updated_at,
            archived: thread.archived_at.is_some(),
            locked_local: thread.locked_local,
        }
    }
}

/// Issue #68: [`ThreadStore::search_messages`] inside one read connection. Everything decrypted
/// here stays in RAM and is dropped on return; only the bounded snippets leave.
fn search_in(
    conn: &Connection,
    cipher: &VaultCipher,
    query: &SearchQuery,
    filter: ThreadArchiveFilter,
    limit: usize,
) -> StoreResult<Vec<MessageSearchHit>> {
    let condition = thread_archive_condition(filter, "archived_at");
    let joined = thread_archive_condition(filter, "t.archived_at");
    let mut threads: HashMap<Uuid, SearchThread> = HashMap::new();
    let mut title_hits = Vec::new();
    {
        let mut stmt = conn.prepare(&format!(
            "SELECT id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at,
                    archived_at, space_id
             FROM chat_threads WHERE {condition} ORDER BY updated_at DESC, id DESC LIMIT ?1"
        ))?;
        let mut rows = stmt.query(params![limit_to_i64(MAX_SEARCH_SCAN_THREADS)])?;
        while let Some(row) = rows.next()? {
            let thread = read_thread_row(row, cipher)?;
            let id = thread.id;
            let thread = SearchThread::from(thread);
            let title = search::searchable_text(&thread.title);
            if title_hits.len() < limit {
                if let Some(span) = query.find(&title) {
                    title_hits.push(MessageSearchHit {
                        thread_id: id,
                        thread_title: thread.title.clone(),
                        message_id: None,
                        role: None,
                        snippet: search::snippet(&title, span),
                        created_at: thread.updated_at,
                        archived: thread.archived,
                        pinned_local: thread.locked_local,
                    });
                }
            }
            threads.insert(id, thread);
        }
    }

    let mut message_hits = Vec::new();
    let mut per_thread: HashMap<Uuid, usize> = HashMap::new();
    let mut unreadable = 0_usize;
    let mut stmt = conn.prepare(&format!(
        "SELECT m.id, m.thread_id, m.role, m.content_enc, m.domains_json, m.trust, m.created_at,
                m.pinned_local, m.aad_version
         FROM chat_messages m JOIN chat_threads t ON t.id = m.thread_id
         WHERE {joined} AND m.role IN ('user', 'assistant')
         ORDER BY m.created_at DESC, m.rowid DESC LIMIT ?1"
    ))?;
    let mut rows = stmt.query(params![limit_to_i64(MAX_SEARCH_SCAN_MESSAGES)])?;
    while let Some(row) = rows.next()? {
        if message_hits.len() >= limit {
            break;
        }
        let thread_id = parse_uuid(&row.get::<_, String>(1)?)?;
        if per_thread.get(&thread_id).copied().unwrap_or(0) >= MAX_HITS_PER_THREAD {
            continue;
        }
        let id_str: String = row.get(0)?;
        let thread_id_str: String = row.get(1)?;
        let trust_str: String = row.get(5)?;
        let domains_json: String = row.get(4)?;
        let pinned_local = row.get::<_, i64>(7)? != 0;
        let content_enc: Vec<u8> = row.get(3)?;
        let aad = MessageAad {
            version: row.get(8)?,
            id: &id_str,
            thread_id: &thread_id_str,
            trust: &trust_str,
            pinned_local,
            domains_json: &domains_json,
        };
        // Fails closed like `list_messages`: a row changed outside the store does not decrypt,
        // and is left out of the results (counted, never shown).
        let content = match aad
            .content()
            .and_then(|aad| cipher.decrypt_str(&aad, &content_enc))
        {
            Ok(content) => Zeroizing::new(content),
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };
        let text = Zeroizing::new(search::searchable_text(&content));
        let Some(span) = query.find(&text) else {
            continue;
        };
        let thread = match threads.entry(thread_id) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            // Older than the threads scanned for titles: read just this one.
            std::collections::hash_map::Entry::Vacant(entry) => {
                match select_thread(conn, cipher, &thread_id_str)? {
                    Some(thread) => entry.insert(thread.into()),
                    None => continue,
                }
            }
        };
        let role_str: String = row.get(2)?;
        message_hits.push(MessageSearchHit {
            thread_id,
            thread_title: thread.title.clone(),
            message_id: Some(parse_uuid(&id_str)?),
            role: Some(
                ChatRole::from_str(&role_str)
                    .map_err(|err| StoreError::InvalidData(err.to_string()))?,
            ),
            snippet: search::snippet(&text, span),
            created_at: parse_ts(&row.get::<_, String>(6)?)?,
            archived: thread.archived,
            pinned_local,
        });
        *per_thread.entry(thread_id).or_insert(0) += 1;
    }
    if unreadable > 0 {
        // Metadata only: never the query or any content.
        tracing::warn!(unreadable, "chat search skipped messages that failed to decrypt");
    }
    Ok(search::merge_hits(title_hits, message_hits, limit))
}

/// The `aad_version` every new `chat_messages` row is written with (Issue #38).
const MESSAGE_AAD_VERSION: i64 = 1;

/// The row-bound associated data of a `chat_messages` row's ciphertexts.
///
/// - `aad_version = 0` (rows from before `MIGRATION_V10`): `(id, thread_id, trust)`. Their pin
///   and domains are not bound; a documented limit of old rows (`docs/ARCHITECTURE.md`).
/// - `aad_version = 1`: also the row's `pinned_local` and its exact `domains_json` text, so
///   un-pinning a row, relabelling its domains, or rolling its `aad_version` back to `0` with a
///   raw `UPDATE` makes it fail to decrypt (`StoreError::Crypto`) instead of leaking to the cloud.
/// - Anything else fails closed.
struct MessageAad<'a> {
    version: i64,
    id: &'a str,
    thread_id: &'a str,
    trust: &'a str,
    pinned_local: bool,
    domains_json: &'a str,
}

impl MessageAad<'_> {
    fn content(&self) -> StoreResult<String> {
        self.bound("content")
    }

    /// Of `chat_messages.cards_enc` (Issue #17a).
    fn cards(&self) -> StoreResult<String> {
        self.bound("cards")
    }

    fn bound(&self, column: &str) -> StoreResult<String> {
        let Self { id, thread_id, trust, .. } = self;
        match self.version {
            0 => Ok(format!("chat_messages:{column}:{id}:{thread_id}:{trust}")),
            1 => Ok(format!(
                "chat_messages:{column}:v1:{id}:{thread_id}:{trust}:{}:{}",
                u8::from(self.pinned_local),
                self.domains_json
            )),
            other => Err(StoreError::Crypto(format!(
                "chat_messages row has unknown aad_version {other}"
            ))),
        }
    }
}

#[cfg(test)]
mod scheduled_reaper_tests {
    use chrono::Duration;

    use super::*;
    use crate::StoreKey;

    fn make_thread(title: &str, created_at: DateTime<Utc>) -> ChatThread {
        ChatThread {
            id: Uuid::new_v4(),
            title: title.to_owned(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: true,
            created_at,
            updated_at: created_at,
            archived_at: None,
            space_id: None,
        }
    }

    fn make_msg(thread_id: Uuid, role: ChatRole, content: &str, at: DateTime<Utc>) -> ChatMessage {
        ChatMessage {
            id: Uuid::new_v4(),
            thread_id,
            role,
            content: content.to_owned(),
            domains: BTreeSet::from([DomainTag::Tasks]),
            trust: TrustTaint::TrustedUser,
            model_used: None,
            created_at: at,
            cards: Vec::new(),
            pinned_local: true,
        }
    }

    /// Issue #101b (fail-without-fix): `reap_scheduled_threads(job_id, 14)` deletes untouched
    /// scheduled threads beyond the newest 14 per job, strictly skipping any thread where the
    /// user sent a follow-up message (>= 2 `user` messages), and never touching other jobs'
    /// threads or regular user chats.
    #[tokio::test]
    async fn reap_scheduled_threads_keeps_newest_14_and_never_deletes_user_replied_threads() {
        let store =
            SqliteStore::open_in_memory(StoreKey::from_bytes([19; 32])).expect("in-memory store");
        let job_a = Uuid::new_v4();
        let job_b = Uuid::new_v4();
        let base = Utc::now() - Duration::days(30);

        // Regular non-scheduled user chat: must NEVER be reaped.
        let regular_thread = make_thread("Regular chat", base);
        store.create_thread(&regular_thread).await.expect("regular");
        store
            .append_message(&make_msg(
                regular_thread.id,
                ChatRole::User,
                "hello",
                base,
            ))
            .await
            .expect("msg");

        // 20 scheduled RunPrompt threads for job_a (t[0] oldest .. t[19] newest).
        let mut job_a_threads = Vec::new();
        for i in 0..20_i64 {
            let at = base + Duration::days(i);
            let t = make_thread(&format!("Briefing day {i}"), at);
            store
                .create_scheduled_thread(&t, job_a)
                .await
                .expect("scheduled thread");
            // Initial scheduled prompt (1 user message) + assistant briefing reply.
            store
                .append_message(&make_msg(t.id, ChatRole::User, "Daily briefing prompt", at))
                .await
                .expect("prompt");
            store
                .append_message(&make_msg(
                    t.id,
                    ChatRole::Assistant,
                    "Here is your briefing",
                    at + Duration::seconds(2),
                ))
                .await
                .expect("reply");
            job_a_threads.push(t.id);
        }

        // User sends a follow-up message in two OLD threads beyond the newest 14: t[0] and t[3].
        for &replied_id in &[job_a_threads[0], job_a_threads[3]] {
            store
                .append_message(&make_msg(
                    replied_id,
                    ChatRole::User,
                    "Follow-up question from user",
                    base + Duration::days(25),
                ))
                .await
                .expect("follow-up");
        }

        // 3 scheduled threads for a different job (job_b): must NEVER be touched when reaping job_a.
        let mut job_b_threads = Vec::new();
        for i in 0..3_i64 {
            let at = base + Duration::days(i);
            let t = make_thread(&format!("Other job {i}"), at);
            store
                .create_scheduled_thread(&t, job_b)
                .await
                .expect("job_b thread");
            store
                .append_message(&make_msg(t.id, ChatRole::User, "Other prompt", at))
                .await
                .expect("prompt");
            job_b_threads.push(t.id);
        }

        // Reap job_a with keep N = 14.
        let deleted = store
            .reap_scheduled_threads(job_a, 14)
            .await
            .expect("reap");

        // Old threads beyond newest 14 are indices 0..6:
        // - indices 0 and 3 have user follow-ups -> MUST BE KEPT
        // - indices 1, 2, 4, 5 are untouched -> MUST BE DELETED
        let expected_deleted: BTreeSet<Uuid> = [
            job_a_threads[1],
            job_a_threads[2],
            job_a_threads[4],
            job_a_threads[5],
        ]
        .into_iter()
        .collect();
        let actual_deleted: BTreeSet<Uuid> = deleted.into_iter().collect();
        assert_eq!(actual_deleted, expected_deleted);

        // Verify newest 14 (indices 6..20) and the 2 user-replied old threads (0, 3) all exist.
        for (idx, &tid) in job_a_threads.iter().enumerate() {
            let exists = store.get_thread(tid).await.expect("get").is_some();
            let should_exist = idx >= 6 || idx == 0 || idx == 3;
            assert_eq!(exists, should_exist, "thread index {idx} existence mismatch");
        }

        // Verify messages of user-replied threads are intact, and messages of deleted threads cascaded.
        assert_eq!(
            store
                .list_messages(job_a_threads[0], None)
                .await
                .expect("msgs")
                .len(),
            3
        );
        assert!(store
            .list_messages(job_a_threads[1], None)
            .await
            .expect("msgs")
            .is_empty());

        // Verify regular user chat and job_b threads are completely untouched.
        assert!(store
            .get_thread(regular_thread.id)
            .await
            .expect("get")
            .is_some());
        for tid in job_b_threads {
            assert!(store.get_thread(tid).await.expect("get").is_some());
        }

        // Reaping again is a clean idempotent no-op (never deletes user-replied threads even on repeat).
        assert!(store
            .reap_scheduled_threads(job_a, 14)
            .await
            .expect("reap again")
            .is_empty());
    }
}

