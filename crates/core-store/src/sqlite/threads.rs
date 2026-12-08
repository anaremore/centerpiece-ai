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
fn select_thread(
    conn: &rusqlite::Connection,
    cipher: &VaultCipher,
    id: &str,
) -> StoreResult<Option<ChatThread>> {
    let mut stmt = conn.prepare(
        "SELECT id, title_enc, taint_domains_json, trust, locked_local, created_at, updated_at,
                archived_at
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
                     archived_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id_str,
                    title_enc,
                    domains_json,
                    thread.trust.as_str(),
                    i64::from(thread.locked_local),
                    fmt_ts(thread.created_at),
                    fmt_ts(thread.updated_at),
                    thread.archived_at.map(|at| at.timestamp_millis()),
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
                        archived_at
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
                        archived_at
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
                        archived_at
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
                        archived_at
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
                        archived_at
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
                    archived_at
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

