use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use core_types::{
    ApprovalStatus, AuditEvent, ChatMessage, ChatRole, ChatThread, DomainTag, HealthMetric,
    InsightSeverity, LedgerTransaction, MemoryEntry, PairedDevice, PendingApproval, PrivacyPolicy,
    ProactiveInsight, RawCapture, TaskItem, TaskStatus, TrustTaint,
};
use r2d2::{CustomizeConnection, Pool};
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::types::Value;
use rusqlite::{
    params, params_from_iter, Connection, OpenFlags, OptionalExtension, Row, TransactionBehavior,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{StoreKey, VaultCipher};
use crate::error::{StoreError, StoreResult};
use crate::schema::apply_migrations;
use crate::traits::{
    ApprovalFilter, ApprovalStore, AuditFilter, AuditStore, DeviceStore, HealthMetricFilter,
    InsightFilter, InsightStore, LedgerFilter, LedgerStore, MemoryFilter, MemorySearchHit,
    MemoryStore, RawCaptureFilter, RawCaptureStore, SecretVaultStore, TaskFilter, TaskStore,
    ThreadStore, TimeSeriesStore,
};

const RRF_K: f64 = 60.0;

#[derive(Debug)]
struct ReaderCustomizer {
    #[cfg(feature = "sqlcipher")]
    key: StoreKey,
}

impl CustomizeConnection<Connection, rusqlite::Error> for ReaderCustomizer {
    fn on_acquire(&self, conn: &mut Connection) -> Result<(), rusqlite::Error> {
        #[cfg(feature = "sqlcipher")]
        {
            let pragma = self.key.to_sqlcipher_key_pragma();
            conn.execute_batch(&pragma)?;
            let _count: i64 =
                conn.query_row("SELECT count(*) FROM sqlite_master;", [], |r| r.get(0))?;
        }
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA secure_delete = ON;
             PRAGMA query_only = ON;",
        )?;
        Ok(())
    }
}

/// Embedded SQLite store with WAL mode, serialized writer, pooled concurrent readers,
/// FTS5 + float32 vector hybrid RRF search, and `XChaCha20-Poly1305` column/vault encryption.
#[derive(Clone, Debug)]
pub struct SqliteStore {
    writer: Arc<Mutex<Connection>>,
    readers: Pool<SqliteConnectionManager>,
    cipher: VaultCipher,
}

impl SqliteStore {
    /// Opens (or creates) a file-backed SQLite database in WAL mode with a reader pool.
    pub fn open(path: impl AsRef<Path>, key: StoreKey) -> StoreResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    StoreError::InvalidData(format!(
                        "failed to create database parent directory {}: {err}",
                        parent.display()
                    ))
                })?;
            }
        }

        let mut writer = Connection::open(path)?;
        #[cfg(feature = "sqlcipher")]
        {
            let pragma = key.to_sqlcipher_key_pragma();
            writer.execute_batch(&pragma)?;
            let _count: i64 =
                writer.query_row("SELECT count(*) FROM sqlite_master;", [], |r| r.get(0))?;
        }
        writer.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA secure_delete = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;",
        )?;
        apply_migrations(&mut writer)?;

        let manager = SqliteConnectionManager::file(path);
        let customizer = ReaderCustomizer {
            #[cfg(feature = "sqlcipher")]
            key: key.clone(),
        };
        let readers = Pool::builder()
            .max_size(8)
            .connection_customizer(Box::new(customizer))
            .build(manager)?;

        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            readers,
            cipher: VaultCipher::new(key),
        })
    }

    /// Opens an isolated in-memory shared-cache SQLite database for tests.
    pub fn open_in_memory(key: StoreKey) -> StoreResult<Self> {
        let uri = format!(
            "file:core_store_mem_{}?mode=memory&cache=shared",
            Uuid::new_v4().simple()
        );
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_URI;

        let mut writer = Connection::open_with_flags(&uri, flags)?;
        #[cfg(feature = "sqlcipher")]
        {
            let pragma = key.to_sqlcipher_key_pragma();
            writer.execute_batch(&pragma)?;
        }
        writer.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA secure_delete = ON;",
        )?;
        apply_migrations(&mut writer)?;

        let manager = SqliteConnectionManager::file(&uri).with_flags(flags);
        let customizer = ReaderCustomizer {
            #[cfg(feature = "sqlcipher")]
            key: key.clone(),
        };
        let readers = Pool::builder()
            .max_size(4)
            .connection_customizer(Box::new(customizer))
            .build(manager)?;

        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            readers,
            cipher: VaultCipher::new(key),
        })
    }

    /// Returns the active SQLite `journal_mode` pragma on the writer connection.
    pub async fn journal_mode(&self) -> StoreResult<String> {
        self.with_writer(|conn, _| {
            let mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
            Ok(mode)
        })
        .await
    }

    async fn with_writer<F, T>(&self, f: F) -> StoreResult<T>
    where
        F: FnOnce(&mut Connection, &VaultCipher) -> StoreResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let writer = Arc::clone(&self.writer);
        let cipher = self.cipher.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = writer.lock().unwrap_or_else(PoisonError::into_inner);
            f(&mut guard, &cipher)
        })
        .await?
    }

    async fn with_reader<F, T>(&self, f: F) -> StoreResult<T>
    where
        F: FnOnce(&Connection, &VaultCipher) -> StoreResult<T> + Send + 'static,
        T: Send + 'static,
    {
        let pool = self.readers.clone();
        let cipher = self.cipher.clone();
        tokio::task::spawn_blocking(move || {
            let conn = pool.get()?;
            f(&conn, &cipher)
        })
        .await?
    }
}

fn limit_to_i64(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

fn fmt_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

fn parse_ts(s: &str) -> StoreResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| StoreError::InvalidData(format!("invalid RFC3339 timestamp '{s}': {err}")))
}

fn parse_uuid(s: &str) -> StoreResult<Uuid> {
    Uuid::parse_str(s)
        .map_err(|err| StoreError::InvalidData(format!("invalid UUID '{s}': {err}")))
}

fn parse_domain(s: &str) -> StoreResult<DomainTag> {
    DomainTag::from_str(s).map_err(|err| StoreError::InvalidData(err.to_string()))
}

fn parse_trust(s: &str) -> StoreResult<TrustTaint> {
    TrustTaint::from_str(s).map_err(|err| StoreError::InvalidData(err.to_string()))
}

fn serialize_domains(domains: &BTreeSet<DomainTag>) -> StoreResult<String> {
    let strs: Vec<&str> = domains.iter().map(|d| d.as_str()).collect();
    Ok(serde_json::to_string(&strs)?)
}

fn deserialize_domains(json: &str) -> StoreResult<BTreeSet<DomainTag>> {
    let strs: Vec<String> = serde_json::from_str(json)?;
    strs.into_iter().map(|s| parse_domain(&s)).collect()
}

fn encode_embedding(emb: &[f32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(emb.len() * 4);
    for &v in emb {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

fn decode_embedding(bytes: &[u8]) -> StoreResult<Vec<f32>> {
    if bytes.len() % 4 != 0 {
        return Err(StoreError::InvalidData(format!(
            "embedding byte length {} is not a multiple of 4",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4);
    for chunk in bytes.chunks_exact(4) {
        let arr = [chunk[0], chunk[1], chunk[2], chunk[3]];
        out.push(f32::from_le_bytes(arr));
    }
    Ok(out)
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

/// Replaces non-alphanumeric/non-underscore separators with spaces and quotes each token
/// so punctuated queries (`self-hosted`, `2026-12-03`, `bob@example.com`) match properly
/// while blocking FTS5 operator injection.
fn sanitize_fts_query(query: &str) -> String {
    let normalized: String = query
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
        .map(|tok| format!("\"{tok}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

fn read_memory_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<MemoryEntry> {
    let id_str: String = row.get(0)?;
    let title: String = row.get(1)?;
    let content_enc: Vec<u8> = row.get(2)?;
    let domain_str: String = row.get(3)?;
    let trust_str: String = row.get(4)?;
    let source_refs_json: String = row.get(5)?;
    let emb_blob: Option<Vec<u8>> = row.get(6)?;
    let created_at_str: String = row.get(7)?;
    let updated_at_str: String = row.get(8)?;

    let aad = format!("memories:content:{id_str}:{domain_str}:{trust_str}");
    let content = cipher.decrypt_str(&aad, &content_enc)?;
    let source_refs: Vec<String> = serde_json::from_str(&source_refs_json)?;
    let embedding = match emb_blob {
        Some(blob) => Some(decode_embedding(&blob)?),
        None => None,
    };

    Ok(MemoryEntry {
        id: parse_uuid(&id_str)?,
        title,
        content,
        domain: parse_domain(&domain_str)?,
        trust: parse_trust(&trust_str)?,
        source_refs,
        embedding,
        created_at: parse_ts(&created_at_str)?,
        updated_at: parse_ts(&updated_at_str)?,
    })
}

fn read_thread_row(row: &Row<'_>) -> StoreResult<ChatThread> {
    let id_str: String = row.get(0)?;
    let title: String = row.get(1)?;
    let domains_json: String = row.get(2)?;
    let trust_str: String = row.get(3)?;
    let locked_int: i64 = row.get(4)?;
    let created_at_str: String = row.get(5)?;
    let updated_at_str: String = row.get(6)?;

    Ok(ChatThread {
        id: parse_uuid(&id_str)?,
        title,
        taint_domains: deserialize_domains(&domains_json)?,
        trust: parse_trust(&trust_str)?,
        locked_local: locked_int != 0,
        created_at: parse_ts(&created_at_str)?,
        updated_at: parse_ts(&updated_at_str)?,
    })
}

#[async_trait]
impl DeviceStore for SqliteStore {
    async fn upsert_device(&self, device: &PairedDevice) -> StoreResult<()> {
        let device = device.clone();
        self.with_writer(move |conn, _| {
            conn.execute(
                "INSERT INTO paired_devices
                    (id, name, device_public_key, platform, paired_at, last_seen_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    device_public_key = excluded.device_public_key,
                    platform = excluded.platform,
                    last_seen_at = excluded.last_seen_at,
                    revoked_at = excluded.revoked_at",
                params![
                    device.id.to_string(),
                    device.name,
                    device.device_public_key,
                    device.platform,
                    fmt_ts(device.paired_at),
                    device.last_seen_at.map(fmt_ts),
                    device.revoked_at.map(fmt_ts),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_device(&self, id: Uuid) -> StoreResult<Option<PairedDevice>> {
        self.with_reader(move |conn, _| {
            let mut stmt = conn.prepare(
                "SELECT id, name, device_public_key, platform, paired_at, last_seen_at, revoked_at
                 FROM paired_devices WHERE id = ?1",
            )?;
            let row = stmt
                .query_row(params![id.to_string()], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<String>>(6)?,
                    ))
                })
                .optional()?;

            match row {
                None => Ok(None),
                Some((id_s, name, pk, platform, paired, last_seen, revoked)) => {
                    Ok(Some(PairedDevice {
                        id: parse_uuid(&id_s)?,
                        name,
                        device_public_key: pk,
                        platform,
                        paired_at: parse_ts(&paired)?,
                        last_seen_at: last_seen.as_deref().map(parse_ts).transpose()?,
                        revoked_at: revoked.as_deref().map(parse_ts).transpose()?,
                    }))
                }
            }
        })
        .await
    }

    async fn get_device_by_public_key(&self, public_key: &str) -> StoreResult<Option<PairedDevice>> {
        let public_key = public_key.to_owned();
        self.with_reader(move |conn, _| {
            let mut stmt = conn.prepare(
                "SELECT id, name, device_public_key, platform, paired_at, last_seen_at, revoked_at
                 FROM paired_devices WHERE device_public_key = ?1",
            )?;
            let row = stmt
                .query_row(params![public_key], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<String>>(6)?,
                    ))
                })
                .optional()?;

            match row {
                None => Ok(None),
                Some((id_s, name, pk, platform, paired, last_seen, revoked)) => {
                    Ok(Some(PairedDevice {
                        id: parse_uuid(&id_s)?,
                        name,
                        device_public_key: pk,
                        platform,
                        paired_at: parse_ts(&paired)?,
                        last_seen_at: last_seen.as_deref().map(parse_ts).transpose()?,
                        revoked_at: revoked.as_deref().map(parse_ts).transpose()?,
                    }))
                }
            }
        })
        .await
    }

    async fn list_devices(&self, include_revoked: bool) -> StoreResult<Vec<PairedDevice>> {
        self.with_reader(move |conn, _| {
            let sql = if include_revoked {
                "SELECT id, name, device_public_key, platform, paired_at, last_seen_at, revoked_at
                 FROM paired_devices ORDER BY paired_at DESC"
            } else {
                "SELECT id, name, device_public_key, platform, paired_at, last_seen_at, revoked_at
                 FROM paired_devices WHERE revoked_at IS NULL ORDER BY paired_at DESC"
            };
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                let (id_s, name, pk, platform, paired, last_seen, revoked) = r?;
                out.push(PairedDevice {
                    id: parse_uuid(&id_s)?,
                    name,
                    device_public_key: pk,
                    platform,
                    paired_at: parse_ts(&paired)?,
                    last_seen_at: last_seen.as_deref().map(parse_ts).transpose()?,
                    revoked_at: revoked.as_deref().map(parse_ts).transpose()?,
                });
            }
            Ok(out)
        })
        .await
    }

    async fn revoke_device(&self, id: Uuid, revoked_at: DateTime<Utc>) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE paired_devices SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
                params![fmt_ts(revoked_at), id.to_string()],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn revoke_all_devices(&self, revoked_at: DateTime<Utc>) -> StoreResult<u64> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE paired_devices SET revoked_at = ?1 WHERE revoked_at IS NULL",
                params![fmt_ts(revoked_at)],
            )?;
            Ok(changed as u64)
        })
        .await
    }

    async fn touch_device_seen(&self, id: Uuid, seen_at: DateTime<Utc>) -> StoreResult<()> {
        self.with_writer(move |conn, _| {
            conn.execute(
                "UPDATE paired_devices SET last_seen_at = ?1 WHERE id = ?2",
                params![fmt_ts(seen_at), id.to_string()],
            )?;
            Ok(())
        })
        .await
    }
}

#[async_trait]
impl ThreadStore for SqliteStore {
    async fn create_thread(&self, thread: &ChatThread) -> StoreResult<()> {
        let thread = thread.clone();
        self.with_writer(move |conn, _| {
            let domains_json = serialize_domains(&thread.taint_domains)?;
            conn.execute(
                "INSERT INTO chat_threads
                    (id, title, taint_domains_json, trust, locked_local, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    thread.id.to_string(),
                    thread.title,
                    domains_json,
                    thread.trust.as_str(),
                    i64::from(thread.locked_local),
                    fmt_ts(thread.created_at),
                    fmt_ts(thread.updated_at),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_thread(&self, id: Uuid) -> StoreResult<Option<ChatThread>> {
        self.with_reader(move |conn, _| {
            let mut stmt = conn.prepare(
                "SELECT id, title, taint_domains_json, trust, locked_local, created_at, updated_at
                 FROM chat_threads WHERE id = ?1",
            )?;
            let mut rows = stmt.query(params![id.to_string()])?;
            match rows.next()? {
                Some(row) => Ok(Some(read_thread_row(row)?)),
                None => Ok(None),
            }
        })
        .await
    }

    async fn list_threads(&self, limit: usize) -> StoreResult<Vec<ChatThread>> {
        self.with_reader(move |conn, _| {
            let mut stmt = conn.prepare(
                "SELECT id, title, taint_domains_json, trust, locked_local, created_at, updated_at
                 FROM chat_threads ORDER BY updated_at DESC LIMIT ?1",
            )?;
            let mut rows = stmt.query(params![limit_to_i64(limit)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_thread_row(row)?);
            }
            Ok(out)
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
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing = {
                let mut stmt = tx.prepare(
                    "SELECT id, title, taint_domains_json, trust, locked_local, created_at, updated_at
                     FROM chat_threads WHERE id = ?1",
                )?;
                let mut rows = stmt.query(params![id.to_string()])?;
                match rows.next()? {
                    Some(row) => read_thread_row(row)?,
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
            })
        })
        .await
    }

    async fn append_message(&self, message: &ChatMessage) -> StoreResult<()> {
        let message = message.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = message.id.to_string();
            let thread_id_str = message.thread_id.to_string();
            let aad = format!(
                "chat_messages:content:{id_str}:{thread_id_str}:{}",
                message.trust.as_str()
            );
            let content_enc = cipher.encrypt_str(&aad, &message.content)?;
            let domains_json = serialize_domains(&message.domains)?;

            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing = {
                let mut stmt = tx.prepare(
                    "SELECT id, title, taint_domains_json, trust, locked_local, created_at, updated_at
                     FROM chat_threads WHERE id = ?1",
                )?;
                let mut rows = stmt.query(params![&thread_id_str])?;
                match rows.next()? {
                    Some(row) => read_thread_row(row)?,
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
            let default_policy = PrivacyPolicy::default();
            let merged_locked =
                existing.locked_local || default_policy.contains_local_only(&merged_domains);
            let merged_domains_json = serialize_domains(&merged_domains)?;

            tx.execute(
                "INSERT INTO chat_messages
                    (id, thread_id, role, content_enc, domains_json, trust, model_used, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id_str,
                    &thread_id_str,
                    message.role.as_str(),
                    content_enc,
                    domains_json,
                    message.trust.as_str(),
                    message.model_used,
                    fmt_ts(message.created_at),
                ],
            )?;
            tx.execute(
                "UPDATE chat_threads
                 SET taint_domains_json = ?1, trust = ?2, locked_local = ?3, updated_at = ?4
                 WHERE id = ?5",
                params![
                    merged_domains_json,
                    merged_trust.as_str(),
                    i64::from(merged_locked),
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
                    "SELECT id, thread_id, role, content_enc, domains_json, trust, model_used, created_at
                     FROM chat_messages WHERE thread_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?",
                    vec![
                        Value::Text(thread_id.to_string()),
                        Value::Integer(limit_to_i64(lim)),
                    ],
                    true,
                )
            } else {
                (
                    "SELECT id, thread_id, role, content_enc, domains_json, trust, model_used, created_at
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

                let aad = format!("chat_messages:content:{id_str}:{thread_id_str}:{trust_str}");
                let content = cipher.decrypt_str(&aad, &content_enc)?;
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

#[async_trait]
impl TaskStore for SqliteStore {
    async fn upsert_task(&self, task: &TaskItem) -> StoreResult<()> {
        let task = task.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = task.id.to_string();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT domain, trust FROM tasks WHERE id = ?1",
                    params![&id_str],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let effective_trust = if let Some((existing_domain_s, existing_trust_s)) = existing {
                let existing_domain = parse_domain(&existing_domain_s)?;
                if existing_domain != task.domain {
                    return Err(StoreError::InvalidData(format!(
                        "refusing to change immutable task domain from {existing_domain} to {}",
                        task.domain
                    )));
                }
                let existing_trust = parse_trust(&existing_trust_s)?;
                existing_trust.combine(task.trust)
            } else {
                task.trust
            };

            let notes_enc = match &task.notes {
                Some(notes) => {
                    let aad = format!(
                        "tasks:notes:{id_str}:{}:{}",
                        task.domain.as_str(),
                        effective_trust.as_str()
                    );
                    Some(cipher.encrypt_str(&aad, notes)?)
                }
                None => None,
            };

            tx.execute(
                "INSERT INTO tasks
                    (id, title, notes_enc, status, priority, due_at, domain, trust, source_ref, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(id) DO UPDATE SET
                    title = excluded.title,
                    notes_enc = excluded.notes_enc,
                    status = excluded.status,
                    priority = excluded.priority,
                    due_at = excluded.due_at,
                    trust = excluded.trust,
                    source_ref = excluded.source_ref,
                    updated_at = excluded.updated_at",
                params![
                    id_str,
                    task.title,
                    notes_enc,
                    task.status.as_str(),
                    i64::from(task.priority),
                    task.due_at.map(fmt_ts),
                    task.domain.as_str(),
                    effective_trust.as_str(),
                    task.source_ref,
                    fmt_ts(task.created_at),
                    fmt_ts(task.updated_at),
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn get_task(&self, id: Uuid) -> StoreResult<Option<TaskItem>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, title, notes_enc, status, priority, due_at, domain, trust, source_ref, created_at, updated_at
                 FROM tasks WHERE id = ?1",
            )?;
            let mut rows = stmt.query(params![id.to_string()])?;
            match rows.next()? {
                None => Ok(None),
                Some(row) => Ok(Some(read_task_row(row, cipher)?)),
            }
        })
        .await
    }

    async fn list_tasks(&self, filter: &TaskFilter) -> StoreResult<Vec<TaskItem>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, title, notes_enc, status, priority, due_at, domain, trust, source_ref, created_at, updated_at
                 FROM tasks",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(status) = filter.status {
                clauses.push("status = ?");
                p.push(Value::Text(status.as_str().to_owned()));
            }
            if let Some(domain) = filter.domain {
                clauses.push("domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                clauses.push("trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if let Some(due_before) = filter.due_before {
                clauses.push("due_at IS NOT NULL AND due_at <= ?");
                p.push(Value::Text(fmt_ts(due_before)));
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY priority DESC, created_at ASC");
            if let Some(limit) = filter.limit {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_task_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn delete_task(&self, id: Uuid) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed =
                conn.execute("DELETE FROM tasks WHERE id = ?1", params![id.to_string()])?;
            Ok(changed > 0)
        })
        .await
    }
}

fn read_task_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<TaskItem> {
    let id_str: String = row.get(0)?;
    let title: String = row.get(1)?;
    let notes_enc: Option<Vec<u8>> = row.get(2)?;
    let status_str: String = row.get(3)?;
    let priority: i64 = row.get(4)?;
    let due_at_str: Option<String> = row.get(5)?;
    let domain_str: String = row.get(6)?;
    let trust_str: String = row.get(7)?;
    let source_ref: Option<String> = row.get(8)?;
    let created_at_str: String = row.get(9)?;
    let updated_at_str: String = row.get(10)?;

    let notes = match notes_enc {
        Some(blob) => {
            let aad = format!("tasks:notes:{id_str}:{domain_str}:{trust_str}");
            Some(cipher.decrypt_str(&aad, &blob)?)
        }
        None => None,
    };

    Ok(TaskItem {
        id: parse_uuid(&id_str)?,
        title,
        notes,
        status: TaskStatus::from_str(&status_str)
            .map_err(|err| StoreError::InvalidData(err.to_string()))?,
        priority: u8::try_from(priority)
            .map_err(|_| StoreError::InvalidData(format!("invalid task priority: {priority}")))?,
        due_at: due_at_str.as_deref().map(parse_ts).transpose()?,
        domain: parse_domain(&domain_str)?,
        trust: parse_trust(&trust_str)?,
        source_ref,
        created_at: parse_ts(&created_at_str)?,
        updated_at: parse_ts(&updated_at_str)?,
    })
}

#[async_trait]
impl ApprovalStore for SqliteStore {
    async fn create_approval(&self, approval: &PendingApproval) -> StoreResult<()> {
        let approval = approval.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = approval.id.to_string();
            let args_enc = cipher.encrypt_str(
                &format!(
                    "pending_approvals:arguments:{id_str}:{}:{}",
                    approval.tool_name, approval.server_name
                ),
                &approval.arguments_json,
            )?;
            let diff_enc = cipher.encrypt_str(
                &format!(
                    "pending_approvals:human_diff:{id_str}:{}:{}",
                    approval.tool_name, approval.server_name
                ),
                &approval.human_diff,
            )?;
            conn.execute(
                "INSERT INTO pending_approvals
                    (id, tool_name, server_name, arguments_enc, human_diff_enc, status, requested_at, decided_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    id_str,
                    approval.tool_name,
                    approval.server_name,
                    args_enc,
                    diff_enc,
                    approval.status.as_str(),
                    fmt_ts(approval.requested_at),
                    approval.decided_at.map(fmt_ts),
                    fmt_ts(approval.expires_at),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_approval(&self, id: Uuid) -> StoreResult<Option<PendingApproval>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, tool_name, server_name, arguments_enc, human_diff_enc, status, requested_at, decided_at, expires_at
                 FROM pending_approvals WHERE id = ?1",
            )?;
            let mut rows = stmt.query(params![id.to_string()])?;
            match rows.next()? {
                None => Ok(None),
                Some(row) => Ok(Some(read_approval_row(row, cipher)?)),
            }
        })
        .await
    }

    async fn list_approvals(&self, filter: &ApprovalFilter) -> StoreResult<Vec<PendingApproval>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, tool_name, server_name, arguments_enc, human_diff_enc, status, requested_at, decided_at, expires_at
                 FROM pending_approvals",
            );
            let mut p: Vec<Value> = Vec::new();
            if let Some(status) = filter.status {
                sql.push_str(" WHERE status = ?");
                p.push(Value::Text(status.as_str().to_owned()));
            }
            sql.push_str(" ORDER BY requested_at DESC");
            if let Some(limit) = filter.limit {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_approval_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn decide_approval(
        &self,
        id: Uuid,
        status: ApprovalStatus,
        decided_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        if status == ApprovalStatus::Pending {
            return Err(StoreError::InvalidData(
                "cannot decide approval with Pending status".to_owned(),
            ));
        }
        self.with_writer(move |conn, _| {
            let decided_ts = fmt_ts(decided_at);
            let changed = if status == ApprovalStatus::Approved {
                conn.execute(
                    "UPDATE pending_approvals SET status = ?1, decided_at = ?2
                     WHERE id = ?3 AND status = 'pending' AND expires_at > ?4",
                    params![status.as_str(), &decided_ts, id.to_string(), &decided_ts],
                )?
            } else {
                conn.execute(
                    "UPDATE pending_approvals SET status = ?1, decided_at = ?2
                     WHERE id = ?3 AND status = 'pending'",
                    params![status.as_str(), &decided_ts, id.to_string()],
                )?
            };
            Ok(changed > 0)
        })
        .await
    }
}

fn read_approval_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<PendingApproval> {
    let id_str: String = row.get(0)?;
    let tool_name: String = row.get(1)?;
    let server_name: String = row.get(2)?;
    let args_enc: Vec<u8> = row.get(3)?;
    let diff_enc: Vec<u8> = row.get(4)?;
    let status_str: String = row.get(5)?;
    let requested_at_str: String = row.get(6)?;
    let decided_at_str: Option<String> = row.get(7)?;
    let expires_at_str: String = row.get(8)?;

    let arguments_json = cipher.decrypt_str(
        &format!("pending_approvals:arguments:{id_str}:{tool_name}:{server_name}"),
        &args_enc,
    )?;
    let human_diff = cipher.decrypt_str(
        &format!("pending_approvals:human_diff:{id_str}:{tool_name}:{server_name}"),
        &diff_enc,
    )?;

    Ok(PendingApproval {
        id: parse_uuid(&id_str)?,
        tool_name,
        server_name,
        arguments_json,
        human_diff,
        status: ApprovalStatus::from_str(&status_str)
            .map_err(|err| StoreError::InvalidData(err.to_string()))?,
        requested_at: parse_ts(&requested_at_str)?,
        decided_at: decided_at_str.as_deref().map(parse_ts).transpose()?,
        expires_at: parse_ts(&expires_at_str)?,
    })
}

#[async_trait]
impl MemoryStore for SqliteStore {
    async fn upsert_memory(&self, entry: &MemoryEntry) -> StoreResult<()> {
        let entry = entry.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = entry.id.to_string();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT domain, trust FROM memories WHERE id = ?1",
                    params![&id_str],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            let effective_trust = if let Some((existing_domain_s, existing_trust_s)) = existing {
                let existing_domain = parse_domain(&existing_domain_s)?;
                if existing_domain != entry.domain {
                    return Err(StoreError::InvalidData(format!(
                        "refusing to change immutable memory domain from {existing_domain} to {}",
                        entry.domain
                    )));
                }
                let existing_trust = parse_trust(&existing_trust_s)?;
                existing_trust.combine(entry.trust)
            } else {
                entry.trust
            };

            let aad = format!(
                "memories:content:{id_str}:{}:{}",
                entry.domain.as_str(),
                effective_trust.as_str()
            );
            let content_enc = cipher.encrypt_str(&aad, &entry.content)?;
            let source_refs_json = serde_json::to_string(&entry.source_refs)?;
            let emb_blob = entry.embedding.as_deref().map(encode_embedding);

            tx.execute(
                "INSERT INTO memories
                    (id, title, fts_body, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(id) DO UPDATE SET
                    title = excluded.title,
                    fts_body = excluded.fts_body,
                    content_enc = excluded.content_enc,
                    trust = excluded.trust,
                    source_refs_json = excluded.source_refs_json,
                    embedding = excluded.embedding,
                    updated_at = excluded.updated_at",
                params![
                    id_str,
                    entry.title,
                    entry.content,
                    content_enc,
                    entry.domain.as_str(),
                    effective_trust.as_str(),
                    source_refs_json,
                    emb_blob,
                    fmt_ts(entry.created_at),
                    fmt_ts(entry.updated_at),
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn get_memory(&self, id: Uuid) -> StoreResult<Option<MemoryEntry>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, title, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at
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
                "SELECT id, title, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at
                 FROM memories",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(domain) = filter.domain {
                clauses.push("domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                clauses.push("trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if let Some(since) = filter.since {
                clauses.push("created_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                clauses.push("created_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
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
        let fts_query = sanitize_fts_query(query);
        if fts_query.is_empty() {
            return Ok(Vec::new());
        }
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT m.id, m.title, m.content_enc, m.domain, m.trust, m.source_refs_json, m.embedding, m.created_at, m.updated_at, bm25(memories_fts) AS rank_score
                 FROM memories_fts
                 JOIN memories m ON m.rowid = memories_fts.rowid
                 WHERE memories_fts MATCH ?",
            );
            let mut p: Vec<Value> = vec![Value::Text(fts_query)];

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
            // SQLite FTS5 bm25() returns more negative values for stronger matches.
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
        })
        .await
    }

    async fn search_memories_hybrid(
        &self,
        query: &str,
        query_embedding: Option<&[f32]>,
        filter: &MemoryFilter,
    ) -> StoreResult<Vec<MemorySearchHit>> {
        let fts_query = sanitize_fts_query(query);
        let query_vec = query_embedding.map(<[f32]>::to_vec);
        let filter = filter.clone();
        let limit = filter.limit.unwrap_or(20);
        let top_k = limit.saturating_mul(3).max(50);

        self.with_reader(move |conn, cipher| {
            let mut entries_by_id: HashMap<Uuid, MemoryEntry> = HashMap::new();
            let mut bm25_ranks: HashMap<Uuid, usize> = HashMap::new();
            let mut vector_ranks: HashMap<Uuid, usize> = HashMap::new();

            // 1. FTS5 BM25 leg
            if !fts_query.is_empty() {
                let mut sql = String::from(
                    "SELECT m.id, m.title, m.content_enc, m.domain, m.trust, m.source_refs_json, m.embedding, m.created_at, m.updated_at, bm25(memories_fts) AS rank_score
                     FROM memories_fts
                     JOIN memories m ON m.rowid = memories_fts.rowid
                     WHERE memories_fts MATCH ?",
                );
                let mut p: Vec<Value> = vec![Value::Text(fts_query)];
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
                sql.push_str(" ORDER BY rank_score ASC LIMIT ?");
                p.push(Value::Integer(limit_to_i64(top_k)));

                let mut stmt = conn.prepare(&sql)?;
                let mut rows = stmt.query(params_from_iter(p.iter()))?;
                let mut rank = 1_usize;
                while let Some(row) = rows.next()? {
                    let entry = read_memory_row(row, cipher)?;
                    bm25_ranks.insert(entry.id, rank);
                    entries_by_id.insert(entry.id, entry);
                    rank += 1;
                }
            }

            // 2. Float32 cosine-similarity vector leg:
            //    Score (id, embedding) first and decrypt ONLY the top-K winners.
            if let Some(qvec) = query_vec.as_deref() {
                let mut sql = String::from(
                    "SELECT id, embedding FROM memories WHERE embedding IS NOT NULL",
                );
                let mut p: Vec<Value> = Vec::new();
                if let Some(domain) = filter.domain {
                    sql.push_str(" AND domain = ?");
                    p.push(Value::Text(domain.as_str().to_owned()));
                }
                if let Some(trust) = filter.trust {
                    sql.push_str(" AND trust = ?");
                    p.push(Value::Text(trust.as_str().to_owned()));
                }
                if let Some(since) = filter.since {
                    sql.push_str(" AND created_at >= ?");
                    p.push(Value::Text(fmt_ts(since)));
                }
                if let Some(until) = filter.until {
                    sql.push_str(" AND created_at <= ?");
                    p.push(Value::Text(fmt_ts(until)));
                }

                let mut stmt = conn.prepare(&sql)?;
                let mut rows = stmt.query(params_from_iter(p.iter()))?;
                let mut scored: Vec<(Uuid, f64)> = Vec::new();
                while let Some(row) = rows.next()? {
                    let id_str: String = row.get(0)?;
                    let emb_blob: Vec<u8> = row.get(1)?;
                    let emb = decode_embedding(&emb_blob)?;
                    let sim = cosine_similarity(qvec, &emb);
                    if sim > 0.0 {
                        scored.push((parse_uuid(&id_str)?, sim));
                    }
                }
                scored.sort_by(|a, b| b.1.total_cmp(&a.1));
                scored.truncate(top_k);

                let mut fetch_stmt = conn.prepare(
                    "SELECT id, title, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at
                     FROM memories WHERE id = ?1",
                )?;
                for (idx, (id, _sim)) in scored.into_iter().enumerate() {
                    vector_ranks.insert(id, idx + 1);
                    if let std::collections::hash_map::Entry::Vacant(slot) = entries_by_id.entry(id)
                    {
                        let mut r = fetch_stmt.query(params![id.to_string()])?;
                        if let Some(row) = r.next()? {
                            slot.insert(read_memory_row(row, cipher)?);
                        }
                    }
                }
            }

            // 3. Reciprocal Rank Fusion (RRF)
            let mut hits: Vec<MemorySearchHit> = entries_by_id
                .into_iter()
                .map(|(id, entry)| {
                    let b_rank = bm25_ranks.get(&id).copied();
                    let v_rank = vector_ranks.get(&id).copied();
                    let mut rrf = 0.0_f64;
                    if let Some(r) = b_rank {
                        rrf += 1.0 / (RRF_K + r as f64);
                    }
                    if let Some(r) = v_rank {
                        rrf += 1.0 / (RRF_K + r as f64);
                    }
                    MemorySearchHit {
                        entry,
                        score: rrf,
                        bm25_rank: b_rank,
                        vector_rank: v_rank,
                    }
                })
                .collect();

            hits.sort_by(|a, b| b.score.total_cmp(&a.score));
            hits.truncate(limit);
            Ok(hits)
        })
        .await
    }
}

#[async_trait]
impl RawCaptureStore for SqliteStore {
    async fn insert_raw_capture(&self, capture: &RawCapture) -> StoreResult<()> {
        let capture = capture.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = capture.id.to_string();
            let domain_s = capture.domain.as_str();
            let trust_s = capture.trust.as_str();
            let content_enc = cipher.encrypt_str(
                &format!("raw_captures:content:{id_str}:{domain_s}:{trust_s}"),
                &capture.content,
            )?;
            let metadata_enc = match &capture.metadata_json {
                Some(meta) => Some(cipher.encrypt_str(
                    &format!("raw_captures:metadata:{id_str}:{domain_s}:{trust_s}"),
                    meta,
                )?),
                None => None,
            };

            conn.execute(
                "INSERT INTO raw_captures
                    (id, source, content_enc, domain, trust, metadata_enc, captured_at, expires_at, consolidated)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    id_str,
                    capture.source,
                    content_enc,
                    domain_s,
                    trust_s,
                    metadata_enc,
                    fmt_ts(capture.captured_at),
                    fmt_ts(capture.expires_at),
                    i64::from(capture.consolidated),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn list_raw_captures(&self, filter: &RawCaptureFilter) -> StoreResult<Vec<RawCapture>> {
        let filter = filter.clone();
        let now = Utc::now();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, source, content_enc, domain, trust, metadata_enc, captured_at, expires_at, consolidated
                 FROM raw_captures WHERE expires_at > ?",
            );
            let mut p: Vec<Value> = vec![Value::Text(fmt_ts(now))];

            if let Some(source) = filter.source {
                sql.push_str(" AND source = ?");
                p.push(Value::Text(source));
            }
            if let Some(domain) = filter.domain {
                sql.push_str(" AND domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                sql.push_str(" AND trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if filter.unconsolidated_only {
                sql.push_str(" AND consolidated = 0");
            }
            if let Some(since) = filter.since {
                sql.push_str(" AND captured_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                sql.push_str(" AND captured_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
            }
            sql.push_str(" ORDER BY captured_at ASC");
            if let Some(limit) = filter.limit {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let id_str: String = row.get(0)?;
                let source: String = row.get(1)?;
                let content_enc: Vec<u8> = row.get(2)?;
                let domain_str: String = row.get(3)?;
                let trust_str: String = row.get(4)?;
                let metadata_enc: Option<Vec<u8>> = row.get(5)?;
                let captured_at_str: String = row.get(6)?;
                let expires_at_str: String = row.get(7)?;
                let consolidated_int: i64 = row.get(8)?;

                let content = cipher.decrypt_str(
                    &format!("raw_captures:content:{id_str}:{domain_str}:{trust_str}"),
                    &content_enc,
                )?;
                let metadata_json = match metadata_enc {
                    Some(blob) => Some(cipher.decrypt_str(
                        &format!("raw_captures:metadata:{id_str}:{domain_str}:{trust_str}"),
                        &blob,
                    )?),
                    None => None,
                };
                out.push(RawCapture {
                    id: parse_uuid(&id_str)?,
                    source,
                    content,
                    domain: parse_domain(&domain_str)?,
                    trust: parse_trust(&trust_str)?,
                    metadata_json,
                    captured_at: parse_ts(&captured_at_str)?,
                    expires_at: parse_ts(&expires_at_str)?,
                    consolidated: consolidated_int != 0,
                });
            }
            Ok(out)
        })
        .await
    }

    async fn mark_consolidated(&self, ids: &[Uuid]) -> StoreResult<u64> {
        let ids = ids.to_vec();
        if ids.is_empty() {
            return Ok(0);
        }
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut total = 0_u64;
            {
                let mut stmt =
                    tx.prepare("UPDATE raw_captures SET consolidated = 1 WHERE id = ?1")?;
                for id in ids {
                    total += stmt.execute(params![id.to_string()])? as u64;
                }
            }
            tx.commit()?;
            Ok(total)
        })
        .await
    }

    async fn purge_expired_raw_captures(&self, now: DateTime<Utc>) -> StoreResult<u64> {
        self.with_writer(move |conn, _| {
            let deleted = conn.execute(
                "DELETE FROM raw_captures WHERE expires_at <= ?1",
                params![fmt_ts(now)],
            )?;
            Ok(deleted as u64)
        })
        .await
    }

    async fn purge_since(&self, since: DateTime<Utc>) -> StoreResult<u64> {
        self.with_writer(move |conn, _| {
            let deleted = conn.execute(
                "DELETE FROM raw_captures WHERE captured_at >= ?1",
                params![fmt_ts(since)],
            )?;
            Ok(deleted as u64)
        })
        .await
    }
}

#[async_trait]
impl TimeSeriesStore for SqliteStore {
    async fn insert_health_metric(&self, metric: &HealthMetric) -> StoreResult<()> {
        let metric = metric.clone();
        self.with_writer(move |conn, _| {
            conn.execute(
                "INSERT INTO health_metrics
                    (id, metric_type, value, unit, source, recorded_at, domain, trust)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    metric.id.to_string(),
                    metric.metric_type,
                    metric.value,
                    metric.unit,
                    metric.source,
                    fmt_ts(metric.recorded_at),
                    metric.domain.as_str(),
                    metric.trust.as_str(),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn insert_health_metrics_batch(&self, metrics: &[HealthMetric]) -> StoreResult<usize> {
        let metrics = metrics.to_vec();
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let count = metrics.len();
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO health_metrics
                        (id, metric_type, value, unit, source, recorded_at, domain, trust)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )?;
                for m in metrics {
                    stmt.execute(params![
                        m.id.to_string(),
                        m.metric_type,
                        m.value,
                        m.unit,
                        m.source,
                        fmt_ts(m.recorded_at),
                        m.domain.as_str(),
                        m.trust.as_str(),
                    ])?;
                }
            }
            tx.commit()?;
            Ok(count)
        })
        .await
    }

    async fn query_health_metrics(
        &self,
        filter: &HealthMetricFilter,
    ) -> StoreResult<Vec<HealthMetric>> {
        let filter = filter.clone();
        self.with_reader(move |conn, _| {
            let mut sql = String::from(
                "SELECT id, metric_type, value, unit, source, recorded_at, domain, trust
                 FROM health_metrics",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(metric_type) = filter.metric_type {
                clauses.push("metric_type = ?");
                p.push(Value::Text(metric_type));
            }
            if let Some(source) = filter.source {
                clauses.push("source = ?");
                p.push(Value::Text(source));
            }
            if let Some(domain) = filter.domain {
                clauses.push("domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                clauses.push("trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if let Some(since) = filter.since {
                clauses.push("recorded_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                clauses.push("recorded_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY recorded_at DESC");
            if let Some(limit) = filter.limit {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let id_str: String = row.get(0)?;
                let metric_type: String = row.get(1)?;
                let value: f64 = row.get(2)?;
                let unit: String = row.get(3)?;
                let source: String = row.get(4)?;
                let recorded_at_str: String = row.get(5)?;
                let domain_str: String = row.get(6)?;
                let trust_str: String = row.get(7)?;
                out.push(HealthMetric {
                    id: parse_uuid(&id_str)?,
                    metric_type,
                    value,
                    unit,
                    source,
                    recorded_at: parse_ts(&recorded_at_str)?,
                    domain: parse_domain(&domain_str)?,
                    trust: parse_trust(&trust_str)?,
                });
            }
            Ok(out)
        })
        .await
    }
}

#[async_trait]
impl LedgerStore for SqliteStore {
    async fn insert_transaction(&self, tx_item: &LedgerTransaction) -> StoreResult<()> {
        let tx_item = tx_item.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = tx_item.id.to_string();
            let memo_enc = match &tx_item.memo {
                Some(memo) => Some(cipher.encrypt_str(
                    &format!(
                        "ledger_transactions:memo:{id_str}:{}:{}:{}",
                        tx_item.account,
                        tx_item.domain.as_str(),
                        tx_item.trust.as_str()
                    ),
                    memo,
                )?),
                None => None,
            };
            conn.execute(
                "INSERT INTO ledger_transactions
                    (id, account, merchant, amount_cents, currency, category, memo_enc, transacted_at, domain, trust)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    id_str,
                    tx_item.account,
                    tx_item.merchant,
                    tx_item.amount_cents,
                    tx_item.currency,
                    tx_item.category,
                    memo_enc,
                    fmt_ts(tx_item.transacted_at),
                    tx_item.domain.as_str(),
                    tx_item.trust.as_str(),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn insert_transactions_batch(&self, txs: &[LedgerTransaction]) -> StoreResult<usize> {
        let txs = txs.to_vec();
        self.with_writer(move |conn, cipher| {
            let db_tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let count = txs.len();
            {
                let mut stmt = db_tx.prepare(
                    "INSERT INTO ledger_transactions
                        (id, account, merchant, amount_cents, currency, category, memo_enc, transacted_at, domain, trust)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )?;
                for item in txs {
                    let id_str = item.id.to_string();
                    let memo_enc = match &item.memo {
                        Some(memo) => Some(cipher.encrypt_str(
                            &format!(
                                "ledger_transactions:memo:{id_str}:{}:{}:{}",
                                item.account,
                                item.domain.as_str(),
                                item.trust.as_str()
                            ),
                            memo,
                        )?),
                        None => None,
                    };
                    stmt.execute(params![
                        id_str,
                        item.account,
                        item.merchant,
                        item.amount_cents,
                        item.currency,
                        item.category,
                        memo_enc,
                        fmt_ts(item.transacted_at),
                        item.domain.as_str(),
                        item.trust.as_str(),
                    ])?;
                }
            }
            db_tx.commit()?;
            Ok(count)
        })
        .await
    }

    async fn query_transactions(&self, filter: &LedgerFilter) -> StoreResult<Vec<LedgerTransaction>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, account, merchant, amount_cents, currency, category, memo_enc, transacted_at, domain, trust
                 FROM ledger_transactions",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(account) = filter.account {
                clauses.push("account = ?");
                p.push(Value::Text(account));
            }
            if let Some(category) = filter.category {
                clauses.push("category = ?");
                p.push(Value::Text(category));
            }
            if let Some(merchant_sub) = filter.merchant_contains {
                clauses.push("merchant LIKE ? ESCAPE '\\'");
                p.push(Value::Text(format!("%{}%", escape_like(&merchant_sub))));
            }
            if let Some(domain) = filter.domain {
                clauses.push("domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                clauses.push("trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if let Some(since) = filter.since {
                clauses.push("transacted_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                clauses.push("transacted_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY transacted_at DESC");
            if let Some(limit) = filter.limit {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(limit)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let id_str: String = row.get(0)?;
                let account: String = row.get(1)?;
                let merchant: String = row.get(2)?;
                let amount_cents: i64 = row.get(3)?;
                let currency: String = row.get(4)?;
                let category: Option<String> = row.get(5)?;
                let memo_enc: Option<Vec<u8>> = row.get(6)?;
                let transacted_at_str: String = row.get(7)?;
                let domain_str: String = row.get(8)?;
                let trust_str: String = row.get(9)?;

                let memo = match memo_enc {
                    Some(blob) => Some(cipher.decrypt_str(
                        &format!(
                            "ledger_transactions:memo:{id_str}:{account}:{domain_str}:{trust_str}"
                        ),
                        &blob,
                    )?),
                    None => None,
                };
                out.push(LedgerTransaction {
                    id: parse_uuid(&id_str)?,
                    account,
                    merchant,
                    amount_cents,
                    currency,
                    category,
                    memo,
                    transacted_at: parse_ts(&transacted_at_str)?,
                    domain: parse_domain(&domain_str)?,
                    trust: parse_trust(&trust_str)?,
                });
            }
            Ok(out)
        })
        .await
    }
}

#[async_trait]
impl InsightStore for SqliteStore {
    async fn insert_insight(&self, insight: &ProactiveInsight) -> StoreResult<()> {
        let insight = insight.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = insight.id.to_string();
            let body_enc = cipher.encrypt_str(
                &format!(
                    "proactive_insights:body:{id_str}:{}:{}",
                    insight.domain.as_str(),
                    insight.trust.as_str()
                ),
                &insight.body,
            )?;
            conn.execute(
                "INSERT INTO proactive_insights
                    (id, fingerprint, title, body_enc, redacted_summary, domain, trust, severity, acknowledged, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    id_str,
                    insight.fingerprint,
                    insight.title,
                    body_enc,
                    insight.redacted_summary,
                    insight.domain.as_str(),
                    insight.trust.as_str(),
                    insight.severity.as_str(),
                    i64::from(insight.acknowledged),
                    fmt_ts(insight.created_at),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn list_insights(&self, filter: &InsightFilter) -> StoreResult<Vec<ProactiveInsight>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, fingerprint, title, body_enc, redacted_summary, domain, trust, severity, acknowledged, created_at
                 FROM proactive_insights",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(domain) = filter.domain {
                clauses.push("domain = ?");
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if filter.unacknowledged_only {
                clauses.push("acknowledged = 0");
            }
            if let Some(since) = filter.since {
                clauses.push("created_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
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
                let id_str: String = row.get(0)?;
                let fingerprint: String = row.get(1)?;
                let title: String = row.get(2)?;
                let body_enc: Vec<u8> = row.get(3)?;
                let redacted_summary: String = row.get(4)?;
                let domain_str: String = row.get(5)?;
                let trust_str: String = row.get(6)?;
                let severity_str: String = row.get(7)?;
                let ack_int: i64 = row.get(8)?;
                let created_at_str: String = row.get(9)?;

                let body = cipher.decrypt_str(
                    &format!("proactive_insights:body:{id_str}:{domain_str}:{trust_str}"),
                    &body_enc,
                )?;
                out.push(ProactiveInsight {
                    id: parse_uuid(&id_str)?,
                    fingerprint,
                    title,
                    body,
                    redacted_summary,
                    domain: parse_domain(&domain_str)?,
                    trust: parse_trust(&trust_str)?,
                    severity: InsightSeverity::from_str(&severity_str)
                        .map_err(|err| StoreError::InvalidData(err.to_string()))?,
                    acknowledged: ack_int != 0,
                    created_at: parse_ts(&created_at_str)?,
                });
            }
            Ok(out)
        })
        .await
    }

    async fn acknowledge_insight(&self, id: Uuid) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE proactive_insights SET acknowledged = 1 WHERE id = ?1 AND acknowledged = 0",
                params![id.to_string()],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn check_and_record_fingerprint(
        &self,
        fingerprint: &str,
        now: DateTime<Utc>,
        cooldown: Duration,
    ) -> StoreResult<bool> {
        let next_cooldown = now
            .checked_add_signed(cooldown)
            .ok_or_else(|| StoreError::InvalidData("cooldown duration overflow".to_owned()))?;
        let fingerprint = fingerprint.to_owned();
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing_cooldown: Option<String> = tx
                .query_row(
                    "SELECT cooldown_until FROM insight_fingerprints WHERE fingerprint = ?1",
                    params![&fingerprint],
                    |row| row.get(0),
                )
                .optional()?;

            if let Some(cooldown_str) = existing_cooldown {
                let cooldown_until = parse_ts(&cooldown_str)?;
                if now < cooldown_until {
                    tx.execute(
                        "UPDATE insight_fingerprints SET last_seen_at = ?1, hit_count = hit_count + 1 WHERE fingerprint = ?2",
                        params![fmt_ts(now), &fingerprint],
                    )?;
                    tx.commit()?;
                    return Ok(false);
                }
            }

            tx.execute(
                "INSERT INTO insight_fingerprints (fingerprint, first_seen_at, last_seen_at, cooldown_until, hit_count)
                 VALUES (?1, ?2, ?2, ?3, 1)
                 ON CONFLICT(fingerprint) DO UPDATE SET
                    last_seen_at = excluded.last_seen_at,
                    cooldown_until = excluded.cooldown_until,
                    hit_count = hit_count + 1",
                params![&fingerprint, fmt_ts(now), fmt_ts(next_cooldown)],
            )?;
            tx.commit()?;
            Ok(true)
        })
        .await
    }

    async fn is_fingerprint_in_cooldown(
        &self,
        fingerprint: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let fingerprint = fingerprint.to_owned();
        self.with_reader(move |conn, _| {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT cooldown_until FROM insight_fingerprints WHERE fingerprint = ?1",
                    params![&fingerprint],
                    |row| row.get(0),
                )
                .optional()?;
            match existing {
                Some(ts_str) => Ok(now < parse_ts(&ts_str)?),
                None => Ok(false),
            }
        })
        .await
    }
}

#[async_trait]
impl AuditStore for SqliteStore {
    async fn append_audit_event(&self, event: &AuditEvent) -> StoreResult<()> {
        let event = event.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = event.id.to_string();
            let detail_enc = cipher.encrypt_str(
                &format!(
                    "audit_events:detail:{id_str}:{}:{}",
                    event.event_type,
                    event.trust.as_str()
                ),
                &event.detail_json,
            )?;
            let domains_json = serialize_domains(&event.domains)?;
            conn.execute(
                "INSERT INTO audit_events
                    (id, event_type, actor, domains_json, trust, outcome, detail_enc, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    id_str,
                    event.event_type,
                    event.actor,
                    domains_json,
                    event.trust.as_str(),
                    event.outcome,
                    detail_enc,
                    fmt_ts(event.created_at),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn query_audit_events(&self, filter: &AuditFilter) -> StoreResult<Vec<AuditEvent>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, event_type, actor, domains_json, trust, outcome, detail_enc, created_at
                 FROM audit_events",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(event_type) = filter.event_type {
                clauses.push("event_type = ?");
                p.push(Value::Text(event_type));
            }
            if let Some(domain) = filter.domain {
                clauses.push(
                    "EXISTS (SELECT 1 FROM json_each(audit_events.domains_json) WHERE value = ?)",
                );
                p.push(Value::Text(domain.as_str().to_owned()));
            }
            if let Some(trust) = filter.trust {
                clauses.push("trust = ?");
                p.push(Value::Text(trust.as_str().to_owned()));
            }
            if let Some(since) = filter.since {
                clauses.push("created_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.until {
                clauses.push("created_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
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
                let id_str: String = row.get(0)?;
                let event_type: String = row.get(1)?;
                let actor: String = row.get(2)?;
                let domains_json: String = row.get(3)?;
                let trust_str: String = row.get(4)?;
                let outcome: String = row.get(5)?;
                let detail_enc: Vec<u8> = row.get(6)?;
                let created_at_str: String = row.get(7)?;

                let detail_json = cipher.decrypt_str(
                    &format!("audit_events:detail:{id_str}:{event_type}:{trust_str}"),
                    &detail_enc,
                )?;
                out.push(AuditEvent {
                    id: parse_uuid(&id_str)?,
                    event_type,
                    actor,
                    domains: deserialize_domains(&domains_json)?,
                    trust: parse_trust(&trust_str)?,
                    outcome,
                    detail_json,
                    created_at: parse_ts(&created_at_str)?,
                });
            }
            Ok(out)
        })
        .await
    }
}

#[async_trait]
impl SecretVaultStore for SqliteStore {
    async fn put_secret(&self, key: &str, value: &[u8]) -> StoreResult<()> {
        let key = key.to_owned();
        let value = value.to_vec();
        self.with_writer(move |conn, cipher| {
            let value_enc = cipher.encrypt_bytes(&format!("secrets_vault:value:{key}"), &value)?;
            conn.execute(
                "INSERT INTO secrets_vault (key, value_enc, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET
                    value_enc = excluded.value_enc,
                    updated_at = excluded.updated_at",
                params![key, value_enc, fmt_ts(Utc::now())],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_secret(&self, key: &str) -> StoreResult<Option<Zeroizing<Vec<u8>>>> {
        let key = key.to_owned();
        self.with_reader(move |conn, cipher| {
            let blob: Option<Vec<u8>> = conn
                .query_row(
                    "SELECT value_enc FROM secrets_vault WHERE key = ?1",
                    params![&key],
                    |row| row.get(0),
                )
                .optional()?;
            match blob {
                Some(b) => Ok(Some(
                    cipher.decrypt_bytes(&format!("secrets_vault:value:{key}"), &b)?,
                )),
                None => Ok(None),
            }
        })
        .await
    }

    async fn delete_secret(&self, key: &str) -> StoreResult<bool> {
        let key = key.to_owned();
        self.with_writer(move |conn, _| {
            let changed = conn.execute("DELETE FROM secrets_vault WHERE key = ?1", params![key])?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_secret_keys(&self) -> StoreResult<Vec<String>> {
        self.with_reader(|conn, _| {
            let mut stmt = conn.prepare("SELECT key FROM secrets_vault ORDER BY key ASC")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            let mut keys = Vec::new();
            for r in rows {
                keys.push(r?);
            }
            Ok(keys)
        })
        .await
    }
}
