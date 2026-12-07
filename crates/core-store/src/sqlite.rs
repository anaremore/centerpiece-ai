use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration, SecondsFormat, Utc};
use core_types::lifecycle::{
    ConflictKind, ConflictResolution, ConflictStatus, FactKey, SupersessionWitness,
};
use core_types::{
    ApprovalStatus, AuditEvent, ChatMessage, ChatRole, ChatThread, DevicePlatform, DeviceRole,
    DomainTag, HealthMetric,
    InsightSeverity, JobAction, JobRun, JobRunOutcome, JobStatus, LedgerTransaction, MemoryEntry,
    MisfirePolicy, PairedDevice, PendingApproval, ProactiveInsight, RawCapture,
    ScheduledJob, TaskItem, TaskStatus, TriggerSpec, TrustTaint, MAX_SCHEDULER_YEAR,
    MIN_SCHEDULER_YEAR,
};
use r2d2::{CustomizeConnection, Pool};
use sha2::Digest as _;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::types::Value;
use rusqlite::{
    params, params_from_iter, Connection, OpenFlags, OptionalExtension, Row, Transaction,
    TransactionBehavior,
};
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

use crate::crypto::{StoreKey, VaultCipher};
use crate::error::{StoreError, StoreResult};
use crate::salient;
use crate::schema::apply_migrations;
use crate::search::{
    self, MessageSearchHit, SearchQuery, ThreadCursor, ThreadPage, MAX_HITS_PER_THREAD,
    MAX_SEARCH_SCAN_MESSAGES, MAX_SEARCH_SCAN_THREADS,
};
use crate::traits::{
    ApprovalFilter, ApprovalStore, AuditFilter, AuditStore, DeviceMetadataUpdate, DeviceStore, HealthMetricFilter,
    InsightCompletion, InsightFilter, InsightStore, LedgerFilter, LedgerStore, LocalSession, LocalSessionStore,
    ConflictResolveOutcome, JudgedConflictOutcome, JudgedMemoryRef, MemoryConflict, MemoryFilter,
    MemoryLifecycle, MemorySearchHit, MemoryStore, QueryEmbedding, RawCaptureFilter, RawCaptureStore, RememberOutcome,
    ScheduledJobStore, SecretVaultStore, SyncCursor, SyncCursorStatus, SyncCursorStore, TaskFilter,
    TaskInsertOutcome, TaskStore, ThreadArchiveFilter, ThreadStore, TimeSeriesStore, UsageStore,
};
use crate::usage::{
    sanitize_model_label, sanitize_profile_label, LaneTotals, ProfileTotals, UsageBucket,
    UsageEvent, UsageFailover, UsageLane, UsageSummary, UsageTotals, MAX_RECENT_FAILOVERS,
    MAX_USAGE_BUCKETS,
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
/// FTS5 / encrypted-token + float32 vector hybrid RRF search, and `XChaCha20-Poly1305`
/// column/vault encryption (plus full page-level SQLCipher AES-256 under `--features sqlcipher`).
#[derive(Clone, Debug)]
pub struct SqliteStore {
    writer: Arc<Mutex<Connection>>,
    readers: Pool<SqliteConnectionManager>,
    cipher: VaultCipher,
}

impl SqliteStore {
    /// Opens (or creates) a file-backed SQLite database in WAL mode with a reader pool.
    ///
    /// - Under `--features sqlcipher`: encrypts all SQLite pages, WAL, and FTS5 tables
    ///   with SQLCipher AES-256 using an HKDF-separated subkey, plus `XChaCha20-Poly1305`
    ///   column/vault encryption.
    /// - Without `--features sqlcipher` (dev/Windows-without-Perl mode): encrypts sensitive
    ///   text/payload columns with `XChaCha20-Poly1305` and keeps `memories_fts` empty, but
    ///   SQLite schema metadata and numeric/enum filter columns are not page-encrypted.
    ///   Production deployments MUST compile with `--features sqlcipher`.
    pub fn open(path: impl AsRef<Path>, key: StoreKey) -> StoreResult<Self> {
        let path = path.as_ref();
        #[cfg(not(feature = "sqlcipher"))]
        tracing::warn!(
            path = %path.display(),
            "opening SqliteStore without `--features sqlcipher`: dev column-encrypted mode only (enable `sqlcipher` for full page-level encryption in production)"
        );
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

    async fn write_memory_embedding(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
        expected_updated_at: Option<DateTime<Utc>>,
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
                    "SELECT domain, trust, updated_at FROM memories WHERE id = ?1",
                    params![&id_str],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((domain, trust, updated_at)) = row else {
                return Ok(false);
            };
            if let Some(expected) = expected_updated_at {
                if parse_ts(&updated_at)? != expected {
                    return Ok(false);
                }
            }
            let sealed = seal_embedding(
                cipher,
                &embedding_aad(&id_str, &domain, &trust, &model),
                &vector,
            )?;
            // Bound to the domain, trust, and updated_at just read, inside the same write transaction.
            let changed = tx.execute(
                "UPDATE memories SET embedding = NULL, embedding_enc = ?1, embedding_model = ?2
                 WHERE id = ?3 AND domain = ?4 AND trust = ?5 AND updated_at = ?6",
                params![sealed, model, id_str, domain, trust, updated_at],
            )?;
            tx.commit()?;
            Ok(changed == 1)
        })
        .await
    }

    /// Returns the active SQLite `journal_mode` pragma on the writer connection.
    pub async fn journal_mode(&self) -> StoreResult<String> {
        self.with_writer(|conn, _| {
            let mode: String = conn.query_row("PRAGMA journal_mode;", [], |row| row.get(0))?;
            Ok(mode)
        })
        .await
    }

    /// Forces a WAL checkpoint (`PRAGMA wal_checkpoint(TRUNCATE)`).
    pub async fn checkpoint_wal(&self) -> StoreResult<()> {
        self.with_writer(|conn, _| {
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn with_writer<F, T>(&self, f: F) -> StoreResult<T>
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

    pub(crate) async fn with_reader<F, T>(&self, f: F) -> StoreResult<T>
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

#[cfg(feature = "sqlcipher")]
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

pub(crate) fn fmt_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

pub(crate) fn parse_ts(s: &str) -> StoreResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| StoreError::InvalidData(format!("invalid RFC3339 timestamp '{s}': {err}")))
}

pub(crate) fn parse_uuid(s: &str) -> StoreResult<Uuid> {
    Uuid::parse_str(s)
        .map_err(|err| StoreError::InvalidData(format!("invalid UUID '{s}': {err}")))
}

pub(crate) fn parse_domain(s: &str) -> StoreResult<DomainTag> {
    DomainTag::from_str(s).map_err(|err| StoreError::InvalidData(err.to_string()))
}

pub(crate) fn parse_trust(s: &str) -> StoreResult<TrustTaint> {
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

/// Largest embedding stored or compared (Issue #41). Local embedding models stay far below it.
pub const MAX_EMBEDDING_DIMS: usize = 8192;
/// Longest embedding model name stored.
const MAX_EMBEDDING_MODEL_LEN: usize = 256;
/// Most sealed embeddings one semantic query decrypts, newest first.
const MAX_VECTOR_SCAN_ROWS: usize = 50_000;

/// The associated data of a memory's sealed embedding: moving the blob to another row, or
/// changing the row's domain, trust or model tag in SQLite, makes it fail to decrypt.
fn embedding_aad(id: &str, domain: &str, trust: &str, model: &str) -> String {
    format!("memories:embedding:{id}:{domain}:{trust}:{model}")
}

fn is_valid_embedding_model(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= MAX_EMBEDDING_MODEL_LEN
        && model.chars().all(|c| c.is_ascii_graphic())
}

fn is_valid_embedding(vector: &[f32]) -> bool {
    !vector.is_empty() && vector.len() <= MAX_EMBEDDING_DIMS && vector.iter().all(|v| v.is_finite())
}

/// Seals `vector` as little-endian `f32` bytes. The plaintext buffer is zeroized.
fn seal_embedding(cipher: &VaultCipher, aad: &str, vector: &[f32]) -> StoreResult<Vec<u8>> {
    let mut plain = Zeroizing::new(Vec::with_capacity(vector.len() * 4));
    for &v in vector {
        plain.extend_from_slice(&v.to_le_bytes());
    }
    cipher.encrypt_bytes(aad, &plain)
}

/// Opens a sealed embedding. `None` if it does not decrypt under `aad` (moved, tampered or
/// relabelled), is not whole `f32`s, is empty or oversized, or holds a non-finite value.
fn open_embedding(cipher: &VaultCipher, aad: &str, blob: &[u8]) -> Option<Zeroizing<Vec<f32>>> {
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

fn read_memory_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<MemoryEntry> {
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
impl DeviceStore for SqliteStore {
    async fn upsert_device(&self, device: &PairedDevice) -> StoreResult<()> {
        let device = device.clone();
        self.with_writer(move |conn, _| {
            let id_str = device.id.to_string();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let existing_pk: Option<String> = tx
                .query_row(
                    "SELECT device_public_key FROM paired_devices WHERE id = ?1",
                    params![&id_str],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(pk) = existing_pk {
                if pk != device.device_public_key {
                    return Err(StoreError::InvalidData(format!(
                        "refusing to change immutable device_public_key for device {}",
                        device.id
                    )));
                }
            }
            // The role of an existing device is never changed here: only
            // `update_device_metadata`, which the API offers on this machine alone, changes it.
            tx.execute(
                "INSERT INTO paired_devices
                    (id, name, device_public_key, platform, role, paired_at, last_seen_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    platform = excluded.platform,
                    last_seen_at = excluded.last_seen_at,
                    revoked_at = COALESCE(paired_devices.revoked_at, excluded.revoked_at)",
                params![
                    id_str,
                    device.name,
                    device.device_public_key,
                    device.platform,
                    device.role.as_str(),
                    fmt_ts(device.paired_at),
                    device.last_seen_at.map(fmt_ts),
                    device.revoked_at.map(fmt_ts),
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn get_device(&self, id: Uuid) -> StoreResult<Option<PairedDevice>> {
        self.with_reader(move |conn, _| {
            let sql = format!("SELECT {DEVICE_COLUMNS} FROM paired_devices WHERE id = ?1");
            let row = conn
                .query_row(&sql, params![id.to_string()], device_columns)
                .optional()?;
            row.map(parse_device).transpose()
        })
        .await
    }

    async fn get_device_by_public_key(&self, public_key: &str) -> StoreResult<Option<PairedDevice>> {
        let public_key = public_key.to_owned();
        self.with_reader(move |conn, _| {
            let sql =
                format!("SELECT {DEVICE_COLUMNS} FROM paired_devices WHERE device_public_key = ?1");
            let row = conn
                .query_row(&sql, params![public_key], device_columns)
                .optional()?;
            row.map(parse_device).transpose()
        })
        .await
    }

    async fn list_devices(&self, include_revoked: bool) -> StoreResult<Vec<PairedDevice>> {
        self.with_reader(move |conn, _| {
            let filter = if include_revoked {
                ""
            } else {
                "WHERE revoked_at IS NULL"
            };
            let sql = format!(
                "SELECT {DEVICE_COLUMNS} FROM paired_devices {filter} ORDER BY paired_at DESC"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map([], device_columns)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(parse_device(row?)?);
            }
            Ok(out)
        })
        .await
    }

    async fn update_device_metadata(
        &self,
        id: Uuid,
        update: &DeviceMetadataUpdate,
    ) -> StoreResult<Option<PairedDevice>> {
        let update = update.clone();
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = tx.execute(
                "UPDATE paired_devices SET
                    name = COALESCE(?1, name),
                    platform = COALESCE(?2, platform),
                    role = COALESCE(?3, role)
                 WHERE id = ?4 AND revoked_at IS NULL",
                params![
                    update.name,
                    update.platform.map(DevicePlatform::as_str),
                    update.role.map(DeviceRole::as_str),
                    id.to_string(),
                ],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            let sql = format!("SELECT {DEVICE_COLUMNS} FROM paired_devices WHERE id = ?1");
            let row = tx.query_row(&sql, params![id.to_string()], device_columns)?;
            let device = parse_device(row)?;
            tx.commit()?;
            Ok(Some(device))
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

const DEVICE_COLUMNS: &str =
    "id, name, device_public_key, platform, role, paired_at, last_seen_at, revoked_at";

type DeviceColumns = (
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
);

fn device_columns(row: &Row<'_>) -> rusqlite::Result<DeviceColumns> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
    ))
}

fn parse_device(columns: DeviceColumns) -> StoreResult<PairedDevice> {
    let (id, name, device_public_key, platform, role, paired, last_seen, revoked) = columns;
    Ok(PairedDevice {
        id: parse_uuid(&id)?,
        name,
        device_public_key,
        platform,
        role: DeviceRole::from_str(&role).map_err(|err| StoreError::InvalidData(err.to_string()))?,
        paired_at: parse_ts(&paired)?,
        last_seen_at: last_seen.as_deref().map(parse_ts).transpose()?,
        revoked_at: revoked.as_deref().map(parse_ts).transpose()?,
    })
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

#[async_trait]
impl TaskStore for SqliteStore {
    async fn upsert_task(&self, task: &TaskItem) -> StoreResult<()> {
        let task = task.clone();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            upsert_task_tx(&tx, cipher, &task)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn get_task(&self, id: Uuid) -> StoreResult<Option<TaskItem>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, title_enc, notes_enc, status, priority, due_at, domain, trust, source_ref, created_at, updated_at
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
                "SELECT id, title_enc, notes_enc, status, priority, due_at, domain, trust, source_ref, created_at, updated_at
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
            if let Some(since) = filter.created_since {
                clauses.push("created_at >= ?");
                p.push(Value::Text(fmt_ts(since)));
            }
            if let Some(until) = filter.created_until {
                clauses.push("created_at <= ?");
                p.push(Value::Text(fmt_ts(until)));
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

    async fn insert_task_deduplicated(&self, task: &TaskItem) -> StoreResult<TaskInsertOutcome> {
        let task = task.clone();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let outcome = crate::memory_lifecycle::insert_task_deduplicated_tx(&tx, cipher, &task)?;
            tx.commit()?;
            Ok(outcome)
        })
        .await
    }
}

/// The body of [`TaskStore::upsert_task`], inside the caller's write transaction.
pub(crate) fn upsert_task_tx(
    tx: &Transaction<'_>,
    cipher: &VaultCipher,
    task: &TaskItem,
) -> StoreResult<()> {
    let id_str = task.id.to_string();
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

    let title_enc = cipher.encrypt_str(
        &format!(
            "tasks:title:{id_str}:{}:{}",
            task.domain.as_str(),
            effective_trust.as_str()
        ),
        &task.title,
    )?;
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
            (id, title_enc, notes_enc, status, priority, due_at, domain, trust, source_ref, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(id) DO UPDATE SET
            title_enc = excluded.title_enc,
            notes_enc = excluded.notes_enc,
            status = excluded.status,
            priority = excluded.priority,
            due_at = excluded.due_at,
            trust = excluded.trust,
            source_ref = excluded.source_ref,
            updated_at = excluded.updated_at",
        params![
            id_str,
            title_enc,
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
    Ok(())
}

fn read_task_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<TaskItem> {
    let id_str: String = row.get(0)?;
    let title_enc: Vec<u8> = row.get(1)?;
    let notes_enc: Option<Vec<u8>> = row.get(2)?;
    let status_str: String = row.get(3)?;
    let priority: i64 = row.get(4)?;
    let due_at_str: Option<String> = row.get(5)?;
    let domain_str: String = row.get(6)?;
    let trust_str: String = row.get(7)?;
    let source_ref: Option<String> = row.get(8)?;
    let created_at_str: String = row.get(9)?;
    let updated_at_str: String = row.get(10)?;

    let title = cipher.decrypt_str(
        &format!("tasks:title:{id_str}:{domain_str}:{trust_str}"),
        &title_enc,
    )?;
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
            let provenance_enc = approval
                .provenance
                .as_ref()
                .map(|provenance| {
                    cipher.encrypt_str(
                        &format!(
                            "pending_approvals:provenance:{id_str}:{}:{}",
                            approval.tool_name, approval.server_name
                        ),
                        &serde_json::to_string(provenance)?,
                    )
                })
                .transpose()?;
            let row = ApprovalRow {
                id: id_str,
                tool_name: approval.tool_name,
                server_name: approval.server_name,
                arguments_enc: args_enc,
                human_diff_enc: diff_enc,
                status: approval.status.as_str().to_owned(),
                requested_at: fmt_ts(approval.requested_at),
                decided_at: approval.decided_at.map(fmt_ts),
                expires_at: fmt_ts(approval.expires_at),
                provenance_enc,
                integrity_tag: None,
            };
            let tag = row.tag(cipher);
            conn.execute(
                "INSERT INTO pending_approvals
                    (id, tool_name, server_name, arguments_enc, human_diff_enc, status, requested_at, decided_at, expires_at, provenance_enc, integrity_tag)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    row.id,
                    row.tool_name,
                    row.server_name,
                    row.arguments_enc,
                    row.human_diff_enc,
                    row.status,
                    row.requested_at,
                    row.decided_at,
                    row.expires_at,
                    row.provenance_enc,
                    tag.as_slice(),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_approval(&self, id: Uuid) -> StoreResult<Option<PendingApproval>> {
        self.with_reader(move |conn, cipher| {
            let sql = format!("SELECT {APPROVAL_COLUMNS} FROM pending_approvals WHERE id = ?1");
            let row = conn
                .query_row(&sql, params![id.to_string()], ApprovalRow::read)
                .optional()?;
            row.map(|row| row.verify(cipher)?.decode(cipher)).transpose()
        })
        .await
    }

    async fn list_approvals(&self, filter: &ApprovalFilter) -> StoreResult<Vec<PendingApproval>> {
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = format!("SELECT {APPROVAL_COLUMNS} FROM pending_approvals");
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
            let rows = stmt.query_map(params_from_iter(p.iter()), ApprovalRow::read)?;
            let mut out = Vec::new();
            let mut rejected = 0_usize;
            for row in rows {
                // A row whose tag does not match was changed outside the store, or predates tags.
                // It is left out rather than shown with a status nobody can trust.
                match row?.verify(cipher) {
                    Ok(row) => out.push(row.decode(cipher)?),
                    Err(StoreError::Integrity(_)) => rejected += 1,
                    Err(err) => return Err(err),
                }
            }
            if rejected > 0 {
                tracing::warn!(
                    rejected,
                    "approvals failed their integrity check and were left out"
                );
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
        if matches!(status, ApprovalStatus::Pending | ApprovalStatus::Executed) {
            return Err(StoreError::InvalidData(format!(
                "cannot decide approval with status {status}"
            )));
        }
        self.with_writer(move |conn, cipher| {
            transition_approval(conn, cipher, id, |row| {
                if row.status != ApprovalStatus::Pending.as_str() {
                    return Ok(None);
                }
                // An approval must be given in time; a refusal may come late.
                if status == ApprovalStatus::Approved && parse_ts(&row.expires_at)? <= decided_at {
                    return Ok(None);
                }
                Ok(Some((status, Some(fmt_ts(decided_at)))))
            })
        })
        .await
    }

    async fn claim_approval_for_execution(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<bool> {
        self.with_writer(move |conn, cipher| {
            transition_approval(conn, cipher, id, |row| {
                if row.status != ApprovalStatus::Approved.as_str()
                    || parse_ts(&row.expires_at)? <= now
                {
                    return Ok(None);
                }
                Ok(Some((ApprovalStatus::Executed, row.decided_at.clone())))
            })
        })
        .await
    }
}

const APPROVAL_COLUMNS: &str = "id, tool_name, server_name, arguments_enc, human_diff_enc, status, \
     requested_at, decided_at, expires_at, provenance_enc, integrity_tag";

/// Context of the `pending_approvals` row tag. A new layout needs a new version.
const APPROVAL_TAG_CONTEXT: &str = "pending_approvals:integrity:v1";

/// A `pending_approvals` row as stored (Issue #10b).
///
/// `integrity_tag` is an `HMAC-SHA256` under the master key's row-integrity subkey over every
/// plaintext column (id, tool, server, status, times) and the SHA-256 of every encrypted one, so
/// whoever can write the database file but lacks the key can neither flip `status` (say,
/// `pending` or `denied` to `approved`), nor stretch `expires_at`, nor swap in the arguments,
/// card text or provenance of another row or an older version of this one, nor drop the
/// provenance. The encrypted columns are bound to the row by their AEAD associated data as well.
struct ApprovalRow {
    id: String,
    tool_name: String,
    server_name: String,
    arguments_enc: Vec<u8>,
    human_diff_enc: Vec<u8>,
    status: String,
    requested_at: String,
    decided_at: Option<String>,
    expires_at: String,
    provenance_enc: Option<Vec<u8>>,
    integrity_tag: Option<Vec<u8>>,
}

impl ApprovalRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            tool_name: row.get(1)?,
            server_name: row.get(2)?,
            arguments_enc: row.get(3)?,
            human_diff_enc: row.get(4)?,
            status: row.get(5)?,
            requested_at: row.get(6)?,
            decided_at: row.get(7)?,
            expires_at: row.get(8)?,
            provenance_enc: row.get(9)?,
            integrity_tag: row.get(10)?,
        })
    }

    fn tag_parts(&self) -> [Vec<u8>; 10] {
        let digest = |bytes: &[u8]| -> Vec<u8> { sha2::Sha256::digest(bytes).to_vec() };
        // Presence is a part of its own, so a missing value never equals an empty one.
        let optional = |value: Option<&[u8]>, f: &dyn Fn(&[u8]) -> Vec<u8>| -> Vec<u8> {
            match value {
                None => vec![0],
                Some(value) => {
                    let mut out = vec![1];
                    out.extend_from_slice(&f(value));
                    out
                }
            }
        };
        [
            self.id.as_bytes().to_vec(),
            self.tool_name.as_bytes().to_vec(),
            self.server_name.as_bytes().to_vec(),
            self.status.as_bytes().to_vec(),
            self.requested_at.as_bytes().to_vec(),
            optional(self.decided_at.as_deref().map(str::as_bytes), &<[u8]>::to_vec),
            self.expires_at.as_bytes().to_vec(),
            digest(&self.arguments_enc),
            digest(&self.human_diff_enc),
            optional(self.provenance_enc.as_deref(), &digest),
        ]
    }

    fn tag(&self, cipher: &VaultCipher) -> [u8; 32] {
        let parts = self.tag_parts();
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        cipher.row_tag(APPROVAL_TAG_CONTEXT, &parts)
    }

    /// Fails closed: a missing or wrong tag is [`StoreError::Integrity`].
    fn verify(self, cipher: &VaultCipher) -> StoreResult<Self> {
        let parts = self.tag_parts();
        let parts: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        let valid = self.integrity_tag.as_deref().is_some_and(|tag| {
            cipher.verify_row_tag(APPROVAL_TAG_CONTEXT, &parts, tag)
        });
        if valid {
            Ok(self)
        } else {
            Err(StoreError::Integrity(format!(
                "approval {} was changed outside the store",
                self.id
            )))
        }
    }

    fn decode(self, cipher: &VaultCipher) -> StoreResult<PendingApproval> {
        let Self {
            id,
            tool_name,
            server_name,
            arguments_enc,
            human_diff_enc,
            status,
            requested_at,
            decided_at,
            expires_at,
            provenance_enc,
            integrity_tag: _,
        } = self;
        let arguments_json = cipher.decrypt_str(
            &format!("pending_approvals:arguments:{id}:{tool_name}:{server_name}"),
            &arguments_enc,
        )?;
        let human_diff = cipher.decrypt_str(
            &format!("pending_approvals:human_diff:{id}:{tool_name}:{server_name}"),
            &human_diff_enc,
        )?;
        let provenance = provenance_enc
            .map(|enc| -> StoreResult<_> {
                let json = cipher.decrypt_str(
                    &format!("pending_approvals:provenance:{id}:{tool_name}:{server_name}"),
                    &enc,
                )?;
                Ok(serde_json::from_str(&json)?)
            })
            .transpose()?;
        Ok(PendingApproval {
            id: parse_uuid(&id)?,
            tool_name,
            server_name,
            arguments_json,
            human_diff,
            status: ApprovalStatus::from_str(&status)
                .map_err(|err| StoreError::InvalidData(err.to_string()))?,
            requested_at: parse_ts(&requested_at)?,
            decided_at: decided_at.as_deref().map(parse_ts).transpose()?,
            expires_at: parse_ts(&expires_at)?,
            provenance,
        })
    }
}

/// Moves one approval to the status `decide` returns (with its `decided_at`), or leaves it as it
/// is when `decide` returns `None`. In one `IMMEDIATE` transaction: the stored tag is checked
/// first (a forged row is an error, never a transition), and the update only applies to the row
/// exactly as it was read, with a fresh tag over the new values.
fn transition_approval(
    conn: &mut Connection,
    cipher: &VaultCipher,
    id: Uuid,
    decide: impl FnOnce(&ApprovalRow) -> StoreResult<Option<(ApprovalStatus, Option<String>)>>,
) -> StoreResult<bool> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let sql = format!("SELECT {APPROVAL_COLUMNS} FROM pending_approvals WHERE id = ?1");
    let Some(row) = tx
        .query_row(&sql, params![id.to_string()], ApprovalRow::read)
        .optional()?
    else {
        return Ok(false);
    };
    let mut row = row.verify(cipher)?;
    let Some((status, decided_at)) = decide(&row)? else {
        return Ok(false);
    };
    let old_tag = row.integrity_tag.take();
    let old_status = std::mem::replace(&mut row.status, status.as_str().to_owned());
    row.decided_at = decided_at;
    let new_tag = row.tag(cipher);
    let changed = tx.execute(
        "UPDATE pending_approvals SET status = ?1, decided_at = ?2, integrity_tag = ?3
         WHERE id = ?4 AND status = ?5 AND integrity_tag = ?6",
        params![
            row.status,
            row.decided_at,
            new_tag.as_slice(),
            row.id,
            old_status,
            old_tag
        ],
    )?;
    tx.commit()?;
    Ok(changed == 1)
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
                // `substr` compares the prefix literally (no LIKE wildcards to escape).
                clauses.push(
                    "EXISTS (SELECT 1 FROM json_each(memories.source_refs_json) WHERE substr(value, 1, ?) = ?)"
                        .to_owned(),
                );
                p.push(Value::Integer(
                    i64::try_from(prefix.chars().count()).unwrap_or(i64::MAX),
                ));
                p.push(Value::Text(prefix));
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
        #[cfg(feature = "sqlcipher")]
        {
            let fts_query = sanitize_fts_query(query);
            if fts_query.is_empty() {
                return Ok(Vec::new());
            }
            let filter = filter.clone();
            self.with_reader(move |conn, cipher| {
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
            })
            .await
        }

        #[cfg(not(feature = "sqlcipher"))]
        {
            let query_tokens = tokenize_text(query);
            if query_tokens.is_empty() {
                return Ok(Vec::new());
            }
            let filter = filter.clone();
            let limit = filter.limit.unwrap_or(20);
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
            })
            .await
        }
    }

    async fn search_memories_salient(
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

    async fn search_memories_hybrid(
        &self,
        query: &str,
        query_embedding: Option<&QueryEmbedding>,
        filter: &MemoryFilter,
    ) -> StoreResult<Vec<MemorySearchHit>> {
        let limit = filter.limit.unwrap_or(20);
        let top_k = limit.saturating_mul(3).max(50);

        let mut text_filter = filter.clone();
        text_filter.limit = Some(top_k);
        let text_hits = self.search_memories_fts(query, &text_filter).await?;

        // A malformed query vector or model name only turns the semantic leg off.
        let query_embedding = query_embedding
            .filter(|q| is_valid_embedding_model(q.model()) && is_valid_embedding(q.vector()))
            .cloned();
        let filter = filter.clone();

        self.with_reader(move |conn, cipher| {
            let mut entries_by_id: HashMap<Uuid, MemoryEntry> = HashMap::new();
            let mut bm25_ranks: HashMap<Uuid, usize> = HashMap::new();
            let mut vector_ranks: HashMap<Uuid, usize> = HashMap::new();

            // 1. Lexical leg (FTS5 BM25 under sqlcipher, or encrypted-token rank without sqlcipher)
            for (idx, hit) in text_hits.into_iter().enumerate() {
                bm25_ranks.insert(hit.entry.id, idx + 1);
                entries_by_id.insert(hit.entry.id, hit.entry);
            }

            // 2. Semantic leg: open only the sealed embeddings of the query's model (filters in
            //    SQL), score them, and decrypt the text of the top-K winners alone.
            if let Some(query) = query_embedding.as_ref() {
                let scored = score_sealed_embeddings(conn, cipher, query, &filter, top_k)?;
                let mut fetch_stmt = conn.prepare(
                    "SELECT id, title_enc, content_enc, domain, trust, source_refs_json, embedding, created_at, updated_at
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

            // Ties (same fused score) go to the better lexical rank, then the id, so the order
            // never depends on hash-map iteration.
            hits.sort_by(|a, b| {
                b.score
                    .total_cmp(&a.score)
                    .then_with(|| {
                        a.bm25_rank
                            .unwrap_or(usize::MAX)
                            .cmp(&b.bm25_rank.unwrap_or(usize::MAX))
                    })
                    .then_with(|| a.entry.id.cmp(&b.entry.id))
            });
            hits.truncate(limit);
            Ok(hits)
        })
        .await
    }

    async fn set_memory_embedding(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
    ) -> StoreResult<bool> {
        self.write_memory_embedding(id, model, embedding, None).await
    }

    async fn set_memory_embedding_if_unchanged(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
        expected_updated_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        self.write_memory_embedding(id, model, embedding, Some(expected_updated_at))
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
fn lifecycle_clauses(filter: &MemoryFilter, prefix: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(2);
    if !filter.include_superseded {
        out.push(format!("{prefix}superseded_by IS NULL"));
    }
    if !filter.include_archived {
        out.push(format!("{prefix}archived_at IS NULL"));
    }
    out
}

/// The semantic leg of [`MemoryStore::search_memories_hybrid`]: `(id, cosine)` of the best
/// `top_k` rows embedded by `query.model()`, best first. A row whose sealed embedding does not
/// open under its own row-bound AAD, or whose length differs from the query's, is skipped.
/// Issue #55 (ADR-033): `MemoryFilter::exclude_source_ref_prefix` on an unaliased `memories`
/// query. `substr` compares the prefix literally (no LIKE wildcards to escape).
const EXCLUDE_SOURCE_REF_CLAUSE: &str =
    "NOT EXISTS (SELECT 1 FROM json_each(memories.source_refs_json) WHERE substr(value, 1, ?) = ?)";
/// The same on a query that names `memories` as `m`.
const EXCLUDE_SOURCE_REF_CLAUSE_M: &str =
    "NOT EXISTS (SELECT 1 FROM json_each(m.source_refs_json) WHERE substr(value, 1, ?) = ?)";

/// The two parameters of a source-ref prefix clause: its length in characters, then the prefix.
fn push_source_ref_prefix(p: &mut Vec<Value>, prefix: String) {
    p.push(Value::Integer(
        i64::try_from(prefix.chars().count()).unwrap_or(i64::MAX),
    ));
    p.push(Value::Text(prefix));
}

fn score_sealed_embeddings(
    conn: &Connection,
    cipher: &VaultCipher,
    query: &QueryEmbedding,
    filter: &MemoryFilter,
    top_k: usize,
) -> StoreResult<Vec<(Uuid, f64)>> {
    let mut sql = String::from(
        "SELECT id, domain, trust, embedding_enc FROM memories
         WHERE embedding_enc IS NOT NULL AND embedding_model = ?",
    );
    let mut p: Vec<Value> = vec![Value::Text(query.model().to_owned())];
    for clause in lifecycle_clauses(filter, "") {
        sql.push_str(" AND ");
        sql.push_str(&clause);
    }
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
    if let Some(prefix) = filter.exclude_source_ref_prefix.clone() {
        sql.push_str(" AND ");
        sql.push_str(EXCLUDE_SOURCE_REF_CLAUSE);
        push_source_ref_prefix(&mut p, prefix);
    }
    sql.push_str(" ORDER BY created_at DESC LIMIT ?");
    p.push(Value::Integer(limit_to_i64(MAX_VECTOR_SCAN_ROWS)));

    let qvec = query.vector();
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(p.iter()))?;
    let mut scored: Vec<(Uuid, f64)> = Vec::new();
    let mut skipped = 0_usize;
    while let Some(row) = rows.next()? {
        let id_str: String = row.get(0)?;
        let domain: String = row.get(1)?;
        let trust: String = row.get(2)?;
        let mut blob: Vec<u8> = row.get(3)?;
        let aad = embedding_aad(&id_str, &domain, &trust, query.model());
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
        tracing::debug!(skipped, "sealed memory embeddings skipped (model, length or integrity)");
    }
    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    scored.truncate(top_k);
    Ok(scored)
}

#[cfg(test)]
#[path = "sqlite_embedding_tests.rs"]
mod embedding_tests;

#[cfg(test)]
#[path = "sqlite_insight_tests.rs"]
mod insight_tests;

#[cfg(test)]
#[path = "sqlite_search_tests.rs"]
mod search_tests;

#[cfg(test)]
#[path = "memory_lifecycle_tests.rs"]
mod memory_lifecycle_tests;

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
                    (id, source, content_enc, domain, trust, metadata_enc, captured_at, expires_at, consolidated, ingested_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
                    fmt_ts(Utc::now()),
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
            sql.push_str(if filter.newest_first {
                " ORDER BY captured_at DESC, rowid DESC"
            } else {
                " ORDER BY captured_at ASC"
            });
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
        self.with_writer(move |conn, cipher| {
            let id_str = metric.id.to_string();
            let domain_s = metric.domain.as_str();
            let trust_s = metric.trust.as_str();
            let unit_enc = cipher.encrypt_str(
                &format!(
                    "health_metrics:unit:{id_str}:{}:{domain_s}:{trust_s}",
                    metric.metric_type
                ),
                &metric.unit,
            )?;
            let source_enc = cipher.encrypt_str(
                &format!(
                    "health_metrics:source:{id_str}:{}:{domain_s}:{trust_s}",
                    metric.metric_type
                ),
                &metric.source,
            )?;
            let source_hash = cipher.blind_index("health_metrics:source", &metric.source);

            conn.execute(
                "INSERT INTO health_metrics
                    (id, metric_type, value, unit_enc, source_hash, source_enc, recorded_at, domain, trust, ingested_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    id_str,
                    metric.metric_type,
                    metric.value,
                    unit_enc,
                    source_hash,
                    source_enc,
                    fmt_ts(metric.recorded_at),
                    domain_s,
                    trust_s,
                    fmt_ts(Utc::now()),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn insert_health_metrics_batch(&self, metrics: &[HealthMetric]) -> StoreResult<usize> {
        let metrics = metrics.to_vec();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let count = metrics.len();
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO health_metrics
                        (id, metric_type, value, unit_enc, source_hash, source_enc, recorded_at, domain, trust, ingested_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )?;
                for m in metrics {
                    let id_str = m.id.to_string();
                    let domain_s = m.domain.as_str();
                    let trust_s = m.trust.as_str();
                    let unit_enc = cipher.encrypt_str(
                        &format!(
                            "health_metrics:unit:{id_str}:{}:{domain_s}:{trust_s}",
                            m.metric_type
                        ),
                        &m.unit,
                    )?;
                    let source_enc = cipher.encrypt_str(
                        &format!(
                            "health_metrics:source:{id_str}:{}:{domain_s}:{trust_s}",
                            m.metric_type
                        ),
                        &m.source,
                    )?;
                    let source_hash = cipher.blind_index("health_metrics:source", &m.source);

                    stmt.execute(params![
                        id_str,
                        m.metric_type,
                        m.value,
                        unit_enc,
                        source_hash,
                        source_enc,
                        fmt_ts(m.recorded_at),
                        domain_s,
                        trust_s,
                        fmt_ts(Utc::now()),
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
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, metric_type, value, unit_enc, source_enc, recorded_at, domain, trust
                 FROM health_metrics",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(metric_type) = filter.metric_type {
                clauses.push("metric_type = ?");
                p.push(Value::Text(metric_type));
            }
            if let Some(source) = filter.source {
                clauses.push("source_hash = ?");
                p.push(Value::Text(
                    cipher.blind_index("health_metrics:source", &source),
                ));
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
                let unit_enc: Vec<u8> = row.get(3)?;
                let source_enc: Vec<u8> = row.get(4)?;
                let recorded_at_str: String = row.get(5)?;
                let domain_str: String = row.get(6)?;
                let trust_str: String = row.get(7)?;

                let unit = cipher.decrypt_str(
                    &format!(
                        "health_metrics:unit:{id_str}:{metric_type}:{domain_str}:{trust_str}"
                    ),
                    &unit_enc,
                )?;
                let source = cipher.decrypt_str(
                    &format!(
                        "health_metrics:source:{id_str}:{metric_type}:{domain_str}:{trust_str}"
                    ),
                    &source_enc,
                )?;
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

    async fn list_health_metric_types(&self) -> StoreResult<Vec<String>> {
        self.with_reader(|conn, _| {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT metric_type FROM health_metrics ORDER BY metric_type LIMIT 256",
            )?;
            let types = stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(types)
        })
        .await
    }
}

fn read_ledger_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<LedgerTransaction> {
    let id_str: String = row.get(0)?;
    let account_enc: Vec<u8> = row.get(1)?;
    let merchant_enc: Vec<u8> = row.get(2)?;
    let amount_cents: i64 = row.get(3)?;
    let currency: String = row.get(4)?;
    let category: Option<String> = row.get(5)?;
    let memo_enc: Option<Vec<u8>> = row.get(6)?;
    let transacted_at_str: String = row.get(7)?;
    let domain_str: String = row.get(8)?;
    let trust_str: String = row.get(9)?;

    let account = cipher.decrypt_str(
        &format!("ledger_transactions:account:{id_str}:{domain_str}:{trust_str}"),
        &account_enc,
    )?;
    let merchant = cipher.decrypt_str(
        &format!("ledger_transactions:merchant:{id_str}:{account}:{domain_str}:{trust_str}"),
        &merchant_enc,
    )?;
    let memo = match memo_enc {
        Some(blob) => Some(cipher.decrypt_str(
            &format!("ledger_transactions:memo:{id_str}:{account}:{domain_str}:{trust_str}"),
            &blob,
        )?),
        None => None,
    };
    Ok(LedgerTransaction {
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
    })
}

#[async_trait]
impl LedgerStore for SqliteStore {
    async fn insert_transaction(&self, tx_item: &LedgerTransaction) -> StoreResult<()> {
        let tx_item = tx_item.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = tx_item.id.to_string();
            let domain_s = tx_item.domain.as_str();
            let trust_s = tx_item.trust.as_str();
            let account_hash = cipher.blind_index("ledger_transactions:account", &tx_item.account);
            let account_enc = cipher.encrypt_str(
                &format!("ledger_transactions:account:{id_str}:{domain_s}:{trust_s}"),
                &tx_item.account,
            )?;
            let merchant_enc = cipher.encrypt_str(
                &format!(
                    "ledger_transactions:merchant:{id_str}:{}:{domain_s}:{trust_s}",
                    tx_item.account
                ),
                &tx_item.merchant,
            )?;
            let memo_enc = match &tx_item.memo {
                Some(memo) => Some(cipher.encrypt_str(
                    &format!(
                        "ledger_transactions:memo:{id_str}:{}:{domain_s}:{trust_s}",
                        tx_item.account
                    ),
                    memo,
                )?),
                None => None,
            };

            #[cfg(feature = "sqlcipher")]
            let merchant_plain = tx_item.merchant.as_str();
            #[cfg(not(feature = "sqlcipher"))]
            let merchant_plain = "";

            conn.execute(
                "INSERT INTO ledger_transactions
                    (id, account_hash, account_enc, merchant_plain, merchant_enc, amount_cents, currency, category, memo_enc, transacted_at, domain, trust, ingested_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    id_str,
                    account_hash,
                    account_enc,
                    merchant_plain,
                    merchant_enc,
                    tx_item.amount_cents,
                    tx_item.currency,
                    tx_item.category,
                    memo_enc,
                    fmt_ts(tx_item.transacted_at),
                    domain_s,
                    trust_s,
                    fmt_ts(Utc::now()),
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
                        (id, account_hash, account_enc, merchant_plain, merchant_enc, amount_cents, currency, category, memo_enc, transacted_at, domain, trust, ingested_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                )?;
                for item in txs {
                    let id_str = item.id.to_string();
                    let domain_s = item.domain.as_str();
                    let trust_s = item.trust.as_str();
                    let account_hash =
                        cipher.blind_index("ledger_transactions:account", &item.account);
                    let account_enc = cipher.encrypt_str(
                        &format!("ledger_transactions:account:{id_str}:{domain_s}:{trust_s}"),
                        &item.account,
                    )?;
                    let merchant_enc = cipher.encrypt_str(
                        &format!(
                            "ledger_transactions:merchant:{id_str}:{}:{domain_s}:{trust_s}",
                            item.account
                        ),
                        &item.merchant,
                    )?;
                    let memo_enc = match &item.memo {
                        Some(memo) => Some(cipher.encrypt_str(
                            &format!(
                                "ledger_transactions:memo:{id_str}:{}:{domain_s}:{trust_s}",
                                item.account
                            ),
                            memo,
                        )?),
                        None => None,
                    };

                    #[cfg(feature = "sqlcipher")]
                    let merchant_plain = item.merchant.as_str();
                    #[cfg(not(feature = "sqlcipher"))]
                    let merchant_plain = "";

                    stmt.execute(params![
                        id_str,
                        account_hash,
                        account_enc,
                        merchant_plain,
                        merchant_enc,
                        item.amount_cents,
                        item.currency,
                        item.category,
                        memo_enc,
                        fmt_ts(item.transacted_at),
                        domain_s,
                        trust_s,
                        fmt_ts(Utc::now()),
                    ])?;
                }
            }
            db_tx.commit()?;
            Ok(count)
        })
        .await
    }

    async fn query_transactions(&self, filter: &LedgerFilter) -> StoreResult<Vec<LedgerTransaction>> {
        if filter.limit == Some(0) {
            return Ok(Vec::new());
        }
        let filter = filter.clone();
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, account_enc, merchant_enc, amount_cents, currency, category, memo_enc, transacted_at, domain, trust
                 FROM ledger_transactions",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut p: Vec<Value> = Vec::new();

            if let Some(account) = filter.account {
                clauses.push("account_hash = ?");
                p.push(Value::Text(
                    cipher.blind_index("ledger_transactions:account", &account),
                ));
            }
            if let Some(category) = filter.category {
                clauses.push("category = ?");
                p.push(Value::Text(category));
            }

            #[cfg(feature = "sqlcipher")]
            let post_filter_merchant: Option<String> = None;
            #[cfg(feature = "sqlcipher")]
            if let Some(merchant_sub) = filter.merchant_contains {
                clauses.push("merchant_plain LIKE ? ESCAPE '\\'");
                p.push(Value::Text(format!("%{}%", escape_like(&merchant_sub))));
            }

            #[cfg(not(feature = "sqlcipher"))]
            let post_filter_merchant: Option<String> = filter
                .merchant_contains
                .as_ref()
                .map(|s| s.to_lowercase());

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
            if post_filter_merchant.is_none() {
                if let Some(limit) = filter.limit {
                    sql.push_str(" LIMIT ?");
                    p.push(Value::Integer(limit_to_i64(limit)));
                }
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let tx = read_ledger_row(row, cipher)?;
                if let Some(needle) = &post_filter_merchant {
                    if !tx.merchant.to_lowercase().contains(needle) {
                        continue;
                    }
                }
                out.push(tx);
                if post_filter_merchant.is_some() {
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

    async fn search_transactions_salient(
        &self,
        tokens: &[String],
        limit: usize,
    ) -> StoreResult<Vec<LedgerTransaction>> {
        if tokens.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let tokens = tokens.to_vec();
        self.with_reader(move |conn, cipher| {
            // Only the newest rows are looked at, so the cost stays bounded per turn. Without
            // SQLCipher the merchant is only stored encrypted and is matched after decryption.
            let mut stmt = conn.prepare(
                "SELECT id, account_enc, merchant_enc, amount_cents, currency, category, memo_enc, transacted_at, domain, trust
                 FROM ledger_transactions ORDER BY transacted_at DESC LIMIT ?1",
            )?;
            let mut rows = stmt.query(params![limit_to_i64(salient::LEDGER_SCAN_LIMIT)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let tx = read_ledger_row(row, cipher)?;
                let mut words = salient::tokenize(&tx.merchant);
                if let Some(category) = &tx.category {
                    words.extend(salient::tokenize(category));
                }
                if salient::overlap(&tokens, &words) > 0 {
                    out.push(tx);
                    if out.len() >= limit {
                        break;
                    }
                }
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
            let title_enc = cipher.encrypt_str(
                &format!(
                    "proactive_insights:title:{id_str}:{}:{}",
                    insight.domain.as_str(),
                    insight.trust.as_str()
                ),
                &insight.title,
            )?;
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
                    (id, fingerprint, title_enc, body_enc, redacted_summary, domain, trust, severity, acknowledged, created_at, snoozed_until, task_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    id_str,
                    insight.fingerprint,
                    title_enc,
                    body_enc,
                    insight.redacted_summary,
                    insight.domain.as_str(),
                    insight.trust.as_str(),
                    insight.severity.as_str(),
                    i64::from(insight.acknowledged),
                    fmt_ts(insight.created_at),
                    insight.snoozed_until.map(fmt_ts),
                    insight.task_id.map(|task| task.to_string()),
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
                "SELECT id, fingerprint, title_enc, body_enc, redacted_summary, domain, trust, severity, acknowledged, created_at, snoozed_until, task_id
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
            if let Some(active_at) = filter.active_at {
                // `fmt_ts` is fixed-width UTC, so the text comparison is a time comparison.
                clauses.push("(snoozed_until IS NULL OR snoozed_until <= ?)");
                p.push(Value::Text(fmt_ts(active_at)));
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
                let title_enc: Vec<u8> = row.get(2)?;
                let body_enc: Vec<u8> = row.get(3)?;
                let redacted_summary: String = row.get(4)?;
                let domain_str: String = row.get(5)?;
                let trust_str: String = row.get(6)?;
                let severity_str: String = row.get(7)?;
                let ack_int: i64 = row.get(8)?;
                let created_at_str: String = row.get(9)?;
                let snoozed_until: Option<String> = row.get(10)?;
                let task_id: Option<String> = row.get(11)?;

                let title = cipher.decrypt_str(
                    &format!("proactive_insights:title:{id_str}:{domain_str}:{trust_str}"),
                    &title_enc,
                )?;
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
                    snoozed_until: snoozed_until.as_deref().map(parse_ts).transpose()?,
                    task_id: task_id.as_deref().map(parse_uuid).transpose()?,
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

    async fn acknowledge_insight_idempotent(&self, id: Uuid) -> StoreResult<Option<bool>> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE proactive_insights SET acknowledged = 1 WHERE id = ?1 AND acknowledged = 0",
                params![id.to_string()],
            )?;
            if changed > 0 {
                return Ok(Some(true));
            }
            let exists = conn
                .query_row(
                    "SELECT 1 FROM proactive_insights WHERE id = ?1",
                    params![id.to_string()],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            Ok(if exists { Some(false) } else { None })
        })
        .await
    }

    async fn insight_fingerprint(&self, id: Uuid) -> StoreResult<Option<String>> {
        self.with_reader(move |conn, _| {
            Ok(conn
                .query_row(
                    "SELECT fingerprint FROM proactive_insights WHERE id = ?1",
                    params![id.to_string()],
                    |row| row.get::<_, String>(0),
                )
                .optional()?)
        })
        .await
    }

    async fn snooze_insight(&self, id: Uuid, until: DateTime<Utc>) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE proactive_insights SET snoozed_until = ?1 WHERE id = ?2",
                params![fmt_ts(until), id.to_string()],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn complete_insight(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<InsightCompletion>> {
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some((acknowledged, task_id)) = tx
                .query_row(
                    "SELECT acknowledged, task_id FROM proactive_insights WHERE id = ?1",
                    params![id.to_string()],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?)),
                )
                .optional()?
            else {
                return Ok(None);
            };
            let task_id = task_id.as_deref().map(parse_uuid).transpose()?;
            if acknowledged == 0 {
                tx.execute(
                    "UPDATE proactive_insights SET acknowledged = 1 WHERE id = ?1",
                    params![id.to_string()],
                )?;
            }
            // Only the status changes: it is not part of any sealed column's AAD.
            let task_completed = match task_id {
                Some(task) => {
                    tx.execute(
                        "UPDATE tasks SET status = ?1, updated_at = ?2
                         WHERE id = ?3 AND status IN (?4, ?5)",
                        params![
                            TaskStatus::Done.as_str(),
                            fmt_ts(now),
                            task.to_string(),
                            TaskStatus::Open.as_str(),
                            TaskStatus::InProgress.as_str(),
                        ],
                    )? > 0
                }
                None => false,
            };
            tx.commit()?;
            Ok(Some(InsightCompletion {
                newly_acknowledged: acknowledged == 0,
                task_id,
                task_completed,
            }))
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

/// A `u64` count as an SQLite integer (saturating: no real count comes near `i64::MAX`).
fn count_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// A non-negative SQLite sum as a `u64` (`NULL` and anything negative are `0`).
fn sum_to_u64(value: Option<i64>) -> u64 {
    value.map_or(0, |v| u64::try_from(v).unwrap_or(0))
}

/// The aggregate columns every usage total selects, in [`totals_from_row`]'s order.
const USAGE_TOTALS_SQL: &str = "count(*), sum(prompt_tokens), sum(cached_tokens), \
     sum(completion_tokens), sum(tokens_estimated), sum(cost_micro_usd), sum(omitted_turns), \
     sum(redaction_count), sum(failover_hops), sum(duration_ms)";

fn totals_from_row(row: &Row<'_>, at: usize) -> rusqlite::Result<UsageTotals> {
    Ok(UsageTotals {
        turns: sum_to_u64(row.get(at)?),
        prompt_tokens: sum_to_u64(row.get(at + 1)?),
        cached_tokens: sum_to_u64(row.get(at + 2)?),
        completion_tokens: sum_to_u64(row.get(at + 3)?),
        estimated_turns: sum_to_u64(row.get(at + 4)?),
        cost_micro_usd: sum_to_u64(row.get(at + 5)?),
        omitted_turns: sum_to_u64(row.get(at + 6)?),
        redaction_count: sum_to_u64(row.get(at + 7)?),
        failover_hops: sum_to_u64(row.get(at + 8)?),
        duration_ms: sum_to_u64(row.get(at + 9)?),
    })
}

fn parse_lane(value: &str) -> StoreResult<UsageLane> {
    UsageLane::parse(value)
        .ok_or_else(|| StoreError::InvalidData(format!("unknown usage lane '{value}'")))
}

#[async_trait]
impl UsageStore for SqliteStore {
    async fn record_usage_event(&self, event: &UsageEvent) -> StoreResult<()> {
        let event = event.clone();
        self.with_writer(move |conn, _| {
            conn.execute(
                "INSERT INTO usage_events
                    (id, created_at, lane, provider_kind, profile_label, model, surface,
                     privacy_class, prompt_tokens, cached_tokens, completion_tokens,
                     tokens_estimated, cost_micro_usd, omitted_turns, redaction_count,
                     failover_hops, duration_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                params![
                    event.id.to_string(),
                    fmt_ts(event.created_at),
                    event.lane.as_str(),
                    sanitize_model_label(&event.provider_kind),
                    sanitize_profile_label(&event.profile_label),
                    sanitize_model_label(&event.model),
                    event.surface.as_str(),
                    event.privacy_class.as_str(),
                    count_to_i64(event.prompt_tokens),
                    count_to_i64(event.cached_tokens.min(event.prompt_tokens)),
                    count_to_i64(event.completion_tokens),
                    i64::from(event.tokens_estimated),
                    count_to_i64(event.cost_micro_usd),
                    i64::from(event.omitted_turns),
                    i64::from(event.redaction_count),
                    i64::from(event.failover_hops),
                    count_to_i64(event.duration_ms),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn sum_cost_micro_usd_since(&self, since: DateTime<Utc>) -> StoreResult<u64> {
        self.with_reader(move |conn, _| {
            let sum: Option<i64> = conn.query_row(
                "SELECT sum(cost_micro_usd) FROM usage_events WHERE created_at >= ?1",
                params![fmt_ts(since)],
                |row| row.get(0),
            )?;
            Ok(sum_to_u64(sum))
        })
        .await
    }

    async fn usage_ledger_started_at(&self) -> StoreResult<Option<DateTime<Utc>>> {
        self.with_reader(|conn, _| {
            let applied: Option<String> = conn
                .query_row(
                    "SELECT applied_at FROM schema_migrations WHERE version = 12",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(applied.and_then(|at| parse_ts(&at).ok()))
        })
        .await
    }

    async fn query_usage_summary(
        &self,
        since: DateTime<Utc>,
        bucket_secs: i64,
    ) -> StoreResult<UsageSummary> {
        if bucket_secs <= 0 {
            return Err(StoreError::InvalidData(
                "usage buckets must be at least one second long".to_owned(),
            ));
        }
        self.with_reader(move |conn, _| {
            let since_text = fmt_ts(since);
            let mut summary = UsageSummary {
                since: Some(since),
                bucket_secs,
                ..UsageSummary::default()
            };

            let mut stmt = conn.prepare(&format!(
                "SELECT lane, {USAGE_TOTALS_SQL} FROM usage_events
                 WHERE created_at >= ?1 GROUP BY lane ORDER BY lane"
            ))?;
            let mut rows = stmt.query(params![&since_text])?;
            while let Some(row) = rows.next()? {
                let lane: String = row.get(0)?;
                summary.by_lane.push(LaneTotals {
                    lane: parse_lane(&lane)?,
                    totals: totals_from_row(row, 1)?,
                });
            }
            summary.by_lane.sort_by_key(|totals| totals.lane);
            for lane in &summary.by_lane {
                let t = &lane.totals;
                let all = &mut summary.totals;
                all.turns += t.turns;
                all.prompt_tokens += t.prompt_tokens;
                all.cached_tokens += t.cached_tokens;
                all.completion_tokens += t.completion_tokens;
                all.estimated_turns += t.estimated_turns;
                all.cost_micro_usd += t.cost_micro_usd;
                all.omitted_turns += t.omitted_turns;
                all.redaction_count += t.redaction_count;
                all.failover_hops += t.failover_hops;
                all.duration_ms += t.duration_ms;
            }

            let mut stmt = conn.prepare(&format!(
                "SELECT lane, provider_kind, profile_label, {USAGE_TOTALS_SQL} FROM usage_events
                 WHERE created_at >= ?1 GROUP BY lane, provider_kind, profile_label
                 ORDER BY lane, profile_label, provider_kind LIMIT 64"
            ))?;
            let mut rows = stmt.query(params![&since_text])?;
            while let Some(row) = rows.next()? {
                let lane: String = row.get(0)?;
                summary.by_profile.push(ProfileTotals {
                    lane: parse_lane(&lane)?,
                    provider_kind: row.get(1)?,
                    profile_label: row.get(2)?,
                    totals: totals_from_row(row, 3)?,
                });
            }
            summary.by_profile.sort_by(|a, b| {
                (a.lane, &a.profile_label, &a.provider_kind).cmp(&(
                    b.lane,
                    &b.profile_label,
                    &b.provider_kind,
                ))
            });

            let mut stmt = conn.prepare(
                "SELECT CAST(round((julianday(created_at) - julianday(?1)) * 86400000.0) AS INTEGER)
                            / (?2 * 1000) AS bucket,
                        lane, count(*), sum(prompt_tokens), sum(cached_tokens),
                        sum(completion_tokens), sum(cost_micro_usd)
                 FROM usage_events WHERE created_at >= ?1
                 GROUP BY bucket, lane HAVING bucket >= 0 AND bucket < ?3
                 ORDER BY bucket, lane",
            )?;
            let mut rows = stmt.query(params![&since_text, bucket_secs, MAX_USAGE_BUCKETS])?;
            while let Some(row) = rows.next()? {
                let bucket: i64 = row.get(0)?;
                let lane: String = row.get(1)?;
                summary.buckets.push(UsageBucket {
                    start: since + Duration::seconds(bucket.saturating_mul(bucket_secs)),
                    lane: parse_lane(&lane)?,
                    turns: sum_to_u64(row.get(2)?),
                    prompt_tokens: sum_to_u64(row.get(3)?),
                    cached_tokens: sum_to_u64(row.get(4)?),
                    completion_tokens: sum_to_u64(row.get(5)?),
                    cost_micro_usd: sum_to_u64(row.get(6)?),
                });
            }

            summary.buckets.sort_by_key(|bucket| (bucket.start, bucket.lane));

            let avg: Option<f64> = conn.query_row(
                "SELECT avg(duration_ms) FROM usage_events WHERE created_at >= ?1 AND lane = 'reflex'",
                params![&since_text],
                |row| row.get(0),
            )?;
            summary.avg_reflex_ms = avg
                .filter(|ms| ms.is_finite() && *ms >= 0.0)
                .map(|ms| ms.round() as u64);

            let mut stmt = conn.prepare(
                "SELECT created_at, lane, provider_kind, profile_label, model, failover_hops
                 FROM usage_events WHERE created_at >= ?1 AND failover_hops > 0
                 ORDER BY created_at DESC LIMIT ?2",
            )?;
            let mut rows = stmt.query(params![&since_text, limit_to_i64(MAX_RECENT_FAILOVERS)])?;
            while let Some(row) = rows.next()? {
                let created_at: String = row.get(0)?;
                let lane: String = row.get(1)?;
                let hops: i64 = row.get(5)?;
                summary.recent_failovers.push(UsageFailover {
                    created_at: parse_ts(&created_at)?,
                    lane: parse_lane(&lane)?,
                    provider_kind: row.get(2)?,
                    profile_label: row.get(3)?,
                    model: row.get(4)?,
                    failover_hops: u32::try_from(hops).unwrap_or(u32::MAX),
                });
            }
            Ok(summary)
        })
        .await
    }
}

#[async_trait]
impl SecretVaultStore for SqliteStore {
    async fn put_secret(&self, key: &str, value: &[u8]) -> StoreResult<()> {
        let key = key.to_owned();
        let value = Zeroizing::new(value.to_vec());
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

fn read_scheduled_job_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<ScheduledJob> {
    let id_str: String = row.get(0)?;
    let name_enc: Vec<u8> = row.get(1)?;
    let trigger_json: String = row.get(2)?;
    let misfire_policy_json: String = row.get(3)?;
    let action_enc: Vec<u8> = row.get(4)?;
    let enabled_int: i64 = row.get(5)?;
    let next_run_at_str: Option<String> = row.get(6)?;
    let last_run_at_str: Option<String> = row.get(7)?;
    let last_outcome_enc: Option<Vec<u8>> = row.get(8)?;
    let allow_cloud_int: i64 = row.get(9)?;
    let require_approval_int: i64 = row.get(10)?;
    let created_at_str: String = row.get(11)?;
    let updated_at_str: String = row.get(12)?;

    let allow_cloud = allow_cloud_int != 0;
    let mutating_actions_require_approval = require_approval_int != 0;

    let name = cipher.decrypt_str(&format!("scheduled_jobs:name:{id_str}"), &name_enc)?;
    let action_json = cipher.decrypt_str(
        &format!(
            "scheduled_jobs:action:{id_str}:{allow_cloud}:{mutating_actions_require_approval}"
        ),
        &action_enc,
    )?;
    let action: JobAction = serde_json::from_str(&action_json)?;
    let trigger: TriggerSpec = serde_json::from_str(&trigger_json)?;
    let misfire_policy: MisfirePolicy = serde_json::from_str(&misfire_policy_json)?;
    let last_outcome = match last_outcome_enc {
        Some(blob) => {
            Some(cipher.decrypt_str(&format!("scheduled_jobs:last_outcome:{id_str}"), &blob)?)
        }
        None => None,
    };

    Ok(ScheduledJob {
        id: parse_uuid(&id_str)?,
        name,
        trigger,
        misfire_policy,
        action,
        status: JobStatus {
            enabled: enabled_int != 0,
            next_run_at: next_run_at_str.as_deref().map(parse_ts).transpose()?,
            last_run_at: last_run_at_str.as_deref().map(parse_ts).transpose()?,
            last_outcome,
        },
        allow_cloud,
        mutating_actions_require_approval,
        created_at: parse_ts(&created_at_str)?,
        updated_at: parse_ts(&updated_at_str)?,
    })
}

fn read_job_run_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<JobRun> {
    let id_str: String = row.get(0)?;
    let job_id_str: String = row.get(1)?;
    let scheduled_for_str: String = row.get(2)?;
    let started_at_str: String = row.get(3)?;
    let finished_at_str: String = row.get(4)?;
    let outcome_str: String = row.get(5)?;
    let summary_enc: Option<Vec<u8>> = row.get(6)?;
    let error_enc: Option<Vec<u8>> = row.get(7)?;
    let approval_ids_json: String = row.get(8)?;

    let summary = match summary_enc {
        Some(blob) => Some(cipher.decrypt_str(
            &format!("job_runs:summary:{id_str}:{job_id_str}:{outcome_str}"),
            &blob,
        )?),
        None => None,
    };
    let error = match error_enc {
        Some(blob) => Some(cipher.decrypt_str(
            &format!("job_runs:error:{id_str}:{job_id_str}:{outcome_str}"),
            &blob,
        )?),
        None => None,
    };
    let approval_ids: Vec<Uuid> = serde_json::from_str(&approval_ids_json)?;

    Ok(JobRun {
        id: parse_uuid(&id_str)?,
        job_id: parse_uuid(&job_id_str)?,
        scheduled_for: parse_ts(&scheduled_for_str)?,
        started_at: parse_ts(&started_at_str)?,
        finished_at: parse_ts(&finished_at_str)?,
        outcome: JobRunOutcome::from_str(&outcome_str)
            .map_err(|err| StoreError::InvalidData(err.to_string()))?,
        summary,
        error,
        approval_ids,
    })
}

fn validate_scheduler_ts(ts: DateTime<Utc>, field: &str) -> StoreResult<()> {
    let year = ts.year();
    if !(MIN_SCHEDULER_YEAR..=MAX_SCHEDULER_YEAR).contains(&year) {
        return Err(StoreError::InvalidData(format!(
            "{field} year {year} is outside supported 4-digit RFC-3339 range {MIN_SCHEDULER_YEAR}..={MAX_SCHEDULER_YEAR}"
        )));
    }
    Ok(())
}

#[async_trait]
impl ScheduledJobStore for SqliteStore {
    async fn upsert_scheduled_job(&self, job: &ScheduledJob) -> StoreResult<()> {
        if let Some(next_run_at) = job.status.next_run_at {
            validate_scheduler_ts(next_run_at, "scheduled_jobs.next_run_at")?;
        }
        if let TriggerSpec::Once { run_at } = job.trigger {
            validate_scheduler_ts(run_at, "scheduled_jobs.trigger.run_at")?;
        }
        let job = job.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = job.id.to_string();
            let name_enc = cipher.encrypt_str(&format!("scheduled_jobs:name:{id_str}"), &job.name)?;
            let trigger_json = serde_json::to_string(&job.trigger)?;
            let misfire_policy_json = serde_json::to_string(&job.misfire_policy)?;
            let action_json = serde_json::to_string(&job.action)?;
            let action_enc = cipher.encrypt_str(
                &format!(
                    "scheduled_jobs:action:{id_str}:{}:{}",
                    job.allow_cloud, job.mutating_actions_require_approval
                ),
                &action_json,
            )?;
            let last_outcome_enc = match job.status.last_outcome.as_deref() {
                Some(outcome) => Some(cipher.encrypt_str(
                    &format!("scheduled_jobs:last_outcome:{id_str}"),
                    outcome,
                )?),
                None => None,
            };

            conn.execute(
                "INSERT INTO scheduled_jobs (
                    id, name_enc, trigger_json, misfire_policy_json, action_enc,
                    enabled, next_run_at, last_run_at, last_outcome_enc,
                    allow_cloud, mutating_actions_require_approval, created_at, updated_at
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(id) DO UPDATE SET
                    name_enc = excluded.name_enc,
                    trigger_json = excluded.trigger_json,
                    misfire_policy_json = excluded.misfire_policy_json,
                    action_enc = excluded.action_enc,
                    enabled = excluded.enabled,
                    next_run_at = excluded.next_run_at,
                    last_run_at = excluded.last_run_at,
                    last_outcome_enc = excluded.last_outcome_enc,
                    allow_cloud = excluded.allow_cloud,
                    mutating_actions_require_approval = excluded.mutating_actions_require_approval,
                    updated_at = excluded.updated_at",
                params![
                    id_str,
                    name_enc,
                    trigger_json,
                    misfire_policy_json,
                    action_enc,
                    i64::from(job.status.enabled),
                    job.status.next_run_at.map(fmt_ts),
                    job.status.last_run_at.map(fmt_ts),
                    last_outcome_enc,
                    i64::from(job.allow_cloud),
                    i64::from(job.mutating_actions_require_approval),
                    fmt_ts(job.created_at),
                    fmt_ts(job.updated_at),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_scheduled_job(&self, id: Uuid) -> StoreResult<Option<ScheduledJob>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, name_enc, trigger_json, misfire_policy_json, action_enc,
                        enabled, next_run_at, last_run_at, last_outcome_enc,
                        allow_cloud, mutating_actions_require_approval, created_at, updated_at
                 FROM scheduled_jobs
                 WHERE id = ?1",
            )?;
            let mut rows = stmt.query(params![id.to_string()])?;
            if let Some(row) = rows.next()? {
                Ok(Some(read_scheduled_job_row(row, cipher)?))
            } else {
                Ok(None)
            }
        })
        .await
    }

    async fn list_scheduled_jobs(&self, enabled_only: bool) -> StoreResult<Vec<ScheduledJob>> {
        self.with_reader(move |conn, cipher| {
            let sql = if enabled_only {
                "SELECT id, name_enc, trigger_json, misfire_policy_json, action_enc,
                        enabled, next_run_at, last_run_at, last_outcome_enc,
                        allow_cloud, mutating_actions_require_approval, created_at, updated_at
                 FROM scheduled_jobs
                 WHERE enabled = 1
                 ORDER BY next_run_at ASC, created_at ASC"
            } else {
                "SELECT id, name_enc, trigger_json, misfire_policy_json, action_enc,
                        enabled, next_run_at, last_run_at, last_outcome_enc,
                        allow_cloud, mutating_actions_require_approval, created_at, updated_at
                 FROM scheduled_jobs
                 ORDER BY created_at ASC"
            };
            let mut stmt = conn.prepare(sql)?;
            let mut rows = stmt.query([])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_scheduled_job_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn delete_scheduled_job(&self, id: Uuid) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed =
                conn.execute("DELETE FROM scheduled_jobs WHERE id = ?1", params![id.to_string()])?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_due_jobs(&self, now: DateTime<Utc>) -> StoreResult<Vec<ScheduledJob>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, name_enc, trigger_json, misfire_policy_json, action_enc,
                        enabled, next_run_at, last_run_at, last_outcome_enc,
                        allow_cloud, mutating_actions_require_approval, created_at, updated_at
                 FROM scheduled_jobs
                 WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?1
                 ORDER BY next_run_at ASC, created_at ASC",
            )?;
            let mut rows = stmt.query(params![fmt_ts(now)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_scheduled_job_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }

    async fn list_due_job_ids(&self, now: DateTime<Utc>) -> StoreResult<Vec<Uuid>> {
        self.with_reader(move |conn, _| {
            let mut stmt = conn.prepare(
                "SELECT id
                 FROM scheduled_jobs
                 WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?1
                 ORDER BY next_run_at ASC, created_at ASC",
            )?;
            let mut rows = stmt.query(params![fmt_ts(now)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let id_str: String = row.get(0)?;
                out.push(parse_uuid(&id_str)?);
            }
            Ok(out)
        })
        .await
    }

    async fn claim_scheduled_job_slot(
        &self,
        id: Uuid,
        expected_next_run_at: DateTime<Utc>,
        new_next_run_at: Option<DateTime<Utc>>,
        disable_after_claim: bool,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        if let Some(next_ts) = new_next_run_at {
            validate_scheduler_ts(next_ts, "scheduled_jobs.next_run_at")?;
        }
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE scheduled_jobs
                 SET next_run_at = ?1,
                     enabled = CASE WHEN ?2 THEN 0 ELSE enabled END,
                     updated_at = ?3
                 WHERE id = ?4 AND enabled = 1 AND next_run_at = ?5",
                params![
                    new_next_run_at.map(fmt_ts),
                    i64::from(disable_after_claim),
                    fmt_ts(updated_at),
                    id.to_string(),
                    fmt_ts(expected_next_run_at),
                ],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn record_scheduled_job_outcome(
        &self,
        id: Uuid,
        last_run_at: DateTime<Utc>,
        last_outcome: &str,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let last_outcome = last_outcome.to_owned();
        self.with_writer(move |conn, cipher| {
            let id_str = id.to_string();
            let last_outcome_enc = cipher.encrypt_str(
                &format!("scheduled_jobs:last_outcome:{id_str}"),
                &last_outcome,
            )?;
            let changed = conn.execute(
                "UPDATE scheduled_jobs
                 SET last_run_at = ?1,
                     last_outcome_enc = ?2,
                     updated_at = ?3
                 WHERE id = ?4",
                params![
                    fmt_ts(last_run_at),
                    last_outcome_enc,
                    fmt_ts(updated_at),
                    id_str,
                ],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn record_job_run(&self, run: &JobRun) -> StoreResult<()> {
        let run = run.clone();
        self.with_writer(move |conn, cipher| {
            let id_str = run.id.to_string();
            let job_id_str = run.job_id.to_string();
            let exists: i64 = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM scheduled_jobs WHERE id = ?1)",
                params![&job_id_str],
                |row| row.get(0),
            )?;
            if exists == 0 {
                return Err(StoreError::NotFound(format!(
                    "scheduled job {job_id_str} does not exist"
                )));
            }
            let outcome_str = run.outcome.as_str();
            let summary_enc = match run.summary.as_deref() {
                Some(s) => Some(cipher.encrypt_str(
                    &format!("job_runs:summary:{id_str}:{job_id_str}:{outcome_str}"),
                    s,
                )?),
                None => None,
            };
            let error_enc = match run.error.as_deref() {
                Some(e) => Some(cipher.encrypt_str(
                    &format!("job_runs:error:{id_str}:{job_id_str}:{outcome_str}"),
                    e,
                )?),
                None => None,
            };
            let approval_ids_json = serde_json::to_string(&run.approval_ids)?;

            conn.execute(
                "INSERT INTO job_runs (
                    id, job_id, scheduled_for, started_at, finished_at,
                    outcome, summary_enc, error_enc, approval_ids_json
                 )
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    id_str,
                    job_id_str,
                    fmt_ts(run.scheduled_for),
                    fmt_ts(run.started_at),
                    fmt_ts(run.finished_at),
                    outcome_str,
                    summary_enc,
                    error_enc,
                    approval_ids_json,
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn list_job_runs(&self, job_id: Uuid, limit: usize) -> StoreResult<Vec<JobRun>> {
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, job_id, scheduled_for, started_at, finished_at,
                        outcome, summary_enc, error_enc, approval_ids_json
                 FROM job_runs
                 WHERE job_id = ?1
                 ORDER BY started_at DESC, scheduled_for DESC
                 LIMIT ?2",
            )?;
            let mut rows = stmt.query(params![job_id.to_string(), limit_to_i64(limit)])?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                out.push(read_job_run_row(row, cipher)?);
            }
            Ok(out)
        })
        .await
    }
}

#[async_trait]
impl SyncCursorStore for SqliteStore {
    async fn get_sync_cursor(&self, source_slug: &str) -> StoreResult<Option<SyncCursor>> {
        let source_slug = source_slug.to_owned();
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT source_slug, cursor_enc, last_synced_at, updated_at
                 FROM sync_cursors
                 WHERE source_slug = ?1",
            )?;
            let row = stmt
                .query_row(params![&source_slug], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .optional()?;

            match row {
                None => Ok(None),
                Some((slug, cursor_enc, last_synced_str, updated_str)) => {
                    let aad = format!("sync_cursors:cursor:{slug}");
                    let cursor = cipher.decrypt_str(&aad, &cursor_enc)?;
                    Ok(Some(SyncCursor {
                        source_slug: slug,
                        cursor,
                        last_synced_at: parse_ts(&last_synced_str)?,
                        updated_at: parse_ts(&updated_str)?,
                    }))
                }
            }
        })
        .await
    }

    async fn upsert_sync_cursor(&self, cursor: &SyncCursor) -> StoreResult<()> {
        if cursor.source_slug.trim().is_empty() {
            return Err(StoreError::InvalidData(
                "sync_cursors.source_slug must not be empty".to_owned(),
            ));
        }
        let cursor = cursor.clone();
        self.with_writer(move |conn, cipher| {
            let aad = format!("sync_cursors:cursor:{}", cursor.source_slug);
            let cursor_enc = cipher.encrypt_str(&aad, &cursor.cursor)?;
            conn.execute(
                "INSERT INTO sync_cursors (source_slug, cursor_enc, last_synced_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(source_slug) DO UPDATE SET
                    cursor_enc = excluded.cursor_enc,
                    last_synced_at = excluded.last_synced_at,
                    updated_at = excluded.updated_at",
                params![
                    cursor.source_slug,
                    cursor_enc,
                    fmt_ts(cursor.last_synced_at),
                    fmt_ts(cursor.updated_at),
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn delete_sync_cursor(&self, source_slug: &str) -> StoreResult<bool> {
        let source_slug = source_slug.to_owned();
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "DELETE FROM sync_cursors WHERE source_slug = ?1",
                params![source_slug],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_sync_cursor_statuses(&self) -> StoreResult<Vec<SyncCursorStatus>> {
        self.with_reader(move |conn, _| {
            let mut stmt = conn.prepare(
                "SELECT source_slug, last_synced_at, updated_at
                 FROM sync_cursors
                 ORDER BY source_slug ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (source_slug, last_synced_str, updated_str) = row?;
                out.push(SyncCursorStatus {
                    source_slug,
                    last_synced_at: parse_ts(&last_synced_str)?,
                    updated_at: parse_ts(&updated_str)?,
                });
            }
            Ok(out)
        })
        .await
    }
}

const LOCAL_SESSION_COLUMNS: &str = "id, label, created_at, expires_at, last_seen_at, revoked_at";

fn local_session_from_row(row: &Row<'_>) -> rusqlite::Result<[Option<String>; 6]> {
    Ok([
        Some(row.get(0)?),
        Some(row.get(1)?),
        Some(row.get(2)?),
        Some(row.get(3)?),
        Some(row.get(4)?),
        row.get(5)?,
    ])
}

fn parse_local_session(columns: [Option<String>; 6]) -> StoreResult<LocalSession> {
    let [id, label, created_at, expires_at, last_seen_at, revoked_at] = columns;
    let required = |value: Option<String>| {
        value.ok_or_else(|| StoreError::InvalidData("local_sessions has a NULL column".to_owned()))
    };
    Ok(LocalSession {
        id: parse_uuid(&required(id)?)?,
        label: required(label)?,
        created_at: parse_ts(&required(created_at)?)?,
        expires_at: parse_ts(&required(expires_at)?)?,
        last_seen_at: parse_ts(&required(last_seen_at)?)?,
        revoked_at: revoked_at.as_deref().map(parse_ts).transpose()?,
    })
}

#[async_trait]
impl LocalSessionStore for SqliteStore {
    async fn create_local_session(
        &self,
        session: &LocalSession,
        token_hash: &[u8; 32],
    ) -> StoreResult<()> {
        let session = session.clone();
        let token_hash = token_hash.to_vec();
        self.with_writer(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Sessions that ended long ago are of no use, not even for the audit trail.
            let horizon = fmt_ts(session.created_at - Duration::days(30));
            tx.execute(
                "DELETE FROM local_sessions
                 WHERE expires_at < ?1 OR (revoked_at IS NOT NULL AND revoked_at < ?1)",
                params![horizon],
            )?;
            tx.execute(
                "INSERT INTO local_sessions
                    (id, token_hash, label, created_at, expires_at, last_seen_at, revoked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    session.id.to_string(),
                    token_hash,
                    session.label,
                    fmt_ts(session.created_at),
                    fmt_ts(session.expires_at),
                    fmt_ts(session.last_seen_at),
                    session.revoked_at.map(fmt_ts),
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn lookup_local_session_by_hash(
        &self,
        token_hash: &[u8; 32],
        now: DateTime<Utc>,
    ) -> StoreResult<Option<LocalSession>> {
        let token_hash = token_hash.to_vec();
        let columns = self
            .with_reader(move |conn, _| {
                Ok(conn
                    .query_row(
                        &format!(
                            "SELECT {LOCAL_SESSION_COLUMNS} FROM local_sessions WHERE token_hash = ?1"
                        ),
                        params![token_hash],
                        local_session_from_row,
                    )
                    .optional()?)
            })
            .await?;
        match columns {
            None => Ok(None),
            Some(columns) => {
                let session = parse_local_session(columns)?;
                Ok(session.is_active_at(now).then_some(session))
            }
        }
    }

    async fn touch_local_session(
        &self,
        id: Uuid,
        seen_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE local_sessions SET last_seen_at = ?2, expires_at = ?3
                 WHERE id = ?1 AND revoked_at IS NULL",
                params![id.to_string(), fmt_ts(seen_at), fmt_ts(expires_at)],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn revoke_local_session(&self, id: Uuid, revoked_at: DateTime<Utc>) -> StoreResult<bool> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE local_sessions SET revoked_at = ?2 WHERE id = ?1 AND revoked_at IS NULL",
                params![id.to_string(), fmt_ts(revoked_at)],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn revoke_all_local_sessions(&self, revoked_at: DateTime<Utc>) -> StoreResult<u64> {
        self.with_writer(move |conn, _| {
            let changed = conn.execute(
                "UPDATE local_sessions SET revoked_at = ?1 WHERE revoked_at IS NULL",
                params![fmt_ts(revoked_at)],
            )?;
            Ok(u64::try_from(changed).unwrap_or(u64::MAX))
        })
        .await
    }

    async fn list_local_sessions(&self, include_revoked: bool) -> StoreResult<Vec<LocalSession>> {
        let rows = self
            .with_reader(move |conn, _| {
                let filter = if include_revoked {
                    ""
                } else {
                    "WHERE revoked_at IS NULL"
                };
                let mut stmt = conn.prepare(&format!(
                    "SELECT {LOCAL_SESSION_COLUMNS} FROM local_sessions {filter}
                     ORDER BY created_at DESC"
                ))?;
                let rows = stmt
                    .query_map([], local_session_from_row)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?;
        rows.into_iter().map(parse_local_session).collect()
    }
}
