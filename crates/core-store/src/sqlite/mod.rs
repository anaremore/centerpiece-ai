use std::collections::BTreeSet;
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, SecondsFormat, Utc};
use core_types::{DomainTag, TrustTaint};
use r2d2::{CustomizeConnection, Pool};
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{Connection, OpenFlags};
use uuid::Uuid;

use crate::crypto::{StoreKey, VaultCipher};
use crate::error::{StoreError, StoreResult};
use crate::schema::apply_migrations;

mod approvals;
mod audit;
mod calendar_events;
mod devices;
mod emails;
mod health;
mod insights;
mod ledger;
mod mail_calendar_backfill;
mod memories;
mod memory_search;
mod raw_captures;
mod scheduler;
mod sessions;
mod sync;
mod tasks;
mod threads;
mod usage;
mod vault;
mod vault_photos;
mod vault_search;

pub(crate) use memories::upsert_memory_tx;
pub use memory_search::MAX_EMBEDDING_DIMS;
pub use vault_search::{MAX_CAPTURE_LEXICAL_SCAN, MAX_TASK_LEXICAL_SCAN};
pub(crate) use tasks::upsert_task_tx;

#[cfg(test)]
use memory_search::{embedding_aad, open_embedding, seal_embedding, EmbeddedTable};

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

pub(super) fn limit_to_i64(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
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

pub(super) fn serialize_domains(domains: &BTreeSet<DomainTag>) -> StoreResult<String> {
    let strs: Vec<&str> = domains.iter().map(|d| d.as_str()).collect();
    Ok(serde_json::to_string(&strs)?)
}

pub(super) fn deserialize_domains(json: &str) -> StoreResult<BTreeSet<DomainTag>> {
    let strs: Vec<String> = serde_json::from_str(json)?;
    strs.into_iter().map(|s| parse_domain(&s)).collect()
}


#[cfg(test)]
#[path = "../sqlite_embedding_tests.rs"]
mod embedding_tests;

#[cfg(test)]
#[path = "../sqlite_vault_search_tests.rs"]
mod vault_search_tests;

#[cfg(test)]
#[path = "../sqlite_insight_tests.rs"]
mod insight_tests;

#[cfg(test)]
#[path = "../sqlite_search_tests.rs"]
mod search_tests;

#[cfg(test)]
#[path = "../memory_lifecycle_tests.rs"]
mod memory_lifecycle_tests;

#[cfg(test)]
#[path = "../sqlite_mail_calendar_tests.rs"]
mod mail_calendar_tests;

#[cfg(test)]
#[path = "../sqlite_mmr_decay_stem_tests.rs"]
mod mmr_decay_stem_tests;
