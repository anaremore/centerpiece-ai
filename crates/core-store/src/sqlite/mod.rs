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
mod spaces;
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

    /// Read-only audit of the live store's `VaultCipher` AEAD, optional SQLCipher page encryption,
    /// `PRAGMA quick_check`, and ciphertext header hygiene (Issue #106, ADR-070).
    ///
    /// Runs strictly on the pooled `PRAGMA query_only = ON` reader connection and never mutates
    /// the database.
    pub async fn audit_encryption(
        &self,
        db_file_path: Option<std::path::PathBuf>,
    ) -> StoreResult<VaultEncryptionAudit> {
        self.with_reader(move |conn, cipher| {
            let plaintext_header_detected = db_file_path
                .as_deref()
                .and_then(file_has_plaintext_sqlite_header)
                .unwrap_or(false);
            audit_connection(conn, cipher, plaintext_header_detected)
        })
        .await
    }

    /// Strictly read-only audit of an on-disk SQLite vault database without opening a writer,
    /// creating files, or running migrations (Issue #106, ADR-070).
    pub fn audit_file_read_only(
        path: impl AsRef<Path>,
        key: &StoreKey,
    ) -> StoreResult<VaultEncryptionAudit> {
        let path = path.as_ref();
        let plaintext_header_detected =
            file_has_plaintext_sqlite_header(path).unwrap_or(false);
        let conn = open_read_only_connection(path, key)?;
        let cipher = VaultCipher::new(key.clone());
        audit_connection(&conn, &cipher, plaintext_header_detected)
    }

    /// Strictly read-only fetch of a single key from `secrets_vault` on an on-disk database
    /// without running migrations or creating files. Returns `Ok(None)` if the table or key does
    /// not exist.
    pub fn read_secret_file_read_only(
        path: impl AsRef<Path>,
        key: &StoreKey,
        secret_key: &str,
    ) -> StoreResult<Option<zeroize::Zeroizing<Vec<u8>>>> {
        use rusqlite::OptionalExtension as _;

        let conn = open_read_only_connection(path.as_ref(), key)?;
        if !table_exists(&conn, "secrets_vault")? {
            return Ok(None);
        }
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value_enc FROM secrets_vault WHERE key = ?1",
                rusqlite::params![secret_key],
                |row| row.get(0),
            )
            .optional()?;
        match blob {
            Some(bytes) => {
                let cipher = VaultCipher::new(key.clone());
                Ok(Some(cipher.decrypt_bytes(
                    &format!("secrets_vault:value:{secret_key}"),
                    &bytes,
                )?))
            }
            None => Ok(None),
        }
    }

    /// Strictly read-only check whether `secret_key` exists in `secrets_vault` on an on-disk
    /// database without decrypting or mutating anything.
    pub fn has_secret_file_read_only(
        path: impl AsRef<Path>,
        key: &StoreKey,
        secret_key: &str,
    ) -> StoreResult<bool> {
        use rusqlite::OptionalExtension as _;

        let conn = open_read_only_connection(path.as_ref(), key)?;
        if !table_exists(&conn, "secrets_vault")? {
            return Ok(false);
        }
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM secrets_vault WHERE key = ?1",
                rusqlite::params![secret_key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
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

/// Read-only snapshot of a SQLite vault's encryption and integrity posture (Issue #106, ADR-070).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEncryptionAudit {
    /// Whether this binary was compiled with `--features sqlcipher`.
    pub sqlcipher_compiled: bool,
    /// Active `PRAGMA cipher_version` reported by SQLCipher, if present.
    pub cipher_version: Option<String>,
    /// Whether `VaultCipher` AEAD self-test and sampled vault decryptions succeeded.
    pub vault_cipher_active: bool,
    /// Whether `PRAGMA quick_check` reported `"ok"`.
    pub integrity_ok: bool,
    /// Whether the on-disk database file starts with the unencrypted `"SQLite format 3\0"` header.
    pub plaintext_header_detected: bool,
    /// Whether any sampled encrypted column in `secrets_vault` or `memories` lacked the `CPV2`
    /// AEAD header magic (indicating legacy plaintext or unsealed records).
    pub legacy_plaintext_rows: bool,
}

fn file_has_plaintext_sqlite_header(path: &Path) -> Option<bool> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).ok()?;
    let mut header = [0u8; 16];
    let n = file.read(&mut header).ok()?;
    if n == 0 {
        return Some(false);
    }
    Some(n >= 16 && &header == b"SQLite format 3\0")
}

fn sqlite_immutable_ro_uri(path: &Path) -> Option<String> {
    let abs = std::path::absolute(path).ok()?;
    let raw = abs.to_str()?;
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    let mut uri = String::with_capacity(stripped.len() + 32);
    uri.push_str("file:");
    if !stripped.starts_with('/') && !stripped.starts_with('\\') {
        // Windows drive path (`C:\...`) needs `file:///C:/...` per SQLite URI spec.
        uri.push_str("///");
    }
    for ch in stripped.chars() {
        match ch {
            '\\' => uri.push('/'),
            '%' => uri.push_str("%25"),
            '?' => uri.push_str("%3F"),
            '#' => uri.push_str("%23"),
            other => uri.push(other),
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Some(uri)
}

fn open_read_only_connection(path: &Path, key: &StoreKey) -> StoreResult<Connection> {
    // When no `-wal` sidecar exists (quiescent database), open with `immutable=1` so SQLite never
    // creates `-wal`/`-shm` files on disk. When a `-wal` file is present (e.g. live daemon), open
    // standard `SQLITE_OPEN_READ_ONLY` so uncommitted WAL frames are visible without mutating.
    let mut wal_path = path.as_os_str().to_os_string();
    wal_path.push("-wal");
    let has_wal = Path::new(&wal_path).exists();

    let conn = if !has_wal {
        if let Some(uri) = sqlite_immutable_ro_uri(path) {
            Connection::open_with_flags(
                &uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?
        } else {
            Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?
        }
    } else {
        Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?
    };
    #[cfg(feature = "sqlcipher")]
    {
        let pragma = key.to_sqlcipher_key_pragma();
        conn.execute_batch(&pragma)?;
    }
    #[cfg(not(feature = "sqlcipher"))]
    let _ = key;
    conn.execute_batch(
        "PRAGMA query_only = ON;
         PRAGMA busy_timeout = 2000;",
    )?;
    // Verify the database header/schema is readable under the supplied key.
    let _count: i64 = conn.query_row("SELECT count(*) FROM sqlite_master;", [], |r| r.get(0))?;
    Ok(conn)
}

fn table_exists(conn: &Connection, name: &str) -> StoreResult<bool> {
    use rusqlite::OptionalExtension as _;
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            rusqlite::params![name],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

fn audit_connection(
    conn: &Connection,
    cipher: &VaultCipher,
    plaintext_header_detected: bool,
) -> StoreResult<VaultEncryptionAudit> {
    use rusqlite::OptionalExtension as _;

    let cipher_version: Option<String> = conn
        .query_row("PRAGMA cipher_version;", [], |row| row.get::<_, String>(0))
        .optional()?
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());

    let mut check_stmt = conn.prepare("PRAGMA quick_check;")?;
    let check_rows: Vec<String> = check_stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<_, _>>()?;
    let integrity_ok =
        check_rows.len() == 1 && check_rows[0].eq_ignore_ascii_case("ok");

    cipher.self_test()?;

    let mut legacy_plaintext_rows = false;

    if table_exists(conn, "secrets_vault")? {
        let mut stmt = conn.prepare("SELECT key, value_enc FROM secrets_vault LIMIT 32;")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (secret_key, blob) = row?;
            if !VaultCipher::has_cipher_magic(&blob) {
                legacy_plaintext_rows = true;
            } else {
                let _ = cipher.decrypt_bytes(&format!("secrets_vault:value:{secret_key}"), &blob)?;
            }
        }
    }

    if table_exists(conn, "memories")? {
        let mut stmt = conn.prepare("SELECT title_enc, content_enc FROM memories LIMIT 32;")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (title_enc, content_enc) = row?;
            if !VaultCipher::has_cipher_magic(&title_enc)
                || !VaultCipher::has_cipher_magic(&content_enc)
            {
                legacy_plaintext_rows = true;
            }
        }
    }

    Ok(VaultEncryptionAudit {
        sqlcipher_compiled: cfg!(feature = "sqlcipher"),
        cipher_version,
        vault_cipher_active: true,
        integrity_ok,
        plaintext_header_detected,
        legacy_plaintext_rows,
    })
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
