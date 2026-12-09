use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use core_store::{
    CalendarEventStore, EmailStore, LedgerStore, MemoryStore, RawCaptureStore, StoreError,
    TimeSeriesStore, VaultPhotoStore,
};
use core_types::{
    DomainTag, HealthMetric, LedgerTransaction, MemoryEntry, RawCapture, TaintedContext, TrustTaint,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::ConnectorError;

/// Default hard payload / per-file size cap (8 MiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// Configuration shared by every ingestion source (webhook or local drop-folder).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestSourceConfig {
    pub slug: String,
    pub display_name: String,
    pub domain: DomainTag,
    pub trust: TrustTaint,
    pub enabled: bool,
}

impl IngestSourceConfig {
    /// Validates the source configuration (non-empty safe slug and display name).
    pub fn validate(&self) -> Result<(), ConnectorError> {
        if self.slug.is_empty() || self.slug.len() > 64 {
            return Err(ConnectorError::InvalidConfig(
                "slug must be between 1 and 64 characters".to_owned(),
            ));
        }
        if !self
            .slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(ConnectorError::InvalidConfig(format!(
                "slug '{}' must contain only lowercase ASCII letters, digits, '-' or '_'",
                self.slug
            )));
        }
        if self.display_name.trim().is_empty() {
            return Err(ConnectorError::InvalidConfig(
                "display_name must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Canonical record kinds emitted by `core-connectors` into `core-store`.
#[derive(Debug, Clone, PartialEq)]
pub enum IngestRecord {
    RawCapture(RawCapture),
    Memory(MemoryEntry),
    HealthMetric(HealthMetric),
    LedgerTransaction(LedgerTransaction),
}

impl IngestRecord {
    #[must_use]
    pub const fn domain(&self) -> DomainTag {
        match self {
            Self::RawCapture(r) => r.domain,
            Self::Memory(m) => m.domain,
            Self::HealthMetric(h) => h.domain,
            Self::LedgerTransaction(l) => l.domain,
        }
    }

    #[must_use]
    pub const fn trust(&self) -> TrustTaint {
        match self {
            Self::RawCapture(r) => r.trust,
            Self::Memory(m) => m.trust,
            Self::HealthMetric(h) => h.trust,
            Self::LedgerTransaction(l) => l.trust,
        }
    }

    #[must_use]
    pub const fn id(&self) -> Uuid {
        match self {
            Self::RawCapture(r) => r.id,
            Self::Memory(m) => m.id,
            Self::HealthMetric(h) => h.id,
            Self::LedgerTransaction(l) => l.id,
        }
    }
}

/// A single idempotent, privacy-tainted ingestion item ready to persist.
#[derive(Debug, Clone)]
pub struct IngestItem {
    pub dedup_key: String,
    pub record: TaintedContext<IngestRecord>,
}

impl IngestItem {
    /// Wraps an `IngestRecord` with its deterministic `dedup_key` and automatically tags
    /// the `TaintedContext` as `.as_background()` so background ingestion cannot bypass
    /// `PrivacyPolicy::background_allow_cloud`.
    #[must_use]
    pub fn new(dedup_key: String, record: IngestRecord) -> Self {
        let domain = record.domain();
        let trust = record.trust();
        let tainted = TaintedContext::new(record, domain, trust).as_background();
        Self {
            dedup_key,
            record: tainted,
        }
    }
}

/// A batch of items produced by a single webhook delivery or folder scan.
#[derive(Debug, Clone)]
pub struct IngestBatch {
    pub source_slug: String,
    pub items: Vec<IngestItem>,
}

impl IngestBatch {
    #[must_use]
    pub fn new(source_slug: impl Into<String>, items: Vec<IngestItem>) -> Self {
        Self {
            source_slug: source_slug.into(),
            items,
        }
    }
}

/// Counters and non-fatal errors collected during an ingestion pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestStats {
    pub items_seen: usize,
    pub items_ingested: usize,
    pub items_skipped_duplicate: usize,
    pub items_skipped_placeholder: usize,
    /// Issue #77: dropped PDFs not parsed again because they had not changed since last read.
    #[serde(default)]
    pub pdfs_unchanged: usize,
    pub errors: Vec<String>,
}

impl IngestStats {
    pub fn merge(&mut self, other: Self) {
        self.items_seen += other.items_seen;
        self.items_ingested += other.items_ingested;
        self.items_skipped_duplicate += other.items_skipped_duplicate;
        self.items_skipped_placeholder += other.items_skipped_placeholder;
        self.pdfs_unchanged += other.pdfs_unchanged;
        self.errors.extend(other.errors);
    }
}

/// Computes a deterministic lowercase hex SHA-256 deduplication key from source slug,
/// record kind, and canonical content bytes using length-prefixed framing.
#[must_use]
pub fn compute_dedup_key(source_slug: &str, kind: &str, canonical_content: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"core-connectors:dedup:v1:");
    hasher.update((source_slug.len() as u64).to_be_bytes());
    hasher.update(source_slug.as_bytes());
    hasher.update((kind.len() as u64).to_be_bytes());
    hasher.update(kind.as_bytes());
    hasher.update((canonical_content.len() as u64).to_be_bytes());
    hasher.update(canonical_content);
    hex_encode(&hasher.finalize())
}

/// Derives a deterministic RFC-4122 UUID from a `dedup_key` so primary keys are
/// stable across retries and daemon restarts.
#[must_use]
pub fn deterministic_uuid(dedup_key: &str) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(b"core-connectors:uuid:v1:");
    hasher.update(dedup_key.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set RFC-4122 version 5 and variant bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

#[must_use]
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Combined store supertrait required by `IngestSink`.
pub trait IngestStore:
    RawCaptureStore
    + MemoryStore
    + TimeSeriesStore
    + LedgerStore
    + EmailStore
    + CalendarEventStore
    + VaultPhotoStore
    + Send
    + Sync
{
}

impl<T> IngestStore for T where
    T: RawCaptureStore
        + MemoryStore
        + TimeSeriesStore
        + LedgerStore
        + EmailStore
        + CalendarEventStore
        + VaultPhotoStore
        + Send
        + Sync
{
}

/// Idempotent sink that deduplicates `IngestItem`s by `dedup_key` and persists them
/// to the local `core-store`.
pub struct IngestSink<S: IngestStore> {
    store: Arc<S>,
    seen_keys: RwLock<HashSet<String>>,
}

impl<S: IngestStore> IngestSink<S> {
    #[must_use]
    pub fn new(store: Arc<S>) -> Self {
        Self {
            store,
            seen_keys: RwLock::new(HashSet::new()),
        }
    }

    #[must_use]
    pub fn store(&self) -> &Arc<S> {
        &self.store
    }

    fn is_seen_in_memory(&self, dedup_key: &str) -> bool {
        self.seen_keys
            .read()
            .map(|guard| guard.contains(dedup_key))
            .unwrap_or(false)
    }

    fn mark_seen_in_memory(&self, dedup_key: String) {
        if let Ok(mut guard) = self.seen_keys.write() {
            guard.insert(dedup_key);
        }
    }

    /// Persists a single `IngestItem`. Returns `Ok(true)` if newly inserted, or
    /// `Ok(false)` if skipped as a duplicate.
    pub async fn persist_item(&self, item: IngestItem) -> Result<bool, ConnectorError> {
        if self.is_seen_in_memory(&item.dedup_key) {
            return Ok(false);
        }

        let record = item.record.into_local_payload();
        let inserted = match record {
            IngestRecord::RawCapture(capture) => {
                match self.store.insert_raw_capture(&capture).await {
                    Ok(()) => true,
                    Err(err) if is_unique_constraint_error(&err) => false,
                    Err(err) => return Err(ConnectorError::Store(err)),
                }
            }
            IngestRecord::Memory(memory) => {
                if self.store.get_memory(memory.id).await?.is_some() {
                    false
                } else {
                    self.store.upsert_memory(&memory).await?;
                    true
                }
            }
            IngestRecord::HealthMetric(metric) => {
                match self.store.insert_health_metric(&metric).await {
                    Ok(()) => true,
                    Err(err) if is_unique_constraint_error(&err) => false,
                    Err(err) => return Err(ConnectorError::Store(err)),
                }
            }
            IngestRecord::LedgerTransaction(tx) => {
                match self.store.insert_transaction(&tx).await {
                    Ok(()) => true,
                    Err(err) if is_unique_constraint_error(&err) => false,
                    Err(err) => return Err(ConnectorError::Store(err)),
                }
            }
        };

        self.mark_seen_in_memory(item.dedup_key);
        Ok(inserted)
    }

    /// Persists every item in `batch`, returning aggregate `IngestStats`.
    pub async fn persist_batch(&self, batch: IngestBatch) -> IngestStats {
        let mut stats = IngestStats::default();
        for item in batch.items {
            stats.items_seen += 1;
            match self.persist_item(item).await {
                Ok(true) => stats.items_ingested += 1,
                Ok(false) => stats.items_skipped_duplicate += 1,
                Err(err) => stats.errors.push(err.to_string()),
            }
        }
        stats
    }
}

fn is_unique_constraint_error(err: &StoreError) -> bool {
    match err {
        StoreError::Sqlite(sqlite_err) => {
            let msg = sqlite_err.to_string();
            msg.contains("UNIQUE constraint failed") || msg.contains("PRIMARY KEY constraint failed")
        }
        _ => false,
    }
}
