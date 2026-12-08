use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use chrono::{DateTime, Utc};
use core_types::{
    sanitize_attachment_name, DomainTag, LedgerTransaction, MemoryEntry, PdfRejection, TrustTaint,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::error::ConnectorError;
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};
use crate::mfp::{
    detect_csv_dialect, parse_mfp_measurement_csv, parse_mfp_nutrition_csv, CsvDialect, WeightUnit,
};
use crate::ofx::parse_ofx;
use crate::pdf::{chunk_pdf_pages, PdfLimits, PdfText, MAX_PDF_FILE_BYTES};
use crate::pdf_sandbox::extract_pdf_blocking;
use crate::takeout::{parse_takeout_json, MAX_TAKEOUT_JSON_BYTES};
use crate::webhook::parse_flexible_timestamp;

/// Default debounce window for event-driven filesystem notifications (500 ms).
pub const DEFAULT_DEBOUNCE_WINDOW: Duration = Duration::from_millis(500);

/// Default maximum directory nesting depth during an iterative scan.
pub const DEFAULT_MAX_WALK_DEPTH: usize = 32;

/// Default maximum number of files inspected in a single scan pass.
pub const DEFAULT_MAX_FILES_PER_SCAN: usize = 10_000;

/// Number of `IngestItem`s buffered per chunk between the blocking filesystem walker
/// and the async `IngestSink`.
pub const PERSIST_CHUNK_SIZE: usize = 256;

/// Maximum number of per-row error messages stored per CSV file before summarizing.
pub const MAX_ERRORS_PER_FILE: usize = 64;

/// Windows file attribute flags indicating an online-only cloud placeholder stub
/// (OneDrive Files On-Demand, iCloud Drive for Windows, Dropbox Smart Sync).
#[cfg(any(windows, test))]
pub const WIN_FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
#[cfg(any(windows, test))]
pub const WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
#[cfg(any(windows, test))]
pub const WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

/// macOS `st_flags` bit indicating a dataless iCloud Drive / FileProvider stub.
#[cfg(any(target_os = "macos", test))]
pub const MACOS_SF_DATALESS: u32 = 0x4000_0000;

/// Evaluates whether Windows file attributes indicate an online-only placeholder stub.
#[cfg(any(windows, test))]
#[must_use]
pub const fn is_windows_placeholder_attributes(attrs: u32) -> bool {
    (attrs
        & (WIN_FILE_ATTRIBUTE_OFFLINE
            | WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN
            | WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
        != 0
}

/// Evaluates whether macOS `st_flags` indicate a dataless cloud placeholder stub.
#[cfg(any(target_os = "macos", test))]
#[must_use]
pub const fn is_macos_placeholder_flags(st_flags: u32) -> bool {
    (st_flags & MACOS_SF_DATALESS) != 0
}

/// Pluggable detector for online-only cloud placeholder stubs (OneDrive, iCloud Drive,
/// Dropbox Smart Sync, Google Drive).
///
/// Called on `symlink_metadata` **before** canonicalizing, walking, opening, or reading
/// a path so cloud-only stubs and offline directories are skipped without triggering
/// hydration downloads.
pub trait PlaceholderDetector: Send + Sync {
    fn is_placeholder(&self, path: &Path, metadata: &fs::Metadata) -> bool;
}

/// Default OS-backed placeholder detector checking Windows `FILE_ATTRIBUTE_RECALL_*` /
/// `FILE_ATTRIBUTE_OFFLINE` and macOS `SF_DATALESS`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsPlaceholderDetector;

impl PlaceholderDetector for OsPlaceholderDetector {
    fn is_placeholder(&self, _path: &Path, metadata: &fs::Metadata) -> bool {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            is_windows_placeholder_attributes(metadata.file_attributes())
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::macos::fs::MetadataExt;
            is_macos_placeholder_flags(metadata.st_flags())
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let _ = metadata;
            false
        }
    }
}

/// Subfolder-scoped `DomainTag` and `TrustTaint` override rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubfolderRule {
    /// Relative path prefix under the drop-folder root (e.g. `"Clippings"` or `"Finance/Bank"`).
    pub relative_prefix: PathBuf,
    pub domain: DomainTag,
    pub trust: TrustTaint,
}

impl SubfolderRule {
    /// Constructs and validates a `SubfolderRule`, normalizing `./` and slash spelling
    /// and rejecting empty, absolute, or `..`-traversing prefixes.
    pub fn new(
        relative_prefix: impl Into<PathBuf>,
        domain: DomainTag,
        trust: TrustTaint,
    ) -> Result<Self, ConnectorError> {
        let raw = relative_prefix.into();
        let normalized_parts = normalize_subfolder_prefix(&raw)?;
        let normalized_path: PathBuf = normalized_parts.iter().collect();
        Ok(Self {
            relative_prefix: normalized_path,
            domain,
            trust,
        })
    }

    fn normalized_components(&self) -> Result<Vec<String>, ConnectorError> {
        normalize_subfolder_prefix(&self.relative_prefix)
    }
}

/// Validates and normalizes a subfolder rule prefix into lowercase path components.
///
/// Rejects empty prefixes, absolute paths (leading `/`, `\`, or Windows drive letters),
/// and any `..` traversal component. Strips leading `./` and redundant slashes.
pub fn normalize_subfolder_prefix(path: &Path) -> Result<Vec<String>, ConnectorError> {
    let raw = path
        .to_str()
        .ok_or_else(|| ConnectorError::InvalidConfig("subfolder rule must be valid UTF-8".to_owned()))?
        .trim();

    if raw.is_empty() {
        return Err(ConnectorError::InvalidConfig(
            "subfolder rule prefix must not be empty".to_owned(),
        ));
    }
    if raw.starts_with('/')
        || raw.starts_with('\\')
        || (raw.len() >= 2 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':')
    {
        return Err(ConnectorError::InvalidConfig(format!(
            "subfolder rule prefix '{raw}' must be relative, not absolute"
        )));
    }

    let mut parts = Vec::new();
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ConnectorError::InvalidConfig(format!(
                "subfolder rule prefix '{raw}' must not contain '..'"
            )));
        }
        parts.push(seg.to_lowercase());
    }

    if parts.is_empty() {
        return Err(ConnectorError::InvalidConfig(format!(
            "subfolder rule prefix '{raw}' resolves to empty path"
        )));
    }
    Ok(parts)
}

/// Configuration for a read-only local drop-folder & Markdown vault watcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropFolderConfig {
    pub source: IngestSourceConfig,
    pub root: PathBuf,
    #[serde(default)]
    pub subfolder_rules: Vec<SubfolderRule>,
    /// Optional stable account name for bank CSVs that omit an `account` column.
    /// Defaults to `source.slug` when `None`.
    #[serde(default)]
    pub default_account: Option<String>,
    /// Hard per-file size cap in bytes (default: 8 MiB).
    pub max_file_bytes: u64,
    /// Maximum directory recursion depth (default: 32).
    pub max_walk_depth: usize,
    /// Maximum number of files visited in a single scan (default: 10,000).
    pub max_files_per_scan: usize,
    /// Debounce window in milliseconds for event-driven notifications.
    pub debounce_ms: u64,
    /// Read-only guarantee (always `true` by default; watcher never mutates user files).
    pub read_only: bool,
    /// Issue #76: the unit of a MyFitnessPal `Measurement-Summary` weight column whose header
    /// names none. `None`: such weights are reported as an error, never guessed.
    #[serde(default)]
    pub mfp_weight_unit: Option<WeightUnit>,
}

impl DropFolderConfig {
    pub fn new(
        source: IngestSourceConfig,
        root: impl Into<PathBuf>,
    ) -> Result<Self, ConnectorError> {
        source.validate()?;
        Ok(Self {
            source,
            root: root.into(),
            subfolder_rules: Vec::new(),
            default_account: None,
            max_file_bytes: DEFAULT_MAX_PAYLOAD_BYTES as u64,
            max_walk_depth: DEFAULT_MAX_WALK_DEPTH,
            max_files_per_scan: DEFAULT_MAX_FILES_PER_SCAN,
            debounce_ms: DEFAULT_DEBOUNCE_WINDOW.as_millis() as u64,
            read_only: true,
            mfp_weight_unit: None,
        })
    }

    /// Adds a validated, normalized subfolder-scoped `(DomainTag, TrustTaint)` rule.
    pub fn with_subfolder_rule(
        mut self,
        relative_prefix: impl Into<PathBuf>,
        domain: DomainTag,
        trust: TrustTaint,
    ) -> Result<Self, ConnectorError> {
        let rule = SubfolderRule::new(relative_prefix, domain, trust)?;
        self.subfolder_rules.push(rule);
        Ok(self)
    }

    #[must_use]
    pub fn with_default_account(mut self, account: impl Into<String>) -> Self {
        self.default_account = Some(account.into());
        self
    }

    /// Issue #76: the unit of unitless MyFitnessPal weight columns in this folder.
    #[must_use]
    pub const fn with_mfp_weight_unit(mut self, unit: WeightUnit) -> Self {
        self.mfp_weight_unit = Some(unit);
        self
    }

    #[must_use]
    pub const fn with_max_file_bytes(mut self, max_file_bytes: u64) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    #[must_use]
    pub const fn with_max_walk_depth(mut self, max_walk_depth: usize) -> Self {
        self.max_walk_depth = max_walk_depth;
        self
    }

    #[must_use]
    pub const fn with_max_files_per_scan(mut self, max_files_per_scan: usize) -> Self {
        self.max_files_per_scan = max_files_per_scan;
        self
    }

    #[must_use]
    pub const fn with_debounce_window(mut self, window: Duration) -> Self {
        self.debounce_ms = window.as_millis() as u64;
        self
    }

    /// Validates the full configuration including all subfolder rules.
    pub fn validate(&self) -> Result<(), ConnectorError> {
        self.source.validate()?;
        if self.max_file_bytes == 0 {
            return Err(ConnectorError::InvalidConfig(
                "max_file_bytes must be > 0".to_owned(),
            ));
        }
        if self.max_files_per_scan == 0 {
            return Err(ConnectorError::InvalidConfig(
                "max_files_per_scan must be > 0".to_owned(),
            ));
        }
        for rule in &self.subfolder_rules {
            let _ = rule.normalized_components()?;
        }
        Ok(())
    }

    /// Resolves `(DomainTag, TrustTaint)` for a file's path relative to `root`, using
    /// case-insensitive longest-prefix matching across normalized `subfolder_rules`
    /// and falling back to `source`.
    #[must_use]
    pub fn resolve_scope(&self, rel_path: &Path) -> (DomainTag, TrustTaint) {
        let rel_components: Vec<String> = rel_path
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => s.to_str().map(str::to_lowercase),
                _ => None,
            })
            .collect();

        let mut best_match: Option<(usize, DomainTag, TrustTaint)> = None;
        for rule in &self.subfolder_rules {
            let Ok(rule_parts) = rule.normalized_components() else {
                continue;
            };
            if rel_components.len() >= rule_parts.len()
                && rel_components[..rule_parts.len()] == rule_parts[..]
            {
                let depth = rule_parts.len();
                if best_match.is_none_or(|(best_depth, _, _)| depth > best_depth) {
                    best_match = Some((depth, rule.domain, rule.trust));
                }
            }
        }
        match best_match {
            Some((_, domain, trust)) => (domain, trust),
            None => (self.source.domain, self.source.trust),
        }
    }

    #[must_use]
    fn effective_default_account(&self) -> &str {
        self.default_account
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.source.slug)
    }
}

/// Returns `true` if `path` is a temporary, sync-conflict, VCS, or OS/editor noise file
/// or resides inside an ignored directory (`.git/`, `.obsidian/`, `.trash/`, `.stfolder/`).
#[must_use]
pub fn is_ignored_path(path: &Path) -> bool {
    for component in path.components() {
        if let Component::Normal(os_name) = component {
            let Some(name) = os_name.to_str() else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                ".git" | ".obsidian" | ".trash" | ".stfolder" | ".dropbox.cache"
            ) {
                return true;
            }
        }
    }

    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = file_name.to_ascii_lowercase();

    // Exact OS / cloud sync noise files
    if matches!(
        lower.as_str(),
        ".ds_store" | "thumbs.db" | "desktop.ini" | ".localized" | "icon\r"
    ) {
        return true;
    }

    // Temp / lock / cloud-sync prefixes
    if lower.starts_with("~$")
        || lower.starts_with(".dropbox")
        || lower.starts_with(".syncthing.")
        || lower.starts_with(".~")
    {
        return true;
    }

    // Temp / partial download / editor swap suffixes
    if lower.ends_with(".tmp")
        || lower.ends_with(".part")
        || lower.ends_with(".crdownload")
        || lower.ends_with(".swp")
        || lower.ends_with(".swo")
        || lower.ends_with('~')
    {
        return true;
    }

    false
}

/// Issue #77 review SF-2: PDFs whose size and modification time are unchanged since they were
/// last read are not parsed again. Without this, every scan of a folder of PDFs would re-read
/// each one through the extractor's process-wide slots, which a chat attachment then has to wait
/// for. Kept in memory only: a restart reads every PDF once more (and stores nothing new).
pub const MAX_PDF_SCAN_CACHE_ENTRIES: usize = 4_096;

/// What a PDF looked like when it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PdfFingerprint {
    len: u64,
    modified: SystemTime,
}

impl PdfFingerprint {
    /// `None` where the filesystem has no modification time: such a PDF is always read.
    fn of(meta: &fs::Metadata) -> Option<Self> {
        Some(Self {
            len: meta.len(),
            modified: meta.modified().ok()?,
        })
    }
}

/// Each PDF read, by canonical path: its fingerprint then and why it was refused, if it was.
#[derive(Default)]
struct PdfScanCache {
    seen: Mutex<HashMap<PathBuf, (PdfFingerprint, Option<PdfRejection>)>>,
}

impl PdfScanCache {
    /// The outcome of the last read of `path`, if the file has not changed since.
    fn unchanged(&self, path: &Path, now: PdfFingerprint) -> Option<Option<PdfRejection>> {
        let seen = self.seen.lock().ok()?;
        seen.get(path)
            .filter(|(then, _)| *then == now)
            .map(|&(_, outcome)| outcome)
    }

    /// Records a read. A PDF refused only for lack of a slot, of time or of a worker process is
    /// read again next scan. One that ran its worker out of memory (Issue #77b) is not: it would
    /// do so again.
    fn record(&self, path: &Path, fingerprint: PdfFingerprint, outcome: Option<PdfRejection>) {
        if matches!(
            outcome,
            Some(PdfRejection::Busy | PdfRejection::Timeout | PdfRejection::Unavailable)
        ) {
            self.forget(path);
            return;
        }
        let Ok(mut seen) = self.seen.lock() else {
            return;
        };
        if seen.len() >= MAX_PDF_SCAN_CACHE_ENTRIES && !seen.contains_key(path) {
            seen.clear();
        }
        seen.insert(path.to_path_buf(), (fingerprint, outcome));
    }

    fn forget(&self, path: &Path) {
        if let Ok(mut seen) = self.seen.lock() {
            seen.remove(path);
        }
    }
}

/// What the walker on its blocking thread sends to the task that stores items, in order.
enum ScanMessage {
    /// Items to store.
    Items(Vec<IngestItem>),
    /// Every item of this PDF has been sent (#77 re-check S-1): it is recorded as read only if
    /// they were all stored without error, so a store error never makes a rescan skip it.
    PdfRead {
        path: PathBuf,
        fingerprint: PdfFingerprint,
    },
}

impl From<Vec<IngestItem>> for ScanMessage {
    fn from(items: Vec<IngestItem>) -> Self {
        Self::Items(items)
    }
}

/// Stores what the walker sends with `persist`, and records each PDF read once all its items
/// are stored. A PDF's items are all sent after the message before them, the previous PDF's
/// [`ScanMessage::PdfRead`] (or the start of the scan), so a store error in any batch since then
/// keeps the PDF unrecorded. A walker whose messages are not all received (the scan was dropped)
/// records nothing for the PDFs whose messages were lost.
async fn persist_scan<F, Fut>(
    rx: &mut mpsc::Receiver<ScanMessage>,
    pdf_cache: &PdfScanCache,
    mut persist: F,
) -> IngestStats
where
    F: FnMut(Vec<IngestItem>) -> Fut,
    Fut: std::future::Future<Output = IngestStats>,
{
    let mut aggregate = IngestStats::default();
    let mut stored_since_last_pdf = true;
    while let Some(message) = rx.recv().await {
        match message {
            ScanMessage::Items(items) => {
                let stats = persist(items).await;
                stored_since_last_pdf &= stats.errors.is_empty();
                aggregate.merge(stats);
            }
            ScanMessage::PdfRead { path, fingerprint } => {
                if stored_since_last_pdf {
                    pdf_cache.record(&path, fingerprint, None);
                } else {
                    pdf_cache.forget(&path);
                }
                stored_since_last_pdf = true;
            }
        }
    }
    aggregate
}

#[derive(Default)]
struct DebounceState {
    last_processed: HashMap<PathBuf, Instant>,
    /// Paths whose write arrived inside an active debounce window and must be
    /// processed on the trailing edge so the final write is never silently lost.
    pending_dirty: BTreeSet<PathBuf>,
}

/// Read-only local drop-folder and Markdown vault watcher.
pub struct DropFolderWatcher<S: IngestStore> {
    config: Arc<DropFolderConfig>,
    sink: Arc<IngestSink<S>>,
    placeholder_detector: Arc<dyn PlaceholderDetector>,
    debounce_state: Mutex<DebounceState>,
    pdf_cache: Arc<PdfScanCache>,
}

impl<S: IngestStore> DropFolderWatcher<S> {
    pub fn new(config: DropFolderConfig, sink: Arc<IngestSink<S>>) -> Result<Self, ConnectorError> {
        config.validate()?;
        Ok(Self {
            config: Arc::new(config),
            sink,
            placeholder_detector: Arc::new(OsPlaceholderDetector),
            debounce_state: Mutex::new(DebounceState::default()),
            pdf_cache: Arc::new(PdfScanCache::default()),
        })
    }

    /// Replaces the OS placeholder detector with a custom implementation (e.g. for
    /// deterministic cross-platform tests).
    #[must_use]
    pub fn with_placeholder_detector(mut self, detector: Arc<dyn PlaceholderDetector>) -> Self {
        self.placeholder_detector = detector;
        self
    }

    #[must_use]
    pub fn config(&self) -> &DropFolderConfig {
        &self.config
    }

    /// Performs a full read-only iterative scan of `config.root` on a blocking worker
    /// thread and persists discovered items in bounded chunks.
    pub async fn scan_once(&self) -> Result<IngestStats, ConnectorError> {
        self.scan_once_at(Utc::now()).await
    }

    /// Deterministic variant of `scan_once` using an explicit wall-clock `now`.
    pub async fn scan_once_at(&self, now: DateTime<Utc>) -> Result<IngestStats, ConnectorError> {
        if !self.config.source.enabled {
            return Err(ConnectorError::SourceDisabled(
                self.config.source.slug.clone(),
            ));
        }

        let config = Arc::clone(&self.config);
        let detector = Arc::clone(&self.placeholder_detector);
        let pdf_cache = Arc::clone(&self.pdf_cache);
        let (tx, mut rx) = mpsc::channel::<ScanMessage>(4);

        let walk_handle = tokio::task::spawn_blocking(move || -> Result<IngestStats, ConnectorError> {
            let canonical_root = fs::canonicalize(&config.root)?;
            let mut stats = IngestStats::default();
            let mut chunk = Vec::with_capacity(PERSIST_CHUNK_SIZE);
            walk_iterative(
                &config,
                detector.as_ref(),
                &pdf_cache,
                &canonical_root,
                now,
                &mut chunk,
                &tx,
                &mut stats,
            );
            if !chunk.is_empty() {
                let _ = tx.blocking_send(ScanMessage::Items(chunk));
            }
            Ok(stats)
        });

        let mut aggregate = persist_scan(&mut rx, &self.pdf_cache, |chunk| {
            self.sink
                .persist_batch(IngestBatch::new(self.config.source.slug.clone(), chunk))
        })
        .await;

        let walk_stats = walk_handle
            .await
            .map_err(|e| ConnectorError::Io(std::io::Error::other(e.to_string())))??;
        aggregate.merge(walk_stats);
        Ok(aggregate)
    }

    /// Processes a batch of changed file paths with trailing-edge debounce.
    ///
    /// Paths arriving within `config.debounce_ms` of their previous processing are
    /// recorded in `pending_dirty` (never silently dropped) and automatically flushed
    /// once the debounce window elapses (or via `flush_pending`).
    pub async fn scan_changed_paths(
        &self,
        paths: &[PathBuf],
        now_instant: Instant,
        now_utc: DateTime<Utc>,
    ) -> Result<IngestStats, ConnectorError> {
        if !self.config.source.enabled {
            return Err(ConnectorError::SourceDisabled(
                self.config.source.slug.clone(),
            ));
        }

        let window = Duration::from_millis(self.config.debounce_ms);
        let to_process = self.collect_ready_paths(paths, now_instant, window, false);
        if to_process.is_empty() {
            return Ok(IngestStats::default());
        }

        self.process_paths_chunked(to_process, now_utc).await
    }

    /// Flushes all pending debounced paths immediately (trailing-edge flush).
    pub async fn flush_pending(
        &self,
        now_instant: Instant,
        now_utc: DateTime<Utc>,
    ) -> Result<IngestStats, ConnectorError> {
        if !self.config.source.enabled {
            return Err(ConnectorError::SourceDisabled(
                self.config.source.slug.clone(),
            ));
        }

        let window = Duration::from_millis(self.config.debounce_ms);
        let to_process = self.collect_ready_paths(&[], now_instant, window, true);
        if to_process.is_empty() {
            return Ok(IngestStats::default());
        }

        self.process_paths_chunked(to_process, now_utc).await
    }

    fn collect_ready_paths(
        &self,
        incoming: &[PathBuf],
        now: Instant,
        window: Duration,
        force_flush: bool,
    ) -> Vec<PathBuf> {
        let Ok(mut state) = self.debounce_state.lock() else {
            return incoming.to_vec();
        };

        let mut ready = BTreeSet::new();

        // 1. Check incoming paths against debounce window.
        for path in incoming {
            let within_window = !window.is_zero()
                && state
                    .last_processed
                    .get(path)
                    .is_some_and(|&last| now.saturating_duration_since(last) < window);

            if within_window && !force_flush {
                // Coalesce now, but record as pending dirty so the final write is never lost.
                state.pending_dirty.insert(path.clone());
            } else {
                state.pending_dirty.remove(path);
                state.last_processed.insert(path.clone(), now);
                ready.insert(path.clone());
            }
        }

        // 2. Drain any previously deferred dirty paths whose debounce window has elapsed
        //    (or all of them when `force_flush` is true).
        let due_pending: Vec<PathBuf> = state
            .pending_dirty
            .iter()
            .filter(|p| {
                force_flush
                    || window.is_zero()
                    || state
                        .last_processed
                        .get(*p)
                        .is_none_or(|&last| now.saturating_duration_since(last) >= window)
            })
            .cloned()
            .collect();

        for path in due_pending {
            state.pending_dirty.remove(&path);
            state.last_processed.insert(path.clone(), now);
            ready.insert(path);
        }

        ready.into_iter().collect()
    }

    async fn process_paths_chunked(
        &self,
        paths: Vec<PathBuf>,
        now_utc: DateTime<Utc>,
    ) -> Result<IngestStats, ConnectorError> {
        let config = Arc::clone(&self.config);
        let detector = Arc::clone(&self.placeholder_detector);
        let pdf_cache = Arc::clone(&self.pdf_cache);
        let (tx, mut rx) = mpsc::channel::<ScanMessage>(4);

        let handle = tokio::task::spawn_blocking(move || -> Result<IngestStats, ConnectorError> {
            let canonical_root = fs::canonicalize(&config.root)?;
            let mut stats = IngestStats::default();
            let mut chunk = Vec::with_capacity(PERSIST_CHUNK_SIZE);
            for path in &paths {
                process_file_entry(
                    &config,
                    detector.as_ref(),
                    &pdf_cache,
                    path,
                    &canonical_root,
                    now_utc,
                    &mut chunk,
                    &tx,
                    &mut stats,
                );
            }
            if !chunk.is_empty() {
                let _ = tx.blocking_send(ScanMessage::Items(chunk));
            }
            Ok(stats)
        });

        let mut aggregate = persist_scan(&mut rx, &self.pdf_cache, |chunk| {
            self.sink
                .persist_batch(IngestBatch::new(self.config.source.slug.clone(), chunk))
        })
        .await;

        let work_stats = handle
            .await
            .map_err(|e| ConnectorError::Io(std::io::Error::other(e.to_string())))??;
        aggregate.merge(work_stats);
        Ok(aggregate)
    }
}

pub(crate) fn push_item_chunked<M: From<Vec<IngestItem>>>(
    item: IngestItem,
    chunk: &mut Vec<IngestItem>,
    tx: &mpsc::Sender<M>,
) {
    chunk.push(item);
    if chunk.len() >= PERSIST_CHUNK_SIZE {
        let full = std::mem::replace(chunk, Vec::with_capacity(PERSIST_CHUNK_SIZE));
        let _ = tx.blocking_send(full.into());
    }
}

/// Iterative directory walker enforcing `max_walk_depth`, `max_files_per_scan`,
/// pre-canonicalization placeholder detection (on both files and directories),
/// and symlink-escape protection.
#[allow(clippy::too_many_arguments)]
fn walk_iterative(
    config: &DropFolderConfig,
    detector: &dyn PlaceholderDetector,
    pdf_cache: &PdfScanCache,
    canonical_root: &Path,
    now: DateTime<Utc>,
    chunk: &mut Vec<IngestItem>,
    tx: &mpsc::Sender<ScanMessage>,
    stats: &mut IngestStats,
) {
    let mut stack: Vec<(PathBuf, usize)> = vec![(canonical_root.to_path_buf(), 0)];
    let mut files_visited: usize = 0;

    while let Some((dir, depth)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                stats
                    .errors
                    .push(format!("failed to read dir '{}': {err}", dir.display()));
                continue;
            }
        };

        let mut child_paths: Vec<PathBuf> = Vec::new();
        for entry_res in entries {
            match entry_res {
                Ok(entry) => child_paths.push(entry.path()),
                Err(err) => stats.errors.push(format!("dir entry error: {err}")),
            }
        }
        // Sort for deterministic traversal order across filesystems.
        child_paths.sort();

        let mut subdirs_to_visit: Vec<PathBuf> = Vec::new();

        for path in child_paths {
            let rel = path.strip_prefix(canonical_root).unwrap_or(&path);
            if is_ignored_path(rel) {
                continue;
            }

            // 1. Inspect `symlink_metadata` FIRST (never follows symlinks or opens files).
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) => {
                    stats
                        .errors
                        .push(format!("metadata error for '{}': {err}", path.display()));
                    continue;
                }
            };

            // 2. Placeholder check BEFORE `fs::canonicalize`, `read_dir`, or `File::open`
            //    on BOTH directories and files so offline cloud stubs never hydrate.
            if detector.is_placeholder(&path, &meta) {
                stats.items_skipped_placeholder += 1;
                continue;
            }

            if meta.file_type().is_symlink() {
                match fs::canonicalize(&path) {
                    Ok(target) if target.starts_with(canonical_root) => {
                        // Never recurse into symlinked directories to prevent cycles.
                        if target.is_dir() {
                            continue;
                        }
                        if files_visited >= config.max_files_per_scan {
                            stats.errors.push(format!(
                                "scan file limit ({}) reached; remaining files skipped",
                                config.max_files_per_scan
                            ));
                            return;
                        }
                        files_visited += 1;
                        process_file_entry(
                            config,
                            detector,
                            pdf_cache,
                            &path,
                            canonical_root,
                            now,
                            chunk,
                            tx,
                            stats,
                        );
                    }
                    _ => {
                        stats
                            .errors
                            .push(ConnectorError::SymlinkEscape(path.clone()).to_string());
                    }
                }
                continue;
            }

            if meta.is_dir() {
                if depth >= config.max_walk_depth {
                    stats.errors.push(format!(
                        "max directory depth ({}) exceeded at '{}'",
                        config.max_walk_depth,
                        rel.display()
                    ));
                    continue;
                }
                subdirs_to_visit.push(path);
            } else if meta.is_file() {
                if files_visited >= config.max_files_per_scan {
                    stats.errors.push(format!(
                        "scan file limit ({}) reached; remaining files skipped",
                        config.max_files_per_scan
                    ));
                    return;
                }
                files_visited += 1;
                process_file_entry(
                    config,
                    detector,
                    pdf_cache,
                    &path,
                    canonical_root,
                    now,
                    chunk,
                    tx,
                    stats,
                );
            }
        }

        // Push subdirectories in reverse sorted order so stack pop visits them in sorted order.
        for subdir in subdirs_to_visit.into_iter().rev() {
            stack.push((subdir, depth + 1));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn process_file_entry(
    config: &DropFolderConfig,
    detector: &dyn PlaceholderDetector,
    pdf_cache: &PdfScanCache,
    path: &Path,
    canonical_root: &Path,
    now: DateTime<Utc>,
    chunk: &mut Vec<IngestItem>,
    tx: &mpsc::Sender<ScanMessage>,
    stats: &mut IngestStats,
) {
    // 1. Check `symlink_metadata` and placeholder BEFORE calling `fs::canonicalize` or opening.
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) => {
            stats
                .errors
                .push(format!("metadata error for '{}': {err}", path.display()));
            return;
        }
    };

    if detector.is_placeholder(path, &meta) {
        stats.items_skipped_placeholder += 1;
        return;
    }

    // 2. Symlink-escape check BEFORE opening or reading any bytes.
    let canonical_path = match fs::canonicalize(path) {
        Ok(p) if p.starts_with(canonical_root) => p,
        _ => {
            stats
                .errors
                .push(ConnectorError::SymlinkEscape(path.to_path_buf()).to_string());
            return;
        }
    };

    let rel_path = canonical_path
        .strip_prefix(canonical_root)
        .unwrap_or(&canonical_path);

    if is_ignored_path(rel_path) {
        return;
    }

    let target_meta = if meta.file_type().is_symlink() {
        match fs::metadata(&canonical_path) {
            Ok(m) => {
                if detector.is_placeholder(&canonical_path, &m) {
                    stats.items_skipped_placeholder += 1;
                    return;
                }
                m
            }
            Err(err) => {
                stats
                    .errors
                    .push(format!("metadata error for '{}': {err}", path.display()));
                return;
            }
        }
    } else {
        meta
    };

    if !target_meta.is_file() {
        return;
    }

    // 3. Only parse supported extensions (.md, .txt, .csv, Google Takeout .json, the OFX bank
    //    statements .ofx / .qfx of Issue #76, and the PDFs of Issue #77).
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let Some(ext) = ext else {
        return;
    };
    if !matches!(ext.as_str(), "md" | "txt" | "csv" | "json" | "ofx" | "qfx" | "pdf") {
        return;
    }
    // Any `.json` may sit in a folder (settings, exports): one too large to be a Takeout sidecar
    // or Keep note is skipped quietly, never read and never an error.
    let max_bytes = if ext == "json" {
        if target_meta.len() > MAX_TAKEOUT_JSON_BYTES {
            return;
        }
        config.max_file_bytes.min(MAX_TAKEOUT_JSON_BYTES)
    } else if ext == "pdf" {
        config.max_file_bytes.min(MAX_PDF_FILE_BYTES as u64)
    } else {
        config.max_file_bytes
    };

    // 4. Hard per-file size cap checked on metadata AND enforced via `File::take(max + 1)`.
    if target_meta.len() > max_bytes {
        stats.errors.push(
            ConnectorError::FileTooLarge {
                path: path.to_path_buf(),
                size: target_meta.len(),
                max_bytes,
            }
            .to_string(),
        );
        return;
    }

    // Issue #77 review SF-2: a PDF unchanged since it was last read is neither read nor parsed
    // again; its chunks are stored already, and a refusal is reported again as it was.
    let pdf_fingerprint = if ext == "pdf" {
        PdfFingerprint::of(&target_meta)
    } else {
        None
    };
    if let Some(fingerprint) = pdf_fingerprint {
        if let Some(outcome) = pdf_cache.unchanged(&canonical_path, fingerprint) {
            stats.pdfs_unchanged += 1;
            if let Some(rejection) = outcome {
                let rel_str = normalize_rel_path(rel_path);
                stats.errors.push(format!("PDF '{rel_str}': {rejection}"));
            }
            return;
        }
    }

    let bytes = match read_file_bounded(&canonical_path, max_bytes) {
        Ok(b) => b,
        // A `.json` that grew past the cap while being read is skipped like an oversized one.
        Err(ConnectorError::FileTooLarge { .. }) if ext == "json" => return,
        Err(err) => {
            stats.errors.push(err.to_string());
            return;
        }
    };

    let rel_str = normalize_rel_path(rel_path);
    let (domain, trust) = config.resolve_scope(rel_path);

    match ext.as_str() {
        "md" | "txt" => match String::from_utf8(bytes) {
            Ok(text) => {
                let parsed = parse_markdown_note(&text, path);
                // Fail-closed: any external URL anywhere in frontmatter OR malformed/unclosed
                // frontmatter monotonically taints the note `UntrustedExternal`.
                let effective_trust = if parsed.has_external_source() {
                    trust.combine(TrustTaint::UntrustedExternal)
                } else {
                    trust
                };

                let canonical_content = format!("{rel_str}\0{text}");
                let dedup_key = compute_dedup_key(
                    &config.source.slug,
                    "drop_folder:memory",
                    canonical_content.as_bytes(),
                );
                let entry = MemoryEntry {
                    id: deterministic_uuid(&dedup_key),
                    title: parsed.title,
                    content: parsed.body,
                    domain,
                    trust: effective_trust,
                    source_refs: vec![format!("drop_folder:{}:{}", config.source.slug, rel_str)],
                    embedding: None,
                    created_at: now,
                    updated_at: now,
                };
                push_item_chunked(
                    IngestItem::new(dedup_key, IngestRecord::Memory(entry)),
                    chunk,
                    tx,
                );
            }
            Err(err) => {
                stats
                    .errors
                    .push(format!("non-UTF-8 text file '{rel_str}': {err}"));
            }
        },
        "csv" => match String::from_utf8(bytes) {
            Ok(text) => match parse_drop_csv(config, &text) {
                Ok(parsed) => {
                    stats.errors.extend(parsed.errors);
                    for item in parsed.items {
                        push_item_chunked(item, chunk, tx);
                    }
                }
                Err(err) => stats
                    .errors
                    .push(format!("CSV parse error in '{rel_str}': {err}")),
            },
            Err(err) => {
                stats
                    .errors
                    .push(format!("non-UTF-8 CSV file '{rel_str}': {err}"));
            }
        },
        // Issue #76: OFX 1.x SGML / 2.x XML and Quicken QFX statements, always Finance + untrusted.
        "ofx" | "qfx" => match parse_ofx(&bytes, now) {
            Ok(parsed) => {
                stats.errors.extend(
                    parsed.errors.into_iter().map(|e| format!("in '{rel_str}': {e}")),
                );
                for item in parsed.items {
                    push_item_chunked(item, chunk, tx);
                }
            }
            Err(err) => stats
                .errors
                .push(format!("OFX parse error in '{rel_str}': {err}")),
        },
        // Issue #77: the text of a PDF, read by the sandboxed extractor and chunked into memories
        // for semantic recall. A PDF is never the user's own words: always untrusted, whatever
        // the folder's rule says. Issue #77b: in the daemon, the extractor runs in a disposable,
        // memory-limited worker process (`pdf_sandbox`).
        "pdf" => match extract_pdf_blocking(&bytes, &PdfLimits::DROP_FOLDER) {
            Ok(text) => {
                if text.truncated {
                    stats.errors.push(format!(
                        "PDF '{rel_str}': only its first {} KiB of text was kept",
                        PdfLimits::DROP_FOLDER.max_text_bytes / 1024
                    ));
                }
                for item in pdf_memory_items(config, &rel_str, path, domain, &text, now) {
                    push_item_chunked(item, chunk, tx);
                }
                // #77 re-check S-1: recorded as read only once its items are stored
                // ([`persist_scan`]), so the last of them go out first.
                if let Some(fingerprint) = pdf_fingerprint {
                    if !chunk.is_empty() {
                        let items =
                            std::mem::replace(chunk, Vec::with_capacity(PERSIST_CHUNK_SIZE));
                        let _ = tx.blocking_send(ScanMessage::Items(items));
                    }
                    let _ = tx.blocking_send(ScanMessage::PdfRead {
                        path: canonical_path.clone(),
                        fingerprint,
                    });
                }
            }
            Err(rejection) => {
                if let Some(fingerprint) = pdf_fingerprint {
                    pdf_cache.record(&canonical_path, fingerprint, Some(rejection));
                }
                stats.errors.push(format!("PDF '{rel_str}': {rejection}"));
            }
        },
        // Takeout sidecars and Keep notes; any other JSON is ignored without an error.
        "json" => {
            if let Some(item) =
                parse_takeout_json(&config.source.slug, &rel_str, &bytes, domain, trust, now)
            {
                push_item_chunked(item, chunk, tx);
            }
        }
        _ => {}
    }
}

/// Issue #77: one memory per chunk of a PDF's text ([`chunk_pdf_pages`]: page/paragraph-aware,
/// 1,200 characters, 150 overlapping), `TrustTaint::UntrustedExternal` and without an embedding,
/// so the local embedding backfill seals one for each like for any other memory. Keys are the
/// file's path, the chunk's position and its text: a rescan stores nothing new; an edited PDF
/// adds the chunks whose text changed (as an edited note does).
fn pdf_memory_items(
    config: &DropFolderConfig,
    rel_str: &str,
    path: &Path,
    domain: DomainTag,
    text: &PdfText,
    now: DateTime<Utc>,
) -> Vec<IngestItem> {
    let stem = sanitize_attachment_name(
        path.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default(),
    );
    let chunks = chunk_pdf_pages(&text.pages);
    let total = chunks.len();
    chunks
        .into_iter()
        .enumerate()
        .map(|(n, chunk)| {
            let pages = if chunk.first_page == chunk.last_page {
                format!("p. {}", chunk.first_page)
            } else {
                format!("pp. {}-{}", chunk.first_page, chunk.last_page)
            };
            let title = if total == 1 {
                format!("{stem} ({pages})")
            } else {
                format!("{stem} ({pages}, part {} of {total})", n + 1)
            };
            let canonical = format!("{rel_str}\0{n}\0{}", chunk.text);
            let dedup_key = compute_dedup_key(
                &config.source.slug,
                "drop_folder:pdf_chunk",
                canonical.as_bytes(),
            );
            let entry = MemoryEntry {
                id: deterministic_uuid(&dedup_key),
                title,
                content: chunk.text,
                domain,
                trust: TrustTaint::UntrustedExternal,
                source_refs: vec![format!(
                    "drop_folder:{}:{rel_str}#page={}",
                    config.source.slug, chunk.first_page
                )],
                embedding: None,
                created_at: now,
                updated_at: now,
            };
            IngestItem::new(dedup_key, IngestRecord::Memory(entry))
        })
        .collect()
}

/// Reads at most `max_bytes + 1` bytes from `path` using `File::take`, preventing
/// unbounded memory allocation if a file grows concurrently after `metadata()`.
pub(crate) fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ConnectorError> {
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(ConnectorError::FileTooLarge {
            path: path.to_path_buf(),
            size: buf.len() as u64,
            max_bytes,
        });
    }
    Ok(buf)
}

fn normalize_rel_path(rel_path: &Path) -> String {
    rel_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

// ---------------------------------------------------------------------------
// Deterministic Markdown / Frontmatter Parser (Fail-Closed External Taint)
// ---------------------------------------------------------------------------

/// Parsed Markdown or plain-text note with optional YAML frontmatter metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMarkdownNote {
    pub title: String,
    pub body: String,
    pub frontmatter: BTreeMap<String, String>,
    pub tags: Vec<String>,
    /// True if `http://` or `https://` appeared anywhere in the raw YAML frontmatter block.
    pub frontmatter_has_url: bool,
    /// True if an opening `---` frontmatter fence was present without a closing fence.
    pub frontmatter_malformed: bool,
}

impl ParsedMarkdownNote {
    /// Fail-closed check: returns `true` if `http://` or `https://` appears anywhere
    /// in the frontmatter block (case-insensitive) OR if frontmatter is malformed/unclosed.
    #[must_use]
    pub const fn has_external_source(&self) -> bool {
        self.frontmatter_has_url || self.frontmatter_malformed
    }
}

/// Parses a Markdown/text document, extracting optional YAML frontmatter (`--- ... ---`),
/// tags, and a deterministic title (frontmatter `title` -> first `# Heading` -> file stem).
#[must_use]
pub fn parse_markdown_note(raw: &str, path: &Path) -> ParsedMarkdownNote {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let (frontmatter, tags, body, frontmatter_has_url, frontmatter_malformed) =
        extract_yaml_frontmatter(text);

    let title = frontmatter
        .get("title")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| extract_first_heading(body))
        .or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "Untitled".to_owned());

    ParsedMarkdownNote {
        title,
        body: body.trim().to_owned(),
        frontmatter,
        tags,
        frontmatter_has_url,
        frontmatter_malformed,
    }
}

fn extract_yaml_frontmatter(
    text: &str,
) -> (BTreeMap<String, String>, Vec<String>, &str, bool, bool) {
    let mut frontmatter = BTreeMap::new();
    let mut tags = Vec::new();

    // Skip leading blank lines before checking for an unindented opening `---` fence.
    let mut scan_offset = 0usize;
    let mut after_open_fence: Option<usize> = None;
    for line in text.split_inclusive('\n') {
        let line_no_eol = line.trim_end_matches(['\r', '\n']);
        if line_no_eol.trim().is_empty() {
            scan_offset += line.len();
            continue;
        }
        if line_no_eol.trim_end() == "---" {
            after_open_fence = Some(scan_offset + line.len());
        }
        break;
    }

    let Some(yaml_start) = after_open_fence else {
        return (frontmatter, tags, text, false, false);
    };

    let rest = &text[yaml_start..];
    let mut offset = 0usize;
    let mut closing_end: Option<(usize, usize)> = None;
    for line in rest.split_inclusive('\n') {
        // Only an unindented closing `---` fence (with optional trailing whitespace)
        // terminates YAML frontmatter; indented fences or `...` inside block scalars must not end it early.
        let trimmed_end = line.trim_end_matches(['\r', '\n']).trim_end();
        if trimmed_end == "---" {
            closing_end = Some((offset, offset + line.len()));
            break;
        }
        offset += line.len();
    }

    let Some((yaml_end, body_start)) = closing_end else {
        // Opening `---` without a closing fence: fail closed as malformed frontmatter!
        let has_url = contains_http_scheme_case_insensitive(rest);
        return (frontmatter, tags, text, has_url, true);
    };

    let yaml_block = &rest[..yaml_end];
    let body = &rest[body_start..];
    // Fail-closed URL check: any `http://` or `https://` anywhere in the raw YAML block
    // (lists, folded scalars, quoted keys, arbitrary key names, etc.) taints the note.
    let has_url = contains_http_scheme_case_insensitive(yaml_block);

    let mut in_tags_list = false;
    for raw_line in yaml_block.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if in_tags_list {
            if let Some(item) = trimmed.strip_prefix("- ") {
                let tag = unquote_yaml(item);
                if !tag.is_empty() {
                    tags.push(tag);
                }
                continue;
            }
            in_tags_list = false;
        }

        if let Some((key, val)) = trimmed.split_once(':') {
            let key_clean = unquote_yaml(key).to_ascii_lowercase();
            let val_clean = val.trim();
            if key_clean == "tags" {
                if val_clean.is_empty() {
                    in_tags_list = true;
                } else if val_clean.starts_with('[') && val_clean.ends_with(']') {
                    for part in val_clean[1..val_clean.len() - 1].split(',') {
                        let tag = unquote_yaml(part);
                        if !tag.is_empty() {
                            tags.push(tag);
                        }
                    }
                } else {
                    for part in val_clean.split(',') {
                        let tag = unquote_yaml(part);
                        if !tag.is_empty() {
                            tags.push(tag);
                        }
                    }
                }
            } else if !key_clean.is_empty() {
                frontmatter.insert(key_clean, unquote_yaml(val_clean));
            }
        }
    }

    (frontmatter, tags, body, has_url, false)
}

fn contains_http_scheme_case_insensitive(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("http://") || lower.contains("https://")
}

fn unquote_yaml(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn extract_first_heading(body: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("# ") {
            let title = rest.trim();
            if !title.is_empty() {
                return Some(title.to_owned());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Deterministic RFC 4180 Bank CSV Parser (`date,description,amount`)
// ---------------------------------------------------------------------------

/// Parses a drop-folder CSV by its dialect (Issue #76): MyFitnessPal `Nutrition-Summary` and
/// `Measurement-Summary` exports become `DomainTag::Health` metrics, anything else is read as a
/// bank statement (`DomainTag::Finance`). Every record is `TrustTaint::UntrustedExternal`, whatever
/// the folder's own scope: a file's content decides its domain, never its location.
fn parse_drop_csv(config: &DropFolderConfig, text: &str) -> Result<CsvParseOutput, ConnectorError> {
    let slug = &config.source.slug;
    match detect_csv_dialect(text) {
        CsvDialect::MfpNutrition => parse_mfp_nutrition_csv(slug, text),
        CsvDialect::MfpMeasurement => parse_mfp_measurement_csv(slug, text, config.mfp_weight_unit),
        CsvDialect::Bank | CsvDialect::Unknown => {
            parse_bank_csv(slug, config.effective_default_account(), text)
        }
    }
}

/// Output of `parse_bank_csv`, separating valid parsed items from per-row errors.
#[derive(Debug, Default)]
pub struct CsvParseOutput {
    pub items: Vec<IngestItem>,
    pub errors: Vec<String>,
}

/// Parses a bank CSV statement (`date,description,amount`, plus optional
/// `account`, `currency`, `category`, `memo` columns) using a full-document RFC 4180
/// tokenizer (preserving newlines inside quoted fields and rejecting unterminated quotes).
///
/// Each `LedgerTransaction` is pinned to `DomainTag::Finance` + `TrustTaint::UntrustedExternal`
/// and keyed deterministically on `(source_slug, date, normalized_description, amount_cents,
/// currency, occurrence_index)` so prepending new rows to a newest-first bank export never
/// duplicates previously ingested transactions.
pub fn parse_bank_csv(
    source_slug: &str,
    default_account: &str,
    csv_text: &str,
) -> Result<CsvParseOutput, ConnectorError> {
    let text = csv_text.strip_prefix('\u{feff}').unwrap_or(csv_text);
    let records = parse_csv_records(text)?;
    let mut iter = records.into_iter();

    let Some(header_row) = iter.next() else {
        return Ok(CsvParseOutput::default());
    };
    let headers: Vec<String> = header_row
        .iter()
        .map(|h| normalize_csv_header(h))
        .collect();

    let date_idx = headers
        .iter()
        .position(|h| BANK_DATE_HEADERS.contains(&h.as_str()))
        .ok_or_else(|| {
            ConnectorError::ParseError("CSV missing required 'date' column".to_owned())
        })?;
    let desc_idx = headers
        .iter()
        .position(|h| BANK_DESCRIPTION_HEADERS.contains(&h.as_str()))
        .ok_or_else(|| {
            ConnectorError::ParseError("CSV missing required 'description' column".to_owned())
        })?;
    // Issue #76: one signed `amount` column, or the split dialect of many banks and card issuers
    // (`Debit`/`Credit`, `Withdrawals`/`Deposits`, `Money Out`/`Money In`).
    let amount_columns = match headers.iter().position(|h| BANK_AMOUNT_HEADERS.contains(&h.as_str())) {
        Some(idx) => AmountColumns::Signed(idx),
        None => {
            let debit = headers.iter().position(|h| BANK_DEBIT_HEADERS.contains(&h.as_str()));
            let credit = headers.iter().position(|h| BANK_CREDIT_HEADERS.contains(&h.as_str()));
            match (debit, credit) {
                (Some(debit), Some(credit)) => AmountColumns::Split { debit, credit },
                _ => {
                    return Err(ConnectorError::ParseError(
                        "CSV missing required 'amount' column (or 'debit' and 'credit' columns)"
                            .to_owned(),
                    ))
                }
            }
        }
    };

    let account_idx = headers.iter().position(|h| h == "account");
    let currency_idx = headers.iter().position(|h| h == "currency");
    let category_idx = headers.iter().position(|h| h == "category");
    let memo_idx = headers.iter().position(|h| h == "memo" || h == "notes");

    let mut output = CsvParseOutput::default();
    let mut suppressed_errors = 0usize;
    let mut occurrence_counts: HashMap<(String, String, String, i64, String), usize> =
        HashMap::new();

    for (row_num, cols) in iter.enumerate() {
        let line_no = row_num + 2;

        // SF-C: Reject rows with extra non-empty columns (e.g. unquoted commas shifting fields).
        if cols.len() > headers.len()
            && cols[headers.len()..].iter().any(|c| !c.trim().is_empty())
        {
            push_csv_row_error(
                &mut output.errors,
                &mut suppressed_errors,
                format!(
                    "CSV row {line_no}: unexpected extra column(s) (expected {}, got {})",
                    headers.len(),
                    cols.len()
                ),
            );
            continue;
        }

        let col = |idx: usize| cols.get(idx).map(String::as_str).unwrap_or("").trim();
        let date_raw = col(date_idx);
        let desc_raw = col(desc_idx);
        let amount_blank = match amount_columns {
            AmountColumns::Signed(idx) => col(idx).is_empty(),
            AmountColumns::Split { debit, credit } => col(debit).is_empty() && col(credit).is_empty(),
        };

        if date_raw.is_empty() && desc_raw.is_empty() && amount_blank {
            continue;
        }

        let transacted_at: DateTime<Utc> = match parse_flexible_timestamp(date_raw) {
            Ok(ts) => ts,
            Err(_) => {
                push_csv_row_error(
                    &mut output.errors,
                    &mut suppressed_errors,
                    format!("CSV row {line_no}: invalid date format"),
                );
                continue;
            }
        };
        let amount = match amount_columns {
            AmountColumns::Signed(idx) => parse_amount_cents(col(idx)),
            AmountColumns::Split { debit, credit } => split_amount_cents(col(debit), col(credit)),
        };
        let amount_cents = match amount {
            Ok(cents) => cents,
            Err(_) => {
                push_csv_row_error(
                    &mut output.errors,
                    &mut suppressed_errors,
                    format!("CSV row {line_no}: invalid amount format"),
                );
                continue;
            }
        };

        let account = account_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| default_account.to_owned());
        let account_norm = account.trim().to_ascii_lowercase();
        let currency = currency_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "USD".to_owned());
        let category = category_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let memo = memo_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let normalized_desc: String = desc_raw
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let date_iso = transacted_at.to_rfc3339();
        let occ_key = (
            account_norm.clone(),
            date_iso.clone(),
            normalized_desc.clone(),
            amount_cents,
            currency.clone(),
        );
        let occ = occurrence_counts.entry(occ_key).or_insert(0);
        let occurrence_idx = *occ;
        *occ += 1;

        let canonical = format!(
            "{account_norm}\0{date_iso}\0{normalized_desc}\0{amount_cents}\0{currency}\0{occurrence_idx}"
        );
        let dedup_key = compute_dedup_key(
            source_slug,
            "drop_folder:ledger_csv",
            canonical.as_bytes(),
        );

        let tx = LedgerTransaction {
            id: deterministic_uuid(&dedup_key),
            account,
            merchant: normalized_desc,
            amount_cents,
            currency,
            category,
            memo,
            transacted_at,
            // Bank CSV rows are always DomainTag::Finance + UntrustedExternal.
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
        };
        output.items.push(IngestItem::new(
            dedup_key,
            IngestRecord::LedgerTransaction(tx),
        ));
    }

    if suppressed_errors > 0 {
        output.errors.push(format!(
            "CSV suppressed {suppressed_errors} additional row error(s) after reaching cap of {MAX_ERRORS_PER_FILE}"
        ));
    }

    Ok(output)
}

/// Where a bank CSV keeps its amounts.
#[derive(Clone, Copy)]
enum AmountColumns {
    /// One signed column: negative is money out.
    Signed(usize),
    /// Money out and money in in separate columns, each usually unsigned.
    Split { debit: usize, credit: usize },
}

/// Header names (after [`normalize_csv_header`]) of a bank CSV's columns.
pub(crate) const BANK_DATE_HEADERS: &[&str] = &[
    "date",
    "posted_date",
    "transaction_date",
    "post_date",
    "posting_date",
    "trans_date",
    "booking_date",
];
pub(crate) const BANK_DESCRIPTION_HEADERS: &[&str] = &[
    "description",
    "merchant",
    "payee",
    "name",
    "details",
    "transaction_description",
];
pub(crate) const BANK_AMOUNT_HEADERS: &[&str] = &["amount", "transaction_amount"];
pub(crate) const BANK_DEBIT_HEADERS: &[&str] = &[
    "debit",
    "debits",
    "debit_amount",
    "withdrawal",
    "withdrawals",
    "money_out",
    "paid_out",
];
pub(crate) const BANK_CREDIT_HEADERS: &[&str] = &[
    "credit",
    "credits",
    "credit_amount",
    "deposit",
    "deposits",
    "money_in",
    "paid_in",
];

/// Lowercases a CSV header, drops a parenthesized unit (`Fat (g)` -> `fat`) and punctuation, and
/// joins words with `_` (`Transaction Date` -> `transaction_date`, `Body Fat %` -> `body_fat`).
#[must_use]
pub fn normalize_csv_header(raw: &str) -> String {
    let raw = raw.trim().trim_start_matches('\u{feff}');
    let without_unit = match (raw.find('('), raw.rfind(')')) {
        (Some(open), Some(close)) if open < close => format!("{}{}", &raw[..open], &raw[close + 1..]),
        _ => raw.to_owned(),
    };
    without_unit
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join("_")
}

/// The signed cents of a split-dialect row: money out (`debit`) is negative whatever its sign in
/// the file, money in (`credit`) positive. A row with both is their difference; with neither, an
/// error.
fn split_amount_cents(debit: &str, credit: &str) -> Result<i64, ConnectorError> {
    if debit.is_empty() && credit.is_empty() {
        return Err(ConnectorError::ParseError("empty debit and credit".to_owned()));
    }
    let magnitude = |raw: &str| -> Result<i64, ConnectorError> {
        if raw.is_empty() {
            return Ok(0);
        }
        parse_amount_cents(raw)?
            .checked_abs()
            .ok_or_else(|| ConnectorError::ParseError("amount overflow".to_owned()))
    };
    magnitude(credit)?
        .checked_sub(magnitude(debit)?)
        .ok_or_else(|| ConnectorError::ParseError("amount overflow".to_owned()))
}

pub(crate) fn push_csv_row_error(errors: &mut Vec<String>, suppressed: &mut usize, msg: String) {
    if errors.len() < MAX_ERRORS_PER_FILE {
        errors.push(msg);
    } else {
        *suppressed += 1;
    }
}

/// Full-document RFC 4180 CSV tokenizer.
///
/// Properly handles multi-line quoted fields (never splits on raw newlines before parsing
/// quotes), unescapes `""` inside quoted fields, and rejects unterminated quotes or
/// stray characters after a closing quote.
pub fn parse_csv_records(text: &str) -> Result<Vec<Vec<String>>, ConnectorError> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut field_was_quoted = false;
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                    // After a closing quote, the next character must be `,`, `\r`, `\n`, or EOF.
                    if let Some(&next) = chars.peek() {
                        if !matches!(next, ',' | '\r' | '\n') {
                            return Err(ConnectorError::ParseError(format!(
                                "unexpected character '{next}' after closing CSV quote"
                            )));
                        }
                    }
                }
            } else {
                current_field.push(ch);
            }
        } else {
            match ch {
                ',' => {
                    current_row.push(std::mem::take(&mut current_field));
                    field_was_quoted = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current_row.push(std::mem::take(&mut current_field));
                    if !is_blank_csv_row(&current_row, field_was_quoted) {
                        records.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                    field_was_quoted = false;
                }
                '\n' => {
                    current_row.push(std::mem::take(&mut current_field));
                    if !is_blank_csv_row(&current_row, field_was_quoted) {
                        records.push(std::mem::take(&mut current_row));
                    } else {
                        current_row.clear();
                    }
                    field_was_quoted = false;
                }
                '"' if current_field.is_empty() && !field_was_quoted => {
                    in_quotes = true;
                    field_was_quoted = true;
                }
                '"' => {
                    return Err(ConnectorError::ParseError(
                        "unexpected quote character inside unquoted CSV field".to_owned(),
                    ));
                }
                other => current_field.push(other),
            }
        }
    }

    if in_quotes {
        return Err(ConnectorError::ParseError(
            "unterminated quoted CSV field".to_owned(),
        ));
    }

    if !current_row.is_empty() || !current_field.is_empty() || field_was_quoted {
        current_row.push(current_field);
        if !is_blank_csv_row(&current_row, field_was_quoted) {
            records.push(current_row);
        }
    }

    Ok(records)
}

fn is_blank_csv_row(row: &[String], last_field_quoted: bool) -> bool {
    row.len() == 1 && row[0].trim().is_empty() && !last_field_quoted
}

/// Parses a currency amount string into exact integer cents without floating-point rounding.
///
/// Supports `$1,234.56`, `-84.25`, `$-5.00`, `-$5.00`, `(12.34)`, `(-5.00)`, `($5.00)`,
/// and `+50`. Strictly validates thousands-comma grouping and rejects > 2 decimal digits,
/// European comma decimals (`1.234,56`, `12,34`), or bare `.`.
pub(crate) fn parse_amount_cents(raw: &str) -> Result<i64, ConnectorError> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err(ConnectorError::ParseError("empty amount".to_owned()));
    }

    let mut negative = false;
    if s.starts_with('(') && s.ends_with(')') {
        negative = true;
        s = s[1..s.len() - 1].trim();
    }

    // Allow currency symbol either before or after the sign (e.g. `$-5.00` or `-$5.00`).
    s = strip_leading_currency_symbol(s);
    if let Some(rest) = s.strip_prefix('-') {
        // Accounting parens plus leading `-` (e.g. `(-5.00)`) stays negative, never flips positive.
        negative = true;
        s = rest.trim();
    } else if let Some(rest) = s.strip_prefix('+') {
        if negative {
            return Err(ConnectorError::ParseError(format!(
                "conflicting signs in amount: '{raw}'"
            )));
        }
        s = rest.trim();
    }
    s = strip_leading_currency_symbol(s);

    if s.is_empty() {
        return Err(ConnectorError::ParseError(format!(
            "invalid amount: '{raw}'"
        )));
    }

    // Reject multiple decimal points.
    if s.matches('.').count() > 1 {
        return Err(ConnectorError::ParseError(format!(
            "invalid amount: '{raw}'"
        )));
    }

    let (whole_raw, frac_raw) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };

    if whole_raw.is_empty() && frac_raw.is_empty() {
        return Err(ConnectorError::ParseError(format!(
            "invalid amount: '{raw}'"
        )));
    }

    // Fractional part must be 0..=2 ASCII digits (no commas, no silent truncation of 1.999).
    if frac_raw.len() > 2 || !frac_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConnectorError::ParseError(format!(
            "invalid decimal fraction in amount: '{raw}'"
        )));
    }

    // Validate whole-dollar part and strict thousands-comma grouping if commas are present.
    let whole_digits = if whole_raw.contains(',') {
        let groups: Vec<&str> = whole_raw.split(',').collect();
        if groups.len() < 2
            || groups[0].is_empty()
            || groups[0].len() > 3
            || !groups[0].bytes().all(|b| b.is_ascii_digit())
            || groups[1..]
                .iter()
                .any(|g| g.len() != 3 || !g.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(ConnectorError::ParseError(format!(
                "invalid comma grouping in amount: '{raw}'"
            )));
        }
        groups.concat()
    } else {
        if !whole_raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ConnectorError::ParseError(format!(
                "invalid amount: '{raw}'"
            )));
        }
        whole_raw.to_owned()
    };

    let whole: i64 = if whole_digits.is_empty() {
        0
    } else {
        whole_digits
            .parse::<i64>()
            .map_err(|_| ConnectorError::ParseError(format!("amount overflow: '{raw}'")))?
    };

    let frac_cents: i64 = match frac_raw.len() {
        0 => 0,
        1 => {
            let d = frac_raw.as_bytes()[0] - b'0';
            i64::from(d) * 10
        }
        2 => frac_raw
            .parse::<i64>()
            .map_err(|_| ConnectorError::ParseError(format!("invalid fraction: '{raw}'")))?,
        _ => unreachable!(),
    };

    let total = whole
        .checked_mul(100)
        .and_then(|v| v.checked_add(frac_cents))
        .ok_or_else(|| ConnectorError::ParseError(format!("amount overflow: '{raw}'")))?;

    if negative {
        total
            .checked_neg()
            .ok_or_else(|| ConnectorError::ParseError(format!("amount overflow: '{raw}'")))
    } else {
        Ok(total)
    }
}

fn strip_leading_currency_symbol(s: &str) -> &str {
    let trimmed = s.trim_start();
    trimmed
        .strip_prefix('$')
        .or_else(|| trimmed.strip_prefix('€'))
        .or_else(|| trimmed.strip_prefix('£'))
        .map(str::trim_start)
        .unwrap_or(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_and_macos_placeholder_flag_helpers() {
        assert!(!is_windows_placeholder_attributes(0));
        assert!(is_windows_placeholder_attributes(WIN_FILE_ATTRIBUTE_OFFLINE));
        assert!(is_windows_placeholder_attributes(
            WIN_FILE_ATTRIBUTE_RECALL_ON_OPEN
        ));
        assert!(is_windows_placeholder_attributes(
            WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        ));
        assert!(is_windows_placeholder_attributes(
            0x20 | WIN_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        ));

        assert!(!is_macos_placeholder_flags(0));
        assert!(is_macos_placeholder_flags(MACOS_SF_DATALESS));
    }

    #[test]
    fn parse_amount_cents_handles_valid_and_rejects_malformed() {
        assert_eq!(parse_amount_cents("-84.25").unwrap(), -8425);
        assert_eq!(parse_amount_cents("$1,234.56").unwrap(), 123_456);
        assert_eq!(parse_amount_cents("(12.34)").unwrap(), -1234);
        assert_eq!(parse_amount_cents("(-5.00)").unwrap(), -500);
        assert_eq!(parse_amount_cents("$-5.00").unwrap(), -500);
        assert_eq!(parse_amount_cents("-$5.00").unwrap(), -500);
        assert_eq!(parse_amount_cents("+50").unwrap(), 5000);
        assert_eq!(parse_amount_cents("9.5").unwrap(), 950);

        // Must reject ambiguous/malformed inputs
        assert!(parse_amount_cents("1.234,56").is_err());
        assert!(parse_amount_cents("12,34").is_err());
        assert!(parse_amount_cents(".").is_err());
        assert!(parse_amount_cents("1.999").is_err());
        assert!(parse_amount_cents("not-a-number").is_err());
    }

    #[test]
    fn the_pdf_scan_cache_keeps_no_read_refused_for_lack_of_a_slot_or_time() {
        let cache = PdfScanCache::default();
        let path = Path::new("inbox/lease.pdf");
        let then = PdfFingerprint {
            len: 10,
            modified: SystemTime::UNIX_EPOCH,
        };
        let later = PdfFingerprint {
            len: 10,
            modified: SystemTime::UNIX_EPOCH + Duration::from_secs(1),
        };
        for transient in [
            PdfRejection::Busy,
            PdfRejection::Timeout,
            PdfRejection::Unavailable,
        ] {
            cache.record(path, then, Some(transient));
            assert_eq!(cache.unchanged(path, then), None, "{transient:?}");
        }
        // Issue #77b: a PDF that ran its worker out of memory would do so again.
        cache.record(path, then, Some(PdfRejection::ResourceLimitExceeded));
        assert_eq!(
            cache.unchanged(path, then),
            Some(Some(PdfRejection::ResourceLimitExceeded))
        );
        cache.record(path, then, Some(PdfRejection::Encrypted));
        assert_eq!(
            cache.unchanged(path, then),
            Some(Some(PdfRejection::Encrypted))
        );
        assert_eq!(cache.unchanged(path, later), None, "changed since");
        cache.record(path, then, None);
        assert_eq!(cache.unchanged(path, then), Some(None));
        // A later transient refusal of the same file forgets the earlier read.
        cache.record(path, then, Some(PdfRejection::Timeout));
        assert_eq!(cache.unchanged(path, then), None);
    }

    /// A one-page PDF showing `line` in Helvetica.
    fn one_page_pdf(line: &str) -> Vec<u8> {
        let content = format!("BT /F1 12 Tf 72 720 Td ({line}) Tj ET");
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_owned(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_owned(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R \
             /Resources << /Font << /F1 5 0 R >> >> >>"
                .to_owned(),
            format!(
                "<< /Length {} >>\nstream\n{content}\nendstream",
                content.len()
            ),
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
                .to_owned(),
        ];
        let mut out = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::new();
        for (n, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend(format!("{} 0 obj\n{body}\nendobj\n", n + 1).as_bytes());
        }
        let xref = out.len();
        out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
        for offset in offsets {
            out.extend(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    /// What the walker sends for `paths` in one pass, and its own stats.
    async fn walk(
        config: &Arc<DropFolderConfig>,
        cache: &Arc<PdfScanCache>,
        paths: &[PathBuf],
    ) -> (mpsc::Receiver<ScanMessage>, IngestStats) {
        let (tx, rx) = mpsc::channel::<ScanMessage>(64);
        let (config, cache, paths) = (Arc::clone(config), Arc::clone(cache), paths.to_vec());
        let stats = tokio::task::spawn_blocking(move || {
            let canonical_root = fs::canonicalize(&config.root).expect("root");
            let mut stats = IngestStats::default();
            let mut chunk = Vec::new();
            for path in &paths {
                process_file_entry(
                    &config,
                    &OsPlaceholderDetector,
                    &cache,
                    path,
                    &canonical_root,
                    Utc::now(),
                    &mut chunk,
                    &tx,
                    &mut stats,
                );
            }
            if !chunk.is_empty() {
                let _ = tx.blocking_send(ScanMessage::Items(chunk));
            }
            stats
        })
        .await
        .expect("walker");
        (rx, stats)
    }

    fn store_result(error: Option<&str>) -> IngestStats {
        IngestStats {
            errors: error.map(str::to_owned).into_iter().collect(),
            ..IngestStats::default()
        }
    }

    /// #77 re-check S-1: a dropped PDF whose chunks hit a store error (SQLite busy, disk full)
    /// is read again on the next scan instead of being skipped as unchanged forever. An error
    /// storing another file's items after it does not keep it from being recorded.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_pdf_is_recorded_as_read_only_once_its_items_are_stored() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().join("inbox");
        fs::create_dir_all(&root).expect("inbox");
        let pdf = root.join("lease.pdf");
        let note = root.join("note.md");
        fs::write(&pdf, one_page_pdf("The tenant pays rent on the first.")).expect("pdf");
        fs::write(&note, "# A note\nwritten after the PDF").expect("note");
        fs::write(root.join("fake.pdf"), b"not a pdf").expect("fake");
        let config = Arc::new(
            DropFolderConfig::new(
                IngestSourceConfig {
                    slug: "inbox".to_owned(),
                    display_name: "Inbox".to_owned(),
                    domain: DomainTag::Notes,
                    trust: TrustTaint::TrustedUser,
                    enabled: true,
                },
                &root,
            )
            .expect("config"),
        );
        let cache = Arc::new(PdfScanCache::default());
        let canonical = fs::canonicalize(&pdf).expect("canonical");
        let fingerprint = PdfFingerprint::of(&fs::metadata(&canonical).expect("meta"))
            .expect("a modification time");
        let paths = [pdf.clone(), note.clone(), root.join("fake.pdf")];

        // 1. Every batch fails to store: nothing of the PDF is recorded.
        let (mut rx, walked) = walk(&config, &cache, &paths).await;
        assert_eq!(walked.errors.len(), 1, "{:?}", walked.errors);
        assert_eq!(
            cache.unchanged(&canonical, fingerprint),
            None,
            "the walker does not record a read PDF by itself"
        );
        let fake = fs::canonicalize(root.join("fake.pdf")).expect("fake");
        let fake_fingerprint =
            PdfFingerprint::of(&fs::metadata(&fake).expect("meta")).expect("mtime");
        assert_eq!(
            cache.unchanged(&fake, fake_fingerprint),
            Some(Some(PdfRejection::NotPdf)),
            "a refusal stores nothing, so it is recorded at once"
        );
        let mut batches = 0;
        let stored = persist_scan(&mut rx, &cache, |items| {
            batches += 1;
            assert!(!items.is_empty());
            std::future::ready(store_result(Some("database is locked")))
        })
        .await;
        assert_eq!(batches, 2, "the PDF's chunks, then the note");
        assert_eq!(stored.errors.len(), 2);
        assert_eq!(cache.unchanged(&canonical, fingerprint), None);

        // 2. Read again: its chunks are stored, the note's batch fails. Recorded.
        let (mut rx, walked) = walk(&config, &cache, &paths).await;
        assert_eq!(walked.pdfs_unchanged, 1, "only the fake was skipped");
        let mut batch = 0;
        persist_scan(&mut rx, &cache, |_| {
            batch += 1;
            std::future::ready(store_result((batch == 2).then_some("disk I/O error")))
        })
        .await;
        assert_eq!(cache.unchanged(&canonical, fingerprint), Some(None));

        // 3. Unchanged now: not read again.
        let (mut rx, walked) = walk(&config, &cache, &paths).await;
        assert_eq!(walked.pdfs_unchanged, 2);
        let stored = persist_scan(&mut rx, &cache, |items| {
            std::future::ready(IngestStats {
                items_seen: items.len(),
                ..IngestStats::default()
            })
        })
        .await;
        assert_eq!(stored.items_seen, 1, "only the note");
    }
}
