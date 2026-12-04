use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use core_types::{DomainTag, LedgerTransaction, MemoryEntry, TrustTaint};
use serde::{Deserialize, Serialize};

use crate::error::ConnectorError;
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};
use crate::webhook::parse_flexible_timestamp;

/// Default debounce window for event-driven filesystem notifications (500 ms).
pub const DEFAULT_DEBOUNCE_WINDOW: Duration = Duration::from_millis(500);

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
/// Called on `symlink_metadata` **before** opening or reading a file so cloud-only stubs
/// are skipped without triggering hydration downloads.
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

/// Configuration for a read-only local drop-folder & Markdown vault watcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropFolderConfig {
    pub source: IngestSourceConfig,
    pub root: PathBuf,
    #[serde(default)]
    pub subfolder_rules: Vec<SubfolderRule>,
    /// Hard per-file size cap in bytes (default: 8 MiB).
    pub max_file_bytes: u64,
    /// Debounce window in milliseconds for event-driven notifications.
    pub debounce_ms: u64,
    /// Read-only guarantee (always `true` by default; watcher never mutates user files).
    pub read_only: bool,
}

impl DropFolderConfig {
    pub fn new(source: IngestSourceConfig, root: impl Into<PathBuf>) -> Result<Self, ConnectorError> {
        source.validate()?;
        Ok(Self {
            source,
            root: root.into(),
            subfolder_rules: Vec::new(),
            max_file_bytes: DEFAULT_MAX_PAYLOAD_BYTES as u64,
            debounce_ms: DEFAULT_DEBOUNCE_WINDOW.as_millis() as u64,
            read_only: true,
        })
    }

    #[must_use]
    pub fn with_subfolder_rule(
        mut self,
        relative_prefix: impl Into<PathBuf>,
        domain: DomainTag,
        trust: TrustTaint,
    ) -> Self {
        self.subfolder_rules.push(SubfolderRule {
            relative_prefix: relative_prefix.into(),
            domain,
            trust,
        });
        self
    }

    #[must_use]
    pub const fn with_max_file_bytes(mut self, max_file_bytes: u64) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    #[must_use]
    pub const fn with_debounce_window(mut self, window: Duration) -> Self {
        self.debounce_ms = window.as_millis() as u64;
        self
    }

    /// Resolves `(DomainTag, TrustTaint)` for a file's path relative to `root`, using
    /// longest-prefix matching across `subfolder_rules` and falling back to `source`.
    #[must_use]
    pub fn resolve_scope(&self, rel_path: &Path) -> (DomainTag, TrustTaint) {
        let mut best_match: Option<(usize, DomainTag, TrustTaint)> = None;
        for rule in &self.subfolder_rules {
            if rel_path.starts_with(&rule.relative_prefix) {
                let depth = rule.relative_prefix.components().count();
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

/// Read-only local drop-folder and Markdown vault watcher.
pub struct DropFolderWatcher<S: IngestStore> {
    config: DropFolderConfig,
    sink: Arc<IngestSink<S>>,
    placeholder_detector: Arc<dyn PlaceholderDetector>,
    debounce_state: Mutex<HashMap<PathBuf, Instant>>,
}

impl<S: IngestStore> DropFolderWatcher<S> {
    pub fn new(config: DropFolderConfig, sink: Arc<IngestSink<S>>) -> Result<Self, ConnectorError> {
        config.source.validate()?;
        if config.max_file_bytes == 0 {
            return Err(ConnectorError::InvalidConfig(
                "max_file_bytes must be > 0".to_owned(),
            ));
        }
        Ok(Self {
            config,
            sink,
            placeholder_detector: Arc::new(OsPlaceholderDetector),
            debounce_state: Mutex::new(HashMap::new()),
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

    /// Performs a full read-only recursive scan of `config.root` and persists all
    /// newly discovered or changed supported files idempotently.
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

        let canonical_root = fs::canonicalize(&self.config.root)?;
        let mut stats = IngestStats::default();
        let mut items = Vec::new();

        self.walk_dir(
            &canonical_root,
            &canonical_root,
            now,
            &mut items,
            &mut stats,
        );

        let persist_stats = self
            .sink
            .persist_batch(IngestBatch::new(self.config.source.slug.clone(), items))
            .await;
        stats.merge(persist_stats);
        Ok(stats)
    }

    /// Processes a batch of changed file paths with per-path debouncing.
    ///
    /// Paths that were already processed within `config.debounce_ms` of `now_instant`
    /// are coalesced (skipped until the debounce window elapses).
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

        let canonical_root = fs::canonicalize(&self.config.root)?;
        let window = Duration::from_millis(self.config.debounce_ms);
        let mut stats = IngestStats::default();
        let mut items = Vec::new();

        for path in paths {
            if self.is_debounced(path, now_instant, window) {
                continue;
            }
            self.process_entry(path, &canonical_root, now_utc, &mut items, &mut stats);
        }

        let persist_stats = self
            .sink
            .persist_batch(IngestBatch::new(self.config.source.slug.clone(), items))
            .await;
        stats.merge(persist_stats);
        Ok(stats)
    }

    fn is_debounced(&self, path: &Path, now: Instant, window: Duration) -> bool {
        if window.is_zero() {
            return false;
        }
        let Ok(mut map) = self.debounce_state.lock() else {
            return false;
        };
        if let Some(&last) = map.get(path) {
            if now.saturating_duration_since(last) < window {
                return true;
            }
        }
        map.insert(path.to_path_buf(), now);
        false
    }

    fn walk_dir(
        &self,
        dir: &Path,
        canonical_root: &Path,
        now: DateTime<Utc>,
        items: &mut Vec<IngestItem>,
        stats: &mut IngestStats,
    ) {
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(err) => {
                stats
                    .errors
                    .push(format!("failed to read dir '{}': {err}", dir.display()));
                return;
            }
        };

        let mut child_paths: Vec<PathBuf> = Vec::new();
        for entry_res in entries {
            match entry_res {
                Ok(entry) => child_paths.push(entry.path()),
                Err(err) => stats.errors.push(format!("dir entry error: {err}")),
            }
        }
        // Sort for deterministic scan order across filesystems.
        child_paths.sort();

        for path in child_paths {
            let rel = path.strip_prefix(canonical_root).unwrap_or(&path);
            if is_ignored_path(rel) {
                continue;
            }

            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) => {
                    stats
                        .errors
                        .push(format!("metadata error for '{}': {err}", path.display()));
                    continue;
                }
            };

            if meta.file_type().is_symlink() {
                // Verify symlink target does not escape canonical_root before doing anything.
                match fs::canonicalize(&path) {
                    Ok(target) if target.starts_with(canonical_root) => {
                        // Never recurse into symlinked directories to prevent cycles.
                        if target.is_dir() {
                            continue;
                        }
                        self.process_entry(&path, canonical_root, now, items, stats);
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
                self.walk_dir(&path, canonical_root, now, items, stats);
            } else if meta.is_file() {
                self.process_entry(&path, canonical_root, now, items, stats);
            }
        }
    }

    fn process_entry(
        &self,
        path: &Path,
        canonical_root: &Path,
        now: DateTime<Utc>,
        items: &mut Vec<IngestItem>,
        stats: &mut IngestStats,
    ) {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) => {
                stats
                    .errors
                    .push(format!("metadata error for '{}': {err}", path.display()));
                return;
            }
        };

        // 1. Symlink-escape check BEFORE opening or reading any bytes.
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

        // 2. Placeholder check BEFORE opening or reading so cloud-only stubs never hydrate.
        let target_meta = if meta.file_type().is_symlink() {
            match fs::metadata(&canonical_path) {
                Ok(m) => m,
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

        if self.placeholder_detector.is_placeholder(path, &target_meta) {
            stats.items_skipped_placeholder += 1;
            return;
        }

        // 3. Only parse supported extensions (.md, .txt, .csv).
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        let Some(ext) = ext else {
            return;
        };
        if !matches!(ext.as_str(), "md" | "txt" | "csv") {
            return;
        }

        // 4. Hard per-file size cap BEFORE reading into RAM.
        if target_meta.len() > self.config.max_file_bytes {
            stats.errors.push(
                ConnectorError::FileTooLarge {
                    path: path.to_path_buf(),
                    size: target_meta.len(),
                    max_bytes: self.config.max_file_bytes,
                }
                .to_string(),
            );
            return;
        }

        let bytes = match fs::read(&canonical_path) {
            Ok(b) => b,
            Err(err) => {
                stats
                    .errors
                    .push(format!("failed to read '{}': {err}", path.display()));
                return;
            }
        };

        // Re-check size after read in case the file grew concurrently.
        if bytes.len() as u64 > self.config.max_file_bytes {
            stats.errors.push(
                ConnectorError::FileTooLarge {
                    path: path.to_path_buf(),
                    size: bytes.len() as u64,
                    max_bytes: self.config.max_file_bytes,
                }
                .to_string(),
            );
            return;
        }

        let rel_str = normalize_rel_path(rel_path);
        let (domain, trust) = self.config.resolve_scope(rel_path);

        match ext.as_str() {
            "md" | "txt" => match String::from_utf8(bytes) {
                Ok(text) => {
                    let parsed = parse_markdown_note(&text, path);
                    // Web clippings (external HTTP(S) `source` in YAML frontmatter) are
                    // monotonically tainted `UntrustedExternal`.
                    let effective_trust = if parsed.has_external_source() {
                        trust.combine(TrustTaint::UntrustedExternal)
                    } else {
                        trust
                    };

                    let canonical_content = format!("{rel_str}\0{text}");
                    let dedup_key = compute_dedup_key(
                        &self.config.source.slug,
                        "drop_folder:memory",
                        canonical_content.as_bytes(),
                    );
                    let entry = MemoryEntry {
                        id: deterministic_uuid(&dedup_key),
                        title: parsed.title,
                        content: parsed.body,
                        domain,
                        trust: effective_trust,
                        source_refs: vec![format!(
                            "drop_folder:{}:{}",
                            self.config.source.slug, rel_str
                        )],
                        embedding: None,
                        created_at: now,
                        updated_at: now,
                    };
                    items.push(IngestItem::new(dedup_key, IngestRecord::Memory(entry)));
                }
                Err(err) => {
                    stats
                        .errors
                        .push(format!("non-UTF-8 text file '{}': {err}", rel_str));
                }
            },
            "csv" => match String::from_utf8(bytes) {
                Ok(text) => match parse_bank_csv(&self.config.source.slug, &rel_str, &text) {
                    Ok(csv_items) => items.extend(csv_items),
                    Err(err) => stats
                        .errors
                        .push(format!("CSV parse error in '{}': {err}", rel_str)),
                },
                Err(err) => {
                    stats
                        .errors
                        .push(format!("non-UTF-8 CSV file '{}': {err}", rel_str));
                }
            },
            _ => {}
        }
    }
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
// Deterministic Markdown / Frontmatter Parser
// ---------------------------------------------------------------------------

/// Parsed Markdown or plain-text note with optional YAML frontmatter metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMarkdownNote {
    pub title: String,
    pub body: String,
    pub frontmatter: BTreeMap<String, String>,
    pub tags: Vec<String>,
}

impl ParsedMarkdownNote {
    /// Returns `true` if frontmatter declares an external `source` / `url` starting with
    /// `http://` or `https://` (indicating a web clipping that must be `UntrustedExternal`).
    #[must_use]
    pub fn has_external_source(&self) -> bool {
        for key in ["source", "url", "source_url"] {
            if let Some(val) = self.frontmatter.get(key) {
                let lower = val.trim().to_ascii_lowercase();
                if lower.starts_with("http://") || lower.starts_with("https://") {
                    return true;
                }
            }
        }
        false
    }
}

/// Parses a Markdown/text document, extracting optional YAML frontmatter (`--- ... ---`),
/// tags, and a deterministic title (frontmatter `title` -> first `# Heading` -> file stem).
#[must_use]
pub fn parse_markdown_note(raw: &str, path: &Path) -> ParsedMarkdownNote {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let (frontmatter, tags, body) = extract_yaml_frontmatter(text);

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
    }
}

fn extract_yaml_frontmatter(text: &str) -> (BTreeMap<String, String>, Vec<String>, &str) {
    let mut frontmatter = BTreeMap::new();
    let mut tags = Vec::new();

    let Some(rest) = text
        .strip_prefix("---\r\n")
        .or_else(|| text.strip_prefix("---\n"))
    else {
        return (frontmatter, tags, text);
    };

    let mut offset = 0usize;
    let mut closing_end: Option<(usize, usize)> = None;
    for line in rest.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']).trim();
        if trimmed == "---" || trimmed == "..." {
            closing_end = Some((offset, offset + line.len()));
            break;
        }
        offset += line.len();
    }

    let Some((yaml_end, body_start)) = closing_end else {
        return (frontmatter, tags, text);
    };

    let yaml_block = &rest[..yaml_end];
    let body = &rest[body_start..];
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
            let key_clean = key.trim().to_ascii_lowercase();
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

    (frontmatter, tags, body)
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
// Deterministic Bank CSV Parser (`date,description,amount`)
// ---------------------------------------------------------------------------

/// Parses a simple bank CSV statement (`date,description,amount`, plus optional
/// `account`, `currency`, `category`, `memo` columns) into idempotent
/// `LedgerTransaction` `IngestItem`s pinned to `DomainTag::Finance` and
/// `TrustTaint::UntrustedExternal`.
pub fn parse_bank_csv(
    source_slug: &str,
    rel_path: &str,
    csv_text: &str,
) -> Result<Vec<IngestItem>, ConnectorError> {
    let text = csv_text.strip_prefix('\u{feff}').unwrap_or(csv_text);
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());

    let Some(header_line) = lines.next() else {
        return Ok(Vec::new());
    };
    let headers: Vec<String> = parse_csv_row(header_line)
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();

    let date_idx = headers
        .iter()
        .position(|h| matches!(h.as_str(), "date" | "posted_date" | "transaction_date"))
        .ok_or_else(|| ConnectorError::ParseError("CSV missing required 'date' column".to_owned()))?;
    let desc_idx = headers
        .iter()
        .position(|h| matches!(h.as_str(), "description" | "merchant" | "payee"))
        .ok_or_else(|| {
            ConnectorError::ParseError("CSV missing required 'description' column".to_owned())
        })?;
    let amount_idx = headers
        .iter()
        .position(|h| h == "amount")
        .ok_or_else(|| {
            ConnectorError::ParseError("CSV missing required 'amount' column".to_owned())
        })?;

    let account_idx = headers.iter().position(|h| h == "account");
    let currency_idx = headers.iter().position(|h| h == "currency");
    let category_idx = headers.iter().position(|h| h == "category");
    let memo_idx = headers.iter().position(|h| h == "memo" || h == "notes");

    let default_account = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("csv_import")
        .to_owned();

    let mut items = Vec::new();
    for (row_idx, line) in lines.enumerate() {
        let cols = parse_csv_row(line);
        let date_raw = cols.get(date_idx).map(String::as_str).unwrap_or("").trim();
        let desc_raw = cols.get(desc_idx).map(String::as_str).unwrap_or("").trim();
        let amount_raw = cols
            .get(amount_idx)
            .map(String::as_str)
            .unwrap_or("")
            .trim();

        if date_raw.is_empty() && desc_raw.is_empty() && amount_raw.is_empty() {
            continue;
        }

        let transacted_at: DateTime<Utc> = parse_flexible_timestamp(date_raw)?;
        let amount_cents = parse_amount_cents(amount_raw)?;
        let account = account_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| default_account.clone());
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

        let canonical = format!(
            "{rel_path}\0{row_idx}\0{}\0{account}\0{desc_raw}\0{amount_cents}\0{currency}",
            transacted_at.to_rfc3339()
        );
        let dedup_key = compute_dedup_key(
            source_slug,
            "drop_folder:ledger_csv",
            canonical.as_bytes(),
        );

        let tx = LedgerTransaction {
            id: deterministic_uuid(&dedup_key),
            account,
            merchant: desc_raw.to_owned(),
            amount_cents,
            currency,
            category,
            memo,
            transacted_at,
            // Bank CSV rows are always DomainTag::Finance + UntrustedExternal
            // (merchant/memo strings are external attacker-controllable text).
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
        };
        items.push(IngestItem::new(
            dedup_key,
            IngestRecord::LedgerTransaction(tx),
        ));
    }

    Ok(items)
}

/// Parses a single RFC-4180 CSV line supporting quoted fields and `""` escapes.
fn parse_csv_row(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                ',' => {
                    fields.push(std::mem::take(&mut current));
                }
                '"' if current.is_empty() => {
                    in_quotes = true;
                }
                other => current.push(other),
            }
        }
    }
    fields.push(current);
    fields
}

/// Parses a currency amount string into exact integer cents without floating-point rounding.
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
    if let Some(rest) = s.strip_prefix('-') {
        negative = !negative;
        s = rest.trim();
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest.trim();
    }

    let cleaned: String = s
        .chars()
        .filter(|&c| !matches!(c, '$' | '€' | '£' | ',' | ' '))
        .collect();

    if cleaned.is_empty() {
        return Err(ConnectorError::ParseError(format!(
            "invalid amount: '{raw}'"
        )));
    }

    let (whole_str, frac_str) = match cleaned.split_once('.') {
        Some((w, f)) => (w, f),
        None => (cleaned.as_str(), ""),
    };

    if (!whole_str.is_empty() && !whole_str.bytes().all(|b| b.is_ascii_digit()))
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ConnectorError::ParseError(format!(
            "invalid amount: '{raw}'"
        )));
    }

    let whole: i64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse::<i64>()
            .map_err(|_| ConnectorError::ParseError(format!("amount overflow: '{raw}'")))?
    };

    let frac_cents: i64 = match frac_str.len() {
        0 => 0,
        1 => {
            let d = frac_str.as_bytes()[0] - b'0';
            i64::from(d) * 10
        }
        _ => frac_str[..2]
            .parse::<i64>()
            .map_err(|_| ConnectorError::ParseError(format!("invalid fraction: '{raw}'")))?,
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
    fn parse_amount_cents_handles_common_bank_formats() {
        assert_eq!(parse_amount_cents("-84.25").unwrap(), -8425);
        assert_eq!(parse_amount_cents("$1,234.56").unwrap(), 123_456);
        assert_eq!(parse_amount_cents("(12.34)").unwrap(), -1234);
        assert_eq!(parse_amount_cents("+50").unwrap(), 5000);
        assert_eq!(parse_amount_cents("9.5").unwrap(), 950);
        assert!(parse_amount_cents("not-a-number").is_err());
    }
}
