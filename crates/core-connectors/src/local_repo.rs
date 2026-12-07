//! Strictly read-only local directory and git repository connector (Issue #76).
//!
//! Indexes the text files of a configured folder (often a git checkout) as memories in its
//! configured domain (`DomainTag::Notes` by default), always `TrustTaint::UntrustedExternal`: a
//! prompt injection in a README or a code comment is data, and untrusted data never reaches a tool
//! that changes anything without the owner's approval.
//!
//! Read-only is structural, not a flag. This module only lists directories, reads metadata, and
//! opens files with `File::open` (read access). It never spawns a process (no `git` binary: a
//! repository's own config can name hooks and an fsmonitor program that git would run), and it has
//! no method, and the daemon registers no MCP tool, that changes the folder. A test in
//! `tests/integration/local_repo_tests.rs` scans this file's source for any API that could, and
//! another compares the tree byte for byte before and after a scan.
//!
//! What is skipped, before any byte of it is read:
//! - anything `.gitignore` (root and nested, plus `.git/info/exclude`) ignores;
//! - VCS, dependency and build directories: `.git` (so `.git/objects` is never walked),
//!   `node_modules`, `target`, `dist`, `build` and the like;
//! - secret files: `.env*`, `*.pem`, `*.key`, `id_rsa` and other SSH keys, `credentials.json`,
//!   `.npmrc`, `.netrc` and more ([`is_secret_file_name`]);
//! - binary files (by extension, then by a NUL byte or invalid UTF-8), lockfiles, symlinks, and
//!   online-only cloud placeholders;
//! - files over the per-file cap; the scan stops at the total byte and file caps.
//!
//! With `git_summary`, the branch, HEAD commit and recent reflog lines (`.git/HEAD`, the ref file
//! or `packed-refs`, and the tail of `.git/logs/HEAD`) become one memory. Author names and emails
//! are left out. Working-tree status is not computed: it needs the index and hashing every file.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, TimeZone, Utc};
use core_types::{DomainTag, MemoryEntry, TrustTaint};
use tokio::sync::mpsc;

use crate::drop_folder::{
    is_ignored_path, push_item_chunked, read_file_bounded, OsPlaceholderDetector,
    PlaceholderDetector, PERSIST_CHUNK_SIZE,
};
use crate::error::ConnectorError;
use crate::gitignore::Gitignore;
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore,
};

/// Default per-file cap (256 KiB): larger files are skipped.
pub const DEFAULT_REPO_MAX_FILE_BYTES: u64 = 256 * 1024;
/// Default total bytes read per scan (16 MiB).
pub const DEFAULT_REPO_MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
/// Default most files indexed per scan.
pub const DEFAULT_REPO_MAX_FILES: usize = 5_000;
/// Default deepest directory walked.
pub const DEFAULT_REPO_MAX_DEPTH: usize = 24;
/// Largest `.gitignore` read.
const MAX_GITIGNORE_BYTES: u64 = 64 * 1024;
/// Largest `.git/HEAD` or loose ref read.
const MAX_GIT_REF_BYTES: u64 = 4 * 1024;
/// Largest `packed-refs` read.
const MAX_PACKED_REFS_BYTES: u64 = 1024 * 1024;
/// How much of the end of `.git/logs/HEAD` is read.
const REFLOG_TAIL_BYTES: u64 = 64 * 1024;
/// Most reflog lines in the summary.
const MAX_REFLOG_ENTRIES: usize = 20;
/// Longest reflog message kept.
const MAX_REFLOG_MESSAGE_CHARS: usize = 200;
/// Bytes looked at for a NUL byte before a file counts as text.
const BINARY_SNIFF_BYTES: usize = 8 * 1024;

/// Directory names never walked, at any depth (compared case-insensitively).
const SKIPPED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".turbo",
    ".cache",
    ".gradle",
    ".terraform",
    ".vs",
    ".ssh",
    ".gnupg",
    ".aws",
    ".docker",
    ".kube",
];

/// File names that hold secrets (compared case-insensitively).
const SECRET_NAMES: &[&str] = &[
    "credentials.json",
    "credentials",
    "token.json",
    "service-account.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "_netrc",
    ".pgpass",
    ".htpasswd",
    ".git-credentials",
    ".dockercfg",
    "kubeconfig",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "secrets.toml",
    ".secrets",
    "known_hosts",
    "authorized_keys",
    "terraform.tfvars",
];

/// Extensions of files that hold keys, certificates or secrets.
const SECRET_EXTENSIONS: &[&str] = &[
    "pem", "key", "p12", "pfx", "jks", "keystore", "kdbx", "ppk", "gpg", "asc", "der", "crt",
    "cer", "p8", "tfstate", "ovpn",
];

/// Extensions of binary files, skipped without being opened.
const BINARY_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "webp", "tif", "tiff", "heic", "psd", "svgz",
    "mp3", "mp4", "mov", "avi", "mkv", "wav", "flac", "ogg", "m4a", "webm", "zip", "gz", "tgz",
    "bz2", "xz", "7z", "rar", "tar", "zst", "jar", "war", "exe", "dll", "so", "dylib", "a",
    "lib", "o", "obj", "class", "pyc", "pyo", "wasm", "bin", "dat", "db", "sqlite", "sqlite3",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "woff", "woff2", "ttf", "otf", "eot",
    "iso", "dmg", "msi", "lockb", "pack", "idx", "node", "onnx", "safetensors", "gguf", "pt",
];

/// Lockfiles and generated noise, skipped without being opened.
const NOISE_NAMES: &[&str] = &[
    "cargo.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "gemfile.lock",
    "composer.lock",
    "go.sum",
    "bun.lockb",
];

/// Whether a file name is one of the secret files the connector never reads: `.env` and
/// `.env.*`, SSH private keys (`id_rsa`, `id_ed25519`, ...), `credentials.json`, `client_secret*`,
/// key and certificate stores (`*.pem`, `*.key`, ...), and package-manager credential files.
#[must_use]
pub fn is_secret_file_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") || lower.ends_with(".env") {
        return true;
    }
    if ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
        .iter()
        .any(|key| lower.starts_with(key))
    {
        return true;
    }
    if lower.starts_with("client_secret") || SECRET_NAMES.contains(&lower.as_str()) {
        return true;
    }
    lower
        .rsplit_once('.')
        .is_some_and(|(_, ext)| SECRET_EXTENSIONS.contains(&ext))
}

/// Whether a directory name is one the connector never walks (`.git`, `node_modules`, `target`,
/// `dist`, ...).
#[must_use]
pub fn is_skipped_dir_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SKIPPED_DIRS.contains(&lower.as_str())
}

fn is_binary_or_noise_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if NOISE_NAMES.contains(&lower.as_str())
        || lower.ends_with(".min.js")
        || lower.ends_with(".min.css")
        || lower.ends_with(".map")
    {
        return true;
    }
    lower
        .rsplit_once('.')
        .is_some_and(|(_, ext)| BINARY_EXTENSIONS.contains(&ext))
}

/// Configuration of one watched folder or repository. Its trust is always `UntrustedExternal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRepoConfig {
    pub source: IngestSourceConfig,
    pub root: PathBuf,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_files: usize,
    pub max_depth: usize,
    /// Also read the branch, HEAD and recent reflog of a `.git` directory at the root.
    pub git_summary: bool,
}

impl LocalRepoConfig {
    /// A read-only folder source. `domain` is usually `DomainTag::Notes`.
    pub fn new(
        slug: impl Into<String>,
        display_name: impl Into<String>,
        root: impl Into<PathBuf>,
        domain: DomainTag,
    ) -> Result<Self, ConnectorError> {
        let config = Self {
            source: IngestSourceConfig {
                slug: slug.into(),
                display_name: display_name.into(),
                domain,
                trust: TrustTaint::UntrustedExternal,
                enabled: true,
            },
            root: root.into(),
            max_file_bytes: DEFAULT_REPO_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_REPO_MAX_TOTAL_BYTES,
            max_files: DEFAULT_REPO_MAX_FILES,
            max_depth: DEFAULT_REPO_MAX_DEPTH,
            git_summary: true,
        };
        config.validate()?;
        Ok(config)
    }

    #[must_use]
    pub const fn with_max_file_bytes(mut self, bytes: u64) -> Self {
        self.max_file_bytes = bytes;
        self
    }

    #[must_use]
    pub const fn with_max_total_bytes(mut self, bytes: u64) -> Self {
        self.max_total_bytes = bytes;
        self
    }

    #[must_use]
    pub const fn with_max_files(mut self, files: usize) -> Self {
        self.max_files = files;
        self
    }

    #[must_use]
    pub const fn with_max_depth(mut self, depth: usize) -> Self {
        self.max_depth = depth;
        self
    }

    #[must_use]
    pub const fn with_git_summary(mut self, on: bool) -> Self {
        self.git_summary = on;
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.source.enabled = enabled;
        self
    }

    pub fn validate(&self) -> Result<(), ConnectorError> {
        self.source.validate()?;
        if self.source.trust != TrustTaint::UntrustedExternal {
            return Err(ConnectorError::InvalidConfig(
                "a local folder source is always untrusted_external".to_owned(),
            ));
        }
        if !self.root.is_absolute() {
            return Err(ConnectorError::InvalidConfig(
                "a local folder path must be absolute".to_owned(),
            ));
        }
        if self.max_file_bytes == 0 || self.max_total_bytes == 0 || self.max_files == 0 {
            return Err(ConnectorError::InvalidConfig(
                "local folder caps must be > 0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Indexes a local folder or repository into memories. It has no operation but scanning.
pub struct LocalRepoIndexer<S: IngestStore> {
    config: Arc<LocalRepoConfig>,
    sink: Arc<IngestSink<S>>,
    placeholder_detector: Arc<dyn PlaceholderDetector>,
}

impl<S: IngestStore> LocalRepoIndexer<S> {
    pub fn new(config: LocalRepoConfig, sink: Arc<IngestSink<S>>) -> Result<Self, ConnectorError> {
        config.validate()?;
        Ok(Self {
            config: Arc::new(config),
            sink,
            placeholder_detector: Arc::new(OsPlaceholderDetector),
        })
    }

    /// Replaces the OS placeholder detector (for deterministic tests).
    #[must_use]
    pub fn with_placeholder_detector(mut self, detector: Arc<dyn PlaceholderDetector>) -> Self {
        self.placeholder_detector = detector;
        self
    }

    #[must_use]
    pub fn config(&self) -> &LocalRepoConfig {
        &self.config
    }

    /// One read-only pass over the folder.
    pub async fn scan_once(&self) -> Result<IngestStats, ConnectorError> {
        self.scan_once_at(Utc::now()).await
    }

    /// [`Self::scan_once`] with an explicit `now`.
    pub async fn scan_once_at(&self, now: DateTime<Utc>) -> Result<IngestStats, ConnectorError> {
        if !self.config.source.enabled {
            return Err(ConnectorError::SourceDisabled(self.config.source.slug.clone()));
        }
        let config = Arc::clone(&self.config);
        let detector = Arc::clone(&self.placeholder_detector);
        let (tx, mut rx) = mpsc::channel::<Vec<IngestItem>>(4);
        let walk = tokio::task::spawn_blocking(move || -> Result<IngestStats, ConnectorError> {
            let root = fs::canonicalize(&config.root)?;
            if !fs::metadata(&root)?.is_dir() {
                return Err(ConnectorError::InvalidConfig(
                    "a local folder path must be a directory".to_owned(),
                ));
            }
            let mut stats = IngestStats::default();
            let mut chunk = Vec::with_capacity(PERSIST_CHUNK_SIZE);
            if config.git_summary {
                if let Some(item) = git_summary_item(&config, &root, now) {
                    push_item_chunked(item, &mut chunk, &tx);
                }
            }
            walk(&config, detector.as_ref(), &root, now, &mut chunk, &tx, &mut stats);
            if !chunk.is_empty() {
                let _ = tx.blocking_send(chunk);
            }
            Ok(stats)
        });

        let mut aggregate = IngestStats::default();
        while let Some(chunk) = rx.recv().await {
            let stats = self
                .sink
                .persist_batch(IngestBatch::new(self.config.source.slug.clone(), chunk))
                .await;
            aggregate.merge(stats);
        }
        let walked = walk
            .await
            .map_err(|e| ConnectorError::Io(std::io::Error::other(e.to_string())))??;
        aggregate.merge(walked);
        Ok(aggregate)
    }
}

/// Reads a regular file (never through a symlink) of at most `max_bytes`.
fn read_regular_file(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    read_file_bounded(path, max_bytes).ok()
}

#[allow(clippy::too_many_arguments)]
fn walk(
    config: &LocalRepoConfig,
    detector: &dyn PlaceholderDetector,
    root: &Path,
    now: DateTime<Utc>,
    chunk: &mut Vec<IngestItem>,
    tx: &mpsc::Sender<Vec<IngestItem>>,
    stats: &mut IngestStats,
) {
    let mut ignore = Gitignore::new();
    if let Some(bytes) = read_regular_file(&root.join(".git").join("info").join("exclude"), MAX_GITIGNORE_BYTES) {
        ignore.add("", &String::from_utf8_lossy(&bytes));
    }
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    let mut files = 0usize;
    let mut total_bytes = 0u64;

    while let Some((dir, rel_dir, depth)) = stack.pop() {
        if let Some(bytes) = read_regular_file(&dir.join(".gitignore"), MAX_GITIGNORE_BYTES) {
            ignore.add(&rel_dir, &String::from_utf8_lossy(&bytes));
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => {
                stats.errors.push(format!("failed to read dir '{rel_dir}': {err}"));
                continue;
            }
        };
        let mut children: Vec<(String, PathBuf)> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| Some((entry.file_name().to_str()?.to_owned(), entry.path())))
            .collect();
        children.sort();
        let mut subdirs = Vec::new();

        for (name, path) in children {
            let rel = if rel_dir.is_empty() { name.clone() } else { format!("{rel_dir}/{name}") };
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            // Before anything else, so offline cloud stubs never hydrate.
            if detector.is_placeholder(&path, &meta) {
                stats.items_skipped_placeholder += 1;
                continue;
            }
            // Symlinks are never followed: they could leave the folder or loop.
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if is_skipped_dir_name(&name) || ignore.is_ignored(&rel, true) {
                    continue;
                }
                if depth + 1 > config.max_depth {
                    stats.errors.push(format!(
                        "max directory depth ({}) exceeded at '{rel}'",
                        config.max_depth
                    ));
                    continue;
                }
                subdirs.push((path, rel, depth + 1));
                continue;
            }
            if !meta.is_file()
                || is_secret_file_name(&name)
                || is_binary_or_noise_name(&name)
                || is_ignored_path(Path::new(&rel))
                || ignore.is_ignored(&rel, false)
                || meta.len() > config.max_file_bytes
            {
                continue;
            }
            if files >= config.max_files {
                stats.errors.push(format!(
                    "file limit ({}) reached; remaining files skipped",
                    config.max_files
                ));
                return;
            }
            if total_bytes.saturating_add(meta.len()) > config.max_total_bytes {
                stats.errors.push(format!(
                    "total byte limit ({}) reached; remaining files skipped",
                    config.max_total_bytes
                ));
                return;
            }
            let Ok(bytes) = read_file_bounded(&path, config.max_file_bytes) else {
                continue;
            };
            total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            files += 1;
            if bytes[..bytes.len().min(BINARY_SNIFF_BYTES)].contains(&0) {
                continue;
            }
            let Ok(text) = String::from_utf8(bytes) else {
                continue;
            };
            if text.trim().is_empty() {
                continue;
            }
            push_item_chunked(file_item(config, &rel, text, now), chunk, tx);
        }
        for subdir in subdirs.into_iter().rev() {
            stack.push(subdir);
        }
    }
}

fn file_item(config: &LocalRepoConfig, rel: &str, text: String, now: DateTime<Utc>) -> IngestItem {
    let slug = &config.source.slug;
    let canonical = format!("{rel}\0{text}");
    let dedup_key = compute_dedup_key(slug, "local_repo:file", canonical.as_bytes());
    let entry = MemoryEntry {
        id: deterministic_uuid(&dedup_key),
        title: format!("{}: {rel}", config.source.display_name),
        content: text,
        domain: config.source.domain,
        trust: TrustTaint::UntrustedExternal,
        source_refs: vec![format!("local_repo:{slug}:{rel}")],
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    IngestItem::new(dedup_key, IngestRecord::Memory(entry))
}

// ---------------------------------------------------------------------------
// Git summary (plain-text metadata files only)
// ---------------------------------------------------------------------------

/// What the git summary reads: the branch, the HEAD commit and recent reflog lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSummary {
    /// `None` when HEAD is detached.
    pub branch: Option<String>,
    pub head: Option<String>,
    /// Newest first: `YYYY-MM-DD abcdef1 message`.
    pub recent: Vec<String>,
}

fn git_summary_item(config: &LocalRepoConfig, root: &Path, now: DateTime<Utc>) -> Option<IngestItem> {
    let summary = read_git_summary(root)?;
    let display = &config.source.display_name;
    let short = summary.head.as_deref().map(|h| &h[..h.len().min(7)]).unwrap_or("unknown");
    let branch = summary.branch.as_deref().unwrap_or("(detached)");
    let mut content = format!("Repository: {display}\nBranch: {branch}\nHEAD: {}\n", summary.head.as_deref().unwrap_or("unknown"));
    if !summary.recent.is_empty() {
        content.push_str("Recent activity (newest first):\n");
        for line in &summary.recent {
            content.push_str("- ");
            content.push_str(line);
            content.push('\n');
        }
    }
    let slug = &config.source.slug;
    let dedup_key = compute_dedup_key(slug, "local_repo:git", content.as_bytes());
    let entry = MemoryEntry {
        id: deterministic_uuid(&dedup_key),
        title: format!("{display}: git {branch} @ {short}"),
        content,
        domain: config.source.domain,
        trust: TrustTaint::UntrustedExternal,
        source_refs: vec![format!("local_repo:{slug}:git")],
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    Some(IngestItem::new(dedup_key, IngestRecord::Memory(entry)))
}

/// Reads the git summary of the repository at `root`, or `None` if `root/.git` is not a real
/// directory (a `.git` file of a linked worktree points elsewhere and is not followed).
#[must_use]
pub fn read_git_summary(root: &Path) -> Option<GitSummary> {
    let git = root.join(".git");
    let meta = fs::symlink_metadata(&git).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let head_raw = read_regular_file(&git.join("HEAD"), MAX_GIT_REF_BYTES)?;
    let head_text = String::from_utf8(head_raw).ok()?;
    let head_text = head_text.trim();
    let (branch, head) = match head_text.strip_prefix("ref:") {
        Some(reference) => {
            let reference = reference.trim();
            if !valid_ref_name(reference) {
                return None;
            }
            let branch = reference.strip_prefix("refs/heads/").map(str::to_owned);
            (branch, resolve_ref(&git, reference))
        }
        None => (None, valid_object_id(head_text).then(|| head_text.to_ascii_lowercase())),
    };
    Some(GitSummary { branch, head, recent: read_reflog_tail(&git) })
}

fn valid_ref_name(reference: &str) -> bool {
    reference.starts_with("refs/")
        && reference.len() <= 200
        && !reference.contains("..")
        && !reference.contains("//")
        && !reference.ends_with('/')
        && reference
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

fn valid_object_id(id: &str) -> bool {
    matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_ref(git: &Path, reference: &str) -> Option<String> {
    let mut loose = git.to_path_buf();
    for part in reference.split('/') {
        loose.push(part);
    }
    if let Some(bytes) = read_regular_file(&loose, MAX_GIT_REF_BYTES) {
        let text = String::from_utf8(bytes).ok()?;
        let id = text.trim();
        return valid_object_id(id).then(|| id.to_ascii_lowercase());
    }
    let packed = read_regular_file(&git.join("packed-refs"), MAX_PACKED_REFS_BYTES)?;
    let packed = String::from_utf8(packed).ok()?;
    packed.lines().find_map(|line| {
        let (id, name) = line.split_once(' ')?;
        (name.trim() == reference && valid_object_id(id)).then(|| id.to_ascii_lowercase())
    })
}

/// The newest [`MAX_REFLOG_ENTRIES`] lines of `.git/logs/HEAD`, read from its last
/// [`REFLOG_TAIL_BYTES`], without author names or emails.
fn read_reflog_tail(git: &Path) -> Vec<String> {
    let path = git.join("logs").join("HEAD");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Vec::new();
    };
    if !meta.is_file() {
        return Vec::new();
    }
    let Ok(mut file) = fs::File::open(&path) else {
        return Vec::new();
    };
    let len = meta.len();
    let start = len.saturating_sub(REFLOG_TAIL_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if file.take(REFLOG_TAIL_BYTES).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !lines.is_empty() {
        // The first line was cut by the seek.
        lines.remove(0);
    }
    lines
        .iter()
        .rev()
        .filter_map(|line| reflog_entry(line))
        .take(MAX_REFLOG_ENTRIES)
        .collect()
}

/// `old new Name <email> 1700000000 +0100\tmessage` -> `2023-11-14 abcdef1 message`.
fn reflog_entry(line: &str) -> Option<String> {
    let (head, message) = line.split_once('\t')?;
    let mut fields = head.split(' ');
    let _old = fields.next()?;
    let new = fields.next()?;
    if !valid_object_id(new) {
        return None;
    }
    let mut tail = head.rsplit(' ');
    let _tz = tail.next()?;
    let seconds: i64 = tail.next()?.parse().ok()?;
    let date = Utc.timestamp_opt(seconds, 0).single()?.format("%Y-%m-%d");
    let message: String = message
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_REFLOG_MESSAGE_CHARS)
        .collect();
    Some(format!("{date} {} {}", &new[..7], message.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_and_skipped_names() {
        for secret in [
            ".env",
            ".ENV.local",
            "prod.env",
            "id_rsa",
            "id_ed25519.pub",
            "server.pem",
            "tls.key",
            "credentials.json",
            "client_secret_123.apps.json",
            ".npmrc",
            "store.p12",
        ] {
            assert!(is_secret_file_name(secret), "{secret}");
        }
        for ok in ["README.md", "main.rs", "environment.md", "keyboard.ts", "env.rs"] {
            assert!(!is_secret_file_name(ok), "{ok}");
        }
        for dir in [".git", "node_modules", "Target", "dist"] {
            assert!(is_skipped_dir_name(dir), "{dir}");
        }
        assert!(!is_skipped_dir_name("src"));
        assert!(is_binary_or_noise_name("logo.PNG"));
        assert!(is_binary_or_noise_name("Cargo.lock"));
        assert!(!is_binary_or_noise_name("lib.rs"));
    }

    #[test]
    fn reflog_lines_drop_names_and_emails() {
        let line = "0000000000000000000000000000000000000000 1111111111111111111111111111111111111111 Ada Lovelace <ada@example.com> 1764547200 +0100\tcommit: fix the parser";
        let entry = reflog_entry(line).expect("entry");
        assert_eq!(entry, "2025-12-01 1111111 commit: fix the parser");
        assert!(!entry.contains("ada@example.com"));
        assert!(!entry.contains("Lovelace"));
        assert!(reflog_entry("garbage").is_none());
    }

    #[test]
    fn ref_names_are_validated() {
        assert!(valid_ref_name("refs/heads/main"));
        assert!(valid_ref_name("refs/heads/feature/x-1"));
        assert!(!valid_ref_name("refs/../../etc/passwd"));
        assert!(!valid_ref_name("/etc/passwd"));
        assert!(!valid_ref_name("refs/heads/a b"));
    }

    #[test]
    fn config_is_always_untrusted_and_absolute() {
        let root = std::env::temp_dir();
        let config = LocalRepoConfig::new("repo", "Repo", &root, DomainTag::Notes).expect("config");
        assert_eq!(config.source.trust, TrustTaint::UntrustedExternal);
        let mut trusted = config.clone();
        trusted.source.trust = TrustTaint::TrustedUser;
        assert!(trusted.validate().is_err());
        assert!(LocalRepoConfig::new("repo", "Repo", "relative/path", DomainTag::Notes).is_err());
    }
}
