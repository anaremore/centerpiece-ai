//! Hub-of-Hubs native ingestion foundation (`v0.3`).
//!
//! Provides deterministic, idempotent, privacy-tainted ingestion from:
//! - Scoped write-only webhook / push endpoints (`webhook`), and
//! - Local read-only drop-folders & Markdown vaults (`drop_folder`) compatible with
//!   Obsidian, Logseq, Dropbox, iCloud Drive, OneDrive, Google Drive, and Syncthing.

pub mod drop_folder;
pub mod error;
pub mod ingest;
pub mod webhook;

pub use drop_folder::{
    is_ignored_path, normalize_subfolder_prefix, parse_bank_csv, parse_csv_records,
    parse_markdown_note, CsvParseOutput, DropFolderConfig, DropFolderWatcher,
    OsPlaceholderDetector, ParsedMarkdownNote, PlaceholderDetector, SubfolderRule,
    DEFAULT_MAX_FILES_PER_SCAN, DEFAULT_MAX_WALK_DEPTH, MAX_ERRORS_PER_FILE,
};
pub use error::ConnectorError;
pub use ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};
pub use webhook::{
    extract_bearer_token, WebhookIngestEngine, WebhookPreset, WebhookSourceConfig,
    WebhookTokenHash, MAX_WEBHOOK_ITEMS, MIN_WEBHOOK_TOKEN_LEN,
};
