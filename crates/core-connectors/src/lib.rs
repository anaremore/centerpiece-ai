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
    is_ignored_path, parse_bank_csv, parse_markdown_note, DropFolderConfig, DropFolderWatcher,
    OsPlaceholderDetector, ParsedMarkdownNote, PlaceholderDetector, SubfolderRule,
};
pub use error::ConnectorError;
pub use ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};
pub use webhook::{
    extract_bearer_token, WebhookIngestEngine, WebhookPreset, WebhookSourceConfig, WebhookTokenHash,
};
