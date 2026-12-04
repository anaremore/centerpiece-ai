//! Hub-of-Hubs native ingestion foundation (`v0.3`).
//!
//! Provides deterministic, idempotent, privacy-tainted ingestion from:
//! - Scoped write-only webhook / push endpoints (`webhook`),
//! - Local read-only drop-folders & Markdown vaults (`drop_folder`) compatible with
//!   Obsidian, Logseq, Dropbox, iCloud Drive, OneDrive, Google Drive, and Syncthing,
//! - CalDAV / `.ics` calendar feed poller (`caldav`),
//! - SimpleFIN Bridge financial poller (`simplefin`), and
//! - JMAP (`RFC 8620`/`8621`) mail poller (`mail`).

pub mod caldav;
pub mod drop_folder;
pub mod error;
mod http;
pub mod ingest;
pub mod mail;
pub mod simplefin;
pub mod webhook;

pub use caldav::{
    parse_ics_events, unfold_ics_lines, CaldavAuth, CaldavConfig, CaldavPoller, CalendarEvent,
};
pub use drop_folder::{
    is_ignored_path, normalize_subfolder_prefix, parse_bank_csv, parse_csv_records,
    parse_markdown_note, CsvParseOutput, DropFolderConfig, DropFolderWatcher,
    OsPlaceholderDetector, PlaceholderDetector, SubfolderRule, DEFAULT_MAX_FILES_PER_SCAN,
    DEFAULT_MAX_WALK_DEPTH, MAX_ERRORS_PER_FILE,
};
pub use error::ConnectorError;
pub use http::DEFAULT_HTTP_TIMEOUT;
pub use ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};
pub use mail::{JmapMailConfig, JmapMailPoller, MAX_JMAP_BATCH_SIZE};
pub use simplefin::{SimplefinConfig, SimplefinPoller};
pub use webhook::{
    extract_bearer_token, WebhookIngestEngine, WebhookPreset, WebhookSourceConfig,
    WebhookTokenHash, MAX_WEBHOOK_ITEMS, MIN_WEBHOOK_TOKEN_LEN,
};
