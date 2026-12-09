//! Hub-of-Hubs native ingestion foundation (`v0.3`).
//!
//! Provides deterministic, idempotent, privacy-tainted ingestion from:
//! - Scoped write-only webhook / push endpoints (`webhook`),
//! - Local read-only drop-folders & Markdown vaults (`drop_folder`) compatible with
//!   Obsidian, Logseq, Dropbox, iCloud Drive, OneDrive, Google Drive, and Syncthing,
//! - CalDAV / `.ics` calendar feed poller (`caldav`),
//! - SimpleFIN Bridge financial poller (`simplefin`),
//! - JMAP (`RFC 8620`/`8621`) mail poller (`mail`),
//! - IMAP (`RFC 3501`/`9051`) read-only mail poller (`imap`), and
//! - Google BYOC OAuth 2.0 (`S256` PKCE, singleflight refresh, revocation) (`oauth`), and
//! - Google Workspace pull sync: Gmail, Calendar, Tasks and Contacts (`google_workspace`),
//! - Google Health API pull sync (`google_health`) and the Google Photos Picker (`google_photos`),
//! - the Philips Hue bridge's local CLIP v2 API (`hue`), reached only on the LAN (`lan_guard`),
//! - Spotify BYOC OAuth 2.0 (public `S256` PKCE, host-pinned, rotated refresh) (`spotify_oauth`),
//! - the Spotify Web API (Connect control, library) and recently-played history sync (`spotify`),
//! - OFX/QFX statements (`ofx`), MyFitnessPal CSV exports (`mfp`) and the one-drop finance import
//!   (`finance_import`), and
//! - a strictly read-only local directory / git repository indexer (`local_repo`, `gitignore`),
//!   and
//! - sandboxed pure-Rust PDF text extraction for chat attachments and drop-folder PDFs (`pdf`),
//!   run in a disposable, OS-memory-limited worker process inside the daemon (`pdf_sandbox`).

// Issue #77b: `unsafe` only where a module allows it, which only `pdf_sandbox_os` does.
#![deny(unsafe_code)]

pub mod caldav;
pub mod drop_folder;
pub mod error;
pub mod finance_import;
pub mod gitignore;
pub mod google_health;
pub mod google_photos;
pub mod google_workspace;
#[cfg(test)]
mod google_test_support;
mod http;
pub mod hue;
pub mod imap;
pub mod ingest;
pub mod lan_guard;
pub mod local_repo;
pub mod mail;
pub mod mfp;
pub mod netguard;
pub mod oauth;
pub mod ofx;
pub mod pdf;
pub mod pdf_sandbox;
// Issue #77b: the only `unsafe` of this crate, the OS memory limit of the PDF worker process.
mod pdf_sandbox_os;
pub mod simplefin;
pub mod spotify;
pub mod spotify_oauth;
pub mod takeout;
pub mod webhook;

pub use caldav::{
    check_caldav_connection, parse_ics_calendar_bounded, parse_ics_events, unfold_ics_lines, CaldavAuth, CaldavConfig,
    CaldavPoller, CalendarEvent, IcsParseOutput,
};
pub use drop_folder::{
    is_ignored_path, normalize_csv_header, normalize_subfolder_prefix, parse_bank_csv, parse_csv_records,
    parse_markdown_note, CsvParseOutput, DropFolderConfig, DropFolderWatcher,
    OsPlaceholderDetector, ParsedMarkdownNote, PlaceholderDetector, SubfolderRule,
    DEFAULT_MAX_FILES_PER_SCAN, DEFAULT_MAX_WALK_DEPTH, MAX_ERRORS_PER_FILE,
};
pub use error::ConnectorError;
pub use finance_import::{
    parse_finance_import, FinanceImport, FinanceImportFormat, FINANCE_IMPORT_DEFAULT_ACCOUNT,
    FINANCE_IMPORT_SLUG, MAX_FINANCE_IMPORT_BYTES,
};
pub use gitignore::Gitignore;
pub use local_repo::{
    is_secret_file_name, is_skipped_dir_name, read_git_summary, GitSummary, LocalRepoConfig,
    LocalRepoIndexer, DEFAULT_REPO_MAX_DEPTH, DEFAULT_REPO_MAX_FILES, DEFAULT_REPO_MAX_FILE_BYTES,
    DEFAULT_REPO_MAX_TOTAL_BYTES,
};
pub use mfp::{
    detect_csv_dialect, parse_mfp_measurement_csv, parse_mfp_nutrition_csv, CsvDialect, WeightUnit,
    MFP_DEDUP_NAMESPACE,
};
pub use ofx::{
    looks_like_ofx, ofx_balance_ref, parse_ofx, parse_ofx_amount_cents, parse_ofx_datetime,
    MAX_OFX_BYTES, OFX_BALANCE_REF_PREFIX, OFX_DEDUP_NAMESPACE,
};
pub use google_health::{GoogleHealthPoller, HealthDataType, HEALTH_INITIAL_LOOKBACK_DAYS};
pub use google_photos::{
    google_photos_source, photo_thumbnail_url, valid_picker_session_id, valid_picker_uri,
    validate_google_photo_url, GooglePhotosPickerClient, PickerSession, PollingConfig,
    MAX_PHOTO_THUMB_BYTES, MAX_PICKED_ITEMS,
};
pub use google_workspace::{
    extract_bare_email_address, google_cursor_slug, has_invisible_or_bidi,
    has_mime_header_injection, validate_email_address, validate_gmail_thread_id,
    validate_google_calendar_id, validate_google_event_id, validate_rfc5322_message_id_list,
    CalendarEventTimeInput,
    CreateCalendarEventRequest, GmailApiPoller, GoogleApiContext, GoogleApiEndpoints,
    GoogleApiResponse, GoogleApiTransport, GoogleCalendarPoller, GoogleContactsPoller,
    GoogleService, GoogleTasksPoller, GoogleWorkspaceConfig, GoogleWorkspacePoller,
    GoogleWorkspaceSource, GoogleWorkspaceWriter, HttpsGoogleApiTransport, SendGmailRequest,
    SentGmailMessage, UpdateCalendarEventRequest, GOOGLE_API_HOSTS, MAX_GMAIL_INITIAL_MESSAGES,
    MAX_GOOGLE_BODY_BYTES, MAX_WRITE_CALENDAR_ATTENDEES, MAX_WRITE_CALENDAR_DESCRIPTION_BYTES,
    MAX_WRITE_CALENDAR_LOCATION_CHARS, MAX_WRITE_CALENDAR_TITLE_CHARS, MAX_WRITE_EMAIL_BODY_BYTES,
    MAX_WRITE_EMAIL_RECIPIENTS, MAX_WRITE_EMAIL_SUBJECT_CHARS, MAX_WRITE_YEAR, MIN_WRITE_YEAR,
};
pub use hue::{
    device_type as hue_device_type, discover_bridges, spawn_live, DiscoveredBridge, HueBridgeClient,
    HueColor, HueCredentials, HueEndpoint, HueError, HueLightCommand, HueLiveHandle, HueLiveState,
    HuePairOutcome, HueRelocate, HueSnapshot, relocate_bridge, spawn_live_healing,
    DISCOVERY_WINDOW, RELOCATE_AFTER_FAILURES,
};
pub use http::{DEFAULT_HTTP_TIMEOUT, MAX_ITEMS_PER_POLL, MAX_POLL_ERRORS};
pub use imap::{
    check_imap_connection, clean_stored_mime_body, decode_rfc2047_header, extract_mime_body_text,
    ImapAuth, ImapConfig, ImapPoller, DEFAULT_IMAPS_PORT, DEFAULT_IMAP_TIMEOUT, MAX_IMAP_BATCH_SIZE, MAX_IMAP_BODY_SNIPPET_BYTES, MAX_IMAP_LINE_BYTES,
    MAX_IMAP_MESSAGE_BYTES, MAX_IMAP_POLL_BYTES,
};
pub use ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};
pub use mail::{
    JmapMailConfig, JmapMailPoller, JmapSessionConfig, JmapSessionPoller, MAX_JMAP_BACKFILL_PAGES,
    MAX_JMAP_BATCH_SIZE, MAX_JMAP_CHANGES_PAGES,
};
pub use lan_guard::{
    is_lan_unicast_ip, parse_lan_ip, valid_bridge_id, HueCertVerifier, HueTrustAnchors,
    PinnedBridgeResolver,
};
pub use netguard::{
    is_public_host, is_public_host_str, is_public_ip, PinnedPublicResolver, PublicOnlyResolver,
};
pub use oauth::{
    GoogleClient, GoogleOAuthTransport, GoogleScope, GoogleTokenError, GoogleTokenProvider,
    GoogleTokenStatus, GoogleTokens, HttpsGoogleTransport, PendingAuthorizations,
};
pub use simplefin::{
    is_simplefin_balance_ref, parse_simplefin_balance_memory, simplefin_balance_ref,
    SimplefinBalance, SimplefinConfig, SimplefinPoller,
    SIMPLEFIN_BALANCE_REF_PREFIX, SIMPLEFIN_LOOKBACK_SECS,
};
pub use spotify::{
    spotify_cursor_slug, EpisodeProgress, PlayTarget, SpotifyDevice, SpotifyHistoryPoller,
    SpotifyPlay, SpotifyPlayback, SpotifyRepeat, SpotifySavedEpisode, SpotifySearchHit,
    SpotifySearchKind, SpotifyTrack, SpotifyWebApi, MAX_SEARCH_LIMIT,
};
pub use spotify_oauth::{
    HttpsSpotifyApiTransport, HttpsSpotifyTransport, SpotifyApiTransport, SpotifyClient,
    SpotifyError, SpotifyOAuthTransport, SpotifyScope, SpotifyTokenProvider, SpotifyTokenStatus,
};
pub use webhook::{
    extract_bearer_token, WebhookIngestEngine, WebhookPreset, WebhookSourceConfig,
    WebhookTokenHash, MAX_WEBHOOK_ITEMS, MIN_WEBHOOK_TOKEN_LEN,
};
