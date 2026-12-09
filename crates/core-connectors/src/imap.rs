use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use core_store::{SyncCursor, SyncCursorStore};
use core_types::{DomainTag, EmailRecord, RawCapture, TrustTaint, MAX_EMAIL_SNIPPET_CHARS};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::error::ConnectorError;
use crate::http::{
    base64_encode_standard, cursor_scope_hash, finalize_capped_errors, push_capped_error,
};
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore,
};
use crate::webhook::validate_timestamp_bounds;

/// Default implicit-TLS (`imaps`) port.
pub const DEFAULT_IMAPS_PORT: u16 = 993;

/// Default per-operation network timeout for IMAP commands and connects.
pub const DEFAULT_IMAP_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard upper bound on messages fetched per IMAP poll cycle.
pub const MAX_IMAP_BATCH_SIZE: usize = 200;

/// Hard per-message response byte cap (`1 MiB`).
pub const MAX_IMAP_MESSAGE_BYTES: usize = 1024 * 1024;

/// Hard cumulative byte cap across a single IMAP poll (`8 MiB`).
pub const MAX_IMAP_POLL_BYTES: usize = 8 * 1024 * 1024;

/// Hard single-line protocol cap (`64 KiB`).
pub const MAX_IMAP_LINE_BYTES: usize = 64 * 1024;

/// Maximum body text snippet fetched per message (`BODY.PEEK[TEXT]<0.8192>`).
pub const MAX_IMAP_BODY_SNIPPET_BYTES: usize = 8192;

const MAX_LITERALS_PER_LINE: usize = 32;
const MAX_UNTAGGED_RESPONSES_PER_CMD: usize = 20_000;
const IMAP_UID_SEARCH_WINDOW: u32 = 2_000;
const MAX_UID_SEARCH_WINDOWS_PER_POLL: usize = 64;
const EMAIL_CAPTURE_TTL_DAYS: i64 = 30;
const IMAP_CURSOR_KIND: &str = "imap";

/// Authentication credentials for an IMAP server.
///
/// Secrets are held in `Zeroizing<String>` and redacted in `Debug` output.
#[derive(Clone)]
pub enum ImapAuth {
    Password {
        username: String,
        password: Zeroizing<String>,
    },
    XOAuth2 {
        username: String,
        access_token: Zeroizing<String>,
    },
}

impl fmt::Debug for ImapAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password { username, .. } => f
                .debug_struct("ImapAuth::Password")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::XOAuth2 { username, .. } => f
                .debug_struct("ImapAuth::XOAuth2")
                .field("username", username)
                .field("access_token", &"[REDACTED]")
                .finish(),
        }
    }
}

impl ImapAuth {
    #[must_use]
    pub fn username(&self) -> &str {
        match self {
            Self::Password { username, .. } | Self::XOAuth2 { username, .. } => username.as_str(),
        }
    }

    pub fn validate(&self) -> Result<(), ConnectorError> {
        match self {
            Self::Password { username, password } => {
                validate_imap_nonempty_safe("username", username)?;
                validate_imap_nonempty_safe("password", password.as_str())?;
            }
            Self::XOAuth2 {
                username,
                access_token,
            } => {
                validate_imap_nonempty_safe("username", username)?;
                validate_imap_nonempty_safe("access_token", access_token.as_str())?;
                if username.as_bytes().contains(&0x01) || access_token.as_bytes().contains(&0x01) {
                    return Err(ConnectorError::InvalidConfig(
                        "XOAUTH2 credentials must not contain SOH (0x01) control bytes".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Configuration for the read-only async IMAP poller.
///
/// Covers Gmail, Outlook/M365, iCloud, Fastmail (via implicit TLS on port 993) and
/// local Proton Mail Bridge (`127.0.0.1:1143` with `allow_insecure_loopback: true`).
#[derive(Clone)]
pub struct ImapConfig {
    pub source: IngestSourceConfig,
    pub host: String,
    pub port: u16,
    pub mailbox: String,
    pub auth: ImapAuth,
    pub allow_insecure_loopback: bool,
    pub max_messages_per_poll: usize,
    pub timeout: Duration,
    pub max_message_bytes: usize,
    pub max_poll_bytes: usize,
    /// Only public hosts, resolved to public addresses only, over implicit TLS (Issue #13a). Set
    /// for mailboxes the web app adds; only `config.toml` may name a loopback bridge.
    pub public_only: bool,
}

impl fmt::Debug for ImapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapConfig")
            .field("source", &self.source)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("mailbox", &self.mailbox)
            .field("auth", &self.auth)
            .field("allow_insecure_loopback", &self.allow_insecure_loopback)
            .field("max_messages_per_poll", &self.max_messages_per_poll)
            .field("timeout", &self.timeout)
            .field("max_message_bytes", &self.max_message_bytes)
            .field("max_poll_bytes", &self.max_poll_bytes)
            .field("public_only", &self.public_only)
            .finish()
    }
}

impl ImapConfig {
    /// Creates a validated IMAP configuration using implicit TLS by default.
    pub fn new(
        source: IngestSourceConfig,
        host: impl Into<String>,
        port: u16,
        mailbox: impl Into<String>,
        auth: ImapAuth,
    ) -> Result<Self, ConnectorError> {
        let cfg = Self {
            source,
            host: host.into(),
            port,
            mailbox: mailbox.into(),
            auth,
            allow_insecure_loopback: false,
            max_messages_per_poll: MAX_IMAP_BATCH_SIZE,
            timeout: DEFAULT_IMAP_TIMEOUT,
            max_message_bytes: MAX_IMAP_MESSAGE_BYTES,
            max_poll_bytes: MAX_IMAP_POLL_BYTES,
            public_only: false,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Restricts the server to a public host over implicit TLS ([`crate::netguard`]), checked
    /// now, on [`Self::validate`] and at every connection, where only public addresses of the
    /// name are connected to.
    pub fn with_public_only(mut self) -> Result<Self, ConnectorError> {
        self.public_only = true;
        self.validate()?;
        Ok(self)
    }

    /// Enables plaintext TCP for strict loopback hosts only (e.g. local Proton Mail Bridge
    /// on `127.0.0.1:1143`). Non-loopback hosts are rejected on validation / poller creation.
    #[must_use]
    pub const fn with_allow_insecure_loopback(mut self, allow: bool) -> Self {
        self.allow_insecure_loopback = allow;
        self
    }

    #[must_use]
    pub fn with_max_messages_per_poll(mut self, max_messages: usize) -> Self {
        self.max_messages_per_poll = max_messages.clamp(1, MAX_IMAP_BATCH_SIZE);
        self
    }

    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_max_message_bytes(mut self, max_message_bytes: usize) -> Self {
        self.max_message_bytes = max_message_bytes.clamp(1, MAX_IMAP_MESSAGE_BYTES);
        self
    }

    #[must_use]
    pub fn with_max_poll_bytes(mut self, max_poll_bytes: usize) -> Self {
        self.max_poll_bytes = max_poll_bytes.clamp(1, MAX_IMAP_POLL_BYTES);
        self
    }

    /// Validates all host, TLS, mailbox, credential, and bound invariants.
    pub fn validate(&self) -> Result<(), ConnectorError> {
        self.source.validate()?;
        validate_imap_host_and_tls(&self.host, self.port, self.allow_insecure_loopback)?;
        if self.public_only
            && (self.allow_insecure_loopback || !crate::netguard::is_public_host_str(&self.host))
        {
            return Err(ConnectorError::InvalidConfig(
                "IMAP host must be a public internet host reached over TLS".to_owned(),
            ));
        }
        validate_imap_nonempty_safe("mailbox", &self.mailbox)?;
        self.auth.validate()?;
        if self.timeout.is_zero() {
            return Err(ConnectorError::InvalidConfig(
                "IMAP timeout must be greater than zero".to_owned(),
            ));
        }
        if self.max_message_bytes == 0 || self.max_message_bytes > MAX_IMAP_MESSAGE_BYTES {
            return Err(ConnectorError::InvalidConfig(format!(
                "IMAP max_message_bytes must be between 1 and {MAX_IMAP_MESSAGE_BYTES}"
            )));
        }
        if self.max_poll_bytes == 0 || self.max_poll_bytes > MAX_IMAP_POLL_BYTES {
            return Err(ConnectorError::InvalidConfig(format!(
                "IMAP max_poll_bytes must be between 1 and {MAX_IMAP_POLL_BYTES}"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ImapCursorPayload {
    kind: String,
    scope_hash: String,
    mailbox: String,
    uid_validity: u32,
    last_uid: u32,
}

/// Read-only async IMAP poller backed by `IngestSink` and `SyncCursorStore`.
pub struct ImapPoller<S: IngestStore + SyncCursorStore> {
    config: ImapConfig,
    normalized_host: String,
    scope_hash: String,
    sink: Arc<IngestSink<S>>,
}

impl<S: IngestStore + SyncCursorStore> fmt::Debug for ImapPoller<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapPoller")
            .field("config", &self.config)
            .finish()
    }
}

impl<S: IngestStore + SyncCursorStore> ImapPoller<S> {
    pub fn new(config: ImapConfig, sink: Arc<IngestSink<S>>) -> Result<Self, ConnectorError> {
        config.validate()?;
        let normalized_host = normalize_host_for_connect(&config.host);
        let scope_hash = cursor_scope_hash(
            IMAP_CURSOR_KIND,
            &format!(
                "{}\0{}\0{}\0{}",
                normalized_host.to_ascii_lowercase(),
                config.port,
                config.auth.username(),
                config.mailbox
            ),
        );
        Ok(Self {
            config,
            normalized_host,
            scope_hash,
            sink,
        })
    }

    /// Executes one strictly read-only IMAP poll cycle:
    /// 1. Connects via implicit TLS (`imaps`) or explicitly permitted loopback TCP.
    /// 2. Authenticates via `LOGIN` or `AUTHENTICATE XOAUTH2`.
    /// 3. Opens the configured mailbox read-only via `EXAMINE` (never `SELECT`).
    /// 4. Compares `UIDVALIDITY` and `scope_hash` against `sync_cursors`:
    ///    - Matching cursor: `UID SEARCH UID <last_uid+1>:*` (bounded by `max_messages_per_poll`).
    ///    - Missing/mismatched cursor or `UIDVALIDITY` rollover: `UID SEARCH ALL`, taking the
    ///      most recent bounded batch (`<= MAX_IMAP_BATCH_SIZE`).
    /// 5. Fetches metadata + bounded body snippet via `BODY.PEEK[...]` so `\Seen` is never mutated.
    /// 6. Persists `RawCapture` records under `DomainTag::Email` + `TrustTaint::UntrustedExternal`
    ///    and advances `last_uid` in `sync_cursors` only after clean batch ingestion.
    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        if !self.config.source.enabled {
            return Err(ConnectorError::SourceDisabled(
                self.config.source.slug.clone(),
            ));
        }

        // Re-validate security invariants before opening any network socket.
        self.config.validate()?;

        let store = self.sink.store();
        let existing_cursor_row = store.get_sync_cursor(&self.config.source.slug).await?;
        let existing_cursor = existing_cursor_row.and_then(|row| {
            let parsed = serde_json::from_str::<ImapCursorPayload>(&row.cursor).ok()?;
            if parsed.kind == IMAP_CURSOR_KIND
                && parsed.scope_hash == self.scope_hash
                && parsed.mailbox == self.config.mailbox
            {
                Some(parsed)
            } else {
                None
            }
        });

        let mut conn = ImapConn::connect(
            &self.normalized_host,
            self.config.port,
            self.config.allow_insecure_loopback,
            self.config.public_only,
            self.config.timeout,
            self.config.max_message_bytes,
            self.config.max_poll_bytes,
        )
        .await?;

        let greeting = conn.read_greeting().await?;
        if greeting != GreetingKind::Preauth {
            conn.authenticate(&self.config.auth).await?;
        }

        let examined = conn.examine(&self.config.mailbox).await?;
        let batch_limit = self.config.max_messages_per_poll.clamp(1, MAX_IMAP_BATCH_SIZE);
        let now = Utc::now();

        let matched_last_uid = existing_cursor.and_then(|cursor| {
            if cursor.uid_validity == examined.uid_validity && cursor.last_uid > 0 {
                Some(cursor.last_uid)
            } else {
                None
            }
        });

        let mut empty_scan_cursor = matched_last_uid.unwrap_or(0);
        let target_uids = match matched_last_uid {
            Some(last_uid) => {
                if let Some(next_uid) = last_uid.checked_add(1) {
                    let upper_bound = match examined.uid_next {
                        Some(uid_next) => uid_next.checked_sub(1),
                        None if examined.exists > 0 => conn
                            .fetch_sequence_uids(examined.exists, examined.exists)
                            .await?
                            .into_iter()
                            .max(),
                        None => None,
                    };

                    match upper_bound {
                        Some(max_uid) if max_uid >= next_uid => {
                            let mut collected = Vec::new();
                            let mut window_start = next_uid;
                            for _ in 0..MAX_UID_SEARCH_WINDOWS_PER_POLL {
                                if window_start > max_uid || collected.len() >= batch_limit {
                                    break;
                                }
                                let window_end = window_start
                                    .saturating_add(IMAP_UID_SEARCH_WINDOW - 1)
                                    .min(max_uid);
                                let mut found =
                                    conn.uid_search_range(window_start, window_end).await?;
                                found.retain(|&uid| uid > last_uid);
                                collected.extend(found);
                                if collected.is_empty() {
                                    empty_scan_cursor = window_end;
                                }
                                if window_end == u32::MAX {
                                    break;
                                }
                                window_start = window_end + 1;
                            }
                            collected.sort_unstable();
                            collected.dedup();
                            collected.truncate(batch_limit);
                            collected
                        }
                        _ => Vec::new(),
                    }
                } else {
                    Vec::new()
                }
            }
            None => {
                if examined.exists == 0 {
                    Vec::new()
                } else {
                    let batch_u32 = u32::try_from(batch_limit).unwrap_or(u32::MAX);
                    let seq_start = examined
                        .exists
                        .saturating_sub(batch_u32)
                        .saturating_add(1)
                        .max(1);
                    let mut uids = conn
                        .fetch_sequence_uids(seq_start, examined.exists)
                        .await?;
                    uids.sort_unstable();
                    uids.dedup();
                    if uids.len() > batch_limit {
                        uids = uids.split_off(uids.len() - batch_limit);
                    }
                    uids
                }
            }
        };

        if target_uids.is_empty() {
            let _ = conn.logout().await;
            self.save_cursor(examined.uid_validity, empty_scan_cursor, now)
                .await?;
            return Ok(IngestStats::default());
        }

        let fetched = conn.uid_fetch_messages(&target_uids).await?;
        let _ = conn.logout().await;

        let target_set: HashSet<u32> = target_uids.iter().copied().collect();
        let mut seen_uids = HashSet::new();
        let mut items = Vec::with_capacity(fetched.len());
        let mut email_records = Vec::with_capacity(fetched.len());
        let mut parse_errors = Vec::new();
        let mut suppressed = 0usize;

        for msg in fetched {
            if !target_set.contains(&msg.uid) {
                continue;
            }
            if !seen_uids.insert(msg.uid) {
                continue;
            }
            match imap_message_to_ingest_item(
                &self.config.source.slug,
                &self.config.mailbox,
                examined.uid_validity,
                &msg,
                now,
            ) {
                Ok((item, email_record)) => {
                    items.push(item);
                    email_records.push(email_record);
                }
                Err(err_msg) => push_capped_error(&mut parse_errors, &mut suppressed, err_msg),
            }
        }

        let dropped_uids = target_uids.iter().any(|uid| !seen_uids.contains(uid));
        if dropped_uids {
            push_capped_error(
                &mut parse_errors,
                &mut suppressed,
                "IMAP UID FETCH omitted one or more requested UIDs; cursor not advanced".to_owned(),
            );
        }
        finalize_capped_errors(&mut parse_errors, suppressed);

        let mut stats = self
            .sink
            .persist_batch(IngestBatch::new(self.config.source.slug.clone(), items))
            .await;
        if !email_records.is_empty() {
            if let Err(err) = self.sink.store().upsert_emails(&email_records).await {
                stats.errors.push(err.to_string());
            }
        }
        let had_transient_store_errors = !stats.errors.is_empty();
        stats.errors.extend(parse_errors);

        // Advance `last_uid` whenever there were no transient store failures or missing UIDs.
        // Permanent per-message parse/date errors are surfaced in `stats.errors` without
        // stalling `last_uid` on a poison message forever.
        if !had_transient_store_errors && !dropped_uids {
            let max_fetched_uid = target_uids.iter().copied().max().unwrap_or(0);
            let next_last_uid = matched_last_uid
                .map_or(max_fetched_uid, |prev| prev.max(max_fetched_uid));
            self.save_cursor(examined.uid_validity, next_last_uid, now)
                .await?;
        }

        Ok(stats)
    }

    async fn save_cursor(
        &self,
        uid_validity: u32,
        last_uid: u32,
        now: DateTime<Utc>,
    ) -> Result<(), ConnectorError> {
        let cursor_json = serde_json::to_string(&ImapCursorPayload {
            kind: IMAP_CURSOR_KIND.to_owned(),
            scope_hash: self.scope_hash.clone(),
            mailbox: self.config.mailbox.clone(),
            uid_validity,
            last_uid,
        })
        .map_err(|err| ConnectorError::ParseError(format!("cursor encode failed: {err}")))?;

        self.sink
            .store()
            .upsert_sync_cursor(&SyncCursor {
                source_slug: self.config.source.slug.clone(),
                cursor: cursor_json,
                last_synced_at: now,
                updated_at: now,
            })
            .await?;
        Ok(())
    }
}

/// Signs in and opens the mailbox read-only once, storing nothing. For testing a mailbox before it
/// is saved. Errors never contain the password.
pub async fn check_imap_connection(config: &ImapConfig) -> Result<(), ConnectorError> {
    config.validate()?;
    let host = normalize_host_for_connect(&config.host);
    let mut conn = ImapConn::connect(
        &host,
        config.port,
        config.allow_insecure_loopback,
        config.public_only,
        config.timeout,
        config.max_message_bytes,
        config.max_poll_bytes,
    )
    .await?;
    let greeting = conn.read_greeting().await?;
    if greeting != GreetingKind::Preauth {
        conn.authenticate(&config.auth).await?;
    }
    conn.examine(&config.mailbox).await?;
    let _ = conn.logout().await;
    Ok(())
}

// ============================================================================
// Security validation helpers
// ============================================================================

fn validate_imap_nonempty_safe(field: &str, value: &str) -> Result<(), ConnectorError> {
    if value.is_empty() {
        return Err(ConnectorError::InvalidConfig(format!(
            "IMAP {field} must not be empty"
        )));
    }
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'\0') {
        return Err(ConnectorError::InvalidConfig(format!(
            "IMAP {field} must not contain CR, LF, or NUL bytes"
        )));
    }
    Ok(())
}

fn normalize_host_for_connect(raw_host: &str) -> String {
    let trimmed = raw_host.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn is_strict_loopback_imap_host(raw_host: &str) -> bool {
    let unbracketed = normalize_host_for_connect(raw_host);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4 == Ipv4Addr::LOCALHOST,
            IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST,
        };
    }
    unbracketed.eq_ignore_ascii_case("localhost")
}

fn validate_imap_host_and_tls(
    host: &str,
    port: u16,
    allow_insecure_loopback: bool,
) -> Result<(), ConnectorError> {
    if host.is_empty() || host.trim().is_empty() {
        return Err(ConnectorError::InvalidConfig(
            "IMAP host must not be empty".to_owned(),
        ));
    }
    if host
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0' || b.is_ascii_whitespace())
    {
        return Err(ConnectorError::InvalidConfig(
            "IMAP host must not contain CR, LF, NUL, or whitespace".to_owned(),
        ));
    }
    if port == 0 {
        return Err(ConnectorError::InvalidConfig(
            "IMAP port must be non-zero".to_owned(),
        ));
    }

    let is_loopback = is_strict_loopback_imap_host(host);
    if allow_insecure_loopback && !is_loopback {
        return Err(ConnectorError::InvalidConfig(
            "allow_insecure_loopback is only permitted for strict loopback hosts (127.0.0.1, [::1], localhost)".to_owned(),
        ));
    }

    if !allow_insecure_loopback {
        let sni = normalize_host_for_connect(host);
        ServerName::try_from(sni).map_err(|_| {
            ConnectorError::InvalidConfig("IMAP host is not a valid TLS server name".to_owned())
        })?;
    }

    Ok(())
}

fn format_imap_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

// ============================================================================
// Transport stream (implicit TLS via tokio-rustls + webpki-roots, or loopback TCP)
// ============================================================================

enum ImapStream {
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    PlainLoopback(TcpStream),
}

impl AsyncRead for ImapStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::PlainLoopback(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ImapStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::PlainLoopback(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream).poll_flush(cx),
            Self::PlainLoopback(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::PlainLoopback(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

fn build_tls_connector() -> Result<TlsConnector, ConnectorError> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    #[allow(deprecated)]
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let tls_config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| ConnectorError::Imap("failed to initialize TLS protocol versions".to_owned()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(tls_config)))
}

// ============================================================================
// Bounded IMAP protocol client
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GreetingKind {
    Ok,
    Preauth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaggedStatus {
    Ok,
    No,
    Bad,
}

#[derive(Debug, Clone)]
enum LineSegment {
    Text(String),
    Literal(Vec<u8>),
}

#[derive(Debug, Clone)]
struct LogicalLine {
    segments: Vec<LineSegment>,
}

impl LogicalLine {
    fn first_text(&self) -> &str {
        match self.segments.first() {
            Some(LineSegment::Text(s)) => s.as_str(),
            _ => "",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ExamineResult {
    uid_validity: u32,
    uid_next: Option<u32>,
    exists: u32,
}

#[derive(Debug, Clone)]
struct FetchedImapMessage {
    uid: u32,
    internal_date: Option<String>,
    header_bytes: Vec<u8>,
    body_bytes: Vec<u8>,
}

struct ImapConn {
    reader: BufReader<ImapStream>,
    timeout: Duration,
    max_line_bytes: usize,
    max_message_bytes: usize,
    max_poll_bytes: usize,
    total_bytes_read: usize,
    tag_counter: u32,
}

impl ImapConn {
    async fn connect(
        host: &str,
        port: u16,
        allow_insecure_loopback: bool,
        public_only: bool,
        op_timeout: Duration,
        max_message_bytes: usize,
        max_poll_bytes: usize,
    ) -> Result<Self, ConnectorError> {
        let tcp = if public_only {
            if allow_insecure_loopback || !crate::netguard::is_public_host_str(host) {
                return Err(ConnectorError::InvalidConfig(
                    "IMAP host must be a public internet host reached over TLS".to_owned(),
                ));
            }
            // Only the public addresses of the name are connected to, whatever DNS answers now.
            let addrs = timeout(op_timeout, crate::netguard::resolve_public(host, port))
                .await
                .map_err(|_| ConnectorError::Timeout)?
                .map_err(|_| {
                    ConnectorError::Imap("IMAP host has no public address".to_owned())
                })?;
            let tcp = timeout(op_timeout, TcpStream::connect(addrs.as_slice()))
                .await
                .map_err(|_| ConnectorError::Timeout)?
                .map_err(|err| ConnectorError::Imap(format!("TCP connect failed: {err}")))?;
            let peer = tcp
                .peer_addr()
                .map_err(|err| ConnectorError::Imap(format!("failed to read peer address: {err}")))?;
            if !crate::netguard::is_public_ip(peer.ip()) {
                return Err(ConnectorError::Imap(
                    "IMAP peer address is not public".to_owned(),
                ));
            }
            tcp
        } else {
            timeout(op_timeout, TcpStream::connect((host, port)))
                .await
                .map_err(|_| ConnectorError::Timeout)?
                .map_err(|err| ConnectorError::Imap(format!("TCP connect failed: {err}")))?
        };

        let stream = if allow_insecure_loopback {
            if !is_strict_loopback_imap_host(host) {
                return Err(ConnectorError::InvalidConfig(
                    "plaintext IMAP is only permitted for strict loopback hosts".to_owned(),
                ));
            }
            let peer_ip = tcp
                .peer_addr()
                .map_err(|err| ConnectorError::Imap(format!("failed to read peer address: {err}")))?
                .ip();
            if !peer_ip.is_loopback() {
                return Err(ConnectorError::InvalidConfig(
                    "plaintext IMAP refused: connected peer address is not loopback".to_owned(),
                ));
            }
            ImapStream::PlainLoopback(tcp)
        } else {
            let connector = build_tls_connector()?;
            let server_name = ServerName::try_from(host.to_owned()).map_err(|_| {
                ConnectorError::InvalidConfig(
                    "IMAP host is not a valid TLS server name".to_owned(),
                )
            })?;
            let tls_stream = timeout(op_timeout, connector.connect(server_name, tcp))
                .await
                .map_err(|_| ConnectorError::Timeout)?
                .map_err(|err| ConnectorError::Imap(format!("TLS handshake failed: {err}")))?;
            ImapStream::Tls(Box::new(tls_stream))
        };

        Ok(Self {
            reader: BufReader::new(stream),
            timeout: op_timeout,
            max_line_bytes: MAX_IMAP_LINE_BYTES,
            max_message_bytes,
            max_poll_bytes,
            total_bytes_read: 0,
            tag_counter: 0,
        })
    }

    fn next_tag(&mut self) -> String {
        self.tag_counter = self.tag_counter.wrapping_add(1);
        format!("A{:04}", self.tag_counter)
    }

    async fn write_raw_bytes(&mut self, bytes: &[u8]) -> Result<(), ConnectorError> {
        let writer = self.reader.get_mut();
        timeout(self.timeout, async {
            writer.write_all(bytes).await?;
            writer.flush().await
        })
        .await
        .map_err(|_| ConnectorError::Timeout)?
        .map_err(|err| ConnectorError::Imap(format!("IMAP write failed: {err}")))
    }

    async fn read_line_bounded(
        &mut self,
        response_bytes: &mut usize,
        response_cap: usize,
    ) -> Result<String, ConnectorError> {
        let mut buf = Vec::new();
        let line_cap = self.max_line_bytes.min(response_cap);

        loop {
            let available = timeout(self.timeout, self.reader.fill_buf())
                .await
                .map_err(|_| ConnectorError::Timeout)?
                .map_err(|err| ConnectorError::Imap(format!("IMAP read failed: {err}")))?;

            if available.is_empty() {
                return Err(ConnectorError::Imap(
                    "IMAP server closed connection unexpectedly".to_owned(),
                ));
            }

            let newline_pos = available.iter().position(|&b| b == b'\n');
            let take = newline_pos.map_or(available.len(), |pos| pos + 1);

            let next_line_len = buf.len().saturating_add(take);
            if next_line_len > line_cap {
                return Err(ConnectorError::PayloadTooLarge {
                    size: next_line_len,
                    max_bytes: line_cap,
                });
            }

            let next_resp_len = response_bytes.saturating_add(take);
            if next_resp_len > response_cap {
                return Err(ConnectorError::PayloadTooLarge {
                    size: next_resp_len,
                    max_bytes: response_cap,
                });
            }

            let next_total = self.total_bytes_read.saturating_add(take);
            if next_total > self.max_poll_bytes {
                return Err(ConnectorError::PayloadTooLarge {
                    size: next_total,
                    max_bytes: self.max_poll_bytes,
                });
            }

            buf.extend_from_slice(&available[..take]);
            self.reader.consume(take);
            *response_bytes = next_resp_len;
            self.total_bytes_read = next_total;

            if newline_pos.is_some() {
                break;
            }
        }

        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }

        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    async fn read_exact_bounded(
        &mut self,
        len: usize,
        response_bytes: &mut usize,
        response_cap: usize,
    ) -> Result<Vec<u8>, ConnectorError> {
        let next_resp_len = response_bytes.saturating_add(len);
        if next_resp_len > response_cap {
            return Err(ConnectorError::PayloadTooLarge {
                size: next_resp_len,
                max_bytes: response_cap,
            });
        }
        let next_total = self.total_bytes_read.saturating_add(len);
        if next_total > self.max_poll_bytes {
            return Err(ConnectorError::PayloadTooLarge {
                size: next_total,
                max_bytes: self.max_poll_bytes,
            });
        }

        let mut data = vec![0u8; len];
        if len > 0 {
            timeout(self.timeout, self.reader.read_exact(&mut data))
                .await
                .map_err(|_| ConnectorError::Timeout)?
                .map_err(|err| ConnectorError::Imap(format!("IMAP literal read failed: {err}")))?;
        }
        *response_bytes = next_resp_len;
        self.total_bytes_read = next_total;
        Ok(data)
    }

    async fn read_logical_line(&mut self) -> Result<LogicalLine, ConnectorError> {
        let response_cap = self.max_message_bytes;
        let mut response_bytes = 0usize;
        let mut segments = Vec::new();
        let mut literal_count = 0usize;

        let mut current = self
            .read_line_bounded(&mut response_bytes, response_cap)
            .await?;

        loop {
            if let Some((prefix, literal_len)) = parse_trailing_literal_len(&current) {
                literal_count += 1;
                if literal_count > MAX_LITERALS_PER_LINE {
                    return Err(ConnectorError::ParseError(
                        "IMAP response exceeded maximum literals per line".to_owned(),
                    ));
                }
                segments.push(LineSegment::Text(prefix.to_owned()));
                let literal = self
                    .read_exact_bounded(literal_len, &mut response_bytes, response_cap)
                    .await?;
                segments.push(LineSegment::Literal(literal));
                current = self
                    .read_line_bounded(&mut response_bytes, response_cap)
                    .await?;
            } else {
                segments.push(LineSegment::Text(current));
                break;
            }
        }

        Ok(LogicalLine { segments })
    }

    async fn read_greeting(&mut self) -> Result<GreetingKind, ConnectorError> {
        let line = self.read_logical_line().await?;
        let text = line.first_text().trim_start();
        if starts_with_ignore_ascii_case(text, "* OK") {
            Ok(GreetingKind::Ok)
        } else if starts_with_ignore_ascii_case(text, "* PREAUTH") {
            Ok(GreetingKind::Preauth)
        } else {
            Err(ConnectorError::Imap(
                "IMAP server did not send an OK or PREAUTH greeting".to_owned(),
            ))
        }
    }

    async fn run_command(
        &mut self,
        command_body: &str,
    ) -> Result<(TaggedStatus, Vec<LogicalLine>), ConnectorError> {
        let tag = self.next_tag();
        let wire = format!("{tag} {command_body}\r\n");
        self.write_raw_bytes(wire.as_bytes()).await?;
        self.read_until_tagged(&tag).await
    }

    async fn read_until_tagged(
        &mut self,
        tag: &str,
    ) -> Result<(TaggedStatus, Vec<LogicalLine>), ConnectorError> {
        let mut untagged = Vec::new();
        for _ in 0..MAX_UNTAGGED_RESPONSES_PER_CMD {
            let line = self.read_logical_line().await?;
            if let Some(status) = parse_tagged_status(line.first_text(), tag) {
                return Ok((status, untagged));
            }
            untagged.push(line);
        }
        Err(ConnectorError::ParseError(
            "IMAP command exceeded maximum untagged response lines".to_owned(),
        ))
    }

    async fn authenticate(&mut self, auth: &ImapAuth) -> Result<(), ConnectorError> {
        let tag = self.next_tag();
        match auth {
            ImapAuth::Password { username, password } => {
                let quoted_user = format_imap_quoted(username);
                let quoted_pass = Zeroizing::new(format_imap_quoted(password.as_str()));
                let wire = Zeroizing::new(format!(
                    "{tag} LOGIN {quoted_user} {}\r\n",
                    quoted_pass.as_str()
                ));
                self.write_raw_bytes(wire.as_bytes()).await?;
                let (status, _) = self.read_until_tagged(&tag).await?;
                match status {
                    TaggedStatus::Ok => Ok(()),
                    TaggedStatus::No | TaggedStatus::Bad => Err(ConnectorError::Unauthorized),
                }
            }
            ImapAuth::XOAuth2 {
                username,
                access_token,
            } => {
                let mut sasl = Zeroizing::new(Vec::with_capacity(
                    username.len() + access_token.len() + 24,
                ));
                sasl.extend_from_slice(b"user=");
                sasl.extend_from_slice(username.as_bytes());
                sasl.push(0x01);
                sasl.extend_from_slice(b"auth=Bearer ");
                sasl.extend_from_slice(access_token.as_bytes());
                sasl.push(0x01);
                sasl.push(0x01);

                let encoded = Zeroizing::new(base64_encode_standard(&sasl));
                let wire = Zeroizing::new(format!(
                    "{tag} AUTHENTICATE XOAUTH2 {}\r\n",
                    encoded.as_str()
                ));
                self.write_raw_bytes(wire.as_bytes()).await?;

                for _ in 0..MAX_UNTAGGED_RESPONSES_PER_CMD {
                    let line = self.read_logical_line().await?;
                    let first = line.first_text();
                    if let Some(status) = parse_tagged_status(first, &tag) {
                        return match status {
                            TaggedStatus::Ok => Ok(()),
                            TaggedStatus::No | TaggedStatus::Bad => {
                                Err(ConnectorError::Unauthorized)
                            }
                        };
                    }
                    if first.starts_with("+ ") || first == "+" {
                        // RFC / Google XOAUTH2 error challenge: respond with empty line so the
                        // server finishes with `<tag> NO`, then reject as Unauthorized.
                        self.write_raw_bytes(b"\r\n").await?;
                    }
                }
                Err(ConnectorError::Unauthorized)
            }
        }
    }

    async fn examine(&mut self, mailbox: &str) -> Result<ExamineResult, ConnectorError> {
        let quoted_mailbox = format_imap_quoted(mailbox);
        let (status, lines) = self.run_command(&format!("EXAMINE {quoted_mailbox}")).await?;
        if status != TaggedStatus::Ok {
            return Err(ConnectorError::Imap(
                "IMAP EXAMINE failed for configured mailbox".to_owned(),
            ));
        }

        let mut uid_validity: Option<u32> = None;
        let mut uid_next: Option<u32> = None;
        let mut exists: u32 = 0;

        for line in &lines {
            let text = line.first_text();
            if let Some(val) = extract_bracketed_u32(text, "UIDVALIDITY") {
                if val > 0 {
                    uid_validity = Some(val);
                }
            }
            if let Some(val) = extract_bracketed_u32(text, "UIDNEXT") {
                if val > 0 {
                    uid_next = Some(val);
                }
            }
            if let Some(val) = parse_exists_count(text) {
                exists = val;
            }
        }

        let uid_validity = uid_validity.ok_or_else(|| {
            ConnectorError::ParseError("IMAP EXAMINE response missing UIDVALIDITY".to_owned())
        })?;

        Ok(ExamineResult {
            uid_validity,
            uid_next,
            exists,
        })
    }

    async fn fetch_sequence_uids(
        &mut self,
        seq_start: u32,
        seq_end: u32,
    ) -> Result<Vec<u32>, ConnectorError> {
        let (status, lines) = self
            .run_command(&format!("FETCH {seq_start}:{seq_end} (UID)"))
            .await?;
        if status != TaggedStatus::Ok {
            return Err(ConnectorError::Imap(
                "IMAP sequence FETCH (UID) failed".to_owned(),
            ));
        }
        let mut uids = Vec::new();
        for line in &lines {
            if let Some(msg) = parse_fetch_response(line) {
                uids.push(msg.uid);
            }
        }
        Ok(uids)
    }

    async fn uid_search_range(
        &mut self,
        start_uid: u32,
        end_uid: u32,
    ) -> Result<Vec<u32>, ConnectorError> {
        let (status, lines) = self
            .run_command(&format!("UID SEARCH UID {start_uid}:{end_uid}"))
            .await?;
        if status != TaggedStatus::Ok {
            return Err(ConnectorError::Imap(
                "IMAP windowed UID SEARCH failed".to_owned(),
            ));
        }
        Ok(parse_search_uids(&lines))
    }

    async fn uid_fetch_messages(
        &mut self,
        uids: &[u32],
    ) -> Result<Vec<FetchedImapMessage>, ConnectorError> {
        let uid_set = format_uid_sequence_set(uids);
        let cmd = format!(
            "UID FETCH {uid_set} (UID INTERNALDATE BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE MESSAGE-ID CONTENT-TYPE CONTENT-TRANSFER-ENCODING)] BODY.PEEK[TEXT]<0.{MAX_IMAP_BODY_SNIPPET_BYTES}>)"
        );
        let (status, lines) = self.run_command(&cmd).await?;
        if status != TaggedStatus::Ok {
            return Err(ConnectorError::Imap("IMAP UID FETCH failed".to_owned()));
        }

        let mut messages = Vec::new();
        for line in lines {
            if let Some(msg) = parse_fetch_response(&line) {
                messages.push(msg);
            }
        }
        Ok(messages)
    }

    async fn logout(&mut self) -> Result<(), ConnectorError> {
        let _ = self.run_command("LOGOUT").await;
        Ok(())
    }
}

// ============================================================================
// IMAP wire parsers
// ============================================================================

fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn parse_trailing_literal_len(line: &str) -> Option<(&str, usize)> {
    let without_brace = line.strip_suffix('}')?;
    let open_idx = without_brace.rfind('{')?;
    let digits_part = &without_brace[open_idx + 1..];
    let digits = digits_part.strip_suffix('+').unwrap_or(digits_part);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let len = digits.parse::<usize>().ok()?;
    Some((&line[..open_idx], len))
}

fn parse_tagged_status(line: &str, tag: &str) -> Option<TaggedStatus> {
    let rest = line.strip_prefix(tag)?;
    let rest = rest.strip_prefix(' ')?;
    let status_word = rest.split_ascii_whitespace().next()?;
    if status_word.eq_ignore_ascii_case("OK") {
        Some(TaggedStatus::Ok)
    } else if status_word.eq_ignore_ascii_case("NO") {
        Some(TaggedStatus::No)
    } else if status_word.eq_ignore_ascii_case("BAD") {
        Some(TaggedStatus::Bad)
    } else {
        None
    }
}

fn extract_bracketed_u32(line: &str, key: &str) -> Option<u32> {
    let open = line.find('[')?;
    let rest = &line[open + 1..];
    let close = rest.find(']')?;
    let inside = rest[..close].trim();
    let mut parts = inside.split_ascii_whitespace();
    let name = parts.next()?;
    if !name.eq_ignore_ascii_case(key) {
        return None;
    }
    parts.next()?.parse::<u32>().ok()
}

fn parse_exists_count(line: &str) -> Option<u32> {
    let rest = line.trim().strip_prefix('*')?.trim_start();
    let mut parts = rest.split_ascii_whitespace();
    let count = parts.next()?.parse::<u32>().ok()?;
    let keyword = parts.next()?;
    if keyword.eq_ignore_ascii_case("EXISTS") {
        Some(count)
    } else {
        None
    }
}

fn parse_search_uids(lines: &[LogicalLine]) -> Vec<u32> {
    let mut uids = Vec::new();
    for line in lines {
        let text = line.first_text().trim();
        let Some(rest) = text.strip_prefix('*').map(str::trim_start) else {
            continue;
        };
        if !starts_with_ignore_ascii_case(rest, "SEARCH") {
            continue;
        }
        let after = &rest["SEARCH".len()..];
        if !after.is_empty() && !after.starts_with(' ') {
            continue;
        }
        for token in after.split_ascii_whitespace() {
            if let Ok(uid) = token.parse::<u32>() {
                if uid > 0 {
                    uids.push(uid);
                }
            }
        }
    }
    uids
}

fn format_uid_sequence_set(uids: &[u32]) -> String {
    if uids.is_empty() {
        return String::new();
    }
    let mut parts = Vec::new();
    let mut start = uids[0];
    let mut prev = uids[0];
    for &uid in &uids[1..] {
        if uid == prev.saturating_add(1) {
            prev = uid;
        } else {
            if start == prev {
                parts.push(start.to_string());
            } else {
                parts.push(format!("{start}:{prev}"));
            }
            start = uid;
            prev = uid;
        }
    }
    if start == prev {
        parts.push(start.to_string());
    } else {
        parts.push(format!("{start}:{prev}"));
    }
    parts.join(",")
}

#[derive(Debug)]
enum FetchToken {
    Atom(String),
    Quoted(String),
    Literal(Vec<u8>),
    LParen,
    RParen,
}

fn tokenize_fetch_segments(segments: &[LineSegment]) -> Vec<FetchToken> {
    let mut tokens = Vec::new();
    for seg in segments {
        match seg {
            LineSegment::Literal(bytes) => tokens.push(FetchToken::Literal(bytes.clone())),
            LineSegment::Text(text) => tokenize_imap_text(text, &mut tokens),
        }
    }
    tokens
}

fn tokenize_imap_text(text: &str, out: &mut Vec<FetchToken>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\t' | b'\r' | b'\n' => {
                i += 1;
            }
            b'(' => {
                out.push(FetchToken::LParen);
                i += 1;
            }
            b')' => {
                out.push(FetchToken::RParen);
                i += 1;
            }
            b'"' => {
                i += 1;
                let mut s = String::new();
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        s.push(bytes[i + 1] as char);
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        let ch_start = i;
                        i += 1;
                        while i < bytes.len() && (bytes[i] & 0b1100_0000) == 0b1000_0000 {
                            i += 1;
                        }
                        s.push_str(&String::from_utf8_lossy(&bytes[ch_start..i]));
                    }
                }
                out.push(FetchToken::Quoted(s));
            }
            _ => {
                let start = i;
                let mut bracket_depth = 0usize;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == b'[' {
                        bracket_depth += 1;
                        i += 1;
                    } else if b == b']' && bracket_depth > 0 {
                        bracket_depth -= 1;
                        i += 1;
                    } else if bracket_depth == 0
                        && matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b'"')
                    {
                        break;
                    } else {
                        i += 1;
                    }
                }
                let atom = String::from_utf8_lossy(&bytes[start..i]).into_owned();
                if !atom.is_empty() {
                    out.push(FetchToken::Atom(atom));
                }
            }
        }
    }
}

fn parse_fetch_response(line: &LogicalLine) -> Option<FetchedImapMessage> {
    let tokens = tokenize_fetch_segments(&line.segments);
    // Expected prefix: `*` `<seq>` `FETCH` `(` ... `)`
    if tokens.len() < 4 {
        return None;
    }
    match (&tokens[0], &tokens[2], &tokens[3]) {
        (FetchToken::Atom(star), FetchToken::Atom(cmd), FetchToken::LParen)
            if star == "*" && cmd.eq_ignore_ascii_case("FETCH") => {}
        _ => return None,
    }

    let mut uid: Option<u32> = None;
    let mut internal_date: Option<String> = None;
    let mut header_bytes: Vec<u8> = Vec::new();
    let mut body_bytes: Vec<u8> = Vec::new();

    let mut idx = 4usize;
    while idx < tokens.len() {
        match &tokens[idx] {
            FetchToken::RParen => break,
            FetchToken::Atom(key) => {
                let key_upper = key.to_ascii_uppercase();
                idx += 1;
                if idx >= tokens.len() {
                    break;
                }
                if key_upper == "UID" {
                    if let FetchToken::Atom(val) = &tokens[idx] {
                        uid = val.parse::<u32>().ok().filter(|&v| v > 0);
                    }
                    idx += 1;
                } else if key_upper == "INTERNALDATE" {
                    match &tokens[idx] {
                        FetchToken::Quoted(s) | FetchToken::Atom(s)
                            if !s.eq_ignore_ascii_case("NIL") =>
                        {
                            internal_date = Some(s.clone());
                        }
                        _ => {}
                    }
                    idx += 1;
                } else if key_upper.starts_with("BODY[HEADER")
                    || key_upper.starts_with("BODY.PEEK[HEADER")
                {
                    match &tokens[idx] {
                        FetchToken::Literal(bytes) => header_bytes = bytes.clone(),
                        FetchToken::Quoted(s) => header_bytes = s.as_bytes().to_vec(),
                        _ => {}
                    }
                    idx += 1;
                } else if key_upper.starts_with("BODY[TEXT]")
                    || key_upper.starts_with("BODY.PEEK[TEXT]")
                {
                    match &tokens[idx] {
                        FetchToken::Literal(bytes) => body_bytes = bytes.clone(),
                        FetchToken::Quoted(s) => body_bytes = s.as_bytes().to_vec(),
                        _ => {}
                    }
                    idx += 1;
                } else {
                    // Skip unknown attribute value (including nested parenthesized lists like
                    // `FLAGS (...)` or `ENVELOPE (...)`).
                    idx = skip_fetch_value(&tokens, idx);
                }
            }
            _ => {
                idx += 1;
            }
        }
    }

    let uid = uid?;
    Some(FetchedImapMessage {
        uid,
        internal_date,
        header_bytes,
        body_bytes,
    })
}

fn skip_fetch_value(tokens: &[FetchToken], mut idx: usize) -> usize {
    if idx >= tokens.len() {
        return idx;
    }
    if matches!(tokens[idx], FetchToken::LParen) {
        let mut depth = 0usize;
        while idx < tokens.len() {
            match tokens[idx] {
                FetchToken::LParen => depth += 1,
                FetchToken::RParen => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return idx + 1;
                    }
                }
                _ => {}
            }
            idx += 1;
        }
        idx
    } else {
        idx + 1
    }
}

// ============================================================================
// Email header, RFC 2047, timestamp, and RawCapture conversion
// ============================================================================

#[derive(Debug, Default)]
struct ParsedHeaders {
    from: Option<String>,
    to: Option<String>,
    subject: Option<String>,
    date: Option<String>,
    message_id: Option<String>,
}

fn parse_rfc5322_headers(raw_bytes: &[u8]) -> ParsedHeaders {
    let text = String::from_utf8_lossy(raw_bytes);
    let mut unfolded_lines: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && !unfolded_lines.is_empty() {
            if let Some(last) = unfolded_lines.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else {
            unfolded_lines.push(line.to_owned());
        }
    }

    let mut headers = ParsedHeaders::default();
    for line in unfolded_lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case("from") && headers.from.is_none() {
            headers.from = Some(sanitize_header_value(&decode_rfc2047_header(value)));
        } else if name.eq_ignore_ascii_case("to") && headers.to.is_none() {
            headers.to = Some(sanitize_header_value(&decode_rfc2047_header(value)));
        } else if name.eq_ignore_ascii_case("subject") && headers.subject.is_none() {
            headers.subject = Some(sanitize_header_value(&decode_rfc2047_header(value)));
        } else if name.eq_ignore_ascii_case("date") && headers.date.is_none() {
            headers.date = Some(sanitize_header_value(value));
        } else if name.eq_ignore_ascii_case("message-id") && headers.message_id.is_none() {
            headers.message_id = Some(sanitize_header_value(value));
        }
    }
    headers
}

/// Replaces CR, LF, and all other ASCII/Unicode control characters with single spaces
/// so decoded headers cannot inject forged `From:` / `To:` / `Subject:` lines into
/// downstream content or metadata.
fn sanitize_header_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_was_control = false;
    for ch in raw.chars() {
        if ch.is_control() {
            if !prev_was_control {
                out.push(' ');
                prev_was_control = true;
            }
        } else {
            out.push(ch);
            prev_was_control = false;
        }
    }
    out.trim().to_owned()
}

/// Decodes basic RFC 2047 encoded-words (`=?charset?B?...?=` and `=?charset?Q?...?=`)
/// safely without panicking on malformed input.
#[must_use]
pub fn decode_rfc2047_header(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut last_was_encoded = false;

    while let Some(rel_start) = input[cursor..].find("=?") {
        let start = cursor + rel_start;
        let between = &input[cursor..start];
        if let Some((decoded, end)) = try_decode_encoded_word(input, start) {
            // RFC 2047 §6.2: ignore linear whitespace between adjacent encoded-words.
            if !(last_was_encoded && between.bytes().all(|b| b == b' ' || b == b'\t')) {
                out.push_str(between);
            }
            out.push_str(&decoded);
            cursor = end;
            last_was_encoded = true;
        } else {
            out.push_str(between);
            out.push_str("=?");
            cursor = start + 2;
            last_was_encoded = false;
        }
    }

    out.push_str(&input[cursor..]);
    out
}

fn try_decode_encoded_word(input: &str, start: usize) -> Option<(String, usize)> {
    let rest = input.get(start + 2..)?;
    let q1 = rest.find('?')?;
    let charset = &rest[..q1];
    if charset.is_empty() || charset.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }

    let after_q1 = &rest[q1 + 1..];
    let q2 = after_q1.find('?')?;
    let encoding = &after_q1[..q2];
    if encoding.len() != 1 {
        return None;
    }

    let after_q2 = &after_q1[q2 + 1..];
    let end_rel = after_q2.find("?=")?;
    let payload = &after_q2[..end_rel];
    if payload.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }

    let bytes = match encoding.as_bytes()[0] {
        b'B' | b'b' => base64_decode_standard(payload)?,
        b'Q' | b'q' => decode_rfc2047_q(payload)?,
        _ => return None,
    };

    let decoded = if charset.eq_ignore_ascii_case("iso-8859-1")
        || charset.eq_ignore_ascii_case("latin1")
        || charset.eq_ignore_ascii_case("latin-1")
    {
        bytes.into_iter().map(char::from).collect()
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };

    let total_consumed = 2 + q1 + 1 + q2 + 1 + end_rel + 2;
    Some((decoded, start + total_consumed))
}

fn decode_rfc2047_q(payload: &str) -> Option<Vec<u8>> {
    let bytes = payload.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'_' => {
                out.push(b' ');
                i += 1;
            }
            b'=' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_nibble(bytes[i + 1])?;
                let lo = hex_nibble(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn base64_decode_standard(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3])?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return None;
        }
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn parse_imap_internaldate(raw: &str) -> Option<DateTime<Utc>> {
    let trimmed = raw.trim();
    DateTime::parse_from_str(trimmed, "%e-%b-%Y %H:%M:%S %z")
        .or_else(|_| DateTime::parse_from_str(trimmed, "%d-%b-%Y %H:%M:%S %z"))
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

// ---------------------------------------------------------------------------------------------
// MIME body text (Issue #20)
// ---------------------------------------------------------------------------------------------

/// Deepest `multipart/*` nesting followed (`mixed` -> `alternative` -> ... ).
const MAX_MIME_DEPTH: usize = 4;
/// Parts looked at per `multipart/*` body.
const MAX_MIME_PARTS: usize = 64;
/// RFC 2046 caps a boundary at 70 characters; anything much longer is not a boundary.
const MAX_MIME_BOUNDARY_BYTES: usize = 200;
/// Header lines read per header block.
const MAX_MIME_HEADER_LINES: usize = 128;

/// The MIME headers of a message or a body part that decide how to read it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct MimeHeaders {
    /// Lower-case `type/subtype`; empty when there is no `Content-Type` (plain text by default).
    mime_type: String,
    boundary: Option<String>,
    /// Lower-case `charset` parameter.
    charset: Option<String>,
    /// Lower-case `Content-Transfer-Encoding`.
    transfer_encoding: String,
    /// `Content-Disposition: attachment`.
    attachment: bool,
}

fn parse_mime_headers(raw: &[u8]) -> MimeHeaders {
    let text = String::from_utf8_lossy(raw);
    let mut lines: Vec<String> = Vec::new();
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some(last) = lines.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else if lines.len() < MAX_MIME_HEADER_LINES {
            lines.push(line.to_owned());
        } else {
            break;
        }
    }
    let mut headers = MimeHeaders::default();
    for line in &lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("content-type") && headers.mime_type.is_empty() {
            let mut params = value.split(';');
            headers.mime_type = params.next().unwrap_or_default().trim().to_ascii_lowercase();
            for param in params {
                let Some((key, val)) = param.split_once('=') else {
                    continue;
                };
                let val = val.trim();
                let val = val
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(val);
                let key = key.trim();
                if key.eq_ignore_ascii_case("boundary")
                    && !val.is_empty()
                    && val.len() <= MAX_MIME_BOUNDARY_BYTES
                {
                    headers.boundary = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("charset") && !val.is_empty() {
                    headers.charset = Some(val.to_ascii_lowercase());
                }
            }
        } else if name.eq_ignore_ascii_case("content-transfer-encoding") {
            headers.transfer_encoding = value.trim().to_ascii_lowercase();
        } else if name.eq_ignore_ascii_case("content-disposition") {
            headers.attachment = value.trim_start().to_ascii_lowercase().starts_with("attachment");
        }
    }
    headers
}

/// The lines of `bytes` as `(start, end_without_line_break, next_start)`.
fn byte_lines(bytes: &[u8]) -> impl Iterator<Item = (usize, usize, usize)> + '_ {
    let mut pos = 0usize;
    std::iter::from_fn(move || {
        if pos >= bytes.len() {
            return None;
        }
        let start = pos;
        let (end, next) = match bytes[start..].iter().position(|&b| b == b'\n') {
            Some(rel) => (start + rel, start + rel + 1),
            None => (bytes.len(), bytes.len()),
        };
        pos = next;
        let end = if end > start && bytes[end - 1] == b'\r' { end - 1 } else { end };
        Some((start, end, next))
    })
}

/// Splits a body part into its header block and its body at the first empty line. A part whose
/// first line is not a header has no header block.
fn split_mime_part(part: &[u8]) -> (&[u8], &[u8]) {
    for (start, end, next) in byte_lines(part) {
        if start == end {
            return (&part[..start], &part[next..]);
        }
        if start == 0 && !part[start..end].contains(&b':') {
            return (&[], part);
        }
    }
    // Headers only (a part cut short by the fetch limit).
    (part, &[])
}

/// The body parts of a `multipart/*` body, between `--boundary` delimiter lines. The preamble and
/// epilogue are dropped; a last part cut short by the fetch limit runs to the end.
fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delimiter = format!("--{boundary}");
    let delimiter = delimiter.as_bytes();
    let mut parts = Vec::new();
    let mut current: Option<usize> = None;
    for (start, end, next) in byte_lines(body) {
        let line = &body[start..end];
        let Some(rest) = line.strip_prefix(delimiter) else {
            continue;
        };
        let rest = rest.trim_ascii_end();
        let closing = rest == b"--";
        if !rest.is_empty() && !closing {
            continue;
        }
        if let Some(from) = current.take() {
            // The line break before a delimiter belongs to the delimiter.
            let mut to = start.max(from);
            if to > from && body[to - 1] == b'\n' {
                to -= 1;
            }
            if to > from && body[to - 1] == b'\r' {
                to -= 1;
            }
            parts.push(&body[from..to]);
            if parts.len() >= MAX_MIME_PARTS {
                return parts;
            }
        }
        if closing {
            return parts;
        }
        current = Some(next);
    }
    if let Some(from) = current {
        parts.push(&body[from..]);
    }
    parts
}

fn quoted_printable_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        let byte = input[i];
        if byte != b'=' {
            out.push(byte);
            i += 1;
            continue;
        }
        // Soft line break: `=`, optional trailing whitespace, then CRLF or LF.
        let mut j = i + 1;
        while j < input.len() && (input[j] == b' ' || input[j] == b'\t') {
            j += 1;
        }
        if j == input.len() {
            break;
        }
        if input[j] == b'\n' {
            i = j + 1;
            continue;
        }
        if input[j] == b'\r' && input.get(j + 1) == Some(&b'\n') {
            i = j + 2;
            continue;
        }
        match (
            input.get(i + 1).copied().and_then(hex_nibble),
            input.get(i + 2).copied().and_then(hex_nibble),
        ) {
            (Some(hi), Some(lo)) => {
                out.push((hi << 4) | lo);
                i += 3;
            }
            _ => {
                out.push(b'=');
                i += 1;
            }
        }
    }
    out
}

/// Base64 that skips whitespace and any other non-alphabet byte, stops at padding, and keeps the
/// whole bytes of a body cut short mid-group.
fn base64_decode_lenient(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &byte in input {
        if byte == b'=' {
            break;
        }
        let Some(value) = b64_val(byte) else {
            continue;
        };
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF).to_le_bytes()[0]);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// The text of a single (non-multipart) part, transfer-decoded and charset-converted.
fn decode_mime_text(headers: &MimeHeaders, body: &[u8]) -> String {
    let decoded = match headers.transfer_encoding.as_str() {
        "quoted-printable" => quoted_printable_decode(body),
        "base64" => base64_decode_lenient(body),
        _ => body.to_vec(),
    };
    match headers.charset.as_deref() {
        Some("iso-8859-1" | "latin1" | "latin-1" | "windows-1252" | "cp1252") => {
            decoded.into_iter().map(char::from).collect()
        }
        _ => String::from_utf8_lossy(&decoded).into_owned(),
    }
}

fn decode_html_entity(text: &str) -> Option<(char, usize)> {
    let end = truncate_utf8_bytes(text, 12).find(';')?;
    let name = &text[1..end];
    let ch = match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" | "#39" => '\'',
        "nbsp" => ' ',
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            char::from_u32(code).filter(|c| !c.is_control() || c.is_whitespace())?
        }
    };
    Some((ch, end + 1))
}

/// Plain text of an HTML body: tags, comments, `<script>`, `<style>` and `<head>` removed, block
/// tags turned into line breaks, basic entities decoded. Linear in the input.
fn html_to_text(html: &str) -> String {
    const BLOCK_TAGS: [&str; 14] = [
        "br", "p", "div", "tr", "li", "ul", "ol", "table", "h1", "h2", "h3", "h4", "blockquote", "hr",
    ];
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len() / 2);
    let mut i = 0usize;
    while i < html.len() {
        let rest = &html[i..];
        if rest.starts_with('<') {
            let lower_rest = &lower[i..];
            if lower_rest.starts_with("<!--") {
                match lower_rest.find("-->") {
                    Some(rel) => i += rel + 3,
                    None => break,
                }
                continue;
            }
            let name: String = lower_rest[1..]
                .trim_start_matches('/')
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            if !lower_rest.starts_with("</") && matches!(name.as_str(), "script" | "style" | "head") {
                match lower_rest.find(&format!("</{name}")) {
                    Some(rel) => i += rel,
                    None => break,
                }
            }
            match html[i..].find('>') {
                Some(rel) => i += rel + 1,
                None => break,
            }
            if BLOCK_TAGS.contains(&name.as_str()) && !out.ends_with('\n') {
                out.push('\n');
            }
            continue;
        }
        if rest.starts_with('&') {
            if let Some((ch, len)) = decode_html_entity(rest) {
                out.push(ch);
                i += len;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    tidy_text(&out)
}

/// Trims every line, collapses runs of spaces and keeps at most one empty line in a row.
fn tidy_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank_run = 0usize;
    for line in text.lines() {
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.is_empty() {
            blank_run += 1;
            continue;
        }
        if !out.is_empty() {
            out.push_str(if blank_run > 0 { "\n\n" } else { "\n" });
        }
        blank_run = 0;
        out.push_str(&line);
    }
    out
}

#[derive(Default)]
struct FoundText {
    plain: Option<String>,
    html: Option<String>,
}

fn walk_mime(headers: &MimeHeaders, body: &[u8], depth: usize, found: &mut FoundText) {
    if found.plain.is_some() || headers.attachment {
        return;
    }
    if headers.mime_type.starts_with("multipart/") {
        let Some(boundary) = headers.boundary.as_deref().filter(|_| depth < MAX_MIME_DEPTH) else {
            return;
        };
        for part in split_multipart(body, boundary) {
            let (head, part_body) = split_mime_part(part);
            walk_mime(&parse_mime_headers(head), part_body, depth + 1, found);
            if found.plain.is_some() {
                return;
            }
        }
        return;
    }
    match headers.mime_type.as_str() {
        "" | "text/plain" => {
            let text = decode_mime_text(headers, body);
            if !text.trim().is_empty() {
                found.plain = Some(text);
            }
        }
        "text/html" if found.html.is_none() => {
            let text = html_to_text(&decode_mime_text(headers, body));
            if !text.is_empty() {
                found.html = Some(text);
            }
        }
        _ => {}
    }
}

fn starts_with_mime_header(line: &[u8]) -> bool {
    ["content-type:", "content-transfer-encoding:", "content-disposition:"]
        .iter()
        .any(|name| line.len() >= name.len() && line[..name.len()].eq_ignore_ascii_case(name.as_bytes()))
}

/// MIME headers for a body whose message headers were not kept (an older capture, or a server
/// that left them out): a `--boundary` line followed by part headers makes it multipart; part
/// headers right at the start make it a single part. Looks at the first lines only.
fn infer_mime_headers(body: &[u8]) -> Option<(MimeHeaders, &[u8])> {
    let mut lines = byte_lines(body).take(16).filter(|(start, end, _)| start != end);
    let (start, end, _) = lines.next()?;
    let mut first = &body[start..end];
    if starts_with_mime_header(first) {
        let (head, rest) = split_mime_part(&body[start..]);
        return Some((parse_mime_headers(head), rest));
    }
    if first.eq_ignore_ascii_case(b"This is a multi-part message in MIME format.") {
        let (start, end, _) = lines.next()?;
        first = &body[start..end];
    }
    let boundary = first.trim_ascii_end().strip_prefix(b"--")?;
    if boundary.is_empty()
        || boundary.len() > MAX_MIME_BOUNDARY_BYTES
        || boundary.iter().any(u8::is_ascii_whitespace)
    {
        return None;
    }
    let (start, end, _) = lines.next()?;
    if !starts_with_mime_header(&body[start..end]) {
        return None;
    }
    let headers = MimeHeaders {
        mime_type: "multipart/mixed".to_owned(),
        boundary: Some(String::from_utf8_lossy(boundary).into_owned()),
        ..MimeHeaders::default()
    };
    Some((headers, body))
}

fn mime_text_with(headers: &MimeHeaders, body: &[u8]) -> String {
    let mut found = FoundText::default();
    walk_mime(headers, body, 0, &mut found);
    found.plain.or(found.html).unwrap_or_default()
}

/// The readable text of a message body (`BODY[TEXT]`) given its message headers: the first
/// `text/plain` part (following nested `multipart/*` up to [`MAX_MIME_DEPTH`]), else the first
/// `text/html` part as plain text, decoded from quoted-printable or base64. Never panics, linear
/// in the input per nesting level, and at most [`MAX_IMAP_BODY_SNIPPET_BYTES`] bytes.
#[must_use]
pub fn extract_mime_body_text(header_bytes: &[u8], body: &[u8]) -> String {
    let headers = parse_mime_headers(header_bytes);
    // Without a usable `Content-Type` (none fetched, or a multipart one without a boundary), the
    // body itself may still show it is MIME.
    let readable = !headers.mime_type.is_empty()
        && (!headers.mime_type.starts_with("multipart/") || headers.boundary.is_some());
    let text = if readable {
        mime_text_with(&headers, body)
    } else {
        match infer_mime_headers(body) {
            Some((inferred, rest)) => mime_text_with(&inferred, rest),
            None if headers.mime_type.is_empty() => decode_mime_text(&headers, body),
            None => String::new(),
        }
    };
    truncate_utf8_bytes(text.trim(), MAX_IMAP_BODY_SNIPPET_BYTES).to_owned()
}

fn looks_like_raw_html(body: &str) -> bool {
    let trimmed = body.trim_start();
    trimmed.len() >= 5
        && (trimmed
            .get(..14)
            .is_some_and(|p| p.eq_ignore_ascii_case("<!doctype html"))
            || trimmed
                .get(..5)
                .is_some_and(|p| p.eq_ignore_ascii_case("<html")))
}

/// Readable text of a stored email body that still holds raw MIME (a `--boundary` line and part
/// headers, or part headers at its start) or raw HTML (`<!doctype html>` / `<html>`), or `None`
/// when it already looks like plain text.
#[must_use]
pub fn clean_stored_mime_body(body: &str) -> Option<String> {
    if let Some((headers, rest)) = infer_mime_headers(body.as_bytes()) {
        let text = mime_text_with(&headers, rest);
        return Some(truncate_utf8_bytes(text.trim(), MAX_IMAP_BODY_SNIPPET_BYTES).to_owned());
    }
    if looks_like_raw_html(body) {
        let text = html_to_text(body);
        return Some(truncate_utf8_bytes(text.trim(), MAX_IMAP_BODY_SNIPPET_BYTES).to_owned());
    }
    None
}

fn imap_snippet(body: &str) -> String {
    let flat: String = body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if flat.char_indices().nth(MAX_EMAIL_SNIPPET_CHARS).is_none() {
        return flat;
    }
    match flat.char_indices().nth(MAX_EMAIL_SNIPPET_CHARS - 1) {
        None => flat,
        Some((end, _)) => format!("{}…", &flat[..end]),
    }
}

fn imap_message_to_ingest_item(
    source_slug: &str,
    mailbox: &str,
    uid_validity: u32,
    msg: &FetchedImapMessage,
    now: DateTime<Utc>,
) -> Result<(IngestItem, EmailRecord), String> {
    // Deterministic dedup_key over (source_slug, mailbox, uid_validity, uid).
    let canonical_key = format!("{mailbox}\0{uid_validity}\0{}", msg.uid);
    let dedup_key = compute_dedup_key(source_slug, "imap_email", canonical_key.as_bytes());
    let id = deterministic_uuid(&dedup_key);

    let headers = parse_rfc5322_headers(&msg.header_bytes);

    let received_at = if let Some(raw_internal) = msg.internal_date.as_deref() {
        let parsed = parse_imap_internaldate(raw_internal)
            .ok_or_else(|| format!("IMAP skipped UID {} with invalid INTERNALDATE", msg.uid))?;
        validate_timestamp_bounds(parsed)
            .map_err(|_| format!("IMAP skipped UID {} with out-of-range INTERNALDATE", msg.uid))?
    } else if let Some(raw_date) = headers.date.as_deref() {
        let parsed = DateTime::parse_from_rfc2822(raw_date.trim())
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|_| format!("IMAP skipped UID {} with invalid Date header", msg.uid))?;
        validate_timestamp_bounds(parsed)
            .map_err(|_| format!("IMAP skipped UID {} with out-of-range Date header", msg.uid))?
    } else {
        now
    };

    let subject = headers
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("(No subject)");
    let from = headers.from.as_deref().map(str::trim).unwrap_or_default();
    let to = headers.to.as_deref().map(str::trim).unwrap_or_default();
    // Issue #20: the readable text of the body, never its raw MIME structure.
    let body_text = extract_mime_body_text(&msg.header_bytes, &msg.body_bytes);
    let body_trimmed = body_text.as_str();

    let mut content = format!(
        "Subject: {subject}\nFrom: {from}\nTo: {to}\nDate: {}",
        received_at.to_rfc3339()
    );
    if !body_trimmed.is_empty() {
        content.push_str("\n\n");
        content.push_str(body_trimmed);
    }

    let metadata_json = serde_json::to_string(&json!({
        "uid": msg.uid,
        "uid_validity": uid_validity,
        "mailbox": mailbox,
        "message_id": headers.message_id,
        "subject": subject,
        "from": from,
        "to": to,
        "received_at": received_at.to_rfc3339(),
    }))
    .ok();

    let expires_at = now
        .checked_add_signed(ChronoDuration::days(EMAIL_CAPTURE_TTL_DAYS))
        .and_then(|dt| validate_timestamp_bounds(dt).ok())
        .unwrap_or(now);

    let source = format!("imap:{source_slug}");
    let norm_mailbox = {
        let t = mailbox.trim();
        if t.is_empty() { "INBOX" } else { t }
    };
    let email_record = EmailRecord {
        id,
        source: source.clone(),
        external_id: format!("{norm_mailbox}:{uid_validity}:{}", msg.uid),
        // Never copy RFC 5322 Message-ID into `thread_key` (B1): keep `message_id` inside the
        // encrypted payload only.
        thread_key: None,
        message_id: headers.message_id.clone(),
        from: from.to_owned(),
        to: to
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        cc: Vec::new(),
        subject: subject.to_owned(),
        snippet: imap_snippet(body_trimmed),
        body_preview: body_trimmed.to_owned(),
        labels: vec![norm_mailbox.to_owned()],
        account_label: Some(source_slug.to_owned()),
        received_at,
        is_unread: false,
        has_attachment: false,
        trust: TrustTaint::UntrustedExternal,
        updated_at: now,
        deleted_at: None,
    };

    let capture = RawCapture {
        id,
        source,
        content,
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        metadata_json,
        captured_at: received_at,
        expires_at,
        consolidated: false,
    };

    Ok((IngestItem::new(dedup_key, IngestRecord::RawCapture(capture)), email_record))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_source() -> IngestSourceConfig {
        IngestSourceConfig {
            slug: "imap-unit".to_owned(),
            display_name: "IMAP Unit".to_owned(),
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        }
    }

    /// Issue #13a: a mailbox added in the web app (`public_only`) may never name this machine, its
    /// network or a metadata address, nor use the plaintext loopback bridge mode. Fails without the
    /// public-only checks.
    #[tokio::test]
    async fn public_only_imap_refuses_non_public_hosts() {
        let auth = || ImapAuth::Password {
            username: "alice@example.com".to_owned(),
            password: Zeroizing::new("app-password".to_owned()),
        };
        for host in [
            "127.0.0.1",
            "localhost",
            "[::1]",
            "10.1.2.3",
            "192.168.0.10",
            "172.16.5.4",
            "169.254.169.254",
            "100.64.0.9",
            "mail.localhost",
        ] {
            let plain = ImapConfig::new(test_source(), host, 993, "INBOX", auth());
            let Ok(plain) = plain else { continue };
            assert!(plain.clone().with_public_only().is_err(), "{host}");
            // Even a config that skipped `with_public_only`'s check never connects.
            let mut forced = plain;
            forced.public_only = true;
            let err = check_imap_connection(&forced).await.expect_err("refused");
            assert!(matches!(err, ConnectorError::InvalidConfig(_)), "{host}: {err:?}");
        }
        let bridge = ImapConfig::new(test_source(), "127.0.0.1", 1143, "INBOX", auth())
            .expect("bridge")
            .with_allow_insecure_loopback(true);
        assert!(bridge.with_public_only().is_err());
        let gmail = ImapConfig::new(test_source(), "imap.gmail.com", 993, "INBOX", auth())
            .expect("gmail")
            .with_public_only()
            .expect("public host");
        assert!(gmail.public_only);
    }

    #[test]
    fn imap_debug_redacts_password_and_xoauth2_token() {
        let pass_secret = "s3cr3t-app-password-999";
        let cfg_pw = ImapConfig::new(
            test_source(),
            "imap.gmail.com",
            DEFAULT_IMAPS_PORT,
            "INBOX",
            ImapAuth::Password {
                username: "alice@example.com".to_owned(),
                password: Zeroizing::new(pass_secret.to_owned()),
            },
        )
        .expect("valid password config");
        let dbg_pw = format!("{cfg_pw:?}");
        assert!(!dbg_pw.contains(pass_secret));
        assert!(dbg_pw.contains("[REDACTED]"));

        let tok_secret = "ya29.SUPER_SECRET_OAUTH_TOKEN";
        let cfg_oauth = ImapConfig::new(
            test_source(),
            "outlook.office365.com",
            DEFAULT_IMAPS_PORT,
            "INBOX",
            ImapAuth::XOAuth2 {
                username: "alice@example.com".to_owned(),
                access_token: Zeroizing::new(tok_secret.to_owned()),
            },
        )
        .expect("valid oauth config");
        let dbg_oauth = format!("{cfg_oauth:?}");
        assert!(!dbg_oauth.contains(tok_secret));
        assert!(dbg_oauth.contains("[REDACTED]"));
    }

    #[test]
    fn imap_decodes_rfc2047_base64_and_q_headers() {
        assert_eq!(
            decode_rfc2047_header("=?UTF-8?B?SGVsbG8gV29ybGQ=?="),
            "Hello World"
        );
        assert_eq!(
            decode_rfc2047_header("=?UTF-8?Q?Caf=C3=A9_Update?= =?UTF-8?Q?_#42?="),
            "Café Update #42"
        );
        assert_eq!(
            decode_rfc2047_header("Plain =?invalid?= text"),
            "Plain =?invalid?= text"
        );
    }

    const ALT_HEADERS: &str = "From: a@example.com\r\nContent-Type: multipart/alternative;\r\n boundary=\"gwDazufcWIdD=_?:\"\r\n\r\n";

    /// Issue #20 (live dogfood): a multipart/alternative body yields its quoted-printable
    /// `text/plain` part, decoded, with no preamble, delimiter or part header left. Fails
    /// without the extractor (the raw body was stored as is).
    #[test]
    fn multipart_alternative_yields_decoded_quoted_printable_plain_text() {
        let body = "This is a multi-part message in MIME format.\r\n\r\n--gwDazufcWIdD=_?:\r\n\
            Content-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
            Caf=C3=A9 at noon =3D fine, this line is soft-=\r\nbroken.\r\n\
            --gwDazufcWIdD=_?:\r\nContent-Type: text/html; charset=\"utf-8\"\r\n\r\n<p>HTML twin</p>\r\n\
            --gwDazufcWIdD=_?:--\r\nepilogue";
        let text = extract_mime_body_text(ALT_HEADERS.as_bytes(), body.as_bytes());
        assert_eq!(text, "Café at noon = fine, this line is soft-broken.");
    }

    #[test]
    fn base64_plain_part_is_decoded_ignoring_whitespace() {
        let headers = "Content-Type: multipart/alternative; boundary=b1\r\n\r\n";
        // "Hello from base64 ✓" split over lines.
        let body = "--b1\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: BASE64\r\n\r\n\
            SGVsbG8gZnJv\r\nbSBiYXNlNjQg4pyT\r\n--b1--\r\n";
        assert_eq!(extract_mime_body_text(headers.as_bytes(), body.as_bytes()), "Hello from base64 ✓");
        // A single-part base64 message, and a part cut short mid-group by the fetch limit.
        let single = "Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n";
        assert_eq!(extract_mime_body_text(single.as_bytes(), b"SGVsbG8h"), "Hello!");
        assert_eq!(extract_mime_body_text(single.as_bytes(), b"SGVsbG8hIFRo"), "Hello! Th");
    }

    #[test]
    fn html_only_body_falls_back_to_tag_free_text() {
        let headers = "Content-Type: multipart/alternative; boundary=\"zz\"\r\n\r\n";
        let body = "--zz\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
            <html><head><title>T</title><style>p{color:red}</style></head><body><!-- c -->\
            <p>Tom &amp; Jerry &lt;3 &quot;cheese&quot; &#39;n&#39;&nbsp;crackers</p><script>alert(1)</script>\
            <div>Second <b>bold</b> line</div></body></html>\r\n--zz--";
        let text = extract_mime_body_text(headers.as_bytes(), body.as_bytes());
        assert_eq!(text, "Tom & Jerry <3 \"cheese\" 'n' crackers\nSecond bold line");
        let html_single = "Content-Type: text/html\r\n\r\n";
        assert_eq!(extract_mime_body_text(html_single.as_bytes(), b"<b>Hi</b> there"), "Hi there");
    }

    #[test]
    fn nested_mixed_alternative_prefers_plain_and_skips_attachments() {
        let headers = "Content-Type: multipart/mixed; boundary=outer\r\n\r\n";
        let body = "preamble\r\n--outer\r\nContent-Type: multipart/alternative; boundary=\"inner\"\r\n\r\n\
            --inner\r\nContent-Type: text/html\r\n\r\n<p>html version</p>\r\n\
            --inner\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
            Gr=FC=DFe aus Berlin\r\n--inner--\r\n\
            --outer\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=a.txt\r\n\r\nATTACHED\r\n--outer--\r\n";
        assert_eq!(extract_mime_body_text(headers.as_bytes(), body.as_bytes()), "Grüße aus Berlin");
        // An attachment first: the inline text that follows is still found.
        let body = "--outer\r\nContent-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n\
            --outer\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n--outer--";
        assert_eq!(extract_mime_body_text(headers.as_bytes(), body.as_bytes()), "See attached.");
    }

    #[test]
    fn malformed_and_hostile_mime_never_panics_and_stays_bounded() {
        let headers = "Content-Type: multipart/mixed; boundary=x\r\n\r\n";
        // Nested deeper than the limit: nothing past it is read, nothing panics.
        let mut deep = String::new();
        for level in 0..50 {
            deep.push_str(&format!("--x{}\r\nContent-Type: multipart/mixed; boundary=x{}\r\n\r\n", if level == 0 { String::new() } else { level.to_string() }, level + 1));
        }
        deep.push_str("--x50\r\nContent-Type: text/plain\r\n\r\ntoo deep\r\n");
        let text = extract_mime_body_text(headers.as_bytes(), deep.as_bytes());
        assert!(!text.contains("too deep"), "{text}");

        // A huge boundary is not a boundary: the body is not split on it.
        let huge = format!("Content-Type: multipart/mixed; boundary=\"{}\"\r\n\r\n", "b".repeat(10_000));
        let _ = extract_mime_body_text(huge.as_bytes(), b"--bbbb\r\nContent-Type: text/plain\r\n\r\nx");
        // Many delimiter lines: parts are capped, the scan stays linear.
        let many = "--x\r\n".repeat(100_000);
        assert_eq!(extract_mime_body_text(headers.as_bytes(), many.as_bytes()), "");
        // Non-UTF-8 bytes, truncated escapes, unterminated tags and entities.
        let qp = "Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n";
        assert_eq!(extract_mime_body_text(qp.as_bytes(), b"a=ZZ b=4"), "a=ZZ b=4");
        assert_eq!(extract_mime_body_text(qp.as_bytes(), b"tail="), "tail");
        let lossy = extract_mime_body_text(qp.as_bytes(), b"\xff\xfe=FF ok");
        assert!(lossy.ends_with(" ok"), "{lossy}");
        let html = "Content-Type: text/html\r\n\r\n";
        assert_eq!(extract_mime_body_text(html.as_bytes(), b"a &amp b <i unterminated"), "a &amp b");
        assert_eq!(extract_mime_body_text(html.as_bytes(), b"<script>never closed"), "");
        // The 8 KiB cap holds after decoding, on a character boundary.
        let long = format!("{}{}", "é".repeat(MAX_IMAP_BODY_SNIPPET_BYTES), "x");
        let capped = extract_mime_body_text(b"", long.as_bytes());
        assert!(capped.len() <= MAX_IMAP_BODY_SNIPPET_BYTES);
        // A multipart header without a boundary: the body itself shows it, or nothing is kept.
        let no_boundary = "Content-Type: multipart/alternative\r\n\r\n";
        assert_eq!(
            extract_mime_body_text(no_boundary.as_bytes(), b"--q\r\nContent-Type: text/plain\r\n\r\nfound\r\n--q--"),
            "found"
        );
        assert_eq!(extract_mime_body_text(no_boundary.as_bytes(), b"junk"), "");
        // Plain bodies without any MIME header stay exactly as they were.
        assert_eq!(extract_mime_body_text(b"", b"  Just text.\r\n-- \r\nSig "), "Just text.\r\n-- \r\nSig");
    }

    /// Bodies stored before Issue #20 (raw MIME, no `Content-Type` known) clean up too, even when
    /// the fetch limit cut them before the closing delimiter.
    #[test]
    fn stored_raw_mime_bodies_are_cleaned_without_headers() {
        let stored = "This is a multi-part message in MIME format.\n--gwDazufcWIdD=_?:\nContent-Type: text/plain; charset=\"utf-8\"\n\
            Content-Transfer-Encoding: quoted-printable\n\nHi Sam,=0AYour order =E2=80=94 #42 shipped.\n--gwDazufcWIdD=_?:\nContent-Type: text/html\n\n<p>cut sh";
        assert_eq!(
            clean_stored_mime_body(stored).as_deref(),
            Some("Hi Sam,\nYour order — #42 shipped.")
        );
        let single = "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: quoted-printable\n\nSee you =\nsoon";
        assert_eq!(clean_stored_mime_body(single).as_deref(), Some("See you soon"));
        let raw_html = "<!doctype html><html><head><title>News</title><style>body{color:red}</style></head><body><p>Hello &amp;caféééé!</p></body></html>";
        assert_eq!(
            clean_stored_mime_body(raw_html).as_deref(),
            Some("Hello &caféééé!")
        );
        // Implicit text/plain with Content-Transfer-Encoding still decodes quoted-printable.
        let qp_only = "Content-Transfer-Encoding: quoted-printable\r\n\r\n";
        assert_eq!(
            extract_mime_body_text(qp_only.as_bytes(), b"Caf=C3=A9 =\r\ntime"),
            "Café time"
        );
        assert_eq!(clean_stored_mime_body("Just a normal email.\n--\nSig"), None);
        assert_eq!(clean_stored_mime_body("--not-mime\nhello"), None);
        assert_eq!(clean_stored_mime_body(""), None);
    }

    #[test]
    fn uid_sequence_set_compacts_contiguous_ranges() {
        assert_eq!(format_uid_sequence_set(&[1, 2, 3]), "1:3");
        assert_eq!(format_uid_sequence_set(&[1, 3, 4, 5, 9]), "1,3:5,9");
    }
}
