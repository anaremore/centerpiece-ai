use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use core_store::{SyncCursor, SyncCursorStore};
use core_types::{DomainTag, EmailRecord, RawCapture, TrustTaint, MAX_EMAIL_SNIPPET_CHARS};
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;
use zeroize::Zeroizing;

use crate::error::ConnectorError;
use crate::http::{
    build_bearer_header, build_http_client, cursor_scope_hash, finalize_capped_errors,
    map_reqwest_error, push_capped_error, read_bounded_body, redact_url_origin,
    validate_connector_url, DEFAULT_HTTP_TIMEOUT,
};
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};
use crate::webhook::validate_timestamp_bounds;

/// Hard upper bound on messages fetched per JMAP page/request.
pub const MAX_JMAP_BATCH_SIZE: usize = 200;

/// Maximum number of `Email/changes` pages followed in a single poll when `hasMoreChanges == true`.
pub const MAX_JMAP_CHANGES_PAGES: usize = 50;

/// Maximum number of `Email/query` backfill pages followed on `cannotCalculateChanges`.
pub const MAX_JMAP_BACKFILL_PAGES: usize = 100;

/// Overlap subtracted from `last_synced_at` when backfilling after `cannotCalculateChanges`.
const BACKFILL_OVERLAP_SECS: i64 = 3600;

/// Default TTL in days for ingested email raw captures.
const EMAIL_CAPTURE_TTL_DAYS: i64 = 30;

const JMAP_CURSOR_KIND: &str = "jmap";

const JMAP_CAPABILITIES: [&str; 2] = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
];
const JMAP_MAIL_CAPABILITY: &str = "urn:ietf:params:jmap:mail";
const MAX_JMAP_SESSION_BYTES: usize = 256 * 1024;

const EMAIL_GET_PROPERTIES: [&str; 8] = [
    "id",
    "threadId",
    "subject",
    "from",
    "to",
    "receivedAt",
    "preview",
    "hasAttachment",
];

/// Configuration for the JMAP (`RFC 8620` / `RFC 8621`) mail poller.
#[derive(Clone)]
pub struct JmapMailConfig {
    pub source: IngestSourceConfig,
    pub api_url: String,
    pub account_id: String,
    pub bearer_token: Zeroizing<String>,
    pub max_messages_per_poll: usize,
    pub timeout: Duration,
    pub max_payload_bytes: usize,
}

impl fmt::Debug for JmapMailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JmapMailConfig")
            .field("source", &self.source)
            .field("api_url", &redact_url_origin(&self.api_url))
            .field("account_id", &self.account_id)
            .field("bearer_token", &"[REDACTED]")
            .field("max_messages_per_poll", &self.max_messages_per_poll)
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .finish()
    }
}

impl JmapMailConfig {
    pub fn new(
        source: IngestSourceConfig,
        api_url: impl Into<String>,
        account_id: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, ConnectorError> {
        source.validate()?;
        let api_url = api_url.into();
        let _ = validate_connector_url(&api_url, false)?;
        let account_id = account_id.into();
        if account_id.trim().is_empty() {
            return Err(ConnectorError::InvalidConfig(
                "JMAP account_id must not be empty".to_owned(),
            ));
        }
        let token = Zeroizing::new(bearer_token.into());
        let _ = build_bearer_header(token.as_str())?;
        Ok(Self {
            source,
            api_url,
            account_id,
            bearer_token: token,
            max_messages_per_poll: MAX_JMAP_BATCH_SIZE,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
        })
    }

    #[must_use]
    pub fn with_max_messages_per_poll(mut self, max_messages: usize) -> Self {
        self.max_messages_per_poll = max_messages.clamp(1, MAX_JMAP_BATCH_SIZE);
        self
    }

    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_max_payload_bytes(mut self, max_payload_bytes: usize) -> Self {
        self.max_payload_bytes = max_payload_bytes;
        self
    }
}

/// Session-discovery configuration for JMAP (`RFC 8620` §2).
///
/// Resolves `apiUrl` and `primaryAccounts["urn:ietf:params:jmap:mail"]` lazily on first poll so
/// configuration validation never performs network I/O.
#[derive(Clone)]
pub struct JmapSessionConfig {
    pub source: IngestSourceConfig,
    pub session_url: String,
    pub bearer_token: Zeroizing<String>,
    pub max_messages_per_poll: usize,
    pub timeout: Duration,
    pub max_payload_bytes: usize,
}

impl fmt::Debug for JmapSessionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JmapSessionConfig")
            .field("source", &self.source)
            .field("session_url", &redact_url_origin(&self.session_url))
            .field("bearer_token", &"[REDACTED]")
            .field("max_messages_per_poll", &self.max_messages_per_poll)
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .finish()
    }
}

impl JmapSessionConfig {
    pub fn new(
        source: IngestSourceConfig,
        session_url: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, ConnectorError> {
        let cfg = Self {
            source,
            session_url: session_url.into(),
            bearer_token: Zeroizing::new(bearer_token.into()),
            max_messages_per_poll: MAX_JMAP_BATCH_SIZE,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConnectorError> {
        self.source.validate()?;
        let _ = validate_connector_url(&self.session_url, false)?;
        let _ = build_bearer_header(self.bearer_token.as_str())?;
        Ok(())
    }

    #[must_use]
    pub fn with_max_messages_per_poll(mut self, max_messages: usize) -> Self {
        self.max_messages_per_poll = max_messages.clamp(1, MAX_JMAP_BATCH_SIZE);
        self
    }

    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_max_payload_bytes(mut self, max_payload_bytes: usize) -> Self {
        self.max_payload_bytes = max_payload_bytes;
        self
    }
}

#[derive(Debug, Deserialize)]
struct JmapSessionDocument {
    #[serde(rename = "apiUrl")]
    api_url: String,
    #[serde(rename = "primaryAccounts", default)]
    primary_accounts: std::collections::BTreeMap<String, String>,
}

/// Parses a JMAP session document and validates that `apiUrl` uses an allowed transport and stays
/// on the same host as `session_url` (preventing bearer token exfiltration or SSRF to arbitrary
/// hosts/internal IPs).
fn parse_and_validate_jmap_session(
    session_url: &Url,
    body: &[u8],
) -> Result<(String, String), ConnectorError> {
    let doc: JmapSessionDocument = serde_json::from_slice(body).map_err(|_| {
        ConnectorError::ParseError("invalid JMAP session document JSON".to_owned())
    })?;

    let (parsed_api_url, _) = validate_connector_url(&doc.api_url, false)?;
    if parsed_api_url.host() != session_url.host() {
        return Err(ConnectorError::InvalidConfig(
            "JMAP session apiUrl must stay on the same host as session_url".to_owned(),
        ));
    }

    let account_id = doc
        .primary_accounts
        .get(JMAP_MAIL_CAPABILITY)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ConnectorError::ParseError("JMAP session missing primary mail account".to_owned())
        })?
        .to_owned();

    Ok((doc.api_url, account_id))
}

/// JMAP mail poller that discovers `apiUrl` and primary mail `accountId` from a JMAP session URL.
pub struct JmapSessionPoller<S: IngestStore + SyncCursorStore> {
    config: JmapSessionConfig,
    session_url: Url,
    client: reqwest::Client,
    auth_header: HeaderValue,
    sink: Arc<IngestSink<S>>,
    resolved: tokio::sync::Mutex<Option<Arc<JmapMailPoller<S>>>>,
}

impl<S: IngestStore + SyncCursorStore> fmt::Debug for JmapSessionPoller<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JmapSessionPoller")
            .field("config", &self.config)
            .finish()
    }
}

impl<S: IngestStore + SyncCursorStore> JmapSessionPoller<S> {
    pub fn new(
        config: JmapSessionConfig,
        sink: Arc<IngestSink<S>>,
    ) -> Result<Self, ConnectorError> {
        config.validate()?;
        let (session_url, session_is_loopback) =
            validate_connector_url(&config.session_url, false)?;
        let auth_header = build_bearer_header(config.bearer_token.as_str())?;
        let client = build_http_client(session_is_loopback, config.timeout)?;
        Ok(Self {
            config,
            session_url,
            client,
            auth_header,
            sink,
            resolved: tokio::sync::Mutex::new(None),
        })
    }

    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        if !self.config.source.enabled {
            return Err(ConnectorError::SourceDisabled(
                self.config.source.slug.clone(),
            ));
        }
        let poller = self.resolve_poller().await?;
        poller.poll().await
    }

    async fn resolve_poller(&self) -> Result<Arc<JmapMailPoller<S>>, ConnectorError> {
        if let Some(existing) = self.resolved.lock().await.as_ref().cloned() {
            return Ok(existing);
        }

        let response = self
            .client
            .get(self.session_url.clone())
            .header(AUTHORIZATION, self.auth_header.clone())
            .header(ACCEPT, HeaderValue::from_static("application/json"))
            .send()
            .await
            .map_err(|err| map_reqwest_error("JMAP session request failed", err))?;

        let status = response.status();
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(ConnectorError::Unauthorized);
        }
        if !status.is_success() {
            return Err(ConnectorError::Http(format!(
                "JMAP session endpoint returned HTTP {}",
                status.as_u16()
            )));
        }

        let body = read_bounded_body(response, MAX_JMAP_SESSION_BYTES).await?;
        let (api_url, account_id) = parse_and_validate_jmap_session(&self.session_url, &body)?;

        let mail_cfg = JmapMailConfig::new(
            self.config.source.clone(),
            api_url,
            account_id,
            self.config.bearer_token.as_str(),
        )?
        .with_max_messages_per_poll(self.config.max_messages_per_poll)
        .with_timeout(self.config.timeout)
        .with_max_payload_bytes(self.config.max_payload_bytes);

        let poller = Arc::new(JmapMailPoller::new(mail_cfg, Arc::clone(&self.sink))?);
        let mut guard = self.resolved.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        *guard = Some(Arc::clone(&poller));
        Ok(poller)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JmapCursorPayload {
    kind: String,
    scope_hash: String,
    state: String,
}

#[derive(Debug, Deserialize)]
struct JmapResponseEnvelope {
    #[serde(rename = "methodResponses", default)]
    method_responses: Vec<(String, Value, String)>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct JmapEmailAddress {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct JmapEmail {
    id: String,
    #[serde(rename = "threadId", default)]
    thread_id: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    from: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    to: Option<Vec<JmapEmailAddress>>,
    #[serde(rename = "receivedAt", default)]
    received_at: Option<String>,
    #[serde(default)]
    preview: Option<String>,
    #[serde(rename = "hasAttachment", default)]
    has_attachment: bool,
}

#[derive(Debug, Deserialize)]
struct JmapEmailGetResponse {
    #[serde(default)]
    state: String,
    #[serde(default)]
    list: Vec<JmapEmail>,
    #[serde(rename = "notFound", default)]
    not_found: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct JmapEmailChangesResponse {
    #[serde(rename = "newState", default)]
    new_state: String,
    #[serde(rename = "hasMoreChanges", default)]
    has_more_changes: bool,
    #[serde(default)]
    created: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct JmapEmailQueryResponse {
    #[serde(default)]
    ids: Vec<String>,
    #[serde(default)]
    total: Option<usize>,
}

struct QueryPageResult {
    email_state: String,
    query_ids_len: usize,
    query_total: Option<usize>,
    emails: Vec<JmapEmail>,
    dropped_ids: bool,
}

struct ChangesPageResult {
    new_state: String,
    has_more_changes: bool,
    emails: Vec<JmapEmail>,
    dropped_ids: bool,
}

/// JMAP (`RFC 8620`/`8621`) HTTP JSON mail poller backed by `IngestSink` and `SyncCursorStore`.
pub struct JmapMailPoller<S: IngestStore + SyncCursorStore> {
    config: JmapMailConfig,
    api_url: Url,
    scope_hash: String,
    client: reqwest::Client,
    auth_header: HeaderValue,
    sink: Arc<IngestSink<S>>,
}

impl<S: IngestStore + SyncCursorStore> fmt::Debug for JmapMailPoller<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JmapMailPoller")
            .field("config", &self.config)
            .finish()
    }
}

impl<S: IngestStore + SyncCursorStore> JmapMailPoller<S> {
    pub fn new(config: JmapMailConfig, sink: Arc<IngestSink<S>>) -> Result<Self, ConnectorError> {
        config.source.validate()?;
        if config.account_id.trim().is_empty() {
            return Err(ConnectorError::InvalidConfig(
                "JMAP account_id must not be empty".to_owned(),
            ));
        }
        let (api_url, is_loopback) = validate_connector_url(&config.api_url, false)?;
        let scope_hash = cursor_scope_hash(
            JMAP_CURSOR_KIND,
            &format!("{}\0{}", api_url.as_str(), config.account_id),
        );
        let auth_header = build_bearer_header(config.bearer_token.as_str())?;
        let client = build_http_client(is_loopback, config.timeout)?;
        Ok(Self {
            config,
            api_url,
            scope_hash,
            client,
            auth_header,
            sink,
        })
    }

    /// Executes one JMAP poll cycle:
    /// - Initial poll (no matching cursor): `Email/query` + `Email/get`
    /// - Incremental poll (matching cursor): `Email/changes(sinceState)` + `Email/get`,
    ///   following `hasMoreChanges` across bounded pages.
    /// - On `cannotCalculateChanges`: paginates `Email/query(position)` + `Email/get` until
    ///   passing `last_synced_at` (with overlap) or exhausting results, saving the new
    ///   `Email` state only once backfill completes cleanly.
    ///
    /// Persists messages as `RawCapture` under `DomainTag::Email` + `TrustTaint::UntrustedExternal`
    /// and updates `sync_cursors` only after clean ingestion.
    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        if !self.config.source.enabled {
            return Err(ConnectorError::SourceDisabled(
                self.config.source.slug.clone(),
            ));
        }

        let store = self.sink.store();
        let existing_cursor_row = store.get_sync_cursor(&self.config.source.slug).await?;
        let matching_cursor = existing_cursor_row.and_then(|row| {
            let parsed = serde_json::from_str::<JmapCursorPayload>(&row.cursor).ok()?;
            if parsed.kind == JMAP_CURSOR_KIND
                && parsed.scope_hash == self.scope_hash
                && !parsed.state.trim().is_empty()
            {
                Some((parsed.state, row.last_synced_at))
            } else {
                None
            }
        });

        let batch_limit = self.config.max_messages_per_poll.clamp(1, MAX_JMAP_BATCH_SIZE);
        let now = Utc::now();

        match matching_cursor {
            Some((since_state, last_synced_at)) => {
                self.poll_incremental(since_state, last_synced_at, batch_limit, now)
                    .await
            }
            None => self.poll_initial(batch_limit, now).await,
        }
    }

    async fn poll_initial(
        &self,
        batch_limit: usize,
        now: DateTime<Utc>,
    ) -> Result<IngestStats, ConnectorError> {
        let page = self.fetch_query_page(0, batch_limit).await?;
        let (items, email_records, mut parse_errors, mut suppressed) =
            self.build_items(page.emails, batch_limit, now);
        if page.dropped_ids {
            push_capped_error(
                &mut parse_errors,
                &mut suppressed,
                "JMAP Email/get omitted requested message IDs; cursor not advanced".to_owned(),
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
        stats.errors.extend(parse_errors);

        if stats.errors.is_empty() && !page.dropped_ids && !page.email_state.trim().is_empty() {
            self.save_cursor(&page.email_state, now, now).await?;
        }
        Ok(stats)
    }

    async fn poll_incremental(
        &self,
        initial_since_state: String,
        last_synced_at: DateTime<Utc>,
        batch_limit: usize,
        now: DateTime<Utc>,
    ) -> Result<IngestStats, ConnectorError> {
        let mut total_stats = IngestStats::default();
        let mut current_state = initial_since_state;

        for _page_idx in 0..MAX_JMAP_CHANGES_PAGES {
            match self.fetch_changes_page(&current_state, batch_limit).await {
                Ok(page) => {
                    let (items, email_records, mut parse_errors, mut suppressed) =
                        self.build_items(page.emails, batch_limit, now);
                    if page.dropped_ids {
                        push_capped_error(
                            &mut parse_errors,
                            &mut suppressed,
                            "JMAP Email/get omitted or truncated created message IDs; cursor not advanced"
                                .to_owned(),
                        );
                    }
                    finalize_capped_errors(&mut parse_errors, suppressed);

                    let mut page_stats = self
                        .sink
                        .persist_batch(IngestBatch::new(self.config.source.slug.clone(), items))
                        .await;
                    if !email_records.is_empty() {
                        if let Err(err) = self.sink.store().upsert_emails(&email_records).await {
                            page_stats.errors.push(err.to_string());
                        }
                    }
                    page_stats.errors.extend(parse_errors);

                    let page_clean = page_stats.errors.is_empty()
                        && !page.dropped_ids
                        && !page.new_state.trim().is_empty();
                    total_stats.merge(page_stats);

                    if !page_clean {
                        // Do not advance cursor past a partial/errored page.
                        return Ok(total_stats);
                    }

                    let is_final_page = !page.has_more_changes || page.new_state == current_state;
                    // Preserve the previous `last_synced_at` while `has_more_changes == true`
                    // so an interrupted multi-page sync followed by `cannotCalculateChanges`
                    // still backfills all older unfetched mail.
                    let synced_at = if is_final_page { now } else { last_synced_at };
                    self.save_cursor(&page.new_state, synced_at, now).await?;

                    if is_final_page {
                        return Ok(total_stats);
                    }
                    current_state = page.new_state;
                }
                Err(FetchChangesError::CannotCalculateChanges) => {
                    let backfill_stats = self
                        .poll_backfill(last_synced_at, batch_limit, now)
                        .await?;
                    total_stats.merge(backfill_stats);
                    return Ok(total_stats);
                }
                Err(FetchChangesError::Connector(err)) => return Err(err),
            }
        }

        Ok(total_stats)
    }

    async fn poll_backfill(
        &self,
        last_synced_at: DateTime<Utc>,
        batch_limit: usize,
        now: DateTime<Utc>,
    ) -> Result<IngestStats, ConnectorError> {
        let cutoff = last_synced_at - ChronoDuration::seconds(BACKFILL_OVERLAP_SECS);
        let mut total_stats = IngestStats::default();
        let mut snapshot_state: Option<String> = None;
        let mut position: usize = 0;
        let mut completed = false;
        let mut any_dropped = false;

        for _page_idx in 0..MAX_JMAP_BACKFILL_PAGES {
            let page = self.fetch_query_page(position, batch_limit).await?;
            if snapshot_state.is_none() && !page.email_state.trim().is_empty() {
                snapshot_state = Some(page.email_state.clone());
            }
            if page.dropped_ids {
                any_dropped = true;
            }

            let oldest_ts = page
                .emails
                .iter()
                .filter_map(|e| {
                    e.received_at
                        .as_deref()
                        .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
                        .map(|dt| dt.with_timezone(&Utc))
                        .and_then(|dt| validate_timestamp_bounds(dt).ok())
                })
                .min();

            let (items, email_records, mut parse_errors, mut suppressed) =
                self.build_items(page.emails, batch_limit, now);
            if page.dropped_ids {
                push_capped_error(
                    &mut parse_errors,
                    &mut suppressed,
                    "JMAP backfill Email/get omitted requested message IDs".to_owned(),
                );
            }
            finalize_capped_errors(&mut parse_errors, suppressed);

            let mut page_stats = self
                .sink
                .persist_batch(IngestBatch::new(self.config.source.slug.clone(), items))
                .await;
            if !email_records.is_empty() {
                if let Err(err) = self.sink.store().upsert_emails(&email_records).await {
                    page_stats.errors.push(err.to_string());
                }
            }
            page_stats.errors.extend(parse_errors);
            total_stats.merge(page_stats);

            let next_position = position.saturating_add(page.query_ids_len);
            // RFC 8620 §5.5 allows servers to return fewer IDs than `limit`, so only treat
            // results as exhausted when the page is empty or `total` has been reached.
            let exhausted = page.query_ids_len == 0
                || page
                    .query_total
                    .is_some_and(|total| next_position >= total);
            let passed_cutoff = oldest_ts.is_some_and(|ts| ts < cutoff);
            if exhausted || passed_cutoff {
                completed = true;
                break;
            }

            position = next_position;
        }

        if !completed {
            total_stats.errors.push(format!(
                "JMAP backfill reached safety page cap ({MAX_JMAP_BACKFILL_PAGES}); cursor not advanced"
            ));
        }

        if completed && !any_dropped && total_stats.errors.is_empty() {
            if let Some(state) = snapshot_state {
                self.save_cursor(&state, now, now).await?;
            }
        }

        Ok(total_stats)
    }

    fn build_items(
        &self,
        emails: Vec<JmapEmail>,
        batch_limit: usize,
        now: DateTime<Utc>,
    ) -> (Vec<IngestItem>, Vec<EmailRecord>, Vec<String>, usize) {
        let mut items = Vec::new();
        let mut records = Vec::new();
        let mut errors = Vec::new();
        let mut suppressed = 0usize;
        let source_slug = &self.config.source.slug;

        for email in emails.into_iter().take(batch_limit) {
            if email.id.trim().is_empty() {
                push_capped_error(
                    &mut errors,
                    &mut suppressed,
                    "JMAP skipped message with empty id".to_owned(),
                );
                continue;
            }
            match email_to_ingest_item(source_slug, &self.config.account_id, &email, now) {
                Ok((item, record)) => {
                    items.push(item);
                    records.push(record);
                }
                Err(msg) => push_capped_error(&mut errors, &mut suppressed, msg),
            }
        }
        (items, records, errors, suppressed)
    }

    async fn save_cursor(
        &self,
        state: &str,
        last_synced_at: DateTime<Utc>,
        updated_at: DateTime<Utc>,
    ) -> Result<(), ConnectorError> {
        let cursor_json = serde_json::to_string(&JmapCursorPayload {
            kind: JMAP_CURSOR_KIND.to_owned(),
            scope_hash: self.scope_hash.clone(),
            state: state.to_owned(),
        })
        .map_err(|err| ConnectorError::ParseError(format!("cursor encode failed: {err}")))?;

        self.sink
            .store()
            .upsert_sync_cursor(&SyncCursor {
                source_slug: self.config.source.slug.clone(),
                cursor: cursor_json,
                last_synced_at,
                updated_at,
            })
            .await?;
        Ok(())
    }

    async fn send_jmap(&self, body: &Value) -> Result<JmapResponseEnvelope, ConnectorError> {
        let payload = serde_json::to_vec(body)
            .map_err(|err| ConnectorError::ParseError(format!("JMAP encode failed: {err}")))?;

        let response = self
            .client
            .post(self.api_url.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .header(AUTHORIZATION, self.auth_header.clone())
            .body(payload)
            .send()
            .await
            .map_err(|err| map_reqwest_error("JMAP POST request failed", err))?;

        if !response.status().is_success() {
            return Err(ConnectorError::Http(format!(
                "JMAP server returned HTTP {}",
                response.status().as_u16()
            )));
        }

        let bytes = read_bounded_body(response, self.config.max_payload_bytes).await?;
        serde_json::from_slice(&bytes)
            .map_err(|_| ConnectorError::ParseError("JMAP response JSON is malformed".to_owned()))
    }

    async fn fetch_query_page(
        &self,
        position: usize,
        batch_limit: usize,
    ) -> Result<QueryPageResult, ConnectorError> {
        let request = json!({
            "using": JMAP_CAPABILITIES,
            "methodCalls": [
                [
                    "Email/query",
                    {
                        "accountId": self.config.account_id,
                        "sort": [{ "property": "receivedAt", "isAscending": false }],
                        "position": position,
                        "limit": batch_limit
                    },
                    "q1"
                ],
                [
                    "Email/get",
                    {
                        "accountId": self.config.account_id,
                        "#ids": {
                            "resultOf": "q1",
                            "name": "Email/query",
                            "path": "/ids"
                        },
                        "properties": EMAIL_GET_PROPERTIES
                    },
                    "g1"
                ]
            ]
        });

        let envelope = self.send_jmap(&request).await?;
        let mut query_resp: Option<JmapEmailQueryResponse> = None;
        let mut get_resp: Option<JmapEmailGetResponse> = None;

        for (method, args, _call_id) in envelope.method_responses {
            match method.as_str() {
                "error" => {
                    let err_type = args
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    return Err(ConnectorError::Http(format!(
                        "JMAP method error: {err_type}"
                    )));
                }
                "Email/query" => {
                    query_resp = Some(serde_json::from_value(args).map_err(|_| {
                        ConnectorError::ParseError(
                            "JMAP Email/query response is malformed".to_owned(),
                        )
                    })?);
                }
                "Email/get" => {
                    get_resp = Some(serde_json::from_value(args).map_err(|_| {
                        ConnectorError::ParseError(
                            "JMAP Email/get response is malformed".to_owned(),
                        )
                    })?);
                }
                _ => {}
            }
        }

        let query = query_resp.ok_or_else(|| {
            ConnectorError::ParseError("JMAP response missing Email/query result".to_owned())
        })?;
        let get = get_resp.ok_or_else(|| {
            ConnectorError::ParseError("JMAP response missing Email/get result".to_owned())
        })?;

        // SF6: Never fall back to `queryState` as `Email` state.
        if get.state.trim().is_empty() {
            return Err(ConnectorError::ParseError(
                "JMAP Email/get response missing Email state".to_owned(),
            ));
        }

        let returned_ids: HashSet<&str> = get
            .list
            .iter()
            .map(|e| e.id.as_str())
            .chain(get.not_found.iter().map(String::as_str))
            .collect();
        let dropped_ids = get.list.len() > batch_limit
            || query.ids.len() > batch_limit
            || query.ids.iter().any(|id| !returned_ids.contains(id.as_str()));

        Ok(QueryPageResult {
            email_state: get.state,
            query_ids_len: query.ids.len(),
            query_total: query.total,
            emails: get.list,
            dropped_ids,
        })
    }

    async fn fetch_changes_page(
        &self,
        since_state: &str,
        batch_limit: usize,
    ) -> Result<ChangesPageResult, FetchChangesError> {
        let request = json!({
            "using": JMAP_CAPABILITIES,
            "methodCalls": [
                [
                    "Email/changes",
                    {
                        "accountId": self.config.account_id,
                        "sinceState": since_state,
                        "maxChanges": batch_limit
                    },
                    "c1"
                ],
                [
                    "Email/get",
                    {
                        "accountId": self.config.account_id,
                        "#ids": {
                            "resultOf": "c1",
                            "name": "Email/changes",
                            "path": "/created"
                        },
                        "properties": EMAIL_GET_PROPERTIES
                    },
                    "g1"
                ]
            ]
        });

        let envelope = self
            .send_jmap(&request)
            .await
            .map_err(FetchChangesError::Connector)?;

        let mut changes_resp: Option<JmapEmailChangesResponse> = None;
        let mut get_resp: Option<JmapEmailGetResponse> = None;

        for (method, args, call_id) in envelope.method_responses {
            match method.as_str() {
                "error" => {
                    let err_type = args
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    if call_id == "c1" && err_type == "cannotCalculateChanges" {
                        return Err(FetchChangesError::CannotCalculateChanges);
                    }
                    return Err(FetchChangesError::Connector(ConnectorError::Http(format!(
                        "JMAP method error: {err_type}"
                    ))));
                }
                "Email/changes" => {
                    changes_resp = Some(serde_json::from_value(args).map_err(|_| {
                        FetchChangesError::Connector(ConnectorError::ParseError(
                            "JMAP Email/changes response is malformed".to_owned(),
                        ))
                    })?);
                }
                "Email/get" => {
                    get_resp = Some(serde_json::from_value(args).map_err(|_| {
                        FetchChangesError::Connector(ConnectorError::ParseError(
                            "JMAP Email/get response is malformed".to_owned(),
                        ))
                    })?);
                }
                _ => {}
            }
        }

        // SF6: Require both Email/changes and Email/get responses.
        let changes = changes_resp.ok_or_else(|| {
            FetchChangesError::Connector(ConnectorError::ParseError(
                "JMAP response missing Email/changes result".to_owned(),
            ))
        })?;
        let get = get_resp.ok_or_else(|| {
            FetchChangesError::Connector(ConnectorError::ParseError(
                "JMAP response missing Email/get result".to_owned(),
            ))
        })?;

        if changes.new_state.trim().is_empty() {
            return Err(FetchChangesError::Connector(ConnectorError::ParseError(
                "JMAP Email/changes response missing newState".to_owned(),
            )));
        }

        let returned_ids: HashSet<&str> = get
            .list
            .iter()
            .map(|e| e.id.as_str())
            .chain(get.not_found.iter().map(String::as_str))
            .collect();
        let dropped_ids = changes.created.len() > batch_limit
            || get.list.len() > batch_limit
            || changes
                .created
                .iter()
                .any(|id| !returned_ids.contains(id.as_str()));

        Ok(ChangesPageResult {
            new_state: changes.new_state,
            has_more_changes: changes.has_more_changes,
            emails: get.list,
            dropped_ids,
        })
    }
}

enum FetchChangesError {
    CannotCalculateChanges,
    Connector(ConnectorError),
}

fn format_addresses(addrs: Option<&[JmapEmailAddress]>) -> String {
    let Some(list) = addrs else {
        return String::new();
    };
    list.iter()
        .filter_map(|addr| {
            let name = addr.name.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let email = addr
                .email
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match (name, email) {
                (Some(n), Some(e)) => Some(format!("{n} <{e}>")),
                (None, Some(e)) => Some(e.to_owned()),
                (Some(n), None) => Some(n.to_owned()),
                (None, None) => None,
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn jmap_snippet(body: &str) -> String {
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

fn email_to_ingest_item(
    source_slug: &str,
    account_id: &str,
    email: &JmapEmail,
    now: DateTime<Utc>,
) -> Result<(IngestItem, EmailRecord), String> {
    let canonical_key = format!("{account_id}\0{}", email.id.trim());
    let dedup_key = compute_dedup_key(source_slug, "jmap_email", canonical_key.as_bytes());
    let id = deterministic_uuid(&dedup_key);

    let received_at = match email
        .received_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let parsed = DateTime::parse_from_rfc3339(raw)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|_| "JMAP skipped message with invalid receivedAt timestamp".to_owned())?;
            validate_timestamp_bounds(parsed)
                .map_err(|_| "JMAP skipped message with out-of-range receivedAt timestamp".to_owned())?
        }
        None => now,
    };

    let subject = email
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("(No subject)");
    let from = format_addresses(email.from.as_deref());
    let to = format_addresses(email.to.as_deref());
    let preview = email
        .preview
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();

    let mut content = format!(
        "Subject: {subject}\nFrom: {from}\nTo: {to}\nDate: {}",
        received_at.to_rfc3339()
    );
    if !preview.is_empty() {
        content.push_str("\n\n");
        content.push_str(preview);
    }

    let metadata_json = serde_json::to_string(&json!({
        "account_id": account_id,
        "email_id": email.id,
        "thread_id": email.thread_id,
        "subject": subject,
        "from": from,
        "to": to,
        "received_at": received_at.to_rfc3339(),
        "has_attachment": email.has_attachment,
    }))
    .ok();

    let expires_at = now
        .checked_add_signed(ChronoDuration::days(EMAIL_CAPTURE_TTL_DAYS))
        .and_then(|dt| validate_timestamp_bounds(dt).ok())
        .unwrap_or(now);

    let source = format!("jmap:{source_slug}");
    let email_record = EmailRecord {
        id,
        source: source.clone(),
        external_id: format!("{account_id}:{}", email.id.trim()),
        thread_key: email.thread_id.clone(),
        message_id: None,
        from,
        to: to
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        cc: Vec::new(),
        subject: subject.to_owned(),
        snippet: jmap_snippet(preview),
        body_preview: preview.to_owned(),
        labels: Vec::new(),
        account_label: Some(source_slug.to_owned()),
        received_at,
        is_unread: false,
        has_attachment: email.has_attachment,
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

    #[test]
    fn jmap_config_redacts_bearer_token_and_url_path_query_and_rejects_non_loopback_http() {
        let source = IngestSourceConfig {
            slug: "fastmail-main".to_owned(),
            display_name: "Fastmail".to_owned(),
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        };
        let secret = "fmu1-SUPER-SECRET-TOKEN-999";

        assert!(JmapMailConfig::new(
            source.clone(),
            "http://api.fastmail.com/jmap/api/",
            "u123",
            secret,
        )
        .is_err());

        let cfg = JmapMailConfig::new(
            source,
            "https://api.fastmail.com/jmap/secret-path?api_key=leakme",
            "u123",
            secret,
        )
        .expect("valid config");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(secret));
        assert!(!dbg.contains("secret-path"));
        assert!(!dbg.contains("leakme"));
        assert!(dbg.contains("https://api.fastmail.com/[REDACTED]"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn jmap_session_validation_requires_same_host_and_valid_document() {
        let remote_session =
            Url::parse("https://api.fastmail.com/jmap/session").expect("remote session url");
        let loopback_session =
            Url::parse("http://127.0.0.1:8080/jmap/session").expect("loopback session url");

        // Same-host HTTPS passes.
        let ok_remote = br#"{
            "apiUrl": "https://api.fastmail.com/jmap/api/",
            "primaryAccounts": { "urn:ietf:params:jmap:mail": "u123" }
        }"#;
        let (api_url, acct) =
            parse_and_validate_jmap_session(&remote_session, ok_remote).expect("same-host ok");
        assert_eq!(api_url, "https://api.fastmail.com/jmap/api/");
        assert_eq!(acct, "u123");

        // Same-host loopback HTTP passes.
        let ok_loopback = br#"{
            "apiUrl": "http://127.0.0.1:8080/jmap/api/",
            "primaryAccounts": { "urn:ietf:params:jmap:mail": "acct-1" }
        }"#;
        assert!(parse_and_validate_jmap_session(&loopback_session, ok_loopback).is_ok());

        // Cross-host apiUrl (including internal/alternate loopback IPs) rejected.
        for bad_api in [
            "https://evil.example.com/jmap/api/",
            "https://127.0.0.2/jmap/api/",
            "https://[::ffff:127.0.0.1]/jmap/api/",
            "https://169.254.169.254/latest/meta-data/",
            // Plain http:// on remote host rejected.
            "http://api.fastmail.com/jmap/api/",
        ] {
            let body = format!(
                r#"{{"apiUrl":"{bad_api}","primaryAccounts":{{"urn:ietf:params:jmap:mail":"u123"}}}}"#
            );
            assert!(
                parse_and_validate_jmap_session(&remote_session, body.as_bytes()).is_err(),
                "must reject apiUrl {bad_api}"
            );
        }

        // Missing primary mail account rejected.
        let missing_acct = br#"{
            "apiUrl": "https://api.fastmail.com/jmap/api/",
            "primaryAccounts": {}
        }"#;
        assert!(parse_and_validate_jmap_session(&remote_session, missing_acct).is_err());

        // Malformed JSON rejected.
        assert!(parse_and_validate_jmap_session(&remote_session, b"{not json").is_err());
    }
}
