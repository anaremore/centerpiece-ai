use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, LocalResult, NaiveDate, NaiveDateTime, TimeZone, Utc};
use chrono_tz::Tz;
use core_store::{SyncCursor, SyncCursorStore};
use core_types::{CalendarEventRecord, CalendarEventStatus, DomainTag, RawCapture, TrustTaint};
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION, ETAG, IF_NONE_MATCH};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::error::ConnectorError;
use crate::http::{
    build_basic_auth_header, build_bearer_header, build_http_client, cursor_scope_hash,
    finalize_capped_errors, map_reqwest_error, push_capped_error, read_bounded_body,
    build_public_http_client, require_public_https, validate_connector_url,
    DEFAULT_HTTP_TIMEOUT, MAX_ITEMS_PER_POLL,
};
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};
use crate::webhook::validate_timestamp_bounds;

/// Default TTL in days for ingested calendar event captures past their end time.
const CALENDAR_CAPTURE_TTL_DAYS: i64 = 30;
const CALDAV_CURSOR_KIND: &str = "caldav";

/// Optional authentication for a CalDAV / `.ics` feed endpoint.
#[derive(Clone)]
pub enum CaldavAuth {
    None,
    Bearer(Zeroizing<String>),
    Basic {
        username: Zeroizing<String>,
        password: Zeroizing<String>,
    },
}

impl fmt::Debug for CaldavAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Bearer(_) => f.write_str("Bearer([REDACTED])"),
            Self::Basic { .. } => f.write_str("Basic([REDACTED])"),
        }
    }
}

/// Configuration for the CalDAV / `.ics` feed poller.
#[derive(Clone)]
pub struct CaldavConfig {
    pub source: IngestSourceConfig,
    /// Calendar `.ics` URL (stored in `Zeroizing<String>` because private `.ics` links
    /// frequently carry secret capability tokens in the path or query).
    pub ics_url: Zeroizing<String>,
    pub auth: CaldavAuth,
    pub timeout: Duration,
    pub max_payload_bytes: usize,
    pub max_items_per_poll: usize,
    /// Only `https://` to public hosts, each name resolved to public addresses only (Issue #13a).
    /// Set for feeds the web app adds; `config.toml` feeds may point at this machine.
    pub public_only: bool,
}

impl fmt::Debug for CaldavConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaldavConfig")
            .field("source", &self.source)
            .field("ics_url", &"[REDACTED]")
            .field("auth", &self.auth)
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("max_items_per_poll", &self.max_items_per_poll)
            .field("public_only", &self.public_only)
            .finish()
    }
}

impl CaldavConfig {
    pub fn new(
        source: IngestSourceConfig,
        ics_url: impl Into<String>,
    ) -> Result<Self, ConnectorError> {
        source.validate()?;
        let url_str = ics_url.into();
        let _ = validate_connector_url(&url_str, false)?;
        Ok(Self {
            source,
            ics_url: Zeroizing::new(url_str),
            auth: CaldavAuth::None,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_items_per_poll: MAX_ITEMS_PER_POLL,
            public_only: false,
        })
    }

    /// Restricts the feed to `https://` on public hosts ([`crate::netguard`]), checked now, on
    /// [`Self::validate`] and at every connection.
    pub fn with_public_only(mut self) -> Result<Self, ConnectorError> {
        self.public_only = true;
        self.validate()?;
        Ok(self)
    }

    #[must_use]
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.auth = CaldavAuth::Bearer(Zeroizing::new(token.into()));
        self
    }

    #[must_use]
    pub fn with_basic_auth(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.auth = CaldavAuth::Basic {
            username: Zeroizing::new(username.into()),
            password: Zeroizing::new(password.into()),
        };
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

    #[must_use]
    pub fn with_max_items_per_poll(mut self, max_items: usize) -> Self {
        self.max_items_per_poll = max_items.clamp(1, MAX_ITEMS_PER_POLL);
        self
    }

    pub fn validate(&self) -> Result<(), ConnectorError> {
        self.source.validate()?;
        let (url, _) = validate_connector_url(self.ics_url.as_str(), false)?;
        if self.public_only {
            require_public_https(&url)?;
        }
        match &self.auth {
            CaldavAuth::None => {}
            CaldavAuth::Bearer(token) => {
                let _ = build_bearer_header(token.as_str())?;
            }
            CaldavAuth::Basic { username, password } => {
                let _ = build_basic_auth_header(username.as_str(), password.as_str())?;
            }
        }
        Ok(())
    }
}

/// Parsed RFC 5545 `VEVENT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarEvent {
    pub uid: String,
    pub summary: String,
    /// Resolved UTC start time, or `None` when the event uses a floating local time
    /// without a recognized `TZID` or `Z` suffix.
    pub dtstart_utc: Option<DateTime<Utc>>,
    /// Raw RFC 5545 `DTSTART` value (always preserved, especially for floating local times).
    pub dtstart_raw: String,
    /// Resolved UTC end time, if `DTEND` was present and resolved to UTC.
    pub dtend_utc: Option<DateTime<Utc>>,
    /// Raw RFC 5545 `DTEND` value, if present.
    pub dtend_raw: Option<String>,
    /// `TZID` parameter on `DTSTART`, if present.
    pub tzid: Option<String>,
    /// `true` when `DTSTART` is a floating local time (no `Z` and no recognized `TZID`).
    pub is_floating: bool,
    pub all_day: bool,
    pub location: Option<String>,
    pub description: Option<String>,
    pub status: Option<String>,
    pub cancelled: bool,
    pub recurrence_id: Option<String>,
    pub rrule: Option<String>,
    pub exdates: Vec<String>,
    pub rdates: Vec<String>,
}

/// Output of parsing an `.ics` calendar document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcsParseOutput {
    pub events: Vec<CalendarEvent>,
    pub skipped_events: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CaldavCursorPayload {
    kind: String,
    scope_hash: String,
    etag: Option<String>,
}

/// Conditional-GET CalDAV / `.ics` feed poller backed by `IngestSink` and `SyncCursorStore`.
pub struct CaldavPoller<S: IngestStore + SyncCursorStore> {
    config: CaldavConfig,
    url: Url,
    scope_hash: String,
    client: reqwest::Client,
    auth_header: Option<HeaderValue>,
    sink: Arc<IngestSink<S>>,
}

impl<S: IngestStore + SyncCursorStore> fmt::Debug for CaldavPoller<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaldavPoller")
            .field("config", &self.config)
            .finish()
    }
}

impl<S: IngestStore + SyncCursorStore> CaldavPoller<S> {
    pub fn new(config: CaldavConfig, sink: Arc<IngestSink<S>>) -> Result<Self, ConnectorError> {
        let (url, client, auth_header) = prepare_feed(&config)?;
        let scope_hash = cursor_scope_hash(CALDAV_CURSOR_KIND, config.ics_url.as_str());
        Ok(Self {
            config,
            url,
            scope_hash,
            client,
            auth_header,
            sink,
        })
    }

    /// Executes a single conditional `GET` poll, persists new/updated `VEVENT`s as
    /// `DomainTag::Calendar` + `TrustTaint::UntrustedExternal`, and updates `sync_cursors`
    /// only after batch ingestion succeeds cleanly with no skipped or truncated items.
    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        if !self.config.source.enabled {
            return Err(ConnectorError::SourceDisabled(
                self.config.source.slug.clone(),
            ));
        }

        let store = self.sink.store();
        let existing_etag = store
            .get_sync_cursor(&self.config.source.slug)
            .await?
            .and_then(|c| serde_json::from_str::<CaldavCursorPayload>(&c.cursor).ok())
            .filter(|p| p.kind == CALDAV_CURSOR_KIND && p.scope_hash == self.scope_hash)
            .and_then(|p| p.etag)
            .filter(|e| !e.trim().is_empty());

        let mut req = self
            .client
            .get(self.url.clone())
            .header(ACCEPT, "text/calendar, text/plain;q=0.9");
        if let Some(auth) = &self.auth_header {
            req = req.header(AUTHORIZATION, auth.clone());
        }
        if let Some(etag) = &existing_etag {
            if let Ok(val) = HeaderValue::from_str(etag) {
                req = req.header(IF_NONE_MATCH, val);
            }
        }

        let response = req
            .send()
            .await
            .map_err(|err| map_reqwest_error("CalDAV GET request failed", err))?;

        let now = Utc::now();
        if response.status() == StatusCode::NOT_MODIFIED {
            let cursor_json = serde_json::to_string(&CaldavCursorPayload {
                kind: CALDAV_CURSOR_KIND.to_owned(),
                scope_hash: self.scope_hash.clone(),
                etag: existing_etag,
            })
            .map_err(|err| ConnectorError::ParseError(format!("cursor encode failed: {err}")))?;
            store
                .upsert_sync_cursor(&SyncCursor {
                    source_slug: self.config.source.slug.clone(),
                    cursor: cursor_json,
                    last_synced_at: now,
                    updated_at: now,
                })
                .await?;
            return Ok(IngestStats::default());
        }

        if !response.status().is_success() {
            return Err(ConnectorError::Http(format!(
                "CalDAV endpoint returned HTTP {}",
                response.status().as_u16()
            )));
        }

        let new_etag = response
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let body = read_bounded_body(response, self.config.max_payload_bytes).await?;
        let text = String::from_utf8(body).map_err(|_| {
            ConnectorError::ParseError("CalDAV .ics response is not valid UTF-8".to_owned())
        })?;

        let item_cap = self.config.max_items_per_poll.clamp(1, MAX_ITEMS_PER_POLL);
        let parsed = parse_ics_calendar_bounded(&text, item_cap)?;

        let source_slug = &self.config.source.slug;
        let mut items = Vec::with_capacity(parsed.events.len());
        let mut event_records = Vec::with_capacity(parsed.events.len());
        for ev in &parsed.events {
            let (item, record) = event_to_ingest_item(source_slug, ev, now);
            items.push(item);
            event_records.push(record);
        }

        let mut stats = self
            .sink
            .persist_batch(IngestBatch::new(source_slug.clone(), items))
            .await;
        if !event_records.is_empty() {
            if let Err(err) = store.upsert_calendar_events(&event_records).await {
                stats.errors.push(err.to_string());
            }
        }

        let mut suppressed_errors = 0usize;
        if parsed.skipped_events > 0 {
            push_capped_error(
                &mut stats.errors,
                &mut suppressed_errors,
                format!(
                    "CalDAV skipped {} malformed or out-of-range VEVENT(s)",
                    parsed.skipped_events
                ),
            );
        }
        if parsed.truncated {
            push_capped_error(
                &mut stats.errors,
                &mut suppressed_errors,
                format!(
                    "CalDAV feed exceeded per-poll item cap ({item_cap}); truncated and ETag not advanced"
                ),
            );
        }
        finalize_capped_errors(&mut stats.errors, suppressed_errors);

        // Only advance sync_cursors after clean ingestion with no errors, skipped events, or truncation.
        if stats.errors.is_empty() && !parsed.truncated && parsed.skipped_events == 0 {
            let effective_etag = new_etag.or(existing_etag);
            let cursor_json = serde_json::to_string(&CaldavCursorPayload {
                kind: CALDAV_CURSOR_KIND.to_owned(),
                scope_hash: self.scope_hash.clone(),
                etag: effective_etag,
            })
            .map_err(|err| ConnectorError::ParseError(format!("cursor encode failed: {err}")))?;
            store
                .upsert_sync_cursor(&SyncCursor {
                    source_slug: source_slug.clone(),
                    cursor: cursor_json,
                    last_synced_at: now,
                    updated_at: now,
                })
                .await?;
        }

        Ok(stats)
    }
}

/// The URL, client and `Authorization` header for `config`, after every check.
fn prepare_feed(
    config: &CaldavConfig,
) -> Result<(Url, reqwest::Client, Option<HeaderValue>), ConnectorError> {
    config.validate()?;
    let (url, is_loopback) = validate_connector_url(config.ics_url.as_str(), false)?;
    let auth_header = match &config.auth {
        CaldavAuth::None => None,
        CaldavAuth::Bearer(tok) => Some(build_bearer_header(tok.as_str())?),
        CaldavAuth::Basic { username, password } => {
            Some(build_basic_auth_header(username.as_str(), password.as_str())?)
        }
    };
    let client = if config.public_only {
        build_public_http_client(config.timeout)?
    } else {
        build_http_client(is_loopback, config.timeout)?
    };
    Ok((url, client, auth_header))
}

/// Fetches the feed once and checks that it is a calendar, storing nothing. For testing a feed
/// before it is saved. Errors never contain the URL.
pub async fn check_caldav_connection(config: &CaldavConfig) -> Result<(), ConnectorError> {
    let (url, client, auth_header) = prepare_feed(config)?;
    let mut req = client
        .get(url)
        .header(ACCEPT, "text/calendar, text/plain;q=0.9");
    if let Some(auth) = auth_header {
        req = req.header(AUTHORIZATION, auth);
    }
    let response = req
        .send()
        .await
        .map_err(|err| map_reqwest_error("CalDAV GET request failed", err))?;
    let status = response.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Err(ConnectorError::Unauthorized);
    }
    if !status.is_success() {
        return Err(ConnectorError::Http(format!(
            "CalDAV endpoint returned HTTP {}",
            status.as_u16()
        )));
    }
    let body = read_bounded_body(response, config.max_payload_bytes).await?;
    let text = String::from_utf8(body).map_err(|_| {
        ConnectorError::ParseError("CalDAV .ics response is not valid UTF-8".to_owned())
    })?;
    if !text.contains("BEGIN:VCALENDAR") {
        return Err(ConnectorError::ParseError(
            "the response is not an iCalendar feed".to_owned(),
        ));
    }
    parse_ics_calendar_bounded(&text, 1).map(|_| ())
}

fn event_to_ingest_item(
    source_slug: &str,
    ev: &CalendarEvent,
    now: DateTime<Utc>,
) -> (IngestItem, CalendarEventRecord) {
    let canonical = format!(
        "{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
        ev.uid,
        ev.recurrence_id.as_deref().unwrap_or(""),
        ev.dtstart_utc
            .map(|d| d.to_rfc3339())
            .unwrap_or_else(|| format!("floating:{}", ev.dtstart_raw)),
        ev.dtend_utc
            .map(|d| d.to_rfc3339())
            .or_else(|| ev.dtend_raw.clone())
            .unwrap_or_default(),
        ev.tzid.as_deref().unwrap_or(""),
        ev.is_floating,
        ev.summary,
        ev.location.as_deref().unwrap_or(""),
        ev.description.as_deref().unwrap_or(""),
        ev.status.as_deref().unwrap_or(""),
        ev.cancelled,
        ev.rrule.as_deref().unwrap_or(""),
        ev.exdates.join(","),
        ev.rdates.join(","),
    );
    let dedup_key = compute_dedup_key(source_slug, "caldav_vevent", canonical.as_bytes());
    let id = deterministic_uuid(&dedup_key);

    let mut content = String::new();
    if ev.cancelled {
        content.push_str("[CANCELLED] ");
    }
    content.push_str(&ev.summary);
    if let Some(start) = ev.dtstart_utc {
        content.push_str("\nStart: ");
        content.push_str(&start.to_rfc3339());
    } else {
        content.push_str("\nStart (floating): ");
        content.push_str(&ev.dtstart_raw);
        if let Some(tzid) = &ev.tzid {
            content.push_str(" [TZID=");
            content.push_str(tzid);
            content.push(']');
        }
    }
    if let Some(end) = ev.dtend_utc {
        content.push_str("\nEnd: ");
        content.push_str(&end.to_rfc3339());
    } else if let Some(end_raw) = &ev.dtend_raw {
        content.push_str("\nEnd (floating): ");
        content.push_str(end_raw);
    }
    if ev.all_day {
        content.push_str("\nAll-Day: true");
    }
    if let Some(rrule) = &ev.rrule {
        content.push_str("\nRecurrence: ");
        content.push_str(rrule);
    }
    if !ev.exdates.is_empty() {
        content.push_str("\nExdates: ");
        content.push_str(&ev.exdates.join(", "));
    }
    if !ev.rdates.is_empty() {
        content.push_str("\nRdates: ");
        content.push_str(&ev.rdates.join(", "));
    }
    if let Some(loc) = &ev.location {
        content.push_str("\nLocation: ");
        content.push_str(loc);
    }
    if let Some(desc) = &ev.description {
        content.push_str("\n\n");
        content.push_str(desc);
    }

    let metadata_json = serde_json::to_string(ev).ok();
    let fallback_expiry = now
        .checked_add_signed(ChronoDuration::days(CALENDAR_CAPTURE_TTL_DAYS))
        .and_then(|dt| validate_timestamp_bounds(dt).ok())
        .unwrap_or(now);
    let anchor = ev.dtend_utc.or(ev.dtstart_utc).unwrap_or(now).max(now);
    let expires_at = anchor
        .checked_add_signed(ChronoDuration::days(CALENDAR_CAPTURE_TTL_DAYS))
        .and_then(|dt| validate_timestamp_bounds(dt).ok())
        .unwrap_or(fallback_expiry);

    let source = format!("caldav:{source_slug}");
    let local_date = ev
        .dtstart_raw
        .get(..8)
        .and_then(|d| NaiveDate::parse_from_str(d, "%Y%m%d").ok())
        .map(|d| d.format("%Y-%m-%d").to_string());
    let (starts_at, ends_at) = if let Some(start) = ev.dtstart_utc {
        let end = ev.dtend_utc.unwrap_or_else(|| {
            if ev.all_day {
                start + ChronoDuration::days(1)
            } else {
                start
            }
        });
        (start, end)
    } else if let Some(date_s) = local_date.as_deref() {
        let start = NaiveDate::parse_from_str(date_s, "%Y-%m-%d")
            .ok()
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|dt| dt.and_utc())
            .unwrap_or(now);
        let end = ev
            .dtend_raw
            .as_deref()
            .and_then(|r| r.get(..8))
            .and_then(|d| NaiveDate::parse_from_str(d, "%Y%m%d").ok())
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|dt| dt.and_utc())
            .unwrap_or_else(|| start + ChronoDuration::days(1));
        (start, end)
    } else {
        (now, now)
    };
    let status = if ev.cancelled
        || ev
            .status
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("cancelled"))
    {
        CalendarEventStatus::Cancelled
    } else if ev
        .status
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("tentative"))
    {
        CalendarEventStatus::Tentative
    } else {
        CalendarEventStatus::Confirmed
    };
    let external_id = match &ev.recurrence_id {
        Some(rec) if !rec.trim().is_empty() => format!("{}:{rec}", ev.uid),
        _ => ev.uid.clone(),
    };
    let stable_row_key = compute_dedup_key(source_slug, "caldav_event_row", external_id.as_bytes());
    let event_record = CalendarEventRecord {
        id: deterministic_uuid(&stable_row_key),
        source: source.clone(),
        external_id,
        calendar_id: "primary".to_owned(),
        starts_at,
        ends_at,
        all_day: ev.all_day,
        local_date,
        tzid: ev.tzid.clone(),
        status,
        trust: TrustTaint::UntrustedExternal,
        title: ev.summary.clone(),
        location: ev.location.clone(),
        description_preview: ev.description.clone(),
        attendees: Vec::new(),
        organizer: None,
        html_link: None,
        recurrence_id: ev.recurrence_id.clone(),
        updated_at: now,
    };

    let capture = RawCapture {
        id,
        source,
        content,
        domain: DomainTag::Calendar,
        trust: TrustTaint::UntrustedExternal,
        metadata_json,
        captured_at: now,
        expires_at,
        consolidated: false,
    };

    (IngestItem::new(dedup_key, IngestRecord::RawCapture(capture)), event_record)
}

/// Unfolds RFC 5545 folded lines (`CRLF`/`LF` followed by a single space or tab).
#[must_use]
pub fn unfold_ics_lines(input: &str) -> Vec<String> {
    let without_bom = input.strip_prefix('\u{feff}').unwrap_or(input);
    let normalized = without_bom.replace("\r\n", "\n");
    let mut lines: Vec<String> = Vec::new();
    for raw_line in normalized.split('\n') {
        if let Some(rest) = raw_line
            .strip_prefix(' ')
            .or_else(|| raw_line.strip_prefix('\t'))
        {
            if let Some(last) = lines.last_mut() {
                last.push_str(rest);
                continue;
            }
        }
        let trimmed = raw_line.trim_end_matches('\r');
        if !trimmed.is_empty() {
            lines.push(trimmed.to_owned());
        }
    }
    lines
}

/// Deterministically parses RFC 5545 `VEVENT` components from an `.ics` document.
///
/// Requires a valid `BEGIN:VCALENDAR` .. `END:VCALENDAR` envelope and rejects unclosed
/// `VEVENT` blocks. Resolves `TZID` parameters with `chrono-tz`, keeps unknown/missing
/// non-UTC times explicitly marked as floating, validates `1970..=9999` timestamp bounds,
/// and preserves `RRULE`, `EXDATE`, and `RDATE`.
pub fn parse_ics_events(ics_text: &str) -> Result<Vec<CalendarEvent>, ConnectorError> {
    Ok(parse_ics_calendar_bounded(ics_text, MAX_ITEMS_PER_POLL)?.events)
}

/// Parses an `.ics` calendar document with a hard event cap, returning both valid events
/// and counts of skipped/truncated events.
pub fn parse_ics_calendar_bounded(
    ics_text: &str,
    max_events: usize,
) -> Result<IcsParseOutput, ConnectorError> {
    let lines = unfold_ics_lines(ics_text);
    let mut events = Vec::new();
    let mut skipped_events = 0usize;
    let mut truncated = false;

    #[derive(Default)]
    struct EventBuilder {
        uid: Option<String>,
        summary: Option<String>,
        dtstart: Option<ParsedIcsDateTime>,
        dtstart_invalid: bool,
        dtend: Option<ParsedIcsDateTime>,
        dtend_invalid: bool,
        location: Option<String>,
        description: Option<String>,
        status: Option<String>,
        recurrence_id: Option<String>,
        rrule: Option<String>,
        exdates: Vec<String>,
        rdates: Vec<String>,
    }

    let mut saw_vcalendar = false;
    let mut in_vcalendar = false;
    let mut closed_vcalendar = false;
    let mut current: Option<EventBuilder> = None;
    let mut subcomponent_depth: usize = 0;

    for line in lines {
        let Some((name, params, value)) = split_ics_content_line(&line) else {
            continue;
        };

        if name == "BEGIN" {
            let comp = value.trim().to_ascii_uppercase();
            if comp == "VCALENDAR" && !in_vcalendar {
                saw_vcalendar = true;
                in_vcalendar = true;
                continue;
            }
            if !in_vcalendar {
                continue;
            }
            if current.is_some() {
                subcomponent_depth += 1;
            } else if comp == "VEVENT" {
                current = Some(EventBuilder::default());
                subcomponent_depth = 0;
            }
            continue;
        }

        if name == "END" {
            let comp = value.trim().to_ascii_uppercase();
            if !in_vcalendar {
                continue;
            }
            if current.is_some() {
                if subcomponent_depth > 0 {
                    subcomponent_depth -= 1;
                } else if comp == "VEVENT" {
                    if let Some(builder) = current.take() {
                        if builder.dtstart_invalid || builder.dtend_invalid {
                            skipped_events += 1;
                            continue;
                        }
                        let Some(dtstart) = builder.dtstart else {
                            skipped_events += 1;
                            continue;
                        };
                        if events.len() >= max_events {
                            truncated = true;
                            continue;
                        }

                        let summary = builder
                            .summary
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| "(No title)".to_owned());
                        let uid = builder.uid.filter(|s| !s.trim().is_empty()).unwrap_or_else(
                            || format!("synthetic:{}:{}", dtstart.raw, summary),
                        );
                        let status = builder
                            .status
                            .map(|s| s.trim().to_ascii_uppercase())
                            .filter(|s| !s.is_empty());
                        let cancelled = status.as_deref() == Some("CANCELLED");

                        events.push(CalendarEvent {
                            uid,
                            summary,
                            dtstart_utc: dtstart.utc,
                            dtstart_raw: dtstart.raw,
                            dtend_utc: builder.dtend.as_ref().and_then(|d| d.utc),
                            dtend_raw: builder.dtend.map(|d| d.raw),
                            tzid: dtstart.tzid,
                            is_floating: dtstart.is_floating,
                            all_day: dtstart.all_day,
                            location: builder.location.filter(|s| !s.trim().is_empty()),
                            description: builder.description.filter(|s| !s.trim().is_empty()),
                            status,
                            cancelled,
                            recurrence_id: builder
                                .recurrence_id
                                .filter(|s| !s.trim().is_empty()),
                            rrule: builder.rrule.filter(|s| !s.trim().is_empty()),
                            exdates: builder.exdates,
                            rdates: builder.rdates,
                        });
                    }
                }
            } else if comp == "VCALENDAR" {
                in_vcalendar = false;
                closed_vcalendar = true;
            }
            continue;
        }

        if !in_vcalendar || subcomponent_depth > 0 {
            continue;
        }

        let Some(builder) = current.as_mut() else {
            continue;
        };

        match name.as_str() {
            "UID" => builder.uid = Some(value.trim().to_owned()),
            "SUMMARY" => builder.summary = Some(unescape_ics_text(value)),
            "LOCATION" => builder.location = Some(unescape_ics_text(value)),
            "DESCRIPTION" => builder.description = Some(unescape_ics_text(value)),
            "STATUS" => builder.status = Some(value.trim().to_owned()),
            "RECURRENCE-ID" => builder.recurrence_id = Some(value.trim().to_owned()),
            "RRULE" => builder.rrule = Some(value.trim().to_owned()),
            "EXDATE" => {
                let v = value.trim();
                if !v.is_empty() {
                    builder.exdates.push(v.to_owned());
                }
            }
            "RDATE" => {
                let v = value.trim();
                if !v.is_empty() {
                    builder.rdates.push(v.to_owned());
                }
            }
            "DTSTART" => {
                let is_date_param = has_value_date_param(&params);
                let tzid = extract_tzid_param(&params);
                match parse_ics_datetime(value, is_date_param, tzid) {
                    Some(parsed) => builder.dtstart = Some(parsed),
                    None => builder.dtstart_invalid = true,
                }
            }
            "DTEND" => {
                let is_date_param = has_value_date_param(&params);
                let tzid = extract_tzid_param(&params);
                match parse_ics_datetime(value, is_date_param, tzid) {
                    Some(parsed) => builder.dtend = Some(parsed),
                    None => builder.dtend_invalid = true,
                }
            }
            _ => {}
        }
    }

    if !saw_vcalendar || !closed_vcalendar {
        return Err(ConnectorError::ParseError(
            "CalDAV response missing valid BEGIN:VCALENDAR .. END:VCALENDAR envelope".to_owned(),
        ));
    }
    if current.is_some() {
        return Err(ConnectorError::ParseError(
            "CalDAV response contains an unclosed VEVENT component".to_owned(),
        ));
    }

    Ok(IcsParseOutput {
        events,
        skipped_events,
        truncated,
    })
}

struct ParsedIcsDateTime {
    utc: Option<DateTime<Utc>>,
    raw: String,
    tzid: Option<String>,
    is_floating: bool,
    all_day: bool,
}

fn split_ics_content_line(line: &str) -> Option<(String, Vec<String>, &str)> {
    let mut in_quotes = false;
    let mut colon_idx = None;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let colon = colon_idx?;
    let lhs = &line[..colon];
    let value = &line[colon + 1..];

    let mut parts = Vec::new();
    let mut start = 0;
    in_quotes = false;
    for (idx, ch) in lhs.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => {
                parts.push(lhs[start..idx].trim().to_owned());
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(lhs[start..].trim().to_owned());

    let name = parts.first()?.to_ascii_uppercase();
    if name.is_empty() {
        return None;
    }
    let params = parts.into_iter().skip(1).collect();
    Some((name, params, value))
}

fn has_value_date_param(params: &[String]) -> bool {
    params.iter().any(|p| {
        p.split_once('=').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("VALUE")
                && v.trim().trim_matches('"').eq_ignore_ascii_case("DATE")
        })
    })
}

fn extract_tzid_param(params: &[String]) -> Option<String> {
    params.iter().find_map(|p| {
        let (k, v) = p.split_once('=')?;
        if k.trim().eq_ignore_ascii_case("TZID") {
            let trimmed = v.trim().trim_matches('"');
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
        None
    })
}

fn resolve_tz_datetime(tz: Tz, naive: NaiveDateTime) -> Option<DateTime<Utc>> {
    match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) => Some(dt.with_timezone(&Utc)),
        // DST fall-back fold: pick the earlier occurrence deterministically.
        LocalResult::Ambiguous(earliest, _latest) => Some(earliest.with_timezone(&Utc)),
        // DST spring-forward gap: advance past the non-existent hour deterministically.
        LocalResult::None => {
            let shifted = naive.checked_add_signed(ChronoDuration::hours(1))?;
            match tz.from_local_datetime(&shifted) {
                LocalResult::Single(dt) => Some(dt.with_timezone(&Utc)),
                LocalResult::Ambiguous(earliest, _) => Some(earliest.with_timezone(&Utc)),
                LocalResult::None => None,
            }
        }
    }
}

fn parse_ics_datetime(
    raw: &str,
    force_date: bool,
    tzid: Option<String>,
) -> Option<ParsedIcsDateTime> {
    let val = raw.trim();
    if force_date || (val.len() == 8 && val.bytes().all(|b| b.is_ascii_digit())) {
        let date = NaiveDate::parse_from_str(val, "%Y%m%d").ok()?;
        let dt = date.and_hms_opt(0, 0, 0)?.and_utc();
        let dt = validate_timestamp_bounds(dt).ok()?;
        return Some(ParsedIcsDateTime {
            utc: Some(dt),
            raw: val.to_owned(),
            tzid,
            is_floating: false,
            all_day: true,
        });
    }
    if let Some(stripped) = val.strip_suffix('Z').or_else(|| val.strip_suffix('z')) {
        let naive = NaiveDateTime::parse_from_str(stripped, "%Y%m%dT%H%M%S").ok()?;
        let dt = validate_timestamp_bounds(naive.and_utc()).ok()?;
        return Some(ParsedIcsDateTime {
            utc: Some(dt),
            raw: val.to_owned(),
            tzid: None,
            is_floating: false,
            all_day: false,
        });
    }
    let naive = NaiveDateTime::parse_from_str(val, "%Y%m%dT%H%M%S").ok()?;
    // Enforce 1970..=9999 bounds even on floating local timestamps.
    let _ = validate_timestamp_bounds(naive.and_utc()).ok()?;

    if let Some(ref tz_name) = tzid {
        if let Ok(tz) = tz_name.parse::<Tz>() {
            if let Some(resolved) = resolve_tz_datetime(tz, naive) {
                let resolved = validate_timestamp_bounds(resolved).ok()?;
                return Some(ParsedIcsDateTime {
                    utc: Some(resolved),
                    raw: val.to_owned(),
                    tzid,
                    is_floating: false,
                    all_day: false,
                });
            }
        }
    }

    // No `Z` and missing/unrecognized `TZID`: explicitly preserve as floating local time
    // rather than mislabeling it as UTC `+00:00`.
    Some(ParsedIcsDateTime {
        utc: None,
        raw: val.to_owned(),
        tzid,
        is_floating: true,
        all_day: false,
    })
}

fn unescape_ics_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public_source() -> IngestSourceConfig {
        IngestSourceConfig {
            slug: "cal-public".to_owned(),
            display_name: "Calendar".to_owned(),
            domain: DomainTag::Calendar,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        }
    }

    /// Issue #13a: a feed added in the web app (`public_only`) must be `https://` to a public host.
    /// Loopback `http://` stays possible for `config.toml` feeds only. Fails without the check.
    #[tokio::test]
    async fn public_only_feeds_refuse_private_and_plain_http_urls() {
        for url in [
            "http://127.0.0.1:8080/feed.ics",
            "http://localhost/feed.ics",
            "https://127.0.0.1/feed.ics",
            "https://localhost/feed.ics",
            "https://[::1]/feed.ics",
            "https://10.0.0.8/feed.ics",
            "https://192.168.1.20/feed.ics",
            "https://169.254.169.254/latest/meta-data",
            "https://[fd00::1]/feed.ics",
            "https://cal.localhost/feed.ics",
        ] {
            let plain = CaldavConfig::new(public_source(), url);
            let Ok(plain) = plain else { continue };
            assert!(plain.clone().with_public_only().is_err(), "{url}");
            let mut forced = plain;
            forced.public_only = true;
            assert!(check_caldav_connection(&forced).await.is_err(), "{url}");
            let sink = Arc::new(IngestSink::new(Arc::new(
                core_store::SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([1; 32]))
                    .expect("store"),
            )));
            assert!(CaldavPoller::new(forced, sink).is_err(), "{url}");
        }
        let google = CaldavConfig::new(
            public_source(),
            "https://calendar.google.com/calendar/ical/x/private-y/basic.ics",
        )
        .expect("config")
        .with_public_only()
        .expect("public");
        assert!(google.public_only);
        // The error never echoes the URL or its secret token.
        let err = CaldavConfig::new(public_source(), "https://10.0.0.8/private-tok3n/basic.ics")
            .expect("config")
            .with_public_only()
            .expect_err("private");
        assert!(!err.to_string().contains("tok3n"));
    }

    #[test]
    fn parses_folded_vevents_tzid_floating_rrule_and_rejects_bad_envelopes() {
        let ics = concat!(
            "BEGIN:VCALENDAR\r\n",
            "VERSION:2.0\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:evt-1@example.com\r\n",
            "SUMMARY:Quarterly Planning\r\n",
            "  Session\\, Q4\r\n",
            "DTSTART:20261205T150000Z\r\n",
            "DTEND:20261205T163000Z\r\n",
            "RRULE:FREQ=WEEKLY;BYDAY=MO,WE\r\n",
            "EXDATE:20261214T150000Z\r\n",
            "RDATE:20261215T150000Z\r\n",
            "LOCATION:Room 4B\\; HQ\r\n",
            "DESCRIPTION:Bring notes\\nLine two\r\n",
            "\tcontinued.\r\n",
            "BEGIN:VALARM\r\n",
            "ACTION:DISPLAY\r\n",
            "SUMMARY:ALARM SHOULD BE IGNORED\r\n",
            "DESCRIPTION:ALARM DESC IGNORED\r\n",
            "END:VALARM\r\n",
            "END:VEVENT\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:evt-2@example.com\r\n",
            "SUMMARY:Company Holiday\r\n",
            "DTSTART;VALUE=DATE:20261225\r\n",
            "DTEND;VALUE=DATE:20261226\r\n",
            "STATUS:CANCELLED\r\n",
            "END:VEVENT\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:evt-3@example.com\r\n",
            "SUMMARY:NY Dentist\r\n",
            "DTSTART;TZID=\"America/New_York\":20230102T093000\r\n",
            "END:VEVENT\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:evt-4@example.com\r\n",
            "SUMMARY:Floating Reminder\r\n",
            "DTSTART:20261206T093000\r\n",
            "END:VEVENT\r\n",
            "END:VCALENDAR\r\n"
        );

        let events = parse_ics_events(ics).expect("valid VCALENDAR");
        assert_eq!(events.len(), 4);

        assert_eq!(events[0].uid, "evt-1@example.com");
        assert_eq!(events[0].summary, "Quarterly Planning Session, Q4");
        assert_eq!(events[0].location.as_deref(), Some("Room 4B; HQ"));
        assert_eq!(
            events[0].description.as_deref(),
            Some("Bring notes\nLine twocontinued.")
        );
        assert_eq!(events[0].rrule.as_deref(), Some("FREQ=WEEKLY;BYDAY=MO,WE"));
        assert_eq!(events[0].exdates, vec!["20261214T150000Z"]);
        assert_eq!(events[0].rdates, vec!["20261215T150000Z"]);
        assert!(!events[0].all_day);
        assert!(!events[0].is_floating);
        assert!(!events[0].cancelled);

        assert_eq!(events[1].uid, "evt-2@example.com");
        assert!(events[1].all_day);
        assert!(events[1].cancelled);
        assert_eq!(events[1].status.as_deref(), Some("CANCELLED"));

        // B3: America/New_York winter (EST = UTC-5) 09:30 -> 14:30Z
        assert_eq!(events[2].uid, "evt-3@example.com");
        assert!(!events[2].all_day);
        assert!(!events[2].is_floating);
        assert_eq!(
            events[2].dtstart_utc.expect("resolved UTC").to_rfc3339(),
            "2023-01-02T14:30:00+00:00"
        );

        // B3: Floating time without TZID/Z must NOT be mislabeled as UTC
        assert_eq!(events[3].uid, "evt-4@example.com");
        assert!(events[3].is_floating);
        assert!(events[3].dtstart_utc.is_none());
        assert_eq!(events[3].dtstart_raw, "20261206T093000");

        // SF2: HTML login page and unclosed VEVENT must be rejected
        assert!(parse_ics_events("<html><body>Please log in</body></html>").is_err());
        assert!(parse_ics_events("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:x\r\nEND:VCALENDAR").is_err());
    }
}
