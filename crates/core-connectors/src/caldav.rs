use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, NaiveDateTime, Utc};
use core_store::{SyncCursor, SyncCursorStore};
use core_types::{DomainTag, RawCapture, TrustTaint};
use reqwest::header::{ACCEPT, AUTHORIZATION, ETAG, IF_NONE_MATCH, HeaderValue};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::error::ConnectorError;
use crate::http::{
    build_basic_auth_header, build_bearer_header, build_http_client, map_reqwest_error,
    read_bounded_body, validate_connector_url, DEFAULT_HTTP_TIMEOUT,
};
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};

/// Default TTL in days for ingested calendar event captures past their end time.
const CALENDAR_CAPTURE_TTL_DAYS: i64 = 30;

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
}

impl fmt::Debug for CaldavConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaldavConfig")
            .field("source", &self.source)
            .field("ics_url", &"[REDACTED]")
            .field("auth", &self.auth)
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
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
        })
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
}

/// Parsed RFC 5545 `VEVENT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarEvent {
    pub uid: String,
    pub summary: String,
    pub dtstart: DateTime<Utc>,
    pub dtend: Option<DateTime<Utc>>,
    pub all_day: bool,
    pub location: Option<String>,
    pub description: Option<String>,
    pub status: Option<String>,
    pub cancelled: bool,
    pub recurrence_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CaldavCursorPayload {
    etag: Option<String>,
}

/// Conditional-GET CalDAV / `.ics` feed poller backed by `IngestSink` and `SyncCursorStore`.
pub struct CaldavPoller<S: IngestStore + SyncCursorStore> {
    config: CaldavConfig,
    url: Url,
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
        config.source.validate()?;
        let (url, is_loopback) = validate_connector_url(config.ics_url.as_str(), false)?;
        let auth_header = match &config.auth {
            CaldavAuth::None => None,
            CaldavAuth::Bearer(tok) => Some(build_bearer_header(tok.as_str())?),
            CaldavAuth::Basic { username, password } => {
                Some(build_basic_auth_header(username.as_str(), password.as_str())?)
            }
        };
        let client = build_http_client(is_loopback, config.timeout)?;
        Ok(Self {
            config,
            url,
            client,
            auth_header,
            sink,
        })
    }

    /// Executes a single conditional `GET` poll, persists new/updated `VEVENT`s as
    /// `DomainTag::Calendar` + `TrustTaint::UntrustedExternal`, and updates `sync_cursors`
    /// only after batch ingestion succeeds cleanly.
    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        if !self.config.source.enabled {
            return Err(ConnectorError::SourceDisabled(
                self.config.source.slug.clone(),
            ));
        }

        let store = self.sink.store();
        let existing_cursor = store.get_sync_cursor(&self.config.source.slug).await?;
        let existing_etag = existing_cursor
            .as_ref()
            .and_then(|c| {
                serde_json::from_str::<CaldavCursorPayload>(&c.cursor)
                    .ok()
                    .and_then(|p| p.etag)
                    .or_else(|| c.etag.clone())
            })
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
                etag: existing_etag,
            })
            .map_err(|err| ConnectorError::ParseError(format!("cursor encode failed: {err}")))?;
            store
                .upsert_sync_cursor(&SyncCursor {
                    source_slug: self.config.source.slug.clone(),
                    cursor: cursor_json,
                    etag: None,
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

        let events = parse_ics_events(&text);
        let source_slug = &self.config.source.slug;
        let items: Vec<IngestItem> = events
            .into_iter()
            .map(|ev| event_to_ingest_item(source_slug, &ev, now))
            .collect();

        let stats = self
            .sink
            .persist_batch(IngestBatch::new(source_slug.clone(), items))
            .await;

        // Only advance sync_cursors after batch ingestion succeeds with zero errors.
        if stats.errors.is_empty() {
            let effective_etag = new_etag.or(existing_etag);
            let cursor_json = serde_json::to_string(&CaldavCursorPayload {
                etag: effective_etag,
            })
            .map_err(|err| ConnectorError::ParseError(format!("cursor encode failed: {err}")))?;
            store
                .upsert_sync_cursor(&SyncCursor {
                    source_slug: source_slug.clone(),
                    cursor: cursor_json,
                    etag: None,
                    last_synced_at: now,
                    updated_at: now,
                })
                .await?;
        }

        Ok(stats)
    }
}

fn event_to_ingest_item(
    source_slug: &str,
    ev: &CalendarEvent,
    now: DateTime<Utc>,
) -> IngestItem {
    let canonical = format!(
        "{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
        ev.uid,
        ev.recurrence_id.as_deref().unwrap_or(""),
        ev.dtstart.to_rfc3339(),
        ev.dtend.map(|d| d.to_rfc3339()).unwrap_or_default(),
        ev.summary,
        ev.location.as_deref().unwrap_or(""),
        ev.description.as_deref().unwrap_or(""),
        ev.status.as_deref().unwrap_or(""),
        ev.cancelled
    );
    let dedup_key = compute_dedup_key(source_slug, "caldav_vevent", canonical.as_bytes());
    let id = deterministic_uuid(&dedup_key);

    let mut content = String::new();
    if ev.cancelled {
        content.push_str("[CANCELLED] ");
    }
    content.push_str(&ev.summary);
    content.push_str("\nStart: ");
    content.push_str(&ev.dtstart.to_rfc3339());
    if let Some(end) = ev.dtend {
        content.push_str("\nEnd: ");
        content.push_str(&end.to_rfc3339());
    }
    if ev.all_day {
        content.push_str("\nAll-Day: true");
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
    let anchor = ev.dtend.unwrap_or(ev.dtstart).max(now);
    let expires_at = anchor
        .checked_add_signed(ChronoDuration::days(CALENDAR_CAPTURE_TTL_DAYS))
        .unwrap_or_else(|| now + ChronoDuration::days(CALENDAR_CAPTURE_TTL_DAYS));

    let capture = RawCapture {
        id,
        source: format!("caldav:{source_slug}"),
        content,
        domain: DomainTag::Calendar,
        trust: TrustTaint::UntrustedExternal,
        metadata_json,
        captured_at: now,
        expires_at,
        consolidated: false,
    };

    IngestItem::new(dedup_key, IngestRecord::RawCapture(capture))
}

/// Unfolds RFC 5545 folded lines (`CRLF`/`LF` followed by a single space or tab).
#[must_use]
pub fn unfold_ics_lines(input: &str) -> Vec<String> {
    let normalized = input.replace("\r\n", "\n");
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
/// Handles folded lines, quoted property parameters, nested sub-components (such as
/// `VALARM`), `VALUE=DATE` all-day dates, UTC `Z` timestamps, local/floating timestamps,
/// RFC 5545 text escapes, and `STATUS:CANCELLED`.
#[must_use]
pub fn parse_ics_events(ics_text: &str) -> Vec<CalendarEvent> {
    let lines = unfold_ics_lines(ics_text);
    let mut events = Vec::new();

    #[derive(Default)]
    struct EventBuilder {
        uid: Option<String>,
        summary: Option<String>,
        dtstart: Option<(DateTime<Utc>, bool)>,
        dtend: Option<DateTime<Utc>>,
        location: Option<String>,
        description: Option<String>,
        status: Option<String>,
        recurrence_id: Option<String>,
    }

    let mut current: Option<EventBuilder> = None;
    let mut subcomponent_depth: usize = 0;

    for line in lines {
        let Some((name, params, value)) = split_ics_content_line(&line) else {
            continue;
        };

        if name == "BEGIN" {
            let comp = value.trim().to_ascii_uppercase();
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
            if current.is_some() {
                if subcomponent_depth > 0 {
                    subcomponent_depth -= 1;
                } else if comp == "VEVENT" {
                    if let Some(builder) = current.take() {
                        if let Some((dtstart, all_day)) = builder.dtstart {
                            let summary = builder
                                .summary
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or_else(|| "(No title)".to_owned());
                            let uid = builder.uid.filter(|s| !s.trim().is_empty()).unwrap_or_else(
                                || format!("synthetic:{}:{}", dtstart.timestamp(), summary),
                            );
                            let status = builder
                                .status
                                .map(|s| s.trim().to_ascii_uppercase())
                                .filter(|s| !s.is_empty());
                            let cancelled = status.as_deref() == Some("CANCELLED");

                            events.push(CalendarEvent {
                                uid,
                                summary,
                                dtstart,
                                dtend: builder.dtend,
                                all_day,
                                location: builder.location.filter(|s| !s.trim().is_empty()),
                                description: builder.description.filter(|s| !s.trim().is_empty()),
                                status,
                                cancelled,
                                recurrence_id: builder
                                    .recurrence_id
                                    .filter(|s| !s.trim().is_empty()),
                            });
                        }
                    }
                }
            }
            continue;
        }

        if subcomponent_depth > 0 {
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
            "DTSTART" => {
                let is_date_param = has_value_date_param(&params);
                if let Some(parsed) = parse_ics_datetime(value, is_date_param) {
                    builder.dtstart = Some(parsed);
                }
            }
            "DTEND" => {
                let is_date_param = has_value_date_param(&params);
                if let Some((dt, _)) = parse_ics_datetime(value, is_date_param) {
                    builder.dtend = Some(dt);
                }
            }
            _ => {}
        }
    }

    events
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
        p.split_once('=')
            .is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("VALUE")
                    && v.trim().trim_matches('"').eq_ignore_ascii_case("DATE")
            })
    })
}

fn parse_ics_datetime(raw: &str, force_date: bool) -> Option<(DateTime<Utc>, bool)> {
    let val = raw.trim();
    if force_date || (val.len() == 8 && val.bytes().all(|b| b.is_ascii_digit())) {
        let date = NaiveDate::parse_from_str(val, "%Y%m%d").ok()?;
        let dt = date.and_hms_opt(0, 0, 0)?.and_utc();
        return Some((dt, true));
    }
    if let Some(stripped) = val.strip_suffix('Z').or_else(|| val.strip_suffix('z')) {
        let naive = NaiveDateTime::parse_from_str(stripped, "%Y%m%dT%H%M%S").ok()?;
        return Some((naive.and_utc(), false));
    }
    if let Ok(naive) = NaiveDateTime::parse_from_str(val, "%Y%m%dT%H%M%S") {
        return Some((naive.and_utc(), false));
    }
    None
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

    #[test]
    fn parses_folded_vevents_all_day_utc_local_cancelled_and_ignores_valarm() {
        let ics = concat!(
            "BEGIN:VCALENDAR\r\n",
            "VERSION:2.0\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:evt-1@example.com\r\n",
            "SUMMARY:Quarterly Planning\r\n",
            "  Session\\, Q4\r\n",
            "DTSTART:20261205T150000Z\r\n",
            "DTEND:20261205T163000Z\r\n",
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
            "SUMMARY:Local Dentist\r\n",
            "DTSTART;TZID=\"America/New_York\":20261206T093000\r\n",
            "END:VEVENT\r\n",
            "END:VCALENDAR\r\n"
        );

        let events = parse_ics_events(ics);
        assert_eq!(events.len(), 3);

        assert_eq!(events[0].uid, "evt-1@example.com");
        assert_eq!(events[0].summary, "Quarterly Planning Session, Q4");
        assert_eq!(events[0].location.as_deref(), Some("Room 4B; HQ"));
        assert_eq!(
            events[0].description.as_deref(),
            Some("Bring notes\nLine twocontinued.")
        );
        assert!(!events[0].all_day);
        assert!(!events[0].cancelled);

        assert_eq!(events[1].uid, "evt-2@example.com");
        assert!(events[1].all_day);
        assert!(events[1].cancelled);
        assert_eq!(events[1].status.as_deref(), Some("CANCELLED"));

        assert_eq!(events[2].uid, "evt-3@example.com");
        assert!(!events[2].all_day);
        assert_eq!(events[2].dtstart.to_rfc3339(), "2026-12-06T09:30:00+00:00");
    }
}
