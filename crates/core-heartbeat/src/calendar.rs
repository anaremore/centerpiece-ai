//! Issue #81: the calendar facts the calm proactive rules read from stored captures.
//!
//! Calendar connectors (Google Calendar, CalDAV) store each event version as a
//! `DomainTag::Calendar` raw capture whose `metadata_json` carries structured fields. This module
//! reads those fields the same way `core-api`'s calendar card does (newest capture of an event
//! wins; a cancelled newest capture hides the event) and nothing else: no network, no LLM.
//!
//! Event titles are external text (`TrustTaint::UntrustedExternal`). The rules use them only to
//! *match* related records and never copy them into an insight: [`CalendarEvent::title`] is
//! `pub(crate)` and redacted from `Debug`.

use std::collections::HashSet;
use std::fmt;

use chrono::{DateTime, FixedOffset, Local, NaiveDate, NaiveTime, Offset, TimeZone, Utc};
use core_store::{RawCaptureFilter, RawCaptureStore};
use core_types::{DomainTag, RawCapture, TrustTaint};
use serde_json::Value;

use crate::error::HeartbeatResult;

/// Newest calendar captures read per evaluation (each event version is one capture).
pub const CALENDAR_SCAN_LIMIT: usize = 500;

/// The time zone the rules use for "today", "this week" and clock times in insight text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DayZone {
    /// The machine's local zone (what the daemon runs with).
    #[default]
    System,
    /// A fixed offset (tests, or a configured zone).
    Fixed(FixedOffset),
}

impl DayZone {
    /// UTC, as a fixed zone.
    #[must_use]
    pub fn utc() -> Self {
        Self::Fixed(Utc.fix())
    }

    /// The local date of `at`.
    #[must_use]
    pub fn date_of(self, at: DateTime<Utc>) -> NaiveDate {
        match self {
            Self::System => at.with_timezone(&Local).date_naive(),
            Self::Fixed(offset) => at.with_timezone(&offset).date_naive(),
        }
    }

    /// The local wall-clock time of `at`.
    #[must_use]
    pub fn time_of(self, at: DateTime<Utc>) -> NaiveTime {
        match self {
            Self::System => at.with_timezone(&Local).time(),
            Self::Fixed(offset) => at.with_timezone(&offset).time(),
        }
    }

    /// Local midnight starting `date`, as UTC (the earlier instant if ambiguous; the wall clock
    /// read as UTC if the zone skips midnight).
    #[must_use]
    pub fn midnight(self, date: NaiveDate) -> DateTime<Utc> {
        let naive = date.and_time(NaiveTime::MIN);
        let local = match self {
            Self::System => Local
                .from_local_datetime(&naive)
                .earliest()
                .map(|at| at.with_timezone(&Utc)),
            Self::Fixed(offset) => offset
                .from_local_datetime(&naive)
                .earliest()
                .map(|at| at.with_timezone(&Utc)),
        };
        local.unwrap_or_else(|| naive.and_utc())
    }
}

/// One current calendar event, read from the newest capture of it.
#[derive(Clone)]
pub struct CalendarEvent {
    /// Identity across captures (Google calendar + event id, or CalDAV uid + recurrence id).
    pub(crate) key: String,
    /// The event's title. External text: used for matching only, never put in an insight.
    pub(crate) title: String,
    pub start_utc: Option<DateTime<Utc>>,
    /// Issue #104 (`ADR-066`): event end time (`end_utc` / `dtend_utc`), used to expire
    /// `MeetingPrepRule` insights automatically once the meeting ends.
    pub end_utc: Option<DateTime<Utc>>,
    pub all_day: bool,
    /// The event's own local date (Google `local_date`, CalDAV `DTSTART` date), if known.
    pub local_date: Option<NaiveDate>,
    pub trust: TrustTaint,
}

impl fmt::Debug for CalendarEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CalendarEvent")
            .field("key", &"[REDACTED]")
            .field("title", &"[REDACTED]")
            .field("start_utc", &self.start_utc)
            .field("end_utc", &self.end_utc)
            .field("all_day", &self.all_day)
            .field("local_date", &self.local_date)
            .field("trust", &self.trust)
            .finish()
    }
}

impl CalendarEvent {
    /// The local date the event happens on: its start in `zone`, else its own date.
    #[must_use]
    pub fn date_in(&self, zone: DayZone) -> Option<NaiveDate> {
        match (self.all_day, self.start_utc) {
            (false, Some(start)) => Some(zone.date_of(start)),
            _ => self.local_date,
        }
    }

    /// A timed (not all-day) event: what makes a day busy.
    #[must_use]
    pub fn is_timed(&self) -> bool {
        !self.all_day
    }
}

fn meta_str(meta: &Value, key: &str) -> Option<String> {
    meta.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn meta_time(meta: &Value, key: &str) -> Option<DateTime<Utc>> {
    meta_str(meta, key)
        .and_then(|raw| DateTime::parse_from_rfc3339(&raw).ok())
        .map(|at| at.with_timezone(&Utc))
}

enum Parsed {
    Event(CalendarEvent),
    /// Cancelled: hides every older capture of the same event.
    Cancelled(String),
}

fn parse(capture: &RawCapture, zone: DayZone) -> Option<Parsed> {
    let meta: Value = capture
        .metadata_json
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())?;
    let key = match (meta_str(&meta, "event_id"), meta_str(&meta, "uid")) {
        (Some(id), _) => format!(
            "g:{}:{id}",
            meta_str(&meta, "calendar_id").unwrap_or_default()
        ),
        (None, Some(uid)) => format!(
            "c:{uid}:{}",
            meta_str(&meta, "recurrence_id").unwrap_or_default()
        ),
        (None, None) => capture.id.to_string(),
    };
    let cancelled = meta
        .get("cancelled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || meta_str(&meta, "status").is_some_and(|s| s.eq_ignore_ascii_case("cancelled"));
    if cancelled {
        return Some(Parsed::Cancelled(key));
    }
    let title = meta_str(&meta, "summary").unwrap_or_default();
    let all_day = meta
        .get("all_day")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    // Google (`start_utc`/`end_utc`) or CalDAV (`dtstart_utc`/`dtend_utc`).
    let start_utc = meta_time(&meta, "start_utc").or_else(|| meta_time(&meta, "dtstart_utc"));
    let end_utc = meta_time(&meta, "end_utc").or_else(|| meta_time(&meta, "dtend_utc"));
    let local_date = meta_str(&meta, "local_date")
        .and_then(|d| NaiveDate::parse_from_str(&d, "%Y-%m-%d").ok())
        .or_else(|| {
            let raw = meta_str(&meta, "dtstart_raw")?;
            NaiveDate::parse_from_str(raw.get(..8)?, "%Y%m%d").ok()
        })
        .or_else(|| start_utc.map(|at| zone.date_of(at)));
    if start_utc.is_none() && local_date.is_none() {
        return None;
    }
    Some(Parsed::Event(CalendarEvent {
        key,
        title,
        start_utc,
        end_utc,
        all_day,
        local_date,
        trust: capture.trust,
    }))
}

/// The current events of the newest [`CALENDAR_SCAN_LIMIT`] calendar captures: one per event
/// (its newest capture), cancelled events left out.
pub async fn current_events(
    store: &dyn RawCaptureStore,
    zone: DayZone,
) -> HeartbeatResult<Vec<CalendarEvent>> {
    let captures = store
        .list_raw_captures(&RawCaptureFilter {
            domain: Some(DomainTag::Calendar),
            unconsolidated_only: false,
            newest_first: true,
            limit: Some(CALENDAR_SCAN_LIMIT),
            ..RawCaptureFilter::default()
        })
        .await?;
    let mut seen = HashSet::new();
    let mut events = Vec::new();
    for capture in &captures {
        if capture.domain != DomainTag::Calendar {
            continue;
        }
        match parse(capture, zone) {
            Some(Parsed::Event(event)) => {
                if seen.insert(event.key.clone()) {
                    events.push(event);
                }
            }
            Some(Parsed::Cancelled(key)) => {
                seen.insert(key);
            }
            None => {}
        }
    }
    Ok(events)
}

/// The timed events on local `date`, and the least trust among them.
pub async fn timed_events_on(
    store: &dyn RawCaptureStore,
    zone: DayZone,
    date: NaiveDate,
) -> HeartbeatResult<(usize, TrustTaint)> {
    let events = current_events(store, zone).await?;
    let mut count = 0;
    let mut trust = TrustTaint::TrustedUser;
    for event in events
        .iter()
        .filter(|e| e.is_timed() && e.date_in(zone) == Some(date))
    {
        count += 1;
        trust = trust.combine(event.trust);
    }
    Ok((count, trust))
}
