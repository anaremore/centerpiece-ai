//! Idempotent one-time / startup backfill from legacy `raw_captures` into first-class encrypted
//! `emails` and `calendar_events` tables (Issue #115a, `ADR-063`).

use chrono::{DateTime, Duration, NaiveDate, Utc};
use core_types::{
    CalendarEventRecord, CalendarEventStatus, DomainTag, EmailRecord, RawCapture, TrustTaint,
    MAX_EMAIL_SNIPPET_CHARS,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde_json::Value;

use crate::error::StoreResult;
use crate::traits::BackfillCounts;

use super::calendar_events::upsert_calendar_event_tx;
use super::emails::upsert_email_tx;
use super::raw_captures::{read_capture_row, CAPTURE_COLUMNS};
use super::{fmt_ts, parse_ts, SqliteStore};

fn meta_json(capture: &RawCapture) -> Value {
    capture
        .metadata_json
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or(Value::Null)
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
        .map(|dt| dt.with_timezone(&Utc))
}

fn header_line(content: &str, name: &str) -> Option<String> {
    content
        .lines()
        .take_while(|line| !line.is_empty())
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn flat_snippet(body: &str) -> String {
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

fn split_addresses(raw: Option<String>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

fn account_label_of_source(source: &str) -> Option<String> {
    let label = if let Some(rest) = source.strip_prefix("google:") {
        rest.strip_suffix(":gmail").unwrap_or(rest)
    } else {
        source
            .strip_prefix("imap:")
            .or_else(|| source.strip_prefix("jmap:"))
            .unwrap_or(source)
    };
    (!label.is_empty()).then(|| label.to_owned())
}

fn capture_to_email(capture: &RawCapture) -> EmailRecord {
    let meta = meta_json(capture);
    let external_id = meta_str(&meta, "email_id")
        .or_else(|| {
            let uid = meta.get("uid").and_then(Value::as_u64)?;
            let uv = meta.get("uid_validity").and_then(Value::as_u64).unwrap_or(0);
            let mb = meta_str(&meta, "mailbox").unwrap_or_else(|| "INBOX".to_owned());
            Some(format!("{mb}:{uv}:{uid}"))
        })
        .or_else(|| meta_str(&meta, "message_id"))
        .unwrap_or_else(|| capture.id.to_string());
    let from = meta_str(&meta, "from")
        .or_else(|| header_line(&capture.content, "From"))
        .unwrap_or_default();
    let to = split_addresses(meta_str(&meta, "to").or_else(|| header_line(&capture.content, "To")));
    let subject = meta_str(&meta, "subject")
        .or_else(|| header_line(&capture.content, "Subject"))
        .unwrap_or_else(|| "(No subject)".to_owned());
    let received_at = meta_time(&meta, "received_at").unwrap_or(capture.captured_at);
    let body_preview = capture
        .content
        .split_once("\n\n")
        .map_or_else(String::new, |(_, body)| body.trim().to_owned());
    let snippet = flat_snippet(&body_preview);
    let has_attachment = meta
        .get("has_attachment")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let message_id = meta_str(&meta, "message_id");
    let thread_key = meta_str(&meta, "thread_id");

    EmailRecord {
        id: capture.id,
        source: capture.source.clone(),
        external_id,
        thread_key,
        message_id,
        from,
        to,
        cc: Vec::new(),
        subject,
        snippet,
        body_preview,
        labels: Vec::new(),
        account_label: account_label_of_source(&capture.source),
        received_at,
        is_unread: false,
        has_attachment,
        trust: TrustTaint::UntrustedExternal,
        updated_at: capture.captured_at,
        deleted_at: None,
    }
}

fn capture_to_calendar_event(capture: &RawCapture) -> Option<CalendarEventRecord> {
    let meta = meta_json(capture);
    let calendar_id = meta_str(&meta, "calendar_id").unwrap_or_else(|| "primary".to_owned());
    let recurrence_id =
        meta_str(&meta, "recurrence_id").or_else(|| meta_str(&meta, "recurring_event_id"));
    let external_id = if let Some(event_id) = meta_str(&meta, "event_id") {
        event_id
    } else if let Some(uid) = meta_str(&meta, "uid") {
        match &recurrence_id {
            Some(rec) => format!("{uid}:{rec}"),
            None => uid,
        }
    } else {
        capture.id.to_string()
    };

    let cancelled = meta
        .get("cancelled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || meta_str(&meta, "status").is_some_and(|s| s.eq_ignore_ascii_case("cancelled"));

    let status = if cancelled {
        CalendarEventStatus::Cancelled
    } else if meta_str(&meta, "status").is_some_and(|s| s.eq_ignore_ascii_case("tentative")) {
        CalendarEventStatus::Tentative
    } else {
        CalendarEventStatus::Confirmed
    };

    let all_day = meta
        .get("all_day")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tzid = meta_str(&meta, "time_zone").or_else(|| meta_str(&meta, "tzid"));
    let local_date = meta_str(&meta, "local_date")
        .and_then(|d| NaiveDate::parse_from_str(&d, "%Y-%m-%d").ok())
        .or_else(|| {
            let raw = meta_str(&meta, "dtstart_raw")?;
            NaiveDate::parse_from_str(raw.get(..8)?, "%Y%m%d").ok()
        });

    let start_utc = meta_time(&meta, "start_utc").or_else(|| meta_time(&meta, "dtstart_utc"));
    let end_utc = meta_time(&meta, "end_utc").or_else(|| meta_time(&meta, "dtend_utc"));

    let (starts_at, ends_at) = if let Some(start) = start_utc {
        let end = end_utc.unwrap_or_else(|| {
            if all_day {
                start + Duration::days(1)
            } else {
                start
            }
        });
        (start, end)
    } else if let Some(date) = local_date {
        let start = date.and_hms_opt(0, 0, 0).unwrap_or_default().and_utc();
        let end = end_utc.unwrap_or_else(|| start + Duration::days(1));
        (start, end)
    } else if cancelled {
        // Bare Google Calendar tombstone (no summary, no start/end).
        (capture.captured_at, capture.captured_at)
    } else {
        return None;
    };

    let title = meta_str(&meta, "summary").unwrap_or_else(|| {
        if cancelled {
            String::new()
        } else {
            "(No title)".to_owned()
        }
    });
    if !cancelled && meta_str(&meta, "summary").is_none() {
        return None;
    }

    let description_preview = capture
        .content
        .split_once("\n\n")
        .map(|(_, body)| body.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| meta_str(&meta, "description"));
    let updated_at = meta_time(&meta, "updated").unwrap_or(capture.captured_at);

    Some(CalendarEventRecord {
        id: capture.id,
        source: capture.source.clone(),
        external_id,
        calendar_id,
        starts_at,
        ends_at,
        all_day,
        local_date: local_date.map(|d| d.format("%Y-%m-%d").to_string()),
        tzid,
        status,
        trust: TrustTaint::UntrustedExternal,
        title,
        location: meta_str(&meta, "location"),
        description_preview,
        attendees: Vec::new(),
        organizer: None,
        html_link: None,
        recurrence_id,
        updated_at,
    })
}

impl SqliteStore {
    /// Idempotent startup backfill from non-expired `raw_captures` (`email` and `calendar`
    /// domains) into first-class encrypted `emails` and `calendar_events` tables (Issue #115a,
    /// `ADR-063`).
    ///
    /// Processes captures oldest-first so newer edits and cancelled calendar tombstones supersede
    /// older captures, and never overwrites rows in `emails`/`calendar_events` whose `updated_at`
    /// is already at or after the capture's timestamp.
    pub async fn backfill_email_and_calendar_from_raw_captures(&self) -> StoreResult<BackfillCounts> {
        let now = Utc::now();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let sql = format!(
                "SELECT {CAPTURE_COLUMNS} FROM raw_captures
                 WHERE expires_at > ?1 AND domain IN ('email', 'calendar')
                 ORDER BY captured_at ASC, rowid ASC"
            );
            let captures = {
                let mut stmt = tx.prepare(&sql)?;
                let mut rows = stmt.query(params![fmt_ts(now)])?;
                let mut list = Vec::new();
                while let Some(row) = rows.next()? {
                    list.push(read_capture_row(row, cipher)?);
                }
                list
            };

            let mut counts = BackfillCounts::default();
            for capture in &captures {
                match capture.domain {
                    DomainTag::Email => {
                        let email = capture_to_email(capture);
                        let existing_updated: Option<String> = tx
                            .query_row(
                                "SELECT updated_at FROM emails WHERE source = ?1 AND external_id = ?2",
                                params![&email.source, &email.external_id],
                                |r| r.get(0),
                            )
                            .optional()?;
                        if let Some(existing_s) = existing_updated {
                            if parse_ts(&existing_s)? >= email.updated_at {
                                continue;
                            }
                        }
                        upsert_email_tx(&tx, cipher, &email, now)?;
                        counts.emails_backfilled += 1;
                    }
                    DomainTag::Calendar => {
                        let Some(event) = capture_to_calendar_event(capture) else {
                            continue;
                        };
                        let existing: Option<(String, String)> = tx
                            .query_row(
                                "SELECT status, updated_at FROM calendar_events
                                 WHERE source = ?1 AND calendar_id = ?2 AND external_id = ?3",
                                params![&event.source, &event.calendar_id, &event.external_id],
                                |r| Ok((r.get(0)?, r.get(1)?)),
                            )
                            .optional()?;
                        if let Some((existing_status, existing_s)) = existing {
                            let existing_ts = parse_ts(&existing_s)?;
                            // Never let an older capture resurrect a cancelled event, and skip
                            // captures already applied at or after this timestamp.
                            let already_cancelled = existing_status == "cancelled";
                            let is_newer_tombstone =
                                event.status == CalendarEventStatus::Cancelled && !already_cancelled;
                            if existing_ts > event.updated_at
                                || (existing_ts == event.updated_at && !is_newer_tombstone)
                                || (already_cancelled && event.status != CalendarEventStatus::Cancelled && existing_ts >= event.updated_at)
                            {
                                continue;
                            }
                        }
                        let is_tombstone = event.status == CalendarEventStatus::Cancelled;
                        upsert_calendar_event_tx(&tx, cipher, &event, now)?;
                        if is_tombstone {
                            counts.calendar_tombstones_applied += 1;
                        } else {
                            counts.calendar_events_backfilled += 1;
                        }
                    }
                    _ => {}
                }
            }
            tx.commit()?;
            Ok(counts)
        })
        .await
    }
}
