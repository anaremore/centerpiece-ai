//! Encrypted first-class calendar event store (`calendar_events`, Issue #115a, `ADR-063`).
//!
//! Every PII field (`external_id`, `calendar_id`, `title`, `location`, `description_preview`,
//! `attendees`, `organizer`, `html_link`, `recurrence_id`, `local_date`, `tzid`) is sealed inside
//! `payload_enc` via [`VaultCipher`] under a row-bound AEAD AAD that binds all query-critical
//! SQLite columns (`id`, `source`, `calendar_id_index`, `external_id_index`, `starts_at`,
//! `ends_at`, `all_day`, `status`, `trust`). Lookup/uniqueness columns store only keyed
//! HMAC-SHA256 `VaultCipher::blind_index` tokens. Time-window, source, and cancellation filters
//! run on indexed SQLite columns; text queries run strictly in RAM after decryption.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use core_types::{CalendarEventRecord, CalendarEventStatus, TrustTaint};
use rusqlite::types::Value;
use rusqlite::{params, params_from_iter, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::VaultCipher;
use crate::error::{StoreError, StoreResult};
use crate::traits::{CalendarEventFilter, CalendarEventStore};

use super::memory_search::{
    is_valid_embedding, is_valid_embedding_model, seal_embedding, MAX_EMBEDDING_DIMS,
};
use super::{fmt_ts, limit_to_i64, parse_trust, parse_ts, parse_uuid, SqliteStore};

/// Maximum calendar rows decrypted and scanned in RAM during a text search or local-date filter.
pub const MAX_CALENDAR_SEARCH_SCAN: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CalendarEventPayload {
    external_id: String,
    calendar_id: String,
    title: String,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    description_preview: Option<String>,
    #[serde(default)]
    attendees: Vec<String>,
    #[serde(default)]
    organizer: Option<String>,
    #[serde(default)]
    html_link: Option<String>,
    #[serde(default)]
    recurrence_id: Option<String>,
    #[serde(default)]
    local_date: Option<String>,
    #[serde(default)]
    tzid: Option<String>,
}

/// Keyed HMAC-SHA256 blind index for `calendar_events.calendar_id_index`.
pub(crate) fn calendar_id_index(cipher: &VaultCipher, calendar_id: &str) -> String {
    cipher.blind_index("calendar_events:calendar_id", calendar_id)
}

/// Keyed HMAC-SHA256 blind index for `calendar_events.external_id_index`.
pub(crate) fn calendar_external_id_index(cipher: &VaultCipher, external_id: &str) -> String {
    cipher.blind_index("calendar_events:external_id", external_id)
}

/// Row-bound AEAD AAD for `calendar_events.payload_enc`. Binds all query-critical SQLite metadata
/// columns (`id`, `source`, `calendar_id_index`, `external_id_index`, `starts_at`, `ends_at`,
/// `all_day`, `status`, `trust`) with length prefixes on variable fields so tampering with any
/// column (including flipping `status` from `'cancelled'` back to `'confirmed'`) or swapping
/// ciphertext across rows fails decryption.
#[allow(clippy::too_many_arguments)]
pub(crate) fn calendar_event_payload_aad(
    id: &str,
    source: &str,
    calendar_id_index: &str,
    external_id_index: &str,
    starts_at: &str,
    ends_at: &str,
    all_day: i64,
    status: &str,
    trust: &str,
) -> String {
    format!(
        "calendar_events:payload:v2:{id}:{}:{source}:{}:{calendar_id_index}:{}:{external_id_index}:{}:{starts_at}:{}:{ends_at}:{all_day}:{status}:{trust}",
        source.len(),
        calendar_id_index.len(),
        external_id_index.len(),
        starts_at.len(),
        ends_at.len(),
    )
}

/// Row-bound AEAD AAD for `calendar_events.embedding_enc`.
pub(crate) fn calendar_event_embedding_aad(
    id: &str,
    source: &str,
    trust: &str,
    model: &str,
) -> String {
    format!(
        "calendar_events:embedding:{id}:{}:{source}:{trust}:{model}",
        source.len(),
    )
}

fn parse_status(s: &str) -> StoreResult<CalendarEventStatus> {
    CalendarEventStatus::from_str(s).map_err(|err| StoreError::InvalidData(err.to_string()))
}

type ExistingCalendarRow = (
    String,
    String,
    String,
    String,
    String,
    i64,
    String,
    String,
    Vec<u8>,
);

fn find_existing_calendar_event(
    tx: &rusqlite::Transaction<'_>,
    source: &str,
    cal_idx: &str,
    ext_idx: &str,
    fallback_id: &str,
) -> StoreResult<Option<ExistingCalendarRow>> {
    let by_key = tx
        .query_row(
            "SELECT id, calendar_id_index, external_id_index, starts_at, ends_at, all_day, status,
                    trust, payload_enc
             FROM calendar_events
             WHERE source = ?1 AND calendar_id_index = ?2 AND external_id_index = ?3",
            params![source, cal_idx, ext_idx],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                ))
            },
        )
        .optional()?;
    if by_key.is_some() {
        return Ok(by_key);
    }
    tx.query_row(
        "SELECT id, calendar_id_index, external_id_index, starts_at, ends_at, all_day, status,
                trust, payload_enc
         FROM calendar_events
         WHERE id = ?1 AND source = ?2",
        params![fallback_id, source],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        },
    )
    .optional()
    .map_err(Into::into)
}

pub(crate) fn upsert_calendar_event_tx(
    tx: &rusqlite::Transaction<'_>,
    cipher: &VaultCipher,
    event: &CalendarEventRecord,
    now: DateTime<Utc>,
) -> StoreResult<()> {
    // Critical trust invariant: synced calendar events are always UntrustedExternal.
    let trust = TrustTaint::UntrustedExternal;
    let trust_s = trust.as_str();
    let calendar_id = if event.calendar_id.trim().is_empty() {
        "primary"
    } else {
        event.calendar_id.as_str()
    };
    let cal_idx = calendar_id_index(cipher, calendar_id);
    let ext_idx = calendar_external_id_index(cipher, &event.external_id);
    let fallback_id = event.id.to_string();
    let status_s = event.status.as_str();

    let existing = find_existing_calendar_event(tx, &event.source, &cal_idx, &ext_idx, &fallback_id)?;

    let is_bare_tombstone = event.status == CalendarEventStatus::Cancelled
        && (event.title.trim().is_empty() || event.title.trim() == "(No title)");

    if let Some((
        row_id,
        ex_cal_idx,
        ex_ext_idx,
        ex_starts,
        ex_ends,
        ex_all_day,
        ex_status,
        ex_trust,
        ex_payload_enc,
    )) = existing
    {
        let ex_aad = calendar_event_payload_aad(
            &row_id,
            &event.source,
            &ex_cal_idx,
            &ex_ext_idx,
            &ex_starts,
            &ex_ends,
            ex_all_day,
            &ex_status,
            &ex_trust,
        );
        let ex_plain = cipher.decrypt_bytes(&ex_aad, &ex_payload_enc)?;
        let ex_payload: CalendarEventPayload = serde_json::from_slice(&ex_plain)?;

        // When a bare Google Calendar cancellation tombstone arrives (no title/start/end), preserve
        // the existing event's payload and timestamps while flipping `status = 'cancelled'`.
        let (starts_s, ends_s, all_day_i, new_payload) = if is_bare_tombstone {
            (ex_starts.clone(), ex_ends.clone(), ex_all_day, ex_payload.clone())
        } else {
            let payload = CalendarEventPayload {
                external_id: event.external_id.clone(),
                calendar_id: calendar_id.to_owned(),
                title: event.title.clone(),
                location: event.location.clone(),
                description_preview: event.description_preview.clone(),
                attendees: event.attendees.clone(),
                organizer: event.organizer.clone(),
                html_link: event.html_link.clone(),
                recurrence_id: event.recurrence_id.clone(),
                local_date: event.local_date.clone(),
                tzid: event.tzid.clone(),
            };
            (
                fmt_ts(event.starts_at),
                fmt_ts(event.ends_at),
                i64::from(event.all_day),
                payload,
            )
        };

        // If nothing changed on re-poll, skip the write so original `ingested_at`, `updated_at`,
        // and any cached embedding remain intact (prevents unchanged CalDAV re-polls from being
        // wiped by `forget_since`).
        if ex_payload == new_payload
            && ex_cal_idx == cal_idx
            && ex_ext_idx == ext_idx
            && ex_starts == starts_s
            && ex_ends == ends_s
            && ex_all_day == all_day_i
            && ex_status == status_s
            && ex_trust == trust_s
        {
            return Ok(());
        }

        let payload_json = Zeroizing::new(serde_json::to_vec(&new_payload)?);
        let aad = calendar_event_payload_aad(
            &row_id,
            &event.source,
            &cal_idx,
            &ext_idx,
            &starts_s,
            &ends_s,
            all_day_i,
            status_s,
            trust_s,
        );
        let payload_enc = cipher.encrypt_bytes(&aad, &payload_json)?;
        tx.execute(
            "UPDATE calendar_events
             SET calendar_id_index = ?1,
                 external_id_index = ?2,
                 starts_at = ?3,
                 ends_at = ?4,
                 all_day = ?5,
                 status = ?6,
                 trust = ?7,
                 payload_enc = ?8,
                 embedding_enc = NULL,
                 embedding_model = NULL,
                 updated_at = ?9,
                 ingested_at = ?10
             WHERE id = ?11",
            params![
                cal_idx,
                ext_idx,
                starts_s,
                ends_s,
                all_day_i,
                status_s,
                trust_s,
                payload_enc,
                fmt_ts(event.updated_at),
                fmt_ts(now),
                row_id,
            ],
        )?;
    } else {
        let starts_s = fmt_ts(event.starts_at);
        let ends_s = fmt_ts(event.ends_at);
        let all_day_i = i64::from(event.all_day);
        let payload = CalendarEventPayload {
            external_id: event.external_id.clone(),
            calendar_id: calendar_id.to_owned(),
            title: event.title.clone(),
            location: event.location.clone(),
            description_preview: event.description_preview.clone(),
            attendees: event.attendees.clone(),
            organizer: event.organizer.clone(),
            html_link: event.html_link.clone(),
            recurrence_id: event.recurrence_id.clone(),
            local_date: event.local_date.clone(),
            tzid: event.tzid.clone(),
        };
        let payload_json = Zeroizing::new(serde_json::to_vec(&payload)?);
        let aad = calendar_event_payload_aad(
            &fallback_id,
            &event.source,
            &cal_idx,
            &ext_idx,
            &starts_s,
            &ends_s,
            all_day_i,
            status_s,
            trust_s,
        );
        let payload_enc = cipher.encrypt_bytes(&aad, &payload_json)?;
        tx.execute(
            "INSERT INTO calendar_events
                (id, source, external_id_index, calendar_id_index, starts_at, ends_at, all_day,
                 status, trust, payload_enc, updated_at, ingested_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                fallback_id,
                event.source,
                ext_idx,
                cal_idx,
                starts_s,
                ends_s,
                all_day_i,
                status_s,
                trust_s,
                payload_enc,
                fmt_ts(event.updated_at),
                fmt_ts(now),
            ],
        )?;
    }
    Ok(())
}

fn read_calendar_event_row(row: &Row<'_>, cipher: &VaultCipher) -> StoreResult<CalendarEventRecord> {
    let id_str: String = row.get(0)?;
    let source: String = row.get(1)?;
    let external_id_index: String = row.get(2)?;
    let calendar_id_index: String = row.get(3)?;
    let starts_at_s: String = row.get(4)?;
    let ends_at_s: String = row.get(5)?;
    let all_day: i64 = row.get(6)?;
    let status_s: String = row.get(7)?;
    let trust_s: String = row.get(8)?;
    let payload_enc: Vec<u8> = row.get(9)?;
    let updated_at_s: String = row.get(10)?;

    let aad = calendar_event_payload_aad(
        &id_str,
        &source,
        &calendar_id_index,
        &external_id_index,
        &starts_at_s,
        &ends_at_s,
        all_day,
        &status_s,
        &trust_s,
    );
    let plain = cipher.decrypt_bytes(&aad, &payload_enc)?;
    let payload: CalendarEventPayload = serde_json::from_slice(&plain)?;

    Ok(CalendarEventRecord {
        id: parse_uuid(&id_str)?,
        source,
        external_id: payload.external_id,
        calendar_id: payload.calendar_id,
        starts_at: parse_ts(&starts_at_s)?,
        ends_at: parse_ts(&ends_at_s)?,
        all_day: all_day != 0,
        local_date: payload.local_date,
        tzid: payload.tzid,
        status: parse_status(&status_s)?,
        trust: parse_trust(&trust_s)?,
        title: payload.title,
        location: payload.location,
        description_preview: payload.description_preview,
        attendees: payload.attendees,
        organizer: payload.organizer,
        html_link: payload.html_link,
        recurrence_id: payload.recurrence_id,
        updated_at: parse_ts(&updated_at_s)?,
    })
}

fn query_terms(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().to_lowercase();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let words: Vec<String> = trimmed.split_whitespace().map(str::to_owned).collect();
    if words.is_empty() {
        vec![trimmed]
    } else {
        words
    }
}

fn all_day_overlaps_local_dates(
    event: &CalendarEventRecord,
    first: NaiveDate,
    last: NaiveDate,
) -> bool {
    let ev_first = event
        .local_date
        .as_deref()
        .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
        .unwrap_or_else(|| event.starts_at.date_naive());
    let span_days = (event.ends_at.date_naive() - event.starts_at.date_naive()).num_days();
    let ev_last = if span_days > 1 {
        ev_first
            .checked_add_signed(Duration::days(span_days - 1))
            .unwrap_or(ev_first)
    } else {
        ev_first
    };
    ev_first <= last && ev_last >= first
}

fn matches_calendar_ram_filters(
    event: &CalendarEventRecord,
    filter: &CalendarEventFilter,
    query_needles: &[String],
) -> bool {
    // Exact all-day window check across time zones.
    if event.all_day {
        if let Some((first, last)) = filter.local_date_range {
            if !all_day_overlaps_local_dates(event, first, last) {
                return false;
            }
        } else {
            if let Some(to) = filter.to {
                if event.starts_at >= to {
                    return false;
                }
            }
            if let Some(from) = filter.from {
                if !(event.ends_at > from || event.starts_at >= from) {
                    return false;
                }
            }
        }
    }
    if query_needles.is_empty() {
        return true;
    }
    let mut haystack = String::with_capacity(event.title.len() + 64);
    haystack.push_str(&event.title);
    if let Some(loc) = &event.location {
        haystack.push('\n');
        haystack.push_str(loc);
    }
    if let Some(desc) = &event.description_preview {
        haystack.push('\n');
        haystack.push_str(desc);
    }
    if let Some(org) = &event.organizer {
        haystack.push('\n');
        haystack.push_str(org);
    }
    for attendee in &event.attendees {
        haystack.push('\n');
        haystack.push_str(attendee);
    }
    let lower = haystack.to_lowercase();
    query_needles.iter().all(|term| lower.contains(term))
}

#[async_trait]
impl CalendarEventStore for SqliteStore {
    async fn upsert_calendar_events(&self, events: &[CalendarEventRecord]) -> StoreResult<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let events = events.to_vec();
        let now = Utc::now();
        self.with_writer(move |conn, cipher| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            for event in &events {
                upsert_calendar_event_tx(&tx, cipher, event, now)?;
            }
            tx.commit()?;
            Ok(events.len())
        })
        .await
    }

    async fn get_calendar_event(&self, id: Uuid) -> StoreResult<Option<CalendarEventRecord>> {
        let id_str = id.to_string();
        self.with_reader(move |conn, cipher| {
            let mut stmt = conn.prepare(
                "SELECT id, source, external_id_index, calendar_id_index, starts_at, ends_at,
                        all_day, status, trust, payload_enc, updated_at
                 FROM calendar_events WHERE id = ?1",
            )?;
            let mut rows = stmt.query(params![id_str])?;
            match rows.next()? {
                Some(row) => Ok(Some(read_calendar_event_row(row, cipher)?)),
                None => Ok(None),
            }
        })
        .await
    }

    async fn list_calendar_events(
        &self,
        filter: &CalendarEventFilter,
    ) -> StoreResult<Vec<CalendarEventRecord>> {
        let filter = filter.clone();
        let now_s = fmt_ts(Utc::now());
        self.with_reader(move |conn, cipher| {
            let mut sql = String::from(
                "SELECT id, source, external_id_index, calendar_id_index, starts_at, ends_at,
                        all_day, status, trust, payload_enc, updated_at
                 FROM calendar_events WHERE 1 = 1",
            );
            let mut p: Vec<Value> = Vec::new();
            if !filter.include_cancelled {
                sql.push_str(" AND status <> 'cancelled'");
            }
            if let Some(source) = &filter.source {
                sql.push_str(" AND source = ?");
                p.push(Value::Text(source.clone()));
            }
            // Push time bounds into indexed `(starts_at, ends_at)` columns; widen all-day SQL
            // bounds by ±1 day (with checked arithmetic) so any local UTC offset (-12..+14) is
            // captured before exact check without overflowing on extreme dates.
            if filter.from.is_some() || filter.to.is_some() {
                let mut timed = Vec::new();
                let mut all_day = Vec::new();
                let mut timed_p = Vec::new();
                let mut all_day_p = Vec::new();
                if let Some(to) = filter.to {
                    let wide_to = to.checked_add_signed(Duration::days(1)).unwrap_or(to);
                    timed.push("starts_at < ?");
                    timed_p.push(Value::Text(fmt_ts(to)));
                    all_day.push("starts_at < ?");
                    all_day_p.push(Value::Text(fmt_ts(wide_to)));
                }
                if let Some(from) = filter.from {
                    let wide_from = from.checked_sub_signed(Duration::days(1)).unwrap_or(from);
                    timed.push("(ends_at > ? OR starts_at >= ?)");
                    timed_p.push(Value::Text(fmt_ts(from)));
                    timed_p.push(Value::Text(fmt_ts(from)));
                    all_day.push("ends_at > ?");
                    all_day_p.push(Value::Text(fmt_ts(wide_from)));
                }
                sql.push_str(" AND ((all_day = 0 AND ");
                sql.push_str(&timed.join(" AND "));
                sql.push_str(") OR (all_day = 1 AND ");
                sql.push_str(&all_day.join(" AND "));
                sql.push_str("))");
                p.extend(timed_p);
                p.extend(all_day_p);
            } else if let Some((first, last)) = filter.local_date_range {
                let low = first
                    .checked_sub_signed(Duration::days(1))
                    .unwrap_or(first)
                    .and_hms_opt(0, 0, 0)
                    .unwrap_or_default()
                    .and_utc();
                let high = last
                    .checked_add_signed(Duration::days(2))
                    .unwrap_or(last)
                    .and_hms_opt(0, 0, 0)
                    .unwrap_or_default()
                    .and_utc();
                sql.push_str(" AND starts_at < ? AND ends_at > ?");
                p.push(Value::Text(fmt_ts(high)));
                p.push(Value::Text(fmt_ts(low)));
            }

            let query_needles = filter
                .query
                .as_deref()
                .map(query_terms)
                .unwrap_or_default();

            // Review N2: when searching by keyword with no explicit date bounds ("when's my
            // dentist appointment?"), prioritize upcoming/in-progress events (soonest-first)
            // ahead of historical events (most-recent-first) so upcoming matches are never
            // hidden behind 2,000 old events.
            if filter.from.is_none()
                && filter.to.is_none()
                && filter.local_date_range.is_none()
                && !query_needles.is_empty()
            {
                sql.push_str(
                    " ORDER BY CASE WHEN ends_at >= ? THEN 0 ELSE 1 END ASC,
                               CASE WHEN ends_at >= ? THEN starts_at END ASC,
                               starts_at DESC, id DESC",
                );
                p.push(Value::Text(now_s.clone()));
                p.push(Value::Text(now_s));
            } else {
                sql.push_str(" ORDER BY starts_at ASC, id ASC");
            }
            let needs_ram_pass =
                !query_needles.is_empty() || filter.local_date_range.is_some() || filter.from.is_some() || filter.to.is_some();

            if let Some(limit) = filter.limit {
                if limit == 0 {
                    return Ok(Vec::new());
                }
                if !needs_ram_pass {
                    sql.push_str(" LIMIT ?");
                    p.push(Value::Integer(limit_to_i64(limit)));
                } else {
                    sql.push_str(" LIMIT ?");
                    p.push(Value::Integer(limit_to_i64(MAX_CALENDAR_SEARCH_SCAN)));
                }
            } else if needs_ram_pass {
                sql.push_str(" LIMIT ?");
                p.push(Value::Integer(limit_to_i64(MAX_CALENDAR_SEARCH_SCAN)));
            }

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(params_from_iter(p.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let event = read_calendar_event_row(row, cipher)?;
                if matches_calendar_ram_filters(&event, &filter, &query_needles) {
                    out.push(event);
                    if let Some(limit) = filter.limit {
                        if out.len() >= limit {
                            break;
                        }
                    }
                }
            }
            Ok(out)
        })
        .await
    }

    async fn delete_calendar_events_by_source(&self, source: &str) -> StoreResult<u64> {
        let source = source.to_owned();
        self.with_writer(move |conn, _| {
            let deleted = conn.execute(
                "DELETE FROM calendar_events WHERE source = ?1",
                params![source],
            )?;
            Ok(deleted as u64)
        })
        .await
    }

    async fn delete_calendar_events_since(&self, since: DateTime<Utc>) -> StoreResult<u64> {
        self.with_writer(move |conn, _| {
            let since = fmt_ts(since);
            let deleted = conn.execute(
                "DELETE FROM calendar_events WHERE ingested_at >= ?1 OR updated_at >= ?1",
                params![since],
            )?;
            Ok(deleted as u64)
        })
        .await
    }

    async fn set_calendar_event_embedding_if_unchanged(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
        expected_updated_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        if !is_valid_embedding_model(model) {
            return Err(StoreError::InvalidData(
                "embedding model must be 1-256 printable ASCII characters".to_owned(),
            ));
        }
        if !is_valid_embedding(embedding) {
            return Err(StoreError::InvalidData(format!(
                "embedding must have 1-{MAX_EMBEDDING_DIMS} finite values"
            )));
        }
        let model = model.to_owned();
        let vector = Zeroizing::new(embedding.to_vec());
        self.with_writer(move |conn, cipher| {
            let id_str = id.to_string();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let row: Option<(String, String, String)> = tx
                .query_row(
                    "SELECT source, trust, updated_at FROM calendar_events WHERE id = ?1",
                    params![&id_str],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((source, trust, current)) = row else {
                return Ok(false);
            };
            if parse_ts(&current)? != expected_updated_at {
                return Ok(false);
            }
            let aad = calendar_event_embedding_aad(&id_str, &source, &trust, &model);
            let sealed = seal_embedding(cipher, &aad, &vector)?;
            let changed = tx.execute(
                "UPDATE calendar_events SET embedding_enc = ?1, embedding_model = ?2
                 WHERE id = ?3 AND source = ?4 AND trust = ?5 AND updated_at = ?6",
                params![sealed, model, id_str, source, trust, current],
            )?;
            tx.commit()?;
            Ok(changed == 1)
        })
        .await
    }
}
