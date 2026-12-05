//! `POST /api/v1/companion/ingest` (Issue #10b): what the phone companion sends — health
//! readings, Share Sheet items, notification snippets and quick notes.
//!
//! Available on this machine and to paired devices inside their encrypted session. Everything is
//! `UntrustedExternal`, whoever sends it: the text was written by other apps and web pages, and a
//! phone's own notes pass through clipboard and keyboard. Bounded at every level (64 KiB body,
//! 50 items, per-field lengths, timestamps within ~400 days), unknown fields are refused, and
//! items are deduplicated by `companion:<device_id>:<external_id>`, so a device can retry a batch
//! but never overwrite or collide with another device's items. Devices with the
//! `voice_satellite` role may not use it. The audit event names the device and counts only.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use chrono::{DateTime, Duration, Utc};
use core_connectors::{deterministic_uuid, IngestItem, IngestRecord, IngestSink};
use core_store::{AuditStore, DeviceStore};
use core_types::{DeviceRole, DomainTag, HealthMetric, RawCapture, TrustTaint};
use serde::Deserialize;
use serde_json::json;

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson},
    records::audit_event,
    to_completion, AppState,
};

/// Largest accepted body.
pub const MAX_COMPANION_BODY_BYTES: usize = 64 * 1024;
/// Most items in one request.
pub const MAX_COMPANION_ITEMS: usize = 50;
const MAX_EXTERNAL_ID_LEN: usize = 128;
const MAX_TEXT_CHARS: usize = 4_000;
const MAX_TITLE_CHARS: usize = 256;
const MAX_APP_CHARS: usize = 128;
const MAX_URL_LEN: usize = 2_048;
const MAX_METRIC_TYPE_LEN: usize = 64;
const MAX_UNIT_LEN: usize = 16;
/// How old an item may be: a year of health history plus some slack.
const MAX_AGE_DAYS: i64 = 400;
/// Clock skew allowed for a phone whose clock runs ahead.
const MAX_FUTURE_MINUTES: i64 = 10;
/// How long a companion item stays a raw capture before consolidation or expiry.
const CAPTURE_TTL_HOURS: i64 = 72;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompanionBatch {
    items: Vec<CompanionItem>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum CompanionItem {
    HealthMetric(HealthItem),
    Share(ShareItem),
    Notification(NotificationItem),
    Note(NoteItem),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HealthItem {
    external_id: String,
    metric_type: String,
    value: f64,
    #[serde(default)]
    unit: String,
    recorded_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareItem {
    external_id: String,
    title: Option<String>,
    text: Option<String>,
    url: Option<String>,
    domain: Option<DomainTag>,
    captured_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationItem {
    external_id: String,
    app: String,
    title: Option<String>,
    text: String,
    domain: Option<DomainTag>,
    posted_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NoteItem {
    external_id: String,
    text: String,
    domain: Option<DomainTag>,
    captured_at: DateTime<Utc>,
}

impl CompanionItem {
    const fn kind(&self) -> &'static str {
        match self {
            Self::HealthMetric(_) => "health_metric",
            Self::Share(_) => "share",
            Self::Notification(_) => "notification",
            Self::Note(_) => "note",
        }
    }
}

fn invalid(index: usize, message: &str) -> ApiError {
    ApiError::invalid(format!("item {index}: {message}"))
}

fn external_id(index: usize, id: &str) -> Result<(), ApiError> {
    let ok = !id.is_empty()
        && id.len() <= MAX_EXTERNAL_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(invalid(
            index,
            "external_id has 1 to 128 of the characters A-Z a-z 0-9 . _ : -",
        ))
    }
}

/// Text up to `max` characters, without NUL or other control characters except line breaks
/// and tabs. Empty is allowed here; callers decide whether something must be present.
fn text(index: usize, field: &str, value: &str, max: usize) -> Result<(), ApiError> {
    if value.chars().count() > max {
        return Err(invalid(
            index,
            &format!("{field} is longer than {max} characters"),
        ));
    }
    if value
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(invalid(
            index,
            &format!("{field} contains control characters"),
        ));
    }
    Ok(())
}

fn timestamp(index: usize, at: DateTime<Utc>, now: DateTime<Utc>) -> Result<(), ApiError> {
    if at > now + Duration::minutes(MAX_FUTURE_MINUTES) || at < now - Duration::days(MAX_AGE_DAYS) {
        return Err(invalid(index, "the timestamp is in the future or too old"));
    }
    Ok(())
}

/// The data's domain: any but `Public`, which would let a phone mark its items as fit for the
/// cloud. A client that names none gets `fallback`.
fn domain(
    index: usize,
    domain: Option<DomainTag>,
    fallback: DomainTag,
) -> Result<DomainTag, ApiError> {
    match domain.unwrap_or(fallback) {
        DomainTag::Public => Err(invalid(index, "companion items cannot be public")),
        domain => Ok(domain),
    }
}

fn url(index: usize, value: &str) -> Result<(), ApiError> {
    if value.len() > MAX_URL_LEN {
        return Err(invalid(index, "url is too long"));
    }
    match url::Url::parse(value) {
        Ok(url) if matches!(url.scheme(), "http" | "https") => Ok(()),
        _ => Err(invalid(index, "url must be an http or https address")),
    }
}

/// Validates one item and turns it into the record to store.
fn record(
    index: usize,
    item: CompanionItem,
    sender: &str,
    now: DateTime<Utc>,
) -> Result<IngestItem, ApiError> {
    let trust = TrustTaint::UntrustedExternal;
    let kind = item.kind();
    let source = format!("companion:{sender}");
    let capture = |id: &str,
                   content: String,
                   domain: DomainTag,
                   at: DateTime<Utc>,
                   meta: serde_json::Value|
     -> IngestItem {
        let dedup_key = format!("companion:{sender}:{id}");
        let capture = RawCapture {
            id: deterministic_uuid(&dedup_key),
            source: source.clone(),
            content,
            domain,
            trust,
            metadata_json: Some(meta.to_string()),
            captured_at: at,
            expires_at: now + Duration::hours(CAPTURE_TTL_HOURS),
            consolidated: false,
        };
        IngestItem::new(dedup_key, IngestRecord::RawCapture(capture))
    };
    Ok(match item {
        CompanionItem::HealthMetric(item) => {
            external_id(index, &item.external_id)?;
            timestamp(index, item.recorded_at, now)?;
            let type_ok = !item.metric_type.is_empty()
                && item.metric_type.len() <= MAX_METRIC_TYPE_LEN
                && item
                    .metric_type
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            if !type_ok {
                return Err(invalid(index, "metric_type has 1 to 64 of a-z 0-9 _"));
            }
            let unit_ok = item.unit.len() <= MAX_UNIT_LEN
                && item.unit.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'%' | b'_' | b'.' | b'-')
                });
            if !unit_ok {
                return Err(invalid(index, "unit has up to 16 of A-Z a-z 0-9 / % _ . -"));
            }
            if !item.value.is_finite() || item.value.abs() > 1e9 {
                return Err(invalid(index, "value must be a finite number"));
            }
            let dedup_key = format!("companion:{sender}:{}", item.external_id);
            let metric = HealthMetric {
                id: deterministic_uuid(&dedup_key),
                metric_type: item.metric_type,
                value: item.value,
                unit: item.unit,
                source,
                recorded_at: item.recorded_at,
                domain: DomainTag::Health,
                trust,
            };
            IngestItem::new(dedup_key, IngestRecord::HealthMetric(metric))
        }
        CompanionItem::Share(item) => {
            external_id(index, &item.external_id)?;
            timestamp(index, item.captured_at, now)?;
            let title = item.title.unwrap_or_default();
            let body = item.text.unwrap_or_default();
            text(index, "title", &title, MAX_TITLE_CHARS)?;
            text(index, "text", &body, MAX_TEXT_CHARS)?;
            if let Some(link) = &item.url {
                url(index, link)?;
            }
            if title.trim().is_empty() && body.trim().is_empty() && item.url.is_none() {
                return Err(invalid(index, "a share needs a title, text or url"));
            }
            let domain = domain(index, item.domain, DomainTag::Notes)?;
            let content = [
                title.as_str(),
                body.as_str(),
                item.url.as_deref().unwrap_or(""),
            ]
            .into_iter()
            .filter(|part| !part.trim().is_empty())
            .collect::<Vec<_>>()
            .join("\n");
            let meta = json!({ "kind": kind, "external_id": item.external_id, "url": item.url });
            capture(&item.external_id, content, domain, item.captured_at, meta)
        }
        CompanionItem::Notification(item) => {
            external_id(index, &item.external_id)?;
            timestamp(index, item.posted_at, now)?;
            let title = item.title.unwrap_or_default();
            text(index, "app", &item.app, MAX_APP_CHARS)?;
            text(index, "title", &title, MAX_TITLE_CHARS)?;
            text(index, "text", &item.text, MAX_TEXT_CHARS)?;
            if item.app.trim().is_empty() || item.text.trim().is_empty() {
                return Err(invalid(index, "a notification needs app and text"));
            }
            // Notifications are activity on the phone unless the client knows better.
            let domain = domain(index, item.domain, DomainTag::Activity)?;
            let content = if title.trim().is_empty() {
                item.text
            } else {
                format!("{title}\n{}", item.text)
            };
            let meta = json!({ "kind": kind, "external_id": item.external_id, "app": item.app });
            capture(&item.external_id, content, domain, item.posted_at, meta)
        }
        CompanionItem::Note(item) => {
            external_id(index, &item.external_id)?;
            timestamp(index, item.captured_at, now)?;
            text(index, "text", &item.text, MAX_TEXT_CHARS)?;
            if item.text.trim().is_empty() {
                return Err(invalid(index, "a note needs text"));
            }
            let domain = domain(index, item.domain, DomainTag::Notes)?;
            let meta = json!({ "kind": kind, "external_id": item.external_id });
            capture(&item.external_id, item.text, domain, item.captured_at, meta)
        }
    })
}

/// Who sends: `local` on this machine, or the paired device's id. A revoked or unknown device,
/// and a voice satellite, are refused.
async fn sender(state: &AppState, actor: Actor) -> Result<String, ApiError> {
    match actor {
        Actor::LocalUser => Ok("local".to_owned()),
        Actor::Device(id) => {
            let device = state.store.get_device(id).await?;
            match device {
                Some(device) if !device.is_revoked() && device.role == DeviceRole::Companion => {
                    Ok(id.to_string())
                }
                Some(device) if !device.is_revoked() => Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "role_not_allowed",
                    "Voice satellites cannot send companion items.",
                )),
                _ => Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "device_not_allowed",
                    "This device is not paired.",
                )),
            }
        }
        Actor::ConfigFile => Err(ApiError::internal("companion ingest from the config file")),
    }
}

pub async fn ingest(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(batch): ApiJson<CompanionBatch>,
) -> Result<impl IntoResponse, ApiError> {
    if batch.items.is_empty() || batch.items.len() > MAX_COMPANION_ITEMS {
        return Err(ApiError::invalid(format!(
            "send 1 to {MAX_COMPANION_ITEMS} items"
        )));
    }
    let sender = sender(&state, actor).await?;
    let now = Utc::now();
    let received = batch.items.len();
    let mut kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
    // Everything is checked before anything is stored: a batch is all or nothing at the door.
    let mut items = Vec::with_capacity(received);
    for (index, item) in batch.items.into_iter().enumerate() {
        *kinds.entry(item.kind()).or_default() += 1;
        items.push(record(index, item, &sender, now)?);
    }
    to_completion(async move {
        // A fresh sink: its in-memory seen set must not outlive a "forget".
        let sink = IngestSink::new(Arc::clone(&state.store));
        let (mut stored, mut duplicates) = (0_usize, 0_usize);
        for item in items {
            match sink.persist_item(item).await {
                Ok(true) => stored += 1,
                Ok(false) => duplicates += 1,
                Err(err) => return Err(ApiError::internal(err)),
            }
        }
        let detail = json!({
            "device_id": sender,
            "items": received,
            "stored": stored,
            "duplicates": duplicates,
            "kinds": kinds,
        });
        let mut event = audit_event(actor, "companion_ingest", "received", detail);
        event.trust = TrustTaint::UntrustedExternal;
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({
            "received": received,
            "stored": stored,
            "duplicates": duplicates,
        })))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn items_parse_strictly() {
        let ok: CompanionBatch = serde_json::from_str(
            r#"{"items":[{"kind":"note","external_id":"n-1","text":"hi","captured_at":"2026-01-01T00:00:00Z"}]}"#,
        )
        .expect("note");
        assert_eq!(ok.items.len(), 1);
        for bad in [
            // Unknown field inside an item.
            r#"{"items":[{"kind":"note","external_id":"n","text":"hi","captured_at":"2026-01-01T00:00:00Z","trust":"trusted_user"}]}"#,
            // Unknown field at the top.
            r#"{"items":[],"device_id":"x"}"#,
            // Unknown kind.
            r#"{"items":[{"kind":"memory","external_id":"n","text":"hi","captured_at":"2026-01-01T00:00:00Z"}]}"#,
            // Unknown domain.
            r#"{"items":[{"kind":"note","external_id":"n","text":"hi","domain":"secret","captured_at":"2026-01-01T00:00:00Z"}]}"#,
        ] {
            assert!(
                serde_json::from_str::<CompanionBatch>(bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn records_are_untrusted_scoped_and_bounded() {
        let now = Utc::now();
        let note = |id: &str, text: &str, domain: Option<DomainTag>| {
            CompanionItem::Note(NoteItem {
                external_id: id.to_owned(),
                text: text.to_owned(),
                domain,
                captured_at: now,
            })
        };
        let a = record(0, note("n-1", "hi", None), "dev-a", now).expect("a");
        let b = record(0, note("n-1", "hi", None), "dev-b", now).expect("b");
        assert_ne!(a.dedup_key, b.dedup_key, "scoped to the sender");
        assert_eq!(a.dedup_key, "companion:dev-a:n-1");
        let payload = a.record.as_local_ref();
        assert_eq!(payload.trust(), TrustTaint::UntrustedExternal);
        assert_eq!(payload.domain(), DomainTag::Notes);

        for (item, why) in [
            (note("", "hi", None), "empty id"),
            (note("a/b", "hi", None), "slash in id"),
            (note(&"x".repeat(129), "hi", None), "long id"),
            (note("n", "", None), "empty text"),
            (
                note("n", &"x".repeat(MAX_TEXT_CHARS + 1), None),
                "long text",
            ),
            (note("n", "a\u{0}b", None), "NUL"),
            (note("n", "hi", Some(DomainTag::Public)), "public"),
        ] {
            assert!(record(0, item, "dev", now).is_err(), "{why}");
        }
        let future = CompanionItem::Note(NoteItem {
            external_id: "n".to_owned(),
            text: "hi".to_owned(),
            domain: None,
            captured_at: now + Duration::hours(1),
        });
        assert!(record(0, future, "dev", now).is_err());
        let metric = |value: f64, metric_type: &str| {
            CompanionItem::HealthMetric(HealthItem {
                external_id: "h".to_owned(),
                metric_type: metric_type.to_owned(),
                value,
                unit: "count".to_owned(),
                recorded_at: now,
            })
        };
        assert!(record(0, metric(10.0, "steps"), "dev", now).is_ok());
        assert!(record(0, metric(f64::NAN, "steps"), "dev", now).is_err());
        assert!(record(0, metric(1.0, "Steps; DROP"), "dev", now).is_err());
        let share = CompanionItem::Share(ShareItem {
            external_id: "s".to_owned(),
            title: None,
            text: None,
            url: Some("javascript:alert(1)".to_owned()),
            domain: None,
            captured_at: now,
        });
        assert!(record(0, share, "dev", now).is_err());
    }
}
