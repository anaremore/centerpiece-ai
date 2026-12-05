//! Google Health API pull sync (Issue #13d): Pixel Watch / Fitbit steps, sleep sessions, daily
//! resting heart rate and exercise sessions from `https://health.googleapis.com/v4/`.
//!
//! The legacy Google Fit and Fitbit Web APIs are replaced by this unified API. Every request is a
//! read-only `GET users/me/dataTypes/<type>/dataPoints` through the shared
//! [`crate::GoogleApiTransport`] (the production transport only sends tokens to pinned Google
//! hosts), authorized by [`crate::GoogleTokenProvider`].
//!
//! The API has no "changed since" filter, so each data type keeps its own watermark (the newest
//! interval start, sleep end or date seen) in the cursor `google:<account>:health`. Each poll asks
//! for points from the watermark minus [`HEALTH_OVERLAP`]; points already stored are skipped by
//! their deterministic id. A type that fails keeps its watermark and is retried next time; a
//! `ReauthRequired` stops the poll at once without touching what is stored.
//!
//! Every record is `DomainTag::Health` and `TrustTaint::UntrustedExternal`: exercise names and
//! notes come from a device or another app and must never mint profile proposals or steer tools.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, SecondsFormat, Utc};
use core_store::{SyncCursorStore, TaskStore};
use core_types::{DomainTag, HealthMetric, RawCapture, TrustTaint};
use serde::Deserialize;
use serde_json::json;

use crate::error::ConnectorError;
use crate::google_workspace::{
    api_url, capture_expiry, clean_field, id_ok, parse_rfc3339, Fetched, GoogleApiContext,
};
use crate::http::{finalize_capped_errors, push_capped_error};
use crate::ingest::{deterministic_uuid, IngestItem, IngestRecord, IngestStats, IngestStore};

/// How far back the first sync of a data type looks.
pub const HEALTH_INITIAL_LOOKBACK_DAYS: i64 = 7;
/// Re-read window before each watermark, so late-synced watch data is still picked up.
pub const HEALTH_OVERLAP: ChronoDuration = ChronoDuration::hours(6);
/// Pages read per data type and poll.
pub const MAX_HEALTH_PAGES: usize = 10;
/// Data points kept per data type and poll.
pub const MAX_HEALTH_POINTS_PER_TYPE: usize = 5_000;
const MAX_NAME_BYTES: usize = 128;

/// One Google Health data type this poller reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthDataType {
    Steps,
    Sleep,
    DailyRestingHeartRate,
    Exercise,
}

impl HealthDataType {
    pub const ALL: [Self; 4] = [
        Self::Steps,
        Self::Sleep,
        Self::DailyRestingHeartRate,
        Self::Exercise,
    ];

    /// The path segment (`users/me/dataTypes/<id>/dataPoints`), also the cursor key.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Steps => "steps",
            Self::Sleep => "sleep",
            Self::DailyRestingHeartRate => "daily-resting-heart-rate",
            Self::Exercise => "exercise",
        }
    }

    const fn page_size(self) -> &'static str {
        match self {
            // Sleep and exercise allow at most 25 per page.
            Self::Sleep | Self::Exercise => "25",
            Self::Steps | Self::DailyRestingHeartRate => "1000",
        }
    }

    /// The AIP-160 filter that asks for points at or after `since`.
    fn filter(self, since: DateTime<Utc>) -> String {
        let at = since.to_rfc3339_opts(SecondsFormat::Secs, true);
        match self {
            Self::Steps => format!("steps.interval.start_time >= \"{at}\""),
            Self::Exercise => format!("exercise.interval.start_time >= \"{at}\""),
            // A night that started before the watermark but ended after it is still read.
            Self::Sleep => format!("sleep.interval.end_time >= \"{at}\""),
            Self::DailyRestingHeartRate => format!(
                "daily_resting_heart_rate.date >= \"{}\"",
                since.date_naive().format("%Y-%m-%d")
            ),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Wire format (only the fields used; unknown fields are ignored)
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DataPointsPage {
    /// Kept raw and parsed one by one, so one malformed point is skipped, not the whole page.
    #[serde(default)]
    data_points: Vec<serde_json::Value>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DataPoint {
    name: Option<String>,
    steps: Option<Steps>,
    sleep: Option<Sleep>,
    daily_resting_heart_rate: Option<RestingHeartRate>,
    exercise: Option<Exercise>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Interval {
    start_time: Option<String>,
    end_time: Option<String>,
}

impl Interval {
    fn bounds(&self) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        let start = parse_rfc3339(self.start_time.as_deref())?;
        let end = parse_rfc3339(self.end_time.as_deref())?;
        (end >= start).then_some((start, end))
    }
}

#[derive(Deserialize)]
struct Steps {
    #[serde(default)]
    interval: Interval,
    /// int64 as a string.
    count: Option<WireNumber>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Sleep {
    #[serde(default)]
    interval: Interval,
    summary: Option<SleepSummary>,
    metadata: Option<SleepMetadata>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SleepSummary {
    minutes_asleep: Option<WireNumber>,
    minutes_awake: Option<WireNumber>,
    #[serde(default)]
    stages_summary: Vec<StageSummary>,
}

#[derive(Deserialize)]
struct StageSummary {
    #[serde(rename = "type")]
    kind: Option<String>,
    minutes: Option<WireNumber>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SleepMetadata {
    #[serde(default)]
    nap: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestingHeartRate {
    date: Option<GoogleDate>,
    beats_per_minute: Option<WireNumber>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct GoogleDate {
    year: i32,
    month: u32,
    day: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Exercise {
    #[serde(default)]
    interval: Interval,
    exercise_type: Option<String>,
    display_name: Option<String>,
    /// A protobuf `Duration`, such as `"1834.5s"`.
    active_duration: Option<String>,
    metrics_summary: Option<MetricsSummary>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MetricsSummary {
    calories_kcal: Option<f64>,
    distance_millimeters: Option<f64>,
}

/// A proto3 JSON number: `int64` arrives as a string (`"58"`), `int32`/`double` as a number.
#[derive(Deserialize)]
#[serde(untagged)]
enum WireNumber {
    Number(f64),
    Text(String),
}

impl WireNumber {
    fn value(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            Self::Text(s) => s.trim().parse().ok(),
        }
    }
}

/// A finite, non-negative number no larger than `max`, given as a JSON number or string.
fn bounded_count(raw: Option<&WireNumber>, max: u32) -> Option<f64> {
    raw?.value()
        .filter(|v| v.is_finite() && (0.0..=f64::from(max)).contains(v))
}

/// `"1834.5s"` as minutes; at most a week.
fn duration_minutes(raw: Option<&str>) -> Option<f64> {
    let seconds: f64 = raw?.trim().strip_suffix('s')?.parse().ok()?;
    (seconds.is_finite() && (0.0..=7.0 * 86_400.0).contains(&seconds)).then_some(seconds / 60.0)
}

#[allow(clippy::cast_precision_loss)]
fn interval_minutes(start: DateTime<Utc>, end: DateTime<Utc>) -> f64 {
    (end - start).num_seconds() as f64 / 60.0
}

fn finite_in(value: Option<f64>, max: f64) -> Option<f64> {
    value.filter(|v| v.is_finite() && (0.0..=max).contains(v))
}

// ---------------------------------------------------------------------------------------------
// Poller
// ---------------------------------------------------------------------------------------------

/// What one data point turns into, and the time its watermark moves to.
struct Converted {
    items: Vec<IngestItem>,
    mark: DateTime<Utc>,
}

/// Google Health API pull sync of steps, sleep, daily resting heart rate and exercise.
pub struct GoogleHealthPoller<S: IngestStore + TaskStore + SyncCursorStore> {
    ctx: GoogleApiContext<S>,
}

impl<S: IngestStore + TaskStore + SyncCursorStore> GoogleHealthPoller<S> {
    #[must_use]
    pub fn new(ctx: GoogleApiContext<S>) -> Self {
        Self { ctx }
    }

    pub(crate) fn ctx(&self) -> &GoogleApiContext<S> {
        &self.ctx
    }

    /// One sync of every data type. `ReauthRequired` (and `401`) end it at once: nothing more is
    /// sent, the watermarks of this poll are not saved and nothing stored is removed.
    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        self.ctx.check_access().await?;
        let mut tokens = self.ctx.load_cursor().await?;
        let mut stats = IngestStats::default();
        let mut suppressed = 0;
        let now = Utc::now();
        for data_type in HealthDataType::ALL {
            let watermark = tokens
                .get(data_type.id())
                .and_then(|raw| parse_rfc3339(Some(raw)))
                .filter(|mark| *mark <= now)
                .unwrap_or_else(|| now - ChronoDuration::days(HEALTH_INITIAL_LOOKBACK_DAYS));
            match self.sync_type(data_type, watermark, &mut stats, &mut suppressed).await {
                Ok(mark) => {
                    tokens.insert(
                        data_type.id().to_owned(),
                        mark.max(watermark).min(now).to_rfc3339_opts(SecondsFormat::Secs, true),
                    );
                }
                Err(err @ (ConnectorError::ReauthRequired(_) | ConnectorError::Unauthorized)) => {
                    return Err(err);
                }
                Err(err) => push_capped_error(
                    &mut stats.errors,
                    &mut suppressed,
                    format!("{}: {err}", data_type.id()),
                ),
            }
        }
        finalize_capped_errors(&mut stats.errors, suppressed);
        self.ctx.save_cursor(tokens).await?;
        Ok(stats)
    }

    /// Reads one data type from `watermark - HEALTH_OVERLAP` and stores it. Returns the newest
    /// time seen (or `watermark`).
    async fn sync_type(
        &self,
        data_type: HealthDataType,
        watermark: DateTime<Utc>,
        stats: &mut IngestStats,
        suppressed: &mut usize,
    ) -> Result<DateTime<Utc>, ConnectorError> {
        let filter = data_type.filter(watermark - HEALTH_OVERLAP);
        let base = &self.ctx.config.endpoints.health;
        let path = ["users", "me", "dataTypes", data_type.id(), "dataPoints"];
        let mut mark = watermark;
        let mut seen = 0usize;
        let mut page_token: Option<String> = None;
        for _ in 0..MAX_HEALTH_PAGES {
            let mut query = vec![("pageSize", data_type.page_size()), ("filter", filter.as_str())];
            if let Some(token) = page_token.as_deref() {
                query.push(("pageToken", token));
            }
            let url = api_url(base, &path, &query);
            let page: DataPointsPage = match self.ctx.fetch(&url, "health data").await? {
                Fetched::Ok(page) => page,
                Fetched::NotFound | Fetched::Gone => {
                    return Err(ConnectorError::Http(format!(
                        "Google Health {} data is unavailable",
                        data_type.id()
                    )));
                }
            };
            for raw in page.data_points {
                if seen >= MAX_HEALTH_POINTS_PER_TYPE {
                    break;
                }
                seen += 1;
                let Ok(point) = serde_json::from_value::<DataPoint>(raw) else {
                    continue;
                };
                let Some(converted) = self.convert(data_type, &point) else {
                    continue;
                };
                mark = mark.max(converted.mark);
                stats.items_seen += 1;
                for item in converted.items {
                    match self.ctx.sink.persist_item(item).await {
                        Ok(true) => stats.items_ingested += 1,
                        Ok(false) => stats.items_skipped_duplicate += 1,
                        Err(err) => push_capped_error(&mut stats.errors, suppressed, err.to_string()),
                    }
                }
            }
            match page.next_page_token.filter(|t| !t.is_empty() && id_ok(t)) {
                Some(token) if seen < MAX_HEALTH_POINTS_PER_TYPE => page_token = Some(token),
                _ => break,
            }
        }
        Ok(mark)
    }

    /// The records of one point, or `None` if it is not of `data_type` or not plausible.
    fn convert(&self, data_type: HealthDataType, point: &DataPoint) -> Option<Converted> {
        match data_type {
            HealthDataType::Steps => self.steps(point),
            HealthDataType::Sleep => self.sleep(point),
            HealthDataType::DailyRestingHeartRate => self.resting_heart_rate(point),
            HealthDataType::Exercise => self.exercise(point),
        }
    }

    /// The identity of a point: its resource name, or what describes it when it has none.
    fn identity(&self, data_type: HealthDataType, point: &DataPoint, fallback: &str) -> String {
        match point.name.as_deref().filter(|name| id_ok(name)) {
            Some(name) => format!("{}|{name}", data_type.id()),
            None => format!("{}|{fallback}", data_type.id()),
        }
    }

    fn metric(&self, key: &str, metric_type: &str, value: f64, unit: &str, at: DateTime<Utc>) -> IngestItem {
        let dedup_key = self.ctx.dedup_key(&format!("google_health_{metric_type}"), key);
        IngestItem::new(
            dedup_key.clone(),
            IngestRecord::HealthMetric(HealthMetric {
                id: deterministic_uuid(&dedup_key),
                metric_type: metric_type.to_owned(),
                value,
                unit: unit.to_owned(),
                source: self.ctx.cursor_slug.clone(),
                recorded_at: at,
                domain: DomainTag::Health,
                trust: TrustTaint::UntrustedExternal,
            }),
        )
    }

    fn capture(&self, key: &str, kind: &str, content: String, metadata: &serde_json::Value, at: DateTime<Utc>) -> IngestItem {
        let dedup_key = self.ctx.dedup_key(kind, key);
        let now = Utc::now();
        IngestItem::new(
            dedup_key.clone(),
            IngestRecord::RawCapture(RawCapture {
                id: deterministic_uuid(&dedup_key),
                source: self.ctx.cursor_slug.clone(),
                content,
                domain: DomainTag::Health,
                trust: TrustTaint::UntrustedExternal,
                metadata_json: serde_json::to_string(metadata).ok(),
                captured_at: at,
                expires_at: capture_expiry(now, now),
                consolidated: false,
            }),
        )
    }

    fn steps(&self, point: &DataPoint) -> Option<Converted> {
        let steps = point.steps.as_ref()?;
        let (start, end) = steps.interval.bounds()?;
        let count = bounded_count(steps.count.as_ref(), 1_000_000)?;
        let key = self.identity(HealthDataType::Steps, point, &format!("{start}|{end}"));
        Some(Converted {
            items: vec![self.metric(&key, "steps", count, "count", end)],
            mark: start,
        })
    }

    fn sleep(&self, point: &DataPoint) -> Option<Converted> {
        let sleep = point.sleep.as_ref()?;
        let (start, end) = sleep.interval.bounds()?;
        let summary = sleep.summary.as_ref();
        let asleep = summary
            .and_then(|s| bounded_count(s.minutes_asleep.as_ref(), 24 * 60))
            .unwrap_or_else(|| interval_minutes(start, end).min(24.0 * 60.0));
        let awake = summary.and_then(|s| bounded_count(s.minutes_awake.as_ref(), 24 * 60));
        let nap = sleep.metadata.as_ref().is_some_and(|m| m.nap);
        let stages: BTreeMap<String, f64> = summary
            .map(|s| {
                s.stages_summary
                    .iter()
                    .filter_map(|stage| {
                        let kind = clean_field(stage.kind.as_deref(), 32).to_ascii_lowercase();
                        let minutes = bounded_count(stage.minutes.as_ref(), 24 * 60)?;
                        (!kind.is_empty() && kind.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_'))
                            .then_some((kind, minutes))
                    })
                    .take(8)
                    .collect()
            })
            .unwrap_or_default();
        let key = self.identity(HealthDataType::Sleep, point, &format!("{start}|{end}"));
        let mut content = format!(
            "{} from {} to {}: {asleep:.0} min asleep",
            if nap { "Nap" } else { "Sleep" },
            start.to_rfc3339(),
            end.to_rfc3339()
        );
        if let Some(awake) = awake {
            content.push_str(&format!(", {awake:.0} min awake"));
        }
        if !stages.is_empty() {
            let parts: Vec<String> = stages.iter().map(|(k, m)| format!("{k} {m:.0} min")).collect();
            content.push_str(&format!(" ({})", parts.join(", ")));
        }
        let metadata = json!({
            "data_type": "sleep",
            "start": start.to_rfc3339(),
            "end": end.to_rfc3339(),
            "minutes_asleep": asleep,
            "minutes_awake": awake,
            "nap": nap,
            "stages_minutes": stages,
        });
        Some(Converted {
            items: vec![
                self.metric(&key, "sleep_minutes", asleep, "min", end),
                self.capture(&key, "google_health_sleep_session", content, &metadata, end),
            ],
            mark: end,
        })
    }

    fn resting_heart_rate(&self, point: &DataPoint) -> Option<Converted> {
        let rhr = point.daily_resting_heart_rate.as_ref()?;
        let date = rhr.date.as_ref()?;
        let day = NaiveDate::from_ymd_opt(date.year, date.month, date.day)?;
        let at = parse_rfc3339(Some(&format!("{day}T00:00:00Z")))?;
        let bpm = bounded_count(rhr.beats_per_minute.as_ref(), 300).filter(|bpm| *bpm > 0.0)?;
        let key = self.identity(HealthDataType::DailyRestingHeartRate, point, &day.to_string());
        Some(Converted {
            items: vec![self.metric(&key, "resting_heart_rate", bpm, "bpm", at)],
            mark: at,
        })
    }

    fn exercise(&self, point: &DataPoint) -> Option<Converted> {
        let exercise = point.exercise.as_ref()?;
        let (start, end) = exercise.interval.bounds()?;
        let minutes = duration_minutes(exercise.active_duration.as_deref())
            .unwrap_or_else(|| interval_minutes(start, end).min(7.0 * 24.0 * 60.0));
        // Names come from a device or another app: bounded, one line, and never trusted.
        let name = clean_field(exercise.display_name.as_deref(), MAX_NAME_BYTES).replace(['\r', '\n'], " ");
        let kind = clean_field(exercise.exercise_type.as_deref(), 48);
        let kind = if kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') { kind } else { String::new() };
        let label = if name.is_empty() { kind.to_ascii_lowercase() } else { name.clone() };
        let label = if label.is_empty() { "Workout".to_owned() } else { label };
        let metrics = exercise.metrics_summary.as_ref();
        let calories = finite_in(metrics.and_then(|m| m.calories_kcal), 50_000.0);
        let distance_km = finite_in(metrics.and_then(|m| m.distance_millimeters), 1e9).map(|mm| mm / 1e6);
        let key = self.identity(HealthDataType::Exercise, point, &format!("{start}|{end}"));
        let mut content = format!("Workout: {label} from {} to {}, {minutes:.0} min active", start.to_rfc3339(), end.to_rfc3339());
        if let Some(distance) = distance_km {
            content.push_str(&format!(", {distance:.2} km"));
        }
        if let Some(calories) = calories {
            content.push_str(&format!(", {calories:.0} kcal"));
        }
        let metadata = json!({
            "data_type": "exercise",
            "exercise_type": kind,
            "display_name": name,
            "start": start.to_rfc3339(),
            "end": end.to_rfc3339(),
            "active_minutes": minutes,
            "calories_kcal": calories,
            "distance_km": distance_km,
        });
        Some(Converted {
            items: vec![
                self.metric(&key, "exercise_minutes", minutes, "min", end),
                self.capture(&key, "google_health_exercise_session", content, &metadata, end),
            ],
            mark: start,
        })
    }
}

#[cfg(test)]
#[path = "google_health_tests.rs"]
mod tests;
