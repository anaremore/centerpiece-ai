use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, Utc};
use core_types::{
    DomainTag, HealthMetric, RawCapture, TrustTaint, MAX_SCHEDULER_YEAR, MIN_SCHEDULER_YEAR,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::ConnectorError;
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};

/// Default TTL for webhook-ingested `RawCapture` rows (7 days).
pub const DEFAULT_RAW_CAPTURE_TTL_HOURS: u32 = 168;

/// Minimum required plaintext webhook token length in bytes (256 bits of ASCII / high-entropy token).
pub const MIN_WEBHOOK_TOKEN_LEN: usize = 32;

/// Hard cap on the number of items a single webhook delivery may produce.
pub const MAX_WEBHOOK_ITEMS: usize = 10_000;

/// SHA-256 digest of a scoped per-source webhook token.
///
/// Plaintext tokens are never stored; verification uses constant-time comparison
/// (`subtle::ConstantTimeEq`) over SHA-256 digests.
#[derive(Clone, PartialEq, Eq)]
pub struct WebhookTokenHash([u8; 32]);

impl WebhookTokenHash {
    /// Hashes a plaintext token with SHA-256.
    ///
    /// Rejects empty, whitespace-padded, or weak tokens shorter than
    /// `MIN_WEBHOOK_TOKEN_LEN` (32 bytes).
    pub fn from_plaintext(token: &str) -> Result<Self, ConnectorError> {
        if token.trim().len() != token.len() || token.len() < MIN_WEBHOOK_TOKEN_LEN {
            return Err(ConnectorError::InvalidConfig(format!(
                "webhook token must be at least {MIN_WEBHOOK_TOKEN_LEN} bytes with no leading/trailing whitespace"
            )));
        }
        Ok(Self(sha256_bytes(token.as_bytes())))
    }

    /// Constructs a `WebhookTokenHash` from a pre-computed 32-byte SHA-256 digest.
    #[must_use]
    pub const fn from_sha256_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte SHA-256 digest for persistence.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time verification of a presented bearer/header token.
    #[must_use]
    pub fn verify(&self, presented_token: &str) -> bool {
        if presented_token.is_empty() {
            return false;
        }
        let mut presented_hash = sha256_bytes(presented_token.as_bytes());
        let eq: bool = self.0.ct_eq(&presented_hash).into();
        presented_hash.zeroize();
        eq
    }
}

impl fmt::Debug for WebhookTokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebhookTokenHash([REDACTED])")
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Extracts a bearer token from an HTTP `Authorization` header value (`Bearer <token>`).
#[must_use]
pub fn extract_bearer_token(header_value: &str) -> Option<&str> {
    let trimmed = header_value.trim();
    let (scheme, rest) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

/// Built-in deterministic normalizer presets for scoped webhook ingestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookPreset {
    /// Apple Shortcuts, iOS/Android Share Sheet, Tasker: `{ title?, text, tags?, captured_at? }`.
    GenericNote,
    /// Health Auto Export JSON: metrics (`step_count`, `heart_rate`, `sleep_analysis`, `hrv`, ...).
    HealthExport,
    /// Home Assistant state event: `{ entity_id, state, attributes?, changed_at? }`.
    HomeAssistantEvent,
}

/// Server-side configuration for a single scoped webhook source.
#[derive(Debug, Clone)]
pub struct WebhookSourceConfig {
    pub source: IngestSourceConfig,
    pub preset: WebhookPreset,
    pub token_hash: WebhookTokenHash,
    pub max_payload_bytes: usize,
    pub max_items: usize,
    pub raw_capture_ttl_hours: u32,
}

impl WebhookSourceConfig {
    /// Creates a new webhook source config with the default 8 MiB payload cap,
    /// 10,000-item cap, and 7-day capture TTL.
    pub fn new(
        source: IngestSourceConfig,
        preset: WebhookPreset,
        token_hash: WebhookTokenHash,
    ) -> Result<Self, ConnectorError> {
        source.validate()?;
        Ok(Self {
            source,
            preset,
            token_hash,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_items: MAX_WEBHOOK_ITEMS,
            raw_capture_ttl_hours: DEFAULT_RAW_CAPTURE_TTL_HOURS,
        })
    }

    #[must_use]
    pub const fn with_max_payload_bytes(mut self, max_payload_bytes: usize) -> Self {
        self.max_payload_bytes = max_payload_bytes;
        self
    }

    #[must_use]
    pub const fn with_max_items(mut self, max_items: usize) -> Self {
        self.max_items = max_items;
        self
    }

    #[must_use]
    pub const fn with_raw_capture_ttl_hours(mut self, ttl_hours: u32) -> Self {
        self.raw_capture_ttl_hours = ttl_hours;
        self
    }
}

/// Scoped write-only webhook / push ingestion engine.
pub struct WebhookIngestEngine<S: IngestStore> {
    sink: Arc<IngestSink<S>>,
    sources: HashMap<String, WebhookSourceConfig>,
}

impl<S: IngestStore> WebhookIngestEngine<S> {
    #[must_use]
    pub fn new(sink: Arc<IngestSink<S>>) -> Self {
        Self {
            sink,
            sources: HashMap::new(),
        }
    }

    /// Registers a validated webhook source configuration by its unique `slug`.
    pub fn register_source(&mut self, config: WebhookSourceConfig) -> Result<(), ConnectorError> {
        config.source.validate()?;
        if config.max_payload_bytes == 0 {
            return Err(ConnectorError::InvalidConfig(
                "max_payload_bytes must be > 0".to_owned(),
            ));
        }
        if config.max_items == 0 || config.max_items > MAX_WEBHOOK_ITEMS {
            return Err(ConnectorError::InvalidConfig(format!(
                "max_items must be in 1..={MAX_WEBHOOK_ITEMS}"
            )));
        }
        self.sources.insert(config.source.slug.clone(), config);
        Ok(())
    }

    /// Whether `presented_token` may deliver to `slug`. The answer, and the work done for it, are
    /// the same for an unknown slug, a disabled source and a wrong token, so a caller without a
    /// valid token cannot find out which sources exist.
    #[must_use]
    pub fn authorize(&self, slug: &str, presented_token: &str) -> bool {
        const NOBODY: WebhookTokenHash = WebhookTokenHash([0; 32]);
        let source = self.sources.get(slug).filter(|s| s.source.enabled);
        let is_match = source
            .map_or(&NOBODY, |s| &s.token_hash)
            .verify(presented_token);
        is_match && source.is_some()
    }

    /// Verifies the scoped bearer token from an `Authorization` header and ingests `raw_body`.
    pub async fn ingest_with_auth_header(
        &self,
        slug: &str,
        auth_header: &str,
        raw_body: &[u8],
    ) -> Result<IngestStats, ConnectorError> {
        let token = extract_bearer_token(auth_header).ok_or(ConnectorError::Unauthorized)?;
        self.ingest(slug, token, raw_body).await
    }

    /// Verifies the scoped token in constant time, enforces the payload size cap, parses
    /// `raw_body` with server-pinned `DomainTag` and `TrustTaint::UntrustedExternal`, and
    /// persists idempotently.
    pub async fn ingest(
        &self,
        slug: &str,
        presented_token: &str,
        raw_body: &[u8],
    ) -> Result<IngestStats, ConnectorError> {
        self.ingest_at(slug, presented_token, raw_body, Utc::now())
            .await
    }

    /// Deterministic variant of `ingest` taking an explicit wall-clock `now`.
    pub async fn ingest_at(
        &self,
        slug: &str,
        presented_token: &str,
        raw_body: &[u8],
        now: DateTime<Utc>,
    ) -> Result<IngestStats, ConnectorError> {
        let config = self
            .sources
            .get(slug)
            .ok_or_else(|| ConnectorError::UnknownSource(slug.to_owned()))?;

        if !config.source.enabled {
            return Err(ConnectorError::SourceDisabled(slug.to_owned()));
        }

        if !config.token_hash.verify(presented_token) {
            return Err(ConnectorError::Unauthorized);
        }

        if raw_body.len() > config.max_payload_bytes {
            return Err(ConnectorError::PayloadTooLarge {
                size: raw_body.len(),
                max_bytes: config.max_payload_bytes,
            });
        }

        let batch = parse_webhook_payload(config, raw_body, now)?;
        Ok(self.sink.persist_batch(batch).await)
    }
}

/// Parses a webhook payload according to `config.preset`, strictly enforcing server-pinned
/// `DomainTag` and `TrustTaint::UntrustedExternal` (caller-supplied `domain`/`trust` JSON
/// fields are ignored, and all webhook inputs are monotonically tainted `UntrustedExternal`).
pub fn parse_webhook_payload(
    config: &WebhookSourceConfig,
    raw_body: &[u8],
    now: DateTime<Utc>,
) -> Result<IngestBatch, ConnectorError> {
    validate_timestamp_bounds(now)?;
    match config.preset {
        WebhookPreset::GenericNote => parse_generic_note(config, raw_body, now),
        WebhookPreset::HealthExport => parse_health_export(config, raw_body, now),
        WebhookPreset::HomeAssistantEvent => parse_home_assistant_event(config, raw_body, now),
    }
}

/// Computes `expires_at` from receipt time (`now`) using checked arithmetic and
/// validates the resulting timestamp stays within `1970..=9999`.
fn compute_expires_at(
    now: DateTime<Utc>,
    ttl_hours: u32,
) -> Result<DateTime<Utc>, ConnectorError> {
    let ttl = Duration::hours(i64::from(ttl_hours));
    let expires_at = now
        .checked_add_signed(ttl)
        .ok_or_else(|| ConnectorError::ParseError("TTL calculation overflowed".to_owned()))?;
    validate_timestamp_bounds(expires_at)?;
    Ok(expires_at)
}

// ---------------------------------------------------------------------------
// Preset 1: GenericNote (Apple Shortcuts / Share Sheet / Tasker)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct GenericNotePayload {
    #[serde(default)]
    title: Option<String>,
    text: String,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    captured_at: Option<String>,
}

fn parse_generic_note(
    config: &WebhookSourceConfig,
    raw_body: &[u8],
    now: DateTime<Utc>,
) -> Result<IngestBatch, ConnectorError> {
    let payload: GenericNotePayload = serde_json::from_slice(raw_body)
        .map_err(|e| ConnectorError::ParseError(format!("invalid GenericNote JSON: {e}")))?;

    let text = payload.text.trim();
    if text.is_empty() {
        return Err(ConnectorError::ParseError(
            "GenericNote 'text' must not be empty".to_owned(),
        ));
    }

    let parsed_ts = match &payload.captured_at {
        Some(raw) => Some(parse_flexible_timestamp(raw)?),
        None => None,
    };
    let captured_at = parsed_ts.unwrap_or(now);
    // Compute expiry from receipt time (`now`), never from caller-controlled `captured_at`.
    let expires_at = compute_expires_at(now, config.raw_capture_ttl_hours)?;

    let content = match payload
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(title) => format!("# {title}\n\n{text}"),
        None => text.to_owned(),
    };

    let mut metadata = serde_json::Map::new();
    metadata.insert(
        "preset".to_owned(),
        serde_json::Value::String("generic_note".to_owned()),
    );
    if let Some(title) = payload
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        metadata.insert(
            "title".to_owned(),
            serde_json::Value::String(title.to_owned()),
        );
    }
    if !payload.tags.is_empty() {
        metadata.insert(
            "tags".to_owned(),
            serde_json::Value::Array(
                payload
                    .tags
                    .iter()
                    .map(|t| serde_json::Value::String(t.clone()))
                    .collect(),
            ),
        );
    }
    let metadata_json = Some(serde_json::Value::Object(metadata).to_string());

    // Dedup key deliberately excludes `now` when `captured_at` was omitted so
    // retried deliveries of the exact same payload remain strictly idempotent.
    let canonical = serde_json::json!({
        "title": payload.title.as_deref().map(str::trim),
        "text": text,
        "tags": payload.tags,
        "captured_at": parsed_ts.map(|ts| ts.to_rfc3339()),
    })
    .to_string();
    let dedup_key = compute_dedup_key(
        &config.source.slug,
        "raw_capture:generic_note",
        canonical.as_bytes(),
    );

    let capture = RawCapture {
        id: deterministic_uuid(&dedup_key),
        source: format!("webhook:{}", config.source.slug),
        content,
        // Strictly server-pinned domain; every webhook preset is monotonically UntrustedExternal.
        domain: config.source.domain,
        trust: config.source.trust.combine(TrustTaint::UntrustedExternal),
        metadata_json,
        captured_at,
        expires_at,
        consolidated: false,
    };

    Ok(IngestBatch::new(
        config.source.slug.clone(),
        vec![IngestItem::new(dedup_key, IngestRecord::RawCapture(capture))],
    ))
}

// ---------------------------------------------------------------------------
// Preset 2: HealthExport (Health Auto Export JSON)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct HealthExportEnvelope {
    #[serde(default)]
    data: Option<HealthExportInner>,
    #[serde(default)]
    metrics: Vec<HealthExportMetric>,
}

#[derive(Deserialize)]
struct HealthExportInner {
    #[serde(default)]
    metrics: Vec<HealthExportMetric>,
}

#[derive(Deserialize)]
struct HealthExportMetric {
    name: String,
    #[serde(default, alias = "unit")]
    units: String,
    #[serde(default)]
    data: Vec<HealthExportPoint>,
}

#[derive(Deserialize)]
struct HealthExportPoint {
    #[serde(default)]
    date: Option<String>,
    #[serde(default)]
    qty: Option<f64>,
    #[serde(default)]
    value: Option<f64>,
    #[serde(default, alias = "Avg")]
    avg: Option<f64>,
    #[serde(default, rename = "totalSleep")]
    total_sleep: Option<f64>,
    #[serde(default)]
    asleep: Option<f64>,
}

impl HealthExportPoint {
    fn extract_value(&self) -> Option<f64> {
        let candidate = self
            .qty
            .or(self.value)
            .or(self.avg)
            .or(self.total_sleep)
            .or(self.asleep)?;
        if candidate.is_finite() {
            Some(candidate)
        } else {
            None
        }
    }
}

fn parse_health_export(
    config: &WebhookSourceConfig,
    raw_body: &[u8],
    now: DateTime<Utc>,
) -> Result<IngestBatch, ConnectorError> {
    let envelope: HealthExportEnvelope = serde_json::from_slice(raw_body)
        .map_err(|e| ConnectorError::ParseError(format!("invalid HealthExport JSON: {e}")))?;

    let mut all_metrics = envelope.metrics;
    if let Some(inner) = envelope.data {
        all_metrics.extend(inner.metrics);
    }

    if all_metrics.is_empty() {
        return Err(ConnectorError::ParseError(
            "HealthExport payload contains no metrics".to_owned(),
        ));
    }

    let max_items = config.max_items.min(MAX_WEBHOOK_ITEMS);
    let total_points = all_metrics
        .iter()
        .fold(0usize, |acc, m| acc.saturating_add(m.data.len()));
    if total_points > max_items {
        return Err(ConnectorError::ParseError(format!(
            "HealthExport payload contains {total_points} metric points, exceeding cap of {max_items}"
        )));
    }

    let source_label = format!("webhook:{}", config.source.slug);
    let mut items = Vec::with_capacity(total_points);

    for metric in all_metrics {
        let metric_type = normalize_metric_name(&metric.name);
        if metric_type.is_empty() {
            continue;
        }
        let unit = if metric.units.trim().is_empty() {
            "count".to_owned()
        } else {
            metric.units.trim().to_owned()
        };

        for point in metric.data {
            let Some(value) = point.extract_value() else {
                continue;
            };
            let parsed_ts = match &point.date {
                Some(raw) => Some(parse_flexible_timestamp(raw)?),
                None => None,
            };
            let recorded_at = parsed_ts.unwrap_or(now);

            let canonical = format!(
                "{metric_type}\0{unit}\0{}\0{}",
                value.to_bits(),
                parsed_ts
                    .map(|ts| ts.to_rfc3339())
                    .unwrap_or_else(|| "none".to_owned())
            );
            let dedup_key = compute_dedup_key(
                &config.source.slug,
                "health_metric",
                canonical.as_bytes(),
            );

            let row = HealthMetric {
                id: deterministic_uuid(&dedup_key),
                metric_type: metric_type.clone(),
                value,
                unit: unit.clone(),
                source: source_label.clone(),
                recorded_at,
                // HealthExport always pins DomainTag::Health and UntrustedExternal.
                domain: DomainTag::Health,
                trust: config.source.trust.combine(TrustTaint::UntrustedExternal),
            };
            items.push(IngestItem::new(dedup_key, IngestRecord::HealthMetric(row)));
        }
    }

    Ok(IngestBatch::new(config.source.slug.clone(), items))
}

fn normalize_metric_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

// ---------------------------------------------------------------------------
// Preset 3: HomeAssistantEvent
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct HomeAssistantEventPayload {
    entity_id: String,
    state: String,
    #[serde(default)]
    attributes: Option<serde_json::Value>,
    #[serde(default)]
    changed_at: Option<String>,
}

fn parse_home_assistant_event(
    config: &WebhookSourceConfig,
    raw_body: &[u8],
    now: DateTime<Utc>,
) -> Result<IngestBatch, ConnectorError> {
    let payload: HomeAssistantEventPayload = serde_json::from_slice(raw_body)
        .map_err(|e| ConnectorError::ParseError(format!("invalid HomeAssistantEvent JSON: {e}")))?;

    let entity_id = payload.entity_id.trim();
    let state = payload.state.trim();
    if entity_id.is_empty() || state.is_empty() {
        return Err(ConnectorError::ParseError(
            "HomeAssistantEvent requires non-empty 'entity_id' and 'state'".to_owned(),
        ));
    }

    let parsed_ts = match &payload.changed_at {
        Some(raw) => Some(parse_flexible_timestamp(raw)?),
        None => None,
    };
    let captured_at = parsed_ts.unwrap_or(now);
    // Compute expiry from receipt time (`now`), never from caller-controlled `changed_at`.
    let expires_at = compute_expires_at(now, config.raw_capture_ttl_hours)?;

    let content = format!("{entity_id}: {state}");

    let mut metadata = serde_json::Map::new();
    metadata.insert(
        "preset".to_owned(),
        serde_json::Value::String("home_assistant_event".to_owned()),
    );
    metadata.insert(
        "entity_id".to_owned(),
        serde_json::Value::String(entity_id.to_owned()),
    );
    metadata.insert(
        "state".to_owned(),
        serde_json::Value::String(state.to_owned()),
    );
    if let Some(attrs) = &payload.attributes {
        metadata.insert("attributes".to_owned(), attrs.clone());
    }
    let metadata_json = Some(serde_json::Value::Object(metadata).to_string());

    let canonical = serde_json::json!({
        "entity_id": entity_id,
        "state": state,
        "attributes": payload.attributes,
        "changed_at": parsed_ts.map(|ts| ts.to_rfc3339()),
    })
    .to_string();
    let dedup_key = compute_dedup_key(
        &config.source.slug,
        "raw_capture:home_assistant",
        canonical.as_bytes(),
    );

    let capture = RawCapture {
        id: deterministic_uuid(&dedup_key),
        source: format!("webhook:{}", config.source.slug),
        content,
        // HomeAssistantEvent always pins DomainTag::SmartHome and TrustTaint::UntrustedExternal.
        domain: DomainTag::SmartHome,
        trust: config.source.trust.combine(TrustTaint::UntrustedExternal),
        metadata_json,
        captured_at,
        expires_at,
        consolidated: false,
    };

    Ok(IngestBatch::new(
        config.source.slug.clone(),
        vec![IngestItem::new(dedup_key, IngestRecord::RawCapture(capture))],
    ))
}

// ---------------------------------------------------------------------------
// Timestamp parsing & bounds validation
// ---------------------------------------------------------------------------

pub(crate) fn validate_timestamp_bounds(dt: DateTime<Utc>) -> Result<DateTime<Utc>, ConnectorError> {
    let year = dt.year();
    if !(MIN_SCHEDULER_YEAR..=MAX_SCHEDULER_YEAR).contains(&year) {
        return Err(ConnectorError::ParseError(format!(
            "timestamp year {year} out of supported range {MIN_SCHEDULER_YEAR}..={MAX_SCHEDULER_YEAR}"
        )));
    }
    Ok(dt)
}

pub(crate) fn parse_flexible_timestamp(raw: &str) -> Result<DateTime<Utc>, ConnectorError> {
    let s = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return validate_timestamp_bounds(dt.with_timezone(&Utc));
    }
    // Health Auto Export format: "2026-01-15 08:00:00 -0600" or "2026-01-15 08:00:00 +0000"
    if let Ok(dt) = DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S %z") {
        return validate_timestamp_bounds(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f %z") {
        return validate_timestamp_bounds(dt.with_timezone(&Utc));
    }
    if let Ok(ndt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
        return validate_timestamp_bounds(ndt.and_utc());
    }
    if let Ok(ndt) = NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S") {
        return validate_timestamp_bounds(ndt.and_utc());
    }
    if let Ok(nd) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        if let Some(ndt) = nd.and_hms_opt(0, 0, 0) {
            return validate_timestamp_bounds(ndt.and_utc());
        }
    }
    if let Ok(nd) = NaiveDate::parse_from_str(s, "%m/%d/%Y") {
        if let Some(ndt) = nd.and_hms_opt(0, 0, 0) {
            return validate_timestamp_bounds(ndt.and_utc());
        }
    }
    Err(ConnectorError::ParseError(format!(
        "unrecognized timestamp format: '{s}'"
    )))
}
