//! `surface.v1` / `query.v1`: closed, declarative personal dashboards (Issue #83, ADR-051).
//!
//! A [`SurfaceSpec`] is a small JSON document describing a dashboard: a title, optional
//! interactive `$params` (a date range) and at most [`MAX_SURFACE_WIDGETS`] widgets. Each widget
//! reads one or more [`QuerySpec`]s. The language is *closed*: every field and every value is an
//! enum or a bounded, validated token, unknown fields are refused at every level
//! (`#[serde(deny_unknown_fields)]`), and there is no expression, SQL fragment, template, URL or
//! code anywhere in it. Evaluation (in `core-store`) only calls the existing read-only store paths
//! and returns aggregates wrapped in a `TaintedContext` that joins every contributing row's
//! `(DomainTag, TrustTaint)`.
//!
//! The spec itself holds no personal rows, only the user's titles and filters, but those can be
//! personal too (`"My insulin"`), so `core-store` keeps specs AEAD-encrypted and the `Debug`
//! output of [`SurfaceSpec`] redacts them.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::models::TaskStatus;
use crate::privacy::{DomainTag, TrustTaint};

/// Version marker of a [`SurfaceSpec`].
pub const SURFACE_SCHEMA: &str = "surface.v1";
/// Version marker of a [`QuerySpec`].
pub const QUERY_SCHEMA: &str = "query.v1";
/// Most widgets on one surface.
pub const MAX_SURFACE_WIDGETS: usize = 12;
/// Most queries on one surface, over all widgets (a stat grid holds several).
pub const MAX_SURFACE_QUERIES: usize = 24;
/// Most stats in one [`Widget::StatGrid`].
pub const MAX_STATS_PER_GRID: usize = 6;
/// Most result rows (groups) one query may return; also the largest allowed `limit`.
pub const MAX_QUERY_ROWS: u16 = 500;
/// The `limit` of a query that does not name one.
pub const DEFAULT_QUERY_ROWS: u16 = 100;
/// Most slices of a [`Widget::DonutChart`].
pub const MAX_DONUT_SLICES: u16 = 12;
/// Most declared `$params` on one surface.
pub const MAX_SURFACE_PARAMS: usize = 4;
/// Longest date range a query may cover, in days (two years and a leap day).
pub const MAX_RANGE_DAYS: u32 = 731;
/// Longest surface, widget, stat or parameter title, in characters.
pub const MAX_SURFACE_TITLE_CHARS: usize = 120;
/// Longest widget or parameter id, in characters.
pub const MAX_SURFACE_ID_CHARS: usize = 32;
/// Longest `metric_type` or `category` filter value, in characters.
pub const MAX_FILTER_VALUE_CHARS: usize = 64;
/// Largest accepted surface JSON document.
pub const MAX_SURFACE_JSON_BYTES: usize = 64 * 1024;
/// Group key of ledger rows without a category.
pub const UNCATEGORIZED_KEY: &str = "_uncategorized";

/// Why a surface or query spec was refused. Messages name fields, never the user's values.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SurfaceError {
    #[error("surface spec is {bytes} bytes; at most {MAX_SURFACE_JSON_BYTES} are accepted")]
    TooLarge { bytes: usize },
    #[error("surface spec is not valid {SURFACE_SCHEMA} JSON: {0}")]
    Json(String),
    #[error("invalid surface spec at {path}: {reason}")]
    Invalid { path: String, reason: String },
}

fn invalid(path: impl Into<String>, reason: impl Into<String>) -> SurfaceError {
    SurfaceError::Invalid {
        path: path.into(),
        reason: reason.into(),
    }
}

/// `"surface.v1"`; any other value is refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SurfaceVersion {
    #[default]
    #[serde(rename = "surface.v1")]
    V1,
}

/// `"query.v1"`; any other value is refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum QueryVersion {
    #[default]
    #[serde(rename = "query.v1")]
    V1,
}

/// A concrete date range a viewer may pick: `{"last_days": 30}` or
/// `{"between": {"start": "...Z", "end": "...Z"}}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DateRange {
    /// The `n` days up to the evaluation time, `1..=MAX_RANGE_DAYS`.
    LastDays(u32),
    /// From `start` to `end`, both inclusive; `start < end`, at most `MAX_RANGE_DAYS` apart.
    Between {
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    },
}

/// A resolved, bounded, inclusive `[start, end]` range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct ResolvedRange {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}

impl DateRange {
    fn validate(&self, path: &str) -> Result<(), SurfaceError> {
        match *self {
            Self::LastDays(days) => {
                if days == 0 || days > MAX_RANGE_DAYS {
                    return Err(invalid(
                        path,
                        format!("last_days must be 1..={MAX_RANGE_DAYS}"),
                    ));
                }
            }
            Self::Between { start, end } => {
                if start >= end {
                    return Err(invalid(path, "start must be before end"));
                }
                if end - start > Duration::days(i64::from(MAX_RANGE_DAYS)) {
                    return Err(invalid(
                        path,
                        format!("range must span at most {MAX_RANGE_DAYS} days"),
                    ));
                }
            }
        }
        Ok(())
    }

    /// The bounded range this means at `now`. Fails on an out-of-bounds range.
    pub fn resolve(&self, now: DateTime<Utc>) -> Result<ResolvedRange, SurfaceError> {
        self.validate("range")?;
        Ok(match *self {
            Self::LastDays(days) => ResolvedRange {
                start: now - Duration::days(i64::from(days)),
                end: now,
            },
            Self::Between { start, end } => ResolvedRange { start, end },
        })
    }
}

/// The range of a query: a literal [`DateRange`] or a reference to a declared `$params` entry,
/// `{"$param": "period"}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RangeSpec {
    LastDays(u32),
    Between {
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    },
    #[serde(rename = "$param")]
    Param(String),
}

impl RangeSpec {
    /// The literal range, or `None` for a `$param` reference.
    #[must_use]
    pub const fn literal(&self) -> Option<DateRange> {
        match *self {
            Self::LastDays(days) => Some(DateRange::LastDays(days)),
            Self::Between { start, end } => Some(DateRange::Between { start, end }),
            Self::Param(_) => None,
        }
    }
}

/// The personal record kinds a query may read. Each is read through its existing read-only store
/// path; nothing else (chat, email bodies, secrets, audit) is reachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuerySource {
    HealthMetrics,
    LedgerTransactions,
    Tasks,
    Memories,
}

impl QuerySource {
    /// The domain every answer from this source carries, even an empty one (an empty answer still
    /// says something about the user). `Memories` span domains, so they carry only their rows'.
    #[must_use]
    pub const fn fixed_domain(self) -> Option<DomainTag> {
        match self {
            Self::HealthMetrics => Some(DomainTag::Health),
            Self::LedgerTransactions => Some(DomainTag::Finance),
            Self::Tasks => Some(DomainTag::Tasks),
            Self::Memories => None,
        }
    }

    /// Whether this source has a numeric measure (`sum`/`avg`/`min`/`max` allowed).
    #[must_use]
    pub const fn has_measure(self) -> bool {
        matches!(self, Self::HealthMetrics | Self::LedgerTransactions)
    }
}

/// How rows are bucketed. Time buckets are UTC calendar days, ISO weeks (keyed by their Monday)
/// and months.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupBy {
    Day,
    Week,
    Month,
    Category,
    Domain,
    MetricType,
}

impl GroupBy {
    #[must_use]
    pub const fn is_time(self) -> bool {
        matches!(self, Self::Day | Self::Week | Self::Month)
    }
}

/// The aggregate of a group. `count` counts rows; the others apply to the source's measure
/// (health: `value`; ledger: `amount_cents`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateOp {
    Sum,
    Avg,
    Min,
    Max,
    Count,
}

/// Closed row filters. Each applies to the sources named on it and is refused elsewhere, so a
/// filter is never silently ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryFilter {
    /// Health only: `[a-z0-9_]{1,64}`, e.g. `steps`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_type: Option<String>,
    /// Ledger only: exact category, 1-64 printable characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Ledger only: ISO 4217 code, three uppercase ASCII letters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    /// Tasks only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_status: Option<TaskStatus>,
    /// Tasks and memories only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<DomainTag>,
    /// Any source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustTaint>,
}

const fn default_query_rows() -> u16 {
    DEFAULT_QUERY_ROWS
}

/// One read-only structured aggregate over one personal source.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuerySpec {
    #[serde(default)]
    pub schema: QueryVersion,
    pub source: QuerySource,
    pub range: RangeSpec,
    #[serde(default)]
    pub filter: QueryFilter,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_by: Option<GroupBy>,
    pub aggregate: AggregateOp,
    /// Most result rows (groups), `1..=MAX_QUERY_ROWS`.
    #[serde(default = "default_query_rows")]
    pub limit: u16,
}

fn is_metric_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_FILTER_VALUE_CHARS
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_id_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SURFACE_ID_CHARS
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Printable text: no control or invisible format characters (bidi overrides, zero-width).
fn is_display_text(value: &str, max_chars: usize) -> bool {
    !value.trim().is_empty()
        && value.chars().count() <= max_chars
        && !value
            .chars()
            .any(|c| c.is_control() || crate::attachments::is_invisible_format(c))
}

fn validate_title(path: &str, title: &str) -> Result<(), SurfaceError> {
    if is_display_text(title, MAX_SURFACE_TITLE_CHARS) {
        Ok(())
    } else {
        Err(invalid(
            path,
            format!("must be 1-{MAX_SURFACE_TITLE_CHARS} printable characters"),
        ))
    }
}

impl QuerySpec {
    /// Checks every rule of `query.v1` against the surface's declared params.
    pub fn validate(&self, path: &str, params: &[ParamSpec]) -> Result<(), SurfaceError> {
        if self.limit == 0 || self.limit > MAX_QUERY_ROWS {
            return Err(invalid(
                format!("{path}.limit"),
                format!("must be 1..={MAX_QUERY_ROWS}"),
            ));
        }
        match &self.range {
            RangeSpec::Param(id) => {
                if !params.iter().any(|p| &p.id == id) {
                    return Err(invalid(
                        format!("{path}.range"),
                        "names an undeclared $param",
                    ));
                }
            }
            other => {
                if let Some(literal) = other.literal() {
                    literal.validate(&format!("{path}.range"))?;
                }
            }
        }
        if !self.source.has_measure() && self.aggregate != AggregateOp::Count {
            return Err(invalid(
                format!("{path}.aggregate"),
                "tasks and memories support only count",
            ));
        }
        self.validate_filter(path)?;
        match self.group_by {
            Some(GroupBy::Category) if self.source != QuerySource::LedgerTransactions => {
                Err(invalid(
                    format!("{path}.group_by"),
                    "category applies only to ledger_transactions",
                ))
            }
            Some(GroupBy::MetricType) if self.source != QuerySource::HealthMetrics => Err(invalid(
                format!("{path}.group_by"),
                "metric_type applies only to health_metrics",
            )),
            _ => Ok(()),
        }
    }

    fn validate_filter(&self, path: &str) -> Result<(), SurfaceError> {
        let f = &self.filter;
        let source = self.source;
        let only = |field: &str, ok: bool, sources: &str| -> Result<(), SurfaceError> {
            if ok {
                Ok(())
            } else {
                Err(invalid(
                    format!("{path}.filter.{field}"),
                    format!("applies only to {sources}"),
                ))
            }
        };
        if let Some(metric) = &f.metric_type {
            only(
                "metric_type",
                source == QuerySource::HealthMetrics,
                "health_metrics",
            )?;
            if !is_metric_token(metric) {
                return Err(invalid(
                    format!("{path}.filter.metric_type"),
                    format!("must be [a-z0-9_]{{1,{MAX_FILTER_VALUE_CHARS}}}"),
                ));
            }
        }
        if let Some(category) = &f.category {
            only(
                "category",
                source == QuerySource::LedgerTransactions,
                "ledger_transactions",
            )?;
            if !is_display_text(category, MAX_FILTER_VALUE_CHARS) {
                return Err(invalid(
                    format!("{path}.filter.category"),
                    format!("must be 1-{MAX_FILTER_VALUE_CHARS} printable characters"),
                ));
            }
        }
        if let Some(currency) = &f.currency {
            only(
                "currency",
                source == QuerySource::LedgerTransactions,
                "ledger_transactions",
            )?;
            if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(invalid(
                    format!("{path}.filter.currency"),
                    "must be three uppercase ASCII letters",
                ));
            }
        }
        if f.task_status.is_some() {
            only("task_status", source == QuerySource::Tasks, "tasks")?;
        }
        if f.domain.is_some() {
            only(
                "domain",
                matches!(source, QuerySource::Tasks | QuerySource::Memories),
                "tasks and memories",
            )?;
        }
        Ok(())
    }
}

/// The kind of an interactive parameter. Only date ranges exist in `surface.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamKind {
    DateRange,
}

/// A declared interactive parameter, e.g. `{"id": "period", "label": "Period",
/// "kind": "date_range", "default": {"last_days": 30}}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamSpec {
    pub id: String,
    pub label: String,
    pub kind: ParamKind,
    pub default: DateRange,
}

/// Viewer-chosen values for declared params, by id. Missing ids take their default.
pub type ParamValues = BTreeMap<String, DateRange>;

/// One stat of a [`Widget::StatGrid`]: an ungrouped query and its label.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatItem {
    pub label: String,
    pub query: QuerySpec,
}

/// One widget. The `type` tag selects the kind; each kind constrains its queries' grouping.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Widget {
    /// 1-6 headline numbers; each query is ungrouped.
    StatGrid {
        id: String,
        title: String,
        stats: Vec<StatItem>,
    },
    /// A line over time; grouped by `day`, `week` or `month`.
    TimeSeriesChart {
        id: String,
        title: String,
        query: QuerySpec,
    },
    /// Bars; grouped by anything.
    BarChart {
        id: String,
        title: String,
        query: QuerySpec,
    },
    /// Shares of a whole; grouped by `category`, `domain` or `metric_type`, `sum` or `count`,
    /// at most `MAX_DONUT_SLICES` slices.
    DonutChart {
        id: String,
        title: String,
        query: QuerySpec,
    },
    /// Two measures joined on the same time bucket; both grouped by the same time unit.
    ScatterChart {
        id: String,
        title: String,
        x: QuerySpec,
        y: QuerySpec,
    },
    /// Grouped aggregates as a table (never raw rows); grouped by anything.
    DataTable {
        id: String,
        title: String,
        query: QuerySpec,
    },
}

/// The widget kind without its contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WidgetType {
    StatGrid,
    TimeSeriesChart,
    BarChart,
    DonutChart,
    ScatterChart,
    DataTable,
}

impl Widget {
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::StatGrid { id, .. }
            | Self::TimeSeriesChart { id, .. }
            | Self::BarChart { id, .. }
            | Self::DonutChart { id, .. }
            | Self::ScatterChart { id, .. }
            | Self::DataTable { id, .. } => id,
        }
    }

    #[must_use]
    pub fn title(&self) -> &str {
        match self {
            Self::StatGrid { title, .. }
            | Self::TimeSeriesChart { title, .. }
            | Self::BarChart { title, .. }
            | Self::DonutChart { title, .. }
            | Self::ScatterChart { title, .. }
            | Self::DataTable { title, .. } => title,
        }
    }

    #[must_use]
    pub const fn widget_type(&self) -> WidgetType {
        match self {
            Self::StatGrid { .. } => WidgetType::StatGrid,
            Self::TimeSeriesChart { .. } => WidgetType::TimeSeriesChart,
            Self::BarChart { .. } => WidgetType::BarChart,
            Self::DonutChart { .. } => WidgetType::DonutChart,
            Self::ScatterChart { .. } => WidgetType::ScatterChart,
            Self::DataTable { .. } => WidgetType::DataTable,
        }
    }

    /// Every query this widget reads, in order.
    #[must_use]
    pub fn queries(&self) -> Vec<&QuerySpec> {
        match self {
            Self::StatGrid { stats, .. } => stats.iter().map(|s| &s.query).collect(),
            Self::TimeSeriesChart { query, .. }
            | Self::BarChart { query, .. }
            | Self::DonutChart { query, .. }
            | Self::DataTable { query, .. } => vec![query],
            Self::ScatterChart { x, y, .. } => vec![x, y],
        }
    }

    fn validate(&self, path: &str, params: &[ParamSpec]) -> Result<(), SurfaceError> {
        if !is_id_token(self.id()) {
            return Err(invalid(
                format!("{path}.id"),
                format!("must be [a-z0-9_-]{{1,{MAX_SURFACE_ID_CHARS}}}"),
            ));
        }
        validate_title(&format!("{path}.title"), self.title())?;
        match self {
            Self::StatGrid { stats, .. } => {
                if stats.is_empty() || stats.len() > MAX_STATS_PER_GRID {
                    return Err(invalid(
                        format!("{path}.stats"),
                        format!("must hold 1-{MAX_STATS_PER_GRID} stats"),
                    ));
                }
                for (i, stat) in stats.iter().enumerate() {
                    let p = format!("{path}.stats[{i}]");
                    validate_title(&format!("{p}.label"), &stat.label)?;
                    stat.query.validate(&format!("{p}.query"), params)?;
                    if stat.query.group_by.is_some() {
                        return Err(invalid(
                            format!("{p}.query.group_by"),
                            "a stat is ungrouped",
                        ));
                    }
                }
            }
            Self::TimeSeriesChart { query, .. } => {
                query.validate(&format!("{path}.query"), params)?;
                if !query.group_by.is_some_and(GroupBy::is_time) {
                    return Err(invalid(
                        format!("{path}.query.group_by"),
                        "must be day, week or month",
                    ));
                }
            }
            Self::BarChart { query, .. } | Self::DataTable { query, .. } => {
                query.validate(&format!("{path}.query"), params)?;
                if query.group_by.is_none() {
                    return Err(invalid(format!("{path}.query.group_by"), "is required"));
                }
            }
            Self::DonutChart { query, .. } => {
                query.validate(&format!("{path}.query"), params)?;
                if query.group_by.is_none_or(GroupBy::is_time) {
                    return Err(invalid(
                        format!("{path}.query.group_by"),
                        "must be category, domain or metric_type",
                    ));
                }
                if !matches!(query.aggregate, AggregateOp::Sum | AggregateOp::Count) {
                    return Err(invalid(
                        format!("{path}.query.aggregate"),
                        "must be sum or count",
                    ));
                }
                if query.limit > MAX_DONUT_SLICES {
                    return Err(invalid(
                        format!("{path}.query.limit"),
                        format!("must be at most {MAX_DONUT_SLICES}"),
                    ));
                }
            }
            Self::ScatterChart { x, y, .. } => {
                x.validate(&format!("{path}.x"), params)?;
                y.validate(&format!("{path}.y"), params)?;
                if !x.group_by.is_some_and(GroupBy::is_time) || x.group_by != y.group_by {
                    return Err(invalid(
                        format!("{path}.group_by"),
                        "x and y must share one time grouping",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// A declarative personal dashboard (`surface.v1`).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceSpec {
    #[serde(default)]
    pub schema: SurfaceVersion,
    pub title: String,
    #[serde(rename = "$params", default, skip_serializing_if = "Vec::is_empty")]
    pub params: Vec<ParamSpec>,
    pub widgets: Vec<Widget>,
}

impl fmt::Debug for SurfaceSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SurfaceSpec")
            .field("schema", &self.schema)
            .field("title", &"[REDACTED]")
            .field("params", &self.params.len())
            .field(
                "widgets",
                &self
                    .widgets
                    .iter()
                    .map(Widget::widget_type)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl SurfaceSpec {
    /// Parses and validates a `surface.v1` document. Refuses oversized input, unknown fields,
    /// unknown enum values and every rule of [`Self::validate`].
    pub fn from_json(json: &str) -> Result<Self, SurfaceError> {
        Self::from_slice(json.as_bytes())
    }

    /// [`Self::from_json`] over bytes.
    pub fn from_slice(json: &[u8]) -> Result<Self, SurfaceError> {
        if json.len() > MAX_SURFACE_JSON_BYTES {
            return Err(SurfaceError::TooLarge { bytes: json.len() });
        }
        let spec: Self = serde_json::from_slice(json).map_err(|err| {
            SurfaceError::Json(format!(
                "{:?} at line {} column {}",
                err.classify(),
                err.line(),
                err.column()
            ))
        })?;
        spec.validate()?;
        Ok(spec)
    }

    /// Serializes a validated spec; the result always parses back with [`Self::from_slice`].
    pub fn to_json_vec(&self) -> Result<Vec<u8>, SurfaceError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|err| SurfaceError::Json(err.to_string()))?;
        if bytes.len() > MAX_SURFACE_JSON_BYTES {
            return Err(SurfaceError::TooLarge { bytes: bytes.len() });
        }
        Ok(bytes)
    }

    /// Checks every structural rule: caps, ids, titles, params and each widget's queries.
    pub fn validate(&self) -> Result<(), SurfaceError> {
        validate_title("title", &self.title)?;
        if self.params.len() > MAX_SURFACE_PARAMS {
            return Err(invalid(
                "$params",
                format!("at most {MAX_SURFACE_PARAMS} params"),
            ));
        }
        let mut param_ids = BTreeSet::new();
        for (i, param) in self.params.iter().enumerate() {
            let p = format!("$params[{i}]");
            if !is_id_token(&param.id) {
                return Err(invalid(
                    format!("{p}.id"),
                    format!("must be [a-z0-9_-]{{1,{MAX_SURFACE_ID_CHARS}}}"),
                ));
            }
            if !param_ids.insert(param.id.as_str()) {
                return Err(invalid(format!("{p}.id"), "is not unique"));
            }
            validate_title(&format!("{p}.label"), &param.label)?;
            param.default.validate(&format!("{p}.default"))?;
        }
        if self.widgets.is_empty() || self.widgets.len() > MAX_SURFACE_WIDGETS {
            return Err(invalid(
                "widgets",
                format!("must hold 1-{MAX_SURFACE_WIDGETS} widgets"),
            ));
        }
        let mut widget_ids = BTreeSet::new();
        let mut queries = 0_usize;
        for (i, widget) in self.widgets.iter().enumerate() {
            let p = format!("widgets[{i}]");
            widget.validate(&p, &self.params)?;
            if !widget_ids.insert(widget.id()) {
                return Err(invalid(format!("{p}.id"), "is not unique"));
            }
            queries += widget.queries().len();
        }
        if queries > MAX_SURFACE_QUERIES {
            return Err(invalid(
                "widgets",
                format!("at most {MAX_SURFACE_QUERIES} queries per surface"),
            ));
        }
        Ok(())
    }

    /// Every query of the surface, in widget order.
    #[must_use]
    pub fn queries(&self) -> Vec<&QuerySpec> {
        self.widgets.iter().flat_map(Widget::queries).collect()
    }

    /// Resolves every declared param at `now`: the viewer's value if given, else its default.
    /// Refuses values for undeclared params and out-of-bounds ranges.
    pub fn resolve_params(
        &self,
        values: &ParamValues,
        now: DateTime<Utc>,
    ) -> Result<BTreeMap<String, ResolvedRange>, SurfaceError> {
        if values
            .keys()
            .any(|k| !self.params.iter().any(|p| &p.id == k))
        {
            return Err(invalid("$params", "a value names an undeclared param"));
        }
        let mut out = BTreeMap::new();
        for param in &self.params {
            let range = values.get(&param.id).unwrap_or(&param.default);
            out.insert(param.id.clone(), range.resolve(now)?);
        }
        Ok(out)
    }

    /// The concrete range of `query` given resolved params.
    pub fn resolve_range(
        query: &QuerySpec,
        params: &BTreeMap<String, ResolvedRange>,
        now: DateTime<Utc>,
    ) -> Result<ResolvedRange, SurfaceError> {
        match &query.range {
            RangeSpec::Param(id) => params
                .get(id)
                .copied()
                .ok_or_else(|| invalid("range", "names an undeclared $param")),
            other => other
                .literal()
                .ok_or_else(|| invalid("range", "is not a literal"))?
                .resolve(now),
        }
    }
}

/// One output row: a group key (`None` when ungrouped) and its aggregate (`None` when the
/// aggregate is undefined, e.g. `avg` of nothing, or not finite).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResultRow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub value: Option<f64>,
}

/// The evaluated result of one [`QuerySpec`]. Ledger values are integer cents.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct QueryResult {
    pub source: QuerySource,
    pub aggregate: AggregateOp,
    pub group_by: Option<GroupBy>,
    pub range: ResolvedRange,
    pub rows: Vec<ResultRow>,
    /// Rows that matched the query's filters and were aggregated.
    pub matched_rows: u64,
    /// The scan cap or the row `limit` cut the answer short.
    pub truncated: bool,
    /// Distinct units (health) or currencies (ledger) among matched rows, sorted, at most 8.
    pub units: Vec<String>,
}

/// One point of a scatter chart: a time bucket present in both queries.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScatterPoint {
    pub key: String,
    pub x: f64,
    pub y: f64,
}

/// One evaluated stat.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EvaluatedStat {
    pub label: String,
    pub result: QueryResult,
}

/// The data of one evaluated widget.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WidgetData {
    StatGrid {
        stats: Vec<EvaluatedStat>,
    },
    TimeSeriesChart {
        series: QueryResult,
    },
    BarChart {
        series: QueryResult,
    },
    DonutChart {
        series: QueryResult,
    },
    ScatterChart {
        points: Vec<ScatterPoint>,
        x: QueryResult,
        y: QueryResult,
    },
    DataTable {
        series: QueryResult,
    },
}

/// One evaluated widget.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EvaluatedWidget {
    pub id: String,
    pub title: String,
    pub data: WidgetData,
}

/// An evaluated surface. It is only ever handed out inside a `TaintedContext` carrying the join
/// of every contributing row's domain and trust; it has no `Deserialize` on purpose.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EvaluatedSurface {
    pub title: String,
    pub widgets: Vec<EvaluatedWidget>,
    pub evaluated_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn query(source: &str, group_by: Option<&str>, aggregate: &str) -> serde_json::Value {
        let mut q = json!({
            "schema": "query.v1",
            "source": source,
            "range": {"last_days": 30},
            "aggregate": aggregate,
        });
        if let Some(g) = group_by {
            q["group_by"] = json!(g);
        }
        q
    }

    fn sample() -> serde_json::Value {
        json!({
            "schema": "surface.v1",
            "title": "My month",
            "$params": [
                {"id": "period", "label": "Period", "kind": "date_range", "default": {"last_days": 30}}
            ],
            "widgets": [
                {"type": "stat_grid", "id": "head", "title": "Headline", "stats": [
                    {"label": "Steps", "query": {
                        "source": "health_metrics", "range": {"$param": "period"},
                        "filter": {"metric_type": "steps"}, "aggregate": "sum"}},
                    {"label": "Open tasks", "query": {
                        "source": "tasks", "range": {"last_days": 7},
                        "filter": {"task_status": "open"}, "aggregate": "count"}}
                ]},
                {"type": "time_series_chart", "id": "steps", "title": "Steps",
                 "query": query("health_metrics", Some("day"), "sum")},
                {"type": "bar_chart", "id": "spend", "title": "Spend",
                 "query": query("ledger_transactions", Some("category"), "sum")},
                {"type": "donut_chart", "id": "mix", "title": "Mix",
                 "query": {"source": "memories", "range": {"last_days": 90},
                           "group_by": "domain", "aggregate": "count", "limit": 12}},
                {"type": "scatter_chart", "id": "sleep-vs-spend", "title": "Sleep vs spend",
                 "x": query("health_metrics", Some("week"), "avg"),
                 "y": query("ledger_transactions", Some("week"), "sum")},
                {"type": "data_table", "id": "table", "title": "Table",
                 "query": query("tasks", Some("month"), "count")}
            ]
        })
    }

    /// Sets `pointer` to `value`, creating the last key on its (existing) parent object.
    fn set(v: &mut serde_json::Value, pointer: &str, value: serde_json::Value) {
        let (parent, key) = pointer.rsplit_once('/').expect("pointer");
        let parent = v.pointer_mut(parent).unwrap_or_else(|| panic!("{pointer}"));
        match parent {
            serde_json::Value::Object(map) => {
                map.insert(key.to_owned(), value);
            }
            serde_json::Value::Array(items) => {
                items[key.parse::<usize>().expect("index")] = value;
            }
            _ => panic!("{pointer}"),
        }
    }

    fn parse(value: &serde_json::Value) -> Result<SurfaceSpec, SurfaceError> {
        SurfaceSpec::from_json(&value.to_string())
    }

    #[test]
    fn a_full_surface_parses_validates_and_round_trips() {
        let spec = parse(&sample()).expect("valid");
        assert_eq!(spec.widgets.len(), 6);
        assert_eq!(spec.queries().len(), 8);
        let bytes = spec.to_json_vec().expect("serialize");
        assert_eq!(SurfaceSpec::from_slice(&bytes).expect("reparse"), spec);
        // Debug never prints the user's titles.
        assert!(!format!("{spec:?}").contains("My month"));
    }

    /// Every level refuses unknown fields: an attacker-controlled spec cannot smuggle a `sql`,
    /// `expr` or `url` key anywhere and have it silently ignored.
    #[test]
    fn unknown_fields_are_refused_at_every_level() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("/sql", json!("SELECT * FROM secrets_vault")),
            ("/$params/0/expr", json!("1")),
            ("/$params/0/default/between_x", json!(1)),
            ("/widgets/0/onclick", json!("alert(1)")),
            ("/widgets/0/stats/0/url", json!("https://x")),
            ("/widgets/0/stats/0/query/raw_sql", json!("DROP")),
            ("/widgets/1/query/filter", json!({"merchant_contains": "a"})),
            ("/widgets/1/query/range", json!({"last_days": 3, "x": 1})),
            (
                "/widgets/1/query/range",
                json!({"between": {"start": "2026-01-01T00:00:00Z",
                                   "end": "2026-02-01T00:00:00Z", "tz": "x"}}),
            ),
        ];
        for (i, (pointer, value)) in cases.into_iter().enumerate() {
            let mut v = sample();
            set(&mut v, pointer, value);
            assert!(
                matches!(parse(&v), Err(SurfaceError::Json(_))),
                "case {i} ({pointer}) must be refused by the parser"
            );
        }
    }

    #[test]
    fn unknown_enum_values_and_versions_are_refused() {
        for (pointer, value) in [
            ("/schema", json!("surface.v2")),
            ("/widgets/1/query/schema", json!("query.v0")),
            ("/widgets/1/query/source", json!("secrets_vault")),
            ("/widgets/1/query/source", json!("chat_messages")),
            ("/widgets/1/query/aggregate", json!("median")),
            ("/widgets/1/query/group_by", json!("hour")),
            ("/widgets/1/type", json!("html")),
            (
                "/widgets/0/stats/1/query/filter/task_status",
                json!("deleted"),
            ),
        ] {
            let mut v = sample();
            set(&mut v, pointer, value);
            assert!(parse(&v).is_err(), "{pointer} must be refused");
        }
    }

    #[test]
    fn caps_are_enforced() {
        // 13 widgets.
        let mut v = sample();
        let extra: Vec<_> = (0..13)
            .map(|i| {
                json!({"type": "bar_chart", "id": format!("w{i}"), "title": "T",
                            "query": query("tasks", Some("day"), "count")})
            })
            .collect();
        v["widgets"] = json!(extra);
        assert!(matches!(parse(&v), Err(SurfaceError::Invalid { .. })));
        // Exactly 12 is fine.
        v["widgets"].as_array_mut().expect("array").truncate(12);
        parse(&v).expect("12 widgets");

        // Row limit 501 is refused, 500 accepted, 0 refused.
        for (limit, ok) in [(501, false), (500, true), (0, false)] {
            let mut v = sample();
            v["widgets"][1]["query"]["limit"] = json!(limit);
            assert_eq!(parse(&v).is_ok(), ok, "limit {limit}");
        }
        // Range bounds.
        for (days, ok) in [
            (0, false),
            (1, true),
            (MAX_RANGE_DAYS, true),
            (MAX_RANGE_DAYS + 1, false),
        ] {
            let mut v = sample();
            v["widgets"][1]["query"]["range"] = json!({"last_days": days});
            assert_eq!(parse(&v).is_ok(), ok, "last_days {days}");
        }
        let mut v = sample();
        v["widgets"][1]["query"]["range"] =
            json!({"between": {"start": "2020-01-01T00:00:00Z", "end": "2026-01-01T00:00:00Z"}});
        assert!(parse(&v).is_err(), "six years is unbounded");
        v["widgets"][1]["query"]["range"] =
            json!({"between": {"start": "2026-01-02T00:00:00Z", "end": "2026-01-01T00:00:00Z"}});
        assert!(parse(&v).is_err(), "reversed range");
        // Stat grid with 7 stats, and too many queries overall.
        let mut v = sample();
        let stat = v["widgets"][0]["stats"][1].clone();
        v["widgets"][0]["stats"] = json!(vec![stat.clone(); MAX_STATS_PER_GRID + 1]);
        assert!(parse(&v).is_err());
        let grids: Vec<_> = (0..5)
            .map(|i| {
                json!({"type": "stat_grid", "id": format!("g{i}"), "title": "T",
                            "stats": vec![stat.clone(); MAX_STATS_PER_GRID]})
            })
            .collect();
        let mut v = sample();
        v["widgets"] = json!(grids);
        assert!(parse(&v).is_err(), "30 queries > {MAX_SURFACE_QUERIES}");
        // Oversized document.
        let huge = format!("{{\"title\":\"{}\"}}", "a".repeat(MAX_SURFACE_JSON_BYTES));
        assert!(matches!(
            SurfaceSpec::from_json(&huge),
            Err(SurfaceError::TooLarge { .. })
        ));
    }

    #[test]
    fn source_specific_rules_hold() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("/widgets/1/query/filter", json!({"category": "food"})),
            ("/widgets/2/query/filter", json!({"metric_type": "steps"})),
            ("/widgets/2/query/filter", json!({"currency": "usd"})),
            ("/widgets/2/query/filter", json!({"domain": "health"})),
            (
                "/widgets/1/query/filter",
                json!({"metric_type": "Steps; DROP"}),
            ),
            ("/widgets/2/query/filter", json!({"category": "a\u{202e}b"})),
            ("/widgets/2/query/filter", json!({"category": ""})),
            ("/widgets/5/query/filter", json!({"metric_type": "steps"})),
            ("/widgets/5/query/aggregate", json!("sum")),
            ("/widgets/5/query/group_by", json!("category")),
            ("/widgets/1/query/group_by", json!("category")),
            ("/widgets/1/query/group_by", json!("metric_type")),
            ("/widgets/1/query/range", json!({"$param": "undeclared"})),
        ];
        for (pointer, value) in cases {
            let mut v = sample();
            set(&mut v, pointer, value.clone());
            assert!(
                matches!(parse(&v), Err(SurfaceError::Invalid { .. })),
                "{pointer} = {value} must be refused"
            );
        }
    }

    #[test]
    fn widget_shapes_are_enforced() {
        let cases: Vec<(&str, serde_json::Value)> = vec![
            ("/widgets/0/stats/0/query/group_by", json!("day")),
            ("/widgets/1/query/group_by", json!("domain")),
            (
                "/widgets/2/query",
                json!({"source": "tasks", "range": {"last_days": 1}, "aggregate": "count"}),
            ),
            ("/widgets/3/query/group_by", json!("day")),
            ("/widgets/3/query/limit", json!(13)),
            ("/widgets/4/y/group_by", json!("day")),
            ("/widgets/1/id", json!("Bad Id")),
            ("/widgets/1/id", json!("head")),
            ("/widgets/1/title", json!("   ")),
            ("/widgets/1/title", json!("a\u{0007}b")),
            (
                "/widgets/1/title",
                json!("x".repeat(MAX_SURFACE_TITLE_CHARS + 1)),
            ),
            ("/title", json!("hidden\u{200b}text")),
            ("/widgets", json!([])),
        ];
        for (pointer, value) in cases {
            let mut v = sample();
            set(&mut v, pointer, value);
            assert!(parse(&v).is_err(), "{pointer} must be refused");
        }
        // Donut aggregate must be sum or count.
        let mut v = sample();
        v["widgets"][3]["query"] = json!({"source": "ledger_transactions", "range": {"last_days": 1},
            "group_by": "category", "aggregate": "avg", "limit": 5});
        assert!(parse(&v).is_err());
    }

    #[test]
    fn params_resolve_with_defaults_and_refuse_strangers() {
        let spec = parse(&sample()).expect("valid");
        let now = DateTime::parse_from_rfc3339("2026-12-07T12:00:00Z")
            .expect("ts")
            .with_timezone(&Utc);
        let resolved = spec
            .resolve_params(&ParamValues::new(), now)
            .expect("defaults");
        assert_eq!(resolved["period"].start, now - Duration::days(30));
        let mut values = ParamValues::new();
        values.insert("period".to_owned(), DateRange::LastDays(7));
        let resolved = spec.resolve_params(&values, now).expect("chosen");
        assert_eq!(resolved["period"].start, now - Duration::days(7));
        values.insert("period".to_owned(), DateRange::LastDays(MAX_RANGE_DAYS + 1));
        assert!(
            spec.resolve_params(&values, now).is_err(),
            "viewer value is bounded too"
        );
        let mut values = ParamValues::new();
        values.insert("other".to_owned(), DateRange::LastDays(7));
        assert!(spec.resolve_params(&values, now).is_err());
        // Duplicate param ids.
        let mut v = sample();
        let p = v["$params"][0].clone();
        v["$params"] = json!([p.clone(), p]);
        assert!(parse(&v).is_err());
    }
}
