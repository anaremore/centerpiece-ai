//! Issue #83 (ADR-051): read-only evaluation of `surface.v1` / `query.v1` specs with an exact
//! row-level `(DomainTag, TrustTaint)` lattice join.
//!
//! The evaluator never writes and never builds SQL: each query becomes one call to an existing
//! read-only store path (`query_health_metrics`, `query_transactions`, `list_tasks`,
//! `list_memories`) with typed filters, so it behaves the same with and without
//! `--features sqlcipher`. Every row a query matched is folded into one taint join before any
//! aggregate is computed:
//!
//! - domains: the union of each matched row's `DomainTag`, plus the source's fixed domain
//!   (`health_metrics` → Health, `ledger_transactions` → Finance, `tasks` → Tasks) even when no
//!   row matched, since "nothing" is an answer about the user too;
//! - trust: `TrustTaint::combine` over every matched row and the spec's own trust;
//! - the result is `force_local()` whenever any joined domain is `LocalOnly` under the given
//!   policy, or no domain was joined at all (fail closed).
//!
//! "Matched" includes rows that a cap then cut from the answer (the scan sentinel, groups past the
//! `limit`): their existence shows up as `truncated`, so they contribute. Rows a defensive
//! re-check drops (outside the range, wrong filter value or currency) do not contribute anything
//! and are not joined.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Datelike, Days, Utc};
use core_types::{
    AggregateOp, DomainTag, EvaluatedStat, EvaluatedSurface, EvaluatedWidget, GroupBy, ParamValues,
    PrivacyPolicy, QueryResult, QuerySource, QuerySpec, ResolvedRange, ResultRow, ScatterPoint,
    SurfaceError, SurfaceSpec, TaintedContext, TrustTaint, Widget, WidgetData, UNCATEGORIZED_KEY,
};
use thiserror::Error;

use crate::error::StoreError;
use crate::traits::{
    HealthMetricFilter, LedgerFilter, LedgerStore, MemoryFilter, MemoryStore, TaskFilter,
    TaskStore, TimeSeriesStore,
};

/// Most rows one query reads from its store path. One more is asked for, to tell a full answer
/// from a cut one (`QueryResult::truncated`).
pub const MAX_SURFACE_SCAN_ROWS: usize = 20_000;
/// Most distinct units or currencies reported per query.
const MAX_UNITS: usize = 8;

/// Why a surface could not be evaluated.
#[derive(Debug, Error)]
pub enum SurfaceEvalError {
    #[error(transparent)]
    Spec(#[from] SurfaceError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// The read-only store paths a surface may use.
pub trait SurfaceSource: TimeSeriesStore + LedgerStore + TaskStore + MemoryStore {}

impl<T: TimeSeriesStore + LedgerStore + TaskStore + MemoryStore + ?Sized> SurfaceSource for T {}

/// The running lattice join of every contributing row.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TaintJoin {
    domains: BTreeSet<DomainTag>,
    trust: TrustTaint,
}

impl TaintJoin {
    fn add(&mut self, domain: DomainTag, trust: TrustTaint) {
        self.domains.insert(domain);
        self.trust = self.trust.combine(trust);
    }

    fn seal<T>(self, payload: T, policy: &PrivacyPolicy) -> TaintedContext<T> {
        let local = self.domains.is_empty() || policy.contains_local_only(self.domains.iter());
        // `new_multi` already locks an empty domain set; `force_local` makes a `LocalOnly`
        // domain stick even if the policy is relaxed before the payload reaches a sink.
        let context = TaintedContext::new_multi(payload, self.domains, self.trust);
        if local {
            context.force_local()
        } else {
            context
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Measure {
    None,
    Float(f64),
    Cents(i64),
}

/// One matched row in the shape the aggregator reads.
#[derive(Debug, Clone)]
struct Fact {
    at: DateTime<Utc>,
    measure: Measure,
    category: Option<String>,
    metric_type: Option<String>,
    domain: DomainTag,
    unit: Option<String>,
}

fn in_range(at: DateTime<Utc>, range: ResolvedRange) -> bool {
    at >= range.start && at <= range.end
}

fn trust_ok(query: &QuerySpec, trust: TrustTaint) -> bool {
    query.filter.trust.is_none_or(|t| t == trust)
}

/// Reads the rows `query` matches through the source's read-only store path, joining each one's
/// taint. Returns the facts (at most `MAX_SURFACE_SCAN_ROWS`) and whether the scan was cut.
async fn fetch<S: SurfaceSource + ?Sized>(
    store: &S,
    query: &QuerySpec,
    range: ResolvedRange,
    join: &mut TaintJoin,
) -> Result<(Vec<Fact>, bool), StoreError> {
    let cap = Some(MAX_SURFACE_SCAN_ROWS + 1);
    let f = &query.filter;
    let mut facts = Vec::new();
    let mut push = |fact: Fact, trust: TrustTaint, join: &mut TaintJoin| {
        join.add(fact.domain, trust);
        facts.push(fact);
    };
    let fetched = match query.source {
        QuerySource::HealthMetrics => {
            let rows = store
                .query_health_metrics(&HealthMetricFilter {
                    metric_type: f.metric_type.clone(),
                    trust: f.trust,
                    since: Some(range.start),
                    until: Some(range.end),
                    limit: cap,
                    ..HealthMetricFilter::default()
                })
                .await?;
            let fetched = rows.len();
            for m in rows {
                if !in_range(m.recorded_at, range)
                    || !trust_ok(query, m.trust)
                    || f.metric_type.as_ref().is_some_and(|t| *t != m.metric_type)
                {
                    continue;
                }
                let fact = Fact {
                    at: m.recorded_at,
                    measure: Measure::Float(m.value),
                    category: None,
                    metric_type: Some(m.metric_type),
                    domain: m.domain,
                    unit: Some(m.unit),
                };
                push(fact, m.trust, join);
            }
            fetched
        }
        QuerySource::LedgerTransactions => {
            let rows = store
                .query_transactions(&LedgerFilter {
                    category: f.category.clone(),
                    trust: f.trust,
                    since: Some(range.start),
                    until: Some(range.end),
                    limit: cap,
                    ..LedgerFilter::default()
                })
                .await?;
            let fetched = rows.len();
            for t in rows {
                if !in_range(t.transacted_at, range)
                    || !trust_ok(query, t.trust)
                    || f.category
                        .as_ref()
                        .is_some_and(|c| Some(c) != t.category.as_ref())
                    || f.currency.as_ref().is_some_and(|c| *c != t.currency)
                {
                    continue;
                }
                let fact = Fact {
                    at: t.transacted_at,
                    measure: Measure::Cents(t.amount_cents),
                    category: t.category,
                    metric_type: None,
                    domain: t.domain,
                    unit: Some(t.currency),
                };
                push(fact, t.trust, join);
            }
            fetched
        }
        QuerySource::Tasks => {
            let rows = store
                .list_tasks(&TaskFilter {
                    status: f.task_status,
                    domain: f.domain,
                    trust: f.trust,
                    created_since: Some(range.start),
                    created_until: Some(range.end),
                    limit: cap,
                    ..TaskFilter::default()
                })
                .await?;
            let fetched = rows.len();
            for t in rows {
                if !in_range(t.created_at, range)
                    || !trust_ok(query, t.trust)
                    || f.task_status.is_some_and(|s| s != t.status)
                    || f.domain.is_some_and(|d| d != t.domain)
                {
                    continue;
                }
                let fact = Fact {
                    at: t.created_at,
                    measure: Measure::None,
                    category: None,
                    metric_type: None,
                    domain: t.domain,
                    unit: None,
                };
                push(fact, t.trust, join);
            }
            fetched
        }
        QuerySource::Memories => {
            let rows = store
                .list_memories(&MemoryFilter {
                    domain: f.domain,
                    trust: f.trust,
                    since: Some(range.start),
                    until: Some(range.end),
                    limit: cap,
                    ..MemoryFilter::default()
                })
                .await?;
            let fetched = rows.len();
            for m in rows {
                if !in_range(m.created_at, range)
                    || !trust_ok(query, m.trust)
                    || f.domain.is_some_and(|d| d != m.domain)
                {
                    continue;
                }
                let fact = Fact {
                    at: m.created_at,
                    measure: Measure::None,
                    category: None,
                    metric_type: None,
                    domain: m.domain,
                    unit: None,
                };
                push(fact, m.trust, join);
            }
            fetched
        }
    };
    let truncated = fetched > MAX_SURFACE_SCAN_ROWS;
    facts.truncate(MAX_SURFACE_SCAN_ROWS);
    Ok((facts, truncated))
}

/// Running aggregate of one group.
#[derive(Debug, Clone, Default)]
struct Acc {
    count: u64,
    measured: u64,
    sum_float: f64,
    sum_cents: i128,
    min: Option<f64>,
    max: Option<f64>,
}

impl Acc {
    fn push(&mut self, measure: Measure) {
        self.count += 1;
        let value = match measure {
            Measure::Float(v) if v.is_finite() => {
                self.sum_float += v;
                v
            }
            Measure::Cents(c) => {
                self.sum_cents += i128::from(c);
                // Exact for |c| < 2^53 cents (90 trillion); only min/max go through f64.
                #[allow(clippy::cast_precision_loss)]
                let v = c as f64;
                v
            }
            Measure::Float(_) | Measure::None => return,
        };
        self.measured += 1;
        self.min = Some(self.min.map_or(value, |m| m.min(value)));
        self.max = Some(self.max.map_or(value, |m| m.max(value)));
    }

    #[allow(clippy::cast_precision_loss)]
    fn value(&self, op: AggregateOp, cents: bool) -> Option<f64> {
        let sum = if cents {
            self.sum_cents as f64
        } else {
            self.sum_float
        };
        let value = match op {
            AggregateOp::Count => Some(self.count as f64),
            AggregateOp::Sum => Some(sum),
            AggregateOp::Avg => (self.measured > 0).then(|| sum / self.measured as f64),
            AggregateOp::Min => self.min,
            AggregateOp::Max => self.max,
        };
        value.filter(|v| v.is_finite())
    }
}

fn bucket_key(group_by: GroupBy, fact: &Fact) -> String {
    match group_by {
        GroupBy::Day => fact.at.format("%Y-%m-%d").to_string(),
        GroupBy::Week => {
            let day = fact.at.date_naive();
            let back = u64::from(day.weekday().num_days_from_monday());
            day.checked_sub_days(Days::new(back))
                .unwrap_or(day)
                .format("%Y-%m-%d")
                .to_string()
        }
        GroupBy::Month => fact.at.format("%Y-%m").to_string(),
        GroupBy::Category => fact
            .category
            .clone()
            .unwrap_or_else(|| UNCATEGORIZED_KEY.to_owned()),
        GroupBy::Domain => fact.domain.as_str().to_owned(),
        GroupBy::MetricType => fact.metric_type.clone().unwrap_or_default(),
    }
}

/// Evaluates one query, joining the taint of every row it matched into `join`.
async fn run_query<S: SurfaceSource + ?Sized>(
    store: &S,
    query: &QuerySpec,
    range: ResolvedRange,
    join: &mut TaintJoin,
) -> Result<QueryResult, StoreError> {
    if let Some(domain) = query.source.fixed_domain() {
        join.add(domain, TrustTaint::TrustedUser);
    }
    // A memories query narrowed to one domain says something about that domain even when empty.
    if let (QuerySource::Memories, Some(domain)) = (query.source, query.filter.domain) {
        join.add(domain, TrustTaint::TrustedUser);
    }
    let (facts, mut truncated) = fetch(store, query, range, join).await?;
    let cents = query.source == QuerySource::LedgerTransactions;
    let units: Vec<String> = facts
        .iter()
        .filter_map(|f| f.unit.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(MAX_UNITS)
        .collect();
    let limit = usize::from(query.limit);
    let rows = match query.group_by {
        None => {
            let mut acc = Acc::default();
            for fact in &facts {
                acc.push(fact.measure);
            }
            vec![ResultRow {
                key: None,
                value: acc.value(query.aggregate, cents),
            }]
        }
        Some(group_by) => {
            let mut groups: BTreeMap<String, Acc> = BTreeMap::new();
            for fact in &facts {
                groups
                    .entry(bucket_key(group_by, fact))
                    .or_default()
                    .push(fact.measure);
            }
            let mut rows: Vec<ResultRow> = groups
                .into_iter()
                .map(|(key, acc)| ResultRow {
                    key: Some(key),
                    value: acc.value(query.aggregate, cents),
                })
                .collect();
            if rows.len() > limit {
                truncated = true;
                if group_by.is_time() {
                    // Keep the most recent buckets (keys sort chronologically).
                    rows.drain(..rows.len() - limit);
                }
            }
            if !group_by.is_time() {
                rows.sort_by(|a, b| {
                    b.value
                        .unwrap_or(f64::NEG_INFINITY)
                        .total_cmp(&a.value.unwrap_or(f64::NEG_INFINITY))
                        .then_with(|| a.key.cmp(&b.key))
                });
                rows.truncate(limit);
            }
            rows
        }
    };
    Ok(QueryResult {
        source: query.source,
        aggregate: query.aggregate,
        group_by: query.group_by,
        range,
        rows,
        matched_rows: u64::try_from(facts.len()).unwrap_or(u64::MAX),
        truncated,
        units,
    })
}

/// Evaluates every widget of `spec` at `now` with the viewer's `params`, read-only.
///
/// The result carries the join of every contributing row's domain and trust and of
/// `spec_trust` (the trust of whoever wrote the spec: its titles are copied into the result), and
/// is `force_local()` whenever any joined domain is `LocalOnly` under `policy`.
pub async fn evaluate_surface<S: SurfaceSource + ?Sized>(
    store: &S,
    spec: &SurfaceSpec,
    spec_trust: TrustTaint,
    params: &ParamValues,
    policy: &PrivacyPolicy,
    now: DateTime<Utc>,
) -> Result<TaintedContext<EvaluatedSurface>, SurfaceEvalError> {
    spec.validate()?;
    let resolved = spec.resolve_params(params, now)?;
    let range_of = |query: &QuerySpec| SurfaceSpec::resolve_range(query, &resolved, now);
    let mut join = TaintJoin {
        domains: BTreeSet::new(),
        trust: spec_trust,
    };
    let mut widgets = Vec::with_capacity(spec.widgets.len());
    for widget in &spec.widgets {
        let data = match widget {
            Widget::StatGrid { stats, .. } => {
                let mut out = Vec::with_capacity(stats.len());
                for stat in stats {
                    out.push(EvaluatedStat {
                        label: stat.label.clone(),
                        result: run_query(store, &stat.query, range_of(&stat.query)?, &mut join)
                            .await?,
                    });
                }
                WidgetData::StatGrid { stats: out }
            }
            Widget::TimeSeriesChart { query, .. } => WidgetData::TimeSeriesChart {
                series: run_query(store, query, range_of(query)?, &mut join).await?,
            },
            Widget::BarChart { query, .. } => WidgetData::BarChart {
                series: run_query(store, query, range_of(query)?, &mut join).await?,
            },
            Widget::DonutChart { query, .. } => WidgetData::DonutChart {
                series: run_query(store, query, range_of(query)?, &mut join).await?,
            },
            Widget::DataTable { query, .. } => WidgetData::DataTable {
                series: run_query(store, query, range_of(query)?, &mut join).await?,
            },
            Widget::ScatterChart { x, y, .. } => {
                let x = run_query(store, x, range_of(x)?, &mut join).await?;
                let y = run_query(store, y, range_of(y)?, &mut join).await?;
                let y_by_key: BTreeMap<&str, f64> = y
                    .rows
                    .iter()
                    .filter_map(|r| Some((r.key.as_deref()?, r.value?)))
                    .collect();
                let points = x
                    .rows
                    .iter()
                    .filter_map(|r| {
                        let key = r.key.as_deref()?;
                        Some(ScatterPoint {
                            key: key.to_owned(),
                            x: r.value?,
                            y: *y_by_key.get(key)?,
                        })
                    })
                    .collect();
                WidgetData::ScatterChart { points, x, y }
            }
        };
        widgets.push(EvaluatedWidget {
            id: widget.id().to_owned(),
            title: widget.title().to_owned(),
            data,
        });
    }
    let surface = EvaluatedSurface {
        title: spec.title.clone(),
        widgets,
        evaluated_at: now,
    };
    Ok(join.seal(surface, policy))
}
