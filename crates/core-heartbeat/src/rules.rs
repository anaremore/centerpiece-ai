use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, TimeDelta, Utc};
use core_store::{
    HealthMetricFilter, InsightStore, LedgerFilter, LedgerStore, MemoryStore, RawCaptureStore,
    TaskFilter, TaskStore, TimeSeriesStore,
};
use core_types::{DomainTag, InsightSeverity, TaskStatus, TrustTaint};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::calendar::{timed_events_on, DayZone};
use crate::calm_rules::{
    BusyDayShortNightRule, MeetingPrepRule, RecurringChargeChangedRule, WeeklyStaleTasksRule,
};
use crate::error::{HeartbeatError, HeartbeatResult};
use crate::notify_policy::RuleOverride;

/// Rule id of [`LowSleepRecoveryRule`].
pub const LOW_SLEEP_RULE_ID: &str = "builtin.low_sleep_recovery";
/// Rule id of [`SpendingAnomalyRule`].
pub const SPENDING_ANOMALY_RULE_ID: &str = "builtin.spending_anomaly";
/// Rule id of [`OverdueTasksRule`].
pub const OVERDUE_TASKS_RULE_ID: &str = "builtin.overdue_tasks";

/// Upper bound (10 years in seconds) for rule intervals, cooldowns, and lookbacks.
///
/// Prevents `chrono::TimeDelta` overflow, negative wrapping on `u64 as i64`, or
/// `DateTime::checked_add_signed` / `checked_sub_signed` panics.
pub const MAX_SAFE_SECONDS: i64 = 10 * 365 * 24 * 3600;

/// Maximum lookback in hours (10 years).
pub const MAX_SAFE_LOOKBACK_HOURS: i64 = 10 * 365 * 24;

/// Maximum lookback in days (10 years).
pub const MAX_SAFE_LOOKBACK_DAYS: i64 = 10 * 365;

/// Converts a signed second count into a safe, non-negative `TimeDelta` clamped to `MAX_SAFE_SECONDS`.
#[must_use]
pub fn safe_duration_from_i64(seconds: i64) -> Duration {
    let clamped = seconds.clamp(0, MAX_SAFE_SECONDS);
    TimeDelta::try_seconds(clamped).unwrap_or_else(Duration::zero)
}

/// Converts an unsigned second count into a safe `TimeDelta` clamped to `MAX_SAFE_SECONDS`.
#[must_use]
pub fn safe_duration_from_u64(seconds: u64) -> Duration {
    let clamped = seconds.min(MAX_SAFE_SECONDS as u64) as i64;
    TimeDelta::try_seconds(clamped).unwrap_or_else(Duration::zero)
}

/// Clamps any `Duration` (including `Duration::MAX` or negative values) into `[0, MAX_SAFE_SECONDS]`.
#[must_use]
pub fn clamp_duration(duration: Duration) -> Duration {
    safe_duration_from_i64(duration.num_seconds())
}

/// When a proactive rule is eligible to run (`Trigger` in `Trigger -> Guard -> Insight`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleTrigger {
    /// Periodic heartbeat interval (e.g. every 900 seconds).
    Interval { every_seconds: u64 },
    /// Triggered when new data is ingested into a domain (future v0.5 `AutomationSpec` hook).
    OnIngest { domain: DomainTag },
    /// Runs on every heartbeat tick regardless of elapsed interval.
    EveryTick,
}

/// Declarative specification for a proactive rule (system-seeded in v0.2 or
/// user-built `AutomationSpec` blueprint in v0.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    pub id: String,
    pub name: String,
    pub domain: DomainTag,
    pub trigger: RuleTrigger,
    pub cooldown_seconds: i64,
    pub enabled: bool,
    /// `true` for built-in system-seeded rules; `false` for user-authored extensions.
    pub system_seeded: bool,
}

/// Read-only store handles and server-authoritative timestamp passed to rule guards.
///
/// Rules only read: `insights` is here so a rule can ask whether another rule's fingerprint is
/// in cooldown (`InsightStore::is_fingerprint_in_cooldown`) or list recent insights; the engine
/// alone records fingerprints and inserts insights.
pub struct RuleContext<'a> {
    pub now: DateTime<Utc>,
    pub time_series: &'a dyn TimeSeriesStore,
    pub ledger: &'a dyn LedgerStore,
    pub tasks: &'a dyn TaskStore,
    pub memories: &'a dyn MemoryStore,
    /// Issue #81: calendar and email captures (meeting prep, busy day).
    pub raw_captures: &'a dyn RawCaptureStore,
    /// Issue #81: cross-rule "already said this morning" checks.
    pub insights: &'a dyn InsightStore,
    /// Issue #81: the zone "today" and "this week" are read in.
    pub zone: DayZone,
}

/// Candidate insight emitted when a rule's deterministic guard passes.
///
/// `title` and `body` are redacted from `Debug` output to avoid accidental log leakage.
#[derive(Clone, PartialEq, Eq)]
pub struct RuleCandidate {
    /// Deterministic deduplication key (e.g. `sleep:2026-12-04`, `spend_anomaly:<txn_id>`).
    /// `HeartbeatEngine` namespaces this with `<spec.id>:` before persistence.
    pub fingerprint: String,
    pub title: String,
    pub body: String,
    /// Safe summary suitable for non-loopback push relays when any source domain is `LocalOnly`.
    pub redacted_summary: String,
    /// Primary domain recorded on `ProactiveInsight.domain`.
    pub domain: DomainTag,
    /// Full set of source `DomainTag`s that contributed to this candidate (e.g., `Health`, `Finance`,
    /// `Audio` alongside `Tasks`). Passed to `TaintedContext::new_multi` so cross-domain summaries
    /// never leak `LocalOnly` data.
    pub domains: BTreeSet<DomainTag>,
    pub trust: TrustTaint,
    pub severity: InsightSeverity,
    /// Optional per-candidate cooldown override; defaults to `RuleSpec::cooldown_seconds`.
    pub cooldown_override: Option<Duration>,
    /// Issue #69: the single task this candidate is about, stored as `ProactiveInsight::task_id`
    /// so Pulse's "Mark done" completes it. `None` when the candidate covers zero or several tasks.
    pub task_id: Option<Uuid>,
    /// Issue #104 (`ADR-066`): when this time-bound candidate expires automatically from Pulse.
    /// `None` for event-driven or user-resolved insights.
    pub expires_at: Option<DateTime<Utc>>,
}

impl RuleCandidate {
    /// Returns the monotonic union of `self.domains` and `{self.domain}`.
    #[must_use]
    pub fn all_domains(&self) -> BTreeSet<DomainTag> {
        let mut set = self.domains.clone();
        set.insert(self.domain);
        set
    }
}

impl fmt::Debug for RuleCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleCandidate")
            .field("fingerprint", &self.fingerprint)
            .field("title", &"[REDACTED]")
            .field("body", &"[REDACTED]")
            .field("redacted_summary", &self.redacted_summary)
            .field("domain", &self.domain)
            .field("domains", &self.domains)
            .field("trust", &self.trust)
            .field("severity", &self.severity)
            .field("cooldown_override", &self.cooldown_override)
            .field("task_id", &self.task_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Extensible `Trigger -> Guard -> Insight` rule trait.
///
/// Both v0.2 system-seeded rules and v0.5 user-built `AutomationSpec` blueprints
/// implement this trait and run on the exact same `HeartbeatEngine`.
#[async_trait]
pub trait HeartbeatRule: Send + Sync {
    /// Static declarative metadata for this rule.
    fn spec(&self) -> &RuleSpec;

    /// Evaluates the deterministic guard against local stores and returns zero or more
    /// candidate insights (zero LLM tokens spent on routine ticks).
    async fn evaluate(&self, ctx: &RuleContext<'_>) -> HeartbeatResult<Vec<RuleCandidate>>;

    /// Issue #81: how this rule notifies when the user has made no choice for it (Settings ->
    /// Notifications "Default"). `None`: the default policy (`RuleMode::Auto`). A noisy rule can
    /// default to `PulseOnly`; the user's own choice always wins.
    fn default_notify(&self) -> Option<RuleOverride> {
        None
    }
}

/// Registry of active proactive rules evaluated by `HeartbeatEngine`.
#[derive(Default)]
pub struct RuleRegistry {
    rules: Vec<Arc<dyn HeartbeatRule>>,
    ids: HashSet<String>,
}

impl fmt::Debug for RuleRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let specs: Vec<&RuleSpec> = self.rules.iter().map(|r| r.spec()).collect();
        f.debug_struct("RuleRegistry").field("rules", &specs).finish()
    }
}

impl RuleRegistry {
    /// Creates an empty rule registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a registry pre-populated with the system-seeded deterministic rules: the v0.2
    /// `LowSleepRecoveryRule`, `SpendingAnomalyRule` and `OverdueTasksRule`, and the Issue #81
    /// calm packs: `BusyDayShortNightRule`, `RecurringChargeChangedRule`, `MeetingPrepRule` and
    /// `WeeklyStaleTasksRule`.
    ///
    /// The low-sleep rule defers to the busy-day rule (same sleep target, same event threshold),
    /// so a short night before a busy day is one insight, not two.
    #[must_use]
    pub fn with_builtin_defaults() -> Self {
        let busy_day = BusyDayShortNightRule::default();
        let low_sleep = LowSleepRecoveryRule::default()
            .with_min_sleep_hours(busy_day.min_sleep_hours)
            .defer_to_busy_day(busy_day.min_events);
        let mut reg = Self::new();
        // Built-in rule IDs and timing bounds are statically valid and distinct.
        let _ = reg.register(Arc::new(low_sleep));
        let _ = reg.register(Arc::new(SpendingAnomalyRule::default()));
        let _ = reg.register(Arc::new(OverdueTasksRule::default()));
        let _ = reg.register(Arc::new(busy_day));
        let _ = reg.register(Arc::new(RecurringChargeChangedRule::default()));
        let _ = reg.register(Arc::new(MeetingPrepRule::default()));
        let _ = reg.register(Arc::new(WeeklyStaleTasksRule::default()));
        reg
    }

    /// Issue #81: each registered rule's default notification mode, for those that have one.
    #[must_use]
    pub fn notify_defaults(&self) -> BTreeMap<String, RuleOverride> {
        self.rules
            .iter()
            .filter_map(|rule| Some((rule.spec().id.clone(), rule.default_notify()?)))
            .collect()
    }

    /// Registers a rule after validating its ID and timing bounds (`cooldown_seconds`, `every_seconds`).
    pub fn register(&mut self, rule: Arc<dyn HeartbeatRule>) -> HeartbeatResult<()> {
        let spec = rule.spec();
        if spec.id.trim().is_empty() {
            return Err(HeartbeatError::InvalidConfig(
                "rule id must not be empty".to_owned(),
            ));
        }
        if spec.cooldown_seconds < 0 || spec.cooldown_seconds > MAX_SAFE_SECONDS {
            return Err(HeartbeatError::InvalidConfig(format!(
                "rule '{}' cooldown_seconds {} is outside valid range 0..={MAX_SAFE_SECONDS}",
                spec.id, spec.cooldown_seconds
            )));
        }
        if let RuleTrigger::Interval { every_seconds } = spec.trigger {
            if every_seconds == 0 || every_seconds > MAX_SAFE_SECONDS as u64 {
                return Err(HeartbeatError::InvalidConfig(format!(
                    "rule '{}' interval every_seconds {every_seconds} is outside valid range 1..={MAX_SAFE_SECONDS}",
                    spec.id
                )));
            }
        }

        let id = spec.id.clone();
        if !self.ids.insert(id.clone()) {
            return Err(HeartbeatError::DuplicateRuleId(id));
        }
        self.rules.push(rule);
        Ok(())
    }

    /// Returns all registered rules in registration order.
    #[must_use]
    pub fn rules(&self) -> &[Arc<dyn HeartbeatRule>] {
        &self.rules
    }
}

/// Metric types the low-sleep rule reads, with the factor that turns a value into hours.
///
/// Connectors store sleep in minutes (`sleep_minutes`, unit `min`: the Google Health poller and
/// the mobile health bridge); older or hand-written rows may use `sleep_hours`. Both are read.
pub const SLEEP_METRIC_TYPES: [(&str, f64); 2] = [("sleep_minutes", 60.0), ("sleep_hours", 1.0)];

/// Built-in rule #1: detects low sleep in the last 24h (fewer than `min_sleep_hours` hours, read
/// from `sleep_minutes` and `sleep_hours` rows alike).
///
/// Issue #81: with `busy_day_min_events` set, the rule stays quiet when the busy-day rule speaks
/// for that night instead: today has at least that many timed events, or the busy-day insight
/// for the same night is already out (in cooldown).
#[derive(Debug, Clone)]
pub struct LowSleepRecoveryRule {
    spec: RuleSpec,
    pub min_sleep_hours: f64,
    pub lookback_hours: i64,
    pub busy_day_min_events: Option<usize>,
}

impl Default for LowSleepRecoveryRule {
    fn default() -> Self {
        Self::new(6.0, 24, 24 * 3600)
    }
}

impl LowSleepRecoveryRule {
    /// Default safe redacted summary sent when `DomainTag::Health` cannot cross a cloud relay.
    pub const REDACTED_SUMMARY: &'static str = "New Health recovery note — open app to view";

    #[must_use]
    pub fn new(min_sleep_hours: f64, lookback_hours: i64, cooldown_seconds: i64) -> Self {
        Self {
            spec: RuleSpec {
                id: LOW_SLEEP_RULE_ID.to_owned(),
                name: "Low Sleep Recovery".to_owned(),
                domain: DomainTag::Health,
                trigger: RuleTrigger::EveryTick,
                cooldown_seconds: cooldown_seconds.clamp(0, MAX_SAFE_SECONDS),
                enabled: true,
                system_seeded: true,
            },
            min_sleep_hours,
            lookback_hours: lookback_hours.clamp(1, MAX_SAFE_LOOKBACK_HOURS),
            busy_day_min_events: None,
        }
    }

    /// The sleep target, in hours.
    #[must_use]
    pub fn with_min_sleep_hours(mut self, hours: f64) -> Self {
        self.min_sleep_hours = hours;
        self
    }

    /// Issue #81: stay quiet on mornings the busy-day rule covers (at least `min_events` timed
    /// events today, or its insight for the same night already out).
    #[must_use]
    pub fn defer_to_busy_day(mut self, min_events: usize) -> Self {
        self.busy_day_min_events = Some(min_events.max(1));
        self
    }

    /// The fingerprint (before namespacing) of the night of `reading`, shared in shape with the
    /// busy-day rule so either can find the other's.
    pub(crate) fn night_key(reading: &SleepReading) -> String {
        reading.recorded_at.format("%Y-%m-%d").to_string()
    }
}

/// One sleep reading in hours, whatever unit it was stored in.
pub(crate) struct SleepReading {
    pub(crate) hours: f64,
    pub(crate) recorded_at: DateTime<Utc>,
    pub(crate) domain: DomainTag,
    pub(crate) trust: TrustTaint,
}

/// The most recent sleep reading of the last `lookback_hours`, from `sleep_minutes` and
/// `sleep_hours` rows alike (one night stored in both units is one reading).
pub(crate) async fn latest_sleep(
    ctx: &RuleContext<'_>,
    lookback_hours: i64,
) -> HeartbeatResult<Option<SleepReading>> {
    let lookback = TimeDelta::try_hours(lookback_hours.clamp(1, MAX_SAFE_LOOKBACK_HOURS))
        .unwrap_or_else(|| TimeDelta::hours(24));
    let since = ctx.now.checked_sub_signed(lookback).unwrap_or(ctx.now);

    let mut readings = Vec::new();
    for (metric_type, per_hour) in SLEEP_METRIC_TYPES {
        let metrics = ctx
            .time_series
            .query_health_metrics(&HealthMetricFilter {
                metric_type: Some(metric_type.to_owned()),
                domain: Some(DomainTag::Health),
                since: Some(since),
                until: Some(ctx.now),
                limit: Some(16),
                ..Default::default()
            })
            .await?;
        readings.extend(
            metrics
                .iter()
                .filter(|m| m.value.is_finite() && m.value >= 0.0)
                .map(|m| SleepReading {
                    hours: m.value / per_hour,
                    recorded_at: m.recorded_at,
                    domain: m.domain,
                    trust: m.trust,
                }),
        );
    }
    // The most recent reading of all of them decides.
    Ok(readings.into_iter().max_by_key(|r| r.recorded_at))
}

#[async_trait]
impl HeartbeatRule for LowSleepRecoveryRule {
    fn spec(&self) -> &RuleSpec {
        &self.spec
    }

    async fn evaluate(&self, ctx: &RuleContext<'_>) -> HeartbeatResult<Vec<RuleCandidate>> {
        // The most recent reading of all of them decides, so a night stored both in minutes and
        // in hours is one night: one candidate at most, fingerprinted by its day.
        let Some(latest) = latest_sleep(ctx, self.lookback_hours).await? else {
            return Ok(Vec::new());
        };

        if latest.hours >= self.min_sleep_hours {
            return Ok(Vec::new());
        }

        let date = Self::night_key(&latest);
        if let Some(min_events) = self.busy_day_min_events {
            // Issue #81: the busy-day rule speaks for this night instead, so the same morning
            // never gets both. Its insight already out (even if events were cancelled since)...
            let busy_fp = format!(
                "{}:{}",
                crate::calm_rules::BUSY_DAY_SHORT_NIGHT_RULE_ID,
                BusyDayShortNightRule::fingerprint_for(&date)
            );
            if ctx.insights.is_fingerprint_in_cooldown(&busy_fp, ctx.now).await? {
                return Ok(Vec::new());
            }
            // ...or about to be: today is busy enough for it.
            let today = ctx.zone.date_of(ctx.now);
            let (events, _) = timed_events_on(ctx.raw_captures, ctx.zone, today).await?;
            if events >= min_events {
                return Ok(Vec::new());
            }
        }
        let fingerprint = format!("sleep:{date}");
        let severity = if latest.hours < (self.min_sleep_hours - 1.5).max(0.0) {
            InsightSeverity::Warning
        } else {
            InsightSeverity::Info
        };

        Ok(vec![RuleCandidate {
            fingerprint,
            title: format!("Low sleep recovery note ({:.1}h)", latest.hours),
            body: format!(
                "Recorded {:.1} hours of sleep on {date}, below your {:.1}h target. Consider a lighter recovery schedule today.",
                latest.hours, self.min_sleep_hours
            ),
            redacted_summary: Self::REDACTED_SUMMARY.to_owned(),
            domain: DomainTag::Health,
            domains: BTreeSet::from([DomainTag::Health, latest.domain]),
            trust: latest.trust,
            severity,
            cooldown_override: None,
            task_id: None,
            expires_at: Some(ctx.now + Duration::hours(18)),
        }])
    }
}

/// Built-in rule #2: detects unusual spending outflows in the last 30d
/// (`latest_outflow >= multiplier * prior_baseline_avg`, requiring `min_outflows` total outflows).
#[derive(Debug, Clone)]
pub struct SpendingAnomalyRule {
    spec: RuleSpec,
    pub multiplier: f64,
    pub min_outflows: usize,
    pub lookback_days: i64,
}

impl Default for SpendingAnomalyRule {
    fn default() -> Self {
        Self::new(2.5, 3, 30, 7 * 24 * 3600)
    }
}

impl SpendingAnomalyRule {
    /// Default safe redacted summary sent when `DomainTag::Finance` cannot cross a cloud relay.
    pub const REDACTED_SUMMARY: &'static str = "New Finance alert — open app to view";

    #[must_use]
    pub fn new(
        multiplier: f64,
        min_outflows: usize,
        lookback_days: i64,
        cooldown_seconds: i64,
    ) -> Self {
        Self {
            spec: RuleSpec {
                id: SPENDING_ANOMALY_RULE_ID.to_owned(),
                name: "Spending Anomaly".to_owned(),
                domain: DomainTag::Finance,
                trigger: RuleTrigger::EveryTick,
                cooldown_seconds: cooldown_seconds.clamp(0, MAX_SAFE_SECONDS),
                enabled: true,
                system_seeded: true,
            },
            multiplier,
            min_outflows: min_outflows.max(2),
            lookback_days: lookback_days.clamp(1, MAX_SAFE_LOOKBACK_DAYS),
        }
    }
}

#[async_trait]
impl HeartbeatRule for SpendingAnomalyRule {
    fn spec(&self) -> &RuleSpec {
        &self.spec
    }

    /// Issue #81: a single large outflow is often expected (rent, a planned purchase), so this
    /// general rule shows in Pulse without notifying unless the user chooses otherwise. The
    /// specific `RecurringChargeChangedRule` keeps the default policy.
    fn default_notify(&self) -> Option<RuleOverride> {
        Some(RuleOverride::PulseOnly)
    }

    async fn evaluate(&self, ctx: &RuleContext<'_>) -> HeartbeatResult<Vec<RuleCandidate>> {
        let lookback = TimeDelta::try_days(self.lookback_days.clamp(1, MAX_SAFE_LOOKBACK_DAYS))
            .unwrap_or_else(|| TimeDelta::days(30));
        let since = ctx.now.checked_sub_signed(lookback).unwrap_or(ctx.now);

        let txs = ctx
            .ledger
            .query_transactions(&LedgerFilter {
                domain: Some(DomainTag::Finance),
                since: Some(since),
                until: Some(ctx.now),
                ..Default::default()
            })
            .await?;

        // `query_transactions` returns rows ordered by `transacted_at DESC`.
        // Outflows have strictly negative `amount_cents`.
        let outflows: Vec<_> = txs.iter().filter(|tx| tx.amount_cents < 0).collect();
        if outflows.len() < self.min_outflows.max(2) {
            return Ok(Vec::new());
        }

        let latest = outflows[0];
        let latest_abs = i128::from(latest.amount_cents).unsigned_abs() as f64;
        let prior = &outflows[1..];
        let prior_sum: f64 = prior
            .iter()
            .map(|tx| i128::from(tx.amount_cents).unsigned_abs() as f64)
            .sum();
        let baseline_avg = prior_sum / (prior.len() as f64);

        if !(baseline_avg > 0.0 && latest_abs >= self.multiplier * baseline_avg) {
            return Ok(Vec::new());
        }

        let ratio = latest_abs / baseline_avg;
        let fingerprint = format!("spend_anomaly:{}", latest.id);
        let severity = if ratio >= self.multiplier * 2.0 {
            InsightSeverity::Urgent
        } else {
            InsightSeverity::Warning
        };

        Ok(vec![RuleCandidate {
            fingerprint,
            title: format!(
                "Unusual spending at {} ({:.2} {})",
                latest.merchant,
                latest_abs / 100.0,
                latest.currency
            ),
            body: format!(
                "Outflow of {:.2} {} at {} is {:.1}x your recent average outflow ({:.2} {}).",
                latest_abs / 100.0,
                latest.currency,
                latest.merchant,
                ratio,
                baseline_avg / 100.0,
                latest.currency
            ),
            redacted_summary: Self::REDACTED_SUMMARY.to_owned(),
            domain: DomainTag::Finance,
            domains: BTreeSet::from([DomainTag::Finance, latest.domain]),
            trust: latest.trust,
            severity,
            cooldown_override: None,
            task_id: None,
            expires_at: None,
        }])
    }
}

/// Built-in rule #3: detects open `TaskItem`s whose `due_at` is in the past.
///
/// Groups overdue tasks by their source `DomainTag` and preserves both the source domain
/// and `DomainTag::Tasks` in `RuleCandidate::domains` so `LocalOnly` tasks (e.g. `Health`,
/// `Finance`, `Audio`) can never leak their titles through a `Tasks = CloudAllowed` policy.
#[derive(Debug, Clone)]
pub struct OverdueTasksRule {
    spec: RuleSpec,
    pub max_tasks_in_body: usize,
}

impl Default for OverdueTasksRule {
    fn default() -> Self {
        Self::new(5, 24 * 3600)
    }
}

impl OverdueTasksRule {
    /// Default safe redacted summary sent when an overdue task domain cannot cross a cloud relay.
    pub const REDACTED_SUMMARY: &'static str = "You have overdue tasks — open app to view";

    #[must_use]
    pub fn new(max_tasks_in_body: usize, cooldown_seconds: i64) -> Self {
        Self {
            spec: RuleSpec {
                id: OVERDUE_TASKS_RULE_ID.to_owned(),
                name: "Overdue Tasks".to_owned(),
                domain: DomainTag::Tasks,
                trigger: RuleTrigger::EveryTick,
                cooldown_seconds: cooldown_seconds.clamp(0, MAX_SAFE_SECONDS),
                enabled: true,
                system_seeded: true,
            },
            max_tasks_in_body: max_tasks_in_body.max(1),
        }
    }
}

#[async_trait]
impl HeartbeatRule for OverdueTasksRule {
    fn spec(&self) -> &RuleSpec {
        &self.spec
    }

    async fn evaluate(&self, ctx: &RuleContext<'_>) -> HeartbeatResult<Vec<RuleCandidate>> {
        let tasks = ctx
            .tasks
            .list_tasks(&TaskFilter {
                status: Some(TaskStatus::Open),
                due_before: Some(ctx.now),
                ..Default::default()
            })
            .await?;

        let mut grouped: BTreeMap<DomainTag, Vec<_>> = BTreeMap::new();
        for task in tasks
            .into_iter()
            .filter(|t| t.due_at.is_some_and(|due| due < ctx.now))
        {
            grouped.entry(task.domain).or_default().push(task);
        }

        if grouped.is_empty() {
            return Ok(Vec::new());
        }

        let date = ctx.now.format("%Y-%m-%d");
        let mut candidates = Vec::with_capacity(grouped.len());

        for (source_domain, overdue) in grouped {
            // Propagate untrusted taint monotonically across all overdue tasks in this domain group.
            let combined_trust = overdue
                .iter()
                .fold(TrustTaint::TrustedUser, |acc, t| acc.combine(t.trust));

            let fingerprint = format!("overdue_tasks:{}:{date}", source_domain.as_str());
            let count = overdue.len();
            let severity = if count >= 3 {
                InsightSeverity::Warning
            } else {
                InsightSeverity::Info
            };

            let mut lines: Vec<String> = overdue
                .iter()
                .take(self.max_tasks_in_body)
                .map(|t| format!("- {}", t.title))
                .collect();
            if count > self.max_tasks_in_body {
                lines.push(format!("... and {} more", count - self.max_tasks_in_body));
            }

            let mut domains = BTreeSet::new();
            domains.insert(DomainTag::Tasks);
            domains.insert(source_domain);

            candidates.push(RuleCandidate {
                fingerprint,
                title: format!(
                    "{count} overdue {}",
                    if count == 1 { "task" } else { "tasks" }
                ),
                body: format!("Open tasks past their due time:\n{}", lines.join("\n")),
                redacted_summary: Self::REDACTED_SUMMARY.to_owned(),
                domain: source_domain,
                domains,
                trust: combined_trust,
                severity,
                cooldown_override: None,
                // One overdue task: "Mark done" in Pulse completes it. Several: only the insight.
                task_id: match overdue.as_slice() {
                    [only] => Some(only.id),
                    _ => None,
                },
                expires_at: None,
            });
        }

        Ok(candidates)
    }
}

#[cfg(test)]
mod tests {
    use core_store::{SqliteStore, StoreKey};
    use core_types::HealthMetric;
    use uuid::Uuid;

    use super::*;

    fn sleep(metric_type: &str, value: f64, unit: &str, at: DateTime<Utc>) -> HealthMetric {
        HealthMetric {
            id: Uuid::new_v4(),
            metric_type: metric_type.to_owned(),
            value,
            unit: unit.to_owned(),
            source: "google:me:health".to_owned(),
            recorded_at: at,
            domain: DomainTag::Health,
            trust: TrustTaint::UntrustedExternal,
        }
    }

    async fn evaluate(rows: &[HealthMetric], now: DateTime<Utc>) -> Vec<RuleCandidate> {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([1; 32])).expect("store");
        for row in rows {
            store.insert_health_metric(row).await.expect("insert");
        }
        let ctx = RuleContext {
            now,
            time_series: &store,
            ledger: &store,
            tasks: &store,
            memories: &store,
            raw_captures: &store,
            insights: &store,
            zone: DayZone::utc(),
        };
        LowSleepRecoveryRule::default()
            .evaluate(&ctx)
            .await
            .expect("evaluate")
    }

    /// Issue #31: connectors store sleep as `sleep_minutes` (unit `min`). 300 min (5h) is low
    /// sleep; 480 min (8h) is not.
    #[tokio::test]
    async fn sleep_minutes_rows_trigger_the_low_sleep_note() {
        let now = Utc::now();
        let short = evaluate(&[sleep("sleep_minutes", 300.0, "min", now - Duration::hours(3))], now).await;
        assert_eq!(short.len(), 1, "{short:?}");
        assert!(short[0].title.contains("5.0h"), "{}", short[0].title);
        assert!(short[0].body.contains("5.0 hours"), "{}", short[0].body);
        assert!(short[0].fingerprint.starts_with("sleep:"));
        assert_eq!(short[0].trust, TrustTaint::UntrustedExternal);

        let enough = evaluate(&[sleep("sleep_minutes", 480.0, "min", now - Duration::hours(3))], now).await;
        assert!(enough.is_empty(), "{enough:?}");
    }

    /// `sleep_hours` rows still work, and one night stored in both units yields one candidate,
    /// decided by the most recent reading.
    #[tokio::test]
    async fn one_night_in_both_units_is_one_candidate() {
        let now = Utc::now();
        let hours_only = evaluate(&[sleep("sleep_hours", 4.5, "hours", now - Duration::hours(2))], now).await;
        assert_eq!(hours_only.len(), 1, "{hours_only:?}");

        let both = evaluate(
            &[
                sleep("sleep_minutes", 300.0, "min", now - Duration::hours(2)),
                sleep("sleep_hours", 5.0, "hours", now - Duration::hours(2)),
            ],
            now,
        )
        .await;
        assert_eq!(both.len(), 1, "{both:?}");

        // A later 8h reading in hours outweighs an earlier 5h reading in minutes.
        let later_enough = evaluate(
            &[
                sleep("sleep_minutes", 300.0, "min", now - Duration::hours(5)),
                sleep("sleep_hours", 8.0, "hours", now - Duration::hours(1)),
            ],
            now,
        )
        .await;
        assert!(later_enough.is_empty(), "{later_enough:?}");
    }

    fn overdue(domain: DomainTag, now: DateTime<Utc>) -> core_types::TaskItem {
        core_types::TaskItem {
            id: Uuid::new_v4(),
            title: "Refill prescription".to_owned(),
            notes: None,
            status: TaskStatus::Open,
            priority: 1,
            due_at: Some(now - Duration::hours(2)),
            domain,
            trust: TrustTaint::TrustedUser,
            source_ref: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Issue #69: an overdue-tasks insight about exactly one task names it (`task_id`), so Pulse's
    /// "Mark done" completes it; an insight about several names none.
    #[tokio::test]
    async fn one_overdue_task_is_linked_and_several_are_not() {
        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([2; 32])).expect("store");
        let now = Utc::now();
        let single = overdue(DomainTag::Health, now);
        store.upsert_task(&single).await.expect("task");
        for _ in 0..2 {
            store.upsert_task(&overdue(DomainTag::Finance, now)).await.expect("task");
        }
        let ctx = RuleContext {
            now,
            time_series: &store,
            ledger: &store,
            tasks: &store,
            memories: &store,
            raw_captures: &store,
            insights: &store,
            zone: DayZone::utc(),
        };
        let candidates = OverdueTasksRule::default().evaluate(&ctx).await.expect("evaluate");
        let by_domain = |d: DomainTag| candidates.iter().find(|c| c.domain == d).expect("candidate");
        assert_eq!(by_domain(DomainTag::Health).task_id, Some(single.id));
        assert_eq!(by_domain(DomainTag::Finance).task_id, None);
    }
}
