use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use core_store::{
    HealthMetricFilter, LedgerFilter, LedgerStore, MemoryStore, TaskFilter, TaskStore,
    TimeSeriesStore,
};
use core_types::{DomainTag, InsightSeverity, TaskStatus, TrustTaint};
use serde::{Deserialize, Serialize};

use crate::error::{HeartbeatError, HeartbeatResult};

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
pub struct RuleContext<'a> {
    pub now: DateTime<Utc>,
    pub time_series: &'a dyn TimeSeriesStore,
    pub ledger: &'a dyn LedgerStore,
    pub tasks: &'a dyn TaskStore,
    pub memories: &'a dyn MemoryStore,
}

/// Candidate insight emitted when a rule's deterministic guard passes.
///
/// `title` and `body` are redacted from `Debug` output to avoid accidental log leakage.
#[derive(Clone, PartialEq, Eq)]
pub struct RuleCandidate {
    /// Deterministic deduplication key (e.g. `sleep:2026-12-04`, `spend_anomaly:<txn_id>`).
    pub fingerprint: String,
    pub title: String,
    pub body: String,
    /// Safe summary suitable for non-loopback push relays when domain is `LocalOnly`.
    pub redacted_summary: String,
    pub domain: DomainTag,
    pub trust: TrustTaint,
    pub severity: InsightSeverity,
    /// Optional per-candidate cooldown override; defaults to `RuleSpec::cooldown_seconds`.
    pub cooldown_override: Option<Duration>,
}

impl fmt::Debug for RuleCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleCandidate")
            .field("fingerprint", &self.fingerprint)
            .field("title", &"[REDACTED]")
            .field("body", &"[REDACTED]")
            .field("redacted_summary", &self.redacted_summary)
            .field("domain", &self.domain)
            .field("trust", &self.trust)
            .field("severity", &self.severity)
            .field("cooldown_override", &self.cooldown_override)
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

    /// Creates a registry pre-populated with the 3 system-seeded v0.2 deterministic rules:
    /// `LowSleepRecoveryRule`, `SpendingAnomalyRule`, and `OverdueTasksRule`.
    #[must_use]
    pub fn with_builtin_defaults() -> Self {
        let mut reg = Self::new();
        // Built-in rule IDs are statically distinct.
        let _ = reg.register(Arc::new(LowSleepRecoveryRule::default()));
        let _ = reg.register(Arc::new(SpendingAnomalyRule::default()));
        let _ = reg.register(Arc::new(OverdueTasksRule::default()));
        reg
    }

    /// Registers a rule, rejecting duplicate `RuleSpec::id` values.
    pub fn register(&mut self, rule: Arc<dyn HeartbeatRule>) -> HeartbeatResult<()> {
        let id = rule.spec().id.clone();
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

/// Built-in rule #1: detects low sleep in the last 24h (`sleep_hours < min_sleep_hours`).
#[derive(Debug, Clone)]
pub struct LowSleepRecoveryRule {
    spec: RuleSpec,
    pub metric_type: String,
    pub min_sleep_hours: f64,
    pub lookback_hours: i64,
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
                id: "builtin.low_sleep_recovery".to_owned(),
                name: "Low Sleep Recovery".to_owned(),
                domain: DomainTag::Health,
                trigger: RuleTrigger::EveryTick,
                cooldown_seconds,
                enabled: true,
                system_seeded: true,
            },
            metric_type: "sleep_hours".to_owned(),
            min_sleep_hours,
            lookback_hours,
        }
    }
}

#[async_trait]
impl HeartbeatRule for LowSleepRecoveryRule {
    fn spec(&self) -> &RuleSpec {
        &self.spec
    }

    async fn evaluate(&self, ctx: &RuleContext<'_>) -> HeartbeatResult<Vec<RuleCandidate>> {
        let since = ctx.now - Duration::hours(self.lookback_hours.max(1));
        let metrics = ctx
            .time_series
            .query_health_metrics(&HealthMetricFilter {
                metric_type: Some(self.metric_type.clone()),
                domain: Some(DomainTag::Health),
                since: Some(since),
                until: Some(ctx.now),
                limit: Some(16),
                ..Default::default()
            })
            .await?;

        // `query_health_metrics` orders by `recorded_at DESC`, so the first finite,
        // non-negative reading is the most recent measurement in the window.
        let Some(latest) = metrics
            .iter()
            .find(|m| m.value.is_finite() && m.value >= 0.0)
        else {
            return Ok(Vec::new());
        };

        if latest.value >= self.min_sleep_hours {
            return Ok(Vec::new());
        }

        let date = latest.recorded_at.format("%Y-%m-%d");
        let fingerprint = format!("sleep:{date}");
        let severity = if latest.value < (self.min_sleep_hours - 1.5).max(0.0) {
            InsightSeverity::Warning
        } else {
            InsightSeverity::Info
        };

        let unit = if latest.unit.trim().is_empty() {
            "hours"
        } else {
            latest.unit.trim()
        };

        Ok(vec![RuleCandidate {
            fingerprint,
            title: format!("Low sleep recovery note ({:.1}h)", latest.value),
            body: format!(
                "Recorded {:.1} {unit} of sleep on {date}, below your {:.1}h target. Consider a lighter recovery schedule today.",
                latest.value, self.min_sleep_hours
            ),
            redacted_summary: Self::REDACTED_SUMMARY.to_owned(),
            domain: DomainTag::Health,
            trust: latest.trust,
            severity,
            cooldown_override: None,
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
                id: "builtin.spending_anomaly".to_owned(),
                name: "Spending Anomaly".to_owned(),
                domain: DomainTag::Finance,
                trigger: RuleTrigger::EveryTick,
                cooldown_seconds,
                enabled: true,
                system_seeded: true,
            },
            multiplier,
            min_outflows: min_outflows.max(2),
            lookback_days,
        }
    }
}

#[async_trait]
impl HeartbeatRule for SpendingAnomalyRule {
    fn spec(&self) -> &RuleSpec {
        &self.spec
    }

    async fn evaluate(&self, ctx: &RuleContext<'_>) -> HeartbeatResult<Vec<RuleCandidate>> {
        let since = ctx.now - Duration::days(self.lookback_days.max(1));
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
            trust: latest.trust,
            severity,
            cooldown_override: None,
        }])
    }
}

/// Built-in rule #3: detects open `TaskItem`s whose `due_at` is in the past.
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
    /// Default safe redacted summary sent when `DomainTag::Tasks` cannot cross a cloud relay.
    pub const REDACTED_SUMMARY: &'static str = "You have overdue tasks — open app to view";

    #[must_use]
    pub fn new(max_tasks_in_body: usize, cooldown_seconds: i64) -> Self {
        Self {
            spec: RuleSpec {
                id: "builtin.overdue_tasks".to_owned(),
                name: "Overdue Tasks".to_owned(),
                domain: DomainTag::Tasks,
                trigger: RuleTrigger::EveryTick,
                cooldown_seconds,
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

        let overdue: Vec<_> = tasks
            .into_iter()
            .filter(|t| t.due_at.is_some_and(|due| due < ctx.now))
            .collect();

        if overdue.is_empty() {
            return Ok(Vec::new());
        }

        // Propagate untrusted taint monotonically across all overdue tasks in the summary.
        let combined_trust = overdue
            .iter()
            .fold(TrustTaint::TrustedUser, |acc, t| acc.combine(t.trust));

        let date = ctx.now.format("%Y-%m-%d");
        let fingerprint = format!("overdue_tasks:{date}");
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

        Ok(vec![RuleCandidate {
            fingerprint,
            title: format!(
                "{count} overdue {}",
                if count == 1 { "task" } else { "tasks" }
            ),
            body: format!("Open tasks past their due time:\n{}", lines.join("\n")),
            redacted_summary: Self::REDACTED_SUMMARY.to_owned(),
            domain: DomainTag::Tasks,
            trust: combined_trust,
            severity,
            cooldown_override: None,
        }])
    }
}
