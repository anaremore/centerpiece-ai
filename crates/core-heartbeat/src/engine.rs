use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_router::{Clock, SystemClock};
use core_store::{
    InsightStore, LedgerStore, MemoryStore, RawCaptureStore, TaskStore, TimeSeriesStore,
};
use core_types::ProactiveInsight;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::calendar::DayZone;
use crate::error::HeartbeatResult;
use crate::push::{PushDispatchReport, PushDispatcher};
use crate::rules::{
    clamp_duration, safe_duration_from_i64, safe_duration_from_u64, RuleContext, RuleRegistry,
    RuleTrigger,
};

/// Summary of a single `HeartbeatEngine::tick()` execution.
#[derive(Debug, Clone)]
pub struct HeartbeatTickReport {
    pub tick_at: DateTime<Utc>,
    pub rules_evaluated: usize,
    pub rules_skipped: usize,
    pub emitted_insights: Vec<ProactiveInsight>,
    /// Issue #104 (`ADR-066`): number of stale time-bound insights marked `Expired` on this tick.
    pub expired_insights: usize,
    pub deduplicated_fingerprints: Vec<String>,
    /// Per-rule evaluation or persistence errors `(rule_id, error_message)`.
    /// One failing rule never aborts remaining rules in the same tick.
    pub rule_errors: Vec<(String, String)>,
    pub push_reports: Vec<PushDispatchReport>,
    pub push_errors: Vec<(Uuid, String)>,
}

/// Deterministic-first proactive heartbeat engine (`Trigger -> Guard -> Insight`).
///
/// Evaluates registered `HeartbeatRule`s against local stores with zero LLM token
/// spend on routine ticks, enforces mandatory namespaced fingerprint deduplication via
/// `InsightStore::check_and_record_fingerprint`, persists new `ProactiveInsight`s,
/// and optionally dispatches privacy-gated push notifications.
pub struct HeartbeatEngine {
    registry: RuleRegistry,
    time_series: Arc<dyn TimeSeriesStore>,
    ledger: Arc<dyn LedgerStore>,
    tasks: Arc<dyn TaskStore>,
    memories: Arc<dyn MemoryStore>,
    raw_captures: Arc<dyn RawCaptureStore>,
    insights: Arc<dyn InsightStore>,
    push: Option<Arc<PushDispatcher>>,
    clock: Arc<dyn Clock>,
    zone: DayZone,
    last_run: Mutex<HashMap<String, DateTime<Utc>>>,
}

impl HeartbeatEngine {
    /// Creates a `HeartbeatEngine` from individual store trait objects.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        registry: RuleRegistry,
        time_series: Arc<dyn TimeSeriesStore>,
        ledger: Arc<dyn LedgerStore>,
        tasks: Arc<dyn TaskStore>,
        memories: Arc<dyn MemoryStore>,
        raw_captures: Arc<dyn RawCaptureStore>,
        insights: Arc<dyn InsightStore>,
        push: Option<Arc<PushDispatcher>>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            registry,
            time_series,
            ledger,
            tasks,
            memories,
            raw_captures,
            insights,
            push,
            clock,
            zone: DayZone::System,
            last_run: Mutex::new(HashMap::new()),
        }
    }

    /// Convenience constructor wiring a single combined store (such as `SqliteStore`).
    #[must_use]
    pub fn with_store<S>(
        store: Arc<S>,
        registry: RuleRegistry,
        push: Option<Arc<PushDispatcher>>,
    ) -> Self
    where
        S: TimeSeriesStore
            + LedgerStore
            + TaskStore
            + MemoryStore
            + RawCaptureStore
            + InsightStore
            + 'static,
    {
        Self::with_store_and_clock(store, registry, push, Arc::new(SystemClock))
    }

    /// Convenience constructor wiring a combined store with an explicit `Clock`.
    #[must_use]
    pub fn with_store_and_clock<S>(
        store: Arc<S>,
        registry: RuleRegistry,
        push: Option<Arc<PushDispatcher>>,
        clock: Arc<dyn Clock>,
    ) -> Self
    where
        S: TimeSeriesStore
            + LedgerStore
            + TaskStore
            + MemoryStore
            + RawCaptureStore
            + InsightStore
            + 'static,
    {
        let time_series: Arc<dyn TimeSeriesStore> = store.clone();
        let ledger: Arc<dyn LedgerStore> = store.clone();
        let tasks: Arc<dyn TaskStore> = store.clone();
        let memories: Arc<dyn MemoryStore> = store.clone();
        let raw_captures: Arc<dyn RawCaptureStore> = store.clone();
        let insights: Arc<dyn InsightStore> = store;

        Self::new(
            registry,
            time_series,
            ledger,
            tasks,
            memories,
            raw_captures,
            insights,
            push,
            clock,
        )
    }

    /// Issue #81: the zone rules read "today" and "this week" in (default: the system zone).
    #[must_use]
    pub fn with_day_zone(mut self, zone: DayZone) -> Self {
        self.zone = zone;
        self
    }

    /// The registered rules (Issue #72: the ids `PUT /notifications/prefs` accepts).
    #[must_use]
    pub fn registry(&self) -> &RuleRegistry {
        &self.registry
    }

    /// Executes one heartbeat tick across all enabled, trigger-eligible rules.
    ///
    /// Per-rule evaluation or persistence errors are isolated in `rule_errors`
    /// so a single broken rule never prevents remaining rules from running.
    pub async fn tick(&self) -> HeartbeatResult<HeartbeatTickReport> {
        let now = self.clock.now();
        let ctx = RuleContext {
            now,
            time_series: self.time_series.as_ref(),
            ledger: self.ledger.as_ref(),
            tasks: self.tasks.as_ref(),
            memories: self.memories.as_ref(),
            raw_captures: self.raw_captures.as_ref(),
            insights: self.insights.as_ref(),
            zone: self.zone,
        };

        let mut rules_evaluated = 0_usize;
        let mut rules_skipped = 0_usize;
        let mut emitted_insights = Vec::new();
        let mut deduplicated_fingerprints = Vec::new();
        let mut rule_errors = Vec::new();
        let mut push_reports = Vec::new();
        let mut push_errors = Vec::new();

        // Issue #104 (`ADR-066`): deterministically expire time-bound insights past `expires_at`
        // (0 LLM tokens, never touches the #72 dismissal fatigue guard).
        let expired_insights = match self.insights.expire_stale_insights(now).await {
            Ok(count) => count,
            Err(err) => {
                rule_errors.push(("lifecycle.expire_stale".to_owned(), err.to_string()));
                0
            }
        };

        for rule in self.registry.rules() {
            let spec = rule.spec();
            if !spec.enabled {
                rules_skipped += 1;
                continue;
            }

            if let RuleTrigger::Interval { every_seconds } = spec.trigger {
                let interval = safe_duration_from_u64(every_seconds);
                let guard = self.last_run.lock().await;
                if let Some(&prev) = guard.get(&spec.id) {
                    let elapsed = now.signed_duration_since(prev);
                    if elapsed < interval {
                        rules_skipped += 1;
                        continue;
                    }
                }
            }

            rules_evaluated += 1;
            let candidates = match rule.evaluate(&ctx).await {
                Ok(c) => c,
                Err(err) => {
                    rule_errors.push((spec.id.clone(), err.to_string()));
                    continue;
                }
            };
            self.last_run.lock().await.insert(spec.id.clone(), now);

            for candidate in candidates {
                let all_domains = candidate.all_domains();
                let namespaced_fp = format!("{}:{}", spec.id, candidate.fingerprint);
                let cooldown = match candidate.cooldown_override {
                    Some(ov) => clamp_duration(ov),
                    None => safe_duration_from_i64(spec.cooldown_seconds),
                };

                let allowed = match self
                    .insights
                    .check_and_record_fingerprint(&namespaced_fp, now, cooldown)
                    .await
                {
                    Ok(allowed) => allowed,
                    Err(err) => {
                        rule_errors.push((spec.id.clone(), err.to_string()));
                        continue;
                    }
                };

                if !allowed {
                    deduplicated_fingerprints.push(namespaced_fp);
                    continue;
                }

                let insight = ProactiveInsight {
                    id: Uuid::new_v4(),
                    fingerprint: namespaced_fp,
                    title: candidate.title,
                    body: candidate.body,
                    redacted_summary: candidate.redacted_summary,
                    domain: candidate.domain,
                    trust: candidate.trust,
                    severity: candidate.severity,
                    acknowledged: false,
                    created_at: now,
                    snoozed_until: None,
                    task_id: candidate.task_id,
                    expires_at: candidate.expires_at,
                    resolution_reason: None,
                };

                if let Err(err) = self.insights.insert_insight(&insight).await {
                    rule_errors.push((spec.id.clone(), err.to_string()));
                    continue;
                }

                if let Some(dispatcher) = &self.push {
                    match dispatcher
                        .dispatch_with_domains(&insight, &all_domains)
                        .await
                    {
                        Ok(report) => push_reports.push(report),
                        Err(err) => push_errors.push((insight.id, err.to_string())),
                    }
                }

                emitted_insights.push(insight);
            }
        }

        Ok(HeartbeatTickReport {
            tick_at: now,
            rules_evaluated,
            rules_skipped,
            emitted_insights,
            expired_insights,
            deduplicated_fingerprints,
            rule_errors,
            push_reports,
            push_errors,
        })
    }
}
