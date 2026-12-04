use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use core_router::{Clock, SystemClock};
use core_store::{InsightStore, LedgerStore, MemoryStore, TaskStore, TimeSeriesStore};
use core_types::ProactiveInsight;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::error::HeartbeatResult;
use crate::push::{PushDispatchReport, PushDispatcher};
use crate::rules::{RuleContext, RuleRegistry, RuleTrigger};

/// Summary of a single `HeartbeatEngine::tick()` execution.
#[derive(Debug, Clone)]
pub struct HeartbeatTickReport {
    pub tick_at: DateTime<Utc>,
    pub rules_evaluated: usize,
    pub rules_skipped: usize,
    pub emitted_insights: Vec<ProactiveInsight>,
    pub deduplicated_fingerprints: Vec<String>,
    pub push_reports: Vec<PushDispatchReport>,
    pub push_errors: Vec<(Uuid, String)>,
}

/// Deterministic-first proactive heartbeat engine (`Trigger -> Guard -> Insight`).
///
/// Evaluates registered `HeartbeatRule`s against local stores with zero LLM token
/// spend on routine ticks, enforces mandatory fingerprint deduplication via
/// `InsightStore::check_and_record_fingerprint`, persists new `ProactiveInsight`s,
/// and optionally dispatches privacy-gated push notifications.
pub struct HeartbeatEngine {
    registry: RuleRegistry,
    time_series: Arc<dyn TimeSeriesStore>,
    ledger: Arc<dyn LedgerStore>,
    tasks: Arc<dyn TaskStore>,
    memories: Arc<dyn MemoryStore>,
    insights: Arc<dyn InsightStore>,
    push: Option<Arc<PushDispatcher>>,
    clock: Arc<dyn Clock>,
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
            insights,
            push,
            clock,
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
        S: TimeSeriesStore + LedgerStore + TaskStore + MemoryStore + InsightStore + 'static,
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
        S: TimeSeriesStore + LedgerStore + TaskStore + MemoryStore + InsightStore + 'static,
    {
        let time_series: Arc<dyn TimeSeriesStore> = store.clone();
        let ledger: Arc<dyn LedgerStore> = store.clone();
        let tasks: Arc<dyn TaskStore> = store.clone();
        let memories: Arc<dyn MemoryStore> = store.clone();
        let insights: Arc<dyn InsightStore> = store;

        Self::new(
            registry,
            time_series,
            ledger,
            tasks,
            memories,
            insights,
            push,
            clock,
        )
    }

    /// Executes one heartbeat tick across all enabled, trigger-eligible rules.
    pub async fn tick(&self) -> HeartbeatResult<HeartbeatTickReport> {
        let now = self.clock.now();
        let ctx = RuleContext {
            now,
            time_series: self.time_series.as_ref(),
            ledger: self.ledger.as_ref(),
            tasks: self.tasks.as_ref(),
            memories: self.memories.as_ref(),
        };

        let mut rules_evaluated = 0_usize;
        let mut rules_skipped = 0_usize;
        let mut emitted_insights = Vec::new();
        let mut deduplicated_fingerprints = Vec::new();
        let mut push_reports = Vec::new();
        let mut push_errors = Vec::new();

        for rule in self.registry.rules() {
            let spec = rule.spec();
            if !spec.enabled {
                rules_skipped += 1;
                continue;
            }

            if let RuleTrigger::Interval { every_seconds } = spec.trigger {
                let guard = self.last_run.lock().await;
                if let Some(&prev) = guard.get(&spec.id) {
                    let elapsed = now.signed_duration_since(prev);
                    if elapsed < Duration::seconds(every_seconds as i64) {
                        rules_skipped += 1;
                        continue;
                    }
                }
            }

            rules_evaluated += 1;
            let candidates = rule.evaluate(&ctx).await?;
            self.last_run.lock().await.insert(spec.id.clone(), now);

            for candidate in candidates {
                let cooldown = candidate
                    .cooldown_override
                    .unwrap_or_else(|| Duration::seconds(spec.cooldown_seconds.max(0)));

                let allowed = self
                    .insights
                    .check_and_record_fingerprint(&candidate.fingerprint, now, cooldown)
                    .await?;

                if !allowed {
                    deduplicated_fingerprints.push(candidate.fingerprint);
                    continue;
                }

                let insight = ProactiveInsight {
                    id: Uuid::new_v4(),
                    fingerprint: candidate.fingerprint,
                    title: candidate.title,
                    body: candidate.body,
                    redacted_summary: candidate.redacted_summary,
                    domain: candidate.domain,
                    trust: candidate.trust,
                    severity: candidate.severity,
                    acknowledged: false,
                    created_at: now,
                };

                self.insights.insert_insight(&insight).await?;

                if let Some(dispatcher) = &self.push {
                    match dispatcher.dispatch(&insight).await {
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
            deduplicated_fingerprints,
            push_reports,
            push_errors,
        })
    }
}
