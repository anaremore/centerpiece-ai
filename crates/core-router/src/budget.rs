//! The monthly budget that gates the opt-in pay-per-token API fallback (Issue #12b).
//!
//! Issue #63a (`ADR-040`): what this month cost is one indexed `sum` over the append-only usage
//! ledger (`usage_events`), plus paid spend still streaming. Only spending from before the ledger
//! existed (a mid-month upgrade) is still read from the audit trail, whose rows must each be
//! decrypted.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Months, NaiveTime, Utc};
use core_store::{AuditFilter, AuditStore, UsageStore};
use core_types::PrivacyPolicy;
use serde_json::Value;
use tokio::sync::RwLock;

use crate::ledger::UsageLedger;
use crate::router::Clock;

/// Audit outcomes whose `est_cost_usd` counts against `monthly_cloud_budget_usd`.
pub const SPENDING_OUTCOMES: [&str; 2] = ["routed_cloud", "cloud_failover"];

/// Decides whether a paid fallback may spend `est_cost_usd` more this month.
#[async_trait]
pub trait PaidBudgetGate: Send + Sync {
    async fn allows(&self, est_cost_usd: f64) -> bool;
}

/// Midnight UTC on the first day of `now`'s month.
#[must_use]
pub fn month_start(now: DateTime<Utc>) -> DateTime<Utc> {
    now.date_naive()
        .with_day(1)
        .unwrap_or(now.date_naive())
        .and_time(NaiveTime::MIN)
        .and_utc()
}

/// When this month's budget starts over: midnight UTC on the first of next month.
#[must_use]
pub fn month_resets_at(now: DateTime<Utc>) -> DateTime<Utc> {
    let start = month_start(now);
    start.checked_add_months(Months::new(1)).unwrap_or(start)
}

/// What this calendar month (UTC) has cost so far.
///
/// With the usage `ledger`: its indexed sum since the first of the month, plus, only for the month
/// the ledger started in, the audit trail's spending from before it started (a mid-month upgrade).
/// A ledger whose start is unknown counts the whole month's audit trail too (twice rather than
/// never). Without a ledger: the audit trail alone, as before Issue #63a.
pub async fn spent_this_month(
    audit: &dyn AuditStore,
    ledger: Option<&dyn UsageStore>,
    now: DateTime<Utc>,
) -> core_store::StoreResult<f64> {
    let month = month_start(now);
    let Some(ledger) = ledger else {
        return audit_spent(audit, month, None).await;
    };
    let micros = ledger.sum_cost_micro_usd_since(month).await?;
    let before_ledger = match ledger.usage_ledger_started_at().await? {
        Some(started) if started <= month => 0.0,
        Some(started) => audit_spent(audit, month, Some(started)).await?,
        None => audit_spent(audit, month, None).await?,
    };
    Ok(micros as f64 / 1_000_000.0 + before_ledger)
}

/// The audit trail's spending from `since` on, and before `before` if given.
async fn audit_spent(
    audit: &dyn AuditStore,
    since: DateTime<Utc>,
    before: Option<DateTime<Utc>>,
) -> core_store::StoreResult<f64> {
    let filter = AuditFilter {
        event_type: Some("router_decision".to_owned()),
        since: Some(since),
        // `until` is inclusive.
        until: before.map(|at| at - chrono::Duration::nanoseconds(1)),
        ..AuditFilter::default()
    };
    let events = audit.query_audit_events(&filter).await?;
    Ok(events
        .iter()
        .filter(|event| SPENDING_OUTCOMES.contains(&event.outcome.as_str()))
        .filter_map(|event| serde_json::from_str::<Value>(&event.detail_json).ok())
        .filter_map(|detail| detail["est_cost_usd"].as_f64())
        .filter(|cost| cost.is_finite() && *cost > 0.0)
        .sum())
}

/// [`PaidBudgetGate`] over the usage ledger (or, without one, the audit trail) and the live
/// `monthly_cloud_budget_usd`. Fails closed: spending that cannot be read allows nothing.
pub struct AuditBudgetGate {
    audit: Arc<dyn AuditStore>,
    policy: Arc<RwLock<PrivacyPolicy>>,
    clock: Arc<dyn Clock>,
    ledger: Option<Arc<UsageLedger>>,
}

impl AuditBudgetGate {
    #[must_use]
    pub fn new(
        audit: Arc<dyn AuditStore>,
        policy: Arc<RwLock<PrivacyPolicy>>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            audit,
            policy,
            clock,
            ledger: None,
        }
    }

    /// Reads this month's spending from `ledger` once it has a store (Issue #63a), counting paid
    /// turns that are dispatched but not settled yet.
    #[must_use]
    pub fn with_usage_ledger(mut self, ledger: Arc<UsageLedger>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// What this month has cost so far, as this gate counts it.
    pub async fn spent(&self) -> core_store::StoreResult<f64> {
        spent_with_ledger(self.audit.as_ref(), self.ledger.as_deref(), self.clock.now()).await
    }
}

/// [`spent_this_month`] through the router's [`UsageLedger`]: the ledger's store if it has one,
/// plus its pending (dispatched, unsettled) paid spend.
pub async fn spent_with_ledger(
    audit: &dyn AuditStore,
    ledger: Option<&UsageLedger>,
    now: DateTime<Utc>,
) -> core_store::StoreResult<f64> {
    match ledger.and_then(|ledger| ledger.store().map(|store| (ledger, store))) {
        Some((ledger, store)) => {
            let settled = spent_this_month(audit, Some(store.as_ref()), now).await?;
            Ok(settled + ledger.pending_micro_usd() as f64 / 1_000_000.0)
        }
        None => spent_this_month(audit, None, now).await,
    }
}

#[async_trait]
impl PaidBudgetGate for AuditBudgetGate {
    async fn allows(&self, est_cost_usd: f64) -> bool {
        let budget = self.policy.read().await.monthly_cloud_budget_usd;
        if !(budget.is_finite() && budget > 0.0) || !est_cost_usd.is_finite() {
            return false;
        }
        match self.spent().await {
            Ok(spent) => spent + est_cost_usd.max(0.0) <= budget && spent < budget,
            Err(err) => {
                tracing::warn!(error = %err, "cannot read this month's cloud spending; no paid fallback");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::{DateTime, TimeZone, Utc};
    use core_store::{SqliteStore, StoreKey};
    use core_types::{AuditEvent, TrustTaint};
    use uuid::Uuid;

    use super::*;

    struct Fixed(DateTime<Utc>);
    impl Clock for Fixed {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }

    async fn spend(store: &SqliteStore, outcome: &str, usd: f64, at: DateTime<Utc>) {
        store
            .append_audit_event(&AuditEvent {
                id: Uuid::new_v4(),
                event_type: "router_decision".to_owned(),
                actor: "router".to_owned(),
                domains: BTreeSet::new(),
                trust: TrustTaint::TrustedUser,
                outcome: outcome.to_owned(),
                detail_json: serde_json::json!({ "est_cost_usd": usd }).to_string(),
                created_at: at,
            })
            .await
            .expect("audit");
    }

    #[tokio::test]
    async fn the_paid_fallback_stays_within_this_months_budget() {
        let now = Utc.with_ymd_and_hms(2026, 12, 3, 18, 0, 0).unwrap();
        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([1; 32])).expect("db"));
        let policy = Arc::new(RwLock::new(PrivacyPolicy {
            monthly_cloud_budget_usd: 5.0,
            ..PrivacyPolicy::default()
        }));
        let gate = AuditBudgetGate::new(
            Arc::clone(&store) as _,
            Arc::clone(&policy),
            Arc::new(Fixed(now)),
        );
        assert!(gate.allows(4.0).await);

        // Paid failovers count like routed cloud turns; last month and other outcomes do not.
        spend(&store, "routed_cloud", 2.0, now).await;
        spend(&store, "cloud_failover", 2.5, now).await;
        spend(&store, "routed_local", 100.0, now).await;
        spend(
            &store,
            "routed_cloud",
            100.0,
            now - chrono::Duration::days(40),
        )
        .await;
        assert!(
            (spent_this_month(store.as_ref(), None, now).await.expect("spent") - 4.5).abs() < 1e-9
        );
        assert!(gate.allows(0.5).await);
        assert!(!gate.allows(0.6).await);

        spend(&store, "cloud_failover", 0.5, now).await;
        assert!(!gate.allows(0.0).await, "exhausted");

        // A zero budget, or a nonsense estimate, allows nothing.
        policy.write().await.monthly_cloud_budget_usd = 0.0;
        assert!(!gate.allows(0.0).await);
        policy.write().await.monthly_cloud_budget_usd = 1000.0;
        assert!(!gate.allows(f64::NAN).await);
        assert!(gate.allows(1.0).await);
    }

    fn paid_row(usd_micros: u64, at: DateTime<Utc>) -> core_store::UsageEvent {
        core_store::UsageEvent {
            id: Uuid::new_v4(),
            created_at: at,
            lane: core_store::UsageLane::CloudApi,
            provider_kind: "anthropic".to_owned(),
            profile_label: "paid-api".to_owned(),
            model: "m".to_owned(),
            surface: core_store::UsageSurface::Full,
            privacy_class: core_store::PrivacyClass::CloudCleared,
            prompt_tokens: 10,
            cached_tokens: 0,
            completion_tokens: 10,
            tokens_estimated: false,
            cost_micro_usd: usd_micros,
            omitted_turns: 0,
            redaction_count: 0,
            failover_hops: 1,
            duration_ms: 5,
        }
    }

    /// Issue #63a: with the ledger, the month's spend is the ledger's sum; the audit trail counts
    /// only before the ledger started (here: never this month, since it started at open time), so
    /// a paid turn recorded in both is counted once. Pending (streaming) paid spend counts too.
    #[tokio::test]
    async fn the_ledger_is_the_source_of_spending_once_it_exists() {
        use core_store::UsageStore as _;

        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([2; 32])).expect("db"));
        // After the ledger started (the database was opened, and so migrated, just now).
        let now = Utc::now();
        // The same paid turn, as the audit trail and as the ledger record it.
        spend(&store, "cloud_failover", 2.0, now).await;
        store
            .record_usage_event(&paid_row(2_000_000, now))
            .await
            .expect("row");
        // Last month's row does not count.
        store
            .record_usage_event(&paid_row(50_000_000, month_start(now) - chrono::Duration::seconds(1)))
            .await
            .expect("row");
        let spent = spent_this_month(store.as_ref(), Some(store.as_ref()), now)
            .await
            .expect("spent");
        assert!((spent - 2.0).abs() < 1e-9, "{spent}");

        let ledger = Arc::new(UsageLedger::default());
        let policy = Arc::new(RwLock::new(PrivacyPolicy {
            monthly_cloud_budget_usd: 3.0,
            ..PrivacyPolicy::default()
        }));
        let gate = AuditBudgetGate::new(
            Arc::clone(&store) as _,
            Arc::clone(&policy),
            Arc::new(Fixed(now)),
        )
        .with_usage_ledger(Arc::clone(&ledger));
        // No store yet: the audit trail alone, as before.
        assert!((gate.spent().await.expect("spent") - 2.0).abs() < 1e-9);
        ledger.set_store(Arc::clone(&store) as _);
        assert!(gate.allows(0.9).await);
        ledger.reserve(500_000);
        assert!((gate.spent().await.expect("spent") - 2.5).abs() < 1e-9);
        assert!(!gate.allows(0.9).await, "a paid answer still streaming counts");
        ledger.release(500_000);
        assert!(gate.allows(0.9).await);
    }

    /// A mid-month upgrade: spending from before the ledger started is read from the audit trail,
    /// spending since from the ledger alone.
    #[tokio::test]
    async fn a_mid_month_upgrade_keeps_the_spending_from_before_the_ledger() {
        struct StartedAt(SqliteStore, DateTime<Utc>);
        #[async_trait]
        impl core_store::UsageStore for StartedAt {
            async fn record_usage_event(&self, e: &core_store::UsageEvent) -> core_store::StoreResult<()> {
                self.0.record_usage_event(e).await
            }
            async fn sum_cost_micro_usd_since(&self, since: DateTime<Utc>) -> core_store::StoreResult<u64> {
                self.0.sum_cost_micro_usd_since(since).await
            }
            async fn usage_ledger_started_at(&self) -> core_store::StoreResult<Option<DateTime<Utc>>> {
                Ok(Some(self.1))
            }
            async fn query_usage_summary(&self, since: DateTime<Utc>, b: i64) -> core_store::StoreResult<core_store::UsageSummary> {
                self.0.query_usage_summary(since, b).await
            }
        }

        let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let upgraded = Utc.with_ymd_and_hms(2026, 12, 10, 0, 0, 0).unwrap();
        let ledger = StartedAt(
            SqliteStore::open_in_memory(StoreKey::from_bytes([4; 32])).expect("db"),
            upgraded,
        );
        // Before the upgrade: only in the audit trail.
        spend(&ledger.0, "routed_cloud", 1.5, upgraded - chrono::Duration::days(2)).await;
        // After it: in both (the audit copy must not count again).
        spend(&ledger.0, "cloud_failover", 0.25, upgraded + chrono::Duration::days(1)).await;
        ledger
            .record_usage_event(&paid_row(250_000, upgraded + chrono::Duration::days(1)))
            .await
            .expect("row");
        let spent = spent_this_month(&ledger.0, Some(&ledger), now)
            .await
            .expect("spent");
        assert!((spent - 1.75).abs() < 1e-9, "{spent}");
        assert_eq!(month_resets_at(now), Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap());
    }
}
