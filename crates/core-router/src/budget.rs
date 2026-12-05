//! The monthly budget that gates the opt-in pay-per-token API fallback (Issue #12b).

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Datelike, NaiveTime};
use core_store::{AuditFilter, AuditStore};
use core_types::PrivacyPolicy;
use serde_json::Value;
use tokio::sync::RwLock;

use crate::router::Clock;

/// Audit outcomes whose `est_cost_usd` counts against `monthly_cloud_budget_usd`.
pub const SPENDING_OUTCOMES: [&str; 2] = ["routed_cloud", "cloud_failover"];

/// Decides whether a paid fallback may spend `est_cost_usd` more this month.
#[async_trait]
pub trait PaidBudgetGate: Send + Sync {
    async fn allows(&self, est_cost_usd: f64) -> bool;
}

/// What this calendar month (UTC) has cost so far, from the audit trail.
pub async fn spent_this_month(
    audit: &dyn AuditStore,
    now: chrono::DateTime<chrono::Utc>,
) -> core_store::StoreResult<f64> {
    let month = now.date_naive().with_day(1).unwrap_or(now.date_naive());
    let filter = AuditFilter {
        event_type: Some("router_decision".to_owned()),
        since: Some(month.and_time(NaiveTime::MIN).and_utc()),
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

/// [`PaidBudgetGate`] over the audit trail and the live `monthly_cloud_budget_usd`. Fails closed:
/// an audit trail that cannot be read allows nothing.
pub struct AuditBudgetGate {
    audit: Arc<dyn AuditStore>,
    policy: Arc<RwLock<PrivacyPolicy>>,
    clock: Arc<dyn Clock>,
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
        }
    }
}

#[async_trait]
impl PaidBudgetGate for AuditBudgetGate {
    async fn allows(&self, est_cost_usd: f64) -> bool {
        let budget = self.policy.read().await.monthly_cloud_budget_usd;
        if !(budget.is_finite() && budget > 0.0) || !est_cost_usd.is_finite() {
            return false;
        }
        match spent_this_month(self.audit.as_ref(), self.clock.now()).await {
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
        assert!((spent_this_month(store.as_ref(), now).await.expect("spent") - 4.5).abs() < 1e-9);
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
}
