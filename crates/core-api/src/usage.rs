//! Issue #63a (`ADR-040`): `GET /api/v1/usage?window=5h|7d|30d`, on this machine and for paired
//! devices.
//!
//! Everything comes pre-aggregated from the zero-PII usage ledger (`usage_events`), the router's
//! in-memory state (cloud health, official rate-limit headers) and, only if the owner configured
//! one, the cached `quota_probe_cmd`. No paths, no secrets, no thread or message ids, no text.

use axum::{extract::State, Json};
use chrono::{DateTime, Duration, Utc};
use core_router::{month_resets_at, CloudProfileHealth, RateLimitSnapshot};
use core_store::{
    LaneTotals, ProfileTotals, UsageBucket, UsageFailover, UsageLane, UsageStore, UsageTotals,
};
use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ApiQuery};
use crate::quota_probe::ExternalQuota;
use crate::AppState;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageQuery {
    window: Option<String>,
}

/// The windows the report covers, with their bucket sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Window {
    FiveHours,
    SevenDays,
    ThirtyDays,
}

impl Window {
    fn parse(value: Option<&str>) -> Option<Self> {
        match value.unwrap_or("7d") {
            "5h" => Some(Self::FiveHours),
            "7d" => Some(Self::SevenDays),
            "30d" => Some(Self::ThirtyDays),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::FiveHours => "5h",
            Self::SevenDays => "7d",
            Self::ThirtyDays => "30d",
        }
    }

    fn length(self) -> Duration {
        match self {
            Self::FiveHours => Duration::hours(5),
            Self::SevenDays => Duration::days(7),
            Self::ThirtyDays => Duration::days(30),
        }
    }

    /// 20 buckets of 15 minutes, 28 of 6 hours, 30 of a day.
    const fn bucket_secs(self) -> i64 {
        match self {
            Self::FiveHours => 15 * 60,
            Self::SevenDays => 6 * 3600,
            Self::ThirtyDays => 24 * 3600,
        }
    }
}

/// What staying local saved: turns that never left this device, turns the clean room kept short,
/// values scrubbed before the cloud, and prompt tokens served from a cache.
#[derive(Debug, Serialize)]
pub struct PrivacySavings {
    pub local_turns: u64,
    pub reflex_turns: u64,
    pub cloud_cli_turns: u64,
    pub cloud_api_turns: u64,
    pub omitted_turns: u64,
    pub redaction_count: u64,
    pub cached_tokens: u64,
    pub prompt_tokens: u64,
    pub avg_reflex_ms: Option<u64>,
}

/// The paid fallback's monthly budget (`monthly_cloud_budget_usd`).
#[derive(Debug, Serialize)]
pub struct MonthlyBudget {
    /// `None` if this month's spending cannot be read right now.
    pub spent_usd: Option<f64>,
    pub limit_usd: f64,
    pub resets_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct UsageReport {
    pub window: &'static str,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub bucket_secs: i64,
    pub totals: UsageTotals,
    pub by_lane: Vec<LaneTotals>,
    pub by_profile: Vec<ProfileTotals>,
    pub buckets: Vec<UsageBucket>,
    pub privacy_savings: PrivacySavings,
    pub monthly_budget: MonthlyBudget,
    pub official_rate_limits: Vec<RateLimitSnapshot>,
    pub cloud_health: Vec<CloudProfileHealth>,
    pub recent_failovers: Vec<UsageFailover>,
    /// From `quota_probe_cmd`, only if the owner configured one. Empty otherwise.
    pub external_quotas: Vec<ExternalQuota>,
}

pub async fn usage(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<UsageQuery>,
) -> Result<Json<UsageReport>, ApiError> {
    let window = Window::parse(query.window.as_deref())
        .ok_or_else(|| ApiError::invalid("window must be \"5h\", \"7d\" or \"30d\""))?;
    let until = Utc::now();
    let since = until - window.length();
    let summary = state
        .store
        .query_usage_summary(since, window.bucket_secs())
        .await?;
    let spent_usd = match state.router.spent_this_month().await {
        Ok(spent) => Some(spent),
        Err(err) => {
            tracing::warn!(error = %err, "this month's cloud spending cannot be read");
            None
        }
    };
    let cloud_health = state.router.cloud_health();
    let external_quotas = match &state.quota_probe {
        Some(probe) if !cloud_health.is_empty() => {
            let labels: Vec<String> = cloud_health.iter().map(|p| p.label.clone()).collect();
            probe.quotas(&labels).await
        }
        _ => Vec::new(),
    };
    let lane = |lane: UsageLane| summary.lane(lane).turns;
    let privacy_savings = PrivacySavings {
        local_turns: lane(UsageLane::Local),
        reflex_turns: lane(UsageLane::Reflex),
        cloud_cli_turns: lane(UsageLane::CloudCli),
        cloud_api_turns: lane(UsageLane::CloudApi),
        omitted_turns: summary.totals.omitted_turns,
        redaction_count: summary.totals.redaction_count,
        cached_tokens: summary.totals.cached_tokens,
        prompt_tokens: summary.totals.prompt_tokens,
        avg_reflex_ms: summary.avg_reflex_ms,
    };
    Ok(Json(UsageReport {
        window: window.as_str(),
        since,
        until,
        bucket_secs: summary.bucket_secs,
        totals: summary.totals,
        by_lane: summary.by_lane,
        by_profile: summary.by_profile,
        buckets: summary.buckets,
        privacy_savings,
        monthly_budget: MonthlyBudget {
            spent_usd,
            limit_usd: state.router.policy().await.monthly_cloud_budget_usd,
            resets_at: month_resets_at(until),
        },
        official_rate_limits: state.router.official_rate_limits(),
        cloud_health,
        recent_failovers: summary.recent_failovers,
        external_quotas,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_and_buckets() {
        assert_eq!(Window::parse(None), Some(Window::SevenDays));
        assert_eq!(Window::parse(Some("5h")), Some(Window::FiveHours));
        assert_eq!(Window::parse(Some("1y")), None);
        for window in [Window::FiveHours, Window::SevenDays, Window::ThirtyDays] {
            let buckets = window.length().num_seconds() / window.bucket_secs();
            assert!((20..=30).contains(&buckets), "{window:?}: {buckets}");
        }
    }
}
