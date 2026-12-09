//! Issue #12c: an opt-in push (`[daemon.push] notify_on_cloud_exhausted = true`) for when every
//! configured cloud profile is cooling down and answers run on the local model.
//!
//! The notification is metadata only: a fixed sentence, never prompt text, CLI output, profile
//! paths or credentials. It goes through [`PushDispatcher`], so the live privacy policy decides
//! whether it leaves the machine in full or redacted. It is sent at most once per cooldown window:
//! however many turns run while the pool is exhausted, one alert, until the first profile is due
//! back (or one recovers) and the pool runs dry again.

use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use core_router::{Clock, CloudProfileHealth, ProfileState, SystemClock};
use core_types::{DomainTag, InsightSeverity, ProactiveInsight, TrustTaint};
use uuid::Uuid;

use crate::error::HeartbeatResult;
use crate::push::{PushDispatchReport, PushDispatcher};

/// Title of the alert. No profile names, no models: the pool status is in Pulse.
pub const CLOUD_EXHAUSTED_TITLE: &str = "Cloud profiles cooling down";
/// Body of the alert, also its redacted summary.
pub const CLOUD_EXHAUSTED_BODY: &str =
    "All cloud profiles are cooling down; answers are running locally.";

/// Deduplicated "every cloud profile is cooling down" push.
pub struct CloudExhaustionAlert {
    push: Arc<PushDispatcher>,
    clock: Arc<dyn Clock>,
    /// The window already announced: until the first profile is due back. `None` while some
    /// profile is usable.
    announced_until: Mutex<Option<DateTime<Utc>>>,
}

impl CloudExhaustionAlert {
    #[must_use]
    pub fn new(push: Arc<PushDispatcher>) -> Self {
        Self::with_clock(push, Arc::new(SystemClock))
    }

    #[must_use]
    pub fn with_clock(push: Arc<PushDispatcher>, clock: Arc<dyn Clock>) -> Self {
        Self {
            push,
            clock,
            announced_until: Mutex::default(),
        }
    }

    /// Whether `health` is a window not yet announced; if so, it is marked announced. The first
    /// profile due back ends the window.
    fn claim(&self, health: &[CloudProfileHealth], now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let mut announced = self
            .announced_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let all_cooling = !health.is_empty()
            && health.iter().all(|profile| {
                profile.state == ProfileState::Cooldown
                    && profile.cooldown_until.is_some_and(|until| until > now)
            });
        if !all_cooling {
            *announced = None;
            return None;
        }
        if announced.is_some_and(|until| until > now) {
            return None;
        }
        let first_back = health.iter().filter_map(|p| p.cooldown_until).min()?;
        *announced = Some(first_back);
        Some(first_back)
    }

    /// Sends the alert if every profile in `health` is cooling down and this window has not
    /// been announced yet. `Ok(None)`: nothing was sent.
    pub async fn check(
        &self,
        health: &[CloudProfileHealth],
    ) -> HeartbeatResult<Option<PushDispatchReport>> {
        let now = self.clock.now();
        let Some(first_back) = self.claim(health, now) else {
            return Ok(None);
        };
        let insight = ProactiveInsight {
            id: Uuid::new_v4(),
            fingerprint: format!("cloud_exhausted:{}", first_back.timestamp()),
            title: CLOUD_EXHAUSTED_TITLE.to_owned(),
            body: CLOUD_EXHAUSTED_BODY.to_owned(),
            redacted_summary: CLOUD_EXHAUSTED_BODY.to_owned(),
            domain: DomainTag::Public,
            trust: TrustTaint::TrustedUser,
            severity: InsightSeverity::Info,
            acknowledged: false,
            created_at: now,
            snoozed_until: None,
            task_id: None,
            expires_at: None,
            resolution_reason: None,
        };
        self.push.dispatch(&insight).await.map(Some)
    }
}
