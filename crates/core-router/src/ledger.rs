//! Issue #63a (`ADR-040`): what the router keeps for the usage ledger.
//!
//! - [`UsageLedger`]: where a settled turn's `usage_events` row goes, and the paid-fallback spend
//!   that is dispatched but not settled yet (so concurrent turns cannot overrun the monthly budget
//!   while a paid answer streams).
//! - [`RateLimitBook`]: the last **official, documented** rate-limit headers a BYOK cloud API
//!   answered with (`anthropic-ratelimit-*`, `x-ratelimit-*`), per provider, in RAM only. Nothing
//!   else is read: no body, no undocumented endpoint, no CLI credential.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use chrono::{DateTime, Duration, Utc};
use core_store::{UsageLane, UsageStore, UsageSurface};
use core_types::TurnSurface;
use reqwest::header::HeaderMap;
use serde::Serialize;

use crate::config::LocalPriority;

/// Longest reset value read from a header (a timestamp or a duration).
const MAX_RESET_HEADER_CHARS: usize = 40;
/// A reset further away than this is not believed.
const MAX_RESET_AHEAD_DAYS: i64 = 31;

/// The usage ledger as the router sees it. Shared by the router, every [`crate::RoutedStream`] and
/// the paid fallback's budget gate.
#[derive(Default)]
pub struct UsageLedger {
    store: RwLock<Option<Arc<dyn UsageStore>>>,
    /// Paid spend (micro-USD) of turns that are dispatched but have no ledger row yet.
    pending_micro_usd: AtomicU64,
    limits: Arc<RateLimitBook>,
}

impl UsageLedger {
    /// Records settled turns in `store` from now on.
    pub fn set_store(&self, store: Arc<dyn UsageStore>) {
        *self
            .store
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(store);
    }

    /// Where settled turns are recorded, if anywhere yet.
    #[must_use]
    pub fn store(&self) -> Option<Arc<dyn UsageStore>> {
        self.store
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Paid spend dispatched but not yet in the ledger, in micro-USD.
    #[must_use]
    pub fn pending_micro_usd(&self) -> u64 {
        self.pending_micro_usd.load(Ordering::SeqCst)
    }

    pub(crate) fn reserve(&self, micros: u64) {
        self.adjust(|held| held.saturating_add(micros));
    }

    pub(crate) fn release(&self, micros: u64) {
        self.adjust(|held| held.saturating_sub(micros));
    }

    fn adjust(&self, change: impl Fn(u64) -> u64) {
        let mut held = self.pending_micro_usd.load(Ordering::SeqCst);
        loop {
            match self.pending_micro_usd.compare_exchange_weak(
                held,
                change(held),
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return,
                Err(actual) => held = actual,
            }
        }
    }

    /// The official rate-limit snapshots of the BYOK cloud APIs.
    #[must_use]
    pub fn rate_limits(&self) -> &Arc<RateLimitBook> {
        &self.limits
    }
}

/// One provider's last official rate-limit headers. Numbers and times only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RateLimitSnapshot {
    /// `anthropic` or `open_ai_compatible`.
    pub provider: String,
    pub observed_at: DateTime<Utc>,
    pub requests_limit: Option<u64>,
    pub requests_remaining: Option<u64>,
    pub requests_reset_at: Option<DateTime<Utc>>,
    pub tokens_limit: Option<u64>,
    pub tokens_remaining: Option<u64>,
    pub tokens_reset_at: Option<DateTime<Utc>>,
}

impl RateLimitSnapshot {
    fn is_empty(&self) -> bool {
        self.requests_limit.is_none()
            && self.requests_remaining.is_none()
            && self.requests_reset_at.is_none()
            && self.tokens_limit.is_none()
            && self.tokens_remaining.is_none()
            && self.tokens_reset_at.is_none()
    }
}

/// The last [`RateLimitSnapshot`] per provider, in RAM only.
#[derive(Debug, Default)]
pub struct RateLimitBook(Mutex<BTreeMap<String, RateLimitSnapshot>>);

impl RateLimitBook {
    /// Keeps `snapshot` as its provider's latest.
    pub fn record(&self, snapshot: RateLimitSnapshot) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(snapshot.provider.clone(), snapshot);
    }

    /// Every provider's latest snapshot, by provider.
    #[must_use]
    pub fn snapshots(&self) -> Vec<RateLimitSnapshot> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }
}

/// The documented rate-limit headers of a cloud API response, if it sent any: Anthropic's
/// `anthropic-ratelimit-{requests,tokens}-{limit,remaining,reset}` and OpenAI's
/// `x-ratelimit-{limit,remaining,reset}-{requests,tokens}`. Counts must be plain integers; a reset
/// is an RFC 3339 time (Anthropic) or a duration such as `6m0s` or `20ms` (OpenAI), and is dropped
/// if it is not within the next 31 days. Anything else is ignored.
#[must_use]
pub fn parse_rate_limit_headers(
    provider: &str,
    headers: &HeaderMap,
    now: DateTime<Utc>,
) -> Option<RateLimitSnapshot> {
    let text = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty() && value.len() <= MAX_RESET_HEADER_CHARS)
    };
    let count = |names: [&str; 2]| {
        names
            .into_iter()
            .find_map(|name| text(name).and_then(|v| v.parse::<u64>().ok()))
    };
    let reset = |names: [&str; 2]| {
        names
            .into_iter()
            .find_map(|name| text(name).and_then(|v| parse_reset(v, now)))
    };
    let snapshot = RateLimitSnapshot {
        provider: provider.to_owned(),
        observed_at: now,
        requests_limit: count([
            "anthropic-ratelimit-requests-limit",
            "x-ratelimit-limit-requests",
        ]),
        requests_remaining: count([
            "anthropic-ratelimit-requests-remaining",
            "x-ratelimit-remaining-requests",
        ]),
        requests_reset_at: reset([
            "anthropic-ratelimit-requests-reset",
            "x-ratelimit-reset-requests",
        ]),
        tokens_limit: count([
            "anthropic-ratelimit-tokens-limit",
            "x-ratelimit-limit-tokens",
        ]),
        tokens_remaining: count([
            "anthropic-ratelimit-tokens-remaining",
            "x-ratelimit-remaining-tokens",
        ]),
        tokens_reset_at: reset([
            "anthropic-ratelimit-tokens-reset",
            "x-ratelimit-reset-tokens",
        ]),
    };
    (!snapshot.is_empty()).then_some(snapshot)
}

/// An RFC 3339 time, or a Go-style duration from `now` (`1h2m3.5s`, `20ms`).
fn parse_reset(value: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let at = match DateTime::parse_from_rfc3339(value) {
        Ok(at) => at.with_timezone(&Utc),
        Err(_) => now + parse_go_duration(value)?,
    };
    (at >= now - Duration::minutes(1) && at <= now + Duration::days(MAX_RESET_AHEAD_DAYS))
        .then_some(at)
}

/// `[0-9.]+(h|m|s|ms|us|µs|ns)` repeated, as OpenAI writes reset times. `None` for anything else.
fn parse_go_duration(value: &str) -> Option<Duration> {
    let mut rest = value;
    let mut total_ns: f64 = 0.0;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        if digits == 0 {
            return None;
        }
        let number: f64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let (unit_ns, len) = if rest.starts_with("ms") {
            (1e6, 2)
        } else if rest.starts_with("us") {
            (1e3, 2)
        } else if rest.starts_with("µs") {
            (1e3, "µs".len())
        } else if rest.starts_with("ns") {
            (1.0, 2)
        } else if rest.starts_with('h') {
            (3.6e12, 1)
        } else if rest.starts_with('m') {
            (6e10, 1)
        } else if rest.starts_with('s') {
            (1e9, 1)
        } else {
            return None;
        };
        rest = &rest[len..];
        total_ns += number * unit_ns;
    }
    if !total_ns.is_finite() || total_ns < 0.0 || total_ns > 1e18 {
        return None;
    }
    Some(Duration::nanoseconds(total_ns as i64))
}

/// The ledger lane of a cloud backend's `provider_kind`: a subscription CLI (`*_cli`) or a
/// pay-per-token API.
#[must_use]
pub fn cloud_lane(provider_kind: &str) -> UsageLane {
    if provider_kind.ends_with("_cli") {
        UsageLane::CloudCli
    } else {
        UsageLane::CloudApi
    }
}

/// The ledger surface of a turn: background for scheduled and upkeep turns (or any turn queued
/// at background priority), otherwise the chat it came from.
#[must_use]
pub fn usage_surface(surface: TurnSurface, priority: LocalPriority) -> UsageSurface {
    match surface {
        _ if priority == LocalPriority::Background => UsageSurface::Background,
        TurnSurface::FullChat => UsageSurface::Full,
        TurnSurface::QuickChat => UsageSurface::Quick,
        TurnSurface::ScheduledBriefing | TurnSurface::BackgroundMaintenance => {
            UsageSurface::Background
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use reqwest::header::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_str(value).expect("value"));
        }
        map
    }

    #[test]
    fn anthropic_and_openai_rate_limit_headers_are_read() {
        let now = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
        let anthropic = parse_rate_limit_headers(
            "anthropic",
            &headers(&[
                ("anthropic-ratelimit-requests-limit", "50"),
                ("anthropic-ratelimit-requests-remaining", "49"),
                ("anthropic-ratelimit-requests-reset", "2026-12-07T12:00:30Z"),
                ("anthropic-ratelimit-tokens-limit", "80000"),
                ("anthropic-ratelimit-tokens-remaining", "79000"),
                ("anthropic-ratelimit-tokens-reset", "2026-12-07T12:01:00Z"),
            ]),
            now,
        )
        .expect("snapshot");
        assert_eq!(anthropic.requests_limit, Some(50));
        assert_eq!(anthropic.requests_remaining, Some(49));
        assert_eq!(
            anthropic.requests_reset_at,
            Some(now + Duration::seconds(30))
        );
        assert_eq!(anthropic.tokens_remaining, Some(79_000));
        assert_eq!(anthropic.tokens_reset_at, Some(now + Duration::minutes(1)));

        let openai = parse_rate_limit_headers(
            "open_ai_compatible",
            &headers(&[
                ("x-ratelimit-limit-requests", "60"),
                ("x-ratelimit-remaining-requests", "59"),
                ("x-ratelimit-reset-requests", "1s"),
                ("x-ratelimit-limit-tokens", "150000"),
                ("x-ratelimit-remaining-tokens", "149984"),
                ("x-ratelimit-reset-tokens", "6m0.5s"),
            ]),
            now,
        )
        .expect("snapshot");
        assert_eq!(openai.requests_remaining, Some(59));
        assert_eq!(openai.requests_reset_at, Some(now + Duration::seconds(1)));
        assert_eq!(
            openai.tokens_reset_at,
            Some(now + Duration::milliseconds(360_500))
        );
    }

    #[test]
    fn junk_rate_limit_headers_are_ignored() {
        let now = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
        assert_eq!(parse_rate_limit_headers("anthropic", &HeaderMap::new(), now), None);
        let junk = headers(&[
            ("anthropic-ratelimit-requests-limit", "-5"),
            ("anthropic-ratelimit-requests-remaining", "lots"),
            ("anthropic-ratelimit-requests-reset", "2099-01-01T00:00:00Z"),
            ("x-ratelimit-reset-tokens", "5 minutes"),
            ("x-ratelimit-limit-tokens", "1e9"),
            ("retry-after", "30"),
        ]);
        assert_eq!(parse_rate_limit_headers("anthropic", &junk, now), None);
        assert_eq!(parse_go_duration("1h2m3s"), Some(Duration::seconds(3723)));
        assert_eq!(parse_go_duration("20ms"), Some(Duration::milliseconds(20)));
        for bad in ["", "s", "1x", "1.2.3s", "-1s"] {
            assert_eq!(parse_go_duration(bad), None, "{bad}");
        }
    }

    #[test]
    fn pending_spend_never_underflows() {
        let ledger = UsageLedger::default();
        ledger.reserve(5);
        ledger.reserve(7);
        ledger.release(20);
        assert_eq!(ledger.pending_micro_usd(), 0);
        assert_eq!(cloud_lane("claude_cli"), UsageLane::CloudCli);
        assert_eq!(cloud_lane("anthropic"), UsageLane::CloudApi);
        assert_eq!(
            usage_surface(TurnSurface::QuickChat, LocalPriority::Background),
            UsageSurface::Background
        );
        assert_eq!(
            usage_surface(TurnSurface::QuickChat, LocalPriority::Interactive),
            UsageSurface::Quick
        );
    }
}
