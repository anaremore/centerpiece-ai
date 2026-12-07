//! Issue #69: OS notifications for new Pulse insights, from the tray.
//!
//! Every [`POLL_INTERVAL`] the tray reads `GET /api/v1/pulse` over the authenticated loopback and
//! shows one toast for the insights it has not shown yet. A click on the toast, or the tray's
//! "Open Pulse" item, opens the web app at `/pulse`.
//!
//! Privacy (non-negotiable): a toast is visible on the lock screen and stays in the OS
//! notification history, so it carries metadata only — the app name (`core_types::APP_NAME`), how
//! many insights are new and how many of those are urgent. Never an insight's title, body,
//! redacted summary or domain, which may come from a `LocalOnly` domain (health, finance,
//! personal). [`PulseInsight`] does not even read those fields. The phone uses the same copy
//! (`apps/mobile/src/insightNotifier.ts`).

use std::collections::HashSet;
use std::time::Duration;

use serde::Deserialize;

/// How often the tray checks Pulse while the daemon answers.
pub const POLL_INTERVAL: Duration = Duration::from_secs(60);

/// The fields of a Pulse insight the tray reads. Title, body, summary and domain are deliberately
/// absent, so they never reach a notification.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PulseInsight {
    pub id: String,
    pub severity: String,
    #[serde(default)]
    pub acknowledged: bool,
    #[serde(default)]
    pub snoozed_until: Option<String>,
}

#[derive(Deserialize)]
struct PulseResponse {
    insights: Vec<PulseInsight>,
}

/// The insights of a `GET /pulse` answer.
pub fn parse_pulse(body: &str) -> Result<Vec<PulseInsight>, String> {
    serde_json::from_str::<PulseResponse>(body)
        .map(|pulse| pulse.insights)
        .map_err(|_| "the daemon returned a malformed Pulse".to_owned())
}

/// What one toast says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub title: String,
    pub body: String,
}

/// The metadata-only toast for `fresh` insights, `None` when there are none. The same words as
/// `apps/mobile/src/insightNotifier.ts::insightNotice`.
pub fn notice_for(fresh: &[PulseInsight], app_name: &str) -> Option<Notice> {
    let count = fresh.len();
    if count == 0 {
        return None;
    }
    let urgent = fresh.iter().filter(|i| i.severity == "urgent").count();
    let body = match (count, urgent) {
        (1, 1) => "1 urgent item in Pulse needs your attention".to_owned(),
        (1, _) => "1 item in Pulse needs your attention".to_owned(),
        (n, 0) => format!("{n} items in Pulse need your attention"),
        (n, u) => format!("{n} items in Pulse need your attention ({u} urgent)"),
    };
    Some(Notice {
        title: app_name.to_owned(),
        body,
    })
}

/// Remembers which insights were shown, in memory only, so each one toasts once. Insights that
/// leave Pulse (done, dismissed, snoozed) are forgotten, so a snoozed one toasts again when its
/// snooze ends; its `snoozed_until` is part of the key for the same reason.
#[derive(Debug, Default)]
pub struct InsightTracker {
    seen: HashSet<String>,
}

impl InsightTracker {
    fn key(insight: &PulseInsight) -> String {
        format!(
            "{}:{}",
            insight.id,
            insight.snoozed_until.as_deref().unwrap_or_default()
        )
    }

    /// Takes the current Pulse list and returns the insights not shown before.
    pub fn fresh(&mut self, insights: &[PulseInsight]) -> Vec<PulseInsight> {
        let current: Vec<&PulseInsight> = insights.iter().filter(|i| !i.acknowledged).collect();
        let keys: HashSet<String> = current.iter().map(|i| Self::key(i)).collect();
        self.seen.retain(|key| keys.contains(key));
        current
            .into_iter()
            .filter(|i| self.seen.insert(Self::key(i)))
            .cloned()
            .collect()
    }
}

/// The tray's "Open Pulse" label: with the number of insights waiting, if any.
pub fn open_pulse_label(waiting: usize) -> String {
    if waiting == 0 {
        "Open Pulse".to_owned()
    } else {
        format!("Open Pulse ({waiting})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRETS: [&str; 6] = [
        "Resting heart rate 112",
        "lithium",
        "Health alert",
        "health",
        "finance",
        "heart",
    ];

    fn pulse(insights: serde_json::Value) -> Vec<PulseInsight> {
        parse_pulse(&serde_json::json!({ "insights": insights, "active_devices": 0 }).to_string())
            .expect("pulse")
    }

    /// An insight as the daemon sends it, with sensitive text from a `LocalOnly` domain.
    fn sensitive(id: &str, severity: &str, snoozed_until: Option<&str>) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "fingerprint": "builtin.low_sleep:sleep:2026-12-07",
            "title": "Resting heart rate 112 bpm",
            "body": "Your lithium level is out of range",
            "redacted_summary": "Health alert: lithium",
            "domain": "health",
            "trust": "untrusted_external",
            "severity": severity,
            "acknowledged": false,
            "created_at": "2026-12-07T08:00:00Z",
            "snoozed_until": snoozed_until,
            "task_id": null,
        })
    }

    /// The toast (title and body) for `LocalOnly` insights holds none of their text, summary or
    /// domain: only the app name and counts.
    #[test]
    fn toasts_for_local_only_insights_are_metadata_only() {
        let insights = pulse(serde_json::json!([
            sensitive("a", "info", None),
            sensitive("b", "urgent", None),
        ]));
        for fresh in [&insights[..1], &insights[1..], &insights[..]] {
            let notice = notice_for(fresh, core_types::APP_NAME).expect("notice");
            let text = format!("{} {}", notice.title, notice.body).to_lowercase();
            for secret in SECRETS {
                assert!(
                    !text.contains(&secret.to_lowercase()),
                    "{secret:?} leaked into {text:?}"
                );
            }
            assert_eq!(notice.title, core_types::APP_NAME);
        }
        // The parsed insight does not even hold the text.
        let debug = format!("{insights:?}").to_lowercase();
        assert!(!debug.contains("lithium") && !debug.contains("heart"), "{debug}");
    }

    #[test]
    fn toast_counts_new_and_urgent_insights() {
        let insights = pulse(serde_json::json!([
            sensitive("a", "info", None),
            sensitive("b", "urgent", None),
            sensitive("c", "warning", None),
        ]));
        assert_eq!(notice_for(&[], "App"), None);
        assert_eq!(
            notice_for(&insights[..1], "App").unwrap().body,
            "1 item in Pulse needs your attention"
        );
        assert_eq!(
            notice_for(&insights[1..2], "App").unwrap().body,
            "1 urgent item in Pulse needs your attention"
        );
        assert_eq!(
            notice_for(&insights, "App").unwrap().body,
            "3 items in Pulse need your attention (1 urgent)"
        );
        assert_eq!(
            notice_for(&insights[2..], "App").unwrap().body,
            "1 item in Pulse needs your attention"
        );
    }

    /// Each insight toasts once; a new one toasts alone; an acknowledged one never.
    #[test]
    fn tracker_shows_each_insight_once() {
        let mut tracker = InsightTracker::default();
        let one = pulse(serde_json::json!([sensitive("a", "info", None)]));
        assert_eq!(tracker.fresh(&one).len(), 1);
        assert!(tracker.fresh(&one).is_empty(), "the same insight toasted twice");
        let two = pulse(serde_json::json!([
            sensitive("a", "info", None),
            sensitive("b", "info", None)
        ]));
        let fresh = tracker.fresh(&two);
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].id, "b");

        let mut acknowledged = sensitive("c", "info", None);
        acknowledged["acknowledged"] = serde_json::Value::Bool(true);
        assert!(tracker.fresh(&pulse(serde_json::json!([acknowledged]))).is_empty());
    }

    /// A snoozed insight leaves Pulse and comes back once its snooze ends: it toasts again.
    #[test]
    fn tracker_toasts_again_after_a_snooze_ends() {
        let mut tracker = InsightTracker::default();
        let before = pulse(serde_json::json!([sensitive("a", "info", None)]));
        assert_eq!(tracker.fresh(&before).len(), 1);
        assert!(tracker.fresh(&[]).is_empty(), "snoozed: hidden from Pulse");
        let back = pulse(serde_json::json!([sensitive(
            "a",
            "info",
            Some("2026-12-07T10:00:00Z")
        )]));
        assert_eq!(tracker.fresh(&back).len(), 1);
        assert!(tracker.fresh(&back).is_empty());
    }

    #[test]
    fn malformed_pulse_is_an_error_without_its_text() {
        let err = parse_pulse("{\"insights\": \"lithium\"}").unwrap_err();
        assert!(!err.contains("lithium"), "{err}");
        assert!(parse_pulse("not json").is_err());
    }

    #[test]
    fn open_pulse_label_counts_waiting_insights() {
        assert_eq!(open_pulse_label(0), "Open Pulse");
        assert_eq!(open_pulse_label(3), "Open Pulse (3)");
    }
}
