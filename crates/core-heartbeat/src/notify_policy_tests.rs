//! Issue #72: the pure `notify_at` policy and the fatigue guard.

use chrono::{DateTime, Duration, TimeZone, Utc};
use chrono_tz::America::Chicago;
use core_types::InsightSeverity;
use uuid::Uuid;

use super::*;

const RULE: &str = "builtin.overdue_tasks";
const OTHER: &str = "builtin.low_sleep_recovery";

/// `HH:MM` on 2026-12-07 (a Monday), UTC.
fn at(hour: u32, minute: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 7, hour, minute, 0).unwrap()
}

fn candidate(rule_id: &str, severity: InsightSeverity, created_at: DateTime<Utc>) -> NotifyCandidate<'_> {
    NotifyCandidate { id: Uuid::new_v4(), rule_id, severity, created_at }
}

fn info(created_at: DateTime<Utc>) -> NotifyCandidate<'static> {
    candidate(RULE, InsightSeverity::Info, created_at)
}

fn urgent(created_at: DateTime<Utc>) -> NotifyCandidate<'static> {
    candidate(RULE, InsightSeverity::Urgent, created_at)
}

fn plan_one(prefs: &NotificationPrefs, c: NotifyCandidate<'_>) -> Option<DateTime<Utc>> {
    schedule_notifications(prefs, &[c], &Utc)[&c.id]
}

#[test]
fn defaults_match_the_spec() {
    let prefs = NotificationPrefs::default();
    assert!(prefs.enabled);
    assert!(!prefs.urgent_only);
    assert!(prefs.quiet_hours_enabled);
    assert_eq!(prefs.quiet_start.to_string(), "22:00");
    assert_eq!(prefs.quiet_end.to_string(), "07:00");
    assert!(prefs.allow_urgent_in_quiet);
    assert_eq!(prefs.daily_cap, 8);
    // An empty stored object loads as the defaults, so older copies keep working.
    let empty: NotificationPrefs = serde_json::from_str("{}").unwrap();
    assert_eq!(empty, prefs);
    let json = serde_json::to_value(&prefs).unwrap();
    assert_eq!(json["quiet_start"], "22:00");
}

#[test]
fn clock_times_parse_strictly() {
    for good in ["00:00", "07:00", "22:00", "23:59"] {
        assert_eq!(ClockTime::parse(good).unwrap().to_string(), good);
    }
    for bad in ["24:00", "7:00", "07:60", "07:0", "07-00", " 07:00", "07:00:00", "", "ab:cd", "+1:00"] {
        assert!(ClockTime::parse(bad).is_err(), "{bad:?}");
    }
    assert!(serde_json::from_str::<NotificationPrefs>(r#"{"quiet_start":"25:00"}"#).is_err());
    assert!(serde_json::from_str::<NotificationPrefs>(r#"{"show_titles":true}"#).is_err());
}

/// 22:00–07:00 wraps past midnight: late evening and early morning are both quiet, and a held
/// insight notifies at 07:00 the next (or same) morning.
#[test]
fn quiet_hours_wrap_around_midnight() {
    let prefs = NotificationPrefs::default();
    // 23:30 → held to 07:00 the next day.
    assert_eq!(plan_one(&prefs, info(at(23, 30))), Some(at(23, 30).date_naive().succ_opt().unwrap().and_hms_opt(7, 0, 0).unwrap().and_utc()));
    // 22:00 exactly is quiet; 21:59 is not.
    assert_eq!(plan_one(&prefs, info(at(22, 0))), Some(at(7, 0) + Duration::days(1)));
    assert_eq!(plan_one(&prefs, info(at(21, 59))), Some(at(21, 59)));
    // 03:00 → 07:00 the same morning; 07:00 exactly is no longer quiet.
    assert_eq!(plan_one(&prefs, info(at(3, 0))), Some(at(7, 0)));
    assert_eq!(plan_one(&prefs, info(at(7, 0))), Some(at(7, 0)));
    assert_eq!(plan_one(&prefs, info(at(12, 0))), Some(at(12, 0)));
}

/// A window that does not wrap (13:00–14:00) and one with equal ends (no quiet hours at all).
#[test]
fn quiet_hours_without_wrap_and_when_disabled() {
    let mut prefs = NotificationPrefs {
        quiet_start: ClockTime::parse("13:00").unwrap(),
        quiet_end: ClockTime::parse("14:00").unwrap(),
        ..NotificationPrefs::default()
    };
    assert_eq!(plan_one(&prefs, info(at(13, 30))), Some(at(14, 0)));
    assert_eq!(plan_one(&prefs, info(at(23, 30))), Some(at(23, 30)));
    prefs.quiet_end = prefs.quiet_start;
    assert_eq!(plan_one(&prefs, info(at(13, 30))), Some(at(13, 30)));
    let off = NotificationPrefs { quiet_hours_enabled: false, ..NotificationPrefs::default() };
    assert_eq!(plan_one(&off, info(at(23, 30))), Some(at(23, 30)));
}

#[test]
fn urgent_bypasses_quiet_hours_only_when_allowed() {
    let prefs = NotificationPrefs::default();
    assert_eq!(plan_one(&prefs, urgent(at(23, 30))), Some(at(23, 30)));
    let strict = NotificationPrefs { allow_urgent_in_quiet: false, ..NotificationPrefs::default() };
    assert_eq!(plan_one(&strict, urgent(at(23, 30))), Some(at(7, 0) + Duration::days(1)));
}

/// Quiet hours are local time: 22:00–07:00 in Chicago (UTC−6 in December) is 04:00–13:00 UTC.
#[test]
fn quiet_hours_follow_the_local_zone() {
    let prefs = NotificationPrefs::default();
    let c = info(at(5, 0)); // 23:00 in Chicago
    let plan = schedule_notifications(&prefs, &[c], &Chicago);
    assert_eq!(plan[&c.id], Some(at(13, 0))); // 07:00 in Chicago
    // Across the spring-forward night (2027-03-14, 02:00 → 03:00) the end is still 07:00 local.
    let night = Utc.with_ymd_and_hms(2027, 3, 14, 5, 0, 0).unwrap(); // 23:00 CST, 13 March
    let c = info(night);
    let plan = schedule_notifications(&prefs, &[c], &Chicago);
    let end = plan[&c.id].unwrap().with_timezone(&Chicago);
    assert_eq!(end.format("%Y-%m-%d %H:%M").to_string(), "2027-03-14 07:00");
}

#[test]
fn master_switch_and_urgent_only() {
    let off = NotificationPrefs { enabled: false, ..NotificationPrefs::default() };
    assert_eq!(plan_one(&off, urgent(at(12, 0))), None);
    let urgent_only = NotificationPrefs { urgent_only: true, ..NotificationPrefs::default() };
    assert_eq!(plan_one(&urgent_only, info(at(12, 0))), None);
    assert_eq!(plan_one(&urgent_only, candidate(RULE, InsightSeverity::Warning, at(12, 0))), None);
    assert_eq!(plan_one(&urgent_only, urgent(at(12, 0))), Some(at(12, 0)));
}

/// Non-urgent `Auto` notifications are at least `MIN_GAP_MINUTES` apart; `Now` and urgent skip it.
#[test]
fn minimum_gap_spaces_auto_notifications() {
    let prefs = NotificationPrefs::default();
    let first = info(at(12, 0));
    let second = info(at(12, 5));
    let third = info(at(12, 10));
    let plan = schedule_notifications(&prefs, &[third, first, second], &Utc);
    assert_eq!(plan[&first.id], Some(at(12, 0)));
    assert_eq!(plan[&second.id], Some(at(12, 30)));
    assert_eq!(plan[&third.id], Some(at(13, 0)));

    let mut now_prefs = NotificationPrefs::default();
    now_prefs.rule_overrides.insert(OTHER.to_owned(), RuleOverride::Now);
    let now = candidate(OTHER, InsightSeverity::Info, at(12, 5));
    let late = urgent(at(12, 6));
    let plan = schedule_notifications(&now_prefs, &[first, now, late], &Utc);
    assert_eq!(plan[&now.id], Some(at(12, 5)));
    assert_eq!(plan[&late.id], Some(at(12, 6)));
}

/// A gap that runs into quiet hours waits for them to end.
#[test]
fn minimum_gap_respects_quiet_hours() {
    let prefs = NotificationPrefs::default();
    let first = info(at(21, 50));
    let second = info(at(21, 55));
    let plan = schedule_notifications(&prefs, &[first, second], &Utc);
    assert_eq!(plan[&first.id], Some(at(21, 50)));
    assert_eq!(plan[&second.id], Some(at(7, 0) + Duration::days(1)));
}

/// After `daily_cap` notifications in a local day, the rest of the day's non-urgent insights stay
/// in Pulse only; urgent ones still notify; the next day starts over.
#[test]
fn daily_cap_limits_notifications_per_local_day() {
    let mut prefs = NotificationPrefs { daily_cap: 2, ..NotificationPrefs::default() };
    prefs.rule_overrides.insert(RULE.to_owned(), RuleOverride::Now);
    let a = info(at(9, 0));
    let b = info(at(9, 1));
    let c = info(at(9, 2));
    let d = urgent(at(9, 3));
    let tomorrow = info(at(9, 0) + Duration::days(1));
    let plan = schedule_notifications(&prefs, &[a, b, c, d, tomorrow], &Utc);
    assert_eq!(plan[&a.id], Some(at(9, 0)));
    assert_eq!(plan[&b.id], Some(at(9, 1)));
    assert_eq!(plan[&c.id], None, "over the cap");
    assert_eq!(plan[&d.id], Some(at(9, 3)), "urgent always goes through");
    assert_eq!(plan[&tomorrow.id], Some(at(9, 0) + Duration::days(1)));
}

/// The stored cap is held to 1..=50 whatever the vault says.
#[test]
fn daily_cap_is_bounded() {
    let zero = NotificationPrefs { daily_cap: 0, ..NotificationPrefs::default() };
    assert_eq!(zero.effective_daily_cap(), MIN_DAILY_CAP);
    let huge = NotificationPrefs { daily_cap: 200, ..NotificationPrefs::default() };
    assert_eq!(huge.effective_daily_cap(), MAX_DAILY_CAP);
    let a = info(at(9, 0));
    let b = info(at(10, 0));
    let plan = schedule_notifications(&zero, &[a, b], &Utc);
    assert_eq!((plan[&a.id].is_some(), plan[&b.id].is_some()), (true, false));
}

/// `Digest` insights wait for the next 09:00 window and share one notification (one cap slot).
#[test]
fn digest_holds_for_the_window_and_counts_once() {
    let mut prefs = NotificationPrefs { daily_cap: 1, ..NotificationPrefs::default() };
    prefs.rule_overrides.insert(RULE.to_owned(), RuleOverride::Digest);
    let a = info(at(10, 0));
    let b = info(at(15, 0));
    let window = at(9, 0) + Duration::days(1);
    let plan = schedule_notifications(&prefs, &[a, b], &Utc);
    assert_eq!(plan[&a.id], Some(window));
    assert_eq!(plan[&b.id], Some(window));
    // Created at 08:00: today's window. Urgent: not held at all.
    assert_eq!(plan_one(&prefs, info(at(8, 0))), Some(at(9, 0)));
    assert_eq!(plan_one(&prefs, urgent(at(10, 0))), Some(at(10, 0)));
}

#[test]
fn off_and_pulse_only_never_notify() {
    let mut prefs = NotificationPrefs::default();
    prefs.rule_overrides.insert(RULE.to_owned(), RuleOverride::Off);
    prefs.rule_overrides.insert(OTHER.to_owned(), RuleOverride::PulseOnly);
    assert_eq!(plan_one(&prefs, urgent(at(12, 0))), None);
    assert_eq!(plan_one(&prefs, candidate(OTHER, InsightSeverity::Urgent, at(12, 0))), None);
    assert_eq!(prefs.rule_mode("builtin.spending_anomaly"), RuleMode::Auto);
}

/// The plan of an insight does not change when a later one is added (or acknowledged and left
/// out), so the tray and phones see stable `notify_at`s between polls.
#[test]
fn earlier_insights_keep_their_time_when_later_ones_change() {
    let prefs = NotificationPrefs::default();
    let first = info(at(12, 0));
    let second = info(at(12, 10));
    let alone = schedule_notifications(&prefs, &[first], &Utc);
    let both = schedule_notifications(&prefs, &[first, second], &Utc);
    assert_eq!(alone[&first.id], both[&first.id]);
}

/// Three dismissals in a row demote a rule to `PulseOnly`; "Mark done" breaks the streak; undo
/// brings the rule back to `Auto` with a fresh streak.
#[test]
fn fatigue_demotes_after_three_dismissals_and_undo_restores() {
    let mut prefs = NotificationPrefs::default();
    let now = at(12, 0);
    assert!(!prefs.record_dismissal(RULE, now));
    assert!(!prefs.record_dismissal(RULE, now));
    assert!(prefs.record_engagement(RULE), "done resets the streak");
    assert!(!prefs.record_dismissal(RULE, now));
    assert!(!prefs.record_dismissal(RULE, now));
    assert_eq!(prefs.rule_mode(RULE), RuleMode::Auto);
    assert!(prefs.record_dismissal(RULE, now), "the third in a row demotes");
    assert_eq!(prefs.rule_mode(RULE), RuleMode::PulseOnly);
    assert!(prefs.is_demoted(RULE));
    assert_eq!(plan_one(&prefs, urgent(at(13, 0))), None);
    // Other rules are untouched.
    assert_eq!(prefs.rule_mode(OTHER), RuleMode::Auto);
    // Further dismissals do not re-demote or move the time.
    assert!(!prefs.record_dismissal(RULE, now + Duration::hours(1)));
    assert_eq!(prefs.fatigue[RULE].demoted_at, Some(now));

    assert!(prefs.undo_demotion(RULE));
    assert!(!prefs.undo_demotion(RULE), "nothing left to undo");
    assert_eq!(prefs.rule_mode(RULE), RuleMode::Auto);
    assert_eq!(plan_one(&prefs, info(at(13, 0))), Some(at(13, 0)));
    // A fresh streak: two dismissals are not enough again.
    assert!(!prefs.record_dismissal(RULE, now));
    assert!(!prefs.record_dismissal(RULE, now));
    assert!(!prefs.is_demoted(RULE));
}

/// A rule the user set explicitly keeps the user's choice: the fatigue guard leaves it alone.
#[test]
fn fatigue_never_overrides_an_explicit_choice() {
    let mut prefs = NotificationPrefs::default();
    prefs.rule_overrides.insert(RULE.to_owned(), RuleOverride::Now);
    for _ in 0..5 {
        assert!(!prefs.record_dismissal(RULE, at(12, 0)));
    }
    assert_eq!(prefs.rule_mode(RULE), RuleMode::Now);
    assert!(prefs.fatigue.is_empty());
}

#[test]
fn rule_ids_come_from_namespaced_fingerprints() {
    assert_eq!(rule_id_of_fingerprint("builtin.overdue_tasks:overdue_tasks:health:x"), RULE);
    assert_eq!(rule_id_of_fingerprint("no-namespace"), "no-namespace");
}

#[test]
fn snoozed_insights_back_in_quiet_hours_wait() {
    let prefs = NotificationPrefs::default();
    assert_eq!(defer_past_quiet(&prefs, at(23, 0), InsightSeverity::Info, &Utc), at(7, 0) + Duration::days(1));
    assert_eq!(defer_past_quiet(&prefs, at(23, 0), InsightSeverity::Urgent, &Utc), at(23, 0));
    assert_eq!(defer_past_quiet(&prefs, at(12, 0), InsightSeverity::Info, &Utc), at(12, 0));
}

/// Issue #101: a reminder the user set notifies at its own time, in quiet hours, past the daily
/// cap and the minimum gap, and even while `urgent_only` is on or its rule id carries a `PulseOnly`
/// override; only the master switch silences it. Fails without the `USER_REMINDER_RULE_ID` branch
/// (quiet hours would hold the 23:00 reminder until 07:00, the cap would drop it).
#[test]
fn explicit_user_reminders_notify_on_time_past_quiet_hours_and_the_cap() {
    let mut prefs = NotificationPrefs {
        daily_cap: 1,
        urgent_only: true,
        ..NotificationPrefs::default()
    };
    prefs
        .rule_overrides
        .insert(USER_REMINDER_RULE_ID.to_owned(), RuleOverride::PulseOnly);
    // The cap is used up by an urgent insight earlier the same day.
    let earlier = candidate(RULE, InsightSeverity::Urgent, at(12, 0));
    let reminder = candidate(USER_REMINDER_RULE_ID, InsightSeverity::Info, at(23, 0));
    let again = candidate(USER_REMINDER_RULE_ID, InsightSeverity::Info, at(23, 5));
    let plan = schedule_notifications(&prefs, &[earlier, reminder, again], &Utc);
    assert_eq!(plan[&reminder.id], Some(at(23, 0)));
    assert_eq!(plan[&again.id], Some(at(23, 5)), "no minimum gap either");

    prefs.enabled = false;
    assert_eq!(plan_one(&prefs, reminder), None, "the master switch still wins");
}
