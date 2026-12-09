//! Issue #81: Calm Proactive Rules, packs 1 and 2.
//!
//! Pack 1 reads stored data only:
//! - [`BusyDayShortNightRule`]: a short night before a busy day, as one insight (the low-sleep
//!   rule defers to it, see `LowSleepRecoveryRule::defer_to_busy_day`).
//! - [`RecurringChargeChangedRule`]: a monthly charge that changed meaningfully.
//!
//! Pack 2 reads untrusted external records (calendar events, email) and is built so none of
//! their text can reach an insight:
//! - [`MeetingPrepRule`]: an upcoming meeting with related recent emails and notes. The insight
//!   says *how many* and *when*, never the meeting's title, a subject or a sender.
//! - [`WeeklyStaleTasksRule`]: once a week, open tasks with no due date older than 14 days. Only
//!   titles the user wrote (`TrustTaint::TrustedUser`) are listed; imported ones are counted.
//!
//! Every rule is registered in `RuleRegistry::with_builtin_defaults`, so Settings ->
//! Notifications lists it and the notification policy (quiet hours, daily cap, fatigue guard)
//! governs it like any other rule.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration, Utc};
use core_store::salient::{min_overlap, overlap, salient_tokens, tokenize};
use core_store::{InsightFilter, LedgerFilter, MemoryFilter, RawCaptureFilter, TaskFilter};
use core_types::{
    DomainTag, InsightSeverity, LedgerTransaction, RawCapture, TaskItem, TaskStatus, TrustTaint,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::calendar::{current_events, timed_events_on};
use crate::error::HeartbeatResult;
use crate::rules::{
    latest_sleep, HeartbeatRule, LowSleepRecoveryRule, RuleCandidate, RuleContext, RuleSpec,
    RuleTrigger, LOW_SLEEP_RULE_ID, MAX_SAFE_LOOKBACK_DAYS, MAX_SAFE_SECONDS,
};
use crate::thread_distill::THREAD_DISTILL_REF_PREFIX;

/// Rule id of [`BusyDayShortNightRule`].
pub const BUSY_DAY_SHORT_NIGHT_RULE_ID: &str = "builtin.busy_day_short_night";
/// Rule id of [`RecurringChargeChangedRule`].
pub const RECURRING_CHARGE_CHANGED_RULE_ID: &str = "builtin.recurring_charge_changed";
/// Rule id of [`MeetingPrepRule`].
pub const MEETING_PREP_RULE_ID: &str = "builtin.meeting_prep";
/// Rule id of [`WeeklyStaleTasksRule`].
pub const WEEKLY_STALE_TASKS_RULE_ID: &str = "builtin.weekly_stale_tasks";

const DAY_SECONDS: i64 = 24 * 3600;

fn spec(id: &str, name: &str, domain: DomainTag, cooldown_seconds: i64) -> RuleSpec {
    RuleSpec {
        id: id.to_owned(),
        name: name.to_owned(),
        domain,
        trigger: RuleTrigger::EveryTick,
        cooldown_seconds: cooldown_seconds.clamp(0, MAX_SAFE_SECONDS),
        enabled: true,
        system_seeded: true,
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

// ---------------------------------------------------------------------------------------------
// Pack 1: busy day after a short night
// ---------------------------------------------------------------------------------------------

/// A short night (latest sleep below `min_sleep_hours`) before a day with at least `min_events`
/// timed calendar events: one calm insight that replaces the low-sleep note for that night.
///
/// Says the hours slept and the number of events, never an event's title.
#[derive(Debug, Clone)]
pub struct BusyDayShortNightRule {
    spec: RuleSpec,
    pub min_sleep_hours: f64,
    pub min_events: usize,
    pub lookback_hours: i64,
}

impl Default for BusyDayShortNightRule {
    fn default() -> Self {
        Self::new(6.0, 4, 24, DAY_SECONDS)
    }
}

impl BusyDayShortNightRule {
    /// Sent instead of the text when `Health` cannot cross a cloud relay.
    pub const REDACTED_SUMMARY: &'static str = LowSleepRecoveryRule::REDACTED_SUMMARY;

    #[must_use]
    pub fn new(
        min_sleep_hours: f64,
        min_events: usize,
        lookback_hours: i64,
        cooldown_seconds: i64,
    ) -> Self {
        Self {
            spec: spec(
                BUSY_DAY_SHORT_NIGHT_RULE_ID,
                "Busy Day After a Short Night",
                DomainTag::Health,
                cooldown_seconds,
            ),
            min_sleep_hours,
            min_events: min_events.max(1),
            lookback_hours,
        }
    }

    /// The candidate fingerprint for the night `night` (`YYYY-MM-DD`, as the low-sleep rule keys
    /// it), before the engine namespaces it with the rule id.
    #[must_use]
    pub fn fingerprint_for(night: &str) -> String {
        format!("busy_short_night:{night}")
    }
}

#[async_trait]
impl HeartbeatRule for BusyDayShortNightRule {
    fn spec(&self) -> &RuleSpec {
        &self.spec
    }

    async fn evaluate(&self, ctx: &RuleContext<'_>) -> HeartbeatResult<Vec<RuleCandidate>> {
        let Some(sleep) = latest_sleep(ctx, self.lookback_hours).await? else {
            return Ok(Vec::new());
        };
        if sleep.hours >= self.min_sleep_hours {
            return Ok(Vec::new());
        }
        let night = LowSleepRecoveryRule::night_key(&sleep);
        // The low-sleep note for this night is already out (the day only became busy later):
        // one insight per morning, so stay quiet.
        let low_sleep_fp = format!("{LOW_SLEEP_RULE_ID}:sleep:{night}");
        if ctx
            .insights
            .is_fingerprint_in_cooldown(&low_sleep_fp, ctx.now)
            .await?
        {
            return Ok(Vec::new());
        }
        let today = ctx.zone.date_of(ctx.now);
        let (events, events_trust) = timed_events_on(ctx.raw_captures, ctx.zone, today).await?;
        if events < self.min_events {
            return Ok(Vec::new());
        }

        Ok(vec![RuleCandidate {
            fingerprint: Self::fingerprint_for(&night),
            title: "Busy day after a short night".to_owned(),
            body: format!(
                "You slept {:.1} hours last night and have {} on your calendar today. \
                 Consider protecting a short break and keeping the evening light.",
                sleep.hours,
                plural(events, "event", "events"),
            ),
            redacted_summary: Self::REDACTED_SUMMARY.to_owned(),
            domain: DomainTag::Health,
            domains: BTreeSet::from([DomainTag::Health, DomainTag::Calendar, sleep.domain]),
            trust: sleep.trust.combine(events_trust),
            severity: InsightSeverity::Info,
            cooldown_override: None,
            task_id: None,
            expires_at: Some(ctx.now + Duration::hours(18)),
        }])
    }
}

// ---------------------------------------------------------------------------------------------
// Pack 1: recurring charge changed
// ---------------------------------------------------------------------------------------------

/// A merchant that charges about monthly (charges 20–40 days apart, the earlier ones within 5%
/// of each other) whose latest charge, in the last `recent_days`, differs from the one before it
/// by at least `min_change_ratio` and `min_change_cents`.
#[derive(Debug, Clone)]
pub struct RecurringChargeChangedRule {
    spec: RuleSpec,
    /// Earlier charges needed besides the latest one (at least 2).
    pub min_prior: usize,
    /// How recent the changed charge must be.
    pub recent_days: i64,
    /// How far back charges are read.
    pub lookback_days: i64,
    pub min_change_ratio: f64,
    pub min_change_cents: i64,
}

impl Default for RecurringChargeChangedRule {
    fn default() -> Self {
        Self::new(2, 35, 150, 30 * DAY_SECONDS)
    }
}

/// Shortest and longest gap, in days, between two charges of a monthly series.
const MONTHLY_GAP_DAYS: (i64, i64) = (20, 40);
/// Most charges of a series compared (the latest and up to this many minus one before it).
const SERIES_LEN: usize = 4;
/// Earlier charges of a series may differ by this much of their median and still be "the same".
const STABLE_TOLERANCE: f64 = 0.05;
/// Longest merchant label put in an insight.
const MERCHANT_LABEL_CHARS: usize = 32;

impl RecurringChargeChangedRule {
    /// Sent instead of the text when `Finance` cannot cross a cloud relay.
    pub const REDACTED_SUMMARY: &'static str = "New Finance note — open app to view";

    #[must_use]
    pub fn new(
        min_prior: usize,
        recent_days: i64,
        lookback_days: i64,
        cooldown_seconds: i64,
    ) -> Self {
        Self {
            spec: spec(
                RECURRING_CHARGE_CHANGED_RULE_ID,
                "Recurring Charge Changed",
                DomainTag::Finance,
                cooldown_seconds,
            ),
            min_prior: min_prior.max(2),
            recent_days: recent_days.clamp(1, MAX_SAFE_LOOKBACK_DAYS),
            lookback_days: lookback_days.clamp(1, MAX_SAFE_LOOKBACK_DAYS),
            min_change_ratio: 0.10,
            min_change_cents: 100,
        }
    }
}

/// The merchant a charge groups under: lowercase words, without words holding digits (bank
/// descriptors append reference and store numbers that change between charges).
fn merchant_key(merchant: &str) -> String {
    tokenize(merchant)
        .into_iter()
        .filter(|word| !word.chars().any(|c| c.is_ascii_digit()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A merchant name as an insight may show it: letters, digits, spaces and `& . ' -` only (no
/// markup, no line breaks, no `:` or `/` to form a link), at most [`MERCHANT_LABEL_CHARS`].
fn merchant_label(merchant: &str) -> String {
    let kept: String = merchant
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '&' | '.' | '\'' | '-') {
                c
            } else {
                ' '
            }
        })
        .collect();
    let label: String = kept
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MERCHANT_LABEL_CHARS)
        .collect();
    let label = label.trim().to_owned();
    if label.is_empty() {
        "A recurring merchant".to_owned()
    } else {
        label
    }
}

fn cents_abs(tx: &LedgerTransaction) -> i64 {
    tx.amount_cents.saturating_abs()
}

fn money(cents: i64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

#[async_trait]
impl HeartbeatRule for RecurringChargeChangedRule {
    fn spec(&self) -> &RuleSpec {
        &self.spec
    }

    async fn evaluate(&self, ctx: &RuleContext<'_>) -> HeartbeatResult<Vec<RuleCandidate>> {
        let since = ctx
            .now
            .checked_sub_signed(Duration::days(self.lookback_days))
            .unwrap_or(ctx.now);
        let recent_since = ctx
            .now
            .checked_sub_signed(Duration::days(self.recent_days))
            .unwrap_or(ctx.now);
        let txs = ctx
            .ledger
            .query_transactions(&LedgerFilter {
                domain: Some(DomainTag::Finance),
                since: Some(since),
                until: Some(ctx.now),
                limit: Some(2_000),
                ..Default::default()
            })
            .await?;

        let mut series: BTreeMap<(String, String), Vec<&LedgerTransaction>> = BTreeMap::new();
        for tx in txs.iter().filter(|tx| tx.amount_cents < 0) {
            let key = merchant_key(&tx.merchant);
            if key.is_empty() {
                continue;
            }
            series
                .entry((key, tx.currency.clone()))
                .or_default()
                .push(tx);
        }

        let mut candidates = Vec::new();
        for ((_, currency), mut charges) in series {
            charges.sort_by(|a, b| b.transacted_at.cmp(&a.transacted_at).then(b.id.cmp(&a.id)));
            charges.truncate(SERIES_LEN.max(self.min_prior + 1));
            if charges.len() < self.min_prior + 1 {
                continue;
            }
            let latest = charges[0];
            if latest.transacted_at < recent_since {
                continue;
            }
            // About monthly: every gap in the series fits a month.
            let monthly = charges.windows(2).all(|pair| {
                let days = (pair[0].transacted_at - pair[1].transacted_at).num_days();
                (MONTHLY_GAP_DAYS.0..=MONTHLY_GAP_DAYS.1).contains(&days)
            });
            if !monthly {
                continue;
            }
            // The earlier charges agree with each other: a steady recurring amount.
            let mut prior: Vec<i64> = charges[1..].iter().map(|tx| cents_abs(tx)).collect();
            prior.sort_unstable();
            let median = prior[prior.len() / 2] as f64;
            let (low, high) = (prior[0] as f64, prior[prior.len() - 1] as f64);
            if median <= 0.0 || (high - low) > median * STABLE_TOLERANCE {
                continue;
            }
            let previous = cents_abs(charges[1]);
            let now_cents = cents_abs(latest);
            let delta = now_cents - previous;
            let threshold =
                ((previous as f64) * self.min_change_ratio).max(self.min_change_cents as f64);
            if (delta.unsigned_abs() as f64) < threshold {
                continue;
            }

            let label = merchant_label(&latest.merchant);
            let direction = if delta > 0 { "up" } else { "down" };
            let percent = (delta as f64) / (previous as f64) * 100.0;
            let trust = charges
                .iter()
                .fold(TrustTaint::TrustedUser, |acc, tx| acc.combine(tx.trust));
            let mut domains = BTreeSet::from([DomainTag::Finance]);
            domains.extend(charges.iter().map(|tx| tx.domain));
            candidates.push(RuleCandidate {
                fingerprint: format!("recurring_charge:{}", latest.id),
                title: format!("Recurring charge changed: {label}"),
                body: format!(
                    "{label} charged {} {currency}, {direction} from {} {currency} {} \
                     ({percent:+.0}%). Worth a look if you did not expect a price change.",
                    money(now_cents),
                    money(previous),
                    match charges.len() - 1 {
                        1 => "the month before".to_owned(),
                        months => format!("across the previous {months} months"),
                    },
                ),
                redacted_summary: Self::REDACTED_SUMMARY.to_owned(),
                domain: DomainTag::Finance,
                domains,
                trust,
                severity: InsightSeverity::Info,
                cooldown_override: None,
                task_id: None,
                expires_at: None,
            });
        }
        Ok(candidates)
    }
}

// ---------------------------------------------------------------------------------------------
// Pack 2: meeting prep
// ---------------------------------------------------------------------------------------------

/// A timed meeting starting between `min_lead_minutes` and `lead_minutes` from now with at
/// least one related email (last `related_days`) or note of the user's own: "your 14:00 meeting
/// has 2 related emails and 1 note".
///
/// Related means sharing salient words with the meeting's title (scheduling words such as
/// "meeting", "sync" or "weekly" left out). The title, subjects and senders are external text
/// and are only compared, never copied: the insight holds counts and a clock time.
#[derive(Debug, Clone)]
pub struct MeetingPrepRule {
    spec: RuleSpec,
    pub min_lead_minutes: i64,
    pub lead_minutes: i64,
    pub related_days: i64,
    /// Newest email captures compared per evaluation.
    pub email_scan_limit: usize,
}

impl Default for MeetingPrepRule {
    fn default() -> Self {
        Self::new(10, 120, 14, DAY_SECONDS)
    }
}

/// Words that say a calendar entry is a meeting, not what it is about.
const MEETING_WORDS: &[&str] = &[
    "agenda",
    "appointment",
    "call",
    "catch",
    "catchup",
    "chat",
    "check",
    "checkin",
    "daily",
    "discussion",
    "event",
    "invite",
    "meet",
    "meeting",
    "monthly",
    "one",
    "quick",
    "review",
    "session",
    "stand",
    "standup",
    "sync",
    "team",
    "teams",
    "the",
    "update",
    "weekly",
    "with",
    "zoom",
];

/// Most notes counted per meeting.
const NOTES_LIMIT: usize = 50;

impl MeetingPrepRule {
    /// Sent instead of the text when a source domain cannot cross a cloud relay.
    pub const REDACTED_SUMMARY: &'static str = "Upcoming meeting prep — open app to view";

    #[must_use]
    pub fn new(
        min_lead_minutes: i64,
        lead_minutes: i64,
        related_days: i64,
        cooldown_seconds: i64,
    ) -> Self {
        let min_lead_minutes = min_lead_minutes.clamp(0, 24 * 60);
        Self {
            spec: spec(
                MEETING_PREP_RULE_ID,
                "Meeting Prep",
                DomainTag::Calendar,
                cooldown_seconds,
            ),
            min_lead_minutes,
            lead_minutes: lead_minutes.clamp(min_lead_minutes + 1, 7 * 24 * 60),
            related_days: related_days.clamp(1, MAX_SAFE_LOOKBACK_DAYS),
            email_scan_limit: 500,
        }
    }

    /// The candidate fingerprint of one occurrence: a digest, so neither the event's id nor its
    /// title is stored in the (plaintext) fingerprint.
    fn fingerprint(event_key: &str, start: DateTime<Utc>) -> String {
        let digest = Sha256::digest(format!("{event_key}\0{}", start.to_rfc3339()).as_bytes());
        let hex: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
        format!("meeting_prep:{hex}")
    }

    /// Issue #104 (`ADR-066`): the namespaced `ProactiveInsight::fingerprint`
    /// (`builtin.meeting_prep:meeting_prep:<hex>`) for a Google Calendar occurrence
    /// `(calendar_id, event_id, start)`. Used to auto-resolve a stale pre-reschedule meeting prep
    /// card after `calendar__update_event` executes, without storing plaintext event IDs or titles.
    #[must_use]
    pub fn namespaced_fingerprint_for_google_event(
        calendar_id: &str,
        event_id: &str,
        start: DateTime<Utc>,
    ) -> String {
        let key = format!("g:{calendar_id}:{event_id}");
        format!("{MEETING_PREP_RULE_ID}:{}", Self::fingerprint(&key, start))
    }
}

/// The salient words of a meeting title, scheduling words left out.
fn topic_tokens(title: &str) -> Vec<String> {
    salient_tokens(title)
        .into_iter()
        .filter(|t| MEETING_WORDS.binary_search(&t.as_str()).is_err())
        .collect()
}

/// An email capture's subject: the `subject` metadata field, else its `Subject:` header line.
fn email_subject(capture: &RawCapture) -> Option<String> {
    let from_meta = capture
        .metadata_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|meta| {
            meta.get("subject")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    from_meta.or_else(|| {
        capture
            .content
            .lines()
            .take_while(|line| !line.is_empty())
            .find_map(|line| line.strip_prefix("Subject:"))
            .map(|s| s.trim().to_owned())
    })
}

#[async_trait]
impl HeartbeatRule for MeetingPrepRule {
    fn spec(&self) -> &RuleSpec {
        &self.spec
    }

    async fn evaluate(&self, ctx: &RuleContext<'_>) -> HeartbeatResult<Vec<RuleCandidate>> {
        let from = ctx.now + Duration::minutes(self.min_lead_minutes);
        let until = ctx.now + Duration::minutes(self.lead_minutes);
        let mut upcoming: Vec<_> = current_events(ctx.raw_captures, ctx.zone)
            .await?
            .into_iter()
            .filter_map(|event| {
                let start = event.start_utc?;
                (event.is_timed() && start >= from && start <= until).then_some((start, event))
            })
            .collect();
        if upcoming.is_empty() {
            return Ok(Vec::new());
        }
        upcoming.sort_by_key(|(start, _)| *start);

        let since = ctx
            .now
            .checked_sub_signed(Duration::days(self.related_days))
            .unwrap_or(ctx.now);
        let emails = ctx
            .raw_captures
            .list_raw_captures(&RawCaptureFilter {
                domain: Some(DomainTag::Email),
                since: Some(since),
                until: Some(ctx.now),
                newest_first: true,
                limit: Some(self.email_scan_limit),
                ..RawCaptureFilter::default()
            })
            .await?;
        let subjects: Vec<(Vec<String>, &RawCapture)> = emails
            .iter()
            .filter_map(|capture| Some((tokenize(&email_subject(capture)?), capture)))
            .collect();

        let mut candidates = Vec::new();
        for (start, event) in upcoming {
            let tokens = topic_tokens(&event.title);
            if tokens.is_empty() {
                continue;
            }
            let need = min_overlap(tokens.len());
            let related_emails: Vec<&RawCapture> = subjects
                .iter()
                .filter(|(words, _)| overlap(&tokens, words) >= need)
                .map(|(_, capture)| *capture)
                .collect();
            // The user's own notes: trusted memories, digests of chat threads left out.
            let notes = ctx
                .memories
                .search_memories_salient(
                    &tokens.join(" "),
                    &MemoryFilter {
                        trust: Some(TrustTaint::TrustedUser),
                        since: Some(since),
                        exclude_source_ref_prefix: Some(THREAD_DISTILL_REF_PREFIX.to_owned()),
                        limit: Some(NOTES_LIMIT),
                        ..MemoryFilter::default()
                    },
                )
                .await?;
            if related_emails.is_empty() && notes.is_empty() {
                continue;
            }

            let mut domains = BTreeSet::from([DomainTag::Calendar]);
            let mut trust = event.trust;
            for capture in &related_emails {
                domains.insert(capture.domain);
                trust = trust.combine(capture.trust);
            }
            for hit in &notes {
                domains.insert(hit.entry.domain);
                trust = trust.combine(hit.entry.trust);
            }
            let mut found = Vec::new();
            if !related_emails.is_empty() {
                found.push(plural(
                    related_emails.len(),
                    "related email",
                    "related emails",
                ));
            }
            if !notes.is_empty() {
                found.push(plural(notes.len(), "note", "notes"));
            }
            let found = found.join(" and ");
            let at = ctx.zone.time_of(start).format("%H:%M");
            let expires_at = event
                .end_utc
                .filter(|&end| end > start)
                .unwrap_or_else(|| start + Duration::minutes(60));
            candidates.push(RuleCandidate {
                fingerprint: Self::fingerprint(&event.key, start),
                title: format!("Meeting prep for {at}: {found}"),
                body: format!(
                    "Your meeting at {at} has {found} from the last {}. \
                     Open the app to look them over before it starts.",
                    plural(
                        usize::try_from(self.related_days).unwrap_or(usize::MAX),
                        "day",
                        "days"
                    ),
                ),
                redacted_summary: Self::REDACTED_SUMMARY.to_owned(),
                domain: DomainTag::Calendar,
                domains,
                trust,
                severity: InsightSeverity::Info,
                cooldown_override: None,
                task_id: None,
                expires_at: Some(expires_at),
            });
        }
        Ok(candidates)
    }
}

// ---------------------------------------------------------------------------------------------
// Pack 2: weekly stale tasks
// ---------------------------------------------------------------------------------------------

/// Once per ISO week (local), the open and in-progress tasks with no due date created more than
/// `stale_days` ago. Lists up to `max_titles` titles the user wrote; tasks imported from
/// external sources are counted, not quoted. Two reviews are at least `min_spacing_days` apart,
/// so a Sunday-night review is not followed by a Monday-morning one.
#[derive(Debug, Clone)]
pub struct WeeklyStaleTasksRule {
    spec: RuleSpec,
    pub stale_days: i64,
    pub max_titles: usize,
    pub min_spacing_days: i64,
}

impl Default for WeeklyStaleTasksRule {
    fn default() -> Self {
        Self::new(14, 5, 3, 7 * DAY_SECONDS)
    }
}

/// Recent insights read to find the last weekly review.
const RECENT_INSIGHTS_LIMIT: usize = 500;
/// Most tasks read per status.
const TASK_SCAN_LIMIT: usize = 1_000;

impl WeeklyStaleTasksRule {
    /// Sent instead of the text when a task's domain cannot cross a cloud relay.
    pub const REDACTED_SUMMARY: &'static str = "Weekly task review — open app to view";

    #[must_use]
    pub fn new(
        stale_days: i64,
        max_titles: usize,
        min_spacing_days: i64,
        cooldown_seconds: i64,
    ) -> Self {
        Self {
            spec: spec(
                WEEKLY_STALE_TASKS_RULE_ID,
                "Weekly Stale Task Review",
                DomainTag::Tasks,
                cooldown_seconds,
            ),
            stale_days: stale_days.clamp(1, MAX_SAFE_LOOKBACK_DAYS),
            max_titles: max_titles.max(1),
            min_spacing_days: min_spacing_days.clamp(0, 6),
        }
    }

    /// The candidate fingerprint of the ISO week of `at` in the rule context's zone.
    #[must_use]
    pub fn fingerprint_for(ctx: &RuleContext<'_>, at: DateTime<Utc>) -> String {
        let week = ctx.zone.date_of(at).iso_week();
        format!("stale_tasks:{}-W{:02}", week.year(), week.week())
    }
}

#[async_trait]
impl HeartbeatRule for WeeklyStaleTasksRule {
    fn spec(&self) -> &RuleSpec {
        &self.spec
    }

    async fn evaluate(&self, ctx: &RuleContext<'_>) -> HeartbeatResult<Vec<RuleCandidate>> {
        let cutoff = ctx
            .now
            .checked_sub_signed(Duration::days(self.stale_days))
            .unwrap_or(ctx.now);
        let mut stale: Vec<TaskItem> = Vec::new();
        for status in [TaskStatus::Open, TaskStatus::InProgress] {
            let tasks = ctx
                .tasks
                .list_tasks(&TaskFilter {
                    status: Some(status),
                    limit: Some(TASK_SCAN_LIMIT),
                    ..Default::default()
                })
                .await?;
            stale.extend(
                tasks
                    .into_iter()
                    .filter(|t| t.due_at.is_none() && t.created_at <= cutoff),
            );
        }
        if stale.is_empty() {
            return Ok(Vec::new());
        }

        let fingerprint = Self::fingerprint_for(ctx, ctx.now);
        // At least `min_spacing_days` since the last weekly review (of another week).
        if self.min_spacing_days > 0 {
            let namespaced_prefix = format!("{WEEKLY_STALE_TASKS_RULE_ID}:stale_tasks:");
            let this_week = format!("{WEEKLY_STALE_TASKS_RULE_ID}:{fingerprint}");
            let recent = ctx
                .insights
                .list_insights(&InsightFilter {
                    since: Some(ctx.now - Duration::days(self.min_spacing_days)),
                    limit: Some(RECENT_INSIGHTS_LIMIT),
                    ..InsightFilter::default()
                })
                .await?;
            if recent.iter().any(|insight| {
                insight.fingerprint.starts_with(&namespaced_prefix)
                    && insight.fingerprint != this_week
            }) {
                return Ok(Vec::new());
            }
        }

        // Oldest first: the longest-waiting tasks lead the list.
        stale.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        let count = stale.len();
        let trust = stale
            .iter()
            .fold(TrustTaint::TrustedUser, |acc, t| acc.combine(t.trust));
        let mut domains = BTreeSet::from([DomainTag::Tasks]);
        domains.extend(stale.iter().map(|t| t.domain));

        let (own, imported): (Vec<&TaskItem>, Vec<&TaskItem>) = stale
            .iter()
            .partition(|t| t.trust == TrustTaint::TrustedUser);
        let mut lines: Vec<String> = own
            .iter()
            .take(self.max_titles)
            .map(|t| format!("- {}", t.title))
            .collect();
        if own.len() > self.max_titles {
            lines.push(format!(
                "- and {} more of yours",
                own.len() - self.max_titles
            ));
        }
        if !imported.is_empty() {
            lines.push(format!(
                "- {} from imported sources (titles not shown here)",
                plural(imported.len(), "task", "tasks")
            ));
        }

        Ok(vec![RuleCandidate {
            fingerprint,
            title: format!(
                "Weekly review: {}",
                plural(count, "stale task", "stale tasks")
            ),
            body: format!(
                "{} no due date and {} older than {} days. For each: set a date, do it, \
                 or let it go.\n{}",
                plural(count, "open task has", "open tasks have"),
                if count == 1 { "is" } else { "are" },
                self.stale_days,
                lines.join("\n"),
            ),
            redacted_summary: Self::REDACTED_SUMMARY.to_owned(),
            domain: DomainTag::Tasks,
            domains,
            trust,
            severity: InsightSeverity::Info,
            cooldown_override: None,
            task_id: match (own.as_slice(), imported.is_empty()) {
                ([only], true) => Some(only.id),
                _ => None,
            },
            expires_at: Some(ctx.now + Duration::days(7)),
        }])
    }
}

#[cfg(test)]
#[path = "calm_rules_tests.rs"]
mod tests;
