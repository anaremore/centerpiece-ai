//! Issue #72: notification preferences, quiet hours, the daily cap and the fatigue guard.
//!
//! [`NotificationPrefs`] is the user's choice, stored encrypted in the vault by `core-api`.
//! [`schedule_notifications`] is a pure function of the prefs, the insights and a time zone: it
//! says *when* (if ever) each insight may raise an OS notification on the desktop tray or a
//! paired phone, as `notify_at`. A notification is never more than metadata — the app name and a
//! count (`apps/desktop-agent/src/notify.rs`, `apps/mobile/src/insightNotifier.ts`) — and nothing
//! here can change that: the prefs only ever decide *whether* and *when*, never *what*.
//!
//! Policy, in order, for each insight (oldest first, so an insight's `notify_at` depends only on
//! the insights before it and does not move when later ones are acknowledged):
//! 1. Master switch off, the rule's mode `Off` or `PulseOnly` (set by the user, or by the fatigue
//!    guard), or `urgent_only` and the insight is not urgent: no notification (`None`). The
//!    insight still shows in Pulse, except for `Off`, which hides it there too.
//! 2. Mode `Digest` (non-urgent): held for the next daily digest window, [`DIGEST_TIME`] local.
//!    Every insight of the window shares one notification.
//! 3. Quiet hours (wrap past midnight, e.g. `22:00`–`07:00`): held until they end, unless the
//!    insight is urgent and `allow_urgent_in_quiet`.
//! 4. Minimum gap: a non-urgent insight in the default (`Auto`) mode waits until [`MIN_GAP_MINUTES`]
//!    after the previous notification (re-checking quiet hours). `Now` and urgent skip the gap.
//! 5. Daily cap: once `daily_cap` notifications are planned for a local day, further non-urgent
//!    insights of that day stay in Pulse only (`None`). Urgent ones always go through, and count.
//!
//! Issue #101: a reminder or timer the user set ([`USER_REMINDER_RULE_ID`]) skips 1–5 and
//! notifies at once, unless the master switch is off.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use chrono::{DateTime, Duration, NaiveDate, NaiveTime, TimeZone, Utc};
use core_types::InsightSeverity;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

/// Fewest notifications a day the cap may be set to.
pub const MIN_DAILY_CAP: u8 = 1;
/// Most notifications a day the cap may be set to.
pub const MAX_DAILY_CAP: u8 = 50;
/// The default daily cap.
pub const DEFAULT_DAILY_CAP: u8 = 8;
/// Least time between two non-urgent `Auto` notifications.
pub const MIN_GAP_MINUTES: i64 = 30;
/// Issue #101 (`ADR-062`): the fingerprint namespace (`user_reminder:<job>:<slot>`) of an insight
/// raised by a reminder or timer the user set themselves (`JobAction::Notify`). Such an insight
/// notifies when it is raised: no quiet hours, minimum gap, daily cap, digest or fatigue demotion
/// holds it back, because the user asked for exactly that time. Only the master switch silences
/// it. What the notification says is unchanged (metadata only). No heartbeat rule has this id.
pub const USER_REMINDER_RULE_ID: &str = "user_reminder";

/// Issue #101 review (S3): the rule id of a reminder a schedule that is not the owner's own
/// raised (one created by approving a proposal from untrusted content). It gets no exemption: it
/// follows quiet hours, the daily cap, the fatigue guard and the user's choices like any rule.
pub const SCHEDULED_REMINDER_RULE_ID: &str = "scheduled_reminder";

/// Dismissals in a row after which a rule is demoted to `PulseOnly` (the fatigue guard).
pub const FATIGUE_DISMISSALS: u32 = 3;
/// The daily digest window, local time: the same hour as Pulse's "Tomorrow" snooze.
pub const DIGEST_TIME: ClockTime = ClockTime::from_hm_const(9, 0);

/// A local wall-clock time of day, `HH:MM` (24 h) on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClockTime {
    hour: u8,
    minute: u8,
}

impl ClockTime {
    const fn from_hm_const(hour: u8, minute: u8) -> Self {
        Self { hour, minute }
    }

    /// Parses exactly `HH:MM`, `00:00` to `23:59`. Nothing else: no seconds, no `7:00`, no spaces.
    pub fn parse(text: &str) -> Result<Self, String> {
        let bytes = text.as_bytes();
        let digit = |b: u8| b.is_ascii_digit().then(|| b - b'0');
        let parsed = match bytes {
            [h1, h2, b':', m1, m2] => (|| {
                let hour = digit(*h1)? * 10 + digit(*h2)?;
                let minute = digit(*m1)? * 10 + digit(*m2)?;
                (hour < 24 && minute < 60).then_some(Self { hour, minute })
            })(),
            _ => None,
        };
        parsed.ok_or_else(|| "times must be HH:MM, 00:00 to 23:59".to_owned())
    }

    fn naive(self) -> NaiveTime {
        NaiveTime::from_hms_opt(u32::from(self.hour), u32::from(self.minute), 0)
            .unwrap_or(NaiveTime::MIN)
    }
}

impl fmt::Display for ClockTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

impl Serialize for ClockTime {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ClockTime {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// What the user chose for one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOverride {
    /// Neither notified nor shown in Pulse.
    Off,
    /// Shown in Pulse, never notified.
    PulseOnly,
    /// Notified once a day, at [`DIGEST_TIME`], together with the rest of the digest.
    Digest,
    /// Notified right away: no minimum gap (quiet hours and the cap still apply).
    Now,
}

/// The mode a rule is in after the user's override and the fatigue guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    /// No override: the default policy.
    Auto,
    Off,
    PulseOnly,
    Digest,
    Now,
}

impl From<RuleOverride> for RuleMode {
    fn from(value: RuleOverride) -> Self {
        match value {
            RuleOverride::Off => Self::Off,
            RuleOverride::PulseOnly => Self::PulseOnly,
            RuleOverride::Digest => Self::Digest,
            RuleOverride::Now => Self::Now,
        }
    }
}

/// The fatigue guard's memory of one rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FatigueState {
    /// Dismissals in a row since the last "Mark done" (or undo).
    #[serde(default)]
    pub consecutive_dismissals: u32,
    /// When the rule was demoted to `PulseOnly`. `None`: not demoted.
    #[serde(default)]
    pub demoted_at: Option<DateTime<Utc>>,
}

/// The user's notification preferences (Issue #72). Missing fields take their defaults, so an
/// older stored copy still loads; unknown fields are refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationPrefs {
    /// The master switch: off, nothing is ever notified (Pulse is unchanged).
    pub enabled: bool,
    /// Only urgent insights notify.
    pub urgent_only: bool,
    pub quiet_hours_enabled: bool,
    pub quiet_start: ClockTime,
    pub quiet_end: ClockTime,
    /// Urgent insights notify during quiet hours.
    pub allow_urgent_in_quiet: bool,
    /// Most notifications a local day, [`MIN_DAILY_CAP`] to [`MAX_DAILY_CAP`].
    pub daily_cap: u8,
    /// The user's choice per rule id. A rule not listed is `Auto`.
    pub rule_overrides: BTreeMap<String, RuleOverride>,
    /// The fatigue guard, per rule id. Written by the daemon only, never by `PUT`.
    pub fatigue: BTreeMap<String, FatigueState>,
    /// Issue #81: each rule's own default when the user has made no choice (from
    /// `RuleRegistry::notify_defaults`). Never stored and never sent: the daemon fills it in
    /// after loading, with [`Self::with_rule_defaults`].
    #[serde(skip)]
    pub rule_defaults: BTreeMap<String, RuleOverride>,
}

impl Default for NotificationPrefs {
    fn default() -> Self {
        Self {
            enabled: true,
            urgent_only: false,
            quiet_hours_enabled: true,
            quiet_start: ClockTime::from_hm_const(22, 0),
            quiet_end: ClockTime::from_hm_const(7, 0),
            allow_urgent_in_quiet: true,
            daily_cap: DEFAULT_DAILY_CAP,
            rule_overrides: BTreeMap::new(),
            fatigue: BTreeMap::new(),
            rule_defaults: BTreeMap::new(),
        }
    }
}

impl NotificationPrefs {
    /// Issue #81: these prefs with each rule's own default (see [`Self::rule_defaults`]).
    #[must_use]
    pub fn with_rule_defaults(mut self, defaults: BTreeMap<String, RuleOverride>) -> Self {
        self.rule_defaults = defaults;
        self
    }

    /// The mode of `rule_id`: the user's override, else `PulseOnly` while the fatigue guard has it
    /// demoted, else the rule's own default (Issue #81), else `Auto`.
    #[must_use]
    pub fn rule_mode(&self, rule_id: &str) -> RuleMode {
        if let Some(choice) = self.rule_overrides.get(rule_id) {
            return (*choice).into();
        }
        if self.is_demoted(rule_id) {
            return RuleMode::PulseOnly;
        }
        self.rule_defaults
            .get(rule_id)
            .map_or(RuleMode::Auto, |default| (*default).into())
    }

    /// Whether the fatigue guard has demoted `rule_id`.
    #[must_use]
    pub fn is_demoted(&self, rule_id: &str) -> bool {
        self.fatigue
            .get(rule_id)
            .is_some_and(|state| state.demoted_at.is_some())
    }

    /// The daily cap, held to its bounds whatever was stored.
    #[must_use]
    pub fn effective_daily_cap(&self) -> u8 {
        self.daily_cap.clamp(MIN_DAILY_CAP, MAX_DAILY_CAP)
    }

    /// The fatigue guard: an insight of `rule_id` was dismissed without being acted on. After
    /// [`FATIGUE_DISMISSALS`] in a row the rule is demoted to `PulseOnly`. Only rules in `Auto`
    /// count: a rule the user set explicitly keeps the user's choice. Returns `true` when this
    /// dismissal demoted the rule.
    pub fn record_dismissal(&mut self, rule_id: &str, now: DateTime<Utc>) -> bool {
        if self.rule_mode(rule_id) != RuleMode::Auto {
            return false;
        }
        let state = self.fatigue.entry(rule_id.to_owned()).or_default();
        state.consecutive_dismissals = state.consecutive_dismissals.saturating_add(1);
        if state.consecutive_dismissals >= FATIGUE_DISMISSALS {
            state.demoted_at = Some(now);
            return true;
        }
        false
    }

    /// The user acted on an insight of `rule_id` ("Mark done"): the dismissal streak ends. A
    /// demotion stays until undone. Returns whether anything changed.
    pub fn record_engagement(&mut self, rule_id: &str) -> bool {
        let Some(state) = self.fatigue.get_mut(rule_id) else {
            return false;
        };
        if state.demoted_at.is_some() {
            let changed = state.consecutive_dismissals != 0;
            state.consecutive_dismissals = 0;
            return changed;
        }
        self.fatigue.remove(rule_id);
        true
    }

    /// Undoes the fatigue guard's demotion of `rule_id` (Pulse's "Undo"): back to `Auto`, the
    /// streak starts over. Returns `false` when the rule was not demoted.
    pub fn undo_demotion(&mut self, rule_id: &str) -> bool {
        if !self.is_demoted(rule_id) {
            return false;
        }
        self.fatigue.remove(rule_id);
        true
    }

    fn in_quiet<Tz: TimeZone>(&self, at: DateTime<Utc>, tz: &Tz) -> bool {
        if !self.quiet_hours_enabled || self.quiet_start == self.quiet_end {
            return false;
        }
        let local = at.with_timezone(tz).time();
        let (start, end) = (self.quiet_start.naive(), self.quiet_end.naive());
        if start < end {
            start <= local && local < end
        } else {
            // Wraps past midnight: 22:00–07:00 is 22:00..24:00 and 00:00..07:00.
            local >= start || local < end
        }
    }

    /// `at`, or the end of the quiet hours it falls in.
    fn after_quiet<Tz: TimeZone>(&self, at: DateTime<Utc>, tz: &Tz) -> DateTime<Utc> {
        if self.in_quiet(at, tz) {
            next_local(at, self.quiet_end, tz, false)
        } else {
            at
        }
    }
}

/// The rule id an insight's fingerprint is namespaced with (`<rule id>:<candidate fingerprint>`,
/// see `HeartbeatEngine::tick`).
#[must_use]
pub fn rule_id_of_fingerprint(fingerprint: &str) -> &str {
    fingerprint.split_once(':').map_or(fingerprint, |(rule, _)| rule)
}

/// The facts of one insight the policy reads.
#[derive(Debug, Clone, Copy)]
pub struct NotifyCandidate<'a> {
    pub id: Uuid,
    pub rule_id: &'a str,
    pub severity: InsightSeverity,
    pub created_at: DateTime<Utc>,
}

/// `date` at `time` in `tz`, as UTC. A time skipped by a DST jump moves forward by the jump; an
/// ambiguous one (clocks going back) takes the earlier instant.
fn local_instant<Tz: TimeZone>(date: NaiveDate, time: ClockTime, tz: &Tz) -> DateTime<Utc> {
    let naive = date.and_time(time.naive());
    for shift in 0..=3 {
        if let Some(at) = tz
            .from_local_datetime(&(naive + Duration::hours(shift)))
            .earliest()
        {
            return at.with_timezone(&Utc);
        }
    }
    // No zone skips more than a few hours; fall back to reading the wall clock as UTC.
    Utc.from_utc_datetime(&naive)
}

/// The first instant at or after (`inclusive`) / strictly after `at` whose local time is `time`.
fn next_local<Tz: TimeZone>(
    at: DateTime<Utc>,
    time: ClockTime,
    tz: &Tz,
    inclusive: bool,
) -> DateTime<Utc> {
    let date = at.with_timezone(tz).date_naive();
    for offset in 0..=2 {
        let candidate = local_instant(date + Duration::days(offset), time, tz);
        if candidate > at || (inclusive && candidate == at) {
            return candidate;
        }
    }
    at
}

fn local_day<Tz: TimeZone>(at: DateTime<Utc>, tz: &Tz) -> NaiveDate {
    at.with_timezone(tz).date_naive()
}

/// The policy (see the module docs): when each candidate may notify, `None` for never. Every
/// candidate's id is in the answer. Pure: the same prefs, candidates and zone give the same plan,
/// so the tray and every phone agree.
#[must_use]
pub fn schedule_notifications<Tz: TimeZone>(
    prefs: &NotificationPrefs,
    candidates: &[NotifyCandidate<'_>],
    tz: &Tz,
) -> HashMap<Uuid, Option<DateTime<Utc>>> {
    let mut ordered: Vec<&NotifyCandidate<'_>> = candidates.iter().collect();
    ordered.sort_by_key(|c| (c.created_at, c.id));

    let mut plan = HashMap::with_capacity(ordered.len());
    // Planned notification instants, and how many fall on each local day.
    let mut last_sent: Option<DateTime<Utc>> = None;
    let mut per_day: HashMap<NaiveDate, u32> = HashMap::new();
    let mut digests: Vec<DateTime<Utc>> = Vec::new();
    let cap = u32::from(prefs.effective_daily_cap());
    let gap = Duration::minutes(MIN_GAP_MINUTES);

    for candidate in ordered {
        if candidate.rule_id == USER_REMINDER_RULE_ID {
            // Explicitly requested by the user for this moment; not counted against the cap.
            plan.insert(candidate.id, prefs.enabled.then_some(candidate.created_at));
            continue;
        }
        let urgent = candidate.severity == InsightSeverity::Urgent;
        let mode = prefs.rule_mode(candidate.rule_id);
        let silenced = !prefs.enabled
            || matches!(mode, RuleMode::Off | RuleMode::PulseOnly)
            || (prefs.urgent_only && !urgent);
        if silenced {
            plan.insert(candidate.id, None);
            continue;
        }
        let quiet_applies = !(urgent && prefs.allow_urgent_in_quiet);
        let quiet = |at: DateTime<Utc>| {
            if quiet_applies {
                prefs.after_quiet(at, tz)
            } else {
                at
            }
        };

        let digest = mode == RuleMode::Digest && !urgent;
        let mut at = if digest {
            quiet(next_local(candidate.created_at, DIGEST_TIME, tz, true))
        } else {
            quiet(candidate.created_at)
        };
        if digest && digests.contains(&at) {
            // Shares the window's one notification: no extra count against the cap.
            plan.insert(candidate.id, Some(at));
            continue;
        }
        if mode == RuleMode::Auto && !urgent {
            if let Some(last) = last_sent {
                if at < last + gap {
                    at = quiet(last + gap);
                }
            }
        }

        let day = local_day(at, tz);
        let used = per_day.get(&day).copied().unwrap_or(0);
        if used >= cap && !urgent {
            plan.insert(candidate.id, None);
            continue;
        }
        *per_day.entry(day).or_insert(0) += 1;
        if digest {
            digests.push(at);
        } else {
            last_sent = Some(last_sent.map_or(at, |last| last.max(at)));
        }
        plan.insert(candidate.id, Some(at));
    }
    plan
}

/// `at` moved out of quiet hours for an insight of `severity` (for an insight back from a snooze,
/// whose planned time has passed).
#[must_use]
pub fn defer_past_quiet<Tz: TimeZone>(
    prefs: &NotificationPrefs,
    at: DateTime<Utc>,
    severity: InsightSeverity,
    tz: &Tz,
) -> DateTime<Utc> {
    if severity == InsightSeverity::Urgent && prefs.allow_urgent_in_quiet {
        at
    } else {
        prefs.after_quiet(at, tz)
    }
}

#[cfg(test)]
#[path = "notify_policy_tests.rs"]
mod tests;
