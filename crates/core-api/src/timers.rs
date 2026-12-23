//! Local named timers engine shared by both Chat and Voice satellites.
//!
//! - Bounded to [`MAX_ACTIVE_TIMERS`] concurrent timers in memory.
//! - Zero-LLM instant parsing for common timer commands (`"Set a pasta timer for 8 minutes"`,
//!   `"How much time is left on my timer?"`, `"Cancel the pasta timer"`, `"Cancel all timers"`).
//! - When a timer set from a voice satellite expires, fires an announcement (chime + Piper TTS)
//!   directly on the originating satellite.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use core_types::{ActiveCapabilities, DomainTag, TrustTaint};
use tokio::task::AbortHandle;
use tracing::info;
use uuid::Uuid;

use crate::AppState;

/// Maximum concurrent timers in memory.
pub const MAX_ACTIVE_TIMERS: usize = 16;
/// Minimum timer duration (1 second).
pub const MIN_TIMER_SECS: u64 = 1;
/// Maximum timer duration (24 hours).
pub const MAX_TIMER_SECS: u64 = 24 * 60 * 60;

/// Where an instant command was given: what a timer or reminder made from it must remember.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandOrigin {
    /// The domains of the message, and of the thread's Space.
    pub domains: BTreeSet<DomainTag>,
    pub thread_id: Option<Uuid>,
    /// The thread is locked, or its Space never leaves this device.
    pub local_only: bool,
}

impl CommandOrigin {
    /// A command outside a chat thread (a voice satellite).
    pub(crate) fn spoken(utterance: &str) -> Self {
        Self {
            domains: crate::chat::turn_domains(utterance, None, ActiveCapabilities::ALL),
            ..Self::default()
        }
    }
}

struct ActiveTimer {
    id: Uuid,
    label: String,
    origin: CommandOrigin,
    total: Duration,
    fire_at: Instant,
    abort: AbortHandle,
}

impl ActiveTimer {
    fn view(&self, now: Instant) -> ActiveTimerView {
        ActiveTimerView {
            id: self.id,
            label: self.label.clone(),
            origin: self.origin.clone(),
            remaining_secs: self.fire_at.saturating_duration_since(now).as_secs(),
            total_secs: self.total.as_secs(),
        }
    }

    fn stop(self) -> ActiveTimerView {
        self.abort.abort();
        self.view(Instant::now())
    }
}

/// Public snapshot of one active timer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTimerView {
    pub id: Uuid,
    pub label: String,
    /// Where it was set: a reply that names it is as private as that.
    pub origin: CommandOrigin,
    pub remaining_secs: u64,
    pub total_secs: u64,
}

/// Shared in-daemon registry of active named timers.
#[derive(Default)]
pub struct TimerRegistry {
    timers: Arc<Mutex<Vec<ActiveTimer>>>,
}

impl TimerRegistry {
    /// Starts a named timer that removes itself upon expiry and runs `on_fire(label)`.
    pub fn set_timer(
        &self,
        label: Option<String>,
        duration: Duration,
        origin: CommandOrigin,
        on_fire: impl FnOnce(String) + Send + 'static,
    ) -> Result<ActiveTimerView, String> {
        let secs = duration.as_secs();
        if !(MIN_TIMER_SECS..=MAX_TIMER_SECS).contains(&secs) {
            return Err("Timers must be between 1 second and 24 hours.".to_owned());
        }
        let clean_label = label
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .unwrap_or_else(|| format_duration_spoken(secs));

        let id = Uuid::new_v4();
        let fire_at = Instant::now() + duration;
        let timers_bg = Arc::clone(&self.timers);
        let label_bg = clean_label.clone();

        let mut guard = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= MAX_ACTIVE_TIMERS {
            return Err(format!(
                "You already have {MAX_ACTIVE_TIMERS} timers running. Cancel one first."
            ));
        }

        let handle = tokio::spawn(async move {
            tokio::time::sleep(duration).await;
            {
                let mut guard = timers_bg.lock().unwrap_or_else(PoisonError::into_inner);
                guard.retain(|t| t.id != id);
            }
            on_fire(label_bg);
        });

        guard.push(ActiveTimer {
            id,
            label: clean_label.clone(),
            origin: origin.clone(),
            total: duration,
            fire_at,
            abort: handle.abort_handle(),
        });

        Ok(ActiveTimerView {
            id,
            label: clean_label,
            origin,
            remaining_secs: secs,
            total_secs: secs,
        })
    }

    /// Lists all active timers, soonest first.
    #[must_use]
    pub fn list(&self) -> Vec<ActiveTimerView> {
        let now = Instant::now();
        let guard = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<ActiveTimerView> = guard.iter().map(|t| t.view(now)).collect();
        out.sort_by_key(|t| t.remaining_secs);
        out
    }

    /// Cancels timers matching `label` (or all if `all` is true, or the soonest timer when
    /// `label` is `None`). Returns the cancelled timers.
    pub fn cancel(&self, label: Option<&str>, all: bool) -> Vec<ActiveTimerView> {
        let mut guard = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_empty() {
            return Vec::new();
        }
        if all {
            return guard.drain(..).map(ActiveTimer::stop).collect();
        }
        if let Some(wanted) = label.map(str::trim).filter(|s| !s.is_empty()) {
            let wanted_low = wanted.to_ascii_lowercase();
            let mut removed = Vec::new();
            let mut kept = Vec::with_capacity(guard.len());
            for t in guard.drain(..) {
                let low = t.label.to_ascii_lowercase();
                if low == wanted_low || low.contains(&wanted_low) {
                    removed.push(t.stop());
                } else {
                    kept.push(t);
                }
            }
            *guard = kept;
            return removed;
        }
        // No label: cancel the soonest-expiring timer.
        if let Some((idx, _)) = guard
            .iter()
            .enumerate()
            .min_by_key(|(_, t)| t.fire_at)
        {
            vec![guard.remove(idx).stop()]
        } else {
            Vec::new()
        }
    }

}

impl Drop for TimerRegistry {
    fn drop(&mut self) {
        let _ = self.cancel(None, true);
    }
}

/// Parsed single-intent local timer command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimerCommand {
    Set {
        label: Option<String>,
        duration: Duration,
    },
    Status {
        label: Option<String>,
    },
    Cancel {
        label: Option<String>,
        all: bool,
    },
}

/// Formats seconds cleanly for speech (`"5 minutes"`, `"1 hour and 30 minutes"`, `"45 seconds"`).
#[must_use]
pub fn format_duration_spoken(total_secs: u64) -> String {
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    let mut parts = Vec::new();
    if hours > 0 {
        parts.push(if hours == 1 {
            "1 hour".to_owned()
        } else {
            format!("{hours} hours")
        });
    }
    if mins > 0 {
        parts.push(if mins == 1 {
            "1 minute".to_owned()
        } else {
            format!("{mins} minutes")
        });
    }
    if secs > 0 || parts.is_empty() {
        parts.push(if secs == 1 {
            "1 second".to_owned()
        } else {
            format!("{secs} seconds")
        });
    }
    match parts.len() {
        1 => parts.remove(0),
        2 => format!("{} and {}", parts[0], parts[1]),
        _ => format!("{}, {}, and {}", parts[0], parts[1], parts[2]),
    }
}

/// Parses an unambiguous single-intent timer command (set, status, or cancel).
#[must_use]
pub fn parse_timer_command(raw: &str) -> Option<TimerCommand> {
    let trimmed = raw
        .trim()
        .trim_end_matches(['.', '!', '?'])
        .trim();
    if trimmed.is_empty() || trimmed.len() > 140 {
        return None;
    }
    let low = trimmed.to_ascii_lowercase();
    let low = without_please(&low);
    if !low.contains("timer") {
        return None;
    }

    // 1. Cancel commands
    if low.starts_with("cancel ") || low.starts_with("stop ") || low.starts_with("clear ") || low.starts_with("delete ") {
        let all = low.contains("all timer") || low.contains("all my timer") || low.contains("all the timer");
        if all {
            return Some(TimerCommand::Cancel { label: None, all: true });
        }
        let label = extract_named_timer_label(low);
        return Some(TimerCommand::Cancel { label, all: false });
    }

    // 2. Status / time-left commands
    if low.contains("how much time")
        || low.contains("time left")
        || low.contains("time remaining")
        || low.starts_with("what timer")
        || low.starts_with("list timer")
        || low.starts_with("list my timer")
        || low.starts_with("check timer")
        || low.starts_with("check my timer")
        || low.starts_with("check the ")
    {
        let label = extract_named_timer_label(low);
        return Some(TimerCommand::Status { label });
    }

    // 3. Set commands: "set a timer for 5 minutes", "set a pasta timer for 8 minutes",
    //    "set a 5 minute timer", "start a 10 minute timer", "timer for 2 minutes".
    if low.starts_with("set ") || low.starts_with("start ") || low.starts_with("timer ") {
        let duration = parse_duration(low)?;
        let label = extract_set_label(low);
        return Some(TimerCommand::Set { label, duration });
    }

    None
}

/// A lowercase command without a "please" at its start or end.
pub(crate) fn without_please(low: &str) -> &str {
    let low = low.trim();
    let low = low
        .strip_prefix("please")
        .filter(|rest| rest.starts_with([' ', ',']))
        .unwrap_or(low);
    let low = low
        .strip_suffix("please")
        .filter(|rest| rest.ends_with([' ', ',']))
        .unwrap_or(low);
    low.trim_matches([' ', ','])
}

fn small_number(word: &str) -> Option<u32> {
    Some(match word {
        "one" => 1,
        "two" => 2,
        "three" => 3,
        "four" => 4,
        "five" => 5,
        "six" => 6,
        "seven" => 7,
        "eight" => 8,
        "nine" => 9,
        "ten" => 10,
        "eleven" => 11,
        "twelve" => 12,
        "thirteen" => 13,
        "fourteen" => 14,
        "fifteen" => 15,
        "sixteen" => 16,
        "seventeen" => 17,
        "eighteen" => 18,
        "nineteen" => 19,
        _ => return None,
    })
}

fn tens(word: &str) -> Option<u32> {
    Some(match word {
        "twenty" => 20,
        "thirty" => 30,
        "forty" => 40,
        "fifty" => 50,
        "sixty" => 60,
        "seventy" => 70,
        "eighty" => 80,
        "ninety" => 90,
        _ => return None,
    })
}

fn unit_multiplier(word: &str) -> Option<u32> {
    match word {
        "second" | "seconds" | "sec" | "secs" | "s" => Some(1),
        "minute" | "minutes" | "min" | "mins" | "m" => Some(60),
        "hour" | "hours" | "hr" | "hrs" | "h" => Some(3600),
        _ => None,
    }
}

/// The words of a command: split at spaces and hyphens, and between a digit and a letter
/// (`"10min"`), without punctuation around them.
fn duration_words(low: &str) -> Vec<String> {
    let mut spaced = String::with_capacity(low.len());
    let mut previous = ' ';
    for c in low.chars() {
        if (previous.is_ascii_digit() && c.is_alphabetic())
            || (previous.is_alphabetic() && c.is_ascii_digit())
        {
            spaced.push(' ');
        }
        spaced.push(if c == '-' { ' ' } else { c });
        previous = c;
    }
    spaced
        .split_whitespace()
        .map(|word| word.trim_matches([',', '.']).to_owned())
        .filter(|word| !word.is_empty())
        .collect()
}

/// A number at the start of `words` (`"90"`, `"1.5"`, `"an"`, `"twenty five"`, `"a hundred and
/// twenty"`) and how many words it takes.
fn read_number(words: &[&str]) -> Option<(f64, usize)> {
    let first = *words.first()?;
    if first.starts_with(|c: char| c.is_ascii_digit())
        && first.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        return Some((first.parse().ok()?, 1));
    }
    let below_hundred = |words: &[&str]| -> Option<(u32, usize)> {
        let first = words.first()?;
        let Some(ten) = tens(first) else {
            return small_number(first).map(|n| (n, 1));
        };
        match words.get(1).and_then(|w| small_number(w)).filter(|n| *n < 10) {
            Some(one) => Some((ten + one, 2)),
            None => Some((ten, 1)),
        }
    };
    let article = matches!(first, "a" | "an");
    let (n, used) = if article { (1, 1) } else { below_hundred(words)? };
    if n < 10 && words.get(used) == Some(&"hundred") {
        let used = used + 1;
        let and = usize::from(words.get(used) == Some(&"and"));
        let rest = words.get(used + and..).and_then(below_hundred);
        return Some(match rest {
            Some((rest, more)) => (f64::from(n * 100 + rest), used + and + more),
            None => (f64::from(n * 100), used),
        });
    }
    Some((f64::from(n), used))
}

/// `"half"`, `"a half"`, `"a quarter"`, `"three quarters"` at the start of `words`.
fn read_fraction(words: &[&str]) -> Option<(f64, usize)> {
    match words {
        ["half", ..] => Some((0.5, 1)),
        ["a", "half", ..] => Some((0.5, 2)),
        ["quarter", ..] => Some((0.25, 1)),
        ["a", "quarter", ..] => Some((0.25, 2)),
        ["three", "quarters", ..] => Some((0.75, 2)),
        _ => None,
    }
}

/// One amount of time at the start of `words`, in seconds, and how many words it takes:
/// `"half an hour"`, `"an hour and a half"`, `"two and a half minutes"`, `"20 minutes"`.
fn read_amount(words: &[&str]) -> Option<(f64, usize)> {
    let unit_at = |i: usize| words.get(i).and_then(|w| unit_multiplier(w)).map(f64::from);
    let and_fraction = |i: usize| -> Option<(f64, usize)> {
        (words.get(i) == Some(&"and"))
            .then(|| words.get(i + 1..).and_then(read_fraction))
            .flatten()
            .map(|(part, used)| (part, used + 1))
    };
    if let Some((part, mut used)) = read_fraction(words) {
        used += usize::from(words.get(used) == Some(&"of"));
        used += usize::from(matches!(words.get(used), Some(&("a" | "an"))));
        return unit_at(used).map(|unit| (part * unit, used + 1));
    }
    let (n, used) = read_number(words)?;
    if let Some(unit) = unit_at(used) {
        let used = used + 1;
        // Not "an hour and half a minute", where the half has a unit of its own.
        return Some(match and_fraction(used) {
            Some((part, more)) if read_amount(&words[used + 1..]).is_none() => {
                ((n + part) * unit, used + more)
            }
            _ => (n * unit, used),
        });
    }
    let (part, more) = and_fraction(used)?;
    unit_at(used + more).map(|unit| ((n + part) * unit, used + more + 1))
}

/// The one duration in a command, or `None` if there is none, more than one, or part of it is not
/// understood ("5 or 10 minutes"): no timer is better than one for the wrong time.
fn parse_duration(low: &str) -> Option<Duration> {
    let words = duration_words(low);
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let start = (0..words.len()).find(|i| read_amount(&words[*i..]).is_some())?;
    let mut end = start;
    let mut total = 0.0;
    loop {
        let and = usize::from(end > start && words.get(end) == Some(&"and"));
        let Some((secs, used)) = words.get(end + and..).and_then(read_amount) else {
            break;
        };
        total += secs;
        end += and + used;
    }
    let part_of_an_amount = |word: &str| {
        word.starts_with(|c: char| c.is_ascii_digit())
            || small_number(word).is_some()
            || tens(word).is_some()
            || unit_multiplier(word).is_some()
            || matches!(
                word,
                "half" | "quarter" | "quarters" | "hundred" | "thousand" | "point" | "couple" | "few"
            )
    };
    // A number next to the duration, or joined to it ("5 or 10 minutes", "5 minutes and 30").
    let unclear_before = match words[..start] {
        [.., number, "or" | "to" | "and"] => part_of_an_amount(number),
        [.., word] => part_of_an_amount(word) || matches!(word, "every" | "minus"),
        [] => false,
    };
    let unclear_after = match words[end..] {
        ["or" | "to" | "and", word, ..] | [word, ..] => part_of_an_amount(word),
        [] => false,
    } || (end..words.len()).any(|i| read_amount(&words[i..]).is_some());
    if unclear_before || unclear_after || total < 1.0 {
        return None;
    }
    Some(Duration::from_secs_f64(total.min(f64::from(u32::MAX)).round()))
}

fn extract_named_timer_label(low: &str) -> Option<String> {
    // Look for "<label> timer" where <label> is not a generic determiner/verb.
    let before = low.split(" timer").next()?.trim();
    let candidate = before
        .rsplit_once(" the ")
        .or_else(|| before.rsplit_once(" my "))
        .or_else(|| before.rsplit_once(" a "))
        .or_else(|| before.rsplit_once(" an "))
        .or_else(|| before.rsplit_once(" on "))
        .map(|(_, tail)| tail.trim())
        .unwrap_or(before);
    let candidate = candidate
        .strip_prefix("cancel ")
        .or_else(|| candidate.strip_prefix("stop "))
        .or_else(|| candidate.strip_prefix("clear "))
        .or_else(|| candidate.strip_prefix("check "))
        .unwrap_or(candidate)
        .trim();
    is_meaningful_label(candidate).then(|| candidate.to_owned())
}

fn extract_set_label(low: &str) -> Option<String> {
    // "set me a timer" is "set a timer".
    let without_me = low.replacen("set me ", "set ", 1);
    let low = without_me.as_str();
    // Pattern A: "set a <label> timer for 8 minutes"
    if let Some(before_timer) = low.split(" timer").next() {
        let after_verb = before_timer
            .strip_prefix("set a ")
            .or_else(|| before_timer.strip_prefix("set an "))
            .or_else(|| before_timer.strip_prefix("set the "))
            .or_else(|| before_timer.strip_prefix("set "))
            .or_else(|| before_timer.strip_prefix("start a "))
            .or_else(|| before_timer.strip_prefix("start an "))
            .or_else(|| before_timer.strip_prefix("start the "))
            .or_else(|| before_timer.strip_prefix("start "))
            .unwrap_or("")
            .trim();
        // Exclude duration words like "5 minute" or "10 second".
        let has_unit = duration_words(after_verb).iter().any(|w| {
            unit_multiplier(w).is_some() || read_number(&[w.as_str()]).is_some()
        });
        if !has_unit && is_meaningful_label(after_verb) {
            return Some(after_verb.to_owned());
        }
    }
    // Pattern B: "set a 5 minute timer called pasta" / "named pasta"
    for kw in [" called ", " named ", " labeled "] {
        if let Some((_, tail)) = low.split_once(kw) {
            // "called pasta for 10 minutes": the name ends where the time begins.
            let clean = tail.split(" for ").next().unwrap_or(tail).trim();
            if is_meaningful_label(clean) {
                return Some(clean.to_owned());
            }
        }
    }
    None
}

fn is_meaningful_label(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty()
        && s.len() <= 40
        && !matches!(
            s,
            "a" | "an" | "the" | "my" | "this" | "that" | "timer" | "timers" | "set" | "start"
                | "cancel" | "stop" | "clear" | "check" | "list" | "what" | "how" | "for"
                | "running" | "active" | "left" | "remaining"
        )
}

/// Shared timer command executor for both Voice satellites and Chat.
/// Returns `Some(reply)` when `utterance` is an unambiguous timer command.
pub fn try_handle_timer(
    state: &AppState,
    utterance: &str,
    satellite_id: Option<String>,
    origin: &CommandOrigin,
) -> Option<InstantReply> {
    let cmd = parse_timer_command(utterance)?;
    // Every timer the reply names or counts.
    let mut named = Vec::new();
    let text = match cmd {
        TimerCommand::Set { label, duration } => {
            let spoken_dur = format_duration_spoken(duration.as_secs());
            let sat_mgr = state.satellites.clone();
            let sat_target = satellite_id.clone();
            let had_custom_label = label.is_some();
            match state.timers.set_timer(label, duration, origin.clone(), move |done_label| {
                info!(label = %done_label, satellite = ?sat_target, "local timer expired");
                if let Some(id) = sat_target {
                    let msg = format!("Time's up! Your {done_label} timer is done.");
                    sat_mgr.announce(&id, msg);
                }
            }) {
                Ok(view) => {
                    if had_custom_label {
                        format!("Set a {} timer for {spoken_dur}.", view.label)
                    } else {
                        format!("Timer set for {spoken_dur}.")
                    }
                }
                Err(msg) => msg,
            }
        }
        TimerCommand::Status { label } => {
            let left = |t: &ActiveTimerView| {
                format!(
                    "You have {} left on your {} timer.",
                    format_duration_spoken(t.remaining_secs),
                    t.label
                )
            };
            named = state.timers.list();
            if named.is_empty() {
                "You don't have any timers running.".to_owned()
            } else if let Some(wanted) = label {
                let wanted_low = wanted.to_ascii_lowercase();
                named.retain(|t| t.label.to_ascii_lowercase().contains(&wanted_low));
                named.truncate(1);
                named
                    .first()
                    .map_or_else(|| format!("I couldn't find a {wanted} timer."), left)
            } else if let [only] = named.as_slice() {
                left(only)
            } else {
                let parts: Vec<String> = named
                    .iter()
                    .map(|t| {
                        format!("{} with {} left", t.label, format_duration_spoken(t.remaining_secs))
                    })
                    .collect();
                format!("You have {} timers: {}.", named.len(), parts.join(", "))
            }
        }
        TimerCommand::Cancel { label, all } => {
            named = state.timers.cancel(label.as_deref(), all);
            match (named.as_slice(), label) {
                ([], Some(wanted)) => format!("I couldn't find a {wanted} timer to cancel."),
                ([], None) => "You don't have any timers running.".to_owned(),
                ([only], _) => format!("Cancelled your {} timer.", only.label),
                (many, _) => format!("Cancelled {} timers.", many.len()),
            }
        }
    };
    let mut reply = InstantReply::from_command(text, origin);
    for timer in &named {
        reply.domains.extend(timer.origin.domains.iter().copied());
        reply.local_only |= timer.origin.local_only;
    }
    Some(reply)
}

/// Parsed persistent alarm or clock-time reminder command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AlarmOrReminderCommand {
    pub message: String,
    pub is_alarm: bool,
    pub hour_24: u32,
    pub minute: u32,
    /// "tomorrow" was said: the next calendar day, even if the time is still ahead today.
    pub tomorrow: bool,
}

/// Splits a trailing "tomorrow" or "today" off a clock time. The flag is `true` for "tomorrow".
fn split_day(time: &str) -> (&str, bool) {
    if let Some(time) = time.strip_suffix(" tomorrow") {
        return (time.trim(), true);
    }
    (time.strip_suffix(" today").unwrap_or(time).trim(), false)
}

/// Whether a reminder's own text names a day ("call Sam tomorrow", "pay rent on Friday"). The day
/// may be part of the when, which only the model can tell.
fn names_a_day(task: &str) -> bool {
    task.split(|c: char| !c.is_alphanumeric()).any(|word| {
        matches!(
            word,
            "today" | "tonight" | "tomorrow" | "week" | "weekend" | "month" | "monday" | "tuesday"
                | "wednesday" | "thursday" | "friday" | "saturday" | "sunday"
        )
    })
}

/// Parses `"6:30 am"`, `"7 am"`, `"3:15 p.m."`, `"12 pm"` into `(hour_24, minute)`.
fn parse_clock_time_12h(raw: &str) -> Option<(u32, u32)> {
    let cleaned = raw
        .trim()
        .to_ascii_lowercase()
        .replace("a.m.", "am")
        .replace("p.m.", "pm")
        .replace("a.m", "am")
        .replace("p.m", "pm");
    let (time_part, is_pm) = if let Some(rest) = cleaned.strip_suffix("am") {
        (rest.trim(), false)
    } else {
        let rest = cleaned.strip_suffix("pm")?;
        (rest.trim(), true)
    };
    let (h, m) = if let Some((hs, ms)) = time_part.split_once(':') {
        (hs.trim().parse::<u32>().ok()?, ms.trim().parse::<u32>().ok()?)
    } else {
        (time_part.parse::<u32>().ok()?, 0)
    };
    if !(1..=12).contains(&h) || m > 59 {
        return None;
    }
    let hour_24 = match (h, is_pm) {
        (12, false) => 0,
        (12, true) => 12,
        (h, false) => h,
        (h, true) => h + 12,
    };
    Some((hour_24, m))
}

fn format_clock_time_12h(hour_24: u32, minute: u32) -> String {
    let (h12, suffix) = match hour_24 {
        0 => (12, "AM"),
        1..=11 => (hour_24, "AM"),
        12 => (12, "PM"),
        _ => (hour_24 - 12, "PM"),
    };
    if minute == 0 {
        format!("{h12} {suffix}")
    } else {
        format!("{h12}:{minute:02} {suffix}")
    }
}

/// Parses `"wake me up at 6:30 am"`, `"set an alarm for 7 am"`, `"remind me at 3 pm to call the dentist"`,
/// or `"remind me to call the dentist at 3:30 pm"`.
pub(crate) fn parse_alarm_or_reminder_command(utterance: &str) -> Option<AlarmOrReminderCommand> {
    let trimmed = utterance.trim().trim_end_matches(['.', '!', '?']).trim();
    if trimmed.is_empty() || trimmed.len() > 160 {
        return None;
    }
    let low = trimmed.to_ascii_lowercase();
    let low = without_please(&low);

    // 1. Alarms: "wake me up at 6:30 am", "set an alarm for 7 am", "set alarm for 6:45 am".
    for prefix in [
        "wake me up at ",
        "wake me at ",
        "set an alarm for ",
        "set an alarm at ",
        "set alarm for ",
        "set alarm at ",
        "alarm for ",
    ] {
        if let Some(rest) = low.strip_prefix(prefix) {
            let (time_str, tomorrow) = split_day(rest);
            if let Some((hour_24, minute)) = parse_clock_time_12h(time_str) {
                return Some(AlarmOrReminderCommand {
                    message: "Alarm".to_owned(),
                    is_alarm: true,
                    hour_24,
                    minute,
                    tomorrow,
                });
            }
        }
    }

    // 2. Reminders: "remind me at 3 pm to call the dentist" or "remind me to call the dentist at 3:30 pm".
    if let Some(rest) = low.strip_prefix("remind me ") {
        if let Some(after_at) = rest.strip_prefix("at ") {
            if let Some((time_part, task_part)) = after_at.split_once(" to ") {
                let task = task_part.trim();
                let (time_str, tomorrow) = split_day(time_part);
                if !task.is_empty() && !names_a_day(task) {
                    if let Some((hour_24, minute)) = parse_clock_time_12h(time_str) {
                        return Some(AlarmOrReminderCommand {
                            message: capitalize_first(task),
                            is_alarm: false,
                            hour_24,
                            minute,
                            tomorrow,
                        });
                    }
                }
            }
        } else if let Some(after_to) = rest.strip_prefix("to ") {
            if let Some((task_part, time_part)) = after_to.rsplit_once(" at ") {
                let task = task_part.trim();
                let (time_str, tomorrow) = split_day(time_part);
                if !task.is_empty() && !names_a_day(task) {
                    if let Some((hour_24, minute)) = parse_clock_time_12h(time_str) {
                        return Some(AlarmOrReminderCommand {
                            message: capitalize_first(task),
                            is_alarm: false,
                            hour_24,
                            minute,
                            tomorrow,
                        });
                    }
                }
            }
        }
    }

    None
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) => format!("{}{}", c.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

/// Computes the next local occurrence of `(hour_24, minute)` strictly after `now_local`, or the one
/// on the following calendar day for `tomorrow`. `None` when a clock change skips that time.
fn next_local_clock_utc<Tz: chrono::TimeZone>(
    now_local: &chrono::DateTime<Tz>,
    hour_24: u32,
    minute: u32,
    tomorrow: bool,
) -> Option<chrono::DateTime<chrono::Utc>> {
    let zone = now_local.timezone();
    let today = now_local.date_naive();
    if !tomorrow {
        // A clock set back shows the same time twice, so the second one may still be ahead.
        let at = zone.from_local_datetime(&today.and_hms_opt(hour_24, minute, 0)?);
        let ahead = [at.clone().earliest(), at.latest()]
            .into_iter()
            .flatten()
            .find(|at| at > now_local);
        if let Some(at) = ahead {
            return Some(at.with_timezone(&chrono::Utc));
        }
    }
    let next = today.succ_opt()?.and_hms_opt(hour_24, minute, 0)?;
    Some(zone.from_local_datetime(&next).earliest()?.with_timezone(&chrono::Utc))
}

/// Persists a clock-time alarm or reminder via the existing `personal__schedule_reminder` MCP tool
/// (SQLite `TaskItem` + one-shot `ScheduledJob::Notify` — survives restarts and announces aloud).
pub(crate) async fn try_handle_alarm_or_reminder(
    state: &crate::AppState,
    utterance: &str,
    allow_vault: bool,
    origin: &CommandOrigin,
) -> Option<InstantReply> {
    let cmd = parse_alarm_or_reminder_command(utterance)?;
    let mut origin = origin.clone();
    origin.domains.insert(DomainTag::Tasks);
    let reply = |text: &str| Some(InstantReply::from_command(text.to_owned(), &origin));
    if !allow_vault {
        return reply("Personal vault access isn't enabled on this speaker.");
    }
    let now_local = chrono::Local::now();
    let due_utc = next_local_clock_utc(&now_local, cmd.hour_24, cmd.minute, cmd.tomorrow)?;
    let mut spoken_time = format_clock_time_12h(cmd.hour_24, cmd.minute);
    // Also when "today" was said for a time that has passed: never leave the day to be guessed.
    if due_utc.with_timezone(&chrono::Local).date_naive() != now_local.date_naive() {
        spoken_time.push_str(" tomorrow");
    }
    let mut args = serde_json::Map::new();
    args.insert("message".to_owned(), serde_json::Value::String(cmd.message.clone()));
    args.insert(
        "remind_at".to_owned(),
        serde_json::Value::String(due_utc.to_rfc3339()),
    );
    let Ok(call) = core_mcp::McpToolCall::new(
        crate::os_tools::PERSONAL_SERVER_ID,
        crate::os_tools::SCHEDULE_REMINDER,
        &args,
    ) else {
        return reply("I couldn't schedule that right now.");
    };
    // The task is filed by where it comes from, like one a model saves: a health reminder under
    // `health`, and nothing from a conversation that may not leave this device under `tasks`.
    let mut tainted = core_types::TaintedContext::new_multi(
        call,
        origin.domains.iter().copied(),
        TrustTaint::TrustedUser,
    );
    if let Some(thread_id) = origin.thread_id {
        tainted = tainted.with_thread_id(thread_id);
    }
    if origin.local_only {
        tainted = tainted.force_local();
    }
    let policy = state.router.policy().await;
    let gate = core_mcp::GateContext {
        policy: &policy,
        consent: None,
        is_unattended: false,
    };
    match state.mcp.invoke(tainted, gate).await {
        Ok(core_mcp::McpInvokeOutcome::Completed { output }) if !output.as_local_ref().is_error => {
            if cmd.is_alarm {
                reply(&format!("Alarm set for {spoken_time}."))
            } else {
                reply(&format!("Reminder set for {spoken_time}: {}.", cmd.message))
            }
        }
        // A refusal must not read like "saved, but only here": say first that nothing is set, then
        // why, in the tool's words.
        Ok(core_mcp::McpInvokeOutcome::Completed { output }) if origin.local_only => {
            let what = if cmd.is_alarm { "alarm" } else { "reminder" };
            reply(&format!("No {what} was set. {}", output.as_local_ref().text().trim()))
        }
        _ => reply("I couldn't save that reminder right now."),
    }
}

/// Whether `utterance` is one of the commands Lane 0 answers itself. Has no effect.
pub(crate) fn is_instant_command(utterance: &str) -> bool {
    crate::reflex::match_local_reply(utterance).is_some()
        || parse_timer_command(utterance).is_some()
        || parse_alarm_or_reminder_command(utterance).is_some()
        || is_morning_briefing_utterance(utterance)
}

/// Returns `true` when the user asked for a one-phrase morning/daily briefing.
pub(crate) fn is_morning_briefing_utterance(utterance: &str) -> bool {
    let low = utterance
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches(['.', '!', '?'])
        .trim()
        .to_owned();
    matches!(
        low.as_str(),
        "good morning"
            | "morning briefing"
            | "daily briefing"
            | "give me my morning briefing"
            | "what's my morning briefing"
            | "whats my morning briefing"
            | "what is my morning briefing"
            | "give me my daily briefing"
    )
}

/// A deterministic reply together with what it was made from. A chat turn stores these with the
/// reply, and they alone decide whether it may later be part of a cloud prompt.
pub(crate) struct InstantReply {
    pub text: String,
    pub domains: BTreeSet<DomainTag>,
    pub trust: TrustTaint,
    /// It quotes something from a conversation that may not leave this device.
    pub local_only: bool,
}

impl InstantReply {
    /// A reply made from the user's own words only.
    pub(crate) fn from_command(text: String, origin: &CommandOrigin) -> Self {
        Self {
            text,
            domains: origin.domains.clone(),
            trust: TrustTaint::TrustedUser,
            local_only: origin.local_only,
        }
    }

    /// Adds a record the reply quotes or counts. Its text is classified too: a task filed under `tasks` can
    /// be about health.
    fn quote(&mut self, domain: DomainTag, trust: TrustTaint, text: &str) {
        self.domains.insert(domain);
        self.domains.extend(crate::chat::turn_domains(text, None, ActiveCapabilities::ALL));
        self.trust = self.trust.combine(trust);
    }
}

/// Builds a concise 2–3 sentence spoken morning briefing (weather + optional Personal calendar &
/// open tasks/reminders). Strictly respects `allow_vault`: `Household` speakers never read
/// personal calendar events or tasks aloud.
pub(crate) async fn try_handle_briefing(
    state: &crate::AppState,
    utterance: &str,
    allow_vault: bool,
    origin: &CommandOrigin,
) -> Option<InstantReply> {
    if !is_morning_briefing_utterance(utterance) {
        return None;
    }
    use chrono::{Local, TimeZone};
    use core_store::{CalendarEventFilter, CalendarEventStore, TaskFilter, TaskStore};
    use core_types::{ResponseCard, TaskStatus};

    let now_local = Local::now();
    let day_str = now_local.format("%A, %B %-d").to_string();
    let mut parts = vec![format!("Good morning! It's {day_str}.")];
    let mut reply = InstantReply {
        text: String::new(),
        domains: BTreeSet::from([DomainTag::Public]),
        trust: TrustTaint::TrustedUser,
        local_only: false,
    };

    // 1. Local weather (if configured)
    let policy = state.router.policy().await;
    if let Some(card) =
        crate::weather::hydrate_morning_briefing_card(
            &state.weather,
            &state.store,
            &policy,
            // Nothing is looked up for a conversation that stays on this device.
            !origin.local_only,
        )
            .await
    {
        reply.domains.extend(card.taint_domains());
        reply.trust = reply.trust.combine(card.trust);
        if let ResponseCard::Weather {
            location,
            current_temp,
            condition,
            high,
            low,
            ..
        } = card.card
        {
            let city = location.split(',').next().unwrap_or(&location).trim();
            if !high.is_empty() && !low.is_empty() {
                parts.push(format!(
                    "In {city}, it's {current_temp} and {}, with a high of {high} and a low of {low}.",
                    condition.to_ascii_lowercase(),
                ));
            } else {
                parts.push(format!(
                    "In {city}, it's {current_temp} and {}.",
                    condition.to_ascii_lowercase(),
                ));
            }
        }
    }

    // 2. Personal calendar + open tasks (ONLY when `allow_vault` is true)
    if allow_vault {
        let start_naive = now_local.date_naive().and_hms_opt(0, 0, 0);
        let end_naive = now_local.date_naive().and_hms_opt(23, 59, 59);
        if let (Some(s), Some(e)) = (start_naive, end_naive) {
            if let (Some(from_l), Some(to_l)) = (
                Local.from_local_datetime(&s).earliest(),
                Local.from_local_datetime(&e).latest(),
            ) {
                let cal_filter = CalendarEventFilter {
                    from: Some(from_l.with_timezone(&chrono::Utc)),
                    to: Some(to_l.with_timezone(&chrono::Utc)),
                    limit: Some(5),
                    ..CalendarEventFilter::default()
                };
                if let Ok(events) = state.store.list_calendar_events(&cal_filter).await {
                    // Those only counted are part of the reply too.
                    for event in &events {
                        reply.quote(DomainTag::Calendar, event.trust, &event.title);
                    }
                    if let Some(next) = events.first() {
                        let when = next
                            .starts_at
                            .with_timezone(&Local)
                            .format("%-I:%M %p")
                            .to_string();
                        if events.len() == 1 {
                            parts.push(format!("You have 1 event today: {} at {when}.", next.title));
                        } else {
                            parts.push(format!(
                                "You have {} events today, starting with {} at {when}.",
                                events.len(),
                                next.title
                            ));
                        }
                    }
                }
            }
        }

        let task_filter = TaskFilter {
            status: Some(TaskStatus::Open),
            limit: Some(5),
            ..TaskFilter::default()
        };
        if let Ok(tasks) = state.store.list_tasks(&task_filter).await {
            for task in &tasks {
                reply.domains.insert(DomainTag::Tasks);
                reply.quote(task.domain, task.trust, &task.title);
            }
            if tasks.len() == 1 {
                parts.push(format!("You have 1 open task: {}.", tasks[0].title));
            } else if tasks.len() > 1 {
                parts.push(format!(
                    "You have {} open tasks, including {}.",
                    tasks.len(),
                    tasks[0].title
                ));
            }
        }
    }

    reply.text = parts.join(" ");
    Some(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_named_and_unnamed_timer_commands() {
        assert_eq!(
            parse_timer_command("Set a timer for 5 minutes."),
            Some(TimerCommand::Set {
                label: None,
                duration: Duration::from_secs(300),
            })
        );
        assert_eq!(
            parse_timer_command("Set a pasta timer for 8 minutes"),
            Some(TimerCommand::Set {
                label: Some("pasta".to_owned()),
                duration: Duration::from_secs(480),
            })
        );
        assert_eq!(
            parse_timer_command("Start a 1 hour and 30 minute timer"),
            Some(TimerCommand::Set {
                label: None,
                duration: Duration::from_secs(5400),
            })
        );
        assert_eq!(
            parse_timer_command("How much time is left on the pasta timer?"),
            Some(TimerCommand::Status {
                label: Some("pasta".to_owned()),
            })
        );
        assert_eq!(
            parse_timer_command("Cancel all timers"),
            Some(TimerCommand::Cancel {
                label: None,
                all: true,
            })
        );
        assert_eq!(
            parse_timer_command("Cancel the pasta timer"),
            Some(TimerCommand::Cancel {
                label: Some("pasta".to_owned()),
                all: false,
            })
        );
        assert_eq!(parse_timer_command("What's the weather?"), None);
    }

    #[test]
    fn durations_are_understood_whole_or_not_at_all() {
        const MIN: u64 = 60;
        const HOUR: u64 = 3600;
        for (said, secs) in [
            ("half an hour", 30 * MIN),
            ("a half hour", 30 * MIN),
            ("an hour and a half", 90 * MIN),
            ("one and a half hours", 90 * MIN),
            ("1.5 hours", 90 * MIN),
            ("two and a half minutes", 150),
            ("a minute and a half", 90),
            ("a quarter of an hour", 15 * MIN),
            ("three quarters of an hour", 45 * MIN),
            ("an hour and a quarter", 75 * MIN),
            ("twenty five minutes", 25 * MIN),
            ("twenty-five minutes", 25 * MIN),
            ("forty-five seconds", 45),
            ("thirteen minutes", 13 * MIN),
            ("seventy minutes", 70 * MIN),
            ("a hundred and twenty seconds", 120),
            ("one hundred minutes", 100 * MIN),
            ("10min", 10 * MIN),
            ("1h30m", 90 * MIN),
            ("1 hour, 5 minutes and 10 seconds", HOUR + 5 * MIN + 10),
            ("an hour and half a minute", HOUR + 30),
            ("5-minute", 5 * MIN),
            ("5 minutes for two eggs", 5 * MIN),
        ] {
            let command = parse_timer_command(&format!("Set a timer for {said}."));
            let expected = TimerCommand::Set { label: None, duration: Duration::from_secs(secs) };
            assert_eq!(command, Some(expected), "{said}");
        }
        for unclear in [
            "5 or 10 minutes",
            "5 to 10 minutes",
            "5 minutes or 10 minutes",
            "5 minutes and another for 10 minutes",
            "a couple of minutes",
            "a couple hours",
            "5 minutes 30",
            "1:30 minutes",
            "two thousand seconds",
            "half a second",
            "0 minutes",
            "a while",
        ] {
            let command = parse_timer_command(&format!("set a timer for {unclear}"));
            assert_eq!(command, None, "{unclear}");
        }
        assert_eq!(parse_timer_command("set a timer every 5 minutes"), None);
    }

    #[test]
    fn please_and_the_way_a_timer_is_named_do_not_matter() {
        let set = |label: Option<&str>, secs| {
            Some(TimerCommand::Set {
                label: label.map(str::to_owned),
                duration: Duration::from_secs(secs),
            })
        };
        for (said, expected) in [
            ("Please set a timer for 5 minutes", set(None, 300)),
            ("Set a timer for 5 minutes, please.", set(None, 300)),
            ("Please, set a timer for 5 minutes please", set(None, 300)),
            ("please set a pasta timer for half an hour", set(Some("pasta"), 1800)),
            ("Set me a timer for 5 minutes", set(None, 300)),
            ("Set the timer to 5 minutes", set(None, 300)),
            ("Set a timer of 5 minutes", set(None, 300)),
            ("Set a half hour timer", set(None, 1800)),
            ("Set a 10min timer", set(None, 600)),
            ("Set a timer called pasta for 10 minutes", set(Some("pasta"), 600)),
            ("Set a 10 minute timer called pasta", set(Some("pasta"), 600)),
            (
                "Please cancel the pasta timer",
                Some(TimerCommand::Cancel { label: Some("pasta".to_owned()), all: false }),
            ),
        ] {
            assert_eq!(parse_timer_command(said), expected, "{said}");
        }
        let alarm = parse_alarm_or_reminder_command("Please wake me up at 6:30 am").expect("alarm");
        assert_eq!((alarm.hour_24, alarm.minute), (6, 30));
        let reminder = parse_alarm_or_reminder_command("please remind me to call Sam at 3 pm, please")
            .expect("reminder");
        assert_eq!(reminder.message, "Call sam");
        assert_eq!(without_please("pleased to meet you"), "pleased to meet you");
    }

    #[tokio::test]
    async fn timer_registry_sets_lists_cancels_and_fires() {
        let reg = TimerRegistry::default();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let view = reg
            .set_timer(Some("tea".to_owned()), Duration::from_secs(1), CommandOrigin::default(), move |lbl| {
                let _ = tx.send(lbl);
            })
            .expect("set");
        assert_eq!(view.label, "tea");
        assert_eq!(reg.list().len(), 1);
        let fired = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .expect("fired in time")
            .expect("label");
        assert_eq!(fired, "tea");
        assert!(reg.list().is_empty());

        reg.set_timer(Some("pasta".to_owned()), Duration::from_secs(300), CommandOrigin::default(), |_| {})
            .expect("set pasta");
        let cancelled = reg.cancel(Some("pasta"), false);
        assert_eq!(cancelled.len(), 1);
        assert_eq!(cancelled[0].label, "pasta");
        assert!(reg.list().is_empty());
    }

    #[test]
    fn parses_alarm_and_clock_reminder_commands() {
        assert_eq!(
            parse_alarm_or_reminder_command("Wake me up at 6:30 AM."),
            Some(AlarmOrReminderCommand {
                message: "Alarm".to_owned(),
                is_alarm: true,
                hour_24: 6,
                minute: 30,
                tomorrow: false,
            })
        );
        assert_eq!(
            parse_alarm_or_reminder_command("Set an alarm for 7 a.m."),
            Some(AlarmOrReminderCommand {
                message: "Alarm".to_owned(),
                is_alarm: true,
                hour_24: 7,
                minute: 0,
                tomorrow: false,
            })
        );
        assert_eq!(
            parse_alarm_or_reminder_command("Remind me at 3 PM to call the dentist"),
            Some(AlarmOrReminderCommand {
                message: "Call the dentist".to_owned(),
                is_alarm: false,
                hour_24: 15,
                minute: 0,
                tomorrow: false,
            })
        );
        assert_eq!(
            parse_alarm_or_reminder_command("Remind me to take out the trash at 8:15 p.m."),
            Some(AlarmOrReminderCommand {
                message: "Take out the trash".to_owned(),
                is_alarm: false,
                hour_24: 20,
                minute: 15,
                tomorrow: false,
            })
        );
        assert_eq!(parse_alarm_or_reminder_command("What time is it?"), None);
        for said in [
            "wake me up at 6:30 am tomorrow",
            "remind me at 3 pm tomorrow to call the dentist",
            "remind me to call the dentist at 3 pm tomorrow",
        ] {
            let command = parse_alarm_or_reminder_command(said).expect(said);
            assert!(command.tomorrow, "{said}");
        }
        // A day anywhere else is left to the model.
        for said in [
            "Remind me to call Sam tomorrow at 9am",
            "remind me to pay rent on friday at 9 am",
            "remind me at 9 am to call Sam on monday",
        ] {
            assert_eq!(parse_alarm_or_reminder_command(said), None, "{said}");
        }
        assert!(is_morning_briefing_utterance("Good morning!"));
        assert!(is_morning_briefing_utterance("Give me my morning briefing."));
        assert!(!is_morning_briefing_utterance("Good night"));
    }

    #[test]
    fn tomorrow_is_the_next_day_even_when_the_time_is_still_ahead() {
        use chrono::{Local, TimeZone};
        let now = Local.with_ymd_and_hms(2026, 1, 14, 9, 0, 0).single().expect("time");
        let day = |hour, tomorrow| {
            next_local_clock_utc(&now, hour, 0, tomorrow)
                .expect("due")
                .with_timezone(&Local)
                .format("%d %H")
                .to_string()
        };
        assert_eq!(day(15, false), "14 15");
        assert_eq!(day(15, true), "15 15");
        assert_eq!(day(8, false), "15 08");
        assert_eq!(day(8, true), "15 08");
    }

    /// A clock change today must not decide about a time tomorrow, nor hide the second 1:30.
    #[test]
    fn clock_changes_keep_the_day_that_was_meant() {
        use chrono::TimeZone;
        let zone = chrono_tz::America::New_York;
        let due = |now: chrono::DateTime<chrono_tz::Tz>, hour, minute, tomorrow| {
            next_local_clock_utc(&now, hour, minute, tomorrow).map(|at| at.to_rfc3339())
        };
        // 2026-03-08 has no 2:30 am.
        let spring = |day, hour| zone.with_ymd_and_hms(2026, 3, day, hour, 0, 0).single().expect("time");
        let monday = Some("2026-03-09T06:30:00+00:00".to_owned());
        assert_eq!(due(spring(8, 1), 2, 30, true), monday);
        assert_eq!(due(spring(8, 12), 2, 30, false), monday);
        assert_eq!(due(spring(7, 12), 2, 30, true), None);
        // 2026-11-01 has 1:30 am twice; at the second 1:10 the first one is over.
        let second_one = zone.with_ymd_and_hms(2026, 11, 1, 1, 10, 0).latest().expect("time");
        assert_eq!(
            due(second_one, 1, 30, false),
            Some("2026-11-01T06:30:00+00:00".to_owned())
        );
    }

    #[tokio::test]
    async fn alarms_and_briefings_persist_in_sqlite_and_respect_vault_access() {
        use core_store::{TaskFilter, TaskStore};
        use core_types::{DomainTag, PrivacyPolicy, TaskItem, TaskStatus, TrustTaint};

        let daemon = crate::test_support::TestDaemon::with_policy(PrivacyPolicy::default()).await;
        crate::os_tools::start_personal_tools(&daemon.state).await;

        let origin = CommandOrigin::default();

        // 1. Household satellite cannot set personal reminders/alarms.
        let refused =
            try_handle_alarm_or_reminder(&daemon.state, "Wake me up at 6:30 AM", false, &origin).await;
        assert_eq!(
            refused.as_ref().map(|r| r.text.as_str()),
            Some("Personal vault access isn't enabled on this speaker.")
        );

        // 2. Personal satellite persists alarm & reminder in SQLite via `personal__schedule_reminder`.
        let set_alarm =
            try_handle_alarm_or_reminder(&daemon.state, "Wake me up at 6:30 AM", true, &origin).await;
        // Said in the evening, both are due tomorrow and say so.
        let set_alarm = set_alarm.expect("alarm").text.replace(" tomorrow", "");
        assert_eq!(set_alarm, "Alarm set for 6:30 AM.");
        let set_rem = try_handle_alarm_or_reminder(
            &daemon.state,
            "Remind me at 3 PM to call the dentist",
            true,
            &origin,
        )
        .await;
        let set_rem = set_rem.expect("reminder").text.replace(" tomorrow", "");
        assert_eq!(set_rem, "Reminder set for 3 PM: Call the dentist.");
        let tasks = daemon
            .store
            .list_tasks(&TaskFilter::default())
            .await
            .expect("list tasks");
        assert_eq!(tasks.len(), 2);

        // A reminder is filed by what it is about, and one from a locked conversation without a
        // domain of its own is refused, as when a model saves it.
        let health = CommandOrigin {
            domains: BTreeSet::from([DomainTag::Health]),
            ..CommandOrigin::default()
        };
        let locked = CommandOrigin {
            domains: BTreeSet::from([DomainTag::Public]),
            thread_id: Some(Uuid::new_v4()),
            local_only: true,
        };
        try_handle_alarm_or_reminder(&daemon.state, "remind me at 3 pm to call Ana", true, &health)
            .await
            .expect("saved");
        let refused =
            try_handle_alarm_or_reminder(&daemon.state, "remind me at 3 pm to call Bo", true, &locked)
                .await
                .expect("refused");
        assert!(refused.text.starts_with("No reminder was set. "), "{}", refused.text);
        let refused = try_handle_alarm_or_reminder(&daemon.state, "wake me up at 5 am", true, &locked)
            .await
            .expect("refused");
        assert!(refused.text.starts_with("No alarm was set. "), "{}", refused.text);
        assert!(refused.local_only);
        let tasks = daemon
            .store
            .list_tasks(&TaskFilter::default())
            .await
            .expect("list tasks");
        let domain_of = |title: &str| tasks.iter().find(|t| t.title == title).map(|t| t.domain);
        assert_eq!(domain_of("Call ana"), Some(DomainTag::Health));
        assert_eq!(domain_of("Call bo"), None);

        // 3. Morning briefing includes personal tasks ONLY when `allow_vault` is true.
        let now = chrono::Utc::now();
        daemon
            .store
            .upsert_task(&TaskItem {
                id: uuid::Uuid::new_v4(),
                title: "Secret tax filing".to_owned(),
                notes: None,
                status: TaskStatus::Open,
                priority: 1,
                due_at: None,
                domain: DomainTag::Tasks,
                trust: TrustTaint::TrustedUser,
                source_ref: Some("local".to_owned()),
                created_at: now,
                updated_at: now,
            })
            .await
            .expect("seed task");

        let hh_brief = try_handle_briefing(&daemon.state, "Good morning", false, &origin)
            .await
            .expect("household briefing");
        assert_eq!(hh_brief.domains, BTreeSet::from([DomainTag::Public]));
        let hh_brief = hh_brief.text;
        assert!(hh_brief.starts_with("Good morning!"));
        assert!(
            !hh_brief.contains("open task") && !hh_brief.contains("Secret tax"),
            "Household briefing must never leak personal tasks: {hh_brief}"
        );

        let pers_brief = try_handle_briefing(&daemon.state, "Good morning", true, &origin)
            .await
            .expect("personal briefing");
        assert!(pers_brief.domains.contains(&DomainTag::Tasks));
        let pers_brief = pers_brief.text;
        assert!(
            pers_brief.contains("open tasks"),
            "Personal briefing should mention open tasks: {pers_brief}"
        );
    }
}
