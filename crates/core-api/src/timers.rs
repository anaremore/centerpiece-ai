//! Local named timers engine shared by both Chat and Voice satellites.
//!
//! - Bounded to [`MAX_ACTIVE_TIMERS`] concurrent timers in memory.
//! - Zero-LLM instant parsing for common timer commands (`"Set a pasta timer for 8 minutes"`,
//!   `"How much time is left on my timer?"`, `"Cancel the pasta timer"`, `"Cancel all timers"`).
//! - When a timer set from a voice satellite expires, fires an announcement (chime + Piper TTS)
//!   directly on the originating satellite.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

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

struct ActiveTimer {
    id: Uuid,
    label: String,
    total: Duration,
    fire_at: Instant,
    abort: AbortHandle,
}

/// Public snapshot of one active timer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTimerView {
    pub id: Uuid,
    pub label: String,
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
            total: duration,
            fire_at,
            abort: handle.abort_handle(),
        });

        Ok(ActiveTimerView {
            id,
            label: clean_label,
            remaining_secs: secs,
            total_secs: secs,
        })
    }

    /// Lists all active timers, soonest first.
    #[must_use]
    pub fn list(&self) -> Vec<ActiveTimerView> {
        let now = Instant::now();
        let guard = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<ActiveTimerView> = guard
            .iter()
            .map(|t| ActiveTimerView {
                id: t.id,
                label: t.label.clone(),
                remaining_secs: t.fire_at.saturating_duration_since(now).as_secs(),
                total_secs: t.total.as_secs(),
            })
            .collect();
        out.sort_by_key(|t| t.remaining_secs);
        out
    }

    /// Cancels timers matching `label` (or all if `all` is true, or the soonest timer when
    /// `label` is `None`). Returns the labels of cancelled timers.
    pub fn cancel(&self, label: Option<&str>, all: bool) -> Vec<String> {
        let mut guard = self.timers.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_empty() {
            return Vec::new();
        }
        if all {
            return guard
                .drain(..)
                .map(|t| {
                    t.abort.abort();
                    t.label
                })
                .collect();
        }
        if let Some(wanted) = label.map(str::trim).filter(|s| !s.is_empty()) {
            let wanted_low = wanted.to_ascii_lowercase();
            let mut removed = Vec::new();
            let mut kept = Vec::with_capacity(guard.len());
            for t in guard.drain(..) {
                let low = t.label.to_ascii_lowercase();
                if low == wanted_low || low.contains(&wanted_low) {
                    t.abort.abort();
                    removed.push(t.label);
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
            let removed = guard.remove(idx);
            removed.abort.abort();
            vec![removed.label]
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
    let low = low
        .strip_prefix("please ")
        .unwrap_or(&low)
        .strip_suffix(" please")
        .unwrap_or(&low)
        .trim();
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

fn word_to_u64(word: &str) -> Option<u64> {
    if let Ok(n) = word.parse::<u64>() {
        return Some(n);
    }
    match word {
        "a" | "an" | "one" => Some(1),
        "two" => Some(2),
        "three" => Some(3),
        "four" => Some(4),
        "five" => Some(5),
        "six" => Some(6),
        "seven" => Some(7),
        "eight" => Some(8),
        "nine" => Some(9),
        "ten" => Some(10),
        "eleven" => Some(11),
        "twelve" => Some(12),
        "fifteen" => Some(15),
        "twenty" => Some(20),
        "thirty" => Some(30),
        "forty" => Some(40),
        "forty-five" => Some(45),
        "fifty" => Some(50),
        "sixty" => Some(60),
        "ninety" => Some(90),
        _ => None,
    }
}

fn unit_multiplier(word: &str) -> Option<u64> {
    match word.trim_end_matches([',', '.']) {
        "second" | "seconds" | "sec" | "secs" | "s" => Some(1),
        "minute" | "minutes" | "min" | "mins" | "m" => Some(60),
        "hour" | "hours" | "hr" | "hrs" | "h" => Some(3600),
        _ => None,
    }
}

fn parse_duration(low: &str) -> Option<Duration> {
    let tokens: Vec<&str> = low
        .split(|c: char| c.is_whitespace() || c == '-')
        .filter(|s| !s.is_empty())
        .collect();
    let mut total_secs: u64 = 0;
    let mut i = 0;
    while i + 1 < tokens.len() {
        if let (Some(n), Some(mult)) = (word_to_u64(tokens[i]), unit_multiplier(tokens[i + 1])) {
            total_secs = total_secs.saturating_add(n.saturating_mul(mult));
            i += 2;
            continue;
        }
        i += 1;
    }
    if total_secs == 0 {
        return None;
    }
    Some(Duration::from_secs(total_secs))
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
        let has_unit = after_verb
            .split(|c: char| c.is_whitespace() || c == '-')
            .any(|w| unit_multiplier(w).is_some() || word_to_u64(w).is_some());
        if !has_unit && is_meaningful_label(after_verb) {
            return Some(after_verb.to_owned());
        }
    }
    // Pattern B: "set a 5 minute timer called pasta" / "named pasta"
    for kw in [" called ", " named ", " labeled "] {
        if let Some((_, tail)) = low.split_once(kw) {
            let clean = tail.trim();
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
) -> Option<String> {
    let cmd = parse_timer_command(utterance)?;
    match cmd {
        TimerCommand::Set { label, duration } => {
            let spoken_dur = format_duration_spoken(duration.as_secs());
            let sat_mgr = state.satellites.clone();
            let sat_target = satellite_id.clone();
            let had_custom_label = label.is_some();
            match state.timers.set_timer(label, duration, move |done_label| {
                info!(label = %done_label, satellite = ?sat_target, "local timer expired");
                if let Some(id) = sat_target {
                    let msg = format!("Time's up! Your {done_label} timer is done.");
                    sat_mgr.announce(&id, msg);
                }
            }) {
                Ok(view) => {
                    if had_custom_label {
                        Some(format!("Set a {} timer for {spoken_dur}.", view.label))
                    } else {
                        Some(format!("Timer set for {spoken_dur}."))
                    }
                }
                Err(msg) => Some(msg),
            }
        }
        TimerCommand::Status { label } => {
            let timers = state.timers.list();
            if timers.is_empty() {
                return Some("You don't have any timers running.".to_owned());
            }
            if let Some(wanted) = label {
                let wanted_low = wanted.to_ascii_lowercase();
                if let Some(t) = timers
                    .iter()
                    .find(|t| t.label.to_ascii_lowercase().contains(&wanted_low))
                {
                    return Some(format!(
                        "You have {} left on your {} timer.",
                        format_duration_spoken(t.remaining_secs),
                        t.label
                    ));
                }
                return Some(format!("I couldn't find a {wanted} timer."));
            }
            if timers.len() == 1 {
                let t = &timers[0];
                Some(format!(
                    "You have {} left on your {} timer.",
                    format_duration_spoken(t.remaining_secs),
                    t.label
                ))
            } else {
                let parts: Vec<String> = timers
                    .iter()
                    .map(|t| {
                        format!(
                            "{} with {} left",
                            t.label,
                            format_duration_spoken(t.remaining_secs)
                        )
                    })
                    .collect();
                Some(format!("You have {} timers: {}.", timers.len(), parts.join(", ")))
            }
        }
        TimerCommand::Cancel { label, all } => {
            let cancelled = state.timers.cancel(label.as_deref(), all);
            if cancelled.is_empty() {
                if let Some(wanted) = label {
                    Some(format!("I couldn't find a {wanted} timer to cancel."))
                } else {
                    Some("You don't have any timers running.".to_owned())
                }
            } else if cancelled.len() == 1 {
                Some(format!("Cancelled your {} timer.", cancelled[0]))
            } else {
                Some(format!("Cancelled {} timers.", cancelled.len()))
            }
        }
    }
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

    #[tokio::test]
    async fn timer_registry_sets_lists_cancels_and_fires() {
        let reg = TimerRegistry::default();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let view = reg
            .set_timer(Some("tea".to_owned()), Duration::from_secs(1), move |lbl| {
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

        reg.set_timer(Some("pasta".to_owned()), Duration::from_secs(300), |_| {})
            .expect("set pasta");
        let cancelled = reg.cancel(Some("pasta"), false);
        assert_eq!(cancelled, vec!["pasta".to_owned()]);
        assert!(reg.list().is_empty());
    }
}
