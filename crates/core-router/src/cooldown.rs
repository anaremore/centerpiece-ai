//! Wall-clock cooldowns for cloud profiles that reached a usage or rate limit (Issue #12b).
//!
//! A limit message is reduced to structure the moment it is read: a [`CooldownKind`] and, when the
//! message names one, the time the limit resets. Nothing else of it is kept. The text itself can
//! quote the prompt, so it never reaches a log, an API response, the audit trail or the vault
//! (the *zero-echo* rule). Only [`CooldownRecord`]s, which hold a label, a kind and a time, are
//! persisted, encrypted, under [`CLOUD_COOLDOWNS_KEY`].

use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{
    DateTime, Datelike, Days, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc,
};
use core_store::SecretVaultStore;
use serde::{Deserialize, Serialize};

use crate::error::{RouterError, RouterResult};

/// Shortest cooldown, whatever a message says: a reset "now" or in the past still waits this long.
pub const MIN_COOLDOWN: Duration = Duration::from_secs(30);
/// Longest cooldown, whatever a message says.
pub const MAX_COOLDOWN: Duration = Duration::from_secs(14 * 24 * 60 * 60);
/// `SecretVaultStore` key of the persisted cooldowns.
pub const CLOUD_COOLDOWNS_KEY: &str = "cloud_cooldowns_v1";
/// Most records kept in the vault. Profiles are bounded too; this bounds a corrupt or forged entry.
const MAX_STORED_RECORDS: usize = 32;
/// Longest stored label (matches the CLI profile label rule).
const MAX_STORED_LABEL_LEN: usize = 64;
/// How much of a limit message is read for a reset time.
pub const MAX_HINT_INPUT_BYTES: usize = 8 * 1024;
/// Longest RFC 3339 timestamp looked at: `2026-12-05T11:00:00.123456789+01:00` is 35 bytes.
const MAX_TIMESTAMP_BYTES: usize = 40;
/// Largest relative duration a message is believed for, before clamping.
const MAX_PARSED_SECS: f64 = 366.0 * 24.0 * 60.0 * 60.0;

/// Why a profile is put aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CooldownKind {
    /// A rolling session window (Claude's and Codex's 5-hour limits).
    SessionWindow,
    /// A weekly (or longer) cap.
    WeeklyCap,
    /// A plain rate limit or quota (`429`, `RESOURCE_EXHAUSTED`, ...).
    RateLimited,
    /// The CLI is not signed in, or its sign-in was refused.
    AuthError,
}

impl CooldownKind {
    /// Wait used when the message names no reset time: `base * 2^strikes`, at most `cap`.
    const fn fallback(self) -> (Duration, Duration) {
        const MINUTE: u64 = 60;
        const HOUR: u64 = 60 * MINUTE;
        match self {
            Self::RateLimited => (Duration::from_secs(MINUTE), Duration::from_secs(HOUR)),
            Self::SessionWindow => (
                Duration::from_secs(30 * MINUTE),
                Duration::from_secs(5 * HOUR),
            ),
            Self::WeeklyCap => (
                Duration::from_secs(6 * HOUR),
                Duration::from_secs(7 * 24 * HOUR),
            ),
            Self::AuthError => (Duration::from_secs(5 * MINUTE), Duration::from_secs(HOUR)),
        }
    }
}

/// What a limit message said, reduced to structure. Holds none of its text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CooldownHint {
    pub kind: CooldownKind,
    /// When the message says the limit resets, if it says so.
    pub reset_at: Option<DateTime<Utc>>,
}

impl CooldownHint {
    #[must_use]
    pub const fn new(kind: CooldownKind) -> Self {
        Self {
            kind,
            reset_at: None,
        }
    }
}

/// One persisted cooldown. The only thing about a limit that is ever stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CooldownRecord {
    pub profile_label: String,
    pub kind: CooldownKind,
    pub until: DateTime<Utc>,
}

/// Where a profile stands, for `GET /api/v1/models/cloud`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileState {
    /// The profile the next turn starts with.
    Active,
    /// Usable, after the active one.
    Standby,
    /// Put aside until `cooldown_until`.
    Cooldown,
}

/// Sanitized health of one cloud profile: a label, a provider kind, a model name and a state.
/// No paths, credentials or CLI output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CloudProfileHealth {
    pub label: String,
    pub provider: &'static str,
    pub model: String,
    /// The pay-per-token API fallback (`allow_paid_api_fallback`).
    pub paid: bool,
    pub state: ProfileState,
    pub cooldown_until: Option<DateTime<Utc>>,
    pub kind: Option<CooldownKind>,
}

/// When a cooldown that starts `now` ends: the reset time the message named, or else a fallback
/// that doubles with each consecutive limit (`strikes`), or `fixed` if one is configured. Always
/// clamped to [`MIN_COOLDOWN`]..=[`MAX_COOLDOWN`].
#[must_use]
pub fn cooldown_until(
    hint: CooldownHint,
    now: DateTime<Utc>,
    strikes: u32,
    fixed: Option<Duration>,
) -> DateTime<Utc> {
    let wait = match hint.reset_at {
        Some(at) => (at - now).to_std().unwrap_or(Duration::ZERO),
        None => fixed.unwrap_or_else(|| {
            let (base, cap) = hint.kind.fallback();
            base.saturating_mul(1_u32 << strikes.min(16)).min(cap)
        }),
    };
    now + clamp_wait(wait)
}

fn clamp_wait(wait: Duration) -> chrono::Duration {
    let wait = wait.clamp(MIN_COOLDOWN, MAX_COOLDOWN);
    chrono::Duration::from_std(wait).unwrap_or_else(|_| chrono::Duration::seconds(30))
}

/// The latest end a stored record may have, relative to `now`.
#[must_use]
pub fn latest_allowed_until(now: DateTime<Utc>) -> DateTime<Utc> {
    now + clamp_wait(MAX_COOLDOWN)
}

// --- Parsing --------------------------------------------------------------------------------

/// Reads a CLI's limit message (stderr or a JSON error) into a [`CooldownHint`].
///
/// Understands, among others: Claude's `usage limit reached|<unix epoch>`, `resets 3pm`,
/// `resets Dec 5, 11am (America/New_York)`; Codex's `try again in 4 days 2 hours` and
/// `try again in 4h 12m`; Gemini's `retryDelay: "34s"` and `Please retry in 25.6s`; ISO-8601
/// timestamps and Unix epochs next to a `reset` or `retry` word. Clock times without a zone are
/// read in `local`, the zone the CLI prints in.
#[must_use]
pub fn parse_limit_hint(text: &str, now: DateTime<Utc>, local: FixedOffset) -> CooldownHint {
    // Limit messages are short; CLI output is not. Only the start is read, so the work stays
    // linear in a small bound whatever the CLI prints.
    let text = prefix(text, MAX_HINT_INPUT_BYTES);
    let lower = text.to_ascii_lowercase();
    let reset_at = parse_reset_at(text, &lower, now, local);
    let mentions = |needles: &[&str]| needles.iter().any(|needle| lower.contains(needle));
    let mut kind = if mentions(&["weekly", "per week", "7-day", "7 day", "this week"]) {
        CooldownKind::WeeklyCap
    } else if mentions(&[
        "5-hour",
        "5 hour",
        "5h limit",
        "session limit",
        "usage limit",
        "hit your limit",
        "limit reached",
        "limit will reset",
    ]) {
        CooldownKind::SessionWindow
    } else {
        CooldownKind::RateLimited
    };
    // Nothing that lasts more than a day is a session window.
    if kind == CooldownKind::SessionWindow
        && reset_at.is_some_and(|at| at - now > chrono::Duration::hours(24))
    {
        kind = CooldownKind::WeeklyCap;
    }
    CooldownHint { kind, reset_at }
}

/// The local zone's current offset, for [`parse_limit_hint`].
#[must_use]
pub fn local_offset() -> FixedOffset {
    *chrono::Local::now().offset()
}

/// Reads an HTTP `Retry-After` value: delta-seconds or an HTTP-date.
#[must_use]
pub fn parse_retry_after(value: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        let secs = value
            .parse::<u64>()
            .unwrap_or(u64::MAX)
            .min(MAX_PARSED_SECS as u64);
        return Some(now + chrono::Duration::seconds(i64::try_from(secs).ok()?));
    }
    DateTime::parse_from_rfc2822(value)
        .ok()
        .map(|at| at.with_timezone(&Utc))
}

/// Reads a `Retry-After` (or `retry-after-ms`) header from a rate-limited HTTP response.
#[must_use]
pub fn retry_after_from_headers(
    headers: &reqwest::header::HeaderMap,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    if let Some(at) = header("retry-after").and_then(|value| parse_retry_after(value, now)) {
        return Some(at);
    }
    let millis = header("retry-after-ms")?.trim().parse::<f64>().ok()?;
    seconds_from(now, millis / 1000.0)
}

/// At most `max` bytes of `text`, cut on a character boundary.
fn prefix(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn seconds_from(now: DateTime<Utc>, secs: f64) -> Option<DateTime<Utc>> {
    if !secs.is_finite() || secs < 0.0 {
        return None;
    }
    let millis = (secs.min(MAX_PARSED_SECS) * 1000.0).round() as i64;
    Some(now + chrono::Duration::milliseconds(millis))
}

fn parse_reset_at(
    text: &str,
    lower: &str,
    now: DateTime<Utc>,
    local: FixedOffset,
) -> Option<DateTime<Utc>> {
    claude_pipe_epoch(lower)
        .or_else(|| relative(lower, now))
        .or_else(|| iso_8601(text))
        .or_else(|| clock_time(text, lower, now, local))
        .or_else(|| contextual_epoch(lower, now))
}

/// Claude Code's old `Claude AI usage limit reached|1767225600`.
fn claude_pipe_epoch(lower: &str) -> Option<DateTime<Utc>> {
    let at = lower.find("limit reached|")? + "limit reached|".len();
    let digits: String = lower[at..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    epoch(&digits)
}

fn epoch(digits: &str) -> Option<DateTime<Utc>> {
    let value: i64 = digits.parse().ok()?;
    match digits.len() {
        9 | 10 => DateTime::from_timestamp(value, 0),
        12 | 13 => DateTime::from_timestamp_millis(value),
        _ => None,
    }
}

/// A Unix epoch in a message that talks about a reset or retry: `"resetsAt": 1767225600`.
fn contextual_epoch(lower: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    if !["reset", "retry", "until", "available"]
        .iter()
        .any(|word| lower.contains(word))
    {
        return None;
    }
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let word_ends = i == bytes.len() || !bytes[i].is_ascii_alphanumeric();
            if word_ends {
                // Only a time near now is believed: a token count or an id is not a reset time.
                if let Some(at) = epoch(&lower[start..i]) {
                    let near = at > now - chrono::Duration::days(1)
                        && at < now + chrono::Duration::days(31);
                    if near {
                        return Some(at);
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

/// `try again in 4h 12m`, `resets in 2 hours`, `retry after 30 seconds`, `"retryDelay": "34s"`.
fn relative(lower: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    const KEYWORDS: [&str; 5] = ["in ", "after ", "retrydelay", "retry_delay", "retry-after"];
    for keyword in KEYWORDS {
        for (at, _) in lower.match_indices(keyword) {
            // `in ` must be a word of its own (not the end of `within ` or `login `).
            if keyword == "in " && at > 0 && lower.as_bytes()[at - 1].is_ascii_alphanumeric() {
                continue;
            }
            let rest = lower[at + keyword.len()..]
                .trim_start_matches(['"', '\'', ':', '='])
                .trim_start();
            if let Some(secs) = duration_secs(rest) {
                return seconds_from(now, secs);
            }
        }
    }
    None
}

/// `4 days 2 hours`, `4h12m`, `25.6s`, `1 hour and 5 minutes`. `None` unless it starts with one.
fn duration_secs(text: &str) -> Option<f64> {
    let mut rest = text;
    let mut total = 0.0;
    let mut parts = 0;
    loop {
        let trimmed = rest.trim_start_matches([' ', ',']);
        let trimmed = if parts > 0 {
            trimmed.strip_prefix("and ").unwrap_or(trimmed)
        } else {
            trimmed
        };
        let number_len = trimmed
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(trimmed.len());
        if number_len == 0 {
            break;
        }
        let Ok(number) = trimmed[..number_len].parse::<f64>() else {
            break;
        };
        let after = trimmed[number_len..].trim_start();
        let unit_len = after
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(after.len());
        let factor = match &after[..unit_len] {
            "w" | "wk" | "wks" | "week" | "weeks" => 7.0 * 86_400.0,
            "d" | "day" | "days" => 86_400.0,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3_600.0,
            "m" | "min" | "mins" | "minute" | "minutes" => 60.0,
            "s" | "sec" | "secs" | "second" | "seconds" => 1.0,
            "ms" | "millisecond" | "milliseconds" => 0.001,
            _ => break,
        };
        total += number * factor;
        parts += 1;
        rest = &after[unit_len..];
    }
    (parts > 0 && total.is_finite()).then(|| total.min(MAX_PARSED_SECS))
}

/// The first ISO-8601 / RFC 3339 timestamp: `2026-12-05T11:00:00Z`, `2026-12-05T11:00:00+01:00`,
/// or without an offset (read as UTC).
fn iso_8601(text: &str) -> Option<DateTime<Utc>> {
    let bytes = text.as_bytes();
    let digit = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_digit);
    for start in 0..bytes.len() {
        let looks_like_date = (0..4).all(|k| digit(start + k))
            && bytes.get(start + 4) == Some(&b'-')
            && digit(start + 5)
            && digit(start + 6)
            && bytes.get(start + 7) == Some(&b'-')
            && matches!(bytes.get(start + 10), Some(b'T' | b't' | b' '));
        if !looks_like_date || (start > 0 && bytes[start - 1].is_ascii_alphanumeric()) {
            continue;
        }
        let limit = (start + MAX_TIMESTAMP_BYTES).min(bytes.len());
        let end = (start..limit)
            .find(|&i| {
                let b = bytes[i];
                !(b.is_ascii_digit() || b"-:.+TtZz".contains(&b) || (i == start + 10 && b == b' '))
            })
            .unwrap_or(limit);
        if !text.is_char_boundary(end) {
            continue;
        }
        let candidate = text[start..end].replacen(' ', "T", 1);
        if let Ok(at) = DateTime::parse_from_rfc3339(&candidate) {
            return Some(at.with_timezone(&Utc));
        }
        for format in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M"] {
            if let Ok(naive) = NaiveDateTime::parse_from_str(&candidate, format) {
                return Some(naive.and_utc());
            }
        }
    }
    None
}

/// `resets 3pm`, `resets 11:30am`, `resets at 15:00`, `resets Dec 5, 11am (America/New_York)`,
/// `try again at 3:42 PM`.
fn clock_time(
    text: &str,
    lower: &str,
    now: DateTime<Utc>,
    local: FixedOffset,
) -> Option<DateTime<Utc>> {
    const KEYWORDS: [&str; 6] = [
        "resets at ",
        "reset at ",
        "resets ",
        "try again at ",
        "available again at ",
        "retry at ",
    ];
    for keyword in KEYWORDS {
        for (at, _) in lower.match_indices(keyword) {
            let start = at + keyword.len();
            if let Some(found) = clock_after(&text[start..], &lower[start..], now, local) {
                return Some(found);
            }
        }
    }
    None
}

fn clock_after(
    text: &str,
    lower: &str,
    now: DateTime<Utc>,
    local: FixedOffset,
) -> Option<DateTime<Utc>> {
    let mut rest = lower.trim_start();
    rest = rest.strip_prefix("on ").unwrap_or(rest);
    let month_day = month_day(&mut rest);
    rest = rest.trim_start_matches([',', ' ']);
    rest = rest.strip_prefix("at ").unwrap_or(rest).trim_start();
    let (time, after_time) = time_of_day(rest)?;
    // The zone, if named in parentheses right after: read from the original text, whose case
    // `chrono-tz` needs. Lowercasing keeps byte offsets, so the slices line up.
    let consumed = lower.len() - after_time.len();
    let tail = text[consumed..].trim_start();
    let zone = tail
        .strip_prefix('(')
        .and_then(|inner| inner.split(')').next())
        .map(str::trim);
    match zone {
        Some(name) if name.eq_ignore_ascii_case("utc") || name.eq_ignore_ascii_case("gmt") => {
            resolve(&Utc, now, month_day, time)
        }
        Some(name) => match chrono_tz::Tz::from_str(name) {
            Ok(tz) => resolve(&tz, now, month_day, time),
            Err(_) => resolve(&local, now, month_day, time),
        },
        None => resolve(&local, now, month_day, time),
    }
}

/// `dec 5`, `december 5th`. Advances `rest` past it.
fn month_day(rest: &mut &str) -> Option<(u32, u32)> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let word_len = rest
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(rest.len());
    let word = &rest[..word_len];
    let month = MONTHS
        .iter()
        .position(|m| word.len() >= 3 && m.starts_with(&word[..3]) && month_name_ok(word))?;
    let after = rest[word_len..].trim_start_matches(['.', ' ']);
    let day_len = after
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(after.len());
    let day: u32 = after[..day_len].parse().ok()?;
    if !(1..=31).contains(&day) {
        return None;
    }
    let mut remaining = &after[day_len..];
    for suffix in ["st", "nd", "rd", "th"] {
        if let Some(stripped) = remaining.strip_prefix(suffix) {
            remaining = stripped;
            break;
        }
    }
    *rest = remaining;
    Some((u32::try_from(month).ok()? + 1, day))
}

/// A month's short or full English name, or `sept`.
fn month_name_ok(word: &str) -> bool {
    const FULL: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    word.len() == 3 || word == "sept" || FULL.contains(&word)
}

/// `3pm`, `3 pm`, `11:30am`, `15:00`. Returns the time and what follows it.
fn time_of_day(rest: &str) -> Option<(NaiveTime, &str)> {
    let hour_len = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if !(1..=2).contains(&hour_len) {
        return None;
    }
    let mut hour: u32 = rest[..hour_len].parse().ok()?;
    let mut after = &rest[hour_len..];
    let mut minute = 0;
    let mut has_minutes = false;
    if let Some(stripped) = after.strip_prefix(':') {
        let minute_len = stripped
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(stripped.len());
        if minute_len != 2 {
            return None;
        }
        minute = stripped[..2].parse().ok()?;
        after = &stripped[2..];
        has_minutes = true;
    }
    let spaced = after.trim_start();
    let meridiem = ["am", "a.m.", "pm", "p.m."]
        .iter()
        .find(|m| spaced.starts_with(*m) && !followed_by_letter(spaced, m.len()));
    if let Some(meridiem) = meridiem {
        if !(1..=12).contains(&hour) {
            return None;
        }
        let pm = meridiem.starts_with('p');
        hour = match (hour, pm) {
            (12, false) => 0,
            (12, true) => 12,
            (h, true) => h + 12,
            (h, false) => h,
        };
        after = &spaced[meridiem.len()..];
    } else if !has_minutes {
        // A bare number is not a time of day.
        return None;
    }
    Some((NaiveTime::from_hms_opt(hour, minute, 0)?, after))
}

fn followed_by_letter(text: &str, at: usize) -> bool {
    text.as_bytes().get(at).is_some_and(u8::is_ascii_alphabetic)
}

/// The next such moment in `tz`: today or tomorrow for a bare time, this year or next for a date.
fn resolve<Tz: TimeZone>(
    tz: &Tz,
    now: DateTime<Utc>,
    month_day: Option<(u32, u32)>,
    time: NaiveTime,
) -> Option<DateTime<Utc>> {
    let today = now.with_timezone(tz).date_naive();
    let at = |date: NaiveDate| {
        tz.from_local_datetime(&date.and_time(time))
            .earliest()
            .map(|local| local.with_timezone(&Utc))
    };
    match month_day {
        None => {
            let candidate = at(today)?;
            if candidate > now {
                Some(candidate)
            } else {
                at(today.checked_add_days(Days::new(1))?)
            }
        }
        Some((month, day)) => {
            let this_year = NaiveDate::from_ymd_opt(today.year(), month, day).and_then(at);
            match this_year {
                Some(candidate) if candidate > now - chrono::Duration::days(1) => Some(candidate),
                _ => NaiveDate::from_ymd_opt(today.year() + 1, month, day).and_then(at),
            }
        }
    }
}

// --- Persistence ----------------------------------------------------------------------------

/// Where active cooldowns are kept across restarts.
#[async_trait]
pub trait CooldownStore: Send + Sync {
    async fn load(&self) -> RouterResult<Vec<CooldownRecord>>;
    async fn save(&self, records: &[CooldownRecord]) -> RouterResult<()>;
}

/// [`CooldownStore`] in the encrypted `SecretVaultStore`, under [`CLOUD_COOLDOWNS_KEY`].
pub struct VaultCooldownStore<S: ?Sized> {
    vault: Arc<S>,
}

impl<S: SecretVaultStore + ?Sized> VaultCooldownStore<S> {
    #[must_use]
    pub const fn new(vault: Arc<S>) -> Self {
        Self { vault }
    }
}

#[async_trait]
impl<S: SecretVaultStore + ?Sized> CooldownStore for VaultCooldownStore<S> {
    /// A record that cannot be read is dropped, never an error: losing a cooldown costs one
    /// more limit message, while failing would stop the cloud model altogether.
    async fn load(&self) -> RouterResult<Vec<CooldownRecord>> {
        let Some(bytes) = self.vault.get_secret(CLOUD_COOLDOWNS_KEY).await? else {
            return Ok(Vec::new());
        };
        let records: Vec<CooldownRecord> = match serde_json::from_slice(&bytes) {
            Ok(records) => records,
            Err(_) => {
                tracing::warn!("stored cloud cooldowns are unreadable; starting without them");
                return Ok(Vec::new());
            }
        };
        Ok(records
            .into_iter()
            .filter(|record| record.profile_label.len() <= MAX_STORED_LABEL_LEN)
            .take(MAX_STORED_RECORDS)
            .collect())
    }

    async fn save(&self, records: &[CooldownRecord]) -> RouterResult<()> {
        let records = &records[..records.len().min(MAX_STORED_RECORDS)];
        let json = serde_json::to_vec(records)
            .map_err(|err| RouterError::Serialization(err.to_string()))?;
        self.vault.put_secret(CLOUD_COOLDOWNS_KEY, &json).await?;
        Ok(())
    }
}

/// [`CooldownStore`] in memory, for tests and for a router without a vault.
#[derive(Default)]
pub struct MemoryCooldownStore {
    records: Mutex<Vec<CooldownRecord>>,
}

impl MemoryCooldownStore {
    /// What was saved last.
    #[must_use]
    pub fn saved(&self) -> Vec<CooldownRecord> {
        self.records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl CooldownStore for MemoryCooldownStore {
    async fn load(&self) -> RouterResult<Vec<CooldownRecord>> {
        Ok(self.saved())
    }

    async fn save(&self, records: &[CooldownRecord]) -> RouterResult<()> {
        *self
            .records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = records.to_vec();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Thursday 2026-12-03 18:00:00 UTC.
    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 3, 18, 0, 0).unwrap()
    }

    fn utc() -> FixedOffset {
        FixedOffset::east_opt(0).unwrap()
    }

    fn hint(text: &str) -> CooldownHint {
        parse_limit_hint(text, now(), utc())
    }

    fn at(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, mi, s).unwrap()
    }

    #[test]
    fn claude_formats() {
        use CooldownKind::{SessionWindow, WeeklyCap};
        // The old pipe-delimited epoch.
        let h = hint("Claude AI usage limit reached|1796356800");
        assert_eq!(h.reset_at, DateTime::from_timestamp(1_796_356_800, 0));
        // A bare clock time is the next such time.
        let h = hint("5-hour limit reached \u{2219} resets 9pm");
        assert_eq!(
            (h.kind, h.reset_at),
            (SessionWindow, Some(at(2026, 12, 3, 21, 0, 0)))
        );
        let h = hint("You've hit your limit \u{b7} resets 3pm");
        assert_eq!(
            h.reset_at,
            Some(at(2026, 12, 4, 15, 0, 0)),
            "3pm has passed today"
        );
        let h = hint("You've hit your limit \u{b7} resets 11:30am");
        assert_eq!(h.reset_at, Some(at(2026, 12, 4, 11, 30, 0)));
        // A date, and a named zone.
        let h = hint("Weekly limit reached \u{2219} resets Dec 5, 11am");
        assert_eq!(
            (h.kind, h.reset_at),
            (WeeklyCap, Some(at(2026, 12, 5, 11, 0, 0)))
        );
        let h = hint("You've hit your limit \u{b7} resets Dec 5 at 11am (America/New_York)");
        assert_eq!(h.reset_at, Some(at(2026, 12, 5, 16, 0, 0)));
        let h = hint("limit reached, resets 7pm (Europe/Berlin)");
        assert_eq!(h.reset_at, Some(at(2026, 12, 4, 18, 0, 0)));
        // A date already past this year is next year's.
        let h = hint("usage limit reached; resets Jan 2, 9am");
        assert_eq!(h.reset_at, Some(at(2027, 1, 2, 9, 0, 0)));
        // A session limit that lasts days is a weekly cap.
        assert_eq!(
            hint("usage limit reached, resets Dec 10, 1pm").kind,
            WeeklyCap
        );
    }

    #[test]
    fn codex_and_gemini_formats() {
        use CooldownKind::{RateLimited, SessionWindow, WeeklyCap};
        let h = hint("You've hit your usage limit. Try again in 4h 12m.");
        assert_eq!(
            (h.kind, h.reset_at),
            (SessionWindow, Some(now() + chrono::Duration::minutes(252)))
        );
        let h = hint(
            "You've hit your usage limit. Upgrade to Pro or try again in 4 days 2 hours 5 minutes.",
        );
        assert_eq!(h.kind, WeeklyCap);
        assert_eq!(
            h.reset_at,
            Some(now() + chrono::Duration::minutes(4 * 24 * 60 + 2 * 60 + 5))
        );
        let h = hint("Try again in 1 hour and 30 minutes");
        assert_eq!(h.reset_at, Some(now() + chrono::Duration::minutes(90)));
        let h = hint("try again at 3:42 PM");
        assert_eq!(h.reset_at, Some(at(2026, 12, 4, 15, 42, 0)));
        // Gemini: the RetryInfo JSON and the human wording.
        let h = hint(
            r#"{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"34s"}]}}"#,
        );
        assert_eq!(
            (h.kind, h.reset_at),
            (RateLimited, Some(now() + chrono::Duration::seconds(34)))
        );
        let h = hint("Quota exceeded. Please retry in 25.6s.");
        assert_eq!(
            h.reset_at,
            Some(now() + chrono::Duration::milliseconds(25_600))
        );
        let h = hint("[API Error: 429 RESOURCE_EXHAUSTED: Quota exceeded]");
        assert_eq!((h.kind, h.reset_at), (RateLimited, None));
    }

    #[test]
    fn timestamps_and_epochs() {
        let h = hint(r#"{"error":"rate_limit","resets_at":"2026-12-05T11:00:00Z"}"#);
        assert_eq!(h.reset_at, Some(at(2026, 12, 5, 11, 0, 0)));
        let h = hint("limit resets 2026-12-05T11:00:00+01:00");
        assert_eq!(h.reset_at, Some(at(2026, 12, 5, 10, 0, 0)));
        let h = hint("retry after 2026-12-04 06:30:00");
        assert_eq!(h.reset_at, Some(at(2026, 12, 4, 6, 30, 0)));
        // 2026-12-04T18:00:00Z, in seconds and in milliseconds.
        let h = hint(r#"{"type":"rate_limit","resetsAt":1796407200}"#);
        assert_eq!(h.reset_at, Some(at(2026, 12, 4, 18, 0, 0)));
        let h = hint(r#"{"resetsAt":1796407200000}"#);
        assert_eq!(h.reset_at, Some(at(2026, 12, 4, 18, 0, 0)));
        // Numbers that are not reset times are not believed.
        assert_eq!(hint("rate limited after 1234567890 tokens").reset_at, None);
        assert_eq!(hint("used 14290 tokens; retry later").reset_at, None);
        assert_eq!(hint("retry: request 1234567890 failed").reset_at, None);
        assert_eq!(hint("signed in within 5 regions").reset_at, None);
        assert_eq!(hint("line 429: rate limit").reset_at, None);
    }

    #[test]
    fn retry_after_headers() {
        assert_eq!(
            parse_retry_after("120", now()),
            Some(now() + chrono::Duration::seconds(120))
        );
        assert_eq!(
            parse_retry_after("Fri, 04 Dec 2026 07:28:00 GMT", now()),
            Some(at(2026, 12, 4, 7, 28, 0))
        );
        assert_eq!(parse_retry_after("soon", now()), None);
        assert_eq!(parse_retry_after("-5", now()), None);
        // An absurd delta is believed only up to a year, and then clamped like everything else.
        let far = parse_retry_after("999999999999999999999", now()).expect("digits");
        assert!(far <= now() + chrono::Duration::days(367));

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("retry-after-ms", "1500".parse().unwrap());
        assert_eq!(
            retry_after_from_headers(&headers, now()),
            Some(now() + chrono::Duration::milliseconds(1500))
        );
        headers.insert("retry-after", "7".parse().unwrap());
        assert_eq!(
            retry_after_from_headers(&headers, now()),
            Some(now() + chrono::Duration::seconds(7))
        );
    }

    #[test]
    fn cooldowns_are_clamped_and_back_off() {
        let limited = CooldownHint::new(CooldownKind::RateLimited);
        // A reset in the past, now, or in two seconds still waits the minimum.
        for reset in [
            now() - chrono::Duration::days(300),
            now(),
            now() + chrono::Duration::seconds(2),
        ] {
            let hint = CooldownHint {
                reset_at: Some(reset),
                ..limited
            };
            assert_eq!(
                cooldown_until(hint, now(), 0, None),
                now() + chrono::Duration::seconds(30)
            );
        }
        // A reset a year away waits the maximum.
        let hint = CooldownHint {
            reset_at: Some(now() + chrono::Duration::days(365)),
            ..limited
        };
        assert_eq!(
            cooldown_until(hint, now(), 0, None),
            now() + chrono::Duration::days(14)
        );
        // A reset time in range is used as it is.
        let hint = CooldownHint {
            reset_at: Some(now() + chrono::Duration::hours(3)),
            ..limited
        };
        assert_eq!(
            cooldown_until(hint, now(), 5, None),
            now() + chrono::Duration::hours(3)
        );
        // Without one: doubling per strike, up to the kind's cap.
        let waits: Vec<i64> = (0..8)
            .map(|strikes| (cooldown_until(limited, now(), strikes, None) - now()).num_seconds())
            .collect();
        assert_eq!(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600]);
        let weekly = CooldownHint::new(CooldownKind::WeeklyCap);
        assert_eq!(
            cooldown_until(weekly, now(), 30, None),
            now() + chrono::Duration::days(7)
        );
        // A fixed fallback is still clamped.
        assert_eq!(
            cooldown_until(limited, now(), 0, Some(Duration::from_secs(1))),
            now() + chrono::Duration::seconds(30)
        );
        assert_eq!(
            latest_allowed_until(now()),
            now() + chrono::Duration::days(14)
        );
    }

    #[test]
    fn hostile_text_never_panics_and_yields_only_structure() {
        for text in [
            "",
            "resets ",
            "resets 99pm",
            "resets 25:61",
            "resets Feb 30, 3pm",
            "resets Foo 3, 3pm (Not/AZone)",
            "try again in ",
            "try again in 1e400h",
            "in 99999999999999999999999 days",
            "resets \u{1F600}\u{1F600}",
            "2026-13-45T99:99:99Z reset",
            "limit reached|99999999999999999999",
            "\u{0}\u{0}\u{0}reset",
        ] {
            let hint = hint(text);
            if let Some(at) = hint.reset_at {
                assert!(at.year() >= 1970, "{text:?}");
            }
        }
    }

    #[test]
    fn huge_or_adversarial_output_is_read_in_bounded_time() {
        let hostile = "1111-11-11T:".repeat(1024 * 1024 / 12);
        let started = std::time::Instant::now();
        let hint = parse_limit_hint(&hostile, now(), utc());
        let elapsed = started.elapsed();
        assert_eq!(hint.reset_at, None);
        assert!(elapsed < std::time::Duration::from_millis(50), "{elapsed:?}");
        // Even on the whole 1 MiB, the timestamp scan alone stays linear.
        let started = std::time::Instant::now();
        assert_eq!(iso_8601(&hostile), None);
        let elapsed = started.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");
        // The cap cuts on a character boundary, and a reset time early on still counts.
        let long = format!("usage limit, try again in 2h {}", "\u{e9}".repeat(10_000));
        assert_eq!(hint_of(&long), Some(now() + chrono::Duration::hours(2)));
        // A reset time beyond the first 8 KiB is not looked for.
        let late = format!("{} try again in 2h", "x".repeat(MAX_HINT_INPUT_BYTES));
        assert_eq!(hint_of(&late), None);
    }

    fn hint_of(text: &str) -> Option<DateTime<Utc>> {
        parse_limit_hint(text, now(), utc()).reset_at
    }

    #[tokio::test]
    async fn the_vault_store_keeps_only_structure_and_tolerates_garbage() {
        use core_store::{SqliteStore, StoreKey};
        let dir = tempfile::TempDir::new().expect("dir");
        let vault = Arc::new(
            SqliteStore::open(dir.path().join("v.db"), StoreKey::from_bytes([3; 32])).expect("db"),
        );
        let store = VaultCooldownStore::new(Arc::clone(&vault));
        assert!(store.load().await.expect("empty").is_empty());
        let record = CooldownRecord {
            profile_label: "claude-1".to_owned(),
            kind: CooldownKind::WeeklyCap,
            until: now(),
        };
        store
            .save(std::slice::from_ref(&record))
            .await
            .expect("save");
        assert_eq!(store.load().await.expect("load"), std::slice::from_ref(&record));
        let raw = vault
            .get_secret(CLOUD_COOLDOWNS_KEY)
            .await
            .expect("get")
            .expect("set");
        let value: serde_json::Value = serde_json::from_slice(&raw).expect("json");
        assert_eq!(
            value,
            serde_json::json!([{"profile_label": "claude-1", "kind": "weekly_cap", "until": "2026-12-03T18:00:00Z"}])
        );

        vault
            .put_secret(CLOUD_COOLDOWNS_KEY, b"{not json")
            .await
            .expect("put");
        assert!(store.load().await.expect("garbage is dropped").is_empty());
        let extra = br#"[{"profile_label":"a","kind":"rate_limited","until":"2026-12-03T18:00:00Z","raw":"x"}]"#;
        vault
            .put_secret(CLOUD_COOLDOWNS_KEY, extra)
            .await
            .expect("put");
        assert!(store
            .load()
            .await
            .expect("unknown fields are refused")
            .is_empty());
    }
}
