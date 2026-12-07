//! Issue #63a (`ADR-040`): the zero-PII usage ledger (`usage_events`).
//!
//! One row per model call (and per reflex turn): which lane answered it, with which configured
//! profile label and model, how many tokens it took and what it cost. Deliberately no thread id,
//! message id, domains or text: the ledger can say how much was used, never what about. It is
//! append-only and survives `forget_since`, so that a paired device cannot reset the monthly cloud
//! budget with "Forget the last hour".

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Longest `provider_kind`, `profile_label` or `model` stored. Longer values are cut.
pub const MAX_USAGE_LABEL_CHARS: usize = 128;
/// Stored instead of a label that does not look like a configured label (a path, say).
pub const UNKNOWN_USAGE_LABEL: &str = "unknown";
/// Most rows `recent_failovers` returns.
pub const MAX_RECENT_FAILOVERS: usize = 20;
/// Most buckets a summary may ask for.
pub const MAX_USAGE_BUCKETS: i64 = 400;

/// Which kind of backend answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageLane {
    /// A deterministic reflex (Issue #56): no model ran.
    Reflex,
    /// The local model.
    Local,
    /// A subscription CLI (flat rate).
    CloudCli,
    /// A pay-per-token cloud API (BYOK, or the opt-in paid fallback).
    CloudApi,
}

impl UsageLane {
    pub const ALL: [Self; 4] = [Self::Reflex, Self::Local, Self::CloudCli, Self::CloudApi];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reflex => "reflex",
            Self::Local => "local",
            Self::CloudCli => "cloud_cli",
            Self::CloudApi => "cloud_api",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|lane| lane.as_str() == value)
    }
}

/// Where the turn came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageSurface {
    Full,
    Quick,
    /// Scheduled jobs and unattended upkeep.
    Background,
}

impl UsageSurface {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Quick => "quick",
            Self::Background => "background",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        [Self::Full, Self::Quick, Self::Background]
            .into_iter()
            .find(|surface| surface.as_str() == value)
    }
}

/// How the turn's data was kept, coarsely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyClass {
    /// A reflex: no model, on this device.
    ReflexLocal,
    /// Answered locally and pinned to this device.
    PinnedLocal,
    /// Answered locally from the clean room, unpinned.
    CleanLocal,
    /// Sent to the cloud after the `CloudCleared` gate.
    CloudCleared,
}

impl PrivacyClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReflexLocal => "reflex_local",
            Self::PinnedLocal => "pinned_local",
            Self::CleanLocal => "clean_local",
            Self::CloudCleared => "cloud_cleared",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::ReflexLocal,
            Self::PinnedLocal,
            Self::CleanLocal,
            Self::CloudCleared,
        ]
        .into_iter()
        .find(|class| class.as_str() == value)
    }
}

/// One row of the ledger. Metadata only: there is no field for a thread, a message, a domain or
/// any text, and the store cleans the three labels before they are written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageEvent {
    pub id: Uuid,
    pub created_at: DateTime<Utc>,
    pub lane: UsageLane,
    /// Such as `ollama`, `claude_cli`, `anthropic` or `reflex`.
    pub provider_kind: String,
    /// The configured profile label (never a `config_dir` path), `local`, `reflex` or the
    /// provider kind of a single API backend.
    pub profile_label: String,
    pub model: String,
    pub surface: UsageSurface,
    pub privacy_class: PrivacyClass,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    /// The provider reported no usage and the token counts are estimates (a CLI, say).
    pub tokens_estimated: bool,
    /// Millionths of a USD. `0` for flat-rate and local lanes.
    pub cost_micro_usd: u64,
    pub omitted_turns: u32,
    pub redaction_count: u32,
    pub failover_hops: u32,
    pub duration_ms: u64,
}

/// Sums over a set of ledger rows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct UsageTotals {
    pub turns: u64,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    /// Rows whose token counts are estimates.
    pub estimated_turns: u64,
    pub cost_micro_usd: u64,
    pub omitted_turns: u64,
    pub redaction_count: u64,
    pub failover_hops: u64,
    pub duration_ms: u64,
}

/// [`UsageTotals`] of one lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LaneTotals {
    pub lane: UsageLane,
    #[serde(flatten)]
    pub totals: UsageTotals,
}

/// [`UsageTotals`] of one profile label within one lane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProfileTotals {
    pub lane: UsageLane,
    pub provider_kind: String,
    pub profile_label: String,
    #[serde(flatten)]
    pub totals: UsageTotals,
}

/// One lane's share of one time bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsageBucket {
    /// Start of the bucket.
    pub start: DateTime<Utc>,
    pub lane: UsageLane,
    pub turns: u64,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    pub cost_micro_usd: u64,
}

/// A recent turn that moved between backends. No thread, no message, no reason text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsageFailover {
    pub created_at: DateTime<Utc>,
    pub lane: UsageLane,
    pub provider_kind: String,
    pub profile_label: String,
    pub model: String,
    pub failover_hops: u32,
}

/// What [`crate::UsageStore::query_usage_summary`] returns: everything pre-aggregated in SQL.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct UsageSummary {
    pub since: Option<DateTime<Utc>>,
    pub bucket_secs: i64,
    pub totals: UsageTotals,
    pub by_lane: Vec<LaneTotals>,
    pub by_profile: Vec<ProfileTotals>,
    pub buckets: Vec<UsageBucket>,
    /// Average duration of a reflex turn, if there was one.
    pub avg_reflex_ms: Option<u64>,
    /// Newest first, at most [`MAX_RECENT_FAILOVERS`].
    pub recent_failovers: Vec<UsageFailover>,
}

impl UsageSummary {
    /// The totals of `lane` (zero if it has no rows).
    #[must_use]
    pub fn lane(&self, lane: UsageLane) -> UsageTotals {
        self.by_lane
            .iter()
            .find(|totals| totals.lane == lane)
            .map(|totals| totals.totals.clone())
            .unwrap_or_default()
    }
}

/// A configured profile label as stored: only the characters a label may have (letters, digits,
/// spaces and `._-@+`), at most [`MAX_USAGE_LABEL_CHARS`]. Anything else (a path separator, a
/// control character) makes it [`UNKNOWN_USAGE_LABEL`]: a path never reaches the ledger.
#[must_use]
pub fn sanitize_profile_label(label: &str) -> String {
    let label = label.trim();
    let ok = !label.is_empty()
        && label.chars().count() <= MAX_USAGE_LABEL_CHARS
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " ._-@+".contains(c));
    if ok {
        label.to_owned()
    } else {
        UNKNOWN_USAGE_LABEL.to_owned()
    }
}

/// A model or provider kind as stored: the characters of real model ids only (`._:/@-[]` besides
/// letters and digits), at most [`MAX_USAGE_LABEL_CHARS`]; otherwise [`UNKNOWN_USAGE_LABEL`]. A `\`
/// or `..` (a Windows or relative path) is never kept.
#[must_use]
pub fn sanitize_model_label(model: &str) -> String {
    let model = model.trim();
    let ok = !model.is_empty()
        && model.chars().count() <= MAX_USAGE_LABEL_CHARS
        && !model.contains("..")
        && !model.contains(":/")
        && !model.starts_with('/')
        && !model.starts_with('~')
        && model
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:/@-[]".contains(c));
    if ok {
        model.to_owned()
    } else {
        UNKNOWN_USAGE_LABEL.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_odd_text_never_become_labels() {
        assert_eq!(sanitize_profile_label("work"), "work");
        assert_eq!(sanitize_profile_label(" Work account+2 "), "Work account+2");
        for bad in [
            "C:\\Users\\me\\.claude",
            "/home/me/.codex",
            "~/x",
            "",
            "a\nb",
            "名前",
        ] {
            assert_eq!(sanitize_profile_label(bad), UNKNOWN_USAGE_LABEL, "{bad:?}");
        }
        assert_eq!(sanitize_profile_label(&"x".repeat(129)), UNKNOWN_USAGE_LABEL);

        assert_eq!(sanitize_model_label("qwen3:8b"), "qwen3:8b");
        assert_eq!(sanitize_model_label("models/gemini-2.5-pro"), "models/gemini-2.5-pro");
        assert_eq!(sanitize_model_label("C:/Users/me/model.gguf"), UNKNOWN_USAGE_LABEL);
        assert_eq!(sanitize_model_label("https://example.com/m"), UNKNOWN_USAGE_LABEL);
        assert_eq!(sanitize_model_label("~/model.gguf"), UNKNOWN_USAGE_LABEL);
        assert_eq!(sanitize_model_label("models/gemini-2.5-pro"), "models/gemini-2.5-pro");
        for bad in ["/etc/passwd", "a/../b", "C:\\models\\x.gguf", "a b"] {
            assert_eq!(sanitize_model_label(bad), UNKNOWN_USAGE_LABEL, "{bad:?}");
        }
    }

    #[test]
    fn enums_round_trip_their_column_values() {
        for lane in UsageLane::ALL {
            assert_eq!(UsageLane::parse(lane.as_str()), Some(lane));
            assert_eq!(
                serde_json::to_value(lane).expect("json"),
                serde_json::json!(lane.as_str())
            );
        }
        assert_eq!(UsageSurface::parse("quick"), Some(UsageSurface::Quick));
        assert_eq!(
            PrivacyClass::parse("cloud_cleared"),
            Some(PrivacyClass::CloudCleared)
        );
        assert_eq!(UsageLane::parse("cloud"), None);
    }
}
