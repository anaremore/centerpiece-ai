//! Normalized reasoning-effort vocabulary shared by the router, the API and the clients
//! (Issue #12e).
//!
//! Every backend speaks its own dialect (Ollama `reasoning_effort`, Claude CLI `--effort`, Codex
//! `model_reasoning_effort`, Anthropic `output_config.effort`). These types are the one vocabulary
//! the rest of the system uses; `core-router` maps them onto each wire format.

use std::fmt;

use serde::{Deserialize, Serialize};

/// What a turn asks for. `Auto` (the default) lets the router decide from the turn's shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    #[default]
    Auto,
    Off,
    Low,
    Medium,
    High,
}

impl ReasoningEffort {
    /// The concrete level an explicit choice stands for; `None` for `Auto`.
    #[must_use]
    pub const fn explicit(self) -> Option<EffectiveEffort> {
        match self {
            Self::Auto => None,
            Self::Off => Some(EffectiveEffort::Off),
            Self::Low => Some(EffectiveEffort::Low),
            Self::Medium => Some(EffectiveEffort::Medium),
            Self::High => Some(EffectiveEffort::High),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Off => "off",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// The level a turn actually runs at, after `Auto` has been resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveEffort {
    Off,
    Low,
    Medium,
    High,
}

impl EffectiveEffort {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// The level for a backend that only knows `low | medium | high`: `Off` becomes `low`.
    #[must_use]
    pub const fn as_level(self) -> &'static str {
        match self {
            Self::Off | Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl From<EffectiveEffort> for ReasoningEffort {
    fn from(effort: EffectiveEffort) -> Self {
        match effort {
            EffectiveEffort::Off => Self::Off,
            EffectiveEffort::Low => Self::Low,
            EffectiveEffort::Medium => Self::Medium,
            EffectiveEffort::High => Self::High,
        }
    }
}

impl fmt::Display for EffectiveEffort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How far a model lets reasoning be controlled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffortSupport {
    /// No thinking control (`qwen2.5:7b`, `gemini` CLI). Nothing is sent.
    #[default]
    None,
    /// Thinking on or off only (`qwen3:8b`: `/think` vs `/no_think`).
    Toggle,
    /// Explicit levels (`gpt-oss`, Claude Sonnet/Opus, Codex).
    Levels,
}

impl EffortSupport {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Toggle => "toggle",
            Self::Levels => "levels",
        }
    }
}

/// Where a turn comes from. Shapes the `Auto` policy, never the privacy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TurnSurface {
    /// The full chat view.
    #[default]
    #[serde(rename = "full", alias = "full_chat")]
    FullChat,
    /// The `Alt+Space` quick chat: short lookups, answered fast.
    #[serde(rename = "quick", alias = "quick_chat")]
    QuickChat,
    /// A scheduled job's turn (briefings, reviews, custom prompts).
    #[serde(rename = "scheduled", alias = "scheduled_briefing")]
    ScheduledBriefing,
    /// Unattended upkeep such as memory consolidation.
    #[serde(rename = "background", alias = "background_maintenance")]
    BackgroundMaintenance,
}

impl TurnSurface {
    /// Whether a client may name this surface in a chat request. The others are the daemon's own.
    #[must_use]
    pub const fn is_interactive(self) -> bool {
        matches!(self, Self::FullChat | Self::QuickChat)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullChat => "full",
            Self::QuickChat => "quick",
            Self::ScheduledBriefing => "scheduled",
            Self::BackgroundMaintenance => "background",
        }
    }
}

/// Why a turn runs at its effort: a short, metadata-only code for the start event and the audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffortReason {
    /// The user picked the level.
    UserChoice,
    /// The user's own words asked for a short answer ("quick check", "briefly").
    UserCueBrief,
    /// The user's own words asked for depth ("think carefully", "step by step").
    UserCueDeep,
    /// Quick chat: answered fast.
    QuickSurface,
    /// A scheduled job.
    ScheduledSurface,
    /// Unattended upkeep.
    BackgroundSurface,
    /// Code, planning, several retrieved stores or tools.
    Complex,
    /// Cloud profiles are cooling down: no escalation to `high`.
    QuotaPressure,
    /// Nothing called for more.
    Default,
}

impl EffortReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserChoice => "user_choice",
            Self::UserCueBrief => "user_cue_brief",
            Self::UserCueDeep => "user_cue_deep",
            Self::QuickSurface => "quick_surface",
            Self::ScheduledSurface => "scheduled_surface",
            Self::BackgroundSurface => "background_surface",
            Self::Complex => "complex",
            Self::QuotaPressure => "quota_pressure",
            Self::Default => "default",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names_are_stable() {
        let json = |v: &dyn erased::Ser| v.ser();
        assert_eq!(json(&ReasoningEffort::default()), "\"auto\"");
        assert_eq!(json(&TurnSurface::QuickChat), "\"quick\"");
        assert_eq!(json(&EffortSupport::Toggle), "\"toggle\"");
        assert_eq!(json(&EffortReason::UserCueDeep), "\"user_cue_deep\"");
        for (text, surface) in [
            ("\"quick\"", TurnSurface::QuickChat),
            ("\"quick_chat\"", TurnSurface::QuickChat),
            ("\"full\"", TurnSurface::FullChat),
        ] {
            assert_eq!(serde_json::from_str::<TurnSurface>(text).unwrap(), surface);
        }
        assert!(serde_json::from_str::<ReasoningEffort>("\"ultra\"").is_err());
        assert_eq!(EffectiveEffort::Off.as_level(), "low");
        assert!(TurnSurface::QuickChat.is_interactive());
        assert!(!TurnSurface::BackgroundMaintenance.is_interactive());
    }

    mod erased {
        pub trait Ser {
            fn ser(&self) -> String;
        }
        impl<T: serde::Serialize> Ser for T {
            fn ser(&self) -> String {
                serde_json::to_string(self).expect("serialize")
            }
        }
    }
}
