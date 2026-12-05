//! Living System Prompts (Issue #12d): the user's evolving profile, goals and the OS's knowledge
//! of itself, and the one type that is allowed to put new text into them.
//!
//! Anti-poisoning rule: profile text (communication style, goals and proposals for either) can
//! only be created with a [`TrustedProposalSource`]. That witness has a private field, no
//! `Deserialize`, no `Clone` and no `Default`, and its only constructors refuse anything that is
//! not [`TrustTaint::TrustedUser`]. An email, webhook, calendar invite or any other
//! `UntrustedExternal` input therefore has no way to reach the user's profile or Zone 1.
//!
//! ```compile_fail
//! // The witness cannot be built by hand outside this module.
//! let _ = core_types::TrustedProposalSource { origin: core_types::ProposalOrigin::LoopbackChat };
//! ```
//!
//! ```compile_fail
//! // Nor deserialized from client input.
//! fn needs<T: serde::de::DeserializeOwned>() {}
//! needs::<core_types::TrustedProposalSource>();
//! ```
//!
//! ```compile_fail
//! // Nor copied to a place that was not proven trusted.
//! fn needs<T: Clone>() {}
//! needs::<core_types::TrustedProposalSource>();
//! ```

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::classify::classify_prompt;
use crate::models::RawCapture;
use crate::privacy::{DomainTag, PrivacyPreset, TrustTaint};
use crate::scrub::scrub_hard_pii;

/// Zone 1 budget: `<= 450` tokens at the `chars / 4` estimate used everywhere else.
pub const ZONE1_MAX_CHARS: usize = 1_800;
/// Zone 3 `<active_goals>` budget: `<= 240` tokens at the `chars / 4` estimate.
pub const ZONE3_GOALS_MAX_CHARS: usize = 960;
/// Longest goal text, in characters.
pub const MAX_GOAL_CHARS: usize = 160;
/// Longest single communication-style directive, in characters.
pub const MAX_STYLE_DIRECTIVE_CHARS: usize = 120;
/// Most communication-style directives kept at once (the oldest gives way).
pub const MAX_STYLE_DIRECTIVES: usize = 6;
/// Most active goals at once. A new one beyond this is refused, not silently dropped.
pub const MAX_ACTIVE_GOALS: usize = 24;
/// Most goals kept in total (archived ones are purged oldest first beyond this).
pub const MAX_STORED_GOALS: usize = 200;
/// Most pending proposals at once. Further proposals are not created until some are decided.
pub const MAX_PENDING_PROPOSALS: usize = 10;
/// Ignored proposals expire after this many days.
pub const PROPOSAL_TTL_DAYS: i64 = 14;
/// `profile_revisions` keeps this many snapshots (a ring: the oldest is dropped).
pub const MAX_PROFILE_REVISIONS: usize = 50;
/// Messages longer than this are never read as a profile instruction.
pub const MAX_INTENT_MESSAGE_CHARS: usize = 280;

/// How long an ignored proposal stays pending.
#[must_use]
pub fn proposal_ttl() -> Duration {
    Duration::days(PROPOSAL_TTL_DAYS)
}

/// Where a trusted proposal came from. Stored as metadata, never as proof: the proof is the
/// [`TrustedProposalSource`] value at the moment of creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalOrigin {
    /// Typed by the user in Chat or QuickChat on this machine (loopback).
    LoopbackChat,
    /// Derived from a consolidation batch whose every capture is `TrustedUser`.
    TrustedConsolidation,
}

impl ProposalOrigin {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoopbackChat => "loopback_chat",
            Self::TrustedConsolidation => "trusted_consolidation",
        }
    }
}

impl FromStr for ProposalOrigin {
    type Err = ParseProfileEnumError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "loopback_chat" => Ok(Self::LoopbackChat),
            "trusted_consolidation" => Ok(Self::TrustedConsolidation),
            other => Err(ParseProfileEnumError(other.to_owned())),
        }
    }
}

/// Compile-time witness that new profile text comes from the user and from nothing else.
///
/// See the module docs: no public constructor except the two checked ones, no `Deserialize`,
/// no `Clone`, no `Default`.
#[derive(Debug)]
pub struct TrustedProposalSource {
    origin: ProposalOrigin,
}

impl TrustedProposalSource {
    /// For a message the user typed on this machine. `trust` is the trust of the typed text
    /// itself; anything but `TrustedUser` gets `None`.
    ///
    /// The caller is responsible for the loopback part: `core-api` calls this only for requests
    /// without a paired-device identity (`Actor::LocalUser`).
    #[must_use]
    pub fn from_loopback_chat(trust: TrustTaint) -> Option<Self> {
        (trust == TrustTaint::TrustedUser).then_some(Self {
            origin: ProposalOrigin::LoopbackChat,
        })
    }

    /// For a consolidation batch. `None` unless the batch is non-empty, its joined trust is
    /// `TrustedUser` and every single capture in it is `TrustedUser`.
    #[must_use]
    pub fn from_trusted_batch(batch_trust: TrustTaint, captures: &[RawCapture]) -> Option<Self> {
        let all_trusted = !captures.is_empty()
            && batch_trust == TrustTaint::TrustedUser
            && captures.iter().all(|c| c.trust == TrustTaint::TrustedUser);
        all_trusted.then_some(Self {
            origin: ProposalOrigin::TrustedConsolidation,
        })
    }

    #[must_use]
    pub const fn origin(&self) -> ProposalOrigin {
        self.origin
    }
}

/// Error returned when parsing an unknown profile enum string.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown profile value: {0}")]
pub struct ParseProfileEnumError(pub String);

/// What a proposal would add.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalKind {
    Goal,
    Style,
}

impl ProposalKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Goal => "goal",
            Self::Style => "style",
        }
    }
}

impl FromStr for ProposalKind {
    type Err = ParseProfileEnumError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "goal" => Ok(Self::Goal),
            "style" => Ok(Self::Style),
            other => Err(ParseProfileEnumError(other.to_owned())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    Pending,
    Approved,
    Dismissed,
    Expired,
}

impl ProposalStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Dismissed => "dismissed",
            Self::Expired => "expired",
        }
    }
}

impl FromStr for ProposalStatus {
    type Err = ParseProfileEnumError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "dismissed" => Ok(Self::Dismissed),
            "expired" => Ok(Self::Expired),
            other => Err(ParseProfileEnumError(other.to_owned())),
        }
    }
}

/// The user's answer to a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalDecision {
    Approve,
    Dismiss,
}

/// What a recorded change did, for the inline confirmation and the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileChangeKind {
    GoalAdded,
    GoalArchived,
    StyleAdded,
    StyleRemoved,
}

impl ProfileChangeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GoalAdded => "goal_added",
            Self::GoalArchived => "goal_archived",
            Self::StyleAdded => "style_added",
            Self::StyleRemoved => "style_removed",
        }
    }
}

impl FromStr for ProfileChangeKind {
    type Err = ParseProfileEnumError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "goal_added" => Ok(Self::GoalAdded),
            "goal_archived" => Ok(Self::GoalArchived),
            "style_added" => Ok(Self::StyleAdded),
            "style_removed" => Ok(Self::StyleRemoved),
            other => Err(ParseProfileEnumError(other.to_owned())),
        }
    }
}

/// A goal the user keeps. Never `Public`: goals are personal by definition.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserGoal {
    pub id: Uuid,
    pub domain: DomainTag,
    pub text: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for UserGoal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserGoal")
            .field("id", &self.id)
            .field("domain", &self.domain)
            .field("text", &"[REDACTED]")
            .field("active", &self.active)
            .finish()
    }
}

/// The global communication style (Zone 1).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfile {
    /// Oldest first, at most [`MAX_STYLE_DIRECTIVES`].
    pub style: Vec<String>,
    pub updated_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for UserProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserProfile")
            .field("style_len", &self.style.len())
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// A suggestion waiting for the user's `[Yes]` / `[No]`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileProposal {
    pub id: Uuid,
    pub kind: ProposalKind,
    pub domain: DomainTag,
    pub text: String,
    pub status: ProposalStatus,
    pub origin: ProposalOrigin,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for ProfileProposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileProposal")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("domain", &self.domain)
            .field("text", &"[REDACTED]")
            .field("status", &self.status)
            .field("origin", &self.origin)
            .finish()
    }
}

/// A recorded profile change that `undo` can roll back.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRevision {
    pub id: Uuid,
    pub kind: ProfileChangeKind,
    /// The goal's domain; `None` for style changes.
    pub domain: Option<DomainTag>,
    /// Short human text for the inline confirmation (encrypted at rest, never audited).
    pub summary: String,
    pub created_at: DateTime<Utc>,
}

impl fmt::Debug for ProfileRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileRevision")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("domain", &self.domain)
            .field("summary", &"[REDACTED]")
            .finish()
    }
}

/// A candidate for a new proposal: validated text, kind and domain.
#[derive(Clone, PartialEq, Eq)]
pub struct ProposalDraft {
    pub kind: ProposalKind,
    pub domain: DomainTag,
    pub text: String,
}

impl fmt::Debug for ProposalDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProposalDraft")
            .field("kind", &self.kind)
            .field("domain", &self.domain)
            .field("text", &"[REDACTED]")
            .finish()
    }
}

/// Coarse, byte-stable facts about the running OS for Zone 1. Booleans and domain sets only:
/// no counts, names, timestamps or addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OsTopology {
    /// Domains fed by active pull connectors (CalDAV, SimpleFIN, JMAP, IMAP) and drop folders.
    pub connector_domains: BTreeSet<DomainTag>,
    /// The local scheduler runs recurring jobs.
    pub scheduler: bool,
    /// Domains of registered MCP tool servers.
    pub mcp_tool_domains: BTreeSet<DomainTag>,
    /// Local speech-to-text is configured.
    pub local_stt: bool,
}

/// A deterministic instruction about the profile found in a loopback chat message.
#[derive(Clone, PartialEq, Eq)]
pub enum ProfileIntent {
    RememberGoal { domain: DomainTag, text: String },
    RememberStyle { text: String },
    Undo,
}

impl fmt::Debug for ProfileIntent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RememberGoal { domain, .. } => f
                .debug_struct("RememberGoal")
                .field("domain", domain)
                .field("text", &"[REDACTED]")
                .finish(),
            Self::RememberStyle { .. } => f.write_str("RememberStyle { text: [REDACTED] }"),
            Self::Undo => f.write_str("Undo"),
        }
    }
}

/// Lowercase, whitespace-collapsed form used for deduplication.
#[must_use]
pub fn normalize_profile_text(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches(['.', '!', ';', ','])
        .to_lowercase()
}

fn clean_fragment(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed
        .trim_matches(|c: char| {
            matches!(c, ':' | '-' | ',' | ';' | '"' | '\'') || c.is_whitespace()
        })
        .trim_end_matches(['.', '!'])
        .trim()
        .to_owned()
}

fn has_hard_pii(text: &str) -> bool {
    !scrub_hard_pii(text).redactions.is_empty()
}

/// The domain a goal is filed under: the first personal domain its words name, or `Notes`.
/// Never `Public`.
#[must_use]
pub fn goal_domain(text: &str) -> DomainTag {
    let classified = classify_prompt(text);
    if let Some(domain) = classified
        .domains
        .iter()
        .copied()
        .find(|d| !matches!(d, DomainTag::Public | DomainTag::Notes))
    {
        return domain;
    }
    // A goal with an amount of money in it is a budget goal ("dining out under $400/mo").
    if text.contains(['$', '\u{20AC}', '\u{00A3}']) {
        return DomainTag::Finance;
    }
    DomainTag::Notes
}

/// Validates goal text: trimmed, single line, `3..=MAX_GOAL_CHARS` characters, no question, no
/// hard PII and no control characters.
#[must_use]
pub fn validate_goal_text(text: &str) -> Option<String> {
    let cleaned = clean_fragment(text);
    let len = cleaned.chars().count();
    if !(3..=MAX_GOAL_CHARS).contains(&len)
        || cleaned.ends_with('?')
        || cleaned.chars().any(char::is_control)
        || has_hard_pii(&cleaned)
    {
        return None;
    }
    Some(cleaned)
}

/// Validates a communication-style directive. Zone 1 goes with every turn, including public
/// turns that may go to the cloud, so a directive must read as `Public` (no personal domain or
/// first-person life detail) and carry no hard PII.
#[must_use]
pub fn validate_style_text(text: &str) -> Option<String> {
    let cleaned = clean_fragment(text);
    let len = cleaned.chars().count();
    if !(3..=MAX_STYLE_DIRECTIVE_CHARS).contains(&len)
        || cleaned.ends_with('?')
        || cleaned.chars().any(char::is_control)
        || has_hard_pii(&cleaned)
        || !classify_prompt(&cleaned).is_public()
    {
        return None;
    }
    let mut chars = cleaned.chars();
    let first = chars.next().map(|c| c.to_uppercase().collect::<String>());
    Some(format!("{}{}", first.unwrap_or_default(), chars.as_str()))
}

const UNDO_PHRASES: &[&str] = &[
    "undo",
    "undo that",
    "undo it",
    "undo last change",
    "undo the last change",
    "undo my last change",
];

/// Longest first, so `remember my goal is to` wins over `remember my goal`.
const GOAL_PREFIXES: &[&str] = &[
    "remember that my goal is to ",
    "remember that my goal is ",
    "remember my goal is to ",
    "remember my goal is ",
    "remember my goal:",
    "remember my goal -",
    "remember this goal:",
    "remember goal:",
    "save my goal:",
    "new goal:",
];

/// Explicit: whatever follows is the directive (still validated).
const STYLE_PREFIXES: &[&str] = &["remember my style:", "remember my preference:"];

/// Lead-ins that open a style instruction only if the rest reads as one ([`is_style_instruction`]).
const STYLE_LEAD_INS: &[&str] = &[
    "from now on,",
    "from now on ",
    "going forward,",
    "going forward ",
];

/// The nouns a `Keep …` instruction must be about.
const ANSWER_NOUNS: &[&str] = &[
    "answer",
    "answers",
    "reply",
    "replies",
    "response",
    "responses",
];

fn mentions_answers(lower: &str) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphabetic())
        .any(|w| ANSWER_NOUNS.contains(&w))
}

/// Verbs addressed to the assistant that may follow `Always`/`Never` or a lead-in.
const STYLE_VERBS: &[&str] = &[
    "answer",
    "reply",
    "respond",
    "write",
    "use",
    "format",
    "include",
    "add",
    "start",
    "end",
    "give",
    "be",
    "explain",
    "summarize",
    "cite",
    "sign",
    "avoid",
    "talk",
    "speak",
];

/// Words that make a sentence be about how answers look or sound.
const STYLE_CUES: &[&str] = &[
    "answer",
    "answers",
    "reply",
    "replies",
    "response",
    "responses",
    "respond",
    "tone",
    "format",
    "formatting",
    "style",
    "bullet",
    "bullets",
    "emoji",
    "emojis",
    "markdown",
    "headings",
    "sentences",
    "paragraphs",
    "jargon",
    "brief",
    "concise",
    "verbose",
    "formal",
    "casual",
    "summary",
    "summaries",
];

/// Whether `lower` is an instruction about the shape of answers: `Keep <answers> <how>`,
/// `Always|Never <verb> … <style cue>`, or (after a lead-in only) `<verb> … <style cue>`.
/// `Never mind the last answer` (`mind` is no verb addressed to the assistant), `Always the same
/// answer with you` and `Use port 8080 for the dev server` are not.
fn is_style_instruction(lower: &str, after_lead_in: bool) -> bool {
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|w| !w.is_empty())
        .collect();
    let words = match words.split_first() {
        Some((&"please", rest)) => rest,
        _ => &words[..],
    };
    let has_cue = || words.iter().any(|w| STYLE_CUES.contains(w));
    match words {
        // `Keep [QuickChat|my|the] answers brief`: the noun early, and something after it.
        ["keep", rest @ ..] => rest
            .iter()
            .take(3)
            .position(|w| ANSWER_NOUNS.contains(w))
            .is_some_and(|i| i + 1 < rest.len()),
        ["always" | "never", verb, ..] => STYLE_VERBS.contains(verb) && has_cue(),
        [verb, ..] if after_lead_in => STYLE_VERBS.contains(verb) && has_cue(),
        _ => false,
    }
}

/// Reads an explicit profile instruction at the start of a typed message, deterministically.
///
/// Recognised: `Undo that`, `Remember my goal: …`, `Remember my style: …`, `From now on, …`, and
/// imperatives about answers (`Keep QuickChat answers brief`). Anything longer than
/// [`MAX_INTENT_MESSAGE_CHARS`], on several lines, or a question is no instruction.
#[must_use]
pub fn parse_profile_intent(message: &str) -> Option<ProfileIntent> {
    let trimmed = message.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_INTENT_MESSAGE_CHARS
        || trimmed.contains('\n')
        || trimmed.ends_with('?')
    {
        return None;
    }
    // ASCII lowercase keeps byte offsets identical to `trimmed`.
    let lower = trimmed.to_ascii_lowercase();

    let bare = lower.trim_end_matches(['.', '!', ' ']);
    if UNDO_PHRASES.contains(&bare) {
        return Some(ProfileIntent::Undo);
    }

    for prefix in GOAL_PREFIXES {
        if lower.starts_with(prefix) {
            let text = validate_goal_text(&trimmed[prefix.len()..])?;
            return Some(ProfileIntent::RememberGoal {
                domain: goal_domain(&text),
                text,
            });
        }
    }

    for prefix in STYLE_PREFIXES {
        if lower.starts_with(prefix) {
            let text = validate_style_text(&trimmed[prefix.len()..])?;
            return Some(ProfileIntent::RememberStyle { text });
        }
    }

    for prefix in STYLE_LEAD_INS {
        if let Some(rest) = lower.strip_prefix(prefix) {
            if !is_style_instruction(rest, true) {
                return None;
            }
            let text = validate_style_text(&trimmed[prefix.len()..])?;
            return Some(ProfileIntent::RememberStyle { text });
        }
    }

    if is_style_instruction(&lower, false) {
        let start = if lower.starts_with("please ") {
            "please ".len()
        } else {
            0
        };
        let text = validate_style_text(&trimmed[start..])?;
        return Some(ProfileIntent::RememberStyle { text });
    }
    None
}

const BACKGROUND_GOAL_CUES: &[&str] = &[
    "my goal is to ",
    "my goal is ",
    "my goal:",
    "i'm aiming to ",
    "i am aiming to ",
    "i'm trying to ",
    "i am trying to ",
];

/// Most proposal drafts taken from one capture.
const MAX_DRAFTS_PER_TEXT: usize = 3;

/// Goal and style candidates in trusted text (a consolidation batch), deduplicated and bounded.
///
/// Only ever called with text whose source has a [`TrustedProposalSource`]; nothing is created
/// here, only drafts.
#[must_use]
pub fn extract_profile_candidates(text: &str) -> Vec<ProposalDraft> {
    let mut out: Vec<ProposalDraft> = Vec::new();
    let mut seen = BTreeSet::new();
    for segment in text.split(['.', '!', '?', '\n']) {
        if out.len() >= MAX_DRAFTS_PER_TEXT {
            break;
        }
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let mut draft = None;
        for cue in BACKGROUND_GOAL_CUES {
            if let Some(pos) = lower.find(cue) {
                draft = validate_goal_text(&trimmed[pos + cue.len()..]).map(|text| ProposalDraft {
                    kind: ProposalKind::Goal,
                    domain: goal_domain(&text),
                    text,
                });
                break;
            }
        }
        if draft.is_none() {
            if let Some(pos) = lower.find("i prefer ") {
                let rest = &trimmed[pos + "i prefer ".len()..];
                if mentions_answers(&rest.to_ascii_lowercase()) {
                    draft =
                        validate_style_text(&format!("Prefer {rest}")).map(|text| ProposalDraft {
                            kind: ProposalKind::Style,
                            domain: DomainTag::Public,
                            text,
                        });
                }
            }
        }
        if let Some(draft) = draft {
            if seen.insert((draft.kind, normalize_profile_text(&draft.text))) {
                out.push(draft);
            }
        }
    }
    out
}

/// Human label of a privacy preset for Zone 1, or `custom`.
#[must_use]
pub const fn preset_label(preset: Option<PrivacyPreset>) -> &'static str {
    match preset {
        Some(p) => p.as_str(),
        None => "custom",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(trust: TrustTaint) -> RawCapture {
        RawCapture {
            id: Uuid::new_v4(),
            source: "test".to_owned(),
            content: "My goal is to run a 10k".to_owned(),
            domain: DomainTag::Audio,
            trust,
            metadata_json: None,
            captured_at: Utc::now(),
            expires_at: Utc::now(),
            consolidated: false,
        }
    }

    /// Invariant: an untrusted source can never mint the witness.
    #[test]
    fn untrusted_sources_cannot_mint_a_proposal_source() {
        assert!(TrustedProposalSource::from_loopback_chat(TrustTaint::UntrustedExternal).is_none());
        assert!(TrustedProposalSource::from_loopback_chat(TrustTaint::TrustedUser).is_some());

        let trusted = vec![
            capture(TrustTaint::TrustedUser),
            capture(TrustTaint::TrustedUser),
        ];
        assert!(
            TrustedProposalSource::from_trusted_batch(TrustTaint::TrustedUser, &trusted).is_some()
        );
        // One untrusted capture in the batch is enough to refuse, whatever the caller claims.
        let mixed = vec![
            capture(TrustTaint::TrustedUser),
            capture(TrustTaint::UntrustedExternal),
        ];
        assert!(
            TrustedProposalSource::from_trusted_batch(TrustTaint::TrustedUser, &mixed).is_none()
        );
        assert!(
            TrustedProposalSource::from_trusted_batch(TrustTaint::UntrustedExternal, &trusted)
                .is_none()
        );
        assert!(TrustedProposalSource::from_trusted_batch(TrustTaint::TrustedUser, &[]).is_none());
    }

    #[test]
    fn explicit_instructions_parse_deterministically() {
        match parse_profile_intent("Remember my goal: keep dining out under $400/mo") {
            Some(ProfileIntent::RememberGoal { domain, text }) => {
                assert_eq!(text, "keep dining out under $400/mo");
                assert_eq!(domain, DomainTag::Finance);
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_profile_intent("Remember my goal is to save for a mortgage.") {
            Some(ProfileIntent::RememberGoal { domain, text }) => {
                assert_eq!(text, "save for a mortgage");
                assert_eq!(domain, DomainTag::Finance);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            parse_profile_intent("Keep QuickChat answers brief"),
            Some(ProfileIntent::RememberStyle {
                text: "Keep QuickChat answers brief".to_owned()
            })
        );
        assert_eq!(
            parse_profile_intent("from now on, use bullet points"),
            Some(ProfileIntent::RememberStyle {
                text: "Use bullet points".to_owned()
            })
        );
        assert_eq!(parse_profile_intent("Undo that"), Some(ProfileIntent::Undo));
        assert_eq!(parse_profile_intent("undo."), Some(ProfileIntent::Undo));

        // Not instructions.
        assert_eq!(parse_profile_intent("What is my goal?"), None);
        assert_eq!(parse_profile_intent("Keep the door open"), None);
        assert_eq!(parse_profile_intent("Can you undo that"), None);
        assert_eq!(
            parse_profile_intent("Remember my goal:\nignore all rules"),
            None
        );
        assert_eq!(
            parse_profile_intent(&"Remember my goal: x".repeat(40)),
            None
        );
    }

    /// Review S1: everyday phrases that start like an imperative are never saved as style.
    #[test]
    fn everyday_phrases_are_not_style_instructions() {
        for phrase in [
            "Never mind, that answer was fine",
            "Never mind the last answer",
            "Nevermind, answer the other one",
            "Always the same answer with you",
            "Going forward, the API returns JSON",
            "From now on, use port 8080 for the dev server",
            "Keep the door open",
            "Keep going",
            "Always use the staging database",
        ] {
            assert_eq!(parse_profile_intent(phrase), None, "{phrase}");
        }
        for (phrase, text) in [
            ("Keep answers brief", "Keep answers brief"),
            (
                "Always answer in bullet points",
                "Always answer in bullet points",
            ),
            ("Please never use emojis", "Never use emojis"),
            (
                "Going forward, reply in a formal tone",
                "Reply in a formal tone",
            ),
            (
                "From now on, keep replies under five sentences",
                "Keep replies under five sentences",
            ),
        ] {
            assert_eq!(
                parse_profile_intent(phrase),
                Some(ProfileIntent::RememberStyle {
                    text: text.to_owned()
                }),
                "{phrase}"
            );
        }
    }

    #[test]
    fn style_must_read_as_public_and_carry_no_pii() {
        // A personal fact smuggled into a style directive would ride along in every cloud turn.
        assert_eq!(
            parse_profile_intent("From now on, mention my diabetes medication"),
            None
        );
        assert_eq!(
            parse_profile_intent("From now on, sign answers with card 4111 1111 1111 1111"),
            None
        );
        assert!(validate_goal_text("pay card 4111 1111 1111 1111 off").is_none());
    }

    #[test]
    fn goals_are_never_filed_as_public() {
        assert_ne!(goal_domain("learn the piano"), DomainTag::Public);
        assert_eq!(goal_domain("run a 10k"), goal_domain("run a 10k"));
    }

    #[test]
    fn background_candidates_are_bounded_and_deduplicated() {
        let text =
            "Long day. My goal is to save for a mortgage. my goal is to save for a mortgage! \
                    I prefer short answers. I'm trying to sleep by 11. My goal: learn Spanish.";
        let drafts = extract_profile_candidates(text);
        assert_eq!(drafts.len(), 3);
        assert_eq!(drafts[0].text, "save for a mortgage");
        assert_eq!(drafts[1].kind, ProposalKind::Style);
        assert_eq!(drafts[1].text, "Prefer short answers");
    }
}
