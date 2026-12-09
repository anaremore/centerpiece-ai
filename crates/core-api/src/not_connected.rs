//! Issue #66: a read-only question about data that is not connected is answered in one plain
//! sentence, with no model and no cloud consent question.
//!
//! Live testing: "I'm trying to understand my blood test" with no health source (or tapping the
//! `Email` / `Finance` starter on a fresh hub) either asked for consent to send the turn to the
//! cloud, or woke a cold local 8B model that answered "Your blood test results are ready, but your
//! health card isn't connected yet". There was nothing to answer from: no record, no file, no
//! tool, and a card that only said "not connected". [`guide_reply`] decides, from the built turn
//! and the thread's stored messages only, whether that is the case; the caller then answers with
//! the card and the sentence, like a reflex turn.
//!
//! The rules are deliberately conservative: anything that could carry something to answer from
//! (a file, a record, a tool, a card with records or another sync state, typed details, a thread
//! that already talked about the domain, a back-reference, a general-knowledge question) leaves the
//! turn to the model exactly as before.

use std::collections::BTreeSet;

use core_router::{RouteRequest, RouteTarget};
use core_types::{ChatMessage, ChatRole, DomainSyncState, DomainTag, HydratedCard};

/// The card domains the user connects in Settings → Connections. A `tasks` card (stored on this
/// device, nothing to connect) never gets the guide.
const CONNECTABLE: [DomainTag; 7] = [
    DomainTag::Finance,
    DomainTag::Calendar,
    DomainTag::Email,
    DomainTag::Health,
    DomainTag::SmartHome,
    DomainTag::Media,
    DomainTag::Vision,
];

/// Issue #112: personal domains without a live response card of their own. When a fresh personal
/// question asks about them with nothing in the vault (no memories, no cards, no tools, no
/// attachments) and no prior domain content in the thread, [`guide_reply`] answers deterministically
/// so a local model is never woken on an empty context and tempted to bluff.
const CARDLESS_PERSONAL: [DomainTag; 3] = [
    DomainTag::Vision,
    DomainTag::Audio,
    DomainTag::Activity,
];

/// Longest message (in words) that counts as a fresh question rather than pasted details.
const MAX_WORDS: usize = 24;

/// Words that say the question is about the user's own data.
const POSSESSIVES: &[&str] = &["my", "mine", "our", "ours", "me"];

/// Words that point back at something said or shared before in the thread.
/// ("this" is not one: "this week" is a fresh question.)
const BACK_REFERENCES: &[&str] = &[
    "that", "these", "those", "it", "its", "above", "earlier", "previous", "previously", "again",
    "same", "said", "mentioned", "pasted", "attached", "shared",
];

/// Openings of a general-knowledge, drafting, planning or advice prompt ("how do I lower my
/// cholesterol?", "draft an email to my boss", "help me plan my budget", "what should I eat"):
/// the model can answer those without any connected account.
const GENERAL_OPENERS: &[&str] = &[
    "how do i", "how can i", "how should i", "how would i", "how to", "what is a", "what is an",
    "what's a", "what's an", "what does", "what do", "what should i", "what can i", "can i",
    "could i", "why", "explain how", "explain why", "tips", "should i", "is it", "is there",
    "can you explain how", "can you explain why", "draft", "write", "compose", "reply", "help me",
    "plan", "suggest", "recommend", "can you draft", "can you write", "can you help me",
];

/// Cheap pre-check before reading thread history: whether `request` is a candidate for
/// [`guide_reply`], either via unconnected live cards or via a cardless personal domain
/// ([`CARDLESS_PERSONAL`], Issue #112).
#[must_use]
pub fn may_guide(request: &RouteRequest) -> bool {
    if request.target == RouteTarget::ForceCloud
        || request.attachments.is_some()
        || !request.tools.is_empty()
        || !request.retrieved_memories.is_empty()
        || request.continues_turn
    {
        return false;
    }
    if !request.verified_cards.is_empty() {
        return true;
    }
    !request.input_domains.is_empty()
        && request
            .input_domains
            .iter()
            .all(|d| CARDLESS_PERSONAL.contains(d))
}

/// The one-sentence answer for a turn that has nothing to answer from — either cards that are not
/// connected (or need re-authorization), or a cardless personal domain (`Vision`, `Audio`,
/// `Activity`, Issue #112) with an empty vault — or `None` to leave the turn to the model.
///
/// `history` is the thread's stored messages before this turn; `guide_model` is the model name
/// a stored guide (or reflex) reply carries, so asking twice is answered the same way.
#[must_use]
pub fn guide_reply(
    request: &RouteRequest,
    history: &[ChatMessage],
    guide_model: &str,
) -> Option<String> {
    if !may_guide(request) {
        return None;
    }
    if request.verified_cards.is_empty() {
        if !is_fresh_personal_question(&request.user_message, !history.is_empty()) {
            return None;
        }
        if history
            .iter()
            .any(|message| talks_about(message, &request.input_domains, guide_model))
        {
            return None;
        }
        return Some(cardless_reply_text(&request.input_domains));
    }
    if !request.verified_cards.iter().all(is_unconnected) {
        return None;
    }
    let card_domains: BTreeSet<DomainTag> =
        request.verified_cards.iter().map(|card| card.domain).collect();
    // A follow-up that carries another topic, or a message about something else as well.
    if !request.input_domains.is_subset(&card_domains) {
        return None;
    }
    if !is_fresh_personal_question(&request.user_message, !history.is_empty()) {
        return None;
    }
    // The thread already holds something about these domains the model could answer from.
    if history
        .iter()
        .any(|message| talks_about(message, &card_domains, guide_model))
    {
        return None;
    }
    Some(reply_text(&request.verified_cards))
}

/// A card with no records whose domain is not connected, or needs signing in again.
fn is_unconnected(card: &HydratedCard) -> bool {
    CONNECTABLE.contains(&card.domain)
        && card.card.is_empty()
        && matches!(
            card.sync,
            DomainSyncState::NotConnected | DomainSyncState::ReauthRequired { .. }
        )
}

/// A short, one-line question about the user's own data that carries no details of its own, is
/// not a general-knowledge question, and (in a thread with history) does not point back.
fn is_fresh_personal_question(message: &str, has_history: bool) -> bool {
    let trimmed = message.trim();
    if trimmed.is_empty() || trimmed.contains(['\n', '\r']) {
        return false;
    }
    // Typed figures ("my LDL is 160") are details to walk through.
    if trimmed.chars().any(|c| c.is_ascii_digit()) {
        return false;
    }
    let lower = trimmed.to_lowercase().replace('’', "'");
    let words: Vec<&str> = lower
        .split(|c: char| !(c.is_alphanumeric() || c == '\''))
        .filter(|word| !word.is_empty())
        .collect();
    if words.is_empty() || words.len() > MAX_WORDS {
        return false;
    }
    let bare = |word: &str| word.split('\'').next().unwrap_or_default().to_owned();
    if !words.iter().any(|word| POSSESSIVES.contains(&bare(word).as_str())) {
        return false;
    }
    let spaced = words.join(" ");
    if GENERAL_OPENERS
        .iter()
        .any(|opener| spaced == *opener || spaced.starts_with(&format!("{opener} ")))
    {
        return false;
    }
    if has_history
        && words
            .iter()
            .any(|word| BACK_REFERENCES.contains(&bare(word).as_str()))
    {
        return false;
    }
    true
}

/// Whether a stored message gives the model something about `domains`: a reply a model wrote, or
/// a user message with details in it (figures, several lines, a file badge, a long text).
fn talks_about(message: &ChatMessage, domains: &BTreeSet<DomainTag>, guide_model: &str) -> bool {
    if message.domains.is_disjoint(domains) {
        return false;
    }
    match message.role {
        ChatRole::User => !is_fresh_personal_question(&message.content, false),
        ChatRole::Assistant => message.model_used.as_deref() != Some(guide_model),
        _ => true,
    }
}

/// What the user can call each domain.
fn domain_label(domain: DomainTag) -> &'static str {
    match domain {
        DomainTag::Finance => "Finance",
        DomainTag::Calendar => "Calendar",
        DomainTag::Email => "Email",
        DomainTag::Health => "Health",
        DomainTag::SmartHome => "Smart Home",
        DomainTag::Media => "Music",
        DomainTag::Vision => "Photos",
        other => other.as_str(),
    }
}

/// "A", "A or B", "A, B or C".
fn join_labels(domains: &[DomainTag], word: &str) -> String {
    let labels: Vec<&str> = domains.iter().map(|d| domain_label(*d)).collect();
    match labels.split_last() {
        None => String::new(),
        Some((last, [])) => (*last).to_owned(),
        Some((last, rest)) => format!("{} {word} {last}", rest.join(", ")),
    }
}

fn reply_text(cards: &[HydratedCard]) -> String {
    let mut missing = Vec::new();
    let mut reauth = Vec::new();
    for card in cards {
        let list = match card.sync {
            DomainSyncState::ReauthRequired { .. } => &mut reauth,
            _ => &mut missing,
        };
        if !list.contains(&card.domain) {
            list.push(card.domain);
        }
    }
    let mut sentences = Vec::new();
    if !missing.is_empty() {
        sentences.push(format!(
            "Nothing is connected for {} yet — connect a source in Settings → Connections, or paste \
             or attach the details here and I'll walk through them locally.",
            join_labels(&missing, "or")
        ));
    }
    if !reauth.is_empty() {
        let (noun, verb, it) = if reauth.len() == 1 {
            ("connection", "needs", "it")
        } else {
            ("connections", "need", "them")
        };
        sentences.push(format!(
            "Your {} {noun} {verb} to be re-authorized in Settings → Connections before I can \
             check {it}.",
            join_labels(&reauth, "and")
        ));
    }
    sentences.join(" ")
}

/// Issue #112: deterministic plain-English guidance for cardless personal domains (`Vision`,
/// `Audio`, `Activity`) when nothing is saved in the vault yet.
fn cardless_reply_text(domains: &BTreeSet<DomainTag>) -> String {
    let mut sentences = Vec::new();
    if domains.contains(&DomainTag::Vision) {
        sentences.push(
            "Live Google Photos library search isn't available (Google retired whole-library \
             access) — import selected photo metadata in Settings → Connections → Google Photos, \
             or attach or paste an image directly here to analyze it locally."
                .to_owned(),
        );
    }
    let mut local_only = Vec::new();
    if domains.contains(&DomainTag::Audio) {
        local_only.push("audio recordings");
    }
    if domains.contains(&DomainTag::Activity) {
        local_only.push("activity records");
    }
    if !local_only.is_empty() {
        sentences.push(format!(
            "No saved {} exist on this device yet.",
            local_only.join(" or ")
        ));
    }
    sentences.join(" ")
}

#[cfg(test)]
#[path = "not_connected_tests.rs"]
mod tests;
