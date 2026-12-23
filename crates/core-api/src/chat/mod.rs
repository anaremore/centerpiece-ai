//! Chat turns (`POST /api/v1/chat`) and the thread routes around them.
//!
//! - `routes`: the HTTP handlers: a chat turn, and listing, searching, renaming, archiving,
//!   stopping and deleting threads (Issues #21, #67, #68).
//! - `request`: a new turn's `RouteRequest`: its domains (Issue #99: the Stage 1 floor, a carried
//!   follow-up topic, Stage 2 and Stage 3, merged monotonically), Layer B context, cards, tool
//!   offer and local ambient context.
//! - `entities`: Stage 2, the vault entity index (Issue #99, `ADR-060`).
//! - `intent`: Stage 3, the short-circuited local intent router, and the monotonic merge.
//! - `retrieval`: Layer B, the stored records that match a turn's words, and what it recalled.
//! - `tool_offer`: which tools a turn is offered, and which device domains this hub serves.
//! - `stream`: a routed turn as server-sent events, its failovers and its errors.
//! - `use_tools`: carrying out a model's tool calls, approvals, and the cards they refresh.
//! - `reflex_turn`: the turns no model answers: a reflex (Issue #56) and a not-connected guide
//!   (Issue #66).
//! - `active_turns`: the registry of running turns, their Stop and delete (Issues #21, #67).

use std::collections::BTreeSet;

use core_router::RouteTarget;
use core_types::{
    classify_prompt_with_capabilities, scrub_hard_pii, ActiveCapabilities, DomainTag,
    ReasoningEffort, RedactionKind, TurnSurface,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::attachments::ChatAttachmentInput;

mod active_turns;
pub mod entities;
pub mod intent;
mod reflex_turn;
mod request;
mod retrieval;
mod routes;
mod stream;
mod tool_offer;
mod use_tools;

// What the rest of the crate calls. `lib.rs` mounts the handlers; `jobs.rs` and `satellites.rs`
// use the rest.
pub use active_turns::ActiveTurns;
pub(crate) use reflex_turn::{instant_card_domain, satellite_instant_card_reply};
pub use retrieval::memory_context;
pub use routes::{cancel_thread, chat, delete_thread, list_threads, search_threads, update_thread};
pub use use_tools::tainted_call;

// What only the crate's tests call, on the paths they have always used.
#[cfg(test)]
pub use active_turns::TurnStop;
#[cfg(test)]
pub(crate) use reflex_turn::REFLEX_MODEL;
#[cfg(test)]
pub(crate) use request::build_request;
#[cfg(test)]
pub use retrieval::retrieve_turn_context;
#[cfg(test)]
pub(crate) use retrieval::{retrieve_turn_context_pinned_embedded, RecallMode};
#[cfg(test)]
pub use routes::{MAX_SEARCH_CHARS, MAX_SEARCH_HITS};
#[cfg(test)]
pub(crate) use tool_offer::turn_stays_local;
#[cfg(test)]
pub(crate) use use_tools::refreshed_tasks_cards;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod offer_tests;

#[cfg(test)]
mod disconnect_tests;

#[cfg(test)]
mod tool_status_tests;

#[cfg(test)]
mod semantic_vault_tests;
#[cfg(test)]
mod stage_tests;

/// There is deliberately no field for a consent grant, a trust level or a cloud model: those are
/// decided here. Unknown fields are refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatRequest {
    thread_id: Uuid,
    message: String,
    /// What the typed text is about. Absent or `null`: decided here (Issue #99, `ADR-060`: the
    /// Stage 1 floor, the Stage 2 vault entities and the Stage 3 local intent router).
    /// A set is the user's explicit choice; hard PII in the text still adds `finance`.
    #[serde(default)]
    domains: Option<BTreeSet<DomainTag>>,
    #[serde(default)]
    target: RouteTarget,
    /// Look up stored memories and records that match the message (Layer B). Their domains then
    /// apply to the thread. On unless the client turns it off.
    #[serde(default = "yes")]
    use_memory: bool,
    /// Answers an earlier `consent_required` event for this same message with "allow once".
    consent_token: Option<String>,
    /// An installed local model to use for this turn instead of the configured one. Only applies
    /// when the turn stays local; cloud-passthrough tags (`:cloud`, `-cloud`) are refused.
    local_model: Option<String>,
    /// Reasoning effort for this turn (Issue #12e). `auto` (the default) lets the router decide.
    /// Bound into a consent question: an answer must ask for the same effort.
    #[serde(default)]
    effort: ReasoningEffort,
    /// Where the message was typed: `full` (default) or `quick`. Shapes `auto` only.
    #[serde(default)]
    surface: TurnSurface,
    /// Issue #45: files attached to this turn (at most 4). Any of them keeps the whole turn on
    /// this device; only a badge per file is stored with the message.
    #[serde(default)]
    attachments: Vec<ChatAttachmentInput>,
}

impl ChatRequest {
    /// Builds a standard turn request for a voice satellite so voice and chat share the exact same
    /// Stage 1 / Stage 2 (vault entities) / Stage 3 (intent) / Layer B (recall) / tool-offer
    /// pipeline (`request::build_request_with`). When `allow_vault` is `false` (Household-only
    /// satellite), `use_memory` is forced `false` in code so no personal vault recall runs.
    pub(crate) fn for_voice(thread_id: Uuid, message: String, allow_vault: bool) -> Self {
        Self {
            thread_id,
            message,
            domains: None,
            target: RouteTarget::ForceLocal,
            use_memory: allow_vault,
            consent_token: None,
            local_model: None,
            effort: ReasoningEffort::Off,
            surface: TurnSurface::QuickChat,
            attachments: Vec::new(),
        }
    }
}

/// Runs the shared chat turn-preparation pipeline (Stage 1/2/3 domains, Layer B vault recall,
/// verified cards, tool offers, and local ambient context) for a voice satellite turn.
pub(crate) async fn prepare_voice_request(
    state: &crate::AppState,
    thread_id: Uuid,
    transcript: &str,
    allow_vault: bool,
) -> Result<(core_router::RouteRequest, bool), crate::error::ApiError> {
    let body = ChatRequest::for_voice(thread_id, transcript.to_owned(), allow_vault);
    let (req, _, stage3) = request::build_request_with_stage3(state, &body, None).await?;
    let needs_web_search = match stage3 {
        intent::Stage3::Answered(verdict) => {
            verdict.intent == intent::Intent::World && verdict.needs_web_search
        }
        intent::Stage3::Skipped | intent::Stage3::Unavailable => true,
    };
    Ok((req, needs_web_search))
}

const fn yes() -> bool {
    true
}

/// The domains of the typed text: the user's explicit choice, or Layer A's classification.
///
/// Hard PII adds `finance` either way. The router merges in the thread, its history and every
/// retrieved record, so nothing here can make a turn less private than its context.
///
/// Never empty: an empty choice (refused by [`chat`] before this) is classified like no choice.
///
/// Issue #52: Layer A runs on a hub that serves only the device domains in `capabilities`
/// ([`ActiveCapabilities::ALL`]: ungated). The user's explicit choice is kept exactly as given.
pub fn turn_domains(
    message: &str,
    chosen: Option<&BTreeSet<DomainTag>>,
    capabilities: ActiveCapabilities,
) -> BTreeSet<DomainTag> {
    match chosen.filter(|chosen| !chosen.is_empty()) {
        None => classify_prompt_with_capabilities(message, capabilities)
            .domains
            .into_iter()
            .collect(),
        Some(chosen) => {
            let mut domains = chosen.clone();
            let pii = scrub_hard_pii(message).redactions;
            if pii
                .iter()
                .any(|kind| matches!(kind, RedactionKind::Ssn | RedactionKind::CardNumber))
            {
                domains.insert(DomainTag::Finance);
            }
            domains
        }
    }
}

/// At most `max` characters of `text`, cut on a character boundary, with `…` if anything was cut.
fn truncate_chars(text: &str, max: usize) -> std::borrow::Cow<'_, str> {
    match text.char_indices().nth(max) {
        None => std::borrow::Cow::Borrowed(text),
        Some((end, _)) => std::borrow::Cow::Owned(format!("{}…", &text[..end])),
    }
}
