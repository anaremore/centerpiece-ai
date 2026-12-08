//! A new turn's `RouteRequest`: its domains (Layer A and the topic a short follow-up carries),
//! Layer B context, cards, tool offer and local ambient context.

use std::{collections::BTreeSet, sync::Arc};

use chrono::{DateTime, Utc};
use core_router::{RouteRequest, RouteTarget, TurnAttachments};
use core_store::ThreadStore;
use core_types::{
    ActiveCapabilities, ChatRole, DomainPolicy, DomainTag, TaintedContext, TrustTaint,
    CAPABILITY_GATED_DOMAINS,
};
use uuid::Uuid;

use crate::{cards::hydrate_turn_cards, error::ApiError, tools, AppState};

use super::{
    retrieval::retrieve_turn_context,
    tool_offer::{active_capabilities, offered_tools},
    turn_domains, ChatRequest,
};

/// The request for a new turn without attachments, and when its thread last changed.
#[cfg(test)]
pub(crate) async fn build_request(
    state: &AppState,
    body: &ChatRequest,
) -> Result<(RouteRequest, DateTime<Utc>), ApiError> {
    build_request_with(state, body, None).await
}

/// The request for a new turn, and when its thread last changed (for a consent question). Its
/// validated attachments (Issue #45) keep it local and so decide which tools it is offered
/// (Issue #48).
pub(crate) async fn build_request_with(
    state: &AppState,
    body: &ChatRequest,
    attachments: Option<TaintedContext<Arc<TurnAttachments>>>,
) -> Result<(RouteRequest, DateTime<Utc>), ApiError> {
    let thread = state
        .store
        .get_thread(body.thread_id)
        .await?
        .ok_or_else(|| ApiError::not_found("thread"))?;
    let TypedDomains { mut domains, own: mut own_domains } =
        typed_turn_domains(state, body, ActiveCapabilities::ALL).await?;
    // Issue #52: a device domain found in the typed words counts only on a hub that can serve it.
    // Read only when Layer A or a carried topic found one; an explicit choice is never gated.
    if body.domains.is_none() && domains.iter().any(|d| CAPABILITY_GATED_DOMAINS.contains(d)) {
        let capabilities = active_capabilities(state).await?;
        if capabilities != ActiveCapabilities::ALL {
            TypedDomains { domains, own: own_domains } =
                typed_turn_domains(state, body, capabilities).await?;
        }
    }
    let mut request = RouteRequest::new(
        body.thread_id,
        body.message.clone(),
        domains.clone(),
        TrustTaint::TrustedUser,
    );
    request.target = body.target;
    let mut wants_ambient = false;
    if body.use_memory {
        // Issue #55: a follow-up carries the salient words of the turns before it into Layer B,
        // read only from turns it may see. All of them only if it certainly stays on this device.
        let policy = state.router.policy().await;
        // An explicit `public` choice pulls in no personal records. It does not lower anything
        // the thread already carries. Issue #97b (Fix R1, B1 / SF-2): an `auto` turn that Layer A
        // found strictly `public` and that opens with an explicit request to search the web
        // ("search the web for the latest ai news") also skips personal recall, ONLY when web
        // search is enabled and actually usable for this turn (policy switch on, `public`
        // CloudAllowed, no attachment, unlocked thread, no back-reference, and either a daemon
        // search provider is configured or a native-WebSearch Cloud CLI can handle the turn).
        let only_public = [DomainTag::Public];
        let public_only = match &body.domains {
            Some(chosen) => chosen.iter().eq(only_public.iter()),
            None => {
                let candidate = domains.iter().eq(only_public.iter())
                    && own_domains.iter().eq(only_public.iter())
                    && thread.taint_domains.iter().all(|d| *d == DomainTag::Public)
                    && policy.allow_cloud_web_search
                    && policy.policy_for(DomainTag::Public) == DomainPolicy::CloudAllowed
                    && !thread.locked_local
                    && attachments.is_none()
                    && core_types::back_reference(&body.message)
                        == core_types::BackReference::None
                    && explicit_web_search_request(&body.message);
                if candidate {
                    let cli_search = state
                        .router
                        .cloud_info()
                        .is_some_and(|cloud| !cloud.supports_tools && cloud.provider_kind != "gemini_cli")
                        && body.target != RouteTarget::ForceLocal;
                    cli_search
                        || (state.web_images.is_registered()
                            && state.web_images.search.configured(&state.store).await)
                } else {
                    false
                }
            }
        };
        let may_read_local = thread.locked_local
            || attachments.is_some()
            || body.target == RouteTarget::ForceLocal
            || domains.is_empty()
            || policy.contains_local_only(&domains);
        let own = crate::cards::retrieval_tokens(&body.message);
        let carried = crate::ambient::carried_tokens(
            state,
            body.thread_id,
            &body.message,
            &own,
            may_read_local,
            &policy,
        )
        .await?;
        request.retrieved_memories =
            retrieve_turn_context(state, &body.message, &carried, &domains, public_only).await?;
        // Issue #17a: deterministic cards for the card domains the turn is about. Their domains
        // and trust are merged by the router before it decides anything, and a consent question
        // keeps them with the request, so nothing about them is sent before consent. Issue #52:
        // only the turn's own domains choose cards; the records retrieved above taint the turn
        // (each keeps its own domain and trust in `retrieved_memories`) but never add a card.
        // Issue #57: nor does a topic carried by a short follow-up. "umlah?" after "show me my
        // hue lights" keeps `smart_home` for its route, taint and tool offer, but does not show
        // the same card again (with its grounding directive, the model re-summarized the lights
        // instead of answering). A tool that changes the home still refreshes its card.
        if !public_only {
            request.verified_cards = hydrate_turn_cards(state, &body.message, &own_domains).await?;
            wants_ambient = true;
        }
    }
    request.attachments = attachments;
    let offer = offered_tools(state, body, &request, &domains, &thread).await;
    request.tools = offer.tools;
    request.on_device_tools = tools::on_device_tools(&state.mcp, &request.tools);
    // Issue #97 (`ADR-059`): a turn offered `web__search` gets no local ambient context. The
    // LifeMap names personal domains; a model that saw them could put them in a query, and the
    // call would then be refused as not strictly `public` (`web_search::call_allowed`).
    let offers_web_search = request
        .tools
        .iter()
        .any(|tool| tool.name == crate::web_search::tool_definition().name);
    if wants_ambient && !offers_web_search {
        // Issue #55 (`ADR-033`): local-only ambient context. Inert here: never part of the turn's
        // taint, so it cannot decide the route; the router renders it into a local prompt only,
        // after the turn was decided to run on this device. Built after the tool offer (Issue
        // #57): a turn offered tools gets none of its `UntrustedExternal` parts.
        request.local_ambient = crate::ambient::local_ambient(
            state,
            body.thread_id,
            Utc::now(),
            !request.tools.is_empty(),
        )
        .await;
    }
    if offer.pin_local {
        request.target = RouteTarget::ForceLocal;
    }
    request.local_model = body.local_model.as_deref().map(|m| m.trim().to_owned());
    request.effort = body.effort;
    request.surface = body.surface;
    Ok((request, thread.updated_at))
}

/// Issue #97b: the polite openers allowed before an explicit web search request.
const WEB_SEARCH_POLITE: &[&str] = &["please ", "can you ", "could you "];
/// Issue #97b: the openers of an explicit public web search request.
const WEB_SEARCH_OPENERS: &[&str] = &[
    "search the web for ",
    "search the internet for ",
    "search online for ",
    "look up online ",
    "web search for ",
];

/// Issue #97b: whether `message` (trimmed, lowercased, whitespace squeezed) opens with an explicit
/// request to search the public web, optionally after one polite opener, and asks for something.
/// Only words, never a domain: Layer A decides the domains, and this is used only on a turn Layer A
/// already found strictly `public`.
pub(crate) fn explicit_web_search_request(message: &str) -> bool {
    let lower = message
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let rest = WEB_SEARCH_POLITE
        .iter()
        .find_map(|polite| lower.strip_prefix(polite))
        .unwrap_or(&lower);
    WEB_SEARCH_OPENERS.iter().any(|opener| {
        rest.strip_prefix(opener)
            .is_some_and(|asked| asked.chars().any(char::is_alphanumeric))
    })
}

/// The domains of a new turn's typed text.
struct TypedDomains {
    /// The turn's domains: its own and, without an explicit choice, the topic a short follow-up
    /// carries. They decide its route, taint and tool offer.
    domains: BTreeSet<DomainTag>,
    /// Only the message's own (explicit or Layer A) domains. They choose its read-only cards
    /// (Issue #57).
    own: BTreeSet<DomainTag>,
}

/// The domains of the typed text ([`turn_domains`]) and, without an explicit choice, the topic
/// a short follow-up carries ([`follow_up_carry`]), both on a hub that serves `capabilities`.
async fn typed_turn_domains(
    state: &AppState,
    body: &ChatRequest,
    capabilities: ActiveCapabilities,
) -> Result<TypedDomains, ApiError> {
    let own = turn_domains(&body.message, body.domains.as_ref(), capabilities);
    let mut domains = own.clone();
    if body.domains.is_none() {
        if let Some(carried) =
            follow_up_carry(state, body.thread_id, &body.message, capabilities).await?
        {
            domains.remove(&DomainTag::Public);
            domains.extend(carried);
        }
    }
    Ok(TypedDomains { domains, own })
}

/// Earlier user messages read to find the topic a short follow-up continues.
const FOLLOW_UP_LOOKBACK_MESSAGES: usize = 8;

/// Issue #37: the topical domains a short follow-up ("play it", "what about now?", "turn them
/// off") carries forward from the earlier user messages of its thread
/// ([`core_types::follow_up_domains`]). Only ever adds domains to a turn. Issue #52: never a
/// device domain the hub cannot serve.
async fn follow_up_carry(
    state: &AppState,
    thread_id: Uuid,
    message: &str,
    capabilities: ActiveCapabilities,
) -> Result<Option<Vec<DomainTag>>, ApiError> {
    if !core_types::is_short_follow_up(message) {
        return Ok(None);
    }
    let earlier = state
        .store
        .list_messages(thread_id, Some(FOLLOW_UP_LOOKBACK_MESSAGES))
        .await?;
    Ok(core_types::follow_up_domains_with_capabilities(
        message,
        earlier
            .iter()
            .rev()
            .filter(|m| m.role == ChatRole::User)
            .map(|m| m.content.as_str()),
        capabilities,
    ))
}
