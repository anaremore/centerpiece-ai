//! A new turn's `RouteRequest`: its domains (Issue #99, `ADR-060`: the Stage 1 floor, the topic a
//! short follow-up carries, the Stage 2 vault entities and the Stage 3 local intent router, merged
//! monotonically), Layer B context, cards, tool offer and local ambient context.

use std::{collections::BTreeSet, sync::Arc};

use chrono::{DateTime, Utc};
use core_router::{space_brief_context, RouteRequest, RouteTarget, TurnAttachments};
use core_store::{SpaceStore, ThreadStore};
use core_types::{
    ActiveCapabilities, ChatRole, DomainTag, TaintedContext, TrustTaint, CAPABILITY_GATED_DOMAINS,
};
use uuid::Uuid;

use crate::{cards::hydrate_turn_cards, error::ApiError, tools, AppState};

use super::{
    intent::{monotonic_merge, IntentInput, Stage3, StageInputs},
    retrieval::{retrieve_turn_context_with_pinned, RecallMode},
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
    let (request, updated_at, _) = build_request_with_stage3(state, body, attachments).await?;
    Ok((request, updated_at))
}

pub(crate) async fn build_request_with_stage3(
    state: &AppState,
    body: &ChatRequest,
    attachments: Option<TaintedContext<Arc<TurnAttachments>>>,
) -> Result<(RouteRequest, DateTime<Utc>, Stage3), ApiError> {
    let t_total = std::time::Instant::now();
    let thread = state
        .store
        .get_thread(body.thread_id)
        .await?
        .ok_or_else(|| ApiError::not_found("thread"))?;
    // Issue #107 (`ADR-072`): load the thread's taint-scoped Space if assigned.
    // Fails closed if the Space row's AEAD authentication fails (e.g., tampered floor/domain)
    // or if the Space row is missing (`Ok(None)`).
    let (active_space, missing_space) = match thread.space_id {
        Some(space_id) => match state.store.get_space(space_id).await? {
            Some(space) => (Some(space), false),
            None => (None, true),
        },
        None => (None, false),
    };
    let mut typed = typed_turn_domains(state, body, ActiveCapabilities::ALL).await?;
    // Issue #52: a device domain found in the typed words counts only on a hub that can serve it.
    // Read only when Stage 1 or a carried topic found one; an explicit choice is never gated.
    if body.domains.is_none()
        && typed
            .own
            .iter()
            .chain(&typed.carried)
            .any(|d| CAPABILITY_GATED_DOMAINS.contains(d))
    {
        let capabilities = active_capabilities(state).await?;
        if capabilities != ActiveCapabilities::ALL {
            typed = typed_turn_domains(state, body, capabilities).await?;
        }
    }
    let t_routing = std::time::Instant::now();
    let routing = match &body.domains {
        Some(_) => explicit_routing(&typed.own),
        None => auto_routing(state, body, &thread, attachments.is_some(), &typed).await?,
    };
    let stage_routing_ms = t_routing.elapsed().as_millis() as u64;
    let policy = state.router.policy().await;
    let mut domains = routing.domains.clone();
    let own_domains = routing.own.clone();
    let mut recall_mode = routing.recall;
    let mut space_local_only = missing_space;
    if let Some(space) = &active_space {
        // Monotonically union the Space's domain into the turn's domains.
        domains.insert(space.domain);
        if domains.iter().any(|d| *d != DomainTag::Public) {
            domains.remove(&DomainTag::Public);
        }
        space_local_only = space.is_local_only(&policy);
        if recall_mode == RecallMode::PublicOnly
            && (space.domain != DomainTag::Public || space_local_only)
        {
            recall_mode = RecallMode::Filtered;
        }
    } else if missing_space && recall_mode == RecallMode::PublicOnly {
        recall_mode = RecallMode::Filtered;
    }
    let mut request = RouteRequest::new(
        body.thread_id,
        body.message.clone(),
        domains.clone(),
        TrustTaint::TrustedUser,
    );
    request.target = body.target;
    request.force_local_only = space_local_only;
    // Issue #99: Stage 3's image topic, only on a turn that is `public` alone. Pre-hydration
    // checks again everything the turn carries (`web_images::prehydration_query`). A turn that
    // dropped the private topic of the turn before it searches nothing at all (review SF1).
    // Issue #107 (`ADR-072`): a `LocalOnly` Space also blocks all outbound public web search
    // and image pre-hydration.
    request.public_search_blocked = routing.search_blocked || space_local_only;
    if !request.public_search_blocked && domains.iter().all(|d| *d == DomainTag::Public) {
        request.image_query = routing.image_query.clone();
    }
    let mut wants_ambient = false;
    let mut stage_recall_and_cards_ms: u64 = 0;
    if body.use_memory {
        let t_recall = std::time::Instant::now();
        // Issue #55: a follow-up carries the salient words of the turns before it into Layer B,
        // read only from turns it may see. All of them only if it certainly stays on this device.
        let may_read_local = thread.locked_local
            || request.force_local_only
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
        let pinned_sources: &[String] = active_space
            .as_ref()
            .map_or(&[], |s| s.pinned_sources.as_slice());
        // Issue #17a / #52 / #57: retrieval and card hydration are independent (`hydrate_turn_cards`
        // only depends on `own_domains`, never on retrieved records), so run them concurrently.
        let recall_fut = retrieve_turn_context_with_pinned(
            state,
            &body.message,
            &carried,
            &domains,
            recall_mode,
            pinned_sources,
        );
        if recall_mode != RecallMode::PublicOnly {
            let (memories_res, cards_res) = tokio::join!(
                recall_fut,
                hydrate_turn_cards(state, &body.message, &own_domains),
            );
            request.retrieved_memories = memories_res?;
            request.verified_cards = cards_res?;
            wants_ambient = true;
        } else {
            request.retrieved_memories = recall_fut.await?;
        }
        stage_recall_and_cards_ms = t_recall.elapsed().as_millis() as u64;
    }
    // Issue #107 (`ADR-072`): inject the active Space's non-empty project brief into Zone 3
    // (escaped via `sanitize_context_data`, never touching Zone 1).
    if let Some(brief_ctx) = active_space.as_ref().and_then(space_brief_context) {
        request.retrieved_memories.push(brief_ctx);
    }
    request.attachments = attachments;
    let t_tools = std::time::Instant::now();
    let offer = offered_tools(state, body, &request, &domains, &thread).await;
    let stage_tools_ms = t_tools.elapsed().as_millis() as u64;
    request.tools = offer.tools;
    request.on_device_tools = tools::on_device_tools(&state.mcp, &request.tools);
    // Issue #97 (`ADR-059`) & Issue #109: a turn offered `web__search` or `weather__get_forecast`
    // gets no local ambient context. The LifeMap names personal domains; a model that saw them
    // could put them in a query, and the call would then be refused as not strictly `public`.
    let offers_public_remote_tool = request.tools.iter().any(|tool| {
        tool.name == crate::web_search::tool_definition().name
            || tool.name == crate::weather::tool_definition().name
    });
    let mut stage_ambient_ms: u64 = 0;
    if wants_ambient && !offers_public_remote_tool {
        let t_ambient = std::time::Instant::now();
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
        stage_ambient_ms = t_ambient.elapsed().as_millis() as u64;
    }
    if offer.pin_local {
        request.target = RouteTarget::ForceLocal;
    }
    request.local_model = body.local_model.as_deref().map(|m| m.trim().to_owned());
    request.effort = body.effort;
    request.surface = body.surface;
    tracing::info!(
        stage_routing_ms,
        stage_recall_and_cards_ms,
        stage_tools_ms,
        stage_ambient_ms,
        total_prepare_ms = t_total.elapsed().as_millis() as u64,
        cards = request.verified_cards.len(),
        memories = request.retrieved_memories.len(),
        tools = request.tools.len(),
        "prepared chat turn"
    );
    Ok((request, thread.updated_at, routing.stage3))
}

/// A turn's domains and recall, decided by [`explicit_routing`] or [`auto_routing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TurnRouting {
    /// They decide the turn's route, taint and tool offer.
    pub(crate) domains: BTreeSet<DomainTag>,
    /// The message's own domains, without a carried topic: they choose its read-only cards
    /// (Issue #57).
    pub(crate) own: BTreeSet<DomainTag>,
    pub(crate) recall: RecallMode,
    /// Stage 3's image-search topic (Issue #99), only on a turn that is `public` alone.
    pub(crate) image_query: Option<String>,
    /// Issue #99 review (SF1): Stage 3 dropped a private topic the message carried from the turn
    /// before it (a soft carry). The turn may still go to the cloud, but nothing about it is
    /// searched on the web: no image pre-hydration, no `web__search_images`, no `web__search`.
    pub(crate) search_blocked: bool,
    /// What Stage 3 did (tests and the eval harness read it).
    pub(crate) stage3: Stage3,
}

/// An explicit domain choice: kept exactly as given (plus hard PII, [`turn_domains`]). An
/// explicit `public` pulls in no personal records; it does not lower anything the thread
/// already carries.
fn explicit_routing(own: &BTreeSet<DomainTag>) -> TurnRouting {
    let public_only = own.iter().eq([DomainTag::Public].iter());
    TurnRouting {
        domains: own.clone(),
        own: own.clone(),
        recall: if public_only {
            RecallMode::PublicOnly
        } else {
            RecallMode::Full
        },
        image_query: None,
        search_blocked: false,
        stage3: Stage3::Skipped,
    }
}

/// Issue #99 (`ADR-060`): an `auto` turn through the three stages and their monotonic merge
/// ([`super::intent::monotonic_merge`]).
///
/// - Stage 1 is `typed.own` (the floor), plus the topic a short follow-up carries when the
///   message leans on the turn before (`back_reference`). Without a back-reference, the carried
///   topic is Stage 3's to keep or drop (it is told the topic's bare name).
/// - Stage 2 is the vault entity index.
/// - Stage 3 is asked unless Stage 1 already found a personal domain or the turn has attachments.
///
/// Full personal recall (Layer B) runs when the merge says so (a back-reference to a private
/// topic does: the carried domain is in the floor), or the thread is locked to this device, or
/// the turn has attachments. A back-reference word alone ("is **it** worth it?", "what's new
/// **this** week?") never forces it: on a public or fresh thread it would let one-word ledger
/// merchants and newsletters taint a world turn. Otherwise, whether Stage 3 said `world` /
/// `chat` or did not answer, the turn recalls `Filtered`: the user's own records (which still
/// pin it) without `UntrustedExternal` memories, tasks and captures or one-word everyday merchant
/// coincidences. `PublicOnly` is an explicit `public` choice only (review B1): a Stage 3 answer
/// never hides a `TrustedUser` record whose body names the topic.
pub(crate) async fn auto_routing(
    state: &AppState,
    body: &ChatRequest,
    thread: &core_types::ChatThread,
    has_attachments: bool,
    typed: &TypedDomains,
) -> Result<TurnRouting, ApiError> {
    let leans_back = core_types::back_reference(&body.message) != core_types::BackReference::None;
    let mut floor = typed.own.clone();
    let soft_carry: &[DomainTag] = if leans_back {
        floor.extend(typed.carried.iter().copied());
        &[]
    } else {
        &typed.carried
    };
    if floor.iter().any(|d| *d != DomainTag::Public) {
        floor.remove(&DomainTag::Public);
    }
    let concrete = floor.iter().any(|d| *d != DomainTag::Public);
    let (entities_res, stage3) = if concrete || has_attachments {
        (state.entities.matches(state, &body.message).await, Stage3::Skipped)
    } else {
        let input = IntentInput {
            utterance: body.message.clone(),
            prior_domain: typed.carried.first().copied(),
        };
        let (ent, verdict) = tokio::join!(
            state.entities.matches(state, &body.message),
            state.intent.classify(&input),
        );
        let stage3 = match verdict {
            Some(verdict) => Stage3::Answered(verdict),
            None => Stage3::Unavailable,
        };
        (ent, stage3)
    };
    let entities = entities_res?;
    let merged = monotonic_merge(
        StageInputs {
            message: &body.message,
            floor: &floor,
            soft_carry,
            entities: &entities,
        },
        &stage3,
    );
    let recall = if merged.run_vault_recall || thread.locked_local || has_attachments {
        RecallMode::Full
    } else {
        RecallMode::Filtered
    };
    // Review SF1: the message carried a private topic and Stage 3's answer dropped it.
    let search_blocked = matches!(stage3, Stage3::Answered(_))
        && soft_carry
            .iter()
            .any(|d| *d != DomainTag::Public && !merged.domains.contains(d));
    let mut own = typed.own.clone();
    own.extend(merged.ai_domains.iter().copied());
    if !own.is_empty() && own.iter().any(|d| *d != DomainTag::Public) {
        own.remove(&DomainTag::Public);
    }
    Ok(TurnRouting {
        domains: merged.domains,
        own,
        recall,
        image_query: if search_blocked { None } else { merged.image_query },
        search_blocked,
        stage3,
    })
}

/// The domains of a new turn's typed text.
pub(crate) struct TypedDomains {
    /// Only the message's own domains: the explicit choice, or the Stage 1 floor.
    pub(crate) own: BTreeSet<DomainTag>,
    /// Without an explicit choice, the topic a short follow-up carries from the turns before it.
    pub(crate) carried: Vec<DomainTag>,
}

/// The domains of the typed text, both on a hub that serves `capabilities`: an explicit choice
/// ([`turn_domains`], plus hard PII), or the Stage 1 floor and the topic a short follow-up
/// carries ([`follow_up_carry`]).
async fn typed_turn_domains(
    state: &AppState,
    body: &ChatRequest,
    capabilities: ActiveCapabilities,
) -> Result<TypedDomains, ApiError> {
    if body.domains.is_some() {
        return Ok(TypedDomains {
            own: turn_domains(&body.message, body.domains.as_ref(), capabilities),
            carried: Vec::new(),
        });
    }
    let own: BTreeSet<DomainTag> =
        core_types::classify_floor_with_capabilities(&body.message, capabilities)
            .domains
            .into_iter()
            .collect();
    let carried = follow_up_carry(state, body.thread_id, &body.message, capabilities)
        .await?
        .unwrap_or_default();
    Ok(TypedDomains { own, carried })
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
    // Issue #99 review (B2): each earlier turn's stored domains (AEAD-bound with its row) join
    // what its text alone shows, so a topic Stage 2, Stage 3 or a retrieved record found on that
    // turn ("Who is Zephyrine Okafor?", "Costco totals?") is carried like a typed one.
    let stored: Vec<(&str, Vec<DomainTag>)> = earlier
        .iter()
        .rev()
        .filter(|m| m.role == ChatRole::User)
        .map(|m| (m.content.as_str(), m.domains.iter().copied().collect()))
        .collect();
    Ok(core_types::follow_up_domains_with_stored(
        message,
        stored.iter().map(|(text, domains)| (*text, domains.as_slice())),
        capabilities,
    ))
}
