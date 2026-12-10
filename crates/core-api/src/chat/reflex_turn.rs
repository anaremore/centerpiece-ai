//! The turns no model answers: a reflex (Issue #56) and the guide sentence of a turn whose cards
//! are not connected (Issue #66).

use std::collections::BTreeSet;

use axum::response::sse::Event;
use chrono::Utc;
use core_mcp::{GateContext, McpInvokeOutcome, McpToolCall};
use core_router::RouteRequest;
use core_store::{AuditStore, MemoryStore, RawCaptureStore, SpaceStore, ThreadStore};
use core_types::{
    ActiveCapabilities, ChatMessage, ChatRole, DomainTag, TaintedContext, TrustTaint, TurnSurface,
};
use serde_json::json;
use tokio::sync::mpsc;
use tracing::warn;
use uuid::Uuid;

use crate::{
    auth::Actor, error::ApiError, profile::RevisionView, records::audit_event, AppState,
};

use super::{
    stream::{cards_event, error_event, event, router_error},
    truncate_chars, turn_domains,
    use_tools::{
        approval_question, approval_wait_note, refreshed_media_cards, refreshed_smart_home_cards,
        tool_failure_note,
    },
};

/// The model name a reflex turn (Issue #56) is labelled with in its events and stored reply. No
/// model ran; this says so.
pub(crate) const REFLEX_MODEL: &str = "reflex";

/// Issue #56 (`ADR-034`): runs a reflex ([`crate::reflex`]) as one complete turn, with no model.
///
/// The call goes through [`core_mcp::McpHost::invoke`] exactly like a model's tool call: the
/// privacy gate (taint: the typed message's domains and the tool's, trusted, bound to the thread,
/// and local-only on a locked thread, as [`tainted_call`] does), the approval queue (an
/// `approval_required` event, as in [`use_tools`]) and the host's audit log. On success the user
/// sees `start`, the one-sentence confirmation as `delta`, the refreshed `smart_home` or `media`
/// card as `cards`, and `done`. The user message and the reply, which ends with the host's own
/// `[Action run: ...]` breadcrumb (Issue #50), are stored pinned local, so the next model turn
/// sees what was done and no cloud prompt ever carries it.
pub(super) async fn run_reflex_turn(
    state: AppState,
    actor: Actor,
    thread: core_types::ChatThread,
    message: String,
    action: crate::reflex::ReflexAction,
    surface: TurnSurface,
    events: mpsc::Sender<Event>,
) {
    let started = std::time::Instant::now();
    let last = match reflex_turn(&state, actor, &thread, &message, action, &events).await {
        Ok(Some(last)) => last,
        // The client left before anything ran.
        Ok(None) => return,
        Err(err) => router_error(&err.into()),
    };
    record_reflex_usage(&state, surface, started).await;
    let _ = events.send(last).await;
}

/// Issue #63a: a reflex turn's `usage_events` row: no model, no tokens, how long it took.
async fn record_reflex_usage(state: &AppState, surface: TurnSurface, started: std::time::Instant) {
    use core_store::UsageStore as _;
    let event = core_store::UsageEvent {
        id: Uuid::new_v4(),
        created_at: Utc::now(),
        lane: core_store::UsageLane::Reflex,
        provider_kind: REFLEX_MODEL.to_owned(),
        profile_label: REFLEX_MODEL.to_owned(),
        model: REFLEX_MODEL.to_owned(),
        surface: core_router::usage_surface(surface, core_router::LocalPriority::Interactive),
        privacy_class: core_store::PrivacyClass::ReflexLocal,
        prompt_tokens: 0,
        cached_tokens: 0,
        completion_tokens: 0,
        tokens_estimated: false,
        cost_micro_usd: 0,
        omitted_turns: 0,
        redaction_count: 0,
        failover_hops: 0,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    };
    if let Err(err) = state.store.record_usage_event(&event).await {
        warn!(error = %err, "cannot record a reflex turn in the usage ledger");
    }
}

async fn reflex_turn(
    state: &AppState,
    actor: Actor,
    thread: &core_types::ChatThread,
    message: &str,
    action: crate::reflex::ReflexAction,
    events: &mpsc::Sender<Event>,
) -> Result<Option<Event>, core_store::StoreError> {
    let request_id = Uuid::new_v4();
    let policy = state.router.policy().await;
    let (active_space, missing_space) = match thread.space_id {
        Some(space_id) => match state.store.get_space(space_id).await? {
            Some(space) => (Some(space), false),
            None => (None, true),
        },
        None => (None, false),
    };
    let space_local_only = missing_space
        || active_space
            .as_ref()
            .is_some_and(|space| space.is_local_only(&policy));
    let mut domains = turn_domains(message, None, ActiveCapabilities::ALL);
    if let Some(space) = &active_space {
        domains.insert(space.domain);
    }
    if let Some(domain) = state.mcp.domain(action.server) {
        domains.insert(domain);
    }
    let trust = TrustTaint::TrustedUser;
    let start = event(
        "start",
        json!({
            "request_id": request_id,
            "thread_id": thread.id,
            "backend": "local",
            "model": REFLEX_MODEL,
            "domains": domains,
            "trust": trust,
            "locked_local": thread.locked_local || space_local_only,
            "pinned_local": true,
            "omitted_turns": 0,
            "retrieved_count": 0,
            "reflex": true,
        }),
    );
    if events.send(start).await.is_err() {
        return Ok(None);
    }
    let Ok(call) = McpToolCall::new(action.server, action.tool, &action.arguments) else {
        return Ok(Some(error_event("reflex_failed", "That command could not be run.")));
    };
    let user = ChatMessage {
        id: Uuid::new_v4(),
        thread_id: thread.id,
        role: ChatRole::User,
        content: message.to_owned(),
        domains: domains.clone(),
        trust,
        model_used: None,
        created_at: Utc::now(),
        cards: Vec::new(),
        // Home and media state never reach a cloud prompt through this turn.
        pinned_local: true,
    };
    state.store.append_message(&user).await?;

    let mut tainted = TaintedContext::new_multi(call.clone(), domains.iter().copied(), trust)
        .with_thread_id(thread.id);
    if thread.locked_local || space_local_only {
        tainted = tainted.force_local();
    }
    let gate = GateContext {
        policy: &policy,
        consent: None,
        is_unattended: false,
    };
    let mut reply_domains = domains.clone();
    let mut reply_trust = trust;
    let mut breadcrumbs = Vec::new();
    let mut cards = Vec::new();
    let (reply, outcome) = match state.mcp.invoke(tainted, gate).await {
        Ok(McpInvokeOutcome::Completed { output }) => {
            reply_domains.extend(output.domains().iter().copied());
            reply_trust = reply_trust.combine(output.trust());
            let result = output.as_local_ref();
            if result.is_error {
                // The tool's own words ("Desk lamp cannot show that color."); nothing was done,
                // so no breadcrumb says it was.
                let text = result.text();
                let text = text.trim();
                let reply = if text.is_empty() {
                    format!("{} on {} could not be used.", call.tool_name(), call.server_id())
                } else {
                    truncate_chars(text, MAX_REFLEX_NOTE_CHARS).into_owned()
                };
                (reply, "tool_error")
            } else {
                breadcrumbs.push(core_router::action_breadcrumb(
                    &format!("{}__{}", call.server_id(), call.tool_name()),
                    call.arguments_json(),
                ));
                (action.confirmation, "completed")
            }
        }
        Ok(McpInvokeOutcome::ApprovalRequired {
            approval_id,
            expires_at,
        }) => {
            let question =
                approval_question(&state.mcp, &state.store, &call, approval_id, expires_at).await;
            // If the client is gone, the approval still waits in the queue.
            let _ = events.send(event("approval_required", question)).await;
            (
                approval_wait_note(call.tool_name(), call.server_id()),
                "approval_required",
            )
        }
        Err(err) => (tool_failure_note(&call, &err), "blocked"),
    };
    // The answer first, so it can be read or spoken while the card settles.
    let _ = events.send(event("delta", json!({ "text": reply }))).await;
    if outcome == "completed" {
        let refreshed = if call.server_id() == crate::hue_tools::HUE_SERVER_ID {
            refreshed_smart_home_cards(state, &[]).await
        } else if call.server_id() == crate::spotify_tools::SPOTIFY_SERVER_ID {
            refreshed_media_cards(state, &[]).await
        } else {
            None
        };
        if let Some(refreshed) = refreshed {
            let _ = events.send(cards_event(&refreshed)).await;
            cards = refreshed;
        }
    }
    for card in &cards {
        reply_domains.extend(card.taint_domains());
        reply_trust = reply_trust.combine(card.trust);
    }
    let reply = ChatMessage {
        id: Uuid::new_v4(),
        thread_id: thread.id,
        role: ChatRole::Assistant,
        content: core_router::with_action_breadcrumbs(&reply, &breadcrumbs),
        domains: reply_domains.clone(),
        trust: reply_trust,
        model_used: Some(REFLEX_MODEL.to_owned()),
        created_at: Utc::now(),
        cards,
        pinned_local: true,
    };
    state.store.append_message(&reply).await?;
    // Metadata only: which tool, never its arguments or the message.
    let mut audit = audit_event(
        actor,
        "chat_reflex",
        outcome,
        json!({
            "request_id": request_id,
            "thread_id": thread.id,
            "server_id": call.server_id(),
            "tool_name": call.tool_name(),
        }),
    );
    audit.domains = reply_domains;
    audit.trust = reply_trust;
    if let Err(err) = state.store.append_audit_event(&audit).await {
        warn!(error = %err, "could not record a reflex turn");
    }
    Ok(Some(event(
        "done",
        json!({ "message_id": reply.id, "model": REFLEX_MODEL }),
    )))
}

/// Stored messages of the thread [`not_connected_guide`] looks at.
const GUIDE_HISTORY_SCAN: usize = 64;

/// Issue #66: the guide sentence for a turn that has nothing to answer from but cards that are
/// not connected ([`crate::not_connected::guide_reply`]), and whether the turn is local-only: its
/// thread is locked, or one of its domains (typed or of a card) is `LocalOnly`, as the router
/// would decide it.
pub(super) async fn not_connected_guide(
    state: &AppState,
    request: &RouteRequest,
    use_memory: bool,
) -> Result<Option<Guide>, ApiError> {
    if !crate::not_connected::may_guide(request) {
        return Ok(None);
    }
    // Issue #112 review (B1): for cardless personal domains (`Vision`, `Audio`, `Activity`),
    // never claim the vault has no saved records when memory retrieval was turned off or when
    // the store actually holds a memory or capture in any of the requested domains.
    if request.verified_cards.is_empty() {
        if !use_memory {
            return Ok(None);
        }
        for domain in &request.input_domains {
            let has_memory = !state
                .store
                .list_memories(&core_store::MemoryFilter {
                    domain: Some(*domain),
                    limit: Some(1),
                    ..Default::default()
                })
                .await?
                .is_empty();
            if has_memory {
                return Ok(None);
            }
            let has_capture = !state
                .store
                .list_raw_captures(&core_store::RawCaptureFilter {
                    domain: Some(*domain),
                    limit: Some(1),
                    ..Default::default()
                })
                .await?
                .is_empty();
            if has_capture {
                return Ok(None);
            }
            if *domain == DomainTag::Vision {
                use core_store::VaultPhotoStore;
                let has_photo = !state
                    .store
                    .list_vault_photos(&core_store::VaultPhotoFilter {
                        source: None,
                        limit: Some(1),
                    })
                    .await?
                    .is_empty();
                if has_photo {
                    return Ok(None);
                }
            }
        }
    }
    let thread = state
        .store
        .get_thread(request.thread_id)
        .await?
        .ok_or_else(|| ApiError::not_found("thread"))?;
    let history = state
        .store
        .list_messages(request.thread_id, Some(GUIDE_HISTORY_SCAN))
        .await?;
    let Some(reply) = crate::not_connected::guide_reply(request, &history, REFLEX_MODEL) else {
        return Ok(None);
    };
    let mut domains = request.input_domains.clone();
    for card in &request.verified_cards {
        domains.extend(card.taint_domains());
    }
    let policy = state.router.policy().await;
    let space_local_only = match thread.space_id {
        Some(space_id) => match state.store.get_space(space_id).await? {
            Some(space) => space.is_local_only(&policy),
            // Missing Space row fails closed.
            None => true,
        },
        None => false,
    };
    Ok(Some(Guide {
        reply,
        local_only: thread.locked_local
            || request.force_local_only
            || space_local_only
            || policy.contains_local_only(&domains),
    }))
}

/// The deterministic answer of a not-connected turn or local zero-LLM reflex (e.g. timers).
pub(super) struct Guide {
    reply: String,
    /// The turn sees local-only data: shown locked and stored pinned, like a routed turn.
    local_only: bool,
}

impl Guide {
    pub(super) fn local_reply(reply: String, local_only: bool) -> Self {
        Self { reply, local_only }
    }
}

/// Issue #66: answers a not-connected turn like a reflex: `start`, its cards, the guide sentence
/// as one `delta`, `done`. No model runs and nothing is offered to the cloud. The user message
/// and the reply (with its cards) are stored with the turn's own domains, like a routed turn.
pub(super) async fn run_guide_turn(
    state: AppState,
    actor: Actor,
    request: RouteRequest,
    guide: Guide,
    profile_update: Option<RevisionView>,
    events: mpsc::Sender<Event>,
) {
    let started = std::time::Instant::now();
    if let Some(update) = profile_update {
        let _ = events.send(event("profile_updated", update)).await;
    }
    let last = match guide_turn(&state, actor, &request, guide, &events).await {
        Ok(Some(last)) => last,
        // The client left before anything was stored.
        Ok(None) => return,
        Err(err) => router_error(&err.into()),
    };
    record_reflex_usage(&state, request.surface, started).await;
    let _ = events.send(last).await;
}

async fn guide_turn(
    state: &AppState,
    actor: Actor,
    request: &RouteRequest,
    guide: Guide,
    events: &mpsc::Sender<Event>,
) -> Result<Option<Event>, core_store::StoreError> {
    let request_id = Uuid::new_v4();
    let mut domains = request.input_domains.clone();
    let mut trust = request.input_trust;
    for card in &request.verified_cards {
        domains.extend(card.taint_domains());
        trust = trust.combine(card.trust);
    }
    let start = event(
        "start",
        json!({
            "request_id": request_id,
            "thread_id": request.thread_id,
            "backend": "local",
            "model": REFLEX_MODEL,
            "domains": domains,
            "trust": trust,
            "locked_local": guide.local_only,
            "pinned_local": guide.local_only,
            "omitted_turns": 0,
            "retrieved_count": 0,
            "reflex": true,
        }),
    );
    if events.send(start).await.is_err() {
        return Ok(None);
    }
    if !request.verified_cards.is_empty() {
        let _ = events.send(cards_event(&request.verified_cards)).await;
    }
    let user = ChatMessage {
        id: Uuid::new_v4(),
        thread_id: request.thread_id,
        role: ChatRole::User,
        content: request.user_message.clone(),
        domains: request.input_domains.clone(),
        trust: request.input_trust,
        model_used: None,
        created_at: Utc::now(),
        cards: Vec::new(),
        pinned_local: guide.local_only,
    };
    state.store.append_message(&user).await?;
    let _ = events
        .send(event("delta", json!({ "text": guide.reply })))
        .await;
    let reply = ChatMessage {
        id: Uuid::new_v4(),
        thread_id: request.thread_id,
        role: ChatRole::Assistant,
        content: guide.reply,
        domains: domains.clone(),
        trust,
        model_used: Some(REFLEX_MODEL.to_owned()),
        created_at: Utc::now(),
        cards: request.verified_cards.clone(),
        pinned_local: guide.local_only,
    };
    state.store.append_message(&reply).await?;
    // Metadata only: which card domains, never the message.
    let card_domains: BTreeSet<DomainTag> =
        request.verified_cards.iter().map(|card| card.domain).collect();
    let mut audit = audit_event(
        actor,
        "chat_not_connected",
        "answered",
        json!({
            "request_id": request_id,
            "thread_id": request.thread_id,
            "card_domains": card_domains,
        }),
    );
    audit.domains = domains;
    audit.trust = trust;
    if let Err(err) = state.store.append_audit_event(&audit).await {
        warn!(error = %err, "could not record a not-connected turn");
    }
    Ok(Some(event(
        "done",
        json!({ "message_id": reply.id, "model": REFLEX_MODEL }),
    )))
}

/// Longest tool error a reflex turn shows (characters).
const MAX_REFLEX_NOTE_CHARS: usize = 300;
