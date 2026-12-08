use std::{
    collections::{BTreeSet, HashMap},
    convert::Infallible,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex as StdMutex, PoisonError,
    },
    time::Duration as StdDuration,
};

use axum::{
    extract::State,
    Json,
    http::StatusCode,
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse,
    },
};
use chrono::{DateTime, Utc};
use core_mcp::{GateContext, McpInvokeOutcome, McpToolCall};
use core_router::{
    validate_local_model_tag, BackendSwitch, TurnAttachments, CliFailureKind, CloudProfileHealth, ProfileState,
    RetrievedContext, RouteRequest, RouteTarget, RoutedStream, RouterError, RoutingDecision,
    StreamChunk, ToolCallDelta, ToolDefinition, TurnStatus, TurnStatusSink,
};
use core_store::{
    HealthMetricFilter, LedgerFilter, LedgerStore, MemoryFilter, MemorySearchHit, MemoryStore,
    RawCaptureFilter,
    ApprovalStore, AuditStore, RawCaptureStore, SecretVaultStore, TaskFilter, TaskStore,
    ThreadArchiveFilter, ThreadCursor, ThreadStore,
    TimeSeriesStore,
};
use core_types::{
    classify_prompt_with_capabilities, scrub_hard_pii, ActiveCapabilities, ChatMessage, ChatRole,
    DomainPolicy, DomainTag, HealthMetric, CAPABILITY_GATED_DOMAINS,
    HydratedCard, CARD_SCHEMA,
    LedgerTransaction, MemoryEntry, PrivacyPolicy, ReasoningEffort, ATTACHMENT_ONLY_PROMPT,
    RedactionKind, TaintedContext, TaskStatus, TrustTaint, TurnSurface,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{mpsc, watch, Notify};
use tokio_stream::{wrappers::ReceiverStream, StreamExt};
use tracing::warn;
use uuid::Uuid;

use crate::{
    attachments::{rejection_error, validate_attachments, ChatAttachmentInput},
    auth::Actor,
    cards::hydrate_turn_cards,
    consent::{Asked, Claim},
    error::{ApiError, ApiJson, ApiPath, ApiQuery},
    records::audit_event,
    profile::{apply_chat_intent, RevisionView},
    tools, AppState,
};

/// Memories added to a turn that asks for them.
const MAX_RETRIEVED_MEMORIES: usize = 4;
/// Ledger rows added to a turn whose words name a merchant or category.
const MAX_RETRIEVED_TRANSACTIONS: usize = 3;
/// Health metric types looked up for a turn, and readings shown per type.
const MAX_RETRIEVED_METRIC_TYPES: usize = 2;
const MAX_READINGS_PER_METRIC: usize = 3;
/// Broad fallback (Issue #13a): when a `finance` turn names no merchant or category, the most
/// recent ledger rows, with a summary line.
const MAX_RECENT_TRANSACTIONS: usize = 15;
/// Broad fallback: when a `health` turn names no stored metric, the latest readings of this many
/// metric types (each capped to [`MAX_READINGS_PER_METRIC`]), from this many recent readings.
const MAX_RECENT_METRIC_TYPES: usize = 4;
const RECENT_READINGS_SCAN: usize = 64;
/// Account balances (SimpleFIN balance memories) added to every `finance` turn, and how many
/// balance memories are read for them (selected by `source_ref` in SQL).
const MAX_ACCOUNT_BALANCES: usize = 8;
const BALANCE_SCAN_LIMIT: usize = 200;
/// Open tasks added to a turn whose words overlap their title.
const MAX_RETRIEVED_TASKS: usize = 3;
/// Unconsolidated captures added to a turn, and how far back they are looked for.
const MAX_RETRIEVED_CAPTURES: usize = 2;
const CAPTURE_LOOKBACK_HOURS: i64 = 72;
/// Open tasks and recent captures scanned per turn. Bounds the cost of a turn.
const TASK_SCAN_LIMIT: usize = 200;
const CAPTURE_SCAN_LIMIT: usize = 100;
/// Longest piece of a capture put in front of the model.
const MAX_CAPTURE_CHARS: usize = 600;
/// Longest piece of a memory's text put in front of the model. Drop-folder notes can be whole
/// documents; this keeps the prompt and a pending consent question bounded.
const MAX_MEMORY_CHARS: usize = 1_500;
/// Issue #65: the stored records a turn recalled, named on its `event: start`, at most this many,
/// each label at most this many characters.
const MAX_RECALLED_ITEMS: usize = 8;
const MAX_RECALLED_LABEL_CHARS: usize = 80;
/// How each kind of retrieved record starts as model context; [`recalled_item`] reads it back.
const TASK_CONTEXT_PREFIX: &str = "Open task: ";
const TRANSACTION_CONTEXT_PREFIX: &str = "Transaction: ";
const LEDGER_SUMMARY_PREFIX: &str = "Recent transactions summary: ";
const READING_CONTEXT_PREFIX: &str = "Health reading: ";
const CAPTURE_CONTEXT_PREFIX: &str = "Recent capture (";

/// There is deliberately no field for a consent grant, a trust level or a cloud model: those are
/// decided here. Unknown fields are refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatRequest {
    thread_id: Uuid,
    message: String,
    /// What the typed text is about. Absent or `null`: decided here (`classify_prompt`, Layer A).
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

/// Streams one turn as server-sent events: an optional `profile_updated` (a loopback profile
/// instruction was applied), an optional `status` (Issue #28: `{"phase": "loading_model", "model"}`
/// while the local server loads a cold model; it can come before `start`), `start`, any number of
/// `reasoning` (a thinking model's progress, never stored) and `delta`, then `done`. An `error` can
/// end the stream at any point. A `consent_required` means that nothing was sent or stored yet,
/// apart from a loopback profile instruction, which a `profile_updated` before it confirms.
///
/// If the model uses a tool, there is a `status` (`{"phase": "running_tool", "label"}`, Issue #70)
/// right before each call runs, an `approval_required` for each call that waits for the user, and
/// a second `start` before the local model answers with what the other calls returned.
pub async fn chat(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(mut body): ApiJson<ChatRequest>,
) -> Result<impl IntoResponse, ApiError> {
    // The route's body limit makes room for attached files (`MAX_CHAT_BODY_BYTES`, ~11 MiB); the
    // typed text keeps the usual request cap, so a turn without files cannot carry megabytes of
    // text to a model or hold a large relay slot. (The files' base64 is `Zeroizing`: wiped on drop.)
    if body.message.len() > crate::MAX_BODY_BYTES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "message_too_large",
            format!(
                "message is too long: at most {} KiB of text per turn; attach longer text as a file",
                crate::MAX_BODY_BYTES / 1024
            ),
        ));
    }
    // Issue #45: validated (and the request's copy wiped) before anything else is looked at.
    let attachments = validate_attachments(&mut body.attachments)
        .await
        .map_err(rejection_error)?;
    if attachments.is_some() {
        if body.consent_token.is_some() {
            return Err(ApiError::invalid(
                "attachments stay on this machine and never need a consent_token",
            ));
        }
        if body.message.trim().is_empty() {
            ATTACHMENT_ONLY_PROMPT.clone_into(&mut body.message);
        }
    }
    if body.message.trim().is_empty() {
        return Err(ApiError::invalid("message must not be empty"));
    }
    if body.domains.as_ref().is_some_and(BTreeSet::is_empty) {
        return Err(ApiError::invalid(
            "domains must not be empty; leave it out to have it decided automatically",
        ));
    }
    if !body.surface.is_interactive() {
        return Err(ApiError::invalid("surface must be \"full\" or \"quick\""));
    }
    if let Some(model) = &body.local_model {
        check_local_model(&state, model).await?;
    }
    // Issue #56 (`ADR-034`): an unambiguous, single-intent Hue or Spotify command is matched in
    // memory and run through the MCP host before any model or retrieval is involved. Not for a
    // consent answer, attached files, an explicit domain choice or a turn sent to the cloud.
    if body.consent_token.is_none()
        && attachments.is_none()
        && body.domains.is_none()
        && body.target != RouteTarget::ForceCloud
    {
        if let Some(action) = crate::reflex::match_for_state(&state, &body.message) {
            let thread = state
                .store
                .get_thread(body.thread_id)
                .await?
                .ok_or_else(|| ApiError::not_found("thread"))?;
            state.touch();
            let (events, receiver) = mpsc::channel(32);
            let guard = ActiveTurns::start(&state.turns, thread.id);
            let turn = run_reflex_turn(
                state,
                actor,
                thread,
                body.message,
                action,
                body.surface,
                events.clone(),
            );
            tokio::spawn(run_cancellable(guard, events, turn));
            let stream = ReceiverStream::new(receiver).map(Ok::<_, Infallible>);
            return Ok(Sse::new(stream).keep_alive(KeepAlive::default()));
        }
    }
    let (request, thread_updated_at) = match &body.consent_token {
        Some(token) => {
            if body.target == RouteTarget::ForceLocal {
                return Err(ApiError::invalid(
                    "consent_token cannot be combined with target=force_local",
                ));
            }
            let thread = state
                .store
                .get_thread(body.thread_id)
                .await?
                .ok_or_else(|| ApiError::not_found("thread"))?;
            let claim = Claim {
                thread_id: body.thread_id,
                message: &body.message,
                domains: body.domains.as_ref(),
                use_memory: body.use_memory,
                thread_updated_at: thread.updated_at,
                effort: body.effort,
                surface: body.surface,
            };
            let mut request = state
                .consents
                .redeem(token, &claim, Utc::now())
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::CONFLICT,
                        "consent_invalid",
                        "This permission has expired, was already used, or the thread changed since you were asked.",
                    )
                })?;
            // The policy may have become stricter while the user was deciding.
            let policy = state.router.policy().await;
            request.tools.retain(|tool| {
                if tool.name == crate::web_search::NEVER_RANKED
                    && !policy.allow_cloud_web_search
                {
                    return false;
                }
                tools::server_domain(&state.mcp, &tool.name)
                    .is_some_and(|d| policy.policy_for(d) == DomainPolicy::CloudAllowed)
            });
            (request, thread.updated_at)
        }
        None => build_request_with(&state, &body, attachments).await?,
    };

    // An explicit profile instruction typed on this machine ("Remember my goal: ...") is applied
    // before the turn, once: a consent retry of the same message is not read again (Issue #12d).
    // It is applied even if the turn then stops at `consent_required`: the profile change is
    // local, needs no consent, and is confirmed with its own `[Undo]`; the turn itself (the only
    // thing that may leave the machine) still waits for consent.
    let profile_update = if body.consent_token.is_none() {
        apply_chat_intent(&state, actor, &body.message).await
    } else {
        None
    };

    // Issue #66: a read-only question whose every card is not connected (or needs signing in
    // again), with nothing else to answer from, gets one plain sentence: no model, no consent.
    if body.consent_token.is_none() {
        if let Some(guide) = not_connected_guide(&state, &request).await? {
            state.touch();
            let (events, receiver) = mpsc::channel(32);
            let guard = ActiveTurns::start(&state.turns, request.thread_id);
            let turn = run_guide_turn(state, actor, request, guide, profile_update, events.clone());
            tokio::spawn(run_cancellable(guard, events, turn));
            let stream = ReceiverStream::new(receiver).map(Ok::<_, Infallible>);
            return Ok(Sse::new(stream).keep_alive(KeepAlive::default()));
        }
    }

    state.touch();
    // The turn runs in its own task: a client that hangs up must not interrupt the bookkeeping
    // between sending a message and recording what the thread has touched, nor the answer itself
    // (Issue #67: a phone switching networks). Only deleting the thread (Issue #21) or an explicit
    // stop (`POST /threads/:id/cancel`) stops it: registered before the task starts, so a delete
    // or stop right after this request cannot miss it.
    let (events, receiver) = mpsc::channel(32);
    let asked = Asked {
        use_memory: body.use_memory,
        domain_override: body.domains.clone(),
    };
    let guard = ActiveTurns::start(&state.turns, request.thread_id);
    tokio::spawn(run_cancellable_turn(
        guard,
        state,
        request,
        asked,
        thread_updated_at,
        profile_update,
        events,
    ));
    let stream = ReceiverStream::new(receiver).map(Ok::<_, Infallible>);
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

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

/// Issue #52: which capability-gated device domains this hub can serve, read from live state,
/// never from the typed text ([`ActiveCapabilities`]).
pub(crate) async fn active_capabilities(state: &AppState) -> Result<ActiveCapabilities, ApiError> {
    Ok(ActiveCapabilities {
        smart_home: serves_domain(state, DomainTag::SmartHome).await?,
        media: serves_domain(state, DomainTag::Media).await?,
    })
}

/// Whether the hub can serve `domain`: a paired Hue bridge, running or not (`smart_home`), or a
/// connected Spotify account (`media`), a running connector or `config.toml` source of the
/// domain, an MCP server of the domain with tools, or any memory or capture stored under it. The
/// built-in `hue` server is registered at start even without a bridge, so it does not count by
/// itself.
async fn serves_domain(state: &AppState, domain: DomainTag) -> Result<bool, ApiError> {
    let device = match domain {
        DomainTag::SmartHome => {
            state.hue.has_bridges()
                || state
                    .store
                    .list_secret_keys()
                    .await?
                    .iter()
                    .any(|key| crate::connectors::hue_slug_of_vault_key(key).is_some())
        }
        DomainTag::Media => crate::spotify_player::primary_slug(&state.store)
            .await?
            .is_some(),
        _ => false,
    };
    let connectors = state.connectors();
    if device || !connectors.sources_for(domain).is_empty() || connectors.is_base_domain(domain) {
        return Ok(true);
    }
    let builtin_hue = state.hue.builtin_tools.load(Ordering::SeqCst);
    let mcp_server = state.mcp.tools().iter().any(|tool| {
        !(builtin_hue && tool.server_id == crate::hue_tools::HUE_SERVER_ID)
            && state.mcp.domain(&tool.server_id) == Some(domain)
    });
    if mcp_server {
        return Ok(true);
    }
    let memories = MemoryFilter {
        domain: Some(domain),
        limit: Some(1),
        ..MemoryFilter::default()
    };
    if !state.store.list_memories(&memories).await?.is_empty() {
        return Ok(true);
    }
    let captures = RawCaptureFilter {
        domain: Some(domain),
        limit: Some(1),
        ..RawCaptureFilter::default()
    };
    Ok(!state.store.list_raw_captures(&captures).await?.is_empty())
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

/// A chosen local model must be well formed (`validate_local_model_tag`) and, for Ollama, listed by
/// the server as a model of its own. Ollama can serve a cloud model under a name without `cloud` in
/// it, so a name alone proves nothing. Checked before anything is stored or sent.
async fn check_local_model(state: &AppState, model: &str) -> Result<(), ApiError> {
    validate_local_model_tag(model).map_err(|_| {
        ApiError::invalid(
            "local_model must be a plain model name, not a cloud-passthrough tag (:cloud or -cloud)",
        )
    })?;
    state
        .router
        .verify_local_model(Some(model.trim()))
        .await
        .map_err(|_| {
            ApiError::invalid(
                "local_model is not a local model installed on the local server (or the server \
                 cannot be asked)",
            )
        })
}

/// Layer B: records across the stores that match the salient words of `message`, each carrying
/// its own stored domain and trust into the router. Bounded per store, so a turn stays fast.
///
/// `public_only` keeps only records stored as `public`: stores that hold only personal data
/// (`ledger_transactions`, `health_metrics`) are not read at all, and the others are filtered in
/// SQL, with a final check on top.
///
/// Broad questions (Issue #13a): when the typed text's `domains` include `finance` and no ledger
/// row matches its words ("how much did I spend this week?"), the most recent rows come instead,
/// with a summary line; likewise the latest readings for a `health` turn that names no stored
/// metric. A `finance` turn also gets up to 8 SimpleFIN account balances. None of this ever runs
/// for `public_only` or for a turn whose `domains` lack the domain, so a public turn never pulls
/// in personal records it did not name.
pub async fn retrieve_turn_context(
    state: &AppState,
    message: &str,
    carried: &[String],
    domains: &BTreeSet<DomainTag>,
    public_only: bool,
) -> Result<Vec<RetrievedContext>, ApiError> {
    // Issue #37: generic action verbs ("play", "turn", "check", ...) never match records.
    let own = crate::cards::retrieval_tokens(message);
    // Issue #55: the salient words a follow-up carries from the turns before it. They only ever
    // add matches: the gates that grow with the query (`min_overlap`) still count the message's
    // own words, so a record its own words found before is never lost to them.
    let mut tokens = own.clone();
    for word in carried.iter().take(crate::ambient::MAX_CARRIED_TOKENS) {
        if !tokens.iter().any(|t| core_store::salient::same_word(t, word)) {
            tokens.push(word.clone());
        }
    }
    let carried = &tokens[own.len()..];
    let broad_finance = !public_only && domains.contains(&DomainTag::Finance);
    let broad_health = !public_only && domains.contains(&DomainTag::Health);
    if tokens.is_empty() && !broad_finance && !broad_health {
        return Ok(Vec::new());
    }
    let store = &state.store;
    let mut out = Vec::new();

    let filter = MemoryFilter {
        domain: public_only.then_some(DomainTag::Public),
        // Issue #55 (`ADR-033`): thread digests reach a model only as `<recent_continuity>`.
        exclude_source_ref_prefix: Some(core_heartbeat::THREAD_DISTILL_REF_PREFIX.to_owned()),
        limit: Some(MAX_RETRIEVED_MEMORIES),
        ..MemoryFilter::default()
    };
    if !tokens.is_empty() {
        let mut memories = recall_memories(state, message, &own, carried, &filter).await?;
        memories.retain(|entry| !core_heartbeat::is_thread_digest(entry));
        // Each keeps its own stored domain and trust, however it was found (Issue #41).
        out.extend(memories.into_iter().map(memory_context));
    }

    if public_only {
        return finish_public_only(state, &tokens, own.len(), out).await;
    }

    let mut transactions = if tokens.is_empty() {
        Vec::new()
    } else {
        store
            .search_transactions_salient(&tokens, MAX_RETRIEVED_TRANSACTIONS)
            .await?
    };
    let recent_ledger = transactions.is_empty() && broad_finance;
    if recent_ledger {
        let filter = LedgerFilter {
            limit: Some(MAX_RECENT_TRANSACTIONS),
            ..LedgerFilter::default()
        };
        transactions = store.query_transactions(&filter).await?;
        out.extend(ledger_summary(&transactions));
    }
    out.extend(transactions.iter().map(transaction_context));
    if broad_finance {
        let balances = account_balances(state, &out).await?;
        out.extend(balances);
    }

    let metric_types = if tokens.is_empty() {
        Vec::new()
    } else {
        store.list_health_metric_types().await?
    };
    let wanted: Vec<String> = metric_types
        .into_iter()
        .filter(|metric| metric_matches(metric, &tokens))
        .take(MAX_RETRIEVED_METRIC_TYPES)
        .collect();
    let mut readings = Vec::new();
    for metric_type in &wanted {
        let filter = HealthMetricFilter {
            metric_type: Some(metric_type.clone()),
            limit: Some(MAX_READINGS_PER_METRIC),
            ..HealthMetricFilter::default()
        };
        readings.extend(store.query_health_metrics(&filter).await?);
    }
    if readings.is_empty() && broad_health {
        readings = latest_readings(state).await?;
    }
    out.extend(readings.iter().map(reading_context));

    if tokens.is_empty() {
        return Ok(out);
    }
    out.extend(tasks_and_captures(state, &tokens, own.len(), None).await?);
    Ok(out)
}

/// Memories for a turn (Issue #41): the salient-word matches, fused by Reciprocal Rank Fusion with
/// the memories closest in meaning to `message` when the loopback Ollama server has a local
/// embedding model. The prompt is embedded on this machine only, within 2 s; without a model, or
/// on any failure, the result is the salient matches alone. `filter` applies to both legs in SQL.
///
/// Issue #55: words `carried` from the turns before add the matches of the message's own words
/// and those words together, after the matches of its own words alone.
async fn recall_memories(
    state: &AppState,
    message: &str,
    own: &[String],
    carried: &[String],
    filter: &MemoryFilter,
) -> Result<Vec<MemoryEntry>, ApiError> {
    let mut lexical = if own.is_empty() {
        Vec::new()
    } else {
        state
            .store
            .search_memories_salient(&own.join(" "), filter)
            .await?
    };
    if !carried.is_empty() {
        let all: Vec<&str> = own.iter().chain(carried).map(String::as_str).collect();
        for hit in state.store.search_memories_salient(&all.join(" "), filter).await? {
            if !lexical.iter().any(|h| h.entry.id == hit.entry.id) {
                lexical.push(hit);
            }
        }
        lexical.truncate(filter.limit.unwrap_or(MAX_RETRIEVED_MEMORIES));
    }
    let Some(query) = state.memory_embeddings().embed_query(message).await else {
        return Ok(lexical.into_iter().map(|hit| hit.entry).collect());
    };
    // The semantic leg alone: the salient search above is the lexical one for chat.
    let semantic = match state.store.search_memories_hybrid("", Some(&query), filter).await {
        Ok(hits) => hits,
        Err(_) => {
            tracing::warn!("semantic memory recall failed; using lexical recall");
            Vec::new()
        }
    };
    let limit = filter.limit.unwrap_or(MAX_RETRIEVED_MEMORIES);
    Ok(fuse_recall(lexical, semantic, limit))
}

/// Reciprocal Rank Fusion (`1 / (60 + rank)`) of the lexical and the semantic hits, best first;
/// ties go to the better lexical rank, then the id.
fn fuse_recall(
    lexical: Vec<MemorySearchHit>,
    semantic: Vec<MemorySearchHit>,
    limit: usize,
) -> Vec<MemoryEntry> {
    const RRF_K: f64 = 60.0;
    let mut fused: Vec<(MemoryEntry, f64, usize)> = Vec::new();
    for (idx, hit) in lexical.into_iter().enumerate() {
        fused.push((hit.entry, 1.0 / (RRF_K + (idx + 1) as f64), idx + 1));
    }
    let semantic_ranked = semantic
        .into_iter()
        .filter_map(|hit| hit.vector_rank.map(|rank| (hit.entry, rank)));
    for (entry, rank) in semantic_ranked {
        let score = 1.0 / (RRF_K + rank as f64);
        match fused.iter_mut().find(|(e, _, _)| e.id == entry.id) {
            Some(slot) => slot.1 += score,
            None => fused.push((entry, score, usize::MAX)),
        }
    }
    fused.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then(a.2.cmp(&b.2))
            .then_with(|| a.0.id.cmp(&b.0.id))
    });
    fused.truncate(limit);
    fused.into_iter().map(|(entry, _, _)| entry).collect()
}

fn transaction_context(tx: &LedgerTransaction) -> RetrievedContext {
    let category = tx.category.as_deref().unwrap_or("uncategorized");
    RetrievedContext {
        content: format!(
            "{TRANSACTION_CONTEXT_PREFIX}{} {:.2} {} on {} ({category})",
            tx.merchant,
            tx.amount_cents as f64 / 100.0,
            tx.currency,
            tx.transacted_at.format("%Y-%m-%d"),
        ),
        domain: tx.domain,
        trust: tx.trust,
        source_ref: Some(tx.id.to_string()),
    }
}

fn reading_context(reading: &HealthMetric) -> RetrievedContext {
    RetrievedContext {
        content: format!(
            "{READING_CONTEXT_PREFIX}{} {} {} at {}",
            reading.metric_type,
            reading.value,
            reading.unit,
            reading.recorded_at.format("%Y-%m-%d %H:%M UTC"),
        ),
        domain: reading.domain,
        trust: reading.trust,
        source_ref: Some(reading.id.to_string()),
    }
}

/// One line over the recent ledger rows: their count, dates and net total per currency. It is
/// `finance`, with the least trust of the rows it sums up.
fn ledger_summary(transactions: &[LedgerTransaction]) -> Option<RetrievedContext> {
    let first = transactions.first()?;
    let mut net: std::collections::BTreeMap<&str, i64> = std::collections::BTreeMap::new();
    let mut trust = first.trust;
    for tx in transactions {
        let total = net.entry(tx.currency.as_str()).or_default();
        *total = total.saturating_add(tx.amount_cents);
        trust = trust.combine(tx.trust);
    }
    let oldest = transactions.iter().map(|tx| tx.transacted_at).min()?;
    let newest = transactions.iter().map(|tx| tx.transacted_at).max()?;
    let totals: Vec<String> = net
        .iter()
        .map(|(currency, cents)| format!("{:.2} {currency}", *cents as f64 / 100.0))
        .collect();
    Some(RetrievedContext {
        content: format!(
            "{LEDGER_SUMMARY_PREFIX}the {} most recent, {} to {}, net {}",
            transactions.len(),
            oldest.format("%Y-%m-%d"),
            newest.format("%Y-%m-%d"),
            totals.join(", "),
        ),
        domain: DomainTag::Finance,
        trust,
        source_ref: None,
    })
}

/// Up to [`MAX_ACCOUNT_BALANCES`] SimpleFIN account balances (`finance` memories with a balance
/// `source_ref`), except those already in `retrieved`. For `finance` turns only.
async fn account_balances(
    state: &AppState,
    retrieved: &[RetrievedContext],
) -> Result<Vec<RetrievedContext>, ApiError> {
    // Looked up by `source_ref` in SQL, so newer finance memories can never crowd them out.
    let filter = MemoryFilter {
        domain: Some(DomainTag::Finance),
        source_ref_prefix: Some(core_connectors::SIMPLEFIN_BALANCE_REF_PREFIX.to_owned()),
        limit: Some(BALANCE_SCAN_LIMIT),
        ..MemoryFilter::default()
    };
    let have: BTreeSet<String> = retrieved
        .iter()
        .filter_map(|context| context.source_ref.clone())
        .collect();
    let balances = state
        .store
        .list_memories(&filter)
        .await?
        .into_iter()
        .filter(|entry| {
            entry
                .source_refs
                .iter()
                .any(|r| core_connectors::is_simplefin_balance_ref(r))
        });
    // Balances the salient search already found count towards the cap.
    let mut room = MAX_ACCOUNT_BALANCES;
    let mut out = Vec::new();
    for entry in balances {
        if have.contains(&entry.id.to_string()) {
            room = room.saturating_sub(1);
        } else if room > 0 {
            room -= 1;
            out.push(memory_context(entry));
        }
    }
    Ok(out)
}

/// The latest readings of up to [`MAX_RECENT_METRIC_TYPES`] metric types, most recent type first,
/// at most [`MAX_READINGS_PER_METRIC`] each.
async fn latest_readings(state: &AppState) -> Result<Vec<HealthMetric>, ApiError> {
    let filter = HealthMetricFilter {
        limit: Some(RECENT_READINGS_SCAN),
        ..HealthMetricFilter::default()
    };
    let mut kept: Vec<(String, usize)> = Vec::new();
    let mut out = Vec::new();
    for reading in state.store.query_health_metrics(&filter).await? {
        let slot = match kept.iter().position(|(kind, _)| *kind == reading.metric_type) {
            Some(slot) => slot,
            None if kept.len() < MAX_RECENT_METRIC_TYPES => {
                kept.push((reading.metric_type.clone(), 0));
                kept.len() - 1
            }
            None => continue,
        };
        if kept[slot].1 < MAX_READINGS_PER_METRIC {
            kept[slot].1 += 1;
            out.push(reading);
        }
    }
    Ok(out)
}

/// The rest of [`retrieve_turn_context`] for an explicit `public` choice.
async fn finish_public_only(
    state: &AppState,
    tokens: &[String],
    own_count: usize,
    mut out: Vec<RetrievedContext>,
) -> Result<Vec<RetrievedContext>, ApiError> {
    out.extend(tasks_and_captures(state, tokens, own_count, Some(DomainTag::Public)).await?);
    out.retain(|context| context.domain == DomainTag::Public);
    Ok(out)
}

/// Open tasks and recent unconsolidated captures that match `tokens`, of `domain` if given. The
/// first `own_count` tokens are the message's own words (Issue #55): a capture needs as many of
/// the words matched as it would for those alone (`min_overlap`).
async fn tasks_and_captures(
    state: &AppState,
    tokens: &[String],
    own_count: usize,
    domain: Option<DomainTag>,
) -> Result<Vec<RetrievedContext>, ApiError> {
    let store = &state.store;
    let mut out = Vec::new();
    let filter = TaskFilter {
        domain,
        limit: Some(TASK_SCAN_LIMIT),
        ..TaskFilter::default()
    };
    let tasks = store.list_tasks(&filter).await?.into_iter().filter(|task| {
        matches!(task.status, TaskStatus::Open | TaskStatus::InProgress)
            && core_store::salient::overlap(tokens, &core_store::salient::tokenize(&task.title))
                > 0
    });
    out.extend(
        tasks
            .take(MAX_RETRIEVED_TASKS)
            .map(|task| RetrievedContext {
                content: format!("{TASK_CONTEXT_PREFIX}{}", task.title),
                domain: task.domain,
                trust: task.trust,
                source_ref: Some(task.id.to_string()),
            }),
    );

    let filter = RawCaptureFilter {
        domain,
        unconsolidated_only: true,
        since: Some(Utc::now() - chrono::Duration::hours(CAPTURE_LOOKBACK_HOURS)),
        limit: Some(CAPTURE_SCAN_LIMIT),
        ..RawCaptureFilter::default()
    };
    let need = core_store::salient::min_overlap(if own_count == 0 {
        tokens.len()
    } else {
        own_count.min(tokens.len())
    });
    let captures = store
        .list_raw_captures(&filter)
        .await?
        .into_iter()
        .filter(|cap| {
            core_store::salient::overlap(tokens, &core_store::salient::tokenize(&cap.content))
                >= need
        });
    out.extend(
        captures
            .take(MAX_RETRIEVED_CAPTURES)
            .map(|cap| RetrievedContext {
                content: format!(
                    "{CAPTURE_CONTEXT_PREFIX}{}): {}",
                    cap.source,
                    cap.content
                        .chars()
                        .take(MAX_CAPTURE_CHARS)
                        .collect::<String>()
                ),
                domain: cap.domain,
                trust: cap.trust,
                source_ref: Some(cap.id.to_string()),
            }),
    );

    Ok(out)
}

/// Words that name a stored metric type, beyond the parts of its own name (`heart_rate`).
const METRIC_SYNONYMS: &[(&str, &str)] = &[
    ("pulse", "heart"),
    ("bpm", "heart"),
    ("slept", "sleep"),
    ("weigh", "weight"),
    ("weighed", "weight"),
    ("walked", "steps"),
    ("glucose", "glucose"),
    ("sugar", "glucose"),
    // Issue #75: `calories_eaten`, `protein_eaten`, ... (day totals from the phone).
    ("ate", "eaten"),
    ("eat", "eaten"),
    ("calorie", "calories"),
    ("kcal", "calories"),
    ("macros", "eaten"),
    ("carb", "carbs"),
    ("snack", "snacks"),
];

/// Whether a salient token names `metric_type` (`heart_rate`, `sleep_minutes`, `weight_kg`).
fn metric_matches(metric_type: &str, tokens: &[String]) -> bool {
    let parts = core_store::salient::tokenize(&metric_type.replace(['_', '-', '.'], " "));
    let parts: Vec<String> = parts.into_iter().filter(|p| p.len() >= 3).collect();
    tokens.iter().any(|tok| {
        let tok = METRIC_SYNONYMS
            .iter()
            .find(|(word, _)| word == tok)
            .map_or(tok.as_str(), |(_, metric)| metric);
        parts
            .iter()
            .any(|part| core_store::salient::same_word(part, tok))
    })
}

/// A memory as context for a model, its text cut to [`MAX_MEMORY_CHARS`] characters.
pub fn memory_context(entry: MemoryEntry) -> RetrievedContext {
    let content = truncate_chars(&entry.content, MAX_MEMORY_CHARS);
    RetrievedContext {
        content: format!("{}\n{content}", entry.title),
        domain: entry.domain,
        trust: entry.trust,
        source_ref: Some(entry.id.to_string()),
    }
}

/// Issue #65: one stored record a turn recalled, as named on its `event: start` so the activity
/// pill can show it (and offer `[Forget]` on a memory). Sent on the session's own stream only:
/// never logged, audited or stored. Its `Debug` leaves the label out.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RecalledItem {
    /// The record's id (a memory's or task's), `None` for a summary line.
    id: Option<String>,
    /// `memory`, `task`, `ledger`, `health` or `capture`.
    kind: &'static str,
    /// At most [`MAX_RECALLED_LABEL_CHARS`] characters of one line: a memory's or task's title,
    /// else the start of the record.
    label: String,
    domain: DomainTag,
}

impl std::fmt::Debug for RecalledItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecalledItem")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("label", &"[REDACTED]")
            .field("domain", &self.domain)
            .finish()
    }
}

/// The first line of `text`, at most [`MAX_RECALLED_LABEL_CHARS`] characters (`…` included).
fn recalled_label(text: &str) -> String {
    let line = text.lines().next().unwrap_or_default().trim();
    if line.chars().count() <= MAX_RECALLED_LABEL_CHARS {
        return line.to_owned();
    }
    let mut label: String = line.chars().take(MAX_RECALLED_LABEL_CHARS - 1).collect();
    label.push('…');
    label
}

/// What a retrieved record is, read back from the context this module made of it.
fn recalled_item(context: &RetrievedContext) -> RecalledItem {
    let text = context.content.as_str();
    let (kind, label) = if let Some(rest) = text.strip_prefix(TASK_CONTEXT_PREFIX) {
        ("task", rest)
    } else if let Some(rest) = text.strip_prefix(TRANSACTION_CONTEXT_PREFIX) {
        ("ledger", rest)
    } else if text.starts_with(LEDGER_SUMMARY_PREFIX) {
        ("ledger", "Recent transactions")
    } else if let Some(rest) = text.strip_prefix(READING_CONTEXT_PREFIX) {
        ("health", rest)
    } else if let Some(rest) = text.strip_prefix(CAPTURE_CONTEXT_PREFIX) {
        ("capture", rest.split_once("): ").map_or(rest, |(_, content)| content))
    } else {
        // `memory_context`: the title, then the text.
        ("memory", text)
    };
    RecalledItem {
        id: context.source_ref.clone(),
        kind,
        label: recalled_label(label),
        domain: context.domain,
    }
}

/// The first [`MAX_RECALLED_ITEMS`] records a turn retrieved, for its `event: start`.
pub(crate) fn recalled_items(retrieved: &[RetrievedContext]) -> Vec<RecalledItem> {
    retrieved
        .iter()
        .take(MAX_RECALLED_ITEMS)
        .map(recalled_item)
        .collect()
}

/// The tools a new turn is offered, and whether the turn must be pinned local to keep them there.
pub(crate) struct ToolOffer {
    pub tools: Vec<ToolDefinition>,
    /// The offer holds a tool whose domain may not simply leave the device, which is only made to a
    /// turn that stays local: send it `ForceLocal`, so a policy loosened between this decision and
    /// the router's cannot carry those tools to a cloud model.
    pub pin_local: bool,
}

/// Issue #48: whether the router will certainly run `request` on this device, whatever cloud is
/// configured: a thread created locked, attached files, unclassified input, or a `LocalOnly` domain
/// in the turn's own taint (its input domains, retrieved records and cards, counted exactly as
/// `ModelRouter::route_stream` counts them). Only ever a subset of the router's own reasons to stay
/// local, so `true` here means local there.
pub(crate) fn turn_stays_local(
    policy: &PrivacyPolicy,
    request: &RouteRequest,
    thread_locked: bool,
) -> bool {
    if thread_locked || request.attachments.is_some() || request.input_domains.is_empty() {
        return true;
    }
    let mut domains = request.input_domains.clone();
    domains.extend(request.retrieved_memories.iter().map(|m| m.domain));
    for card in &request.verified_cards {
        domains.extend(card.taint_domains());
    }
    policy.contains_local_only(&domains)
}

/// Backends that cannot use tools get none (`CloudBackendInfo::supports_tools`). The router sees to
/// that as well, for turns where it decides about the backend.
///
/// A turn that may go to a cloud model is offered only tools of `CloudAllowed` domains. Issue #48:
/// a turn that stays on the device ([`turn_stays_local`], or `force_local`) is offered every
/// relevant tool, so "make the office purple" keeps its `hue` tools when a cloud API is configured;
/// such an offer is pinned local ([`ToolOffer::pin_local`]).
///
/// Issue #59 (`ADR-036`): the built-in `hue` and `spotify` tools are offered only to a turn about
/// them ([`builtin_server_offered`]), so a `public` question never carries them (which would keep
/// it off a cloud that cannot use tools).
///
/// Issue #97 (`ADR-059`): `web__search` is never ranked by keywords; it is added, within the
/// budget, only when [`crate::web_search::web_search_offered`] says so.
async fn offered_tools(
    state: &AppState,
    body: &ChatRequest,
    request: &RouteRequest,
    domains: &BTreeSet<DomainTag>,
    thread: &core_types::ChatThread,
) -> ToolOffer {
    let thread_locked = thread.locked_local;
    let cloud_tools = state.router.cloud_info().map(|cloud| cloud.supports_tools);
    let cloud_takes_tools = cloud_tools == Some(true);
    if body.target == RouteTarget::ForceCloud && !cloud_takes_tools {
        return ToolOffer { tools: Vec::new(), pin_local: false };
    }
    let policy = state.router.policy().await;
    // A `force_cloud` turn never stays local: the router refuses it or asks first.
    let stays_local = body.target != RouteTarget::ForceCloud
        && turn_stays_local(&policy, request, thread_locked);
    let may_leave = cloud_takes_tools && body.target != RouteTarget::ForceLocal && !stays_local;
    let cloud_allowed = |server_id: &str| {
        state
            .mcp
            .domain(server_id)
            .is_some_and(|d| policy.policy_for(d) == DomainPolicy::CloudAllowed)
    };
    let builtin = builtin_server_offered(state, &body.message, domains);
    // Descriptions come from the server and can tell something about the data behind it.
    let mut tools = tools::offer(&state.mcp, &body.message, |tool| {
        builtin(&tool.server_id) && (!may_leave || cloud_allowed(&tool.server_id))
    });
    // Issue #97b (`ADR-030`): only when a provider is configured, so a hub without one keeps the
    // tool slot and the turn's local ambient context.
    let provider_configured = state.web_images.search.configured(&state.store).await;
    let web_search = crate::web_search::web_search_offered(&crate::web_search::WebSearchTurn {
        registered: state.web_images.is_registered(),
        provider_configured,
        policy: &policy,
        cloud_takes_tools: cloud_tools,
        thread_locked,
        thread_taint: &thread.taint_domains,
        request,
    });
    if web_search && tools.len() < tools::MAX_OFFERED {
        tools.push(crate::web_search::tool_definition());
    }
    let mut pin_local = cloud_takes_tools
        && body.target == RouteTarget::Auto
        && tools.iter().any(|tool| {
            tool.name
                .split_once("__")
                .is_none_or(|(server, _)| !cloud_allowed(server))
        });
    // Issue #53 (`ADR-031`): ground the `hue__*` schemas in the live room, scene, light and plug
    // names, but only on an offer no cloud model can receive: a text-only (or absent) cloud gets
    // no tools at all, and a `force_local` or pinned turn (`ForceLocal`) never leaves. Names of
    // the owner's home therefore never ride a tool schema to a cloud model, even when
    // `smart_home` is `CloudAllowed`; such an offer keeps the plain string schemas.
    // Also pin grounded `Auto` offers local so a concurrent settings update installing a
    // tool-capable cloud dispatcher between `offered_tools` and `route_stream` cannot send them.
    let local_only_offer =
        !cloud_takes_tools || body.target == RouteTarget::ForceLocal || pin_local;
    if local_only_offer {
        let grounded = crate::hue_tools::ground_offered_tools(&state.hue, &mut tools);
        pin_local |= grounded && body.target == RouteTarget::Auto;
    }
    ToolOffer { tools, pin_local }
}

/// Issue #59 (`ADR-036`): which built-in servers one turn may be offered tools of, as a test of a
/// server id. Every other server is decided by its keywords alone ([`tools::offer`]).
///
/// - The built-in `hue` server: only with a paired bridge (Issue #52), and only for a `smart_home`
///   turn (its own words, or a short follow-up carrying the topic) or one that names a live room,
///   zone, light or scene ("make it cozy in the office"; [`crate::hue_tools::mentions_live_name`]).
/// - The built-in `spotify` server: only for a `media` turn, or one that opens with a playback
///   command ("play some jazz"; [`crate::spotify_tools::asks_for_playback`]).
///
/// Decided once per turn, from in-RAM state only; the live names never leave this function.
fn builtin_server_offered(
    state: &AppState,
    message: &str,
    domains: &BTreeSet<DomainTag>,
) -> impl Fn(&str) -> bool {
    let builtin_hue = state.hue.builtin_tools.load(Ordering::SeqCst);
    let hue = !builtin_hue
        || (state.hue.has_bridges()
            && (domains.contains(&DomainTag::SmartHome)
                || crate::hue_tools::mentions_live_hue_name(&state.hue, message)
                || crate::hue_tools::asks_for_lighting(message)));
    let builtin_spotify = state.spotify.tools_registered.load(Ordering::SeqCst);
    let spotify = !builtin_spotify
        || domains.contains(&DomainTag::Media)
        || crate::spotify_tools::asks_for_playback(message);
    move |server_id: &str| match server_id {
        crate::hue_tools::HUE_SERVER_ID => hue,
        crate::spotify_tools::SPOTIFY_SERVER_ID => spotify,
        _ => true,
    }
}

/// A call proposed by a model may contain anything the model has seen.
///
/// Issue #38: that is exactly the turn's own input plus the context it actually carried
/// (`RoutingDecision::domains`), never stored turns the clean-room projection left out. A turn
/// whose model saw `LocalOnly` or pinned data (`locked_local`) can send nothing anywhere.
pub fn tainted_call(call: McpToolCall, decision: &RoutingDecision) -> TaintedContext<McpToolCall> {
    let call = TaintedContext::new_multi(call, decision.domains.iter().copied(), decision.trust)
        .with_thread_id(decision.thread_id);
    if decision.locked_local {
        call.force_local()
    } else {
        call
    }
}

/// Issue #57: the note of a call waiting for approval, ``Waiting for your approval: `tool` on
/// `server`.``. The names are code spans, so markdown never reads the underscores of
/// `set_room_light` as emphasis.
fn approval_wait_note(tool: &str, server: &str) -> String {
    format!(
        "Waiting for your approval: {} on {}.",
        inline_code(tool),
        inline_code(server)
    )
}

/// `text` as one markdown code span. Backticks and control characters (a server outside this
/// process names its own tools) are dropped, so the name can neither close the span early nor
/// start a new line.
fn inline_code(text: &str) -> String {
    let clean: String = text.chars().filter(|c| *c != '`' && !c.is_control()).collect();
    format!("`{clean}`")
}

fn event(name: &str, data: impl Serialize) -> Event {
    Event::default()
        .event(name)
        .json_data(data)
        .expect("event payloads are plain JSON")
}

/// Forwards a turn's [`TurnStatus`] as `event: status` (Issue #28). Holds the stream only weakly,
/// so a request kept for later (a consent question) never keeps a finished stream open, and drops
/// a status rather than wait when the stream is full.
fn status_sink(events: &mpsc::Sender<Event>) -> TurnStatusSink {
    let events = events.downgrade();
    TurnStatusSink::new(move |status: TurnStatus| {
        if let Some(events) = events.upgrade() {
            let _ = events.try_send(event("status", status));
        }
    })
}

/// Longest server or tool name a `running_tool` label repeats; a longer one is cut.
const MAX_STATUS_NAME_CHARS: usize = 40;

/// Issue #70: the words shown while `server`'s `tool` runs, e.g. `Adjusting lights…`. Built only
/// from the two names (a built-in server gets a fixed phrase), never from the call's arguments,
/// so no user text can reach the status line. A name keeps only ASCII letters, digits, `_`, `-`
/// and `.`, at most [`MAX_STATUS_NAME_CHARS`] of them.
fn running_tool_label(server: &str, tool: &str) -> String {
    match (server, tool) {
        (crate::hue_tools::HUE_SERVER_ID, _) => "Adjusting lights…".to_owned(),
        (crate::spotify_tools::SPOTIFY_SERVER_ID, _) => "Checking Spotify…".to_owned(),
        (crate::web_images::WEB_SERVER_ID, crate::web_images::SEARCH_IMAGES) => {
            "Searching web images…".to_owned()
        }
        (crate::web_images::WEB_SERVER_ID, crate::web_search::SEARCH_WEB) => {
            core_router::WEB_SEARCH_STATUS_LABEL.to_owned()
        }
        (crate::os_tools::PERSONAL_SERVER_ID, crate::os_tools::CREATE_TASK) => "Saving task…".to_owned(),
        (crate::os_tools::PERSONAL_SERVER_ID, crate::os_tools::UPDATE_TASK) => "Updating task…".to_owned(),
        (crate::os_tools::PERSONAL_SERVER_ID, crate::os_tools::REMEMBER_NOTE) => "Saving note…".to_owned(),
        (crate::os_tools::PERSONAL_SERVER_ID, crate::os_tools::SCHEDULE_REMINDER) => {
            "Setting reminder…".to_owned()
        }
        _ => {
            let clean = |name: &str| -> String {
                name.chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                    .take(MAX_STATUS_NAME_CHARS)
                    .collect()
            };
            let (server, tool) = (clean(server), clean(tool));
            match (server.is_empty(), tool.is_empty()) {
                (false, false) => format!("Running {server} · {tool}…"),
                (false, true) => format!("Running {server}…"),
                _ => "Running a tool…".to_owned(),
            }
        }
    }
}

/// Issue #70: tells the client which tool runs now, right before it runs. Metadata only.
fn announce_tool(status: &TurnStatusSink, call: &McpToolCall) {
    status.emit(TurnStatus::RunningTool {
        label: running_tool_label(call.server_id(), call.tool_name()),
    });
}

fn error_event(code: &str, message: impl Into<String>) -> Event {
    event("error", json!({ "code": code, "message": message.into() }))
}

/// At most `max` characters of `text`, cut on a character boundary, with `…` if anything was cut.
fn truncate_chars(text: &str, max: usize) -> std::borrow::Cow<'_, str> {
    match text.char_indices().nth(max) {
        None => std::borrow::Cow::Borrowed(text),
        Some((end, _)) => std::borrow::Cow::Owned(format!("{}…", &text[..end])),
    }
}

/// Runs [`run_turn`] until it ends or its thread is deleted. A deleted thread drops the turn at
/// its next await (the model request with it) and ends the stream with `thread_deleted`.
async fn run_cancellable_turn(
    guard: TurnGuard,
    state: AppState,
    request: RouteRequest,
    asked: Asked,
    thread_updated_at: DateTime<Utc>,
    profile_update: Option<RevisionView>,
    events: mpsc::Sender<Event>,
) {
    let thread_id = request.thread_id;
    // Issue #39a: every web image cached during the turn belongs to its thread from the start,
    // so a delete that races a search cannot leave one behind.
    let turn = crate::web_images::in_turn_of(
        thread_id,
        run_turn(
            state,
            request,
            asked,
            thread_updated_at,
            profile_update,
            events.clone(),
        ),
    );
    run_cancellable(guard, events, turn).await;
}

/// Runs `turn` until it ends, is stopped or its thread is deleted. A delete drops it at its next
/// await and ends the stream with `thread_deleted`. An explicit stop (Issue #67) lets the turn see
/// it, store what it has and end, for up to [`STOP_GRACE`]; then it is dropped like a delete, and
/// the stream ends with `cancelled`.
async fn run_cancellable(
    guard: TurnGuard,
    events: mpsc::Sender<Event>,
    turn: impl std::future::Future<Output = ()>,
) {
    let mut stop = guard.cancelled.clone();
    // The answer's relay watches the same switch, to store what it has when stopped.
    let turn = TURN_STOP.scope(guard.cancelled.clone(), turn);
    tokio::pin!(turn);
    let first = tokio::select! {
        biased;
        stop = stop_requested(&mut stop, TurnStop::Cancelled) => stop,
        () = &mut turn => return,
    };
    if first == TurnStop::Cancelled {
        tokio::select! {
            biased;
            _ = stop_requested(&mut stop, TurnStop::Deleted) => {}
            ended = tokio::time::timeout(STOP_GRACE, &mut turn) => {
                if ended.is_err() {
                    let _ = events.send(error_event("cancelled", "Stopped.")).await;
                }
                return;
            }
        }
    }
    let _ = events
        .send(error_event("thread_deleted", "This chat was deleted."))
        .await;
}

tokio::task_local! {
    /// The stop switch of the cancellable turn this task runs (Issue #67).
    static TURN_STOP: watch::Receiver<TurnStop>;
}

/// Waits until the turn of this task, if it is a cancellable one, is explicitly stopped or its
/// thread deleted.
async fn turn_stopped() {
    match TURN_STOP.try_with(Clone::clone) {
        Ok(mut stop) => {
            stop_requested(&mut stop, TurnStop::Cancelled).await;
        }
        Err(_) => std::future::pending().await,
    }
}

/// Waits until the turn is asked to stop at least as hard as `at_least`, and returns how. Never
/// ends if the registry dropped the switch, which it does not while the turn's guard lives.
async fn stop_requested(stop: &mut watch::Receiver<TurnStop>, at_least: TurnStop) -> TurnStop {
    // The `Ref` is not `Send`: it is read and dropped before any further await.
    let raised = stop.wait_for(|stop| *stop >= at_least).await.map(|stop| *stop);
    match raised {
        Ok(stop) => stop,
        Err(_) => std::future::pending().await,
    }
}

async fn run_turn(
    state: AppState,
    request: RouteRequest,
    asked: Asked,
    thread_updated_at: DateTime<Utc>,
    profile_update: Option<RevisionView>,
    events: mpsc::Sender<Event>,
) {
    // A quiet inline confirmation with `[Undo]`, before the answer starts.
    if let Some(update) = profile_update {
        let _ = events.send(event("profile_updated", update)).await;
    }
    // Issue #39a: a text-only cloud backend cannot call `web__search_images`, so an explicit
    // request to see images of a public topic gets its card before the model answers. Here, in
    // the cancellable turn, so deleting the thread stops the search too.
    let recalled = recalled_items(&request.retrieved_memories);
    let request = crate::web_images::with_prehydrated_card(&state, request).await;
    let retrieved = request.retrieved_memories.len();
    let failovers = Failovers::starting_on(&state);
    // The request without the sink is what a consent question keeps.
    let mut routed = request.clone();
    routed.status = Some(status_sink(&events));
    let last = match state.router.route_stream(routed.clone()).await {
        Ok(stream) => match relay(&state, stream, &events, retrieved, &recalled, failovers, true).await {
            Relayed::Finished(last) => last,
            Relayed::WantsTools(decision, calls, persisted) => {
                let mut request = routed;
                // The cards were stored with the first part of the answer and are shown already:
                // the answer to the tool results is not given them a second time.
                if persisted {
                    request.verified_cards.clear();
                }
                use_tools(&state, &request, &decision, &calls, &events).await
            }
        },
        Err(RouterError::ConsentRequired {
            request_id,
            thread_id,
            domains,
            trust,
            preview_summary,
            est_cost_usd,
        }) => {
            let (consent_token, expires_at) = state.consents.ask(
                request,
                asked,
                thread_updated_at,
                domains.clone(),
                trust,
                Utc::now(),
            );
            event(
                "consent_required",
                json!({
                    "consent_token": consent_token,
                    "expires_at": expires_at,
                    "request_id": request_id,
                    "thread_id": thread_id,
                    "domains": domains,
                    "trust": trust,
                    "preview_summary": preview_summary,
                    "est_cost_usd": est_cost_usd,
                    "cloud_model": state.cloud_model(),
                    "retrieved_count": retrieved,
                }),
            )
        }
        Err(err) => router_error(&err),
    };
    // Fails only if the client is gone, and then there is nobody left to tell.
    let _ = events.send(last).await;
    state.check_cloud_exhaustion();
}

/// What the user reads when a tool call fails (Issue #37). A privacy-gate refusal is calm, plain
/// English that says what to do; it never echoes the gate's internal wording or domain sets.
fn tool_failure_note(call: &McpToolCall, err: &core_mcp::McpError) -> String {
    use core_mcp::McpError;
    use core_types::CloudGateError;
    let (tool, server) = (call.tool_name(), call.server_id());
    match err {
        McpError::CloudGate(CloudGateError::BlockedLocalOnly { .. }) => format!(
            "Paused by your Privacy settings: {tool} on {server} needs cloud access, which is \
             currently blocked for this chat's privacy level. You can adjust domain rules in \
             Settings → Privacy."
        ),
        McpError::CloudGate(CloudGateError::BlockedBackgroundPolicy) => format!(
            "Paused by your Privacy settings: {tool} on {server} needs cloud access, which is \
             turned off for background work. You can change this in Settings → Privacy."
        ),
        McpError::CloudGate(CloudGateError::ConsentRequired { .. }) => format!(
            "Paused by your Privacy settings: {tool} on {server} needs cloud access, and this \
             chat's privacy level asks for your permission first. You can adjust domain rules in \
             Settings → Privacy."
        ),
        other => format!("{tool} on {server} could not be used: {other}."),
    }
}

/// Carries out the calls of a model as far as the host permits, and returns the final event.
async fn use_tools(
    state: &AppState,
    request: &RouteRequest,
    decision: &RoutingDecision,
    calls: &[ToolCallDelta],
    events: &mpsc::Sender<Event>,
) -> Event {
    let policy = state.router.policy().await;
    // What the turn recalled before any tool ran; tool results are not recalled records.
    let recalled = recalled_items(&request.retrieved_memories);
    let mut results = Vec::new();
    let mut notes = Vec::new();
    let status = status_sink(events);
    for call in tools::requested_calls(calls, &request.tools) {
        let call = match call {
            Ok(call) => call,
            Err(err) => {
                notes.push(format!("A tool could not be used: {err}."));
                continue;
            }
        };
        // Issue #97 (`ADR-059`): `web__search` runs only while the switch is on and everything the
        // model saw is `public`, checked again here with the policy of now.
        if crate::web_search::is_web_search(&call)
            && state.web_images.is_registered()
            && !crate::web_search::call_allowed(
                &policy,
                decision,
                request.priority == core_router::LocalPriority::Background,
            )
        {
            notes.push(
                "Web search was not used: it is only for questions about public topics, with \
                 web search on public questions turned on in Settings → Privacy."
                    .to_owned(),
            );
            continue;
        }
        let gate = GateContext {
            policy: &policy,
            consent: None,
            is_unattended: false,
        };
        let tainted = tainted_call(call.clone(), decision);
        announce_tool(&status, &call);
        // Issue #62: the gate still sees every ambient domain and the lock; only the storage
        // domain of a personal tool's new row leaves out the LifeMap's status lines.
        let invoked =
            crate::os_tools::with_ambient_scope(decision, state.mcp.invoke(tainted, gate)).await;
        match invoked {
            Ok(McpInvokeOutcome::Completed { output }) => results.push((call, output)),
            Ok(McpInvokeOutcome::ApprovalRequired {
                approval_id,
                expires_at,
            }) => {
                notes.push(approval_wait_note(call.tool_name(), call.server_id()));
                let question =
                    approval_question(&state.mcp, &state.store, &call, approval_id, expires_at)
                        .await;
                // If the client is gone, the approval still waits in the queue.
                let _ = events.send(event("approval_required", question)).await;
            }
            Err(err) => notes.push(tool_failure_note(&call, &err)),
        }
    }

    let mut last = error_event("empty_reply", "The model returned an empty answer.");
    if !notes.is_empty() {
        let note = ChatMessage {
            id: Uuid::new_v4(),
            thread_id: decision.thread_id,
            role: ChatRole::Assistant,
            content: notes.join("\n"),
            domains: decision.domains.clone(),
            trust: decision.trust,
            model_used: None,
            created_at: Utc::now(),
            cards: Vec::new(),
            pinned_local: decision.pinned_local,
        };
        if let Err(err) = state.store.append_message(&note).await {
            return router_error(&err.into());
        }
        let text = format!("\n{}\n", note.content);
        let _ = events.send(event("delta", json!({ "text": text }))).await;
        last = event("done", json!({ "message_id": note.id }));
    }
    if results.is_empty() {
        return last;
    }
    // Issue #26b: after a Spotify tool ran, the `media` card is read again, so the turn shows
    // what plays now. It replaces the turn's cards on the client, so the others come along.
    let touched_spotify = results
        .iter()
        .any(|(call, _)| call.server_id() == crate::spotify_tools::SPOTIFY_SERVER_ID);
    // Issue #29a: after a personal tool created, finished or moved a task, the `tasks` card is
    // read again, so the user sees the change above the answer.
    let touched_tasks = results
        .iter()
        .any(|(call, output)| crate::os_tools::touches_tasks(call, output.as_local_ref()));
    // Issue #48: after a Hue tool ran, the `smart_home` card is read again, so the card and the
    // answer to the tool results show the lights as they are now, not as they were.
    let touched_hue = results
        .iter()
        .any(|(call, _)| call.server_id() == crate::hue_tools::HUE_SERVER_ID);
    // Issue #39a: the images `web__search_images` found are shown as a `web_images` card.
    let web_card =
        crate::web_images::card_from_results(&state.web_images, &results, decision.thread_id);
    // Issue #97 (`ADR-059`): the sources `web__search` found are shown as a `web_search` card,
    // `UntrustedExternal`, which the answer and its stored reply then carry.
    let search_card = crate::web_search::card_from_results(&state.web_images, &results);
    let mut next = tools::follow_up(&state.mcp, request, decision.prompt_time, results);
    for card in [web_card, search_card].into_iter().flatten() {
        let cards = crate::web_images::with_web_card(&next.verified_cards, card);
        let _ = events.send(cards_event(&cards)).await;
        next.verified_cards = cards;
    }
    if touched_spotify {
        if let Some(cards) = refreshed_media_cards(state, &next.verified_cards).await {
            let _ = events.send(cards_event(&cards)).await;
            next.verified_cards = cards;
        }
    }
    if touched_tasks {
        if let Some(cards) = refreshed_tasks_cards(state, &next.verified_cards).await {
            let _ = events.send(cards_event(&cards)).await;
            next.verified_cards = cards;
        }
    }
    if touched_hue {
        if let Some(cards) = refreshed_smart_home_cards(state, &next.verified_cards).await {
            let _ = events.send(cards_event(&cards)).await;
            next.verified_cards = cards;
        }
    }
    // The answer to the tool results runs at the level the turn already resolved: tool output is
    // untrusted, so it is never re-read for cues (Issue #12e).
    next.effort = decision.effort.into();
    let retrieved = next.retrieved_memories.len();
    let failovers = Failovers::starting_on(state);
    match state.router.route_stream(next).await {
        // Cards were announced with the first `start` of the turn.
        Ok(stream) => match relay(state, stream, events, retrieved, &recalled, failovers, false).await {
            Relayed::Finished(last) => last,
            // It was offered none.
            Relayed::WantsTools(..) => last,
        },
        Err(err) => router_error(&err),
    }
}

/// The `approval_required` payload (Issue #30): everything the client needs to show the call and
/// decide it right in the conversation, without a trip to Pulse.
///
/// `human_diff` is the text stored with the approval, which is exactly what Pulse shows and what
/// [`core_mcp::McpHost::execute_approved`] checks. Only if that cannot be read is it rendered again
/// from the call; if neither works it is empty and the client falls back to Pulse.
async fn approval_question(
    mcp: &core_mcp::McpHost,
    store: &core_store::SqliteStore,
    call: &McpToolCall,
    approval_id: Uuid,
    expires_at: DateTime<Utc>,
) -> serde_json::Value {
    let stored = match store.get_approval(approval_id).await {
        Ok(approval) => approval.map(|approval| approval.human_diff),
        Err(err) => {
            warn!(error = %err, "could not read a pending approval back");
            None
        }
    };
    let human_diff = stored
        .or_else(|| mcp.approval_text(call).ok())
        .unwrap_or_default();
    json!({
        "approval_id": approval_id,
        "expires_at": expires_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "server_id": call.server_id(),
        // Older clients read `server_name`.
        "server_name": call.server_id(),
        "tool_name": call.tool_name(),
        "human_diff": human_diff,
    })
}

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
async fn run_reflex_turn(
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
    let mut domains = turn_domains(message, None, ActiveCapabilities::ALL);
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
            "locked_local": thread.locked_local,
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
    if thread.locked_local {
        tainted = tainted.force_local();
    }
    let policy = state.router.policy().await;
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
async fn not_connected_guide(
    state: &AppState,
    request: &RouteRequest,
) -> Result<Option<Guide>, ApiError> {
    if request.verified_cards.is_empty() {
        return Ok(None);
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
    Ok(Some(Guide {
        reply,
        local_only: thread.locked_local || policy.contains_local_only(&domains),
    }))
}

/// The deterministic answer of a not-connected turn.
struct Guide {
    reply: String,
    /// The turn sees local-only data: shown locked and stored pinned, like a routed turn.
    local_only: bool,
}

/// Issue #66: answers a not-connected turn like a reflex: `start`, its cards, the guide sentence
/// as one `delta`, `done`. No model runs and nothing is offered to the cloud. The user message
/// and the reply (with its cards) are stored with the turn's own domains, like a routed turn.
async fn run_guide_turn(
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
    let _ = events.send(cards_event(&request.verified_cards)).await;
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

/// How long Spotify gets to apply a command before the `media` card reads the player again.
const SPOTIFY_SETTLE: std::time::Duration = std::time::Duration::from_millis(600);

/// `cards` with a freshly read `media` card in place of any older one, or `None` if it cannot be
/// read.
async fn refreshed_media_cards(state: &AppState, cards: &[HydratedCard]) -> Option<Vec<HydratedCard>> {
    tokio::time::sleep(SPOTIFY_SETTLE).await;
    let sources = crate::cards::CardSources {
        store: &state.store,
        connectors: state.connectors(),
        google: &state.google,
        hue: None,
        spotify: Some(state.spotify.as_ref()),
    };
    let mut media = match crate::cards::media_card(sources, state.spotify.as_ref()).await {
        Ok(card) => card,
        Err(err) => {
            tracing::warn!(?err, "the media card could not be read after a Spotify tool");
            return None;
        }
    };
    media.enforce_bounds();
    let mut out: Vec<HydratedCard> = cards
        .iter()
        .filter(|card| card.domain != DomainTag::Media)
        .cloned()
        .collect();
    out.truncate(core_types::MAX_TURN_CARDS - 1);
    out.push(media);
    Some(out)
}

/// How long a Hue bridge gets to report a write on its event stream before the `smart_home` card
/// reads the live snapshot again.
const HUE_SETTLE: std::time::Duration = std::time::Duration::from_millis(500);

/// `cards` with a freshly read `smart_home` card in place of any older one (Issue #48), or `None`
/// if no bridge is running.
pub(crate) async fn refreshed_smart_home_cards(
    state: &AppState,
    cards: &[HydratedCard],
) -> Option<Vec<HydratedCard>> {
    tokio::time::sleep(HUE_SETTLE).await;
    let bridges = state.hue.bridges();
    if bridges.is_empty() {
        return None;
    }
    let mut card = crate::cards::smart_home_card(&bridges);
    card.enforce_bounds();
    Some(with_card(cards, card))
}

/// `cards` with `card` in place of the one of its domain, or added (dropping the last card if the
/// turn already has [`core_types::MAX_TURN_CARDS`]).
fn with_card(cards: &[HydratedCard], card: HydratedCard) -> Vec<HydratedCard> {
    let mut out = cards.to_vec();
    if let Some(at) = out.iter().position(|c| c.domain == card.domain) {
        out[at] = card;
    } else {
        out.truncate(core_types::MAX_TURN_CARDS - 1);
        out.push(card);
    }
    out
}

/// `cards` with a freshly read `tasks` card (all open tasks, not filtered by the message) in place
/// of any older one, or `None` if it cannot be read.
pub(crate) async fn refreshed_tasks_cards(
    state: &AppState,
    cards: &[HydratedCard],
) -> Option<Vec<HydratedCard>> {
    let sources = crate::cards::CardSources {
        store: &state.store,
        connectors: state.connectors(),
        google: &state.google,
        hue: None,
        spotify: None,
    };
    let domains = BTreeSet::from([DomainTag::Tasks]);
    let tasks = match crate::cards::hydrate_cards(sources, "", &domains).await {
        Ok(mut hydrated) => hydrated.pop().filter(|card| card.domain == DomainTag::Tasks)?,
        Err(err) => {
            tracing::warn!(?err, "the tasks card could not be read after a personal tool");
            return None;
        }
    };
    Some(with_card(cards, tasks))
}

enum Relayed {
    /// With the final event.
    Finished(Event),
    /// The answer, if there was any, has been stored (`true`: it was, with the turn's cards).
    WantsTools(RoutingDecision, Vec<ToolCallDelta>, bool),
}

/// The `event: cards` payload (Issue #17a).
fn cards_event(cards: &[HydratedCard]) -> Event {
    event("cards", json!({ "schema": CARD_SCHEMA, "cards": cards }))
}

/// Forwards a running answer and stores it, including the part received before a failure or before
/// the client stopped it.
///
/// `retrieved_count` is how many stored records (Layer B) went into the turn, for the client to
/// show next to its domains. With `announce_cards`, the turn's verified cards (if any) follow
/// `start` as one `event: cards` (Issue #17a). A turn only gets here after the router cleared it,
/// so a turn waiting for consent never announces its cards. `recalled` names the stored records the
/// turn recalled (Issue #65), on this stream only.
async fn relay(
    state: &AppState,
    mut stream: RoutedStream,
    events: &mpsc::Sender<Event>,
    retrieved_count: usize,
    recalled: &[RecalledItem],
    mut failovers: Failovers,
    announce_cards: bool,
) -> Relayed {
    let decision = &stream.decision;
    let mut start_payload = json!({
        "request_id": decision.request_id,
        "thread_id": decision.thread_id,
        "backend": decision.backend,
        "model": decision.model,
        "domains": decision.domains,
        "trust": decision.trust,
        "locked_local": decision.locked_local,
        // Issue #38: this turn is pinned local, and how many stored turns its prompt left out.
        "pinned_local": decision.pinned_local,
        // Issue #58: pinned only because the local LifeMap was admitted (display only).
        "pinned_by_ambient": decision.pinned_by_ambient,
        "omitted_turns": decision.omitted_turns,
        "retrieved_count": retrieved_count,
        // Issue #65: which records, by id, kind, a short label and domain. Session wire only.
        "recalled_items": recalled,
        // Issue #12e: the level the turn runs at and a short reason code. Metadata only.
        "effort": decision.effort,
        "effort_reason": decision.effort_reason,
    });
    // Issue #95: only emitted when this image turn was auto-routed to a sibling vision model.
    if decision.vision_routed {
        start_payload["vision_routed"] = json!(true);
    }
    let start = event("start", start_payload);
    // Issue #67: a client that hangs up (a phone switching from Wi-Fi to 5G, a relay stream that
    // resets) does not stop the answer. It is read to its end, for up to `DRAIN_GRACE` after the
    // client left, and stored, so the client finds it when it reconnects. Only an explicit stop
    // (`POST /threads/:id/cancel`) or deleting the thread cuts it short, at once.
    let mut gone = events.send(start).await.is_err();
    if !gone && announce_cards && !stream.cards().is_empty() {
        gone = events.send(cards_event(stream.cards())).await.is_err();
    }
    // A switch made before the stream even started (every cloud profile cooling down).
    if !gone {
        let payloads = failovers.of(state, &stream);
        gone = !send_failovers(events, payloads).await;
    }
    let mut failure = None;
    // Whether the answer was cut short: stopped, or still running when the grace ran out.
    let mut cut = false;
    let mut drain_until = None;
    loop {
        if gone && drain_until.is_none() {
            drain_until = Some(tokio::time::Instant::now() + DRAIN_GRACE);
        }
        let chunk = tokio::select! {
            biased;
            () = turn_stopped() => {
                cut = true;
                break;
            }
            () = drain_deadline(drain_until) => {
                warn!("a turn whose client left did not end within the grace period");
                cut = true;
                break;
            }
            () = events.closed(), if !gone => {
                gone = true;
                continue;
            }
            chunk = stream.next_chunk() => chunk,
        };
        // Switches are recorded by `next_chunk` and come before what it returns.
        let payloads = failovers.of(state, &stream);
        if !gone && !send_failovers(events, payloads).await {
            gone = true;
        }
        let shown = match chunk {
            Some(Ok(StreamChunk::TextDelta(text))) => event("delta", json!({ "text": text })),
            // Shown as progress while a thinking model works. Not part of the stored answer.
            Some(Ok(StreamChunk::ReasoningDelta(text))) => {
                event("reasoning", json!({ "text": text }))
            }
            // A web search (Issue #96) is shown by the router as a status, never handed out.
            Some(Ok(
                StreamChunk::ToolCallDelta(_)
                | StreamChunk::Usage(_)
                | StreamChunk::BackendSwitched(_)
                | StreamChunk::WebSearch,
            )) => continue,
            Some(Ok(StreamChunk::Done)) | None => break,
            Some(Err(err)) => {
                failure = Some(router_error(&err));
                break;
            }
        };
        if !gone && events.send(shown).await.is_err() {
            gone = true;
        }
    }

    // Issue #63a: one `usage_events` row per model call, whatever happens next (tools, an empty
    // answer, a client that hung up).
    stream.settle_usage().await;
    let calls = stream.accumulated_tool_calls().to_vec();
    // A call that was cut off is not carried out. One of an answer that ran to its end while its
    // client was away is (Issue #67): the user asked, and is told when they reconnect.
    let wants_tools = !calls.is_empty() && !cut && failure.is_none();
    // A small model sometimes says nothing after cards that already answer the question. The
    // cards are the answer then: the turn is stored with them instead of failing (Issue #17a).
    // Not when it was cut short: a turn stopped right after `start` stores nothing new.
    let cards_alone = stream.accumulated_text().is_empty()
        && !stream.cards().is_empty()
        && calls.is_empty()
        && failure.is_none()
        && !cut;
    if stream.accumulated_text().is_empty() && !cards_alone {
        if wants_tools {
            return Relayed::WantsTools(stream.decision.clone(), calls, false);
        }
        return Relayed::Finished(failure.unwrap_or_else(|| {
            if cut {
                error_event("cancelled", "Stopped.")
            } else {
                error_event("empty_reply", "The model returned an empty answer.")
            }
        }));
    }
    Relayed::Finished(match stream.persist_turn().await {
        Ok(_) if wants_tools => return Relayed::WantsTools(stream.decision.clone(), calls, true),
        Ok(message_id) => failure.unwrap_or_else(|| {
            let usage = stream.usage();
            event(
                "done",
                json!({
                    "message_id": message_id,
                    // The model that answered, which failover may have changed since `start`.
                    "model": stream.decision.model,
                    "prompt_tokens": usage.prompt_tokens,
                    "completion_tokens": usage.completion_tokens,
                }),
            )
        }),
        Err(err) => router_error(&err),
    })
}

/// Ends at `deadline`, or never without one.
async fn drain_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Forwards the backend switches of a turn as `event: failover` (Issue #12c), for the calm
/// "Switched from … to …" banner. Metadata only: configured profile labels, model names, a
/// provider kind, a cooldown kind and a reset time. Never prompt text, CLI output or credentials.
struct Failovers {
    /// How many of the stream's switches were forwarded already.
    seen: usize,
    /// The cloud profile the turn is on, as far as is known.
    from: Option<String>,
}

impl Failovers {
    /// Before routing: the profile a cloud turn will start with is the one that is active now.
    fn starting_on(state: &AppState) -> Self {
        Self {
            seen: 0,
            from: active_profile(&state.router.cloud_health()),
        }
    }

    /// The payloads of the switches not forwarded yet, oldest first.
    fn pending(
        &mut self,
        switches: &[BackendSwitch],
        health: impl FnOnce() -> Vec<CloudProfileHealth>,
    ) -> Vec<serde_json::Value> {
        let new = switches.get(self.seen..).unwrap_or_default();
        self.seen = switches.len();
        if new.is_empty() {
            return Vec::new();
        }
        let health = health();
        let mut payloads = Vec::new();
        for switch in new {
            if let Some(payload) = failover_payload(switch, self.from.as_deref(), &health) {
                payloads.push(payload);
            }
            self.from = Some(switch.profile.clone());
        }
        payloads
    }

    /// The payloads of the switches `stream` made since the last call.
    fn of(&mut self, state: &AppState, stream: &RoutedStream) -> Vec<serde_json::Value> {
        self.pending(stream.switches(), || state.router.cloud_health())
    }
}

/// Sends one `event: failover` per payload. `false` if the client is gone. Takes owned payloads:
/// a `RoutedStream` is not `Sync`, so no borrow of it may be held across an `.await`.
async fn send_failovers(events: &mpsc::Sender<Event>, payloads: Vec<serde_json::Value>) -> bool {
    for payload in payloads {
        if events.send(event("failover", payload)).await.is_err() {
            return false;
        }
    }
    true
}

/// The label of the profile the next cloud turn starts with.
fn active_profile(health: &[CloudProfileHealth]) -> Option<String> {
    health
        .iter()
        .find(|profile| profile.state == ProfileState::Active)
        .map(|profile| profile.label.clone())
}

/// `provider_kind` of the switch the router records when it falls back to the local model.
const LOCAL_SWITCH_KIND: &str = "local";

/// The `event: failover` payload of one switch, or `None` for one that changes nothing visible
/// (a paid fallback announced with its cost although the turn was already on it).
fn failover_payload(
    switch: &BackendSwitch,
    from: Option<&str>,
    health: &[CloudProfileHealth],
) -> Option<serde_json::Value> {
    let local = switch.provider_kind == LOCAL_SWITCH_KIND;
    if !local && from == Some(switch.profile.as_str()) {
        return None;
    }
    let left = from.and_then(|label| health.iter().find(|profile| profile.label == label));
    let reason = if local {
        json!("cloud_exhausted")
    } else {
        left.and_then(|profile| profile.kind)
            .map_or_else(|| json!("unavailable"), |kind| json!(kind))
    };
    let mut payload = json!({
        "to_profile": switch.profile,
        "to_model": switch.model,
        "to_backend": if local { "local" } else { "cloud" },
        "to_provider": switch.provider_kind,
        "reason": reason,
        "paid": switch.est_cost_micro_usd.is_some(),
    });
    if let Some(from) = from {
        payload["from_profile"] = json!(from);
    }
    if let Some(until) = left.and_then(|profile| profile.cooldown_until) {
        payload["resets_at"] = json!(until);
    }
    Some(payload)
}

/// `RouterError` never carries message text or keys, so its wording can be shown.
fn router_error(err: &RouterError) -> Event {
    let code = match err {
        RouterError::PrivacyBlocked { .. } => "privacy_blocked",
        RouterError::CloudNotConfigured => "cloud_not_configured",
        RouterError::ThreadNotFound(_) => "not_found",
        RouterError::InvalidLocalEndpoint { .. }
        | RouterError::CloudPassthroughModelRejected { .. }
        | RouterError::InvalidCliConfig(_) => "model_misconfigured",
        RouterError::LocalModelNotFound { .. } => "model_not_found",
        RouterError::LocalVisionUnsupported { .. } => "vision_unsupported",
        RouterError::LocalServerUnreachable => "local_server_unreachable",
        RouterError::CloudRateLimited { .. } | RouterError::CloudExhausted { .. } => "rate_limited",
        RouterError::SubscriptionCliFailed { kind, .. } => match kind {
            CliFailureKind::RateLimited => "rate_limited",
            CliFailureKind::NotAuthenticated => "cli_not_signed_in",
            CliFailureKind::FailedTurn => "model_unavailable",
        },
        RouterError::Http(_) | RouterError::ProviderStream(_) | RouterError::SubscriptionCli(_) => {
            "model_unavailable"
        }
        RouterError::ConsentRequired { .. }
        | RouterError::Store(_)
        | RouterError::Serialization(_) => {
            warn!(error = %err, "chat turn failed");
            return error_event("internal", "The daemon could not finish this turn.");
        }
    };
    error_event(code, err.to_string())
}


// ---------------------------------------------------------------------------------------------
// Thread archive, rename and permanent delete (Issue #21).
// ---------------------------------------------------------------------------------------------

/// Longest title a rename accepts, in characters.
const MAX_RENAME_CHARS: usize = 160;
/// How long a delete waits for the thread's running turns to stop before deleting anyway. They
/// cannot write to a deleted thread: their late writes fail with `not_found`.
const CANCEL_WAIT: StdDuration = StdDuration::from_secs(2);
/// Issue #67: how long an answer whose client left without stopping it is still read and then
/// stored, for the client to find when it reconnects.
const DRAIN_GRACE: StdDuration = StdDuration::from_secs(60);
/// Issue #67: how long an explicitly stopped turn has to store what it has before it is dropped.
const STOP_GRACE: StdDuration = StdDuration::from_secs(2);

/// How hard a running turn has been asked to stop. Only ever rises.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum TurnStop {
    #[default]
    Running,
    /// The user stopped it (Issue #67): what it has is stored, then it ends.
    Cancelled,
    /// Its thread is being deleted (Issue #21): it ends at its next await, storing nothing more.
    Deleted,
}

/// A running turn: its id in the registry and the switch that stops it.
type RunningTurn = (u64, watch::Sender<TurnStop>);

/// The chat turns running now, by thread, each with a switch that stops it.
#[derive(Default)]
pub struct ActiveTurns {
    running: StdMutex<HashMap<Uuid, Vec<RunningTurn>>>,
    next_id: AtomicU64,
    /// Woken whenever a turn ends.
    ended: Notify,
}

/// Keeps a turn registered while it runs; dropping it unregisters the turn.
pub struct TurnGuard {
    turns: Arc<ActiveTurns>,
    thread_id: Uuid,
    id: u64,
    cancelled: watch::Receiver<TurnStop>,
}

impl ActiveTurns {
    /// Registers a turn of `thread_id` that is about to start.
    pub fn start(turns: &Arc<Self>, thread_id: Uuid) -> TurnGuard {
        let id = turns.next_id.fetch_add(1, Ordering::Relaxed);
        let (stop, cancelled) = watch::channel(TurnStop::Running);
        turns
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(thread_id)
            .or_default()
            .push((id, stop));
        TurnGuard {
            turns: Arc::clone(turns),
            thread_id,
            id,
            cancelled,
        }
    }

    /// Asks every running turn of `thread_id` to stop, keeping what it has answered (the user's
    /// Stop, Issue #67), and returns how many there were.
    pub fn cancel(&self, thread_id: Uuid) -> usize {
        self.stop(thread_id, TurnStop::Cancelled)
    }

    /// Raises the stop of every running turn of `thread_id` to `how`; returns how many there were.
    fn stop(&self, thread_id: Uuid, how: TurnStop) -> usize {
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        running.get(&thread_id).map_or(0, |turns| {
            for (_, stop) in turns {
                stop.send_if_modified(|stop| {
                    let raised = how > *stop;
                    if raised {
                        *stop = how;
                    }
                    raised
                });
            }
            turns.len()
        })
    }

    /// Whether a turn of `thread_id` is still running.
    pub fn is_running(&self, thread_id: Uuid) -> bool {
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&thread_id)
    }

    /// Stops the running turns of `thread_id` for a delete, storing nothing more, and waits up to
    /// `wait` for them to end. Returns how many were asked to stop.
    pub async fn cancel_and_wait(&self, thread_id: Uuid, wait: StdDuration) -> usize {
        let cancelled = self.stop(thread_id, TurnStop::Deleted);
        if cancelled == 0 {
            return 0;
        }
        let _ = tokio::time::timeout(wait, async {
            loop {
                let ended = self.ended.notified();
                tokio::pin!(ended);
                ended.as_mut().enable();
                if !self.is_running(thread_id) {
                    return;
                }
                ended.await;
            }
        })
        .await;
        cancelled
    }
}

impl Drop for TurnGuard {
    fn drop(&mut self) {
        {
            let mut running = self
                .turns
                .running
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(turns) = running.get_mut(&self.thread_id) {
                turns.retain(|(id, _)| *id != self.id);
                if turns.is_empty() {
                    running.remove(&self.thread_id);
                }
            }
        }
        self.turns.ended.notify_waiters();
    }
}

/// `?archived=` of `GET /threads`.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub enum ArchivedQuery {
    /// Active threads only (the default).
    #[default]
    #[serde(rename = "false")]
    Active,
    /// Archived threads only.
    #[serde(rename = "true")]
    Archived,
    /// Both.
    #[serde(rename = "all")]
    All,
}

impl From<ArchivedQuery> for ThreadArchiveFilter {
    fn from(query: ArchivedQuery) -> Self {
        match query {
            ArchivedQuery::Active => Self::Active,
            ArchivedQuery::Archived => Self::Archived,
            ArchivedQuery::All => Self::All,
        }
    }
}

/// Threads per page of `GET /threads` when no `limit` is given (Issue #68).
pub const DEFAULT_THREAD_PAGE: usize = 50;
/// Most threads per page of `GET /threads`.
pub const MAX_THREAD_PAGE: usize = 100;
/// Shortest search query, in characters: shorter ones return no hits (Issue #68).
pub const MIN_SEARCH_CHARS: usize = 2;
/// Longest search query, in characters.
pub const MAX_SEARCH_CHARS: usize = 120;
/// Hits of `GET /threads/search` when no `limit` is given.
pub const DEFAULT_SEARCH_HITS: usize = 20;
/// Most hits of `GET /threads/search`.
pub const MAX_SEARCH_HITS: usize = 50;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadListQuery {
    limit: Option<usize>,
    #[serde(default)]
    archived: ArchivedQuery,
    /// Issue #68: the `next_cursor` of the page before.
    before: Option<String>,
}

/// The most recently updated threads: active ones unless `?archived=true` or `?archived=all`.
///
/// Issue #68: one page at a time, `limit` (default [`DEFAULT_THREAD_PAGE`], at most
/// [`MAX_THREAD_PAGE`]) from `before` on. `next_cursor` (opaque) is `null` and `has_more` false on
/// the last page; callers that read only `threads` get the first page, as before.
pub async fn list_threads(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<ThreadListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let before = query
        .before
        .as_deref()
        .map(|raw| ThreadCursor::decode(raw).ok_or_else(|| ApiError::invalid("before is not a cursor from this list")))
        .transpose()?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_THREAD_PAGE)
        .clamp(1, MAX_THREAD_PAGE);
    let page = state
        .store
        .list_threads_page(limit, query.archived.into(), before)
        .await?;
    let next_cursor = page.next_cursor.as_ref().map(ThreadCursor::encode);
    Ok(Json(json!({
        "threads": page.threads,
        "has_more": next_cursor.is_some(),
        "next_cursor": next_cursor,
    })))
}

/// `?archived=` of `GET /threads/search`: unlike the list, both by default.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub enum SearchArchivedQuery {
    #[serde(rename = "false")]
    Active,
    #[serde(rename = "true")]
    Archived,
    #[default]
    #[serde(rename = "all")]
    All,
}

impl From<SearchArchivedQuery> for ThreadArchiveFilter {
    fn from(query: SearchArchivedQuery) -> Self {
        match query {
            SearchArchivedQuery::Active => Self::Active,
            SearchArchivedQuery::Archived => Self::Archived,
            SearchArchivedQuery::All => Self::All,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadSearchQuery {
    #[serde(default)]
    q: String,
    limit: Option<usize>,
    #[serde(default)]
    archived: SearchArchivedQuery,
}

/// `GET /threads/search?q=` (Issue #68): chats whose title or recent messages match, with short
/// snippets, here and on paired devices (the same user's own chats they can already read).
///
/// Messages are decrypted in RAM for the search only (see `ThreadStore::search_messages`); nothing
/// is indexed on disk. The query is never logged or audited: it is often the most private thing
/// about a search. Fewer than [`MIN_SEARCH_CHARS`] characters give no hits; more than
/// [`MAX_SEARCH_CHARS`] are refused. `limit` defaults to [`DEFAULT_SEARCH_HITS`], at most
/// [`MAX_SEARCH_HITS`].
pub async fn search_threads(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<ThreadSearchQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let q = query.q.trim();
    let chars = q.chars().count();
    if chars > MAX_SEARCH_CHARS {
        return Err(ApiError::invalid(format!(
            "q must have at most {MAX_SEARCH_CHARS} characters"
        )));
    }
    if query.limit == Some(0) {
        return Err(ApiError::invalid(format!("limit must be 1 to {MAX_SEARCH_HITS}")));
    }
    if chars < MIN_SEARCH_CHARS {
        return Ok(Json(json!({ "hits": [] })));
    }
    let limit = query
        .limit
        .unwrap_or(DEFAULT_SEARCH_HITS)
        .min(MAX_SEARCH_HITS);
    let hits = state
        .store
        .search_messages(q, query.archived.into(), limit)
        .await?;
    Ok(Json(json!({ "hits": hits })))
}

/// `PATCH /threads/:id`: a new title, archived or not, or both. At least one is required.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadPatch {
    title: Option<String>,
    archived: Option<bool>,
}

/// Renames, archives or unarchives a thread. Neither moves it in the list: `updated_at` stays.
pub async fn update_thread(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(patch): ApiJson<ThreadPatch>,
) -> Result<impl IntoResponse, ApiError> {
    if patch.title.is_none() && patch.archived.is_none() {
        return Err(ApiError::invalid("give a title, archived, or both"));
    }
    let title = patch
        .title
        .as_deref()
        .map(|raw| {
            let title = raw.trim();
            if title.is_empty() || title.chars().count() > MAX_RENAME_CHARS {
                return Err(ApiError::invalid(format!(
                    "title must have 1 to {MAX_RENAME_CHARS} characters"
                )));
            }
            Ok(title.to_owned())
        })
        .transpose()?;
    let not_found = || ApiError::not_found("thread");
    let mut thread = state.store.get_thread(id).await?.ok_or_else(not_found)?;
    if let Some(title) = title {
        thread = state
            .store
            .rename_thread(id, &title)
            .await?
            .ok_or_else(not_found)?;
    }
    if let Some(archived) = patch.archived {
        // Archiving an archived thread keeps its first `archived_at`.
        if archived != thread.archived_at.is_some() {
            let at = archived.then(Utc::now);
            thread = state
                .store
                .set_thread_archived(id, at)
                .await?
                .ok_or_else(not_found)?;
        }
    }
    Ok(Json(thread))
}

/// `POST /threads/:id/cancel` (Issue #67): the user's Stop, here and on paired devices. Its running
/// turns store what they have answered and end; a client that only hangs up does not stop them.
/// `{ "cancelled": false }` if none was running (finished already, or an unknown thread).
pub async fn cancel_thread(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> impl IntoResponse {
    Json(json!({ "cancelled": state.turns.cancel(id) > 0 }))
}

/// `DELETE /threads/:id`: permanent. Stops the thread's running turns, drops its turns waiting
/// for consent, deletes the thread with all its messages and their cards, and records a
/// metadata-only `thread_deleted` audit event (the thread id, never its title or messages).
/// Its sleep-time digest (Issue #55) is deleted with it; other memories and tasks already taken
/// from it stay. Runs to its end even if the client hangs up.
pub async fn delete_thread(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    crate::to_completion(async move {
        if state.store.get_thread(id).await?.is_none() {
            return Err(ApiError::not_found("thread"));
        }
        state.turns.cancel_and_wait(id, CANCEL_WAIT).await;
        state.consents.forget_thread_turns(id);
        // Issue #39a: the web images the thread showed leave RAM with it.
        state.web_images.cache.forget_thread(id);
        if !state.store.delete_thread(id).await? {
            return Err(ApiError::not_found("thread"));
        }
        // Issue #55: the thread's sleep-time digest is a copy of it, so it goes too.
        state
            .store
            .delete_memory(core_heartbeat::thread_digest_id(id))
            .await?;
        let event = audit_event(actor, "thread_deleted", "deleted", json!({ "thread_id": id }));
        state.store.append_audit_event(&event).await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn switch(provider_kind: &'static str, profile: &str, cost: Option<u64>) -> BackendSwitch {
        BackendSwitch {
            provider_kind,
            model: format!("{profile}-model"),
            profile: profile.to_owned(),
            est_cost_micro_usd: cost,
        }
    }

    fn health(label: &str, state: ProfileState) -> CloudProfileHealth {
        let cooling = state == ProfileState::Cooldown;
        CloudProfileHealth {
            label: label.to_owned(),
            provider: "claude_cli",
            model: "sonnet".to_owned(),
            paid: false,
            state,
            cooldown_until: cooling.then(|| Utc::now() + chrono::Duration::hours(18)),
            kind: cooling.then_some(core_router::CooldownKind::SessionWindow),
        }
    }

    /// Issue #12c: CLI -> CLI, CLI -> paid API and cloud -> local each become one `failover`
    /// event naming where the turn came from; nothing is forwarded twice.
    #[test]
    fn every_switch_is_forwarded_once_with_where_it_came_from() {
        let mut failovers = Failovers {
            seen: 0,
            from: Some("Claude-1".to_owned()),
        };
        let pool = || {
            vec![
                health("Claude-1", ProfileState::Cooldown),
                health("Claude-2", ProfileState::Cooldown),
                health("paid", ProfileState::Active),
            ]
        };
        let mut switches = vec![switch("claude_cli", "Claude-2", None)];
        let first = failovers.pending(&switches, pool);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0]["from_profile"], "Claude-1");
        assert_eq!(first[0]["to_profile"], "Claude-2");
        assert_eq!(first[0]["to_model"], "Claude-2-model");
        assert_eq!(first[0]["to_backend"], "cloud");
        assert_eq!(first[0]["reason"], "session_window");
        assert!(first[0]["resets_at"].is_string());
        assert_eq!(first[0]["paid"], false);
        // Asked again with nothing new: nothing to send, and the pool is not even read.
        assert!(failovers
            .pending(&switches, || panic!("not needed"))
            .is_empty());

        switches.push(switch("anthropic", "paid", Some(12)));
        switches.push(switch("local", "local", None));
        let rest = failovers.pending(&switches, pool);
        assert_eq!(rest.len(), 2);
        assert_eq!(rest[0]["from_profile"], "Claude-2");
        assert_eq!(rest[0]["to_profile"], "paid");
        assert_eq!(rest[0]["paid"], true);
        assert_eq!(rest[1]["from_profile"], "paid");
        assert_eq!(rest[1]["to_backend"], "local");
        assert_eq!(rest[1]["reason"], "cloud_exhausted");
        // The paid profile was not cooling down: no reset time to show.
        assert!(rest[1].get("resets_at").is_none());
    }

    /// A paid fallback that is announced (for its cost) although the turn was already on it is
    /// not a switch the user needs to hear about.
    #[test]
    fn a_switch_to_the_same_profile_is_not_announced() {
        let mut failovers = Failovers {
            seen: 0,
            from: Some("paid".to_owned()),
        };
        let switches = [switch("anthropic", "paid", Some(5))];
        assert!(failovers.pending(&switches, Vec::new).is_empty());
        assert_eq!(failovers.seen, 1);
    }

    /// Metadata only: the payload has exactly these keys, so no CLI output, prompt text or
    /// credentials can ride along.
    /// Issue #28: the status payload is metadata only, and a sink never keeps the stream open.
    #[tokio::test]
    async fn a_status_is_forwarded_as_metadata_only_and_held_weakly() {
        let status = TurnStatus::LoadingModel {
            model: "qwen3.5:9b".to_owned(),
        };
        assert_eq!(
            serde_json::to_value(&status).expect("json"),
            json!({"phase": "loading_model", "model": "qwen3.5:9b"})
        );

        let (events, mut receiver) = mpsc::channel(4);
        let sink = status_sink(&events);
        sink.emit(status.clone());
        assert!(receiver.recv().await.is_some(), "the status is sent");
        drop(events);
        // Only the sink is left: the stream ends, and a late status goes nowhere.
        assert!(receiver.recv().await.is_none(), "the sink holds the stream weakly");
        sink.emit(status);
    }

    /// Issue #70: a `running_tool` status is `{"phase", "label"}` and nothing else, the label is
    /// a fixed phrase for a built-in tool, and it never carries the call's arguments.
    #[tokio::test]
    async fn a_running_tool_status_names_the_tool_and_never_its_arguments() {
        for (server, tool, label) in [
            ("hue", "set_room_light", "Adjusting lights…"),
            ("spotify", "control", "Checking Spotify…"),
            ("web", "search_images", "Searching web images…"),
            ("personal", "create_task", "Saving task…"),
            ("personal", "update_task", "Updating task…"),
            ("personal", "remember_note", "Saving note…"),
            ("personal", "schedule_reminder", "Setting reminder…"),
            ("notion", "create_page", "Running notion · create_page…"),
        ] {
            assert_eq!(running_tool_label(server, tool), label, "{server}__{tool}");
        }
        // Whatever a name holds besides plain identifier characters is dropped, and it is cut.
        assert_eq!(running_tool_label("my-srv", "do it`\n<b>"), "Running my-srv · doitb…");
        assert_eq!(running_tool_label("srv", "\u{202e}"), "Running srv…");
        assert_eq!(running_tool_label("", ""), "Running a tool…");
        let long = "x".repeat(500);
        assert_eq!(
            running_tool_label(&long, &long),
            format!("Running {0} · {0}…", "x".repeat(MAX_STATUS_NAME_CHARS))
        );

        const SECRET: &str = "123-45-6789 alice@example.com";
        let mut arguments = serde_json::Map::new();
        arguments.insert("room".to_owned(), json!(SECRET));
        arguments.insert("note".to_owned(), json!({ "text": SECRET }));
        let (events, mut receiver) = mpsc::channel(4);
        let sink = status_sink(&events);
        for server in ["hue", "personal", "notion"] {
            let call = McpToolCall::new(server, "create_task", &arguments).expect("call");
            announce_tool(&sink, &call);
            let label = running_tool_label(server, "create_task");
            assert!(!label.contains("123-45") && !label.contains('@'), "{label}");
            assert_eq!(
                serde_json::to_value(TurnStatus::RunningTool { label: label.clone() }).expect("json"),
                json!({ "phase": "running_tool", "label": label })
            );
            assert!(receiver.recv().await.is_some(), "{server}: the status is sent");
        }
    }

    #[test]
    fn a_failover_payload_has_only_metadata_keys() {
        let payload = failover_payload(
            &switch("gemini_cli", "Gemini", None),
            None,
            &[health("Claude-1", ProfileState::Cooldown)],
        )
        .expect("payload");
        let object = payload.as_object().expect("object");
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let expected = ["paid", "reason", "to_backend", "to_model", "to_profile", "to_provider"];
        assert_eq!(keys, expected);
        assert_eq!(payload["reason"], "unavailable");
    }

    /// Review note (#13a): extreme ledger amounts saturate the summary total instead of
    /// panicking on overflow in debug builds.
    #[test]
    fn ledger_summary_saturates_extreme_totals() {
        let tx = |amount_cents: i64| LedgerTransaction {
            id: Uuid::new_v4(),
            account: "Checking".to_owned(),
            merchant: "Shop".to_owned(),
            amount_cents,
            currency: "USD".to_owned(),
            category: None,
            memo: None,
            transacted_at: Utc::now(),
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
        };
        let summary = ledger_summary(&[tx(i64::MAX), tx(i64::MAX), tx(1)]).expect("summary");
        assert!(summary.content.contains("the 3 most recent"), "{}", summary.content);
        assert_eq!(summary.trust, TrustTaint::UntrustedExternal);
    }

    fn memory(content: String) -> MemoryEntry {
        MemoryEntry {
            id: Uuid::from_u128(1),
            title: "Notes".to_owned(),
            content,
            domain: DomainTag::Notes,
            trust: TrustTaint::TrustedUser,
            source_refs: Vec::new(),
            embedding: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// Issue #65: each kind of retrieved record is named for what it is, by the context this module
    /// made of it: its id, kind, domain and one line of at most 80 characters. A memory is named
    /// by its title only; at most 8 items are named.
    #[test]
    fn recalled_items_name_each_kind_of_record() {
        let tx = LedgerTransaction {
            id: Uuid::from_u128(7),
            account: "checking".to_owned(),
            amount_cents: -450,
            currency: "USD".to_owned(),
            merchant: "Corner Cafe".to_owned(),
            category: Some("coffee".to_owned()),
            memo: None,
            transacted_at: Utc::now(),
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
        };
        let task = RetrievedContext {
            content: format!("{TASK_CONTEXT_PREFIX}Book dentist cleaning"),
            domain: DomainTag::Tasks,
            trust: TrustTaint::TrustedUser,
            source_ref: Some(Uuid::from_u128(2).to_string()),
        };
        let capture = RetrievedContext {
            content: format!("{CAPTURE_CONTEXT_PREFIX}phone): picked up the dry cleaning
and more"),
            domain: DomainTag::Notes,
            trust: TrustTaint::UntrustedExternal,
            source_ref: Some(Uuid::from_u128(3).to_string()),
        };
        let mut long = memory("Body text that is never named".to_owned());
        long.title = "x".repeat(200);
        let retrieved = vec![
            memory_context(memory("Dentist on Tuesday".to_owned())),
            task,
            transaction_context(&tx),
            ledger_summary(std::slice::from_ref(&tx)).expect("summary"),
            capture,
            memory_context(long),
        ];
        let items: Vec<serde_json::Value> = recalled_items(&retrieved)
            .iter()
            .map(|item| serde_json::to_value(item).expect("json"))
            .collect();
        let kinds: Vec<&str> = items.iter().map(|i| i["kind"].as_str().expect("kind")).collect();
        assert_eq!(kinds, ["memory", "task", "ledger", "ledger", "capture", "memory"]);
        assert_eq!(items[0]["id"], Uuid::from_u128(1).to_string());
        assert_eq!(items[0]["label"], "Notes");
        assert_eq!(items[0]["domain"], "notes");
        assert_eq!(items[1]["label"], "Book dentist cleaning");
        assert!(items[2]["label"].as_str().expect("label").starts_with("Corner Cafe -4.50 USD"), "{}", items[2]);
        assert_eq!(items[2]["id"], Uuid::from_u128(7).to_string());
        assert_eq!(items[3]["label"], "Recent transactions");
        assert!(items[3]["id"].is_null());
        assert_eq!(items[4]["label"], "picked up the dry cleaning");
        let label = items[5]["label"].as_str().expect("label");
        assert_eq!(label.chars().count(), MAX_RECALLED_LABEL_CHARS);
        assert!(label.ends_with('…') && !label.contains("Body"), "{label}");
        let debug = format!("{:?}", recalled_items(&retrieved));
        assert!(debug.contains("[REDACTED]") && !debug.contains("Book dentist"), "{debug}");

        let many: Vec<RetrievedContext> =
            (0..20).map(|n| memory_context(memory(format!("m{n}")))).collect();
        assert_eq!(recalled_items(&many).len(), MAX_RECALLED_ITEMS);
    }

    /// Review SF5: a whole document saved as a memory must not go into the prompt in full.
    #[test]
    fn memory_text_is_cut_on_a_character_boundary() {
        let long = "é".repeat(MAX_MEMORY_CHARS + 500);
        let context = memory_context(memory(long));
        let body = context.content.strip_prefix("Notes\n").expect("title");
        assert_eq!(body.chars().count(), MAX_MEMORY_CHARS + 1);
        assert!(body.ends_with('…'));

        let short = memory_context(memory("short".to_owned()));
        assert_eq!(short.content, "Notes\nshort");
    }

    /// Issue #37: a privacy-gate refusal reads as calm guidance and never echoes the gate's
    /// internal wording (`MCP call refused`, `LocalOnly`) or a debug-printed domain set.
    #[test]
    fn privacy_refusals_are_plain_english() {
        use core_mcp::McpError;
        use core_types::CloudGateError;
        let call = McpToolCall::new("spotify", "play", json!({}).as_object().expect("object"))
            .expect("call");
        let domains = BTreeSet::from([DomainTag::Media]);
        for err in [
            McpError::CloudGate(CloudGateError::BlockedLocalOnly { domains: domains.clone() }),
            McpError::CloudGate(CloudGateError::BlockedBackgroundPolicy),
            McpError::CloudGate(CloudGateError::ConsentRequired {
                domains,
                trust: TrustTaint::TrustedUser,
            }),
        ] {
            let note = tool_failure_note(&call, &err);
            assert!(note.starts_with("Paused by your Privacy settings: play on spotify"), "{note}");
            assert!(note.contains("Settings → Privacy"), "{note}");
            for raw in ["MCP call refused", "privacy gate", "LocalOnly", "{Media}", "Media", "{", "}", "payload"] {
                assert!(!note.contains(raw), "{raw:?} leaked into {note:?}");
            }
        }
        let other = tool_failure_note(&call, &McpError::Timeout);
        assert!(other.starts_with("play on spotify could not be used"), "{other}");
    }

    /// Issue #57: the approval note shows tool and server as markdown code spans (live testing:
    /// `set_room_light` rendered as "set*room*light" in italics), and a name holding backticks or a
    /// line break cannot close the span or start a new line. Fails with the old plain-text note.
    #[test]
    fn the_approval_note_puts_names_in_code_spans() {
        assert_eq!(
            approval_wait_note("set_room_light", "hue"),
            "Waiting for your approval: `set_room_light` on `hue`."
        );
        assert_eq!(
            approval_wait_note("evil`**bold**`\n# Heading", "my_server"),
            "Waiting for your approval: `evil**bold**# Heading` on `my_server`."
        );
    }

    #[test]
    fn turn_domains_are_never_empty() {
        let empty = BTreeSet::new();
        assert!(!turn_domains("hello", Some(&empty), ActiveCapabilities::ALL).is_empty());
        let notes = BTreeSet::from([DomainTag::Notes]);
        assert_eq!(
            turn_domains("SSN 123-45-6789", Some(&notes), ActiveCapabilities::ALL),
            BTreeSet::from([DomainTag::Finance, DomainTag::Notes])
        );
    }

    /// Issue #41: lexical and semantic hits are fused by RRF; a memory found both ways wins, a
    /// semantic-only one is kept, the limit holds, and only ranked semantic hits count.
    #[test]
    fn recall_fuses_lexical_and_semantic_ranks() {
        let hit = |entry: &MemoryEntry, vector_rank: Option<usize>| MemorySearchHit {
            entry: entry.clone(),
            score: 0.0,
            bm25_rank: None,
            vector_rank,
        };
        let mk = |text: &str| MemoryEntry {
            id: Uuid::new_v4(),
            ..memory(text.to_owned())
        };
        let (a, b, c, d) = (mk("a"), mk("b"), mk("c"), mk("d"));
        let lexical = vec![hit(&a, None), hit(&b, None)];
        let semantic = vec![hit(&c, Some(1)), hit(&b, Some(2)), hit(&d, None)];
        let ids = |entries: Vec<MemoryEntry>| entries.into_iter().map(|e| e.id).collect::<Vec<_>>();
        assert_eq!(ids(fuse_recall(lexical.clone(), semantic.clone(), 4)), [b.id, a.id, c.id]);
        assert_eq!(ids(fuse_recall(lexical.clone(), semantic, 2)), [b.id, a.id]);
        assert_eq!(ids(fuse_recall(lexical, Vec::new(), 4)), [a.id, b.id]);
    }

    /// Issue #21: deleting a thread stops its running turns, and only those, and waits for them
    /// to end.
    #[tokio::test]
    async fn cancelling_a_thread_stops_only_its_turns_and_waits_for_them() {
        let turns = Arc::new(ActiveTurns::default());
        let doomed = Uuid::new_v4();
        let other = Uuid::new_v4();
        let spawn_turn = |thread_id: Uuid| {
            let guard = ActiveTurns::start(&turns, thread_id);
            tokio::spawn(async move {
                let mut cancelled = guard.cancelled.clone();
                let _ = cancelled.wait_for(|stop| *stop != TurnStop::Running).await;
                // Some clean-up after the signal, which the delete must wait for.
                tokio::time::sleep(StdDuration::from_millis(50)).await;
                drop(guard);
            })
        };
        let a = spawn_turn(doomed);
        let b = spawn_turn(doomed);
        let c = spawn_turn(other);
        assert!(turns.is_running(doomed));

        let stopped = turns.cancel_and_wait(doomed, StdDuration::from_secs(5)).await;
        assert_eq!(stopped, 2);
        assert!(!turns.is_running(doomed), "the delete waited for both turns to end");
        assert!(a.is_finished() && b.is_finished());
        assert!(turns.is_running(other), "another thread's turn keeps running");
        assert!(!c.is_finished());

        assert_eq!(turns.cancel_and_wait(Uuid::new_v4(), StdDuration::from_secs(5)).await, 0);
        assert_eq!(turns.cancel(other), 1);
        c.await.expect("other turn");
        assert!(!turns.is_running(other));
    }

    /// Issue #30: the `approval_required` event carries what the user must see to decide inline:
    /// the id, the tool, the stored human-readable diff and an RFC 3339 expiry. Fails if any of
    /// them is missing or if `human_diff` is not the text stored with the approval.
    #[tokio::test]
    async fn an_approval_question_carries_the_stored_diff_and_expiry() {
        use crate::os_tools::{register_personal_tools, PERSONAL_SERVER_ID};
        use core_store::{SqliteStore, StoreKey};
        use core_types::PrivacyPolicy;

        let store = Arc::new(
            SqliteStore::open_in_memory(StoreKey::from_bytes([30; 32])).expect("store"),
        );
        let mcp = core_mcp::McpHost::new(Arc::clone(&store));
        assert!(register_personal_tools(&mcp, Arc::clone(&store)).await.expect("register"));
        let args = json!({ "title": "Call the dentist" });
        let call = McpToolCall::new(PERSONAL_SERVER_ID, "create_task", args.as_object().expect("object"))
            .expect("call");
        let policy = PrivacyPolicy::default();
        let gate = GateContext { policy: &policy, consent: None, is_unattended: false };
        // Untrusted, so it is queued rather than run.
        let tainted = TaintedContext::new(call.clone(), DomainTag::Tasks, TrustTaint::UntrustedExternal);
        let McpInvokeOutcome::ApprovalRequired { approval_id, expires_at } =
            mcp.invoke(tainted, gate).await.expect("invoke")
        else {
            panic!("an untrusted call ran at once");
        };

        let question = approval_question(&mcp, &store, &call, approval_id, expires_at).await;

        let stored = store.get_approval(approval_id).await.expect("read").expect("stored");
        assert_eq!(question["approval_id"], json!(approval_id.to_string()));
        assert_eq!(question["tool_name"], json!("create_task"));
        assert_eq!(question["server_id"], json!(PERSONAL_SERVER_ID));
        assert_eq!(question["server_name"], json!(PERSONAL_SERVER_ID));
        let diff = question["human_diff"].as_str().expect("human_diff is text");
        assert!(!diff.is_empty());
        assert_eq!(diff, stored.human_diff);
        assert!(diff.contains("Call the dentist"), "{diff}");
        let expiry = question["expires_at"].as_str().expect("expires_at is text");
        let parsed = DateTime::parse_from_rfc3339(expiry).expect("RFC 3339");
        assert_eq!(parsed.timestamp_millis(), expires_at.timestamp_millis());
    }

}

/// Issue #48: which tools a turn is offered when a tool-capable cloud API is configured.
#[cfg(test)]
mod offer_tests {
    use super::*;
    use async_trait::async_trait;
    use core_mcp::{
        LocalMcpTransport, McpResult, McpServerConfig, McpToolOutput, RemoteMcpTransport,
        ToolDescriptor,
    };
    use core_router::{CloudProviderConfig, CloudProviderKind, ModelRouter, RouterConfig};
    use core_store::{SqliteStore, StoreKey};
    use core_types::{ChatThread, CloudCleared};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    struct Lamps;

    fn lamp_tools() -> Vec<ToolDescriptor> {
        ["paint_lamp", "read_lamp"]
            .map(|name| ToolDescriptor {
                name: name.to_owned(),
                description: "Does something with a lamp".to_owned(),
                input_schema: json!({ "type": "object" }),
            })
            .into()
    }

    fn nothing() -> McpToolOutput {
        McpToolOutput { content: Vec::new(), structured_content: None, is_error: false }
    }

    #[async_trait]
    impl LocalMcpTransport for Lamps {
        fn fingerprint(&self) -> String {
            "lamps".to_owned()
        }
        async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
            Ok(lamp_tools())
        }
        async fn call_tool(&self, _call: &McpToolCall) -> McpResult<McpToolOutput> {
            Ok(nothing())
        }
    }

    #[async_trait]
    impl RemoteMcpTransport for Lamps {
        fn fingerprint(&self) -> String {
            "web".to_owned()
        }
        async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
            Ok(lamp_tools())
        }
        async fn call_tool(&self, _call: CloudCleared<McpToolCall>) -> McpResult<McpToolOutput> {
            Ok(nothing())
        }
    }

    /// A daemon with a tool-capable HTTP cloud, the local `home` server (`smart_home`, `LocalOnly`
    /// by default) and the remote `web` server (`public`).
    async fn state() -> AppState {
        state_with(true).await
    }

    /// [`state`], with the `home` server only when `home` is set.
    async fn state_with(home: bool) -> AppState {
        let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([48; 32])).expect("store"));
        let config = RouterConfig {
            cloud: Some(CloudProviderConfig::new(
                CloudProviderKind::OpenAiCompatible,
                "https://cloud.example/v1",
                "cloud-model",
                "cloud-key",
            )),
            ..RouterConfig::default()
        };
        let router = ModelRouter::new(config, PrivacyPolicy::default(), Arc::clone(&store) as _, Arc::clone(&store) as _)
            .expect("router");
        assert!(router.cloud_info().is_some_and(|cloud| cloud.supports_tools));
        let pairing = crate::PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
        let devices = crate::DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
        let access = crate::AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
        let state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access);
        let mcp = state.mcp();
        if home {
            mcp.register_local(McpServerConfig::new("home", DomainTag::SmartHome), Arc::new(Lamps))
                .expect("home");
            mcp.refresh_tools("home").await.expect("home tools");
        }
        mcp.register_remote(McpServerConfig::new("web", DomainTag::Public), Arc::new(Lamps))
            .expect("web");
        mcp.refresh_tools("web").await.expect("web tools");
        let now = Utc::now();
        store
            .create_thread(&ChatThread {
                id: THREAD,
                title: "t".to_owned(),
                taint_domains: BTreeSet::new(),
                trust: TrustTaint::TrustedUser,
                locked_local: false,
                created_at: now,
                updated_at: now,
                archived_at: None,
            })
            .await
            .expect("thread");
        state
    }

    const THREAD: Uuid = Uuid::from_u128(0x48);

    fn body(message: &str, domains: &[&str], target: &str) -> ChatRequest {
        serde_json::from_value(json!({
            "thread_id": THREAD,
            "message": message,
            "domains": domains,
            "target": target,
            "use_memory": false,
        }))
        .expect("body")
    }

    fn names(request: &RouteRequest) -> Vec<&str> {
        let mut names: Vec<&str> = request.tools.iter().map(|t| t.name.as_str()).collect();
        names.sort_unstable();
        names
    }

    /// Fails without the fix: with a cloud API configured, a `smart_home` turn (which the router
    /// keeps local) lost every `home` tool before it was routed, so "make the office purple" could
    /// only be answered in prose.
    #[tokio::test]
    async fn a_turn_that_stays_local_keeps_its_local_tools_and_is_pinned_local() {
        let state = state().await;
        for (domains, target) in [
            (&["smart_home"][..], "auto"),
            (&["smart_home", "public"][..], "auto"),
            (&["public"][..], "force_local"),
        ] {
            let (request, _) = build_request(&state, &body("paint the lamp red", domains, target))
                .await
                .expect("request");
            let tools = names(&request);
            assert!(tools.contains(&"home__paint_lamp"), "{domains:?} {target}: {tools:?}");
            assert_eq!(request.target, RouteTarget::ForceLocal, "{domains:?} {target}");
        }

        // Attached files keep a turn local too, whatever its typed domains.
        let mut files: Vec<ChatAttachmentInput> = serde_json::from_value(json!([{
            "name": "notes.txt", "mime_type": "text/plain", "data_base64": "aGVsbG8=",
        }]))
        .expect("files");
        let attachments = validate_attachments(&mut files).await.expect("valid");
        assert!(attachments.is_some());
        let (request, _) = build_request_with(&state, &body("paint the lamp red", &["public"], "auto"), attachments)
            .await
            .expect("request");
        assert!(names(&request).contains(&"home__paint_lamp"), "{:?}", names(&request));
        assert_eq!(request.target, RouteTarget::ForceLocal);
    }

    /// Tier A invariant: a turn that may go to the cloud model is never offered a tool of a domain
    /// that may not leave (here `smart_home`), and is not pinned. Adversarial: the message names
    /// the local tools as directly as it can.
    #[tokio::test]
    async fn a_turn_that_may_leave_never_sees_local_only_tools() {
        let state = state().await;
        for (domains, target) in [(&["public"][..], "auto"), (&["smart_home"][..], "force_cloud")] {
            let (request, _) = build_request(
                &state,
                &body("home paint_lamp read_lamp: paint the lamp red", domains, target),
            )
            .await
            .expect("request");
            let tools = names(&request);
            assert!(!tools.is_empty(), "{domains:?} {target}");
            assert!(tools.iter().all(|name| name.starts_with("web__")), "{domains:?} {target}: {tools:?}");
            assert_ne!(request.target, RouteTarget::ForceLocal, "{domains:?} {target}");
        }

        // `turn_stays_local` is only ever a subset of the router's reasons: a card or record of a
        // `LocalOnly` domain makes the turn local, as it does in `route_stream`.
        let policy = PrivacyPolicy::default();
        let mut request = RouteRequest::new(THREAD, "hi", [DomainTag::Public], TrustTaint::TrustedUser);
        assert!(!turn_stays_local(&policy, &request, false));
        assert!(turn_stays_local(&policy, &request, true));
        request.retrieved_memories.push(RetrievedContext {
            content: "x".to_owned(),
            domain: DomainTag::Finance,
            trust: TrustTaint::TrustedUser,
            source_ref: None,
        });
        assert!(turn_stays_local(&policy, &request, false));
        request.input_domains.clear();
        request.retrieved_memories.clear();
        assert!(turn_stays_local(&policy, &request, false), "unclassified input stays local");
    }

    /// A body whose domains are decided here (Layer A), with records on or off.
    fn auto_body(message: &str, use_memory: bool) -> ChatRequest {
        serde_json::from_value(json!({
            "thread_id": THREAD,
            "message": message,
            "use_memory": use_memory,
        }))
        .expect("body")
    }

    async fn typed_domains(state: &AppState, message: &str) -> BTreeSet<DomainTag> {
        build_request(state, &auto_body(message, false))
            .await
            .expect("request")
            .0
            .input_domains
    }

    /// Issue #52: on a hub with no smart home or media device, connector, MCP server or record,
    /// the polysemous device words are not a domain; each kind of capability turns its domain back
    /// on, exactly as before; an explicit choice is never gated. Fails without the gate (every
    /// "light" / "brightness" / "volume" prompt below was `smart_home` or `media`).
    #[tokio::test]
    async fn device_domains_need_a_device_connector_server_or_record() {
        let public = BTreeSet::from([DomainTag::Public]);
        let bare = state_with(false).await;
        // The built-in `hue` server is registered at start even without a bridge: not a smart home.
        crate::hue_tools::register_hue_tools(bare.mcp(), Arc::clone(&bare.hue))
            .await
            .expect("hue tools");
        assert!(bare.mcp().domain("hue").is_some());
        assert_eq!(
            active_capabilities(&bare).await.expect("caps"),
            ActiveCapabilities { smart_home: false, media: false }
        );
        for message in [
            "the light in this painting",
            "turn down the brightness",
            "pause for a second",
            "set the volume to 30",
            "skip this song",
        ] {
            assert_eq!(typed_domains(&bare, message).await, public, "{message}");
        }
        // A personal anchor still counts; an explicit choice is kept as given.
        assert_eq!(
            typed_domains(&bare, "turn off my bedroom lights").await,
            BTreeSet::from([DomainTag::Notes])
        );
        let chosen = body("the light in this painting", &["smart_home"], "auto");
        let (request, _) = build_request(&bare, &chosen).await.expect("request");
        assert_eq!(request.input_domains, BTreeSet::from([DomainTag::SmartHome]));

        // A smart home MCP server (here `home`) serves `smart_home`, not `media`.
        let served = state().await;
        assert_eq!(
            active_capabilities(&served).await.expect("caps"),
            ActiveCapabilities { smart_home: true, media: false }
        );
        assert_eq!(
            typed_domains(&served, "turn down the brightness").await,
            BTreeSet::from([DomainTag::SmartHome])
        );
        assert_eq!(typed_domains(&served, "set the volume to 30").await, public);

        // A stored record of the domain is enough (smart home memory, Spotify play capture).
        let records = state_with(false).await;
        let lamp = MemoryEntry {
            id: Uuid::new_v4(),
            title: "Hallway lamp".to_owned(),
            content: "Hallway lamp scene".to_owned(),
            domain: DomainTag::SmartHome,
            trust: TrustTaint::TrustedUser,
            source_refs: Vec::new(),
            embedding: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        records.store.upsert_memory(&lamp).await.expect("memory");
        let now = Utc::now();
        let play = core_types::RawCapture {
            id: Uuid::new_v4(),
            source: "spotify".to_owned(),
            content: "played a song".to_owned(),
            domain: DomainTag::Media,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: None,
            captured_at: now,
            expires_at: now + chrono::Duration::days(30),
            consolidated: false,
        };
        records.store.insert_raw_capture(&play).await.expect("capture");
        assert_eq!(
            typed_domains(&records, "the light in this painting").await,
            BTreeSet::from([DomainTag::SmartHome])
        );
        assert_eq!(
            typed_domains(&records, "set the volume to 30").await,
            BTreeSet::from([DomainTag::Media])
        );

        // A bridge paired in the vault counts even while its live task is not running (offline
        // at start).
        let paired = state_with(false).await;
        paired
            .store
            .put_secret(&crate::connectors::hue_vault_key("hue"), b"{}")
            .await
            .expect("vault");
        assert!(!paired.hue.has_bridges());
        assert_eq!(
            typed_domains(&paired, "the light in this painting").await,
            BTreeSet::from([DomainTag::SmartHome])
        );

        // Issue #52 SF1: on a bridge-less hub with a text-only cloud (or no cloud), the built-in
        // `hue` tools must not be offered on `Public` turns like "turn down the brightness" or
        // "make a warm color palette" (otherwise `cloud_backend_cannot_use_tools` pulls them local).
        for prompt in ["turn down the brightness", "make a warm color palette"] {
            let (req, _) = build_request(&bare, &auto_body(prompt, false))
                .await
                .expect("build");
            assert_eq!(req.input_domains, public, "{prompt}");
            assert!(
                req.tools.is_empty(),
                "bridge-less hue tools offered for {prompt}: {:?}",
                req.tools
            );
        }
    }

    /// Issue #53 (`ADR-031`): with a paired bridge, a turn that stays local is offered `hue__*`
    /// schemas grounded in the live names (sorted; `set_light` never lists the smart plug). A turn
    /// whose tools may reach the cloud model (here `smart_home` made `CloudAllowed`) keeps the
    /// plain string schemas, so the home's names never ride a tool schema off the device. Fails
    /// without the grounding in `offered_tools`.
    #[tokio::test]
    async fn a_local_turn_gets_hue_schemas_grounded_in_the_live_names() {
        use core_connectors::hue::test_bridge::{test_anchors, TestBridge, TestCert};
        let bridge = TestBridge::start(TestCert::SelfSigned).await;
        let state = state_with(false)
            .await
            .with_hue_net(crate::hue::HueNet::for_tests(test_anchors(), bridge.addr));
        crate::hue_tools::register_hue_tools(state.mcp(), Arc::clone(&state.hue))
            .await
            .expect("hue tools");
        state.hue.start_test_bridge("hue").await;

        let property = |request: &RouteRequest, tool: &str, param: &str| -> serde_json::Value {
            request
                .tools
                .iter()
                .find(|t| t.name == tool)
                .unwrap_or_else(|| panic!("{tool} not offered: {:?}", names(request)))
                .parameters["properties"][param]
                .clone()
        };
        let (request, _) = build_request(&state, &body("turn the desk lamp and the room on", &["smart_home"], "auto"))
            .await
            .expect("request");
        assert_eq!(request.target, RouteTarget::ForceLocal);
        assert_eq!(
            property(&request, "hue__set_room_light", "room")["enum"],
            json!(["Living room", "Upstairs"])
        );
        assert_eq!(property(&request, "hue__set_room_light", "room")["type"], "string");
        assert_eq!(property(&request, "hue__activate_scene", "scene")["enum"], json!(["Relax"]));
        assert_eq!(
            property(&request, "hue__set_light", "light")["enum"],
            json!(["Desk lamp", "Sofa lamp"]),
            "the Coffee machine plug is never a light"
        );

        // `smart_home` allowed to the cloud: the same turn may leave, so no names are grounded.
        let mut policy = PrivacyPolicy::default();
        policy.domain_policies.insert(DomainTag::SmartHome, DomainPolicy::CloudAllowed);
        state.router.update_policy(policy).await;
        let (request, _) = build_request(&state, &body("turn the desk lamp and the room on", &["smart_home"], "auto"))
            .await
            .expect("request");
        assert_ne!(request.target, RouteTarget::ForceLocal);
        for (tool, param) in [("hue__set_room_light", "room"), ("hue__set_light", "light")] {
            let plain = property(&request, tool, param);
            assert!(plain.get("enum").is_none(), "{tool}: {plain}");
            assert_eq!(plain["type"], "string");
        }
        state.hue.shutdown().await;
    }

    /// Issue #52: a stray retrieved record never hydrates a card. "what skills are you best at?"
    /// matched one `email` memory by the word "best" and showed a whole EMAIL card (the model then
    /// summarized shopping promotions). The record still travels with the turn, with its own
    /// `email` domain and untrusted trust, so the router still asks before any cloud model sees it.
    /// Fails without the fix (`verified_cards` held an `email` card).
    #[tokio::test]
    async fn a_retrieved_record_taints_the_turn_but_never_adds_a_card() {
        let state = state_with(false).await;
        let promo = MemoryEntry {
            id: Uuid::new_v4(),
            title: "Shoe Carnival".to_owned(),
            content: "Our best deals of the season, this weekend only".to_owned(),
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            source_refs: Vec::new(),
            embedding: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        state.store.upsert_memory(&promo).await.expect("memory");

        let (request, _) = build_request(&state, &auto_body("what skills are you best at?", true))
            .await
            .expect("request");
        assert_eq!(request.input_domains, BTreeSet::from([DomainTag::Public]));
        assert!(request.verified_cards.is_empty(), "{:?}", request.verified_cards);
        let carried: Vec<_> = request
            .retrieved_memories
            .iter()
            .filter(|m| m.source_ref.as_deref() == Some(promo.id.to_string().as_str()))
            .collect();
        assert_eq!(carried.len(), 1, "the record is still retrieved");
        assert_eq!(carried[0].domain, DomainTag::Email);
        assert_eq!(carried[0].trust, TrustTaint::UntrustedExternal);
        // Its domain reaches the cloud gate: `email` is not `CloudAllowed` by default, so the
        // turn's carried taint cannot clear for a cloud sink without consent.
        let policy = PrivacyPolicy::default();
        assert_ne!(policy.policy_for(DomainTag::Email), DomainPolicy::CloudAllowed);
        let taint = TaintedContext::new_multi(
            (),
            request
                .input_domains
                .iter()
                .copied()
                .chain(request.retrieved_memories.iter().map(|m| m.domain)),
            TrustTaint::TrustedUser,
        );
        assert!(taint.domains().contains(&DomainTag::Email));

        // A turn that names the domain still gets its card.
        let (request, _) = build_request(&state, &auto_body("any best deals in my email?", true))
            .await
            .expect("request");
        let cards: Vec<DomainTag> = request.verified_cards.iter().map(|c| c.domain).collect();
        assert_eq!(cards, [DomainTag::Email]);
    }

    // ---- Issue #59 (`ADR-036`): domain- and entity-gated built-in tool offers -----------------

    /// The HTTP cloud of the tests, presented as one that cannot use tools (a subscription CLI
    /// such as `claude-cli-default`).
    struct TextOnly(core_router::HttpCloudDispatcher);

    #[async_trait]
    impl core_router::CloudDispatcher for TextOnly {
        fn info(&self) -> core_router::CloudBackendInfo {
            core_router::CloudBackendInfo { supports_tools: false, ..self.0.info() }
        }

        fn preflight(&self) -> core_router::RouterResult<()> {
            self.0.preflight()
        }

        async fn dispatch(
            &self,
            request: CloudCleared<core_router::PreparedRequest>,
        ) -> core_router::RouterResult<core_router::ProviderStream> {
            self.0.dispatch(request).await
        }
    }

    type Hits = Arc<std::sync::atomic::AtomicUsize>;

    /// An OpenAI-compatible loopback model that answers `reply`, and how many requests it got.
    async fn mock_model(reply: &'static str) -> (String, Hits) {
        use axum::{extract::State, http::header, response::IntoResponse, routing::post, Router};
        let hits: Hits = Arc::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let app = Router::new()
            .route(
                "/v1/chat/completions",
                post(move |State(hits): State<Hits>| async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let chunk = json!({ "choices": [{ "delta": { "content": reply } }] });
                    ([(header::CONTENT_TYPE, "text/event-stream")], format!("data: {chunk}\n\ndata: [DONE]\n\n"))
                        .into_response()
                }),
            )
            .with_state(Arc::clone(&hits));
        tokio::spawn(async move { axum::serve(listener, app).await });
        (url, hits)
    }

    /// The hub of the live report: a paired Hue bridge whose living room is renamed "Office", the
    /// built-in `hue`, `personal` and `web` servers (and `spotify` when `spotify` is set), and a
    /// cloud that cannot use tools. Also what its local and cloud models received.
    struct CliHub {
        state: AppState,
        local: Hits,
        cloud: Hits,
    }

    async fn cli_hub(spotify: bool) -> CliHub {
        use core_connectors::hue::test_bridge::{test_anchors, TestBridge, TestCert};
        let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([59; 32])).expect("store"));
        let (local, local_hits) = mock_model("local answer").await;
        let (cloud, cloud_hits) = mock_model("cloud answer").await;
        let cloud_config =
            CloudProviderConfig::new(CloudProviderKind::OpenAiCompatible, &cloud, "cloud-model", "cloud-key");
        let config = RouterConfig {
            local: core_router::LocalProviderConfig { base_url: local, ..core_router::LocalProviderConfig::default() },
            cloud: Some(cloud_config.clone()),
            ..RouterConfig::default()
        };
        let client = reqwest::Client::builder().no_proxy().build().expect("client");
        let router = ModelRouter::new(config, PrivacyPolicy::default(), Arc::clone(&store) as _, Arc::clone(&store) as _)
            .expect("router")
            .with_cloud_dispatcher(Arc::new(TextOnly(core_router::HttpCloudDispatcher::new(client, cloud_config))));
        assert!(router.cloud_info().is_some_and(|cloud| !cloud.supports_tools));
        let pairing = crate::PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
        let devices = crate::DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
        let access = crate::AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
        let bridge = TestBridge::start(TestCert::SelfSigned).await;
        let state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access)
            .with_hue_net(crate::hue::HueNet::for_tests(test_anchors(), bridge.addr));
        crate::hue_tools::register_hue_tools(state.mcp(), Arc::clone(&state.hue))
            .await
            .expect("hue tools");
        assert!(crate::os_tools::register_personal_tools(state.mcp(), Arc::clone(&store))
            .await
            .expect("personal tools"));
        crate::web_images::start_web_tools(&state).await;
        assert!(state.mcp().domain("web").is_some());
        if spotify {
            assert!(crate::spotify_tools::register_spotify_tools(state.mcp(), state.spotify.api.clone(), Arc::clone(&store))
                .await
                .expect("spotify tools"));
            state.spotify.tools_registered.store(true, Ordering::SeqCst);
        }
        state.hue.start_test_bridge("hue").await;
        assert!(state.hue.has_bridges());

        state.hue.rename_test_living_room(&bridge, "Office").await;

        let now = Utc::now();
        store
            .create_thread(&ChatThread {
                id: THREAD,
                title: "t".to_owned(),
                taint_domains: BTreeSet::new(),
                trust: TrustTaint::TrustedUser,
                locked_local: false,
                created_at: now,
                updated_at: now,
                archived_at: None,
            })
            .await
            .expect("thread");
        CliHub { state, local: local_hits, cloud: cloud_hits }
    }

    /// Routes `request` as a chat would, and stores the turn.
    async fn route(state: &AppState, request: RouteRequest) -> core_router::RoutingDecision {
        state
            .router
            .route_stream(request)
            .await
            .expect("route")
            .collect_and_persist()
            .await
            .expect("collect")
            .decision
    }

    const HEAT_PUMPS: &str = "I'm trying to understand how heat pumps work in 2 sentences";

    /// Issue #59, the live report: with a paired Hue bridge and a text-only cloud, a `public`
    /// question is offered no tool at all (no `hue__*` filler, no `personal__*`, no
    /// `web__search_images`), stays `auto` and is answered by the cloud. Fails without the gate:
    /// the four `hue__*` tools filled the budget, were grounded, and pinned the turn local
    /// (`caller_forced_local`).
    #[tokio::test]
    async fn a_public_question_on_a_hue_hub_goes_to_a_text_only_cloud_with_no_tools() {
        let hub = cli_hub(false).await;
        for request_body in [auto_body(HEAT_PUMPS, false), body(HEAT_PUMPS, &["public"], "auto")] {
            let (request, _) = build_request(&hub.state, &request_body).await.expect("request");
            assert_eq!(request.input_domains, BTreeSet::from([DomainTag::Public]));
            assert!(request.tools.is_empty(), "{:?}", names(&request));
            assert_eq!(request.target, RouteTarget::Auto);
        }
        let (request, _) = build_request(&hub.state, &body(HEAT_PUMPS, &["public"], "auto")).await.expect("request");
        let decision = route(&hub.state, request).await;
        assert_eq!(decision.backend, core_router::SelectedBackend::Cloud, "{decision:?}");
        assert_eq!(hub.cloud.load(Ordering::SeqCst), 1);
        assert_eq!(hub.local.load(Ordering::SeqCst), 0);
        hub.state.hue.shutdown().await;
    }

    /// Issue #59: in the same thread, a `public` turn after a `health` one (answered on this
    /// device) also gets no tool and goes to the text-only cloud, leaving the health turn out of
    /// its prompt (clean room).
    #[tokio::test]
    async fn a_public_turn_after_a_health_turn_hops_to_the_cloud_without_it() {
        let hub = cli_hub(false).await;
        let (health, _) = build_request(&hub.state, &auto_body("I'm trying to understand my blood test", false))
            .await
            .expect("request");
        assert_eq!(health.input_domains, BTreeSet::from([DomainTag::Health]));
        assert!(health.tools.is_empty(), "{:?}", names(&health));
        let decision = route(&hub.state, health).await;
        assert_eq!(decision.backend, core_router::SelectedBackend::Local);
        assert_eq!(hub.local.load(Ordering::SeqCst), 1);

        let (public, _) = build_request(&hub.state, &body("Compare Postgres vs SQLite", &["public"], "auto"))
            .await
            .expect("request");
        assert!(public.tools.is_empty(), "{:?}", names(&public));
        assert_eq!(public.target, RouteTarget::Auto);
        let decision = route(&hub.state, public).await;
        assert_eq!(decision.backend, core_router::SelectedBackend::Cloud, "{decision:?}");
        assert!(decision.omitted_turns >= 1, "{decision:?}");
        assert!(!decision.domains.contains(&DomainTag::Health), "{decision:?}");
        assert_eq!(hub.cloud.load(Ordering::SeqCst), 1);
        hub.state.hue.shutdown().await;
    }

    /// Issue #61 (ADR-039), the live report: in the same thread, a short standalone public
    /// question sent with no `domains` (`auto` classification) right after a `health` turn is
    /// its own topic: `public`, no tool, answered by the cloud without the health turn. A short
    /// follow-up with a back-reference still carries `health` and stays local. Fails without
    /// the fix: "Compare Postgres vs SQLite" (4 words) was a bare follow-up, carried `health`,
    /// and was answered locally.
    #[tokio::test]
    async fn a_short_standalone_public_question_after_a_health_turn_hops_to_the_cloud() {
        let hub = cli_hub(false).await;
        let (health, _) = build_request(&hub.state, &auto_body("I'm trying to understand my blood test", false))
            .await
            .expect("request");
        assert_eq!(health.input_domains, BTreeSet::from([DomainTag::Health]));
        let decision = route(&hub.state, health).await;
        assert_eq!(decision.backend, core_router::SelectedBackend::Local);
        assert_eq!(hub.local.load(Ordering::SeqCst), 1);
        // Fail closed: a short follow-up that leans on the health turn still carries it.
        for follow_up in ["what about now?", "why so high?", "explain that", "how much?"] {
            assert_eq!(
                typed_domains(&hub.state, follow_up).await,
                BTreeSet::from([DomainTag::Health]),
                "{follow_up}"
            );
        }

        let (public, _) = build_request(&hub.state, &auto_body("Compare Postgres vs SQLite", false))
            .await
            .expect("request");
        assert_eq!(public.input_domains, BTreeSet::from([DomainTag::Public]));
        assert!(public.tools.is_empty(), "{:?}", names(&public));
        assert_eq!(public.target, RouteTarget::Auto);
        let decision = route(&hub.state, public).await;
        assert_eq!(decision.backend, core_router::SelectedBackend::Cloud, "{decision:?}");
        assert!(decision.omitted_turns >= 1, "{decision:?}");
        assert!(!decision.domains.contains(&DomainTag::Health), "{decision:?}");
        assert_eq!(hub.cloud.load(Ordering::SeqCst), 1);
        assert_eq!(hub.local.load(Ordering::SeqCst), 1);

        hub.state.hue.shutdown().await;
    }

    /// Issue #59, no regression: a turn about the home still gets the grounded `hue__*` tools and
    /// is pinned local: one that names a live room without a smart home word ("make it cozy in
    /// the office"), `smart_home` commands ("turn off the lights", "dim to 30%"), and a short
    /// follow-up that carries `smart_home` ("actually make them warm white instead").
    #[tokio::test]
    async fn a_turn_about_the_home_keeps_its_grounded_hue_tools() {
        let hub = cli_hub(false).await;
        let grounded = |request: &RouteRequest, message: &str| {
            let tools = names(request);
            assert!(tools.iter().any(|t| t.starts_with("hue__")), "{message}: {tools:?}");
            assert!(
                tools.iter().all(|t| t.starts_with("hue__")),
                "{message}: only Hue tools fit the turn: {tools:?}"
            );
            let room = request
                .tools
                .iter()
                .find(|t| t.name == "hue__set_room_light")
                .unwrap_or_else(|| panic!("{message}: {tools:?}"));
            assert_eq!(room.parameters["properties"]["room"]["enum"], json!(["Office", "Upstairs"]), "{message}");
            assert_eq!(request.target, RouteTarget::ForceLocal, "{message}");
        };

        let cozy = "make it cozy in the office";
        let (request, _) = build_request(&hub.state, &auto_body(cozy, false)).await.expect("request");
        assert!(!request.input_domains.contains(&DomainTag::SmartHome), "{:?}", request.input_domains);
        grounded(&request, cozy);
        // The live name counts under an explicit `public` choice as well.
        let (request, _) = build_request(&hub.state, &body(cozy, &["public"], "auto")).await.expect("request");
        grounded(&request, cozy);

        for command in ["turn off the lights", "dim to 30%"] {
            let (request, _) = build_request(&hub.state, &auto_body(command, false)).await.expect("request");
            assert!(request.input_domains.contains(&DomainTag::SmartHome), "{command}: {:?}", request.input_domains);
            grounded(&request, command);
        }

        let (first, _) = build_request(&hub.state, &auto_body("office lights off", false)).await.expect("request");
        grounded(&first, "office lights off");
        route(&hub.state, first).await;
        let follow_up = "actually make them warm white instead";
        let (request, _) = build_request(&hub.state, &auto_body(follow_up, false)).await.expect("request");
        assert!(request.input_domains.contains(&DomainTag::SmartHome), "{:?}", request.input_domains);
        grounded(&request, follow_up);
        hub.state.hue.shutdown().await;
    }

    /// Issue #59: with the built-in `spotify` tools registered, a `public` question is offered none
    /// of them, while a playback command ("play some jazz", `public` to the classifier) or a `media`
    /// turn is. Fails without the gate: the heat pump question was offered `hue__activate_scene`,
    /// `hue__all_lights_off`, `spotify__control` and `spotify__library`.
    #[tokio::test]
    async fn spotify_tools_are_offered_only_to_a_media_or_playback_turn() {
        let hub = cli_hub(true).await;
        let spotify = |request: &RouteRequest| names(request).iter().any(|t| t.starts_with("spotify__"));
        let (request, _) = build_request(&hub.state, &auto_body(HEAT_PUMPS, false)).await.expect("request");
        assert!(request.tools.is_empty(), "{:?}", names(&request));
        assert_eq!(request.target, RouteTarget::Auto);

        for (message, media) in [("play some jazz", false), ("skip this song", true), ("set the volume to 30", true)] {
            let (request, _) = build_request(&hub.state, &auto_body(message, false)).await.expect("request");
            assert_eq!(request.input_domains.contains(&DomainTag::Media), media, "{message}: {:?}", request.input_domains);
            assert!(spotify(&request), "{message}: {:?}", names(&request));
            assert!(names(&request).iter().all(|t| t.starts_with("spotify__")), "{message}: {:?}", names(&request));
        }
        hub.state.hue.shutdown().await;
    }

    // ---- Issue #66: the not-connected guide ---------------------------------------------------

    /// A new, empty thread of the hub.
    async fn fresh_thread(state: &AppState) -> Uuid {
        let id = Uuid::new_v4();
        let now = Utc::now();
        state
            .store
            .create_thread(&ChatThread {
                id,
                title: "t".to_owned(),
                taint_domains: BTreeSet::new(),
                trust: TrustTaint::TrustedUser,
                locked_local: false,
                created_at: now,
                updated_at: now,
                archived_at: None,
            })
            .await
            .expect("thread");
        id
    }

    /// `POST /api/v1/chat` with `payload`, through the whole app, and the SSE text it streamed.
    async fn chat_sse(state: &AppState, payload: serde_json::Value) -> String {
        use axum::body::{to_bytes, Body};
        use axum::http::{header, Method, Request};
        use tower::ServiceExt;
        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/chat")
            .header(header::HOST, "127.0.0.1:8420")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string()))
            .expect("request");
        let response = crate::app(state.clone()).oneshot(request).await.expect("chat");
        String::from_utf8(to_bytes(response.into_body(), usize::MAX).await.expect("body").to_vec())
            .expect("utf-8")
    }

    /// The names of the SSE events, in order.
    fn event_names(sse: &str) -> Vec<&str> {
        sse.lines().filter_map(|line| line.strip_prefix("event: ")).collect()
    }

    /// Issue #66, the live report: "I'm trying to understand my blood test" with no health source,
    /// and the `Email` and `Finance` starters on a hub with neither connected, are answered with
    /// the not-connected card and one plain sentence: `start`, `cards`, `delta`, `done`, no model
    /// call (local or cloud) and no `consent_required`. Both messages are stored, the reply with
    /// its card. Fails without the short-circuit: the health turn woke the local model (which
    /// hallucinated "results are ready") and the email turn asked for cloud consent.
    #[tokio::test]
    async fn an_unconnected_question_is_answered_without_a_model_or_consent() {
        let hub = cli_hub(false).await;
        // `health` and `finance` are `LocalOnly` by default: shown locked and stored pinned, as a
        // routed turn would be; `email` (`AskBeforeCloud`) is not.
        for (message, domain, wording, local_only) in [
            ("I'm trying to understand my blood test", "health", "Nothing is connected for Health yet", true),
            ("Check my recent emails", "email", "Nothing is connected for Email yet", false),
            ("How's my spending this week?", "finance", "Nothing is connected for Finance yet", true),
        ] {
            let thread = fresh_thread(&hub.state).await;
            let sse = chat_sse(&hub.state, json!({ "thread_id": thread, "message": message })).await;
            assert_eq!(event_names(&sse), ["start", "cards", "delta", "done"], "{message}: {sse}");
            assert!(sse.contains(wording), "{message}: {sse}");
            assert!(sse.contains("Settings → Connections"), "{message}: {sse}");
            assert!(sse.contains("\"not_connected\""), "{message}: {sse}");
            assert!(sse.contains(&format!("\"domain\":\"{domain}\"")), "{message}: {sse}");
            assert!(!sse.contains("consent_required"), "{message}: {sse}");
            assert_eq!(hub.local.load(Ordering::SeqCst), 0, "{message}");
            assert_eq!(hub.cloud.load(Ordering::SeqCst), 0, "{message}");

            let stored = hub.state.store.list_messages(thread, None).await.expect("messages");
            assert_eq!(stored.len(), 2, "{message}");
            assert_eq!(stored[0].content, message);
            assert_eq!(stored[1].model_used.as_deref(), Some(REFLEX_MODEL));
            assert!(stored[1].content.starts_with(wording), "{}", stored[1].content);
            assert_eq!(stored[1].cards.len(), 1);
            assert!(stored.iter().all(|m| m.pinned_local == local_only), "{message}");
            assert!(sse.contains(&format!("\"locked_local\":{local_only}")), "{message}: {sse}");
        }
        // Asked again in the same thread: the guide's own reply is nothing to answer from.
        let thread = fresh_thread(&hub.state).await;
        for _ in 0..2 {
            let sse = chat_sse(
                &hub.state,
                json!({ "thread_id": thread, "message": "I'm trying to understand my blood test" }),
            )
            .await;
            assert!(sse.contains("Nothing is connected for Health yet"), "{sse}");
        }
        assert_eq!(hub.local.load(Ordering::SeqCst), 0);
        hub.state.hue.shutdown().await;
    }

    /// Issue #66: the guide only answers when there is nothing to answer from. With an attached
    /// file, a retrieved record, typed figures, or a general-knowledge question, the same health
    /// turn runs on the local model exactly as before (and never asks for cloud consent).
    #[tokio::test]
    async fn an_unconnected_turn_with_something_to_answer_from_still_runs_locally() {
        let hub = cli_hub(false).await;
        let mut expected_local = 0;
        let mut ask = |payload: serde_json::Value| {
            expected_local += 1;
            let state = hub.state.clone();
            let local = Arc::clone(&hub.local);
            let want = expected_local;
            async move {
                let sse = chat_sse(&state, payload).await;
                assert!(sse.contains("local answer"), "{sse}");
                assert!(!sse.contains("Nothing is connected"), "{sse}");
                assert!(!sse.contains("consent_required"), "{sse}");
                assert_eq!(local.load(Ordering::SeqCst), want, "{sse}");
            }
        };
        // An attached file (Issue #45): the details are in it.
        let thread = fresh_thread(&hub.state).await;
        ask(json!({
            "thread_id": thread,
            "message": "I'm trying to understand my blood test",
            "attachments": [{
                "name": "labs.txt",
                "mime_type": "text/plain",
                "data_base64": "Qmxvb2QgdGVzdDogTERMIDE2MCBtZy9kTCwgSERMIDQwIG1nL2RM",
            }],
        }))
        .await;
        // Typed figures.
        let thread = fresh_thread(&hub.state).await;
        ask(json!({ "thread_id": thread, "message": "My blood test says LDL 160, what does it mean?" }))
            .await;
        // A general-knowledge question.
        let thread = fresh_thread(&hub.state).await;
        ask(json!({ "thread_id": thread, "message": "How do I lower my cholesterol?" })).await;
        // A retrieved record (Layer B).
        let now = Utc::now();
        hub.state
            .store
            .upsert_memory(&MemoryEntry {
                id: Uuid::new_v4(),
                title: "Blood test results".to_owned(),
                content: "Blood test from the clinic: LDL 160 mg/dL, HDL 40 mg/dL.".to_owned(),
                domain: DomainTag::Health,
                trust: TrustTaint::TrustedUser,
                source_refs: Vec::new(),
                embedding: None,
                created_at: now,
                updated_at: now,
            })
            .await
            .expect("memory");
        let thread = fresh_thread(&hub.state).await;
        let probe = serde_json::from_value::<ChatRequest>(
            json!({ "thread_id": thread, "message": "I'm trying to understand my blood test" }),
        )
        .expect("body");
        let (request, _) = build_request(&hub.state, &probe).await.expect("request");
        assert!(!request.retrieved_memories.is_empty(), "the record must be retrieved");
        assert!(request.verified_cards.iter().all(|card| card.card.is_empty()));
        ask(json!({ "thread_id": thread, "message": "I'm trying to understand my blood test" })).await;
        hub.state.hue.shutdown().await;
    }
}

#[cfg(test)]
#[path = "chat_disconnect_tests.rs"]
mod disconnect_tests;

#[cfg(test)]
#[path = "chat_tool_status_tests.rs"]
mod tool_status_tests;
