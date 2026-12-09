//! A routed turn as server-sent events: `start`, its cards, `delta`/`reasoning`, `failover` and
//! `status` events, then `done` or `error`, read to its end when the client hangs up (Issue #67).

use std::sync::Arc;

use axum::response::sse::Event;
use chrono::{DateTime, Utc};
use core_router::{
    BackendSwitch, CliFailureKind, CloudProfileHealth, ForegroundTurnGuard, ProfileState,
    RouteRequest, RoutedStream, RouterError, RoutingDecision, StreamChunk, ToolCallDelta,
    TurnStatus, TurnStatusSink,
};
use core_types::{HydratedCard, TaintedContext, CARD_SCHEMA};
use serde::Serialize;
use serde_json::json;
use tokio::sync::mpsc;
use tracing::warn;

use crate::{consent::Asked, profile::RevisionView, AppState};

use super::{
    active_turns::{run_cancellable, turn_stopped, TurnGuard, DRAIN_GRACE},
    retrieval::{recalled_items, RecalledItem},
    use_tools::use_tools,
};

pub(super) fn event(name: &str, data: impl Serialize) -> Event {
    Event::default()
        .event(name)
        .json_data(data)
        .expect("event payloads are plain JSON")
}

/// Forwards a turn's [`TurnStatus`] as `event: status` (Issue #28). Holds the stream only weakly,
/// so a request kept for later (a consent question) never keeps a finished stream open, and drops
/// a status rather than wait when the stream is full.
pub(super) fn status_sink(events: &mpsc::Sender<Event>) -> TurnStatusSink {
    let events = events.downgrade();
    TurnStatusSink::new(move |status: TurnStatus| {
        if let Some(events) = events.upgrade() {
            let _ = events.try_send(event("status", status));
        }
    })
}

pub(super) fn error_event(code: &str, message: impl Into<String>) -> Event {
    event("error", json!({ "code": code, "message": message.into() }))
}

/// Guards held for the full lifetime of an interactive cancellable chat turn:
/// `active` tracks cancellation/deletion per thread; `foreground` reserves the local GPU queue
/// across multi-round tool calls (Issue #101b).
pub(super) struct TurnGuards {
    pub(super) active: TurnGuard,
    pub(super) foreground: ForegroundTurnGuard,
}

/// Runs [`run_turn`] until it ends or its thread is deleted. A deleted thread drops the turn at
/// its next await (the model request with it) and ends the stream with `thread_deleted`.
pub(super) async fn run_cancellable_turn(
    guards: TurnGuards,
    state: AppState,
    request: RouteRequest,
    asked: Asked,
    thread_updated_at: DateTime<Utc>,
    profile_update: Option<RevisionView>,
    events: mpsc::Sender<Event>,
) {
    let thread_id = request.thread_id;
    let TurnGuards { active, foreground } = guards;
    // Issue #39a: every web image cached during the turn belongs to its thread from the start,
    // so a delete that races a search cannot leave one behind.
    let turn = crate::web_images::in_turn_of(
        thread_id,
        run_turn(
            foreground,
            state,
            request,
            asked,
            thread_updated_at,
            profile_update,
            events.clone(),
        ),
    );
    run_cancellable(active, events, turn).await;
}

async fn run_turn(
    foreground_guard: ForegroundTurnGuard,
    state: AppState,
    mut request: RouteRequest,
    asked: Asked,
    thread_updated_at: DateTime<Utc>,
    profile_update: Option<RevisionView>,
    events: mpsc::Sender<Event>,
) {
    // Issue #101b: kept alive across all rounds and tool calls; dropped on completion or cancel.
    let _foreground_guard = foreground_guard;
    // Issue #105 (`ADR-071`): build the ephemeral in-memory `:memory:` SQLite tabular engine
    // (if the turn carries CSV/TSV/JSONL attachments, is not `ForceCloud`, and the built-in
    // `data` tools are registered) inside `spawn_blocking` and bind a fresh per-turn
    // `TurnDataContext` (tabular engine + RAM-only `TurnBufferPool`) strictly for the duration
    // of this turn. Dropped on completion, error, cancel, or panic (zeroizing `TurnBufferPool`
    // buffers and freeing the `:memory:` SQLite connection).
    let tabular_engine = if request.target != core_router::RouteTarget::ForceCloud {
        if let Some(attachments) = request.attachments.clone() {
            if crate::tabular::has_tabular_attachments(attachments.as_local_ref()) {
                let built = if state.has_builtin_data_tools() {
                    let domains = attachments.domains().clone();
                    let raw = Arc::clone(attachments.as_local_ref());
                    tokio::task::spawn_blocking(move || {
                        crate::tabular::TabularEngine::from_turn_attachments(&raw, domains)
                            .map(Arc::new)
                    })
                    .await
                    .ok()
                    .flatten()
                } else {
                    None
                };
                // Always compact oversized tabular attachments (> 4,000 chars) on local turns so
                // an 8 MiB file is never inlined verbatim even if the engine failed to build or
                // built-in `data` tools are shadowed by config.toml.
                let compacted = crate::tabular::compact_tabular_attachments_for_prompt(
                    attachments.as_local_ref(),
                    built.as_deref(),
                );
                let mut rebuilt = TaintedContext::new_multi(
                    Arc::new(compacted),
                    attachments.domains().iter().copied(),
                    attachments.trust(),
                );
                if attachments.is_force_local_only() {
                    rebuilt = rebuilt.force_local();
                }
                request.attachments = Some(rebuilt);
                built
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };
    let turn_data = Arc::new(crate::tabular::TurnDataContext::new(tabular_engine));
    crate::tabular::with_turn_data(
        turn_data,
        run_turn_inner(state, request, asked, thread_updated_at, profile_update, events),
    )
    .await;
}

async fn run_turn_inner(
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
    // Issue #109: pre-hydrate `ResponseCard::Weather` on weather queries when `weather_location`
    // is configured and `DomainTag::Public` is `CloudAllowed`. Runs inside the cancellable turn.
    let request = crate::weather::with_prehydrated_card(&state, request).await;
    let retrieved = request
        .retrieved_memories
        .iter()
        .filter(|m| {
            !m.source_ref
                .as_deref()
                .is_some_and(|r| r.starts_with(core_router::SPACE_BRIEF_SOURCE_PREFIX))
        })
        .count();
    let failovers = Failovers::starting_on(&state);
    // The request without the sink is what a consent question keeps.
    let mut routed = request.clone();
    routed.status = Some(status_sink(&events));
    let last = match state.router.route_stream(routed.clone()).await {
        Ok(stream) => match relay(&state, stream, &events, retrieved, &recalled, failovers, true).await {
            Relayed::Finished(last) => last,
            Relayed::WantsTools(decision, calls, persisted_done) => {
                let mut request = routed;
                // The cards were stored with the first part of the answer and are shown already:
                // the answer to the tool results is not given them a second time.
                if persisted_done.is_some() {
                    request.verified_cards.clear();
                }
                use_tools(&state, &request, &decision, &calls, persisted_done, &events).await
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

pub(super) enum Relayed {
    /// With the final event.
    Finished(Event),
    /// The answer, if there was any, has been stored (`Some(done_event)`: it was, with the turn's
    /// cards; `None`: no prose was persisted yet).
    WantsTools(RoutingDecision, Vec<ToolCallDelta>, Option<Event>),
}

/// The `event: cards` payload (Issue #17a).
pub(super) fn cards_event(cards: &[HydratedCard]) -> Event {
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
pub(super) async fn relay(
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
            return Relayed::WantsTools(stream.decision.clone(), calls, None);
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
        Ok(message_id) => {
            let done_ev = || {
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
            };
            if wants_tools {
                return Relayed::WantsTools(stream.decision.clone(), calls, Some(done_ev()));
            }
            failure.unwrap_or_else(done_ev)
        }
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
pub(super) struct Failovers {
    /// How many of the stream's switches were forwarded already.
    pub(super) seen: usize,
    /// The cloud profile the turn is on, as far as is known.
    pub(super) from: Option<String>,
}

impl Failovers {
    /// Before routing: the profile a cloud turn will start with is the one that is active now.
    pub(super) fn starting_on(state: &AppState) -> Self {
        Self {
            seen: 0,
            from: active_profile(&state.router.cloud_health()),
        }
    }

    /// The payloads of the switches not forwarded yet, oldest first.
    pub(super) fn pending(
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
pub(super) fn failover_payload(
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
pub(super) fn router_error(err: &RouterError) -> Event {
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
