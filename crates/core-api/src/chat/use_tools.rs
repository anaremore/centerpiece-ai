//! Carrying out a model's tool calls as far as the host permits: the privacy gate, approvals,
//! the `running_tool` status, the answer to the tool results, and the cards a tool refreshes.

use std::collections::BTreeSet;

use axum::response::sse::Event;
use chrono::{DateTime, Utc};
use core_mcp::{EffectClass, GateContext, McpInvokeOutcome, McpToolCall, McpToolOutput};
use core_router::{RouteRequest, RoutingDecision, ToolCallDelta, TurnStatus, TurnStatusSink};
use core_store::{ApprovalStore, ThreadStore};
use core_types::{ChatMessage, ChatRole, DomainTag, HydratedCard, PrivacyPolicy, TaintedContext};
use futures_util::future::join_all;
use serde_json::json;
use tokio::sync::mpsc;
use tracing::warn;
use uuid::Uuid;

use crate::{tools, AppState};

use super::{
    retrieval::recalled_items,
    stream::{cards_event, error_event, event, relay, router_error, status_sink, Failovers, Relayed},
};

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
pub(super) fn approval_wait_note(tool: &str, server: &str) -> String {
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

/// Longest server or tool name a `running_tool` label repeats; a longer one is cut.
pub(super) const MAX_STATUS_NAME_CHARS: usize = 40;

/// Issue #70: the words shown while `server`'s `tool` runs, e.g. `Adjusting lights…`. Built only
/// from the two names (a built-in server gets a fixed phrase), never from the call's arguments,
/// so no user text can reach the status line. A name keeps only ASCII letters, digits, `_`, `-`
/// and `.`, at most [`MAX_STATUS_NAME_CHARS`] of them.
pub(super) fn running_tool_label(server: &str, tool: &str) -> String {
    match (server, tool) {
        (crate::hue_tools::HUE_SERVER_ID, _) => "Adjusting lights…".to_owned(),
        (crate::spotify_tools::SPOTIFY_SERVER_ID, _) => "Checking Spotify…".to_owned(),
        (crate::web_images::WEB_SERVER_ID, crate::web_images::SEARCH_IMAGES) => {
            "Searching web images…".to_owned()
        }
        (crate::web_images::WEB_SERVER_ID, crate::web_search::SEARCH_WEB) => {
            core_router::WEB_SEARCH_STATUS_LABEL.to_owned()
        }
        (crate::weather::WEATHER_SERVER_ID, _) => "Checking the weather…".to_owned(),
        (crate::os_tools::PERSONAL_SERVER_ID, crate::os_tools::CREATE_TASK) => "Saving task…".to_owned(),
        (crate::os_tools::PERSONAL_SERVER_ID, crate::os_tools::UPDATE_TASK) => "Updating task…".to_owned(),
        (crate::os_tools::PERSONAL_SERVER_ID, crate::os_tools::REMEMBER_NOTE) => "Saving note…".to_owned(),
        (crate::os_tools::PERSONAL_SERVER_ID, crate::os_tools::SCHEDULE_REMINDER) => {
            "Setting reminder…".to_owned()
        }
        (crate::os_tools::PERSONAL_SERVER_ID, crate::os_tools::SEARCH_CONVERSATIONS) => {
            "Searching past conversations…".to_owned()
        }
        (crate::mail_calendar_tools::CALENDAR_SERVER_ID, crate::mail_calendar_tools::LIST_EVENTS) => {
            "Checking calendar…".to_owned()
        }
        (crate::mail_calendar_tools::CALENDAR_SERVER_ID, crate::mail_calendar_tools::CREATE_EVENT) => {
            "Drafting calendar event…".to_owned()
        }
        (crate::mail_calendar_tools::CALENDAR_SERVER_ID, crate::mail_calendar_tools::UPDATE_EVENT) => {
            "Drafting calendar update…".to_owned()
        }
        (crate::mail_calendar_tools::EMAIL_SERVER_ID, crate::mail_calendar_tools::SEARCH_MESSAGES) => {
            "Searching emails…".to_owned()
        }
        (crate::mail_calendar_tools::EMAIL_SERVER_ID, crate::mail_calendar_tools::SEND_EMAIL) => {
            "Drafting email…".to_owned()
        }
        (crate::mail_calendar_tools::EMAIL_SERVER_ID, crate::mail_calendar_tools::REPLY_EMAIL) => {
            "Drafting email reply…".to_owned()
        }
        (crate::tabular::DATA_SERVER_ID, crate::tabular::INSPECT) => {
            "Inspecting attached data…".to_owned()
        }
        (crate::tabular::DATA_SERVER_ID, crate::tabular::QUERY) => {
            "Running local data query…".to_owned()
        }
        (crate::tabular::DATA_SERVER_ID, crate::tabular::READ_BUFFER) => {
            "Reading buffered output…".to_owned()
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
pub(super) fn announce_tool(status: &TurnStatusSink, call: &McpToolCall) {
    status.emit(TurnStatus::RunningTool {
        label: running_tool_label(call.server_id(), call.tool_name()),
    });
}

/// What the user reads when a tool call fails (Issue #37). A privacy-gate refusal is calm, plain
/// English that says what to do; it never echoes the gate's internal wording or domain sets.
pub(super) fn tool_failure_note(call: &McpToolCall, err: &core_mcp::McpError) -> String {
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
        McpError::UnattendedRefused => format!(
            "Blocked for safety: {tool} on {server} cannot run or be queued while unattended."
        ),
        other => format!("{tool} on {server} could not be used: {other}."),
    }
}

/// One requested call classified before execution (Issue #110).
enum PlannedCall {
    Invalid(core_mcp::McpError),
    WebSearchRefused,
    WeatherRefused,
    Invoke {
        call: McpToolCall,
        is_read_only: bool,
    },
}

/// Maximal contiguous `EffectClass::ReadOnly` runs execute concurrently; every non-`ReadOnly`
/// call (or error/refusal) executes strictly sequentially so mutating calls never overlap with
/// reads or with each other, and original call order is preserved deterministically.
enum CallBatch {
    ConcurrentReadOnly(Vec<McpToolCall>),
    Sequential(PlannedCall),
}

/// Results and user-facing notes collected from executing one round's tool calls in original order.
pub(crate) struct ToolBatchOutcome {
    pub results: Vec<(McpToolCall, TaintedContext<McpToolOutput>)>,
    pub notes: Vec<String>,
}

fn plan_batches(
    state: &AppState,
    request: &RouteRequest,
    decision: &RoutingDecision,
    policy: &PrivacyPolicy,
    requested: Vec<core_mcp::McpResult<McpToolCall>>,
) -> Vec<CallBatch> {
    let mut batches: Vec<CallBatch> = Vec::new();
    for item in requested {
        let planned = match item {
            Err(err) => PlannedCall::Invalid(err),
            Ok(call) => {
                // Issue #97 (`ADR-059`): `web__search` runs only while the switch is on and
                // everything the model saw is `public`, checked again here with the policy of now.
                if crate::web_search::is_web_search(&call)
                    && state.web_images.is_registered()
                    && !crate::web_search::call_allowed(
                        policy,
                        decision,
                        request.priority == core_router::LocalPriority::Background,
                    )
                {
                    PlannedCall::WebSearchRefused
                } else if crate::weather::is_weather_tool(&call)
                    && state.weather.is_registered()
                    && !crate::weather::call_allowed(
                        policy,
                        decision,
                        request.priority == core_router::LocalPriority::Background,
                    )
                {
                    // Issue #109: `weather__get_forecast` runs only when `Public` is
                    // `CloudAllowed` and everything the model saw is strictly `public`.
                    PlannedCall::WeatherRefused
                } else {
                    // Fail closed: unknown tools are treated as non-read-only (sequential).
                    let is_read_only = state
                        .mcp
                        .effect_class(call.server_id(), call.tool_name())
                        == Some(EffectClass::ReadOnly);
                    PlannedCall::Invoke { call, is_read_only }
                }
            }
        };
        match planned {
            PlannedCall::Invoke {
                call,
                is_read_only: true,
            } => {
                if let Some(CallBatch::ConcurrentReadOnly(group)) = batches.last_mut() {
                    group.push(call);
                } else {
                    batches.push(CallBatch::ConcurrentReadOnly(vec![call]));
                }
            }
            other => batches.push(CallBatch::Sequential(other)),
        }
    }
    batches
}

async fn record_outcome(
    state: &AppState,
    call: McpToolCall,
    invoked: core_mcp::McpResult<McpInvokeOutcome>,
    results: &mut Vec<(McpToolCall, TaintedContext<McpToolOutput>)>,
    notes: &mut Vec<String>,
    events: &mpsc::Sender<Event>,
) {
    match invoked {
        Ok(McpInvokeOutcome::Completed { output }) => results.push((call, output)),
        Ok(McpInvokeOutcome::ApprovalRequired {
            approval_id,
            expires_at,
        }) => {
            notes.push(approval_wait_note(call.tool_name(), call.server_id()));
            let question =
                approval_question(&state.mcp, &state.store, &call, approval_id, expires_at).await;
            // If the client is gone, the approval still waits in the queue.
            let _ = events.send(event("approval_required", question)).await;
        }
        Err(err) => notes.push(tool_failure_note(&call, &err)),
    }
}

/// Executes one round's requested tool calls (Issue #110): consecutive `EffectClass::ReadOnly`
/// calls run concurrently via `join_all` while preserving exact result order, SSE `running_tool`
/// announcements, approvals, taint propagation, and error handling; all mutating / non-read-only
/// calls run strictly sequentially.
pub(crate) async fn execute_tool_calls(
    state: &AppState,
    request: &RouteRequest,
    decision: &RoutingDecision,
    policy: &PrivacyPolicy,
    requested: Vec<core_mcp::McpResult<McpToolCall>>,
    status: &TurnStatusSink,
    events: &mpsc::Sender<Event>,
) -> ToolBatchOutcome {
    let mut results = Vec::new();
    let mut notes = Vec::new();
    for batch in plan_batches(state, request, decision, policy, requested) {
        match batch {
            CallBatch::ConcurrentReadOnly(group) => {
                for call in &group {
                    announce_tool(status, call);
                }
                let futs = group.iter().map(|call| {
                    let gate = GateContext {
                        policy,
                        consent: None,
                        is_unattended: false,
                    };
                    let tainted = tainted_call(call.clone(), decision);
                    // Issue #62 / #110: bind ambient scope + active thread_id per future.
                    crate::os_tools::with_ambient_scope(decision, state.mcp.invoke(tainted, gate))
                });
                let outcomes = join_all(futs).await;
                for (call, invoked) in group.into_iter().zip(outcomes) {
                    record_outcome(state, call, invoked, &mut results, &mut notes, events).await;
                }
            }
            CallBatch::Sequential(PlannedCall::Invalid(err)) => {
                notes.push(format!("A tool could not be used: {err}."));
            }
            CallBatch::Sequential(PlannedCall::WebSearchRefused) => {
                notes.push(
                    "Web search was not used: it is only for questions about public topics, with \
                     web search on public questions turned on in Settings → Privacy."
                        .to_owned(),
                );
            }
            CallBatch::Sequential(PlannedCall::WeatherRefused) => {
                notes.push(
                    "Weather lookup was not used: it is only allowed on public questions when \
                     Public is allowed in Settings → Privacy."
                        .to_owned(),
                );
            }
            CallBatch::Sequential(PlannedCall::Invoke { call, .. }) => {
                let gate = GateContext {
                    policy,
                    consent: None,
                    is_unattended: false,
                };
                let tainted = tainted_call(call.clone(), decision);
                announce_tool(status, &call);
                // Issue #62: the gate still sees every ambient domain and the lock; only the
                // storage domain of a personal tool's new row leaves out the LifeMap's status
                // lines.
                let invoked = crate::os_tools::with_ambient_scope(
                    decision,
                    state.mcp.invoke(tainted, gate),
                )
                .await;
                record_outcome(state, call, invoked, &mut results, &mut notes, events).await;
            }
        }
    }
    ToolBatchOutcome { results, notes }
}

/// Carries out the calls of a model as far as the host permits, and returns the final event.
///
/// Issue #105 (`ADR-071`): supports up to [`crate::tabular::MAX_DATA_TOOL_ROUNDS`] bounded
/// read-only `data__*` follow-up rounds ONLY when a tool output exceeded the inline context
/// threshold (creating a RAM buffer handle `buf_N`) or when a `data__*` tool ran. Ordinary
/// non-data turns with normal-sized results keep the exact single-round `answer_only = true`
/// contract (preserving Zone 1 KV cache stability and never running Round 2 tool calls).
pub(super) async fn use_tools(
    state: &AppState,
    request: &RouteRequest,
    decision: &RoutingDecision,
    calls: &[ToolCallDelta],
    initial_persisted_done: Option<Event>,
    events: &mpsc::Sender<Event>,
) -> Event {
    let policy = state.router.policy().await;
    // What the turn recalled before any tool ran; tool results are not recalled records.
    let recalled = recalled_items(&request.retrieved_memories);
    let status = status_sink(events);
    let turn_data = crate::tabular::current_turn_data();
    let builtin_data_tools = state.has_builtin_data_tools();
    let mut current_request = request.clone();
    let mut current_decision = decision.clone();
    let mut current_calls = calls.to_vec();
    let mut all_breadcrumbs: Vec<String> = Vec::new();
    let mut last = initial_persisted_done
        .unwrap_or_else(|| error_event("empty_reply", "The model returned an empty answer."));
    let mut last_round_persisted = false;

    for round in 0..crate::tabular::MAX_DATA_TOOL_ROUNDS {
        let mut requested = tools::requested_calls(&current_calls, &current_request.tools);
        if round > 0 {
            // Follow-up rounds may ONLY invoke built-in read-only `data__*` tools; never allow
            // mutating or external tools to chain across rounds.
            let mut valid_data = Vec::new();
            let mut skipped_notes = Vec::new();
            for item in requested {
                match item {
                    Ok(call) if builtin_data_tools && crate::tabular::is_data_tool(&call) => {
                        valid_data.push(Ok(call));
                    }
                    Ok(call) => {
                        skipped_notes.push(format!(
                            "Skipped `{}__{}`: follow-up rounds only allow read-only `data__*` tools.",
                            call.server_id(),
                            call.tool_name()
                        ));
                    }
                    Err(core_mcp::McpError::InvalidArguments(msg)) => {
                        skipped_notes.push(format!(
                            "A follow-up data tool call had invalid arguments ({msg}) and was skipped."
                        ));
                    }
                    Err(_) => {
                        skipped_notes.push(
                            "Skipped disallowed tool call: follow-up rounds only allow read-only `data__*` tools."
                                .to_owned(),
                        );
                    }
                }
            }
            if valid_data.is_empty() {
                if last_round_persisted {
                    // The previous round already persisted prose; emit its clean `done` event
                    // instead of `error_event("empty_reply")`.
                    return last;
                }
                // Run one final `answer_only = true` completion pass so the model answers from
                // already-fetched tool/data context instead of failing with `empty_reply`.
                let mut final_req = current_request.clone();
                final_req.answer_only = true;
                final_req.effort = current_decision.effort.into();
                final_req.action_breadcrumbs = all_breadcrumbs.clone();
                if !skipped_notes.is_empty() {
                    final_req
                        .retrieved_memories
                        .push(core_router::RetrievedContext {
                            content: skipped_notes.join("\n"),
                            domain: DomainTag::Notes,
                            trust: core_types::TrustTaint::UntrustedExternal,
                            source_ref: Some("data__follow_up_note".to_owned()),
                        });
                }
                let retrieved = final_req.retrieved_memories.len();
                let failovers = Failovers::starting_on(state);
                return match state.router.route_stream(final_req).await {
                    Ok(stream) => {
                        match relay(state, stream, events, retrieved, &recalled, failovers, false)
                            .await
                        {
                            Relayed::Finished(ev) => ev,
                            Relayed::WantsTools(_, _, Some(done_ev)) => done_ev,
                            Relayed::WantsTools(_, _, None) => last,
                        }
                    }
                    Err(err) => router_error(&err),
                };
            }
            requested = valid_data;
        }
        let ToolBatchOutcome { results, notes } = execute_tool_calls(
            state,
            &current_request,
            &current_decision,
            &policy,
            requested,
            &status,
            events,
        )
        .await;

        if !notes.is_empty() {
            let note = ChatMessage {
                id: Uuid::new_v4(),
                thread_id: current_decision.thread_id,
                role: ChatRole::Assistant,
                content: notes.join("\n"),
                domains: current_decision.domains.clone(),
                trust: current_decision.trust,
                model_used: None,
                created_at: Utc::now(),
                cards: Vec::new(),
                pinned_local: current_decision.pinned_local,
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
        let web_card = crate::web_images::card_from_results(
            &state.web_images,
            &results,
            current_decision.thread_id,
        );
        // Issue #97 (`ADR-059`): the sources `web__search` found are shown as a `web_search` card,
        // `UntrustedExternal`, which the answer and its stored reply then carry.
        let search_card = crate::web_search::card_from_results(&state.web_images, &results);
        // Issue #109: the forecast `weather__get_forecast` fetched is shown as a `weather` card.
        let weather_card = crate::weather::card_from_results(&state.weather, &results);
        let follow = tools::follow_up_with_buffers(
            &state.mcp,
            &current_request,
            current_decision.prompt_time,
            results,
            turn_data.as_deref(),
            builtin_data_tools,
        );
        let mut next = follow.request;
        all_breadcrumbs.extend(next.action_breadcrumbs);
        all_breadcrumbs.truncate(core_router::MAX_ACTION_BREADCRUMBS);
        next.action_breadcrumbs = all_breadcrumbs.clone();

        let wants_continuation = builtin_data_tools
            && round + 1 < crate::tabular::MAX_DATA_TOOL_ROUNDS
            && (follow.stored_new_buffer || follow.used_data_tool);
        let continuation_tools = if wants_continuation {
            crate::tabular::continuation_data_tools(state, turn_data.as_deref())
        } else {
            Vec::new()
        };
        let can_continue_data = !continuation_tools.is_empty();
        if can_continue_data {
            // Continuation rounds offer ONLY the registered built-in `data__*` tools — never
            // non-`data__*` tools, never mutating tools, and never truncating `data__query`.
            next.answer_only = false;
            next.tools = continuation_tools;
            next.on_device_tools = tools::on_device_tools(&state.mcp, &next.tools);
        }

        for card in [web_card, search_card, weather_card].into_iter().flatten() {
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
        next.effort = current_decision.effort.into();
        let retrieved = next.retrieved_memories.len();
        let failovers = Failovers::starting_on(state);
        match state.router.route_stream(next.clone()).await {
            // Cards were announced with the first `start` of the turn.
            Ok(stream) => {
                match relay(state, stream, events, retrieved, &recalled, failovers, false).await {
                    Relayed::Finished(ev) => return ev,
                    Relayed::WantsTools(next_decision, next_calls, persisted_done) => {
                        let persisted = persisted_done.is_some();
                        if let Some(done_ev) = persisted_done {
                            last = done_ev;
                            next.verified_cards.clear();
                            // Previous round's breadcrumbs were already stored on the persisted
                            // assistant message; clear so subsequent rounds never duplicate them.
                            all_breadcrumbs.clear();
                        }
                        if !can_continue_data {
                            return last;
                        }
                        last_round_persisted = persisted;
                        current_request = next;
                        current_decision = next_decision;
                        current_calls = next_calls;
                    }
                }
            }
            Err(err) => return router_error(&err),
        }
    }
    last
}

/// The `approval_required` payload (Issue #30): everything the client needs to show the call and
/// decide it right in the conversation, without a trip to Pulse.
///
/// `human_diff` is the text stored with the approval, which is exactly what Pulse shows and what
/// [`core_mcp::McpHost::execute_approved`] checks. Only if that cannot be read is it rendered again
/// from the call; if neither works it is empty and the client falls back to Pulse.
pub(super) async fn approval_question(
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

/// How long Spotify gets to apply a command before the `media` card reads the player again.
const SPOTIFY_SETTLE: std::time::Duration = std::time::Duration::from_millis(600);

/// `cards` with a freshly read `media` card in place of any older one, or `None` if it cannot be
/// read.
pub(super) async fn refreshed_media_cards(state: &AppState, cards: &[HydratedCard]) -> Option<Vec<HydratedCard>> {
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

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
        time::{Duration, Instant},
    };

    use async_trait::async_trait;
    use core_mcp::{
        EffectClass, LocalMcpTransport, LocalOutputTaint, McpResult, McpServerConfig, McpToolCall,
        McpToolOutput, ToolDescriptor,
    };
    use core_router::{ModelRouter, RouteRequest, RoutingDecision, RouterConfig, SelectedBackend};
    use core_store::{SqliteStore, StoreKey};
    use core_types::{DomainTag, EffectiveEffort, EffortReason, PrivacyPolicy, TaintedContext, TrustTaint};
    use serde_json::{json, Map, Value};
    use tokio::sync::mpsc;
    use uuid::Uuid;

    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    /// A local test server with two `ReadOnly` tools (`slow_read_a`: 180ms, `slow_read_b`: 150ms)
    /// and a `LowRiskLocal` mutating tool (`mutate`: 80ms) that records an event timeline and
    /// peak concurrency for mutating calls.
    struct TimedServer {
        domain: DomainTag,
        extra_domains: BTreeSet<DomainTag>,
        force_local_output: bool,
        timeline: Arc<Mutex<Vec<String>>>,
        in_flight: Arc<AtomicUsize>,
        max_during_mutate: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl LocalMcpTransport for TimedServer {
        fn fingerprint(&self) -> String {
            format!("timed-{}", self.domain)
        }

        async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
            let desc = |name: &str| ToolDescriptor {
                name: name.to_owned(),
                description: "Timed test tool".to_owned(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "tag": { "type": "string" } }
                }),
            };
            Ok(vec![desc("slow_read_a"), desc("slow_read_b"), desc("mutate")])
        }

        async fn call_tool(&self, call: &McpToolCall) -> McpResult<McpToolOutput> {
            let args: Value = serde_json::from_str(call.arguments_json()).unwrap_or(json!({}));
            let tag = args["tag"].as_str().unwrap_or(call.tool_name()).to_owned();
            let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            if call.tool_name() == "mutate" {
                self.max_during_mutate.fetch_max(active, Ordering::SeqCst);
            }
            self.timeline
                .lock()
                .expect("timeline")
                .push(format!("start:{tag}"));
            let delay = match call.tool_name() {
                // Make call 0 slower than call 1 so order preservation is genuinely tested.
                "slow_read_a" => Duration::from_millis(180),
                "slow_read_b" => Duration::from_millis(150),
                "mutate" => Duration::from_millis(80),
                _ => Duration::from_millis(10),
            };
            tokio::time::sleep(delay).await;
            if call.tool_name() == "mutate" {
                let current = self.in_flight.load(Ordering::SeqCst);
                self.max_during_mutate.fetch_max(current, Ordering::SeqCst);
            }
            self.timeline
                .lock()
                .expect("timeline")
                .push(format!("end:{tag}"));
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(McpToolOutput {
                content: vec![json!({ "type": "text", "text": format!("result:{tag}") })],
                structured_content: None,
                is_error: false,
            })
        }

        async fn call_tool_tainted_with_output(
            &self,
            call: &TaintedContext<McpToolCall>,
        ) -> McpResult<(McpToolOutput, LocalOutputTaint)> {
            let output = self.call_tool(call.as_local_ref()).await?;
            Ok((
                output,
                LocalOutputTaint {
                    domains: self.extra_domains.clone(),
                    force_local_only: self.force_local_output,
                },
            ))
        }
    }

    async fn test_state(
        timeline: Arc<Mutex<Vec<String>>>,
        in_flight: Arc<AtomicUsize>,
        max_during_mutate: Arc<AtomicUsize>,
    ) -> AppState {
        let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([110; 32])).expect("store"));
        let router = ModelRouter::new(
            RouterConfig::default(),
            PrivacyPolicy::default(),
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        let pairing = crate::PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: None,
        };
        let devices = crate::DeviceService::load(Arc::clone(&store), pairing)
            .await
            .expect("devices");
        let access = crate::AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("addr"))
            .expect("policy");
        let state = AppState::new(store, Arc::new(router), Arc::new(devices), access);

        let register = |id: &str, domain: DomainTag, extra: DomainTag, force_local_output: bool| {
            let cfg = McpServerConfig::new(id, domain)
                .with_effect("slow_read_a", EffectClass::ReadOnly)
                .with_effect("slow_read_b", EffectClass::ReadOnly)
                .with_effect("mutate", EffectClass::LowRiskLocal);
            let srv = TimedServer {
                domain,
                extra_domains: BTreeSet::from([extra]),
                force_local_output,
                timeline: Arc::clone(&timeline),
                in_flight: Arc::clone(&in_flight),
                max_during_mutate: Arc::clone(&max_during_mutate),
            };
            state.mcp.register_local(cfg, Arc::new(srv)).expect("register");
        };
        register("alpha", DomainTag::Notes, DomainTag::Finance, false);
        register("beta", DomainTag::Tasks, DomainTag::Health, true);
        state.mcp.refresh_tools("alpha").await.expect("refresh alpha");
        state.mcp.refresh_tools("beta").await.expect("refresh beta");
        state
    }

    fn make_call(server: &str, tool: &str, tag: &str) -> McpToolCall {
        let mut args = Map::new();
        args.insert("tag".to_owned(), Value::String(tag.to_owned()));
        McpToolCall::new(server, tool, &args).expect("call")
    }

    fn decision(thread_id: Uuid) -> RoutingDecision {
        RoutingDecision {
            request_id: Uuid::new_v4(),
            thread_id,
            backend: SelectedBackend::Local,
            model: "local".to_owned(),
            domains: BTreeSet::from([DomainTag::Notes]),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            pinned_local: false,
            omitted_turns: 0,
            audit_event_id: Uuid::new_v4(),
            effort: EffectiveEffort::Off,
            effort_reason: EffortReason::UserChoice,
            pinned_by_ambient: false,
            ambient_only_domains: BTreeSet::new(),
            locked_local_before_ambient: false,
            profile_label: None,
            prompt_time: Utc::now(),
            vision_routed: false,
        }
    }

    /// Issue #110 (fails without concurrent ReadOnly execution): two slow `ReadOnly` calls
    /// (180ms + 150ms) complete in `< 260ms` instead of `>= 330ms`, preserve exact original order
    /// even though call 1 finishes before call 0, emit `running_tool` status events in order,
    /// and union taint (`Finance` + `Health` + `force_local_only`).
    #[tokio::test]
    async fn readonly_calls_run_concurrently_preserving_order_status_and_taint_union() {
        let timeline = Arc::new(Mutex::new(Vec::new()));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_during_mutate = Arc::new(AtomicUsize::new(0));
        let state = test_state(Arc::clone(&timeline), Arc::clone(&in_flight), Arc::clone(&max_during_mutate)).await;
        let thread_id = Uuid::new_v4();
        let req = RouteRequest::new(thread_id, "check both", [DomainTag::Notes], TrustTaint::TrustedUser);
        let dec = decision(thread_id);
        let policy = PrivacyPolicy::default();
        let (tx, _rx) = mpsc::channel(16);
        let announced = Arc::new(Mutex::new(Vec::new()));
        let announced_sink = Arc::clone(&announced);
        let status = TurnStatusSink::new(move |st| {
            if let TurnStatus::RunningTool { label } = st {
                announced_sink.lock().expect("announced").push(label);
            }
        });

        let calls = vec![
            Ok(make_call("alpha", "slow_read_a", "first-180ms")),
            Ok(make_call("beta", "slow_read_b", "second-150ms")),
        ];

        let started = Instant::now();
        let outcome = execute_tool_calls(&state, &req, &dec, &policy, calls, &status, &tx).await;
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_millis(300),
            "expected concurrent ReadOnly batch (< 300ms vs 330ms sequential), took {elapsed:?}"
        );
        assert!(outcome.notes.is_empty(), "{:?}", outcome.notes);
        assert_eq!(outcome.results.len(), 2);
        // Exact original order preserved even though second (150ms) finished before first (180ms).
        assert_eq!(outcome.results[0].0.tool_name(), "slow_read_a");
        assert_eq!(outcome.results[0].1.as_local_ref().text(), "result:first-180ms");
        assert_eq!(outcome.results[1].0.tool_name(), "slow_read_b");
        assert_eq!(outcome.results[1].1.as_local_ref().text(), "result:second-150ms");

        // Status labels emitted in original call order.
        assert_eq!(
            *announced.lock().expect("announced"),
            vec![
                "Running alpha · slow_read_a…".to_owned(),
                "Running beta · slow_read_b…".to_owned(),
            ]
        );

        // Taint union via `tools::follow_up` carries Finance + Health + force_local_only and
        // exact `[Action run: ...]` breadcrumb order.
        let follow = tools::follow_up(&state.mcp, &req, dec.prompt_time, outcome.results);
        assert!(follow.input_domains.contains(&DomainTag::Finance), "{:?}", follow.input_domains);
        assert!(follow.input_domains.contains(&DomainTag::Health), "{:?}", follow.input_domains);
        assert!(follow.force_local_only, "force_local_only from beta must union into follow_up");
        assert_eq!(follow.action_breadcrumbs.len(), 2);
        assert!(follow.action_breadcrumbs[0].contains("alpha__slow_read_a"));
        assert!(follow.action_breadcrumbs[1].contains("beta__slow_read_b"));
    }

    /// Issue #110: mutating (`LowRiskLocal`) calls NEVER overlap with reads or with each other,
    /// and exact original order is preserved across `[ReadOnly, LowRiskLocal, LowRiskLocal, ReadOnly]`.
    #[tokio::test]
    async fn mutating_calls_run_strictly_sequentially_without_reordering() {
        let timeline = Arc::new(Mutex::new(Vec::new()));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_during_mutate = Arc::new(AtomicUsize::new(0));
        let state = test_state(Arc::clone(&timeline), Arc::clone(&in_flight), Arc::clone(&max_during_mutate)).await;
        let thread_id = Uuid::new_v4();
        let req = RouteRequest::new(thread_id, "read then write then read", [DomainTag::Notes], TrustTaint::TrustedUser);
        let dec = decision(thread_id);
        let policy = PrivacyPolicy::default();
        let (tx, _rx) = mpsc::channel(16);
        let status = TurnStatusSink::new(|_| {});

        let calls = vec![
            Ok(make_call("alpha", "slow_read_a", "r1")),
            Ok(make_call("beta", "slow_read_b", "r2")),
            Ok(make_call("alpha", "mutate", "w1")),
            Ok(make_call("beta", "mutate", "w2")),
            Ok(make_call("beta", "slow_read_b", "r3")),
        ];

        let outcome = execute_tool_calls(&state, &req, &dec, &policy, calls, &status, &tx).await;
        assert!(outcome.notes.is_empty(), "{:?}", outcome.notes);
        let texts: Vec<String> = outcome
            .results
            .iter()
            .map(|(_, out)| out.as_local_ref().text())
            .collect();
        assert_eq!(texts, ["result:r1", "result:r2", "result:w1", "result:w2", "result:r3"]);

        // Peak concurrency while any `mutate` ran must be strictly 1 (never overlaps read or write).
        assert_eq!(max_during_mutate.load(Ordering::SeqCst), 1);

        // Both leading reads finish before w1 starts; w1 ends before w2 starts; w2 ends before r3 starts.
        let events = timeline.lock().expect("timeline");
        let pos = |label: &str| events.iter().position(|e| e == label).expect(label);
        assert!(pos("end:r1") < pos("start:w1"), "{events:?}");
        assert!(pos("end:r2") < pos("start:w1"), "{events:?}");
        assert!(pos("end:w1") < pos("start:w2"), "{events:?}");
        assert!(pos("end:w2") < pos("start:r3"), "{events:?}");
    }
}
