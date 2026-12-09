//! Carrying out a model's tool calls as far as the host permits: the privacy gate, approvals,
//! the `running_tool` status, the answer to the tool results, and the cards a tool refreshes.

use std::collections::BTreeSet;

use axum::response::sse::Event;
use chrono::{DateTime, Utc};
use core_mcp::{GateContext, McpInvokeOutcome, McpToolCall};
use core_router::{RouteRequest, RoutingDecision, ToolCallDelta, TurnStatus, TurnStatusSink};
use core_store::{ApprovalStore, ThreadStore};
use core_types::{ChatMessage, ChatRole, DomainTag, HydratedCard, TaintedContext};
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
        other => format!("{tool} on {server} could not be used: {other}."),
    }
}

/// Carries out the calls of a model as far as the host permits, and returns the final event.
pub(super) async fn use_tools(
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
        // Issue #109: `weather__get_forecast` runs only when `Public` is `CloudAllowed` and
        // everything the model saw is strictly `public`.
        if crate::weather::is_weather_tool(&call)
            && state.weather.is_registered()
            && !crate::weather::call_allowed(
                &policy,
                decision,
                request.priority == core_router::LocalPriority::Background,
            )
        {
            notes.push(
                "Weather lookup was not used: it is only allowed on public questions when Public \
                 is allowed in Settings → Privacy."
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
    // Issue #109: the forecast `weather__get_forecast` fetched is shown as a `weather` card.
    let weather_card = crate::weather::card_from_results(&state.weather, &results);
    let mut next = tools::follow_up(&state.mcp, request, decision.prompt_time, results);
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
