use std::{collections::BTreeSet, convert::Infallible};

use axum::{
    extract::State,
    http::StatusCode,
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse,
    },
};
use chrono::Utc;
use core_mcp::{GateContext, McpInvokeOutcome, McpToolCall};
use core_router::{
    validate_local_model_tag, CliFailureKind, RetrievedContext, RouteRequest, RouteTarget,
    RoutedStream, RouterError, RoutingDecision, StreamChunk, ToolCallDelta, ToolDefinition,
};
use core_store::{MemoryFilter, MemoryStore, ThreadStore};
use core_types::{
    ChatMessage, ChatRole, DomainPolicy, DomainTag, MemoryEntry, TaintedContext, TrustTaint,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_stream::{wrappers::ReceiverStream, StreamExt};
use tracing::warn;
use uuid::Uuid;

use crate::{
    consent::Claim,
    error::{ApiError, ApiJson},
    tools, AppState,
};

/// Memories added to a turn that asks for them.
const MAX_RETRIEVED_MEMORIES: usize = 4;

/// There is deliberately no field for a consent grant, a trust level or a cloud model: those are
/// decided here. Unknown fields are refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatRequest {
    thread_id: Uuid,
    message: String,
    /// What the typed text is about. Personal unless the user says otherwise.
    #[serde(default = "personal")]
    domains: BTreeSet<DomainTag>,
    #[serde(default)]
    target: RouteTarget,
    /// Look up stored memories that match the message. Their domains then apply to the thread.
    #[serde(default)]
    use_memory: bool,
    /// Answers an earlier `consent_required` event for this same message with "allow once".
    consent_token: Option<String>,
    /// An installed local model to use for this turn instead of the configured one. Only applies
    /// when the turn stays local; cloud-passthrough tags (`:cloud`, `-cloud`) are refused.
    local_model: Option<String>,
}

fn personal() -> BTreeSet<DomainTag> {
    BTreeSet::from([DomainTag::Notes])
}

/// Streams one turn as server-sent events: `start`, any number of `reasoning` (a thinking model's
/// progress, never stored) and `delta`, then `done`. An `error` can
/// end the stream at any point. A lone `consent_required` means that nothing was sent or stored yet.
///
/// If the model uses a tool, there is an `approval_required` for each call that waits for the user, and
/// a second `start` before the local model answers with what the other calls returned.
pub async fn chat(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<ChatRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if body.message.trim().is_empty() {
        return Err(ApiError::invalid("message must not be empty"));
    }
    if let Some(model) = &body.local_model {
        check_local_model(&state, model).await?;
    }
    let request = match &body.consent_token {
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
                domains: &body.domains,
                use_memory: body.use_memory,
                thread_updated_at: thread.updated_at,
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
                tools::server_domain(&state.mcp, &tool.name)
                    .is_some_and(|d| policy.policy_for(d) == DomainPolicy::CloudAllowed)
            });
            request
        }
        None => build_request(&state, &body).await?,
    };

    state.touch();
    // The turn runs in its own task: a client that hangs up must not interrupt the bookkeeping
    // between sending a message and recording what the thread has touched.
    let (events, receiver) = mpsc::channel(32);
    tokio::spawn(run_turn(state, request, body.use_memory, events));
    let stream = ReceiverStream::new(receiver).map(Ok::<_, Infallible>);
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

async fn build_request(state: &AppState, body: &ChatRequest) -> Result<RouteRequest, ApiError> {
    if state.store.get_thread(body.thread_id).await?.is_none() {
        return Err(ApiError::not_found("thread"));
    }
    let mut request = RouteRequest::new(
        body.thread_id,
        body.message.clone(),
        body.domains.iter().copied(),
        TrustTaint::TrustedUser,
    );
    request.target = body.target;
    if body.use_memory {
        let filter = MemoryFilter {
            limit: Some(MAX_RETRIEVED_MEMORIES),
            ..MemoryFilter::default()
        };
        let hits = state
            .store
            .search_memories_fts(&body.message, &filter)
            .await?;
        request.retrieved_memories = hits
            .into_iter()
            .map(|hit| memory_context(hit.entry))
            .collect();
    }
    request.tools = offered_tools(state, body).await;
    request.local_model = body.local_model.as_deref().map(|m| m.trim().to_owned());
    Ok(request)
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

pub fn memory_context(entry: MemoryEntry) -> RetrievedContext {
    RetrievedContext {
        content: format!("{}\n{}", entry.title, entry.content),
        domain: entry.domain,
        trust: entry.trust,
        source_ref: Some(entry.id.to_string()),
    }
}

/// Backends that cannot use tools get none (`CloudBackendInfo::supports_tools`). The router sees to
/// that as well, for turns where it decides about the backend.
async fn offered_tools(state: &AppState, body: &ChatRequest) -> Vec<ToolDefinition> {
    let cloud = state.router.cloud_info();
    let cloud_takes_tools = cloud.is_some_and(|cloud| cloud.supports_tools);
    if body.target == RouteTarget::ForceCloud && !cloud_takes_tools {
        return Vec::new();
    }
    let may_leave = cloud_takes_tools && body.target != RouteTarget::ForceLocal;
    let policy = state.router.policy().await;
    tools::offer(&state.mcp, &body.message, |tool| {
        // Descriptions come from the server and can tell something about the data behind it.
        let domain = state.mcp.domain(&tool.server_id);
        !may_leave || domain.is_some_and(|d| policy.policy_for(d) == DomainPolicy::CloudAllowed)
    })
}

/// A call proposed by a model may contain anything the model has seen.
pub fn tainted_call(call: McpToolCall, decision: &RoutingDecision) -> TaintedContext<McpToolCall> {
    let call = TaintedContext::new_multi(call, decision.domains.iter().copied(), decision.trust)
        .with_thread_id(decision.thread_id);
    if decision.locked_local {
        call.force_local()
    } else {
        call
    }
}

fn event(name: &str, data: impl Serialize) -> Event {
    Event::default()
        .event(name)
        .json_data(data)
        .expect("event payloads are plain JSON")
}

fn error_event(code: &str, message: impl Into<String>) -> Event {
    event("error", json!({ "code": code, "message": message.into() }))
}

async fn run_turn(
    state: AppState,
    request: RouteRequest,
    use_memory: bool,
    events: mpsc::Sender<Event>,
) {
    let last = match state.router.route_stream(request.clone()).await {
        Ok(stream) => match relay(stream, &events).await {
            Relayed::Finished(last) => last,
            Relayed::WantsTools(decision, calls) => {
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
            let thread_updated_at = match state.store.get_thread(thread_id).await {
                Ok(Some(t)) => t.updated_at,
                _ => Utc::now(),
            };
            let (consent_token, expires_at) = state.consents.ask(
                request,
                use_memory,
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
                }),
            )
        }
        Err(err) => router_error(&err),
    };
    // Fails only if the client is gone, and then there is nobody left to tell.
    let _ = events.send(last).await;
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
    let mut results = Vec::new();
    let mut notes = Vec::new();
    for call in tools::requested_calls(calls, &request.tools) {
        let call = match call {
            Ok(call) => call,
            Err(err) => {
                notes.push(format!("A tool could not be used: {err}."));
                continue;
            }
        };
        let gate = GateContext {
            policy: &policy,
            consent: None,
            is_unattended: false,
        };
        let name = format!("{} on {}", call.tool_name(), call.server_id());
        let tainted = tainted_call(call.clone(), decision);
        match state.mcp.invoke(tainted, gate).await {
            Ok(McpInvokeOutcome::Completed { output }) => results.push((call, output)),
            Ok(McpInvokeOutcome::ApprovalRequired {
                approval_id,
                expires_at,
            }) => {
                notes.push(format!("Waiting for your approval: {name}."));
                let question = json!({
                    "approval_id": approval_id,
                    "expires_at": expires_at,
                    "server_name": call.server_id(),
                    "tool_name": call.tool_name(),
                });
                // If the client is gone, the approval still waits in the queue.
                let _ = events.send(event("approval_required", question)).await;
            }
            Err(err) => notes.push(format!("{name} could not be used: {err}.")),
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
    let next = tools::follow_up(&state.mcp, request, results);
    match state.router.route_stream(next).await {
        Ok(stream) => match relay(stream, events).await {
            Relayed::Finished(last) => last,
            // It was offered none.
            Relayed::WantsTools(..) => last,
        },
        Err(err) => router_error(&err),
    }
}

enum Relayed {
    /// With the final event.
    Finished(Event),
    /// The answer, if there was any, has been stored.
    WantsTools(RoutingDecision, Vec<ToolCallDelta>),
}

/// Forwards a running answer and stores it, including the part received before a failure or before
/// the client stopped it.
async fn relay(mut stream: RoutedStream, events: &mpsc::Sender<Event>) -> Relayed {
    let decision = &stream.decision;
    let start = event(
        "start",
        json!({
            "request_id": decision.request_id,
            "thread_id": decision.thread_id,
            "backend": decision.backend,
            "model": decision.model,
            "domains": decision.domains,
            "trust": decision.trust,
            "locked_local": decision.locked_local,
        }),
    );
    let mut gone = events.send(start).await.is_err();
    let mut failure = None;
    while !gone {
        let chunk = tokio::select! {
            chunk = stream.next_chunk() => chunk,
            () = events.closed() => {
                gone = true;
                break;
            }
        };
        match chunk {
            Some(Ok(StreamChunk::TextDelta(text))) => {
                let delta = event("delta", json!({ "text": text }));
                gone = events.send(delta).await.is_err();
            }
            // Shown as progress while a thinking model works. Not part of the stored answer.
            Some(Ok(StreamChunk::ReasoningDelta(text))) => {
                let thinking = event("reasoning", json!({ "text": text }));
                gone = events.send(thinking).await.is_err();
            }
            Some(Ok(
                StreamChunk::ToolCallDelta(_)
                | StreamChunk::Usage(_)
                | StreamChunk::BackendSwitched(_),
            )) => {}
            Some(Ok(StreamChunk::Done)) | None => break,
            Some(Err(err)) => {
                failure = Some(router_error(&err));
                break;
            }
        }
    }

    let calls = stream.accumulated_tool_calls().to_vec();
    // A call that was cut off, or that nobody is waiting for any more, is not carried out.
    let wants_tools = !calls.is_empty() && !gone && failure.is_none();
    if stream.accumulated_text().is_empty() {
        if wants_tools {
            return Relayed::WantsTools(stream.decision, calls);
        }
        return Relayed::Finished(failure.unwrap_or_else(|| {
            error_event("empty_reply", "The model returned an empty answer.")
        }));
    }
    Relayed::Finished(match stream.persist_turn().await {
        Ok(_) if wants_tools => return Relayed::WantsTools(stream.decision, calls),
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
        RouterError::SubscriptionCliFailed { kind, .. } => match kind {
            CliFailureKind::RateLimited => "rate_limited",
            CliFailureKind::NotAuthenticated => "cli_not_signed_in",
            CliFailureKind::FailedTurn => "model_unavailable",
        },
        RouterError::Http(_)
        | RouterError::ProviderStream(_)
        | RouterError::SubscriptionCli(_) => "model_unavailable",
        RouterError::ConsentRequired { .. }
        | RouterError::Store(_)
        | RouterError::Serialization(_) => {
            warn!(error = %err, "chat turn failed");
            return error_event("internal", "The daemon could not finish this turn.");
        }
    };
    error_event(code, err.to_string())
}
