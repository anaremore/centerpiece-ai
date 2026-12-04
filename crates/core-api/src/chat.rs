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
use core_router::{
    RetrievedContext, RouteRequest, RouteTarget, RoutedStream, RouterError, StreamChunk,
};
use core_store::{MemoryFilter, MemoryStore, ThreadStore};
use core_types::{DomainTag, TrustTaint};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_stream::{wrappers::ReceiverStream, StreamExt};
use tracing::warn;
use uuid::Uuid;

use crate::{
    consent::Claim,
    error::{ApiError, ApiJson},
    AppState,
};

/// Memories added to a turn that asks for them.
const MAX_RETRIEVED_MEMORIES: usize = 4;

/// There is deliberately no field for a consent grant, a trust level or a model: those are decided
/// here. Unknown fields are refused.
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
}

fn personal() -> BTreeSet<DomainTag> {
    BTreeSet::from([DomainTag::Notes])
}

/// Streams one turn as server-sent events: `start`, any number of `delta`, then `done`. An `error` can
/// end the stream at any point. A lone `consent_required` means that nothing was sent or stored yet.
pub async fn chat(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<ChatRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if body.message.trim().is_empty() {
        return Err(ApiError::invalid("message must not be empty"));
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
            state
                .consents
                .redeem(token, &claim, Utc::now())
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::CONFLICT,
                        "consent_invalid",
                        "This permission has expired, was already used, or the thread changed since you were asked.",
                    )
                })?
        }
        None => build_request(&state, &body).await?,
    };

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
            .map(|hit| RetrievedContext {
                content: format!("{}\n{}", hit.entry.title, hit.entry.content),
                domain: hit.entry.domain,
                trust: hit.entry.trust,
                source_ref: Some(hit.entry.id.to_string()),
            })
            .collect();
    }
    Ok(request)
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
        Ok(stream) => relay(stream, &events).await,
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
                    "cloud_model": state.cloud_model,
                }),
            )
        }
        Err(err) => router_error(&err),
    };
    // Fails only if the client is gone, and then there is nobody left to tell.
    let _ = events.send(last).await;
}

/// Forwards a running answer and stores it, including the part received before a failure or before
/// the client stopped it. Returns the final event.
async fn relay(mut stream: RoutedStream, events: &mpsc::Sender<Event>) -> Event {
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
            () = events.closed() => break,
        };
        match chunk {
            Some(Ok(StreamChunk::TextDelta(text))) => {
                let delta = event("delta", json!({ "text": text }));
                gone = events.send(delta).await.is_err();
            }
            Some(Ok(StreamChunk::ToolCallDelta(_) | StreamChunk::Usage(_))) => {}
            Some(Ok(StreamChunk::Done)) | None => break,
            Some(Err(err)) => {
                failure = Some(router_error(&err));
                break;
            }
        }
    }

    if stream.accumulated_text().is_empty() {
        return failure.unwrap_or_else(|| {
            error_event("empty_reply", "The model returned an empty answer.")
        });
    }
    match stream.persist_turn().await {
        Ok(message_id) => failure.unwrap_or_else(|| {
            let usage = stream.usage();
            event(
                "done",
                json!({
                    "message_id": message_id,
                    "prompt_tokens": usage.prompt_tokens,
                    "completion_tokens": usage.completion_tokens,
                }),
            )
        }),
        Err(err) => router_error(&err),
    }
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
