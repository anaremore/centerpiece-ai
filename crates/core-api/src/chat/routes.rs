//! The HTTP handlers of chat: a turn (`POST /chat`), and the thread list, search, rename,
//! archive, stop and delete routes.

use std::{collections::BTreeSet, convert::Infallible, time::Duration as StdDuration};

use axum::{
    extract::State,
    Json,
    http::StatusCode,
    response::{
        sse::{KeepAlive, Sse},
        IntoResponse,
    },
};
use chrono::Utc;
use core_router::{validate_local_model_tag, RouteTarget};
use core_store::{
    AuditStore, MemoryStore, SpaceStore, ThreadArchiveFilter, ThreadCursor, ThreadStore,
};
use core_types::{DomainPolicy, ATTACHMENT_ONLY_PROMPT};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::mpsc;
use tokio_stream::{wrappers::ReceiverStream, StreamExt};
use uuid::Uuid;

use crate::{
    attachments::{rejection_error, validate_attachments},
    auth::Actor,
    consent::{Asked, Claim},
    error::{ApiError, ApiJson, ApiPath, ApiQuery},
    records::audit_event,
    profile::apply_chat_intent,
    tools, AppState,
};

use super::{
    active_turns::{run_cancellable, ActiveTurns},
    reflex_turn::{instant_card_guide, not_connected_guide, run_guide_turn, run_reflex_turn, Guide},
    request::build_request_with,
    stream::{run_cancellable_turn, TurnGuards},
    ChatRequest,
};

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
        let instant_reply = if let Some(reply) =
            crate::reflex::match_local_reply(&body.message)
        {
            Some(reply)
        } else if let Some(reply) =
            crate::timers::try_handle_timer(&state, &body.message, None)
        {
            Some(reply)
        } else if let Some(reply) =
            crate::timers::try_handle_alarm_or_reminder(&state, &body.message, true).await
        {
            Some(reply)
        } else {
            crate::timers::try_handle_briefing(&state, &body.message, true).await
        };
        if let Some(timer_reply) = instant_reply {
            let thread = state
                .store
                .get_thread(body.thread_id)
                .await?
                .ok_or_else(|| ApiError::not_found("thread"))?;
            state.touch();
            let mut req = core_router::RouteRequest::new(
                thread.id,
                body.message,
                [core_types::DomainTag::Public],
                core_types::TrustTaint::TrustedUser,
            );
            req.surface = body.surface;
            let guide = Guide::local_reply(timer_reply, thread.locked_local);
            let (events, receiver) = mpsc::channel(32);
            let guard = ActiveTurns::start(&state.turns, thread.id);
            let turn = run_guide_turn(state, actor, req, guide, None, events.clone());
            tokio::spawn(run_cancellable(guard, events, turn));
            let stream = ReceiverStream::new(receiver).map(Ok::<_, Infallible>);
            return Ok(Sse::new(stream).keep_alive(KeepAlive::default()));
        }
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
    // Issue #101b: reserve the local GPU queue for the full lifetime of this interactive turn
    // (spanning Stage 3 intent routing, Round 1, MCP tool calls, and Round 2) so background
    // jobs never wedge Ollama between interactive tool rounds. Dropped on early return,
    // consent_required, completion, cancel, or thread delete.
    let foreground_guard = state.router.begin_foreground_turn();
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
    // Otherwise, an unambiguous single-intent status query backed by one hydrated card (lights,
    // open tasks, today's calendar, now playing) answers deterministically with 0 LLM calls.
    if body.consent_token.is_none() {
        let guide = if let Some(g) = not_connected_guide(&state, &request, body.use_memory).await? {
            Some(g)
        } else {
            instant_card_guide(&state, &request).await?
        };
        if let Some(guide) = guide {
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
        TurnGuards {
            active: guard,
            foreground: foreground_guard,
        },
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

// ---------------------------------------------------------------------------------------------
// Thread archive, rename and permanent delete (Issue #21).
// ---------------------------------------------------------------------------------------------

/// Longest title a rename accepts, in characters.
const MAX_RENAME_CHARS: usize = 160;
/// How long a delete waits for the thread's running turns to stop before deleting anyway. They
/// cannot write to a deleted thread: their late writes fail with `not_found`.
const CANCEL_WAIT: StdDuration = StdDuration::from_secs(2);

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

/// A field that is present, even as `null`, is `Some`; an absent one stays `None` (by `default`).
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// `PATCH /threads/:id`: a new title, archived or not, space assignment (`null` clears), or any
/// combination. At least one is required.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadPatch {
    title: Option<String>,
    archived: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    space_id: Option<Option<Uuid>>,
}

/// Renames, archives/unarchives, or assigns/clears a thread's Space. None moves it in the list:
/// `updated_at` stays.
pub async fn update_thread(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(patch): ApiJson<ThreadPatch>,
) -> Result<impl IntoResponse, ApiError> {
    if patch.title.is_none() && patch.archived.is_none() && patch.space_id.is_none() {
        return Err(ApiError::invalid("give a title, archived, space_id, or any combination"));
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
    // Issue #107 review (B-1): a paired remote device must never detach or move a thread out of
    // its Space (failing closed regardless of whether the current Space row is LocalOnly, missing,
    // or unreadable). Assigning an unattached thread into a Space remains allowed.
    if matches!(actor, Actor::Device(_)) {
        if let Some(new_space_id) = patch.space_id {
            if thread.space_id.is_some() && new_space_id != thread.space_id {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "this_machine_only",
                    "Threads can only be detached from or moved out of a Space on this machine.",
                ));
            }
        }
    }
    if let Some(Some(space_id)) = patch.space_id {
        if state.store.get_space(space_id).await?.is_none() {
            return Err(ApiError::not_found("space"));
        }
    }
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
    if let Some(space_id) = patch.space_id {
        thread = state
            .store
            .set_thread_space(id, space_id)
            .await?
            .ok_or_else(not_found)?;
        state.consents.forget_thread_turns(id);
        // Issue #91 (`ADR-074`): reassigning a thread's Space invalidates pending drafts for it.
        state.ask_cloud_drafts.forget_thread(id);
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
        // Issue #91 (`ADR-074`): pending de-identified drafts for this thread leave RAM with it.
        state.ask_cloud_drafts.forget_thread(id);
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
