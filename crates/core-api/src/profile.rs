//! Living System Prompts (Issue #12d): the user's profile, goals and proposals.
//!
//! Since Issue #65 a paired device can read the profile (`GET /profile`) and remove from it
//! (archive a goal, remove a style rule), for "What I remember" on the phone. It can still never
//! add to it: approving a proposal, undo (which can bring removed text back) and the prompt
//! preview stay out of [`crate::remote_app`], and its chat is never read as an instruction (see
//! [`apply_chat_intent`]). Changes typed in a loopback chat ("Remember my goal: …", "Keep answers
//! brief", "Undo that") are applied by [`apply_chat_intent`] and confirmed in the conversation
//! with a `profile_updated` event. Audit events carry ids, kinds and domains, never the text.

use std::collections::BTreeSet;

use axum::{body::Bytes, extract::State, http::StatusCode, response::IntoResponse, Json};
use chrono::{DateTime, Duration, Utc};
use core_store::{AuditStore, GoalFilter, ProfileStore, UndoOutcome, UndoScope};
use core_types::{
    parse_profile_intent, DomainTag, ProfileIntent, ProfileProposal, ProfileRevision,
    ProposalDecision, ProposalKind, TrustTaint, TrustedProposalSource,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::warn;
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson, ApiPath},
    records::audit_event,
    to_completion, AppState,
};

/// "Undo that" typed in a chat only rolls back a change made this recently; after that the
/// words are ordinary chat (a stale "undo" must not silently remove an old goal).
pub const CHAT_UNDO_WINDOW_MINUTES: i64 = 10;

/// What the inline confirmation shows; also the `profile_updated` SSE payload.
#[derive(Debug, Clone, Serialize)]
pub struct RevisionView {
    pub revision_id: Uuid,
    pub kind: &'static str,
    pub summary: String,
    pub domain: Option<DomainTag>,
    /// `true` when this change was rolled back rather than made.
    pub undone: bool,
}

impl RevisionView {
    fn new(revision: ProfileRevision, undone: bool) -> Self {
        Self {
            revision_id: revision.id,
            kind: revision.kind.as_str(),
            summary: revision.summary,
            domain: revision.domain,
            undone,
        }
    }
}

#[derive(Serialize)]
struct GoalView {
    id: Uuid,
    domain: DomainTag,
    text: String,
    created_at: DateTime<Utc>,
}

#[derive(Serialize)]
struct ProposalView {
    id: Uuid,
    kind: ProposalKind,
    domain: DomainTag,
    text: String,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

impl From<ProfileProposal> for ProposalView {
    fn from(p: ProfileProposal) -> Self {
        Self {
            id: p.id,
            kind: p.kind,
            domain: p.domain,
            text: p.text,
            created_at: p.created_at,
            expires_at: p.expires_at,
        }
    }
}

/// Metadata-only audit of a profile change.
async fn audit_change(
    state: &AppState,
    actor: Actor,
    outcome: &str,
    revision: &ProfileRevision,
    origin: &str,
) -> Result<(), ApiError> {
    let mut event = audit_event(
        actor,
        "profile_updated",
        outcome,
        json!({
            "revision_id": revision.id,
            "kind": revision.kind.as_str(),
            "origin": origin,
        }),
    );
    event.domains = revision.domain.into_iter().collect::<BTreeSet<_>>();
    state.store.append_audit_event(&event).await?;
    Ok(())
}

/// Applies an explicit profile instruction typed in a loopback chat, if the message is one.
///
/// Only for [`Actor::LocalUser`]: a paired device's chat is never read as an instruction. The
/// typed text is `TrustedUser`, which is what mints the [`TrustedProposalSource`]. Failures are
/// logged and swallowed: the turn itself still goes ahead.
pub async fn apply_chat_intent(
    state: &AppState,
    actor: Actor,
    message: &str,
) -> Option<RevisionView> {
    if actor != Actor::LocalUser {
        return None;
    }
    let intent = parse_profile_intent(message)?;
    let source = TrustedProposalSource::from_loopback_chat(TrustTaint::TrustedUser)?;
    let now = Utc::now();
    let result = match intent {
        ProfileIntent::RememberGoal { domain, text } => state
            .store
            .create_user_goal(&source, domain, &text, now)
            .await
            .map(|created| created.map(|(_, rev)| (rev, false))),
        ProfileIntent::RememberStyle { text } => state
            .store
            .add_style_directive(&source, &text, now)
            .await
            .map(|rev| rev.map(|rev| (rev, false))),
        ProfileIntent::Undo => state
            .store
            .undo_last_profile_change(
                UndoScope::CreatedSince(now - Duration::minutes(CHAT_UNDO_WINDOW_MINUTES)),
                now,
            )
            .await
            .map(|outcome| match outcome {
                UndoOutcome::Undone(rev) => Some((rev, true)),
                UndoOutcome::Nothing | UndoOutcome::Stale => None,
            }),
    };
    let (revision, undone) = match result {
        Ok(Some(applied)) => applied,
        Ok(None) => return None,
        Err(err) => {
            warn!(error = %err, "a profile instruction could not be applied");
            return None;
        }
    };
    let outcome = if undone { "undone" } else { "applied" };
    if audit_change(state, actor, outcome, &revision, "loopback_chat")
        .await
        .is_err()
    {
        warn!("a profile change could not be audited");
    }
    Some(RevisionView::new(revision, undone))
}

/// `GET /profile`: style, active goals, pending proposals and whether there is something to undo.
/// Paired devices only see style and goals — pending proposals and undo stay loopback-only so
/// mobile clients never render non-functional loopback controls.
pub async fn get(
    State(state): State<AppState>,
    actor: Actor,
) -> Result<impl IntoResponse, ApiError> {
    let now = Utc::now();
    let profile = state.store.get_user_profile().await?;
    let goals = state
        .store
        .list_user_goals(&GoalFilter {
            domain: None,
            active_only: true,
        })
        .await?;
    let (proposals, can_undo) = if matches!(actor, Actor::LocalUser) {
        (
            state.store.list_profile_proposals(now, true).await?,
            state.store.latest_profile_revision().await?.is_some(),
        )
    } else {
        (Vec::new(), false)
    };
    Ok(Json(json!({
        "style": profile.style,
        "goals": goals.into_iter().map(|g| GoalView {
            id: g.id,
            domain: g.domain,
            text: g.text,
            created_at: g.created_at,
        }).collect::<Vec<_>>(),
        "proposals": proposals.into_iter().map(ProposalView::from).collect::<Vec<_>>(),
        "can_undo": can_undo,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    decision: ProposalDecision,
}

/// `POST /profile/proposals/:id/decide`.
pub async fn decide(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<Decision>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let outcome = state
            .store
            .decide_profile_proposal(id, body.decision, Utc::now())
            .await?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "proposal_closed",
                    "This suggestion has expired or was already decided.",
                )
            })?;
        let decided = match body.decision {
            ProposalDecision::Approve => "approved",
            ProposalDecision::Dismiss => "dismissed",
        };
        let mut event = audit_event(
            actor,
            "profile_proposal",
            decided,
            json!({
                "proposal_id": outcome.proposal.id,
                "kind": outcome.proposal.kind.as_str(),
                "origin": outcome.proposal.origin.as_str(),
                "revision_id": outcome.revision.as_ref().map(|r| r.id),
            }),
        );
        event.domains = BTreeSet::from([outcome.proposal.domain]);
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({
            "proposal_id": outcome.proposal.id,
            "status": outcome.proposal.status,
            "revision": outcome.revision.map(|r| RevisionView::new(r, false)),
        })))
    })
    .await
}

/// `POST /profile/goals/:id/archive`.
pub async fn archive_goal(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let revision = state
            .store
            .archive_user_goal(id, Utc::now())
            .await?
            .ok_or_else(|| ApiError::not_found("goal"))?;
        audit_change(&state, actor, "applied", &revision, "profile_api").await?;
        Ok(Json(RevisionView::new(revision, false)))
    })
    .await
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndoRequest {
    /// The change an inline `[Undo]` refers to; without it the latest change is undone.
    revision_id: Option<Uuid>,
}

/// `POST /profile/undo`, body optional `{"revision_id"}`: rolls back the latest change, or only
/// that revision if it is still the latest (`409 revision_stale` otherwise, nothing changed).
/// `undone` is `null` if there was nothing to undo.
pub async fn undo(
    State(state): State<AppState>,
    actor: Actor,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let body: UndoRequest = if body.is_empty() {
        UndoRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| ApiError::invalid("the body may only contain revision_id"))?
    };
    let scope = body
        .revision_id
        .map_or(UndoScope::Latest, UndoScope::Revision);
    to_completion(async move {
        let undone = match state
            .store
            .undo_last_profile_change(scope, Utc::now())
            .await?
        {
            UndoOutcome::Undone(revision) => Some(revision),
            UndoOutcome::Nothing => None,
            UndoOutcome::Stale => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "revision_stale",
                    "A newer change was made since; undo that one first.",
                ))
            }
        };
        if let Some(revision) = &undone {
            audit_change(&state, actor, "undone", revision, "profile_api").await?;
        }
        let can_undo = state.store.latest_profile_revision().await?.is_some();
        Ok(Json(json!({
            "undone": undone.map(|r| RevisionView::new(r, true)),
            "can_undo": can_undo,
        })))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveStyle {
    directive: String,
}

/// `POST /profile/style/remove` `{"directive"}`: removes one style rule (undoable).
pub async fn remove_style(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(body): ApiJson<RemoveStyle>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let revision = state
            .store
            .remove_style_directive(&body.directive, Utc::now())
            .await?
            .ok_or_else(|| ApiError::not_found("style directive"))?;
        audit_change(&state, actor, "applied", &revision, "profile_api").await?;
        Ok(Json(RevisionView::new(revision, false)))
    })
    .await
}

/// `GET /profile/prompt-preview`: what prompts carry now (anti-black-box diagnostic). Read-only.
pub async fn prompt_preview(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.router.prompt_preview().await)
}
