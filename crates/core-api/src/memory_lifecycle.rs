//! Issue #78 (ADR-048): archive, restore and conflict endpoints for memories.
//!
//! On `user_routes()`, so paired devices may use them too: they only hide, bring back or settle
//! the user's own memories, which those devices can already read, create, edit and delete. Every
//! change is audited with ids and domains only, never text. Supersession goes through the store's
//! `SupersessionWitness`, so an imported (untrusted) memory can never replace one the user saved.

use std::collections::BTreeSet;

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use chrono::Utc;
use core_store::{AuditStore, ConflictResolveOutcome, MemoryConflict, MemoryStore};
use core_types::lifecycle::{ConflictResolution, ConflictStatus, SupersessionError};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson, ApiPath, ApiQuery},
    records::{audit_event, MemoryView},
    to_completion, AppState,
};

/// Most conflicts one listing returns.
const MAX_CONFLICTS: usize = 100;
const DEFAULT_CONFLICTS: usize = 50;

/// The memory with its lifecycle, or `404`.
async fn view(state: &AppState, id: Uuid) -> Result<MemoryView, ApiError> {
    let entry = state
        .store
        .get_memory(id)
        .await?
        .ok_or_else(|| ApiError::not_found("memory"))?;
    let life = state.store.memory_lifecycles(&[id]).await?;
    Ok(MemoryView::from(entry).with_lifecycle(life.get(&id)))
}

/// `POST /memory/:id/archive`: hides the memory from recall and from the default list. `200` with
/// the memory (idempotent: archiving again keeps the first time), or `404`.
pub async fn archive_memory(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        if state.store.archive_memory(id, Utc::now()).await?.is_none() {
            return Err(ApiError::not_found("memory"));
        }
        // Issue #99 review: an archived memory's title leaves the vault entity index now.
        state.invalidate_entities();
        let view = view(&state, id).await?;
        let mut event = audit_event(actor, "memory_archived", "archived", json!({ "memory_id": id }));
        event.domains = BTreeSet::from([view.domain]);
        state.store.append_audit_event(&event).await?;
        Ok(Json(view))
    })
    .await
}

/// `POST /memory/:id/restore`: makes an archived or outdated (superseded) memory active again.
/// The memory that superseded it stays active too. `200` with the memory, or `404`.
pub async fn restore_memory(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        if state.store.restore_memory(id).await?.is_none() {
            return Err(ApiError::not_found("memory"));
        }
        let view = view(&state, id).await?;
        let mut event = audit_event(actor, "memory_restored", "restored", json!({ "memory_id": id }));
        event.domains = BTreeSet::from([view.domain]);
        state.store.append_audit_event(&event).await?;
        state.memory_embeddings().nudge();
        state.invalidate_entities();
        Ok(Json(view))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictQuery {
    /// `open` (the default), `resolved` or `dismissed`.
    status: Option<ConflictStatus>,
    limit: Option<usize>,
}

/// A conflict with both memories, for the "Possible conflicts" card.
#[derive(Serialize)]
pub struct ConflictView {
    #[serde(flatten)]
    conflict: MemoryConflict,
    old: MemoryView,
    new: MemoryView,
}

async fn conflict_view(state: &AppState, conflict: MemoryConflict) -> Result<Option<ConflictView>, ApiError> {
    // A memory deleted meanwhile takes the conflict with it; skip a row caught in between.
    let (old, new) = match (
        view(state, conflict.old_memory_id).await,
        view(state, conflict.new_memory_id).await,
    ) {
        (Ok(old), Ok(new)) => (old, new),
        (Err(_), _) | (_, Err(_)) => return Ok(None),
    };
    Ok(Some(ConflictView { conflict, old, new }))
}

/// `GET /memory/conflicts?status=open&limit=50`: newest first.
pub async fn list_conflicts(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<ConflictQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let limit = query.limit.unwrap_or(DEFAULT_CONFLICTS).clamp(1, MAX_CONFLICTS);
    let status = query.status.unwrap_or(ConflictStatus::Open);
    let mut out = Vec::new();
    for conflict in state.store.list_memory_conflicts(Some(status), limit).await? {
        if let Some(view) = conflict_view(&state, conflict).await? {
            out.push(view);
        }
    }
    Ok(Json(json!({ "conflicts": out })))
}

/// Which memory to keep.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Keep {
    Old,
    New,
    Both,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveBody {
    keep: Keep,
}

/// `POST /memory/conflicts/:id/resolve` with `{"keep": "old" | "new" | "both"}`. `200` with the
/// settled conflict; `404` if there is none; `409` if it was already settled, if the memory to
/// keep is no longer active, or if keeping it would let an imported memory replace one the user
/// saved (`untrusted_cannot_supersede`).
pub async fn resolve_conflict(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<ResolveBody>,
) -> Result<impl IntoResponse, ApiError> {
    let resolution = match body.keep {
        Keep::Old => ConflictResolution::KeepOld,
        Keep::New => ConflictResolution::KeepNew,
        Keep::Both => ConflictResolution::KeepBoth,
    };
    to_completion(async move {
        let outcome = state
            .store
            .resolve_memory_conflict(id, resolution, Utc::now())
            .await?
            .ok_or_else(|| ApiError::not_found("conflict"))?;
        // Issue #99 review: a superseded memory's title leaves the vault entity index.
        state.invalidate_entities();
        let conflict = match outcome {
            ConflictResolveOutcome::Resolved(conflict) => conflict,
            ConflictResolveOutcome::NotOpen(_) => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "conflict_settled",
                    "This conflict was already settled.",
                ))
            }
            ConflictResolveOutcome::Refused(SupersessionError::UntrustedOverTrusted) => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "untrusted_cannot_supersede",
                    "An imported memory cannot replace one you saved yourself. Keep yours, keep both, or delete it.",
                ))
            }
            ConflictResolveOutcome::Refused(SupersessionError::SameMemory)
            | ConflictResolveOutcome::Stale => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "memory_inactive",
                    "The memory to keep is archived or outdated; restore it first.",
                ))
            }
        };
        let domains = state
            .store
            .get_memory(conflict.old_memory_id)
            .await?
            .into_iter()
            .chain(state.store.get_memory(conflict.new_memory_id).await?)
            .map(|m| m.domain)
            .collect::<BTreeSet<_>>();
        let mut event = audit_event(
            actor,
            "memory_conflict_resolved",
            resolution.as_str(),
            json!({
                "conflict_id": conflict.id,
                "old_memory_id": conflict.old_memory_id,
                "new_memory_id": conflict.new_memory_id,
            }),
        );
        event.domains = domains;
        state.store.append_audit_event(&event).await?;
        Ok(Json(conflict))
    })
    .await
}
