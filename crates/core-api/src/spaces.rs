//! Taint-scoped "Spaces" REST API (Issue #107, `ADR-072`).
//!
//! `GET /api/v1/spaces` is mounted on `user_routes()` (both local `app()` and `remote_app()`) so
//! mobile E2EE users can browse and filter Spaces. Mutations (`POST`, `PATCH`, `DELETE`) are
//! mounted on local `app()` only and additionally enforce `this_machine_only`, so a paired device
//! can never loosen a Space's privacy floor. Every audit event stores strictly metadata
//! (`space_id`, `domain`, `local_only_floor`, `has_brief`, `pinned_sources_count`) — never
//! `name`, `brief`, or source slugs.

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use core_store::{AuditStore, SpaceStore};
use core_types::{CreateSpace, UpdateSpace};
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson, ApiPath},
    records::audit_event,
    to_completion, AppState,
};

fn this_machine_only(actor: Actor) -> Result<(), ApiError> {
    match actor {
        Actor::Device(_) => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this_machine_only",
            "Spaces can only be created, edited, or deleted on this machine.",
        )),
        Actor::LocalUser | Actor::ConfigFile => Ok(()),
    }
}

/// `GET /api/v1/spaces`: lists all Spaces plus validated, zero-PII pinnable source slugs.
pub async fn list(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let spaces = state.store.list_spaces().await?;
    let available_sources = state.store.list_pinnable_sources().await?;
    Ok(Json(json!({
        "spaces": spaces,
        "available_sources": available_sources,
    })))
}

/// `POST /api/v1/spaces`: creates a taint-scoped Space after validating all caps.
pub async fn create(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(body): ApiJson<CreateSpace>,
) -> Result<impl IntoResponse, ApiError> {
    this_machine_only(actor)?;
    let validated = body
        .validate()
        .map_err(|err| ApiError::invalid(err.to_string()))?;
    to_completion(async move {
        let space = state.store.create_space(&validated).await?;
        let event = audit_event(
            actor,
            "space_created",
            "created",
            json!({
                "space_id": space.id,
                "domain": space.domain.as_str(),
                "local_only_floor": space.local_only_floor,
                "has_brief": !space.brief.is_empty(),
                "pinned_sources_count": space.pinned_sources.len(),
            }),
        );
        state.store.append_audit_event(&event).await?;
        Ok((StatusCode::CREATED, Json(space)))
    })
    .await
}

/// `PATCH /api/v1/spaces/:id`: updates a Space and re-seals `payload_enc` with its updated AAD.
pub async fn update(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<UpdateSpace>,
) -> Result<impl IntoResponse, ApiError> {
    this_machine_only(actor)?;
    if body.is_empty() {
        return Err(ApiError::invalid(
            "nothing to change: send name, brief, domain, local_only_floor, or pinned_sources",
        ));
    }
    let validated = body
        .validate()
        .map_err(|err| ApiError::invalid(err.to_string()))?;
    to_completion(async move {
        let space = state
            .store
            .update_space(id, &validated)
            .await?
            .ok_or_else(|| ApiError::not_found("space"))?;
        state.consents.forget_turns();
        // Issue #91 (`ADR-074`): Space edits can change domain floor or project brief overlap.
        state.ask_cloud_drafts.forget_all();
        let event = audit_event(
            actor,
            "space_updated",
            "updated",
            json!({
                "space_id": space.id,
                "domain": space.domain.as_str(),
                "local_only_floor": space.local_only_floor,
                "has_brief": !space.brief.is_empty(),
                "pinned_sources_count": space.pinned_sources.len(),
            }),
        );
        state.store.append_audit_event(&event).await?;
        Ok(Json(space))
    })
    .await
}

/// `DELETE /api/v1/spaces/:id`: non-destructively detaches all threads (`space_id = NULL`) and
/// deletes the Space row. Threads, messages, memories, and drop-folder sources remain intact.
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    this_machine_only(actor)?;
    to_completion(async move {
        if !state.store.delete_space(id).await? {
            return Err(ApiError::not_found("space"));
        }
        state.consents.forget_turns();
        // Issue #91 (`ADR-074`): Space edits can change domain floor or project brief overlap.
        state.ask_cloud_drafts.forget_all();
        let event = audit_event(actor, "space_deleted", "deleted", json!({ "space_id": id }));
        state.store.append_audit_event(&event).await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

#[cfg(test)]
#[path = "spaces_tests.rs"]
mod tests;
