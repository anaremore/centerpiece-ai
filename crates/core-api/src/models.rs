//! `GET /api/v1/models/local`: the models installed on the local inference server.
//! `GET /api/v1/models/cloud`: sanitized health of the cloud profiles (Issue #12b).
//! `POST /api/v1/models/cloud/retry`: ends a cooldown by hand, on this machine only.

use axum::{body::Bytes, extract::State, Json};
use core_router::{CloudProfileHealth, LocalModelsReport};
use core_store::AuditStore;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::Actor;
use crate::error::ApiError;
use crate::records::audit_event;
use crate::AppState;

/// Asks the local server on loopback, with a 3 s deadline. A server that is not running gives
/// `reachable: false` and an empty list, never an error. Cloud-passthrough tags are left out.
pub async fn local(State(state): State<AppState>) -> Json<LocalModelsReport> {
    Json(state.router.local_models().await)
}

/// What `GET /api/v1/models/cloud` shows: per profile a label, a provider kind, a model, a state
/// (`active | standby | cooldown`), when a cooldown ends and why. No paths, credentials or CLI
/// output.
#[derive(Debug, Serialize)]
pub struct CloudHealthReport {
    pub cloud_health: Vec<CloudProfileHealth>,
}

pub async fn cloud(State(state): State<AppState>) -> Json<CloudHealthReport> {
    Json(CloudHealthReport {
        cloud_health: state.router.cloud_health(),
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryRequest {
    profile: Option<String>,
}

/// Ends the cooldown of `profile`, or of every profile when it is left out (an empty body is
/// fine), and saves that at once. `404` for a label no profile has.
pub async fn retry(
    State(state): State<AppState>,
    actor: Actor,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let request: RetryRequest = if body.iter().all(u8::is_ascii_whitespace) {
        RetryRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| ApiError::invalid("expected {\"profile\"?: string}"))?
    };
    let profile = request.profile.as_deref();
    let Some(cleared) = state.router.clear_cloud_cooldowns(profile).await else {
        return Err(ApiError::not_found("cloud profile"));
    };
    // Metadata only: which configured label, and how many cooldowns ended.
    let event = audit_event(
        actor,
        "cloud_cooldown",
        "cleared",
        json!({ "profile": profile, "cleared": cleared }),
    );
    state.store.append_audit_event(&event).await?;
    Ok(Json(json!({
        "cleared": cleared,
        "cloud_health": state.router.cloud_health(),
    })))
}
