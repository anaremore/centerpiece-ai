//! `GET /api/v1/models/local`: the models installed on the local inference server.
//! `GET /api/v1/models/cloud`: sanitized health of the cloud profiles (Issue #12b).
//! `POST /api/v1/models/cloud/retry`: ends a cooldown by hand, on this machine only.
//! `POST /api/v1/models/cloud/probe`: `--version` of every subscription CLI, on this machine only
//! (Issue #63a).

use axum::{body::Bytes, extract::State, Json};
use core_router::{CloudProbe, CloudProfileHealth, LocalModelsReport};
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
    let mut report = state.router.local_models().await;
    let hardware = state.setup.hardware().await;
    report.recommended_vision_model = crate::discovery::recommended_vision_model(&hardware);
    Json(report)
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

/// What `POST /api/v1/models/cloud/probe` answers: per subscription CLI profile, its configured
/// label, provider kind, whether it answered `--version` and the sanitized version line.
#[derive(Debug, Serialize)]
pub struct CloudProbeReport {
    pub profiles: Vec<CloudProbe>,
}

/// Issue #63a: runs each subscription CLI profile's `--version` (no prompt, no model call, zero
/// tokens; the paid API is never called). Loopback only: it spawns processes on this machine.
pub async fn probe(
    State(state): State<AppState>,
    actor: Actor,
) -> Result<Json<CloudProbeReport>, ApiError> {
    let profiles = state.router.probe_cloud_profiles().await;
    // Metadata only: how many profiles were checked and how many answered.
    let event = audit_event(
        actor,
        "cloud_probe",
        "checked",
        json!({
            "profiles": profiles.len(),
            "available": profiles.iter().filter(|p| p.available).count(),
        }),
    );
    state.store.append_audit_event(&event).await?;
    Ok(Json(CloudProbeReport { profiles }))
}
