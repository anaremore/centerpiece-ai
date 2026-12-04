//! `GET /api/v1/models/local`: the models installed on the local inference server.

use axum::{extract::State, Json};
use core_router::LocalModelsReport;

use crate::AppState;

/// Asks the local server on loopback, with a 3 s deadline. A server that is not running gives
/// `reachable: false` and an empty list, never an error. Cloud-passthrough tags are left out.
pub async fn local(State(state): State<AppState>) -> Json<LocalModelsReport> {
    Json(state.router.local_models().await)
}
