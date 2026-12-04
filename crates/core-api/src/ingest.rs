//! Webhook deliveries, such as Share Sheet notes and health exports.
//!
//! The senders are other programs, so they neither send `Origin` nor may hold the token of the web app.
//! Each source has a token of its own that only permits adding data from that source. Everything that
//! arrives is stored as `UntrustedExternal`.

use axum::{
    body::Bytes,
    extract::{FromRequest, Path, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use core_connectors::ConnectorError;
use serde_json::json;

use crate::{auth, error::ApiError, AppState};

/// Checks the token before it reads the body, so that strangers cannot make the daemon buffer it.
pub async fn receive(
    State(state): State<AppState>,
    slug: Option<Path<String>>,
    request: Request,
) -> Response {
    let Some(Path(slug)) = slug else {
        return auth::unauthorized();
    };
    let token = auth::bearer_token(request.headers())
        .filter(|token| state.webhooks.authorize(&slug, token))
        .map(str::to_owned);
    let Some(token) = token else {
        return auth::unauthorized();
    };
    let body = match Bytes::from_request(request, &()).await {
        Ok(body) => body,
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return too_large()
        }
        Err(_) => return ApiError::invalid("the request body is incomplete").into_response(),
    };
    match state.webhooks.ingest(&slug, &token, &body).await {
        // Records that were stored are recognised when the sender tries again.
        Ok(stats) if !stats.errors.is_empty() => {
            let count = stats.errors.len();
            ApiError::internal(format!("{count} webhook records could not be stored"))
                .into_response()
        }
        Ok(stats) => Json(json!({
            "items_seen": stats.items_seen,
            "items_ingested": stats.items_ingested,
            "items_skipped_duplicate": stats.items_skipped_duplicate,
        }))
        .into_response(),
        Err(ConnectorError::PayloadTooLarge { .. }) => too_large(),
        Err(err @ ConnectorError::ParseError(_)) => {
            ApiError::invalid(err.to_string()).into_response()
        }
        Err(
            ConnectorError::UnknownSource(_)
            | ConnectorError::SourceDisabled(_)
            | ConnectorError::Unauthorized,
        ) => auth::unauthorized(),
        Err(err) => ApiError::internal(err).into_response(),
    }
}

fn too_large() -> Response {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "invalid_request",
        "The request body is too large.",
    )
    .into_response()
}
