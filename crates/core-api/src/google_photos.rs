//! Google Photos Picker import routes (Issue #13d). This machine only: neither route is part of
//! the API that paired devices reach through the relay.
//!
//! - `POST /connectors/google/:slug/photos/session` starts a picking session and returns its id,
//!   the checked `picker_uri` (Google Photos hosts only) for the browser to open, and Google's
//!   polling advice.
//! - `POST /connectors/google/:slug/photos/session/:session_id/import` answers
//!   `{"status":"pending"}` until the user finished picking, then stores the picked items'
//!   metadata (untrusted `Vision` memories, at most `MAX_PICKED_ITEMS`), deletes the session at
//!   Google (best effort) and answers `{"status":"imported", …}` with counts.
//!
//! Neither answers nor logs a token, a client secret, a Google response body or a photo URL:
//! errors are fixed messages, and audit events (`google_photos`) carry only `slug`, `outcome`
//! and counts.

use std::sync::Arc;

use axum::{
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use core_connectors::{
    google_photos_source,
    oauth::{valid_google_slug, GoogleScope, GoogleTokenStatus},
    valid_picker_session_id, ConnectorError, IngestSink,
};
use serde_json::json;
use tracing::warn;
use uuid::Uuid;

use crate::{
    auth::Actor,
    connectors::poll_error_kind,
    error::{ApiError, ApiPath},
    records::audit_event,
    to_completion, AppState,
};
use core_store::{AuditStore, VaultPhotoStore};

/// A fixed, content-free `ApiError` for a Picker failure.
fn picker_error(err: &ConnectorError) -> ApiError {
    match err {
        ConnectorError::ReauthRequired(_) | ConnectorError::Unauthorized => ApiError::new(
            StatusCode::CONFLICT,
            "reauth_required",
            "Reconnect this Google account with Photos selected.",
        ),
        ConnectorError::InvalidConfig(_) => ApiError::invalid("The Google Photos request is not valid."),
        _ => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "google_photos_unavailable",
            "Google Photos could not be reached. Try again.",
        ),
    }
}

async fn audit(state: &AppState, actor: Actor, outcome: &str, details: serde_json::Value) {
    let event = audit_event(actor, "google_photos", outcome, details);
    if let Err(err) = state.store.append_audit_event(&event).await {
        warn!(?err, "could not record the Google Photos audit event");
    }
}

fn check_slug(slug: &str) -> Result<(), ApiError> {
    if valid_google_slug(slug) {
        Ok(())
    } else {
        Err(ApiError::not_found("Google account"))
    }
}

/// `POST /connectors/google/:slug/photos/session`.
pub async fn start_session(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(slug): ApiPath<String>,
) -> Result<impl IntoResponse, ApiError> {
    check_slug(&slug)?;
    to_completion(async move {
        let client = state.google.photos_client(&slug).map_err(|err| picker_error(&err))?;
        let session = match client.create_session().await {
            Ok(session) => session,
            Err(err) => {
                warn!(%slug, reason = poll_error_kind(&err), "Google Photos session failed");
                audit(&state, actor, "session_failed", json!({ "slug": slug, "outcome": "session_failed" })).await;
                return Err(picker_error(&err));
            }
        };
        audit(&state, actor, "session_started", json!({ "slug": slug, "outcome": "session_started" })).await;
        Ok(Json(json!({
            "session_id": session.session_id,
            "picker_uri": session.picker_uri,
            "polling_config": session.polling_config,
            "media_items_set": session.media_items_set,
        })))
    })
    .await
}

/// `POST /connectors/google/:slug/photos/session/:session_id/import`.
pub async fn import(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath((slug, session_id)): ApiPath<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    check_slug(&slug)?;
    if !valid_picker_session_id(&session_id) {
        return Err(ApiError::invalid("The Google Photos session id is not valid."));
    }
    to_completion(async move {
        let client = state.google.photos_client(&slug).map_err(|err| picker_error(&err))?;
        let picked = client.poll_session(&session_id).await.map_err(|err| {
            warn!(%slug, reason = poll_error_kind(&err), "Google Photos session poll failed");
            picker_error(&err)
        })?;
        if !picked {
            return Ok(Json(json!({ "status": "pending" })));
        }
        let sink = IngestSink::new(Arc::clone(&state.store));
        let ingest_result = client.list_and_ingest_media_items(&session_id, &sink).await;

        // Issue #114 (SF-4): serialize against `disconnect` / `sync_google_pollers` and re-check
        // that this account is still active with `PhotosPicker` granted. If the user disconnected
        // or narrowed away `PhotosPicker` while the import was in flight, immediately erase any
        // thumbnails written during the import so no stray photo survives.
        let still_authorized = {
            let _ordered = state.connectors.write.lock().await;
            let authorized = matches!(
                state.google.provider.summary(&slug).await,
                Ok(Some(summary))
                    if summary.status == GoogleTokenStatus::Active
                        && summary.scopes.contains(&GoogleScope::PhotosPicker)
            );
            if !authorized {
                if let Err(err) = state
                    .store
                    .delete_vault_photos_by_source(&google_photos_source(&slug))
                    .await
                {
                    warn!(
                        ?err,
                        "failed to erase vault_photos after in-flight disconnect or scope narrowing"
                    );
                }
            }
            authorized
        };

        let stats = ingest_result.map_err(|err| {
            warn!(%slug, reason = poll_error_kind(&err), "Google Photos import failed");
            picker_error(&err)
        })?;
        if !still_authorized {
            return Err(picker_error(&ConnectorError::ReauthRequired("reauth_required")));
        }
        if let Err(err) = client.delete_session(&session_id).await {
            warn!(%slug, reason = poll_error_kind(&err), "Google Photos session cleanup failed");
        }
        audit(
            &state,
            actor,
            "imported",
            json!({
                "slug": slug,
                "outcome": "imported",
                "imported": stats.items_ingested,
                "duplicates": stats.items_skipped_duplicate,
                "errors": stats.errors.len(),
            }),
        )
        .await;
        Ok(Json(json!({
            "status": "imported",
            "imported": stats.items_ingested,
            "duplicates": stats.items_skipped_duplicate,
            "errors": stats.errors.len(),
        })))
    })
    .await
}

/// `GET /api/v1/media/vault-photo/:id` (Issue #114, ADR-067): serves a decrypted imported photo
/// thumbnail same-origin (loopback + CSRF) and over paired mobile E2EE RPC.
///
/// Validates `:id` strictly as a UUID, decrypts the `Zeroizing<Vec<u8>>` blob from
/// `VaultPhotoStore`, enforces a closed raster MIME allowlist, and attaches `no-store`,
/// `nosniff`, and `default-src 'none'; sandbox` CSP headers. Returns `404` when unknown,
/// malformed, forgotten via `forget_since`, or erased on disconnect / scope narrowing.
pub async fn serve_vault_photo(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<String>,
) -> Result<Response, ApiError> {
    let photo_id = Uuid::parse_str(&id).map_err(|_| ApiError::not_found("photo"))?;
    let blob = state
        .store
        .get_vault_photo_blob(photo_id)
        .await?
        .ok_or_else(|| ApiError::not_found("photo"))?;
    let mime: &'static str = match blob.mime_type.as_str() {
        "image/jpeg" => "image/jpeg",
        "image/png" => "image/png",
        "image/webp" => "image/webp",
        _ => return Err(ApiError::not_found("photo")),
    };
    let mut response = (StatusCode::OK, blob.bytes.to_vec()).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("inline"),
    );
    Ok(response)
}
