//! `POST /api/v1/privacy/forget-recent` (Issue #10b): the "Forget the last 15 min / 1 h" panic
//! control, on this machine and from paired devices alike, so the phone in hand can wipe what was
//! just captured.

use axum::{extract::State, response::IntoResponse, Json};
use chrono::{Duration, Utc};
use core_store::{AuditStore, ForgetStore};
use serde::Deserialize;
use serde_json::json;

use crate::{
    auth::Actor, error::ApiError, error::ApiJson, records::audit_event, to_completion, AppState,
};

/// How far back to forget. Only these two, so that the button cannot be turned into a slow,
/// unbounded "delete everything" by a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum ForgetWindow {
    #[serde(rename = "15m")]
    FifteenMinutes,
    #[serde(rename = "1h")]
    OneHour,
}

impl ForgetWindow {
    const fn duration(self) -> Duration {
        match self {
            Self::FifteenMinutes => Duration::minutes(15),
            Self::OneHour => Duration::hours(1),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::FifteenMinutes => "15m",
            Self::OneHour => "1h",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgetRequest {
    window: ForgetWindow,
}

/// Deletes everything captured, stored or said in the window in one transaction (see
/// [`ForgetStore::forget_since`]), drops chat turns waiting for cloud consent, and records a
/// metadata-only audit event: window, counts, actor. It only removes, so a paired device may
/// use it; it runs to its end even if the client hangs up.
pub async fn forget_recent(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(request): ApiJson<ForgetRequest>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let since = Utc::now() - request.window.duration();
        let counts = state.store.forget_since(since).await?;
        // Issue #99 review: names of the forgotten records leave RAM at once.
        state.invalidate_entities();
        let consents = state.consents.forget_turns();
        // Issue #91 (`ADR-074`): pending de-identified ask-cloud drafts leave RAM at once.
        let ask_cloud_drafts = state.ask_cloud_drafts.forget_all();
        // Issue #39a: web images fetched in the window leave RAM at once.
        let web_images = state.web_images.cache.forget_since(since);
        let detail = json!({
            "window": request.window.as_str(),
            "since": since,
            "counts": counts,
            "pending_consents": consents,
            "pending_ask_cloud_drafts": ask_cloud_drafts,
            "web_images": web_images,
        });
        let event = audit_event(actor, "privacy_forget_recent", "forgotten", detail);
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({
            "window": request.window.as_str(),
            "since": since,
            "deleted": counts,
            "total": counts.total(),
        })))
    })
    .await
}
