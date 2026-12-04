//! Recurring and one-shot jobs. Devices can only look at them: a job outlives the revocation of the
//! device that created it.

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use chrono::Utc;
use core_heartbeat::HeartbeatError;
use core_store::{AuditStore, ScheduledJobStore};
use core_types::{JobAction, MisfirePolicy, ScheduledJob, TriggerSpec};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson, ApiPath, ApiQuery},
    records::{audit_event, clamp, valid_title, Limit},
    to_completion, AppState,
};

pub async fn list(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let schedules = state.store.list_scheduled_jobs(false).await?;
    Ok(Json(json!({ "schedules": schedules })))
}

/// The most recent runs, newest first.
pub async fn runs(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<Limit>,
) -> Result<impl IntoResponse, ApiError> {
    if state.store.get_scheduled_job(id).await?.is_none() {
        return Err(ApiError::not_found("schedule"));
    }
    let runs = state.store.list_job_runs(id, clamp(query.limit)).await?;
    Ok(Json(json!({ "runs": runs })))
}

/// There is deliberately no field for `mutating_actions_require_approval`: they always do.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewSchedule {
    /// Replaces the schedule with this id, if there is one.
    id: Option<Uuid>,
    name: String,
    trigger: TriggerSpec,
    #[serde(default)]
    misfire_policy: MisfirePolicy,
    action: JobAction,
    #[serde(default = "yes")]
    enabled: bool,
    /// Lets the job use the cloud model, as far as the privacy policy permits it in the background.
    #[serde(default)]
    allow_cloud: bool,
}

const fn yes() -> bool {
    true
}

pub async fn save(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(body): ApiJson<NewSchedule>,
) -> Result<impl IntoResponse, ApiError> {
    if let JobAction::CustomPrompt { prompt, .. } = &body.action {
        if prompt.trim().is_empty() {
            return Err(ApiError::invalid("prompt must not be empty"));
        }
    }
    let name = valid_title(&body.name)?;
    let mut job = ScheduledJob::new(name, body.trigger, body.action, Utc::now());
    job.misfire_policy = body.misfire_policy;
    job.allow_cloud = body.allow_cloud;
    job.status.enabled = body.enabled;
    job.id = body.id.unwrap_or(job.id);

    to_completion(async move {
        let existing = state.store.get_scheduled_job(job.id).await?;
        let (status, outcome) = match &existing {
            Some(_) => (StatusCode::OK, "updated"),
            None => (StatusCode::CREATED, "created"),
        };
        if let Some(existing) = existing {
            job.created_at = existing.created_at;
        }
        let job = state
            .scheduler
            .schedule_job(job)
            .await
            .map_err(|err| match err {
                HeartbeatError::InvalidSchedule(_) => ApiError::invalid(err.to_string()),
                err => ApiError::internal(err),
            })?;
        let detail = json!({
            "schedule_id": job.id,
            "trigger": job.trigger,
            "enabled": job.status.enabled,
            "allow_cloud": job.allow_cloud,
        });
        let event = audit_event(actor, "schedule", outcome, detail);
        state.store.append_audit_event(&event).await?;
        Ok((status, Json(job)))
    })
    .await
}

pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        if !state.store.delete_scheduled_job(id).await? {
            return Err(ApiError::not_found("schedule"));
        }
        let detail = json!({ "schedule_id": id });
        let event = audit_event(actor, "schedule", "deleted", detail);
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({ "deleted": true })))
    })
    .await
}
