//! Recurring and one-shot jobs. Devices can only look at them and pause them: a job outlives the
//! revocation of the device that created it, so creating, changing, resuming and deleting stay on
//! this machine.
//!
//! Issue #101 (`ADR-062`): `notify`, `run_prompt` and `invoke_tool` actions are checked like the
//! chat tools check them (bounded text, an existing tool, never the `schedules` server), get the
//! anti-stampede misfire default of their kind unless one is given (`catch_up` is refused), and are
//! saved as `TrustedUser`: only the owner, on this machine, reaches `POST /schedules`. Saving over
//! an existing schedule never raises its trust or drops its creating turn's taint (review SF2): a
//! schedule from an approved untrusted proposal stays untrusted until it is deleted. At most
//! `MAX_ACTIVE_USER_SCHEDULES` of them are on at once (review N1), and a one-time schedule whose
//! time has passed is never switched on. Audit events carry ids, the kind and the trigger, never
//! the text or the tool arguments.

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use chrono::Utc;
use core_heartbeat::HeartbeatError;
use core_store::{AuditStore, ScheduledJobStore, SqliteStore};
use core_types::{JobAction, MisfirePolicy, ScheduledJob, TriggerSpec, TrustTaint};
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
    /// Defaults to the kind's own (`schedule_tools::default_misfire_policy`).
    misfire_policy: Option<MisfirePolicy>,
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
    let action = if body.action.is_user_action() {
        crate::schedule_tools::normalize_user_action(&state.mcp, body.action)
            .map_err(ApiError::invalid)?
    } else {
        body.action
    };
    let name = valid_title(&body.name)?;
    let misfire_policy = body
        .misfire_policy
        .unwrap_or_else(|| crate::schedule_tools::default_misfire_policy(&action));
    let mut job = ScheduledJob::new(name, body.trigger, action, Utc::now());
    job.misfire_policy = misfire_policy;
    job.allow_cloud = body.allow_cloud;
    job.status.enabled = body.enabled;
    job.id = body.id.unwrap_or(job.id);
    // Only the owner, on this machine, reaches this route: what they write is `TrustedUser`.
    job.created_trust = TrustTaint::TrustedUser;

    to_completion(async move {
        let existing = state.store.get_scheduled_job(job.id).await?;
        let (status, outcome) = match &existing {
            Some(_) => (StatusCode::OK, "updated"),
            None => (StatusCode::CREATED, "created"),
        };
        if let Some(existing) = &existing {
            job.created_at = existing.created_at;
            // Re-saving a schedule (renaming it, switching it on or off, even changing what it
            // does) is no endorsement of it: an approved proposal from untrusted content keeps its
            // trust, and every schedule keeps the taint of the turn that created it, so its calls
            // still wait for approval and stay where they may go (Issue #101 review SF2).
            job.created_trust = existing.created_trust.combine(job.created_trust);
            job.origin_domains.extend(existing.origin_domains.iter().copied());
            job.origin_local_only |= existing.origin_local_only;
        }
        let was_on = existing.as_ref().is_some_and(|e| e.status.enabled && e.action.is_user_action());
        if job.status.enabled && !was_on {
            // A built-in job saved with a passed `once` still runs once, now: that is how the
            // owner runs a maintenance job by hand. A user schedule would fire a stale action.
            let refuse_passed_once = job.action.is_user_action();
            may_switch_on(&state.store, &job, refuse_passed_once).await?;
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
            "kind": job.action.kind(),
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

/// `POST /schedules/:id/pause`: the schedule stops firing until it is resumed. Here and on paired
/// devices. Answers the schedule; `404` for an unknown id.
pub async fn pause(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    set_enabled(state, actor, id, false).await
}

/// `POST /schedules/:id/resume`: this machine only. A one-time schedule whose time has passed
/// cannot be resumed (`400`): it would fire at once.
pub async fn resume(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    set_enabled(state, actor, id, true).await
}

async fn set_enabled(
    state: AppState,
    actor: Actor,
    id: Uuid,
    enabled: bool,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let mut job = state
            .store
            .get_scheduled_job(id)
            .await?
            .ok_or_else(|| ApiError::not_found("schedule"))?;
        if enabled && !job.status.enabled {
            may_switch_on(&state.store, &job, true).await?;
        }
        job.status.enabled = enabled;
        let job = state
            .scheduler
            .schedule_job(job)
            .await
            .map_err(|err| match err {
                HeartbeatError::InvalidSchedule(_) => ApiError::invalid(err.to_string()),
                err => ApiError::internal(err),
            })?;
        let outcome = if enabled { "resumed" } else { "paused" };
        let detail = json!({ "schedule_id": id, "kind": job.action.kind() });
        let event = audit_event(actor, "schedule", outcome, detail);
        state.store.append_audit_event(&event).await?;
        Ok(Json(job))
    })
    .await
}

/// Whether `job` may be switched on (created on, resumed, or saved on): with
/// `refuse_passed_once`, not a one-time schedule whose time has passed, which would fire at once
/// (review SF2); and, for one of the user's own schedules, not past `MAX_ACTIVE_USER_SCHEDULES`
/// that are on already (review N1).
async fn may_switch_on(
    store: &SqliteStore,
    job: &ScheduledJob,
    refuse_passed_once: bool,
) -> Result<(), ApiError> {
    let passed_once = matches!(job.trigger, TriggerSpec::Once { run_at } if run_at <= Utc::now());
    if refuse_passed_once && passed_once {
        return Err(ApiError::invalid(
            "this one-time schedule's time has passed; create a new one",
        ));
    }
    if job.action.is_user_action() {
        let active = store
            .list_scheduled_jobs(true)
            .await?
            .iter()
            .filter(|other| other.id != job.id && other.action.is_user_action())
            .count();
        if active >= crate::schedule_tools::MAX_ACTIVE_USER_SCHEDULES {
            return Err(ApiError::invalid(format!(
                "there are already {} active schedules; pause or delete one first",
                crate::schedule_tools::MAX_ACTIVE_USER_SCHEDULES
            )));
        }
    }
    Ok(())
}
