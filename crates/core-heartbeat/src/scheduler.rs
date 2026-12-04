use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration, LocalResult, NaiveDate, TimeZone, Utc};
use chrono_tz::Tz;
use core_router::{Clock, SystemClock};
use core_store::{ApprovalStore, ScheduledJobStore};
use core_types::{
    ApprovalStatus, JobRun, JobRunOutcome, MisfirePolicy, PendingApproval, ScheduledJob,
    TriggerSpec, MIN_SCHEDULER_INTERVAL_SECS,
};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::error::{HeartbeatError, HeartbeatResult};
use crate::rules::{safe_duration_from_u64, MAX_SAFE_SECONDS};

/// Hard safety ceiling on `MisfirePolicy::CatchUp` runs per tick to prevent runaway loops.
pub const MAX_CATCHUP_RUNS_HARD_CAP: u32 = 1000;

/// Default TTL (1 hour) for `PendingApproval`s created by unattended scheduled jobs.
const DEFAULT_APPROVAL_TTL_SECS: u64 = 3600;

/// A mutating external action proposed by a scheduled job execution.
///
/// When `ScheduledJob::mutating_actions_require_approval` is `true`, `SchedulerEngine`
/// persists each proposed mutation as a `PendingApproval` in `ApprovalStore` so unattended
/// scheduler outputs never bypass the approval queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedMutation {
    pub tool_name: String,
    pub server_name: String,
    pub arguments_json: String,
    pub human_diff: String,
    pub ttl_secs: u64,
}

/// Output returned by a `JobExecutor` for a single scheduled job slot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobExecutionOutput {
    pub summary: Option<String>,
    pub proposed_mutations: Vec<ProposedMutation>,
}

/// Execution context passed to `JobExecutor::execute`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobExecutionContext {
    pub job_id: Uuid,
    pub scheduled_for: DateTime<Utc>,
    pub started_at: DateTime<Utc>,
    pub allow_cloud: bool,
    pub mutating_actions_require_approval: bool,
}

/// Pluggable executor invoked by `SchedulerEngine` when a `ScheduledJob` slot fires.
#[async_trait]
pub trait JobExecutor: Send + Sync {
    async fn execute(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
    ) -> HeartbeatResult<JobExecutionOutput>;
}

/// Summary of a single `SchedulerEngine::tick()` execution.
#[derive(Debug, Clone)]
pub struct SchedulerTickReport {
    pub tick_at: DateTime<Utc>,
    pub due_jobs_found: usize,
    pub runs_recorded: Vec<JobRun>,
    pub skipped_idle_jobs: Vec<Uuid>,
    pub errors: Vec<(Uuid, String)>,
}

/// Validates a `TriggerSpec` (minimum 60s intervals, valid wall-clock fields, valid IANA timezone).
pub fn validate_trigger(trigger: &TriggerSpec) -> HeartbeatResult<()> {
    match trigger {
        TriggerSpec::Interval { every_secs } => {
            if *every_secs < MIN_SCHEDULER_INTERVAL_SECS {
                return Err(HeartbeatError::InvalidSchedule(format!(
                    "interval must be at least {MIN_SCHEDULER_INTERVAL_SECS}s, got {every_secs}s"
                )));
            }
            if *every_secs > MAX_SAFE_SECONDS as u64 {
                return Err(HeartbeatError::InvalidSchedule(format!(
                    "interval {every_secs}s exceeds maximum safe duration ({MAX_SAFE_SECONDS}s)"
                )));
            }
            Ok(())
        }
        TriggerSpec::IdleMaintenance { min_interval_secs } => {
            if *min_interval_secs < MIN_SCHEDULER_INTERVAL_SECS {
                return Err(HeartbeatError::InvalidSchedule(format!(
                    "idle maintenance min_interval_secs must be at least {MIN_SCHEDULER_INTERVAL_SECS}s, got {min_interval_secs}s"
                )));
            }
            if *min_interval_secs > MAX_SAFE_SECONDS as u64 {
                return Err(HeartbeatError::InvalidSchedule(format!(
                    "idle maintenance min_interval_secs {min_interval_secs}s exceeds maximum safe duration ({MAX_SAFE_SECONDS}s)"
                )));
            }
            Ok(())
        }
        TriggerSpec::WallClock {
            hour,
            minute,
            weekdays,
            timezone,
        } => {
            if *hour > 23 {
                return Err(HeartbeatError::InvalidSchedule(format!(
                    "wall-clock hour must be 0..=23, got {hour}"
                )));
            }
            if *minute > 59 {
                return Err(HeartbeatError::InvalidSchedule(format!(
                    "wall-clock minute must be 0..=59, got {minute}"
                )));
            }
            for &dow in weekdays {
                if dow > 6 {
                    return Err(HeartbeatError::InvalidSchedule(format!(
                        "wall-clock weekday must be 0..=6 (Sun..Sat), got {dow}"
                    )));
                }
            }
            let _tz: Tz = timezone.parse().map_err(|err| {
                HeartbeatError::InvalidSchedule(format!(
                    "invalid IANA timezone '{timezone}': {err}"
                ))
            })?;
            Ok(())
        }
        TriggerSpec::Once { .. } => Ok(()),
    }
}

/// Computes the initial `next_run_at` when a job is first scheduled at `now`.
pub fn compute_initial_next_run(
    trigger: &TriggerSpec,
    now: DateTime<Utc>,
) -> HeartbeatResult<Option<DateTime<Utc>>> {
    validate_trigger(trigger)?;
    match trigger {
        TriggerSpec::Interval { every_secs } => {
            Ok(Some(now + safe_duration_from_u64(*every_secs)))
        }
        TriggerSpec::IdleMaintenance { min_interval_secs } => {
            Ok(Some(now + safe_duration_from_u64(*min_interval_secs)))
        }
        TriggerSpec::WallClock { .. } => Ok(Some(next_wall_clock_after(trigger, now)?)),
        TriggerSpec::Once { run_at } => Ok(Some(*run_at)),
    }
}

/// Computes the next `next_run_at` strictly after `now` once `scheduled_for` has been handled.
///
/// Returns `Ok(None)` for `TriggerSpec::Once` (which auto-disables after firing or skipping).
pub fn advance_next_run_after(
    trigger: &TriggerSpec,
    scheduled_for: DateTime<Utc>,
    now: DateTime<Utc>,
) -> HeartbeatResult<Option<DateTime<Utc>>> {
    validate_trigger(trigger)?;
    match trigger {
        TriggerSpec::Once { .. } => Ok(None),
        TriggerSpec::Interval { every_secs } => {
            let interval = safe_duration_from_u64(*every_secs);
            if now < scheduled_for {
                return Ok(Some(scheduled_for));
            }
            let elapsed_secs = now.signed_duration_since(scheduled_for).num_seconds().max(0) as u64;
            let steps = (elapsed_secs / *every_secs).saturating_add(1);
            let mut next = steps
                .checked_mul(*every_secs)
                .and_then(|s| i64::try_from(s).ok())
                .and_then(chrono::TimeDelta::try_seconds)
                .and_then(|d| scheduled_for.checked_add_signed(d))
                .unwrap_or_else(|| now + interval);
            while next <= now {
                next += interval;
            }
            Ok(Some(next))
        }
        TriggerSpec::WallClock { .. } => Ok(Some(next_wall_clock_after(trigger, now)?)),
        TriggerSpec::IdleMaintenance { min_interval_secs } => {
            Ok(Some(now + safe_duration_from_u64(*min_interval_secs)))
        }
    }
}

/// Computes the earliest UTC instant for a `TriggerSpec::WallClock` strictly greater than `after`,
/// honoring IANA timezone rules including DST spring-forward gaps and fall-back ambiguities.
pub fn next_wall_clock_after(
    trigger: &TriggerSpec,
    after: DateTime<Utc>,
) -> HeartbeatResult<DateTime<Utc>> {
    let TriggerSpec::WallClock {
        hour,
        minute,
        weekdays,
        timezone,
    } = trigger
    else {
        return Err(HeartbeatError::InvalidSchedule(
            "expected TriggerSpec::WallClock".to_owned(),
        ));
    };
    validate_trigger(trigger)?;

    let tz: Tz = timezone.parse().map_err(|err| {
        HeartbeatError::InvalidSchedule(format!("invalid IANA timezone '{timezone}': {err}"))
    })?;

    let local_after = after.with_timezone(&tz);
    let base_date = local_after.date_naive();

    // Check from one day before through 8 days after to safely handle all timezone offsets,
    // DST transitions, and weekday filters (at least one day in any 7-day window matches).
    for day_offset in -1_i64..=8_i64 {
        let Some(date) = base_date.checked_add_signed(Duration::days(day_offset)) else {
            continue;
        };
        let dow = date.weekday().num_days_from_sunday() as u8;
        if !weekdays.is_empty() && !weekdays.contains(&dow) {
            continue;
        }
        let candidate_utc = resolve_local_wall_clock(tz, date, *hour, *minute)?;
        if candidate_utc > after {
            return Ok(candidate_utc);
        }
    }

    Err(HeartbeatError::InvalidSchedule(format!(
        "could not compute next wall-clock occurrence for timezone '{timezone}'"
    )))
}

/// Resolves `(date, hour, minute)` in `tz` to a UTC `DateTime`:
/// - Unambiguous local time -> exact UTC instant.
/// - DST fall-back ambiguity -> earliest occurrence (fires once, never twice).
/// - DST spring-forward non-existent gap -> first valid local instant after the gap.
fn resolve_local_wall_clock(
    tz: Tz,
    date: NaiveDate,
    hour: u8,
    minute: u8,
) -> HeartbeatResult<DateTime<Utc>> {
    let naive = date
        .and_hms_opt(u32::from(hour), u32::from(minute), 0)
        .ok_or_else(|| {
            HeartbeatError::InvalidSchedule(format!(
                "invalid local time {date} {hour:02}:{minute:02}"
            ))
        })?;

    match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) => Ok(dt.with_timezone(&Utc)),
        LocalResult::Ambiguous(earliest, _latest) => Ok(earliest.with_timezone(&Utc)),
        LocalResult::None => {
            // Spring-forward gap: advance minute-by-minute to the first valid local instant.
            for extra_mins in 1_i64..=240_i64 {
                let probe = naive + Duration::minutes(extra_mins);
                match tz.from_local_datetime(&probe) {
                    LocalResult::Single(dt) => return Ok(dt.with_timezone(&Utc)),
                    LocalResult::Ambiguous(earliest, _) => return Ok(earliest.with_timezone(&Utc)),
                    LocalResult::None => continue,
                }
            }
            Err(HeartbeatError::InvalidSchedule(format!(
                "unable to resolve DST gap for {naive} in {tz}"
            )))
        }
    }
}

/// Collects up to `max_runs` due slot timestamps (`<= now`) in chronological order starting at
/// `scheduled_for`, without ever allocating an unbounded list.
fn collect_catchup_slots(
    trigger: &TriggerSpec,
    scheduled_for: DateTime<Utc>,
    now: DateTime<Utc>,
    max_runs: u32,
) -> HeartbeatResult<Vec<DateTime<Utc>>> {
    let cap = max_runs.min(MAX_CATCHUP_RUNS_HARD_CAP) as usize;
    if cap == 0 || scheduled_for > now {
        return Ok(Vec::new());
    }

    match trigger {
        TriggerSpec::Once { .. } | TriggerSpec::IdleMaintenance { .. } => Ok(vec![scheduled_for]),
        TriggerSpec::Interval { every_secs } => {
            let interval = safe_duration_from_u64(*every_secs);
            let elapsed_secs = now.signed_duration_since(scheduled_for).num_seconds().max(0) as u64;
            let total_due = (elapsed_secs / *every_secs).saturating_add(1);
            let count = (total_due.min(cap as u64)) as usize;
            let mut slots = Vec::with_capacity(count);
            let mut cursor = scheduled_for;
            for _ in 0..count {
                if cursor > now {
                    break;
                }
                slots.push(cursor);
                cursor += interval;
            }
            Ok(slots)
        }
        TriggerSpec::WallClock { .. } => {
            let mut slots = Vec::with_capacity(cap.min(16));
            let mut cursor = scheduled_for;
            while slots.len() < cap && cursor <= now {
                slots.push(cursor);
                cursor = next_wall_clock_after(trigger, cursor)?;
            }
            Ok(slots)
        }
    }
}

/// Local-first recurring & one-shot scheduler engine (`ADR-013`).
///
/// Features:
/// - Pluggable `Clock` for deterministic DST and laptop sleep/wake testing.
/// - Timezone/DST-safe `WallClock` scheduling via `chrono-tz`.
/// - Laptop sleep/wake `MisfirePolicy` (`CoalesceOnce`, `SkipIfStale`, `CatchUp`).
/// - Automatic one-shot (`Once`) disablement after firing or skipping stale.
/// - Mandatory unattended approval gate: any `ProposedMutation` from a job with
///   `mutating_actions_require_approval == true` is persisted to `ApprovalStore` and never
///   executed directly.
pub struct SchedulerEngine {
    jobs: Arc<dyn ScheduledJobStore>,
    approvals: Option<Arc<dyn ApprovalStore>>,
    executor: Arc<dyn JobExecutor>,
    clock: Arc<dyn Clock>,
    tick_lock: Mutex<()>,
}

impl SchedulerEngine {
    /// Creates a `SchedulerEngine` from trait objects and an explicit `Clock`.
    #[must_use]
    pub fn new(
        jobs: Arc<dyn ScheduledJobStore>,
        approvals: Option<Arc<dyn ApprovalStore>>,
        executor: Arc<dyn JobExecutor>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            jobs,
            approvals,
            executor,
            clock,
            tick_lock: Mutex::new(()),
        }
    }

    /// Convenience constructor wiring a combined store (such as `SqliteStore`) with `SystemClock`.
    #[must_use]
    pub fn with_store<S>(store: Arc<S>, executor: Arc<dyn JobExecutor>) -> Self
    where
        S: ScheduledJobStore + ApprovalStore + 'static,
    {
        Self::with_store_and_clock(store, executor, Arc::new(SystemClock))
    }

    /// Convenience constructor wiring a combined store with an explicit `Clock`.
    #[must_use]
    pub fn with_store_and_clock<S>(
        store: Arc<S>,
        executor: Arc<dyn JobExecutor>,
        clock: Arc<dyn Clock>,
    ) -> Self
    where
        S: ScheduledJobStore + ApprovalStore + 'static,
    {
        let jobs: Arc<dyn ScheduledJobStore> = store.clone();
        let approvals: Arc<dyn ApprovalStore> = store;
        Self::new(jobs, Some(approvals), executor, clock)
    }

    /// Validates `job.trigger`, computes an initial `next_run_at` if enabled and unset, and
    /// persists the `ScheduledJob`.
    pub async fn schedule_job(&self, mut job: ScheduledJob) -> HeartbeatResult<ScheduledJob> {
        validate_trigger(&job.trigger)?;
        let now = self.clock.now();
        if job.status.enabled && job.status.next_run_at.is_none() {
            job.status.next_run_at = compute_initial_next_run(&job.trigger, now)?;
        }
        job.updated_at = now;
        self.jobs.upsert_scheduled_job(&job).await?;
        Ok(job)
    }

    /// Runs a scheduler tick assuming the machine is active (`machine_is_idle = false`).
    pub async fn tick(&self) -> HeartbeatResult<SchedulerTickReport> {
        self.tick_with_idle(false).await
    }

    /// Runs a scheduler tick across all due jobs at `self.clock.now()`.
    ///
    /// `TriggerSpec::IdleMaintenance` jobs only execute when `machine_is_idle == true`.
    /// Per-job errors are isolated in `report.errors` so one failing job never aborts others.
    pub async fn tick_with_idle(&self, machine_is_idle: bool) -> HeartbeatResult<SchedulerTickReport> {
        let _guard = self.tick_lock.lock().await;
        let now = self.clock.now();
        let due_jobs = self.jobs.list_due_jobs(now).await?;
        let due_jobs_found = due_jobs.len();

        let mut runs_recorded = Vec::new();
        let mut skipped_idle_jobs = Vec::new();
        let mut errors = Vec::new();

        for mut job in due_jobs {
            if !job.status.enabled {
                continue;
            }
            let Some(scheduled_for) = job.status.next_run_at else {
                continue;
            };
            if scheduled_for > now {
                continue;
            }

            if matches!(job.trigger, TriggerSpec::IdleMaintenance { .. }) && !machine_is_idle {
                skipped_idle_jobs.push(job.id);
                continue;
            }

            if let Err(err) = validate_trigger(&job.trigger) {
                let run = JobRun {
                    id: Uuid::new_v4(),
                    job_id: job.id,
                    scheduled_for,
                    started_at: now,
                    finished_at: now,
                    outcome: JobRunOutcome::Failed,
                    summary: None,
                    error: Some(err.to_string()),
                    approval_ids: Vec::new(),
                };
                if let Err(store_err) = self.jobs.record_job_run(&run).await {
                    errors.push((job.id, store_err.to_string()));
                } else {
                    runs_recorded.push(run);
                }
                job.status.enabled = false;
                job.status.next_run_at = None;
                job.status.last_run_at = Some(now);
                job.status.last_outcome = Some(JobRunOutcome::Failed.as_str().to_owned());
                job.updated_at = now;
                if let Err(store_err) = self.jobs.upsert_scheduled_job(&job).await {
                    errors.push((job.id, store_err.to_string()));
                }
                errors.push((job.id, err.to_string()));
                continue;
            }

            match job.misfire_policy {
                MisfirePolicy::SkipIfStale { max_staleness_secs } => {
                    let staleness_secs =
                        now.signed_duration_since(scheduled_for).num_seconds().max(0) as u64;
                    if staleness_secs > max_staleness_secs {
                        let run = JobRun {
                            id: Uuid::new_v4(),
                            job_id: job.id,
                            scheduled_for,
                            started_at: now,
                            finished_at: now,
                            outcome: JobRunOutcome::SkippedStale,
                            summary: Some(format!(
                                "skipped stale by {staleness_secs}s (max {max_staleness_secs}s)"
                            )),
                            error: None,
                            approval_ids: Vec::new(),
                        };
                        if let Err(err) = self.jobs.record_job_run(&run).await {
                            errors.push((job.id, err.to_string()));
                        } else {
                            runs_recorded.push(run);
                        }
                        self.advance_and_persist_job(
                            &mut job,
                            scheduled_for,
                            now,
                            JobRunOutcome::SkippedStale,
                            &mut errors,
                        )
                        .await;
                        continue;
                    }

                    let outcome = self
                        .execute_single_slot(&job, scheduled_for, now, &mut runs_recorded, &mut errors)
                        .await;
                    self.advance_and_persist_job(&mut job, scheduled_for, now, outcome, &mut errors)
                        .await;
                }
                MisfirePolicy::CoalesceOnce => {
                    let outcome = self
                        .execute_single_slot(&job, scheduled_for, now, &mut runs_recorded, &mut errors)
                        .await;
                    self.advance_and_persist_job(&mut job, scheduled_for, now, outcome, &mut errors)
                        .await;
                }
                MisfirePolicy::CatchUp { max_catchup_runs } => {
                    let slots = match collect_catchup_slots(
                        &job.trigger,
                        scheduled_for,
                        now,
                        max_catchup_runs,
                    ) {
                        Ok(s) => s,
                        Err(err) => {
                            errors.push((job.id, err.to_string()));
                            continue;
                        }
                    };

                    let mut last_outcome = JobRunOutcome::Succeeded;
                    for slot in slots {
                        last_outcome = self
                            .execute_single_slot(&job, slot, now, &mut runs_recorded, &mut errors)
                            .await;
                    }
                    self.advance_and_persist_job(
                        &mut job,
                        scheduled_for,
                        now,
                        last_outcome,
                        &mut errors,
                    )
                    .await;
                }
            }
        }

        Ok(SchedulerTickReport {
            tick_at: now,
            due_jobs_found,
            runs_recorded,
            skipped_idle_jobs,
            errors,
        })
    }

    async fn execute_single_slot(
        &self,
        job: &ScheduledJob,
        scheduled_for: DateTime<Utc>,
        started_at: DateTime<Utc>,
        runs_recorded: &mut Vec<JobRun>,
        errors: &mut Vec<(Uuid, String)>,
    ) -> JobRunOutcome {
        let ctx = JobExecutionContext {
            job_id: job.id,
            scheduled_for,
            started_at,
            allow_cloud: job.allow_cloud,
            mutating_actions_require_approval: job.mutating_actions_require_approval,
        };

        let exec_result = self.executor.execute(job, &ctx).await;
        let finished_at = self.clock.now().max(started_at);

        let run = match exec_result {
            Ok(output) => {
                if !output.proposed_mutations.is_empty() && job.mutating_actions_require_approval {
                    match &self.approvals {
                        Some(approval_store) => {
                            let mut approval_ids = Vec::with_capacity(output.proposed_mutations.len());
                            let mut queue_error = None;
                            for mutation in output.proposed_mutations {
                                let ttl = if mutation.ttl_secs == 0 {
                                    DEFAULT_APPROVAL_TTL_SECS
                                } else {
                                    mutation.ttl_secs
                                };
                                let approval_id = Uuid::new_v4();
                                let approval = PendingApproval {
                                    id: approval_id,
                                    tool_name: mutation.tool_name,
                                    server_name: mutation.server_name,
                                    arguments_json: mutation.arguments_json,
                                    human_diff: mutation.human_diff,
                                    status: ApprovalStatus::Pending,
                                    requested_at: finished_at,
                                    decided_at: None,
                                    expires_at: finished_at + safe_duration_from_u64(ttl),
                                };
                                if let Err(err) = approval_store.create_approval(&approval).await {
                                    queue_error = Some(err.to_string());
                                    break;
                                }
                                approval_ids.push(approval_id);
                            }

                            if let Some(err_msg) = queue_error {
                                errors.push((job.id, err_msg.clone()));
                                JobRun {
                                    id: Uuid::new_v4(),
                                    job_id: job.id,
                                    scheduled_for,
                                    started_at,
                                    finished_at,
                                    outcome: JobRunOutcome::Failed,
                                    summary: output.summary,
                                    error: Some(format!(
                                        "failed to enqueue pending approval: {err_msg}"
                                    )),
                                    approval_ids,
                                }
                            } else {
                                JobRun {
                                    id: Uuid::new_v4(),
                                    job_id: job.id,
                                    scheduled_for,
                                    started_at,
                                    finished_at,
                                    outcome: JobRunOutcome::ApprovalQueued,
                                    summary: output.summary,
                                    error: None,
                                    approval_ids,
                                }
                            }
                        }
                        None => {
                            let msg = "unattended job proposed mutating actions but no ApprovalStore is configured".to_owned();
                            errors.push((job.id, msg.clone()));
                            JobRun {
                                id: Uuid::new_v4(),
                                job_id: job.id,
                                scheduled_for,
                                started_at,
                                finished_at,
                                outcome: JobRunOutcome::Failed,
                                summary: output.summary,
                                error: Some(msg),
                                approval_ids: Vec::new(),
                            }
                        }
                    }
                } else {
                    JobRun {
                        id: Uuid::new_v4(),
                        job_id: job.id,
                        scheduled_for,
                        started_at,
                        finished_at,
                        outcome: JobRunOutcome::Succeeded,
                        summary: output.summary,
                        error: None,
                        approval_ids: Vec::new(),
                    }
                }
            }
            Err(err) => {
                let msg = err.to_string();
                errors.push((job.id, msg.clone()));
                JobRun {
                    id: Uuid::new_v4(),
                    job_id: job.id,
                    scheduled_for,
                    started_at,
                    finished_at,
                    outcome: JobRunOutcome::Failed,
                    summary: None,
                    error: Some(msg),
                    approval_ids: Vec::new(),
                }
            }
        };

        let outcome = run.outcome;
        if let Err(err) = self.jobs.record_job_run(&run).await {
            errors.push((job.id, err.to_string()));
        } else {
            runs_recorded.push(run);
        }
        outcome
    }

    async fn advance_and_persist_job(
        &self,
        job: &mut ScheduledJob,
        scheduled_for: DateTime<Utc>,
        now: DateTime<Utc>,
        outcome: JobRunOutcome,
        errors: &mut Vec<(Uuid, String)>,
    ) {
        job.status.last_run_at = Some(now);
        job.status.last_outcome = Some(outcome.as_str().to_owned());
        job.updated_at = now;

        match advance_next_run_after(&job.trigger, scheduled_for, now) {
            Ok(Some(next)) => {
                job.status.next_run_at = Some(next);
            }
            Ok(None) => {
                // One-shot jobs auto-disable after firing or skipping stale.
                job.status.enabled = false;
                job.status.next_run_at = None;
            }
            Err(err) => {
                errors.push((job.id, err.to_string()));
                job.status.enabled = false;
                job.status.next_run_at = None;
            }
        }

        if let Err(err) = self.jobs.upsert_scheduled_job(job).await {
            errors.push((job.id, err.to_string()));
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn validates_minimum_interval_and_wall_clock_bounds() {
        assert!(validate_trigger(&TriggerSpec::Interval { every_secs: 59 }).is_err());
        assert!(validate_trigger(&TriggerSpec::Interval { every_secs: 60 }).is_ok());
        assert!(validate_trigger(&TriggerSpec::IdleMaintenance { min_interval_secs: 30 }).is_err());
        assert!(validate_trigger(&TriggerSpec::IdleMaintenance { min_interval_secs: 60 }).is_ok());

        assert!(validate_trigger(&TriggerSpec::WallClock {
            hour: 24,
            minute: 0,
            weekdays: vec![],
            timezone: "UTC".to_owned(),
        })
        .is_err());
        assert!(validate_trigger(&TriggerSpec::WallClock {
            hour: 8,
            minute: 60,
            weekdays: vec![],
            timezone: "UTC".to_owned(),
        })
        .is_err());
        assert!(validate_trigger(&TriggerSpec::WallClock {
            hour: 8,
            minute: 0,
            weekdays: vec![7],
            timezone: "UTC".to_owned(),
        })
        .is_err());
        assert!(validate_trigger(&TriggerSpec::WallClock {
            hour: 8,
            minute: 0,
            weekdays: vec![1, 3, 5],
            timezone: "Mars/Olympus_Mons".to_owned(),
        })
        .is_err());
        assert!(validate_trigger(&TriggerSpec::WallClock {
            hour: 8,
            minute: 0,
            weekdays: vec![1, 3, 5],
            timezone: "America/Chicago".to_owned(),
        })
        .is_ok());
    }

    #[test]
    fn wall_clock_dst_spring_forward_and_fall_back_america_chicago() {
        let trigger = TriggerSpec::WallClock {
            hour: 8,
            minute: 0,
            weekdays: vec![],
            timezone: "America/Chicago".to_owned(),
        };

        // 2026-03-07 08:00 CST (UTC-6) = 2026-03-07T14:00:00Z
        let before_spring = Utc.with_ymd_and_hms(2026, 3, 7, 13, 0, 0).unwrap();
        let mar_7 = next_wall_clock_after(&trigger, before_spring).expect("mar 7");
        assert_eq!(mar_7, Utc.with_ymd_and_hms(2026, 3, 7, 14, 0, 0).unwrap());

        // 2026-03-08 is US spring-forward (CST -06:00 -> CDT -05:00 at 02:00 local).
        // 08:00 AM local MUST shift to 13:00:00Z (23h after mar_7).
        let mar_8 = next_wall_clock_after(&trigger, mar_7).expect("mar 8");
        assert_eq!(mar_8, Utc.with_ymd_and_hms(2026, 3, 8, 13, 0, 0).unwrap());
        assert_eq!(mar_8.signed_duration_since(mar_7), Duration::hours(23));

        // 2026-10-31 08:00 CDT (UTC-5) = 2026-10-31T13:00:00Z
        let before_fall = Utc.with_ymd_and_hms(2026, 10, 31, 12, 0, 0).unwrap();
        let oct_31 = next_wall_clock_after(&trigger, before_fall).expect("oct 31");
        assert_eq!(oct_31, Utc.with_ymd_and_hms(2026, 10, 31, 13, 0, 0).unwrap());

        // 2026-11-01 is US fall-back (CDT -05:00 -> CST -06:00 at 02:00 local).
        // 08:00 AM local MUST shift back to 14:00:00Z (25h after oct_31).
        let nov_1 = next_wall_clock_after(&trigger, oct_31).expect("nov 1");
        assert_eq!(nov_1, Utc.with_ymd_and_hms(2026, 11, 1, 14, 0, 0).unwrap());
        assert_eq!(nov_1.signed_duration_since(oct_31), Duration::hours(25));
    }

    #[test]
    fn wall_clock_dst_spring_forward_gap_advances_to_first_valid_instant() {
        // 02:30 AM does not exist on 2026-03-08 in America/Chicago (clocks jump 02:00 -> 03:00 CDT).
        let trigger = TriggerSpec::WallClock {
            hour: 2,
            minute: 30,
            weekdays: vec![],
            timezone: "America/Chicago".to_owned(),
        };
        let after = Utc.with_ymd_and_hms(2026, 3, 8, 7, 0, 0).unwrap(); // 01:00 CST
        let next = next_wall_clock_after(&trigger, after).expect("dst gap resolution");
        // 03:00 CDT = 08:00 UTC
        assert_eq!(next, Utc.with_ymd_and_hms(2026, 3, 8, 8, 0, 0).unwrap());
    }
}
