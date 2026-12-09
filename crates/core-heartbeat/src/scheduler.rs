use std::fmt;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration, LocalResult, NaiveDate, TimeZone, Utc};
use chrono_tz::Tz;
use core_router::{Clock, SystemClock};
use core_store::{ApprovalStore, ScheduledJobStore, StoreError};
use core_types::{
    ApprovalStatus, JobRun, JobRunOutcome, MisfirePolicy, PendingApproval, ScheduledJob,
    TriggerSpec, MAX_SCHEDULER_YEAR, MIN_SCHEDULER_INTERVAL_SECS, MIN_SCHEDULER_YEAR,
};
use tokio::sync::{Mutex, Notify};
use uuid::Uuid;

use crate::error::{HeartbeatError, HeartbeatResult};
use crate::rules::{safe_duration_from_u64, MAX_SAFE_SECONDS};

/// Hard safety ceiling on `MisfirePolicy::CatchUp` runs per tick to prevent runaway loops.
pub const MAX_CATCHUP_RUNS_HARD_CAP: u32 = 50;

/// Default per-run executor timeout (5 minutes).
pub const DEFAULT_RUN_TIMEOUT_SECS: u64 = 300;

/// Default TTL (1 hour) for `PendingApproval`s created by unattended scheduled jobs.
const DEFAULT_APPROVAL_TTL_SECS: u64 = 3600;

/// A mutating external action proposed by a scheduled job execution.
///
/// Unattended scheduler runs never execute mutations directly; `SchedulerEngine` always persists
/// each proposed mutation as a `PendingApproval` in `ApprovalStore` (`ADR-013`).
#[derive(Clone, PartialEq, Eq)]
pub struct ProposedMutation {
    pub tool_name: String,
    pub server_name: String,
    pub arguments_json: String,
    pub human_diff: String,
    pub ttl_secs: u64,
}

impl fmt::Debug for ProposedMutation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProposedMutation")
            .field("tool_name", &self.tool_name)
            .field("server_name", &self.server_name)
            .field("arguments_json", &"[REDACTED]")
            .field("human_diff", &"[REDACTED]")
            .field("ttl_secs", &self.ttl_secs)
            .finish()
    }
}

/// Aborts a spawned task when dropped. Aborting a finished task does nothing.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Output returned by a `JobExecutor` for a single scheduled job slot.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct JobExecutionOutput {
    pub summary: Option<String>,
    pub proposed_mutations: Vec<ProposedMutation>,
    /// Issue #101 (`ADR-062`): approvals the executor already queued itself through the MCP
    /// gate (`McpHost::invoke_scheduled`), which binds them to the call's provenance and server.
    /// Recorded on the run like the approvals of `proposed_mutations`.
    pub queued_approval_ids: Vec<Uuid>,
}

impl fmt::Debug for JobExecutionOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobExecutionOutput")
            .field("summary", &self.summary.as_ref().map(|_| "[REDACTED]"))
            .field("proposed_mutations", &self.proposed_mutations)
            .field("queued_approval_ids", &self.queued_approval_ids)
            .finish()
    }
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
#[derive(Clone)]
pub struct SchedulerTickReport {
    pub tick_at: DateTime<Utc>,
    pub due_jobs_found: usize,
    pub runs_recorded: Vec<JobRun>,
    pub skipped_idle_jobs: Vec<Uuid>,
    pub errors: Vec<(Uuid, String)>,
}

impl fmt::Debug for SchedulerTickReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_errors: Vec<(Uuid, &str)> =
            self.errors.iter().map(|(id, _)| (*id, "[REDACTED]")).collect();
        f.debug_struct("SchedulerTickReport")
            .field("tick_at", &self.tick_at)
            .field("due_jobs_found", &self.due_jobs_found)
            .field("runs_recorded", &self.runs_recorded)
            .field("skipped_idle_jobs", &self.skipped_idle_jobs)
            .field("errors", &redacted_errors)
            .finish()
    }
}

/// Validates that a timestamp lies within the supported 4-digit RFC-3339 year range (`1970..=9999`)
/// so lexicographical SQLite timestamp comparisons remain exact.
pub fn validate_timestamp(ts: DateTime<Utc>, field: &str) -> HeartbeatResult<()> {
    let year = ts.year();
    if !(MIN_SCHEDULER_YEAR..=MAX_SCHEDULER_YEAR).contains(&year) {
        return Err(HeartbeatError::InvalidSchedule(format!(
            "{field} year {year} is outside supported 4-digit RFC-3339 range {MIN_SCHEDULER_YEAR}..={MAX_SCHEDULER_YEAR}"
        )));
    }
    Ok(())
}

/// Validates a `MisfirePolicy` (rejects `CatchUp { max_catchup_runs: 0 }`).
pub fn validate_misfire_policy(policy: MisfirePolicy) -> HeartbeatResult<()> {
    if let MisfirePolicy::CatchUp { max_catchup_runs } = policy {
        if max_catchup_runs == 0 {
            return Err(HeartbeatError::InvalidSchedule(
                "catch_up max_catchup_runs must be at least 1".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Issue #101 (`ADR-062`): the scheduler's user actions (`Notify`, `RunPrompt`, `InvokeTool`)
/// never replay missed slots. After a sleep they fire at most once (`CoalesceOnce`) or not at all
/// (`SkipIfStale`), so a laptop that wakes after a week never toggles a light or raises a
/// reminder twenty times in a row. `CatchUp` is refused for them.
pub fn validate_job_policy(job: &ScheduledJob) -> HeartbeatResult<()> {
    validate_misfire_policy(job.misfire_policy)?;
    if job.action.is_user_action() && matches!(job.misfire_policy, MisfirePolicy::CatchUp { .. }) {
        return Err(HeartbeatError::InvalidSchedule(format!(
            "a {} schedule fires at most once after missed slots; use coalesce_once or skip_if_stale",
            job.action.kind()
        )));
    }
    Ok(())
}

/// Validates a `TriggerSpec` (minimum 60s intervals, valid wall-clock fields, valid IANA timezone,
/// and 4-digit RFC-3339 year bounds).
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
        TriggerSpec::Once { run_at } => validate_timestamp(*run_at, "once.run_at"),
    }
}

/// Computes the initial `next_run_at` when a job is first scheduled at `now`.
pub fn compute_initial_next_run(
    trigger: &TriggerSpec,
    now: DateTime<Utc>,
) -> HeartbeatResult<Option<DateTime<Utc>>> {
    validate_trigger(trigger)?;
    validate_timestamp(now, "clock.now")?;
    let next = match trigger {
        TriggerSpec::Interval { every_secs } => now + safe_duration_from_u64(*every_secs),
        TriggerSpec::IdleMaintenance { min_interval_secs } => {
            now + safe_duration_from_u64(*min_interval_secs)
        }
        TriggerSpec::WallClock { .. } => next_wall_clock_after(trigger, now)?,
        TriggerSpec::Once { run_at } => *run_at,
    };
    validate_timestamp(next, "next_run_at")?;
    Ok(Some(next))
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
    validate_timestamp(now, "clock.now")?;
    let next = match trigger {
        TriggerSpec::Once { .. } => return Ok(None),
        TriggerSpec::Interval { every_secs } => {
            let interval = safe_duration_from_u64(*every_secs);
            if now < scheduled_for {
                scheduled_for
            } else {
                let elapsed_secs =
                    now.signed_duration_since(scheduled_for).num_seconds().max(0) as u64;
                let steps = (elapsed_secs / *every_secs).saturating_add(1);
                let mut candidate = steps
                    .checked_mul(*every_secs)
                    .and_then(|s| i64::try_from(s).ok())
                    .and_then(chrono::TimeDelta::try_seconds)
                    .and_then(|d| scheduled_for.checked_add_signed(d))
                    .unwrap_or_else(|| now + interval);
                while candidate <= now {
                    candidate += interval;
                }
                candidate
            }
        }
        TriggerSpec::WallClock { .. } => next_wall_clock_after(trigger, now)?,
        TriggerSpec::IdleMaintenance { min_interval_secs } => {
            now + safe_duration_from_u64(*min_interval_secs)
        }
    };
    validate_timestamp(next, "next_run_at")?;
    Ok(Some(next))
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
    validate_timestamp(after, "after")?;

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
            validate_timestamp(candidate_utc, "next_run_at")?;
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
/// - Atomic claim-before-execute slot reservation and narrow outcome-only write-back so user
///   edits, disables, deletions, cloud revocations, panics, timeouts, or concurrent engines never
///   double-fire or clobber live job configuration.
/// - Mandatory unattended approval gate: all `ProposedMutation`s are always persisted to
///   `ApprovalStore` (`pending_approvals`), failing closed if no `ApprovalStore` is configured.
pub struct SchedulerEngine {
    jobs: Arc<dyn ScheduledJobStore>,
    approvals: Option<Arc<dyn ApprovalStore>>,
    executor: Arc<dyn JobExecutor>,
    clock: Arc<dyn Clock>,
    run_timeout: StdDuration,
    tick_lock: Mutex<()>,
    /// Issue #101: woken whenever a job is saved, so the daemon's loop re-reads the next due time
    /// at once instead of finishing a sleep computed before the change.
    wake: Arc<Notify>,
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
            run_timeout: StdDuration::from_secs(DEFAULT_RUN_TIMEOUT_SECS),
            tick_lock: Mutex::new(()),
            wake: Arc::new(Notify::new()),
        }
    }

    /// Issue #101: notified each time [`Self::schedule_job`] saved a job (a new reminder, a
    /// paused or resumed schedule). The daemon's loop waits on it next to its sleep.
    #[must_use]
    pub fn wake_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.wake)
    }

    /// Issue #101: the earliest `next_run_at` of any enabled job (`None`: nothing scheduled, or a
    /// store without the query), so the loop can sleep until it.
    pub async fn next_due_at(&self) -> HeartbeatResult<Option<DateTime<Utc>>> {
        Ok(self.jobs.next_scheduled_run_at().await?)
    }

    /// Overrides the per-run executor timeout (defaults to `DEFAULT_RUN_TIMEOUT_SECS`).
    #[must_use]
    pub fn with_run_timeout(mut self, timeout: StdDuration) -> Self {
        self.run_timeout = timeout;
        self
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

    /// Validates `job.trigger`, `job.misfire_policy`, and timestamps; recomputes `next_run_at`
    /// when enabled and `next_run_at` is `None`, the trigger changed, or the job transitioned from
    /// disabled to enabled; and persists the `ScheduledJob`.
    pub async fn schedule_job(&self, mut job: ScheduledJob) -> HeartbeatResult<ScheduledJob> {
        validate_trigger(&job.trigger)?;
        validate_job_policy(&job)?;
        if let Some(next_run) = job.status.next_run_at {
            validate_timestamp(next_run, "status.next_run_at")?;
        }

        let now = self.clock.now();
        validate_timestamp(now, "clock.now")?;

        let existing = self.jobs.get_scheduled_job(job.id).await?;
        let trigger_changed = existing
            .as_ref()
            .is_some_and(|prev| prev.trigger != job.trigger);
        let re_enabled = existing
            .as_ref()
            .is_some_and(|prev| !prev.status.enabled && job.status.enabled);

        if let Some(prev) = existing.as_ref() {
            // Preserve scheduler-owned runtime history so stale client snapshots never clobber it.
            job.status.last_run_at = prev.status.last_run_at;
            job.status.last_outcome = prev.status.last_outcome.clone();
            if !trigger_changed && !re_enabled {
                job.status.next_run_at = prev.status.next_run_at;
            }
        }

        if job.status.enabled && (job.status.next_run_at.is_none() || trigger_changed || re_enabled)
        {
            job.status.next_run_at = compute_initial_next_run(&job.trigger, now)?;
        }
        job.updated_at = now;
        self.jobs.upsert_scheduled_job(&job).await?;
        self.wake.notify_one();
        Ok(job)
    }

    /// Runs a scheduler tick assuming the machine is active (`machine_is_idle = false`).
    pub async fn tick(&self) -> HeartbeatResult<SchedulerTickReport> {
        self.tick_with_idle(false).await
    }

    /// Runs a scheduler tick across all due jobs.
    ///
    /// - Fetches only due job IDs first, then re-reads each job live immediately before execution
    ///   with a fresh `clock.now()` so concurrent edits, disables, cloud revocations, deletions,
    ///   and corrupt rows are isolated per job.
    /// - Atomically claims each due slot via `claim_scheduled_job_slot` BEFORE invoking the
    ///   executor, and writes back only narrow `last_run_at` / `last_outcome` status afterwards.
    /// - Wraps each executor call with per-run timeout and panic containment so a misbehaving
    ///   executor never blocks remaining due jobs.
    pub async fn tick_with_idle(
        &self,
        machine_is_idle: bool,
    ) -> HeartbeatResult<SchedulerTickReport> {
        let _guard = self.tick_lock.lock().await;
        let tick_start = self.clock.now();
        let due_ids = self.jobs.list_due_job_ids(tick_start).await?;
        let due_jobs_found = due_ids.len();

        let mut runs_recorded = Vec::new();
        let mut skipped_idle_jobs = Vec::new();
        let mut errors = Vec::new();

        for job_id in due_ids {
            let now = self.clock.now();

            // Re-read the live job right before running it so edits/disables/deletes made while
            // earlier jobs ran take effect immediately, and corrupt rows are isolated per job_id.
            let job = match self.jobs.get_scheduled_job(job_id).await {
                Ok(Some(job)) => job,
                Ok(None) => continue,
                Err(err) => {
                    errors.push((job_id, err.to_string()));
                    continue;
                }
            };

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

            if let Err(err) =
                validate_trigger(&job.trigger).and_then(|()| validate_job_policy(&job))
            {
                let claimed = match self
                    .jobs
                    .claim_scheduled_job_slot(job.id, scheduled_for, None, true, now)
                    .await
                {
                    Ok(claimed) => claimed,
                    Err(store_err) => {
                        errors.push((job.id, store_err.to_string()));
                        false
                    }
                };
                if claimed {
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
                    self.persist_outcome_and_run(&run, &mut runs_recorded, &mut errors)
                        .await;
                }
                errors.push((job.id, err.to_string()));
                continue;
            }

            let claimed_next_run = match advance_next_run_after(&job.trigger, scheduled_for, now) {
                Ok(next) => next,
                Err(err) => {
                    errors.push((job.id, err.to_string()));
                    continue;
                }
            };
            let disable_after_claim = claimed_next_run.is_none();

            // Claim BEFORE execute so panics, timeouts, crashes, or concurrent engines never
            // double-fire the same slot and user edits are never overwritten by stale snapshots.
            let claimed = match self
                .jobs
                .claim_scheduled_job_slot(
                    job.id,
                    scheduled_for,
                    claimed_next_run,
                    disable_after_claim,
                    now,
                )
                .await
            {
                Ok(true) => true,
                Ok(false) => false,
                Err(err) => {
                    errors.push((job.id, err.to_string()));
                    false
                }
            };
            if !claimed {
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
                        self.persist_outcome_and_run(&run, &mut runs_recorded, &mut errors)
                            .await;
                        continue;
                    }

                    let _still_exists = self
                        .execute_single_slot(
                            &job,
                            scheduled_for,
                            now,
                            &mut runs_recorded,
                            &mut errors,
                        )
                        .await;
                    self.advance_past_post_run_clock(&job, scheduled_for, claimed_next_run, &mut errors)
                        .await;
                }
                MisfirePolicy::CoalesceOnce => {
                    let _still_exists = self
                        .execute_single_slot(
                            &job,
                            scheduled_for,
                            now,
                            &mut runs_recorded,
                            &mut errors,
                        )
                        .await;
                    self.advance_past_post_run_clock(&job, scheduled_for, claimed_next_run, &mut errors)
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

                    for slot in slots {
                        // Re-read the live job before each CatchUp slot so mid-catchup disables,
                        // deletions, trigger edits, or allow_cloud revocations take effect immediately.
                        let live = match self.jobs.get_scheduled_job(job.id).await {
                            Ok(Some(live)) => live,
                            Ok(None) => break,
                            Err(err) => {
                                errors.push((job.id, err.to_string()));
                                break;
                            }
                        };
                        if (!disable_after_claim && !live.status.enabled)
                            || live.trigger != job.trigger
                        {
                            break;
                        }

                        let slot_now = self.clock.now();
                        let still_exists = self
                            .execute_single_slot(
                                &live,
                                slot,
                                slot_now,
                                &mut runs_recorded,
                                &mut errors,
                            )
                            .await;
                        if !still_exists {
                            break;
                        }
                    }
                    self.advance_past_post_run_clock(&job, scheduled_for, claimed_next_run, &mut errors)
                        .await;
                }
            }
        }

        Ok(SchedulerTickReport {
            tick_at: tick_start,
            due_jobs_found,
            runs_recorded,
            skipped_idle_jobs,
            errors,
        })
    }

    /// If a long-running execution pushed `clock.now()` past `claimed_next_run`, performs a
    /// narrow CAS advance strictly into the future without overwriting concurrent user edits.
    async fn advance_past_post_run_clock(
        &self,
        job: &ScheduledJob,
        scheduled_for: DateTime<Utc>,
        claimed_next_run: Option<DateTime<Utc>>,
        errors: &mut Vec<(Uuid, String)>,
    ) {
        let Some(expected_next) = claimed_next_run else {
            return;
        };
        let post_run_now = self.clock.now();
        if expected_next > post_run_now {
            return;
        }
        match advance_next_run_after(&job.trigger, scheduled_for, post_run_now) {
            Ok(refreshed_next) => {
                if let Err(err) = self
                    .jobs
                    .claim_scheduled_job_slot(
                        job.id,
                        expected_next,
                        refreshed_next,
                        refreshed_next.is_none(),
                        post_run_now,
                    )
                    .await
                {
                    errors.push((job.id, err.to_string()));
                }
            }
            Err(err) => errors.push((job.id, err.to_string())),
        }
    }

    /// Executes a single slot inside a spawned task with timeout & panic containment, enforces
    /// the mandatory approval gate for any proposed mutations, and writes back narrow outcome +
    /// `JobRun` history. Returns `false` if the job was deleted mid-run.
    async fn execute_single_slot(
        &self,
        job: &ScheduledJob,
        scheduled_for: DateTime<Utc>,
        started_at: DateTime<Utc>,
        runs_recorded: &mut Vec<JobRun>,
        errors: &mut Vec<(Uuid, String)>,
    ) -> bool {
        let ctx = JobExecutionContext {
            job_id: job.id,
            scheduled_for,
            started_at,
            allow_cloud: job.allow_cloud,
            mutating_actions_require_approval: job.mutating_actions_require_approval,
        };

        let executor = Arc::clone(&self.executor);
        let job_owned = job.clone();
        let handle = tokio::spawn(async move { executor.execute(&job_owned, &ctx).await });
        let abort_handle = handle.abort_handle();
        // If this future is dropped (shutdown gave up waiting), the job must not go on alone.
        let _abort_on_drop = AbortOnDrop(abort_handle.clone());

        let exec_result: Result<HeartbeatResult<JobExecutionOutput>, String> =
            match tokio::time::timeout(self.run_timeout, handle).await {
                Ok(Ok(res)) => Ok(res),
                Ok(Err(join_err)) => {
                    if join_err.is_panic() {
                        Err("scheduled job executor panicked".to_owned())
                    } else {
                        Err(format!("scheduled job executor cancelled: {join_err}"))
                    }
                }
                Err(_) => {
                    abort_handle.abort();
                    let timeout_desc = if self.run_timeout.as_secs() == 0 {
                        format!("{}ms", self.run_timeout.as_millis())
                    } else {
                        format!("{}s", self.run_timeout.as_secs())
                    };
                    Err(format!(
                        "scheduled job executor timed out after {timeout_desc}"
                    ))
                }
            };

        let finished_at = self.clock.now().max(started_at);

        let run = match exec_result {
            Ok(Ok(output)) => {
                // ADR-013: Unattended mutations ALWAYS route through `pending_approvals` and
                // never execute directly or get silently dropped, regardless of job flags.
                let already_queued = output.queued_approval_ids;
                if !output.proposed_mutations.is_empty() {
                    match &self.approvals {
                        Some(approval_store) => {
                            let mut approval_ids = already_queued;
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
                                    // Job executors do not report taint, so it is unknown.
                                    provenance: None,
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
                                approval_ids: already_queued,
                            }
                        }
                    }
                } else {
                    // Issue #101: a call the gate itself queued for approval (`InvokeTool` of a
                    // tool that may not run unattended) is a queued run, not a silent success.
                    let outcome = if already_queued.is_empty() {
                        JobRunOutcome::Succeeded
                    } else {
                        JobRunOutcome::ApprovalQueued
                    };
                    JobRun {
                        id: Uuid::new_v4(),
                        job_id: job.id,
                        scheduled_for,
                        started_at,
                        finished_at,
                        outcome,
                        summary: output.summary,
                        error: None,
                        approval_ids: already_queued,
                    }
                }
            }
            Ok(Err(err)) => {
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
            Err(crash_or_timeout_msg) => {
                errors.push((job.id, crash_or_timeout_msg.clone()));
                JobRun {
                    id: Uuid::new_v4(),
                    job_id: job.id,
                    scheduled_for,
                    started_at,
                    finished_at,
                    outcome: JobRunOutcome::Failed,
                    summary: None,
                    error: Some(crash_or_timeout_msg),
                    approval_ids: Vec::new(),
                }
            }
        };

        self.persist_outcome_and_run(&run, runs_recorded, errors)
            .await
    }

    /// Updates narrow `last_run_at`/`last_outcome` on `scheduled_jobs` and inserts the `JobRun`
    /// only if the job still exists. Returns `false` if the job was deleted mid-run.
    async fn persist_outcome_and_run(
        &self,
        run: &JobRun,
        runs_recorded: &mut Vec<JobRun>,
        errors: &mut Vec<(Uuid, String)>,
    ) -> bool {
        let still_exists = match self
            .jobs
            .record_scheduled_job_outcome(
                run.job_id,
                run.finished_at,
                run.outcome.as_str(),
                run.finished_at,
            )
            .await
        {
            Ok(exists) => exists,
            Err(err) => {
                errors.push((run.job_id, err.to_string()));
                return false;
            }
        };

        if !still_exists {
            // Job was deleted mid-run; never re-insert it and skip FK-bound job_runs insert.
            return false;
        }

        match self.jobs.record_job_run(run).await {
            Ok(()) => {
                runs_recorded.push(run.clone());
                true
            }
            Err(StoreError::NotFound(_)) => {
                // Concurrent delete right between outcome update and run insert.
                false
            }
            Err(err) => {
                errors.push((run.job_id, err.to_string()));
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn validates_minimum_interval_wall_clock_misfire_and_year_bounds() {
        assert!(validate_trigger(&TriggerSpec::Interval { every_secs: 59 }).is_err());
        assert!(validate_trigger(&TriggerSpec::Interval { every_secs: 60 }).is_ok());
        assert!(validate_trigger(&TriggerSpec::IdleMaintenance { min_interval_secs: 30 }).is_err());
        assert!(validate_trigger(&TriggerSpec::IdleMaintenance { min_interval_secs: 60 }).is_ok());

        assert!(validate_misfire_policy(MisfirePolicy::CatchUp { max_catchup_runs: 0 }).is_err());
        assert!(validate_misfire_policy(MisfirePolicy::CatchUp { max_catchup_runs: 1 }).is_ok());
        assert_eq!(MAX_CATCHUP_RUNS_HARD_CAP, 50);

        // Year bounds: reject year 10000, MIN_UTC, MAX_UTC, and pre-1970
        let y10000 = Utc.with_ymd_and_hms(10_000, 1, 1, 0, 0, 0).unwrap();
        let y1969 = Utc.with_ymd_and_hms(1969, 12, 31, 23, 59, 59).unwrap();
        let y1970 = Utc.with_ymd_and_hms(1970, 1, 1, 0, 0, 0).unwrap();
        let y9999 = Utc.with_ymd_and_hms(9999, 12, 31, 23, 59, 59).unwrap();
        assert!(validate_trigger(&TriggerSpec::Once { run_at: y10000 }).is_err());
        assert!(validate_trigger(&TriggerSpec::Once {
            run_at: DateTime::<Utc>::MIN_UTC
        })
        .is_err());
        assert!(validate_trigger(&TriggerSpec::Once {
            run_at: DateTime::<Utc>::MAX_UTC
        })
        .is_err());
        assert!(validate_trigger(&TriggerSpec::Once { run_at: y1969 }).is_err());
        assert!(validate_trigger(&TriggerSpec::Once { run_at: y1970 }).is_ok());
        assert!(validate_trigger(&TriggerSpec::Once { run_at: y9999 }).is_ok());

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

    #[test]
    fn scheduler_types_redact_sensitive_fields_in_debug() {
        let sentinel = "SECRET_SCHEDULER_DEBUG_SENTINEL_991";
        let mutation = ProposedMutation {
            tool_name: "send_mail".to_owned(),
            server_name: "mail-mcp".to_owned(),
            arguments_json: format!("{{\"body\":\"{sentinel}\"}}"),
            human_diff: format!("Send {sentinel}"),
            ttl_secs: 3600,
        };
        let mut_dbg = format!("{mutation:?}");
        assert!(!mut_dbg.contains(sentinel));

        let output = JobExecutionOutput {
            summary: Some(format!("Summary {sentinel}")),
            proposed_mutations: vec![mutation],
            queued_approval_ids: Vec::new(),
        };
        let out_dbg = format!("{output:?}");
        assert!(!out_dbg.contains(sentinel));

        let report = SchedulerTickReport {
            tick_at: Utc::now(),
            due_jobs_found: 1,
            runs_recorded: vec![JobRun {
                id: Uuid::new_v4(),
                job_id: Uuid::new_v4(),
                scheduled_for: Utc::now(),
                started_at: Utc::now(),
                finished_at: Utc::now(),
                outcome: JobRunOutcome::Failed,
                summary: Some(sentinel.to_owned()),
                error: Some(sentinel.to_owned()),
                approval_ids: vec![],
            }],
            skipped_idle_jobs: vec![],
            errors: vec![(Uuid::new_v4(), format!("Error containing {sentinel}"))],
        };
        let rep_dbg = format!("{report:?}");
        assert!(!rep_dbg.contains(sentinel));
    }

    /// Issue #101 test helpers: a clock the test moves, and an executor that counts its runs.
    struct StepClock(std::sync::Mutex<DateTime<Utc>>);

    impl Clock for StepClock {
        fn now(&self) -> DateTime<Utc> {
            *self.0.lock().expect("clock")
        }
    }

    impl StepClock {
        fn set(&self, at: DateTime<Utc>) {
            *self.0.lock().expect("clock") = at;
        }
    }

    #[derive(Default)]
    struct CountingExecutor(std::sync::Mutex<Vec<DateTime<Utc>>>);

    #[async_trait]
    impl JobExecutor for CountingExecutor {
        async fn execute(
            &self,
            _job: &ScheduledJob,
            ctx: &JobExecutionContext,
        ) -> HeartbeatResult<JobExecutionOutput> {
            self.0.lock().expect("runs").push(ctx.scheduled_for);
            Ok(JobExecutionOutput::default())
        }
    }

    fn engine(
        start: DateTime<Utc>,
    ) -> (
        SchedulerEngine,
        Arc<StepClock>,
        Arc<CountingExecutor>,
        Arc<core_store::SqliteStore>,
    ) {
        let store = Arc::new(
            core_store::SqliteStore::open_in_memory(core_store::StoreKey::from_bytes([9; 32]))
                .expect("store"),
        );
        let clock = Arc::new(StepClock(std::sync::Mutex::new(start)));
        let executor = Arc::new(CountingExecutor::default());
        let engine = SchedulerEngine::with_store_and_clock(
            Arc::clone(&store),
            Arc::clone(&executor) as _,
            Arc::clone(&clock) as _,
        );
        (engine, clock, executor, store)
    }

    fn notify(message: &str) -> core_types::JobAction {
        core_types::JobAction::Notify {
            message: message.to_owned(),
            task_id: None,
        }
    }

    /// Issue #101: a one-shot `Notify` fires once and disables itself; a later tick, or the same
    /// tick repeated, never fires it again.
    #[tokio::test]
    async fn one_shot_notify_fires_once_and_disables_itself() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 8, 17, 0, 0).unwrap();
        let (engine, clock, executor, store) = engine(t0);
        let run_at = t0 + Duration::minutes(45);
        let job = engine
            .schedule_job(ScheduledJob::new(
                "Dentist",
                TriggerSpec::Once { run_at },
                notify("Call the dentist"),
                t0,
            ))
            .await
            .expect("schedule");
        assert_eq!(job.status.next_run_at, Some(run_at));

        clock.set(run_at - Duration::seconds(1));
        assert!(engine.tick().await.expect("tick").runs_recorded.is_empty());
        clock.set(run_at + Duration::seconds(5));
        assert_eq!(engine.tick().await.expect("tick").runs_recorded.len(), 1);
        for later in [10, 3600, 86_400] {
            clock.set(run_at + Duration::seconds(later));
            assert!(engine.tick().await.expect("tick").runs_recorded.is_empty());
        }
        assert_eq!(executor.0.lock().expect("runs").len(), 1);
        let stored = store.get_scheduled_job(job.id).await.expect("get").expect("row");
        assert!(!stored.status.enabled, "a fired one-shot is disabled");
        assert_eq!(stored.status.next_run_at, None);
    }

    /// Issue #101 anti-stampede: a nightly 22:00 light schedule whose machine slept for a week
    /// fires exactly once on wake, then is next due the coming night.
    #[tokio::test]
    async fn missed_recurring_slots_fire_at_most_once_after_a_week_asleep() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
        let (engine, clock, executor, _) = engine(t0);
        let trigger = TriggerSpec::WallClock {
            hour: 22,
            minute: 0,
            weekdays: Vec::new(),
            timezone: "America/Chicago".to_owned(),
        };
        let action = core_types::JobAction::InvokeTool {
            server_id: "hue".to_owned(),
            tool_name: "set_room_light".to_owned(),
            arguments_json: "{}".to_owned(),
        };
        let mut job = ScheduledJob::new("Lights", trigger, action, t0);
        job.misfire_policy = MisfirePolicy::SkipIfStale {
            max_staleness_secs: 7 * 86_400,
        };
        engine.schedule_job(job).await.expect("schedule");

        let woke = t0 + Duration::days(7);
        clock.set(woke);
        let report = engine.tick().await.expect("tick");
        assert_eq!(report.runs_recorded.len(), 1, "seven missed nights, one run");
        assert_eq!(engine.tick().await.expect("again").runs_recorded.len(), 0);
        assert_eq!(executor.0.lock().expect("runs").len(), 1);
        let next = engine.next_due_at().await.expect("next").expect("scheduled");
        assert!(next > woke && next <= woke + Duration::days(1), "{next}");
    }

    /// Issue #101: the user actions refuse `CatchUp` (which could replay up to 50 missed slots in
    /// a row), at save time and, for a row that got one anyway, at tick time. Fails without
    /// `validate_job_policy`: the 7-day sleep would run the light schedule seven times.
    #[tokio::test]
    async fn user_actions_refuse_catch_up_replays() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
        let (engine, clock, executor, store) = engine(t0);
        let mut job = ScheduledJob::new(
            "Lights",
            TriggerSpec::Interval { every_secs: 86_400 },
            notify("Lights"),
            t0,
        );
        job.misfire_policy = MisfirePolicy::CatchUp {
            max_catchup_runs: 20,
        };
        assert!(matches!(
            engine.schedule_job(job.clone()).await,
            Err(HeartbeatError::InvalidSchedule(_))
        ));
        // A row written past the engine (an older build, a hand edit) is not replayed either.
        job.status.next_run_at = Some(t0 + Duration::days(1));
        store.upsert_scheduled_job(&job).await.expect("raw upsert");
        clock.set(t0 + Duration::days(8));
        let report = engine.tick().await.expect("tick");
        assert!(executor.0.lock().expect("runs").is_empty(), "{report:?}");
        let legacy = ScheduledJob {
            action: core_types::JobAction::HeartbeatSweep,
            ..job
        };
        assert!(validate_job_policy(&legacy).is_ok(), "maintenance jobs keep CatchUp");
    }

    /// Issue #101: saving a job wakes the daemon's loop.
    #[tokio::test]
    async fn saving_a_job_wakes_the_loop() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 8, 17, 0, 0).unwrap();
        let (engine, _, _, _) = engine(t0);
        let wake = engine.wake_handle();
        let woken = wake.notified();
        tokio::pin!(woken);
        woken.as_mut().enable();
        engine
            .schedule_job(ScheduledJob::new(
                "Timer",
                TriggerSpec::Once {
                    run_at: t0 + Duration::minutes(20),
                },
                notify("Tea"),
                t0,
            ))
            .await
            .expect("schedule");
        tokio::time::timeout(StdDuration::from_secs(1), woken)
            .await
            .expect("woken");
    }
}
