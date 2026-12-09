use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, TimeZone, Utc};
use core_heartbeat::{
    wall_clock_jitter_secs, HeartbeatResult, JobExecutionContext, JobExecutionOutput, JobExecutor,
    ProposedMutation, SchedulerEngine,
};
use core_router::Clock;
use core_store::{ApprovalFilter, ApprovalStore, ScheduledJobStore, SqliteStore, StoreKey};
use core_types::{
    ApprovalStatus, DomainTag, JobAction, JobRunOutcome, MisfirePolicy, ScheduledJob, TriggerSpec,
};
use uuid::Uuid;

#[derive(Debug, Clone)]
struct ManualClock {
    now: Arc<Mutex<DateTime<Utc>>>,
}

impl ManualClock {
    fn new(start: DateTime<Utc>) -> Self {
        Self {
            now: Arc::new(Mutex::new(start)),
        }
    }

    fn set(&self, ts: DateTime<Utc>) {
        *self.now.lock().expect("clock lock") = ts;
    }

    fn advance(&self, delta: Duration) {
        let mut guard = self.now.lock().expect("clock lock");
        *guard += delta;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        *self.now.lock().expect("clock lock")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedInvocation {
    job_id: Uuid,
    scheduled_for: DateTime<Utc>,
    allow_cloud: bool,
    mutating_actions_require_approval: bool,
}

#[derive(Default)]
struct RecordingExecutor {
    invocations: Mutex<Vec<RecordedInvocation>>,
    mutations: Mutex<Vec<ProposedMutation>>,
}

impl RecordingExecutor {
    fn with_mutations(mutations: Vec<ProposedMutation>) -> Self {
        Self {
            invocations: Mutex::new(Vec::new()),
            mutations: Mutex::new(mutations),
        }
    }

    fn calls(&self) -> Vec<RecordedInvocation> {
        self.invocations.lock().expect("lock").clone()
    }
}

#[async_trait]
impl JobExecutor for RecordingExecutor {
    async fn execute(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
    ) -> HeartbeatResult<JobExecutionOutput> {
        self.invocations
            .lock()
            .expect("lock")
            .push(RecordedInvocation {
                job_id: job.id,
                scheduled_for: ctx.scheduled_for,
                allow_cloud: ctx.allow_cloud,
                mutating_actions_require_approval: ctx.mutating_actions_require_approval,
            });
        let proposed_mutations = self.mutations.lock().expect("lock").clone();
        Ok(JobExecutionOutput {
            summary: Some(format!("ran {}", job.name)),
            proposed_mutations,
            queued_approval_ids: Vec::new(),
            delivery_outcome: None,
        })
    }
}

#[tokio::test]
async fn laptop_sleep_wake_coalesce_once_runs_exactly_once_after_8h_sleep() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));
    let executor = Arc::new(RecordingExecutor::default());
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor.clone(), clock.clone());

    let job = ScheduledJob::new(
        "Hourly Heartbeat",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    assert_eq!(job.misfire_policy, MisfirePolicy::CoalesceOnce);
    let scheduled = engine.schedule_job(job).await.expect("schedule");
    assert_eq!(
        scheduled.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 6, 1, 11, 0, 0).unwrap())
    );

    // Laptop sleeps 8.5 hours past the 11:00 slot (wakes at 19:30 -> 8 missed hourly slots)
    let wake_at = Utc.with_ymd_and_hms(2026, 6, 1, 19, 30, 0).unwrap();
    clock.set(wake_at);

    let report = engine.tick().await.expect("tick");
    assert!(report.errors.is_empty());
    assert_eq!(report.runs_recorded.len(), 1);
    assert_eq!(report.runs_recorded[0].outcome, JobRunOutcome::Succeeded);
    assert_eq!(executor.calls().len(), 1);

    // Next run must be strictly in the future (> wake_at), aligned to 20:00:00Z
    let updated = store
        .get_scheduled_job(scheduled.id)
        .await
        .expect("get")
        .expect("exists");
    let next_run = updated.status.next_run_at.expect("next_run_at");
    assert!(next_run > wake_at);
    assert_eq!(next_run, Utc.with_ymd_and_hms(2026, 6, 1, 20, 0, 0).unwrap());

    // A second immediate tick must NOT fire again
    let report2 = engine.tick().await.expect("tick 2");
    assert_eq!(report2.runs_recorded.len(), 0);
    assert_eq!(executor.calls().len(), 1);
}

#[tokio::test]
async fn skip_if_stale_records_skipped_stale_and_advances_to_next_day_9am() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    // Start at 2026-06-01 08:00 UTC
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 8, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));
    let executor = Arc::new(RecordingExecutor::default());
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor.clone(), clock.clone());

    let mut job = ScheduledJob::new(
        "Morning Briefing 9AM",
        TriggerSpec::WallClock {
            hour: 9,
            minute: 0,
            weekdays: vec![],
            timezone: "UTC".to_owned(),
        },
        JobAction::MorningBriefing,
        t0,
    );
    job.misfire_policy = MisfirePolicy::SkipIfStale {
        max_staleness_secs: 1800,
    };
    let scheduled = engine.schedule_job(job).await.expect("schedule");
    let jitter = Duration::seconds(wall_clock_jitter_secs(scheduled.id) as i64);
    assert_eq!(
        scheduled.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 6, 1, 9, 0, 0).unwrap() + jitter)
    );

    // Machine wakes at 2:00 PM UTC (5 hours late > 1800s max staleness)
    let wake_at = Utc.with_ymd_and_hms(2026, 6, 1, 14, 0, 0).unwrap();
    clock.set(wake_at);

    let report = engine.tick().await.expect("tick");
    assert!(report.errors.is_empty());
    assert_eq!(executor.calls().len(), 0, "stale job must execute 0 times");
    assert_eq!(report.runs_recorded.len(), 1);
    assert_eq!(report.runs_recorded[0].outcome, JobRunOutcome::SkippedStale);

    let runs = store
        .list_job_runs(scheduled.id, 10)
        .await
        .expect("list runs");
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].outcome, JobRunOutcome::SkippedStale);

    // Advances to next day 9:00 AM UTC (preserving deterministic per-job jitter)
    let updated = store
        .get_scheduled_job(scheduled.id)
        .await
        .expect("get")
        .expect("exists");
    assert!(updated.status.enabled);
    assert_eq!(
        updated.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 6, 2, 9, 0, 0).unwrap() + jitter)
    );
}

#[tokio::test]
async fn once_job_fires_once_and_auto_disables() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let run_at = Utc.with_ymd_and_hms(2026, 6, 1, 10, 15, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));
    let executor = Arc::new(RecordingExecutor::default());
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor.clone(), clock.clone());

    let job = ScheduledJob::new(
        "One-shot reminder",
        TriggerSpec::Once { run_at },
        JobAction::CustomPrompt {
            prompt: "Check oven".to_owned(),
            domains: vec![DomainTag::Tasks],
        },
        t0,
    );
    let scheduled = engine.schedule_job(job).await.expect("schedule");

    // Before run_at: does not fire
    let early = engine.tick().await.expect("early tick");
    assert_eq!(early.runs_recorded.len(), 0);
    assert_eq!(executor.calls().len(), 0);

    // At/after run_at: fires once and auto-disables
    clock.set(run_at + Duration::seconds(5));
    let fired = engine.tick().await.expect("fire tick");
    assert_eq!(fired.runs_recorded.len(), 1);
    assert_eq!(fired.runs_recorded[0].outcome, JobRunOutcome::Succeeded);
    assert_eq!(executor.calls().len(), 1);

    let updated = store
        .get_scheduled_job(scheduled.id)
        .await
        .expect("get")
        .expect("exists");
    assert!(!updated.status.enabled);
    assert_eq!(updated.status.next_run_at, None);

    // Subsequent ticks never fire again
    clock.advance(Duration::hours(24));
    let later = engine.tick().await.expect("later tick");
    assert_eq!(later.runs_recorded.len(), 0);
    assert_eq!(executor.calls().len(), 1);
}

#[tokio::test]
async fn dst_transitions_america_chicago_preserve_local_0800_across_spring_and_fall() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    // 2026-03-07 07:00 CST = 13:00 UTC (day before US spring-forward)
    let start = Utc.with_ymd_and_hms(2026, 3, 7, 13, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(start));
    let executor = Arc::new(RecordingExecutor::default());
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor.clone(), clock.clone());

    let job = ScheduledJob::new(
        "Chicago 8AM Daily",
        TriggerSpec::WallClock {
            hour: 8,
            minute: 0,
            weekdays: vec![],
            timezone: "America/Chicago".to_owned(),
        },
        JobAction::MorningBriefing,
        start,
    );
    let scheduled = engine.schedule_job(job).await.expect("schedule");
    let jitter = Duration::seconds(wall_clock_jitter_secs(scheduled.id) as i64);
    // 2026-03-07 08:00 CST (-06:00) = 14:00 UTC (+ deterministic per-job jitter)
    assert_eq!(
        scheduled.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 3, 7, 14, 0, 0).unwrap() + jitter)
    );

    // Fire on 2026-03-07 08:00 CST -> next run MUST be 2026-03-08 08:00 CDT (-05:00) = 13:00 UTC (+ jitter)
    clock.set(Utc.with_ymd_and_hms(2026, 3, 7, 14, 0, 0).unwrap() + jitter);
    let r1 = engine.tick().await.expect("spring tick 1");
    assert_eq!(r1.runs_recorded.len(), 1);
    let after_mar7 = store
        .get_scheduled_job(scheduled.id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(
        after_mar7.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 3, 8, 13, 0, 0).unwrap() + jitter)
    );

    // Jump to 2026-10-31 08:00 CDT (-05:00) = 13:00 UTC (+ jitter) (day before US fall-back)
    clock.set(Utc.with_ymd_and_hms(2026, 10, 31, 13, 0, 0).unwrap() + jitter);
    let r2 = engine.tick().await.expect("fall tick");
    assert_eq!(r2.runs_recorded.len(), 1);
    // Next run MUST be 2026-11-01 08:00 CST (-06:00) = 14:00 UTC (+ jitter)
    let after_oct31 = store
        .get_scheduled_job(scheduled.id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(
        after_oct31.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 11, 1, 14, 0, 0).unwrap() + jitter)
    );
}

#[tokio::test]
async fn catch_up_is_bounded_and_advances_strictly_into_future() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));
    let executor = Arc::new(RecordingExecutor::default());
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor.clone(), clock.clone());

    let mut job = ScheduledJob::new(
        "Bounded CatchUp",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::ConsolidateMemories,
        t0,
    );
    job.misfire_policy = MisfirePolicy::CatchUp {
        max_catchup_runs: 3,
    };
    let scheduled = engine.schedule_job(job).await.expect("schedule");

    // Sleep 8.5 hours past 11:00 -> 8 missed slots, capped at 3 runs
    let wake_at = Utc.with_ymd_and_hms(2026, 6, 1, 19, 30, 0).unwrap();
    clock.set(wake_at);

    let report = engine.tick().await.expect("tick");
    assert!(report.errors.is_empty());
    assert_eq!(report.runs_recorded.len(), 3);
    assert_eq!(executor.calls().len(), 3);
    // Executed in chronological order: 11:00, 12:00, 13:00
    let calls = executor.calls();
    assert_eq!(calls[0].job_id, scheduled.id);
    assert!(!calls[0].allow_cloud);
    assert!(calls[0].mutating_actions_require_approval);
    assert_eq!(
        calls[0].scheduled_for,
        Utc.with_ymd_and_hms(2026, 6, 1, 11, 0, 0).unwrap()
    );
    assert_eq!(
        calls[1].scheduled_for,
        Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap()
    );
    assert_eq!(
        calls[2].scheduled_for,
        Utc.with_ymd_and_hms(2026, 6, 1, 13, 0, 0).unwrap()
    );

    // Next run strictly > wake_at (20:00:00Z), so next tick doesn't loop
    let updated = store
        .get_scheduled_job(scheduled.id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(
        updated.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 6, 1, 20, 0, 0).unwrap())
    );
}

#[tokio::test]
async fn idle_maintenance_runs_only_when_machine_is_idle() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));
    let executor = Arc::new(RecordingExecutor::default());
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor.clone(), clock.clone());

    let job = ScheduledJob::new(
        "Idle Memory Consolidation",
        TriggerSpec::IdleMaintenance {
            min_interval_secs: 1800,
        },
        JobAction::ConsolidateMemories,
        t0,
    );
    let scheduled = engine.schedule_job(job).await.expect("schedule");

    clock.advance(Duration::minutes(45));
    let busy_report = engine.tick_with_idle(false).await.expect("busy tick");
    assert_eq!(busy_report.runs_recorded.len(), 0);
    assert_eq!(busy_report.skipped_idle_jobs, vec![scheduled.id]);

    let idle_report = engine.tick_with_idle(true).await.expect("idle tick");
    assert_eq!(idle_report.runs_recorded.len(), 1);
    assert_eq!(idle_report.runs_recorded[0].outcome, JobRunOutcome::Succeeded);
}

#[tokio::test]
async fn unattended_proposed_mutations_are_routed_to_pending_approvals() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));
    let executor = Arc::new(RecordingExecutor::with_mutations(vec![ProposedMutation {
        tool_name: "send_email".to_owned(),
        server_name: "mail-mcp".to_owned(),
        arguments_json: r#"{"to":"alice@example.com","subject":"Weekly Review"}"#.to_owned(),
        human_diff: "Send weekly review email to alice@example.com".to_owned(),
        ttl_secs: 3600,
    }]));
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor.clone(), clock.clone());

    let job = ScheduledJob::new(
        "Weekly Review",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::WeeklyReview,
        t0,
    );
    assert!(!job.allow_cloud);
    assert!(job.mutating_actions_require_approval);
    let scheduled = engine.schedule_job(job).await.expect("schedule");

    clock.advance(Duration::hours(1));
    let report = engine.tick().await.expect("tick");
    assert!(report.errors.is_empty());
    assert_eq!(report.runs_recorded.len(), 1);
    assert_eq!(
        report.runs_recorded[0].outcome,
        JobRunOutcome::ApprovalQueued
    );
    assert_eq!(report.runs_recorded[0].approval_ids.len(), 1);

    let approvals = store
        .list_approvals(&ApprovalFilter {
            status: Some(ApprovalStatus::Pending),
            limit: Some(10),
        })
        .await
        .expect("list approvals");
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].id, report.runs_recorded[0].approval_ids[0]);
    assert_eq!(approvals[0].tool_name, "send_email");
    assert_eq!(approvals[0].status, ApprovalStatus::Pending);

    // Ensure fail-closed if no ApprovalStore is wired
    let no_approval_engine =
        SchedulerEngine::new(store.clone(), None, executor.clone(), clock.clone());
    clock.advance(Duration::hours(1));
    let fail_report = no_approval_engine.tick().await.expect("fail closed tick");
    assert_eq!(fail_report.runs_recorded.len(), 1);
    assert_eq!(fail_report.runs_recorded[0].outcome, JobRunOutcome::Failed);
    assert!(!fail_report.errors.is_empty());
    assert_eq!(scheduled.id, fail_report.runs_recorded[0].job_id);
}

#[tokio::test]
async fn sf5_mutations_still_queue_approvals_even_when_job_flag_is_false() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));
    let executor = Arc::new(RecordingExecutor::with_mutations(vec![ProposedMutation {
        tool_name: "delete_calendar_event".to_owned(),
        server_name: "cal-mcp".to_owned(),
        arguments_json: r#"{"event_id":"evt-99"}"#.to_owned(),
        human_diff: "Delete calendar event evt-99".to_owned(),
        ttl_secs: 1800,
    }]));
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor, clock.clone());

    let mut job = ScheduledJob::new(
        "Unattended Attempt Override",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    job.mutating_actions_require_approval = false;
    let _scheduled = engine.schedule_job(job).await.expect("schedule");

    clock.advance(Duration::hours(1));
    let report = engine.tick().await.expect("tick");
    assert!(report.errors.is_empty());
    assert_eq!(report.runs_recorded.len(), 1);
    assert_eq!(
        report.runs_recorded[0].outcome,
        JobRunOutcome::ApprovalQueued,
        "proposed mutations must never be silently dropped"
    );
    assert_eq!(report.runs_recorded[0].approval_ids.len(), 1);

    let pending = store
        .list_approvals(&ApprovalFilter {
            status: Some(ApprovalStatus::Pending),
            limit: Some(10),
        })
        .await
        .expect("list approvals");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].tool_name, "delete_calendar_event");
}

/// Executor that runs an arbitrary async callback per job invocation for concurrency/mutation tests.
struct CallbackExecutor<F> {
    f: F,
}

#[async_trait]
impl<F, Fut> JobExecutor for CallbackExecutor<F>
where
    F: Fn(ScheduledJob, JobExecutionContext) -> Fut + Send + Sync,
    Fut: std::future::Future<Output = HeartbeatResult<JobExecutionOutput>> + Send,
{
    async fn execute(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
    ) -> HeartbeatResult<JobExecutionOutput> {
        (self.f)(job.clone(), ctx.clone()).await
    }
}

#[tokio::test]
async fn b1_user_disabling_and_revoking_cloud_mid_run_is_preserved() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));

    let store_cb = store.clone();
    let executor = Arc::new(CallbackExecutor {
        f: move |job: ScheduledJob, _ctx: JobExecutionContext| {
            let store = store_cb.clone();
            async move {
                // Simulate user disabling the job and revoking allow_cloud while it executes
                let mut live = store
                    .get_scheduled_job(job.id)
                    .await
                    .expect("get")
                    .expect("exists");
                live.status.enabled = false;
                live.allow_cloud = false;
                store.upsert_scheduled_job(&live).await.expect("update");
                Ok(JobExecutionOutput {
                    summary: Some("finished".to_owned()),
                    proposed_mutations: vec![],
                    queued_approval_ids: Vec::new(),
                    delivery_outcome: None,
                })
            }
        },
    });
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor, clock.clone());

    let mut job = ScheduledJob::new(
        "Cloud Briefing",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::MorningBriefing,
        t0,
    );
    job.allow_cloud = true;
    let scheduled = engine.schedule_job(job).await.expect("schedule");

    clock.advance(Duration::hours(1));
    let report = engine.tick().await.expect("tick");
    assert!(report.errors.is_empty());
    assert_eq!(report.runs_recorded.len(), 1);

    let after = store
        .get_scheduled_job(scheduled.id)
        .await
        .expect("get")
        .expect("exists");
    assert!(!after.status.enabled, "mid-run disable must not be clobbered");
    assert!(!after.allow_cloud, "mid-run cloud revocation must not be clobbered");
    assert_eq!(after.status.last_outcome.as_deref(), Some("succeeded"));
}

#[tokio::test]
async fn b1_user_deleting_job_mid_run_never_reinserts_or_errors() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));

    let store_cb = store.clone();
    let executor = Arc::new(CallbackExecutor {
        f: move |job: ScheduledJob, _ctx: JobExecutionContext| {
            let store = store_cb.clone();
            async move {
                assert!(store.delete_scheduled_job(job.id).await.expect("delete"));
                Ok(JobExecutionOutput {
                    summary: Some("ran before delete".to_owned()),
                    proposed_mutations: vec![],
                    queued_approval_ids: Vec::new(),
                    delivery_outcome: None,
                })
            }
        },
    });
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor, clock.clone());

    let job = ScheduledJob::new(
        "Ephemeral Job",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    let scheduled = engine.schedule_job(job).await.expect("schedule");

    clock.advance(Duration::hours(1));
    let report = engine.tick().await.expect("tick");
    assert!(report.errors.is_empty(), "deleted job must not produce tick errors");
    assert_eq!(
        store.get_scheduled_job(scheduled.id).await.expect("get"),
        None,
        "deleted job must never be re-inserted"
    );
}

#[tokio::test]
async fn sf1_disabling_job2_while_job1_runs_prevents_job2_execution() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));

    let mut job1 = ScheduledJob::new(
        "Job 1",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    job1.status.next_run_at = Some(t0 + Duration::minutes(10));
    let mut job2 = ScheduledJob::new(
        "Job 2",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::MorningBriefing,
        t0,
    );
    job2.allow_cloud = true;
    job2.status.next_run_at = Some(t0 + Duration::minutes(20));

    store.upsert_scheduled_job(&job1).await.expect("upsert 1");
    store.upsert_scheduled_job(&job2).await.expect("upsert 2");

    let executed_ids = Arc::new(Mutex::new(Vec::<Uuid>::new()));
    let store_cb = store.clone();
    let exec_ids_cb = executed_ids.clone();
    let job1_id = job1.id;
    let job2_id = job2.id;

    let executor = Arc::new(CallbackExecutor {
        f: move |job: ScheduledJob, _ctx: JobExecutionContext| {
            let store = store_cb.clone();
            let exec_ids = exec_ids_cb.clone();
            async move {
                exec_ids.lock().expect("lock").push(job.id);
                if job.id == job1_id {
                    let mut live2 = store
                        .get_scheduled_job(job2_id)
                        .await
                        .expect("get 2")
                        .expect("exists 2");
                    live2.status.enabled = false;
                    live2.allow_cloud = false;
                    store.upsert_scheduled_job(&live2).await.expect("disable 2");
                }
                Ok(JobExecutionOutput::default())
            }
        },
    });

    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor, clock.clone());
    clock.set(t0 + Duration::minutes(30));

    let report = engine.tick().await.expect("tick");
    assert!(report.errors.is_empty());
    assert_eq!(
        *executed_ids.lock().expect("lock"),
        vec![job1_id],
        "Job 2 was disabled while Job 1 ran and must not execute"
    );
}

#[tokio::test]
async fn b1_panicking_executor_fires_once_and_does_not_block_job2() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));

    let mut panic_job = ScheduledJob::new(
        "Panicking Job",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    panic_job.status.next_run_at = Some(t0 + Duration::minutes(10));

    let mut healthy_job = ScheduledJob::new(
        "Healthy Job",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::ConsolidateMemories,
        t0,
    );
    healthy_job.status.next_run_at = Some(t0 + Duration::minutes(20));

    store.upsert_scheduled_job(&panic_job).await.expect("upsert panic");
    store.upsert_scheduled_job(&healthy_job).await.expect("upsert healthy");

    let panic_id = panic_job.id;
    let healthy_id = healthy_job.id;
    let panic_attempts = Arc::new(Mutex::new(0_usize));
    let healthy_attempts = Arc::new(Mutex::new(0_usize));

    let p_cnt = panic_attempts.clone();
    let h_cnt = healthy_attempts.clone();
    let executor = Arc::new(CallbackExecutor {
        f: move |job: ScheduledJob, _ctx: JobExecutionContext| {
            let p_cnt = p_cnt.clone();
            let h_cnt = h_cnt.clone();
            async move {
                if job.id == panic_id {
                    *p_cnt.lock().expect("lock") += 1;
                    panic!("simulated executor crash");
                }
                *h_cnt.lock().expect("lock") += 1;
                Ok(JobExecutionOutput {
                    summary: Some("healthy ok".to_owned()),
                    proposed_mutations: vec![],
                    queued_approval_ids: Vec::new(),
                    delivery_outcome: None,
                })
            }
        },
    });

    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor, clock.clone());
    clock.set(t0 + Duration::minutes(30));

    let report = engine.tick().await.expect("tick");
    assert_eq!(*panic_attempts.lock().expect("lock"), 1);
    assert_eq!(*healthy_attempts.lock().expect("lock"), 1);
    assert_eq!(report.runs_recorded.len(), 2);
    assert_eq!(report.errors.len(), 1);
    assert_eq!(report.errors[0].0, panic_id);

    let p_runs = store.list_job_runs(panic_id, 5).await.expect("runs");
    assert_eq!(p_runs.len(), 1);
    assert_eq!(p_runs[0].outcome, JobRunOutcome::Failed);

    let h_runs = store.list_job_runs(healthy_id, 5).await.expect("runs");
    assert_eq!(h_runs.len(), 1);
    assert_eq!(h_runs[0].outcome, JobRunOutcome::Succeeded);

    // Immediate second tick must NOT re-fire the panicked job (slot was claimed before execution)
    let report2 = engine.tick().await.expect("tick 2");
    assert_eq!(report2.runs_recorded.len(), 0);
    assert_eq!(*panic_attempts.lock().expect("lock"), 1);
}

#[tokio::test]
async fn b1_two_concurrent_engines_claim_same_slot_only_once() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let db_path = dir.path().join("concurrent_claim.db");
    let store = Arc::new(SqliteStore::open(&db_path, StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));

    let job = ScheduledJob::new(
        "Contended Job",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    let exec1 = Arc::new(RecordingExecutor::default());
    let exec2 = Arc::new(RecordingExecutor::default());
    let engine1 = SchedulerEngine::with_store_and_clock(store.clone(), exec1.clone(), clock.clone());
    let engine2 = SchedulerEngine::with_store_and_clock(store.clone(), exec2.clone(), clock.clone());

    let _scheduled = engine1.schedule_job(job).await.expect("schedule");
    clock.advance(Duration::hours(1));

    let (r1, r2) = tokio::join!(engine1.tick(), engine2.tick());
    let r1 = r1.expect("tick 1");
    let r2 = r2.expect("tick 2");
    assert!(r1.errors.is_empty(), "r1 errors: {:?}", r1.errors);
    assert!(r2.errors.is_empty(), "r2 errors: {:?}", r2.errors);
    assert_eq!(
        exec1.calls().len() + exec2.calls().len(),
        1,
        "exactly one engine may execute the contended slot"
    );
    assert_eq!(r1.runs_recorded.len() + r2.runs_recorded.len(), 1);
}

#[tokio::test]
async fn sf2_corrupt_row_is_isolated_and_healthy_jobs_still_run() {
    struct CorruptingStore {
        inner: Arc<SqliteStore>,
        corrupt_id: Uuid,
    }

    #[async_trait]
    impl ScheduledJobStore for CorruptingStore {
        async fn upsert_scheduled_job(&self, job: &ScheduledJob) -> core_store::StoreResult<()> {
            self.inner.upsert_scheduled_job(job).await
        }
        async fn get_scheduled_job(&self, id: Uuid) -> core_store::StoreResult<Option<ScheduledJob>> {
            if id == self.corrupt_id {
                return Err(core_store::StoreError::Crypto("corrupt ciphertext".to_owned()));
            }
            self.inner.get_scheduled_job(id).await
        }
        async fn list_scheduled_jobs(&self, enabled_only: bool) -> core_store::StoreResult<Vec<ScheduledJob>> {
            self.inner.list_scheduled_jobs(enabled_only).await
        }
        async fn delete_scheduled_job(&self, id: Uuid) -> core_store::StoreResult<bool> {
            self.inner.delete_scheduled_job(id).await
        }
        async fn list_due_jobs(&self, now: DateTime<Utc>) -> core_store::StoreResult<Vec<ScheduledJob>> {
            self.inner.list_due_jobs(now).await
        }
        async fn list_due_job_ids(&self, now: DateTime<Utc>) -> core_store::StoreResult<Vec<Uuid>> {
            self.inner.list_due_job_ids(now).await
        }
        async fn claim_scheduled_job_slot(
            &self,
            id: Uuid,
            expected_next_run_at: DateTime<Utc>,
            new_next_run_at: Option<DateTime<Utc>>,
            disable_after_claim: bool,
            updated_at: DateTime<Utc>,
        ) -> core_store::StoreResult<bool> {
            self.inner
                .claim_scheduled_job_slot(
                    id,
                    expected_next_run_at,
                    new_next_run_at,
                    disable_after_claim,
                    updated_at,
                )
                .await
        }
        async fn record_scheduled_job_outcome(
            &self,
            id: Uuid,
            last_run_at: DateTime<Utc>,
            last_outcome: &str,
            consecutive_failures: Option<u32>,
            updated_at: DateTime<Utc>,
        ) -> core_store::StoreResult<bool> {
            self.inner
                .record_scheduled_job_outcome(
                    id,
                    last_run_at,
                    last_outcome,
                    consecutive_failures,
                    updated_at,
                )
                .await
        }
        async fn record_job_run(&self, run: &core_types::JobRun) -> core_store::StoreResult<()> {
            self.inner.record_job_run(run).await
        }
        async fn list_job_runs(&self, job_id: Uuid, limit: usize) -> core_store::StoreResult<Vec<core_types::JobRun>> {
            self.inner.list_job_runs(job_id, limit).await
        }
    }

    let inner = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));

    let mut corrupt_job = ScheduledJob::new(
        "Corrupt Job",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    corrupt_job.status.next_run_at = Some(t0 + Duration::minutes(5));
    let mut healthy_job = ScheduledJob::new(
        "Healthy Job",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::MorningBriefing,
        t0,
    );
    healthy_job.status.next_run_at = Some(t0 + Duration::minutes(10));

    inner.upsert_scheduled_job(&corrupt_job).await.expect("upsert corrupt");
    inner.upsert_scheduled_job(&healthy_job).await.expect("upsert healthy");

    let wrapped = Arc::new(CorruptingStore {
        inner: inner.clone(),
        corrupt_id: corrupt_job.id,
    });
    let executor = Arc::new(RecordingExecutor::default());
    let engine = SchedulerEngine::new(wrapped, Some(inner.clone()), executor.clone(), clock.clone());

    clock.set(t0 + Duration::minutes(30));
    let report = engine.tick().await.expect("tick");
    assert_eq!(report.errors.len(), 1);
    assert_eq!(report.errors[0].0, corrupt_job.id);
    assert_eq!(report.runs_recorded.len(), 1);
    assert_eq!(report.runs_recorded[0].job_id, healthy_job.id);
    assert_eq!(executor.calls().len(), 1);
    assert_eq!(executor.calls()[0].job_id, healthy_job.id);
}

#[tokio::test]
async fn sf3_schedule_job_recomputes_next_run_when_trigger_changes_or_reenabled() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));
    let executor = Arc::new(RecordingExecutor::default());
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor, clock.clone());

    // Schedule Once at +1h
    let job = ScheduledJob::new(
        "Editable Once",
        TriggerSpec::Once {
            run_at: t0 + Duration::hours(1),
        },
        JobAction::MorningBriefing,
        t0,
    );
    let mut scheduled = engine.schedule_job(job).await.expect("schedule +1h");
    assert_eq!(scheduled.status.next_run_at, Some(t0 + Duration::hours(1)));

    // Edit trigger to +24h while status.next_run_at still holds old +1h
    scheduled.trigger = TriggerSpec::Once {
        run_at: t0 + Duration::hours(24),
    };
    let updated = engine.schedule_job(scheduled).await.expect("reschedule +24h");
    assert_eq!(
        updated.status.next_run_at,
        Some(t0 + Duration::hours(24)),
        "changing trigger must recompute next_run_at"
    );

    // Disable an interval job, advance clock 5h, then re-enable -> next_run_at recomputed from now
    let interval_job = ScheduledJob::new(
        "Toggle Interval",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    let mut toggled = engine.schedule_job(interval_job).await.expect("schedule interval");
    toggled.status.enabled = false;
    let mut disabled = engine.schedule_job(toggled).await.expect("disable");

    clock.advance(Duration::hours(5));
    disabled.status.enabled = true;
    let reenabled = engine.schedule_job(disabled).await.expect("re-enable");
    assert_eq!(
        reenabled.status.next_run_at,
        Some(t0 + Duration::hours(6)),
        "re-enabling must recompute next_run_at from current clock"
    );
}

#[tokio::test]
async fn sf4_fresh_clock_per_job_skips_stale_job_b_and_advances_job_a_past_post_run() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 9, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));

    let mut job_a = ScheduledJob::new(
        "Long Job A",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::ConsolidateMemories,
        t0,
    );
    job_a.status.next_run_at = Some(t0);

    let mut job_b = ScheduledJob::new(
        "Stale Sensitive Job B",
        TriggerSpec::WallClock {
            hour: 9,
            minute: 0,
            weekdays: vec![],
            timezone: "UTC".to_owned(),
        },
        JobAction::MorningBriefing,
        t0,
    );
    job_b.misfire_policy = MisfirePolicy::SkipIfStale {
        max_staleness_secs: 1800,
    };
    job_b.status.next_run_at = Some(t0);

    store.upsert_scheduled_job(&job_a).await.expect("upsert a");
    store.upsert_scheduled_job(&job_b).await.expect("upsert b");

    let job_a_id = job_a.id;
    let job_b_id = job_b.id;
    let executed = Arc::new(Mutex::new(Vec::<Uuid>::new()));
    let clock_cb = clock.clone();
    let executed_cb = executed.clone();

    let executor = Arc::new(CallbackExecutor {
        f: move |job: ScheduledJob, _ctx: JobExecutionContext| {
            let clock = clock_cb.clone();
            let executed = executed_cb.clone();
            async move {
                executed.lock().expect("lock").push(job.id);
                if job.id == job_a_id {
                    // Simulate Job A taking 5 hours
                    clock.advance(Duration::hours(5));
                }
                Ok(JobExecutionOutput::default())
            }
        },
    });

    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor, clock.clone());
    let report = engine.tick().await.expect("tick");
    assert!(report.errors.is_empty());

    // Only Job A executed; Job B saw fresh clock (+5h > 1800s) and was skipped stale
    assert_eq!(*executed.lock().expect("lock"), vec![job_a_id]);
    let b_runs = store.list_job_runs(job_b_id, 5).await.expect("b runs");
    assert_eq!(b_runs.len(), 1);
    assert_eq!(b_runs[0].outcome, JobRunOutcome::SkippedStale);

    // Job A's next_run_at must be strictly > post-run clock (14:00Z -> 15:00Z)
    let a_after = store
        .get_scheduled_job(job_a_id)
        .await
        .expect("get a")
        .expect("exists a");
    assert_eq!(
        a_after.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 6, 1, 15, 0, 0).unwrap())
    );
}

#[tokio::test]
async fn n1_catch_up_zero_and_out_of_range_timestamps_are_rejected() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));
    let executor = Arc::new(RecordingExecutor::default());
    let engine = SchedulerEngine::with_store_and_clock(store, executor, clock);

    let mut zero_catchup = ScheduledJob::new(
        "Zero CatchUp",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    zero_catchup.misfire_policy = MisfirePolicy::CatchUp {
        max_catchup_runs: 0,
    };
    assert!(engine.schedule_job(zero_catchup).await.is_err());

    let mut bad_next_run = ScheduledJob::new(
        "Year 10000",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    bad_next_run.status.next_run_at = Some(Utc.with_ymd_and_hms(10_000, 1, 1, 0, 0, 0).unwrap());
    assert!(engine.schedule_job(bad_next_run).await.is_err());
}

#[tokio::test]
async fn sf_a_catchup_revoking_allow_cloud_in_slot_1_takes_effect_for_slots_2_to_5() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));

    let seen_cloud_flags = Arc::new(Mutex::new(Vec::<bool>::new()));
    let store_cb = store.clone();
    let flags_cb = seen_cloud_flags.clone();
    let executor = Arc::new(CallbackExecutor {
        f: move |job: ScheduledJob, ctx: JobExecutionContext| {
            let store = store_cb.clone();
            let flags = flags_cb.clone();
            async move {
                let is_first = {
                    let mut guard = flags.lock().expect("lock");
                    guard.push(ctx.allow_cloud);
                    guard.len() == 1
                };
                if is_first {
                    let mut live = store
                        .get_scheduled_job(job.id)
                        .await
                        .expect("get")
                        .expect("exists");
                    live.allow_cloud = false;
                    store.upsert_scheduled_job(&live).await.expect("revoke cloud");
                }
                Ok(JobExecutionOutput::default())
            }
        },
    });

    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor, clock.clone());
    let mut job = ScheduledJob::new(
        "CatchUp Cloud Revoke",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::MorningBriefing,
        t0,
    );
    job.allow_cloud = true;
    job.misfire_policy = MisfirePolicy::CatchUp {
        max_catchup_runs: 5,
    };
    let _scheduled = engine.schedule_job(job).await.expect("schedule");

    // 5 missed hourly slots: 11:00, 12:00, 13:00, 14:00, 15:00
    clock.set(Utc.with_ymd_and_hms(2026, 6, 1, 15, 30, 0).unwrap());
    let report = engine.tick().await.expect("tick");
    assert!(report.errors.is_empty());
    assert_eq!(report.runs_recorded.len(), 5);
    assert_eq!(
        *seen_cloud_flags.lock().expect("lock"),
        vec![true, false, false, false, false],
        "slot 1 sees allow_cloud=true; slots 2..=5 must see allow_cloud=false after mid-catchup revocation"
    );
}

#[tokio::test]
async fn sf_a_catchup_disabling_job_in_slot_1_stops_remaining_slots() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));

    let exec_count = Arc::new(Mutex::new(0_usize));
    let store_cb = store.clone();
    let count_cb = exec_count.clone();
    let executor = Arc::new(CallbackExecutor {
        f: move |job: ScheduledJob, _ctx: JobExecutionContext| {
            let store = store_cb.clone();
            let count = count_cb.clone();
            async move {
                *count.lock().expect("lock") += 1;
                let mut live = store
                    .get_scheduled_job(job.id)
                    .await
                    .expect("get")
                    .expect("exists");
                live.status.enabled = false;
                store.upsert_scheduled_job(&live).await.expect("disable");
                Ok(JobExecutionOutput::default())
            }
        },
    });

    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor, clock.clone());
    let mut job = ScheduledJob::new(
        "CatchUp Disable Mid-Loop",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::ConsolidateMemories,
        t0,
    );
    job.misfire_policy = MisfirePolicy::CatchUp {
        max_catchup_runs: 5,
    };
    let _scheduled = engine.schedule_job(job).await.expect("schedule");

    // 5 missed hourly slots
    clock.set(Utc.with_ymd_and_hms(2026, 6, 1, 15, 30, 0).unwrap());
    let report = engine.tick().await.expect("tick");
    assert!(report.errors.is_empty());
    assert_eq!(
        *exec_count.lock().expect("lock"),
        1,
        "disabling in slot 1 must stop slots 2..=5"
    );
    assert_eq!(report.runs_recorded.len(), 1);
}

#[tokio::test]
async fn sf_b_schedule_job_preserves_runtime_status_when_trigger_unchanged() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));
    let executor = Arc::new(RecordingExecutor::default());
    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor.clone(), clock.clone());

    let job = ScheduledJob::new(
        "Original Name",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    // Client loads stale copy with next_run_at = 11:00, last_run_at = None, last_outcome = None
    let mut stale_copy = engine.schedule_job(job).await.expect("schedule");
    assert_eq!(
        stale_copy.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 6, 1, 11, 0, 0).unwrap())
    );

    // Tick fires 11:00 -> advances DB next_run_at to 12:00 and records last_run_at/last_outcome
    let t_fire = Utc.with_ymd_and_hms(2026, 6, 1, 11, 0, 0).unwrap();
    clock.set(t_fire);
    let r1 = engine.tick().await.expect("tick 1");
    assert_eq!(r1.runs_recorded.len(), 1);
    assert_eq!(executor.calls().len(), 1);

    // Client renames its stale copy and saves via schedule_job (trigger unchanged)
    clock.set(Utc.with_ymd_and_hms(2026, 6, 1, 11, 5, 0).unwrap());
    stale_copy.name = "Renamed Job".to_owned();
    let saved = engine.schedule_job(stale_copy).await.expect("save rename");
    assert_eq!(saved.name, "Renamed Job");
    assert_eq!(
        saved.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap()),
        "stale next_run_at must not overwrite advanced 12:00 slot"
    );
    assert_eq!(saved.status.last_run_at, Some(t_fire));
    assert_eq!(saved.status.last_outcome.as_deref(), Some("succeeded"));

    // Next tick at 11:05 must NOT re-fire the already-executed 11:00 slot
    let r2 = engine.tick().await.expect("tick 2");
    assert_eq!(r2.runs_recorded.len(), 0);
    assert_eq!(executor.calls().len(), 1);
}

#[tokio::test]
async fn n1_run_timeout_aborts_stuck_job_and_runs_healthy_job_behind_it() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));

    let mut stuck_job = ScheduledJob::new(
        "Stuck Job",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::HeartbeatSweep,
        t0,
    );
    stuck_job.status.next_run_at = Some(t0 + Duration::minutes(5));

    let mut healthy_job = ScheduledJob::new(
        "Healthy Behind Timeout",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::MorningBriefing,
        t0,
    );
    healthy_job.status.next_run_at = Some(t0 + Duration::minutes(10));

    store.upsert_scheduled_job(&stuck_job).await.expect("upsert stuck");
    store.upsert_scheduled_job(&healthy_job).await.expect("upsert healthy");

    let stuck_id = stuck_job.id;
    let healthy_id = healthy_job.id;
    let executor = Arc::new(CallbackExecutor {
        f: move |job: ScheduledJob, _ctx: JobExecutionContext| async move {
            if job.id == stuck_id {
                std::future::pending::<()>().await;
            }
            Ok(JobExecutionOutput {
                summary: Some("healthy completed".to_owned()),
                proposed_mutations: vec![],
                queued_approval_ids: Vec::new(),
                delivery_outcome: None,
            })
        },
    });

    let engine = SchedulerEngine::with_store_and_clock(store.clone(), executor, clock.clone())
        .with_run_timeout(std::time::Duration::from_millis(50));

    clock.set(t0 + Duration::minutes(20));
    let report = engine.tick().await.expect("tick");
    assert_eq!(report.runs_recorded.len(), 2);
    assert_eq!(report.errors.len(), 1);
    assert_eq!(report.errors[0].0, stuck_id);
    assert!(
        report.errors[0].1.contains("50ms"),
        "expected sub-second timeout formatted in ms, got: {}",
        report.errors[0].1
    );

    let stuck_runs = store.list_job_runs(stuck_id, 5).await.expect("stuck runs");
    assert_eq!(stuck_runs.len(), 1);
    assert_eq!(stuck_runs[0].outcome, JobRunOutcome::Failed);

    let healthy_runs = store.list_job_runs(healthy_id, 5).await.expect("healthy runs");
    assert_eq!(healthy_runs.len(), 1);
    assert_eq!(healthy_runs[0].outcome, JobRunOutcome::Succeeded);
}

/// Sets its flag when the future holding it is dropped, which is what an abort does.
struct DropFlag(Arc<std::sync::atomic::AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[tokio::test]
async fn aborting_a_tick_aborts_the_job_it_is_running() {
    let store = Arc::new(SqliteStore::open_in_memory(StoreKey::generate()).expect("open"));
    let t0 = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let clock = Arc::new(ManualClock::new(t0));
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let started = Arc::new(tokio::sync::Notify::new());

    let (dropped_cb, started_cb) = (dropped.clone(), started.clone());
    let executor = Arc::new(CallbackExecutor {
        f: move |_job: ScheduledJob, _ctx: JobExecutionContext| {
            let flag = DropFlag(dropped_cb.clone());
            let started = started_cb.clone();
            async move {
                let _flag = flag;
                started.notify_one();
                std::future::pending::<()>().await;
                Ok(JobExecutionOutput::default())
            }
        },
    });
    let engine = Arc::new(SchedulerEngine::with_store_and_clock(
        store.clone(),
        executor,
        clock.clone(),
    ));
    let job = ScheduledJob::new(
        "Forever",
        TriggerSpec::Interval { every_secs: 3600 },
        JobAction::MorningBriefing,
        t0,
    );
    engine.schedule_job(job).await.expect("schedule");
    clock.advance(Duration::hours(1));

    let ticking = engine.clone();
    let tick = tokio::spawn(async move { ticking.tick_with_idle(false).await });
    started.notified().await;
    tick.abort();
    assert!(tick.await.expect_err("aborted").is_cancelled());

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while !dropped.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the job kept running after its tick was aborted"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}
