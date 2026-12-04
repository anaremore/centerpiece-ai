use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, TimeZone, Utc};
use core_heartbeat::{
    HeartbeatResult, JobExecutionContext, JobExecutionOutput, JobExecutor, ProposedMutation,
    SchedulerEngine,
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
    assert_eq!(
        scheduled.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 6, 1, 9, 0, 0).unwrap())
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

    // Advances to next day 9:00 AM UTC
    let updated = store
        .get_scheduled_job(scheduled.id)
        .await
        .expect("get")
        .expect("exists");
    assert!(updated.status.enabled);
    assert_eq!(
        updated.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 6, 2, 9, 0, 0).unwrap())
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
    // 2026-03-07 08:00 CST (-06:00) = 14:00 UTC
    assert_eq!(
        scheduled.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 3, 7, 14, 0, 0).unwrap())
    );

    // Fire on 2026-03-07 08:00 CST -> next run MUST be 2026-03-08 08:00 CDT (-05:00) = 13:00 UTC
    clock.set(Utc.with_ymd_and_hms(2026, 3, 7, 14, 0, 0).unwrap());
    let r1 = engine.tick().await.expect("spring tick 1");
    assert_eq!(r1.runs_recorded.len(), 1);
    let after_mar7 = store
        .get_scheduled_job(scheduled.id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(
        after_mar7.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 3, 8, 13, 0, 0).unwrap())
    );

    // Jump to 2026-10-31 08:00 CDT (-05:00) = 13:00 UTC (day before US fall-back)
    clock.set(Utc.with_ymd_and_hms(2026, 10, 31, 13, 0, 0).unwrap());
    let r2 = engine.tick().await.expect("fall tick");
    assert_eq!(r2.runs_recorded.len(), 1);
    // Next run MUST be 2026-11-01 08:00 CST (-06:00) = 14:00 UTC
    let after_oct31 = store
        .get_scheduled_job(scheduled.id)
        .await
        .expect("get")
        .expect("exists");
    assert_eq!(
        after_oct31.status.next_run_at,
        Some(Utc.with_ymd_and_hms(2026, 11, 1, 14, 0, 0).unwrap())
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
