//! Deterministic-first proactive heartbeat engine, 3-stage local memory consolidation,
//! and privacy-gated `ntfy` push dispatcher (`core-heartbeat`).
//!
//! Architecture invariants:
//! - Data-driven `Trigger -> Guard -> Insight` rule registry (`HeartbeatRule`) shared by
//!   v0.2 system-seeded rules and future v0.5 user-built `AutomationSpec` blueprints.
//! - Mandatory deduplication via `InsightStore::check_and_record_fingerprint` with cooldowns.
//! - Local-only Stage-3 consolidation (`raw_captures` -> `memories` + `tasks`) with
//!   monotonic `TrustTaint::UntrustedExternal` propagation.
//! - Compile-time `TaintedContext` -> `CloudCleared` outbound push gate with automatic
//!   redaction to `insight.redacted_summary` and immutable `AuditEvent` logging.
#![forbid(unsafe_code)]

pub mod calendar;
pub mod calm_rules;
pub mod cloud_alert;
pub mod consolidator;
pub mod contradiction_judge;
pub mod engine;
pub mod error;
pub mod notify_policy;
pub mod push;
pub mod rules;
pub mod scheduler;
pub mod thread_distill;

pub use calendar::{CalendarEvent, DayZone, CALENDAR_SCAN_LIMIT};
pub use calm_rules::{
    BusyDayShortNightRule, MeetingPrepRule, RecurringChargeChangedRule, WeeklyStaleTasksRule,
    BUSY_DAY_SHORT_NIGHT_RULE_ID, MEETING_PREP_RULE_ID, RECURRING_CHARGE_CHANGED_RULE_ID,
    WEEKLY_STALE_TASKS_RULE_ID,
};
pub use cloud_alert::{CloudExhaustionAlert, CLOUD_EXHAUSTED_BODY, CLOUD_EXHAUSTED_TITLE};
pub use consolidator::{
    deterministic_memory_id, deterministic_task_id, extract_action_phrases,
    is_card_served_capture, ConsolidationReport, Consolidator, ConsolidatorConfig,
};
pub use contradiction_judge::{
    judge_reply_schema, parse_judge_reply, ContradictionJudge, ContradictionJudgeConfig,
    ContradictionJudgeReport, JudgeLabel, JudgeSkip, CONTRADICTION_JUDGE_FLAGGED_EVENT,
    JUDGE_CYCLE_SECS, MAX_PAIRS_PER_CYCLE, MAX_SCAN_MEMORIES,
};
pub use engine::{HeartbeatEngine, HeartbeatTickReport};
pub use error::{HeartbeatError, HeartbeatResult};
pub use notify_policy::{
    defer_past_quiet, rule_id_of_fingerprint, schedule_notifications, ClockTime, FatigueState,
    NotificationPrefs, NotifyCandidate, RuleMode, RuleOverride, DEFAULT_DAILY_CAP, DIGEST_TIME,
    FATIGUE_DISMISSALS, MAX_DAILY_CAP, MIN_DAILY_CAP, MIN_GAP_MINUTES, SCHEDULED_REMINDER_RULE_ID,
    USER_REMINDER_RULE_ID,
};
pub use push::{validate_ntfy_endpoint, NtfyConfig, PushDispatchReport, PushDispatcher};
pub use rules::{
    clamp_duration, safe_duration_from_i64, safe_duration_from_u64, HeartbeatRule,
    LowSleepRecoveryRule, OverdueTasksRule, RuleCandidate, RuleContext, RuleRegistry, RuleSpec,
    RuleTrigger, SpendingAnomalyRule, LOW_SLEEP_RULE_ID, MAX_SAFE_SECONDS, OVERDUE_TASKS_RULE_ID,
    SPENDING_ANOMALY_RULE_ID,
};
pub use scheduler::{
    advance_next_run_after, advance_next_run_after_for_job, compute_initial_next_run,
    compute_initial_next_run_for_job, error_backoff_secs, next_wall_clock_after,
    next_wall_clock_after_with_jitter, validate_job_policy, validate_misfire_policy,
    validate_timestamp, validate_trigger, wall_clock_jitter_secs, JobExecutionContext,
    JobExecutionOutput, JobExecutor, ProposedMutation, SchedulerEngine, SchedulerTickReport,
    DEFAULT_RUN_TIMEOUT_SECS, INITIAL_ERROR_BACKOFF_SECS, MAX_CATCHUP_RUNS_HARD_CAP,
    MAX_ERROR_BACKOFF_SECS, WALL_CLOCK_MAX_JITTER_SECS,
};
pub use thread_distill::{
    deterministic_digest, is_thread_digest, strictest_domain, thread_digest_id,
    thread_digest_is_pinned, thread_digest_thread, thread_taint, ThreadDistillConfig,
    ThreadDistillReport, ThreadDistiller, ThreadTaint, MAX_THREAD_DIGEST_BULLETS,
    MAX_THREAD_DIGEST_CHARS, THREAD_DISTILL_PINNED_REF, THREAD_DISTILL_REF_PREFIX,
    THREAD_DISTILL_UPTO_PREFIX,
};
