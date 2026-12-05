#![forbid(unsafe_code)]

pub mod brand;
pub mod classify;
pub mod config;
pub mod models;
pub mod privacy;
pub mod scrub;

pub use brand::{
    config_dir, config_dir_with_env, config_file_path, data_dir, data_dir_with_env, database_path,
    env_var_name, BrandInfo, APP_NAME, BUNDLE_ID, CLI_ALIAS, DAEMON_NAME, DEFAULT_DOMAIN,
    ENV_PREFIX, SLUG, TAGLINE,
};
pub use classify::{classify_prompt, ClassificationResult};
pub use config::AppConfig;
pub use models::{
    ApprovalProvenance, ApprovalStatus, AuditEvent, ChatMessage, ChatRole, ChatThread,
    HealthMetric, InsightSeverity, JobAction, JobRun, JobRunOutcome, JobStatus, LedgerTransaction,
    MemoryEntry, MisfirePolicy, PairedDevice, ParseJobRunOutcomeError, PendingApproval,
    ProactiveInsight, RawCapture, ScheduledJob, TaskItem, TaskStatus, TriggerSpec,
    MAX_SCHEDULER_YEAR, MIN_SCHEDULER_INTERVAL_SECS, MIN_SCHEDULER_YEAR,
};
pub use privacy::{
    CloudCleared, CloudConsentGrant, CloudGateError, DomainPolicy, DomainTag, ParseDomainTagError,
    ParseTrustTaintError, PrivacyPolicy, PrivacyPreset, StripTools, TaintedContext, TrustTaint,
};
pub use scrub::{scrub_hard_pii, HardPiiScrub, RedactionKind, ScrubResult};
