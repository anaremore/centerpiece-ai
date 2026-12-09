#![forbid(unsafe_code)]

pub mod crypto;
pub mod custom_views;
pub mod error;
pub mod fusion;
mod hardening;
mod memory_lifecycle;
mod profile;
pub mod recovery;
pub mod salient;
pub mod schema;
pub mod search;
pub mod sqlite;
pub mod surface_eval;
pub mod traits;
pub mod usage;

pub use crypto::{StoreKey, VaultCipher};
pub use custom_views::{
    CustomView, CustomViewRevision, CustomViewStore, MAX_CUSTOM_VIEWS, MAX_CUSTOM_VIEW_REVISIONS,
};
pub use surface_eval::{evaluate_surface, SurfaceEvalError, SurfaceSource, MAX_SURFACE_SCAN_ROWS};
pub use error::{StoreError, StoreResult};
pub use fusion::{
    capture_source_key, document_source_key, episodic_decay_factor, memory_source_key, mmr_rerank,
    rrf_fuse, task_source_key, FusedRank, MmrCandidate, EPISODIC_HALF_LIFE_DAYS,
    MAX_CHUNKS_PER_SOURCE, MMR_LAMBDA, RRF_K,
};
pub use hardening::{
    ForgetCounts, ForgetStore, PasskeyStore, StoredPasskey, MAX_PASSKEYS,
};
pub use recovery::{open_recovery_kit, seal_recovery_kit, RecoveryCode, RECOVERY_CODE_LEN};
pub use salient::{salient_tokens, stem_token, stemmed_salient_tokens};
pub use search::{
    MessageSearchHit, ThreadCursor, ThreadPage, MAX_HITS_PER_THREAD, MAX_SEARCH_SCAN_MESSAGES,
    MAX_SEARCH_SCAN_THREADS, SEARCH_SNIPPET_CHARS,
};
pub use sqlite::{SqliteStore, VaultEncryptionAudit};
pub use traits::{
    ApprovalFilter, ApprovalStore, AuditCursor, AuditFilter, AuditPage, AuditStore, BackfillCounts,
    CalendarEventFilter, CalendarEventStore, CaptureSearchFilter, CaptureSearchHit,
    ConflictResolveOutcome, DeviceMetadataUpdate, DeviceStore, EmailFilter, EmailStore, GoalFilter,
    HealthMetricFilter, InsightCompletion, InsightFilter, InsightStore, JudgedConflictOutcome,
    JudgedMemoryRef, LedgerFilter, LedgerStore, LocalSession, LocalSessionStore, MemoryConflict,
    MemoryFilter, MemoryLifecycle, MemorySearchHit, MemoryStore, ProfileStore, ProposalOutcome,
    QueryEmbedding, RawCaptureFilter, RawCaptureStore, RememberOutcome, ScheduledJobStore,
    SecretVaultStore, SpaceStore, SyncCursor, SyncCursorStatus, SyncCursorStore, TaskFilter,
    TaskInsertOutcome, TaskSearchFilter, TaskSearchHit, TaskStore, ThreadArchiveFilter,
    ThreadStore, TimeSeriesStore, UndoOutcome, UndoScope, UsageStore, VaultPhotoFilter,
    VaultPhotoStore, VaultRecallStore, MAX_AUDIT_QUERY_CHARS, MAX_AUDIT_QUERY_TERMS,
    MAX_AUDIT_SEARCH_SCAN,
};
pub use usage::{
    sanitize_model_label, sanitize_profile_label, LaneTotals, PrivacyClass, ProfileTotals,
    UsageBucket, UsageEvent, UsageFailover, UsageLane, UsageSummary, UsageSurface, UsageTotals,
    MAX_RECENT_FAILOVERS, MAX_USAGE_BUCKETS, MAX_USAGE_LABEL_CHARS, UNKNOWN_USAGE_LABEL,
};
