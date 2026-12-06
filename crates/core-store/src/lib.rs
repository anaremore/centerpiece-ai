pub mod crypto;
pub mod error;
mod hardening;
mod profile;
pub mod recovery;
pub mod salient;
pub mod schema;
pub mod sqlite;
pub mod traits;

pub use crypto::{StoreKey, VaultCipher};
pub use error::{StoreError, StoreResult};
pub use hardening::{
    ForgetCounts, ForgetStore, PasskeyStore, StoredPasskey, MAX_PASSKEYS,
};
pub use recovery::{open_recovery_kit, seal_recovery_kit, RecoveryCode, RECOVERY_CODE_LEN};
pub use salient::salient_tokens;
pub use sqlite::SqliteStore;
pub use traits::{
    ApprovalFilter, ApprovalStore, AuditFilter, AuditStore, DeviceMetadataUpdate, DeviceStore, HealthMetricFilter,
    InsightFilter, InsightStore, LedgerFilter, LedgerStore, LocalSession, LocalSessionStore,
    GoalFilter, MemoryFilter, MemorySearchHit, MemoryStore, QueryEmbedding, ProfileStore, ProposalOutcome, UndoOutcome, UndoScope, RawCaptureFilter, RawCaptureStore,
    ScheduledJobStore, SecretVaultStore, SyncCursor, SyncCursorStatus, SyncCursorStore, TaskFilter,
    TaskStore, ThreadArchiveFilter, ThreadStore, TimeSeriesStore,
};
