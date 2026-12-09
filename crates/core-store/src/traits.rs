use std::collections::BTreeSet;
use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use core_types::lifecycle::{
    ConflictKind, ConflictResolution, ConflictStatus, FactKey, SupersessionError, SupersessionWitness,
};
use core_types::{
    ApprovalStatus, AuditEvent, CalendarEventRecord, ChatMessage, ChatThread, CreateSpace,
    DevicePlatform, DeviceRole, DomainTag, EmailRecord, HealthMetric, InsightResolutionReason,
    JobRun, LedgerTransaction, MemoryEntry, PairedDevice, PendingApproval, ProactiveInsight,
    ProfileProposal, ProfileRevision, ProposalDecision, ProposalDraft, RawCapture, ScheduledJob,
    Space, TaskItem, TaskStatus, TrustTaint, TrustedProposalSource, UpdateSpace, UserGoal,
    UserProfile, VaultPhotoBlob, VaultPhotoRecord,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::StoreResult;
use crate::search::{MessageSearchHit, ThreadCursor, ThreadPage};
use crate::usage::{UsageEvent, UsageSummary};

/// A browser session of the local web app, kept in `local_sessions` (ADR-014).
///
/// The cookie value is never stored: the store only knows its SHA-256, given to
/// [`LocalSessionStore::create_local_session`] and looked up with
/// [`LocalSessionStore::lookup_local_session_by_hash`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSession {
    pub id: Uuid,
    /// How the session was started, such as `launch-ticket` or `pasted-token`. Never secret.
    pub label: String,
    pub created_at: DateTime<Utc>,
    /// Moves forward while the session is used (rolling expiry).
    pub expires_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl LocalSession {
    /// Not revoked and not expired at `now`.
    #[must_use]
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }
}

/// Per-source synchronization cursor persisted in `sync_cursors`.
///
/// The `cursor` field is encrypted at rest in `cursor_enc` via `VaultCipher` with AAD
/// `sync_cursors:cursor:{source_slug}` so sync tokens, `ETag`s, and `UIDNEXT` values
/// never appear in plaintext on disk.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCursor {
    pub source_slug: String,
    pub cursor: String,
    pub last_synced_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for SyncCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncCursor")
            .field("source_slug", &self.source_slug)
            .field("cursor", &"[REDACTED]")
            .field("last_synced_at", &self.last_synced_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Metadata-only status view of a `sync_cursors` row. Never carries the encrypted cursor blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCursorStatus {
    pub source_slug: String,
    pub last_synced_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Filter parameters for querying `tasks` (pushed into SQL `WHERE`).
#[derive(Debug, Clone, Default)]
pub struct TaskFilter {
    pub status: Option<TaskStatus>,
    pub domain: Option<DomainTag>,
    pub trust: Option<TrustTaint>,
    pub due_before: Option<DateTime<Utc>>,
    /// Issue #83: only tasks created at or after this time.
    pub created_since: Option<DateTime<Utc>>,
    /// Issue #83: only tasks created at or before this time.
    pub created_until: Option<DateTime<Utc>>,
    pub limit: Option<usize>,
}

/// Filter parameters for querying `pending_approvals` (pushed into SQL `WHERE`).
#[derive(Debug, Clone, Default)]
pub struct ApprovalFilter {
    pub status: Option<ApprovalStatus>,
    pub limit: Option<usize>,
}

/// Filter parameters for querying `memories` (pushed into SQL `WHERE`).
#[derive(Debug, Clone, Default)]
pub struct MemoryFilter {
    pub domain: Option<DomainTag>,
    pub trust: Option<TrustTaint>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    /// Only memories with at least one `source_refs` entry starting with this text.
    pub source_ref_prefix: Option<String>,
    /// Issue #107 (`ADR-072`): only memories with at least one `source_refs` entry matching any
    /// of these source slugs on an exact delimiter boundary (`slug`, `slug:`, `slug/`, `slug#`),
    /// evaluated in a single parameterized SQL `EXISTS (...)` predicate before `LIMIT` truncation.
    pub source_ref_prefixes: Vec<String>,
    /// Issue #55 (ADR-033): leave out memories with any `source_refs` entry starting with this
    /// text. Used to keep sleep-time thread digests (`thread_distill:`) out of generic recall.
    pub exclude_source_ref_prefix: Option<String>,
    pub limit: Option<usize>,
    /// Issue #78 (ADR-048): every read is active-only by default, in SQL
    /// (`superseded_by IS NULL`). `true` also returns memories another one superseded (the UI's
    /// "Outdated" filter); recall never sets it.
    pub include_superseded: bool,
    /// Issue #78: `true` also returns archived memories (`archived_at IS NOT NULL`).
    pub include_archived: bool,
}

/// Where a memory stands in its lifecycle (Issue #78, ADR-048).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct MemoryLifecycle {
    /// The memory that replaces this one, if any.
    pub superseded_by: Option<Uuid>,
    pub superseded_at: Option<DateTime<Utc>>,
    pub archived_at: Option<DateTime<Utc>>,
}

impl MemoryLifecycle {
    /// Neither superseded nor archived: what recall reads.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.superseded_by.is_none() && self.archived_at.is_none()
    }
}

/// What [`MemoryStore::remember_memory`] did besides writing the memory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RememberOutcome {
    /// Older active duplicates that the new memory now supersedes.
    pub superseded: Vec<Uuid>,
    /// A trusted active duplicate that supersedes the new (untrusted) memory instead: an
    /// untrusted memory never hides a trusted one, so the trusted one wins.
    pub duplicate_of: Option<Uuid>,
    /// Conflict candidates opened (same subject, other content).
    pub conflicts: Vec<Uuid>,
}

/// A candidate conflict between an older and a newer memory. Ids and closed labels only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryConflict {
    pub id: Uuid,
    pub old_memory_id: Uuid,
    pub new_memory_id: Uuid,
    pub kind: ConflictKind,
    pub status: ConflictStatus,
    pub resolution: Option<ConflictResolution>,
    pub created_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

/// What [`MemoryStore::resolve_memory_conflict`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictResolveOutcome {
    /// Settled now.
    Resolved(MemoryConflict),
    /// Already settled earlier; nothing changed.
    NotOpen(MemoryConflict),
    /// The trust rule refuses the supersession this resolution needs; nothing changed.
    Refused(SupersessionError),
    /// The memory to keep is no longer active (archived or superseded meanwhile); nothing changed.
    Stale,
}

/// One side of a pair the contradiction judge read (Issue #80): the memory and the `updated_at`
/// it had when its text was read, so a judgment of text that was edited since is never recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JudgedMemoryRef {
    pub id: Uuid,
    pub updated_at: DateTime<Utc>,
}

/// What [`MemoryStore::open_judged_conflict`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JudgedConflictOutcome {
    /// A new `open` conflict, older memory first.
    Opened(MemoryConflict),
    /// The pair already has a conflict row (either order, any status); nothing changed.
    AlreadyRecorded,
    /// A memory is gone, no longer active, edited since it was read, or the two are in different
    /// domains; nothing changed.
    Stale,
}

/// What [`TaskStore::insert_task_deduplicated`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskInsertOutcome {
    /// Written (new, or the same id written again).
    Stored,
    /// An open task with the same normalized title and due time already exists; nothing written.
    Duplicate(Uuid),
}

/// Ranked search result from FTS5 BM25 and/or hybrid RRF vector search.
#[derive(Debug, Clone)]
pub struct MemorySearchHit {
    pub entry: MemoryEntry,
    pub score: f64,
    pub bm25_rank: Option<usize>,
    pub vector_rank: Option<usize>,
}

/// A query vector for the semantic leg of [`MemoryStore::search_memories_hybrid`] (Issue #41).
///
/// Only memories embedded by the same `model` are compared with it. A memory whose cosine
/// similarity is below `min_similarity` (or not above zero) is not a semantic hit, so a query
/// with nothing related in the store pulls in nothing. The vector is zeroized on drop and never
/// printed.
#[derive(Clone)]
pub struct QueryEmbedding {
    model: String,
    vector: Vec<f32>,
    min_similarity: f64,
}

impl QueryEmbedding {
    #[must_use]
    pub fn new(model: impl Into<String>, vector: Vec<f32>) -> Self {
        Self {
            model: model.into(),
            vector,
            min_similarity: 0.0,
        }
    }

    /// Semantic hits must reach `min_similarity` (cosine, `-1.0..=1.0`).
    #[must_use]
    pub fn with_min_similarity(mut self, min_similarity: f64) -> Self {
        self.min_similarity = min_similarity;
        self
    }

    #[must_use]
    pub fn model(&self) -> &str {
        &self.model
    }

    #[must_use]
    pub fn vector(&self) -> &[f32] {
        &self.vector
    }

    #[must_use]
    pub fn min_similarity(&self) -> f64 {
        self.min_similarity
    }
}

impl Drop for QueryEmbedding {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.vector);
    }
}

impl std::fmt::Debug for QueryEmbedding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryEmbedding")
            .field("model", &self.model)
            .field("dims", &self.vector.len())
            .field("min_similarity", &self.min_similarity)
            .finish()
    }
}

/// Filter parameters for querying `raw_captures` (pushed into SQL `WHERE`).
#[derive(Debug, Clone, Default)]
pub struct RawCaptureFilter {
    pub source: Option<String>,
    pub domain: Option<DomainTag>,
    pub trust: Option<TrustTaint>,
    pub unconsolidated_only: bool,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: Option<usize>,
    /// `false` (the default): oldest first, as the consolidator reads them. `true`: newest
    /// first, so a `limit` keeps the most recent captures (chat cards, Issue #17a).
    pub newest_first: bool,
}

/// Filter of [`VaultRecallStore::search_captures_hybrid`] (Issue #100, `ADR-061`). Every field is
/// applied in SQL, before any top-K, so rows it leaves out can never crowd out rows it keeps.
/// Expired captures are never returned.
#[derive(Debug, Clone, Default)]
pub struct CaptureSearchFilter {
    /// Both legs: only captures of these domains. Empty: every domain.
    pub domains: Vec<DomainTag>,
    /// The semantic leg only: narrows it further to these domains. Empty: no narrowing.
    pub semantic_domains: Vec<DomainTag>,
    /// Both legs: only captures stored with this trust.
    pub trust: Option<TrustTaint>,
    /// The lexical leg only (it decrypts what it scans): captured at or after this time.
    pub lexical_since: Option<DateTime<Utc>>,
    /// The lexical leg only: captures not yet consolidated.
    pub lexical_unconsolidated_only: bool,
    /// The lexical leg: how many of the query tokens a capture must contain as whole words
    /// (`crate::salient::overlap`); at least 1.
    pub min_overlap: usize,
    /// Most hits returned (default 20).
    pub limit: Option<usize>,
}

/// Filter of [`VaultRecallStore::search_tasks_hybrid`] (Issue #100, `ADR-061`). Every field is
/// applied in SQL, before any top-K.
#[derive(Debug, Clone, Default)]
pub struct TaskSearchFilter {
    /// Both legs: only tasks of these domains. Empty: every domain.
    pub domains: Vec<DomainTag>,
    /// The semantic leg only: narrows it further to these domains. Empty: no narrowing.
    pub semantic_domains: Vec<DomainTag>,
    /// Both legs: only tasks stored with this trust.
    pub trust: Option<TrustTaint>,
    /// Both legs: only `open` and `in_progress` tasks.
    pub open_only: bool,
    /// The lexical leg: how many of the query tokens a task's title must contain; at least 1.
    pub min_overlap: usize,
    /// Most hits returned (default 20).
    pub limit: Option<usize>,
}

/// A vault capture found by [`VaultRecallStore::search_captures_hybrid`], with its stored domain
/// and trust (in `capture`) and its place in each leg.
#[derive(Debug, Clone)]
pub struct CaptureSearchHit {
    pub capture: RawCapture,
    /// Reciprocal Rank Fusion score.
    pub score: f64,
    pub lexical_rank: Option<usize>,
    pub vector_rank: Option<usize>,
}

/// A task found by [`VaultRecallStore::search_tasks_hybrid`], with its stored domain and trust.
#[derive(Debug, Clone)]
pub struct TaskSearchHit {
    pub task: TaskItem,
    /// Reciprocal Rank Fusion score.
    pub score: f64,
    pub lexical_rank: Option<usize>,
    pub vector_rank: Option<usize>,
}

/// Filter parameters for querying `health_metrics` (ALL pushed into SQL `WHERE`).
#[derive(Debug, Clone, Default)]
pub struct HealthMetricFilter {
    pub metric_type: Option<String>,
    pub source: Option<String>,
    pub domain: Option<DomainTag>,
    pub trust: Option<TrustTaint>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: Option<usize>,
}

/// Filter parameters for querying `ledger_transactions` (ALL pushed into SQL `WHERE`).
#[derive(Debug, Clone, Default)]
pub struct LedgerFilter {
    pub account: Option<String>,
    pub category: Option<String>,
    pub merchant_contains: Option<String>,
    pub domain: Option<DomainTag>,
    pub trust: Option<TrustTaint>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: Option<usize>,
}

/// Filter parameters for querying `proactive_insights` (pushed into SQL `WHERE`).
#[derive(Debug, Clone, Default)]
pub struct InsightFilter {
    pub domain: Option<DomainTag>,
    pub unacknowledged_only: bool,
    pub since: Option<DateTime<Utc>>,
    pub limit: Option<usize>,
    /// Issue #69 & #104: only insights active at this time — not snoozed (`snoozed_until` unset
    /// or `<=` it) and not expired (`expires_at` unset or `>` it).
    pub active_at: Option<DateTime<Utc>>,
}

/// What `InsightStore::complete_insight` did (Issue #69).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InsightCompletion {
    /// Whether the insight went from unacknowledged to acknowledged (`false`: it already was).
    pub newly_acknowledged: bool,
    /// The task the insight is about, if any.
    pub task_id: Option<Uuid>,
    /// Whether that task went from open or in progress to done (`false`: no task, the task is
    /// gone, or it was already done or cancelled).
    pub task_completed: bool,
}

/// Maximum characters accepted in an audit log search query (Issue #117).
pub const MAX_AUDIT_QUERY_CHARS: usize = 200;
/// Maximum whitespace-separated terms evaluated per audit log search query (Issue #117).
pub const MAX_AUDIT_QUERY_TERMS: usize = 8;
/// Maximum audit rows decrypted and inspected in RAM during a single search request (Issue #117).
pub const MAX_AUDIT_SEARCH_SCAN: usize = 5_000;

/// Filter parameters for querying `audit_events`.
///
/// Metadata filters (`event_type`, `domain`, `trust`, `since`, `until`, `before_created_at`,
/// `before_id`) push into SQL `WHERE`; `query` runs strictly in RAM after `VaultCipher`
/// decryption with zero plaintext FTS index on disk and zero query logging (Issue #117).
#[derive(Clone, Default)]
pub struct AuditFilter {
    pub event_type: Option<String>,
    pub domain: Option<DomainTag>,
    pub trust: Option<TrustTaint>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub limit: Option<usize>,
    /// Keyset cursor timestamp (`created_at`), paired with `before_id` (Issue #117).
    pub before_created_at: Option<DateTime<Utc>>,
    /// Keyset cursor tie-breaker (`id`), paired with `before_created_at` (Issue #117).
    pub before_id: Option<Uuid>,
    /// Case-insensitive multi-term whitespace-split substring search in RAM after decryption.
    /// Never logged or persisted.
    pub query: Option<String>,
}

impl fmt::Debug for AuditFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditFilter")
            .field("event_type", &self.event_type)
            .field("domain", &self.domain)
            .field("trust", &self.trust)
            .field("since", &self.since)
            .field("until", &self.until)
            .field("limit", &self.limit)
            .field("before_created_at", &self.before_created_at)
            .field("before_id", &self.before_id)
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Opaque keyset cursor for [`AuditStore::query_audit_page`] (Issue #117).
///
/// Orders deterministically by `created_at DESC, id DESC` so rows with identical timestamps are
/// neither skipped nor repeated across pages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCursor {
    pub created_at: DateTime<Utc>,
    pub id: Uuid,
}

impl AuditCursor {
    /// Longest RFC 3339 timestamp portion accepted by [`Self::decode`].
    const MAX_TIMESTAMP_LEN: usize = 64;

    /// Encodes the cursor as `<rfc3339_utc_nanos>~<uuid>`.
    #[must_use]
    pub fn encode(&self) -> String {
        format!(
            "{}~{}",
            self.created_at
                .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
            self.id
        )
    }

    /// Decodes [`Self::encode`]'s representation; returns `None` for any malformed input.
    #[must_use]
    pub fn decode(raw: &str) -> Option<Self> {
        let (created_at, id) = raw.split_once('~')?;
        if created_at.len() > Self::MAX_TIMESTAMP_LEN {
            return None;
        }
        let parsed = DateTime::parse_from_rfc3339(created_at)
            .ok()?
            .with_timezone(&Utc);
        Some(Self {
            created_at: parsed,
            id: Uuid::parse_str(id).ok()?,
        })
    }
}

/// One page of audit events returned by [`AuditStore::query_audit_page`] (Issue #117).
#[derive(Debug, Clone)]
pub struct AuditPage {
    pub events: Vec<AuditEvent>,
    /// Cursor to pass as `(before_created_at, before_id)` for the next page when `has_more` is
    /// `true`. When a search hits [`MAX_AUDIT_SEARCH_SCAN`] before collecting `limit` matches,
    /// this points to the last *scanned* row so pagination resumes without skips or repeats.
    pub next_cursor: Option<AuditCursor>,
    pub has_more: bool,
}

/// What `PATCH /api/v1/devices/:id` may change (Issue #10b). `None` keeps the stored value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceMetadataUpdate {
    pub name: Option<String>,
    pub platform: Option<DevicePlatform>,
    pub role: Option<DeviceRole>,
}

#[async_trait]
pub trait DeviceStore: Send + Sync {
    async fn upsert_device(&self, device: &PairedDevice) -> StoreResult<()>;
    async fn get_device(&self, id: Uuid) -> StoreResult<Option<PairedDevice>>;
    async fn get_device_by_public_key(&self, public_key: &str) -> StoreResult<Option<PairedDevice>>;
    async fn list_devices(&self, include_revoked: bool) -> StoreResult<Vec<PairedDevice>>;
    /// Renames a device or changes its platform or role. Callers validate the values.
    /// `Ok(None)` if there is no such device or it is revoked.
    async fn update_device_metadata(
        &self,
        id: Uuid,
        update: &DeviceMetadataUpdate,
    ) -> StoreResult<Option<PairedDevice>>;
    async fn revoke_device(&self, id: Uuid, revoked_at: DateTime<Utc>) -> StoreResult<bool>;
    async fn revoke_all_devices(&self, revoked_at: DateTime<Utc>) -> StoreResult<u64>;
    async fn touch_device_seen(&self, id: Uuid, seen_at: DateTime<Utc>) -> StoreResult<()>;
}

/// Which threads [`ThreadStore::list_threads_filtered`] returns (Issue #21).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ThreadArchiveFilter {
    /// Threads that are not archived. What the thread rail shows.
    #[default]
    Active,
    /// Archived threads only.
    Archived,
    /// Both.
    All,
}

#[async_trait]
pub trait ThreadStore: Send + Sync {
    async fn create_thread(&self, thread: &ChatThread) -> StoreResult<()>;
    async fn get_thread(&self, id: Uuid) -> StoreResult<Option<ChatThread>>;
    /// The most recently updated active (not archived) threads.
    async fn list_threads(&self, limit: usize) -> StoreResult<Vec<ChatThread>> {
        self.list_threads_filtered(limit, ThreadArchiveFilter::Active)
            .await
    }
    /// The most recently updated threads that match `filter`, newest first.
    async fn list_threads_filtered(
        &self,
        limit: usize,
        filter: ThreadArchiveFilter,
    ) -> StoreResult<Vec<ChatThread>>;
    /// Issue #68: one page of the threads that match `filter`, newest first (`updated_at DESC`,
    /// then `id DESC`), starting after `before` when given. `next_cursor` is `Some` while more
    /// remain. Threads with equal timestamps are neither skipped nor repeated across pages.
    async fn list_threads_page(
        &self,
        limit: usize,
        filter: ThreadArchiveFilter,
        before: Option<ThreadCursor>,
    ) -> StoreResult<ThreadPage>;
    /// Issue #68: case-insensitive search of thread titles and of the most recent
    /// [`crate::search::MAX_SEARCH_SCAN_MESSAGES`] user and assistant messages, decrypted in RAM
    /// only (there is no plaintext index on disk). At most `limit` hits: matching titles first,
    /// then messages newest first, with bounded snippets and no `[Action run: …]` breadcrumbs.
    async fn search_messages(
        &self,
        query: &str,
        filter: ThreadArchiveFilter,
        limit: usize,
    ) -> StoreResult<Vec<MessageSearchHit>>;
    /// Archives (`Some`) or unarchives (`None`) a thread, without touching its `updated_at`.
    /// `None` if there is no such thread.
    async fn set_thread_archived(
        &self,
        id: Uuid,
        archived_at: Option<DateTime<Utc>>,
    ) -> StoreResult<Option<ChatThread>>;
    /// Replaces a thread's title, encrypted with its row-bound AAD, without touching its
    /// `updated_at`. `None` if there is no such thread.
    async fn rename_thread(&self, id: Uuid, title: &str) -> StoreResult<Option<ChatThread>>;
    /// Deletes a thread and, by `ON DELETE CASCADE`, all its messages and their cards. `false`
    /// if there was no such thread.
    async fn delete_thread(&self, id: Uuid) -> StoreResult<bool>;
    /// Monotonically adds domains and trust taint to a thread, and optionally locks it local-only.
    /// Once `locked_local` is `true`, it can never be unlocked back to `false`.
    ///
    /// Issue #38: the taint is a summary for display. Routing decides per turn from each stored
    /// message's own `domains` and `pinned_local`; `locked_local` is only an explicit lock (a
    /// thread created locked), which the router honours but never sets on its own.
    async fn update_thread_taint(
        &self,
        id: Uuid,
        domains: &BTreeSet<DomainTag>,
        trust: TrustTaint,
        lock_local: bool,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<ChatThread>;
    /// Stores a message with its own domains and `pinned_local`, and adds its taint to the
    /// thread's summary. Never locks the thread (Issue #38).
    async fn append_message(&self, message: &ChatMessage) -> StoreResult<()>;
    async fn list_messages(&self, thread_id: Uuid, limit: Option<usize>) -> StoreResult<Vec<ChatMessage>>;
    /// Issue #101b: creates a thread tagged as owned by scheduled job `job_id` so the
    /// scheduled-thread auto-reaper can prune old untouched briefing threads per job.
    async fn create_scheduled_thread(&self, thread: &ChatThread, job_id: Uuid) -> StoreResult<()> {
        let _ = job_id;
        self.create_thread(thread).await
    }
    /// Issue #101b: deletes untouched scheduled threads owned by `job_id` beyond the newest
    /// `keep_newest` threads (`created_at DESC, id DESC`), strictly skipping any thread where the
    /// user has sent a follow-up message (more than one `user` message). Returns deleted thread IDs.
    async fn reap_scheduled_threads(
        &self,
        job_id: Uuid,
        keep_newest: usize,
    ) -> StoreResult<Vec<Uuid>> {
        let _ = (job_id, keep_newest);
        Ok(Vec::new())
    }
}

#[async_trait]
pub trait TaskStore: Send + Sync {
    async fn upsert_task(&self, task: &TaskItem) -> StoreResult<()>;
    async fn get_task(&self, id: Uuid) -> StoreResult<Option<TaskItem>>;
    async fn list_tasks(&self, filter: &TaskFilter) -> StoreResult<Vec<TaskItem>>;
    async fn delete_task(&self, id: Uuid) -> StoreResult<bool>;
    /// Issue #78 Phase-0 dedup (no LLM): writes `task` unless an open or in-progress task in the
    /// same domain has the same normalized title (`core_types::normalize_dedup_text`) and the same
    /// due time (both unset counts as the same). A duplicate is only skipped when the existing
    /// task is at least as trusted: a trusted task is never folded into an untrusted one. The
    /// same id written again is an update, not a duplicate. Atomic with other writes.
    async fn insert_task_deduplicated(&self, task: &TaskItem) -> StoreResult<TaskInsertOutcome>;
}

#[async_trait]
pub trait ApprovalStore: Send + Sync {
    async fn create_approval(&self, approval: &PendingApproval) -> StoreResult<()>;
    async fn get_approval(&self, id: Uuid) -> StoreResult<Option<PendingApproval>>;
    async fn list_approvals(&self, filter: &ApprovalFilter) -> StoreResult<Vec<PendingApproval>>;
    async fn decide_approval(
        &self,
        id: Uuid,
        status: ApprovalStatus,
        decided_at: DateTime<Utc>,
    ) -> StoreResult<bool>;
    /// Atomically moves an `Approved`, unexpired approval to `Executed`.
    ///
    /// Returns `true` for exactly one caller per approval. Only that caller may run the action.
    async fn claim_approval_for_execution(&self, id: Uuid, now: DateTime<Utc>)
        -> StoreResult<bool>;
}

#[async_trait]
pub trait MemoryStore: Send + Sync {
    async fn upsert_memory(&self, entry: &MemoryEntry) -> StoreResult<()>;
    async fn get_memory(&self, id: Uuid) -> StoreResult<Option<MemoryEntry>>;
    async fn delete_memory(&self, id: Uuid) -> StoreResult<bool>;
    async fn list_memories(&self, filter: &MemoryFilter) -> StoreResult<Vec<MemoryEntry>>;
    /// Full-text search backed by SQLite FTS5 BM25 ranking with SQL `WHERE` filtering.
    async fn search_memories_fts(
        &self,
        query: &str,
        filter: &MemoryFilter,
    ) -> StoreResult<Vec<MemorySearchHit>>;
    /// Turn-context retrieval: BM25 `OR` over the salient tokens of `query`
    /// (`crate::salient::salient_tokens`), keeping only memories that contain at least
    /// `crate::salient::min_overlap` of them as whole words. Filters apply as in
    /// [`Self::search_memories_fts`], which stays strict (all words) for `/memory?q=`.
    async fn search_memories_salient(
        &self,
        query: &str,
        filter: &MemoryFilter,
    ) -> StoreResult<Vec<MemorySearchHit>>;
    /// Hybrid lexical + semantic search fused via Reciprocal Rank Fusion (`1 / (60 + rank)`).
    ///
    /// The lexical leg is [`Self::search_memories_fts`] (FTS5 BM25 under `sqlcipher`, the
    /// decrypted-token scan otherwise); an empty or all-punctuation `query` skips it. The
    /// semantic leg runs only with `query_embedding`: it decrypts the AEAD-sealed embeddings of
    /// that model's rows (filters applied in SQL), skips any that fail to decrypt, differ in
    /// length or hold a non-finite value, and ranks the rest by cosine similarity. With `None`
    /// the result is the lexical leg alone.
    async fn search_memories_hybrid(
        &self,
        query: &str,
        query_embedding: Option<&QueryEmbedding>,
        filter: &MemoryFilter,
    ) -> StoreResult<Vec<MemorySearchHit>>;
    /// Seals `embedding` (made by the local `model`) for memory `id` with the vault AEAD, bound
    /// to `memories:embedding:{id}:{domain}:{trust}:{model}`, replacing any earlier one. The
    /// plaintext `embedding` column stays `NULL`. Returns `false` if there is no such memory.
    /// Refuses an empty, oversized or non-finite vector and a malformed model name.
    async fn set_memory_embedding(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
    ) -> StoreResult<bool>;
    /// Same as [`Self::set_memory_embedding`], but succeeds only if the memory's `updated_at`
    /// still equals `expected_updated_at` inside the write transaction. Prevents a slow background
    /// embed pass from storing an embedding of pre-edit text over a newer edit.
    async fn set_memory_embedding_if_unchanged(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
        expected_updated_at: DateTime<Utc>,
    ) -> StoreResult<bool>;
    /// Newest first, up to `limit` memories with no embedding by `model` (none at all, or one
    /// by another model), for a bounded backfill.
    async fn list_unembedded_memories(
        &self,
        model: &str,
        limit: usize,
    ) -> StoreResult<Vec<MemoryEntry>>;

    /// Issue #78 (ADR-048): writes `entry` like [`Self::upsert_memory`] and, in the same
    /// transaction, records its `fact_key` (a keyed blind index of `key` and the domain) and
    /// deduplicates it against the other *active* memories with the same key:
    ///
    /// - same fact (an `Exact` key, or a `Subject` key with the same normalized content): the
    ///   new memory supersedes them — unless it is untrusted and a trusted one exists, in which
    ///   case that trusted memory supersedes the new one instead;
    /// - same subject, other content: an `open` conflict candidate is recorded; both stay active.
    ///
    /// Every supersession goes through a [`SupersessionWitness`]. A memory that is already
    /// archived or superseded (the same id written again) is written but not deduplicated.
    async fn remember_memory(&self, entry: &MemoryEntry, key: &FactKey) -> StoreResult<RememberOutcome>;
    /// Marks `witness.predecessor()` superseded by `witness.successor()` at `at`. Re-checks, in
    /// the write transaction, that both exist with the witnessed trusts and that the successor is
    /// active; `Ok(false)` (nothing changed) otherwise. Untrusted over trusted cannot be
    /// witnessed, and a SQLite trigger refuses it as a last line.
    async fn supersede_memory(&self, witness: SupersessionWitness, at: DateTime<Utc>) -> StoreResult<bool>;
    /// Hides a memory from recall. `Ok(None)` if there is no such memory; an archived memory
    /// keeps its first `archived_at`.
    async fn archive_memory(&self, id: Uuid, at: DateTime<Utc>) -> StoreResult<Option<MemoryLifecycle>>;
    /// Makes a memory active again (clears `archived_at` and `superseded_by`). Its successor, if
    /// any, stays active too. `Ok(None)` if there is no such memory.
    async fn restore_memory(&self, id: Uuid) -> StoreResult<Option<MemoryLifecycle>>;
    /// The lifecycle of each of `ids` that exists.
    async fn memory_lifecycles(
        &self,
        ids: &[Uuid],
    ) -> StoreResult<std::collections::HashMap<Uuid, MemoryLifecycle>>;
    /// Newest first; only `status` if given.
    async fn list_memory_conflicts(
        &self,
        status: Option<ConflictStatus>,
        limit: usize,
    ) -> StoreResult<Vec<MemoryConflict>>;
    async fn get_memory_conflict(&self, id: Uuid) -> StoreResult<Option<MemoryConflict>>;
    /// Settles an open conflict: `KeepOld` supersedes the newer memory by the older one,
    /// `KeepNew` the older by the newer (each through a [`SupersessionWitness`] built from the
    /// stored trusts in the same transaction), `KeepBoth` only dismisses the candidate.
    /// `Ok(None)` if there is no such conflict.
    async fn resolve_memory_conflict(
        &self,
        id: Uuid,
        resolution: ConflictResolution,
        at: DateTime<Utc>,
    ) -> StoreResult<Option<ConflictResolveOutcome>>;
    /// Issue #80 (ADR-050): whether `a` and `b` already have a conflict row, in either order and
    /// whatever its status (a dismissed pair is never raised again).
    async fn has_memory_conflict(&self, a: Uuid, b: Uuid) -> StoreResult<bool>;
    /// Issue #80 (ADR-050): records the idle-time judge's verdict on a pair as an `open` conflict
    /// for the user to settle. In one write transaction: both memories must exist, be active,
    /// share a domain and still have the `updated_at` they were read with, and the pair must have
    /// no conflict row yet. The older memory (`created_at`, then id) becomes `old_memory_id`.
    /// Never supersedes, archives or changes a memory. `kind` must be a judged kind.
    async fn open_judged_conflict(
        &self,
        a: JudgedMemoryRef,
        b: JudgedMemoryRef,
        kind: ConflictKind,
        at: DateTime<Utc>,
    ) -> StoreResult<JudgedConflictOutcome>;
}

#[async_trait]
pub trait RawCaptureStore: Send + Sync {
    async fn insert_raw_capture(&self, capture: &RawCapture) -> StoreResult<()>;
    async fn list_raw_captures(&self, filter: &RawCaptureFilter) -> StoreResult<Vec<RawCapture>>;
    async fn mark_consolidated(&self, ids: &[Uuid]) -> StoreResult<u64>;
    /// Purges all raw captures whose `expires_at <= now`.
    async fn purge_expired_raw_captures(&self, now: DateTime<Utc>) -> StoreResult<u64>;
    /// Panic "Forget Last 15m / 1h" control: deletes all raw captures with `captured_at >= since`.
    async fn purge_since(&self, since: DateTime<Utc>) -> StoreResult<u64>;
    /// Deletes every raw capture belonging to `source` (connector disconnect / scope-narrowing cleanup).
    async fn delete_raw_captures_by_source(&self, source: &str) -> StoreResult<u64>;
}

/// Issue #100 (`ADR-061`): encrypted local semantic hybrid recall over vault captures (mail,
/// calendar, notes, ...) and tasks, on the same footing as memories (Issue #41, `ADR-027`).
///
/// Embeddings are sealed with the vault AEAD, bound to the row: captures to
/// `captures:embedding:{id}:{domain}:{trust}:{model}`, tasks to
/// `tasks:embedding:{id}:{domain}:{trust}:{model}`. No plaintext vector is ever stored.
#[async_trait]
pub trait VaultRecallStore: Send + Sync {
    /// Hybrid lexical + semantic search over unexpired captures, fused by Reciprocal Rank Fusion.
    ///
    /// Lexical leg: the captures in the filter's window, oldest first (at most
    /// `crate::sqlite::MAX_CAPTURE_LEXICAL_SCAN` of them), that contain at least `min_overlap` of
    /// `tokens` as whole words. Semantic leg, only with `query_embedding`: the captures embedded by
    /// its model whose cosine similarity reaches its `min_similarity` (and is above zero); a
    /// sealed embedding that does not open under its row's AAD, or differs in length, is skipped.
    /// With `None` the result is the lexical leg alone, in its own order.
    async fn search_captures_hybrid(
        &self,
        tokens: &[String],
        query_embedding: Option<&QueryEmbedding>,
        filter: &CaptureSearchFilter,
    ) -> StoreResult<Vec<CaptureSearchHit>>;
    /// The same over tasks. The lexical leg matches titles (by priority, then age; at most
    /// `crate::sqlite::MAX_TASK_LEXICAL_SCAN` tasks), the semantic leg the title and notes.
    async fn search_tasks_hybrid(
        &self,
        tokens: &[String],
        query_embedding: Option<&QueryEmbedding>,
        filter: &TaskSearchFilter,
    ) -> StoreResult<Vec<TaskSearchHit>>;
    /// Seals `embedding` (made by the local `model`) for capture `id`, replacing any earlier one.
    /// Captures are never updated in place, so no compare-and-set is needed: the domain and trust
    /// are re-checked in the write transaction. `false` if there is no such capture. Refuses an
    /// empty, oversized or non-finite vector and a malformed model name.
    async fn set_capture_embedding(&self, id: Uuid, model: &str, embedding: &[f32]) -> StoreResult<bool>;
    /// Seals `embedding` for task `id`, only if its `updated_at` still equals
    /// `expected_updated_at` inside the write transaction (as `set_memory_embedding_if_unchanged`),
    /// so a slow embed of pre-edit text never lands over a newer edit.
    async fn set_task_embedding_if_unchanged(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
        expected_updated_at: DateTime<Utc>,
    ) -> StoreResult<bool>;
    /// Newest first, up to `limit` unexpired captures with no embedding by `model`.
    async fn list_unembedded_captures(&self, model: &str, limit: usize) -> StoreResult<Vec<RawCapture>>;
    /// Most recently updated first, up to `limit` open or in-progress tasks with no embedding by
    /// `model`.
    async fn list_unembedded_tasks(&self, model: &str, limit: usize) -> StoreResult<Vec<TaskItem>>;
}

#[async_trait]
pub trait TimeSeriesStore: Send + Sync {
    async fn insert_health_metric(&self, metric: &HealthMetric) -> StoreResult<()>;
    async fn insert_health_metrics_batch(&self, metrics: &[HealthMetric]) -> StoreResult<usize>;
    async fn query_health_metrics(
        &self,
        filter: &HealthMetricFilter,
    ) -> StoreResult<Vec<HealthMetric>>;
    /// The distinct `metric_type`s stored, sorted, at most 256.
    async fn list_health_metric_types(&self) -> StoreResult<Vec<String>>;
}

#[async_trait]
pub trait LedgerStore: Send + Sync {
    async fn insert_transaction(&self, tx: &LedgerTransaction) -> StoreResult<()>;
    async fn insert_transactions_batch(&self, txs: &[LedgerTransaction]) -> StoreResult<usize>;
    async fn query_transactions(
        &self,
        filter: &LedgerFilter,
    ) -> StoreResult<Vec<LedgerTransaction>>;
    /// Recent transactions whose merchant or category contains one of `tokens` (lowercase
    /// salient tokens) as a whole word, newest first, at most `limit`. Only the newest
    /// [`crate::salient::LEDGER_SCAN_LIMIT`] rows are considered.
    async fn search_transactions_salient(
        &self,
        tokens: &[String],
        limit: usize,
    ) -> StoreResult<Vec<LedgerTransaction>>;
}

#[async_trait]
pub trait InsightStore: Send + Sync {
    async fn insert_insight(&self, insight: &ProactiveInsight) -> StoreResult<()>;
    async fn list_insights(&self, filter: &InsightFilter) -> StoreResult<Vec<ProactiveInsight>>;
    /// Issue #104 (`ADR-066`): active Pulse insights at `now` (unacknowledged, not snoozed, and
    /// excluding rows where `expires_at IS NOT NULL AND expires_at <= now`).
    async fn list_active_insights(
        &self,
        now: DateTime<Utc>,
        limit: Option<usize>,
    ) -> StoreResult<Vec<ProactiveInsight>> {
        self.list_insights(&InsightFilter {
            unacknowledged_only: true,
            active_at: Some(now),
            limit,
            ..InsightFilter::default()
        })
        .await
    }
    async fn acknowledge_insight(&self, id: Uuid) -> StoreResult<bool>;
    /// Atomically acknowledges an insight if it exists (recording `resolution_reason = 'dismissed'`).
    ///
    /// Returns `Ok(None)` when no insight with `id` exists, `Ok(Some(true))` when it transitioned
    /// from unacknowledged to acknowledged, and `Ok(Some(false))` when it was already acknowledged.
    async fn acknowledge_insight_idempotent(&self, id: Uuid) -> StoreResult<Option<bool>>;
    /// Issue #104 (`ADR-066`): resolves an active insight with an explicit `reason`.
    /// Returns `true` if the row transitioned from active to resolved, `false` if absent or
    /// already resolved.
    async fn resolve_insight(
        &self,
        id: Uuid,
        reason: InsightResolutionReason,
    ) -> StoreResult<bool>;
    /// Issue #104 (`ADR-066`): resolves all active insights whose `expires_at <= now` with
    /// `InsightResolutionReason::Expired`. Returns the number of rows expired.
    async fn expire_stale_insights(&self, now: DateTime<Utc>) -> StoreResult<usize>;
    /// Issue #104 (`ADR-066`): resolves all active insights linked to `task_id` with `reason`.
    /// Returns the number of rows resolved.
    async fn resolve_insights_by_task(
        &self,
        task_id: Uuid,
        reason: InsightResolutionReason,
    ) -> StoreResult<usize>;
    /// Issue #104 (`ADR-066`): resolves all active insights whose `fingerprint` equals
    /// `fingerprint` exactly, with `reason`. Returns the number of rows resolved.
    async fn resolve_insights_by_fingerprint(
        &self,
        fingerprint: &str,
        reason: InsightResolutionReason,
    ) -> StoreResult<usize>;
    /// Issue #104 (`ADR-066`): resolves all active insights whose `fingerprint` starts with
    /// `prefix` (escaping LIKE wildcards `%`/`_`/`\` and enforcing case-sensitive prefix match),
    /// with `reason`. Returns `Ok(0)` for an empty prefix.
    async fn resolve_insights_by_dedup_prefix(
        &self,
        prefix: &str,
        reason: InsightResolutionReason,
    ) -> StoreResult<usize>;
    /// Issue #72: the fingerprint (`<rule id>:<…>`, plaintext metadata) of an insight, without
    /// decrypting its text. `Ok(None)` when no insight with `id` exists.
    async fn insight_fingerprint(&self, id: Uuid) -> StoreResult<Option<String>>;
    /// Issue #69: hides an insight from `InsightFilter::active_at` listings until `until`.
    /// Returns `false` when no insight with `id` exists.
    async fn snooze_insight(&self, id: Uuid, until: DateTime<Utc>) -> StoreResult<bool>;
    /// Issue #69 & #104: acknowledges an insight (`resolution_reason = 'done'`) and, in the same
    /// transaction, marks its linked task (if any, and still open or in progress) done at `now`.
    /// `Ok(None)` when no insight with `id` exists.
    async fn complete_insight(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<InsightCompletion>>;
    /// Atomically checks whether `fingerprint` is in cooldown at `now`.
    /// Returns `Ok(true)` if the insight is allowed to fire (and records/updates its cooldown),
    /// or `Ok(false)` if deduplicated within an active cooldown window.
    async fn check_and_record_fingerprint(
        &self,
        fingerprint: &str,
        now: DateTime<Utc>,
        cooldown: Duration,
    ) -> StoreResult<bool>;
    async fn is_fingerprint_in_cooldown(
        &self,
        fingerprint: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<bool>;
}

#[async_trait]
pub trait AuditStore: Send + Sync {
    async fn append_audit_event(&self, event: &AuditEvent) -> StoreResult<()>;
    async fn query_audit_events(&self, filter: &AuditFilter) -> StoreResult<Vec<AuditEvent>>;
    /// Issue #117: returns one keyset-paginated page of audit events ordered by
    /// `created_at DESC, id DESC`, optionally filtered in RAM after `VaultCipher` decryption.
    async fn query_audit_page(&self, filter: &AuditFilter) -> StoreResult<AuditPage>;
}

/// Issue #63a (`ADR-040`): the append-only, zero-PII usage ledger (`usage_events`).
#[async_trait]
pub trait UsageStore: Send + Sync {
    /// Appends one row. The provider kind, profile label and model are cleaned first
    /// ([`crate::usage::sanitize_profile_label`], [`crate::usage::sanitize_model_label`]), so a
    /// path or free text never reaches the ledger.
    async fn record_usage_event(&self, event: &UsageEvent) -> StoreResult<()>;

    /// The sum of `cost_micro_usd` over the rows created at or after `since`: one query over the
    /// `created_at` index, nothing decrypted.
    async fn sum_cost_micro_usd_since(&self, since: DateTime<Utc>) -> StoreResult<u64>;

    /// When the ledger started recording (when the database gained it). Spending before then is
    /// only in the audit trail. `None` if that is not known.
    async fn usage_ledger_started_at(&self) -> StoreResult<Option<DateTime<Utc>>>;

    /// Everything since `since`, aggregated in SQL: totals per lane and per profile, per-lane
    /// buckets of `bucket_secs` seconds (at most [`crate::usage::MAX_USAGE_BUCKETS`]), the average
    /// reflex duration and the most recent failovers.
    async fn query_usage_summary(
        &self,
        since: DateTime<Utc>,
        bucket_secs: i64,
    ) -> StoreResult<UsageSummary>;
}

#[async_trait]
pub trait SecretVaultStore: Send + Sync {
    async fn put_secret(&self, key: &str, value: &[u8]) -> StoreResult<()>;
    async fn get_secret(&self, key: &str) -> StoreResult<Option<Zeroizing<Vec<u8>>>>;
    async fn delete_secret(&self, key: &str) -> StoreResult<bool>;
    async fn list_secret_keys(&self) -> StoreResult<Vec<String>>;
}

#[async_trait]
pub trait ScheduledJobStore: Send + Sync {
    async fn upsert_scheduled_job(&self, job: &ScheduledJob) -> StoreResult<()>;
    async fn get_scheduled_job(&self, id: Uuid) -> StoreResult<Option<ScheduledJob>>;
    async fn list_scheduled_jobs(&self, enabled_only: bool) -> StoreResult<Vec<ScheduledJob>>;
    async fn delete_scheduled_job(&self, id: Uuid) -> StoreResult<bool>;
    /// Returns all enabled scheduled jobs whose `next_run_at` is `<= now`, ordered by `next_run_at ASC`.
    async fn list_due_jobs(&self, now: DateTime<Utc>) -> StoreResult<Vec<ScheduledJob>>;
    /// Returns only the IDs of enabled jobs whose `next_run_at <= now`, ordered by `next_run_at ASC`,
    /// without decoding encrypted/JSON columns so one corrupt row never aborts healthy due jobs.
    async fn list_due_job_ids(&self, now: DateTime<Utc>) -> StoreResult<Vec<Uuid>>;
    /// Atomically claims a due slot by advancing `next_run_at` (and optionally disabling one-shot
    /// jobs) only when `enabled = 1 AND next_run_at = expected_next_run_at`.
    /// Never inserts, never re-enables, and never modifies safety or action columns.
    async fn claim_scheduled_job_slot(
        &self,
        id: Uuid,
        expected_next_run_at: DateTime<Utc>,
        new_next_run_at: Option<DateTime<Utc>>,
        disable_after_claim: bool,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<bool>;
    /// Updates only `last_run_at`, `last_outcome_enc`, `consecutive_failures` (when `Some`), and
    /// `updated_at` for an existing job. Returns `Ok(false)` without inserting if the job was
    /// deleted mid-run.
    async fn record_scheduled_job_outcome(
        &self,
        id: Uuid,
        last_run_at: DateTime<Utc>,
        last_outcome: &str,
        consecutive_failures: Option<u32>,
        updated_at: DateTime<Utc>,
    ) -> StoreResult<bool>;
    async fn record_job_run(&self, run: &JobRun) -> StoreResult<()>;
    /// Returns recent `JobRun` records for `job_id`, newest first.
    async fn list_job_runs(&self, job_id: Uuid, limit: usize) -> StoreResult<Vec<JobRun>>;
    /// Issue #101 (`ADR-062`): the earliest `next_run_at` of any enabled job, so the daemon's
    /// scheduler loop can sleep until it instead of polling. Reads no encrypted column. The
    /// default (`None`) only makes the loop fall back to its polling period.
    async fn next_scheduled_run_at(&self) -> StoreResult<Option<DateTime<Utc>>> {
        Ok(None)
    }
}

#[async_trait]
pub trait SyncCursorStore: Send + Sync {
    async fn get_sync_cursor(&self, source_slug: &str) -> StoreResult<Option<SyncCursor>>;
    async fn upsert_sync_cursor(&self, cursor: &SyncCursor) -> StoreResult<()>;
    async fn delete_sync_cursor(&self, source_slug: &str) -> StoreResult<bool>;
    /// Lists metadata-only sync statuses for all persisted cursors, ordered by `source_slug`.
    async fn list_sync_cursor_statuses(&self) -> StoreResult<Vec<SyncCursorStatus>>;
}

#[async_trait]
pub trait LocalSessionStore: Send + Sync {
    /// Stores a new session under the SHA-256 of its cookie value. Fails if the hash exists.
    async fn create_local_session(
        &self,
        session: &LocalSession,
        token_hash: &[u8; 32],
    ) -> StoreResult<()>;
    /// The session with this hash, only if it is still active at `now`.
    async fn lookup_local_session_by_hash(
        &self,
        token_hash: &[u8; 32],
        now: DateTime<Utc>,
    ) -> StoreResult<Option<LocalSession>>;
    /// Records use and moves the expiry. Never revives a revoked session; `Ok(false)` then.
    async fn touch_local_session(
        &self,
        id: Uuid,
        seen_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> StoreResult<bool>;
    /// `Ok(false)` if the session does not exist or was already revoked.
    async fn revoke_local_session(&self, id: Uuid, revoked_at: DateTime<Utc>) -> StoreResult<bool>;
    /// Revokes every session not yet revoked and returns how many.
    async fn revoke_all_local_sessions(&self, revoked_at: DateTime<Utc>) -> StoreResult<u64>;
    /// Newest first.
    async fn list_local_sessions(&self, include_revoked: bool) -> StoreResult<Vec<LocalSession>>;
}

/// Which goals [`ProfileStore::list_user_goals`] returns. Newest first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GoalFilter {
    pub domain: Option<DomainTag>,
    pub active_only: bool,
}

/// Which change [`ProfileStore::undo_last_profile_change`] may roll back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoScope {
    /// Whatever the latest revision is (Pulse's "Undo last change").
    Latest,
    /// Only if the latest revision is this one (an inline `[Undo]` for a specific change).
    Revision(Uuid),
    /// Only if the latest revision was made at or after this instant ("undo that" in chat).
    CreatedSince(DateTime<Utc>),
}

/// What an undo did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoOutcome {
    /// The latest revision was rolled back.
    Undone(ProfileRevision),
    /// Nothing to undo: no revisions, or the latest is older than a `CreatedSince` cutoff.
    Nothing,
    /// `UndoScope::Revision` named a revision that is no longer the latest; nothing changed.
    Stale,
}

/// What deciding a proposal did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalOutcome {
    pub proposal: ProfileProposal,
    /// The recorded change, when an approval added something new (`None` for a dismissal, or
    /// when the same goal or style was already there).
    pub revision: Option<ProfileRevision>,
}

/// The user's evolving profile (Issue #12d): style, goals, proposals and an undo ring.
///
/// Every method that introduces new text takes a [`TrustedProposalSource`], which untrusted
/// input cannot produce. Removing (archive, dismiss, undo) needs none. Every change to style or
/// goals records a `profile_revisions` snapshot in the same transaction, so
/// [`Self::undo_last_profile_change`] always restores exactly the state before it.
///
/// Limit: only the newest `MAX_STORED_GOALS` goals are kept, so once older archived goals are
/// trimmed, undoing a revision from before the trim cannot bring those goals back.
#[async_trait]
pub trait ProfileStore: Send + Sync {
    async fn get_user_profile(&self) -> StoreResult<UserProfile>;
    async fn list_user_goals(&self, filter: &GoalFilter) -> StoreResult<Vec<UserGoal>>;
    /// Adds a communication-style directive (validated with `validate_style_text`). `Ok(None)` if
    /// the same directive is already there. Beyond `MAX_STYLE_DIRECTIVES` the oldest gives way.
    async fn add_style_directive(
        &self,
        source: &TrustedProposalSource,
        text: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<ProfileRevision>>;
    /// Adds an active goal (validated with `validate_goal_text`, never `Public`). `Ok(None)` if the
    /// same active goal is already there. Fails beyond `MAX_ACTIVE_GOALS` active goals.
    async fn create_user_goal(
        &self,
        source: &TrustedProposalSource,
        domain: DomainTag,
        text: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<(UserGoal, ProfileRevision)>>;
    /// `Ok(None)` if there is no such active goal.
    async fn archive_user_goal(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<ProfileRevision>>;
    /// Creates a pending proposal that expires after `PROPOSAL_TTL_DAYS`. `Ok(None)` if the same
    /// text is already pending or already in the profile, or `MAX_PENDING_PROPOSALS` are pending.
    async fn create_profile_proposal(
        &self,
        source: &TrustedProposalSource,
        draft: &ProposalDraft,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<ProfileProposal>>;
    /// Pending, unexpired proposals (oldest first) when `pending_only`; otherwise every proposal.
    async fn list_profile_proposals(
        &self,
        now: DateTime<Utc>,
        pending_only: bool,
    ) -> StoreResult<Vec<ProfileProposal>>;
    /// `Ok(None)` if the proposal does not exist, was decided already, or has expired. An approval
    /// applies the change and records its revision in the same transaction.
    async fn decide_profile_proposal(
        &self,
        id: Uuid,
        decision: ProposalDecision,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<ProposalOutcome>>;
    /// Marks pending proposals past their expiry as `expired` and returns how many.
    async fn expire_profile_proposals(&self, now: DateTime<Utc>) -> StoreResult<u64>;
    async fn latest_profile_revision(&self) -> StoreResult<Option<ProfileRevision>>;
    /// Removes one style directive (matched after normalization), recording a revision so it can
    /// be undone. `Ok(None)` if there is no such directive.
    async fn remove_style_directive(
        &self,
        directive: &str,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<ProfileRevision>>;
    /// Atomically restores the state before the latest revision and removes that revision, if
    /// `scope` allows it. The scope is checked inside the same `IMMEDIATE` transaction.
    async fn undo_last_profile_change(
        &self,
        scope: UndoScope,
        now: DateTime<Utc>,
    ) -> StoreResult<UndoOutcome>;
}

/// Filter parameters for querying encrypted `emails` (Issue #115a, ADR-063).
///
/// Non-PII metadata filters (`since`, `until`, `source`, `unread_only`, `include_deleted`) run in
/// SQL; `query` and `from_filter` run strictly in RAM after `VaultCipher` decryption.
#[derive(Debug, Clone, Default)]
pub struct EmailFilter {
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub source: Option<String>,
    pub query: Option<String>,
    pub from_filter: Option<String>,
    pub unread_only: bool,
    pub limit: Option<usize>,
    pub include_deleted: bool,
}

/// Encrypted first-class email message store (`emails`, Issue #115a, ADR-063).
#[async_trait]
pub trait EmailStore: Send + Sync {
    /// Inserts or updates email rows keyed by `(source, external_id)`. Always enforces
    /// `TrustTaint::UntrustedExternal` and seals all PII under a row-bound AEAD AAD.
    async fn upsert_emails(&self, emails: &[EmailRecord]) -> StoreResult<usize>;
    /// Reads a single non-deleted email by UUID.
    async fn get_email(&self, id: Uuid) -> StoreResult<Option<EmailRecord>>;
    /// Lists matching emails newest first (`received_at DESC`).
    async fn list_emails(&self, filter: &EmailFilter) -> StoreResult<Vec<EmailRecord>>;
    /// Deletes every email row belonging to `source` (connector disconnect cleanup).
    async fn delete_emails_by_source(&self, source: &str) -> StoreResult<u64>;
    /// Deletes emails received, ingested, or updated at or after `since`.
    async fn delete_emails_since(&self, since: DateTime<Utc>) -> StoreResult<u64>;
    /// Stores a `VaultCipher`-sealed embedding if the row's `updated_at` still matches
    /// `expected_updated_at`.
    async fn set_email_embedding_if_unchanged(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
        expected_updated_at: DateTime<Utc>,
    ) -> StoreResult<bool>;
}

/// Filter parameters for querying encrypted `calendar_events` (Issue #115a, ADR-063).
///
/// Time-window (`from`, `to`), `source`, and `include_cancelled` filters push into SQL indexes;
/// `query` runs strictly in RAM after `VaultCipher` decryption.
#[derive(Debug, Clone, Default)]
pub struct CalendarEventFilter {
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    /// Inclusive local date bounds `(first, last)` for exact all-day event matching across any
    /// UTC offset. When `None`, all-day events are matched against `from`/`to` in UTC.
    pub local_date_range: Option<(chrono::NaiveDate, chrono::NaiveDate)>,
    pub source: Option<String>,
    pub query: Option<String>,
    pub include_cancelled: bool,
    pub limit: Option<usize>,
}

/// Encrypted first-class calendar event store (`calendar_events`, Issue #115a, ADR-063).
#[async_trait]
pub trait CalendarEventStore: Send + Sync {
    /// Inserts or updates calendar event rows keyed by `(source, calendar_id, external_id)`.
    /// Always enforces `TrustTaint::UntrustedExternal` and seals all PII under a row-bound AEAD
    /// AAD. Cancelled tombstones mark an existing row `cancelled` without losing its identity.
    async fn upsert_calendar_events(&self, events: &[CalendarEventRecord]) -> StoreResult<usize>;
    /// Reads a single calendar event by UUID.
    async fn get_calendar_event(&self, id: Uuid) -> StoreResult<Option<CalendarEventRecord>>;
    /// Lists matching calendar events ordered chronologically (`starts_at ASC`).
    async fn list_calendar_events(
        &self,
        filter: &CalendarEventFilter,
    ) -> StoreResult<Vec<CalendarEventRecord>>;
    /// Deletes every calendar event row belonging to `source` (connector disconnect cleanup).
    async fn delete_calendar_events_by_source(&self, source: &str) -> StoreResult<u64>;
    /// Deletes calendar events ingested or updated at or after `since`.
    async fn delete_calendar_events_since(&self, since: DateTime<Utc>) -> StoreResult<u64>;
    /// Stores a `VaultCipher`-sealed embedding if the row's `updated_at` still matches
    /// `expected_updated_at`.
    async fn set_calendar_event_embedding_if_unchanged(
        &self,
        id: Uuid,
        model: &str,
        embedding: &[f32],
        expected_updated_at: DateTime<Utc>,
    ) -> StoreResult<bool>;
}

/// Counts reported by [`crate::SqliteStore::backfill_email_and_calendar_from_raw_captures`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct BackfillCounts {
    pub emails_backfilled: usize,
    pub calendar_events_backfilled: usize,
    pub calendar_tombstones_applied: usize,
    /// Malformed or unreadable `raw_captures` rows skipped during one-shot backfill so a single
    /// bad capture never aborts migration of the rest of the vault (Issue #115a review SF4).
    pub skipped_malformed: usize,
}

/// Filter parameters for querying encrypted `vault_photos` metadata (Issue #114, ADR-067).
#[derive(Debug, Clone, Default)]
pub struct VaultPhotoFilter {
    pub source: Option<String>,
    pub limit: Option<usize>,
}

/// Encrypted imported photo thumbnail store (`vault_photos`, Issue #114, ADR-067).
#[async_trait]
pub trait VaultPhotoStore: Send + Sync {
    /// Inserts or updates a photo row keyed by `(source, external_id)`. Enforces
    /// `TrustTaint::UntrustedExternal`, validates MIME/size/dimension bounds, and seals metadata
    /// (`meta_enc`) and thumbnail bytes (`thumb_enc`) under separate row-bound AEAD AADs.
    async fn upsert_vault_photo(
        &self,
        record: &VaultPhotoRecord,
        thumb_bytes: &[u8],
    ) -> StoreResult<()>;
    /// Lists matching photo metadata newest first (`taken_at DESC`) without reading `thumb_enc`.
    async fn list_vault_photos(&self, filter: &VaultPhotoFilter) -> StoreResult<Vec<VaultPhotoRecord>>;
    /// Loads and decrypts the thumbnail blob for `id` (`Zeroizing<Vec<u8>>`).
    async fn get_vault_photo_blob(&self, id: Uuid) -> StoreResult<Option<VaultPhotoBlob>>;
    /// Deletes every photo row belonging to `source` (OAuth disconnect / scope narrowing cleanup).
    async fn delete_vault_photos_by_source(&self, source: &str) -> StoreResult<u64>;
}

/// Encrypted taint-scoped Spaces store (`spaces`, Issue #107, `ADR-072`).
#[async_trait]
pub trait SpaceStore: Send + Sync {
    /// Lists all Spaces ordered alphabetically by name (case-insensitive, then `id`).
    async fn list_spaces(&self) -> StoreResult<Vec<Space>>;
    /// Loads a single Space by UUID, verifying its row-bound AEAD AAD.
    async fn get_space(&self, id: Uuid) -> StoreResult<Option<Space>>;
    /// Creates a new Space after validating all caps and sealing `payload_enc` under its
    /// row-bound AEAD AAD.
    async fn create_space(&self, input: &CreateSpace) -> StoreResult<Space>;
    /// Updates an existing Space, re-sealing `payload_enc` with the updated row-bound AEAD AAD.
    /// Returns `Ok(None)` if no such Space exists.
    async fn update_space(&self, id: Uuid, update: &UpdateSpace) -> StoreResult<Option<Space>>;
    /// Non-destructively deletes a Space: explicitly detaches its threads (`space_id = NULL`)
    /// inside the same write transaction before deleting the Space row. Never deletes threads,
    /// messages, memories, or drop-folder sources.
    async fn delete_space(&self, id: Uuid) -> StoreResult<bool>;
    /// Assigns (`Some(space_id)`) or clears (`None`) a thread's Space without modifying
    /// `updated_at`. Returns `Ok(None)` if the thread does not exist; returns
    /// `Err(StoreError::NotFound)` if `space_id` is `Some` and that Space does not exist.
    async fn set_thread_space(
        &self,
        thread_id: Uuid,
        space_id: Option<Uuid>,
    ) -> StoreResult<Option<ChatThread>>;
    /// Lists validated, zero-PII source slugs available to pin (e.g. `drop_folder:<slug>`,
    /// `local_repo:<slug>`, connector sync cursor slugs). Never exposes file paths or content.
    async fn list_pinnable_sources(&self) -> StoreResult<Vec<String>>;
}
