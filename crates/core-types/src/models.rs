use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::cards::HydratedCard;
use crate::privacy::{DomainTag, TaintedContext, TrustTaint};

/// A paired client device authorized to connect to the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedDevice {
    pub id: Uuid,
    pub name: String,
    pub device_public_key: String,
    /// One of [`DevicePlatform`]'s names. A `String` because rows from before Issue #10b may
    /// hold anything; new values are validated with [`DevicePlatform`].
    pub platform: String,
    /// What the device is for (Issue #10b). Only this machine can change it.
    #[serde(default)]
    pub role: DeviceRole,
    pub paired_at: DateTime<Utc>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// What a paired device is for (Issue #10b).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRole {
    /// A phone or PC companion of the owner: chat, approvals, companion ingest.
    #[default]
    Companion,
    /// A shared speaker or other always-listening satellite. It may not send companion items
    /// (health, notifications, shares), because anyone in the room can talk to it.
    VoiceSatellite,
}

impl DeviceRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Companion => "companion",
            Self::VoiceSatellite => "voice_satellite",
        }
    }
}

impl fmt::Display for DeviceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeviceRole {
    type Err = UnknownName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "companion" => Ok(Self::Companion),
            "voice_satellite" => Ok(Self::VoiceSatellite),
            other => Err(UnknownName(other.chars().take(32).collect())),
        }
    }
}

/// Operating system family of a paired device (Issue #10b).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePlatform {
    Ios,
    Android,
    Web,
    Desktop,
    #[default]
    Unknown,
}

impl DevicePlatform {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ios => "ios",
            Self::Android => "android",
            Self::Web => "web",
            Self::Desktop => "desktop",
            Self::Unknown => "unknown",
        }
    }
}

impl FromStr for DevicePlatform {
    type Err = UnknownName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ios" => Ok(Self::Ios),
            "android" => Ok(Self::Android),
            "web" => Ok(Self::Web),
            "desktop" => Ok(Self::Desktop),
            "unknown" => Ok(Self::Unknown),
            other => Err(UnknownName(other.chars().take(32).collect())),
        }
    }
}

/// A name that is not one of an enum's values.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown value: {0}")]
pub struct UnknownName(pub String);

impl PairedDevice {
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

/// Server-authoritative chat thread tracking cumulative taint domains and local-only lock state.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatThread {
    pub id: Uuid,
    pub title: String,
    pub taint_domains: BTreeSet<DomainTag>,
    pub trust: TrustTaint,
    pub locked_local: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// When the user archived the thread (Issue #21). `None` while it is active. Archiving only
    /// hides it from the active list; it is reversible and deletes nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
    /// Issue #107 (`ADR-072`): optional taint-scoped Space this thread belongs to.
    /// `None` for regular threads (and after a Space is non-destructively deleted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_id: Option<Uuid>,
}

impl fmt::Debug for ChatThread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatThread")
            .field("id", &self.id)
            .field("title", &"[REDACTED]")
            .field("taint_domains", &self.taint_domains)
            .field("trust", &self.trust)
            .field("locked_local", &self.locked_local)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("archived_at", &self.archived_at)
            .field("space_id", &self.space_id)
            .finish()
    }
}

/// Role of a participant in a chat thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    System,
    User,
    Assistant,
    Tool,
}

impl ChatRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
        }
    }
}

impl fmt::Display for ChatRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown chat role: {0}")]
pub struct ParseChatRoleError(pub String);

impl FromStr for ChatRole {
    type Err = ParseChatRoleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "system" => Ok(Self::System),
            "user" => Ok(Self::User),
            "assistant" => Ok(Self::Assistant),
            "tool" => Ok(Self::Tool),
            other => Err(ParseChatRoleError(other.to_owned())),
        }
    }
}

/// A single message persisted in a `ChatThread`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub id: Uuid,
    pub thread_id: Uuid,
    pub role: ChatRole,
    pub content: String,
    pub domains: BTreeSet<DomainTag>,
    pub trust: TrustTaint,
    pub model_used: Option<String>,
    pub created_at: DateTime<Utc>,
    /// Structured domain cards shown with an assistant reply (`card.v1`, Issue #17a). For the UI
    /// only: they are never put back into a later prompt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cards: Vec<HydratedCard>,
    /// Issue #38: this message never leaves the device, whatever the policy says later. Set on a
    /// turn that ran locally with `LocalOnly` data in front of the model (its own, or earlier
    /// turns'), so a local model can never launder private data into a later cloud prompt. Bound
    /// into the row's AEAD associated data (`aad_version = 1`), so a raw `UPDATE` of it fails
    /// closed.
    #[serde(default)]
    pub pinned_local: bool,
}

impl fmt::Debug for ChatMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChatMessage")
            .field("id", &self.id)
            .field("thread_id", &self.thread_id)
            .field("role", &self.role)
            .field("content", &"[REDACTED]")
            .field("domains", &self.domains)
            .field("trust", &self.trust)
            .field("model_used", &self.model_used)
            .field("created_at", &self.created_at)
            .field("cards", &self.cards)
            .field("pinned_local", &self.pinned_local)
            .finish()
    }
}

/// Lifecycle state of a `TaskItem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Open,
    InProgress,
    Done,
    Cancelled,
}

impl TaskStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in_progress",
            Self::Done => "done",
            Self::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for TaskStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown task status: {0}")]
pub struct ParseTaskStatusError(pub String);

impl FromStr for TaskStatus {
    type Err = ParseTaskStatusError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(Self::Open),
            "in_progress" => Ok(Self::InProgress),
            "done" => Ok(Self::Done),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(ParseTaskStatusError(other.to_owned())),
        }
    }
}

/// An actionable user or consolidated task.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskItem {
    pub id: Uuid,
    pub title: String,
    pub notes: Option<String>,
    pub status: TaskStatus,
    pub priority: u8,
    pub due_at: Option<DateTime<Utc>>,
    pub domain: DomainTag,
    pub trust: TrustTaint,
    pub source_ref: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for TaskItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskItem")
            .field("id", &self.id)
            .field("title", &"[REDACTED]")
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("status", &self.status)
            .field("priority", &self.priority)
            .field("due_at", &self.due_at)
            .field("domain", &self.domain)
            .field("trust", &self.trust)
            .field("source_ref", &self.source_ref)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Decision state for a mutating MCP tool call in the Approval Queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    /// Approved and then claimed for its single execution. Set only by the store's execution claim.
    Executed,
}

impl ApprovalStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Executed => "executed",
        }
    }
}

impl fmt::Display for ApprovalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown approval status: {0}")]
pub struct ParseApprovalStatusError(pub String);

impl FromStr for ApprovalStatus {
    type Err = ParseApprovalStatusError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "denied" => Ok(Self::Denied),
            "expired" => Ok(Self::Expired),
            "executed" => Ok(Self::Executed),
            other => Err(ParseApprovalStatusError(other.to_owned())),
        }
    }
}

/// Privacy and trust metadata of the context that proposed an approval.
///
/// Persisted so that an action executed long after it was proposed passes the same
/// `TaintedContext` -> `CloudCleared` gate as one executed immediately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalProvenance {
    pub domains: BTreeSet<DomainTag>,
    pub trust: TrustTaint,
    pub is_background: bool,
    pub force_local_only: bool,
    pub thread_id: Option<Uuid>,
    /// Identifies the exact server the user is asked about, so that an approval cannot be
    /// executed on another one that was later registered under the same name.
    #[serde(default)]
    pub server_fingerprint: Option<String>,
}

impl ApprovalProvenance {
    /// Captures the metadata of `context`, without a server.
    #[must_use]
    pub fn capture<T>(context: &TaintedContext<T>) -> Self {
        Self {
            domains: context.domains().clone(),
            trust: context.trust(),
            is_background: context.is_background(),
            force_local_only: context.is_force_local_only(),
            thread_id: context.thread_id(),
            server_fingerprint: None,
        }
    }

    /// Wraps `payload` in a context that carries this metadata again.
    #[must_use]
    pub fn restore<T>(&self, payload: T) -> TaintedContext<T> {
        let mut context =
            TaintedContext::new_multi(payload, self.domains.iter().copied(), self.trust);
        if self.is_background {
            context = context.as_background();
        }
        if self.force_local_only {
            context = context.force_local();
        }
        match self.thread_id {
            Some(thread_id) => context.with_thread_id(thread_id),
            None => context,
        }
    }
}

/// Persisted approval request for a mutating tool execution.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    pub id: Uuid,
    pub tool_name: String,
    pub server_name: String,
    pub arguments_json: String,
    pub human_diff: String,
    pub status: ApprovalStatus,
    pub requested_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    /// Where the arguments came from. `None` means unknown, which must be treated as
    /// untrusted, local-only data.
    #[serde(default)]
    pub provenance: Option<ApprovalProvenance>,
}

impl fmt::Debug for PendingApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingApproval")
            .field("id", &self.id)
            .field("tool_name", &self.tool_name)
            .field("server_name", &self.server_name)
            .field("arguments_json", &"[REDACTED]")
            .field("human_diff", &"[REDACTED]")
            .field("status", &self.status)
            .field("requested_at", &self.requested_at)
            .field("decided_at", &self.decided_at)
            .field("expires_at", &self.expires_at)
            .field("provenance", &self.provenance)
            .finish()
    }
}

/// Stage-2 ephemeral raw capture (voice utterance, screen OCR, notification, activity).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawCapture {
    pub id: Uuid,
    pub source: String,
    pub content: String,
    pub domain: DomainTag,
    pub trust: TrustTaint,
    pub metadata_json: Option<String>,
    pub captured_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consolidated: bool,
}

impl fmt::Debug for RawCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawCapture")
            .field("id", &self.id)
            .field("source", &self.source)
            .field("content", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("trust", &self.trust)
            .field(
                "metadata_json",
                &self.metadata_json.as_ref().map(|_| "[REDACTED]"),
            )
            .field("captured_at", &self.captured_at)
            .field("expires_at", &self.expires_at)
            .field("consolidated", &self.consolidated)
            .finish()
    }
}

/// Stage-3 consolidated episodic memory entry with optional float32 embedding.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryEntry {
    pub id: Uuid,
    pub title: String,
    pub content: String,
    pub domain: DomainTag,
    pub trust: TrustTaint,
    pub source_refs: Vec<String>,
    /// Never persisted from here (Issue #41, ADR-027): `SqliteStore` ignores it on write and
    /// returns `None` on read. Embeddings are stored only AEAD-sealed, bound to the row and the
    /// model that made them, through `MemoryStore::set_memory_embedding`.
    pub embedding: Option<Vec<f32>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for MemoryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryEntry")
            .field("id", &self.id)
            .field("title", &"[REDACTED]")
            .field("content", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("trust", &self.trust)
            .field("source_refs_len", &self.source_refs.len())
            .field("embedding_dims", &self.embedding.as_ref().map(Vec::len))
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Time-series health measurement (e.g. heart_rate, steps, sleep_minutes).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthMetric {
    pub id: Uuid,
    pub metric_type: String,
    pub value: f64,
    pub unit: String,
    pub source: String,
    pub recorded_at: DateTime<Utc>,
    pub domain: DomainTag,
    pub trust: TrustTaint,
}

impl fmt::Debug for HealthMetric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HealthMetric")
            .field("id", &self.id)
            .field("metric_type", &self.metric_type)
            .field("value", &"[REDACTED]")
            .field("unit", &"[REDACTED]")
            .field("source", &"[REDACTED]")
            .field("recorded_at", &self.recorded_at)
            .field("domain", &self.domain)
            .field("trust", &self.trust)
            .finish()
    }
}

/// Financial ledger transaction using integer cents to avoid floating-point rounding bugs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerTransaction {
    pub id: Uuid,
    pub account: String,
    pub merchant: String,
    pub amount_cents: i64,
    pub currency: String,
    pub category: Option<String>,
    pub memo: Option<String>,
    pub transacted_at: DateTime<Utc>,
    pub domain: DomainTag,
    pub trust: TrustTaint,
}

impl fmt::Debug for LedgerTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LedgerTransaction")
            .field("id", &self.id)
            .field("account", &"[REDACTED]")
            .field("merchant", &"[REDACTED]")
            .field("amount_cents", &"[REDACTED]")
            .field("currency", &self.currency)
            .field("category", &self.category)
            .field("memo", &self.memo.as_ref().map(|_| "[REDACTED]"))
            .field("transacted_at", &self.transacted_at)
            .field("domain", &self.domain)
            .field("trust", &self.trust)
            .finish()
    }
}

/// Severity of a proactive heartbeat insight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InsightSeverity {
    Info,
    Warning,
    Urgent,
}

impl InsightSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Urgent => "urgent",
        }
    }
}

impl fmt::Display for InsightSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown insight severity: {0}")]
pub struct ParseInsightSeverityError(pub String);

impl FromStr for InsightSeverity {
    type Err = ParseInsightSeverityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "info" => Ok(Self::Info),
            "warning" => Ok(Self::Warning),
            "urgent" => Ok(Self::Urgent),
            other => Err(ParseInsightSeverityError(other.to_owned())),
        }
    }
}

/// Why a [`ProactiveInsight`] was resolved/acknowledged (Issue #104, ADR-066).
///
/// Only [`Self::Dismissed`] feeds the Issue #72 notification fatigue guard. Time-based expiry
/// (`Expired`) and deterministic auto-resolution (`Done`, `ResolvedInChat`, `OauthHealed`,
/// `ApprovalExecuted`) never increment or trip the dismissal streak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InsightResolutionReason {
    /// Explicit user dismissal in Pulse (`POST /insights/:id/acknowledge`).
    Dismissed,
    /// User tapped "Mark done" (`POST /insights/:id/done`) or completed/deleted the task via REST.
    Done,
    /// Automatically resolved after passing [`ProactiveInsight::expires_at`].
    Expired,
    /// Automatically resolved because the user handled the underlying item in chat (e.g.
    /// `personal__update_task`).
    ResolvedInChat,
    /// Automatically resolved because Google or Spotify OAuth was re-authorized back to `Active`.
    OauthHealed,
    /// Automatically resolved because a Move #2 approval action executed (e.g. rescheduling a
    /// meeting via `calendar__update_event`).
    ApprovalExecuted,
}

impl InsightResolutionReason {
    /// Canonical SQLite / wire string.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Dismissed => "dismissed",
            Self::Done => "done",
            Self::Expired => "expired",
            Self::ResolvedInChat => "resolved_in_chat",
            Self::OauthHealed => "oauth_healed",
            Self::ApprovalExecuted => "approval_executed",
        }
    }
}

impl fmt::Display for InsightResolutionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown insight resolution reason: {0}")]
pub struct ParseInsightResolutionReasonError(pub String);

impl FromStr for InsightResolutionReason {
    type Err = ParseInsightResolutionReasonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "dismissed" => Ok(Self::Dismissed),
            "done" => Ok(Self::Done),
            "expired" => Ok(Self::Expired),
            "resolved_in_chat" => Ok(Self::ResolvedInChat),
            "oauth_healed" => Ok(Self::OauthHealed),
            "approval_executed" => Ok(Self::ApprovalExecuted),
            other => Err(ParseInsightResolutionReasonError(other.to_owned())),
        }
    }
}

/// Proactive insight emitted by the deterministic heartbeat engine.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProactiveInsight {
    pub id: Uuid,
    pub fingerprint: String,
    pub title: String,
    pub body: String,
    /// Redacted summary safe for non-loopback push relays when domain is `LocalOnly`.
    pub redacted_summary: String,
    pub domain: DomainTag,
    pub trust: TrustTaint,
    pub severity: InsightSeverity,
    pub acknowledged: bool,
    pub created_at: DateTime<Utc>,
    /// Issue #69: hidden from Pulse until this time, then back on its own. `None` when never
    /// snoozed.
    #[serde(default)]
    pub snoozed_until: Option<DateTime<Utc>>,
    /// Issue #69: the one task this insight is about (e.g. a single overdue task), which
    /// `POST /insights/:id/done` completes along with the insight. `None` for every other insight.
    #[serde(default)]
    pub task_id: Option<Uuid>,
    /// Issue #104 (`ADR-066`): when this time-bound insight expires and leaves Pulse automatically.
    /// `None` for event-driven or user-resolved insights.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Issue #104 (`ADR-066`): why this insight was resolved/acknowledged (`None` while active or
    /// for pre-V21 acknowledged rows). Only `Dismissed` feeds the `#72` fatigue guard.
    #[serde(default)]
    pub resolution_reason: Option<InsightResolutionReason>,
}

impl fmt::Debug for ProactiveInsight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProactiveInsight")
            .field("id", &self.id)
            .field("fingerprint", &self.fingerprint)
            .field("title", &"[REDACTED]")
            .field("body", &"[REDACTED]")
            .field("redacted_summary", &self.redacted_summary)
            .field("domain", &self.domain)
            .field("trust", &self.trust)
            .field("severity", &self.severity)
            .field("acknowledged", &self.acknowledged)
            .field("created_at", &self.created_at)
            .field("snoozed_until", &self.snoozed_until)
            .field("task_id", &self.task_id)
            .field("expires_at", &self.expires_at)
            .field("resolution_reason", &self.resolution_reason)
            .finish()
    }
}

/// Immutable security/privacy audit log record.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: Uuid,
    pub event_type: String,
    pub actor: String,
    pub domains: BTreeSet<DomainTag>,
    pub trust: TrustTaint,
    pub outcome: String,
    pub detail_json: String,
    pub created_at: DateTime<Utc>,
}

impl fmt::Debug for AuditEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEvent")
            .field("id", &self.id)
            .field("event_type", &self.event_type)
            .field("actor", &self.actor)
            .field("domains", &self.domains)
            .field("trust", &self.trust)
            .field("outcome", &self.outcome)
            .field("detail_json", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Minimum allowed recurring interval in seconds for `TriggerSpec::Interval` and
/// `TriggerSpec::IdleMaintenance`.
pub const MIN_SCHEDULER_INTERVAL_SECS: u64 = 60;

/// Minimum supported scheduler year (Unix epoch, 4-digit RFC-3339).
pub const MIN_SCHEDULER_YEAR: i32 = 1970;

/// Maximum supported scheduler year (4-digit RFC-3339 for lexicographical SQLite ordering).
pub const MAX_SCHEDULER_YEAR: i32 = 9999;

/// When a `ScheduledJob` fires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerSpec {
    /// Fixed recurring interval (minimum `60` seconds).
    Interval { every_secs: u64 },
    /// Local wall-clock schedule in an IANA timezone (e.g. `"America/Chicago"`, `"UTC"`).
    /// `weekdays` uses `0=Sun..=6=Sat`; an empty list means every day.
    WallClock {
        hour: u8,
        minute: u8,
        weekdays: Vec<u8>,
        timezone: String,
    },
    /// One-shot trigger that auto-disables after firing or skipping stale.
    Once { run_at: DateTime<Utc> },
    /// Background maintenance job that only runs when the machine is idle and at least
    /// `min_interval_secs` (minimum `60` seconds) have elapsed.
    IdleMaintenance { min_interval_secs: u64 },
}

/// Laptop sleep/wake misfire behavior when one or more scheduled slots were missed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MisfirePolicy {
    /// Collapse any number of missed intervals into a single execution, then advance strictly
    /// into the future.
    #[default]
    CoalesceOnce,
    /// Skip execution and record `JobRunOutcome::SkippedStale` if `now - scheduled_for` exceeds
    /// `max_staleness_secs`, then advance to the next future slot.
    SkipIfStale { max_staleness_secs: u64 },
    /// Execute up to `max_catchup_runs` missed slots in chronological order, then advance strictly
    /// into the future (never unbounded).
    CatchUp { max_catchup_runs: u32 },
}

/// Declarative action executed by a `ScheduledJob`.
///
/// Issue #101 (`ADR-062`): `Notify`, `RunPrompt` and `InvokeTool` are the three typed primitives
/// of the general-purpose wall-clock scheduler. Their text (`message`, `prompt`, `arguments_json`)
/// is sealed at rest with the vault AEAD, bound to the row, its kind and its `created_trust`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum JobAction {
    HeartbeatSweep,
    ConsolidateMemories,
    MorningBriefing,
    WeeklyReview,
    CustomPrompt {
        prompt: String,
        domains: Vec<DomainTag>,
    },
    /// A reminder or timer: an actionable `ProactiveInsight` in Pulse whose OS/push notification
    /// is metadata-only. No model is involved.
    Notify {
        message: String,
        /// The reminder task this notification is about (`personal__schedule_reminder`), which
        /// Pulse's "Done" completes. A reminder whose task is already closed is not sent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task_id: Option<Uuid>,
    },
    /// A saved prompt answered strictly on this device (`ForceLocal`, background priority, a
    /// locked-local thread, no outbound search), whatever the job's `allow_cloud` says.
    RunPrompt {
        prompt: String,
        #[serde(default)]
        domains: Vec<DomainTag>,
    },
    /// One MCP tool call through `McpHost::invoke_scheduled`: read-only and `LowRiskLocal` tools
    /// of local servers run on schedule for a `TrustedUser` job; anything else becomes a 1-tap
    /// approval when the job fires.
    InvokeTool {
        server_id: String,
        tool_name: String,
        arguments_json: String,
    },
}

impl JobAction {
    /// Stable snake_case kind, equal to the serialized `kind` tag. Metadata only.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::HeartbeatSweep => "heartbeat_sweep",
            Self::ConsolidateMemories => "consolidate_memories",
            Self::MorningBriefing => "morning_briefing",
            Self::WeeklyReview => "weekly_review",
            Self::CustomPrompt { .. } => "custom_prompt",
            Self::Notify { .. } => "notify",
            Self::RunPrompt { .. } => "run_prompt",
            Self::InvokeTool { .. } => "invoke_tool",
        }
    }

    /// One of the Issue #101 user-facing primitives (`Notify`, `RunPrompt`, `InvokeTool`).
    #[must_use]
    pub const fn is_user_action(&self) -> bool {
        matches!(
            self,
            Self::Notify { .. } | Self::RunPrompt { .. } | Self::InvokeTool { .. }
        )
    }
}

impl fmt::Debug for JobAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeartbeatSweep => f.write_str("JobAction::HeartbeatSweep"),
            Self::ConsolidateMemories => f.write_str("JobAction::ConsolidateMemories"),
            Self::MorningBriefing => f.write_str("JobAction::MorningBriefing"),
            Self::WeeklyReview => f.write_str("JobAction::WeeklyReview"),
            Self::CustomPrompt { domains, .. } => f
                .debug_struct("CustomPrompt")
                .field("prompt", &"[REDACTED]")
                .field("domains", domains)
                .finish(),
            Self::Notify { task_id, .. } => f
                .debug_struct("Notify")
                .field("message", &"[REDACTED]")
                .field("task_id", task_id)
                .finish(),
            Self::RunPrompt { domains, .. } => f
                .debug_struct("RunPrompt")
                .field("prompt", &"[REDACTED]")
                .field("domains", domains)
                .finish(),
            Self::InvokeTool {
                server_id,
                tool_name,
                ..
            } => f
                .debug_struct("InvokeTool")
                .field("server_id", server_id)
                .field("tool_name", tool_name)
                .field("arguments_json", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Runtime scheduling state for a `ScheduledJob`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStatus {
    pub enabled: bool,
    pub next_run_at: Option<DateTime<Utc>>,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_outcome: Option<String>,
    /// Number of consecutive failed runs since the last success (Issue #101b).
    /// Used to compute bounded exponential backoff (`30s * 2^(failures - 1)`, cap `3600s`).
    #[serde(default)]
    pub consecutive_failures: u32,
}

impl Default for JobStatus {
    fn default() -> Self {
        Self {
            enabled: true,
            next_run_at: None,
            last_run_at: None,
            last_outcome: None,
            consecutive_failures: 0,
        }
    }
}

impl fmt::Debug for JobStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobStatus")
            .field("enabled", &self.enabled)
            .field("next_run_at", &self.next_run_at)
            .field("last_run_at", &self.last_run_at)
            .field(
                "last_outcome",
                &self.last_outcome.as_ref().map(|_| "[REDACTED]"),
            )
            .field("consecutive_failures", &self.consecutive_failures)
            .finish()
    }
}

/// Persisted local-first recurring or one-shot scheduled job.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledJob {
    pub id: Uuid,
    pub name: String,
    pub trigger: TriggerSpec,
    #[serde(default)]
    pub misfire_policy: MisfirePolicy,
    pub action: JobAction,
    #[serde(default)]
    pub status: JobStatus,
    /// Unattended safety flag: defaults to `false` (local-only).
    #[serde(default)]
    pub allow_cloud: bool,
    /// Unattended safety flag: defaults to `true`, ensuring mutating actions route through
    /// `pending_approvals` and never execute directly unattended.
    #[serde(default = "default_true")]
    pub mutating_actions_require_approval: bool,
    /// Issue #101 (`ADR-062`): who the schedule speaks for. `TrustedUser` only for a schedule the
    /// owner made in person (loopback REST, or a chat tool call with nothing untrusted in the
    /// turn); a schedule created by approving an untrusted proposal stays `UntrustedExternal`, so
    /// every tool call it makes waits for a fresh approval. Defaults to untrusted (fail closed).
    #[serde(default = "untrusted")]
    pub created_trust: TrustTaint,
    /// Issue #101 review (B1/B2): the privacy domains of the turn that created the schedule
    /// (after the ambient release of `ADR-038`). A scheduled tool call is tainted with them, so a
    /// call made from a `health` turn can never carry its arguments to a remote server; a reminder
    /// is stored under the strictest of them. Empty for a schedule the owner wrote in the app.
    #[serde(default)]
    pub origin_domains: BTreeSet<DomainTag>,
    /// Issue #101 review (B1): the creating turn was locked to this device (a `locked_local`
    /// thread, or a turn that saw `LocalOnly` data). Its scheduled tool calls stay local too.
    #[serde(default)]
    pub origin_local_only: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const fn default_true() -> bool {
    true
}

const fn untrusted() -> TrustTaint {
    TrustTaint::UntrustedExternal
}

impl ScheduledJob {
    /// Creates a new enabled `ScheduledJob` with safe unattended defaults
    /// (`allow_cloud = false`, `mutating_actions_require_approval = true`,
    /// `misfire_policy = MisfirePolicy::CoalesceOnce`, `created_trust = UntrustedExternal`).
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        trigger: TriggerSpec,
        action: JobAction,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            trigger,
            misfire_policy: MisfirePolicy::CoalesceOnce,
            action,
            status: JobStatus::default(),
            allow_cloud: false,
            mutating_actions_require_approval: true,
            created_trust: TrustTaint::UntrustedExternal,
            origin_domains: BTreeSet::new(),
            origin_local_only: false,
            created_at: now,
            updated_at: now,
        }
    }
}

impl fmt::Debug for ScheduledJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScheduledJob")
            .field("id", &self.id)
            .field("name", &"[REDACTED]")
            .field("trigger", &self.trigger)
            .field("misfire_policy", &self.misfire_policy)
            .field("action", &self.action)
            .field("status", &self.status)
            .field("allow_cloud", &self.allow_cloud)
            .field(
                "mutating_actions_require_approval",
                &self.mutating_actions_require_approval,
            )
            .field("created_trust", &self.created_trust)
            .field("origin_domains", &self.origin_domains)
            .field("origin_local_only", &self.origin_local_only)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Terminal outcome of a single `JobRun`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobRunOutcome {
    Succeeded,
    Failed,
    SkippedStale,
    ApprovalQueued,
}

impl JobRunOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::SkippedStale => "skipped_stale",
            Self::ApprovalQueued => "approval_queued",
        }
    }
}

impl fmt::Display for JobRunOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown job run outcome: {0}")]
pub struct ParseJobRunOutcomeError(pub String);

impl FromStr for JobRunOutcome {
    type Err = ParseJobRunOutcomeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "skipped_stale" => Ok(Self::SkippedStale),
            "approval_queued" => Ok(Self::ApprovalQueued),
            other => Err(ParseJobRunOutcomeError(other.to_owned())),
        }
    }
}

/// Concise zero-PII delivery outcome of a scheduled `JobRun` (Issue #101b).
///
/// Closed enum so audit logs and plaintext SQLite metadata can never carry user text,
/// prompts, tool arguments, or error details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryOutcome {
    Delivered,
    QueuedApproval,
    SkippedWaitingApproval,
    SuppressedPrefs,
    SkippedStale,
    Failed,
}

impl DeliveryOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::QueuedApproval => "queued_approval",
            Self::SkippedWaitingApproval => "skipped_waiting_approval",
            Self::SuppressedPrefs => "suppressed_prefs",
            Self::SkippedStale => "skipped_stale",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for DeliveryOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown delivery outcome: {0}")]
pub struct ParseDeliveryOutcomeError(pub String);

impl FromStr for DeliveryOutcome {
    type Err = ParseDeliveryOutcomeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "delivered" => Ok(Self::Delivered),
            "queued_approval" => Ok(Self::QueuedApproval),
            "skipped_waiting_approval" => Ok(Self::SkippedWaitingApproval),
            "suppressed_prefs" => Ok(Self::SuppressedPrefs),
            "skipped_stale" => Ok(Self::SkippedStale),
            "failed" => Ok(Self::Failed),
            other => Err(ParseDeliveryOutcomeError(other.to_owned())),
        }
    }
}

/// Execution history record for a single scheduled job slot.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRun {
    pub id: Uuid,
    pub job_id: Uuid,
    pub scheduled_for: DateTime<Utc>,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub outcome: JobRunOutcome,
    pub summary: Option<String>,
    pub error: Option<String>,
    #[serde(default)]
    pub approval_ids: Vec<Uuid>,
    /// Concise zero-PII delivery outcome (Issue #101b). Backwards-compatible default (`None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_outcome: Option<DeliveryOutcome>,
}

impl fmt::Debug for JobRun {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobRun")
            .field("id", &self.id)
            .field("job_id", &self.job_id)
            .field("scheduled_for", &self.scheduled_for)
            .field("started_at", &self.started_at)
            .field("finished_at", &self.finished_at)
            .field("outcome", &self.outcome)
            .field("summary", &self.summary.as_ref().map(|_| "[REDACTED]"))
            .field("error", &self.error.as_ref().map(|_| "[REDACTED]"))
            .field("approval_ids", &self.approval_ids)
            .field("delivery_outcome", &self.delivery_outcome)
            .finish()
    }
}

/// First-class synced email message (Issue #115a, ADR-063).
///
/// All PII fields (`from`, `to`, `cc`, `subject`, `snippet`, `body_preview`, `labels`,
/// `account_label`, `message_id`) are stored encrypted in `emails.payload_enc` under a row-bound
/// AEAD AAD and redacted from `Debug` output. Synced messages always carry
/// `TrustTaint::UntrustedExternal` and `DomainTag::Email`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailRecord {
    pub id: Uuid,
    /// Connector slug (e.g. `google:personal:gmail`, `imap:work`, `jmap:fastmail`).
    pub source: String,
    /// Provider-local message identifier (unique within `source`).
    pub external_id: String,
    /// Opaque thread/conversation grouping key from the provider, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_key: Option<String>,
    /// RFC 5322 `Message-ID` header when available, for cross-connector deduplication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub from: String,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    pub subject: String,
    pub snippet: String,
    pub body_preview: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    pub received_at: DateTime<Utc>,
    #[serde(default)]
    pub is_unread: bool,
    #[serde(default)]
    pub has_attachment: bool,
    pub trust: TrustTaint,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for EmailRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailRecord")
            .field("id", &self.id)
            .field("source", &self.source)
            .field("external_id", &"[REDACTED]")
            .field("thread_key", &self.thread_key.as_ref().map(|_| "[REDACTED]"))
            .field("from", &"[REDACTED]")
            .field("to_count", &self.to.len())
            .field("cc_count", &self.cc.len())
            .field("subject", &"[REDACTED]")
            .field("snippet", &"[REDACTED]")
            .field("body_preview", &"[REDACTED]")
            .field("labels_count", &self.labels.len())
            .field("account_label", &self.account_label.as_ref().map(|_| "[REDACTED]"))
            .field("received_at", &self.received_at)
            .field("is_unread", &self.is_unread)
            .field("has_attachment", &self.has_attachment)
            .field("trust", &self.trust)
            .field("updated_at", &self.updated_at)
            .field("deleted_at", &self.deleted_at)
            .finish()
    }
}

/// Attendance/lifecycle status of a synced calendar event (Issue #115a, ADR-063).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalendarEventStatus {
    #[default]
    Confirmed,
    Tentative,
    Cancelled,
}

impl CalendarEventStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Tentative => "tentative",
            Self::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for CalendarEventStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown calendar event status: {0}")]
pub struct ParseCalendarEventStatusError(pub String);

impl FromStr for CalendarEventStatus {
    type Err = ParseCalendarEventStatusError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "confirmed" => Ok(Self::Confirmed),
            "tentative" => Ok(Self::Tentative),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(ParseCalendarEventStatusError(other.to_owned())),
        }
    }
}

/// First-class synced calendar event (Issue #115a, ADR-063).
///
/// All PII fields (`title`, `location`, `description_preview`, `attendees`, `organizer`,
/// `html_link`, `recurrence_id`) are stored encrypted in `calendar_events.payload_enc` under a
/// row-bound AEAD AAD and redacted from `Debug` output. Synced events always carry
/// `TrustTaint::UntrustedExternal` and `DomainTag::Calendar`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarEventRecord {
    pub id: Uuid,
    /// Connector slug (e.g. `google:personal:calendar`, `caldav:work`).
    pub source: String,
    /// Provider-local event identifier (unique within `(source, calendar_id)`).
    pub external_id: String,
    /// Calendar identifier (e.g. `"primary"`).
    pub calendar_id: String,
    /// Event start instant in UTC (for all-day events, `YYYY-MM-DDT00:00:00Z`).
    pub starts_at: DateTime<Utc>,
    /// Event end instant in UTC (for all-day events, exclusive end `YYYY-MM-DDT00:00:00Z`).
    pub ends_at: DateTime<Utc>,
    #[serde(default)]
    pub all_day: bool,
    /// Event date (`YYYY-MM-DD`) in its original time zone or for all-day events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_date: Option<String>,
    /// Original IANA time zone identifier when supplied by the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tzid: Option<String>,
    #[serde(default)]
    pub status: CalendarEventStatus,
    pub trust: TrustTaint,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description_preview: Option<String>,
    #[serde(default)]
    pub attendees: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organizer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recurrence_id: Option<String>,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for CalendarEventRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CalendarEventRecord")
            .field("id", &self.id)
            .field("source", &self.source)
            .field("external_id", &"[REDACTED]")
            .field("calendar_id", &"[REDACTED]")
            .field("starts_at", &self.starts_at)
            .field("ends_at", &self.ends_at)
            .field("all_day", &self.all_day)
            .field("local_date", &self.local_date)
            .field("tzid", &self.tzid)
            .field("status", &self.status)
            .field("trust", &self.trust)
            .field("title", &"[REDACTED]")
            .field("location", &self.location.as_ref().map(|_| "[REDACTED]"))
            .field(
                "description_preview",
                &self.description_preview.as_ref().map(|_| "[REDACTED]"),
            )
            .field("attendees_count", &self.attendees.len())
            .field("organizer", &self.organizer.as_ref().map(|_| "[REDACTED]"))
            .field("html_link", &self.html_link.as_ref().map(|_| "[REDACTED]"))
            .field(
                "recurrence_id",
                &self.recurrence_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Encrypted imported photo metadata record stored in `vault_photos` (Issue #114, ADR-067).
///
/// The raster thumbnail bytes live in `thumb_enc` and are loaded separately via
/// `VaultPhotoStore::get_vault_photo_blob` so metadata listing never pulls binary blobs into RAM.
/// Every PII field (`external_id`, `filename`, `camera`) is redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPhotoRecord {
    pub id: Uuid,
    /// Connector source identifier (e.g. `google:photos:{slug}`).
    pub source: String,
    /// Upstream provider item ID (stored only inside `meta_enc` and keyed `external_id_index`).
    pub external_id: String,
    /// Original filename (stored only inside `meta_enc`).
    pub filename: String,
    /// When the photo was taken (RFC 3339 UTC).
    pub taken_at: DateTime<Utc>,
    /// When the thumbnail was imported into the vault (RFC 3339 UTC, used by `forget_since`).
    pub ingested_at: DateTime<Utc>,
    /// Validated raster MIME type (`image/jpeg`, `image/png`, or `image/webp`).
    pub mime_type: String,
    /// Byte length of the decrypted thumbnail (`1..=1_048_576`).
    pub byte_len: u32,
    /// Validated thumbnail width in pixels (`1..=4096`).
    pub width: u32,
    /// Validated thumbnail height in pixels (`1..=4096`).
    pub height: u32,
    /// Optional camera make/model (stored only inside `meta_enc`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub camera: Option<String>,
    /// Optional original photo width from upstream metadata (stored only inside `meta_enc`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_width: Option<u32>,
    /// Optional original photo height from upstream metadata (stored only inside `meta_enc`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_height: Option<u32>,
    /// Always `TrustTaint::UntrustedExternal` for external photo imports.
    pub trust: TrustTaint,
}

impl fmt::Debug for VaultPhotoRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPhotoRecord")
            .field("id", &self.id)
            .field("source", &self.source)
            .field("external_id", &"[REDACTED]")
            .field("filename", &"[REDACTED]")
            .field("taken_at", &self.taken_at)
            .field("ingested_at", &self.ingested_at)
            .field("mime_type", &self.mime_type)
            .field("byte_len", &self.byte_len)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("camera", &self.camera.as_ref().map(|_| "[REDACTED]"))
            .field("original_width", &self.original_width)
            .field("original_height", &self.original_height)
            .field("trust", &self.trust)
            .finish()
    }
}

/// Decrypted thumbnail bytes of a `vault_photos` row (Issue #114, ADR-067).
///
/// Bytes are wrapped in [`Zeroizing`] so decrypted raster data is scrubbed from RAM on drop,
/// and `Debug` prints only the MIME type, byte length, and dimensions — never raw bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultPhotoBlob {
    pub mime_type: String,
    pub bytes: Zeroizing<Vec<u8>>,
    pub width: u32,
    pub height: u32,
}

impl fmt::Debug for VaultPhotoBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPhotoBlob")
            .field("mime_type", &self.mime_type)
            .field("byte_len", &self.bytes.len())
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_models_redact_plaintext_in_debug() {
        let now = Utc::now();
        let sentinel = "SENSITIVE_PLAINTEXT_SENTINEL_42";

        let msg = ChatMessage {
            id: Uuid::new_v4(),
            thread_id: Uuid::new_v4(),
            role: ChatRole::User,
            content: sentinel.to_owned(),
            domains: BTreeSet::from([DomainTag::Health]),
            trust: TrustTaint::TrustedUser,
            model_used: None,
            created_at: now,
            cards: Vec::new(),
            pinned_local: false,
        };
        assert!(!format!("{msg:?}").contains(sentinel));

        let mem = MemoryEntry {
            id: Uuid::new_v4(),
            title: sentinel.to_owned(),
            content: sentinel.to_owned(),
            domain: DomainTag::Notes,
            trust: TrustTaint::TrustedUser,
            source_refs: vec![],
            embedding: None,
            created_at: now,
            updated_at: now,
        };
        assert!(!format!("{mem:?}").contains(sentinel));

        let cap = RawCapture {
            id: Uuid::new_v4(),
            source: "screen_ocr".to_owned(),
            content: sentinel.to_owned(),
            domain: DomainTag::Vision,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: Some(sentinel.to_owned()),
            captured_at: now,
            expires_at: now,
            consolidated: false,
        };
        assert!(!format!("{cap:?}").contains(sentinel));

        let appr = PendingApproval {
            id: Uuid::new_v4(),
            tool_name: "send".to_owned(),
            server_name: "mcp".to_owned(),
            arguments_json: sentinel.to_owned(),
            human_diff: sentinel.to_owned(),
            status: ApprovalStatus::Pending,
            requested_at: now,
            decided_at: None,
            expires_at: now,
            provenance: None,
        };
        assert!(!format!("{appr:?}").contains(sentinel));

        let ins = ProactiveInsight {
            id: Uuid::new_v4(),
            fingerprint: "fp".to_owned(),
            title: sentinel.to_owned(),
            body: sentinel.to_owned(),
            redacted_summary: "safe".to_owned(),
            domain: DomainTag::Finance,
            trust: TrustTaint::TrustedUser,
            severity: InsightSeverity::Info,
            acknowledged: false,
            created_at: now,
            snoozed_until: None,
            task_id: None,
            expires_at: None,
            resolution_reason: None,
        };
        assert!(!format!("{ins:?}").contains(sentinel));

        let evt = AuditEvent {
            id: Uuid::new_v4(),
            event_type: "gate".to_owned(),
            actor: "router".to_owned(),
            domains: BTreeSet::from([DomainTag::Finance]),
            trust: TrustTaint::TrustedUser,
            outcome: "blocked".to_owned(),
            detail_json: sentinel.to_owned(),
            created_at: now,
        };
        assert!(!format!("{evt:?}").contains(sentinel));

        let thread = ChatThread {
            id: Uuid::new_v4(),
            title: sentinel.to_owned(),
            taint_domains: BTreeSet::from([DomainTag::Health]),
            trust: TrustTaint::TrustedUser,
            locked_local: true,
            created_at: now,
            updated_at: now,
            archived_at: None,
            space_id: None,
        };
        assert!(!format!("{thread:?}").contains(sentinel));

        let task = TaskItem {
            id: Uuid::new_v4(),
            title: sentinel.to_owned(),
            notes: Some(sentinel.to_owned()),
            status: TaskStatus::Open,
            priority: 1,
            due_at: None,
            domain: DomainTag::Tasks,
            trust: TrustTaint::TrustedUser,
            source_ref: None,
            created_at: now,
            updated_at: now,
        };
        assert!(!format!("{task:?}").contains(sentinel));

        let metric = HealthMetric {
            id: Uuid::new_v4(),
            metric_type: "hr".to_owned(),
            value: 98.6,
            unit: sentinel.to_owned(),
            source: sentinel.to_owned(),
            recorded_at: now,
            domain: DomainTag::Health,
            trust: TrustTaint::TrustedUser,
        };
        let metric_dbg = format!("{metric:?}");
        assert!(!metric_dbg.contains(sentinel));
        assert!(!metric_dbg.contains("98.6"));

        let ledger = LedgerTransaction {
            id: Uuid::new_v4(),
            account: sentinel.to_owned(),
            merchant: sentinel.to_owned(),
            amount_cents: -42_199,
            currency: "USD".to_owned(),
            category: None,
            memo: Some(sentinel.to_owned()),
            transacted_at: now,
            domain: DomainTag::Finance,
            trust: TrustTaint::TrustedUser,
        };
        let ledger_dbg = format!("{ledger:?}");
        assert!(!ledger_dbg.contains(sentinel));
        assert!(!ledger_dbg.contains("42199"));

        let mut job = ScheduledJob::new(
            sentinel,
            TriggerSpec::Interval { every_secs: 3600 },
            JobAction::CustomPrompt {
                prompt: sentinel.to_owned(),
                domains: vec![DomainTag::Notes],
            },
            now,
        );
        job.status.last_outcome = Some(sentinel.to_owned());
        assert!(!job.allow_cloud);
        assert!(job.mutating_actions_require_approval);
        let job_dbg = format!("{job:?}");
        assert!(!job_dbg.contains(sentinel));

        let run = JobRun {
            id: Uuid::new_v4(),
            job_id: job.id,
            scheduled_for: now,
            started_at: now,
            finished_at: now,
            outcome: JobRunOutcome::Failed,
            summary: Some(sentinel.to_owned()),
            error: Some(sentinel.to_owned()),
            approval_ids: vec![],
            delivery_outcome: Some(DeliveryOutcome::Failed),
        };
        let run_dbg = format!("{run:?}");
        assert!(!run_dbg.contains(sentinel));

        let email = EmailRecord {
            id: Uuid::new_v4(),
            source: "google:personal:gmail".to_owned(),
            external_id: format!("Divorce-Lawyer-{sentinel}:1:42"),
            thread_key: Some(format!("<{sentinel}@lawfirm.example>")),
            message_id: Some(format!("<{sentinel}@example.com>")),
            from: sentinel.to_owned(),
            to: vec![sentinel.to_owned()],
            cc: vec![sentinel.to_owned()],
            subject: sentinel.to_owned(),
            snippet: sentinel.to_owned(),
            body_preview: sentinel.to_owned(),
            labels: vec![sentinel.to_owned()],
            account_label: Some(sentinel.to_owned()),
            received_at: now,
            is_unread: true,
            has_attachment: false,
            trust: TrustTaint::UntrustedExternal,
            updated_at: now,
            deleted_at: None,
        };
        assert!(!format!("{email:?}").contains(sentinel));

        let cal = CalendarEventRecord {
            id: Uuid::new_v4(),
            source: "google:personal:calendar".to_owned(),
            external_id: format!("uid-{sentinel}@example.com"),
            calendar_id: format!("alice.{sentinel}@example.com"),
            starts_at: now,
            ends_at: now,
            all_day: false,
            local_date: Some("2026-12-09".to_owned()),
            tzid: Some("America/Chicago".to_owned()),
            status: CalendarEventStatus::Confirmed,
            trust: TrustTaint::UntrustedExternal,
            title: sentinel.to_owned(),
            location: Some(sentinel.to_owned()),
            description_preview: Some(sentinel.to_owned()),
            attendees: vec![sentinel.to_owned()],
            organizer: Some(sentinel.to_owned()),
            html_link: Some(format!("https://calendar.example/{sentinel}")),
            recurrence_id: Some(format!("rec-{sentinel}")),
            updated_at: now,
        };
        assert!(!format!("{cal:?}").contains(sentinel));

        let photo = VaultPhotoRecord {
            id: Uuid::new_v4(),
            source: "google:photos:personal".to_owned(),
            external_id: format!("media-{sentinel}"),
            filename: format!("IMG_{sentinel}.jpg"),
            taken_at: now,
            ingested_at: now,
            mime_type: "image/jpeg".to_owned(),
            byte_len: 1024,
            width: 800,
            height: 600,
            camera: Some(format!("Camera {sentinel}")),
            original_width: Some(4032),
            original_height: Some(3024),
            trust: TrustTaint::UntrustedExternal,
        };
        assert!(!format!("{photo:?}").contains(sentinel));

        let blob = VaultPhotoBlob {
            mime_type: "image/jpeg".to_owned(),
            bytes: Zeroizing::new(sentinel.as_bytes().to_vec()),
            width: 800,
            height: 600,
        };
        let blob_dbg = format!("{blob:?}");
        assert!(!blob_dbg.contains(sentinel));
        assert!(!blob_dbg.contains(&format!("{}", sentinel.as_bytes()[0])));

        // Issue #101: the three scheduler primitives never print what the user wrote.
        for action in [
            JobAction::Notify {
                message: sentinel.to_owned(),
                task_id: None,
            },
            JobAction::RunPrompt {
                prompt: sentinel.to_owned(),
                domains: vec![DomainTag::Finance],
            },
            JobAction::InvokeTool {
                server_id: "hue".to_owned(),
                tool_name: "set_room_light".to_owned(),
                arguments_json: format!("{{\"room\":\"{sentinel}\"}}"),
            },
        ] {
            let dbg = format!("{action:?}");
            assert!(!dbg.contains(sentinel), "{dbg}");
            assert!(action.is_user_action());
            let tagged = serde_json::to_value(&action).expect("json");
            assert_eq!(tagged["kind"], action.kind());
        }
        assert_eq!(job.created_trust, TrustTaint::UntrustedExternal, "fails closed");
    }

    /// Issue #101b: `DeliveryOutcome` serializes to exact zero-PII snake_case labels and legacy
    /// `JobRun`/`JobStatus` JSON without the new fields deserializes with backwards-compatible defaults.
    #[test]
    fn delivery_outcome_and_job_status_serde_are_backwards_compatible() {
        for (variant, wire) in [
            (DeliveryOutcome::Delivered, "delivered"),
            (DeliveryOutcome::QueuedApproval, "queued_approval"),
            (DeliveryOutcome::SkippedWaitingApproval, "skipped_waiting_approval"),
            (DeliveryOutcome::SuppressedPrefs, "suppressed_prefs"),
            (DeliveryOutcome::SkippedStale, "skipped_stale"),
            (DeliveryOutcome::Failed, "failed"),
        ] {
            assert_eq!(variant.as_str(), wire);
            assert_eq!(wire.parse::<DeliveryOutcome>().expect("parse"), variant);
            let encoded = serde_json::to_string(&variant).expect("serialize");
            assert_eq!(encoded, format!("\"{wire}\""));
            let decoded: DeliveryOutcome = serde_json::from_str(&encoded).expect("deserialize");
            assert_eq!(decoded, variant);
        }

        let legacy_status: JobStatus =
            serde_json::from_str(r#"{"enabled":true,"next_run_at":null,"last_run_at":null,"last_outcome":null}"#)
                .expect("legacy status");
        assert_eq!(legacy_status.consecutive_failures, 0);

        let now = Utc::now().to_rfc3339();
        let legacy_run_json = format!(
            r#"{{"id":"{}","job_id":"{}","scheduled_for":"{now}","started_at":"{now}","finished_at":"{now}","outcome":"succeeded","summary":null,"error":null}}"#,
            Uuid::new_v4(),
            Uuid::new_v4()
        );
        let legacy_run: JobRun = serde_json::from_str(&legacy_run_json).expect("legacy run");
        assert_eq!(legacy_run.delivery_outcome, None);
        assert!(legacy_run.approval_ids.is_empty());
    }

    #[test]
    fn insight_resolution_reason_round_trips_and_legacy_insight_json_defaults() {
        for (variant, wire) in [
            (InsightResolutionReason::Dismissed, "dismissed"),
            (InsightResolutionReason::Done, "done"),
            (InsightResolutionReason::Expired, "expired"),
            (InsightResolutionReason::ResolvedInChat, "resolved_in_chat"),
            (InsightResolutionReason::OauthHealed, "oauth_healed"),
            (InsightResolutionReason::ApprovalExecuted, "approval_executed"),
        ] {
            assert_eq!(variant.as_str(), wire);
            assert_eq!(variant.to_string(), wire);
            assert_eq!(
                wire.parse::<InsightResolutionReason>().expect("parse"),
                variant
            );
            let encoded = serde_json::to_string(&variant).expect("serialize");
            assert_eq!(encoded, format!("\"{wire}\""));
            let decoded: InsightResolutionReason =
                serde_json::from_str(&encoded).expect("deserialize");
            assert_eq!(decoded, variant);
        }
        assert!("bogus".parse::<InsightResolutionReason>().is_err());

        let now = Utc::now().to_rfc3339();
        let legacy_json = format!(
            r#"{{"id":"{}","fingerprint":"fp:1","title":"t","body":"b","redacted_summary":"r","domain":"tasks","trust":"trusted_user","severity":"info","acknowledged":false,"created_at":"{now}"}}"#,
            Uuid::new_v4()
        );
        let legacy: ProactiveInsight = serde_json::from_str(&legacy_json).expect("legacy insight");
        assert_eq!(legacy.expires_at, None);
        assert_eq!(legacy.resolution_reason, None);
    }
}
