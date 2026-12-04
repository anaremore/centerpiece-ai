use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::privacy::{DomainTag, TrustTaint};

/// A paired client device authorized to connect to the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedDevice {
    pub id: Uuid,
    pub name: String,
    pub device_public_key: String,
    pub platform: String,
    pub paired_at: DateTime<Utc>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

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
}

impl ApprovalStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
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
            other => Err(ParseApprovalStatusError(other.to_owned())),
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
    }
}
