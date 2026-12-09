use core_store::StoreError;
use core_types::{ApprovalStatus, CloudGateError};
use thiserror::Error;
use uuid::Uuid;

/// Result alias for MCP operations.
pub type McpResult<T> = Result<T, McpError>;

/// Errors produced by `core-mcp`.
///
/// Never contains tool arguments, or text written by an MCP server. Such text is untrusted and
/// would lose its taint in an error string.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("invalid MCP server configuration: {0}")]
    InvalidConfig(String),
    #[error("MCP server is not registered")]
    UnknownServer,
    #[error("MCP server has no registered tool with this name")]
    UnknownTool,
    #[error("invalid tool arguments: {0}")]
    InvalidArguments(&'static str),
    /// The call may not leave this device, or needs the user's consent first. Nothing was sent.
    #[error("MCP call refused by the privacy gate: {0}")]
    CloudGate(#[from] CloudGateError),
    /// The tool is forbidden from running or queueing approvals while unattended (Issue #115b).
    #[error("this tool cannot run or be queued while unattended")]
    UnattendedRefused,
    #[error("approval not found: {0}")]
    ApprovalNotFound(Uuid),
    /// The approval is pending, denied or already executed. Nothing was sent.
    #[error("approval {id} cannot be executed (status: {status})")]
    ApprovalNotExecutable { id: Uuid, status: ApprovalStatus },
    /// The approval was not executed in time. Nothing was sent.
    #[error("approval {0} has expired")]
    ApprovalExpired(Uuid),
    /// The text on the approval card is not what the stored call says, or the server was changed
    /// since. Nothing was sent.
    #[error("approval {0} does not match the call or server it would be executed on")]
    ApprovalMismatch(Uuid),
    /// The stored approval failed its integrity check: its row was changed outside the store
    /// (for example `status` flipped to `approved` in SQLite). Nothing was sent.
    #[error("approval {0} failed its integrity check and will not be executed")]
    ApprovalIntegrity(Uuid),
    /// The server may or may not have acted on the request.
    #[error("MCP server did not answer in time")]
    Timeout,
    #[error("MCP server sent more data than allowed")]
    ResponseTooLarge,
    #[error("MCP protocol error: {0}")]
    Protocol(String),
    #[error("MCP server connection failed: {0}")]
    Connection(String),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("internal error: {0}")]
    Internal(String),
}
