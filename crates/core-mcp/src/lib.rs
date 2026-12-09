//! Gated host for external MCP servers (`ADR-007`).
//!
//! - Every tool counts as [`EffectClass::Mutating`] unless the owner's own configuration says
//!   otherwise. What a server claims about its tools (`readOnlyHint`) is ignored.
//! - Mutating calls never run directly. They become a `PendingApproval`, and
//!   [`McpHost::execute_approved`] later runs exactly what was stored, at most once.
//! - Remote servers accept only `CloudCleared<McpToolCall>`. This is enforced at compile time.
//! - Whatever a server returns is wrapped in an untrusted `TaintedContext`.
//! - A local model sees at most [`MAX_TOOLS_PER_LOCAL_TURN`] tools per turn.

pub mod call;
pub mod error;
pub mod gate;
pub mod http;
mod protocol;
pub mod registry;
pub mod transport;

pub use call::{reveal_invisible, McpToolCall, McpToolOutput, MAX_ARGUMENT_BYTES};
pub use error::{McpError, McpResult};
pub use gate::{GateContext, McpHost, McpInvokeOutcome, WeakMcpHost, DEFAULT_APPROVAL_TTL};
pub use http::{HttpServerConfig, HttpTransport};
pub use protocol::MAX_MESSAGE_BYTES;
pub use registry::{
    EffectClass, McpServerConfig, McpServerLocality, McpServerSnapshot, RegisteredTool,
    ToolDescriptor, ToolRegistry, MAX_TOOLS_PER_LOCAL_TURN, MAX_TOOLS_PER_SERVER,
};
pub use transport::{
    CloudBackedStdio, LocalMcpTransport, LocalOutputTaint, RemoteMcpTransport, StdioServerConfig,
    StdioTransport,
};
