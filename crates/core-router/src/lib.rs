//! Privacy-enforcing hybrid LLM router (`core-router`).
//!
//! Enforces compile-time outbound privacy gates (`TaintedContext<PreparedRequest>` ->
//! `CloudCleared<PreparedRequest>`), verified loopback-only local endpoints,
//! server-authoritative `ChatThread` taint locking, 3-Zone Prefix-Stable Sandwich
//! prompt assembly with `<context_data>` escape defense, direct SSE streaming, and
//! immutable redacted `AuditEvent` logging.

pub mod config;
pub mod error;
pub mod prompt;
pub mod providers;
pub mod router;

pub use config::{
    validate_cloud_endpoint, validate_local_endpoint, validate_local_model_tag,
    BackendCapabilities, CloudProviderConfig, CloudProviderKind, LocalBackendKind, LocalPriority,
    LocalProviderConfig, ResponseFormat, RouteTarget, RouterConfig, ToolDefinition,
};
pub use error::{RouterError, RouterResult};
pub use prompt::{
    build_three_zone_prompt, default_static_system_prompt, sanitize_context_data,
    sanitize_user_message, BuildPromptParams, PreparedRequest, PromptMessage, RetrievedContext,
    MAX_LOCAL_TOOLS, TRAILING_GUARDRAIL_INSTRUCTION,
};
pub use providers::{
    dispatch_cloud, dispatch_cloud_anthropic, dispatch_cloud_openai, dispatch_local,
    ProviderStream, StreamChunk, ToolCallDelta, UsageMetrics, MAX_SSE_LINE_BYTES,
};
pub use router::{
    Clock, CompletedTurn, ModelRouter, RouteRequest, RoutedStream, RoutingDecision,
    SelectedBackend, SystemClock,
};
