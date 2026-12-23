//! Privacy-enforcing hybrid LLM router (`core-router`).
//!
//! Enforces compile-time outbound privacy gates (`TaintedContext<PreparedRequest>` ->
//! `CloudCleared<PreparedRequest>`), verified loopback-only local endpoints,
//! server-authoritative `ChatThread` taint locking, 3-Zone Prefix-Stable Sandwich
//! prompt assembly with `<context_data>` escape defense, direct SSE streaming, and
//! immutable redacted `AuditEvent` logging.
#![forbid(unsafe_code)]

pub mod attachments;
pub mod breadcrumb;
pub mod budget;
pub mod catalog;
pub mod cloud;
pub mod config;
pub mod cooldown;
pub mod effort;
pub mod embed;
pub mod error;
pub mod ledger;
pub mod local_models;
pub mod prompt;
pub mod promise;
pub mod providers;
pub mod router;
pub mod subscription_cli;

pub use attachments::{
    content_with_images, wipe_image_urls, AttachedImage, AttachedText, TurnAttachments,
    ATTACHMENT_DATA_NOTE,
};
pub use breadcrumb::{
    action_breadcrumb, is_action_breadcrumb, mentions_action_breadcrumb, with_action_breadcrumbs,
    ACTION_BREADCRUMB_PREFIX, MAX_ACTION_BREADCRUMBS, MAX_ACTION_BREADCRUMB_CHARS,
    MAX_BREADCRUMB_VALUE_CHARS,
};
pub use budget::{
    month_resets_at, month_start, spent_this_month, spent_with_ledger, AuditBudgetGate,
    PaidBudgetGate, SPENDING_OUTCOMES,
};
pub use catalog::{
    default_recommended_vision_model, model_catalog, CatalogError, CatalogModelEntry,
    ChatTierEntry, EvalVerified, ModelCatalog, CATALOG_VERSION,
};
pub use cloud::{CloudBackendInfo, CloudDispatcher, CloudProbe, HttpCloudDispatcher};
pub use config::{
    ollama_num_ctx_for_memory, validate_cloud_endpoint, validate_local_endpoint,
    validate_local_model_tag, validate_ollama_keep_alive, BackendCapabilities, CloudProviderConfig,
    CloudProviderKind, LocalBackendKind, LocalPriority, LocalProviderConfig, ResponseFormat,
    RouteTarget, RouterConfig, ToolDefinition, DEFAULT_OLLAMA_KEEP_ALIVE, DEFAULT_OLLAMA_NUM_CTX,
    MAX_LOCAL_MODEL_TAG_LEN, OLLAMA_NUM_CTX_RANGE, VISION_SIBLING_KEEP_ALIVE,
    VISION_SIBLING_MAX_NUM_CTX,
};
pub use cooldown::{
    cooldown_until, parse_limit_hint, parse_retry_after, CloudProfileHealth, CooldownHint,
    CooldownKind, CooldownRecord, CooldownStore, MemoryCooldownStore, ProfileState,
    VaultCooldownStore, CLOUD_COOLDOWNS_KEY, MAX_COOLDOWN, MIN_COOLDOWN,
};
pub use effort::{
    claude_model_takes_effort, local_reasoning_effort, openai_cloud_reasoning_effort,
    resolve_effort, EffortSignals, ResolvedEffort,
};
pub use embed::{
    choose_embedding_model, embedder_root, EmbedFailure, LocalEmbedder, EMBED_MODEL_CACHE_TTL,
    MAX_EMBED_BODY_BYTES, MAX_EMBED_INPUT_CHARS, MEMORY_EMBED_TIMEOUT, QUERY_EMBED_TIMEOUT,
};
pub use error::{CliFailureKind, RouterError, RouterResult};
pub use ledger::{
    cloud_lane, parse_rate_limit_headers, usage_surface, RateLimitBook, RateLimitSnapshot,
    UsageLedger,
};
pub use local_models::{
    is_local_model_installed, list_local_models, local_models_client, parse_effort_support,
    parse_model_capabilities, parse_model_loaded, pick_installed_local_model, probe_effort_support,
    probe_local_model_loaded, probe_model_capabilities, verify_local_model, Capability,
    EffortCapabilities, LocalModelCaps, LocalModelInfo, ModelCapabilities, LOCAL_MODELS_TIMEOUT,
    LOCAL_PS_TIMEOUT, MAX_LOCAL_MODELS_BODY_BYTES, MAX_PS_BODY_BYTES, MAX_SHOW_BODY_BYTES,
};
pub use prompt::{
    build_three_zone_prompt, compile_zone1, default_static_system_prompt, history_turns,
    message_is_local_only, message_may_leave, project_cloud_history, relabel_instant_turns,
    render_active_goals,
    render_verified_cards, sanitize_context_data, sanitize_user_message, select_goals_for_turn,
    space_brief_context, current_time_line, render_recent_continuity, render_situational_awareness,
    zone2_window, ActiveGoal, BuildPromptParams, LocalAmbient, PreparedRequest, ProjectedHistory,
    PromptMessage, RetrievedContext, ToolChoice, Zone2Budget, CARDS_ACTION_FIRST_DIRECTIVE,
    CARDS_GROUNDING_DIRECTIVE, EMPTY_REPLY_PLACEHOLDER, MAX_LOCAL_TOOLS, NO_TOOLS_GUARDRAIL,
    QUICK_CHAT_ACTION_FIRST_DIRECTIVE, QUICK_CHAT_CARDS_DIRECTIVE, RECENT_CONTINUITY_MAX_CHARS,
    SITUATIONAL_AWARENESS_MAX_CHARS, SPACE_BRIEF_SOURCE_PREFIX, TOOL_RESULTS_ANSWER_DIRECTIVE,
    TOOL_RETRY_NUDGE, TOOL_USE_GUARDRAIL, TRAILING_GUARDRAIL_INSTRUCTION,
    VISION_CARD_TEXT_ONLY_NOTE, VISION_METADATA_ONLY_NOTE, ZONE2_CLOUD, ZONE2_DROP_CHUNK_TURNS,
    ZONE2_FULL_CHAT_LOCAL, ZONE2_QUICK_CHAT_LOCAL, ZONE3_CARDS_MAX_CHARS,
};
pub use promise::{is_read_only_question, looks_like_unexecuted_promise, UNEXECUTED_ACTION_NOTE};
pub use providers::{
    dispatch_cloud, dispatch_cloud_anthropic, dispatch_cloud_openai, dispatch_local,
    dispatch_local_with_images, BackendSwitch, CommitCell, CommittedProfile,
    LocalDispatch,
    ProviderStream, StreamChunk, ToolCallDelta, UsageMetrics, MAX_SSE_LINE_BYTES,
};
pub use core_types::scrub_hard_pii;
pub use router::{
    cloud_web_search_allowed, is_strict_local_policy, ApprovedDeidentifiedQuestion, Clock,
    CompletedTurn, DeidentifiedCloudReply, ForegroundTurnGuard, LocalModelsReport, ModelRouter,
    PromptPreview, RouteRequest, RoutedStream, RoutingDecision, SelectedBackend, SystemClock,
    TurnStatus, TurnStatusSink, Zone3Preview, DEIDENTIFIED_CLOUD_SYSTEM_PROMPT,
    MAX_DEIDENTIFIED_QUESTION_CHARS, MAX_PROMPT_TIME_AGE_SECS, WEB_SEARCH_STATUS_LABEL,
};
pub use subscription_cli::{
    FailoverCloudDispatcher, SubscriptionCliCloudDispatcher, SubscriptionCliConfig,
    SubscriptionCliProvider, MAX_CLI_PROFILES, MAX_CLI_PROMPT_BYTES, MAX_CLI_REPLY_BYTES,
    PAID_FALLBACK_LABEL,
};
