#![forbid(unsafe_code)]

pub mod attachments;
pub mod brand;
pub mod cards;
pub mod classify;
pub mod config;
pub mod effort;
pub mod lifecycle;
pub mod logfile;
pub mod models;
pub mod privacy;
pub mod profile;
pub mod raster;
pub mod scrub;
pub mod space;
pub mod surface;

pub use attachments::{
    base64_len, format_attachment_size, is_invisible_format, is_pdf, sanitize_attachment_name,
    validate_attachment_text, validate_attachment_text_with_cap, with_attachment_badges,
    AttachmentKind, AttachmentRejection, AttachmentSummary, DeclaredType, PdfRejection, TextFormat,
    ATTACHMENT_ONLY_PROMPT, MAX_ATTACHMENTS_PER_TURN, MAX_ATTACHMENT_NAME_CHARS,
    MAX_IMAGE_ATTACHMENT_BYTES, MAX_PDF_ATTACHMENT_BYTES, MAX_TABULAR_ATTACHMENT_BYTES,
    MAX_TEXT_ATTACHMENT_BYTES, MAX_TOTAL_ATTACHMENT_BYTES,
};
pub use brand::{
    config_dir, config_dir_with_env, config_file_path, data_dir, data_dir_with_env, database_path,
    env_var_name, BrandInfo, APP_NAME, BUNDLE_ID, CLI_ALIAS, DAEMON_NAME, DEFAULT_DOMAIN,
    ENV_PREFIX, SLUG, TAGLINE,
};
pub use cards::{
    AccountBalanceItem, CalendarCardItem, DomainSyncState, EmailCardItem, HealthMetricItem,
    HydratedCard, MediaDeviceItem, MediaTrackItem, ResponseCard, SmartHomeLightItem,
    SmartHomeRoomItem, TaskCardItem, TransactionItem, WorkoutCardItem, CARD_DOMAINS, CARD_SCHEMA,
    MAX_CALENDAR_EVENTS, MAX_EMAIL_MESSAGES, MAX_EMAIL_SNIPPET_CHARS, MAX_FINANCE_BALANCES,
    MAX_FINANCE_TRANSACTIONS, MAX_HEALTH_METRICS, MAX_MEDIA_DEVICES, MAX_MEDIA_RECENT,
    MAX_SMARTHOME_ROOMS, MAX_SMARTHOME_ROOM_LIGHTS, MAX_TASK_ITEMS, MAX_TURN_CARDS,
    https_host, is_opaque_id, public_https_host, VaultPhotoCardItem, WeatherDayItem, WebImageItem,
    WebLinkItem, WebSearchHit, MAX_VAULT_PHOTOS, MAX_WEATHER_DAYS, MAX_WEB_IMAGE_DIMENSION,
    MAX_WEB_IMAGE_ID_CHARS, MAX_WEB_IMAGE_ITEMS, MAX_WEB_IMAGE_LINKS, MAX_WEB_SEARCH_RESULTS,
    MAX_WEB_SEARCH_SNIPPET_CHARS, MAX_WEB_SEARCH_TITLE_CHARS, MAX_WEB_URL_CHARS,
    WEB_SEARCH_SOURCE_LABELS,
};
pub use classify::{
    back_reference, classify_floor, classify_floor_with_capabilities, classify_prompt,
    classify_prompt_with_capabilities, follow_up_domains, follow_up_domains_with_capabilities,
    follow_up_domains_with_stored,
    has_weak_first_person, is_short_follow_up, ActiveCapabilities, BackReference,
    ClassificationResult, CAPABILITY_GATED_DOMAINS, MAX_BARE_FOLLOW_UP_WORDS, MAX_FOLLOW_UP_WORDS,
};
pub use config::{
    AppConfig, TemperatureUnit, WeatherLocation, WeatherLocationError, MAX_WEATHER_LABEL_CHARS,
};
pub use lifecycle::{
    may_supersede, normalize_dedup_text, ClassifiedMemory, ConflictKind, ConflictResolution,
    ConflictStatus, FactKey, FactKeyKind, MemoryRef, SupersessionError, SupersessionWitness,
};
pub use logfile::{create_log_dir, log_dir, RotatingLogFile, MAX_LOG_BYTES};
pub use effort::{EffectiveEffort, EffortReason, EffortSupport, ReasoningEffort, TurnSurface};
pub use models::{
    ApprovalProvenance, ApprovalStatus, AuditEvent, CalendarEventRecord, CalendarEventStatus,
    ChatMessage, ChatRole, ChatThread, DeliveryOutcome, DevicePlatform, DeviceRole, EmailRecord,
    HealthMetric, InsightResolutionReason, InsightSeverity, JobAction, JobRun, JobRunOutcome,
    JobStatus, LedgerTransaction, MemoryEntry, MisfirePolicy, PairedDevice,
    ParseCalendarEventStatusError, ParseDeliveryOutcomeError, ParseInsightResolutionReasonError,
    ParseJobRunOutcomeError, PendingApproval, ProactiveInsight,
    RawCapture, ScheduledJob, TaskItem, TaskStatus, TriggerSpec, UnknownName, VaultPhotoBlob,
    VaultPhotoRecord, MAX_SCHEDULER_YEAR, MIN_SCHEDULER_INTERVAL_SECS, MIN_SCHEDULER_YEAR,
};
pub use raster::{
    validate_raster_image, ImageFormat, ImageRejection, RasterInfo, MAX_RASTER_BYTES,
    MAX_RASTER_PIXELS, MAX_RASTER_SIDE,
};
pub use privacy::{
    CloudCleared, CloudConsentGrant, CloudGateError, DomainPolicy, DomainTag, ParseDomainTagError,
    ParseTrustTaintError, PrivacyPolicy, PrivacyPreset, StripTools, TaintedContext, TrustTaint,
};
pub use profile::{
    extract_profile_candidates, goal_domain, normalize_profile_text, parse_profile_intent,
    preset_label, proposal_ttl, validate_goal_text, validate_style_text, OsTopology,
    ParseProfileEnumError, ProfileChangeKind, ProfileIntent, ProfileProposal, ProfileRevision,
    ProposalDecision, ProposalDraft, ProposalKind, ProposalOrigin, ProposalStatus,
    TrustedProposalSource, UserGoal, UserProfile, MAX_ACTIVE_GOALS, MAX_GOAL_CHARS,
    MAX_INTENT_MESSAGE_CHARS, MAX_PENDING_PROPOSALS, MAX_PROFILE_REVISIONS, MAX_STORED_GOALS,
    MAX_STYLE_DIRECTIVES, MAX_STYLE_DIRECTIVE_CHARS, PROPOSAL_TTL_DAYS, ZONE1_MAX_CHARS,
    ZONE3_GOALS_MAX_CHARS,
};
pub use scrub::{scrub_hard_pii, HardPiiScrub, RedactionKind, ScrubResult};
pub use space::{
    validate_pinned_source_slug, validate_pinned_sources, validate_space_brief,
    validate_space_name, CreateSpace, Space, SpaceValidationError, UpdateSpace, MAX_SPACES,
    MAX_SPACE_BRIEF_CHARS, MAX_SPACE_NAME_CHARS, MAX_SPACE_PINNED_SOURCES,
    MAX_SPACE_SOURCE_SLUG_CHARS,
};
pub use surface::{
    AggregateOp, DateRange, EvaluatedStat, EvaluatedSurface, EvaluatedWidget, GroupBy, ParamKind,
    ParamSpec, ParamValues, QueryFilter, QueryResult, QuerySource, QuerySpec, QueryVersion,
    RangeSpec, ResolvedRange, ResultRow, ScatterPoint, StatItem, SurfaceError, SurfaceSpec,
    SurfaceVersion, Widget, WidgetData, WidgetType, DEFAULT_QUERY_ROWS, MAX_DONUT_SLICES,
    MAX_FILTER_VALUE_CHARS, MAX_QUERY_ROWS, MAX_RANGE_DAYS, MAX_STATS_PER_GRID,
    MAX_SURFACE_ID_CHARS, MAX_SURFACE_JSON_BYTES, MAX_SURFACE_PARAMS, MAX_SURFACE_QUERIES,
    MAX_SURFACE_TITLE_CHARS, MAX_SURFACE_WIDGETS, QUERY_SCHEMA, SURFACE_SCHEMA, UNCATEGORIZED_KEY,
};
