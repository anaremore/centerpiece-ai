//! HTTP/SSE API of the daemon plus the embedded web app.
//!
//! Every request must carry a `Host` this daemon answers to, which defeats DNS rebinding. Every
//! `/api/*` request must also be same-origin, and all but `/api/v1/health` and `/api/v1/brand` need
//! the bearer token. See [`AccessPolicy`]. Only webhook deliveries are different: they need the token of
//! their own source.
//!
//! Paired devices reach the same API through [`RelayClient`], authenticated by their end-to-end
//! encrypted session instead. See [`rpc`].
#![forbid(unsafe_code)]

mod ambient;
mod approvals;
pub mod ask_cloud;
mod assets;
mod attachments;
mod audio;
mod auth;
mod cards;
mod chat;
mod companion;
mod connectors;
mod consent;
mod devices;
pub mod diagnostics;
mod discovery;
mod error;
mod finance_import;
mod forget;
mod google_oauth;
mod google_photos;
mod hue;
mod hue_tools;
mod ingest;
mod jobs;
mod lan;
mod mail_calendar_tools;
mod managed_voice;
mod memory_embed;
mod memory_lifecycle;
mod models;
mod not_connected;
mod notifications;
mod os_tools;
mod passkey;
mod profile;
mod quota_probe;
mod records;
mod reflex;
mod relay;
mod satellite_audio;
mod satellites;
pub mod rpc;
mod schedule_tools;
mod schedules;
mod session;
mod setup;
mod simplefin_claim;
mod spaces;
mod spotify_oauth;
mod spotify_player;
mod spotify_tools;
pub mod tabular;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
mod tools;
mod usage;
mod voice_install;
mod weather;
mod timer_phrases;
mod timers;
mod web_images;
mod web_search;

use std::sync::{
    atomic::{AtomicBool, AtomicI64, Ordering},
    Arc, RwLock as StdRwLock,
};

use axum::{
    extract::DefaultBodyLimit,
    middleware,
    routing::{delete, get, patch, post, put},
    Router,
};
use chrono::{Duration, Utc};
use core_connectors::{IngestSink, WebhookIngestEngine, DEFAULT_MAX_PAYLOAD_BYTES};
use core_heartbeat::{
    CloudExhaustionAlert, Consolidator, ConsolidatorConfig, ContradictionJudge,
    ContradictionJudgeConfig, ThreadDistillConfig, ThreadDistiller, HeartbeatEngine, HeartbeatResult,
    NtfyConfig, PushDispatcher, RuleRegistry, SchedulerEngine,
};
use core_mcp::McpHost;
use core_router::ModelRouter;
use core_store::SqliteStore;
use core_types::CloudConsentGrant;
use tokio::sync::Mutex;

pub use assets::CONTENT_SECURITY_POLICY;
pub use audio::{
    AudioMemoService, TtsRequest, TtsService, AUDIO_SOURCE_HEADER, MAX_ADMITTED_MEMOS,
    MAX_RUNNING_TTS, MAX_TTS_RESPONSE_BYTES, STREAM_STT_MAX_BYTES, STREAM_STT_MAX_FRAME_BYTES,
    STREAM_STT_MAX_SAMPLES, STREAM_STT_MAX_SECONDS,
};
pub use auth::{AccessPolicy, WeakToken, MIN_TOKEN_LEN};
pub use attachments::MAX_CHAT_BODY_BYTES;
pub use companion::{MAX_COMPANION_BODY_BYTES, MAX_COMPANION_ITEMS};
pub use consent::CONSENT_TTL_SECS;
pub use passkey::{PasskeyService, MAX_PASSKEY_CHALLENGES, PASSKEY_CHALLENGE_TTL, PASSKEY_RP_ID};
pub use devices::{routing_secret_key, Clock, DeviceService, DeviceServiceError, PairingConfig};
pub use diagnostics::{
    check_mcp_posture, check_ollama_isolation, check_privacy_mode, check_transport_security,
    check_vault_acl, check_vault_encryption, evaluate_icacls_output, evaluate_unix_mode,
    is_builtin_mcp_server, run_doctor, run_doctor_for_state, sanitize_endpoint_label,
    AclAuditInput, DoctorCheck, DoctorContext, DoctorInput, DoctorReport, DoctorStatus,
    DoctorSummary, McpServerAuditInput, OllamaAuditInput, PrivacyAuditInput, TransportAuditInput,
    VaultEncryptionState, WindowsAclFinding, OLLAMA_PROBE_TIMEOUT,
};
pub use discovery::{
    detect_voice, discover, probe_hardware, recommended_models, recommended_vision_model,
    usable_model_memory_gib, ActiveVoice, DetectedVoice, DetectedVoiceServer, Discovery,
    DiscoveryTargets, Hardware, VoiceCandidate, VoiceCandidates, VoiceEndpoint, VoiceSource,
    VoiceStatus, CLI_PROBE_TIMEOUT, HARDWARE_PROBE_TIMEOUT, HTTP_PROBE_TIMEOUT,
    VOICE_DETECT_TIMEOUT, WHISPER_CPP,
};
pub use notifications::{load_prefs as load_notification_prefs, NOTIFICATION_PREFS_KEY};
pub use records::{initial_policy, load_policy, STRICT_LATCH_KEY};
pub use lan::{
    lan_tag, service_type as lan_service_type, start_lan, stop_lan, LanError, LanInfo,
    DEFAULT_LAN_PORT, TLS_SECRET as LAN_TLS_SECRET_KEY,
};
pub use relay::{start_relay, stop_relay, RelayClient};
pub use satellite_audio::{
    is_allowed_audio_peer, satellite_audio_router, AudioStreamFormat, LibrespotBridgeControl,
    NoopLibrespotBridge, ResolvedAudioStream, SatelliteAudioBridge, AUDIO_CHANNEL_CAPACITY,
    AUDIO_HEADER_READ_TIMEOUT, MAX_BUFFER_BYTES_PER_SATELLITE, MAX_PCM_CHUNK_BYTES,
    SATELLITE_AUDIO_PATH_PREFIX, STREAM_TOKEN_BYTES, STREAM_TOKEN_LEN,
};
pub use satellites::{
    start_satellites, SatelliteManager, MAX_CAPTURE_BYTES, MAX_SATELLITES,
};
pub use session::{is_secret_shaped, LAUNCH_TICKET_TTL, MAX_LAUNCH_TICKETS, SESSION_TTL_DAYS};
pub use setup::{
    load_vault_settings, AudioFactory, CliProfileSetting, CliProvider, ManagedByConfig,
    SetupOptions, VaultSettings, VAULT_SETTINGS_KEY,
};
pub use connectors::{
    connector_of_vault_key, connector_vault_key, load_vault_connectors, poll_error_kind,
    vault_simplefin_config, CaldavPreset, ConfiguredConnector, ConnectorKind, ConnectorSupervisor,
    ConnectorTestError, ConnectorTester, ImapPreset, LiveConnectorTester, LiveSource,
    StoredCaldav, StoredImap, SyncHealth, SyncNowError, CALDAV_POLL_PERIOD, IMAP_POLL_PERIOD,
    MAX_SYNC_ERROR_LEN, SIMPLEFIN_POLL_PERIOD, SYNC_NOW_COOLDOWN, sync_error_message,
};
pub use google_oauth::{start_google_accounts, GoogleOAuth};
pub use hue::{start_hue_bridges, HueManager, HueNet};
pub use chat::intent::{
    monotonic_merge, Intent, IntentClassifier, IntentInput, IntentVerdict, LocalIntentRouter,
    OfflineIntent, INTENT_TIMEOUT,
};
#[cfg(any(test, feature = "test-support"))]
pub use chat::intent::ScriptedIntent;
pub use spotify_oauth::SpotifyOAuth;
pub use quota_probe::{
    ExternalQuota, QuotaProbe, QuotaProbeCommand, MAX_QUOTA_PROBE_BYTES, QUOTA_PROBE_CACHE,
    QUOTA_PROBE_TIMEOUT,
};
pub use spotify_player::{start_spotify_accounts, PREFERRED_DEVICE_KEY};
pub use spotify_tools::SPOTIFY_SERVER_ID;
pub use managed_voice::{
    start_managed_voice, stop_managed_voice, ManagedVoiceControl, VoiceReadyCallback,
};
pub use voice_install::{
    check_cdn_url, installed_voice, voice_download_client, ArtifactSource, ArtifactStream,
    Components as VoiceComponents, HttpsArtifactSource, InstallError, InstalledVoice,
    ManagedVoiceStatus, PinnedFile, PinnedRuntime, VoicePins, MAX_REDIRECTS,
    ONNXRUNTIME_VERSION, PINNED_VOICE_CDN_HOSTS, PINNED_VOICE_CDN_SUFFIXES,
};
pub use memory_embed::{
    MemoryEmbeddings, EMBED_BACKFILL_BATCH, MAX_VAULT_EMBED_CHARS, SEMANTIC_MIN_SIMILARITY,
};
pub use mail_calendar_tools::{
    start_mail_calendar_tools, CALENDAR_SERVER_ID, EMAIL_SERVER_ID,
};
pub use os_tools::{start_personal_tools, PERSONAL_SERVER_ID};
pub use schedule_tools::{start_schedule_tools, SCHEDULES_SERVER_ID};
pub use tabular::{
    detect_tabular_format, has_tabular_attachments, register_data_tools, start_data_tools,
    with_turn_data, BufferError, BufferHandleSummary, BufferMetadata, BufferReadResult,
    BufferSearchMatch, BufferSearchResult, ColumnSchema, ColumnType, QueryResult, TableSchema,
    TabularEngine, TabularError, TabularFormat, TabularInput, TabularParseNotice, TurnBufferPool,
    TurnDataContext, BUFFER_PREVIEW_CHARS, DATA_SERVER_ID, DEFAULT_BUFFER_SLICE_CHARS,
    DEFAULT_QUERY_TIMEOUT, MAX_BUFFERS_PER_TURN, MAX_BUFFER_BYTES, MAX_BUFFER_SEARCH_MATCHES,
    MAX_BUFFER_SLICE_CHARS, MAX_CELL_BYTES, MAX_DATA_TOOL_ROUNDS, MAX_INLINE_TABULAR_CHARS,
    MAX_QUERY_OUTPUT_CHARS, MAX_QUERY_ROWS, MAX_SQL_BYTES, MAX_TABULAR_COLS,
    MAX_TABULAR_INPUT_BYTES, MAX_TABULAR_ROWS, MAX_TOTAL_BUFFER_BYTES,
    OVERSIZED_TOOL_RESULT_CHARS, SAMPLE_ROW_COUNT,
};
pub use web_images::{
    check_fetch_url, read_capped, start_web_tools, validate_raster_image, HttpsWebImagesNet,
    ImageCache, ImageFormat, ImageRejection, RasterInfo, WebImageError, WebImages, WebImagesNet,
    BRAVE_VAULT_KEY, WEB_SERVER_ID,
};
pub use weather::{
    asks_for_weather, forecast_url, geocode_url, parse_forecast, parse_geocode,
    sanitize_city_query, start_weather_tools, wmo_condition, GeocodeCandidate, HttpsWeatherNet,
    WeatherNet, WeatherService, GET_FORECAST, MAX_GEOCODE_RESULTS, MAX_WEATHER_BODY_BYTES,
    WEATHER_SERVER_ID, WEATHER_TIMEOUT,
};
pub use web_search::{
    parse_searxng_url, HttpsWebSearchNet, PinnedSearxngResolver, ReservedPorts, SearchSource,
    SearxngTarget, SearxngUrlError, WebSearch, WebSearchNet, MAX_SEARCH_BODY_BYTES,
    MAX_WEB_QUERY_CHARS, MIN_SEARXNG_PORT, SEARCH_WEB, SEARXNG_VAULT_KEY, WEB_SEARCH_TIMEOUT,
};
pub use simplefin_claim::{
    claim_url_of_token, simplefin_slug_of_vault_key, simplefin_vault_key, ClaimError,
    HttpsSimplefinClaimer, SimplefinClaimer,
};

use consent::ConsentStore;
use error::ApiError;
use session::LaunchTickets;

/// Largest accepted request body, except for voice memos.
const MAX_BODY_BYTES: usize = 256 * 1024;
/// Largest accepted voice memo upload.
pub use core_audio::MAX_AUDIO_MEMO_BYTES;
/// Path of the voice memo route (up to [`MAX_AUDIO_MEMO_BYTES`]).
pub const AUDIO_MEMO_PATH: &str = "/api/v1/audio/memo";
/// Path of the ephemeral voice transcription route (up to [`MAX_AUDIO_MEMO_BYTES`]).
pub const AUDIO_TRANSCRIBE_PATH: &str = "/api/v1/audio/transcribe";
/// Path of the streaming VAD-endpointed WebSocket transcription route (this machine only).
pub const AUDIO_TRANSCRIBE_STREAM_PATH: &str = "/api/v1/audio/transcribe/stream";
/// Path of the spoken reply route (this machine only).
pub const AUDIO_TTS_PATH: &str = "/api/v1/audio/tts";
/// Largest accepted webhook delivery. Health exports are big.
const MAX_INGEST_BYTES: usize = DEFAULT_MAX_PAYLOAD_BYTES;
/// Without a chat message for this long, the machine counts as idle.
const IDLE_AFTER: Duration = Duration::minutes(10);

/// Everything the handlers share.
#[derive(Clone)]
pub struct AppState {
    store: Arc<SqliteStore>,
    router: Arc<ModelRouter>,
    devices: Arc<DeviceService>,
    /// The relay client, replaced live when Settings changes the relay (Issue #42).
    relay: Arc<relay::RelaySupervisor>,
    /// The LAN-direct listener (Issue #86), when `[daemon.lan]` turns it on.
    lan: Arc<lan::LanSupervisor>,
    access: Arc<AccessPolicy>,
    consents: Arc<ConsentStore>,
    /// Keeps the stored and the live privacy policy in the same order.
    policy_write: Arc<Mutex<()>>,
    /// Issue #72: keeps read-modify-write of the notification preferences (and the fatigue
    /// guard's counts) in order.
    notification_prefs_write: Arc<Mutex<()>>,
    mcp: McpHost,
    webhooks: Arc<WebhookIngestEngine<SqliteStore>>,
    heartbeat: Arc<HeartbeatEngine>,
    consolidator: Arc<Consolidator>,
    /// Sleep-time thread distillation (Issue #55), ticked by the daemon like the consolidator.
    thread_distiller: Arc<ThreadDistiller>,
    /// Idle-time local contradiction judge (Issue #80, ADR-050), ticked by the daemon. Off unless
    /// [`Self::with_contradiction_judge`] turns it on.
    contradiction_judge: Arc<ContradictionJudge>,
    scheduler: Arc<SchedulerEngine>,
    /// What the scheduler's jobs do, also run on demand by `POST /schedules/:id/run` (Issue #22).
    jobs: Arc<jobs::JobRunner>,
    /// Unix time of the last chat message, or of the start.
    last_active: Arc<AtomicI64>,
    /// Local speech-to-text for voice memos. `None`: `/audio/memo` answers `503`. Replaced live
    /// by the setup routes.
    audio: Arc<StdRwLock<Option<AudioMemoService>>>,
    /// Local text-to-speech for spoken replies (Issue #11b). `None`: `/audio/tts` answers `503`.
    /// Replaced live by the setup routes.
    tts: Arc<StdRwLock<Option<TtsService>>>,
    /// First-run setup and live settings (ADR-014).
    setup: Arc<setup::SetupContext>,
    /// Launch tickets of `#launch=` links, in RAM only.
    launch_tickets: Arc<LaunchTickets>,
    /// Redacted push notifications for new insights. Shares the router's live privacy policy.
    push: Option<Arc<PushDispatcher>>,
    /// Opt-in alert when every cloud profile is cooling down (Issue #12c). Needs `push`.
    cloud_alert: Option<Arc<CloudExhaustionAlert>>,
    /// Pollers of the connectors added in the web app, started and stopped live (Issue #13a).
    connectors: Arc<ConnectorSupervisor>,
    /// Google BYOC OAuth: started authorizations (RAM only) and the token provider (Issue #13b).
    google: Arc<GoogleOAuth>,
    /// Passkeys of the local web app (Issue #10b). `None` only if the relying party could not be
    /// set up for this listener; the passkey routes then answer `503`.
    passkeys: Option<Arc<passkey::PasskeyService>>,
    /// Chat turns running now, by thread, so that deleting a thread can stop them (Issue #21).
    turns: Arc<chat::ActiveTurns>,
    /// Paired Philips Hue bridges and their live state (Issue #25a).
    hue: Arc<hue::HueManager>,
    /// Spotify BYOC PKCE OAuth: started authorizations (RAM only) and the token provider (Issue
    /// #26a).
    spotify: Arc<SpotifyOAuth>,
    /// Web image search and its RAM-only image cache (Issue #39a).
    web_images: Arc<web_images::WebImages>,
    /// Zero-key Open-Meteo weather client and built-in `weather` tool state (Issue #109).
    weather: Arc<weather::WeatherService>,
    /// Loopback-only local embeddings for semantic memory recall (Issue #41).
    memory_embeddings: Arc<MemoryEmbeddings>,
    /// Paired ESPHome voice satellites and their supervisors (Issue #92).
    satellites: Arc<satellites::SatelliteManager>,
    /// Shared in-daemon named timers registry (used by both Chat and Voice satellites).
    timers: Arc<timers::TimerRegistry>,
    /// Issue #63a: the owner's optional `quota_probe_cmd`. `None` (the default): never spawned.
    quota_probe: Option<Arc<QuotaProbe>>,
    /// Issue #99 (`ADR-060`): Stage 2, the RAM-only vault entity index.
    entities: Arc<chat::entities::VaultEntityIndex>,
    /// Issue #99 (`ADR-060`): Stage 3, the local intent router (loopback Ollama only).
    intent: Arc<dyn chat::intent::IntentClassifier>,
    /// Issue #112: MCP tool domains configured before built-in servers (`personal`, paired `hue`,
    /// connected `spotify`) register or disconnect live.
    base_mcp_domains: Arc<std::collections::BTreeSet<core_types::DomainTag>>,
    /// Issue #106 (`ADR-070`): read-only startup/host metadata for `GET /api/v1/diagnostics/doctor`.
    doctor_context: Arc<diagnostics::DoctorContext>,
    /// Issue #105 (`ADR-071`): `true` only when `start_data_tools` registered the built-in
    /// `DataLocalTools` server (never set for a user-configured external MCP server named `data`).
    builtin_data_tools: Arc<AtomicBool>,
    /// Issue #91 (`ADR-074`): RAM-only bounded store of pending de-identified Ask Cloud drafts.
    ask_cloud_drafts: Arc<ask_cloud::AskCloudDraftStore>,
}

impl AppState {
    /// The cloud model a turn would go to now, shown before the user consents. Asked of the
    /// router each time, because with failover profiles it changes while the daemon runs.
    fn cloud_model(&self) -> Option<String> {
        self.router.cloud_info().map(|cloud| cloud.model)
    }

    /// Every model a cloud answer may come from, so a client can tell cloud answers apart.
    fn cloud_models(&self) -> Vec<String> {
        self.router.cloud_models()
    }
}

impl AppState {
    pub fn new(
        store: Arc<SqliteStore>,
        router: Arc<ModelRouter>,
        devices: Arc<DeviceService>,
        access: AccessPolicy,
    ) -> Self {
        let mcp = McpHost::new(Arc::clone(&store));
        let memory_embeddings = Arc::new(MemoryEmbeddings::new(
            Arc::clone(&store),
            Arc::clone(&router),
            None,
        ));
        let spotify = Arc::new(SpotifyOAuth::production(&store));
        // Zone 1 style and Zone 3 goals come from the store on every turn (Issue #12d).
        router.set_profile_store(Arc::clone(&store) as _);
        // Issue #107 (`ADR-072`): enforce Space domain, local_only_floor, and brief under the
        // router's per-thread lock even on consent redemption or direct router calls.
        router.set_space_store(Arc::clone(&store) as _);
        // Issue #63a: every settled turn goes into the zero-PII usage ledger, which the paid
        // fallback's budget reads.
        router.set_usage_store(Arc::clone(&store) as _);
        let consolidator = Arc::new(
            Consolidator::with_store(Arc::clone(&store), ConsolidatorConfig::default())
                .with_profile_store(Arc::clone(&store) as _, Arc::clone(&store) as _),
        );
        // Issue #55 (`ADR-033`): rule-based by default; ranks domains under the live policy.
        let thread_distiller = Arc::new(
            ThreadDistiller::new(
                ThreadDistillConfig::default(),
                Arc::clone(&store) as _,
                Arc::clone(&store) as _,
                Arc::new(core_router::SystemClock),
            )
            .with_policy(router.shared_policy())
            .with_local_router(Arc::clone(&router)),
        );
        let intent = default_intent_router(&router, None, false);
        let contradiction_judge = Arc::new(contradiction_judge(
            &store,
            &router,
            ContradictionJudgeConfig::default(),
        ));
        let sink = Arc::new(IngestSink::new(Arc::clone(&store)));
        let base_mcp_domains = Arc::new(router.os_topology().mcp_tool_domains);
        let connectors = Arc::new(ConnectorSupervisor::new(Arc::clone(&router)));
        let google = Arc::new(GoogleOAuth::new(
            &store,
            Arc::new(core_connectors::HttpsGoogleTransport),
        ));
        let hue = Arc::new(hue::HueManager::new(hue::HueNet::default()));
        let weather = Arc::new(weather::WeatherService::production());
        let satellites: Arc<satellites::SatelliteManager> = Arc::default();
        let (heartbeat, scheduler, jobs) = heartbeat_and_scheduler(JobParts {
            store: &store,
            router: &router,
            mcp: &mcp,
            consolidator: &consolidator,
            connectors: &connectors,
            google: &google,
            hue: &hue,
            spotify: &spotify,
            weather: &weather,
            satellites: &satellites,
            push: None,
        });
        let passkeys = match passkey::PasskeyService::new(&access) {
            Ok(service) => Some(Arc::new(service)),
            Err(err) => {
                tracing::warn!(error = %err, "passkeys are unavailable");
                None
            }
        };
        let doctor_context = Arc::new(diagnostics::DoctorContext {
            bind_addr: format!("127.0.0.1:{}", access.port()),
            ..diagnostics::DoctorContext::default()
        });
        Self {
            passkeys,
            google,
            connectors,
            store,
            router,
            devices,
            relay: Arc::default(),
            lan: Arc::default(),
            access: Arc::new(access),
            consents: Arc::default(),
            policy_write: Arc::default(),
            notification_prefs_write: Arc::default(),
            mcp,
            webhooks: Arc::new(WebhookIngestEngine::new(sink)),
            heartbeat,
            consolidator,
            thread_distiller,
            contradiction_judge,
            scheduler,
            jobs,
            last_active: Arc::new(AtomicI64::new(Utc::now().timestamp())),
            audio: Arc::default(),
            tts: Arc::default(),
            setup: Arc::new(SetupOptions::default().into()),
            launch_tickets: Arc::default(),
            push: None,
            cloud_alert: None,
            turns: Arc::default(),
            hue,
            spotify,
            web_images: Arc::new(web_images::WebImages::production()),
            weather,
            memory_embeddings,
            satellites,
            timers: Arc::default(),
            quota_probe: None,
            entities: Arc::default(),
            intent,
            base_mcp_domains,
            doctor_context,
            builtin_data_tools: Arc::new(AtomicBool::new(false)),
            ask_cloud_drafts: Arc::default(),
        }
    }

    /// Issue #91 (`ADR-074`): overrides the RAM-only ask-cloud draft TTL (for tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_ask_cloud_draft_ttl(mut self, ttl: std::time::Duration) -> Self {
        self.ask_cloud_drafts = Arc::new(ask_cloud::AskCloudDraftStore::with_ttl(ttl));
        self
    }

    /// Issue #106 (`ADR-070`): supplies read-only host/vault/MCP metadata for
    /// `GET /api/v1/diagnostics/doctor`. Call before serving requests.
    #[must_use]
    pub fn with_doctor_context(mut self, context: diagnostics::DoctorContext) -> Self {
        self.doctor_context = Arc::new(context);
        self
    }

    /// Issue #99 (`ADR-060`): asks `model` (`[daemon] intent_router_model`; `None`: the local chat
    /// model) for Stage 3, on the CPU only with `cpu_only` (`[daemon] intent_router_cpu_only`).
    /// Always the loopback Ollama server. Call it before anything takes a copy.
    #[must_use]
    pub fn with_intent_router(mut self, model: Option<String>, cpu_only: bool) -> Self {
        self.intent = default_intent_router(&self.router, model, cpu_only);
        self
    }

    /// Issue #99: uses `classifier` as Stage 3 (tests and the eval harness). Call it before
    /// anything takes a copy.
    #[must_use]
    pub fn with_intent_classifier(mut self, classifier: Arc<dyn chat::intent::IntentClassifier>) -> Self {
        self.intent = classifier;
        self
    }

    /// Issue #99: makes the next turn rebuild the vault entity index (Stage 2), after a write the
    /// index may read (a memory, task, ledger row or contact).
    pub fn invalidate_entities(&self) {
        self.entities.invalidate();
    }

    /// Issue #80 (ADR-050): turns the idle-time contradiction judge on (`enabled`) or leaves it
    /// off. It only ever asks the router's **local** model (`ForceLocal`, background slot) and
    /// only opens conflicts for the user to settle. Call it before anything takes a copy.
    #[must_use]
    pub fn with_contradiction_judge(mut self, enabled: bool) -> Self {
        self.contradiction_judge = Arc::new(contradiction_judge(
            &self.store,
            &self.router,
            ContradictionJudgeConfig {
                enabled,
                ..ContradictionJudgeConfig::default()
            },
        ));
        self
    }

    /// Issue #63a: runs the owner's `quota_probe_cmd` (bounded, cached, fail-closed) for the
    /// `external_quotas` of `GET /usage`. Never called without one in the configuration.
    #[must_use]
    pub fn with_quota_probe(mut self, command: QuotaProbeCommand) -> Self {
        self.quota_probe = Some(Arc::new(QuotaProbe::new(command)));
        self
    }

    /// Uses the local embedding model `model` (`daemon.local_embedding_model`) when the loopback
    /// Ollama server has it installed (Issue #41). Call it before anything takes a copy.
    #[must_use]
    pub fn with_embedding_model(mut self, model: Option<String>) -> Self {
        self.memory_embeddings = Arc::new(MemoryEmbeddings::new(
            Arc::clone(&self.store),
            Arc::clone(&self.router),
            model,
        ));
        self
    }

    /// Local memory embeddings (Issue #41). The daemon runs [`MemoryEmbeddings::backfill`] on a
    /// timer; memory writes call [`MemoryEmbeddings::nudge`].
    pub fn memory_embeddings(&self) -> &Arc<MemoryEmbeddings> {
        &self.memory_embeddings
    }

    /// Reaches the image search APIs and image hosts through `net` instead of the internet. For
    /// tests; call it before [`start_web_tools`].
    #[must_use]
    pub fn with_web_images_net(mut self, net: Arc<dyn WebImagesNet>) -> Self {
        let search = Arc::clone(&self.web_images.search);
        self.web_images = Arc::new(web_images::WebImages::new(net).with_search(search));
        self
    }

    /// Issue #97: reaches the web search APIs (`web__search`) through `net` instead of the
    /// internet. For tests; call it before [`start_web_tools`].
    #[must_use]
    pub fn with_web_search_net(mut self, net: Arc<dyn WebSearchNet>) -> Self {
        let search = web_search::WebSearch::new(net);
        search.set_config_searxng_url(self.web_images.search.config_searxng_url());
        let images = web_images::WebImages::new(self.web_images.net()).with_search(Arc::new(search));
        self.web_images = Arc::new(images);
        self
    }

    /// Issue #97b: `[daemon.web_search] searxng_url` of `config.toml`, already checked by
    /// [`parse_searxng_url`]. It pins the address over one saved in Settings.
    #[must_use]
    pub fn with_searxng_url(self, url: Option<String>) -> Self {
        self.web_images.search.set_config_searxng_url(url);
        self
    }

    /// Web image search and its RAM-only image cache (Issue #39a).
    pub fn web_images(&self) -> &WebImages {
        &self.web_images
    }

    /// Issue #109: reaches Open-Meteo through `net` instead of the internet. For tests; call
    /// before [`start_weather_tools`].
    #[must_use]
    pub fn with_weather_net(mut self, net: Arc<dyn WeatherNet>) -> Self {
        self.weather = Arc::new(weather::WeatherService::new(net));
        self.rebuild_jobs();
        self
    }

    /// Zero-key Open-Meteo weather client (Issue #109).
    pub fn weather(&self) -> &WeatherService {
        &self.weather
    }

    /// Reaches Hue bridges through `net` instead of the production defaults. For tests, with
    /// [`HueNet::for_tests`]; call it before any bridge starts. Not compiled into production.
    #[cfg(test)]
    #[doc(hidden)]
    #[must_use]
    pub fn with_hue_net(mut self, net: HueNet) -> Self {
        self.hue = Arc::new(hue::HueManager::new(net));
        self.rebuild_jobs();
        self
    }

    /// Paired voice satellites (Issue #92). The daemon starts the saved ones
    /// ([`start_satellites`]) and stops them all at shutdown; the routes pair and remove them live.
    pub fn satellites(&self) -> &SatelliteManager {
        &self.satellites
    }

    /// Reaches satellites through `net` with the voice loop's `timings`, instead of the LAN. For
    /// tests; call it before any satellite starts. Not compiled into production.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_satellites(mut self, manager: satellites::SatelliteManager) -> Self {
        self.satellites = Arc::new(manager);
        self.rebuild_jobs();
        self
    }

    /// Paired Philips Hue bridges (Issue #25a). The daemon starts the saved ones and stops them
    /// all at shutdown; the routes pair and remove them live.
    pub fn hue(&self) -> &HueManager {
        &self.hue
    }

    /// Sends a redacted push notification for every new insight, through `config`.
    ///
    /// The dispatcher reads the very policy the router uses, not a copy, so a tightened policy
    /// (`PUT /privacy/policy`, `POST /privacy/strict-local`) applies to the next push at once.
    /// Call it before the background loops start, because it replaces the heartbeat and scheduler.
    pub fn with_push(mut self, config: NtfyConfig) -> HeartbeatResult<Self> {
        let push = Arc::new(PushDispatcher::new(
            config,
            self.router.shared_policy(),
            Arc::clone(&self.store) as _,
        )?);
        self.push = Some(push);
        self.rebuild_jobs();
        Ok(self)
    }

    /// Builds the heartbeat, the scheduler and its job runner again from what the state holds now,
    /// after a part they use was replaced. Only before the background loops start.
    fn rebuild_jobs(&mut self) {
        let (heartbeat, scheduler, jobs) = heartbeat_and_scheduler(JobParts {
            store: &self.store,
            router: &self.router,
            mcp: &self.mcp,
            consolidator: &self.consolidator,
            connectors: &self.connectors,
            google: &self.google,
            hue: &self.hue,
            spotify: &self.spotify,
            weather: &self.weather,
            satellites: &self.satellites,
            push: self.push.clone(),
        });
        self.heartbeat = heartbeat;
        self.scheduler = scheduler;
        self.jobs = jobs;
    }

    /// Also sends one metadata-only push per cooldown window when every cloud profile is cooling
    /// down (`notify_on_cloud_exhausted`, Issue #12c). Does nothing without [`Self::with_push`].
    #[must_use]
    pub fn with_cloud_exhaustion_alert(mut self) -> Self {
        self.cloud_alert = self
            .push
            .as_ref()
            .map(|push| Arc::new(CloudExhaustionAlert::new(Arc::clone(push))));
        self
    }

    /// Checks, off the request path, whether the cloud pool just ran dry (Issue #12c).
    fn check_cloud_exhaustion(&self) {
        let Some(alert) = self.cloud_alert.clone() else {
            return;
        };
        let health = self.router.cloud_health();
        tokio::spawn(async move {
            if let Err(err) = alert.check(&health).await {
                tracing::warn!(error = %err, "the cloud exhaustion alert could not be sent");
            }
        });
    }

    /// The push dispatcher, if [`Self::with_push`] configured one.
    pub fn push(&self) -> Option<&Arc<PushDispatcher>> {
        self.push.as_ref()
    }

    /// Mints a launch ticket for a `#launch=` link, as `POST /api/v1/auth/launch-ticket` does. For the
    /// daemon itself, which opens the browser at start.
    pub fn mint_launch_ticket(&self) -> zeroize::Zeroizing<String> {
        self.launch_tickets.mint()
    }

    /// Passkey ceremonies that expire after `ttl` instead of two minutes. For tests.
    #[must_use]
    pub fn with_passkey_challenge_ttl(mut self, ttl: std::time::Duration) -> Self {
        self.passkeys = passkey::PasskeyService::with_ttl(&self.access, ttl)
            .ok()
            .map(Arc::new);
        self
    }

    /// Launch tickets that expire after `ttl` instead of a minute. For tests.
    #[must_use]
    pub fn with_launch_ticket_ttl(mut self, ttl: std::time::Duration) -> Self {
        self.launch_tickets = Arc::new(LaunchTickets::with_ttl(ttl));
        self
    }

    /// Accepts deliveries for the sources registered with `webhooks`. There are none otherwise.
    #[must_use]
    pub fn with_webhooks(mut self, webhooks: WebhookIngestEngine<SqliteStore>) -> Self {
        self.webhooks = Arc::new(webhooks);
        self
    }

    /// Transcribes voice memos uploaded to `/api/v1/audio/memo`. There is no default engine.
    #[must_use]
    pub fn with_audio(self, audio: AudioMemoService) -> Self {
        self.set_audio_service(Some(audio));
        self
    }

    /// Speaks replies through `POST /api/v1/audio/tts`. There is no default engine.
    #[must_use]
    pub fn with_tts(self, tts: TtsService) -> Self {
        self.set_tts_service(Some(tts));
        self
    }

    /// What the setup routes need: which settings `config.toml` pins, where discovery looks, how to
    /// start speech-to-text and how to claim SimpleFIN tokens. Without it, nothing is pinned.
    #[must_use]
    pub fn with_setup(mut self, options: SetupOptions) -> Self {
        self.setup = Arc::new(options.into());
        self
    }

    /// Sends Google OAuth requests through `transport` instead of to Google. For tests.
    #[must_use]
    pub fn with_google_transport(
        mut self,
        transport: Arc<dyn core_connectors::GoogleOAuthTransport>,
    ) -> Self {
        self.google = Arc::new(GoogleOAuth::new(&self.store, transport));
        self.rebuild_jobs();
        self
    }

    /// Sends Google OAuth requests through `oauth`, and the Google Workspace pollers' requests
    /// through `api` to `endpoints`, instead of to Google. For tests.
    #[must_use]
    pub fn with_google_transports(
        mut self,
        oauth: Arc<dyn core_connectors::GoogleOAuthTransport>,
        api: Arc<dyn core_connectors::GoogleApiTransport>,
        endpoints: core_connectors::GoogleApiEndpoints,
    ) -> Self {
        self.google = Arc::new(GoogleOAuth::new(&self.store, oauth).with_api(api, endpoints));
        self.rebuild_jobs();
        self
    }

    /// Google OAuth accounts and their access tokens (Issue #13b).
    pub fn google(&self) -> &GoogleOAuth {
        &self.google
    }

    /// Sends Spotify OAuth requests through `oauth` and Web API requests through `api` instead of
    /// to Spotify. For tests.
    #[must_use]
    pub fn with_spotify_transports(
        mut self,
        oauth: Arc<dyn core_connectors::SpotifyOAuthTransport>,
        api: Arc<dyn core_connectors::SpotifyApiTransport>,
    ) -> Self {
        self.spotify = Arc::new(SpotifyOAuth::new(&self.store, oauth, api));
        self.rebuild_jobs();
        self
    }

    /// Spotify OAuth accounts, their access tokens and Web API requests (Issue #26a).
    pub fn spotify(&self) -> &SpotifyOAuth {
        &self.spotify
    }

    fn audio_service(&self) -> Option<AudioMemoService> {
        self.audio
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set_audio_service(&self, audio: Option<AudioMemoService>) {
        let local_stt = audio.is_some();
        self.router
            .update_os_topology(|topology| topology.local_stt = local_stt);
        *self
            .audio
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = audio;
    }

    fn tts_service(&self) -> Option<TtsService> {
        self.tts
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set_tts_service(&self, tts: Option<TtsService>) {
        *self
            .tts
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tts;
    }

    /// The pollers of vault connectors (Issue #13a). The daemon enables polling and starts the
    /// connectors stored in the vault; the routes start and stop them live.
    pub fn connectors(&self) -> &ConnectorSupervisor {
        &self.connectors
    }

    /// The host to register MCP servers with.
    pub fn mcp(&self) -> &McpHost {
        &self.mcp
    }

    /// Issue #105 (`ADR-071`): whether the built-in local `data` MCP server (`DataLocalTools`)
    /// is registered on this daemon.
    pub(crate) fn has_builtin_data_tools(&self) -> bool {
        self.builtin_data_tools.load(Ordering::SeqCst)
    }

    pub(crate) fn set_builtin_data_tools(&self, enabled: bool) {
        self.builtin_data_tools.store(enabled, Ordering::SeqCst);
    }

    /// Issue #112: recomputes `OsTopology.mcp_tool_domains` from the `config.toml` base domains
    /// plus active built-in MCP servers (`personal`, paired `hue`, connected `spotify`), so Zone 1
    /// topology reflects live tool availability instead of `Tool domains: none`.
    pub(crate) fn refresh_mcp_tool_topology(&self) {
        let mut domains = (*self.base_mcp_domains).clone();
        if self.mcp.locality(os_tools::PERSONAL_SERVER_ID).is_some() {
            if let Some(domain) = self.mcp.domain(os_tools::PERSONAL_SERVER_ID) {
                domains.insert(domain);
            }
        }
        if self.hue.has_bridges() && self.mcp.locality(hue_tools::HUE_SERVER_ID).is_some() {
            if let Some(domain) = self.mcp.domain(hue_tools::HUE_SERVER_ID) {
                domains.insert(domain);
            }
        }
        if self
            .spotify
            .tools_registered
            .load(std::sync::atomic::Ordering::SeqCst)
            && self
                .mcp
                .locality(spotify_tools::SPOTIFY_SERVER_ID)
                .is_some()
        {
            if let Some(domain) = self.mcp.domain(spotify_tools::SPOTIFY_SERVER_ID) {
                domains.insert(domain);
            }
        }
        self.router
            .update_os_topology(|topology| topology.mcp_tool_domains = domains);
    }

    /// To be ticked by the daemon, like [`Self::scheduler`].
    pub fn heartbeat(&self) -> &HeartbeatEngine {
        &self.heartbeat
    }

    pub fn consolidator(&self) -> &Consolidator {
        &self.consolidator
    }

    /// To be ticked by the daemon (Issue #55): distills idle chat threads in the background.
    pub fn thread_distiller(&self) -> &ThreadDistiller {
        &self.thread_distiller
    }

    /// To be ticked by the daemon (Issue #80): judges memory pairs with the local model while
    /// idle, at most 20 pairs per 5 minutes.
    pub fn contradiction_judge(&self) -> &ContradictionJudge {
        &self.contradiction_judge
    }

    pub fn scheduler(&self) -> &SchedulerEngine {
        &self.scheduler
    }

    /// Whether heavy maintenance would disturb nobody. Only knows about chats with this daemon.
    pub fn is_idle(&self) -> bool {
        let last_active = self.last_active.load(Ordering::Relaxed);
        Utc::now().timestamp() - last_active >= IDLE_AFTER.num_seconds()
    }

    fn touch(&self) {
        self.last_active
            .store(Utc::now().timestamp(), Ordering::Relaxed);
    }
}

/// Issue #99: the local intent router (Stage 3) over `router`'s loopback Ollama server, or one
/// that is never available when no HTTP client can be built.
fn default_intent_router(
    router: &Arc<ModelRouter>,
    model: Option<String>,
    cpu_only: bool,
) -> Arc<dyn chat::intent::IntentClassifier> {
    match chat::intent::LocalIntentRouter::new(Arc::clone(router), model, cpu_only) {
        Some(local) => Arc::new(local),
        None => {
            tracing::warn!("the local intent router is unavailable: no HTTP client");
            Arc::new(chat::intent::OfflineIntent)
        }
    }
}

/// The contradiction judge over `store`, asking `router`'s local model only.
fn contradiction_judge(
    store: &Arc<SqliteStore>,
    router: &Arc<ModelRouter>,
    config: ContradictionJudgeConfig,
) -> ContradictionJudge {
    ContradictionJudge::new(
        config,
        Arc::clone(store) as _,
        Arc::clone(store) as _,
        Arc::clone(store) as _,
        Arc::new(core_router::SystemClock),
    )
    .with_local_router(Arc::clone(router))
}

/// What the heartbeat, the scheduler and its job runner are built from.
struct JobParts<'a> {
    store: &'a Arc<SqliteStore>,
    router: &'a Arc<ModelRouter>,
    mcp: &'a McpHost,
    consolidator: &'a Arc<Consolidator>,
    /// For the sync state of a briefing's cards (Issue #22).
    connectors: &'a Arc<ConnectorSupervisor>,
    google: &'a Arc<GoogleOAuth>,
    /// For a briefing's `smart_home` and `media` cards (Issue #31).
    hue: &'a Arc<hue::HueManager>,
    spotify: &'a Arc<SpotifyOAuth>,
    /// For a morning briefing's optional `weather` card (Issue #109).
    weather: &'a Arc<weather::WeatherService>,
    satellites: &'a Arc<satellites::SatelliteManager>,
    push: Option<Arc<PushDispatcher>>,
}

/// The heartbeat (with `push`, if any), the scheduler whose jobs tick it, and the job runner the
/// scheduler uses, which `POST /schedules/:id/run` uses as well.
fn heartbeat_and_scheduler(
    parts: JobParts<'_>,
) -> (Arc<HeartbeatEngine>, Arc<SchedulerEngine>, Arc<jobs::JobRunner>) {
    let heartbeat = Arc::new(HeartbeatEngine::with_store(
        Arc::clone(parts.store),
        RuleRegistry::with_builtin_defaults(),
        parts.push.clone(),
    ));
    let runner = Arc::new(jobs::JobRunner {
        store: Arc::clone(parts.store),
        router: Arc::clone(parts.router),
        mcp: parts.mcp.clone(),
        heartbeat: Arc::clone(&heartbeat),
        consolidator: Arc::clone(parts.consolidator),
        connectors: Arc::clone(parts.connectors),
        google: Arc::clone(parts.google),
        hue: Arc::clone(parts.hue),
        spotify: Arc::clone(parts.spotify),
        weather: Arc::clone(parts.weather),
        satellites: Arc::clone(parts.satellites),
        push: parts.push,
        running: Arc::default(),
    });
    let scheduler = SchedulerEngine::with_store(Arc::clone(parts.store), Arc::clone(&runner) as _);
    (heartbeat, Arc::new(scheduler), runner)
}

/// Endpoints for the user, wherever the request comes from. The caller adds the access control.
fn user_routes() -> Router<AppState> {
    Router::new()
        .route("/pulse", get(records::pulse))
        .route(
            "/insights/:id/acknowledge",
            post(records::acknowledge_insight),
        )
        // Issue #69: actionable insights, here and on paired devices (the user's own Pulse).
        .route("/insights/:id/snooze", post(records::snooze_insight))
        .route("/insights/:id/done", post(records::complete_insight))
        // Issue #72: notification preferences and the fatigue guard's undo, here and on paired
        // devices. They only decide whether and when the user's own devices notify, never what a
        // notification says (that copy is fixed, metadata only).
        .route(
            "/notifications/prefs",
            get(notifications::get_prefs).put(notifications::put_prefs),
        )
        .route(
            "/notifications/fatigue/:rule_id/undo",
            post(notifications::undo_fatigue),
        )
        .route("/connectors/status", get(records::connector_status))
        // Issue #76: one-drop bank statement import (OFX, QFX, bank CSV). Paired devices too: it
        // only adds the owner's own Finance records, untrusted and deduplicated, and the E2EE
        // session's general body limit applies there.
        .route(
            "/finance/import",
            post(finance_import::import)
                .layer(DefaultBodyLimit::max(finance_import::MAX_FINANCE_IMPORT_BODY_BYTES)),
        )
        .route(
            "/finance/transactions",
            get(records::list_finance_transactions),
        )
        .route("/health/metrics", get(records::list_health_metrics))
        .route(
            "/threads",
            get(chat::list_threads).post(records::create_thread),
        )
        // Issue #107 (`ADR-072`): read-only Spaces list on paired E2EE devices too (mutations are
        // local-only on `app()` so a stolen phone can never weaken a Space's privacy floor).
        .route("/spaces", get(spaces::list))
        // Issue #68: search of the user's own chats, decrypted in RAM only. Paired devices too:
        // they can already read every thread and message.
        .route("/threads/search", get(chat::search_threads))
        // Rename, archive and permanently delete (Issue #21). Paired devices may use them too:
        // they only tidy up or remove the user's own chats, and widen nothing.
        .route(
            "/threads/:id",
            patch(chat::update_thread).delete(chat::delete_thread),
        )
        // Issue #67: the Stop button. Hanging up no longer stops a turn, so stopping is explicit.
        .route("/threads/:id/cancel", post(chat::cancel_thread))
        .route("/threads/:id/messages", get(records::list_messages))
        // Issue #91 (`ADR-074`): user-triggered de-identified Cloud Consultant (Local Boss ->
        // Cloud Consultant -> Local Join). Accessible locally and on paired devices after unlock;
        // every route enforces StrictLocal block (`403`) and configured cloud check (`409`).
        .route("/threads/:id/ask-cloud/draft", post(ask_cloud::draft))
        .route("/threads/:id/ask-cloud/scan", post(ask_cloud::scan))
        .route("/threads/:id/ask-cloud/execute", post(ask_cloud::execute))
        // Issue #45: a turn may carry attached files, so its body may be larger than the rest.
        .route(
            "/chat",
            post(chat::chat).layer(DefaultBodyLimit::max(attachments::MAX_CHAT_BODY_BYTES)),
        )
        .route("/models/local", get(models::local))
        .route("/models/cloud", get(models::cloud))
        // Issue #63a: pre-aggregated, zero-PII usage, limits and privacy savings.
        .route("/usage", get(usage::usage))
        .route(
            "/tasks",
            get(records::list_tasks).post(records::create_task),
        )
        .route("/tasks/:id/status", post(records::set_task_status))
        // Issue #29b: status and due date edits (the task card's 1-tap checkbox, the due editor).
        // Issue #65: title and notes edits, and deletion. Paired devices too: the user's own
        // tasks, which they can already create and complete there.
        .route(
            "/tasks/:id",
            patch(records::update_task).delete(records::delete_task),
        )
        .route(
            "/memory",
            get(records::search_memory).post(records::create_memory),
        )
        // Issue #65: edit and forget a memory, here and on paired devices, which can already read
        // and create them. An edit keeps the stored trust.
        .route(
            "/memory/:id",
            patch(records::update_memory).delete(records::delete_memory),
        )
        // Issue #78 (ADR-048): archive, restore and settle possible conflicts, here and on paired
        // devices (the user's own memories). An imported memory never replaces a saved one.
        .route("/memory/:id/archive", post(memory_lifecycle::archive_memory))
        .route("/memory/:id/restore", post(memory_lifecycle::restore_memory))
        .route("/memory/conflicts", get(memory_lifecycle::list_conflicts))
        .route(
            "/memory/conflicts/:id/resolve",
            post(memory_lifecycle::resolve_conflict),
        )
        // Issue #65: "What I remember" on paired devices too. They may read the profile and only
        // remove from it (archive a goal, remove a style rule); approving a proposal, undo (which
        // can bring text back) and the prompt preview stay on this machine.
        .route("/profile", get(profile::get))
        .route("/profile/goals/:id/archive", post(profile::archive_goal))
        .route("/profile/style/remove", post(profile::remove_style))
        .route("/privacy/policy", get(records::get_policy))
        .route("/privacy/strict-local", post(records::tighten_policy))
        // Panic "Forget the last 15 min / 1 h" (Issue #10b): it only removes, so devices may use it.
        .route("/privacy/forget-recent", post(forget::forget_recent))
        // Phone companion items (Issue #10b): untrusted, bounded, deduplicated per device.
        .route(
            "/companion/ingest",
            post(companion::ingest).layer(DefaultBodyLimit::max(MAX_COMPANION_BODY_BYTES)),
        )
        // The audio upload routes take a larger body: their limit replaces the general one set further out.
        .route(
            "/audio/memo",
            post(audio::memo).layer(DefaultBodyLimit::max(MAX_AUDIO_MEMO_BYTES)),
        )
        .route(
            "/audio/transcribe",
            post(audio::transcribe).layer(DefaultBodyLimit::max(MAX_AUDIO_MEMO_BYTES)),
        )
        // Spoken replies (Issue #11b; paired devices since Issue #44): it only reads text the
        // caller already holds aloud, stores nothing, and `MAX_RUNNING_TTS` bounds it daemon-wide.
        .route("/audio/tts", post(audio::tts))
        .route("/approvals", get(approvals::list))
        .route("/approvals/:id/decide", post(approvals::decide))
        .route("/approvals/:id/execute", post(approvals::execute))
        .route("/mcp/tools", get(approvals::list_tools))
        .route("/schedules", get(schedules::list))
        .route("/schedules/:id/runs", get(schedules::runs))
        // Issue #101: pausing only stops a schedule from firing, so paired devices may do it (a
        // stolen phone can only silence schedules). Resuming starts it again: this machine only.
        .route("/schedules/:id/pause", post(schedules::pause))
        // Runs a schedule the owner made once, now (Issue #22). Paired devices may use it: it
        // creates nothing that goes on running, and the job keeps its own privacy limits.
        .route("/schedules/:id/run", post(jobs::run_now))
        .route("/audit", get(records::list_audit))
        .route("/devices", get(devices::list))
        // Issue #86: the LAN pin (`hub_id`) and port. Through the relay this is read inside the
        // E2EE session, which is what makes the pin a device learns trustworthy.
        .route("/devices/lan", get(lan::info))
        .route("/devices/:id/revoke", post(devices::revoke))
        .route("/devices/revoke-all", post(devices::revoke_all))
        // Spotify "Now Playing" (Issue #26b): the live player and the card's 1-tap controls, for
        // paired devices too. They only read or steer the owner's own playback.
        .route("/spotify/player", get(spotify_player::player))
        .route("/spotify/player/:action", post(spotify_player::control))
        // Issue #29b: the smart home card's 1-tap room tile, for paired devices too. It only
        // switches the owner's own lights (never a smart plug), like the player controls above.
        .route("/hue/room", post(hue::toggle_room))
        // Issue #32: one light of the tile's drawer, under the same rules (never a smart plug).
        .route("/hue/light", post(hue::control_light))
        // Issue #39a: a validated web image held in RAM, by opaque id, for the `web_images` card.
        // Same-origin, so the web app never requests a third-party image; paired devices too.
        .route("/media/image/:id", get(web_images::serve_image))
        // Issue #114 (`ADR-067`): a decrypted imported photo thumbnail from `vault_photos`, by
        // UUID, for the `vault_photos` card. Same-origin and paired E2EE devices alike.
        .route("/media/vault-photo/:id", get(google_photos::serve_vault_photo))
}

/// The API as paired devices see it, to be served only inside their encrypted sessions.
///
/// It has no web app, and lacks what a stolen phone could use to do harm that outlasts its revocation:
/// starting a pairing, which would admit another device, loosening the privacy policy, which would open
/// local data to the cloud, and creating schedules, which would go on running. Webhooks have tokens of
/// their own and no use for a device's session. Nor are there `/auth/*` routes: a device can neither
/// mint launch tickets nor start or end browser sessions, and nothing here reads cookies.
fn remote_app(state: AppState) -> Router {
    let api = user_routes()
        .route("/health", get(records::health))
        .route("/brand", get(records::brand));
    Router::new()
        .nest("/api/v1", api)
        .fallback(|| async { ApiError::not_found("endpoint") })
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

/// Builds the complete application: API, access guards and web app.
pub fn app(state: AppState) -> Router {
    let private = user_routes()
        .route("/devices/pair/qr", post(devices::pair_qr))
        .route("/devices/pair/pin", post(devices::pair_pin))
        .route("/privacy/policy", put(records::put_policy))
        // Issue #107 (`ADR-072`): Space mutations stay on this machine so paired devices can never
        // weaken a Space's `local_only_floor`, domain, or brief. `GET /spaces` is in `user_routes`.
        .route("/spaces", post(spaces::create))
        .route("/spaces/:id", patch(spaces::update).delete(spaces::delete))
        // Renaming a device or changing its platform or role (Issue #10b): this machine only, so
        // a paired device can never raise its own role.
        .route("/devices/:id", patch(devices::update))
        // Passkeys (Issue #10b): enrolled, listed and deleted on this machine only.
        .route("/auth/passkey/register/start", post(passkey::register_start))
        .route("/auth/passkey/register/finish", post(passkey::register_finish))
        .route("/auth/passkeys", get(passkey::list))
        .route("/auth/passkey/:id", delete(passkey::delete))
        .route("/schedules", post(schedules::save))
        .route("/schedules/:id", delete(schedules::delete))
        .route("/schedules/:id/resume", post(schedules::resume))
        // Living System Prompts (Issue #12d): approving a proposal, undo and the prompt preview
        // are for this machine only. Reading and removing are in `user_routes` (Issue #65).
        .route("/profile/proposals/:id/decide", post(profile::decide))
        .route("/profile/undo", post(profile::undo))
        .route("/profile/prompt-preview", get(profile::prompt_preview))
        // Ending a cooldown sends the next turn to that account again: this machine only.
        .route("/models/cloud/retry", post(models::retry))
        // Issue #63a: runs each CLI's `--version` (no prompt, no tokens): this machine only.
        .route("/models/cloud/probe", post(models::probe))
        .route("/auth/session", get(session::current))
        // First-run setup and live settings: for the browser on this machine only (ADR-014).
        .route("/setup/status", get(setup::status))
        // Issue #106 (`ADR-070`): read-only security self-audit, loopback only (`403` for devices).
        .route("/diagnostics/doctor", get(diagnostics::doctor))
        .route("/setup/discovery", get(discovery::discovery))
        .route("/setup/complete", post(setup::complete))
        .route(
            "/setup/settings",
            get(setup::get_settings).put(setup::put_settings),
        )
        // Issue #109: loopback-only city lookup helper for opt-in Open-Meteo weather location.
        .route("/weather/geocode", get(weather::geocode))
        .route(
            "/setup/ollama/pull",
            get(setup::pull_status).post(setup::pull),
        )
        // The managed local voice (Issue #35a): installed, cancelled and reported on this machine
        // only. Nothing is ever downloaded unless the user asks here.
        .route(
            "/setup/voice/install",
            post(voice_install::install).delete(voice_install::cancel),
        )
        .route("/setup/voice/status", get(voice_install::status))
        .route(
            "/connectors/simplefin/claim",
            post(simplefin_claim::claim),
        )
        // Vault-backed mailboxes and calendars (Issue #13a): added, replaced and removed on this
        // machine only. `GET /connectors/status` lists them for paired devices too, without secrets.
        .route("/connectors/imap", post(connectors::add_imap))
        .route("/connectors/caldav", post(connectors::add_caldav))
        .route("/connectors/:kind/:slug", delete(connectors::delete))
        // `Sync now` (Issue #24): `/connectors/<slug>/sync`, this machine only. The router's
        // static `google` segment would shadow an account named `google`, hence its own route.
        .route("/connectors/:kind/sync", post(connectors::sync_now))
        .route("/connectors/google/sync", post(connectors::sync_now_google))
        // Google BYOC OAuth (Issue #13b): this machine only. The callback is outside, below.
        .route("/connectors/google/oauth/start", post(google_oauth::start))
        .route("/connectors/google/status", get(google_oauth::status))
        .route("/connectors/google/:slug", delete(google_oauth::disconnect))
        // Philips Hue bridges on the LAN (Issue #25a): this machine only. The static `hue` segment
        // takes precedence over `/connectors/:kind/:slug` and `/connectors/:slug/sync`.
        .route("/connectors/hue/discover", get(hue::discover))
        .route("/connectors/hue/pair", post(hue::pair))
        .route("/connectors/hue/status", get(hue::status))
        .route("/connectors/hue/:slug", delete(hue::delete))
        // Spotify BYOC PKCE OAuth (Issue #26a): this machine only, like Google and Hue. The static
        // `spotify` segment takes precedence over `/connectors/:kind/:slug`. The callback is
        // outside, below.
        .route("/connectors/spotify/oauth/start", post(spotify_oauth::start))
        .route("/connectors/spotify/status", get(spotify_oauth::status))
        // `Sync now` of the listening history (Issue #26b); the static route takes precedence.
        .route("/connectors/spotify/sync", post(connectors::sync_now_spotify))
        // The speaker `spotify__play` prefers (Issue #26b): this machine only.
        .route("/spotify/preferred-device", put(spotify_player::put_preferred_device))
        .route("/connectors/spotify/:slug", delete(spotify_oauth::disconnect))
        // The owner's Brave Search key for web image search (Issue #39a): this machine only.
        // Never echoed back; the static segment takes precedence over `/connectors/:kind/:slug`.
        .route("/connectors/brave-search/status", get(web_images::brave_status))
        .route(
            "/connectors/brave-search",
            post(web_images::brave_save).delete(web_images::brave_delete),
        )
        // Issue #97b: a self-hosted SearXNG for `web__search`, and which provider is in use. This
        // machine only (the handlers also refuse a paired device); never echoes the address.
        .route("/connectors/web-search/status", get(web_search::status))
        .route(
            "/connectors/searxng",
            post(web_search::save_searxng).delete(web_search::delete_searxng),
        )
        // Google Photos Picker import (Issue #13d): this machine only, like the rest of Google.
        .route(
            "/connectors/google/:slug/photos/session",
            post(google_photos::start_session),
        )
        .route(
            "/connectors/google/:slug/photos/session/:session_id/import",
            post(google_photos::import),
        )
        // Local voice satellites (Issue #92): paired, listed, renamed, removed and chimed on this
        // machine only. Never echoes a key; the handlers also refuse a paired device (`403`).
        .route(
            "/satellites",
            get(satellites::list).post(satellites::create),
        )
        .route("/satellites/discover", post(satellites::discover))
        .route(
            "/satellites/:id",
            patch(satellites::update).delete(satellites::delete),
        )
        .route("/satellites/:id/test-chime", post(satellites::test_chime))
        .route("/satellites/:id/test-media", post(satellites::test_media))
        .route("/auth/logout", post(session::logout))
        // Unknown paths are behind the token too, so the API surface cannot be probed without it.
        .fallback(|| async { ApiError::not_found("endpoint") })
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ));
    // Only with the bootstrap token: whoever can mint tickets can start sessions.
    let launch_ticket = post(session::launch_ticket).layer(middleware::from_fn_with_state(
        state.clone(),
        auth::require_bearer,
    ));
    // Streaming VAD-endpointed STT WebSocket (Issue #108b, ADR-069): loopback only, behind
    // `require_ws_auth` (Bearer token OR session cookie + strict exact `Host`/`Origin`), plus
    // outer `require_same_origin` and `require_known_host`. Paired E2EE devices keep using
    // `POST /api/v1/audio/transcribe` over RPC.
    let audio_transcribe_stream =
        get(audio::transcribe_stream).layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_ws_auth,
        ));
    let api = Router::new()
        .route("/v1/health", get(records::health))
        .route("/v1/brand", get(records::brand))
        .route("/v1/auth/launch-ticket", launch_ticket)
        .route("/v1/audio/transcribe/stream", audio_transcribe_stream)
        // These check themselves that the request comes from the web app on `localhost`.
        .route("/v1/auth/claim-ticket", post(session::claim_ticket))
        .route("/v1/auth/token-session", post(session::token_session))
        .route("/v1/auth/passkey/login/start", post(passkey::login_start))
        .route("/v1/auth/passkey/login/finish", post(passkey::login_finish))
        .nest("/v1", private)
        .fallback(|| async { ApiError::not_found("endpoint") })
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_same_origin,
        ));
    // Apart from the others, because the senders are no browsers and have tokens of their own. See
    // `ingest`.
    let webhooks = Router::new()
        .route("/api/v1/ingest/:source_slug", post(ingest::receive))
        .layer(DefaultBodyLimit::max(MAX_INGEST_BYTES));
    // Google's redirect back is a cross-site top-level navigation without the session or token. It
    // is authorized by its single-use `state` instead, which only an authorized `start` creates.
    let google_callback = Router::new().route(
        core_connectors::oauth::GOOGLE_CALLBACK_PATH,
        get(google_oauth::callback),
    );
    // The same for Spotify's redirect back (Issue #26a).
    let spotify_callback = Router::new().route(
        core_connectors::spotify_oauth::SPOTIFY_CALLBACK_PATH,
        get(spotify_oauth::callback),
    );
    // RAM-only LAN audio stream bridge for ESPHome `media_player` satellites (Issue #116, ADR-073).
    // Mounted ONLY on the local router (NEVER on `remote_app()`); enforces loopback/LAN unicast
    // peer IP (`403`) + constant-time 256-bit stream token (`401`).
    let satellite_audio = Router::new().route(
        "/lan/satellite-audio/:token",
        get(satellite_audio::serve_from_app_state),
    );
    Router::new()
        .nest("/api", api)
        .fallback(assets::serve)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .merge(webhooks)
        .merge(google_callback)
        .merge(spotify_callback)
        .merge(satellite_audio)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_known_host,
        ))
        .layer(middleware::map_response(assets::security_headers))
        .with_state(state)
}

/// Runs a state change to its end even if the client hangs up and the handler is dropped.
async fn to_completion<T: Send + 'static>(
    change: impl std::future::Future<Output = Result<T, ApiError>> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::spawn(change)
        .await
        .unwrap_or_else(|_| Err(ApiError::internal("state change panicked")))
}

// `CloudConsentGrant` must never be built from client input; `consent` is the only place that makes
// one. If it ever becomes `Deserialize`, these two impls collide and this crate stops compiling.
trait NotDeserialize<Marker> {
    const OK: () = ();
}
struct IsDeserialize;
impl<T> NotDeserialize<()> for T {}
impl<T: serde::de::DeserializeOwned> NotDeserialize<IsDeserialize> for T {}
const _: () = <CloudConsentGrant as NotDeserialize<_>>::OK;

#[cfg(test)]
mod contradiction_judge_tests;

#[cfg(test)]
mod usage_tests;

#[cfg(test)]
mod satellites_tests;

#[cfg(test)]
mod satellites_eval_tests;

#[cfg(test)]
mod diagnostics_tests;

#[cfg(test)]
mod thread_search_tests;

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
    };
    use core_router::RouterConfig;
    use core_store::StoreKey;
    use core_types::PrivacyPolicy;
    use tower::ServiceExt;

    use super::*;

    async fn state() -> AppState {
        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([3; 32])).expect("store"));
        let router = ModelRouter::new(
            RouterConfig::default(),
            PrivacyPolicy::default(),
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        let pairing = PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: None,
        };
        let devices = DeviceService::load(Arc::clone(&store), pairing)
            .await
            .expect("devices");
        let access = AccessPolicy::new(
            "0123456789abcdef0123456789abcdef",
            "127.0.0.1:8420".parse().expect("address"),
        )
        .expect("policy");
        AppState::new(store, Arc::new(router), Arc::new(devices), access)
    }

    /// Issue #9e: setup, discovery, live settings, model downloads and the SimpleFIN claim are for
    /// the browser on this machine only. None of them exists for paired devices.
    #[tokio::test]
    async fn the_remote_api_has_no_setup_routes() {
        let remote = remote_app(state().await);
        for (method, path) in [
            (Method::GET, "/api/v1/setup/status"),
            (Method::GET, "/api/v1/setup/discovery"),
            (Method::POST, "/api/v1/setup/complete"),
            (Method::GET, "/api/v1/setup/settings"),
            (Method::PUT, "/api/v1/setup/settings"),
            (Method::GET, "/api/v1/weather/geocode?q=Austin"),
            (Method::GET, "/api/v1/setup/ollama/pull"),
            (Method::POST, "/api/v1/setup/ollama/pull"),
            (Method::POST, "/api/v1/connectors/simplefin/claim"),
            // Issue #35a: the managed local voice installer.
            (Method::POST, "/api/v1/setup/voice/install"),
            (Method::DELETE, "/api/v1/setup/voice/install"),
            (Method::GET, "/api/v1/setup/voice/status"),
        ] {
            let request = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .expect("request");
            let response = remote.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
        }
        // The same requests reach the setup routes locally (and stop there at the token check).
        let local = app(state().await);
        let request = Request::builder()
            .uri("/api/v1/setup/status")
            .header(header::HOST, "127.0.0.1:8420")
            .header(
                header::AUTHORIZATION,
                "Bearer 0123456789abcdef0123456789abcdef",
            )
            .body(Body::empty())
            .expect("request");
        let response = local.oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// Issue #25a: Hue discovery, pairing, status and removal are for the browser on this machine
    /// only. A paired device gets `404` for each, while locally they exist behind the token.
    #[tokio::test]
    async fn the_remote_api_has_no_hue_routes() {
        let routes = [
            (Method::GET, "/api/v1/connectors/hue/discover"),
            (Method::POST, "/api/v1/connectors/hue/pair"),
            (Method::GET, "/api/v1/connectors/hue/status"),
            (Method::DELETE, "/api/v1/connectors/hue/hue"),
        ];
        let body = r#"{"ip":"192.168.1.50"}"#;
        let remote = remote_app(state().await);
        for (method, path) in &routes {
            let mut request = Request::builder()
                .method(method.clone())
                .uri(*path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("request");
            request
                .extensions_mut()
                .insert(auth::RemoteDevice(uuid::Uuid::new_v4()));
            let response = remote.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
        }
        let local = app(state().await);
        for (method, path) in &routes {
            let request = Request::builder()
                .method(method.clone())
                .uri(*path)
                .header(header::HOST, "127.0.0.1:8420")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("request");
            let response = local.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        }
    }

    /// A request to the local app with the bootstrap token; the answer's status and JSON.
    async fn hue_call(
        local: &Router,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "127.0.0.1:8420")
            .header(
                header::AUTHORIZATION,
                "Bearer 0123456789abcdef0123456789abcdef",
            );
        let body = match body {
            Some(body) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let response = local
            .clone()
            .oneshot(request.body(body).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
    }

    async fn wait_for(mut done: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "timed out");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    /// Issue #25a: a pairing attempt before the link button is pressed answers `202` and stores
    /// nothing; after it, the key and pin are sealed, the live state runs and the status lists the
    /// bridge without secrets; `DELETE` stops the stream, wipes the vault and audits metadata only.
    #[tokio::test]
    async fn hue_pairing_seals_the_vault_runs_live_and_deletes_cleanly() {
        use core_connectors::hue::test_bridge::{
            test_anchors, TestBridge, TestCert, TEST_APPLICATION_KEY, TEST_BRIDGE_ID,
            TEST_CLIENT_KEY,
        };
        use core_store::{AuditFilter, AuditStore, SecretVaultStore};

        let bridge = TestBridge::start(TestCert::Chained).await;
        let state = state()
            .await
            .with_hue_net(HueNet::for_tests(test_anchors(), bridge.addr));
        let local = app(state.clone());
        let pair = |body: serde_json::Value| hue_call(&local, Method::POST, "/api/v1/connectors/hue/pair", Some(body));

        // Never a connection to anything but a LAN address.
        for ip in ["127.0.0.1", "::1", "[::ffff:127.0.0.1]", "169.254.169.254", "8.8.8.8", "100.64.0.1", "localhost", "bridge.local"] {
            let (status, body) = pair(serde_json::json!({ "ip": ip })).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{ip}: {body}");
        }
        let (status, _) = pair(serde_json::json!({ "ip": "192.168.1.50", "bridge_id": "nope" })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(bridge.handshakes_ok() + bridge.handshakes_failed(), 0);

        let (status, body) = pair(serde_json::json!({ "ip": "192.168.1.50" })).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["status"], "link_button_not_pressed");
        assert!(state.store.list_secret_keys().await.expect("keys").iter().all(|k| !k.starts_with("connector:hue:")));
        let (_, listed) = hue_call(&local, Method::GET, "/api/v1/connectors/hue/status", None).await;
        assert_eq!(listed["bridges"], serde_json::json!([]));

        bridge.press_link_button();
        let (status, body) = pair(serde_json::json!({ "ip": "192.168.1.50", "bridge_id": TEST_BRIDGE_ID.to_ascii_uppercase() })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["status"], "connected");
        assert_eq!(body["slug"], "hue");
        assert_eq!(body["bridge_id"], TEST_BRIDGE_ID);
        assert_eq!(body["rooms_count"], 1);
        assert_eq!(body["lights_count"], 3);
        let sealed = state.store.get_secret("connector:hue:hue").await.expect("vault").expect("sealed");
        assert!(String::from_utf8_lossy(&sealed).contains(TEST_APPLICATION_KEY));
        assert!(state.hue().snapshot("hue").is_some_and(|s| s.lights_count() == 3));
        wait_for(|| bridge.open_streams() == 1).await;

        let status_body = loop {
            let (status, body) = hue_call(&local, Method::GET, "/api/v1/connectors/hue/status", None).await;
            assert_eq!(status, StatusCode::OK);
            if body["bridges"][0]["connected"] == true {
                break body;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };
        let listed = &status_body["bridges"][0];
        assert_eq!(listed["slug"], "hue");
        assert_eq!(listed["bridge_id"], TEST_BRIDGE_ID);
        assert_eq!(listed["ip"], "192.168.1.50");
        assert_eq!(listed["rooms_count"], 1);
        assert_eq!(listed["lights_count"], 3);
        let text = status_body.to_string();
        assert!(!text.contains(TEST_APPLICATION_KEY) && !text.contains(TEST_CLIENT_KEY), "{text}");

        // A second pairing under the same name is refused before any connection.
        let before = bridge.pair_requests();
        let (status, _) = pair(serde_json::json!({ "ip": "192.168.1.50" })).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(bridge.pair_requests(), before);
        // The same bridge under another name is refused, and not saved.
        let (status, body) = pair(serde_json::json!({ "ip": "192.168.1.50", "slug": "upstairs" })).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(state.store.get_secret("connector:hue:upstairs").await.expect("vault").is_none());

        // After a restart, the saved bridge comes back.
        state.hue().shutdown().await;
        wait_for(|| bridge.open_streams() == 0).await;
        start_hue_bridges(&state).await.expect("start");
        assert_eq!(state.hue().slugs(), vec!["hue".to_owned()]);
        wait_for(|| bridge.open_streams() == 1).await;

        let (status, body) = hue_call(&local, Method::DELETE, "/api/v1/connectors/hue/hue", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(state.store.get_secret("connector:hue:hue").await.expect("vault").is_none());
        assert!(state.hue().slugs().is_empty());
        wait_for(|| bridge.open_streams() == 0).await;
        let (status, _) = hue_call(&local, Method::DELETE, "/api/v1/connectors/hue/hue", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let events = state
            .store
            .query_audit_events(&AuditFilter::default())
            .await
            .expect("audit");
        let outcomes: Vec<&str> = events.iter().filter(|e| e.event_type == "hue_bridge").map(|e| e.outcome.as_str()).collect();
        assert!(outcomes.contains(&"hue_paired") && outcomes.contains(&"hue_disconnected"), "{outcomes:?}");
        for event in &events {
            assert!(!event.detail_json.contains(TEST_APPLICATION_KEY), "{}", event.detail_json);
            assert!(!event.detail_json.contains(TEST_CLIENT_KEY), "{}", event.detail_json);
        }
    }

    /// Issue #25a: a bridge whose certificate names another bridge ID is refused during the TLS
    /// handshake; nothing is sent to it and nothing is saved.
    #[tokio::test]
    async fn hue_pairing_refuses_the_wrong_bridge() {
        use core_connectors::hue::test_bridge::{test_anchors, TestBridge, TestCert, TEST_BRIDGE_ID};
        use core_store::SecretVaultStore;

        let bridge = TestBridge::start(TestCert::WrongCn).await;
        bridge.press_link_button();
        let state = state()
            .await
            .with_hue_net(HueNet::for_tests(test_anchors(), bridge.addr));
        let local = app(state.clone());
        let (status, body) = hue_call(
            &local,
            Method::POST,
            "/api/v1/connectors/hue/pair",
            Some(serde_json::json!({ "ip": "10.0.0.5", "bridge_id": TEST_BRIDGE_ID })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert_eq!(body["error"]["code"], "bridge_untrusted");
        assert!(bridge.received().is_empty());
        assert_eq!(bridge.pair_requests(), 0);
        assert!(state.store.get_secret("connector:hue:hue").await.expect("vault").is_none());
        assert!(state.hue().slugs().is_empty());

        // The scan answers (here without bridges: the test window is short and nothing is near).
        let (status, body) = hue_call(&local, Method::GET, "/api/v1/connectors/hue/discover", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["bridges"].is_array(), "{body}");
    }

    /// Issue #13a: adding, replacing and removing vault connectors is for the browser on this
    /// machine only. A paired device gets `404` for every one of these routes, while locally they
    /// exist (and stop at the token check). The status listing stays readable for devices.
    #[tokio::test]
    async fn the_remote_api_cannot_change_connectors() {
        let routes = [
            (Method::POST, "/api/v1/connectors/imap"),
            (Method::POST, "/api/v1/connectors/caldav"),
            (Method::DELETE, "/api/v1/connectors/imap/gmail"),
            (Method::DELETE, "/api/v1/connectors/caldav/google-calendar"),
            (Method::DELETE, "/api/v1/connectors/simplefin/simplefin"),
            (Method::POST, "/api/v1/connectors/simplefin/claim"),
            (Method::POST, "/api/v1/connectors/google/google/photos/session"),
            (Method::POST, "/api/v1/connectors/google/google/photos/session/abc/import"),
            // `Sync now` (Issue #24) too.
            (Method::POST, "/api/v1/connectors/gmail/sync"),
            (Method::POST, "/api/v1/connectors/google/sync"),
            (Method::POST, "/api/v1/connectors/simplefin/sync"),
        ];
        let body = r#"{"preset":"gmail","username":"a@b.c","password":"p"}"#;
        let remote = remote_app(state().await);
        for (method, path) in &routes {
            let request = Request::builder()
                .method(method.clone())
                .uri(*path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("request");
            let response = remote.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
        }
        let local = app(state().await);
        for (method, path) in &routes {
            let request = Request::builder()
                .method(method.clone())
                .uri(*path)
                .header(header::HOST, "127.0.0.1:8420")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("request");
            let response = local.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        }
        let mut request = Request::builder()
            .uri("/api/v1/connectors/status")
            .body(Body::empty())
            .expect("request");
        request
            .extensions_mut()
            .insert(auth::RemoteDevice(uuid::Uuid::new_v4()));
        let response = remote.oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// Issue #44: spoken replies are mounted for paired devices too. Without an engine the
    /// remote API answers `503 tts_unavailable` (the route exists), never `404`.
    #[tokio::test]
    async fn the_remote_api_speaks_replies() {
        let remote = remote_app(state().await);
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(AUDIO_TTS_PATH)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"text":"Hello."}"#))
            .expect("request");
        request
            .extensions_mut()
            .insert(auth::RemoteDevice(uuid::Uuid::new_v4()));
        let response = remote.oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 4096).await.expect("body");
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(body["error"]["code"], "tts_unavailable");
    }

    /// Issue #24: `POST /connectors/:slug/sync` wakes the poller (`202`), refuses a second click
    /// within the cooldown (`429`), answers `404` for unknown or invalid slugs, is reachable for
    /// the default `simplefin` and `google` slugs despite their static sibling routes, and
    /// `GET /connectors/status` reports each connector's live sync health. Paired devices never
    /// reach it (see `the_remote_api_cannot_change_connectors`).
    #[tokio::test]
    async fn sync_now_route_wakes_limits_and_reports_live_health() {
        use std::sync::atomic::AtomicUsize;

        use core_connectors::{CaldavConfig, IngestSourceConfig};
        use core_store::SecretVaultStore;
        use core_types::{DomainTag, TrustTaint};

        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let feed = Router::new().route(
            "/feed.ics",
            get(move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { "BEGIN:VCALENDAR
END:VCALENDAR
" }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/feed.ics", listener.local_addr().expect("addr"));
        tokio::spawn(async move { axum::serve(listener, feed).await });

        let state = state().await;
        state
            .connectors()
            .enable_polling(Arc::new(IngestSink::new(Arc::clone(&state.store))));
        let calendar = |slug: &str| {
            let source = IngestSourceConfig {
                slug: slug.to_owned(),
                display_name: slug.to_owned(),
                domain: DomainTag::Calendar,
                trust: TrustTaint::UntrustedExternal,
                enabled: true,
            };
            LiveSource::Caldav(CaldavConfig::new(source, url.as_str()).expect("cal"))
        };
        let hour = std::time::Duration::from_secs(3_600);
        for slug in ["cal", "simplefin"] {
            state
                .connectors()
                .start_every(calendar(slug), hour)
                .expect("start");
        }
        // Listed as a vault calendar, so that the status shows it.
        state
            .store
            .put_secret("connector:caldav:cal", br#"{"preset":"custom"}"#)
            .await
            .expect("vault");
        let wait_hits = |n: usize| {
            let hits = Arc::clone(&hits);
            async move {
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    while hits.load(Ordering::SeqCst) < n {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                })
                .await
                .is_ok()
            }
        };
        assert!(wait_hits(2).await, "both pollers ran once");

        let local = app(state.clone());
        let call = |method: Method, path: &str| {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "127.0.0.1:8420")
                .header(
                    header::AUTHORIZATION,
                    "Bearer 0123456789abcdef0123456789abcdef",
                )
                .body(Body::empty())
                .expect("request");
            let local = local.clone();
            async move {
                let response = local.oneshot(request).await.expect("response");
                let status = response.status();
                let body = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .expect("body");
                let json: serde_json::Value =
                    serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                (status, json)
            }
        };

        let (status, body) = call(Method::POST, "/api/v1/connectors/cal/sync").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["triggered"], true);
        assert!(
            wait_hits(3).await,
            "the sleeping poller was woken at once"
        );
        let (status, body) = call(Method::POST, "/api/v1/connectors/cal/sync").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(body["error"]["code"], "rate_limited");
        // The static `/connectors/simplefin/claim` route does not shadow the default slug.
        let (status, body) = call(Method::POST, "/api/v1/connectors/simplefin/sync").await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        for path in [
            "/api/v1/connectors/google/sync",
            "/api/v1/connectors/nope/sync",
            "/api/v1/connectors/Bad%20Slug/sync",
        ] {
            let (status, body) = call(Method::POST, path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
            assert_eq!(body["error"]["message"], "connector not found", "{path}");
        }

        let (status, body) = call(Method::GET, "/api/v1/connectors/status").await;
        assert_eq!(status, StatusCode::OK);
        let cal = body["configured"]
            .as_array()
            .expect("configured")
            .iter()
            .find(|c| c["slug"] == "cal")
            .cloned()
            .expect("cal listed");
        assert_eq!(cal["origin"], "vault");
        assert_eq!(cal["running"], true);
        assert!(cal["last_synced_at"].is_string(), "{cal}");
        assert!(cal["last_error"].is_null(), "{cal}");
        assert!(cal["syncing"].is_boolean(), "{cal}");
        assert!(!body.to_string().contains("127.0.0.1"), "{body}");
        state.connectors().shutdown().await;
    }

    /// SF2: a pull request that goes away before it is answered never leaves the download slot
    /// taken, so a later click still works.
    #[tokio::test]
    async fn an_abandoned_pull_request_does_not_wedge_the_slot() {
        use futures_util::FutureExt;
        // Never the real Ollama of the machine running the tests, which would download the model.
        let options = SetupOptions {
            targets: DiscoveryTargets {
                ollama_url: "http://127.0.0.1:9".to_owned(),
                ..DiscoveryTargets::default()
            },
            ..SetupOptions::default()
        };
        let state = state().await.with_setup(options);
        let local = app(state.clone());
        let request = || {
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/setup/ollama/pull")
                .header(header::HOST, "127.0.0.1:8420")
                .header(
                    header::AUTHORIZATION,
                    "Bearer 0123456789abcdef0123456789abcdef",
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"model":"qwen2.5:7b"}"#))
                .expect("request")
        };
        let running = || {
            let slot = state
                .setup
                .pull
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot.as_ref().is_some_and(|status| status.state == "running")
        };
        // Polled once, then dropped, like a browser tab closed mid-request. On a fast machine that
        // one poll may already answer; such a request was not abandoned, so another one is tried
        // once its download has ended (nothing listens).
        let mut abandoned = false;
        for _ in 0..50 {
            abandoned = local.clone().oneshot(request()).now_or_never().is_none();
            let released = async {
                while running() {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(20), released)
                .await
                .expect("the slot is free again");
            if abandoned {
                break;
            }
        }
        assert!(abandoned, "every request was answered in one poll");
    }

    /// Issue #12d, narrowed by Issue #65: a paired device can never add to the profile (approve a
    /// proposal, undo) nor see the prompt preview. Locally the same routes exist (and stop at the
    /// token check).
    #[tokio::test]
    async fn the_remote_api_cannot_add_to_the_profile() {
        let id = uuid::Uuid::new_v4();
        let routes = [
            (Method::GET, "/api/v1/profile/prompt-preview".to_owned()),
            (Method::POST, "/api/v1/profile/undo".to_owned()),
            (Method::POST, format!("/api/v1/profile/proposals/{id}/decide")),
        ];
        let remote = remote_app(state().await);
        for (method, path) in &routes {
            let request = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"decision":"approve"}"#))
                .expect("request");
            let response = remote.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
        }
        let local = app(state().await);
        for (method, path) in &routes {
            let request = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(header::HOST, "127.0.0.1:8420")
                .body(Body::empty())
                .expect("request");
            let response = local.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        }
    }

    /// Issue #65: "What I remember" on a paired device. It reads the profile and archives a goal,
    /// and the change is audited as the device's.
    #[tokio::test]
    async fn the_remote_api_reads_the_profile_and_archives_a_goal() {
        use core_store::{AuditFilter, AuditStore, GoalFilter, ProfileStore};
        let state = state().await;
        let source = core_types::TrustedProposalSource::from_loopback_chat(
            core_types::TrustTaint::TrustedUser,
        )
        .expect("source");
        let (goal, _) = state
            .store
            .create_user_goal(
                &source,
                core_types::DomainTag::Finance,
                "keep dining out under $400/mo",
                Utc::now(),
            )
            .await
            .expect("goal")
            .expect("created");
        let remote = remote_app(state.clone());
        let device = uuid::Uuid::new_v4();
        let call = |method: Method, path: String| {
            let remote = remote.clone();
            async move {
                let mut request = Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::empty())
                    .expect("request");
                request.extensions_mut().insert(auth::RemoteDevice(device));
                let response = remote.oneshot(request).await.expect("response");
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .expect("body");
                (status, serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default())
            }
        };
        let (status, profile) = call(Method::GET, "/api/v1/profile".to_owned()).await;
        assert_eq!(status, StatusCode::OK, "{profile}");
        assert_eq!(profile["goals"][0]["text"], "keep dining out under $400/mo");
        assert_eq!(profile["goals"][0]["id"], goal.id.to_string());

        let (status, _) =
            call(Method::POST, format!("/api/v1/profile/goals/{}/archive", goal.id)).await;
        assert_eq!(status, StatusCode::OK);
        let active = state
            .store
            .list_user_goals(&GoalFilter { domain: None, active_only: true })
            .await
            .expect("goals");
        assert!(active.is_empty(), "the goal is still active");
        let events = state
            .store
            .query_audit_events(&AuditFilter {
                event_type: Some("profile_updated".to_owned()),
                ..AuditFilter::default()
            })
            .await
            .expect("audit");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].actor, format!("device:{device}"));
        assert!(!events[0].detail_json.contains("dining"), "{}", events[0].detail_json);
    }

    /// Issue #12d: a paired device's chat message is never read as a profile instruction, while
    /// the very same message typed on this machine is.
    #[tokio::test]
    async fn remote_chat_never_changes_the_profile() {
        use core_store::{GoalFilter, ProfileStore, ThreadStore};

        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([4; 32])).expect("store"));
        let mut config = RouterConfig::default();
        // Nothing listens here: the turn itself fails, which does not matter to this test.
        config.local.base_url = "http://127.0.0.1:9".to_owned();
        config.cloud = None;
        let router = ModelRouter::new(
            config,
            PrivacyPolicy::default(),
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        let pairing = PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: None,
        };
        let devices = DeviceService::load(Arc::clone(&store), pairing)
            .await
            .expect("devices");
        let access = AccessPolicy::new(
            "0123456789abcdef0123456789abcdef",
            "127.0.0.1:8420".parse().expect("address"),
        )
        .expect("policy");
        let state = AppState::new(
            Arc::clone(&store),
            Arc::new(router),
            Arc::new(devices),
            access,
        );
        let thread_id = uuid::Uuid::new_v4();
        let now = Utc::now();
        store
            .create_thread(&core_types::ChatThread {
                id: thread_id,
                title: "t".to_owned(),
                taint_domains: std::collections::BTreeSet::new(),
                trust: core_types::TrustTaint::TrustedUser,
                locked_local: false,
                created_at: now,
                updated_at: now,
                archived_at: None,
                space_id: None,
            })
            .await
            .expect("thread");
        let body = format!(
            r#"{{"thread_id":"{thread_id}","message":"Remember my goal: keep dining out under $400/mo","target":"force_local"}}"#
        );
        let goals = || async {
            store
                .list_user_goals(&GoalFilter::default())
                .await
                .expect("goals")
                .len()
        };

        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/chat")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.clone()))
            .expect("request");
        request
            .extensions_mut()
            .insert(auth::RemoteDevice(uuid::Uuid::new_v4()));
        let response = remote_app(state.clone())
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(goals().await, 0, "a paired device changed the profile");

        let request = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/chat")
            .header(header::HOST, "127.0.0.1:8420")
            .header(header::AUTHORIZATION, "Bearer 0123456789abcdef0123456789abcdef")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("request");
        let response = app(state).oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(goals().await, 1);
    }

    /// Issue #12b: the cloud health is visible everywhere, but only this machine can end a
    /// cooldown, and ending one is saved in the vault at once.
    #[tokio::test]
    async fn cloud_cooldowns_are_cleared_on_loopback_only() {
        use core_router::{
            CloudBackendInfo, CloudDispatcher, CooldownKind, CooldownRecord, CooldownStore,
            FailoverCloudDispatcher, PreparedRequest, ProviderStream, RouterError, RouterResult,
            VaultCooldownStore, CLOUD_COOLDOWNS_KEY,
        };
        use core_store::{AuditStore, SecretVaultStore};
        use core_types::CloudCleared;

        struct Cli(&'static str);
        #[axum::async_trait]
        impl CloudDispatcher for Cli {
            fn info(&self) -> CloudBackendInfo {
                CloudBackendInfo {
                    provider_kind: self.0,
                    model: format!("{}-model", self.0),
                    input_cost_per_million_usd: 0.0,
                    output_cost_per_million_usd: 0.0,
                    supports_tools: false,
                }
            }
            fn preflight(&self) -> RouterResult<()> {
                Ok(())
            }
            async fn dispatch(
                &self,
                _: CloudCleared<PreparedRequest>,
            ) -> RouterResult<ProviderStream> {
                Err(RouterError::CloudNotConfigured)
            }
        }

        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([3; 32])).expect("store"));
        let vault = Arc::new(VaultCooldownStore::new(Arc::clone(&store)));
        let until = Utc::now() + Duration::hours(30);
        vault
            .save(&[CooldownRecord {
                profile_label: "work".to_owned(),
                kind: CooldownKind::WeeklyCap,
                until,
            }])
            .await
            .expect("seed");
        let router = ModelRouter::new(
            RouterConfig::default(),
            PrivacyPolicy::default(),
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router")
        .with_cooldown_store(vault);
        let failover = FailoverCloudDispatcher::from_dispatchers(vec![
            (
                "work".to_owned(),
                Arc::new(Cli("claude_cli")) as Arc<dyn CloudDispatcher>,
            ),
            (
                "backup".to_owned(),
                Arc::new(Cli("gemini_cli")) as Arc<dyn CloudDispatcher>,
            ),
        ])
        .expect("profiles");
        router
            .install_cloud_dispatcher(Some(Arc::new(failover)))
            .await
            .expect("install");
        let devices = DeviceService::load(
            Arc::clone(&store),
            PairingConfig {
                app_url: "https://app.example".to_owned(),
                relay_url: None,
            },
        )
        .await
        .expect("devices");
        let access = AccessPolicy::new(
            "0123456789abcdef0123456789abcdef",
            "127.0.0.1:8420".parse().expect("address"),
        )
        .expect("policy");
        let state = AppState::new(
            Arc::clone(&store),
            Arc::new(router),
            Arc::new(devices),
            access,
        );

        let call = |app: Router, method: Method, path: &str, body: &'static str| {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::HOST, "127.0.0.1:8420")
                .header(
                    header::AUTHORIZATION,
                    "Bearer 0123456789abcdef0123456789abcdef",
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("request");
            async move {
                let response = app.oneshot(request).await.expect("response");
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .expect("body");
                (
                    status,
                    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
                )
            }
        };
        let saved = || async {
            let raw = store.get_secret(CLOUD_COOLDOWNS_KEY).await.expect("vault");
            serde_json::from_slice::<Vec<CooldownRecord>>(&raw.expect("saved")).expect("records")
        };

        // The restored cooldown shows, sanitized.
        let (status, health) =
            call(app(state.clone()), Method::GET, "/api/v1/models/cloud", "").await;
        assert_eq!(status, StatusCode::OK);
        let profiles = health["cloud_health"].as_array().expect("list");
        assert_eq!(profiles[0]["label"], "work");
        assert_eq!(profiles[0]["provider"], "claude_cli");
        assert_eq!(profiles[0]["state"], "cooldown");
        assert_eq!(profiles[0]["kind"], "weekly_cap");
        assert_eq!(profiles[1]["state"], "active");
        let keys: Vec<&String> = profiles[0].as_object().expect("object").keys().collect();
        assert_eq!(
            keys,
            [
                "cooldown_until",
                "kind",
                "label",
                "model",
                "paid",
                "provider",
                "state"
            ]
        );

        // A paired device can read it, but not clear it.
        let remote = remote_app(state.clone());
        let (status, _) = call(remote.clone(), Method::GET, "/api/v1/models/cloud", "").await;
        assert_eq!(status, StatusCode::OK);
        for body in ["", r#"{"profile":"work"}"#] {
            let (status, _) = call(
                remote.clone(),
                Method::POST,
                "/api/v1/models/cloud/retry",
                body,
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
        assert_eq!(saved().await.len(), 1, "nothing changed");
        assert_eq!(state.router.cloud_health()[0].label, "work");
        assert!(state.router.cloud_health()[0].cooldown_until.is_some());

        // Locally: bad input is refused, an unknown label is 404, a known one is cleared.
        let retry = "/api/v1/models/cloud/retry";
        let (status, _) = call(app(state.clone()), Method::POST, retry, r#"{"label":"x"}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = call(
            app(state.clone()),
            Method::POST,
            retry,
            r#"{"profile":"nobody"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(saved().await.len(), 1);
        let (status, answer) = call(
            app(state.clone()),
            Method::POST,
            retry,
            r#"{"profile":"work"}"#,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(answer["cleared"], 1);
        assert_eq!(answer["cloud_health"][0]["state"], "active");
        assert!(saved().await.is_empty(), "saved at once");
        // An empty body clears everything.
        let (status, answer) = call(app(state.clone()), Method::POST, retry, "").await;
        assert_eq!(
            (status, answer["cleared"].clone()),
            (StatusCode::OK, serde_json::json!(0))
        );
        let events = store
            .query_audit_events(&core_store::AuditFilter::default())
            .await
            .expect("audit");
        let cleared: Vec<_> = events
            .iter()
            .filter(|event| event.event_type == "cloud_cooldown")
            .collect();
        assert_eq!(cleared.len(), 2);
        assert!(cleared.iter().all(|event| event.actor == "local-user"));
    }

    /// Issue #10b: a paired device can neither change a device's name, platform or role (its own
    /// included) nor enrol, list or delete passkeys or sign in with one: those routes do not exist
    /// in the relay API, whatever the method. Locally they exist and stop at the token check (the
    /// sign-in routes, which take no token, at the own-page check). Forget-recent and companion
    /// ingest exist for devices.
    #[tokio::test]
    async fn the_remote_api_cannot_change_devices_or_passkeys() {
        let id = uuid::Uuid::new_v4();
        let private = [
            (Method::PATCH, format!("/api/v1/devices/{id}")),
            (Method::PUT, format!("/api/v1/devices/{id}")),
            (Method::POST, format!("/api/v1/devices/{id}")),
            (Method::POST, "/api/v1/auth/passkey/register/start".to_owned()),
            (Method::POST, "/api/v1/auth/passkey/register/finish".to_owned()),
            (Method::GET, "/api/v1/auth/passkeys".to_owned()),
            (Method::DELETE, format!("/api/v1/auth/passkey/{id}")),
        ];
        let sign_in = [
            (Method::POST, "/api/v1/auth/passkey/login/start".to_owned()),
            (Method::POST, "/api/v1/auth/passkey/login/finish".to_owned()),
        ];
        let body = r#"{"role":"companion","name":"x"}"#;
        let remote = remote_app(state().await);
        for (method, path) in private.iter().chain(&sign_in) {
            let mut request = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("request");
            request.extensions_mut().insert(auth::RemoteDevice(id));
            let response = remote.clone().oneshot(request).await.expect("response");
            assert!(
                matches!(response.status(), StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED),
                "{method} {path}: {}",
                response.status()
            );
            assert!(response.headers().get(header::SET_COOKIE).is_none());
        }
        let local = app(state().await);
        for (method, path) in &private {
            let request = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(header::HOST, "127.0.0.1:8420")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("request");
            let response = local.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        }
        for (method, path) in &sign_in {
            let request = Request::builder()
                .method(method.clone())
                .uri(path)
                .header(header::HOST, "127.0.0.1:8420")
                .body(Body::from("{}"))
                .expect("request");
            let response = local.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
        }
        // Devices reach these two.
        for (path, body) in [
            ("/api/v1/privacy/forget-recent", r#"{"window":"15m"}"#),
            (
                "/api/v1/companion/ingest",
                r#"{"items":[{"kind":"note","external_id":"n1","text":"hi","captured_at":"2026-12-01T00:00:00Z"}]}"#,
            ),
        ] {
            let mut request = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .expect("request");
            request.extensions_mut().insert(auth::RemoteDevice(id));
            let response = remote.clone().oneshot(request).await.expect("response");
            // The device is not in the store: the ingest refuses it, forget runs.
            let expected = if path.ends_with("ingest") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::OK
            };
            assert_eq!(response.status(), expected, "{path}");
        }
    }

    /// Paired devices can neither mint launch tickets nor start or end browser sessions.
    #[tokio::test]
    async fn the_remote_api_has_no_auth_routes() {
        let remote = remote_app(state().await);
        for path in [
            "/api/v1/auth/launch-ticket",
            "/api/v1/auth/claim-ticket",
            "/api/v1/auth/token-session",
            "/api/v1/auth/logout",
            "/api/v1/auth/session",
        ] {
            let request = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"ticket":"x"}"#))
                .expect("request");
            let response = remote.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert!(
                response.headers().get(header::SET_COOKIE).is_none(),
                "{path}"
            );
        }
    }

    /// Issue #21: a paired device can list, rename, archive and delete chats through the relay
    /// API, like on this machine.
    #[tokio::test]
    async fn the_remote_api_can_archive_rename_and_delete_threads() {
        use core_store::ThreadStore as _;
        let state = state().await;
        let now = Utc::now();
        let id = uuid::Uuid::new_v4();
        state
            .store
            .create_thread(&core_types::ChatThread {
                id,
                title: "Chat".to_owned(),
                taint_domains: std::collections::BTreeSet::new(),
                trust: core_types::TrustTaint::TrustedUser,
                locked_local: false,
                created_at: now,
                updated_at: now,
                archived_at: None,
                space_id: None,
            })
            .await
            .expect("thread");
        let remote = remote_app(state.clone());
        let device = uuid::Uuid::new_v4();
        let call = |method: Method, path: String, body: &'static str| {
            let remote = remote.clone();
            async move {
                let mut request = Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .expect("request");
                request.extensions_mut().insert(auth::RemoteDevice(device));
                remote.oneshot(request).await.expect("response").status()
            }
        };
        let path = format!("/api/v1/threads/{id}");
        let renamed = call(Method::PATCH, path.clone(), r#"{"title":"Renamed","archived":true}"#);
        assert_eq!(renamed.await, StatusCode::OK);
        let thread = state.store.get_thread(id).await.expect("get").expect("thread");
        assert_eq!(thread.title, "Renamed");
        assert!(thread.archived_at.is_some());
        let listed = call(Method::GET, "/api/v1/threads?archived=true".to_owned(), "");
        assert_eq!(listed.await, StatusCode::OK);
        assert_eq!(call(Method::DELETE, path.clone(), "").await, StatusCode::NO_CONTENT);
        assert!(state.store.get_thread(id).await.expect("get").is_none());
        assert_eq!(call(Method::DELETE, path, "").await, StatusCode::NOT_FOUND);
    }

    /// Issue #29b: `PATCH /tasks/:id` sets the status and the due date, on this machine and for
    /// paired devices (the task card's 1-tap checkbox). `due_at: null` clears it, a missing field
    /// keeps it, and an empty or unknown-field body is refused without a change.
    #[tokio::test]
    async fn tasks_can_be_completed_and_given_a_due_date() {
        let state = state().await;
        let local = app(state.clone());
        let remote = remote_app(state.clone());
        let (status, task) = hue_call(
            &local,
            Method::POST,
            "/api/v1/tasks",
            Some(serde_json::json!({ "title": "File taxes", "due_at": "2026-12-24T00:00:00Z" })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{task}");
        assert_eq!(task["due_at"], "2026-12-24T00:00:00Z");
        let id = task["id"].as_str().expect("id").to_owned();
        let path = format!("/api/v1/tasks/{id}");

        let (status, task) =
            hue_call(&remote, Method::PATCH, &path, Some(serde_json::json!({ "status": "done" }))).await;
        assert_eq!(status, StatusCode::OK, "{task}");
        assert_eq!((task["status"].as_str(), task["due_at"].as_str()), (Some("done"), Some("2026-12-24T00:00:00Z")));

        let (status, task) = hue_call(
            &local,
            Method::PATCH,
            &path,
            Some(serde_json::json!({ "due_at": "2027-01-02T00:00:00Z", "status": "open" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{task}");
        assert_eq!((task["status"].as_str(), task["due_at"].as_str()), (Some("open"), Some("2027-01-02T00:00:00Z")));

        let (status, task) =
            hue_call(&local, Method::PATCH, &path, Some(serde_json::json!({ "due_at": null }))).await;
        assert_eq!(status, StatusCode::OK, "{task}");
        assert!(task["due_at"].is_null(), "{task}");

        // Issue #65: `title` and `notes` are fields now; `priority` is still unknown here.
        for bad in [serde_json::json!({}), serde_json::json!({ "priority": 1 }), serde_json::json!({ "due_at": "soon" })] {
            let (status, answer) = hue_call(&local, Method::PATCH, &path, Some(bad.clone())).await;
            assert!(
                matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY),
                "{bad}: {status} {answer}"
            );
        }
        let stored = core_store::TaskStore::get_task(&*state.store, id.parse().expect("uuid")).await.expect("get").expect("task");
        assert_eq!((stored.status, stored.due_at), (core_types::TaskStatus::Open, None));
        let missing = format!("/api/v1/tasks/{}", uuid::Uuid::new_v4());
        let (status, _) =
            hue_call(&local, Method::PATCH, &missing, Some(serde_json::json!({ "status": "done" }))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
