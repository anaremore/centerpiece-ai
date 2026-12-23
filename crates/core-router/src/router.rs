use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Offset, TimeZone, Utc};
use core_store::{
    AuditStore, GoalFilter, PrivacyClass, ProfileStore, SpaceStore, ThreadStore, UsageEvent,
    UsageLane, UsageStore, UsageSurface,
};
use core_types::{
    back_reference, AuditEvent, BackReference, ChatMessage, ChatRole, CloudConsentGrant,
    CloudGateError, DomainPolicy, DomainTag,
    EffectiveEffort, EffortReason, EffortSupport, HydratedCard, OsTopology, PrivacyPolicy, PrivacyPreset,
    ReasoningEffort, RedactionKind, TaintedContext, TrustTaint, TurnSurface, SLUG,
    with_attachment_badges,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, RwLock, Semaphore};
use uuid::Uuid;

use crate::attachments::TurnAttachments;
use crate::budget::{spent_with_ledger, AuditBudgetGate};
use crate::cloud::{CloudBackendInfo, CloudDispatcher, CloudProbe, HttpCloudDispatcher};
use crate::config::{
    validate_cloud_endpoint, validate_local_endpoint, validate_local_model_tag,
    CloudProviderConfig, LocalBackendKind, LocalPriority, LocalProviderConfig, ResponseFormat,
    RouteTarget, RouterConfig, ToolDefinition, VISION_SIBLING_KEEP_ALIVE, VISION_SIBLING_MAX_NUM_CTX,
};
use crate::ledger::{cloud_lane, usage_surface, RateLimitSnapshot, UsageLedger};
use crate::cooldown::{CloudProfileHealth, CooldownStore, ProfileState};
use crate::effort::{resolve_effort, EffortSignals, ResolvedEffort};
use crate::error::{RouterError, RouterResult};
use crate::local_models::{
    list_local_models, local_models_client, probe_local_model_loaded, verify_local_model,
    Capability, LocalModelInfo, ModelCapabilities,
};
use crate::breadcrumb::with_action_breadcrumbs;
use crate::promise::{is_read_only_question, looks_like_unexecuted_promise, UNEXECUTED_ACTION_NOTE};
use crate::prompt::{
    build_three_zone_prompt, compile_cloud_zone1, compile_zone1, history_turns,
    message_is_local_only, message_may_leave, project_cloud_history, relabel_instant_turns,
    render_active_goals,
    select_goals_for_turn, space_brief_context, ActiveGoal, BuildPromptParams, LocalAmbient,
    PreparedRequest, ProjectedHistory, PromptMessage, RetrievedContext, SPACE_BRIEF_SOURCE_PREFIX,
};
use crate::providers::{
    dispatch_local, dispatch_local_with_images, BackendSwitch, ProviderStream, StreamChunk,
    ToolCallDelta, UsageMetrics,
};

/// Server-authoritative clock abstraction for consent grant expiry and audit timestamps.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;

    /// The user's UTC offset at `at` (Issue #48), for the local wall-clock time in Zone 3. This
    /// machine's own zone by default: the daemon runs on the user's computer.
    fn utc_offset(&self, at: DateTime<Utc>) -> FixedOffset {
        chrono::Local.offset_from_utc_datetime(&at.naive_utc()).fix()
    }
}

/// Default wall-clock implementation backed by `Utc::now()`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Resolved execution backend for a routed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectedBackend {
    Local,
    Cloud,
}

/// Metadata describing the privacy & routing decision made for a turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingDecision {
    pub request_id: Uuid,
    pub thread_id: Uuid,
    pub backend: SelectedBackend,
    pub model: String,
    /// The domains of everything this turn put in front of the model: its own input, retrieved
    /// records and cards, and the stored history it carried (Issue #38: only the turns kept by
    /// the clean-room projection on a cloud-eligible turn, all of them on a local-only one).
    pub domains: BTreeSet<DomainTag>,
    pub trust: TrustTaint,
    /// Issue #38: the model of this turn had `LocalOnly` or pinned data in front of it, so nothing
    /// it proposes (a tool call) may leave the device. Implies `pinned_local`.
    pub locked_local: bool,
    /// Issue #38: this turn's stored messages never leave the device, whatever the policy says
    /// later (`ChatMessage::pinned_local`).
    pub pinned_local: bool,
    /// Issue #38: stored turns left out of this turn's prompt by the clean-room projection.
    pub omitted_turns: usize,
    pub audit_event_id: Uuid,
    /// The reasoning effort the turn runs at (Issue #12e), and why. Metadata only.
    pub effort: EffectiveEffort,
    pub effort_reason: EffortReason,
    /// Issue #58: the turn is pinned only because its local ambient context (the LifeMap, Issue
    /// #55) was admitted: before that it was neither pinned nor `locked_local`. For display only
    /// (a plain "hey, thanks!" needs no "Stayed local" pill); `pinned_local` and `locked_local`
    /// stay `true` and every guard keeps reading them.
    pub pinned_by_ambient: bool,
    /// Issue #62: the domains in [`Self::domains`] that only the admitted local ambient context
    /// (the LifeMap and `<recent_continuity>`, Issue #55) put there, none of the turn's own input,
    /// records, cards or history. Never a guard: [`Self::domains`] keeps them and every privacy
    /// check reads that. Only the built-in personal tools read it, to choose the domain a new row
    /// is stored under (`os_tools`), so "Lights on" does not file "Buy coffee beans" as
    /// `smart_home`.
    pub ambient_only_domains: BTreeSet<DomainTag>,
    /// Issue #62: [`Self::locked_local`] as it was before the ambient context was admitted, so
    /// `false` when only that context locked the turn. Read like
    /// [`Self::ambient_only_domains`], never by a guard.
    pub locked_local_before_ambient: bool,
    /// Issue #63a: the configured label of the cloud profile answering this turn, once known: the
    /// provider kind of a single API backend at once, a failover profile's label when it commits
    /// (also when the first profile answers with no failover at all) or a turn fails over to it.
    /// `None` for a local turn. Never a path.
    pub profile_label: Option<String>,
    /// Issue #74: the time stated in this turn's Zone 3 (`[Current time: ...]`), so a tool
    /// follow-up round can state the same one ([`RouteRequest::prompt_time`]).
    pub prompt_time: DateTime<Utc>,
    /// Issue #95: `true` when this image turn was auto-routed for one turn to a locally installed
    /// sibling vision model because the default local model is text-only.
    pub vision_routed: bool,
}

/// What a turn is doing before its first chunk arrives (Issue #28). Metadata only: never a prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum TurnStatus {
    /// The local server reported the turn's model as not in memory: it loads it first, which can
    /// take many seconds.
    LoadingModel { model: String },
    /// Issue #70: one of the model's tool calls is about to run. `label` is a fixed phrase or the
    /// call's server and tool names, never its arguments, so it carries no user text.
    RunningTool { label: String },
}

/// Fixed 1-line general-advice system prompt for de-identified cloud consultant calls (`ADR-074`).
pub const DEIDENTIFIED_CLOUD_SYSTEM_PROMPT: &str =
    "Answer the user's general question clearly and concisely.";

/// Maximum length (in Unicode scalar values) accepted by [`ApprovedDeidentifiedQuestion`].
pub const MAX_DEIDENTIFIED_QUESTION_CHARS: usize = 600;

/// Maximum collected reply bytes for stateless 1-shot local/cloud calls (`ADR-074`).
const MAX_ONESHOT_REPLY_BYTES: usize = 64 * 1024;

/// A user-reviewed, server-scanned de-identified question approved for stateless 1-shot cloud
/// consultation (`ADR-074`).
///
/// Wraps a private zeroized `String` so callers cannot accidentally pass an arbitrary raw `&str`
/// into [`ModelRouter::complete_cloud_deidentified_oneshot`]. Construct only after enforcing
/// `StrictLocal`, 3-layer PII/overlap scanning, and exact-byte `SHA-256` user approval.
#[derive(Clone)]
pub struct ApprovedDeidentifiedQuestion(zeroize::Zeroizing<String>);

impl ApprovedDeidentifiedQuestion {
    /// Wraps `text` after the caller has completed `StrictLocal`, 3-layer de-identification
    /// scanning, and exact-byte `SHA-256` approval.
    ///
    /// Returns `None` if `text` is empty/whitespace-only or exceeds
    /// [`MAX_DEIDENTIFIED_QUESTION_CHARS`] Unicode scalar values.
    #[must_use]
    pub fn from_approved(text: impl Into<String>) -> Option<Self> {
        let text = text.into();
        if text.trim().is_empty() || text.chars().count() > MAX_DEIDENTIFIED_QUESTION_CHARS {
            return None;
        }
        Some(Self(zeroize::Zeroizing::new(text)))
    }

    /// Borrows the approved de-identified question text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for ApprovedDeidentifiedQuestion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovedDeidentifiedQuestion")
            .field("char_len", &self.0.chars().count())
            .field("text", &"[REDACTED]")
            .finish()
    }
}

/// Outcome of a stateless 1-shot de-identified cloud consultant call (`ADR-074`).
#[derive(Clone)]
pub struct DeidentifiedCloudReply {
    pub content: String,
    pub provider_kind: String,
    pub model: String,
}

impl fmt::Debug for DeidentifiedCloudReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeidentifiedCloudReply")
            .field("content", &"[REDACTED]")
            .field("provider_kind", &self.provider_kind)
            .field("model", &self.model)
            .finish()
    }
}

/// Returns `true` when `policy` is strict-local (no cloud allowed anywhere or `Public` is `LocalOnly`).
#[must_use]
pub fn is_strict_local_policy(policy: &PrivacyPolicy) -> bool {
    policy.matches_preset(PrivacyPreset::StrictLocal)
        || policy.policy_for(DomainTag::Public) == DomainPolicy::LocalOnly
        || DomainTag::ALL
            .iter()
            .all(|d| policy.policy_for(*d) != DomainPolicy::CloudAllowed)
}

/// Issue #96 (`ADR-058`): the status shown while a subscription CLI runs its own web search.
pub const WEB_SEARCH_STATUS_LABEL: &str = "Searching the web…";

/// Issue #96 (`ADR-058`): whether a cloud turn may use the subscription CLI's own server-side web
/// search. Only when the owner turned it on, the turn is not kept on this device, it is not a tool
/// follow-up (`answer_only`), and everything it carries to the cloud is `Public` and nothing else:
/// never a personal domain, also not one the user consented to send (`Email`, `Notes`) or one the
/// policy lets go without asking (`open_default`).
#[must_use]
pub fn cloud_web_search_allowed(
    policy: &PrivacyPolicy,
    cloud_domains: &BTreeSet<DomainTag>,
    answer_only: bool,
    force_local: bool,
    is_background: bool,
) -> bool {
    policy.allow_cloud_web_search
        && !force_local
        && !answer_only
        && !is_background
        && cloud_domains.len() == 1
        && cloud_domains.contains(&DomainTag::Public)
}

/// Receives the [`TurnStatus`] of a turn as it happens. Called synchronously from the router, so it
/// must not block.
#[derive(Clone)]
pub struct TurnStatusSink(Arc<dyn Fn(TurnStatus) + Send + Sync>);

impl TurnStatusSink {
    #[must_use]
    pub fn new(sink: impl Fn(TurnStatus) + Send + Sync + 'static) -> Self {
        Self(Arc::new(sink))
    }

    pub fn emit(&self, status: TurnStatus) {
        (self.0)(status);
    }
}

impl fmt::Debug for TurnStatusSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TurnStatusSink")
    }
}

/// Tells `sink` that `model` is about to be loaded, if the local server says it is cold. Fail-open
/// and bounded by [`crate::LOCAL_PS_TIMEOUT`]: an unknown answer says nothing.
async fn announce_cold_load(
    sink: Option<&TurnStatusSink>,
    client: &reqwest::Client,
    local: &LocalProviderConfig,
    model: &str,
) {
    let Some(sink) = sink else { return };
    if probe_local_model_loaded(client, local, model).await == Some(false) {
        sink.emit(TurnStatus::LoadingModel {
            model: model.to_owned(),
        });
    }
}

/// Input to `ModelRouter::route_stream`.
///
/// Requires explicit `input_domains` and `input_trust` (no silent `Public` default)
/// and never accepts a client-supplied clock timestamp.
#[derive(Clone)]
pub struct RouteRequest {
    pub thread_id: Uuid,
    pub user_message: String,
    pub input_domains: BTreeSet<DomainTag>,
    pub input_trust: TrustTaint,
    pub retrieved_memories: Vec<RetrievedContext>,
    pub system_prompt: Option<String>,
    pub tools: Vec<ToolDefinition>,
    pub response_format: ResponseFormat,
    pub target: RouteTarget,
    pub priority: LocalPriority,
    pub consent_grant: Option<CloudConsentGrant>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    /// `user_message` was already stored by an earlier request of the same turn, for example the
    /// one whose tool results this request carries. It is not stored again. Taint still is.
    pub continues_turn: bool,
    /// Installed local model to use for this turn instead of the configured one. Checked like the
    /// configured one (`validate_local_model_tag`). Has no effect on a cloud turn.
    pub local_model: Option<String>,
    /// The reasoning effort asked for (Issue #12e). `Auto` lets [`resolve_effort`] decide.
    pub effort: ReasoningEffort,
    /// Where the turn comes from, for the `Auto` policy.
    pub surface: TurnSurface,
    /// Deterministic domain cards for this turn (Issue #17a). Each card's `(domain, trust)` is
    /// merged into the turn's taint before any privacy decision, like a retrieved record. Rendered
    /// as a Zone 3 `<verified_cards>` digest and stored with the assistant reply.
    pub verified_cards: Vec<HydratedCard>,
    /// Where to report progress before the first chunk, such as a cold model load (Issue #28).
    /// Only a local turn reports anything.
    pub status: Option<TurnStatusSink>,
    /// Files the user attached to this turn (Issue #45), already validated. Their taint (`vision`
    /// / `notes`, untrusted) joins the turn's, and **any** attachment keeps the turn on this
    /// device: run locally, pinned, never in a cloud prompt (a `force_cloud` turn is refused). Read
    /// only by the local path, so the cloud prompt is built without them.
    pub attachments: Option<TaintedContext<Arc<TurnAttachments>>>,
    /// Issue #49: the names of those `tools` whose MCP server runs on this device (a local
    /// server, never a remote one such as `spotify` or `web`). Any offered tool not named here
    /// counts as remote, so the empty default fails closed: a cloud-eligible turn answered
    /// locally keeps the clean room unless every tool it offers stays on the device.
    pub on_device_tools: BTreeSet<String>,
    /// Issue #50: the `[Action run: ...]` breadcrumbs ([`crate::action_breadcrumb`]) of the tool
    /// calls the host ran for this turn, stored at the end of its reply. Set by the caller on the
    /// request that carries their results; only well-formed ones are kept, at most
    /// [`crate::MAX_ACTION_BREADCRUMBS`].
    pub action_breadcrumbs: Vec<String>,
    /// Issue #55 (`ADR-033`): the turn's local-only ambient context (`<situational_awareness>`
    /// and `<recent_continuity>`), forced local by its wrapper. Never part of the turn's taint
    /// and never read before the route is decided: only `execute_local` reads it, and only for a
    /// turn whose model already sees local-only data, or one that offers no remote tool and is
    /// not a tool follow-up (`ambient_admitted`). A turn that gets it is pinned and marked as
    /// having seen local-only data, and its taint joins the stored reply's. A cloud prompt is
    /// always built without it.
    pub local_ambient: Option<TaintedContext<LocalAmbient>>,
    /// Issue #74: a tool follow-up round. Its `tools` (the first round's, unchanged) are offered
    /// only so that Zone 1 stays byte-identical and the local KV cache survives between the
    /// rounds: Zone 3 asks for an answer, the local request says `tool_choice: "none"`, and every
    /// tool call the model makes anyway is dropped before it reaches the caller.
    pub answer_only: bool,
    /// Issue #74: the time to state in Zone 3 instead of the clock's, so a tool follow-up round
    /// repeats its first round's `[Current time: ...]` line byte for byte. Set by the host from
    /// [`RoutingDecision::prompt_time`], never from a client. Only the prompt's time line reads it,
    /// never a consent, audit or budget decision, and only on a `continues_turn` request when it
    /// is no later than the clock and at most [`MAX_PROMPT_TIME_AGE_SECS`] older.
    pub prompt_time: Option<DateTime<Utc>>,
    /// Issue #99 (`ADR-060`): the public image-search topic the local intent router (Stage 3)
    /// read from the message, set by the host only on a turn whose every domain is `public`.
    /// Never read by the router: no route, taint, consent or prompt depends on it. The host's
    /// text-only-cloud image pre-hydration uses it (still behind its own `public`-only checks and
    /// the MCP privacy gate) instead of its offline word-list fallback.
    pub image_query: Option<String>,
    /// Issue #99 review (SF1 + SF-R2-1): the turn dropped a private topic it carried from the turn
    /// before it (Stage 3 said `world` / `chat`). The host runs no outbound search for the turn
    /// (no image pre-hydration, and neither `web__search_images` nor `web__search` is offered), and
    /// the router also suppresses subscription CLI server-side `allow_web_search` (`ADR-058`).
    pub public_search_blocked: bool,
    /// Issue #110: host-set local-only lock carried from a `TaintedContext` tool output (such as
    /// `personal__search_conversations`). Ensures the follow-up turn stays local and its stored
    /// reply is `pinned_local = true`, even when every domain in `input_domains` is `CloudAllowed`
    /// under the active privacy preset.
    pub force_local_only: bool,
}

/// Issue #74: how old a [`RouteRequest::prompt_time`] may be. A tool round that took longer gets
/// the clock's time.
pub const MAX_PROMPT_TIME_AGE_SECS: i64 = 600;

/// The time a prompt states: `req.prompt_time` when it may be used (see there), else `now`.
fn prompt_time_for(req: &RouteRequest, now: DateTime<Utc>) -> DateTime<Utc> {
    req.prompt_time
        .filter(|at| {
            req.continues_turn
                && *at <= now
                && now.signed_duration_since(*at).num_seconds() <= MAX_PROMPT_TIME_AGE_SECS
        })
        .unwrap_or(now)
}

impl fmt::Debug for RouteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteRequest")
            .field("thread_id", &self.thread_id)
            .field("user_message", &"[REDACTED]")
            .field("input_domains", &self.input_domains)
            .field("input_trust", &self.input_trust)
            .field("retrieved_memories_len", &self.retrieved_memories.len())
            .field("tools_len", &self.tools.len())
            .field("on_device_tools_len", &self.on_device_tools.len())
            .field("action_breadcrumbs_len", &self.action_breadcrumbs.len())
            .field("has_local_ambient", &self.local_ambient.is_some())
            .field("answer_only", &self.answer_only)
            .field("has_image_query", &self.image_query.is_some())
            .field("public_search_blocked", &self.public_search_blocked)
            .field("force_local_only", &self.force_local_only)
            .field("response_format", &self.response_format)
            .field("target", &self.target)
            .field("priority", &self.priority)
            .field("has_consent_grant", &self.consent_grant.is_some())
            .field("local_model", &self.local_model)
            .field("effort", &self.effort)
            .field("surface", &self.surface)
            .field("verified_cards", &self.verified_cards)
            .field("has_status_sink", &self.status.is_some())
            .field(
                "attachments",
                &self.attachments.as_ref().map(|a| a.as_local_ref().summaries.len()),
            )
            .finish()
    }
}

impl RouteRequest {
    /// Creates a chat request with explicit `input_domains` and `input_trust`.
    ///
    /// Passing an empty `input_domains` iterator fails closed to `LocalOnly`.
    #[must_use]
    pub fn new(
        thread_id: Uuid,
        user_message: impl Into<String>,
        input_domains: impl IntoIterator<Item = DomainTag>,
        input_trust: TrustTaint,
    ) -> Self {
        Self {
            thread_id,
            user_message: user_message.into(),
            input_domains: input_domains.into_iter().collect(),
            input_trust,
            retrieved_memories: Vec::new(),
            system_prompt: None,
            tools: Vec::new(),
            response_format: ResponseFormat::Text,
            target: RouteTarget::Auto,
            priority: LocalPriority::Interactive,
            consent_grant: None,
            temperature: None,
            max_tokens: None,
            continues_turn: false,
            local_model: None,
            effort: ReasoningEffort::Auto,
            surface: TurnSurface::FullChat,
            verified_cards: Vec::new(),
            status: None,
            attachments: None,
            on_device_tools: BTreeSet::new(),
            action_breadcrumbs: Vec::new(),
            local_ambient: None,
            answer_only: false,
            prompt_time: None,
            image_query: None,
            public_search_blocked: false,
            force_local_only: false,
        }
    }

    /// Issue #49: whether any offered tool may reach a server off this device (fails closed:
    /// a tool not listed in [`Self::on_device_tools`] counts as remote).
    #[must_use]
    pub fn offers_remote_tool(&self) -> bool {
        self.tools
            .iter()
            .any(|tool| !self.on_device_tools.contains(&tool.name))
    }
}

/// The profile-derived parts of one turn's prompt (Issue #12d), loaded once per turn.
#[derive(Clone)]
struct TurnProfile {
    /// Zone 1 for local turns: the request's own system prompt, or the compiled OS manifest.
    system_prompt: String,
    /// Zone 1 for frontier cloud turns: the request's own system prompt, or the slim ~55-token
    /// cloud prompt plus user-approved style directives.
    cloud_system_prompt: String,
    /// Every active goal. `build_three_zone_prompt` keeps only those in the turn's domains.
    goals: Vec<ActiveGoal>,
    /// The turn's resolved reasoning effort, decided once before routing (Issue #12e).
    effort: ResolvedEffort,
}

/// A turn's own taint (Issue #38): its input, retrieved records and cards, and the domains of a
/// local-only turn it refers back to. What its user message is stored with.
struct TurnTaint {
    domains: BTreeSet<DomainTag>,
    trust: TrustTaint,
}

/// What one run of a turn puts in front of a model (Issue #38), and so what its reply carries.
#[derive(Clone)]
struct TurnContext {
    /// Zone 2.
    history: Vec<ChatMessage>,
    /// The turn's own domains and every domain of `history`.
    domains: BTreeSet<DomainTag>,
    trust: TrustTaint,
    /// The turn's messages never leave the device (`ChatMessage::pinned_local`).
    pinned: bool,
    /// The model sees `LocalOnly` or pinned data (`RoutingDecision::locked_local`). Implies
    /// `pinned`.
    sees_local_only: bool,
    /// Stored turns left out of `history`.
    omitted_turns: usize,
}

impl TurnContext {
    /// The whole thread, for a turn that stays local.
    fn full(
        history: &[ChatMessage],
        turn_domains: &BTreeSet<DomainTag>,
        turn_trust: TrustTaint,
        pinned: bool,
        sees_local_only: bool,
    ) -> Self {
        let mut domains = turn_domains.clone();
        let mut trust = turn_trust;
        for msg in history {
            domains.extend(msg.domains.iter().copied());
            trust = trust.combine(msg.trust);
        }
        Self {
            history: history.to_vec(),
            domains,
            trust,
            pinned: pinned || sees_local_only,
            sees_local_only,
            omitted_turns: 0,
        }
    }

    /// The clean room of a cloud-eligible turn: only stored turns that may leave the device.
    fn clean(
        projected: ProjectedHistory,
        turn_domains: &BTreeSet<DomainTag>,
        turn_trust: TrustTaint,
    ) -> Self {
        let mut domains = turn_domains.clone();
        domains.extend(projected.domains.iter().copied());
        Self {
            history: projected.messages,
            domains,
            trust: turn_trust.combine(projected.trust),
            pinned: false,
            sees_local_only: false,
            omitted_turns: projected.omitted_turns,
        }
    }
}

/// Read-only view of what the router would put into prompts now (`GET /profile/prompt-preview`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PromptPreview {
    pub zone1: String,
    pub zone1_chars: usize,
    pub zone1_est_tokens: usize,
    /// One entry per domain that has active goals; `Public` never has one.
    pub zone3: Vec<Zone3Preview>,
}

/// The `<active_goals>` block a turn in `domain` alone would carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Zone3Preview {
    pub domain: DomainTag,
    pub block: String,
    pub chars: usize,
    pub est_tokens: usize,
}

fn est_tokens(chars: usize) -> usize {
    chars.div_ceil(4)
}

/// What `GET /api/v1/models/local` shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalModelsReport {
    /// Whether the local server answered with a usable list.
    pub reachable: bool,
    /// The model used when a turn names none.
    pub default_model: String,
    pub models: Vec<LocalModelInfo>,
    /// How far the default model's reasoning can be controlled (Issue #12e).
    pub effort_support: EffortSupport,
    /// Issue #95: configured local backend (`ollama` or `llama_server`).
    pub backend: LocalBackendKind,
    /// Issue #95: VRAM-appropriate local vision model tag (e.g. `qwen2.5vl:7b` or `gemma3:4b`).
    pub recommended_vision_model: String,
}

/// Collected response from consuming a `RoutedStream` to completion.
#[derive(Clone)]
pub struct CompletedTurn {
    pub decision: RoutingDecision,
    pub content: String,
    pub tool_calls: Vec<ToolCallDelta>,
    pub usage: UsageMetrics,
    pub assistant_message_id: Uuid,
}

impl fmt::Debug for CompletedTurn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompletedTurn")
            .field("decision", &self.decision)
            .field("content", &"[REDACTED]")
            .field("tool_calls_len", &self.tool_calls.len())
            .field("usage", &self.usage)
            .field("assistant_message_id", &self.assistant_message_id)
            .finish()
    }
}

/// Active streaming response returned by `ModelRouter::route_stream`.
///
/// Accumulates streamed assistant text, tool calls, and usage metrics on every
/// `next_chunk()` call so SSE callers can persist the completed reply via `persist_turn().await`.
pub struct RoutedStream {
    pub decision: RoutingDecision,
    stream: ProviderStream,
    threads: Arc<dyn ThreadStore>,
    /// Where a mid-turn backend switch is recorded.
    audit: Arc<dyn AuditStore>,
    now: DateTime<Utc>,
    accumulated_text: String,
    accumulated_tool_calls: Vec<ToolCallDelta>,
    usage: UsageMetrics,
    persisted_message_id: Option<Uuid>,
    /// Every backend switch of this turn, in order (for `event: failover`, Issue #12c).
    switches: Vec<BackendSwitch>,
    /// Whether anything visible (text, reasoning or a tool call) has been handed out.
    shown: bool,
    /// For an `Auto` cloud turn: the local model, if every cloud profile is exhausted before
    /// anything was shown.
    local_fallback: Option<LocalFallback>,
    /// The turn's verified cards (Issue #17a), stored with the assistant reply.
    cards: Vec<HydratedCard>,
    /// Issue #48: see [`ActionGuard`]. Only on a local first round that offers tools.
    action_guard: Option<ActionGuard>,
    /// Chunks already decided by the guard, handed out before anything else.
    ready: VecDeque<RouterResult<StreamChunk>>,
    /// The provider stream ended without `Done` and the guard handed out what it held: nothing
    /// more is pulled from it.
    ended: bool,
    /// Issue #50: stored at the end of the reply (`RouteRequest::action_breadcrumbs`).
    action_breadcrumbs: Vec<String>,
    /// Issue #63a: where this turn's `usage_events` row goes when it settles.
    usage_ledger: Arc<UsageLedger>,
    meta: UsageMeta,
    /// The row was written (or handed to a task that writes it).
    usage_settled: bool,
    /// Paid spend of this turn held in [`UsageLedger::pending_micro_usd`] until it settles.
    reserved_micro_usd: u64,
    /// Every paid dispatch of this turn (`BackendSwitch::est_cost_micro_usd`).
    switch_cost_micro_usd: u64,
    /// Issue #96: where "Searching the web…" goes (`RouteRequest::status`).
    status: Option<TurnStatusSink>,
    /// Issue #96 (`ADR-058`): the cloud backend ran a web search for this turn.
    web_searched: bool,
}

/// Issue #63a: what a turn's `usage_events` row needs beyond the stream itself, fixed when the
/// route is decided. Metadata only.
#[derive(Debug, Clone)]
struct UsageMeta {
    surface: UsageSurface,
    /// The cloud backend's kind at route time (`info()`), or the local backend's.
    provider_kind: &'static str,
    /// The local backend's kind, for a turn that ends on the local model.
    local_kind: &'static str,
    /// USD per million input and output tokens of a single cloud API backend (zero otherwise).
    rates: (f64, f64),
    est_input_tokens: u64,
    redaction_count: u32,
    started: std::time::Instant,
}

impl UsageMeta {
    fn new(req: &RouteRequest, local: &LocalProviderConfig, est_input_tokens: usize) -> Self {
        let local_kind = local_backend_kind(local.backend);
        Self {
            surface: usage_surface(req.surface, req.priority),
            provider_kind: local_kind,
            local_kind,
            rates: (0.0, 0.0),
            est_input_tokens: est_input_tokens as u64,
            redaction_count: 0,
            started: std::time::Instant::now(),
        }
    }
}

/// The `provider_kind` a local turn is recorded under.
const fn local_backend_kind(kind: LocalBackendKind) -> &'static str {
    match kind {
        LocalBackendKind::LlamaServer => "llama_server",
        LocalBackendKind::Ollama => "ollama",
    }
}

/// Longest text the [`ActionGuard`] holds back when it does not look like a promise: beyond it,
/// the answer is a real answer and streams as usual.
const MAX_HELD_CHARS: usize = 600;

/// Issue #48: "promise without acting". On a local first round that offers tools, the reply's text
/// is held back until the model calls a tool (the text before the call is dropped) or finishes. A
/// finished reply without a call that claims or promises an action
/// ([`looks_like_unexecuted_promise`]) is never shown, spoken or stored: the turn is sent once
/// more with `tool_choice: "required"` and temperature `0.0` ([`PreparedRequest::make_tool_retry`]).
/// If that one does not call a tool either, or cannot be sent, the user reads
/// [`UNEXECUTED_ACTION_NOTE`] instead. Never more than one retry.
struct ActionGuard {
    user_message: String,
    held: String,
    /// Holding text back. Off once a tool call arrived, the text was handed out, or it grew past
    /// [`MAX_HELD_CHARS`] without looking like a promise.
    holding: bool,
    /// The single recovery retry, until it is used.
    retry: Option<LocalRetry>,
}

/// The recovery retry of a local turn (Issue #48): the same prompt and context, nothing else.
struct LocalRetry {
    local: LocalProviderConfig,
    local_http: reqwest::Client,
    gpu: LocalGpuGate,
    prepared: PreparedRequest,
    support: EffortSupport,
    attachments: Option<TaintedContext<Arc<TurnAttachments>>>,
}

impl LocalRetry {
    async fn start(self) -> RouterResult<ProviderStream> {
        let permit = self.gpu.acquire(self.prepared.priority).await?;
        let images = self
            .attachments
            .as_ref()
            .map_or(&[][..], |a| a.as_local_ref().images.as_slice());
        let dispatched = dispatch_local_with_images(
            &self.local_http,
            &self.local,
            self.prepared,
            permit,
            self.support,
            images,
        )
        .await?;
        Ok(dispatched.stream)
    }
}

/// `provider_kind` of the switch a turn records when it falls back to the local model.
const LOCAL_SWITCH_KIND: &str = "local";

impl RoutedStream {
    #[allow(clippy::too_many_arguments)]
    fn new(
        decision: RoutingDecision,
        stream: ProviderStream,
        router: &ModelRouter,
        now: DateTime<Utc>,
        local_fallback: Option<LocalFallback>,
        cards: Vec<HydratedCard>,
        meta: UsageMeta,
    ) -> Self {
        let initial_paid = stream.initial_paid_cost_micro_usd().unwrap_or(0);
        if initial_paid > 0 {
            router.usage.reserve(initial_paid);
        }
        Self {
            decision,
            stream,
            threads: Arc::clone(&router.threads),
            audit: Arc::clone(&router.audit),
            now,
            accumulated_text: String::new(),
            accumulated_tool_calls: Vec::new(),
            usage: UsageMetrics::default(),
            persisted_message_id: None,
            switches: Vec::new(),
            shown: false,
            local_fallback,
            cards,
            action_guard: None,
            ready: VecDeque::new(),
            ended: false,
            action_breadcrumbs: Vec::new(),
            usage_ledger: Arc::clone(&router.usage),
            meta,
            usage_settled: false,
            reserved_micro_usd: initial_paid,
            switch_cost_micro_usd: initial_paid,
            status: None,
            web_searched: false,
        }
    }

    fn with_status(mut self, status: Option<TurnStatusSink>) -> Self {
        self.status = status;
        self
    }

    /// Issue #96 (`ADR-058`): the cloud backend searched the web. What came back is outside text
    /// the answer is built from, so the reply is `UntrustedExternal`, whatever the turn was.
    /// Shown as a status, like one of the model's own tool calls.
    fn note_web_search(&mut self) {
        self.web_searched = true;
        self.decision.trust = self.decision.trust.combine(TrustTaint::UntrustedExternal);
        if let Some(status) = &self.status {
            status.emit(TurnStatus::RunningTool {
                label: WEB_SEARCH_STATUS_LABEL.to_owned(),
            });
        }
    }

    /// Issue #96: whether the cloud backend searched the web for this turn.
    #[must_use]
    pub const fn web_searched(&self) -> bool {
        self.web_searched
    }

    fn with_action_breadcrumbs(mut self, breadcrumbs: &[String]) -> Self {
        self.action_breadcrumbs = breadcrumbs.to_vec();
        self
    }

    fn with_action_guard(mut self, guard: Option<ActionGuard>) -> Self {
        self.action_guard = guard;
        self
    }

    /// The next item of the provider stream, with backend switches recorded and a cloud turn
    /// fallen back to the local model when every profile is exhausted before anything was shown.
    async fn pull(&mut self) -> Option<RouterResult<StreamChunk>> {
        loop {
            match self.stream.next().await? {
                Ok(StreamChunk::WebSearch) => self.note_web_search(),
                Ok(StreamChunk::BackendSwitched(switch)) => {
                    if let Err(err) = self.record_switch(switch).await {
                        return Some(Err(err));
                    }
                }
                Err(err) if err.is_cloud_exhausted() && !self.shown => {
                    let Some(fallback) = self.local_fallback.take() else {
                        return Some(Err(err));
                    };
                    if let Err(err) = self.fall_back_local(fallback).await {
                        return Some(Err(err));
                    }
                }
                item => return Some(item),
            }
        }
    }

    /// Issue #48: the stream of a held-back reply is over (`done`: with `Done`). Hands out what was
    /// held, or, for an unexecuted promise, starts the single retry (and keeps holding) or hands
    /// out [`UNEXECUTED_ACTION_NOTE`] instead.
    async fn settle_held(&mut self, done: bool) {
        let Some(guard) = self.action_guard.as_mut() else {
            return;
        };
        let text = std::mem::take(&mut guard.held);
        let promise = looks_like_unexecuted_promise(&text, &guard.user_message);
        if promise {
            if let Some(retry) = guard.retry.take() {
                tracing::info!(
                    model = %self.decision.model,
                    "local model promised an action without calling a tool; retrying once with tool_choice=required"
                );
                // The finished stream goes first: it holds the GPU permit the retry needs.
                self.stream = ProviderStream::ended();
                match retry.start().await {
                    Ok(stream) => {
                        self.stream = stream;
                        return;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "the tool retry of a local turn could not be sent");
                    }
                }
            }
        }
        if let Some(guard) = self.action_guard.as_mut() {
            guard.holding = false;
        }
        if promise {
            self.ready
                .push_back(Ok(StreamChunk::TextDelta(UNEXECUTED_ACTION_NOTE.to_owned())));
        } else if !text.is_empty() {
            self.ready.push_back(Ok(StreamChunk::TextDelta(text)));
        }
        if done {
            self.ready.push_back(Ok(StreamChunk::Done));
        } else {
            self.ended = true;
        }
    }

    /// The next item for the caller: straight from [`Self::pull`], or through the
    /// [`ActionGuard`] while it holds text back.
    async fn next_item(&mut self) -> Option<RouterResult<StreamChunk>> {
        loop {
            if let Some(item) = self.ready.pop_front() {
                return Some(item);
            }
            if self.ended {
                return None;
            }
            let raw = self.pull().await;
            let Some(guard) = self.action_guard.as_mut().filter(|guard| guard.holding) else {
                return raw;
            };
            match raw {
                Some(Ok(StreamChunk::TextDelta(text))) => {
                    guard.held.push_str(&text);
                    if guard.held.chars().count() > MAX_HELD_CHARS
                        && !looks_like_unexecuted_promise(&guard.held, &guard.user_message)
                    {
                        guard.holding = false;
                        return Some(Ok(StreamChunk::TextDelta(std::mem::take(&mut guard.held))));
                    }
                }
                // The model acts: what it wrote before the call is chatter, never shown.
                Some(Ok(StreamChunk::ToolCallDelta(call))) => {
                    guard.held.clear();
                    guard.holding = false;
                    return Some(Ok(StreamChunk::ToolCallDelta(call)));
                }
                Some(Ok(StreamChunk::Done)) => self.settle_held(true).await,
                None => self.settle_held(false).await,
                Some(Err(err)) => {
                    guard.held.clear();
                    guard.holding = false;
                    return Some(Err(err));
                }
                // Progress and usage pass.
                Some(other) => return Some(other),
            }
        }
    }

    /// Audits a failover to another backend and makes the decision (and so the stored
    /// `model_used`) name the backend that really received the prompt. Metadata only.
    async fn record_switch(&mut self, switch: BackendSwitch) -> RouterResult<()> {
        let local = switch.provider_kind == LOCAL_SWITCH_KIND;
        let mut detail = json!({
            "request_id": self.decision.request_id,
            "thread_id": self.decision.thread_id,
            "backend": if local { "local" } else { "cloud" },
            "provider_kind": switch.provider_kind,
            "model": switch.model,
            "profile": switch.profile,
            "previous_model": self.decision.model,
            "routed_audit_event_id": self.decision.audit_event_id,
        });
        if let Some(micros) = switch.est_cost_micro_usd {
            // Counts against `monthly_cloud_budget_usd`, like `routed_cloud`.
            detail["est_cost_usd"] = json!(micros as f64 / 1_000_000.0);
        }
        if local {
            detail["reason"] = json!("cloud_exhausted");
            detail["locked_local"] = json!(self.decision.locked_local);
        }
        let event = AuditEvent {
            id: Uuid::new_v4(),
            event_type: "router_decision".to_owned(),
            actor: format!("{SLUG}-router"),
            domains: self.decision.domains.clone(),
            trust: self.decision.trust,
            outcome: "cloud_failover".to_owned(),
            detail_json: serde_json::to_string(&detail)
                .map_err(|err| RouterError::Serialization(err.to_string()))?,
            created_at: self.now,
        };
        self.audit.append_audit_event(&event).await?;
        // Issue #63a: a paid dispatch counts against the budget until its ledger row is written.
        // If `RoutedStream::new` already reserved `initial_paid_cost_micro_usd`, avoid double-counting it.
        if let Some(micros) = switch.est_cost_micro_usd {
            let delta = micros.saturating_sub(self.switch_cost_micro_usd);
            if delta > 0 {
                self.usage_ledger.reserve(delta);
                self.reserved_micro_usd = self.reserved_micro_usd.saturating_add(delta);
                self.switch_cost_micro_usd = self.switch_cost_micro_usd.saturating_add(delta);
            }
        }
        self.decision.model.clone_from(&switch.model);
        if local {
            self.decision.backend = SelectedBackend::Local;
            self.decision.profile_label = None;
        } else {
            self.decision.profile_label = Some(switch.profile.clone());
        }
        self.switches.push(switch);
        Ok(())
    }

    /// Every cloud profile is exhausted and nothing was shown: answer with the local model, from
    /// the same clean-room context the cloud would have had, so the turn stays unpinned and the
    /// next turn can go back to the cloud.
    async fn fall_back_local(&mut self, fallback: LocalFallback) -> RouterResult<()> {
        let (stream, model) = fallback.start().await?;
        self.stream = stream;
        self.usage = UsageMetrics::default();
        self.accumulated_tool_calls.clear();
        let reserved = std::mem::take(&mut self.reserved_micro_usd);
        self.usage_ledger.release(reserved);
        self.switch_cost_micro_usd = 0;
        self.record_switch(BackendSwitch {
            provider_kind: LOCAL_SWITCH_KIND,
            model,
            profile: LOCAL_SWITCH_KIND.to_owned(),
            est_cost_micro_usd: None,
        })
        .await
    }

    /// The backend switches of this turn so far: cloud failovers, and a fall back to the local
    /// model. Metadata only.
    #[must_use]
    pub fn switches(&self) -> &[BackendSwitch] {
        &self.switches
    }

    /// Pulls the next SSE `StreamChunk` from the provider while accumulating text,
    /// tool call deltas, and usage metrics for subsequent persistence.
    ///
    /// A backend switch is audited here and never handed to the caller; if it cannot be
    /// audited the turn fails rather than continuing unrecorded.
    pub async fn next_chunk(&mut self) -> Option<RouterResult<StreamChunk>> {
        let item = self.next_item().await;
        self.note_committed_profile();
        let item = item?;
        if matches!(
            item,
            Ok(StreamChunk::TextDelta(_)
                | StreamChunk::ReasoningDelta(_)
                | StreamChunk::ToolCallDelta(_))
        ) {
            self.shown = true;
        }
        if let Ok(ref chunk) = item {
            match chunk {
                StreamChunk::TextDelta(delta) => self.accumulated_text.push_str(delta),
                // Progress only: the stored answer is the answer, not the model's thinking.
                StreamChunk::ReasoningDelta(_) => {}
                StreamChunk::ToolCallDelta(tc) => self.accumulated_tool_calls.push(tc.clone()),
                StreamChunk::Usage(u) => {
                    if u.prompt_tokens.is_some() {
                        self.usage.prompt_tokens = u.prompt_tokens;
                    }
                    if u.completion_tokens.is_some() {
                        self.usage.completion_tokens = u.completion_tokens;
                    }
                    if u.cache_n.is_some() {
                        self.usage.cache_n = u.cache_n;
                    }
                    if u.prompt_n.is_some() {
                        self.usage.prompt_n = u.prompt_n;
                    }
                    // Issue #74: Ollama's native timings.
                    if u.prompt_eval_ms.is_some() {
                        self.usage.prompt_eval_ms = u.prompt_eval_ms;
                    }
                    if u.eval_ms.is_some() {
                        self.usage.eval_ms = u.eval_ms;
                    }
                    if u.load_ms.is_some() {
                        self.usage.load_ms = u.load_ms;
                    }
                }
                StreamChunk::Done | StreamChunk::BackendSwitched(_) | StreamChunk::WebSearch => {}
            }
        }
        Some(item)
    }

    /// Issue #63a: once a failover stream committed to a profile, the decision names its label,
    /// whether or not it failed over first.
    fn note_committed_profile(&mut self) {
        if self.decision.backend != SelectedBackend::Cloud {
            return;
        }
        if let Some(committed) = self.stream.committed_profile() {
            if self.decision.profile_label.as_deref() != Some(committed.label.as_str()) {
                self.decision.profile_label = Some(committed.label.clone());
            }
        }
    }

    /// Issue #63a: the configured label of the cloud profile answering this turn, once known.
    #[must_use]
    pub fn profile_label(&self) -> Option<&str> {
        self.decision.profile_label.as_deref()
    }

    /// Issue #63a: this turn's `usage_events` row as it stands. Metadata only.
    fn usage_event(&self) -> UsageEvent {
        let local = self.decision.backend == SelectedBackend::Local;
        let (lane, provider_kind, profile_label, model): (UsageLane, &str, String, String) =
            if local {
                (
                    UsageLane::Local,
                    self.meta.local_kind,
                    LOCAL_SWITCH_KIND.to_owned(),
                    self.decision.model.clone(),
                )
            } else if let Some(committed) = self.stream.committed_profile() {
                (
                    cloud_lane(committed.provider_kind),
                    committed.provider_kind,
                    committed.label.clone(),
                    committed.model.clone(),
                )
            } else if let Some(switch) = self.switches.last() {
                (
                    cloud_lane(switch.provider_kind),
                    switch.provider_kind,
                    switch.profile.clone(),
                    switch.model.clone(),
                )
            } else {
                (
                    cloud_lane(self.meta.provider_kind),
                    self.meta.provider_kind,
                    self.decision
                        .profile_label
                        .clone()
                        .unwrap_or_else(|| self.meta.provider_kind.to_owned()),
                    self.decision.model.clone(),
                )
            };
        let (prompt_tokens, prompt_estimated) = match self.usage.prompt_tokens {
            Some(tokens) => (tokens, false),
            None => (self.meta.est_input_tokens, true),
        };
        let (completion_tokens, completion_estimated) = match self.usage.completion_tokens {
            Some(tokens) => (tokens, false),
            None => {
                let chars = self.accumulated_text.chars().count()
                    + self
                        .accumulated_tool_calls
                        .iter()
                        .filter_map(|call| call.arguments_delta.as_ref())
                        .map(|args| args.chars().count())
                        .sum::<usize>();
                (est_tokens(chars) as u64, true)
            }
        };
        // A single API backend is billed for what it reported (or what was estimated); a paid
        // failover profile for what its switch said it would cost.
        let (input_rate, output_rate) = self.meta.rates;
        let direct = if local {
            0.0
        } else {
            prompt_tokens as f64 * input_rate.max(0.0) + completion_tokens as f64 * output_rate.max(0.0)
        };
        let direct_micros = if direct.is_finite() { direct.ceil() as u64 } else { 0 };
        let privacy_class = if !local {
            PrivacyClass::CloudCleared
        } else if self.decision.pinned_local {
            PrivacyClass::PinnedLocal
        } else {
            PrivacyClass::CleanLocal
        };
        UsageEvent {
            id: Uuid::new_v4(),
            created_at: self.now,
            lane,
            provider_kind: provider_kind.to_owned(),
            profile_label,
            model,
            surface: self.meta.surface,
            privacy_class,
            prompt_tokens,
            cached_tokens: self.usage.cache_n.unwrap_or(0).min(prompt_tokens),
            completion_tokens,
            tokens_estimated: prompt_estimated || completion_estimated,
            cost_micro_usd: self.switch_cost_micro_usd.saturating_add(direct_micros),
            omitted_turns: u32::try_from(self.decision.omitted_turns).unwrap_or(u32::MAX),
            redaction_count: self.meta.redaction_count,
            failover_hops: u32::try_from(self.switches.len()).unwrap_or(u32::MAX),
            duration_ms: u64::try_from(self.meta.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// Issue #63a: writes this turn's single `usage_events` row now. Idempotent; a turn dropped
    /// without it writes the row from `Drop` instead. A row that cannot be written is logged, never
    /// a turn error. Only then is the turn's paid spend released from
    /// [`UsageLedger::pending_micro_usd`], so the budget never misses it in between.
    pub async fn settle_usage(&mut self) {
        if self.usage_settled {
            return;
        }
        self.usage_settled = true;
        let reserved = std::mem::take(&mut self.reserved_micro_usd);
        // RAII guard ensures `release(reserved)` runs even if this future is cancelled or panics
        // mid-await (preventing a permanent `pending_micro_usd` leak), while disarming on a
        // SQLite write error keeps the spend reserved fail-closed until restart.
        struct ReleaseGuard<'a> {
            ledger: &'a UsageLedger,
            reserved: u64,
        }
        impl Drop for ReleaseGuard<'_> {
            fn drop(&mut self) {
                self.ledger.release(self.reserved);
            }
        }
        let mut guard = ReleaseGuard {
            ledger: &self.usage_ledger,
            reserved,
        };
        if let Some(store) = self.usage_ledger.store() {
            if let Err(err) = store.record_usage_event(&self.usage_event()).await {
                tracing::warn!(error = %err, "cannot record a turn in the usage ledger");
                guard.reserved = 0;
            }
        }
    }

    /// Returns the assistant text accumulated so far from `next_chunk()`.
    #[must_use]
    pub fn accumulated_text(&self) -> &str {
        &self.accumulated_text
    }

    /// Returns the tool call deltas accumulated so far from `next_chunk()`.
    #[must_use]
    pub fn accumulated_tool_calls(&self) -> &[ToolCallDelta] {
        &self.accumulated_tool_calls
    }

    /// The verified cards of this turn (Issue #17a), for `event: cards`. Their domains and trust
    /// are already part of `decision`.
    #[must_use]
    pub fn cards(&self) -> &[HydratedCard] {
        &self.cards
    }

    /// Returns the token / KV-cache usage metrics observed so far.
    #[must_use]
    pub const fn usage(&self) -> &UsageMetrics {
        &self.usage
    }

    /// Persists the accumulated assistant reply to `ThreadStore::append_message`.
    ///
    /// Idempotent: calling `persist_turn()` more than once returns the previously
    /// persisted assistant message ID without inserting duplicate rows.
    pub async fn persist_turn(&mut self) -> RouterResult<Uuid> {
        if let Some(existing_id) = self.persisted_message_id {
            return Ok(existing_id);
        }

        // Issue #50: the reply ends with the breadcrumbs of the calls the host ran for this turn,
        // and never with one the model wrote itself.
        let content = if !self.accumulated_text.is_empty() || self.accumulated_tool_calls.is_empty()
        {
            with_action_breadcrumbs(&self.accumulated_text, &self.action_breadcrumbs)
        } else {
            serde_json::to_string(&self.accumulated_tool_calls)
                .map_err(|err| RouterError::Serialization(err.to_string()))?
        };

        let assistant_message_id = Uuid::new_v4();
        let msg = ChatMessage {
            id: assistant_message_id,
            thread_id: self.decision.thread_id,
            role: ChatRole::Assistant,
            content,
            // Issue #38: the reply carries the taint of what its model saw, and its pin.
            domains: self.decision.domains.clone(),
            trust: self.decision.trust,
            model_used: Some(self.decision.model.clone()),
            created_at: self.now,
            cards: self.cards.clone(),
            pinned_local: self.decision.pinned_local,
        };
        self.threads.append_message(&msg).await?;
        self.persisted_message_id = Some(assistant_message_id);
        Ok(assistant_message_id)
    }

    /// Consumes the stream to completion, concatenates all `TextDelta` chunks,
    /// and persists the assistant reply via `persist_turn()`.
    pub async fn collect_and_persist(mut self) -> RouterResult<CompletedTurn> {
        while let Some(chunk_res) = self.next_chunk().await {
            if matches!(chunk_res?, StreamChunk::Done) {
                break;
            }
        }

        let assistant_message_id = self.persist_turn().await?;
        self.settle_usage().await;

        Ok(CompletedTurn {
            decision: self.decision.clone(),
            content: std::mem::take(&mut self.accumulated_text),
            tool_calls: std::mem::take(&mut self.accumulated_tool_calls),
            usage: self.usage.clone(),
            assistant_message_id,
        })
    }
}

/// Issue #63a: a turn that ends without [`RoutedStream::settle_usage`] (an error, a client that
/// hung up, a tool round) still gets its one ledger row, written by a task. Without a runtime the
/// row is lost (logged) and only the pending paid spend is released.
impl Drop for RoutedStream {
    fn drop(&mut self) {
        if self.usage_settled {
            return;
        }
        self.usage_settled = true;
        let reserved = std::mem::take(&mut self.reserved_micro_usd);
        let ledger = Arc::clone(&self.usage_ledger);
        let Some(store) = ledger.store() else {
            ledger.release(reserved);
            return;
        };
        let event = self.usage_event();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    match store.record_usage_event(&event).await {
                        Ok(()) => ledger.release(reserved),
                        Err(err) => {
                            tracing::warn!(error = %err, "cannot record a turn in the usage ledger");
                        }
                    }
                });
            }
            Err(_) => {
                tracing::warn!("a turn ended outside the runtime; its usage row is lost");
                ledger.release(reserved);
            }
        }
    }
}

/// Privacy-enforcing hybrid model router (`core-router`).
///
/// Enforces:
/// 1. Compile-time `TaintedContext<PreparedRequest>` -> `CloudCleared<PreparedRequest>` gate.
/// 2. Live-editable `RwLock<PrivacyPolicy>` + server-authoritative `ChatThread` taint locking
///    serialized per `thread_id`.
/// 3. Verified local loopback endpoints (`no_proxy`, `Policy::none()` redirects) & strict
///    cloud-passthrough tag rejection.
/// 4. 3-Zone Prefix-Stable Sandwich prompt construction & complete angle-bracket escape defense.
/// 5. Local priority semaphore (`Interactive` preempts `Background`) + `llama-server` `id_slot`.
/// 6. Deterministic removal of credentials and hard PII from every cloud-bound prompt.
/// 7. Immutable redacted `AuditEvent` logging on every decision.
pub struct ModelRouter {
    /// The local endpoint in use. Replaced live by [`Self::update_local_config`] (ADR-014); every turn
    /// takes one snapshot at its start, so a turn never mixes two endpoints.
    local: std::sync::RwLock<LocalProviderConfig>,
    policy: Arc<RwLock<PrivacyPolicy>>,
    threads: Arc<dyn ThreadStore>,
    audit: Arc<dyn AuditStore>,
    clock: Arc<dyn Clock>,
    local_http: reqwest::Client,
    /// For the model list: same isolation as `local_http`, with a short deadline.
    models_http: reqwest::Client,
    /// Replaced live by [`Self::set_cloud_dispatcher`]; each turn takes one snapshot.
    cloud: std::sync::RwLock<Option<Arc<dyn CloudDispatcher>>>,
    cloud_http: reqwest::Client,
    /// The opt-in pay-per-token fallback (`allow_paid_api_fallback`). `None` unless opted in.
    paid_api: Option<Arc<dyn CloudDispatcher>>,
    /// Where failover cooldowns are kept across restarts.
    cooldown_store: Option<Arc<dyn CooldownStore>>,
    local_semaphore: Arc<Semaphore>,
    interactive_waiters: Arc<AtomicUsize>,
    active_foreground_turns: Arc<AtomicUsize>,
    interactive_notify: Arc<Notify>,
    thread_locks: Arc<std::sync::Mutex<HashMap<Uuid, Weak<Mutex<()>>>>>,
    /// Coarse facts about the running OS for Zone 1. Set by the daemon.
    topology: std::sync::RwLock<OsTopology>,
    /// Where the approved style and goals live. Without one, Zone 1 has no style and Zone 3 no goals.
    profile: std::sync::RwLock<Option<Arc<dyn ProfileStore>>>,
    /// Issue #107 (`ADR-072`): authoritative Spaces store checked under the per-thread lock so
    /// Space domain & `local_only_floor` are enforced even on consent redemption or direct calls.
    spaces: std::sync::RwLock<Option<Arc<dyn SpaceStore>>>,
    /// Per-model capabilities (reasoning, vision, tools) from Ollama's `/api/show`
    /// (Issues #12e, #95).
    model_caps: Arc<ModelCapabilities>,
    /// Issue #63a: the usage ledger, pending paid spend and official rate limits.
    usage: Arc<UsageLedger>,
}

impl ModelRouter {
    /// Creates a new `ModelRouter` using the system UTC clock (`SystemClock`).
    pub fn new(
        config: RouterConfig,
        policy: PrivacyPolicy,
        threads: Arc<dyn ThreadStore>,
        audit: Arc<dyn AuditStore>,
    ) -> RouterResult<Self> {
        Self::with_clock(config, policy, threads, audit, Arc::new(SystemClock))
    }

    /// Creates a new `ModelRouter` with an injected server-authoritative `Clock`
    /// (for deterministic expiry & timestamp tests).
    pub fn with_clock(
        config: RouterConfig,
        policy: PrivacyPolicy,
        threads: Arc<dyn ThreadStore>,
        audit: Arc<dyn AuditStore>,
        clock: Arc<dyn Clock>,
    ) -> RouterResult<Self> {
        let read_timeout = Duration::from_secs(config.request_timeout_secs.max(5));
        let connect_timeout = Duration::from_secs(10);

        let local_http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(connect_timeout)
            .read_timeout(read_timeout)
            .build()
            .map_err(|err| {
                RouterError::Http(format!(
                    "failed to build local HTTP client: {}",
                    err.without_url()
                ))
            })?;

        let cloud_http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .read_timeout(read_timeout)
            .build()
            .map_err(|err| {
                RouterError::Http(format!(
                    "failed to build cloud HTTP client: {}",
                    err.without_url()
                ))
            })?;

        let usage = Arc::new(UsageLedger::default());
        let cloud = config.cloud.clone().map(|cfg| {
            Arc::new(
                HttpCloudDispatcher::new(cloud_http.clone(), cfg)
                    .with_rate_limits(Arc::clone(usage.rate_limits())),
            ) as Arc<dyn CloudDispatcher>
        });

        let concurrency = config.local.max_concurrency.max(1);
        let models_http = local_models_client()?;

        Ok(Self {
            local: std::sync::RwLock::new(config.local),
            policy: Arc::new(RwLock::new(policy)),
            threads,
            audit,
            clock,
            local_http,
            models_http,
            cloud: std::sync::RwLock::new(cloud),
            cloud_http,
            paid_api: None,
            cooldown_store: None,
            local_semaphore: Arc::new(Semaphore::new(concurrency)),
            interactive_waiters: Arc::new(AtomicUsize::new(0)),
            active_foreground_turns: Arc::new(AtomicUsize::new(0)),
            interactive_notify: Arc::new(Notify::new()),
            thread_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
            topology: std::sync::RwLock::new(OsTopology::default()),
            profile: std::sync::RwLock::new(None),
            spaces: std::sync::RwLock::new(None),
            model_caps: Arc::new(ModelCapabilities::default()),
            usage,
        })
    }

    /// Issue #63a: records every settled turn in `store` (the append-only `usage_events`
    /// ledger) from now on, and the paid fallback's budget reads it.
    pub fn set_usage_store(&self, store: Arc<dyn UsageStore>) {
        self.usage.set_store(store);
    }

    /// Issue #63a: the usage ledger shared with every turn and the paid fallback's budget gate.
    #[must_use]
    pub fn usage_ledger(&self) -> Arc<UsageLedger> {
        Arc::clone(&self.usage)
    }

    /// Issue #63a: the last official rate-limit headers of each BYOK cloud API this router has
    /// called. RAM only, numbers and times only.
    #[must_use]
    pub fn official_rate_limits(&self) -> Vec<RateLimitSnapshot> {
        self.usage.rate_limits().snapshots()
    }

    /// Issue #63a: what this calendar month (UTC) has cost, as the paid fallback's budget counts
    /// it (the ledger plus paid answers still streaming; the audit trail before the ledger).
    pub async fn spent_this_month(&self) -> RouterResult<f64> {
        Ok(spent_with_ledger(self.audit.as_ref(), Some(&self.usage), self.clock.now()).await?)
    }

    /// Issue #63a: `--version` of every subscription CLI profile (no prompt, no tokens). Empty
    /// without a CLI backend.
    pub async fn probe_cloud_profiles(&self) -> Vec<CloudProbe> {
        let Some(cloud) = self.cloud() else {
            return Vec::new();
        };
        if let Some(failover) = cloud.as_failover() {
            return failover.probe_profiles().await;
        }
        match cloud.probe().await {
            None => Vec::new(),
            Some(outcome) => {
                let info = cloud.info();
                let (available, version) = match outcome {
                    Ok(version) => (true, (!version.is_empty()).then_some(version)),
                    Err(_) => (false, None),
                };
                vec![CloudProbe {
                    label: info.provider_kind.to_owned(),
                    provider: info.provider_kind,
                    available,
                    version,
                }]
            }
        }
    }

    /// Replaces the OS topology shown in Zone 1. Turns already running keep theirs.
    pub fn set_os_topology(&self, topology: OsTopology) {
        *self
            .topology
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = topology;
    }

    /// Changes the OS topology shown in Zone 1 in place.
    pub fn update_os_topology(&self, change: impl FnOnce(&mut OsTopology)) {
        change(
            &mut self
                .topology
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
    }

    /// A snapshot of the OS topology shown in Zone 1.
    #[must_use]
    pub fn os_topology(&self) -> OsTopology {
        self.topology
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Reads the approved style (Zone 1) and active goals (Zone 3) from `store` on every turn.
    pub fn set_profile_store(&self, store: Arc<dyn ProfileStore>) {
        *self
            .profile
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(store);
    }

    fn profile_store(&self) -> Option<Arc<dyn ProfileStore>> {
        self.profile
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Issue #107 (`ADR-072`): attaches the authoritative [`SpaceStore`] so `route_stream`
    /// enforces each thread's Space domain, `local_only_floor`, and Zone 3 brief under the
    /// per-thread lock.
    pub fn set_space_store(&self, store: Arc<dyn SpaceStore>) {
        *self
            .spaces
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(store);
    }

    fn space_store(&self) -> Option<Arc<dyn SpaceStore>> {
        self.spaces
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Zone 1 as compiled now from the topology, the live policy's preset and the approved style,
    /// plus every active goal. A profile that cannot be read leaves both out rather than failing
    /// the turn: less context is never less private.
    async fn turn_profile(&self, policy: &PrivacyPolicy) -> (String, String, Vec<ActiveGoal>) {
        let preset = PrivacyPreset::ALL
            .into_iter()
            .find(|preset| policy.matches_preset(*preset));
        let (style, goals) = match self.profile_store() {
            None => (Vec::new(), Vec::new()),
            Some(store) => {
                let style = store.get_user_profile().await.map(|p| p.style);
                let goals = store
                    .list_user_goals(&GoalFilter {
                        domain: None,
                        active_only: true,
                    })
                    .await;
                match (style, goals) {
                    (Ok(style), Ok(goals)) => (
                        style,
                        goals
                            .into_iter()
                            .map(|g| ActiveGoal {
                                domain: g.domain,
                                text: g.text,
                            })
                            .collect(),
                    ),
                    (style, goals) => {
                        tracing::warn!(
                            style_ok = style.is_ok(),
                            goals_ok = goals.is_ok(),
                            "the user profile could not be read; this turn goes without it"
                        );
                        (style.unwrap_or_default(), Vec::new())
                    }
                }
            }
        };
        (
            compile_zone1(&self.os_topology(), preset, &style),
            compile_cloud_zone1(&style),
            goals,
        )
    }

    /// What prompts would carry now: Zone 1 and, per domain with active goals, Zone 3's
    /// `<active_goals>` block. Read-only.
    pub async fn prompt_preview(&self) -> PromptPreview {
        let policy = self.policy.read().await.clone();
        let (zone1, _cloud_zone1, goals) = self.turn_profile(&policy).await;
        let domains: BTreeSet<DomainTag> = goals.iter().map(|g| g.domain).collect();
        let zone3 = domains
            .into_iter()
            .filter_map(|domain| {
                let block = render_active_goals(&goals, &BTreeSet::from([domain]))?;
                let chars = block.chars().count();
                Some(Zone3Preview {
                    domain,
                    block,
                    chars,
                    est_tokens: est_tokens(chars),
                })
            })
            .collect();
        let zone1_chars = zone1.chars().count();
        PromptPreview {
            zone1_est_tokens: est_tokens(zone1_chars),
            zone1_chars,
            zone1,
            zone3,
        }
    }

    /// Uses `dispatcher` as the cloud backend instead of the HTTP API-key provider in
    /// `RouterConfig::cloud` (ADR-012: subscription CLIs first).
    ///
    /// The choice is fixed for the router's lifetime. A CLI failure is reported to the caller and
    /// never silently retried over the API-key provider, because that would spend money the user
    /// did not agree to.
    #[must_use]
    pub fn with_cloud_dispatcher(self, dispatcher: Arc<dyn CloudDispatcher>) -> Self {
        self.set_cloud_dispatcher(Some(dispatcher));
        self
    }

    /// Replaces the cloud backend live (ADR-014 settings), or removes it with `None`. Turns already
    /// running keep the backend they started with.
    pub fn set_cloud_dispatcher(&self, dispatcher: Option<Arc<dyn CloudDispatcher>>) {
        *self
            .cloud
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = dispatcher;
    }

    /// Opts in to `allow_paid_api_fallback`: `config` becomes the last resort after every
    /// subscription CLI profile, used only within `monthly_cloud_budget_usd` and never with tools.
    /// Takes effect for dispatchers installed with [`Self::install_cloud_dispatcher`].
    pub fn with_paid_api_fallback(mut self, config: CloudProviderConfig) -> RouterResult<Self> {
        validate_cloud_endpoint(&config.base_url)?;
        self.paid_api = Some(Arc::new(
            HttpCloudDispatcher::new(self.cloud_http.clone(), config)
                .with_rate_limits(Arc::clone(self.usage.rate_limits())),
        ));
        Ok(self)
    }

    /// Keeps failover cooldowns in `store` (the encrypted vault, `cloud_cooldowns_v1`). Takes
    /// effect for dispatchers installed with [`Self::install_cloud_dispatcher`].
    #[must_use]
    pub fn with_cooldown_store(mut self, store: Arc<dyn CooldownStore>) -> Self {
        self.cooldown_store = Some(store);
        self
    }

    /// Like [`Self::set_cloud_dispatcher`], and a failover dispatcher also gets the paid fallback
    /// (if opted in) and its saved cooldowns back, before any turn can use it.
    pub async fn install_cloud_dispatcher(
        &self,
        dispatcher: Option<Arc<dyn CloudDispatcher>>,
    ) -> RouterResult<()> {
        if let Some(failover) = dispatcher.as_deref().and_then(CloudDispatcher::as_failover) {
            if let Some(paid) = &self.paid_api {
                let gate = AuditBudgetGate::new(
                    Arc::clone(&self.audit),
                    Arc::clone(&self.policy),
                    Arc::clone(&self.clock),
                )
                .with_usage_ledger(Arc::clone(&self.usage));
                failover.set_paid_api_fallback(Arc::clone(paid), Arc::new(gate))?;
            }
            if let Some(store) = &self.cooldown_store {
                failover.attach_cooldown_store(Arc::clone(store)).await;
            }
        }
        self.set_cloud_dispatcher(dispatcher);
        Ok(())
    }

    /// Sanitized health of every cloud profile, in the order they are tried. Empty without a
    /// cloud backend.
    #[must_use]
    pub fn cloud_health(&self) -> Vec<CloudProfileHealth> {
        let Some(cloud) = self.cloud() else {
            return Vec::new();
        };
        if let Some(failover) = cloud.as_failover() {
            return failover.health();
        }
        let info = cloud.info();
        vec![CloudProfileHealth {
            label: info.provider_kind.to_owned(),
            provider: info.provider_kind,
            model: info.model,
            paid: info.input_cost_per_million_usd > 0.0 || info.output_cost_per_million_usd > 0.0,
            state: ProfileState::Active,
            cooldown_until: None,
            kind: None,
        }]
    }

    /// Ends the cooldown of the profile labelled `label`, or of all, and saves that at once.
    /// Returns how many were cooling down, or `None` if no profile has that label.
    pub async fn clear_cloud_cooldowns(&self, label: Option<&str>) -> Option<usize> {
        let cloud = self.cloud();
        match cloud.as_deref().and_then(CloudDispatcher::as_failover) {
            Some(failover) => failover.clear_cooldowns(label).await,
            None => match label {
                None => Some(0),
                Some(label) => self
                    .cloud_health()
                    .iter()
                    .any(|profile| profile.label == label)
                    .then_some(0),
            },
        }
    }

    fn cloud(&self) -> Option<Arc<dyn CloudDispatcher>> {
        self.cloud
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// How far the cloud backend's next turn can control reasoning; `none` without one.
    #[must_use]
    pub fn cloud_effort_support(&self) -> EffortSupport {
        self.cloud()
            .map_or(EffortSupport::None, |cloud| cloud.effort_support())
    }

    /// Whether a subscription cloud profile is cooling down: `Auto` then avoids `high`.
    fn quota_pressure(&self) -> bool {
        self.cloud_health()
            .iter()
            .any(|profile| profile.state == ProfileState::Cooldown && !profile.paid)
    }

    /// The reasoning control of the local `model` (default: the configured one), probed once.
    pub async fn local_effort_support(&self, model: Option<&str>) -> EffortSupport {
        let local = self.local_config();
        let model = model.unwrap_or(&local.model).to_owned();
        self.model_caps
            .support(&self.models_http, &local, &model)
            .await
    }

    /// Describes the cloud backend in use, if there is one.
    #[must_use]
    pub fn cloud_info(&self) -> Option<CloudBackendInfo> {
        self.cloud().map(|cloud| cloud.info())
    }

    /// Every model a cloud turn may be answered by (several with failover profiles).
    #[must_use]
    pub fn cloud_models(&self) -> Vec<String> {
        self.cloud().map_or_else(Vec::new, |cloud| cloud.models())
    }

    /// A snapshot of the local inference endpoint in use.
    #[must_use]
    pub fn local_config(&self) -> LocalProviderConfig {
        self.local
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Replaces the local endpoint live (ADR-014 settings). The endpoint must be loopback unless
    /// `local.allow_non_loopback` is set, and the model tag must not be a cloud passthrough; nothing
    /// changes otherwise. Turns already running keep the endpoint they started with.
    pub fn update_local_config(&self, local: LocalProviderConfig) -> RouterResult<()> {
        validate_local_endpoint(&local.base_url, local.allow_non_loopback)?;
        validate_local_model_tag(&local.model)?;
        *self
            .local
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = local;
        Ok(())
    }

    /// Checks a client's choice of local model (or, with `None`, the configured one) the way a
    /// local turn will, before anything is stored. See [`verify_local_model`].
    pub async fn verify_local_model(&self, local_model: Option<&str>) -> RouterResult<()> {
        let local = self.local_config();
        let model = local_model.unwrap_or(&local.model);
        verify_local_model(&self.models_http, &local, model, local_model.is_some()).await
    }

    /// Whether the local `model` (default: the configured one) is already loaded in memory, from
    /// Ollama's `/api/ps` (Issue #28). `None` for `llama-server`, on any error, or after
    /// [`crate::LOCAL_PS_TIMEOUT`]: it never holds a turn up.
    pub async fn is_local_model_loaded(&self, model: Option<&str>) -> Option<bool> {
        let local = self.local_config();
        let model = model.unwrap_or(&local.model);
        probe_local_model_loaded(&self.models_http, &local, model).await
    }

    /// Asks the local server which models it has. Never fails: an unreachable server gives an
    /// empty list with `reachable: false`.
    pub async fn local_models(&self) -> LocalModelsReport {
        let local = self.local_config();
        let listed = list_local_models(&self.models_http, &local).await;
        if let Err(err) = &listed {
            tracing::debug!(error = %err, "local model list unavailable");
        }
        let reachable = listed.is_ok();
        let mut models = listed.unwrap_or_default();
        let mut effort_support = EffortSupport::None;
        if reachable {
            self.model_caps
                .annotate(&self.models_http, &local, &mut models)
                .await;
            effort_support = self
                .model_caps
                .support(&self.models_http, &local, &local.model)
                .await;
        }
        LocalModelsReport {
            reachable,
            default_model: local.model,
            models,
            effort_support,
            backend: local.backend,
            recommended_vision_model: crate::catalog::default_recommended_vision_model().to_owned(),
        }
    }

    /// Returns a snapshot of the live `PrivacyPolicy`.
    pub async fn policy(&self) -> PrivacyPolicy {
        self.policy.read().await.clone()
    }

    /// The live `PrivacyPolicy` itself, for other outbound sinks (such as push notifications) that
    /// must follow every change the moment the router does.
    #[must_use]
    pub fn shared_policy(&self) -> Arc<RwLock<PrivacyPolicy>> {
        Arc::clone(&self.policy)
    }

    /// Replaces the live `PrivacyPolicy`.
    pub async fn update_policy(&self, policy: PrivacyPolicy) {
        *self.policy.write().await = policy;
    }

    /// Updates a single domain's policy live without restarting the router.
    pub async fn set_domain_policy(&self, domain: DomainTag, domain_policy: DomainPolicy) {
        self.policy.write().await.set_policy(domain, domain_policy);
    }

    fn lock_for_thread(&self, thread_id: Uuid) -> Arc<Mutex<()>> {
        let mut map = self
            .thread_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = map.get(&thread_id).and_then(Weak::upgrade) {
            return existing;
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(thread_id, Arc::downgrade(&lock));
        lock
    }

    /// Evaluates privacy policy, server-authoritative thread state, and guardrails, then
    /// dispatches to either the verified local backend or a `CloudCleared` cloud backend.
    ///
    /// Issue #38: decided per turn, not per thread. A turn's own taint is its input, retrieved
    /// records and cards. A cloud-eligible turn carries only the stored turns that may leave the
    /// device under the live policy (`project_cloud_history`); a turn that must stay local
    /// (`LocalOnly` data, a back-reference to a local-only turn, `ForceLocal`, an explicitly
    /// locked thread) carries the whole thread and, if any of it was local-only, is pinned local.
    /// Issue #49: so does a cloud-eligible turn that the local model answers, when the clean room
    /// left turns out and none of its tools may reach a remote server (`RouteRequest::
    /// on_device_tools`); a cloud turn always carries the clean room only.
    ///
    /// Serializes concurrent calls on the same `thread_id` across the history load,
    /// policy decision, and `append_message` / `update_thread_taint` critical section.
    pub async fn route_stream(&self, mut req: RouteRequest) -> RouterResult<RoutedStream> {
        let request_id = Uuid::new_v4();
        let thread_lock = self.lock_for_thread(req.thread_id);
        let thread_guard = thread_lock.lock().await;
        let now = self.clock.now();

        // 1. Load server-authoritative thread state and chronological history.
        let thread = self
            .threads
            .get_thread(req.thread_id)
            .await?
            .ok_or(RouterError::ThreadNotFound(req.thread_id))?;
        let mut history = self.threads.list_messages(req.thread_id, None).await?;
        relabel_instant_turns(&mut history);

        // Issue #107 (`ADR-072`): load the thread's authoritative Space under the per-thread lock.
        // Fails closed on AEAD tamper (`StoreError::Crypto`), on a missing Space row (`Ok(None)`),
        // or if a thread has `space_id` set without a configured `SpaceStore`.
        let (active_space, unresolved_space) = match thread.space_id {
            Some(space_id) => match self.space_store() {
                Some(store) => match store.get_space(space_id).await? {
                    Some(space) => (Some(space), false),
                    None => (None, true),
                },
                None => (None, true),
            },
            None => (None, false),
        };
        // Always strip any pre-attached Space brief before re-injecting the live Space's brief
        // under the per-thread lock so redeemed consent tokens never send a detached/edited brief.
        req.retrieved_memories.retain(|m| {
            !m.source_ref
                .as_deref()
                .is_some_and(|r| r.starts_with(SPACE_BRIEF_SOURCE_PREFIX))
        });
        if let Some(space) = &active_space {
            if let Some(brief_ctx) = space_brief_context(space) {
                req.retrieved_memories.push(brief_ctx);
            }
        }

        // `RouteRequest::new` promises that a request without input domains stays local.
        let unclassified_input = req.input_domains.is_empty();

        // 2. The turn's own taint: its input, active Space domain, retrieved records and cards.
        let mut turn_domains = req.input_domains.clone();
        if let Some(space) = &active_space {
            turn_domains.insert(space.domain);
        }
        let mut turn_trust = req.input_trust;
        for mem in &req.retrieved_memories {
            turn_domains.insert(mem.domain);
            turn_trust = turn_trust.combine(mem.trust);
        }
        // Issue #17a: a card counts like a retrieved record, also an empty one (a `finance` card
        // that only says "not connected" still makes the turn a finance turn). Both the declared
        // domain and the domain of the card's kind count, so a card whose `domain` was
        // mislabelled (`public` on a finance body) can never escape `LocalOnly`. Issue #58: a
        // `tasks` card also counts the domains of the tasks it shows (`HydratedCard::taint_domains`).
        for card in &req.verified_cards {
            turn_domains.extend(card.taint_domains());
            turn_trust = turn_trust.combine(card.trust);
        }
        // Issue #45: attached files count like retrieved records, and lock the turn local below.
        let attached = req.attachments.is_some();
        if let Some(files) = &req.attachments {
            turn_domains.extend(files.domains().iter().copied());
            turn_trust = turn_trust.combine(files.trust());
        }

        // A follow-up's user message is already stored, and the prompt adds it again. Strict chat
        // templates refuse two user messages in a row.
        //
        // Issue #38: that stored message also says how the first round ran. Unpinned means it
        // ran in the clean room, so the tool follow-up (always `ForceLocal`) stays there too,
        // instead of taking in the whole thread and pinning a clean turn. Read from the stored,
        // AEAD-bound row, not from anything the caller sets; no such message fails closed.
        let mut continues_clean_turn = false;
        if req.continues_turn && history.last().is_some_and(|m| m.role == ChatRole::User) {
            continues_clean_turn = history.pop().is_some_and(|m| !m.pinned_local);
        }

        let policy = self.policy.read().await.clone();

        // 3. Back-references (Issue #38): "why so high?", "summarize that", "our conversation so
        // far". A turn that leans on stored turns which must stay on the device stays local with
        // them, whatever domains or target it was sent with. One that leans on `AskBeforeCloud`
        // turns takes on their domains, so the consent question covers them.
        let turns = history_turns(&history);
        let referenced: &[ChatMessage] = match back_reference(&req.user_message) {
            BackReference::None => &[],
            BackReference::PreviousTurn => turns.last().copied().unwrap_or(&[]),
            BackReference::WholeThread => &history,
        };
        let leans_on_local_only = referenced
            .iter()
            .any(|msg| message_is_local_only(msg, &policy));
        if !leans_on_local_only {
            for msg in referenced {
                if !message_may_leave(msg, &policy, None, req.thread_id, now) {
                    turn_domains.extend(msg.domains.iter().copied());
                    turn_trust = turn_trust.combine(msg.trust);
                }
            }
        }

        let space_local_only = unresolved_space
            || active_space
                .as_ref()
                .is_some_and(|space| space.is_local_only(&policy));

        // `locked_local` on the thread is now only an explicit lock (a thread created locked);
        // the router never sets it.
        let force_local = thread.locked_local
            || space_local_only
            || req.force_local_only
            || unclassified_input
            || turn_domains.is_empty()
            || leans_on_local_only
            || attached
            || policy.contains_local_only(&turn_domains);
        let local_reason = if attached {
            "attachments_stay_local"
        } else if space_local_only {
            "space_local_only_floor"
        } else if leans_on_local_only {
            "back_reference_to_local_turn"
        } else {
            "local_only_policy_or_thread_lock"
        };

        // 4. The two contexts a turn can run with.
        // The whole thread, for a turn that stays local: pinned if any of it may not leave.
        let full = TurnContext::full(
            &history,
            &turn_domains,
            turn_trust,
            history
                .iter()
                .any(|msg| !message_may_leave(msg, &policy, None, req.thread_id, now)),
            force_local
                || history
                    .iter()
                    .any(|msg| message_is_local_only(msg, &policy)),
        );
        // The clean room, for a cloud-eligible turn (whichever backend answers it).
        let clean = TurnContext::clean(
            project_cloud_history(
                &history,
                &policy,
                req.consent_grant.as_ref(),
                req.thread_id,
                now,
            ),
            &turn_domains,
            turn_trust,
        );
        let turn = TurnTaint {
            domains: turn_domains,
            trust: turn_trust,
        };

        let (zone1, cloud_zone1, goals) = self.turn_profile(&policy).await;
        // Decided once, before routing, so a failover or a local fallback keeps the same level.
        // Only a `TrustedUser` message is read for cues; retrieved context is only counted.
        let effort = resolve_effort(&EffortSignals::new(
            req.effort,
            req.surface,
            &req.user_message,
            req.input_trust,
            &req.retrieved_memories,
            req.tools.len(),
            self.quota_pressure(),
        ));
        let profile = TurnProfile {
            system_prompt: req.system_prompt.clone().unwrap_or(zone1),
            cloud_system_prompt: req.system_prompt.clone().unwrap_or(cloud_zone1),
            goals,
            effort,
        };
        // A cloud-eligible turn that the local model answers (no cloud, a text-only cloud for a
        // tool turn, every cloud profile cooling down, background cloud off).
        //
        // Issue #49: nothing of it leaves the device, so it gets the whole thread instead of a
        // clean room with the user's own earlier local turns cut out ("do you remember what I just
        // asked?" answered from an empty history). That makes its model one that saw what the
        // clean room left out, so `full` pins the turn (and marks it `sees_local_only` if any of
        // that was local-only): no later cloud prompt carries its reply, which may repeat them.
        // Not when it offers a tool that may reach a remote server: such a call carries what the
        // model saw, so that turn keeps the clean room, unpinned, and can still use the tool.
        // Nor when the clean room left nothing out: then the two are the same turns, and the turn
        // stays unpinned as before.
        let whole_thread_stays_here = !req.offers_remote_tool() && clean.omitted_turns > 0;
        let local_context = |reason: &'static str| -> (TurnContext, &'static str) {
            if force_local {
                (full.clone(), local_reason)
            } else if whole_thread_stays_here {
                (full.clone(), reason)
            } else {
                (clean.clone(), reason)
            }
        };

        // 5. Evaluate route target & privacy gate while holding `thread_guard`.
        match req.target {
            // The tool follow-up of a clean turn: local, with the clean room, unpinned. Not when
            // the tool output itself is local-only (that one runs with the whole thread, pinned).
            RouteTarget::ForceLocal if continues_clean_turn && !force_local => {
                self.execute_local(
                    request_id,
                    &req,
                    &profile,
                    &turn,
                    clean,
                    now,
                    "routed_local",
                    "tool_follow_up_clean_room",
                    thread_guard,
                )
                .await
            }
            RouteTarget::ForceLocal => {
                let reason = if force_local { local_reason } else { "caller_forced_local" };
                // "Keep Local" on data that may not simply leave (`AskBeforeCloud`): the user
                // chose the device for it, so its messages stay there (Issue #38). Its own tool
                // calls still go through the gate (and approval) like before.
                let mut full = full;
                full.pinned |= turn
                    .domains
                    .iter()
                    .any(|d| policy.policy_for(*d) != DomainPolicy::CloudAllowed);
                self.execute_local(
                    request_id,
                    &req,
                    &profile,
                    &turn,
                    full,
                    now,
                    "routed_local",
                    reason,
                    thread_guard,
                )
                .await
            }
            RouteTarget::ForceCloud | RouteTarget::Auto => {
                let cloud = self.cloud();
                let Some(cloud) = cloud.as_ref() else {
                    if req.target == RouteTarget::ForceCloud {
                        self.record_audit(
                            request_id,
                            req.thread_id,
                            &turn.domains,
                            turn.trust,
                            "privacy_blocked",
                            json!({
                                "request_id": request_id,
                                "thread_id": req.thread_id,
                                "reason": "cloud_not_configured",
                            }),
                            now,
                        )
                        .await?;
                        return Err(RouterError::CloudNotConfigured);
                    }
                    let (context, reason) = local_context("no_cloud_provider_configured");
                    return self
                        .execute_local(
                            request_id,
                            &req,
                            &profile,
                            &turn,
                            context,
                            now,
                            "routed_local",
                            reason,
                            thread_guard,
                        )
                        .await;
                };

                let cloud_info = cloud.info();
                // Issue #25a: a text-only cloud backend (a subscription CLI) would get this turn's
                // tools stripped, and the lights or MCP tools the user asked for would never run.
                // On `Auto` the local model takes such a turn instead, tools and all.
                if req.target == RouteTarget::Auto
                    && !req.tools.is_empty()
                    && !cloud_info.supports_tools
                {
                    let (context, reason) = local_context("cloud_backend_cannot_use_tools");
                    return self
                        .execute_local(
                            request_id,
                            &req,
                            &profile,
                            &turn,
                            context,
                            now,
                            "routed_local",
                            reason,
                            thread_guard,
                        )
                        .await;
                }
                let cloud_tools: &[ToolDefinition] = if cloud_info.supports_tools {
                    &req.tools
                } else {
                    if !req.tools.is_empty() {
                        tracing::warn!(
                            requested_tools = req.tools.len(),
                            provider_kind = cloud_info.provider_kind,
                            "cloud backend is text-only; not offering tools for this turn"
                        );
                    }
                    &[]
                };

                // Build the cloud PreparedRequest from the clean room ONLY, and wrap it in a
                // TaintedContext carrying the turn's taint and every kept turn's, BEFORE
                // evaluation. Not one stored message that may not leave is in it.
                let cloud_prepared = build_three_zone_prompt(BuildPromptParams {
                    model: cloud_info.model.clone(),
                    system_prompt: Some(&profile.cloud_system_prompt),
                    history: &clean.history,
                    retrieved_memories: &req.retrieved_memories,
                    user_message: &req.user_message,
                    tools: cloud_tools,
                    is_local: false,
                    response_format: req.response_format.clone(),
                    temperature: req.temperature,
                    max_tokens: req.max_tokens,
                    priority: req.priority,
                    now,
                    utc_offset: self.clock.utc_offset(now),
                    active_goals: &profile.goals,
                    effective_domains: &clean.domains,
                    turn_input_domains: &req.input_domains,
                    verified_cards: &req.verified_cards,
                    surface: req.surface,
                    // Issue #55 (`ADR-033`): never on a cloud prompt.
                    local_ambient: None,
                    answer_only: req.answer_only,
                    has_image_attachments: false,
                });
                let mut cloud_prepared = cloud_prepared;
                cloud_prepared.effort = Some(profile.effort.effort);
                // Issue #96 (`ADR-058`) + Issue #99 (`SF-R2-1`): decided from what the clean room
                // carries, never from the turn's own input alone, and blocked whenever a dropped
                // soft carry set `public_search_blocked`. The CLI dispatcher checks the cleared
                // domains again.
                let web_search = !req.public_search_blocked
                    && cloud_web_search_allowed(
                        &policy,
                        &clean.domains,
                        req.answer_only,
                        force_local,
                        req.priority == LocalPriority::Background,
                    );
                if web_search {
                    cloud_prepared.enable_web_search();
                }
                let goal_count = select_goals_for_turn(&profile.goals, &clean.domains).len();

                let est_input_tokens = cloud_prepared.estimated_input_tokens();
                let est_cost_usd = estimate_cost_usd(
                    est_input_tokens,
                    req.max_tokens.unwrap_or(1024) as usize,
                    cloud_info.input_cost_per_million_usd,
                    cloud_info.output_cost_per_million_usd,
                );

                let mut tainted =
                    TaintedContext::new_multi(cloud_prepared, clean.domains.clone(), clean.trust)
                        .with_thread_id(req.thread_id);
                if force_local {
                    tainted = tainted.force_local();
                }
                if req.priority == LocalPriority::Background {
                    tainted = tainted.as_background();
                }

                // Compile-time privacy gate: ONLY `Ok(CloudCleared<PreparedRequest>)` can reach cloud.
                match tainted.try_into_cloud_payload_at(&policy, req.consent_grant.as_ref(), now) {
                    Ok(mut cleared) => {
                        // Validate the backend BEFORE persisting, spawning, or any network call.
                        if let Err(err) = cloud.check_ready(cleared.payload()).await {
                            // Every cloud profile is cooling down: an `Auto` turn is answered
                            // locally. With the clean room, unpinned, so the next turn can use
                            // the cloud again once a profile recovers; or, if the clean room left
                            // turns out and no offered tool may leave, with the whole thread,
                            // pinned (Issue #49, `local_context`).
                            if err.is_cloud_exhausted() && req.target == RouteTarget::Auto {
                                drop(cleared);
                                let (context, reason) = local_context("cloud_exhausted");
                                let mut routed = self
                                    .execute_local(
                                        request_id,
                                        &req,
                                        &profile,
                                        &turn,
                                        context,
                                        now,
                                        "routed_local",
                                        reason,
                                        thread_guard,
                                    )
                                    .await?;
                                // Already audited (`routed_local`, `cloud_exhausted`); listed so
                                // the chat can say why a cloud turn is answered locally (#12c).
                                routed.switches.push(BackendSwitch {
                                    provider_kind: LOCAL_SWITCH_KIND,
                                    model: routed.decision.model.clone(),
                                    profile: LOCAL_SWITCH_KIND.to_owned(),
                                    est_cost_micro_usd: None,
                                });
                                return Ok(routed);
                            }
                            return Err(err);
                        }

                        // Strip credentials and hard PII for every cloud backend alike. Only the
                        // outbound copy changes, never the stored turn or a local prompt.
                        let redactions = cleared.scrub_hard_pii();

                        // Persist the user message with the turn's own taint before releasing
                        // the lock.
                        self.persist_user_turn(&req, &turn, &clean, now).await?;

                        let audit_event_id = self
                            .record_audit(
                                request_id,
                                req.thread_id,
                                &clean.domains,
                                clean.trust,
                                "routed_cloud",
                                json!({
                                    "request_id": request_id,
                                    "thread_id": req.thread_id,
                                    "backend": "cloud",
                                    "provider_kind": cloud_info.provider_kind,
                                    "model": cloud_info.model,
                                    "est_input_tokens": est_input_tokens,
                                    "est_cost_usd": est_cost_usd,
                                    "consent_grant_id": req.consent_grant.as_ref().map(|g| g.grant_id),
                                    "memory_count": req.retrieved_memories.len(),
                                    "active_goal_count": goal_count,
                                    "omitted_turns": clean.omitted_turns,
                                    "redactions": redaction_summary(&redactions),
                                    "effort": profile.effort.effort,
                                    "effort_reason": profile.effort.reason,
                                    "web_search_allowed": web_search,
                                }),
                                now,
                            )
                            .await?;

                        // Release per-thread critical-section lock before streaming I/O.
                        drop(thread_guard);

                        let decision = RoutingDecision {
                            request_id,
                            thread_id: req.thread_id,
                            backend: SelectedBackend::Cloud,
                            model: cloud_info.model.clone(),
                            domains: clean.domains.clone(),
                            trust: clean.trust,
                            locked_local: false,
                            pinned_local: false,
                            omitted_turns: clean.omitted_turns,
                            audit_event_id,
                            effort: profile.effort.effort,
                            effort_reason: profile.effort.reason,
                            pinned_by_ambient: false,
                            ambient_only_domains: BTreeSet::new(),
                            locked_local_before_ambient: false,
                            // A single API backend is its own profile; a failover profile is
                            // named once it commits.
                            profile_label: cloud
                                .as_failover()
                                .is_none()
                                .then(|| cloud_info.provider_kind.to_owned()),
                            prompt_time: now,
                            vision_routed: false,
                        };
                        let mut meta =
                            UsageMeta::new(&req, &self.local_config(), est_input_tokens);
                        meta.provider_kind = cloud_info.provider_kind;
                        meta.rates = (
                            cloud_info.input_cost_per_million_usd,
                            cloud_info.output_cost_per_million_usd,
                        );
                        meta.redaction_count = u32::try_from(redactions.len()).unwrap_or(u32::MAX);
                        let local_fallback =
                            (req.target == RouteTarget::Auto).then(|| LocalFallback {
                                local: self.local_config(),
                                local_http: self.local_http.clone(),
                                models_http: self.models_http.clone(),
                                gpu: self.local_gate(),
                                model_caps: Arc::clone(&self.model_caps),
                                req: req.clone(),
                                history: clean.history.clone(),
                                profile: profile.clone(),
                                effective_domains: clean.domains.clone(),
                                now,
                                utc_offset: self.clock.utc_offset(now),
                            });
                        let stream = match cloud.dispatch(cleared).await {
                            Ok(stream) => stream,
                            // Exhausted before anything was even started: same fallback as
                            // in the middle of the stream.
                            Err(err) if err.is_cloud_exhausted() => match local_fallback {
                                Some(fallback) => {
                                    let mut routed = RoutedStream::new(
                                        decision,
                                        ProviderStream::new(
                                            Box::pin(futures_util::stream::empty()),
                                            None,
                                        ),
                                        self,
                                        now,
                                        None,
                                        req.verified_cards.clone(),
                                        meta,
                                    )
                                    .with_action_breadcrumbs(&req.action_breadcrumbs)
                                    .with_status(req.status.clone());
                                    // Do not record a phantom cloud row if local fallback fails to start.
                                    routed.usage_settled = true;
                                    routed.fall_back_local(fallback).await?;
                                    routed.usage_settled = false;
                                    return Ok(routed);
                                }
                                None => return Err(err),
                            },
                            Err(err) => return Err(err),
                        };
                        Ok(RoutedStream::new(
                            decision,
                            stream,
                            self,
                            now,
                            local_fallback,
                            req.verified_cards.clone(),
                            meta,
                        )
                        .with_action_breadcrumbs(&req.action_breadcrumbs)
                        .with_status(req.status.clone()))
                    }
                    Err(CloudGateError::ConsentRequired { domains, trust }) => {
                        let domain_list: Vec<&str> =
                            domains.iter().map(|d| d.as_str()).collect();
                        let preview_summary = format!(
                            "Cloud request for thread {} touching domains [{}] ({} retrieved context item(s), ~{} est. input tokens)",
                            req.thread_id,
                            domain_list.join(", "),
                            req.retrieved_memories.len(),
                            est_input_tokens,
                        );

                        self.record_audit(
                            request_id,
                            req.thread_id,
                            &clean.domains,
                            clean.trust,
                            "consent_required",
                            json!({
                                "request_id": request_id,
                                "thread_id": req.thread_id,
                                "ask_domains": domain_list,
                                "trust": trust.as_str(),
                                "est_input_tokens": est_input_tokens,
                                "est_cost_usd": est_cost_usd,
                                "memory_count": req.retrieved_memories.len(),
                                "omitted_turns": clean.omitted_turns,
                            }),
                            now,
                        )
                        .await?;

                        Err(RouterError::ConsentRequired {
                            request_id,
                            thread_id: req.thread_id,
                            domains,
                            trust,
                            preview_summary,
                            est_cost_usd,
                        })
                    }
                    Err(CloudGateError::BlockedLocalOnly { domains }) => {
                        if req.target == RouteTarget::Auto {
                            // Blocked only for the turn's own taint or a local lock: answered
                            // with the whole thread, pinned.
                            let mut context = full;
                            context.pinned = true;
                            context.sees_local_only = true;
                            self.execute_local(
                                request_id,
                                &req,
                                &profile,
                                &turn,
                                context,
                                now,
                                "routed_local",
                                local_reason,
                                thread_guard,
                            )
                            .await
                        } else {
                            self.record_audit(
                                request_id,
                                req.thread_id,
                                &turn.domains,
                                turn.trust,
                                "privacy_blocked",
                                json!({
                                    "request_id": request_id,
                                    "thread_id": req.thread_id,
                                    "reason": local_reason,
                                    "locked_local": force_local,
                                }),
                                now,
                            )
                            .await?;
                            Err(RouterError::PrivacyBlocked {
                                reason: local_reason.to_owned(),
                                domains,
                            })
                        }
                    }
                    Err(CloudGateError::BlockedBackgroundPolicy) => {
                        if req.target == RouteTarget::Auto {
                            let (context, reason) = local_context("background_cloud_disabled");
                            self.execute_local(
                                request_id,
                                &req,
                                &profile,
                                &turn,
                                context,
                                now,
                                "routed_local",
                                reason,
                                thread_guard,
                            )
                            .await
                        } else {
                            self.record_audit(
                                request_id,
                                req.thread_id,
                                &turn.domains,
                                turn.trust,
                                "privacy_blocked",
                                json!({
                                    "request_id": request_id,
                                    "thread_id": req.thread_id,
                                    "reason": "background_cloud_disabled",
                                }),
                                now,
                            )
                            .await?;
                            Err(RouterError::PrivacyBlocked {
                                reason: "background_cloud_disabled".to_owned(),
                                domains: clean.domains,
                            })
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_local(
        &self,
        request_id: Uuid,
        req: &RouteRequest,
        profile: &TurnProfile,
        turn: &TurnTaint,
        context: TurnContext,
        now: DateTime<Utc>,
        outcome: &str,
        reason: &str,
        thread_guard: tokio::sync::MutexGuard<'_, ()>,
    ) -> RouterResult<RoutedStream> {
        let mut context = context;
        // Issue #45: whatever path got here, a turn with attachments is pinned and its model
        // counts as having seen local-only data (no tool call it proposes may leave).
        if req.attachments.is_some() {
            context.pinned = true;
            context.sees_local_only = true;
        }
        // One snapshot for the whole turn, even if the settings change while it runs.
        let mut local = self.local_config();
        let mut model = req
            .local_model
            .clone()
            .unwrap_or_else(|| local.model.clone());
        // Validate local endpoint & model tag BEFORE persisting or making any network call.
        if let Err(err) = validate_local_endpoint(&local.base_url, local.allow_non_loopback) {
            self.record_audit(
                request_id,
                req.thread_id,
                &context.domains,
                context.trust,
                "guardrail_rejected",
                json!({
                    "request_id": request_id,
                    "thread_id": req.thread_id,
                    "reason": "invalid_local_endpoint",
                }),
                now,
            )
            .await?;
            return Err(err);
        }

        // Syntax first, then (Ollama) the server's own list: a cloud model can hide behind a name
        // without `cloud` in it. A model the client chose must be verifiably local.
        let well_formed = validate_local_model_tag(&model).is_ok();
        let verified = if well_formed {
            verify_local_model(
                &self.models_http,
                &local,
                &model,
                req.local_model.is_some(),
            )
            .await
        } else {
            validate_local_model_tag(&model)
        };
        if let Err(err) = verified {
            self.record_audit(
                request_id,
                req.thread_id,
                &context.domains,
                context.trust,
                "guardrail_rejected",
                json!({
                    "request_id": request_id,
                    "thread_id": req.thread_id,
                    "reason": if well_formed {
                        "unverified_local_model"
                    } else {
                        "cloud_passthrough_model_tag"
                    },
                    "model": if well_formed { model.as_str() } else { "<invalid>" },
                }),
                now,
            )
            .await?;
            return Err(err);
        }

        // Issue #95: pre-persist capability check and zero-config sibling vision auto-routing.
        // Resolved from one cached `/api/show` call BEFORE persisting the user turn so an
        // unsupported image turn never leaves an orphaned user message in the thread.
        let images = req
            .attachments
            .as_ref()
            .map_or(&[][..], |a| a.as_local_ref().images.as_slice());
        let mut caps = self
            .model_caps
            .caps(&self.models_http, &local, &model)
            .await;
        let mut vision_routed = false;
        if !images.is_empty() && caps.vision == Capability::Unsupported {
            if req.local_model.is_some() {
                self.record_audit(
                    request_id,
                    req.thread_id,
                    &context.domains,
                    context.trust,
                    "vision_unsupported",
                    json!({
                        "request_id": request_id,
                        "thread_id": req.thread_id,
                        "model": model,
                        "explicit_local_model": true,
                    }),
                    now,
                )
                .await?;
                return Err(RouterError::LocalVisionUnsupported { model });
            }
            match self
                .model_caps
                .find_vision_sibling(&self.models_http, &local, &model)
                .await
            {
                Some((sibling, sibling_caps)) => {
                    model = sibling;
                    caps = sibling_caps;
                    vision_routed = true;
                    // Short keep_alive & bounded num_ctx so an image turn does not permanently
                    // evict the daily text model on 8-12 GB GPUs.
                    local.ollama_keep_alive = VISION_SIBLING_KEEP_ALIVE.to_owned();
                    local.ollama_num_ctx = local.ollama_num_ctx.min(VISION_SIBLING_MAX_NUM_CTX);
                    context.pinned = true;
                    context.sees_local_only = true;
                }
                None => {
                    self.record_audit(
                        request_id,
                        req.thread_id,
                        &context.domains,
                        context.trust,
                        "vision_unsupported",
                        json!({
                            "request_id": request_id,
                            "thread_id": req.thread_id,
                            "model": model,
                            "explicit_local_model": false,
                        }),
                        now,
                    )
                    .await?;
                    return Err(RouterError::LocalVisionUnsupported { model });
                }
            }
        }

        // Issue #55 (`ADR-033`): decided after the route, from the context this turn runs with.
        let ambient = ambient_admitted(req, &context);
        let retrieved = local_context_items(req);
        // Issue #74: a tool follow-up round states its first round's time (prompt only).
        let prompt_time = prompt_time_for(req, now);
        // Issue #95 review S3: strip tools only on vision-routed turns when Ollama `/api/show`
        // explicitly says the auto-routed vision sibling lacks "tools" (matching ADR-045: non-image
        // turns keep tools unchanged).
        let local_tools: &[ToolDefinition] =
            if vision_routed && caps.tools == Capability::Unsupported {
                &[]
            } else {
                &req.tools
            };
        let local_prepared = build_three_zone_prompt(BuildPromptParams {
            model: model.clone(),
            system_prompt: Some(&profile.system_prompt),
            history: &context.history,
            retrieved_memories: &retrieved,
            user_message: &req.user_message,
            tools: local_tools,
            is_local: true,
            response_format: req.response_format.clone(),
            temperature: req.temperature,
            max_tokens: req.max_tokens,
            priority: req.priority,
            now: prompt_time,
            utc_offset: self.clock.utc_offset(prompt_time),
            active_goals: &profile.goals,
            effective_domains: &context.domains,
            turn_input_domains: &req.input_domains,
            verified_cards: &req.verified_cards,
            surface: req.surface,
            local_ambient: ambient.map(|a| (a.as_local_ref(), a.trust())),
            answer_only: req.answer_only,
            has_image_attachments: !images.is_empty(),
        });
        let mut local_prepared = local_prepared;
        local_prepared.effort = Some(profile.effort.effort);
        let goal_count = select_goals_for_turn(&profile.goals, &context.domains).len();
        // The model now sees the ambient context: its reply is stored pinned, with the ambient
        // taint, and no tool call it proposes may leave the device. The route is already decided
        // and the goals above were chosen without it, so it changes neither.
        // Issue #58: whether nothing in this turn's own data pinned it (display only).
        // Deciding from this turn's own inputs (not prior ambient-pinned history) keeps casual
        // follow-ups like "hey, thanks!" quiet on Turn 2+ while preserving `context.pinned = true`.
        let pinned_by_ambient = ambient.is_some()
            && req.attachments.is_none()
            && reason != "local_only_policy_or_thread_lock"
            && turn.domains.iter().all(|d| *d == DomainTag::Public);
        // Issue #62: what the turn owned before the ambient context, for personal-tool storage.
        // Only domains that came solely from LifeMap status lines (not open tasks or continuity
        // digests) are releasable, and a pinned/locked continuity digest keeps the storage lock.
        let mut locked_local_before_ambient = context.sees_local_only;
        let mut ambient_only_domains = BTreeSet::new();
        if let Some(ambient) = ambient {
            let payload = ambient.as_local_ref();
            ambient_only_domains = payload
                .status_only_domains
                .difference(&context.domains)
                .copied()
                .collect();
            if payload.has_pinned_continuity {
                locked_local_before_ambient = true;
            }
            context.pinned = true;
            context.sees_local_only = true;
            context.domains.extend(ambient.domains().iter().copied());
            context.trust = context.trust.combine(ambient.trust());
        }

        let est_input_tokens = local_prepared.estimated_input_tokens();
        let effort_support = caps.effort;

        // Persist the user message with the turn's own taint and pin before releasing the lock.
        self.persist_user_turn(req, turn, &context, now).await?;

        let audit_event_id = self
            .record_audit(
                request_id,
                req.thread_id,
                &context.domains,
                context.trust,
                outcome,
                json!({
                    "request_id": request_id,
                    "thread_id": req.thread_id,
                    "backend": "local",
                    "local_backend": local.backend,
                    "model": model,
                    "vision_routed": vision_routed,
                    "priority": req.priority,
                    "id_slot": req.priority.llama_slot_id(),
                    "locked_local": context.sees_local_only,
                    "pinned_local": context.pinned,
                    "omitted_turns": context.omitted_turns,
                    "reason": reason,
                    "est_input_tokens": est_input_tokens,
                    "memory_count": req.retrieved_memories.len(),
                    "attachment_count": req
                        .attachments
                        .as_ref()
                        .map_or(0, |a| a.as_local_ref().summaries.len()),
                    "active_goal_count": goal_count,
                    "effort": profile.effort.effort,
                    "effort_reason": profile.effort.reason,
                    "effort_support": effort_support,
                }),
                now,
            )
            .await?;

        // Release per-thread critical-section lock before acquiring GPU permit & streaming HTTP I/O.
        drop(thread_guard);

        let permit = self.acquire_local_permit(req.priority).await?;
        // Asked once the turn holds the GPU, right before the request that would load the model.
        announce_cold_load(req.status.as_ref(), &self.models_http, &local, &model).await;
        // Issue #48: a first round that offers tools, for a message that is not a read-only
        // question, is held back until the model acts (see `ActionGuard`).
        // Issue #97 Fix R1 (B-1 / SF2): never arm `ActionGuard` when the only offered tools are
        // optional read-only `web__*` lookups — otherwise casual local `Public` prose/JSON replies
        // stall TTFT and can coerce an involuntary `tool_choice: "required"` third-party search.
        let guarded = !req.continues_turn
            && local_prepared.tools.iter().any(|t| !t.name.starts_with("web__"))
            && matches!(local_prepared.response_format, ResponseFormat::Text)
            && !is_read_only_question(&req.user_message);
        let retry_prepared = guarded.then(|| {
            let mut retry = local_prepared.clone();
            retry.make_tool_retry();
            retry
        });
        let dispatched = dispatch_local_with_images(
            &self.local_http,
            &local,
            local_prepared,
            permit,
            effort_support,
            images,
        )
        .await?;
        if dispatched.effort_rejected {
            self.model_caps
                .remember_effort(&local, &model, EffortSupport::None);
        }
        let action_guard = retry_prepared.map(|prepared| ActionGuard {
            user_message: req.user_message.clone(),
            held: String::new(),
            holding: true,
            retry: Some(LocalRetry {
                local: local.clone(),
                local_http: self.local_http.clone(),
                gpu: self.local_gate(),
                prepared,
                support: if dispatched.effort_rejected {
                    EffortSupport::None
                } else {
                    effort_support
                },
                attachments: req.attachments.clone(),
            }),
        });

        Ok(RoutedStream::new(
            RoutingDecision {
                request_id,
                thread_id: req.thread_id,
                backend: SelectedBackend::Local,
                model,
                domains: context.domains,
                trust: context.trust,
                locked_local: context.sees_local_only,
                pinned_local: context.pinned,
                omitted_turns: context.omitted_turns,
                audit_event_id,
                effort: profile.effort.effort,
                effort_reason: profile.effort.reason,
                pinned_by_ambient,
                ambient_only_domains,
                locked_local_before_ambient,
                profile_label: None,
                prompt_time,
                vision_routed,
            },
            dispatched.stream,
            self,
            now,
            None,
            req.verified_cards.clone(),
            UsageMeta::new(req, &local, est_input_tokens),
        )
        .with_action_guard(action_guard)
        .with_action_breadcrumbs(&req.action_breadcrumbs))
    }

    /// Runs a stateless, strictly local 1-shot completion without touching any cloud backend or
    /// persisting messages to a thread (`ADR-074`).
    ///
    /// Validates the loopback endpoint and verifies the local model tag, acquires the local GPU
    /// permit at `priority`, and collects text deltas up to [`MAX_ONESHOT_REPLY_BYTES`].
    pub async fn complete_local_oneshot(
        &self,
        system_prompt: &str,
        user_content: &str,
        max_tokens: Option<u32>,
        temperature: Option<f32>,
        priority: LocalPriority,
    ) -> RouterResult<(String, String)> {
        let local = self.local_config();
        let model = local.model.clone();
        validate_local_endpoint(&local.base_url, local.allow_non_loopback)?;
        validate_local_model_tag(&model)?;
        verify_local_model(&self.models_http, &local, &model, false).await?;

        let caps = self
            .model_caps
            .caps(&self.models_http, &local, &model)
            .await;
        let prepared = PreparedRequest {
            model: model.clone(),
            system_prompt: system_prompt.to_owned(),
            messages: vec![
                PromptMessage {
                    role: ChatRole::System,
                    content: system_prompt.to_owned(),
                },
                PromptMessage {
                    role: ChatRole::User,
                    content: user_content.to_owned(),
                },
            ],
            tools: Vec::new(),
            response_format: ResponseFormat::Text,
            temperature,
            max_tokens,
            priority,
            effort: Some(EffectiveEffort::Off),
            tool_choice: None,
            allow_web_search: false,
        };
        let permit = self.acquire_local_permit(priority).await?;
        let dispatched = dispatch_local(
            &self.local_http,
            &local,
            prepared,
            permit,
            caps.effort,
        )
        .await?;
        if dispatched.effort_rejected {
            self.model_caps
                .remember_effort(&local, &model, EffortSupport::None);
        }
        let mut stream = dispatched.stream;
        let mut out = String::new();
        while let Some(chunk) = stream.next().await {
            match chunk? {
                StreamChunk::TextDelta(delta) => {
                    append_capped_utf8(&mut out, &delta, MAX_ONESHOT_REPLY_BYTES);
                }
                StreamChunk::Done => break,
                StreamChunk::ReasoningDelta(_)
                | StreamChunk::ToolCallDelta(_)
                | StreamChunk::Usage(_)
                | StreamChunk::BackendSwitched(_)
                | StreamChunk::WebSearch => {}
            }
        }
        Ok((out, model))
    }

    /// Runs a stateless 1-shot de-identified cloud consultant call (`ADR-074`) strictly through
    /// `TaintedContext` -> `CloudCleared<PreparedRequest>` with:
    /// - **0 conversation history**
    /// - **0 tools** (and `allow_web_search = false`)
    /// - **0 recalled memories, goals, cards, or ambient context**
    /// - fixed 1-line general-advice system prompt ([`DEIDENTIFIED_CLOUD_SYSTEM_PROMPT`])
    ///
    /// Reserves in-flight paid spend in [`UsageLedger`], tracks `BackendSwitched` failover costs
    /// and `StreamChunk::Usage`, and settles the final [`UsageEvent`] so paid API and failover
    /// calls always count against `monthly_cloud_budget_usd` and `/api/v1/usage`.
    pub async fn complete_cloud_deidentified_oneshot(
        &self,
        thread_id: Uuid,
        question: &ApprovedDeidentifiedQuestion,
    ) -> RouterResult<DeidentifiedCloudReply> {
        let policy = self.policy.read().await.clone();
        if is_strict_local_policy(&policy) {
            return Err(RouterError::PrivacyBlocked {
                reason: "strict_local_blocked".to_owned(),
                domains: BTreeSet::from([DomainTag::Public]),
            });
        }
        let cloud = self.cloud().ok_or(RouterError::CloudNotConfigured)?;
        let cloud_info = cloud.info();
        let now = self.clock.now();
        let started = std::time::Instant::now();

        let prepared = PreparedRequest {
            model: cloud_info.model.clone(),
            system_prompt: DEIDENTIFIED_CLOUD_SYSTEM_PROMPT.to_owned(),
            messages: vec![
                PromptMessage {
                    role: ChatRole::System,
                    content: DEIDENTIFIED_CLOUD_SYSTEM_PROMPT.to_owned(),
                },
                PromptMessage {
                    role: ChatRole::User,
                    content: question.as_str().to_owned(),
                },
            ],
            tools: Vec::new(),
            response_format: ResponseFormat::Text,
            temperature: None,
            max_tokens: Some(1024),
            priority: LocalPriority::Interactive,
            effort: None,
            tool_choice: None,
            allow_web_search: false,
        };

        let est_input_tokens = prepared.estimated_input_tokens() as u64;
        let rates = (
            cloud_info.input_cost_per_million_usd,
            cloud_info.output_cost_per_million_usd,
        );
        let direct_est_usd = estimate_cost_usd(est_input_tokens as usize, 1024, rates.0, rates.1);
        let direct_est_micros = if direct_est_usd.is_finite() && direct_est_usd > 0.0 {
            (direct_est_usd * 1_000_000.0).ceil() as u64
        } else {
            0
        };

        // Deliberate relabelling (`ADR-074`): the payload has been drafted locally, scrubbed and
        // 3-layer scanned in Rust, and approved byte-for-byte via SHA-256 by the human user, so
        // this stateless general question is labelled `Public` / `TrustedUser` for the outbound
        // `CloudCleared` gate (while the joined reply stays `pinned_local` with original domains).
        let tainted = TaintedContext::new(prepared, DomainTag::Public, TrustTaint::TrustedUser)
            .with_thread_id(thread_id);
        let consent = (policy.policy_for(DomainTag::Public) == DomainPolicy::AskBeforeCloud)
            .then(|| {
                CloudConsentGrant::new([DomainTag::Public], now, now + chrono::Duration::seconds(60))
                    .for_thread(thread_id)
            });
        let mut cleared = tainted
            .try_into_cloud_payload_at(&policy, consent.as_ref(), now)
            .map_err(|err| match err {
                CloudGateError::BlockedLocalOnly { domains } => RouterError::PrivacyBlocked {
                    reason: "strict_local_blocked".to_owned(),
                    domains,
                },
                CloudGateError::BlockedBackgroundPolicy => RouterError::PrivacyBlocked {
                    reason: "background_cloud_disabled".to_owned(),
                    domains: BTreeSet::from([DomainTag::Public]),
                },
                CloudGateError::ConsentRequired { domains, .. } => RouterError::PrivacyBlocked {
                    reason: "consent_required".to_owned(),
                    domains,
                },
            })?
            .without_tools();
        let redactions = cleared.scrub_hard_pii();
        let redaction_count = u32::try_from(redactions.len()).unwrap_or(u32::MAX);

        cloud.check_ready(cleared.payload()).await?;
        let mut stream = cloud.dispatch(cleared).await?;

        // RAII reservation guard: holds in-flight paid spend in `UsageLedger::pending_micro_usd`
        // so concurrent turns cannot overrun `monthly_cloud_budget_usd` while streaming, releases
        // on cancellation/panic/settlement, and disarms on a SQLite write error (fail-closed).
        struct PendingSpendGuard<'a> {
            ledger: &'a UsageLedger,
            reserved: u64,
        }
        impl<'a> PendingSpendGuard<'a> {
            fn new(ledger: &'a UsageLedger, initial: u64) -> Self {
                if initial > 0 {
                    ledger.reserve(initial);
                }
                Self {
                    ledger,
                    reserved: initial,
                }
            }
            fn reserve_more(&mut self, delta: u64) {
                if delta > 0 {
                    self.ledger.reserve(delta);
                    self.reserved = self.reserved.saturating_add(delta);
                }
            }
            fn disarm(&mut self) {
                self.reserved = 0;
            }
        }
        impl Drop for PendingSpendGuard<'_> {
            fn drop(&mut self) {
                if self.reserved > 0 {
                    self.ledger.release(self.reserved);
                }
            }
        }

        let initial_paid = stream.initial_paid_cost_micro_usd().unwrap_or(0);
        let initial_reserved = initial_paid.max(direct_est_micros);
        let mut spend_guard = PendingSpendGuard::new(&self.usage, initial_reserved);
        let mut switch_cost_micro_usd = initial_paid;
        let mut failover_hops: u32 = 0;

        let mut provider_kind = cloud_info.provider_kind.to_owned();
        let mut profile_label = cloud
            .as_failover()
            .is_none()
            .then(|| cloud_info.provider_kind.to_owned());
        let mut model = cloud_info.model;
        let mut usage = UsageMetrics::default();
        let mut out = String::new();
        let mut stream_err: Option<RouterError> = None;

        while let Some(chunk) = stream.next().await {
            if let Some(committed) = stream.committed_profile() {
                provider_kind = committed.provider_kind.to_owned();
                profile_label = Some(committed.label.clone());
                model = committed.model.clone();
            }
            match chunk {
                Ok(StreamChunk::TextDelta(delta)) => {
                    append_capped_utf8(&mut out, &delta, MAX_ONESHOT_REPLY_BYTES);
                }
                Ok(StreamChunk::BackendSwitched(switch)) => {
                    failover_hops = failover_hops.saturating_add(1);
                    if let Some(micros) = switch.est_cost_micro_usd {
                        let delta = micros.saturating_sub(switch_cost_micro_usd);
                        if delta > 0 {
                            spend_guard.reserve_more(delta);
                            switch_cost_micro_usd = switch_cost_micro_usd.saturating_add(delta);
                        }
                    }
                    provider_kind = switch.provider_kind.to_owned();
                    profile_label = Some(switch.profile);
                    model = switch.model;
                }
                Ok(StreamChunk::Usage(u)) => {
                    if u.prompt_tokens.is_some() {
                        usage.prompt_tokens = u.prompt_tokens;
                    }
                    if u.completion_tokens.is_some() {
                        usage.completion_tokens = u.completion_tokens;
                    }
                    if u.cache_n.is_some() {
                        usage.cache_n = u.cache_n;
                    }
                    if u.prompt_n.is_some() {
                        usage.prompt_n = u.prompt_n;
                    }
                    if u.prompt_eval_ms.is_some() {
                        usage.prompt_eval_ms = u.prompt_eval_ms;
                    }
                    if u.eval_ms.is_some() {
                        usage.eval_ms = u.eval_ms;
                    }
                    if u.load_ms.is_some() {
                        usage.load_ms = u.load_ms;
                    }
                }
                Ok(StreamChunk::Done) => break,
                Ok(
                    StreamChunk::ReasoningDelta(_)
                    | StreamChunk::ToolCallDelta(_)
                    | StreamChunk::WebSearch,
                ) => {}
                Err(err) => {
                    stream_err = Some(err);
                    break;
                }
            }
        }
        if let Some(committed) = stream.committed_profile() {
            provider_kind = committed.provider_kind.to_owned();
            profile_label = Some(committed.label.clone());
            model = committed.model.clone();
        }

        let (prompt_tokens, prompt_estimated) = match usage.prompt_tokens {
            Some(tokens) => (tokens, false),
            None => (est_input_tokens, true),
        };
        let (completion_tokens, completion_estimated) = match usage.completion_tokens {
            Some(tokens) => (tokens, false),
            None => (est_tokens(out.chars().count()) as u64, true),
        };
        let direct = prompt_tokens as f64 * rates.0.max(0.0)
            + completion_tokens as f64 * rates.1.max(0.0);
        let direct_micros = if direct.is_finite() {
            direct.ceil() as u64
        } else {
            0
        };
        let cost_micro_usd = switch_cost_micro_usd.saturating_add(direct_micros);

        let should_record = stream_err.is_none()
            || switch_cost_micro_usd > 0
            || !out.is_empty()
            || usage.prompt_tokens.is_some()
            || usage.completion_tokens.is_some();
        if should_record {
            let usage_event = UsageEvent {
                id: Uuid::new_v4(),
                created_at: now,
                lane: cloud_lane(&provider_kind),
                provider_kind: provider_kind.clone(),
                profile_label: profile_label
                    .clone()
                    .unwrap_or_else(|| provider_kind.clone()),
                model: model.clone(),
                surface: UsageSurface::Full,
                privacy_class: PrivacyClass::CloudCleared,
                prompt_tokens,
                cached_tokens: usage.cache_n.unwrap_or(0).min(prompt_tokens),
                completion_tokens,
                tokens_estimated: prompt_estimated || completion_estimated,
                cost_micro_usd,
                omitted_turns: 0,
                redaction_count,
                failover_hops,
                duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            };
            if let Some(store) = self.usage.store() {
                if let Err(err) = store.record_usage_event(&usage_event).await {
                    tracing::warn!(
                        error = %err,
                        "cannot record de-identified cloud turn in the usage ledger"
                    );
                    spend_guard.disarm();
                }
            } else if cost_micro_usd > 0 {
                // Fallback when no UsageStore is attached: record `est_cost_usd` in the router
                // audit trail so `AuditBudgetGate` still accounts for paid spend.
                let outcome = if failover_hops > 0 {
                    "cloud_failover"
                } else {
                    "routed_cloud"
                };
                let _ = self
                    .record_audit(
                        Uuid::new_v4(),
                        thread_id,
                        &BTreeSet::from([DomainTag::Public]),
                        TrustTaint::TrustedUser,
                        outcome,
                        json!({
                            "thread_id": thread_id,
                            "backend": "cloud",
                            "provider_kind": provider_kind,
                            "model": model,
                            "est_cost_usd": cost_micro_usd as f64 / 1_000_000.0,
                            "ask_cloud_deidentified": true,
                        }),
                        now,
                    )
                    .await;
            }
        }
        drop(spend_guard);

        if let Some(err) = stream_err {
            return Err(err);
        }

        Ok(DeidentifiedCloudReply {
            content: out,
            provider_kind,
            model,
        })
    }

    /// Reserves the local GPU admission queue for the full lifetime of an interactive foreground
    /// chat turn across multi-round tool calls (Issue #101b).
    ///
    /// While any `ForegroundTurnGuard` is alive, new `LocalPriority::Background` GPU acquisitions
    /// wait until all foreground turns finish (or are cancelled/dropped). Interactive turns never
    /// deadlock against `ForegroundTurnGuard` or each other, and an already-running background
    /// inference finishes cleanly without being aborted.
    pub fn begin_foreground_turn(&self) -> ForegroundTurnGuard {
        self.active_foreground_turns.fetch_add(1, Ordering::SeqCst);
        ForegroundTurnGuard {
            active_foreground_turns: Arc::clone(&self.active_foreground_turns),
            notify: Arc::clone(&self.interactive_notify),
        }
    }

    /// Number of active foreground turns currently holding a [`ForegroundTurnGuard`].
    #[must_use]
    pub fn active_foreground_turns(&self) -> usize {
        self.active_foreground_turns.load(Ordering::SeqCst)
    }

    fn local_gate(&self) -> LocalGpuGate {
        LocalGpuGate {
            semaphore: Arc::clone(&self.local_semaphore),
            waiters: Arc::clone(&self.interactive_waiters),
            active_foreground_turns: Arc::clone(&self.active_foreground_turns),
            notify: Arc::clone(&self.interactive_notify),
        }
    }

    async fn acquire_local_permit(
        &self,
        priority: LocalPriority,
    ) -> RouterResult<OwnedSemaphorePermit> {
        self.local_gate().acquire(priority).await
    }

    /// Stores the user message with the turn's OWN domains and trust (Issue #38: never the
    /// thread's union) and the pin of the context it runs with, and adds the context's taint to
    /// the thread's display summary. Never locks the thread.
    async fn persist_user_turn(
        &self,
        req: &RouteRequest,
        turn: &TurnTaint,
        context: &TurnContext,
        now: DateTime<Utc>,
    ) -> RouterResult<()> {
        if !req.continues_turn {
            // Issue #45: a badge per attached file, never its bytes.
            let content = match &req.attachments {
                Some(files) => {
                    with_attachment_badges(&req.user_message, &files.as_local_ref().summaries)
                }
                None => req.user_message.clone(),
            };
            let user_msg = ChatMessage {
                id: Uuid::new_v4(),
                thread_id: req.thread_id,
                role: ChatRole::User,
                content,
                domains: turn.domains.clone(),
                trust: turn.trust,
                model_used: None,
                created_at: now,
                cards: Vec::new(),
                pinned_local: context.pinned,
            };
            self.threads.append_message(&user_msg).await?;
        }
        self.threads
            .update_thread_taint(req.thread_id, &context.domains, context.trust, false, now)
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_audit(
        &self,
        _request_id: Uuid,
        _thread_id: Uuid,
        domains: &BTreeSet<DomainTag>,
        trust: TrustTaint,
        outcome: &str,
        detail: serde_json::Value,
        now: DateTime<Utc>,
    ) -> RouterResult<Uuid> {
        let id = Uuid::new_v4();
        let detail_json = serde_json::to_string(&detail)
            .map_err(|err| RouterError::Serialization(err.to_string()))?;
        let event = AuditEvent {
            id,
            event_type: "router_decision".to_owned(),
            actor: format!("{SLUG}-router"),
            domains: domains.clone(),
            trust,
            outcome: outcome.to_owned(),
            detail_json,
            created_at: now,
        };
        self.audit.append_audit_event(&event).await?;
        Ok(id)
    }
}

/// RAII reservation held for the full lifetime of an interactive foreground chat turn
/// (Issue #101b).
///
/// Cancel-safe: dropping the guard immediately decrements `active_foreground_turns` and wakes
/// waiting `LocalPriority::Background` tasks once the count reaches zero.
#[must_use = "dropping ForegroundTurnGuard immediately releases the foreground GPU reservation"]
pub struct ForegroundTurnGuard {
    active_foreground_turns: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl fmt::Debug for ForegroundTurnGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForegroundTurnGuard")
            .field(
                "active_foreground_turns",
                &self.active_foreground_turns.load(Ordering::SeqCst),
            )
            .finish()
    }
}

impl Drop for ForegroundTurnGuard {
    fn drop(&mut self) {
        if self.active_foreground_turns.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.notify.notify_waiters();
        }
    }
}

/// The local GPU's admission: the semaphore, the interactive-first waiter count, and the
/// turn-scoped foreground reservation count (Issue #101b).
#[derive(Clone)]
struct LocalGpuGate {
    semaphore: Arc<Semaphore>,
    waiters: Arc<AtomicUsize>,
    active_foreground_turns: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl LocalGpuGate {
    fn background_blocked(&self) -> bool {
        self.waiters.load(Ordering::SeqCst) > 0
            || self.active_foreground_turns.load(Ordering::SeqCst) > 0
    }

    async fn acquire(&self, priority: LocalPriority) -> RouterResult<OwnedSemaphorePermit> {
        match priority {
            LocalPriority::Interactive => {
                struct InteractiveWaiterGuard {
                    waiters: Arc<AtomicUsize>,
                    notify: Arc<Notify>,
                }
                impl Drop for InteractiveWaiterGuard {
                    fn drop(&mut self) {
                        if self.waiters.fetch_sub(1, Ordering::SeqCst) == 1 {
                            self.notify.notify_waiters();
                        }
                    }
                }

                self.waiters.fetch_add(1, Ordering::SeqCst);
                let _guard = InteractiveWaiterGuard {
                    waiters: Arc::clone(&self.waiters),
                    notify: Arc::clone(&self.notify),
                };
                Arc::clone(&self.semaphore)
                    .acquire_owned()
                    .await
                    .map_err(|_| {
                        RouterError::ProviderStream("local concurrency semaphore closed".to_owned())
                    })
            }
            LocalPriority::Background => loop {
                loop {
                    let notified = self.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if !self.background_blocked() {
                        break;
                    }
                    notified.await;
                }
                let permit = Arc::clone(&self.semaphore)
                    .acquire_owned()
                    .await
                    .map_err(|_| {
                        RouterError::ProviderStream("local concurrency semaphore closed".to_owned())
                    })?;
                if !self.background_blocked() {
                    return Ok(permit);
                }
                // Yield the permit to waiting interactive chat turns or active foreground turns.
                drop(permit);
                tokio::task::yield_now().await;
            },
        }
    }
}

/// What an `Auto` cloud turn needs to be answered by the local model instead, if every cloud
/// profile turns out to be exhausted before anything was shown. Checked like any local turn.
struct LocalFallback {
    local: LocalProviderConfig,
    local_http: reqwest::Client,
    models_http: reqwest::Client,
    gpu: LocalGpuGate,
    model_caps: Arc<ModelCapabilities>,
    req: RouteRequest,
    history: Vec<ChatMessage>,
    profile: TurnProfile,
    effective_domains: BTreeSet<DomainTag>,
    now: DateTime<Utc>,
    utc_offset: FixedOffset,
}

impl LocalFallback {
    async fn start(self) -> RouterResult<(ProviderStream, String)> {
        let Self {
            local,
            local_http,
            models_http,
            gpu,
            model_caps,
            req,
            history,
            profile,
            effective_domains,
            now,
            utc_offset,
        } = self;
        let model = req
            .local_model
            .clone()
            .unwrap_or_else(|| local.model.clone());
        validate_local_endpoint(&local.base_url, local.allow_non_loopback)?;
        validate_local_model_tag(&model)?;
        verify_local_model(&models_http, &local, &model, req.local_model.is_some()).await?;
        let caps = model_caps.caps(&models_http, &local, &model).await;
        let mut prepared = build_three_zone_prompt(BuildPromptParams {
            model: model.clone(),
            system_prompt: Some(profile.system_prompt.as_str()),
            history: &history,
            retrieved_memories: &req.retrieved_memories,
            active_goals: &profile.goals,
            effective_domains: &effective_domains,
            turn_input_domains: &req.input_domains,
            verified_cards: &req.verified_cards,
            surface: req.surface,
            // Issue #55: the cloud payload was cleared without ambient context; so is this.
            local_ambient: None,
            answer_only: req.answer_only,
            has_image_attachments: false,
            user_message: &req.user_message,
            tools: &req.tools,
            is_local: true,
            response_format: req.response_format.clone(),
            temperature: req.temperature,
            max_tokens: req.max_tokens,
            priority: req.priority,
            now,
            utc_offset,
        });
        prepared.effort = Some(profile.effort.effort);
        let support = caps.effort;
        let permit = gpu.acquire(req.priority).await?;
        announce_cold_load(req.status.as_ref(), &models_http, &local, &model).await;
        let dispatched = dispatch_local(&local_http, &local, prepared, permit, support).await?;
        if dispatched.effort_rejected {
            model_caps.remember_effort(&local, &model, EffortSupport::None);
        }
        Ok((dispatched.stream, model))
    }
}

/// Issue #55 (`ADR-033`): the turn's local-only ambient context, if this local run may see it.
///
/// Only when there is something to show, and only if the model of this run already sees local-only
/// data (so its reply is pinned and its tool calls stay local anyway), or the turn offers no tool
/// that may reach a remote server and is not the tool follow-up of an earlier round (whose clean
/// room it would otherwise widen). The caller then pins the run and marks it `sees_local_only`.
fn ambient_admitted<'a>(
    req: &'a RouteRequest,
    context: &TurnContext,
) -> Option<&'a TaintedContext<LocalAmbient>> {
    let ambient = req
        .local_ambient
        .as_ref()
        .filter(|a| !a.as_local_ref().is_empty())?;
    let admitted =
        context.sees_local_only || (!req.offers_remote_tool() && !req.continues_turn);
    admitted.then_some(ambient)
}

/// Zone 3 context of a local turn: the retrieved records and, after them, the turn's attached
/// files as untrusted `<context_data>` (Issue #45).
fn local_context_items(req: &RouteRequest) -> std::borrow::Cow<'_, [RetrievedContext]> {
    match &req.attachments {
        None => std::borrow::Cow::Borrowed(&req.retrieved_memories),
        Some(files) => {
            let mut all = req.retrieved_memories.clone();
            all.extend(files.as_local_ref().context_items());
            std::borrow::Cow::Owned(all)
        }
    }
}

/// Appends `delta` into `out` without exceeding `max_bytes`, slicing cleanly on a UTF-8 boundary.
fn append_capped_utf8(out: &mut String, delta: &str, max_bytes: usize) {
    let remaining = max_bytes.saturating_sub(out.len());
    if remaining == 0 {
        return;
    }
    if delta.len() <= remaining {
        out.push_str(delta);
    } else {
        let mut end = remaining;
        while end > 0 && !delta.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&delta[..end]);
    }
}

/// Audit metadata on what was scrubbed: how many of each kind, never the text.
fn redaction_summary(redactions: &[RedactionKind]) -> serde_json::Value {
    let mut kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
    for kind in redactions {
        *kinds.entry(kind.as_str()).or_default() += 1;
    }
    json!({ "count": redactions.len(), "kinds": kinds })
}

pub(crate) fn estimate_cost_usd(
    est_input_tokens: usize,
    est_output_tokens: usize,
    input_cost_per_million: f64,
    output_cost_per_million: f64,
) -> f64 {
    let input_cost = (est_input_tokens as f64 / 1_000_000.0) * input_cost_per_million;
    let output_cost = (est_output_tokens as f64 / 1_000_000.0) * output_cost_per_million;
    ((input_cost + output_cost) * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod web_search_gate_tests {
    use super::*;

    /// Issue #96 (`ADR-058`): every combination of the toggle, the domains, `answer_only` and a
    /// local lock. Only the toggle on, `Public` alone, not a follow-up and not kept local allows
    /// it; a personal domain never does, whatever the policy says about it.
    #[test]
    fn only_strictly_public_turns_with_the_toggle_on_may_search() {
        let mut open = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
        for domain in DomainTag::ALL {
            open.set_policy(domain, DomainPolicy::CloudAllowed);
        }
        let mut sets: Vec<BTreeSet<DomainTag>> = vec![BTreeSet::new()];
        for domain in DomainTag::ALL {
            sets.push(BTreeSet::from([domain]));
            sets.push(BTreeSet::from([DomainTag::Public, domain]));
        }
        for toggle in [false, true] {
            let mut policy = open.clone();
            policy.allow_cloud_web_search = toggle;
            for domains in &sets {
                for answer_only in [false, true] {
                    for force_local in [false, true] {
                        for is_background in [false, true] {
                            let allowed = cloud_web_search_allowed(
                                &policy,
                                domains,
                                answer_only,
                                force_local,
                                is_background,
                            );
                            let expected = toggle
                                && !answer_only
                                && !force_local
                                && !is_background
                                && *domains == BTreeSet::from([DomainTag::Public]);
                            assert_eq!(
                                allowed, expected,
                                "toggle={toggle} {domains:?} answer_only={answer_only} \
                                 force_local={force_local} is_background={is_background}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod foreground_gpu_reservation_tests {
    use super::*;

    fn test_gate(concurrency: usize) -> (LocalGpuGate, Arc<AtomicUsize>, Arc<Notify>) {
        let active = Arc::new(AtomicUsize::new(0));
        let notify = Arc::new(Notify::new());
        let gate = LocalGpuGate {
            semaphore: Arc::new(Semaphore::new(concurrency)),
            waiters: Arc::new(AtomicUsize::new(0)),
            active_foreground_turns: Arc::clone(&active),
            notify: Arc::clone(&notify),
        };
        (gate, active, notify)
    }

    fn begin_guard(active: &Arc<AtomicUsize>, notify: &Arc<Notify>) -> ForegroundTurnGuard {
        active.fetch_add(1, Ordering::SeqCst);
        ForegroundTurnGuard {
            active_foreground_turns: Arc::clone(active),
            notify: Arc::clone(notify),
        }
    }

    /// Issue #101b (fail-without-fix): while `ForegroundTurnGuard` is held across two
    /// `Interactive` rounds (e.g. tool call between round 1 and round 2), a `Background` acquire
    /// MUST block even when the GPU semaphore permit is free, and MUST unblock immediately when
    /// `ForegroundTurnGuard` drops. Neither interactive round may deadlock against the guard.
    #[tokio::test]
    async fn background_blocks_across_foreground_rounds_and_unblocks_on_drop() {
        let (gate, active, notify) = test_gate(1);
        let fg_guard = begin_guard(&active, &notify);
        assert_eq!(active.load(Ordering::SeqCst), 1);

        // Round 1: interactive acquires and releases the GPU permit (now running MCP tools).
        let round1 = tokio::time::timeout(
            Duration::from_secs(1),
            gate.acquire(LocalPriority::Interactive),
        )
        .await
        .expect("round 1 interactive must not deadlock against ForegroundTurnGuard")
        .expect("round 1 permit");
        drop(round1);

        // Semaphore is now free, but ForegroundTurnGuard is still held: Background MUST wait.
        let bg_gate = gate.clone();
        let bg_acquired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let bg_flag = Arc::clone(&bg_acquired);
        let bg_task = tokio::spawn(async move {
            let permit = bg_gate
                .acquire(LocalPriority::Background)
                .await
                .expect("bg permit");
            bg_flag.store(true, Ordering::SeqCst);
            permit
        });

        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !bg_acquired.load(Ordering::SeqCst),
            "Background MUST NOT acquire the GPU while ForegroundTurnGuard is held between tool rounds"
        );

        // Round 2: interactive acquires immediately despite Background waiting.
        let round2 = tokio::time::timeout(
            Duration::from_secs(1),
            gate.acquire(LocalPriority::Interactive),
        )
        .await
        .expect("round 2 interactive must not deadlock")
        .expect("round 2 permit");
        assert!(!bg_acquired.load(Ordering::SeqCst));
        drop(round2);

        // Still held: Background still waits.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !bg_acquired.load(Ordering::SeqCst),
            "Background MUST wait until ForegroundTurnGuard is dropped"
        );

        // Drop ForegroundTurnGuard -> Background unblocks immediately.
        drop(fg_guard);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        let bg_permit = tokio::time::timeout(Duration::from_secs(1), bg_task)
            .await
            .expect("Background must unblock immediately on ForegroundTurnGuard drop")
            .expect("bg join");
        assert!(bg_acquired.load(Ordering::SeqCst));
        drop(bg_permit);
    }

    /// Issue #101b: nested/concurrent foreground guards never deadlock interactive turns, and
    /// aborting (cancelling) a task holding a `ForegroundTurnGuard` releases the reservation so
    /// waiting background work unblocks cleanly.
    #[tokio::test]
    async fn cancelled_foreground_task_and_nested_guards_release_background_cleanly() {
        let (gate, active, notify) = test_gate(1);
        let guard_a = begin_guard(&active, &notify);

        let started = Arc::new(Notify::new());
        let started_child = Arc::clone(&started);
        let active_child = Arc::clone(&active);
        let notify_child = Arc::clone(&notify);
        let cancellable_turn = tokio::spawn(async move {
            let _guard_b = begin_guard(&active_child, &notify_child);
            started_child.notify_one();
            std::future::pending::<()>().await;
        });
        started.notified().await;
        assert_eq!(active.load(Ordering::SeqCst), 2);

        let bg_gate = gate.clone();
        let bg_task = tokio::spawn(async move {
            bg_gate
                .acquire(LocalPriority::Background)
                .await
                .expect("bg permit")
        });

        // Drop first guard: second guard is still active (count == 1), so background stays blocked.
        drop(guard_a);
        assert_eq!(active.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !bg_task.is_finished(),
            "Background must wait while another foreground guard is still alive"
        );

        // Abort the second foreground task (simulating chat cancel / thread delete).
        cancellable_turn.abort();
        let _ = cancellable_turn.await;
        assert_eq!(active.load(Ordering::SeqCst), 0);

        let bg_permit = tokio::time::timeout(Duration::from_secs(1), bg_task)
            .await
            .expect("Background must unblock after foreground task cancellation")
            .expect("bg join");
        drop(bg_permit);
    }

    /// Issue #101b: an already-running background job holding a GPU permit is never killed when a
    /// foreground turn begins; it finishes cleanly, interactive runs next, and any NEW background
    /// job waits until the foreground turn completes.
    #[tokio::test]
    async fn running_background_finishes_cleanly_while_new_background_waits() {
        let (gate, active, notify) = test_gate(1);
        // Existing background inference already holds the single GPU permit.
        let running_bg = gate
            .acquire(LocalPriority::Background)
            .await
            .expect("initial bg permit");

        // Foreground turn begins and asks for interactive GPU access.
        let fg_guard = begin_guard(&active, &notify);
        let fg_gate = gate.clone();
        let fg_task = tokio::spawn(async move {
            fg_gate
                .acquire(LocalPriority::Interactive)
                .await
                .expect("interactive permit")
        });

        // A second background job arrives while foreground is active.
        let bg2_gate = gate.clone();
        let bg2_task = tokio::spawn(async move {
            bg2_gate
                .acquire(LocalPriority::Background)
                .await
                .expect("bg2 permit")
        });

        // Running background finishes cleanly and drops its permit.
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(running_bg);

        // Interactive gets the GPU permit next; second background stays blocked.
        let fg_permit = tokio::time::timeout(Duration::from_secs(1), fg_task)
            .await
            .expect("interactive gets permit once running bg finishes")
            .expect("fg join");
        drop(fg_permit);

        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(
            !bg2_task.is_finished(),
            "new background job must still wait while ForegroundTurnGuard is held"
        );

        drop(fg_guard);
        let bg2_permit = tokio::time::timeout(Duration::from_secs(1), bg2_task)
            .await
            .expect("bg2 unblocks once foreground turn finishes")
            .expect("bg2 join");
        drop(bg2_permit);
    }

    /// Issue #91 Round 1 (`B-1` + `SF-3`): `complete_cloud_deidentified_oneshot` requires
    /// `ApprovedDeidentifiedQuestion` (redacted Debug), reserves `initial_paid_cost_micro_usd()`
    /// in `UsageLedger::pending_micro_usd()` while streaming, tracks `BackendSwitched` spend and
    /// `StreamChunk::Usage`, settles the final `UsageEvent` into `UsageStore`, and releases
    /// pending spend via RAII on completion or task cancellation.
    #[tokio::test]
    async fn deidentified_cloud_oneshot_reserves_and_settles_paid_usage_and_redacts_newtype() {
        use async_trait::async_trait;
        use core_store::{SqliteStore, StoreKey, UsageStore as _};
        use core_types::CloudCleared;
        use tokio::sync::Notify;

        // Newtype validation & Debug redaction.
        assert!(ApprovedDeidentifiedQuestion::from_approved("   ").is_none());
        assert!(
            ApprovedDeidentifiedQuestion::from_approved(
                "x".repeat(MAX_DEIDENTIFIED_QUESTION_CHARS + 1)
            )
            .is_none()
        );
        let q = ApprovedDeidentifiedQuestion::from_approved("SECRET_GENERAL_QUESTION_TEXT")
            .expect("valid approved question");
        let dbg = format!("{q:?}");
        assert!(!dbg.contains("SECRET_GENERAL_QUESTION_TEXT"), "{dbg}");

        struct PaidSwitchDispatcher {
            started: Arc<Notify>,
            release: Arc<Notify>,
        }

        #[async_trait]
        impl CloudDispatcher for PaidSwitchDispatcher {
            fn info(&self) -> CloudBackendInfo {
                CloudBackendInfo {
                    provider_kind: "failover",
                    model: "cli-default".to_owned(),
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
                _cleared: CloudCleared<PreparedRequest>,
            ) -> RouterResult<ProviderStream> {
                let started = Arc::clone(&self.started);
                let release = Arc::clone(&self.release);
                let first = futures_util::stream::once(async move {
                    started.notify_one();
                    release.notified().await;
                    Ok(StreamChunk::BackendSwitched(BackendSwitch {
                        provider_kind: "anthropic",
                        model: "claude-paid-api".to_owned(),
                        profile: "paid-api".to_owned(),
                        est_cost_micro_usd: Some(250_000),
                    }))
                });
                let rest = futures_util::stream::iter(vec![
                    Ok(StreamChunk::Usage(UsageMetrics {
                        prompt_tokens: Some(120),
                        completion_tokens: Some(45),
                        ..UsageMetrics::default()
                    })),
                    Ok(StreamChunk::TextDelta("Concise general guidance.".to_owned())),
                    Ok(StreamChunk::Done),
                ]);
                let s = first.chain(rest);
                Ok(ProviderStream::new(Box::pin(s), None).with_initial_paid_cost(Some(100_000)))
            }
        }

        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([7; 32])).expect("store"));
        let policy = PrivacyPolicy {
            monthly_cloud_budget_usd: 0.30,
            ..PrivacyPolicy::default()
        };
        let router = Arc::new(
            ModelRouter::new(
                RouterConfig::default(),
                policy,
                Arc::clone(&store) as _,
                Arc::clone(&store) as _,
            )
            .expect("router"),
        );
        router.set_usage_store(Arc::clone(&store) as _);

        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        router.set_cloud_dispatcher(Some(Arc::new(PaidSwitchDispatcher {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        })));

        let r_clone = Arc::clone(&router);
        let q_clone = q.clone();
        let thread_id = Uuid::new_v4();
        let handle = tokio::spawn(async move {
            r_clone
                .complete_cloud_deidentified_oneshot(thread_id, &q_clone)
                .await
        });

        started.notified().await;
        // While streaming, initial paid cost (100_000 micro-USD = $0.10) must be reserved.
        assert_eq!(router.usage_ledger().pending_micro_usd(), 100_000);
        let in_flight_spent = router.spent_this_month().await.expect("spent");
        assert!((in_flight_spent - 0.10).abs() < 1e-6, "{in_flight_spent}");

        release.notify_one();
        let reply = handle.await.expect("join").expect("cloud reply");
        assert_eq!(reply.content, "Concise general guidance.");
        assert_eq!(reply.provider_kind, "anthropic");
        assert_eq!(reply.model, "claude-paid-api");

        // After settlement, pending reservation is released and $0.25 (250_000 micro-USD) is in SQLite.
        assert_eq!(router.usage_ledger().pending_micro_usd(), 0);
        let settled_micros = store
            .sum_cost_micro_usd_since(crate::month_start(Utc::now()))
            .await
            .expect("sum");
        assert_eq!(settled_micros, 250_000);
        let spent = router.spent_this_month().await.expect("spent");
        assert!((spent - 0.25).abs() < 1e-6, "{spent}");

        // AuditBudgetGate now sees $0.25 spent against $0.30 monthly_cloud_budget_usd.
        let gate = AuditBudgetGate::new(
            Arc::clone(&store) as _,
            Arc::clone(&router.policy),
            Arc::clone(&router.clock),
        )
        .with_usage_ledger(router.usage_ledger());
        assert!(crate::PaidBudgetGate::allows(&gate, 0.04).await);
        assert!(!crate::PaidBudgetGate::allows(&gate, 0.10).await);

        // Cancellation mid-stream MUST release the RAII pending reservation (no leak).
        let started2 = Arc::new(Notify::new());
        let release2 = Arc::new(Notify::new());
        router.set_cloud_dispatcher(Some(Arc::new(PaidSwitchDispatcher {
            started: Arc::clone(&started2),
            release: Arc::clone(&release2),
        })));
        let r_clone2 = Arc::clone(&router);
        let q_clone2 = q.clone();
        let cancel_handle = tokio::spawn(async move {
            r_clone2
                .complete_cloud_deidentified_oneshot(thread_id, &q_clone2)
                .await
        });
        started2.notified().await;
        assert_eq!(router.usage_ledger().pending_micro_usd(), 100_000);
        cancel_handle.abort();
        let _ = cancel_handle.await;
        assert_eq!(
            router.usage_ledger().pending_micro_usd(),
            0,
            "RAII guard must release pending_micro_usd on task cancellation"
        );
    }
}
