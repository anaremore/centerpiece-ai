use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use core_store::{AuditStore, ThreadStore};
use core_types::{
    AuditEvent, ChatMessage, ChatRole, CloudConsentGrant, CloudGateError, DomainPolicy, DomainTag,
    PrivacyPolicy, TaintedContext, TrustTaint, SLUG,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{Notify, OwnedSemaphorePermit, RwLock, Semaphore};
use uuid::Uuid;

use crate::config::{
    validate_local_endpoint, validate_local_model_tag, LocalPriority, ResponseFormat, RouteTarget,
    RouterConfig, ToolDefinition,
};
use crate::error::{RouterError, RouterResult};
use crate::prompt::{build_three_zone_prompt, BuildPromptParams, RetrievedContext};
use crate::providers::{dispatch_cloud, dispatch_local, ProviderStream, StreamChunk, UsageMetrics};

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
    pub domains: BTreeSet<DomainTag>,
    pub trust: TrustTaint,
    pub locked_local: bool,
    pub audit_event_id: Uuid,
}

/// Input to `ModelRouter::route_stream`.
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
    pub now: Option<DateTime<Utc>>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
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
            .field("response_format", &self.response_format)
            .field("target", &self.target)
            .field("priority", &self.priority)
            .field("has_consent_grant", &self.consent_grant.is_some())
            .finish()
    }
}

impl RouteRequest {
    /// Creates a standard interactive `Public` / `TrustedUser` chat request in `RouteTarget::Auto`.
    #[must_use]
    pub fn new(thread_id: Uuid, user_message: impl Into<String>) -> Self {
        Self {
            thread_id,
            user_message: user_message.into(),
            input_domains: BTreeSet::from([DomainTag::Public]),
            input_trust: TrustTaint::TrustedUser,
            retrieved_memories: Vec::new(),
            system_prompt: None,
            tools: Vec::new(),
            response_format: ResponseFormat::Text,
            target: RouteTarget::Auto,
            priority: LocalPriority::Interactive,
            consent_grant: None,
            now: None,
            temperature: None,
            max_tokens: None,
        }
    }
}

/// Collected response from consuming a `RoutedStream` to completion.
#[derive(Clone)]
pub struct CompletedTurn {
    pub decision: RoutingDecision,
    pub content: String,
    pub usage: UsageMetrics,
    pub assistant_message_id: Uuid,
}

impl fmt::Debug for CompletedTurn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompletedTurn")
            .field("decision", &self.decision)
            .field("content", &"[REDACTED]")
            .field("usage", &self.usage)
            .field("assistant_message_id", &self.assistant_message_id)
            .finish()
    }
}

/// Active streaming response returned by `ModelRouter::route_stream`.
pub struct RoutedStream {
    pub decision: RoutingDecision,
    stream: ProviderStream,
    threads: Arc<dyn ThreadStore>,
    now: DateTime<Utc>,
}

impl RoutedStream {
    /// Pulls the next SSE `StreamChunk` from the provider.
    pub async fn next_chunk(&mut self) -> Option<RouterResult<StreamChunk>> {
        self.stream.next().await
    }

    /// Consumes the stream to completion, concatenates all `TextDelta` chunks,
    /// and persists the assistant reply to `ThreadStore::append_message`.
    pub async fn collect_and_persist(mut self) -> RouterResult<CompletedTurn> {
        let mut content = String::new();
        let mut usage = UsageMetrics::default();

        while let Some(chunk_res) = self.stream.next().await {
            match chunk_res? {
                StreamChunk::TextDelta(delta) => content.push_str(&delta),
                StreamChunk::ToolCallDelta(_) => {}
                StreamChunk::Usage(u) => {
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
                }
                StreamChunk::Done => break,
            }
        }

        let assistant_message_id = Uuid::new_v4();
        let msg = ChatMessage {
            id: assistant_message_id,
            thread_id: self.decision.thread_id,
            role: ChatRole::Assistant,
            content: content.clone(),
            domains: self.decision.domains.clone(),
            trust: self.decision.trust,
            model_used: Some(self.decision.model.clone()),
            created_at: self.now,
        };
        self.threads.append_message(&msg).await?;

        Ok(CompletedTurn {
            decision: self.decision,
            content,
            usage,
            assistant_message_id,
        })
    }
}

/// Privacy-enforcing hybrid model router (`core-router`).
///
/// Enforces:
/// 1. Compile-time `TaintedContext<PreparedRequest>` -> `CloudCleared<PreparedRequest>` gate.
/// 2. Live-editable `RwLock<PrivacyPolicy>` + server-authoritative `ChatThread` taint locking.
/// 3. Verified local loopback endpoints & `:cloud`/`-cloud` tag rejection.
/// 4. 3-Zone Prefix-Stable Sandwich prompt construction & `<context_data>` escape defense.
/// 5. Local priority semaphore (`Interactive` preempts `Background`) + `llama-server` `id_slot`.
/// 6. Immutable redacted `AuditEvent` logging on every decision.
pub struct ModelRouter {
    config: RouterConfig,
    policy: Arc<RwLock<PrivacyPolicy>>,
    threads: Arc<dyn ThreadStore>,
    audit: Arc<dyn AuditStore>,
    http: reqwest::Client,
    local_semaphore: Arc<Semaphore>,
    interactive_waiters: Arc<AtomicUsize>,
    interactive_notify: Arc<Notify>,
}

impl ModelRouter {
    /// Creates a new `ModelRouter` backed by `ThreadStore` and `AuditStore`.
    pub fn new(
        config: RouterConfig,
        policy: PrivacyPolicy,
        threads: Arc<dyn ThreadStore>,
        audit: Arc<dyn AuditStore>,
    ) -> RouterResult<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_secs.max(5)))
            .build()
            .map_err(|err| RouterError::Http(format!("failed to build HTTP client: {err}")))?;

        let concurrency = config.local.max_concurrency.max(1);

        Ok(Self {
            config,
            policy: Arc::new(RwLock::new(policy)),
            threads,
            audit,
            http,
            local_semaphore: Arc::new(Semaphore::new(concurrency)),
            interactive_waiters: Arc::new(AtomicUsize::new(0)),
            interactive_notify: Arc::new(Notify::new()),
        })
    }

    /// Returns a snapshot of the live `PrivacyPolicy`.
    pub async fn policy(&self) -> PrivacyPolicy {
        self.policy.read().await.clone()
    }

    /// Replaces the live `PrivacyPolicy`.
    pub async fn update_policy(&self, policy: PrivacyPolicy) {
        *self.policy.write().await = policy;
    }

    /// Updates a single domain's policy live without restarting the router.
    pub async fn set_domain_policy(&self, domain: DomainTag, domain_policy: DomainPolicy) {
        self.policy.write().await.set_policy(domain, domain_policy);
    }

    /// Evaluates privacy policy, server-authoritative thread state, and guardrails, then
    /// dispatches to either the verified local backend or a `CloudCleared` cloud backend.
    pub async fn route_stream(&self, req: RouteRequest) -> RouterResult<RoutedStream> {
        let request_id = Uuid::new_v4();
        let now = req.now.unwrap_or_else(Utc::now);

        // 1. Load server-authoritative thread state and chronological history.
        let thread = self
            .threads
            .get_thread(req.thread_id)
            .await?
            .ok_or(RouterError::ThreadNotFound(req.thread_id))?;
        let history = self.threads.list_messages(req.thread_id, None).await?;

        // 2. Compute monotonic merged taint across input, thread, history, and retrieved memories.
        let mut merged_domains = req.input_domains.clone();
        merged_domains.extend(thread.taint_domains.iter().copied());
        let mut merged_trust = req.input_trust.combine(thread.trust);

        for msg in &history {
            merged_domains.extend(msg.domains.iter().copied());
            merged_trust = merged_trust.combine(msg.trust);
        }
        for mem in &req.retrieved_memories {
            merged_domains.insert(mem.domain);
            merged_trust = merged_trust.combine(mem.trust);
        }

        let policy = self.policy.read().await.clone();
        let force_local_locked = thread.locked_local
            || merged_domains.is_empty()
            || policy.contains_local_only(&merged_domains);

        // 3. Evaluate route target & privacy gate.
        match req.target {
            RouteTarget::ForceLocal => {
                self.execute_local(
                    request_id,
                    &req,
                    &history,
                    merged_domains,
                    merged_trust,
                    force_local_locked,
                    now,
                    "routed_local",
                    "caller_forced_local",
                )
                .await
            }
            RouteTarget::ForceCloud | RouteTarget::Auto => {
                let Some(cloud_cfg) = self.config.cloud.as_ref() else {
                    if req.target == RouteTarget::ForceCloud {
                        self.record_audit(
                            request_id,
                            req.thread_id,
                            &merged_domains,
                            merged_trust,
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
                    return self
                        .execute_local(
                            request_id,
                            &req,
                            &history,
                            merged_domains,
                            merged_trust,
                            force_local_locked,
                            now,
                            "routed_local",
                            "no_cloud_provider_configured",
                        )
                        .await;
                };

                // Build cloud PreparedRequest and wrap in TaintedContext BEFORE evaluation.
                let cloud_prepared = build_three_zone_prompt(BuildPromptParams {
                    model: cloud_cfg.model.clone(),
                    system_prompt: req.system_prompt.as_deref(),
                    history: &history,
                    retrieved_memories: &req.retrieved_memories,
                    user_message: &req.user_message,
                    tools: &req.tools,
                    is_local: false,
                    response_format: req.response_format.clone(),
                    temperature: req.temperature,
                    max_tokens: req.max_tokens,
                    priority: req.priority,
                    now,
                });

                let est_input_tokens = cloud_prepared.estimated_input_tokens();
                let est_cost_usd = estimate_cost_usd(
                    est_input_tokens,
                    req.max_tokens.unwrap_or(1024) as usize,
                    cloud_cfg.input_cost_per_million_usd,
                    cloud_cfg.output_cost_per_million_usd,
                );

                let mut tainted =
                    TaintedContext::new_multi(cloud_prepared, merged_domains.clone(), merged_trust)
                        .with_thread_id(req.thread_id);
                if thread.locked_local {
                    tainted = tainted.force_local();
                }
                if req.priority == LocalPriority::Background {
                    tainted = tainted.as_background();
                }

                // Compile-time privacy gate: ONLY `Ok(CloudCleared<PreparedRequest>)` can reach cloud.
                match tainted.try_into_cloud_payload_at(&policy, req.consent_grant.as_ref(), now) {
                    Ok(cleared) => {
                        // Persist user message and monotonic thread taint before cloud dispatch.
                        self.persist_user_turn(
                            &req,
                            &merged_domains,
                            merged_trust,
                            force_local_locked,
                            now,
                        )
                        .await?;

                        let audit_event_id = self
                            .record_audit(
                                request_id,
                                req.thread_id,
                                &merged_domains,
                                merged_trust,
                                "routed_cloud",
                                json!({
                                    "request_id": request_id,
                                    "thread_id": req.thread_id,
                                    "backend": "cloud",
                                    "provider_kind": cloud_cfg.kind,
                                    "model": cloud_cfg.model,
                                    "est_input_tokens": est_input_tokens,
                                    "est_cost_usd": est_cost_usd,
                                    "consent_grant_id": req.consent_grant.as_ref().map(|g| g.grant_id),
                                    "memory_count": req.retrieved_memories.len(),
                                }),
                                now,
                            )
                            .await?;

                        let stream = dispatch_cloud(&self.http, cloud_cfg, cleared).await?;
                        Ok(RoutedStream {
                            decision: RoutingDecision {
                                request_id,
                                thread_id: req.thread_id,
                                backend: SelectedBackend::Cloud,
                                model: cloud_cfg.model.clone(),
                                domains: merged_domains,
                                trust: merged_trust,
                                locked_local: force_local_locked,
                                audit_event_id,
                            },
                            stream,
                            threads: Arc::clone(&self.threads),
                            now,
                        })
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
                            &merged_domains,
                            merged_trust,
                            "consent_required",
                            json!({
                                "request_id": request_id,
                                "thread_id": req.thread_id,
                                "ask_domains": domain_list,
                                "trust": trust.as_str(),
                                "est_input_tokens": est_input_tokens,
                                "est_cost_usd": est_cost_usd,
                                "memory_count": req.retrieved_memories.len(),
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
                            self.execute_local(
                                request_id,
                                &req,
                                &history,
                                merged_domains,
                                merged_trust,
                                true,
                                now,
                                "routed_local",
                                "local_only_policy_or_thread_lock",
                            )
                            .await
                        } else {
                            self.record_audit(
                                request_id,
                                req.thread_id,
                                &merged_domains,
                                merged_trust,
                                "privacy_blocked",
                                json!({
                                    "request_id": request_id,
                                    "thread_id": req.thread_id,
                                    "reason": "local_only_policy_or_thread_lock",
                                    "locked_local": force_local_locked,
                                }),
                                now,
                            )
                            .await?;
                            Err(RouterError::PrivacyBlocked {
                                reason: "local_only_policy_or_thread_lock".to_owned(),
                                domains,
                            })
                        }
                    }
                    Err(CloudGateError::BlockedBackgroundPolicy) => {
                        if req.target == RouteTarget::Auto {
                            self.execute_local(
                                request_id,
                                &req,
                                &history,
                                merged_domains,
                                merged_trust,
                                force_local_locked,
                                now,
                                "routed_local",
                                "background_cloud_disabled",
                            )
                            .await
                        } else {
                            self.record_audit(
                                request_id,
                                req.thread_id,
                                &merged_domains,
                                merged_trust,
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
                                domains: merged_domains,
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
        history: &[ChatMessage],
        merged_domains: BTreeSet<DomainTag>,
        merged_trust: TrustTaint,
        should_lock_local: bool,
        now: DateTime<Utc>,
        outcome: &str,
        reason: &str,
    ) -> RouterResult<RoutedStream> {
        // Validate local endpoint & model tag BEFORE persisting or making any network call.
        if let Err(err) = validate_local_endpoint(
            &self.config.local.base_url,
            self.config.local.allow_non_loopback,
        ) {
            self.record_audit(
                request_id,
                req.thread_id,
                &merged_domains,
                merged_trust,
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

        if let Err(err) = validate_local_model_tag(&self.config.local.model) {
            self.record_audit(
                request_id,
                req.thread_id,
                &merged_domains,
                merged_trust,
                "guardrail_rejected",
                json!({
                    "request_id": request_id,
                    "thread_id": req.thread_id,
                    "reason": "cloud_passthrough_model_tag",
                    "model": self.config.local.model,
                }),
                now,
            )
            .await?;
            return Err(err);
        }

        let local_prepared = build_three_zone_prompt(BuildPromptParams {
            model: self.config.local.model.clone(),
            system_prompt: req.system_prompt.as_deref(),
            history,
            retrieved_memories: &req.retrieved_memories,
            user_message: &req.user_message,
            tools: &req.tools,
            is_local: true,
            response_format: req.response_format.clone(),
            temperature: req.temperature,
            max_tokens: req.max_tokens,
            priority: req.priority,
            now,
        });

        let est_input_tokens = local_prepared.estimated_input_tokens();

        // Persist user message and server-authoritative thread taint/lock before local dispatch.
        self.persist_user_turn(req, &merged_domains, merged_trust, should_lock_local, now)
            .await?;

        let audit_event_id = self
            .record_audit(
                request_id,
                req.thread_id,
                &merged_domains,
                merged_trust,
                outcome,
                json!({
                    "request_id": request_id,
                    "thread_id": req.thread_id,
                    "backend": "local",
                    "local_backend": self.config.local.backend,
                    "model": self.config.local.model,
                    "priority": req.priority,
                    "id_slot": req.priority.llama_slot_id(),
                    "locked_local": should_lock_local,
                    "reason": reason,
                    "est_input_tokens": est_input_tokens,
                    "memory_count": req.retrieved_memories.len(),
                }),
                now,
            )
            .await?;

        let permit = self.acquire_local_permit(req.priority).await?;
        let stream = dispatch_local(&self.http, &self.config.local, local_prepared, permit).await?;

        Ok(RoutedStream {
            decision: RoutingDecision {
                request_id,
                thread_id: req.thread_id,
                backend: SelectedBackend::Local,
                model: self.config.local.model.clone(),
                domains: merged_domains,
                trust: merged_trust,
                locked_local: should_lock_local,
                audit_event_id,
            },
            stream,
            threads: Arc::clone(&self.threads),
            now,
        })
    }

    async fn acquire_local_permit(
        &self,
        priority: LocalPriority,
    ) -> RouterResult<OwnedSemaphorePermit> {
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

                self.interactive_waiters.fetch_add(1, Ordering::SeqCst);
                let _guard = InteractiveWaiterGuard {
                    waiters: Arc::clone(&self.interactive_waiters),
                    notify: Arc::clone(&self.interactive_notify),
                };
                Arc::clone(&self.local_semaphore)
                    .acquire_owned()
                    .await
                    .map_err(|_| {
                        RouterError::ProviderStream("local concurrency semaphore closed".to_owned())
                    })
            }
            LocalPriority::Background => loop {
                loop {
                    let notified = self.interactive_notify.notified();
                    if self.interactive_waiters.load(Ordering::SeqCst) == 0 {
                        break;
                    }
                    notified.await;
                }
                let permit = Arc::clone(&self.local_semaphore)
                    .acquire_owned()
                    .await
                    .map_err(|_| {
                        RouterError::ProviderStream("local concurrency semaphore closed".to_owned())
                    })?;
                if self.interactive_waiters.load(Ordering::SeqCst) == 0 {
                    return Ok(permit);
                }
                // Yield the permit to waiting interactive chat turns.
                drop(permit);
                tokio::task::yield_now().await;
            },
        }
    }

    async fn persist_user_turn(
        &self,
        req: &RouteRequest,
        merged_domains: &BTreeSet<DomainTag>,
        merged_trust: TrustTaint,
        should_lock_local: bool,
        now: DateTime<Utc>,
    ) -> RouterResult<()> {
        let user_msg = ChatMessage {
            id: Uuid::new_v4(),
            thread_id: req.thread_id,
            role: ChatRole::User,
            content: req.user_message.clone(),
            domains: merged_domains.clone(),
            trust: merged_trust,
            model_used: None,
            created_at: now,
        };
        self.threads.append_message(&user_msg).await?;
        // Ensure live PrivacyPolicy local-only lock is reflected authoritatively on the thread.
        self.threads
            .update_thread_taint(
                req.thread_id,
                merged_domains,
                merged_trust,
                should_lock_local,
                now,
            )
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

fn estimate_cost_usd(
    est_input_tokens: usize,
    est_output_tokens: usize,
    input_cost_per_million: f64,
    output_cost_per_million: f64,
) -> f64 {
    let input_cost = (est_input_tokens as f64 / 1_000_000.0) * input_cost_per_million;
    let output_cost = (est_output_tokens as f64 / 1_000_000.0) * output_cost_per_million;
    ((input_cost + output_cost) * 10_000.0).round() / 10_000.0
}
