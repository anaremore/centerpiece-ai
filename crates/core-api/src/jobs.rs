//! What scheduled jobs do when they are due, or when the user runs one now (Issue #22).
//!
//! A briefing (`MorningBriefing`, `WeeklyReview`, `CustomPrompt`) gets the deterministic
//! `card.v1` cards of its card domains, exactly as a chat turn would. They are stored with the
//! answer, so the briefing thread shows them in Chat, and the router merges their domains and
//! trust into the turn before it decides where the turn may go: a `LocalOnly` or
//! `AskBeforeCloud` card keeps the briefing local, and nobody is asked in the background.
//!
//! Issue #31: the briefing's `smart_home` and `media` cards read the live Hue bridges and Spotify,
//! as in a chat turn. A briefing that stored an answer is announced once a day per schedule: a
//! `ProactiveInsight` for Pulse and, if push is configured, a notification through the
//! `PushDispatcher`'s privacy gate. Neither carries anything of the briefing, not even the
//! schedule's name: only which kind of briefing is ready.
//!
//! Issue #101 (`ADR-062`): the general-purpose wall-clock scheduler's three primitives.
//! - `Notify` raises an actionable `ProactiveInsight` under the strictest domain of its creating
//!   turn, its task and its own text (review B2). A reminder the owner set (`TrustedUser`) has a
//!   `user_reminder:` fingerprint, so its `notify_at` is "now", past quiet hours, the daily cap
//!   and the fatigue guard, and it is pushed as a fixed metadata-only copy (never the text) when
//!   notifications are on. Any other reminder (`scheduled_reminder:`) follows the ordinary rules
//!   and is never pushed (review S3).
//! - `RunPrompt` answers the saved prompt strictly on this device: a locked-local thread (its
//!   messages are pinned), `ForceLocal`, background priority, no tools and no outbound search,
//!   whatever the job's `allow_cloud` or the privacy preset says.
//! - `InvokeTool` goes through `McpHost::invoke_scheduled`, tainted with the creating turn's
//!   domains and local lock (review B1): read-only and `LowRiskLocal` tools of local servers run
//!   for a schedule the owner made in person; everything else is queued as a 1-tap approval (and
//!   announced in Pulse) instead of running, at most one waiting at a time per schedule (review
//!   S2). A call its turn's taint forbids is refused.

use std::{
    collections::{BTreeSet, HashSet},
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use async_trait::async_trait;
use axum::{extract::State, response::IntoResponse, Json};
use chrono::{DateTime, Duration, Utc};
use core_heartbeat::{
    is_thread_digest, safe_duration_from_u64, Consolidator, HeartbeatEngine, HeartbeatError,
    HeartbeatResult, JobExecutionContext, JobExecutionOutput, JobExecutor, ProposedMutation,
    PushDispatcher, DEFAULT_RUN_TIMEOUT_SECS, SCHEDULED_REMINDER_RULE_ID,
    THREAD_DISTILL_REF_PREFIX, USER_REMINDER_RULE_ID,
};
use core_mcp::{
    EffectClass, GateContext, McpHost, McpInvokeOutcome, McpResult, McpServerLocality, McpToolCall,
};
use core_router::{
    LocalPriority, ModelRouter, RetrievedContext, RouteRequest, RouteTarget, RouterError,
    RoutingDecision, StreamChunk, ToolCallDelta,
};
use core_store::{
    ApprovalStore, AuditStore, InsightFilter, InsightStore, MemoryFilter, MemoryStore,
    ScheduledJobStore, SqliteStore, StoreResult, TaskFilter, TaskStore, ThreadStore,
};
use core_types::{
    classify_prompt, ApprovalStatus, ChatThread, DeliveryOutcome, DomainTag, InsightSeverity,
    JobAction, JobRun, JobRunOutcome, PendingApproval, ProactiveInsight, ScheduledJob,
    TaintedContext, TaskStatus, TrustTaint,
};
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::Actor,
    cards::{hydrate_cards, CalendarWindow, CardSources},
    chat::{memory_context, tainted_call},
    connectors::ConnectorSupervisor,
    error::{ApiError, ApiPath},
    hue::HueManager,
    records::audit_event,
    to_completion, tools, AppState, GoogleOAuth, SpotifyOAuth,
};

const MAX_CONTEXT_ITEMS: usize = 20;
const MAX_SUMMARY_CHARS: usize = 4000;
/// Also what the router assumes when it estimates the price of an answer.
const MAX_TOKENS: u32 = 1024;
/// How long an approval proposed by a run started on demand stays open, as for scheduled runs.
const RUN_NOW_APPROVAL_TTL_SECS: u64 = 3600;
/// How long a schedule's "briefing ready" announcement holds off another one. Its fingerprint
/// also carries the day, so this only keeps a second run on the same day quiet.
const BRIEFING_READY_COOLDOWN_HOURS: i64 = 24;
/// Issue #101b: number of newest scheduled briefing threads kept per `RunPrompt` job before
/// untouched older threads are reaped. Threads with a user follow-up are never deleted.
pub const SCHEDULED_THREAD_RETENTION_LIMIT: usize = 14;

/// Carries out job actions. Nobody is watching, so it never changes anything through a tool. It
/// proposes such calls, and the scheduler puts them into the approval queue.
pub struct JobRunner {
    pub store: Arc<SqliteStore>,
    pub router: Arc<ModelRouter>,
    pub mcp: McpHost,
    pub heartbeat: Arc<HeartbeatEngine>,
    pub consolidator: Arc<Consolidator>,
    /// For the sync state shown on a briefing's cards.
    pub connectors: Arc<ConnectorSupervisor>,
    pub google: Arc<GoogleOAuth>,
    /// The paired Hue bridges, for a briefing's `smart_home` card (Issue #31).
    pub hue: Arc<HueManager>,
    /// Spotify, for a briefing's `media` card (Issue #31).
    pub spotify: Arc<SpotifyOAuth>,
    /// Open-Meteo weather client, for morning briefings when configured (Issue #109).
    pub weather: Arc<crate::weather::WeatherService>,
    /// Paired voice satellites, for spoken reminder/alarm announcements on Personal speakers.
    pub satellites: Arc<crate::satellites::SatelliteManager>,
    /// Announces a finished briefing, redacted by the privacy gate (Issue #31). `None` without
    /// push.
    pub push: Option<Arc<PushDispatcher>>,
    /// Per-schedule single-flight guard for on-demand `POST /schedules/:id/run`.
    pub running: Arc<Mutex<HashSet<Uuid>>>,
}

struct RunningGuard {
    running: Arc<Mutex<HashSet<Uuid>>>,
    id: Uuid,
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.running.lock() {
            set.remove(&self.id);
        }
    }
}

/// What a run did, and the thread its answer was stored in, if one was.
struct Executed {
    output: JobExecutionOutput,
    thread_id: Option<Uuid>,
}

impl Executed {
    fn summary(summary: impl Into<String>) -> Self {
        Self::with_delivery(summary, Some(DeliveryOutcome::Delivered))
    }

    fn with_delivery(summary: impl Into<String>, delivery_outcome: Option<DeliveryOutcome>) -> Self {
        Self {
            output: JobExecutionOutput {
                summary: Some(summary.into()),
                proposed_mutations: Vec::new(),
                queued_approval_ids: Vec::new(),
                delivery_outcome,
            },
            thread_id: None,
        }
    }
}

/// Issue #101: the fixed copy of a reminder's push and OS notification. Never the reminder text.
pub(crate) const REMINDER_PUSH_TITLE: &str = "Reminder";
const REMINDER_PUSH_BODY: &str = "Open Pulse to see it.";
/// Issue #101: the fixed copy of the Pulse card for a scheduled action waiting for approval.
pub(crate) const SCHEDULED_APPROVAL_TITLE: &str = "A scheduled action is waiting for your approval";
const SCHEDULED_APPROVAL_BODY: &str = "Open Approvals to allow or decline it.";
/// How many recent runs of a schedule are looked at for an approval still waiting (review S2).
const RECENT_RUNS_CHECKED: usize = 10;
/// Longest reminder text shown as a Pulse title.
const MAX_REMINDER_TITLE_CHARS: usize = 200;

#[async_trait]
impl JobExecutor for JobRunner {
    async fn execute(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
    ) -> HeartbeatResult<JobExecutionOutput> {
        self.execute_job(job, ctx).await.map(|run| run.output)
    }
}

impl JobRunner {
    /// Runs the job's action and announces a briefing that stored an answer. A failed
    /// announcement is logged and never fails the briefing.
    async fn execute_job(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
    ) -> HeartbeatResult<Executed> {
        let executed = self.execute_action(job, ctx).await?;
        if executed.thread_id.is_some() {
            // Issue #101b (+ review S1 / S2): reap untouched scheduled threads for every
            // thread-producing briefing kind (`RunPrompt`, `MorningBriefing`, `WeeklyReview`,
            // `CustomPrompt`) and remove each reaped thread's sleep-time digest.
            match self
                .store
                .reap_scheduled_threads(job.id, SCHEDULED_THREAD_RETENTION_LIMIT)
                .await
            {
                Ok(reaped) => {
                    for id in reaped {
                        let _ = self
                            .store
                            .delete_memory(core_heartbeat::thread_digest_id(id))
                            .await;
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        job_id = %job.id,
                        "old untouched scheduled threads could not be reaped"
                    );
                }
            }
            if let Err(err) =
                announce_briefing(&*self.store, self.push.as_deref(), job, ctx.started_at).await
            {
                tracing::warn!(error = %err, job_id = %job.id, "a finished briefing could not be announced");
            }
        }
        Ok(executed)
    }

    async fn execute_action(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
    ) -> HeartbeatResult<Executed> {
        let now = ctx.started_at;
        let summary = match &job.action {
            JobAction::HeartbeatSweep => {
                let report = self.heartbeat.tick().await?;
                format!(
                    "{} rules checked, {} new insights",
                    report.rules_evaluated,
                    report.emitted_insights.len()
                )
            }
            JobAction::ConsolidateMemories => {
                let report = self.consolidator.consolidate_once().await?;
                format!(
                    "{} captures processed, {} memories and {} tasks created",
                    report.captures_processed,
                    report.memories_created.len(),
                    report.tasks_created.len()
                )
            }
            JobAction::MorningBriefing => {
                let mut context = self.recent_insights(now - Duration::days(1)).await?;
                context.extend(self.open_tasks().await?);
                let policy = self.router.policy().await;
                let weather_card = crate::weather::hydrate_morning_briefing_card(
                    &self.weather,
                    &self.store,
                    &policy,
                    job.allow_cloud && ctx.allow_cloud,
                )
                .await;
                if context.is_empty() && weather_card.is_none() {
                    return Ok(Executed::summary("Nothing to report"));
                }
                let prompt = if weather_card.is_some() {
                    "Write my morning briefing from the tasks, insights and weather provided: \
                     what needs attention today, most important first. Be brief."
                } else {
                    "Write my morning briefing from the tasks and insights provided: \
                     what needs attention today, most important first. Be brief."
                };
                let mut request = self
                    .request(job, ctx, prompt, &[DomainTag::Tasks], context)
                    .await?;
                if let Some(card) = weather_card {
                    request.verified_cards =
                        crate::web_images::with_web_card(&request.verified_cards, card);
                }
                return self.run(request).await;
            }
            JobAction::WeeklyReview => {
                let since = now - Duration::days(7);
                let mut context = self.recent_insights(since).await?;
                context.extend(self.open_tasks().await?);
                context.extend(self.recent_memories(since).await?);
                let prompt =
                    "Write my weekly review from the tasks, insights and memories provided: \
                              what happened, what is still open, and what to focus on next week.";
                return self.brief(job, ctx, prompt, context).await;
            }
            JobAction::CustomPrompt { prompt, domains } => {
                let context = self.related_memories(prompt, domains).await?;
                let mut request = self.request(job, ctx, prompt, domains, context).await?;
                // The descriptions may leave the machine only if the job may, and then the same
                // rule as in a chat applies: nothing but what is local anyway.
                if request.target == RouteTarget::ForceLocal {
                    request.tools = tools::offer(&self.mcp, prompt, |tool| {
                        // The scheduler does not know where the arguments of a proposed call came
                        // from, so such a call could never be executed on a remote server.
                        self.mcp.locality(&tool.server_id) == Some(McpServerLocality::LocalStdio)
                    });
                    request.on_device_tools = tools::on_device_tools(&self.mcp, &request.tools);
                }
                return self.run(request).await;
            }
            JobAction::Notify { message, task_id } => {
                return self.notify(job, ctx, message, *task_id).await;
            }
            JobAction::RunPrompt { prompt, domains } => {
                return self.run_prompt(job, ctx, prompt, domains).await;
            }
            JobAction::InvokeTool {
                server_id,
                tool_name,
                arguments_json,
            } => {
                return self
                    .invoke_tool(job, ctx, server_id, tool_name, arguments_json)
                    .await;
            }
        };
        Ok(Executed::summary(summary))
    }

    /// Issue #101: a reminder or timer. Pulse gets the text; the push gets fixed metadata only.
    async fn notify(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
        message: &str,
        task_id: Option<Uuid>,
    ) -> HeartbeatResult<Executed> {
        // Review B2: the strictest of the creating turn's domains, the reminder's task's and its
        // own text's, so a `health` reminder is a `health` insight (and keeps a briefing that
        // reads it local), never a `tasks` one.
        let mut domains = job.origin_domains.clone();
        domains.extend(classify_prompt(message).domains);
        if let Some(task_id) = task_id {
            let task = self.store.get_task(task_id).await?;
            let open = task
                .as_ref()
                .is_some_and(|task| matches!(task.status, TaskStatus::Open | TaskStatus::InProgress));
            if !open {
                return Ok(Executed::summary("Not sent: the reminder is already done"));
            }
            domains.extend(task.map(|task| task.domain));
        }
        let domains: Vec<DomainTag> = domains.into_iter().collect();
        let origin = crate::os_tools::CallOrigin {
            trust: job.created_trust,
            domains: &domains,
            force_local_only: job.origin_local_only,
        };
        let Ok(domain) = crate::os_tools::storage_domain(DomainTag::Tasks, &origin) else {
            // Locked to this device with no `LocalOnly` domain to keep it there: not raised.
            return Ok(Executed::summary("Not sent: the reminder has no domain to keep it local"));
        };
        // Review S3: only a reminder the owner set skips quiet hours, the cap and the fatigue guard.
        let owners = job.created_trust == TrustTaint::TrustedUser;
        let rule_id = if owners {
            USER_REMINDER_RULE_ID
        } else {
            SCHEDULED_REMINDER_RULE_ID
        };
        let title: String = message.trim().chars().take(MAX_REMINDER_TITLE_CHARS).collect();
        let insight = ProactiveInsight {
            id: Uuid::new_v4(),
            // One per job and slot; a "run now" has a slot of its own.
            fingerprint: format!("{rule_id}:{}:{}", job.id, ctx.scheduled_for.timestamp()),
            title: if title.is_empty() {
                REMINDER_PUSH_TITLE.to_owned()
            } else {
                title
            },
            body: "A reminder you set.".to_owned(),
            redacted_summary: REMINDER_PUSH_TITLE.to_owned(),
            domain,
            trust: job.created_trust,
            severity: InsightSeverity::Info,
            acknowledged: false,
            created_at: ctx.started_at,
            snoozed_until: None,
            task_id,
            expires_at: None,
            resolution_reason: None,
        };
        self.store.insert_insight(&insight).await?;
        let prefs_disabled = matches!(
            crate::notifications::load_prefs(&self.store).await,
            Ok(prefs) if !prefs.enabled
        );
        if owners && !prefs_disabled {
            self.push_metadata_only(&insight, REMINDER_PUSH_TITLE, REMINDER_PUSH_BODY)
                .await;
            let spoken = if insight.title.eq_ignore_ascii_case("alarm") {
                "Your alarm is going off.".to_owned()
            } else {
                format!("Reminder: {}", insight.title)
            };
            self.satellites.announce_personal(&spoken);
        }
        let delivery = if prefs_disabled {
            DeliveryOutcome::SuppressedPrefs
        } else {
            DeliveryOutcome::Delivered
        };
        Ok(Executed::with_delivery("Reminder sent", Some(delivery)))
    }

    /// Issue #101: a saved prompt, answered strictly on this device. Nothing of it can reach a
    /// cloud model: the thread is created locked to this device (so the router forces the turn
    /// local and pins its messages), the target is `ForceLocal`, no tool is offered and outbound
    /// search is blocked, whatever `job.allow_cloud` or the privacy preset says.
    async fn run_prompt(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
        prompt: &str,
        domains: &[DomainTag],
    ) -> HeartbeatResult<Executed> {
        // Its own domains, its text's and (review B1) those of the turn that created it.
        let domains: Vec<DomainTag> = domains
            .iter()
            .copied()
            .chain(classify_prompt(prompt).domains)
            .chain(job.origin_domains.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let context = self.related_memories(prompt, &domains).await?;
        let thread = ChatThread {
            id: Uuid::new_v4(),
            title: job.name.clone(),
            taint_domains: BTreeSet::new(),
            trust: job.created_trust,
            locked_local: true,
            created_at: ctx.started_at,
            updated_at: ctx.started_at,
            archived_at: None,
            space_id: None,
        };
        let mut request = RouteRequest::new(
            thread.id,
            prompt,
            domains.iter().copied(),
            job.created_trust,
        );
        request.retrieved_memories = context;
        request.verified_cards = self.briefing_cards(prompt, &domains).await?;
        // Issue #109 (+ review B1 / SF1): scheduled local reports asking for weather also get the
        // configured weather card only when `background_allow_cloud` & `allow_cloud` permit it and
        // no weather card was already hydrated for this run (preventing double Open-Meteo fetches).
        let has_weather_card = request
            .verified_cards
            .iter()
            .any(|c| matches!(c.card, core_types::ResponseCard::Weather { .. }));
        if !has_weather_card
            && crate::weather::asks_for_weather(prompt)
            && request.verified_cards.len() < core_types::MAX_TURN_CARDS
        {
            let policy = self.router.policy().await;
            if let Some(card) = crate::weather::hydrate_morning_briefing_card(
                &self.weather,
                &self.store,
                &policy,
                job.allow_cloud && ctx.allow_cloud,
            )
            .await
            {
                request.verified_cards =
                    crate::web_images::with_web_card(&request.verified_cards, card);
            }
        }
        self.store.create_scheduled_thread(&thread, job.id).await?;
        request.priority = LocalPriority::Background;
        request.surface = core_types::TurnSurface::ScheduledBriefing;
        request.max_tokens = Some(MAX_TOKENS);
        request.target = RouteTarget::ForceLocal;
        request.public_search_blocked = true;
        self.run(request).await
    }

    /// Issue #101: one tool call of a schedule, through the MCP gate's scheduled entry point.
    async fn invoke_tool(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
        server_id: &str,
        tool_name: &str,
        arguments_json: &str,
    ) -> HeartbeatResult<Executed> {
        let invalid = |what: &str| HeartbeatError::InvalidSchedule(what.to_owned());
        if server_id == crate::schedule_tools::SCHEDULES_SERVER_ID {
            return Err(invalid("a schedule cannot change schedules"));
        }
        let arguments: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(arguments_json)
                .map_err(|_| invalid("the tool arguments are not a JSON object"))?;
        let domain = self
            .mcp
            .domain(server_id)
            .ok_or_else(|| invalid("the tool's server is not available"))?;
        let call = McpToolCall::new(server_id, tool_name, &arguments)
            .map_err(|err| HeartbeatError::InvalidSchedule(err.to_string()))?;
        // Review B1: the arguments came from the turn that created the schedule, so the call
        // carries that turn's domains and local lock, exactly as it would have in that turn.
        let mut call = TaintedContext::new(call, domain, job.created_trust)
            .with_domains(job.origin_domains.iter().copied());
        if job.origin_local_only {
            call = call.force_local();
        }
        // Review S2: a recurring schedule whose last call still waits for a tap queues no other.
        if let Some(waiting) = self.waiting_approval(job.id, ctx.started_at).await? {
            return Ok(Executed {
                output: JobExecutionOutput {
                    summary: Some(format!(
                        "{server_id}__{tool_name} is still waiting for an earlier approval"
                    )),
                    proposed_mutations: Vec::new(),
                    queued_approval_ids: vec![waiting],
                    delivery_outcome: Some(DeliveryOutcome::SkippedWaitingApproval),
                },
                thread_id: None,
            });
        }
        let policy = self.router.policy().await;
        let outcome = self
            .mcp
            .invoke_scheduled(call, &policy)
            .await
            .map_err(|err| HeartbeatError::InvalidSchedule(format!("the tool call failed: {err}")))?;
        match outcome {
            McpInvokeOutcome::Completed { output } => {
                if output.as_local_ref().is_error {
                    return Err(invalid("the tool reported an error"));
                }
                Ok(Executed::summary(format!("Ran {server_id}__{tool_name}")))
            }
            McpInvokeOutcome::ApprovalRequired { approval_id, .. } => {
                if let Err(err) = self.announce_approval(job, ctx, approval_id).await {
                    tracing::warn!(error = %err, job_id = %job.id, "a scheduled approval could not be announced");
                }
                Ok(Executed {
                    output: JobExecutionOutput {
                        summary: Some(format!("{server_id}__{tool_name} is waiting for approval")),
                        proposed_mutations: Vec::new(),
                        queued_approval_ids: vec![approval_id],
                        delivery_outcome: Some(DeliveryOutcome::QueuedApproval),
                    },
                    thread_id: None,
                })
            }
        }
    }

    /// Review S2: an approval queued by an earlier run of `job` that still waits (pending and not
    /// expired), if there is one.
    async fn waiting_approval(
        &self,
        job_id: Uuid,
        now: DateTime<Utc>,
    ) -> StoreResult<Option<Uuid>> {
        for run in self.store.list_job_runs(job_id, RECENT_RUNS_CHECKED).await? {
            for id in run.approval_ids {
                if let Some(approval) = self.store.get_approval(id).await? {
                    if approval.status == ApprovalStatus::Pending && approval.expires_at > now {
                        return Ok(Some(id));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Issue #101: pushes a copy of `insight` that carries only fixed text (`title`, `body`), so
    /// the push is metadata-only whichever way the privacy gate decides (a `CloudAllowed` domain
    /// would otherwise let the real title cross a non-loopback relay); and only while
    /// notifications are on (review S2). A failure is logged, never fatal.
    async fn push_metadata_only(&self, insight: &ProactiveInsight, title: &str, body: &str) {
        let Some(push) = self.push.as_deref() else {
            return;
        };
        match crate::notifications::load_prefs(&self.store).await {
            Ok(prefs) if prefs.enabled => {}
            Ok(_) => return,
            Err(err) => {
                tracing::warn!(error = %err, "the notification preferences could not be read; not pushed");
                return;
            }
        }
        let copy = ProactiveInsight {
            title: title.to_owned(),
            body: body.to_owned(),
            redacted_summary: title.to_owned(),
            ..insight.clone()
        };
        if let Err(err) = push.dispatch(&copy).await {
            tracing::warn!(error = %err, "a scheduler notification could not be pushed");
        }
    }

    /// Issue #101: a Pulse card (and a metadata-only push) for a scheduled call waiting for a tap.
    async fn announce_approval(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
        approval_id: Uuid,
    ) -> StoreResult<()> {
        let insight = ProactiveInsight {
            id: Uuid::new_v4(),
            fingerprint: format!("scheduled_approval:{}:{approval_id}", job.id),
            title: SCHEDULED_APPROVAL_TITLE.to_owned(),
            body: SCHEDULED_APPROVAL_BODY.to_owned(),
            redacted_summary: SCHEDULED_APPROVAL_TITLE.to_owned(),
            domain: DomainTag::Tasks,
            trust: job.created_trust,
            severity: InsightSeverity::Info,
            acknowledged: false,
            created_at: ctx.started_at,
            snoozed_until: None,
            task_id: None,
            expires_at: None,
            resolution_reason: None,
        };
        self.store.insert_insight(&insight).await?;
        self.push_metadata_only(&insight, SCHEDULED_APPROVAL_TITLE, SCHEDULED_APPROVAL_BODY)
            .await;
        Ok(())
    }

    /// Runs `job` once, now, outside its schedule (`POST /schedules/:id/run`). Like a scheduled
    /// run: the same executor, timeout and approval queue for proposed changes, and a `job_runs`
    /// row. The job's next scheduled run stays where it was. Returns the run and the thread with
    /// the answer, if there is one.
    pub async fn run_now(&self, job: &ScheduledJob) -> StoreResult<(JobRun, Option<Uuid>)> {
        let started_at = Utc::now();
        let ctx = JobExecutionContext {
            job_id: job.id,
            scheduled_for: started_at,
            started_at,
            allow_cloud: job.allow_cloud,
            mutating_actions_require_approval: job.mutating_actions_require_approval,
        };
        let timeout = StdDuration::from_secs(DEFAULT_RUN_TIMEOUT_SECS);
        let result = tokio::time::timeout(timeout, self.execute_job(job, &ctx)).await;
        let finished_at = Utc::now().max(started_at);
        let mut run = JobRun {
            id: Uuid::new_v4(),
            job_id: job.id,
            scheduled_for: started_at,
            started_at,
            finished_at,
            outcome: JobRunOutcome::Succeeded,
            summary: None,
            error: None,
            approval_ids: Vec::new(),
            delivery_outcome: None,
        };
        let mut thread_id = None;
        match result {
            Ok(Ok(executed)) => {
                thread_id = executed.thread_id;
                run.summary = executed.output.summary;
                // Issue #101: approvals the gate already queued (an `InvokeTool` that may not run
                // unattended).
                run.approval_ids = executed.output.queued_approval_ids;
                // Never executed here either: every proposed change waits for the user.
                for mutation in executed.output.proposed_mutations {
                    let ttl = match mutation.ttl_secs {
                        0 => RUN_NOW_APPROVAL_TTL_SECS,
                        ttl => ttl,
                    };
                    let approval = PendingApproval {
                        id: Uuid::new_v4(),
                        tool_name: mutation.tool_name,
                        server_name: mutation.server_name,
                        arguments_json: mutation.arguments_json,
                        human_diff: mutation.human_diff,
                        status: ApprovalStatus::Pending,
                        requested_at: finished_at,
                        decided_at: None,
                        expires_at: finished_at + safe_duration_from_u64(ttl),
                        provenance: None,
                    };
                    self.store.create_approval(&approval).await?;
                    run.approval_ids.push(approval.id);
                }
                if !run.approval_ids.is_empty() {
                    run.outcome = JobRunOutcome::ApprovalQueued;
                    run.delivery_outcome = Some(
                        executed
                            .output
                            .delivery_outcome
                            .unwrap_or(DeliveryOutcome::QueuedApproval),
                    );
                } else {
                    run.delivery_outcome = Some(
                        executed
                            .output
                            .delivery_outcome
                            .unwrap_or(DeliveryOutcome::Delivered),
                    );
                }
            }
            Ok(Err(err)) => {
                run.outcome = JobRunOutcome::Failed;
                run.error = Some(err.to_string());
                run.delivery_outcome = Some(DeliveryOutcome::Failed);
            }
            Err(_) => {
                run.outcome = JobRunOutcome::Failed;
                run.error = Some(format!(
                    "scheduled job executor timed out after {DEFAULT_RUN_TIMEOUT_SECS}s"
                ));
                run.delivery_outcome = Some(DeliveryOutcome::Failed);
            }
        }
        let consecutive_failures = if run.outcome == JobRunOutcome::Failed {
            None
        } else {
            Some(0)
        };
        // A job deleted while it ran gets no run: its runs went with it.
        if self
            .store
            .record_scheduled_job_outcome(
                job.id,
                finished_at,
                run.outcome.as_str(),
                consecutive_failures,
                finished_at,
            )
            .await?
        {
            self.store.record_job_run(&run).await?;
        }
        Ok((run, thread_id))
    }

    async fn recent_insights(&self, since: DateTime<Utc>) -> StoreResult<Vec<RetrievedContext>> {
        let filter = InsightFilter {
            unacknowledged_only: true,
            since: Some(since),
            limit: Some(MAX_CONTEXT_ITEMS),
            ..InsightFilter::default()
        };
        let insights = self.store.list_insights(&filter).await?;
        Ok(insights
            .into_iter()
            .map(|insight| RetrievedContext {
                content: format!("Insight: {}\n{}", insight.title, insight.body),
                domain: insight.domain,
                trust: insight.trust,
                source_ref: Some(insight.id.to_string()),
            })
            .collect())
    }

    async fn open_tasks(&self) -> StoreResult<Vec<RetrievedContext>> {
        let filter = TaskFilter {
            status: Some(TaskStatus::Open),
            limit: Some(MAX_CONTEXT_ITEMS),
            ..TaskFilter::default()
        };
        let tasks = self.store.list_tasks(&filter).await?;
        Ok(tasks
            .into_iter()
            .map(|task| RetrievedContext {
                content: match task.due_at {
                    Some(due) => format!("Open task, due {due}: {}", task.title),
                    None => format!("Open task: {}", task.title),
                },
                domain: task.domain,
                trust: task.trust,
                source_ref: Some(task.id.to_string()),
            })
            .collect())
    }

    async fn recent_memories(&self, since: DateTime<Utc>) -> StoreResult<Vec<RetrievedContext>> {
        let filter = MemoryFilter {
            since: Some(since),
            // Issue #55 (`ADR-033`): thread digests reach a model only as `<recent_continuity>`.
            exclude_source_ref_prefix: Some(THREAD_DISTILL_REF_PREFIX.to_owned()),
            limit: Some(MAX_CONTEXT_ITEMS),
            ..MemoryFilter::default()
        };
        let memories = self.store.list_memories(&filter).await?;
        Ok(memories
            .into_iter()
            .filter(|entry| !is_thread_digest(entry))
            .map(memory_context)
            .collect())
    }

    /// Memories from the domains the job is about.
    async fn related_memories(
        &self,
        prompt: &str,
        domains: &[DomainTag],
    ) -> StoreResult<Vec<RetrievedContext>> {
        let mut found = Vec::new();
        for domain in domains.iter().collect::<BTreeSet<_>>() {
            let filter = MemoryFilter {
                domain: Some(*domain),
                exclude_source_ref_prefix: Some(THREAD_DISTILL_REF_PREFIX.to_owned()),
                limit: Some(4),
                ..MemoryFilter::default()
            };
            let hits = self.store.search_memories_fts(prompt, &filter).await?;
            found.extend(
                hits.into_iter()
                    .filter(|hit| !is_thread_digest(&hit.entry))
                    .map(|hit| memory_context(hit.entry)),
            );
        }
        Ok(found)
    }

    async fn brief(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
        prompt: &str,
        context: Vec<RetrievedContext>,
    ) -> HeartbeatResult<Executed> {
        if context.is_empty() {
            return Ok(Executed::summary("Nothing to report"));
        }
        let request = self
            .request(job, ctx, prompt, &[DomainTag::Tasks], context)
            .await?;
        self.run(request).await
    }

    /// Prepares a turn in a new thread, where the user can read the answer and reply to it.
    async fn request(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
        prompt: &str,
        domains: &[DomainTag],
        context: Vec<RetrievedContext>,
    ) -> StoreResult<RouteRequest> {
        let may_use_cloud =
            job.allow_cloud && ctx.allow_cloud && self.has_cloud_budget().await?;
        let thread = ChatThread {
            id: Uuid::new_v4(),
            title: job.name.clone(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: ctx.started_at,
            updated_at: ctx.started_at,
            archived_at: None,
            space_id: None,
        };
        let mut request = RouteRequest::new(
            thread.id,
            prompt,
            domains.iter().copied(),
            TrustTaint::TrustedUser,
        );
        request.retrieved_memories = context;
        // Hydrate cards before creating the thread so a hydration error leaves no empty thread.
        request.verified_cards = self.briefing_cards(prompt, domains).await?;
        self.store.create_scheduled_thread(&thread, job.id).await?;
        request.priority = LocalPriority::Background;
        request.surface = core_types::TurnSurface::ScheduledBriefing;
        request.max_tokens = Some(MAX_TOKENS);
        request.target = if may_use_cloud {
            // The router still keeps it local if the policy forbids background cloud use.
            RouteTarget::Auto
        } else {
            RouteTarget::ForceLocal
        };
        Ok(request)
    }

    /// The `card.v1` cards of a briefing, as a chat turn about the same domains would get them.
    ///
    /// An explicit `public` job pulls in no personal records, so it gets no cards. The cards are
    /// built from a broad query (only "today" or "tomorrow" for the calendar window): the words of
    /// a briefing prompt ("concise", "covering", ...) would otherwise be taken for a filter and
    /// leave the cards empty. Their domains and trust are merged by the router before it decides
    /// where the turn may go. Issue #52: only the job's own domains get cards; its retrieved
    /// context taints the turn but never adds one.
    async fn briefing_cards(
        &self,
        prompt: &str,
        domains: &[DomainTag],
    ) -> StoreResult<Vec<core_types::HydratedCard>> {
        let public_only = !domains.is_empty() && domains.iter().all(|d| *d == DomainTag::Public);
        if public_only {
            return Ok(Vec::new());
        }
        let sources = CardSources {
            store: &self.store,
            connectors: &self.connectors,
            google: &self.google,
            hue: Some(&self.hue),
            spotify: Some(&self.spotify),
        };
        let domains: BTreeSet<DomainTag> = domains.iter().copied().collect();
        hydrate_cards(sources, briefing_card_query(prompt), &domains)
            .await
            // `ApiError::internal` has logged what went wrong. The briefing fails rather than run
            // without the cards it was set up for.
            .map_err(|_| {
                core_store::StoreError::InvalidData("briefing cards could not be built".into())
            })
    }

    /// Whether this month's cloud spending left some of the budget. Issue #63a: the same figure
    /// as the paid fallback's gate (the usage ledger, plus the audit trail from before it, plus
    /// paid answers still streaming). Fails closed: an unreadable figure is an error.
    async fn has_cloud_budget(&self) -> StoreResult<bool> {
        let Some(cloud) = self.router.cloud_info() else {
            return Ok(false);
        };
        if cloud.input_cost_per_million_usd == 0.0 && cloud.output_cost_per_million_usd == 0.0 {
            return Ok(true);
        }
        let spent = self.router.spent_this_month().await.map_err(|err| {
            tracing::warn!(error = %err, "this month's cloud spending cannot be read");
            core_store::StoreError::InvalidData("cloud spending cannot be read".into())
        })?;
        Ok(spent < self.router.policy().await.monthly_cloud_budget_usd)
    }

    async fn run(&self, request: RouteRequest) -> HeartbeatResult<Executed> {
        let (mut answer, calls, decision, stored) = match self.turn(request.clone()).await {
            Ok(turn) => turn,
            Err(err) => {
                // Issue #101b review (B2): remove the newly created empty scheduled thread when
                // inference fails before storing an assistant reply (e.g. Ollama stopped).
                let _ = self.store.delete_thread(request.thread_id).await;
                let _ = self
                    .store
                    .delete_memory(core_heartbeat::thread_digest_id(request.thread_id))
                    .await;
                return Err(err.into());
            }
        };
        let mut results = Vec::new();
        let mut proposed_mutations = Vec::new();
        let policy = self.router.policy().await;
        for call in tools::requested_calls(&calls, &request.tools) {
            let outcome: McpResult<()> = async {
                let call = call?;
                let is_read_only = self.mcp.tools().iter().any(|tool| {
                    tool.server_id == call.server_id()
                        && tool.name == call.tool_name()
                        && tool.effect == EffectClass::ReadOnly
                });
                if self.mcp.refuses_unattended(call.server_id(), call.tool_name()) {
                    return Err(core_mcp::McpError::UnattendedRefused);
                }
                if !is_read_only {
                    proposed_mutations.push(ProposedMutation {
                        tool_name: call.tool_name().to_owned(),
                        server_name: call.server_id().to_owned(),
                        arguments_json: call.arguments_json().to_owned(),
                        // `execute_approved` refuses an approval that shows anything else.
                        human_diff: self.mcp.approval_text(&call)?,
                        ttl_secs: 0,
                    });
                    return Ok(());
                }
                let gate = GateContext {
                    policy: &policy,
                    consent: None,
                    is_unattended: true,
                };
                let tainted = tainted_call(call.clone(), &decision);
                if let McpInvokeOutcome::Completed { output } =
                    self.mcp.invoke(tainted, gate).await?
                {
                    results.push((call, output));
                }
                Ok(())
            }
            .await;
            if let Err(err) = outcome {
                answer.push_str(&format!("\n[A tool could not be used: {err}]"));
            }
        }
        if !results.is_empty() {
            let next = tools::follow_up(&self.mcp, &request, decision.prompt_time, results);
            let (more, _, _, _) = self.turn(next).await?;
            answer.push('\n');
            answer.push_str(&more);
        }
        let delivery_outcome = if proposed_mutations.is_empty() {
            DeliveryOutcome::Delivered
        } else {
            DeliveryOutcome::QueuedApproval
        };
        let summary: String = answer.trim().chars().take(MAX_SUMMARY_CHARS).collect();
        Ok(Executed {
            output: JobExecutionOutput {
                summary: (!summary.is_empty()).then_some(summary),
                proposed_mutations,
                queued_approval_ids: Vec::new(),
                delivery_outcome: Some(delivery_outcome),
            },
            thread_id: stored.then_some(request.thread_id),
        })
    }

    async fn turn(
        &self,
        mut request: RouteRequest,
    ) -> Result<(String, Vec<ToolCallDelta>, RoutingDecision, bool), RouterError> {
        let mut stream = match self.router.route_stream(request.clone()).await {
            // Nobody is there to ask.
            Err(RouterError::ConsentRequired { .. }) => {
                request.target = RouteTarget::ForceLocal;
                self.router.route_stream(request).await?
            }
            other => other?,
        };
        while let Some(chunk) = stream.next_chunk().await {
            if matches!(chunk?, StreamChunk::Done) {
                break;
            }
        }
        // Issue #63a: the job's model call goes into the usage ledger (`background` surface).
        stream.settle_usage().await;
        let answer = stream.accumulated_text().to_owned();
        // Cards with an empty answer are the briefing, as in a chat turn (Issue #17a).
        let stored = !answer.is_empty() || !stream.cards().is_empty();
        if stored {
            stream.persist_turn().await?;
        }
        let calls = stream.accumulated_tool_calls().to_vec();
        Ok((answer, calls, stream.decision.clone(), stored))
    }
}

/// What kind of briefing `action` is, as an announcement names it. `None` for jobs that are not
/// briefings. The schedule's own name is never used: the user may have put anything in it.
fn briefing_kind(action: &JobAction) -> Option<&'static str> {
    match action {
        JobAction::MorningBriefing => Some("morning briefing"),
        JobAction::WeeklyReview => Some("weekly review"),
        JobAction::CustomPrompt { .. } => Some("scheduled briefing"),
        JobAction::RunPrompt { .. } => Some("scheduled report"),
        JobAction::HeartbeatSweep
        | JobAction::ConsolidateMemories
        | JobAction::Notify { .. }
        | JobAction::InvokeTool { .. } => None,
    }
}

/// Announces that `job`, a briefing, stored an answer at `now`: one `ProactiveInsight` per
/// schedule and day (`InsightStore::check_and_record_fingerprint`), shown in Pulse, and one push
/// through `push`'s privacy gate. Title, body and redacted summary are fixed text naming only the
/// kind of briefing, so the push is metadata-only whichever way the gate decides. Returns the new
/// insight, or `None` for a job that is no briefing or was announced already today.
pub(crate) async fn announce_briefing(
    insights: &dyn InsightStore,
    push: Option<&PushDispatcher>,
    job: &ScheduledJob,
    now: DateTime<Utc>,
) -> StoreResult<Option<ProactiveInsight>> {
    let Some(kind) = briefing_kind(&job.action) else {
        return Ok(None);
    };
    let fingerprint = format!("briefing_ready:{}:{}", job.id, now.format("%Y-%m-%d"));
    let cooldown = Duration::hours(BRIEFING_READY_COOLDOWN_HOURS);
    if !insights
        .check_and_record_fingerprint(&fingerprint, now, cooldown)
        .await?
    {
        return Ok(None);
    }
    let expires_at = match &job.action {
        JobAction::MorningBriefing
        | JobAction::CustomPrompt { .. }
        | JobAction::RunPrompt { .. } => Some(now + Duration::hours(24)),
        JobAction::WeeklyReview => Some(now + Duration::days(7)),
        JobAction::HeartbeatSweep
        | JobAction::ConsolidateMemories
        | JobAction::Notify { .. }
        | JobAction::InvokeTool { .. } => None,
    };
    let title = format!("Your {kind} is ready");
    let insight = ProactiveInsight {
        id: Uuid::new_v4(),
        fingerprint,
        body: "Open its thread in Chat to read it.".to_owned(),
        redacted_summary: title.clone(),
        title,
        domain: DomainTag::Tasks,
        trust: TrustTaint::TrustedUser,
        severity: InsightSeverity::Info,
        acknowledged: false,
        created_at: now,
        snoozed_until: None,
        task_id: None,
        expires_at,
        resolution_reason: None,
    };
    insights.insert_insight(&insight).await?;
    if let Some(push) = push {
        if let Err(err) = push.dispatch(&insight).await {
            tracing::warn!(error = %err, "the briefing announcement could not be pushed");
        }
    }
    Ok(Some(insight))
}

/// The query a briefing's cards are built from: no filter words, only the calendar window the
/// prompt asks about. A possessive ("today's calendar") names the window too.
fn briefing_card_query(prompt: &str) -> &'static str {
    let words = prompt.replace(['\'', '\u{2019}'], " ");
    match CalendarWindow::of(&words) {
        CalendarWindow::Today => "today",
        CalendarWindow::Tomorrow => "tomorrow",
        CalendarWindow::ThisWeekend => "this weekend",
        CalendarWindow::Week => "",
        CalendarWindow::NextWeek => "next week",
        CalendarWindow::ThisMonth => "this month",
        CalendarWindow::NextMonth => "next month",
        CalendarWindow::LastMonth => "last month",
    }
}

/// `POST /schedules/:id/run`: runs a schedule once, now, and answers `{ run, thread_id }`, the
/// thread being where the answer was stored (`null` if there is none). `404` for an unknown id.
pub async fn run_now(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    let guard = {
        let mut set = state
            .jobs
            .running
            .lock()
            .map_err(|_| ApiError::internal("schedule runner lock poisoned"))?;
        if !set.insert(id) {
            return Err(ApiError::new(
                axum::http::StatusCode::CONFLICT,
                "already_running",
                "This schedule is already running.",
            ));
        }
        RunningGuard {
            running: Arc::clone(&state.jobs.running),
            id,
        }
    };
    to_completion(async move {
        let _guard = guard;
        let job = state
            .store
            .get_scheduled_job(id)
            .await?
            .ok_or_else(|| ApiError::not_found("schedule"))?;
        let (run, thread_id) = state.jobs.run_now(&job).await?;
        let detail = json!({
            "schedule_id": id,
            "run_id": run.id,
            "run_outcome": run.outcome.as_str(),
            "delivery_outcome": run.delivery_outcome,
        });
        let event = audit_event(actor, "schedule", "run_now", detail);
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({ "run": run, "thread_id": thread_id })))
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use axum::{http::HeaderMap, routing::post, Router};
    use core_heartbeat::NtfyConfig;
    use core_store::StoreKey;
    use core_types::{DomainPolicy, MisfirePolicy, PrivacyPolicy, TriggerSpec, APP_NAME};

    use super::*;

    /// Text the user put into a schedule, which no announcement may carry.
    const PRIVATE_NAME: &str = "Biopsy results prep";
    const PRIVATE_PROMPT: &str = "Summarize the oncologist emails about my biopsy";

    fn briefing_job(action: JobAction) -> ScheduledJob {
        let now = Utc::now();
        ScheduledJob {
            id: Uuid::new_v4(),
            name: PRIVATE_NAME.to_owned(),
            trigger: TriggerSpec::Interval { every_secs: 3600 },
            misfire_policy: MisfirePolicy::default(),
            action,
            status: core_types::JobStatus::default(),
            allow_cloud: false,
            mutating_actions_require_approval: true,
            created_trust: TrustTaint::TrustedUser,
            origin_domains: BTreeSet::new(),
            origin_local_only: false,
            created_at: now,
            updated_at: now,
        }
    }

    fn custom_prompt() -> JobAction {
        JobAction::CustomPrompt {
            prompt: PRIVATE_PROMPT.to_owned(),
            domains: vec![DomainTag::Health, DomainTag::Email],
        }
    }

    type Pushed = Arc<StdMutex<Vec<(String, String)>>>;

    /// A loopback `ntfy` that records each push's `Title` header and body.
    async fn mock_ntfy() -> (String, Pushed) {
        let pushed: Pushed = Arc::default();
        let sink = Arc::clone(&pushed);
        let app = Router::new().route(
            "/:topic",
            post(move |headers: HeaderMap, body: String| {
                let sink = Arc::clone(&sink);
                async move {
                    let title = headers
                        .get("Title")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    sink.lock().expect("lock").push((title, body));
                    "ok"
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });
        (format!("http://{addr}"), pushed)
    }

    async fn dispatcher(store: &Arc<SqliteStore>, policy: PrivacyPolicy) -> (PushDispatcher, Pushed) {
        let (url, pushed) = mock_ntfy().await;
        let push = PushDispatcher::new(
            NtfyConfig::new(url, "briefings"),
            Arc::new(tokio::sync::RwLock::new(policy)),
            Arc::clone(store) as _,
        )
        .expect("dispatcher");
        (push, pushed)
    }

    fn store() -> Arc<SqliteStore> {
        Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([3; 32])).expect("store"))
    }

    /// Issue #31: a finished briefing is announced once per schedule and day in Pulse, and the
    /// push carries nothing but the kind of briefing, whichever way the privacy gate decides.
    #[tokio::test]
    async fn a_finished_briefing_is_announced_once_and_metadata_only() {
        let mut open = PrivacyPolicy::default();
        open.set_policy(DomainTag::Tasks, DomainPolicy::CloudAllowed);
        open.background_allow_cloud = true;
        for policy in [PrivacyPolicy::default(), open] {
            let store = store();
            let (push, pushed) = dispatcher(&store, policy).await;
            let job = briefing_job(custom_prompt());
            let now = DateTime::parse_from_rfc3339("2026-06-15T12:00:00Z")
                .expect("fixed noon timestamp")
                .with_timezone(&Utc);

            let first = announce_briefing(&*store, Some(&push), &job, now)
                .await
                .expect("announce")
                .expect("first run is announced");
            assert_eq!(first.title, "Your scheduled briefing is ready");
            assert!(first.fingerprint.starts_with("briefing_ready:"));
            let again = announce_briefing(&*store, Some(&push), &job, now + Duration::hours(2))
                .await
                .expect("announce again");
            assert!(again.is_none(), "a second run the same day is deduplicated");

            let pulse = store
                .list_insights(&InsightFilter {
                    unacknowledged_only: true,
                    ..InsightFilter::default()
                })
                .await
                .expect("insights");
            assert_eq!(pulse.len(), 1);
            assert_eq!(pulse[0].id, first.id);

            let pushed = pushed.lock().expect("lock").clone();
            assert_eq!(pushed.len(), 1, "one push for one announcement");
            let (title, body) = &pushed[0];
            let sent = format!("{title}\n{body}");
            for secret in [PRIVATE_NAME, PRIVATE_PROMPT, "biopsy", "oncologist"] {
                assert!(!sent.contains(secret), "{secret:?} leaked: {sent}");
            }
            assert!(
                sent.contains("scheduled briefing is ready"),
                "the push says what is ready: {sent}"
            );
            assert!(title == APP_NAME || title == "Your scheduled briefing is ready", "{title}");
        }
    }

    /// Other kinds of briefing are named by kind; maintenance jobs are never announced.
    #[tokio::test]
    async fn only_briefings_are_announced() {
        let store = store();
        let now = Utc::now();
        let morning = announce_briefing(&*store, None, &briefing_job(JobAction::MorningBriefing), now)
            .await
            .expect("announce")
            .expect("morning");
        assert_eq!(morning.title, "Your morning briefing is ready");
        for action in [JobAction::HeartbeatSweep, JobAction::ConsolidateMemories] {
            let none = announce_briefing(&*store, None, &briefing_job(action), now)
                .await
                .expect("announce");
            assert!(none.is_none());
        }
    }

    /// Issue #31: the slugs `core-connectors` writes are the ones the consolidator recognizes as
    /// `card.v1` rows, and after a consolidation pass the email and calendar cards still show
    /// those rows while no memory dump was made of them.
    #[tokio::test]
    async fn consolidated_connector_rows_stay_on_their_cards_without_memory_dumps() {
        use core_connectors::{google_cursor_slug, spotify::spotify_cursor_slug, GoogleService};
        use core_heartbeat::{is_card_served_capture, ConsolidatorConfig};
        use core_store::RawCaptureStore;
        use core_types::{RawCapture, ResponseCard};

        let now = Utc::now();
        let capture = |source: String, domain: DomainTag, content: &str, minutes: i64| RawCapture {
            id: Uuid::new_v4(),
            source,
            content: content.to_owned(),
            domain,
            trust: TrustTaint::UntrustedExternal,
            metadata_json: None,
            captured_at: now - Duration::minutes(minutes),
            expires_at: now + Duration::days(7),
            consolidated: false,
        };
        let rows = [
            capture(google_cursor_slug("me@example.com", GoogleService::Gmail), DomainTag::Email, "Subject: Lease renewal\nFrom: a\n\nBody", 5),
            capture("imap:work".to_owned(), DomainTag::Email, "Subject: Quarterly numbers\nFrom: b\n\nBody", 6),
            capture(google_cursor_slug("me@example.com", GoogleService::Calendar), DomainTag::Calendar, "Dentist", 7),
            capture(spotify_cursor_slug("me"), DomainTag::Media, "Played", 8),
            capture(google_cursor_slug("me@example.com", GoogleService::Health), DomainTag::Health, "Run", 9),
        ];
        for row in &rows {
            assert!(is_card_served_capture(row), "{}", row.source);
        }

        let store = store();
        for row in &rows {
            store.insert_raw_capture(row).await.expect("insert");
        }
        let consolidator =
            Consolidator::with_store(Arc::clone(&store), ConsolidatorConfig::default());
        let report = consolidator.consolidate_once().await.expect("consolidate");
        assert_eq!(report.card_served_captures, rows.len());
        assert!(report.memories_created.is_empty(), "{report:?}");
        let memories = store
            .list_memories(&MemoryFilter::default())
            .await
            .expect("memories");
        assert!(memories.is_empty(), "no dump rows: {memories:?}");

        // Issue #115a: backfill migrates legacy raw captures (including consolidated ones) into the
        // first-class encrypted `emails` table that `build_card` reads directly.
        store
            .backfill_email_and_calendar_from_raw_captures()
            .await
            .expect("backfill");

        let (card, _) = crate::cards::build_card(&store, DomainTag::Email, "", now)
            .await
            .expect("email card");
        let ResponseCard::Email { messages, .. } = card else {
            panic!("not an email card");
        };
        let subjects: Vec<&str> = messages.iter().map(|m| m.subject.as_str()).collect();
        assert_eq!(subjects, ["Lease renewal", "Quarterly numbers"]);
    }

    /// The words of a briefing prompt never become a filter for its cards.
    #[test]
    fn briefing_card_query_keeps_only_the_calendar_window() {
        let morning = "Give me a concise morning briefing covering today's calendar, \
                       open/overdue tasks, and recent emails.";
        let evening = "Give me a concise evening recap covering today's spending/balances, \
                       completed or overdue tasks, and tomorrow's calendar.";
        assert_eq!(briefing_card_query(morning), "today");
        assert_eq!(briefing_card_query(evening), "tomorrow");
        assert_eq!(briefing_card_query("Summarize my week"), "");
        for query in ["today", "tomorrow", ""] {
            assert!(crate::cards::filter_tokens(query).is_empty(), "{query}");
        }
    }
}
