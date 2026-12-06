//! What scheduled jobs do when they are due, or when the user runs one now (Issue #22).
//!
//! A briefing (`MorningBriefing`, `WeeklyReview`, `CustomPrompt`) gets the deterministic
//! `card.v1` cards of its card domains, exactly as a chat turn would. They are stored with the
//! answer, so the briefing thread shows them in Chat, and the router merges their domains and
//! trust into the turn before it decides where the turn may go: a `LocalOnly` or
//! `AskBeforeCloud` card keeps the briefing local, and nobody is asked in the background.

use std::{
    collections::{BTreeSet, HashSet},
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use async_trait::async_trait;
use axum::{extract::State, response::IntoResponse, Json};
use chrono::{DateTime, Datelike, Duration, NaiveTime, Utc};
use core_heartbeat::{
    safe_duration_from_u64, Consolidator, HeartbeatEngine, HeartbeatResult, JobExecutionContext,
    JobExecutionOutput, JobExecutor, ProposedMutation, DEFAULT_RUN_TIMEOUT_SECS,
};
use core_mcp::{EffectClass, GateContext, McpHost, McpInvokeOutcome, McpResult, McpServerLocality};
use core_router::{
    LocalPriority, ModelRouter, RetrievedContext, RouteRequest, RouteTarget, RouterError,
    RoutingDecision, StreamChunk, ToolCallDelta,
};
use core_store::{
    ApprovalStore, AuditFilter, AuditStore, InsightFilter, InsightStore, MemoryFilter, MemoryStore,
    ScheduledJobStore, SqliteStore, StoreResult, TaskFilter, TaskStore, ThreadStore,
};
use core_types::{
    ApprovalStatus, ChatThread, DomainTag, JobAction, JobRun, JobRunOutcome, PendingApproval,
    ScheduledJob, TaskStatus, TrustTaint,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    auth::Actor,
    cards::{hydrate_cards, CalendarWindow, CardSources},
    chat::{memory_context, tainted_call},
    connectors::ConnectorSupervisor,
    error::{ApiError, ApiPath},
    records::audit_event,
    to_completion, tools, AppState, GoogleOAuth,
};

const MAX_CONTEXT_ITEMS: usize = 20;
const MAX_SUMMARY_CHARS: usize = 4000;
/// Also what the router assumes when it estimates the price of an answer.
const MAX_TOKENS: u32 = 1024;
/// How long an approval proposed by a run started on demand stays open, as for scheduled runs.
const RUN_NOW_APPROVAL_TTL_SECS: u64 = 3600;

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
        Self {
            output: JobExecutionOutput {
                summary: Some(summary.into()),
                proposed_mutations: Vec::new(),
            },
            thread_id: None,
        }
    }
}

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
    async fn execute_job(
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
                let prompt = "Write my morning briefing from the tasks and insights provided: \
                              what needs attention today, most important first. Be brief.";
                return self.brief(job, ctx, prompt, context).await;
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
                }
                return self.run(request).await;
            }
        };
        Ok(Executed::summary(summary))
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
        };
        let mut thread_id = None;
        match result {
            Ok(Ok(executed)) => {
                thread_id = executed.thread_id;
                run.summary = executed.output.summary;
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
                }
            }
            Ok(Err(err)) => {
                run.outcome = JobRunOutcome::Failed;
                run.error = Some(err.to_string());
            }
            Err(_) => {
                run.outcome = JobRunOutcome::Failed;
                run.error = Some(format!(
                    "scheduled job executor timed out after {DEFAULT_RUN_TIMEOUT_SECS}s"
                ));
            }
        }
        // A job deleted while it ran gets no run: its runs went with it.
        if self
            .store
            .record_scheduled_job_outcome(job.id, finished_at, run.outcome.as_str(), finished_at)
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
            limit: Some(MAX_CONTEXT_ITEMS),
            ..MemoryFilter::default()
        };
        let memories = self.store.list_memories(&filter).await?;
        Ok(memories.into_iter().map(memory_context).collect())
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
                limit: Some(4),
                ..MemoryFilter::default()
            };
            let hits = self.store.search_memories_fts(prompt, &filter).await?;
            found.extend(hits.into_iter().map(|hit| memory_context(hit.entry)));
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
            job.allow_cloud && ctx.allow_cloud && self.has_cloud_budget(ctx.started_at).await?;
        let thread = ChatThread {
            id: Uuid::new_v4(),
            title: job.name.clone(),
            taint_domains: BTreeSet::new(),
            trust: TrustTaint::TrustedUser,
            locked_local: false,
            created_at: ctx.started_at,
            updated_at: ctx.started_at,
            archived_at: None,
        };
        let mut request = RouteRequest::new(
            thread.id,
            prompt,
            domains.iter().copied(),
            TrustTaint::TrustedUser,
        );
        request.retrieved_memories = context;
        // Hydrate cards before creating the thread so a hydration error leaves no empty thread.
        request.verified_cards = self.briefing_cards(prompt, domains, &request).await?;
        self.store.create_thread(&thread).await?;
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
    /// where the turn may go.
    async fn briefing_cards(
        &self,
        prompt: &str,
        domains: &[DomainTag],
        request: &RouteRequest,
    ) -> StoreResult<Vec<core_types::HydratedCard>> {
        let public_only = !domains.is_empty() && domains.iter().all(|d| *d == DomainTag::Public);
        if public_only {
            return Ok(Vec::new());
        }
        let sources = CardSources {
            store: &self.store,
            connectors: &self.connectors,
            google: &self.google,
            hue: None,
            spotify: None,
        };
        let domains: BTreeSet<DomainTag> = domains.iter().copied().collect();
        hydrate_cards(
            sources,
            briefing_card_query(prompt),
            &domains,
            &request.retrieved_memories,
        )
        .await
        // `ApiError::internal` has logged what went wrong. The briefing fails rather than run
        // without the cards it was set up for.
        .map_err(|_| {
            core_store::StoreError::InvalidData("briefing cards could not be built".into())
        })
    }

    /// Whether this month's cloud turns, by the router's estimates, left some of the budget.
    async fn has_cloud_budget(&self, now: DateTime<Utc>) -> StoreResult<bool> {
        let Some(cloud) = self.router.cloud_info() else {
            return Ok(false);
        };
        if cloud.input_cost_per_million_usd == 0.0 && cloud.output_cost_per_million_usd == 0.0 {
            return Ok(true);
        }
        let month = now.date_naive().with_day(1).unwrap_or(now.date_naive());
        let filter = AuditFilter {
            event_type: Some("router_decision".to_owned()),
            since: Some(month.and_time(NaiveTime::MIN).and_utc()),
            ..AuditFilter::default()
        };
        let events = self.store.query_audit_events(&filter).await?;
        let spent: f64 = events
            .iter()
            .filter(|event| core_router::SPENDING_OUTCOMES.contains(&event.outcome.as_str()))
            .filter_map(|event| serde_json::from_str::<Value>(&event.detail_json).ok())
            .filter_map(|detail| detail["est_cost_usd"].as_f64())
            .sum();
        Ok(spent < self.router.policy().await.monthly_cloud_budget_usd)
    }

    async fn run(&self, request: RouteRequest) -> HeartbeatResult<Executed> {
        let (mut answer, calls, decision, stored) = self.turn(request.clone()).await?;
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
            let next = tools::follow_up(&self.mcp, &request, results);
            let (more, _, _, _) = self.turn(next).await?;
            answer.push('\n');
            answer.push_str(&more);
        }
        let summary: String = answer.trim().chars().take(MAX_SUMMARY_CHARS).collect();
        Ok(Executed {
            output: JobExecutionOutput {
                summary: (!summary.is_empty()).then_some(summary),
                proposed_mutations,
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
        let answer = stream.accumulated_text().to_owned();
        // Cards with an empty answer are the briefing, as in a chat turn (Issue #17a).
        let stored = !answer.is_empty() || !stream.cards().is_empty();
        if stored {
            stream.persist_turn().await?;
        }
        let calls = stream.accumulated_tool_calls().to_vec();
        Ok((answer, calls, stream.decision, stored))
    }
}

/// The query a briefing's cards are built from: no filter words, only the calendar window the
/// prompt asks about. A possessive ("today's calendar") names the window too.
fn briefing_card_query(prompt: &str) -> &'static str {
    let words = prompt.replace(['\'', '\u{2019}'], " ");
    match CalendarWindow::of(&words) {
        CalendarWindow::Today => "today",
        CalendarWindow::Tomorrow => "tomorrow",
        CalendarWindow::Week => "",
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
        });
        let event = audit_event(actor, "schedule", "run_now", detail);
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({ "run": run, "thread_id": thread_id })))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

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
