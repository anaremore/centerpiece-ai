//! What scheduled jobs do when they are due.

use std::{collections::BTreeSet, sync::Arc};

use async_trait::async_trait;
use chrono::{DateTime, Datelike, Duration, NaiveTime, Utc};
use core_heartbeat::{
    Consolidator, HeartbeatEngine, HeartbeatResult, JobExecutionContext, JobExecutionOutput,
    JobExecutor, ProposedMutation,
};
use core_mcp::{EffectClass, GateContext, McpHost, McpInvokeOutcome, McpResult, McpServerLocality};
use core_router::{
    LocalPriority, ModelRouter, RetrievedContext, RouteRequest, RouteTarget, RouterError,
    RoutingDecision, StreamChunk, ToolCallDelta,
};
use core_store::{
    AuditFilter, AuditStore, InsightFilter, InsightStore, MemoryFilter, MemoryStore, SqliteStore,
    StoreResult, TaskFilter, TaskStore, ThreadStore,
};
use core_types::{ChatThread, DomainTag, JobAction, ScheduledJob, TaskStatus, TrustTaint};
use serde_json::Value;
use uuid::Uuid;

use crate::{
    chat::{memory_context, tainted_call},
    tools,
};

const MAX_CONTEXT_ITEMS: usize = 20;
const MAX_SUMMARY_CHARS: usize = 4000;
/// Also what the router assumes when it estimates the price of an answer.
const MAX_TOKENS: u32 = 1024;

/// Carries out job actions. Nobody is watching, so it never changes anything through a tool. It
/// proposes such calls, and the scheduler puts them into the approval queue.
pub struct JobRunner {
    pub store: Arc<SqliteStore>,
    pub router: Arc<ModelRouter>,
    pub mcp: McpHost,
    pub heartbeat: Arc<HeartbeatEngine>,
    pub consolidator: Arc<Consolidator>,
}

#[async_trait]
impl JobExecutor for JobRunner {
    async fn execute(
        &self,
        job: &ScheduledJob,
        ctx: &JobExecutionContext,
    ) -> HeartbeatResult<JobExecutionOutput> {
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
        Ok(JobExecutionOutput {
            summary: Some(summary),
            proposed_mutations: Vec::new(),
        })
    }
}

impl JobRunner {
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
    ) -> HeartbeatResult<JobExecutionOutput> {
        if context.is_empty() {
            return Ok(JobExecutionOutput {
                summary: Some("Nothing to report".to_owned()),
                proposed_mutations: Vec::new(),
            });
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
        self.store.create_thread(&thread).await?;
        let mut request = RouteRequest::new(
            thread.id,
            prompt,
            domains.iter().copied(),
            TrustTaint::TrustedUser,
        );
        request.retrieved_memories = context;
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

    async fn run(&self, request: RouteRequest) -> HeartbeatResult<JobExecutionOutput> {
        let (mut answer, calls, decision) = self.turn(request.clone()).await?;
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
            let (more, _, _) = self.turn(next).await?;
            answer.push('\n');
            answer.push_str(&more);
        }
        let summary: String = answer.trim().chars().take(MAX_SUMMARY_CHARS).collect();
        Ok(JobExecutionOutput {
            summary: (!summary.is_empty()).then_some(summary),
            proposed_mutations,
        })
    }

    async fn turn(
        &self,
        mut request: RouteRequest,
    ) -> Result<(String, Vec<ToolCallDelta>, RoutingDecision), RouterError> {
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
        if !answer.is_empty() {
            stream.persist_turn().await?;
        }
        let calls = stream.accumulated_tool_calls().to_vec();
        Ok((answer, calls, stream.decision))
    }
}
