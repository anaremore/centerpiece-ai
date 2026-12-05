use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_router::{
    Clock, LocalPriority, ModelRouter, RetrievedContext, RouteRequest, RouteTarget, SystemClock,
};
use core_store::{
    AuditStore, MemoryStore, ProfileStore, RawCaptureFilter, RawCaptureStore, TaskStore,
    ThreadStore,
};
use core_types::{
    extract_profile_candidates, AuditEvent, ChatThread, DomainTag, MemoryEntry, RawCapture,
    TaskItem, TaskStatus, TrustTaint, TrustedProposalSource, SLUG,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::HeartbeatResult;

/// Derives a deterministic RFC 4122 v5-shaped UUID from a SHA-256 digest of `parts`.
fn deterministic_uuid(namespace: &[u8], parts: &[&[u8]]) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(namespace);
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set version 5 (name-based) and RFC 4122 variant bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// Computes a deterministic `MemoryEntry::id` from `(domain, sorted capture IDs)`
/// so retrying a consolidation batch after partial failure upserts idempotently.
#[must_use]
pub fn deterministic_memory_id(domain: DomainTag, capture_ids: &[Uuid]) -> Uuid {
    let mut sorted = capture_ids.to_vec();
    sorted.sort();
    let mut hasher = Sha256::new();
    hasher.update(b"core-heartbeat:memory:v1\0");
    hasher.update(domain.as_str().as_bytes());
    hasher.update(b"\0");
    for id in &sorted {
        hasher.update(id.as_bytes());
    }
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// Computes a deterministic `TaskItem::id` from `(capture_id, phrase_index, phrase)`
/// so retrying a consolidation pass upserts idempotently with zero duplicate tasks.
#[must_use]
pub fn deterministic_task_id(capture_id: Uuid, phrase_index: usize, phrase: &str) -> Uuid {
    let idx_bytes = (phrase_index as u64).to_be_bytes();
    deterministic_uuid(
        b"core-heartbeat:task:v1\0",
        &[capture_id.as_bytes(), &idx_bytes, phrase.as_bytes()],
    )
}

/// Configuration for Stage-3 local-only memory consolidation (`raw_captures` -> `memories` + `tasks`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolidatorConfig {
    /// Maximum number of unconsolidated `raw_captures` loaded per pass (default `100`).
    pub max_batch_size: usize,
    /// When `true` and a `ModelRouter` is configured, uses local-only LLM triage
    /// (`RouteTarget::ForceLocal`, `LocalPriority::Background`) to distill domain batches.
    /// Defaults to `false` (zero LLM tokens spent; deterministic rule-based extraction).
    pub enable_local_llm_triage: bool,
    /// When `false` (default, fail-closed), `UntrustedExternal` captures NEVER auto-create tasks.
    /// When `true`, extracted tasks from untrusted captures are strictly tagged
    /// `TrustTaint::UntrustedExternal` with explicit untrusted provenance notes (never `TrustedUser`).
    pub allow_untrusted_task_creation: bool,
}

impl Default for ConsolidatorConfig {
    fn default() -> Self {
        Self {
            max_batch_size: 100,
            enable_local_llm_triage: false,
            allow_untrusted_task_creation: false,
        }
    }
}

/// Summary returned by `Consolidator::consolidate_once()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolidationReport {
    pub run_at: DateTime<Utc>,
    pub expired_purged: u64,
    pub captures_processed: usize,
    pub captures_marked_consolidated: u64,
    pub memories_created: Vec<Uuid>,
    pub tasks_created: Vec<Uuid>,
    pub skipped_untrusted_tasks: usize,
    pub llm_triage_used: usize,
    /// Profile proposals (Issue #12d) created from `TrustedUser` batches only.
    pub proposals_created: Vec<Uuid>,
}

/// Optional local-only LLM triage handle (always called with `ForceLocal` + `Background`).
struct LocalLlmTriage {
    router: Arc<ModelRouter>,
    threads: Arc<dyn ThreadStore>,
}

/// Where background-inferred profile proposals go (Issue #12d), and where they are audited.
struct ProfileSink {
    profile: Arc<dyn ProfileStore>,
    audit: Arc<dyn AuditStore>,
}

/// Stage-3 local-only memory consolidator (`raw_captures` -> `memories` + `tasks`).
///
/// Enforces:
/// 1. Purges expired captures first via `RawCaptureStore::purge_expired_raw_captures(now)`.
/// 2. Groups unconsolidated captures by `(DomainTag, TrustTaint)` and runs deterministic extraction
///    with optional local-only `ModelRouter` triage (`RouteTarget::ForceLocal`, `LocalPriority::Background`).
/// 3. Trust partitioning (Issue #12d): an `UntrustedExternal` capture never shares a batch with
///    `TrustedUser` ones, so it can neither taint nor ride along with trusted material. Each
///    batch's trust is still the monotonic join of its captures, untrusted captures NEVER
///    auto-create `TrustedUser` tasks, and only a `TrustedUser` batch can mint the
///    `TrustedProposalSource` needed to propose profile goals or style.
/// 4. Marks processed captures consolidated via `RawCaptureStore::mark_consolidated`.
pub struct Consolidator {
    config: ConsolidatorConfig,
    raw_captures: Arc<dyn RawCaptureStore>,
    memories: Arc<dyn MemoryStore>,
    tasks: Arc<dyn TaskStore>,
    llm_triage: Option<LocalLlmTriage>,
    profile: Option<ProfileSink>,
    clock: Arc<dyn Clock>,
}

impl Consolidator {
    /// Creates a `Consolidator` from individual store trait objects.
    #[must_use]
    pub fn new(
        config: ConsolidatorConfig,
        raw_captures: Arc<dyn RawCaptureStore>,
        memories: Arc<dyn MemoryStore>,
        tasks: Arc<dyn TaskStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            config,
            raw_captures,
            memories,
            tasks,
            llm_triage: None,
            profile: None,
            clock,
        }
    }

    /// Proposes profile goals and style from `TrustedUser` batches into `profile`, with
    /// metadata-only audit events in `audit`, and expires ignored proposals on every pass.
    #[must_use]
    pub fn with_profile_store(
        mut self,
        profile: Arc<dyn ProfileStore>,
        audit: Arc<dyn AuditStore>,
    ) -> Self {
        self.profile = Some(ProfileSink { profile, audit });
        self
    }

    /// Convenience constructor wiring a combined store (such as `SqliteStore`) with `SystemClock`.
    #[must_use]
    pub fn with_store<S>(store: Arc<S>, config: ConsolidatorConfig) -> Self
    where
        S: RawCaptureStore + MemoryStore + TaskStore + 'static,
    {
        Self::with_store_and_clock(store, config, Arc::new(SystemClock))
    }

    /// Convenience constructor wiring a combined store with an explicit `Clock`.
    #[must_use]
    pub fn with_store_and_clock<S>(
        store: Arc<S>,
        config: ConsolidatorConfig,
        clock: Arc<dyn Clock>,
    ) -> Self
    where
        S: RawCaptureStore + MemoryStore + TaskStore + 'static,
    {
        let raw_captures: Arc<dyn RawCaptureStore> = store.clone();
        let memories: Arc<dyn MemoryStore> = store.clone();
        let tasks: Arc<dyn TaskStore> = store;
        Self::new(config, raw_captures, memories, tasks, clock)
    }

    /// Attaches a local-only `ModelRouter` for optional background triage
    /// (`RouteTarget::ForceLocal`, `LocalPriority::Background`).
    #[must_use]
    pub fn with_local_router(
        mut self,
        router: Arc<ModelRouter>,
        threads: Arc<dyn ThreadStore>,
    ) -> Self {
        self.llm_triage = Some(LocalLlmTriage { router, threads });
        self
    }

    /// Executes one Stage-3 consolidation pass.
    pub async fn consolidate_once(&self) -> HeartbeatResult<ConsolidationReport> {
        let now = self.clock.now();

        // 1. Purge expired Stage-2 raw captures first.
        let expired_purged = self.raw_captures.purge_expired_raw_captures(now).await?;

        // 2. Load unconsolidated raw captures.
        let captures = self
            .raw_captures
            .list_raw_captures(&RawCaptureFilter {
                unconsolidated_only: true,
                limit: Some(self.config.max_batch_size.max(1)),
                ..Default::default()
            })
            .await?;

        if let Some(sink) = &self.profile {
            sink.profile.expire_profile_proposals(now).await?;
        }

        if captures.is_empty() {
            return Ok(ConsolidationReport {
                run_at: now,
                expired_purged,
                captures_processed: 0,
                captures_marked_consolidated: 0,
                memories_created: Vec::new(),
                tasks_created: Vec::new(),
                skipped_untrusted_tasks: 0,
                llm_triage_used: 0,
                proposals_created: Vec::new(),
            });
        }

        // 3. Group captures deterministically by (DomainTag, TrustTaint): untrusted material never
        //    shares a batch with the user's own.
        let mut grouped: BTreeMap<(DomainTag, TrustTaint), Vec<RawCapture>> = BTreeMap::new();
        for cap in captures {
            grouped.entry((cap.domain, cap.trust)).or_default().push(cap);
        }

        let mut captures_processed = 0_usize;
        let mut captures_marked_consolidated = 0_u64;
        let mut memories_created = Vec::new();
        let mut tasks_created = Vec::new();
        let mut skipped_untrusted_tasks = 0_usize;
        let mut llm_triage_used = 0_usize;
        let mut proposals_created = Vec::new();

        for ((domain, _), group) in grouped {
            // Monotonic trust join (all captures share one trust after partitioning; the join
            // stays as defense in depth).
            let batch_trust = group
                .iter()
                .fold(TrustTaint::TrustedUser, |acc, cap| acc.combine(cap.trust));

            let source_refs: Vec<String> = group
                .iter()
                .map(|c| format!("raw_capture:{}", c.id))
                .collect();

            // Deterministic episodic summary (optional local-only LLM triage refinement).
            let deterministic_summary = build_deterministic_summary(domain, &group);
            let content = if self.config.enable_local_llm_triage {
                match self
                    .try_local_llm_summary(domain, batch_trust, &group, now)
                    .await
                {
                    Some(summary) => {
                        llm_triage_used += 1;
                        summary
                    }
                    None => deterministic_summary,
                }
            } else {
                deterministic_summary
            };

            let capture_ids: Vec<Uuid> = group.iter().map(|c| c.id).collect();
            let date = now.format("%Y-%m-%d");
            let count = group.len();
            let memory_id = deterministic_memory_id(domain, &capture_ids);
            let memory = MemoryEntry {
                id: memory_id,
                title: format!(
                    "{} consolidation ({date}, {count} {})",
                    domain.as_str(),
                    if count == 1 { "capture" } else { "captures" }
                ),
                content,
                domain,
                trust: batch_trust,
                source_refs,
                embedding: None,
                created_at: now,
                updated_at: now,
            };
            self.memories.upsert_memory(&memory).await?;
            memories_created.push(memory_id);

            // Deterministic reminder/action extraction per capture with strict taint enforcement.
            for cap in &group {
                let extracted_phrases = extract_action_phrases(&cap.content);
                if extracted_phrases.is_empty() {
                    continue;
                }

                // Never downgrade taint: combine capture taint with batch taint.
                let effective_trust = batch_trust.combine(cap.trust);
                if effective_trust.is_untrusted() && !self.config.allow_untrusted_task_creation {
                    skipped_untrusted_tasks += extracted_phrases.len();
                    continue;
                }

                for (phrase_idx, phrase) in extracted_phrases.into_iter().enumerate() {
                    let task_id = deterministic_task_id(cap.id, phrase_idx, &phrase);
                    let (source_ref, notes) = if effective_trust.is_untrusted() {
                        (
                            format!("untrusted:raw_capture:{}", cap.id),
                            format!(
                                "[UNTRUSTED PROVENANCE] Extracted from untrusted {} capture ({}) — verify before acting.",
                                cap.source, cap.id
                            ),
                        )
                    } else {
                        (
                            format!("raw_capture:{}", cap.id),
                            format!(
                                "Consolidated from {} capture ({}).",
                                cap.source, cap.id
                            ),
                        )
                    };

                    // Keep the capture's original domain so LocalOnly data (e.g. Audio/Health/Vision)
                    // never silently downgrades to AskBeforeCloud (`DomainTag::Tasks`).
                    let task = TaskItem {
                        id: task_id,
                        title: phrase,
                        notes: Some(notes),
                        status: TaskStatus::Open,
                        priority: 1,
                        due_at: None,
                        domain: cap.domain,
                        trust: effective_trust,
                        source_ref: Some(source_ref),
                        created_at: now,
                        updated_at: now,
                    };
                    self.tasks.upsert_task(&task).await?;
                    tasks_created.push(task_id);
                }
            }

            // Profile proposals: only a batch that can mint the witness gets here.
            if let Some(sink) = &self.profile {
                if let Some(source) = TrustedProposalSource::from_trusted_batch(batch_trust, &group)
                {
                    proposals_created.extend(propose(sink, &source, &group, now).await?);
                }
            }

            // 4. Mark all processed captures in this batch as consolidated.
            let ids: Vec<Uuid> = group.iter().map(|c| c.id).collect();
            captures_processed += ids.len();
            captures_marked_consolidated += self.raw_captures.mark_consolidated(&ids).await?;
        }

        Ok(ConsolidationReport {
            run_at: now,
            expired_purged,
            captures_processed,
            captures_marked_consolidated,
            memories_created,
            tasks_created,
            skipped_untrusted_tasks,
            llm_triage_used,
            proposals_created,
        })
    }

    async fn try_local_llm_summary(
        &self,
        domain: DomainTag,
        batch_trust: TrustTaint,
        group: &[RawCapture],
        now: DateTime<Utc>,
    ) -> Option<String> {
        let triage = self.llm_triage.as_ref()?;
        let thread_id = Uuid::new_v4();
        let thread = ChatThread {
            id: thread_id,
            title: format!("Consolidation triage ({})", domain.as_str()),
            taint_domains: BTreeSet::from([domain]),
            trust: batch_trust,
            locked_local: true,
            created_at: now,
            updated_at: now,
            archived_at: None,
        };
        if triage.threads.create_thread(&thread).await.is_err() {
            return None;
        }

        let retrieved_memories: Vec<RetrievedContext> = group
            .iter()
            .map(|cap| RetrievedContext {
                source_ref: Some(format!("raw_capture:{}", cap.id)),
                domain: cap.domain,
                trust: cap.trust,
                content: cap.content.clone(),
            })
            .collect();

        let mut req = RouteRequest::new(
            thread_id,
            "Summarize the provided captures into a concise, factual episodic memory entry in 2-4 bullet points.",
            [domain],
            batch_trust,
        );
        req.retrieved_memories = retrieved_memories;
        // Strict local-only background execution: zero cloud tokens ever spent.
        req.target = RouteTarget::ForceLocal;
        req.priority = LocalPriority::Background;
        req.surface = core_types::TurnSurface::BackgroundMaintenance;
        req.max_tokens = Some(256);

        let stream = triage.router.route_stream(req).await.ok()?;
        let completed = stream.collect_and_persist().await.ok()?;
        let trimmed = completed.content.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }
}

/// Creates the proposals found in a trusted batch and audits each one, metadata only.
async fn propose(
    sink: &ProfileSink,
    source: &TrustedProposalSource,
    group: &[RawCapture],
    now: DateTime<Utc>,
) -> HeartbeatResult<Vec<Uuid>> {
    let mut created = Vec::new();
    for cap in group {
        for draft in extract_profile_candidates(&cap.content) {
            let Some(proposal) = sink
                .profile
                .create_profile_proposal(source, &draft, now)
                .await?
            else {
                continue;
            };
            let detail = serde_json::json!({
                "proposal_id": proposal.id,
                "kind": proposal.kind.as_str(),
                "origin": proposal.origin.as_str(),
                "capture_id": cap.id,
            });
            sink.audit
                .append_audit_event(&AuditEvent {
                    id: Uuid::new_v4(),
                    event_type: "profile_proposal".to_owned(),
                    actor: format!("{SLUG}-consolidator"),
                    domains: std::collections::BTreeSet::from([proposal.domain]),
                    trust: TrustTaint::TrustedUser,
                    outcome: "proposed".to_owned(),
                    detail_json: detail.to_string(),
                    created_at: now,
                })
                .await?;
            created.push(proposal.id);
        }
    }
    Ok(created)
}

fn build_deterministic_summary(domain: DomainTag, group: &[RawCapture]) -> String {
    let mut lines = Vec::with_capacity(group.len() + 1);
    lines.push(format!(
        "Consolidated {} {} capture(s):",
        group.len(),
        domain.as_str()
    ));
    for cap in group {
        let snippet = cap.content.trim().replace('\n', " ");
        let truncated: String = snippet.chars().take(240).collect();
        lines.push(format!(
            "- [{} | {}] {}",
            cap.captured_at.format("%H:%M UTC"),
            cap.source,
            truncated
        ));
    }
    lines.join("\n")
}

/// Explicit reminder / action trigger prefixes matched deterministically (zero LLM tokens).
const ACTION_PREFIXES: &[&str] = &[
    "remind me to ",
    "todo:",
    "to-do:",
    "to do:",
    "action item:",
    "action:",
    "remember to ",
    "don't forget to ",
    "dont forget to ",
    "follow up on ",
    "follow up with ",
];

/// Deterministically extracts explicit reminder/action phrases from raw capture text.
#[must_use]
pub fn extract_action_phrases(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in content.lines() {
        for segment in raw_line.split(['.', '!', '?']) {
            let trimmed = segment.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            for prefix in ACTION_PREFIXES {
                if let Some(pos) = lower.find(prefix) {
                    let after = trimmed[pos + prefix.len()..].trim();
                    let cleaned = after.trim_matches(|c: char| matches!(c, '-' | ':' | ';' | ','));
                    let cleaned = cleaned.trim();
                    if cleaned.len() >= 3 {
                        let capped: String = cleaned.chars().take(200).collect();
                        if !out.contains(&capped) {
                            out.push(capped);
                        }
                    }
                    break;
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_action_phrase_extraction_handles_common_patterns() {
        let text = "Had a great standup. Remind me to send the quarterly report! TODO: renew passport\nDon't forget to call Alex.";
        let actions = extract_action_phrases(text);
        assert_eq!(
            actions,
            vec![
                "send the quarterly report".to_owned(),
                "renew passport".to_owned(),
                "call Alex".to_owned(),
            ]
        );
    }
}
