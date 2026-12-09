use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_router::{
    Clock, LocalPriority, ModelRouter, RetrievedContext, RouteRequest, RouteTarget, SystemClock,
};
use core_store::{
    AuditStore, MemoryStore, ProfileStore, RawCaptureFilter, RawCaptureStore, TaskInsertOutcome,
    TaskStore, ThreadStore,
};
use core_types::lifecycle::FactKey;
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

/// Whether `capture` is a structured record of a pull connector that `card.v1` already reads
/// straight from `raw_captures` (newest first, whether or not it was consolidated):
///
/// - `email`: Gmail (`google:<account>:gmail`), IMAP (`imap:<slug>`) and JMAP (`jmap:<slug>`) mail;
/// - `calendar`: Google Calendar (`google:<account>:calendar`) and CalDAV (`caldav:<slug>`) events;
/// - `media`: Spotify plays (`spotify:<account>`);
/// - `health`: Google Health records (`google:<account>:health`), whose figures are also in
///   `health_metrics`.
///
/// Such a capture is marked consolidated without becoming a memory (ADR-009): a dump of routine
/// mail, events and plays would bury what the user actually said or wrote in search, while the
/// cards keep showing the very rows. Both the domain and the source must match, so a free-form
/// capture (a voice memo, a dropped note, a companion share or notification) is consolidated as
/// before whatever domain it carries. The source prefixes are the ones `core-connectors` writes;
/// `core-api` checks them against its slug functions.
#[must_use]
pub fn is_card_served_capture(capture: &RawCapture) -> bool {
    let source = capture.source.as_str();
    let google = || {
        source
            .strip_prefix("google:")
            .and_then(|rest| rest.rsplit_once(':'))
            .map(|(_, service)| service)
    };
    match capture.domain {
        DomainTag::Email => {
            source.starts_with("imap:") || source.starts_with("jmap:") || google() == Some("gmail")
        }
        DomainTag::Calendar => source.starts_with("caldav:") || google() == Some("calendar"),
        DomainTag::Media => source.starts_with("spotify:"),
        DomainTag::Health => google() == Some("health"),
        _ => false,
    }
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
    /// Structured connector captures marked consolidated without a memory, because `card.v1`
    /// reads them directly ([`is_card_served_capture`]).
    pub card_served_captures: usize,
    pub memories_created: Vec<Uuid>,
    pub tasks_created: Vec<Uuid>,
    pub skipped_untrusted_tasks: usize,
    pub llm_triage_used: usize,
    /// Profile proposals (Issue #12d) created from `TrustedUser` batches only.
    pub proposals_created: Vec<Uuid>,
    /// Issue #78 Phase-0 dedup: memories written this pass that replaced an older identical one
    /// (or, for an untrusted copy of a trusted fact, were replaced by it).
    pub memories_deduplicated: usize,
    /// Issue #78 Phase-0 dedup: extracted tasks not created because an open task with the same
    /// normalized title and due time already exists (such as "remind me to call Alex" said twice).
    pub tasks_deduplicated: usize,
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
/// 5. Anti-noise (Issue #31): structured connector captures that `card.v1` reads directly
///    ([`is_card_served_capture`]) are marked consolidated without becoming memories.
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
                card_served_captures: 0,
                memories_created: Vec::new(),
                tasks_created: Vec::new(),
                skipped_untrusted_tasks: 0,
                llm_triage_used: 0,
                proposals_created: Vec::new(),
                memories_deduplicated: 0,
                tasks_deduplicated: 0,
            });
        }

        // 3. Structured connector records that `card.v1` reads directly are only marked
        //    consolidated: no memory, task or proposal is made from them.
        let (card_served, captures): (Vec<RawCapture>, Vec<RawCapture>) =
            captures.into_iter().partition(is_card_served_capture);
        let card_served_captures = card_served.len();
        let mut captures_processed = card_served_captures;
        let mut captures_marked_consolidated = 0_u64;
        if !card_served.is_empty() {
            let ids: Vec<Uuid> = card_served.iter().map(|c| c.id).collect();
            captures_marked_consolidated += self.raw_captures.mark_consolidated(&ids).await?;
        }

        // 4. Group the rest deterministically by (DomainTag, TrustTaint): untrusted material never
        //    shares a batch with the user's own.
        let mut grouped: BTreeMap<(DomainTag, TrustTaint), Vec<RawCapture>> = BTreeMap::new();
        for cap in captures {
            grouped.entry((cap.domain, cap.trust)).or_default().push(cap);
        }

        let mut memories_created = Vec::new();
        let mut tasks_created = Vec::new();
        let mut skipped_untrusted_tasks = 0_usize;
        let mut llm_triage_used = 0_usize;
        let mut proposals_created = Vec::new();
        let mut memories_deduplicated = 0_usize;
        let mut tasks_deduplicated = 0_usize;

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
            // Issue #78 Phase-0 dedup (no LLM): the same captured text again (a repeated voice
            // memo, a re-shared note) is the same fact, keyed on the normalized capture texts
            // (the summary carries times and counts, so it never repeats). The store keeps only a
            // keyed blind index of the key, and never lets an untrusted copy hide a trusted one.
            match FactKey::exact_set(group.iter().map(|c| c.content.as_str())) {
                Some(key) => {
                    let outcome = self.memories.remember_memory(&memory, &key).await?;
                    if !outcome.superseded.is_empty() || outcome.duplicate_of.is_some() {
                        memories_deduplicated += 1;
                    }
                }
                None => self.memories.upsert_memory(&memory).await?,
            }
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
                    // Issue #78: one open task per normalized title and due time, across captures.
                    match self.tasks.insert_task_deduplicated(&task).await? {
                        TaskInsertOutcome::Stored => tasks_created.push(task_id),
                        TaskInsertOutcome::Duplicate(_) => tasks_deduplicated += 1,
                    }
                }
            }

            // Profile proposals: only a batch that can mint the witness gets here.
            if let Some(sink) = &self.profile {
                if let Some(source) = TrustedProposalSource::from_trusted_batch(batch_trust, &group)
                {
                    proposals_created.extend(propose(sink, &source, &group, now).await?);
                }
            }

            // 5. Mark all processed captures in this batch as consolidated.
            let ids: Vec<Uuid> = group.iter().map(|c| c.id).collect();
            captures_processed += ids.len();
            captures_marked_consolidated += self.raw_captures.mark_consolidated(&ids).await?;
        }

        Ok(ConsolidationReport {
            run_at: now,
            expired_purged,
            captures_processed,
            captures_marked_consolidated,
            card_served_captures,
            memories_created,
            tasks_created,
            skipped_untrusted_tasks,
            llm_triage_used,
            proposals_created,
            memories_deduplicated,
            tasks_deduplicated,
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
        // Internal bookkeeping for the router's turn, never a chat of the user's: it is created
        // archived, so it stays out of the visible thread list.
        let thread = ChatThread {
            id: thread_id,
            title: format!("Consolidation triage ({})", domain.as_str()),
            taint_domains: BTreeSet::from([domain]),
            trust: batch_trust,
            locked_local: true,
            created_at: now,
            updated_at: now,
            archived_at: Some(now),
            space_id: None,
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
    use chrono::Duration;
    use core_store::{MemoryFilter, SqliteStore, StoreKey};

    use super::*;

    fn capture(source: &str, domain: DomainTag, trust: TrustTaint, content: &str) -> RawCapture {
        let now = Utc::now();
        RawCapture {
            id: Uuid::new_v4(),
            source: source.to_owned(),
            content: content.to_owned(),
            domain,
            trust,
            metadata_json: None,
            captured_at: now - Duration::minutes(5),
            expires_at: now + Duration::hours(24),
            consolidated: false,
        }
    }

    async fn consolidate(captures: &[RawCapture]) -> (Arc<SqliteStore>, ConsolidationReport) {
        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([2; 32])).expect("store"));
        for cap in captures {
            store.insert_raw_capture(cap).await.expect("insert");
        }
        let consolidator = Consolidator::with_store(Arc::clone(&store), ConsolidatorConfig::default());
        let report = consolidator.consolidate_once().await.expect("consolidate");
        (store, report)
    }

    /// Issue #31: routine Gmail, IMAP, Calendar, CalDAV, Spotify and Google Health captures make
    /// no memory dump, are all marked consolidated, and stay readable the way `card.v1` reads them
    /// (by domain, newest first, consolidated or not).
    #[tokio::test]
    async fn structured_connector_captures_make_no_memory_dumps() {
        let untrusted = TrustTaint::UntrustedExternal;
        let captures = [
            capture("google:me@example.com:gmail", DomainTag::Email, untrusted, "Subject: Invoice\n\nremind me to pay it"),
            capture("imap:work", DomainTag::Email, untrusted, "Subject: Newsletter"),
            capture("jmap:fastmail", DomainTag::Email, untrusted, "Subject: Receipt"),
            capture("google:me@example.com:calendar", DomainTag::Calendar, untrusted, "Standup 09:00"),
            capture("caldav:home", DomainTag::Calendar, untrusted, "Dentist 14:00"),
            capture("spotify:me", DomainTag::Media, untrusted, "Played: Song"),
            capture("google:me@example.com:health", DomainTag::Health, untrusted, "Run 5km"),
        ];
        let (store, report) = consolidate(&captures).await;

        assert!(report.memories_created.is_empty(), "{report:?}");
        assert!(report.tasks_created.is_empty(), "{report:?}");
        assert_eq!(report.card_served_captures, captures.len());
        assert_eq!(report.captures_processed, captures.len());
        assert_eq!(report.captures_marked_consolidated, captures.len() as u64);
        let memories = store.list_memories(&MemoryFilter::default()).await.expect("memories");
        assert!(memories.is_empty(), "no dump rows: {memories:?}");

        let left = store
            .list_raw_captures(&RawCaptureFilter {
                unconsolidated_only: true,
                ..Default::default()
            })
            .await
            .expect("unconsolidated");
        assert!(left.is_empty(), "the next pass does not see them again");

        for (domain, count) in [
            (DomainTag::Email, 3),
            (DomainTag::Calendar, 2),
            (DomainTag::Media, 1),
            (DomainTag::Health, 1),
        ] {
            let rows = store
                .list_raw_captures(&RawCaptureFilter {
                    domain: Some(domain),
                    newest_first: true,
                    ..Default::default()
                })
                .await
                .expect("card read");
            assert_eq!(rows.len(), count, "{domain:?}");
            assert!(rows.iter().all(|r| r.consolidated));
        }
    }

    /// Free-form captures (voice memo, quick note, dropped note, companion share) still become
    /// memories, one per `(DomainTag, TrustTaint)`, even when a companion share or notification
    /// carries a card domain.
    #[tokio::test]
    async fn free_form_captures_still_consolidate_with_trust_isolation() {
        let trusted = TrustTaint::TrustedUser;
        let untrusted = TrustTaint::UntrustedExternal;
        let captures = [
            capture("voice_vad", DomainTag::Audio, trusted, "Remind me to call the plumber."),
            capture("quick_capture", DomainTag::Notes, trusted, "Idea: garden layout"),
            capture("drop_folder:inbox", DomainTag::Notes, untrusted, "TODO: wire money now"),
            capture("companion:phone", DomainTag::Calendar, untrusted, "Shared: concert flyer"),
            capture("android_notification", DomainTag::Email, untrusted, "New mail from Bob"),
            // A routine connector row in the same pass is still kept out of the memories.
            capture("imap:work", DomainTag::Email, untrusted, "Subject: Newsletter"),
        ];
        let (store, report) = consolidate(&captures).await;

        assert_eq!(report.card_served_captures, 1);
        assert_eq!(report.captures_processed, captures.len());
        assert_eq!(report.memories_created.len(), 5, "{report:?}");
        // Only the trusted voice memo may create a task; the untrusted note is skipped.
        assert_eq!(report.tasks_created.len(), 1);
        assert_eq!(report.skipped_untrusted_tasks, 1);

        let memories = store.list_memories(&MemoryFilter::default()).await.expect("memories");
        let mut keys: Vec<(DomainTag, TrustTaint)> =
            memories.iter().map(|m| (m.domain, m.trust)).collect();
        keys.sort();
        let mut expected = vec![
            (DomainTag::Audio, trusted),
            (DomainTag::Notes, trusted),
            (DomainTag::Notes, untrusted),
            (DomainTag::Calendar, untrusted),
            (DomainTag::Email, untrusted),
        ];
        expected.sort();
        assert_eq!(keys, expected);
        let imap = captures[5].id.to_string();
        for memory in &memories {
            assert!(memory.source_refs.iter().all(|r| !r.contains(&imap)), "{memory:?}");
        }
        let trusted_notes = memories
            .iter()
            .find(|m| m.domain == DomainTag::Notes && m.trust == trusted)
            .expect("trusted notes");
        assert!(!trusted_notes.content.contains("wire money"), "untrusted text never joins a trusted batch");
    }

    /// Issue #78: "remind me to call Alex" said in two separate captures (two passes) makes one
    /// task and one active memory, without any LLM. Fails without the Phase-0 dedup.
    #[tokio::test]
    async fn the_same_reminder_across_captures_makes_one_task_and_one_active_memory() {
        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([7; 32])).expect("store"));
        let consolidator =
            Consolidator::with_store(Arc::clone(&store), ConsolidatorConfig::default());
        let trusted = TrustTaint::TrustedUser;

        let first = capture("voice_vad", DomainTag::Audio, trusted, "Remind me to call Alex.");
        store.insert_raw_capture(&first).await.expect("insert");
        let r1 = consolidator.consolidate_once().await.expect("pass 1");
        assert_eq!((r1.tasks_created.len(), r1.tasks_deduplicated), (1, 0));

        let second = capture("voice_vad", DomainTag::Audio, trusted, "remind me to call alex");
        store.insert_raw_capture(&second).await.expect("insert");
        let r2 = consolidator.consolidate_once().await.expect("pass 2");
        assert_eq!((r2.tasks_created.len(), r2.tasks_deduplicated), (0, 1), "{r2:?}");
        assert_eq!(r2.memories_deduplicated, 1);

        let tasks = store.list_tasks(&core_store::TaskFilter::default()).await.expect("tasks");
        assert_eq!(tasks.len(), 1, "{tasks:?}");
        let active = store.list_memories(&MemoryFilter::default()).await.expect("memories");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, r2.memories_created[0], "the newest copy is the active one");
        let all = store
            .list_memories(&MemoryFilter {
                include_superseded: true,
                ..MemoryFilter::default()
            })
            .await
            .expect("all");
        assert_eq!(all.len(), 2, "the older copy is kept, superseded, restorable");

        // Twice in one pass (two captures in one batch) is one task too.
        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([8; 32])).expect("store"));
        for text in ["TODO: renew passport", "todo: Renew passport!"] {
            store
                .insert_raw_capture(&capture("quick_capture", DomainTag::Notes, trusted, text))
                .await
                .expect("insert");
        }
        let report = Consolidator::with_store(Arc::clone(&store), ConsolidatorConfig::default())
            .consolidate_once()
            .await
            .expect("pass");
        assert_eq!((report.tasks_created.len(), report.tasks_deduplicated), (1, 1));
    }

    /// Issue #78 (Tier A): an untrusted capture repeating a trusted one never hides the trusted
    /// memory; the trusted memory supersedes the untrusted copy instead.
    #[tokio::test]
    async fn an_untrusted_repeat_of_a_trusted_capture_never_hides_the_trusted_memory() {
        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([9; 32])).expect("store"));
        let consolidator =
            Consolidator::with_store(Arc::clone(&store), ConsolidatorConfig::default());
        let text = "The garage code is 4411";
        store
            .insert_raw_capture(&capture("quick_capture", DomainTag::Notes, TrustTaint::TrustedUser, text))
            .await
            .expect("insert");
        let trusted = consolidator.consolidate_once().await.expect("pass").memories_created[0];
        store
            .insert_raw_capture(&capture("drop_folder:inbox", DomainTag::Notes, TrustTaint::UntrustedExternal, text))
            .await
            .expect("insert");
        let report = consolidator.consolidate_once().await.expect("pass");
        assert_eq!(report.memories_deduplicated, 1);
        let active = store.list_memories(&MemoryFilter::default()).await.expect("active");
        assert_eq!(active.iter().map(|m| m.id).collect::<Vec<_>>(), [trusted]);
        assert_eq!(active[0].trust, TrustTaint::TrustedUser);
    }

    #[test]
    fn card_served_predicate_needs_both_domain_and_connector_source() {
        let u = TrustTaint::UntrustedExternal;
        assert!(is_card_served_capture(&capture("google:a:b@c.com:gmail", DomainTag::Email, u, "")));
        assert!(!is_card_served_capture(&capture("google:me:gmail", DomainTag::Notes, u, "")));
        assert!(!is_card_served_capture(&capture("google:me:calendar", DomainTag::Email, u, "")));
        assert!(!is_card_served_capture(&capture("google:me:tasks", DomainTag::Calendar, u, "")));
        assert!(!is_card_served_capture(&capture("companion:phone", DomainTag::Media, u, "")));
        assert!(!is_card_served_capture(&capture("webhook:zap", DomainTag::Email, u, "")));
        assert!(!is_card_served_capture(&capture("voice_vad", DomainTag::Audio, u, "")));
    }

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
