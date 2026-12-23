//! Issue #55 (`ADR-033`): sleep-time thread distillation.
//!
//! A chat thread that has been idle for [`ThreadDistillConfig::thread_distill_idle_secs`] and has
//! messages newer than its last digest is distilled, in the background and never on the chat hot
//! path, into one compact episodic digest (at most [`MAX_THREAD_DIGEST_CHARS`] characters, a few
//! short bullets) stored as a `memories` row:
//!
//! - its id is [`thread_digest_id`] of the thread, so re-distilling replaces the same row;
//! - its `source_refs` are `thread_distill:<thread id>` ([`THREAD_DISTILL_REF_PREFIX`]),
//!   `thread_msg:<last message id>` (what it covers, so an unchanged thread is skipped) and, if any
//!   source message was pinned or unclassified, [`THREAD_DISTILL_PINNED_REF`];
//! - its domain is the strictest domain of the union over **every** stored message of the thread
//!   ([`strictest_domain`]: the live policy first, then a fixed sensitivity order), and its trust
//!   is the join of all their trusts (`UntrustedExternal` if any was untrusted).
//!
//! Digests are never read by generic recall (`core-api` passes `exclude_source_ref_prefix`), only
//! by `<recent_continuity>`, which the router puts into local prompts alone.
//!
//! The digest is made by a deterministic rule-based distiller (no model needed). With
//! [`ThreadDistillConfig::enable_local_llm_triage`] and a local router, the local model is asked
//! first, strictly `RouteTarget::ForceLocal` + `LocalPriority::Background` + effort `Off`, within
//! [`ThreadDistillConfig::llm_timeout_secs`]; any failure or timeout falls back to the rule-based
//! digest.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use core_router::{
    Clock, LocalPriority, ModelRouter, RetrievedContext, RouteRequest, RouteTarget,
};
use core_store::{MemoryStore, ThreadArchiveFilter, ThreadStore};
use core_types::{
    ChatMessage, ChatRole, ChatThread, DomainPolicy, DomainTag, MemoryEntry, PrivacyPolicy,
    ReasoningEffort, TrustTaint, TurnSurface,
};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::error::HeartbeatResult;

/// `source_refs` prefix of a thread digest: `thread_distill:<thread id>`.
pub const THREAD_DISTILL_REF_PREFIX: &str = "thread_distill:";
/// `source_refs` entry of a digest made from at least one pinned or unclassified message.
pub const THREAD_DISTILL_PINNED_REF: &str = "thread_distill_pinned";
/// `source_refs` prefix naming the newest message a digest covers: `thread_msg:<message id>`.
pub const THREAD_DISTILL_UPTO_PREFIX: &str = "thread_msg:";
/// Longest digest, in characters.
pub const MAX_THREAD_DIGEST_CHARS: usize = 320;
/// Most bullets in a digest.
pub const MAX_THREAD_DIGEST_BULLETS: usize = 5;
/// Longest single bullet, in characters.
const MAX_BULLET_CHARS: usize = 90;
/// Longest digest title, in characters.
const MAX_TITLE_CHARS: usize = 80;

/// The deterministic `memories` id of the digest of `thread_id`.
#[must_use]
pub fn thread_digest_id(thread_id: Uuid) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(b"core-heartbeat:thread-distill:v1\0");
    hasher.update(thread_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// The thread a memory is the digest of, if it is one.
#[must_use]
pub fn thread_digest_thread(entry: &MemoryEntry) -> Option<Uuid> {
    entry.source_refs.iter().find_map(|r| {
        r.strip_prefix(THREAD_DISTILL_REF_PREFIX)
            .and_then(|id| Uuid::parse_str(id).ok())
    })
}

/// Whether a memory is a thread digest (any `thread_distill:` source ref).
#[must_use]
pub fn is_thread_digest(entry: &MemoryEntry) -> bool {
    entry
        .source_refs
        .iter()
        .any(|r| r.starts_with(THREAD_DISTILL_REF_PREFIX))
}

/// Whether a digest was made from a pinned or unclassified message.
#[must_use]
pub fn thread_digest_is_pinned(entry: &MemoryEntry) -> bool {
    entry.source_refs.iter().any(|r| r == THREAD_DISTILL_PINNED_REF)
}

/// How sensitive a domain is apart from any policy: the domains that are `LocalOnly` in every
/// preset first, then the device domains, then the everyday personal ones, then `public`.
const fn sensitivity(domain: DomainTag) -> u8 {
    match domain {
        DomainTag::Health | DomainTag::Finance | DomainTag::Audio | DomainTag::Vision => 3,
        DomainTag::SmartHome | DomainTag::Activity => 2,
        DomainTag::Email
        | DomainTag::Calendar
        | DomainTag::Notes
        | DomainTag::Tasks
        | DomainTag::Media => 1,
        DomainTag::Public => 0,
    }
}

const fn policy_rank(policy: DomainPolicy) -> u8 {
    match policy {
        DomainPolicy::LocalOnly => 2,
        DomainPolicy::AskBeforeCloud => 1,
        DomainPolicy::CloudAllowed => 0,
    }
}

/// The strictest of `domains`: the one that lets the least leave the device under `policy`, then
/// the most sensitive ([`sensitivity`]), then the first in canonical order. `None` if empty.
#[must_use]
pub fn strictest_domain<'a>(
    domains: impl IntoIterator<Item = &'a DomainTag>,
    policy: &PrivacyPolicy,
) -> Option<DomainTag> {
    domains.into_iter().copied().max_by_key(|d| {
        (
            policy_rank(policy.policy_for(*d)),
            sensitivity(*d),
            std::cmp::Reverse(*d),
        )
    })
}

/// The taint union of a thread's stored messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadTaint {
    pub domains: BTreeSet<DomainTag>,
    pub trust: TrustTaint,
    /// A message was pinned local or had no domains.
    pub pinned: bool,
}

/// The union of the domains, the join of the trusts and whether any message was pinned or
/// unclassified, over every message in `messages`.
#[must_use]
pub fn thread_taint(messages: &[ChatMessage]) -> ThreadTaint {
    let mut taint = ThreadTaint {
        domains: BTreeSet::new(),
        trust: TrustTaint::TrustedUser,
        pinned: false,
    };
    let mut messages = messages.to_vec();
    core_router::relabel_instant_turns(&mut messages);
    for msg in &messages {
        taint.domains.extend(msg.domains.iter().copied());
        taint.trust = taint.trust.combine(msg.trust);
        taint.pinned |= msg.pinned_local || msg.domains.is_empty();
    }
    taint
}

/// Configuration of the sleep-time thread distiller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadDistillConfig {
    /// A thread is distilled once its newest message is at least this old (default 300 s).
    pub thread_distill_idle_secs: u64,
    /// Threads looked at per pass, most recently updated first (default 20).
    pub max_threads_per_pass: usize,
    /// Threads whose newest message is older than this are left alone (default 48 h, the
    /// `<recent_continuity>` window).
    pub lookback_hours: i64,
    /// Newest messages a digest is made from (default 24). The taint always covers every message.
    pub max_messages: usize,
    /// Ask the local model first (`ForceLocal`, `Background`, effort `Off`). Off by default.
    pub enable_local_llm_triage: bool,
    /// Longest the local model may take before the rule-based digest is used (default 45 s).
    pub llm_timeout_secs: u64,
}

impl Default for ThreadDistillConfig {
    fn default() -> Self {
        Self {
            thread_distill_idle_secs: 300,
            max_threads_per_pass: 20,
            lookback_hours: 48,
            max_messages: 24,
            enable_local_llm_triage: false,
            llm_timeout_secs: 45,
        }
    }
}

/// What one pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThreadDistillReport {
    /// Threads looked at.
    pub threads_scanned: usize,
    /// Threads whose digest was written, in the order distilled.
    pub distilled: Vec<Uuid>,
    /// Threads with a message newer than the idle time: left for a later pass.
    pub skipped_active: usize,
    /// Threads whose digest already covers their newest message.
    pub skipped_unchanged: usize,
    /// Digests written by the local model rather than the rule-based distiller.
    pub llm_used: usize,
}

/// The sleep-time thread distiller (Issue #55).
pub struct ThreadDistiller {
    config: ThreadDistillConfig,
    threads: Arc<dyn ThreadStore>,
    memories: Arc<dyn MemoryStore>,
    policy: Option<Arc<RwLock<PrivacyPolicy>>>,
    router: Option<Arc<ModelRouter>>,
    clock: Arc<dyn Clock>,
}

impl ThreadDistiller {
    #[must_use]
    pub fn new(
        config: ThreadDistillConfig,
        threads: Arc<dyn ThreadStore>,
        memories: Arc<dyn MemoryStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            config,
            threads,
            memories,
            policy: None,
            router: None,
            clock,
        }
    }

    /// Ranks domains under the live `policy` (the router's shared one). Without it, the default
    /// policy is used.
    #[must_use]
    pub fn with_policy(mut self, policy: Arc<RwLock<PrivacyPolicy>>) -> Self {
        self.policy = Some(policy);
        self
    }

    /// The local router for [`ThreadDistillConfig::enable_local_llm_triage`].
    #[must_use]
    pub fn with_local_router(mut self, router: Arc<ModelRouter>) -> Self {
        self.router = Some(router);
        self
    }

    #[must_use]
    pub const fn config(&self) -> &ThreadDistillConfig {
        &self.config
    }

    async fn policy(&self) -> PrivacyPolicy {
        match &self.policy {
            Some(policy) => policy.read().await.clone(),
            None => PrivacyPolicy::default(),
        }
    }

    /// One pass: distills every recent, idle thread with messages newer than its digest.
    pub async fn distill_idle_threads_once(&self) -> HeartbeatResult<ThreadDistillReport> {
        let now = self.clock.now();
        let idle = chrono::Duration::seconds(
            i64::try_from(self.config.thread_distill_idle_secs).unwrap_or(i64::MAX),
        );
        let oldest = now - chrono::Duration::hours(self.config.lookback_hours.max(0));
        let policy = self.policy().await;
        let mut report = ThreadDistillReport::default();
        let threads = self
            .threads
            .list_threads_filtered(self.config.max_threads_per_pass.max(1), ThreadArchiveFilter::Active)
            .await?;
        for thread in threads {
            if thread.updated_at < oldest {
                continue;
            }
            report.threads_scanned += 1;
            let messages = self.threads.list_messages(thread.id, None).await?;
            let Some(last) = messages.last() else {
                continue;
            };
            if last.created_at < oldest {
                continue;
            }
            if now - last.created_at < idle {
                report.skipped_active += 1;
                continue;
            }
            let id = thread_digest_id(thread.id);
            let upto = format!("{THREAD_DISTILL_UPTO_PREFIX}{}", last.id);
            if let Some(existing) = self.memories.get_memory(id).await? {
                if existing.source_refs.contains(&upto) {
                    report.skipped_unchanged += 1;
                    continue;
                }
            }
            let taint = thread_taint(&messages);
            // An all-unclassified thread has no domain to stand for it: left alone (fail closed).
            let Some(domain) = strictest_domain(&taint.domains, &policy) else {
                continue;
            };
            let recent = &messages[messages.len().saturating_sub(self.config.max_messages.max(1))..];
            let content = match self.llm_digest(&thread, recent, &taint, domain, now).await {
                Some(digest) => {
                    report.llm_used += 1;
                    digest
                }
                None => deterministic_digest(recent),
            };
            if content.is_empty() {
                continue;
            }
            let mut source_refs = vec![format!("{THREAD_DISTILL_REF_PREFIX}{}", thread.id), upto];
            if taint.pinned {
                source_refs.push(THREAD_DISTILL_PINNED_REF.to_owned());
            }
            let entry = MemoryEntry {
                id,
                title: clip(&format!("Thread digest: {}", one_line(&thread.title)), MAX_TITLE_CHARS),
                content,
                domain,
                trust: taint.trust,
                source_refs,
                embedding: None,
                created_at: now,
                updated_at: now,
            };
            // Replaced, not updated in place: the domain of a row is fixed once written, and a
            // fresh row is what "forget the last hour" removes along with the messages it covers.
            self.memories.delete_memory(id).await?;
            self.memories.upsert_memory(&entry).await?;
            // A thread deleted — or whose newest covered message was forgotten — meanwhile takes
            // its digest with it (Issue #55 Tier A SF1: closes the concurrent "Forget recent" race).
            let still_present = self.threads.get_thread(thread.id).await?.is_some()
                && self
                    .threads
                    .list_messages(thread.id, None)
                    .await?
                    .iter()
                    .any(|msg| msg.id == last.id);
            if !still_present {
                self.memories.delete_memory(id).await?;
                continue;
            }
            report.distilled.push(thread.id);
        }
        Ok(report)
    }

    /// The local model's digest, or `None` (no router, triage off, busy, timed out, failed, empty).
    async fn llm_digest(
        &self,
        thread: &ChatThread,
        recent: &[ChatMessage],
        taint: &ThreadTaint,
        domain: DomainTag,
        now: DateTime<Utc>,
    ) -> Option<String> {
        if !self.config.enable_local_llm_triage {
            return None;
        }
        let router = self.router.as_ref()?;
        let timeout = Duration::from_secs(self.config.llm_timeout_secs.max(1));
        let scratch = Uuid::new_v4();
        let digest = tokio::time::timeout(
            timeout,
            self.ask_local_model(router, scratch, thread, recent, taint, domain, now),
        )
        .await
        .ok()
        .flatten();
        // The scratch thread holds a copy of the conversation: never kept.
        let _ = self.threads.delete_thread(scratch).await;
        digest
    }

    #[allow(clippy::too_many_arguments)]
    async fn ask_local_model(
        &self,
        router: &ModelRouter,
        scratch: Uuid,
        thread: &ChatThread,
        recent: &[ChatMessage],
        taint: &ThreadTaint,
        domain: DomainTag,
        now: DateTime<Utc>,
    ) -> Option<String> {
        // Internal bookkeeping, never a chat of the user's: created archived and locked local.
        let scratch_thread = ChatThread {
            id: scratch,
            title: "Thread digest".to_owned(),
            taint_domains: taint.domains.clone(),
            trust: taint.trust,
            locked_local: true,
            created_at: now,
            updated_at: now,
            archived_at: Some(now),
            space_id: None,
        };
        self.threads.create_thread(&scratch_thread).await.ok()?;
        let policy = self.policy().await;
        let retrieved = recent
            .iter()
            .filter(|m| matches!(m.role, ChatRole::User | ChatRole::Assistant))
            .map(|m| RetrievedContext {
                content: format!(
                    "{}: {}",
                    if m.role == ChatRole::User { "User" } else { "Assistant" },
                    clip(&one_line(&m.content), 600)
                ),
                domain: strictest_domain(&m.domains, &policy).unwrap_or(domain),
                trust: m.trust,
                source_ref: Some(format!("{THREAD_DISTILL_UPTO_PREFIX}{}", m.id)),
            })
            .collect();
        let mut req = RouteRequest::new(
            scratch,
            format!(
                "Summarize the conversation \"{}\" in 3 to 5 short factual bullet points of at most 12 words each. Plain text, no preamble.",
                one_line(&thread.title)
            ),
            taint.domains.iter().copied(),
            taint.trust,
        );
        req.retrieved_memories = retrieved;
        // Strictly local, background, no thinking: zero cloud tokens, yields to live turns.
        req.target = RouteTarget::ForceLocal;
        req.priority = LocalPriority::Background;
        req.effort = ReasoningEffort::Off;
        req.surface = TurnSurface::BackgroundMaintenance;
        req.max_tokens = Some(160);
        let completed = router.route_stream(req).await.ok()?.collect_and_persist().await.ok()?;
        let digest = fit_bullets(completed.content.lines(), false);
        (!digest.is_empty()).then_some(digest)
    }
}

/// One line: whitespace collapsed.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// At most `max` characters, with `…` if anything was cut.
fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// `- bullet` lines, at most [`MAX_THREAD_DIGEST_BULLETS`], each at most [`MAX_BULLET_CHARS`], as
/// many whole lines as fit in [`MAX_THREAD_DIGEST_CHARS`], in their given order. With
/// `newest_last`, the last lines are the ones kept when not all fit.
fn fit_bullets<'a>(lines: impl IntoIterator<Item = &'a str>, newest_last: bool) -> String {
    let mut items: Vec<String> = lines
        .into_iter()
        .map(|raw| one_line(raw.trim_start_matches(['-', '*', '•', ' '])))
        .filter(|text| !text.is_empty())
        .map(|text| format!("- {}", clip(&text, MAX_BULLET_CHARS)))
        .collect();
    if newest_last {
        items.reverse();
    }
    let mut kept: Vec<String> = Vec::new();
    let mut used = 0;
    for item in items {
        let len = item.chars().count() + usize::from(!kept.is_empty());
        if used + len > MAX_THREAD_DIGEST_CHARS || kept.len() == MAX_THREAD_DIGEST_BULLETS {
            break;
        }
        used += len;
        kept.push(item);
    }
    if newest_last {
        kept.reverse();
    }
    kept.join("\n")
}

/// The rule-based digest of `recent` (chronological): the user's last few messages, newest last,
/// then the first line of the last reply, as short bullets within [`MAX_THREAD_DIGEST_CHARS`].
/// Deterministic: the same messages always give the same digest.
#[must_use]
pub fn deterministic_digest(recent: &[ChatMessage]) -> String {
    let users: Vec<&ChatMessage> = recent.iter().filter(|m| m.role == ChatRole::User).collect();
    let mut bullets: Vec<String> = users
        .iter()
        .skip(users.len().saturating_sub(MAX_THREAD_DIGEST_BULLETS - 1))
        .map(|m| format!("Asked: {}", one_line(&m.content)))
        .collect();
    let reply = recent
        .iter()
        .rev()
        .find(|m| m.role == ChatRole::Assistant)
        .and_then(|m| {
            m.content
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with("[Action run:"))
        });
    if let Some(reply) = reply {
        bullets.push(format!("Reply: {}", one_line(reply)));
    }
    fit_bullets(bullets.iter().map(String::as_str), true)
}

#[cfg(test)]
mod tests {
    use chrono::Duration as ChronoDuration;
    use core_store::{MemoryFilter, SqliteStore, StoreKey};

    use super::*;

    struct FixedClock(DateTime<Utc>);

    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }

    fn store() -> Arc<SqliteStore> {
        Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([55; 32])).expect("store"))
    }

    async fn thread(store: &SqliteStore, title: &str, at: DateTime<Utc>) -> Uuid {
        let id = Uuid::new_v4();
        store
            .create_thread(&ChatThread {
                id,
                title: title.to_owned(),
                taint_domains: BTreeSet::new(),
                trust: TrustTaint::TrustedUser,
                locked_local: false,
                created_at: at,
                updated_at: at,
                archived_at: None,
                space_id: None,
            })
            .await
            .expect("thread");
        id
    }

    #[allow(clippy::too_many_arguments)]
    async fn say(
        store: &SqliteStore,
        thread: Uuid,
        role: ChatRole,
        text: &str,
        domain: DomainTag,
        trust: TrustTaint,
        pinned: bool,
        at: DateTime<Utc>,
    ) {
        store
            .append_message(&ChatMessage {
                id: Uuid::new_v4(),
                thread_id: thread,
                role,
                content: text.to_owned(),
                domains: BTreeSet::from([domain]),
                trust,
                model_used: None,
                created_at: at,
                cards: Vec::new(),
                pinned_local: pinned,
            })
            .await
            .expect("message");
        store
            .update_thread_taint(thread, &BTreeSet::from([domain]), trust, false, at)
            .await
            .expect("touch");
    }

    fn distiller(store: &Arc<SqliteStore>, now: DateTime<Utc>) -> ThreadDistiller {
        ThreadDistiller::new(
            ThreadDistillConfig::default(),
            Arc::clone(store) as _,
            Arc::clone(store) as _,
            Arc::new(FixedClock(now)),
        )
    }

    async fn digests(store: &SqliteStore) -> Vec<MemoryEntry> {
        store
            .list_memories(&MemoryFilter {
                source_ref_prefix: Some(THREAD_DISTILL_REF_PREFIX.to_owned()),
                ..MemoryFilter::default()
            })
            .await
            .expect("digests")
    }

    /// An idle thread is distilled into one bounded, deterministic digest whose domain is the
    /// strictest of the union over every message (`health` beats `public`, even when the health
    /// turn is older than the digest's window of messages) and whose trust is untrusted if any
    /// message was. Re-distilling an unchanged thread writes nothing; a new message (after the
    /// idle time) replaces the same row. Fails without the taint union, the idempotent id or the
    /// `thread_msg:` marker.
    #[tokio::test]
    async fn idle_threads_get_one_bounded_digest_with_the_strictest_taint() {
        let store = store();
        let t0 = Utc::now() - ChronoDuration::hours(2);
        let id = thread(&store, "Costco and checkup", t0).await;
        let (user, bot) = (ChatRole::User, ChatRole::Assistant);
        let trusted = TrustTaint::TrustedUser;
        say(&store, id, user, "My A1C came back at 6.1", DomainTag::Health, trusted, true, t0).await;
        say(&store, id, bot, "Noted.", DomainTag::Health, trusted, true, t0).await;
        for i in 0..30 {
            let at = t0 + ChronoDuration::minutes(i + 1);
            let text = format!("Where is the nearest Costco {i}? {}", "very long words ".repeat(20));
            say(&store, id, user, &text, DomainTag::Public, TrustTaint::UntrustedExternal, false, at).await;
        }
        let last = t0 + ChronoDuration::minutes(30);
        let now = last + ChronoDuration::minutes(6);
        let report = distiller(&store, now).distill_idle_threads_once().await.expect("pass");
        assert_eq!(report.distilled, [id]);

        let rows = digests(&store).await;
        assert_eq!(rows.len(), 1);
        let digest = &rows[0];
        assert_eq!(digest.id, thread_digest_id(id));
        assert_eq!(digest.domain, DomainTag::Health, "strictest over the whole thread");
        assert_eq!(digest.trust, TrustTaint::UntrustedExternal);
        assert!(thread_digest_is_pinned(digest));
        assert_eq!(thread_digest_thread(digest), Some(id));
        assert!(digest.content.chars().count() <= MAX_THREAD_DIGEST_CHARS, "{}", digest.content);
        let bullets = digest.content.lines().count();
        assert!((1..=MAX_THREAD_DIGEST_BULLETS).contains(&bullets), "{}", digest.content);
        assert!(digest.content.contains("Costco 29"), "newest kept: {}", digest.content);
        let first = digest.content.clone();

        // Unchanged: nothing written, same row.
        let again = distiller(&store, now + ChronoDuration::minutes(10))
            .distill_idle_threads_once()
            .await
            .expect("again");
        assert!(again.distilled.is_empty());
        assert_eq!(again.skipped_unchanged, 1);
        assert_eq!(digests(&store).await[0].content, first);

        // Deterministic: the same messages give the same digest.
        let messages = store.list_messages(id, None).await.expect("messages");
        assert_eq!(deterministic_digest(&messages[messages.len() - 24..]), first);

        // New message, idle again: the same row is replaced.
        let later = now + ChronoDuration::minutes(20);
        say(&store, id, user, "Is Costco open on Sunday?", DomainTag::Public, trusted, false, later).await;
        let report = distiller(&store, later + ChronoDuration::minutes(5))
            .distill_idle_threads_once()
            .await
            .expect("redistill");
        assert_eq!(report.distilled, [id]);
        let rows = digests(&store).await;
        assert_eq!(rows.len(), 1);
        assert!(rows[0].content.contains("open on Sunday"), "{}", rows[0].content);
        assert_eq!(rows[0].domain, DomainTag::Health);
    }

    /// A thread whose newest message is younger than `thread_distill_idle_secs` is skipped, and so
    /// is one older than the 48 h window. Fails without the idle check.
    #[tokio::test]
    async fn threads_idle_under_five_minutes_or_older_than_the_window_are_skipped() {
        let store = store();
        let now = Utc::now();
        let busy = thread(&store, "busy", now).await;
        say(&store, busy, ChatRole::User, "still typing", DomainTag::Public, TrustTaint::TrustedUser, false, now - ChronoDuration::seconds(299)).await;
        let stale = thread(&store, "stale", now - ChronoDuration::hours(60)).await;
        say(&store, stale, ChatRole::User, "long ago", DomainTag::Public, TrustTaint::TrustedUser, false, now - ChronoDuration::hours(60)).await;
        let report = distiller(&store, now).distill_idle_threads_once().await.expect("pass");
        assert!(report.distilled.is_empty(), "{report:?}");
        assert_eq!(report.skipped_active, 1);
        assert!(digests(&store).await.is_empty());

        // Five minutes on, the busy one is distilled.
        let report = distiller(&store, now + ChronoDuration::seconds(1))
            .distill_idle_threads_once()
            .await
            .expect("pass");
        assert_eq!(report.distilled, [busy]);
    }

    /// A digest's domain follows the live policy first: with `notes` made `LocalOnly` and `health`
    /// opened to the cloud, `notes` is the strictest. Ties fall back to sensitivity.
    #[test]
    fn strictest_domain_follows_the_live_policy_then_sensitivity() {
        let mut policy = PrivacyPolicy::default();
        let both = BTreeSet::from([DomainTag::Notes, DomainTag::Health]);
        assert_eq!(strictest_domain(&both, &policy), Some(DomainTag::Health));
        policy.set_policy(DomainTag::Notes, DomainPolicy::LocalOnly);
        policy.set_policy(DomainTag::Health, DomainPolicy::CloudAllowed);
        assert_eq!(strictest_domain(&both, &policy), Some(DomainTag::Notes));
        let public = BTreeSet::from([DomainTag::Public, DomainTag::Media]);
        assert_eq!(strictest_domain(&public, &PrivacyPolicy::default()), Some(DomainTag::Media));
        assert_eq!(strictest_domain(&BTreeSet::new(), &policy), None);
    }

    /// A deleted thread is never distilled again (`core-api` deletes its digest with it).
    #[tokio::test]
    async fn a_deleted_thread_is_never_distilled_again() {
        let store = store();
        let now = Utc::now();
        let id = thread(&store, "gone", now - ChronoDuration::hours(1)).await;
        say(&store, id, ChatRole::User, "hello there", DomainTag::Public, TrustTaint::TrustedUser, false, now - ChronoDuration::hours(1)).await;
        distiller(&store, now).distill_idle_threads_once().await.expect("pass");
        assert_eq!(digests(&store).await.len(), 1);
        assert!(store.delete_thread(id).await.expect("delete"));
        // Not visible to the distiller any more, so it is never re-made.
        let report = distiller(&store, now).distill_idle_threads_once().await.expect("pass");
        assert!(report.distilled.is_empty());
    }
}
