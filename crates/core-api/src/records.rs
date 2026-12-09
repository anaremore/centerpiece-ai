use std::collections::BTreeSet;

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use chrono::{DateTime, Utc};
use core_store::{
    AuditCursor, AuditFilter, AuditStore, HealthMetricFilter, InsightStore, LedgerFilter,
    LedgerStore, MemoryFilter, MemoryLifecycle, MemoryStore, SecretVaultStore, SpaceStore,
    SqliteStore, StoreResult, SyncCursorStore, TaskFilter, TaskStore, ThreadStore,
    TimeSeriesStore, MAX_AUDIT_QUERY_CHARS,
};
use core_types::{
    AppConfig, AuditEvent, BrandInfo, ChatThread, DomainPolicy, DomainTag, InsightResolutionReason,
    MemoryEntry, PrivacyPolicy, PrivacyPreset, TaskItem, TaskStatus, TrustTaint,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson, ApiPath, ApiQuery},
    to_completion, AppState,
};

/// Vault key of the saved privacy policy.
const POLICY_KEY: &str = "privacy_policy";
const MAX_LIMIT: usize = 500;
const MAX_DOGFOOD_LIMIT: usize = 200;
const DEFAULT_LIMIT: usize = 100;
const MAX_TITLE_CHARS: usize = 200;
/// Issue #65: a task's notes, as edited in Tasks & Memory.
const MAX_NOTES_CHARS: usize = 4_000;
/// Issue #65: a memory's content, as typed or edited by the user.
const MAX_MEMORY_CONTENT_CHARS: usize = 16_000;

/// An event caused by the user of this daemon, here or on a paired device.
pub fn audit_event(
    actor: Actor,
    event_type: &str,
    outcome: &str,
    detail: serde_json::Value,
) -> AuditEvent {
    AuditEvent {
        id: Uuid::new_v4(),
        event_type: event_type.to_owned(),
        actor: actor.to_string(),
        domains: BTreeSet::new(),
        trust: TrustTaint::TrustedUser,
        outcome: outcome.to_owned(),
        detail_json: detail.to_string(),
        created_at: Utc::now(),
    }
}

pub fn clamp(limit: Option<usize>) -> usize {
    limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT)
}

pub fn clamp_dogfood(limit: Option<usize>) -> usize {
    limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_DOGFOOD_LIMIT)
}

pub fn valid_title(raw: &str) -> Result<String, ApiError> {
    let title = raw.trim();
    if title.is_empty() || title.chars().count() > MAX_TITLE_CHARS {
        return Err(ApiError::invalid(format!(
            "title must have 1 to {MAX_TITLE_CHARS} characters"
        )));
    }
    Ok(title.to_owned())
}

pub async fn health() -> impl IntoResponse {
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

pub async fn brand() -> impl IntoResponse {
    Json(BrandInfo::current())
}

pub async fn pulse(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let now = Utc::now();
    // Issue #69 & #104: hides snoozed insights until their snooze ends and expired insights past
    // `expires_at` immediately, without touching the `#72` fatigue guard.
    let insights = state
        .store
        .list_active_insights(now, Some(DEFAULT_LIMIT))
        .await?;
    // Issue #72: each insight's `notify_at` (when the tray and phones may notify, `null`: never),
    // without the insights of rules turned off, and the rules the fatigue guard demoted.
    let (insights, demoted_rules) = crate::notifications::pulse_view(&state, insights, now).await?;
    Ok(Json(json!({
        "insights": insights,
        "demoted_rules": demoted_rules,
        "active_devices": state.devices.active_devices(),
        "cloud_model": state.cloud_model(),
        "cloud_models": state.cloud_models(),
        // Issue #12c: the pool status strip, without another round-trip. Empty for local-only
        // installs, which then show no strip at all. Labels, models and states only.
        "cloud_health": state.router.cloud_health(),
        // Issue #12e: whether the cloud model's reasoning can be controlled, for the quiet
        // effort picker. `none`, `toggle` or `levels`.
        "cloud_effort_support": state.router.cloud_effort_support(),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limit {
    pub limit: Option<usize>,
}

/// New threads always start without taint; only the router adds to it.
/// Optional `space_id` (`ADR-072`) assigns the new thread to an existing taint-scoped Space.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewThread {
    title: String,
    #[serde(default)]
    space_id: Option<Uuid>,
}

pub async fn create_thread(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<NewThread>,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(space_id) = body.space_id {
        if state.store.get_space(space_id).await?.is_none() {
            return Err(ApiError::not_found("space"));
        }
    }
    let now = Utc::now();
    let thread = ChatThread {
        id: Uuid::new_v4(),
        title: valid_title(&body.title)?,
        taint_domains: BTreeSet::new(),
        trust: TrustTaint::TrustedUser,
        locked_local: false,
        created_at: now,
        updated_at: now,
        archived_at: None,
        space_id: body.space_id,
    };
    state.store.create_thread(&thread).await?;
    Ok((StatusCode::CREATED, Json(thread)))
}

/// The most recent messages, oldest of them first.
pub async fn list_messages(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
    ApiQuery(query): ApiQuery<Limit>,
) -> Result<impl IntoResponse, ApiError> {
    let thread = state
        .store
        .get_thread(id)
        .await?
        .ok_or_else(|| ApiError::not_found("thread"))?;
    let messages = state
        .store
        .list_messages(id, Some(clamp(query.limit)))
        .await?;
    Ok(Json(json!({ "thread": thread, "messages": messages })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskQuery {
    status: Option<TaskStatus>,
    domain: Option<DomainTag>,
    limit: Option<usize>,
}

pub async fn list_tasks(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<TaskQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let tasks = state
        .store
        .list_tasks(&TaskFilter {
            status: query.status,
            domain: query.domain,
            limit: Some(clamp(query.limit)),
            ..TaskFilter::default()
        })
        .await?;
    Ok(Json(json!({ "tasks": tasks })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewTask {
    title: String,
    notes: Option<String>,
    #[serde(default)]
    priority: u8,
    due_at: Option<DateTime<Utc>>,
    domain: Option<DomainTag>,
}

pub async fn create_task(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<NewTask>,
) -> Result<impl IntoResponse, ApiError> {
    let now = Utc::now();
    let task = TaskItem {
        id: Uuid::new_v4(),
        title: valid_title(&body.title)?,
        notes: body.notes.filter(|notes| !notes.trim().is_empty()),
        status: TaskStatus::Open,
        priority: body.priority,
        due_at: body.due_at,
        domain: body.domain.unwrap_or(DomainTag::Tasks),
        trust: TrustTaint::TrustedUser,
        source_ref: None,
        created_at: now,
        updated_at: now,
    };
    state.store.upsert_task(&task).await?;
    state.invalidate_entities();
    // Issue #100: embedded locally in the background; never delays the answer.
    state.memory_embeddings().nudge();
    Ok((StatusCode::CREATED, Json(task)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewStatus {
    status: TaskStatus,
}

pub async fn set_task_status(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<NewStatus>,
) -> Result<impl IntoResponse, ApiError> {
    let mut task = state
        .store
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task"))?;
    task.status = body.status;
    task.updated_at = Utc::now();
    state.store.upsert_task(&task).await?;
    // Issue #104 (`ADR-066`): completing or cancelling a task auto-resolves its active Pulse
    // insights with `Done` (0 LLM tokens, never trips #72 fatigue).
    if matches!(task.status, TaskStatus::Done | TaskStatus::Cancelled) {
        if let Err(err) = state
            .store
            .resolve_insights_by_task(task.id, InsightResolutionReason::Done)
            .await
        {
            tracing::warn!(error = %err, "could not auto-resolve Pulse insights after task status update");
        }
    }
    // Issue #99: a task that is no longer open leaves the vault entity index.
    state.invalidate_entities();
    Ok(Json(task))
}

/// `PATCH /tasks/:id` (Issue #29b): any of the status and the due date. `due_at: null` clears the
/// due date; leaving it out keeps it. Issue #65: also the title (trimmed, 1 to 200 characters) and
/// the notes (`null` or blank clears them, at most 4,000 characters).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskPatch {
    status: Option<TaskStatus>,
    #[serde(default, deserialize_with = "present")]
    due_at: Option<Option<DateTime<Utc>>>,
    title: Option<String>,
    #[serde(default, deserialize_with = "present")]
    notes: Option<Option<String>>,
}

/// A field that is present, even as `null`, is `Some`; an absent one stays `None` (by `default`).
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Trimmed notes, `None` when blank; refused above [`MAX_NOTES_CHARS`].
fn valid_notes(raw: Option<String>) -> Result<Option<String>, ApiError> {
    let Some(notes) = raw else { return Ok(None) };
    let notes = notes.trim();
    if notes.chars().count() > MAX_NOTES_CHARS {
        return Err(ApiError::invalid(format!(
            "notes must have at most {MAX_NOTES_CHARS} characters"
        )));
    }
    Ok((!notes.is_empty()).then(|| notes.to_owned()))
}

pub async fn update_task(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<TaskPatch>,
) -> Result<impl IntoResponse, ApiError> {
    if body.status.is_none() && body.due_at.is_none() && body.title.is_none() && body.notes.is_none() {
        return Err(ApiError::invalid(
            "nothing to change: send status, due_at, title or notes",
        ));
    }
    // Validated before the lookup, so a bad edit never changes anything.
    let title = body.title.as_deref().map(valid_title).transpose()?;
    let notes = body.notes.map(valid_notes).transpose()?;
    to_completion(async move {
        let mut task = state
            .store
            .get_task(id)
            .await?
            .ok_or_else(|| ApiError::not_found("task"))?;
        if let Some(status) = body.status {
            task.status = status;
        }
        if let Some(due_at) = body.due_at {
            task.due_at = due_at;
        }
        if let Some(title) = title {
            task.title = title;
        }
        if let Some(notes) = notes {
            task.notes = notes;
        }
        // The trust stays as stored: an edit never makes an imported task look typed by the user.
        task.updated_at = Utc::now();
        state.store.upsert_task(&task).await?;
        // Issue #104 (`ADR-066`): completing or cancelling a task auto-resolves its active Pulse
        // insights with `Done` (0 LLM tokens, never trips #72 fatigue).
        if matches!(task.status, TaskStatus::Done | TaskStatus::Cancelled) {
            if let Err(err) = state
                .store
                .resolve_insights_by_task(task.id, InsightResolutionReason::Done)
                .await
            {
                tracing::warn!(error = %err, "could not auto-resolve Pulse insights after task patch");
            }
        }
        state.invalidate_entities();
        // Issue #100: an edited title or notes dropped the sealed embedding (in the store); the
        // background embedder makes a new one.
        state.memory_embeddings().nudge();
        Ok(Json(task))
    })
    .await
}

/// `DELETE /tasks/:id` (Issue #65): `204`, or `404` if there is no such task. The audit event
/// carries the id and domain only, never the title.
pub async fn delete_task(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let task = state
            .store
            .get_task(id)
            .await?
            .ok_or_else(|| ApiError::not_found("task"))?;
        if !state.store.delete_task(id).await? {
            return Err(ApiError::not_found("task"));
        }
        // Issue #104 (`ADR-066`): deleting a task auto-resolves its active Pulse insights.
        if let Err(err) = state
            .store
            .resolve_insights_by_task(id, InsightResolutionReason::Done)
            .await
        {
            tracing::warn!(error = %err, "could not auto-resolve Pulse insights after task delete");
        }
        // Issue #99 review: its title leaves RAM now, not when the index expires.
        state.invalidate_entities();
        let mut event = audit_event(actor, "task_deleted", "deleted", json!({ "task_id": id }));
        event.domains = BTreeSet::from([task.domain]);
        state.store.append_audit_event(&event).await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// A memory without its embedding, which is large and of no use to a client.
#[derive(Serialize)]
pub struct MemoryView {
    pub(crate) id: Uuid,
    title: String,
    content: String,
    pub(crate) domain: DomainTag,
    trust: TrustTaint,
    source_refs: Vec<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    /// Issue #78: the memory that replaces this one ("Outdated"). Absent while active.
    #[serde(skip_serializing_if = "Option::is_none")]
    superseded_by: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    superseded_at: Option<DateTime<Utc>>,
    /// Issue #78: when it was archived. Absent while not archived.
    #[serde(skip_serializing_if = "Option::is_none")]
    archived_at: Option<DateTime<Utc>>,
}

impl MemoryView {
    /// The same view with the memory's lifecycle state (Issue #78).
    #[must_use]
    pub fn with_lifecycle(mut self, life: Option<&MemoryLifecycle>) -> Self {
        if let Some(life) = life {
            self.superseded_by = life.superseded_by;
            self.superseded_at = life.superseded_at;
            self.archived_at = life.archived_at;
        }
        self
    }
}

impl From<MemoryEntry> for MemoryView {
    fn from(entry: MemoryEntry) -> Self {
        Self {
            id: entry.id,
            title: entry.title,
            content: entry.content,
            domain: entry.domain,
            trust: entry.trust,
            source_refs: entry.source_refs,
            created_at: entry.created_at,
            updated_at: entry.updated_at,
            superseded_by: None,
            superseded_at: None,
            archived_at: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryQuery {
    q: Option<String>,
    domain: Option<DomainTag>,
    limit: Option<usize>,
    /// Issue #65: the daemon's own chat digests (`source_refs` `thread_distill:…`, ADR-033) are left
    /// out unless this is `true`, so the list shows what the user and connectors saved.
    include_digests: Option<bool>,
    /// Issue #78: also list memories another one superseded ("Outdated"). Off by default.
    include_superseded: Option<bool>,
    /// Issue #78: also list archived memories. Off by default.
    include_archived: Option<bool>,
}

/// Best matches first with `q`, newest first without. Chat digests only with `include_digests=true`.
/// Issue #78: active memories only, unless `include_superseded` / `include_archived` ask for more;
/// then each memory carries its lifecycle state.
pub async fn search_memory(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<MemoryQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let filter = MemoryFilter {
        domain: query.domain,
        limit: Some(clamp(query.limit)),
        exclude_source_ref_prefix: (!query.include_digests.unwrap_or(false))
            .then(|| core_heartbeat::THREAD_DISTILL_REF_PREFIX.to_owned()),
        include_superseded: query.include_superseded.unwrap_or(false),
        include_archived: query.include_archived.unwrap_or(false),
        ..MemoryFilter::default()
    };
    let entries: Vec<MemoryEntry> = match query.q.as_deref().map(str::trim) {
        Some(q) if !q.is_empty() => {
            let hits = state.store.search_memories_fts(q, &filter).await?;
            hits.into_iter().map(|hit| hit.entry).collect()
        }
        _ => state.store.list_memories(&filter).await?,
    };
    let lifecycles = if filter.include_superseded || filter.include_archived {
        let ids: Vec<Uuid> = entries.iter().map(|e| e.id).collect();
        state.store.memory_lifecycles(&ids).await?
    } else {
        std::collections::HashMap::new()
    };
    let memories: Vec<MemoryView> = entries
        .into_iter()
        .map(|entry| {
            let life = lifecycles.get(&entry.id).copied();
            MemoryView::from(entry).with_lifecycle(life.as_ref())
        })
        .collect();
    Ok(Json(json!({ "memories": memories })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewMemory {
    title: String,
    content: String,
    domain: Option<DomainTag>,
}

/// Issue #78: a memory the user saves is deduplicated by its subject (the normalized title, no
/// LLM): the same title and content again replaces the older copy (restorable), the same title
/// with other content is flagged as a possible conflict for the user to settle.
pub async fn create_memory(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(body): ApiJson<NewMemory>,
) -> Result<impl IntoResponse, ApiError> {
    let content = valid_content(body.content)?;
    let now = Utc::now();
    let entry = MemoryEntry {
        id: Uuid::new_v4(),
        title: valid_title(&body.title)?,
        content,
        domain: body.domain.unwrap_or(DomainTag::Notes),
        trust: TrustTaint::TrustedUser,
        source_refs: Vec::new(),
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    let outcome = match core_types::FactKey::subject(&entry.title) {
        Some(key) => Some(state.store.remember_memory(&entry, &key).await?),
        None => {
            state.store.upsert_memory(&entry).await?;
            None
        }
    };
    if let Some(outcome) = outcome.filter(|o| !o.superseded.is_empty() || !o.conflicts.is_empty()) {
        // Ids only, never the text.
        let mut event = audit_event(
            actor,
            "memory_deduplicated",
            "remembered",
            json!({
                "memory_id": entry.id,
                "superseded": outcome.superseded,
                "conflicts": outcome.conflicts,
            }),
        );
        event.domains = BTreeSet::from([entry.domain]);
        state.store.append_audit_event(&event).await?;
    }
    // Issue #41: embedded locally in the background, if at all; the write never waits for it.
    state.memory_embeddings().nudge();
    state.invalidate_entities();
    let life = state.store.memory_lifecycles(&[entry.id]).await?;
    let view = MemoryView::from(entry.clone()).with_lifecycle(life.get(&entry.id));
    Ok((StatusCode::CREATED, Json(view)))
}

/// Memory content as given (only checked, never trimmed), 1 to [`MAX_MEMORY_CONTENT_CHARS`].
fn valid_content(content: String) -> Result<String, ApiError> {
    if content.trim().is_empty() {
        return Err(ApiError::invalid("content must not be empty"));
    }
    if content.chars().count() > MAX_MEMORY_CONTENT_CHARS {
        return Err(ApiError::invalid(format!(
            "content must have at most {MAX_MEMORY_CONTENT_CHARS} characters"
        )));
    }
    Ok(content)
}

/// `PATCH /memory/:id` (Issue #65): any of the title, content and domain.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryPatch {
    title: Option<String>,
    content: Option<String>,
    domain: Option<DomainTag>,
}

/// Edits a memory in place. The stored trust is kept (the store only ever combines it with the
/// new one), so an edit never makes an imported memory look typed by the user. A changed title or
/// content drops the sealed embedding (in the store), and the background embedder is nudged so
/// semantic recall picks up the new text.
///
/// A memory's domain is bound into its encryption and immutable in the store, so a new domain
/// moves it: the memory is written under a new id first, then the old row is removed (a crash in
/// between leaves a duplicate, never a loss). The answer carries the new id.
pub async fn update_memory(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<MemoryPatch>,
) -> Result<impl IntoResponse, ApiError> {
    if body.title.is_none() && body.content.is_none() && body.domain.is_none() {
        return Err(ApiError::invalid(
            "nothing to change: send title, content or domain",
        ));
    }
    let title = body.title.as_deref().map(valid_title).transpose()?;
    let content = body.content.map(valid_content).transpose()?;
    to_completion(async move {
        let mut entry = state
            .store
            .get_memory(id)
            .await?
            .ok_or_else(|| ApiError::not_found("memory"))?;
        if let Some(title) = title {
            entry.title = title;
        }
        if let Some(content) = content {
            entry.content = content;
        }
        entry.embedding = None;
        entry.updated_at = Utc::now();
        let old_domain = entry.domain;
        let moved = body.domain.is_some_and(|domain| domain != old_domain);
        // Issue #78: a move writes a new row, which would come back active; an outdated or
        // archived memory is restored first.
        if moved
            && !state
                .store
                .memory_lifecycles(&[id])
                .await?
                .get(&id)
                .is_none_or(MemoryLifecycle::is_active)
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "memory_inactive",
                "Restore this memory before moving it to another domain.",
            ));
        }
        if let Some(domain) = body.domain {
            entry.domain = domain;
        }
        if moved {
            entry.id = Uuid::new_v4();
            state.store.upsert_memory(&entry).await?;
            if !state.store.delete_memory(id).await? {
                let _ = state.store.delete_memory(entry.id).await;
                return Err(ApiError::not_found("memory"));
            }
        } else {
            state.store.upsert_memory(&entry).await?;
        }
        let stored = state
            .store
            .get_memory(entry.id)
            .await?
            .ok_or_else(|| ApiError::not_found("memory"))?;
        let mut event = audit_event(
            actor,
            "memory_updated",
            "updated",
            json!({ "memory_id": id, "new_id": moved.then_some(stored.id) }),
        );
        event.domains = BTreeSet::from([old_domain, stored.domain]);
        state.store.append_audit_event(&event).await?;
        state.memory_embeddings().nudge();
        state.invalidate_entities();
        Ok(Json(MemoryView::from(stored)))
    })
    .await
}

/// `DELETE /memory/:id` (Issue #65): `204`, or `404` if there is no such memory. Its embedding
/// goes with the row. The audit event carries the id and domain only, never the text.
pub async fn delete_memory(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let entry = state
            .store
            .get_memory(id)
            .await?
            .ok_or_else(|| ApiError::not_found("memory"))?;
        if !state.store.delete_memory(id).await? {
            return Err(ApiError::not_found("memory"));
        }
        // Issue #99 review: its title (a contact's name) leaves RAM now.
        state.invalidate_entities();
        let mut event = audit_event(actor, "memory_deleted", "deleted", json!({ "memory_id": id }));
        event.domains = BTreeSet::from([entry.domain]);
        state.store.append_audit_event(&event).await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

/// The policy the user last saved, if any.
pub async fn load_policy(store: &SqliteStore) -> StoreResult<Option<PrivacyPolicy>> {
    match store.get_secret(POLICY_KEY).await? {
        Some(json) => Ok(Some(serde_json::from_slice(&json)?)),
        None => Ok(None),
    }
}

/// Vault key of the strict-local latch: the `config.toml` policy that was in force when
/// `POST /privacy/strict-local` was used while the file pins the policy.
pub const STRICT_LATCH_KEY: &str = "privacy_strict_latch_v1";

/// The policy to start with.
///
/// If `config.toml` pins the policy (`pinned`: it has `preset` or `[privacy]`), the file wins
/// (ADR-014), with one exception: a strict-local latch set under the very same file policy keeps
/// it tightened, so that a restart never undoes the panic button. Editing the file's privacy
/// settings clears the latch.
///
/// Otherwise the saved policy wins, or else the one from the file. `preset = "strict_local"` in
/// the file also tightens a saved policy, for good, either way. No other preset changes a saved
/// policy, because that could loosen it.
pub async fn initial_policy(
    store: &SqliteStore,
    config: &AppConfig,
    pinned: bool,
) -> StoreResult<PrivacyPolicy> {
    let saved = load_policy(store).await?;
    let saved = match (saved, config.preset) {
        (Some(saved), Some(PrivacyPreset::StrictLocal)) => {
            let strict = saved.tightened_to_strict_local();
            if strict != saved {
                warn!("the configuration file asks for strict_local; tightening the saved privacy policy");
                save_policy(store, &strict).await?;
                let event = audit_event(
                    Actor::ConfigFile,
                    "privacy_policy",
                    "tightened",
                    json!(strict),
                );
                store.append_audit_event(&event).await?;
            }
            Some(strict)
        }
        (saved, _) => saved,
    };
    if pinned {
        let latch: Option<PrivacyPolicy> = match store.get_secret(STRICT_LATCH_KEY).await? {
            Some(json) => serde_json::from_slice(&json).ok(),
            None => None,
        };
        return Ok(match latch {
            Some(latched) if latched == config.privacy => {
                warn!("strict-local was turned on and stays on until the privacy settings in the configuration file change");
                config.privacy.tightened_to_strict_local()
            }
            Some(_) => {
                info!("the privacy settings in the configuration file changed; the strict-local latch is cleared");
                store.delete_secret(STRICT_LATCH_KEY).await?;
                config.privacy.clone()
            }
            None => {
                if saved.as_ref().is_some_and(|saved| *saved != config.privacy) {
                    info!("the privacy policy is set in the configuration file, which takes precedence over the saved one");
                }
                config.privacy.clone()
            }
        });
    }
    let Some(saved) = saved else {
        return Ok(config.privacy.clone());
    };
    if let Some(preset) = config.preset {
        if !saved.matches_preset(preset) {
            info!(?preset, "the saved privacy policy differs from the preset in the configuration file and stays in effect");
        }
    }
    Ok(saved)
}

pub(crate) async fn save_policy(store: &SqliteStore, policy: &PrivacyPolicy) -> StoreResult<()> {
    store
        .put_secret(POLICY_KEY, &serde_json::to_vec(policy)?)
        .await
}

pub async fn get_policy(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.router.policy().await)
}

/// Replaces the whole policy. Domains left out become `local_only`.
pub async fn put_policy(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(mut policy): ApiJson<PrivacyPolicy>,
) -> Result<impl IntoResponse, ApiError> {
    if state.setup.managed.privacy {
        return Err(crate::setup::managed_error("The privacy policy"));
    }
    let budget = policy.monthly_cloud_budget_usd;
    if !budget.is_finite() || budget < 0.0 {
        return Err(ApiError::invalid(
            "monthly_cloud_budget_usd must be zero or more",
        ));
    }
    for domain in DomainTag::ALL {
        policy
            .domain_policies
            .entry(domain)
            .or_insert(DomainPolicy::LocalOnly);
    }
    to_completion(async move {
        let _ordered = state.policy_write.lock().await;
        save_policy(&state.store, &policy).await?;
        state.router.update_policy(policy.clone()).await;
        if core_router::is_strict_local_policy(&policy) {
            state.ask_cloud_drafts.forget_all();
        }
        let event = audit_event(actor, "privacy_policy", "updated", json!(policy));
        state.store.append_audit_event(&event).await?;
        Ok(Json(policy))
    })
    .await
}

/// Makes the policy at least as strict as the `strict_local` preset. Unlike [`put_policy`] this is also
/// for devices: whoever holds one can only close things with it.
pub async fn tighten_policy(
    State(state): State<AppState>,
    actor: Actor,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let _ordered = state.policy_write.lock().await;
        let policy = state.router.policy().await.tightened_to_strict_local();
        // First, so that it is in effect even if it cannot be saved.
        state.router.update_policy(policy.clone()).await;
        // Issue #91 (`ADR-074`): drop any pending ask-cloud drafts when StrictLocal activates.
        state.ask_cloud_drafts.forget_all();
        save_policy(&state.store, &policy).await?;
        // With a pinned policy the file wins at the next start; the latch keeps this until the
        // file's privacy settings change.
        if let Some(pinned) = &state.setup.pinned_policy {
            state
                .store
                .put_secret(STRICT_LATCH_KEY, &serde_json::to_vec(pinned).map_err(ApiError::internal)?)
                .await?;
        }
        let event = audit_event(actor, "privacy_policy", "tightened", json!(policy));
        state.store.append_audit_event(&event).await?;
        Ok(Json(policy))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditQuery {
    event_type: Option<String>,
    limit: Option<usize>,
    /// Issue #117: opaque keyset cursor (`<created_at>~<id>`) from the previous page's `next_cursor`.
    before: Option<String>,
    /// Issue #117: optional case-insensitive search string (max 200 chars, never logged).
    q: Option<String>,
}

/// Issue #117: keyset-paginated audit log with bounded in-RAM decrypted search.
///
/// The search query `q` is never logged or audited.
pub async fn list_audit(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<AuditQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let before = query
        .before
        .as_deref()
        .map(|raw| {
            AuditCursor::decode(raw)
                .ok_or_else(|| ApiError::invalid("before is not a cursor from this list"))
        })
        .transpose()?;
    let q = match query.q.as_deref().map(str::trim) {
        Some(q) if q.chars().count() > MAX_AUDIT_QUERY_CHARS => {
            return Err(ApiError::invalid(format!(
                "q must have at most {MAX_AUDIT_QUERY_CHARS} characters"
            )));
        }
        Some(q) if !q.is_empty() => Some(q.to_owned()),
        _ => None,
    };
    let page = state
        .store
        .query_audit_page(&AuditFilter {
            event_type: query.event_type,
            before_created_at: before.as_ref().map(|c| c.created_at),
            before_id: before.as_ref().map(|c| c.id),
            query: q,
            limit: Some(clamp(query.limit)),
            ..AuditFilter::default()
        })
        .await?;
    let next_cursor = page.next_cursor.as_ref().map(AuditCursor::encode);
    Ok(Json(json!({
        "events": page.events,
        "next_cursor": next_cursor,
        "has_more": page.has_more,
    })))
}

/// Metadata-only sync cursor status for every connector that has synced at least once.
/// Never exposes raw or encrypted cursor blobs, tokens, or URLs.
pub async fn connector_status(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let connectors = state.store.list_sync_cursor_statuses().await?;
    // Metadata only: kind, slug, origin (`config` or `vault`), preset and whether it is polled.
    let configured = crate::connectors::configured(&state).await?;
    Ok(Json(json!({ "connectors": connectors, "configured": configured })))
}

/// Marks a proactive insight acknowledged (idempotent) and writes a metadata-only audit event on
/// first transition. Returns `404` only if the insight ID does not exist.
pub async fn acknowledge_insight(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let Some(transitioned) = state.store.acknowledge_insight_idempotent(id).await? else {
            return Err(ApiError::not_found("insight"));
        };
        if transitioned {
            let event = audit_event(
                actor,
                "insight_acknowledged",
                "acknowledged",
                json!({ "insight_id": id }),
            );
            state.store.append_audit_event(&event).await?;
            // Issue #72: a dismissal counts toward the rule's fatigue guard.
            crate::notifications::record_outcome(
                &state,
                actor,
                id,
                crate::notifications::InsightOutcome::Dismissed,
            )
            .await;
        }
        Ok(Json(json!({ "id": id, "acknowledged": true })))
    })
    .await
}

/// Issue #69: the longest snooze, 7 days.
pub const MAX_SNOOZE_MINUTES: u32 = 7 * 24 * 60;
/// Issue #69: the snooze when the body names none, 1 hour.
pub const DEFAULT_SNOOZE_MINUTES: u32 = 60;

/// `POST /insights/:id/snooze`. `minutes` is 1 to [`MAX_SNOOZE_MINUTES`], 60 when left out.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnoozeRequest {
    #[serde(default = "default_snooze_minutes")]
    minutes: u32,
}

fn default_snooze_minutes() -> u32 {
    DEFAULT_SNOOZE_MINUTES
}

/// Issue #69: hides an insight from Pulse for `minutes`; it comes back by itself afterwards.
/// Answers `{ id, snoozed_until }`, `400` for minutes outside 1 to 7 days, `404` for an unknown
/// id. The audit event carries the id and the minutes only.
pub async fn snooze_insight(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<SnoozeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    if !(1..=MAX_SNOOZE_MINUTES).contains(&body.minutes) {
        return Err(ApiError::invalid(format!(
            "minutes must be 1 to {MAX_SNOOZE_MINUTES}"
        )));
    }
    to_completion(async move {
        let until = Utc::now() + chrono::Duration::minutes(i64::from(body.minutes));
        if !state.store.snooze_insight(id, until).await? {
            return Err(ApiError::not_found("insight"));
        }
        let event = audit_event(
            actor,
            "insight_snoozed",
            "snoozed",
            json!({ "insight_id": id, "minutes": body.minutes }),
        );
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({ "id": id, "snoozed_until": until })))
    })
    .await
}

/// Issue #69: "Mark done". Acknowledges the insight and, in the same transaction, completes the
/// one task it is about, if it has one that is still open. Answers
/// `{ id, acknowledged: true, task_id, task_completed }`; `404` for an unknown id. Repeating it is
/// harmless. The audit event carries ids only.
pub async fn complete_insight(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let Some(done) = state.store.complete_insight(id, Utc::now()).await? else {
            return Err(ApiError::not_found("insight"));
        };
        // Issue #72: acting on an insight ends its rule's dismissal streak.
        crate::notifications::record_outcome(
            &state,
            actor,
            id,
            crate::notifications::InsightOutcome::Done,
        )
        .await;
        if done.newly_acknowledged || done.task_completed {
            let event = audit_event(
                actor,
                "insight_done",
                "done",
                json!({
                    "insight_id": id,
                    "task_id": done.task_id,
                    "task_completed": done.task_completed,
                }),
            );
            state.store.append_audit_event(&event).await?;
        }
        Ok(Json(json!({
            "id": id,
            "acknowledged": true,
            "task_id": done.task_id,
            "task_completed": done.task_completed,
        })))
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinanceTransactionQuery {
    account: Option<String>,
    category: Option<String>,
    merchant_contains: Option<String>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    limit: Option<usize>,
}

pub async fn list_finance_transactions(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<FinanceTransactionQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let transactions = state
        .store
        .query_transactions(&LedgerFilter {
            account: query.account,
            category: query.category,
            merchant_contains: query.merchant_contains,
            since: query.since,
            until: query.until,
            limit: Some(clamp_dogfood(query.limit)),
            ..LedgerFilter::default()
        })
        .await?;
    Ok(Json(json!({ "transactions": transactions })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthMetricQuery {
    metric_type: Option<String>,
    source: Option<String>,
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    limit: Option<usize>,
}

pub async fn list_health_metrics(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<HealthMetricQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let metrics = state
        .store
        .query_health_metrics(&HealthMetricFilter {
            metric_type: query.metric_type,
            source: query.source,
            since: query.since,
            until: query.until,
            limit: Some(clamp_dogfood(query.limit)),
            ..HealthMetricFilter::default()
        })
        .await?;
    Ok(Json(json!({ "metrics": metrics })))
}

#[cfg(test)]
#[path = "records_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "insights_tests.rs"]
mod insights_tests;
