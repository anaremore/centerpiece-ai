use std::collections::BTreeSet;

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use chrono::{DateTime, Utc};
use core_store::{
    AuditFilter, AuditStore, HealthMetricFilter, InsightFilter, InsightStore, LedgerFilter,
    LedgerStore, MemoryFilter, MemoryStore, SecretVaultStore, SqliteStore, StoreResult,
    SyncCursorStore, TaskFilter, TaskStore, ThreadStore, TimeSeriesStore,
};
use core_types::{
    AppConfig, AuditEvent, BrandInfo, ChatThread, DomainPolicy, DomainTag, MemoryEntry, PrivacyPolicy, PrivacyPreset,
    TaskItem, TaskStatus, TrustTaint,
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
    let insights = state
        .store
        .list_insights(&InsightFilter {
            unacknowledged_only: true,
            limit: Some(DEFAULT_LIMIT),
            ..InsightFilter::default()
        })
        .await?;
    Ok(Json(json!({
        "insights": insights,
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
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewThread {
    title: String,
}

pub async fn create_thread(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<NewThread>,
) -> Result<impl IntoResponse, ApiError> {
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
    Ok(Json(task))
}

/// `PATCH /tasks/:id` (Issue #29b): any of the status and the due date. `due_at: null` clears the
/// due date; leaving it out keeps it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskPatch {
    status: Option<TaskStatus>,
    #[serde(default, deserialize_with = "present")]
    due_at: Option<Option<DateTime<Utc>>>,
}

/// A field that is present, even as `null`, is `Some`; an absent one stays `None` (by `default`).
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

pub async fn update_task(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<TaskPatch>,
) -> Result<impl IntoResponse, ApiError> {
    if body.status.is_none() && body.due_at.is_none() {
        return Err(ApiError::invalid("nothing to change: send status or due_at"));
    }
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
    task.updated_at = Utc::now();
    state.store.upsert_task(&task).await?;
    Ok(Json(task))
}

/// A memory without its embedding, which is large and of no use to a client.
#[derive(Serialize)]
pub struct MemoryView {
    id: Uuid,
    title: String,
    content: String,
    domain: DomainTag,
    trust: TrustTaint,
    source_refs: Vec<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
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
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryQuery {
    q: Option<String>,
    domain: Option<DomainTag>,
    limit: Option<usize>,
}

/// Best matches first with `q`, newest first without.
pub async fn search_memory(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<MemoryQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let filter = MemoryFilter {
        domain: query.domain,
        limit: Some(clamp(query.limit)),
        ..MemoryFilter::default()
    };
    let memories: Vec<MemoryView> = match query.q.as_deref().map(str::trim) {
        Some(q) if !q.is_empty() => {
            let hits = state.store.search_memories_fts(q, &filter).await?;
            hits.into_iter().map(|hit| hit.entry.into()).collect()
        }
        _ => {
            let entries = state.store.list_memories(&filter).await?;
            entries.into_iter().map(Into::into).collect()
        }
    };
    Ok(Json(json!({ "memories": memories })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewMemory {
    title: String,
    content: String,
    domain: Option<DomainTag>,
}

pub async fn create_memory(
    State(state): State<AppState>,
    ApiJson(body): ApiJson<NewMemory>,
) -> Result<impl IntoResponse, ApiError> {
    if body.content.trim().is_empty() {
        return Err(ApiError::invalid("content must not be empty"));
    }
    let now = Utc::now();
    let entry = MemoryEntry {
        id: Uuid::new_v4(),
        title: valid_title(&body.title)?,
        content: body.content,
        domain: body.domain.unwrap_or(DomainTag::Notes),
        trust: TrustTaint::TrustedUser,
        source_refs: Vec::new(),
        embedding: None,
        created_at: now,
        updated_at: now,
    };
    state.store.upsert_memory(&entry).await?;
    // Issue #41: embedded locally in the background, if at all; the write never waits for it.
    state.memory_embeddings().nudge();
    Ok((StatusCode::CREATED, Json(MemoryView::from(entry))))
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
}

pub async fn list_audit(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<AuditQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let events = state
        .store
        .query_audit_events(&AuditFilter {
            event_type: query.event_type,
            limit: Some(clamp(query.limit)),
            ..AuditFilter::default()
        })
        .await?;
    Ok(Json(json!({ "events": events })))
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
        }
        Ok(Json(json!({ "id": id, "acknowledged": true })))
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
