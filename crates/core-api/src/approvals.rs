//! The queue of tool calls that wait for the user's approval, and the tools that can be called.
//!
//! A client only ever names an approval. What is executed is the call stored on the daemon, and
//! [`core_mcp::McpHost`] decides whether that is allowed. Approving a call is not consent to send it to
//! a cloud service. That is asked separately, like for a chat message (ADR-011).

use std::collections::BTreeSet;

use axum::{
    body::Bytes,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use core_mcp::{EffectClass, McpError, McpServerLocality};
use core_store::{ApprovalFilter, ApprovalStore, AuditStore};
use core_types::{ApprovalStatus, CloudGateError, DomainTag, PendingApproval, TrustTaint};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson, ApiPath, ApiQuery},
    records::{audit_event, clamp},
    to_completion, AppState,
};

#[derive(Serialize)]
struct ApprovalView {
    id: Uuid,
    server_name: String,
    tool_name: String,
    /// The complete call, with all its arguments.
    human_diff: String,
    status: ApprovalStatus,
    requested_at: DateTime<Utc>,
    decided_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    /// Where the arguments came from. Unknown for calls proposed by a scheduled job.
    domains: Option<BTreeSet<DomainTag>>,
    trust: TrustTaint,
}

impl ApprovalView {
    fn new(approval: PendingApproval, now: DateTime<Utc>) -> Self {
        let is_open = matches!(
            approval.status,
            ApprovalStatus::Pending | ApprovalStatus::Approved
        );
        Self {
            id: approval.id,
            server_name: approval.server_name,
            tool_name: approval.tool_name,
            human_diff: approval.human_diff,
            status: if is_open && approval.expires_at <= now {
                ApprovalStatus::Expired
            } else {
                approval.status
            },
            requested_at: approval.requested_at,
            decided_at: approval.decided_at,
            expires_at: approval.expires_at,
            trust: approval
                .provenance
                .as_ref()
                .map_or(TrustTaint::UntrustedExternal, |p| p.trust),
            domains: approval.provenance.map(|p| p.domains),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalQuery {
    status: Option<ApprovalStatus>,
    limit: Option<usize>,
}

/// Newest first.
pub async fn list(
    State(state): State<AppState>,
    ApiQuery(query): ApiQuery<ApprovalQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let now = Utc::now();
    let approvals = state
        .store
        .list_approvals(&ApprovalFilter {
            // Nothing marks an approval as expired in the store when its time is up.
            status: query.status.filter(|s| *s != ApprovalStatus::Expired),
            limit: Some(clamp(query.limit)),
        })
        .await?;
    let approvals: Vec<_> = approvals
        .into_iter()
        .map(|approval| ApprovalView::new(approval, now))
        .filter(|approval| query.status.is_none_or(|status| approval.status == status))
        .collect();
    Ok(Json(json!({ "approvals": approvals })))
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Approved,
    Rejected,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewDecision {
    decision: Decision,
}

async fn find(state: &AppState, id: Uuid) -> Result<PendingApproval, ApiError> {
    state
        .store
        .get_approval(id)
        .await?
        .ok_or_else(|| ApiError::not_found("approval"))
}

/// Who did what with an approval. The host records what became of the call under the same id.
async fn record(
    state: &AppState,
    actor: Actor,
    approval: &PendingApproval,
    outcome: &str,
) -> Result<(), ApiError> {
    let detail = json!({
        "approval_id": approval.id,
        "server_id": approval.server_name,
        "tool_name": approval.tool_name,
    });
    let mut event = audit_event(actor, "approval", outcome, detail);
    if let Some(provenance) = &approval.provenance {
        event.domains = provenance.domains.clone();
        event.trust = provenance.trust;
    }
    Ok(state.store.append_audit_event(&event).await?)
}

/// Decides a pending approval, once and for all. Does not execute it.
pub async fn decide(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(body): ApiJson<NewDecision>,
) -> Result<impl IntoResponse, ApiError> {
    let (status, outcome) = match body.decision {
        Decision::Approved => (ApprovalStatus::Approved, "approved"),
        Decision::Rejected => (ApprovalStatus::Denied, "rejected"),
    };
    to_completion(async move {
        let now = Utc::now();
        let decided = state.store.decide_approval(id, status, now).await?;
        let approval = find(&state, id).await?;
        if !decided {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "approval_closed",
                "This approval has expired or was already decided.",
            ));
        }
        record(&state, actor, &approval, outcome).await?;
        Ok(Json(ApprovalView::new(approval, now)))
    })
    .await
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    /// Answers an earlier `consent_required` error for this same approval with "allow once".
    consent_token: Option<String>,
}

/// Runs an approved call, at most once. The request body may be empty.
pub async fn execute(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let body: Execution = if body.is_empty() {
        Execution::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| ApiError::invalid("the body may only contain consent_token"))?
    };
    let approval = find(&state, id).await?;
    let consent = match &body.consent_token {
        Some(token) => {
            let grant = state.consents.redeem_for_approval(token, id, Utc::now());
            Some(grant.ok_or_else(|| {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "consent_invalid",
                    "This permission has expired or was already used.",
                )
            })?)
        }
        None => None,
    };
    to_completion(async move {
        record(&state, actor, &approval, "execution_requested").await?;
        let policy = state.router.policy().await;
        let result = state
            .mcp
            .execute_approved(id, &policy, consent.as_ref())
            .await;
        let error = match result {
            Ok(output) => {
                record(&state, actor, &approval, "executed").await?;
                let result = output.as_local_ref();
                return Ok(Json(json!({
                    "status": ApprovalStatus::Executed,
                    "is_error": result.is_error,
                    "text": result.text(),
                    "structured_content": result.structured_content,
                    "domains": output.domains(),
                    "trust": output.trust(),
                }))
                .into_response());
            }
            Err(error) => error,
        };
        if let McpError::CloudGate(CloudGateError::ConsentRequired { domains, trust }) = error {
            record(&state, actor, &approval, "consent_required").await?;
            let (token, expires_at) =
                state
                    .consents
                    .ask_for_approval(id, domains.clone(), trust, Utc::now());
            let question = json!({
                "error": {
                    "code": "consent_required",
                    "message": "This call sends data to a cloud service.",
                },
                "consent_token": token,
                "expires_at": expires_at,
                "domains": domains,
                "trust": trust,
            });
            return Ok((StatusCode::CONFLICT, Json(question)).into_response());
        }
        let (outcome, error) = refusal(error);
        record(&state, actor, &approval, outcome).await?;
        Err(error)
    })
    .await
}

/// `McpError` never carries arguments or text from a server, so its wording can be shown.
fn refusal(err: McpError) -> (&'static str, ApiError) {
    let (outcome, status, code) = match err {
        McpError::ApprovalNotFound(_) => ("refused", StatusCode::NOT_FOUND, "not_found"),
        McpError::ApprovalNotExecutable { .. } | McpError::ApprovalExpired(_) => {
            ("refused", StatusCode::CONFLICT, "approval_not_executable")
        }
        McpError::ApprovalMismatch(_) => ("refused", StatusCode::CONFLICT, "approval_mismatch"),
        McpError::ApprovalIntegrity(_) => ("refused", StatusCode::CONFLICT, "approval_integrity"),
        McpError::CloudGate(_) => ("refused", StatusCode::FORBIDDEN, "privacy_blocked"),
        McpError::UnattendedRefused => ("refused", StatusCode::FORBIDDEN, "unattended_refused"),
        McpError::UnknownServer
        | McpError::UnknownTool
        | McpError::InvalidArguments(_)
        | McpError::InvalidConfig(_) => ("refused", StatusCode::CONFLICT, "tool_unavailable"),
        // Sent, or perhaps sent. The approval is used up.
        McpError::Timeout
        | McpError::ResponseTooLarge
        | McpError::Protocol(_)
        | McpError::Connection(_) => ("failed", StatusCode::BAD_GATEWAY, "tool_failed"),
        McpError::Store(_) | McpError::Internal(_) => return ("failed", ApiError::internal(err)),
    };
    let message = if status == StatusCode::BAD_GATEWAY {
        format!("{err}. The tool may or may not have acted.")
    } else {
        err.to_string()
    };
    (outcome, ApiError::new(status, code, message))
}

#[derive(Serialize)]
struct ToolView {
    server_id: String,
    name: String,
    /// Written by the server.
    description: String,
    effect: EffectClass,
    domain: Option<DomainTag>,
    locality: Option<McpServerLocality>,
}

pub async fn list_tools(State(state): State<AppState>) -> impl IntoResponse {
    let tools: Vec<_> = state
        .mcp
        .tools()
        .into_iter()
        .map(|tool| ToolView {
            domain: state.mcp.domain(&tool.server_id),
            locality: state.mcp.locality(&tool.server_id),
            server_id: tool.server_id,
            name: tool.name,
            description: tool.description,
            effect: tool.effect,
        })
        .collect();
    Json(json!({ "tools": tools }))
}
