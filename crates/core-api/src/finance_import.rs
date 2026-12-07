//! `POST /api/v1/finance/import` (Issue #76): one bank statement (OFX, QFX or a bank CSV) dropped
//! in the web app, parsed by the same code as the drop folder.
//!
//! The body is `{"filename": "...", "content": "...", "account": "..."}` (`deny_unknown_fields`,
//! `filename` and `account` optional). It is copied into memory that is wiped on drop, as is the
//! statement text; buffers inside the HTTP stack and `serde_json` are beyond reach (best effort,
//! as for voice memos). Every stored record is `DomainTag::Finance` + `UntrustedExternal`, whatever
//! the caller sends (the connector drops anything else), and is deduplicated through `IngestSink`.
//! The audit event carries counts only.
//!
//! On this machine the body may be up to [`MAX_FINANCE_IMPORT_BODY_BYTES`]; paired devices reach
//! it through the E2EE session, whose general body limit (256 KiB) applies.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{FromRequest, Request, State},
    http::StatusCode,
    Json,
};
use chrono::Utc;
use core_connectors::{
    parse_finance_import, ConnectorError, FinanceImport, IngestRecord, IngestSink,
    FINANCE_IMPORT_DEFAULT_ACCOUNT, MAX_FINANCE_IMPORT_BYTES,
};
use core_store::AuditStore;
use core_types::{DomainTag, TrustTaint};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::{auth::Actor, error::ApiError, records::audit_event, to_completion, AppState};

/// Largest request body: the statement JSON-escaped (newlines and quotes double), plus room for
/// the other fields.
pub const MAX_FINANCE_IMPORT_BODY_BYTES: usize = MAX_FINANCE_IMPORT_BYTES * 2 + 64 * 1024;
/// Longest file name accepted (it only helps tell OFX from CSV and is never stored).
const MAX_FILENAME_CHARS: usize = 255;
/// Longest account label accepted for bank CSV rows without an account column.
const MAX_ACCOUNT_CHARS: usize = 64;
/// Row errors echoed back (they name row numbers, never cell contents).
const MAX_ERROR_SAMPLES: usize = 3;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportRequest {
    #[serde(default)]
    filename: Option<String>,
    content: String,
    #[serde(default)]
    account: Option<String>,
}

/// Copies the body into memory we wipe, and wipes the transport's copy where we hold the only
/// reference to it.
fn take_body(body: Bytes) -> Zeroizing<Vec<u8>> {
    let copy = Zeroizing::new(body.to_vec());
    if let Ok(mut original) = body.try_into_mut() {
        original.zeroize();
    }
    copy
}

fn too_large() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "invalid_request",
        format!("A statement may be at most {} MiB.", MAX_FINANCE_IMPORT_BYTES / (1024 * 1024)),
    )
}

pub async fn import(
    State(state): State<AppState>,
    actor: Actor,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let body = match Bytes::from_request(request, &()).await {
        Ok(body) => take_body(body),
        Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return Err(too_large())
        }
        Err(_) => return Err(ApiError::invalid("the request body is incomplete")),
    };
    let parsed: ImportRequest = serde_json::from_slice(&body).map_err(|_| {
        ApiError::invalid("send {\"filename\": \"...\", \"content\": \"...\"} with the statement text")
    })?;
    drop(body);
    let content = Zeroizing::new(parsed.content);
    if content.trim().is_empty() {
        return Err(ApiError::invalid("the statement is empty"));
    }
    if content.len() > MAX_FINANCE_IMPORT_BYTES {
        return Err(too_large());
    }
    let filename = parsed.filename.filter(|f| !f.trim().is_empty());
    if filename.as_ref().is_some_and(|f| f.chars().count() > MAX_FILENAME_CHARS) {
        return Err(ApiError::invalid("the file name is too long"));
    }
    let account = match parsed.account.as_deref().map(str::trim) {
        None | Some("") => FINANCE_IMPORT_DEFAULT_ACCOUNT.to_owned(),
        Some(account) if account.chars().count() > MAX_ACCOUNT_CHARS || account.chars().any(char::is_control) => {
            return Err(ApiError::invalid("the account name is too long or has control characters"))
        }
        Some(account) => account.to_owned(),
    };

    let FinanceImport { format, output } = tokio::task::spawn_blocking(move || {
        parse_finance_import(filename.as_deref(), content.as_bytes(), &account, Utc::now())
    })
    .await
    .map_err(|_| ApiError::internal("the statement parser panicked"))?
    .map_err(|err| match err {
        ConnectorError::PayloadTooLarge { .. } => too_large(),
        ConnectorError::ParseError(message) => ApiError::invalid(message),
        other => ApiError::internal(other),
    })?;

    let error_count = output.errors.len();
    let samples: Vec<String> = output.errors.iter().take(MAX_ERROR_SAMPLES).cloned().collect();
    if output.items.is_empty() {
        let first = samples.first().cloned().unwrap_or_else(|| "it has no transactions".to_owned());
        return Err(ApiError::invalid(format!("Nothing could be imported: {first}")));
    }
    let transactions = output
        .items
        .iter()
        .filter(|i| matches!(i.record.as_local_ref(), IngestRecord::LedgerTransaction(_)))
        .count();
    let balances = output.items.len() - transactions;

    to_completion(async move {
        // A fresh sink: its in-memory seen set must not outlive a "forget".
        let sink = IngestSink::new(Arc::clone(&state.store));
        let (mut stored, mut duplicates) = (0_usize, 0_usize);
        for item in output.items {
            match sink.persist_item(item).await {
                Ok(true) => stored += 1,
                Ok(false) => duplicates += 1,
                Err(err) => return Err(ApiError::internal(err)),
            }
        }
        let detail = json!({
            "format": format,
            "transactions": transactions,
            "balances": balances,
            "stored": stored,
            "duplicates": duplicates,
            "errors": error_count,
        });
        let mut event = audit_event(actor, "finance_import", "imported", detail);
        event.trust = TrustTaint::UntrustedExternal;
        event.domains = BTreeSet::from([DomainTag::Finance]);
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({
            "format": format,
            "transactions": transactions,
            "balances": balances,
            "stored": stored,
            "duplicates": duplicates,
            "errors": error_count,
            "error_samples": samples,
        })))
    })
    .await
}

#[cfg(test)]
#[path = "finance_import_tests.rs"]
mod tests;
