use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use core_store::{SyncCursor, SyncCursorStore};
use core_types::{DomainTag, LedgerTransaction, TrustTaint};
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use crate::drop_folder::parse_amount_cents;
use crate::error::ConnectorError;
use crate::http::{
    build_basic_auth_header, build_http_client, cursor_scope_hash, finalize_capped_errors,
    map_reqwest_error, percent_decode_userinfo, push_capped_error, read_bounded_body,
    validate_connector_url, DEFAULT_HTTP_TIMEOUT, MAX_ITEMS_PER_POLL,
};
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};
use crate::webhook::validate_timestamp_bounds;

/// Lookback overlap window (7 days) subtracted from the stored SimpleFIN cursor when
/// requesting `?start-date=...` so slower-settling institutions are never skipped.
pub const SIMPLEFIN_LOOKBACK_SECS: i64 = 7 * 24 * 60 * 60;

const SIMPLEFIN_CURSOR_KIND: &str = "simplefin";

/// Configuration for the SimpleFIN Bridge poller.
///
/// The SimpleFIN Access URL embeds HTTP Basic Auth credentials (`https://user:pass@host/path`),
/// so it is stored in `Zeroizing<String>` and redacted in `Debug` and all error messages.
#[derive(Clone)]
pub struct SimplefinConfig {
    pub source: IngestSourceConfig,
    pub access_url: Zeroizing<String>,
    pub timeout: Duration,
    pub max_payload_bytes: usize,
    pub max_items_per_poll: usize,
}

impl fmt::Debug for SimplefinConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimplefinConfig")
            .field("source", &self.source)
            .field("access_url", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("max_items_per_poll", &self.max_items_per_poll)
            .finish()
    }
}

impl SimplefinConfig {
    pub fn new(
        source: IngestSourceConfig,
        access_url: impl Into<String>,
    ) -> Result<Self, ConnectorError> {
        source.validate()?;
        let raw = access_url.into();
        let _ = parse_simplefin_access_url(&raw)?;
        Ok(Self {
            source,
            access_url: Zeroizing::new(raw),
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_items_per_poll: MAX_ITEMS_PER_POLL,
        })
    }

    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_max_payload_bytes(mut self, max_payload_bytes: usize) -> Self {
        self.max_payload_bytes = max_payload_bytes;
        self
    }

    #[must_use]
    pub fn with_max_items_per_poll(mut self, max_items: usize) -> Self {
        self.max_items_per_poll = max_items.clamp(1, MAX_ITEMS_PER_POLL);
        self
    }

    pub fn validate(&self) -> Result<(), ConnectorError> {
        self.source.validate()?;
        let _ = parse_simplefin_access_url(self.access_url.as_str())?;
        Ok(())
    }
}

struct ParsedAccessUrl {
    accounts_url: Url,
    is_loopback: bool,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

fn parse_simplefin_access_url(raw: &str) -> Result<ParsedAccessUrl, ConnectorError> {
    let (mut url, is_loopback) = validate_connector_url(raw, true)?;

    if url.query().is_some() {
        return Err(ConnectorError::InvalidConfig(
            "SimpleFIN access URL must not contain a query string".to_owned(),
        ));
    }

    let raw_user = url.username();
    let raw_pass = url.password();
    if raw_user.is_empty() && raw_pass.is_none() {
        return Err(ConnectorError::InvalidConfig(
            "SimpleFIN access URL must contain Basic Auth credentials".to_owned(),
        ));
    }

    let username = percent_decode_userinfo(raw_user)?;
    let password = match raw_pass {
        Some(p) => percent_decode_userinfo(p)?,
        None => Zeroizing::new(String::new()),
    };

    // Strip embedded credentials from the URL before storing or sending.
    url.set_username("").map_err(|()| {
        ConnectorError::InvalidConfig("failed to sanitize SimpleFIN access URL".to_owned())
    })?;
    url.set_password(None).map_err(|()| {
        ConnectorError::InvalidConfig("failed to sanitize SimpleFIN access URL".to_owned())
    })?;

    // Append `/accounts` cleanly without double slashes.
    let base_path = url.path().trim_end_matches('/');
    let accounts_path = format!("{base_path}/accounts");
    url.set_path(&accounts_path);

    Ok(ParsedAccessUrl {
        accounts_url: url,
        is_loopback,
        username,
        password,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SimplefinCursorPayload {
    kind: String,
    scope_hash: String,
    start_date: i64,
}

#[derive(Debug, Deserialize)]
struct SimplefinAccountSetRaw {
    #[serde(default)]
    errors: Vec<Value>,
    #[serde(default)]
    accounts: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct SimplefinAccountRaw {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    currency: Option<String>,
    #[serde(default)]
    transactions: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct SimplefinTransaction {
    id: String,
    #[serde(default)]
    posted: Option<i64>,
    amount: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    payee: Option<String>,
    #[serde(default)]
    memo: Option<String>,
    #[serde(default)]
    transacted_at: Option<i64>,
}

/// Stateless HTTPS SimpleFIN Bridge poller backed by `IngestSink` and `SyncCursorStore`.
pub struct SimplefinPoller<S: IngestStore + SyncCursorStore> {
    config: SimplefinConfig,
    accounts_url: Url,
    scope_hash: String,
    client: reqwest::Client,
    auth_header: HeaderValue,
    sink: Arc<IngestSink<S>>,
}

impl<S: IngestStore + SyncCursorStore> fmt::Debug for SimplefinPoller<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimplefinPoller")
            .field("config", &self.config)
            .finish()
    }
}

impl<S: IngestStore + SyncCursorStore> SimplefinPoller<S> {
    pub fn new(config: SimplefinConfig, sink: Arc<IngestSink<S>>) -> Result<Self, ConnectorError> {
        config.source.validate()?;
        let parsed = parse_simplefin_access_url(config.access_url.as_str())?;
        let scope_input = Zeroizing::new(format!(
            "{}\0{}",
            parsed.accounts_url.as_str(),
            parsed.username.as_str()
        ));
        let scope_hash = cursor_scope_hash(SIMPLEFIN_CURSOR_KIND, scope_input.as_str());
        let auth_header =
            build_basic_auth_header(parsed.username.as_str(), parsed.password.as_str())?;
        let client = build_http_client(parsed.is_loopback, config.timeout)?;
        Ok(Self {
            config,
            accounts_url: parsed.accounts_url,
            scope_hash,
            client,
            auth_header,
            sink,
        })
    }

    /// Fetches `/accounts` (passing `?start-date=<cursor - 7d>` when a matching prior cursor exists),
    /// persists transactions as `LedgerTransaction`s under `DomainTag::Finance` +
    /// `TrustTaint::UntrustedExternal`, and advances `sync_cursors` only after clean, non-empty,
    /// non-truncated ingestion with zero upstream errors.
    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        if !self.config.source.enabled {
            return Err(ConnectorError::SourceDisabled(
                self.config.source.slug.clone(),
            ));
        }

        let store = self.sink.store();
        let existing_cursor = store
            .get_sync_cursor(&self.config.source.slug)
            .await?
            .and_then(|c| serde_json::from_str::<SimplefinCursorPayload>(&c.cursor).ok())
            .filter(|p| p.kind == SIMPLEFIN_CURSOR_KIND && p.scope_hash == self.scope_hash);

        let mut request_url = self.accounts_url.clone();
        if let Some(ref cursor) = existing_cursor {
            let lookback_epoch = cursor
                .start_date
                .saturating_sub(SIMPLEFIN_LOOKBACK_SECS)
                .max(0);
            request_url
                .query_pairs_mut()
                .append_pair("start-date", &lookback_epoch.to_string());
        }

        let response = self
            .client
            .get(request_url)
            .header(ACCEPT, "application/json")
            .header(AUTHORIZATION, self.auth_header.clone())
            .send()
            .await
            .map_err(|err| map_reqwest_error("SimpleFIN GET /accounts failed", err))?;

        if !response.status().is_success() {
            return Err(ConnectorError::Http(format!(
                "SimpleFIN bridge returned HTTP {}",
                response.status().as_u16()
            )));
        }

        let body = read_bounded_body(response, self.config.max_payload_bytes).await?;
        let payload: SimplefinAccountSetRaw = serde_json::from_slice(&body).map_err(|_| {
            ConnectorError::ParseError("SimpleFIN response JSON is malformed".to_owned())
        })?;

        let now = Utc::now();
        let now_epoch = now.timestamp();
        let source_slug = &self.config.source.slug;
        let item_cap = self.config.max_items_per_poll.clamp(1, MAX_ITEMS_PER_POLL);

        let mut items = Vec::new();
        let mut parse_errors = Vec::new();
        let mut suppressed_errors = 0usize;
        let mut max_tx_epoch: Option<i64> = None;
        let mut truncated = false;

        let upstream_error_count = payload
            .errors
            .iter()
            .filter(|v| match v {
                Value::Null => false,
                Value::String(s) => !s.trim().is_empty(),
                _ => true,
            })
            .count();
        if upstream_error_count > 0 {
            tracing::warn!(
                source = %source_slug,
                count = upstream_error_count,
                "SimpleFIN bridge reported upstream error(s); holding cursor"
            );
            push_capped_error(
                &mut parse_errors,
                &mut suppressed_errors,
                format!(
                    "SimpleFIN bridge reported {upstream_error_count} upstream error(s); cursor not advanced"
                ),
            );
        }

        'accounts: for account_val in payload.accounts {
            let account: SimplefinAccountRaw = match serde_json::from_value(account_val) {
                Ok(a) => a,
                Err(_) => {
                    push_capped_error(
                        &mut parse_errors,
                        &mut suppressed_errors,
                        "SimpleFIN skipped malformed account object".to_owned(),
                    );
                    continue;
                }
            };

            let account_id = account.id.trim();
            if account_id.is_empty() {
                push_capped_error(
                    &mut parse_errors,
                    &mut suppressed_errors,
                    "SimpleFIN account missing id".to_owned(),
                );
                continue;
            }
            let account_label = account
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(account_id)
                .to_owned();
            let currency = account
                .currency
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_uppercase)
                .unwrap_or_else(|| "USD".to_owned());

            for tx_val in account.transactions {
                if items.len() >= item_cap {
                    truncated = true;
                    push_capped_error(
                        &mut parse_errors,
                        &mut suppressed_errors,
                        format!(
                            "SimpleFIN poll exceeded per-poll item cap ({item_cap}); truncated and cursor not advanced"
                        ),
                    );
                    break 'accounts;
                }

                let tx: SimplefinTransaction = match serde_json::from_value(tx_val) {
                    Ok(t) => t,
                    Err(_) => {
                        push_capped_error(
                            &mut parse_errors,
                            &mut suppressed_errors,
                            "SimpleFIN skipped malformed transaction object".to_owned(),
                        );
                        continue;
                    }
                };

                let tx_id = tx.id.trim();
                if tx_id.is_empty() {
                    push_capped_error(
                        &mut parse_errors,
                        &mut suppressed_errors,
                        "SimpleFIN transaction missing id".to_owned(),
                    );
                    continue;
                }

                let amount_cents = match parse_amount_cents(&tx.amount) {
                    Ok(cents) => cents,
                    Err(_) => {
                        push_capped_error(
                            &mut parse_errors,
                            &mut suppressed_errors,
                            "SimpleFIN skipped transaction with invalid amount format".to_owned(),
                        );
                        continue;
                    }
                };

                let epoch = match tx
                    .transacted_at
                    .filter(|&ts| ts > 0)
                    .or(tx.posted)
                {
                    Some(ts) => ts,
                    None => {
                        push_capped_error(
                            &mut parse_errors,
                            &mut suppressed_errors,
                            "SimpleFIN skipped transaction missing timestamp".to_owned(),
                        );
                        continue;
                    }
                };

                let transacted_at = match DateTime::from_timestamp(epoch, 0)
                    .and_then(|dt| validate_timestamp_bounds(dt).ok())
                {
                    Some(dt) => dt,
                    None => {
                        push_capped_error(
                            &mut parse_errors,
                            &mut suppressed_errors,
                            "SimpleFIN skipped transaction with out-of-range timestamp".to_owned(),
                        );
                        continue;
                    }
                };

                // Clamp cursor watermark to `<= now` so future timestamps never fast-forward it.
                let clamped_epoch = epoch.min(now_epoch);
                max_tx_epoch = Some(max_tx_epoch.map_or(clamped_epoch, |cur| cur.max(clamped_epoch)));

                let payee = tx.payee.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let desc = tx.description.as_deref().map(str::trim).unwrap_or_default();
                let merchant = payee
                    .or_else(|| (!desc.is_empty()).then_some(desc))
                    .unwrap_or("Unknown")
                    .to_owned();

                let memo = tx
                    .memo
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .or_else(|| {
                        if payee.is_some() && !desc.is_empty() && Some(desc) != payee {
                            Some(desc.to_owned())
                        } else {
                            None
                        }
                    });

                let canonical_key = format!("{account_id}\0{tx_id}");
                let dedup_key =
                    compute_dedup_key(source_slug, "simplefin_tx", canonical_key.as_bytes());
                let id = deterministic_uuid(&dedup_key);

                let ledger_tx = LedgerTransaction {
                    id,
                    account: account_label.clone(),
                    merchant,
                    amount_cents,
                    currency: currency.clone(),
                    category: None,
                    memo,
                    transacted_at,
                    domain: DomainTag::Finance,
                    trust: TrustTaint::UntrustedExternal,
                };

                items.push(IngestItem::new(
                    dedup_key,
                    IngestRecord::LedgerTransaction(ledger_tx),
                ));
            }
        }

        finalize_capped_errors(&mut parse_errors, suppressed_errors);

        let mut stats = self
            .sink
            .persist_batch(IngestBatch::new(source_slug.clone(), items))
            .await;
        stats.errors.extend(parse_errors);

        // Advance cursor only when:
        // - batch ingestion succeeded with zero errors (including zero upstream `payload.errors`),
        // - response was not truncated, AND
        // - either at least one valid transaction was observed OR a prior cursor already existed
        //   (do NOT create a cursor on an empty first sync).
        if stats.errors.is_empty()
            && !truncated
            && upstream_error_count == 0
            && (max_tx_epoch.is_some() || existing_cursor.is_some())
        {
            let next_start_date = match (max_tx_epoch, existing_cursor.as_ref()) {
                (Some(max_ep), Some(prev)) => max_ep.max(prev.start_date).min(now_epoch),
                (Some(max_ep), None) => max_ep.min(now_epoch),
                (None, Some(prev)) => prev.start_date.min(now_epoch),
                (None, None) => unreachable!("guarded by condition above"),
            };

            let cursor_json = serde_json::to_string(&SimplefinCursorPayload {
                kind: SIMPLEFIN_CURSOR_KIND.to_owned(),
                scope_hash: self.scope_hash.clone(),
                start_date: next_start_date,
            })
            .map_err(|err| ConnectorError::ParseError(format!("cursor encode failed: {err}")))?;

            store
                .upsert_sync_cursor(&SyncCursor {
                    source_slug: source_slug.clone(),
                    cursor: cursor_json,
                    last_synced_at: now,
                    updated_at: now,
                })
                .await?;
        }

        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simplefin_config_redacts_credentials_and_rejects_non_loopback_http() {
        let source = IngestSourceConfig {
            slug: "simplefin-main".to_owned(),
            display_name: "SimpleFIN".to_owned(),
            domain: DomainTag::Finance,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        };

        let secret_user = "sf_user_SECRET_991";
        let secret_pass = "sf_pass_SECRET_882";

        // Reject non-loopback http:// and never leak credentials in the error message.
        let bad_url = format!("http://{secret_user}:{secret_pass}@bridge.simplefin.org/simplefin");
        let err = SimplefinConfig::new(source.clone(), bad_url).expect_err("must reject http");
        let err_msg = err.to_string();
        assert!(!err_msg.contains(secret_user));
        assert!(!err_msg.contains(secret_pass));

        // Valid https:// access URL redacts credentials in Debug.
        let good_url = format!("https://{secret_user}:{secret_pass}@bridge.simplefin.org/simplefin");
        let cfg = SimplefinConfig::new(source, good_url).expect("valid https access url");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(secret_user));
        assert!(!dbg.contains(secret_pass));
        assert!(dbg.contains("[REDACTED]"));
    }
}
