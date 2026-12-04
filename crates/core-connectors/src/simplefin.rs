use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use core_store::{SyncCursor, SyncCursorStore};
use core_types::{DomainTag, LedgerTransaction, TrustTaint};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderValue};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::drop_folder::parse_amount_cents;
use crate::error::ConnectorError;
use crate::http::{
    build_basic_auth_header, build_http_client, map_reqwest_error, percent_decode_userinfo,
    read_bounded_body, validate_connector_url, DEFAULT_HTTP_TIMEOUT,
};
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};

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
}

impl fmt::Debug for SimplefinConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimplefinConfig")
            .field("source", &self.source)
            .field("access_url", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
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
    start_date: i64,
}

#[derive(Debug, Deserialize)]
struct SimplefinAccountSet {
    #[serde(default)]
    errors: Vec<String>,
    #[serde(default)]
    accounts: Vec<SimplefinAccount>,
}

#[derive(Debug, Deserialize)]
struct SimplefinAccount {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    currency: String,
    #[serde(default)]
    transactions: Vec<SimplefinTransaction>,
}

#[derive(Debug, Deserialize)]
struct SimplefinTransaction {
    id: String,
    #[serde(default)]
    posted: i64,
    amount: String,
    #[serde(default)]
    description: String,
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
        let auth_header =
            build_basic_auth_header(parsed.username.as_str(), parsed.password.as_str())?;
        let client = build_http_client(parsed.is_loopback, config.timeout)?;
        Ok(Self {
            config,
            accounts_url: parsed.accounts_url,
            client,
            auth_header,
            sink,
        })
    }

    /// Fetches `/accounts` (passing `?start-date=<cursor>` when a prior cursor exists),
    /// persists transactions as `LedgerTransaction`s under `DomainTag::Finance` +
    /// `TrustTaint::UntrustedExternal`, and advances `sync_cursors` only after batch
    /// ingestion succeeds cleanly.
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
            .and_then(|c| serde_json::from_str::<SimplefinCursorPayload>(&c.cursor).ok());

        let mut request_url = self.accounts_url.clone();
        if let Some(ref cursor) = existing_cursor {
            request_url
                .query_pairs_mut()
                .append_pair("start-date", &cursor.start_date.to_string());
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
        let payload: SimplefinAccountSet = serde_json::from_slice(&body).map_err(|_| {
            ConnectorError::ParseError("SimpleFIN response JSON is malformed".to_owned())
        })?;

        let now = Utc::now();
        let source_slug = &self.config.source.slug;
        let mut items = Vec::new();
        let mut parse_errors = Vec::new();
        let mut max_tx_epoch: Option<i64> = None;

        for api_err in &payload.errors {
            if !api_err.trim().is_empty() {
                tracing::warn!(source = %source_slug, "SimpleFIN bridge reported upstream warning");
            }
        }

        for account in payload.accounts {
            let account_id = account.id.trim();
            if account_id.is_empty() {
                parse_errors.push("SimpleFIN account missing id".to_owned());
                continue;
            }
            let account_label = if account.name.trim().is_empty() {
                account_id.to_owned()
            } else {
                account.name.trim().to_owned()
            };
            let currency = if account.currency.trim().is_empty() {
                "USD".to_owned()
            } else {
                account.currency.trim().to_ascii_uppercase()
            };

            for tx in account.transactions {
                let tx_id = tx.id.trim();
                if tx_id.is_empty() {
                    parse_errors.push("SimpleFIN transaction missing id".to_owned());
                    continue;
                }

                let amount_cents = match parse_amount_cents(&tx.amount) {
                    Ok(cents) => cents,
                    Err(_) => {
                        parse_errors.push(format!(
                            "SimpleFIN transaction '{tx_id}' has invalid amount format"
                        ));
                        continue;
                    }
                };

                let epoch = tx
                    .transacted_at
                    .filter(|&ts| ts > 0)
                    .unwrap_or(tx.posted);
                let Some(transacted_at) = DateTime::from_timestamp(epoch, 0) else {
                    parse_errors.push(format!(
                        "SimpleFIN transaction '{tx_id}' has out-of-range timestamp"
                    ));
                    continue;
                };
                max_tx_epoch = Some(max_tx_epoch.map_or(epoch, |cur| cur.max(epoch)));

                let payee = tx.payee.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let desc = tx.description.trim();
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

        let mut stats = self
            .sink
            .persist_batch(IngestBatch::new(source_slug.clone(), items))
            .await;
        stats.errors.extend(parse_errors);

        // Advance cursor only after batch ingestion succeeds with zero errors.
        if stats.errors.is_empty() {
            let next_start_date = max_tx_epoch
                .or_else(|| existing_cursor.as_ref().map(|c| c.start_date))
                .unwrap_or_else(|| now.timestamp());
            let cursor_json = serde_json::to_string(&SimplefinCursorPayload {
                start_date: next_start_date,
            })
            .map_err(|err| ConnectorError::ParseError(format!("cursor encode failed: {err}")))?;

            store
                .upsert_sync_cursor(&SyncCursor {
                    source_slug: source_slug.clone(),
                    cursor: cursor_json,
                    etag: None,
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
