use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use core_store::{SyncCursor, SyncCursorStore};
use core_types::{DomainTag, LedgerTransaction, MemoryEntry, TrustTaint};
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use crate::drop_folder::parse_amount_cents;
use crate::error::ConnectorError;
use crate::http::{
    build_basic_auth_header, build_http_client, build_public_http_client, cursor_scope_hash,
    finalize_capped_errors, map_reqwest_error, percent_decode_userinfo, push_capped_error,
    read_bounded_body, require_public_https, validate_connector_url, DEFAULT_HTTP_TIMEOUT,
    MAX_ITEMS_PER_POLL,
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
/// Accounts whose balance is kept per poll. Bounds the writes of one poll.
const MAX_BALANCE_ACCOUNTS: usize = 64;
/// Longest institution or account name put into a balance memory.
const MAX_BALANCE_LABEL_CHARS: usize = 80;

/// The `source_refs` entry of the balance memory of `account_id` from source `slug`. Stable, so a
/// later poll updates the same memory instead of adding one.
#[must_use]
pub fn simplefin_balance_ref(slug: &str, account_id: &str) -> String {
    format!("{SIMPLEFIN_BALANCE_REF_PREFIX}{slug}:account:{account_id}")
}

/// The text every SimpleFIN balance `source_ref` starts with (for store-side lookups).
pub const SIMPLEFIN_BALANCE_REF_PREFIX: &str = "simplefin:";

/// Whether a memory's `source_refs` entry is a SimpleFIN account balance.
#[must_use]
pub fn is_simplefin_balance_ref(source_ref: &str) -> bool {
    source_ref.starts_with(SIMPLEFIN_BALANCE_REF_PREFIX) && source_ref.contains(":account:")
}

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
    /// Only `https://` to public hosts, resolved to public addresses only (Issue #13a). Set for
    /// Access URLs claimed in the web app.
    pub public_only: bool,
}

impl fmt::Debug for SimplefinConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimplefinConfig")
            .field("source", &self.source)
            .field("access_url", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .field("max_items_per_poll", &self.max_items_per_poll)
            .field("public_only", &self.public_only)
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
            public_only: false,
        })
    }

    /// Restricts the Access URL to `https://` on public hosts ([`crate::netguard`]), checked now,
    /// on [`Self::validate`] and at every connection.
    pub fn with_public_only(mut self) -> Result<Self, ConnectorError> {
        self.public_only = true;
        self.validate()?;
        Ok(self)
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
        let parsed = parse_simplefin_access_url(self.access_url.as_str())?;
        if self.public_only {
            require_public_https(&parsed.accounts_url)?;
        }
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
    // Read leniently: an odd balance never costs the account's transactions.
    #[serde(default)]
    balance: Option<Value>,
    #[serde(default, rename = "available-balance")]
    available_balance: Option<Value>,
    #[serde(default, rename = "balance-date")]
    balance_date: Option<Value>,
    #[serde(default)]
    org: Option<Value>,
}

/// A decimal amount from a JSON string or number, as `1234.56`.
fn amount_text(value: Option<&Value>) -> Option<String> {
    let raw = match value? {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => return None,
    };
    if raw.len() > 32 {
        return None;
    }
    let cents = parse_amount_cents(&raw).ok()?;
    let sign = if cents < 0 { "-" } else { "" };
    let cents = cents.unsigned_abs();
    Some(format!("{sign}{}.{:02}", cents / 100, cents % 100))
}

/// Printable text, without control characters, cut to [`MAX_BALANCE_LABEL_CHARS`].
fn label_text(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(MAX_BALANCE_LABEL_CHARS)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// The `Finance` / `UntrustedExternal` memory that holds an account's latest balance, or `None`
/// if the account reports none. Its id is derived from the source and the account, so a re-poll
/// replaces it.
fn balance_memory(
    source_slug: &str,
    account_id: &str,
    account: &SimplefinAccountRaw,
    account_label: &str,
    currency: &str,
    now: DateTime<Utc>,
) -> Option<MemoryEntry> {
    let balance = amount_text(account.balance.as_ref())?;
    let available = amount_text(account.available_balance.as_ref());
    let org = account
        .org
        .as_ref()
        .and_then(|org| org.get("name"))
        .and_then(Value::as_str)
        .map(label_text)
        .filter(|name| !name.is_empty());
    let label = label_text(account_label);
    let updated = account
        .balance_date
        .as_ref()
        .and_then(Value::as_i64)
        .and_then(|epoch| DateTime::from_timestamp(epoch, 0))
        .map_or_else(|| "unknown".to_owned(), |at| at.format("%Y-%m-%d").to_string());
    let title = match &org {
        Some(org) => format!("Account balance: {org} / {label}"),
        None => format!("Account balance: {label}"),
    };
    let content = format!(
        "Account: {} \u{2014} {label} ({currency}) | Balance: {balance} | Available: {} | Updated: {updated}",
        org.as_deref().unwrap_or("Unknown institution"),
        available.as_deref().unwrap_or("n/a"),
    );
    let dedup_key = compute_dedup_key(source_slug, "simplefin_balance", account_id.as_bytes());
    Some(MemoryEntry {
        id: deterministic_uuid(&dedup_key),
        title,
        content,
        domain: DomainTag::Finance,
        trust: TrustTaint::UntrustedExternal,
        source_refs: vec![simplefin_balance_ref(source_slug, account_id)],
        embedding: None,
        created_at: now,
        updated_at: now,
    })
}

/// The fields of a SimpleFIN balance memory (written by `balance_memory`), for display.
///
/// Amounts stay the exact pre-formatted text that was stored (`1234.56`): nothing is re-computed.
#[derive(Clone, PartialEq, Eq)]
pub struct SimplefinBalance {
    pub institution: String,
    pub account: String,
    pub currency: String,
    pub balance: String,
    /// `None` when the bank reported no available balance.
    pub available: Option<String>,
    /// `YYYY-MM-DD`, or `unknown`.
    pub updated: String,
    /// The connector slug the balance came from.
    pub source_slug: String,
}

impl fmt::Debug for SimplefinBalance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimplefinBalance")
            .field("institution", &"[REDACTED]")
            .field("account", &"[REDACTED]")
            .field("currency", &self.currency)
            .field("balance", &"[REDACTED]")
            .field("source_slug", &self.source_slug)
            .finish()
    }
}

/// Reads back a SimpleFIN balance memory (`Account: {org} — {label} ({currency}) |
/// Balance: {balance} | Available: {available} | Updated: {date}`). `None` for any other memory
/// or for text that does not have that exact shape.
///
/// The `|`-separated tail is located from the right, so an institution or account name that itself
/// contains `|` or `(` cannot shift the figures.
#[must_use]
pub fn parse_simplefin_balance_memory(entry: &MemoryEntry) -> Option<SimplefinBalance> {
    let source_ref = entry
        .source_refs
        .iter()
        .find(|r| is_simplefin_balance_ref(r))?;
    let source_slug = source_ref
        .strip_prefix(SIMPLEFIN_BALANCE_REF_PREFIX)?
        .rsplit_once(":account:")?
        .0
        .to_owned();
    let body = entry.content.strip_prefix("Account: ")?;
    let (rest, updated) = body.rsplit_once(" | Updated: ")?;
    let (rest, available) = rest.rsplit_once(" | Available: ")?;
    let (head, balance) = rest.rsplit_once(" | Balance: ")?;
    let (names, currency) = head.strip_suffix(')')?.rsplit_once(" (")?;
    let (institution, account) = names.split_once(" \u{2014} ")?;
    let amount_ok = |a: &str| {
        let digits = a.strip_prefix('-').unwrap_or(a);
        !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit() || c == '.')
    };
    if !amount_ok(balance) {
        return None;
    }
    let available = (available != "n/a").then(|| available.to_owned());
    if available.as_deref().is_some_and(|a| !amount_ok(a)) {
        return None;
    }
    Some(SimplefinBalance {
        institution: institution.to_owned(),
        account: account.to_owned(),
        currency: currency.to_owned(),
        balance: balance.to_owned(),
        available,
        updated: updated.to_owned(),
        source_slug,
    })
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
        config.validate()?;
        let parsed = parse_simplefin_access_url(config.access_url.as_str())?;
        let scope_input = Zeroizing::new(format!(
            "{}\0{}",
            parsed.accounts_url.as_str(),
            parsed.username.as_str()
        ));
        let scope_hash = cursor_scope_hash(SIMPLEFIN_CURSOR_KIND, scope_input.as_str());
        let auth_header =
            build_basic_auth_header(parsed.username.as_str(), parsed.password.as_str())?;
        let client = if config.public_only {
            build_public_http_client(config.timeout)?
        } else {
            build_http_client(parsed.is_loopback, config.timeout)?
        };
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
        let mut balances = Vec::new();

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

            if balances.len() < MAX_BALANCE_ACCOUNTS {
                balances.extend(balance_memory(
                    source_slug,
                    account_id,
                    &account,
                    &account_label,
                    &currency,
                    now,
                ));
            }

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

        // Balances replace the account's previous one in place (Issue #13a). Not counted as
        // ingested items; a failed write holds the cursor like any store error.
        for mut memory in balances {
            if let Ok(Some(existing)) = store.get_memory(memory.id).await {
                memory.created_at = existing.created_at;
            }
            if let Err(err) = store.upsert_memory(&memory).await {
                stats.errors.push(ConnectorError::Store(err).to_string());
            }
        }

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

    fn account(raw: Value) -> SimplefinAccountRaw {
        serde_json::from_value(raw).expect("account")
    }

    /// Issue #17a: what `balance_memory` writes, `parse_simplefin_balance_memory` reads back
    /// exactly, also when names contain the separators.
    #[test]
    fn balance_memory_round_trips_through_the_parser() {
        let now = DateTime::from_timestamp(1_764_892_800, 0).expect("ts");
        let raw = account(serde_json::json!({
            "id": "acct-1",
            "balance": "1234.5",
            "available-balance": "-20",
            "balance-date": 1_764_892_800,
            "org": { "name": "Big | Bank (US)" }
        }));
        let memory =
            balance_memory("simplefin-main", "acct-1", &raw, "Checking (joint) | main", "USD", now)
                .expect("memory");
        let parsed = parse_simplefin_balance_memory(&memory).expect("parsed");
        assert_eq!(parsed.institution, "Big | Bank (US)");
        assert_eq!(parsed.account, "Checking (joint) | main");
        assert_eq!(parsed.currency, "USD");
        assert_eq!(parsed.balance, "1234.50");
        assert_eq!(parsed.available.as_deref(), Some("-20.00"));
        assert_eq!(parsed.updated, "2025-12-05");
        assert_eq!(parsed.source_slug, "simplefin-main");

        let no_org = account(serde_json::json!({ "id": "a2", "balance": 7 }));
        let memory = balance_memory("sf", "a2", &no_org, "Savings", "EUR", now).expect("memory");
        let parsed = parse_simplefin_balance_memory(&memory).expect("parsed");
        assert_eq!(parsed.institution, "Unknown institution");
        assert_eq!(parsed.available, None);
        assert_eq!(parsed.updated, "unknown");
        assert!(!format!("{parsed:?}").contains("7.00"));

        let mut other = memory;
        other.source_refs = vec!["note:1".to_owned()];
        assert!(parse_simplefin_balance_memory(&other).is_none());
    }
}
