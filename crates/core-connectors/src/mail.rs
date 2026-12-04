use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use core_store::{SyncCursor, SyncCursorStore};
use core_types::{DomainTag, RawCapture, TrustTaint};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;
use zeroize::Zeroizing;

use crate::error::ConnectorError;
use crate::http::{
    build_bearer_header, build_http_client, map_reqwest_error, read_bounded_body,
    validate_connector_url, DEFAULT_HTTP_TIMEOUT,
};
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestBatch, IngestItem, IngestRecord, IngestSink,
    IngestSourceConfig, IngestStats, IngestStore, DEFAULT_MAX_PAYLOAD_BYTES,
};

/// Hard upper bound on messages fetched per JMAP poll.
pub const MAX_JMAP_BATCH_SIZE: usize = 200;

/// Default TTL in days for ingested email raw captures.
const EMAIL_CAPTURE_TTL_DAYS: i64 = 30;

const JMAP_CAPABILITIES: [&str; 2] = [
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
];

const EMAIL_GET_PROPERTIES: [&str; 8] = [
    "id",
    "threadId",
    "subject",
    "from",
    "to",
    "receivedAt",
    "preview",
    "hasAttachment",
];

/// Configuration for the JMAP (`RFC 8620` / `RFC 8621`) mail poller.
#[derive(Clone)]
pub struct JmapMailConfig {
    pub source: IngestSourceConfig,
    pub api_url: String,
    pub account_id: String,
    pub bearer_token: Zeroizing<String>,
    pub max_messages_per_poll: usize,
    pub timeout: Duration,
    pub max_payload_bytes: usize,
}

impl fmt::Debug for JmapMailConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JmapMailConfig")
            .field("source", &self.source)
            .field("api_url", &self.api_url)
            .field("account_id", &self.account_id)
            .field("bearer_token", &"[REDACTED]")
            .field("max_messages_per_poll", &self.max_messages_per_poll)
            .field("timeout", &self.timeout)
            .field("max_payload_bytes", &self.max_payload_bytes)
            .finish()
    }
}

impl JmapMailConfig {
    pub fn new(
        source: IngestSourceConfig,
        api_url: impl Into<String>,
        account_id: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, ConnectorError> {
        source.validate()?;
        let api_url = api_url.into();
        let _ = validate_connector_url(&api_url, false)?;
        let account_id = account_id.into();
        if account_id.trim().is_empty() {
            return Err(ConnectorError::InvalidConfig(
                "JMAP account_id must not be empty".to_owned(),
            ));
        }
        let token = Zeroizing::new(bearer_token.into());
        let _ = build_bearer_header(token.as_str())?;
        Ok(Self {
            source,
            api_url,
            account_id,
            bearer_token: token,
            max_messages_per_poll: MAX_JMAP_BATCH_SIZE,
            timeout: DEFAULT_HTTP_TIMEOUT,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
        })
    }

    #[must_use]
    pub fn with_max_messages_per_poll(mut self, max_messages: usize) -> Self {
        self.max_messages_per_poll = max_messages.clamp(1, MAX_JMAP_BATCH_SIZE);
        self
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JmapCursorPayload {
    state: String,
}

#[derive(Debug, Deserialize)]
struct JmapResponseEnvelope {
    #[serde(rename = "methodResponses", default)]
    method_responses: Vec<(String, Value, String)>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct JmapEmailAddress {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct JmapEmail {
    id: String,
    #[serde(rename = "threadId", default)]
    thread_id: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    from: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    to: Option<Vec<JmapEmailAddress>>,
    #[serde(rename = "receivedAt", default)]
    received_at: Option<String>,
    #[serde(default)]
    preview: Option<String>,
    #[serde(rename = "hasAttachment", default)]
    has_attachment: bool,
}

#[derive(Debug, Deserialize)]
struct JmapEmailGetResponse {
    #[serde(default)]
    state: String,
    #[serde(default)]
    list: Vec<JmapEmail>,
}

#[derive(Debug, Deserialize)]
struct JmapEmailChangesResponse {
    #[serde(rename = "newState", default)]
    new_state: String,
}

#[derive(Debug, Deserialize)]
struct JmapEmailQueryResponse {
    #[serde(rename = "queryState", default)]
    query_state: String,
}

/// JMAP (`RFC 8620`/`8621`) HTTP JSON mail poller backed by `IngestSink` and `SyncCursorStore`.
pub struct JmapMailPoller<S: IngestStore + SyncCursorStore> {
    config: JmapMailConfig,
    api_url: Url,
    client: reqwest::Client,
    auth_header: HeaderValue,
    sink: Arc<IngestSink<S>>,
}

impl<S: IngestStore + SyncCursorStore> fmt::Debug for JmapMailPoller<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JmapMailPoller")
            .field("config", &self.config)
            .finish()
    }
}

impl<S: IngestStore + SyncCursorStore> JmapMailPoller<S> {
    pub fn new(config: JmapMailConfig, sink: Arc<IngestSink<S>>) -> Result<Self, ConnectorError> {
        config.source.validate()?;
        if config.account_id.trim().is_empty() {
            return Err(ConnectorError::InvalidConfig(
                "JMAP account_id must not be empty".to_owned(),
            ));
        }
        let (api_url, is_loopback) = validate_connector_url(&config.api_url, false)?;
        let auth_header = build_bearer_header(config.bearer_token.as_str())?;
        let client = build_http_client(is_loopback, config.timeout)?;
        Ok(Self {
            config,
            api_url,
            client,
            auth_header,
            sink,
        })
    }

    /// Executes one JMAP poll cycle:
    /// - Initial poll (no cursor): `Email/query` + `Email/get`
    /// - Incremental poll (existing cursor): `Email/changes(sinceState)` + `Email/get`
    ///   (automatically falling back to `Email/query` + `Email/get` on `cannotCalculateChanges`).
    ///
    /// Persists messages as `RawCapture` under `DomainTag::Email` + `TrustTaint::UntrustedExternal`
    /// and updates `sync_cursors` only after batch ingestion succeeds cleanly.
    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        if !self.config.source.enabled {
            return Err(ConnectorError::SourceDisabled(
                self.config.source.slug.clone(),
            ));
        }

        let store = self.sink.store();
        let existing_state = store
            .get_sync_cursor(&self.config.source.slug)
            .await?
            .and_then(|c| serde_json::from_str::<JmapCursorPayload>(&c.cursor).ok())
            .map(|p| p.state)
            .filter(|s| !s.trim().is_empty());

        let batch_limit = self.config.max_messages_per_poll.clamp(1, MAX_JMAP_BATCH_SIZE);

        let (new_state, emails) = match existing_state {
            Some(ref since_state) => match self.fetch_changes(since_state, batch_limit).await {
                Ok(res) => res,
                Err(FetchChangesError::CannotCalculateChanges) => {
                    self.fetch_initial(batch_limit).await?
                }
                Err(FetchChangesError::Connector(err)) => return Err(err),
            },
            None => self.fetch_initial(batch_limit).await?,
        };

        let now = Utc::now();
        let source_slug = &self.config.source.slug;
        let items: Vec<IngestItem> = emails
            .into_iter()
            .take(batch_limit)
            .filter(|email| !email.id.trim().is_empty())
            .map(|email| email_to_ingest_item(source_slug, &self.config.account_id, &email, now))
            .collect();

        let stats = self
            .sink
            .persist_batch(IngestBatch::new(source_slug.clone(), items))
            .await;

        // Advance cursor only after batch ingestion succeeds with zero errors.
        if stats.errors.is_empty() && !new_state.trim().is_empty() {
            let cursor_json = serde_json::to_string(&JmapCursorPayload { state: new_state })
                .map_err(|err| {
                    ConnectorError::ParseError(format!("cursor encode failed: {err}"))
                })?;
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

    async fn send_jmap(&self, body: &Value) -> Result<JmapResponseEnvelope, ConnectorError> {
        let payload = serde_json::to_vec(body)
            .map_err(|err| ConnectorError::ParseError(format!("JMAP encode failed: {err}")))?;

        let response = self
            .client
            .post(self.api_url.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .header(AUTHORIZATION, self.auth_header.clone())
            .body(payload)
            .send()
            .await
            .map_err(|err| map_reqwest_error("JMAP POST request failed", err))?;

        if !response.status().is_success() {
            return Err(ConnectorError::Http(format!(
                "JMAP server returned HTTP {}",
                response.status().as_u16()
            )));
        }

        let bytes = read_bounded_body(response, self.config.max_payload_bytes).await?;
        serde_json::from_slice(&bytes)
            .map_err(|_| ConnectorError::ParseError("JMAP response JSON is malformed".to_owned()))
    }

    async fn fetch_initial(
        &self,
        batch_limit: usize,
    ) -> Result<(String, Vec<JmapEmail>), ConnectorError> {
        let request = json!({
            "using": JMAP_CAPABILITIES,
            "methodCalls": [
                [
                    "Email/query",
                    {
                        "accountId": self.config.account_id,
                        "sort": [{ "property": "receivedAt", "isAscending": false }],
                        "limit": batch_limit
                    },
                    "q1"
                ],
                [
                    "Email/get",
                    {
                        "accountId": self.config.account_id,
                        "#ids": {
                            "resultOf": "q1",
                            "name": "Email/query",
                            "path": "/ids"
                        },
                        "properties": EMAIL_GET_PROPERTIES
                    },
                    "g1"
                ]
            ]
        });

        let envelope = self.send_jmap(&request).await?;
        let mut query_state = String::new();
        let mut get_state = String::new();
        let mut emails = Vec::new();

        for (method, args, _call_id) in envelope.method_responses {
            match method.as_str() {
                "error" => {
                    let err_type = args
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    return Err(ConnectorError::Http(format!(
                        "JMAP method error: {err_type}"
                    )));
                }
                "Email/query" => {
                    if let Ok(parsed) = serde_json::from_value::<JmapEmailQueryResponse>(args) {
                        query_state = parsed.query_state;
                    }
                }
                "Email/get" => {
                    let parsed: JmapEmailGetResponse = serde_json::from_value(args).map_err(
                        |_| {
                            ConnectorError::ParseError(
                                "JMAP Email/get response is malformed".to_owned(),
                            )
                        },
                    )?;
                    get_state = parsed.state;
                    emails = parsed.list;
                }
                _ => {}
            }
        }

        let state = if !get_state.trim().is_empty() {
            get_state
        } else {
            query_state
        };
        Ok((state, emails))
    }

    async fn fetch_changes(
        &self,
        since_state: &str,
        batch_limit: usize,
    ) -> Result<(String, Vec<JmapEmail>), FetchChangesError> {
        let request = json!({
            "using": JMAP_CAPABILITIES,
            "methodCalls": [
                [
                    "Email/changes",
                    {
                        "accountId": self.config.account_id,
                        "sinceState": since_state,
                        "maxChanges": batch_limit
                    },
                    "c1"
                ],
                [
                    "Email/get",
                    {
                        "accountId": self.config.account_id,
                        "#ids": {
                            "resultOf": "c1",
                            "name": "Email/changes",
                            "path": "/created"
                        },
                        "properties": EMAIL_GET_PROPERTIES
                    },
                    "g1"
                ]
            ]
        });

        let envelope = self
            .send_jmap(&request)
            .await
            .map_err(FetchChangesError::Connector)?;

        let mut changes_state = String::new();
        let mut get_state = String::new();
        let mut emails = Vec::new();

        for (method, args, call_id) in envelope.method_responses {
            match method.as_str() {
                "error" => {
                    let err_type = args
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    if call_id == "c1" && err_type == "cannotCalculateChanges" {
                        return Err(FetchChangesError::CannotCalculateChanges);
                    }
                    return Err(FetchChangesError::Connector(ConnectorError::Http(format!(
                        "JMAP method error: {err_type}"
                    ))));
                }
                "Email/changes" => {
                    let parsed: JmapEmailChangesResponse = serde_json::from_value(args).map_err(
                        |_| {
                            FetchChangesError::Connector(ConnectorError::ParseError(
                                "JMAP Email/changes response is malformed".to_owned(),
                            ))
                        },
                    )?;
                    changes_state = parsed.new_state;
                }
                "Email/get" => {
                    let parsed: JmapEmailGetResponse = serde_json::from_value(args).map_err(
                        |_| {
                            FetchChangesError::Connector(ConnectorError::ParseError(
                                "JMAP Email/get response is malformed".to_owned(),
                            ))
                        },
                    )?;
                    get_state = parsed.state;
                    emails = parsed.list;
                }
                _ => {}
            }
        }

        let state = if !changes_state.trim().is_empty() {
            changes_state
        } else {
            get_state
        };
        Ok((state, emails))
    }
}

enum FetchChangesError {
    CannotCalculateChanges,
    Connector(ConnectorError),
}

fn format_addresses(addrs: Option<&[JmapEmailAddress]>) -> String {
    let Some(list) = addrs else {
        return String::new();
    };
    list.iter()
        .filter_map(|addr| {
            let name = addr.name.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let email = addr
                .email
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match (name, email) {
                (Some(n), Some(e)) => Some(format!("{n} <{e}>")),
                (None, Some(e)) => Some(e.to_owned()),
                (Some(n), None) => Some(n.to_owned()),
                (None, None) => None,
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn email_to_ingest_item(
    source_slug: &str,
    account_id: &str,
    email: &JmapEmail,
    now: DateTime<Utc>,
) -> IngestItem {
    let canonical_key = format!("{account_id}\0{}", email.id.trim());
    let dedup_key = compute_dedup_key(source_slug, "jmap_email", canonical_key.as_bytes());
    let id = deterministic_uuid(&dedup_key);

    let subject = email
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("(No subject)");
    let from = format_addresses(email.from.as_deref());
    let to = format_addresses(email.to.as_deref());
    let received_at = email
        .received_at
        .as_deref()
        .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(now);
    let preview = email
        .preview
        .as_deref()
        .map(str::trim)
        .unwrap_or_default();

    let mut content = format!(
        "Subject: {subject}\nFrom: {from}\nTo: {to}\nDate: {}",
        received_at.to_rfc3339()
    );
    if !preview.is_empty() {
        content.push_str("\n\n");
        content.push_str(preview);
    }

    let metadata_json = serde_json::to_string(&json!({
        "email_id": email.id,
        "thread_id": email.thread_id,
        "subject": subject,
        "from": from,
        "to": to,
        "received_at": received_at.to_rfc3339(),
        "has_attachment": email.has_attachment,
    }))
    .ok();

    let expires_at = now
        .checked_add_signed(ChronoDuration::days(EMAIL_CAPTURE_TTL_DAYS))
        .unwrap_or(now);

    let capture = RawCapture {
        id,
        source: format!("jmap:{source_slug}"),
        content,
        domain: DomainTag::Email,
        trust: TrustTaint::UntrustedExternal,
        metadata_json,
        captured_at: received_at,
        expires_at,
        consolidated: false,
    };

    IngestItem::new(dedup_key, IngestRecord::RawCapture(capture))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jmap_config_redacts_bearer_token_and_rejects_non_loopback_http() {
        let source = IngestSourceConfig {
            slug: "fastmail-main".to_owned(),
            display_name: "Fastmail".to_owned(),
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            enabled: true,
        };
        let secret = "fmu1-SUPER-SECRET-TOKEN-999";

        assert!(JmapMailConfig::new(
            source.clone(),
            "http://api.fastmail.com/jmap/api/",
            "u123",
            secret,
        )
        .is_err());

        let cfg = JmapMailConfig::new(
            source,
            "https://api.fastmail.com/jmap/api/",
            "u123",
            secret,
        )
        .expect("valid config");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(secret));
        assert!(dbg.contains("[REDACTED]"));
    }
}
