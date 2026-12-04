use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use core_router::{Clock, SystemClock};
use core_store::AuditStore;
use core_types::{
    AuditEvent, CloudCleared, CloudGateError, DomainTag, InsightSeverity, PrivacyPolicy,
    ProactiveInsight, TaintedContext, APP_NAME, SLUG,
};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde_json::json;
use tokio::sync::RwLock;
use url::{Host, Url};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{HeartbeatError, HeartbeatResult};

/// Configuration for the privacy-gated `ntfy` push dispatcher.
///
/// `bearer_token` is zeroized on drop and redacted from `Debug` output.
#[derive(Clone)]
pub struct NtfyConfig {
    /// Base URL of the `ntfy` server (e.g. `https://ntfy.sh` or `http://127.0.0.1:8090`).
    pub base_url: String,
    /// Destination topic slug (ASCII alphanumeric, `-`, `_` only).
    pub topic: String,
    /// Optional bearer token for authenticated `ntfy` topics.
    pub bearer_token: Option<Zeroizing<String>>,
    /// HTTP request timeout in seconds (default `15`).
    pub request_timeout_secs: u64,
    /// Forces the non-loopback cloud redaction gate even when `base_url` is a loopback
    /// address (useful for local `127.0.0.1:0` tests of the cloud privacy gate).
    ///
    /// Note: setting this to `false` NEVER weakens a genuinely non-loopback URL.
    pub treat_as_cloud_relay: bool,
    /// Explicit opt-in asserting that a loopback `ntfy` endpoint is a strictly local,
    /// non-forwarding sink (not a local tunnel like `cloudflared`/`ngrok` and not
    /// configured with upstream Firebase/APNs forwarding).
    ///
    /// Defaults to `false` (fail-closed): even loopback endpoints go through the
    /// `TaintedContext -> CloudCleared` redaction gate unless explicitly opted in.
    /// Has NO effect on non-loopback endpoints, which ALWAYS pass through the gate.
    pub trusted_local_sink: bool,
}

impl fmt::Debug for NtfyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NtfyConfig")
            .field("base_url", &self.base_url)
            .field("topic", &self.topic)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("treat_as_cloud_relay", &self.treat_as_cloud_relay)
            .field("trusted_local_sink", &self.trusted_local_sink)
            .finish()
    }
}

impl NtfyConfig {
    #[must_use]
    pub fn new(base_url: impl Into<String>, topic: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            topic: topic.into(),
            bearer_token: None,
            request_timeout_secs: 15,
            treat_as_cloud_relay: false,
            trusted_local_sink: false,
        }
    }

    #[must_use]
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(Zeroizing::new(token.into()));
        self
    }

    /// Forces this dispatcher to apply the non-loopback `TaintedContext -> CloudCleared`
    /// redaction gate and use `cloud_http` even when talking to a loopback test server.
    #[must_use]
    pub const fn as_cloud_relay(mut self) -> Self {
        self.treat_as_cloud_relay = true;
        self
    }

    /// Explicitly marks a loopback `ntfy` server as a trusted local-only sink
    /// (non-forwarding, non-tunneled) so unredacted local delivery is permitted.
    ///
    /// Ignored for non-loopback endpoints and whenever `as_cloud_relay()` is set.
    #[must_use]
    pub const fn with_trusted_local_sink(mut self) -> Self {
        self.trusted_local_sink = true;
        self
    }
}

/// Outcome metadata returned after dispatching a push notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushDispatchReport {
    pub insight_id: Uuid,
    pub audit_event_id: Uuid,
    pub is_cloud_relay: bool,
    pub redacted: bool,
    pub http_status: u16,
    pub gate_reason: String,
}

/// Unredacted push payload. Can ONLY cross a non-loopback relay inside `CloudCleared<FullPushPayload>`.
struct FullPushPayload {
    title: String,
    body: String,
    priority: &'static str,
    tags: &'static str,
}

/// Pre-redacted push payload containing ZERO `insight.title` or `insight.body` content.
struct RedactedPushPayload {
    title: String,
    body: String,
    priority: &'static str,
    tags: &'static str,
}

fn is_strict_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => *ip == Ipv4Addr::LOCALHOST,
        Host::Ipv6(ip) => *ip == Ipv6Addr::LOCALHOST,
    }
}

/// Validates an `ntfy` base URL and topic, returning `(full_topic_url, is_loopback_host)`.
///
/// Security invariants:
/// - Non-loopback hosts MUST use `https://` (plaintext `http://` is rejected).
/// - Rejects embedded userinfo, `?query`, `#fragment`, and non-HTTP(S) schemes.
/// - Rejects invalid or path-traversing topic names.
pub fn validate_ntfy_endpoint(base_url: &str, topic: &str) -> HeartbeatResult<(Url, bool)> {
    let trimmed_url = base_url.trim();
    if trimmed_url.is_empty() {
        return Err(HeartbeatError::InvalidPushEndpoint {
            reason: "ntfy base_url is empty".to_owned(),
        });
    }

    let mut parsed =
        Url::parse(trimmed_url).map_err(|err| HeartbeatError::InvalidPushEndpoint {
            reason: format!("malformed URL: {err}"),
        })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(HeartbeatError::InvalidPushEndpoint {
            reason: "userinfo credentials are not allowed in ntfy endpoint URLs".to_owned(),
        });
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(HeartbeatError::InvalidPushEndpoint {
            reason: "query parameters and fragments are not allowed in ntfy endpoint URLs"
                .to_owned(),
        });
    }

    let Some(host) = parsed.host() else {
        return Err(HeartbeatError::InvalidPushEndpoint {
            reason: "ntfy endpoint URL has no host".to_owned(),
        });
    };

    let is_loopback = is_strict_loopback_host(&host);
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        "http" => {
            return Err(HeartbeatError::InvalidPushEndpoint {
                reason: format!(
                    "non-loopback ntfy host '{host}' must use https:// (plaintext http:// is only allowed for loopback)"
                ),
            });
        }
        scheme => {
            return Err(HeartbeatError::InvalidPushEndpoint {
                reason: format!("unsupported ntfy URL scheme '{scheme}'; only http/https allowed"),
            });
        }
    }

    let trimmed_topic = topic.trim();
    if trimmed_topic.is_empty()
        || trimmed_topic.len() > 64
        || !trimmed_topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(HeartbeatError::InvalidPushTopic {
            reason: "topic must be 1..=64 ASCII alphanumeric, '-', or '_' characters".to_owned(),
        });
    }

    {
        let mut segments =
            parsed
                .path_segments_mut()
                .map_err(|()| HeartbeatError::InvalidPushEndpoint {
                    reason: "ntfy base_url cannot be a base URL".to_owned(),
                })?;
        segments.pop_if_empty();
        segments.push(trimmed_topic);
    }

    Ok((parsed, is_loopback))
}

fn severity_to_ntfy_priority(severity: InsightSeverity) -> &'static str {
    match severity {
        InsightSeverity::Info => "default",
        InsightSeverity::Warning => "high",
        InsightSeverity::Urgent => "urgent",
    }
}

fn severity_to_ntfy_tag(severity: InsightSeverity) -> &'static str {
    match severity {
        InsightSeverity::Info => "bell",
        InsightSeverity::Warning => "warning",
        InsightSeverity::Urgent => "rotating_light",
    }
}

/// Strips CR/LF/control bytes so untrusted strings can never inject HTTP headers.
fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n' && !c.is_control())
        .take(256)
        .collect()
}

fn build_headers(
    title: &str,
    priority: &'static str,
    tags: &'static str,
    bearer_token: Option<&str>,
) -> HeartbeatResult<HeaderMap> {
    let mut headers = HeaderMap::new();
    let clean_title = sanitize_header_value(title);
    let title_val = HeaderValue::from_str(&clean_title).unwrap_or_else(|_| {
        HeaderValue::from_str(APP_NAME).unwrap_or_else(|_| HeaderValue::from_static("notification"))
    });
    headers.insert("Title", title_val);
    headers.insert("Priority", HeaderValue::from_static(priority));
    headers.insert("Tags", HeaderValue::from_static(tags));

    if let Some(token) = bearer_token {
        let clean_token = sanitize_header_value(token);
        let auth_val = HeaderValue::from_str(&format!("Bearer {clean_token}"))
            .map_err(|err| HeartbeatError::InvalidConfig(format!("invalid bearer token: {err}")))?;
        headers.insert(AUTHORIZATION, auth_val);
    }

    Ok(headers)
}

async fn post_ntfy(
    client: &reqwest::Client,
    url: &Url,
    headers: HeaderMap,
    body: String,
) -> HeartbeatResult<u16> {
    let resp = client
        .post(url.clone())
        .headers(headers)
        .body(body)
        .send()
        .await
        .map_err(|err| HeartbeatError::PushHttp(err.without_url().to_string()))?;

    let status = resp.status();
    if status.is_redirection() {
        return Err(HeartbeatError::PushRedirectBlocked {
            status: status.as_u16(),
        });
    }
    if !status.is_success() {
        return Err(HeartbeatError::PushStatus {
            status: status.as_u16(),
        });
    }
    Ok(status.as_u16())
}

/// Compile-time cloud sink: accepts ONLY `CloudCleared<FullPushPayload>`.
async fn send_cloud_cleared(
    client: &reqwest::Client,
    url: &Url,
    token: Option<&str>,
    cleared: CloudCleared<FullPushPayload>,
) -> HeartbeatResult<u16> {
    let payload = cleared.into_inner();
    let headers = build_headers(&payload.title, payload.priority, payload.tags, token)?;
    post_ntfy(client, url, headers, payload.body).await
}

/// Compile-time redacted cloud sink: accepts ONLY `RedactedPushPayload` (never `insight.title` or `insight.body`).
async fn send_cloud_redacted(
    client: &reqwest::Client,
    url: &Url,
    token: Option<&str>,
    redacted: RedactedPushPayload,
) -> HeartbeatResult<u16> {
    let headers = build_headers(&redacted.title, redacted.priority, redacted.tags, token)?;
    post_ntfy(client, url, headers, redacted.body).await
}

/// Verified loopback-only push sink (uses `.no_proxy()` + `.redirect(Policy::none())`
/// and requires explicit `NtfyConfig::trusted_local_sink == true`).
async fn send_loopback_local(
    client: &reqwest::Client,
    url: &Url,
    token: Option<&str>,
    payload: FullPushPayload,
) -> HeartbeatResult<u16> {
    let headers = build_headers(&payload.title, payload.priority, payload.tags, token)?;
    post_ntfy(client, url, headers, payload.body).await
}

/// Privacy-gated outbound `ntfy` push notification dispatcher.
///
/// Enforces:
/// 1. Strict endpoint validation (`https://` mandatory for non-loopback).
/// 2. `.redirect(Policy::none())` on all clients and `.no_proxy()` on loopback clients.
/// 3. Compile-time `TaintedContext` -> `CloudCleared` gate by default for all relays
///    (including loopback unless `trusted_local_sink` is explicitly opted in):
///    any insight whose domains do not clear is automatically redacted to `insight.redacted_summary`.
/// 4. Immutable `AuditEvent` logging in `AuditStore` for every dispatch attempt.
pub struct PushDispatcher {
    config: NtfyConfig,
    target_url: Url,
    is_loopback_host: bool,
    policy: Arc<RwLock<PrivacyPolicy>>,
    audit: Arc<dyn AuditStore>,
    clock: Arc<dyn Clock>,
    local_http: reqwest::Client,
    cloud_http: reqwest::Client,
}

impl PushDispatcher {
    /// Creates a new `PushDispatcher` using `SystemClock`.
    pub fn new(
        config: NtfyConfig,
        policy: Arc<RwLock<PrivacyPolicy>>,
        audit: Arc<dyn AuditStore>,
    ) -> HeartbeatResult<Self> {
        Self::with_clock(config, policy, audit, Arc::new(SystemClock))
    }

    /// Creates a new `PushDispatcher` with an explicit `Clock` for deterministic tests.
    pub fn with_clock(
        config: NtfyConfig,
        policy: Arc<RwLock<PrivacyPolicy>>,
        audit: Arc<dyn AuditStore>,
        clock: Arc<dyn Clock>,
    ) -> HeartbeatResult<Self> {
        let (target_url, is_loopback_host) =
            validate_ntfy_endpoint(&config.base_url, &config.topic)?;

        let timeout = Duration::from_secs(config.request_timeout_secs.max(3));
        let connect_timeout = Duration::from_secs(10);

        let local_http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .build()
            .map_err(|err| {
                HeartbeatError::PushHttp(format!(
                    "failed to build loopback push client: {}",
                    err.without_url()
                ))
            })?;

        let mut cloud_builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect_timeout)
            .timeout(timeout);
        if is_loopback_host {
            cloud_builder = cloud_builder.no_proxy();
        }
        let cloud_http = cloud_builder.build().map_err(|err| {
            HeartbeatError::PushHttp(format!(
                "failed to build cloud push client: {}",
                err.without_url()
            ))
        })?;

        Ok(Self {
            config,
            target_url,
            is_loopback_host,
            policy,
            audit,
            clock,
            local_http,
            cloud_http,
        })
    }

    /// Returns whether this dispatcher routes through the `TaintedContext -> CloudCleared`
    /// privacy gate (true for all non-loopback hosts, whenever `as_cloud_relay()` is set,
    /// and by default for loopback hosts unless `trusted_local_sink` is explicitly opted in).
    #[must_use]
    pub const fn is_cloud_relay(&self) -> bool {
        !self.is_loopback_host || self.config.treat_as_cloud_relay || !self.config.trusted_local_sink
    }

    /// Dispatches a `ProactiveInsight` through the privacy gate using `insight.domain`.
    pub async fn dispatch(&self, insight: &ProactiveInsight) -> HeartbeatResult<PushDispatchReport> {
        let domains = BTreeSet::from([insight.domain]);
        self.dispatch_with_domains(insight, &domains).await
    }

    /// Dispatches a `ProactiveInsight` through the privacy gate using the full set of
    /// contributing `DomainTag`s (monotonically unioned with `insight.domain`) and records
    /// an immutable `AuditEvent`.
    pub async fn dispatch_with_domains(
        &self,
        insight: &ProactiveInsight,
        source_domains: &BTreeSet<DomainTag>,
    ) -> HeartbeatResult<PushDispatchReport> {
        let now = self.clock.now();
        let is_cloud_relay = self.is_cloud_relay();
        // Use `cloud_http` whenever the cloud-relay path is active (including `as_cloud_relay()`
        // tests), and `local_http` (`.no_proxy()`) for trusted loopback sinks.
        let client = if is_cloud_relay {
            &self.cloud_http
        } else {
            &self.local_http
        };
        let token = self.config.bearer_token.as_deref().map(String::as_str);

        let mut effective_domains = source_domains.clone();
        effective_domains.insert(insight.domain);

        let priority = severity_to_ntfy_priority(insight.severity);
        let tags = severity_to_ntfy_tag(insight.severity);

        let full_payload = FullPushPayload {
            title: insight.title.clone(),
            body: insight.body.clone(),
            priority,
            tags,
        };

        let (redacted, gate_reason, send_result) = if !is_cloud_relay {
            (
                false,
                "loopback_trusted_local".to_owned(),
                send_loopback_local(client, &self.target_url, token, full_payload).await,
            )
        } else {
            let policy = self.policy.read().await.clone();
            let tainted = TaintedContext::new_multi(
                full_payload,
                effective_domains.iter().copied(),
                insight.trust,
            )
            .as_background();

            match tainted.try_into_cloud_payload_at(&policy, None, now) {
                Ok(cleared) => (
                    false,
                    "cloud_cleared".to_owned(),
                    send_cloud_cleared(client, &self.target_url, token, cleared).await,
                ),
                Err(gate_err) => {
                    let reason = match gate_err {
                        CloudGateError::BlockedLocalOnly { .. } => "blocked_local_only",
                        CloudGateError::BlockedBackgroundPolicy => "blocked_background_policy",
                        CloudGateError::ConsentRequired { .. } => "consent_required",
                    };
                    let safe_body = if insight.redacted_summary.trim().is_empty() {
                        format!("New {APP_NAME} alert — open app to view")
                    } else {
                        insight.redacted_summary.clone()
                    };
                    let redacted_payload = RedactedPushPayload {
                        title: APP_NAME.to_owned(),
                        body: safe_body,
                        priority,
                        tags,
                    };
                    (
                        true,
                        reason.to_owned(),
                        send_cloud_redacted(client, &self.target_url, token, redacted_payload)
                            .await,
                    )
                }
            }
        };

        let audit_event_id = Uuid::new_v4();
        let (outcome, http_status_opt, error_kind_opt) = match &send_result {
            Ok(status) => {
                let label = if !is_cloud_relay {
                    "dispatched_local"
                } else if redacted {
                    "dispatched_cloud_redacted"
                } else {
                    "dispatched_cloud_cleared"
                };
                (label, Some(*status), None)
            }
            Err(HeartbeatError::PushRedirectBlocked { status }) => {
                ("push_redirect_blocked", Some(*status), Some("redirect_blocked"))
            }
            Err(HeartbeatError::PushStatus { status }) => {
                ("push_failed", Some(*status), Some("unexpected_http_status"))
            }
            Err(_) => ("push_failed", None, Some("transport_error")),
        };

        let audit_event = AuditEvent {
            id: audit_event_id,
            event_type: "push_dispatch".to_owned(),
            actor: format!("{SLUG}:core-heartbeat"),
            domains: effective_domains,
            trust: insight.trust,
            outcome: outcome.to_owned(),
            detail_json: json!({
                "insight_id": insight.id,
                "fingerprint": insight.fingerprint,
                "topic": self.config.topic,
                "is_cloud_relay": is_cloud_relay,
                "redacted": redacted,
                "gate_reason": gate_reason,
                "http_status": http_status_opt,
                "error_kind": error_kind_opt,
            })
            .to_string(),
            created_at: now,
        };
        self.audit.append_audit_event(&audit_event).await?;

        let http_status = send_result?;
        Ok(PushDispatchReport {
            insight_id: insight.id,
            audit_event_id,
            is_cloud_relay,
            redacted,
            http_status,
            gate_reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntfy_endpoint_validation_enforces_https_for_non_loopback_and_strict_topics() {
        let (url, loopback) =
            validate_ntfy_endpoint("https://ntfy.sh", "my-alerts_1").expect("valid https ntfy");
        assert!(!loopback);
        assert_eq!(url.as_str(), "https://ntfy.sh/my-alerts_1");

        let (url, loopback) =
            validate_ntfy_endpoint("http://127.0.0.1:8090", "local_test").expect("valid loopback");
        assert!(loopback);
        assert_eq!(url.as_str(), "http://127.0.0.1:8090/local_test");

        assert!(validate_ntfy_endpoint("http://localhost:8090", "t1").is_ok());
        assert!(validate_ntfy_endpoint("http://[::1]:8090", "t1").is_ok());

        for bad_url in [
            "http://ntfy.sh",
            "http://10.0.0.5:8080",
            "http://localhost.evil.com:8080",
            "http://127.0.0.2:8080",
            "https://user:pass@ntfy.sh",
            "https://ntfy.sh?x=1",
            "https://ntfy.sh#frag",
            "ftp://ntfy.sh",
            "",
        ] {
            assert!(
                validate_ntfy_endpoint(bad_url, "alerts").is_err(),
                "expected bad URL '{bad_url}' to be rejected"
            );
        }

        for bad_topic in ["", "../escape", "a/b", "topic?x=1", "bad topic", "a\nb"] {
            assert!(
                validate_ntfy_endpoint("https://ntfy.sh", bad_topic).is_err(),
                "expected bad topic '{bad_topic}' to be rejected"
            );
        }
    }

    #[test]
    fn ntfy_config_debug_redacts_bearer_token() {
        let cfg = NtfyConfig::new("https://ntfy.sh", "alerts").with_bearer_token("tk_secret_999");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("tk_secret_999"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!cfg.trusted_local_sink);
    }
}
