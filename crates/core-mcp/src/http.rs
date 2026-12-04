//! Client for remote MCP servers (Streamable HTTP, with JSON or SSE answers).
//!
//! The older two-endpoint HTTP+SSE transport of protocol version 2024-11-05 is not supported.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use core_types::CloudCleared;
use futures_util::{Stream, StreamExt};
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Response, StatusCode};
use serde_json::value::RawValue;
use tokio::sync::Mutex;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::call::{McpToolCall, McpToolOutput};
use crate::error::{McpError, McpResult};
use crate::protocol::{
    call_tool, encode, encode_request, initialize_params, initialized_notification, interpret,
    list_tools, negotiated_version, Incoming, Reply, Rpc, MAX_EXCHANGE_BYTES, MAX_MESSAGE_BYTES,
};
use crate::registry::ToolDescriptor;
use crate::transport::{digest, RemoteMcpTransport};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const SESSION_HEADER: &str = "mcp-session-id";
const VERSION_HEADER: &str = "mcp-protocol-version";

/// How to reach a remote MCP server.
#[derive(Clone)]
pub struct HttpServerConfig {
    /// Must be `https://`, except on this machine.
    pub url: String,
    pub bearer_token: Option<Zeroizing<String>>,
    /// Limit for each HTTP request, including the whole answer.
    pub timeout: Duration,
}

impl HttpServerConfig {
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            bearer_token: None,
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

impl fmt::Debug for HttpServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Some services put an access token into the path or query.
        let url = Url::parse(self.url.trim()).ok().and_then(|url| {
            let port = url.port().map(|port| format!(":{port}"));
            let port = port.unwrap_or_default();
            Some(format!("{}://{}{port}", url.scheme(), url.host()?))
        });
        f.debug_struct("HttpServerConfig")
            .field("url", &url.as_deref().unwrap_or("[INVALID]"))
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

struct Session {
    version: &'static str,
    id: Option<HeaderValue>,
}

/// MCP client for one remote server. Implements only [`RemoteMcpTransport`], so it cannot be
/// given a call that has not passed the privacy gate.
pub struct HttpTransport {
    client: reqwest::Client,
    url: Url,
    authorization: Option<HeaderValue>,
    fingerprint: String,
    session: Mutex<Option<Arc<Session>>>,
    /// Ids must be unique within a session. These are never reused at all.
    next_id: AtomicU64,
}

impl HttpTransport {
    pub fn new(config: &HttpServerConfig) -> McpResult<Self> {
        let (url, is_loopback) = validate_url(&config.url)?;
        let authorization = config
            .bearer_token
            .as_ref()
            .map(|token| {
                let text = Zeroizing::new(format!("Bearer {}", token.as_str()));
                let mut value = HeaderValue::from_str(&text).map_err(|_| {
                    McpError::InvalidConfig("invalid characters in the bearer token".to_owned())
                })?;
                value.set_sensitive(true);
                Ok::<_, McpError>(value)
            })
            .transpose()?;
        let mut builder = reqwest::Client::builder()
            // A redirect could lead cleared data to a host the owner never configured.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(config.timeout);
        if is_loopback {
            builder = builder.no_proxy();
        }
        let client = builder
            .build()
            .map_err(|err| connection_error("could not create an HTTP client", err))?;
        let token = config.bearer_token.as_ref().map_or("", |token| token);
        let fingerprint = digest([url.as_str().as_bytes(), token.as_bytes()]);
        Ok(Self {
            client,
            url,
            authorization,
            fingerprint,
            session: Mutex::new(None),
            next_id: AtomicU64::new(1),
        })
    }

    fn new_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn session(&self) -> McpResult<Arc<Session>> {
        let mut slot = self.session.lock().await;
        if let Some(session) = &*slot {
            return Ok(Arc::clone(session));
        }
        let request_id = self.new_id();
        let body = encode_request(request_id, "initialize", &initialize_params()?)?;
        let response = accepted(self.post(body, None).await?)?;
        let id = response.headers().get(SESSION_HEADER).cloned();
        let version = negotiated_version(read_reply(response, request_id).await?)?;
        let session = Arc::new(Session { version, id });
        let body = encode(&initialized_notification())?;
        accepted(self.post(body, Some(&session)).await?)?;
        *slot = Some(Arc::clone(&session));
        Ok(session)
    }

    async fn post(&self, body: Vec<u8>, session: Option<&Session>) -> McpResult<Response> {
        let mut request = self
            .client
            .post(self.url.clone())
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .body(body);
        if let Some(authorization) = &self.authorization {
            request = request.header(AUTHORIZATION, authorization.clone());
        }
        if let Some(session) = session {
            request = request.header(VERSION_HEADER, session.version);
            if let Some(id) = &session.id {
                request = request.header(SESSION_HEADER, id.clone());
            }
        }
        request
            .send()
            .await
            .map_err(|err| connection_error("request failed", err))
    }
}

#[async_trait]
impl Rpc for HttpTransport {
    async fn request(&self, method: &'static str, params: Box<RawValue>) -> McpResult<Reply> {
        let session = self.session().await?;
        let id = self.new_id();
        let body = encode_request(id, method, &params)?;
        let response = self.post(body, Some(&session)).await?;
        if response.status() == StatusCode::NOT_FOUND {
            // The session has ended. The next request starts a new one. This one is not repeated,
            // because a misbehaving server may already have acted on it.
            let mut slot = self.session.lock().await;
            // Another request may have noticed first, and already started a new one.
            if slot.as_ref().is_some_and(|now| Arc::ptr_eq(now, &session)) {
                *slot = None;
            }
        }
        read_reply(accepted(response)?, id).await
    }
}

#[async_trait]
impl RemoteMcpTransport for HttpTransport {
    fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        list_tools(self).await
    }

    async fn call_tool(&self, call: CloudCleared<McpToolCall>) -> McpResult<McpToolOutput> {
        call_tool(self, call.payload()).await
    }
}

fn accepted(response: Response) -> McpResult<Response> {
    if response.status().is_success() {
        Ok(response)
    } else {
        Err(McpError::Connection(format!(
            "server answered with HTTP {}",
            response.status().as_u16()
        )))
    }
}

fn validate_url(text: &str) -> McpResult<(Url, bool)> {
    let bad = |what: &str| Err(McpError::InvalidConfig(format!("server URL {what}")));
    let Ok(url) = Url::parse(text.trim()) else {
        return bad("is malformed");
    };
    if !url.username().is_empty() || url.password().is_some() {
        return bad("must not contain credentials");
    }
    if url.query().is_some() || url.fragment().is_some() {
        return bad("must not contain a query or fragment");
    }
    let is_loopback = match url.host() {
        Some(Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => return bad("has no host"),
    };
    match url.scheme() {
        "https" => Ok((url, is_loopback)),
        "http" if is_loopback => Ok((url, is_loopback)),
        _ => bad("must use https"),
    }
}

fn connection_error(what: &str, err: reqwest::Error) -> McpError {
    if err.is_timeout() {
        return McpError::Timeout;
    }
    McpError::Connection(format!("{what}: {}", err.without_url()))
}

async fn read_reply(response: Response, id: u64) -> McpResult<Reply> {
    let content_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if content_type.starts_with("text/event-stream") {
        read_sse_reply(response, id).await
    } else if content_type.starts_with("application/json") {
        let mut body = Vec::new();
        let mut chunks = std::pin::pin!(limited(response, MAX_MESSAGE_BYTES));
        while let Some(chunk) = chunks.next().await {
            body.extend_from_slice(&chunk?);
        }
        match interpret(&body, id)? {
            Incoming::Reply(reply) => Ok(reply),
            _ => Err(McpError::Protocol("no answer in the response".to_owned())),
        }
    } else {
        Err(McpError::Protocol("unexpected content type".to_owned()))
    }
}

async fn read_sse_reply(response: Response, id: u64) -> McpResult<Reply> {
    let mut chunks = std::pin::pin!(limited(response, MAX_EXCHANGE_BYTES));
    let mut events = SseEvents::default();
    while let Some(chunk) = chunks.next().await {
        for data in events.feed(&chunk?)? {
            // Requests from the server are ignored: we have announced no capability it could use.
            if let Incoming::Reply(reply) = interpret(&data, id)? {
                return Ok(reply);
            }
        }
    }
    Err(McpError::Connection(
        "the server ended the stream without an answer".to_owned(),
    ))
}

/// Incremental reader for the `data` of server-sent events. Looks at each byte once and keeps at
/// most one message, so that a hostile stream costs neither much time nor memory.
#[derive(Default)]
struct SseEvents {
    line: Vec<u8>,
    data: Vec<u8>,
}

impl SseEvents {
    /// Returns the data of all events that `chunk` completes, without empty ones.
    fn feed(&mut self, chunk: &[u8]) -> McpResult<Vec<Vec<u8>>> {
        let mut complete = Vec::new();
        for part in chunk.split_inclusive(|byte| *byte == b'\n') {
            if self.line.len() + self.data.len() + part.len() > MAX_MESSAGE_BYTES {
                return Err(McpError::ResponseTooLarge);
            }
            self.line.extend_from_slice(part);
            if !part.ends_with(b"\n") {
                break;
            }
            let line = self.line.trim_ascii_end();
            if line.is_empty() {
                if !self.data.trim_ascii().is_empty() {
                    complete.push(std::mem::take(&mut self.data));
                }
                self.data.clear();
            } else if let Some(value) = line.strip_prefix(b"data:") {
                // Lines of one event are joined by a line break, which JSON treats as a space.
                self.data.extend_from_slice(value);
                self.data.push(b'\n');
            }
            self.line.clear();
        }
        Ok(complete)
    }
}

/// The response body, ending with an error as soon as it exceeds `limit` bytes.
fn limited(response: Response, limit: usize) -> impl Stream<Item = McpResult<Vec<u8>>> {
    let mut remaining = limit;
    response.bytes_stream().map(move |chunk| {
        let chunk = chunk.map_err(|err| connection_error("could not read the answer", err))?;
        remaining = remaining
            .checked_sub(chunk.len())
            .ok_or(McpError::ResponseTooLarge)?;
        Ok(chunk.to_vec())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_found_however_the_stream_is_cut() {
        let stream = b": hi\r\nid: 1\ndata:\n\nevent: message\n\
               data: {\"a\":\r\ndata: 1}\r\n\r\ndata:2\n\ndata: 3\n";
        for size in 1..=stream.len() {
            let mut events = SseEvents::default();
            let found: Vec<serde_json::Value> = stream
                .chunks(size)
                .flat_map(|chunk| events.feed(chunk).expect("feed"))
                .map(|data| serde_json::from_slice(&data).expect("JSON"))
                .collect();
            // The last event was never finished.
            assert_eq!(found, [serde_json::json!({"a": 1}), 2.into()], "{size}");
        }
    }

    #[test]
    fn debug_shows_only_where_the_server_is() {
        let shown = |url: &str| format!("{:?}", HttpServerConfig::new(url));
        let text = shown("https://us3r:pw@mcp.example.com:8443/s/t0ken?key=k3y#fr4g");
        assert!(text.contains("\"https://mcp.example.com:8443\""), "{text}");
        for secret in ["us3r", "pw", "t0ken", "k3y", "fr4g"] {
            assert!(!text.contains(secret), "{text}");
        }
        assert!(shown("https://[::1]/x").contains("\"https://[::1]\""));
        for invalid in ["not a url/t0ken", "mcp.example.com/t0ken", "data:t0ken"] {
            assert!(!shown(invalid).contains("t0ken"), "{invalid}");
        }
    }

    #[test]
    fn fingerprint_changes_with_url_and_token() {
        let fingerprint = |url: &str, token: Option<&str>| {
            let mut config = HttpServerConfig::new(url);
            config.bearer_token = token.map(|token| Zeroizing::new(token.to_owned()));
            HttpTransport::new(&config).expect("config").fingerprint()
        };
        let base = fingerprint("https://a.example/x", Some("t"));
        assert_eq!(base, fingerprint("https://a.example/x", Some("t")));
        assert_ne!(base, fingerprint("https://b.example/x", Some("t")));
        assert_ne!(base, fingerprint("https://a.example/y", Some("t")));
        assert_ne!(base, fingerprint("https://a.example/x", Some("u")));
        assert_ne!(base, fingerprint("https://a.example/x", None));
    }

    #[test]
    fn data_is_only_sent_encrypted_to_the_configured_host() {
        for good in [
            "https://mcp.example.com/mcp",
            "http://127.0.0.1:9/mcp",
            "http://[::1]:9",
            "http://localhost:9",
        ] {
            assert!(validate_url(good).is_ok(), "{good}");
        }
        for bad in [
            "http://mcp.example.com",
            "http://localhost.example.com",
            "http://localhost@example.com",
            "https://user:pw@example.com",
            "https://example.com/?key=1",
            "ftp://127.0.0.1",
            "file:///etc/passwd",
            "",
        ] {
            assert!(validate_url(bad).is_err(), "{bad}");
        }
    }
}
