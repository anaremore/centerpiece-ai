//! A whole daemon over real HTTP with scripted models and fake MCP servers, for the tests of this
//! and dependent crates (feature `test-support`, Issue #73). Not compiled into production builds:
//! `cargo build -p daemon` never enables the feature.
//!
//! Everything listens on `127.0.0.1` only. Both "models" are [`ScriptedLlm`]s that record every
//! request they receive, so the cloud one doubles as a privacy canary sink: whatever it recorded is
//! exactly what would have left the machine.

use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use axum::{extract::State, http::header, response::IntoResponse, routing::post, Router};
use core_connectors::{
    IngestSink, IngestSourceConfig, WebhookIngestEngine, WebhookPreset, WebhookSourceConfig,
    WebhookTokenHash,
};
use core_mcp::{
    EffectClass, LocalMcpTransport, McpResult, McpServerConfig, McpToolCall, McpToolOutput,
    RemoteMcpTransport, ToolDescriptor,
};
use core_router::{
    CloudBackendInfo, CloudDispatcher, CloudProviderConfig, CloudProviderKind,
    HttpCloudDispatcher, LocalProviderConfig, ModelRouter, PreparedRequest, ProviderStream,
    RouterConfig, RouterResult,
};
use core_store::{
    AuditFilter, AuditStore, RawCaptureFilter, RawCaptureStore, SqliteStore, StoreKey,
};
use core_types::{CloudCleared, DomainTag, PrivacyPolicy, TrustTaint};
use reqwest::{header::HeaderMap, Method, RequestBuilder, StatusCode};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;

use crate::{AccessPolicy, AppState, DeviceService, PairingConfig};

/// The web app's bearer token of a [`TestDaemon`].
pub const API_TOKEN: &str = "test-token-0123456789-0123456789-0123456789";
/// The token of the enabled webhook source `notes`.
pub const NOTES_TOKEN: &str = "notes-token-0123456789-0123456789-01234567";
/// The token of the disabled webhook source `off`.
pub const OFF_TOKEN: &str = "off-token-0123456789-0123456789-0123456789";

/// An OpenAI-compatible `/v1/chat/completions` server on loopback that answers with one scripted
/// `delta` after the other, and with plain text when they are used up. Records every request.
#[derive(Clone, Default)]
pub struct ScriptedLlm {
    script: Arc<Mutex<VecDeque<Value>>>,
    requests: Arc<Mutex<Vec<Value>>>,
}

/// What a [`ScriptedLlm`] answers once its script is used up.
pub const PLAIN_ANSWER: &str = "plain answer";

impl ScriptedLlm {
    /// Starts serving on a fresh loopback port. Returns its base URL.
    ///
    /// # Panics
    /// If no loopback port can be bound.
    pub async fn spawn(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let app = Router::new()
            .route("/v1/chat/completions", post(Self::complete))
            .with_state(self.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    }

    async fn complete(State(llm): State<Self>, body: String) -> impl IntoResponse {
        let body = serde_json::from_str(&body).unwrap_or(Value::String(body));
        llm.requests.lock().expect("lock").push(body);
        let next = llm.script.lock().expect("lock").pop_front();
        let delta = next.unwrap_or_else(|| json!({ "content": PLAIN_ANSWER }));
        let chunk = json!({ "choices": [{ "delta": delta }] });
        let sse = format!("data: {chunk}\n\ndata: [DONE]\n\n");
        ([(header::CONTENT_TYPE, "text/event-stream")], sse)
    }

    /// Queues one raw OpenAI `delta` as the next answer.
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn will_reply(&self, delta: Value) {
        self.script.lock().expect("lock").push_back(delta);
    }

    /// Queues a plain text answer.
    pub fn will_say(&self, text: &str) {
        self.will_reply(json!({ "content": text }));
    }

    /// Queues an answer that calls `tool` with `arguments`.
    pub fn will_call(&self, tool: &str, arguments: &Value) {
        self.will_reply(json!({ "tool_calls": [{
            "index": 0,
            "id": "call-1",
            "function": { "name": tool, "arguments": arguments.to_string() },
        }] }));
    }

    /// Every request received so far, oldest first.
    ///
    /// # Panics
    /// If the lock is poisoned.
    #[must_use]
    pub fn requests(&self) -> Vec<Value> {
        self.requests.lock().expect("lock").clone()
    }

    /// Forgets the requests received so far (the script is kept).
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn clear_requests(&self) {
        self.requests.lock().expect("lock").clear();
    }
}

/// The names of the tools offered in an OpenAI-compatible `request`, in the order sent.
///
/// # Panics
/// If a tool has no name.
#[must_use]
pub fn offered(request: &Value) -> Vec<&str> {
    let tools = request["tools"].as_array().into_iter().flatten();
    tools
        .map(|tool| tool["function"]["name"].as_str().expect("name"))
        .collect()
}

/// Splits a `text/event-stream` body into `(event, data)` pairs. Blocks whose data is not JSON
/// are skipped.
#[must_use]
pub fn parse_sse(stream: &str) -> Vec<(String, Value)> {
    stream
        .split("\n\n")
        .filter_map(|block| {
            let (event, data) = block.split_once('\n')?;
            let data = serde_json::from_str(data.strip_prefix("data: ")?).ok()?;
            Some((event.strip_prefix("event: ")?.to_owned(), data))
        })
        .collect()
}

/// An MCP server (local or, wrapped in [`FakeRemoteMcp`], remote) whose tools always answer
/// "the lamp is green". Records every call as `"<tool> <arguments JSON>"`.
#[derive(Clone)]
pub struct FakeMcpServer {
    tools: Arc<Vec<ToolDescriptor>>,
    calls: Arc<Mutex<Vec<String>>>,
}

impl Default for FakeMcpServer {
    /// The tools `read_lamp` and `paint_lamp`, with an empty object schema.
    fn default() -> Self {
        let tools = ["read_lamp", "paint_lamp"].map(|name| ToolDescriptor {
            name: name.to_owned(),
            description: "Does something with a lamp".to_owned(),
            input_schema: json!({ "type": "object" }),
        });
        Self::with_tools(tools.into())
    }
}

impl FakeMcpServer {
    /// A server with these tools.
    #[must_use]
    pub fn with_tools(tools: Vec<ToolDescriptor>) -> Self {
        Self {
            tools: Arc::new(tools),
            calls: Arc::default(),
        }
    }

    fn answer(&self, call: &McpToolCall) -> McpResult<McpToolOutput> {
        let call = format!("{} {}", call.tool_name(), call.arguments_json());
        self.calls.lock().expect("lock").push(call);
        Ok(McpToolOutput {
            content: vec![json!({ "type": "text", "text": "the lamp is green" })],
            structured_content: None,
            is_error: false,
        })
    }

    /// Every call so far, oldest first, as `"<tool> <arguments JSON>"`.
    ///
    /// # Panics
    /// If the lock is poisoned.
    #[must_use]
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().expect("lock").clone()
    }
}

#[async_trait]
impl LocalMcpTransport for FakeMcpServer {
    fn fingerprint(&self) -> String {
        "server".to_owned()
    }
    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Ok(self.tools.as_ref().clone())
    }
    async fn call_tool(&self, call: &McpToolCall) -> McpResult<McpToolOutput> {
        self.answer(call)
    }
}

/// A [`FakeMcpServer`] registered as a remote (cloud) MCP server.
pub struct FakeRemoteMcp(pub FakeMcpServer);

#[async_trait]
impl RemoteMcpTransport for FakeRemoteMcp {
    fn fingerprint(&self) -> String {
        "remote".to_owned()
    }
    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Ok(self.0.tools.as_ref().clone())
    }
    async fn call_tool(&self, call: CloudCleared<McpToolCall>) -> McpResult<McpToolOutput> {
        self.0.answer(call.payload())
    }
}

/// The HTTP cloud of a [`TestDaemon`], presented as one that cannot use tools (like a
/// subscription CLI).
pub struct TextOnlyCloud(pub HttpCloudDispatcher);

#[async_trait]
impl CloudDispatcher for TextOnlyCloud {
    fn info(&self) -> CloudBackendInfo {
        CloudBackendInfo {
            supports_tools: false,
            ..self.0.info()
        }
    }

    fn preflight(&self) -> RouterResult<()> {
        self.0.preflight()
    }

    async fn dispatch(&self, request: CloudCleared<PreparedRequest>) -> RouterResult<ProviderStream> {
        self.0.dispatch(request).await
    }
}

/// A daemon with a fresh store, a [`ScriptedLlm`] as local model and another as an
/// OpenAI-compatible cloud API, the local MCP server `home` (smart home; `read_lamp` is read-only,
/// `paint_lamp` mutating) and the webhook sources `notes` (enabled) and `off` (disabled).
pub struct TestDaemon {
    pub addr: SocketAddr,
    pub http: reqwest::Client,
    pub store: Arc<SqliteStore>,
    pub state: AppState,
    pub local: ScriptedLlm,
    pub cloud: ScriptedLlm,
    pub home: FakeMcpServer,
    _dir: TempDir,
}

impl TestDaemon {
    /// Starts one with the default privacy policy.
    pub async fn start() -> Self {
        Self::with_policy(PrivacyPolicy::default()).await
    }

    /// Starts one with `policy`.
    pub async fn with_policy(policy: PrivacyPolicy) -> Self {
        Self::with_policy_and(policy, |state| state).await
    }

    /// Like [`Self::with_policy`], with `hook` applied to the state before the app is built.
    pub async fn with_policy_and(
        policy: PrivacyPolicy,
        hook: impl FnOnce(AppState) -> AppState,
    ) -> Self {
        Self::with_setup(policy, false, hook).await
    }

    /// Like [`Self::with_policy_and`]; with `text_only_cloud`, the cloud cannot use tools (like a
    /// subscription CLI) but still answers over HTTP.
    ///
    /// # Panics
    /// If anything of the setup fails.
    pub async fn with_setup(
        policy: PrivacyPolicy,
        text_only_cloud: bool,
        hook: impl FnOnce(AppState) -> AppState,
    ) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let key = StoreKey::from_bytes([7; 32]);
        let store = Arc::new(SqliteStore::open(dir.path().join("test.db"), key).expect("store"));
        let (local, cloud) = (ScriptedLlm::default(), ScriptedLlm::default());
        let config = RouterConfig {
            local: LocalProviderConfig {
                base_url: local.spawn().await,
                ..LocalProviderConfig::default()
            },
            cloud: Some(CloudProviderConfig::new(
                CloudProviderKind::OpenAiCompatible,
                cloud.spawn().await,
                "cloud-model",
                "cloud-key",
            )),
            ..RouterConfig::default()
        };
        let cloud_config = config.cloud.clone();
        let mut router = ModelRouter::new(
            config,
            policy,
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        if text_only_cloud {
            let client = reqwest::Client::builder().no_proxy().build().expect("client");
            let http = HttpCloudDispatcher::new(client, cloud_config.expect("cloud"));
            router = router.with_cloud_dispatcher(Arc::new(TextOnlyCloud(http)));
        }
        let pairing = PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: None,
        };
        let devices = DeviceService::load(Arc::clone(&store), pairing).await;

        let mut webhooks = WebhookIngestEngine::new(Arc::new(IngestSink::new(Arc::clone(&store))));
        for (slug, token, enabled) in [("notes", NOTES_TOKEN, true), ("off", OFF_TOKEN, false)] {
            let source = IngestSourceConfig {
                slug: slug.to_owned(),
                display_name: slug.to_owned(),
                domain: DomainTag::Notes,
                trust: TrustTaint::UntrustedExternal,
                enabled,
            };
            let token = WebhookTokenHash::from_plaintext(token).expect("token");
            let source = WebhookSourceConfig::new(source, WebhookPreset::GenericNote, token);
            webhooks
                .register_source(source.expect("source"))
                .expect("register");
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let state = AppState::new(
            Arc::clone(&store),
            Arc::new(router),
            Arc::new(devices.expect("devices")),
            AccessPolicy::new(API_TOKEN, addr).expect("token"),
        )
        .with_webhooks(webhooks);
        let state = hook(state);
        let home = FakeMcpServer::default();
        let config = McpServerConfig::new("home", DomainTag::SmartHome)
            .with_effect("read_lamp", EffectClass::ReadOnly);
        let host = state.mcp();
        host.register_local(config, Arc::new(home.clone()))
            .expect("home");
        assert_eq!(host.refresh_tools("home").await.expect("tools"), 2);

        let app = crate::app(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self {
            addr,
            http: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("client"),
            store,
            state,
            local,
            cloud,
            home,
            _dir: dir,
        }
    }

    /// Temporary data directory backing this test daemon's store.
    #[must_use]
    pub fn data_dir(&self) -> &std::path::Path {
        self._dir.path()
    }

    /// Registers the remote MCP server `web` (`public`) with the default fake tools.
    ///
    /// # Panics
    /// If it cannot be registered.
    pub async fn add_remote_server(&self) -> FakeMcpServer {
        let server = FakeMcpServer::default();
        let config = McpServerConfig::new("web", DomainTag::Public);
        let host = self.state.mcp();
        host.register_remote(config, Arc::new(FakeRemoteMcp(server.clone())))
            .expect("web");
        host.refresh_tools("web").await.expect("tools");
        server
    }

    /// A request to `/api/v1/<path>` without the token of the web app.
    pub fn anonymous(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("http://{}/api/v1/{path}", self.addr))
            .timeout(Duration::from_secs(20))
    }

    /// Sends an authenticated request. Returns the status and the body (as JSON, or as a JSON
    /// string when it is not JSON).
    ///
    /// # Panics
    /// If the request fails.
    pub async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.anonymous(method, path).bearer_auth(API_TOKEN);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        let text = response.text().await.expect("body");
        let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (status, body)
    }

    /// `GET`, which must answer `200`.
    ///
    /// # Panics
    /// If it does not.
    pub async fn get(&self, path: &str) -> Value {
        let (status, body) = self.call(Method::GET, path, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    /// `POST` with a JSON body.
    pub async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::POST, path, Some(body)).await
    }

    /// Presents `token` to the webhook source `slug`.
    ///
    /// # Panics
    /// If the request fails.
    pub async fn deliver(
        &self,
        slug: &str,
        token: Option<&str>,
        body: Vec<u8>,
    ) -> (StatusCode, HeaderMap, String) {
        let mut request = self.anonymous(Method::POST, &format!("ingest/{slug}"));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.body(body).send().await.expect("response");
        let (status, mut headers) = (response.status(), response.headers().clone());
        headers.remove(header::DATE.as_str());
        (status, headers, response.text().await.expect("body"))
    }

    /// Creates a thread. Returns its id.
    ///
    /// # Panics
    /// If it cannot be created.
    pub async fn new_thread(&self, title: &str) -> String {
        let (_, thread) = self.post("threads", json!({ "title": title })).await;
        thread["id"].as_str().expect("id").to_owned()
    }

    /// Sends a message in a new thread, about `notes`. Returns the events and the thread.
    ///
    /// # Panics
    /// If the chat request is refused or an event is not JSON.
    pub async fn chat(&self, message: &str, target: &str) -> (Vec<(String, Value)>, String) {
        let id = self.new_thread("Chat").await;
        // These turns are about the user's own things, which used to be the default; since
        // automatic classification (#12a) that is said explicitly.
        let body = json!({
            "thread_id": id,
            "message": message,
            "target": target,
            "domains": ["notes"],
        });
        let (events, _) = self.chat_body(body).await;
        (events, id)
    }

    /// Posts `body` to `/chat`, which must answer `200`. Returns the events and the raw stream.
    ///
    /// # Panics
    /// If the chat request is refused.
    pub async fn chat_body(&self, body: Value) -> (Vec<(String, Value)>, String) {
        let (status, stream) = self.post("chat", body).await;
        assert_eq!(status, StatusCode::OK, "{stream}");
        let text = stream.as_str().expect("stream").to_owned();
        (parse_sse(&text), text)
    }

    /// The contents of the messages of `thread`, oldest first.
    ///
    /// # Panics
    /// If they cannot be read.
    pub async fn messages(&self, thread: &str) -> Vec<String> {
        let messages = self.get(&format!("threads/{thread}/messages")).await;
        let messages = messages["messages"].as_array().expect("messages").clone();
        messages
            .iter()
            .map(|message| message["content"].as_str().expect("content").to_owned())
            .collect()
    }

    /// Lets the model ask for the lamp to be painted. Returns the approval it waits for.
    ///
    /// # Panics
    /// If no approval is asked for.
    pub async fn queue_call(&self, tool: &str) -> String {
        self.local.will_call(tool, &json!({ "color": "red" }));
        let (events, _) = self.chat("Paint the lamp red", "force_local").await;
        let waiting = events.iter().find(|(name, _)| name == "approval_required");
        let (_, data) = waiting.unwrap_or_else(|| panic!("{events:?}"));
        data["approval_id"].as_str().expect("id").to_owned()
    }

    /// Every raw capture in the store.
    ///
    /// # Panics
    /// If they cannot be read.
    pub async fn captures(&self) -> Vec<core_types::RawCapture> {
        self.store
            .list_raw_captures(&RawCaptureFilter::default())
            .await
            .expect("captures")
    }

    /// `(actor, outcome)` of the audit events of `event_type`, oldest first.
    ///
    /// # Panics
    /// If they cannot be read.
    pub async fn audit(&self, event_type: &str) -> Vec<(String, String)> {
        let filter = AuditFilter {
            event_type: Some(event_type.to_owned()),
            ..AuditFilter::default()
        };
        let mut events = self.store.query_audit_events(&filter).await.expect("audit");
        events.sort_by_key(|event| event.created_at);
        events.into_iter().map(|e| (e.actor, e.outcome)).collect()
    }
}
