//! Webhooks, schedules, tools and approvals over real HTTP, with a scripted model and mock MCP servers.

use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use axum::{extract::State, http::header, response::IntoResponse, routing::post, Router};
use core_api::{initial_policy, AccessPolicy, AppState, DeviceService, PairingConfig};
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
    AuditFilter, AuditStore, RawCaptureFilter, RawCaptureStore, SecretVaultStore, SqliteStore,
    StoreKey,
};
use core_types::{
    AppConfig, CloudCleared, DomainPolicy, DomainTag, PrivacyPolicy, PrivacyPreset, TrustTaint,
};
use reqwest::{header::HeaderMap, Method, RequestBuilder, StatusCode};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";
const NOTES_TOKEN: &str = "notes-token-0123456789-0123456789-01234567";
const OFF_TOKEN: &str = "off-token-0123456789-0123456789-0123456789";

/// Answers with one scripted `delta` after the other, and with plain text when they are used up.
#[derive(Clone, Default)]
struct Llm {
    script: Arc<Mutex<VecDeque<Value>>>,
    requests: Arc<Mutex<Vec<Value>>>,
}

impl Llm {
    async fn spawn(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let app = Router::new()
            .route("/v1/chat/completions", post(Self::complete))
            .with_state(self.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    }

    async fn complete(State(llm): State<Self>, body: String) -> impl IntoResponse {
        let body = serde_json::from_str(&body).expect("request");
        llm.requests.lock().expect("lock").push(body);
        let next = llm.script.lock().expect("lock").pop_front();
        let delta = next.unwrap_or_else(|| json!({ "content": "plain answer" }));
        let chunk = json!({ "choices": [{ "delta": delta }] });
        let sse = format!("data: {chunk}\n\ndata: [DONE]\n\n");
        ([(header::CONTENT_TYPE, "text/event-stream")], sse)
    }

    fn will_call(&self, tool: &str, arguments: &Value) {
        let call = json!({ "tool_calls": [{
            "index": 0,
            "id": "call-1",
            "function": { "name": tool, "arguments": arguments.to_string() },
        }] });
        self.script.lock().expect("lock").push_back(call);
    }

    fn requests(&self) -> Vec<Value> {
        self.requests.lock().expect("lock").clone()
    }
}

fn offered(request: &Value) -> Vec<&str> {
    let tools = request["tools"].as_array().into_iter().flatten();
    tools
        .map(|tool| tool["function"]["name"].as_str().expect("name"))
        .collect()
}

#[derive(Clone, Default)]
struct Server(Arc<Mutex<Vec<String>>>);

impl Server {
    fn tools() -> McpResult<Vec<ToolDescriptor>> {
        Ok(["read_lamp", "paint_lamp"]
            .map(|name| ToolDescriptor {
                name: name.to_owned(),
                description: "Does something with a lamp".to_owned(),
                input_schema: json!({ "type": "object" }),
            })
            .into())
    }

    fn answer(&self, call: &McpToolCall) -> McpResult<McpToolOutput> {
        let call = format!("{} {}", call.tool_name(), call.arguments_json());
        self.0.lock().expect("lock").push(call);
        Ok(McpToolOutput {
            content: vec![json!({ "type": "text", "text": "the lamp is green" })],
            structured_content: None,
            is_error: false,
        })
    }

    fn calls(&self) -> Vec<String> {
        self.0.lock().expect("lock").clone()
    }
}

#[async_trait]
impl LocalMcpTransport for Server {
    fn fingerprint(&self) -> String {
        "server".to_owned()
    }
    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Self::tools()
    }
    async fn call_tool(&self, call: &McpToolCall) -> McpResult<McpToolOutput> {
        self.answer(call)
    }
}

struct Remote(Server);

#[async_trait]
impl RemoteMcpTransport for Remote {
    fn fingerprint(&self) -> String {
        "remote".to_owned()
    }
    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Server::tools()
    }
    async fn call_tool(&self, call: CloudCleared<McpToolCall>) -> McpResult<McpToolOutput> {
        self.0.answer(call.payload())
    }
}

/// Has the local MCP server `home` (smart home) and the webhook sources `notes` and `off`.
struct Daemon {
    addr: SocketAddr,
    http: reqwest::Client,
    store: Arc<SqliteStore>,
    state: AppState,
    local: Llm,
    cloud: Llm,
    home: Server,
    _dir: TempDir,
}

impl Daemon {
    async fn start() -> Self {
        Self::with_policy(PrivacyPolicy::default()).await
    }

    async fn with_policy(policy: PrivacyPolicy) -> Self {
        Self::with_policy_and(policy, |state| state).await
    }

    /// Like [`Self::with_policy`], with `hook` applied to the state before the app is built.
    async fn with_policy_and(policy: PrivacyPolicy, hook: impl FnOnce(AppState) -> AppState) -> Self {
        Self::with_setup(policy, false, hook).await
    }

    /// Like [`Self::with_policy_and`]; with `text_only_cloud`, the cloud cannot use tools (like a
    /// subscription CLI) but still answers over HTTP.
    async fn with_setup(
        policy: PrivacyPolicy,
        text_only_cloud: bool,
        hook: impl FnOnce(AppState) -> AppState,
    ) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let key = StoreKey::from_bytes([7; 32]);
        let store = Arc::new(SqliteStore::open(dir.path().join("test.db"), key).expect("store"));
        let (local, cloud) = (Llm::default(), Llm::default());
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
            router = router.with_cloud_dispatcher(Arc::new(TextOnly(http)));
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
            AccessPolicy::new(TOKEN, addr).expect("token"),
        )
        .with_webhooks(webhooks);
        let state = hook(state);
        let home = Server::default();
        let config = McpServerConfig::new("home", DomainTag::SmartHome)
            .with_effect("read_lamp", EffectClass::ReadOnly);
        let host = state.mcp();
        host.register_local(config, Arc::new(home.clone()))
            .expect("home");
        assert_eq!(host.refresh_tools("home").await.expect("tools"), 2);

        let app = core_api::app(state.clone());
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

    async fn add_remote_server(&self) -> Server {
        let server = Server::default();
        let config = McpServerConfig::new("web", DomainTag::Public);
        let host = self.state.mcp();
        host.register_remote(config, Arc::new(Remote(server.clone())))
            .expect("web");
        host.refresh_tools("web").await.expect("tools");
        server
    }

    /// Without the token of the web app.
    fn anonymous(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("http://{}/api/v1/{path}", self.addr))
            .timeout(Duration::from_secs(20))
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.anonymous(method, path).bearer_auth(TOKEN);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        let text = response.text().await.expect("body");
        let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (status, body)
    }

    async fn get(&self, path: &str) -> Value {
        let (status, body) = self.call(Method::GET, path, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::POST, path, Some(body)).await
    }

    /// Presents `token` to the webhook source `slug`.
    async fn deliver(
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

    /// Sends a message in a new thread. Returns the events and the thread.
    async fn chat(&self, message: &str, target: &str) -> (Vec<(String, Value)>, String) {
        let (_, thread) = self.post("threads", json!({ "title": "Chat" })).await;
        let id = thread["id"].as_str().expect("id").to_owned();
        // These turns are about the user's own things, which used to be the default; since
        // automatic classification (#12a) that is said explicitly.
        let body = json!({
            "thread_id": id,
            "message": message,
            "target": target,
            "domains": ["notes"],
        });
        let (status, stream) = self.post("chat", body).await;
        assert_eq!(status, StatusCode::OK, "{stream}");
        let stream = stream.as_str().expect("stream");
        let events = stream
            .split("\n\n")
            .filter_map(|block| {
                let (event, data) = block.split_once('\n')?;
                let data = serde_json::from_str(data.strip_prefix("data: ")?);
                let event = event.strip_prefix("event: ")?;
                Some((event.to_owned(), data.expect("event data")))
            })
            .collect();
        (events, id)
    }

    async fn messages(&self, thread: &str) -> Vec<String> {
        let messages = self.get(&format!("threads/{thread}/messages")).await;
        let messages = messages["messages"].as_array().expect("messages").clone();
        messages
            .iter()
            .map(|message| message["content"].as_str().expect("content").to_owned())
            .collect()
    }

    /// Lets the model ask for the lamp to be painted. Returns the approval it waits for.
    async fn queue_call(&self, tool: &str) -> String {
        self.local.will_call(tool, &json!({ "color": "red" }));
        let (events, _) = self.chat("Paint the lamp red", "force_local").await;
        let waiting = events.iter().find(|(name, _)| name == "approval_required");
        let (_, data) = waiting.unwrap_or_else(|| panic!("{events:?}"));
        data["approval_id"].as_str().expect("id").to_owned()
    }

    async fn captures(&self) -> Vec<core_types::RawCapture> {
        self.store
            .list_raw_captures(&RawCaptureFilter::default())
            .await
            .expect("captures")
    }

    /// `(actor, outcome)`, oldest first.
    async fn audit(&self, event_type: &str) -> Vec<(String, String)> {
        let filter = AuditFilter {
            event_type: Some(event_type.to_owned()),
            ..AuditFilter::default()
        };
        let mut events = self.store.query_audit_events(&filter).await.expect("audit");
        events.sort_by_key(|event| event.created_at);
        events.into_iter().map(|e| (e.actor, e.outcome)).collect()
    }
}

fn note(len: usize) -> Vec<u8> {
    json!({ "title": "Shared", "text": "x".repeat(len) })
        .to_string()
        .into_bytes()
}

#[tokio::test]
async fn webhooks_accept_large_deliveries_with_the_token_of_their_source() {
    let daemon = Daemon::start().await;
    // More than the rest of the API accepts, without the web app's token or an `Origin`.
    let (status, _, body) = daemon
        .deliver("notes", Some(NOTES_TOKEN), note(400 * 1024))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let captures = daemon.captures().await;
    assert_eq!(captures.len(), 1);
    assert_eq!(captures[0].trust, TrustTaint::UntrustedExternal);
    assert_eq!(captures[0].domain, DomainTag::Notes);

    // Repeating a delivery is harmless.
    let (status, _, body) = daemon
        .deliver("notes", Some(NOTES_TOKEN), note(400 * 1024))
        .await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_str(&body).expect("JSON");
    assert_eq!(body["items_skipped_duplicate"], 1);
    assert_eq!(daemon.captures().await.len(), 1);

    let (status, ..) = daemon
        .deliver("notes", Some(NOTES_TOKEN), b"not json".to_vec())
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, ..) = daemon
        .deliver("notes", Some(NOTES_TOKEN), note(8 * 1024 * 1024))
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(daemon.captures().await.len(), 1);
}

#[tokio::test]
async fn webhook_refusals_do_not_tell_which_sources_exist() {
    let daemon = Daemon::start().await;
    let refused = daemon.deliver("notes", None, note(1)).await;
    assert_eq!(refused.0, StatusCode::UNAUTHORIZED);
    for (slug, token) in [
        ("notes", OFF_TOKEN),
        // The web app's token is not one for a source, and the other way round.
        ("notes", TOKEN),
        ("off", OFF_TOKEN),
        ("off", NOTES_TOKEN),
        ("unknown", NOTES_TOKEN),
        ("no%20such%ffslug", NOTES_TOKEN),
    ] {
        let answer = daemon.deliver(slug, Some(token), note(1)).await;
        assert_eq!(answer, refused, "{slug} {token}");
        // Invalid and oversized bodies make no difference either.
        let answer = daemon
            .deliver(slug, Some(token), b"not json".to_vec())
            .await;
        assert_eq!(answer, refused, "{slug} {token}");
    }
    assert!(daemon.captures().await.is_empty());

    let tasks = daemon
        .anonymous(Method::GET, "tasks")
        .bearer_auth(NOTES_TOKEN);
    let tasks = tasks.send().await.expect("response");
    assert_eq!(tasks.status(), StatusCode::UNAUTHORIZED);
    let rebound = daemon
        .anonymous(Method::POST, "ingest/notes")
        .bearer_auth(NOTES_TOKEN)
        .header("host", "evil.example")
        .body(note(1));
    let rebound = rebound.send().await.expect("response");
    assert_eq!(rebound.status(), StatusCode::FORBIDDEN);
}

/// The body of a stranger is not waited for.
#[tokio::test]
async fn webhook_tokens_are_checked_before_the_body_arrives() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let daemon = Daemon::start().await;
    let mut socket = tokio::net::TcpStream::connect(daemon.addr)
        .await
        .expect("connect");
    let head = format!(
        "POST /api/v1/ingest/notes HTTP/1.1\r\nhost: {}\r\nauthorization: Bearer {OFF_TOKEN}\r\n\
         content-length: 8000000\r\n\r\n",
        daemon.addr
    );
    socket.write_all(head.as_bytes()).await.expect("send");
    let mut answer = [0; 12];
    tokio::time::timeout(Duration::from_secs(10), socket.read_exact(&mut answer))
        .await
        .expect("answers without the body")
        .expect("read");
    assert_eq!(&answer, b"HTTP/1.1 401");
}

#[tokio::test]
async fn schedules_are_created_replaced_run_and_deleted() {
    let daemon = Daemon::start().await;
    let new = json!({
        "name": "Sweep",
        "trigger": { "kind": "interval", "every_secs": 3600 },
        "action": { "kind": "heartbeat_sweep" },
    });
    let (status, job) = daemon.post("schedules", new.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    let id = job["id"].as_str().expect("id").to_owned();
    assert_eq!(job["mutating_actions_require_approval"], true);
    assert_eq!(job["allow_cloud"], false);

    let mut due = new.clone();
    due["id"] = json!(id);
    due["name"] = json!("Sweep once");
    due["trigger"] = json!({ "kind": "once", "run_at": chrono::Utc::now() });
    let (status, replaced) = daemon.post("schedules", due).await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    assert_eq!(replaced["created_at"], job["created_at"]);
    let listed = daemon.get("schedules").await;
    assert_eq!(listed["schedules"].as_array().expect("list").len(), 1);
    assert_eq!(listed["schedules"][0]["name"], "Sweep once");

    let runs = format!("schedules/{id}/runs");
    assert_eq!(daemon.get(&runs).await["runs"], json!([]));
    let report = daemon.state.scheduler().tick_with_idle(false).await;
    assert_eq!(report.expect("tick").runs_recorded.len(), 1);
    let found = daemon.get(&runs).await;
    assert_eq!(found["runs"][0]["outcome"], "succeeded", "{found}");

    for (key, value) in [
        ("trigger", json!({ "kind": "interval", "every_secs": 1 })),
        (
            "trigger",
            json!({ "kind": "wall_clock", "hour": 25, "minute": 0, "weekdays": [], "timezone": "UTC" }),
        ),
        (
            "action",
            json!({ "kind": "custom_prompt", "prompt": " ", "domains": [] }),
        ),
        // Nothing may run a mutating tool unattended.
        ("mutating_actions_require_approval", json!(false)),
        ("name", json!("")),
    ] {
        let mut bad = new.clone();
        bad[key] = value;
        let (status, body) = daemon.post("schedules", bad).await;
        assert!(status.is_client_error(), "{key}: {status} {body}");
    }

    let path = format!("schedules/{id}");
    let (status, _) = daemon.call(Method::DELETE, &path, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = daemon.call(Method::DELETE, &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = daemon.call(Method::GET, &runs, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(daemon.get("schedules").await["schedules"], json!([]));
    let by_user = |outcome: &str| ("local-user".to_owned(), outcome.to_owned());
    let expected = ["created", "updated", "deleted"].map(by_user);
    assert_eq!(daemon.audit("schedule").await, expected);
}

#[tokio::test]
async fn a_mutating_tool_runs_once_and_only_after_approval() {
    let daemon = Daemon::start().await;
    let tools = daemon.get("mcp/tools").await;
    let effect = |name: &str| {
        let tools = tools["tools"].as_array().expect("tools");
        let tool = tools.iter().find(|tool| tool["name"] == name);
        tool.expect("tool")["effect"].clone()
    };
    assert_eq!(effect("read_lamp"), "read_only");
    // Nobody has classified this one.
    assert_eq!(effect("paint_lamp"), "mutating");

    let id = daemon.queue_call("home__paint_lamp").await;
    let listed = daemon.get("approvals?status=pending").await;
    assert_eq!(listed["approvals"][0]["id"], json!(id));
    let shown = listed["approvals"][0]["human_diff"].as_str().expect("text");
    assert!(shown.contains("red"), "{shown}");

    let (decide, execute) = (
        format!("approvals/{id}/decide"),
        format!("approvals/{id}/execute"),
    );
    let (status, body) = daemon.call(Method::POST, &execute, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(daemon.home.calls().is_empty());

    for bad in ["executed", "pending", "yes"] {
        let (status, _) = daemon.post(&decide, json!({ "decision": bad })).await;
        assert!(status.is_client_error());
    }
    let (status, body) = daemon
        .post(&decide, json!({ "decision": "approved" }))
        .await;
    assert_eq!(
        (status, &body["status"]),
        (StatusCode::OK, &json!("approved"))
    );
    // Deciding is not executing, and is final.
    assert!(daemon.home.calls().is_empty());
    let (status, _) = daemon
        .post(&decide, json!({ "decision": "rejected" }))
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // At the same time, as with an impatient double tap.
    let (first, second) = tokio::join!(
        daemon.call(Method::POST, &execute, None),
        daemon.call(Method::POST, &execute, None)
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    let done = if first.0 == StatusCode::OK {
        first.1
    } else {
        second.1
    };
    assert_eq!(done["text"], "the lamp is green");
    assert_eq!(done["trust"], "untrusted_external");
    let (status, _) = daemon.call(Method::POST, &execute, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(daemon.home.calls(), [r#"paint_lamp {"color":"red"}"#]);
    let listed = daemon.get("approvals").await;
    assert_eq!(listed["approvals"][0]["status"], "executed");

    let audit = daemon.audit("approval").await;
    assert!(audit.iter().all(|(actor, _)| actor == "local-user"));
    let count = |outcome: &str| audit.iter().filter(|(_, o)| o == outcome).count();
    assert_eq!((count("approved"), count("executed")), (1, 1));
    assert_eq!(count("refused"), 3);
}

#[tokio::test]
async fn rejected_and_unknown_approvals_do_not_run() {
    let daemon = Daemon::start().await;
    let id = daemon.queue_call("home__paint_lamp").await;
    let decision = json!({ "decision": "rejected" });
    let (status, _) = daemon
        .post(&format!("approvals/{id}/decide"), decision.clone())
        .await;
    assert_eq!(status, StatusCode::OK);
    let execute = format!("approvals/{id}/execute");
    let (status, _) = daemon.call(Method::POST, &execute, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let unknown = Uuid::new_v4();
    let (status, _) = daemon
        .post(&format!("approvals/{unknown}/decide"), decision)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let execute = format!("approvals/{unknown}/execute");
    let (status, _) = daemon.call(Method::POST, &execute, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(daemon.home.calls().is_empty());
}

/// An approval says that the call is right, not that its data may leave the machine.
#[tokio::test]
async fn approved_calls_to_cloud_services_still_need_consent() {
    let daemon = Daemon::start().await;
    let web = daemon.add_remote_server().await;
    let id = daemon.queue_call("web__paint_lamp").await;
    let (_, body) = daemon
        .post(
            &format!("approvals/{id}/decide"),
            json!({ "decision": "approved" }),
        )
        .await;
    assert_eq!(body["domains"], json!(["notes"]));

    let execute = format!("approvals/{id}/execute");
    let (status, question) = daemon.call(Method::POST, &execute, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(question["error"]["code"], "consent_required", "{question}");
    let with = |token: &Value| json!({ "consent_token": token });
    let (status, _) = daemon.post(&execute, with(&json!("invented"))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = daemon.post(&execute, json!({ "consent_grant": {} })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(web.calls().is_empty());

    // Consent does not outweigh a policy that was tightened in the meantime.
    let policy = daemon.get("privacy/policy").await;
    let (status, _) = daemon
        .call(Method::POST, "privacy/strict-local", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let token = &question["consent_token"];
    let (status, body) = daemon.post(&execute, with(token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(web.calls().is_empty());
    let (status, _) = daemon
        .call(Method::PUT, "privacy/policy", Some(policy))
        .await;
    assert_eq!(status, StatusCode::OK);

    let (_, question) = daemon.call(Method::POST, &execute, None).await;
    let token = &question["consent_token"];
    let (status, body) = daemon.post(&execute, with(token)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(web.calls().len(), 1);
    let (status, _) = daemon.post(&execute, with(token)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(web.calls().len(), 1);
}

#[tokio::test]
async fn results_of_reading_tools_go_to_the_local_model_only() {
    let daemon = Daemon::start().await;
    daemon.local.will_call("home__read_lamp", &json!({}));
    let (events, thread) = daemon.chat("Read the lamp", "force_local").await;
    let names: Vec<_> = events.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["start", "start", "delta", "done"]);
    assert_eq!(daemon.home.calls(), ["read_lamp {}"]);

    let requests = daemon.local.requests();
    assert_eq!(requests.len(), 2);
    assert!(offered(&requests[0]).contains(&"home__read_lamp"));
    assert!(offered(&requests[1]).is_empty());
    assert!(requests[1].to_string().contains("the lamp is green"));
    assert!(daemon.cloud.requests().is_empty());
    // The question is stored once, and the thread now carries what the tool returned. Issue #50:
    // the answer ends with the breadcrumb of the call that ran.
    assert_eq!(
        daemon.messages(&thread).await,
        ["Read the lamp", "plain answer\n\n[Action run: home__read_lamp()]"]
    );
    assert_eq!(events[1].1["domains"], json!(["notes", "smart_home"]));
    assert_eq!(events[1].1["trust"], "untrusted_external");
}

#[tokio::test]
async fn cloud_models_see_only_tools_of_open_domains_and_cannot_invent_others() {
    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Notes, DomainPolicy::CloudAllowed);
    policy.set_policy(DomainTag::SmartHome, DomainPolicy::AskBeforeCloud);
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    let daemon = Daemon::with_policy(policy).await;
    let web = daemon.add_remote_server().await;

    daemon.cloud.will_call("home__read_lamp", &json!({}));
    let (events, _) = daemon.chat("Read the lamp", "force_cloud").await;
    assert_eq!(events[0].1["backend"], "cloud", "{events:?}");
    let requests = daemon.cloud.requests();
    assert_eq!(requests.len(), 1);
    let tools = offered(&requests[0]);
    assert!(!tools.is_empty());
    assert!(
        tools.iter().all(|name| name.starts_with("web__")),
        "{tools:?}"
    );
    assert!(daemon.home.calls().is_empty() && web.calls().is_empty());
}

/// Nobody is there when a job runs, so it can only propose. What it proposes has to be executable.
#[tokio::test]
async fn jobs_queue_mutating_calls_that_can_be_approved_and_executed() {
    let daemon = Daemon::start().await;
    let color = json!({ "color": "red" });
    daemon.local.will_call("home__paint_lamp", &color);
    let job = json!({
        "name": "Paint",
        "trigger": { "kind": "once", "run_at": chrono::Utc::now() },
        "action": { "kind": "custom_prompt", "prompt": "Paint the lamp", "domains": ["notes"] },
    });
    let (status, job) = daemon.post("schedules", job).await;
    assert_eq!(status, StatusCode::CREATED, "{job}");
    let report = daemon.state.scheduler().tick_with_idle(false).await;
    let runs = report.expect("tick").runs_recorded;
    assert_eq!(runs[0].approval_ids.len(), 1, "{runs:?}");
    assert!(daemon.home.calls().is_empty());
    assert!(daemon.cloud.requests().is_empty());

    let id = runs[0].approval_ids[0];
    let (status, _) = daemon
        .post(
            &format!("approvals/{id}/decide"),
            json!({ "decision": "approved" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let execute = format!("approvals/{id}/execute");
    let (status, body) = daemon.call(Method::POST, &execute, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(daemon.home.calls(), [r#"paint_lamp {"color":"red"}"#]);
}

#[tokio::test]
async fn a_preset_in_the_file_tightens_a_saved_policy_but_never_loosens_it() {
    let dir = TempDir::new().expect("tempdir");
    let key = StoreKey::from_bytes([7; 32]);
    let store = SqliteStore::open(dir.path().join("test.db"), key).expect("store");
    let config = |preset| AppConfig {
        preset: Some(preset),
        privacy: PrivacyPolicy::from_preset(preset),
        ..AppConfig::default()
    };
    let open = config(PrivacyPreset::OpenDefault);
    let strict = config(PrivacyPreset::StrictLocal);

    // Nothing is saved yet.
    let policy = initial_policy(&store, &open, false).await.expect("policy");
    assert_eq!(policy, open.privacy);

    let mut saved = PrivacyPolicy::from_preset(PrivacyPreset::BalancedAsk);
    saved.set_policy(DomainTag::Public, DomainPolicy::LocalOnly);
    let json = serde_json::to_vec(&saved).expect("JSON");
    store
        .put_secret("privacy_policy", &json)
        .await
        .expect("save");
    let policy = initial_policy(&store, &open, false).await.expect("policy");
    assert_eq!(policy, saved);

    let policy = initial_policy(&store, &strict, false).await.expect("policy");
    assert_eq!(policy, saved.tightened_to_strict_local());
    assert_ne!(policy, saved);
    // Public stays closed, although the preset would ask.
    assert_eq!(
        policy.policy_for(DomainTag::Public),
        DomainPolicy::LocalOnly
    );
    // For good, and recorded once.
    let again = initial_policy(&store, &strict, false).await.expect("policy");
    assert_eq!(again, policy);
    let after = initial_policy(&store, &open, false).await.expect("policy");
    assert_eq!(after, policy);
    let events = store
        .query_audit_events(&AuditFilter::default())
        .await
        .expect("audit");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor, "config-file");
}

/// B1 (Carbon, ADR-014): a policy pinned in the file wins at startup over a saved one, and a
/// strict-local latch under the same file policy survives restarts until the file changes.
#[tokio::test]
async fn a_pinned_policy_in_the_file_wins_but_keeps_the_strict_latch() {
    let dir = TempDir::new().expect("tempdir");
    let key = StoreKey::from_bytes([7; 32]);
    let store = SqliteStore::open(dir.path().join("test.db"), key).expect("store");
    let config = |preset| AppConfig {
        preset: Some(preset),
        privacy: PrivacyPolicy::from_preset(preset),
        ..AppConfig::default()
    };
    let balanced = config(PrivacyPreset::BalancedAsk);
    let open = config(PrivacyPreset::OpenDefault);

    let saved = PrivacyPolicy::from_preset(PrivacyPreset::OpenDefault);
    store
        .put_secret("privacy_policy", &serde_json::to_vec(&saved).expect("JSON"))
        .await
        .expect("save");
    let policy = initial_policy(&store, &balanced, true).await.expect("policy");
    assert_eq!(policy, balanced.privacy);

    store
        .put_secret(
            core_api::STRICT_LATCH_KEY,
            &serde_json::to_vec(&balanced.privacy).expect("JSON"),
        )
        .await
        .expect("latch");
    let latched = initial_policy(&store, &balanced, true).await.expect("policy");
    assert_eq!(latched, balanced.privacy.tightened_to_strict_local());
    let again = initial_policy(&store, &balanced, true).await.expect("policy");
    assert_eq!(again, latched);

    // The owner edits the file: the latch is gone, the file applies.
    let policy = initial_policy(&store, &open, true).await.expect("policy");
    assert_eq!(policy, open.privacy);
    assert!(store
        .get_secret(core_api::STRICT_LATCH_KEY)
        .await
        .expect("vault")
        .is_none());
}

/// The policy can get stricter while the user decides. What was offered before no longer counts.
#[tokio::test]
async fn tools_are_offered_again_under_the_policy_in_force_when_consent_is_given() {
    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Notes, DomainPolicy::AskBeforeCloud);
    policy.set_policy(DomainTag::SmartHome, DomainPolicy::CloudAllowed);
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    let daemon = Daemon::with_policy(policy.clone()).await;
    let _web = daemon.add_remote_server().await;

    let (_, thread) = daemon.post("threads", json!({ "title": "Chat" })).await;
    let body = json!({
        "thread_id": thread["id"],
        "message": "Read the lamp",
        "target": "force_cloud",
        "domains": ["notes"],
    });
    let (status, stream) = daemon.post("chat", body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{stream}");
    let stream = stream.as_str().expect("stream");
    let data = stream
        .split("\n\n")
        .find(|block| block.starts_with("event: consent_required"))
        .and_then(|block| block.split_once("data: "))
        .unwrap_or_else(|| panic!("{stream}"))
        .1;
    let question: Value = serde_json::from_str(data).expect("event data");
    assert!(daemon.cloud.requests().is_empty());

    policy.set_policy(DomainTag::SmartHome, DomainPolicy::LocalOnly);
    let policy = serde_json::to_value(&policy).expect("JSON");
    let (status, _) = daemon.call(Method::PUT, "privacy/policy", Some(policy)).await;
    assert_eq!(status, StatusCode::OK);

    let mut body = body;
    body["consent_token"] = question["consent_token"].clone();
    let (status, stream) = daemon.post("chat", body).await;
    assert_eq!(status, StatusCode::OK, "{stream}");
    let requests = daemon.cloud.requests();
    assert_eq!(requests.len(), 1, "{stream}");
    let tools = offered(&requests[0]);
    assert!(!tools.is_empty(), "{stream}");
    assert!(
        tools.iter().all(|name| name.starts_with("web__")),
        "{tools:?}"
    );
}

#[tokio::test]
async fn dogfood_read_and_insight_acknowledge_endpoints_work_and_enforce_bounds() {
    use chrono::Utc;
    use core_store::{
        InsightStore, LedgerStore, SyncCursor, SyncCursorStore, TimeSeriesStore,
    };
    use core_types::{HealthMetric, InsightSeverity, LedgerTransaction, ProactiveInsight};

    let daemon = Daemon::start().await;
    let now = Utc::now();

    // 1. Sync cursor status returns metadata only — never raw/encrypted cursor blobs.
    daemon
        .store
        .upsert_sync_cursor(&SyncCursor {
            source_slug: "cal-personal".to_owned(),
            cursor: r#"{"etag":"SUPER_SECRET_ETAG_TOKEN_999"}"#.to_owned(),
            last_synced_at: now,
            updated_at: now,
        })
        .await
        .expect("upsert cursor");

    let (status, body) = daemon.call(Method::GET, "connectors/status", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let raw_json = body.to_string();
    assert!(!raw_json.contains("SUPER_SECRET_ETAG_TOKEN_999"), "{raw_json}");
    let connectors = body["connectors"].as_array().expect("connectors array");
    assert_eq!(connectors.len(), 1);
    assert_eq!(connectors[0]["source_slug"], "cal-personal");
    assert!(connectors[0]["last_synced_at"].is_string());
    assert!(connectors[0]["updated_at"].is_string());
    assert!(connectors[0].get("cursor").is_none());

    // 2. Insight acknowledge marks acknowledged, writes metadata-only audit event, and 404s on repeat/missing.
    let insight_id = Uuid::new_v4();
    daemon
        .store
        .insert_insight(&ProactiveInsight {
            id: insight_id,
            title: "SENSITIVE_INSIGHT_TITLE".to_owned(),
            body: "SENSITIVE_INSIGHT_BODY".to_owned(),
            redacted_summary: "Calendar notice".to_owned(),
            domain: DomainTag::Calendar,
            trust: TrustTaint::UntrustedExternal,
            severity: InsightSeverity::Info,
            fingerprint: format!("fp-{insight_id}"),
            acknowledged: false,
            created_at: now,
            snoozed_until: None,
            task_id: None,
        })
        .await
        .expect("insert insight");

    let (status, body) = daemon
        .post(&format!("insights/{insight_id}/acknowledge"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], insight_id.to_string());
    assert_eq!(body["acknowledged"], true);

    // Repeat acknowledge on same insight is idempotent (200 OK, no duplicate audit event).
    let (status, body) = daemon
        .post(&format!("insights/{insight_id}/acknowledge"), json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], insight_id.to_string());
    assert_eq!(body["acknowledged"], true);

    // Missing insight ID returns 404.
    let (status, _) = daemon
        .post(&format!("insights/{}/acknowledge", Uuid::new_v4()), json!({}))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // `/pulse` returns only unacknowledged insights (the acknowledged insight is excluded).
    let (status, pulse_body) = daemon.call(Method::GET, "pulse", None).await;
    assert_eq!(status, StatusCode::OK, "{pulse_body}");
    let pulse_insights = pulse_body["insights"].as_array().expect("pulse insights");
    assert!(
        pulse_insights
            .iter()
            .all(|i| i["id"] != insight_id.to_string()),
        "acknowledged insight must not appear in /pulse"
    );

    // Metadata-only audit event recorded (never contains insight title/body).
    let events = daemon
        .store
        .query_audit_events(&AuditFilter {
            event_type: Some("insight_acknowledged".to_owned()),
            ..AuditFilter::default()
        })
        .await
        .expect("audit");
    assert_eq!(events.len(), 1);
    assert!(events[0].detail_json.contains(&insight_id.to_string()));
    assert!(!events[0].detail_json.contains("SENSITIVE_INSIGHT_TITLE"));
    assert!(!events[0].detail_json.contains("SENSITIVE_INSIGHT_BODY"));

    // 3. Finance transactions: bounded <= 200, filterable, rejects unknown query fields.
    for i in 0..205 {
        daemon
            .store
            .insert_transaction(&LedgerTransaction {
                id: Uuid::new_v4(),
                account: if i % 2 == 0 { "checking" } else { "savings" }.to_owned(),
                merchant: format!("Coffee Shop {i}"),
                amount_cents: -450,
                currency: "USD".to_owned(),
                category: Some("dining".to_owned()),
                memo: None,
                transacted_at: now,
                domain: DomainTag::Finance,
                trust: TrustTaint::UntrustedExternal,
            })
            .await
            .expect("insert tx");
    }

    let (status, body) = daemon
        .call(Method::GET, "finance/transactions?limit=500", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let txs = body["transactions"].as_array().expect("transactions");
    assert_eq!(txs.len(), 200, "limit must be capped at 200");

    let (status, body) = daemon
        .call(
            Method::GET,
            "finance/transactions?account=checking&limit=5",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let txs = body["transactions"].as_array().expect("transactions");
    assert_eq!(txs.len(), 5);
    assert!(txs.iter().all(|t| t["account"] == "checking"));

    let (status, _) = daemon
        .call(Method::GET, "finance/transactions?unknown_field=1", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 4. Health metrics: bounded <= 200, filterable, rejects unknown query fields.
    for i in 0..205 {
        daemon
            .store
            .insert_health_metric(&HealthMetric {
                id: Uuid::new_v4(),
                metric_type: if i % 2 == 0 { "steps" } else { "hrv" }.to_owned(),
                value: 100.0 + i as f64,
                unit: "count".to_owned(),
                recorded_at: now,
                source: "watch".to_owned(),
                domain: DomainTag::Health,
                trust: TrustTaint::UntrustedExternal,
            })
            .await
            .expect("insert metric");
    }

    let (status, body) = daemon
        .call(Method::GET, "health/metrics?limit=999", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let metrics = body["metrics"].as_array().expect("metrics");
    assert_eq!(metrics.len(), 200, "limit must be capped at 200");

    let (status, body) = daemon
        .call(Method::GET, "health/metrics?metric_type=steps&limit=3", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let metrics = body["metrics"].as_array().expect("metrics");
    assert_eq!(metrics.len(), 3);
    assert!(metrics.iter().all(|m| m["metric_type"] == "steps"));

    let (status, _) = daemon
        .call(Method::GET, "health/metrics?bogus=true", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Issue #39a: web image search without the internet. Records every request.
#[derive(Default)]
struct FakeImages(Mutex<Vec<String>>);

fn test_jpeg() -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08, 0x01, 0xE0, 0x02, 0x80];
    out.extend([3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1, 0xFF, 0xD9]);
    out
}

#[async_trait]
impl core_api::WebImagesNet for FakeImages {
    async fn search_json(
        &self,
        url: &url::Url,
        _: &[(&'static str, zeroize::Zeroizing<String>)],
    ) -> Result<Value, core_api::WebImageError> {
        self.0.lock().expect("lock").push(format!("search {url}"));
        let pages: Vec<Value> = (0..3)
            .map(|i| json!({
                "index": i,
                "title": format!("File:Nudibranch_{i}.jpg"),
                "imageinfo": [{
                    "thumburl": format!("https://upload.wikimedia.org/thumb/{i}.jpg"),
                    "descriptionurl": format!("https://commons.wikimedia.org/wiki/File:Nudibranch_{i}.jpg"),
                }]
            }))
            .collect();
        Ok(json!({ "query": { "pages": pages } }))
    }

    async fn fetch_image(&self, url: &url::Url) -> Result<zeroize::Zeroizing<Vec<u8>>, core_api::WebImageError> {
        self.0.lock().expect("lock").push(format!("fetch {url}"));
        Ok(zeroize::Zeroizing::new(test_jpeg()))
    }
}

impl Daemon {
    async fn chat_body(&self, body: Value) -> (Vec<(String, Value)>, String) {
        let (status, stream) = self.post("chat", body).await;
        assert_eq!(status, StatusCode::OK, "{stream}");
        let text = stream.as_str().expect("stream").to_owned();
        let events = text
            .split("\n\n")
            .filter_map(|block| {
                let (event, data) = block.split_once('\n')?;
                let data = serde_json::from_str(data.strip_prefix("data: ")?);
                let event = event.strip_prefix("event: ")?;
                Some((event.to_owned(), data.expect("event data")))
            })
            .collect();
        (events, text)
    }
}

/// Issue #39a, end to end: a local model calls `web__search_images`; the turn shows a
/// `web_images` card whose images load same-origin by opaque id (no third-party URL reaches the
/// client), and the card is stored with the answer. A turn that carries `finance` sends nothing.
#[tokio::test]
async fn a_web_image_search_shows_a_same_origin_card_and_local_only_turns_send_nothing() {
    let net = Arc::new(FakeImages::default());
    let hooked = Arc::clone(&net);
    let daemon = Daemon::with_policy_and(PrivacyPolicy::default(), move |state| {
        state.with_web_images_net(hooked)
    })
    .await;
    core_api::start_web_tools(&daemon.state).await;

    daemon.local.will_call("web__search_images", &json!({ "query": "nudibranchs" }));
    let (_, thread) = daemon.post("threads", json!({ "title": "Sea" })).await;
    let id = thread["id"].as_str().expect("id").to_owned();
    let body = json!({ "thread_id": id, "message": "Show me photos of nudibranchs", "target": "force_local" });
    let (events, raw) = daemon.chat_body(body).await;
    let names: Vec<&str> = events.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["start", "cards", "start", "delta", "done"], "{events:?}");
    assert!(offered(&daemon.local.requests()[0]).contains(&"web__search_images"));
    assert!(!raw.contains("upload.wikimedia.org"), "{raw}");
    let cards = &events[1].1;
    assert_eq!(cards["schema"], "card.v1");
    let card = &cards["cards"][0];
    assert_eq!(card["domain"], "public");
    assert_eq!(card["sync"]["state"], "live_web");
    assert_eq!(card["card"]["kind"], "web_images");
    let items = card["card"]["items"].as_array().expect("items");
    assert_eq!(items.len(), 3);
    // The model's follow-up saw titles, never the opaque ids.
    let follow_up = daemon.local.requests()[1].to_string();
    assert!(follow_up.contains("Nudibranch 0"), "{follow_up}");
    let image_id = items[0]["id"].as_str().expect("id");
    assert!(!follow_up.contains(image_id), "{follow_up}");

    let response = daemon
        .anonymous(Method::GET, &format!("media/image/{image_id}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .expect("image");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "image/jpeg");
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "private, no-store");
    assert_eq!(response.bytes().await.expect("bytes").as_ref(), test_jpeg().as_slice());

    let stored = daemon.get(&format!("threads/{id}/messages")).await;
    let last = stored["messages"].as_array().expect("messages").last().expect("answer").clone();
    assert_eq!(last["cards"][0]["card"]["kind"], "web_images", "{last}");

    // Deleting the thread wipes its images.
    let (status, _) = daemon.call(Method::DELETE, &format!("threads/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let gone = daemon
        .anonymous(Method::GET, &format!("media/image/{image_id}"))
        .bearer_auth(TOKEN)
        .send()
        .await
        .expect("image");
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);

    // A turn about money: the call is refused by the gate and nothing goes out.
    let before = net.0.lock().expect("lock").len();
    daemon.local.will_call("web__search_images", &json!({ "query": "nudibranchs" }));
    let (_, thread) = daemon.post("threads", json!({ "title": "Money" })).await;
    let id = thread["id"].as_str().expect("id").to_owned();
    let body = json!({
        "thread_id": id,
        "message": "Show me photos of nudibranchs",
        "target": "force_local",
        "domains": ["finance"],
    });
    let (events, raw) = daemon.chat_body(body).await;
    assert!(!raw.contains("web_images"), "{events:?}");
    assert!(raw.contains("Paused by your Privacy settings"), "{raw}");
    assert_eq!(net.0.lock().expect("lock").len(), before);
}

/// The HTTP cloud of the tests, presented as one that cannot use tools (like a subscription CLI).
struct TextOnly(HttpCloudDispatcher);

#[async_trait]
impl CloudDispatcher for TextOnly {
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

/// Issue #39a review SF1: on `auto` with a cloud that cannot use tools, an explicit request for
/// images of a public topic is pre-hydrated even though the search tool was offered, and the
/// turn then goes to that cloud with the card (the tool is not offered again).
#[tokio::test]
async fn a_text_only_cloud_on_auto_gets_a_pre_hydrated_web_images_card() {
    let net = Arc::new(FakeImages::default());
    let hooked = Arc::clone(&net);
    let daemon = Daemon::with_setup(PrivacyPolicy::default(), true, move |state| {
        state.with_web_images_net(hooked)
    })
    .await;
    core_api::start_web_tools(&daemon.state).await;

    let (_, thread) = daemon.post("threads", json!({ "title": "Sea" })).await;
    let id = thread["id"].as_str().expect("id").to_owned();
    let body = json!({ "thread_id": id, "message": "Show me photos of nudibranchs", "target": "auto" });
    let (events, raw) = daemon.chat_body(body).await;
    let cards = events
        .iter()
        .find(|(name, _)| name == "cards")
        .unwrap_or_else(|| panic!("no cards: {raw}"));
    assert_eq!(cards.1["cards"][0]["card"]["kind"], "web_images", "{raw}");
    assert!(daemon.local.requests().is_empty(), "the turn stayed local: {raw}");
    let asked = daemon.cloud.requests();
    assert_eq!(asked.len(), 1, "{raw}");
    let prompt = asked[0].to_string();
    assert!(prompt.contains("Nudibranch 0"), "{prompt}");
    assert!(offered(&asked[0]).is_empty(), "{prompt}");
    assert!(!prompt.contains("upload.wikimedia.org"), "{prompt}");
    assert!(net.0.lock().expect("lock").iter().any(|hit| hit.starts_with("search ")));
}

/// Issue #43 (live dogfooding on a subscription CLI): "Show me images from the web" on `auto`
/// must go to the text-only cloud with the pre-hydrated card, not to the local model
/// (`cloud_backend_cannot_use_tools`) because a tool was still on the turn. With Spotify connected,
/// "from" in the request matched `spotify__play` ("… plays a track from the recent listening
/// history"), so stripping only `web__search_images` was not enough.
#[tokio::test]
async fn a_text_only_cloud_on_auto_answers_a_public_web_image_request_from_the_cloud() {
    for message in [
        "Show me images from the web",
        "Show me images of the Golden Gate Bridge from the web",
    ] {
        let net = Arc::new(FakeImages::default());
        let hooked = Arc::clone(&net);
        let daemon = Daemon::with_setup(PrivacyPolicy::default(), true, move |state| {
            state.with_web_images_net(hooked)
        })
        .await;
        core_api::start_web_tools(&daemon.state).await;
        // The built-in tools a real daemon has too: their descriptions match words of the request.
        core_api::start_personal_tools(&daemon.state).await;
        daemon
            .state
            .mcp()
            .register_local(
                McpServerConfig::new("media", DomainTag::Media)
                    .with_effect("play", EffectClass::LowRiskLocal)
                    .with_keywords(["music", "play", "song"]),
                Arc::new(Player),
            )
            .expect("media");
        daemon.state.mcp().refresh_tools("media").await.expect("tools");

        let (_, thread) = daemon.post("threads", json!({ "title": "Web" })).await;
        let id = thread["id"].as_str().expect("id").to_owned();
        let body = json!({ "thread_id": id, "message": message, "target": "auto" });
        let (events, raw) = daemon.chat_body(body).await;
        let local = daemon.local.requests();
        let stayed: Vec<Vec<&str>> = local.iter().map(offered).collect();
        assert!(local.is_empty(), "{message}: the turn stayed local with {stayed:?}: {raw}");
        let cards = events
            .iter()
            .find(|(name, _)| name == "cards")
            .unwrap_or_else(|| panic!("{message}: no cards: {raw}"));
        assert_eq!(cards.1["cards"][0]["card"]["kind"], "web_images", "{message}: {raw}");
        let asked = daemon.cloud.requests();
        assert_eq!(asked.len(), 1, "{message}: {raw}");
        assert!(offered(&asked[0]).is_empty(), "{message}: {}", asked[0]);
        let start = events
            .iter()
            .find(|(name, _)| name == "start")
            .unwrap_or_else(|| panic!("{message}: no start: {raw}"));
        assert_eq!(start.1["backend"], "cloud", "{message}: {raw}");
    }
}

/// A music tool whose description, like Spotify's, has everyday words in it.
struct Player;

#[async_trait]
impl LocalMcpTransport for Player {
    fn fingerprint(&self) -> String {
        "player".to_owned()
    }
    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Ok(vec![ToolDescriptor {
            name: "play".to_owned(),
            description: "Play a song, or a track from the recent listening history.".to_owned(),
            input_schema: json!({ "type": "object" }),
        }])
    }
    async fn call_tool(&self, _call: &McpToolCall) -> McpResult<McpToolOutput> {
        panic!("never called");
    }
}

/// Sends `message` with `domains` on `auto` in a new thread. Returns the events and the thread.
async fn chat_auto(daemon: &Daemon, message: &str, domains: &[&str]) -> (Vec<(String, Value)>, String) {
    let (_, thread) = daemon.post("threads", json!({ "title": "Chat" })).await;
    let id = thread["id"].as_str().expect("id").to_owned();
    let body = json!({ "thread_id": id, "message": message, "target": "auto", "domains": domains });
    let (status, stream) = daemon.post("chat", body).await;
    assert_eq!(status, StatusCode::OK, "{stream}");
    let events = stream
        .as_str()
        .expect("stream")
        .split("\n\n")
        .filter_map(|block| {
            let (event, data) = block.split_once('\n')?;
            let data = serde_json::from_str(data.strip_prefix("data: ")?).ok()?;
            Some((event.strip_prefix("event: ")?.to_owned(), data))
        })
        .collect();
    (events, id)
}

/// Issue #48, end to end: with a tool-capable cloud API configured, a `smart_home` turn on `auto`
/// is answered by the local model **with** the local `home` tools (it used to get none), runs the
/// call, and sends nothing to the cloud. A turn that goes to the cloud is offered no `home` tool.
/// Fails without the fix: the local request offers no tool and the lamp is never painted.
#[tokio::test]
async fn a_local_only_turn_keeps_its_local_tools_when_a_cloud_api_is_configured() {
    let mut policy = PrivacyPolicy::default();
    policy.set_policy(DomainTag::Public, DomainPolicy::CloudAllowed);
    let daemon = Daemon::with_policy(policy).await;
    let web = daemon.add_remote_server().await;

    daemon.local.will_call("home__read_lamp", &json!({}));
    let (events, _) = chat_auto(&daemon, "Read the lamp", &["smart_home"]).await;
    assert_eq!(events[0].1["backend"], "local", "{events:?}");
    let requests = daemon.local.requests();
    assert!(offered(&requests[0]).contains(&"home__read_lamp"), "{:?}", offered(&requests[0]));
    assert_eq!(daemon.home.calls(), ["read_lamp {}"]);
    assert!(daemon.cloud.requests().is_empty());

    // A public turn may leave: the cloud model gets the `web` tools only, never `home`'s.
    let (events, _) = chat_auto(&daemon, "Read the lamp", &["public"]).await;
    assert_eq!(events[0].1["backend"], "cloud", "{events:?}");
    let requests = daemon.cloud.requests();
    assert_eq!(requests.len(), 1);
    let tools = offered(&requests[0]);
    assert!(!tools.is_empty());
    assert!(tools.iter().all(|name| name.starts_with("web__")), "{tools:?}");
    assert!(web.calls().is_empty());
}

/// Issue #48, end to end: the local model promises the change in prose; the daemon never streams,
/// stores or speaks that promise, retries once with `tool_choice: "required"`, and runs the call.
#[tokio::test]
async fn a_promised_action_is_retried_and_then_carried_out() {
    let daemon = Daemon::start().await;
    daemon
        .local
        .script
        .lock()
        .expect("lock")
        .push_back(json!({ "content": "Sure! I'll paint the lamp red." }));
    daemon.local.will_call("home__read_lamp", &json!({}));
    let (events, thread) = daemon.chat("Paint the lamp red", "force_local").await;
    let deltas: String = events
        .iter()
        .filter(|(name, _)| name == "delta")
        .map(|(_, data)| data["text"].as_str().expect("text"))
        .collect();
    assert!(!deltas.contains("I'll paint"), "{events:?}");
    assert_eq!(daemon.home.calls(), ["read_lamp {}"]);
    let requests = daemon.local.requests();
    assert_eq!(requests.len(), 3, "first try, the retry, the answer to the result");
    assert!(requests[0].get("tool_choice").is_none());
    assert_eq!(requests[1]["tool_choice"], "required");
    assert!(requests[2].get("tool_choice").is_none());
    let stored = daemon.messages(&thread).await;
    assert!(stored.iter().all(|m| !m.contains("I'll paint")), "{stored:?}");
}
