//! Drives the complete application over real HTTP on a loopback port.
//!
//! Needs `npm run build` in `apps/web` before compiling, like any build that should contain the UI.

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{extract::State, http::header, response::IntoResponse, routing::post, Router};
use base64ct::{Base64UrlUnpadded, Encoding};
use chrono::Utc;
use core_api::{
    load_policy, routing_secret_key, AccessPolicy, AppState, DeviceService, PairingConfig,
    CONTENT_SECURITY_POLICY,
};
use core_e2ee::{ManualCode, QrInvite};
use core_router::{
    CloudProviderConfig, CloudProviderKind, LocalProviderConfig, ModelRouter, RouterConfig,
};
use core_store::{
    AuditFilter, AuditStore, DeviceStore, InsightStore, MemoryStore, SecretVaultStore, SqliteStore,
    StoreKey, ThreadStore,
};
use core_types::{
    DomainPolicy, DomainTag, InsightSeverity, MemoryEntry, PairedDevice, ProactiveInsight,
    TrustTaint,
};
use reqwest::{Method, RequestBuilder, Response, StatusCode};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";
const RELAY: &str = "ws://127.0.0.1:9";
const CLOUD_MODEL: &str = "cloud-model";

/// OpenAI-compatible endpoint that answers with `reply` and remembers what it was sent.
#[derive(Clone)]
struct MockLlm {
    reply: &'static str,
    hits: Arc<AtomicUsize>,
    last_body: Arc<Mutex<String>>,
    url: String,
}

impl MockLlm {
    async fn spawn(reply: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let mock = Self {
            reply,
            hits: Arc::default(),
            last_body: Arc::default(),
            url: format!("http://{}", listener.local_addr().expect("address")),
        };
        let app = Router::new()
            .route("/v1/chat/completions", post(Self::complete))
            .with_state(mock.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        mock
    }

    async fn complete(State(mock): State<Self>, body: String) -> impl IntoResponse {
        mock.hits.fetch_add(1, Ordering::SeqCst);
        *mock.last_body.lock().expect("lock") = body;
        let mut sse = String::new();
        for word in mock.reply.split_inclusive(' ') {
            let chunk = json!({ "choices": [{ "delta": { "content": word } }] });
            sse.push_str(&format!("data: {chunk}\n\n"));
        }
        sse.push_str("data: [DONE]\n\n");
        ([(header::CONTENT_TYPE, "text/event-stream")], sse)
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

struct Daemon {
    addr: SocketAddr,
    http: reqwest::Client,
    store: Arc<SqliteStore>,
    devices: Arc<DeviceService>,
    local: MockLlm,
    cloud: MockLlm,
    _dir: TempDir,
}

impl Daemon {
    async fn start() -> Self {
        Self::start_with(Some(RELAY), |_| async {}).await
    }

    async fn start_with<F: std::future::Future<Output = ()>>(
        relay_url: Option<&str>,
        seed: impl FnOnce(Arc<SqliteStore>) -> F,
    ) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let key = StoreKey::from_bytes([7; 32]);
        let store = Arc::new(SqliteStore::open(dir.path().join("test.db"), key).expect("store"));
        seed(Arc::clone(&store)).await;

        let local = MockLlm::spawn("local answer").await;
        let cloud = MockLlm::spawn("cloud answer").await;
        let config = RouterConfig {
            local: LocalProviderConfig {
                base_url: local.url.clone(),
                ..LocalProviderConfig::default()
            },
            cloud: Some(CloudProviderConfig::new(
                CloudProviderKind::OpenAiCompatible,
                &cloud.url,
                CLOUD_MODEL,
                "cloud-key",
            )),
            ..RouterConfig::default()
        };
        let policy = load_policy(&store)
            .await
            .expect("policy")
            .unwrap_or_default();
        let router = ModelRouter::new(
            config,
            policy,
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        let pairing = PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: relay_url.map(str::to_owned),
        };
        let devices = DeviceService::load(Arc::clone(&store), pairing)
            .await
            .expect("devices");
        let devices = Arc::new(devices);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let state = AppState::new(
            Arc::clone(&store),
            Arc::new(router),
            Arc::clone(&devices),
            AccessPolicy::new(TOKEN, addr).expect("token"),
            Some(CLOUD_MODEL.to_owned()),
        );
        tokio::spawn(async move { axum::serve(listener, core_api::app(state)).await });
        Self {
            addr,
            http: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("client"),
            store,
            devices,
            local,
            cloud,
            _dir: dir,
        }
    }

    /// Without a token.
    fn anonymous(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("http://{}{path}", self.addr))
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        self.anonymous(method, path).bearer_auth(TOKEN)
    }

    async fn get(&self, path: &str) -> Value {
        body(self.request(Method::GET, path)).await
    }

    async fn post(&self, path: &str, data: Value) -> Value {
        body(self.request(Method::POST, path).json(&data)).await
    }

    async fn new_thread(&self) -> Value {
        self.post("/api/v1/threads", json!({ "title": "Chat" }))
            .await["id"]
            .clone()
    }

    async fn chat(&self, data: &Value) -> Vec<(String, Value)> {
        let response = send(self.request(Method::POST, "/api/v1/chat").json(data)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let text = response.text().await.expect("stream");
        text.split("\n\n")
            .filter_map(|block| {
                let (event, data) = block.split_once('\n')?;
                Some((
                    event.strip_prefix("event: ")?.to_owned(),
                    serde_json::from_str(data.strip_prefix("data: ")?).expect("event data"),
                ))
            })
            .collect()
    }

    async fn audit_outcomes(&self) -> Vec<String> {
        let events = self
            .store
            .query_audit_events(&AuditFilter::default())
            .await
            .expect("audit");
        events.into_iter().map(|event| event.outcome).collect()
    }
}

async fn send(request: RequestBuilder) -> Response {
    request
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .expect("response")
}

async fn body(request: RequestBuilder) -> Value {
    let response = send(request).await;
    let status = response.status();
    let text = response.text().await.expect("body");
    assert!(status.is_success(), "{status}: {text}");
    serde_json::from_str(&text).expect("JSON body")
}

fn names(events: &[(String, Value)]) -> Vec<&str> {
    events.iter().map(|(name, _)| name.as_str()).collect()
}

fn text(events: &[(String, Value)]) -> String {
    events
        .iter()
        .filter(|(name, _)| name == "delta")
        .map(|(_, data)| data["text"].as_str().expect("text"))
        .collect()
}

const PRIVATE_ROUTES: [(Method, &str); 27] = [
    (Method::GET, "/api/v1/pulse"),
    (Method::GET, "/api/v1/threads"),
    (Method::POST, "/api/v1/threads"),
    (Method::GET, "/api/v1/threads/x/messages"),
    (Method::POST, "/api/v1/chat"),
    (Method::GET, "/api/v1/tasks"),
    (Method::POST, "/api/v1/tasks"),
    (Method::POST, "/api/v1/tasks/x/status"),
    (Method::GET, "/api/v1/memory"),
    (Method::POST, "/api/v1/memory"),
    (Method::GET, "/api/v1/privacy/policy"),
    (Method::PUT, "/api/v1/privacy/policy"),
    (Method::POST, "/api/v1/privacy/strict-local"),
    (Method::GET, "/api/v1/schedules"),
    (Method::POST, "/api/v1/schedules"),
    (Method::DELETE, "/api/v1/schedules/x"),
    (Method::GET, "/api/v1/schedules/x/runs"),
    (Method::GET, "/api/v1/approvals"),
    (Method::POST, "/api/v1/approvals/x/decide"),
    (Method::POST, "/api/v1/approvals/x/execute"),
    (Method::GET, "/api/v1/mcp/tools"),
    (Method::GET, "/api/v1/audit"),
    (Method::GET, "/api/v1/devices"),
    (Method::POST, "/api/v1/devices/pair/qr"),
    (Method::POST, "/api/v1/devices/pair/pin"),
    (Method::POST, "/api/v1/devices/x/revoke"),
    (Method::POST, "/api/v1/devices/revoke-all"),
];

#[tokio::test]
async fn cross_origin_requests_are_refused_even_with_the_token() {
    let daemon = Daemon::start().await;
    let same = format!("http://{}", daemon.addr);
    let other_port = format!("http://127.0.0.1:{}", daemon.addr.port() ^ 1);
    let https = format!("https://{}", daemon.addr);
    let lookalike = format!("{same}.evil.example");

    let public = [(Method::GET, "/api/v1/health"), (Method::GET, "/api/v1/brand")];
    for (method, path) in PRIVATE_ROUTES.into_iter().chain(public) {
        let request = daemon
            .request(method.clone(), path)
            .header("origin", "https://evil.example");
        let response = send(request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
        let headers = response.headers();
        assert!(!headers.contains_key("access-control-allow-origin"));
    }
    for origin in ["null", "", &other_port, &https, &lookalike] {
        let request = daemon
            .request(Method::GET, "/api/v1/tasks")
            .header("origin", origin);
        assert_eq!(
            send(request).await.status(),
            StatusCode::FORBIDDEN,
            "{origin:?}"
        );
    }
    for site in ["cross-site", "same-site", "same-origin, none", "x"] {
        let request = daemon
            .request(Method::GET, "/api/v1/tasks")
            .header("sec-fetch-site", site);
        assert_eq!(send(request).await.status(), StatusCode::FORBIDDEN, "{site}");
    }
    let twice = daemon
        .request(Method::GET, "/api/v1/tasks")
        .header("origin", &same)
        .header("origin", "https://evil.example");
    assert_eq!(send(twice).await.status(), StatusCode::FORBIDDEN);
    let preflight = daemon
        .anonymous(Method::OPTIONS, "/api/v1/tasks")
        .header("origin", "https://evil.example")
        .header("access-control-request-method", "POST");
    assert_eq!(send(preflight).await.status(), StatusCode::FORBIDDEN);

    let own_page = daemon
        .request(Method::POST, "/api/v1/tasks")
        .header("origin", &same)
        .header("sec-fetch-site", "same-origin")
        .json(&json!({ "title": "From the app" }));
    assert_eq!(send(own_page).await.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn rebound_host_names_are_refused_everywhere() {
    let daemon = Daemon::start().await;
    let port = daemon.addr.port();
    for path in ["/", "/api/v1/health", "/api/v1/tasks"] {
        // After DNS rebinding the browser considers this same-origin and sends matching headers.
        let host = format!("evil.example:{port}");
        let request = daemon
            .request(Method::GET, path)
            .header("host", &host)
            .header("origin", format!("http://{host}"))
            .header("sec-fetch-site", "same-origin");
        assert_eq!(send(request).await.status(), StatusCode::FORBIDDEN, "{path}");

        let request = daemon
            .request(Method::GET, path)
            .header("host", format!("localhost:{port}"));
        assert_eq!(send(request).await.status(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn private_routes_need_the_exact_bearer_token() {
    let daemon = Daemon::start().await;
    for (method, path) in PRIVATE_ROUTES {
        let response = send(daemon.anonymous(method.clone(), path)).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
    }
    let unknown = send(daemon.anonymous(Method::GET, "/api/v1/nothing")).await;
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);

    for credentials in [
        String::new(),
        "Bearer".to_owned(),
        "Bearer ".to_owned(),
        format!("Basic {TOKEN}"),
        format!("Bearer {TOKEN}x"),
        format!("Bearer {}", &TOKEN[1..]),
        format!("Bearer {}", TOKEN.to_uppercase()),
        TOKEN.to_owned(),
    ] {
        let request = daemon
            .anonymous(Method::GET, "/api/v1/tasks")
            .header("authorization", &credentials);
        assert_eq!(
            send(request).await.status(),
            StatusCode::UNAUTHORIZED,
            "{credentials:?}"
        );
    }
    let in_url = format!("/api/v1/tasks?token={TOKEN}&access_token={TOKEN}");
    let response = send(daemon.anonymous(Method::GET, &in_url)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let response = send(daemon.request(Method::GET, "/api/v1/tasks")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    let response = send(daemon.request(Method::GET, "/api/v1/nothing")).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = send(daemon.anonymous(Method::GET, "/api/v1/health")).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn brand_comes_from_brand_toml() {
    let daemon = Daemon::start().await;
    let file: toml::Table = include_str!("../../../brand.toml").parse().expect("TOML");
    let expected = serde_json::to_value(&file["brand"]).expect("brand");
    let served = body(daemon.anonymous(Method::GET, "/api/v1/brand")).await;
    assert_eq!(served, expected);
}

#[tokio::test]
async fn web_app_is_embedded_and_locked_down() {
    let daemon = Daemon::start().await;
    let response = send(daemon.anonymous(Method::GET, "/")).await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "run `npm run build` in apps/web first"
    );
    let policy = response.headers()["content-security-policy"]
        .to_str()
        .expect("policy")
        .to_owned();
    assert_eq!(policy, CONTENT_SECURITY_POLICY);
    for directive in [
        "default-src 'self'",
        "img-src 'self' data: blob:",
        "style-src 'self' 'unsafe-inline'",
        "font-src 'self'",
        "connect-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'self'",
    ] {
        assert!(
            policy.split("; ").any(|part| part == directive),
            "{directive}"
        );
    }
    assert_eq!(response.headers()["x-content-type-options"], "nosniff");
    let index = response.text().await.expect("index");
    let title = format!("<title>{}</title>", core_types::APP_NAME);
    assert!(index.contains(&title));

    // Everything the page loads is there, with a type the browser accepts under `nosniff`.
    let assets: Vec<&str> = index
        .split('"')
        .filter(|value| value.starts_with("/assets/"))
        .collect();
    assert!(assets.len() >= 2, "{assets:?}");
    for asset in assets {
        let response = send(daemon.anonymous(Method::GET, asset)).await;
        assert_eq!(response.status(), StatusCode::OK, "{asset}");
        let kind = response.headers()["content-type"].to_str().expect("type");
        assert!(
            kind.starts_with("text/javascript") || kind.starts_with("text/css"),
            "{kind}"
        );
    }

    let route = send(daemon.anonymous(Method::GET, "/privacy")).await;
    assert_eq!(route.text().await.expect("route"), index);
    for (method, path, status) in [
        (Method::GET, "/assets/missing.js", StatusCode::NOT_FOUND),
        (Method::GET, "/..%2f..%2fCargo.toml", StatusCode::NOT_FOUND),
        (Method::POST, "/", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let response = send(daemon.anonymous(method, path)).await;
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(
            response.headers()["content-security-policy"],
            CONTENT_SECURITY_POLICY
        );
    }
}

#[tokio::test]
async fn pulse_lists_insights() {
    let daemon = Daemon::start_with(None, |store| async move {
        let insight = ProactiveInsight {
            id: Uuid::new_v4(),
            fingerprint: "rent".to_owned(),
            title: "Rent is due".to_owned(),
            body: "Tomorrow".to_owned(),
            redacted_summary: "New finance alert".to_owned(),
            domain: DomainTag::Finance,
            trust: TrustTaint::TrustedUser,
            severity: InsightSeverity::Warning,
            acknowledged: false,
            created_at: Utc::now(),
        };
        store.insert_insight(&insight).await.expect("insight");
    })
    .await;
    let pulse = daemon.get("/api/v1/pulse").await;
    assert_eq!(pulse["insights"][0]["title"], "Rent is due");
    assert_eq!(pulse["active_devices"], 0);
    assert_eq!(pulse["cloud_model"], CLOUD_MODEL);
}

#[tokio::test]
async fn tasks_and_memories_round_trip() {
    let daemon = Daemon::start().await;

    let task = daemon
        .post("/api/v1/tasks", json!({ "title": " Call the bank ", "domain": "finance" }))
        .await;
    assert_eq!(task["title"], "Call the bank");
    assert_eq!(task["domain"], "finance");
    assert_eq!(task["trust"], "trusted_user");
    let path = format!("/api/v1/tasks/{}/status", task["id"].as_str().expect("id"));
    daemon.post(&path, json!({ "status": "done" })).await;
    let done = daemon.get("/api/v1/tasks?status=done").await;
    assert_eq!(done["tasks"][0]["id"], task["id"]);
    let open = daemon.get("/api/v1/tasks?status=open").await;
    assert_eq!(open["tasks"], json!([]));

    for (title, domain) in [("Garden plan", "notes"), ("Blood pressure", "health")] {
        let memory = json!({ "title": title, "content": "Tomatoes", "domain": domain });
        daemon.post("/api/v1/memory", memory).await;
    }
    let all = daemon.get("/api/v1/memory").await;
    assert_eq!(all["memories"].as_array().expect("list").len(), 2);
    let found = daemon.get("/api/v1/memory?q=garden").await;
    assert_eq!(found["memories"].as_array().expect("list").len(), 1);
    assert_eq!(found["memories"][0]["title"], "Garden plan");
    let health = daemon.get("/api/v1/memory?domain=health&q=tomatoes").await;
    assert_eq!(health["memories"][0]["title"], "Blood pressure");

    // A misspelt filter would otherwise list everything.
    let thread = daemon.new_thread().await;
    let messages = format!("/api/v1/threads/{}/messages?limits=1", thread.as_str().expect("id"));
    for path in [
        "/api/v1/memory?query=garden",
        "/api/v1/tasks?state=done",
        "/api/v1/threads?max=1",
        messages.as_str(),
        "/api/v1/audit?type=chat",
        "/api/v1/approvals?state=pending",
    ] {
        let response = send(daemon.request(Method::GET, path)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
    }

    for (path, data, status) in [
        ("/api/v1/tasks", json!({ "title": "  " }), StatusCode::BAD_REQUEST),
        // Trust is decided by the daemon, not by the client.
        (
            "/api/v1/tasks",
            json!({ "title": "x", "trust": "trusted_user" }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "/api/v1/threads",
            json!({ "title": "x", "locked_local": false }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "/api/v1/tasks/not-an-id/status",
            json!({ "status": "done" }),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let response = send(daemon.request(Method::POST, path).json(&data)).await;
        assert_eq!(response.status(), status, "{path} {data}");
        let error: Value = response.json().await.expect("JSON error");
        assert!(error["error"]["code"].is_string(), "{error}");
    }
}

#[tokio::test]
async fn policy_changes_are_live_saved_and_audited() {
    let daemon = Daemon::start().await;
    let mut policy = daemon.get("/api/v1/privacy/policy").await;
    assert_eq!(policy["domain_policies"]["notes"], "ask_before_cloud");
    assert_eq!(policy["background_allow_cloud"], false);

    policy["domain_policies"]["notes"] = json!("local_only");
    policy["background_allow_cloud"] = json!(true);
    policy["domain_policies"]
        .as_object_mut()
        .expect("map")
        .remove("public");
    let put = |policy: &Value| {
        daemon
            .request(Method::PUT, "/api/v1/privacy/policy")
            .json(policy)
    };
    let saved = body(put(&policy)).await;
    assert_eq!(saved["domain_policies"]["notes"], "local_only");
    assert_eq!(saved["domain_policies"]["public"], "local_only");
    assert_eq!(daemon.get("/api/v1/privacy/policy").await, saved);

    let stored = load_policy(&daemon.store).await.expect("load");
    let stored = stored.expect("saved policy");
    assert_eq!(stored.policy_for(DomainTag::Notes), DomainPolicy::LocalOnly);
    assert!(stored.background_allow_cloud);

    // The router applies it at once: no question, no cloud.
    let thread = daemon.new_thread().await;
    let events = daemon
        .chat(&json!({ "thread_id": thread, "message": "hello" }))
        .await;
    assert_eq!(events[0].1["backend"], "local");
    assert_eq!(events[0].1["locked_local"], true);
    assert_eq!(daemon.cloud.hits(), 0);

    policy["monthly_cloud_budget_usd"] = json!(-1);
    assert_eq!(send(put(&policy)).await.status(), StatusCode::BAD_REQUEST);
    let events = daemon.get("/api/v1/audit?event_type=privacy_policy").await;
    assert_eq!(events["events"].as_array().expect("list").len(), 1);
}

#[tokio::test]
async fn pairing_offers_are_valid_for_core_e2ee() {
    let daemon = Daemon::start().await;
    let now = u64::try_from(Utc::now().timestamp()).expect("time");

    let qr = daemon.post("/api/v1/devices/pair/qr", json!({})).await;
    let invite = QrInvite::parse(qr["url"].as_str().expect("url"), now).expect("valid invite");
    assert_eq!(invite.relay_url(), RELAY);
    let again = daemon.post("/api/v1/devices/pair/qr", json!({})).await;
    let again = QrInvite::parse(again["url"].as_str().expect("url"), now).expect("valid invite");
    assert_eq!(invite.daemon_pk(), again.daemon_pk());
    assert!(invite.room() != again.room());

    let pin = daemon.post("/api/v1/devices/pair/pin", json!({})).await;
    let code = pin["code"].as_str().expect("code");
    let (nameplate, digits) = code.split_once('-').expect("separator");
    assert_eq!((nameplate.len(), digits.len()), (4, 6));
    assert_eq!(pin["nameplate"], nameplate);
    code.parse::<ManualCode>().expect("valid code");

    let listed = daemon.get("/api/v1/devices").await;
    assert_eq!(
        listed["pairing"],
        json!({ "relay_url": RELAY, "qr_open": true, "pin_open": true })
    );
    // Neither the list nor the audit log gives the secrets away.
    let audit = daemon.get("/api/v1/audit").await;
    for text in [listed.to_string(), audit.to_string()] {
        assert!(!text.contains(digits));
        assert!(!text.contains("psk"));
    }
}

#[tokio::test]
async fn pairing_without_a_relay_is_refused() {
    let daemon = Daemon::start_with(None, |_| async {}).await;
    for path in ["/api/v1/devices/pair/qr", "/api/v1/devices/pair/pin"] {
        let response = send(daemon.request(Method::POST, path)).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }
}

fn device(seed: u8) -> PairedDevice {
    PairedDevice {
        id: Uuid::from_u128(seed.into()),
        name: format!("Device {seed}"),
        device_public_key: Base64UrlUnpadded::encode_string(&[seed; 32]),
        platform: "test".to_owned(),
        paired_at: Utc::now(),
        last_seen_at: None,
        revoked_at: None,
    }
}

async fn add_devices(store: Arc<SqliteStore>) {
    for seed in 1..=3 {
        let device = device(seed);
        store.upsert_device(&device).await.expect("device");
        store
            .put_secret(&routing_secret_key(device.id), &[seed; 32])
            .await
            .expect("secret");
    }
    // As after a crash in the middle of a revocation: no secret, but not marked as revoked.
    store.upsert_device(&device(4)).await.expect("device");
}

#[tokio::test]
async fn revoking_devices_cuts_them_off_for_good() {
    let daemon = Daemon::start_with(Some(RELAY), add_devices).await;
    assert_eq!(daemon.devices.active_devices(), 3);

    let first = format!("/api/v1/devices/{}/revoke", device(1).id);
    let revoked = daemon.post(&first, json!({})).await;
    assert_eq!(revoked, json!({ "revoked": true }));
    assert_eq!(daemon.devices.active_devices(), 2);
    let key = routing_secret_key(device(1).id);
    let secret = daemon.store.get_secret(&key).await.expect("vault");
    assert!(secret.is_none());
    let revoked = daemon.post(&first, json!({})).await;
    assert_eq!(revoked, json!({ "revoked": false }));
    let unknown = format!("/api/v1/devices/{}/revoke", Uuid::new_v4());
    let response = send(daemon.request(Method::POST, &unknown)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    daemon.post("/api/v1/devices/pair/qr", json!({})).await;
    daemon.post("/api/v1/devices/pair/pin", json!({})).await;
    let all = daemon.post("/api/v1/devices/revoke-all", json!({})).await;
    assert_eq!(all, json!({ "revoked": 2 }));
    assert_eq!(daemon.devices.active_devices(), 0);
    assert_eq!(daemon.devices.open_offers(), (false, false));

    let listed = daemon.get("/api/v1/devices").await;
    let devices = listed["devices"].as_array().expect("list");
    assert_eq!(devices.len(), 4);
    assert!(devices.iter().all(|device| device["revoked_at"].is_string()));
    let secrets = daemon.store.list_secret_keys().await.expect("keys");
    assert!(
        !secrets.iter().any(|key| key.contains("routing")),
        "{secrets:?}"
    );
    let outcomes = daemon.audit_outcomes().await;
    assert!(outcomes.contains(&"revoked_all".to_owned()));

    // A restart does not bring them back.
    let config = PairingConfig {
        app_url: "https://app.example".to_owned(),
        relay_url: None,
    };
    let restarted = DeviceService::load(Arc::clone(&daemon.store), config)
        .await
        .expect("reload");
    assert_eq!(restarted.active_devices(), 0);
}

#[tokio::test]
async fn cloud_needs_the_servers_consent_token() {
    let daemon = Daemon::start().await;
    let thread = daemon.new_thread().await;
    let request = json!({ "thread_id": thread, "message": "Plan my week" });
    let with = |key: &str, value: Value| {
        let mut request = request.clone();
        request[key] = value;
        request
    };
    let status = |request: Value| {
        let daemon = &daemon;
        async move {
            send(daemon.request(Method::POST, "/api/v1/chat").json(&request))
                .await
                .status()
        }
    };

    let events = daemon.chat(&request).await;
    assert_eq!(names(&events), ["consent_required"]);
    let question = &events[0].1;
    assert_eq!(question["domains"], json!(["notes"]));
    assert_eq!(question["cloud_model"], CLOUD_MODEL);
    assert_eq!((daemon.cloud.hits(), daemon.local.hits()), (0, 0));
    let messages = format!(
        "/api/v1/threads/{}/messages",
        thread.as_str().expect("thread id")
    );
    assert_eq!(daemon.get(&messages).await["messages"], json!([]));

    // A client cannot grant itself consent, and invented tokens are worth nothing.
    let forged = json!({
        "grant_id": Uuid::new_v4(),
        "allowed_domains": ["notes"],
        "allow_untrusted_context": true,
        "granted_at": "2000-01-01T00:00:00Z",
        "expires_at": "2100-01-01T00:00:00Z",
        "thread_id": null,
    });
    let refused = StatusCode::UNPROCESSABLE_ENTITY;
    assert_eq!(status(with("consent_grant", forged.clone())).await, refused);
    assert_eq!(status(with("consent_token", forged)).await, refused);
    let invented = with("consent_token", question["request_id"].clone());
    assert_eq!(status(invented).await, StatusCode::CONFLICT);

    // A token is for one message only, and trying it on another one burns it.
    let mut other = with("consent_token", question["consent_token"].clone());
    other["message"] = json!("Something else");
    assert_eq!(status(other).await, StatusCode::CONFLICT);
    let burned = with("consent_token", question["consent_token"].clone());
    assert_eq!(status(burned).await, StatusCode::CONFLICT);
    assert_eq!(daemon.cloud.hits(), 0);

    let question = daemon.chat(&request).await.remove(0).1;
    let allowed = with("consent_token", question["consent_token"].clone());
    let events = daemon.chat(&allowed).await;
    assert_eq!(names(&events), ["start", "delta", "delta", "done"]);
    assert_eq!(events[0].1["backend"], "cloud");
    assert_eq!(text(&events), "cloud answer");
    assert_eq!((daemon.cloud.hits(), daemon.local.hits()), (1, 0));
    let stored = daemon.get(&messages).await;
    assert_eq!(stored["messages"][0]["content"], "Plan my week");
    assert_eq!(stored["messages"][1]["content"], "cloud answer");

    // "Once" means once: neither the same token nor the next message goes through.
    assert_eq!(status(allowed).await, StatusCode::CONFLICT);
    let events = daemon.chat(&with("message", json!("And next week?"))).await;
    assert_eq!(names(&events), ["consent_required"]);
    assert_eq!(daemon.cloud.hits(), 1);

    let outcomes = daemon.audit_outcomes().await;
    let count = |outcome: &str| outcomes.iter().filter(|o| *o == outcome).count();
    assert_eq!((count("consent_required"), count("routed_cloud")), (3, 1));
}

#[tokio::test]
async fn keep_local_answers_without_the_cloud() {
    let daemon = Daemon::start().await;
    let thread = daemon.new_thread().await;
    let events = daemon
        .chat(&json!({ "thread_id": thread, "message": "Plan my week", "target": "force_local" }))
        .await;
    assert_eq!(text(&events), "local answer");
    assert_eq!((daemon.cloud.hits(), daemon.local.hits()), (0, 1));
}

#[tokio::test]
async fn consent_does_not_outlive_a_stricter_policy() {
    let daemon = Daemon::start().await;
    let thread = daemon.new_thread().await;
    let mut request =
        json!({ "thread_id": thread, "message": "Plan my week", "target": "force_cloud" });
    let question = daemon.chat(&request).await.remove(0).1;

    let mut policy = daemon.get("/api/v1/privacy/policy").await;
    policy["domain_policies"]["notes"] = json!("local_only");
    body(
        daemon
            .request(Method::PUT, "/api/v1/privacy/policy")
            .json(&policy),
    )
    .await;

    request["consent_token"] = question["consent_token"].clone();
    let events = daemon.chat(&request).await;
    assert_eq!(names(&events), ["error"]);
    assert_eq!(events[0].1["code"], "privacy_blocked");
    assert_eq!(daemon.cloud.hits(), 0);
}

#[tokio::test]
async fn retrieved_local_only_memories_lock_the_thread() {
    let daemon = Daemon::start_with(None, |store| async move {
        let memory = MemoryEntry {
            id: Uuid::new_v4(),
            title: "Cholesterol".to_owned(),
            content: "Last result was 190".to_owned(),
            domain: DomainTag::Health,
            trust: TrustTaint::TrustedUser,
            source_refs: Vec::new(),
            embedding: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        store.upsert_memory(&memory).await.expect("memory");
    })
    .await;
    let thread = daemon.new_thread().await;
    // Public text alone would be allowed to go to the cloud.
    let request = json!({
        "thread_id": thread,
        "message": "cholesterol",
        "domains": ["public"],
        "use_memory": true,
    });
    let events = daemon.chat(&request).await;
    assert_eq!(events[0].1["backend"], "local");
    assert!(daemon
        .local
        .last_body
        .lock()
        .expect("lock")
        .contains("Last result was 190"));
    let threads = daemon.get("/api/v1/threads").await;
    assert_eq!(threads["threads"][0]["locked_local"], true);

    let follow_up = json!({
        "thread_id": thread,
        "message": "thanks",
        "domains": ["public"],
        "target": "force_cloud",
    });
    let events = daemon.chat(&follow_up).await;
    assert_eq!(events[0].1["code"], "privacy_blocked");
    assert_eq!(daemon.cloud.hits(), 0);
}

/// Sends the first half of an answer and then keeps the connection open.
async fn stalling_llm() -> (String, Arc<AtomicUsize>) {
    struct OnDrop(Arc<AtomicUsize>);
    impl Drop for OnDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let closed = Arc::new(AtomicUsize::new(0));
    let state = Arc::clone(&closed);
    let handler = move || {
        let guard = OnDrop(Arc::clone(&state));
        async move {
            let (sender, receiver) = tokio::sync::mpsc::channel::<Result<String, std::io::Error>>(1);
            tokio::spawn(async move {
                let _guard = guard;
                let chunk = json!({ "choices": [{ "delta": { "content": "half an" } }] });
                let _ = sender.send(Ok(format!("data: {chunk}\n\n"))).await;
                sender.closed().await;
            });
            let stream = tokio_stream::wrappers::ReceiverStream::new(receiver);
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                axum::body::Body::from_stream(stream),
            )
        }
    };
    let app = Router::new().route("/v1/chat/completions", post(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, closed)
}

#[tokio::test]
async fn hanging_up_stops_the_model_and_keeps_the_partial_answer() {
    let (url, closed) = stalling_llm().await;
    let daemon = Daemon::start().await;
    // A second application on the same store, with the stalling model.
    let config = RouterConfig {
        local: LocalProviderConfig {
            base_url: url,
            ..LocalProviderConfig::default()
        },
        ..RouterConfig::default()
    };
    let router = ModelRouter::new(
        config,
        Default::default(),
        Arc::clone(&daemon.store) as _,
        Arc::clone(&daemon.store) as _,
    )
    .expect("router");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let state = AppState::new(
        Arc::clone(&daemon.store),
        Arc::new(router),
        Arc::clone(&daemon.devices),
        AccessPolicy::new(TOKEN, addr).expect("token"),
        None,
    );
    tokio::spawn(async move { axum::serve(listener, core_api::app(state)).await });

    let thread = daemon.new_thread().await;
    let mut response = daemon
        .http
        .post(format!("http://{addr}/api/v1/chat"))
        .bearer_auth(TOKEN)
        .json(&json!({ "thread_id": thread, "message": "hello" }))
        .send()
        .await
        .expect("response");
    let mut received = String::new();
    while !received.contains("half an") {
        let chunk = response.chunk().await.expect("chunk").expect("more data");
        received.push_str(&String::from_utf8_lossy(&chunk));
    }
    drop(response);

    let thread: Uuid = serde_json::from_value(thread).expect("id");
    let stored = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let messages = daemon.store.list_messages(thread, None).await;
            let messages = messages.expect("messages");
            if messages.len() == 2 && closed.load(Ordering::SeqCst) == 1 {
                return messages;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the turn ends soon after the client has gone");
    assert_eq!(stored[1].content, "half an");
}

#[tokio::test]
async fn oversized_and_malformed_bodies_are_refused() {
    let daemon = Daemon::start().await;
    let huge = json!({ "title": "x", "content": "y".repeat(300 * 1024) });
    let response = send(daemon.request(Method::POST, "/api/v1/memory").json(&huge)).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // What a cross-site HTML form could send.
    let form = daemon
        .request(Method::POST, "/api/v1/tasks")
        .header("content-type", "text/plain")
        .body(r#"{"title":"x"}"#);
    let response = send(form).await;
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}
