//! Zero-paste sign-in (ADR-014): launch tickets, `HttpOnly` session cookies and the headers that keep
//! pages on other local ports from riding on them, the redirect to `localhost`, and push notifications
//! that follow the live privacy policy.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{extract::State, http::HeaderMap, routing::post, Router};
use chrono::Utc;
use core_api::{
    is_secret_shaped, AccessPolicy, AppState, DeviceService, PairingConfig, SESSION_TTL_DAYS,
};
use core_heartbeat::NtfyConfig;
use core_router::{ModelRouter, RouterConfig};
use core_store::{LocalSessionStore, SqliteStore, StoreKey, TaskStore};
use core_types::{DomainTag, InsightSeverity, PrivacyPolicy, ProactiveInsight, TrustTaint, SLUG};
use reqwest::{redirect, Method, RequestBuilder, Response, StatusCode};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use uuid::Uuid;

const TOKEN: &str = "test-token-0123456789-0123456789-0123456789";

struct Daemon {
    addr: SocketAddr,
    http: reqwest::Client,
    store: Arc<SqliteStore>,
    state: AppState,
    _dir: TempDir,
}

impl Daemon {
    async fn start() -> Self {
        Self::start_with(|state| state).await
    }

    async fn start_with(configure: impl FnOnce(AppState) -> AppState) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let store = Arc::new(
            SqliteStore::open(dir.path().join("test.db"), StoreKey::from_bytes([7; 32]))
                .expect("store"),
        );
        let router = ModelRouter::new(
            RouterConfig::default(),
            PrivacyPolicy::default(),
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        let pairing = PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: None,
        };
        let devices = DeviceService::load(Arc::clone(&store), pairing)
            .await
            .expect("devices");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        let state = configure(AppState::new(
            Arc::clone(&store),
            Arc::new(router),
            Arc::new(devices),
            AccessPolicy::new(TOKEN, addr).expect("token"),
        ));
        let app = core_api::app(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self {
            addr,
            // Redirects are what some tests look at, so they are not followed.
            http: reqwest::Client::builder()
                .no_proxy()
                .redirect(redirect::Policy::none())
                .build()
                .expect("client"),
            store,
            state,
            _dir: dir,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn origin(&self) -> String {
        format!("http://localhost:{}", self.port())
    }

    fn cookie_name(&self) -> String {
        format!("__{SLUG}_session_{}", self.port())
    }

    /// Plain request to the listener, with no headers but `Host: 127.0.0.1:<port>`.
    fn raw(&self, method: Method, path: &str) -> RequestBuilder {
        self.http
            .request(method, format!("http://{}{path}", self.addr))
            .timeout(Duration::from_secs(20))
    }

    fn bearer(&self, method: Method, path: &str) -> RequestBuilder {
        self.raw(method, path).bearer_auth(TOKEN)
    }

    /// The headers the web app on `http://localhost:<port>` sends with `fetch`.
    fn app_headers(&self, method: &Method) -> Headers {
        Headers {
            host: Some(format!("localhost:{}", self.port())),
            // Browsers send no `Origin` on same-origin `GET`s.
            origin: (*method != Method::GET).then(|| self.origin()),
            site: Some("same-origin".to_owned()),
            csrf: Some("1".to_owned()),
        }
    }

    /// As the web app sends it.
    fn browser(&self, method: Method, path: &str) -> RequestBuilder {
        self.browser_with(method, path, |_| {})
    }

    /// As the web app sends it, with `change` applied to the headers. Each is sent at most once.
    fn browser_with(
        &self,
        method: Method,
        path: &str,
        change: impl FnOnce(&mut Headers),
    ) -> RequestBuilder {
        let mut headers = self.app_headers(&method);
        change(&mut headers);
        let mut request = self.raw(method, path);
        for (name, value) in [
            ("host", headers.host),
            ("origin", headers.origin),
            ("sec-fetch-site", headers.site),
            ("x-cp-csrf", headers.csrf),
        ] {
            if let Some(value) = value {
                request = request.header(name, value);
            }
        }
        request
    }

    fn with_cookie(&self, request: RequestBuilder, value: &str) -> RequestBuilder {
        request.header("cookie", format!("{}={value}", self.cookie_name()))
    }

    async fn mint(&self) -> String {
        let response = send(self.bearer(Method::POST, "/api/v1/auth/launch-ticket")).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = response.json().await.expect("json");
        body["ticket"].as_str().expect("ticket").to_owned()
    }

    async fn claim(&self, ticket: &str) -> Response {
        send(
            self.browser(Method::POST, "/api/v1/auth/claim-ticket")
                .json(&json!({ "ticket": ticket })),
        )
        .await
    }

    /// A signed-in browser's cookie value.
    async fn session(&self) -> String {
        let ticket = self.mint().await;
        let response = self.claim(&ticket).await;
        assert_eq!(response.status(), StatusCode::OK);
        cookie_value(&response, &self.cookie_name())
    }
}

/// Browser headers of a request; `None` leaves one out.
struct Headers {
    host: Option<String>,
    origin: Option<String>,
    site: Option<String>,
    csrf: Option<String>,
}

fn some(value: &str) -> Option<String> {
    Some(value.to_owned())
}

async fn send(request: RequestBuilder) -> Response {
    request.send().await.expect("response")
}

fn set_cookie(response: &Response) -> String {
    response.headers()["set-cookie"]
        .to_str()
        .expect("cookie")
        .to_owned()
}

fn cookie_value(response: &Response, name: &str) -> String {
    let header = set_cookie(response);
    let pair = header.split(';').next().expect("pair");
    let (key, value) = pair.split_once('=').expect("name=value");
    assert_eq!(key, name);
    value.to_owned()
}

#[tokio::test]
async fn launch_tickets_need_the_bearer_token_and_never_a_cookie() {
    let daemon = Daemon::start().await;
    let path = "/api/v1/auth/launch-ticket";
    assert_eq!(
        send(daemon.raw(Method::POST, path)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let wrong = daemon
        .raw(Method::POST, path)
        .bearer_auth(format!("{TOKEN}x"));
    assert_eq!(send(wrong).await.status(), StatusCode::UNAUTHORIZED);

    // A signed-in web app, with every header it can send, still cannot mint one.
    let cookie = daemon.session().await;
    let from_app = daemon.with_cookie(daemon.browser(Method::POST, path), &cookie);
    assert_eq!(send(from_app).await.status(), StatusCode::UNAUTHORIZED);

    let response = send(daemon.bearer(Method::POST, path)).await;
    let body: Value = response.json().await.expect("json");
    assert_eq!(body["expires_in_secs"], 60);
    let ticket = daemon.mint().await;
    assert!(is_secret_shaped(&ticket), "{ticket}");
    assert_ne!(ticket, daemon.mint().await);
}

#[tokio::test]
async fn a_ticket_starts_one_httponly_session_and_only_once() {
    let daemon = Daemon::start().await;
    let ticket = daemon.mint().await;

    let response = daemon.claim(&ticket).await;
    assert_eq!(response.status(), StatusCode::OK);
    let header = set_cookie(&response);
    let name = daemon.cookie_name();
    assert!(header.starts_with(&format!("{name}=")), "{header}");
    for attribute in [
        "HttpOnly",
        "SameSite=Strict",
        "Path=/api",
        "Max-Age=2592000",
    ] {
        assert!(
            header.split("; ").any(|part| part == attribute),
            "{attribute}: {header}"
        );
    }
    assert_eq!(SESSION_TTL_DAYS * 86_400, 2_592_000);
    let value = cookie_value(&response, &name);
    assert!(is_secret_shaped(&value));
    assert_ne!(value, ticket);
    // The response body does not carry the session either.
    let body = response.text().await.expect("body");
    assert!(!body.contains(&value));

    let second = daemon.claim(&ticket).await;
    assert_eq!(second.status(), StatusCode::UNAUTHORIZED);
    assert!(second.headers().get("set-cookie").is_none());

    let tasks = daemon.with_cookie(daemon.browser(Method::GET, "/api/v1/tasks"), &value);
    assert_eq!(send(tasks).await.status(), StatusCode::OK);
    let probe = daemon.with_cookie(daemon.browser(Method::GET, "/api/v1/auth/session"), &value);
    let probe: Value = send(probe).await.json().await.expect("json");
    assert_eq!(probe["via"], "session");
    let anonymous = daemon.browser(Method::GET, "/api/v1/auth/session");
    assert_eq!(send(anonymous).await.status(), StatusCode::UNAUTHORIZED);
    let sessions = daemon
        .store
        .list_local_sessions(true)
        .await
        .expect("sessions");
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].label, "launch-ticket");

    for unknown in ["", "short", &"A".repeat(43)] {
        let response = daemon.claim(unknown).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{unknown:?}");
    }
}

#[tokio::test]
async fn tickets_expire() {
    let daemon =
        Daemon::start_with(|state| state.with_launch_ticket_ttl(Duration::from_millis(200))).await;
    let ticket = daemon.mint().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        daemon.claim(&ticket).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(daemon
        .store
        .list_local_sessions(true)
        .await
        .expect("sessions")
        .is_empty());
}

#[tokio::test]
async fn tickets_can_only_be_claimed_by_the_web_app_on_localhost() {
    let daemon = Daemon::start().await;
    let ticket = daemon.mint().await;
    let path = "/api/v1/auth/claim-ticket";
    let body = json!({ "ticket": ticket });
    let addr = daemon.addr.to_string();
    let cases: Vec<(&str, RequestBuilder)> = vec![
        (
            "no csrf header",
            daemon.browser_with(Method::POST, path, |h| h.csrf = None),
        ),
        (
            "csrf other than 1",
            daemon.browser_with(Method::POST, path, |h| h.csrf = some("true")),
        ),
        (
            "no origin",
            daemon.browser_with(Method::POST, path, |h| h.origin = None),
        ),
        (
            "other port",
            daemon.browser_with(Method::POST, path, |h| {
                h.origin = some("http://localhost:3000")
            }),
        ),
        (
            "same-site",
            daemon.browser_with(Method::POST, path, |h| h.site = some("same-site")),
        ),
        (
            "no fetch metadata",
            daemon.browser_with(Method::POST, path, |h| h.site = None),
        ),
        (
            "ip literal",
            daemon.browser_with(Method::POST, path, |h| {
                h.host = some(&addr);
                h.origin = Some(format!("http://{addr}"));
            }),
        ),
    ];
    for (case, request) in cases {
        let response = send(request.json(&body)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{case}");
        assert!(response.headers().get("set-cookie").is_none(), "{case}");
    }
    assert_eq!(daemon.claim(&ticket).await.status(), StatusCode::OK);
}

/// RFC 6265 cookies are not port-isolated: a page on `http://localhost:3000` gets this daemon's cookie
/// attached to its requests. Only the headers it cannot send keep it out.
#[tokio::test]
async fn cookies_alone_are_refused_without_the_web_apps_headers() {
    let daemon = Daemon::start().await;
    let cookie = daemon.session().await;
    let port = daemon.port();
    let task = json!({ "title": "planted" });
    let post = |request: RequestBuilder| daemon.with_cookie(request, &cookie).json(&task);
    let addr = daemon.addr.to_string();
    let path = "/api/v1/tasks";
    let write = |change: &dyn Fn(&mut Headers)| {
        post(daemon.browser_with(Method::POST, path, |h| change(h)))
    };
    let cases: Vec<(&str, RequestBuilder)> = vec![
        ("missing X-CP-CSRF", write(&|h| h.csrf = None)),
        ("X-CP-CSRF other than 1", write(&|h| h.csrf = some("0"))),
        (
            "Sec-Fetch-Site: cross-site",
            write(&|h| h.site = some("cross-site")),
        ),
        (
            "Sec-Fetch-Site: same-site",
            write(&|h| h.site = some("same-site")),
        ),
        ("Sec-Fetch-Site: none", write(&|h| h.site = some("none"))),
        ("no Sec-Fetch-Site", write(&|h| h.site = None)),
        (
            "Origin: http://localhost:3000",
            write(&|h| h.origin = some("http://localhost:3000")),
        ),
        (
            "Origin: https://localhost",
            write(&|h| h.origin = Some(format!("https://localhost:{port}"))),
        ),
        // Known to the general same-origin guard, but not the web app's origin.
        (
            "Origin: http://[::1]",
            write(&|h| h.origin = Some(format!("http://[::1]:{port}"))),
        ),
        (
            "Origin: http://127.0.0.1",
            write(&|h| h.origin = Some(format!("http://{addr}"))),
        ),
        ("no Origin on a write", write(&|h| h.origin = None)),
        ("Host 127.0.0.1 alone", write(&|h| h.host = some(&addr))),
        (
            "Host 127.0.0.1",
            write(&|h| {
                h.host = some(&addr);
                h.origin = Some(format!("http://{addr}"));
            }),
        ),
    ];
    for (case, request) in cases {
        let status = send(request).await.status();
        assert!(status == StatusCode::FORBIDDEN, "{case}: {status}");
    }
    // Reads need the same headers, except `Origin`, which browsers leave out.
    let read = |change: &dyn Fn(&mut Headers)| {
        daemon.with_cookie(
            daemon.browser_with(Method::GET, path, |h| change(h)),
            &cookie,
        )
    };
    for (case, request) in [
        ("cross-site", read(&|h| h.site = some("cross-site"))),
        ("same-site", read(&|h| h.site = some("same-site"))),
        ("no csrf", read(&|h| h.csrf = None)),
        (
            "other port",
            read(&|h| h.origin = some("http://localhost:3000")),
        ),
    ] {
        assert_eq!(
            send(request).await.status(),
            StatusCode::FORBIDDEN,
            "{case}"
        );
    }
    let tasks = daemon
        .store
        .list_tasks(&Default::default())
        .await
        .expect("tasks");
    assert!(tasks.is_empty(), "a refused request changed something");

    let own = post(daemon.browser(Method::POST, "/api/v1/tasks"));
    assert_eq!(send(own).await.status(), StatusCode::CREATED);
    // A forged or doubled cookie is refused as well.
    let doubled = daemon.browser(Method::GET, "/api/v1/tasks").header(
        "cookie",
        format!("{0}={cookie}; {0}={cookie}", daemon.cookie_name()),
    );
    assert_eq!(send(doubled).await.status(), StatusCode::UNAUTHORIZED);
    let forged = daemon.with_cookie(
        daemon.browser(Method::GET, "/api/v1/tasks"),
        &"A".repeat(43),
    );
    assert_eq!(send(forged).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_revokes_the_session_at_once() {
    let daemon = Daemon::start().await;
    let cookie = daemon.session().await;
    let other = daemon.session().await;

    let response =
        send(daemon.with_cookie(daemon.browser(Method::POST, "/api/v1/auth/logout"), &cookie))
            .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let cleared = set_cookie(&response);
    assert!(
        cleared.starts_with(&format!("{}=;", daemon.cookie_name())),
        "{cleared}"
    );
    assert!(cleared.contains("Max-Age=0"), "{cleared}");

    let sessions = daemon
        .store
        .list_local_sessions(true)
        .await
        .expect("sessions");
    assert_eq!(
        sessions.iter().filter(|s| s.revoked_at.is_some()).count(),
        1
    );
    let again = daemon.with_cookie(daemon.browser(Method::GET, "/api/v1/tasks"), &cookie);
    assert_eq!(send(again).await.status(), StatusCode::UNAUTHORIZED);
    // Other browsers stay signed in.
    let still = daemon.with_cookie(daemon.browser(Method::GET, "/api/v1/tasks"), &other);
    assert_eq!(send(still).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_pasted_token_becomes_a_cookie_and_the_token_keeps_working_for_scripts() {
    let daemon = Daemon::start().await;
    let path = "/api/v1/auth/token-session";
    let wrong = daemon
        .browser(Method::POST, path)
        .json(&json!({ "token": format!("{TOKEN}x") }));
    assert_eq!(send(wrong).await.status(), StatusCode::UNAUTHORIZED);
    let cross = daemon
        .browser_with(Method::POST, path, |h| h.site = some("cross-site"))
        .json(&json!({ "token": TOKEN }));
    assert_eq!(send(cross).await.status(), StatusCode::FORBIDDEN);

    let response = send(
        daemon
            .browser(Method::POST, path)
            .json(&json!({ "token": TOKEN })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = cookie_value(&response, &daemon.cookie_name());
    assert_ne!(cookie, TOKEN);
    let body = response.text().await.expect("body");
    assert!(!body.contains(TOKEN));
    let tasks = daemon.with_cookie(daemon.browser(Method::GET, "/api/v1/tasks"), &cookie);
    assert_eq!(send(tasks).await.status(), StatusCode::OK);

    // Scripts and the CLI go on using the bearer token, without any browser headers.
    assert_eq!(
        send(daemon.bearer(Method::GET, "/api/v1/tasks"))
            .await
            .status(),
        StatusCode::OK
    );
    // A wrong bearer token is not rescued by a valid cookie.
    let mixed = daemon
        .with_cookie(daemon.browser(Method::GET, "/api/v1/tasks"), &cookie)
        .bearer_auth("wrong");
    assert_eq!(send(mixed).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn page_loads_on_ip_literals_go_to_localhost_and_the_api_stays() {
    let daemon = Daemon::start().await;
    let port = daemon.port();
    for (host, path, expected) in [
        (
            daemon.addr.to_string(),
            "/",
            format!("http://localhost:{port}/"),
        ),
        (
            format!("[::1]:{port}"),
            "/",
            format!("http://localhost:{port}/"),
        ),
        (
            daemon.addr.to_string(),
            "/privacy?tab=1",
            format!("http://localhost:{port}/privacy?tab=1"),
        ),
        // Cannot move the redirect to another host.
        (
            daemon.addr.to_string(),
            "//evil.example/",
            format!("http://localhost:{port}//evil.example/"),
        ),
    ] {
        let response = send(daemon.raw(Method::GET, path).header("host", &host)).await;
        assert_eq!(response.status(), StatusCode::FOUND, "{host}{path}");
        assert_eq!(response.headers()["location"], expected.as_str());
    }
    let page = daemon
        .raw(Method::GET, "/")
        .header("host", format!("localhost:{port}"));
    assert_eq!(send(page).await.status(), StatusCode::OK);
    for path in ["/api/v1/health", "/api/v1/brand"] {
        assert_eq!(
            send(daemon.raw(Method::GET, path)).await.status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        send(daemon.bearer(Method::GET, "/api/v1/tasks"))
            .await
            .status(),
        StatusCode::OK
    );
    // Only page loads move: other methods get their usual answer.
    assert_eq!(
        send(daemon.raw(Method::POST, "/")).await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    let unknown = daemon
        .raw(Method::GET, "/")
        .header("host", format!("evil.example:{port}"));
    assert_eq!(send(unknown).await.status(), StatusCode::FORBIDDEN);
}

/// Records what an `ntfy` server is sent.
#[derive(Clone, Default)]
struct MockNtfy {
    received: Arc<Mutex<Vec<(HeaderMap, String)>>>,
}

impl MockNtfy {
    async fn spawn(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let app = Router::new()
            .route(
                "/:topic",
                post(
                    |State(mock): State<Self>, headers: HeaderMap, body: String| async move {
                        mock.received.lock().expect("lock").push((headers, body));
                        "{}"
                    },
                ),
            )
            .with_state(self.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    }

    fn last(&self) -> (HeaderMap, String) {
        self.received
            .lock()
            .expect("lock")
            .last()
            .cloned()
            .expect("a push")
    }
}

fn insight(title: &str) -> ProactiveInsight {
    ProactiveInsight {
        id: Uuid::new_v4(),
        fingerprint: format!("test:{title}"),
        title: title.to_owned(),
        body: format!("{title} body"),
        redacted_summary: String::new(),
        domain: DomainTag::Public,
        trust: TrustTaint::TrustedUser,
        severity: InsightSeverity::Info,
        acknowledged: false,
        created_at: Utc::now(),
        snoozed_until: None,
        task_id: None,
        expires_at: None,
        resolution_reason: None,
    }
}

#[tokio::test]
async fn a_stricter_policy_redacts_the_very_next_push() {
    let ntfy = MockNtfy::default();
    let url = ntfy.spawn().await;
    let daemon = Daemon::start_with(|state| {
        state
            .with_push(NtfyConfig::new(url, "alerts"))
            .expect("push")
    })
    .await;
    let push = Arc::clone(daemon.state.push().expect("push configured"));

    let mut open = PrivacyPolicy::default();
    open.domain_policies
        .insert(DomainTag::Public, core_types::DomainPolicy::CloudAllowed);
    open.background_allow_cloud = true;
    let response = send(
        daemon
            .bearer(Method::PUT, "/api/v1/privacy/policy")
            .json(&open),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    let report = push
        .dispatch(&insight("Open title"))
        .await
        .expect("dispatch");
    assert!(!report.redacted, "{report:?}");
    assert_eq!(report.gate_reason, "cloud_cleared");
    let (headers, body) = ntfy.last();
    assert_eq!(headers["title"], "Open title");
    assert!(body.contains("Open title body"));

    // No restart: the next dispatch already sees the tightened policy.
    let response = send(daemon.bearer(Method::POST, "/api/v1/privacy/strict-local")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let report = push
        .dispatch(&insight("Secret title"))
        .await
        .expect("dispatch");
    assert!(report.redacted, "{report:?}");
    let (headers, body) = ntfy.last();
    assert_ne!(headers["title"], "Secret title");
    assert!(!body.contains("Secret title"), "{body}");

    // And `PUT` works the same way in both directions.
    let response = send(
        daemon
            .bearer(Method::PUT, "/api/v1/privacy/policy")
            .json(&open),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !push
            .dispatch(&insight("Again open"))
            .await
            .expect("dispatch")
            .redacted
    );
    let strict = PrivacyPolicy::default();
    let response = send(
        daemon
            .bearer(Method::PUT, "/api/v1/privacy/policy")
            .json(&strict),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        push.dispatch(&insight("Closed again"))
            .await
            .expect("dispatch")
            .redacted
    );
}
