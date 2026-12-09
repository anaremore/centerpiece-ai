use std::{convert::Infallible, fmt, net::SocketAddr};

use axum::{
    extract::{FromRequestParts, Request, State},
    http::{header, request::Parts, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use chrono::Utc;
use zeroize::Zeroizing;

use crate::{
    error::ApiError,
    session::{self, LocalSessionId},
    AppState,
};

/// Shortest accepted bearer token. Nothing slows down guessing, so the token itself has to.
pub const MIN_TOKEN_LEN: usize = 32;

static SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
/// Custom header the web app sends with every API request. A page of another origin cannot add it
/// without a CORS preflight, which this daemon never grants.
pub static CSRF_HEADER: HeaderName = HeaderName::from_static("x-cp-csrf");

/// The bearer token is too short or cannot be sent in a header.
#[derive(Debug, thiserror::Error)]
#[error("the bearer token must be at least {MIN_TOKEN_LEN} printable ASCII characters without spaces")]
pub struct WeakToken;

/// Who may talk to the daemon.
///
/// Any web page the user visits can send requests to a loopback port, and with DNS rebinding its own
/// host name can resolve to one. So three independent checks apply:
/// 1. `Host` is one of this listener's loopback names (all requests).
/// 2. `Origin` and `Sec-Fetch-Site`, where the browser sends them, say same-origin (`/api/*`). Other
///    ports on this machine are only same-*site* and are refused as well.
/// 3. The bearer token matches (`/api/*` except health and brand), or the request carries the session
///    cookie of the web app *and* comes from that web app on `http://localhost:<port>`: exact `Host`,
///    `Sec-Fetch-Site: same-origin`, `X-CP-CSRF: 1` and, except on `GET`/`HEAD` where browsers leave it
///    out, the exact `Origin`. A browser attaches the cookie on its own, also to requests from pages on
///    other local ports, which are same-site; those headers are what such a page cannot produce. See
///    [`crate::session`].
///
/// Webhook deliveries (`/api/v1/ingest/*`) pass the first check only, and then need the token of their
/// own source, which is good for nothing else.
pub struct AccessPolicy {
    token_digest: [u8; 32],
    hosts: Vec<String>,
    port: u16,
    /// `127.0.0.1:<port>` or `[::1]:<port>`: the loopback IP the listener answers on, for OAuth
    /// redirect URIs (RFC 8252 §7.3 prefers an IP literal to `localhost`).
    loopback_ip_host: String,
}

impl fmt::Debug for AccessPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessPolicy")
            .field("hosts", &self.hosts)
            .finish_non_exhaustive()
    }
}

impl AccessPolicy {
    /// `addr` is the address the daemon actually listens on, with its real port.
    pub fn new(token: &str, addr: SocketAddr) -> Result<Self, WeakToken> {
        if token.len() < MIN_TOKEN_LEN || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(WeakToken);
        }
        let port = addr.port();
        let mut hosts = vec![
            addr.to_string(),
            format!("127.0.0.1:{port}"),
            format!("[::1]:{port}"),
            format!("localhost:{port}"),
        ];
        if port == 80 {
            // Browsers leave out the default port.
            hosts.extend(["127.0.0.1", "[::1]", "localhost"].map(str::to_owned));
        }
        let loopback_ip_host = if addr.ip() == std::net::Ipv6Addr::LOCALHOST {
            format!("[::1]:{port}")
        } else {
            format!("127.0.0.1:{port}")
        };
        Ok(Self {
            token_digest: Sha256::digest(token).into(),
            hosts,
            port,
            loopback_ip_host,
        })
    }

    /// The one host the web app runs on: `localhost:<port>`. A secure context for browsers, unlike
    /// the IP literals, and needed for passkeys later (ADR-014).
    pub fn canonical_host(&self) -> String {
        if self.port == 80 {
            "localhost".to_owned()
        } else {
            format!("localhost:{}", self.port)
        }
    }

    /// `http://127.0.0.1:<port>` (or `http://[::1]:<port>` on an IPv6 listener), for loopback OAuth
    /// redirect URIs.
    pub fn loopback_ip_origin(&self) -> String {
        format!("http://{}", self.loopback_ip_host)
    }

    /// The port the daemon's HTTP API listens on (Issue #97b: a SearXNG address may not name it).
    pub(crate) const fn port(&self) -> u16 {
        self.port
    }

    /// `http://localhost:<port>`.
    pub fn canonical_origin(&self) -> String {
        format!("http://{}", self.canonical_host())
    }

    /// `__<slug>_session_<port>`: per port, because browsers share `localhost` cookies across ports.
    pub fn cookie_name(&self) -> String {
        format!("__{}_session_{}", core_types::SLUG, self.port)
    }

    fn knows_host(&self, host: &str) -> bool {
        self.hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
    }

    /// Compares digests, so that neither content nor length of the token shows in the timing.
    pub(crate) fn accepts_token(&self, token: &str) -> bool {
        let digest: [u8; 32] = Sha256::digest(token).into();
        digest.ct_eq(&self.token_digest).into()
    }
}

/// The single value of a header. `Err` if it is repeated or not plain text, which is always refused.
fn single<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(None),
        (Some(value), None) => value.to_str().map(Some).map_err(|_| ()),
        (Some(_), Some(_)) => Err(()),
    }
}

pub(crate) fn forbidden(code: &'static str, message: &str) -> Response {
    ApiError::new(StatusCode::FORBIDDEN, code, message).into_response()
}

/// Marks a request as coming from this paired device. Only [`crate::rpc`] attaches it, after the device
/// proved its identity; nothing a client sends can set it.
#[derive(Debug, Clone, Copy)]
pub struct RemoteDevice(pub Uuid);

/// Who caused a change, for the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    LocalUser,
    Device(Uuid),
    /// A setting in the configuration file, applied when the daemon starts.
    ConfigFile,
}

impl fmt::Display for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalUser => f.write_str("local-user"),
            Self::Device(id) => write!(f, "device:{id}"),
            Self::ConfigFile => f.write_str("config-file"),
        }
    }
}

#[axum::async_trait]
impl<S: Sync> FromRequestParts<S> for Actor {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(match parts.extensions.get::<RemoteDevice>() {
            Some(RemoteDevice(id)) => Self::Device(*id),
            None => Self::LocalUser,
        })
    }
}

pub async fn require_known_host(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    match single(request.headers(), &header::HOST) {
        Ok(Some(host)) if state.access.knows_host(host) => {
            if let Some(redirect) = to_localhost(&state.access, host, &request) {
                return redirect;
            }
            next.run(request).await
        }
        _ => forbidden("unknown_host", "This host name is not served here."),
    }
}

/// Sends page loads on `127.0.0.1` or `[::1]` to `http://localhost:<port>`, so that the web app, its
/// cookie and later its passkeys live on one origin. The API answers on every loopback name, because
/// scripts and webhook senders use the IP literals.
fn to_localhost(access: &AccessPolicy, host: &str, request: &Request) -> Option<Response> {
    let navigation = matches!(*request.method(), Method::GET | Method::HEAD);
    let path = request.uri().path();
    if !navigation || path == "/api" || path.starts_with("/api/") {
        return None;
    }
    let canonical = access.canonical_host();
    if host.eq_ignore_ascii_case(&canonical) {
        return None;
    }
    let path_and_query = request
        .uri()
        .path_and_query()
        .map_or("/", |value| value.as_str());
    // Anything not starting with `/` could change the host of the target. It goes to the root.
    let path_and_query = if path_and_query.starts_with('/') {
        path_and_query
    } else {
        "/"
    };
    let location = format!("http://{canonical}{path_and_query}");
    let location = HeaderValue::from_str(&location).ok()?;
    let mut response = StatusCode::FOUND.into_response();
    response.headers_mut().insert(header::LOCATION, location);
    Some(response)
}

/// Why a request does not come from the web app on `http://localhost:<port>`, or `None` if it does.
///
/// `allow_missing_origin` is for `GET`/`HEAD`: browsers send no `Origin` on same-origin reads.
/// `Sec-Fetch-Site: same-origin` and the custom header still have to be there.
pub(crate) fn browser_request_problem(
    access: &AccessPolicy,
    headers: &HeaderMap,
    allow_missing_origin: bool,
) -> Option<&'static str> {
    match single(headers, &header::HOST) {
        Ok(Some(host)) if host.eq_ignore_ascii_case(&access.canonical_host()) => {}
        _ => return Some("The web app runs on http://localhost only."),
    }
    if !matches!(single(headers, &SEC_FETCH_SITE), Ok(Some("same-origin"))) {
        return Some("Only the web app itself may use its session.");
    }
    if !matches!(single(headers, &CSRF_HEADER), Ok(Some("1"))) {
        return Some("The request lacks the web app's X-CP-CSRF header.");
    }
    match single(headers, &header::ORIGIN) {
        Ok(Some(origin)) if origin == access.canonical_origin() => None,
        Ok(None) if allow_missing_origin => None,
        _ => Some("Only the web app itself may use its session."),
    }
}

/// Why a WebSocket upgrade request does not come from the web app on `http://localhost:<port>`.
///
/// Browsers cannot attach custom headers like `X-CP-CSRF` to `new WebSocket(...)`, but per
/// RFC 6455 they always send `Origin`. Cookie-authenticated WebSocket upgrades therefore require
/// an exact `Host`, an explicit exact `Origin` (never optional), and `Sec-Fetch-Site` absent or
/// `"same-origin"`.
pub(crate) fn ws_browser_request_problem(
    access: &AccessPolicy,
    headers: &HeaderMap,
) -> Option<&'static str> {
    match single(headers, &header::HOST) {
        Ok(Some(host)) if host.eq_ignore_ascii_case(&access.canonical_host()) => {}
        _ => return Some("The web app runs on http://localhost only."),
    }
    if !matches!(single(headers, &SEC_FETCH_SITE), Ok(None | Some("same-origin"))) {
        return Some("Only the web app itself may use its session.");
    }
    match single(headers, &header::ORIGIN) {
        Ok(Some(origin)) if origin == access.canonical_origin() => None,
        _ => Some("Only the web app itself may use its session."),
    }
}

pub async fn require_same_origin(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    // Absent on plain navigations and from non-browser clients; those still need the token.
    let origin_ok = match single(headers, &header::ORIGIN) {
        Ok(None) => true,
        Ok(Some(origin)) => origin
            .strip_prefix("http://")
            .is_some_and(|host| state.access.knows_host(host)),
        Err(()) => false,
    };
    let site_ok = matches!(
        single(headers, &SEC_FETCH_SITE),
        Ok(None | Some("same-origin" | "none"))
    );
    if origin_ok && site_ok {
        next.run(request).await
    } else {
        forbidden("cross_origin", "Cross-origin requests are not allowed.")
    }
}

/// Lets a request through with the bearer token or with the web app's session cookie. A request that
/// sends an `Authorization` header is judged by it alone.
pub async fn require_auth(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    if headers.contains_key(header::AUTHORIZATION) {
        if bearer_token(headers).is_some_and(|token| state.access.accepts_token(token)) {
            return next.run(request).await;
        }
        return unauthorized();
    }
    let cookie_name = state.access.cookie_name();
    let Some(cookie) = session::cookie_value(headers, &cookie_name) else {
        return unauthorized();
    };
    let reads = matches!(*request.method(), Method::GET | Method::HEAD);
    if let Some(problem) = browser_request_problem(&state.access, headers, reads) {
        // The cookie stays: it may be the web app's own, attached to someone else's request.
        return forbidden("cross_origin", problem);
    }
    let Ok(value) = cookie.map(|value| Zeroizing::new(value.to_owned())) else {
        return session_refused(&cookie_name);
    };
    let now = Utc::now();
    let session = match session::lookup(&state, &value, now).await {
        Ok(Some(session)) => session,
        Ok(None) => return session_refused(&cookie_name),
        Err(err) => return err.into_response(),
    };
    let refreshed = match session::refresh(&state, &session, now).await {
        Ok(refreshed) => refreshed,
        Err(err) => return err.into_response(),
    };
    request.extensions_mut().insert(LocalSessionId(session.id));
    let mut response = next.run(request).await;
    // Rolling expiry: the browser's copy lasts as long as the server's. Not after a logout, which
    // clears the cookie itself.
    if refreshed && !response.headers().contains_key(header::SET_COOKIE) {
        response.headers_mut().insert(
            header::SET_COOKIE,
            session::session_cookie(&cookie_name, &value),
        );
    }
    response
}

/// Authenticates a WebSocket upgrade with either the bearer token or the web app's session cookie
/// plus strict same-origin `Host`/`Origin` checks (browsers cannot send `X-CP-CSRF` on WS).
pub async fn require_ws_auth(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    if headers.contains_key(header::AUTHORIZATION) {
        if bearer_token(headers).is_some_and(|token| state.access.accepts_token(token)) {
            return next.run(request).await;
        }
        return unauthorized();
    }
    let cookie_name = state.access.cookie_name();
    let Some(cookie) = session::cookie_value(headers, &cookie_name) else {
        return unauthorized();
    };
    if let Some(problem) = ws_browser_request_problem(&state.access, headers) {
        return forbidden("cross_origin", problem);
    }
    let Ok(value) = cookie.map(|value| Zeroizing::new(value.to_owned())) else {
        return session_refused(&cookie_name);
    };
    let now = Utc::now();
    let session = match session::lookup(&state, &value, now).await {
        Ok(Some(session)) => session,
        Ok(None) => return session_refused(&cookie_name),
        Err(err) => return err.into_response(),
    };
    let refreshed = match session::refresh(&state, &session, now).await {
        Ok(refreshed) => refreshed,
        Err(err) => return err.into_response(),
    };
    request.extensions_mut().insert(LocalSessionId(session.id));
    let mut response = next.run(request).await;
    if refreshed && !response.headers().contains_key(header::SET_COOKIE) {
        response.headers_mut().insert(
            header::SET_COOKIE,
            session::session_cookie(&cookie_name, &value),
        );
    }
    response
}

/// For minting launch tickets: the bearer token only, never a cookie, so that no web page can make
/// one, not even the web app.
pub async fn require_bearer(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    if bearer_token(request.headers()).is_some_and(|token| state.access.accepts_token(token)) {
        return next.run(request).await;
    }
    unauthorized()
}

/// `401` that also removes a session cookie the daemon no longer knows.
fn session_refused(cookie_name: &str) -> Response {
    let mut response = unauthorized();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, session::cleared_cookie(cookie_name));
    response
}

pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let (scheme, token) = single(headers, &header::AUTHORIZATION)
        .ok()??
        .split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(token)
}

pub fn unauthorized() -> Response {
    let mut response = ApiError::new(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "A valid access token is required.",
    )
    .into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn policy(addr: &str) -> AccessPolicy {
        AccessPolicy::new(TOKEN, addr.parse().expect("address")).expect("policy")
    }

    #[test]
    fn weak_tokens_are_refused() {
        let addr: SocketAddr = "127.0.0.1:8420".parse().expect("address");
        let spaced = format!("{TOKEN} x");
        for token in ["", &TOKEN[1..], spaced.as_str(), "\u{e9}".repeat(32).as_str()] {
            assert!(AccessPolicy::new(token, addr).is_err(), "{token:?}");
        }
    }

    #[test]
    fn token_must_match_exactly() {
        let policy = policy("127.0.0.1:8420");
        assert!(policy.accepts_token(TOKEN));
        for token in ["", &TOKEN[1..], "0123456789abcdef0123456789abcdeF"] {
            assert!(!policy.accepts_token(token), "{token:?}");
        }
        assert!(!policy.accepts_token(&format!("{TOKEN}0")));
    }

    #[test]
    fn only_loopback_names_with_the_right_port_are_known() {
        let on_8420 = policy("127.0.0.1:8420");
        for host in ["127.0.0.1:8420", "LOCALHOST:8420", "[::1]:8420"] {
            assert!(on_8420.knows_host(host), "{host}");
        }
        for host in [
            "",
            "localhost",
            "localhost:80",
            "localhost:84200",
            "evil.example:8420",
            "localhost.evil.example:8420",
            "evil@localhost:8420",
            "localhost.:8420",
        ] {
            assert!(!on_8420.knows_host(host), "{host}");
        }
        assert!(policy("127.0.0.1:80").knows_host("localhost"));
    }
}
