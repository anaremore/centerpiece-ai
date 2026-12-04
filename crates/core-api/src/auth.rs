use std::{convert::Infallible, fmt, net::SocketAddr};

use axum::{
    extract::{FromRequestParts, Request, State},
    http::{header, request::Parts, HeaderMap, HeaderName, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{error::ApiError, AppState};

/// Shortest accepted bearer token. Nothing slows down guessing, so the token itself has to.
pub const MIN_TOKEN_LEN: usize = 32;

static SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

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
/// 3. The bearer token matches (`/api/*` except health and brand). It is never a cookie, so a browser
///    does not attach it on its own.
///
/// Webhook deliveries (`/api/v1/ingest/*`) pass the first check only, and then need the token of their
/// own source, which is good for nothing else.
pub struct AccessPolicy {
    token_digest: [u8; 32],
    hosts: Vec<String>,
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
        Ok(Self {
            token_digest: Sha256::digest(token).into(),
            hosts,
        })
    }

    fn knows_host(&self, host: &str) -> bool {
        self.hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
    }

    /// Compares digests, so that neither content nor length of the token shows in the timing.
    fn accepts_token(&self, token: &str) -> bool {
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

fn forbidden(code: &'static str, message: &str) -> Response {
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
        Ok(Some(host)) if state.access.knows_host(host) => next.run(request).await,
        _ => forbidden("unknown_host", "This host name is not served here."),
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
