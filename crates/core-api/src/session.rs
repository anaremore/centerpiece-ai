//! Browser sessions of the local web app (ADR-014).
//!
//! The browser never holds the bootstrap token. It gets an `HttpOnly` cookie instead, in one of two
//! ways:
//! - **Launch ticket:** the daemon (or `<daemon> open`) mints a 60-second, single-use ticket with the
//!   bootstrap token and opens `http://localhost:<port>/#launch=<ticket>`. The page takes the ticket
//!   out of the address bar at once and redeems it at `POST /api/v1/auth/claim-ticket`. Tickets live
//!   only in RAM and only as SHA-256 digests.
//! - **Pasted token:** the sign-in page exchanges the bootstrap token at
//!   `POST /api/v1/auth/token-session` and forgets it.
//!
//! Either way the cookie value is 32 random bytes and the database only keeps their SHA-256
//! (`local_sessions`), so a copy of the database cannot be replayed as a session.
//!
//! `SameSite=Strict` does not separate ports: to a browser `localhost:3000` and `localhost:8420` are the
//! same site, so it attaches the cookie to requests that a page on another local port sends here
//! (RFC 6265 has no port isolation). That is why a cookie only counts together with the headers that
//! such a page cannot produce; see [`crate::auth::browser_request_problem`].

use std::{
    collections::VecDeque,
    sync::{Mutex, PoisonError},
    time::{Duration as StdDuration, Instant},
};

use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use base64ct::{Base64UrlUnpadded, Encoding};
use chrono::{DateTime, Duration, Utc};
use core_store::{LocalSession, LocalSessionStore};
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    auth::{self, unauthorized},
    error::{ApiError, ApiJson},
    AppState,
};

/// How long a launch ticket can be redeemed.
pub const LAUNCH_TICKET_TTL: StdDuration = StdDuration::from_secs(60);
/// Most tickets waiting at once. Minting more drops the oldest.
pub const MAX_LAUNCH_TICKETS: usize = 16;
/// Lifetime of a browser session since its last use.
pub const SESSION_TTL_DAYS: i64 = 30;
/// A session's expiry moves forward at most this often, so that not every request writes.
const SESSION_REFRESH_AFTER: Duration = Duration::minutes(10);
/// Length of a ticket or cookie value: 32 bytes in unpadded base64url.
const SECRET_LEN: usize = 43;

/// Whether `value` looks like 32 random bytes in unpadded base64url, and nothing else.
pub fn is_secret_shaped(value: &str) -> bool {
    value.len() == SECRET_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn random_secret() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    Zeroizing::new(Base64UrlUnpadded::encode_string(bytes.as_ref()))
}

fn digest(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

/// Launch tickets waiting to be redeemed. RAM only: a restart voids them all.
pub struct LaunchTickets {
    ttl: StdDuration,
    waiting: Mutex<VecDeque<([u8; 32], Instant)>>,
}

impl Default for LaunchTickets {
    fn default() -> Self {
        Self::with_ttl(LAUNCH_TICKET_TTL)
    }
}

impl LaunchTickets {
    pub fn with_ttl(ttl: StdDuration) -> Self {
        Self {
            ttl,
            waiting: Mutex::default(),
        }
    }

    /// A new ticket. Only its digest is kept.
    pub fn mint(&self) -> Zeroizing<String> {
        self.mint_at(Instant::now())
    }

    fn mint_at(&self, now: Instant) -> Zeroizing<String> {
        let ticket = random_secret();
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        self.forget_expired(&mut waiting, now);
        while waiting.len() >= MAX_LAUNCH_TICKETS {
            waiting.pop_front();
        }
        waiting.push_back((digest(&ticket), now));
        ticket
    }

    /// Whether `ticket` was waiting. It is gone afterwards, whatever the answer.
    pub fn redeem(&self, ticket: &str) -> bool {
        self.redeem_at(ticket, Instant::now())
    }

    fn redeem_at(&self, ticket: &str, now: Instant) -> bool {
        if !is_secret_shaped(ticket) {
            return false;
        }
        let wanted = digest(ticket);
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        self.forget_expired(&mut waiting, now);
        // Every entry is compared, so the position of a match does not show in the timing.
        let mut found = None;
        for (index, (candidate, _)) in waiting.iter().enumerate() {
            if bool::from(candidate.ct_eq(&wanted)) {
                found = Some(index);
            }
        }
        found.and_then(|index| waiting.remove(index)).is_some()
    }

    fn forget_expired(&self, waiting: &mut VecDeque<([u8; 32], Instant)>, now: Instant) {
        waiting.retain(|(_, minted)| now.saturating_duration_since(*minted) < self.ttl);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// Marks a request authenticated by this browser session. Only [`auth::require_auth`] attaches it.
#[derive(Debug, Clone, Copy)]
pub struct LocalSessionId(pub Uuid);

/// `Set-Cookie` for a new or refreshed session.
pub fn session_cookie(name: &str, value: &str) -> HeaderValue {
    let max_age = SESSION_TTL_DAYS * 24 * 60 * 60;
    HeaderValue::from_str(&format!(
        "{name}={value}; HttpOnly; SameSite=Strict; Path=/api; Max-Age={max_age}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// `Set-Cookie` that removes the session cookie from the browser.
pub fn cleared_cookie(name: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}=; HttpOnly; SameSite=Strict; Path=/api; Max-Age=0"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

/// The value of the session cookie `name`. `Err` if it is sent more than once or is malformed,
/// which is refused like a wrong one.
///
/// Works on bytes: another `localhost` cookie may hold bytes that are not UTF-8, and that must
/// neither hide a second copy of this cookie nor lock the user out.
pub fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<Result<&'a str, ()>> {
    let mut found: Option<&[u8]> = None;
    for header in headers.get_all(header::COOKIE) {
        for pair in header.as_bytes().split(|&b| b == b';') {
            let pair = pair.trim_ascii();
            let Some(equals) = pair.iter().position(|&b| b == b'=') else {
                continue;
            };
            if pair[..equals].trim_ascii() != name.as_bytes() {
                continue;
            }
            if found.is_some() {
                // Two cookies of the same name: another page may have planted one.
                return Some(Err(()));
            }
            found = Some(pair[equals + 1..].trim_ascii());
        }
    }
    found.map(|value| {
        std::str::from_utf8(value)
            .ok()
            .filter(|value| is_secret_shaped(value))
            .ok_or(())
    })
}

/// The active session whose cookie value is `value`, if any.
pub async fn lookup(
    state: &AppState,
    value: &str,
    now: DateTime<Utc>,
) -> Result<Option<LocalSession>, ApiError> {
    Ok(state
        .store
        .lookup_local_session_by_hash(&digest(value), now)
        .await?)
}

/// Moves the session's expiry forward if it was last refreshed a while ago. `true` if it did, and
/// the browser should get a fresh cookie.
pub async fn refresh(
    state: &AppState,
    session: &LocalSession,
    now: DateTime<Utc>,
) -> Result<bool, ApiError> {
    if now - session.last_seen_at < SESSION_REFRESH_AFTER {
        return Ok(false);
    }
    Ok(state
        .store
        .touch_local_session(session.id, now, now + Duration::days(SESSION_TTL_DAYS))
        .await?)
}

/// Starts a session and answers with its cookie.
pub(crate) async fn start_session(state: &AppState, label: &str) -> Result<Response, ApiError> {
    let value = random_secret();
    let now = Utc::now();
    let session = LocalSession {
        id: Uuid::new_v4(),
        label: label.to_owned(),
        created_at: now,
        expires_at: now + Duration::days(SESSION_TTL_DAYS),
        last_seen_at: now,
        revoked_at: None,
    };
    state
        .store
        .create_local_session(&session, &digest(&value))
        .await?;
    let cookie = session_cookie(&state.access.cookie_name(), &value);
    let mut response = Json(json!({ "expires_at": session.expires_at })).into_response();
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    Ok(response)
}

/// Refuses anything but a request from the web app itself on `http://localhost:<port>`.
pub(crate) fn require_own_page(state: &AppState, request_headers: &HeaderMap) -> Result<(), Response> {
    match auth::browser_request_problem(&state.access, request_headers, false) {
        None => Ok(()),
        Some(problem) => Err(auth::forbidden("cross_origin", problem)),
    }
}

/// `POST /api/v1/auth/launch-ticket`: only with the bootstrap token, never with a cookie.
pub async fn launch_ticket(State(state): State<AppState>) -> impl IntoResponse {
    let ticket = state.launch_tickets.mint();
    Json(json!({
        "ticket": ticket.as_str(),
        "expires_in_secs": state.launch_tickets.ttl.as_secs(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    ticket: String,
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.ticket.zeroize();
    }
}

/// `POST /api/v1/auth/claim-ticket`: trades a launch ticket for a session cookie, once.
pub async fn claim_ticket(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<ApiJson<Claim>, ApiError>,
) -> Response {
    if let Err(refused) = require_own_page(&state, &headers) {
        return refused;
    }
    let claim = match body {
        Ok(ApiJson(claim)) => claim,
        Err(err) => return err.into_response(),
    };
    // Burnt here, before anything else can fail: a ticket is good for one attempt only.
    if !state.launch_tickets.redeem(&claim.ticket) {
        return ticket_refused();
    }
    start_session(&state, "launch-ticket")
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PastedToken {
    token: String,
}

impl Drop for PastedToken {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// `POST /api/v1/auth/token-session`: the sign-in page's fallback. Trades the pasted bootstrap token
/// for a session cookie, so that the page does not have to keep the token.
pub async fn token_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<ApiJson<PastedToken>, ApiError>,
) -> Response {
    if let Err(refused) = require_own_page(&state, &headers) {
        return refused;
    }
    let pasted = match body {
        Ok(ApiJson(pasted)) => pasted,
        Err(err) => return err.into_response(),
    };
    if !state.access.accepts_token(&pasted.token) {
        return unauthorized();
    }
    start_session(&state, "pasted-token")
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

/// `GET /api/v1/auth/session`: whether the request is signed in, and how. Lets the web app find out
/// at start whether its cookie is still good.
pub async fn current(session: Option<Extension<LocalSessionId>>) -> impl IntoResponse {
    let via = if session.is_some() {
        "session"
    } else {
        "token"
    };
    Json(json!({ "signed_in": true, "via": via }))
}

/// `POST /api/v1/auth/logout`: ends this browser's session and removes its cookie.
pub async fn logout(
    State(state): State<AppState>,
    session: Option<Extension<LocalSessionId>>,
) -> Result<Response, ApiError> {
    if let Some(Extension(LocalSessionId(id))) = session {
        state.store.revoke_local_session(id, Utc::now()).await?;
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        cleared_cookie(&state.access.cookie_name()),
    );
    Ok(response)
}

fn ticket_refused() -> Response {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_ticket",
        "This launch link was already used or has expired. Open a new one.",
    )
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tickets_are_single_use_and_expire() {
        let tickets = LaunchTickets::default();
        let start = Instant::now();
        let ticket = tickets.mint_at(start);
        assert!(is_secret_shaped(&ticket));
        assert!(tickets.redeem_at(&ticket, start + StdDuration::from_secs(59)));
        assert!(!tickets.redeem_at(&ticket, start + StdDuration::from_secs(59)));

        let late = tickets.mint_at(start);
        assert!(!tickets.redeem_at(&late, start + LAUNCH_TICKET_TTL));
        assert_eq!(tickets.len(), 0);
    }

    #[test]
    fn waiting_tickets_are_capped_and_the_oldest_go_first() {
        let tickets = LaunchTickets::default();
        let now = Instant::now();
        let first = tickets.mint_at(now);
        let rest: Vec<_> = (0..MAX_LAUNCH_TICKETS)
            .map(|_| tickets.mint_at(now))
            .collect();
        assert_eq!(tickets.len(), MAX_LAUNCH_TICKETS);
        assert!(!tickets.redeem_at(&first, now));
        assert!(rest.iter().all(|ticket| tickets.redeem_at(ticket, now)));
    }

    #[test]
    fn malformed_tickets_are_refused_without_a_lookup() {
        let tickets = LaunchTickets::default();
        let ticket = tickets.mint();
        for bad in [
            "",
            &ticket[1..],
            &format!("{}=", &ticket[..42]),
            &format!("{}/", &ticket[..42]),
            &format!("{}A", ticket.as_str()),
        ] {
            assert!(!tickets.redeem(bad), "{bad:?}");
        }
        assert!(tickets.redeem(&ticket));
    }

    #[test]
    fn cookie_value_needs_exactly_one_well_formed_cookie() {
        let name = "__app_session_8420";
        let value = "A".repeat(SECRET_LEN);
        let headers = |cookies: &[&str]| {
            let mut map = HeaderMap::new();
            for cookie in cookies {
                map.append(
                    header::COOKIE,
                    HeaderValue::from_str(cookie).expect("cookie"),
                );
            }
            map
        };
        let one = format!("other=1; {name}={value}");
        assert_eq!(
            cookie_value(&headers(&[&one]), name),
            Some(Ok(value.as_str()))
        );
        assert_eq!(cookie_value(&headers(&["other=1"]), name), None);
        let twice = format!("{name}={value}; {name}={value}");
        assert_eq!(cookie_value(&headers(&[&twice]), name), Some(Err(())));
        let split = format!("{name}={value}");
        assert_eq!(
            cookie_value(&headers(&[&split, &split]), name),
            Some(Err(()))
        );
        let short = format!("{name}=abc");
        assert_eq!(cookie_value(&headers(&[&short]), name), Some(Err(())));
        let bytes = |raw: &[&[u8]]| {
            let mut map = HeaderMap::new();
            for cookie in raw {
                map.append(header::COOKIE, HeaderValue::from_bytes(cookie).expect("obs-text"));
            }
            map
        };
        // An unrelated cookie with bytes that are not UTF-8 is ignored, in the same header...
        let mut raw = b"junk=\xff\xfe; ".to_vec();
        raw.extend_from_slice(format!("{name}={value}").as_bytes());
        assert_eq!(cookie_value(&bytes(&[&raw]), name), Some(Ok(value.as_str())));
        // ...or in another one, and a second copy behind it is still caught.
        let ours = format!("{name}={value}");
        assert_eq!(
            cookie_value(&bytes(&[b"junk=\xff", ours.as_bytes()]), name),
            Some(Ok(value.as_str()))
        );
        let mut twice = b"junk=\xff; ".to_vec();
        twice.extend_from_slice(ours.as_bytes());
        assert_eq!(
            cookie_value(&bytes(&[&twice, ours.as_bytes()]), name),
            Some(Err(()))
        );
        // A value of this cookie that is not UTF-8 is refused, not skipped.
        let mut broken = format!("{name}=").into_bytes();
        broken.extend_from_slice(&[0xff; 43]);
        assert_eq!(cookie_value(&bytes(&[&broken]), name), Some(Err(())));
        // Another port's cookie has another name.
        let other_port = format!("__app_session_3000={value}");
        assert_eq!(cookie_value(&headers(&[&other_port]), name), None);
    }
}
