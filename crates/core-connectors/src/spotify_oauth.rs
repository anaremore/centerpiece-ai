//! Spotify "bring your own client" OAuth 2.0 with PKCE (Issue #26a).
//!
//! The owner registers their own app in the Spotify Developer Dashboard and pastes only its
//! **Client ID**: Spotify's Authorization Code with PKCE flow is for public clients, so there is no
//! client secret to keep. This module mirrors the Google flow in [`crate::oauth`]:
//!
//! - RFC 7636 `S256` PKCE with a single-use, 10-minute CSRF `state` held in RAM only and looked up
//!   by `SHA-256(state)` ([`SpotifyPendingAuthorizations`]);
//! - a redirect to an explicit loopback IP literal (`http://127.0.0.1:<port>/...` or
//!   `http://[::1]:<port>/...`), never `localhost`, which Spotify no longer accepts;
//! - the endpoints are constants and every request goes through a client whose resolver only knows
//!   `accounts.spotify.com` (authorization and token) or `api.spotify.com` (Web API), resolved to
//!   public addresses only, with no redirects and no proxy;
//! - client and tokens are encrypted in [`SecretVaultStore`] under
//!   `connector:spotify:<slug>:client` and `connector:spotify:<slug>:tokens`, each written with a
//!   single `put_secret`, so a rotated `refresh_token` replaces the old one in one step;
//! - refreshes run under a per-account `tokio::sync::Mutex` (singleflight). Spotify rotates the
//!   refresh token of PKCE grants, so the rotated one is persisted before the new access token is
//!   handed out;
//! - `invalid_grant` becomes a persisted `reauth_required` status (no more requests until the
//!   account is connected again), and a Web API `403 PREMIUM_REQUIRED` a persisted
//!   `premium_required` status.
//!
//! Tokens, the `code_verifier` and the `state` live in `Zeroizing` memory, print as `[REDACTED]`
//! and never appear in errors, logs or audit events.

use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    sync::{Arc, Mutex as StdMutex, OnceLock},
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_store::{InsightStore, SecretVaultStore};
use core_types::{DomainTag, InsightSeverity, ProactiveInsight, TrustTaint};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::ConnectorError;
use crate::netguard::PinnedPublicResolver;
use crate::oauth::{
    is_loopback_redirect, oauth_error_code, pkce_s256_challenge, random_b64url_32, token_text_ok,
    zstr, zstr_opt, StateError, EXPIRY_SKEW, MAX_PENDING_AUTHORIZATIONS, PENDING_TTL,
    REAUTH_INSIGHT_COOLDOWN,
};

/// The host of Spotify's authorization and token endpoints.
pub const SPOTIFY_ACCOUNTS_HOST: &str = "accounts.spotify.com";
/// The host of the Spotify Web API.
pub const SPOTIFY_API_HOST: &str = "api.spotify.com";
/// Spotify's authorization endpoint. Always this one.
pub const SPOTIFY_AUTH_URL: &str = "https://accounts.spotify.com/authorize";
/// Spotify's token endpoint.
pub const SPOTIFY_TOKEN_URL: &str = "https://accounts.spotify.com/api/token";
/// Path of the loopback callback the daemon serves.
pub const SPOTIFY_CALLBACK_PATH: &str = "/api/v1/connectors/spotify/oauth/callback";

const ACCOUNTS_HOSTS: &[&str] = &[SPOTIFY_ACCOUNTS_HOST];
const API_HOSTS: &[&str] = &[SPOTIFY_API_HOST];

/// Largest accepted response from the token endpoint.
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
/// Largest accepted Web API response.
const MAX_API_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const TOKEN_TIMEOUT: Duration = Duration::from_secs(20);
const API_TIMEOUT: Duration = Duration::from_secs(20);

const VAULT_PREFIX: &str = "connector:spotify:";

// ---------------------------------------------------------------------------------------------
// Scopes
// ---------------------------------------------------------------------------------------------

/// The Spotify scopes a user can grant: playback state and control, listening history, and
/// (Issue #26b) saving to the library and adding to playlists, which always ask for approval.
/// Issue #37 adds `user-library-read`, for the saved podcast episodes the history poller reads.
/// Grants made before it lack that scope; the poller then skips episodes quietly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpotifyScope {
    UserReadPlaybackState,
    UserModifyPlaybackState,
    UserReadCurrentlyPlaying,
    UserReadRecentlyPlayed,
    UserLibraryModify,
    PlaylistReadPrivate,
    PlaylistModifyPrivate,
    PlaylistModifyPublic,
    UserLibraryRead,
}

impl SpotifyScope {
    /// Every scope, which is also what a connect asks for when the client names none.
    pub const ALL: [Self; 9] = [
        Self::UserReadPlaybackState,
        Self::UserModifyPlaybackState,
        Self::UserReadCurrentlyPlaying,
        Self::UserReadRecentlyPlayed,
        Self::UserLibraryModify,
        Self::PlaylistReadPrivate,
        Self::PlaylistModifyPrivate,
        Self::PlaylistModifyPublic,
        Self::UserLibraryRead,
    ];

    /// The OAuth scope string Spotify knows this choice by.
    #[must_use]
    pub const fn as_scope(self) -> &'static str {
        match self {
            Self::UserReadPlaybackState => "user-read-playback-state",
            Self::UserModifyPlaybackState => "user-modify-playback-state",
            Self::UserReadCurrentlyPlaying => "user-read-currently-playing",
            Self::UserReadRecentlyPlayed => "user-read-recently-played",
            Self::UserLibraryModify => "user-library-modify",
            Self::PlaylistReadPrivate => "playlist-read-private",
            Self::PlaylistModifyPrivate => "playlist-modify-private",
            Self::PlaylistModifyPublic => "playlist-modify-public",
            Self::UserLibraryRead => "user-library-read",
        }
    }

    /// The choices named in a space-separated `scope` string from Spotify. Anything else is
    /// ignored.
    #[must_use]
    pub fn granted_from(scope: &str) -> BTreeSet<Self> {
        let granted: BTreeSet<&str> = scope.split_ascii_whitespace().collect();
        Self::ALL
            .into_iter()
            .filter(|choice| granted.contains(choice.as_scope()))
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// Slugs and vault keys
// ---------------------------------------------------------------------------------------------

/// Slugs that name routes under `/connectors/spotify/` and so cannot name an account.
const RESERVED_SLUGS: [&str; 2] = ["status", "oauth"];

/// 1 to 32 of `a-z`, `0-9`, `-` and `_`, and not a route name.
#[must_use]
pub fn valid_spotify_slug(slug: &str) -> bool {
    (1..=32).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !RESERVED_SLUGS.contains(&slug)
}

/// Which half of a Spotify account a vault key holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpotifyVaultPart {
    Client,
    Tokens,
}

/// `connector:spotify:<slug>:client`.
#[must_use]
pub fn spotify_client_key(slug: &str) -> String {
    format!("{VAULT_PREFIX}{slug}:client")
}

/// `connector:spotify:<slug>:tokens`.
#[must_use]
pub fn spotify_tokens_key(slug: &str) -> String {
    format!("{VAULT_PREFIX}{slug}:tokens")
}

/// The slug and part of a key made by [`spotify_client_key`] or [`spotify_tokens_key`].
#[must_use]
pub fn spotify_of_vault_key(key: &str) -> Option<(&str, SpotifyVaultPart)> {
    let rest = key.strip_prefix(VAULT_PREFIX)?;
    let (slug, part) = if let Some(slug) = rest.strip_suffix(":client") {
        (slug, SpotifyVaultPart::Client)
    } else {
        (rest.strip_suffix(":tokens")?, SpotifyVaultPart::Tokens)
    };
    valid_spotify_slug(slug).then_some((slug, part))
}

fn invalid(message: &str) -> ConnectorError {
    ConnectorError::InvalidConfig(message.to_owned())
}

// ---------------------------------------------------------------------------------------------
// Pinned endpoints
// ---------------------------------------------------------------------------------------------

/// Which Spotify host a URL must be on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpotifyHost {
    /// `accounts.spotify.com`: authorization and token.
    Accounts,
    /// `api.spotify.com`: the Web API.
    Api,
}

impl SpotifyHost {
    const fn name(self) -> &'static str {
        match self {
            Self::Accounts => SPOTIFY_ACCOUNTS_HOST,
            Self::Api => SPOTIFY_API_HOST,
        }
    }
}

/// `https://<host>/...` exactly, on the default port, without user info or fragment. Nothing is
/// ever sent to a URL that fails this, so no misconfigured or injected endpoint receives a code,
/// a verifier or a token.
pub fn require_spotify_url(host: SpotifyHost, url: &Url) -> Result<(), ConnectorError> {
    let pinned = url.scheme() == "https"
        && url.host_str() == Some(host.name())
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none();
    if pinned {
        Ok(())
    } else {
        Err(invalid("Spotify URL must be https:// to a Spotify host"))
    }
}

// ---------------------------------------------------------------------------------------------
// The client (BYOC Client ID only)
// ---------------------------------------------------------------------------------------------

/// A Spotify app registered by the owner. Public PKCE client: an ID and nothing secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpotifyClient {
    pub client_id: String,
}

impl SpotifyClient {
    /// A Spotify Client ID: 32 hexadecimal characters (stored lowercase). Errors never quote it.
    pub fn new(raw: &str) -> Result<Self, ConnectorError> {
        let id = raw.trim();
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid("client_id must be the 32-character Spotify Client ID"));
        }
        Ok(Self {
            client_id: id.to_ascii_lowercase(),
        })
    }

    fn to_vault_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ConnectorError> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|_| invalid("could not encode the client"))
    }

    fn from_vault_bytes(raw: &[u8]) -> Result<Self, ConnectorError> {
        let client: Self =
            serde_json::from_slice(raw).map_err(|_| invalid("stored Spotify client is unreadable"))?;
        Self::new(&client.client_id)
    }
}

// ---------------------------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------------------------

/// Whether a stored grant is usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpotifyTokenStatus {
    Active,
    /// Spotify answered `invalid_grant`; nothing is sent until the user reconnects.
    ReauthRequired,
    /// The Web API answered `403 PREMIUM_REQUIRED`: playback control needs Spotify Premium.
    /// Reading still works, so tokens are still handed out.
    PremiumRequired,
}

impl SpotifyTokenStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::ReauthRequired => "reauth_required",
            Self::PremiumRequired => "premium_required",
        }
    }
}

/// The stored grant of one account. Its `Debug` never shows a token.
#[derive(Clone, Serialize, Deserialize)]
pub struct SpotifyTokens {
    #[serde(with = "zstr")]
    pub access_token: Zeroizing<String>,
    #[serde(with = "zstr")]
    pub refresh_token: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
    pub granted_scopes: BTreeSet<SpotifyScope>,
    pub status: SpotifyTokenStatus,
}

impl fmt::Debug for SpotifyTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpotifyTokens")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("granted_scopes", &self.granted_scopes)
            .field("status", &self.status)
            .finish()
    }
}

impl SpotifyTokens {
    fn to_vault_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ConnectorError> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|_| invalid("could not encode the tokens"))
    }

    fn from_vault_bytes(raw: &[u8]) -> Result<Self, ConnectorError> {
        serde_json::from_slice(raw).map_err(|_| invalid("stored Spotify tokens are unreadable"))
    }

    /// Usable without a refresh at `now` (more than [`EXPIRY_SKEW`] left).
    #[must_use]
    pub fn is_fresh_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at - EXPIRY_SKEW > now
    }
}

/// Only what may be shown: never a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpotifyTokenSummary {
    pub status: SpotifyTokenStatus,
    pub scopes: BTreeSet<SpotifyScope>,
}

// ---------------------------------------------------------------------------------------------
// PKCE and state
// ---------------------------------------------------------------------------------------------

/// A started authorization, waiting for its callback. Its `Debug` shows no secret.
pub struct SpotifyPendingAuthorization {
    pub slug: String,
    pub scopes: BTreeSet<SpotifyScope>,
    pub redirect_uri: String,
    pub code_verifier: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
    /// The client the authorization was started with. Stored only once its consent succeeds, so
    /// that an abandoned login never replaces a working account.
    pub client: SpotifyClient,
}

impl fmt::Debug for SpotifyPendingAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpotifyPendingAuthorization")
            .field("slug", &self.slug)
            .field("scopes", &self.scopes)
            .field("code_verifier", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// What [`SpotifyPendingAuthorizations::begin`] gives the caller to send the user to Spotify.
pub struct SpotifyAuthorizationStart {
    pub authorize_url: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
}

/// `http://127.0.0.1:<port>` or `http://[::1]:<port>` with exactly [`SPOTIFY_CALLBACK_PATH`].
fn is_spotify_redirect(url: &Url) -> bool {
    is_loopback_redirect(url) && url.path() == SPOTIFY_CALLBACK_PATH
}

/// Started authorizations, in RAM only. Each `state` is accepted at most once: the first callback
/// that names it removes it, whatever happens next.
#[derive(Default)]
pub struct SpotifyPendingAuthorizations {
    /// Keyed by `SHA-256(state)`, so that lookups do not compare the secret itself.
    entries: StdMutex<HashMap<[u8; 32], SpotifyPendingAuthorization>>,
}

impl SpotifyPendingAuthorizations {
    fn entries(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], SpotifyPendingAuthorization>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Creates a fresh `code_verifier` and `state` and returns the URL to open. `client` travels
    /// with the authorization; nothing is stored.
    pub fn begin(
        &self,
        client: SpotifyClient,
        slug: &str,
        scopes: &BTreeSet<SpotifyScope>,
        redirect_uri: &str,
        now: DateTime<Utc>,
    ) -> Result<SpotifyAuthorizationStart, ConnectorError> {
        if !valid_spotify_slug(slug) {
            return Err(invalid("invalid account slug"));
        }
        if scopes.is_empty() {
            return Err(invalid("choose at least one Spotify scope"));
        }
        let redirect = Url::parse(redirect_uri).map_err(|_| invalid("bad redirect URI"))?;
        if !is_spotify_redirect(&redirect) {
            return Err(invalid(
                "the redirect URI must be http:// on a loopback IP literal (127.0.0.1 or [::1]), never localhost",
            ));
        }
        let verifier = random_b64url_32();
        let state = random_b64url_32();
        let challenge = pkce_s256_challenge(&verifier);
        let scope = scopes
            .iter()
            .map(|s| s.as_scope())
            .collect::<Vec<_>>()
            .join(" ");
        let mut url = Url::parse(SPOTIFY_AUTH_URL).map_err(|_| invalid("bad auth URL"))?;
        require_spotify_url(SpotifyHost::Accounts, &url)?;
        url.query_pairs_mut()
            .append_pair("client_id", &client.client_id)
            .append_pair("response_type", "code")
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("code_challenge_method", "S256")
            .append_pair("code_challenge", &challenge)
            .append_pair("state", &state)
            .append_pair("scope", &scope);
        let expires_at = now + PENDING_TTL;
        let pending = SpotifyPendingAuthorization {
            slug: slug.to_owned(),
            scopes: scopes.clone(),
            redirect_uri: redirect_uri.to_owned(),
            code_verifier: verifier,
            expires_at,
            client,
        };
        let mut entries = self.entries();
        entries.retain(|_, entry| entry.expires_at > now);
        while entries.len() >= MAX_PENDING_AUTHORIZATIONS {
            let oldest = entries
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(key, _)| *key);
            match oldest {
                Some(key) => entries.remove(&key),
                None => break,
            };
        }
        entries.insert(Sha256::digest(state.as_bytes()).into(), pending);
        Ok(SpotifyAuthorizationStart {
            authorize_url: Zeroizing::new(url.into()),
            expires_at,
        })
    }

    /// Takes (and so burns) the authorization named by `state`.
    pub fn take(
        &self,
        state: &str,
        now: DateTime<Utc>,
    ) -> Result<SpotifyPendingAuthorization, StateError> {
        let key: [u8; 32] = Sha256::digest(state.as_bytes()).into();
        let pending = self.entries().remove(&key).ok_or(StateError::Unknown)?;
        if pending.expires_at <= now {
            return Err(StateError::Expired);
        }
        Ok(pending)
    }

    /// Drops every waiting authorization of `slug` (on disconnect).
    pub fn forget_slug(&self, slug: &str) {
        self.entries().retain(|_, entry| entry.slug != slug);
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------------------------------------------------------------------------------------
// Transports
// ---------------------------------------------------------------------------------------------

/// A response from Spotify's token endpoint: status code and (bounded) body.
pub struct SpotifyResponse {
    pub status: u16,
    pub body: Zeroizing<Vec<u8>>,
}

/// Posts `application/x-www-form-urlencoded` forms to Spotify's token endpoint. Tests replace it
/// so they never reach Spotify; production uses [`HttpsSpotifyTransport`].
#[async_trait]
pub trait SpotifyOAuthTransport: Send + Sync {
    async fn post_token_form(&self, form: &[(&str, &str)]) -> Result<SpotifyResponse, ConnectorError>;
}

fn pinned_client<'a>(
    cell: &'a OnceLock<reqwest::Client>,
    hosts: &'static [&'static str],
    timeout: Duration,
) -> Result<&'a reqwest::Client, ConnectorError> {
    if let Some(client) = cell.get() {
        return Ok(client);
    }
    let built = crate::http::build_public_http_client_with(
        timeout,
        Arc::new(PinnedPublicResolver::new(hosts)),
    )?;
    Ok(cell.get_or_init(|| built))
}

/// Posts to [`SPOTIFY_TOKEN_URL`] over a client that resolves only `accounts.spotify.com`, to
/// public addresses, with no redirects and no proxy.
#[derive(Default)]
pub struct HttpsSpotifyTransport {
    client: OnceLock<reqwest::Client>,
}

impl fmt::Debug for HttpsSpotifyTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsSpotifyTransport").finish_non_exhaustive()
    }
}

#[async_trait]
impl SpotifyOAuthTransport for HttpsSpotifyTransport {
    async fn post_token_form(&self, form: &[(&str, &str)]) -> Result<SpotifyResponse, ConnectorError> {
        let url = Url::parse(SPOTIFY_TOKEN_URL).map_err(|_| invalid("bad token URL"))?;
        require_spotify_url(SpotifyHost::Accounts, &url)?;
        let client = pinned_client(&self.client, ACCOUNTS_HOSTS, TOKEN_TIMEOUT)?;
        let body = Zeroizing::new(
            form.iter()
                .fold(url::form_urlencoded::Serializer::new(String::new()), |mut s, (k, v)| {
                    s.append_pair(k, v);
                    s
                })
                .finish(),
        );
        let response = client
            .post(url)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .body(body.as_str().to_owned())
            .send()
            .await
            .map_err(|err| crate::http::map_reqwest_error("Spotify token request failed", err))?;
        let status = response.status().as_u16();
        let body = crate::http::read_bounded_body(response, MAX_TOKEN_RESPONSE_BYTES).await?;
        Ok(SpotifyResponse {
            status,
            body: Zeroizing::new(body),
        })
    }
}

/// A Web API response: status code and (bounded) body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpotifyApiResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Sends authorized requests to the Spotify Web API. Tests replace it.
#[async_trait]
pub trait SpotifyApiTransport: Send + Sync {
    async fn send(
        &self,
        method: reqwest::Method,
        url: &Url,
        access_token: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<SpotifyApiResponse, ConnectorError>;
}

/// Sends to `api.spotify.com` only: a URL to any other host is refused before a connection is
/// made, and the client's resolver knows no other name either.
#[derive(Default)]
pub struct HttpsSpotifyApiTransport {
    client: OnceLock<reqwest::Client>,
}

impl fmt::Debug for HttpsSpotifyApiTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsSpotifyApiTransport").finish_non_exhaustive()
    }
}

/// The Web API request: bearer token, `Accept: application/json`, and the JSON body if any.
///
/// Issue #37: a `PUT` or `POST` without a body (`pause`, `play` to resume, `next`, `previous`,
/// `volume`, `shuffle`, `repeat`) carries an explicit `Content-Length: 0`. Without it the request
/// goes out with no length at all, and `api.spotify.com` answers `411 Length Required`.
fn api_request_builder(
    client: &reqwest::Client,
    method: reqwest::Method,
    url: &Url,
    access_token: &str,
    body: Option<&serde_json::Value>,
) -> Result<reqwest::RequestBuilder, ConnectorError> {
    let bodyless_write = body.is_none() && matches!(method, reqwest::Method::PUT | reqwest::Method::POST);
    let mut request = client
        .request(method, url.clone())
        .header(AUTHORIZATION, crate::http::build_bearer_header(access_token)?)
        .header(ACCEPT, "application/json");
    if let Some(body) = body {
        request = request.json(body);
    } else if bodyless_write {
        request = request.header(CONTENT_LENGTH, 0).body(Vec::<u8>::new());
    }
    Ok(request)
}

#[async_trait]
impl SpotifyApiTransport for HttpsSpotifyApiTransport {
    async fn send(
        &self,
        method: reqwest::Method,
        url: &Url,
        access_token: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<SpotifyApiResponse, ConnectorError> {
        require_spotify_url(SpotifyHost::Api, url)?;
        let client = pinned_client(&self.client, API_HOSTS, API_TIMEOUT)?;
        let response = api_request_builder(client, method, url, access_token, body)?
            .send()
            .await
            .map_err(|err| crate::http::map_reqwest_error("Spotify API request failed", err))?;
        let status = response.status().as_u16();
        let body = crate::http::read_bounded_body(response, MAX_API_RESPONSE_BYTES).await?;
        Ok(SpotifyApiResponse { status, body })
    }
}

// ---------------------------------------------------------------------------------------------
// Token requests
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(deserialize_with = "zstr::deserialize")]
    access_token: Zeroizing<String>,
    #[serde(default, deserialize_with = "zstr_opt::deserialize")]
    refresh_token: Option<Zeroizing<String>>,
    expires_in: Option<i64>,
    scope: Option<String>,
}

/// Why a Spotify request failed. Never contains a token, a code or Spotify's free text.
#[derive(Debug, thiserror::Error)]
pub enum SpotifyError {
    /// Spotify refused the grant (`invalid_grant`): the user must connect the account again.
    #[error("Spotify needs the account to be reconnected")]
    ReauthRequired,
    /// Playback control needs Spotify Premium (`403 PREMIUM_REQUIRED`).
    #[error("this needs Spotify Premium")]
    PremiumRequired,
    #[error("no Spotify account is connected under this name")]
    NotConnected,
    /// Spotify refused the request otherwise (an OAuth error code such as `invalid_client`).
    #[error("Spotify refused the request ({0})")]
    Refused(String),
    /// The Web API answered with this HTTP status.
    #[error("Spotify answered HTTP {0}")]
    Api(u16),
    #[error(transparent)]
    Connector(#[from] ConnectorError),
}

impl From<core_store::StoreError> for SpotifyError {
    fn from(err: core_store::StoreError) -> Self {
        Self::Connector(err.into())
    }
}

async fn token_request(
    transport: &dyn SpotifyOAuthTransport,
    form: &[(&str, &str)],
) -> Result<TokenResponse, SpotifyError> {
    let response = transport.post_token_form(form).await?;
    if !(200..300).contains(&response.status) {
        return Err(match oauth_error_code(&response.body) {
            Some(code) if code == "invalid_grant" => SpotifyError::ReauthRequired,
            Some(code) => SpotifyError::Refused(code),
            None => SpotifyError::Connector(ConnectorError::Http(format!(
                "Spotify token endpoint answered HTTP {}",
                response.status
            ))),
        });
    }
    let parsed: TokenResponse = serde_json::from_slice(&response.body).map_err(|_| {
        ConnectorError::ParseError("unexpected response from Spotify's token endpoint".to_owned())
    })?;
    if !token_text_ok(&parsed.access_token)
        || parsed
            .refresh_token
            .as_deref()
            .is_some_and(|token| !token_text_ok(token))
    {
        return Err(
            ConnectorError::ParseError("malformed token in Spotify's response".to_owned()).into(),
        );
    }
    Ok(parsed)
}

fn expires_at(now: DateTime<Utc>, expires_in: Option<i64>) -> DateTime<Utc> {
    // Spotify says 3600 s. Unknown or absurd values count as one hour, clamped to a sane range.
    let secs = expires_in.unwrap_or(3600).clamp(0, 24 * 3600);
    now + chrono::Duration::seconds(secs)
}

/// Exchanges an authorization `code` and its `code_verifier` for tokens (RFC 7636 §4.5). Public
/// client: `client_id` and no secret.
pub async fn exchange_code(
    transport: &dyn SpotifyOAuthTransport,
    pending: &SpotifyPendingAuthorization,
    code: &str,
    now: DateTime<Utc>,
) -> Result<SpotifyTokens, SpotifyError> {
    if !token_text_ok(code) {
        return Err(SpotifyError::Connector(invalid("malformed authorization code")));
    }
    let response = token_request(
        transport,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &pending.redirect_uri),
            ("client_id", &pending.client.client_id),
            ("code_verifier", &pending.code_verifier),
        ],
    )
    .await?;
    let Some(refresh_token) = response.refresh_token else {
        return Err(
            ConnectorError::ParseError("Spotify returned no refresh token".to_owned()).into(),
        );
    };
    let granted_scopes = match response.scope.as_deref() {
        Some(scope) => SpotifyScope::granted_from(scope),
        None => pending.scopes.clone(),
    };
    Ok(SpotifyTokens {
        access_token: response.access_token,
        refresh_token,
        expires_at: expires_at(now, response.expires_in),
        granted_scopes,
        status: SpotifyTokenStatus::Active,
    })
}

/// How a Web API status is reported. `403` with reason `PREMIUM_REQUIRED` is its own error; the
/// body is never quoted.
pub fn classify_api_response(response: &SpotifyApiResponse) -> Result<(), SpotifyError> {
    #[derive(Deserialize)]
    struct Body {
        error: Option<Detail>,
    }
    #[derive(Deserialize)]
    struct Detail {
        reason: Option<String>,
    }
    match response.status {
        200..=299 => Ok(()),
        403 => {
            let reason = serde_json::from_slice::<Body>(&response.body)
                .ok()
                .and_then(|body| body.error)
                .and_then(|detail| detail.reason);
            if reason.as_deref() == Some("PREMIUM_REQUIRED") {
                Err(SpotifyError::PremiumRequired)
            } else {
                Err(SpotifyError::Api(403))
            }
        }
        status => Err(SpotifyError::Api(status)),
    }
}

/// `https://api.spotify.com` plus `path`, which must start with `/v1/` and stay on the pinned host.
pub fn spotify_api_url(path_and_query: &str) -> Result<Url, ConnectorError> {
    if !path_and_query.starts_with("/v1/")
        || path_and_query.contains("..")
        || path_and_query.contains('#')
        || path_and_query.contains('\\')
    {
        return Err(invalid("Spotify API path must start with /v1/"));
    }
    let url = Url::parse(&format!("https://{SPOTIFY_API_HOST}{path_and_query}"))
        .map_err(|_| invalid("bad Spotify API path"))?;
    require_spotify_url(SpotifyHost::Api, &url)?;
    Ok(url)
}

// ---------------------------------------------------------------------------------------------
// The token provider
// ---------------------------------------------------------------------------------------------

/// Loads, refreshes, stores and forgets Spotify grants, and sends Web API requests with them.
///
/// Every read-modify-write of one account's vault entries happens under that account's
/// `tokio::sync::Mutex`, so concurrent callers trigger one refresh, and a disconnect or reconnect
/// never interleaves with a refresh that would write stale tokens back.
pub struct SpotifyTokenProvider {
    vault: Arc<dyn SecretVaultStore>,
    insights: Arc<dyn InsightStore>,
    transport: Arc<dyn SpotifyOAuthTransport>,
    api: Arc<dyn SpotifyApiTransport>,
    locks: StdMutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl fmt::Debug for SpotifyTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpotifyTokenProvider").finish_non_exhaustive()
    }
}

impl SpotifyTokenProvider {
    #[must_use]
    pub fn new(
        vault: Arc<dyn SecretVaultStore>,
        insights: Arc<dyn InsightStore>,
        transport: Arc<dyn SpotifyOAuthTransport>,
        api: Arc<dyn SpotifyApiTransport>,
    ) -> Self {
        Self {
            vault,
            insights,
            transport,
            api,
            locks: StdMutex::default(),
        }
    }

    #[must_use]
    pub fn transport(&self) -> &dyn SpotifyOAuthTransport {
        self.transport.as_ref()
    }

    /// The lock of one account. Hold it across any change to that account's vault entries.
    pub async fn lock(&self, slug: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self
                .locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(locks.entry(slug.to_owned()).or_default())
        };
        lock.lock_owned().await
    }

    pub async fn load_client(&self, slug: &str) -> Result<Option<SpotifyClient>, ConnectorError> {
        match self.vault.get_secret(&spotify_client_key(slug)).await? {
            Some(raw) => SpotifyClient::from_vault_bytes(&raw).map(Some),
            None => Ok(None),
        }
    }

    /// Stores the client. Caller holds [`Self::lock`].
    pub async fn store_client(&self, slug: &str, client: &SpotifyClient) -> Result<(), ConnectorError> {
        let bytes = client.to_vault_bytes()?;
        self.vault.put_secret(&spotify_client_key(slug), &bytes).await?;
        Ok(())
    }

    async fn load_tokens(&self, slug: &str) -> Result<Option<SpotifyTokens>, ConnectorError> {
        match self.vault.get_secret(&spotify_tokens_key(slug)).await? {
            Some(raw) => SpotifyTokens::from_vault_bytes(&raw).map(Some),
            None => Ok(None),
        }
    }

    /// Stores tokens in one write. Caller holds [`Self::lock`].
    pub async fn store_tokens(&self, slug: &str, tokens: &SpotifyTokens) -> Result<(), ConnectorError> {
        let bytes = tokens.to_vault_bytes()?;
        self.vault.put_secret(&spotify_tokens_key(slug), &bytes).await?;
        Ok(())
    }

    /// Status and scopes only.
    pub async fn summary(&self, slug: &str) -> Result<Option<SpotifyTokenSummary>, ConnectorError> {
        Ok(self.load_tokens(slug).await?.map(|tokens| SpotifyTokenSummary {
            status: tokens.status,
            scopes: tokens.granted_scopes,
        }))
    }

    /// Removes both vault entries. Caller holds [`Self::lock`]. `true` if anything was there.
    ///
    /// Both deletes always run, so a failure on the client never leaves the refresh token behind;
    /// the first error is returned after both.
    pub async fn forget(&self, slug: &str) -> Result<bool, ConnectorError> {
        let client = self.vault.delete_secret(&spotify_client_key(slug)).await;
        let tokens = self.vault.delete_secret(&spotify_tokens_key(slug)).await;
        Ok(client? | tokens?)
    }

    /// A usable access token for `slug`, refreshing it first if it expires within
    /// [`EXPIRY_SKEW`]. Concurrent callers for one account share a single refresh, and a rotated
    /// refresh token is stored before the new access token is returned.
    pub async fn access_token(
        &self,
        slug: &str,
        now: DateTime<Utc>,
    ) -> Result<Zeroizing<String>, SpotifyError> {
        let _guard = self.lock(slug).await;
        let Some(mut tokens) = self.load_tokens(slug).await? else {
            return Err(SpotifyError::NotConnected);
        };
        if tokens.status == SpotifyTokenStatus::ReauthRequired {
            return Err(SpotifyError::ReauthRequired);
        }
        if tokens.is_fresh_at(now) {
            return Ok(tokens.access_token);
        }
        let Some(client) = self.load_client(slug).await? else {
            return Err(SpotifyError::NotConnected);
        };
        let refreshed = token_request(
            self.transport.as_ref(),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &tokens.refresh_token),
                ("client_id", &client.client_id),
            ],
        )
        .await;
        match refreshed {
            Ok(response) => {
                tokens.access_token = response.access_token;
                // PKCE grants rotate the refresh token; when Spotify leaves it out, the old one
                // stays valid.
                if let Some(rotated) = response.refresh_token {
                    tokens.refresh_token = rotated;
                }
                if let Some(scope) = response.scope.as_deref() {
                    tokens.granted_scopes = SpotifyScope::granted_from(scope);
                }
                tokens.expires_at = expires_at(now, response.expires_in);
                // One write: the rotated refresh token and the access token land together or not
                // at all. If it fails, nothing is handed out.
                self.store_tokens(slug, &tokens).await?;
                Ok(tokens.access_token)
            }
            Err(SpotifyError::ReauthRequired) => {
                tokens.status = SpotifyTokenStatus::ReauthRequired;
                self.store_tokens(slug, &tokens).await?;
                tracing::warn!(%slug, "Spotify refused the refresh token; reconnect required");
                if let Err(err) = self.reauth_insight(slug, now).await {
                    tracing::warn!(%slug, error = %err, "could not record the reconnect insight");
                }
                Err(SpotifyError::ReauthRequired)
            }
            Err(err) => Err(err),
        }
    }

    /// Sends one Web API request for `slug` to `https://api.spotify.com<path_and_query>`.
    ///
    /// A `403 PREMIUM_REQUIRED` answer is persisted as the account's `premium_required` status.
    pub async fn api_request(
        &self,
        slug: &str,
        method: reqwest::Method,
        path_and_query: &str,
        body: Option<&serde_json::Value>,
        now: DateTime<Utc>,
    ) -> Result<SpotifyApiResponse, SpotifyError> {
        let url = spotify_api_url(path_and_query)?;
        let token = self.access_token(slug, now).await?;
        let response = self.api.send(method, &url, &token, body).await?;
        match classify_api_response(&response) {
            Ok(()) => Ok(response),
            Err(SpotifyError::PremiumRequired) => {
                self.mark(slug, SpotifyTokenStatus::PremiumRequired).await?;
                Err(SpotifyError::PremiumRequired)
            }
            Err(err) => Err(err),
        }
    }

    /// A playback command succeeded, so the account can control playback (Issue #26b, #26a Note
    /// 5): a persisted `premium_required` goes back to `active`. Never lifts `reauth_required`.
    pub async fn note_playback_ok(&self, slug: &str) -> Result<(), ConnectorError> {
        let _guard = self.lock(slug).await;
        if let Some(mut tokens) = self.load_tokens(slug).await? {
            if tokens.status == SpotifyTokenStatus::PremiumRequired {
                tokens.status = SpotifyTokenStatus::Active;
                self.store_tokens(slug, &tokens).await?;
            }
        }
        Ok(())
    }

    /// Sets the status of a stored, active grant. Never lifts `reauth_required`.
    async fn mark(&self, slug: &str, status: SpotifyTokenStatus) -> Result<(), ConnectorError> {
        let _guard = self.lock(slug).await;
        if let Some(mut tokens) = self.load_tokens(slug).await? {
            if tokens.status == SpotifyTokenStatus::Active {
                tokens.status = status;
                self.store_tokens(slug, &tokens).await?;
            }
        }
        Ok(())
    }

    /// One "reconnect Spotify" insight per account and cooldown (`spotify_reauth:<slug>`).
    async fn reauth_insight(&self, slug: &str, now: DateTime<Utc>) -> Result<(), ConnectorError> {
        let fingerprint = format!("spotify_reauth:{slug}");
        if !self
            .insights
            .check_and_record_fingerprint(&fingerprint, now, REAUTH_INSIGHT_COOLDOWN)
            .await?
        {
            return Ok(());
        }
        let insight = ProactiveInsight {
            id: Uuid::new_v4(),
            fingerprint,
            title: "Reconnect your Spotify account".to_owned(),
            body: format!(
                "Spotify stopped accepting access for the account \"{slug}\" (access was removed in \
                 your Spotify account, or the app's settings changed). Open Setup and choose \
                 Reconnect to control playback again."
            ),
            redacted_summary: "A connected account needs to be reconnected.".to_owned(),
            domain: DomainTag::Media,
            trust: TrustTaint::TrustedUser,
            severity: InsightSeverity::Warning,
            acknowledged: false,
            created_at: now,
            snoozed_until: None,
            task_id: None,
            expires_at: None,
            resolution_reason: None,
        };
        self.insights.insert_insight(&insight).await?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "spotify_oauth_tests.rs"]
mod tests;
