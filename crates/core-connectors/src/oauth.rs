//! Google "bring your own client" OAuth 2.0 for installed apps (Issue #13b).
//!
//! The user creates their own *Desktop* OAuth client in Google Cloud and uploads its
//! `client_secret_*.json`. This module:
//!
//! - parses that file, accepting only the official Google endpoints (an uploaded file never chooses
//!   where this daemon sends a code or a secret: [`GOOGLE_AUTH_URL`], [`GOOGLE_TOKEN_URL`] and
//!   [`GOOGLE_REVOKE_URL`] are constants);
//! - runs RFC 7636 `S256` PKCE with a single-use, 10-minute CSRF `state` held in RAM only
//!   ([`PendingAuthorizations`]), redirecting to a loopback `http://127.0.0.1:<port>/...` URI as
//!   Google allows for installed apps (RFC 8252 §7.3);
//! - keeps the client and the tokens encrypted in [`SecretVaultStore`] under
//!   `connector:google_oauth:<slug>:client` and `connector:google_oauth:<slug>:tokens`;
//! - refreshes access tokens with a per-account singleflight ([`GoogleTokenProvider`]): however
//!   many pollers find a token expired at once, Google sees one refresh request;
//! - turns `invalid_grant` (a 7-day Testing-mode grant that ran out, or access revoked in the Google
//!   Account) into a persisted `reauth_required` status, one deduplicated [`ProactiveInsight`], and
//!   no further requests to Google until the account is connected again.
//!
//! Secrets (`client_secret`, tokens, `code_verifier`, `state`) live in `Zeroizing` memory, have no
//! `Debug` that shows them, and never appear in errors, logs or audit events.

use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use async_trait::async_trait;
use base64ct::{Base64UrlUnpadded, Encoding};
use chrono::{DateTime, Utc};
use core_store::{InsightStore, SecretVaultStore};
use core_types::{DomainTag, InsightSeverity, ProactiveInsight, TrustTaint};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::ConnectorError;

/// Google's authorization endpoint. Always this one, whatever an uploaded file says.
pub const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
/// Google's token endpoint.
pub const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Google's revocation endpoint.
pub const GOOGLE_REVOKE_URL: &str = "https://oauth2.googleapis.com/revoke";
/// Path of the loopback callback the daemon serves.
pub const GOOGLE_CALLBACK_PATH: &str = "/api/v1/connectors/google/oauth/callback";

/// How long a started authorization may take to come back.
pub const PENDING_TTL: chrono::Duration = chrono::Duration::minutes(10);
/// At most this many authorizations wait at once; the oldest gives way.
pub const MAX_PENDING_AUTHORIZATIONS: usize = 16;
/// A token this close to its expiry is refreshed before use.
pub const EXPIRY_SKEW: chrono::Duration = chrono::Duration::seconds(60);
/// How long the "reconnect Google" insight stays deduplicated.
pub const REAUTH_INSIGHT_COOLDOWN: chrono::Duration = chrono::Duration::hours(24);
/// Largest accepted `client_secret.json`.
pub const MAX_CLIENT_SECRET_JSON_BYTES: usize = 16 * 1024;
/// Largest accepted response from Google's token or revoke endpoint.
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const TOKEN_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_CLIENT_ID_LEN: usize = 256;
const MAX_CLIENT_SECRET_LEN: usize = 256;
const MAX_TOKEN_LEN: usize = 4096;

const VAULT_PREFIX: &str = "connector:google_oauth:";

// ---------------------------------------------------------------------------------------------
// Scopes
// ---------------------------------------------------------------------------------------------

/// Google OAuth scopes a user can grant one by one.
///
/// Read-only scopes are offered by default; write scopes (`GmailSend`, `CalendarEvents`) are
/// strictly opt-in (Issue #115b, ADR-064) and NEVER enabled by default in initial connect presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoogleScope {
    GmailReadonly,
    CalendarReadonly,
    TasksReadonly,
    ContactsReadonly,
    /// Google Health API (Pixel Watch / Fitbit): activity, measurements and sleep, read-only.
    HealthReadonly,
    /// Google Photos Picker: only the items the user picks.
    PhotosPicker,
    /// Opt-in write scope (Issue #115b, ADR-064): send emails via Gmail (1-tap approval required).
    GmailSend,
    /// Opt-in write scope (Issue #115b, ADR-064): create & edit Google Calendar events (1-tap approval required).
    CalendarEvents,
}

impl GoogleScope {
    pub const ALL: [Self; 8] = [
        Self::GmailReadonly,
        Self::CalendarReadonly,
        Self::TasksReadonly,
        Self::ContactsReadonly,
        Self::HealthReadonly,
        Self::PhotosPicker,
        Self::GmailSend,
        Self::CalendarEvents,
    ];

    /// Strictly read-only scopes (excludes opt-in write scopes).
    pub const READ_ONLY: [Self; 6] = [
        Self::GmailReadonly,
        Self::CalendarReadonly,
        Self::TasksReadonly,
        Self::ContactsReadonly,
        Self::HealthReadonly,
        Self::PhotosPicker,
    ];

    /// Whether this scope permits external writes (always opt-in, never granted by default).
    #[must_use]
    pub const fn is_write(self) -> bool {
        matches!(self, Self::GmailSend | Self::CalendarEvents)
    }

    /// The OAuth scope strings this choice asks Google for.
    #[must_use]
    pub const fn scope_urls(self) -> &'static [&'static str] {
        match self {
            Self::GmailReadonly => &["https://www.googleapis.com/auth/gmail.readonly"],
            Self::CalendarReadonly => &["https://www.googleapis.com/auth/calendar.readonly"],
            Self::TasksReadonly => &["https://www.googleapis.com/auth/tasks.readonly"],
            Self::ContactsReadonly => &["https://www.googleapis.com/auth/contacts.readonly"],
            Self::HealthReadonly => &[
                "https://www.googleapis.com/auth/googlehealth.activity_and_fitness.readonly",
                "https://www.googleapis.com/auth/googlehealth.health_metrics_and_measurements.readonly",
                "https://www.googleapis.com/auth/googlehealth.sleep.readonly",
            ],
            Self::PhotosPicker => {
                &["https://www.googleapis.com/auth/photospicker.mediaitems.readonly"]
            }
            Self::GmailSend => &["https://www.googleapis.com/auth/gmail.send"],
            Self::CalendarEvents => &["https://www.googleapis.com/auth/calendar.events"],
        }
    }

    /// The choices fully covered by a space-separated `scope` string from Google. Anything else
    /// Google lists (such as `openid`) is ignored. With granular consent a user may untick some.
    #[must_use]
    pub fn granted_from(scope: &str) -> BTreeSet<Self> {
        let granted: BTreeSet<&str> = scope.split_ascii_whitespace().collect();
        Self::ALL
            .into_iter()
            .filter(|choice| choice.scope_urls().iter().all(|url| granted.contains(url)))
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// Slugs and vault keys
// ---------------------------------------------------------------------------------------------

/// Slugs that name routes under `/connectors/google/` and so cannot name an account.
const RESERVED_SLUGS: [&str; 2] = ["status", "oauth"];

/// 1 to 32 of `a-z`, `0-9`, `-` and `_`, and not a route name.
#[must_use]
pub fn valid_google_slug(slug: &str) -> bool {
    (1..=32).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !RESERVED_SLUGS.contains(&slug)
}

/// Which half of a Google account a vault key holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoogleVaultPart {
    Client,
    Tokens,
}

/// `connector:google_oauth:<slug>:client`.
#[must_use]
pub fn google_client_key(slug: &str) -> String {
    format!("{VAULT_PREFIX}{slug}:client")
}

/// `connector:google_oauth:<slug>:tokens`.
#[must_use]
pub fn google_tokens_key(slug: &str) -> String {
    format!("{VAULT_PREFIX}{slug}:tokens")
}

/// The slug and part of a key made by [`google_client_key`] or [`google_tokens_key`].
#[must_use]
pub fn google_of_vault_key(key: &str) -> Option<(&str, GoogleVaultPart)> {
    let rest = key.strip_prefix(VAULT_PREFIX)?;
    let (slug, part) = if let Some(slug) = rest.strip_suffix(":client") {
        (slug, GoogleVaultPart::Client)
    } else {
        (rest.strip_suffix(":tokens")?, GoogleVaultPart::Tokens)
    };
    valid_google_slug(slug).then_some((slug, part))
}

/// Serde for `Zeroizing<String>`.
pub(crate) mod zstr {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(value: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(value)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
        String::deserialize(d).map(Zeroizing::new)
    }
}

/// Serde for `Option<Zeroizing<String>>`.
pub(crate) mod zstr_opt {
    use serde::{Deserialize, Deserializer};
    use zeroize::Zeroizing;

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Zeroizing<String>>, D::Error> {
        Option::<String>::deserialize(d).map(|value| value.map(Zeroizing::new))
    }
}

// ---------------------------------------------------------------------------------------------
// The client (`client_secret.json`)
// ---------------------------------------------------------------------------------------------

/// A Google Desktop OAuth client. No `Debug`: the secret must never be printed.
#[derive(Clone, Serialize, Deserialize)]
pub struct GoogleClient {
    pub client_id: String,
    #[serde(with = "zstr")]
    pub client_secret: Zeroizing<String>,
}

#[derive(Deserialize)]
struct ClientSecretFile {
    installed: Option<InstalledClient>,
    web: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct InstalledClient {
    client_id: String,
    #[serde(deserialize_with = "zstr::deserialize")]
    client_secret: Zeroizing<String>,
    auth_uri: Option<String>,
    token_uri: Option<String>,
}

fn invalid(message: &str) -> ConnectorError {
    ConnectorError::InvalidConfig(message.to_owned())
}

/// Exactly `https://accounts.google.com/o/oauth2/auth` or `.../v2/auth`.
fn is_google_auth_uri(raw: &str) -> bool {
    Url::parse(raw.trim()).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str() == Some("accounts.google.com")
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && matches!(url.path(), "/o/oauth2/auth" | "/o/oauth2/v2/auth")
    })
}

/// Exactly `https://oauth2.googleapis.com/token`.
fn is_google_token_uri(raw: &str) -> bool {
    Url::parse(raw.trim()).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str() == Some("oauth2.googleapis.com")
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == "/token"
    })
}

impl GoogleClient {
    /// Parses a Google Cloud *Desktop app* `client_secret_*.json`
    /// (`{"installed": {"client_id", "client_secret", "auth_uri", "token_uri", ...}}`).
    ///
    /// `auth_uri` and `token_uri` must be Google's own; the daemon uses its constants either way.
    /// Errors never quote the file.
    pub fn from_client_secret_json(raw: &[u8]) -> Result<Self, ConnectorError> {
        if raw.len() > MAX_CLIENT_SECRET_JSON_BYTES {
            return Err(invalid("client_secret.json is too large"));
        }
        let file: ClientSecretFile = serde_json::from_slice(raw)
            .map_err(|_| invalid("client_secret.json is not a Google OAuth client file"))?;
        let Some(installed) = file.installed else {
            return Err(if file.web.is_some() {
                invalid("this is a Web application client; create a Desktop app OAuth client instead")
            } else {
                invalid("client_secret.json has no \"installed\" (Desktop app) client")
            });
        };
        let client_id = installed.client_id.trim();
        if client_id.is_empty()
            || client_id.len() > MAX_CLIENT_ID_LEN
            || !client_id.ends_with(".apps.googleusercontent.com")
            || !client_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        {
            return Err(invalid("client_id is not a Google OAuth client ID"));
        }
        let secret = installed.client_secret.trim();
        if secret.is_empty()
            || secret.len() > MAX_CLIENT_SECRET_LEN
            || !secret.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(invalid("client_secret is missing or malformed"));
        }
        if !installed.auth_uri.as_deref().is_some_and(is_google_auth_uri) {
            return Err(invalid("auth_uri is not Google's authorization endpoint"));
        }
        if !installed.token_uri.as_deref().is_some_and(is_google_token_uri) {
            return Err(invalid("token_uri is not Google's token endpoint"));
        }
        Ok(Self {
            client_id: client_id.to_owned(),
            client_secret: Zeroizing::new(secret.to_owned()),
        })
    }

    fn to_vault_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ConnectorError> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|_| invalid("could not encode the client"))
    }

    fn from_vault_bytes(raw: &[u8]) -> Result<Self, ConnectorError> {
        serde_json::from_slice(raw).map_err(|_| invalid("stored Google client is unreadable"))
    }
}

// ---------------------------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------------------------

/// Whether a stored grant is usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoogleTokenStatus {
    Active,
    /// Google answered `invalid_grant`; nothing is sent to Google until the user reconnects.
    ReauthRequired,
}

/// The stored grant of one account. No `Debug`: the tokens must never be printed.
#[derive(Clone, Serialize, Deserialize)]
pub struct GoogleTokens {
    #[serde(with = "zstr")]
    pub access_token: Zeroizing<String>,
    #[serde(with = "zstr")]
    pub refresh_token: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
    pub granted_scopes: BTreeSet<GoogleScope>,
    pub status: GoogleTokenStatus,
}

impl GoogleTokens {
    fn to_vault_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ConnectorError> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|_| invalid("could not encode the tokens"))
    }

    fn from_vault_bytes(raw: &[u8]) -> Result<Self, ConnectorError> {
        serde_json::from_slice(raw).map_err(|_| invalid("stored Google tokens are unreadable"))
    }

    /// Usable without a refresh at `now` (more than [`EXPIRY_SKEW`] left).
    #[must_use]
    pub fn is_fresh_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at - EXPIRY_SKEW > now
    }
}

/// Only what may be shown: never a token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GoogleTokenSummary {
    pub status: GoogleTokenStatus,
    pub scopes: BTreeSet<GoogleScope>,
}

// ---------------------------------------------------------------------------------------------
// PKCE and state
// ---------------------------------------------------------------------------------------------

pub(crate) fn random_b64url_32() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    rand::rngs::OsRng.fill_bytes(bytes.as_mut());
    Zeroizing::new(Base64UrlUnpadded::encode_string(bytes.as_ref()))
}

/// RFC 7636 `S256`: `BASE64URL(SHA256(ASCII(code_verifier)))`.
#[must_use]
pub fn pkce_s256_challenge(verifier: &str) -> String {
    Base64UrlUnpadded::encode_string(&Sha256::digest(verifier.as_bytes()))
}

/// A started authorization, waiting for its callback. No `Debug`.
pub struct PendingAuthorization {
    pub slug: String,
    pub scopes: BTreeSet<GoogleScope>,
    pub redirect_uri: String,
    pub code_verifier: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
    /// A newly uploaded client, stored only once its consent succeeds, so that an abandoned
    /// consent never replaces a working client or its tokens. `None`: the stored client is used.
    pub new_client: Option<GoogleClient>,
}

/// What [`PendingAuthorizations::begin`] gives the caller to send the user to Google.
pub struct AuthorizationStart {
    pub authorize_url: Zeroizing<String>,
    pub expires_at: DateTime<Utc>,
}

/// Why a callback's `state` was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StateError {
    #[error("unknown or already used authorization state")]
    Unknown,
    #[error("the authorization expired; start again")]
    Expired,
}

/// Started authorizations, in RAM only. Each `state` is accepted at most once: the first callback
/// that names it removes it, whatever happens next (error, mismatch, failed exchange).
#[derive(Default)]
pub struct PendingAuthorizations {
    /// Keyed by `SHA-256(state)`, so that lookups do not compare the secret itself.
    entries: StdMutex<HashMap<[u8; 32], PendingAuthorization>>,
}

impl PendingAuthorizations {
    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], PendingAuthorization>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Creates a fresh `code_verifier` and `state` for the stored `client` and returns the URL to
    /// open.
    pub fn begin(
        &self,
        client: &GoogleClient,
        slug: &str,
        scopes: &BTreeSet<GoogleScope>,
        redirect_uri: &str,
        now: DateTime<Utc>,
    ) -> Result<AuthorizationStart, ConnectorError> {
        self.begin_inner(client, None, slug, scopes, redirect_uri, now)
    }

    /// Like [`Self::begin`] for a newly uploaded `client`, which travels with the authorization
    /// (see [`PendingAuthorization::new_client`]) instead of being stored now.
    pub fn begin_with_new_client(
        &self,
        client: GoogleClient,
        slug: &str,
        scopes: &BTreeSet<GoogleScope>,
        redirect_uri: &str,
        now: DateTime<Utc>,
    ) -> Result<AuthorizationStart, ConnectorError> {
        let carried = client.clone();
        self.begin_inner(&client, Some(carried), slug, scopes, redirect_uri, now)
    }

    fn begin_inner(
        &self,
        client: &GoogleClient,
        new_client: Option<GoogleClient>,
        slug: &str,
        scopes: &BTreeSet<GoogleScope>,
        redirect_uri: &str,
        now: DateTime<Utc>,
    ) -> Result<AuthorizationStart, ConnectorError> {
        if !valid_google_slug(slug) {
            return Err(invalid("invalid account slug"));
        }
        if scopes.is_empty() {
            return Err(invalid("choose at least one Google scope"));
        }
        let redirect = Url::parse(redirect_uri).map_err(|_| invalid("bad redirect URI"))?;
        if !is_loopback_redirect(&redirect) {
            return Err(invalid("the redirect URI must be http:// on a loopback IP address"));
        }
        let verifier = random_b64url_32();
        let state = random_b64url_32();
        let challenge = pkce_s256_challenge(&verifier);
        let scope = scopes
            .iter()
            .flat_map(|s| s.scope_urls().iter().copied())
            .collect::<Vec<_>>()
            .join(" ");
        let mut url = Url::parse(GOOGLE_AUTH_URL).map_err(|_| invalid("bad auth URL"))?;
        url.query_pairs_mut()
            .append_pair("client_id", &client.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", &scope)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state)
            .append_pair("access_type", "offline")
            // Do not merge previously granted scopes on re-authorization (Issue #115b B-R2-1).
            .append_pair("include_granted_scopes", "false")
            // Google returns a refresh token on every consent, so reconnecting always has one.
            .append_pair("prompt", "consent");
        let expires_at = now + PENDING_TTL;
        let pending = PendingAuthorization {
            slug: slug.to_owned(),
            scopes: scopes.clone(),
            redirect_uri: redirect_uri.to_owned(),
            code_verifier: verifier,
            expires_at,
            new_client,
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
        Ok(AuthorizationStart {
            authorize_url: Zeroizing::new(url.into()),
            expires_at,
        })
    }

    /// Takes (and so burns) the authorization named by `state`.
    pub fn take(
        &self,
        state: &str,
        now: DateTime<Utc>,
    ) -> Result<PendingAuthorization, StateError> {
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

    /// How many authorizations wait. For tests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `http://127.0.0.1:<port>/...` or `http://[::1]:<port>/...`, with an explicit port.
pub(crate) fn is_loopback_redirect(url: &Url) -> bool {
    use url::Host;
    let loopback_ip = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    url.scheme() == "http"
        && loopback_ip
        && url.port().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

// ---------------------------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------------------------

/// Which Google endpoint a form goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoogleEndpoint {
    Token,
    Revoke,
}

/// A response from Google: status code and (bounded) body.
pub struct GoogleResponse {
    pub status: u16,
    pub body: Zeroizing<Vec<u8>>,
}

/// Sends `application/x-www-form-urlencoded` forms to Google. Tests replace it so they never reach
/// Google; production uses [`HttpsGoogleTransport`].
#[async_trait]
pub trait GoogleOAuthTransport: Send + Sync {
    async fn post_form(
        &self,
        endpoint: GoogleEndpoint,
        form: &[(&str, &str)],
    ) -> Result<GoogleResponse, ConnectorError>;
}

/// Posts to the constant Google endpoints over the public-only HTTPS client (no redirects, no
/// proxy, every name resolved to public addresses only).
#[derive(Debug, Default, Clone, Copy)]
pub struct HttpsGoogleTransport;

#[async_trait]
impl GoogleOAuthTransport for HttpsGoogleTransport {
    async fn post_form(
        &self,
        endpoint: GoogleEndpoint,
        form: &[(&str, &str)],
    ) -> Result<GoogleResponse, ConnectorError> {
        let url = match endpoint {
            GoogleEndpoint::Token => GOOGLE_TOKEN_URL,
            GoogleEndpoint::Revoke => GOOGLE_REVOKE_URL,
        };
        let client = crate::http::build_public_http_client(TOKEN_TIMEOUT)?;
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
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(reqwest::header::ACCEPT, "application/json")
            .body(body.as_str().to_owned())
            .send()
            .await
            .map_err(|err| crate::http::map_reqwest_error("Google OAuth request failed", err))?;
        let status = response.status().as_u16();
        let body = crate::http::read_bounded_body(response, MAX_TOKEN_RESPONSE_BYTES).await?;
        Ok(GoogleResponse {
            status,
            body: Zeroizing::new(body),
        })
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(deserialize_with = "zstr::deserialize")]
    access_token: Zeroizing<String>,
    #[serde(default, deserialize_with = "zstr_opt::deserialize")]
    refresh_token: Option<Zeroizing<String>>,
    expires_in: Option<i64>,
    scope: Option<String>,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: Option<String>,
}

/// Why a token request failed. Never contains a token, a code or Google's free-text description.
#[derive(Debug, thiserror::Error)]
pub enum GoogleTokenError {
    /// Google refused the grant (`invalid_grant`): the user must connect the account again.
    #[error("Google needs the account to be reconnected")]
    ReauthRequired,
    #[error("no Google account is connected under this name")]
    NotConnected,
    /// Google refused the request otherwise (an OAuth error code such as `invalid_client`).
    #[error("Google refused the request ({0})")]
    Refused(String),
    #[error(transparent)]
    Connector(#[from] ConnectorError),
}

impl From<core_store::StoreError> for GoogleTokenError {
    fn from(err: core_store::StoreError) -> Self {
        Self::Connector(err.into())
    }
}

/// A short OAuth error code from Google, kept only if it looks like one (`invalid_grant`).
pub(crate) fn oauth_error_code(body: &[u8]) -> Option<String> {
    let code = serde_json::from_slice::<ErrorResponse>(body).ok()?.error?;
    (code.len() <= 64 && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        .then_some(code)
}

pub(crate) fn token_text_ok(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_TOKEN_LEN && value.bytes().all(|b| b.is_ascii_graphic())
}

async fn token_request(
    transport: &dyn GoogleOAuthTransport,
    form: &[(&str, &str)],
) -> Result<TokenResponse, GoogleTokenError> {
    let response = transport.post_form(GoogleEndpoint::Token, form).await?;
    if !(200..300).contains(&response.status) {
        return Err(match oauth_error_code(&response.body) {
            Some(code) if code == "invalid_grant" => GoogleTokenError::ReauthRequired,
            Some(code) => GoogleTokenError::Refused(code),
            None => GoogleTokenError::Connector(ConnectorError::Http(format!(
                "Google token endpoint answered HTTP {}",
                response.status
            ))),
        });
    }
    let parsed: TokenResponse = serde_json::from_slice(&response.body).map_err(|_| {
        ConnectorError::ParseError("unexpected response from Google's token endpoint".to_owned())
    })?;
    if !token_text_ok(&parsed.access_token)
        || parsed
            .refresh_token
            .as_deref()
            .is_some_and(|token| !token_text_ok(token))
    {
        return Err(ConnectorError::ParseError(
            "malformed token in Google's response".to_owned(),
        )
        .into());
    }
    Ok(parsed)
}

fn expires_at(now: DateTime<Utc>, expires_in: Option<i64>) -> DateTime<Utc> {
    // Google says 3599 s. Unknown or absurd values count as one hour, clamped to a sane range.
    let secs = expires_in.unwrap_or(3600).clamp(0, 24 * 3600);
    now + chrono::Duration::seconds(secs)
}

/// Exchanges an authorization `code` and its `code_verifier` for tokens (RFC 7636 §4.5).
pub async fn exchange_code(
    transport: &dyn GoogleOAuthTransport,
    client: &GoogleClient,
    pending: &PendingAuthorization,
    code: &str,
    now: DateTime<Utc>,
) -> Result<GoogleTokens, GoogleTokenError> {
    if !token_text_ok(code) {
        return Err(GoogleTokenError::Connector(invalid("malformed authorization code")));
    }
    let response = token_request(
        transport,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", &pending.code_verifier),
            ("redirect_uri", &pending.redirect_uri),
            ("client_id", &client.client_id),
            ("client_secret", &client.client_secret),
        ],
    )
    .await?;
    let Some(refresh_token) = response.refresh_token else {
        return Err(ConnectorError::ParseError(
            "Google returned no refresh token".to_owned(),
        )
        .into());
    };
    let granted_scopes = match response.scope.as_deref() {
        // Issue #115b review (B2): Google OAuth grants are cumulative, so intersect with the
        // scopes requested in `pending.scopes` to ensure narrowing always removes dropped write
        // scopes locally and a token response can never widen permissions beyond what was asked.
        Some(scope) => GoogleScope::granted_from(scope)
            .intersection(&pending.scopes)
            .copied()
            .collect(),
        None => pending.scopes.clone(),
    };
    Ok(GoogleTokens {
        access_token: response.access_token,
        refresh_token,
        expires_at: expires_at(now, response.expires_in),
        granted_scopes,
        status: GoogleTokenStatus::Active,
    })
}

// ---------------------------------------------------------------------------------------------
// The token provider
// ---------------------------------------------------------------------------------------------

/// Loads, refreshes, stores and forgets Google grants.
///
/// Every read-modify-write of one account's vault entries happens under that account's
/// `tokio::sync::Mutex`, so concurrent pollers trigger one refresh, and a disconnect or reconnect
/// never interleaves with a refresh that would write stale tokens back.
pub struct GoogleTokenProvider {
    vault: Arc<dyn SecretVaultStore>,
    insights: Arc<dyn InsightStore>,
    transport: Arc<dyn GoogleOAuthTransport>,
    locks: StdMutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl GoogleTokenProvider {
    #[must_use]
    pub fn new(
        vault: Arc<dyn SecretVaultStore>,
        insights: Arc<dyn InsightStore>,
        transport: Arc<dyn GoogleOAuthTransport>,
    ) -> Self {
        Self {
            vault,
            insights,
            transport,
            locks: StdMutex::default(),
        }
    }

    #[must_use]
    pub fn transport(&self) -> &dyn GoogleOAuthTransport {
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

    pub async fn load_client(&self, slug: &str) -> Result<Option<GoogleClient>, ConnectorError> {
        match self.vault.get_secret(&google_client_key(slug)).await? {
            Some(raw) => GoogleClient::from_vault_bytes(&raw).map(Some),
            None => Ok(None),
        }
    }

    /// Stores the client. Caller holds [`Self::lock`].
    pub async fn store_client(&self, slug: &str, client: &GoogleClient) -> Result<(), ConnectorError> {
        let bytes = client.to_vault_bytes()?;
        self.vault.put_secret(&google_client_key(slug), &bytes).await?;
        Ok(())
    }

    async fn load_tokens(&self, slug: &str) -> Result<Option<GoogleTokens>, ConnectorError> {
        match self.vault.get_secret(&google_tokens_key(slug)).await? {
            Some(raw) => GoogleTokens::from_vault_bytes(&raw).map(Some),
            None => Ok(None),
        }
    }

    /// Stores tokens. Caller holds [`Self::lock`].
    pub async fn store_tokens(&self, slug: &str, tokens: &GoogleTokens) -> Result<(), ConnectorError> {
        let bytes = tokens.to_vault_bytes()?;
        self.vault.put_secret(&google_tokens_key(slug), &bytes).await?;
        Ok(())
    }

    /// The refresh token, for revocation. Caller holds [`Self::lock`].
    pub async fn refresh_token(&self, slug: &str) -> Result<Option<Zeroizing<String>>, ConnectorError> {
        Ok(self.load_tokens(slug).await?.map(|tokens| tokens.refresh_token))
    }

    /// Status and scopes only.
    pub async fn summary(&self, slug: &str) -> Result<Option<GoogleTokenSummary>, ConnectorError> {
        Ok(self.load_tokens(slug).await?.map(|tokens| GoogleTokenSummary {
            status: tokens.status,
            scopes: tokens.granted_scopes,
        }))
    }

    /// Removes both vault entries. Caller holds [`Self::lock`]. `true` if anything was there.
    ///
    /// Both deletes always run, so a failure on the client never leaves the refresh token behind;
    /// the first error is returned after both.
    pub async fn forget(&self, slug: &str) -> Result<bool, ConnectorError> {
        let client = self.vault.delete_secret(&google_client_key(slug)).await;
        let tokens = self.vault.delete_secret(&google_tokens_key(slug)).await;
        Ok(client? | tokens?)
    }

    /// A usable access token for `slug`, refreshing it first if it expires within
    /// [`EXPIRY_SKEW`]. Concurrent callers for one account share a single refresh.
    pub async fn access_token(
        &self,
        slug: &str,
        now: DateTime<Utc>,
    ) -> Result<Zeroizing<String>, GoogleTokenError> {
        let _guard = self.lock(slug).await;
        let Some(mut tokens) = self.load_tokens(slug).await? else {
            return Err(GoogleTokenError::NotConnected);
        };
        if tokens.status == GoogleTokenStatus::ReauthRequired {
            // Stop hammering Google until the user connects again.
            return Err(GoogleTokenError::ReauthRequired);
        }
        if tokens.is_fresh_at(now) {
            return Ok(tokens.access_token);
        }
        let Some(client) = self.load_client(slug).await? else {
            return Err(GoogleTokenError::NotConnected);
        };
        let refreshed = token_request(
            self.transport.as_ref(),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &tokens.refresh_token),
                ("client_id", &client.client_id),
                ("client_secret", &client.client_secret),
            ],
        )
        .await;
        match refreshed {
            Ok(response) => {
                tokens.access_token = response.access_token;
                // Google may rotate the refresh token; when it leaves it out, the old one stays.
                if let Some(rotated) = response.refresh_token {
                    tokens.refresh_token = rotated;
                }
                if let Some(scope) = response.scope.as_deref() {
                    // Issue #115b review (B2): a token refresh may only narrow scopes, never
                    // re-widen a narrowed grant with previously dropped write scopes.
                    tokens.granted_scopes = GoogleScope::granted_from(scope)
                        .intersection(&tokens.granted_scopes)
                        .copied()
                        .collect();
                }
                tokens.expires_at = expires_at(now, response.expires_in);
                self.store_tokens(slug, &tokens).await?;
                Ok(tokens.access_token)
            }
            Err(GoogleTokenError::ReauthRequired) => {
                tokens.status = GoogleTokenStatus::ReauthRequired;
                self.store_tokens(slug, &tokens).await?;
                tracing::warn!(%slug, "Google refused the refresh token; reconnect required");
                if let Err(err) = self.reauth_insight(slug, now).await {
                    tracing::warn!(%slug, error = %err, "could not record the reconnect insight");
                }
                Err(GoogleTokenError::ReauthRequired)
            }
            Err(err) => Err(err),
        }
    }

    /// One "reconnect Google" insight per account and cooldown (fingerprint `google_reauth:<slug>`).
    async fn reauth_insight(&self, slug: &str, now: DateTime<Utc>) -> Result<(), ConnectorError> {
        let fingerprint = format!("google_reauth:{slug}");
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
            title: "Reconnect your Google account".to_owned(),
            body: format!(
                "Google stopped accepting access for the account \"{slug}\" (access was revoked, or a \
                 Testing-mode grant expired after 7 days). Open Setup and choose Reconnect to resume syncing."
            ),
            redacted_summary: "A connected account needs to be reconnected.".to_owned(),
            domain: DomainTag::Email,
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

impl fmt::Debug for GoogleTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleTokenProvider").finish_non_exhaustive()
    }
}

/// Best-effort RFC 7009 revocation of a grant. Revoking the refresh token ends the whole grant.
pub async fn revoke_token(
    transport: &dyn GoogleOAuthTransport,
    token: &str,
) -> Result<(), ConnectorError> {
    let response = transport
        .post_form(GoogleEndpoint::Revoke, &[("token", token)])
        .await?;
    if (200..300).contains(&response.status) {
        Ok(())
    } else {
        Err(ConnectorError::Http(format!(
            "Google revoke endpoint answered HTTP {}",
            response.status
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use core_store::{InsightFilter, SqliteStore, StoreKey};

    use super::*;

    const CLIENT_ID: &str = "123-abc.apps.googleusercontent.com";
    const CLIENT_SECRET: &str = "GOCSPX-supersecretvalue";

    fn client_json(auth: &str, token: &str) -> String {
        format!(
            r#"{{"installed":{{"client_id":"{CLIENT_ID}","project_id":"p","auth_uri":"{auth}","token_uri":"{token}","auth_provider_x509_cert_url":"https://www.googleapis.com/oauth2/v1/certs","client_secret":"{CLIENT_SECRET}","redirect_uris":["http://localhost"]}}}}"#
        )
    }

    fn good_client() -> GoogleClient {
        GoogleClient::from_client_secret_json(
            client_json("https://accounts.google.com/o/oauth2/auth", GOOGLE_TOKEN_URL).as_bytes(),
        )
        .expect("client")
    }

    #[test]
    fn rfc7636_appendix_b_vector() {
        assert_eq!(
            pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn client_file_accepts_only_google_endpoints() {
        let client = good_client();
        assert_eq!(client.client_id, CLIENT_ID);
        assert_eq!(client.client_secret.as_str(), CLIENT_SECRET);
        assert!(GoogleClient::from_client_secret_json(
            client_json("https://accounts.google.com/o/oauth2/v2/auth", GOOGLE_TOKEN_URL).as_bytes()
        )
        .is_ok());
        for (auth, token) in [
            ("https://evil.example/o/oauth2/auth", GOOGLE_TOKEN_URL),
            ("http://accounts.google.com/o/oauth2/auth", GOOGLE_TOKEN_URL),
            ("https://accounts.google.com.evil.example/o/oauth2/auth", GOOGLE_TOKEN_URL),
            ("https://accounts.google.com:8443/o/oauth2/auth", GOOGLE_TOKEN_URL),
            ("https://user@accounts.google.com/o/oauth2/auth", GOOGLE_TOKEN_URL),
            ("https://accounts.google.com/o/oauth2/auth", "https://evil.example/token"),
            ("https://accounts.google.com/o/oauth2/auth", "http://oauth2.googleapis.com/token"),
            ("https://accounts.google.com/o/oauth2/auth", "https://127.0.0.1/token"),
            ("https://accounts.google.com/o/oauth2/auth", "https://oauth2.googleapis.com/token?x=1"),
            ("https://accounts.google.com/o/oauth2/auth", "https://oauth2.googleapis.com/revoke"),
        ] {
            let err = GoogleClient::from_client_secret_json(client_json(auth, token).as_bytes())
                .err()
                .unwrap_or_else(|| panic!("accepted {auth} {token}"));
            assert!(!err.to_string().contains(CLIENT_SECRET));
        }
        let web = r#"{"web":{"client_id":"x.apps.googleusercontent.com","client_secret":"s"}}"#;
        assert!(GoogleClient::from_client_secret_json(web.as_bytes())
            .err()
            .is_some_and(|e| e.to_string().contains("Desktop")));
        let bad_id = client_json("https://accounts.google.com/o/oauth2/auth", GOOGLE_TOKEN_URL)
            .replace(CLIENT_ID, "evil\"<script>");
        assert!(GoogleClient::from_client_secret_json(bad_id.as_bytes()).is_err());
        let huge = vec![b' '; MAX_CLIENT_SECRET_JSON_BYTES + 1];
        assert!(GoogleClient::from_client_secret_json(&huge).is_err());
        // A parse error never quotes the file.
        let err = GoogleClient::from_client_secret_json(format!("{{\"{CLIENT_SECRET}").as_bytes())
            .err()
            .expect("error");
        assert!(!err.to_string().contains(CLIENT_SECRET));
    }

    #[test]
    fn vault_keys_round_trip() {
        assert_eq!(google_client_key("work"), "connector:google_oauth:work:client");
        assert_eq!(
            google_of_vault_key("connector:google_oauth:work:tokens"),
            Some(("work", GoogleVaultPart::Tokens))
        );
        assert_eq!(
            google_of_vault_key("connector:google_oauth:work:client"),
            Some(("work", GoogleVaultPart::Client))
        );
        assert_eq!(google_of_vault_key("connector:google_oauth:Bad:client"), None);
        assert_eq!(google_of_vault_key("connector:google_oauth:status:client"), None);
        assert_eq!(google_of_vault_key("connector:imap:work"), None);
        assert!(!valid_google_slug("oauth"));
    }

    #[test]
    fn granted_scopes_need_every_url_of_a_choice() {
        let all_health = GoogleScope::HealthReadonly.scope_urls().join(" ");
        let granted = GoogleScope::granted_from(&format!(
            "openid https://www.googleapis.com/auth/gmail.readonly {all_health}"
        ));
        assert_eq!(
            granted,
            BTreeSet::from([GoogleScope::GmailReadonly, GoogleScope::HealthReadonly])
        );
        let partial = GoogleScope::HealthReadonly.scope_urls()[0];
        assert!(GoogleScope::granted_from(partial).is_empty());

        // Issue #115b (ADR-064): opt-in write scopes parse cleanly and are excluded from READ_ONLY.
        let write_granted = GoogleScope::granted_from(
            "https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/calendar.events",
        );
        assert_eq!(
            write_granted,
            BTreeSet::from([GoogleScope::GmailSend, GoogleScope::CalendarEvents])
        );
        assert!(GoogleScope::GmailSend.is_write());
        assert!(GoogleScope::CalendarEvents.is_write());
        assert!(GoogleScope::READ_ONLY.iter().all(|s| !s.is_write()));
        assert!(!GoogleScope::READ_ONLY.contains(&GoogleScope::GmailSend));
        assert!(!GoogleScope::READ_ONLY.contains(&GoogleScope::CalendarEvents));
    }

    #[test]
    fn begin_builds_an_s256_url_and_refuses_non_loopback_redirects() {
        let pending = PendingAuthorizations::default();
        let now = Utc::now();
        let scopes = BTreeSet::from([GoogleScope::GmailReadonly, GoogleScope::CalendarReadonly]);
        let redirect = format!("http://127.0.0.1:8420{GOOGLE_CALLBACK_PATH}");
        let start = pending
            .begin(&good_client(), "google", &scopes, &redirect, now)
            .expect("start");
        let url = Url::parse(&start.authorize_url).expect("url");
        assert_eq!(url.origin().ascii_serialization(), "https://accounts.google.com");
        let query: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["redirect_uri"], redirect);
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["access_type"], "offline");
        assert!(!start.authorize_url.contains(CLIENT_SECRET));
        assert_eq!(query["state"].len(), 43);
        assert_eq!(query["code_challenge"].len(), 43);
        let taken = pending.take(&query["state"], now).expect("pending");
        // The challenge sent to Google is S256 of the verifier kept here, and nothing else.
        assert_eq!(pkce_s256_challenge(&taken.code_verifier), query["code_challenge"]);
        assert_ne!(taken.code_verifier.as_str(), query["code_challenge"]);
        assert_eq!(taken.code_verifier.len(), 43);
        assert!(!query["scope"].is_empty());

        for bad in [
            format!("http://localhost:8420{GOOGLE_CALLBACK_PATH}"),
            format!("http://192.168.1.2:8420{GOOGLE_CALLBACK_PATH}"),
            format!("https://127.0.0.1:8420{GOOGLE_CALLBACK_PATH}"),
            format!("http://127.0.0.1{GOOGLE_CALLBACK_PATH}"),
            "http://evil.example:8420/cb".to_owned(),
        ] {
            assert!(pending.begin(&good_client(), "google", &scopes, &bad, now).is_err(), "{bad}");
        }
        assert!(pending
            .begin(&good_client(), "google", &BTreeSet::new(), &redirect, now)
            .is_err());
    }

    fn start_state(pending: &PendingAuthorizations, now: DateTime<Utc>) -> String {
        let start = pending
            .begin(
                &good_client(),
                "google",
                &BTreeSet::from([GoogleScope::GmailReadonly]),
                &format!("http://127.0.0.1:8420{GOOGLE_CALLBACK_PATH}"),
                now,
            )
            .expect("start");
        Url::parse(&start.authorize_url)
            .expect("url")
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned()
    }

    #[test]
    fn state_is_single_use_and_expires() {
        let pending = PendingAuthorizations::default();
        let now = Utc::now();
        let state = start_state(&pending, now);
        // A wrong state takes nothing.
        assert_eq!(pending.take("not-the-state", now).err(), Some(StateError::Unknown));
        assert_eq!(pending.len(), 1);
        assert!(pending.take(&state, now).is_ok());
        // Replay: burned on first use.
        assert_eq!(pending.take(&state, now).err(), Some(StateError::Unknown));

        let state = start_state(&pending, now);
        let later = now + PENDING_TTL + chrono::Duration::seconds(1);
        assert_eq!(pending.take(&state, later).err(), Some(StateError::Expired));
        // Expired is burned too.
        assert_eq!(pending.take(&state, now).err(), Some(StateError::Unknown));
    }

    #[test]
    fn pending_authorizations_are_capped() {
        let pending = PendingAuthorizations::default();
        let now = Utc::now();
        let first = start_state(&pending, now);
        for i in 0..MAX_PENDING_AUTHORIZATIONS + 5 {
            start_state(&pending, now + chrono::Duration::seconds(i as i64 + 1));
        }
        assert_eq!(pending.len(), MAX_PENDING_AUTHORIZATIONS);
        assert_eq!(pending.take(&first, now).err(), Some(StateError::Unknown));
        pending.forget_slug("google");
        assert!(pending.is_empty());
    }

    /// Answers like Google, counting requests and recording forms (with secrets, for assertions).
    struct FakeGoogle {
        calls: AtomicUsize,
        delay: Duration,
        reply: StdMutex<(u16, String)>,
        forms: StdMutex<Vec<Vec<(String, String)>>>,
    }

    impl FakeGoogle {
        fn new(status: u16, body: &str) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                delay: Duration::from_millis(50),
                reply: StdMutex::new((status, body.to_owned())),
                forms: StdMutex::default(),
            })
        }
    }

    #[async_trait]
    impl GoogleOAuthTransport for FakeGoogle {
        async fn post_form(
            &self,
            _endpoint: GoogleEndpoint,
            form: &[(&str, &str)],
        ) -> Result<GoogleResponse, ConnectorError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.forms.lock().expect("forms").push(
                form.iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            );
            tokio::time::sleep(self.delay).await;
            let (status, body) = self.reply.lock().expect("reply").clone();
            Ok(GoogleResponse {
                status,
                body: Zeroizing::new(body.into_bytes()),
            })
        }
    }

    async fn provider(fake: &Arc<FakeGoogle>) -> (GoogleTokenProvider, Arc<SqliteStore>) {
        let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([9; 32])).expect("store"));
        let provider = GoogleTokenProvider::new(
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
            Arc::clone(fake) as _,
        );
        provider.store_client("google", &good_client()).await.expect("client");
        (provider, store)
    }

    fn tokens(expires_at: DateTime<Utc>) -> GoogleTokens {
        GoogleTokens {
            access_token: Zeroizing::new("ya29.old-access".to_owned()),
            refresh_token: Zeroizing::new("1//old-refresh".to_owned()),
            expires_at,
            granted_scopes: BTreeSet::from([GoogleScope::GmailReadonly]),
            status: GoogleTokenStatus::Active,
        }
    }

    #[tokio::test]
    async fn exchange_sends_verifier_and_parses_tokens() {
        let fake = FakeGoogle::new(
            200,
            r#"{"access_token":"ya29.new","expires_in":3599,"refresh_token":"1//r","scope":"https://www.googleapis.com/auth/gmail.readonly","token_type":"Bearer"}"#,
        );
        let pending = PendingAuthorizations::default();
        let now = Utc::now();
        let state = start_state(&pending, now);
        let taken = pending.take(&state, now).expect("pending");
        let tokens = exchange_code(fake.as_ref(), &good_client(), &taken, "4/code", now)
            .await
            .expect("tokens");
        assert_eq!(tokens.access_token.as_str(), "ya29.new");
        assert_eq!(tokens.refresh_token.as_str(), "1//r");
        assert_eq!(tokens.granted_scopes, BTreeSet::from([GoogleScope::GmailReadonly]));
        let form = fake.forms.lock().expect("forms")[0].clone();
        let form: HashMap<_, _> = form.into_iter().collect();
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["code_verifier"], taken.code_verifier.as_str());
        assert_eq!(form["redirect_uri"], taken.redirect_uri);

        // No refresh token: refused rather than stored half-connected.
        *fake.reply.lock().expect("reply") =
            (200, r#"{"access_token":"ya29.new","expires_in":3599}"#.to_owned());
        assert!(exchange_code(fake.as_ref(), &good_client(), &taken, "4/code", now)
            .await
            .is_err());
    }

    /// Ten pollers see an expired token at once: Google gets exactly one refresh.
    #[tokio::test]
    async fn concurrent_expired_pollers_share_one_refresh() {
        let fake = FakeGoogle::new(
            200,
            r#"{"access_token":"ya29.fresh","expires_in":3599,"token_type":"Bearer"}"#,
        );
        let (provider, _store) = provider(&fake).await;
        let now = Utc::now();
        // Inside the 60 s skew: counts as expired.
        provider
            .store_tokens("google", &tokens(now + chrono::Duration::seconds(30)))
            .await
            .expect("tokens");
        let provider = Arc::new(provider);
        let mut tasks = Vec::new();
        for _ in 0..10 {
            let provider = Arc::clone(&provider);
            tasks.push(tokio::spawn(async move { provider.access_token("google", now).await }));
        }
        for task in tasks {
            let token = task.await.expect("join").expect("token");
            assert_eq!(token.as_str(), "ya29.fresh");
        }
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
        // The refresh token was kept, because Google left it out.
        let refresh = provider.refresh_token("google").await.expect("load").expect("tokens");
        assert_eq!(refresh.as_str(), "1//old-refresh");
    }

    #[tokio::test]
    async fn fresh_tokens_are_not_refreshed_and_rotation_is_persisted() {
        let fake = FakeGoogle::new(
            200,
            r#"{"access_token":"ya29.fresh","expires_in":3599,"refresh_token":"1//rotated"}"#,
        );
        let (provider, _store) = provider(&fake).await;
        let now = Utc::now();
        provider
            .store_tokens("google", &tokens(now + chrono::Duration::seconds(120)))
            .await
            .expect("tokens");
        let token = provider.access_token("google", now).await.expect("token");
        assert_eq!(token.as_str(), "ya29.old-access");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 0);

        let later = now + chrono::Duration::seconds(61);
        let token = provider.access_token("google", later).await.expect("token");
        assert_eq!(token.as_str(), "ya29.fresh");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
        let refresh = provider.refresh_token("google").await.expect("load").expect("tokens");
        assert_eq!(refresh.as_str(), "1//rotated");
    }

    /// `invalid_grant` marks the account, emits one insight however many pollers hit it, and then
    /// stops talking to Google.
    #[tokio::test]
    async fn invalid_grant_marks_reauth_once_and_stops_hammering() {
        let fake = FakeGoogle::new(
            400,
            r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#,
        );
        let (provider, store) = provider(&fake).await;
        let now = Utc::now();
        provider
            .store_tokens("google", &tokens(now - chrono::Duration::seconds(5)))
            .await
            .expect("tokens");
        let provider = Arc::new(provider);
        let mut tasks = Vec::new();
        for _ in 0..5 {
            let provider = Arc::clone(&provider);
            tasks.push(tokio::spawn(async move { provider.access_token("google", now).await }));
        }
        for task in tasks {
            let err = task.await.expect("join").expect_err("refused");
            assert!(matches!(err, GoogleTokenError::ReauthRequired), "{err}");
        }
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
        // Later polls do not reach Google either.
        for _ in 0..3 {
            assert!(provider
                .access_token("google", now + chrono::Duration::minutes(5))
                .await
                .is_err());
        }
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
        let summary = provider.summary("google").await.expect("load").expect("tokens");
        assert_eq!(summary.status, GoogleTokenStatus::ReauthRequired);

        // Reconnected, and refused again within the cooldown: still one insight.
        provider
            .store_tokens("google", &tokens(now - chrono::Duration::seconds(5)))
            .await
            .expect("tokens");
        assert!(provider.access_token("google", now).await.is_err());
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);

        let insights = store
            .list_insights(&InsightFilter::default())
            .await
            .expect("insights");
        assert_eq!(insights.len(), 1);
        assert_eq!(insights[0].fingerprint, "google_reauth:google");
        for text in [&insights[0].body, &insights[0].title, &insights[0].redacted_summary] {
            assert!(!text.contains("old-refresh") && !text.contains(CLIENT_SECRET));
        }
    }

    #[tokio::test]
    async fn other_errors_do_not_mark_reauth_and_never_leak() {
        let fake = FakeGoogle::new(500, "upstream broke: 1//old-refresh");
        let (provider, _store) = provider(&fake).await;
        let now = Utc::now();
        provider
            .store_tokens("google", &tokens(now - chrono::Duration::seconds(5)))
            .await
            .expect("tokens");
        let err = provider.access_token("google", now).await.expect_err("error");
        let text = format!("{err} {err:?}");
        assert!(!text.contains("old-refresh") && !text.contains(CLIENT_SECRET), "{text}");
        let summary = provider.summary("google").await.expect("load").expect("tokens");
        assert_eq!(summary.status, GoogleTokenStatus::Active);

        *fake.reply.lock().expect("reply") = (
            401,
            r#"{"error":"invalid_client","error_description":"secret 1//old-refresh"}"#.to_owned(),
        );
        let err = provider.access_token("google", now).await.expect_err("error");
        assert!(matches!(&err, GoogleTokenError::Refused(code) if code == "invalid_client"));
        assert!(!format!("{err:?}").contains("old-refresh"));
        assert!(matches!(
            provider.access_token("other", now).await,
            Err(GoogleTokenError::NotConnected)
        ));
    }

    #[tokio::test]
    async fn forget_wipes_client_and_tokens() {
        let fake = FakeGoogle::new(200, "{}");
        let (provider, store) = provider(&fake).await;
        let now = Utc::now();
        provider
            .store_tokens("google", &tokens(now))
            .await
            .expect("tokens");
        let keys = store.list_secret_keys().await.expect("keys");
        assert!(keys.contains(&google_client_key("google")));
        assert!(keys.contains(&google_tokens_key("google")));
        assert!(provider.forget("google").await.expect("forget"));
        assert!(provider.load_client("google").await.expect("load").is_none());
        assert!(provider.summary("google").await.expect("load").is_none());
        assert!(!provider.forget("google").await.expect("forget"));
    }

    /// A vault whose deletes of `:client` keys fail.
    struct FailingClientDelete(Arc<SqliteStore>);

    #[async_trait]
    impl SecretVaultStore for FailingClientDelete {
        async fn put_secret(&self, key: &str, value: &[u8]) -> core_store::StoreResult<()> {
            self.0.put_secret(key, value).await
        }
        async fn get_secret(&self, key: &str) -> core_store::StoreResult<Option<Zeroizing<Vec<u8>>>> {
            self.0.get_secret(key).await
        }
        async fn delete_secret(&self, key: &str) -> core_store::StoreResult<bool> {
            if key.ends_with(":client") {
                return Err(core_store::StoreError::NotFound("injected fault".to_owned()));
            }
            self.0.delete_secret(key).await
        }
        async fn list_secret_keys(&self) -> core_store::StoreResult<Vec<String>> {
            self.0.list_secret_keys().await
        }
    }

    /// S2: a failing first delete never leaves the refresh token behind.
    #[tokio::test]
    async fn forget_deletes_the_tokens_even_when_the_client_delete_fails() {
        let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([8; 32])).expect("store"));
        let provider = GoogleTokenProvider::new(
            Arc::new(FailingClientDelete(Arc::clone(&store))),
            Arc::clone(&store) as _,
            FakeGoogle::new(200, "{}") as _,
        );
        provider.store_client("google", &good_client()).await.expect("client");
        provider.store_tokens("google", &tokens(Utc::now())).await.expect("tokens");
        assert!(provider.forget("google").await.is_err());
        assert!(store.get_secret(&google_tokens_key("google")).await.expect("get").is_none());
    }

    /// Issue #115b review (B2): Google OAuth grants are cumulative, so when the user narrows
    /// scopes (requesting only `GmailReadonly`), `exchange_code` and `access_token` refresh MUST
    /// intersect Google's returned `scope` string with requested/stored scopes so dropped write
    /// scopes (`GmailSend`) can never survive or re-appear.
    #[tokio::test]
    async fn exchange_and_refresh_intersect_cumulative_scopes_to_drop_write_scopes() {
        let now = Utc::now();
        let pending_store = PendingAuthorizations::default();
        let redirect = format!("http://127.0.0.1:8420{GOOGLE_CALLBACK_PATH}");
        let start = pending_store
            .begin(
                &good_client(),
                "google",
                &BTreeSet::from([GoogleScope::GmailReadonly]),
                &redirect,
                now,
            )
            .expect("start");
        let state = Url::parse(&start.authorize_url)
            .expect("url")
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();
        let pending = pending_store.take(&state, now).expect("pending");

        let fake = FakeGoogle::new(
            200,
            r#"{"access_token":"ya29.narrowed","expires_in":3599,"refresh_token":"1//narrowed","scope":"https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.send"}"#,
        );
        let exchanged = exchange_code(fake.as_ref(), &good_client(), &pending, "auth-code", now)
            .await
            .expect("exchange");
        assert_eq!(
            exchanged.granted_scopes,
            BTreeSet::from([GoogleScope::GmailReadonly]),
            "exchange_code must intersect with pending.scopes and drop unrequested GmailSend"
        );

        let store = Arc::new(
            SqliteStore::open_in_memory(StoreKey::from_bytes([77; 32])).expect("store"),
        );
        let refresh_fake = FakeGoogle::new(
            200,
            r#"{"access_token":"ya29.refreshed","expires_in":3599,"scope":"https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.send"}"#,
        );
        let provider = GoogleTokenProvider::new(
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
            refresh_fake,
        );
        provider.store_client("google", &good_client()).await.expect("client");
        provider
            .store_tokens(
                "google",
                &GoogleTokens {
                    expires_at: now - chrono::Duration::minutes(5),
                    ..exchanged
                },
            )
            .await
            .expect("tokens");
        let _ = provider.access_token("google", now).await.expect("refresh");
        let summary = provider.summary("google").await.expect("summary").expect("exists");
        assert_eq!(
            summary.scopes,
            BTreeSet::from([GoogleScope::GmailReadonly]),
            "token refresh must never re-widen narrowed scopes with dropped GmailSend"
        );
    }
}
