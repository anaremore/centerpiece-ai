//! Native Google Workspace pull sync (Issue #13c): Gmail (`historyId`), Calendar v3
//! (`syncToken`), Tasks v1 (`updatedMin`) and Contacts (People API `syncToken`).
//!
//! Every poller is read-only and built on [`GoogleTokenProvider`]: each request asks it for an
//! access token, so a refresh happens once per account however many pollers run. Requests go
//! through the swappable [`GoogleApiTransport`] ([`HttpsGoogleApiTransport`] in production:
//! `https_only`, public-only DNS, no proxy, no redirects, bounded bodies) to the base URLs in
//! [`GoogleApiEndpoints`], so tests never reach Google.
//!
//! Every record written is `TrustTaint::UntrustedExternal`: mail, events, tasks and contacts are
//! written by other people and must never be able to mint profile proposals or steer tools.
//!
//! Sync cursors live under namespaced slugs (`google:<account>:gmail`, `…:calendar`, `…:tasks`,
//! `…:contacts`). Vault connector slugs cannot contain `:`, so a Google cursor never collides with
//! an `imap`, `caldav`, `simplefin` or `jmap` cursor of the same name.
//!
//! Errors never carry a token, a response body or a URL: only the HTTP status and what was asked.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use core_store::{SyncCursor, SyncCursorStore, TaskStore};
use core_types::{
    CalendarEventRecord, CalendarEventStatus, DomainTag, EmailRecord, MemoryEntry, RawCapture,
    TaskItem, TaskStatus, TrustTaint, MAX_EMAIL_SNIPPET_CHARS,
};
use reqwest::header::{ACCEPT, AUTHORIZATION};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;

use crate::error::ConnectorError;
use crate::http::{
    build_bearer_header, build_public_http_client, cursor_scope_hash, finalize_capped_errors,
    map_reqwest_error, push_capped_error, read_bounded_body, require_public_https,
    DEFAULT_HTTP_TIMEOUT,
};
use crate::ingest::{
    compute_dedup_key, deterministic_uuid, IngestItem, IngestRecord, IngestSink, IngestStats,
    IngestStore,
};
use crate::oauth::{
    valid_google_slug, GoogleScope, GoogleTokenError, GoogleTokenProvider, GoogleTokenStatus,
};
use crate::google_health::GoogleHealthPoller;
use crate::webhook::validate_timestamp_bounds;

/// Largest accepted Google API response.
pub const MAX_GOOGLE_API_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Largest plain-text body or description kept per message or event.
pub const MAX_GOOGLE_BODY_BYTES: usize = 8 * 1024;
/// Messages listed when there is no usable `historyId` (first sync, or `404` expired history).
pub const MAX_GMAIL_INITIAL_MESSAGES: usize = 50;
/// Messages fetched in one incremental poll; a larger burst keeps the first ones.
pub const MAX_GMAIL_MESSAGES_PER_POLL: usize = 200;
const MAX_GMAIL_HISTORY_PAGES: usize = 10;
/// Calendars synced per account (primary plus those selected in Google Calendar).
pub const MAX_GOOGLE_CALENDARS: usize = 10;
const MAX_EVENT_PAGES: usize = 20;
/// How far back the first calendar sync (and a `410 Gone` resync) looks.
pub const CALENDAR_INITIAL_LOOKBACK_DAYS: i64 = 30;
/// How far ahead a full calendar sync expands `singleEvents=true` recurrences so infinite
/// recurring series (e.g. weekly/monthly reminders) cannot flood `MAX_EVENT_PAGES` or push
/// near-term events out of the calendar card scan window.
pub const CALENDAR_INITIAL_LOOKAHEAD_DAYS: i64 = 180;
pub const MAX_GOOGLE_TASK_LISTS: usize = 20;
const MAX_TASK_PAGES: usize = 10;
const MAX_CONTACT_PAGES: usize = 20;
const MAX_CONTACT_VALUES: usize = 5;
const MAX_CONTACT_FIELD_BYTES: usize = 256;
/// Largest text of one contact memory.
pub const MAX_CONTACT_CONTENT_BYTES: usize = 2 * 1024;
const MAX_TEXT_FIELD_BYTES: usize = 1024;
const MAX_ID_LEN: usize = 1024;
/// `updatedMin` overlap so a task edited while a poll runs is seen by the next one.
const TASKS_UPDATED_MIN_SKEW: ChronoDuration = ChronoDuration::minutes(2);
const CAPTURE_TTL_DAYS: i64 = 30;
const SPAM: &str = "SPAM";
const TRASH: &str = "TRASH";

// ---------------------------------------------------------------------------------------------
// Services, cursors and endpoints
// ---------------------------------------------------------------------------------------------

/// One Google pull service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoogleService {
    Gmail,
    Calendar,
    Tasks,
    Contacts,
    /// Google Health API (Pixel Watch / Fitbit), Issue #13d. Opt-in: only with its own scope.
    Health,
}

impl GoogleService {
    pub const ALL: [Self; 5] = [
        Self::Gmail,
        Self::Calendar,
        Self::Tasks,
        Self::Contacts,
        Self::Health,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gmail => "gmail",
            Self::Calendar => "calendar",
            Self::Tasks => "tasks",
            Self::Contacts => "contacts",
            Self::Health => "health",
        }
    }

    /// The scope a service needs.
    #[must_use]
    pub const fn required_scope(self) -> GoogleScope {
        match self {
            Self::Gmail => GoogleScope::GmailReadonly,
            Self::Calendar => GoogleScope::CalendarReadonly,
            Self::Tasks => GoogleScope::TasksReadonly,
            Self::Contacts => GoogleScope::ContactsReadonly,
            Self::Health => GoogleScope::HealthReadonly,
        }
    }

    /// The domain its records are stored under. There is no contacts domain: contacts are
    /// `Notes`.
    #[must_use]
    pub const fn domain(self) -> DomainTag {
        match self {
            Self::Gmail => DomainTag::Email,
            Self::Calendar => DomainTag::Calendar,
            Self::Tasks => DomainTag::Tasks,
            Self::Contacts => DomainTag::Notes,
            Self::Health => DomainTag::Health,
        }
    }

    /// The services the granted scopes allow, in canonical order.
    #[must_use]
    pub fn granted(scopes: &std::collections::BTreeSet<GoogleScope>) -> Vec<Self> {
        Self::ALL
            .into_iter()
            .filter(|service| scopes.contains(&service.required_scope()))
            .collect()
    }
}

/// `google:<account>:<service>`: the sync cursor slug (and supervisor key) of one poller.
#[must_use]
pub fn google_cursor_slug(account: &str, service: GoogleService) -> String {
    format!("google:{account}:{}", service.as_str())
}

/// Base URLs of the Google APIs. Tests point them elsewhere through a fake transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleApiEndpoints {
    pub gmail: Url,
    pub calendar: Url,
    pub tasks: Url,
    pub people: Url,
    /// Google Health API (`https://health.googleapis.com/v4/`), Issue #13d.
    pub health: Url,
    /// Google Photos Picker API (`https://photospicker.googleapis.com/v1/`), Issue #13d.
    pub photos_picker: Url,
}

impl Default for GoogleApiEndpoints {
    fn default() -> Self {
        let parse = |raw: &str| Url::parse(raw).unwrap_or_else(|_| unreachable!("constant URL"));
        Self {
            gmail: parse("https://gmail.googleapis.com/gmail/v1/"),
            calendar: parse("https://www.googleapis.com/calendar/v3/"),
            tasks: parse("https://tasks.googleapis.com/tasks/v1/"),
            people: parse("https://people.googleapis.com/v1/"),
            health: parse("https://health.googleapis.com/v4/"),
            photos_picker: parse("https://photospicker.googleapis.com/v1/"),
        }
    }
}

impl GoogleApiEndpoints {
    /// The same path on every API under one origin (`https://google.test/gmail/v1/`, …). For tests.
    #[must_use]
    pub fn under(origin: &Url) -> Self {
        let join = |path: &str| origin.join(path).unwrap_or_else(|_| origin.clone());
        Self {
            gmail: join("gmail/v1/"),
            calendar: join("calendar/v3/"),
            tasks: join("tasks/v1/"),
            people: join("people/v1/"),
            health: join("health/v4/"),
            photos_picker: join("photospicker/v1/"),
        }
    }
}

pub(crate) fn api_url(base: &Url, segments: &[&str], query: &[(&str, &str)]) -> Url {
    let mut url = base.clone();
    if let Ok(mut path) = url.path_segments_mut() {
        path.pop_if_empty();
        // Each segment is percent-encoded, `/` and `#` included, so an id cannot change the path.
        path.extend(segments);
    }
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }
    url
}

// ---------------------------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------------------------

/// A Google API answer: status and bounded body.
pub struct GoogleApiResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// The only hosts the production transport sends a Google token to. A URL to any other host is
/// refused before a connection is made, so a misconfigured or injected endpoint cannot receive it.
pub const GOOGLE_API_HOSTS: [&str; 7] = [
    "gmail.googleapis.com",
    "www.googleapis.com",
    "tasks.googleapis.com",
    "people.googleapis.com",
    "health.googleapis.com",
    "photospicker.googleapis.com",
    "oauth2.googleapis.com",
];

/// `https://` to one of [`GOOGLE_API_HOSTS`], on the default port, without user info.
pub(crate) fn require_google_api_url(url: &Url) -> Result<(), ConnectorError> {
    let pinned = url.scheme() == "https"
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url
            .host_str()
            .is_some_and(|host| GOOGLE_API_HOSTS.contains(&host));
    if pinned {
        Ok(())
    } else {
        Err(ConnectorError::InvalidConfig(
            "Google API URL must be https:// to a Google API host".to_owned(),
        ))
    }
}

/// Sends authorized requests to Google APIs. Tests replace it so they never reach Google.
#[async_trait]
pub trait GoogleApiTransport: Send + Sync {
    async fn get(&self, url: &Url, access_token: &str) -> Result<GoogleApiResponse, ConnectorError>;

    /// `POST` of a JSON body (Photos Picker sessions, Gmail send, Calendar create). Read-only pull transports need not have it.
    async fn post_json(
        &self,
        _url: &Url,
        _access_token: &str,
        _body: &serde_json::Value,
    ) -> Result<GoogleApiResponse, ConnectorError> {
        Err(ConnectorError::Http("this Google transport cannot POST".to_owned()))
    }

    /// `PATCH` of a JSON body (Calendar event updates). Read-only pull transports need not have it.
    async fn patch_json(
        &self,
        _url: &Url,
        _access_token: &str,
        _body: &serde_json::Value,
    ) -> Result<GoogleApiResponse, ConnectorError> {
        Err(ConnectorError::Http("this Google transport cannot PATCH".to_owned()))
    }

    /// `DELETE` (Photos Picker session cleanup).
    async fn delete(&self, _url: &Url, _access_token: &str) -> Result<GoogleApiResponse, ConnectorError> {
        Err(ConnectorError::Http("this Google transport cannot DELETE".to_owned()))
    }

    /// `GET` of a Google Photos Picker thumbnail (`baseUrl=w1280-h1280`, Issue #114, ADR-067)
    /// bounded by `max_bytes`. Production enforces `.googleusercontent.com`/`.ggpht.com` host
    /// pinning, public-only DNS, zero redirects, and no proxy.
    async fn get_photo_bytes(
        &self,
        _url: &Url,
        _access_token: &str,
        _max_bytes: usize,
    ) -> Result<GoogleApiResponse, ConnectorError> {
        Err(ConnectorError::Http(
            "this Google transport cannot download photos".to_owned(),
        ))
    }
}

/// Requests over the public-only HTTPS client (`https_only`, `PublicOnlyResolver`, no proxy, no
/// redirects, 30 s) to [`GOOGLE_API_HOSTS`] only, with a sensitive `Authorization` header and a
/// 4 MiB body cap. The client is built on first use and then reused.
#[derive(Default)]
pub struct HttpsGoogleApiTransport {
    client: std::sync::OnceLock<reqwest::Client>,
}

impl HttpsGoogleApiTransport {
    fn client(&self) -> Result<&reqwest::Client, ConnectorError> {
        if let Some(client) = self.client.get() {
            return Ok(client);
        }
        let built = build_public_http_client(DEFAULT_HTTP_TIMEOUT)?;
        Ok(self.client.get_or_init(|| built))
    }
}

impl fmt::Debug for HttpsGoogleApiTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsGoogleApiTransport").finish_non_exhaustive()
    }
}

impl HttpsGoogleApiTransport {
    async fn send(
        &self,
        method: reqwest::Method,
        url: &Url,
        access_token: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<GoogleApiResponse, ConnectorError> {
        require_google_api_url(url)?;
        require_public_https(url)?;
        let mut request = self
            .client()?
            .request(method, url.clone())
            .header(AUTHORIZATION, build_bearer_header(access_token)?)
            .header(ACCEPT, "application/json");
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request
            .send()
            .await
            .map_err(|err| map_reqwest_error("Google API request failed", err))?;
        let status = response.status().as_u16();
        let body = read_bounded_body(response, MAX_GOOGLE_API_RESPONSE_BYTES).await?;
        Ok(GoogleApiResponse { status, body })
    }
}

#[async_trait]
impl GoogleApiTransport for HttpsGoogleApiTransport {
    async fn get(&self, url: &Url, access_token: &str) -> Result<GoogleApiResponse, ConnectorError> {
        self.send(reqwest::Method::GET, url, access_token, None).await
    }

    async fn post_json(
        &self,
        url: &Url,
        access_token: &str,
        body: &serde_json::Value,
    ) -> Result<GoogleApiResponse, ConnectorError> {
        self.send(reqwest::Method::POST, url, access_token, Some(body)).await
    }

    async fn patch_json(
        &self,
        url: &Url,
        access_token: &str,
        body: &serde_json::Value,
    ) -> Result<GoogleApiResponse, ConnectorError> {
        self.send(reqwest::Method::PATCH, url, access_token, Some(body)).await
    }

    async fn delete(&self, url: &Url, access_token: &str) -> Result<GoogleApiResponse, ConnectorError> {
        self.send(reqwest::Method::DELETE, url, access_token, None).await
    }

    async fn get_photo_bytes(
        &self,
        url: &Url,
        access_token: &str,
        max_bytes: usize,
    ) -> Result<GoogleApiResponse, ConnectorError> {
        crate::google_photos::validate_google_photo_url(url.as_str())?;
        require_public_https(url)?;
        let cap = max_bytes.min(crate::google_photos::MAX_PHOTO_THUMB_BYTES);
        let response = self
            .client()?
            .get(url.clone())
            .header(AUTHORIZATION, build_bearer_header(access_token)?)
            .header(ACCEPT, "image/jpeg, image/png, image/webp")
            .send()
            .await
            .map_err(|err| map_reqwest_error("Google Photos thumbnail download failed", err))?;
        let status = response.status().as_u16();
        let body = read_bounded_body(response, cap).await?;
        Ok(GoogleApiResponse { status, body })
    }
}

// ---------------------------------------------------------------------------------------------
// Shared context
// ---------------------------------------------------------------------------------------------

/// What one Google poller syncs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoogleWorkspaceConfig {
    pub account: String,
    pub service: GoogleService,
    pub endpoints: GoogleApiEndpoints,
    /// Calendars to sync. `None`: the primary calendar and those selected in Google Calendar.
    pub calendar_ids: Option<Vec<String>>,
}

impl GoogleWorkspaceConfig {
    pub fn new(account: &str, service: GoogleService) -> Result<Self, ConnectorError> {
        let config = Self {
            account: account.to_owned(),
            service,
            endpoints: GoogleApiEndpoints::default(),
            calendar_ids: None,
        };
        config.validate()?;
        Ok(config)
    }

    #[must_use]
    pub fn with_endpoints(mut self, endpoints: GoogleApiEndpoints) -> Self {
        self.endpoints = endpoints;
        self
    }

    pub fn validate(&self) -> Result<(), ConnectorError> {
        if !valid_google_slug(&self.account) {
            return Err(ConnectorError::InvalidConfig(
                "Google account name must be 1 to 32 of a-z, 0-9, - and _".to_owned(),
            ));
        }
        if let Some(ids) = &self.calendar_ids {
            if ids.is_empty() || ids.len() > MAX_GOOGLE_CALENDARS || !ids.iter().all(|id| id_ok(id)) {
                return Err(ConnectorError::InvalidConfig(
                    "calendar ids are not valid".to_owned(),
                ));
            }
        }
        Ok(())
    }

    /// The namespaced cursor slug of this poller.
    #[must_use]
    pub fn cursor_slug(&self) -> String {
        google_cursor_slug(&self.account, self.service)
    }
}

/// A Google poller ready to start: configuration, token provider and transport.
pub struct GoogleWorkspaceSource {
    pub config: GoogleWorkspaceConfig,
    pub provider: Arc<GoogleTokenProvider>,
    pub transport: Arc<dyn GoogleApiTransport>,
}

impl GoogleWorkspaceSource {
    pub fn validate(&self) -> Result<(), ConnectorError> {
        self.config.validate()
    }

    pub fn poller<S>(self, sink: Arc<IngestSink<S>>) -> Result<GoogleWorkspacePoller<S>, ConnectorError>
    where
        S: IngestStore + TaskStore + SyncCursorStore,
    {
        GoogleWorkspacePoller::new(GoogleApiContext::new(
            self.config,
            self.provider,
            self.transport,
            sink,
        )?)
    }
}

impl fmt::Debug for GoogleWorkspaceSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleWorkspaceSource")
            .field("account", &self.config.account)
            .field("service", &self.config.service)
            .finish_non_exhaustive()
    }
}

/// What every Google poller shares.
pub struct GoogleApiContext<S: IngestStore + TaskStore + SyncCursorStore> {
    pub(crate) config: GoogleWorkspaceConfig,
    pub(crate) cursor_slug: String,
    scope_hash: String,
    provider: Arc<GoogleTokenProvider>,
    transport: Arc<dyn GoogleApiTransport>,
    pub(crate) sink: Arc<IngestSink<S>>,
}

impl<S: IngestStore + TaskStore + SyncCursorStore> fmt::Debug for GoogleApiContext<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleApiContext")
            .field("cursor_slug", &self.cursor_slug)
            .finish_non_exhaustive()
    }
}

/// One fetched page, or why there is none.
pub(crate) enum Fetched<T> {
    Ok(T),
    /// `404`: for Gmail history, the `historyId` is too old; for a message, it is gone.
    NotFound,
    /// `410 Gone` (or People's `400 EXPIRED_SYNC_TOKEN`): the sync token expired.
    Gone,
}

/// Persisted cursor payload: tokens by key, bound to the service and account.
#[derive(Debug, Default, Serialize, Deserialize)]
struct GoogleCursor {
    kind: String,
    scope_hash: String,
    #[serde(default)]
    tokens: BTreeMap<String, String>,
}

impl<S: IngestStore + TaskStore + SyncCursorStore> GoogleApiContext<S> {
    pub fn new(
        config: GoogleWorkspaceConfig,
        provider: Arc<GoogleTokenProvider>,
        transport: Arc<dyn GoogleApiTransport>,
        sink: Arc<IngestSink<S>>,
    ) -> Result<Self, ConnectorError> {
        config.validate()?;
        let cursor_slug = config.cursor_slug();
        let scope_hash = cursor_scope_hash(&cursor_kind(config.service), &config.account);
        Ok(Self {
            config,
            cursor_slug,
            scope_hash,
            provider,
            transport,
            sink,
        })
    }

    #[must_use]
    pub fn config(&self) -> &GoogleWorkspaceConfig {
        &self.config
    }

    pub(crate) fn store(&self) -> &Arc<S> {
        self.sink.store()
    }

    /// Fails with `ReauthRequired` when the account is gone, needs a reconnect, or no longer
    /// grants this service's scope, so the caller can stop polling.
    pub(crate) async fn check_access(&self) -> Result<(), ConnectorError> {
        let Some(summary) = self.provider.summary(&self.config.account).await? else {
            return Err(ConnectorError::ReauthRequired("not_connected"));
        };
        if !summary.scopes.contains(&self.config.service.required_scope()) {
            return Err(ConnectorError::ReauthRequired("scope_not_granted"));
        }
        Ok(())
    }

    async fn access_token(&self) -> Result<zeroize::Zeroizing<String>, ConnectorError> {
        google_access_token(&self.provider, &self.config.account).await
    }

    /// One authorized `GET`, parsed as `T`. The error names `what` and the status, never the body.
    pub(crate) async fn fetch<T: DeserializeOwned>(&self, url: &Url, what: &str) -> Result<Fetched<T>, ConnectorError> {
        let token = self.access_token().await?;
        let response = self.transport.get(url, &token).await?;
        drop(token);
        match response.status {
            200..=299 => serde_json::from_slice(&response.body)
                .map(Fetched::Ok)
                .map_err(|_| ConnectorError::ParseError(format!("unexpected {what} response from Google"))),
            401 => Err(ConnectorError::Unauthorized),
            404 => Ok(Fetched::NotFound),
            410 => Ok(Fetched::Gone),
            400 if expired_sync_token(&response.body) => Ok(Fetched::Gone),
            status => Err(ConnectorError::Http(format!("Google {what} answered HTTP {status}"))),
        }
    }

    pub(crate) async fn load_cursor(&self) -> Result<BTreeMap<String, String>, ConnectorError> {
        let kind = cursor_kind(self.config.service);
        Ok(self
            .store()
            .get_sync_cursor(&self.cursor_slug)
            .await?
            .and_then(|row| serde_json::from_str::<GoogleCursor>(&row.cursor).ok())
            .filter(|cursor| cursor.kind == kind && cursor.scope_hash == self.scope_hash)
            .map(|cursor| cursor.tokens)
            .unwrap_or_default())
    }

    pub(crate) async fn save_cursor(&self, tokens: BTreeMap<String, String>) -> Result<(), ConnectorError> {
        let payload = GoogleCursor {
            kind: cursor_kind(self.config.service),
            scope_hash: self.scope_hash.clone(),
            tokens,
        };
        let cursor = serde_json::to_string(&payload)
            .map_err(|_| ConnectorError::ParseError("cursor encode failed".to_owned()))?;
        let now = Utc::now();
        self.store()
            .upsert_sync_cursor(&SyncCursor {
                source_slug: self.cursor_slug.clone(),
                cursor,
                last_synced_at: now,
                updated_at: now,
            })
            .await?;
        Ok(())
    }

    pub(crate) fn dedup_key(&self, kind: &str, canonical: &str) -> String {
        compute_dedup_key(&self.cursor_slug, kind, canonical.as_bytes())
    }
}

/// An access token for `account`, with every token-provider failure mapped to a
/// [`ConnectorError`] that holds no token: `ReauthRequired` stops a poller.
pub(crate) async fn google_access_token(
    provider: &GoogleTokenProvider,
    account: &str,
) -> Result<zeroize::Zeroizing<String>, ConnectorError> {
    match provider.access_token(account, Utc::now()).await {
        Ok(token) => Ok(token),
        Err(GoogleTokenError::ReauthRequired) => Err(ConnectorError::ReauthRequired("reauth_required")),
        Err(GoogleTokenError::NotConnected) => Err(ConnectorError::ReauthRequired("not_connected")),
        // A short OAuth code such as `invalid_client`, never a description or a token.
        Err(GoogleTokenError::Refused(code)) => Err(ConnectorError::Http(format!(
            "Google refused the token refresh ({code})"
        ))),
        Err(GoogleTokenError::Connector(err)) => Err(err),
    }
}

fn cursor_kind(service: GoogleService) -> String {
    format!("google_{}", service.as_str())
}

/// People API answers an expired sync token with `400` and reason `EXPIRED_SYNC_TOKEN`.
fn expired_sync_token(body: &[u8]) -> bool {
    body.windows(b"EXPIRED_SYNC_TOKEN".len())
        .any(|window| window == b"EXPIRED_SYNC_TOKEN")
}

/// An id Google gave us that is safe to keep and put in a path segment.
pub(crate) fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_LEN && !id.chars().any(char::is_control)
}

fn history_id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 20 && id.bytes().all(|b| b.is_ascii_digit())
}

/// The longest prefix of `s` of at most `max` bytes that ends on a char boundary.
pub(crate) fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(crate) fn clean_field(raw: Option<&str>, max: usize) -> String {
    truncate_utf8(raw.unwrap_or_default().trim(), max).to_owned()
}

pub(crate) fn capture_expiry(anchor: DateTime<Utc>, now: DateTime<Utc>) -> DateTime<Utc> {
    anchor
        .max(now)
        .checked_add_signed(ChronoDuration::days(CAPTURE_TTL_DAYS))
        .and_then(|dt| validate_timestamp_bounds(dt).ok())
        .unwrap_or(now)
}

pub(crate) fn parse_rfc3339(raw: Option<&str>) -> Option<DateTime<Utc>> {
    let parsed = DateTime::parse_from_rfc3339(raw?.trim()).ok()?;
    validate_timestamp_bounds(parsed.with_timezone(&Utc)).ok()
}

// ---------------------------------------------------------------------------------------------
// Gmail
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailProfile {
    history_id: String,
}

#[derive(Deserialize)]
struct GmailList {
    #[serde(default)]
    messages: Vec<GmailRef>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailRef {
    id: String,
    #[serde(default)]
    label_ids: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailHistoryPage {
    #[serde(default)]
    history: Vec<GmailHistory>,
    history_id: Option<String>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailHistory {
    #[serde(default)]
    messages_added: Vec<GmailAdded>,
}

#[derive(Deserialize)]
struct GmailAdded {
    message: GmailRef,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailMessage {
    id: String,
    thread_id: Option<String>,
    #[serde(default)]
    label_ids: Vec<String>,
    snippet: Option<String>,
    internal_date: Option<String>,
    payload: Option<GmailPart>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailPart {
    mime_type: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    headers: Vec<GmailHeader>,
    body: Option<GmailBody>,
    #[serde(default)]
    parts: Vec<GmailPart>,
}

#[derive(Deserialize)]
struct GmailHeader {
    name: String,
    value: String,
}

#[derive(Deserialize)]
struct GmailBody {
    data: Option<String>,
}

fn skipped_label(labels: &[String]) -> bool {
    labels.iter().any(|label| label == SPAM || label == TRASH)
}

impl GmailPart {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_str())
    }

    /// The first `text/plain` part, depth-first, decoded and capped.
    fn plain_text(&self) -> Option<String> {
        let mut stack = vec![self];
        while let Some(part) = stack.pop() {
            let is_plain = part
                .mime_type
                .as_deref()
                .is_some_and(|mime| mime.eq_ignore_ascii_case("text/plain"));
            if is_plain {
                if let Some(data) = part.body.as_ref().and_then(|body| body.data.as_deref()) {
                    let trimmed = data.trim_end_matches('=');
                    if let Ok(bytes) = Base64UrlUnpadded::decode_vec(trimmed) {
                        let text = String::from_utf8_lossy(&bytes);
                        return Some(truncate_utf8(text.trim(), MAX_GOOGLE_BODY_BYTES).to_owned());
                    }
                }
            }
            stack.extend(part.parts.iter().rev());
        }
        None
    }

    /// Whether any MIME part carries a non-empty attachment filename.
    fn has_attachment(&self) -> bool {
        let mut stack = vec![self];
        while let Some(part) = stack.pop() {
            if part
                .filename
                .as_deref()
                .is_some_and(|name| !name.trim().is_empty())
            {
                return true;
            }
            stack.extend(part.parts.iter());
        }
        false
    }
}

fn split_header_addresses(raw: Option<&str>) -> Vec<String> {
    raw.map(|value| {
        value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .take(20)
            .map(|s| truncate_utf8(s, MAX_TEXT_FIELD_BYTES).to_owned())
            .collect()
    })
    .unwrap_or_default()
}

fn flat_email_snippet(body: &str) -> String {
    let flat: String = body
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if flat.char_indices().nth(MAX_EMAIL_SNIPPET_CHARS).is_none() {
        return flat;
    }
    match flat.char_indices().nth(MAX_EMAIL_SNIPPET_CHARS - 1) {
        None => flat,
        Some((end, _)) => format!("{}…", &flat[..end]),
    }
}

/// Gmail API pull sync: `users/me/history` from the stored `historyId`; on `404` (history too old)
/// or a first sync, the newest `MAX_GMAIL_INITIAL_MESSAGES` messages outside Spam and Trash.
pub struct GmailApiPoller<S: IngestStore + TaskStore + SyncCursorStore> {
    ctx: GoogleApiContext<S>,
}

impl<S: IngestStore + TaskStore + SyncCursorStore> GmailApiPoller<S> {
    #[must_use]
    pub fn new(ctx: GoogleApiContext<S>) -> Self {
        Self { ctx }
    }

    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        self.ctx.check_access().await?;
        let mut tokens = self.ctx.load_cursor().await?;
        let mut stats = IngestStats::default();
        let mut suppressed = 0;
        let start = tokens.get("history").filter(|id| history_id_ok(id)).cloned();
        let (ids, history_id) = match start {
            Some(start) => match self.history_since(&start).await? {
                Some(found) => found,
                None => {
                    tracing::info!(source = %self.ctx.cursor_slug, "Gmail history expired; resyncing recent mail");
                    self.initial().await?
                }
            },
            None => self.initial().await?,
        };
        for id in ids {
            match self.ingest_message(&id).await {
                Ok(Some((item, email_record))) => {
                    stats.items_seen += 1;
                    match self.ctx.sink.persist_item(item).await {
                        Ok(true) => stats.items_ingested += 1,
                        Ok(false) => stats.items_skipped_duplicate += 1,
                        Err(err) => push_capped_error(&mut stats.errors, &mut suppressed, err.to_string()),
                    }
                    if let Err(err) = self.ctx.store().upsert_emails(&[email_record]).await {
                        push_capped_error(&mut stats.errors, &mut suppressed, err.to_string());
                    }
                }
                Ok(None) => {}
                Err(err @ ConnectorError::ReauthRequired(_)) => return Err(err),
                Err(err) => push_capped_error(&mut stats.errors, &mut suppressed, err.to_string()),
            }
        }
        finalize_capped_errors(&mut stats.errors, suppressed);
        tokens.insert("history".to_owned(), history_id);
        self.ctx.save_cursor(tokens).await?;
        Ok(stats)
    }

    /// Profile `historyId` first, so mail that arrives during the listing is caught next time.
    async fn initial(&self) -> Result<(Vec<String>, String), ConnectorError> {
        let base = &self.ctx.config.endpoints.gmail;
        let profile: GmailProfile =
            match self.ctx.fetch(&api_url(base, &["users", "me", "profile"], &[]), "Gmail profile").await? {
                Fetched::Ok(profile) => profile,
                _ => return Err(ConnectorError::Http("Google Gmail profile is unavailable".to_owned())),
            };
        if !history_id_ok(&profile.history_id) {
            return Err(ConnectorError::ParseError("unexpected Gmail historyId".to_owned()));
        }
        let max = MAX_GMAIL_INITIAL_MESSAGES.to_string();
        let url = api_url(
            base,
            &["users", "me", "messages"],
            &[("maxResults", &max), ("q", "-in:spam -in:trash")],
        );
        let list: GmailList = match self.ctx.fetch(&url, "Gmail message list").await? {
            Fetched::Ok(list) => list,
            _ => return Err(ConnectorError::Http("Google Gmail message list is unavailable".to_owned())),
        };
        let ids = list
            .messages
            .into_iter()
            .filter(|message| !skipped_label(&message.label_ids) && id_ok(&message.id))
            .map(|message| message.id)
            .take(MAX_GMAIL_INITIAL_MESSAGES)
            .collect();
        Ok((ids, profile.history_id))
    }

    /// `None` on `404`: the start `historyId` is too old and a full resync is needed.
    async fn history_since(&self, start: &str) -> Result<Option<(Vec<String>, String)>, ConnectorError> {
        let base = &self.ctx.config.endpoints.gmail;
        let mut ids = Vec::new();
        let mut seen = HashSet::new();
        let mut latest = start.to_owned();
        let mut page_token: Option<String> = None;
        for _ in 0..MAX_GMAIL_HISTORY_PAGES {
            let mut query = vec![
                ("startHistoryId", start),
                ("historyTypes", "messageAdded"),
                ("maxResults", "100"),
            ];
            if let Some(token) = page_token.as_deref() {
                query.push(("pageToken", token));
            }
            let url = api_url(base, &["users", "me", "history"], &query);
            let page: GmailHistoryPage = match self.ctx.fetch(&url, "Gmail history").await? {
                Fetched::Ok(page) => page,
                Fetched::NotFound => return Ok(None),
                Fetched::Gone => return Ok(None),
            };
            for added in page.history.into_iter().flat_map(|h| h.messages_added) {
                let message = added.message;
                if skipped_label(&message.label_ids) || !id_ok(&message.id) {
                    continue;
                }
                if ids.len() < MAX_GMAIL_MESSAGES_PER_POLL && seen.insert(message.id.clone()) {
                    ids.push(message.id);
                }
            }
            if let Some(id) = page.history_id.filter(|id| history_id_ok(id)) {
                latest = id;
            }
            match page.next_page_token {
                Some(token) if ids.len() < MAX_GMAIL_MESSAGES_PER_POLL => page_token = Some(token),
                _ => break,
            }
        }
        Ok(Some((ids, latest)))
    }

    /// `None` when the message is gone or in Spam or Trash.
    async fn ingest_message(&self, id: &str) -> Result<Option<(IngestItem, EmailRecord)>, ConnectorError> {
        let url = api_url(
            &self.ctx.config.endpoints.gmail,
            &["users", "me", "messages", id],
            &[("format", "full")],
        );
        let message: GmailMessage = match self.ctx.fetch(&url, "Gmail message").await? {
            Fetched::Ok(message) => message,
            Fetched::NotFound | Fetched::Gone => return Ok(None),
        };
        if skipped_label(&message.label_ids) || message.id != id {
            return Ok(None);
        }
        Ok(Some(self.message_item(&message)))
    }

    fn message_item(&self, message: &GmailMessage) -> (IngestItem, EmailRecord) {
        let now = Utc::now();
        let payload = message.payload.as_ref();
        let subject = clean_field(payload.and_then(|p| p.header("Subject")), MAX_TEXT_FIELD_BYTES);
        let subject = if subject.is_empty() { "(No subject)".to_owned() } else { subject };
        let from = clean_field(payload.and_then(|p| p.header("From")), MAX_TEXT_FIELD_BYTES);
        let to = split_header_addresses(payload.and_then(|p| p.header("To")));
        let cc = split_header_addresses(payload.and_then(|p| p.header("Cc")));
        let rfc_message_id = payload
            .and_then(|p| p.header("Message-ID"))
            .map(|v| clean_field(Some(v), MAX_TEXT_FIELD_BYTES))
            .filter(|v| !v.is_empty());
        let date_header = clean_field(payload.and_then(|p| p.header("Date")), MAX_TEXT_FIELD_BYTES);
        let received_at = message
            .internal_date
            .as_deref()
            .and_then(|ms| ms.parse::<i64>().ok())
            .and_then(DateTime::from_timestamp_millis)
            .and_then(|dt| validate_timestamp_bounds(dt).ok())
            .unwrap_or(now);
        let body = payload
            .and_then(GmailPart::plain_text)
            .filter(|text| !text.is_empty())
            .unwrap_or_else(|| clean_field(message.snippet.as_deref(), MAX_GOOGLE_BODY_BYTES));
        let snippet = {
            let api_snip = clean_field(message.snippet.as_deref(), MAX_TEXT_FIELD_BYTES);
            if api_snip.is_empty() {
                flat_email_snippet(&body)
            } else {
                flat_email_snippet(&api_snip)
            }
        };
        let has_attachment = payload.is_some_and(GmailPart::has_attachment);
        let is_unread = message.label_ids.iter().any(|l| l == "UNREAD");

        let mut content = format!(
            "Subject: {subject}\nFrom: {from}\nDate: {}",
            received_at.to_rfc3339()
        );
        if !body.is_empty() {
            content.push_str("\n\n");
            content.push_str(&body);
        }
        let metadata_json = serde_json::to_string(&json!({
            "message_id": message.id,
            "thread_id": message.thread_id,
            "subject": subject,
            "from": from,
            "date": date_header,
            "received_at": received_at.to_rfc3339(),
            "has_attachment": has_attachment,
        }))
        .ok();
        let dedup_key = self.ctx.dedup_key("gmail_message", &message.id);
        let row_id = deterministic_uuid(&dedup_key);
        let email_record = EmailRecord {
            id: row_id,
            source: self.ctx.cursor_slug.clone(),
            external_id: message.id.clone(),
            thread_key: message.thread_id.clone(),
            message_id: rfc_message_id,
            from,
            to,
            cc,
            subject,
            snippet,
            body_preview: body,
            labels: message
                .label_ids
                .iter()
                .take(20)
                .map(|l| truncate_utf8(l, 64).to_owned())
                .collect(),
            account_label: Some(self.ctx.config.account.clone()),
            received_at,
            is_unread,
            has_attachment,
            trust: TrustTaint::UntrustedExternal,
            updated_at: now,
            deleted_at: None,
        };
        let capture = RawCapture {
            id: row_id,
            source: self.ctx.cursor_slug.clone(),
            content,
            domain: DomainTag::Email,
            trust: TrustTaint::UntrustedExternal,
            metadata_json,
            captured_at: received_at,
            expires_at: capture_expiry(now, now),
            consolidated: false,
        };
        (IngestItem::new(dedup_key, IngestRecord::RawCapture(capture)), email_record)
    }
}

// ---------------------------------------------------------------------------------------------
// Calendar
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct CalendarList {
    #[serde(default)]
    items: Vec<CalendarListEntry>,
}

#[derive(Deserialize)]
struct CalendarListEntry {
    id: String,
    #[serde(default)]
    primary: bool,
    #[serde(default)]
    selected: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventsPage {
    #[serde(default)]
    items: Vec<CalendarApiEvent>,
    next_page_token: Option<String>,
    next_sync_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CalendarApiPerson {
    email: Option<String>,
    display_name: Option<String>,
    #[serde(rename = "self")]
    is_self: Option<bool>,
}

impl CalendarApiPerson {
    fn label(&self) -> Option<String> {
        let name = clean_field(self.display_name.as_deref(), 128);
        let email = clean_field(self.email.as_deref(), 256);
        match (name.is_empty(), email.is_empty()) {
            (false, false) => Some(format!("{name} <{email}>")),
            (false, true) => Some(name),
            (true, false) => Some(email),
            (true, true) => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CalendarApiEvent {
    id: String,
    status: Option<String>,
    summary: Option<String>,
    description: Option<String>,
    location: Option<String>,
    start: Option<EventTime>,
    end: Option<EventTime>,
    updated: Option<String>,
    recurring_event_id: Option<String>,
    #[serde(default)]
    attendees: Vec<CalendarApiPerson>,
    #[serde(default)]
    organizer: Option<CalendarApiPerson>,
    #[serde(default)]
    html_link: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventTime {
    date_time: Option<String>,
    date: Option<String>,
    time_zone: Option<String>,
}

impl EventTime {
    fn utc(&self) -> Option<DateTime<Utc>> {
        parse_rfc3339(self.date_time.as_deref())
    }

    /// `YYYY-MM-DD` in the event's own offset (a timed event's `dateTime` carries it), or the
    /// all-day `date`.
    fn local_date(&self) -> Option<String> {
        let raw = self.date_time.as_deref().or(self.date.as_deref())?;
        let day = raw.get(..10)?;
        chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d")
            .ok()
            .map(|d| d.format("%Y-%m-%d").to_string())
    }

    fn all_day(&self) -> bool {
        self.date_time.is_none() && self.date.is_some()
    }

    fn describe(&self) -> String {
        match (self.utc(), self.date.as_deref()) {
            (Some(at), _) => at.to_rfc3339(),
            (None, Some(date)) => format!("{} (all day)", truncate_utf8(date, 32)),
            (None, None) => String::new(),
        }
    }
}

/// Google Calendar v3 pull sync of the primary and selected calendars (`singleEvents=true`),
/// incremental by `syncToken`; on `410 Gone` the calendar's token is dropped and it resyncs.
pub struct GoogleCalendarPoller<S: IngestStore + TaskStore + SyncCursorStore> {
    ctx: GoogleApiContext<S>,
}

impl<S: IngestStore + TaskStore + SyncCursorStore> GoogleCalendarPoller<S> {
    #[must_use]
    pub fn new(ctx: GoogleApiContext<S>) -> Self {
        Self { ctx }
    }

    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        self.ctx.check_access().await?;
        let previous = self.ctx.load_cursor().await?;
        let calendars = self.calendars().await?;
        let mut tokens = BTreeMap::new();
        let mut stats = IngestStats::default();
        let mut suppressed = 0;
        for calendar in calendars {
            let mut sync_token = previous.get(&calendar).cloned();
            let mut outcome = self.sync_calendar(&calendar, sync_token.as_deref()).await?;
            if outcome.is_none() && sync_token.is_some() {
                tracing::info!(source = %self.ctx.cursor_slug, "calendar sync token expired; resyncing");
                sync_token = None;
                outcome = self.sync_calendar(&calendar, None).await?;
            }
            let Some((events, next)) = outcome else {
                push_capped_error(&mut stats.errors, &mut suppressed, "a calendar could not be synced".to_owned());
                continue;
            };
            for event in &events {
                stats.items_seen += 1;
                let (item, event_record) = self.event_item(&calendar, event);
                match self.ctx.sink.persist_item(item).await {
                    Ok(true) => stats.items_ingested += 1,
                    Ok(false) => stats.items_skipped_duplicate += 1,
                    Err(err) => push_capped_error(&mut stats.errors, &mut suppressed, err.to_string()),
                }
                if let Err(err) = self.ctx.store().upsert_calendar_events(&[event_record]).await {
                    push_capped_error(&mut stats.errors, &mut suppressed, err.to_string());
                }
            }
            match next.or(sync_token) {
                Some(token) => {
                    tokens.insert(calendar, token);
                }
                None => push_capped_error(
                    &mut stats.errors,
                    &mut suppressed,
                    "a calendar sync was incomplete and restarts next time".to_owned(),
                ),
            }
        }
        finalize_capped_errors(&mut stats.errors, suppressed);
        self.ctx.save_cursor(tokens).await?;
        Ok(stats)
    }

    async fn calendars(&self) -> Result<Vec<String>, ConnectorError> {
        if let Some(ids) = &self.ctx.config.calendar_ids {
            return Ok(ids.clone());
        }
        let url = api_url(
            &self.ctx.config.endpoints.calendar,
            &["users", "me", "calendarList"],
            &[("maxResults", "250")],
        );
        let list: CalendarList = match self.ctx.fetch(&url, "calendar list").await? {
            Fetched::Ok(list) => list,
            _ => return Err(ConnectorError::Http("Google calendar list is unavailable".to_owned())),
        };
        let mut ids: Vec<String> = Vec::new();
        // Primary first, so the cap never drops it.
        let (primary, others): (Vec<_>, Vec<_>) = list.items.into_iter().partition(|c| c.primary);
        for entry in primary.into_iter().chain(others.into_iter().filter(|c| c.selected)) {
            if id_ok(&entry.id) && !ids.contains(&entry.id) && ids.len() < MAX_GOOGLE_CALENDARS {
                ids.push(entry.id);
            }
        }
        Ok(ids)
    }

    /// `Ok(None)` when the sync token is gone (`410`) or the calendar disappeared (`404`).
    /// Otherwise the events and the next sync token (`None` if the page cap was reached).
    async fn sync_calendar(
        &self,
        calendar: &str,
        sync_token: Option<&str>,
    ) -> Result<Option<(Vec<CalendarApiEvent>, Option<String>)>, ConnectorError> {
        let now = Utc::now();
        let time_min = (now - ChronoDuration::days(CALENDAR_INITIAL_LOOKBACK_DAYS)).to_rfc3339();
        let time_max = (now + ChronoDuration::days(CALENDAR_INITIAL_LOOKAHEAD_DAYS)).to_rfc3339();
        let mut events = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..MAX_EVENT_PAGES {
            let mut query = vec![("singleEvents", "true"), ("maxResults", "250")];
            match sync_token {
                Some(token) => query.push(("syncToken", token)),
                // `timeMin`/`timeMax` only on a full sync: Google refuses them beside `syncToken`.
                None => {
                    query.push(("timeMin", time_min.as_str()));
                    query.push(("timeMax", time_max.as_str()));
                }
            }
            if let Some(token) = page_token.as_deref() {
                query.push(("pageToken", token));
            }
            let url = api_url(
                &self.ctx.config.endpoints.calendar,
                &["calendars", calendar, "events"],
                &query,
            );
            let page: EventsPage = match self.ctx.fetch(&url, "calendar events").await? {
                Fetched::Ok(page) => page,
                Fetched::Gone | Fetched::NotFound => return Ok(None),
            };
            events.extend(page.items.into_iter().filter(|event| id_ok(&event.id)));
            if let Some(next) = page.next_sync_token {
                return Ok(Some((events, Some(next))));
            }
            match page.next_page_token {
                Some(token) => page_token = Some(token),
                None => break,
            }
        }
        Ok(Some((events, None)))
    }

    fn event_item(&self, calendar: &str, event: &CalendarApiEvent) -> (IngestItem, CalendarEventRecord) {
        let now = Utc::now();
        let cancelled = event.status.as_deref() == Some("cancelled");
        let summary = clean_field(event.summary.as_deref(), MAX_TEXT_FIELD_BYTES);
        let summary = if summary.is_empty() { "(No title)".to_owned() } else { summary };
        let start = event.start.as_ref().map(EventTime::describe).unwrap_or_default();
        let end = event.end.as_ref().map(EventTime::describe).unwrap_or_default();
        let location = clean_field(event.location.as_deref(), MAX_TEXT_FIELD_BYTES);
        let description = clean_field(event.description.as_deref(), MAX_GOOGLE_BODY_BYTES);

        let mut content = String::new();
        if cancelled {
            content.push_str("[CANCELLED] ");
        }
        content.push_str(&summary);
        if !start.is_empty() {
            content.push_str("\nStart: ");
            content.push_str(&start);
        }
        if !end.is_empty() {
            content.push_str("\nEnd: ");
            content.push_str(&end);
        }
        if let Some(tz) = event.start.as_ref().and_then(|s| s.time_zone.as_deref()) {
            content.push_str("\nTime zone: ");
            content.push_str(truncate_utf8(tz, 64));
        }
        if !location.is_empty() {
            content.push_str("\nLocation: ");
            content.push_str(&location);
        }
        if !description.is_empty() {
            content.push_str("\n\n");
            content.push_str(&description);
        }
        let updated = clean_field(event.updated.as_deref(), 64);
        let canonical = format!(
            "{calendar}\0{}\0{updated}\0{}\0{start}\0{end}\0{summary}",
            event.id,
            event.status.as_deref().unwrap_or_default(),
        );
        let dedup_key = self.ctx.dedup_key("gcal_event", &canonical);
        let anchor = event
            .end
            .as_ref()
            .and_then(EventTime::utc)
            .or_else(|| event.start.as_ref().and_then(EventTime::utc))
            .unwrap_or(now);
        // Structured fields for the calendar card (Issue #17a); all bounded like the content.
        let start_time = event.start.as_ref();
        let all_day = start_time.is_some_and(EventTime::all_day);
        let local_date = start_time.and_then(EventTime::local_date);
        let tzid = start_time
            .and_then(|t| t.time_zone.as_deref())
            .map(|tz| truncate_utf8(tz, 64).to_owned());
        let start_utc = start_time.and_then(EventTime::utc);
        let end_utc = event.end.as_ref().and_then(EventTime::utc);
        let metadata_json = serde_json::to_string(&json!({
            "calendar_id": calendar,
            "event_id": event.id,
            "recurring_event_id": event.recurring_event_id,
            "status": event.status,
            "updated": updated,
            "cancelled": cancelled,
            "summary": summary,
            "start_utc": start_utc.map(|at| at.to_rfc3339()),
            "end_utc": end_utc.map(|at| at.to_rfc3339()),
            "local_date": local_date,
            "time_zone": tzid,
            "all_day": all_day,
            "location": (!location.is_empty()).then_some(location.as_str()),
        }))
        .ok();

        let event_record = calendar_event_record_from_api(&self.ctx.cursor_slug, calendar, event, now);
        let capture = RawCapture {
            id: deterministic_uuid(&dedup_key),
            source: self.ctx.cursor_slug.clone(),
            content,
            domain: DomainTag::Calendar,
            trust: TrustTaint::UntrustedExternal,
            metadata_json,
            captured_at: now,
            expires_at: capture_expiry(anchor, now),
            consolidated: false,
        };
        (IngestItem::new(dedup_key, IngestRecord::RawCapture(capture)), event_record)
    }
}

/// Converts a Google Calendar v3 API event payload into a first-class [`CalendarEventRecord`]
/// using the same deterministic row ID as [`GoogleCalendarPoller`] so write-backs and subsequent
/// background syncs update the exact same encrypted row without duplicates.
fn calendar_event_record_from_api(
    source: &str,
    calendar: &str,
    event: &CalendarApiEvent,
    now: DateTime<Utc>,
) -> CalendarEventRecord {
    let cancelled = event.status.as_deref() == Some("cancelled");
    let summary = clean_field(event.summary.as_deref(), MAX_TEXT_FIELD_BYTES);
    let summary = if summary.is_empty() {
        "(No title)".to_owned()
    } else {
        summary
    };
    let location = clean_field(event.location.as_deref(), MAX_TEXT_FIELD_BYTES);
    let description = clean_field(event.description.as_deref(), MAX_GOOGLE_BODY_BYTES);
    let start_time = event.start.as_ref();
    let all_day = start_time.is_some_and(EventTime::all_day);
    let local_date = start_time.and_then(EventTime::local_date);
    let tzid = start_time
        .and_then(|t| t.time_zone.as_deref())
        .map(|tz| truncate_utf8(tz, 64).to_owned());
    let start_utc = start_time.and_then(EventTime::utc);
    let end_utc = event.end.as_ref().and_then(EventTime::utc);

    let (record_starts_at, record_ends_at) = if let Some(s) = start_utc {
        (s, end_utc.unwrap_or(s))
    } else if let Some(date_s) = local_date.as_deref() {
        let s = NaiveDate::parse_from_str(date_s, "%Y-%m-%d")
            .ok()
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|dt| dt.and_utc())
            .unwrap_or(now);
        let e = event
            .end
            .as_ref()
            .and_then(EventTime::local_date)
            .and_then(|d| NaiveDate::parse_from_str(&d, "%Y-%m-%d").ok())
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|dt| dt.and_utc())
            .unwrap_or_else(|| s + ChronoDuration::days(1));
        (s, e)
    } else {
        (now, now)
    };
    let status = if cancelled {
        CalendarEventStatus::Cancelled
    } else if event
        .status
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("tentative"))
    {
        CalendarEventStatus::Tentative
    } else {
        CalendarEventStatus::Confirmed
    };
    let stable_event_key = compute_dedup_key(
        source,
        "gcal_event_row",
        format!("{calendar}\0{}", event.id).as_bytes(),
    );
    CalendarEventRecord {
        id: deterministic_uuid(&stable_event_key),
        source: source.to_owned(),
        external_id: event.id.clone(),
        calendar_id: calendar.to_owned(),
        starts_at: record_starts_at,
        ends_at: record_ends_at,
        all_day,
        local_date,
        tzid,
        status,
        trust: TrustTaint::UntrustedExternal,
        title: summary,
        location: (!location.is_empty()).then_some(location),
        description_preview: (!description.is_empty()).then_some(description),
        attendees: event
            .attendees
            .iter()
            .take(50)
            .filter_map(CalendarApiPerson::label)
            .collect(),
        organizer: event.organizer.as_ref().and_then(CalendarApiPerson::label),
        html_link: event
            .html_link
            .as_deref()
            .map(|l| clean_field(Some(l), MAX_TEXT_FIELD_BYTES))
            .filter(|l| !l.is_empty()),
        recurrence_id: event.recurring_event_id.clone(),
        updated_at: parse_rfc3339(event.updated.as_deref()).unwrap_or(now),
    }
}

// ---------------------------------------------------------------------------------------------
// Tasks
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TaskLists {
    #[serde(default)]
    items: Vec<TaskListEntry>,
}

#[derive(Deserialize)]
struct TaskListEntry {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TasksPage {
    #[serde(default)]
    items: Vec<GoogleTask>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct GoogleTask {
    id: String,
    title: Option<String>,
    notes: Option<String>,
    status: Option<String>,
    due: Option<String>,
    #[serde(default)]
    deleted: bool,
    updated: Option<String>,
}

/// Google Tasks v1 pull sync: every list with `showDeleted`, `showHidden` and `showCompleted`,
/// incremental by `updatedMin`. Upserts `TaskItem`s with deterministic ids: completed tasks are
/// `Done`, deleted ones `Cancelled`.
pub struct GoogleTasksPoller<S: IngestStore + TaskStore + SyncCursorStore> {
    ctx: GoogleApiContext<S>,
}

impl<S: IngestStore + TaskStore + SyncCursorStore> GoogleTasksPoller<S> {
    #[must_use]
    pub fn new(ctx: GoogleApiContext<S>) -> Self {
        Self { ctx }
    }

    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        self.ctx.check_access().await?;
        let started = Utc::now();
        let mut tokens = self.ctx.load_cursor().await?;
        let updated_min = tokens
            .get("updated_min")
            .and_then(|raw| parse_rfc3339(Some(raw)))
            .map(|at| at.to_rfc3339());
        let lists_url = api_url(
            &self.ctx.config.endpoints.tasks,
            &["users", "@me", "lists"],
            &[("maxResults", "100")],
        );
        let lists: TaskLists = match self.ctx.fetch(&lists_url, "task lists").await? {
            Fetched::Ok(lists) => lists,
            _ => return Err(ConnectorError::Http("Google task lists are unavailable".to_owned())),
        };
        let mut stats = IngestStats::default();
        let mut suppressed = 0;
        let mut complete = true;
        for list in lists.items.iter().filter(|l| id_ok(&l.id)).take(MAX_GOOGLE_TASK_LISTS) {
            let mut page_token: Option<String> = None;
            let mut finished = false;
            for _ in 0..MAX_TASK_PAGES {
                let mut query = vec![
                    ("showDeleted", "true"),
                    ("showHidden", "true"),
                    ("showCompleted", "true"),
                    ("maxResults", "100"),
                ];
                if let Some(min) = updated_min.as_deref() {
                    query.push(("updatedMin", min));
                }
                if let Some(token) = page_token.as_deref() {
                    query.push(("pageToken", token));
                }
                let url = api_url(
                    &self.ctx.config.endpoints.tasks,
                    &["lists", &list.id, "tasks"],
                    &query,
                );
                let page: TasksPage = match self.ctx.fetch(&url, "tasks").await? {
                    Fetched::Ok(page) => page,
                    // The list was deleted meanwhile.
                    Fetched::NotFound | Fetched::Gone => {
                        finished = true;
                        break;
                    }
                };
                for task in page.items.iter().filter(|t| id_ok(&t.id)) {
                    stats.items_seen += 1;
                    match self.upsert(&list.id, task).await {
                        Ok(()) => stats.items_ingested += 1,
                        Err(err) => push_capped_error(&mut stats.errors, &mut suppressed, err.to_string()),
                    }
                }
                match page.next_page_token {
                    Some(token) => page_token = Some(token),
                    None => {
                        finished = true;
                        break;
                    }
                }
            }
            complete &= finished;
        }
        finalize_capped_errors(&mut stats.errors, suppressed);
        if complete {
            tokens.insert(
                "updated_min".to_owned(),
                (started - TASKS_UPDATED_MIN_SKEW).to_rfc3339(),
            );
        }
        self.ctx.save_cursor(tokens).await?;
        Ok(stats)
    }

    async fn upsert(&self, list_id: &str, task: &GoogleTask) -> Result<(), ConnectorError> {
        let now = Utc::now();
        let key = self.ctx.dedup_key("google_task", &format!("{list_id}\0{}", task.id));
        let id = deterministic_uuid(&key);
        let store = self.ctx.store();
        let created_at = store.get_task(id).await?.map_or(now, |existing| existing.created_at);
        let status = if task.deleted {
            TaskStatus::Cancelled
        } else if task.status.as_deref() == Some("completed") {
            TaskStatus::Done
        } else {
            TaskStatus::Open
        };
        let title = clean_field(task.title.as_deref(), MAX_TEXT_FIELD_BYTES);
        let notes = clean_field(task.notes.as_deref(), MAX_GOOGLE_BODY_BYTES);
        let item = TaskItem {
            id,
            title: if title.is_empty() { "(Untitled task)".to_owned() } else { title },
            notes: (!notes.is_empty()).then_some(notes),
            status,
            priority: 2,
            due_at: parse_rfc3339(task.due.as_deref()),
            domain: DomainTag::Tasks,
            trust: TrustTaint::UntrustedExternal,
            source_ref: Some(format!("{}:{}", self.ctx.cursor_slug, task.id)),
            created_at,
            updated_at: parse_rfc3339(task.updated.as_deref()).unwrap_or(now),
        };
        store.upsert_task(&item).await?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Contacts
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConnectionsPage {
    #[serde(default)]
    connections: Vec<Person>,
    next_page_token: Option<String>,
    next_sync_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Person {
    resource_name: String,
    metadata: Option<PersonMetadata>,
    #[serde(default)]
    names: Vec<PersonName>,
    #[serde(default)]
    email_addresses: Vec<PersonValue>,
    #[serde(default)]
    phone_numbers: Vec<PersonValue>,
    #[serde(default)]
    organizations: Vec<PersonOrganization>,
}

#[derive(Deserialize)]
struct PersonMetadata {
    #[serde(default)]
    deleted: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersonName {
    display_name: Option<String>,
}

#[derive(Deserialize)]
struct PersonValue {
    value: Option<String>,
}

#[derive(Deserialize)]
struct PersonOrganization {
    name: Option<String>,
    title: Option<String>,
}

fn bounded_values<'a>(values: impl Iterator<Item = Option<&'a str>>) -> Vec<String> {
    values
        .filter_map(|value| {
            let value = clean_field(value, MAX_CONTACT_FIELD_BYTES);
            (!value.is_empty()).then_some(value)
        })
        .take(MAX_CONTACT_VALUES)
        .collect()
}

/// Google People API pull sync of `people/me/connections`, incremental by `syncToken` (Google
/// expires it after 7 days: `410 Gone` or `400 EXPIRED_SYNC_TOKEN` restarts a full sync). Each
/// contact is one short, searchable `MemoryEntry` with a deterministic id, updated in place.
pub struct GoogleContactsPoller<S: IngestStore + TaskStore + SyncCursorStore> {
    ctx: GoogleApiContext<S>,
}

impl<S: IngestStore + TaskStore + SyncCursorStore> GoogleContactsPoller<S> {
    #[must_use]
    pub fn new(ctx: GoogleApiContext<S>) -> Self {
        Self { ctx }
    }

    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        self.ctx.check_access().await?;
        let mut tokens = self.ctx.load_cursor().await?;
        let previous = tokens.get("sync").cloned();
        let mut outcome = self.sync(previous.as_deref()).await?;
        if outcome.is_none() && previous.is_some() {
            tracing::info!(source = %self.ctx.cursor_slug, "contacts sync token expired; resyncing");
            outcome = self.sync(None).await?;
        }
        let Some((people, next)) = outcome else {
            return Err(ConnectorError::Http("Google contacts are unavailable".to_owned()));
        };
        let mut stats = IngestStats::default();
        let mut suppressed = 0;
        for person in &people {
            stats.items_seen += 1;
            match self.apply(person).await {
                Ok(true) => stats.items_ingested += 1,
                Ok(false) => {}
                Err(err) => push_capped_error(&mut stats.errors, &mut suppressed, err.to_string()),
            }
        }
        finalize_capped_errors(&mut stats.errors, suppressed);
        match next {
            Some(token) => {
                tokens.insert("sync".to_owned(), token);
            }
            None => {
                tokens.remove("sync");
            }
        }
        self.ctx.save_cursor(tokens).await?;
        Ok(stats)
    }

    /// `Ok(None)` when the sync token expired.
    async fn sync(&self, sync_token: Option<&str>) -> Result<Option<(Vec<Person>, Option<String>)>, ConnectorError> {
        let mut people = Vec::new();
        let mut page_token: Option<String> = None;
        for _ in 0..MAX_CONTACT_PAGES {
            let mut query = vec![
                ("personFields", "names,emailAddresses,phoneNumbers,organizations,metadata"),
                ("pageSize", "200"),
                ("requestSyncToken", "true"),
            ];
            if let Some(token) = sync_token {
                query.push(("syncToken", token));
            }
            if let Some(token) = page_token.as_deref() {
                query.push(("pageToken", token));
            }
            let url = api_url(
                &self.ctx.config.endpoints.people,
                &["people", "me", "connections"],
                &query,
            );
            let page: ConnectionsPage = match self.ctx.fetch(&url, "contacts").await? {
                Fetched::Ok(page) => page,
                Fetched::Gone | Fetched::NotFound => return Ok(None),
            };
            people.extend(page.connections.into_iter().filter(|p| id_ok(&p.resource_name)));
            match page.next_page_token {
                Some(token) => page_token = Some(token),
                None => return Ok(Some((people, page.next_sync_token))),
            }
        }
        // Page cap reached: keep what was read, and do a full sync next time.
        Ok(Some((people, None)))
    }

    /// `true` if a contact was written, `false` if one was removed or nothing changed.
    async fn apply(&self, person: &Person) -> Result<bool, ConnectorError> {
        let key = self.ctx.dedup_key("google_contact", &person.resource_name);
        let id = deterministic_uuid(&key);
        let store = self.ctx.store();
        if person.metadata.as_ref().is_some_and(|m| m.deleted) {
            store.delete_memory(id).await?;
            return Ok(false);
        }
        let names = bounded_values(person.names.iter().map(|n| n.display_name.as_deref()));
        let emails = bounded_values(person.email_addresses.iter().map(|v| v.value.as_deref()));
        let phones = bounded_values(person.phone_numbers.iter().map(|v| v.value.as_deref()));
        let orgs = bounded_values(person.organizations.iter().map(|o| {
            o.name.as_deref().or(o.title.as_deref())
        }));
        let Some(title) = names.first().or_else(|| emails.first()).cloned() else {
            return Ok(false);
        };
        let mut content = format!("Contact: {title}");
        for (label, values) in [("Email", &emails), ("Phone", &phones), ("Organization", &orgs)] {
            if !values.is_empty() {
                content.push('\n');
                content.push_str(label);
                content.push_str(": ");
                content.push_str(&values.join(", "));
            }
        }
        let content = truncate_utf8(&content, MAX_CONTACT_CONTENT_BYTES).to_owned();
        let now = Utc::now();
        let existing = store.get_memory(id).await?;
        if existing
            .as_ref()
            .is_some_and(|e| e.title == title && e.content == content)
        {
            return Ok(false);
        }
        let entry = MemoryEntry {
            id,
            title,
            content,
            domain: DomainTag::Notes,
            trust: TrustTaint::UntrustedExternal,
            source_refs: vec![format!("{}:{}", self.ctx.cursor_slug, person.resource_name)],
            embedding: None,
            created_at: existing.map_or(now, |e| e.created_at),
            updated_at: now,
        };
        store.upsert_memory(&entry).await?;
        Ok(true)
    }
}

// ---------------------------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------------------------

/// Any of the Google pollers.
pub enum GoogleWorkspacePoller<S: IngestStore + TaskStore + SyncCursorStore> {
    Gmail(GmailApiPoller<S>),
    Calendar(GoogleCalendarPoller<S>),
    Tasks(GoogleTasksPoller<S>),
    Contacts(GoogleContactsPoller<S>),
    Health(GoogleHealthPoller<S>),
}

impl<S: IngestStore + TaskStore + SyncCursorStore> GoogleWorkspacePoller<S> {
    /// The poller of `ctx`'s service.
    pub fn new(ctx: GoogleApiContext<S>) -> Result<Self, ConnectorError> {
        Ok(match ctx.config.service {
            GoogleService::Gmail => Self::Gmail(GmailApiPoller::new(ctx)),
            GoogleService::Calendar => Self::Calendar(GoogleCalendarPoller::new(ctx)),
            GoogleService::Tasks => Self::Tasks(GoogleTasksPoller::new(ctx)),
            GoogleService::Contacts => Self::Contacts(GoogleContactsPoller::new(ctx)),
            GoogleService::Health => Self::Health(GoogleHealthPoller::new(ctx)),
        })
    }

    /// One sync. `ConnectorError::ReauthRequired` means polling should stop until the user
    /// reconnects (the token provider has already recorded the reconnect insight).
    pub async fn poll(&self) -> Result<IngestStats, ConnectorError> {
        match self {
            Self::Gmail(poller) => poller.poll().await,
            Self::Calendar(poller) => poller.poll().await,
            Self::Tasks(poller) => poller.poll().await,
            Self::Contacts(poller) => poller.poll().await,
            Self::Health(poller) => poller.poll().await,
        }
    }
}

impl<S: IngestStore + TaskStore + SyncCursorStore> fmt::Debug for GoogleWorkspacePoller<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ctx = match self {
            Self::Gmail(p) => &p.ctx,
            Self::Calendar(p) => &p.ctx,
            Self::Tasks(p) => &p.ctx,
            Self::Contacts(p) => &p.ctx,
            Self::Health(p) => p.ctx(),
        };
        f.debug_struct("GoogleWorkspacePoller")
            .field("cursor_slug", &ctx.cursor_slug)
            .finish()
    }
}

// ---------------------------------------------------------------------------------------------
// Hardened Write Client (Issue #115b, ADR-064)
// ---------------------------------------------------------------------------------------------

/// Maximum recipients across `To` + `Cc` in one outgoing Gmail message.
pub const MAX_WRITE_EMAIL_RECIPIENTS: usize = 20;
/// Maximum subject length in characters.
pub const MAX_WRITE_EMAIL_SUBJECT_CHARS: usize = 512;
/// Maximum plain-text body length in bytes (16 KiB).
pub const MAX_WRITE_EMAIL_BODY_BYTES: usize = 16 * 1024;
/// Maximum calendar event title length in characters.
pub const MAX_WRITE_CALENDAR_TITLE_CHARS: usize = 256;
/// Maximum calendar event location length in characters.
pub const MAX_WRITE_CALENDAR_LOCATION_CHARS: usize = 512;
/// Maximum calendar event description length in bytes (4 KiB).
pub const MAX_WRITE_CALENDAR_DESCRIPTION_BYTES: usize = 4 * 1024;
/// Maximum attendees on one calendar event.
pub const MAX_WRITE_CALENDAR_ATTENDEES: usize = 20;
/// Checked year bounds for calendar write timestamps/dates.
pub const MIN_WRITE_YEAR: i32 = 1970;
pub const MAX_WRITE_YEAR: i32 = 2200;

/// Returns `true` if `s` contains CR, LF, NUL, or any ASCII control character (`< 0x20` or `0x7F`).
#[must_use]
pub fn has_mime_header_injection(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

/// Returns `true` if `s` contains invisible, zero-width, control, or Unicode bidi characters.
#[must_use]
pub fn has_invisible_or_bidi(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{034F}'
                    | '\u{061C}'
                    | '\u{115F}'..='\u{1160}'
                    | '\u{17B4}'..='\u{17B5}'
                    | '\u{180B}'..='\u{180F}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{3164}'
                    | '\u{FEFF}'
                    | '\u{FFA0}'
                    | '\u{FFF0}'..='\u{FFFB}'
                    | '\u{E0000}'..='\u{E0FFF}'
            )
    })
}

/// Validates a bare RFC 5322 email `addr-spec` (`local@domain.tld`).
///
/// Strictly rejects header injection (`\r`, `\n`, `\0`, control chars), commas/semicolons,
/// whitespace, non-ASCII, and malformed local/domain parts. Errors never echo the address.
pub fn validate_email_address(raw: &str) -> Result<String, ConnectorError> {
    if has_mime_header_injection(raw) || has_invisible_or_bidi(raw) {
        return Err(ConnectorError::InvalidConfig(
            "recipient email contains disallowed control characters".to_owned(),
        ));
    }
    let addr = raw.trim();
    if addr.len() < 3 || addr.len() > 254 || !addr.is_ascii() {
        return Err(ConnectorError::InvalidConfig(
            "recipient email address is invalid".to_owned(),
        ));
    }
    if addr.bytes().any(|b| b.is_ascii_whitespace() || matches!(b, b',' | b';' | b'<' | b'>' | b'"' | b'\\' | b'(' | b')' | b'[' | b']' | b':')) {
        return Err(ConnectorError::InvalidConfig(
            "recipient email address contains invalid characters".to_owned(),
        ));
    }
    let mut parts = addr.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(ConnectorError::InvalidConfig(
            "recipient email address must contain a single @".to_owned(),
        ));
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return Err(ConnectorError::InvalidConfig(
            "recipient email local part is invalid".to_owned(),
        ));
    }
    let local_ok = local.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'.' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'/' | b'='
                    | b'?' | b'^' | b'_' | b'`' | b'{' | b'|' | b'}' | b'~'
            )
    });
    if !local_ok {
        return Err(ConnectorError::InvalidConfig(
            "recipient email local part contains invalid characters".to_owned(),
        ));
    }
    if domain.len() < 3
        || domain.len() > 253
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return Err(ConnectorError::InvalidConfig(
            "recipient email domain is invalid".to_owned(),
        ));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(ConnectorError::InvalidConfig(
            "recipient email domain must have a top-level domain".to_owned(),
        ));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ConnectorError::InvalidConfig(
                "recipient email domain label is invalid".to_owned(),
            ));
        }
    }
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(ConnectorError::InvalidConfig(
            "recipient email top-level domain is invalid".to_owned(),
        ));
    }
    Ok(addr.to_owned())
}

/// Extracts and validates a bare email `addr-spec` from a header value such as
/// `"Sam Example <sam@example.com>"` or `"sam@example.com"`.
///
/// Rejects any input containing `\r`, `\n`, `\0`, or ASCII control characters.
#[must_use]
pub fn extract_bare_email_address(raw: &str) -> Option<String> {
    if has_mime_header_injection(raw) || has_invisible_or_bidi(raw) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let (Some(open), Some(close)) = (trimmed.rfind('<'), trimmed.rfind('>')) {
        if open < close && trimmed[close + 1..].trim().is_empty() {
            return validate_email_address(&trimmed[open + 1..close]).ok();
        }
        return None;
    }
    validate_email_address(trimmed).ok()
}

/// Validates a Google Calendar event ID used in a URL path segment.
///
/// Allows only safe ASCII `[A-Za-z0-9_-]` (`1..=256` chars), strictly rejecting `/`, `\`, `?`,
/// `#`, `.`, `..`, `%`, whitespace, and control characters to prevent path traversal.
pub fn validate_google_event_id(id: &str) -> Result<(), ConnectorError> {
    let valid = !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(ConnectorError::InvalidConfig(
            "invalid Google Calendar event identifier".to_owned(),
        ))
    }
}

/// Validates a Google Calendar ID (`"primary"` or `"user@group.calendar.google.com"`).
///
/// Rejects `.`, `..`, `/`, `\`, `?`, `#`, `%`, whitespace, and control characters.
pub fn validate_google_calendar_id(id: &str) -> Result<(), ConnectorError> {
    let valid = !id.is_empty()
        && id.len() <= 256
        && id != "."
        && !id.contains("..")
        && id.bytes().all(|b| {
            b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%')
        });
    if valid {
        Ok(())
    } else {
        Err(ConnectorError::InvalidConfig(
            "invalid Google Calendar identifier".to_owned(),
        ))
    }
}

/// Validates a Gmail thread identifier (`1..=128` ASCII alphanumeric, `_`, or `-`).
pub fn validate_gmail_thread_id(id: &str) -> Result<(), ConnectorError> {
    let valid = !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        Ok(())
    } else {
        Err(ConnectorError::InvalidConfig(
            "invalid Gmail thread identifier".to_owned(),
        ))
    }
}

/// Validates an RFC 5322 `In-Reply-To` (single `<msg-id>`) or `References` (one or more
/// space-separated `<msg-id>` tokens) header value. Rejects CR/LF/NUL/controls.
pub fn validate_rfc5322_message_id_list(
    raw: &str,
    allow_multiple: bool,
) -> Result<String, ConnectorError> {
    if has_mime_header_injection(raw) || has_invisible_or_bidi(raw) {
        return Err(ConnectorError::InvalidConfig(
            "message-id header contains disallowed control characters".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    let max_total = if allow_multiple { 4096 } else { 900 };
    if trimmed.is_empty() || trimmed.len() > max_total || !trimmed.is_ascii() {
        return Err(ConnectorError::InvalidConfig(
            "message-id header is empty, too long, or non-ASCII".to_owned(),
        ));
    }
    let tokens: Vec<&str> = trimmed.split_ascii_whitespace().collect();
    if tokens.is_empty() || (!allow_multiple && tokens.len() != 1) || tokens.len() > 20 {
        return Err(ConnectorError::InvalidConfig(
            "message-id header token count is invalid".to_owned(),
        ));
    }
    for token in &tokens {
        let valid = token.len() >= 5
            && token.len() <= 900
            && token.starts_with('<')
            && token.ends_with('>')
            && token[1..token.len() - 1].contains('@')
            && token.bytes().all(|b| b.is_ascii_graphic());
        if !valid {
            return Err(ConnectorError::InvalidConfig(
                "message-id header is malformed".to_owned(),
            ));
        }
    }
    Ok(tokens.join(" "))
}

/// Encodes an already-validated subject line for RFC 5322: pure printable ASCII without RFC 2047
/// encoded-word prefixes (`=?`) is emitted as-is; any non-ASCII or `=?`-containing subject is
/// RFC 2047 UTF-8 Base64 encoded so recipient mail clients cannot decode attacker-injected
/// encoded-words into text that never appeared on the approval card (Issue #115b review B3).
fn encode_rfc5322_subject(subject: &str) -> String {
    if subject.bytes().all(|b| (0x20..=0x7E).contains(&b)) && !subject.contains("=?") {
        return subject.to_owned();
    }
    // Split UTF-8 bytes into <= 45-byte chunks (60 base64 chars, <= 75 total per encoded-word).
    let mut words = Vec::new();
    let mut start = 0;
    while start < subject.len() {
        let mut end = (start + 45).min(subject.len());
        while end > start && !subject.is_char_boundary(end) {
            end -= 1;
        }
        let encoded = Base64::encode_string(&subject.as_bytes()[start..end]);
        words.push(format!("=?UTF-8?B?{encoded}?="));
        start = end;
    }
    words.join("\r\n ")
}

fn wrap_base64_76(encoded: &str) -> String {
    let mut out = String::with_capacity(encoded.len() + (encoded.len() / 76) * 2);
    for (idx, chunk) in encoded.as_bytes().chunks(76).enumerate() {
        if idx > 0 {
            out.push_str("\r\n");
        }
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
        }
    }
    out
}

/// Request to send an email via Gmail (`users/me/messages/send`). Redacts all PII in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct SendGmailRequest {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub body: String,
    pub thread_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Option<String>,
}

impl fmt::Debug for SendGmailRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendGmailRequest")
            .field("to_count", &self.to.len())
            .field("cc_count", &self.cc.len())
            .field("subject", &"[REDACTED]")
            .field("body_bytes", &self.body.len())
            .field("has_thread_id", &self.thread_id.is_some())
            .field("has_in_reply_to", &self.in_reply_to.is_some())
            .finish()
    }
}

/// Identifier returned by Gmail after sending a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentGmailMessage {
    pub message_id: String,
    pub thread_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailSendResponse {
    id: String,
    thread_id: Option<String>,
}

/// Timed (`DateTime<Utc>`) or all-day (`NaiveDate`) boundary for Google Calendar event writes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CalendarEventTimeInput {
    DateTime(DateTime<Utc>),
    /// All-day date (`YYYY-MM-DD`). For Google Calendar API, `end` is exclusive.
    Date(NaiveDate),
}

impl CalendarEventTimeInput {
    fn year(self) -> i32 {
        match self {
            Self::DateTime(dt) => dt.year(),
            Self::Date(d) => d.year(),
        }
    }

    fn to_api_json(self) -> serde_json::Value {
        match self {
            Self::DateTime(dt) => json!({ "dateTime": dt.to_rfc3339() }),
            Self::Date(d) => json!({ "date": d.format("%Y-%m-%d").to_string() }),
        }
    }

    /// Merge-patch JSON for Google Calendar `PATCH`: explicitly clears the opposite field (`date`
    /// vs `dateTime`) with `null` so toggling `all_day` never returns HTTP 400 (Issue #115b SF4).
    fn to_patch_api_json(self) -> serde_json::Value {
        match self {
            Self::DateTime(dt) => {
                json!({ "dateTime": dt.to_rfc3339(), "date": serde_json::Value::Null })
            }
            Self::Date(d) => json!({
                "date": d.format("%Y-%m-%d").to_string(),
                "dateTime": serde_json::Value::Null
            }),
        }
    }
}

impl fmt::Debug for CalendarEventTimeInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DateTime(dt) => f.debug_tuple("DateTime").field(dt).finish(),
            Self::Date(d) => f.debug_tuple("Date").field(d).finish(),
        }
    }
}

fn validate_time_bounds(t: CalendarEventTimeInput) -> Result<(), ConnectorError> {
    if !(MIN_WRITE_YEAR..=MAX_WRITE_YEAR).contains(&t.year()) {
        return Err(ConnectorError::InvalidConfig(
            "calendar event year is outside the allowed 1970..=2200 range".to_owned(),
        ));
    }
    Ok(())
}

fn validate_time_pair(
    start: CalendarEventTimeInput,
    end: CalendarEventTimeInput,
) -> Result<(), ConnectorError> {
    validate_time_bounds(start)?;
    validate_time_bounds(end)?;
    match (start, end) {
        (CalendarEventTimeInput::DateTime(s), CalendarEventTimeInput::DateTime(e)) if e > s => {
            Ok(())
        }
        (CalendarEventTimeInput::Date(s), CalendarEventTimeInput::Date(e)) if e > s => Ok(()),
        (CalendarEventTimeInput::DateTime(_), CalendarEventTimeInput::Date(_))
        | (CalendarEventTimeInput::Date(_), CalendarEventTimeInput::DateTime(_)) => {
            Err(ConnectorError::InvalidConfig(
                "calendar event start and end must both be timestamps or both be all-day dates"
                    .to_owned(),
            ))
        }
        _ => Err(ConnectorError::InvalidConfig(
            "calendar event end must be strictly after start".to_owned(),
        )),
    }
}

/// Request to create a Google Calendar event (`POST calendars/{calendarId}/events`).
/// Redacts all PII in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct CreateCalendarEventRequest {
    pub calendar_id: String,
    pub title: String,
    pub start: CalendarEventTimeInput,
    pub end: CalendarEventTimeInput,
    pub location: Option<String>,
    pub description: Option<String>,
    pub attendees: Vec<String>,
}

impl fmt::Debug for CreateCalendarEventRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateCalendarEventRequest")
            .field("calendar_id", &"[REDACTED]")
            .field("title", &"[REDACTED]")
            .field("start", &self.start)
            .field("end", &self.end)
            .field("has_location", &self.location.is_some())
            .field("description_bytes", &self.description.as_ref().map(String::len))
            .field("attendees_count", &self.attendees.len())
            .finish()
    }
}

/// Request to patch an existing Google Calendar event (`PATCH calendars/{calendarId}/events/{eventId}`).
/// Redacts all PII in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct UpdateCalendarEventRequest {
    pub calendar_id: String,
    pub event_id: String,
    pub title: Option<String>,
    pub start: Option<CalendarEventTimeInput>,
    pub end: Option<CalendarEventTimeInput>,
    pub location: Option<String>,
    pub description: Option<String>,
}

impl fmt::Debug for UpdateCalendarEventRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateCalendarEventRequest")
            .field("calendar_id", &"[REDACTED]")
            .field("event_id", &"[REDACTED]")
            .field("has_title", &self.title.is_some())
            .field("start", &self.start)
            .field("end", &self.end)
            .field("has_location", &self.location.is_some())
            .field("description_bytes", &self.description.as_ref().map(String::len))
            .finish()
    }
}

/// Hardened Google Workspace write client (Issue #115b, ADR-064) for sending Gmail messages and
/// creating/updating Google Calendar events over public-HTTPS-only, zero-redirect
/// [`GoogleApiTransport`].
///
/// Every method re-verifies the required opt-in write scope (`GmailSend` / `CalendarEvents`)
/// immediately before sending, validates all inputs against injection/traversal/bounds, and never
/// leaks access tokens, URLs, recipients, subjects, or bodies in error messages.
pub struct GoogleWorkspaceWriter {
    account: String,
    provider: Arc<GoogleTokenProvider>,
    transport: Arc<dyn GoogleApiTransport>,
    endpoints: GoogleApiEndpoints,
}

impl fmt::Debug for GoogleWorkspaceWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleWorkspaceWriter")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

impl GoogleWorkspaceWriter {
    pub fn new(
        account: &str,
        provider: Arc<GoogleTokenProvider>,
        transport: Arc<dyn GoogleApiTransport>,
        endpoints: GoogleApiEndpoints,
    ) -> Result<Self, ConnectorError> {
        if !valid_google_slug(account) {
            return Err(ConnectorError::InvalidConfig(
                "Google account name must be 1 to 32 of a-z, 0-9, - and _".to_owned(),
            ));
        }
        Ok(Self {
            account: account.to_owned(),
            provider,
            transport,
            endpoints,
        })
    }

    async fn require_scope(&self, required: GoogleScope) -> Result<(), ConnectorError> {
        let Some(summary) = self.provider.summary(&self.account).await? else {
            return Err(ConnectorError::ReauthRequired("not_connected"));
        };
        if summary.status != GoogleTokenStatus::Active {
            return Err(ConnectorError::ReauthRequired("reauth_required"));
        }
        if !summary.scopes.contains(&required) {
            return Err(ConnectorError::ReauthRequired("scope_not_granted"));
        }
        Ok(())
    }

    /// Validates, builds an RFC 5322 MIME message, base64url-encodes `raw`, and POSTs to
    /// `users/me/messages/send`. Never leaks tokens, URLs, recipients, subject, or body in errors.
    pub async fn send_gmail_message(
        &self,
        request: &SendGmailRequest,
    ) -> Result<SentGmailMessage, ConnectorError> {
        // Validate input before touching credentials or network.
        if request.to.is_empty() {
            return Err(ConnectorError::InvalidConfig(
                "email must have at least one recipient".to_owned(),
            ));
        }
        if request.to.len().saturating_add(request.cc.len()) > MAX_WRITE_EMAIL_RECIPIENTS {
            return Err(ConnectorError::InvalidConfig(format!(
                "email may have at most {MAX_WRITE_EMAIL_RECIPIENTS} recipients"
            )));
        }
        let mut to_addrs = Vec::with_capacity(request.to.len());
        for raw in &request.to {
            to_addrs.push(validate_email_address(raw)?);
        }
        let mut cc_addrs = Vec::with_capacity(request.cc.len());
        for raw in &request.cc {
            cc_addrs.push(validate_email_address(raw)?);
        }
        if has_mime_header_injection(&request.subject) || has_invisible_or_bidi(&request.subject) {
            return Err(ConnectorError::InvalidConfig(
                "email subject contains disallowed control characters".to_owned(),
            ));
        }
        let subject = request.subject.trim();
        if subject.is_empty()
            || subject.chars().count() > MAX_WRITE_EMAIL_SUBJECT_CHARS
            || subject.len() > 980
        {
            return Err(ConnectorError::InvalidConfig(
                "email subject must be 1 to 512 characters".to_owned(),
            ));
        }
        if request.body.contains('\0') {
            return Err(ConnectorError::InvalidConfig(
                "email body contains disallowed NUL character".to_owned(),
            ));
        }
        if request.body.trim().is_empty() || request.body.len() > MAX_WRITE_EMAIL_BODY_BYTES {
            return Err(ConnectorError::InvalidConfig(format!(
                "email body must be non-empty and at most {MAX_WRITE_EMAIL_BODY_BYTES} bytes"
            )));
        }
        let in_reply_to = match request.in_reply_to.as_deref() {
            Some(v) if !v.trim().is_empty() => Some(validate_rfc5322_message_id_list(v, false)?),
            _ => None,
        };
        let references = match request.references.as_deref() {
            Some(v) if !v.trim().is_empty() => Some(validate_rfc5322_message_id_list(v, true)?),
            _ => None,
        };
        let thread_id = match request.thread_id.as_deref() {
            Some(v) if !v.trim().is_empty() => {
                let tid = v.trim();
                validate_gmail_thread_id(tid)?;
                Some(tid.to_owned())
            }
            _ => None,
        };

        // Re-verify active GmailSend grant immediately before acquiring token & calling Gmail API.
        self.require_scope(GoogleScope::GmailSend).await?;

        // Issue #115b review (SF3): fold `To:`, `Cc:`, and `References:` headers so every
        // RFC 5322 header line stays strictly <= 998 octets even with up to 20 long addresses.
        let mut mime = String::new();
        mime.push_str("To: ");
        mime.push_str(&to_addrs.join(",\r\n "));
        mime.push_str("\r\n");
        if !cc_addrs.is_empty() {
            mime.push_str("Cc: ");
            mime.push_str(&cc_addrs.join(",\r\n "));
            mime.push_str("\r\n");
        }
        mime.push_str("Subject: ");
        mime.push_str(&encode_rfc5322_subject(subject));
        mime.push_str("\r\n");
        if let Some(ref reply_to) = in_reply_to {
            mime.push_str("In-Reply-To: ");
            mime.push_str(reply_to);
            mime.push_str("\r\n");
        }
        if let Some(ref refs) = references {
            let folded_refs = refs
                .split_ascii_whitespace()
                .collect::<Vec<_>>()
                .join("\r\n ");
            mime.push_str("References: ");
            mime.push_str(&folded_refs);
            mime.push_str("\r\n");
        }
        mime.push_str("MIME-Version: 1.0\r\n");
        mime.push_str("Content-Type: text/plain; charset=\"UTF-8\"\r\n");
        mime.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        let normalized_body = request.body.replace("\r\n", "\n").replace('\r', "\n").replace('\n', "\r\n");
        let body_b64 = wrap_base64_76(&Base64::encode_string(normalized_body.as_bytes()));
        mime.push_str(&body_b64);

        let raw_b64url = Base64UrlUnpadded::encode_string(mime.as_bytes());
        let mut payload = serde_json::Map::new();
        payload.insert("raw".to_owned(), serde_json::Value::String(raw_b64url));
        if let Some(tid) = thread_id {
            payload.insert("threadId".to_owned(), serde_json::Value::String(tid));
        }

        let url = api_url(&self.endpoints.gmail, &["users", "me", "messages", "send"], &[]);
        let token = google_access_token(&self.provider, &self.account).await?;
        let response = self
            .transport
            .post_json(&url, &token, &serde_json::Value::Object(payload))
            .await?;
        drop(token);

        match response.status {
            200..=299 => {
                let parsed: GmailSendResponse = serde_json::from_slice(&response.body).map_err(|_| {
                    ConnectorError::ParseError("unexpected Gmail send response from Google".to_owned())
                })?;
                if !id_ok(&parsed.id) {
                    return Err(ConnectorError::ParseError(
                        "unexpected Gmail message id in send response".to_owned(),
                    ));
                }
                Ok(SentGmailMessage {
                    message_id: parsed.id,
                    thread_id: parsed.thread_id.filter(|id| id_ok(id)),
                })
            }
            401 => Err(ConnectorError::Unauthorized),
            status => Err(ConnectorError::Http(format!(
                "Google Gmail send answered HTTP {status}"
            ))),
        }
    }

    /// Validates and creates a Google Calendar event (`POST calendars/{calendarId}/events`),
    /// returning a parsed [`CalendarEventRecord`] ready for immediate local store write-back.
    pub async fn create_calendar_event(
        &self,
        request: &CreateCalendarEventRequest,
    ) -> Result<CalendarEventRecord, ConnectorError> {
        let calendar_id = if request.calendar_id.trim().is_empty() {
            "primary"
        } else {
            request.calendar_id.trim()
        };
        validate_google_calendar_id(calendar_id)?;

        if has_mime_header_injection(&request.title) || has_invisible_or_bidi(&request.title) {
            return Err(ConnectorError::InvalidConfig(
                "calendar event title contains disallowed control characters".to_owned(),
            ));
        }
        let title = request.title.trim();
        if title.is_empty() || title.chars().count() > MAX_WRITE_CALENDAR_TITLE_CHARS {
            return Err(ConnectorError::InvalidConfig(format!(
                "calendar event title must be 1 to {MAX_WRITE_CALENDAR_TITLE_CHARS} characters"
            )));
        }
        validate_time_pair(request.start, request.end)?;

        let location = match request.location.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(loc) => {
                if has_mime_header_injection(loc) || has_invisible_or_bidi(loc) {
                    return Err(ConnectorError::InvalidConfig(
                        "calendar event location contains disallowed control characters".to_owned(),
                    ));
                }
                if loc.chars().count() > MAX_WRITE_CALENDAR_LOCATION_CHARS {
                    return Err(ConnectorError::InvalidConfig(format!(
                        "calendar event location must be at most {MAX_WRITE_CALENDAR_LOCATION_CHARS} characters"
                    )));
                }
                Some(loc.to_owned())
            }
            None => None,
        };
        let description = match request.description.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(desc) => {
                if desc.contains('\0') {
                    return Err(ConnectorError::InvalidConfig(
                        "calendar event description contains disallowed NUL character".to_owned(),
                    ));
                }
                if desc.len() > MAX_WRITE_CALENDAR_DESCRIPTION_BYTES {
                    return Err(ConnectorError::InvalidConfig(format!(
                        "calendar event description must be at most {MAX_WRITE_CALENDAR_DESCRIPTION_BYTES} bytes"
                    )));
                }
                Some(desc.to_owned())
            }
            None => None,
        };
        if request.attendees.len() > MAX_WRITE_CALENDAR_ATTENDEES {
            return Err(ConnectorError::InvalidConfig(format!(
                "calendar event may have at most {MAX_WRITE_CALENDAR_ATTENDEES} attendees"
            )));
        }
        let mut attendees = Vec::with_capacity(request.attendees.len());
        for raw in &request.attendees {
            attendees.push(json!({ "email": validate_email_address(raw)? }));
        }

        // Re-verify active CalendarEvents grant immediately before calling Google Calendar API.
        self.require_scope(GoogleScope::CalendarEvents).await?;

        let mut payload = serde_json::Map::new();
        payload.insert("summary".to_owned(), serde_json::Value::String(title.to_owned()));
        payload.insert("start".to_owned(), request.start.to_api_json());
        payload.insert("end".to_owned(), request.end.to_api_json());
        if let Some(loc) = location {
            payload.insert("location".to_owned(), serde_json::Value::String(loc));
        }
        if let Some(desc) = description {
            payload.insert("description".to_owned(), serde_json::Value::String(desc));
        }
        if !attendees.is_empty() {
            payload.insert("attendees".to_owned(), serde_json::Value::Array(attendees));
        }

        let url = api_url(&self.endpoints.calendar, &["calendars", calendar_id, "events"], &[]);
        let token = google_access_token(&self.provider, &self.account).await?;
        let response = self
            .transport
            .post_json(&url, &token, &serde_json::Value::Object(payload))
            .await?;

        let parsed = self.parse_calendar_write_event(response, "calendar create")?;
        let canonical_calendar_id = self
            .resolve_canonical_calendar_id(calendar_id, &parsed, &token)
            .await;
        drop(token);
        let source = google_cursor_slug(&self.account, GoogleService::Calendar);
        Ok(calendar_event_record_from_api(
            &source,
            &canonical_calendar_id,
            &parsed,
            Utc::now(),
        ))
    }

    /// Validates and patches an existing Google Calendar event
    /// (`PATCH calendars/{calendarId}/events/{eventId}`), returning a parsed
    /// [`CalendarEventRecord`] ready for immediate local store write-back.
    pub async fn update_calendar_event(
        &self,
        request: &UpdateCalendarEventRequest,
    ) -> Result<CalendarEventRecord, ConnectorError> {
        let calendar_id = if request.calendar_id.trim().is_empty() {
            "primary"
        } else {
            request.calendar_id.trim()
        };
        validate_google_calendar_id(calendar_id)?;
        validate_google_event_id(request.event_id.trim())?;

        let mut payload = serde_json::Map::new();
        if let Some(raw_title) = request.title.as_deref() {
            if has_mime_header_injection(raw_title) || has_invisible_or_bidi(raw_title) {
                return Err(ConnectorError::InvalidConfig(
                    "calendar event title contains disallowed control characters".to_owned(),
                ));
            }
            let title = raw_title.trim();
            if title.is_empty() || title.chars().count() > MAX_WRITE_CALENDAR_TITLE_CHARS {
                return Err(ConnectorError::InvalidConfig(format!(
                    "calendar event title must be 1 to {MAX_WRITE_CALENDAR_TITLE_CHARS} characters"
                )));
            }
            payload.insert("summary".to_owned(), serde_json::Value::String(title.to_owned()));
        }
        match (request.start, request.end) {
            (Some(start), Some(end)) => {
                validate_time_pair(start, end)?;
                payload.insert("start".to_owned(), start.to_patch_api_json());
                payload.insert("end".to_owned(), end.to_patch_api_json());
            }
            (Some(start), None) => {
                validate_time_bounds(start)?;
                payload.insert("start".to_owned(), start.to_patch_api_json());
            }
            (None, Some(end)) => {
                validate_time_bounds(end)?;
                payload.insert("end".to_owned(), end.to_patch_api_json());
            }
            (None, None) => {}
        }
        if let Some(raw_loc) = request.location.as_deref() {
            let loc = raw_loc.trim();
            if has_mime_header_injection(loc) || has_invisible_or_bidi(loc) {
                return Err(ConnectorError::InvalidConfig(
                    "calendar event location contains disallowed control characters".to_owned(),
                ));
            }
            if loc.chars().count() > MAX_WRITE_CALENDAR_LOCATION_CHARS {
                return Err(ConnectorError::InvalidConfig(format!(
                    "calendar event location must be at most {MAX_WRITE_CALENDAR_LOCATION_CHARS} characters"
                )));
            }
            payload.insert("location".to_owned(), serde_json::Value::String(loc.to_owned()));
        }
        if let Some(desc) = request.description.as_deref() {
            if desc.contains('\0') {
                return Err(ConnectorError::InvalidConfig(
                    "calendar event description contains disallowed NUL character".to_owned(),
                ));
            }
            if desc.len() > MAX_WRITE_CALENDAR_DESCRIPTION_BYTES {
                return Err(ConnectorError::InvalidConfig(format!(
                    "calendar event description must be at most {MAX_WRITE_CALENDAR_DESCRIPTION_BYTES} bytes"
                )));
            }
            payload.insert("description".to_owned(), serde_json::Value::String(desc.to_owned()));
        }
        if payload.is_empty() {
            return Err(ConnectorError::InvalidConfig(
                "calendar event update must specify at least one field".to_owned(),
            ));
        }

        // Re-verify active CalendarEvents grant immediately before calling Google Calendar API.
        self.require_scope(GoogleScope::CalendarEvents).await?;

        let event_id = request.event_id.trim();
        let url = api_url(
            &self.endpoints.calendar,
            &["calendars", calendar_id, "events", event_id],
            &[],
        );
        let token = google_access_token(&self.provider, &self.account).await?;
        let response = self
            .transport
            .patch_json(&url, &token, &serde_json::Value::Object(payload))
            .await?;

        let parsed = self.parse_calendar_write_event(response, "calendar update")?;
        let canonical_calendar_id = self
            .resolve_canonical_calendar_id(calendar_id, &parsed, &token)
            .await;
        drop(token);
        let source = google_cursor_slug(&self.account, GoogleService::Calendar);
        Ok(calendar_event_record_from_api(
            &source,
            &canonical_calendar_id,
            &parsed,
            Utc::now(),
        ))
    }

    /// Issue #115b review (B1): resolves `"primary"` to the account's canonical calendar ID (such
    /// as `me@example.com`, matching `GoogleCalendarPoller::calendars()`) so write-backs and
    /// subsequent background syncs share the exact same row UUID and never create duplicate rows.
    async fn resolve_canonical_calendar_id(
        &self,
        requested: &str,
        event: &CalendarApiEvent,
        access_token: &str,
    ) -> String {
        if requested != "primary" {
            return requested.to_owned();
        }
        if let Some(org_email) = event
            .organizer
            .as_ref()
            .filter(|o| o.is_self != Some(false))
            .and_then(|o| o.email.as_deref())
            .map(str::trim)
            .filter(|e| !e.is_empty() && validate_google_calendar_id(e).is_ok())
        {
            return org_email.to_owned();
        }
        #[derive(Deserialize)]
        struct CalendarMeta {
            id: String,
        }
        let url = api_url(&self.endpoints.calendar, &["calendars", "primary"], &[]);
        if let Ok(resp) = self.transport.get(&url, access_token).await {
            if (200..=299).contains(&resp.status) {
                if let Ok(meta) = serde_json::from_slice::<CalendarMeta>(&resp.body) {
                    let id = meta.id.trim();
                    if !id.is_empty() && validate_google_calendar_id(id).is_ok() {
                        return id.to_owned();
                    }
                }
            }
        }
        requested.to_owned()
    }

    fn parse_calendar_write_event(
        &self,
        response: GoogleApiResponse,
        what: &str,
    ) -> Result<CalendarApiEvent, ConnectorError> {
        match response.status {
            200..=299 => {
                let parsed: CalendarApiEvent =
                    serde_json::from_slice(&response.body).map_err(|_| {
                        ConnectorError::ParseError(format!(
                            "unexpected {what} response from Google"
                        ))
                    })?;
                if !id_ok(&parsed.id) {
                    return Err(ConnectorError::ParseError(format!(
                        "unexpected event id in Google {what} response"
                    )));
                }
                Ok(parsed)
            }
            401 => Err(ConnectorError::Unauthorized),
            status => Err(ConnectorError::Http(format!(
                "Google {what} answered HTTP {status}"
            ))),
        }
    }
}

#[cfg(test)]
#[path = "google_workspace_tests.rs"]
mod tests;
