//! Google BYOC OAuth routes (Issue #13b). All of them exist on this machine only: none is part of
//! the API that paired devices reach through the relay.
//!
//! - `POST /connectors/google/oauth/start` takes an uploaded Desktop `client_secret.json` (kept in
//!   RAM with the pending authorization and stored only once consent succeeds, together with the
//!   tokens) or reuses the stored client to reconnect, and returns Google's consent URL. Never the client secret, the
//!   `code_verifier` or the `state`, except as the `state` parameter inside that URL.
//! - `GET /connectors/google/oauth/callback` is where Google sends the browser back to, on
//!   `http://127.0.0.1:<port>`. A top-level navigation from `accounts.google.com` is cross-site and
//!   carries no session, so this one route sits outside the same-origin and token checks, like
//!   webhooks: it is authorized by the single-use, unguessable `state` that an authorized
//!   `start` created. It answers with a fixed HTML page that echoes nothing from the request.
//! - `GET /connectors/google/status` lists accounts: slug, status and scopes, no secret.
//! - `DELETE /connectors/google/:slug` revokes the grant at Google (best effort), always wipes
//!   both vault entries, stops the account's Google pollers and deletes their sync cursors.
//!
//! Issue #13c: a successful callback (and daemon start, through [`start_google_accounts`]) starts
//! one read-only pull poller per granted service (Gmail, Calendar, Tasks, Contacts, Health) through the
//! [`crate::ConnectorSupervisor`], which also updates the Zone 1 `OsTopology` connector domains.
//!
//! Issue #13d: the opt-in Health scope adds a Google Health API poller the same way, and the
//! opt-in Photos Picker scope enables the import routes in [`crate::google_photos`].
//!
//! Audit events (`google_oauth`) carry only `slug`, `scopes` and `outcome`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::{
    extract::{rejection::JsonRejection, RawQuery, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use core_connectors::oauth::{
    exchange_code, google_of_vault_key, revoke_token, valid_google_slug, GoogleClient,
    GoogleOAuthTransport, GoogleScope, GoogleTokenProvider, GoogleTokenStatus, GoogleVaultPart,
    PendingAuthorizations, GOOGLE_CALLBACK_PATH,
};
use core_connectors::{
    google_cursor_slug, google_photos_source, ConnectorError, GoogleApiEndpoints,
    GoogleApiTransport, GooglePhotosPickerClient, GoogleService, GoogleWorkspaceConfig,
    GoogleWorkspaceSource, GoogleWorkspaceWriter, HttpsGoogleApiTransport,
};
use core_store::{
    AuditStore, InsightStore, SecretVaultStore, SqliteStore, SyncCursorStore, VaultPhotoStore,
};
use core_types::InsightResolutionReason;
use serde::Deserialize;
use serde_json::json;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::{
    auth::Actor,
    error::{ApiError, ApiPath},
    records::audit_event,
    to_completion, AppState,
};

/// The default account name.
const DEFAULT_SLUG: &str = "google";

/// Google OAuth state shared by the handlers: started authorizations (RAM only) and the provider.
pub struct GoogleOAuth {
    pub(crate) pending: PendingAuthorizations,
    pub(crate) provider: Arc<GoogleTokenProvider>,
    /// Where the Google Workspace pollers send their requests (Issue #13c).
    api: Arc<dyn GoogleApiTransport>,
    endpoints: GoogleApiEndpoints,
}

impl GoogleOAuth {
    pub(crate) fn new(store: &Arc<SqliteStore>, transport: Arc<dyn GoogleOAuthTransport>) -> Self {
        Self {
            pending: PendingAuthorizations::default(),
            provider: Arc::new(GoogleTokenProvider::new(
                Arc::clone(store) as _,
                Arc::clone(store) as _,
                transport,
            )),
            api: Arc::new(HttpsGoogleApiTransport::default()),
            endpoints: GoogleApiEndpoints::default(),
        }
    }

    /// The same, with the pollers' requests sent through `api` to `endpoints`. For tests.
    pub(crate) fn with_api(mut self, api: Arc<dyn GoogleApiTransport>, endpoints: GoogleApiEndpoints) -> Self {
        self.api = api;
        self.endpoints = endpoints;
        self
    }

    /// Access tokens for the Google pull connectors, refreshed with one request per account.
    pub fn provider(&self) -> &GoogleTokenProvider {
        &self.provider
    }

    /// The Photos Picker client of `slug`, through the same transport as the pollers.
    pub(crate) fn photos_client(&self, slug: &str) -> Result<GooglePhotosPickerClient, ConnectorError> {
        GooglePhotosPickerClient::new(slug, Arc::clone(&self.provider), Arc::clone(&self.api), &self.endpoints)
    }

    /// Hardened Google Workspace write client for `slug`, through the same transport & endpoints
    /// as the pollers (Issue #115b, ADR-064).
    pub(crate) fn workspace_writer(&self, slug: &str) -> Result<GoogleWorkspaceWriter, ConnectorError> {
        GoogleWorkspaceWriter::new(
            slug,
            Arc::clone(&self.provider),
            Arc::clone(&self.api),
            self.endpoints.clone(),
        )
    }

    /// Sorted slugs of Google accounts that have tokens stored in the vault.
    pub(crate) async fn list_token_slugs(&self, store: &SqliteStore) -> Vec<String> {
        let Ok(keys) = store.list_secret_keys().await else {
            return Vec::new();
        };
        let slugs: BTreeSet<String> = keys
            .iter()
            .filter_map(|key| match google_of_vault_key(key) {
                Some((slug, GoogleVaultPart::Tokens)) => Some(slug.to_owned()),
                _ => None,
            })
            .collect();
        slugs.into_iter().collect()
    }

    /// Sorted slugs of active Google accounts whose current grant includes `scope`.
    pub(crate) async fn accounts_with_scope(
        &self,
        store: &SqliteStore,
        scope: GoogleScope,
    ) -> Vec<String> {
        let slugs = self.list_token_slugs(store).await;
        let mut active = Vec::new();
        for slug in slugs {
            if let Ok(Some(summary)) = self.provider.summary(&slug).await {
                if summary.status == GoogleTokenStatus::Active && summary.scopes.contains(&scope) {
                    active.push(slug);
                }
            }
        }
        active
    }

    /// Whether `slug` has an active Google grant currently including `scope`.
    pub(crate) async fn has_active_scope(&self, slug: &str, scope: GoogleScope) -> bool {
        matches!(
            self.provider.summary(slug).await,
            Ok(Some(summary))
                if summary.status == GoogleTokenStatus::Active && summary.scopes.contains(&scope)
        )
    }

    /// One poller source per service in `services`.
    fn sources(&self, slug: &str, services: &[GoogleService]) -> Vec<GoogleWorkspaceSource> {
        services
            .iter()
            .filter_map(|service| {
                let config = GoogleWorkspaceConfig::new(slug, *service).ok()?;
                Some(GoogleWorkspaceSource {
                    config: config.with_endpoints(self.endpoints.clone()),
                    provider: Arc::clone(&self.provider),
                    transport: Arc::clone(&self.api),
                })
            })
            .collect()
    }
}

/// Runs exactly the pollers the account's stored grant allows: one per granted service while it is
/// `active`, none once it needs reconnecting or is gone. Caller holds `connectors.write`.
pub(crate) async fn sync_google_pollers(state: &AppState, slug: &str) {
    let (services, active_grant, has_photos_picker) = match state.google.provider.summary(slug).await {
        Ok(Some(summary)) if summary.status == GoogleTokenStatus::Active => (
            GoogleService::granted(&summary.scopes),
            true,
            summary.scopes.contains(&GoogleScope::PhotosPicker),
        ),
        Ok(_) => (Vec::new(), false, false),
        Err(err) => {
            warn!(%slug, error = %err, "cannot read the Google grant; its pollers stay as they are");
            return;
        }
    };
    let names: Vec<&str> = services.iter().map(|service| service.as_str()).collect();
    state
        .connectors
        .set_google(slug, state.google.sources(slug, &services));
    // Issue #115a (`ADR-063`, review B2) + N-R2-1 (`#115b`): when an active Google grant has its
    // scopes narrowed (dropping any service), clear that service's sync cursor so re-enabling it
    // later runs a clean full initial sync, and erase dropped Gmail/Calendar rows and raw captures.
    if active_grant {
        use core_store::{CalendarEventStore, EmailStore, RawCaptureStore};
        for service in GoogleService::ALL {
            if !services.contains(&service) {
                let src = google_cursor_slug(slug, service);
                if let Err(err) = state.store.delete_sync_cursor(&src).await {
                    warn!(%slug, service = service.as_str(), error = %err, "failed to erase Google sync cursor after scope narrowing");
                }
                match service {
                    GoogleService::Gmail => {
                        if let Err(err) = state.store.delete_emails_by_source(&src).await {
                            warn!(%slug, error = %err, "failed to erase Gmail rows after scope narrowing");
                        }
                        if let Err(err) = state.store.delete_raw_captures_by_source(&src).await {
                            warn!(%slug, error = %err, "failed to erase Gmail raw captures after scope narrowing");
                        }
                    }
                    GoogleService::Calendar => {
                        if let Err(err) = state.store.delete_calendar_events_by_source(&src).await {
                            warn!(%slug, error = %err, "failed to erase Calendar rows after scope narrowing");
                        }
                        if let Err(err) = state.store.delete_raw_captures_by_source(&src).await {
                            warn!(%slug, error = %err, "failed to erase Calendar raw captures after scope narrowing");
                        }
                    }
                    _ => {}
                }
            }
        }
        // Issue #114 (`ADR-067`): when an active grant narrows scopes and drops `PhotosPicker`,
        // erase all encrypted imported thumbnails for that Google account.
        if !has_photos_picker {
            let photos_src = google_photos_source(slug);
            if let Err(err) = state.store.delete_vault_photos_by_source(&photos_src).await {
                warn!(%slug, error = %err, "failed to erase Google Photos thumbnails after scope narrowing");
            }
        }
    }
    info!(%slug, services = ?names, "Google pollers set");
}

/// Starts the pollers of every connected Google account, at daemon start. Logs slugs only.
pub async fn start_google_accounts(state: &AppState) -> core_store::StoreResult<()> {
    let slugs: BTreeSet<String> = state
        .store
        .list_secret_keys()
        .await?
        .iter()
        .filter_map(|key| match google_of_vault_key(key) {
            Some((slug, GoogleVaultPart::Tokens)) => Some(slug.to_owned()),
            _ => None,
        })
        .collect();
    let _ordered = state.connectors.write.lock().await;
    for slug in slugs {
        sync_google_pollers(state, &slug).await;
    }
    Ok(())
}

fn scope_ids(scopes: &BTreeSet<GoogleScope>) -> Vec<GoogleScope> {
    scopes.iter().copied().collect()
}

async fn audit(
    state: &AppState,
    actor: Actor,
    outcome: &str,
    slug: &str,
    scopes: &BTreeSet<GoogleScope>,
) -> Result<(), ApiError> {
    let event = audit_event(
        actor,
        "google_oauth",
        outcome,
        json!({ "slug": slug, "scopes": scope_ids(scopes), "outcome": outcome }),
    );
    state.store.append_audit_event(&event).await?;
    Ok(())
}

/// `POST /connectors/google/oauth/start`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRequest {
    slug: Option<String>,
    #[serde(default, deserialize_with = "zstr_opt")]
    client_secret_json: Option<Zeroizing<String>>,
    /// Issue #20: another connected account whose stored client this new account reuses, so a
    /// second Google account needs no second `client_secret.json` upload. Staged like an upload.
    #[serde(default)]
    reuse_client_from: Option<String>,
    scopes: Vec<GoogleScope>,
}

fn zstr_opt<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(d).map(|value| value.map(Zeroizing::new))
}

fn slug_of(raw: Option<&str>) -> Result<String, ApiError> {
    let slug = raw.unwrap_or(DEFAULT_SLUG).trim();
    if valid_google_slug(slug) {
        Ok(slug.to_owned())
    } else {
        Err(ApiError::invalid(
            "slug must be 1 to 32 of a-z, 0-9, - and _ (and not \"status\" or \"oauth\")",
        ))
    }
}

pub async fn start(
    State(state): State<AppState>,
    actor: Actor,
    request: Result<Json<StartRequest>, JsonRejection>,
) -> Result<impl IntoResponse, ApiError> {
    let Json(request) = request.map_err(|rejection| {
        // The rejection text could quote the body, which may hold the client secret.
        ApiError::new(
            rejection.status(),
            "invalid_request",
            "The request body is not a valid Google connect request.",
        )
    })?;
    let slug = slug_of(request.slug.as_deref())?;
    let scopes: BTreeSet<GoogleScope> = request.scopes.into_iter().collect();
    if scopes.is_empty() {
        return Err(ApiError::invalid("choose at least one Google scope"));
    }
    let uploaded = match request.client_secret_json.as_deref() {
        Some(raw) => Some(
            GoogleClient::from_client_secret_json(raw.as_bytes())
                .map_err(|err| ApiError::invalid(err.to_string()))?,
        ),
        None => None,
    };
    let reuse_from = match request.reuse_client_from.as_deref() {
        None => None,
        Some(_) if uploaded.is_some() => {
            return Err(ApiError::invalid(
                "send either client_secret_json or reuse_client_from, not both",
            ))
        }
        Some(raw) => {
            let from = raw.trim();
            if !valid_google_slug(from) {
                return Err(ApiError::invalid("reuse_client_from must name a connected Google account"));
            }
            // Reusing the account's own client is a plain reconnect.
            (from != slug).then(|| from.to_owned())
        }
    };
    let redirect_uri = format!("{}{GOOGLE_CALLBACK_PATH}", state.access.loopback_ip_origin());
    to_completion(async move {
        let google = &state.google;
        let now = Utc::now();
        let start = match uploaded {
            // Nothing is stored yet: the new client travels with the authorization and replaces
            // the stored client and tokens only when its consent succeeds (see `finish`).
            Some(client) => google
                .pending
                .begin_with_new_client(client, &slug, &scopes, &redirect_uri, now),
            // Issue #20: a copy of another account's stored client, staged for this slug exactly
            // like an upload (RAM only until consent succeeds): an abandoned login stores nothing,
            // and the source account's own client, tokens and pollers are never touched.
            None if reuse_from.is_some() => {
                let from = reuse_from.as_deref().unwrap_or_default();
                let client = google
                    .provider
                    .load_client(from)
                    .await
                    .map_err(ApiError::internal)?
                    .ok_or_else(|| {
                        ApiError::invalid("reuse_client_from must name a connected Google account")
                    })?;
                google
                    .pending
                    .begin_with_new_client(client, &slug, &scopes, &redirect_uri, now)
            }
            None => {
                let client = google
                    .provider
                    .load_client(&slug)
                    .await
                    .map_err(ApiError::internal)?
                    .ok_or_else(|| {
                        ApiError::invalid("upload your client_secret.json to connect this account")
                    })?;
                google.pending.begin(&client, &slug, &scopes, &redirect_uri, now)
            }
        }
        .map_err(|err| ApiError::invalid(err.to_string()))?;
        audit(&state, actor, "started", &slug, &scopes).await?;
        Ok(Json(json!({
            "authorize_url": start.authorize_url.as_str(),
            "slug": slug,
            "expires_at": start.expires_at,
        })))
    })
    .await
}

/// The fixed pages of the callback. Nothing from the request is ever put into them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallbackPage {
    Connected,
    InvalidState,
    Denied,
    Failed,
}

impl IntoResponse for CallbackPage {
    fn into_response(self) -> Response {
        let (status, heading, text) = match self {
            Self::Connected => (
                StatusCode::OK,
                "Connected",
                "Your Google account is connected. You can close this tab.",
            ),
            Self::InvalidState => (
                StatusCode::BAD_REQUEST,
                "Link expired",
                "This sign-in link is invalid, was already used, or expired. Start again from Setup.",
            ),
            Self::Denied => (
                StatusCode::BAD_REQUEST,
                "Not connected",
                "Google did not grant access. You can close this tab and try again from Setup.",
            ),
            Self::Failed => (
                StatusCode::BAD_GATEWAY,
                "Not connected",
                "Google could not complete the connection. Start again from Setup.",
            ),
        };
        let page = format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" \
             content=\"width=device-width,initial-scale=1\"><title>{heading}</title></head><body \
             style=\"font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem\">\
             <h1>{heading}</h1><p>{text}</p></body></html>"
        );
        (
            status,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            page,
        )
            .into_response()
    }
}

/// `GET /connectors/google/oauth/callback?code=...&state=...` (or `?error=...&state=...`).
pub async fn callback(State(state): State<AppState>, RawQuery(query): RawQuery) -> Response {
    let mut code = None;
    let mut oauth_state = None;
    let mut error = false;
    for (key, value) in url::form_urlencoded::parse(query.as_deref().unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "code" if code.is_none() => code = Some(Zeroizing::new(value.into_owned())),
            "state" if oauth_state.is_none() => oauth_state = Some(Zeroizing::new(value.into_owned())),
            "error" => error = true,
            _ => {}
        }
    }
    let Some(oauth_state) = oauth_state else {
        return CallbackPage::InvalidState.into_response();
    };
    to_completion(async move { Ok(finish(&state, &oauth_state, code, error).await) })
        .await
        .unwrap_or(CallbackPage::Failed)
        .into_response()
}

async fn finish(
    state: &AppState,
    oauth_state: &str,
    code: Option<Zeroizing<String>>,
    error: bool,
) -> CallbackPage {
    let now = Utc::now();
    // Burned here, whatever happens next.
    let Ok(pending) = state.google.pending.take(oauth_state, now) else {
        return CallbackPage::InvalidState;
    };
    let slug = pending.slug.clone();
    let outcome = async {
        let Some(code) = code.filter(|_| !error) else {
            return (CallbackPage::Denied, "denied", pending.scopes.clone());
        };
        let provider = &state.google.provider;
        let _account = provider.lock(&slug).await;
        let Ok(stored) = provider.load_client(&slug).await else {
            return (CallbackPage::Failed, "failed", pending.scopes.clone());
        };
        let Some(client) = pending.new_client.clone().or_else(|| stored.clone()) else {
            return (CallbackPage::Failed, "failed", pending.scopes.clone());
        };
        let tokens = match exchange_code(provider.transport(), &client, &pending, &code, now).await {
            Ok(tokens) => tokens,
            Err(err) => {
                warn!(%slug, error = %err, "Google code exchange failed");
                return (CallbackPage::Failed, "failed", pending.scopes.clone());
            }
        };
        // Only revoke the previous refresh token when the OAuth client itself was replaced
        // (different `client_id`). Google's `/revoke` tears down the entire `(user, client_id)`
        // grant, so revoking `R_old` on a same-client re-auth would immediately invalidate the
        // newly issued `(A_new, R_new)` tokens (`invalid_grant`, Issue #115b B-R2-1). Same-client
        // scope narrowing relies on `include_granted_scopes=false`, local scope intersection
        // (`exchange_code` + `access_token`), and vault overwrite/zeroization of `R_old`; full
        // remote revocation runs on Disconnect (`DELETE /connectors/google/:slug`).
        let client_replaced = matches!(
            (&pending.new_client, &stored),
            (Some(new), Some(old)) if new.client_id != old.client_id
        );
        let replaced_grant = if client_replaced {
            provider.refresh_token(&slug).await.ok().flatten()
        } else {
            None
        };
        // Client and tokens are committed together, only now that consent succeeded.
        if let Some(new) = &pending.new_client {
            if let Err(err) = provider.store_client(&slug, new).await {
                warn!(%slug, error = %err, "could not store the Google client");
                return (CallbackPage::Failed, "failed", pending.scopes.clone());
            }
        }
        if let Err(err) = provider.store_tokens(&slug, &tokens).await {
            warn!(%slug, error = %err, "could not store Google tokens");
            // Put the previous client back, so it still matches the previous tokens.
            if let (Some(_), Some(old)) = (&pending.new_client, &stored) {
                if let Err(err) = provider.store_client(&slug, old).await {
                    warn!(%slug, error = %err, "could not restore the previous Google client");
                }
            }
            return (CallbackPage::Failed, "failed", pending.scopes.clone());
        }
        if let Some(old_token) = replaced_grant {
            if let Err(err) = revoke_token(provider.transport(), &old_token).await {
                warn!(%slug, error = %err, "could not revoke the replaced Google grant");
            }
        }
        info!(%slug, "Google account connected");
        (CallbackPage::Connected, "connected", tokens.granted_scopes)
    }
    .await;
    let (page, outcome, scopes) = outcome;
    if let Err(err) = audit(state, Actor::LocalUser, outcome, &slug, &scopes).await {
        warn!(%slug, ?err, "could not record the Google OAuth audit event");
    }
    if page == CallbackPage::Connected {
        // Issue #104 (`ADR-066`): clear any stale reconnect card for this exact Google account
        // (`google_reauth:{slug}` or colon-scoped suffix) without touching other accounts or
        // tripping the `#72` fatigue guard.
        let exact = format!("google_reauth:{slug}");
        let prefix = format!("google_reauth:{slug}:");
        if let Err(err) = state
            .store
            .resolve_insights_by_fingerprint(&exact, InsightResolutionReason::OauthHealed)
            .await
        {
            warn!(%slug, error = %err, "could not resolve Google reconnect insight");
        }
        if let Err(err) = state
            .store
            .resolve_insights_by_dedup_prefix(&prefix, InsightResolutionReason::OauthHealed)
            .await
        {
            warn!(%slug, error = %err, "could not resolve Google reconnect prefix insights");
        }
        // Live: pollers for the granted services start now (Zone 1 topology follows). Under the
        // connector lock, and from the stored grant, so a disconnect that ran meanwhile wins.
        let _ordered = state.connectors.write.lock().await;
        sync_google_pollers(state, &slug).await;
    }
    page
}

/// `GET /connectors/google/status`.
pub async fn status(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let mut accounts: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for key in state.store.list_secret_keys().await? {
        if let Some((slug, part)) = google_of_vault_key(&key) {
            let entry = accounts.entry(slug.to_owned()).or_default();
            match part {
                GoogleVaultPart::Client => entry.0 = true,
                GoogleVaultPart::Tokens => entry.1 = true,
            }
        }
    }
    let mut out = Vec::new();
    for (slug, (has_client, has_tokens)) in accounts {
        let summary = if has_tokens {
            state.google.provider.summary(&slug).await.map_err(ApiError::internal)?
        } else {
            None
        };
        let (status, scopes) = match summary {
            Some(summary) => (
                match summary.status {
                    GoogleTokenStatus::Active => "active",
                    GoogleTokenStatus::ReauthRequired => "reauth_required",
                },
                scope_ids(&summary.scopes),
            ),
            None => ("client_only", Vec::new()),
        };
        out.push(json!({
            "slug": slug,
            "status": status,
            "scopes": scopes,
            "has_client": has_client,
        }));
    }
    Ok(Json(json!({ "accounts": out })))
}

/// `DELETE /connectors/google/:slug`.
pub async fn disconnect(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(slug): ApiPath<String>,
) -> Result<impl IntoResponse, ApiError> {
    if !valid_google_slug(&slug) {
        return Err(ApiError::not_found("Google account"));
    }
    to_completion(async move {
        // Connector lock first, then the account lock, as the callback takes them.
        let _ordered = state.connectors.write.lock().await;
        let provider = &state.google.provider;
        let _account = provider.lock(&slug).await;
        state.google.pending.forget_slug(&slug);
        let summary = provider.summary(&slug).await.ok().flatten();
        let scopes = summary.map(|s| s.scopes).unwrap_or_default();
        let refresh = provider.refresh_token(&slug).await.ok().flatten();
        let revoked = match refresh {
            Some(token) => match revoke_token(provider.transport(), &token).await {
                Ok(()) => true,
                Err(err) => {
                    warn!(%slug, error = %err, "Google revocation failed; wiping the grant anyway");
                    false
                }
            },
            None => false,
        };
        // Always, whether or not Google answered.
        let forgotten = provider.forget(&slug).await;
        // Pollers stop and their cursors go even if the vault delete failed or nothing was there.
        let stopped = state.connectors.stop_google(&slug);
        for service in GoogleService::ALL {
            let cursor_slug = google_cursor_slug(&slug, service);
            state.store.delete_sync_cursor(&cursor_slug).await?;
            // Issue #115a (`ADR-063`): erase first-class encrypted emails, calendar events, and
            // matching `raw_captures` for the disconnected Google account.
            match service {
                GoogleService::Gmail => {
                    use core_store::{EmailStore, RawCaptureStore};
                    state.store.delete_emails_by_source(&cursor_slug).await?;
                    state
                        .store
                        .delete_raw_captures_by_source(&cursor_slug)
                        .await?;
                }
                GoogleService::Calendar => {
                    use core_store::{CalendarEventStore, RawCaptureStore};
                    state
                        .store
                        .delete_calendar_events_by_source(&cursor_slug)
                        .await?;
                    state
                        .store
                        .delete_raw_captures_by_source(&cursor_slug)
                        .await?;
                }
                _ => {}
            }
        }
        // Issue #114 (`ADR-067`): erase all encrypted imported photo thumbnails for the
        // disconnected Google account.
        state
            .store
            .delete_vault_photos_by_source(&google_photos_source(&slug))
            .await?;
        if !stopped.is_empty() {
            info!(%slug, pollers = stopped.len(), "Google Workspace pollers stopped");
        }
        let existed = forgotten.map_err(ApiError::internal)?;
        if !existed {
            return Err(ApiError::not_found("Google account"));
        }
        let outcome = if revoked { "disconnected" } else { "disconnected_unrevoked" };
        audit(&state, actor, outcome, &slug, &scopes).await?;
        info!(%slug, revoked, "Google account disconnected");
        Ok(Json(json!({ "deleted": true, "slug": slug, "revoked": revoked })))
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex as StdMutex};

    use async_trait::async_trait;
    use axum::{
        body::{to_bytes, Body},
        http::{Method, Request},
        Router,
    };
    use core_connectors::{
        oauth::{GoogleEndpoint, GoogleResponse},
        ConnectorError,
    };
    use core_router::{ModelRouter, RouterConfig};
    use core_store::{AuditFilter, MemoryStore, StoreKey};
    use core_types::PrivacyPolicy;
    use tower::ServiceExt;

    use super::*;
    use crate::{AccessPolicy, DeviceService, PairingConfig};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    const CLIENT_SECRET: &str = "GOCSPX-do-not-leak-this";
    const REFRESH: &str = "1//refresh-do-not-leak";
    const ACCESS: &str = "ya29.access-do-not-leak";

    fn client_json() -> String {
        client_json_for("42-x")
    }

    fn client_json_for(id: &str) -> String {
        format!(
            r#"{{"installed":{{"client_id":"{id}.apps.googleusercontent.com","auth_uri":"https://accounts.google.com/o/oauth2/auth","token_uri":"https://oauth2.googleapis.com/token","client_secret":"{CLIENT_SECRET}","redirect_uris":["http://localhost"]}}}}"#
        )
    }

    type Calls = Vec<(GoogleEndpoint, Vec<(String, String)>)>;

    #[derive(Default)]
    struct FakeGoogle {
        calls: StdMutex<Calls>,
        revoke_status: StdMutex<u16>,
        /// The `scope` Google grants; Gmail only if unset.
        scope: StdMutex<Option<String>>,
    }

    #[async_trait]
    impl GoogleOAuthTransport for FakeGoogle {
        async fn post_form(
            &self,
            endpoint: GoogleEndpoint,
            form: &[(&str, &str)],
        ) -> Result<GoogleResponse, ConnectorError> {
            self.calls.lock().expect("calls").push((
                endpoint,
                form.iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            ));
            let (status, body) = match endpoint {
                GoogleEndpoint::Token => {
                    let scope = self.scope.lock().expect("scope").clone().unwrap_or_else(|| {
                        "https://www.googleapis.com/auth/gmail.readonly".to_owned()
                    });
                    (
                        200,
                        format!(
                            r#"{{"access_token":"{ACCESS}","expires_in":3599,"refresh_token":"{REFRESH}","scope":"{scope}","token_type":"Bearer"}}"#
                        ),
                    )
                }
                GoogleEndpoint::Revoke => (*self.revoke_status.lock().expect("status"), String::new()),
            };
            Ok(GoogleResponse {
                status,
                body: Zeroizing::new(body.into_bytes()),
            })
        }
    }

    /// A Google API that answers every first sync with nothing new, and a Photos Picker whose
    /// session is picked once `picked` is set.
    #[derive(Default)]
    struct FakeApi {
        calls: StdMutex<Vec<(String, String)>>,
        methods: StdMutex<Vec<(&'static str, String)>>,
        picked: std::sync::atomic::AtomicBool,
    }

    const PHOTO_LINK: &str = "https://lh3.googleusercontent.com/PIXELS-LINK-do-not-leak";

    #[async_trait]
    impl GoogleApiTransport for FakeApi {
        async fn get(
            &self,
            url: &url::Url,
            access_token: &str,
        ) -> Result<core_connectors::GoogleApiResponse, ConnectorError> {
            self.calls
                .lock()
                .expect("calls")
                .push((url.path().to_owned(), access_token.to_owned()));
            self.methods.lock().expect("methods").push(("GET", url.path().to_owned()));
            let picked = self.picked.load(std::sync::atomic::Ordering::SeqCst);
            let body = match url.path() {
                "/gmail/v1/users/me/profile" => r#"{"historyId":"10"}"#.to_owned(),
                "/gmail/v1/users/me/messages" | "/calendar/v3/users/me/calendarList" => "{}".to_owned(),
                "/tasks/v1/users/@me/lists" => r#"{"items":[]}"#.to_owned(),
                path if path.starts_with("/health/v4/users/me/dataTypes/") => "{}".to_owned(),
                "/photospicker/v1/sessions/sess-1" => json!({
                    "id": "sess-1", "pickerUri": "https://photos.google.com/picker/sess-1", "mediaItemsSet": picked
                })
                .to_string(),
                "/photospicker/v1/mediaItems" => json!({ "mediaItems": [
                    { "id": "m1", "createTime": "2026-06-01T12:00:00Z", "type": "PHOTO",
                      "mediaFile": { "baseUrl": PHOTO_LINK, "mimeType": "image/jpeg", "filename": "IMG_1.jpg" } },
                    { "id": "m2", "type": "VIDEO",
                      "mediaFile": { "baseUrl": PHOTO_LINK, "mimeType": "video/mp4", "filename": "VID_2.mp4" } }
                ]})
                .to_string(),
                _ => return Ok(core_connectors::GoogleApiResponse { status: 404, body: Vec::new() }),
            };
            Ok(core_connectors::GoogleApiResponse { status: 200, body: body.into_bytes() })
        }

        async fn post_json(
            &self,
            url: &url::Url,
            access_token: &str,
            _body: &serde_json::Value,
        ) -> Result<core_connectors::GoogleApiResponse, ConnectorError> {
            assert_eq!(access_token, ACCESS);
            self.methods.lock().expect("methods").push(("POST", url.path().to_owned()));
            let body = json!({
                "id": "sess-1",
                "pickerUri": "https://photos.google.com/picker/sess-1",
                "pollingConfig": { "pollInterval": "4s", "timeoutIn": "600s" },
                "mediaItemsSet": false
            });
            Ok(core_connectors::GoogleApiResponse { status: 200, body: body.to_string().into_bytes() })
        }

        async fn delete(
            &self,
            url: &url::Url,
            _access_token: &str,
        ) -> Result<core_connectors::GoogleApiResponse, ConnectorError> {
            self.methods.lock().expect("methods").push(("DELETE", url.path().to_owned()));
            Ok(core_connectors::GoogleApiResponse { status: 200, body: b"{}".to_vec() })
        }
    }

    async fn setup_with_api() -> (AppState, Arc<FakeGoogle>, Arc<SqliteStore>, Arc<FakeApi>) {
        let (state, fake, store) = setup().await;
        let api = Arc::new(FakeApi::default());
        let origin = url::Url::parse("https://google.test/").expect("origin");
        let state = state.with_google_transports(
            Arc::clone(&fake) as _,
            Arc::clone(&api) as _,
            GoogleApiEndpoints::under(&origin),
        );
        (state, fake, store, api)
    }

    fn google_keys(state: &AppState) -> BTreeSet<String> {
        state
            .connectors()
            .running()
            .into_iter()
            .filter(|(kind, _)| *kind == crate::ConnectorKind::Google)
            .map(|(_, key)| key)
            .collect()
    }

    async fn wait_for_cursor(store: &SqliteStore, slug: &str) -> bool {
        for _ in 0..200 {
            if store.get_sync_cursor(slug).await.expect("cursor").is_some() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        false
    }

    async fn setup() -> (AppState, Arc<FakeGoogle>, Arc<SqliteStore>) {
        let store =
            Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([5; 32])).expect("store"));
        let router = ModelRouter::new(
            RouterConfig::default(),
            PrivacyPolicy::default(),
            Arc::clone(&store) as _,
            Arc::clone(&store) as _,
        )
        .expect("router");
        let devices = DeviceService::load(
            Arc::clone(&store),
            PairingConfig {
                app_url: "https://app.example".to_owned(),
                relay_url: None,
            },
        )
        .await
        .expect("devices");
        let access =
            AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
        let fake = Arc::new(FakeGoogle::default());
        *fake.revoke_status.lock().expect("status") = 200;
        let state = AppState::new(Arc::clone(&store), Arc::new(router), Arc::new(devices), access)
            .with_google_transport(Arc::clone(&fake) as _);
        (state, fake, store)
    }

    async fn send(app: &Router, method: Method, uri: &str, body: Option<String>) -> (StatusCode, String) {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8420")
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, "application/json");
        }
        let request = request
            .body(body.map_or_else(Body::empty, Body::from))
            .expect("request");
        let response = app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// The callback as Google's redirect makes it: cross-site navigation, no token, no cookie.
    async fn callback(app: &Router, query: &str) -> (StatusCode, String) {
        let request = Request::builder()
            .uri(format!("{GOOGLE_CALLBACK_PATH}?{query}"))
            .header(header::HOST, "127.0.0.1:8420")
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-mode", "navigate")
            .body(Body::empty())
            .expect("request");
        let response = app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn start_flow(app: &Router, with_client: bool) -> (StatusCode, String, Option<String>) {
        start_flow_with_scopes(app, with_client, &["gmail_readonly", "calendar_readonly"]).await
    }

    async fn start_flow_with_scopes(
        app: &Router,
        with_client: bool,
        scopes: &[&str],
    ) -> (StatusCode, String, Option<String>) {
        let mut body = json!({ "scopes": scopes });
        if with_client {
            body["client_secret_json"] = json!(client_json());
        }
        let (status, text) = send(
            app,
            Method::POST,
            "/api/v1/connectors/google/oauth/start",
            Some(body.to_string()),
        )
        .await;
        let state = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v["authorize_url"].as_str().map(str::to_owned))
            .and_then(|u| {
                url::Url::parse(&u)
                    .expect("url")
                    .query_pairs()
                    .find(|(k, _)| k == "state")
                    .map(|(_, v)| v.into_owned())
            });
        (status, text, state)
    }

    fn assert_no_secrets(text: &str) {
        for secret in [CLIENT_SECRET, REFRESH, ACCESS] {
            assert!(!text.contains(secret), "leaked {secret} in {text}");
        }
    }

    #[tokio::test]
    async fn connect_status_and_disconnect_end_to_end() {
        let (state, fake, store) = setup().await;
        let app = crate::app(state);

        // Reconnect without any stored client: refused.
        let (status, _, _) = start_flow(&app, false).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, text, oauth_state) = start_flow(&app, true).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_no_secrets(&text);
        assert!(!text.contains("code_verifier"));
        let response: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(response["slug"], "google");
        let authorize = url::Url::parse(response["authorize_url"].as_str().expect("url")).expect("url");
        let redirect = authorize
            .query_pairs()
            .find(|(k, _)| k == "redirect_uri")
            .expect("redirect")
            .1
            .into_owned();
        assert_eq!(redirect, format!("http://127.0.0.1:8420{GOOGLE_CALLBACK_PATH}"));
        let oauth_state = oauth_state.expect("state");

        // Uploaded, not yet authorized: nothing is stored before consent succeeds.
        let (_, text) = send(&app, Method::GET, "/api/v1/connectors/google/status", None).await;
        assert_eq!(text, r#"{"accounts":[]}"#);

        // A forged state is refused and exchanges nothing.
        let (status, page) = callback(&app, "code=4%2Fattacker&state=forged").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(page.contains("Link expired"));
        assert!(fake.calls.lock().expect("calls").is_empty());

        let (status, page) = callback(&app, &format!("code=4%2Fgood&state={oauth_state}")).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page.contains("you can close this tab") || page.contains("You can close this tab"));
        assert_no_secrets(&page);
        {
            let calls = fake.calls.lock().expect("calls");
            assert_eq!(calls.len(), 1);
            let form: std::collections::HashMap<_, _> = calls[0].1.iter().cloned().collect();
            assert_eq!(form["grant_type"], "authorization_code");
            assert_eq!(form["code"], "4/good");
            assert_eq!(form["code_verifier"].len(), 43);
            assert_eq!(form["redirect_uri"], redirect);
        }

        // Replaying the same state: burned.
        let (status, _) = callback(&app, &format!("code=4%2Fgood&state={oauth_state}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(fake.calls.lock().expect("calls").len(), 1);

        let (status, text) = send(&app, Method::GET, "/api/v1/connectors/google/status", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_no_secrets(&text);
        let listed: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(
            listed["accounts"],
            json!([{ "slug": "google", "status": "active", "scopes": ["gmail_readonly"], "has_client": true }])
        );

        // Reconnect reuses the stored client.
        let (status, _, _) = start_flow(&app, false).await;
        assert_eq!(status, StatusCode::OK);

        let (status, text) = send(&app, Method::DELETE, "/api/v1/connectors/google/google", None).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(text.contains("\"revoked\":true"));
        {
            let calls = fake.calls.lock().expect("calls");
            let (endpoint, form) = calls.last().expect("revoke");
            assert_eq!(*endpoint, GoogleEndpoint::Revoke);
            assert_eq!(form, &vec![("token".to_owned(), REFRESH.to_owned())]);
        }
        assert!(store
            .list_secret_keys()
            .await
            .expect("keys")
            .iter()
            .all(|key| !key.starts_with("connector:google_oauth:")));
        let (status, _) = send(&app, Method::DELETE, "/api/v1/connectors/google/google", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let events = store
            .query_audit_events(&AuditFilter {
                event_type: Some("google_oauth".to_owned()),
                ..AuditFilter::default()
            })
            .await
            .expect("audit");
        let outcomes: BTreeSet<&str> = events.iter().map(|e| e.outcome.as_str()).collect();
        assert!(outcomes.contains("started") && outcomes.contains("connected") && outcomes.contains("disconnected"));
        for event in &events {
            assert_no_secrets(&event.detail_json);
            assert!(!event.detail_json.contains("42-x.apps"), "{}", event.detail_json);
            let detail: serde_json::Value = serde_json::from_str(&event.detail_json).expect("json");
            let keys: BTreeSet<&str> = detail.as_object().expect("object").keys().map(String::as_str).collect();
            assert_eq!(keys, BTreeSet::from(["slug", "scopes", "outcome"]));
        }
    }

    /// S1: uploading another client and abandoning its consent leaves the working client and its
    /// tokens untouched; completing it replaces both together and revokes the replaced grant.
    #[tokio::test]
    async fn an_abandoned_upload_keeps_the_connected_account() {
        let (state, fake, _store) = setup().await;
        let provider_state = state.clone();
        let app = crate::app(state);
        let (_, _, first) = start_flow(&app, true).await;
        let (status, _) = callback(&app, &format!("code=a&state={}", first.expect("state"))).await;
        assert_eq!(status, StatusCode::OK);
        let provider = provider_state.google().provider();
        let before = provider.refresh_token("google").await.expect("load").expect("tokens");

        let body = json!({
            "scopes": ["gmail_readonly"],
            "client_secret_json": client_json_for("77-other"),
        })
        .to_string();
        let (status, text) =
            send(&app, Method::POST, "/api/v1/connectors/google/oauth/start", Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let second: serde_json::Value = serde_json::from_str(&text).expect("json");
        let second_state = url::Url::parse(second["authorize_url"].as_str().expect("url"))
            .expect("url")
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();
        // The consent tab is abandoned: everything is as before.
        let client = provider.load_client("google").await.expect("load").expect("client");
        assert_eq!(client.client_id, "42-x.apps.googleusercontent.com");
        let after = provider.refresh_token("google").await.expect("load").expect("tokens");
        assert_eq!(after.as_str(), before.as_str());
        let (_, text) = send(&app, Method::GET, "/api/v1/connectors/google/status", None).await;
        assert!(text.contains(r#""status":"active""#), "{text}");
        let token = provider.access_token("google", Utc::now()).await.expect("token");
        assert_eq!(token.as_str(), ACCESS);
        assert!(!fake
            .calls
            .lock()
            .expect("calls")
            .iter()
            .any(|(endpoint, _)| *endpoint == GoogleEndpoint::Revoke));

        // Completing it later commits the new client with its tokens and revokes the old grant.
        let (status, _) = callback(&app, &format!("code=b&state={second_state}")).await;
        assert_eq!(status, StatusCode::OK);
        let client = provider.load_client("google").await.expect("load").expect("client");
        assert_eq!(client.client_id, "77-other.apps.googleusercontent.com");
        let calls = fake.calls.lock().expect("calls");
        let (endpoint, form) = calls.last().expect("revoke");
        assert_eq!(*endpoint, GoogleEndpoint::Revoke);
        assert_eq!(form, &vec![("token".to_owned(), before.as_str().to_owned())]);
    }

    fn state_of(text: &str) -> String {
        let response: serde_json::Value = serde_json::from_str(text).expect("json");
        url::Url::parse(response["authorize_url"].as_str().expect("url"))
            .expect("url")
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned()
    }

    /// Issue #20: a second account (`work`) reuses the first account's stored client without a
    /// second upload. The copy is staged like an upload (nothing stored for `work` before its
    /// consent succeeds), both accounts then hold their own grant and pollers, and disconnecting
    /// `work` leaves `google` connected and polling. Unknown, invalid and ambiguous sources are
    /// refused without storing anything. Fails without `reuse_client_from` (unknown field, 422).
    #[tokio::test]
    async fn a_second_account_reuses_the_stored_client_and_stays_isolated() {
        let (state, fake, store, _api) = setup_with_api().await;
        state
            .connectors()
            .enable_polling(Arc::new(core_connectors::IngestSink::new(Arc::clone(&store))));
        let app = crate::app(state.clone());
        let (_, _, first) = start_flow(&app, true).await;
        let (status, _) = callback(&app, &format!("code=a&state={}", first.expect("state"))).await;
        assert_eq!(status, StatusCode::OK);
        let start = |body: serde_json::Value| {
            let app = app.clone();
            async move {
                send(&app, Method::POST, "/api/v1/connectors/google/oauth/start", Some(body.to_string())).await
            }
        };

        // Refused: an unknown source, an invalid one, and both an upload and a source.
        for body in [
            json!({ "slug": "work", "reuse_client_from": "nobody", "scopes": ["gmail_readonly"] }),
            json!({ "slug": "work", "reuse_client_from": "Not A Slug!", "scopes": ["gmail_readonly"] }),
            json!({ "slug": "work", "reuse_client_from": "google", "client_secret_json": client_json(),
                    "scopes": ["gmail_readonly"] }),
        ] {
            let (status, text) = start(body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
            assert_no_secrets(&text);
        }

        let (status, text) = start(json!({
            "slug": "work", "reuse_client_from": "google", "scopes": ["gmail_readonly"]
        }))
        .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_no_secrets(&text);
        let work_state = state_of(&text);
        // Staged only: an abandoned login leaves the vault without any `work` entry.
        let provider = state.google().provider();
        assert!(provider.load_client("work").await.expect("load").is_none());
        let (_, listed) = send(&app, Method::GET, "/api/v1/connectors/google/status", None).await;
        assert!(!listed.contains("\"work\""), "{listed}");

        let (status, _) = callback(&app, &format!("code=w&state={work_state}")).await;
        assert_eq!(status, StatusCode::OK);
        let client = provider.load_client("work").await.expect("load").expect("client");
        assert_eq!(client.client_id, "42-x.apps.googleusercontent.com");
        let (_, listed) = send(&app, Method::GET, "/api/v1/connectors/google/status", None).await;
        let listed: serde_json::Value = serde_json::from_str(&listed).expect("json");
        let slugs: Vec<&str> = listed["accounts"]
            .as_array()
            .expect("accounts")
            .iter()
            .map(|a| a["slug"].as_str().expect("slug"))
            .collect();
        assert_eq!(slugs, ["google", "work"]);
        assert_eq!(
            google_keys(&state),
            BTreeSet::from(["google:google:gmail".to_owned(), "google:work:gmail".to_owned()])
        );
        // Reusing a client revokes nothing: the source account's grant is its own.
        assert!(!fake.calls.lock().expect("calls").iter().any(|(e, _)| *e == GoogleEndpoint::Revoke));

        let (status, text) = send(&app, Method::DELETE, "/api/v1/connectors/google/work", None).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_eq!(google_keys(&state), BTreeSet::from(["google:google:gmail".to_owned()]));
        assert!(provider.load_client("work").await.expect("load").is_none());
        assert!(provider.load_client("google").await.expect("load").is_some());
        assert!(provider.refresh_token("google").await.expect("load").is_some());
        let token = provider.access_token("google", Utc::now()).await.expect("token");
        assert_eq!(token.as_str(), ACCESS);
    }

    /// Reconnecting with the same client never revokes: that would end the new grant too.
    #[tokio::test]
    async fn reconnecting_the_same_client_revokes_nothing() {
        let (state, fake, _store) = setup().await;
        let app = crate::app(state);
        for upload in [true, true, false] {
            let (_, _, oauth_state) = start_flow(&app, upload).await;
            let (status, _) =
                callback(&app, &format!("code=c&state={}", oauth_state.expect("state"))).await;
            assert_eq!(status, StatusCode::OK);
        }
        assert!(fake
            .calls
            .lock()
            .expect("calls")
            .iter()
            .all(|(endpoint, _)| *endpoint == GoogleEndpoint::Token));
    }

    /// `?error=` burns the state too: a code arriving later with it is refused.
    #[tokio::test]
    async fn an_error_callback_burns_the_state() {
        let (state, fake, _store) = setup().await;
        let app = crate::app(state);
        let (_, _, oauth_state) = start_flow(&app, true).await;
        let oauth_state = oauth_state.expect("state");
        let (status, page) = callback(&app, &format!("error=access_denied&state={oauth_state}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(page.contains("did not grant"));
        let (status, _) = callback(&app, &format!("code=4%2Flate&state={oauth_state}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(fake.calls.lock().expect("calls").is_empty());
    }

    /// Nothing from the query string reaches the page.
    #[tokio::test]
    async fn the_callback_page_echoes_nothing() {
        let (state, _fake, _store) = setup().await;
        let app = crate::app(state);
        for query in [
            "state=%3Cscript%3Ealert(1)%3C%2Fscript%3E&code=%3Cimg%20src%3Dx%3E",
            "error=%3Cscript%3Ex%3C%2Fscript%3E&state=%22%3E%3Cb%3E",
            "",
        ] {
            let (status, page) = callback(&app, query).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(!page.contains("<script") && !page.contains("<img") && !page.contains("<b>"), "{page}");
        }
    }

    /// Revocation that fails at Google still wipes both vault entries.
    #[tokio::test]
    async fn disconnect_wipes_even_when_revoke_fails() {
        let (state, fake, store) = setup().await;
        let app = crate::app(state);
        let (_, _, oauth_state) = start_flow(&app, true).await;
        let (status, _) = callback(&app, &format!("code=c&state={}", oauth_state.expect("state"))).await;
        assert_eq!(status, StatusCode::OK);
        *fake.revoke_status.lock().expect("status") = 503;
        let (status, text) = send(&app, Method::DELETE, "/api/v1/connectors/google/google", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(text.contains("\"revoked\":false"));
        assert!(store
            .list_secret_keys()
            .await
            .expect("keys")
            .iter()
            .all(|key| !key.starts_with("connector:google_oauth:")));
    }

    #[tokio::test]
    async fn start_rejects_foreign_endpoints_without_echoing_the_secret() {
        let (state, _fake, store) = setup().await;
        let app = crate::app(state);
        let evil = client_json().replace("https://oauth2.googleapis.com/token", "https://evil.example/token");
        let body = json!({ "client_secret_json": evil, "scopes": ["gmail_readonly"] }).to_string();
        let (status, text) =
            send(&app, Method::POST, "/api/v1/connectors/google/oauth/start", Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_no_secrets(&text);
        assert!(store
            .list_secret_keys()
            .await
            .expect("keys")
            .iter()
            .all(|key| !key.starts_with("connector:google_oauth:")));
        // A malformed body is refused without quoting it.
        let (status, text) = send(
            &app,
            Method::POST,
            "/api/v1/connectors/google/oauth/start",
            Some(format!(r#"{{"scopes":[],"client_secret_json":"{CLIENT_SECRET}","x":1}}"#)),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_no_secrets(&text);
    }

    /// Paired devices cannot reach any Google OAuth route; locally they exist and need the token,
    /// except the callback, which needs its `state`.
    #[tokio::test]
    async fn google_routes_are_loopback_only() {
        let (state, _fake, _store) = setup().await;
        let routes = [
            (Method::POST, "/api/v1/connectors/google/oauth/start"),
            (Method::GET, "/api/v1/connectors/google/status"),
            (Method::DELETE, "/api/v1/connectors/google/google"),
            (Method::POST, "/api/v1/connectors/google/google/photos/session"),
            (Method::POST, "/api/v1/connectors/google/google/photos/session/sess-1/import"),
            (Method::GET, "/api/v1/connectors/google/oauth/callback?code=c&state=s"),
        ];
        let remote = crate::remote_app(state.clone());
        for (method, path) in &routes {
            let mut request = Request::builder()
                .method(method.clone())
                .uri(*path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"scopes":["gmail_readonly"]}"#))
                .expect("request");
            request
                .extensions_mut()
                .insert(crate::auth::RemoteDevice(uuid::Uuid::new_v4()));
            let response = remote.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
        }
        let local = crate::app(state);
        for (method, path) in &routes[..5] {
            let request = Request::builder()
                .method(method.clone())
                .uri(*path)
                .header(header::HOST, "127.0.0.1:8420")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"scopes":["gmail_readonly"]}"#))
                .expect("request");
            let response = local.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
        }
        // A foreign Host never reaches the callback (DNS rebinding).
        let request = Request::builder()
            .uri(routes[5].1)
            .header(header::HOST, "evil.example:8420")
            .body(Body::empty())
            .expect("request");
        let response = local.oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// Issue #13c: the OAuth callback starts one poller per granted service at once, they poll
    /// (writing namespaced cursors), Zone 1 learns the domains, and `DELETE` stops them, deletes
    /// only their cursors and takes the domains away again.
    #[tokio::test]
    async fn callback_hot_spawns_pollers_and_disconnect_stops_them_and_cleans_cursors() {
        let (state, fake, store, api) = setup_with_api().await;
        *fake.scope.lock().expect("scope") = Some(
            "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.readonly \
             https://www.googleapis.com/auth/tasks.readonly openid"
                .to_owned(),
        );
        state
            .connectors()
            .enable_polling(Arc::new(core_connectors::IngestSink::new(Arc::clone(&store))));
        // An IMAP-style cursor whose slug equals the Google account name.
        store
            .upsert_sync_cursor(&core_store::SyncCursor {
                source_slug: "google".to_owned(),
                cursor: "imap-uidnext".to_owned(),
                last_synced_at: Utc::now(),
                updated_at: Utc::now(),
            })
            .await
            .expect("cursor");
        let topology = |state: &AppState| state.router.os_topology().connector_domains;
        assert!(!topology(&state).contains(&core_types::DomainTag::Email));

        let app = crate::app(state.clone());
        let (_, _, oauth_state) = start_flow_with_scopes(
            &app,
            true,
            &["gmail_readonly", "calendar_readonly", "tasks_readonly"],
        )
        .await;
        let (status, _) = callback(&app, &format!("code=c&state={}", oauth_state.expect("state"))).await;
        assert_eq!(status, StatusCode::OK);

        assert_eq!(
            google_keys(&state),
            BTreeSet::from([
                "google:google:calendar".to_owned(),
                "google:google:gmail".to_owned(),
                "google:google:tasks".to_owned(),
            ])
        );
        let domains = topology(&state);
        for domain in [core_types::DomainTag::Email, core_types::DomainTag::Calendar, core_types::DomainTag::Tasks] {
            assert!(domains.contains(&domain), "{domain:?} missing from {domains:?}");
        }
        assert!(!domains.contains(&core_types::DomainTag::Notes), "contacts were not granted");
        for key in ["google:google:gmail", "google:google:calendar", "google:google:tasks"] {
            assert!(wait_for_cursor(&store, key).await, "{key} never polled");
        }
        assert!(api.calls.lock().expect("calls").iter().all(|(_, token)| token == ACCESS));

        let (status, text) = send(&app, Method::DELETE, "/api/v1/connectors/google/google", None).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert_no_secrets(&text);
        assert!(google_keys(&state).is_empty());
        for service in GoogleService::ALL {
            let key = google_cursor_slug("google", service);
            assert!(!state.connectors().is_polling(&key));
            assert!(store.get_sync_cursor(&key).await.expect("cursor").is_none(), "{key} kept");
        }
        let kept = store.get_sync_cursor("google").await.expect("cursor").expect("imap cursor");
        assert_eq!(kept.cursor, "imap-uidnext");
        let domains = topology(&state);
        assert!(!domains.contains(&core_types::DomainTag::Email) && !domains.contains(&core_types::DomainTag::Tasks));

        // No poll after the disconnect reaches Google, and no cursor comes back.
        let before = api.calls.lock().expect("calls").len();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(api.calls.lock().expect("calls").len(), before);
        assert!(store
            .get_sync_cursor("google:google:gmail")
            .await
            .expect("cursor")
            .is_none());
    }

    /// A poller whose account needs reconnecting stops for good after one quiet attempt that sends
    /// nothing to Google, and `sync_google_pollers` starts none for such an account.
    #[tokio::test]
    async fn reauth_required_stops_polling_without_requests() {
        let (state, _fake, store, api) = setup_with_api().await;
        state
            .connectors()
            .enable_polling(Arc::new(core_connectors::IngestSink::new(Arc::clone(&store))));
        let tokens = core_connectors::GoogleTokens {
            access_token: Zeroizing::new(ACCESS.to_owned()),
            refresh_token: Zeroizing::new(REFRESH.to_owned()),
            expires_at: Utc::now() + chrono::Duration::hours(1),
            granted_scopes: BTreeSet::from([GoogleScope::GmailReadonly]),
            status: GoogleTokenStatus::ReauthRequired,
        };
        state.google().provider().store_tokens("work", &tokens).await.expect("tokens");

        // Started directly, as a poller already running when Google refused the grant would be.
        let source = state.google().sources("work", &[GoogleService::Gmail]).remove(0);
        state.connectors().start(crate::connectors::LiveSource::google(source)).expect("start");
        let mut stopped = false;
        for _ in 0..200 {
            if !state.connectors().is_polling("google:work:gmail") {
                stopped = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(stopped, "the poller kept running");
        assert!(api.calls.lock().expect("calls").is_empty());
        assert!(store.get_sync_cursor("google:work:gmail").await.expect("cursor").is_none());

        let _ordered = state.connectors.write.lock().await;
        sync_google_pollers(&state, "work").await;
        assert!(google_keys(&state).is_empty());
    }

    /// At daemon start only active accounts get pollers, for their granted services only.
    #[tokio::test]
    async fn startup_starts_pollers_of_active_accounts_only() {
        let (state, _fake, _store, _api) = setup_with_api().await;
        let provider = state.google().provider();
        for (slug, status, scopes) in [
            (
                "home",
                GoogleTokenStatus::Active,
                vec![GoogleScope::ContactsReadonly, GoogleScope::HealthReadonly, GoogleScope::PhotosPicker],
            ),
            ("stale", GoogleTokenStatus::ReauthRequired, vec![GoogleScope::GmailReadonly]),
        ] {
            let tokens = core_connectors::GoogleTokens {
                access_token: Zeroizing::new(ACCESS.to_owned()),
                refresh_token: Zeroizing::new(REFRESH.to_owned()),
                expires_at: Utc::now() + chrono::Duration::hours(1),
                granted_scopes: scopes.into_iter().collect(),
                status,
            };
            provider.store_tokens(slug, &tokens).await.expect("tokens");
        }
        start_google_accounts(&state).await.expect("start");
        // Health is opt-in and has a poller of its own; the Photos Picker has none (it is
        // interactive).
        assert_eq!(
            google_keys(&state),
            BTreeSet::from(["google:home:contacts".to_owned(), "google:home:health".to_owned()])
        );
        let domains = state.router.os_topology().connector_domains;
        assert!(domains.contains(&core_types::DomainTag::Notes));
        assert!(domains.contains(&core_types::DomainTag::Health));
    }

    /// Issue #13d: a callback granting the Health scope hot-spawns its poller, which polls
    /// `health.googleapis.com` paths and writes `google:<slug>:health`; disconnect removes it.
    #[tokio::test]
    async fn callback_with_health_scope_spawns_the_health_poller() {
        let (state, fake, store, api) = setup_with_api().await;
        *fake.scope.lock().expect("scope") = Some(
            "https://www.googleapis.com/auth/googlehealth.activity_and_fitness.readonly \
             https://www.googleapis.com/auth/googlehealth.health_metrics_and_measurements.readonly \
             https://www.googleapis.com/auth/googlehealth.sleep.readonly"
                .to_owned(),
        );
        state
            .connectors()
            .enable_polling(Arc::new(core_connectors::IngestSink::new(Arc::clone(&store))));
        let app = crate::app(state.clone());
        let (_, _, oauth_state) =
            start_flow_with_scopes(&app, true, &["health_readonly"]).await;
        let (status, _) = callback(&app, &format!("code=c&state={}", oauth_state.expect("state"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(google_keys(&state), BTreeSet::from(["google:google:health".to_owned()]));
        assert!(wait_for_cursor(&store, "google:google:health").await, "never polled");
        assert!(state.router.os_topology().connector_domains.contains(&core_types::DomainTag::Health));
        let paths: Vec<String> = api.calls.lock().expect("calls").iter().map(|(p, _)| p.clone()).collect();
        assert!(paths.iter().all(|p| p.starts_with("/health/v4/users/me/dataTypes/")), "{paths:?}");

        let (status, _) = send(&app, Method::DELETE, "/api/v1/connectors/google/google", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(google_keys(&state).is_empty());
        assert!(store.get_sync_cursor("google:google:health").await.expect("cursor").is_none());
    }

    async fn connect_with(state: &AppState, scopes: &[GoogleScope]) {
        let tokens = core_connectors::GoogleTokens {
            access_token: Zeroizing::new(ACCESS.to_owned()),
            refresh_token: Zeroizing::new(REFRESH.to_owned()),
            expires_at: Utc::now() + chrono::Duration::hours(1),
            granted_scopes: scopes.iter().copied().collect(),
            status: GoogleTokenStatus::Active,
        };
        state.google().provider().store_tokens("google", &tokens).await.expect("tokens");
    }

    /// Issue #13d: start a Picker session, import stays pending until the user picked, then the
    /// picked items' metadata is stored (untrusted, Vision) and the session deleted. Nothing in
    /// the answers or the audit log holds a token or a pixel link.
    #[tokio::test]
    async fn photos_picker_session_and_import_end_to_end() {
        let (state, _fake, store, api) = setup_with_api().await;
        connect_with(&state, &[GoogleScope::PhotosPicker]).await;
        let app = crate::app(state.clone());
        let base = "/api/v1/connectors/google/google/photos/session";

        let (status, text) = send(&app, Method::POST, base, None).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let session: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(session["session_id"], "sess-1");
        assert_eq!(session["picker_uri"], "https://photos.google.com/picker/sess-1");
        assert_eq!(session["polling_config"]["poll_interval_secs"], 4);

        let import = format!("{base}/sess-1/import");
        let (status, text) = send(&app, Method::POST, &import, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(text, r#"{"status":"pending"}"#);
        assert!(store
            .list_memories(&core_store::MemoryFilter::default())
            .await
            .expect("memories")
            .is_empty());

        api.picked.store(true, std::sync::atomic::Ordering::SeqCst);
        let (status, text) = send(&app, Method::POST, &import, None).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let done: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(done["status"], "imported");
        assert_eq!(done["imported"], 2);
        let memories = store
            .list_memories(&core_store::MemoryFilter::default())
            .await
            .expect("memories");
        assert_eq!(memories.len(), 2);
        for memory in &memories {
            assert_eq!(memory.domain, core_types::DomainTag::Vision);
            assert_eq!(memory.trust, core_types::TrustTaint::UntrustedExternal);
            assert!(!memory.content.contains("PIXELS-LINK"));
        }
        assert!(api
            .methods
            .lock()
            .expect("methods")
            .contains(&("DELETE", "/photospicker/v1/sessions/sess-1".to_owned())));

        // Importing again stores nothing twice.
        let (_, text) = send(&app, Method::POST, &import, None).await;
        assert!(text.contains(r#""imported":0"#), "{text}");

        let events = store
            .query_audit_events(&AuditFilter {
                event_type: Some("google_photos".to_owned()),
                ..AuditFilter::default()
            })
            .await
            .expect("audit");
        assert!(events.iter().any(|e| e.outcome == "imported"));
        for event in &events {
            assert_no_secrets(&event.detail_json);
            assert!(!event.detail_json.contains("PIXELS-LINK") && !event.detail_json.contains("photos.google.com"));
        }
    }

    /// Without the Picker scope the routes answer 409 and send nothing; a bad session id is 400.
    #[tokio::test]
    async fn photos_routes_need_the_picker_scope_and_a_valid_session_id() {
        let (state, _fake, _store, api) = setup_with_api().await;
        connect_with(&state, &[GoogleScope::GmailReadonly, GoogleScope::HealthReadonly]).await;
        let app = crate::app(state);
        let base = "/api/v1/connectors/google/google/photos/session";
        let (status, text) = send(&app, Method::POST, base, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{text}");
        assert!(text.contains("reauth_required"));
        assert_no_secrets(&text);
        let (status, _) = send(&app, Method::POST, &format!("{base}/sess-1/import"), None).await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = send(&app, Method::POST, &format!("{base}/bad%20id/import"), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = send(&app, Method::POST, "/api/v1/connectors/google/Bad.Slug/photos/session", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(api.methods.lock().expect("methods").is_empty());
    }

    /// Issue #115a N-R2-1 / #115b regression test: when an active Google grant has scopes narrowed
    /// (dropping GmailReadonly and TasksReadonly while keeping CalendarReadonly), `sync_google_pollers`
    /// deletes the dropped services' `sync_cursors` (and Gmail rows/raw captures) while preserving
    /// retained services' cursors so re-enabling later runs a clean full initial sync.
    #[tokio::test]
    async fn scope_narrowing_deletes_dropped_service_sync_cursors_and_rows() {
        use core_store::{EmailFilter, EmailStore, RawCaptureFilter, RawCaptureStore, SyncCursor};
        use core_types::{DomainTag, EmailRecord, RawCapture, TrustTaint};

        let (state, _fake, store, _api) = setup_with_api().await;
        let now = Utc::now();

        // Seed cursors for Gmail, Calendar, and Tasks, plus a Gmail email & raw capture.
        for service in [GoogleService::Gmail, GoogleService::Calendar, GoogleService::Tasks] {
            let slug = google_cursor_slug("google", service);
            store
                .upsert_sync_cursor(&SyncCursor {
                    source_slug: slug,
                    cursor: r#"{"kind":"test","scope_hash":"h","tokens":{"history":"10"}}"#.to_owned(),
                    last_synced_at: now,
                    updated_at: now,
                })
                .await
                .expect("cursor");
        }
        let gmail_src = google_cursor_slug("google", GoogleService::Gmail);
        store
            .upsert_emails(&[EmailRecord {
                id: uuid::Uuid::new_v4(),
                source: gmail_src.clone(),
                external_id: "g-narrow-1".to_owned(),
                thread_key: None,
                message_id: None,
                from: "sam@example.com".to_owned(),
                to: vec!["me@example.com".to_owned()],
                cc: vec![],
                subject: "Narrow test".to_owned(),
                snippet: "Hi".to_owned(),
                body_preview: "Hi".to_owned(),
                labels: vec!["INBOX".to_owned()],
                account_label: Some("google".to_owned()),
                received_at: now,
                is_unread: true,
                has_attachment: false,
                trust: TrustTaint::UntrustedExternal,
                updated_at: now,
                deleted_at: None,
            }])
            .await
            .expect("email");
        store
            .insert_raw_capture(&RawCapture {
                id: uuid::Uuid::new_v4(),
                source: gmail_src.clone(),
                content: "Subject: Narrow test".to_owned(),
                domain: DomainTag::Email,
                trust: TrustTaint::UntrustedExternal,
                metadata_json: None,
                captured_at: now,
                expires_at: now + chrono::Duration::days(30),
                consolidated: false,
            })
            .await
            .expect("raw");

        // Narrow the active grant to CalendarReadonly only (dropping GmailReadonly & TasksReadonly).
        connect_with(&state, &[GoogleScope::CalendarReadonly]).await;
        {
            let _ordered = state.connectors.write.lock().await;
            sync_google_pollers(&state, "google").await;
        }

        // Dropped services' sync cursors MUST be deleted!
        assert!(
            store
                .get_sync_cursor(&google_cursor_slug("google", GoogleService::Gmail))
                .await
                .expect("gmail cursor")
                .is_none(),
            "Gmail sync cursor must be deleted on scope narrowing"
        );
        assert!(
            store
                .get_sync_cursor(&google_cursor_slug("google", GoogleService::Tasks))
                .await
                .expect("tasks cursor")
                .is_none(),
            "Tasks sync cursor must be deleted on scope narrowing"
        );
        // Retained service's sync cursor MUST stay intact!
        assert!(
            store
                .get_sync_cursor(&google_cursor_slug("google", GoogleService::Calendar))
                .await
                .expect("cal cursor")
                .is_some(),
            "Retained Calendar sync cursor must remain"
        );
        // Dropped Gmail rows and raw captures MUST also be erased!
        assert!(store.list_emails(&EmailFilter::default()).await.expect("emails").is_empty());
        assert!(store
            .list_raw_captures(&RawCaptureFilter {
                source: Some(gmail_src),
                ..RawCaptureFilter::default()
            })
            .await
            .expect("raw")
            .is_empty());
    }

    /// Issue #115b review (B2 + B-R2-1): re-authorizing an active account on the same `client_id`
    /// to drop a write scope (`GmailSend`) sends `include_granted_scopes=false`, intersects Google's
    /// cumulative returned scope string with `pending.scopes` locally, and MUST NOT call `/revoke`
    /// (since Google `/revoke` invalidates the entire `(user, client_id)` grant including `R_new`).
    #[tokio::test]
    async fn reauth_dropping_write_scope_intersects_locally_without_revoking_same_client() {
        let (state, fake, _store, _api) = setup_with_api().await;
        // Seed stored client + active grant WITH GmailSend.
        state
            .google()
            .provider()
            .store_client(
                "google",
                &GoogleClient::from_client_secret_json(client_json().as_bytes()).expect("client"),
            )
            .await
            .expect("store client");
        connect_with(&state, &[GoogleScope::GmailReadonly, GoogleScope::GmailSend]).await;

        // Google returns cumulative scopes still including gmail.send when re-authorizing with
        // only gmail_readonly.
        *fake.scope.lock().expect("scope") = Some(
            "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.send"
                .to_owned(),
        );
        let app = crate::app(state.clone());
        let (status, text) = send(
            &app,
            Method::POST,
            "/api/v1/connectors/google/oauth/start",
            Some(json!({ "slug": "google", "scopes": ["gmail_readonly"] }).to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let start_json: serde_json::Value = serde_json::from_str(&text).expect("json");
        let auth_url = url::Url::parse(start_json["authorize_url"].as_str().expect("url")).expect("url");
        assert_eq!(
            auth_url
                .query_pairs()
                .find(|(k, _)| k == "include_granted_scopes")
                .map(|(_, v)| v.into_owned())
                .as_deref(),
            Some("false"),
            "authorize_url must pass include_granted_scopes=false"
        );
        let oauth_state = auth_url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();
        let (cb_status, _) = callback(&app, &format!("code=narrow-code&state={oauth_state}")).await;
        assert_eq!(cb_status, StatusCode::OK);

        // Stored grant MUST contain ONLY gmail_readonly (gmail_send dropped!).
        let summary = state
            .google()
            .provider()
            .summary("google")
            .await
            .expect("summary")
            .expect("exists");
        assert_eq!(summary.scopes, BTreeSet::from([GoogleScope::GmailReadonly]));

        // Same-client re-auth MUST NOT call Google `/revoke` (would invalidate `R_new`!).
        let calls = fake.calls.lock().expect("calls");
        assert!(
            !calls.iter().any(|(ep, _)| *ep == GoogleEndpoint::Revoke),
            "same-client scope narrowing must NOT call /revoke: {calls:?}"
        );
    }

    /// Issue #104 (`ADR-066`): completing Google OAuth `finish()` for slug `"me"` auto-resolves
    /// `"google_reauth:me"` with `OauthHealed` while leaving `"google_reauth:me-work"` (prefix
    /// collision trap!) and `"google_reauth:other"` active and untouched.
    #[tokio::test]
    async fn oauth_finish_auto_resolves_only_reconnected_accounts_reauth_insight() {
        use core_store::InsightFilter;
        use core_types::{DomainTag, InsightResolutionReason, InsightSeverity, ProactiveInsight, TrustTaint};

        let (state, _fake, store) = setup().await;
        let now = Utc::now();
        let make_reauth = |slug: &str| ProactiveInsight {
            id: uuid::Uuid::new_v4(),
            fingerprint: format!("google_reauth:{slug}"),
            title: "Reconnect your Google account".to_owned(),
            body: format!("Account {slug} needs reconnect"),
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
        let target = make_reauth("me");
        let prefix_trap = make_reauth("me-work");
        let other = make_reauth("other");
        for item in [&target, &prefix_trap, &other] {
            store.insert_insight(item).await.expect("insert");
        }

        let app = crate::app(state);
        let (status, text) = send(
            &app,
            Method::POST,
            "/api/v1/connectors/google/oauth/start",
            Some(
                json!({
                    "slug": "me",
                    "client_secret_json": client_json(),
                    "scopes": ["gmail_readonly"],
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let start_json: serde_json::Value = serde_json::from_str(&text).expect("json");
        let auth_url =
            url::Url::parse(start_json["authorize_url"].as_str().expect("url")).expect("url");
        let oauth_state = auth_url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();

        let (cb_status, _) = callback(&app, &format!("code=heal-code&state={oauth_state}")).await;
        assert_eq!(cb_status, StatusCode::OK);

        let all = store
            .list_insights(&InsightFilter::default())
            .await
            .expect("list");
        let by_id = |id: uuid::Uuid| all.iter().find(|i| i.id == id).expect("row");
        assert!(by_id(target.id).acknowledged);
        assert_eq!(
            by_id(target.id).resolution_reason,
            Some(InsightResolutionReason::OauthHealed)
        );
        assert!(!by_id(prefix_trap.id).acknowledged, "slug prefix collision must not heal me-work");
        assert_eq!(by_id(prefix_trap.id).resolution_reason, None);
        assert!(!by_id(other.id).acknowledged);
        assert_eq!(by_id(other.id).resolution_reason, None);
    }

    /// Issue #114 (`ADR-067`): `GET /api/v1/media/vault-photo/:id` serves exact decrypted bytes
    /// with `Cache-Control: private, no-store`, `X-Content-Type-Options: nosniff`, and
    /// `Content-Security-Policy: default-src 'none'; sandbox`; rejects malformed IDs with `404`;
    /// and returns `404` after `POST /api/v1/privacy/forget-recent`, after `DELETE /connectors/google/:slug`,
    /// and after scope narrowing drops `PhotosPicker`.
    #[tokio::test]
    async fn vault_photo_endpoint_security_headers_and_erasure_invariants() {
        use core_types::{TrustTaint, VaultPhotoRecord};

        let (state, fake, store) = setup().await;
        let app = crate::app(state.clone());

        let png = vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R',
            0, 0, 0, 64, 0, 0, 0, 48, 8, 2, 0, 0, 0, 0, 0, 0, 0,
        ];
        let now = Utc::now();
        let make_photo = |slug: &str, ext: &str, ingested_at: chrono::DateTime<Utc>| VaultPhotoRecord {
            id: uuid::Uuid::new_v4(),
            source: google_photos_source(slug),
            external_id: ext.to_owned(),
            filename: format!("{ext}.png"),
            taken_at: now - chrono::Duration::days(5),
            ingested_at,
            mime_type: "image/png".to_owned(),
            byte_len: u32::try_from(png.len()).expect("len"),
            width: 64,
            height: 48,
            camera: Some("Pixel 9".to_owned()),
            original_width: Some(4032),
            original_height: Some(3024),
            trust: TrustTaint::UntrustedExternal,
        };

        // Connect `"google"` with Gmail + PhotosPicker.
        *fake.scope.lock().expect("scope") = Some(
            "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/photospicker.mediaitems.readonly"
                .to_owned(),
        );
        let (st, txt) = send(
            &app,
            Method::POST,
            "/api/v1/connectors/google/oauth/start",
            Some(
                json!({
                    "slug": "google",
                    "client_secret_json": client_json(),
                    "scopes": ["gmail_readonly", "photos_picker"],
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{txt}");
        let url = url::Url::parse(
            serde_json::from_str::<serde_json::Value>(&txt).expect("json")["authorize_url"]
                .as_str()
                .expect("url"),
        )
        .expect("url");
        let oauth_state = url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();
        let (cb_st, _) = callback(&app, &format!("code=c1&state={oauth_state}")).await;
        assert_eq!(cb_st, StatusCode::OK);

        // Store two photos: one recent (for forget_since) and one older (for scope narrowing).
        let recent = make_photo("google", "recent-item", now);
        let older = make_photo("google", "older-item", now - chrono::Duration::hours(5));
        let other_acct = make_photo("work", "work-item", now - chrono::Duration::hours(5));
        for rec in [&recent, &older, &other_acct] {
            store.upsert_vault_photo(rec, &png).await.expect("upsert");
        }

        // Helper to fetch `/api/v1/media/vault-photo/:id` with auth + Host + CSRF.
        let fetch_photo = |path: String| {
            let app = app.clone();
            async move {
                let req = Request::builder()
                    .method(Method::GET)
                    .uri(path)
                    .header(header::HOST, "127.0.0.1:8420")
                    .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                    .header("x-cp-csrf", "1")
                    .body(Body::empty())
                    .expect("req");
                app.oneshot(req).await.expect("resp")
            }
        };

        // 1. Valid UUID -> 200 with exact bytes & required security headers.
        let resp = fetch_photo(format!("/api/v1/media/vault-photo/{}", recent.id)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()), Some("image/png"));
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
            Some("private, no-store")
        );
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_SECURITY_POLICY).and_then(|v| v.to_str().ok()),
            Some("default-src 'none'; sandbox")
        );
        let body = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.expect("body");
        assert_eq!(body.as_ref(), png.as_slice());

        // 1b. Auth / CSRF / paired E2EE remote_app checks (Claude N-9).
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/media/vault-photo/{}", recent.id))
                    .header(header::HOST, "127.0.0.1:8420")
                    .body(Body::empty())
                    .expect("unauth req"),
            )
            .await
            .expect("unauth resp");
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let no_csrf = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/media/vault-photo/{}", recent.id))
                    .header(header::HOST, "localhost:8420")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::COOKIE, format!("{}=fake-session", state.access.cookie_name()))
                    .body(Body::empty())
                    .expect("no csrf req"),
            )
            .await
            .expect("no csrf resp");
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        let remote_resp = crate::remote_app(state.clone())
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/media/vault-photo/{}", recent.id))
                    .body(Body::empty())
                    .expect("remote req"),
            )
            .await
            .expect("remote resp");
        assert_eq!(remote_resp.status(), StatusCode::OK);
        assert_eq!(
            remote_resp.headers().get(header::CONTENT_SECURITY_POLICY).and_then(|v| v.to_str().ok()),
            Some("default-src 'none'; sandbox")
        );
        let remote_body = to_bytes(remote_resp.into_body(), 2 * 1024 * 1024).await.expect("remote body");
        assert_eq!(remote_body.as_ref(), png.as_slice());

        // Malformed / unknown IDs -> 404.
        for bad in ["not-a-uuid", "..%2Fetc%2Fpasswd", &uuid::Uuid::new_v4().to_string()] {
            let r = fetch_photo(format!("/api/v1/media/vault-photo/{bad}")).await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{bad}");
        }

        // 2. `forget_since` (15m) erases `recent` -> 404, keeps `older` -> 200.
        let (f_st, f_txt) = send(
            &app,
            Method::POST,
            "/api/v1/privacy/forget-recent",
            Some(r#"{"window":"15m"}"#.to_owned()),
        )
        .await;
        assert_eq!(f_st, StatusCode::OK, "{f_txt}");
        assert_eq!(
            fetch_photo(format!("/api/v1/media/vault-photo/{}", recent.id)).await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            fetch_photo(format!("/api/v1/media/vault-photo/{}", older.id)).await.status(),
            StatusCode::OK
        );

        // 3. Scope narrowing drops `PhotosPicker` (keeps GmailReadonly) -> `older` erased (404), `other_acct` untouched (200).
        *fake.scope.lock().expect("scope") =
            Some("https://www.googleapis.com/auth/gmail.readonly".to_owned());
        let (ns, nt) = send(
            &app,
            Method::POST,
            "/api/v1/connectors/google/oauth/start",
            Some(json!({ "slug": "google", "scopes": ["gmail_readonly"] }).to_string()),
        )
        .await;
        assert_eq!(ns, StatusCode::OK, "{nt}");
        let n_url = url::Url::parse(
            serde_json::from_str::<serde_json::Value>(&nt).expect("json")["authorize_url"]
                .as_str()
                .expect("url"),
        )
        .expect("url");
        let n_state = n_url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .expect("state")
            .1
            .into_owned();
        let (ncb, _) = callback(&app, &format!("code=c2&state={n_state}")).await;
        assert_eq!(ncb, StatusCode::OK);

        assert_eq!(
            fetch_photo(format!("/api/v1/media/vault-photo/{}", older.id)).await.status(),
            StatusCode::NOT_FOUND,
            "dropping PhotosPicker scope must erase vault_photos for that account"
        );
        assert_eq!(
            fetch_photo(format!("/api/v1/media/vault-photo/{}", other_acct.id)).await.status(),
            StatusCode::OK,
            "other account's vault_photos must remain intact"
        );

        // 4. Re-insert a photo for `"google"`, then disconnect `"google"` -> 404.
        let before_disconnect = make_photo("google", "disc-item", now - chrono::Duration::hours(5));
        store
            .upsert_vault_photo(&before_disconnect, &png)
            .await
            .expect("upsert");
        assert_eq!(
            fetch_photo(format!("/api/v1/media/vault-photo/{}", before_disconnect.id))
                .await
                .status(),
            StatusCode::OK
        );
        let (d_st, d_txt) = send(&app, Method::DELETE, "/api/v1/connectors/google/google", None).await;
        assert_eq!(d_st, StatusCode::OK, "{d_txt}");
        assert_eq!(
            fetch_photo(format!("/api/v1/media/vault-photo/{}", before_disconnect.id))
                .await
                .status(),
            StatusCode::NOT_FOUND,
            "disconnecting Google account must erase its vault_photos"
        );
        assert_eq!(
            fetch_photo(format!("/api/v1/media/vault-photo/{}", other_acct.id)).await.status(),
            StatusCode::OK
        );
    }
}
