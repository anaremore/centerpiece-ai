//! Spotify BYOC OAuth routes (Issue #26a). All of them exist on this machine only: none is part
//! of the API that paired devices reach through the relay ([`crate::remote_app`] answers `404`).
//!
//! - `POST /connectors/spotify/oauth/start` takes `{ slug?, client_id, scopes? }`: the Client ID
//!   of the owner's own Spotify app (a public PKCE client, so there is no secret). The client
//!   travels with the pending authorization in RAM and is stored only once consent succeeds,
//!   together with the tokens, so an abandoned login never touches a connected account. Returns
//!   `{ auth_url, redirect_uri, slug, expires_at }`: never the `code_verifier`, and the `state`
//!   only inside `auth_url`.
//! - `GET /connectors/spotify/oauth/callback` is where Spotify sends the browser back to, on
//!   `http://127.0.0.1:<port>` (Spotify refuses `localhost`). Like the Google callback it sits
//!   outside the same-origin and token checks and is authorized by the single-use, unguessable
//!   `state` an authorized `start` created. It answers with a fixed page that echoes nothing.
//! - `GET /connectors/spotify/status` lists accounts: slug, status, scopes and the redirect URI to
//!   register in the Spotify dashboard. No secret.
//! - `DELETE /connectors/spotify/:slug` wipes both vault entries, always. Spotify has no
//!   revocation endpoint; the owner can remove the app's access at spotify.com/account/apps.
//!
//! Audit events (`spotify_oauth`) carry only `slug`, `scopes` and `outcome`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::{
    extract::{rejection::JsonRejection, RawQuery, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use core_connectors::spotify_oauth::{
    exchange_code, spotify_of_vault_key, valid_spotify_slug, HttpsSpotifyApiTransport,
    SpotifyApiTransport, SpotifyClient, SpotifyOAuthTransport, SpotifyPendingAuthorizations,
    SpotifyScope, SpotifyTokenProvider, SpotifyVaultPart, SPOTIFY_CALLBACK_PATH,
};
use core_connectors::SpotifyWebApi;
use core_store::{AuditStore, InsightStore, SecretVaultStore, SqliteStore};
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
const DEFAULT_SLUG: &str = "spotify";

/// Spotify OAuth state shared by the handlers: started authorizations (RAM only) and the provider.
pub struct SpotifyOAuth {
    pub(crate) pending: SpotifyPendingAuthorizations,
    pub(crate) provider: Arc<SpotifyTokenProvider>,
    /// Web API requests through `provider` (Issue #26b).
    pub(crate) api: SpotifyWebApi,
    /// Whether the built-in `spotify` tools are registered on the MCP host now (Issue #26b).
    pub(crate) tools_registered: std::sync::atomic::AtomicBool,
}

impl SpotifyOAuth {
    pub(crate) fn new(
        store: &Arc<SqliteStore>,
        transport: Arc<dyn SpotifyOAuthTransport>,
        api: Arc<dyn SpotifyApiTransport>,
    ) -> Self {
        let provider = Arc::new(SpotifyTokenProvider::new(
            Arc::clone(store) as _,
            Arc::clone(store) as _,
            transport,
            api,
        ));
        Self {
            pending: SpotifyPendingAuthorizations::default(),
            api: SpotifyWebApi::new(Arc::clone(&provider)),
            provider,
            tools_registered: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn production(store: &Arc<SqliteStore>) -> Self {
        Self::new(
            store,
            Arc::new(core_connectors::HttpsSpotifyTransport::default()),
            Arc::new(HttpsSpotifyApiTransport::default()),
        )
    }

    /// Access tokens and Web API requests for the connected Spotify accounts.
    pub fn provider(&self) -> &SpotifyTokenProvider {
        &self.provider
    }
}

fn scope_ids(scopes: &BTreeSet<SpotifyScope>) -> Vec<SpotifyScope> {
    scopes.iter().copied().collect()
}

async fn audit(
    state: &AppState,
    actor: Actor,
    outcome: &str,
    slug: &str,
    scopes: &BTreeSet<SpotifyScope>,
) -> Result<(), ApiError> {
    let event = audit_event(
        actor,
        "spotify_oauth",
        outcome,
        json!({ "slug": slug, "scopes": scope_ids(scopes), "outcome": outcome }),
    );
    state.store.append_audit_event(&event).await?;
    Ok(())
}

/// The redirect URI to register in the Spotify dashboard: the loopback IP literal, never
/// `localhost`.
fn redirect_uri(state: &AppState) -> String {
    format!("{}{SPOTIFY_CALLBACK_PATH}", state.access.loopback_ip_origin())
}

/// `POST /connectors/spotify/oauth/start`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRequest {
    slug: Option<String>,
    #[serde(deserialize_with = "zstr")]
    client_id: Zeroizing<String>,
    #[serde(default)]
    scopes: Option<Vec<SpotifyScope>>,
}

fn zstr<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

fn slug_of(raw: Option<&str>) -> Result<String, ApiError> {
    let slug = raw.unwrap_or(DEFAULT_SLUG).trim();
    if valid_spotify_slug(slug) {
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
        // The rejection text could quote the body.
        ApiError::new(
            rejection.status(),
            "invalid_request",
            "The request body is not a valid Spotify connect request.",
        )
    })?;
    let slug = slug_of(request.slug.as_deref())?;
    let client =
        SpotifyClient::new(&request.client_id).map_err(|err| ApiError::invalid(err.to_string()))?;
    let scopes: BTreeSet<SpotifyScope> = match request.scopes {
        Some(scopes) => scopes.into_iter().collect(),
        None => SpotifyScope::ALL.into_iter().collect(),
    };
    if scopes.is_empty() {
        return Err(ApiError::invalid("choose at least one Spotify scope"));
    }
    let redirect_uri = redirect_uri(&state);
    to_completion(async move {
        let now = Utc::now();
        // Nothing is stored yet: the client travels with the authorization (see `finish`).
        let start = state
            .spotify
            .pending
            .begin(client, &slug, &scopes, &redirect_uri, now)
            .map_err(|err| ApiError::invalid(err.to_string()))?;
        audit(&state, actor, "started", &slug, &scopes).await?;
        Ok(Json(json!({
            "auth_url": start.authorize_url.as_str(),
            "redirect_uri": redirect_uri,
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
                "Your Spotify account is connected. You can close this tab.",
            ),
            Self::InvalidState => (
                StatusCode::BAD_REQUEST,
                "Link expired",
                "This sign-in link is invalid, was already used, or expired. Start again from Setup.",
            ),
            Self::Denied => (
                StatusCode::BAD_REQUEST,
                "Not connected",
                "Spotify did not grant access. You can close this tab and try again from Setup.",
            ),
            Self::Failed => (
                StatusCode::BAD_GATEWAY,
                "Not connected",
                "Spotify could not complete the connection. Start again from Setup.",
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
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                // The URL holds the code: never cache it or pass it on as a referrer.
                (header::CACHE_CONTROL, "no-store"),
                (header::REFERRER_POLICY, "no-referrer"),
            ],
            page,
        )
            .into_response()
    }
}

/// `GET /connectors/spotify/oauth/callback?code=...&state=...` (or `?error=...&state=...`).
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
    let Ok(pending) = state.spotify.pending.take(oauth_state, now) else {
        return CallbackPage::InvalidState;
    };
    let slug = pending.slug.clone();
    let (page, outcome, scopes) = async {
        let Some(code) = code.filter(|_| !error) else {
            return (CallbackPage::Denied, "denied", pending.scopes.clone());
        };
        let provider = &state.spotify.provider;
        let _account = provider.lock(&slug).await;
        let tokens = match exchange_code(provider.transport(), &pending, &code, now).await {
            Ok(tokens) => tokens,
            Err(err) => {
                warn!(%slug, error = %err, "Spotify code exchange failed");
                return (CallbackPage::Failed, "failed", pending.scopes.clone());
            }
        };
        let Ok(stored) = provider.load_client(&slug).await else {
            return (CallbackPage::Failed, "failed", pending.scopes.clone());
        };
        // Client and tokens are committed together, only now that consent succeeded.
        if stored.as_ref() != Some(&pending.client) {
            if let Err(err) = provider.store_client(&slug, &pending.client).await {
                warn!(%slug, error = %err, "could not store the Spotify client");
                return (CallbackPage::Failed, "failed", pending.scopes.clone());
            }
        }
        if let Err(err) = provider.store_tokens(&slug, &tokens).await {
            warn!(%slug, error = %err, "could not store Spotify tokens");
            // Put the previous client back, so it still matches the previous tokens.
            match &stored {
                Some(old) if old != &pending.client => {
                    if let Err(err) = provider.store_client(&slug, old).await {
                        warn!(%slug, error = %err, "could not restore the previous Spotify client");
                    }
                }
                None => {
                    if let Err(err) = provider.forget(&slug).await {
                        warn!(%slug, error = %err, "could not remove the new Spotify client");
                    }
                }
                Some(_) => {}
            }
            return (CallbackPage::Failed, "failed", pending.scopes.clone());
        }
        info!(%slug, "Spotify account connected");
        (CallbackPage::Connected, "connected", tokens.granted_scopes)
    }
    .await;
    if let Err(err) = audit(state, Actor::LocalUser, outcome, &slug, &scopes).await {
        warn!(%slug, ?err, "could not record the Spotify OAuth audit event");
    }
    // Issue #26b: listening history and the `spotify` tools follow the account at once.
    if page == CallbackPage::Connected {
        // Issue #104 (`ADR-066`): clear any stale reconnect card for this exact Spotify account
        // (`spotify_reauth:{slug}` or colon-scoped suffix) without touching other accounts or
        // tripping the `#72` fatigue guard.
        let exact = format!("spotify_reauth:{slug}");
        let prefix = format!("spotify_reauth:{slug}:");
        if let Err(err) = state
            .store
            .resolve_insights_by_fingerprint(&exact, InsightResolutionReason::OauthHealed)
            .await
        {
            warn!(%slug, error = %err, "could not resolve Spotify reconnect insight");
        }
        if let Err(err) = state
            .store
            .resolve_insights_by_dedup_prefix(&prefix, InsightResolutionReason::OauthHealed)
            .await
        {
            warn!(%slug, error = %err, "could not resolve Spotify reconnect prefix insights");
        }
        crate::spotify_player::sync_spotify_live(state, &slug, true).await;
    }
    page
}

/// `GET /connectors/spotify/status`.
pub async fn status(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let redirect_uri = redirect_uri(&state);
    let mut accounts: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for key in state.store.list_secret_keys().await? {
        if let Some((slug, part)) = spotify_of_vault_key(&key) {
            let entry = accounts.entry(slug.to_owned()).or_default();
            match part {
                SpotifyVaultPart::Client => entry.0 = true,
                SpotifyVaultPart::Tokens => entry.1 = true,
            }
        }
    }
    let mut out = Vec::new();
    for (slug, (_has_client, has_tokens)) in accounts {
        let summary = if has_tokens {
            state.spotify.provider.summary(&slug).await.map_err(ApiError::internal)?
        } else {
            None
        };
        let (status, scopes) = match summary {
            Some(summary) => (summary.status.as_str(), scope_ids(&summary.scopes)),
            None => ("client_only", Vec::new()),
        };
        out.push(json!({
            "slug": slug,
            "status": status,
            "scopes": scopes,
            "redirect_uri": redirect_uri,
        }));
    }
    Ok(Json(json!({ "accounts": out, "redirect_uri": redirect_uri })))
}

/// `DELETE /connectors/spotify/:slug`.
pub async fn disconnect(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(slug): ApiPath<String>,
) -> Result<impl IntoResponse, ApiError> {
    if !valid_spotify_slug(&slug) {
        return Err(ApiError::not_found("Spotify account"));
    }
    to_completion(async move {
        let provider = &state.spotify.provider;
        let _account = provider.lock(&slug).await;
        state.spotify.pending.forget_slug(&slug);
        let scopes = provider
            .summary(&slug)
            .await
            .ok()
            .flatten()
            .map(|s| s.scopes)
            .unwrap_or_default();
        // Always both entries, whatever is (or is not) there.
        let existed = provider.forget(&slug).await.map_err(ApiError::internal)?;
        // Issue #26b: the history poller, its cursor and (with the last account) the tools go too,
        // whatever was in the vault.
        crate::spotify_player::sync_spotify_live(&state, &slug, false).await;
        if !existed {
            return Err(ApiError::not_found("Spotify account"));
        }
        audit(&state, actor, "spotify_disconnected", &slug, &scopes).await?;
        info!(%slug, "Spotify account disconnected");
        Ok(Json(json!({ "deleted": true, "slug": slug })))
    })
    .await
}

#[cfg(test)]
#[path = "spotify_oauth_tests.rs"]
mod tests;
