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
//! - `DELETE /connectors/google/:slug` revokes the grant at Google (best effort) and always wipes
//!   both vault entries.
//!
//! Audit events (`google_oauth`) carry only `slug`, `scopes` and `outcome`.

use std::collections::{BTreeMap, BTreeSet};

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
use core_store::{AuditStore, SecretVaultStore, SqliteStore};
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
    pub(crate) provider: GoogleTokenProvider,
}

impl GoogleOAuth {
    pub(crate) fn new(
        store: &std::sync::Arc<SqliteStore>,
        transport: std::sync::Arc<dyn GoogleOAuthTransport>,
    ) -> Self {
        Self {
            pending: PendingAuthorizations::default(),
            provider: GoogleTokenProvider::new(
                std::sync::Arc::clone(store) as _,
                std::sync::Arc::clone(store) as _,
                transport,
            ),
        }
    }

    /// Access tokens for the Google pull connectors, refreshed with one request per account.
    pub fn provider(&self) -> &GoogleTokenProvider {
        &self.provider
    }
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
        // The grant of a replaced client, revoked once the new one works. Not for the same client:
        // revoking its old refresh token would end the grant the new tokens belong to as well.
        let replaced_grant = match (&pending.new_client, &stored) {
            (Some(new), Some(old)) if new.client_id != old.client_id => {
                provider.refresh_token(&slug).await.ok().flatten()
            }
            _ => None,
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
        let existed = provider.forget(&slug).await.map_err(ApiError::internal)?;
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
    use core_store::{AuditFilter, StoreKey};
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
                GoogleEndpoint::Token => (
                    200,
                    format!(
                        r#"{{"access_token":"{ACCESS}","expires_in":3599,"refresh_token":"{REFRESH}","scope":"https://www.googleapis.com/auth/gmail.readonly","token_type":"Bearer"}}"#
                    ),
                ),
                GoogleEndpoint::Revoke => (*self.revoke_status.lock().expect("status"), String::new()),
            };
            Ok(GoogleResponse {
                status,
                body: Zeroizing::new(body.into_bytes()),
            })
        }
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
        let mut body = json!({ "scopes": ["gmail_readonly", "calendar_readonly"] });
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
        for (method, path) in &routes[..3] {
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
            .uri(routes[3].1)
            .header(header::HOST, "evil.example:8420")
            .body(Body::empty())
            .expect("request");
        let response = local.oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}
