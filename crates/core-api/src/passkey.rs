//! Passkeys for the local web app (Issue #10b, ADR-014's "passkeys later").
//!
//! WebAuthn through `webauthn-rs` (no custom cryptography), bound to `rp_id = "localhost"` and the
//! one origin `http://localhost:<port>`, which browsers treat as a secure context. Only on this
//! machine: none of these routes exists in the relay API, so a paired device can neither enrol nor
//! delete a passkey, nor sign in with one.
//!
//! - Registering, listing and deleting need an authorized request (bearer token or session).
//! - Signing in needs nothing but a passkey, and then issues the same `HttpOnly` session cookie as
//!   a launch ticket. Like the ticket exchange, it only answers the web app itself on
//!   `http://localhost:<port>` (`Sec-Fetch-Site`, `Origin`, `X-CP-CSRF`).
//! - Challenge state stays in RAM only: single-use (taken out before it is checked), at most
//!   [`MAX_PASSKEY_CHALLENGES`] per kind (the oldest gives way) and [`PASSKEY_CHALLENGE_TTL`] old.
//! - Credentials are stored `VaultCipher`-encrypted (`passkeys`), user verification is required
//!   (Windows Hello, Touch ID, a security key's PIN), and a signature counter that goes backwards
//!   is refused by `webauthn-rs`.

use std::{
    collections::VecDeque,
    sync::{Mutex, PoisonError},
    time::{Duration as StdDuration, Instant},
};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use core_store::{AuditStore, PasskeyStore, SecretVaultStore, StoredPasskey};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Webauthn, WebauthnBuilder,
};
use zeroize::Zeroizing;

use crate::{
    auth::{AccessPolicy, Actor},
    error::{ApiError, ApiJson, ApiPath},
    records::audit_event,
    session::{random_secret, require_own_page, start_session},
    to_completion, AppState,
};

/// The relying party id: the web app's host, without port.
pub const PASSKEY_RP_ID: &str = "localhost";
/// How long a ceremony may take between start and finish.
pub const PASSKEY_CHALLENGE_TTL: StdDuration = StdDuration::from_secs(120);
/// Ceremonies of one kind waiting at once. Starting more drops the oldest.
pub const MAX_PASSKEY_CHALLENGES: usize = 8;
/// Longest passkey label, in characters.
const MAX_LABEL_CHARS: usize = 64;
/// Vault key of the WebAuthn user handle of the one principal (ADR "1 daemon = 1 principal").
const USER_HANDLE_KEY: &str = "passkey_user_handle_v1";

/// Waiting ceremonies by their random id, oldest first.
struct Challenges<T> {
    ttl: StdDuration,
    waiting: Mutex<VecDeque<(String, Instant, T)>>,
}

impl<T> Challenges<T> {
    fn new(ttl: StdDuration) -> Self {
        Self {
            ttl,
            waiting: Mutex::default(),
        }
    }

    fn put(&self, state: T) -> String {
        let id = random_secret();
        let now = Instant::now();
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.retain(|(_, started, _)| now.saturating_duration_since(*started) < self.ttl);
        while waiting.len() >= MAX_PASSKEY_CHALLENGES {
            waiting.pop_front();
        }
        waiting.push_back((id.to_string(), now, state));
        id.to_string()
    }

    /// The state of `id`, once: it is gone afterwards whatever happens next.
    fn take(&self, id: &str) -> Option<T> {
        let now = Instant::now();
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.retain(|(_, started, _)| now.saturating_duration_since(*started) < self.ttl);
        let index = waiting
            .iter()
            .position(|(candidate, _, _)| candidate == id)?;
        waiting.remove(index).map(|(_, _, state)| state)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// The relying party and its waiting ceremonies.
pub struct PasskeyService {
    webauthn: Webauthn,
    registrations: Challenges<(String, PasskeyRegistration)>,
    logins: Challenges<PasskeyAuthentication>,
}

impl PasskeyService {
    /// For the web app at `access.canonical_origin()`, that is `http://localhost:<port>`.
    pub fn new(access: &AccessPolicy) -> Result<Self, String> {
        Self::with_ttl(access, PASSKEY_CHALLENGE_TTL)
    }

    pub(crate) fn with_ttl(access: &AccessPolicy, ttl: StdDuration) -> Result<Self, String> {
        let origin = Url::parse(&access.canonical_origin()).map_err(|err| err.to_string())?;
        let webauthn = WebauthnBuilder::new(PASSKEY_RP_ID, &origin)
            .map_err(|err| err.to_string())?
            .rp_name(core_types::APP_NAME)
            .timeout(ttl)
            .build()
            .map_err(|err| err.to_string())?;
        Ok(Self {
            webauthn,
            registrations: Challenges::new(ttl),
            logins: Challenges::new(ttl),
        })
    }
}

fn service(state: &AppState) -> Result<&PasskeyService, ApiError> {
    state.passkeys.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "passkeys_unavailable",
            "Passkeys are not available on this daemon.",
        )
    })
}

/// Defense in depth: these routes are not in `remote_app`, but a device session is refused anyway.
fn local_only(actor: Actor) -> Result<(), ApiError> {
    match actor {
        Actor::LocalUser => Ok(()),
        _ => Err(ApiError::not_found("endpoint")),
    }
}

fn ceremony_failed() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "passkey_failed",
        "The passkey could not be verified. Start again.",
    )
}

/// The WebAuthn user handle of this daemon's one user, created on first use.
async fn user_handle(state: &AppState) -> Result<Uuid, ApiError> {
    if let Some(bytes) = state.store.get_secret(USER_HANDLE_KEY).await? {
        if let Ok(bytes) = <[u8; 16]>::try_from(bytes.as_slice()) {
            return Ok(Uuid::from_bytes(bytes));
        }
    }
    let handle = Uuid::new_v4();
    state
        .store
        .put_secret(USER_HANDLE_KEY, handle.as_bytes())
        .await?;
    Ok(handle)
}

/// The stored passkeys with their parsed credentials. A row that no longer parses is skipped.
async fn stored(state: &AppState) -> Result<Vec<(StoredPasskey, Passkey)>, ApiError> {
    let mut out = Vec::new();
    for row in state.store.list_passkeys().await? {
        match serde_json::from_str::<Passkey>(&row.credential_json) {
            Ok(passkey) => out.push((row, passkey)),
            Err(_) => tracing::warn!(passkey = %row.id, "a stored passkey could not be read"),
        }
    }
    Ok(out)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterStart {
    label: Option<String>,
}

/// `POST /api/v1/auth/passkey/register/start` (authorized): the options for
/// `navigator.credentials.create()` and the ceremony's id.
pub async fn register_start(
    State(state): State<AppState>,
    actor: Actor,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    local_only(actor)?;
    let service = service(&state)?;
    // The body may be empty; otherwise it must be exactly `{ "label"?: string }`.
    let body: RegisterStart = if body.is_empty() {
        RegisterStart::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|_| ApiError::invalid("the body may only contain label"))?
    };
    let label = body
        .label
        .map(|label| label.trim().to_owned())
        .filter(|label| !label.is_empty())
        .unwrap_or_else(|| "Passkey".to_owned());
    if label.chars().count() > MAX_LABEL_CHARS || label.chars().any(char::is_control) {
        return Err(ApiError::invalid(format!(
            "a label has at most {MAX_LABEL_CHARS} characters and no control characters"
        )));
    }
    let handle = user_handle(&state).await?;
    let exclude: Vec<_> = stored(&state)
        .await?
        .iter()
        .map(|(_, passkey)| passkey.cred_id().clone())
        .collect();
    let user = core_types::SLUG;
    let (options, registration) = service
        .webauthn
        .start_passkey_registration(handle, user, core_types::APP_NAME, Some(exclude))
        .map_err(ApiError::internal)?;
    let challenge_id = service.registrations.put((label, registration));
    Ok(Json(json!({ "challenge_id": challenge_id, "options": options })).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterFinish {
    challenge_id: String,
    credential: RegisterPublicKeyCredential,
}

/// `POST /api/v1/auth/passkey/register/finish` (authorized): verifies the new credential and
/// stores it encrypted.
pub async fn register_finish(
    State(state): State<AppState>,
    actor: Actor,
    ApiJson(body): ApiJson<RegisterFinish>,
) -> Result<Response, ApiError> {
    local_only(actor)?;
    let service = service(&state)?;
    let Some((label, registration)) = service.registrations.take(&body.challenge_id) else {
        return Err(ceremony_failed());
    };
    let passkey = service
        .webauthn
        .finish_passkey_registration(&body.credential, &registration)
        .map_err(|err| {
            tracing::info!(error = %err, "a passkey registration was refused");
            ceremony_failed()
        })?;
    let credential_json =
        Zeroizing::new(serde_json::to_string(&passkey).map_err(ApiError::internal)?);
    let row = StoredPasskey {
        id: Uuid::new_v4(),
        label,
        credential_id: AsRef::<[u8]>::as_ref(passkey.cred_id()).to_vec(),
        credential_json,
        created_at: Utc::now(),
        last_used_at: None,
    };
    to_completion(async move {
        state
            .store
            .create_passkey(&row)
            .await
            .map_err(|err| match err {
                core_store::StoreError::LimitReached(message) => {
                    ApiError::new(StatusCode::CONFLICT, "limit_reached", message)
                }
                core_store::StoreError::Sqlite(err) if err.to_string().contains("UNIQUE") => {
                    ApiError::new(
                        StatusCode::CONFLICT,
                        "passkey_exists",
                        "This passkey is already registered.",
                    )
                }
                err => ApiError::from(err),
            })?;
        let detail = json!({ "passkey_id": row.id });
        let event = audit_event(actor, "passkey", "registered", detail);
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({
            "id": row.id,
            "label": row.label,
            "created_at": row.created_at,
        }))
        .into_response())
    })
    .await
}

/// `GET /api/v1/auth/passkeys` (authorized): labels and dates only.
pub async fn list(State(state): State<AppState>, actor: Actor) -> Result<Response, ApiError> {
    local_only(actor)?;
    let passkeys: Vec<_> = state
        .store
        .list_passkeys()
        .await?
        .into_iter()
        .map(|row| {
            json!({
                "id": row.id,
                "label": row.label,
                "created_at": row.created_at,
                "last_used_at": row.last_used_at,
            })
        })
        .collect();
    Ok(Json(json!({ "passkeys": passkeys })).into_response())
}

/// `DELETE /api/v1/auth/passkey/:id` (authorized).
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<Response, ApiError> {
    local_only(actor)?;
    to_completion(async move {
        if !state.store.delete_passkey(id).await? {
            return Err(ApiError::not_found("passkey"));
        }
        let event = audit_event(actor, "passkey", "deleted", json!({ "passkey_id": id }));
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({ "deleted": true })).into_response())
    })
    .await
}

/// `POST /api/v1/auth/passkey/login/start` (the web app only, no session needed): the options
/// for `navigator.credentials.get()` over every registered passkey.
pub async fn login_start(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(refused) = require_own_page(&state, &headers) {
        return refused;
    }
    let result = async {
        let service = service(&state)?;
        let passkeys: Vec<Passkey> = stored(&state).await?.into_iter().map(|(_, p)| p).collect();
        if passkeys.is_empty() {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "no_passkeys",
                "No passkey is registered on this daemon.",
            ));
        }
        let (options, authentication) = service
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(ApiError::internal)?;
        let challenge_id = service.logins.put(authentication);
        Ok(Json(json!({ "challenge_id": challenge_id, "options": options })).into_response())
    }
    .await;
    result.unwrap_or_else(IntoResponse::into_response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginFinish {
    challenge_id: String,
    credential: PublicKeyCredential,
}

/// `POST /api/v1/auth/passkey/login/finish` (the web app only): verifies the assertion against
/// the ceremony it answers (used up first) and starts a browser session.
pub async fn login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<ApiJson<LoginFinish>, ApiError>,
) -> Response {
    if let Err(refused) = require_own_page(&state, &headers) {
        return refused;
    }
    let result = async {
        let ApiJson(body) = body?;
        let service = service(&state)?;
        let Some(authentication) = service.logins.take(&body.challenge_id) else {
            return Err(ceremony_failed());
        };
        let verified = service
            .webauthn
            .finish_passkey_authentication(&body.credential, &authentication);
        let result = match verified {
            Ok(result) => result,
            Err(err) => {
                tracing::info!(error = %err, "a passkey sign-in was refused");
                let event = audit_event(Actor::LocalUser, "passkey", "login_refused", json!({}));
                state.store.append_audit_event(&event).await?;
                return Err(ceremony_failed());
            }
        };
        let now = Utc::now();
        let mut matched = None;
        for (row, mut passkey) in stored(&state).await? {
            if passkey.update_credential(&result).is_some() {
                matched = Some((row, passkey));
                break;
            }
        }
        // Deleted between start and finish.
        let Some((row, passkey)) = matched else {
            return Err(ceremony_failed());
        };
        let credential_json =
            Zeroizing::new(serde_json::to_string(&passkey).map_err(ApiError::internal)?);
        if !state
            .store
            .update_passkey_credential(row.id, &credential_json, now)
            .await?
        {
            return Err(ceremony_failed());
        }
        let event = audit_event(
            Actor::LocalUser,
            "passkey",
            "login",
            json!({ "passkey_id": row.id }),
        );
        state.store.append_audit_event(&event).await?;
        start_session(&state, "passkey").await
    }
    .await;
    result.unwrap_or_else(IntoResponse::into_response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenges_are_single_use_bounded_and_expire() {
        let challenges = Challenges::new(StdDuration::from_secs(60));
        let first = challenges.put(1);
        assert_eq!(challenges.take(&first), Some(1));
        assert_eq!(challenges.take(&first), None, "single use");
        assert_eq!(challenges.take("unknown"), None);

        let ids: Vec<_> = (0..MAX_PASSKEY_CHALLENGES + 3)
            .map(|n| challenges.put(n))
            .collect();
        assert_eq!(challenges.len(), MAX_PASSKEY_CHALLENGES);
        assert_eq!(challenges.take(&ids[0]), None, "the oldest gave way");
        assert_eq!(challenges.take(&ids[ids.len() - 1]), Some(ids.len() - 1));

        let short = Challenges::new(StdDuration::from_millis(1));
        let id = short.put(7);
        std::thread::sleep(StdDuration::from_millis(5));
        assert_eq!(short.take(&id), None, "expired");
    }

    #[test]
    fn the_relying_party_is_localhost_on_this_port_only() {
        let access = AccessPolicy::new(
            "0123456789abcdef0123456789abcdef",
            "127.0.0.1:8420".parse().expect("addr"),
        )
        .expect("policy");
        let service = PasskeyService::new(&access).expect("service");
        let origins: Vec<String> = service
            .webauthn
            .get_allowed_origins()
            .iter()
            .map(|url| url.as_str().trim_end_matches('/').to_owned())
            .collect();
        assert_eq!(origins, ["http://localhost:8420"]);
    }
}
