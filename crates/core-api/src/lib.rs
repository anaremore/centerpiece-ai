//! HTTP/SSE API of the daemon plus the embedded web app.
//!
//! Every request must carry a `Host` this daemon answers to, which defeats DNS rebinding. Every
//! `/api/*` request must also be same-origin, and all but `/api/v1/health` and `/api/v1/brand` need
//! the bearer token. See [`AccessPolicy`].
//!
//! Paired devices reach the same API through [`RelayClient`], authenticated by their end-to-end
//! encrypted session instead. See [`rpc`].
#![forbid(unsafe_code)]

mod assets;
mod auth;
mod chat;
mod consent;
mod devices;
mod error;
mod records;
mod relay;
pub mod rpc;

use std::sync::Arc;

use axum::{
    extract::DefaultBodyLimit,
    middleware,
    routing::{get, post, put},
    Router,
};
use core_router::ModelRouter;
use core_store::SqliteStore;
use core_types::CloudConsentGrant;
use tokio::sync::Mutex;

pub use assets::CONTENT_SECURITY_POLICY;
pub use auth::{AccessPolicy, WeakToken, MIN_TOKEN_LEN};
pub use consent::CONSENT_TTL_SECS;
pub use devices::{routing_secret_key, Clock, DeviceService, DeviceServiceError, PairingConfig};
pub use records::load_policy;
pub use relay::RelayClient;

use consent::ConsentStore;
use error::ApiError;

/// Largest accepted request body.
const MAX_BODY_BYTES: usize = 256 * 1024;

/// Everything the handlers share.
#[derive(Clone)]
pub struct AppState {
    store: Arc<SqliteStore>,
    router: Arc<ModelRouter>,
    devices: Arc<DeviceService>,
    access: Arc<AccessPolicy>,
    cloud_model: Option<String>,
    consents: Arc<ConsentStore>,
    /// Keeps the stored and the live privacy policy in the same order.
    policy_write: Arc<Mutex<()>>,
}

impl AppState {
    /// `cloud_model` is the configured cloud model, shown to the user before they consent to it.
    pub fn new(
        store: Arc<SqliteStore>,
        router: Arc<ModelRouter>,
        devices: Arc<DeviceService>,
        access: AccessPolicy,
        cloud_model: Option<String>,
    ) -> Self {
        Self {
            store,
            router,
            devices,
            access: Arc::new(access),
            cloud_model,
            consents: Arc::default(),
            policy_write: Arc::default(),
        }
    }
}

/// Endpoints for the user, wherever the request comes from. The caller adds the access control.
fn user_routes() -> Router<AppState> {
    Router::new()
        .route("/pulse", get(records::pulse))
        .route(
            "/threads",
            get(records::list_threads).post(records::create_thread),
        )
        .route("/threads/:id/messages", get(records::list_messages))
        .route("/chat", post(chat::chat))
        .route(
            "/tasks",
            get(records::list_tasks).post(records::create_task),
        )
        .route("/tasks/:id/status", post(records::set_task_status))
        .route(
            "/memory",
            get(records::search_memory).post(records::create_memory),
        )
        .route("/privacy/policy", get(records::get_policy))
        .route("/audit", get(records::list_audit))
        .route("/devices", get(devices::list))
        .route("/devices/:id/revoke", post(devices::revoke))
        .route("/devices/revoke-all", post(devices::revoke_all))
}

/// The API as paired devices see it, to be served only inside their encrypted sessions.
///
/// It has no web app, and lacks what a stolen phone could use to do harm that outlasts its revocation:
/// starting a pairing, which would admit another device, and changing the privacy policy, which would
/// open local data to the cloud.
fn remote_app(state: AppState) -> Router {
    let api = user_routes()
        .route("/health", get(records::health))
        .route("/brand", get(records::brand));
    Router::new()
        .nest("/api/v1", api)
        .fallback(|| async { ApiError::not_found("endpoint") })
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

/// Builds the complete application: API, access guards and web app.
pub fn app(state: AppState) -> Router {
    let private = user_routes()
        .route("/devices/pair/qr", post(devices::pair_qr))
        .route("/devices/pair/pin", post(devices::pair_pin))
        .route("/privacy/policy", put(records::put_policy))
        // Unknown paths are behind the token too, so the API surface cannot be probed without it.
        .fallback(|| async { ApiError::not_found("endpoint") })
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_bearer,
        ));
    let api = Router::new()
        .route("/v1/health", get(records::health))
        .route("/v1/brand", get(records::brand))
        .nest("/v1", private)
        .fallback(|| async { ApiError::not_found("endpoint") })
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_same_origin,
        ));
    Router::new()
        .nest("/api", api)
        .fallback(assets::serve)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_known_host,
        ))
        .layer(middleware::map_response(assets::security_headers))
        .with_state(state)
}

/// Runs a state change to its end even if the client hangs up and the handler is dropped.
async fn to_completion<T: Send + 'static>(
    change: impl std::future::Future<Output = Result<T, ApiError>> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::spawn(change)
        .await
        .unwrap_or_else(|_| Err(ApiError::internal("state change panicked")))
}

// `CloudConsentGrant` must never be built from client input; `consent` is the only place that makes
// one. If it ever becomes `Deserialize`, these two impls collide and this crate stops compiling.
trait NotDeserialize<Marker> {
    const OK: () = ();
}
struct IsDeserialize;
impl<T> NotDeserialize<()> for T {}
impl<T: serde::de::DeserializeOwned> NotDeserialize<IsDeserialize> for T {}
const _: () = <CloudConsentGrant as NotDeserialize<_>>::OK;
