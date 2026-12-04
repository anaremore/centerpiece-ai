use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use base64ct::{Base64UrlUnpadded, Encoding};
use chrono::{DateTime, Utc};
use core_e2ee::{
    DeviceId, DeviceRecord, DeviceRegistry, Identity, IdentityPublicKey, PinOffer, QrOffer,
    RoutingSecret,
};
use core_store::{AuditStore, DeviceStore, SecretVaultStore, SqliteStore, StoreError};
use core_types::PairedDevice;
use rand::rngs::OsRng;
use serde::Serialize;
use serde_json::json;
use thiserror::Error;
use tracing::warn;
use uuid::Uuid;

use crate::{
    error::{ApiError, ApiPath},
    records::audit_event,
    to_completion, AppState,
};

const IDENTITY_KEY: &str = "daemon_identity_seed";

/// Vault key holding the 32-byte routing secret of a paired device.
pub fn routing_secret_key(device: Uuid) -> String {
    format!("device_routing_secret/{device}")
}

/// Where pairing codes send a new device.
#[derive(Debug, Clone)]
pub struct PairingConfig {
    /// `https` base URL of the web app that remote devices load.
    pub app_url: String,
    /// Relay to meet at. Pairing is refused without one.
    pub relay_url: Option<String>,
}

#[derive(Debug, Error)]
pub enum DeviceServiceError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("stored device state is inconsistent: {0}")]
    Registry(#[from] core_e2ee::Error),
    #[error("the stored daemon identity is damaged")]
    Identity,
}

/// Paired devices and open pairing offers.
///
/// The in-memory registry decides who may connect. The database and the vault are what it is rebuilt
/// from at startup.
pub struct DeviceService {
    store: Arc<SqliteStore>,
    identity: Identity,
    config: PairingConfig,
    live: Mutex<Live>,
}

struct Live {
    registry: DeviceRegistry,
    qr: Option<QrOffer>,
    pin: Option<PinOffer>,
}

impl DeviceService {
    /// Restores devices from the store and creates the daemon's identity on first use.
    pub async fn load(
        store: Arc<SqliteStore>,
        config: PairingConfig,
    ) -> Result<Self, DeviceServiceError> {
        let identity = match store.get_secret(IDENTITY_KEY).await? {
            Some(seed) => Identity::from_seed(
                seed.as_slice()
                    .try_into()
                    .map_err(|_| DeviceServiceError::Identity)?,
            ),
            None => {
                let identity = Identity::generate(&mut OsRng);
                store
                    .put_secret(IDENTITY_KEY, identity.seed().as_slice())
                    .await?;
                identity
            }
        };

        let mut records = Vec::new();
        for device in store.list_devices(true).await? {
            let Some(device_pk) = public_key(&device) else {
                // Not in the registry means that it cannot connect.
                warn!(device = %device.id, "ignoring paired device with a malformed key");
                continue;
            };
            let secret_key = routing_secret_key(device.id);
            let mut routing_secret = None;
            if !device.is_revoked() {
                routing_secret = store
                    .get_secret(&secret_key)
                    .await?
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
                    .map(RoutingSecret::from_bytes);
            }
            let mut revoked_at = device.revoked_at;
            if routing_secret.is_none() {
                // Revoked, possibly by a run that stopped before the secret was deleted. An active
                // device without its secret could never connect, so it is revoked for good.
                store.delete_secret(&secret_key).await?;
                if revoked_at.is_none() {
                    warn!(device = %device.id, "revoking paired device without routing secret");
                    let now = Utc::now();
                    store.revoke_device(device.id, now).await?;
                    revoked_at = Some(now);
                }
            }
            records.push(DeviceRecord {
                device_id: DeviceId::from(&device_pk),
                device_pk,
                routing_secret,
                paired_at: unix(device.paired_at),
                revoked_at: revoked_at.map(unix),
            });
        }
        Ok(Self {
            store,
            identity,
            config,
            live: Mutex::new(Live {
                registry: DeviceRegistry::from_records(records)?,
                qr: None,
                pin: None,
            }),
        })
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Number of devices that may connect at this moment.
    pub fn active_devices(&self) -> usize {
        self.live().registry.listen_rooms(unix(Utc::now())).len()
    }

    /// Whether a QR offer and a PIN offer are open.
    pub fn open_offers(&self) -> (bool, bool) {
        let now = unix(Utc::now());
        let live = self.live();
        (
            live.qr.as_ref().is_some_and(|o| now < o.expires_at()),
            live.pin.as_ref().is_some_and(|o| now < o.expires_at()),
        )
    }

    fn relay_url(&self) -> Result<&str, ApiError> {
        self.config.relay_url.as_deref().ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "relay_not_configured",
                "Pairing needs a relay. Set relay_url in the configuration or start the daemon with --local-relay.",
            )
        })
    }

    /// Opens a QR offer. The previous one stops working.
    fn offer_qr(&self) -> Result<QrResponse, ApiError> {
        let relay_url = self.relay_url()?;
        let mut live = self.live();
        let offer = QrOffer::issue(&live.registry, unix(Utc::now()), &mut OsRng);
        let url = offer
            .url(
                &self.config.app_url,
                relay_url,
                &self.identity.public_key(),
            )
            .map_err(ApiError::internal)?;
        let response = QrResponse {
            url: url.to_string(),
            relay_url: relay_url.to_owned(),
            expires_at: from_unix(offer.expires_at()),
        };
        live.qr = Some(offer);
        Ok(response)
    }

    /// Opens a PIN offer. The previous one stops working.
    fn offer_pin(&self) -> Result<PinResponse, ApiError> {
        let relay_url = self.relay_url()?;
        let mut live = self.live();
        let offer = PinOffer::issue(&live.registry, unix(Utc::now()), &mut OsRng);
        let code = offer
            .display_code()
            .ok_or_else(|| ApiError::internal("a new PIN offer has no code"))?;
        let response = PinResponse {
            code: code.to_string(),
            nameplate: offer.nameplate().to_string(),
            relay_url: relay_url.to_owned(),
            expires_at: from_unix(offer.expires_at()),
        };
        live.pin = Some(offer);
        Ok(response)
    }

    /// Cuts the device off at once, then records it. Returns whether it was active.
    async fn revoke(&self, id: Uuid) -> Result<bool, ApiError> {
        let device = self
            .store
            .get_device(id)
            .await?
            .ok_or_else(|| ApiError::not_found("device"))?;
        let now = Utc::now();
        if let Some(device_pk) = public_key(&device) {
            // An error means that the registry does not know it, so it could not connect anyway.
            let _ = self
                .live()
                .registry
                .revoke(&DeviceId::from(&device_pk), unix(now));
        }
        let was_active = self.store.revoke_device(id, now).await?;
        self.store.delete_secret(&routing_secret_key(id)).await?;
        Ok(was_active)
    }

    /// Cuts off every device and every pairing in progress at once, then records it. Returns how many
    /// devices were active.
    async fn revoke_all(&self) -> Result<u64, ApiError> {
        let now = Utc::now();
        {
            let mut live = self.live();
            live.registry.revoke_all(unix(now));
            live.qr = None;
            live.pin = None;
        }
        let revoked = self.store.revoke_all_devices(now).await?;
        for device in self.store.list_devices(true).await? {
            self.store
                .delete_secret(&routing_secret_key(device.id))
                .await?;
        }
        Ok(revoked)
    }
}

fn public_key(device: &PairedDevice) -> Option<IdentityPublicKey> {
    let bytes = Base64UrlUnpadded::decode_vec(&device.device_public_key).ok()?;
    Some(IdentityPublicKey::from_bytes(bytes.try_into().ok()?))
}

fn unix(time: DateTime<Utc>) -> u64 {
    time.timestamp().try_into().unwrap_or(0)
}

fn from_unix(secs: u64) -> DateTime<Utc> {
    i64::try_from(secs)
        .ok()
        .and_then(|secs| DateTime::from_timestamp(secs, 0))
        .unwrap_or_default()
}

#[derive(Serialize)]
pub struct QrResponse {
    /// Contains the pairing secret, in the fragment.
    url: String,
    relay_url: String,
    expires_at: DateTime<Utc>,
}

#[derive(Serialize)]
pub struct PinResponse {
    /// `<nameplate>-<pin>`, for example `4821-739204`.
    code: String,
    nameplate: String,
    relay_url: String,
    expires_at: DateTime<Utc>,
}

pub async fn list(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let (qr_open, pin_open) = state.devices.open_offers();
    Ok(Json(json!({
        "devices": state.store.list_devices(true).await?,
        "pairing": {
            "relay_url": state.devices.config.relay_url,
            "qr_open": qr_open,
            "pin_open": pin_open,
        },
    })))
}

pub async fn pair_qr(State(state): State<AppState>) -> Result<Json<QrResponse>, ApiError> {
    let offer = state.devices.offer_qr()?;
    let event = audit_event("device_pairing", "offered", json!({ "mode": "qr" }));
    state.store.append_audit_event(&event).await?;
    Ok(Json(offer))
}

pub async fn pair_pin(State(state): State<AppState>) -> Result<Json<PinResponse>, ApiError> {
    let offer = state.devices.offer_pin()?;
    let event = audit_event("device_pairing", "offered", json!({ "mode": "pin" }));
    state.store.append_audit_event(&event).await?;
    Ok(Json(offer))
}

pub async fn revoke(
    State(state): State<AppState>,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let revoked = state.devices.revoke(id).await?;
        if revoked {
            let event = audit_event("device_revocation", "revoked", json!({ "device_id": id }));
            state.store.append_audit_event(&event).await?;
        }
        Ok(Json(json!({ "revoked": revoked })))
    })
    .await
}

pub async fn revoke_all(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let revoked = state.devices.revoke_all().await?;
        let event = audit_event(
            "device_revocation",
            "revoked_all",
            json!({ "devices": revoked }),
        );
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({ "revoked": revoked })))
    })
    .await
}
