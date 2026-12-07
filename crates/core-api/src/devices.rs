use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock},
    time::Duration,
};

use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use base64ct::{Base64UrlUnpadded, Encoding};
use chrono::{DateTime, Utc};
use core_e2ee::{
    DaemonHandshake, DeviceId, DeviceRecord, DeviceRegistry, Identity, IdentityPublicKey, PinOffer,
    QrOffer, RevocationToken, RoomId, RoutingSecret, Session,
};
use core_store::{
    AuditStore, DeviceMetadataUpdate, DeviceStore, SecretVaultStore, SqliteStore, StoreError,
};
use core_types::{DevicePlatform, DeviceRole, PairedDevice};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use tokio::{
    sync::{watch, Notify},
    time::timeout,
};
use tracing::warn;
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::{ApiError, ApiJson, ApiPath},
    records::audit_event,
    to_completion, AppState,
};

const IDENTITY_KEY: &str = "daemon_identity_seed";

const ROUTING_SECRET_PREFIX: &str = "device_routing_secret/";

/// How long a pairing request waits for the relay before giving up.
const ROOM_TIMEOUT: Duration = Duration::from_secs(5);
/// How many nameplates one pairing request tries if other daemons are using them.
const NAMEPLATE_TRIES: usize = 4;

/// Vault key holding the 32-byte routing secret of a paired device.
pub fn routing_secret_key(device: Uuid) -> String {
    format!("{ROUTING_SECRET_PREFIX}{device}")
}

/// Source of the current time.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Where pairing codes send a new device.
#[derive(Debug, Clone)]
pub struct PairingConfig {
    /// `https` base URL of the web app that remote devices load.
    pub app_url: String,
    /// Relay to meet at: `wss`, or `ws` on this machine. Pairing is refused without one.
    pub relay_url: Option<String>,
}

impl PairingConfig {
    /// Checks both URLs if there is a relay. Asks `core-e2ee`, which has the authoritative rules, by
    /// building a throwaway pairing URL.
    pub fn validate(&self) -> core_e2ee::Result<()> {
        let Some(relay_url) = &self.relay_url else {
            return Ok(());
        };
        let daemon_pk = Identity::generate(&mut OsRng).public_key();
        QrOffer::issue(&DeviceRegistry::new(), 0, &mut OsRng)
            .url(&self.app_url, relay_url, &daemon_pk)
            .map(|_| ())
    }
}

/// Id under which a device that paired with this daemon is stored.
pub(crate) fn device_uuid(id: &DeviceId) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

#[derive(Debug, Error)]
pub enum DeviceServiceError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("unusable pairing configuration: {0}")]
    Config(#[source] core_e2ee::Error),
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
    /// `https` base URL of the web app that remote devices load.
    app_url: String,
    /// The relay pairing and reconnects go through (Issue #42): from `config.toml`, `--local-relay`
    /// or Settings → Devices. Changed live by [`set_relay_url`](Self::set_relay_url), which
    /// validates it first, so it always holds a URL that [`PairingConfig::validate`] accepts.
    relay_url: RwLock<Option<String>>,
    clock: Clock,
    live: Mutex<Live>,
    /// Held while stored devices change. A pairing that is being saved and a revocation would
    /// otherwise pass each other and leave a device active on disk that was revoked in memory.
    records: tokio::sync::Mutex<()>,
    /// Signalled when [`wanted_rooms`](Self::wanted_rooms) may have changed.
    pub(crate) rooms_changed: Notify,
    pub(crate) relay_status: watch::Sender<RelayStatus>,
}

struct Live {
    registry: DeviceRegistry,
    qr: Option<QrOffer>,
    pin: Option<OpenPin>,
}

struct OpenPin {
    offer: PinOffer,
    /// Room of the one attempt, once it has started. The other room is of no use from then on.
    attempt: Option<RoomId>,
}

/// What a room at the relay is for, which decides how a device there has to authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoomPurpose {
    Qr,
    Pin,
    Reconnect,
}

#[derive(Debug)]
pub(crate) enum RelayStatus {
    /// Nobody has started a relay client. Offers are then issued without waiting for their rooms.
    Unattached,
    /// What the relay client achieved for each room.
    Running(HashMap<RoomId, RoomState>),
    /// The relay client has ended, so nobody could use an offer.
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoomState {
    /// A device can meet the daemon there.
    Open,
    /// The relay says that another daemon is there.
    Occupied,
}

/// A device that passed the handshake but has not been told so yet.
pub(crate) struct Admission {
    pub session: Session,
    /// The last handshake message. A new device must be saved before this is sent.
    pub accept: Vec<u8>,
    pub token: RevocationToken,
}

impl DeviceService {
    /// Restores devices from the store and creates the daemon's identity on first use.
    pub async fn load(
        store: Arc<SqliteStore>,
        config: PairingConfig,
    ) -> Result<Self, DeviceServiceError> {
        Self::load_with_clock(store, config, Arc::new(Utc::now)).await
    }

    /// Like [`load`](Self::load), with another source of time for offers, rooms and sessions.
    pub async fn load_with_clock(
        store: Arc<SqliteStore>,
        config: PairingConfig,
        clock: Clock,
    ) -> Result<Self, DeviceServiceError> {
        // Here, because everything that dials the relay gets its URL from this service.
        config.validate().map_err(DeviceServiceError::Config)?;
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

        let devices = store.list_devices(true).await?;
        // Left by a run that stopped while saving a new device, which was never told that it is paired.
        let expected: HashSet<_> = devices.iter().map(|d| routing_secret_key(d.id)).collect();
        for key in store.list_secret_keys().await? {
            if key.starts_with(ROUTING_SECRET_PREFIX) && !expected.contains(&key) {
                store.delete_secret(&key).await?;
            }
        }
        let mut records = Vec::new();
        for device in devices {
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
                    let now = clock();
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
        let PairingConfig { app_url, relay_url } = config;
        Ok(Self {
            store,
            identity,
            app_url,
            relay_url: RwLock::new(relay_url.map(|url| normalized_relay_url(&url))),
            clock,
            live: Mutex::new(Live {
                registry: DeviceRegistry::from_records(records)?,
                qr: None,
                pin: None,
            }),
            records: tokio::sync::Mutex::default(),
            rooms_changed: Notify::new(),
            relay_status: watch::Sender::new(RelayStatus::Unattached),
        })
    }

    fn live(&self) -> MutexGuard<'_, Live> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Unix time.
    pub(crate) fn now(&self) -> u64 {
        unix((self.clock)())
    }

    /// Number of devices that may connect at this moment.
    pub fn active_devices(&self) -> usize {
        self.live().registry.listen_rooms(self.now()).len()
    }

    /// Whether a QR offer and a PIN offer are open.
    pub fn open_offers(&self) -> (bool, bool) {
        let now = self.now();
        let live = self.live();
        (
            live.qr.as_ref().is_some_and(|o| now < o.expires_at()),
            live.pin
                .as_ref()
                .is_some_and(|p| now < p.offer.expires_at() && p.attempt.is_none()),
        )
    }

    /// The relay in force, if any.
    pub fn relay_url(&self) -> Option<String> {
        self.relay_url
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Checks a relay URL against the rules of `core-e2ee` (`wss://`, or `ws://` on this machine
    /// only), together with the app URL that pairing links point to. `url` must already be
    /// [`normalized_relay_url`]. The error never echoes the URL.
    pub fn check_relay_url(&self, url: &str) -> Result<(), ApiError> {
        let config = PairingConfig {
            app_url: self.app_url.clone(),
            relay_url: Some(url.to_owned()),
        };
        if url.len() > MAX_RELAY_URL_LEN
            || url != normalized_relay_url(url)
            || config.validate().is_err()
        {
            return Err(ApiError::invalid(
                "relay_url must be a wss:// URL (plain ws:// only to this machine: 127.0.0.1, ::1 or localhost)",
            ));
        }
        Ok(())
    }

    /// Replaces the relay in force (Issue #42), after checking it like
    /// [`check_relay_url`](Self::check_relay_url). A pairing code that is open points at the old
    /// relay, so a change closes it. Returns whether anything changed. The relay client is not
    /// restarted here; [`crate::relay::apply_relay_url`] does both.
    pub(crate) fn set_relay_url(&self, url: Option<String>) -> Result<bool, ApiError> {
        if let Some(url) = &url {
            self.check_relay_url(url)?;
        }
        {
            let mut current = self.relay_url.write().unwrap_or_else(PoisonError::into_inner);
            if *current == url {
                return Ok(false);
            }
            *current = url;
        }
        {
            let mut live = self.live();
            live.qr = None;
            live.pin = None;
        }
        self.rooms_changed.notify_one();
        Ok(true)
    }

    /// How the relay client is doing, for Settings → Devices: `not_configured`, `connected` (in at
    /// least one room at the relay), `ready` (running, or not started) or `stopped`.
    pub(crate) fn relay_state(&self) -> &'static str {
        if self.relay_url().is_none() {
            return "not_configured";
        }
        match &*self.relay_status.borrow() {
            RelayStatus::Running(rooms) if rooms.values().any(|s| *s == RoomState::Open) => {
                "connected"
            }
            RelayStatus::Running(_) | RelayStatus::Unattached => "ready",
            RelayStatus::Stopped => "stopped",
        }
    }

    fn require_relay(&self) -> Result<String, ApiError> {
        self.relay_url().ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "relay_not_configured",
                "Pairing needs a relay. Add one in Settings → Devices → Remote relay, or start the daemon with --local-relay.",
            )
        })
    }

    /// Opens a QR offer and waits until a device can use it. The previous one stops working.
    async fn offer_qr(&self) -> Result<QrResponse, ApiError> {
        let (response, room) = self.issue_qr()?;
        if self.await_rooms(&[room]).await.is_err() {
            self.live().qr.take_if(|offer| *offer.room() == room);
            self.rooms_changed.notify_one();
            return Err(relay_unavailable());
        }
        Ok(response)
    }

    pub(crate) fn issue_qr(&self) -> Result<(QrResponse, RoomId), ApiError> {
        let relay_url = self.require_relay()?;
        let mut live = self.live();
        let offer = QrOffer::issue(&live.registry, self.now(), &mut OsRng);
        let url = offer
            .url(&self.app_url, &relay_url, &self.identity.public_key())
            .map_err(ApiError::internal)?;
        let response = QrResponse {
            url: url.to_string(),
            relay_url,
            expires_at: from_unix(offer.expires_at()),
        };
        let room = *offer.room();
        live.qr = Some(offer);
        self.rooms_changed.notify_one();
        Ok((response, room))
    }

    /// Opens a PIN offer and waits until a device can use it. The previous one stops working.
    ///
    /// If another daemon is using the nameplate, this moves on to a new code. It does so only if nobody
    /// has tried the old one: otherwise a hostile relay could report conflicts to get several guesses
    /// for one code that the user asked for.
    async fn offer_pin(&self) -> Result<PinResponse, ApiError> {
        for _ in 0..NAMEPLATE_TRIES {
            let (response, rooms) = self.issue_pin()?;
            let Err(fault) = self.await_rooms(&rooms).await else {
                return Ok(response);
            };
            let untried = self.withdraw_pin(&rooms);
            if fault != RoomFault::Occupied || !untried {
                break;
            }
        }
        Err(relay_unavailable())
    }

    /// Returns whether the offer was still open and untried.
    fn withdraw_pin(&self, rooms: &[RoomId; 2]) -> bool {
        let withdrawn = self.live().pin.take_if(|pin| pin.offer.rooms() == rooms);
        self.rooms_changed.notify_one();
        withdrawn.is_some_and(|pin| pin.attempt.is_none())
    }

    fn issue_pin(&self) -> Result<(PinResponse, [RoomId; 2]), ApiError> {
        let relay_url = self.require_relay()?;
        let mut live = self.live();
        let offer = PinOffer::issue(&live.registry, self.now(), &mut OsRng);
        let code = offer
            .display_code()
            .ok_or_else(|| ApiError::internal("a new PIN offer has no code"))?;
        let response = PinResponse {
            code: code.to_string(),
            nameplate: offer.nameplate().to_string(),
            relay_url,
            expires_at: from_unix(offer.expires_at()),
        };
        let rooms = *offer.rooms();
        live.pin = Some(OpenPin {
            offer,
            attempt: None,
        });
        self.rooms_changed.notify_one();
        Ok((response, rooms))
    }

    /// Waits until the daemon is in all of `rooms`. Returns at once if no relay client is running.
    async fn await_rooms(&self, rooms: &[RoomId]) -> Result<(), RoomFault> {
        let outcome = |status: &RelayStatus| {
            let known = match status {
                RelayStatus::Unattached => return Some(Ok(())),
                RelayStatus::Running(known) => known,
                RelayStatus::Stopped => return Some(Err(RoomFault::Unreachable)),
            };
            let all = |state| rooms.iter().all(|room| known.get(room) == Some(&state));
            let any = |state| rooms.iter().any(|room| known.get(room) == Some(&state));
            if any(RoomState::Occupied) {
                Some(Err(RoomFault::Occupied))
            } else {
                all(RoomState::Open).then_some(Ok(()))
            }
        };
        let mut status = self.relay_status.subscribe();
        let settled = status.wait_for(|status| outcome(status).is_some());
        let settled = timeout(ROOM_TIMEOUT, settled).await;
        match &settled {
            Ok(Ok(status)) => outcome(status).unwrap_or(Ok(())),
            Ok(Err(_)) | Err(_) => Err(RoomFault::Unreachable),
        }
    }

    /// Rooms in which the daemon should be waiting right now.
    pub(crate) fn wanted_rooms(&self) -> HashMap<RoomId, RoomPurpose> {
        let now = self.now();
        let mut live = self.live();
        live.qr.take_if(|offer| now >= offer.expires_at());
        live.pin.take_if(|pin| now >= pin.offer.expires_at());

        let mut rooms = HashMap::new();
        for (_, device_rooms) in live.registry.listen_rooms(now) {
            rooms.extend(device_rooms.map(|room| (room, RoomPurpose::Reconnect)));
        }
        if let Some(offer) = &live.qr {
            rooms.insert(*offer.room(), RoomPurpose::Qr);
        }
        if let Some(pin) = &live.pin {
            match pin.attempt {
                Some(room) => rooms.extend([(room, RoomPurpose::Pin)]),
                None => rooms.extend(pin.offer.rooms().map(|room| (room, RoomPurpose::Pin))),
            }
        }
        rooms
    }

    /// The reconnect rooms of every active device for the current and the previous hour. The
    /// LAN-direct listener (Issue #86) admits only these: pairing never happens on the LAN.
    pub(crate) fn reconnect_rooms(&self) -> Vec<RoomId> {
        let now = self.now();
        let live = self.live();
        let rooms = live.registry.listen_rooms(now);
        rooms.into_iter().flat_map(|(_, rooms)| rooms).collect()
    }

    /// Answers the first message of a device that showed up in `room`.
    ///
    /// For a PIN this is the one attempt. [`end_attempt`](Self::end_attempt) must follow if the
    /// handshake does not get through [`admit`](Self::admit).
    pub(crate) fn answer(
        &self,
        room: &RoomId,
        purpose: RoomPurpose,
        hello: &[u8],
    ) -> core_e2ee::Result<(DaemonHandshake, Vec<u8>)> {
        let (now, rng) = (self.now(), &mut OsRng);
        let mut live = self.live();
        let Live { registry, qr, pin } = &mut *live;
        match purpose {
            RoomPurpose::Reconnect => {
                DaemonHandshake::reconnect(room, registry, &self.identity, hello, now, rng)
            }
            RoomPurpose::Qr => {
                let offer = qr
                    .as_ref()
                    .filter(|offer| offer.room() == room)
                    .ok_or(core_e2ee::Error::PairingCancelled)?;
                DaemonHandshake::pair_qr(offer, registry, &self.identity, hello, now, rng)
            }
            RoomPurpose::Pin => {
                let pin = pin
                    .as_mut()
                    .filter(|pin| pin.offer.rooms().contains(room))
                    .ok_or(core_e2ee::Error::PairingCancelled)?;
                if pin.attempt.is_some() {
                    return Err(core_e2ee::Error::PairingConsumed);
                }
                pin.attempt = Some(*room);
                self.rooms_changed.notify_one();
                let offer = &mut pin.offer;
                DaemonHandshake::pair_pin(offer, room, registry, &self.identity, hello, now, rng)
            }
        }
    }

    /// Checks the device's last message. A device that just paired is registered in memory only; see
    /// [`save_paired`](Self::save_paired).
    pub(crate) fn admit(
        &self,
        room: &RoomId,
        purpose: RoomPurpose,
        handshake: DaemonHandshake,
        finish: &[u8],
    ) -> core_e2ee::Result<Admission> {
        let now = self.now();
        let mut live = self.live();
        // An offer that was replaced in the meantime must not admit anyone either.
        let current = match purpose {
            RoomPurpose::Reconnect => true,
            RoomPurpose::Qr => live.qr.as_ref().is_some_and(|offer| offer.room() == room),
            RoomPurpose::Pin => live.pin.as_ref().is_some_and(|p| p.attempt == Some(*room)),
        };
        if !current {
            return Err(core_e2ee::Error::PairingCancelled);
        }
        let (session, accept) = handshake.finish(finish, &mut live.registry, now, &mut OsRng)?;
        match purpose {
            RoomPurpose::Reconnect => {}
            RoomPurpose::Qr => live.qr = None,
            RoomPurpose::Pin => live.pin = None,
        }
        self.rooms_changed.notify_one();
        let token = session.revocation().cloned();
        Ok(Admission {
            session,
            accept,
            token: token.ok_or(core_e2ee::Error::UnknownDevice)?,
        })
    }

    /// Closes the PIN offer whose attempt in `room` failed, if there is one.
    pub(crate) async fn end_attempt(&self, room: &RoomId) {
        let ended = self.live().pin.take_if(|pin| pin.attempt == Some(*room));
        if ended.is_some() {
            self.rooms_changed.notify_one();
            let event = audit_event(
                Actor::LocalUser,
                "device_pairing",
                "failed",
                json!({ "mode": "pin" }),
            );
            if let Err(err) = self.store.append_audit_event(&event).await {
                warn!(%err, "cannot record a failed pairing");
            }
        }
    }

    /// Saves a device that just paired. If that fails, the device is cut off again.
    ///
    /// Must run to its end even if the connection is gone.
    pub(crate) async fn save_paired(
        &self,
        id: DeviceId,
        purpose: RoomPurpose,
    ) -> Result<(), ApiError> {
        let saved = self.try_save_paired(id, purpose).await;
        if saved.is_err() {
            let _ = self.live().registry.revoke(&id, self.now());
            self.rooms_changed.notify_one();
            let uuid = device_uuid(&id);
            let _ = self.store.revoke_device(uuid, (self.clock)()).await;
            let _ = self.store.delete_secret(&routing_secret_key(uuid)).await;
        }
        saved
    }

    async fn try_save_paired(&self, id: DeviceId, purpose: RoomPurpose) -> Result<(), ApiError> {
        let _ordered = self.records.lock().await;
        let record = self.live().registry.get(&id).cloned();
        let record = record.ok_or_else(|| ApiError::not_found("device"))?;
        let Some(secret) = record.routing_secret else {
            // Revoked before it could be saved, so it never is.
            return Err(ApiError::not_found("device"));
        };
        let uuid = device_uuid(&id);
        let device = PairedDevice {
            id: uuid,
            name: format!("Device {}", &uuid.simple().to_string()[..6]),
            device_public_key: record.device_pk.to_base64url(),
            platform: "unknown".to_owned(),
            role: core_types::DeviceRole::Companion,
            paired_at: from_unix(record.paired_at),
            last_seen_at: Some((self.clock)()),
            revoked_at: None,
        };
        // In this order, because a device without its secret would be revoked at the next start.
        self.store
            .put_secret(&routing_secret_key(uuid), secret.expose())
            .await?;
        self.store.upsert_device(&device).await?;
        let mode = match purpose {
            RoomPurpose::Pin => "pin",
            RoomPurpose::Qr | RoomPurpose::Reconnect => "qr",
        };
        let detail = json!({ "mode": mode, "device_id": uuid });
        let event = audit_event(Actor::LocalUser, "device_pairing", "paired", detail);
        self.store.append_audit_event(&event).await?;
        Ok(())
    }

    /// Records that a device connected.
    pub(crate) async fn mark_seen(&self, id: DeviceId) -> Result<(), ApiError> {
        let public_key = self.live().registry.get(&id).map(|r| r.device_pk);
        let public_key = public_key.ok_or_else(|| ApiError::not_found("device"))?;
        let device = self
            .store
            .get_device_by_public_key(&public_key.to_base64url())
            .await?
            .ok_or_else(|| ApiError::not_found("device"))?;
        self.store
            .touch_device_seen(device.id, (self.clock)())
            .await?;
        Ok(())
    }

    /// Cuts the device off at once, then records it. Returns whether it was active.
    async fn revoke(&self, id: Uuid) -> Result<bool, ApiError> {
        let device = self
            .store
            .get_device(id)
            .await?
            .ok_or_else(|| ApiError::not_found("device"))?;
        let now = (self.clock)();
        if let Some(device_pk) = public_key(&device) {
            // An error means that the registry does not know it, so it could not connect anyway.
            let _ = self
                .live()
                .registry
                .revoke(&DeviceId::from(&device_pk), unix(now));
            self.rooms_changed.notify_one();
        }
        let _ordered = self.records.lock().await;
        let was_active = self.store.revoke_device(id, now).await?;
        self.store.delete_secret(&routing_secret_key(id)).await?;
        Ok(was_active)
    }

    /// Cuts off every device and every pairing in progress at once, then records it. Returns how many
    /// devices were active.
    async fn revoke_all(&self) -> Result<u64, ApiError> {
        let now = (self.clock)();
        {
            let mut live = self.live();
            live.registry.revoke_all(unix(now));
            live.qr = None;
            live.pin = None;
        }
        self.rooms_changed.notify_one();
        let _ordered = self.records.lock().await;
        let revoked = self.store.revoke_all_devices(now).await?;
        for device in self.store.list_devices(true).await? {
            self.store
                .delete_secret(&routing_secret_key(device.id))
                .await?;
        }
        Ok(revoked)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RoomFault {
    Occupied,
    Unreachable,
}

/// Longest relay URL accepted from Settings.
pub(crate) const MAX_RELAY_URL_LEN: usize = 512;

/// A relay URL as it is stored and compared: trimmed, without a trailing `/`.
pub(crate) fn normalized_relay_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_owned()
}

fn relay_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "relay_unavailable",
        "The relay cannot be used at the moment. Check the connection and try again.",
    )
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
    pub(crate) url: String,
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
            "relay_url": state.devices.relay_url(),
            "qr_open": qr_open,
            "pin_open": pin_open,
        },
    })))
}

pub async fn pair_qr(
    State(state): State<AppState>,
    actor: Actor,
) -> Result<Json<QrResponse>, ApiError> {
    let offer = state.devices.offer_qr().await?;
    let event = audit_event(actor, "device_pairing", "offered", json!({ "mode": "qr" }));
    state.store.append_audit_event(&event).await?;
    Ok(Json(offer))
}

pub async fn pair_pin(
    State(state): State<AppState>,
    actor: Actor,
) -> Result<Json<PinResponse>, ApiError> {
    let offer = state.devices.offer_pin().await?;
    let event = audit_event(actor, "device_pairing", "offered", json!({ "mode": "pin" }));
    state.store.append_audit_event(&event).await?;
    Ok(Json(offer))
}

pub async fn revoke(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let revoked = state.devices.revoke(id).await?;
        if revoked {
            let event = audit_event(
                actor,
                "device_revocation",
                "revoked",
                json!({ "device_id": id }),
            );
            state.store.append_audit_event(&event).await?;
        }
        Ok(Json(json!({ "revoked": revoked })))
    })
    .await
}

pub async fn revoke_all(
    State(state): State<AppState>,
    actor: Actor,
) -> Result<impl IntoResponse, ApiError> {
    to_completion(async move {
        let revoked = state.devices.revoke_all().await?;
        let event = audit_event(
            actor,
            "device_revocation",
            "revoked_all",
            json!({ "devices": revoked }),
        );
        state.store.append_audit_event(&event).await?;
        Ok(Json(json!({ "revoked": revoked })))
    })
    .await
}

/// Longest device name, in characters.
pub const MAX_DEVICE_NAME_CHARS: usize = 64;

/// `PATCH /api/v1/devices/:id` (Issue #10b). Every field is optional; at least one is required.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePatch {
    name: Option<String>,
    platform: Option<DevicePlatform>,
    role: Option<DeviceRole>,
}

/// A name a person typed: trimmed, 1..=64 characters, no control, zero-width or
/// bidirectional-override characters (which could make one entry look like another device).
fn device_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    let count = name.chars().count();
    if count == 0 || count > MAX_DEVICE_NAME_CHARS {
        return Err(ApiError::invalid(format!(
            "a device name has 1 to {MAX_DEVICE_NAME_CHARS} characters"
        )));
    }
    let forbidden = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
            )
    };
    if name.chars().any(forbidden) {
        return Err(ApiError::invalid(
            "a device name cannot contain control or direction characters",
        ));
    }
    Ok(name.to_owned())
}

/// Renames a device or changes its platform or role. Only on this machine: the route is absent
/// from the relay API, so a paired device can never raise its own role.
pub async fn update(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(id): ApiPath<Uuid>,
    ApiJson(patch): ApiJson<DevicePatch>,
) -> Result<impl IntoResponse, ApiError> {
    // Defense in depth: the route is not in `remote_app`, but refuse a device session anyway.
    if matches!(actor, Actor::Device(_)) {
        return Err(ApiError::not_found("endpoint"));
    }
    if patch.name.is_none() && patch.platform.is_none() && patch.role.is_none() {
        return Err(ApiError::invalid("name, platform or role is required"));
    }
    let update = DeviceMetadataUpdate {
        name: patch.name.as_deref().map(device_name).transpose()?,
        platform: patch.platform,
        role: patch.role,
    };
    to_completion(async move {
        let device = state
            .store
            .update_device_metadata(id, &update)
            .await?
            .ok_or_else(|| ApiError::not_found("device"))?;
        // Which fields changed and the new enum values; never the name itself.
        let detail = json!({
            "device_id": id,
            "renamed": update.name.is_some(),
            "platform": update.platform.map(DevicePlatform::as_str),
            "role": update.role.map(DeviceRole::as_str),
        });
        let event = audit_event(actor, "device_updated", "updated", detail);
        state.store.append_audit_event(&event).await?;
        Ok(Json(device))
    })
    .await
}


#[cfg(test)]
mod tests {
    use core_e2ee::{ClientHandshake, QrInvite};
    use core_store::StoreKey;

    use super::*;

    async fn service() -> (DeviceService, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = StoreKey::from_bytes([7; 32]);
        let store = Arc::new(SqliteStore::open(dir.path().join("test.db"), key).expect("store"));
        (reload(store).await, dir)
    }

    async fn reload(store: Arc<SqliteStore>) -> DeviceService {
        let config = PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: Some("ws://127.0.0.1:9".to_owned()),
        };
        DeviceService::load(store, config).await.expect("service")
    }

    /// Runs the daemon's half of a QR pairing up to the point where the device has to be saved.
    fn admit(devices: &DeviceService) -> core_e2ee::Result<Admission> {
        let (qr, room) = devices.issue_qr().expect("offer");
        let invite = QrInvite::parse(&qr.url, devices.now()).expect("invite");
        let (client, hello) =
            ClientHandshake::pair_qr(&invite, devices.now(), &mut OsRng).expect("fresh");
        let (server, reply) = devices.answer(&room, RoomPurpose::Qr, &hello)?;
        let phone = Identity::generate(&mut OsRng);
        let (_, finish) = client.respond(&reply, &phone).expect("reply");
        devices.admit(&room, RoomPurpose::Qr, server, &finish)
    }

    #[tokio::test]
    async fn a_device_revoked_while_it_is_saved_stays_out_after_a_restart() {
        for save_first in [false, true] {
            let (devices, _dir) = service().await;
            let admission = admit(&devices).expect("admission");
            let id = admission.token.device_id();
            if save_first {
                // Both at once, the saving already under way.
                let save = devices.save_paired(id, RoomPurpose::Qr);
                let (_, revoked) = tokio::join!(save, devices.revoke_all());
                revoked.expect("revoked");
            } else {
                devices.revoke_all().await.expect("revoked");
                assert!(devices.save_paired(id, RoomPurpose::Qr).await.is_err());
            }
            assert!(admission.token.is_revoked());
            let keys = devices.store.list_secret_keys().await.expect("keys");
            assert!(!keys.iter().any(|key| key.starts_with(ROUTING_SECRET_PREFIX)));
            let restarted = reload(Arc::clone(&devices.store)).await;
            assert_eq!(restarted.active_devices(), 0);
        }
    }

    #[tokio::test]
    async fn a_replaced_offer_admits_nobody() {
        let (devices, _dir) = service().await;
        let (qr, room) = devices.issue_qr().expect("offer");
        let invite = QrInvite::parse(&qr.url, devices.now()).expect("invite");
        let (client, hello) =
            ClientHandshake::pair_qr(&invite, devices.now(), &mut OsRng).expect("fresh");
        let answered = devices.answer(&room, RoomPurpose::Qr, &hello);
        let (server, reply) = answered.expect("answer");
        let phone = Identity::generate(&mut OsRng);
        let (_, finish) = client.respond(&reply, &phone).expect("reply");
        devices.issue_qr().expect("another offer");
        let late = devices.admit(&room, RoomPurpose::Qr, server, &finish);
        assert_eq!(late.err(), Some(core_e2ee::Error::PairingCancelled));
        assert_eq!(devices.active_devices(), 0);
    }

    /// Decides whether a pairing request may silently go on with another code.
    #[tokio::test]
    async fn a_tried_pin_is_not_mistaken_for_an_untried_one() {
        let (devices, _dir) = service().await;
        let (_, rooms) = devices.issue_pin().expect("offer");
        assert!(devices.withdraw_pin(&rooms));
        assert!(!devices.withdraw_pin(&rooms));

        let (_, rooms) = devices.issue_pin().expect("offer");
        assert_eq!(devices.wanted_rooms().len(), 2);
        assert!(devices.answer(&rooms[1], RoomPurpose::Pin, b"junk").is_err());
        assert_eq!(devices.wanted_rooms().len(), 1);
        let second = devices.answer(&rooms[0], RoomPurpose::Pin, b"junk");
        assert_eq!(second.err(), Some(core_e2ee::Error::PairingConsumed));
        assert!(!devices.withdraw_pin(&rooms));
    }

    /// Issue #42: a relay changed live is checked first, and the codes that point at the old one
    /// stop working.
    #[tokio::test]
    async fn a_live_relay_change_is_checked_and_closes_open_offers() {
        let (devices, _dir) = service().await;
        for bad in [
            "ws://relay.example",
            "http://relay.example",
            "wss://relay.example/?x=1",
            "wss://relay.example/",
            " wss://relay.example",
        ] {
            let err = devices.set_relay_url(Some(bad.to_owned())).expect_err(bad);
            assert_eq!(err.code(), "invalid_request", "{bad}");
        }
        assert_eq!(devices.relay_url().as_deref(), Some("ws://127.0.0.1:9"));

        devices.issue_qr().expect("offer");
        devices.issue_pin().expect("offer");
        assert_eq!(devices.open_offers(), (true, true));
        // The same relay again changes nothing.
        assert!(!devices.set_relay_url(Some("ws://127.0.0.1:9".to_owned())).expect("same"));
        assert_eq!(devices.open_offers(), (true, true));

        assert!(devices.set_relay_url(Some("wss://relay.example".to_owned())).expect("valid"));
        assert_eq!(devices.open_offers(), (false, false));
        let (qr, _) = devices.issue_qr().expect("offer");
        assert_eq!(qr.relay_url, "wss://relay.example");

        assert!(devices.set_relay_url(None).expect("removed"));
        assert_eq!(devices.open_offers(), (false, false));
        assert_eq!(devices.relay_state(), "not_configured");
        // Matched, because a QR response holds the pairing secret and has no `Debug`.
        let Err(err) = devices.issue_qr() else {
            panic!("a QR offer without a relay")
        };
        assert_eq!(err.code(), "relay_not_configured");
    }

    #[tokio::test]
    async fn secrets_of_devices_that_were_never_saved_are_removed() {
        let (devices, _dir) = service().await;
        let key = routing_secret_key(Uuid::new_v4());
        devices.store.put_secret(&key, &[1; 32]).await.expect("put");
        let restarted = reload(Arc::clone(&devices.store)).await;
        let left = restarted.store.get_secret(&key).await.expect("vault");
        assert!(left.is_none());
    }
}
