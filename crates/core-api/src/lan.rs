//! LAN-direct (Issue #86, ADR-052): a paired device on the same home network reaches the daemon
//! without the relay, through exactly the same `core-e2ee` reconnect handshake and RPC multiplexer
//! the relay carries ([`crate::relay::handshake`], [`crate::relay::serve_admitted`]).
//!
//! - **Where it listens.** One TLS WebSocket listener per RFC 1918 / ULA address of this machine
//!   ([`is_lan_unicast_ip`]). Never the unspecified address, loopback, link-local, CGNAT or a
//!   public address. A peer whose source address fails the same guard is dropped before TLS, so a
//!   port forwarded from the internet reaches nothing.
//! - **What it serves.** One route: `GET /v1/lan/{tag}` upgraded to a WebSocket, where `tag` is
//!   [`lan_tag`] of one of the paired devices' reconnect rooms (current or previous hour). A request
//!   with any other path, a query or an `Origin` header (a browser) is refused before a single
//!   `core-e2ee` byte is read. Pairing never happens on the LAN, and there is no plaintext HTTP API
//!   here at all: a request reaches the API only inside an admitted session, as through the relay.
//! - **TLS.** A self-signed ECDSA P-256 certificate, created once and kept in the vault. Its
//!   SHA-256 is the `hub_id`, which devices learn inside an E2EE session (`GET /devices/lan`) and pin.
//!   TLS adds no trust that `core-e2ee` does not already give (the daemon key is pinned at pairing);
//!   it hides the tag from passive observers and satisfies the mobile platforms' cleartext bans.
//! - **mDNS.** A zero-PII beacon `_<slug>-lan._tcp.local.` on the same LAN interfaces only: an
//!   instance and host name made of 12 hex digits of the certificate hash, and TXT `v`, `id`
//!   (`hub_id`) and `port`. Never the machine's name, the owner's name or a key.
//!
//! Off unless `[daemon.lan] enabled = true`. Nothing here is logged with an address, a tag or a
//! room.

use std::{
    collections::{BTreeSet, HashMap},
    fmt::Write as _,
    net::IpAddr,
    sync::{Arc, PoisonError, RwLock},
    time::Duration,
};

use axum::{extract::State, http::header::ORIGIN, Json, Router};
use base64ct::{Base64UrlUnpadded, Encoding};
use core_connectors::lan_guard::is_lan_unicast_ip;
use core_e2ee::{RoomId, MAX_FRAME_LEN};
use core_store::{SecretVaultStore, SqliteStore, StoreError};
use mdns_sd::{IfKind, ServiceDaemon, ServiceInfo};
use rustls::{
    crypto::ring,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    ServerConfig,
};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{watch, Semaphore},
    task::{AbortHandle, JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        http::StatusCode,
        protocol::WebSocketConfig,
    },
};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::{
    devices::{DeviceService, RoomPurpose},
    relay::{handshake, serve_admitted, HANDSHAKE_TIMEOUT},
    remote_app, AppState,
};

/// The LAN port unless `[daemon.lan] port` says otherwise.
pub const DEFAULT_LAN_PORT: u16 = 47_480;
/// The only path prefix the LAN listener answers; the tag follows.
pub const LAN_PATH_PREFIX: &str = "/v1/lan/";
/// Domain separation for [`lan_tag`]. Shared with `apps/web/src/relay/dualPathConnector.ts`.
pub const LAN_TAG_LABEL: &[u8] = b"core-e2ee/v1 lan-tag";
/// Longest DNS-SD service name (RFC 6335 §5.1), without the leading underscore.
pub const MAX_SERVICE_LABEL: usize = 15;
/// Lowest LAN port: never a privileged one (as `daemon.lan.port` in the daemon's config).
const MIN_LAN_PORT: u16 = 1024;
/// Connections (in TLS, in the handshake or in a session) at once; more are dropped on accept.
pub const MAX_LAN_CONNECTIONS: usize = 16;
/// Most LAN addresses listened on.
const MAX_ADDRESSES: usize = 8;
/// From TCP accept to the WebSocket upgrade.
const SETUP_TIMEOUT: Duration = Duration::from_secs(5);
/// How often the LAN addresses are looked at again (DHCP renewals, Wi-Fi changes).
const RESCAN_EVERY: Duration = Duration::from_secs(30);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// Vault key of the certificate and its key, as one record so they can never get out of step.
pub const TLS_SECRET: &str = "lan_tls_v1";
/// Length of a base64url SHA-256 (tags and `hub_id`).
const B64_SHA256_LEN: usize = 43;

/// `base64url(SHA-256(LAN_TAG_LABEL || room))`: the LAN rendezvous for `room`. One-way, so seeing it
/// on the LAN does not give away the room, which would let its holder occupy it at the relay.
#[must_use]
pub fn lan_tag(room: &RoomId) -> String {
    let digest = Sha256::new()
        .chain_update(LAN_TAG_LABEL)
        .chain_update(room.as_bytes())
        .finalize();
    Base64UrlUnpadded::encode_string(&digest)
}

/// `_<label>-lan._tcp.local.` for a brand slug: lowercase letters, digits and inner hyphens of the
/// slug, cut so the whole service name fits [`MAX_SERVICE_LABEL`]. Shared with the web app's
/// `lanServiceType`.
#[must_use]
pub fn service_type(slug: &str) -> String {
    let mut label: String = slug
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .collect();
    label.truncate(MAX_SERVICE_LABEL - "-lan".len());
    let label = label.trim_matches('-');
    let label = if label.is_empty() { "hub" } else { label };
    format!("_{label}-lan._tcp.local.")
}

/// What a paired device needs to find and pin the daemon on the LAN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LanInfo {
    /// `base64url(SHA-256(certificate DER))`: the TLS pin and the mDNS `id`.
    pub hub_id: String,
    pub port: u16,
    /// `_<slug>-lan._tcp.local.`
    pub service: String,
}

impl LanInfo {
    /// The only TXT records the beacon publishes.
    fn txt(&self) -> [(&'static str, String); 3] {
        [
            ("v", "1".to_owned()),
            ("id", self.hub_id.clone()),
            ("port", self.port.to_string()),
        ]
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LanError {
    #[error("the LAN port must be 1024 or higher")]
    Port,
    #[error("cannot keep the LAN certificate: {0}")]
    Store(#[from] StoreError),
    #[error("cannot create the LAN certificate")]
    Certificate,
    #[error("cannot set up TLS for the LAN listener")]
    Tls,
}

/// The daemon's LAN certificate and key.
struct LanIdentity {
    cert: CertificateDer<'static>,
    key: Zeroizing<Vec<u8>>,
}

impl LanIdentity {
    /// The one in the vault, or a new one saved there.
    async fn load_or_create(store: &SqliteStore) -> Result<Self, LanError> {
        if let Some(record) = store.get_secret(TLS_SECRET).await? {
            match Self::decode(&record) {
                Some(identity) if server_config(&identity).is_ok() => return Ok(identity),
                _ => warn!("the saved LAN certificate is unusable; creating a new one"),
            }
        }
        let identity = Self::generate()?;
        store.put_secret(TLS_SECRET, &identity.encode()).await?;
        Ok(identity)
    }

    fn generate() -> Result<Self, LanError> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|_| LanError::Certificate)?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|_| LanError::Certificate)?;
        // Brand-free and person-free: the pin is the identity, not the name.
        let mut name = rcgen::DistinguishedName::new();
        name.push(rcgen::DnType::CommonName, "lan");
        params.distinguished_name = name;
        let cert = params
            .self_signed(&key)
            .map_err(|_| LanError::Certificate)?;
        Ok(Self {
            cert: cert.der().clone(),
            key: Zeroizing::new(key.serialize_der()),
        })
    }

    /// `u32 cert length || cert || PKCS#8 key`.
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let cert: &[u8] = &self.cert;
        let mut out = Zeroizing::new(Vec::with_capacity(4 + cert.len() + self.key.len()));
        let len = u32::try_from(cert.len()).expect("a certificate is small");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(cert);
        out.extend_from_slice(&self.key);
        out
    }

    fn decode(record: &[u8]) -> Option<Self> {
        let (len, rest) = record.split_first_chunk::<4>()?;
        let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
        if len == 0 || len >= rest.len() {
            return None;
        }
        let (cert, key) = rest.split_at(len);
        Some(Self {
            cert: CertificateDer::from(cert.to_vec()),
            key: Zeroizing::new(key.to_vec()),
        })
    }

    fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.cert).into()
    }

    fn hub_id(&self) -> String {
        Base64UrlUnpadded::encode_string(&self.digest())
    }

    /// 12 hex digits of the certificate hash: the mDNS instance and host label. Says nothing about
    /// the machine or its owner.
    fn instance(&self) -> String {
        self.digest()[..6]
            .iter()
            .fold(String::new(), |mut out, byte| {
                let _ = write!(out, "{byte:02x}");
                out
            })
    }
}

/// The provider is named explicitly, as in the relay client. rustls deprecates `ring` for its lack
/// of post-quantum key exchange; what passes is protected by `core-e2ee`, which has one.
#[allow(deprecated)]
fn server_config(identity: &LanIdentity) -> Result<Arc<ServerConfig>, LanError> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key.to_vec()));
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| LanError::Tls)?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert.clone()], key)
        .map_err(|_| LanError::Tls)?;
    Ok(Arc::new(config))
}

/// Which addresses may be listened on and which peers may connect. Production uses
/// [`Guard::PRODUCTION`]; only tests loosen it, to run on loopback.
#[derive(Clone, Copy)]
struct Guard {
    bind: fn(IpAddr) -> bool,
    peer: fn(IpAddr) -> bool,
    addresses: fn() -> Vec<IpAddr>,
    beacon: bool,
}

impl Guard {
    const PRODUCTION: Self = Self {
        bind: is_lan_unicast_ip,
        peer: is_lan_unicast_ip,
        addresses: lan_addresses,
        beacon: true,
    };
}

/// The RFC 1918 / ULA addresses of the interfaces that are up, sorted.
fn lan_addresses() -> Vec<IpAddr> {
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let addresses: BTreeSet<IpAddr> = interfaces
        .iter()
        .filter(|interface| !interface.is_loopback() && interface.is_oper_up())
        .map(if_addrs::Interface::ip)
        .filter(|ip| is_lan_unicast_ip(*ip))
        .collect();
    addresses.into_iter().collect()
}

/// The LAN listener of a running daemon, replaced or removed by [`start_lan`] and [`stop_lan`].
#[derive(Default)]
pub(crate) struct LanSupervisor {
    running: tokio::sync::Mutex<Option<LanListener>>,
    info: RwLock<Option<LanInfo>>,
}

impl LanSupervisor {
    pub(crate) fn info(&self) -> Option<LanInfo> {
        self.info
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_info(&self, info: Option<LanInfo>) {
        *self.info.write().unwrap_or_else(PoisonError::into_inner) = info;
    }
}

/// Starts (or restarts) the LAN-direct listener on `port`.
pub async fn start_lan(state: &AppState, port: u16) -> Result<LanInfo, LanError> {
    let mut running = state.lan.running.lock().await;
    if let Some(old) = running.take() {
        old.shutdown().await;
    }
    state.lan.set_info(None);
    let identity = LanIdentity::load_or_create(&state.store).await?;
    let api = remote_app(state.clone());
    let devices = Arc::clone(&state.devices);
    let listener = LanListener::spawn(devices, api, &identity, port, Guard::PRODUCTION)?;
    let info = listener.info.clone();
    state.lan.set_info(Some(info.clone()));
    *running = Some(listener);
    info!(port, "LAN-direct listener started");
    Ok(info)
}

/// Ends every LAN session with an encrypted close and stops listening and advertising.
pub async fn stop_lan(state: &AppState) {
    let mut running = state.lan.running.lock().await;
    state.lan.set_info(None);
    if let Some(old) = running.take() {
        old.shutdown().await;
    }
}

/// `GET /api/v1/devices/lan`: what a paired device pins and looks for. Locally and through the
/// relay, inside the E2EE session; only that makes the `hub_id` a device learns trustworthy.
pub async fn info(State(state): State<AppState>) -> Json<Value> {
    Json(match state.lan.info() {
        Some(info) => json!({
            "enabled": true,
            "hub_id": info.hub_id,
            "port": info.port,
            "service": info.service,
        }),
        None => json!({ "enabled": false }),
    })
}

/// Listening on every LAN address. Dropping it cuts everything at once.
struct LanListener {
    stop: watch::Sender<bool>,
    manager: JoinHandle<()>,
    info: LanInfo,
    /// Tests watch how many connections are open.
    #[cfg(test)]
    slots: Arc<Semaphore>,
    /// Tests wait here until the addresses are bound.
    #[cfg(test)]
    bound: watch::Receiver<usize>,
}

struct Shared {
    devices: Arc<DeviceService>,
    api: Router,
    tls: TlsAcceptor,
    port: u16,
    info: LanInfo,
    instance: String,
    guard: Guard,
    /// One permit per open connection; all of them back means every session has ended.
    slots: Arc<Semaphore>,
    stop: watch::Receiver<bool>,
    #[cfg(test)]
    bound: watch::Sender<usize>,
}

impl LanListener {
    fn spawn(
        devices: Arc<DeviceService>,
        api: Router,
        identity: &LanIdentity,
        port: u16,
        guard: Guard,
    ) -> Result<Self, LanError> {
        if port < MIN_LAN_PORT {
            return Err(LanError::Port);
        }
        let tls = TlsAcceptor::from(server_config(identity)?);
        let info = LanInfo {
            hub_id: identity.hub_id(),
            port,
            service: service_type(core_types::SLUG),
        };
        let (stop, stopped) = watch::channel(false);
        let slots = Arc::new(Semaphore::new(MAX_LAN_CONNECTIONS));
        #[cfg(test)]
        let (bound_tx, bound) = watch::channel(0);
        let shared = Arc::new(Shared {
            devices,
            api,
            tls,
            port,
            info: info.clone(),
            instance: identity.instance(),
            guard,
            slots: Arc::clone(&slots),
            stop: stopped.clone(),
            #[cfg(test)]
            bound: bound_tx,
        });
        let manager = tokio::spawn(manage(shared, stopped));
        Ok(Self {
            stop,
            manager,
            info,
            #[cfg(test)]
            slots,
            #[cfg(test)]
            bound,
        })
    }

    async fn shutdown(mut self) {
        self.stop.send_replace(true);
        if timeout(SHUTDOWN_TIMEOUT, &mut self.manager).await.is_err() {
            self.manager.abort();
            let _ = (&mut self.manager).await;
        }
    }
}

impl Drop for LanListener {
    fn drop(&mut self) {
        self.manager.abort();
    }
}

/// Keeps one accept loop per LAN address and the beacon in step with the addresses.
async fn manage(shared: Arc<Shared>, mut stopped: watch::Receiver<bool>) {
    let mut tasks = JoinSet::new();
    let mut accepting: HashMap<IpAddr, AbortHandle> = HashMap::new();
    let mut beacon: Option<Beacon> = None;
    loop {
        while tasks.try_join_next().is_some() {}
        accepting.retain(|_, task| !task.is_finished());
        let wanted: BTreeSet<IpAddr> = (shared.guard.addresses)()
            .into_iter()
            .filter(|ip| (shared.guard.bind)(*ip))
            .take(MAX_ADDRESSES)
            .collect();
        accepting.retain(|ip, task| {
            let keep = wanted.contains(ip);
            if !keep {
                task.abort();
            }
            keep
        });
        for ip in &wanted {
            if accepting.contains_key(ip) {
                continue;
            }
            match TcpListener::bind((*ip, shared.port)).await {
                Ok(listener) => {
                    let task = tasks.spawn(accept(Arc::clone(&shared), listener));
                    accepting.insert(*ip, task);
                }
                // Never the address itself.
                Err(error) => debug!(kind = ?error.kind(), "cannot listen on a LAN address"),
            }
        }
        #[cfg(test)]
        shared.bound.send_replace(accepting.len());
        if shared.guard.beacon {
            let bound: BTreeSet<IpAddr> = accepting.keys().copied().collect();
            if beacon.as_ref().map(|beacon| &beacon.addresses) != Some(&bound) {
                drop(beacon.take());
                if !bound.is_empty() {
                    beacon = Beacon::start(&shared.info, &shared.instance, bound);
                }
            }
        }
        tokio::select! {
            _ = stopped.wait_for(|stopped| *stopped) => break,
            () = sleep(RESCAN_EVERY) => {}
        }
    }
    drop(beacon);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    // Sessions saw the stop and close with an encrypted close; wait until each has given back its
    // slot.
    let all = u32::try_from(MAX_LAN_CONNECTIONS).expect("small");
    let _ = timeout(SHUTDOWN_TIMEOUT, shared.slots.acquire_many(all)).await;
}

async fn accept(shared: Arc<Shared>, listener: TcpListener) {
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            sleep(ACCEPT_BACKOFF).await;
            continue;
        };
        // Before TLS: a peer that is not on the LAN (a forwarded port, a VPN, a hostile route)
        // reaches nothing. Its address is not logged.
        if !(shared.guard.peer)(peer.ip()) {
            drop(tcp);
            continue;
        }
        let Ok(slot) = Arc::clone(&shared.slots).try_acquire_owned() else {
            drop(tcp);
            continue;
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let _slot = slot;
            connection(&shared, tcp).await;
        });
    }
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig {
        max_message_size: Some(MAX_FRAME_LEN),
        max_frame_size: Some(MAX_FRAME_LEN),
        ..WebSocketConfig::default()
    }
}

/// The reconnect room `request` asks for, or `None` for anything that is not exactly
/// `GET /v1/lan/{tag}` of an active device, from something that is not a browser.
fn route(devices: &DeviceService, request: &Request) -> Option<RoomId> {
    if request.headers().contains_key(ORIGIN) || request.uri().query().is_some() {
        return None;
    }
    let tag = request.uri().path().strip_prefix(LAN_PATH_PREFIX)?;
    if tag.len() != B64_SHA256_LEN {
        return None;
    }
    room_for_tag(&devices.reconnect_rooms(), tag)
}

/// Compares against every room in constant time, so timing says nothing about which one matched.
fn room_for_tag(rooms: &[RoomId], tag: &str) -> Option<RoomId> {
    let mut found = None;
    for room in rooms {
        if bool::from(lan_tag(room).as_bytes().ct_eq(tag.as_bytes())) {
            found = Some(*room);
        }
    }
    found
}

fn refusal() -> ErrorResponse {
    let mut response = ErrorResponse::new(None);
    *response.status_mut() = StatusCode::NOT_FOUND;
    response
}

async fn stopped(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|stop| *stop).await;
}

/// TLS, the upgrade, the `core-e2ee` reconnect handshake, then the same session as over the relay.
async fn connection(shared: &Shared, tcp: TcpStream) {
    // Small request frames should not wait for Nagle on a LAN round trip of a few milliseconds.
    let _ = tcp.set_nodelay(true);
    let devices = &shared.devices;
    let setup = async {
        let tls = shared.tls.accept(tcp).await.ok()?;
        let mut room = None;
        let check = |request: &Request, response: Response| match route(devices, request) {
            Some(found) => {
                room = Some(found);
                Ok(response)
            }
            None => Err(refusal()),
        };
        let ws = accept_hdr_async_with_config(tls, check, Some(ws_config()))
            .await
            .ok()?;
        Some((ws, room?))
    };
    let Ok(Some((mut ws, room))) = timeout(SETUP_TIMEOUT, setup).await else {
        return;
    };
    // The whole handshake, the wait for the device's hello included, is bounded: an upgraded
    // socket that only answers pings would otherwise hold one of the few slots for ever.
    let admitted = tokio::select! {
        biased;
        () = stopped(shared.stop.clone()) => None,
        admitted = timeout(
            HANDSHAKE_TIMEOUT,
            handshake(devices, &room, RoomPurpose::Reconnect, &mut ws),
        ) => admitted.ok().flatten(),
    };
    let Some(admission) = admitted else {
        let _ = timeout(CLOSE_TIMEOUT, ws.close(None)).await;
        return;
    };
    let api = shared.api.clone();
    let stop = stopped(shared.stop.clone());
    serve_admitted(devices, api, RoomPurpose::Reconnect, admission, ws, stop).await;
}

/// The mDNS advertisement on the LAN interfaces. Dropping it says goodbye and stops its thread.
struct Beacon {
    daemon: ServiceDaemon,
    fullname: String,
    addresses: BTreeSet<IpAddr>,
}

impl Beacon {
    fn start(info: &LanInfo, instance: &str, addresses: BTreeSet<IpAddr>) -> Option<Self> {
        let daemon = ServiceDaemon::new().ok()?;
        // Only the interfaces of the LAN addresses listened on: never loopback, never another.
        let _ = daemon.disable_interface(IfKind::All);
        let _ = daemon.disable_interface(vec![IfKind::LoopbackV4, IfKind::LoopbackV6]);
        let interfaces: Vec<IfKind> = addresses.iter().map(|ip| IfKind::Addr(*ip)).collect();
        let _ = daemon.enable_interface(interfaces.clone());
        let ips: Vec<IpAddr> = addresses.iter().copied().collect();
        let txt = info.txt();
        let txt: Vec<(&str, &str)> = txt.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let host = format!("{instance}.local.");
        let service = ServiceInfo::new(
            &info.service,
            instance,
            &host,
            &ips[..],
            info.port,
            &txt[..],
        );
        let Ok(mut service) = service else {
            let _ = daemon.shutdown();
            return None;
        };
        service.set_interfaces(interfaces);
        let fullname = service.get_fullname().to_owned();
        if daemon.register(service).is_err() {
            let _ = daemon.shutdown();
            debug!("cannot advertise the LAN listener");
            return None;
        }
        Some(Self {
            daemon,
            fullname,
            addresses,
        })
    }
}

impl Drop for Beacon {
    fn drop(&mut self) {
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use axum::routing::get;
    use core_e2ee::{ClientHandshake, Event, Identity, PairedDaemon, QrInvite, Session};
    use core_store::StoreKey;
    use futures_util::{SinkExt, StreamExt};
    use rand::rngs::OsRng;
    use rustls::{
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        pki_types::{ServerName, UnixTime},
        ClientConfig, DigitallySignedStruct, SignatureScheme,
    };
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::{
        client_async_with_config,
        tungstenite::{self, client::IntoClientRequest, Message},
        WebSocketStream,
    };

    use super::*;
    use crate::{
        devices::PairingConfig,
        rpc::{Frame, Kind, RequestHead, ResponseHead},
    };

    type Client = WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

    /// A room of all-`7` bytes. The same vector is checked by `dualPathConnector.test.ts`.
    const VECTOR_ROOM: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
    const VECTOR_TAG: &str = "l_HidqI-03sk0JD8ZwgmqPi4eR4oC_meRT2YVCtlCu8";

    #[test]
    fn the_lan_tag_is_a_labelled_one_way_hash_of_the_room() {
        let room: RoomId = VECTOR_ROOM.parse().expect("room");
        assert_eq!(room.as_bytes(), &[7; 32]);
        let tag = lan_tag(&room);
        assert_eq!(tag.len(), B64_SHA256_LEN);
        assert_ne!(tag, VECTOR_ROOM, "the room never travels");
        let manual = Sha256::new()
            .chain_update(b"core-e2ee/v1 lan-tag")
            .chain_update([7u8; 32])
            .finalize();
        assert_eq!(tag, Base64UrlUnpadded::encode_string(&manual));
        assert_eq!(tag, VECTOR_TAG);
    }

    #[test]
    fn service_types_fit_dns_sd_and_follow_the_brand() {
        assert_eq!(service_type("acme"), "_acme-lan._tcp.local.");
        assert_eq!(service_type("Acme"), "_acme-lan._tcp.local.");
        assert_eq!(
            service_type("a-very-long-brand"),
            "_a-very-long-lan._tcp.local."
        );
        assert_eq!(service_type("x_y.z"), "_xyz-lan._tcp.local.");
        assert_eq!(service_type("--"), "_hub-lan._tcp.local.");
        for slug in [
            "acme",
            "a-very-long-brand",
            "abcdefghijklmnopq",
            "abcdefghijk-",
        ] {
            let ty = service_type(slug);
            let label = ty.trim_start_matches('_').split('.').next().expect("label");
            assert!(label.len() <= MAX_SERVICE_LABEL, "{ty}");
            assert!(!label.starts_with('-') && !label.contains("--"), "{ty}");
        }
    }

    #[test]
    fn the_production_guard_binds_and_admits_only_lan_unicast_addresses() {
        let guard = Guard::PRODUCTION;
        for ip in ["192.168.1.20", "10.0.0.2", "172.16.5.4", "fd00::2"] {
            let ip: IpAddr = ip.parse().expect("ip");
            assert!((guard.bind)(ip) && (guard.peer)(ip), "{ip}");
        }
        for ip in [
            "8.8.8.8",
            "127.0.0.1",
            "0.0.0.0",
            "169.254.1.1",
            "100.64.0.1",
            "224.0.0.251",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "2001:db8::1",
            "::ffff:192.168.1.20",
        ] {
            let ip: IpAddr = ip.parse().expect("ip");
            assert!(!(guard.bind)(ip) && !(guard.peer)(ip), "{ip}");
        }
        assert!(guard.beacon);
        for ip in lan_addresses() {
            assert!(is_lan_unicast_ip(ip));
        }
    }

    #[test]
    fn the_beacon_publishes_only_an_opaque_id_and_the_port() {
        let info = LanInfo {
            hub_id: "A".repeat(B64_SHA256_LEN),
            port: 47_480,
            service: service_type("acme"),
        };
        let txt = info.txt();
        let keys: Vec<&str> = txt.iter().map(|(key, _)| *key).collect();
        assert_eq!(keys, ["v", "id", "port"]);
        assert_eq!(txt[1].1, info.hub_id);
        assert_eq!(txt[2].1, "47480");
        let identity = LanIdentity::generate().expect("identity");
        let instance = identity.instance();
        assert_eq!(instance.len(), 12);
        assert!(instance.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(identity
            .hub_id()
            .starts_with(&Base64UrlUnpadded::encode_string(&identity.digest()[..3])));
    }

    #[tokio::test]
    async fn the_certificate_is_kept_and_its_hash_is_the_hub_id() {
        let (store, _dir) = store();
        let first = LanIdentity::load_or_create(&store).await.expect("create");
        let again = LanIdentity::load_or_create(&store).await.expect("load");
        assert_eq!(first.hub_id(), again.hub_id());
        assert_eq!(
            first.hub_id(),
            Base64UrlUnpadded::encode_string(&Sha256::digest(&again.cert))
        );
        assert!(LanIdentity::decode(&[0, 0, 0, 9, 1]).is_none());
        assert!(LanIdentity::decode(&[]).is_none());
        // A damaged record is replaced, not served.
        store
            .put_secret(TLS_SECRET, &[0, 0, 0, 1, 1, 2])
            .await
            .expect("put");
        let replaced = LanIdentity::load_or_create(&store).await.expect("replace");
        assert_ne!(replaced.hub_id(), first.hub_id());
    }

    fn store() -> (Arc<SqliteStore>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = StoreKey::from_bytes([7; 32]);
        let store = SqliteStore::open(dir.path().join("test.db"), key).expect("store");
        (Arc::new(store), dir)
    }

    /// A daemon with one device paired over QR (in memory), listening on loopback.
    struct Fixture {
        devices: Arc<DeviceService>,
        addr: SocketAddr,
        hub_id: String,
        paired: PairedDaemon,
        phone: Identity,
        listener: LanListener,
        _dir: tempfile::TempDir,
    }

    fn loopback() -> Vec<IpAddr> {
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    }

    /// Loopback stands in for the LAN; peers are checked by `peer`.
    fn test_guard(peer: fn(IpAddr) -> bool) -> Guard {
        Guard {
            bind: |ip| ip.is_loopback(),
            peer,
            addresses: loopback,
            beacon: false,
        }
    }

    async fn fixture(peer: fn(IpAddr) -> bool) -> Fixture {
        let (store, dir) = store();
        let config = PairingConfig {
            app_url: "https://app.example".to_owned(),
            relay_url: Some("ws://127.0.0.1:9".to_owned()),
        };
        let devices = Arc::new(DeviceService::load(store, config).await.expect("devices"));
        let (qr, room) = devices.issue_qr().expect("offer");
        let invite = QrInvite::parse(&qr.url, devices.now()).expect("invite");
        let (client, hello) =
            ClientHandshake::pair_qr(&invite, devices.now(), &mut OsRng).expect("fresh");
        let (server, reply) = devices
            .answer(&room, RoomPurpose::Qr, &hello)
            .expect("answer");
        let phone = Identity::generate(&mut OsRng);
        let (client, finish) = client.respond(&reply, &phone).expect("reply");
        let admission = devices
            .admit(&room, RoomPurpose::Qr, server, &finish)
            .expect("admit");
        let (_, paired) = client
            .finish(&admission.accept, devices.now())
            .expect("finish");
        let paired = paired.expect("paired");

        let api = Router::new().route("/api/v1/health", get(|| async { "ok" }));
        let identity = LanIdentity::generate().expect("identity");
        // A free port: bind, read it, release it.
        let port = {
            let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("probe");
            probe.local_addr().expect("addr").port()
        };
        let mut listener =
            LanListener::spawn(Arc::clone(&devices), api, &identity, port, test_guard(peer))
                .expect("listener");
        // It binds in its own task: a connection made before that is refused.
        timeout(Duration::from_secs(10), listener.bound.wait_for(|bound| *bound == 1))
            .await
            .expect("bound in time")
            .expect("listener runs");
        Fixture {
            devices,
            addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            hub_id: identity.hub_id(),
            paired,
            phone,
            listener,
            _dir: dir,
        }
    }

    /// The device side's pin: accepts exactly the certificate whose SHA-256 is `hub_id`, as the
    /// native shims do.
    #[derive(Debug)]
    struct Pinned(String);

    #[allow(deprecated)]
    impl ServerCertVerifier for Pinned {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            let seen = Base64UrlUnpadded::encode_string(&Sha256::digest(end_entity));
            if seen == self.0 {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General("pin".to_owned()))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let algorithms = ring::default_provider().signature_verification_algorithms;
            rustls::crypto::verify_tls12_signature(message, cert, dss, &algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            let algorithms = ring::default_provider().signature_verification_algorithms;
            rustls::crypto::verify_tls13_signature(message, cert, dss, &algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    #[allow(deprecated)]
    fn tls_client(hub_id: &str) -> TlsConnector {
        let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned(hub_id.to_owned())))
            .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    }

    async fn open(
        addr: SocketAddr,
        hub_id: &str,
        path: &str,
        origin: Option<&str>,
    ) -> Result<Client, tungstenite::Error> {
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(tungstenite::Error::Io)?;
        let name = ServerName::IpAddress(addr.ip().into());
        let tls = tls_client(hub_id)
            .connect(name, tcp)
            .await
            .map_err(tungstenite::Error::Io)?;
        let mut request = format!("wss://{addr}{path}").into_client_request()?;
        if let Some(origin) = origin {
            request
                .headers_mut()
                .insert("origin", origin.parse().expect("origin"));
        }
        let (ws, _) = client_async_with_config(request, tls, None).await?;
        Ok(ws)
    }

    async fn receive(ws: &mut Client) -> Option<Vec<u8>> {
        let next = async {
            loop {
                match ws.next().await? {
                    Ok(Message::Binary(frame)) => return Some(frame),
                    Ok(_) => {}
                    Err(_) => return None,
                }
            }
        };
        timeout(Duration::from_secs(10), next)
            .await
            .expect("silence")
    }

    /// The device's reconnect over the LAN: the same `core-e2ee` handshake as at the relay.
    async fn reconnect(fixture: &Fixture, ws: &mut Client, room: &RoomId) -> Option<Session> {
        let (handshake, hello) = ClientHandshake::reconnect(&fixture.paired, room, &mut OsRng);
        ws.send(Message::Binary(hello)).await.ok()?;
        let reply = receive(ws).await?;
        let (handshake, finish) = handshake.respond(&reply, &fixture.phone).ok()?;
        ws.send(Message::Binary(finish)).await.ok()?;
        let accept = receive(ws).await?;
        let (session, _) = handshake.finish(&accept, fixture.devices.now()).ok()?;
        Some(session)
    }

    async fn get_health(
        fixture: &Fixture,
        ws: &mut Client,
        session: &mut Session,
    ) -> (u16, Vec<u8>) {
        let now = fixture.devices.now();
        let head = RequestHead {
            method: "GET".to_owned(),
            path: "/api/v1/health".to_owned(),
            ..RequestHead::default()
        };
        let head = serde_json::to_vec(&head).expect("JSON");
        for frame in [
            Frame::new(Kind::Head, 0, &head).encode(),
            Frame::new(Kind::End, 0, &[]).encode(),
        ] {
            let sealed = session.seal(&frame, now).expect("seal");
            ws.send(Message::Binary(sealed)).await.expect("send");
        }
        let (mut status, mut body) = (0, Vec::new());
        loop {
            let frame = receive(ws).await.expect("frame");
            let Event::Data(message) = session.open(&frame).expect("open") else {
                panic!("closed early");
            };
            let Frame { kind, payload, .. } = Frame::decode(&message).expect("frame");
            match kind {
                Kind::Head => {
                    let head: ResponseHead = serde_json::from_slice(payload).expect("head");
                    status = head.status;
                }
                Kind::Body => body.extend(payload),
                Kind::End | Kind::Reset => return (status, body),
            }
        }
    }

    fn current_room(fixture: &Fixture) -> RoomId {
        fixture.paired.routing_secret.rooms(fixture.devices.now())[0]
    }

    #[tokio::test]
    async fn a_paired_device_reconnects_over_the_lan_inside_core_e2ee() {
        let fixture = fixture(|_| true).await;
        let room = current_room(&fixture);
        let path = format!("{LAN_PATH_PREFIX}{}", lan_tag(&room));
        let mut ws = open(fixture.addr, &fixture.hub_id, &path, None)
            .await
            .expect("upgrade");
        let mut session = reconnect(&fixture, &mut ws, &room).await.expect("session");
        let (status, body) = get_health(&fixture, &mut ws, &mut session).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"ok");
        // The previous hour's room works too, as at the relay.
        let previous = fixture.paired.routing_secret.rooms(fixture.devices.now())[1];
        let path = format!("{LAN_PATH_PREFIX}{}", lan_tag(&previous));
        let mut ws = open(fixture.addr, &fixture.hub_id, &path, None)
            .await
            .expect("upgrade");
        assert!(reconnect(&fixture, &mut ws, &previous).await.is_some());
        fixture.listener.shutdown().await;
    }

    #[tokio::test]
    async fn a_device_that_is_not_paired_cannot_complete_the_handshake() {
        let mut fixture = fixture(|_| true).await;
        let room = current_room(&fixture);
        // Knows the room (and so the tag) but holds another identity.
        fixture.phone = Identity::generate(&mut OsRng);
        let path = format!("{LAN_PATH_PREFIX}{}", lan_tag(&room));
        let mut ws = open(fixture.addr, &fixture.hub_id, &path, None)
            .await
            .expect("upgrade");
        assert!(reconnect(&fixture, &mut ws, &room).await.is_none());
        // A device that does not know the routing secret cannot even get the daemon's answer.
        let stranger = PairedDaemon {
            daemon_pk: fixture.paired.daemon_pk,
            routing_secret: core_e2ee::RoutingSecret::generate(&mut OsRng),
        };
        let mut ws = open(fixture.addr, &fixture.hub_id, &path, None)
            .await
            .expect("upgrade");
        let (handshake, hello) = ClientHandshake::reconnect(&stranger, &room, &mut OsRng);
        ws.send(Message::Binary(hello)).await.expect("send");
        let reply = receive(&mut ws).await.expect("reply");
        assert!(handshake.respond(&reply, &fixture.phone).is_err());
    }

    #[tokio::test]
    async fn nothing_but_an_active_devices_tag_reaches_core_e2ee() {
        let fixture = fixture(|_| true).await;
        let room = current_room(&fixture);
        let tag = lan_tag(&room);
        let refused = |result: Result<Client, tungstenite::Error>| match result {
            Err(tungstenite::Error::Http(response)) => response.status() == 404,
            _ => false,
        };
        // The room itself (as at the relay), an unknown tag, other paths, a query, a browser.
        let unknown = lan_tag(&RoomId::random(&mut OsRng));
        for path in [
            format!("{LAN_PATH_PREFIX}{room}"),
            format!("{LAN_PATH_PREFIX}{unknown}"),
            format!("/v1/room/{room}/client"),
            "/api/v1/health".to_owned(),
            "/".to_owned(),
            format!("{LAN_PATH_PREFIX}{tag}?x=1"),
            format!("{LAN_PATH_PREFIX}{tag}/"),
        ] {
            let result = open(fixture.addr, &fixture.hub_id, &path, None).await;
            assert!(refused(result), "{path}");
        }
        let path = format!("{LAN_PATH_PREFIX}{tag}");
        let browser = open(
            fixture.addr,
            &fixture.hub_id,
            &path,
            Some("https://evil.example"),
        )
        .await;
        assert!(refused(browser), "a browser page is never let in");
        // Plain HTTP on the LAN port gets no answer at all: there is no plaintext API.
        let mut tcp = TcpStream::connect(fixture.addr).await.expect("tcp");
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tcp.write_all(b"GET /api/v1/health HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .expect("write");
        let mut buf = [0u8; 64];
        let read = timeout(Duration::from_secs(10), tcp.read(&mut buf)).await;
        let text = match read {
            Ok(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
            _ => String::new(),
        };
        assert!(!text.contains("200") && !text.contains("ok"), "{text}");
    }

    #[tokio::test]
    async fn pairing_rooms_are_never_served_on_the_lan() {
        let fixture = fixture(|_| true).await;
        let (_, qr_room) = fixture.devices.issue_qr().expect("offer");
        let path = format!("{LAN_PATH_PREFIX}{}", lan_tag(&qr_room));
        let result = open(fixture.addr, &fixture.hub_id, &path, None).await;
        assert!(
            matches!(result, Err(tungstenite::Error::Http(ref r)) if r.status() == 404),
            "a QR room is not a reconnect room"
        );
    }

    #[tokio::test]
    async fn a_peer_outside_the_lan_is_dropped_before_tls() {
        // Loopback is not a LAN address: with the production peer check, 127.0.0.1 is refused.
        let fixture = fixture(Guard::PRODUCTION.peer).await;
        let room = current_room(&fixture);
        let path = format!("{LAN_PATH_PREFIX}{}", lan_tag(&room));
        let result = open(fixture.addr, &fixture.hub_id, &path, None).await;
        assert!(
            matches!(result, Err(tungstenite::Error::Io(_))),
            "TLS never starts: {:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn a_device_pins_the_certificate_so_an_impostor_hub_gets_nothing() {
        let fixture = fixture(|_| true).await;
        let room = current_room(&fixture);
        let path = format!("{LAN_PATH_PREFIX}{}", lan_tag(&room));
        let impostor = LanIdentity::generate().expect("impostor").hub_id();
        let result = open(fixture.addr, &impostor, &path, None).await;
        assert!(matches!(result, Err(tungstenite::Error::Io(_))));
        // Even a hub that passed TLS must still prove the daemon key `core-e2ee` pinned at
        // pairing: a device that expects another daemon key refuses this one's answer.
        let other = PairedDaemon {
            daemon_pk: Identity::generate(&mut OsRng).public_key(),
            routing_secret: fixture.paired.routing_secret.clone(),
        };
        let mut ws = open(fixture.addr, &fixture.hub_id, &path, None)
            .await
            .expect("upgrade");
        let (handshake, hello) = ClientHandshake::reconnect(&other, &room, &mut OsRng);
        ws.send(Message::Binary(hello)).await.expect("send");
        let reply = receive(&mut ws).await.expect("reply");
        assert!(handshake.respond(&reply, &fixture.phone).is_err());
    }

    #[tokio::test]
    async fn connections_beyond_the_limit_are_dropped_and_shutdown_ends_sessions() {
        let fixture = fixture(|_| true).await;
        let mut idle = Vec::new();
        for _ in 0..MAX_LAN_CONNECTIONS {
            idle.push(TcpStream::connect(fixture.addr).await.expect("tcp"));
        }
        // Wait until every slot is taken.
        for _ in 0..200 {
            if fixture.listener.slots.available_permits() == 0 {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        let room = current_room(&fixture);
        let path = format!("{LAN_PATH_PREFIX}{}", lan_tag(&room));
        assert!(open(fixture.addr, &fixture.hub_id, &path, None)
            .await
            .is_err());
        drop(idle);
        let mut ws = None;
        for _ in 0..100 {
            if let Ok(open) = open(fixture.addr, &fixture.hub_id, &path, None).await {
                ws = Some(open);
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
        let mut ws = ws.expect("a slot came back");
        let mut session = reconnect(&fixture, &mut ws, &room).await.expect("session");
        let Fixture { listener, .. } = fixture;
        listener.shutdown().await;
        // The session ends with the daemon's encrypted close.
        let mut closed = false;
        while let Some(frame) = receive(&mut ws).await {
            if matches!(session.open(&frame), Ok(Event::Close)) {
                closed = true;
                break;
            }
        }
        assert!(closed);
    }

    #[tokio::test]
    async fn an_upgraded_socket_that_never_says_hello_is_dropped_and_frees_its_slot() {
        let fixture = fixture(|_| true).await;
        let room = current_room(&fixture);
        let path = format!("{LAN_PATH_PREFIX}{}", lan_tag(&room));
        let mut ws = open(fixture.addr, &fixture.hub_id, &path, None)
            .await
            .expect("upgrade");
        assert_eq!(
            fixture.listener.slots.available_permits(),
            MAX_LAN_CONNECTIONS - 1
        );
        // Keeps the socket alive (pings out, pongs back to the daemon's pings) without ever
        // sending the `core-e2ee` hello.
        let started = std::time::Instant::now();
        let alive = async {
            let mut tick = tokio::time::interval(Duration::from_millis(500));
            loop {
                tokio::select! {
                    message = ws.next() => match message {
                        Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                        Some(Ok(_)) => {}
                    },
                    _ = tick.tick() => {
                        if ws.send(Message::Ping(Vec::new())).await.is_err() {
                            return;
                        }
                    }
                }
            }
        };
        // Well past the handshake bound, well short of the daemon's first ping and silence limit.
        let limit = HANDSHAKE_TIMEOUT + Duration::from_secs(8);
        assert!(
            timeout(limit, alive).await.is_ok(),
            "still connected after {limit:?}"
        );
        assert!(started.elapsed() >= HANDSHAKE_TIMEOUT - Duration::from_millis(500));
        let mut freed = false;
        for _ in 0..200 {
            if fixture.listener.slots.available_permits() == MAX_LAN_CONNECTIONS {
                freed = true;
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        assert!(freed, "the slot came back");
    }

    #[tokio::test]
    async fn a_privileged_port_is_refused() {
        let fixture = fixture(|_| true).await;
        let identity = LanIdentity::generate().expect("identity");
        for port in [0, 80, 443, MIN_LAN_PORT - 1] {
            let result = LanListener::spawn(
                Arc::clone(&fixture.devices),
                Router::new(),
                &identity,
                port,
                test_guard(|_| true),
            );
            assert!(matches!(result, Err(LanError::Port)), "{port}");
        }
    }

    #[test]
    fn ipv6_unique_local_is_lan_and_link_local_is_not() {
        assert!(is_lan_unicast_ip(IpAddr::V6(Ipv6Addr::new(
            0xfd12, 0, 0, 0, 0, 0, 0, 1
        ))));
        assert!(!is_lan_unicast_ip(IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1
        ))));
    }
}
