//! Philips Hue bridges (Issue #25a): LAN discovery, link-button pairing into the vault, and the
//! live state of each paired bridge.
//!
//! A paired bridge is one JSON value in the encrypted `SecretVaultStore` under
//! `connector:hue:<slug>`: its bridge ID, LAN address, application key, client key and the SHA-256
//! pin of its certificate's public key. Keys live in `Zeroizing` memory and are never returned by
//! the API, logged or audited; audit events carry only `slug` and `bridge_id`.
//!
//! Every route here is for the browser on this machine only: none is part of the API paired
//! devices reach through the relay (`remote_app` answers `404`). Connections go only to private
//! LAN addresses ([`core_connectors::lan_guard`]), and only to the bridge whose certificate the
//! pairing pinned.
//!
//! Issue #25b: each running bridge also keeps a second client of its own for writes, used by the
//! in-process `hue` tools ([`crate::hue_tools`]) behind the MCP approval gate.
//!
//! Issue #29b: `POST /hue/room` is the one exception to "this machine only": the 1-tap room tile
//! of the `smart_home` card, for paired devices too (like the Spotify player controls). It only
//! switches the owner's own lights, never a smart plug, and never pairs, reads or removes keys.
//! Issue #32: it also dims and colors, and `POST /hue/light` does the same for one light of the
//! tile's drawer, under the same rules (a smart plug is refused with `403`).
//!
//! Issue #66: a bridge that DHCP moved is followed to its new LAN address. After
//! [`core_connectors::RELOCATE_AFTER_FAILURES`] unreachable attempts at the sealed address, the
//! live task runs the 800 ms mDNS scan and [`core_connectors::relocate_bridge`] tries only a bridge
//! that announced the sealed bridge ID, through the same pinned verifier (sealed CN and SPKI pin or
//! Signify chain) before any key is written. Only after TLS and a full `/clip/v2` read succeed
//! there is the new address sealed in the vault (`StoredHue.ip`); a mismatch changes nothing.

use std::collections::BTreeMap;
use std::net::IpAddr;
#[cfg(test)]
use std::net::SocketAddr;
#[cfg(test)]
use core_connectors::DiscoveredBridge;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use core_connectors::{
    discover_bridges,
    hue::{kelvin_to_mirek, parse_hue_color, HueGroup, HueLight},
    hue_device_type, lan_guard::normalize_bridge_id, parse_lan_ip, relocate_bridge,
    spawn_live_healing, HueBridgeClient, HueCredentials, HueEndpoint, HueError, HueLightCommand,
    HueLiveHandle, HuePairOutcome, HueRelocate, HueSnapshot, HueTrustAnchors, DISCOVERY_WINDOW,
};
use core_store::{AuditStore, SecretVaultStore, SqliteStore, StoreResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::time::timeout;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::{
    auth::Actor,
    connectors::{body, hue_slug_of_vault_key, hue_vault_key, slug_or, zstr},
    error::{ApiError, ApiJson, ApiPath},
    records::audit_event,
    simplefin_claim::valid_slug,
    to_completion, AppState,
};

/// Most lights one room toggle switches one by one (a room with a smart plug in it).
const MAX_ROOM_LIGHTS: usize = 64;
/// Longest room name or id a room toggle accepts.
const MAX_ROOM_CHARS: usize = 200;

/// How long one pairing attempt may take.
const PAIR_TIMEOUT: Duration = Duration::from_secs(15);
/// How long the first read of a newly paired bridge's state may take.
const HYDRATE_TIMEOUT: Duration = Duration::from_secs(10);
/// Most bridges that can be paired.
const MAX_BRIDGES: usize = 16;

/// How bridges are reached. Production uses [`HueNet::default`]: the Signify roots, port 443 and
/// an 800 ms mDNS scan.
#[derive(Debug, Clone)]
pub struct HueNet {
    anchors: HueTrustAnchors,
    #[cfg(test)]
    test_dial: Option<SocketAddr>,
    /// For tests: where single addresses connect instead of `test_dial` (Issue #66).
    #[cfg(test)]
    test_dials: BTreeMap<IpAddr, SocketAddr>,
    /// For tests: what an mDNS scan finds (Issue #66). `None`: a real scan.
    #[cfg(test)]
    test_scan: Option<Vec<DiscoveredBridge>>,
    discovery_window: Duration,
}

impl Default for HueNet {
    fn default() -> Self {
        Self {
            anchors: HueTrustAnchors::signify(),
            #[cfg(test)]
            test_dial: None,
            #[cfg(test)]
            test_dials: BTreeMap::new(),
            #[cfg(test)]
            test_scan: None,
            discovery_window: DISCOVERY_WINDOW,
        }
    }
}

impl HueNet {
    /// For tests only: trusts `anchors` instead of the Signify roots, and connects every bridge
    /// address to `dial` (a stand-in on loopback). Not compiled into production builds.
    #[cfg(test)]
    #[doc(hidden)]
    #[must_use]
    pub fn for_tests(anchors: HueTrustAnchors, dial: SocketAddr) -> Self {
        Self {
            anchors,
            test_dial: Some(dial),
            test_dials: BTreeMap::new(),
            test_scan: None,
            discovery_window: Duration::from_millis(50),
        }
    }

    /// For tests: connects `ip` to `dial` (Issue #66: an old and a new bridge address).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_test_dial_for(mut self, ip: IpAddr, dial: SocketAddr) -> Self {
        self.test_dials.insert(ip, dial);
        self
    }

    /// For tests: an mDNS scan finds `bridges` (Issue #66).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_test_scan(mut self, bridges: Vec<DiscoveredBridge>) -> Self {
        self.test_scan = Some(bridges);
        self
    }

    fn endpoint(&self, ip: IpAddr) -> Result<HueEndpoint, HueError> {
        let endpoint = HueEndpoint::lan(ip)?;
        #[cfg(test)]
        if let Some(dial) = self.test_dials.get(&ip) {
            return Ok(endpoint.with_test_dial(*dial));
        }
        #[cfg(test)]
        if let Some(dial) = self.test_dial {
            return Ok(endpoint.with_test_dial(dial));
        }
        Ok(endpoint)
    }

    /// The 800 ms mDNS scan of the LAN. A scan that cannot run finds nothing.
    async fn scan(&self) -> Vec<core_connectors::DiscoveredBridge> {
        #[cfg(test)]
        if let Some(bridges) = &self.test_scan {
            return bridges.clone();
        }
        match discover_bridges(self.discovery_window).await {
            Ok(bridges) => bridges,
            Err(err) => {
                warn!(kind = ?err.kind(), "the Hue bridge scan could not run");
                Vec::new()
            }
        }
    }
}

struct RunningBridge {
    bridge_id: String,
    ip: IpAddr,
    live: HueLiveHandle,
    /// A client of its own for writes (the live task owns the other one).
    control: Arc<HueBridgeClient>,
}

/// A running bridge as the tools and cards see it: its slug, a client for writes and its live
/// state now.
pub(crate) struct BridgeView {
    pub slug: String,
    pub control: Arc<HueBridgeClient>,
    pub snapshot: HueSnapshot,
}

/// Paired bridges and their live state tasks.
pub struct HueManager {
    net: HueNet,
    running: StdMutex<BTreeMap<String, RunningBridge>>,
    /// Orders pairing, deleting and starting.
    write: tokio::sync::Mutex<()>,
    /// The built-in `hue` tools are on the MCP host (Issue #52: they are registered whether or not
    /// a bridge is paired, so their server alone says nothing about a smart home).
    pub(crate) builtin_tools: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for HueManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HueManager")
            .field("bridges", &self.running().keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl HueManager {
    #[must_use]
    pub fn new(net: HueNet) -> Self {
        Self {
            net,
            running: StdMutex::default(),
            write: tokio::sync::Mutex::default(),
            builtin_tools: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn running(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, RunningBridge>> {
        self.running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The live snapshot of the bridge `slug`, if it runs.
    #[must_use]
    pub fn snapshot(&self, slug: &str) -> Option<HueSnapshot> {
        self.running()
            .get(slug)
            .map(|bridge| bridge.live.state().snapshot())
    }

    /// Every running bridge with its client for writes and its live state, in slug order.
    pub(crate) fn bridges(&self) -> Vec<BridgeView> {
        self.running()
            .iter()
            .map(|(slug, bridge)| BridgeView {
                slug: slug.clone(),
                control: Arc::clone(&bridge.control),
                snapshot: bridge.live.state().snapshot(),
            })
            .collect()
    }

    /// Slugs of the bridges whose live task runs.
    #[must_use]
    pub fn slugs(&self) -> Vec<String> {
        self.running().keys().cloned().collect()
    }

    /// Whether any paired bridge runs (Issue #52: the hub can serve `smart_home`).
    #[must_use]
    pub fn has_bridges(&self) -> bool {
        !self.running().is_empty()
    }

    async fn stop(&self, slug: &str) -> bool {
        let removed = self.running().remove(slug);
        match removed {
            Some(bridge) => {
                bridge.live.stop().await;
                true
            }
            None => false,
        }
    }

    fn insert(&self, slug: String, bridge: RunningBridge) -> Option<RunningBridge> {
        self.running().insert(slug, bridge)
    }

    /// Issue #66: the live task of `slug` found nothing at the sealed address several times in a
    /// row. Scans the LAN and, if the bridge of the sealed ID answers at a new LAN address through
    /// the sealed pin ([`relocate_bridge`]), seals that address in the vault, moves the write
    /// client there and answers the client for the live task. `None` changes nothing.
    async fn relocate(&self, store: &SqliteStore, slug: &str) -> Option<HueBridgeClient> {
        let key = hue_vault_key(slug);
        let sealed = read_stored(store, &key).await?;
        let credentials = sealed.credentials()?;
        let discovered = self.net.scan().await;
        let (ip, client) = relocate_bridge(
            &discovered,
            sealed.ip,
            &credentials,
            &self.net.anchors,
            |ip| self.net.endpoint(ip),
        )
        .await?;
        let control = HueBridgeClient::connected(
            self.net.endpoint(ip).ok()?,
            &credentials,
            self.net.anchors.clone(),
        )
        .ok()?;
        let _ordered = self.write.lock().await;
        // Re-read under the lock: the bridge may have been removed or paired again meanwhile.
        let mut current = read_stored(store, &key).await?;
        if current.bridge_id != sealed.bridge_id
            || current.spki_sha256 != sealed.spki_sha256
            || current.ip != sealed.ip
        {
            return None;
        }
        current.ip = ip;
        let resealed = Zeroizing::new(serde_json::to_vec(&current).ok()?);
        if let Err(err) = store.put_secret(&key, &resealed).await {
            warn!(%slug, error = %err, "the new Hue bridge address could not be saved");
            return None;
        }
        if let Some(running) = self.running().get_mut(slug) {
            running.ip = ip;
            running.control = Arc::new(control);
        }
        info!(
            %slug,
            bridge_id = %credentials.bridge_id,
            "the paired Hue bridge answered at a new LAN address; following it there"
        );
        Some(client)
    }

    /// The live task of a stored bridge, which follows it to a new LAN address (Issue #66).
    fn spawn_live(
        self: &Arc<Self>,
        store: &Arc<SqliteStore>,
        slug: &str,
        client: HueBridgeClient,
        initial: Option<HueSnapshot>,
    ) -> HueLiveHandle {
        let manager = Arc::downgrade(self);
        let store = Arc::clone(store);
        let slug = slug.to_owned();
        let relocate: HueRelocate = Arc::new(move || {
            let manager = manager.clone();
            let store = Arc::clone(&store);
            let slug = slug.clone();
            Box::pin(async move {
                let manager = manager.upgrade()?;
                manager.relocate(&store, &slug).await
            })
        });
        spawn_live_healing(client, initial, Some(relocate))
    }

    /// Stops every live task.
    pub async fn shutdown(&self) {
        let all: Vec<RunningBridge> = std::mem::take(&mut *self.running()).into_values().collect();
        for bridge in all {
            bridge.live.stop().await;
        }
    }
}

/// What the vault holds for a bridge.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredHue {
    bridge_id: String,
    ip: IpAddr,
    #[serde(with = "zstr")]
    application_key: Zeroizing<String>,
    #[serde(default, with = "zstr::opt", skip_serializing_if = "Option::is_none")]
    client_key: Option<Zeroizing<String>>,
    /// Hex SHA-256 of the certificate's `SubjectPublicKeyInfo`.
    spki_sha256: String,
}

impl std::fmt::Debug for StoredHue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredHue")
            .field("bridge_id", &self.bridge_id)
            .field("ip", &self.ip)
            .finish_non_exhaustive()
    }
}

/// The bridge sealed under `key`, if it is there and readable.
async fn read_stored(store: &SqliteStore, key: &str) -> Option<StoredHue> {
    let value = store.get_secret(key).await.ok()??;
    serde_json::from_slice(&value).ok()
}

/// The parts of [`StoredHue`] the status shows.
#[derive(Deserialize)]
struct HueMeta {
    bridge_id: String,
    ip: IpAddr,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn unhex32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(raw.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

impl StoredHue {
    fn of(credentials: &HueCredentials, ip: IpAddr) -> Self {
        Self {
            bridge_id: credentials.bridge_id.clone(),
            ip,
            application_key: credentials.application_key.clone(),
            client_key: credentials.client_key.clone(),
            spki_sha256: hex(&credentials.pinned_spki_sha256),
        }
    }

    fn credentials(&self) -> Option<HueCredentials> {
        Some(HueCredentials {
            bridge_id: normalize_bridge_id(&self.bridge_id)?,
            application_key: self.application_key.clone(),
            client_key: self.client_key.clone(),
            pinned_spki_sha256: unhex32(&self.spki_sha256)?,
        })
    }
}

/// Two clients for a stored bridge (one for its live task, one for writes), or why not.
fn stored_clients(
    net: &HueNet,
    value: &[u8],
) -> Result<(HueBridgeClient, HueBridgeClient, String, IpAddr), &'static str> {
    let stored: StoredHue = serde_json::from_slice(value).map_err(|_| "unreadable")?;
    let credentials = stored.credentials().ok_or("invalid")?;
    let endpoint = net.endpoint(stored.ip).map_err(|_| "not a LAN address")?;
    let client = || {
        HueBridgeClient::connected(endpoint, &credentials, net.anchors.clone())
            .map_err(|_| "invalid")
    };
    Ok((client()?, client()?, credentials.bridge_id.clone(), stored.ip))
}

/// Starts the live state of every bridge paired in the vault. Logs slugs and reasons, never
/// secrets; a bridge that cannot start is left out.
///
/// Also registers the in-process `hue` tools on the MCP host (Issue #25b), unless a server of
/// that id is configured already.
pub async fn start_hue_bridges(state: &AppState) -> StoreResult<()> {
    if let Err(err) = crate::hue_tools::register_hue_tools(&state.mcp, Arc::clone(&state.hue)).await {
        warn!(error = %err, "the Hue tools could not be registered");
    }
    let _ordered = state.hue.write.lock().await;
    for key in state.store.list_secret_keys().await? {
        let Some(slug) = hue_slug_of_vault_key(&key) else {
            continue;
        };
        let Some(value) = state.store.get_secret(&key).await? else {
            continue;
        };
        match stored_clients(&state.hue.net, &value) {
            Ok((client, control, bridge_id, ip)) => {
                info!(%slug, "following the paired Hue bridge");
                let live = state.hue.spawn_live(&state.store, slug, client, None);
                let control = Arc::new(control);
                if let Some(old) = state.hue.insert(slug.to_owned(), RunningBridge { bridge_id, ip, live, control }) {
                    old.live.stop().await;
                }
            }
            Err(reason) => warn!(%slug, reason, "a paired Hue bridge is not usable; left out"),
        }
    }
    state.refresh_mcp_tool_topology();
    Ok(())
}

async fn audit(state: &AppState, actor: Actor, outcome: &str, slug: &str, bridge_id: Option<&str>) -> Result<(), ApiError> {
    let event = audit_event(
        actor,
        "hue_bridge",
        outcome,
        json!({ "slug": slug, "bridge_id": bridge_id }),
    );
    state.store.append_audit_event(&event).await?;
    Ok(())
}

fn hue_error(err: HueError) -> ApiError {
    match err {
        HueError::NotLan => ApiError::invalid(
            "ip must be the bridge's private LAN address, such as 192.168.1.20",
        ),
        HueError::InvalidBridgeId => ApiError::invalid("bridge_id must be 16 hex digits"),
        HueError::Untrusted => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "bridge_untrusted",
            "The device at this address is not the expected Hue bridge. Nothing was sent or saved.",
        ),
        HueError::Unreachable | HueError::Timeout => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "bridge_unreachable",
            "The Hue bridge could not be reached. Check that it is on and on this network.",
        ),
        HueError::Unauthorized
        | HueError::BadAnswer
        | HueError::TooLarge
        | HueError::InvalidResource
        | HueError::EmptyCommand => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "bridge_bad_answer",
            "The Hue bridge answered unexpectedly. Nothing was saved.",
        ),
    }
}

/// `GET /connectors/hue/discover`: an 800 ms mDNS scan of the LAN.
pub async fn discover(State(state): State<AppState>) -> Json<serde_json::Value> {
    let bridges = state.hue.net.scan().await;
    Json(json!({ "bridges": bridges }))
}

/// `POST /connectors/hue/pair`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairRequest {
    slug: Option<String>,
    ip: String,
    bridge_id: Option<String>,
}

/// `POST /connectors/hue/pair`: one link-button pairing attempt. `202` with
/// `link_button_not_pressed` until the bridge's button was pressed (the client asks again every
/// 2 s; nothing is stored), then `200` with the bridge's room and light counts after the key and
/// certificate pin are sealed in the vault and the live state task runs.
pub async fn pair(
    State(state): State<AppState>,
    actor: Actor,
    request: Result<Json<PairRequest>, JsonRejection>,
) -> Result<Response, ApiError> {
    let request = body(request)?;
    let ip = parse_lan_ip(&request.ip).ok_or_else(|| hue_error(HueError::NotLan))?;
    let expected = match request.bridge_id.as_deref() {
        Some(raw) => Some(normalize_bridge_id(raw).ok_or_else(|| hue_error(HueError::InvalidBridgeId))?),
        None => None,
    };
    let slug = slug_or(request.slug.as_deref(), "hue")?;
    to_completion(async move {
        let _ordered = state.hue.write.lock().await;
        let key = hue_vault_key(&slug);
        if state.store.get_secret(&key).await?.is_some() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "slug_taken",
                "A Hue bridge is already connected under this name. Disconnect it first.",
            ));
        }
        let paired = paired_bridges(&state).await?;
        if paired.len() >= MAX_BRIDGES {
            return Err(ApiError::new(StatusCode::CONFLICT, "too_many", "Too many Hue bridges are connected."));
        }
        if let Some(expected_id) = expected.as_deref() {
            if paired.iter().any(|(_, meta)| meta.bridge_id == expected_id) {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "already_connected",
                    "This Hue bridge is already connected.",
                ));
            }
        }
        let net = &state.hue.net;
        let endpoint = net.endpoint(ip).map_err(hue_error)?;
        let client = HueBridgeClient::for_pairing(endpoint, expected.as_deref(), net.anchors.clone())
            .map_err(hue_error)?;
        let outcome = timeout(PAIR_TIMEOUT, client.pair(&hue_device_type()))
            .await
            .map_err(|_| hue_error(HueError::Timeout))?
            .map_err(hue_error)?;
        let credentials = match outcome {
            HuePairOutcome::LinkButtonNotPressed => {
                return Ok((
                    StatusCode::ACCEPTED,
                    Json(json!({ "status": "link_button_not_pressed" })),
                )
                    .into_response());
            }
            HuePairOutcome::Paired(credentials) => credentials,
        };
        if paired.iter().any(|(_, meta)| meta.bridge_id == credentials.bridge_id) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "already_connected",
                "This Hue bridge is already connected.",
            ));
        }
        let client = HueBridgeClient::connected(endpoint, &credentials, net.anchors.clone())
            .map_err(hue_error)?;
        let control = Arc::new(
            HueBridgeClient::connected(endpoint, &credentials, net.anchors.clone())
                .map_err(hue_error)?,
        );
        let sealed = Zeroizing::new(
            serde_json::to_vec(&StoredHue::of(&credentials, ip)).map_err(ApiError::internal)?,
        );
        state.store.put_secret(&key, &sealed).await?;
        let initial = timeout(HYDRATE_TIMEOUT, client.fetch_snapshot())
            .await
            .ok()
            .and_then(Result::ok);
        let (rooms_count, lights_count) = initial
            .as_ref()
            .map_or((0, 0), |s| (s.rooms_count(), s.lights_count()));
        let live = state.hue.spawn_live(&state.store, &slug, client, initial);
        let bridge_id = credentials.bridge_id.clone();
        if let Some(old) = state.hue.insert(
            slug.clone(),
            RunningBridge { bridge_id: bridge_id.clone(), ip, live, control },
        ) {
            old.live.stop().await;
        }
        state.refresh_mcp_tool_topology();
        audit(&state, actor, "hue_paired", &slug, Some(&bridge_id)).await?;
        info!(%slug, "Hue bridge paired");
        Ok(Json(json!({
            "status": "connected",
            "slug": slug,
            "bridge_id": bridge_id,
            "rooms_count": rooms_count,
            "lights_count": lights_count,
        }))
        .into_response())
    })
    .await
}

/// Slug and metadata of every bridge in the vault.
async fn paired_bridges(state: &AppState) -> StoreResult<Vec<(String, HueMeta)>> {
    let mut out = Vec::new();
    for key in state.store.list_secret_keys().await? {
        let Some(slug) = hue_slug_of_vault_key(&key) else {
            continue;
        };
        let Some(value) = state.store.get_secret(&key).await? else {
            continue;
        };
        if let Ok(meta) = serde_json::from_slice::<HueMeta>(&value) {
            out.push((slug.to_owned(), meta));
        }
    }
    Ok(out)
}

/// `GET /connectors/hue/status`: the paired bridges, without secrets.
pub async fn status(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let paired = paired_bridges(&state).await?;
    let running = state.hue.running();
    let bridges: Vec<_> = paired
        .into_iter()
        .map(|(slug, meta)| {
            let live = running.get(&slug);
            let snapshot = live.map(|bridge| bridge.live.state().snapshot());
            json!({
                "slug": slug,
                "bridge_id": live.map_or(meta.bridge_id, |bridge| bridge.bridge_id.clone()),
                "ip": live.map_or(meta.ip, |bridge| bridge.ip),
                "connected": live.is_some_and(|bridge| bridge.live.state().connected()),
                "rooms_count": snapshot.as_ref().map_or(0, HueSnapshot::rooms_count),
                "lights_count": snapshot.as_ref().map_or(0, HueSnapshot::lights_count),
            })
        })
        .collect();
    drop(running);
    Ok(Json(json!({ "bridges": bridges })))
}

/// `DELETE /connectors/hue/:slug`: stops the live task and wipes the bridge from the vault.
pub async fn delete(
    State(state): State<AppState>,
    actor: Actor,
    ApiPath(slug): ApiPath<String>,
) -> Result<impl IntoResponse, ApiError> {
    if !valid_slug(&slug) {
        return Err(ApiError::not_found("Hue bridge"));
    }
    to_completion(async move {
        let _ordered = state.hue.write.lock().await;
        let key = hue_vault_key(&slug);
        let bridge_id = state
            .store
            .get_secret(&key)
            .await?
            .and_then(|value| serde_json::from_slice::<HueMeta>(&value).ok())
            .map(|meta| meta.bridge_id);
        // The task stops even if the vault entry is gone already.
        let stopped = state.hue.stop(&slug).await;
        let existed = state.store.delete_secret(&key).await?;
        if !existed && !stopped {
            return Err(ApiError::not_found("Hue bridge"));
        }
        state.refresh_mcp_tool_topology();
        audit(&state, actor, "hue_disconnected", &slug, bridge_id.as_deref()).await?;
        info!(%slug, "Hue bridge disconnected");
        Ok(Json(json!({ "deleted": true, "slug": slug })))
    })
    .await
}

/// `POST /hue/room`: the room tile of the `smart_home` card (Issue #29b): 1-tap on/off, and
/// (Issue #32) its dimmer and colors.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomToggle {
    /// The room's or zone's `grouped_light` id (from the card), or its exact name.
    room: String,
    /// Omitted with a brightness or color: switches on.
    on: Option<bool>,
    /// 1–100, not used when switching off.
    brightness: Option<u8>,
    /// A color name (`purple`, `warm white`) or `#rrggbb`.
    color: Option<String>,
    /// A white temperature, 2000–6500 K.
    color_temp_k: Option<u16>,
}

/// `POST /hue/light`: one light's row in the tile's drawer (Issue #32).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LightControl {
    /// The light's id (from the card), or its exact name.
    light: String,
    on: Option<bool>,
    brightness: Option<u8>,
    color: Option<String>,
    color_temp_k: Option<u16>,
}

/// A validated light or room write (Issue #32): the bridge command, whose `on` is always set.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct LightRequest {
    pub command: HueLightCommand,
    /// Whether the write switches on (`on` given, or implied by a brightness or color).
    pub on: bool,
}

impl LightRequest {
    /// The brightness actually sent: none when switching off.
    pub(crate) fn sent_brightness(&self) -> Option<u8> {
        self.command.brightness.filter(|_| self.on)
    }
}

/// Validates what a caller asked for. At least one of `on`, `brightness`, `color` and
/// `color_temp_k`; a brightness or color without `on` switches on ("make the office purple");
/// `color` and `color_temp_k` are exclusive. The message says what was wrong.
pub(crate) fn light_request(
    on: Option<bool>,
    brightness: Option<u8>,
    color: Option<&str>,
    color_temp_k: Option<u16>,
) -> Result<LightRequest, String> {
    if on.is_none() && brightness.is_none() && color.is_none() && color_temp_k.is_none() {
        return Err("Say on or off, a brightness, a color or a white temperature.".to_owned());
    }
    if brightness.is_some_and(|pct| !(1..=100).contains(&pct)) {
        return Err("brightness must be a whole percentage from 1 to 100.".to_owned());
    }
    let color = match (color, color_temp_k) {
        (Some(_), Some(_)) => {
            return Err("Give either a color or a white temperature (color_temp_k), not both.".to_owned())
        }
        (Some(raw), None) => Some(parse_hue_color(raw).ok_or_else(|| {
            "color must be a color name such as purple or warm white, or a #rrggbb code.".to_owned()
        })?),
        (None, Some(kelvin)) => Some(
            kelvin_to_mirek(kelvin)
                .ok_or_else(|| "color_temp_k must be from 2000 to 6500 kelvin.".to_owned())?,
        ),
        (None, None) => None,
    };
    let on = on.unwrap_or(true);
    Ok(LightRequest {
        command: HueLightCommand { on: Some(on), brightness, color },
        on,
    })
}

/// Why a room write did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoomWriteError {
    /// No light to switch (only plugs, or no `grouped_light`).
    NoLights,
    Hue(HueError),
}

/// Writes `command` to every light of `group`. A smart plug is never switched with a room (it may
/// power a heater): a room with one in it is written light by light, leaving the plug alone, each
/// light without a color it cannot show; else the room's `grouped_light` takes it all at once.
/// Shared by the tile (`POST /hue/room`) and the chat tool `hue__set_room_light` (Issue #32).
pub(crate) async fn write_room(
    view: &BridgeView,
    group: &HueGroup,
    command: &HueLightCommand,
) -> Result<(), RoomWriteError> {
    let members = view.snapshot.lights_in(&group.id);
    if members.iter().any(|light| light.is_plug()) {
        let lights: Vec<&HueLight> = members
            .into_iter()
            .filter(|light| !light.is_plug())
            .take(MAX_ROOM_LIGHTS)
            .collect();
        if lights.is_empty() {
            return Err(RoomWriteError::NoLights);
        }
        for light in lights {
            view.control
                .set_light(&light.id, &command.for_light(light))
                .await
                .map_err(RoomWriteError::Hue)?;
        }
        Ok(())
    } else {
        let grouped_light = group.grouped_light.as_deref().ok_or(RoomWriteError::NoLights)?;
        view.control
            .set_grouped_light(grouped_light, command)
            .await
            .map_err(RoomWriteError::Hue)
    }
}

/// The one room or zone `wanted` names across the running bridges: its `grouped_light` id first,
/// else its exact name (case and spacing ignored). No partial matches: a tap is never a guess.
fn find_room<'a>(
    bridges: &'a [BridgeView],
    wanted: &str,
) -> Result<(&'a BridgeView, &'a HueGroup), ApiError> {
    let groups = || {
        bridges.iter().flat_map(|view| {
            view.snapshot
                .rooms
                .values()
                .chain(view.snapshot.zones.values())
                .map(move |group| (view, group))
        })
    };
    if let Some(found) = groups().find(|(_, g)| g.grouped_light.as_deref() == Some(wanted)) {
        return Ok(found);
    }
    let wanted = name_key(wanted);
    let mut named = groups().filter(|(_, g)| name_key(&g.name) == wanted);
    match (named.next(), named.next()) {
        (Some(one), None) => Ok(one),
        (Some(_), Some(_)) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "room_ambiguous",
            "More than one Hue room has this name.",
        )),
        (None, _) => Err(ApiError::not_found("Hue room")),
    }
}

/// The one light `wanted` names: its id first, else its exact name (case and spacing ignored).
fn find_light<'a>(
    bridges: &'a [BridgeView],
    wanted: &str,
) -> Result<(&'a BridgeView, &'a HueLight), ApiError> {
    let lights = || {
        bridges
            .iter()
            .flat_map(|view| view.snapshot.lights.values().map(move |light| (view, light)))
    };
    if let Some(found) = lights().find(|(_, light)| light.id == wanted) {
        return Ok(found);
    }
    let wanted = name_key(wanted);
    let mut named = lights().filter(|(_, light)| name_key(&light.name) == wanted);
    match (named.next(), named.next()) {
        (Some(one), None) => Ok(one),
        (Some(_), Some(_)) => Err(ApiError::new(
            StatusCode::CONFLICT,
            "light_ambiguous",
            "More than one Hue light has this name.",
        )),
        (None, _) => Err(ApiError::not_found("Hue light")),
    }
}

fn name_key(name: &str) -> String {
    name.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// The name or id a tile sent, trimmed and bounded.
fn target(raw: &str, what: &str) -> Result<String, ApiError> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().count() > MAX_ROOM_CHARS {
        return Err(ApiError::invalid(format!("{what} must name a Hue {what}")));
    }
    Ok(raw.to_owned())
}

/// `POST /hue/room`: switches, dims or colors every light of one room or zone ([`write_room`]:
/// never a smart plug).
///
/// Without a running bridge it is a `200` no-op with `ok: false`, like the Spotify controls.
pub async fn toggle_room(
    State(state): State<AppState>,
    ApiJson(request): ApiJson<RoomToggle>,
) -> Result<impl IntoResponse, ApiError> {
    let room = target(&request.room, "room")?;
    let wanted = light_request(
        request.on,
        request.brightness,
        request.color.as_deref(),
        request.color_temp_k,
    )
    .map_err(ApiError::invalid)?;
    let bridges = state.hue.bridges();
    if bridges.is_empty() {
        return Ok(Json(json!({
            "ok": false, "connected": false, "on": wanted.on, "brightness": null
        })));
    }
    let (view, group) = find_room(&bridges, &room)?;
    write_room(view, group, &wanted.command)
        .await
        .map_err(|err| match err {
            RoomWriteError::NoLights => ApiError::new(
                StatusCode::CONFLICT,
                "room_has_no_lights",
                "This Hue room has no lights to switch.",
            ),
            RoomWriteError::Hue(err) => hue_error(err),
        })?;
    Ok(Json(json!({
        "ok": true, "connected": true, "on": wanted.on, "brightness": wanted.sent_brightness()
    })))
}

/// `POST /hue/light`: switches, dims or colors one light (Issue #32). A smart plug is refused
/// (`403`): plugs are only switched from chat, after a 1-tap approval. A color the light cannot
/// show is refused (`422`) before anything is sent.
///
/// Without a running bridge it is a `200` no-op with `ok: false`, like `POST /hue/room`.
pub async fn control_light(
    State(state): State<AppState>,
    ApiJson(request): ApiJson<LightControl>,
) -> Result<impl IntoResponse, ApiError> {
    let wanted_light = target(&request.light, "light")?;
    let wanted = light_request(
        request.on,
        request.brightness,
        request.color.as_deref(),
        request.color_temp_k,
    )
    .map_err(ApiError::invalid)?;
    let bridges = state.hue.bridges();
    if bridges.is_empty() {
        return Ok(Json(json!({
            "ok": false, "connected": false, "on": wanted.on, "brightness": null
        })));
    }
    let (view, light) = find_light(&bridges, &wanted_light)?;
    if light.is_plug() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "smart_plug",
            "Smart plugs are not switched from a light control. Ask in chat; it asks you to approve.",
        ));
    }
    if !wanted.command.color_fits(light) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "color_unsupported",
            "This Hue light cannot show that color.",
        ));
    }
    view.control
        .set_light(&light.id, &wanted.command)
        .await
        .map_err(hue_error)?;
    Ok(Json(json!({
        "ok": true, "connected": true, "on": wanted.on, "brightness": wanted.sent_brightness()
    })))
}

#[cfg(test)]
impl HueManager {
    /// For tests: follows the stand-in bridge at `net`'s test address (presenting
    /// `TestCert::SelfSigned`) as `slug`, hydrated, without the vault.
    pub(crate) async fn start_test_bridge(&self, slug: &str) {
        use core_connectors::hue::test_bridge::{self_signed_pin, TEST_APPLICATION_KEY, TEST_BRIDGE_ID};
        let credentials = HueCredentials {
            bridge_id: TEST_BRIDGE_ID.to_owned(),
            application_key: Zeroizing::new(TEST_APPLICATION_KEY.to_owned()),
            client_key: None,
            pinned_spki_sha256: self_signed_pin(),
        };
        let ip: IpAddr = "192.168.1.50".parse().expect("ip");
        let endpoint = self.net.endpoint(ip).expect("endpoint");
        let client = || HueBridgeClient::connected(endpoint, &credentials, self.net.anchors.clone()).expect("client");
        let initial = client().fetch_snapshot().await.expect("snapshot");
        let live = core_connectors::spawn_live(client(), Some(initial));
        let control = Arc::new(client());
        self.insert(
            slug.to_owned(),
            RunningBridge { bridge_id: TEST_BRIDGE_ID.to_owned(), ip, live, control },
        );
    }

    /// For tests: renames the stand-in's living room to `name` through its live event stream and
    /// waits until the snapshot shows it (Issue #59: the live setup's room "Office").
    pub(crate) async fn rename_test_living_room(
        &self,
        bridge: &core_connectors::hue::test_bridge::TestBridge,
        name: &str,
    ) {
        use core_connectors::hue::test_bridge::LIVING_ROOM;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while bridge.open_streams() == 0 {
            assert!(std::time::Instant::now() < deadline, "the event stream never opened");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        bridge.push_event(&serde_json::json!([{ "type": "update", "data": [
            { "id": LIVING_ROOM, "type": "room", "metadata": { "name": name } }
        ] }]));
        while !self
            .bridges()
            .iter()
            .any(|b| b.snapshot.rooms.values().any(|room| room.name == name))
        {
            assert!(std::time::Instant::now() < deadline, "the rename never arrived");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_bridges_round_trip_and_never_print_keys() {
        let credentials = HueCredentials {
            bridge_id: "001788fffe000001".to_owned(),
            application_key: Zeroizing::new("app-key-secret".to_owned()),
            client_key: Some(Zeroizing::new("ABCDEF0123".to_owned())),
            pinned_spki_sha256: [7; 32],
        };
        let stored = StoredHue::of(&credentials, "192.168.1.50".parse().expect("ip"));
        let printed = format!("{stored:?}");
        assert!(!printed.contains("app-key-secret") && !printed.contains("ABCDEF0123"), "{printed}");
        let bytes = serde_json::to_vec(&stored).expect("json");
        let back: StoredHue = serde_json::from_slice(&bytes).expect("parse");
        let again = back.credentials().expect("valid");
        assert_eq!(again.pinned_spki_sha256, [7; 32]);
        assert_eq!(again.application_key.as_str(), "app-key-secret");
        assert_eq!(unhex32("zz"), None);
        assert_eq!(unhex32(&"g".repeat(64)), None);
    }

    mod room_toggle {
        use axum::{
            body::{to_bytes, Body},
            http::{header, Method, Request, StatusCode},
            Router,
        };
        use core_connectors::hue::test_bridge::{
            test_anchors, TestBridge, TestCert, COFFEE_PLUG, DESK_LAMP, LIVING_ROOM_LIGHTS, SOFA_LAMP,
            UPSTAIRS_LIGHTS,
        };
        use core_connectors::hue::{hex_to_xy, parse_hue_color, HueColor};
        use core_router::{ModelRouter, RouterConfig};
        use core_store::{SqliteStore, StoreKey};
        use core_types::PrivacyPolicy;
        use serde_json::{json, Value};
        use tower::ServiceExt;

        use crate::{AccessPolicy, AppState, DeviceService, HueNet, PairingConfig};

        const TOKEN: &str = "0123456789abcdef0123456789abcdef";
        const ROOM: &str = "/api/v1/hue/room";
        const LIGHT: &str = "/api/v1/hue/light";

        /// `xy` as sent: four decimals.
        fn xy4(v: f64) -> f64 {
            (v * 10_000.0).round() / 10_000.0
        }

        async fn state(net: HueNet) -> AppState {
            let store = std::sync::Arc::new(
                SqliteStore::open_in_memory(StoreKey::from_bytes([4; 32])).expect("store"),
            );
            let router = ModelRouter::new(
                RouterConfig::default(),
                PrivacyPolicy::default(),
                std::sync::Arc::clone(&store) as _,
                std::sync::Arc::clone(&store) as _,
            )
            .expect("router");
            let pairing = PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
            let devices = DeviceService::load(std::sync::Arc::clone(&store), pairing)
                .await
                .expect("devices");
            let access = AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
            AppState::new(store, std::sync::Arc::new(router), std::sync::Arc::new(devices), access)
                .with_hue_net(net)
        }

        async fn post(app: &Router, body: &str) -> (StatusCode, Value) {
            post_to(app, ROOM, body).await
        }

        async fn post_to(app: &Router, uri: &str, body: &str) -> (StatusCode, Value) {
            let request = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::HOST, "127.0.0.1:8420")
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_owned()))
                .expect("request");
            let response = app.clone().oneshot(request).await.expect("response");
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1 << 20).await.expect("body");
            (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
        }

        /// Without a bridge the tile is a quiet `200` no-op with `ok: false`, on this machine and
        /// for paired devices alike.
        #[tokio::test]
        async fn without_a_bridge_it_is_a_quiet_no_op() {
            let state = state(HueNet::default()).await;
            for app in [crate::app(state.clone()), crate::remote_app(state.clone())] {
                let (status, body) = post(&app, r#"{"room":"Office","on":true}"#).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body, json!({ "ok": false, "connected": false, "on": true, "brightness": null }));
                // Issue #32: the light route and a color alone behave the same.
                let (status, body) = post_to(&app, LIGHT, r#"{"light":"Desk lamp","color":"purple"}"#).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                assert_eq!(body, json!({ "ok": false, "connected": false, "on": true, "brightness": null }));
            }
        }

        /// Bad input is refused before anything is sent: unknown fields, empty or overlong names,
        /// brightness outside 1–100.
        #[tokio::test]
        async fn bad_input_is_refused_and_sends_nothing() {
            let bridge = TestBridge::start(TestCert::SelfSigned).await;
            let state = state(HueNet::for_tests(test_anchors(), bridge.addr)).await;
            state.hue.start_test_bridge("hue").await;
            let app = crate::app(state.clone());
            let overlong = format!(r#"{{"room":"{}","on":true}}"#, "x".repeat(201));
            for body in [
                r#"{"room":"Upstairs","on":true,"plug":"Coffee machine"}"#,
                r#"{"room":"   ","on":true}"#,
                r#"{"room":"Upstairs"}"#,
                r#"{"room":"Upstairs","on":true,"brightness":0}"#,
                r#"{"room":"Upstairs","on":true,"brightness":101}"#,
                r#"{"room":"Upstairs","on":true,"brightness":300}"#,
                overlong.as_str(),
                // Issue #32: colors are validated too.
                r#"{"room":"Upstairs","color":"ultraviolet"}"#,
                r#"{"room":"Upstairs","color":"rgb(255,0,0)"}"#,
                r#"{"room":"Upstairs","color_temp_k":1500}"#,
                r#"{"room":"Upstairs","color_temp_k":7000}"#,
                r#"{"room":"Upstairs","color":"red","color_temp_k":3000}"#,
                r#"{"room":"Upstairs","color":"red","hue":10}"#,
            ] {
                let (status, answer) = post(&app, body).await;
                assert!(
                    matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY),
                    "{body}: {status} {answer}"
                );
            }
            // An unknown room, a partial name or an unknown id is a 404: a tap is never a guess.
            for room in ["Garage", "Up", "00000000-0000-4000-8000-000000000000"] {
                let (status, answer) = post(&app, &format!(r#"{{"room":"{room}","on":true}}"#)).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{room}: {answer}");
            }
            // The light route refuses the same way.
            for body in [
                r#"{"light":"Desk lamp","on":true,"room":"Upstairs"}"#,
                r#"{"light":"  ","on":true}"#,
                r#"{"light":"Desk lamp"}"#,
                r#"{"light":"Desk lamp","brightness":0}"#,
                r##"{"light":"Desk lamp","color":"#12345"}"##,
                r#"{"light":"Desk lamp","color_temp_k":9000}"#,
            ] {
                let (status, answer) = post_to(&app, LIGHT, body).await;
                assert!(
                    matches!(status, StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY),
                    "{body}: {status} {answer}"
                );
            }
            for light in ["Desk", "Garage lamp", "00000000-0000-4000-8000-000000000000"] {
                let (status, answer) = post_to(&app, LIGHT, &format!(r#"{{"light":"{light}","on":true}}"#)).await;
                assert_eq!(status, StatusCode::NOT_FOUND, "{light}: {answer}");
            }
            assert!(bridge.writes().is_empty(), "{:?}", bridge.writes());
            state.hue.shutdown().await;
        }

        /// Issue #32: a room tile dims and colors; a brightness or color alone switches on; the
        /// living room (which holds the coffee plug) gets each lamp's write, never the plug's.
        #[tokio::test]
        async fn rooms_dim_and_color_but_never_a_plug() {
            let bridge = TestBridge::start(TestCert::SelfSigned).await;
            let state = state(HueNet::for_tests(test_anchors(), bridge.addr)).await;
            state.hue.start_test_bridge("hue").await;
            let remote = crate::remote_app(state.clone());

            let (status, body) = post(&remote, &format!(r#"{{"room":"{UPSTAIRS_LIGHTS}","brightness":55}}"#)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, json!({ "ok": true, "connected": true, "on": true, "brightness": 55 }));
            let (status, body) = post(&remote, r#"{"room":"Upstairs","color_temp_k":6500}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let (status, body) = post(&remote, &format!(r#"{{"room":"{LIVING_ROOM_LIGHTS}","color":"Purple"}}"#)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let Some(HueColor::Xy { x, y }) = parse_hue_color("purple") else { panic!("purple") };
            assert_eq!(
                bridge.writes(),
                [
                    (
                        format!("/clip/v2/resource/grouped_light/{UPSTAIRS_LIGHTS}"),
                        json!({ "on": { "on": true }, "dimming": { "brightness": 55.0 } })
                    ),
                    (
                        format!("/clip/v2/resource/grouped_light/{UPSTAIRS_LIGHTS}"),
                        json!({ "on": { "on": true }, "color_temperature": { "mirek": 153 } })
                    ),
                    (
                        format!("/clip/v2/resource/light/{SOFA_LAMP}"),
                        json!({ "on": { "on": true }, "color": { "xy": { "x": xy4(x), "y": xy4(y) } } })
                    ),
                ]
            );
            assert!(bridge.writes().iter().all(|(path, _)| !path.contains(COFFEE_PLUG)));
            state.hue.shutdown().await;
        }

        /// Issue #32: `POST /hue/light` switches, dims and colors one lamp, locally and remotely,
        /// by id or exact name; a smart plug is refused with `403` (by id and by name) and a color
        /// the lamp cannot show with `422`, both before anything is sent. Fails without the plug
        /// check in `control_light` (the coffee machine would be switched).
        #[tokio::test]
        async fn single_lights_switch_dim_and_color_but_never_a_plug() {
            let bridge = TestBridge::start(TestCert::SelfSigned).await;
            let state = state(HueNet::for_tests(test_anchors(), bridge.addr)).await;
            state.hue.start_test_bridge("hue").await;
            let local = crate::app(state.clone());
            let remote = crate::remote_app(state.clone());

            for (app, body) in [
                (&remote, format!(r#"{{"light":"{COFFEE_PLUG}","on":true}}"#)),
                (&local, r#"{"light":"coffee  MACHINE","on":false}"#.to_owned()),
                (&local, r#"{"light":"Coffee machine","brightness":40}"#.to_owned()),
            ] {
                let (status, answer) = post_to(app, LIGHT, &body).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{body}: {answer}");
                assert_eq!(answer["error"]["code"], "smart_plug", "{answer}");
            }
            // The desk lamp is white only.
            let (status, answer) = post_to(&local, LIGHT, r##"{"light":"Desk lamp","color":"#ff0000"}"##).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
            assert!(bridge.writes().is_empty(), "{:?}", bridge.writes());

            let (status, body) =
                post_to(&remote, LIGHT, &format!(r##"{{"light":"{SOFA_LAMP}","color":"#00ff00","brightness":70}}"##)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, json!({ "ok": true, "connected": true, "on": true, "brightness": 70 }));
            let (status, body) =
                post_to(&local, LIGHT, r#"{"light":" desk lamp ","color_temp_k":2700}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let (status, body) =
                post_to(&local, LIGHT, &format!(r#"{{"light":"{DESK_LAMP}","on":false,"brightness":10}}"#)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, json!({ "ok": true, "connected": true, "on": false, "brightness": null }));
            let (gx, gy) = hex_to_xy("#00ff00").expect("green");
            assert_eq!(
                bridge.writes(),
                [
                    (
                        format!("/clip/v2/resource/light/{SOFA_LAMP}"),
                        json!({ "on": { "on": true }, "dimming": { "brightness": 70.0 }, "color": { "xy": { "x": xy4(gx), "y": xy4(gy) } } })
                    ),
                    (
                        format!("/clip/v2/resource/light/{DESK_LAMP}"),
                        json!({ "on": { "on": true }, "color_temperature": { "mirek": 370 } })
                    ),
                    (format!("/clip/v2/resource/light/{DESK_LAMP}"), json!({ "on": { "on": false } })),
                ]
            );
            state.hue.shutdown().await;
        }

        /// Local and remote both switch a room: by its grouped-light id or its exact name. A room
        /// with a smart plug in it is switched light by light and the plug is never written.
        /// Fails without the plug check (the grouped light would switch the coffee machine).
        #[tokio::test]
        async fn rooms_switch_locally_and_remotely_but_never_a_plug() {
            let bridge = TestBridge::start(TestCert::SelfSigned).await;
            let state = state(HueNet::for_tests(test_anchors(), bridge.addr)).await;
            state.hue.start_test_bridge("hue").await;
            let local = crate::app(state.clone());
            let remote = crate::remote_app(state.clone());

            let (status, body) =
                post(&remote, &format!(r#"{{"room":"{UPSTAIRS_LIGHTS}","on":true,"brightness":40}}"#)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, json!({ "ok": true, "connected": true, "on": true, "brightness": 40 }));
            let (status, body) = post(&local, r#"{"room":"  upstairs ","on":false,"brightness":40}"#).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, json!({ "ok": true, "connected": true, "on": false, "brightness": null }));

            // The living room holds the sofa lamp and the coffee plug.
            let (status, body) =
                post(&local, &format!(r#"{{"room":"{LIVING_ROOM_LIGHTS}","on":false}}"#)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(
                bridge.writes(),
                [
                    (
                        format!("/clip/v2/resource/grouped_light/{UPSTAIRS_LIGHTS}"),
                        json!({ "on": { "on": true }, "dimming": { "brightness": 40.0 } })
                    ),
                    (
                        format!("/clip/v2/resource/grouped_light/{UPSTAIRS_LIGHTS}"),
                        json!({ "on": { "on": false } })
                    ),
                    (format!("/clip/v2/resource/light/{SOFA_LAMP}"), json!({ "on": { "on": false } })),
                ]
            );
            assert!(
                bridge.writes().iter().all(|(path, _)| !path.contains(LIVING_ROOM_LIGHTS)
                    && !path.contains(core_connectors::hue::test_bridge::COFFEE_PLUG)),
                "{:?}",
                bridge.writes()
            );
            state.hue.shutdown().await;
        }
    }

    /// Issue #66: a paired bridge that DHCP moved is followed to its new LAN address, and only
    /// through the sealed ID and pin.
    mod dhcp_heal {
        use std::net::{IpAddr, SocketAddr};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        use core_connectors::hue::test_bridge::{
            self_signed_pin, test_anchors, TestBridge, TestCert, TEST_APPLICATION_KEY, TEST_BRIDGE_ID,
        };
        use core_connectors::DiscoveredBridge;
        use core_router::{ModelRouter, RouterConfig};
        use core_store::{SecretVaultStore, SqliteStore, StoreKey};
        use core_types::PrivacyPolicy;
        use zeroize::Zeroizing;

        use crate::connectors::hue_vault_key;
        use crate::{AccessPolicy, AppState, DeviceService, HueNet, PairingConfig};

        use super::super::{read_stored, start_hue_bridges, HueCredentials, StoredHue};

        const TOKEN: &str = "0123456789abcdef0123456789abcdef";

        fn old_ip() -> IpAddr {
            "192.168.1.50".parse().expect("ip")
        }

        fn new_ip() -> IpAddr {
            "192.168.1.77".parse().expect("ip")
        }

        /// A loopback port that accepts and at once closes every connection: the old address.
        async fn dead_address() -> SocketAddr {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    drop(socket);
                }
            });
            addr
        }

        /// A hub whose vault holds the test bridge sealed at [`old_ip`] (where nothing answers),
        /// whose scan finds `TEST_BRIDGE_ID` at [`new_ip`], which connects to `there`.
        async fn moved_hub(there: SocketAddr) -> AppState {
            let dead = dead_address().await;
            let net = HueNet::for_tests(test_anchors(), dead)
                .with_test_dial_for(old_ip(), dead)
                .with_test_dial_for(new_ip(), there)
                .with_test_scan(vec![DiscoveredBridge {
                    bridge_id: TEST_BRIDGE_ID.to_owned(),
                    ip: new_ip(),
                    model_id: Some("BSB002".to_owned()),
                }]);
            let store = Arc::new(SqliteStore::open_in_memory(StoreKey::from_bytes([66; 32])).expect("store"));
            let router = ModelRouter::new(
                RouterConfig::default(),
                PrivacyPolicy::default(),
                Arc::clone(&store) as _,
                Arc::clone(&store) as _,
            )
            .expect("router");
            let pairing = PairingConfig { app_url: "https://app.example".to_owned(), relay_url: None };
            let devices = DeviceService::load(Arc::clone(&store), pairing).await.expect("devices");
            let access = AccessPolicy::new(TOKEN, "127.0.0.1:8420".parse().expect("address")).expect("policy");
            let credentials = HueCredentials {
                bridge_id: TEST_BRIDGE_ID.to_owned(),
                application_key: Zeroizing::new(TEST_APPLICATION_KEY.to_owned()),
                client_key: None,
                pinned_spki_sha256: self_signed_pin(),
            };
            let sealed = serde_json::to_vec(&StoredHue::of(&credentials, old_ip())).expect("json");
            store.put_secret(&hue_vault_key("hue"), &sealed).await.expect("seal");
            AppState::new(store, Arc::new(router), Arc::new(devices), access).with_hue_net(net)
        }

        async fn sealed_ip(state: &AppState) -> IpAddr {
            read_stored(&state.store, &hue_vault_key("hue")).await.expect("stored").ip
        }

        async fn wait_until(mut done: impl FnMut() -> bool) {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !done() {
                assert!(Instant::now() < deadline, "timed out");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        /// After three unreachable attempts at the sealed address, the bridge that announces the
        /// sealed ID at a new LAN address and presents the sealed pin is followed there: its live
        /// state streams, writes go there, and the new address is sealed in the vault (keys and pin
        /// unchanged). Fails without the fix: the live task retried the old address forever.
        #[tokio::test]
        async fn a_bridge_that_dhcp_moved_is_followed_and_its_new_address_sealed() {
            let bridge = TestBridge::start(TestCert::SelfSigned).await;
            let state = moved_hub(bridge.addr).await;
            start_hue_bridges(&state).await.expect("start");
            wait_until(|| bridge.open_streams() == 1).await;
            // The vault is written before the live task gets the new client.
            assert_eq!(sealed_ip(&state).await, new_ip());
            let stored = read_stored(&state.store, &hue_vault_key("hue")).await.expect("stored");
            let credentials = stored.credentials().expect("valid");
            assert_eq!(credentials.bridge_id, TEST_BRIDGE_ID);
            assert_eq!(credentials.pinned_spki_sha256, self_signed_pin());
            assert_eq!(credentials.application_key.as_str(), TEST_APPLICATION_KEY);
            let views = state.hue.bridges();
            assert_eq!(views.len(), 1);
            assert_eq!(views[0].control.endpoint().ip(), new_ip());
            assert_eq!(state.hue.running().get("hue").map(|b| b.ip), Some(new_ip()));
            state.hue.shutdown().await;
        }

        /// An impostor that announces the sealed ID at the new address but presents another
        /// certificate is refused in the handshake: it never receives a byte (so never the
        /// `hue-application-key`), and the vault keeps the old address.
        #[tokio::test]
        async fn an_impostor_at_the_new_address_changes_nothing_and_never_sees_the_key() {
            let impostor = TestBridge::start(TestCert::WrongCn).await;
            let state = moved_hub(impostor.addr).await;
            start_hue_bridges(&state).await.expect("start");
            wait_until(|| impostor.handshakes_failed() >= 1).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(impostor.received().is_empty(), "{} bytes sent", impostor.received().len());
            assert_eq!(impostor.handshakes_ok(), 0);
            assert_eq!(sealed_ip(&state).await, old_ip());
            assert_eq!(state.hue.running().get("hue").map(|b| b.ip), Some(old_ip()));
            state.hue.shutdown().await;
        }
    }
}
