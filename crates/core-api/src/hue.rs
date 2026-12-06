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

use std::collections::BTreeMap;
use std::net::IpAddr;
#[cfg(test)]
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use core_connectors::{
    discover_bridges, hue_device_type, lan_guard::normalize_bridge_id, parse_lan_ip, spawn_live,
    HueBridgeClient, HueCredentials, HueEndpoint, HueError, HueLiveHandle, HuePairOutcome,
    HueSnapshot, HueTrustAnchors, DISCOVERY_WINDOW,
};
use core_store::{AuditStore, SecretVaultStore, StoreResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::time::timeout;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::{
    auth::Actor,
    connectors::{body, hue_slug_of_vault_key, hue_vault_key, slug_or, zstr},
    error::{ApiError, ApiPath},
    records::audit_event,
    simplefin_claim::valid_slug,
    to_completion, AppState,
};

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
    discovery_window: Duration,
}

impl Default for HueNet {
    fn default() -> Self {
        Self {
            anchors: HueTrustAnchors::signify(),
            #[cfg(test)]
            test_dial: None,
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
            discovery_window: Duration::from_millis(50),
        }
    }

    fn endpoint(&self, ip: IpAddr) -> Result<HueEndpoint, HueError> {
        let endpoint = HueEndpoint::lan(ip)?;
        #[cfg(test)]
        if let Some(dial) = self.test_dial {
            return Ok(endpoint.with_test_dial(dial));
        }
        Ok(endpoint)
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
                let live = spawn_live(client, None);
                let control = Arc::new(control);
                if let Some(old) = state.hue.insert(slug.to_owned(), RunningBridge { bridge_id, ip, live, control }) {
                    old.live.stop().await;
                }
            }
            Err(reason) => warn!(%slug, reason, "a paired Hue bridge is not usable; left out"),
        }
    }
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
        | HueError::InvalidResource => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "bridge_bad_answer",
            "The Hue bridge answered unexpectedly. Nothing was saved.",
        ),
    }
}

/// `GET /connectors/hue/discover`: an 800 ms mDNS scan of the LAN.
pub async fn discover(State(state): State<AppState>) -> Json<serde_json::Value> {
    let bridges = match discover_bridges(state.hue.net.discovery_window).await {
        Ok(bridges) => bridges,
        Err(err) => {
            warn!(kind = ?err.kind(), "the Hue bridge scan could not run");
            Vec::new()
        }
    };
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
        let live = spawn_live(client, initial);
        let bridge_id = credentials.bridge_id.clone();
        if let Some(old) = state.hue.insert(
            slug.clone(),
            RunningBridge { bridge_id: bridge_id.clone(), ip, live, control },
        ) {
            old.live.stop().await;
        }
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
        audit(&state, actor, "hue_disconnected", &slug, bridge_id.as_deref()).await?;
        info!(%slug, "Hue bridge disconnected");
        Ok(Json(json!({ "deleted": true, "slug": slug })))
    })
    .await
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
        let live = spawn_live(client(), Some(initial));
        let control = Arc::new(client());
        self.insert(
            slug.to_owned(),
            RunningBridge { bridge_id: TEST_BRIDGE_ID.to_owned(), ip, live, control },
        );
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
}
