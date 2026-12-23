//! Satellite configuration, its vault payload, discovery filtering and IP heal.
//!
//! A satellite is identified by its MAC, which is trusted only when the device reports it inside
//! an authenticated Noise session (`DeviceInfoResponse.mac_address`). mDNS answers and the server
//! hello are unauthenticated hints: they can suggest a new address, never prove one.

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use core_connectors::lan_guard::is_lan_unicast_ip;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use tokio::io::{AsyncRead, AsyncWrite};

use crate::client::{SatelliteClient, MIN_PORT};
use crate::error::{SatelliteError, SatelliteResult};
use crate::psk::SatellitePsk;

/// The mDNS service ESPHome devices announce.
pub const ESPHOME_SERVICE_TYPE: &str = "_esphomelib._tcp.local.";
/// Vault key prefix of a satellite's sealed configuration.
pub const VAULT_PREFIX: &str = "satellite:esphome:";
/// The same prefix under the name the daemon's satellite store uses (Issue #92).
pub const VAULT_KEY_PREFIX: &str = VAULT_PREFIX;
/// Longest satellite id (a slug).
pub const MAX_ID_LEN: usize = 64;
/// Longest display name.
pub const MAX_LABEL_LEN: usize = 128;
/// Longest room (Issue #92). The room is a trusted hint the daemon puts into a spoken command
/// ("turn off the lights" -> "turn off the kitchen lights"), so it is short and plain text.
pub const MAX_ROOM_LEN: usize = 64;
/// Longest per-room Spotify Connect device id or speaker name (Issue #116).
pub const MAX_SPOTIFY_DEVICE_LEN: usize = 128;
/// Version of [`SatelliteConfig::to_vault_bytes`]'s payload.
const VAULT_VERSION: u32 = 1;
/// Most addresses kept per discovered device.
const MAX_ADDRESSES: usize = 8;
/// Most addresses one [`heal_address`] dials. mDNS answers are unauthenticated, so without a cap
/// a spoofer announcing 64 devices × 8 addresses with our MAC would make one heal probe 512
/// attacker-chosen LAN endpoints in sequence.
pub const MAX_HEAL_CANDIDATES: usize = 8;
/// Bound on a whole [`heal_address`] (every dial, handshake and identity check together).
pub const HEAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Normalizes a MAC to 12 lowercase hex digits, accepting `AA:BB:..`, `aa-bb-..` and `aabb..`.
#[must_use]
pub fn normalize_mac(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.len() > 17 {
        return None;
    }
    let hex: String = raw
        .chars()
        .filter(|c| *c != ':' && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    (hex.len() == 12 && hex.chars().all(|c| c.is_ascii_hexdigit())).then_some(hex)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn valid_label(label: &str) -> bool {
    label.len() <= MAX_LABEL_LEN && !label.chars().any(char::is_control)
}

/// Whether `room` may be stored as a satellite's room: non-empty, at most [`MAX_ROOM_LEN`]
/// characters, not only whitespace, and free of control characters and angle brackets (it is
/// injected into commands and must never carry markup).
#[must_use]
pub fn valid_room(room: &str) -> bool {
    !room.trim().is_empty()
        && room.chars().count() <= MAX_ROOM_LEN
        && !room
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>'))
}

/// Whether `device` may be stored as a satellite's preferred Spotify device ID / speaker name.
#[must_use]
pub fn valid_spotify_device(device: &str) -> bool {
    !device.trim().is_empty()
        && device.chars().count() <= MAX_SPOTIFY_DEVICE_LEN
        && !device
            .chars()
            .any(|c| c.is_control() || matches!(c, '<' | '>'))
}

/// Spotify Connect name advertised by the optional local `librespot` bridge for a satellite:
/// `"<Room> Speaker"` when a room is assigned, else `"<Name> Speaker"`.
#[must_use]
pub fn bridge_speaker_name(name: &str, room: Option<&str>) -> String {
    let base = room
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| name.trim());
    let base = if base.is_empty() { "Satellite" } else { base };
    format!("{base} Speaker")
}

/// The vault key of satellite `id`.
#[must_use]
pub fn vault_key(id: &str) -> String {
    format!("{VAULT_PREFIX}{id}")
}

/// The id of a key made by [`vault_key`], if valid.
#[must_use]
pub fn id_of_vault_key(key: &str) -> Option<&str> {
    key.strip_prefix(VAULT_PREFIX).filter(|id| valid_id(id))
}

/// What encrypted vault data a paired voice satellite may access.
///
/// Defaults to [`Self::Household`] (fail-closed) so shared-room speakers (living room, kitchen,
/// guest room) cannot read personal emails, notes, tasks, calendar, or finance records aloud.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SatelliteVaultAccess {
    /// Room/household controls only: Smart Home, Media, Timers, Weather, Public lookups.
    #[default]
    Household,
    /// Explicit opt-in for trusted private rooms: full local vault recall, cards, and tools.
    Personal,
}

impl SatelliteVaultAccess {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Household => "household",
            Self::Personal => "personal",
        }
    }

    #[must_use]
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Household)
    }
}

/// One configured satellite. `Debug` never shows the PSK.
#[derive(Clone)]
pub struct SatelliteConfig {
    id: String,
    name: String,
    room: Option<String>,
    host_ip: IpAddr,
    port: u16,
    mac: String,
    psk: SatellitePsk,
    spotify_device_id: Option<String>,
    spotify_bridge_enabled: bool,
    vault_access: SatelliteVaultAccess,
}

impl fmt::Debug for SatelliteConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SatelliteConfig")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("room", &self.room)
            .field("host_ip", &self.host_ip)
            .field("port", &self.port)
            .field("mac", &self.mac)
            .field("psk", &"[REDACTED]")
            .field("spotify_device_id", &self.spotify_device_id)
            .field("spotify_bridge_enabled", &self.spotify_bridge_enabled)
            .field("vault_access", &self.vault_access)
            .finish()
    }
}

impl SatelliteConfig {
    /// A validated configuration: `id` a lowercase slug, labels bounded and free of control
    /// characters, `host_ip` a LAN unicast address, `port >= 1024`, `mac` a valid MAC (stored
    /// normalized).
    pub fn new(
        id: &str,
        name: &str,
        room: Option<&str>,
        host_ip: IpAddr,
        port: u16,
        mac: &str,
        psk: SatellitePsk,
    ) -> SatelliteResult<Self> {
        if !valid_id(id) {
            return Err(SatelliteError::InvalidConfig("id"));
        }
        if name.is_empty() || !valid_label(name) {
            return Err(SatelliteError::InvalidConfig("name"));
        }
        if room.is_some_and(|room| !valid_room(room)) {
            return Err(SatelliteError::InvalidConfig("room"));
        }
        crate::client::check_lan_target(SocketAddr::new(host_ip, port))?;
        let mac = normalize_mac(mac).ok_or(SatelliteError::InvalidConfig("mac"))?;
        Ok(Self {
            id: id.to_owned(),
            name: name.to_owned(),
            room: room.map(str::to_owned),
            host_ip,
            port,
            mac,
            psk,
            spotify_device_id: None,
            spotify_bridge_enabled: false,
            vault_access: SatelliteVaultAccess::Household,
        })
    }

    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn room(&self) -> Option<&str> {
        self.room.as_deref()
    }

    #[must_use]
    pub const fn host_ip(&self) -> IpAddr {
        self.host_ip
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::new(self.host_ip, self.port)
    }

    /// 12 lowercase hex digits.
    #[must_use]
    pub fn mac(&self) -> &str {
        &self.mac
    }

    #[must_use]
    pub const fn psk(&self) -> &SatellitePsk {
        &self.psk
    }

    /// Optional per-room Spotify Connect device ID or speaker name (Issue #116).
    #[must_use]
    pub fn spotify_device_id(&self) -> Option<&str> {
        self.spotify_device_id.as_deref()
    }

    /// Whether the opt-in local `librespot` → ESPHome `media_player` bridge is enabled (Issue #116).
    #[must_use]
    pub const fn spotify_bridge_enabled(&self) -> bool {
        self.spotify_bridge_enabled
    }

    /// Spotify Connect speaker name advertised when [`Self::spotify_bridge_enabled`] is true.
    #[must_use]
    pub fn bridge_speaker_name(&self) -> String {
        bridge_speaker_name(&self.name, self.room.as_deref())
    }

    /// Whether this satellite may access personal vault data (`Personal`) or only household
    /// controls (`Household`, default fail-closed).
    #[must_use]
    pub const fn vault_access(&self) -> SatelliteVaultAccess {
        self.vault_access
    }

    /// This configuration with updated vault access posture.
    #[must_use]
    pub fn with_vault_access(&self, vault_access: SatelliteVaultAccess) -> Self {
        Self {
            vault_access,
            ..self.clone()
        }
    }

    /// This configuration with another display name and room (validated like [`Self::new`]),
    /// preserving its Spotify routing and vault access settings.
    pub fn with_labels(&self, name: &str, room: Option<&str>) -> SatelliteResult<Self> {
        let mut next = Self::new(
            &self.id,
            name,
            room,
            self.host_ip,
            self.port,
            &self.mac,
            self.psk.clone(),
        )?;
        next.spotify_device_id = self.spotify_device_id.clone();
        next.spotify_bridge_enabled = self.spotify_bridge_enabled;
        next.vault_access = self.vault_access;
        Ok(next)
    }

    /// This configuration with updated per-room Spotify routing settings (validated).
    pub fn with_spotify(
        &self,
        spotify_device_id: Option<&str>,
        spotify_bridge_enabled: bool,
    ) -> SatelliteResult<Self> {
        let spotify_device_id = match spotify_device_id {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim();
                if !valid_spotify_device(trimmed) {
                    return Err(SatelliteError::InvalidConfig("spotify_device_id"));
                }
                Some(trimmed.to_owned())
            }
        };
        Ok(Self {
            spotify_device_id,
            spotify_bridge_enabled,
            ..self.clone()
        })
    }

    /// This configuration at another address (validated like [`Self::new`]).
    pub fn with_host_ip(&self, host_ip: IpAddr) -> SatelliteResult<Self> {
        crate::client::check_lan_target(SocketAddr::new(host_ip, self.port))?;
        Ok(Self {
            host_ip,
            ..self.clone()
        })
    }

    /// The JSON payload to seal in the vault under [`vault_key`]. Holds the PSK, so it is
    /// returned in a zeroizing buffer and must never be logged.
    pub fn to_vault_bytes(&self) -> SatelliteResult<Zeroizing<Vec<u8>>> {
        let psk = self.psk.to_base64();
        let stored = StoredSatelliteRef {
            v: VAULT_VERSION,
            id: &self.id,
            name: &self.name,
            room: self.room.as_deref(),
            host_ip: self.host_ip,
            port: self.port,
            mac: &self.mac,
            psk_base64: psk.as_str(),
            spotify_device_id: self.spotify_device_id.as_deref(),
            spotify_bridge_enabled: self.spotify_bridge_enabled,
            vault_access: self.vault_access,
        };
        serde_json::to_vec(&stored)
            .map(Zeroizing::new)
            .map_err(|_| SatelliteError::InvalidConfig("unserializable"))
    }

    /// Opens a payload made by [`Self::to_vault_bytes`], validating every field again. Errors
    /// never echo the payload.
    pub fn from_vault_bytes(bytes: &[u8]) -> SatelliteResult<Self> {
        let stored: StoredSatellite = serde_json::from_slice(bytes)
            .map_err(|_| SatelliteError::InvalidConfig("unreadable vault payload"))?;
        if stored.v != VAULT_VERSION {
            return Err(SatelliteError::InvalidConfig("unknown vault payload version"));
        }
        let psk = SatellitePsk::from_base64(&stored.psk_base64)?;
        let config = Self::new(
            &stored.id,
            &stored.name,
            stored.room.as_deref(),
            stored.host_ip,
            stored.port,
            &stored.mac,
            psk,
        )?;
        let config = config.with_spotify(
            stored.spotify_device_id.as_deref(),
            stored.spotify_bridge_enabled,
        )?;
        Ok(config.with_vault_access(stored.vault_access))
    }
}

#[derive(Serialize)]
struct StoredSatelliteRef<'a> {
    v: u32,
    id: &'a str,
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    room: Option<&'a str>,
    host_ip: IpAddr,
    port: u16,
    mac: &'a str,
    psk_base64: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    spotify_device_id: Option<&'a str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    spotify_bridge_enabled: bool,
    #[serde(skip_serializing_if = "SatelliteVaultAccess::is_default")]
    vault_access: SatelliteVaultAccess,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSatellite {
    v: u32,
    id: String,
    name: String,
    #[serde(default)]
    room: Option<String>,
    host_ip: IpAddr,
    port: u16,
    mac: String,
    psk_base64: String,
    #[serde(default)]
    spotify_device_id: Option<String>,
    #[serde(default)]
    spotify_bridge_enabled: bool,
    #[serde(default)]
    vault_access: SatelliteVaultAccess,
}

impl Drop for StoredSatellite {
    fn drop(&mut self) {
        self.psk_base64.zeroize();
    }
}

/// An ESPHome device seen on mDNS. Every address passed [`is_lan_unicast_ip`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSatellite {
    /// The mDNS instance name (bounded, printable).
    pub instance: String,
    /// The announced MAC (TXT `mac`), normalized. Unauthenticated.
    pub mac: Option<String>,
    /// LAN unicast addresses only, sorted, at most eight.
    pub addresses: Vec<IpAddr>,
    pub port: u16,
    /// TXT `api_encryption` names the Noise protocol.
    pub noise: bool,
}

impl DiscoveredSatellite {
    /// Builds a discovery result from raw mDNS fields, or `None` if nothing usable is left after
    /// filtering: no LAN unicast address, a port below [`MIN_PORT`], or an unusable instance name.
    #[must_use]
    pub fn from_mdns(
        instance: &str,
        port: u16,
        addresses: impl IntoIterator<Item = IpAddr>,
        txt_mac: Option<&str>,
        txt_api_encryption: Option<&str>,
    ) -> Option<Self> {
        if port < MIN_PORT || instance.is_empty() || !valid_label(instance) {
            return None;
        }
        let mut addresses: Vec<IpAddr> = addresses
            .into_iter()
            .filter(|ip| is_lan_unicast_ip(*ip))
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        addresses.truncate(MAX_ADDRESSES);
        if addresses.is_empty() {
            return None;
        }
        Some(Self {
            instance: instance.to_owned(),
            mac: txt_mac.and_then(normalize_mac),
            addresses,
            port,
            noise: txt_api_encryption == Some(crate::noise::NOISE_PATTERN),
        })
    }
}

/// Addresses worth trying to heal `config`: discovered devices announcing its MAC, at a LAN
/// address other than the configured one, sorted, at most [`MAX_HEAL_CANDIDATES`]. Only
/// *candidates*: see [`heal_address`].
#[must_use]
pub fn heal_candidates(config: &SatelliteConfig, discovered: &[DiscoveredSatellite]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = discovered
        .iter()
        .filter(|d| d.mac.as_deref() == Some(config.mac()))
        .flat_map(|d| d.addresses.iter().copied())
        .filter(|ip| *ip != config.host_ip() && is_lan_unicast_ip(*ip))
        .collect();
    out.sort_unstable();
    out.dedup();
    out.truncate(MAX_HEAL_CANDIDATES);
    out
}

/// Whether the device at `client` is `config`'s: after the Noise handshake (which already proved
/// it holds the PSK), `hello` then `DeviceInfo`, whose MAC travels inside the encrypted session.
///
/// On any error, including [`SatelliteError::MacMismatch`], the session is closed first, so no
/// caller keeps a live session to a device that failed the check.
pub async fn verify_identity<S>(
    client: &mut SatelliteClient<S>,
    config: &SatelliteConfig,
) -> SatelliteResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let outcome = check_identity(client, config).await;
    if outcome.is_err() {
        client.close().await;
    }
    outcome
}

async fn check_identity<S>(
    client: &mut SatelliteClient<S>,
    config: &SatelliteConfig,
) -> SatelliteResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if client.hello_response().is_none() {
        client.hello().await?;
    }
    let info = client.device_info().await?;
    if normalize_mac(&info.mac_address).as_deref() == Some(config.mac()) {
        Ok(())
    } else {
        Err(SatelliteError::MacMismatch)
    }
}

/// Dials `config` on the LAN ([`SatelliteClient::connect_lan`]) and runs [`verify_identity`]
/// before returning the session (Issue #92, closing #90 note N1).
///
/// The Noise handshake only proves that the device holds the PSK. When several satellites share
/// one PSK and DHCP hands one's address to another, the handshake alone would succeed against the
/// wrong room; the MAC inside the encrypted `DeviceInfoResponse` is what pins the session to this
/// configuration. A mismatch is [`SatelliteError::MacMismatch`] and the session is closed.
pub async fn connect_verified(
    config: &SatelliteConfig,
    client_info: &str,
) -> SatelliteResult<SatelliteClient> {
    let psk = config.psk();
    connect_verified_with(config, |addr| {
        SatelliteClient::connect_lan(addr, psk, client_info)
    })
    .await
}

/// [`connect_verified`] with the dialer supplied (tests dial an in-process mock on loopback).
pub async fn connect_verified_with<S, D, Fut>(
    config: &SatelliteConfig,
    dial: D,
) -> SatelliteResult<SatelliteClient<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
    D: FnOnce(SocketAddr) -> Fut,
    Fut: Future<Output = SatelliteResult<SatelliteClient<S>>>,
{
    let mut client = dial(config.addr()).await?;
    verify_identity(&mut client, config).await?;
    Ok(client)
}

/// Tries each candidate from [`heal_candidates`] (at most [`MAX_HEAL_CANDIDATES`], all within
/// [`HEAL_TIMEOUT`]); the first that completes the Noise handshake with `config`'s PSK **and**
/// reports `config`'s MAC inside the session becomes the new address. Returns the healed
/// configuration (to re-seal) with its open client, or `None`. Every dial goes through
/// [`SatelliteClient::connect_lan`].
pub async fn heal_address(
    config: &SatelliteConfig,
    discovered: &[DiscoveredSatellite],
    client_info: &str,
) -> Option<(SatelliteConfig, SatelliteClient)> {
    let psk = config.psk();
    heal_address_with(config, discovered, HEAL_TIMEOUT, |addr| {
        SatelliteClient::connect_lan(addr, psk, client_info)
    })
    .await
}

/// [`heal_address`] with the dialer and overall bound supplied (the daemon's supervisor passes its
/// own dialer, which tests point at an in-process mock). `dial` receives each candidate's LAN
/// address, already checked by [`SatelliteConfig::with_host_ip`]; the identity check is still done
/// here, whatever the dialer.
pub async fn heal_address_with<S, D, Fut>(
    config: &SatelliteConfig,
    discovered: &[DiscoveredSatellite],
    limit: Duration,
    mut dial: D,
) -> Option<(SatelliteConfig, SatelliteClient<S>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    D: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = SatelliteResult<SatelliteClient<S>>>,
{
    let attempts = async {
        for ip in heal_candidates(config, discovered) {
            let Ok(healed) = config.with_host_ip(ip) else {
                continue;
            };
            let Ok(mut client) = dial(healed.addr()).await else {
                continue;
            };
            if verify_identity(&mut client, &healed).await.is_ok() {
                return Some((healed, client));
            }
            // `verify_identity` already closed it; dropping it closes the socket.
        }
        None
    };
    // On timeout the in-flight client is dropped, which closes its socket.
    tokio::time::timeout(limit, attempts).await.unwrap_or(None)
}

/// Adds `device` to `found`, or, when its instance is already there (a later `ServiceResolved`
/// for the same device), refreshes that entry in place: the latest port, MAC and protocol win and
/// the address lists merge (sorted, at most eight). A new instance is added only below
/// `max_devices`.
#[cfg(any(feature = "mdns", test))]
pub(crate) fn record_discovery(
    found: &mut Vec<DiscoveredSatellite>,
    device: DiscoveredSatellite,
    max_devices: usize,
) {
    if let Some(known) = found.iter_mut().find(|d| d.instance == device.instance) {
        let mut addresses = device.addresses;
        addresses.extend(known.addresses.iter().copied());
        addresses.sort_unstable();
        addresses.dedup();
        addresses.truncate(MAX_ADDRESSES);
        *known = DiscoveredSatellite {
            addresses,
            ..device
        };
    } else if found.len() < max_devices {
        found.push(device);
    }
}

/// Live mDNS browse for ESPHome devices (feature `mdns`).
#[cfg(feature = "mdns")]
pub mod mdns {
    use std::time::{Duration, Instant};

    use core_connectors::lan_guard::is_lan_unicast_ip;
    use mdns_sd::{IfKind, IfPredicate, ServiceDaemon, ServiceEvent};

    use super::{record_discovery, DiscoveredSatellite, ESPHOME_SERVICE_TYPE};

    /// Longest browse accepted.
    pub const MAX_WINDOW: Duration = Duration::from_secs(10);
    /// Most devices one browse reports.
    pub const MAX_DEVICES: usize = 64;

    /// Browses `_esphomelib._tcp.local.` for `window` (capped at [`MAX_WINDOW`]) on LAN unicast
    /// interfaces only (the same [`is_lan_unicast_ip`] policy as the LAN listener: never
    /// loopback, link-local, CGNAT or a public interface). Every result went through
    /// [`DiscoveredSatellite::from_mdns`]. Errors yield an empty list.
    pub async fn browse(window: Duration) -> Vec<DiscoveredSatellite> {
        let window = window.min(MAX_WINDOW);
        tokio::task::spawn_blocking(move || browse_blocking(window))
            .await
            .unwrap_or_default()
    }

    fn browse_blocking(window: Duration) -> Vec<DiscoveredSatellite> {
        let Ok(daemon) = ServiceDaemon::new() else {
            return Vec::new();
        };
        // Selections apply in order and the last match wins: nothing, then LAN unicast only.
        let restricted = daemon.disable_interface(IfKind::All).is_ok()
            && daemon
                .enable_interface(IfKind::Predicate(IfPredicate::new(|intf| {
                    is_lan_unicast_ip(intf.ip())
                })))
                .is_ok();
        if !restricted {
            let _ = daemon.shutdown();
            return Vec::new();
        }
        let mut found: Vec<DiscoveredSatellite> = Vec::new();
        if let Ok(events) = daemon.browse(ESPHOME_SERVICE_TYPE) {
            let deadline = Instant::now() + window;
            while found.len() < MAX_DEVICES {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                let Ok(event) = events.recv_timeout(left) else {
                    break;
                };
                if let ServiceEvent::ServiceResolved(service) = event {
                    let instance = mdns_sd::instance_name_unescaped(service.get_fullname());
                    let instance = instance
                        .strip_suffix(&format!(".{ESPHOME_SERVICE_TYPE}"))
                        .unwrap_or(&instance)
                        .to_owned();
                    let device = DiscoveredSatellite::from_mdns(
                        &instance,
                        service.get_port(),
                        service.get_addresses().iter().map(mdns_sd::ScopedIp::to_ip_addr),
                        service.get_property_val_str("mac"),
                        service.get_property_val_str("api_encryption"),
                    );
                    if let Some(device) = device {
                        record_discovery(&mut found, device, MAX_DEVICES);
                    }
                }
            }
            let _ = daemon.stop_browse(ESPHOME_SERVICE_TYPE);
        }
        let _ = daemon.shutdown();
        found
    }
}
