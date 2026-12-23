//! Philips Hue bridge, local CLIP v2 API only (Issue #25a).
//!
//! - [`mdns`]: a bounded 800 ms `_hue._tcp.local` scan that finds bridges on the LAN.
//! - [`HueBridgeClient`]: HTTPS to exactly one bridge address that passed
//!   [`crate::lan_guard::is_lan_unicast_ip`], through a resolver that knows only that address and a
//!   certificate verifier that accepts only that bridge ([`crate::lan_guard::HueCertVerifier`]).
//!   No proxy, no redirects, no DNS.
//! - Link-button pairing (`POST /api` with `generateclientkey`), which yields the application key
//!   and the certificate pin to seal in the vault.
//! - [`HueSnapshot`]: rooms, zones, lights and scenes in RAM, read with
//!   `GET /clip/v2/resource/{room,zone,light,scene}` and kept current from the
//!   `GET /eventstream/clip/v2` server-sent events by [`spawn_live`], which reconnects with backoff
//!   and stops cleanly.
//! - Writes (Issue #25b): [`HueBridgeClient::set_grouped_light`], [`HueBridgeClient::set_light`]
//!   and [`HueBridgeClient::activate_scene`], one bounded `PUT /clip/v2/resource/…` each, through
//!   the same pinned client and [`HUE_REQUEST_TIMEOUT`].
//! - Colors (Issue #32): a [`HueLightCommand`] switches, dims and colors in one write; colors are
//!   parsed from a name or `#rrggbb` ([`parse_hue_color`]) or a white temperature in kelvin
//!   ([`kelvin_to_mirek`]), with no dependency: plain sRGB → CIE 1931 `xy` math.
//!
//! Application and client keys live in `Zeroizing` memory, are sent only in a sensitive
//! `hue-application-key` header after the bridge's certificate was accepted, and never appear in
//! `Debug` output, logs or errors.

#![forbid(unsafe_code)]

pub mod mdns;
#[cfg(any(test, feature = "test-support"))]
pub mod test_bridge;

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::header::{HeaderValue, ACCEPT};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::lan_guard::{
    hue_tls_config, is_lan_unicast_ip, HueCertVerifier, HueTrustAnchors,
    PinnedBridgeResolver, PINNED_BRIDGE_HOST,
};

pub use mdns::{discover_bridges, DiscoveredBridge, DISCOVERY_WINDOW};

/// The header that carries the application key.
pub const HUE_APPLICATION_KEY_HEADER: &str = "hue-application-key";
/// Hue error type for "link button not pressed".
pub const HUE_LINK_BUTTON_ERROR: u64 = 101;
/// Per-request timeout of REST calls.
pub const HUE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest REST answer read.
pub const MAX_HUE_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Longest server-sent-event line.
pub const MAX_SSE_LINE_BYTES: usize = 64 * 1024;
/// Largest server-sent event (all `data:` lines together).
pub const MAX_SSE_EVENT_BYTES: usize = 256 * 1024;
/// Most resources of one type kept in a snapshot.
pub const MAX_RESOURCES_PER_TYPE: usize = 1000;
/// The event stream is reopened if nothing (not even a keep-alive) arrives for this long.
pub const SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PAIR_BODY_BYTES: usize = 16 * 1024;
/// Longest answer to a write.
const MAX_WRITE_BODY_BYTES: usize = 64 * 1024;
const MAX_NAME_CHARS: usize = 64;
const MAX_ID_LEN: usize = 64;
const MAX_KEY_LEN: usize = 128;
const BACKOFF_START: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// Issue #66: unreachable or timed-out attempts in a row on the sealed address before the live
/// task looks for the paired bridge at a new LAN address (a DHCP lease that moved it).
pub const RELOCATE_AFTER_FAILURES: u32 = 3;
/// Issue #66: most rediscovered addresses tried per relocation.
const MAX_RELOCATE_CANDIDATES: usize = 4;
/// Issue #66: how long the first full read at a rediscovered address may take.
const RELOCATE_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a bridge call failed. Never contains an address, key or bridge answer text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HueError {
    #[error("the bridge address is not a private LAN address")]
    NotLan,
    #[error("the bridge ID is not 16 hex digits")]
    InvalidBridgeId,
    #[error("the bridge's certificate is not trusted")]
    Untrusted,
    #[error("the bridge could not be reached")]
    Unreachable,
    #[error("the bridge did not answer in time")]
    Timeout,
    #[error("the bridge refused the application key")]
    Unauthorized,
    #[error("the bridge answered unexpectedly")]
    BadAnswer,
    #[error("the bridge answer is too large")]
    TooLarge,
    #[error("the light, room or scene ID is not valid")]
    InvalidResource,
    #[error("the light command is empty")]
    EmptyCommand,
}

/// Where a bridge is: the LAN address that was checked, and the socket address connected to,
/// which is `<ip>:443` except in tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HueEndpoint {
    ip: IpAddr,
    dial: SocketAddr,
}

impl HueEndpoint {
    /// A bridge at `ip`, port 443.
    ///
    /// # Errors
    /// [`HueError::NotLan`] unless `ip` passes [`is_lan_unicast_ip`].
    pub fn lan(ip: IpAddr) -> Result<Self, HueError> {
        if !is_lan_unicast_ip(ip) {
            return Err(HueError::NotLan);
        }
        Ok(Self {
            ip,
            dial: SocketAddr::new(ip, 443),
        })
    }

    /// Connects to `dial` instead of `<ip>:443`, keeping `ip` as the bridge's address. Only for
    /// tests, whose stand-in bridges listen on loopback; not compiled into production builds.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub const fn with_test_dial(mut self, dial: SocketAddr) -> Self {
        self.dial = dial;
        self
    }

    #[must_use]
    pub const fn ip(&self) -> IpAddr {
        self.ip
    }
}

/// What pairing yields, to be sealed in the vault. `Debug` shows no key.
#[derive(Clone)]
pub struct HueCredentials {
    /// 16 lowercase hex digits, from the certificate the bridge presented.
    pub bridge_id: String,
    /// The CLIP application key (v1 "username").
    pub application_key: Zeroizing<String>,
    /// The entertainment client key, if the bridge sent one.
    pub client_key: Option<Zeroizing<String>>,
    /// SHA-256 of the bridge certificate's `SubjectPublicKeyInfo`.
    pub pinned_spki_sha256: [u8; 32],
}

impl fmt::Debug for HueCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HueCredentials")
            .field("bridge_id", &self.bridge_id)
            .field("application_key", &"[REDACTED]")
            .field(
                "client_key",
                &self.client_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "pinned_spki_sha256",
                &crate::ingest::hex_encode(&self.pinned_spki_sha256),
            )
            .finish()
    }
}

/// The answer to one link-button pairing attempt.
#[derive(Debug, Clone)]
pub enum HuePairOutcome {
    /// Hue error 101: ask the user to press the bridge's button and try again.
    LinkButtonNotPressed,
    Paired(HueCredentials),
}

/// The `devicetype` this daemon pairs as: `<slug>#<host>`, within Hue's 20 + 19 character limits.
#[must_use]
pub fn device_type() -> String {
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default();
    device_type_for(&host)
}

fn device_type_for(host: &str) -> String {
    let clean = |raw: &str, max: usize| -> String {
        raw.chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(max)
            .collect()
    };
    let app = clean(core_types::SLUG, 20);
    let host = match clean(host, 19) {
        host if host.is_empty() => "daemon".to_owned(),
        host => host,
    };
    format!("{app}#{host}")
}

/// HTTPS client for one bridge. See the module docs.
pub struct HueBridgeClient {
    http: reqwest::Client,
    verifier: Arc<HueCertVerifier>,
    endpoint: HueEndpoint,
    key: Option<HeaderValue>,
}

impl fmt::Debug for HueBridgeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HueBridgeClient")
            .field("endpoint", &self.endpoint)
            .field("verifier", &self.verifier)
            .field("key", &self.key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl HueBridgeClient {
    /// A client for pairing: no key yet, no pin yet. With `expected_bridge_id` (from a scan), only
    /// that bridge is accepted; without, any bridge whose certificate chains to `anchors`.
    ///
    /// # Errors
    /// [`HueError::InvalidBridgeId`] for a malformed ID; [`HueError::Unreachable`] if the TLS
    /// client cannot be built.
    pub fn for_pairing(
        endpoint: HueEndpoint,
        expected_bridge_id: Option<&str>,
        anchors: HueTrustAnchors,
    ) -> Result<Self, HueError> {
        let verifier = HueCertVerifier::new(expected_bridge_id, None, anchors)
            .map_err(|_| HueError::InvalidBridgeId)?;
        Self::build(endpoint, Arc::new(verifier), None)
    }

    /// A client for a paired bridge: accepts only `credentials.bridge_id`, by its pin or a chain to
    /// `anchors`, and sends the application key.
    ///
    /// # Errors
    /// As [`Self::for_pairing`], and [`HueError::Unauthorized`] for a key that is not a valid
    /// header value.
    pub fn connected(
        endpoint: HueEndpoint,
        credentials: &HueCredentials,
        anchors: HueTrustAnchors,
    ) -> Result<Self, HueError> {
        let verifier = HueCertVerifier::new(
            Some(&credentials.bridge_id),
            Some(credentials.pinned_spki_sha256),
            anchors,
        )
        .map_err(|_| HueError::InvalidBridgeId)?;
        if !valid_key(&credentials.application_key) {
            return Err(HueError::Unauthorized);
        }
        let mut key = HeaderValue::from_str(&credentials.application_key)
            .map_err(|_| HueError::Unauthorized)?;
        key.set_sensitive(true);
        Self::build(endpoint, Arc::new(verifier), Some(key))
    }

    fn build(
        endpoint: HueEndpoint,
        verifier: Arc<HueCertVerifier>,
        key: Option<HeaderValue>,
    ) -> Result<Self, HueError> {
        let tls = hue_tls_config(Arc::clone(&verifier)).map_err(|_| HueError::Unreachable)?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(PINNED_BRIDGE_HOST, &[endpoint.dial])
            .dns_resolver(Arc::new(PinnedBridgeResolver::new(endpoint.dial)))
            .connect_timeout(CONNECT_TIMEOUT)
            .user_agent(format!("{}/0.1", core_types::SLUG))
            .build()
            .map_err(|_| HueError::Unreachable)?;
        Ok(Self {
            http,
            verifier,
            endpoint,
            key,
        })
    }

    /// A refused certificate shows up as a connection error; the verifier knows it was one.
    fn send_error(&self, err: reqwest::Error) -> HueError {
        if self.verifier.take_rejected() {
            HueError::Untrusted
        } else {
            map_send_error(err)
        }
    }

    #[must_use]
    pub const fn endpoint(&self) -> HueEndpoint {
        self.endpoint
    }

    fn url(path: &str) -> String {
        format!("https://{PINNED_BRIDGE_HOST}{path}")
    }

    /// One link-button pairing attempt. Nothing is stored here.
    ///
    /// # Errors
    /// [`HueError::Untrusted`] if the certificate was refused (nothing was sent then), and the
    /// other kinds for transport or answer failures.
    pub async fn pair(&self, device_type: &str) -> Result<HuePairOutcome, HueError> {
        let body = serde_json::json!({ "devicetype": device_type, "generateclientkey": true });
        let response = self
            .http
            .post(Self::url("/api"))
            .timeout(HUE_REQUEST_TIMEOUT)
            .json(&body)
            .send()
            .await
            .map_err(|err| self.send_error(err))?;
        if !response.status().is_success() {
            return Err(HueError::BadAnswer);
        }
        let bytes = Zeroizing::new(read_body(response, MAX_PAIR_BODY_BYTES).await?);
        let items: Vec<PairItem> = serde_json::from_slice(&bytes).map_err(|_| HueError::BadAnswer)?;
        let Some(item) = items.into_iter().next() else {
            return Err(HueError::BadAnswer);
        };
        if let Some(error) = item.error {
            return if error.kind == HUE_LINK_BUTTON_ERROR {
                Ok(HuePairOutcome::LinkButtonNotPressed)
            } else {
                Err(HueError::BadAnswer)
            };
        }
        let Some(success) = item.success else {
            return Err(HueError::BadAnswer);
        };
        if !valid_key(&success.username)
            || success.clientkey.as_ref().is_some_and(|key| !valid_client_key(key))
        {
            return Err(HueError::BadAnswer);
        }
        let observed = self.verifier.observed().ok_or(HueError::Untrusted)?;
        Ok(HuePairOutcome::Paired(HueCredentials {
            bridge_id: observed.bridge_id,
            application_key: success.username,
            client_key: success.clientkey,
            pinned_spki_sha256: observed.spki_sha256,
        }))
    }

    async fn get_json(&self, path: &str) -> Result<Value, HueError> {
        let Some(key) = &self.key else {
            return Err(HueError::Unauthorized);
        };
        let response = self
            .http
            .get(Self::url(path))
            .header(HUE_APPLICATION_KEY_HEADER, key.clone())
            .timeout(HUE_REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|err| self.send_error(err))?;
        check_status(response.status())?;
        let bytes = read_body(response, MAX_HUE_BODY_BYTES).await?;
        serde_json::from_slice(&bytes).map_err(|_| HueError::BadAnswer)
    }

    /// One `PUT` of a CLIP v2 resource. A `2xx` answer that lists errors is a failure.
    async fn put_json(&self, kind: &str, id: &str, body: &Value) -> Result<(), HueError> {
        if !valid_id(id) {
            return Err(HueError::InvalidResource);
        }
        let Some(key) = &self.key else {
            return Err(HueError::Unauthorized);
        };
        let response = self
            .http
            .put(Self::url(&format!("/clip/v2/resource/{kind}/{id}")))
            .header(HUE_APPLICATION_KEY_HEADER, key.clone())
            .timeout(HUE_REQUEST_TIMEOUT)
            .json(body)
            .send()
            .await
            .map_err(|err| self.send_error(err))?;
        check_status(response.status())?;
        let bytes = read_body(response, MAX_WRITE_BODY_BYTES).await?;
        let answer: Value = serde_json::from_slice(&bytes).map_err(|_| HueError::BadAnswer)?;
        match answer.get("errors") {
            Some(Value::Array(errors)) if !errors.is_empty() => Err(HueError::BadAnswer),
            _ => Ok(()),
        }
    }

    /// Switches, dims and colors every light of a room or zone through its `grouped_light`
    /// service, in one write ([`HueLightCommand::body`]).
    ///
    /// # Errors
    /// [`HueError::InvalidResource`] for a malformed ID, [`HueError::EmptyCommand`] for a command
    /// that changes nothing (nothing is sent then), and transport, status and answer failures.
    pub async fn set_grouped_light(&self, id: &str, command: &HueLightCommand) -> Result<(), HueError> {
        let body = command.body().ok_or(HueError::EmptyCommand)?;
        self.put_json("grouped_light", id, &body).await
    }

    /// Switches, dims and colors one light, in one write.
    ///
    /// # Errors
    /// As [`Self::set_grouped_light`].
    pub async fn set_light(&self, id: &str, command: &HueLightCommand) -> Result<(), HueError> {
        let body = command.body().ok_or(HueError::EmptyCommand)?;
        self.put_json("light", id, &body).await
    }

    /// Recalls a scene.
    ///
    /// # Errors
    /// As [`Self::set_grouped_light`].
    pub async fn activate_scene(&self, id: &str) -> Result<(), HueError> {
        let body = serde_json::json!({ "recall": { "action": "active" } });
        self.put_json("scene", id, &body).await
    }

    /// The `data` array of `GET /clip/v2/resource/<kind>`.
    ///
    /// # Errors
    /// Transport, status and answer failures.
    pub async fn resources(&self, kind: ResourceKind) -> Result<Vec<Value>, HueError> {
        let value = self
            .get_json(&format!("/clip/v2/resource/{}", kind.as_str()))
            .await?;
        match value.get("data") {
            Some(Value::Array(items)) => Ok(items.clone()),
            _ => Err(HueError::BadAnswer),
        }
    }

    /// A full snapshot: rooms, zones, lights and scenes.
    ///
    /// # Errors
    /// The first failing request's error.
    pub async fn fetch_snapshot(&self) -> Result<HueSnapshot, HueError> {
        let mut snapshot = HueSnapshot::default();
        for kind in ResourceKind::ALL {
            for item in self.resources(kind).await? {
                snapshot.upsert(kind, &item);
            }
        }
        snapshot.updated_at = Some(Utc::now());
        Ok(snapshot)
    }

    async fn open_event_stream(&self) -> Result<reqwest::Response, HueError> {
        let Some(key) = &self.key else {
            return Err(HueError::Unauthorized);
        };
        let response = tokio::time::timeout(
            HUE_REQUEST_TIMEOUT,
            self.http
                .get(Self::url("/eventstream/clip/v2"))
                .header(HUE_APPLICATION_KEY_HEADER, key.clone())
                .header(ACCEPT, "text/event-stream")
                .send(),
        )
        .await
        .map_err(|_| HueError::Timeout)?
        .map_err(|err| self.send_error(err))?;
        check_status(response.status())?;
        Ok(response)
    }
}

// ---------------------------------------------------------------------------------------------
// Light commands and colors (Issue #32)
// ---------------------------------------------------------------------------------------------

/// A color a light can be set to: a CIE 1931 chromaticity (color lights) or a white temperature
/// in mirek (`1_000_000 / kelvin`, for lights with tunable white).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HueColor {
    Xy { x: f64, y: f64 },
    Mirek(u16),
}

/// The mirek range CLIP v2 accepts (6500 K to 2000 K).
pub const MIREK_MIN: u16 = 153;
pub const MIREK_MAX: u16 = 500;
/// The white temperatures, in kelvin, a caller may ask for.
pub const KELVIN_RANGE: std::ops::RangeInclusive<u16> = 2000..=6500;
/// Longest color text [`parse_hue_color`] looks at.
const MAX_COLOR_CHARS: usize = 32;
/// The D65 white point: the chromaticity of a color with no light in it (`#000000`).
const D65_WHITE: (f64, f64) = (0.3127, 0.3290);

/// The named colors [`parse_hue_color`] knows, by their key (lowercase, no spaces, `-` or `_`).
/// Whites are temperatures; the rest are `#rrggbb` turned into `xy`.
const NAMED_WHITES: &[(&str, u16)] = &[
    ("warmwhite", 370),
    ("warm", 370),
    ("softwhite", 370),
    ("incandescent", 370),
    ("goldenwhite", 400),
    ("candlelight", 454),
    ("candle", 454),
    ("naturalwhite", 285),
    ("neutralwhite", 285),
    ("brightwhite", 250),
    ("coolwhite", 250),
    ("cool", 250),
    ("white", 250),
    ("daylight", 167),
    ("sunlight", 182),
];
const NAMED_HUES: &[(&str, &str)] = &[
    ("red", "#ff0000"),
    ("crimson", "#dc143c"),
    ("maroon", "#800000"),
    ("orange", "#ff7f00"),
    ("coral", "#ff7f50"),
    ("salmon", "#fa8072"),
    ("peach", "#ffcba4"),
    ("amber", "#ffbf00"),
    ("gold", "#ffd700"),
    ("yellow", "#ffff00"),
    ("lime", "#80ff00"),
    ("green", "#00ff00"),
    ("mint", "#3eb489"),
    ("cyan", "#00ffff"),
    ("aqua", "#00ffff"),
    ("turquoise", "#40e0d0"),
    ("teal", "#00c0a0"),
    ("skyblue", "#87ceeb"),
    ("blue", "#0000ff"),
    ("navy", "#000080"),
    ("indigo", "#4b0082"),
    ("purple", "#8000ff"),
    ("lavender", "#b57edc"),
    ("lilac", "#c8a2c8"),
    ("violet", "#9400d3"),
    ("magenta", "#ff00ff"),
    ("fuchsia", "#ff00ff"),
    ("pink", "#ff4fa0"),
    ("hotpink", "#ff1493"),
];

/// The key a color name is looked up by: lowercase ASCII letters only.
fn color_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// A color from a name (`purple`, `Warm white`; case, spaces, `-` and `_` ignored) or a
/// `#rrggbb` hex code. `None` for anything else.
#[must_use]
pub fn parse_hue_color(raw: &str) -> Option<HueColor> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().count() > MAX_COLOR_CHARS {
        return None;
    }
    if raw.starts_with('#') {
        let (x, y) = hex_to_xy(raw)?;
        return Some(HueColor::Xy { x, y });
    }
    let key = color_key(raw);
    if let Some((_, mirek)) = NAMED_WHITES.iter().find(|(name, _)| *name == key) {
        return Some(HueColor::Mirek(*mirek));
    }
    let (_, hex) = NAMED_HUES.iter().find(|(name, _)| *name == key)?;
    let (x, y) = hex_to_xy(hex)?;
    Some(HueColor::Xy { x, y })
}

/// A white temperature: `kelvin` in [`KELVIN_RANGE`] as mirek, within the bridge's range.
#[must_use]
pub fn kelvin_to_mirek(kelvin: u16) -> Option<HueColor> {
    if !KELVIN_RANGE.contains(&kelvin) {
        return None;
    }
    let mirek = (1_000_000 / u32::from(kelvin)).clamp(u32::from(MIREK_MIN), u32::from(MIREK_MAX));
    u16::try_from(mirek).ok().map(HueColor::Mirek)
}

/// The CIE 1931 chromaticity of an sRGB `#rrggbb` color: gamma-decoded, then through Philips'
/// Wide RGB D65 matrix, each coordinate within `0.0..=1.0`. Black has no chromaticity and maps
/// to the D65 white point instead of dividing by zero.
#[must_use]
pub fn hex_to_xy(hex: &str) -> Option<(f64, f64)> {
    let digits = hex.strip_prefix('#')?;
    if digits.len() != 6 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let channel = |at: usize| -> Option<f64> {
        let value = u8::from_str_radix(digits.get(at..at + 2)?, 16).ok()?;
        let c = f64::from(value) / 255.0;
        Some(if c > 0.04045 {
            ((c + 0.055) / 1.055).powf(2.4)
        } else {
            c / 12.92
        })
    };
    let (r, g, b) = (channel(0)?, channel(2)?, channel(4)?);
    let x = r * 0.649_926 + g * 0.103_455 + b * 0.197_109;
    let y = r * 0.234_327 + g * 0.743_075 + b * 0.022_598;
    let z = g * 0.053_077 + b * 1.035_763;
    let sum = x + y + z;
    if !sum.is_finite() || sum <= f64::EPSILON {
        return Some(D65_WHITE);
    }
    Some(((x / sum).clamp(0.0, 1.0), (y / sum).clamp(0.0, 1.0)))
}

/// One write to a light or a room's `grouped_light`: any of on/off, brightness and color.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct HueLightCommand {
    pub on: Option<bool>,
    /// 1–100 (clamped).
    pub brightness: Option<u8>,
    pub color: Option<HueColor>,
}

impl HueLightCommand {
    /// Only switches on or off.
    #[must_use]
    pub const fn switch(on: bool) -> Self {
        Self {
            on: Some(on),
            brightness: None,
            color: None,
        }
    }

    /// Whether switching off: brightness and color are then left out of the write.
    const fn switches_off(&self) -> bool {
        matches!(self.on, Some(false))
    }

    /// The CLIP v2 body: `on`, then `dimming` and `color` (`xy`, rounded to 4 decimals) or
    /// `color_temperature` (`mirek`), never both colors, and neither when switching off. `None` if
    /// it changes nothing.
    #[must_use]
    pub fn body(&self) -> Option<Value> {
        let mut body = serde_json::Map::new();
        if let Some(on) = self.on {
            body.insert("on".to_owned(), serde_json::json!({ "on": on }));
        }
        if !self.switches_off() {
            if let Some(brightness) = self.brightness {
                body.insert(
                    "dimming".to_owned(),
                    serde_json::json!({ "brightness": f64::from(brightness.clamp(1, 100)) }),
                );
            }
            match self.color {
                Some(HueColor::Xy { x, y }) if x.is_finite() && y.is_finite() => {
                    // Four decimals, the bridge's own precision.
                    let round = |v: f64| (v.clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0;
                    let (x, y) = (round(x), round(y));
                    body.insert("color".to_owned(), serde_json::json!({ "xy": { "x": x, "y": y } }));
                }
                Some(HueColor::Mirek(mirek)) => {
                    let mirek = mirek.clamp(MIREK_MIN, MIREK_MAX);
                    body.insert(
                        "color_temperature".to_owned(),
                        serde_json::json!({ "mirek": mirek }),
                    );
                }
                Some(HueColor::Xy { .. }) | None => {}
            }
        }
        (!body.is_empty()).then_some(Value::Object(body))
    }

    /// Whether `light` can show this command's color (a command without one always fits).
    #[must_use]
    pub fn color_fits(&self, light: &HueLight) -> bool {
        match self.color {
            None => true,
            Some(HueColor::Xy { .. }) => light.supports_color,
            Some(HueColor::Mirek(_)) => light.supports_color_temp,
        }
    }

    /// This command for one `light`: without a color it cannot show (the bridge would refuse the
    /// whole write), so a room switched light by light still switches and dims every lamp.
    #[must_use]
    pub fn for_light(&self, light: &HueLight) -> Self {
        let mut command = *self;
        if !command.color_fits(light) {
            command.color = None;
        }
        command
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn check_status(status: reqwest::StatusCode) -> Result<(), HueError> {
    match status.as_u16() {
        200..=299 => Ok(()),
        401 | 403 => Err(HueError::Unauthorized),
        _ => Err(HueError::BadAnswer),
    }
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_client_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_LEN && key.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether `err` (or anything it wraps) is a rustls error: the handshake was refused.
fn is_tls_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(err) = current {
        if err.downcast_ref::<rustls::Error>().is_some() {
            return true;
        }
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            if io
                .get_ref()
                .is_some_and(|inner| inner.downcast_ref::<rustls::Error>().is_some())
            {
                return true;
            }
        }
        current = err.source();
    }
    false
}

fn map_send_error(err: reqwest::Error) -> HueError {
    if err.is_timeout() {
        HueError::Timeout
    } else if is_tls_error(&err) {
        HueError::Untrusted
    } else {
        HueError::Unreachable
    }
}

async fn read_body(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>, HueError> {
    if response.content_length().is_some_and(|len| len > max as u64) {
        return Err(HueError::TooLarge);
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(map_send_error)? {
        if out.len() + chunk.len() > max {
            return Err(HueError::TooLarge);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[derive(Deserialize)]
struct PairItem {
    error: Option<PairError>,
    success: Option<PairSuccess>,
}

#[derive(Deserialize)]
struct PairError {
    #[serde(rename = "type")]
    kind: u64,
}

#[derive(Deserialize)]
struct PairSuccess {
    #[serde(deserialize_with = "zstring")]
    username: Zeroizing<String>,
    #[serde(default, deserialize_with = "opt_zstring")]
    clientkey: Option<Zeroizing<String>>,
}

fn zstring<'de, D: Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}

fn opt_zstring<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(d).map(|v| v.map(Zeroizing::new))
}

// ---------------------------------------------------------------------------------------------
// Snapshot
// ---------------------------------------------------------------------------------------------

/// The CLIP v2 resource types a snapshot keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    Room,
    Zone,
    Light,
    Scene,
}

impl ResourceKind {
    pub const ALL: [Self; 4] = [Self::Room, Self::Zone, Self::Light, Self::Scene];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Room => "room",
            Self::Zone => "zone",
            Self::Light => "light",
            Self::Scene => "scene",
        }
    }

    fn of(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == raw)
    }
}

/// A reference to another resource (`{"rid": …, "rtype": …}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HueRef {
    pub rid: String,
    pub rtype: String,
}

/// A room or zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HueGroup {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archetype: Option<String>,
    /// Devices (rooms) or lights (zones) in the group.
    pub children: Vec<HueRef>,
    /// The `grouped_light` service that switches all of the group's lights at once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grouped_light: Option<String>,
}

/// A light.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HueLight {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archetype: Option<String>,
    pub on: bool,
    /// 0–100, for dimmable lights.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brightness: Option<f64>,
    /// The device that owns the light; rooms list devices.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// It has a CLIP v2 `color` service: it can show any `xy` color (Issue #32).
    pub supports_color: bool,
    /// It has a `color_temperature` service: tunable white (Issue #32).
    pub supports_color_temp: bool,
}

impl HueLight {
    /// A smart plug: a `light` resource of archetype `plug`, which may power anything.
    #[must_use]
    pub fn is_plug(&self) -> bool {
        self.archetype
            .as_deref()
            .is_some_and(|a| a.eq_ignore_ascii_case("plug"))
    }
}

/// A scene.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HueScene {
    pub id: String,
    pub name: String,
    /// The room or zone it belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// The live state of one bridge, in RAM only.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct HueSnapshot {
    pub rooms: BTreeMap<String, HueGroup>,
    pub zones: BTreeMap<String, HueGroup>,
    pub lights: BTreeMap<String, HueLight>,
    pub scenes: BTreeMap<String, HueScene>,
    pub updated_at: Option<DateTime<Utc>>,
}

fn clean_id(value: Option<&Value>) -> Option<String> {
    let id = value?.as_str()?;
    valid_id(id).then(|| id.to_owned())
}

/// The `grouped_light` service among a room's or zone's `services`.
fn grouped_light(value: Option<&Value>) -> Option<String> {
    value?
        .as_array()?
        .iter()
        .take(MAX_RESOURCES_PER_TYPE)
        .find(|service| service.get("rtype").and_then(Value::as_str) == Some("grouped_light"))
        .and_then(|service| clean_id(service.get("rid")))
}

fn clean_text(value: Option<&Value>) -> Option<String> {
    let text = value?.as_str()?;
    Some(
        text.chars()
            .filter(|c| !c.is_control())
            .take(MAX_NAME_CHARS)
            .collect(),
    )
}

fn refs(value: Option<&Value>) -> Vec<HueRef> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            Some(HueRef {
                rid: clean_id(item.get("rid"))?,
                rtype: clean_text(item.get("rtype"))?,
            })
        })
        .take(MAX_RESOURCES_PER_TYPE)
        .collect()
}

fn insert_bounded<T>(map: &mut BTreeMap<String, T>, id: String, value: T) {
    if map.len() < MAX_RESOURCES_PER_TYPE || map.contains_key(&id) {
        map.insert(id, value);
    }
}

impl HueSnapshot {
    #[must_use]
    pub fn rooms_count(&self) -> usize {
        self.rooms.len()
    }

    #[must_use]
    pub fn lights_count(&self) -> usize {
        self.lights.len()
    }

    /// The lights of a room (by the devices it lists) or a zone (by the lights it lists).
    #[must_use]
    pub fn lights_in(&self, group_id: &str) -> Vec<&HueLight> {
        let group = self.rooms.get(group_id).or_else(|| self.zones.get(group_id));
        let Some(group) = group else {
            return Vec::new();
        };
        self.lights
            .values()
            .filter(|light| {
                group.children.iter().any(|child| {
                    child.rid == light.id || light.owner.as_deref() == Some(child.rid.as_str())
                })
            })
            .collect()
    }

    /// Adds or replaces a resource from its full CLIP v2 JSON.
    pub fn upsert(&mut self, kind: ResourceKind, item: &Value) {
        let Some(id) = clean_id(item.get("id")) else {
            return;
        };
        let metadata = item.get("metadata");
        let name = clean_text(metadata.and_then(|m| m.get("name"))).unwrap_or_default();
        let archetype = clean_text(metadata.and_then(|m| m.get("archetype")));
        match kind {
            ResourceKind::Room | ResourceKind::Zone => {
                let group = HueGroup {
                    id: id.clone(),
                    name,
                    archetype,
                    children: refs(item.get("children")),
                    grouped_light: grouped_light(item.get("services")),
                };
                let map = if kind == ResourceKind::Room {
                    &mut self.rooms
                } else {
                    &mut self.zones
                };
                insert_bounded(map, id, group);
            }
            ResourceKind::Light => {
                let light = HueLight {
                    id: id.clone(),
                    name,
                    archetype,
                    on: item
                        .pointer("/on/on")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    brightness: item
                        .pointer("/dimming/brightness")
                        .and_then(Value::as_f64)
                        .map(|b| b.clamp(0.0, 100.0)),
                    owner: clean_id(item.pointer("/owner/rid")),
                    supports_color: item.get("color").is_some_and(Value::is_object),
                    supports_color_temp: item.get("color_temperature").is_some_and(Value::is_object),
                };
                insert_bounded(&mut self.lights, id, light);
            }
            ResourceKind::Scene => {
                let scene = HueScene {
                    id: id.clone(),
                    name,
                    group: clean_id(item.pointer("/group/rid")),
                };
                insert_bounded(&mut self.scenes, id, scene);
            }
        }
    }

    /// Applies a partial CLIP v2 update: only the fields present change.
    fn update(&mut self, kind: ResourceKind, item: &Value) {
        let Some(id) = clean_id(item.get("id")) else {
            return;
        };
        let metadata = item.get("metadata");
        let name = clean_text(metadata.and_then(|m| m.get("name")));
        let archetype = clean_text(metadata.and_then(|m| m.get("archetype")));
        match kind {
            ResourceKind::Room | ResourceKind::Zone => {
                let map = if kind == ResourceKind::Room {
                    &mut self.rooms
                } else {
                    &mut self.zones
                };
                if let Some(group) = map.get_mut(&id) {
                    if let Some(name) = name {
                        group.name = name;
                    }
                    if archetype.is_some() {
                        group.archetype = archetype;
                    }
                    if item.get("children").is_some() {
                        group.children = refs(item.get("children"));
                    }
                    if item.get("services").is_some() {
                        group.grouped_light = grouped_light(item.get("services"));
                    }
                }
            }
            ResourceKind::Light => {
                if let Some(light) = self.lights.get_mut(&id) {
                    if let Some(name) = name {
                        light.name = name;
                    }
                    if archetype.is_some() {
                        light.archetype = archetype;
                    }
                    if let Some(on) = item.pointer("/on/on").and_then(Value::as_bool) {
                        light.on = on;
                    }
                    if let Some(b) = item.pointer("/dimming/brightness").and_then(Value::as_f64) {
                        light.brightness = Some(b.clamp(0.0, 100.0));
                    }
                    // An update names only what changed: a color service seen is kept.
                    if item.get("color").is_some_and(Value::is_object) {
                        light.supports_color = true;
                    }
                    if item.get("color_temperature").is_some_and(Value::is_object) {
                        light.supports_color_temp = true;
                    }
                }
            }
            ResourceKind::Scene => {
                if let Some(scene) = self.scenes.get_mut(&id) {
                    if let Some(name) = name {
                        scene.name = name;
                    }
                }
            }
        }
    }

    fn remove(&mut self, kind: ResourceKind, item: &Value) {
        let Some(id) = clean_id(item.get("id")) else {
            return;
        };
        match kind {
            ResourceKind::Room => self.rooms.remove(&id).map(|_| ()),
            ResourceKind::Zone => self.zones.remove(&id).map(|_| ()),
            ResourceKind::Light => self.lights.remove(&id).map(|_| ()),
            ResourceKind::Scene => self.scenes.remove(&id).map(|_| ()),
        };
    }

    /// Applies the `data:` of one event-stream message: a JSON array of
    /// `{"type": "update" | "add" | "delete", "data": [resource, …]}`. Returns whether it parsed.
    pub fn apply_event(&mut self, data: &str) -> bool {
        let Ok(Value::Array(events)) = serde_json::from_str::<Value>(data) else {
            return false;
        };
        for event in events.iter().take(MAX_RESOURCES_PER_TYPE) {
            let action = event.get("type").and_then(Value::as_str);
            let items = event.get("data").and_then(Value::as_array);
            let (Some(action), Some(items)) = (action, items) else {
                continue;
            };
            for item in items.iter().take(MAX_RESOURCES_PER_TYPE) {
                let Some(kind) = item.get("type").and_then(Value::as_str).and_then(ResourceKind::of)
                else {
                    continue;
                };
                match action {
                    "update" => self.update(kind, item),
                    "add" => self.upsert(kind, item),
                    "delete" => self.remove(kind, item),
                    _ => {}
                }
            }
        }
        self.updated_at = Some(Utc::now());
        true
    }
}

// ---------------------------------------------------------------------------------------------
// Server-sent events
// ---------------------------------------------------------------------------------------------

/// Why an event stream is given up and reopened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseError {
    LineTooLong,
    EventTooLarge,
}

/// A bounded `text/event-stream` parser: keeps `data:` lines and yields each complete event's data.
#[derive(Debug, Default)]
pub struct SseParser {
    line: Vec<u8>,
    data: String,
    has_data: bool,
}

impl SseParser {
    /// Feeds bytes; returns the data of every event they completed.
    ///
    /// # Errors
    /// When a line or an event exceeds its bound. The parser should be dropped then.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<String>, SseError> {
        let mut events = Vec::new();
        for &byte in bytes {
            if byte != b'\n' {
                if self.line.len() >= MAX_SSE_LINE_BYTES {
                    return Err(SseError::LineTooLong);
                }
                self.line.push(byte);
                continue;
            }
            if self.line.last() == Some(&b'\r') {
                self.line.pop();
            }
            let line = std::mem::take(&mut self.line);
            if line.is_empty() {
                if self.has_data {
                    events.push(std::mem::take(&mut self.data));
                    self.has_data = false;
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix(b"data:") {
                let rest = rest.strip_prefix(b" ").unwrap_or(rest);
                let rest = String::from_utf8_lossy(rest);
                if self.data.len() + rest.len() + 1 > MAX_SSE_EVENT_BYTES {
                    return Err(SseError::EventTooLarge);
                }
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(&rest);
                self.has_data = true;
            }
            // `id:`, `event:`, `retry:` and `:` comments are not needed.
        }
        Ok(events)
    }
}

/// A bridge's live state, shared with readers.
#[derive(Debug, Default)]
pub struct HueLiveState {
    snapshot: RwLock<HueSnapshot>,
    connected: AtomicBool,
}

impl HueLiveState {
    #[must_use]
    pub fn snapshot(&self) -> HueSnapshot {
        self.snapshot
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether the event stream is open now.
    #[must_use]
    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }

    fn replace(&self, snapshot: HueSnapshot) {
        *self
            .snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = snapshot;
    }

    fn apply(&self, data: &str) {
        self.snapshot
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .apply_event(data);
    }
}

/// The running event-stream task of one bridge.
#[derive(Debug)]
pub struct HueLiveHandle {
    state: Arc<HueLiveState>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl HueLiveHandle {
    #[must_use]
    pub fn state(&self) -> &Arc<HueLiveState> {
        &self.state
    }

    /// Stops the task and waits for it (at most a few seconds).
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        let mut task = self.task;
        if tokio::time::timeout(STOP_TIMEOUT, &mut task).await.is_err() {
            task.abort();
        }
    }

    /// Whether the task has ended.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

/// Issue #66: asked by the live task after [`RELOCATE_AFTER_FAILURES`] unreachable attempts in a
/// row; answers a client for the same paired bridge at its new address (see [`relocate_bridge`]),
/// or `None` to keep trying the old one.
pub type HueRelocate =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Option<HueBridgeClient>> + Send>> + Send + Sync>;

/// Starts keeping a snapshot of the bridge current: hydrates it (unless `initial` is given),
/// follows the event stream, and on any failure waits (1 s, doubling to 60 s), re-reads the full
/// state and reopens the stream, until stopped.
#[must_use]
pub fn spawn_live(client: HueBridgeClient, initial: Option<HueSnapshot>) -> HueLiveHandle {
    spawn_live_healing(client, initial, None)
}

/// [`spawn_live`], and (Issue #66) after [`RELOCATE_AFTER_FAILURES`] unreachable or timed-out
/// attempts in a row, asks `relocate` for a client at the bridge's new address and follows the
/// bridge there.
#[must_use]
pub fn spawn_live_healing(
    client: HueBridgeClient,
    initial: Option<HueSnapshot>,
    relocate: Option<HueRelocate>,
) -> HueLiveHandle {
    let state = Arc::new(HueLiveState::default());
    let hydrated = initial.is_some();
    if let Some(initial) = initial {
        state.replace(initial);
    }
    let (stop, stopped) = watch::channel(false);
    let task = tokio::spawn(live_loop(
        client,
        Arc::clone(&state),
        stopped,
        hydrated,
        relocate,
    ));
    HueLiveHandle { state, stop, task }
}

/// Issue #66: finds the paired bridge of `credentials` again at a new LAN address after a DHCP
/// lease moved it, from a scan's `discovered` bridges.
///
/// Only a bridge that announced the sealed `bridge_id`, at a valid LAN unicast address other than
/// `sealed_ip`, is tried, through [`HueBridgeClient::connected`]: the very same verifier as at the
/// sealed address (certificate CN equal to the sealed bridge ID, and the sealed SPKI pin or a
/// chain to `anchors`), so the `hue-application-key` header is written only after that bridge's
/// certificate was accepted. A candidate counts only once a full `GET /clip/v2` read succeeded.
/// An impostor that merely announces the ID is refused in the handshake and never sees the key.
///
/// `endpoint_of` makes the endpoint of an address ([`HueEndpoint::lan`] in production; it refuses
/// any address that is not a LAN unicast one).
pub async fn relocate_bridge(
    discovered: &[DiscoveredBridge],
    sealed_ip: IpAddr,
    credentials: &HueCredentials,
    anchors: &HueTrustAnchors,
    endpoint_of: impl Fn(IpAddr) -> Result<HueEndpoint, HueError>,
) -> Option<(IpAddr, HueBridgeClient)> {
    let sealed_id = crate::lan_guard::normalize_bridge_id(&credentials.bridge_id)?;
    let mut tried: Vec<IpAddr> = Vec::new();
    for bridge in discovered {
        if tried.len() >= MAX_RELOCATE_CANDIDATES {
            break;
        }
        let ip = bridge.ip;
        if ip == sealed_ip
            || tried.contains(&ip)
            || !is_lan_unicast_ip(ip)
            || crate::lan_guard::normalize_bridge_id(&bridge.bridge_id).as_deref()
                != Some(sealed_id.as_str())
        {
            continue;
        }
        tried.push(ip);
        let Ok(endpoint) = endpoint_of(ip) else {
            continue;
        };
        let Ok(client) = HueBridgeClient::connected(endpoint, credentials, anchors.clone()) else {
            continue;
        };
        match tokio::time::timeout(RELOCATE_PROBE_TIMEOUT, client.fetch_snapshot()).await {
            Ok(Ok(_)) => return Some((ip, client)),
            Ok(Err(err)) => {
                tracing::debug!(error = %err, "a rediscovered Hue bridge address was refused");
            }
            Err(_) => tracing::debug!("a rediscovered Hue bridge address did not answer in time"),
        }
    }
    None
}

/// Resolves once `stopped` is true or its sender is gone.
async fn until_stopped(stopped: &mut watch::Receiver<bool>) {
    let _ = stopped.wait_for(|stop| *stop).await;
}

/// Issue #66: whether a failure says nothing answers at the address (rather than a refusal).
const fn is_unreachable(err: HueError) -> bool {
    matches!(err, HueError::Unreachable | HueError::Timeout)
}

async fn live_loop(
    mut client: HueBridgeClient,
    state: Arc<HueLiveState>,
    mut stopped: watch::Receiver<bool>,
    mut hydrated: bool,
    relocate: Option<HueRelocate>,
) {
    let mut backoff = BACKOFF_START;
    // Issue #66: unreachable attempts in a row at the current address.
    let mut unreachable: u32 = 0;
    loop {
        if unreachable >= RELOCATE_AFTER_FAILURES {
            unreachable = 0;
            if let Some(relocate) = &relocate {
                let moved = tokio::select! {
                    () = until_stopped(&mut stopped) => break,
                    moved = relocate() => moved,
                };
                if let Some(moved) = moved {
                    client = moved;
                    hydrated = false;
                    backoff = BACKOFF_START;
                }
            }
        }
        if *stopped.borrow() {
            break;
        }
        if !hydrated {
            let fetched = tokio::select! {
                () = until_stopped(&mut stopped) => break,
                fetched = client.fetch_snapshot() => fetched,
            };
            match fetched {
                Ok(snapshot) => {
                    unreachable = 0;
                    state.replace(snapshot);
                }
                Err(err) => {
                    tracing::debug!(error = %err, "Hue bridge state could not be read");
                    unreachable = if is_unreachable(err) { unreachable + 1 } else { 0 };
                    if wait_or_stop(&mut stopped, &mut backoff).await {
                        break;
                    }
                    continue;
                }
            }
        }
        // Whatever happens next, the state is re-read before the stream is followed again.
        hydrated = false;
        let opened = tokio::select! {
            () = until_stopped(&mut stopped) => break,
            opened = client.open_event_stream() => opened,
        };
        match opened {
            Ok(response) => {
                unreachable = 0;
                state.connected.store(true, Ordering::SeqCst);
                backoff = BACKOFF_START;
                let stop = follow_stream(response, &state, &mut stopped).await;
                state.connected.store(false, Ordering::SeqCst);
                if stop {
                    break;
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "Hue event stream could not be opened");
                unreachable = if is_unreachable(err) { unreachable + 1 } else { 0 };
            }
        }
        if wait_or_stop(&mut stopped, &mut backoff).await {
            break;
        }
    }
    state.connected.store(false, Ordering::SeqCst);
}

/// Sleeps for `backoff` (then doubles it). Returns `true` if stopped meanwhile.
async fn wait_or_stop(stopped: &mut watch::Receiver<bool>, backoff: &mut Duration) -> bool {
    let wait = *backoff;
    *backoff = (*backoff * 2).min(BACKOFF_MAX);
    tokio::select! {
        () = until_stopped(stopped) => true,
        () = tokio::time::sleep(wait) => false,
    }
}

/// Reads events until the stream ends, fails, idles too long or is stopped (`true`).
async fn follow_stream(
    mut response: reqwest::Response,
    state: &HueLiveState,
    stopped: &mut watch::Receiver<bool>,
) -> bool {
    let mut parser = SseParser::default();
    loop {
        let chunk = tokio::select! {
            () = until_stopped(stopped) => return true,
            chunk = tokio::time::timeout(SSE_IDLE_TIMEOUT, response.chunk()) => chunk,
        };
        let Ok(Ok(Some(chunk))) = chunk else {
            return false;
        };
        match parser.feed(&chunk) {
            Ok(events) => {
                for data in events {
                    state.apply(&data);
                }
            }
            Err(err) => {
                tracing::debug!(?err, "Hue event stream exceeded its bounds; reopening");
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests;
