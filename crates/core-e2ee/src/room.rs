use core::{fmt, str::FromStr};

use base64ct::{Base64UrlUnpadded, Encoding};
use rand_core::{CryptoRng, RngCore};

use crate::{
    crypto::{self, Secret},
    Error, Result,
};

/// Length of one room-id epoch.
pub const ROOM_BUCKET_SECS: u64 = 3600;

/// Opaque 256-bit relay rendezvous point. `Display` gives its 43-character base64url wire form.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RoomId([u8; 32]);

impl RoomId {
    /// A fresh unlinkable room, used for pairing.
    pub fn random(rng: &mut (impl CryptoRng + RngCore)) -> Self {
        Self(*crypto::random(rng))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for RoomId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&Base64UrlUnpadded::encode_string(&self.0))
    }
}

/// Knowing a room id is enough to occupy it, so it stays out of debug output.
impl fmt::Debug for RoomId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoomId(..)")
    }
}

impl FromStr for RoomId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        decode32(s).map(|bytes| Self(*bytes))
    }
}

/// Strict unpadded base64url of exactly 32 bytes.
pub(crate) fn decode32(s: &str) -> Result<Secret> {
    let mut out = Secret::default();
    match Base64UrlUnpadded::decode(s, &mut *out) {
        Ok(bytes) if bytes.len() == 32 => Ok(out),
        _ => Err(Error::InvalidEncoding),
    }
}

/// `HKDF-SHA256(ikm, label || utc_hour_bucket)` for the current and the previous hour.
pub(crate) fn hourly_rooms(ikm: &[u8], label: &[u8], now: u64) -> [RoomId; 2] {
    let prk = crypto::extract(&[], ikm);
    let room = |hour: u64| RoomId(*crypto::expand(&prk, &[label, &hour.to_be_bytes()]));
    let hour = now / ROOM_BUCKET_SECS;
    [room(hour), room(hour.saturating_sub(1))]
}

/// Per-device secret from which both ends derive the rotating rooms they reconnect in.
///
/// Each device gets its own, so revoking one device retires its rooms without touching others.
#[derive(Clone, PartialEq, Eq)]
pub struct RoutingSecret(Secret);

impl RoutingSecret {
    pub fn generate(rng: &mut (impl CryptoRng + RngCore)) -> Self {
        Self(crypto::random(rng))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Secret::new(bytes))
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// Rooms for the current and the previous hour, current first.
    ///
    /// The daemon waits in both; the device tries them in order. The two therefore meet as long as
    /// their clocks put them in the same or adjacent hours.
    pub fn rooms(&self, now: u64) -> [RoomId; 2] {
        hourly_rooms(self.0.as_slice(), b"relay-room", now)
    }

    /// Secret mixed into reconnect handshakes, so that knowing a room and the daemon's public key
    /// is not enough to get an intelligible answer from the daemon.
    pub(crate) fn reconnect_secret(&self) -> Secret {
        let prk = crypto::extract(&[], self.0.as_slice());
        crypto::expand(&prk, &[b"core-e2ee/v1 reconnect"])
    }
}

impl fmt::Debug for RoutingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoutingSecret(..)")
    }
}
