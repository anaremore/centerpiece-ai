use core::{fmt, fmt::Write as _, str::FromStr};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use base64ct::{Base64UrlUnpadded, Encoding};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::{
    crypto::{self, Secret},
    room::decode32,
    Error, IdentityPublicKey, Result, RoomId, MAX_CLOCK_SKEW_SECS, PIN_TTL_SECS, QR_TTL_SECS,
};

/// Daemon side of QR pairing: a single-use 256-bit secret valid for [`QR_TTL_SECS`].
///
/// The offer is spent by the first handshake that proves knowledge of the secret. Failed handshakes
/// leave it usable, because a 256-bit secret cannot be guessed and spending it on junk would only
/// help a relay deny service.
pub struct QrOffer {
    room: RoomId,
    pub(crate) psk: Secret,
    pub(crate) expires_at: u64,
    pub(crate) spent: Arc<AtomicBool>,
}

impl QrOffer {
    pub fn issue(now: u64, rng: &mut (impl CryptoRng + RngCore)) -> Self {
        Self {
            room: RoomId::random(rng),
            psk: crypto::random(rng),
            expires_at: now.saturating_add(QR_TTL_SECS),
            spent: Arc::default(),
        }
    }

    pub fn room(&self) -> &RoomId {
        &self.room
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub(crate) fn ensure_usable(&self, now: u64) -> Result<()> {
        if self.spent.load(Ordering::SeqCst) {
            return Err(Error::PairingConsumed);
        }
        if now >= self.expires_at {
            return Err(Error::PairingExpired);
        }
        Ok(())
    }

    /// The URL to show as a QR code. `app_url` is the web app's base (`https://host[/path]`).
    ///
    /// Every parameter sits in the fragment, which browsers do not send to any server.
    pub fn url(
        &self,
        app_url: &str,
        relay_url: &str,
        daemon_pk: &IdentityPublicKey,
    ) -> Result<Zeroizing<String>> {
        let app = app_url.trim_end_matches('/');
        check_app_url(app)?;
        check_relay_url(relay_url)?;
        // Sized up front so that the secret is not left behind in a reallocated buffer.
        let mut url = Zeroizing::new(String::with_capacity(app.len() + relay_url.len() + 256));
        let psk = Zeroizing::new(Base64UrlUnpadded::encode_string(self.psk.as_slice()));
        write!(
            url,
            "{app}/pair#relay={relay_url}&room={}&daemon_pk={}&psk={}&exp={}",
            self.room,
            daemon_pk.to_base64url(),
            *psk,
            self.expires_at,
        )
        .expect("writing to a String cannot fail");
        Ok(url)
    }
}

impl fmt::Debug for QrOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrOffer")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Device side of QR pairing: the validated contents of a scanned URL.
pub struct QrInvite {
    relay_url: String,
    room: RoomId,
    daemon_pk: IdentityPublicKey,
    pub(crate) psk: Secret,
    expires_at: u64,
}

impl QrInvite {
    /// Parses a pairing URL strictly: `https`, no query string, and exactly the five expected
    /// fragment parameters, once each.
    pub fn parse(url: &str, now: u64) -> Result<Self> {
        if url.contains('?') {
            return Err(Error::InvalidPairingUrl("query parameters are not allowed"));
        }
        let (base, fragment) = url
            .split_once('#')
            .ok_or(Error::InvalidPairingUrl("missing fragment"))?;
        let app = base
            .strip_suffix("/pair")
            .ok_or(Error::InvalidPairingUrl("wrong path"))?;
        check_app_url(app)?;

        const KEYS: [&str; 5] = ["relay", "room", "daemon_pk", "psk", "exp"];
        let mut values = [None; KEYS.len()];
        for pair in fragment.split('&') {
            let (key, value) = pair
                .split_once('=')
                .ok_or(Error::InvalidPairingUrl("malformed parameter"))?;
            let slot = KEYS
                .iter()
                .position(|k| *k == key)
                .ok_or(Error::InvalidPairingUrl("unknown parameter"))?;
            if values[slot].replace(value).is_some() {
                return Err(Error::InvalidPairingUrl("duplicate parameter"));
            }
        }
        let [Some(relay), Some(room), Some(daemon_pk), Some(psk), Some(exp)] = values else {
            return Err(Error::InvalidPairingUrl("missing parameter"));
        };

        check_relay_url(relay)?;
        if !exp.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidPairingUrl("invalid expiry"));
        }
        let invite = Self {
            relay_url: relay.to_owned(),
            room: room.parse()?,
            daemon_pk: IdentityPublicKey::from_bytes(*decode32(daemon_pk)?),
            psk: decode32(psk)?,
            expires_at: exp
                .parse()
                .map_err(|_| Error::InvalidPairingUrl("invalid expiry"))?,
        };
        invite.ensure_fresh(now)?;
        if invite.expires_at - now > QR_TTL_SECS + MAX_CLOCK_SKEW_SECS {
            return Err(Error::InvalidPairingUrl("expiry too far in the future"));
        }
        Ok(invite)
    }

    pub(crate) fn ensure_fresh(&self, now: u64) -> Result<()> {
        if now >= self.expires_at {
            return Err(Error::PairingExpired);
        }
        Ok(())
    }

    pub fn relay_url(&self) -> &str {
        &self.relay_url
    }

    pub fn room(&self) -> &RoomId {
        &self.room
    }

    pub fn daemon_pk(&self) -> &IdentityPublicKey {
        &self.daemon_pk
    }
}

impl fmt::Debug for QrInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrInvite")
            .field("relay_url", &self.relay_url)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// A 6-digit pairing code.
#[derive(Clone)]
pub struct PinCode(Zeroizing<[u8; 6]>);

impl PinCode {
    fn generate(rng: &mut (impl CryptoRng + RngCore)) -> Self {
        // Rejection sampling keeps all 10^6 codes equally likely.
        const LIMIT: u32 = u32::MAX - u32::MAX % 1_000_000;
        let mut value = loop {
            let candidate = rng.next_u32();
            if candidate < LIMIT {
                break candidate % 1_000_000;
            }
        };
        let mut digits = Zeroizing::new([0u8; 6]);
        for digit in digits.iter_mut().rev() {
            *digit = b'0' + (value % 10) as u8;
            value /= 10;
        }
        Self(digits)
    }

    /// The digits, for display to the user.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.0.as_slice()).expect("digits are ASCII")
    }

    /// SPAKE2 password: `room_id || code`.
    pub(crate) fn password(&self, room: &RoomId) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([room.as_bytes().as_slice(), self.0.as_slice()].concat())
    }
}

impl FromStr for PinCode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let digits: [u8; 6] = s.as_bytes().try_into().map_err(|_| Error::InvalidPin)?;
        if !digits.iter().all(u8::is_ascii_digit) {
            return Err(Error::InvalidPin);
        }
        Ok(Self(Zeroizing::new(digits)))
    }
}

impl fmt::Debug for PinCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PinCode(..)")
    }
}

/// Daemon side of manual pairing: one 6-digit code, good for a single attempt within
/// [`PIN_TTL_SECS`].
///
/// The code is burned as soon as an attempt starts, before anything derived from it is sent. That
/// covers a failed key confirmation, a peer that walks away after testing its guess, and parallel
/// attempts. Issue a new offer only on a user action, never automatically.
pub struct PinOffer {
    room: RoomId,
    code: Option<PinCode>,
    pub(crate) expires_at: u64,
}

impl PinOffer {
    pub fn issue(now: u64, rng: &mut (impl CryptoRng + RngCore)) -> Self {
        Self {
            room: RoomId::random(rng),
            code: Some(PinCode::generate(rng)),
            expires_at: now.saturating_add(PIN_TTL_SECS),
        }
    }

    pub fn room(&self) -> &RoomId {
        &self.room
    }

    /// The code to display, or `None` once burned.
    pub fn code(&self) -> Option<&PinCode> {
        self.code.as_ref()
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub(crate) fn burn(&mut self, now: u64) -> Result<PinCode> {
        let code = self.code.take().ok_or(Error::PairingConsumed)?;
        if now >= self.expires_at {
            return Err(Error::PairingExpired);
        }
        Ok(code)
    }
}

impl fmt::Debug for PinOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinOffer")
            .field("burned", &self.code.is_none())
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

fn check_app_url(url: &str) -> Result<()> {
    url.strip_prefix("https://")
        .and_then(url_host)
        .map(|_| ())
        .ok_or(Error::InvalidPairingUrl("app must be a plain https URL"))
}

/// Accepts `wss://`, and plaintext `ws://` only to this machine, for local testing.
fn check_relay_url(url: &str) -> Result<()> {
    let valid = if let Some(rest) = url.strip_prefix("wss://") {
        url_host(rest).is_some()
    } else {
        url.strip_prefix("ws://")
            .and_then(url_host)
            .is_some_and(|host| ["127.0.0.1", "[::1]", "localhost"].contains(&host))
    };
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidPairingUrl("relay must be a plain wss URL"))
    }
}

/// Host of `host[:port][/path]`. The narrow character set rules out userinfo, queries, escapes and
/// anything that could end a fragment parameter early.
fn url_host(rest: &str) -> Option<&str> {
    if !rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~:/[]".contains(&b))
    {
        return None;
    }
    let authority = rest.split('/').next()?;
    let host_end = match authority.strip_prefix('[') {
        Some(v6) => v6.find(']')? + 2,
        None => authority.find(':').unwrap_or(authority.len()),
    };
    let (host, port) = authority.split_at(host_end);
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| p.parse::<u16>().is_ok_and(|port| port != 0));
    (!host.is_empty() && port_ok).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    const NOW: u64 = 1_800_000_000;
    const RELAY: &str = "wss://relay.example:443";

    fn url() -> (QrOffer, String) {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let offer = QrOffer::issue(NOW, &mut rng);
        let pk = crate::Identity::generate(&mut rng).public_key();
        let url = offer.url("https://app.example", RELAY, &pk).unwrap();
        (offer, url.to_string())
    }

    #[test]
    fn qr_url_round_trips_with_secrets_only_in_the_fragment() {
        let (offer, url) = url();
        let (base, fragment) = url.split_once('#').unwrap();
        assert_eq!(base, "https://app.example/pair");
        let keys: Vec<_> = fragment
            .split('&')
            .map(|p| p.split_once('=').unwrap().0)
            .collect();
        assert_eq!(keys, ["relay", "room", "daemon_pk", "psk", "exp"]);

        let invite = QrInvite::parse(&url, NOW).unwrap();
        assert_eq!(invite.relay_url(), RELAY);
        assert_eq!(invite.room(), offer.room());
        assert!(invite.psk == offer.psk);
        assert_eq!(invite.expires_at, NOW + 120);
    }

    #[test]
    fn rejects_every_url_deviation() {
        let (_, url) = url();
        let (base, fragment) = url.split_once('#').unwrap();
        let bad = [
            url.replace('#', "?"),
            url.replace('#', "?x=1#"),
            format!("{url}?x=1"),
            url.replace("https://", "http://"),
            url.replace("app.example", "app.example@evil.example"),
            url.replace("/pair", "/pair2"),
            url.replace(RELAY, "ws://relay.example:443"),
            url.replace(RELAY, "ws://127.0.0.1.evil.example"),
            url.replace(RELAY, "wss://"),
            url.replace(RELAY, "wss://relay.example:99999"),
            url.replace(RELAY, "https://relay.example"),
            url.replace("&exp=", "&exp=+"),
            url.replace("&exp=", "&ttl="),
            format!("{url}&psk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            format!("{url}&extra=1"),
            format!("{url}="),
            url.replace("&psk=", "&psk=A"),
            base.to_owned(),
            format!("{base}#"),
            format!("{base}#{}", fragment.split_once('&').unwrap().1),
        ];
        for candidate in bad {
            assert_ne!(candidate, url);
            assert!(
                QrInvite::parse(&candidate, NOW).is_err(),
                "accepted {candidate}"
            );
        }
    }

    #[test]
    fn qr_ttl_is_bounded_on_the_device_too() {
        let (_, url) = url();
        assert!(QrInvite::parse(&url, NOW + 119).is_ok());
        assert_eq!(
            QrInvite::parse(&url, NOW + 120).unwrap_err(),
            Error::PairingExpired
        );
        assert!(QrInvite::parse(&url, NOW - MAX_CLOCK_SKEW_SECS).is_ok());
        assert!(QrInvite::parse(&url, NOW - MAX_CLOCK_SKEW_SECS - 1).is_err());
    }

    #[test]
    fn loopback_relay_may_be_plaintext() {
        for relay in ["ws://127.0.0.1:8080", "ws://[::1]:8080", "ws://localhost"] {
            assert!(check_relay_url(relay).is_ok(), "{relay}");
        }
    }

    #[test]
    fn pin_parsing_is_strict() {
        for bad in ["", "12345", "1234567", "12345a", " 12345", "１２"] {
            assert_eq!(bad.parse::<PinCode>().unwrap_err(), Error::InvalidPin);
        }
        assert_eq!("012345".parse::<PinCode>().unwrap().as_str(), "012345");
    }

    #[test]
    fn secrets_are_not_in_debug_output() {
        let (offer, url) = url();
        let pin = PinOffer::issue(NOW, &mut ChaCha20Rng::seed_from_u64(2));
        let code = pin.code().unwrap().as_str().to_owned();
        let psk = Base64UrlUnpadded::encode_string(offer.psk.as_slice());
        let invite = QrInvite::parse(&url, NOW);
        let debug = format!("{offer:?}{invite:?}{pin:?}{:?}", pin.code());
        for secret in [code, psk, offer.room().to_string()] {
            assert!(!debug.contains(&secret));
        }
    }
}
