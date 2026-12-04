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
    room::{decode32, hourly_rooms},
    DeviceRegistry, Error, IdentityPublicKey, Result, RoomId, MAX_CLOCK_SKEW_SECS, PIN_TTL_SECS,
    QR_TTL_SECS,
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
    pub(crate) generation: u64,
}

impl QrOffer {
    /// Issues an offer that [`DeviceRegistry::revoke_all`] on the same registry cancels.
    pub fn issue(
        registry: &DeviceRegistry,
        now: u64,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Self {
        Self {
            generation: registry.generation(),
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

    pub(crate) fn ensure_usable(&self, registry: &DeviceRegistry, now: u64) -> Result<()> {
        if self.generation != registry.generation() {
            return Err(Error::PairingCancelled);
        }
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
        let relay_url = relay_url.trim_end_matches('/');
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

/// `N` independent, uniformly random ASCII digits.
fn random_digits<const N: usize>(rng: &mut (impl CryptoRng + RngCore)) -> Zeroizing<[u8; N]> {
    let mut digits = Zeroizing::new([0u8; N]);
    for digit in digits.iter_mut() {
        // Rejecting 250..=255 keeps all ten digits equally likely.
        *digit = loop {
            let [byte] = *crypto::random(rng);
            if byte < 250 {
                break b'0' + byte % 10;
            }
        };
    }
    digits
}

fn parse_digits<const N: usize>(s: &str) -> Result<Zeroizing<[u8; N]>> {
    match s.as_bytes().try_into() {
        Ok(digits) if s.bytes().all(|b| b.is_ascii_digit()) => Ok(Zeroizing::new(digits)),
        _ => Err(Error::InvalidPairingCode),
    }
}

fn as_str(digits: &[u8]) -> &str {
    core::str::from_utf8(digits).expect("digits are ASCII")
}

/// Public 4-digit locator of the room a [`PinOffer`] waits in.
///
/// It is drawn independently of the [`PinCode`] and says nothing about it. Anyone can try all 10^4
/// nameplates, so it provides no security whatsoever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nameplate([u8; 4]);

impl Nameplate {
    /// Rooms for the current and the previous hour, current first:
    /// `HKDF-SHA256(nameplate, "core-e2ee/v1 pin-room" || utc_hour_bucket)`.
    pub fn rooms(&self, now: u64) -> [RoomId; 2] {
        hourly_rooms(&self.0, b"core-e2ee/v1 pin-room", now)
    }
}

impl fmt::Display for Nameplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(as_str(&self.0))
    }
}

/// The secret 6 digits of a pairing code. Deliberately not `Clone`: one value, one attempt.
pub struct PinCode(Zeroizing<[u8; 6]>);

impl PinCode {
    /// SPAKE2 password: `room_id || code`.
    pub(crate) fn password(&self, room: &RoomId) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([room.as_bytes().as_slice(), self.0.as_slice()].concat())
    }
}

impl FromStr for PinCode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        parse_digits(s).map(Self)
    }
}

/// What the user types on the device: `<nameplate>-<pin>`, for example `4821-739204`.
#[derive(Debug)]
pub struct ManualCode {
    pub nameplate: Nameplate,
    pub pin: PinCode,
}

impl FromStr for ManualCode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let (nameplate, pin) = s.split_once('-').ok_or(Error::InvalidPairingCode)?;
        Ok(Self {
            nameplate: Nameplate(*parse_digits(nameplate)?),
            pin: pin.parse()?,
        })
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
///
/// Nameplates are short enough to collide. If the relay reports a room as occupied, issue a new
/// offer rather than waiting.
pub struct PinOffer {
    nameplate: Nameplate,
    rooms: [RoomId; 2],
    pin: Option<PinCode>,
    pub(crate) expires_at: u64,
    pub(crate) generation: u64,
}

impl PinOffer {
    /// Issues an offer that [`DeviceRegistry::revoke_all`] on the same registry cancels.
    pub fn issue(
        registry: &DeviceRegistry,
        now: u64,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Self {
        let nameplate = Nameplate(*random_digits(rng));
        Self {
            nameplate,
            rooms: nameplate.rooms(now),
            pin: Some(PinCode(random_digits(rng))),
            expires_at: now.saturating_add(PIN_TTL_SECS),
            generation: registry.generation(),
        }
    }

    pub fn nameplate(&self) -> Nameplate {
        self.nameplate
    }

    /// Rooms to wait in, fixed when the offer was issued. An attempt in either burns the code.
    pub fn rooms(&self) -> &[RoomId; 2] {
        &self.rooms
    }

    /// `<nameplate>-<pin>` to show to the user, or `None` once burned.
    pub fn display_code(&self) -> Option<Zeroizing<String>> {
        let pin = as_str(self.pin.as_ref()?.0.as_slice());
        Some(Zeroizing::new(format!("{}-{pin}", self.nameplate)))
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Takes the code out for one attempt. It is gone even if this fails.
    pub(crate) fn burn(
        &mut self,
        room: &RoomId,
        registry: &DeviceRegistry,
        now: u64,
    ) -> Result<PinCode> {
        let pin = self.pin.take().ok_or(Error::PairingConsumed)?;
        if self.generation != registry.generation() {
            return Err(Error::PairingCancelled);
        }
        if now >= self.expires_at {
            return Err(Error::PairingExpired);
        }
        if !self.rooms.contains(room) {
            return Err(Error::UnknownRoom);
        }
        Ok(pin)
    }
}

impl fmt::Debug for PinOffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinOffer")
            .field("burned", &self.pin.is_none())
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
        let offer = QrOffer::issue(&DeviceRegistry::new(), NOW, &mut rng);
        let pk = crate::Identity::generate(&mut rng).public_key();
        let url = offer.url("https://app.example", RELAY, &pk).unwrap();
        let slashes = offer.url("https://app.example/", &format!("{RELAY}/"), &pk);
        assert_eq!(slashes.unwrap(), url, "trailing slashes do not matter");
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
    fn manual_code_parsing_is_strict() {
        for bad in [
            "",
            "-",
            "739204",
            "4821739204",
            "4821-73920",
            "4821-7392041",
            "482-739204",
            "48210-739204",
            "4821-73920a",
            "4821--39204",
            "4821 -739204",
            "１-739204",
        ] {
            let error = bad.parse::<ManualCode>().unwrap_err();
            assert_eq!(error, Error::InvalidPairingCode, "{bad}");
        }
        let code: ManualCode = "0021-009204".parse().unwrap();
        assert_eq!(code.nameplate.to_string(), "0021");
        assert_eq!(code.pin.0.as_slice(), b"009204");
    }

    #[test]
    fn displayed_code_leads_back_to_the_offer() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let mut offer = PinOffer::issue(&DeviceRegistry::new(), NOW, &mut rng);
        let typed: ManualCode = offer.display_code().unwrap().parse().unwrap();
        assert_eq!(typed.nameplate, offer.nameplate());
        assert_eq!(typed.nameplate.rooms(NOW), *offer.rooms());
        let pin = offer
            .burn(&offer.rooms()[0].clone(), &DeviceRegistry::new(), NOW)
            .unwrap();
        assert!(pin.0 == typed.pin.0);
        assert!(offer.display_code().is_none());
    }

    /// The device's clock may be in the hour before or after the daemon's.
    #[test]
    fn nameplate_rooms_overlap_across_an_hour_boundary() {
        let plate = Nameplate(*b"4821");
        let [current, previous] = plate.rooms(NOW);
        assert_eq!(plate.rooms(NOW - 3600)[0], previous);
        assert_eq!(plate.rooms(NOW + 3600)[1], current);
        assert!(!plate.rooms(NOW + 7200).contains(&current));
        assert_ne!(Nameplate(*b"4822").rooms(NOW)[0], current);
    }

    /// Every digit position is uniform, and no PIN digit can be predicted from a nameplate digit.
    #[test]
    fn nameplate_and_pin_are_uniform_and_independent() {
        const DRAWS: usize = 20_000;
        let mut rng = ChaCha20Rng::seed_from_u64(4);
        let registry = DeviceRegistry::new();
        let mut joint = [[[[0u32; 10]; 10]; 6]; 4];
        for _ in 0..DRAWS {
            let offer = PinOffer::issue(&registry, NOW, &mut rng);
            let pin = offer.pin.as_ref().unwrap().0.as_slice();
            for (by_plate, plate_digit) in joint.iter_mut().zip(offer.nameplate.0) {
                for (table, pin_digit) in by_plate.iter_mut().zip(pin) {
                    table[usize::from(plate_digit - b'0')][usize::from(pin_digit - b'0')] += 1;
                }
            }
        }
        // 200 expected per digit pair with a standard deviation of 14; allow six of them.
        for count in joint.iter().flatten().flatten().flatten() {
            assert!((115..=285).contains(count), "{count}");
        }
    }

    #[test]
    fn secrets_are_not_in_debug_output() {
        let (offer, url) = url();
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let pin = PinOffer::issue(&DeviceRegistry::new(), NOW, &mut rng);
        let code = pin.display_code().unwrap()[5..].to_owned();
        let typed: ManualCode = pin.display_code().unwrap().parse().unwrap();
        let psk = Base64UrlUnpadded::encode_string(offer.psk.as_slice());
        let invite = QrInvite::parse(&url, NOW);
        let debug = format!("{offer:?}{invite:?}{pin:?}{typed:?}");
        for secret in [code, psk, offer.room().to_string()] {
            assert!(!debug.contains(&secret));
        }
    }
}
