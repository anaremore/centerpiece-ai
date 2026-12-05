//! The device side of `core-e2ee` as plain Rust, so that every rule here is tested natively.
//!
//! Nothing in this module does cryptography of its own: it sequences `core-e2ee` calls, keeps their
//! state between JavaScript calls, and defines the record a paired device keeps.
#![forbid(unsafe_code)]

use core::fmt;

use core_e2ee::{
    ClientAwaitAccept, ClientHandshake, DeviceId, Event, Identity, IdentityPublicKey, ManualCode,
    PairedDaemon, QrInvite, RoomId, RoutingSecret, Session,
};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

/// Version byte in front of an exported [`PairedDevice`].
pub const RECORD_VERSION: u8 = 1;
/// `version || identity seed || daemon public key || routing secret`.
pub const RECORD_LEN: usize = 1 + 32 + 32 + 32;
/// Largest unix time a JavaScript number holds exactly.
const MAX_SAFE_TIME: f64 = 9_007_199_254_740_991.0;

/// What can go wrong. Like [`core_e2ee::Error`], no variant carries secret or peer-chosen data, so
/// codes can be shown and logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapError {
    E2ee(core_e2ee::Error),
    /// `now` was not a finite, non-negative number of seconds.
    InvalidTime,
    /// A call that the current state does not allow, such as a second `respond`.
    InvalidState,
    /// The room is not one this device or code may use at this time.
    WrongRoom,
    /// A stored device record of the wrong length or version.
    InvalidRecord,
}

impl From<core_e2ee::Error> for WrapError {
    fn from(error: core_e2ee::Error) -> Self {
        Self::E2ee(error)
    }
}

impl WrapError {
    /// Stable `snake_case` code for JavaScript.
    pub fn code(self) -> &'static str {
        use core_e2ee::Error as E;
        match self {
            Self::InvalidTime => "invalid_time",
            Self::InvalidState => "invalid_state",
            Self::WrongRoom => "wrong_room",
            Self::InvalidRecord => "invalid_record",
            Self::E2ee(error) => match error {
                E::InvalidPairingUrl(_) => "invalid_pairing_url",
                E::InvalidPairingCode => "invalid_pairing_code",
                E::InvalidEncoding => "invalid_encoding",
                E::Malformed => "malformed",
                E::UnsupportedVersion => "unsupported_version",
                E::AuthenticationFailed => "authentication_failed",
                E::PairingExpired => "pairing_expired",
                E::PairingConsumed => "pairing_consumed",
                E::PairingCancelled => "pairing_cancelled",
                E::UnknownRoom => "unknown_room",
                E::UnknownDevice => "unknown_device",
                E::DeviceAlreadyPaired => "device_already_paired",
                E::DeviceRevoked => "device_revoked",
                E::InvalidDeviceRecord => "invalid_device_record",
                E::UnexpectedFrame => "unexpected_frame",
                E::RekeyRequired => "rekey_required",
                E::MessageTooLarge => "message_too_large",
                E::SequenceExhausted => "sequence_exhausted",
                E::SessionClosed => "session_closed",
                E::SessionAborted => "session_aborted",
                E::Truncated => "truncated",
            },
        }
    }
}

pub type Result<T> = core::result::Result<T, WrapError>;

/// Unix seconds from a JavaScript number (`Date.now() / 1000`), rounded down.
pub fn unix_time(now: f64) -> Result<u64> {
    if now.is_finite() && (0.0..=MAX_SAFE_TIME).contains(&now) {
        Ok(now.floor() as u64)
    } else {
        Err(WrapError::InvalidTime)
    }
}

fn room_strings(rooms: [RoomId; 2]) -> [String; 2] {
    rooms.map(|room| room.to_string())
}

/// `room` parsed, if it is one of `rooms`.
fn pick_room(room: &str, rooms: [RoomId; 2]) -> Result<RoomId> {
    let room: RoomId = room.parse()?;
    if rooms.contains(&room) {
        Ok(room)
    } else {
        Err(WrapError::WrongRoom)
    }
}

/// A scanned `/pair#relay=…` URL, validated by [`QrInvite::parse`]. Good for one
/// [`start`](Self::start).
///
/// Nothing here takes `self` by value: wasm-bindgen turns such a method into one that invalidates the
/// JavaScript object, after which its `free()` throws. One-shot use is tracked inside instead.
pub struct QrPairing {
    invite: Option<QrInvite>,
}

impl QrPairing {
    pub fn parse(url: &str, now: u64) -> Result<Self> {
        Ok(Self {
            invite: Some(QrInvite::parse(url, now)?),
        })
    }

    fn invite(&self) -> Result<&QrInvite> {
        self.invite.as_ref().ok_or(WrapError::InvalidState)
    }

    pub fn relay_url(&self) -> Result<&str> {
        Ok(self.invite()?.relay_url())
    }

    /// The room to join at the relay. Whoever knows it can occupy it, so it is not logged.
    pub fn room(&self) -> Result<String> {
        Ok(self.invite()?.room().to_string())
    }

    /// Generates a fresh device identity and the first handshake message. Spends the pairing,
    /// whatever the outcome; the psk is wiped with it.
    pub fn start(&mut self, now: u64, rng: &mut (impl CryptoRng + RngCore)) -> Result<Handshake> {
        let invite = self.invite.take().ok_or(WrapError::InvalidState)?;
        let identity = Identity::generate(rng);
        let (state, hello) = ClientHandshake::pair_qr(&invite, now, rng)?;
        Ok(Handshake::new(identity, state, hello, true))
    }

    pub fn is_spent(&self) -> bool {
        self.invite.is_none()
    }
}

impl fmt::Debug for QrPairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QrPairing(..)")
    }
}

/// A typed `<nameplate>-<pin>` code. The PIN is good for exactly one [`start`](Self::start).
pub struct PinPairing {
    code: Option<ManualCode>,
}

impl PinPairing {
    pub fn parse(code: &str) -> Result<Self> {
        Ok(Self {
            code: Some(code.parse()?),
        })
    }

    /// The nameplate's rooms for this hour and the previous one, current first. The daemon waits in
    /// the two that were current when it issued the code; try them in order.
    pub fn rooms(&self, now: u64) -> Result<[String; 2]> {
        let code = self.code.as_ref().ok_or(WrapError::InvalidState)?;
        Ok(room_strings(code.nameplate.rooms(now)))
    }

    /// Spends the PIN on one attempt in `room`, whatever the outcome.
    pub fn start(
        &mut self,
        room: &str,
        now: u64,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Handshake> {
        let code = self.code.take().ok_or(WrapError::InvalidState)?;
        let room = pick_room(room, code.nameplate.rooms(now))?;
        let identity = Identity::generate(rng);
        let (state, hello) = ClientHandshake::pair_pin(&room, code.pin, rng);
        Ok(Handshake::new(identity, state, hello, true))
    }

    pub fn is_spent(&self) -> bool {
        self.code.is_none()
    }
}

impl fmt::Debug for PinPairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinPairing")
            .field("spent", &self.is_spent())
            .finish_non_exhaustive()
    }
}

/// What a paired device keeps: its own identity and the daemon it is paired with.
pub struct PairedDevice {
    identity: Identity,
    daemon: PairedDaemon,
}

impl PairedDevice {
    /// The secret record to hand to a key store. The caller must wipe its copy when done.
    pub fn export(&self) -> Zeroizing<[u8; RECORD_LEN]> {
        let mut record = Zeroizing::new([0u8; RECORD_LEN]);
        record[0] = RECORD_VERSION;
        record[1..33].copy_from_slice(self.identity.seed().as_slice());
        record[33..65].copy_from_slice(self.daemon.daemon_pk.as_bytes());
        record[65..].copy_from_slice(self.daemon.routing_secret.expose());
        record
    }

    /// Restores a device from [`export`](Self::export). Wipes `record` in every case.
    pub fn import(record: &mut [u8]) -> Result<Self> {
        let parsed = Self::parse(record);
        record.zeroize();
        parsed
    }

    fn parse(record: &[u8]) -> Result<Self> {
        if record.len() != RECORD_LEN || record[0] != RECORD_VERSION {
            return Err(WrapError::InvalidRecord);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&record[1..33]);
        let mut daemon_pk = [0u8; 32];
        daemon_pk.copy_from_slice(&record[33..65]);
        let mut routing = Zeroizing::new([0u8; 32]);
        routing.copy_from_slice(&record[65..]);
        Ok(Self {
            identity: Identity::from_seed(&seed),
            daemon: PairedDaemon {
                daemon_pk: IdentityPublicKey::from_bytes(daemon_pk),
                routing_secret: RoutingSecret::from_bytes(*routing),
            },
        })
    }

    /// Public id of this device, as the daemon lists it.
    pub fn device_id(&self) -> String {
        DeviceId::from(&self.identity.public_key()).to_string()
    }

    pub fn daemon_pk(&self) -> String {
        self.daemon.daemon_pk.to_base64url()
    }

    /// Rooms to reconnect in at `now`, current hour first.
    pub fn rooms(&self, now: u64) -> [String; 2] {
        room_strings(self.daemon.routing_secret.rooms(now))
    }

    /// Starts an authenticated reconnect in `room`, which must be one of [`rooms`](Self::rooms).
    pub fn reconnect(
        &self,
        room: &str,
        now: u64,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<Handshake> {
        let room = pick_room(room, self.daemon.routing_secret.rooms(now))?;
        let (state, hello) = ClientHandshake::reconnect(&self.daemon, &room, rng);
        let identity = Identity::from_seed(&self.identity.seed());
        Ok(Handshake::new(identity, state, hello, false))
    }
}

impl fmt::Debug for PairedDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedDevice")
            .field("device_id", &self.device_id())
            .finish_non_exhaustive()
    }
}

enum State {
    // Boxed: the ML-KEM key makes this state four times the size of the others.
    AwaitHello(Box<ClientHandshake>),
    AwaitAccept(ClientAwaitAccept),
    /// Finished or failed. Nothing more can be done with this handshake.
    Over,
}

/// One device-side handshake, driven message by message. Any error ends it for good.
pub struct Handshake {
    identity: Identity,
    state: State,
    hello: Vec<u8>,
    pairing: bool,
    paired: Option<PairedDevice>,
}

impl Handshake {
    fn new(identity: Identity, state: ClientHandshake, hello: Vec<u8>, pairing: bool) -> Self {
        Self {
            identity,
            state: State::AwaitHello(Box::new(state)),
            hello,
            pairing,
            paired: None,
        }
    }

    /// The first message, to send as soon as the relay connection is open.
    pub fn hello(&self) -> &[u8] {
        &self.hello
    }

    /// Authenticates the daemon's answer and returns the device's proof.
    pub fn respond(&mut self, daemon_hello: &[u8]) -> Result<Vec<u8>> {
        let State::AwaitHello(state) = std::mem::replace(&mut self.state, State::Over) else {
            return Err(WrapError::InvalidState);
        };
        let (next, finish) = state.respond(daemon_hello, &self.identity)?;
        self.state = State::AwaitAccept(next);
        Ok(finish)
    }

    /// Completes the handshake. After a pairing, [`take_paired`](Self::take_paired) then holds what
    /// the device must store.
    pub fn finish(&mut self, accept: &[u8], now: u64) -> Result<E2eeSession> {
        let State::AwaitAccept(state) = std::mem::replace(&mut self.state, State::Over) else {
            return Err(WrapError::InvalidState);
        };
        let (session, paired) = state.finish(accept, now)?;
        // `core-e2ee` returns a pairing result exactly for the pairing modes; anything else would
        // mean a mix-up between modes, which is not worth a session.
        if paired.is_some() != self.pairing {
            return Err(WrapError::InvalidState);
        }
        if let Some(daemon) = paired {
            let identity = Identity::from_seed(&self.identity.seed());
            self.paired = Some(PairedDevice { identity, daemon });
        }
        Ok(E2eeSession(session))
    }

    pub fn take_paired(&mut self) -> Option<PairedDevice> {
        self.paired.take()
    }
}

impl fmt::Debug for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match self.state {
            State::AwaitHello(_) => "await_hello",
            State::AwaitAccept(_) => "await_accept",
            State::Over => "over",
        };
        f.debug_struct("Handshake")
            .field("state", &state)
            .field("pairing", &self.pairing)
            .finish_non_exhaustive()
    }
}

/// An established session. Fails closed exactly as [`Session`] does.
#[derive(Debug)]
pub struct E2eeSession(Session);

impl E2eeSession {
    pub fn seal(&mut self, plaintext: &[u8], now: u64) -> Result<Vec<u8>> {
        Ok(self.0.seal(plaintext, now)?)
    }

    /// `Some(data)` for a data frame, `None` for the peer's authenticated close.
    pub fn open(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(match self.0.open(frame)? {
            Event::Data(data) => Some(data),
            Event::Close => None,
        })
    }

    pub fn close(&mut self, now: u64) -> Result<Vec<u8>> {
        Ok(self.0.close(now)?)
    }

    /// Call when the socket ends. Fails unless the peer's close arrived first.
    pub fn transport_eof(&mut self) -> Result<()> {
        Ok(self.0.on_transport_eof()?)
    }

    pub fn abort_reason(&self) -> Option<&'static str> {
        self.0
            .abort_reason()
            .map(|error| WrapError::E2ee(error).code())
    }
}

#[cfg(test)]
mod tests {
    use core_e2ee::{DaemonHandshake, DeviceRegistry, PinOffer, QrOffer, Session};
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    use super::*;

    const NOW: u64 = 1_800_000_000;

    struct Daemon {
        identity: Identity,
        registry: DeviceRegistry,
        rng: ChaCha20Rng,
    }

    impl Daemon {
        fn new(seed: u64) -> Self {
            let mut rng = ChaCha20Rng::seed_from_u64(seed);
            Self {
                identity: Identity::generate(&mut rng),
                registry: DeviceRegistry::new(),
                rng,
            }
        }

        fn qr(&mut self) -> (QrOffer, String) {
            let offer = QrOffer::issue(&self.registry, NOW, &mut self.rng);
            let url = offer
                .url(
                    "https://app.example",
                    "wss://relay.example",
                    &self.identity.public_key(),
                )
                .unwrap();
            (offer, url.to_string())
        }

        /// Runs the daemon side of a handshake against `client`.
        fn complete(
            &mut self,
            client: &mut Handshake,
            answer: impl FnOnce(&mut Self, &[u8]) -> core_e2ee::Result<(DaemonHandshake, Vec<u8>)>,
        ) -> Result<(E2eeSession, Session)> {
            let (daemon, m2) = answer(self, client.hello())?;
            let m3 = client.respond(&m2)?;
            let (session, m4) = daemon.finish(&m3, &mut self.registry, NOW, &mut self.rng)?;
            Ok((client.finish(&m4, NOW)?, session))
        }

        fn pair_qr(&mut self, rng: &mut ChaCha20Rng) -> (PairedDevice, E2eeSession, Session) {
            let (offer, url) = self.qr();
            let mut client = QrPairing::parse(&url, NOW)
                .unwrap()
                .start(NOW, rng)
                .unwrap();
            let (device, daemon) = self
                .complete(&mut client, |d, hello| {
                    DaemonHandshake::pair_qr(
                        &offer,
                        &d.registry,
                        &d.identity,
                        hello,
                        NOW,
                        &mut d.rng,
                    )
                })
                .unwrap();
            (client.take_paired().unwrap(), device, daemon)
        }
    }

    fn rng(seed: u64) -> ChaCha20Rng {
        ChaCha20Rng::seed_from_u64(seed)
    }

    fn exchange(device: &mut E2eeSession, daemon: &mut Session) {
        let frame = device.seal(b"request", NOW).unwrap();
        assert_eq!(
            daemon.open(&frame).unwrap(),
            Event::Data(b"request".to_vec())
        );
        let frame = daemon.seal(b"answer", NOW).unwrap();
        assert_eq!(device.open(&frame).unwrap(), Some(b"answer".to_vec()));
    }

    #[test]
    fn qr_pairing_then_reconnect_with_the_exported_record() {
        let mut daemon = Daemon::new(1);
        let mut rng = rng(2);
        let (device, mut session, mut daemon_session) = daemon.pair_qr(&mut rng);
        exchange(&mut session, &mut daemon_session);

        let mut record = *device.export();
        assert_eq!(record[0], RECORD_VERSION);
        let restored = PairedDevice::import(&mut record).unwrap();
        assert_eq!(record, [0; RECORD_LEN], "import wipes its input");
        assert_eq!(restored.device_id(), device.device_id());
        assert_eq!(
            restored.daemon_pk(),
            daemon.identity.public_key().to_base64url()
        );

        let rooms = restored.rooms(NOW);
        let mut client = restored.reconnect(&rooms[0], NOW, &mut rng).unwrap();
        let room: RoomId = rooms[0].parse().unwrap();
        let (mut session, mut daemon_session) = daemon
            .complete(&mut client, |d, hello| {
                DaemonHandshake::reconnect(&room, &d.registry, &d.identity, hello, NOW, &mut d.rng)
            })
            .unwrap();
        assert!(client.take_paired().is_none(), "a reconnect stores nothing");
        exchange(&mut session, &mut daemon_session);
    }

    #[test]
    fn pin_pairing_spends_the_code_on_the_first_start() {
        let mut daemon = Daemon::new(3);
        let mut offer = PinOffer::issue(&daemon.registry, NOW, &mut daemon.rng);
        let typed = offer.display_code().unwrap();
        let mut pairing = PinPairing::parse(&typed).unwrap();
        let rooms = pairing.rooms(NOW).unwrap();
        assert_eq!(rooms, room_strings(*offer.rooms()));

        let room: RoomId = rooms[0].parse().unwrap();
        let mut client = pairing.start(&rooms[0], NOW, &mut rng(4)).unwrap();
        assert!(pairing.is_spent());
        assert_eq!(
            pairing.start(&rooms[1], NOW, &mut rng(5)).unwrap_err(),
            WrapError::InvalidState
        );
        assert_eq!(pairing.rooms(NOW).unwrap_err(), WrapError::InvalidState);

        let (mut session, mut daemon_session) = daemon
            .complete(&mut client, |d, hello| {
                DaemonHandshake::pair_pin(
                    &mut offer,
                    &room,
                    &d.registry,
                    &d.identity,
                    hello,
                    NOW,
                    &mut d.rng,
                )
            })
            .unwrap();
        assert!(client.take_paired().is_some());
        exchange(&mut session, &mut daemon_session);
    }

    #[test]
    fn a_wrong_pin_fails_and_spends_the_code() {
        let mut daemon = Daemon::new(6);
        let mut offer = PinOffer::issue(&daemon.registry, NOW, &mut daemon.rng);
        let typed = offer.display_code().unwrap();
        let (plate, pin) = typed.split_once('-').unwrap();
        let wrong = format!(
            "{plate}-{:06}",
            (pin.parse::<u32>().unwrap() + 1) % 1_000_000
        );
        let mut pairing = PinPairing::parse(&wrong).unwrap();
        let rooms = pairing.rooms(NOW).unwrap();
        let room: RoomId = rooms[0].parse().unwrap();
        let mut client = pairing.start(&rooms[0], NOW, &mut rng(7)).unwrap();
        let error = daemon
            .complete(&mut client, |d, hello| {
                DaemonHandshake::pair_pin(
                    &mut offer,
                    &room,
                    &d.registry,
                    &d.identity,
                    hello,
                    NOW,
                    &mut d.rng,
                )
            })
            .unwrap_err();
        assert_eq!(error.code(), "authentication_failed");
        assert!(client.take_paired().is_none());
        assert!(offer.display_code().is_none(), "the daemon burned it too");
    }

    #[test]
    fn rooms_outside_the_current_pair_are_refused() {
        let mut daemon = Daemon::new(8);
        let (device, _, _) = daemon.pair_qr(&mut rng(9));
        let stale = device.rooms(NOW - 3 * 3600);
        assert_eq!(
            device.reconnect(&stale[0], NOW, &mut rng(10)).unwrap_err(),
            WrapError::WrongRoom
        );
        assert_eq!(
            device
                .reconnect("not a room", NOW, &mut rng(10))
                .unwrap_err(),
            WrapError::E2ee(core_e2ee::Error::InvalidEncoding)
        );
        let mut pairing = PinPairing::parse("4821-739204").unwrap();
        let other = PinPairing::parse("4822-739204")
            .unwrap()
            .rooms(NOW)
            .unwrap();
        assert_eq!(
            pairing.start(&other[0], NOW, &mut rng(11)).unwrap_err(),
            WrapError::WrongRoom
        );
        assert!(pairing.is_spent(), "even a refused start spends the PIN");
    }

    /// Review finding B1: `start` must not consume the object (wasm-bindgen would then make `free()`
    /// throw), but a pairing is still good for one start only.
    #[test]
    fn a_qr_pairing_starts_once_and_stays_freeable() {
        let mut daemon = Daemon::new(30);
        let (_, url) = daemon.qr();
        let mut pairing = QrPairing::parse(&url, NOW).unwrap();
        assert_eq!(pairing.relay_url().unwrap(), "wss://relay.example");
        assert_eq!(pairing.room().unwrap().len(), 43);
        pairing.start(NOW, &mut rng(31)).unwrap();
        assert!(pairing.is_spent());
        assert_eq!(
            pairing.start(NOW, &mut rng(32)).unwrap_err(),
            WrapError::InvalidState
        );
        assert_eq!(pairing.room().unwrap_err(), WrapError::InvalidState);
        assert_eq!(pairing.relay_url().unwrap_err(), WrapError::InvalidState);
        drop(pairing);
    }

    #[test]
    fn handshake_calls_out_of_order_fail_and_end_it() {
        let mut daemon = Daemon::new(12);
        let (_, url) = daemon.qr();
        let mut client = QrPairing::parse(&url, NOW)
            .unwrap()
            .start(NOW, &mut rng(13))
            .unwrap();
        assert_eq!(
            client.finish(b"", NOW).unwrap_err(),
            WrapError::InvalidState
        );
        // The failed call ended it, so the right message is refused now too.
        assert_eq!(client.respond(b"").unwrap_err(), WrapError::InvalidState);
    }

    #[test]
    fn a_tampered_daemon_hello_is_refused_and_ends_the_handshake() {
        let mut daemon = Daemon::new(14);
        let (offer, url) = daemon.qr();
        let mut client = QrPairing::parse(&url, NOW)
            .unwrap()
            .start(NOW, &mut rng(15))
            .unwrap();
        let (_, mut m2) = DaemonHandshake::pair_qr(
            &offer,
            &daemon.registry,
            &daemon.identity,
            client.hello(),
            NOW,
            &mut daemon.rng,
        )
        .unwrap();
        let last = m2.len() - 1;
        m2[last] ^= 1;
        assert_eq!(
            client.respond(&m2).unwrap_err(),
            WrapError::E2ee(core_e2ee::Error::AuthenticationFailed)
        );
        assert_eq!(client.respond(&m2).unwrap_err(), WrapError::InvalidState);
    }

    #[test]
    fn sessions_fail_closed_on_replay_and_report_truncation() {
        let mut daemon = Daemon::new(16);
        let (_, mut session, mut daemon_session) = daemon.pair_qr(&mut rng(17));
        let frame = daemon_session.seal(b"once", NOW).unwrap();
        assert_eq!(session.open(&frame).unwrap(), Some(b"once".to_vec()));
        assert_eq!(
            session.open(&frame).unwrap_err().code(),
            "unexpected_frame",
            "a replayed frame"
        );
        assert_eq!(session.abort_reason(), Some("unexpected_frame"));
        assert_eq!(
            session.seal(b"", NOW).unwrap_err().code(),
            "session_aborted"
        );

        let (_, mut session, mut daemon_session) = daemon.pair_qr(&mut rng(18));
        assert_eq!(session.transport_eof().unwrap_err().code(), "truncated");
        let (_, mut session2, _) = daemon.pair_qr(&mut rng(19));
        let close = daemon_session.close(NOW).unwrap();
        assert_eq!(
            session2.open(&close).unwrap_err().code(),
            "unexpected_frame"
        );
        let (_, mut session3, mut daemon_session3) = daemon.pair_qr(&mut rng(20));
        let close = daemon_session3.close(NOW).unwrap();
        assert_eq!(session3.open(&close).unwrap(), None);
        session3.transport_eof().unwrap();
        let _ = session.close(NOW);
    }

    #[test]
    fn records_of_the_wrong_shape_are_refused_and_wiped() {
        let mut daemon = Daemon::new(21);
        let (device, _, _) = daemon.pair_qr(&mut rng(22));
        let good = *device.export();
        let mut short = good[..RECORD_LEN - 1].to_vec();
        assert_eq!(
            PairedDevice::import(&mut short).unwrap_err(),
            WrapError::InvalidRecord
        );
        assert!(short.iter().all(|&b| b == 0));
        let mut versioned = good;
        versioned[0] = 2;
        assert_eq!(
            PairedDevice::import(&mut versioned).unwrap_err(),
            WrapError::InvalidRecord
        );
        assert_eq!(versioned, [0; RECORD_LEN]);
    }

    #[test]
    fn time_must_be_a_plain_number_of_seconds() {
        assert_eq!(unix_time(1_800_000_000.9), Ok(1_800_000_000));
        for bad in [f64::NAN, f64::INFINITY, -1.0, 1e300] {
            assert_eq!(unix_time(bad), Err(WrapError::InvalidTime), "{bad}");
        }
    }

    /// Debug output and error codes are shown and logged; neither may contain a secret.
    #[test]
    fn secrets_stay_out_of_debug_output_and_error_codes() {
        let mut daemon = Daemon::new(23);
        let (offer, url) = daemon.qr();
        let mut pairing = QrPairing::parse(&url, NOW).unwrap();
        let room = pairing.room().unwrap();
        let psk = url.split("psk=").nth(1).unwrap()[..43].to_owned();
        let mut pin = PinPairing::parse("4821-739204").unwrap();
        let pin_debug = format!("{pin:?}");
        let pin_room = pin.rooms(NOW).unwrap()[0].clone();
        let mut client = pairing.start(NOW, &mut rng(24)).unwrap();
        let (_, m2) = DaemonHandshake::pair_qr(
            &offer,
            &daemon.registry,
            &daemon.identity,
            client.hello(),
            NOW,
            &mut daemon.rng,
        )
        .unwrap();
        client.respond(&m2).unwrap();
        let (device, session, _) = daemon.pair_qr(&mut rng(25));
        let record = device.export();
        let device_rooms = device.rooms(NOW);
        let _ = pin.start(&pin_room, NOW, &mut rng(26));
        let debug = format!("{pin_debug}{pin:?}{client:?}{device:?}{session:?}");
        let mut secrets = vec![
            room,
            psk,
            "739204".to_owned(),
            pin_room,
            hex(&record[1..33]),
            hex(&record[65..]),
        ];
        secrets.extend(device_rooms);
        for secret in &secrets {
            assert!(
                !debug.contains(secret.as_str()),
                "debug output leaks a secret"
            );
        }
        use core_e2ee::Error as E;
        for error in [
            E::InvalidPairingUrl("x"),
            E::AuthenticationFailed,
            E::Truncated,
        ] {
            let code = WrapError::E2ee(error).code();
            assert!(code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
