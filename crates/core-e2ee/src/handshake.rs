//! Four-message handshake shared by QR pairing, PIN pairing and reconnects.
//!
//! The modes differ only in the extra secret mixed into the key schedule (`psk`, SPAKE2 output, or
//! one derived from the device's routing secret) and in how the device is authorised. Every state is consumed by its next step, so a failed
//! or repeated message can never be retried against the same ephemeral keys.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use rand_core::{CryptoRng, RngCore};
use spake2::{Ed25519Group, Identity as SpakeId, Password, Spake2};
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroizing;

use crate::{
    crypto::{self, KemSecretKey, Secret, Transcript, KEM_CT_LEN, KEM_EK_LEN, TAG_LEN, X25519_LEN},
    DeviceId, DeviceRegistry, Direction, Error, Identity, IdentityPublicKey, PinCode, PinOffer,
    QrInvite, QrOffer, Result, RevocationToken, RoomId, RoutingSecret, Session, PROTOCOL_VERSION,
    SUITE_ID,
};

const MSG_CLIENT_HELLO: u8 = 1;
const MSG_DAEMON_HELLO: u8 = 2;
const MSG_CLIENT_FINISH: u8 = 3;
const MSG_DAEMON_ACCEPT: u8 = 4;

const HEADER_LEN: usize = 4;
const SPAKE_LEN: usize = 33;
/// Public key and signature, sealed.
const PROOF_LEN: usize = 32 + 64 + TAG_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Mode {
    Qr = 1,
    Pin = 2,
    Reconnect = 3,
}

impl Mode {
    fn header(self, message: u8) -> [u8; HEADER_LEN] {
        [PROTOCOL_VERSION, SUITE_ID, message, self as u8]
    }

    fn spake_len(self) -> usize {
        match self {
            Mode::Pin => SPAKE_LEN,
            Mode::Qr | Mode::Reconnect => 0,
        }
    }

    /// Checks header and exact length, and returns the body.
    fn body(self, frame: &[u8], message: u8, body_len: usize) -> Result<&[u8]> {
        if frame.len() >= 2 && frame[..2] != [PROTOCOL_VERSION, SUITE_ID] {
            return Err(Error::UnsupportedVersion);
        }
        match frame.strip_prefix(self.header(message).as_slice()) {
            Some(body) if body.len() == body_len => Ok(body),
            _ => Err(Error::Malformed),
        }
    }
}

/// Key schedule state, the same for both roles once both hellos are known.
struct Schedule {
    mode: Mode,
    transcript: Transcript,
    prk: Secret,
}

impl Schedule {
    /// The transcript salt binds the keys to the mode, the room, the pinned daemon key and every
    /// public value either side saw.
    fn new(mode: Mode, transcript: Transcript, kem: &Secret, dh: &Secret, auth: &Secret) -> Self {
        let ikm = Zeroizing::new([kem.as_slice(), dh.as_slice(), auth.as_slice()].concat());
        let prk = crypto::extract(&transcript.hash(), &ikm);
        Self {
            mode,
            transcript,
            prk,
        }
    }

    fn message_key(&self, message: u8) -> Secret {
        crypto::expand(&self.prk, &[b"core-e2ee/v1 handshake", &[message]])
    }

    /// Appends the payload to `frame`, sealed under this message's own key.
    fn seal(&mut self, message: u8, mut frame: Vec<u8>, payload: &[u8]) -> Vec<u8> {
        let aad = self.transcript.hash();
        let sealed = crypto::seal(&self.message_key(message), 0, &aad, payload);
        self.transcript.absorb(&sealed);
        frame.extend(sealed);
        frame
    }

    fn open(&mut self, message: u8, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let aad = self.transcript.hash();
        let payload = crypto::open(&self.message_key(message), 0, &aad, sealed)?;
        self.transcript.absorb(sealed);
        Ok(Zeroizing::new(payload))
    }

    /// Sends our identity key and a signature over the transcript so far.
    fn seal_proof(&mut self, message: u8, frame: Vec<u8>, identity: &Identity) -> Vec<u8> {
        let key = identity.public_key();
        let signature = identity.sign(&signed_content(message, &self.transcript.hash(), &key));
        self.seal(
            message,
            frame,
            &[key.as_bytes().as_slice(), &signature].concat(),
        )
    }

    fn open_proof(&mut self, message: u8, sealed: &[u8]) -> Result<IdentityPublicKey> {
        let signed_transcript = self.transcript.hash();
        let payload = self.open(message, sealed)?;
        let (key, signature) = payload.split_first_chunk().ok_or(Error::Malformed)?;
        let key = IdentityPublicKey::from_bytes(*key);
        let signature = signature.try_into().map_err(|_| Error::Malformed)?;
        key.verify(
            &signed_content(message, &signed_transcript, &key),
            signature,
        )?;
        Ok(key)
    }

    fn into_session(
        self,
        sends: Direction,
        revocation: Option<RevocationToken>,
        now: u64,
    ) -> Session {
        let info = [b"core-e2ee/v1 traffic".as_slice(), &self.transcript.hash()];
        Session::new(sends, &crypto::expand(&self.prk, &info), revocation, now)
    }
}

/// The message number keeps daemon and device signatures apart.
fn signed_content(message: u8, transcript: &[u8; 32], key: &IdentityPublicKey) -> Vec<u8> {
    [
        b"core-e2ee/v1 identity proof".as_slice(),
        &[message],
        transcript,
        key.as_bytes(),
    ]
    .concat()
}

fn start_transcript(
    mode: Mode,
    room: &RoomId,
    pinned_daemon: Option<&IdentityPublicKey>,
    client_hello: &[u8],
) -> Transcript {
    let mut transcript = Transcript::new(b"core-e2ee/v1 transcript");
    transcript.absorb(&[PROTOCOL_VERSION, SUITE_ID, mode as u8]);
    transcript.absorb(room.as_bytes());
    transcript.absorb(pinned_daemon.map_or(&[], |key| key.as_bytes().as_slice()));
    transcript.absorb(client_hello);
    transcript
}

fn spake_ids() -> (SpakeId, SpakeId) {
    (
        SpakeId::new(b"core-e2ee/v1 client"),
        SpakeId::new(b"core-e2ee/v1 daemon"),
    )
}

fn spake_finish(state: Spake2<Ed25519Group>, peer: &[u8]) -> Result<Secret> {
    let key = Zeroizing::new(
        state
            .finish(peer)
            .map_err(|_| Error::AuthenticationFailed)?,
    );
    let key: [u8; 32] = key
        .as_slice()
        .try_into()
        .map_err(|_| Error::AuthenticationFailed)?;
    Ok(Zeroizing::new(key))
}

/// What a device stores after pairing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedDaemon {
    pub daemon_pk: IdentityPublicKey,
    pub routing_secret: RoutingSecret,
}

enum ClientAuth {
    Shared(Secret),
    Spake(Spake2<Ed25519Group>),
}

/// Device side, after sending its hello.
pub struct ClientHandshake {
    mode: Mode,
    /// `None` only for PIN pairing, where the code authenticates the key the daemon sends.
    pinned_daemon: Option<IdentityPublicKey>,
    transcript: Transcript,
    dh: EphemeralSecret,
    kem: KemSecretKey,
    auth: ClientAuth,
}

impl ClientHandshake {
    /// Starts QR pairing. Returns the state and the first message.
    pub fn pair_qr(
        invite: &QrInvite,
        now: u64,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Self, Vec<u8>)> {
        invite.ensure_fresh(now)?;
        let auth = ClientAuth::Shared(invite.psk.clone());
        let pinned = Some(*invite.daemon_pk());
        Ok(Self::start(Mode::Qr, invite.room(), pinned, auth, &[], rng))
    }

    /// Starts PIN pairing in one of [`Nameplate::rooms`](crate::Nameplate::rooms), whichever the
    /// relay knows. Consumes the PIN: if the attempt fails for any reason, the user must request a
    /// new code, because using the same one again would give an attacker in the middle another guess.
    pub fn pair_pin(
        room: &RoomId,
        pin: PinCode,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> (Self, Vec<u8>) {
        let (client_id, daemon_id) = spake_ids();
        let password = Password::new(pin.password(room).as_slice());
        let (spake, message) =
            Spake2::start_a_with_rng(&password, &client_id, &daemon_id, &mut *rng);
        let auth = ClientAuth::Spake(spake);
        Self::start(Mode::Pin, room, None, auth, &message, rng)
    }

    /// Starts an authenticated reconnect to a paired daemon.
    pub fn reconnect(
        daemon: &PairedDaemon,
        room: &RoomId,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> (Self, Vec<u8>) {
        let pinned = Some(daemon.daemon_pk);
        let auth = ClientAuth::Shared(daemon.routing_secret.reconnect_secret());
        Self::start(Mode::Reconnect, room, pinned, auth, &[], rng)
    }

    fn start(
        mode: Mode,
        room: &RoomId,
        pinned_daemon: Option<IdentityPublicKey>,
        auth: ClientAuth,
        spake_message: &[u8],
        rng: &mut (impl CryptoRng + RngCore),
    ) -> (Self, Vec<u8>) {
        let dh = EphemeralSecret::random_from_rng(&mut *rng);
        let (kem, kem_public) = crypto::kem_keypair(rng);
        let mut hello = mode.header(MSG_CLIENT_HELLO).to_vec();
        hello.extend(PublicKey::from(&dh).as_bytes());
        hello.extend(kem_public);
        hello.extend(spake_message);
        let transcript = start_transcript(mode, room, pinned_daemon.as_ref(), &hello);
        let state = Self {
            mode,
            pinned_daemon,
            transcript,
            dh,
            kem,
            auth,
        };
        (state, hello)
    }

    /// Authenticates the daemon and, only then, reveals and proves the device identity.
    pub fn respond(
        self,
        daemon_hello: &[u8],
        device: &Identity,
    ) -> Result<(ClientAwaitAccept, Vec<u8>)> {
        let clear_len = X25519_LEN + KEM_CT_LEN + self.mode.spake_len();
        let body = self
            .mode
            .body(daemon_hello, MSG_DAEMON_HELLO, clear_len + PROOF_LEN)?;
        let (clear, proof) = body.split_at(clear_len);
        let (dh_public, rest) = clear.split_at(X25519_LEN);
        let (kem_ciphertext, spake_message) = rest.split_at(KEM_CT_LEN);

        let kem = crypto::kem_decapsulate(&self.kem, kem_ciphertext)?;
        let dh = crypto::x25519(self.dh, dh_public)?;
        let auth = match self.auth {
            ClientAuth::Shared(secret) => secret,
            ClientAuth::Spake(state) => spake_finish(state, spake_message)?,
        };
        let mut transcript = self.transcript;
        transcript.absorb(clear);
        let mut schedule = Schedule::new(self.mode, transcript, &kem, &dh, &auth);

        let daemon_pk = schedule.open_proof(MSG_DAEMON_HELLO, proof)?;
        if self.pinned_daemon.is_some_and(|pinned| pinned != daemon_pk) {
            return Err(Error::AuthenticationFailed);
        }
        let header = self.mode.header(MSG_CLIENT_FINISH).to_vec();
        let finish = schedule.seal_proof(MSG_CLIENT_FINISH, header, device);
        let state = ClientAwaitAccept {
            schedule,
            daemon_pk,
        };
        Ok((state, finish))
    }
}

/// Device side, waiting for the daemon to admit it.
pub struct ClientAwaitAccept {
    schedule: Schedule,
    daemon_pk: IdentityPublicKey,
}

impl ClientAwaitAccept {
    /// Completes the handshake. After a pairing, also returns what the device must store.
    pub fn finish(mut self, accept: &[u8], now: u64) -> Result<(Session, Option<PairedDaemon>)> {
        let mode = self.schedule.mode;
        let payload_len = if mode == Mode::Reconnect { 0 } else { 32 };
        let sealed = mode.body(accept, MSG_DAEMON_ACCEPT, payload_len + TAG_LEN)?;
        let payload = self.schedule.open(MSG_DAEMON_ACCEPT, sealed)?;
        let paired = payload.first_chunk().map(|secret| PairedDaemon {
            daemon_pk: self.daemon_pk,
            routing_secret: RoutingSecret::from_bytes(*secret),
        });
        let session = self
            .schedule
            .into_session(Direction::ClientToDaemon, None, now);
        Ok((session, paired))
    }
}

/// Whom a handshake may admit, decided when it starts and enforced when it completes.
enum Grant {
    Pairing(PairingGrant),
    /// Only the device that owns the room.
    Reconnect(DeviceId),
}

struct PairingGrant {
    generation: u64,
    expires_at: u64,
    /// Single-use marker of a QR offer. A PIN offer was already burned at the start.
    spent: Option<Arc<AtomicBool>>,
}

impl PairingGrant {
    fn redeem(self, registry: &DeviceRegistry, now: u64) -> Result<()> {
        if self.generation != registry.generation() {
            return Err(Error::PairingCancelled);
        }
        if now >= self.expires_at {
            return Err(Error::PairingExpired);
        }
        if self
            .spent
            .is_some_and(|spent| spent.swap(true, Ordering::SeqCst))
        {
            return Err(Error::PairingConsumed);
        }
        Ok(())
    }
}

/// Daemon side, after answering a device's hello.
pub struct DaemonHandshake {
    schedule: Schedule,
    grant: Grant,
}

impl DaemonHandshake {
    /// Answers a QR pairing hello.
    pub fn pair_qr(
        offer: &QrOffer,
        registry: &DeviceRegistry,
        daemon: &Identity,
        client_hello: &[u8],
        now: u64,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Self, Vec<u8>)> {
        offer.ensure_usable(registry, now)?;
        let hello = ClientHello::parse(Mode::Qr, client_hello)?;
        let grant = Grant::Pairing(PairingGrant {
            generation: offer.generation,
            expires_at: offer.expires_at,
            spent: Some(Arc::clone(&offer.spent)),
        });
        Self::answer(hello, offer.room(), daemon, &offer.psk, &[], grant, rng)
    }

    /// Answers a PIN pairing hello received in one of the offer's rooms, burning the code whatever
    /// the outcome.
    pub fn pair_pin(
        offer: &mut PinOffer,
        room: &RoomId,
        registry: &DeviceRegistry,
        daemon: &Identity,
        client_hello: &[u8],
        now: u64,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Self, Vec<u8>)> {
        let pin = offer.burn(room, registry, now)?;
        let hello = ClientHello::parse(Mode::Pin, client_hello)?;
        let (client_id, daemon_id) = spake_ids();
        let password = Password::new(pin.password(room).as_slice());
        let (spake, message) =
            Spake2::start_b_with_rng(&password, &client_id, &daemon_id, &mut *rng);
        let auth = spake_finish(spake, hello.spake_message)?;
        let grant = Grant::Pairing(PairingGrant {
            generation: offer.generation,
            expires_at: offer.expires_at,
            spent: None,
        });
        Self::answer(hello, room, daemon, &auth, &message, grant, rng)
    }

    /// Answers a reconnect hello received in one of [`DeviceRegistry::listen_rooms`]. Only the
    /// active device that owns the room at `now` can complete it.
    pub fn reconnect(
        room: &RoomId,
        registry: &DeviceRegistry,
        daemon: &Identity,
        client_hello: &[u8],
        now: u64,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Self, Vec<u8>)> {
        let (owner, secret) = registry.room_owner(room, now).ok_or(Error::UnknownRoom)?;
        let hello = ClientHello::parse(Mode::Reconnect, client_hello)?;
        let auth = secret.reconnect_secret();
        let grant = Grant::Reconnect(owner);
        Self::answer(hello, room, daemon, &auth, &[], grant, rng)
    }

    fn answer(
        hello: ClientHello<'_>,
        room: &RoomId,
        daemon: &Identity,
        auth: &Secret,
        spake_message: &[u8],
        grant: Grant,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Self, Vec<u8>)> {
        let mode = hello.mode;
        let dh_secret = EphemeralSecret::random_from_rng(&mut *rng);
        let (kem_ciphertext, kem) = crypto::kem_encapsulate(hello.kem_public, rng)?;
        let mut frame = mode.header(MSG_DAEMON_HELLO).to_vec();
        frame.extend(PublicKey::from(&dh_secret).as_bytes());
        frame.extend(kem_ciphertext);
        frame.extend(spake_message);
        let dh = crypto::x25519(dh_secret, hello.dh_public)?;

        let pinned = (mode != Mode::Pin).then(|| daemon.public_key());
        let mut transcript = start_transcript(mode, room, pinned.as_ref(), hello.frame);
        transcript.absorb(&frame[HEADER_LEN..]);
        let mut schedule = Schedule::new(mode, transcript, &kem, &dh, auth);
        let frame = schedule.seal_proof(MSG_DAEMON_HELLO, frame, daemon);
        Ok((Self { schedule, grant }, frame))
    }

    /// Verifies the device and checks it against the registry, registering it if this is a pairing.
    ///
    /// Returns the session and the message that tells the device it was admitted. The caller should
    /// persist a newly registered device before sending that message.
    pub fn finish(
        mut self,
        client_finish: &[u8],
        registry: &mut DeviceRegistry,
        now: u64,
        rng: &mut (impl CryptoRng + RngCore),
    ) -> Result<(Session, Vec<u8>)> {
        let mode = self.schedule.mode;
        let proof = mode.body(client_finish, MSG_CLIENT_FINISH, PROOF_LEN)?;
        let device_pk = self.schedule.open_proof(MSG_CLIENT_FINISH, proof)?;

        let mut payload = Zeroizing::new(Vec::new());
        match self.grant {
            Grant::Pairing(grant) => {
                grant.redeem(registry, now)?;
                let routing_secret = RoutingSecret::generate(rng);
                *payload = routing_secret.expose().to_vec();
                registry.register(device_pk, routing_secret, now)?;
            }
            Grant::Reconnect(owner) if owner != DeviceId::from(&device_pk) => {
                return Err(Error::AuthenticationFailed);
            }
            Grant::Reconnect(_) => {}
        }
        let token = registry.authorize(&device_pk)?;
        let header = mode.header(MSG_DAEMON_ACCEPT).to_vec();
        let accept = self.schedule.seal(MSG_DAEMON_ACCEPT, header, &payload);
        let session = self
            .schedule
            .into_session(Direction::DaemonToClient, Some(token), now);
        Ok((session, accept))
    }
}

struct ClientHello<'a> {
    mode: Mode,
    frame: &'a [u8],
    dh_public: &'a [u8],
    kem_public: &'a [u8],
    spake_message: &'a [u8],
}

impl<'a> ClientHello<'a> {
    fn parse(mode: Mode, frame: &'a [u8]) -> Result<Self> {
        let body_len = X25519_LEN + KEM_EK_LEN + mode.spake_len();
        let body = mode.body(frame, MSG_CLIENT_HELLO, body_len)?;
        let (dh_public, rest) = body.split_at(X25519_LEN);
        let (kem_public, spake_message) = rest.split_at(KEM_EK_LEN);
        Ok(Self {
            mode,
            frame,
            dh_public,
            kem_public,
            spake_message,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

    const NOW: u64 = 1_800_000_000;

    /// An attacker who knows everything but a private key claims that key's identity. The sealing
    /// is genuine, so only the signature check stands in the way.
    #[test]
    fn claiming_an_identity_requires_its_private_key() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let (daemon, device, mallory) = (
            Identity::generate(&mut rng),
            Identity::generate(&mut rng),
            Identity::generate(&mut rng),
        );
        let mut registry = DeviceRegistry::new();
        let secret = RoutingSecret::generate(&mut rng);
        registry
            .register(device.public_key(), secret.clone(), NOW)
            .unwrap();
        let known = PairedDaemon {
            daemon_pk: daemon.public_key(),
            routing_secret: secret,
        };
        let room = known.routing_secret.rooms(NOW)[0];
        let forge = |schedule: &mut Schedule, message: u8, frame: Vec<u8>, claimed: &Identity| {
            let key = claimed.public_key();
            let content = signed_content(message, &schedule.transcript.hash(), &key);
            let proof = [key.as_bytes().as_slice(), &mallory.sign(&content)].concat();
            schedule.seal(message, frame, &proof)
        };

        // As the device.
        let (client, m1) = ClientHandshake::reconnect(&known, &room, &mut rng);
        let (server, m2) =
            DaemonHandshake::reconnect(&room, &registry, &daemon, &m1, NOW, &mut rng).unwrap();
        let (kem_at, proof_at) = (HEADER_LEN + X25519_LEN, m2.len() - PROOF_LEN);
        let kem = crypto::kem_decapsulate(&client.kem, &m2[kem_at..proof_at]).unwrap();
        let dh = crypto::x25519(client.dh, &m2[HEADER_LEN..kem_at]).unwrap();
        let mut transcript = client.transcript;
        transcript.absorb(&m2[HEADER_LEN..proof_at]);
        let auth = known.routing_secret.reconnect_secret();
        let mut schedule = Schedule::new(Mode::Reconnect, transcript, &kem, &dh, &auth);
        schedule
            .open_proof(MSG_DAEMON_HELLO, &m2[proof_at..])
            .unwrap();
        let header = Mode::Reconnect.header(MSG_CLIENT_FINISH).to_vec();
        let m3 = forge(&mut schedule, MSG_CLIENT_FINISH, header, &device);
        let result = server.finish(&m3, &mut registry, NOW, &mut rng);
        assert_eq!(result.err(), Some(Error::AuthenticationFailed));

        // As the daemon.
        let (client, m1) = ClientHandshake::reconnect(&known, &room, &mut rng);
        let dh_secret = EphemeralSecret::random_from_rng(&mut rng);
        let (ciphertext, kem) = crypto::kem_encapsulate(&m1[36..], &mut rng).unwrap();
        let mut m2 = Mode::Reconnect.header(MSG_DAEMON_HELLO).to_vec();
        m2.extend(PublicKey::from(&dh_secret).as_bytes());
        m2.extend(ciphertext);
        let dh = crypto::x25519(dh_secret, &m1[HEADER_LEN..36]).unwrap();
        let mut transcript = start_transcript(Mode::Reconnect, &room, Some(&known.daemon_pk), &m1);
        transcript.absorb(&m2[HEADER_LEN..]);
        let mut schedule = Schedule::new(Mode::Reconnect, transcript, &kem, &dh, &auth);
        let m2 = forge(&mut schedule, MSG_DAEMON_HELLO, m2, &daemon);
        let result = client.respond(&m2, &device);
        assert_eq!(result.err(), Some(Error::AuthenticationFailed));
    }

    /// Breaking one of the two key exchanges, or lacking the pairing secret, is not enough.
    #[test]
    fn every_secret_and_the_transcript_contribute_to_the_keys() {
        let prk = |label: &[u8], secrets: [u8; 3]| {
            let [kem, dh, auth] = secrets.map(|byte| Secret::new([byte; 32]));
            Schedule::new(Mode::Qr, Transcript::new(label), &kem, &dh, &auth).prk
        };
        let base = prk(b"a", [1, 2, 3]);
        for other in [
            prk(b"b", [1, 2, 3]),
            prk(b"a", [0, 2, 3]),
            prk(b"a", [1, 0, 3]),
            prk(b"a", [1, 2, 0]),
        ] {
            assert!(base != other);
        }
    }

    #[test]
    fn low_order_and_out_of_range_public_keys_are_refused() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let daemon = Identity::generate(&mut rng);
        let secret = RoutingSecret::generate(&mut rng);
        let mut registry = DeviceRegistry::new();
        let device_pk = Identity::generate(&mut rng).public_key();
        registry.register(device_pk, secret.clone(), NOW).unwrap();
        let known = PairedDaemon {
            daemon_pk: daemon.public_key(),
            routing_secret: secret,
        };
        let room = known.routing_secret.rooms(NOW)[0];
        let (_, hello) = ClientHandshake::reconnect(&known, &room, &mut rng);
        for (range, byte) in [(4..36, 0), (36..40, 0xff)] {
            let mut bad = hello.clone();
            bad[range].fill(byte);
            let result = DaemonHandshake::reconnect(&room, &registry, &daemon, &bad, NOW, &mut rng);
            assert_eq!(result.err(), Some(Error::Malformed));
        }
    }
}
