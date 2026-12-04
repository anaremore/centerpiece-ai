//! Protocol-level adversarial tests without any transport: the test is the attacker and holds every
//! message. The same attacks over real sockets live in `relayd/tests/evil_relay.rs`.

use std::{
    future::Future,
    pin::pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Wake, Waker},
};

use core_e2ee::*;
use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use sha2::{Digest, Sha256};

const NOW: u64 = 1_800_000_000;

struct World {
    rng: ChaCha20Rng,
    daemon: Identity,
    device: Identity,
    registry: DeviceRegistry,
}

impl World {
    fn new(seed: u64) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        Self {
            daemon: Identity::generate(&mut rng),
            device: Identity::generate(&mut rng),
            registry: DeviceRegistry::new(),
            rng,
        }
    }

    fn invite(&self, offer: &QrOffer) -> QrInvite {
        let pk = self.daemon.public_key();
        let url = offer
            .url("https://app.example", "wss://relay.example", &pk)
            .unwrap();
        QrInvite::parse(&url, NOW).unwrap()
    }

    /// Runs QR pairing, passing each of the four messages through `tamper` with its index.
    fn qr(&mut self, mut tamper: impl FnMut(usize, &mut Vec<u8>)) -> Result<Established> {
        let offer = QrOffer::issue(&self.registry, NOW, &mut self.rng);
        let (client, mut m1) =
            ClientHandshake::pair_qr(&self.invite(&offer), NOW, &mut self.rng).unwrap();
        tamper(1, &mut m1);
        let (daemon, m2) = DaemonHandshake::pair_qr(
            &offer,
            &self.registry,
            &self.daemon,
            &m1,
            NOW,
            &mut self.rng,
        )?;
        self.complete(client, daemon, m2, tamper)
    }

    fn pin(&mut self, mut tamper: impl FnMut(usize, &mut Vec<u8>)) -> Result<Established> {
        let mut offer = PinOffer::issue(&self.registry, NOW, &mut self.rng);
        let code = typed(&offer);
        let (client, mut m1) =
            ClientHandshake::pair_pin(&offer.rooms()[0], pin_of(&code), &mut self.rng);
        tamper(1, &mut m1);
        let (daemon, m2) = answer_pin(
            &mut offer,
            &self.registry,
            &self.daemon,
            &m1,
            NOW,
            &mut self.rng,
        )?;
        self.complete(client, daemon, m2, tamper)
    }

    fn reconnect(&mut self, paired: &PairedDaemon) -> Result<Established> {
        self.reconnect_through(paired, untouched)
    }

    fn reconnect_through(
        &mut self,
        paired: &PairedDaemon,
        mut tamper: impl FnMut(usize, &mut Vec<u8>),
    ) -> Result<Established> {
        let room = paired.routing_secret.rooms(NOW)[0];
        let (client, mut m1) = ClientHandshake::reconnect(paired, &room, &mut self.rng);
        tamper(1, &mut m1);
        let (daemon, m2) = DaemonHandshake::reconnect(
            &room,
            &self.registry,
            &self.daemon,
            &m1,
            NOW,
            &mut self.rng,
        )?;
        self.complete(client, daemon, m2, tamper)
    }

    fn complete(
        &mut self,
        client: ClientHandshake,
        daemon: DaemonHandshake,
        mut m2: Vec<u8>,
        mut tamper: impl FnMut(usize, &mut Vec<u8>),
    ) -> Result<Established> {
        tamper(2, &mut m2);
        let (client, mut m3) = client.respond(&m2, &self.device)?;
        tamper(3, &mut m3);
        let (daemon, mut m4) = daemon.finish(&m3, &mut self.registry, NOW, &mut self.rng)?;
        tamper(4, &mut m4);
        let (client, paired) = client.finish(&m4, NOW)?;
        Ok(Established {
            client,
            daemon,
            paired,
        })
    }
}

#[derive(Debug)]
struct Established {
    client: Session,
    daemon: Session,
    paired: Option<PairedDaemon>,
}

impl Established {
    fn assert_works(&mut self) {
        assert_eq!(self.client.id(), self.daemon.id());
        let up = self.client.seal(b"up", NOW).unwrap();
        let down = self.daemon.seal(b"down", NOW).unwrap();
        assert_eq!(self.daemon.open(&up), Ok(Event::Data(b"up".to_vec())));
        assert_eq!(self.client.open(&down), Ok(Event::Data(b"down".to_vec())));
        let up = self.client.close(NOW).unwrap();
        let down = self.daemon.close(NOW).unwrap();
        assert_eq!(self.daemon.open(&up), Ok(Event::Close));
        assert_eq!(self.client.open(&down), Ok(Event::Close));
        assert_eq!(self.client.on_transport_eof(), Ok(()));
        assert_eq!(self.daemon.on_transport_eof(), Ok(()));
    }
}

fn untouched(_: usize, _: &mut Vec<u8>) {}

#[test]
fn every_mode_establishes_a_working_session() {
    for use_pin in [false, true] {
        let mut world = World::new(1);
        let mut first = if use_pin {
            world.pin(untouched).unwrap()
        } else {
            world.qr(untouched).unwrap()
        };
        first.assert_works();
        let paired = first.paired.unwrap();
        assert_eq!(paired.daemon_pk, world.daemon.public_key());

        let device_id = DeviceId::from(&world.device.public_key());
        let record = world.registry.get(&device_id).unwrap();
        assert_eq!(record.routing_secret.as_ref(), Some(&paired.routing_secret));

        let mut second = world.reconnect(&paired).unwrap();
        assert_ne!(
            second.client.id(),
            first.client.id(),
            "fresh keys per connection"
        );
        assert!(second.paired.is_none());
        second.assert_works();
    }
}

/// Any change to the wire format or key schedule must be deliberate: native and wasm builds, and
/// older and newer ones, have to agree byte for byte.
#[test]
fn wire_format_is_frozen() {
    let mut world = World::new(42);
    let mut wire = Sha256::new();
    let mut lengths = Vec::new();
    let mut record = |_: usize, message: &mut Vec<u8>| {
        lengths.push(message.len());
        wire.update(message);
    };
    let mut qr = world.qr(&mut record).unwrap();
    world.device = Identity::generate(&mut world.rng);
    let mut pin = world.pin(&mut record).unwrap();
    let mut again = world
        .reconnect_through(pin.paired.as_ref().unwrap(), &mut record)
        .unwrap();
    for established in [&mut qr, &mut pin, &mut again] {
        record(5, &mut established.client.seal(b"hello", NOW).unwrap());
        record(6, &mut established.daemon.close(NOW).unwrap());
    }
    assert_eq!(
        lengths,
        [1220, 1236, 116, 52, 1253, 1269, 116, 52, 1220, 1236, 116, 20, 49, 44, 49, 44, 49, 44]
    );
    let digest: String = wire.finalize().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        digest,
        "e7f78c25dccbc0ff8a51bbd9678f6338c4664e6aa556a3f0d844c334e7aad694"
    );
}

#[test]
fn any_modified_handshake_byte_is_fatal() {
    for use_pin in [false, true] {
        for message in 1..=4 {
            let mut world = World::new(message as u64);
            let mut len = 0;
            let probe = |index: usize, bytes: &mut Vec<u8>| {
                if index == message {
                    len = bytes.len();
                }
            };
            if use_pin {
                world.pin(probe).unwrap();
            } else {
                world.qr(probe).unwrap();
            }
            // All header bytes, both ends of the message, and a sample in between.
            let sample = (0..len).filter(|i| *i < 6 || i + 2 > len || i % 41 == 0);
            for position in sample {
                let mut world = World::new(message as u64);
                let flip = |index: usize, bytes: &mut Vec<u8>| {
                    if index == message {
                        bytes[position] ^= 1 << (position % 8);
                    }
                };
                let result = if use_pin {
                    world.pin(flip)
                } else {
                    world.qr(flip)
                };
                assert!(result.is_err(), "pin={use_pin} m{message}[{position}]");
            }
        }
    }
}

#[test]
fn unknown_version_or_suite_is_refused_not_negotiated() {
    for (byte, value) in [(0, 0), (0, 2), (1, 0), (1, 2)] {
        let downgrade = |index: usize, bytes: &mut Vec<u8>| {
            if index == 1 {
                bytes[byte] = value;
            }
        };
        assert_eq!(
            World::new(3).qr(downgrade).unwrap_err(),
            Error::UnsupportedVersion
        );
    }
}

/// The attacker even knows the `psk` (say, from a photographed QR code), but not the daemon's key.
#[test]
fn qr_with_known_psk_still_pins_the_daemon_key() {
    let mut world = World::new(4);
    let offer = QrOffer::issue(&world.registry, NOW, &mut world.rng);
    let invite = world.invite(&offer);
    let mallory = Identity::generate(&mut world.rng);
    let (client, m1) = ClientHandshake::pair_qr(&invite, NOW, &mut world.rng).unwrap();
    let (_, m2) =
        DaemonHandshake::pair_qr(&offer, &world.registry, &mallory, &m1, NOW, &mut world.rng)
            .unwrap();
    assert_eq!(
        client.respond(&m2, &world.device).err(),
        Some(Error::AuthenticationFailed)
    );
}

#[test]
fn qr_without_psk_cannot_pair_and_does_not_burn_the_offer() {
    let mut world = World::new(5);
    let offer = QrOffer::issue(&world.registry, NOW, &mut world.rng);
    let pk = world.daemon.public_key();
    let url = offer
        .url("https://app.example", "wss://relay.example", &pk)
        .unwrap();
    let (prefix, rest) = url.split_once("&psk=").unwrap();
    let guess = RoomId::random(&mut world.rng); // any 32 random bytes, base64url encoded
    let forged = format!("{prefix}&psk={guess}{}", &rest[43..]);
    let invite = QrInvite::parse(&forged, NOW).unwrap();

    let (client, m1) = ClientHandshake::pair_qr(&invite, NOW, &mut world.rng).unwrap();
    let (daemon, m2) = DaemonHandshake::pair_qr(
        &offer,
        &world.registry,
        &world.daemon,
        &m1,
        NOW,
        &mut world.rng,
    )
    .unwrap();
    assert!(client.respond(&m2, &world.device).is_err());
    let junk = [[1, 1, 3, 1].as_slice(), &[0; 112]].concat();
    let result = daemon.finish(&junk, &mut world.registry, NOW, &mut world.rng);
    assert_eq!(result.err(), Some(Error::AuthenticationFailed));
    assert_eq!(world.registry.records().count(), 0);

    let (client, m1) =
        ClientHandshake::pair_qr(&world.invite(&offer), NOW, &mut world.rng).unwrap();
    let (daemon, m2) = DaemonHandshake::pair_qr(
        &offer,
        &world.registry,
        &world.daemon,
        &m1,
        NOW,
        &mut world.rng,
    )
    .unwrap();
    world.complete(client, daemon, m2, untouched).unwrap();
}

#[test]
fn qr_offer_is_single_use_even_for_parallel_handshakes() {
    let mut world = World::new(6);
    let offer = QrOffer::issue(&world.registry, NOW, &mut world.rng);
    let start = |world: &mut World| {
        let invite = world.invite(&offer);
        let (client, m1) = ClientHandshake::pair_qr(&invite, NOW, &mut world.rng).unwrap();
        let (daemon, m2) = DaemonHandshake::pair_qr(
            &offer,
            &world.registry,
            &world.daemon,
            &m1,
            NOW,
            &mut world.rng,
        )
        .unwrap();
        (client, daemon, m2)
    };
    let (c1, d1, m1) = start(&mut world);
    let (c2, d2, m2) = start(&mut world);
    world.complete(c1, d1, m1, untouched).unwrap();

    world.device = Identity::generate(&mut world.rng);
    let late = world.complete(c2, d2, m2, untouched);
    assert_eq!(late.unwrap_err(), Error::PairingConsumed);
    assert_eq!(world.registry.records().count(), 1);

    let (_, hello) = ClientHandshake::pair_qr(&world.invite(&offer), NOW, &mut world.rng).unwrap();
    let again = DaemonHandshake::pair_qr(
        &offer,
        &world.registry,
        &world.daemon,
        &hello,
        NOW,
        &mut world.rng,
    );
    assert_eq!(again.err(), Some(Error::PairingConsumed));
}

#[test]
fn offers_expire_at_the_start_and_at_the_end_of_a_handshake() {
    let mut world = World::new(7);
    let qr = QrOffer::issue(&world.registry, NOW, &mut world.rng);
    let (client, m1) = ClientHandshake::pair_qr(&world.invite(&qr), NOW, &mut world.rng).unwrap();
    let rng = &mut world.rng;
    let late = DaemonHandshake::pair_qr(
        &qr,
        &world.registry,
        &world.daemon,
        &m1,
        NOW + QR_TTL_SECS,
        rng,
    );
    assert_eq!(late.err(), Some(Error::PairingExpired));
    let (daemon, m2) = DaemonHandshake::pair_qr(
        &qr,
        &world.registry,
        &world.daemon,
        &m1,
        NOW + QR_TTL_SECS - 1,
        rng,
    )
    .unwrap();
    let (_, m3) = client.respond(&m2, &world.device).unwrap();
    let late = daemon.finish(&m3, &mut world.registry, NOW + QR_TTL_SECS, rng);
    assert_eq!(late.err(), Some(Error::PairingExpired));

    let mut pin = PinOffer::issue(&world.registry, NOW, rng);
    let code = typed(&pin);
    let (_, m1) = ClientHandshake::pair_pin(&pin.rooms()[0], pin_of(&code), rng);
    let late = answer_pin(
        &mut pin,
        &world.registry,
        &world.daemon,
        &m1,
        NOW + PIN_TTL_SECS,
        rng,
    );
    assert_eq!(late.err(), Some(Error::PairingExpired));
    assert!(pin.display_code().is_none());
    assert_eq!(world.registry.records().count(), 0);
}

/// The daemon's answer to a hello received in the first of the offer's two rooms.
fn answer_pin(
    offer: &mut PinOffer,
    registry: &DeviceRegistry,
    daemon: &Identity,
    hello: &[u8],
    now: u64,
    rng: &mut ChaCha20Rng,
) -> Result<(DaemonHandshake, Vec<u8>)> {
    let room = offer.rooms()[0];
    DaemonHandshake::pair_pin(offer, &room, registry, daemon, hello, now, rng)
}

/// The text a user would type, from which tests can derive any number of attempts.
fn typed(offer: &PinOffer) -> String {
    offer.display_code().unwrap().to_string()
}

fn pin_of(code: &str) -> PinCode {
    code.parse::<ManualCode>().unwrap().pin
}

fn wrong(code: &str) -> PinCode {
    let number: u32 = code[5..].parse().unwrap();
    format!("{:06}", (number + 1) % 1_000_000).parse().unwrap()
}

#[test]
fn pin_is_burned_by_the_first_wrong_guess() {
    let mut world = World::new(8);
    let mut offer = PinOffer::issue(&world.registry, NOW, &mut world.rng);
    let code = typed(&offer);

    let (guesser, m1) = ClientHandshake::pair_pin(&offer.rooms()[0], wrong(&code), &mut world.rng);
    let (daemon, m2) = answer_pin(
        &mut offer,
        &world.registry,
        &world.daemon,
        &m1,
        NOW,
        &mut world.rng,
    )
    .unwrap();
    let mallory = Identity::generate(&mut world.rng);
    assert_eq!(
        guesser.respond(&m2, &mallory).err(),
        Some(Error::AuthenticationFailed)
    );
    // The guesser cannot produce a valid key confirmation either.
    let forged = [[1, 1, 3, 2].as_slice(), &[0; 112]].concat();
    let result = daemon.finish(&forged, &mut world.registry, NOW, &mut world.rng);
    assert_eq!(result.err(), Some(Error::AuthenticationFailed));

    // Even the right code is now useless.
    let (_, m1) = ClientHandshake::pair_pin(&offer.rooms()[0], pin_of(&code), &mut world.rng);
    let second = answer_pin(
        &mut offer,
        &world.registry,
        &world.daemon,
        &m1,
        NOW,
        &mut world.rng,
    );
    assert_eq!(second.err(), Some(Error::PairingConsumed));
    assert_eq!(world.registry.records().count(), 0);
}

/// A guesser learns from the daemon's reply whether the guess was right, so walking away must cost
/// the attempt too. Same for a hello that is not even well formed.
#[test]
fn pin_is_burned_by_an_abandoned_or_malformed_attempt() {
    let mut world = World::new(9);
    for malformed in [false, true] {
        let mut offer = PinOffer::issue(&world.registry, NOW, &mut world.rng);
        let code = typed(&offer);
        let (_, mut hello) =
            ClientHandshake::pair_pin(&offer.rooms()[0], pin_of(&code), &mut world.rng);
        let good = hello.clone();
        if malformed {
            hello.pop();
        }
        let first = answer_pin(
            &mut offer,
            &world.registry,
            &world.daemon,
            &hello,
            NOW,
            &mut world.rng,
        );
        assert_eq!(first.is_err(), malformed);
        drop(first);
        let second = answer_pin(
            &mut offer,
            &world.registry,
            &world.daemon,
            &good,
            NOW,
            &mut world.rng,
        );
        assert_eq!(second.err(), Some(Error::PairingConsumed));
    }
}

#[test]
fn pin_code_is_bound_to_its_room() {
    let mut world = World::new(10);
    let mut offer = PinOffer::issue(&world.registry, NOW, &mut world.rng);
    let code = typed(&offer);
    let elsewhere = RoomId::random(&mut world.rng);
    let (client, m1) = ClientHandshake::pair_pin(&elsewhere, pin_of(&code), &mut world.rng);
    let (_, m2) = answer_pin(
        &mut offer,
        &world.registry,
        &world.daemon,
        &m1,
        NOW,
        &mut world.rng,
    )
    .unwrap();
    assert!(client.respond(&m2, &world.device).is_err());
}

/// A relay that runs its own handshake towards each side, guessing the code wrongly.
#[test]
fn pin_man_in_the_middle_fails_on_both_sides() {
    let mut world = World::new(11);
    let mut real = PinOffer::issue(&world.registry, NOW, &mut world.rng);
    let code = typed(&real);
    let mallory = Identity::generate(&mut world.rng);

    let (client, hello) =
        ClientHandshake::pair_pin(&real.rooms()[0], pin_of(&code), &mut world.rng);
    // Towards the device: an offer of Mallory's own, necessarily with another code or room.
    let mut fake = PinOffer::issue(&world.registry, NOW, &mut world.rng);
    let (_, m2) = answer_pin(
        &mut fake,
        &world.registry,
        &mallory,
        &hello,
        NOW,
        &mut world.rng,
    )
    .unwrap();
    assert!(client.respond(&m2, &world.device).is_err());
    // Towards the daemon: the device's SPAKE2 message with Mallory's ephemeral keys around it.
    let (mallory_client, mut m1) =
        ClientHandshake::pair_pin(&real.rooms()[0], wrong(&code), &mut world.rng);
    let spake_at = m1.len() - 33;
    m1[spake_at..].copy_from_slice(&hello[spake_at..]);
    let (_, m2) = answer_pin(
        &mut real,
        &world.registry,
        &world.daemon,
        &m1,
        NOW,
        &mut world.rng,
    )
    .unwrap();
    assert!(mallory_client.respond(&m2, &mallory).is_err());
    assert!(real.display_code().is_none());
}

#[test]
fn reconnect_requires_both_pinned_identities() {
    let mut world = World::new(12);
    let paired = world.qr(untouched).unwrap().paired.unwrap();
    let room = paired.routing_secret.rooms(NOW)[0];

    // Someone else answering in the daemon's place.
    let mallory = Identity::generate(&mut world.rng);
    let (client, m1) = ClientHandshake::reconnect(&paired, &room, &mut world.rng);
    let (_, m2) =
        DaemonHandshake::reconnect(&room, &world.registry, &mallory, &m1, NOW, &mut world.rng)
            .unwrap();
    assert!(client.respond(&m2, &world.device).is_err());

    // An unpaired device that somehow learned everything the paired one stores except its key.
    let device = std::mem::replace(&mut world.device, mallory);
    let refused = world.reconnect(&paired).unwrap_err();
    assert_eq!(refused, Error::AuthenticationFailed);

    // A recorded finish message replayed into a new handshake.
    world.device = device;
    let mut recorded = Vec::new();
    let (client, m1) = ClientHandshake::reconnect(&paired, &room, &mut world.rng);
    let (daemon, m2) = DaemonHandshake::reconnect(
        &room,
        &world.registry,
        &world.daemon,
        &m1,
        NOW,
        &mut world.rng,
    )
    .unwrap();
    let save = |index: usize, bytes: &mut Vec<u8>| {
        if index == 3 {
            recorded = bytes.clone();
        }
    };
    world.complete(client, daemon, m2, save).unwrap();
    let (daemon, _) = DaemonHandshake::reconnect(
        &room,
        &world.registry,
        &world.daemon,
        &m1,
        NOW,
        &mut world.rng,
    )
    .unwrap();
    let replay = daemon.finish(&recorded, &mut world.registry, NOW, &mut world.rng);
    assert_eq!(replay.err(), Some(Error::AuthenticationFailed));
}

/// The relay connects a device to a daemon waiting in a different room.
#[test]
fn handshakes_cannot_be_moved_between_rooms() {
    let mut world = World::new(22);
    let paired = world.qr(untouched).unwrap().paired.unwrap();
    let [current, previous] = paired.routing_secret.rooms(NOW);
    let (client, m1) = ClientHandshake::reconnect(&paired, &current, &mut world.rng);
    let (_, m2) = DaemonHandshake::reconnect(
        &previous,
        &world.registry,
        &world.daemon,
        &m1,
        NOW,
        &mut world.rng,
    )
    .unwrap();
    assert_eq!(
        client.respond(&m2, &world.device).err(),
        Some(Error::AuthenticationFailed)
    );
}

/// Someone who knows the daemon's public key and one of its rooms, like a relay shown an old
/// QR code, but not the device's routing secret.
#[test]
fn daemon_key_and_room_are_not_enough_to_recognise_a_daemon() {
    let mut world = World::new(23);
    let paired = world.qr(untouched).unwrap().paired.unwrap();
    let room = paired.routing_secret.rooms(NOW)[0];
    let probe = PairedDaemon {
        daemon_pk: paired.daemon_pk,
        routing_secret: RoutingSecret::generate(&mut world.rng),
    };
    let (client, m1) = ClientHandshake::reconnect(&probe, &room, &mut world.rng);
    let (_, m2) = DaemonHandshake::reconnect(
        &room,
        &world.registry,
        &world.daemon,
        &m1,
        NOW,
        &mut world.rng,
    )
    .unwrap();
    let opened = client.respond(&m2, &world.device);
    assert_eq!(opened.err(), Some(Error::AuthenticationFailed));
}

#[test]
fn a_device_is_accepted_only_in_its_own_room() {
    let mut world = World::new(24);
    let a = world.qr(untouched).unwrap().paired.unwrap();
    let device_a = std::mem::replace(&mut world.device, Identity::generate(&mut world.rng));
    let b = world.qr(untouched).unwrap().paired.unwrap();
    let device_b = std::mem::replace(&mut world.device, device_a);
    let room_b = b.routing_secret.rooms(NOW)[0];

    // Device A with its own credentials in B's room cannot read the daemon's answer.
    let (client, m1) = ClientHandshake::reconnect(&a, &room_b, &mut world.rng);
    let rng = &mut world.rng;
    let (_, m2) =
        DaemonHandshake::reconnect(&room_b, &world.registry, &world.daemon, &m1, NOW, rng).unwrap();
    let opened = client.respond(&m2, &world.device);
    assert_eq!(opened.err(), Some(Error::AuthenticationFailed));
    // Even with B's routing secret, A's otherwise valid identity is refused there.
    assert_eq!(
        world.reconnect(&b).unwrap_err(),
        Error::AuthenticationFailed
    );
    world.reconnect(&a).unwrap().assert_works();
    world.device = device_b;
    world.reconnect(&b).unwrap().assert_works();
}

#[test]
fn daemon_does_not_answer_in_rooms_that_are_not_current() {
    let mut world = World::new(25);
    let paired = world.qr(untouched).unwrap().paired.unwrap();
    let room = paired.routing_secret.rooms(NOW)[0];
    let (_, m1) = ClientHandshake::reconnect(&paired, &room, &mut world.rng);
    for (now, ok) in [
        (NOW, true),
        (NOW + ROOM_BUCKET_SECS, true),
        (NOW + 2 * ROOM_BUCKET_SECS, false),
    ] {
        let rng = &mut world.rng;
        let answer =
            DaemonHandshake::reconnect(&room, &world.registry, &world.daemon, &m1, now, rng);
        assert_eq!(answer.err(), (!ok).then_some(Error::UnknownRoom));
    }
}

#[test]
fn pin_offer_answers_in_both_of_its_rooms_but_only_once() {
    let mut world = World::new(26);
    for index in [0, 1] {
        world.device = Identity::generate(&mut world.rng);
        let mut offer = PinOffer::issue(&world.registry, NOW, &mut world.rng);
        let code = typed(&offer);
        let rooms = *offer.rooms();
        let rng = &mut world.rng;
        let (client, m1) = ClientHandshake::pair_pin(&rooms[index], pin_of(&code), rng);
        let room = &rooms[index];
        let (daemon, m2) = DaemonHandshake::pair_pin(
            &mut offer,
            room,
            &world.registry,
            &world.daemon,
            &m1,
            NOW,
            rng,
        )
        .unwrap();
        let other = &rooms[1 - index];
        let (_, m1) = ClientHandshake::pair_pin(other, pin_of(&code), rng);
        let second = DaemonHandshake::pair_pin(
            &mut offer,
            other,
            &world.registry,
            &world.daemon,
            &m1,
            NOW,
            rng,
        );
        assert_eq!(second.err(), Some(Error::PairingConsumed));
        world
            .complete(client, daemon, m2, untouched)
            .unwrap()
            .assert_works();
    }
}

#[test]
fn revoke_all_cancels_outstanding_offers() {
    let mut world = World::new(27);
    let qr = QrOffer::issue(&world.registry, NOW, &mut world.rng);
    let mut pin = PinOffer::issue(&world.registry, NOW, &mut world.rng);
    let (_, qr_hello) = ClientHandshake::pair_qr(&world.invite(&qr), NOW, &mut world.rng).unwrap();
    let room = pin.rooms()[0];
    let (_, pin_hello) = ClientHandshake::pair_pin(&room, pin_of(&typed(&pin)), &mut world.rng);
    // There is nothing to revoke yet, but the offers must still die.
    assert_eq!(world.registry.revoke_all(NOW), 0);

    let (registry, daemon, rng) = (&world.registry, &world.daemon, &mut world.rng);
    let result = DaemonHandshake::pair_qr(&qr, registry, daemon, &qr_hello, NOW, rng);
    assert_eq!(result.err(), Some(Error::PairingCancelled));
    let result = DaemonHandshake::pair_pin(&mut pin, &room, registry, daemon, &pin_hello, NOW, rng);
    assert_eq!(result.err(), Some(Error::PairingCancelled));
    assert!(pin.display_code().is_none());

    world.qr(untouched).expect("new offers work");
}

#[test]
fn revoke_all_cancels_pairings_in_flight() {
    let mut world = World::new(28);
    let qr = QrOffer::issue(&world.registry, NOW, &mut world.rng);
    let (qr_client, m1) =
        ClientHandshake::pair_qr(&world.invite(&qr), NOW, &mut world.rng).unwrap();
    let (registry, daemon, rng) = (&world.registry, &world.daemon, &mut world.rng);
    let (qr_daemon, qr_m2) =
        DaemonHandshake::pair_qr(&qr, registry, daemon, &m1, NOW, rng).unwrap();
    let mut pin = PinOffer::issue(registry, NOW, rng);
    let room = pin.rooms()[0];
    let (pin_client, m1) = ClientHandshake::pair_pin(&room, pin_of(&typed(&pin)), rng);
    let (pin_daemon, pin_m2) =
        DaemonHandshake::pair_pin(&mut pin, &room, registry, daemon, &m1, NOW, rng).unwrap();

    world.registry.revoke_all(NOW);
    for (client, daemon, m2) in [
        (qr_client, qr_daemon, qr_m2),
        (pin_client, pin_daemon, pin_m2),
    ] {
        let result = world.complete(client, daemon, m2, untouched);
        assert_eq!(result.unwrap_err(), Error::PairingCancelled);
    }
    assert_eq!(world.registry.records().count(), 0);
}

#[derive(Default)]
struct CountingWaker(AtomicUsize);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn revocation_aborts_live_sessions_and_blocks_the_device_for_good() {
    let mut world = World::new(13);
    let mut first = world.qr(untouched).unwrap();
    let paired = first.paired.clone().unwrap();
    let mut second = world.reconnect(&paired).unwrap();
    let in_flight = first.client.seal(b"sent before revocation", NOW).unwrap();

    let counter = Arc::new(CountingWaker::default());
    let waker = Waker::from(counter.clone());
    let mut cx = Context::from_waker(&waker);
    let mut revoked = pin!(second.daemon.revocation().unwrap().revoked());
    assert!(revoked.as_mut().poll(&mut cx).is_pending());
    assert!(revoked.as_mut().poll(&mut cx).is_pending());

    let id = DeviceId::from(&world.device.public_key());
    assert_eq!(world.registry.revoke(&id, NOW + 5), Ok(true));
    assert_eq!(world.registry.revoke(&id, NOW + 9), Ok(false));
    assert_eq!(counter.0.load(Ordering::SeqCst), 1);
    assert!(revoked.as_mut().poll(&mut cx).is_ready());

    assert_eq!(first.daemon.open(&in_flight), Err(Error::DeviceRevoked));
    assert_eq!(second.daemon.seal(b"x", NOW), Err(Error::DeviceRevoked));
    assert_eq!(second.daemon.abort_reason(), Some(Error::DeviceRevoked));

    let record = world.registry.get(&id).unwrap();
    assert_eq!(record.revoked_at, Some(NOW + 5));
    assert_eq!(record.routing_secret, None);
    assert!(world.registry.listen_rooms(NOW).is_empty());

    // Also after a daemon restart, and also by pairing the same key again.
    let saved: Vec<_> = world.registry.records().cloned().collect();
    world.registry = DeviceRegistry::from_records(saved).unwrap();
    assert_eq!(world.reconnect(&paired).unwrap_err(), Error::UnknownRoom);
    assert_eq!(world.qr(untouched).unwrap_err(), Error::DeviceRevoked);
}

/// Revocation lands between the daemon's hello and the device's proof.
#[test]
fn revocation_during_a_handshake_wins() {
    let mut world = World::new(14);
    let paired = world.qr(untouched).unwrap().paired.unwrap();
    let room = paired.routing_secret.rooms(NOW)[0];
    let (client, m1) = ClientHandshake::reconnect(&paired, &room, &mut world.rng);
    let (daemon, m2) = DaemonHandshake::reconnect(
        &room,
        &world.registry,
        &world.daemon,
        &m1,
        NOW,
        &mut world.rng,
    )
    .unwrap();
    assert_eq!(world.registry.revoke_all(NOW), 1);
    let result = world.complete(client, daemon, m2, untouched);
    assert_eq!(result.unwrap_err(), Error::DeviceRevoked);
}

#[test]
fn inconsistent_registry_records_are_refused() {
    let mut world = World::new(15);
    world.qr(untouched).unwrap();
    let good = world.registry.records().next().unwrap().clone();
    let mut wrong_id = good.clone();
    wrong_id.device_id = DeviceId::from_bytes([0; 16]);
    let mut half_revoked = good.clone();
    half_revoked.revoked_at = Some(NOW);
    for records in [
        vec![wrong_id],
        vec![half_revoked],
        vec![good.clone(), good.clone()],
    ] {
        assert!(DeviceRegistry::from_records(records).is_err());
    }
    assert!(DeviceRegistry::from_records([good]).is_ok());
}

#[test]
fn rooms_rotate_hourly_with_one_hour_of_overlap() {
    let mut rng = ChaCha20Rng::seed_from_u64(16);
    let secret = RoutingSecret::generate(&mut rng);
    let hour = NOW - NOW % ROOM_BUCKET_SECS;
    let [current, previous] = secret.rooms(hour);
    assert_ne!(current, previous);
    assert_eq!(
        secret.rooms(hour + ROOM_BUCKET_SECS - 1),
        [current, previous]
    );
    assert_eq!(secret.rooms(hour + ROOM_BUCKET_SECS)[1], current);
    assert_eq!(secret.rooms(hour - 1)[0], previous);
    assert!(!secret.rooms(hour + 2 * ROOM_BUCKET_SECS).contains(&current));
    assert!(!RoutingSecret::generate(&mut rng)
        .rooms(hour)
        .contains(&current));
    assert_eq!(current.to_string().parse(), Ok(current));
}

fn assert_dead(session: &mut Session) {
    assert_eq!(session.seal(b"", NOW), Err(Error::SessionAborted));
    assert_eq!(session.open(&[]), Err(Error::SessionAborted));
    assert_eq!(session.on_transport_eof(), Err(Error::SessionAborted));
}

#[test]
fn replay_reorder_reflection_and_cross_session_frames_abort() {
    let mut world = World::new(17);
    let paired = world.qr(untouched).unwrap().paired.unwrap();

    let mut replay = world.reconnect(&paired).unwrap();
    let frame = replay.client.seal(b"pay 10", NOW).unwrap();
    replay.daemon.open(&frame).unwrap();
    assert_eq!(replay.daemon.open(&frame), Err(Error::UnexpectedFrame));
    assert_dead(&mut replay.daemon);

    let mut reorder = world.reconnect(&paired).unwrap();
    reorder.client.seal(b"first", NOW).unwrap();
    let second = reorder.client.seal(b"second", NOW).unwrap();
    assert_eq!(reorder.daemon.open(&second), Err(Error::UnexpectedFrame));
    assert_dead(&mut reorder.daemon);

    let mut reflect = world.reconnect(&paired).unwrap();
    let mut frame = reflect.client.seal(b"to the daemon", NOW).unwrap();
    // Rewriting the direction byte gets past the header check but not past the directional key.
    let mut disguised = reflect.client.seal(b"", NOW).unwrap();
    assert_eq!(reflect.client.open(&frame), Err(Error::UnexpectedFrame));
    assert_dead(&mut reflect.client);
    let mut reflect = world.reconnect(&paired).unwrap();
    disguised.clone_from(&reflect.client.seal(b"to the daemon", NOW).unwrap());
    disguised[18] = Direction::DaemonToClient as u8;
    assert_eq!(
        reflect.client.open(&disguised),
        Err(Error::AuthenticationFailed)
    );

    let mut other = world.reconnect(&paired).unwrap();
    assert_eq!(other.daemon.open(&frame), Err(Error::UnexpectedFrame));
    let mut other = world.reconnect(&paired).unwrap();
    frame[2..18].copy_from_slice(other.daemon.id());
    assert_eq!(other.daemon.open(&frame), Err(Error::AuthenticationFailed));
}

#[test]
fn every_corrupted_bit_and_length_of_a_frame_aborts() {
    let mut world = World::new(18);
    let paired = world.qr(untouched).unwrap().paired.unwrap();
    let frame_len = FRAME_HEADER_LEN + 3 + 16;
    for case in 0..frame_len * 9 {
        let mut pair = world.reconnect(&paired).unwrap();
        let mut frame = pair.client.seal(b"abc", NOW).unwrap();
        assert_eq!(frame.len(), frame_len);
        match case.checked_sub(frame_len * 8) {
            None => frame[case / 8] ^= 1 << (case % 8),
            Some(shorter) => frame.truncate(shorter),
        }
        assert!(pair.daemon.open(&frame).is_err(), "case {case}");
        assert_dead(&mut pair.daemon);
    }
}

#[test]
fn random_input_never_panics_or_authenticates() {
    let mut world = World::new(19);
    let paired = world.qr(untouched).unwrap().paired.unwrap();
    let room = paired.routing_secret.rooms(NOW)[0];
    for _ in 0..500 {
        let mut junk = vec![0; world.rng.next_u32() as usize % 1400];
        world.rng.fill_bytes(&mut junk);
        if junk.len() > 4 && junk[0] & 1 == 0 {
            junk[..4].copy_from_slice(&[1, 1, 1, 3]);
        }
        assert!(DaemonHandshake::reconnect(
            &room,
            &world.registry,
            &world.daemon,
            &junk,
            NOW,
            &mut world.rng
        )
        .is_err());
        let text = String::from_utf8_lossy(&junk);
        assert!(QrInvite::parse(&text, NOW).is_err());
        assert!(QrInvite::parse(&format!("https://a/pair#{text}"), NOW).is_err());
    }
}

#[test]
fn only_an_authenticated_close_ends_a_stream_cleanly() {
    let mut world = World::new(20);
    let paired = world.qr(untouched).unwrap().paired.unwrap();

    let mut cut = world.reconnect(&paired).unwrap();
    let frame = cut.client.seal(b"part one", NOW).unwrap();
    cut.daemon.open(&frame).unwrap();
    assert_eq!(cut.daemon.on_transport_eof(), Err(Error::Truncated));
    assert_dead(&mut cut.daemon);

    // Dropping data and delivering only the close is a gap, not an end.
    let mut gap = world.reconnect(&paired).unwrap();
    gap.client.seal(b"dropped", NOW).unwrap();
    let close = gap.client.close(NOW).unwrap();
    assert_eq!(gap.daemon.open(&close), Err(Error::UnexpectedFrame));

    let mut done = world.reconnect(&paired).unwrap();
    let close = done.client.close(NOW).unwrap();
    assert_eq!(done.client.seal(b"", NOW), Err(Error::SessionClosed));
    assert_eq!(done.client.on_transport_eof(), Err(Error::Truncated));
    done.daemon.open(&close).unwrap();
    assert_eq!(done.daemon.open(&close), Err(Error::UnexpectedFrame));
}

#[test]
fn frame_size_is_capped_at_the_relay_limit() {
    let mut pair = World::new(21).qr(untouched).unwrap();
    let largest = vec![7; MAX_PLAINTEXT_LEN];
    let frame = pair.client.seal(&largest, NOW).unwrap();
    assert_eq!(frame.len(), MAX_FRAME_LEN);
    assert_eq!(pair.daemon.open(&frame), Ok(Event::Data(largest)));
    let too_large = vec![7; MAX_PLAINTEXT_LEN + 1];
    assert_eq!(
        pair.client.seal(&too_large, NOW),
        Err(Error::MessageTooLarge)
    );
    assert!(pair.client.seal(b"still usable", NOW).is_ok());
}
