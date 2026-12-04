//! The merge gate for remote connect: everything a malicious relay can do, over real sockets.

#[path = "support/mod.rs"]
mod support;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use core_e2ee::*;
use support::{Act::*, *};
use Direction::*;

/// Pairs over an honest path and leaves no connection open.
async fn paired(
    daemon: &Arc<Daemon>,
    relay: &relayd::RelayHandle,
    device: &mut Device,
) -> PairedDaemon {
    let offer = daemon.offer_qr();
    let url = qr_url(daemon, &offer, &relay.ws_url());
    let served = daemon.serve(offer).await;
    let (connection, paired) = device.pair_qr(&url).await.unwrap();
    connection.close_cleanly().await;
    assert_eq!(served.await.unwrap(), Ok(()));
    paired
}

#[tokio::test]
async fn pairing_messaging_close_and_reconnect_work_end_to_end() {
    let relay = relay().await;
    let daemon = Daemon::new(&relay);

    let offer = daemon.offer_qr();
    let url = qr_url(&daemon, &offer, &relay.ws_url());
    let served = daemon.serve(offer).await;
    let mut phone = Device::new(1);
    let (mut connection, phone_pairing) = phone.pair_qr(&url).await.unwrap();
    connection.round_trip(b"hello from the phone").await;
    connection.round_trip(&vec![42; MAX_PLAINTEXT_LEN]).await;
    connection.close_cleanly().await;
    assert_eq!(served.await.unwrap(), Ok(()));

    let (offer, code) = daemon.offer_pin();
    let served = daemon.serve(offer).await;
    let mut laptop = Device::new(2);
    let (mut connection, laptop_pairing) = laptop.pair_pin(&relay.ws_url(), &code).await.unwrap();
    assert_eq!(laptop_pairing.daemon_pk, daemon.identity.public_key());
    connection.round_trip(b"hello from the laptop").await;
    connection.close_cleanly().await;
    assert_eq!(served.await.unwrap(), Ok(()));

    for (device, pairing) in [(&mut phone, phone_pairing), (&mut laptop, laptop_pairing)] {
        // The daemon waits where its own registry tells it to, not where the device says.
        let id = DeviceId::from(&device.identity.public_key());
        let rooms = daemon.registry.lock().unwrap().listen_rooms(NOW);
        let room = rooms.iter().find(|(device, _)| *device == id).unwrap().1[0];
        let served = daemon.serve(Auth::Reconnect(room)).await;
        let mut connection = device.reconnect(&relay.ws_url(), &pairing).await.unwrap();
        connection.round_trip(b"back again").await;
        connection.close_cleanly().await;
        assert_eq!(served.await.unwrap(), Ok(()));
    }
}

/// Replaces one side's ephemeral public keys with the attacker's in transit.
#[tokio::test]
async fn swapping_ephemeral_keys_breaks_every_handshake() {
    let relay = relay().await;
    let daemon = Daemon::new(&relay);
    let mut device = Device::new(3);
    let pairing = paired(&daemon, &relay, &mut device).await;

    // Public keys of a hello the attacker generated itself, of the same shape as the real one.
    let (_, own_hello) =
        ClientHandshake::reconnect(&pairing, &RoomId::random(&mut device.rng), &mut device.rng);
    const X25519: std::ops::Range<usize> = 4..36;
    const ML_KEM: std::ops::Range<usize> = 36..1220;

    for (direction, range) in [
        (ClientToDaemon, X25519),
        (ClientToDaemon, ML_KEM),
        (ClientToDaemon, X25519.start..ML_KEM.end),
        (DaemonToClient, X25519),
    ] {
        for mode in ["qr", "pin", "reconnect"] {
            let (own_hello, range) = (own_hello.clone(), range.clone());
            let evil = EvilRelay::start(
                &relay,
                Box::new(move |dir, index, mut frame| {
                    if (dir, index) == (direction, 0) {
                        frame[range.clone()].copy_from_slice(&own_hello[range.clone()]);
                    }
                    vec![Forward(frame)]
                }),
            )
            .await;
            let mut victim = Device::new(4);
            let (served, result) = match mode {
                "qr" => {
                    let offer = daemon.offer_qr();
                    let url = qr_url(&daemon, &offer, evil.url());
                    let served = daemon.serve(offer).await;
                    (served, victim.pair_qr(&url).await.err())
                }
                "pin" => {
                    let (offer, code) = daemon.offer_pin();
                    let served = daemon.serve(offer).await;
                    (served, victim.pair_pin(evil.url(), &code).await.err())
                }
                _ => {
                    let room = pairing.routing_secret.rooms(NOW)[0];
                    let served = daemon.serve(Auth::Reconnect(room)).await;
                    (served, device.reconnect(evil.url(), &pairing).await.err())
                }
            };
            let expected = Some(Failure::Protocol(Error::AuthenticationFailed));
            assert_eq!(result, expected, "{mode} {direction:?}");
            assert!(served.await.unwrap().is_err());
        }
    }
    assert_eq!(daemon.registry.lock().unwrap().records().count(), 1);
}

/// Terminates the handshake on both sides with the attacker's own identity and keys.
#[tokio::test]
async fn full_man_in_the_middle_fails_for_qr_and_pin() {
    let relay = relay().await;
    let daemon = Daemon::new(&relay);

    for use_pin in [false, true] {
        let mut mallory = Device::new(5);
        let (offer, code) = if use_pin {
            daemon.offer_pin()
        } else {
            (daemon.offer_qr(), "0000-000000".to_owned())
        };
        let room = offer.room();
        // Everything the relay knows about the offer: its room. The secrets are guesses.
        let guess = wrong_pin(&code);
        let mut towards_daemon = None;
        let evil = EvilRelay::start(
            &relay,
            Box::new(move |direction, index, frame| {
                let rng = &mut mallory.rng;
                let registry = DeviceRegistry::new();
                match (direction, index) {
                    (ClientToDaemon, 0) if use_pin => {
                        let mut fake = PinOffer::issue(&registry, NOW, rng);
                        let identity = &mallory.identity;
                        let fake_room = fake.rooms()[0];
                        let (_, to_device) = DaemonHandshake::pair_pin(
                            &mut fake, &fake_room, &registry, identity, &frame, NOW, rng,
                        )
                        .unwrap();
                        let guess: ManualCode = guess.parse().unwrap();
                        let (state, to_daemon) = ClientHandshake::pair_pin(&room, guess.pin, rng);
                        towards_daemon = Some(state);
                        vec![Reflect(to_device), Forward(to_daemon)]
                    }
                    (ClientToDaemon, 0) => {
                        let fake = QrOffer::issue(&registry, NOW, rng);
                        let identity = &mallory.identity;
                        let (_, to_device) =
                            DaemonHandshake::pair_qr(&fake, &registry, identity, &frame, NOW, rng)
                                .unwrap();
                        vec![Reflect(to_device), Forward(frame)]
                    }
                    (DaemonToClient, 0) => {
                        if let Some(state) = towards_daemon.take() {
                            assert!(state.respond(&frame, &mallory.identity).is_err());
                        }
                        // The best remaining option: an unauthenticated finish of the right size.
                        let mode = frame[3];
                        vec![Reflect([[1, 1, 3, mode].as_slice(), &[0; 112]].concat())]
                    }
                    _ => vec![],
                }
            }),
        )
        .await;

        let mut victim = Device::new(6);
        let result = if use_pin {
            let served = daemon.serve(offer).await;
            let attempt = victim.pair_pin(evil.url(), &code).await.err();
            (attempt, served)
        } else {
            let url = qr_url(&daemon, &offer, evil.url());
            let served = daemon.serve(offer).await;
            (victim.pair_qr(&url).await.err(), served)
        };
        let (attempt, served) = result;
        let rejected = Failure::Protocol(Error::AuthenticationFailed);
        assert_eq!(attempt.as_ref(), Some(&rejected));
        // Depending on who hangs up first, the daemon sees the forgery or the disconnect.
        let daemon_side = served.await.unwrap().unwrap_err();
        assert!([rejected, Failure::Disconnected].contains(&daemon_side));
        assert_eq!(daemon.registry.lock().unwrap().records().count(), 0);
    }
}

#[tokio::test]
async fn second_pin_guess_fails_even_if_it_is_right() {
    let relay = relay().await;
    let daemon = Daemon::new(&relay);
    let (offer, code) = daemon.offer_pin();

    let served = daemon.serve(offer.clone()).await;
    let mut guesser = Device::new(7);
    let first = guesser.pair_pin(&relay.ws_url(), &wrong_pin(&code)).await;
    assert_eq!(
        first.err(),
        Some(Failure::Protocol(Error::AuthenticationFailed))
    );
    assert!(served.await.unwrap().is_err());

    let served = daemon.serve(offer).await;
    let second = guesser.pair_pin(&relay.ws_url(), &code).await;
    assert_eq!(second.err(), Some(Failure::Disconnected));
    assert_eq!(
        served.await.unwrap(),
        Err(Failure::Protocol(Error::PairingConsumed))
    );
    assert_eq!(daemon.registry.lock().unwrap().records().count(), 0);
}

/// Runs a session through `tamper`, with the device sending three messages, and returns how the
/// device and the daemon each saw it end.
async fn attack_session(tamper: Tamper) -> (Error, Failure) {
    let relay = relay().await;
    let daemon = Daemon::new(&relay);
    let mut device = Device::new(8);
    let pairing = paired(&daemon, &relay, &mut device).await;
    let evil = EvilRelay::start(&relay, tamper).await;
    let room = pairing.routing_secret.rooms(NOW)[0];
    let served = daemon.serve(Auth::Reconnect(room)).await;
    let mut connection = device.reconnect(evil.url(), &pairing).await.unwrap();
    for message in [b"one", b"two", b"six"] {
        connection.send(message).await;
    }
    let device_side = loop {
        match connection.recv().await {
            Ok(Event::Data(_)) => {}
            Ok(Event::Close) => panic!("the daemon never closes first"),
            Err(error) => break error,
        }
    };
    drop(connection);
    (device_side, served.await.unwrap().unwrap_err())
}

#[tokio::test]
async fn replayed_frame_aborts() {
    let (_, daemon) = attack_session(Box::new(|dir, index, frame| {
        if (dir, index) == (ClientToDaemon, 2) {
            vec![Forward(frame.clone()), Forward(frame)]
        } else {
            vec![Forward(frame)]
        }
    }))
    .await;
    assert_eq!(daemon, Failure::Protocol(Error::UnexpectedFrame));
}

#[tokio::test]
async fn reordered_frames_abort() {
    let mut held = None;
    let (_, daemon) = attack_session(Box::new(move |dir, index, frame| match (dir, index) {
        (ClientToDaemon, 2) => {
            held = Some(frame);
            vec![]
        }
        (ClientToDaemon, 3) => vec![Forward(frame), Forward(held.take().unwrap())],
        _ => vec![Forward(frame)],
    }))
    .await;
    assert_eq!(daemon, Failure::Protocol(Error::UnexpectedFrame));
}

#[tokio::test]
async fn reflected_frame_aborts() {
    let (device, _) = attack_session(Box::new(|dir, index, frame| {
        if (dir, index) == (ClientToDaemon, 2) {
            vec![Reflect(frame)]
        } else {
            vec![Forward(frame)]
        }
    }))
    .await;
    assert_eq!(device, Error::UnexpectedFrame);
}

/// The relay also rewrites the direction byte, so only the directional key is left to stop it.
#[tokio::test]
async fn reflected_frame_with_rewritten_direction_aborts() {
    let (device, _) = attack_session(Box::new(|dir, index, mut frame| {
        if (dir, index) == (ClientToDaemon, 2) {
            frame[18] = DaemonToClient as u8;
            vec![Reflect(frame)]
        } else {
            vec![Forward(frame)]
        }
    }))
    .await;
    assert_eq!(device, Error::AuthenticationFailed);
}

#[tokio::test]
async fn flipped_ciphertext_bit_aborts() {
    for target in [ClientToDaemon, DaemonToClient] {
        let (device, daemon) = attack_session(Box::new(move |dir, index, mut frame| {
            if (dir, index) == (target, 2) {
                frame[FRAME_HEADER_LEN] ^= 1;
            }
            vec![Forward(frame)]
        }))
        .await;
        if target == ClientToDaemon {
            assert_eq!(daemon, Failure::Protocol(Error::AuthenticationFailed));
        } else {
            assert_eq!(device, Error::AuthenticationFailed);
        }
    }
}

/// The relay ends the stream politely, with a normal WebSocket close, after the second message.
#[tokio::test]
async fn truncated_stream_is_not_a_clean_end_for_either_side() {
    let (device, daemon) = attack_session(Box::new(|dir, index, frame| {
        if (dir, index) == (ClientToDaemon, 4) {
            vec![Cut]
        } else {
            vec![Forward(frame)]
        }
    }))
    .await;
    assert_eq!(device, Error::Truncated);
    assert_eq!(daemon, Failure::Protocol(Error::Truncated));
}

#[tokio::test]
async fn revocation_drops_the_live_session_within_100ms_and_blocks_reconnect() {
    let relay = relay().await;
    let daemon = Daemon::new(&relay);
    let mut device = Device::new(9);
    let pairing = paired(&daemon, &relay, &mut device).await;
    let device_id = DeviceId::from(&device.identity.public_key());
    let room = pairing.routing_secret.rooms(NOW)[0];

    let served = daemon.serve(Auth::Reconnect(room)).await;
    let mut connection = device.reconnect(&relay.ws_url(), &pairing).await.unwrap();
    connection.round_trip(b"in the middle of something").await;

    let start = Instant::now();
    assert_eq!(
        daemon.registry.lock().unwrap().revoke(&device_id, NOW),
        Ok(true)
    );
    // The connection is idle at this point, so only the revocation itself can end it.
    let end = tokio::time::timeout(Duration::from_secs(5), connection.recv()).await;
    assert_eq!(end, Ok(Err(Error::Truncated)));
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_millis(100), "took {elapsed:?}");
    let revoked = Err(Failure::Protocol(Error::DeviceRevoked));
    assert_eq!(served.await.unwrap(), revoked);

    // The daemon no longer waits anywhere for this device.
    assert!(daemon.registry.lock().unwrap().listen_rooms(NOW).is_empty());
    let refused = device.reconnect(&relay.ws_url(), &pairing).await;
    assert_eq!(refused.err(), Some(Failure::Refused));
    // And if it did, the handshake would still turn the device away.
    let served = daemon.serve(Auth::Reconnect(room)).await;
    let refused = device.reconnect(&relay.ws_url(), &pairing).await;
    assert_eq!(refused.err(), Some(Failure::Disconnected));
    let unknown = Err(Failure::Protocol(Error::UnknownRoom));
    assert_eq!(served.await.unwrap(), unknown);
}

#[tokio::test]
async fn revoke_all_cancels_an_outstanding_qr_code() {
    let relay = relay().await;
    let daemon = Daemon::new(&relay);
    let offer = daemon.offer_qr();
    let url = qr_url(&daemon, &offer, &relay.ws_url());
    let served = daemon.serve(offer).await;
    daemon.registry.lock().unwrap().revoke_all(NOW);

    let attempt = Device::new(12).pair_qr(&url).await;
    assert_eq!(attempt.err(), Some(Failure::Disconnected));
    let cancelled = Err(Failure::Protocol(Error::PairingCancelled));
    assert_eq!(served.await.unwrap(), cancelled);
    assert_eq!(daemon.registry.lock().unwrap().records().count(), 0);
}

/// The relay holds the device's finish message back until the user has hit the panic button.
#[tokio::test]
async fn revoke_all_between_messages_2_and_3_stops_the_pairing() {
    let relay = relay().await;
    let daemon = Daemon::new(&relay);
    for use_pin in [false, true] {
        let target = daemon.clone();
        let evil = EvilRelay::start(
            &relay,
            Box::new(move |direction, index, frame| {
                if (direction, index) == (ClientToDaemon, 1) {
                    target.registry.lock().unwrap().revoke_all(NOW);
                }
                vec![Forward(frame)]
            }),
        )
        .await;
        let mut device = Device::new(13);
        let (served, attempt) = if use_pin {
            let (offer, code) = daemon.offer_pin();
            let served = daemon.serve(offer).await;
            (served, device.pair_pin(evil.url(), &code).await.err())
        } else {
            let offer = daemon.offer_qr();
            let url = qr_url(&daemon, &offer, evil.url());
            let served = daemon.serve(offer).await;
            (served, device.pair_qr(&url).await.err())
        };
        assert_eq!(attempt, Some(Failure::Disconnected));
        let cancelled = Err(Failure::Protocol(Error::PairingCancelled));
        assert_eq!(served.await.unwrap(), cancelled);
        assert_eq!(daemon.registry.lock().unwrap().records().count(), 0);
    }
}
