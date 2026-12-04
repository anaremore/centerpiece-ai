//! What the relay gets to see. Lives in its own process because it captures all logging.

mod support;

use std::sync::{Arc, Mutex};

use core_e2ee::*;
use support::*;

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[tokio::test]
async fn relay_sees_and_logs_no_plaintext_secrets_or_identities() {
    let logs = LogBuffer::default();
    let writer = logs.clone();
    // Global and unfiltered: every crate in the process, the WebSocket library included.
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let relay = relay().await;
    let daemon = Daemon::new(&relay);
    let evil = EvilRelay::passive(&relay).await;
    let question: &[u8] = b"what is my account balance at the bank?";
    let answer: Vec<u8> = question.iter().rev().copied().collect();
    let mut secrets = vec![question.to_vec(), answer];

    let offer = daemon.offer_qr();
    let url = qr_url(&daemon, &offer, evil.url());
    let psk = url.split_once("&psk=").unwrap().1[..43].to_owned();
    // `RoomId` doubles as a base64url decoder for 32 bytes.
    secrets.push(psk.parse::<RoomId>().unwrap().as_bytes().to_vec());
    secrets.push(psk.into_bytes());
    let served = daemon.serve(offer).await;
    let mut phone = Device::new(10);
    let (mut connection, phone_pairing) = phone.pair_qr(&url).await.unwrap();
    connection.round_trip(question).await;
    connection.close_cleanly().await;
    served.await.unwrap().unwrap();

    let (offer, code) = daemon.offer_pin();
    let room = offer.room();
    let served = daemon.serve(offer).await;
    let mut laptop = Device::new(11);
    let (mut connection, laptop_pairing) = laptop.pair_pin(evil.url(), &room, &code).await.unwrap();
    connection.round_trip(question).await;
    connection.close_cleanly().await;
    served.await.unwrap().unwrap();
    secrets.push(code.as_str().as_bytes().to_vec());

    let room = phone_pairing.routing_secret.rooms(NOW)[0];
    let rooms = [room];
    let served = daemon.serve(Auth::Reconnect(room)).await;
    let mut connection = phone.reconnect(evil.url(), &phone_pairing).await.unwrap();
    connection.round_trip(question).await;
    connection.close_cleanly().await;
    served.await.unwrap().unwrap();

    for identity in [&daemon.identity, &phone.identity, &laptop.identity] {
        let key = identity.public_key();
        secrets.push(key.as_bytes().to_vec());
        secrets.push(key.to_base64url().into_bytes());
        secrets.push(identity.seed().to_vec());
    }
    for pairing in [&phone_pairing, &laptop_pairing] {
        secrets.push(pairing.routing_secret.expose().to_vec());
    }

    let seen = evil.seen();
    // Three connections of one request path, four handshake and four session frames each.
    assert_eq!(seen.len(), 3 * 9);
    let session_frames = seen
        .iter()
        .filter(|frame| frame.len() == FRAME_HEADER_LEN + question.len() + 16);
    assert_eq!(session_frames.count(), 6, "the messages did pass through");
    for secret in &secrets {
        for item in &seen {
            assert!(!contains(item, secret), "{} bytes leaked", secret.len());
        }
    }

    let logs = logs.0.lock().unwrap().clone();
    for secret in &secrets {
        assert!(!contains(&logs, secret), "{} bytes logged", secret.len());
    }
    // The relay's own messages, the only ones its binary prints, do not even name rooms.
    let logs = String::from_utf8(logs).unwrap();
    let own: Vec<_> = logs
        .lines()
        .filter(|line| line.contains(" relayd: "))
        .collect();
    assert!(own[0].contains("relay listening"), "logs were captured");
    for room in rooms {
        assert!(!own.iter().any(|line| line.contains(&room.to_string())));
    }
}
