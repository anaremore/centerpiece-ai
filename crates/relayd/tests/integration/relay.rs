//! The relay's own rules: routing, size and rate limits, eviction, and serving nothing else.

use crate::support;

use std::time::{Duration, Instant};

use core_e2ee::RoomId;
use futures_util::{SinkExt, StreamExt};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use relayd::{spawn_local_with, RelayConfig, RelayHandle, MAX_FRAME_LEN};
use support::{dial, recv, relay, send, tungstenite, Ws};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use tungstenite::{client::IntoClientRequest, Message};

const SOON: Duration = Duration::from_secs(5);

fn room(seed: u64) -> RoomId {
    RoomId::random(&mut ChaCha20Rng::seed_from_u64(seed))
}

async fn open(relay: &RelayHandle, room: &RoomId) -> (Ws, Ws) {
    let daemon = dial(&relay.ws_url(), room, "daemon").await.unwrap();
    let client = dial(&relay.ws_url(), room, "client").await.unwrap();
    (daemon, client)
}

fn status(result: Result<Ws, tungstenite::Error>) -> u16 {
    match result {
        Err(tungstenite::Error::Http(response)) => response.status().as_u16(),
        other => panic!("expected an HTTP refusal, got {other:?}"),
    }
}

async fn ended(ws: &mut Ws) -> bool {
    timeout(SOON, recv(ws)).await == Ok(None)
}

async fn until(mut condition: impl FnMut() -> bool) {
    let wait = async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(SOON, wait).await.expect("condition never held");
}

#[tokio::test]
async fn frames_stay_inside_their_room() {
    let relay = relay().await;
    let (mut daemon_a, mut client_a) = open(&relay, &room(1)).await;
    let (mut daemon_b, mut client_b) = open(&relay, &room(2)).await;
    send(&mut client_a, b"a up".to_vec()).await;
    send(&mut client_b, b"b up".to_vec()).await;
    send(&mut daemon_a, b"a down".to_vec()).await;
    send(&mut daemon_b, b"b down".to_vec()).await;
    assert_eq!(recv(&mut daemon_a).await.unwrap(), b"a up");
    assert_eq!(recv(&mut daemon_b).await.unwrap(), b"b up");
    assert_eq!(recv(&mut client_a).await.unwrap(), b"a down");
    assert_eq!(recv(&mut client_b).await.unwrap(), b"b down");
}

#[tokio::test]
async fn a_room_seats_one_daemon_and_one_client() {
    let relay = relay().await;
    let url = relay.ws_url();
    let id = room(1);
    assert_eq!(status(dial(&url, &id, "client").await), 404);
    let _daemon = dial(&url, &id, "daemon").await.unwrap();
    assert_eq!(status(dial(&url, &id, "daemon").await), 409);
    let _client = dial(&url, &id, "client").await.unwrap();
    assert_eq!(status(dial(&url, &id, "client").await), 409);
    assert_eq!(status(dial(&url, &id, "observer").await), 404);
}

#[tokio::test]
async fn either_side_leaving_ends_the_room_after_delivering_what_was_sent() {
    let relay = relay().await;
    for client_leaves in [true, false] {
        let (daemon, client) = open(&relay, &room(1)).await;
        let (mut leaver, mut stayer) = if client_leaves {
            (client, daemon)
        } else {
            (daemon, client)
        };
        for i in 0..20 {
            send(&mut leaver, vec![i; 10_000]).await;
        }
        drop(leaver);
        for i in 0..20 {
            assert_eq!(recv(&mut stayer).await, Some(vec![i; 10_000]));
        }
        assert!(ended(&mut stayer).await);
        until(|| relay.open_rooms() == 0).await;
    }
}

#[tokio::test]
async fn frames_up_to_64_kib_pass_and_larger_ones_disconnect() {
    let relay = relay().await;
    let (mut daemon, mut client) = open(&relay, &room(1)).await;
    send(&mut client, vec![1; MAX_FRAME_LEN]).await;
    assert_eq!(recv(&mut daemon).await.unwrap().len(), MAX_FRAME_LEN);
    send(&mut client, vec![1; MAX_FRAME_LEN + 1]).await;
    assert!(ended(&mut client).await);
    assert!(ended(&mut daemon).await);
    assert_eq!(MAX_FRAME_LEN, core_e2ee::MAX_FRAME_LEN);
}

#[tokio::test]
async fn text_frames_and_frames_without_a_peer_disconnect() {
    let relay = relay().await;
    let (_daemon, mut client) = open(&relay, &room(1)).await;
    client.send(Message::Text("hi".into())).await.unwrap();
    assert!(ended(&mut client).await);

    let mut lonely = dial(&relay.ws_url(), &room(2), "daemon").await.unwrap();
    send(&mut lonely, b"hold this for me".to_vec()).await;
    assert!(ended(&mut lonely).await);
}

#[tokio::test]
async fn simultaneous_floods_do_not_deadlock() {
    let config = RelayConfig {
        bytes_per_sec_per_ip: u32::MAX,
        burst_bytes_per_ip: u32::MAX,
        ..RelayConfig::default()
    };
    let relay = spawn_local_with(config).await.unwrap();
    let (daemon, client) = open(&relay, &room(1)).await;
    let pump = |ws: Ws| async move {
        let (mut sink, mut stream) = ws.split();
        let sending = async {
            for _ in 0..200 {
                let frame = Message::Binary(vec![9; MAX_FRAME_LEN]);
                sink.send(frame).await.unwrap();
            }
        };
        let receiving = async {
            let mut count = 0;
            while count < 200 {
                count += usize::from(stream.next().await.unwrap().unwrap().is_binary());
            }
        };
        tokio::join!(sending, receiving);
    };
    timeout(Duration::from_secs(60), async {
        tokio::join!(pump(daemon), pump(client))
    })
    .await
    .expect("relay deadlocked");
}

#[tokio::test]
async fn connections_per_address_are_limited_from_the_first_byte() {
    let config = RelayConfig {
        max_connections_per_ip: 3,
        ..RelayConfig::default()
    };
    let relay = spawn_local_with(config).await.unwrap();
    // One connection that never sends a request counts like the others.
    let silent = TcpStream::connect(relay.addr()).await.unwrap();
    let (daemon, _client) = open(&relay, &room(1)).await;
    assert!(dial(&relay.ws_url(), &room(2), "daemon").await.is_err());
    drop(silent);
    let reopened = async {
        while dial(&relay.ws_url(), &room(2), "daemon").await.is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(SOON, reopened).await.expect("slot was not freed");
    drop(daemon);
}

#[tokio::test]
async fn total_connections_are_limited() {
    let config = RelayConfig {
        max_connections: 2,
        ..RelayConfig::default()
    };
    let relay = spawn_local_with(config).await.unwrap();
    let _pair = open(&relay, &room(1)).await;
    assert!(dial(&relay.ws_url(), &room(2), "daemon").await.is_err());
}

#[tokio::test]
async fn rooms_per_address_are_limited() {
    let config = RelayConfig {
        max_rooms_per_ip: 2,
        ..RelayConfig::default()
    };
    let relay = spawn_local_with(config).await.unwrap();
    let first = dial(&relay.ws_url(), &room(1), "daemon").await.unwrap();
    let _second = dial(&relay.ws_url(), &room(2), "daemon").await.unwrap();
    let third = dial(&relay.ws_url(), &room(3), "daemon").await;
    assert_eq!(status(third), 429);
    drop(first);
    until(|| relay.open_rooms() == 1).await;
    let _third = dial(&relay.ws_url(), &room(3), "daemon").await.unwrap();
}

#[tokio::test]
async fn bandwidth_is_limited_per_address_across_connections() {
    let config = RelayConfig {
        bytes_per_sec_per_ip: 100_000,
        burst_bytes_per_ip: 20_000,
        ..RelayConfig::default()
    };
    let relay = spawn_local_with(config).await.unwrap();
    let (mut daemon_a, mut client_a) = open(&relay, &room(1)).await;
    let (mut daemon_b, mut client_b) = open(&relay, &room(2)).await;
    let start = Instant::now();
    for _ in 0..4 {
        send(&mut client_a, vec![0; 10_000]).await;
        send(&mut client_b, vec![0; 10_000]).await;
    }
    for _ in 0..4 {
        assert!(recv(&mut daemon_a).await.is_some());
        assert!(recv(&mut daemon_b).await.is_some());
    }
    // 80 kB, less the 20 kB burst, at 100 kB/s.
    assert!(start.elapsed() >= Duration::from_millis(550));
}

#[tokio::test]
async fn silent_connections_are_evicted_and_responsive_idle_ones_are_not() {
    let config = RelayConfig {
        idle_timeout: Duration::from_millis(600),
        ..RelayConfig::default()
    };
    let relay = spawn_local_with(config).await.unwrap();
    let mut alive = dial(&relay.ws_url(), &room(1), "daemon").await.unwrap();
    // Never polled, so it never answers a ping.
    let _dead = dial(&relay.ws_url(), &room(2), "daemon").await.unwrap();
    assert_eq!(relay.open_rooms(), 2);
    let idle = timeout(Duration::from_millis(2500), recv(&mut alive)).await;
    assert!(idle.is_err(), "a responsive connection was dropped");
    assert_eq!(relay.open_rooms(), 1);
}

#[tokio::test]
async fn slow_requests_are_cut_off() {
    let config = RelayConfig {
        upgrade_timeout: Duration::from_millis(200),
        ..RelayConfig::default()
    };
    let relay = spawn_local_with(config).await.unwrap();
    let mut stream = TcpStream::connect(relay.addr()).await.unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\n")
        .await
        .unwrap();
    let mut rest = Vec::new();
    let end = timeout(SOON, stream.read_to_end(&mut rest)).await;
    assert!(end.is_ok(), "the relay kept waiting for headers");
}

/// Otherwise anyone could hold on to one of the limited connection slots with a health check.
#[tokio::test]
async fn plain_requests_free_their_connection_immediately() {
    let config = RelayConfig {
        max_connections: 1,
        upgrade_timeout: Duration::from_secs(60),
        ..RelayConfig::default()
    };
    let relay = spawn_local_with(config).await.unwrap();
    for path in ["/healthz", "/nothing-here"] {
        let mut stream = TcpStream::connect(relay.addr()).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: relay\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let end = timeout(SOON, stream.read_to_end(&mut response)).await;
        assert!(end.is_ok(), "{path} was kept alive");
        assert!(response.starts_with(b"HTTP/1.1 "), "{path}");
    }
}

#[tokio::test]
async fn nothing_but_empty_responses_is_served_over_http() {
    let relay = relay().await;
    let id = room(1);
    for (path, expected) in [
        ("/healthz".to_owned(), "204"),
        ("/".to_owned(), "404"),
        ("/index.html".to_owned(), "404"),
        ("/pair".to_owned(), "404"),
        ("/v1/room/%3Cscript%3E/daemon".to_owned(), "400"),
        ("/v1/room/%FF/daemon".to_owned(), "400"),
        (format!("/v1/room/{id}/daemon"), "400"),
    ] {
        let mut stream = TcpStream::connect(relay.addr()).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).await.unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        let head = head.to_lowercase();
        assert!(
            head.starts_with(&format!("http/1.1 {expected}")),
            "{path}: {head}"
        );
        assert!(!head.contains("html") && !head.contains("script"), "{head}");
        assert_eq!(body, "", "{path}");
    }
}

#[tokio::test]
async fn malformed_room_ids_are_refused() {
    let relay = relay().await;
    let id = room(1).to_string();
    for bad in ["x", &id[1..], &format!("{id}A"), &format!("{}.", &id[1..])] {
        let url = format!("{}/v1/room/{bad}/daemon", relay.ws_url());
        let result = tokio_tungstenite::connect_async(url).await;
        assert_eq!(status(result.map(|(ws, _)| ws)), 400, "{bad}");
    }
}

async fn dial_forwarded(
    relay: &RelayHandle,
    seed: u64,
    forwarded: &str,
) -> Result<Ws, tungstenite::Error> {
    let url = format!("{}/v1/room/{}/daemon", relay.ws_url(), room(seed));
    let mut request = url.into_client_request().unwrap();
    let value = forwarded.parse().unwrap();
    request.headers_mut().insert("x-forwarded-for", value);
    tokio_tungstenite::connect_async(request)
        .await
        .map(|(ws, _)| ws)
}

#[tokio::test]
async fn forwarded_addresses_count_only_from_a_trusted_proxy() {
    let config = RelayConfig {
        max_connections_per_ip: 1,
        ..RelayConfig::default()
    };
    let direct = spawn_local_with(config.clone()).await.unwrap();
    let _first = dial_forwarded(&direct, 1, "192.0.2.1").await.unwrap();
    assert!(dial_forwarded(&direct, 2, "192.0.2.2").await.is_err());

    let proxied = spawn_local_with(RelayConfig {
        // The same address as 127.0.0.1, as a dual-stack proxy setup might write it.
        trusted_proxies: vec!["::ffff:127.0.0.1".parse().unwrap()],
        ..config
    })
    .await
    .unwrap();
    let _first = dial_forwarded(&proxied, 1, "192.0.2.1").await.unwrap();
    let _second = dial_forwarded(&proxied, 2, "192.0.2.2").await.unwrap();
    // Only the entry the proxy appended counts, not what the client claims before it.
    let spoofed = dial_forwarded(&proxied, 3, "198.51.100.7, 192.0.2.1").await;
    assert_eq!(status(spoofed), 429);
    let garbage = dial_forwarded(&proxied, 3, "unknown").await;
    assert_eq!(status(garbage), 400);
    let missing = dial(&proxied.ws_url(), &room(3), "daemon").await;
    assert_eq!(status(missing), 400);
}

#[tokio::test]
async fn dropping_the_handle_disconnects_everyone() {
    let relay = relay().await;
    let addr = relay.addr();
    let (mut daemon, mut client) = open(&relay, &room(1)).await;
    drop(relay);
    assert!(ended(&mut daemon).await);
    assert!(ended(&mut client).await);
    assert!(TcpStream::connect(addr).await.is_err());
}
