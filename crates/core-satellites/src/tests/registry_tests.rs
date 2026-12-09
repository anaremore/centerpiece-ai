//! PSK parsing and redaction, configuration and vault payload, discovery filtering, IP heal.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::mock;
use super::{assert_no_psk, psk, CLIENT_INFO, PSK_BYTES};
use crate::client::SatelliteClient;
use crate::error::{SatelliteError, SatelliteResult, Stage};
use crate::proto::{DeviceInfoResponse, HelloResponse, Message};
use crate::psk::SatellitePsk;
use crate::registry::{
    connect_verified_with, heal_address_with, heal_candidates, id_of_vault_key, normalize_mac,
    record_discovery, valid_room, vault_key, verify_identity, DiscoveredSatellite,
    SatelliteConfig, MAX_HEAL_CANDIDATES, MAX_ROOM_LEN, VAULT_KEY_PREFIX,
};

const LONG: Duration = Duration::from_secs(5);

fn lan(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, last))
}

fn config() -> SatelliteConfig {
    SatelliteConfig::new(
        "kitchen",
        "Kitchen Satellite",
        Some("Kitchen"),
        lan(50),
        6053,
        "AA:BB:CC:DD:EE:FF",
        psk(),
    )
    .expect("valid config")
}

#[test]
fn psk_parses_strict_base64() {
    let encoded = psk().to_base64();
    assert_eq!(encoded.len(), 44);
    let parsed = SatellitePsk::from_base64(&encoded).expect("round trip");
    assert_eq!(parsed.expose(), &PSK_BYTES);
    // Surrounding whitespace (a pasted key) is fine.
    SatellitePsk::from_base64(&format!("  {}\n", encoded.as_str())).expect("trimmed");

    let mut bad: Vec<String> = vec![
        String::new(),
        encoded[..43].to_owned(),
        format!("{}A", encoded.as_str()),
        // 31 bytes.
        format!("{}==", &encoded[..42]),
        // URL-safe alphabet.
        encoded.replace('+', "-").replace('/', "_"),
        // Non-canonical trailing bits (last data char before '=' with low bits set).
        format!("{}B=", &encoded[..42]),
        "!".repeat(44),
        // The all-zero provisioning key.
        format!("{}=", "A".repeat(43)),
    ];
    bad.retain(|b| b.as_str() != encoded.as_str());
    for candidate in bad {
        let err = SatellitePsk::from_base64(&candidate);
        assert!(matches!(err, Err(SatelliteError::InvalidPsk)), "{candidate:?}");
    }
    assert!(matches!(
        SatellitePsk::from_bytes(Zeroizing::new([0; 32])),
        Err(SatelliteError::InvalidPsk)
    ));
}

#[test]
fn debug_never_shows_the_psk() {
    let text = format!("{:?} {:#?}", psk(), config());
    assert_no_psk(&text);
    assert!(text.contains("REDACTED"));
    // The error of a rejected key does not echo it either.
    let mut almost = psk().to_base64().to_string();
    almost.push('A');
    let err = SatellitePsk::from_base64(&almost).expect_err("too long");
    assert_no_psk(&format!("{err} {err:?}"));
}

#[test]
fn config_is_validated() {
    let make = |id: &str, name: &str, room: Option<&str>, ip: IpAddr, port: u16, mac: &str| {
        SatelliteConfig::new(id, name, room, ip, port, mac, psk())
    };
    assert_eq!(config().mac(), "aabbccddeeff");
    assert!(make("Kitchen", "n", None, lan(5), 6053, "aabbccddeeff").is_err(), "uppercase id");
    assert!(make("", "n", None, lan(5), 6053, "aabbccddeeff").is_err());
    assert!(make(&"a".repeat(65), "n", None, lan(5), 6053, "aabbccddeeff").is_err());
    assert!(make("k", "", None, lan(5), 6053, "aabbccddeeff").is_err());
    assert!(make("k", "a\u{7}b", None, lan(5), 6053, "aabbccddeeff").is_err());
    assert!(make("k", "n", Some(""), lan(5), 6053, "aabbccddeeff").is_err());
    // Issue #92: the room is injected into spoken commands, so it is short plain text.
    assert!(make("k", "n", Some("   "), lan(5), 6053, "aabbccddeeff").is_err(), "blank room");
    assert!(make("k", "n", Some("<b>Kitchen</b>"), lan(5), 6053, "aabbccddeeff").is_err());
    assert!(make("k", "n", Some("Kitchen>"), lan(5), 6053, "aabbccddeeff").is_err());
    assert!(make("k", "n", Some("Kit\nchen"), lan(5), 6053, "aabbccddeeff").is_err());
    let long_room = "r".repeat(MAX_ROOM_LEN + 1);
    assert!(make("k", "n", Some(&long_room), lan(5), 6053, "aabbccddeeff").is_err());
    let max_room = "r".repeat(MAX_ROOM_LEN);
    assert!(make("k", "n", Some(&max_room), lan(5), 6053, "aabbccddeeff").is_ok());
    assert!(make("k", "n", Some("Küche"), lan(5), 6053, "aabbccddeeff").is_ok(), "unicode room");
    assert!(valid_room("Living room") && !valid_room("") && !valid_room("a\u{0}b"));
    assert_eq!(VAULT_KEY_PREFIX, "satellite:esphome:");
    let relabeled = config().with_labels("Den Satellite", Some("Den")).expect("relabel");
    assert_eq!((relabeled.name(), relabeled.room()), ("Den Satellite", Some("Den")));
    assert_eq!(relabeled.mac(), config().mac());
    assert!(config().with_labels("Den", Some("<Den>")).is_err());
    assert!(matches!(
        make("k", "n", None, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 6053, "aabbccddeeff"),
        Err(SatelliteError::AddressNotAllowed(_))
    ));
    assert!(matches!(
        make("k", "n", None, IpAddr::V4(Ipv4Addr::LOCALHOST), 6053, "aabbccddeeff"),
        Err(SatelliteError::AddressNotAllowed(_))
    ));
    assert!(matches!(
        make("k", "n", None, lan(5), 443, "aabbccddeeff"),
        Err(SatelliteError::PortNotAllowed(443))
    ));
    assert!(make("k", "n", None, lan(5), 6053, "aabbccddeef").is_err(), "short mac");
    assert!(make("k", "n", None, lan(5), 6053, "gg:bb:cc:dd:ee:ff").is_err());
    assert_eq!(normalize_mac("aa-bb-cc-dd-ee-ff").as_deref(), Some("aabbccddeeff"));
    assert_eq!(normalize_mac("AABBCCDDEEFF").as_deref(), Some("aabbccddeeff"));
    assert!(config().with_host_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))).is_err());
}

#[test]
fn vault_payload_round_trips_and_is_revalidated() {
    let sealed = config().to_vault_bytes().expect("serialize");
    let opened = SatelliteConfig::from_vault_bytes(&sealed).expect("open");
    assert_eq!(format!("{opened:?}"), format!("{:?}", config()));
    assert_eq!(opened.psk().expose(), &PSK_BYTES);
    assert_eq!(vault_key("kitchen"), "satellite:esphome:kitchen");
    assert_eq!(id_of_vault_key("satellite:esphome:kitchen"), Some("kitchen"));
    assert_eq!(id_of_vault_key("satellite:esphome:Bad Id"), None);
    assert_eq!(id_of_vault_key("connector:hue:kitchen"), None);

    let json: serde_json::Value = serde_json::from_slice(&sealed).expect("json");
    let tamper = |field: &str, value: serde_json::Value| {
        let mut copy = json.clone();
        copy[field] = value;
        serde_json::to_vec(&copy).expect("json")
    };
    for (field, value) in [
        ("host_ip", serde_json::json!("8.8.8.8")),
        ("host_ip", serde_json::json!("127.0.0.1")),
        ("port", serde_json::json!(53)),
        ("mac", serde_json::json!("nope")),
        ("psk_base64", serde_json::json!("AAAA")),
        ("v", serde_json::json!(2)),
        ("extra", serde_json::json!(true)),
    ] {
        let err = SatelliteConfig::from_vault_bytes(&tamper(field, value))
            .expect_err("tampered payload");
        assert_no_psk(&format!("{err} {err:?}"));
    }
    let err = SatelliteConfig::from_vault_bytes(b"not json").expect_err("garbage");
    assert_no_psk(&format!("{err:?}"));

    // Backwards-compatible Spotify routing fields round-trip and old payloads default cleanly.
    let with_spotify = config()
        .with_spotify(Some("Kitchen Sonos"), true)
        .expect("spotify");
    assert_eq!(with_spotify.spotify_device_id(), Some("Kitchen Sonos"));
    assert!(with_spotify.spotify_bridge_enabled());
    assert_eq!(with_spotify.bridge_speaker_name(), "Kitchen Speaker");
    let sealed_spotify = with_spotify.to_vault_bytes().expect("seal");
    let opened_spotify = SatelliteConfig::from_vault_bytes(&sealed_spotify).expect("open");
    assert_eq!(opened_spotify.spotify_device_id(), Some("Kitchen Sonos"));
    assert!(opened_spotify.spotify_bridge_enabled());
    // Relabeling preserves Spotify settings.
    let relabeled = opened_spotify
        .with_labels("Living Room Sat", Some("Living Room"))
        .expect("relabel");
    assert_eq!(relabeled.spotify_device_id(), Some("Kitchen Sonos"));
    assert!(relabeled.spotify_bridge_enabled());
    assert_eq!(relabeled.bridge_speaker_name(), "Living Room Speaker");
    // Invalid device id is rejected.
    assert!(with_spotify.with_spotify(Some(""), false).is_err());
    assert!(with_spotify.with_spotify(Some("<bad>"), false).is_err());
    assert!(with_spotify.with_spotify(Some("a\nb"), false).is_err());
}

#[test]
fn discovery_keeps_only_lan_addresses() {
    let addrs: Vec<IpAddr> = [
        "127.0.0.1",
        "8.8.8.8",
        "169.254.1.1",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "::ffff:192.168.1.7",
        "192.168.1.7",
        "fd00::7",
        "192.168.1.7",
    ]
    .iter()
    .map(|ip| ip.parse().expect("ip"))
    .collect();
    let found = DiscoveredSatellite::from_mdns(
        "kitchen-satellite",
        6053,
        addrs,
        Some("AABBCCDDEEFF"),
        Some("Noise_NNpsk0_25519_ChaChaPoly_SHA256"),
    )
    .expect("one usable device");
    assert_eq!(
        found.addresses,
        vec![lan(7), "fd00::7".parse::<IpAddr>().expect("ip")]
    );
    assert_eq!(found.mac.as_deref(), Some("aabbccddeeff"));
    assert!(found.noise);

    let public_only: Vec<IpAddr> = vec!["8.8.8.8".parse().expect("ip"), "127.0.0.1".parse().expect("ip")];
    assert!(DiscoveredSatellite::from_mdns("x", 6053, public_only, None, None).is_none());
    assert!(DiscoveredSatellite::from_mdns("x", 80, vec![lan(7)], None, None).is_none());
    assert!(DiscoveredSatellite::from_mdns("", 6053, vec![lan(7)], None, None).is_none());
    let plain = DiscoveredSatellite::from_mdns("x", 6053, vec![lan(7)], Some("junk"), None)
        .expect("device");
    assert!(!plain.noise && plain.mac.is_none());
}

#[test]
fn heal_candidates_match_mac_and_skip_current_address() {
    let config = config();
    let ours = DiscoveredSatellite::from_mdns(
        "kitchen",
        6053,
        vec![lan(50), lan(51)],
        Some("aa:bb:cc:dd:ee:ff"),
        None,
    )
    .expect("device");
    let other = DiscoveredSatellite::from_mdns(
        "other",
        6053,
        vec![lan(60)],
        Some("001122334455"),
        None,
    )
    .expect("device");
    let unknown = DiscoveredSatellite::from_mdns("anon", 6053, vec![lan(70)], None, None)
        .expect("device");
    assert_eq!(heal_candidates(&config, &[ours, other, unknown]), vec![lan(51)]);
}

/// A mock device holding `key` that reports `reported_mac` inside the session. With
/// `expect_close` it then asserts the client closes the connection; otherwise it answers one ping.
async fn identity_device(
    key: [u8; 32],
    reported_mac: &'static str,
    expect_close: bool,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    mock::spawn(move |conn| async move {
        let Ok(mut s) = conn.handshake(&key).await else {
            return; // Wrong PSK: rejected like ESPHome does.
        };
        assert!(matches!(s.recv_message().await, Message::HelloRequest(_)));
        s.send_message(&Message::HelloResponse(HelloResponse {
            api_version_major: 1,
            ..HelloResponse::default()
        }))
        .await;
        assert_eq!(s.recv_message().await, Message::DeviceInfoRequest);
        s.send_message(&Message::DeviceInfoResponse(Box::new(DeviceInfoResponse {
            mac_address: reported_mac.into(),
            ..DeviceInfoResponse::default()
        })))
        .await;
        if expect_close {
            s.conn.expect_closed().await;
        } else {
            // A live session: answer one ping.
            assert_eq!(s.recv_message().await, Message::PingRequest);
            s.send_message(&Message::PingResponse).await;
        }
    })
    .await
}

#[tokio::test]
async fn identity_is_the_mac_reported_inside_the_session() {
    let (addr, server) = identity_device(PSK_BYTES, "AA:BB:CC:DD:EE:FF", false).await;
    let mut client = SatelliteClient::connect_loopback_for_test(addr, &psk(), CLIENT_INFO, LONG)
        .await
        .expect("handshake");
    verify_identity(&mut client, &config()).await.expect("same device");
    client.ping().await.expect("the verified session stays open");
    server.await.expect("mock finished");
}

#[tokio::test]
async fn mac_mismatch_closes_the_session() {
    let (addr, server) = identity_device(PSK_BYTES, "AA:BB:CC:DD:EE:00", true).await;
    let mut client = SatelliteClient::connect_loopback_for_test(addr, &psk(), CLIENT_INFO, LONG)
        .await
        .expect("handshake");
    assert!(matches!(
        verify_identity(&mut client, &config()).await,
        Err(SatelliteError::MacMismatch)
    ));
    assert!(client.is_closed(), "no live session to a wrong-MAC device");
    assert!(matches!(client.ping().await, Err(SatelliteError::Closed)));
    // The mock asserts it saw the connection close.
    server.await.expect("mock finished");
}

/// Issue #92 (#90 note N1): every dial verifies the MAC inside the encrypted session. A device that
/// holds the (shared) PSK but reports another MAC, as after DHCP gave its address to another
/// satellite, is refused with `MacMismatch` and never returned as a live session.
#[tokio::test]
async fn every_dial_verifies_the_mac() {
    let key = psk();
    let (addr, server) = identity_device(PSK_BYTES, "AA:BB:CC:DD:EE:00", true).await;
    let outcome = connect_verified_with(&config(), |_lan_addr| {
        SatelliteClient::connect_loopback_for_test(addr, &key, CLIENT_INFO, LONG)
    })
    .await;
    assert!(matches!(outcome, Err(SatelliteError::MacMismatch)), "{outcome:?}");
    server.await.expect("the mock saw the connection close");

    let (addr, server) = identity_device(PSK_BYTES, "aa-bb-cc-dd-ee-ff", false).await;
    let mut client = connect_verified_with(&config(), |lan_addr| {
        assert_eq!(lan_addr, config().addr(), "the configured LAN address is dialed");
        SatelliteClient::connect_loopback_for_test(addr, &key, CLIENT_INFO, LONG)
    })
    .await
    .expect("the configured device");
    client.ping().await.expect("verified session is live");
    server.await.expect("mock finished");
}

/// Dials `addr` (a LAN candidate) at the loopback mock `routes` maps it to.
async fn dial_route(target: Option<SocketAddr>) -> SatelliteResult<SatelliteClient> {
    let target = target.ok_or(SatelliteError::Timeout(Stage::Connect))?;
    SatelliteClient::connect_loopback_for_test(target, &psk(), CLIENT_INFO, LONG).await
}

#[tokio::test]
async fn heal_skips_impostors_and_adopts_the_verified_device() {
    let mut wrong_key = PSK_BYTES;
    wrong_key[31] ^= 0x01;
    let (wrong_psk, s1) = identity_device(wrong_key, "AA:BB:CC:DD:EE:FF", false).await;
    let (wrong_mac, s2) = identity_device(PSK_BYTES, "00:11:22:33:44:55", true).await;
    let (genuine, s3) = identity_device(PSK_BYTES, "AA:BB:CC:DD:EE:FF", false).await;
    let routes: HashMap<IpAddr, SocketAddr> =
        HashMap::from([(lan(51), wrong_psk), (lan(52), wrong_mac), (lan(53), genuine)]);
    // Every candidate announces our MAC (mDNS is unauthenticated).
    let announced = DiscoveredSatellite::from_mdns(
        "kitchen",
        6053,
        vec![lan(53), lan(52), lan(51), lan(50)],
        Some("aabbccddeeff"),
        None,
    )
    .expect("device");
    let mut dialed = Vec::new();
    let (healed, mut client) = heal_address_with(&config(), &[announced], LONG, |addr| {
        dialed.push(addr);
        dial_route(routes.get(&addr.ip()).copied())
    })
    .await
    .expect("the genuine device heals");
    assert_eq!(healed.host_ip(), lan(53));
    assert_eq!((healed.id(), healed.mac(), healed.port()), ("kitchen", "aabbccddeeff", 6053));
    assert_eq!(healed.psk().expose(), &PSK_BYTES);
    // Candidates in order, the configured address skipped, LAN addresses handed to the dialer.
    assert_eq!(
        dialed,
        vec![
            SocketAddr::new(lan(51), 6053),
            SocketAddr::new(lan(52), 6053),
            SocketAddr::new(lan(53), 6053),
        ]
    );
    client.ping().await.expect("the healed session is live");
    for server in [s1, s2, s3] {
        server.await.expect("mock finished");
    }
}

#[tokio::test]
async fn heal_dials_at_most_the_candidate_cap() {
    let many = |name: &str, range: std::ops::Range<u8>| {
        DiscoveredSatellite::from_mdns(
            name,
            6053,
            range.map(lan).collect::<Vec<_>>(),
            Some("aabbccddeeff"),
            None,
        )
        .expect("device")
    };
    let discovered = [many("spoof-a", 100..108), many("spoof-b", 110..118)];
    assert_eq!(heal_candidates(&config(), &discovered).len(), MAX_HEAL_CANDIDATES);
    let mut dialed = 0usize;
    let healed = heal_address_with(&config(), &discovered, LONG, |_addr| {
        dialed += 1;
        dial_route(None)
    })
    .await;
    assert!(healed.is_none());
    assert_eq!(dialed, MAX_HEAL_CANDIDATES);
}

#[tokio::test]
async fn heal_has_an_overall_deadline() {
    let discovered = [DiscoveredSatellite::from_mdns(
        "kitchen",
        6053,
        vec![lan(51), lan(52)],
        Some("aabbccddeeff"),
        None,
    )
    .expect("device")];
    let started = Instant::now();
    let healed = heal_address_with(&config(), &discovered, Duration::from_millis(200), |_addr| {
        std::future::pending::<SatelliteResult<SatelliteClient>>()
    })
    .await;
    assert!(healed.is_none());
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn repeated_mdns_resolution_refreshes_the_entry() {
    let seen = |port: u16, addrs: Vec<IpAddr>, mac: Option<&str>| {
        DiscoveredSatellite::from_mdns("kitchen", port, addrs, mac, None).expect("device")
    };
    let mut found = Vec::new();
    record_discovery(&mut found, seen(6053, vec![lan(7)], None), 64);
    record_discovery(&mut found, seen(6054, vec![lan(9), lan(7)], Some("aabbccddeeff")), 64);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].addresses, vec![lan(7), lan(9)]);
    assert_eq!((found[0].port, found[0].mac.as_deref()), (6054, Some("aabbccddeeff")));
    // The merged list stays bounded.
    record_discovery(&mut found, seen(6054, (20..40).map(lan).collect(), None), 64);
    assert_eq!(found[0].addresses.len(), 8);
    // A new instance beyond the cap is dropped; a known one still refreshes.
    let other = DiscoveredSatellite::from_mdns("other", 6053, vec![lan(3)], None, None)
        .expect("device");
    record_discovery(&mut found, other, 1);
    assert_eq!(found.len(), 1);
}
