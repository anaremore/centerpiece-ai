//! PSK parsing and redaction, configuration and vault payload, discovery filtering, IP heal.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use zeroize::Zeroizing;

use super::mock;
use super::{assert_no_psk, psk, CLIENT_INFO, PSK_BYTES};
use crate::client::SatelliteClient;
use crate::error::SatelliteError;
use crate::proto::{DeviceInfoResponse, HelloResponse, Message};
use crate::psk::SatellitePsk;
use crate::registry::{
    heal_candidates, id_of_vault_key, normalize_mac, vault_key, verify_identity,
    DiscoveredSatellite, SatelliteConfig,
};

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

async fn identity_check(reported_mac: &'static str) -> Result<(), SatelliteError> {
    let (addr, server) = mock::spawn(move |conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        let _ = s.recv_message().await;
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
    })
    .await;
    let mut client =
        SatelliteClient::connect_loopback_for_test(addr, &psk(), CLIENT_INFO, Duration::from_secs(5))
            .await
            .expect("handshake");
    let outcome = verify_identity(&mut client, &config()).await;
    server.await.expect("mock finished");
    outcome
}

#[tokio::test]
async fn identity_is_the_mac_reported_inside_the_session() {
    identity_check("AA:BB:CC:DD:EE:FF").await.expect("same device");
    assert!(matches!(
        identity_check("AA:BB:CC:DD:EE:00").await,
        Err(SatelliteError::MacMismatch)
    ));
}
