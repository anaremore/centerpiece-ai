//! Tests of the Hue client against the local TLS stand-in bridge (`test_bridge`).

use std::time::Duration;

use serde_json::json;

use super::test_bridge::{
    self_signed_pin, test_anchors, TestBridge, TestCert, CHAINED_SPKI_SHA256_HEX, DESK_LAMP,
    LIVING_ROOM, SELF_SIGNED_SPKI_SHA256_HEX, SOFA_LAMP, TEST_APPLICATION_KEY, TEST_BRIDGE_ID,
    TEST_CLIENT_KEY, UPSTAIRS_ZONE, COFFEE_PLUG, LIVING_ROOM_LIGHTS, RELAX_SCENE,
    UPSTAIRS_LIGHTS,
};
use super::*;
use crate::ingest::hex_encode;
use crate::lan_guard::{spki_sha256_of_cert, HueTrustAnchors};

/// A LAN address that passed the guard; the connection goes to the stand-in on loopback.
fn endpoint(bridge: &TestBridge) -> HueEndpoint {
    HueEndpoint::lan("192.168.1.50".parse().expect("ip"))
        .expect("lan")
        .with_test_dial(bridge.addr)
}

fn credentials(pin: [u8; 32]) -> HueCredentials {
    HueCredentials {
        bridge_id: TEST_BRIDGE_ID.to_owned(),
        application_key: Zeroizing::new(TEST_APPLICATION_KEY.to_owned()),
        client_key: Some(Zeroizing::new(TEST_CLIENT_KEY.to_owned())),
        pinned_spki_sha256: pin,
    }
}

async fn assert_nothing_sent(bridge: &TestBridge) {
    // The stand-in records the refused handshake on its own task, after the client gave up.
    wait_until(|| bridge.handshakes_failed() >= 1).await;
    assert!(
        bridge.received().is_empty(),
        "the client wrote {} bytes to an untrusted bridge",
        bridge.received().len()
    );
    assert_eq!(bridge.handshakes_ok(), 0);
    assert_eq!(bridge.pair_requests(), 0);
}

#[test]
fn loopback_and_public_endpoints_are_refused() {
    for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "8.8.8.8", "100.64.0.1"] {
        assert_eq!(
            HueEndpoint::lan(ip.parse().expect("ip")),
            Err(HueError::NotLan),
            "{ip}"
        );
    }
    let ok = HueEndpoint::lan("10.0.0.5".parse().expect("ip")).expect("lan");
    assert_eq!(ok.dial, "10.0.0.5:443".parse().expect("addr"));
}

#[test]
fn fixture_spki_pins_match_openssl() {
    assert_eq!(hex_encode(&self_signed_pin()), SELF_SIGNED_SPKI_SHA256_HEX);
    let chained = spki_sha256_of_cert(test_bridge::cert_der(TestCert::Chained)).expect("spki");
    assert_eq!(hex_encode(&chained), CHAINED_SPKI_SHA256_HEX);
}

/// A bridge whose certificate chains to a trusted root but names another bridge is refused during
/// the handshake: not one request byte, and so no application key, reaches it.
#[tokio::test]
async fn wrong_cn_aborts_the_handshake_before_any_http_byte() {
    let bridge = TestBridge::start(TestCert::WrongCn).await;
    let pairing =
        HueBridgeClient::for_pairing(endpoint(&bridge), Some(TEST_BRIDGE_ID), test_anchors())
            .expect("client");
    assert_eq!(pairing.pair(&device_type()).await.unwrap_err(), HueError::Untrusted);
    let paired = HueBridgeClient::connected(
        endpoint(&bridge),
        &credentials(self_signed_pin()),
        test_anchors(),
    )
    .expect("client");
    assert_eq!(
        paired.resources(ResourceKind::Light).await.unwrap_err(),
        HueError::Untrusted
    );
    assert_nothing_sent(&bridge).await;
}

/// A self-signed certificate with the right CN is refused without the pin, and with a wrong pin.
#[tokio::test]
async fn untrusted_or_wrongly_pinned_certificates_send_nothing() {
    let bridge = TestBridge::start(TestCert::SelfSigned).await;
    let pairing =
        HueBridgeClient::for_pairing(endpoint(&bridge), Some(TEST_BRIDGE_ID), test_anchors())
            .expect("client");
    assert_eq!(pairing.pair("x#y").await.unwrap_err(), HueError::Untrusted);
    let mut wrong_pin = self_signed_pin();
    wrong_pin[0] ^= 1;
    let paired = HueBridgeClient::connected(endpoint(&bridge), &credentials(wrong_pin), test_anchors())
        .expect("client");
    assert_eq!(paired.fetch_snapshot().await.unwrap_err(), HueError::Untrusted);
    assert_nothing_sent(&bridge).await;
}

/// Without a known bridge ID (an address typed in), only a chained certificate is accepted.
#[tokio::test]
async fn learning_the_bridge_id_needs_a_chain_to_a_trusted_root() {
    let bridge = TestBridge::start(TestCert::SelfSigned).await;
    let pairing =
        HueBridgeClient::for_pairing(endpoint(&bridge), None, test_anchors()).expect("client");
    assert_eq!(pairing.pair("x#y").await.unwrap_err(), HueError::Untrusted);
    assert_nothing_sent(&bridge).await;
}

/// The embedded Signify roots do not trust a certificate from any other CA.
#[tokio::test]
async fn the_signify_roots_refuse_other_cas() {
    let bridge = TestBridge::start(TestCert::Chained).await;
    let pairing = HueBridgeClient::for_pairing(
        endpoint(&bridge),
        Some(TEST_BRIDGE_ID),
        HueTrustAnchors::signify(),
    )
    .expect("client");
    assert_eq!(pairing.pair("x#y").await.unwrap_err(), HueError::Untrusted);
    assert_nothing_sent(&bridge).await;
}

/// The pinned self-signed certificate with the right CN is accepted, and the key reaches it.
#[tokio::test]
async fn a_pinned_certificate_with_the_right_cn_is_accepted() {
    let bridge = TestBridge::start(TestCert::SelfSigned).await;
    let client = HueBridgeClient::connected(
        endpoint(&bridge),
        &credentials(self_signed_pin()),
        test_anchors(),
    )
    .expect("client");
    let snapshot = client.fetch_snapshot().await.expect("snapshot");
    assert_eq!(snapshot.lights_count(), 3);
    assert!(bridge.handshakes_ok() >= 1);
    assert_eq!(bridge.handshakes_failed(), 0);
}

#[tokio::test]
async fn pairing_reports_the_link_button_then_yields_pinned_credentials() {
    let bridge = TestBridge::start(TestCert::Chained).await;
    let client =
        HueBridgeClient::for_pairing(endpoint(&bridge), None, test_anchors()).expect("client");
    let first = client.pair(&device_type()).await.expect("pair");
    assert!(matches!(first, HuePairOutcome::LinkButtonNotPressed), "{first:?}");

    bridge.press_link_button();
    let HuePairOutcome::Paired(creds) = client.pair(&device_type()).await.expect("pair") else {
        panic!("expected credentials");
    };
    assert_eq!(creds.bridge_id, TEST_BRIDGE_ID);
    assert_eq!(creds.application_key.as_str(), TEST_APPLICATION_KEY);
    assert_eq!(creds.client_key.as_deref().map(String::as_str), Some(TEST_CLIENT_KEY));
    assert_eq!(hex_encode(&creds.pinned_spki_sha256), CHAINED_SPKI_SHA256_HEX);
    assert_eq!(bridge.pair_requests(), 2);

    // The pairing request carried no key, and the brand slug as its device type.
    let sent = String::from_utf8_lossy(&bridge.received()).into_owned();
    assert!(!sent.to_ascii_lowercase().contains(HUE_APPLICATION_KEY_HEADER));
    assert!(sent.contains(&format!("\"devicetype\":\"{}#", core_types::SLUG)));
}

#[test]
fn credentials_and_clients_never_debug_print_keys() {
    let creds = credentials(self_signed_pin());
    let outcome = HuePairOutcome::Paired(creds.clone());
    let client = HueBridgeClient::connected(
        HueEndpoint::lan("10.0.0.5".parse().expect("ip")).expect("lan"),
        &creds,
        test_anchors(),
    )
    .expect("client");
    for printed in [
        format!("{creds:?}"),
        format!("{outcome:?}"),
        format!("{client:?}"),
        format!("{creds:#?}"),
    ] {
        assert!(!printed.contains(TEST_APPLICATION_KEY), "{printed}");
        assert!(!printed.contains(TEST_CLIENT_KEY), "{printed}");
        assert!(!printed.contains(&TEST_CLIENT_KEY.to_ascii_lowercase()), "{printed}");
    }
    assert!(format!("{creds:?}").contains(TEST_BRIDGE_ID));
}

#[test]
fn device_type_uses_the_brand_slug_within_hue_limits() {
    let made = device_type_for("My Laptop.local!!");
    let (app, host) = made.split_once('#').expect("#");
    assert_eq!(app, core_types::SLUG.chars().take(20).collect::<String>());
    assert_eq!(host, "MyLaptoplocal");
    assert_eq!(device_type_for(""), format!("{app}#daemon"));
    assert!(device_type_for(&"x".repeat(100)).len() <= 40);
}

#[test]
fn pair_answers_with_bad_keys_are_refused() {
    assert!(valid_key(TEST_APPLICATION_KEY));
    assert!(!valid_key(""));
    assert!(!valid_key("key\r\nX-Evil: 1"));
    assert!(!valid_key(&"a".repeat(MAX_KEY_LEN + 1)));
    assert!(valid_client_key(TEST_CLIENT_KEY));
    assert!(!valid_client_key("not hex"));
}

#[tokio::test]
async fn the_live_snapshot_hydrates_follows_events_and_stops() {
    let bridge = TestBridge::start(TestCert::Chained).await;
    let creds = {
        let pairing =
            HueBridgeClient::for_pairing(endpoint(&bridge), None, test_anchors()).expect("client");
        bridge.press_link_button();
        match pairing.pair("x#y").await.expect("pair") {
            HuePairOutcome::Paired(creds) => creds,
            HuePairOutcome::LinkButtonNotPressed => panic!("pressed"),
        }
    };
    let client = HueBridgeClient::connected(endpoint(&bridge), &creds, test_anchors()).expect("client");
    let initial = client.fetch_snapshot().await.expect("snapshot");
    assert_eq!(initial.rooms_count(), 1);
    assert_eq!(initial.zones.len(), 1);
    assert_eq!(initial.scenes.len(), 1);
    assert_eq!(initial.lights[SOFA_LAMP].brightness, Some(80.0));
    assert_eq!(initial.lights_in(LIVING_ROOM).len(), 2);
    assert_eq!(initial.lights_in(LIVING_ROOM)[0].id, SOFA_LAMP);
    assert_eq!(initial.lights_in(UPSTAIRS_ZONE)[0].id, DESK_LAMP);

    let live = spawn_live(client, Some(initial));
    let state = Arc::clone(live.state());
    wait_until(|| state.connected() && bridge.open_streams() == 1).await;

    bridge.push_event(&json!([{
        "type": "update",
        "data": [{ "id": SOFA_LAMP, "type": "light", "on": { "on": false }, "dimming": { "brightness": 5.0 } }]
    }]));
    wait_until(|| !state.snapshot().lights[SOFA_LAMP].on).await;
    assert_eq!(state.snapshot().lights[SOFA_LAMP].brightness, Some(5.0));
    // Untouched fields stay.
    assert_eq!(state.snapshot().lights[SOFA_LAMP].name, "Sofa lamp");

    bridge.push_event(&json!([{ "type": "delete", "data": [{ "id": DESK_LAMP, "type": "light" }] }]));
    wait_until(|| !state.snapshot().lights.contains_key(DESK_LAMP)).await;

    live.stop().await;
    assert!(!state.connected());
    wait_until(|| bridge.open_streams() == 0).await;
}

/// A live task whose stream cannot open keeps retrying, and still stops at once when asked.
#[tokio::test]
async fn a_failing_live_task_stops_promptly() {
    let bridge = TestBridge::start(TestCert::WrongCn).await;
    let client = HueBridgeClient::connected(
        endpoint(&bridge),
        &credentials(self_signed_pin()),
        test_anchors(),
    )
    .expect("client");
    let live = spawn_live(client, None);
    wait_until(|| bridge.handshakes_failed() >= 1).await;
    assert!(!live.state().connected());
    let started = std::time::Instant::now();
    live.stop().await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(bridge.received().is_empty());
}

#[test]
fn sse_parser_yields_events_and_enforces_bounds() {
    let mut parser = SseParser::default();
    assert!(parser.feed(b": hi\n\nid: 1:0\ndata: [1,").expect("feed").is_empty());
    let events = parser.feed(b"\r\ndata: 2]\r\n\r\n").expect("feed");
    assert_eq!(events, vec!["[1,\n2]".to_owned()]);

    let mut parser = SseParser::default();
    let long = vec![b'a'; MAX_SSE_LINE_BYTES + 1];
    assert_eq!(parser.feed(&long), Err(SseError::LineTooLong));

    let mut parser = SseParser::default();
    let line = format!("data: {}\n", "a".repeat(MAX_SSE_LINE_BYTES - 10));
    let mut result = Ok(Vec::new());
    for _ in 0..(MAX_SSE_EVENT_BYTES / MAX_SSE_LINE_BYTES + 2) {
        result = parser.feed(line.as_bytes());
        if result.is_err() {
            break;
        }
    }
    assert_eq!(result, Err(SseError::EventTooLarge));
}

#[test]
fn snapshot_updates_ignore_garbage_and_bound_text() {
    let mut snapshot = HueSnapshot::default();
    assert!(!snapshot.apply_event("not json"));
    assert!(snapshot.apply_event(r#"[{"type":"add","data":[{"id":"../../etc","type":"light"}]}]"#));
    assert!(snapshot.lights.is_empty());
    let name = "x".repeat(500);
    snapshot.apply_event(
        &json!([{ "type": "add", "data": [{ "id": "abc", "type": "light", "metadata": { "name": format!("{name}\u{7}") } }] }])
            .to_string(),
    );
    assert_eq!(snapshot.lights["abc"].name.chars().count(), MAX_NAME_CHARS);
    // An update for an unknown light adds nothing.
    snapshot.apply_event(r#"[{"type":"update","data":[{"id":"zzz","type":"light","on":{"on":true}}]}]"#);
    assert!(!snapshot.lights.contains_key("zzz"));
}

/// Issue #25b: writes are `PUT`s of the right resource with the right body, through the pinned
/// client with the key; brightness is clamped and sent only when switching on; a malformed ID is
/// refused before anything is sent; and a client without a key sends nothing.
#[tokio::test]
async fn writes_put_the_right_resource_through_the_pinned_client() {
    let bridge = TestBridge::start(TestCert::SelfSigned).await;
    let client = HueBridgeClient::connected(
        endpoint(&bridge),
        &credentials(self_signed_pin()),
        test_anchors(),
    )
    .expect("client");
    let snapshot = client.fetch_snapshot().await.expect("snapshot");
    assert_eq!(snapshot.rooms[LIVING_ROOM].grouped_light.as_deref(), Some(LIVING_ROOM_LIGHTS));
    assert_eq!(snapshot.zones[UPSTAIRS_ZONE].grouped_light.as_deref(), Some(UPSTAIRS_LIGHTS));
    assert_eq!(snapshot.lights[COFFEE_PLUG].archetype.as_deref(), Some("plug"));

    client.set_grouped_light(LIVING_ROOM_LIGHTS, true, Some(30)).await.expect("room");
    client.set_light(SOFA_LAMP, true, Some(250)).await.expect("light");
    client.set_light(COFFEE_PLUG, false, Some(50)).await.expect("plug");
    client.activate_scene(RELAX_SCENE).await.expect("scene");
    assert_eq!(
        client.set_light("../bridge", true, None).await,
        Err(HueError::InvalidResource)
    );
    assert_eq!(
        bridge.writes(),
        vec![
            (
                format!("/clip/v2/resource/grouped_light/{LIVING_ROOM_LIGHTS}"),
                json!({ "on": { "on": true }, "dimming": { "brightness": 30.0 } })
            ),
            (
                format!("/clip/v2/resource/light/{SOFA_LAMP}"),
                json!({ "on": { "on": true }, "dimming": { "brightness": 100.0 } })
            ),
            (
                format!("/clip/v2/resource/light/{COFFEE_PLUG}"),
                json!({ "on": { "on": false } })
            ),
            (
                format!("/clip/v2/resource/scene/{RELAX_SCENE}"),
                json!({ "recall": { "action": "active" } })
            ),
        ]
    );

    let pairing = HueBridgeClient::for_pairing(endpoint(&bridge), None, test_anchors()).expect("client");
    assert_eq!(pairing.set_light(SOFA_LAMP, true, None).await, Err(HueError::Unauthorized));
    assert_eq!(bridge.writes().len(), 4);
}

async fn wait_until(mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "timed out");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
