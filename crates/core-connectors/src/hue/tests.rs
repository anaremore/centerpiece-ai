//! Tests of the Hue client against the local TLS stand-in bridge (`test_bridge`).

use std::time::Duration;

use serde_json::json;

use super::test_bridge::{
    self_signed_pin, test_anchors, TestBridge, TestCert, CHAINED_SPKI_SHA256_HEX, DESK_LAMP,
    LIVING_ROOM, SELF_SIGNED_SPKI_SHA256_HEX, SOFA_LAMP, TEST_APPLICATION_KEY, TEST_BRIDGE_ID,
    TEST_CLIENT_KEY, UPSTAIRS_ZONE, COFFEE_PLUG, LIVING_ROOM_LIGHTS, RELAX_SCENE,
    UPSTAIRS_LIGHTS, WRONG_BRIDGE_ID,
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
/// client with the key; brightness is clamped and sent only when not switching off; a malformed
/// ID is refused before anything is sent; and a client without a key sends nothing.
/// Issue #32: a command also carries a color (`xy`) or a white temperature (`mirek`), never both,
/// and none when switching off; an empty command sends nothing.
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
    assert!(snapshot.lights[COFFEE_PLUG].is_plug() && !snapshot.lights[SOFA_LAMP].is_plug());
    // Issue #32: the color services each light has.
    let caps = |id: &str| (snapshot.lights[id].supports_color, snapshot.lights[id].supports_color_temp);
    assert_eq!(caps(SOFA_LAMP), (true, true));
    assert_eq!(caps(DESK_LAMP), (false, true));
    assert_eq!(caps(COFFEE_PLUG), (false, false));

    let dim = |on: bool, brightness: u8| HueLightCommand { on: Some(on), brightness: Some(brightness), color: None };
    client.set_grouped_light(LIVING_ROOM_LIGHTS, &dim(true, 30)).await.expect("room");
    client.set_light(SOFA_LAMP, &dim(true, 250)).await.expect("light");
    client.set_light(COFFEE_PLUG, &dim(false, 50)).await.expect("plug");
    client.activate_scene(RELAX_SCENE).await.expect("scene");
    let purple = parse_hue_color("purple").expect("purple");
    client
        .set_grouped_light(UPSTAIRS_LIGHTS, &HueLightCommand { on: Some(true), brightness: Some(40), color: Some(purple) })
        .await
        .expect("purple room");
    client
        .set_light(DESK_LAMP, &HueLightCommand { on: None, brightness: None, color: kelvin_to_mirek(2700) })
        .await
        .expect("warm desk");
    // Switching off drops the color and the brightness.
    client
        .set_light(SOFA_LAMP, &HueLightCommand { on: Some(false), brightness: Some(10), color: Some(purple) })
        .await
        .expect("off");
    assert_eq!(
        client.set_light("../bridge", &HueLightCommand::switch(true)).await,
        Err(HueError::InvalidResource)
    );
    assert_eq!(
        client.set_light(SOFA_LAMP, &HueLightCommand::default()).await,
        Err(HueError::EmptyCommand)
    );
    let HueColor::Xy { x, y } = purple else { panic!("purple is a color") };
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
            (
                format!("/clip/v2/resource/grouped_light/{UPSTAIRS_LIGHTS}"),
                json!({ "on": { "on": true }, "dimming": { "brightness": 40.0 }, "color": { "xy": { "x": xy4(x), "y": xy4(y) } } })
            ),
            (
                format!("/clip/v2/resource/light/{DESK_LAMP}"),
                json!({ "color_temperature": { "mirek": 370 } })
            ),
            (format!("/clip/v2/resource/light/{SOFA_LAMP}"), json!({ "on": { "on": false } })),
        ]
    );

    let pairing = HueBridgeClient::for_pairing(endpoint(&bridge), None, test_anchors()).expect("client");
    assert_eq!(
        pairing.set_light(SOFA_LAMP, &HueLightCommand::switch(true)).await,
        Err(HueError::Unauthorized)
    );
    assert_eq!(bridge.writes().len(), 7);
}

/// `xy` as sent: four decimals.
fn xy4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn assert_close(actual: (f64, f64), expected: (f64, f64)) {
    assert!(
        (actual.0 - expected.0).abs() < 0.002 && (actual.1 - expected.1).abs() < 0.002,
        "{actual:?} is not {expected:?}"
    );
}

/// Issue #32: sRGB hex → CIE 1931 `xy` through the Wide RGB D65 matrix (its primaries and white
/// point come out exactly); black and garbage never produce NaN.
#[test]
fn hex_to_xy_matches_the_wide_rgb_d65_reference() {
    // The Wide RGB D65 primaries, and white is the D65 white point.
    assert_close(hex_to_xy("#ff0000").expect("red"), (0.7350, 0.2650));
    assert_close(hex_to_xy("#00ff00").expect("green"), (0.1150, 0.8260));
    assert_close(hex_to_xy("#0000ff").expect("blue"), (0.1570, 0.0180));
    assert_close(hex_to_xy("#FFFFFF").expect("white"), (0.3127, 0.3290));
    // Black has no chromaticity: the D65 white point, never a division by zero.
    assert_eq!(hex_to_xy("#000000"), Some((0.3127, 0.3290)));
    // The brightness of a color does not change its chromaticity.
    assert_close(hex_to_xy("#800000").expect("dark red"), hex_to_xy("#ff0000").expect("red"));
    for bad in ["ff0000", "#ff000", "#ff00000", "#gg0000", "#", "", "#ff 000", "#ff00é0"] {
        assert_eq!(hex_to_xy(bad), None, "{bad}");
    }
    for r in (0..=255).step_by(51) {
        for g in (0..=255).step_by(51) {
            for b in (0..=255).step_by(51) {
                let (x, y) = hex_to_xy(&format!("#{r:02x}{g:02x}{b:02x}")).expect("hex");
                assert!((0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y), "{r} {g} {b}: {x} {y}");
            }
        }
    }
}

/// Issue #32: names (case, spaces, `-`, `_` ignored) and `#rrggbb` parse; whites are
/// temperatures; anything else (CSS functions, overlong text, unknown names) does not.
#[test]
fn parse_hue_color_knows_names_whites_and_hex() {
    assert_eq!(parse_hue_color("Warm White"), Some(HueColor::Mirek(370)));
    assert_eq!(parse_hue_color("  soft-white "), Some(HueColor::Mirek(370)));
    assert_eq!(parse_hue_color("candlelight"), Some(HueColor::Mirek(454)));
    assert_eq!(parse_hue_color("COOL_WHITE"), Some(HueColor::Mirek(250)));
    assert_eq!(parse_hue_color("daylight"), Some(HueColor::Mirek(167)));
    assert_eq!(parse_hue_color("white"), Some(HueColor::Mirek(250)));
    for name in [
        "red", "orange", "amber", "yellow", "green", "cyan", "teal", "blue", "indigo", "purple",
        "violet", "magenta", "pink", "Purple", " PINK ",
    ] {
        let Some(HueColor::Xy { x, y }) = parse_hue_color(name) else {
            panic!("{name} is not a color");
        };
        assert!(x.is_finite() && y.is_finite() && (0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y));
    }
    // Hues land where they should: red is reddest, blue is lowest in y, green is highest.
    let xy = |name: &str| match parse_hue_color(name) {
        Some(HueColor::Xy { x, y }) => (x, y),
        other => panic!("{name}: {other:?}"),
    };
    assert!(xy("red").0 > xy("orange").0 && xy("orange").0 > xy("yellow").0);
    assert!(xy("blue").1 < xy("purple").1 && xy("green").1 > xy("yellow").1);
    match parse_hue_color("#FF6600") {
        Some(HueColor::Xy { x, y }) => assert_close((x, y), hex_to_xy("#ff6600").expect("hex")),
        other => panic!("{other:?}"),
    }
    for bad in ["", "   ", "rgb(255,0,0)", "ultraviolet", "#12345", "red; drop", &"r".repeat(40)] {
        assert_eq!(parse_hue_color(bad), None, "{bad}");
    }
}

/// Issue #32: kelvin in 2000–6500 becomes mirek within the bridge's 153–500.
#[test]
fn kelvin_to_mirek_validates_and_clamps() {
    assert_eq!(kelvin_to_mirek(2000), Some(HueColor::Mirek(500)));
    assert_eq!(kelvin_to_mirek(2700), Some(HueColor::Mirek(370)));
    assert_eq!(kelvin_to_mirek(4000), Some(HueColor::Mirek(250)));
    assert_eq!(kelvin_to_mirek(6500), Some(HueColor::Mirek(153)));
    for bad in [0, 1999, 6501, u16::MAX] {
        assert_eq!(kelvin_to_mirek(bad), None, "{bad}");
    }
}

/// Issue #32: the CLIP v2 body of a command; a color a light cannot show is left out of that
/// light's write (so a room switched lamp by lamp still switches the plain ones).
#[test]
fn light_commands_serialize_to_clip_v2() {
    assert_eq!(HueLightCommand::default().body(), None);
    assert_eq!(HueLightCommand::switch(false).body(), Some(json!({ "on": { "on": false } })));
    let warm = HueLightCommand { on: None, brightness: Some(0), color: Some(HueColor::Mirek(9)) };
    assert_eq!(
        warm.body(),
        Some(json!({ "dimming": { "brightness": 1.0 }, "color_temperature": { "mirek": 153 } }))
    );
    let xy = HueLightCommand { on: Some(true), brightness: None, color: Some(HueColor::Xy { x: 1.5, y: -0.2 }) };
    assert_eq!(xy.body(), Some(json!({ "on": { "on": true }, "color": { "xy": { "x": 1.0, "y": 0.0 } } })));
    let nan = HueLightCommand { on: None, brightness: None, color: Some(HueColor::Xy { x: f64::NAN, y: 0.3 }) };
    assert_eq!(nan.body(), None);
    let off = HueLightCommand { on: Some(false), brightness: Some(50), color: Some(HueColor::Mirek(300)) };
    assert_eq!(off.body(), Some(json!({ "on": { "on": false } })));

    let mut lamp = HueLight {
        id: "a".to_owned(),
        name: "Lamp".to_owned(),
        archetype: None,
        on: false,
        brightness: None,
        owner: None,
        supports_color: false,
        supports_color_temp: true,
    };
    let purple = HueLightCommand { on: Some(true), brightness: Some(20), color: parse_hue_color("purple") };
    assert!(!purple.color_fits(&lamp));
    assert_eq!(purple.for_light(&lamp), HueLightCommand { color: None, ..purple });
    assert!(xy.for_light(&lamp).color.is_none() && warm.for_light(&lamp) == warm);
    lamp.supports_color = true;
    assert_eq!(purple.for_light(&lamp), purple);
}

/// Issue #32: an event naming a color service marks the light as able to show it.
#[test]
fn events_learn_color_services() {
    let mut snapshot = HueSnapshot::default();
    snapshot.apply_event(r#"[{"type":"add","data":[{"id":"abc","type":"light","on":{"on":true}}]}]"#);
    assert!(!snapshot.lights["abc"].supports_color && !snapshot.lights["abc"].supports_color_temp);
    snapshot.apply_event(
        r#"[{"type":"update","data":[{"id":"abc","type":"light","color":{"xy":{"x":0.3,"y":0.3}},"color_temperature":{"mirek":null}}]}]"#,
    );
    assert!(snapshot.lights["abc"].supports_color && snapshot.lights["abc"].supports_color_temp);
    // A later update without them keeps what was learned.
    snapshot.apply_event(r#"[{"type":"update","data":[{"id":"abc","type":"light","on":{"on":false}}]}]"#);
    assert!(snapshot.lights["abc"].supports_color);
}

async fn wait_until(mut done: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "timed out");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---- Issue #66: a paired bridge that DHCP moved to a new LAN address ---------------------------

fn sealed_ip() -> IpAddr {
    "192.168.1.50".parse().expect("ip")
}

fn moved_ip() -> IpAddr {
    "192.168.1.77".parse().expect("ip")
}

fn announced(bridge_id: &str, ip: IpAddr) -> DiscoveredBridge {
    DiscoveredBridge {
        bridge_id: bridge_id.to_owned(),
        ip,
        model_id: Some("BSB002".to_owned()),
    }
}

/// Endpoints whose connections all go to `dial`, for any LAN address (others are refused).
fn dialing(dial: SocketAddr) -> impl Fn(IpAddr) -> Result<HueEndpoint, HueError> {
    move |ip| HueEndpoint::lan(ip).map(|endpoint| endpoint.with_test_dial(dial))
}

/// A loopback port that accepts every connection and closes it at once: nothing answers there,
/// like the old address of a bridge that moved.
async fn dead_address() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            drop(socket);
        }
    });
    addr
}

/// Issue #66: the bridge that announces the sealed ID at a new LAN address, and presents the
/// sealed pin there, is found and read in full; the client it answers is bound to the new address.
#[tokio::test]
async fn a_moved_bridge_is_found_again_by_its_sealed_id_and_pin() {
    let bridge = TestBridge::start(TestCert::SelfSigned).await;
    let found = relocate_bridge(
        &[announced(TEST_BRIDGE_ID, moved_ip())],
        sealed_ip(),
        &credentials(self_signed_pin()),
        &test_anchors(),
        dialing(bridge.addr),
    )
    .await;
    let (ip, client) = found.expect("the moved bridge");
    assert_eq!(ip, moved_ip());
    assert_eq!(client.endpoint().ip(), moved_ip());
    assert!(bridge.handshakes_ok() >= 1);
    // The `/clip/v2` read went through with the key.
    let sent = String::from_utf8_lossy(&bridge.received()).into_owned();
    assert!(sent.contains("GET /clip/v2/resource/"), "{sent}");
}

/// Issue #66: an address that announces another bridge ID is never connected to at all.
#[tokio::test]
async fn a_bridge_announcing_another_id_is_never_contacted() {
    let other = TestBridge::start(TestCert::SelfSigned).await;
    let found = relocate_bridge(
        &[announced(WRONG_BRIDGE_ID, moved_ip())],
        sealed_ip(),
        &credentials(self_signed_pin()),
        &test_anchors(),
        dialing(other.addr),
    )
    .await;
    assert!(found.is_none());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(other.handshakes_ok() + other.handshakes_failed(), 0);
    assert!(other.received().is_empty());
}

/// Issue #66: an impostor that announces the sealed ID but cannot present the sealed bridge's
/// certificate (wrong CN; or the right CN without the pin and without a chain to the anchors) is
/// refused in the handshake and never receives a byte, so never the `hue-application-key`.
#[tokio::test]
async fn an_impostor_announcing_the_sealed_id_fails_closed_and_never_sees_the_key() {
    for (cert, anchors) in [
        (TestCert::WrongCn, test_anchors()),
        (TestCert::Chained, HueTrustAnchors::signify()),
    ] {
        let impostor = TestBridge::start(cert).await;
        let found = relocate_bridge(
            &[announced(TEST_BRIDGE_ID, moved_ip())],
            sealed_ip(),
            &credentials(self_signed_pin()),
            &anchors,
            dialing(impostor.addr),
        )
        .await;
        assert!(found.is_none(), "{cert:?}");
        assert_nothing_sent(&impostor).await;
        let seen = String::from_utf8_lossy(&impostor.received()).into_owned();
        assert!(!seen.contains(TEST_APPLICATION_KEY), "{cert:?}");
    }
}

/// Issue #66: the sealed address itself, a public address, loopback and a malformed ID are not
/// candidates: nothing is dialed.
#[tokio::test]
async fn only_new_lan_addresses_are_candidates() {
    let bridge = TestBridge::start(TestCert::SelfSigned).await;
    let candidates = [
        announced(TEST_BRIDGE_ID, sealed_ip()),
        announced(TEST_BRIDGE_ID, "8.8.8.8".parse().expect("ip")),
        announced(TEST_BRIDGE_ID, "127.0.0.1".parse().expect("ip")),
        announced(TEST_BRIDGE_ID, "169.254.169.254".parse().expect("ip")),
        announced("not-a-bridge-id", moved_ip()),
    ];
    let found = relocate_bridge(
        &candidates,
        sealed_ip(),
        &credentials(self_signed_pin()),
        &test_anchors(),
        dialing(bridge.addr),
    )
    .await;
    assert!(found.is_none());
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(bridge.handshakes_ok() + bridge.handshakes_failed(), 0);
}

/// Issue #66: the live task asks to relocate after `RELOCATE_AFTER_FAILURES` unreachable attempts
/// at the sealed address, then follows the bridge at its new one (hydrated, event stream open).
/// Fails without the fix: `spawn_live` retried the dead address forever.
#[tokio::test]
async fn the_live_task_follows_a_bridge_that_moved() {
    use std::sync::atomic::AtomicUsize;
    let dead = dead_address().await;
    let bridge = TestBridge::start(TestCert::SelfSigned).await;
    let sealed = dialing(dead)(sealed_ip()).expect("endpoint");
    let client = HueBridgeClient::connected(sealed, &credentials(self_signed_pin()), test_anchors())
        .expect("client");
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&asked);
    let addr = bridge.addr;
    let relocate: HueRelocate = Arc::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            relocate_bridge(
                &[announced(TEST_BRIDGE_ID, moved_ip())],
                sealed_ip(),
                &credentials(self_signed_pin()),
                &test_anchors(),
                dialing(addr),
            )
            .await
            .map(|(_, client)| client)
        })
    });
    let live = spawn_live_healing(client, None, Some(relocate));
    wait_until(|| live.state().connected() && bridge.open_streams() == 1).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert!(live.state().snapshot().rooms_count() > 0);
    live.stop().await;
}

#[test]
fn only_silence_counts_toward_relocating() {
    assert!(is_unreachable(HueError::Unreachable));
    assert!(is_unreachable(HueError::Timeout));
    for refused in [HueError::Untrusted, HueError::Unauthorized, HueError::BadAnswer, HueError::NotLan] {
        assert!(!is_unreachable(refused), "{refused:?}");
    }
}
