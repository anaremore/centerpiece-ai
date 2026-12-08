//! Handshake, framing and session tests over loopback TCP (and in-memory duplex streams).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::TcpListener;

use super::mock::{self, MockConn, MockSession};
use super::{assert_no_psk, psk, CLIENT_INFO, PSK_BYTES};
use crate::client::SatelliteClient;
use crate::error::{SatelliteError, Stage};
use crate::noise::{parse_server_hello, NoiseStream, ServerHello};
use crate::proto::{
    msg_type, ConnectResponse, DeviceInfoResponse, HelloResponse, Message, VoiceAssistantAudio,
    VoiceAssistantRequest,
};

const LONG: Duration = Duration::from_secs(5);

async fn dial(addr: SocketAddr) -> Result<SatelliteClient, SatelliteError> {
    SatelliteClient::connect_loopback_for_test(addr, &psk(), CLIENT_INFO, LONG).await
}

async fn dial_within(addr: SocketAddr, limit: Duration) -> Result<SatelliteClient, SatelliteError> {
    SatelliteClient::connect_loopback_for_test(addr, &psk(), CLIENT_INFO, limit).await
}

fn hello_response() -> Message {
    Message::HelloResponse(HelloResponse {
        api_version_major: 1,
        api_version_minor: 12,
        server_info: "esphome 2026.11.0".into(),
        name: "kitchen-satellite".into(),
        keepalive_interval: 0,
    })
}

fn device_info() -> DeviceInfoResponse {
    DeviceInfoResponse {
        name: "kitchen-satellite".into(),
        mac_address: "AA:BB:CC:DD:EE:FF".into(),
        esphome_version: "2026.11.0".into(),
        model: "esp32-s3-devkitc-1".into(),
        manufacturer: "Espressif".into(),
        friendly_name: "Kitchen Satellite".into(),
        voice_assistant_feature_flags: 1,
        api_encryption_supported: true,
        ..DeviceInfoResponse::default()
    }
}

// ---------------------------------------------------------------------------------------------
// Full session
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn full_session_round_trip() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        // Hello.
        let Message::HelloRequest(hello) = s.recv_message().await else {
            panic!("expected HelloRequest");
        };
        assert_eq!(hello.client_info, CLIENT_INFO);
        assert_eq!((hello.api_version_major, hello.api_version_minor), (1, 10));
        s.send_message(&hello_response()).await;
        // Connect: new firmware ignores the request and only answers the ping.
        assert!(matches!(s.recv_message().await, Message::ConnectRequest(_)));
        assert_eq!(s.recv_message().await, Message::PingRequest);
        s.send_message(&Message::PingResponse).await;
        // DeviceInfo, with a device ping and an unsolicited voice request first.
        assert_eq!(s.recv_message().await, Message::DeviceInfoRequest);
        s.send_message(&Message::PingRequest).await;
        assert_eq!(s.recv_message().await, Message::PingResponse, "client auto-pong");
        s.send_message(&Message::VoiceAssistantRequest(VoiceAssistantRequest {
            start: true,
            conversation_id: "c1".into(),
            ..VoiceAssistantRequest::default()
        }))
        .await;
        s.send_message(&Message::DeviceInfoResponse(Box::new(device_info())))
            .await;
        // Ping.
        assert_eq!(s.recv_message().await, Message::PingRequest);
        s.send_message(&Message::PingResponse).await;
        // Audio both ways (a full 32 KiB chunk).
        let Message::VoiceAssistantAudio(audio) = s.recv_message().await else {
            panic!("expected audio");
        };
        assert_eq!(audio.data.len(), 32 * 1024);
        assert!(audio.data.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
        s.send_message(&Message::VoiceAssistantAudio(VoiceAssistantAudio {
            data: vec![7; 512],
            end: true,
            data2: Vec::new(),
        }))
        .await;
        // A message type the client does not know.
        s.send(200, &[1, 2, 3]).await;
        // Goodbye.
        assert!(matches!(s.recv_message().await, Message::DisconnectRequest(_)));
        s.send_message(&Message::DisconnectResponse).await;
    })
    .await;

    let mut client = dial(addr).await.expect("handshake");
    assert_eq!(
        client.server_hello(),
        &ServerHello {
            node_name: Some("kitchen-satellite".into()),
            mac: Some("aabbccddeeff".into()),
        }
    );
    let hello = client.hello().await.expect("hello");
    assert_eq!(hello.name, "kitchen-satellite");
    client.connect().await.expect("connect");
    let info = client.device_info().await.expect("device info");
    assert_eq!(info, device_info());
    client.ping().await.expect("ping");
    // The voice request that arrived during device_info was queued, not lost.
    let Message::VoiceAssistantRequest(request) = client.recv_message().await.expect("queued") else {
        panic!("expected the queued VoiceAssistantRequest");
    };
    assert!(request.start);
    let chunk: Vec<u8> = (0..32 * 1024).map(|i| (i % 251) as u8).collect();
    client
        .send_message(&Message::VoiceAssistantAudio(VoiceAssistantAudio {
            data: chunk,
            end: false,
            data2: Vec::new(),
        }))
        .await
        .expect("send audio");
    let Message::VoiceAssistantAudio(audio) = client.recv_message().await.expect("audio") else {
        panic!("expected audio");
    };
    assert_eq!((audio.data.len(), audio.end), (512, true));
    assert_eq!(
        client.recv_message().await.expect("unknown"),
        Message::Unknown { msg_type: 200, payload_len: 3 }
    );
    client.disconnect().await.expect("disconnect");
    server.await.expect("mock finished");
}

#[tokio::test]
async fn legacy_connect_response_is_checked() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        assert!(matches!(s.recv_message().await, Message::ConnectRequest(_)));
        assert_eq!(s.recv_message().await, Message::PingRequest);
        // Old firmware answers the password check first.
        s.send_message(&Message::ConnectResponse(ConnectResponse { invalid_password: true }))
            .await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    assert!(matches!(client.connect().await, Err(SatelliteError::InvalidPassword)));
    assert!(client.is_closed());
    server.await.expect("mock finished");
}

#[tokio::test]
async fn legacy_connect_accepted() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        assert!(matches!(s.recv_message().await, Message::ConnectRequest(_)));
        assert_eq!(s.recv_message().await, Message::PingRequest);
        s.send_message(&Message::ConnectResponse(ConnectResponse::default())).await;
        s.send_message(&Message::PingResponse).await;
        assert_eq!(s.recv_message().await, Message::PingRequest);
        s.send_message(&Message::PingResponse).await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    client.connect().await.expect("legacy connect");
    // The ping that followed the connect was consumed, so the next ping pairs correctly.
    client.ping().await.expect("ping");
    server.await.expect("mock finished");
}

#[tokio::test]
async fn api_major_mismatch_closes() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        let _ = s.recv_message().await;
        s.send_message(&Message::HelloResponse(HelloResponse {
            api_version_major: 2,
            ..HelloResponse::default()
        }))
        .await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    assert!(matches!(client.hello().await, Err(SatelliteError::ApiVersionMismatch(2))));
    assert!(matches!(client.ping().await, Err(SatelliteError::Closed)));
    server.await.expect("mock finished");
}

#[tokio::test]
async fn device_disconnect_request_is_answered_and_closes() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        s.send_message(&Message::DisconnectRequest(Default::default())).await;
        assert_eq!(s.recv_message().await, Message::DisconnectResponse);
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    assert!(matches!(client.recv_message().await, Err(SatelliteError::Disconnected)));
    assert!(matches!(client.recv_message().await, Err(SatelliteError::Closed)));
    server.await.expect("mock finished");
}

// ---------------------------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn wrong_psk_is_authentication_failed_without_psk_material() {
    let mut other = PSK_BYTES;
    other[0] ^= 0x01;
    let (addr, server) = mock::spawn(move |conn| async move {
        assert!(conn.handshake(&other).await.is_err(), "mock must reject the client");
    })
    .await;
    let err = dial(addr).await.expect_err("wrong PSK must fail");
    assert!(matches!(err, SatelliteError::AuthenticationFailed), "{err:?}");
    assert_no_psk(&format!("{err} {err:?}"));
    server.await.expect("mock finished");
}

#[tokio::test]
async fn forged_second_message_is_authentication_failed() {
    // A device that skips verification and answers with 48 bytes it cannot have derived.
    let (addr, server) = mock::spawn(|mut conn| async move {
        let _ = conn.read_hello().await;
        conn.send_server_hello("evil", "001122334455").await;
        let mut reply = vec![0x00];
        reply.extend_from_slice(&[0x42; 48]);
        conn.write_frame(&reply).await;
    })
    .await;
    let err = dial(addr).await.expect_err("forged msg2 must fail");
    assert!(matches!(err, SatelliteError::AuthenticationFailed), "{err:?}");
    server.await.expect("mock finished");
}

#[tokio::test]
async fn unknown_handshake_status_is_refused() {
    let (addr, server) = mock::spawn(|mut conn| async move {
        let _ = conn.read_hello().await;
        conn.send_server_hello("x", "001122334455").await;
        conn.write_frame(&[0x07, 1, 2, 3]).await;
    })
    .await;
    let err = dial(addr).await.expect_err("unknown status");
    assert!(matches!(err, SatelliteError::Handshake(_)), "{err:?}");
    server.await.expect("mock finished");
}

// ---------------------------------------------------------------------------------------------
// Plaintext and preambles
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn plaintext_preamble_is_refused_on_its_first_byte() {
    let (addr, server) = mock::spawn(|mut conn| async move {
        let _ = conn.read_hello().await;
        // One byte of a plaintext-API reply, then silence with the socket held open.
        conn.write_raw(&[0x00]).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
    })
    .await;
    let started = Instant::now();
    let err = dial(addr).await.expect_err("plaintext must fail");
    assert!(matches!(err, SatelliteError::PlaintextRefused), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(2), "refused immediately, not on timeout");
    server.abort();
}

#[tokio::test]
async fn plaintext_frame_after_handshake_is_refused() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        // A well-formed plaintext-API ping: 0x00, varint length 0, varint type 7.
        s.conn.write_raw(&[0x00, 0x00, 0x07]).await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    assert!(matches!(client.recv_message().await, Err(SatelliteError::PlaintextRefused)));
    assert!(matches!(client.recv_message().await, Err(SatelliteError::Closed)));
    server.await.expect("mock finished");
}

#[tokio::test]
async fn unknown_preamble_is_refused() {
    let (addr, server) = mock::spawn(|mut conn| async move {
        let _ = conn.read_hello().await;
        conn.write_raw(&[0x02, 0x00, 0x01, 0x01]).await;
    })
    .await;
    let err = dial(addr).await.expect_err("bad preamble");
    assert!(matches!(err, SatelliteError::BadPreamble(0x02)), "{err:?}");
    server.await.expect("mock finished");
}

#[tokio::test]
async fn server_choosing_another_protocol_is_refused() {
    for protocol in [0x00u8, 0x02, 0xff] {
        let (addr, server) = mock::spawn(move |mut conn| async move {
            let _ = conn.read_hello().await;
            conn.write_frame(&[protocol, b'n', 0, b'm', 0]).await;
        })
        .await;
        let err = dial(addr).await.expect_err("other protocol");
        assert!(
            matches!(err, SatelliteError::UnsupportedProtocol(p) if p == protocol),
            "{err:?}"
        );
        server.await.expect("mock finished");
    }
}

#[test]
fn server_hello_parsing() {
    assert_eq!(parse_server_hello(&[0x01]).expect("bare"), ServerHello::default());
    assert_eq!(
        parse_server_hello(b"\x01node\x00").expect("name only"),
        ServerHello { node_name: Some("node".into()), mac: None }
    );
    assert_eq!(
        parse_server_hello(b"\x01node\x00AA:BB\x00").expect("name and mac"),
        ServerHello { node_name: Some("node".into()), mac: Some("AA:BB".into()) }
    );
    // Hint fields newer firmware may append are tolerated (and ignored) when NUL-terminated.
    assert_eq!(
        parse_server_hello(b"\x01node\x00AA:BB\x00extra\x00\x00more \xff\x00").expect("hints"),
        ServerHello { node_name: Some("node".into()), mac: Some("AA:BB".into()) }
    );
    for bad in [
        &b""[..],
        b"\x00node\x00",
        b"\x01node",
        b"\x01node\x00mac",
        b"\x01node\x00mac\x00extra",
        b"\x01node\x00mac\x00extra\x00tail",
        b"\x01no\xffde\x00",
        b"\x01no\x1bde\x00",
        b"\x01node\x00m\x1bac\x00",
    ] {
        assert!(parse_server_hello(bad).is_err(), "{bad:?}");
    }
    // The 256-byte handshake cap holds for the parser itself, hint fields included.
    let mut huge = b"\x01n\x00m\x00".to_vec();
    huge.extend(std::iter::repeat_n(b'h', 251));
    huge.push(0);
    assert!(matches!(
        parse_server_hello(&huge),
        Err(SatelliteError::FrameTooLarge { max: 256, .. })
    ));
    let mut long = vec![0x01];
    long.extend(std::iter::repeat_n(b'a', 65));
    long.push(0);
    assert!(parse_server_hello(&long).is_err(), "over-long name");
    let mut long_mac = b"\x01n\x00".to_vec();
    long_mac.extend(std::iter::repeat_n(b'a', 33));
    long_mac.push(0);
    assert!(parse_server_hello(&long_mac).is_err(), "over-long mac");
}

#[tokio::test]
async fn malformed_server_hello_is_refused() {
    let (addr, server) = mock::spawn(|mut conn| async move {
        let _ = conn.read_hello().await;
        conn.write_frame(b"\x01unterminated").await;
    })
    .await;
    let err = dial(addr).await.expect_err("malformed hello");
    assert!(matches!(err, SatelliteError::Handshake(_)), "{err:?}");
    server.await.expect("mock finished");
}

// ---------------------------------------------------------------------------------------------
// Tampering and framing
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn tampered_ciphertext_fails_and_closes() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        let mut frame = s.encrypt_frame(&MockSession::<tokio::net::TcpStream>::inner(
            msg_type::PING_REQUEST,
            &[],
        ));
        let last = frame.len() - 1;
        frame[last] ^= 0x80;
        s.conn.write_raw(&frame).await;
        // A valid frame after it must never be read.
        s.send_message(&Message::PingRequest).await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    assert!(matches!(client.recv_message().await, Err(SatelliteError::Decrypt)));
    assert!(client.is_closed());
    assert!(matches!(client.recv_message().await, Err(SatelliteError::Closed)));
    assert!(matches!(client.ping().await, Err(SatelliteError::Closed)));
    server.await.expect("mock finished");
}

#[tokio::test]
async fn replayed_frame_fails() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        let frame = s.encrypt_frame(&MockSession::<tokio::net::TcpStream>::inner(
            msg_type::PING_RESPONSE,
            &[],
        ));
        s.conn.write_raw(&frame).await;
        s.conn.write_raw(&frame).await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    assert_eq!(client.recv_message().await.expect("first"), Message::PingResponse);
    assert!(matches!(client.recv_message().await, Err(SatelliteError::Decrypt)));
    server.await.expect("mock finished");
}

#[tokio::test]
async fn inner_length_must_match_exactly() {
    for (declared, body) in [(3u16, vec![1u8, 2, 3, 4]), (5, vec![1, 2, 3, 4])] {
        let (addr, server) = mock::spawn(move |conn| async move {
            let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
            let mut plain = msg_type::PING_REQUEST.to_be_bytes().to_vec();
            plain.extend_from_slice(&declared.to_be_bytes());
            plain.extend_from_slice(&body);
            let frame = s.encrypt_frame(&plain);
            s.conn.write_raw(&frame).await;
        })
        .await;
        let mut client = dial(addr).await.expect("handshake");
        let err = client.recv_message().await.expect_err("length mismatch");
        assert!(matches!(err, SatelliteError::Protocol(_)), "{err:?}");
        assert!(client.is_closed());
        server.await.expect("mock finished");
    }
}

#[tokio::test]
async fn short_decrypted_frame_is_refused() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        // Valid ciphertext of 3 plaintext bytes: too short for the inner header.
        let frame = s.encrypt_frame(&[0, 7, 0]);
        s.conn.write_raw(&frame).await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    let err = client.recv_message().await.expect_err("short");
    assert!(matches!(err, SatelliteError::Protocol(_)), "{err:?}");
    server.await.expect("mock finished");
}

#[tokio::test]
async fn malformed_protobuf_closes_the_session() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        // DeviceInfoResponse with a truncated varint.
        s.send(msg_type::DEVICE_INFO_RESPONSE, &[0x08, 0xff]).await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    let err = client.recv_message().await.expect_err("malformed");
    assert!(matches!(err, SatelliteError::Codec(_)), "{err:?}");
    assert!(client.is_closed());
    server.await.expect("mock finished");
}

#[tokio::test]
async fn oversized_handshake_frame_is_refused_from_its_header() {
    let (addr, server) = mock::spawn(|mut conn| async move {
        let _ = conn.read_hello().await;
        // Announces 65535 bytes, sends none, holds the socket open.
        conn.write_raw(&[0x01, 0xff, 0xff]).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
    })
    .await;
    let started = Instant::now();
    let err = dial(addr).await.expect_err("oversized");
    assert!(
        matches!(err, SatelliteError::FrameTooLarge { len: 65_535, max: 256 }),
        "{err:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    server.abort();
}

#[tokio::test]
async fn truncated_frame_then_close_fails_cleanly() {
    let (addr, server) = mock::spawn(|mut conn| async move {
        let _ = conn.read_hello().await;
        conn.write_raw(&[0x01, 0x00, 0x10, 1, 2, 3]).await;
        // Dropping the connection closes it mid-frame.
    })
    .await;
    let err = dial(addr).await.expect_err("truncated");
    assert!(
        matches!(err, SatelliteError::ConnectionClosed { truncated: true }),
        "{err:?}"
    );
    server.await.expect("mock finished");
}

#[tokio::test]
async fn truncated_transport_frame_then_close_fails_cleanly() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        let frame = s.encrypt_frame(&MockSession::<tokio::net::TcpStream>::inner(
            msg_type::PING_REQUEST,
            &[],
        ));
        s.conn.write_raw(&frame[..frame.len() - 5]).await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    assert!(matches!(
        client.recv_message().await,
        Err(SatelliteError::ConnectionClosed { truncated: true })
    ));
    server.await.expect("mock finished");
}

#[tokio::test]
async fn handshake_timeout_fails_closed() {
    let (addr, server) = mock::spawn(|mut conn| async move {
        let _ = conn.read_hello().await;
        tokio::time::sleep(Duration::from_secs(3)).await;
    })
    .await;
    let started = Instant::now();
    let err = dial_within(addr, Duration::from_millis(200))
        .await
        .expect_err("silent device");
    assert!(matches!(err, SatelliteError::Timeout(Stage::Handshake)), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(2));
    server.abort();
}

#[tokio::test]
async fn receive_is_cancel_safe_mid_frame() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        let frame = s.encrypt_frame(&MockSession::<tokio::net::TcpStream>::inner(
            msg_type::PING_RESPONSE,
            &[],
        ));
        s.conn.write_raw(&frame[..7]).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        s.conn.write_raw(&frame[7..]).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    // Times out (and is dropped) while half the frame is buffered.
    assert!(matches!(
        client.recv_message_timeout(Duration::from_millis(100)).await,
        Err(SatelliteError::Timeout(Stage::Receive))
    ));
    assert!(!client.is_closed());
    assert_eq!(
        client.recv_message_timeout(LONG).await.expect("rest of the frame"),
        Message::PingResponse
    );
    server.await.expect("mock finished");
}

#[tokio::test]
async fn send_cancelled_mid_write_closes_the_session() {
    // A tiny in-memory pipe the "device" stops reading after the handshake.
    let (client_end, device_end) = tokio::io::duplex(256);
    let device = tokio::spawn(async move {
        let session = MockConn::new(device_end)
            .handshake(&PSK_BYTES)
            .await
            .ok()
            .expect("handshake");
        tokio::time::sleep(Duration::from_secs(3)).await;
        drop(session);
    });
    let noise = NoiseStream::handshake_within(client_end, &psk(), LONG)
        .await
        .expect("handshake");
    let mut client = SatelliteClient::from_noise(noise, CLIENT_INFO);
    let audio = Message::VoiceAssistantAudio(VoiceAssistantAudio {
        data: vec![1; 16 * 1024],
        end: false,
        data2: Vec::new(),
    });
    let cancelled =
        tokio::time::timeout(Duration::from_millis(100), client.send_message(&audio)).await;
    assert!(cancelled.is_err(), "the write must block on the full pipe");
    assert!(client.is_closed(), "a half-written frame must close the session");
    assert!(matches!(client.send_message(&Message::PingRequest).await, Err(SatelliteError::Closed)));
    device.abort();
}

/// A device that stops reading: a send is bounded by the write timeout and closes the session.
#[tokio::test]
async fn stalled_send_times_out_and_closes() {
    let (client_end, device_end) = tokio::io::duplex(256);
    let device = tokio::spawn(async move {
        let session = MockConn::new(device_end)
            .handshake(&PSK_BYTES)
            .await
            .ok()
            .expect("handshake");
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(session);
    });
    let mut noise = NoiseStream::handshake_within(client_end, &psk(), LONG)
        .await
        .expect("handshake");
    noise.set_write_timeout_for_test(Duration::from_millis(200));
    let mut client = SatelliteClient::from_noise(noise, CLIENT_INFO);
    let audio = Message::VoiceAssistantAudio(VoiceAssistantAudio {
        data: vec![1; 16 * 1024],
        end: false,
        data2: Vec::new(),
    });
    let outcome = tokio::time::timeout(Duration::from_secs(2), client.send_message(&audio))
        .await
        .expect("the send must be bounded by the write timeout");
    assert!(matches!(outcome, Err(SatelliteError::Timeout(Stage::Write))), "{outcome:?}");
    assert!(client.is_closed());
    assert!(matches!(client.send_message(&Message::PingRequest).await, Err(SatelliteError::Closed)));
    assert!(matches!(client.recv_message().await, Err(SatelliteError::Closed)));
    device.abort();
}

/// The automatic `PingResponse` is bounded by the write timeout too, while receiving.
#[tokio::test]
async fn stalled_auto_pong_times_out_and_closes() {
    // 32 bytes per direction: one 23-byte pong fits, the second cannot be written completely.
    let (client_end, device_end) = tokio::io::duplex(32);
    let device = tokio::spawn(async move {
        let mut s = MockConn::new(device_end)
            .handshake(&PSK_BYTES)
            .await
            .ok()
            .expect("handshake");
        for _ in 0..3 {
            s.send_message(&Message::PingRequest).await;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let mut noise = NoiseStream::handshake_within(client_end, &psk(), LONG)
        .await
        .expect("handshake");
    noise.set_write_timeout_for_test(Duration::from_millis(200));
    let mut client = SatelliteClient::from_noise(noise, CLIENT_INFO);
    let outcome = client.recv_message_timeout(Duration::from_secs(2)).await;
    assert!(matches!(outcome, Err(SatelliteError::Timeout(Stage::Write))), "{outcome:?}");
    assert!(client.is_closed());
    device.abort();
}

/// Issue #92 (#90 note N-1): the write deadline is cumulative. Receive polls shorter than the
/// write timeout, each interrupting a stuck automatic `PingResponse`, must not restart the clock:
/// once the outbox has been pending for the write timeout, the next poll fails with
/// `Stage::Write` and closes the session. Without the anchored deadline every 50 ms poll would
/// start a fresh 300 ms budget and the stalled session would never close.
#[tokio::test]
async fn short_receive_polls_cannot_reset_the_write_deadline() {
    // 32 bytes per direction: the device never reads, so the second pong can never be written.
    let (client_end, device_end) = tokio::io::duplex(32);
    let device = tokio::spawn(async move {
        let mut s = MockConn::new(device_end)
            .handshake(&PSK_BYTES)
            .await
            .ok()
            .expect("handshake");
        for _ in 0..3 {
            s.send_message(&Message::PingRequest).await;
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    });
    let mut noise = NoiseStream::handshake_within(client_end, &psk(), LONG)
        .await
        .expect("handshake");
    noise.set_write_timeout_for_test(Duration::from_millis(300));
    let mut client = SatelliteClient::from_noise(noise, CLIENT_INFO);
    let started = Instant::now();
    let mut outcome = None;
    // 40 polls of 50 ms = 2 s, far beyond the 300 ms write timeout.
    for _ in 0..40 {
        match client.recv_message_timeout(Duration::from_millis(50)).await {
            Err(SatelliteError::Timeout(Stage::Receive)) => {}
            other => {
                outcome = Some(other);
                break;
            }
        }
    }
    let outcome = outcome.expect("the stalled write must close the session within the polls");
    assert!(matches!(outcome, Err(SatelliteError::Timeout(Stage::Write))), "{outcome:?}");
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "closed at the anchored deadline, not after the polls ran out: {:?}",
        started.elapsed()
    );
    assert!(client.is_closed());
    assert!(matches!(client.recv_message().await, Err(SatelliteError::Closed)));
    device.abort();
}

/// A receive timeout that interrupts an automatic `PingResponse` mid-write leaves the session
/// usable: the rest of the pong goes out first on the next call, intact and in nonce order.
#[tokio::test]
async fn receive_timeout_during_auto_pong_keeps_the_session() {
    let (client_end, device_end) = tokio::io::duplex(32);
    let device = tokio::spawn(async move {
        let mut s = MockConn::new(device_end)
            .handshake(&PSK_BYTES)
            .await
            .ok()
            .expect("handshake");
        s.send_message(&Message::PingRequest).await;
        s.send_message(&Message::PingRequest).await;
        // Not reading yet: the client's second pong is stuck part-way when its timeout fires.
        tokio::time::sleep(Duration::from_millis(600)).await;
        // `recv_message` decrypts with the mock's own nonce counter: a torn, duplicated or
        // reordered frame fails here.
        assert_eq!(s.recv_message().await, Message::PingResponse);
        assert_eq!(s.recv_message().await, Message::PingResponse);
        s.send_message(&Message::VoiceAssistantAudio(VoiceAssistantAudio {
            data: vec![9; 4],
            end: true,
            data2: Vec::new(),
        }))
        .await;
    });
    let noise = NoiseStream::handshake_within(client_end, &psk(), LONG)
        .await
        .expect("handshake");
    let mut client = SatelliteClient::from_noise(noise, CLIENT_INFO);
    let first = client.recv_message_timeout(Duration::from_millis(200)).await;
    assert!(matches!(first, Err(SatelliteError::Timeout(Stage::Receive))), "{first:?}");
    assert!(!client.is_closed(), "an interrupted automatic pong must not close the session");
    let Message::VoiceAssistantAudio(audio) =
        client.recv_message_timeout(LONG).await.expect("session still usable")
    else {
        panic!("expected audio");
    };
    assert_eq!(audio.data, vec![9; 4]);
    device.await.expect("the device received both pongs intact");
}

/// A response that misses `RESPONSE_TIMEOUT` closes the session, so it cannot answer a later
/// request.
#[tokio::test]
async fn response_timeout_closes_the_session() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        assert_eq!(s.recv_message().await, Message::DeviceInfoRequest);
        tokio::time::sleep(Duration::from_millis(400)).await;
        // Late: the client gave up and closed.
        s.send_message(&Message::DeviceInfoResponse(Box::new(device_info())))
            .await;
        s.conn.expect_closed().await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    client.set_response_timeout_for_test(Duration::from_millis(100));
    let err = client.device_info().await.expect_err("late response");
    assert!(matches!(err, SatelliteError::Timeout(Stage::Response)), "{err:?}");
    assert!(client.is_closed());
    assert!(matches!(client.device_info().await, Err(SatelliteError::Closed)));
    assert!(matches!(client.recv_message().await, Err(SatelliteError::Closed)));
    server.await.expect("mock finished");
}

/// A request future dropped before its response arrived leaves the session closed: the late
/// response must never be read as the answer to something else.
#[tokio::test]
async fn abandoned_request_closes_the_session() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        assert_eq!(s.recv_message().await, Message::DeviceInfoRequest);
        tokio::time::sleep(Duration::from_millis(300)).await;
        s.send_message(&Message::DeviceInfoResponse(Box::new(device_info())))
            .await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    let dropped = tokio::time::timeout(Duration::from_millis(100), client.device_info()).await;
    assert!(dropped.is_err(), "the caller gave up first");
    assert!(client.is_closed());
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(matches!(client.recv_message().await, Err(SatelliteError::Closed)));
    assert!(matches!(client.ping().await, Err(SatelliteError::Closed)));
    server.await.expect("mock finished");
}

#[tokio::test]
async fn nonce_exhaustion_closes_the_session() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        s.send_message(&Message::PingResponse).await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    client.noise_mut().set_receiving_nonce_for_test(u64::MAX);
    assert!(matches!(client.recv_message().await, Err(SatelliteError::NonceExhausted)));
    assert!(matches!(client.recv_message().await, Err(SatelliteError::Closed)));
    server.await.expect("mock finished");
}

#[tokio::test]
async fn oversized_payload_is_refused_before_sending() {
    let (addr, server) = mock::spawn(|conn| async move {
        let mut s = conn.handshake(&PSK_BYTES).await.ok().expect("handshake");
        assert_eq!(s.recv_message().await, Message::PingRequest);
        s.send_message(&Message::PingResponse).await;
    })
    .await;
    let mut client = dial(addr).await.expect("handshake");
    let too_big = Message::VoiceAssistantAudio(VoiceAssistantAudio {
        data: vec![0; 32 * 1024 + 1],
        end: false,
        data2: Vec::new(),
    });
    assert!(matches!(client.send_message(&too_big).await, Err(SatelliteError::Codec(_))));
    assert!(matches!(
        client.noise_mut().send(1, &vec![0; 70_000]).await,
        Err(SatelliteError::PayloadTooLarge(70_000))
    ));
    // Refused locally, so the session is still good.
    client.ping().await.expect("still open");
    server.await.expect("mock finished");
}

// ---------------------------------------------------------------------------------------------
// LAN-only dial
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn connect_lan_refuses_before_dialing() {
    // A live loopback listener: if connect_lan dialed it, the accept below would succeed.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let loopback = listener.local_addr().expect("addr");
    let err = SatelliteClient::connect_lan(loopback, &psk(), CLIENT_INFO)
        .await
        .expect_err("loopback refused");
    assert!(matches!(err, SatelliteError::AddressNotAllowed(_)), "{err:?}");
    assert!(
        tokio::time::timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "no connection may reach the listener"
    );

    let refused = [
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 6053),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 6053),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)), 6053),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 6053),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 6053),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 6053),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 6053),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 6053),
        SocketAddr::new("::ffff:192.168.1.10".parse().expect("ip"), 6053),
        SocketAddr::new("fe80::1".parse().expect("ip"), 6053),
        SocketAddr::new("2001:db8::1".parse().expect("ip"), 6053),
    ];
    for addr in refused {
        let started = Instant::now();
        let err = SatelliteClient::connect_lan(addr, &psk(), CLIENT_INFO)
            .await
            .expect_err("refused");
        assert!(matches!(err, SatelliteError::AddressNotAllowed(_)), "{addr}: {err:?}");
        assert!(started.elapsed() < Duration::from_millis(500), "{addr} was dialed");
    }

    for addr in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 80),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 1023),
        SocketAddr::new("fd12:3456::1".parse().expect("ip"), 0),
    ] {
        let err = SatelliteClient::connect_lan(addr, &psk(), CLIENT_INFO)
            .await
            .expect_err("low port refused");
        assert!(matches!(err, SatelliteError::PortNotAllowed(_)), "{addr}: {err:?}");
    }
}

#[test]
fn lan_targets_admitted() {
    for addr in [
        "192.168.1.10:6053",
        "10.1.2.3:6053",
        "172.16.0.9:1024",
        "[fd12:3456::1]:6053",
    ] {
        crate::client::check_lan_target(addr.parse().expect("addr")).expect(addr);
    }
}

#[tokio::test]
async fn client_info_is_validated() {
    let (addr, server) = mock::spawn(|_conn| async move {}).await;
    for bad in ["", "line\nbreak", &"x".repeat(65)] {
        let err = SatelliteClient::connect_loopback_for_test(addr, &psk(), bad, LONG)
            .await
            .expect_err("bad client info");
        assert!(matches!(err, SatelliteError::InvalidConfig("client_info")), "{err:?}");
    }
    server.abort();
}
