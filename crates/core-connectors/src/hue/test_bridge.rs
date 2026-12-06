//! A local TLS stand-in for a Hue bridge, for tests only (feature `test-support`).
//!
//! It listens on loopback with one of the fixture certificates in `fixtures/` (generated once with
//! OpenSSL; the keys are test-only and protect nothing), answers the pairing, resource and event
//! stream requests of [`super::HueBridgeClient`], and records every decrypted byte it receives and
//! every handshake that failed, so tests can prove that a refused certificate stops the client
//! before it writes anything.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;
use tokio_rustls::TlsAcceptor;

use crate::lan_guard::HueTrustAnchors;

/// The bridge ID in the CN of [`TestCert::Chained`] and [`TestCert::SelfSigned`].
pub const TEST_BRIDGE_ID: &str = "001788fffe000001";
/// The CN of [`TestCert::WrongCn`].
pub const WRONG_BRIDGE_ID: &str = "001788fffe0000ff";
/// The application key the stand-in hands out and expects.
pub const TEST_APPLICATION_KEY: &str = "TestAppKey-0123456789abcdefghijklmnopqrstu";
/// The client key the stand-in hands out.
pub const TEST_CLIENT_KEY: &str = "0123456789ABCDEF0123456789ABCDEF";

const CA: &[u8] = include_bytes!("fixtures/test_ca.der");
const LEAF_OK: &[u8] = include_bytes!("fixtures/test_leaf_ok.der");
const LEAF_OK_KEY: &[u8] = include_bytes!("fixtures/test_leaf_ok.key.der");
const LEAF_WRONG_CN: &[u8] = include_bytes!("fixtures/test_leaf_wrong_cn.der");
const LEAF_WRONG_CN_KEY: &[u8] = include_bytes!("fixtures/test_leaf_wrong_cn.key.der");
const SELF_SIGNED: &[u8] = include_bytes!("fixtures/test_self_signed.der");
const SELF_SIGNED_KEY: &[u8] = include_bytes!("fixtures/test_self_signed.key.der");

/// SHA-256 of the SPKI of [`TestCert::SelfSigned`], as `openssl pkey -pubin -outform der | sha256`.
pub const SELF_SIGNED_SPKI_SHA256_HEX: &str =
    "783d2b6992358344767e774ea7d73689c0c45060604eaa849e3db431c7ebda37";
/// SHA-256 of the SPKI of [`TestCert::Chained`].
pub const CHAINED_SPKI_SHA256_HEX: &str =
    "2b2448f1c39443c9b64a0fddccec35c4506ac0fcc1ad7899c71913919842ca6d";

/// Which certificate the stand-in presents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestCert {
    /// CN [`TEST_BRIDGE_ID`], signed by the test CA ([`test_anchors`]).
    Chained,
    /// CN [`WRONG_BRIDGE_ID`], signed by the test CA.
    WrongCn,
    /// CN [`TEST_BRIDGE_ID`], self-signed: trusted only by its pin.
    SelfSigned,
}

/// Trust anchors holding only the test CA.
///
/// # Panics
/// Never: the fixture is fixed.
#[must_use]
pub fn test_anchors() -> HueTrustAnchors {
    HueTrustAnchors::from_der(&[CertificateDer::from(CA)]).expect("test CA")
}

/// The pin of [`TestCert::SelfSigned`].
#[must_use]
pub fn self_signed_pin() -> [u8; 32] {
    crate::lan_guard::spki_sha256_of_cert(SELF_SIGNED).expect("fixture")
}

/// The DER of a fixture certificate.
#[must_use]
pub fn cert_der(cert: TestCert) -> &'static [u8] {
    match cert {
        TestCert::Chained => LEAF_OK,
        TestCert::WrongCn => LEAF_WRONG_CN,
        TestCert::SelfSigned => SELF_SIGNED,
    }
}

/// What the stand-in saw.
#[derive(Debug, Default)]
pub struct TestBridgeLog {
    received: Mutex<Vec<u8>>,
    handshakes_ok: AtomicUsize,
    handshakes_failed: AtomicUsize,
    pair_requests: AtomicUsize,
    open_streams: AtomicUsize,
    link_pressed: AtomicBool,
    /// `(path, JSON body)` of every authorized `PUT` (Issue #25b).
    writes: Mutex<Vec<(String, Value)>>,
}

/// A running stand-in bridge.
#[derive(Debug, Clone)]
pub struct TestBridge {
    pub addr: SocketAddr,
    log: Arc<TestBridgeLog>,
    events: broadcast::Sender<String>,
}

impl TestBridge {
    /// Starts a stand-in presenting `cert` on `127.0.0.1:<random>`.
    ///
    /// # Panics
    /// If it cannot listen.
    pub async fn start(cert: TestCert) -> Self {
        let (chain, key) = match cert {
            TestCert::Chained => (vec![LEAF_OK, CA], LEAF_OK_KEY),
            TestCert::WrongCn => (vec![LEAF_WRONG_CN, CA], LEAF_WRONG_CN_KEY),
            TestCert::SelfSigned => (vec![SELF_SIGNED], SELF_SIGNED_KEY),
        };
        let chain: Vec<CertificateDer<'static>> =
            chain.into_iter().map(CertificateDer::from).collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec()));
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            crate::lan_guard::ring_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("server cert");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let log = Arc::new(TestBridgeLog::default());
        let (events, _) = broadcast::channel(64);
        let bridge = Self { addr, log, events };
        let server = bridge.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let server = server.clone();
                let acceptor = acceptor.clone();
                tokio::spawn(async move { server.serve(acceptor, tcp).await });
            }
        });
        bridge
    }

    /// From now on, pairing succeeds.
    pub fn press_link_button(&self) {
        self.log.link_pressed.store(true, Ordering::SeqCst);
    }

    /// Sends one event-stream message (`data:` JSON) to every open stream.
    pub fn push_event(&self, data: &Value) {
        let _ = self.events.send(data.to_string());
    }

    /// Every decrypted request byte received so far.
    #[must_use]
    pub fn received(&self) -> Vec<u8> {
        self.log.received.lock().expect("lock").clone()
    }

    #[must_use]
    pub fn handshakes_ok(&self) -> usize {
        self.log.handshakes_ok.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn handshakes_failed(&self) -> usize {
        self.log.handshakes_failed.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn pair_requests(&self) -> usize {
        self.log.pair_requests.load(Ordering::SeqCst)
    }

    /// `(path, JSON body)` of every authorized write so far, oldest first.
    #[must_use]
    pub fn writes(&self) -> Vec<(String, Value)> {
        self.log.writes.lock().expect("lock").clone()
    }

    /// Event streams open now.
    #[must_use]
    pub fn open_streams(&self) -> usize {
        self.log.open_streams.load(Ordering::SeqCst)
    }

    async fn serve(&self, acceptor: TlsAcceptor, tcp: TcpStream) {
        let mut tls = match acceptor.accept(tcp).await {
            Ok(tls) => {
                self.log.handshakes_ok.fetch_add(1, Ordering::SeqCst);
                tls
            }
            Err(_) => {
                self.log.handshakes_failed.fetch_add(1, Ordering::SeqCst);
                return;
            }
        };
        let Some((head, body)) = read_request(&mut tls, &self.log).await else {
            return;
        };
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap_or_default().to_owned();
        let key = lines
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case("hue-application-key"))
            .map(|(_, value)| value.trim().to_owned());
        let authorized = key.as_deref() == Some(TEST_APPLICATION_KEY);
        let mut parts = request_line.split(' ');
        let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));

        let reply = match (method, path) {
            ("POST", "/api") => {
                self.log.pair_requests.fetch_add(1, Ordering::SeqCst);
                let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                if request["generateclientkey"] != json!(true) || !request["devicetype"].is_string() {
                    json!([{ "error": { "type": 5, "address": "/", "description": "invalid" } }])
                } else if self.log.link_pressed.load(Ordering::SeqCst) {
                    json!([{ "success": { "username": TEST_APPLICATION_KEY, "clientkey": TEST_CLIENT_KEY } }])
                } else {
                    json!([{ "error": { "type": 101, "address": "", "description": "link button not pressed" } }])
                }
            }
            ("GET", "/eventstream/clip/v2") if authorized => {
                self.stream_events(tls).await;
                return;
            }
            ("GET", path) if authorized && path.starts_with("/clip/v2/resource/") => {
                json!({ "errors": [], "data": resources(&path["/clip/v2/resource/".len()..]) })
            }
            ("PUT", path) if authorized && path.starts_with("/clip/v2/resource/") => {
                let rest = &path["/clip/v2/resource/".len()..];
                let (rtype, rid) = rest.split_once('/').unwrap_or((rest, ""));
                let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                self.log.writes.lock().expect("lock").push((path.to_owned(), request));
                json!({ "errors": [], "data": [{ "rid": rid, "rtype": rtype }] })
            }
            ("GET" | "PUT", _) => {
                let _ = write_response(&mut tls, "403 Forbidden", &json!({"errors": [{"description": "unauthorized user"}], "data": []})).await;
                return;
            }
            _ => {
                let _ = write_response(&mut tls, "404 Not Found", &json!({})).await;
                return;
            }
        };
        let _ = write_response(&mut tls, "200 OK", &reply).await;
    }

    async fn stream_events(&self, mut tls: tokio_rustls::server::TlsStream<TcpStream>) {
        let mut events = self.events.subscribe();
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        if tls.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        // A keep-alive comment, as bridges send.
        let _ = tls.write_all(b": hi\n\n").await;
        let _ = tls.flush().await;
        self.log.open_streams.fetch_add(1, Ordering::SeqCst);
        let mut id = 0u64;
        let mut probe = [0u8; 1];
        loop {
            tokio::select! {
                event = events.recv() => {
                    let Ok(event) = event else { break };
                    id += 1;
                    let frame = format!("id: {id}:0\ndata: {event}\n\n");
                    if tls.write_all(frame.as_bytes()).await.is_err() || tls.flush().await.is_err() {
                        break;
                    }
                }
                // The client hung up.
                read = tls.read(&mut probe) => {
                    if matches!(read, Ok(0) | Err(_)) {
                        break;
                    }
                }
            }
        }
        self.log.open_streams.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn read_request(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    log: &TestBridgeLog,
) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        let n = tls.read(&mut chunk).await.ok()?;
        if n == 0 || buf.len() > 64 * 1024 {
            return None;
        }
        log.received.lock().expect("lock").extend_from_slice(&chunk[..n]);
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let length = head
        .split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0)
        .min(64 * 1024);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < length {
        let n = tls.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        log.received.lock().expect("lock").extend_from_slice(&chunk[..n]);
        body.extend_from_slice(&chunk[..n]);
    }
    Some((head, body))
}

async fn write_response(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    status: &str,
    body: &Value,
) -> std::io::Result<()> {
    let body = body.to_string();
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(response.as_bytes()).await?;
    tls.flush().await?;
    tls.shutdown().await
}

/// IDs of the stand-in's resources.
pub const LIVING_ROOM: &str = "11111111-1111-4111-8111-111111111111";
pub const UPSTAIRS_ZONE: &str = "22222222-2222-4222-8222-222222222222";
pub const SOFA_LAMP: &str = "33333333-3333-4333-8333-333333333333";
pub const DESK_LAMP: &str = "44444444-4444-4444-8444-444444444444";
pub const RELAX_SCENE: &str = "55555555-5555-4555-8555-555555555555";
const SOFA_DEVICE: &str = "66666666-6666-4666-8666-666666666666";
const DESK_DEVICE: &str = "77777777-7777-4777-8777-777777777777";
/// A smart plug (a `light` of archetype `plug`) in the living room (Issue #25b).
pub const COFFEE_PLUG: &str = "99999999-9999-4999-8999-999999999999";
const COFFEE_DEVICE: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
/// The `grouped_light` services of the living room and the upstairs zone.
pub const LIVING_ROOM_LIGHTS: &str = "88888888-8888-4888-8888-888888888888";
pub const UPSTAIRS_LIGHTS: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

fn resources(kind: &str) -> Value {
    match kind {
        "room" => json!([{
            "id": LIVING_ROOM, "type": "room",
            "metadata": { "name": "Living room", "archetype": "living_room" },
            "children": [{ "rid": SOFA_DEVICE, "rtype": "device" }, { "rid": COFFEE_DEVICE, "rtype": "device" }],
            "services": [{ "rid": LIVING_ROOM_LIGHTS, "rtype": "grouped_light" }]
        }]),
        "zone" => json!([{
            "id": UPSTAIRS_ZONE, "type": "zone",
            "metadata": { "name": "Upstairs", "archetype": "upstairs" },
            "children": [{ "rid": DESK_LAMP, "rtype": "light" }],
            "services": [{ "rid": UPSTAIRS_LIGHTS, "rtype": "grouped_light" }]
        }]),
        "light" => json!([
            {
                "id": SOFA_LAMP, "type": "light",
                "owner": { "rid": SOFA_DEVICE, "rtype": "device" },
                "metadata": { "name": "Sofa lamp", "archetype": "floor_shade" },
                "on": { "on": true }, "dimming": { "brightness": 80.0 },
                // A color lamp (Issue #32): full color and tunable white.
                "color": { "xy": { "x": 0.4573, "y": 0.41 } },
                "color_temperature": { "mirek": 366, "mirek_valid": true }
            },
            {
                "id": DESK_LAMP, "type": "light",
                "owner": { "rid": DESK_DEVICE, "rtype": "device" },
                "metadata": { "name": "Desk lamp", "archetype": "desk_lamp" },
                "on": { "on": false }, "dimming": { "brightness": 20.0 },
                // Tunable white only (Issue #32).
                "color_temperature": { "mirek": 250, "mirek_valid": true }
            },
            {
                "id": COFFEE_PLUG, "type": "light",
                "owner": { "rid": COFFEE_DEVICE, "rtype": "device" },
                "metadata": { "name": "Coffee machine", "archetype": "plug" },
                "on": { "on": false }
            }
        ]),
        "scene" => json!([{
            "id": RELAX_SCENE, "type": "scene",
            "metadata": { "name": "Relax" },
            "group": { "rid": LIVING_ROOM, "rtype": "room" }
        }]),
        _ => json!([]),
    }
}
