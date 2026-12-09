//! An in-process ESPHome Noise server (the `snow` responder) for tests, scriptable per test.
//!
//! Compiled for this crate's own tests and, behind the `test-support` feature, for the tests of
//! dependent crates (the daemon's satellite supervisor, Issue #92). Never part of a release build:
//! only `[dev-dependencies]` enable the feature.
//!
//! The Noise pattern and the `NoiseAPIInit` prologue are spelled out here, independently of the
//! client's constants (as ESPHome's `api_frame_helper_noise.cpp` builds them), so an accidental
//! change on the client side fails the handshake tests instead of being mirrored by the mock.

use std::future::Future;
use std::net::SocketAddr;

use snow::{Builder, TransportState};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::noise::{FrameReader, MAX_FRAME_LEN};
use crate::proto::{
    DeviceInfoResponse, HelloResponse, ListEntitiesMediaPlayerResponse, MediaPlayerStateResponse,
    Message,
};

/// ESPHome's protocol name, written out (not `crate::noise::NOISE_PATTERN`).
const ESPHOME_NOISE_PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";

/// ESPHome's prologue: `"NoiseAPIInit"`, the big-endian length of the client hello payload, then
/// that payload, built from the bytes actually received (not `crate::noise::PROLOGUE`).
fn esphome_prologue(client_hello: &[u8]) -> Vec<u8> {
    let mut prologue = b"NoiseAPIInit".to_vec();
    prologue.extend_from_slice(&u16::try_from(client_hello.len()).expect("fits").to_be_bytes());
    prologue.extend_from_slice(client_hello);
    prologue
}

/// One accepted connection, before the handshake.
pub struct MockConn<S> {
    pub stream: S,
    reader: FrameReader,
}

impl<S: AsyncRead + AsyncWrite + Unpin> MockConn<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            reader: FrameReader::default(),
        }
    }

    pub async fn read_frame(&mut self) -> Vec<u8> {
        self.reader
            .read_frame(&mut self.stream, MAX_FRAME_LEN)
            .await
            .expect("mock read frame")
    }

    /// Writes bytes, ignoring errors: the client may already have closed on purpose, and every
    /// test asserts the client's side.
    pub async fn write_raw(&mut self, bytes: &[u8]) {
        let _ = self.stream.write_all(bytes).await;
        let _ = self.stream.flush().await;
    }

    pub async fn write_frame(&mut self, payload: &[u8]) {
        let len = u16::try_from(payload.len()).expect("mock frame fits");
        let mut out = vec![0x01];
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        self.write_raw(&out).await;
    }

    /// Reads the client hello (must be empty) and returns the client's handshake frame.
    pub async fn read_hello(&mut self) -> Vec<u8> {
        self.read_hello_and_handshake().await.1
    }

    /// The client hello payload and the client's handshake frame.
    async fn read_hello_and_handshake(&mut self) -> (Vec<u8>, Vec<u8>) {
        let hello = self.read_frame().await;
        assert!(hello.is_empty(), "client hello must be empty");
        let handshake = self.read_frame().await;
        (hello, handshake)
    }

    /// Reads until the client closes the connection (EOF or reset), failing on any frame.
    pub async fn expect_closed(&mut self) {
        let outcome = self.reader.read_frame(&mut self.stream, MAX_FRAME_LEN).await;
        assert!(outcome.is_err(), "the client must close the connection, not send a frame");
    }

    /// Sends a server hello for `name` / `mac`.
    pub async fn send_server_hello(&mut self, name: &str, mac: &str) {
        let mut payload = vec![0x01];
        payload.extend_from_slice(name.as_bytes());
        payload.push(0);
        payload.extend_from_slice(mac.as_bytes());
        payload.push(0);
        self.write_frame(&payload).await;
    }

    /// Runs the whole responder side like ESPHome: hello, server hello, then either the second
    /// handshake message or `0x01 "Handshake MAC failure"` if `psk` does not match.
    pub async fn handshake(mut self, psk: &[u8; 32]) -> Result<MockSession<S>, Self> {
        let (client_hello, client_hs) = self.read_hello_and_handshake().await;
        self.send_server_hello("kitchen-satellite", "aabbccddeeff").await;
        let prologue = esphome_prologue(&client_hello);
        let mut responder = Builder::new(ESPHOME_NOISE_PATTERN.parse().expect("params"))
            .prologue(&prologue)
            .and_then(|b| b.psk(0, psk))
            .and_then(Builder::build_responder)
            .expect("responder");
        assert_eq!(client_hs.first(), Some(&0x00), "client handshake status byte");
        let mut buf = [0u8; 256];
        if responder.read_message(&client_hs[1..], &mut buf).is_err() {
            let mut reject = vec![0x01];
            reject.extend_from_slice(b"Handshake MAC failure");
            self.write_frame(&reject).await;
            return Err(self);
        }
        let len = responder.write_message(&[], &mut buf).expect("msg2");
        let mut reply = vec![0x00];
        reply.extend_from_slice(&buf[..len]);
        self.write_frame(&reply).await;
        Ok(MockSession {
            conn: self,
            transport: responder.into_transport_mode().expect("transport"),
            states_subscribed: false,
        })
    }
}

/// The responder after a successful handshake.
pub struct MockSession<S> {
    pub conn: MockConn<S>,
    pub transport: TransportState,
    pub states_subscribed: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> MockSession<S> {
    /// Encrypts `plaintext` into one complete wire frame.
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; plaintext.len() + 16];
        let len = self
            .transport
            .write_message(plaintext, &mut out)
            .expect("encrypt");
        let mut frame = vec![0x01];
        frame.extend_from_slice(&u16::try_from(len).expect("fits").to_be_bytes());
        frame.extend_from_slice(&out[..len]);
        frame
    }

    /// `type_hi type_lo len_hi len_lo payload`.
    pub fn inner(msg_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut plain = msg_type.to_be_bytes().to_vec();
        plain.extend_from_slice(&u16::try_from(payload.len()).expect("fits").to_be_bytes());
        plain.extend_from_slice(payload);
        plain
    }

    pub async fn send(&mut self, msg_type: u16, payload: &[u8]) {
        let frame = self.encrypt_frame(&Self::inner(msg_type, payload));
        self.conn.write_raw(&frame).await;
    }

    pub async fn send_message(&mut self, message: &Message) {
        self.send(message.msg_type(), &message.encode().expect("encode"))
            .await;
    }

    /// Sends `MediaPlayerStateResponse` ONLY after the client has sent `SubscribeStatesRequest`,
    /// matching real ESPHome firmware behavior (returns `false` and sends nothing if unsubscribed).
    pub async fn send_media_player_state(&mut self, state: &MediaPlayerStateResponse) -> bool {
        if !self.states_subscribed {
            return false;
        }
        self.send_message(&Message::MediaPlayerStateResponse(state.clone()))
            .await;
        true
    }

    pub async fn recv(&mut self) -> (u16, Vec<u8>) {
        let frame = self.conn.read_frame().await;
        let mut plain = vec![0u8; frame.len()];
        let len = self.transport.read_message(&frame, &mut plain).expect("decrypt");
        let plain = &plain[..len];
        let msg_type = u16::from_be_bytes([plain[0], plain[1]]);
        let declared = usize::from(u16::from_be_bytes([plain[2], plain[3]]));
        assert_eq!(declared, plain.len() - 4, "client inner length");
        (msg_type, plain[4..].to_vec())
    }

    pub async fn recv_message(&mut self) -> Message {
        let (kind, payload) = self.recv().await;
        Message::decode(kind, &payload).expect("client message decodes")
    }

    /// The next client message, or `None` once the client closed the connection.
    pub async fn try_recv_message(&mut self) -> Option<Message> {
        let frame = self
            .conn
            .reader
            .read_frame(&mut self.conn.stream, MAX_FRAME_LEN)
            .await
            .ok()?;
        let mut plain = vec![0u8; frame.len()];
        let len = self.transport.read_message(&frame, &mut plain).ok()?;
        let plain = &plain[..len];
        if plain.len() < 4 {
            return None;
        }
        let msg_type = u16::from_be_bytes([plain[0], plain[1]]);
        Message::decode(msg_type, &plain[4..]).ok()
    }

    /// Plays the device side of the daemon's session setup until the client subscribes to the
    /// voice assistant: answers `HelloRequest`, the legacy `ConnectRequest` (ignored, as ESPHome
    /// 2026.1+ does), `PingRequest`, `DeviceInfoRequest` (reporting `mac`), and
    /// `ListEntitiesRequest`. Returns the `SubscribeVoiceAssistantRequest` flags, or `None` if the
    /// client hung up first (for example after a MAC mismatch).
    pub async fn serve_setup(&mut self, mac: &str) -> Option<u32> {
        self.serve_setup_with_media_player(mac, None).await
    }

    /// Like [`Self::serve_setup`], optionally advertising a `media_player` entity in response to
    /// `ListEntitiesRequest`.
    pub async fn serve_setup_with_media_player(
        &mut self,
        mac: &str,
        media_player: Option<ListEntitiesMediaPlayerResponse>,
    ) -> Option<u32> {
        loop {
            match self.try_recv_message().await? {
                Message::HelloRequest(_) => {
                    self.send_message(&Message::HelloResponse(HelloResponse {
                        api_version_major: 1,
                        api_version_minor: 12,
                        server_info: "mock esphome".into(),
                        name: "mock-satellite".into(),
                        keepalive_interval: 0,
                    }))
                    .await;
                }
                Message::PingRequest => self.send_message(&Message::PingResponse).await,
                Message::DeviceInfoRequest => {
                    self.send_message(&Message::DeviceInfoResponse(Box::new(
                        DeviceInfoResponse {
                            name: "mock-satellite".into(),
                            mac_address: mac.to_owned(),
                            voice_assistant_feature_flags: 1,
                            api_encryption_supported: true,
                            ..DeviceInfoResponse::default()
                        },
                    )))
                    .await;
                }
                Message::ListEntitiesRequest => {
                    if let Some(ref mp) = media_player {
                        self.send_message(&Message::ListEntitiesMediaPlayerResponse(mp.clone()))
                            .await;
                    }
                    self.send_message(&Message::ListEntitiesDoneResponse).await;
                }
                Message::SubscribeStatesRequest => {
                    self.states_subscribed = true;
                }
                Message::SubscribeVoiceAssistantRequest(request) => return Some(request.flags),
                _ => {}
            }
        }
    }
}

/// Binds a loopback listener, accepts one connection and runs `script` on it.
pub async fn spawn<F, Fut>(script: F) -> (SocketAddr, JoinHandle<()>)
where
    F: FnOnce(MockConn<tokio::net::TcpStream>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        script(MockConn::new(stream)).await;
    });
    (addr, handle)
}
