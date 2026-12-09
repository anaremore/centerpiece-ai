//! The high-level satellite client.
//!
//! [`SatelliteClient::connect_lan`] is the only production way to open a connection. It refuses,
//! before any socket exists, every address that fails
//! [`core_connectors::lan_guard::is_lan_unicast_ip`] (RFC 1918 and IPv6 ULA only: no loopback,
//! link-local, CGNAT, multicast or public address) and every port below [`MIN_PORT`].
//!
//! Cancellation: every method is an ordinary future, so dropping it (for example from a
//! `tokio::select!` or [`tokio::time::timeout`]) cancels it.
//!
//! - [`SatelliteClient::recv_message`] and [`SatelliteClient::recv_message_timeout`] are
//!   cancel-safe, including while answering a device `PingRequest`: the `PingResponse` is queued
//!   in nonce order and a write interrupted by the cancellation is finished by the next call.
//! - [`SatelliteClient::send_message`] dropped while writing, and a request
//!   ([`SatelliteClient::hello`], [`SatelliteClient::connect`], [`SatelliteClient::device_info`],
//!   [`SatelliteClient::ping`]) dropped before its response arrived, leave the session closed:
//!   every later call returns [`SatelliteError::Closed`], so a torn frame or a late response can
//!   never be mistaken for something else. Redial in that case.
//! - Fail-closed timeouts: a request whose response does not arrive within [`RESPONSE_TIMEOUT`]
//!   ([`Stage::Response`]) and any write that stalls for [`crate::WRITE_TIMEOUT`]
//!   ([`Stage::Write`]) close the session. Only the caller's own receive bound
//!   ([`Stage::Receive`] from [`SatelliteClient::recv_message_timeout`]) leaves it open.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::Duration;

use core_connectors::lan_guard::is_lan_unicast_ip;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::error::{SatelliteError, SatelliteResult, Stage};
use crate::noise::{NoiseStream, ServerHello, CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT};
use crate::proto::{
    msg_type, ConnectRequest, DeviceInfoResponse, DisconnectRequest, HelloRequest, HelloResponse,
    ListEntitiesMediaPlayerResponse, Message, MAX_STRING_LEN,
};
use crate::psk::SatellitePsk;

/// ESPHome's default Native API port.
pub const DEFAULT_PORT: u16 = 6053;
/// Lowest port a satellite may be dialed on.
pub const MIN_PORT: u16 = 1024;
/// API version sent in `HelloRequest`. The device disconnects on a major mismatch and only warns
/// on a minor one.
pub const API_VERSION_MAJOR: u32 = 1;
/// See [`API_VERSION_MAJOR`].
pub const API_VERSION_MINOR: u32 = 10;
/// Bound on waiting for a request's response.
pub const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound on the goodbye exchange of [`SatelliteClient::disconnect`].
pub const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// Most unrelated messages kept while waiting for a response; one more closes the session.
pub const MAX_PENDING_MESSAGES: usize = 64;
/// Most entity messages read during one `ListEntitiesRequest` exchange.
pub const MAX_LIST_ENTITIES: usize = 256;
/// Most `MediaPlayer` entities kept from one `ListEntitiesRequest`.
pub const MAX_MEDIA_PLAYERS: usize = 16;
/// Longest `client_info` accepted.
pub const MAX_CLIENT_INFO_LEN: usize = 64;

/// Whether `addr` may be dialed: a LAN unicast address and a port of at least [`MIN_PORT`].
pub fn check_lan_target(addr: SocketAddr) -> SatelliteResult<()> {
    if !is_lan_unicast_ip(addr.ip()) {
        return Err(SatelliteError::AddressNotAllowed(addr.ip()));
    }
    if addr.port() < MIN_PORT {
        return Err(SatelliteError::PortNotAllowed(addr.port()));
    }
    Ok(())
}

fn check_client_info(client_info: &str) -> SatelliteResult<()> {
    if client_info.is_empty()
        || client_info.len() > MAX_CLIENT_INFO_LEN.min(MAX_STRING_LEN)
        || client_info.chars().any(char::is_control)
    {
        return Err(SatelliteError::InvalidConfig("client_info"));
    }
    Ok(())
}

/// An authenticated, encrypted API session with one satellite.
#[derive(Debug)]
pub struct SatelliteClient<S = TcpStream> {
    noise: NoiseStream<S>,
    client_info: String,
    pending: VecDeque<Message>,
    hello: Option<HelloResponse>,
    /// [`RESPONSE_TIMEOUT`] (shorter in tests).
    response_timeout: Duration,
    /// Set while a request waits for its response. Still set on entry to another call means that
    /// request's future was dropped, and its late response could pair with the wrong request.
    awaiting_response: bool,
}

impl SatelliteClient<TcpStream> {
    /// Dials `addr` on the LAN and completes the Noise handshake with `psk`.
    ///
    /// `client_info` names this client in `HelloRequest` (pass `core_types::APP_NAME`). The
    /// address and port are checked ([`check_lan_target`]) before any socket is opened; the
    /// connect and the handshake are each bounded by [`CONNECT_TIMEOUT`] and [`HANDSHAKE_TIMEOUT`].
    pub async fn connect_lan(
        addr: SocketAddr,
        psk: &SatellitePsk,
        client_info: &str,
    ) -> SatelliteResult<Self> {
        check_lan_target(addr)?;
        Self::dial(addr, psk, client_info, HANDSHAKE_TIMEOUT).await
    }

    /// Test-only dial path to an in-process mock on loopback. Compiled only for this crate's tests
    /// and behind the `test-support` feature, which only `[dev-dependencies]` enable; never in a
    /// release build. Refuses anything but a loopback address.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub async fn connect_loopback_for_test(
        addr: SocketAddr,
        psk: &SatellitePsk,
        client_info: &str,
        handshake_timeout: Duration,
    ) -> SatelliteResult<Self> {
        assert!(addr.ip().is_loopback(), "test dial path is loopback only");
        Self::dial(addr, psk, client_info, handshake_timeout).await
    }

    /// Unchecked dial; reached only through [`Self::connect_lan`] (and the test-only path).
    async fn dial(
        addr: SocketAddr,
        psk: &SatellitePsk,
        client_info: &str,
        handshake_timeout: Duration,
    ) -> SatelliteResult<Self> {
        check_client_info(client_info)?;
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| SatelliteError::Timeout(Stage::Connect))??;
        stream.set_nodelay(true)?;
        let noise = NoiseStream::handshake_within(stream, psk, handshake_timeout).await?;
        Ok(Self::from_noise(noise, client_info))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> SatelliteClient<S> {
    /// Wraps an established session (the dial paths, and tests over in-memory streams).
    pub(crate) fn from_noise(noise: NoiseStream<S>, client_info: &str) -> Self {
        Self {
            noise,
            client_info: client_info.to_owned(),
            pending: VecDeque::new(),
            hello: None,
            response_timeout: RESPONSE_TIMEOUT,
            awaiting_response: false,
        }
    }

    /// Test hook into the Noise session.
    #[cfg(test)]
    pub(crate) fn noise_mut(&mut self) -> &mut NoiseStream<S> {
        &mut self.noise
    }

    /// Test hook: a shorter [`RESPONSE_TIMEOUT`].
    #[cfg(test)]
    pub(crate) fn set_response_timeout_for_test(&mut self, limit: Duration) {
        self.response_timeout = limit;
    }

    /// Closes the session (best effort, bounded); every later call returns
    /// [`SatelliteError::Closed`].
    pub(crate) async fn close(&mut self) {
        self.awaiting_response = false;
        self.noise.shutdown().await;
    }

    /// Refuses to go on after a request whose future was dropped before its response arrived.
    fn ensure_no_abandoned_request(&mut self) -> SatelliteResult<()> {
        if self.awaiting_response {
            self.noise.close_now();
            return Err(SatelliteError::Closed);
        }
        Ok(())
    }

    /// What the device's (unauthenticated) server hello announced.
    #[must_use]
    pub fn server_hello(&self) -> &ServerHello {
        self.noise.server_hello()
    }

    /// The `HelloResponse`, once [`Self::hello`] succeeded.
    #[must_use]
    pub fn hello_response(&self) -> Option<&HelloResponse> {
        self.hello.as_ref()
    }

    /// Whether the session has failed or been closed (including by a request dropped before its
    /// response arrived).
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.noise.is_closed() || self.awaiting_response
    }

    /// Sends `HelloRequest` and waits for `HelloResponse`. A device with another API major
    /// version is refused ([`SatelliteError::ApiVersionMismatch`]) and the session closed.
    pub async fn hello(&mut self) -> SatelliteResult<HelloResponse> {
        let request = Message::HelloRequest(HelloRequest {
            client_info: self.client_info.clone(),
            api_version_major: API_VERSION_MAJOR,
            api_version_minor: API_VERSION_MINOR,
        });
        self.send_message(&request).await?;
        let Message::HelloResponse(response) = self.request(msg_type::HELLO_RESPONSE).await? else {
            return Err(SatelliteError::Protocol("unreachable: response type checked"));
        };
        if response.api_version_major != API_VERSION_MAJOR {
            self.noise.shutdown().await;
            return Err(SatelliteError::ApiVersionMismatch(response.api_version_major));
        }
        self.hello = Some(response.clone());
        Ok(response)
    }

    /// The legacy `ConnectRequest` (upstream `AuthenticationRequest`), with an empty password.
    ///
    /// On the encrypted API the Noise PSK already authenticates both ends; ESPHome 2026.1 removed
    /// password authentication and ignores this message, while older firmware still expects it
    /// before entity and voice traffic. So a `PingRequest` follows it: if the `PingResponse`
    /// arrives first, the device ignored the request (new firmware); a `ConnectResponse` before it
    /// is checked for `invalid_password`. The device answers in order, so both cases are certain.
    pub async fn connect(&mut self) -> SatelliteResult<()> {
        self.send_message(&Message::ConnectRequest(ConnectRequest::default()))
            .await?;
        self.send_message(&Message::PingRequest).await?;
        let first = self
            .request_any(&[msg_type::CONNECT_RESPONSE, msg_type::PING_RESPONSE])
            .await?;
        match first {
            Message::PingResponse => Ok(()),
            Message::ConnectResponse(response) => {
                if response.invalid_password {
                    self.noise.shutdown().await;
                    return Err(SatelliteError::InvalidPassword);
                }
                self.request(msg_type::PING_RESPONSE).await?;
                Ok(())
            }
            _ => Err(SatelliteError::Protocol("unreachable: response type checked")),
        }
    }

    /// Sends `DeviceInfoRequest` and returns the `DeviceInfoResponse`.
    pub async fn device_info(&mut self) -> SatelliteResult<DeviceInfoResponse> {
        self.send_message(&Message::DeviceInfoRequest).await?;
        match self.request(msg_type::DEVICE_INFO_RESPONSE).await? {
            Message::DeviceInfoResponse(info) => Ok(*info),
            _ => Err(SatelliteError::Protocol("unreachable: response type checked")),
        }
    }

    /// Sends `PingRequest` and waits for `PingResponse`.
    pub async fn ping(&mut self) -> SatelliteResult<()> {
        self.send_message(&Message::PingRequest).await?;
        self.request(msg_type::PING_RESPONSE).await?;
        Ok(())
    }

    /// Sends `ListEntitiesRequest` and collects any `ListEntitiesMediaPlayerResponse` entities
    /// until `ListEntitiesDoneResponse`. Unrecognized entity messages are skipped; other unrelated
    /// messages are queued in `pending` up to [`MAX_PENDING_MESSAGES`]. Fails closed on timeout.
    pub async fn list_media_players(&mut self) -> SatelliteResult<Vec<ListEntitiesMediaPlayerResponse>> {
        self.send_message(&Message::ListEntitiesRequest).await?;
        self.awaiting_response = true;
        let limit = self.response_timeout;
        let wait = async {
            let mut players = Vec::new();
            let mut seen = 0usize;
            loop {
                let message = self.recv_inner().await?;
                match message {
                    Message::ListEntitiesDoneResponse => return Ok(players),
                    Message::ListEntitiesMediaPlayerResponse(player) => {
                        seen += 1;
                        if players.len() < MAX_MEDIA_PLAYERS {
                            players.push(player);
                        }
                    }
                    Message::Unknown { .. } => {
                        seen += 1;
                    }
                    other => {
                        if self.pending.len() >= MAX_PENDING_MESSAGES {
                            self.noise.shutdown().await;
                            return Err(SatelliteError::Protocol("too many unsolicited messages"));
                        }
                        self.pending.push_back(other);
                        continue;
                    }
                }
                if seen > MAX_LIST_ENTITIES {
                    self.noise.shutdown().await;
                    return Err(SatelliteError::Protocol("too many entity responses"));
                }
            }
        };
        let outcome = tokio::time::timeout(limit, wait).await;
        self.awaiting_response = false;
        match outcome {
            Ok(result) => result,
            Err(_) => {
                self.noise.close_now();
                self.noise.shutdown().await;
                Err(SatelliteError::Timeout(Stage::Response))
            }
        }
    }

    /// Encodes and sends one message, bounded by [`crate::WRITE_TIMEOUT`] (which closes the
    /// session). Dropping this future mid-write closes the session.
    pub async fn send_message(&mut self, message: &Message) -> SatelliteResult<()> {
        self.ensure_no_abandoned_request()?;
        self.send_unchecked(message).await
    }

    async fn send_unchecked(&mut self, message: &Message) -> SatelliteResult<()> {
        if matches!(message, Message::Unknown { .. }) {
            return Err(SatelliteError::Protocol("cannot send an unknown message"));
        }
        let payload = message.encode()?;
        self.noise.send(message.msg_type(), &payload).await
    }

    /// The next message from the device (earlier unsolicited ones first). The device's own
    /// `PingRequest`s are answered here and not returned; its `DisconnectRequest` is answered,
    /// closes the session and returns [`SatelliteError::Disconnected`].
    ///
    /// Cancel-safe: dropping it loses no received bytes, and an automatic `PingResponse` whose
    /// write was interrupted is finished by the next call. A pending reply that cannot be
    /// written within [`crate::WRITE_TIMEOUT`] closes the session ([`Stage::Write`]).
    pub async fn recv_message(&mut self) -> SatelliteResult<Message> {
        self.ensure_no_abandoned_request()?;
        if let Some(message) = self.pending.pop_front() {
            return Ok(message);
        }
        self.recv_inner().await
    }

    /// [`Self::recv_message`] bounded by `limit`. Its [`Stage::Receive`] timeout leaves the session
    /// usable (see [`Self::recv_message`] for why that holds even mid-`PingResponse`).
    pub async fn recv_message_timeout(&mut self, limit: Duration) -> SatelliteResult<Message> {
        tokio::time::timeout(limit, self.recv_message())
            .await
            .map_err(|_| SatelliteError::Timeout(Stage::Receive))?
    }

    /// Says goodbye (`DisconnectRequest`, waiting up to [`DISCONNECT_TIMEOUT`] for the answer)
    /// and closes the connection. The connection is closed even if the goodbye fails.
    pub async fn disconnect(mut self) -> SatelliteResult<()> {
        let goodbye = async {
            self.send_message(&Message::DisconnectRequest(DisconnectRequest::default()))
                .await?;
            loop {
                match self.recv_message().await {
                    Ok(Message::DisconnectResponse) | Err(SatelliteError::Disconnected) => {
                        return Ok(())
                    }
                    Ok(_) => {}
                    Err(err) => return Err(err),
                }
            }
        };
        let outcome = tokio::time::timeout(DISCONNECT_TIMEOUT, goodbye)
            .await
            .unwrap_or(Err(SatelliteError::Timeout(Stage::Response)));
        self.noise.shutdown().await;
        outcome
    }

    /// One message off the wire, with the device's pings and goodbye handled.
    async fn recv_inner(&mut self) -> SatelliteResult<Message> {
        loop {
            let (kind, payload) = self.noise.recv().await?;
            let message = match Message::decode(kind, &payload) {
                Ok(message) => message,
                Err(err) => {
                    // A decrypted but malformed message: the device is broken or hostile.
                    self.noise.shutdown().await;
                    return Err(err.into());
                }
            };
            match message {
                Message::PingRequest => {
                    // Queued (nonce spent) before the first await, and written resumably: a
                    // cancelled receive keeps a usable session and the next call finishes it.
                    let pong = Message::PingResponse;
                    self.noise
                        .send_resumable(pong.msg_type(), &pong.encode()?)
                        .await?;
                }
                Message::DisconnectRequest(_) => {
                    let _ = self.send_unchecked(&Message::DisconnectResponse).await;
                    self.noise.shutdown().await;
                    return Err(SatelliteError::Disconnected);
                }
                other => return Ok(other),
            }
        }
    }

    /// Waits up to [`RESPONSE_TIMEOUT`] for a message of type `expected`, queuing others.
    async fn request(&mut self, expected: u16) -> SatelliteResult<Message> {
        self.request_any(&[expected]).await
    }

    /// Waits up to [`RESPONSE_TIMEOUT`] for a message of one of the `expected` types, queuing
    /// others. Fails closed: on timeout the session is shut down (a late response would otherwise
    /// answer the next request), and a dropped call leaves the session closed.
    async fn request_any(&mut self, expected: &[u16]) -> SatelliteResult<Message> {
        self.ensure_no_abandoned_request()?;
        self.awaiting_response = true;
        let limit = self.response_timeout;
        let wait = async {
            loop {
                let message = self.recv_inner().await?;
                if expected.contains(&message.msg_type()) {
                    return Ok(message);
                }
                if self.pending.len() >= MAX_PENDING_MESSAGES {
                    self.noise.shutdown().await;
                    return Err(SatelliteError::Protocol("too many unsolicited messages"));
                }
                self.pending.push_back(message);
            }
        };
        let outcome = tokio::time::timeout(limit, wait).await;
        self.awaiting_response = false;
        match outcome {
            Ok(result) => result,
            Err(_) => {
                self.noise.close_now();
                self.noise.shutdown().await;
                Err(SatelliteError::Timeout(Stage::Response))
            }
        }
    }
}
