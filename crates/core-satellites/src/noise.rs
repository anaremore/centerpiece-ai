//! ESPHome Native API Noise transport (client side).
//!
//! Wire format, as implemented by ESPHome (`api_frame_helper_noise.cpp`) and `aioesphomeapi`
//! (`_frame_helper/noise.py`):
//!
//! ```text
//! frame        = 0x01 len_hi len_lo payload[len]          (every frame, both directions)
//! client hello = 0x01 0x00 0x00                           (empty payload)
//! server hello = 0x01 <node_name> 0x00 [<mac> 0x00 [<hint> 0x00]...]
//!                                                         (payload; the 0x01 picks Noise NNpsk0)
//! client hs    = 0x00 <Noise message 1>                   (payload)
//! server hs    = 0x00 <Noise message 2>                   (payload; or 0x01 <reason> = rejected)
//! transport    = Noise ciphertext of: type_hi type_lo len_hi len_lo <protobuf>
//! ```
//!
//! The Noise protocol is `Noise_NNpsk0_25519_ChaChaPoly_SHA256` with the PSK at position 0 and the
//! prologue `"NoiseAPIInit" ‖ u16be(len(client hello payload)) ‖ client hello payload`, which for
//! the empty client hello is the fixed 14 bytes [`PROLOGUE`]. The Noise state machines are the
//! `snow` crate's; this module only frames bytes and maps errors.
//!
//! Fail-closed rules: a `0x00` preamble (the plaintext API) or any other unknown preamble is
//! refused as soon as its first byte arrives; handshake frames are capped at
//! [`MAX_HANDSHAKE_FRAME_LEN`]; every write is bounded by [`WRITE_TIMEOUT`]; after any
//! decryption, nonce, framing, I/O or write-timeout error — or a `NoiseStream::send` future
//! dropped mid-write — the session is closed for good.
//!
//! The write bound is a *cumulative stall deadline* (Issue #92, closing #90 re-check note N-1):
//! it is anchored when the outbox goes from empty to pending and cleared only once the outbox is
//! drained. A caller that keeps interrupting the flush (for example `recv_message_timeout` polls
//! shorter than [`WRITE_TIMEOUT`] while an automatic `PingResponse` is stuck) therefore cannot
//! restart the clock: the first flush attempt after the deadline fails with `Stage::Write`.
//!
//! Encrypted frames go through an *outbox* in nonce order, and bytes leave it only once the
//! socket accepted them. `NoiseStream::send_resumable` (used for automatic replies such as a
//! `PingResponse` while receiving) is therefore cancel-safe: a dropped write resumes on the next
//! send or receive, so the wire never carries a torn frame or frames out of nonce order.
//!
//! Note that the server hello is *not* covered by the handshake (the prologue binds only the
//! client hello), so the node name and MAC it carries are unauthenticated hints.

use std::time::Duration;

use snow::{Builder, TransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::error::{transport_noise_error, SatelliteError, SatelliteResult, Stage};
use crate::psk::SatellitePsk;

/// The one Noise protocol ESPHome speaks.
pub const NOISE_PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_SHA256";
/// `"NoiseAPIInit"` followed by the big-endian length (zero) of the empty client hello.
pub const PROLOGUE: &[u8; 14] = b"NoiseAPIInit\x00\x00";
/// Preamble of every encrypted-API frame.
pub const PREAMBLE_NOISE: u8 = 0x01;
/// Preamble of the plaintext API. Always refused.
pub const PREAMBLE_PLAINTEXT: u8 = 0x00;
/// The protocol byte of a server hello choosing Noise NNpsk0.
pub const PROTOCOL_NOISE_NNPSK0: u8 = 0x01;
/// Largest frame payload accepted after the handshake (the 16-bit length field's maximum, which
/// is also Noise's own message limit).
pub const MAX_FRAME_LEN: usize = 65_535;
/// Largest frame accepted during the hello and handshake. The real ones are below 100 bytes.
pub const MAX_HANDSHAKE_FRAME_LEN: usize = 256;
/// Longest node name accepted in a server hello (ESPHome caps names at 31).
pub const MAX_NODE_NAME_LEN: usize = 64;
/// Longest MAC string accepted in a server hello.
pub const MAX_MAC_LEN: usize = 32;
/// Bound on the TCP connect.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound on the hello and handshake together.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound on writing out pending frames (one send, or the automatic replies before a receive). A
/// satellite that stops reading for this long closes the session instead of wedging the caller.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// ChaCha20-Poly1305 tag length.
const TAG_LEN: usize = 16;
/// `type_hi type_lo len_hi len_lo` inside every transport frame.
const INNER_HEADER_LEN: usize = 4;
/// Largest protobuf payload one transport frame can carry.
pub const MAX_MESSAGE_PAYLOAD: usize = MAX_FRAME_LEN - TAG_LEN - INNER_HEADER_LEN;
/// The empty client hello.
const CLIENT_HELLO: [u8; 3] = [PREAMBLE_NOISE, 0x00, 0x00];
/// Socket read size.
const READ_CHUNK: usize = 4096;
/// Handshake status byte: success.
const HANDSHAKE_OK: u8 = 0x00;
/// Handshake status byte: rejected, followed by a reason string.
const HANDSHAKE_REJECTED: u8 = 0x01;

/// What the server hello announced. **Unauthenticated**: anyone on the path can forge it, so it is
/// only a hint (see [`crate::registry`] for the authenticated MAC check).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerHello {
    /// The node name (ESPHome 2022.2+).
    pub node_name: Option<String>,
    /// The MAC as the device printed it (ESPHome 2025.4+).
    pub mac: Option<String>,
}

/// Parses a server hello payload of at most [`MAX_HANDSHAKE_FRAME_LEN`] bytes: `0x01`, then
/// NUL-terminated fields. The first two (node name, MAC) must be UTF-8 without control characters
/// and within [`MAX_NODE_NAME_LEN`] / [`MAX_MAC_LEN`]. Later fields are hints newer firmware may
/// add: they must be NUL-terminated too, and are ignored. Anything else (an empty or over-long
/// payload, another protocol byte, an unterminated field, an invalid name or MAC) is refused.
pub fn parse_server_hello(payload: &[u8]) -> SatelliteResult<ServerHello> {
    if payload.len() > MAX_HANDSHAKE_FRAME_LEN {
        return Err(SatelliteError::FrameTooLarge {
            len: payload.len(),
            max: MAX_HANDSHAKE_FRAME_LEN,
        });
    }
    let (&protocol, mut rest) = payload
        .split_first()
        .ok_or(SatelliteError::Handshake("empty server hello"))?;
    if protocol != PROTOCOL_NOISE_NNPSK0 {
        return Err(SatelliteError::UnsupportedProtocol(protocol));
    }
    let mut fields: Vec<String> = Vec::with_capacity(2);
    let mut index = 0usize;
    while !rest.is_empty() {
        let nul = rest
            .iter()
            .position(|b| *b == 0)
            .ok_or(SatelliteError::Handshake("unterminated server hello field"))?;
        let raw = &rest[..nul];
        rest = &rest[nul + 1..];
        let cap = match index {
            0 => MAX_NODE_NAME_LEN,
            1 => MAX_MAC_LEN,
            // A future hint field: terminated (checked above), bounded by the frame cap, ignored.
            _ => continue,
        };
        index += 1;
        if raw.len() > cap {
            return Err(SatelliteError::Handshake("server hello field too long"));
        }
        let text = std::str::from_utf8(raw)
            .map_err(|_| SatelliteError::Handshake("server hello field is not UTF-8"))?;
        if text.chars().any(char::is_control) {
            return Err(SatelliteError::Handshake("control character in server hello"));
        }
        fields.push(text.to_owned());
    }
    let mut fields = fields.into_iter();
    Ok(ServerHello {
        node_name: fields.next(),
        mac: fields.next(),
    })
}

/// Reassembles `0x01 len_hi len_lo payload` frames from a byte stream.
///
/// Cancel-safe: bytes are moved into the buffer only after a read completes, so dropping a
/// [`FrameReader::read_frame`] future loses nothing. The buffer never exceeds one maximal frame
/// plus one read chunk.
#[derive(Debug, Default)]
pub(crate) struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    /// A complete frame from the buffer, if there is one. The preamble is judged on its first
    /// byte and the length on the header alone, before any payload is waited for.
    fn take_frame(&mut self, max_len: usize) -> SatelliteResult<Option<Vec<u8>>> {
        let Some(&preamble) = self.buf.first() else {
            return Ok(None);
        };
        match preamble {
            PREAMBLE_NOISE => {}
            PREAMBLE_PLAINTEXT => return Err(SatelliteError::PlaintextRefused),
            other => return Err(SatelliteError::BadPreamble(other)),
        }
        if self.buf.len() < 3 {
            return Ok(None);
        }
        let len = usize::from(u16::from_be_bytes([self.buf[1], self.buf[2]]));
        if len > max_len {
            return Err(SatelliteError::FrameTooLarge { len, max: max_len });
        }
        if self.buf.len() < 3 + len {
            return Ok(None);
        }
        let frame = self.buf[3..3 + len].to_vec();
        self.buf.drain(..3 + len);
        Ok(Some(frame))
    }

    /// The next frame's payload, reading from `stream` as needed.
    pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        stream: &mut R,
        max_len: usize,
    ) -> SatelliteResult<Vec<u8>> {
        let mut chunk = [0u8; READ_CHUNK];
        loop {
            if let Some(frame) = self.take_frame(max_len)? {
                return Ok(frame);
            }
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Err(SatelliteError::ConnectionClosed {
                    truncated: !self.buf.is_empty(),
                });
            }
            self.buf.extend_from_slice(&chunk[..read]);
        }
    }
}

/// Builds one wire frame around `payload` (which must fit the 16-bit length).
fn frame(payload_parts: &[&[u8]]) -> SatelliteResult<Vec<u8>> {
    let len: usize = payload_parts.iter().map(|p| p.len()).sum();
    let len16 = u16::try_from(len).map_err(|_| SatelliteError::PayloadTooLarge(len))?;
    let mut out = Vec::with_capacity(3 + len);
    out.push(PREAMBLE_NOISE);
    out.extend_from_slice(&len16.to_be_bytes());
    for part in payload_parts {
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// An established Noise session over `S`. Crate-private: [`crate::SatelliteClient::connect_lan`]
/// is the only public way to open one.
pub(crate) struct NoiseStream<S> {
    stream: S,
    reader: FrameReader,
    transport: TransportState,
    server_hello: ServerHello,
    /// Encrypted frames not yet accepted by the socket, in nonce order. Only whole frames are
    /// appended, and bytes are removed only after a write completed, so a dropped write resumes.
    outbox: Vec<u8>,
    /// Bound on draining the outbox ([`WRITE_TIMEOUT`]; shorter in tests).
    write_timeout: Duration,
    /// When the pending outbox must be drained by: set when a flush finds the outbox pending and
    /// no deadline yet, cleared only when the outbox is empty. Interrupted flushes keep it, so the
    /// stall bound is cumulative (Issue #92, #90 note N-1).
    stall_deadline: Option<Instant>,
    /// Set on any failure, and while a [`Self::send`] is in flight (so a dropped send closes).
    failed: bool,
}

impl<S> std::fmt::Debug for NoiseStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseStream")
            .field("server_hello", &self.server_hello)
            .field("pending_out", &self.outbox.len())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> NoiseStream<S> {
    /// Runs the client hello and Noise handshake on `stream`, bounded by `limit` (the dial path
    /// passes [`HANDSHAKE_TIMEOUT`]; tests pass shorter bounds).
    pub(crate) async fn handshake_within(
        mut stream: S,
        psk: &SatellitePsk,
        limit: Duration,
    ) -> SatelliteResult<Self> {
        let mut reader = FrameReader::default();
        let outcome =
            tokio::time::timeout(limit, client_handshake(&mut stream, &mut reader, psk)).await;
        match outcome {
            Ok(Ok((transport, server_hello))) => Ok(Self {
                stream,
                reader,
                transport,
                server_hello,
                outbox: Vec::new(),
                write_timeout: WRITE_TIMEOUT,
                stall_deadline: None,
                failed: false,
            }),
            // Dropping `stream` closes the socket.
            Ok(Err(err)) => Err(err),
            Err(_) => Err(SatelliteError::Timeout(Stage::Handshake)),
        }
    }

    /// The (unauthenticated) server hello.
    #[must_use]
    pub(crate) fn server_hello(&self) -> &ServerHello {
        &self.server_hello
    }

    /// Whether the session has failed or been closed.
    #[must_use]
    pub(crate) fn is_closed(&self) -> bool {
        self.failed
    }

    /// Marks the session closed without touching the socket (closed when dropped).
    pub(crate) fn close_now(&mut self) {
        self.failed = true;
        self.outbox.clear();
        self.stall_deadline = None;
    }

    fn ensure_open(&self) -> SatelliteResult<()> {
        if self.failed {
            Err(SatelliteError::Closed)
        } else {
            Ok(())
        }
    }

    fn fail(&mut self, err: SatelliteError) -> SatelliteError {
        self.close_now();
        err
    }

    /// Encrypts one message into the outbox (behind any frame still pending). Nothing is
    /// written yet; a refused payload changes nothing.
    fn queue(&mut self, msg_type: u16, payload: &[u8]) -> SatelliteResult<()> {
        self.ensure_open()?;
        if payload.len() > MAX_MESSAGE_PAYLOAD {
            return Err(SatelliteError::PayloadTooLarge(payload.len()));
        }
        let len16 = u16::try_from(payload.len())
            .map_err(|_| SatelliteError::PayloadTooLarge(payload.len()))?;
        let mut plain = Zeroizing::new(Vec::with_capacity(INNER_HEADER_LEN + payload.len()));
        plain.extend_from_slice(&msg_type.to_be_bytes());
        plain.extend_from_slice(&len16.to_be_bytes());
        plain.extend_from_slice(payload);
        let mut out = vec![0u8; 3 + plain.len() + TAG_LEN];
        let written = match self.transport.write_message(&plain, &mut out[3..]) {
            Ok(written) => written,
            Err(err) => return Err(self.fail(transport_noise_error(&err))),
        };
        let wire_len = u16::try_from(written).map_err(|_| self.fail(SatelliteError::Noise))?;
        out[0] = PREAMBLE_NOISE;
        out[1..3].copy_from_slice(&wire_len.to_be_bytes());
        self.outbox.extend_from_slice(&out[..3 + written]);
        Ok(())
    }

    /// Writes the outbox out, bounded by the cumulative stall deadline.
    ///
    /// Cancel-safe: bytes leave the outbox only after the socket accepted them, so a dropped call
    /// resumes where it stopped. The deadline is anchored the first time a flush finds the outbox
    /// pending and survives dropped calls, so repeated short interruptions cannot extend it. A
    /// missed deadline ([`Stage::Write`]) or an I/O error closes the session.
    async fn flush_outbox(&mut self) -> SatelliteResult<()> {
        if self.outbox.is_empty() {
            self.stall_deadline = None;
            return Ok(());
        }
        let limit = self.write_timeout;
        let deadline = *self
            .stall_deadline
            .get_or_insert_with(|| Instant::now() + limit);
        let outcome =
            tokio::time::timeout_at(deadline, write_out(&mut self.stream, &mut self.outbox)).await;
        match outcome {
            Ok(Ok(())) => {
                self.stall_deadline = None;
                Ok(())
            }
            Ok(Err(err)) => Err(self.fail(err.into())),
            Err(_) => Err(self.fail(SatelliteError::Timeout(Stage::Write))),
        }
    }

    /// Encrypts and sends one message, bounded by [`WRITE_TIMEOUT`] (which closes the session).
    ///
    /// Not cancel-safe by contract (the caller cannot know whether a dropped message went out):
    /// dropping this future after it started writing leaves the session closed, never
    /// desynchronised.
    pub(crate) async fn send(&mut self, msg_type: u16, payload: &[u8]) -> SatelliteResult<()> {
        self.queue(msg_type, payload)?;
        // The nonce is spent: from here until the bytes are out, a dropped future must close.
        self.failed = true;
        self.flush_outbox().await?;
        self.failed = false;
        Ok(())
    }

    /// Encrypts one message and writes it with any pending frames, cancel-safely: if this future
    /// is dropped mid-write, the session stays open and the rest goes out first on the next
    /// [`Self::send`], [`Self::send_resumable`] or [`Self::recv`]. For automatic replies (a
    /// `PingResponse`) that nobody waits on. A [`WRITE_TIMEOUT`] still closes the session.
    pub(crate) async fn send_resumable(
        &mut self,
        msg_type: u16,
        payload: &[u8],
    ) -> SatelliteResult<()> {
        self.queue(msg_type, payload)?;
        self.flush_outbox().await
    }

    /// Receives and decrypts one message: `(message type, protobuf bytes)`. Pending outbox bytes
    /// (an interrupted automatic reply) are written first.
    ///
    /// Cancel-safe: dropping the future before it returns loses no bytes in either direction.
    /// The decrypted body (microphone audio, for a voice turn) is wiped when dropped (review S3).
    pub(crate) async fn recv(&mut self) -> SatelliteResult<(u16, Zeroizing<Vec<u8>>)> {
        self.ensure_open()?;
        self.flush_outbox().await?;
        let frame = match self.reader.read_frame(&mut self.stream, MAX_FRAME_LEN).await {
            Ok(frame) => frame,
            Err(err) => return Err(self.fail(err)),
        };
        if frame.len() < TAG_LEN + INNER_HEADER_LEN {
            return Err(self.fail(SatelliteError::Protocol("frame too short")));
        }
        let mut plain = Zeroizing::new(vec![0u8; frame.len()]);
        let read = match self.transport.read_message(&frame, &mut plain) {
            Ok(read) => read,
            Err(err) => return Err(self.fail(transport_noise_error(&err))),
        };
        let Some(plain) = plain.get(..read).filter(|p| p.len() >= INNER_HEADER_LEN) else {
            return Err(self.fail(SatelliteError::Protocol("decrypted frame too short")));
        };
        let msg_type = u16::from_be_bytes([plain[0], plain[1]]);
        let declared = usize::from(u16::from_be_bytes([plain[2], plain[3]]));
        let body = &plain[INNER_HEADER_LEN..];
        if declared != body.len() {
            return Err(self.fail(SatelliteError::Protocol(
                "message length does not match the frame",
            )));
        }
        Ok((msg_type, Zeroizing::new(body.to_vec())))
    }

    /// Closes the session (best effort, bounded by one second).
    pub(crate) async fn shutdown(&mut self) {
        self.close_now();
        let _ = tokio::time::timeout(Duration::from_secs(1), self.stream.shutdown()).await;
    }

    /// Test hook: moves the receive nonce (to reach exhaustion without 2^64 frames).
    #[cfg(test)]
    pub(crate) fn set_receiving_nonce_for_test(&mut self, nonce: u64) {
        self.transport.set_receiving_nonce(nonce);
    }

    /// Test hook: a shorter [`WRITE_TIMEOUT`].
    #[cfg(test)]
    pub(crate) fn set_write_timeout_for_test(&mut self, limit: Duration) {
        self.write_timeout = limit;
    }
}

/// Writes all of `outbox` to `stream`, removing each chunk only after the socket accepted it
/// (`poll_write` returning `Pending` wrote nothing), then flushes.
async fn write_out<W: AsyncWrite + Unpin>(
    stream: &mut W,
    outbox: &mut Vec<u8>,
) -> std::io::Result<()> {
    while !outbox.is_empty() {
        let written = stream.write(outbox).await?;
        if written == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        outbox.drain(..written);
    }
    stream.flush().await
}

/// The client side of the hello and handshake. On success the reader may already hold
/// post-handshake bytes; they stay with it.
async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    reader: &mut FrameReader,
    psk: &SatellitePsk,
) -> SatelliteResult<(TransportState, ServerHello)> {
    let params = NOISE_PATTERN
        .parse()
        .map_err(|_| SatelliteError::Noise)?;
    let mut handshake = Builder::new(params)
        .prologue(PROLOGUE)
        .and_then(|b| b.psk(0, psk.expose()))
        .and_then(Builder::build_initiator)
        .map_err(|_| SatelliteError::Noise)?;

    let mut message1 = [0u8; 128];
    let len1 = handshake
        .write_message(&[], &mut message1)
        .map_err(|_| SatelliteError::Noise)?;
    // Hello and first handshake message in one write, as aioesphomeapi does.
    let mut out = Vec::with_capacity(CLIENT_HELLO.len() + 4 + len1);
    out.extend_from_slice(&CLIENT_HELLO);
    out.extend_from_slice(&frame(&[&[HANDSHAKE_OK], &message1[..len1]])?);
    stream.write_all(&out).await?;
    stream.flush().await?;

    let hello = reader.read_frame(stream, MAX_HANDSHAKE_FRAME_LEN).await?;
    let server_hello = parse_server_hello(&hello)?;

    let reply = reader.read_frame(stream, MAX_HANDSHAKE_FRAME_LEN).await?;
    match reply.split_first() {
        None => return Err(SatelliteError::Handshake("empty handshake reply")),
        Some((&HANDSHAKE_OK, message2)) => {
            let mut payload = Zeroizing::new([0u8; MAX_HANDSHAKE_FRAME_LEN]);
            handshake
                .read_message(message2, &mut payload[..])
                .map_err(|_| SatelliteError::AuthenticationFailed)?;
        }
        // The reason text ("Handshake MAC failure", ...) is the device's; it is not repeated.
        Some((&HANDSHAKE_REJECTED, _reason)) => return Err(SatelliteError::AuthenticationFailed),
        Some(_) => return Err(SatelliteError::Handshake("unknown handshake status")),
    }
    if !handshake.is_handshake_finished() {
        return Err(SatelliteError::Handshake("handshake did not finish"));
    }
    let transport = handshake
        .into_transport_mode()
        .map_err(|_| SatelliteError::Noise)?;
    Ok((transport, server_hello))
}
