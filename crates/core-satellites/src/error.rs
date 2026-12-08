//! Errors of the satellite client. None of them carries key material or text sent by the device.

use std::fmt;
use std::net::IpAddr;

use crate::proto::ProtoError;

/// Which bounded wait ran out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// The TCP connect ([`crate::CONNECT_TIMEOUT`]).
    Connect,
    /// The hello and Noise handshake together ([`crate::HANDSHAKE_TIMEOUT`]).
    Handshake,
    /// A request's response ([`crate::RESPONSE_TIMEOUT`]).
    Response,
    /// A caller-supplied wait for the next message.
    Receive,
    /// Writing a frame to the socket ([`crate::WRITE_TIMEOUT`]). The session is closed.
    Write,
}

impl fmt::Display for Stage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connect => "connect",
            Self::Handshake => "handshake",
            Self::Response => "response",
            Self::Receive => "receive",
            Self::Write => "write",
        })
    }
}

/// Why a satellite operation failed.
///
/// Every variant is safe to log: the PSK, decrypted payloads and any free text the device sent
/// (such as a handshake rejection reason) are never included.
#[derive(Debug, thiserror::Error)]
pub enum SatelliteError {
    /// The target is not a private LAN unicast address (refused before any socket is opened).
    #[error("{0} is not a LAN unicast address; satellites are dialed on the LAN only")]
    AddressNotAllowed(IpAddr),
    /// The target port is below [`crate::MIN_PORT`] (refused before any socket is opened).
    #[error("port {0} is not allowed for a satellite (must be 1024 or above)")]
    PortNotAllowed(u16),
    /// The PSK is not 44 characters of standard base64 encoding exactly 32 bytes, or is all zeros.
    #[error("the satellite encryption key is invalid (expected 44 base64 characters for 32 bytes)")]
    InvalidPsk,
    /// A configuration field is out of bounds.
    #[error("invalid satellite configuration: {0}")]
    InvalidConfig(&'static str),
    /// A bounded wait ran out.
    #[error("timed out during {0}")]
    Timeout(Stage),
    /// A socket error.
    #[error("network error: {0}")]
    Io(#[from] std::io::Error),
    /// The device spoke the plaintext ESPHome API (`0x00` preamble). Never accepted.
    #[error("the device answered in plaintext; only the encrypted (Noise) API is accepted")]
    PlaintextRefused,
    /// A frame started with neither `0x01` nor `0x00`.
    #[error("unknown frame preamble 0x{0:02x}")]
    BadPreamble(u8),
    /// A frame announced a length above the limit for the current phase.
    #[error("frame of {len} bytes exceeds the {max}-byte limit")]
    FrameTooLarge { len: usize, max: usize },
    /// The device closed the connection (mid-frame if `truncated`).
    #[error("the device closed the connection{}", if *.truncated { " mid-frame" } else { "" })]
    ConnectionClosed { truncated: bool },
    /// The server hello chose a protocol other than `0x01` (Noise NNpsk0).
    #[error("the device chose unsupported protocol 0x{0:02x}")]
    UnsupportedProtocol(u8),
    /// The hello or handshake broke the protocol.
    #[error("handshake protocol error: {0}")]
    Handshake(&'static str),
    /// The device rejected the handshake, or its reply failed authentication: almost always a
    /// wrong encryption key.
    #[error("authentication failed (wrong encryption key?)")]
    AuthenticationFailed,
    /// A transport frame failed AEAD authentication. The session is closed.
    #[error("a frame failed authentication; the session is closed")]
    Decrypt,
    /// A Noise cipher nonce reached its limit. The session is closed and must be redialed.
    #[error("the session's nonce space is exhausted; the session is closed")]
    NonceExhausted,
    /// A post-handshake frame broke the protocol.
    #[error("protocol error: {0}")]
    Protocol(&'static str),
    /// A message could not be encoded or decoded.
    #[error("message codec error: {0}")]
    Codec(#[from] ProtoError),
    /// The message to send is larger than one frame can carry.
    #[error("message of {0} bytes is too large for one frame")]
    PayloadTooLarge(usize),
    /// The device's API major version differs from ours.
    #[error("the device speaks API major version {0}, expected 1")]
    ApiVersionMismatch(u32),
    /// The device rejected the (legacy) API password.
    #[error("the device rejected the API password")]
    InvalidPassword,
    /// The device asked to disconnect; the session is closed.
    #[error("the device disconnected")]
    Disconnected,
    /// The session failed or was closed earlier; redial.
    #[error("the session is closed")]
    Closed,
    /// The authenticated device reported a MAC other than the configured one.
    #[error("the device's authenticated MAC does not match the configured satellite")]
    MacMismatch,
    /// A Noise library error that is not one of the cases above.
    #[error("noise error")]
    Noise,
}

pub type SatelliteResult<T> = Result<T, SatelliteError>;

/// Maps a `snow` error from the transport phase. Never formats the inner error (it carries no
/// secrets, but keeping the mapping total keeps the messages stable).
pub(crate) fn transport_noise_error(err: &snow::Error) -> SatelliteError {
    match err {
        snow::Error::Decrypt => SatelliteError::Decrypt,
        snow::Error::State(snow::error::StateProblem::Exhausted) => SatelliteError::NonceExhausted,
        _ => SatelliteError::Noise,
    }
}
