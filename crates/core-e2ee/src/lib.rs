//! Zero-IO end-to-end encryption between a daemon and its paired devices, across an untrusted relay.
//!
//! The crate performs no I/O, reads no clock and owns no RNG: callers pass `now` (unix seconds) and
//! a CSPRNG in, and move the returned byte vectors over any ordered transport. The same code is
//! therefore used natively and on `wasm32-unknown-unknown`.
//!
//! There is exactly one protocol version and one cipher suite and nothing is negotiated. The wire
//! format, key schedule and threat model are specified in `PROTOCOL.md` next to this crate.
//!
//! Typical flow:
//! 1. The daemon issues a [`QrOffer`] or [`PinOffer`]; the device turns it into a
//!    [`ClientHandshake`].
//! 2. Four handshake messages produce a [`Session`] on both sides and pin each other's identity.
//! 3. Later connections meet in [`RoutingSecret::rooms`] and call the `reconnect` constructors.
#![forbid(unsafe_code)]

mod crypto;
mod error;
mod handshake;
mod identity;
mod pairing;
mod registry;
mod room;
mod session;

pub use error::{Error, Result};
pub use handshake::{ClientAwaitAccept, ClientHandshake, DaemonHandshake, PairedDaemon};
pub use identity::{DeviceId, Identity, IdentityPublicKey};
pub use pairing::{ManualCode, Nameplate, PinCode, PinOffer, QrInvite, QrOffer};
pub use registry::{DeviceRecord, DeviceRegistry, RevocationToken, Revoked};
pub use room::{RoomId, RoutingSecret, ROOM_BUCKET_SECS};
pub use session::{Direction, Event, Session};

/// The only protocol version this build speaks.
pub const PROTOCOL_VERSION: u8 = 1;
/// The only cipher suite this build speaks: X25519 + ML-KEM-768, HKDF-SHA256, ChaCha20-Poly1305,
/// Ed25519, SPAKE2 over edwards25519.
pub const SUITE_ID: u8 = 1;

/// Largest frame that may cross the relay, header and tag included.
pub const MAX_FRAME_LEN: usize = 64 * 1024;
/// Length of the authenticated header in front of every transport frame.
pub const FRAME_HEADER_LEN: usize = 28;
/// Largest plaintext accepted by [`Session::seal`].
pub const MAX_PLAINTEXT_LEN: usize = MAX_FRAME_LEN - FRAME_HEADER_LEN - crypto::TAG_LEN;

/// Maximum lifetime of a QR pairing offer.
pub const QR_TTL_SECS: u64 = 120;
/// Lifetime of a 6-digit pairing code.
pub const PIN_TTL_SECS: u64 = 90;
/// How far a device clock may run behind the daemon before a fresh QR looks over-long to it. The
/// daemon enforces the TTL on its own clock with no tolerance.
pub const MAX_CLOCK_SKEW_SECS: u64 = 30;

/// Frames allowed under one directional key.
pub const REKEY_AFTER_FRAMES: u32 = 1 << 16;
/// Age at which the sender moves to the next directional key.
pub const REKEY_AFTER_SECS: u64 = 60 * 60;
