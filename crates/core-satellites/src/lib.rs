//! Local voice satellites over the ESPHome Native API (Issue #90, ADR-054).
//!
//! A satellite (for example a Waveshare ESP32-S3-Audio-Board running ESPHome) is reached by an
//! **outbound, LAN-only** TCP connection from this daemon, encrypted with ESPHome's only
//! encrypted transport, `Noise_NNpsk0_25519_ChaChaPoly_SHA256`, keyed by the device's 32-byte
//! `api: encryption: key:`.
//!
//! - [`noise`]: wire framing and the Noise handshake (through the `snow` crate; no hand-rolled
//!   Noise state machine). Plaintext ESPHome API (`0x00` preamble) is refused unconditionally.
//!   The session type is crate-private: [`SatelliteClient::connect_lan`] is the only public
//!   initiator.
//! - [`proto`]: a small, bounded protobuf codec for the handful of `api.proto` messages used here.
//! - [`client`]: [`SatelliteClient`], whose only production dial path ([`SatelliteClient::connect_lan`])
//!   checks [`core_connectors::lan_guard::is_lan_unicast_ip`] and the port before opening a socket.
//! - [`registry`]: typed satellite configuration, its vault payload, mDNS address filtering and
//!   IP heal by an authenticated MAC.
//! - [`psk`]: the pre-shared key, held in [`zeroize::Zeroizing`] and never printed.
//!
//! The client name sent in `HelloRequest` always comes from the caller (normally
//! `core_types::APP_NAME`); this crate names no product.

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod noise;
pub mod proto;
pub mod psk;
pub mod registry;

pub use client::{
    check_lan_target, SatelliteClient, API_VERSION_MAJOR, API_VERSION_MINOR, DEFAULT_PORT,
    MAX_PENDING_MESSAGES, MIN_PORT, RESPONSE_TIMEOUT,
};
pub use error::{SatelliteError, SatelliteResult, Stage};
pub use noise::{
    ServerHello, CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, MAX_FRAME_LEN, NOISE_PATTERN, WRITE_TIMEOUT,
};
pub use proto::{Message, ProtoError};
pub use psk::SatellitePsk;
pub use registry::{DiscoveredSatellite, SatelliteConfig, ESPHOME_SERVICE_TYPE};

#[cfg(test)]
mod tests;
