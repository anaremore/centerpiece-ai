//! The 32-byte Noise pre-shared key of one satellite (ESPHome `api: encryption: key:`).

use std::fmt;

use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

use crate::error::{SatelliteError, SatelliteResult};

/// Length of the key in bytes.
pub const PSK_LEN: usize = 32;
/// Length of its standard (padded) base64 form, as ESPHome prints it.
pub const PSK_BASE64_LEN: usize = 44;

/// A satellite's Noise PSK. Zeroed on drop; `Debug` shows nothing of it; there is no `Display`.
///
/// The all-zero key is refused: ESPHome uses it as the well-known provisioning key of an
/// unprovisioned device (`api_encryption_provisionable`), so it authenticates nobody.
#[derive(Clone)]
pub struct SatellitePsk(Zeroizing<[u8; PSK_LEN]>);

impl SatellitePsk {
    /// From raw bytes. [`SatelliteError::InvalidPsk`] for the all-zero key.
    pub fn from_bytes(bytes: Zeroizing<[u8; PSK_LEN]>) -> SatelliteResult<Self> {
        // Not secret-dependent timing in any useful sense (only "all zero or not" leaks), and
        // the fold avoids an early exit anyway.
        if bytes.iter().fold(0u8, |acc, b| acc | b) == 0 {
            return Err(SatelliteError::InvalidPsk);
        }
        Ok(Self(bytes))
    }

    /// From the 44-character standard base64 form ESPHome generates (`A–Z a–z 0–9 + /`, one `=`).
    ///
    /// Surrounding ASCII whitespace is ignored; anything else that is not exactly a canonical
    /// encoding of 32 bytes is [`SatelliteError::InvalidPsk`]. Decoding is constant-time.
    pub fn from_base64(encoded: &str) -> SatelliteResult<Self> {
        let encoded = encoded.trim_ascii();
        if encoded.len() != PSK_BASE64_LEN {
            return Err(SatelliteError::InvalidPsk);
        }
        let mut out = Zeroizing::new([0u8; PSK_LEN]);
        let decoded = Base64::decode(encoded.as_bytes(), &mut out[..])
            .map_err(|_| SatelliteError::InvalidPsk)?;
        if decoded.len() != PSK_LEN {
            return Err(SatelliteError::InvalidPsk);
        }
        Self::from_bytes(out)
    }

    /// The canonical base64 form, for sealing in the vault only.
    #[must_use]
    pub fn to_base64(&self) -> Zeroizing<String> {
        Zeroizing::new(Base64::encode_string(&self.0[..]))
    }

    /// The raw key, for the Noise handshake only.
    pub(crate) fn expose(&self) -> &[u8; PSK_LEN] {
        &self.0
    }
}

impl fmt::Debug for SatellitePsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SatellitePsk([REDACTED])")
    }
}
