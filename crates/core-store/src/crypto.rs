use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{StoreError, StoreResult};

const CIPHER_MAGIC: &[u8; 4] = b"CPV1";
const NONCE_LEN: usize = 12;

/// 256-bit master encryption key for at-rest column & vault encryption.
///
/// Automatically zeroized on drop and redacted in `Debug` output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StoreKey {
    bytes: [u8; 32],
}

impl StoreKey {
    /// Wraps a raw 32-byte key (e.g. loaded from OS keyring, TPM2, or Argon2id KDF).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Generates a fresh cryptographically random 256-bit key using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Exposes key material for cryptographic primitives.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoreKey([REDACTED])")
    }
}

/// Application-layer AEAD cipher (`ChaCha20-Poly1305`) for encrypting sensitive
/// database columns and local secrets vault entries with per-value random nonces
/// and row/column-bound Associated Authenticated Data (AAD).
#[derive(Clone)]
pub struct VaultCipher {
    key: StoreKey,
}

impl fmt::Debug for VaultCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultCipher")
            .field("key", &self.key)
            .finish()
    }
}

impl VaultCipher {
    #[must_use]
    pub fn new(key: StoreKey) -> Self {
        Self { key }
    }

    /// Encrypts `plaintext` bytes with `aad` (`"{table}:{column}:{row_id}"`).
    pub fn encrypt_bytes(&self, aad: &str, plaintext: &[u8]) -> StoreResult<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(self.key.as_bytes().into());
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| StoreError::Crypto("AEAD encryption failed".to_owned()))?;

        let mut out = Vec::with_capacity(CIPHER_MAGIC.len() + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(CIPHER_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts a blob produced by `encrypt_bytes`, verifying both authentication tag and `aad`.
    pub fn decrypt_bytes(&self, aad: &str, blob: &[u8]) -> StoreResult<Vec<u8>> {
        let header_len = CIPHER_MAGIC.len() + NONCE_LEN;
        if blob.len() < header_len {
            return Err(StoreError::Crypto(
                "ciphertext truncated below header length".to_owned(),
            ));
        }
        if &blob[..CIPHER_MAGIC.len()] != CIPHER_MAGIC {
            return Err(StoreError::Crypto(
                "unrecognized ciphertext header magic".to_owned(),
            ));
        }

        let nonce = Nonce::from_slice(&blob[CIPHER_MAGIC.len()..header_len]);
        let ciphertext = &blob[header_len..];
        let cipher = ChaCha20Poly1305::new(self.key.as_bytes().into());

        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| StoreError::Crypto("AEAD authentication failed (wrong key or tampered data)".to_owned()))
    }

    /// Encrypts a UTF-8 string with row/column-bound AAD.
    pub fn encrypt_str(&self, aad: &str, plaintext: &str) -> StoreResult<Vec<u8>> {
        self.encrypt_bytes(aad, plaintext.as_bytes())
    }

    /// Decrypts a UTF-8 string with row/column-bound AAD.
    pub fn decrypt_str(&self, aad: &str, blob: &[u8]) -> StoreResult<String> {
        let bytes = self.decrypt_bytes(aad, blob)?;
        String::from_utf8(bytes)
            .map_err(|err| StoreError::InvalidData(format!("decrypted bytes not valid UTF-8: {err}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_binding() {
        let key = StoreKey::generate();
        let cipher = VaultCipher::new(key);

        let ct = cipher
            .encrypt_str("chat_messages:content:row-1", "top secret note")
            .expect("encrypt");
        assert!(!ct.windows(6).any(|w| w == b"secret"));

        let pt = cipher
            .decrypt_str("chat_messages:content:row-1", &ct)
            .expect("decrypt");
        assert_eq!(pt, "top secret note");

        // Swapping AAD to another row must fail authentication
        assert!(cipher
            .decrypt_str("chat_messages:content:row-2", &ct)
            .is_err());

        // Wrong key must fail authentication
        let other = VaultCipher::new(StoreKey::generate());
        assert!(other
            .decrypt_str("chat_messages:content:row-1", &ct)
            .is_err());

        // Bit-flip must fail authentication
        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(cipher
            .decrypt_str("chat_messages:content:row-1", &tampered)
            .is_err());
    }

    #[test]
    fn store_key_debug_is_redacted() {
        let key = StoreKey::from_bytes([0xAB; 32]);
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "StoreKey([REDACTED])");
    }
}
