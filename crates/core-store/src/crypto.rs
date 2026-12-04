use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{StoreError, StoreResult};

const CIPHER_MAGIC: &[u8; 4] = b"CPV2";
const XNONCE_LEN: usize = 24;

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

    /// Formats the key as a SQLCipher raw-key pragma (`PRAGMA key = "x'<64-hex>'";`)
    /// inside a `Zeroizing<String>`.
    #[must_use]
    pub fn to_sqlcipher_key_pragma(&self) -> Zeroizing<String> {
        let mut s = String::with_capacity(80);
        s.push_str("PRAGMA key = \"x'");
        for b in self.bytes {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
        }
        s.push_str("'\";");
        Zeroizing::new(s)
    }
}

impl fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoreKey([REDACTED])")
    }
}

/// Application-layer AEAD cipher (`XChaCha20-Poly1305`, 192-bit nonces) for encrypting
/// sensitive database columns and local secrets vault entries with per-value random nonces
/// and magic + sibling-metadata Associated Authenticated Data (AAD).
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

    #[must_use]
    pub fn key(&self) -> &StoreKey {
        &self.key
    }

    fn build_aad(aad: &str) -> Vec<u8> {
        let mut full = Vec::with_capacity(CIPHER_MAGIC.len() + 1 + aad.len());
        full.extend_from_slice(CIPHER_MAGIC);
        full.push(b':');
        full.extend_from_slice(aad.as_bytes());
        full
    }

    /// Encrypts `plaintext` bytes with `CIPHER_MAGIC` + sibling-metadata `aad`.
    pub fn encrypt_bytes(&self, aad: &str, plaintext: &[u8]) -> StoreResult<Vec<u8>> {
        let cipher = XChaCha20Poly1305::new(self.key.as_bytes().into());
        let mut nonce_bytes = [0u8; XNONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let full_aad = Self::build_aad(aad);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &full_aad,
                },
            )
            .map_err(|_| StoreError::Crypto("AEAD encryption failed".to_owned()))?;

        let mut out = Vec::with_capacity(CIPHER_MAGIC.len() + XNONCE_LEN + ciphertext.len());
        out.extend_from_slice(CIPHER_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts a blob produced by `encrypt_bytes`, verifying both authentication tag and `aad`.
    pub fn decrypt_bytes(&self, aad: &str, blob: &[u8]) -> StoreResult<Zeroizing<Vec<u8>>> {
        let header_len = CIPHER_MAGIC.len() + XNONCE_LEN;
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

        let nonce = XNonce::from_slice(&blob[CIPHER_MAGIC.len()..header_len]);
        let ciphertext = &blob[header_len..];
        let full_aad = Self::build_aad(aad);
        let cipher = XChaCha20Poly1305::new(self.key.as_bytes().into());

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &full_aad,
                },
            )
            .map_err(|_| {
                StoreError::Crypto(
                    "AEAD authentication failed (wrong key or tampered data)".to_owned(),
                )
            })?;
        Ok(Zeroizing::new(plaintext))
    }

    /// Encrypts a UTF-8 string with `CIPHER_MAGIC` + sibling-metadata `aad`.
    pub fn encrypt_str(&self, aad: &str, plaintext: &str) -> StoreResult<Vec<u8>> {
        self.encrypt_bytes(aad, plaintext.as_bytes())
    }

    /// Decrypts a UTF-8 string with `CIPHER_MAGIC` + sibling-metadata `aad`.
    pub fn decrypt_str(&self, aad: &str, blob: &[u8]) -> StoreResult<String> {
        let bytes = self.decrypt_bytes(aad, blob)?;
        String::from_utf8(bytes.to_vec()).map_err(|err| {
            StoreError::InvalidData(format!("decrypted bytes not valid UTF-8: {err}"))
        })
    }

    /// Computes a deterministic keyed blind index (`SHA-256(key || 0x00 || context || 0x00 || value)`)
    /// so exact-match SQL `WHERE` filters (e.g. `account`, `source`) can use SQLite indexes
    /// without storing plaintext values on disk.
    #[must_use]
    pub fn blind_index(&self, context: &str, value: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.key.as_bytes());
        hasher.update([0u8]);
        hasher.update(context.as_bytes());
        hasher.update([0u8]);
        hasher.update(value.as_bytes());
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        hex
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
            .encrypt_str(
                "memories:content:row-1:health:trusted_user",
                "top secret note",
            )
            .expect("encrypt");
        assert_eq!(&ct[..4], b"CPV2");
        assert!(!ct.windows(6).any(|w| w == b"secret"));

        let pt = cipher
            .decrypt_str("memories:content:row-1:health:trusted_user", &ct)
            .expect("decrypt");
        assert_eq!(pt, "top secret note");

        // Swapping domain or trust metadata in AAD must fail authentication
        assert!(cipher
            .decrypt_str("memories:content:row-1:public:trusted_user", &ct)
            .is_err());
        assert!(cipher
            .decrypt_str("memories:content:row-1:health:untrusted_external", &ct)
            .is_err());

        // Wrong key must fail authentication
        let other = VaultCipher::new(StoreKey::generate());
        assert!(other
            .decrypt_str("memories:content:row-1:health:trusted_user", &ct)
            .is_err());

        // Bit-flip in header magic or ciphertext must fail authentication
        let mut bad_magic = ct.clone();
        bad_magic[3] = b'1';
        assert!(cipher
            .decrypt_str("memories:content:row-1:health:trusted_user", &bad_magic)
            .is_err());

        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(cipher
            .decrypt_str("memories:content:row-1:health:trusted_user", &tampered)
            .is_err());
    }

    #[test]
    fn store_key_debug_is_redacted() {
        let key = StoreKey::from_bytes([0xAB; 32]);
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "StoreKey([REDACTED])");
        let pragma = key.to_sqlcipher_key_pragma();
        assert!(pragma.starts_with("PRAGMA key = \"x'abab"));
        assert!(pragma.ends_with("'\";"));
    }
}
