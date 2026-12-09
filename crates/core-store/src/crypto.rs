use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{StoreError, StoreResult};

const CIPHER_MAGIC: &[u8; 4] = b"CPV2";
const XNONCE_LEN: usize = 24;
const HKDF_SALT: &[u8] = b"core-store-v1-key-separation";
const HKDF_INFO_AEAD: &[u8] = b"xchacha20poly1305-column-aead";
const HKDF_INFO_BLIND_INDEX: &[u8] = b"hmac-sha256-blind-index";
const HKDF_INFO_SQLCIPHER: &[u8] = b"sqlcipher-page-key";
const HKDF_INFO_ROW_INTEGRITY: &[u8] = b"hmac-sha256-row-integrity";

type HmacSha256 = Hmac<Sha256>;

/// 256-bit master encryption key for at-rest storage.
///
/// Automatically zeroized on drop and redacted in `Debug` output.
/// Independent 32-byte subkeys are derived via HKDF-SHA256 for AEAD column encryption,
/// HMAC-SHA256 blind indexing, and SQLCipher page-level encryption so key material is
/// never reused across primitives.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StoreKey {
    bytes: [u8; 32],
}

impl StoreKey {
    /// Wraps a raw 32-byte master key (e.g. loaded from OS keyring, TPM2, or Argon2id KDF).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// Generates a fresh cryptographically random 256-bit master key using the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self { bytes }
    }

    /// Exposes raw master key material for persistence/backup only.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    fn derive_subkey(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), &self.bytes);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(info, okm.as_mut())
            .expect("32-byte HKDF-SHA256 output length is always valid");
        okm
    }

    /// Derives the 32-byte `XChaCha20-Poly1305` column/vault AEAD subkey.
    #[must_use]
    pub fn derive_aead_key(&self) -> Zeroizing<[u8; 32]> {
        self.derive_subkey(HKDF_INFO_AEAD)
    }

    /// Derives the 32-byte `HMAC-SHA256` blind-index subkey.
    #[must_use]
    pub fn derive_blind_index_key(&self) -> Zeroizing<[u8; 32]> {
        self.derive_subkey(HKDF_INFO_BLIND_INDEX)
    }

    /// Derives the 32-byte `HMAC-SHA256` row-integrity subkey (Issue #10b), used to authenticate
    /// plaintext columns that must not be changed behind the store's back, such as
    /// `pending_approvals.status`.
    #[must_use]
    pub fn derive_row_integrity_key(&self) -> Zeroizing<[u8; 32]> {
        self.derive_subkey(HKDF_INFO_ROW_INTEGRITY)
    }

    /// Derives the 32-byte SQLCipher page-encryption subkey.
    #[must_use]
    pub fn derive_sqlcipher_key(&self) -> Zeroizing<[u8; 32]> {
        self.derive_subkey(HKDF_INFO_SQLCIPHER)
    }

    /// Formats the HKDF-derived SQLCipher subkey as a raw-key pragma
    /// (`PRAGMA key = "x'<64-hex>'";`) inside a `Zeroizing<String>`.
    #[must_use]
    pub fn to_sqlcipher_key_pragma(&self) -> Zeroizing<String> {
        let subkey = self.derive_sqlcipher_key();
        let mut s = String::with_capacity(80);
        s.push_str("PRAGMA key = \"x'");
        for b in *subkey {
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

/// Application-layer AEAD cipher (`XChaCha20-Poly1305`, 192-bit nonces) and
/// `HMAC-SHA256` blind-index helper backed by HKDF-separated subkeys.
#[derive(Clone)]
pub struct VaultCipher {
    aead_key: Zeroizing<[u8; 32]>,
    blind_index_key: Zeroizing<[u8; 32]>,
    row_integrity_key: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for VaultCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultCipher")
            .field("aead_key", &"[REDACTED]")
            .field("blind_index_key", &"[REDACTED]")
            .field("row_integrity_key", &"[REDACTED]")
            .finish()
    }
}

impl VaultCipher {
    #[must_use]
    pub fn new(key: StoreKey) -> Self {
        let aead_key = key.derive_aead_key();
        let blind_index_key = key.derive_blind_index_key();
        let row_integrity_key = key.derive_row_integrity_key();
        Self {
            aead_key,
            blind_index_key,
            row_integrity_key,
        }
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
        let cipher = XChaCha20Poly1305::new(self.aead_key.as_ref().into());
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
        let cipher = XChaCha20Poly1305::new(self.aead_key.as_ref().into());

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

    /// Returns `true` if `blob` starts with the `CPV2` AEAD ciphertext header magic and has at
    /// least a full header (`CIPHER_MAGIC` + 24-byte nonce).
    #[must_use]
    pub fn has_cipher_magic(blob: &[u8]) -> bool {
        blob.len() >= CIPHER_MAGIC.len() + XNONCE_LEN && &blob[..CIPHER_MAGIC.len()] == CIPHER_MAGIC
    }

    /// Verifies in RAM that AEAD encryption and decryption round-trip cleanly under this key.
    pub fn self_test(&self) -> StoreResult<()> {
        const AAD: &str = "doctor:vault_cipher_self_test";
        const SAMPLE: &[u8] = b"vault-cipher-probe";
        let sealed = self.encrypt_bytes(AAD, SAMPLE)?;
        if !Self::has_cipher_magic(&sealed) {
            return Err(StoreError::Crypto(
                "VaultCipher self-test did not produce a valid ciphertext header".to_owned(),
            ));
        }
        let opened = self.decrypt_bytes(AAD, &sealed)?;
        if opened.as_slice() != SAMPLE {
            return Err(StoreError::Crypto(
                "VaultCipher self-test round-trip mismatch".to_owned(),
            ));
        }
        Ok(())
    }

    /// Decrypts a UTF-8 string with `CIPHER_MAGIC` + sibling-metadata `aad`.
    pub fn decrypt_str(&self, aad: &str, blob: &[u8]) -> StoreResult<String> {
        let bytes = self.decrypt_bytes(aad, blob)?;
        String::from_utf8(bytes.to_vec()).map_err(|err| {
            StoreError::InvalidData(format!("decrypted bytes not valid UTF-8: {err}"))
        })
    }

    /// Computes a deterministic `HMAC-SHA256` blind index using the HKDF-separated
    /// `blind_index_key` over length-prefixed `context` and `value`.
    #[must_use]
    pub fn blind_index(&self, context: &str, value: &str) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.blind_index_key.as_ref())
            .expect("HMAC-SHA256 accepts any key length");
        mac.update(&(context.len() as u64).to_be_bytes());
        mac.update(context.as_bytes());
        mac.update(&(value.len() as u64).to_be_bytes());
        mac.update(value.as_bytes());
        let tag = mac.finalize().into_bytes();
        let mut hex = String::with_capacity(64);
        for b in tag {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        hex
    }
}

impl VaultCipher {
    fn row_mac(&self, context: &str, parts: &[&[u8]]) -> HmacSha256 {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(self.row_integrity_key.as_ref())
            .expect("HMAC-SHA256 accepts any key length");
        mac.update(&(context.len() as u64).to_be_bytes());
        mac.update(context.as_bytes());
        mac.update(&(parts.len() as u64).to_be_bytes());
        for part in parts {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        mac
    }

    /// `HMAC-SHA256` over `context` and the length-prefixed `parts`, under the HKDF-separated
    /// row-integrity subkey. Binds plaintext columns of a row so that changing any of them (or
    /// moving them to another row) without the master key is detected by [`Self::verify_row_tag`].
    #[must_use]
    pub fn row_tag(&self, context: &str, parts: &[&[u8]]) -> [u8; 32] {
        self.row_mac(context, parts).finalize().into_bytes().into()
    }

    /// Checks a tag made by [`Self::row_tag`] in constant time. A missing or truncated tag fails.
    #[must_use]
    pub fn verify_row_tag(&self, context: &str, parts: &[&[u8]], tag: &[u8]) -> bool {
        self.row_mac(context, parts).verify_slice(tag).is_ok()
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
    fn hkdf_subkeys_are_distinct_and_debug_is_redacted() {
        let key = StoreKey::from_bytes([0xAB; 32]);
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "StoreKey([REDACTED])");

        let aead = key.derive_aead_key();
        let blind = key.derive_blind_index_key();
        let sqlcipher = key.derive_sqlcipher_key();
        assert_ne!(*aead, *key.as_bytes());
        assert_ne!(*blind, *key.as_bytes());
        assert_ne!(*sqlcipher, *key.as_bytes());
        assert_ne!(*aead, *blind);
        assert_ne!(*aead, *sqlcipher);
        assert_ne!(*blind, *sqlcipher);
        let integrity = key.derive_row_integrity_key();
        assert_ne!(*integrity, *aead);
        assert_ne!(*integrity, *blind);
        assert_ne!(*integrity, *sqlcipher);

        let pragma = key.to_sqlcipher_key_pragma();
        assert!(pragma.starts_with("PRAGMA key = \"x'"));
        assert!(pragma.ends_with("'\";"));
        // Must NOT embed raw master key bytes `abab...`
        assert!(!pragma.contains("abababababababab"));

        // HMAC blind index is deterministic and domain-separated (length-prefixed)
        let cipher = VaultCipher::new(key);
        assert_eq!(
            cipher.blind_index("ctx", "val"),
            cipher.blind_index("ctx", "val")
        );
        assert_ne!(
            cipher.blind_index("ab", "c"),
            cipher.blind_index("a", "bc")
        );
    }

    #[test]
    fn row_tags_bind_every_part_and_fail_closed() {
        let cipher = VaultCipher::new(StoreKey::from_bytes([0x11; 32]));
        let tag = cipher.row_tag("ctx", &[b"id-1", b"pending"]);
        assert!(cipher.verify_row_tag("ctx", &[b"id-1", b"pending"], &tag));
        assert!(!cipher.verify_row_tag("ctx", &[b"id-1", b"approved"], &tag));
        assert!(!cipher.verify_row_tag("ctx", &[b"id-2", b"pending"], &tag));
        assert!(!cipher.verify_row_tag("other", &[b"id-1", b"pending"], &tag));
        // Parts are length-prefixed: moving a byte between them changes the tag.
        assert!(!cipher.verify_row_tag("ctx", &[b"id-1p", b"ending"], &tag));
        assert!(!cipher.verify_row_tag("ctx", &[b"id-1", b"pending"], &tag[..31]));
        assert!(!cipher.verify_row_tag("ctx", &[b"id-1", b"pending"], &[]));
        let other = VaultCipher::new(StoreKey::from_bytes([0x12; 32]));
        assert!(!other.verify_row_tag("ctx", &[b"id-1", b"pending"], &tag));
        // Not the blind index under another name.
        assert_ne!(hex(&tag), cipher.blind_index("ctx", "id-1"));
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}
