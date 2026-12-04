//! Thin wrappers over the primitives, so key and nonce handling lives in one place.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, KeyExport};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::EphemeralSecret;
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

pub(crate) const TAG_LEN: usize = 16;

/// A 256-bit secret, wiped on drop.
pub(crate) type Secret = Zeroizing<[u8; 32]>;

pub(crate) fn random<const N: usize>(rng: &mut (impl CryptoRng + RngCore)) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    rng.fill_bytes(&mut *out);
    out
}

pub(crate) fn extract(salt: &[u8], ikm: &[u8]) -> Secret {
    let (mut prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let out = Zeroizing::new(prk.into());
    prk.as_mut_slice().zeroize();
    out
}

pub(crate) fn expand(prk: &[u8; 32], info: &[&[u8]]) -> Secret {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::from_prk(prk)
        .expect("a 32-byte PRK is valid for SHA-256")
        .expand_multi_info(info, &mut *out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// `nonce` must never repeat under `key`. Handshake keys seal one message each (nonce 0); transport
/// keys use the frame sequence number.
pub(crate) fn seal(key: &[u8; 32], nonce: u64, aad: &[u8], msg: &[u8]) -> Vec<u8> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(&expand_nonce(nonce), Payload { msg, aad })
        .expect("message is far below the ChaCha20-Poly1305 length limit")
}

pub(crate) fn open(key: &[u8; 32], nonce: u64, aad: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(&expand_nonce(nonce), Payload { msg, aad })
        .map_err(|_| Error::AuthenticationFailed)
}

fn expand_nonce(counter: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce.into()
}

/// Running hash over length-prefixed fields, so no two field sequences share an encoding.
pub(crate) struct Transcript(Sha256);

impl Transcript {
    pub(crate) fn new(label: &[u8]) -> Self {
        let mut transcript = Self(Sha256::new());
        transcript.absorb(label);
        transcript
    }

    pub(crate) fn absorb(&mut self, field: &[u8]) {
        self.0.update((field.len() as u64).to_be_bytes());
        self.0.update(field);
    }

    pub(crate) fn hash(&self) -> [u8; 32] {
        self.0.clone().finalize().into()
    }
}

pub(crate) const X25519_LEN: usize = 32;
pub(crate) const KEM_EK_LEN: usize = 1184;
pub(crate) const KEM_CT_LEN: usize = 1088;

pub(crate) type KemSecretKey = ml_kem::DecapsulationKey768;

pub(crate) fn kem_keypair(rng: &mut (impl CryptoRng + RngCore)) -> (KemSecretKey, Vec<u8>) {
    let mut seed = ml_kem::Seed::from(*random::<64>(rng));
    let secret = KemSecretKey::from_seed(seed);
    seed.as_mut_slice().zeroize();
    let public = secret.encapsulation_key().to_bytes().to_vec();
    (secret, public)
}

/// Encapsulates to a peer key after the FIPS 203 encapsulation-key check.
pub(crate) fn kem_encapsulate(
    peer: &[u8],
    rng: &mut (impl CryptoRng + RngCore),
) -> Result<(Vec<u8>, Secret)> {
    let encoded = peer.try_into().map_err(|_| Error::Malformed)?;
    let key = ml_kem::EncapsulationKey768::new(encoded).map_err(|_| Error::Malformed)?;
    // "Deterministic" only in that the 32 random bytes FIPS 203 calls for are drawn here, because
    // ml-kem uses a newer RNG trait than the curve crates.
    let mut m = ml_kem::B32::from(*random::<32>(rng));
    let (ciphertext, mut shared) = key.encapsulate_deterministic(&m);
    m.as_mut_slice().zeroize();
    let out = Zeroizing::new(shared.into());
    shared.as_mut_slice().zeroize();
    Ok((ciphertext.to_vec(), out))
}

/// A wrong ciphertext yields an unrelated secret (implicit rejection); the AEAD then catches it.
pub(crate) fn kem_decapsulate(secret: &KemSecretKey, ciphertext: &[u8]) -> Result<Secret> {
    let encoded = ciphertext.try_into().map_err(|_| Error::Malformed)?;
    let mut shared = secret.decapsulate(encoded);
    let out = Zeroizing::new(shared.into());
    shared.as_mut_slice().zeroize();
    Ok(out)
}

pub(crate) fn x25519(secret: EphemeralSecret, peer: &[u8]) -> Result<Secret> {
    let peer: [u8; X25519_LEN] = peer.try_into().map_err(|_| Error::Malformed)?;
    let shared = secret.diffie_hellman(&peer.into());
    // Reject low-order points, which would fix the output regardless of our key.
    if !shared.was_contributory() {
        return Err(Error::Malformed);
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}
