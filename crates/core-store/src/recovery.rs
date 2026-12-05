//! Recovery kit (Issue #10b): a copy of the master key wrapped under a 24-character code.
//!
//! The code is 120 bits from the OS CSPRNG, written as 24 Crockford Base32 symbols in groups of
//! four (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`). The key-encryption key is `Argon2id(code, salt)` with
//! the parameters stored in the kit, and the master key is sealed with `XChaCha20-Poly1305` under
//! it; the header (magic, version, parameters, salt) is the associated data. No custom
//! cryptography: Argon2id (RFC 9106) and the AEAD the column encryption already uses.
//!
//! The kit file holds no secret by itself. With 120 bits of entropy behind Argon2id, guessing the
//! code from a stolen kit is out of reach; the code is shown once and never stored.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use crate::crypto::StoreKey;
use crate::error::{StoreError, StoreResult};

const MAGIC: &[u8; 4] = b"CPRK";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = MAGIC.len() + 1 + 4 * 3 + SALT_LEN;
const KIT_LEN: usize = HEADER_LEN + NONCE_LEN + 32 + 16;

/// Symbols of a code. Crockford Base32: no `I`, `L`, `O` or `U`.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Symbols in a code: 24 × 5 = 120 bits.
pub const RECOVERY_CODE_LEN: usize = 24;

/// Argon2id cost written into new kits: 64 MiB, 3 passes, 1 lane (RFC 9106 §4, second
/// recommended option, with more passes; it runs once per recovery).
pub const KIT_PARAMS: KitParams = KitParams {
    m_cost_kib: 64 * 1024,
    t_cost: 3,
    p_cost: 1,
};
/// The most a kit may ask for when it is opened, so that a planted kit cannot exhaust memory.
const MAX_M_COST_KIB: u32 = 1024 * 1024;
const MAX_T_COST: u32 = 16;
const MAX_P_COST: u32 = 8;

/// Argon2id cost parameters of a kit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KitParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

/// A recovery code: 24 Crockford Base32 symbols, kept in canonical form (upper case, no dashes).
pub struct RecoveryCode(Zeroizing<String>);

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode([REDACTED])")
    }
}

impl RecoveryCode {
    /// A new code from 120 bits of the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; 15]);
        OsRng.fill_bytes(bytes.as_mut());
        let mut code = Zeroizing::new(String::with_capacity(RECOVERY_CODE_LEN));
        // 15 bytes = 120 bits = 24 symbols of 5 bits, most significant first.
        let mut acc: u32 = 0;
        let mut bits = 0;
        for &byte in bytes.iter() {
            acc = (acc << 8) | u32::from(byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                code.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
            }
            acc &= (1 << bits) - 1;
        }
        Self(code)
    }

    /// Reads a code as a person typed it: case, dashes and white space (such as the line break
    /// after it) do not matter, and `I`/`L` read as `1`, `O` as `0` (Crockford's decoding rules).
    pub fn parse(input: &str) -> StoreResult<Self> {
        let mut code = Zeroizing::new(String::with_capacity(RECOVERY_CODE_LEN));
        for c in input.chars() {
            if c.is_whitespace() {
                continue;
            }
            let c = match c.to_ascii_uppercase() {
                '-' => continue,
                'I' | 'L' => '1',
                'O' => '0',
                c if c.is_ascii() && ALPHABET.contains(&(c as u8)) => c,
                _ => {
                    return Err(StoreError::InvalidData(
                        "a recovery code has only the letters and digits it was printed with"
                            .to_owned(),
                    ))
                }
            };
            if code.len() == RECOVERY_CODE_LEN {
                return Err(StoreError::InvalidData(format!(
                    "a recovery code has {RECOVERY_CODE_LEN} characters"
                )));
            }
            code.push(c);
        }
        if code.len() != RECOVERY_CODE_LEN {
            return Err(StoreError::InvalidData(format!(
                "a recovery code has {RECOVERY_CODE_LEN} characters"
            )));
        }
        Ok(Self(code))
    }

    /// `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`, for showing to the user once.
    #[must_use]
    pub fn grouped(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(RECOVERY_CODE_LEN + 5));
        for (i, c) in self.0.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }
}

fn kek(code: &RecoveryCode, salt: &[u8], params: KitParams) -> StoreResult<Zeroizing<[u8; 32]>> {
    let params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| StoreError::Crypto("unusable recovery kit parameters".to_owned()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(code.0.as_bytes(), salt, out.as_mut())
        .map_err(|_| StoreError::Crypto("recovery key derivation failed".to_owned()))?;
    Ok(out)
}

/// Wraps `key` under `code` with [`KIT_PARAMS`]. The result is the content of `recovery_kit.enc`.
pub fn seal_recovery_kit(key: &StoreKey, code: &RecoveryCode) -> StoreResult<Vec<u8>> {
    seal_with_params(key, code, KIT_PARAMS)
}

/// Like [`seal_recovery_kit`] with other Argon2id costs (cheaper ones for tests).
pub fn seal_with_params(
    key: &StoreKey,
    code: &RecoveryCode,
    params: KitParams,
) -> StoreResult<Vec<u8>> {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let mut out = Vec::with_capacity(KIT_LEN);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&params.m_cost_kib.to_be_bytes());
    out.extend_from_slice(&params.t_cost.to_be_bytes());
    out.extend_from_slice(&params.p_cost.to_be_bytes());
    out.extend_from_slice(&salt);
    let kek = kek(code, &salt, params)?;
    let sealed = XChaCha20Poly1305::new(kek.as_ref().into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: key.as_bytes(),
                aad: &out[..HEADER_LEN],
            },
        )
        .map_err(|_| StoreError::Crypto("sealing the recovery kit failed".to_owned()))?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// The master key in a kit. A wrong code and a damaged kit fail alike, without telling which.
pub fn open_recovery_kit(kit: &[u8], code: &RecoveryCode) -> StoreResult<StoreKey> {
    let damaged = || StoreError::Crypto("wrong recovery code, or the kit is damaged".to_owned());
    if kit.len() != KIT_LEN || &kit[..MAGIC.len()] != MAGIC || kit[MAGIC.len()] != VERSION {
        return Err(damaged());
    }
    let word = |at: usize| u32::from_be_bytes([kit[at], kit[at + 1], kit[at + 2], kit[at + 3]]);
    let params = KitParams {
        m_cost_kib: word(5),
        t_cost: word(9),
        p_cost: word(13),
    };
    if params.m_cost_kib > MAX_M_COST_KIB
        || params.t_cost > MAX_T_COST
        || params.p_cost > MAX_P_COST
    {
        return Err(damaged());
    }
    let salt = &kit[17..HEADER_LEN];
    let nonce = &kit[HEADER_LEN..HEADER_LEN + NONCE_LEN];
    let kek = kek(code, salt, params).map_err(|_| damaged())?;
    let plain = XChaCha20Poly1305::new(kek.as_ref().into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &kit[HEADER_LEN + NONCE_LEN..],
                aad: &kit[..HEADER_LEN],
            },
        )
        .map_err(|_| damaged())?;
    let plain = Zeroizing::new(plain);
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(&plain);
    Ok(StoreKey::from_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cheap enough for debug-build tests; the format and checks are the same.
    const TEST_PARAMS: KitParams = KitParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    #[test]
    fn codes_are_24_crockford_symbols_and_parse_forgivingly() {
        let code = RecoveryCode::generate();
        let grouped = code.grouped();
        assert_eq!(grouped.len(), 29);
        let groups: Vec<&str> = grouped.split('-').collect();
        assert_eq!(groups.len(), 6);
        assert!(groups
            .iter()
            .all(|g| g.len() == 4 && g.bytes().all(|b| ALPHABET.contains(&b))));
        assert_ne!(*RecoveryCode::generate().0, *code.0, "random");

        let typed = grouped.to_ascii_lowercase().replace('-', " ") + "\r\n";
        let parsed = RecoveryCode::parse(&typed).expect("parse");
        assert_eq!(*parsed.0, *code.0);
        // Look-alikes read as Crockford says.
        let ones = RecoveryCode::parse("ILOO-0000-0000-0000-0000-0000").expect("look-alikes");
        assert_eq!(&*ones.0, "110000000000000000000000");
        for bad in [
            "",
            "ABCD",
            "0000-0000-0000-0000-0000-000U",
            "0000-0000-0000-0000-0000-00000",
        ] {
            assert!(RecoveryCode::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(format!("{code:?}"), "RecoveryCode([REDACTED])");
    }

    #[test]
    fn a_kit_returns_the_key_for_its_code_only() {
        let key = StoreKey::generate();
        let code = RecoveryCode::generate();
        let kit = seal_with_params(&key, &code, TEST_PARAMS).expect("seal");
        assert_eq!(kit.len(), KIT_LEN);
        assert!(
            !kit.windows(32).any(|w| w == key.as_bytes()),
            "the key is never in the kit in the clear"
        );

        let again = RecoveryCode::parse(&code.grouped()).expect("typed back");
        let opened = open_recovery_kit(&kit, &again).expect("open");
        assert_eq!(opened.as_bytes(), key.as_bytes());

        // Another code, one changed symbol, or any changed byte of the kit: refused.
        let other = RecoveryCode::generate();
        assert!(open_recovery_kit(&kit, &other).is_err());
        let mut near = code.0.to_string();
        let last = near.pop().expect("symbol");
        near.push(if last == '0' { '1' } else { '0' });
        assert!(open_recovery_kit(&kit, &RecoveryCode::parse(&near).expect("near")).is_err());
        for at in [0, 4, 6, 17, HEADER_LEN, KIT_LEN - 1] {
            let mut damaged = kit.clone();
            damaged[at] ^= 1;
            assert!(open_recovery_kit(&damaged, &code).is_err(), "byte {at}");
        }
        assert!(open_recovery_kit(&kit[..KIT_LEN - 1], &code).is_err());
    }

    #[test]
    fn a_planted_kit_cannot_demand_unbounded_work() {
        let key = StoreKey::generate();
        let code = RecoveryCode::generate();
        let mut kit = seal_with_params(&key, &code, TEST_PARAMS).expect("seal");
        kit[5..9].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(open_recovery_kit(&kit, &code).is_err());
    }

    // New kits use the strong parameters; checked when compiling.
    const _: () = assert!(KIT_PARAMS.m_cost_kib >= 64 * 1024 && KIT_PARAMS.t_cost >= 3);
}
