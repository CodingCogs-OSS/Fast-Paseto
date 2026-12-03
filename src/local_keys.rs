//! Per-token key splitting and tags for v3.local and v4.local
//!
//! Both local versions derive a fresh encryption key, cipher nonce and
//! authentication key from the shared key and the token's random 32-byte
//! nonce, then authenticate `PAE(h, n, c, f, i)` (encrypt-then-MAC). This
//! module implements those two steps exactly as the PASETO specification
//! describes them, so tokens interoperate with every other implementation.
//!
//! - v4.local: keyed BLAKE2b with a 56-byte output (`Ek || n2`), keyed BLAKE2b
//!   with a 32-byte output (`Ak`), and a 32-byte keyed BLAKE2b tag.
//! - v3.local: HKDF-SHA384 with a 48-byte output (`Ek || n2`), HKDF-SHA384 with
//!   a 48-byte output (`Ak`), and an HMAC-SHA384 tag.

use crate::error::PasetoError;
use crate::pae::Pae;
use blake2::Blake2bMac;
use blake2::digest::consts::{U32, U56};
use blake2::digest::{KeyInit, Mac};
use hkdf::Hkdf;
use hmac::Hmac;
use sha2::Sha384;
use std::fmt;

/// Domain separation constant for the encryption key derivation.
pub(crate) const ENCRYPTION_KEY_INFO: &[u8] = b"paseto-encryption-key";
/// Domain separation constant for the authentication key derivation.
pub(crate) const AUTH_KEY_INFO: &[u8] = b"paseto-auth-key-for-aead";

/// Length of the symmetric key accepted by v3.local and v4.local.
pub(crate) const LOCAL_KEY_LEN: usize = 32;

/// Reject any key that is not exactly 32 bytes.
pub(crate) fn check_local_key(key: &[u8]) -> Result<(), PasetoError> {
    if key.len() == LOCAL_KEY_LEN {
        Ok(())
    } else {
        Err(PasetoError::InvalidKeyLength {
            expected: LOCAL_KEY_LEN,
            actual: key.len(),
        })
    }
}

/// Keys derived for one v4.local token.
pub(crate) struct V4LocalKeys {
    /// XChaCha20 key (`Ek`)
    pub ek: [u8; 32],
    /// XChaCha20 nonce (`n2`)
    pub n2: [u8; 24],
    /// BLAKE2b-MAC key (`Ak`)
    pub ak: [u8; 32],
}

impl V4LocalKeys {
    /// Split `key` into `Ek`, `n2` and `Ak` for the token nonce `nonce`.
    pub fn derive(key: &[u8], nonce: &[u8; 32]) -> Result<Self, PasetoError> {
        check_local_key(key)?;

        let mut tmp = [0u8; 56];
        let mut mac = <Blake2bMac<U56> as KeyInit>::new_from_slice(key)
            .map_err(|e| PasetoError::CryptoError(format!("BLAKE2b init failed: {}", e)))?;
        mac.update(ENCRYPTION_KEY_INFO);
        mac.update(nonce);
        tmp.copy_from_slice(&mac.finalize().into_bytes());

        let mut ak = [0u8; 32];
        let mut mac = <Blake2bMac<U32> as KeyInit>::new_from_slice(key)
            .map_err(|e| PasetoError::CryptoError(format!("BLAKE2b init failed: {}", e)))?;
        mac.update(AUTH_KEY_INFO);
        mac.update(nonce);
        ak.copy_from_slice(&mac.finalize().into_bytes());

        let mut ek = [0u8; 32];
        let mut n2 = [0u8; 24];
        ek.copy_from_slice(&tmp[..32]);
        n2.copy_from_slice(&tmp[32..]);
        Ok(Self { ek, n2, ak })
    }

    /// Compute the 32-byte tag over `PAE("v4.local.", n, c, f, i)`.
    pub fn tag(
        &self,
        nonce: &[u8; 32],
        ciphertext: &[u8],
        footer: &[u8],
        implicit_assertion: &[u8],
    ) -> Result<[u8; 32], PasetoError> {
        let pre_auth = Pae::encode(&[b"v4.local.", nonce, ciphertext, footer, implicit_assertion]);
        let mut mac = <Blake2bMac<U32> as KeyInit>::new_from_slice(&self.ak)
            .map_err(|e| PasetoError::CryptoError(format!("BLAKE2b init failed: {}", e)))?;
        mac.update(&pre_auth);
        let mut tag = [0u8; 32];
        tag.copy_from_slice(&mac.finalize().into_bytes());
        Ok(tag)
    }
}

impl fmt::Debug for V4LocalKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("V4LocalKeys { .. }")
    }
}

/// Keys derived for one v3.local token.
pub(crate) struct V3LocalKeys {
    /// AES-256-CTR key (`Ek`)
    pub ek: [u8; 32],
    /// AES-256-CTR initial counter block (`n2`)
    pub n2: [u8; 16],
    /// HMAC-SHA384 key (`Ak`)
    pub ak: [u8; 48],
}

impl V3LocalKeys {
    /// Split `key` into `Ek`, `n2` and `Ak` for the token nonce `nonce`.
    pub fn derive(key: &[u8], nonce: &[u8; 32]) -> Result<Self, PasetoError> {
        check_local_key(key)?;

        let hkdf = Hkdf::<Sha384>::new(None, key);
        let mut tmp = [0u8; 48];
        hkdf.expand_multi_info(&[ENCRYPTION_KEY_INFO, nonce], &mut tmp)
            .map_err(|e| PasetoError::CryptoError(format!("HKDF expand failed: {}", e)))?;
        let mut ak = [0u8; 48];
        hkdf.expand_multi_info(&[AUTH_KEY_INFO, nonce], &mut ak)
            .map_err(|e| PasetoError::CryptoError(format!("HKDF expand failed: {}", e)))?;

        let mut ek = [0u8; 32];
        let mut n2 = [0u8; 16];
        ek.copy_from_slice(&tmp[..32]);
        n2.copy_from_slice(&tmp[32..]);
        Ok(Self { ek, n2, ak })
    }

    /// Compute the 48-byte HMAC-SHA384 tag over `PAE("v3.local.", n, c, f, i)`.
    pub fn tag(
        &self,
        nonce: &[u8; 32],
        ciphertext: &[u8],
        footer: &[u8],
        implicit_assertion: &[u8],
    ) -> Result<[u8; 48], PasetoError> {
        let pre_auth = Pae::encode(&[b"v3.local.", nonce, ciphertext, footer, implicit_assertion]);
        let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(&self.ak)
            .map_err(|e| PasetoError::CryptoError(format!("HMAC init failed: {}", e)))?;
        mac.update(&pre_auth);
        let mut tag = [0u8; 48];
        tag.copy_from_slice(&mac.finalize().into_bytes());
        Ok(tag)
    }
}

impl fmt::Debug for V3LocalKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("V3LocalKeys { .. }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blake2::Blake2bMac512;

    #[test]
    fn test_v4_keys_use_native_output_lengths() {
        // BLAKE2b mixes the output length into its initial state, so a native
        // 32-byte output must differ from a truncated 64-byte output.
        let key = [7u8; 32];
        let nonce = [9u8; 32];
        let keys = V4LocalKeys::derive(&key, &nonce).unwrap();

        let mut mac = <Blake2bMac512 as KeyInit>::new_from_slice(&key).unwrap();
        mac.update(AUTH_KEY_INFO);
        mac.update(&nonce);
        let truncated = mac.finalize().into_bytes();
        assert_ne!(&keys.ak[..], &truncated[..32]);
    }

    #[test]
    fn test_v4_keys_depend_on_nonce() {
        let key = [1u8; 32];
        let a = V4LocalKeys::derive(&key, &[0u8; 32]).unwrap();
        let b = V4LocalKeys::derive(&key, &[1u8; 32]).unwrap();
        assert_ne!(a.ek, b.ek);
        assert_ne!(a.n2, b.n2);
        assert_ne!(a.ak, b.ak);
    }

    #[test]
    fn test_v3_keys_depend_on_nonce() {
        let key = [1u8; 32];
        let a = V3LocalKeys::derive(&key, &[0u8; 32]).unwrap();
        let b = V3LocalKeys::derive(&key, &[1u8; 32]).unwrap();
        assert_ne!(a.ek, b.ek);
        assert_ne!(a.n2, b.n2);
        assert_ne!(a.ak, b.ak);
    }

    #[test]
    fn test_local_keys_reject_wrong_key_length() {
        for len in [0usize, 16, 31, 33, 64] {
            let key = vec![0u8; len];
            assert!(matches!(
                V4LocalKeys::derive(&key, &[0u8; 32]),
                Err(PasetoError::InvalidKeyLength {
                    expected: 32,
                    actual
                }) if actual == len
            ));
            assert!(matches!(
                V3LocalKeys::derive(&key, &[0u8; 32]),
                Err(PasetoError::InvalidKeyLength { .. })
            ));
        }
    }

    #[test]
    fn test_debug_redacts_key_material() {
        let keys = V4LocalKeys::derive(&[3u8; 32], &[0u8; 32]).unwrap();
        assert_eq!(format!("{:?}", keys), "V4LocalKeys { .. }");
        let keys = V3LocalKeys::derive(&[3u8; 32], &[0u8; 32]).unwrap();
        assert_eq!(format!("{:?}", keys), "V3LocalKeys { .. }");
    }
}
