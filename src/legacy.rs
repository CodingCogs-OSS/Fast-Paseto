//! fast-paseto 0.1.0 v4.local compatibility
//!
//! fast-paseto 0.1.0 shipped a v4.local construction that does not follow the
//! PASETO specification: it derived `Ek`, `Ak` and the tag by truncating a
//! 64-byte keyed BLAKE2b output to 32 bytes, and used the first 24 bytes of the
//! token nonce as the XChaCha20 nonce. Tokens from 0.1.0 therefore fail to
//! verify under the specified algorithm, and no other PASETO library can read
//! them.
//!
//! This module keeps that construction so that upgrading does not invalidate
//! tokens and PASERK strings created with 0.1.0:
//!
//! - Token decoding falls back to [`v4_local_decrypt`] only after the
//!   spec-compliant check fails, and the Python layer emits a
//!   `DeprecationWarning` when it does. That fallback is deprecated and is
//!   scheduled for removal in 1.1.0.
//! - PASERK `local-wrap`, `secret-wrap`, `local-pw` and `secret-pw` still use
//!   this construction so their output stays byte-for-byte what 0.1.0
//!   produced.
//!
//! New tokens are never produced with this construction.

use crate::error::PasetoError;
use crate::local_keys::{AUTH_KEY_INFO, ENCRYPTION_KEY_INFO, check_local_key};
use crate::pae::Pae;
use crate::token_generator::TokenGenerator;
use crate::token_verifier::split_local_token;
use blake2::Blake2bMac512;
use blake2::digest::{KeyInit, Mac};
use chacha20::XChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use rand::{RngCore, rngs::OsRng};
use subtle::ConstantTimeEq;

/// Keyed BLAKE2b-512 truncated to its first 32 bytes (the 0.1.0 primitive).
fn truncated_blake2b(key: &[u8], pieces: &[&[u8]]) -> Result<[u8; 32], PasetoError> {
    let mut mac = <Blake2bMac512 as KeyInit>::new_from_slice(key)
        .map_err(|e| PasetoError::CryptoError(format!("BLAKE2b init failed: {}", e)))?;
    for piece in pieces {
        mac.update(piece);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes()[..32]);
    Ok(out)
}

/// Derive the 0.1.0 `(Ek, Ak)` pair for a token nonce.
fn derive(key: &[u8], nonce: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), PasetoError> {
    check_local_key(key)?;
    let ek = truncated_blake2b(key, &[ENCRYPTION_KEY_INFO, nonce])?;
    let ak = truncated_blake2b(key, &[AUTH_KEY_INFO, nonce])?;
    Ok((ek, ak))
}

/// Compute the 0.1.0 tag over `PAE("v4.local.", n, c, f, i)`.
fn tag(
    ak: &[u8; 32],
    nonce: &[u8; 32],
    ciphertext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
) -> Result<[u8; 32], PasetoError> {
    let pre_auth = Pae::encode(&[b"v4.local.", nonce, ciphertext, footer, implicit_assertion]);
    truncated_blake2b(ak, &[&pre_auth])
}

/// XChaCha20 with the 0.1.0 nonce choice (first 24 bytes of the token nonce).
fn apply_keystream(ek: &[u8; 32], nonce: &[u8; 32], data: &mut [u8]) {
    let mut xnonce = [0u8; 24];
    xnonce.copy_from_slice(&nonce[..24]);
    let mut cipher = XChaCha20::new(ek.into(), (&xnonce).into());
    cipher.apply_keystream(data);
}

/// Produce a v4.local token exactly as fast-paseto 0.1.0 did.
///
/// Used only by PASERK wrapping and password protection to keep their output
/// unchanged. Do not use it for tokens.
///
/// # Errors
/// Returns `PasetoError::InvalidKeyLength` if `key` is not 32 bytes.
pub fn v4_local_encrypt(
    key: &[u8],
    payload: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
) -> Result<String, PasetoError> {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    seal(key, payload, footer, implicit_assertion, &nonce)
}

/// Encrypt with a caller-chosen nonce (shared by tests and [`v4_local_encrypt`]).
fn seal(
    key: &[u8],
    payload: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
    nonce: &[u8; 32],
) -> Result<String, PasetoError> {
    let (ek, ak) = derive(key, nonce)?;
    let mut ciphertext = payload.to_vec();
    apply_keystream(&ek, nonce, &mut ciphertext);
    let t = tag(&ak, nonce, &ciphertext, footer, implicit_assertion)?;

    let mut body = Vec::with_capacity(32 + ciphertext.len() + 32);
    body.extend_from_slice(nonce);
    body.extend_from_slice(&ciphertext);
    body.extend_from_slice(&t);
    Ok(TokenGenerator::assemble("v4.local.", &body, footer))
}

/// Verify and decrypt a v4.local token produced by fast-paseto 0.1.0.
///
/// # Errors
/// - `InvalidKeyLength` if `key` is not 32 bytes
/// - `InvalidTokenFormat` if the token is malformed
/// - `FooterMismatch` if `footer` differs from the token footer
/// - `AuthenticationFailed` if the 0.1.0 tag does not match
pub fn v4_local_decrypt(
    token: &str,
    key: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
) -> Result<Vec<u8>, PasetoError> {
    check_local_key(key)?;
    let parts = split_local_token(token, "v4", 32, footer)?;
    let (ek, ak) = derive(key, &parts.nonce)?;
    let expected = tag(
        &ak,
        &parts.nonce,
        &parts.ciphertext,
        &parts.footer,
        implicit_assertion,
    )?;
    if !bool::from(expected.ct_eq(parts.tag.as_slice())) {
        return Err(PasetoError::AuthenticationFailed);
    }
    let mut plaintext = parts.ciphertext;
    apply_keystream(&ek, &parts.nonce, &mut plaintext);
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token_verifier::TokenVerifier;

    /// A token produced by the published fast-paseto 0.1.0 wheel
    /// (see `tests/vectors/fast-paseto-0.1.0-compat.json`).
    fn fixture() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../tests/vectors/fast-paseto-0.1.0-compat.json"
        ))
        .unwrap()
    }

    #[test]
    fn test_decrypts_real_0_1_0_tokens() {
        let fx = fixture();
        let key = hex::decode(fx["key"].as_str().unwrap()).unwrap();
        let payload = fx["payload"].as_str().unwrap().as_bytes();
        let footer = fx["footer"].as_str().unwrap().as_bytes();
        let ia = fx["implicit-assertion"].as_str().unwrap().as_bytes();
        for (name, token) in fx["v4-local"].as_object().unwrap() {
            let f: &[u8] = if name.contains("footer") { footer } else { b"" };
            let i: &[u8] = if name.contains("implicit") { ia } else { b"" };
            let out = v4_local_decrypt(token.as_str().unwrap(), &key, f, i).unwrap();
            assert_eq!(out, payload, "{name}");
        }
    }

    #[test]
    fn test_0_1_0_tokens_fail_spec_check() {
        let fx = fixture();
        let key = hex::decode(fx["key"].as_str().unwrap()).unwrap();
        let token = fx["v4-local"]["plain"].as_str().unwrap();
        let result = TokenVerifier::new(None).v4_local_decrypt(token, &key, None, None);
        assert!(matches!(result, Err(PasetoError::AuthenticationFailed)));
    }

    #[test]
    fn test_seal_is_deterministic_for_fixed_nonce() {
        let key = [5u8; 32];
        let nonce = [6u8; 32];
        let a = seal(&key, b"payload", b"f", b"i", &nonce).unwrap();
        let b = seal(&key, b"payload", b"f", b"i", &nonce).unwrap();
        assert_eq!(a, b);
        assert_eq!(v4_local_decrypt(&a, &key, b"f", b"i").unwrap(), b"payload");
    }

    #[test]
    fn test_legacy_tokens_are_not_spec_tokens() {
        let key = [5u8; 32];
        let token = v4_local_encrypt(&key, b"payload", b"", b"").unwrap();
        let spec = TokenVerifier::new(None).v4_local_decrypt(&token, &key, None, None);
        assert!(matches!(spec, Err(PasetoError::AuthenticationFailed)));
    }

    #[test]
    fn test_spec_tokens_are_not_legacy_tokens() {
        let key = [5u8; 32];
        let token = TokenGenerator::v4_local_encrypt(&key, b"payload", None, None).unwrap();
        assert!(matches!(
            v4_local_decrypt(&token, &key, b"", b""),
            Err(PasetoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn test_wrong_key_and_assertion_fail() {
        let key = [5u8; 32];
        let token = v4_local_encrypt(&key, b"payload", b"", b"ia").unwrap();
        assert!(v4_local_decrypt(&token, &[6u8; 32], b"", b"ia").is_err());
        assert!(v4_local_decrypt(&token, &key, b"", b"other").is_err());
        assert!(matches!(
            v4_local_decrypt(&token, &[0u8; 16], b"", b"ia"),
            Err(PasetoError::InvalidKeyLength { .. })
        ));
    }
}
