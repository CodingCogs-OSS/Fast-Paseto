//! Version/purpose dispatch shared by the Python-facing encode/decode paths
//!
//! Both the module-level `encode`/`decode` functions and the `Paseto` class
//! route through these helpers, so key-length checks, supported combinations
//! and the deprecated fast-paseto 0.1.0 v4.local fallback live in one place.

use pyo3::exceptions::PyDeprecationWarning;
use pyo3::prelude::*;

use crate::error::PasetoError;
use crate::exceptions::PasetoKeyError;
use crate::legacy;
use crate::token_generator::TokenGenerator;
use crate::token_verifier::TokenVerifier;
use crate::version::{Purpose, Version};

/// Warning emitted when a token only verifies under the 0.1.0 construction.
const LEGACY_V4_LOCAL_WARNING: &std::ffi::CStr = c"This v4.local token was created by \
fast-paseto 0.1.0, whose v4.local format does not follow the PASETO specification. \
Decoding 0.1.0 tokens is deprecated and will be removed in fast-paseto 1.1.0; \
re-issue the token with fast-paseto >= 1.0.0.";

/// Raise `PasetoKeyError` unless `key` has one of the `accepted` lengths.
fn require_key_len(key: &[u8], accepted: &[usize], label: &str) -> PyResult<()> {
    if accepted.contains(&key.len()) {
        return Ok(());
    }
    let expected = accepted
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(" or ");
    Err(PasetoKeyError::new_err(format!(
        "Invalid key length for {}: expected {} bytes, got {}",
        label,
        expected,
        key.len()
    )))
}

/// Create a token for `version`/`purpose` after validating the key length.
///
/// v2 has no implicit assertions; any value passed is ignored for v2 tokens.
pub(crate) fn encode_token(
    version: Version,
    purpose: Purpose,
    key: &[u8],
    payload: &[u8],
    footer: Option<&[u8]>,
    implicit_assertion: Option<&[u8]>,
) -> PyResult<String> {
    let token = match (version, purpose) {
        (Version::V4, Purpose::Local) => {
            require_key_len(key, &[32], "v4.local")?;
            TokenGenerator::v4_local_encrypt(key, payload, footer, implicit_assertion)?
        }
        (Version::V4, Purpose::Public) => {
            require_key_len(key, &[64], "v4.public")?;
            TokenGenerator::v4_public_sign(key, payload, footer, implicit_assertion)?
        }
        (Version::V3, Purpose::Local) => {
            require_key_len(key, &[32], "v3.local")?;
            TokenGenerator::v3_local_encrypt(key, payload, footer, implicit_assertion)?
        }
        (Version::V3, Purpose::Public) => {
            require_key_len(key, &[48], "v3.public")?;
            TokenGenerator::v3_public_sign(key, payload, footer, implicit_assertion)?
        }
        (Version::V2, Purpose::Local) => {
            require_key_len(key, &[32], "v2.local")?;
            TokenGenerator::v2_local_encrypt(key, payload, footer)?
        }
        (Version::V2, Purpose::Public) => {
            require_key_len(key, &[64], "v2.public")?;
            TokenGenerator::v2_public_sign(key, payload, footer)?
        }
    };
    Ok(token)
}

/// Verify a token for `version`/`purpose` and return its payload bytes.
///
/// v4.local tokens that fail the spec-compliant check are retried with the
/// fast-paseto 0.1.0 construction; on success a `DeprecationWarning` is issued.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_token(
    py: Python<'_>,
    verifier: &TokenVerifier,
    version: Version,
    purpose: Purpose,
    key: &[u8],
    token: &str,
    footer: Option<&[u8]>,
    implicit_assertion: Option<&[u8]>,
) -> PyResult<Vec<u8>> {
    let payload = match (version, purpose) {
        (Version::V4, Purpose::Local) => {
            require_key_len(key, &[32], "v4.local")?;
            decode_v4_local(py, verifier, key, token, footer, implicit_assertion)?
        }
        (Version::V4, Purpose::Public) => {
            require_key_len(key, &[32], "v4.public")?;
            verifier.v4_public_verify(token, key, footer, implicit_assertion)?
        }
        (Version::V3, Purpose::Local) => {
            require_key_len(key, &[32], "v3.local")?;
            verifier.v3_local_decrypt(token, key, footer, implicit_assertion)?
        }
        (Version::V3, Purpose::Public) => {
            require_key_len(key, &[49, 97], "v3.public")?;
            verifier.v3_public_verify(token, key, footer, implicit_assertion)?
        }
        (Version::V2, Purpose::Local) => {
            require_key_len(key, &[32], "v2.local")?;
            verifier.v2_local_decrypt(token, key, footer)?
        }
        (Version::V2, Purpose::Public) => {
            require_key_len(key, &[32], "v2.public")?;
            verifier.v2_public_verify(token, key, footer)?
        }
    };
    Ok(payload)
}

/// Spec-compliant v4.local decryption with the deprecated 0.1.0 fallback.
fn decode_v4_local(
    py: Python<'_>,
    verifier: &TokenVerifier,
    key: &[u8],
    token: &str,
    footer: Option<&[u8]>,
    implicit_assertion: Option<&[u8]>,
) -> PyResult<Vec<u8>> {
    match verifier.v4_local_decrypt(token, key, footer, implicit_assertion) {
        Err(PasetoError::AuthenticationFailed) => {
            let payload = legacy::v4_local_decrypt(
                token,
                key,
                footer.unwrap_or_default(),
                implicit_assertion.unwrap_or_default(),
            )
            .map_err(|_| PasetoError::AuthenticationFailed)?;
            let category = py.get_type::<PyDeprecationWarning>();
            PyErr::warn(py, category.as_any(), LEGACY_V4_LOCAL_WARNING, 1)?;
            Ok(payload)
        }
        result => Ok(result?),
    }
}
