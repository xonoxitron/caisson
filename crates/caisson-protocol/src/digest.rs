//! Canonical BLAKE3/SHA-256 digest helpers and domain-separated Ed25519 `verify_strict`
//! JCS signing and verification primitives.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use intentseal_verify::{canonicalize_jcs, canonicalize_jcs_without_keys};
use serde::Serialize;
use sha2::{Digest as _, Sha256};

use crate::error::ProtocolError;

/// Canonical prefix for BLAKE3 digest strings (`"blake3:<64-lowercase-hex>"`).
pub const BLAKE3_PREFIX: &str = "blake3:";

/// Canonical prefix for SHA-256 digest strings (`"sha256:<64-lowercase-hex>"`).
pub const SHA256_PREFIX: &str = "sha256:";

/// Canonical wire prefix for Ed25519 detached signatures (`"ed25519:base64url:<86-char>"`).
pub const ED25519_SIG_PREFIX: &str = "ed25519:base64url:";

/// Computes `"blake3:<64-lowercase-hex>"` over raw bytes.
#[must_use]
pub fn blake3_digest(bytes: &[u8]) -> String {
    let hash = blake3::hash(bytes);
    format!("{BLAKE3_PREFIX}{}", hex::encode(hash.as_bytes()))
}

/// Computes `"sha256:<64-lowercase-hex>"` over raw bytes.
#[must_use]
pub fn sha256_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{SHA256_PREFIX}{}", hex::encode(hasher.finalize()))
}

/// Computes `"blake3:<64-lowercase-hex>"` over the RFC 8785 JCS representation of `value`.
pub fn jcs_blake3_digest<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    let jcs = canonicalize_jcs(value)?;
    Ok(blake3_digest(jcs.as_bytes()))
}

/// Returns `true` iff `s` consists strictly of `expected_len` lowercase ASCII hex characters.
#[must_use]
pub fn is_valid_lowercase_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Returns `true` iff `s` equals `<prefix><64-lowercase-hex>`.
#[must_use]
pub fn is_valid_prefixed_digest(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|hex_part| is_valid_lowercase_hex(hex_part, 64))
}

/// Returns `true` iff `s` is a canonical `"blake3:<64-lowercase-hex>"` digest string.
#[must_use]
pub fn is_valid_blake3_digest(s: &str) -> bool {
    is_valid_prefixed_digest(s, BLAKE3_PREFIX)
}

/// Encodes a 64-byte Ed25519 signature into `"ed25519:base64url:<86-char-unpadded>"`.
#[must_use]
pub fn encode_ed25519_sig_str(sig: &Signature) -> String {
    format!(
        "{ED25519_SIG_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    )
}

/// Strictly decodes `"ed25519:base64url:<86-char-unpadded>"` into a 64-byte [`Signature`].
pub fn decode_ed25519_sig_str(sig_str: &str) -> Result<Signature, ProtocolError> {
    let b64 = sig_str.strip_prefix(ED25519_SIG_PREFIX).ok_or_else(|| {
        ProtocolError::MalformedSignature(format!("missing required `{ED25519_SIG_PREFIX}` prefix"))
    })?;
    if b64.len() != 86 || b64.contains('=') || b64.contains('+') || b64.contains('/') {
        return Err(ProtocolError::MalformedSignature(
            "expected exact 86-char unpadded Base64URL Ed25519 signature".to_owned(),
        ));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| ProtocolError::MalformedSignature(e.to_string()))?;
    let bytes: [u8; 64] = raw.try_into().map_err(|_| {
        ProtocolError::MalformedSignature("decoded signature is not 64 bytes".to_owned())
    })?;
    Ok(Signature::from_bytes(&bytes))
}

/// Builds `domain_sep || JCS(value without excluded_keys)` and signs it with Ed25519.
pub fn sign_domain_jcs<T: Serialize>(
    domain_sep: &[u8],
    value: &T,
    excluded_keys: &[&str],
    signing_key: &SigningKey,
) -> Result<String, ProtocolError> {
    let jcs = canonicalize_jcs_without_keys(value, excluded_keys)?;
    let mut payload = Vec::with_capacity(domain_sep.len() + jcs.len());
    payload.extend_from_slice(domain_sep);
    payload.extend_from_slice(jcs.as_bytes());
    let sig = signing_key.sign(&payload);
    Ok(encode_ed25519_sig_str(&sig))
}

/// Verifies `"ed25519:base64url:<86-char>"` over `domain_sep || JCS(value without excluded_keys)`
/// using `ed25519_dalek::VerifyingKey::verify_strict`.
pub fn verify_domain_jcs<T: Serialize>(
    domain_sep: &[u8],
    value: &T,
    excluded_keys: &[&str],
    sig_str: &str,
    verifying_key: &VerifyingKey,
) -> Result<(), ProtocolError> {
    let sig = decode_ed25519_sig_str(sig_str)?;
    let jcs = canonicalize_jcs_without_keys(value, excluded_keys)?;
    let mut payload = Vec::with_capacity(domain_sep.len() + jcs.len());
    payload.extend_from_slice(domain_sep);
    payload.extend_from_slice(jcs.as_bytes());
    verifying_key
        .verify_strict(&payload, &sig)
        .map_err(|_| ProtocolError::SignatureVerificationFailed)
}
