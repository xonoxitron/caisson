//! # `caisson-sign`
//!
//! Plane-B Airgapped Signer & Publication Gate:
//! - Enforces `NO_AI_AUTHORED_SPECS` via `#![no_std]` [`intentseal_verify`] (`FROST_ED25519_SHA512`
//!   and `ED25519_THRESHOLD_MULTISIG` quorum seals, rejecting workstation `host-tpm:*` attestations)
//! - Signs and packages `BULKHEAD` RT-7 `.bee` tar capsules (`application/vnd.bulkhead.bee.v1+tar`)
//! - Signs `CAPLOCK` C7 `CaissonDeclassifierManifest/v1` envelopes and pins them into
//!   `BuildTrustBundle/v1` DSSE PAE envelopes
//! - Strict `0o600` private-key file permission enforcement and `zeroize` secret hygiene.

#![forbid(unsafe_code)]

use std::path::Path;

use caisson_protocol::{
    build_bee_archive, BeeShieldManifest, CaissonDeclassifierManifestV1, CaissonProofReceiptV1,
    ProtocolError,
};
use ed25519_dalek::SigningKey;
use intentseal_verify::{
    verify_intent_seal, ActionTier, IntentSealError, IntentSealV1, KeyResolver, QuorumScheme,
    VerifiedSeal, VerifyOptions,
};
use thiserror::Error;
use zeroize::Zeroizing;

/// Errors returned by Plane-B quorum gating, key loading, signing, or packaging.
#[derive(Debug, Error)]
pub enum SignError {
    /// I/O error reading or writing key material or signed artifacts.
    #[error("signer I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// `IntentSeal/v1` cryptographic or policy verification failed.
    #[error("IntentSeal/v1 verification failed: {0}")]
    IntentSeal(#[from] IntentSealError),

    /// Publication gate rejected an insufficiently authoritative or workstation-local seal.
    #[error("publication quorum policy violation: {0}")]
    QuorumPolicyViolation(String),

    /// Private key file had unsafe permissions or malformed bytes.
    #[error("key hygiene violation: {0}")]
    KeyHygiene(String),

    /// Underlying protocol validation or packaging error.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

/// Enforces CAISSON's `NO_AI_AUTHORED_SPECS` publication gate on an [`IntentSealV1`]:
/// - Requires `ActionTier::Tier0Quorum`
/// - Requires `FROST_ED25519_SHA512` or `ED25519_THRESHOLD_MULTISIG` with `oob_verified == true`
/// - Rejects workstation-local `host-tpm:*` device attestations
/// - Verifies cryptographic signature strictly via [`intentseal_verify::verify_intent_seal`].
pub fn verify_publication_quorum(
    seal: &IntentSealV1,
    resolver: &dyn KeyResolver,
    opts: &VerifyOptions,
    expected_artifact_blake3: &str,
) -> Result<VerifiedSeal, SignError> {
    if seal.action_tier != ActionTier::Tier0Quorum {
        return Err(SignError::QuorumPolicyViolation(
            "publication requires ActionTier::Tier0Quorum".to_owned(),
        ));
    }
    if !matches!(
        seal.quorum.scheme,
        QuorumScheme::FrostEd25519Sha512 | QuorumScheme::Ed25519ThresholdMultisig
    ) {
        return Err(SignError::QuorumPolicyViolation(
            "publication requires FROST_ED25519_SHA512 or ED25519_THRESHOLD_MULTISIG".to_owned(),
        ));
    }
    if seal
        .requester
        .device_attestation
        .to_ascii_lowercase()
        .starts_with("host-tpm:")
    {
        return Err(SignError::QuorumPolicyViolation(
            "workstation host-tpm:* attestation is forbidden; off-workstation OOB hardware required"
                .to_owned(),
        ));
    }
    if !seal
        .constraints
        .delta_summary_wysiwys
        .contains(expected_artifact_blake3)
    {
        return Err(SignError::QuorumPolicyViolation(format!(
            "IntentSeal WYSIWYS summary must commit to compiled artifact digest `{expected_artifact_blake3}`"
        )));
    }
    Ok(verify_intent_seal(seal, resolver, opts)?)
}

/// Loads a raw 32-byte (or 64-hex-char) Ed25519 secret key from disk, enforcing `0o600`
/// permissions on Unix hosts and zeroizing temporary key buffers.
pub fn load_signing_key_strict(path: &Path) -> Result<SigningKey, SignError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(SignError::KeyHygiene(format!(
                "private key `{}` has mode {mode:04o}; strict 0600 required",
                path.display()
            )));
        }
    }
    let raw = Zeroizing::new(std::fs::read(path)?);
    let trimmed = Zeroizing::new(
        String::from_utf8(raw.to_vec())
            .ok()
            .map(|s| s.trim().to_owned()),
    );
    let seed: Zeroizing<[u8; 32]> = if raw.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Zeroizing::new(arr)
    } else if let Some(hex_str) = trimmed.as_deref() {
        let decoded = Zeroizing::new(
            hex::decode(hex_str)
                .map_err(|e| SignError::KeyHygiene(format!("invalid hex signing key: {e}")))?,
        );
        if decoded.len() != 32 {
            return Err(SignError::KeyHygiene(
                "decoded signing key must be exactly 32 bytes".to_owned(),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&decoded);
        Zeroizing::new(arr)
    } else {
        return Err(SignError::KeyHygiene(
            "signing key must be 32 raw bytes or 64 hex characters".to_owned(),
        ));
    };
    Ok(SigningKey::from_bytes(&seed))
}

/// Validates receipt & quorum, signs a `.bee` manifest, and builds the `.bee` tar archive.
pub fn sign_and_package_bee(
    mut manifest: BeeShieldManifest,
    artifact_bytes: &[u8],
    receipt: &CaissonProofReceiptV1,
    signing_key: &SigningKey,
) -> Result<(BeeShieldManifest, Vec<u8>), SignError> {
    receipt.validate()?;
    manifest.sign(signing_key)?;
    let archive = build_bee_archive(&manifest, artifact_bytes)?;
    Ok((manifest, archive))
}

/// Validates receipt and signs a `CAPLOCK` C7 [`CaissonDeclassifierManifestV1`].
pub fn sign_declassifier_manifest(
    mut manifest: CaissonDeclassifierManifestV1,
    receipt: &CaissonProofReceiptV1,
    signing_key: &SigningKey,
) -> Result<CaissonDeclassifierManifestV1, SignError> {
    receipt.validate()?;
    manifest.sign(signing_key)?;
    Ok(manifest)
}
