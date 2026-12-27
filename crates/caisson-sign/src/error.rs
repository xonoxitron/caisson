//! Error types for `caisson-sign` Plane-B airgapped signing, quorum gating, key hygiene,
//! and `.bee` / C7 declassifier packaging.

use caisson_protocol::ProtocolError;
use intentseal_verify::IntentSealError;
use thiserror::Error;

/// Errors returned by Plane-B quorum gating, key hygiene, signing, verification, or packaging.
#[derive(Debug, Error)]
pub enum SignError {
    /// I/O error reading or writing key material or signed artifacts.
    #[error("signer I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// `IntentSeal/v1` cryptographic or policy verification failed.
    #[error("IntentSeal/v1 verification failed: {0}")]
    IntentSeal(#[from] IntentSealError),

    /// Publication gate rejected an insufficiently authoritative, AI-authored, or workstation-local seal.
    #[error("publication quorum policy violation: {0}")]
    QuorumPolicyViolation(String),

    /// Private or public key file violated permissions, symlink, canonicality, or format hygiene.
    #[error("key hygiene violation: {0}")]
    KeyHygiene(String),

    /// `.bee` capsule, C7 declassifier, `proof.lock`, SBOM, or `BuildTrustBundle/v1` packaging error.
    #[error("artifact packaging or verification error: {0}")]
    Packaging(String),

    /// Underlying protocol validation, canonicalization, or signing error.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}
