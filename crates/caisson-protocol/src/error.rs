//! Error types for `caisson-protocol`.

use intentseal_verify::JcsError;
use thiserror::Error;

/// Canonical error type returned by `caisson-protocol` validation, signing, and serialization APIs.
#[derive(Debug, Error)]
pub enum ProtocolError {
    /// RFC 8785 JCS canonicalization error.
    #[error("RFC 8785 JCS canonicalization failed: {0}")]
    Jcs(#[from] JcsError),

    /// JSON serialization or deserialization error.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    /// Base64 decoding error.
    #[error("invalid Base64 encoding: {0}")]
    InvalidBase64(String),

    /// Schema identifier mismatch.
    #[error("schema mismatch: expected `{expected}`, got `{actual}`")]
    SchemaMismatch {
        /// Expected canonical schema URI or identifier.
        expected: &'static str,
        /// Actual schema found in input.
        actual: String,
    },

    /// DSSE `payloadType` mismatch.
    #[error("invalid DSSE payloadType: expected `{expected}`, got `{actual}`")]
    InvalidPayloadType {
        /// Expected MIME payloadType.
        expected: &'static str,
        /// Actual MIME payloadType.
        actual: String,
    },

    /// Prefixed digest (`blake3:...` or `sha256:...`) failed format validation.
    #[error("invalid digest format for `{field}`: `{value}`")]
    InvalidDigestFormat {
        /// Field name containing the malformed digest.
        field: &'static str,
        /// Malformed digest string.
        value: String,
    },

    /// Malformed Ed25519 signature encoding.
    #[error("malformed Ed25519 signature: {0}")]
    MalformedSignature(String),

    /// Strict Ed25519 cryptographic signature verification failed.
    #[error("Ed25519 strict signature verification failed")]
    SignatureVerificationFailed,

    /// DSSE envelope contained no signatures.
    #[error("DSSE envelope contains zero signatures")]
    EmptySignatures,

    /// No trusted key matched any DSSE signature.
    #[error("no trusted key matched any DSSE signature")]
    NoTrustedSignature,

    /// DSSE keyid did not match BLAKE3 of the resolved public key.
    #[error("DSSE keyid mismatch: declared `{declared}`, derived `{derived}`")]
    KeyIdMismatch {
        /// Declared keyid on envelope.
        declared: String,
        /// Derived keyid from resolved public key.
        derived: String,
    },

    /// Post-disclosure `.bee` manifest or archive violated a mandatory architectural guardrail.
    #[error(".bee policy violation: {0}")]
    BeePolicyViolation(String),

    /// Invalid `.bee` tar archive structure or size limit violation.
    #[error("invalid .bee archive: {0}")]
    InvalidBeeArchive(String),

    /// Invalid CAISSON guard spec, facts report, proof receipt, or declassifier manifest.
    #[error("invalid CAISSON artifact contract: {0}")]
    InvalidContract(String),

    /// Forbidden AI-authored security specification encountered (`NO_AI_AUTHORED_SPECS`).
    #[error("forbidden AI-authored spec on target `{target_id}` (NO_AI_AUTHORED_SPECS)")]
    ForbiddenAiAuthoredSpec {
        /// Target identifier that attempted to use an AI-authored spec.
        target_id: String,
    },

    /// Invalid `proof.lock` entry.
    #[error("invalid proof.lock entry `{target_id}`: {reason}")]
    InvalidProofLockEntry {
        /// Target identifier.
        target_id: String,
        /// Validation failure description.
        reason: &'static str,
    },

    /// Invalid hex-encoded field.
    #[error("invalid lowercase hex field `{field}` (expected {expected_len} chars): `{actual}`")]
    InvalidHexField {
        /// Field name.
        field: &'static str,
        /// Required hex character length.
        expected_len: usize,
        /// Actual value.
        actual: String,
    },

    /// Invalid `ObservedEdge` telemetry record.
    #[error("invalid ObservedEdge record: {0}")]
    InvalidObservedEdge(&'static str),
}
