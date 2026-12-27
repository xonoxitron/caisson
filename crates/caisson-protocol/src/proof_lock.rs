//! Canonical `ironforge.proof.lock/v1` emitter & validator enforcing `NO_AI_AUTHORED_SPECS`.

use ed25519_dalek::{SigningKey, VerifyingKey};
use intentseal_verify::{canonicalize_jcs, canonicalize_jcs_without_keys};
use serde::{Deserialize, Serialize};

use crate::bundle::{compute_keyid, ProofLockRef};
use crate::digest::{
    blake3_digest, is_valid_prefixed_digest, sign_domain_jcs, verify_domain_jcs, BLAKE3_PREFIX,
};
use crate::error::ProtocolError;

/// Canonical schema identifier for `proof.lock`.
pub const PROOF_LOCK_SCHEMA_V1: &str = "ironforge.proof.lock/v1";

/// Canonical schema identifier for detached `IRONFORGE` Gate 3 formal verification certificates.
pub const FORMAL_CERT_SCHEMA_V1: &str = "ironforge.formal-cert/v1";

/// Domain separator for signing `ironforge.proof.lock/v1`.
pub const PROOF_LOCK_SIGNING_DOMAIN_SEP: &[u8] = b"ironforge-prooflock/v1\0";

/// Domain separator for signing `ironforge.formal-cert/v1`.
pub const FORMAL_CERT_SIGNING_DOMAIN_SEP: &[u8] = b"ironforge-proof-cert/v1\0";

/// Canonical `IRONFORGE v0.4.0` formal certificate format identifier emitted by CAISSON.
pub const CAISSON_DUAL_LINEAGE_CERT_FORMAT: &str = "caisson-dual-lineage-v1";

/// Immutable spec authority policy enforced across `IRONFORGE` and `CAISSON`.
pub const SPEC_AUTHORITY_POLICY_NO_AI: &str = "NO_AI_AUTHORED_SPECS";

/// Detached `ironforge.formal-cert/v1` offline certificate emitted by CAISSON (`caisson-dual-lineage-v1`)
/// and accepted natively by `IRONFORGE v0.4.0` Gate 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalCertificateV1 {
    /// Must equal [`FORMAL_CERT_SCHEMA_V1`] (`"ironforge.formal-cert/v1"`).
    pub schema: String,
    /// Stable target symbol or guard identifier.
    pub target_id: String,
    /// `"blake3:<64-hex>"` digest of the verified target AST/IR.
    pub target_ast_digest: String,
    /// Must be `Tier2OptionalPluginAutoverus` or `Tier3OptionalPluginLean4`.
    pub tier: ProofTier,
    /// Canonical offline certificate format (`"caisson-dual-lineage-v1"`).
    pub certificate_format: String,
    /// `"blake3:<64-hex>"` hash of the canonical `CaissonProofReceiptV1`.
    pub proof_hash: String,
    /// Offline verifier name (`"caisson-verify"`).
    pub verifier_name: String,
    /// `"blake3:<64-hex>"` digest pinning the verifier version/configuration.
    pub verifier_version_digest: String,
    /// Externally anchored specification origin (`AiAuthored` forbidden).
    pub spec_origin: SpecOrigin,
    /// Whether runtime precondition shims were emitted.
    pub precondition_shims_emitted: bool,
    /// Offline certificate verification latency in milliseconds.
    pub offline_check_ms: u64,
    /// Optional verifier Ed25519 key ID (`"blake3:<64-hex>"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_key_id: Option<String>,
    /// Optional detached Ed25519 signature over `b"ironforge-proof-cert/v1\0" || JCS(without "sig")`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

impl FormalCertificateV1 {
    /// Computes deterministic `"blake3:<64-hex>"` digest excluding `"sig"`.
    pub fn compute_certificate_digest(&self) -> Result<String, ProtocolError> {
        let jcs = canonicalize_jcs_without_keys(self, &["sig"])?;
        Ok(blake3_digest(jcs.as_bytes()))
    }

    /// Signs this certificate with `signing_key`, setting `verifier_key_id` and `sig`.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<String, ProtocolError> {
        self.verifier_key_id = Some(compute_keyid(&signing_key.verifying_key()));
        let sig = sign_domain_jcs(FORMAL_CERT_SIGNING_DOMAIN_SEP, self, &["sig"], signing_key)?;
        self.sig = Some(sig.clone());
        Ok(sig)
    }

    /// Strictly verifies the detached Ed25519 signature on this certificate.
    pub fn verify_signature(&self, verifying_key: &VerifyingKey) -> Result<(), ProtocolError> {
        let sig = self.sig.as_deref().ok_or_else(|| {
            ProtocolError::MalformedSignature("FormalCertificateV1 missing sig".to_owned())
        })?;
        verify_domain_jcs(
            FORMAL_CERT_SIGNING_DOMAIN_SEP,
            self,
            &["sig"],
            sig,
            verifying_key,
        )
    }
}

/// Verification tier recorded for a `proof.lock` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofTier {
    /// Tier-1 zero-LLM behavioral barrier probes and 60–200× Mutant-PoC differential oracle.
    #[serde(rename = "TIER1_BEHAVIORAL_AND_MUTANT_POC")]
    Tier1BehavioralAndMutantPoc,
    /// Tier-2 bounded model checking / dual-lineage Wasm offline certificate.
    #[serde(rename = "TIER2_OPTIONAL_PLUGIN_AUTOVERUS")]
    Tier2OptionalPluginAutoverus,
    /// Tier-3 offline proof kernel certificate.
    #[serde(rename = "TIER3_OPTIONAL_PLUGIN_LEAN4")]
    Tier3OptionalPluginLean4,
}

/// Trust root class of an acceptance specification evaluated by the Spec Authority Gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpecOriginKind {
    /// Human-authored security spec signed out-of-band via `IntentSeal/v1`.
    #[serde(rename = "INTENTSEAL_HUMAN_SPEC")]
    IntentSealHumanSpec,
    /// Signed open CTI Property Pack.
    #[serde(rename = "SIGNED_CTI_PROPERTY_PACK")]
    SignedCtiPropertyPack,
    /// Deterministic reference oracle (e.g., dual-lineage Wasm reference oracle).
    #[serde(rename = "VERT_WASM_REFERENCE_ORACLE")]
    VertWasmReferenceOracle,
    /// Explicitly forbidden AI-authored acceptance spec (always rejected).
    #[serde(rename = "AI_AUTHORED")]
    AiAuthored,
}

/// Provenance root of the externally anchored security specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecOrigin {
    /// Specification trust-root category (`AiAuthored` is unconditionally rejected).
    pub kind: SpecOriginKind,
    /// `"blake3:<64-hex>"` digest of the canonical specification artifact.
    pub spec_digest: String,
    /// Optional Rekor transparency log UUID for `IntentSeal/v1`-signed human specs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intentseal_rekor_uuid: Option<String>,
}

/// Outcome of the Spec-Mutant Vacuity & Magic-Literal symbolic audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MagicLiteralAuditStatus {
    /// No collusive magic literals or decoy branches detected.
    #[serde(rename = "CLEAN")]
    Clean,
    /// Suspicious magic literal or overfitted decoy predicate detected.
    #[serde(rename = "SUSPICIOUS_MAGIC_LITERAL")]
    SuspiciousMagicLiteral,
    /// Audit failed outright.
    #[serde(rename = "FAILED")]
    Failed,
}

/// Single target verification entry inside [`ProofLockV1`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProofLockEntry {
    /// Stable symbol or barrier target identifier.
    pub target_id: String,
    /// `"blake3:<64-hex>"` digest of the verified target AST/IR.
    pub target_ast_digest: String,
    /// Proof verification tier.
    pub tier: ProofTier,
    /// Externally anchored specification origin.
    pub spec_origin: SpecOrigin,
    /// Spec-mutant vacuity kill summary (e.g., `"8/8 (100.0%)"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vacuity_kill_ratio: Option<String>,
    /// Magic-literal collusive spec audit status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub magic_literal_audit: Option<MagicLiteralAuditStatus>,
    /// Total number of adversarial PoV mutations executed (`60..=200`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutant_poc_runs: Option<u32>,
    /// Number of mutant exploits that bypassed the guard (must be `0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutant_bypass_count: Option<u32>,
    /// Benign traffic differential divergence ratio (must be `0.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub benign_differential_divergence: Option<f64>,
    /// Optional compact offline certificate format (e.g., `"caisson-dual-lineage-v1"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_format: Option<String>,
    /// Optional `"blake3:<64-hex>"` digest of the offline proof receipt/certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_digest: Option<String>,
    /// Whether runtime precondition shims were emitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precondition_shims_emitted: Option<bool>,
    /// Offline check latency in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offline_check_ms: Option<u64>,
}

/// Complete `ironforge.proof.lock/v1` adversarial proof manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProofLockV1 {
    /// Must equal [`PROOF_LOCK_SCHEMA_V1`].
    pub schema: String,
    /// Git commit SHA or spec revision whose targets are bound in `entries`.
    pub commit_sha: String,
    /// Must equal [`SPEC_AUTHORITY_POLICY_NO_AI`].
    pub spec_authority_policy: String,
    /// Verified target proof entries.
    pub entries: Vec<ProofLockEntry>,
}

impl ProofLockV1 {
    /// Serializes this `proof.lock` manifest into canonical RFC 8785 JCS JSON.
    pub fn to_canonical_jcs(&self) -> Result<String, ProtocolError> {
        Ok(canonicalize_jcs(self)?)
    }

    /// Computes `"blake3:<64-hex>"` over the canonical RFC 8785 JCS representation.
    pub fn compute_digest(&self) -> Result<String, ProtocolError> {
        Ok(blake3_digest(self.to_canonical_jcs()?.as_bytes()))
    }

    /// Validates all Spec Authority Gate and Tier-1/Tier-2/Tier-3 invariants.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema != PROOF_LOCK_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: PROOF_LOCK_SCHEMA_V1,
                actual: self.schema.clone(),
            });
        }
        if self.spec_authority_policy != SPEC_AUTHORITY_POLICY_NO_AI {
            return Err(ProtocolError::SchemaMismatch {
                expected: SPEC_AUTHORITY_POLICY_NO_AI,
                actual: self.spec_authority_policy.clone(),
            });
        }
        if self.commit_sha.trim().is_empty() {
            return Err(ProtocolError::InvalidProofLockEntry {
                target_id: "<manifest>".to_owned(),
                reason: "commit_sha must not be empty",
            });
        }
        for entry in &self.entries {
            if entry.target_id.trim().is_empty() {
                return Err(ProtocolError::InvalidProofLockEntry {
                    target_id: entry.target_id.clone(),
                    reason: "target_id must not be empty",
                });
            }
            if entry.spec_origin.kind == SpecOriginKind::AiAuthored {
                return Err(ProtocolError::ForbiddenAiAuthoredSpec {
                    target_id: entry.target_id.clone(),
                });
            }
            if !is_valid_prefixed_digest(&entry.target_ast_digest, BLAKE3_PREFIX) {
                return Err(ProtocolError::InvalidDigestFormat {
                    field: "entries[].target_ast_digest",
                    value: entry.target_ast_digest.clone(),
                });
            }
            if !is_valid_prefixed_digest(&entry.spec_origin.spec_digest, BLAKE3_PREFIX) {
                return Err(ProtocolError::InvalidDigestFormat {
                    field: "entries[].spec_origin.spec_digest",
                    value: entry.spec_origin.spec_digest.clone(),
                });
            }
            match entry.tier {
                ProofTier::Tier1BehavioralAndMutantPoc => {
                    if entry.magic_literal_audit != Some(MagicLiteralAuditStatus::Clean) {
                        return Err(ProtocolError::InvalidProofLockEntry {
                            target_id: entry.target_id.clone(),
                            reason: "Tier-1 entry requires magic_literal_audit == CLEAN",
                        });
                    }
                    if entry.mutant_bypass_count != Some(0) {
                        return Err(ProtocolError::InvalidProofLockEntry {
                            target_id: entry.target_id.clone(),
                            reason: "Tier-1 entry requires mutant_bypass_count == 0",
                        });
                    }
                    if entry.mutant_poc_runs.unwrap_or(0) == 0 {
                        return Err(ProtocolError::InvalidProofLockEntry {
                            target_id: entry.target_id.clone(),
                            reason: "Tier-1 entry requires mutant_poc_runs >= 1",
                        });
                    }
                    let div = entry.benign_differential_divergence.unwrap_or(f64::NAN);
                    if !div.is_finite() || div != 0.0 {
                        return Err(ProtocolError::InvalidProofLockEntry {
                            target_id: entry.target_id.clone(),
                            reason: "Tier-1 entry requires benign_differential_divergence == 0.0",
                        });
                    }
                }
                ProofTier::Tier2OptionalPluginAutoverus | ProofTier::Tier3OptionalPluginLean4 => {
                    if entry.certificate_format.as_deref().unwrap_or("").is_empty() {
                        return Err(ProtocolError::InvalidProofLockEntry {
                            target_id: entry.target_id.clone(),
                            reason: "Tier-2/3 entry requires non-empty certificate_format",
                        });
                    }
                    let cert_digest = entry.certificate_digest.as_deref().unwrap_or("");
                    if !is_valid_prefixed_digest(cert_digest, BLAKE3_PREFIX) {
                        return Err(ProtocolError::InvalidDigestFormat {
                            field: "entries[].certificate_digest",
                            value: cert_digest.to_owned(),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Validates this `proof.lock` document and produces a [`ProofLockRef`].
    pub fn to_proof_lock_ref(&self) -> Result<ProofLockRef, ProtocolError> {
        let digest = self.compute_digest()?;
        let verified = self.validate().is_ok() && !self.entries.is_empty();
        Ok(ProofLockRef { digest, verified })
    }
}
