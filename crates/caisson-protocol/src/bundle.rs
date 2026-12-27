//! Protocol #2: `BuildTrustBundle/v1` (`in-toto` Statement v1 + DSSE v1.0 Envelope)
//! wire-compatible with `IRONFORGE`, `CAPLOCK`, and `BULKHEAD`.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use intentseal_verify::canonicalize_jcs;
use serde::{Deserialize, Serialize};

use crate::digest::{blake3_digest, is_valid_prefixed_digest, BLAKE3_PREFIX};
use crate::error::ProtocolError;

/// Canonical `in-toto` Statement v1 `_type` URI.
pub const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";

/// Canonical `in-toto` `predicateType` URI for `BuildTrustBundle/v1`.
pub const BUILD_TRUST_BUNDLE_PREDICATE_V1: &str = "https://ironforge.dev/BuildTrustBundle/v1";

/// Canonical DSSE v1.0 `payloadType` for `in-toto` statements.
pub const DSSE_IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// NUL-terminated domain separator used to derive deterministic `CAPLOCK` `agent_checksum`.
pub const AGENT_CHECKSUM_DOMAIN_SEP: &[u8] = b"caplock.checksum.v1\0";

/// Top-level `in-toto` Statement v1 envelope for `BuildTrustBundle/v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTrustBundleStatement {
    /// Statement schema URI (must equal [`IN_TOTO_STATEMENT_V1`]).
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Predicate type URI (must equal [`BUILD_TRUST_BUNDLE_PREDICATE_V1`]).
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// Attested release artifacts.
    pub subject: Vec<Subject>,
    /// Unified Cognitive-SLSA, `CAPLOCK`, `BULKHEAD`, `proof.lock`, and EU CRA 2027 predicate.
    pub predicate: BuildTrustBundlePredicate,
}

/// `in-toto` subject artifact descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// Artifact name or OCI URI.
    pub name: String,
    /// Map of hash algorithm (`"sha256"`, `"blake3"`, etc.) to lowercase hex digest.
    pub digest: BTreeMap<String, String>,
}

/// Structured predicate payload carried inside [`BuildTrustBundleStatement`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildTrustBundlePredicate {
    /// Plane-A/Plane-B Cognitive-SLSA build provenance.
    pub cognitive_slsa: CognitiveSlsa,
    /// Cryptographic handoff consumed by `CAPLOCK`.
    pub caplock_handoff: CaplockHandoff,
    /// Cryptographic handoff consumed by `BULKHEAD`.
    pub bulkhead_handoff: BulkheadHandoff,
    /// Optional externally anchored `proof.lock` digest and verification status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_lock: Option<ProofLockRef>,
    /// EU Cyber Resilience Act (Regulation EU 2024/2847) compliance dossier.
    pub eu_cra_2027_dossier: EuCra2027Dossier,
}

/// Cognitive-SLSA build provenance pinned across Plane A and Plane B.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CognitiveSlsa {
    /// `"blake3:<64-hex>"` digest of the pure unified diff exiting Plane A.
    pub plane_a_diff_digest: String,
    /// `"blake3:<64-hex>"` root digest of `context.lock`.
    pub context_lock_root: String,
    /// `"blake3:<64-hex>"` digest of TR39-sanitized rules/prompt files.
    pub tr39_prompt_digest: String,
    /// `"blake3:<64-hex>"` digest of the `PkgGate` dependency lockfile.
    pub pkggate_lock_digest: String,
    /// Allowlisted coding model digest strings.
    pub allowed_model_digests: Vec<String>,
    /// Immutable identifier of the privileged Plane-B builder runner.
    pub plane_b_builder_id: String,
}

/// `IRONFORGE`/`CAISSON` -> `CAPLOCK` handoff pinning MCP/declassifier manifests & Tier-0 sinks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaplockHandoff {
    /// Deterministic map of MCP or `caisson://declassifier/<name>` URI to `"blake3:<64-hex>"`.
    pub pinned_mcp_manifests: BTreeMap<String, String>,
    /// Tier-0 mutating sinks requiring single-use `EBDP/v1` permits.
    pub tier0_ebdp_sinks: Vec<String>,
    /// Transparency log references for ratified `IntentSeal/v1` approvals.
    pub intentseal_refs: Vec<String>,
}

/// Multi-tenant shared daemon profile for `BULKHEAD`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedDaemonProfile {
    /// Whether this workload hosts shared multi-tenant connection pools or workers.
    pub is_multitenant: bool,
    /// Connection pools exempt from process-level min-cut termination.
    pub immutable_pools: Vec<String>,
}

/// Expected benign process-to-sink edge exported to `BULKHEAD`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedServiceEdge {
    /// Executable path or process identifier.
    pub proc: String,
    /// Expected benign sink URIs.
    pub allow_sinks: Vec<String>,
}

/// Mapping from Package URL (`purl`) to live RAM-reachable entry symbols for KEV triage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevSymbolEntry {
    /// Package URL (e.g., `"pkg:deb/debian/openssl@3.0.11"`).
    pub purl: String,
    /// ELF/runtime entry symbols exported or reached by this workload.
    pub entry_symbols: Vec<String>,
}

/// `IRONFORGE` -> `BULKHEAD` handoff seeding expected runtime edges and RAM-KEV symbol maps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkheadHandoff {
    /// GNU ELF build IDs of binaries produced by Plane B.
    pub elf_build_ids: Vec<String>,
    /// Shared-daemon isolation profile.
    pub shared_daemon_profile: SharedDaemonProfile,
    /// Expected benign process-to-sink edges.
    pub expected_service_edges: Vec<ExpectedServiceEdge>,
    /// Package-to-symbol map supporting live RAM-KEV reachability profiling.
    pub kev_symbol_map: Vec<KevSymbolEntry>,
    /// Optional OCI artifact URI storing the compressed full symbol digest map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_digest_map_oci: Option<String>,
}

/// Reference to an externally anchored `proof.lock` verification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofLockRef {
    /// `"blake3:<64-hex>"` digest of `JCS(proof.lock)`.
    pub digest: String,
    /// Whether all required proof entries verified cleanly with zero bypasses.
    pub verified: bool,
}

/// EU Cyber Resilience Act (Regulation EU 2024/2847) compliance evidence block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EuCra2027Dossier {
    /// Statutory regulation identifier (canonical: `"EU-2024-2847"`).
    pub regulation: String,
    /// Content-addressed CycloneDX 1.6 SBOM reference (`"cyclonedx-1.6://blake3:<64-hex>"`).
    pub sbom_ref: String,
    /// Optional raw `"blake3:<64-hex>"` digest of the canonical CycloneDX 1.6 SBOM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_digest: Option<String>,
    /// Content-addressed SPDX 3.0 AI-BOM reference (`"spdx-3.0-ai://blake3:<64-hex>"`).
    pub aibom_ref: String,
    /// Continuous $N$-PR boundary-delta verdict.
    pub continuous_boundary_delta: String,
    /// Rekor transparency log entry UUID.
    pub rekor_uuid: String,
}

/// Standard `in-toto` DSSE v1.0 cryptographic envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    /// MIME media type of the encoded payload (`"application/vnd.in-toto+json"`).
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// Standard padded Base64 (RFC 4648 §4) of RFC 8785 JCS bytes of [`BuildTrustBundleStatement`].
    pub payload: String,
    /// One or more Ed25519 signatures computed over [`dsse_pae`].
    pub signatures: Vec<DsseSignature>,
}

/// Single signature entry inside a [`DsseEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    /// Key identifier: `"blake3:<64-hex-of-32B-ed25519-verifying-key>"`.
    pub keyid: String,
    /// Standard padded Base64 (RFC 4648 §4) of the 64-byte Ed25519 signature over DSSE PAE.
    pub sig: String,
}

/// Verified statement and metadata returned by [`verify_bundle_dsse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundle {
    /// Parsed and schema-validated `BuildTrustBundle/v1` statement.
    pub statement: BuildTrustBundleStatement,
    /// `"blake3:<64-hex>"` digest of the raw canonical payload bytes.
    pub bundle_digest: String,
    /// Trusted `keyid` values whose signatures passed `verify_strict`.
    pub verified_keyids: Vec<String>,
    /// Exact decoded UTF-8 payload bytes signed inside the DSSE envelope.
    pub raw_payload: Vec<u8>,
}

/// Resolver returning trusted 32-byte Ed25519 verifying keys keyed by DSSE `keyid`.
pub trait DsseKeyResolver {
    /// Look up a trusted 32-byte Ed25519 verifying key by its `"blake3:<64-hex>"` `keyid`.
    fn resolve_verifying_key(&self, keyid: &str) -> Option<[u8; 32]>;
}

/// Deterministic in-memory [`DsseKeyResolver`] backed by a [`BTreeMap`].
#[derive(Debug, Clone, Default)]
pub struct StaticDsseKeyResolver {
    keys: BTreeMap<String, [u8; 32]>,
}

impl StaticDsseKeyResolver {
    /// Creates an empty [`StaticDsseKeyResolver`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a trusted 32-byte Ed25519 verifying key under its derived `keyid`.
    pub fn insert_verifying_key(&mut self, public_key: [u8; 32]) -> String {
        let keyid = compute_keyid_from_bytes(&public_key);
        self.keys.insert(keyid.clone(), public_key);
        keyid
    }
}

impl DsseKeyResolver for StaticDsseKeyResolver {
    fn resolve_verifying_key(&self, keyid: &str) -> Option<[u8; 32]> {
        self.keys.get(keyid).copied()
    }
}

/// Derives canonical DSSE `keyid` (`"blake3:<64-hex>"`) from a 32-byte Ed25519 public key.
#[must_use]
pub fn compute_keyid_from_bytes(public_key: &[u8; 32]) -> String {
    blake3_digest(public_key)
}

/// Derives canonical DSSE `keyid` from an Ed25519 [`VerifyingKey`].
#[must_use]
pub fn compute_keyid(verifying_key: &VerifyingKey) -> String {
    compute_keyid_from_bytes(&verifying_key.to_bytes())
}

/// Computes exact DSSE v1.0 Pre-Authentication Encoding (PAE).
#[must_use]
pub fn dsse_pae(payload_type: &str, raw_payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        raw_payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + raw_payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(raw_payload);
    out
}

/// Computes `"blake3:<64-hex>"` over the canonical JCS bytes of `statement`.
pub fn compute_bundle_digest(
    statement: &BuildTrustBundleStatement,
) -> Result<String, ProtocolError> {
    let jcs = canonicalize_jcs(statement)?;
    Ok(blake3_digest(jcs.as_bytes()))
}

/// Validates schema URIs and non-empty subjects on a [`BuildTrustBundleStatement`].
pub fn validate_statement(statement: &BuildTrustBundleStatement) -> Result<(), ProtocolError> {
    if statement.statement_type != IN_TOTO_STATEMENT_V1 {
        return Err(ProtocolError::SchemaMismatch {
            expected: IN_TOTO_STATEMENT_V1,
            actual: statement.statement_type.clone(),
        });
    }
    if statement.predicate_type != BUILD_TRUST_BUNDLE_PREDICATE_V1 {
        return Err(ProtocolError::SchemaMismatch {
            expected: BUILD_TRUST_BUNDLE_PREDICATE_V1,
            actual: statement.predicate_type.clone(),
        });
    }
    if statement.subject.is_empty() {
        return Err(ProtocolError::InvalidContract(
            "BuildTrustBundle/v1 subject must be non-empty".to_owned(),
        ));
    }
    Ok(())
}

/// Signs a [`BuildTrustBundleStatement`] into a canonical DSSE v1.0 envelope.
pub fn sign_bundle_dsse(
    statement: &BuildTrustBundleStatement,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, ProtocolError> {
    validate_statement(statement)?;
    let raw_payload = canonicalize_jcs(statement)?.into_bytes();
    let pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, &raw_payload);
    let sig = signing_key.sign(&pae);
    Ok(DsseEnvelope {
        payload_type: DSSE_IN_TOTO_PAYLOAD_TYPE.to_owned(),
        payload: STANDARD.encode(&raw_payload),
        signatures: vec![DsseSignature {
            keyid: compute_keyid(&signing_key.verifying_key()),
            sig: STANDARD.encode(sig.to_bytes()),
        }],
    })
}

/// Strictly verifies a DSSE v1.0 [`BuildTrustBundleStatement`] envelope via `verify_strict`.
pub fn verify_bundle_dsse(
    envelope: &DsseEnvelope,
    resolver: &dyn DsseKeyResolver,
) -> Result<VerifiedBundle, ProtocolError> {
    if envelope.payload_type != DSSE_IN_TOTO_PAYLOAD_TYPE {
        return Err(ProtocolError::InvalidPayloadType {
            expected: DSSE_IN_TOTO_PAYLOAD_TYPE,
            actual: envelope.payload_type.clone(),
        });
    }
    if envelope.signatures.is_empty() {
        return Err(ProtocolError::EmptySignatures);
    }
    let raw_payload = STANDARD
        .decode(&envelope.payload)
        .map_err(|e| ProtocolError::InvalidBase64(e.to_string()))?;
    let pae = dsse_pae(&envelope.payload_type, &raw_payload);

    let mut verified_keyids = Vec::new();
    let mut saw_trusted_key = false;

    for entry in &envelope.signatures {
        let Some(pk_bytes) = resolver.resolve_verifying_key(&entry.keyid) else {
            continue;
        };
        saw_trusted_key = true;
        let derived = compute_keyid_from_bytes(&pk_bytes);
        if derived != entry.keyid {
            return Err(ProtocolError::KeyIdMismatch {
                declared: entry.keyid.clone(),
                derived,
            });
        }
        let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
            continue;
        };
        let Ok(sig_raw) = STANDARD.decode(&entry.sig) else {
            continue;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_raw.try_into() else {
            continue;
        };
        let sig = Signature::from_bytes(&sig_arr);
        if vk.verify_strict(&pae, &sig).is_ok() && !verified_keyids.contains(&entry.keyid) {
            verified_keyids.push(entry.keyid.clone());
        }
    }

    if !saw_trusted_key {
        return Err(ProtocolError::NoTrustedSignature);
    }
    if verified_keyids.is_empty() {
        return Err(ProtocolError::SignatureVerificationFailed);
    }

    let statement: BuildTrustBundleStatement = serde_json::from_slice(&raw_payload)?;
    validate_statement(&statement)?;
    let bundle_digest = blake3_digest(&raw_payload);
    Ok(VerifiedBundle {
        statement,
        bundle_digest,
        verified_keyids,
        raw_payload,
    })
}

/// Computes `mcp_root = "blake3:" + hex(BLAKE3(JCS(pinned_mcp_manifests)))`.
pub fn compute_mcp_root(
    pinned_mcp_manifests: &BTreeMap<String, String>,
) -> Result<String, ProtocolError> {
    let jcs = canonicalize_jcs(pinned_mcp_manifests)?;
    Ok(blake3_digest(jcs.as_bytes()))
}

/// Computes deterministic `CAPLOCK` `agent_checksum` from a [`BuildTrustBundleStatement`].
pub fn compute_agent_checksum(
    statement: &BuildTrustBundleStatement,
    model_id_digest: &str,
) -> Result<String, ProtocolError> {
    let mcp_root = compute_mcp_root(&statement.predicate.caplock_handoff.pinned_mcp_manifests)?;
    let sha_hex = statement
        .subject
        .first()
        .and_then(|s| s.digest.get("sha256"))
        .ok_or_else(|| {
            ProtocolError::InvalidContract("subject[0].digest[\"sha256\"] missing".to_owned())
        })?;
    let artifact_digest = format!("sha256:{sha_hex}");
    let mut hasher = blake3::Hasher::new();
    hasher.update(AGENT_CHECKSUM_DOMAIN_SEP);
    hasher.update(
        statement
            .predicate
            .cognitive_slsa
            .tr39_prompt_digest
            .as_bytes(),
    );
    hasher.update(b"\0");
    hasher.update(mcp_root.as_bytes());
    hasher.update(b"\0");
    hasher.update(model_id_digest.as_bytes());
    hasher.update(b"\0");
    hasher.update(artifact_digest.as_bytes());
    Ok(format!(
        "{BLAKE3_PREFIX}{}",
        hex::encode(hasher.finalize().as_bytes())
    ))
}

/// Pins a verified `CAISSON` C7 declassifier (`caisson://declassifier/<name> -> blake3:...`) into
/// `statement.predicate.caplock_handoff.pinned_mcp_manifests` and optionally updates `proof_lock`.
pub fn pin_declassifier_into_bundle(
    statement: &mut BuildTrustBundleStatement,
    declassifier_name: &str,
    wasm_blake3: &str,
    proof_lock: Option<ProofLockRef>,
) -> Result<String, ProtocolError> {
    if declassifier_name.trim().is_empty() {
        return Err(ProtocolError::InvalidContract(
            "declassifier_name must be non-empty".to_owned(),
        ));
    }
    if !is_valid_prefixed_digest(wasm_blake3, BLAKE3_PREFIX) {
        return Err(ProtocolError::InvalidDigestFormat {
            field: "wasm_blake3",
            value: wasm_blake3.to_owned(),
        });
    }
    let pin_uri = format!("caisson://declassifier/{declassifier_name}");
    statement
        .predicate
        .caplock_handoff
        .pinned_mcp_manifests
        .insert(pin_uri.clone(), wasm_blake3.to_owned());
    if let Some(pl) = proof_lock {
        statement.predicate.proof_lock = Some(pl);
    }
    Ok(pin_uri)
}
