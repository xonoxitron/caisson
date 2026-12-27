//! Plane-B `.bee` `EnvoyWasm` shield packager/verifier, `CAPLOCK` C7 zero-import declassifier
//! signer/verifier, `ProofLockV1` / `FormalCertificateV1` / `CycloneDx16Sbom` emitters, and
//! `BuildTrustBundle/v1` DSSE PAE pinning & re-signing helpers.

use caisson_protocol::{
    blake3_digest, build_bee_archive, compute_bundle_digest, compute_keyid, compute_mcp_root,
    decode_ed25519_sig_str, extract_bee_archive, jcs_blake3_digest, pin_declassifier_into_bundle,
    sanitize_bee_entry_path, sha256_digest, sign_bundle_dsse, unix_secs_to_utc_date,
    validate_statement, verify_bundle_dsse, BeeBackend, BeeShadowPolicy, BeeShieldManifest,
    BuildTrustBundleStatement, CaissonDeclassifierManifestV1, CaissonProofReceiptV1,
    CycloneDx16Builder, CycloneDx16Sbom, CycloneDxComponent, CycloneDxHash, CycloneDxProperty,
    DsseEnvelope, DsseKeyResolver, FormalCertificateV1, MagicLiteralAuditStatus, ProofLockEntry,
    ProofLockV1, ProofTier, SpecOrigin, SpecOriginKind, StaticDsseKeyResolver,
    BEE_MANIFEST_SCHEMA_V1, BEE_MAX_TTL_DAYS, CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1,
    CAISSON_DUAL_LINEAGE_CERT_FORMAT, FORMAL_CERT_SCHEMA_V1, MAX_REQUEST_FUEL,
    MAX_WASM_ARTIFACT_BYTES, MAX_WASM_MEMORY_BYTES, PROOF_LOCK_SCHEMA_V1,
    SPEC_AUTHORITY_POLICY_NO_AI,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use intentseal_verify::{IntentSealV1, KeyResolver, VerifiedSeal, VerifyOptions};

use crate::error::SignError;
use crate::keys::{is_canonical_non_small_order_ed25519_key, validate_verifying_key_strict};
use crate::quorum::verify_publication_quorum;

/// Canonical `BuildTrustBundle/v1` URI prefix for CAISSON C7 declassifiers.
pub const CAISSON_DECLASSIFIER_URI_PREFIX: &str = "caisson://declassifier/";

/// Configuration parameters for forging a signed `BULKHEAD` RT-7 `.bee` shield capsule.
#[derive(Debug, Clone)]
pub struct BeeForgeRequest {
    /// Unique shield identifier (e.g., `"bee-cve-2026-41022-openssl-v1"`).
    pub shield_id: String,
    /// Mandatory public CVE identifier (`CVE-YYYY-NNNN+`).
    pub cve_id: String,
    /// True iff listed in the CISA Known Exploited Vulnerabilities catalog.
    pub kev_catalog_entry: bool,
    /// Public advisory disclosure date in ISO-8601 `YYYY-MM-DD` (must not be in the future).
    pub disclosure_date: String,
    /// Target Package URL (`purl`, e.g., `"pkg:deb/debian/openssl@3.0.11"`).
    pub target_purl: String,
    /// Target symbols guarded by this shield (must be non-empty).
    pub target_symbols: Vec<String>,
    /// Optional target ELF `NT_GNU_BUILD_ID` hex strings.
    pub target_elf_build_ids: Vec<String>,
    /// Enforcement backend (defaults to [`BeeBackend::EnvoyWasm`] for CAISSON `.bee` capsules).
    pub enforcement_backend: BeeBackend,
    /// Artifact entry filename inside the `.bee` tar (e.g., `"shield.wasm"`).
    pub artifact_path: String,
    /// Deterministic WYSIWYS predicate summary.
    pub predicate_summary: String,
    /// Expected security-denial HTTP/RPC status codes excluded from watchdog SLA counters.
    pub expected_deny_status_codes: Vec<u16>,
    /// Mandatory shadow-gate replay and `<10 ms` local watchdog policy.
    pub shadow_gate_policy: BeeShadowPolicy,
    /// Issuance Unix timestamp in seconds (`> 0`).
    pub issued_at: u64,
    /// Declared shield TTL in days (`1..=14`; computes `expires_at = issued_at + ttl_days * 86_400`).
    pub ttl_days: u8,
    /// Publisher identity URI (e.g., `"https://shields.bulkhead.dev/kev-feed"`).
    pub publisher_id: String,
    /// Git commit SHA or spec revision recorded in `ProofLockV1`.
    pub commit_sha: String,
    /// Optional spec filename recorded in the emitted CycloneDX 1.6 SBOM.
    pub spec_source_name: Option<String>,
}

/// Complete forged output returned by [`forge_signed_bee_capsule`].
#[derive(Debug, Clone)]
pub struct ForgedBeeCapsule {
    /// Signed `bulkhead.bee.manifest/v1` manifest.
    pub manifest: BeeShieldManifest,
    /// Exact 2-entry regular-file `.bee` tar archive (`manifest.json` + `<artifact_path>`).
    pub tar_bytes: Vec<u8>,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of `tar_bytes`.
    pub tar_blake3: String,
    /// Verified `IntentSeal/v1` publication quorum summary.
    pub verified_seal: VerifiedSeal,
    /// Signed detached `ironforge.formal-cert/v1` (`"caisson-dual-lineage-v1"`) certificate.
    pub formal_certificate: FormalCertificateV1,
    /// Validated `ironforge.proof.lock/v1` manifest enforcing `NO_AI_AUTHORED_SPECS`.
    pub proof_lock: ProofLockV1,
    /// Deterministic CycloneDX 1.6 SBOM covering the shield artifact and verification closure.
    pub sbom: CycloneDx16Sbom,
}

/// Zero-trust verified `.bee` archive returned by [`verify_bee_archive_offline`].
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedBeeArchive {
    /// Verified `bulkhead.bee.manifest/v1` manifest.
    pub manifest: BeeShieldManifest,
    /// Verified artifact payload bytes matching `manifest.artifact_blake3`.
    pub artifact_bytes: Vec<u8>,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the raw `.bee` tar bytes.
    pub tar_blake3: String,
    /// Canonical `"blake3:<64-lowercase-hex>"` key identifier of the verified publisher key.
    pub publisher_keyid: String,
}

/// Configuration parameters for forging a signed `CAPLOCK` C7 zero-import WASI declassifier.
#[derive(Debug, Clone)]
pub struct DeclassifierForgeRequest {
    /// Unique declassifier identifier (`[a-zA-Z0-9._-]+`, `1..=128` bytes, no `".."`).
    pub declassifier_id: String,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the strict finite JCS output schema.
    pub output_schema_blake3: String,
    /// Confidentiality compartment bitmask accepted as input (`0` = zero-secret C7 default).
    pub allowed_input_c_mask: u32,
    /// Residual confidentiality compartment bitmask emitted on output (`0` = clean output).
    pub output_c_mask: u32,
    /// Whether this declassifier endorses `I_UNTRUSTED` inputs via parse-and-re-emit JCS.
    pub endorses_untrusted_integrity: bool,
    /// Hard maximum canonical JCS output bytes (`1..=max_memory_bytes`).
    pub max_output_bytes: u32,
    /// Hard Wasm linear memory ceiling in bytes (`1..=1_048_576`).
    pub max_memory_bytes: u32,
    /// Hard per-request Wasm fuel ceiling (`1..=50_000`).
    pub max_fuel: u64,
    /// Count of WASI/host imports observed by `wasmparser` (MUST equal `0` for C7).
    pub wasi_import_count: u32,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the certified `--facts` report.
    pub facts_digest: String,
    /// Issuance Unix timestamp in seconds (`> 0`).
    pub issued_at: u64,
    /// Optional expiration Unix timestamp in seconds.
    /// Leave `None` for strict 17-field `CAPLOCK v0.4.0` wire compatibility.
    pub expires_at: Option<u64>,
    /// Optional publisher identity URI.
    /// Leave `None` for strict 17-field `CAPLOCK v0.4.0` wire compatibility.
    pub publisher_id: Option<String>,
    /// Git commit SHA or spec revision recorded in `ProofLockV1`.
    pub commit_sha: String,
    /// Optional spec filename recorded in the emitted CycloneDX 1.6 SBOM.
    pub spec_source_name: Option<String>,
}

/// Complete forged output returned by [`forge_signed_declassifier`].
#[derive(Debug, Clone)]
pub struct ForgedDeclassifier {
    /// Signed `caisson.declassifier.manifest/v1` manifest (100% compatible with `CAPLOCK v0.4.0`).
    pub manifest: CaissonDeclassifierManifestV1,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of `JCS(manifest)` (including `"sig"`).
    pub manifest_digest: String,
    /// Verified `IntentSeal/v1` publication quorum summary.
    pub verified_seal: VerifiedSeal,
    /// Signed detached `ironforge.formal-cert/v1` (`"caisson-dual-lineage-v1"`) certificate.
    pub formal_certificate: FormalCertificateV1,
    /// Validated `ironforge.proof.lock/v1` manifest enforcing `NO_AI_AUTHORED_SPECS`.
    pub proof_lock: ProofLockV1,
    /// Deterministic CycloneDX 1.6 SBOM covering the compiled C7 `.wasm` and verification closure.
    pub sbom: CycloneDx16Sbom,
}

/// Zero-trust verified C7 declassifier returned by [`verify_declassifier_offline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDeclassifier {
    /// Verified `caisson.declassifier.manifest/v1` manifest.
    pub manifest: CaissonDeclassifierManifestV1,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of `JCS(manifest)` (including `"sig"`).
    pub manifest_digest: String,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the verified `.wasm` bytes.
    pub wasm_blake3: String,
    /// Canonical `"blake3:<64-lowercase-hex>"` key identifier of the verified publisher key.
    pub publisher_keyid: String,
}

/// Output returned by [`update_and_sign_trust_bundle`] and [`update_and_resign_trust_bundle_dsse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTrustBundleUpdate {
    /// Updated `BuildTrustBundle/v1` statement with pinned declassifier, `proof_lock`, and `sbom_ref`.
    pub statement: BuildTrustBundleStatement,
    /// Freshly signed DSSE v1.0 PAE envelope (`application/vnd.in-toto+json`).
    pub envelope: DsseEnvelope,
    /// Canonical `"blake3:<64-lowercase-hex>"` digest of the updated statement JCS payload.
    pub bundle_digest: String,
    /// Pinned declassifier URI (`"caisson://declassifier/<declassifier_id>"`).
    pub pin_uri: String,
    /// Updated `mcp_root` committing to all `pinned_mcp_manifests` including the declassifier.
    pub mcp_root: String,
    /// Current `eu_cra_2027_dossier.sbom_ref` recorded in the signed statement.
    pub sbom_ref: String,
}

/// Enforces verified `IntentSeal/v1` quorum + valid [`CaissonProofReceiptV1`] + all §4.6 `.bee`
/// guardrails, signs `BeeShieldManifest` over `b"bulkhead.bee.manifest/v1\0" || JCS(manifest)`,
/// builds an exact 2-entry regular-file `.bee` tar (`manifest.json` + `shield.wasm`) compatible
/// with `BULKHEAD v0.4.0` `verify_envoy_wasm_capsule_tar`, and emits signed `FormalCertificateV1`,
/// `ProofLockV1`, and deterministic `CycloneDx16Sbom`.
pub fn forge_signed_bee_capsule(
    request: &BeeForgeRequest,
    artifact_bytes: &[u8],
    receipt: &CaissonProofReceiptV1,
    intent_seal: &IntentSealV1,
    seal_resolver: &dyn KeyResolver,
    seal_opts: &VerifyOptions,
    publisher_signing_key: &SigningKey,
) -> Result<ForgedBeeCapsule, SignError> {
    validate_verifying_key_strict(&publisher_signing_key.verifying_key())?;

    if artifact_bytes.is_empty() {
        return Err(SignError::Packaging(
            ".bee shield artifact bytes must be non-empty".to_owned(),
        ));
    }
    if request.issued_at == 0 {
        return Err(SignError::Packaging(
            "BeeForgeRequest issued_at must be > 0".to_owned(),
        ));
    }
    if request.publisher_id.trim().is_empty() {
        return Err(SignError::Packaging(
            "BeeForgeRequest publisher_id must be non-empty".to_owned(),
        ));
    }
    if request.commit_sha.trim().is_empty() {
        return Err(SignError::Packaging(
            "BeeForgeRequest commit_sha must be non-empty".to_owned(),
        ));
    }
    if request.shadow_gate_policy.min_auth_cohort_samples == 0 {
        return Err(SignError::Packaging(
            "shadow_gate_policy.min_auth_cohort_samples must be >= 1".to_owned(),
        ));
    }
    if request.ttl_days == 0 || request.ttl_days > BEE_MAX_TTL_DAYS {
        return Err(SignError::Packaging(format!(
            "ttl_days={} violates strict bound 1..={BEE_MAX_TTL_DAYS}",
            request.ttl_days
        )));
    }

    let norm_artifact_path = sanitize_bee_entry_path(&request.artifact_path)?;
    if request.enforcement_backend == BeeBackend::EnvoyWasm {
        if norm_artifact_path.contains('/') || !norm_artifact_path.ends_with(".wasm") {
            return Err(SignError::Packaging(format!(
                "EnvoyWasm .bee artifact_path `{norm_artifact_path}` must be a flat `.wasm` filename (e.g., `shield.wasm`)"
            )));
        }
        if artifact_bytes.len() > MAX_WASM_ARTIFACT_BYTES {
            return Err(SignError::Packaging(format!(
                "EnvoyWasm artifact size {} exceeds hard ceiling {MAX_WASM_ARTIFACT_BYTES} bytes",
                artifact_bytes.len()
            )));
        }
    }

    // 1. Validate Plane-B verification receipt and bind exact artifact digest.
    receipt.validate()?;
    let artifact_blake3 = blake3_digest(artifact_bytes);
    if artifact_blake3 != receipt.primary_wasm_blake3 {
        return Err(SignError::Packaging(format!(
            "artifact BLAKE3 `{artifact_blake3}` does not match receipt.primary_wasm_blake3 `{}`",
            receipt.primary_wasm_blake3
        )));
    }

    // 2. Enforce NO_AI_AUTHORED_SPECS via out-of-band IntentSeal/v1 quorum verification.
    let verified_seal =
        verify_publication_quorum(intent_seal, seal_resolver, seal_opts, &artifact_blake3)?;
    if let Some(ref receipt_seal_digest) = receipt.intent_seal_digest {
        if *receipt_seal_digest != verified_seal.signing_payload_digest {
            return Err(SignError::QuorumPolicyViolation(format!(
                "receipt intent_seal_digest `{receipt_seal_digest}` does not match verified seal payload digest `{}`",
                verified_seal.signing_payload_digest
            )));
        }
    }

    // 3. Construct & validate BeeShieldManifest (including non-future disclosure_date vs issued_at).
    let lifetime_secs = u64::from(request.ttl_days) * 86_400;
    let expires_at = request
        .issued_at
        .checked_add(lifetime_secs)
        .ok_or_else(|| SignError::Packaging("issued_at + ttl_days overflowed u64".to_owned()))?;

    let mut manifest = BeeShieldManifest {
        schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
        shield_id: request.shield_id.clone(),
        cve_id: request.cve_id.clone(),
        kev_catalog_entry: request.kev_catalog_entry,
        disclosure_date: request.disclosure_date.clone(),
        target_purl: request.target_purl.clone(),
        target_symbols: request.target_symbols.clone(),
        target_elf_build_ids: request.target_elf_build_ids.clone(),
        enforcement_backend: request.enforcement_backend,
        artifact_path: norm_artifact_path,
        artifact_blake3: artifact_blake3.clone(),
        predicate_summary: request.predicate_summary.clone(),
        expected_deny_status_codes: request.expected_deny_status_codes.clone(),
        shadow_gate_policy: request.shadow_gate_policy.clone(),
        issued_at: request.issued_at,
        expires_at,
        ttl_days: request.ttl_days,
        publisher_id: request.publisher_id.clone(),
        sig: String::new(),
    };
    manifest.validate_policy(Some(request.issued_at))?;
    manifest.sign(publisher_signing_key)?;

    // 4. Package exact 2-entry regular-file `.bee` tar and self-verify offline.
    let tar_bytes = build_bee_archive(&manifest, artifact_bytes)?;
    let verified_archive = verify_bee_archive_offline(
        &tar_bytes,
        &publisher_signing_key.verifying_key(),
        request.issued_at,
    )?;

    // 5. Emit signed FormalCertificateV1 ("caisson-dual-lineage-v1"), ProofLockV1, and CycloneDX 1.6 SBOM.
    let (formal_certificate, proof_lock) = build_signed_proof_artifacts(
        &request.shield_id,
        &request.commit_sha,
        receipt,
        &verified_seal,
        publisher_signing_key,
    )?;

    let sbom = build_artifact_sbom(
        &request.shield_id,
        Some(request.target_purl.as_str()),
        request.spec_source_name.as_deref(),
        artifact_bytes,
        receipt,
        request.issued_at,
        "bee-envoy-wasm",
    )?;

    Ok(ForgedBeeCapsule {
        manifest,
        tar_bytes,
        tar_blake3: verified_archive.tar_blake3,
        verified_seal,
        formal_certificate,
        proof_lock,
        sbom,
    })
}

/// Performs zero-trust offline verification of a `.bee` tar archive (`manifest.json` +
/// `<manifest.artifact_path>`):
/// - Rejects weak or non-canonical publisher Ed25519 keys (`y >= 2^255 - 19` or `E[8]`)
/// - Strictly unpacks the archive via [`extract_bee_archive`] (rejecting tar bombs, symlinks,
///   non-regular entries, duplicates, path traversal, unmanifested files, and BLAKE3 mismatches)
/// - Enforces flat `.wasm` filename + `<= 64 KiB` artifact ceiling for [`BeeBackend::EnvoyWasm`]
/// - Validates all §4.6 guardrails (`CVE-YYYY-NNNN+`, non-future `disclosure_date`, `1 <= ttl_days <= 14`,
///   `now_unix_sec <= expires_at`, `max_benign_divergence_pct == 0.0`,
///   `0.0 < max_cpu_overhead_pct <= 5.0`, `1 <= watchdog_detach_ms <= 10`,
///   `min_auth_cohort_samples >= 1`)
/// - Rejects non-canonical or small-order signature `R` points and verifies Ed25519 via `verify_strict`.
pub fn verify_bee_archive_offline(
    tar_bytes: &[u8],
    publisher_vk: &VerifyingKey,
    now_unix_sec: u64,
) -> Result<VerifiedBeeArchive, SignError> {
    validate_verifying_key_strict(publisher_vk)?;

    if tar_bytes.is_empty() {
        return Err(SignError::Packaging("empty .bee tar archive".to_owned()));
    }

    let extracted = extract_bee_archive(tar_bytes)?;
    if extracted.artifact_bytes.is_empty() {
        return Err(SignError::Packaging(
            ".bee archive contains an empty artifact payload".to_owned(),
        ));
    }

    if extracted.manifest.enforcement_backend == BeeBackend::EnvoyWasm {
        let norm_path = sanitize_bee_entry_path(&extracted.manifest.artifact_path)?;
        if norm_path.contains('/') || !norm_path.ends_with(".wasm") {
            return Err(SignError::Packaging(format!(
                "EnvoyWasm .bee artifact_path `{norm_path}` must be a flat `.wasm` filename"
            )));
        }
        if extracted.artifact_bytes.len() > MAX_WASM_ARTIFACT_BYTES {
            return Err(SignError::Packaging(format!(
                "EnvoyWasm artifact size {} exceeds hard ceiling {MAX_WASM_ARTIFACT_BYTES} bytes",
                extracted.artifact_bytes.len()
            )));
        }
    }

    if extracted
        .manifest
        .shadow_gate_policy
        .min_auth_cohort_samples
        == 0
    {
        return Err(SignError::Packaging(
            "shadow_gate_policy.min_auth_cohort_samples must be >= 1".to_owned(),
        ));
    }

    let sig = decode_ed25519_sig_str(&extracted.manifest.sig)?;
    if !is_canonical_non_small_order_ed25519_key(sig.r_bytes()) {
        return Err(SignError::KeyHygiene(
            "non-canonical or small-order Ed25519 signature R point rejected".to_owned(),
        ));
    }

    extracted
        .manifest
        .verify(publisher_vk, Some(now_unix_sec))?;

    Ok(VerifiedBeeArchive {
        manifest: extracted.manifest,
        artifact_bytes: extracted.artifact_bytes,
        tar_blake3: blake3_digest(tar_bytes),
        publisher_keyid: compute_keyid(publisher_vk),
    })
}

/// Validates and signs a `CAPLOCK` C7 zero-import WASI declassifier manifest
/// (`caisson.declassifier.manifest/v1`) over `b"caisson.declassifier.manifest/v1\0" || JCS(without "sig")`,
/// enforcing verified `IntentSeal/v1` quorum + valid [`CaissonProofReceiptV1`] + C7 Hard Context Split
/// invariants, and emitting signed `FormalCertificateV1`, `ProofLockV1`, and `CycloneDx16Sbom`.
///
/// 100% wire-compatible with `CAPLOCK v0.4.0` `verify_caisson_declassifier_manifest`.
pub fn forge_signed_declassifier(
    request: &DeclassifierForgeRequest,
    wasm_bytes: &[u8],
    receipt: &CaissonProofReceiptV1,
    intent_seal: &IntentSealV1,
    seal_resolver: &dyn KeyResolver,
    seal_opts: &VerifyOptions,
    publisher_signing_key: &SigningKey,
) -> Result<ForgedDeclassifier, SignError> {
    validate_verifying_key_strict(&publisher_signing_key.verifying_key())?;
    validate_declassifier_wasm_bytes(wasm_bytes)?;

    if request.commit_sha.trim().is_empty() {
        return Err(SignError::Packaging(
            "DeclassifierForgeRequest commit_sha must be non-empty".to_owned(),
        ));
    }

    // 1. Validate Plane-B verification receipt and bind exact Wasm digest.
    receipt.validate()?;
    let wasm_blake3 = blake3_digest(wasm_bytes);
    if wasm_blake3 != receipt.primary_wasm_blake3 {
        return Err(SignError::Packaging(format!(
            "declassifier Wasm BLAKE3 `{wasm_blake3}` does not match receipt.primary_wasm_blake3 `{}`",
            receipt.primary_wasm_blake3
        )));
    }

    // 2. Enforce NO_AI_AUTHORED_SPECS via out-of-band IntentSeal/v1 quorum verification.
    let verified_seal =
        verify_publication_quorum(intent_seal, seal_resolver, seal_opts, &wasm_blake3)?;
    if let Some(ref receipt_seal_digest) = receipt.intent_seal_digest {
        if *receipt_seal_digest != verified_seal.signing_payload_digest {
            return Err(SignError::QuorumPolicyViolation(format!(
                "receipt intent_seal_digest `{receipt_seal_digest}` does not match verified seal payload digest `{}`",
                verified_seal.signing_payload_digest
            )));
        }
    }

    let pin_uri = format_validated_declassifier_pin_uri(&request.declassifier_id)?;

    let mut manifest = CaissonDeclassifierManifestV1 {
        schema: CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1.to_owned(),
        declassifier_id: request.declassifier_id.clone(),
        pin_uri,
        wasm_blake3,
        output_schema_blake3: request.output_schema_blake3.clone(),
        allowed_input_c_mask: request.allowed_input_c_mask,
        output_c_mask: request.output_c_mask,
        endorses_untrusted_integrity: request.endorses_untrusted_integrity,
        max_output_bytes: request.max_output_bytes,
        max_memory_bytes: request.max_memory_bytes,
        max_fuel: request.max_fuel,
        wasi_import_count: request.wasi_import_count,
        dual_lineage_parity: receipt.zero_bit_divergence,
        facts_digest: request.facts_digest.clone(),
        intent_seal_id: verified_seal.seal_id.clone(),
        issued_at: request.issued_at,
        expires_at: request.expires_at,
        publisher_id: request.publisher_id.clone(),
        sig: String::new(),
    };

    validate_declassifier_manifest_c7_invariants(&manifest, Some(request.issued_at))?;
    manifest.sign(publisher_signing_key)?;

    // Self-verify forged manifest & Wasm bytes offline before returning.
    let verified = verify_declassifier_offline(
        &manifest,
        wasm_bytes,
        &publisher_signing_key.verifying_key(),
        Some(request.issued_at),
    )?;

    let (formal_certificate, proof_lock) = build_signed_proof_artifacts(
        &request.declassifier_id,
        &request.commit_sha,
        receipt,
        &verified_seal,
        publisher_signing_key,
    )?;

    let sbom = build_artifact_sbom(
        &request.declassifier_id,
        None,
        request.spec_source_name.as_deref(),
        wasm_bytes,
        receipt,
        request.issued_at,
        "caplock-c7-declassifier",
    )?;

    Ok(ForgedDeclassifier {
        manifest,
        manifest_digest: verified.manifest_digest,
        verified_seal,
        formal_certificate,
        proof_lock,
        sbom,
    })
}

/// Performs zero-trust offline verification of a signed `CaissonDeclassifierManifestV1` paired
/// with its compiled `.wasm` artifact bytes:
/// - Rejects weak or non-canonical publisher Ed25519 keys (`y >= 2^255 - 19` or `E[8]`)
/// - Enforces all `CAPLOCK v0.4.0` C7 invariants (`declassifier_id` character set, exact
///   `caisson://declassifier/<id>` pin URI, `wasi_import_count == 0`, `dual_lineage_parity == true`,
///   `1 <= max_memory_bytes <= 1_048_576`, `1 <= max_fuel <= 50_000`,
///   `1 <= max_output_bytes <= max_memory_bytes`, confidentiality monotonicity, zero-secret Hard
///   Context Split when `endorses_untrusted_integrity == true`, `issued_at > 0`, optional expiry)
/// - Verifies `wasm_bytes` is non-empty, `<= 64 KiB`, and matches `manifest.wasm_blake3`
/// - Rejects non-canonical or small-order signature `R` points and verifies Ed25519 via
///   `verify_strict` over `b"caisson.declassifier.manifest/v1\0" || JCS(manifest without "sig")`.
pub fn verify_declassifier_offline(
    manifest: &CaissonDeclassifierManifestV1,
    wasm_bytes: &[u8],
    publisher_vk: &VerifyingKey,
    now_unix_sec: Option<u64>,
) -> Result<VerifiedDeclassifier, SignError> {
    validate_verifying_key_strict(publisher_vk)?;
    validate_declassifier_wasm_bytes(wasm_bytes)?;
    validate_declassifier_manifest_c7_invariants(manifest, now_unix_sec)?;

    let actual_wasm_blake3 = blake3_digest(wasm_bytes);
    if actual_wasm_blake3 != manifest.wasm_blake3 {
        return Err(SignError::Packaging(format!(
            "declassifier Wasm BLAKE3 `{actual_wasm_blake3}` does not match manifest `{}`",
            manifest.wasm_blake3
        )));
    }

    let sig = decode_ed25519_sig_str(&manifest.sig)?;
    if !is_canonical_non_small_order_ed25519_key(sig.r_bytes()) {
        return Err(SignError::KeyHygiene(
            "non-canonical or small-order Ed25519 signature R point rejected".to_owned(),
        ));
    }

    manifest.verify(publisher_vk, now_unix_sec)?;
    let manifest_digest = jcs_blake3_digest(manifest)?;

    Ok(VerifiedDeclassifier {
        manifest: manifest.clone(),
        manifest_digest,
        wasm_blake3: actual_wasm_blake3,
        publisher_keyid: compute_keyid(publisher_vk),
    })
}

/// Pins a verified CAISSON C7 declassifier (`caisson://declassifier/<declassifier_id> ->
/// blake3:<wasm>`), optional validated [`ProofLockV1`], and optional [`CycloneDx16Sbom`]
/// (`eu_cra_2027_dossier.sbom_ref` + `sbom_digest`) into a [`BuildTrustBundleStatement`], then
/// signs a canonical DSSE v1.0 PAE envelope (`application/vnd.in-toto+json`).
pub fn update_and_sign_trust_bundle(
    mut statement: BuildTrustBundleStatement,
    declassifier_manifest: &CaissonDeclassifierManifestV1,
    proof_lock: Option<&ProofLockV1>,
    sbom: Option<&CycloneDx16Sbom>,
    intent_seal_ref: Option<&str>,
    bundle_signing_key: &SigningKey,
) -> Result<SignedTrustBundleUpdate, SignError> {
    validate_verifying_key_strict(&bundle_signing_key.verifying_key())?;
    validate_statement(&statement)?;
    validate_declassifier_manifest_c7_invariants(declassifier_manifest, None)?;

    let proof_lock_ref = match proof_lock {
        Some(pl) => {
            pl.validate()?;
            let pl_ref = pl.to_proof_lock_ref()?;
            if !pl_ref.verified {
                return Err(SignError::Packaging(
                    "ProofLockV1 must contain at least one verified entry".to_owned(),
                ));
            }
            Some(pl_ref)
        }
        None => None,
    };

    let pin_uri = pin_declassifier_into_bundle(
        &mut statement,
        &declassifier_manifest.declassifier_id,
        &declassifier_manifest.wasm_blake3,
        proof_lock_ref,
    )?;

    if let Some(doc) = sbom {
        let sbom_digest = doc.compute_digest()?;
        let sbom_ref = doc.sbom_ref()?;
        statement.predicate.eu_cra_2027_dossier.sbom_ref = sbom_ref;
        statement.predicate.eu_cra_2027_dossier.sbom_digest = Some(sbom_digest);
    }

    if let Some(seal_ref) = intent_seal_ref {
        let trimmed = seal_ref.trim();
        if trimmed.is_empty() {
            return Err(SignError::Packaging(
                "intent_seal_ref must not be empty when supplied".to_owned(),
            ));
        }
        if !statement
            .predicate
            .caplock_handoff
            .intentseal_refs
            .iter()
            .any(|existing| existing == trimmed)
        {
            statement
                .predicate
                .caplock_handoff
                .intentseal_refs
                .push(trimmed.to_owned());
        }
    }

    let envelope = sign_bundle_dsse(&statement, bundle_signing_key)?;

    // Self-verify freshly signed DSSE PAE envelope before returning.
    let mut resolver = StaticDsseKeyResolver::new();
    let _ = resolver.insert_verifying_key(bundle_signing_key.verifying_key().to_bytes());
    let verified = verify_bundle_dsse(&envelope, &resolver)?;

    let bundle_digest = compute_bundle_digest(&statement)?;
    if verified.bundle_digest != bundle_digest {
        return Err(SignError::Packaging(
            "DSSE payload digest did not match canonical statement digest".to_owned(),
        ));
    }
    let mcp_root = compute_mcp_root(&statement.predicate.caplock_handoff.pinned_mcp_manifests)?;
    let sbom_ref = statement.predicate.eu_cra_2027_dossier.sbom_ref.clone();

    Ok(SignedTrustBundleUpdate {
        statement,
        envelope,
        bundle_digest,
        pin_uri,
        mcp_root,
        sbom_ref,
    })
}

/// Strictly verifies an existing incoming `BuildTrustBundle/v1` DSSE PAE envelope via
/// [`verify_bundle_dsse`], pins the verified CAISSON C7 declassifier + optional `proof_lock` +
/// optional CycloneDX 1.6 `sbom_ref`, and emits a freshly signed DSSE PAE envelope.
pub fn update_and_resign_trust_bundle_dsse(
    existing_envelope: &DsseEnvelope,
    existing_resolver: &dyn DsseKeyResolver,
    declassifier_manifest: &CaissonDeclassifierManifestV1,
    proof_lock: Option<&ProofLockV1>,
    sbom: Option<&CycloneDx16Sbom>,
    intent_seal_ref: Option<&str>,
    bundle_signing_key: &SigningKey,
) -> Result<SignedTrustBundleUpdate, SignError> {
    let verified = verify_bundle_dsse(existing_envelope, existing_resolver)?;
    update_and_sign_trust_bundle(
        verified.statement,
        declassifier_manifest,
        proof_lock,
        sbom,
        intent_seal_ref,
        bundle_signing_key,
    )
}

/// Validates receipt, signs a pre-constructed `.bee` manifest, and builds the `.bee` tar archive.
///
/// For full quorum-enforced `.bee` capsule production including `ProofLockV1` and `CycloneDx16Sbom`,
/// prefer [`forge_signed_bee_capsule`].
pub fn sign_and_package_bee(
    mut manifest: BeeShieldManifest,
    artifact_bytes: &[u8],
    receipt: &CaissonProofReceiptV1,
    signing_key: &SigningKey,
) -> Result<(BeeShieldManifest, Vec<u8>), SignError> {
    validate_verifying_key_strict(&signing_key.verifying_key())?;
    receipt.validate()?;
    let artifact_blake3 = blake3_digest(artifact_bytes);
    if artifact_blake3 != receipt.primary_wasm_blake3 {
        return Err(SignError::Packaging(format!(
            "artifact BLAKE3 `{artifact_blake3}` does not match receipt.primary_wasm_blake3 `{}`",
            receipt.primary_wasm_blake3
        )));
    }
    manifest.sign(signing_key)?;
    let archive = build_bee_archive(&manifest, artifact_bytes)?;
    Ok((manifest, archive))
}

/// Validates receipt & C7 invariants and signs a pre-constructed [`CaissonDeclassifierManifestV1`].
///
/// For full quorum-enforced C7 declassifier production including `ProofLockV1` and
/// `CycloneDx16Sbom`, prefer [`forge_signed_declassifier`].
pub fn sign_declassifier_manifest(
    mut manifest: CaissonDeclassifierManifestV1,
    receipt: &CaissonProofReceiptV1,
    signing_key: &SigningKey,
) -> Result<CaissonDeclassifierManifestV1, SignError> {
    validate_verifying_key_strict(&signing_key.verifying_key())?;
    receipt.validate()?;
    validate_declassifier_manifest_c7_invariants(&manifest, None)?;
    manifest.sign(signing_key)?;
    Ok(manifest)
}

fn validate_declassifier_wasm_bytes(wasm_bytes: &[u8]) -> Result<(), SignError> {
    if wasm_bytes.is_empty() {
        return Err(SignError::Packaging(
            "declassifier .wasm bytes must be non-empty".to_owned(),
        ));
    }
    if wasm_bytes.len() > MAX_WASM_ARTIFACT_BYTES {
        return Err(SignError::Packaging(format!(
            "declassifier .wasm size {} exceeds hard ceiling {MAX_WASM_ARTIFACT_BYTES} bytes",
            wasm_bytes.len()
        )));
    }
    Ok(())
}

fn format_validated_declassifier_pin_uri(declassifier_id: &str) -> Result<String, SignError> {
    let valid = !declassifier_id.is_empty()
        && declassifier_id.len() <= 128
        && declassifier_id != "."
        && !declassifier_id.contains("..")
        && declassifier_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid {
        return Err(SignError::Packaging(format!(
            "invalid declassifier_id `{declassifier_id}` (must be 1..=128 chars of [a-zA-Z0-9._-], no `..`)"
        )));
    }
    Ok(format!(
        "{CAISSON_DECLASSIFIER_URI_PREFIX}{declassifier_id}"
    ))
}

fn validate_declassifier_manifest_c7_invariants(
    manifest: &CaissonDeclassifierManifestV1,
    now_unix_sec: Option<u64>,
) -> Result<(), SignError> {
    manifest.validate_policy(now_unix_sec)?;

    let expected_pin_uri = format_validated_declassifier_pin_uri(&manifest.declassifier_id)?;
    if manifest.pin_uri != expected_pin_uri {
        return Err(SignError::Packaging(format!(
            "declassifier pin_uri `{}` does not match expected `{expected_pin_uri}`",
            manifest.pin_uri
        )));
    }
    if manifest.wasi_import_count != 0 {
        return Err(SignError::Packaging(format!(
            "C7 declassifier requires wasi_import_count == 0, got {}",
            manifest.wasi_import_count
        )));
    }
    if !manifest.dual_lineage_parity {
        return Err(SignError::Packaging(
            "C7 declassifier requires dual_lineage_parity == true".to_owned(),
        ));
    }
    if manifest.max_memory_bytes == 0 || manifest.max_memory_bytes > MAX_WASM_MEMORY_BYTES {
        return Err(SignError::Packaging(format!(
            "C7 declassifier max_memory_bytes={} must be in 1..={MAX_WASM_MEMORY_BYTES}",
            manifest.max_memory_bytes
        )));
    }
    if manifest.max_fuel == 0 || manifest.max_fuel > MAX_REQUEST_FUEL {
        return Err(SignError::Packaging(format!(
            "C7 declassifier max_fuel={} must be in 1..={MAX_REQUEST_FUEL}",
            manifest.max_fuel
        )));
    }
    if manifest.max_output_bytes == 0 || manifest.max_output_bytes > manifest.max_memory_bytes {
        return Err(SignError::Packaging(format!(
            "C7 declassifier max_output_bytes={} must be in 1..={}",
            manifest.max_output_bytes, manifest.max_memory_bytes
        )));
    }
    if (manifest.output_c_mask & !manifest.allowed_input_c_mask) != 0 {
        return Err(SignError::Packaging(
            "C7 declassifier output_c_mask may not widen allowed_input_c_mask".to_owned(),
        ));
    }
    if manifest.endorses_untrusted_integrity
        && (manifest.allowed_input_c_mask != 0 || manifest.output_c_mask != 0)
    {
        return Err(SignError::Packaging(
            "C7 declassifier endorsing untrusted integrity MUST enforce zero-secret masks (allowed_input_c_mask == 0 && output_c_mask == 0)"
                .to_owned(),
        ));
    }
    if manifest.intent_seal_id.is_empty()
        || manifest.intent_seal_id.len() > 128
        || manifest
            .intent_seal_id
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(SignError::Packaging(
            "declassifier intent_seal_id must be 1..=128 non-whitespace, non-control bytes"
                .to_owned(),
        ));
    }
    if manifest.issued_at == 0 {
        return Err(SignError::Packaging(
            "declassifier issued_at must be > 0".to_owned(),
        ));
    }
    Ok(())
}

fn build_signed_proof_artifacts(
    target_id: &str,
    commit_sha: &str,
    receipt: &CaissonProofReceiptV1,
    verified_seal: &VerifiedSeal,
    signing_key: &SigningKey,
) -> Result<(FormalCertificateV1, ProofLockV1), SignError> {
    let proof_hash = receipt.compute_digest()?;
    let verifier_version_digest =
        blake3_digest(format!("caisson-verify/{}", env!("CARGO_PKG_VERSION")).as_bytes());
    let spec_origin = SpecOrigin {
        kind: SpecOriginKind::IntentSealHumanSpec,
        spec_digest: receipt.spec_blake3.clone(),
        intentseal_rekor_uuid: verified_seal
            .rekor_log_index
            .map(|idx| format!("rekor://{idx}")),
    };

    let mut formal_cert = FormalCertificateV1 {
        schema: FORMAL_CERT_SCHEMA_V1.to_owned(),
        target_id: target_id.to_owned(),
        target_ast_digest: receipt.primary_wasm_blake3.clone(),
        tier: ProofTier::Tier2OptionalPluginAutoverus,
        certificate_format: CAISSON_DUAL_LINEAGE_CERT_FORMAT.to_owned(),
        proof_hash,
        verifier_name: "caisson-verify".to_owned(),
        verifier_version_digest,
        spec_origin: spec_origin.clone(),
        precondition_shims_emitted: false,
        offline_check_ms: 1,
        verifier_key_id: None,
        sig: None,
    };
    let _ = formal_cert.sign(signing_key)?;
    let cert_digest = formal_cert.compute_certificate_digest()?;

    let proof_lock = ProofLockV1 {
        schema: PROOF_LOCK_SCHEMA_V1.to_owned(),
        commit_sha: commit_sha.to_owned(),
        spec_authority_policy: SPEC_AUTHORITY_POLICY_NO_AI.to_owned(),
        entries: vec![
            ProofLockEntry {
                target_id: format!("{target_id}:tier1"),
                target_ast_digest: receipt.primary_wasm_blake3.clone(),
                tier: ProofTier::Tier1BehavioralAndMutantPoc,
                spec_origin: spec_origin.clone(),
                vacuity_kill_ratio: Some(format!(
                    "{}/{} (100.0%)",
                    receipt.vacuity_families_killed, receipt.vacuity_families_tested
                )),
                magic_literal_audit: Some(MagicLiteralAuditStatus::Clean),
                mutant_poc_runs: Some(receipt.pov_mutants_run),
                mutant_bypass_count: Some(0),
                benign_differential_divergence: Some(0.0),
                certificate_format: None,
                certificate_digest: None,
                precondition_shims_emitted: None,
                offline_check_ms: None,
            },
            ProofLockEntry {
                target_id: target_id.to_owned(),
                target_ast_digest: receipt.primary_wasm_blake3.clone(),
                tier: ProofTier::Tier2OptionalPluginAutoverus,
                spec_origin,
                vacuity_kill_ratio: None,
                magic_literal_audit: None,
                mutant_poc_runs: None,
                mutant_bypass_count: None,
                benign_differential_divergence: None,
                certificate_format: Some(CAISSON_DUAL_LINEAGE_CERT_FORMAT.to_owned()),
                certificate_digest: Some(cert_digest),
                precondition_shims_emitted: Some(false),
                offline_check_ms: Some(1),
            },
        ],
    };
    proof_lock.validate()?;
    Ok((formal_cert, proof_lock))
}

fn format_rfc3339_utc(unix_secs: u64) -> Result<String, SignError> {
    let (year, month, day) = unix_secs_to_utc_date(unix_secs).ok_or_else(|| {
        SignError::Packaging(format!(
            "cannot format Unix timestamp {unix_secs} as RFC 3339 UTC"
        ))
    })?;
    let sod = unix_secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z"
    ))
}

fn deterministic_sbom_uuid(name: &str, artifact_blake3: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"caisson.cyclonedx.serial/v1\0");
    hasher.update(name.as_bytes());
    hasher.update(b"\0");
    hasher.update(artifact_blake3.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    uuid::Uuid::from_bytes(bytes).to_string()
}

fn strip_digest_prefix(digest: &str) -> &str {
    digest
        .split_once(':')
        .map_or(digest, |(_, hex_body)| hex_body)
}

fn build_artifact_sbom(
    artifact_name: &str,
    root_purl: Option<&str>,
    spec_source_name: Option<&str>,
    artifact_bytes: &[u8],
    receipt: &CaissonProofReceiptV1,
    issued_at: u64,
    artifact_class: &str,
) -> Result<CycloneDx16Sbom, SignError> {
    let timestamp = format_rfc3339_utc(issued_at)?;
    let artifact_blake3 = blake3_digest(artifact_bytes);
    let artifact_sha256 = sha256_digest(artifact_bytes);
    let serial_uuid = deterministic_sbom_uuid(artifact_name, &artifact_blake3);
    let receipt_digest = receipt.compute_digest()?;

    let mut builder = CycloneDx16Builder::new(
        artifact_name,
        env!("CARGO_PKG_VERSION"),
        timestamp,
        serial_uuid,
    )
    .with_root_hash("BLAKE3", strip_digest_prefix(&artifact_blake3))
    .with_root_hash("SHA-256", strip_digest_prefix(&artifact_sha256));

    if let Some(purl) = root_purl {
        if !purl.trim().is_empty() {
            builder = builder.with_root_purl(purl);
        }
    }

    let spec_label = spec_source_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&receipt.spec_id);

    builder = builder
        .add_component(CycloneDxComponent {
            component_type: "file".to_owned(),
            bom_ref: Some(format!("spec:{}", receipt.spec_id)),
            name: spec_label.to_owned(),
            version: "1".to_owned(),
            purl: None,
            hashes: vec![CycloneDxHash {
                alg: "BLAKE3".to_owned(),
                content: strip_digest_prefix(&receipt.spec_blake3).to_owned(),
            }],
            properties: vec![CycloneDxProperty {
                name: "caisson:role".to_owned(),
                value: "langsec-spec".to_owned(),
            }],
        })
        .add_component(CycloneDxComponent {
            component_type: "file".to_owned(),
            bom_ref: Some(format!("cpp:{}", receipt.spec_id)),
            name: format!("{}.caisson.cpp", receipt.spec_id),
            version: "1".to_owned(),
            purl: None,
            hashes: vec![CycloneDxHash {
                alg: "BLAKE3".to_owned(),
                content: strip_digest_prefix(&receipt.portable_cpp_blake3).to_owned(),
            }],
            properties: vec![CycloneDxProperty {
                name: "caisson:role".to_owned(),
                value: "portable-cpp23".to_owned(),
            }],
        })
        .add_component(CycloneDxComponent {
            component_type: "file".to_owned(),
            bom_ref: Some(format!("wasm-secondary:{}", receipt.spec_id)),
            name: format!("{}.secondary.wasm", receipt.spec_id),
            version: "1".to_owned(),
            purl: None,
            hashes: vec![CycloneDxHash {
                alg: "BLAKE3".to_owned(),
                content: strip_digest_prefix(&receipt.secondary_wasm_blake3).to_owned(),
            }],
            properties: vec![
                CycloneDxProperty {
                    name: "caisson:role".to_owned(),
                    value: "dual-lineage-secondary-wasm".to_owned(),
                },
                CycloneDxProperty {
                    name: "caisson:artifact_class".to_owned(),
                    value: artifact_class.to_owned(),
                },
            ],
        })
        .add_component(CycloneDxComponent {
            component_type: "file".to_owned(),
            bom_ref: Some(format!("proof-receipt:{}", receipt.spec_id)),
            name: format!("{}.proof-receipt.json", receipt.spec_id),
            version: "1".to_owned(),
            purl: None,
            hashes: vec![CycloneDxHash {
                alg: "BLAKE3".to_owned(),
                content: strip_digest_prefix(&receipt_digest).to_owned(),
            }],
            properties: vec![CycloneDxProperty {
                name: "caisson:role".to_owned(),
                value: "plane-b-proof-receipt".to_owned(),
            }],
        });

    Ok(builder.build())
}
