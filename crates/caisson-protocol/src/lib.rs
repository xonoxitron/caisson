//! # `caisson-protocol`
//!
//! Canonical CAISSON & 4-tool quadrilogy wire contracts (`CaissonGuardSpec/v1`,
//! `CaissonFactsReport/v1`, `CaissonDeclassifierManifest/v1`, `CaissonProofReceipt/v1`,
//! `BULKHEAD` `.bee` manifests/archives, `IRONFORGE` `BuildTrustBundle/v1`, `SBM/v1`,
//! `ironforge.proof.lock/v1`, `SARIF 2.1.0`, `CycloneDX 1.6`, and `ContainmentTrigger/v1`).

#![forbid(unsafe_code)]

pub mod bee;
pub mod bundle;
pub mod cyclonedx;
pub mod digest;
pub mod error;
pub mod facts;
pub mod guard;
pub mod incident;
pub mod lineage;
pub mod proof_lock;
pub mod sarif;
pub mod sbm;

pub use intentseal_verify::{
    canonicalize_jcs, canonicalize_jcs_value, canonicalize_jcs_without_keys, JcsError,
    INTENTSEAL_DOMAIN_SEP, INTENTSEAL_SCHEMA_V1,
};

pub use crate::bee::{
    build_bee_archive, extract_bee_archive, is_valid_public_cve_id, parse_iso_date_strict,
    sanitize_bee_entry_path, unix_secs_to_utc_date, BeeBackend, BeeShadowPolicy, BeeShieldManifest,
    ExtractedBeeArchive, BEE_MANIFEST_DOMAIN_SEP, BEE_MANIFEST_SCHEMA_V1, BEE_MAX_CAPSULE_BYTES,
    BEE_MAX_CPU_OVERHEAD_PCT, BEE_MAX_TTL_DAYS, BEE_MAX_TTL_SECS, BEE_MAX_WATCHDOG_DETACH_MS,
    BEE_MEDIA_TYPE_V1,
};
pub use crate::bundle::{
    compute_agent_checksum, compute_bundle_digest, compute_keyid, compute_keyid_from_bytes,
    compute_mcp_root, dsse_pae, pin_declassifier_into_bundle, sign_bundle_dsse, validate_statement,
    verify_bundle_dsse, BuildTrustBundlePredicate, BuildTrustBundleStatement, BulkheadHandoff,
    CaplockHandoff, CognitiveSlsa, DsseEnvelope, DsseKeyResolver, DsseSignature, EuCra2027Dossier,
    ExpectedServiceEdge, KevSymbolEntry, ProofLockRef, SharedDaemonProfile, StaticDsseKeyResolver,
    Subject, VerifiedBundle, AGENT_CHECKSUM_DOMAIN_SEP, BUILD_TRUST_BUNDLE_PREDICATE_V1,
    DSSE_IN_TOTO_PAYLOAD_TYPE, IN_TOTO_STATEMENT_V1,
};
pub use crate::cyclonedx::{
    CycloneDx16Builder, CycloneDx16Sbom, CycloneDxComponent, CycloneDxHash, CycloneDxMetadata,
    CycloneDxProperty, CycloneDxTool, CYCLONEDX_BOM_FORMAT, CYCLONEDX_SCHEMA_URI_1_6,
    CYCLONEDX_SPEC_VERSION,
};
pub use crate::digest::{
    blake3_digest, decode_ed25519_sig_str, encode_ed25519_sig_str, is_valid_blake3_digest,
    is_valid_lowercase_hex, is_valid_prefixed_digest, jcs_blake3_digest, sha256_digest,
    sign_domain_jcs, verify_domain_jcs, BLAKE3_PREFIX, ED25519_SIG_PREFIX, SHA256_PREFIX,
};
pub use crate::error::ProtocolError;
pub use crate::facts::{certify_facts_report, facts_violations_to_sarif, require_certified_facts};
pub use crate::guard::{
    BoresightPovSeedV1, CaissonDeclassifierManifestV1, CaissonFactsReportV1, CaissonGuardSpecV1,
    CaissonProofReceiptV1, DeclassifierFieldSpec, DeclassifierSchemaSpec, DualLineageMode,
    FunctionFact, GuardKind, ResourceBounds, WireRuleSpec, BORESIGHT_POV_SEED_SCHEMA_V1,
    CAISSON_DECLASSIFIER_ABI_V1, CAISSON_DECLASSIFIER_DOMAIN_SEP,
    CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1, CAISSON_FACTS_REPORT_SCHEMA_V1,
    CAISSON_GUARD_SPEC_DOMAIN_SEP, CAISSON_GUARD_SPEC_SCHEMA_V1, CAISSON_PROOF_RECEIPT_DOMAIN_SEP,
    CAISSON_PROOF_RECEIPT_SCHEMA_V1, MAX_FNPTR_TABLE_SIZE, MAX_LINEARITY_RATIO, MAX_POV_MUTANTS,
    MAX_REQUEST_FUEL, MAX_STACK_FRAME_BYTES, MAX_WASM_ARTIFACT_BYTES, MAX_WASM_MEMORY_BYTES,
    MAX_WASM_MEMORY_PAGES, MIN_BENIGN_COHORT_SAMPLES, MIN_POV_MUTANTS, REQUIRED_VACUITY_FAMILIES,
};
pub use crate::incident::{
    build_eu_cra_incident_tar_gz, parse_eu_cra_incident_tar_gz,
    parse_eu_cra_incident_tar_gz_with_limit, CausalSubgraph, CausalSubgraphEdge,
    CausalSubgraphNode, EuCraIncidentBundleV1, OcsfSecurityFinding, ParsedEuCraIncidentArchive,
    PersistenceArtifactKind, PersistenceArtifactRecord, EU_CRA_ARCHIVE_BUNDLE_PATH,
    EU_CRA_ARCHIVE_SUBGRAPH_PATH, EU_CRA_EARLY_WARNING_HOURS, EU_CRA_INCIDENT_DOMAIN_SEP,
    EU_CRA_INCIDENT_SCHEMA_V1, EU_CRA_MAX_ARCHIVE_BYTES, EU_CRA_MAX_ARCHIVE_ENTRIES,
    EU_CRA_REGULATION,
};
pub use crate::lineage::{
    LineageError, LineageTaint, LineageTaintV1, FLAG_CANARY_ON, FLAG_EBDP_OK, FLAG_OOB_SEAL,
    FLAG_SANDBOXED, LINEAGE_BAGGAGE_KEY, LINEAGE_ENV_VAR, LINEAGE_HEADER_NAME, TAINT_C_CLEAN,
    TAINT_C_FIN_LEDGER, TAINT_C_HEALTH_PHI, TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS, TAINT_C_PII,
    TAINT_C_PROD_DB, TAINT_C_PROPRIETARY_SRC, TAINT_C_SSH_KEYS, TAINT_I_INTERNAL_DB, TAINT_I_ROOT,
    TAINT_I_SIGNED, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
pub use crate::proof_lock::{
    FormalCertificateV1, MagicLiteralAuditStatus, ProofLockEntry, ProofLockV1, ProofTier,
    SpecOrigin, SpecOriginKind, CAISSON_DUAL_LINEAGE_CERT_FORMAT, FORMAL_CERT_SCHEMA_V1,
    FORMAL_CERT_SIGNING_DOMAIN_SEP, PROOF_LOCK_SCHEMA_V1, PROOF_LOCK_SIGNING_DOMAIN_SEP,
    SPEC_AUTHORITY_POLICY_NO_AI,
};
pub use crate::sarif::{
    canonical_caisson_rules, compute_sarif_fingerprint, lookup_caisson_rule, SarifArtifactLocation,
    SarifDriver, SarifLevel, SarifLocation, SarifLog, SarifMessage, SarifPhysicalLocation,
    SarifRegion, SarifReportingDescriptor, SarifResult, SarifRun, SarifTool,
    CAISSON_INFORMATION_URI, RULE_CAISSON_DSL_000, RULE_CAISSON_DSL_001, RULE_CAISSON_DSL_002,
    RULE_CAISSON_DSL_003, RULE_CAISSON_DSL_004, RULE_CAISSON_DSL_005, RULE_CAISSON_DSL_006,
    RULE_CAISSON_DSL_007, RULE_CAISSON_DSL_008, RULE_CAISSON_FACTS_001, RULE_CAISSON_FACTS_002,
    RULE_CAISSON_FACTS_003, RULE_CAISSON_FACTS_004, RULE_CAISSON_FACTS_005, RULE_CAISSON_FACTS_006,
    RULE_CAISSON_VERIFY_001, RULE_CAISSON_VERIFY_002, RULE_CAISSON_VERIFY_003,
    RULE_CAISSON_VERIFY_004, RULE_CAISSON_VERIFY_005, RULE_CAISSON_VERIFY_006,
    RULE_CAISSON_WASM_001, RULE_CAISSON_WASM_002, RULE_CAISSON_WASM_003, RULE_CAISSON_WASM_004,
    RULE_CAISSON_WASM_005, SARIF_FINGERPRINT_DOMAIN_SEP, SARIF_FINGERPRINT_KEY_BLAKE3,
    SARIF_SCHEMA_URI_V2_1_0, SARIF_VERSION_2_1_0,
};
pub use crate::sbm::{
    ContainmentTriggerReason, ContainmentTriggerV1, FlowSourceKind, ObservedEdgeV1,
    ObservedSinkKind, SbmBarrier, SbmEntry, SbmGuardedFlow, SbmManifestV1, SbmSink,
    SbmUnguardedFlow, SinkTier, CONTAINMENT_TRIGGER_DOMAIN_SEP, CONTAINMENT_TRIGGER_SCHEMA_V1,
    OCSF_OBSERVED_EDGE_SCHEMA_V1, OCSF_VERSION_V1_3_0, SBM_BARRIER_CAISSON_C7_DECLASSIFIER,
    SBM_BARRIER_CAISSON_LANGSEC_GUARD, SBM_SCHEMA_V1,
};

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;

    #[test]
    fn golden_bee_vector_4d_matches_wire_contracts_v1() {
        let sk = SigningKey::from_bytes(&[0x66; 32]);
        let vk = sk.verifying_key();
        let mut manifest = BeeShieldManifest {
            schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
            shield_id: "bee-cve-2026-41022-openssl-v1".to_owned(),
            cve_id: "CVE-2026-41022".to_owned(),
            kev_catalog_entry: true,
            disclosure_date: "2026-12-18".to_owned(),
            target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
            target_symbols: vec!["SSL_do_handshake".to_owned()],
            target_elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
            enforcement_backend: BeeBackend::EbpfLsm,
            artifact_path: "shield.bpf.o".to_owned(),
            artifact_blake3:
                "blake3:cc77000000000000000000000000000000000000000000000000000000000007".to_owned(),
            predicate_summary:
                "Reject malformed TLS ClientHello extension len > 4096 on SSL_do_handshake"
                    .to_owned(),
            expected_deny_status_codes: vec![400, 403],
            shadow_gate_policy: BeeShadowPolicy {
                min_auth_cohort_samples: 10_000,
                max_benign_divergence_pct: 0.0,
                max_cpu_overhead_pct: 5.0,
                watchdog_detach_ms: 10,
            },
            issued_at: 1_798_234_800,
            expires_at: 1_799_444_400,
            ttl_days: 14,
            publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
            sig: String::new(),
        };
        manifest.sign(&sk).expect("sign Vector 4D");
        assert_eq!(
            manifest.sig,
            "ed25519:base64url:AYq3wCz79XyUnT-xJYsJU_j36ygd68SUeoO3gvycmHSt1GcJBOBtvLPE2UUscTn7IlDCGWscBiBSn7g12SKJAw"
        );
        manifest
            .verify(&vk, Some(1_798_234_800))
            .expect("verify Vector 4D");
    }
}
