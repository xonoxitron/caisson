//! Comprehensive integration & negative security tests for `caisson-sign`.

use std::collections::BTreeMap;

use caisson_protocol::{
    blake3_digest, build_bee_archive, compute_keyid, compute_mcp_root, encode_ed25519_sig_str,
    sign_bundle_dsse, verify_bundle_dsse, BeeBackend, BeeShadowPolicy, BeeShieldManifest,
    BuildTrustBundlePredicate, BuildTrustBundleStatement, BulkheadHandoff, CaissonProofReceiptV1,
    CaplockHandoff, CognitiveSlsa, DualLineageMode, EuCra2027Dossier, ExpectedServiceEdge,
    KevSymbolEntry, MagicLiteralAuditStatus, ProofLockEntry, ProofLockV1, ProofTier,
    SharedDaemonProfile, SpecOrigin, SpecOriginKind, StaticDsseKeyResolver, Subject,
    BEE_MANIFEST_SCHEMA_V1, BUILD_TRUST_BUNDLE_PREDICATE_V1, CAISSON_DECLASSIFIER_DOMAIN_SEP,
    CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1, CAISSON_DUAL_LINEAGE_CERT_FORMAT,
    CAISSON_PROOF_RECEIPT_SCHEMA_V1, IN_TOTO_STATEMENT_V1, MAX_REQUEST_FUEL,
    MAX_WASM_ARTIFACT_BYTES, MAX_WASM_MEMORY_BYTES, PROOF_LOCK_SCHEMA_V1,
    SPEC_AUTHORITY_POLICY_NO_AI,
};
use caisson_sign::{
    derive_oob_device_attestation, export_keyid, export_public_key_hex, forge_signed_bee_capsule,
    forge_signed_declassifier, generate_signing_keypair, generate_signing_keypair_from_seed,
    is_canonical_non_small_order_ed25519_key, load_signing_key_strict,
    load_verifying_key_from_hex_or_path, load_verifying_key_strict, mint_frost_2of3_quorum_seal,
    mint_multisig_2of3_quorum_seal, parse_verifying_key_bytes_strict, parse_verifying_key_hex,
    sign_and_package_bee, sign_declassifier_manifest, update_and_resign_trust_bundle_dsse,
    update_and_sign_trust_bundle, validate_oob_device_attestation, verify_bee_archive_offline,
    verify_declassifier_offline, verify_publication_quorum, verify_publication_quorum_with_policy,
    write_signing_key_0600, write_verifying_key_hex, BeeForgeRequest, DeclassifierForgeRequest,
    FrostQuorumSealParams, SecretKeySeed, SignError, CAISSON_DECLASSIFIER_URI_PREFIX,
};
use ed25519_dalek::{Signer as _, SigningKey};
use intentseal_verify::{
    canonicalize_jcs_without_keys, verify_intent_seal, ActionTier, ActionType, IntentSealError,
    QuorumScheme, StaticKeyResolver, VerifyOptions,
};
use tar::{Archive, Builder, EntryType, Header};
use tempfile::TempDir;

/// Minimal valid WebAssembly v1 module header (empty module: `\0asm\x01\0\0\0`).
const MINIMAL_WASM_BYTES: &[u8] = b"\x00asm\x01\x00\x00\x00";
const ISSUED_AT: u64 = 1_798_234_800; // 2026-12-25T21:40:00Z
const SPEC_DIGEST: &str = "blake3:1111111111111111111111111111111111111111111111111111111111111111";
const CPP_DIGEST: &str = "blake3:2222222222222222222222222222222222222222222222222222222222222222";
const SECONDARY_WASM_DIGEST: &str =
    "blake3:3333333333333333333333333333333333333333333333333333333333333333";
const OUTPUT_SCHEMA_DIGEST: &str =
    "blake3:4444444444444444444444444444444444444444444444444444444444444444";
const FACTS_DIGEST: &str =
    "blake3:5555555555555555555555555555555555555555555555555555555555555555";

fn sample_receipt(primary_wasm: &[u8]) -> CaissonProofReceiptV1 {
    CaissonProofReceiptV1 {
        schema: CAISSON_PROOF_RECEIPT_SCHEMA_V1.to_owned(),
        spec_id: "cve-2026-41022-tls-clienthello".to_owned(),
        spec_blake3: SPEC_DIGEST.to_owned(),
        portable_cpp_blake3: CPP_DIGEST.to_owned(),
        primary_wasm_blake3: blake3_digest(primary_wasm),
        secondary_wasm_blake3: SECONDARY_WASM_DIGEST.to_owned(),
        dual_lineage_mode: DualLineageMode::NativeDualEmitter,
        zero_bit_divergence: true,
        facts_certified: true,
        wasm_gate_passed: true,
        asan_fuzzer_runs: 1000,
        asan_crashes: 0,
        pov_mutants_run: 120,
        pov_mutants_killed: 120,
        pov_bypasses: 0,
        vacuity_families_tested: 8,
        vacuity_families_killed: 8,
        magic_literal_clean: true,
        benign_samples_tested: 10_000,
        benign_divergence_pct: 0.0,
        linearity_ratio_2n_over_n: 1.95,
        max_fuel_observed: 4_200,
        intent_seal_digest: None,
        created_at_unix: ISSUED_AT,
    }
}

fn sample_quorum_params(artifact_digest: &str) -> FrostQuorumSealParams {
    FrostQuorumSealParams {
        seal_id: Some("0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_owned()),
        action_type: ActionType::IronforgeSpecLock,
        requester_sub: "did:caisson:acme:eng-alice".to_owned(),
        signers: vec![
            "did:caisson:acme:eng-alice".to_owned(),
            "did:caisson:acme:sec-bob".to_owned(),
        ],
        device_attestation: None,
        relying_party_origin: "https://caisson.acme.internal".to_owned(),
        resource_uri: "caisson://shield/cve-2026-41022".to_owned(),
        repo_uri: Some("git+https://github.com/acme/payments-api".to_owned()),
        base_anchor_sha: Some("7c11e9a40f82b31d55e0123456789abcdef01234".to_owned()),
        target_commit_sha: Some("a94f82c1e099ab1234567890fedcba9876543210".to_owned()),
        build_trust_bundle_digest: None,
        delta_summary_wysiwys: format!(
            "CAISSON publish artifact {artifact_digest} from spec {SPEC_DIGEST}"
        ),
        allowed_tools: vec!["caisson:forge-bee".to_owned()],
        forbidden_sinks: vec!["ai:spec-authoring".to_owned()],
        behavioral_deltas: vec!["NEW_CAISSON_SHIELD".to_owned()],
        issued_at: ISSUED_AT,
        ttl_sec: 3600,
        rekor_log_index: Some(491_827_341),
    }
}

fn sample_bee_request() -> BeeForgeRequest {
    BeeForgeRequest {
        shield_id: "bee-cve-2026-41022-openssl-v1".to_owned(),
        cve_id: "CVE-2026-41022".to_owned(),
        kev_catalog_entry: true,
        disclosure_date: "2026-12-18".to_owned(),
        target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
        target_symbols: vec!["SSL_do_handshake".to_owned()],
        target_elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
        enforcement_backend: BeeBackend::EnvoyWasm,
        artifact_path: "shield.wasm".to_owned(),
        predicate_summary:
            "Reject malformed TLS ClientHello extension len > 4096 on SSL_do_handshake".to_owned(),
        expected_deny_status_codes: vec![400, 403],
        shadow_gate_policy: BeeShadowPolicy {
            min_auth_cohort_samples: 10_000,
            max_benign_divergence_pct: 0.0,
            max_cpu_overhead_pct: 2.5,
            watchdog_detach_ms: 8,
        },
        issued_at: ISSUED_AT,
        ttl_days: 14,
        publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
        commit_sha: "a94f82c1e099ab1234567890fedcba9876543210".to_owned(),
        spec_source_name: Some("examples/tls_clienthello_guard.csn".to_owned()),
    }
}

fn sample_declassifier_request() -> DeclassifierForgeRequest {
    DeclassifierForgeRequest {
        declassifier_id: "mcp-github-issue-declassifier".to_owned(),
        output_schema_blake3: OUTPUT_SCHEMA_DIGEST.to_owned(),
        allowed_input_c_mask: 0,
        output_c_mask: 0,
        endorses_untrusted_integrity: true,
        max_output_bytes: 512,
        max_memory_bytes: MAX_WASM_MEMORY_BYTES,
        max_fuel: MAX_REQUEST_FUEL,
        wasi_import_count: 0,
        facts_digest: FACTS_DIGEST.to_owned(),
        issued_at: ISSUED_AT,
        expires_at: None,
        publisher_id: None,
        commit_sha: "a94f82c1e099ab1234567890fedcba9876543210".to_owned(),
        spec_source_name: Some("examples/mcp_github_issue_declassifier.csn".to_owned()),
    }
}

fn sample_trust_bundle_statement() -> BuildTrustBundleStatement {
    let mut subject_digest = BTreeMap::new();
    subject_digest.insert(
        "sha256".to_owned(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
    );
    let mut pinned = BTreeMap::new();
    pinned.insert(
        "mcp://github-readonly".to_owned(),
        "blake3:91d4f20000000000000000000000000000000000000000000000000000005c81".to_owned(),
    );
    BuildTrustBundleStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
        predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_owned(),
        subject: vec![Subject {
            name: "oci://registry.acme/payments-api:v4.12.0".to_owned(),
            digest: subject_digest,
        }],
        predicate: BuildTrustBundlePredicate {
            cognitive_slsa: CognitiveSlsa {
                plane_a_diff_digest:
                    "blake3:11a9000000000000000000000000000000000000000000000000000000000001"
                        .to_owned(),
                context_lock_root:
                    "blake3:8f41c0000000000000000000000000000000000000000000000000000000d92a"
                        .to_owned(),
                tr39_prompt_digest:
                    "blake3:4a92e10000000000000000000000000000000000000000000000000000007b03"
                        .to_owned(),
                pkggate_lock_digest:
                    "blake3:5f02000000000000000000000000000000000000000000000000000000000002"
                        .to_owned(),
                allowed_model_digests: vec![
                    "anthropic:claude-opus-5.5@sha256:77b2000000000000000000000000000000000000000000000000000000000001"
                        .to_owned(),
                ],
                plane_b_builder_id: "https://github.com/ironforge-dev/plane-b-runner@v1.4"
                    .to_owned(),
            },
            caplock_handoff: CaplockHandoff {
                pinned_mcp_manifests: pinned,
                tier0_ebdp_sinks: vec!["POST /v2/refund".to_owned()],
                intentseal_refs: vec!["rekor://491827341".to_owned()],
            },
            bulkhead_handoff: BulkheadHandoff {
                elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
                shared_daemon_profile: SharedDaemonProfile {
                    is_multitenant: true,
                    immutable_pools: vec!["tcp://postgres-ledger:5432".to_owned()],
                },
                expected_service_edges: vec![ExpectedServiceEdge {
                    proc: "/app/payments-api".to_owned(),
                    allow_sinks: vec!["tls://postgres-ledger:5432".to_owned()],
                }],
                kev_symbol_map: vec![KevSymbolEntry {
                    purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
                    entry_symbols: vec!["SSL_do_handshake".to_owned()],
                }],
                symbol_digest_map_oci: None,
            },
            proof_lock: None,
            eu_cra_2027_dossier: EuCra2027Dossier {
                regulation: "EU-2024-2847".to_owned(),
                sbom_ref:
                    "cyclonedx-1.6://blake3:aa12000000000000000000000000000000000000000000000000000000000004"
                        .to_owned(),
                sbom_digest: None,
                aibom_ref:
                    "spdx-3.0-ai://blake3:bb34000000000000000000000000000000000000000000000000000000000005"
                        .to_owned(),
                continuous_boundary_delta: "MONOTONIC_ZERO_UNRATIFIED_EXPANSION".to_owned(),
                rekor_uuid:
                    "24296fb24b8ad77a000000000000000000000000000000000000000000000001".to_owned(),
            },
        },
    }
}

// ============================================================================
// 1. Key Hygiene Tests (`keys.rs`)
// ============================================================================

#[test]
fn keypair_generation_zeroizing_export_and_redacted_debug() {
    let kp1 = generate_signing_keypair();
    let kp2 = generate_signing_keypair();
    assert_ne!(kp1.public_key_hex, kp2.public_key_hex);
    assert_eq!(kp1.public_key_hex.len(), 64);
    assert_eq!(
        kp1.public_key_hex,
        export_public_key_hex(&kp1.verifying_key)
    );
    assert_eq!(kp1.keyid, export_keyid(&kp1.verifying_key));
    assert!(kp1.keyid.starts_with("blake3:"));
    assert_eq!(kp1.keyid.len(), 71);

    // Redacted Debug must never expose secret seed hex.
    let secret_hex = kp1.secret.to_hex_zeroizing();
    let dbg_secret = format!("{:?}", kp1.secret);
    let dbg_kp = format!("{kp1:?}");
    assert!(dbg_secret.contains("REDACTED"));
    assert!(!dbg_secret.contains(secret_hex.as_str()));
    assert!(dbg_kp.contains("REDACTED"));
    assert!(!dbg_kp.contains(secret_hex.as_str()));

    // Deterministic seed derivation matches wire_contracts_v1.md Plane-B vector key.
    let det = generate_signing_keypair_from_seed([0x33; 32]).expect("deterministic seed");
    assert_eq!(
        det.public_key_hex,
        "17cb79fb2b4120f2b1ec65e4198d6e08b28e813feb01e4a400839b85e18080ce"
    );
    assert_eq!(
        det.keyid,
        "blake3:af3da09f0f0b45c64f3259fb3870249e810be4383c4c5c89eeeb5f14a2723e51"
    );

    // All-zero seed is strictly rejected.
    assert!(matches!(
        SecretKeySeed::from_bytes([0u8; 32]),
        Err(SignError::KeyHygiene(_))
    ));
    assert!(matches!(
        generate_signing_keypair_from_seed([0u8; 32]),
        Err(SignError::KeyHygiene(_))
    ));
}

#[test]
fn write_signing_key_0600_and_load_strict_roundtrip_and_atomic_overwrite() {
    let dir = TempDir::new().expect("tempdir");
    let key_path = dir.path().join("plane-b.key");
    let kp = generate_signing_keypair_from_seed([0x66; 32]).expect("seed");

    write_signing_key_0600(&key_path, &kp.signing_key).expect("write 0600 key");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::symlink_metadata(&key_path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "signing key must have strict 0600 permissions");
    }

    let loaded = load_signing_key_strict(&key_path).expect("load strict");
    assert_eq!(
        loaded.verifying_key().to_bytes(),
        kp.verifying_key.to_bytes()
    );

    // Overwriting an existing looser-permission regular file MUST atomically restore 0o600.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))
            .expect("loosen perms");
        let kp2 = generate_signing_keypair_from_seed([0x55; 32]).expect("seed2");
        write_signing_key_0600(&key_path, &kp2.signing_key).expect("overwrite with 0600");
        let mode = std::fs::symlink_metadata(&key_path)
            .expect("stat2")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let loaded2 = load_signing_key_strict(&key_path).expect("load overwritten");
        assert_eq!(
            loaded2.verifying_key().to_bytes(),
            kp2.verifying_key.to_bytes()
        );
    }
}

#[cfg(unix)]
#[test]
fn load_signing_key_strict_accepts_raw_32_bytes_and_rejects_loose_unix_perms() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::new().expect("tempdir");
    let raw_path = dir.path().join("raw32.key");
    std::fs::write(&raw_path, [0x44u8; 32]).expect("write raw");
    std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o644)).expect("0644");
    assert!(matches!(
        load_signing_key_strict(&raw_path),
        Err(SignError::KeyHygiene(_))
    ));

    std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o640)).expect("0640");
    assert!(matches!(
        load_signing_key_strict(&raw_path),
        Err(SignError::KeyHygiene(_))
    ));

    std::fs::set_permissions(&raw_path, std::fs::Permissions::from_mode(0o600)).expect("0600");
    let loaded = load_signing_key_strict(&raw_path).expect("load raw 32 bytes at 0600");
    assert_eq!(
        export_public_key_hex(&loaded.verifying_key()),
        "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48"
    );

    // All-zero raw 32-byte file MUST be rejected even at 0o600.
    let zero_path = dir.path().join("zero.key");
    std::fs::write(&zero_path, [0u8; 32]).expect("write zero");
    std::fs::set_permissions(&zero_path, std::fs::Permissions::from_mode(0o600)).expect("0600");
    assert!(matches!(
        load_signing_key_strict(&zero_path),
        Err(SignError::KeyHygiene(_))
    ));
}

#[cfg(unix)]
#[test]
fn write_and_load_reject_leaf_symlinks_and_non_regular_files() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().expect("tempdir");
    let kp = generate_signing_keypair_from_seed([0x22; 32]).expect("seed");
    let real_file = dir.path().join("real.key");
    write_signing_key_0600(&real_file, &kp.signing_key).expect("write real");

    let link_path = dir.path().join("leaf_link.key");
    symlink(&real_file, &link_path).expect("create symlink");

    // Both writing through and loading through a leaf symlink MUST fail.
    let kp2 = generate_signing_keypair_from_seed([0x33; 32]).expect("seed2");
    assert!(matches!(
        write_signing_key_0600(&link_path, &kp2.signing_key),
        Err(SignError::KeyHygiene(_))
    ));
    assert!(matches!(
        load_signing_key_strict(&link_path),
        Err(SignError::KeyHygiene(_))
    ));

    // Original target file must remain untouched.
    let still_original = load_signing_key_strict(&real_file).expect("real still intact");
    assert_eq!(
        still_original.verifying_key().to_bytes(),
        kp.verifying_key.to_bytes()
    );

    // Non-regular target (directory) rejected for both write and load.
    let sub_dir = dir.path().join("not_a_file");
    std::fs::create_dir(&sub_dir).expect("mkdir");
    assert!(matches!(
        write_signing_key_0600(&sub_dir, &kp.signing_key),
        Err(SignError::KeyHygiene(_))
    ));
    assert!(matches!(
        load_signing_key_strict(&sub_dir),
        Err(SignError::KeyHygiene(_))
    ));
}

#[cfg(unix)]
#[test]
fn write_signing_key_0600_rejects_dangling_parent_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().expect("tempdir");
    let nonexistent = dir.path().join("does-not-exist");
    let dangling_parent = dir.path().join("dangling-dir");
    symlink(&nonexistent, &dangling_parent).expect("dangling symlink");

    let kp = generate_signing_keypair_from_seed([0x11; 32]).expect("seed");

    // Direct child of dangling parent symlink rejected.
    let direct_target = dangling_parent.join("signer.key");
    assert!(matches!(
        write_signing_key_0600(&direct_target, &kp.signing_key),
        Err(SignError::KeyHygiene(_))
    ));

    // Nested child under dangling parent symlink also rejected.
    let nested_target = dangling_parent.join("sub").join("signer.key");
    assert!(matches!(
        write_signing_key_0600(&nested_target, &kp.signing_key),
        Err(SignError::KeyHygiene(_))
    ));
    assert!(!nonexistent.exists());
}

#[cfg(unix)]
#[test]
fn write_signing_key_0600_allows_symlinked_parent_dir_like_macos_tmp() {
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    let dir = TempDir::new().expect("tempdir");
    let private_tmp = dir.path().join("private_tmp");
    std::fs::create_dir(&private_tmp).expect("mkdir private_tmp");
    let tmp_symlink = dir.path().join("tmp");
    symlink(&private_tmp, &tmp_symlink).expect("symlink tmp -> private_tmp");

    let kp = generate_signing_keypair_from_seed([0x77; 32]).expect("seed");

    // Direct write under symlinked parent dir succeeds with 0o600.
    let direct_key = tmp_symlink.join("publisher.key");
    write_signing_key_0600(&direct_key, &kp.signing_key)
        .expect("symlinked parent dir like macOS /tmp must be allowed");
    let mode = std::fs::symlink_metadata(&direct_key)
        .expect("stat")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let loaded = load_signing_key_strict(&direct_key).expect("load via symlinked parent");
    assert_eq!(
        loaded.verifying_key().to_bytes(),
        kp.verifying_key.to_bytes()
    );

    // Nested directory creation under symlinked parent dir also succeeds with 0o600.
    let nested_key = tmp_symlink.join("keys").join("nested.key");
    write_signing_key_0600(&nested_key, &kp.signing_key).expect("nested under symlinked parent");
    let nested_loaded = load_signing_key_strict(&nested_key).expect("load nested");
    assert_eq!(
        nested_loaded.verifying_key().to_bytes(),
        kp.verifying_key.to_bytes()
    );
}

#[test]
fn rejects_weak_small_order_and_non_canonical_ed25519_public_keys() {
    // 1. All-zero (y = 0, order 4 torsion)
    assert!(!is_canonical_non_small_order_ed25519_key(&[0u8; 32]));
    assert!(matches!(
        parse_verifying_key_bytes_strict(&[0u8; 32]),
        Err(SignError::KeyHygiene(_))
    ));

    // 2. Identity point (y = 1, order 1 torsion)
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert!(!is_canonical_non_small_order_ed25519_key(&identity));
    assert!(matches!(
        parse_verifying_key_bytes_strict(&identity),
        Err(SignError::KeyHygiene(_))
    ));

    // 3. Order-2 point (y = p - 1)
    let mut order2 = [0xFFu8; 32];
    order2[0] = 0xEC;
    order2[31] = 0x7F;
    assert!(!is_canonical_non_small_order_ed25519_key(&order2));
    assert!(matches!(
        parse_verifying_key_bytes_strict(&order2),
        Err(SignError::KeyHygiene(_))
    ));

    // 4. Non-canonical y = p + 3 >= 2^255 - 19 (valid curve point mod p, non-canonical encoding)
    let mut non_canon = [0xFFu8; 32];
    non_canon[0] = 0xF0;
    non_canon[31] = 0x7F;
    assert!(!is_canonical_non_small_order_ed25519_key(&non_canon));
    assert!(matches!(
        parse_verifying_key_bytes_strict(&non_canon),
        Err(SignError::KeyHygiene(_))
    ));
    assert!(matches!(
        parse_verifying_key_hex(&hex::encode(non_canon)),
        Err(SignError::KeyHygiene(_))
    ));
}

#[test]
fn verifying_key_write_and_load_hex_or_path_roundtrip() {
    let dir = TempDir::new().expect("tempdir");
    let kp = generate_signing_keypair_from_seed([0x66; 32]).expect("seed");
    let pub_path = dir.path().join("publisher.pub");

    write_verifying_key_hex(&pub_path, &kp.verifying_key).expect("write pubkey");

    let from_file = load_verifying_key_strict(&pub_path).expect("load pubkey file");
    assert_eq!(from_file.to_bytes(), kp.verifying_key.to_bytes());

    let from_hex = load_verifying_key_from_hex_or_path(&kp.public_key_hex).expect("from hex");
    assert_eq!(from_hex.to_bytes(), kp.verifying_key.to_bytes());

    let path_str = pub_path.to_str().expect("utf8 path");
    let from_path_spec = load_verifying_key_from_hex_or_path(path_str).expect("from path");
    assert_eq!(from_path_spec.to_bytes(), kp.verifying_key.to_bytes());
}

// ============================================================================
// 2. Quorum Gate & Real FROST 2-of-3 Tests (`quorum.rs`)
// ============================================================================

#[test]
fn mint_frost_2of3_quorum_seal_deterministic_canonical_and_rekor_invariant() {
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let params = sample_quorum_params(&artifact_digest);

    let minted_a =
        mint_frost_2of3_quorum_seal(&params, Some([0x77; 32])).expect("mint FROST 2-of-3 A");
    let minted_b =
        mint_frost_2of3_quorum_seal(&params, Some([0x77; 32])).expect("mint FROST 2-of-3 B");

    // 100% deterministic with fixed seed.
    assert_eq!(minted_a.group_verifying_key, minted_b.group_verifying_key);
    assert_eq!(minted_a.seal.sig, minted_b.seal.sig);
    assert_eq!(minted_a.group_keyid, minted_b.group_keyid);

    // Wire-compatible with wire_contracts_v1.md FROST group key for ChaCha20Rng([0x77; 32])!
    assert_eq!(
        minted_a.group_verifying_key_hex,
        "292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013"
    );

    // Canonical OOB device attestation format (`oob-fido2-screen-token:<16-hex>`).
    assert!(minted_a
        .seal
        .requester
        .device_attestation
        .starts_with("oob-fido2-screen-token:"));
    assert_eq!(
        minted_a.seal.requester.device_attestation.len(),
        "oob-fido2-screen-token:".len() + 16
    );
    validate_oob_device_attestation(&minted_a.seal.requester.device_attestation)
        .expect("canonical OOB device attestation");
    assert_eq!(
        minted_a.seal.requester.device_attestation,
        derive_oob_device_attestation("frost-ed25519", &minted_a.group_verifying_key_hex)
    );

    // Passes both publication quorum gate AND raw intentseal-verify (IRONFORGE/CAPLOCK).
    let opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT + 60),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: Some("https://caisson.acme.internal"),
    };
    let verified =
        verify_publication_quorum(&minted_a.seal, &minted_a.resolver, &opts, &artifact_digest)
            .expect("verify publication quorum");
    assert_eq!(verified.scheme, QuorumScheme::FrostEd25519Sha512);
    assert_eq!(verified.verified_signers.len(), 2);

    // Rekor log index invariance (mutating rekor_log_index preserves signature validity).
    let mut seal_no_rekor = minted_a.seal.clone();
    seal_no_rekor.rekor_log_index = None;
    verify_intent_seal(&seal_no_rekor, &minted_a.resolver, &opts)
        .expect("Rekor log index exclusion invariance");
}

#[test]
fn mint_frost_os_rng_and_multisig_2of3_quorum_seals_verify_with_spec_commitment() {
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let mut params = sample_quorum_params(&artifact_digest);
    params.seal_id = None;

    // 1. OS-CSPRNG FROST 2-of-3 minting & verification with spec digest + runtime origin.
    let minted = mint_frost_2of3_quorum_seal(&params, None).expect("mint FROST with OsRng");
    let verified = verify_publication_quorum_with_policy(
        &minted.seal,
        &minted.resolver,
        Some(ISSUED_AT + 10),
        30,
        Some("https://caisson.acme.internal"),
        &artifact_digest,
        Some(SPEC_DIGEST),
    )
    .expect("verify OsRng FROST with policy");
    assert_eq!(verified.action_tier, ActionTier::Tier0Quorum);

    // 2. Multisig 2-of-3 minting & verification.
    let alice = SigningKey::from_bytes(&[0x11; 32]);
    let bob = SigningKey::from_bytes(&[0x22; 32]);
    let (ms_seal, ms_resolver) =
        mint_multisig_2of3_quorum_seal(&params, &[&alice, &bob], &[0xA5; 32])
            .expect("mint multisig 2-of-3");
    let verified_ms = verify_publication_quorum_with_policy(
        &ms_seal,
        &ms_resolver,
        Some(ISSUED_AT + 10),
        30,
        Some("https://caisson.acme.internal"),
        &artifact_digest,
        Some(SPEC_DIGEST),
    )
    .expect("verify multisig 2-of-3");
    assert_eq!(verified_ms.scheme, QuorumScheme::Ed25519ThresholdMultisig);
}

#[test]
fn quorum_gate_rejects_expired_and_not_yet_valid_seals() {
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let params = sample_quorum_params(&artifact_digest);
    let minted = mint_frost_2of3_quorum_seal(&params, Some([0x77; 32])).expect("mint");

    let expired_opts = VerifyOptions {
        now_unix_sec: Some(minted.seal.exp + 1),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: None,
    };
    assert!(matches!(
        verify_publication_quorum(
            &minted.seal,
            &minted.resolver,
            &expired_opts,
            &artifact_digest
        ),
        Err(SignError::IntentSeal(IntentSealError::Expired { .. }))
    ));

    let early_opts = VerifyOptions {
        now_unix_sec: Some(minted.seal.iat - 31),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: None,
    };
    assert!(matches!(
        verify_publication_quorum(
            &minted.seal,
            &minted.resolver,
            &early_opts,
            &artifact_digest
        ),
        Err(SignError::IntentSeal(IntentSealError::NotYetValid { .. }))
    ));
}

#[test]
fn quorum_gate_rejects_host_tpm_and_malformed_device_attestations() {
    let bad_attestations = [
        "host-tpm:9f3a88c1e0b24d77",
        "HOST-TPM:9f3a88c1e0b24d77",
        "local-touchid:9f3a88c1e0b24d77",
        "workstation:9f3a88c1e0b24d77",
        "browser-webauthn:9f3a88c1e0b24d77",
        "oob-fido2-screen-token:0000000000000000", // all-zero
        "oob-fido2-screen-token:deadbeef",         // < 16 hex chars
        "oob-fido2-screen-token:9f3a88c1e0b24d7",  // odd length
        "oob-fido2-screen-token:9F3A88C1E0B24D77", // uppercase hex
        "unknown-device:9f3a88c1e0b24d77",         // unapproved prefix
        "no-colon-separator",
    ];
    for att in bad_attestations {
        assert!(
            matches!(
                validate_oob_device_attestation(att),
                Err(SignError::QuorumPolicyViolation(_))
            ),
            "expected attestation `{att}` to be rejected"
        );
    }

    // Passing `host-tpm:*` on a minted seal must be rejected by both minter and verifier.
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let mut bad_params = sample_quorum_params(&artifact_digest);
    bad_params.device_attestation = Some("host-tpm:9f3a88c1e0b24d77".to_owned());
    assert!(matches!(
        mint_frost_2of3_quorum_seal(&bad_params, Some([0x77; 32])),
        Err(SignError::QuorumPolicyViolation(_))
    ));

    let good_params = sample_quorum_params(&artifact_digest);
    let mut minted = mint_frost_2of3_quorum_seal(&good_params, Some([0x77; 32])).expect("mint");
    minted.seal.requester.device_attestation = "host-tpm:9f3a88c1e0b24d77".to_owned();
    let opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };
    assert!(matches!(
        verify_publication_quorum(&minted.seal, &minted.resolver, &opts, &artifact_digest),
        Err(SignError::QuorumPolicyViolation(_))
    ));
}

#[test]
fn quorum_gate_rejects_single_signer_non_tier0_and_oob_false() {
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let params = sample_quorum_params(&artifact_digest);
    let minted = mint_frost_2of3_quorum_seal(&params, Some([0x77; 32])).expect("mint");
    let opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    let mut wrong_tier = minted.seal.clone();
    wrong_tier.action_tier = ActionTier::Tier0SingleOob;
    assert!(matches!(
        verify_publication_quorum(&wrong_tier, &minted.resolver, &opts, &artifact_digest),
        Err(SignError::QuorumPolicyViolation(_))
    ));

    let mut single_scheme = minted.seal.clone();
    single_scheme.quorum.scheme = QuorumScheme::Ed25519Single;
    assert!(matches!(
        verify_publication_quorum(&single_scheme, &minted.resolver, &opts, &artifact_digest),
        Err(SignError::QuorumPolicyViolation(_))
    ));

    let mut oob_false = minted.seal.clone();
    oob_false.quorum.oob_verified = false;
    assert!(matches!(
        verify_publication_quorum(&oob_false, &minted.resolver, &opts, &artifact_digest),
        Err(SignError::QuorumPolicyViolation(_))
    ));
}

#[test]
fn quorum_gate_rejects_missing_wysiwys_digest_tampered_constraints_and_origin_mismatch() {
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let params = sample_quorum_params(&artifact_digest);
    let minted = mint_frost_2of3_quorum_seal(&params, Some([0x77; 32])).expect("mint");
    let opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    // Wrong expected artifact digest not committed in WYSIWYS summary.
    let other_digest = blake3_digest(b"different-wasm");
    assert!(matches!(
        verify_publication_quorum(&minted.seal, &minted.resolver, &opts, &other_digest),
        Err(SignError::QuorumPolicyViolation(_))
    ));

    // Empty/non-canonical expected artifact digest must be rejected (cannot trivially match).
    assert!(matches!(
        verify_publication_quorum(&minted.seal, &minted.resolver, &opts, ""),
        Err(SignError::QuorumPolicyViolation(_))
    ));

    // Wrong expected spec digest rejected.
    assert!(matches!(
        verify_publication_quorum_with_policy(
            &minted.seal,
            &minted.resolver,
            Some(ISSUED_AT),
            30,
            None,
            &artifact_digest,
            Some(CPP_DIGEST),
        ),
        Err(SignError::QuorumPolicyViolation(_))
    ));

    // Relying party origin mismatch rejected.
    assert!(matches!(
        verify_publication_quorum_with_policy(
            &minted.seal,
            &minted.resolver,
            Some(ISSUED_AT),
            30,
            Some("https://evil.example"),
            &artifact_digest,
            None,
        ),
        Err(SignError::IntentSeal(
            IntentSealError::RelyingPartyOriginMismatch { .. }
        ))
    ));

    // Tampered constraint_digest rejected.
    let mut tampered = minted.seal.clone();
    tampered.target.constraint_digest = FACTS_DIGEST.to_owned();
    assert!(matches!(
        verify_publication_quorum(&tampered, &minted.resolver, &opts, &artifact_digest),
        Err(SignError::IntentSeal(
            IntentSealError::ConstraintDigestMismatch { .. }
        ))
    ));
}

#[test]
fn quorum_gate_rejects_weak_or_non_canonical_resolved_frost_key() {
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let params = sample_quorum_params(&artifact_digest);
    let minted = mint_frost_2of3_quorum_seal(&params, Some([0x77; 32])).expect("mint");
    let opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    let mut weak_resolver = StaticKeyResolver::new();
    weak_resolver.set_default_frost_group_key([0u8; 32]);
    assert!(matches!(
        verify_publication_quorum(&minted.seal, &weak_resolver, &opts, &artifact_digest),
        Err(SignError::KeyHygiene(_))
    ));

    let mut non_canon_pk = [0xFFu8; 32];
    non_canon_pk[0] = 0xF0;
    non_canon_pk[31] = 0x7F;
    let mut non_canon_resolver = StaticKeyResolver::new();
    non_canon_resolver.set_default_frost_group_key(non_canon_pk);
    assert!(matches!(
        verify_publication_quorum(&minted.seal, &non_canon_resolver, &opts, &artifact_digest),
        Err(SignError::KeyHygiene(_))
    ));
}

// ============================================================================
// 3. `.bee` Capsule Packager & Offline Verifier Tests (`package.rs`)
// ============================================================================

#[test]
fn forge_and_verify_signed_bee_capsule_full_roundtrip_and_bulkhead_tar_layout() {
    let publisher = generate_signing_keypair_from_seed([0x66; 32]).expect("publisher key");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted =
        mint_frost_2of3_quorum_seal(&sample_quorum_params(&artifact_digest), Some([0x77; 32]))
            .expect("mint FROST");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: Some("https://caisson.acme.internal"),
    };

    let forged = forge_signed_bee_capsule(
        &sample_bee_request(),
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .expect("forge signed .bee capsule");

    // Verify exact 2-entry regular-file `.bee` tar layout compatible with BULKHEAD v0.4.0.
    let mut archive = Archive::new(forged.tar_bytes.as_slice());
    let mut entry_paths = Vec::new();
    for entry_res in archive.entries().expect("tar entries") {
        let entry = entry_res.expect("entry");
        assert_eq!(entry.header().entry_type(), EntryType::Regular);
        let p = entry
            .path()
            .expect("path")
            .to_str()
            .expect("utf8")
            .to_owned();
        entry_paths.push(p);
    }
    assert_eq!(entry_paths, vec!["manifest.json", "shield.wasm"]);

    // Zero-trust offline verification succeeds.
    let verified =
        verify_bee_archive_offline(&forged.tar_bytes, &publisher.verifying_key, ISSUED_AT + 120)
            .expect("offline verify .bee");
    assert_eq!(verified.manifest, forged.manifest);
    assert_eq!(verified.artifact_bytes, MINIMAL_WASM_BYTES);
    assert_eq!(verified.tar_blake3, forged.tar_blake3);
    assert_eq!(verified.publisher_keyid, publisher.keyid);

    // Verify emitted FormalCertificateV1 ("caisson-dual-lineage-v1"), ProofLockV1, and CycloneDX 1.6.
    assert_eq!(
        forged.formal_certificate.certificate_format,
        CAISSON_DUAL_LINEAGE_CERT_FORMAT
    );
    forged
        .formal_certificate
        .verify_signature(&publisher.verifying_key)
        .expect("verify formal cert signature");
    forged.proof_lock.validate().expect("proof.lock valid");
    assert_eq!(
        forged.proof_lock.spec_authority_policy,
        SPEC_AUTHORITY_POLICY_NO_AI
    );
    assert_eq!(forged.proof_lock.entries.len(), 2);
    assert!(forged
        .sbom
        .sbom_ref()
        .expect("sbom_ref")
        .starts_with("cyclonedx-1.6://blake3:"));
    assert_eq!(forged.sbom.metadata.timestamp, "2026-12-25T21:40:00Z");
}

#[test]
fn bee_offline_verifier_rejects_tampered_wasm_tampered_manifest_and_wrong_key() {
    let publisher = generate_signing_keypair_from_seed([0x66; 32]).expect("publisher");
    let wrong_pub = generate_signing_keypair_from_seed([0x55; 32]).expect("wrong pub");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted =
        mint_frost_2of3_quorum_seal(&sample_quorum_params(&artifact_digest), Some([0x77; 32]))
            .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    let forged = forge_signed_bee_capsule(
        &sample_bee_request(),
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .expect("forge");

    // 1. Wrong publisher verifying key rejected.
    assert!(
        verify_bee_archive_offline(&forged.tar_bytes, &wrong_pub.verifying_key, ISSUED_AT).is_err()
    );

    // 2. Tampered shield.wasm payload inside tar rejected.
    let mut tampered_wasm = MINIMAL_WASM_BYTES.to_vec();
    tampered_wasm[7] ^= 0xFF;
    let manifest_json = serde_json::to_vec(&forged.manifest).expect("json");
    let tampered_wasm_tar = make_raw_tar(&[
        ("manifest.json", manifest_json.as_slice()),
        ("shield.wasm", tampered_wasm.as_slice()),
    ]);
    assert!(
        verify_bee_archive_offline(&tampered_wasm_tar, &publisher.verifying_key, ISSUED_AT)
            .is_err()
    );

    // 3. Tampered manifest field inside tar rejected (signature mismatch).
    let mut tampered_manifest = forged.manifest.clone();
    tampered_manifest.predicate_summary = "TAMPERED PREDICATE".to_owned();
    let tampered_manifest_json = serde_json::to_vec(&tampered_manifest).expect("json");
    let tampered_manifest_tar = make_raw_tar(&[
        ("manifest.json", tampered_manifest_json.as_slice()),
        ("shield.wasm", MINIMAL_WASM_BYTES),
    ]);
    assert!(verify_bee_archive_offline(
        &tampered_manifest_tar,
        &publisher.verifying_key,
        ISSUED_AT
    )
    .is_err());
}

#[test]
fn bee_forge_rejects_ttl_days_zero_and_fifteen() {
    let publisher = generate_signing_keypair_from_seed([0x66; 32]).expect("publisher");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted =
        mint_frost_2of3_quorum_seal(&sample_quorum_params(&artifact_digest), Some([0x77; 32]))
            .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    let mut ttl_zero = sample_bee_request();
    ttl_zero.ttl_days = 0;
    assert!(forge_signed_bee_capsule(
        &ttl_zero,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());

    let mut ttl_fifteen = sample_bee_request();
    ttl_fifteen.ttl_days = 15;
    assert!(forge_signed_bee_capsule(
        &ttl_fifteen,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());
}

#[test]
fn bee_forge_rejects_invalid_cve_and_future_disclosure_date() {
    let publisher = generate_signing_keypair_from_seed([0x66; 32]).expect("publisher");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted =
        mint_frost_2of3_quorum_seal(&sample_quorum_params(&artifact_digest), Some([0x77; 32]))
            .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    for bad_cve in ["", "INTERNAL-2026-0001", "CVE-26-41022", "CVE-2026-123"] {
        let mut req = sample_bee_request();
        req.cve_id = bad_cve.to_owned();
        assert!(
            forge_signed_bee_capsule(
                &req,
                MINIMAL_WASM_BYTES,
                &receipt,
                &minted.seal,
                &minted.resolver,
                &seal_opts,
                &publisher.signing_key,
            )
            .is_err(),
            "CVE `{bad_cve}` must be rejected"
        );
    }

    // Disclosure date after issued_at (2026-12-25) MUST be rejected.
    let mut future_req = sample_bee_request();
    future_req.disclosure_date = "2026-12-26".to_owned();
    assert!(forge_signed_bee_capsule(
        &future_req,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());
}

#[test]
fn bee_forge_rejects_nonzero_benign_divergence_high_cpu_and_high_watchdog() {
    let publisher = generate_signing_keypair_from_seed([0x66; 32]).expect("publisher");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted =
        mint_frost_2of3_quorum_seal(&sample_quorum_params(&artifact_digest), Some([0x77; 32]))
            .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    let mut bad_div = sample_bee_request();
    bad_div.shadow_gate_policy.max_benign_divergence_pct = 0.01;
    assert!(forge_signed_bee_capsule(
        &bad_div,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());

    let mut bad_cpu = sample_bee_request();
    bad_cpu.shadow_gate_policy.max_cpu_overhead_pct = 5.1;
    assert!(forge_signed_bee_capsule(
        &bad_cpu,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());

    let mut bad_watchdog = sample_bee_request();
    bad_watchdog.shadow_gate_policy.watchdog_detach_ms = 11;
    assert!(forge_signed_bee_capsule(
        &bad_watchdog,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());

    let mut zero_watchdog = sample_bee_request();
    zero_watchdog.shadow_gate_policy.watchdog_detach_ms = 0;
    assert!(forge_signed_bee_capsule(
        &zero_watchdog,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());
}

#[test]
fn bee_forge_rejects_expired_quorum_seal_and_invalid_receipt() {
    let publisher = generate_signing_keypair_from_seed([0x66; 32]).expect("publisher");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted =
        mint_frost_2of3_quorum_seal(&sample_quorum_params(&artifact_digest), Some([0x77; 32]))
            .expect("mint");

    // Expired quorum seal rejected.
    let expired_opts = VerifyOptions {
        now_unix_sec: Some(minted.seal.exp + 5),
        ..VerifyOptions::default()
    };
    assert!(matches!(
        forge_signed_bee_capsule(
            &sample_bee_request(),
            MINIMAL_WASM_BYTES,
            &receipt,
            &minted.seal,
            &minted.resolver,
            &expired_opts,
            &publisher.signing_key,
        ),
        Err(SignError::IntentSeal(IntentSealError::Expired { .. }))
    ));

    // Invalid receipt (non-zero benign divergence) rejected.
    let mut bad_receipt = receipt.clone();
    bad_receipt.benign_divergence_pct = 0.5;
    let ok_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };
    assert!(forge_signed_bee_capsule(
        &sample_bee_request(),
        MINIMAL_WASM_BYTES,
        &bad_receipt,
        &minted.seal,
        &minted.resolver,
        &ok_opts,
        &publisher.signing_key,
    )
    .is_err());

    // Receipt bound to a different primary Wasm artifact rejected.
    let mut mismatched_receipt = receipt;
    mismatched_receipt.primary_wasm_blake3 = SECONDARY_WASM_DIGEST.to_owned();
    assert!(matches!(
        forge_signed_bee_capsule(
            &sample_bee_request(),
            MINIMAL_WASM_BYTES,
            &mismatched_receipt,
            &minted.seal,
            &minted.resolver,
            &ok_opts,
            &publisher.signing_key,
        ),
        Err(SignError::Packaging(_))
    ));
}

#[test]
fn bee_offline_verifier_rejects_expired_capsule_extra_entries_and_tar_symlinks() {
    let publisher = generate_signing_keypair_from_seed([0x66; 32]).expect("publisher");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted =
        mint_frost_2of3_quorum_seal(&sample_quorum_params(&artifact_digest), Some([0x77; 32]))
            .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    let forged = forge_signed_bee_capsule(
        &sample_bee_request(),
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .expect("forge");

    // 1. Expired capsule rejected.
    assert!(verify_bee_archive_offline(
        &forged.tar_bytes,
        &publisher.verifying_key,
        forged.manifest.expires_at + 1
    )
    .is_err());

    // 2. Extra 3rd unmanifested entry rejected.
    let manifest_json = serde_json::to_vec(&forged.manifest).expect("json");
    let extra_entry_tar = make_raw_tar(&[
        ("manifest.json", manifest_json.as_slice()),
        ("shield.wasm", MINIMAL_WASM_BYTES),
        ("evil.txt", b"smuggled"),
    ]);
    assert!(
        verify_bee_archive_offline(&extra_entry_tar, &publisher.verifying_key, ISSUED_AT).is_err()
    );

    // 3. Symlink entry inside tar rejected.
    let mut sym_tar = Vec::new();
    {
        let mut builder = Builder::new(&mut sym_tar);
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Symlink);
        h.set_size(0);
        h.set_mode(0o777);
        h.set_cksum();
        builder
            .append_link(&mut h, "shield.wasm", "/etc/passwd")
            .expect("append symlink");
        builder.finish().expect("finish");
    }
    assert!(verify_bee_archive_offline(&sym_tar, &publisher.verifying_key, ISSUED_AT).is_err());
}

// ============================================================================
// 4. C7 Declassifier & BuildTrustBundle/v1 DSSE Tests (`package.rs`)
// ============================================================================

#[test]
fn forge_and_verify_c7_declassifier_caplock_v04_wire_compat() {
    let publisher = generate_signing_keypair_from_seed([0xC7; 32]).expect("publisher");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let wasm_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted = mint_frost_2of3_quorum_seal(&sample_quorum_params(&wasm_digest), Some([0x77; 32]))
        .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    let forged = forge_signed_declassifier(
        &sample_declassifier_request(),
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .expect("forge C7 declassifier");

    assert_eq!(
        forged.manifest.schema,
        CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1
    );
    assert_eq!(
        forged.manifest.pin_uri,
        format!("{CAISSON_DECLASSIFIER_URI_PREFIX}mcp-github-issue-declassifier")
    );
    assert_eq!(forged.manifest.wasi_import_count, 0);
    assert!(forged.manifest.dual_lineage_parity);
    assert!(forged.manifest.sig.starts_with("ed25519:base64url:"));

    // Strict 17-field CAPLOCK v0.4.0 wire compatibility (optional expires_at & publisher_id omitted).
    let val = serde_json::to_value(&forged.manifest).expect("to_value");
    let obj = val.as_object().expect("json object");
    assert_eq!(obj.len(), 17);
    assert!(!obj.contains_key("expires_at"));
    assert!(!obj.contains_key("publisher_id"));

    // Offline verification succeeds and matches digest.
    let verified = verify_declassifier_offline(
        &forged.manifest,
        MINIMAL_WASM_BYTES,
        &publisher.verifying_key,
        Some(ISSUED_AT),
    )
    .expect("offline verify declassifier");
    assert_eq!(verified.manifest_digest, forged.manifest_digest);
    assert_eq!(verified.wasm_blake3, wasm_digest);
    assert_eq!(verified.publisher_keyid, publisher.keyid);

    // ProofLockV1 & FormalCertificateV1 valid.
    forged.proof_lock.validate().expect("valid proof_lock");
    forged
        .formal_certificate
        .verify_signature(&publisher.verifying_key)
        .expect("valid formal cert");
}

#[test]
fn verify_declassifier_offline_rejects_tampered_manifest_wasm_wrong_key_and_missing_domain_sep() {
    let publisher = generate_signing_keypair_from_seed([0xC7; 32]).expect("publisher");
    let wrong_pub = generate_signing_keypair_from_seed([0x44; 32]).expect("wrong pub");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let wasm_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted = mint_frost_2of3_quorum_seal(&sample_quorum_params(&wasm_digest), Some([0x77; 32]))
        .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    let forged = forge_signed_declassifier(
        &sample_declassifier_request(),
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .expect("forge");

    // 1. Tampered manifest field (max_fuel) rejected.
    let mut tampered_fuel = forged.manifest.clone();
    tampered_fuel.max_fuel = 49_999;
    assert!(verify_declassifier_offline(
        &tampered_fuel,
        MINIMAL_WASM_BYTES,
        &publisher.verifying_key,
        Some(ISSUED_AT)
    )
    .is_err());

    // 2. Tampered Wasm bytes rejected.
    let mut tampered_wasm = MINIMAL_WASM_BYTES.to_vec();
    tampered_wasm[4] = 2;
    assert!(verify_declassifier_offline(
        &forged.manifest,
        &tampered_wasm,
        &publisher.verifying_key,
        Some(ISSUED_AT)
    )
    .is_err());

    // 3. Wrong verifying key rejected.
    assert!(verify_declassifier_offline(
        &forged.manifest,
        MINIMAL_WASM_BYTES,
        &wrong_pub.verifying_key,
        Some(ISSUED_AT)
    )
    .is_err());

    // 4. Signature over raw JCS without domain separator `b"caisson.declassifier.manifest/v1\0"` rejected!
    let jcs = canonicalize_jcs_without_keys(&forged.manifest, &["sig"]).expect("jcs");
    let sig_no_domain = publisher.signing_key.sign(jcs.as_bytes());
    let mut wrong_domain_manifest = forged.manifest.clone();
    wrong_domain_manifest.sig = encode_ed25519_sig_str(&sig_no_domain);
    assert!(verify_declassifier_offline(
        &wrong_domain_manifest,
        MINIMAL_WASM_BYTES,
        &publisher.verifying_key,
        Some(ISSUED_AT)
    )
    .is_err());

    // Confirm domain separator constant matches CAPLOCK v0.4.0 exactly.
    assert_eq!(
        CAISSON_DECLASSIFIER_DOMAIN_SEP,
        b"caisson.declassifier.manifest/v1\0"
    );
}

#[test]
fn forge_declassifier_rejects_c7_policy_and_hard_context_split_violations() {
    let publisher = generate_signing_keypair_from_seed([0xC7; 32]).expect("publisher");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let wasm_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted = mint_frost_2of3_quorum_seal(&sample_quorum_params(&wasm_digest), Some([0x77; 32]))
        .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    // 1. Non-zero WASI imports rejected.
    let mut bad_wasi = sample_declassifier_request();
    bad_wasi.wasi_import_count = 1;
    assert!(forge_signed_declassifier(
        &bad_wasi,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());

    // 2. Hard Context Split violation (endorsing untrusted integrity while carrying PII secret mask).
    let mut bad_hcs = sample_declassifier_request();
    bad_hcs.allowed_input_c_mask = 0x0001; // PII
    bad_hcs.endorses_untrusted_integrity = true;
    assert!(forge_signed_declassifier(
        &bad_hcs,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());

    // 3. Memory ceiling > 1 MiB rejected.
    let mut bad_mem = sample_declassifier_request();
    bad_mem.max_memory_bytes = MAX_WASM_MEMORY_BYTES + 1;
    assert!(forge_signed_declassifier(
        &bad_mem,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());

    // 4. Fuel ceiling > 50,000 rejected.
    let mut bad_fuel = sample_declassifier_request();
    bad_fuel.max_fuel = MAX_REQUEST_FUEL + 1;
    assert!(forge_signed_declassifier(
        &bad_fuel,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());

    // 5. Path-traversal declassifier_id rejected.
    let mut bad_id = sample_declassifier_request();
    bad_id.declassifier_id = "../escape".to_owned();
    assert!(forge_signed_declassifier(
        &bad_id,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());

    // 6. Oversized > 64 KiB Wasm rejected.
    let huge_wasm = vec![0u8; MAX_WASM_ARTIFACT_BYTES + 1];
    assert!(forge_signed_declassifier(
        &sample_declassifier_request(),
        &huge_wasm,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());
}

#[test]
fn update_and_sign_trust_bundle_pins_declassifier_prooflock_and_sbom_dsse() {
    let publisher = generate_signing_keypair_from_seed([0x33; 32]).expect("bundle signer");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let wasm_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted = mint_frost_2of3_quorum_seal(&sample_quorum_params(&wasm_digest), Some([0x77; 32]))
        .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    let forged = forge_signed_declassifier(
        &sample_declassifier_request(),
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .expect("forge declassifier");

    let initial_stmt = sample_trust_bundle_statement();
    let initial_mcp_root =
        compute_mcp_root(&initial_stmt.predicate.caplock_handoff.pinned_mcp_manifests)
            .expect("initial mcp_root");
    let initial_dsse = sign_bundle_dsse(&initial_stmt, &publisher.signing_key).expect("sign init");

    let mut resolver = StaticDsseKeyResolver::new();
    let _ = resolver.insert_verifying_key(publisher.verifying_key.to_bytes());

    let updated = update_and_resign_trust_bundle_dsse(
        &initial_dsse,
        &resolver,
        &forged.manifest,
        Some(&forged.proof_lock),
        Some(&forged.sbom),
        Some("rekor://500000001"),
        &publisher.signing_key,
    )
    .expect("update and resign DSSE trust bundle");

    assert_eq!(
        updated.pin_uri,
        "caisson://declassifier/mcp-github-issue-declassifier"
    );
    assert_ne!(updated.mcp_root, initial_mcp_root);
    assert_eq!(
        updated
            .statement
            .predicate
            .caplock_handoff
            .pinned_mcp_manifests
            .get(&updated.pin_uri)
            .map(String::as_str),
        Some(wasm_digest.as_str())
    );
    assert_eq!(
        updated
            .statement
            .predicate
            .proof_lock
            .as_ref()
            .map(|p| p.verified),
        Some(true)
    );
    let expected_sbom_digest = forged.sbom.compute_digest().expect("sbom digest");
    let expected_sbom_ref = forged.sbom.sbom_ref().expect("sbom ref");
    assert_eq!(updated.sbom_ref, expected_sbom_ref);
    assert_eq!(
        updated.statement.predicate.eu_cra_2027_dossier.sbom_ref,
        expected_sbom_ref
    );
    assert_eq!(
        updated
            .statement
            .predicate
            .eu_cra_2027_dossier
            .sbom_digest
            .as_deref(),
        Some(expected_sbom_digest.as_str())
    );
    assert!(updated
        .statement
        .predicate
        .caplock_handoff
        .intentseal_refs
        .contains(&"rekor://500000001".to_owned()));

    // Verify DSSE PAE envelope independently.
    let verified_dsse = verify_bundle_dsse(&updated.envelope, &resolver).expect("verify DSSE");
    assert_eq!(verified_dsse.bundle_digest, updated.bundle_digest);
    assert_eq!(verified_dsse.statement, updated.statement);
}

#[test]
fn update_trust_bundle_rejects_ai_authored_prooflock_and_tampered_incoming_dsse() {
    let publisher = generate_signing_keypair_from_seed([0x33; 32]).expect("bundle signer");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let wasm_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted = mint_frost_2of3_quorum_seal(&sample_quorum_params(&wasm_digest), Some([0x77; 32]))
        .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    let forged = forge_signed_declassifier(
        &sample_declassifier_request(),
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .expect("forge");

    // 1. AI-authored proof.lock entry MUST be rejected (NO_AI_AUTHORED_SPECS).
    let ai_proof_lock = ProofLockV1 {
        schema: PROOF_LOCK_SCHEMA_V1.to_owned(),
        commit_sha: "abc123".to_owned(),
        spec_authority_policy: SPEC_AUTHORITY_POLICY_NO_AI.to_owned(),
        entries: vec![ProofLockEntry {
            target_id: "ai-guard".to_owned(),
            target_ast_digest: wasm_digest.clone(),
            tier: ProofTier::Tier1BehavioralAndMutantPoc,
            spec_origin: SpecOrigin {
                kind: SpecOriginKind::AiAuthored,
                spec_digest: SPEC_DIGEST.to_owned(),
                intentseal_rekor_uuid: None,
            },
            vacuity_kill_ratio: Some("8/8 (100.0%)".to_owned()),
            magic_literal_audit: Some(MagicLiteralAuditStatus::Clean),
            mutant_poc_runs: Some(100),
            mutant_bypass_count: Some(0),
            benign_differential_divergence: Some(0.0),
            certificate_format: None,
            certificate_digest: None,
            precondition_shims_emitted: None,
            offline_check_ms: None,
        }],
    };
    assert!(update_and_sign_trust_bundle(
        sample_trust_bundle_statement(),
        &forged.manifest,
        Some(&ai_proof_lock),
        None,
        None,
        &publisher.signing_key,
    )
    .is_err());

    // 2. Empty proof.lock entries MUST be rejected.
    let empty_proof_lock = ProofLockV1 {
        schema: PROOF_LOCK_SCHEMA_V1.to_owned(),
        commit_sha: "abc123".to_owned(),
        spec_authority_policy: SPEC_AUTHORITY_POLICY_NO_AI.to_owned(),
        entries: vec![],
    };
    assert!(matches!(
        update_and_sign_trust_bundle(
            sample_trust_bundle_statement(),
            &forged.manifest,
            Some(&empty_proof_lock),
            None,
            None,
            &publisher.signing_key,
        ),
        Err(SignError::Packaging(_))
    ));

    // 3. Tampered incoming DSSE envelope rejected before pinning.
    let initial_stmt = sample_trust_bundle_statement();
    let mut tampered_dsse =
        sign_bundle_dsse(&initial_stmt, &publisher.signing_key).expect("sign init");
    tampered_dsse.payload.replace_range(0..2, "AA");
    let mut resolver = StaticDsseKeyResolver::new();
    let _ = resolver.insert_verifying_key(publisher.verifying_key.to_bytes());
    assert!(update_and_resign_trust_bundle_dsse(
        &tampered_dsse,
        &resolver,
        &forged.manifest,
        None,
        None,
        None,
        &publisher.signing_key,
    )
    .is_err());
}

#[test]
fn golden_bee_vector_4d_offline_verify_matches_wire_contracts_v1() {
    let sk = SigningKey::from_bytes(&[0x66; 32]);
    let vk = sk.verifying_key();
    let payload = b"ebpf-template-bytes-for-vector-4d";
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
        artifact_blake3: blake3_digest(payload),
        predicate_summary:
            "Reject malformed TLS ClientHello extension len > 4096 on SSL_do_handshake".to_owned(),
        expected_deny_status_codes: vec![400, 403],
        shadow_gate_policy: BeeShadowPolicy {
            min_auth_cohort_samples: 10_000,
            max_benign_divergence_pct: 0.0,
            max_cpu_overhead_pct: 5.0,
            watchdog_detach_ms: 10,
        },
        issued_at: ISSUED_AT,
        expires_at: 1_799_444_400,
        ttl_days: 14,
        publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
        sig: String::new(),
    };
    manifest.sign(&sk).expect("sign");
    let tar = build_bee_archive(&manifest, payload).expect("build tar");
    let verified = verify_bee_archive_offline(&tar, &vk, ISSUED_AT).expect("verify offline");
    assert_eq!(verified.publisher_keyid, compute_keyid(&vk));
    assert_eq!(verified.artifact_bytes, payload);
}

#[test]
fn low_level_sign_and_package_helpers_enforce_receipt_and_digest_binding() {
    let sk = SigningKey::from_bytes(&[0x66; 32]);
    let vk = sk.verifying_key();
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);

    let bee_manifest = BeeShieldManifest {
        schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
        shield_id: "bee-helper-v1".to_owned(),
        cve_id: "CVE-2026-41022".to_owned(),
        kev_catalog_entry: true,
        disclosure_date: "2026-12-18".to_owned(),
        target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
        target_symbols: vec!["SSL_do_handshake".to_owned()],
        target_elf_build_ids: vec![],
        enforcement_backend: BeeBackend::EnvoyWasm,
        artifact_path: "shield.wasm".to_owned(),
        artifact_blake3: blake3_digest(MINIMAL_WASM_BYTES),
        predicate_summary: "guard".to_owned(),
        expected_deny_status_codes: vec![400],
        shadow_gate_policy: BeeShadowPolicy {
            min_auth_cohort_samples: 10_000,
            max_benign_divergence_pct: 0.0,
            max_cpu_overhead_pct: 2.0,
            watchdog_detach_ms: 5,
        },
        issued_at: ISSUED_AT,
        expires_at: ISSUED_AT + 7 * 86_400,
        ttl_days: 7,
        publisher_id: "https://shields.bulkhead.dev/kev-feed".to_owned(),
        sig: String::new(),
    };

    let (signed_bee, tar) =
        sign_and_package_bee(bee_manifest.clone(), MINIMAL_WASM_BYTES, &receipt, &sk)
            .expect("sign_and_package_bee");
    let verified = verify_bee_archive_offline(&tar, &vk, ISSUED_AT).expect("verify helper tar");
    assert_eq!(verified.manifest.sig, signed_bee.sig);

    // Mismatched artifact bytes against receipt rejected.
    assert!(sign_and_package_bee(bee_manifest, b"other-bytes", &receipt, &sk).is_err());

    // Low-level C7 declassifier helper works & validates C7 invariants.
    let declass_manifest = caisson_protocol::CaissonDeclassifierManifestV1 {
        schema: CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1.to_owned(),
        declassifier_id: "helper-c7".to_owned(),
        pin_uri: "caisson://declassifier/helper-c7".to_owned(),
        wasm_blake3: blake3_digest(MINIMAL_WASM_BYTES),
        output_schema_blake3: OUTPUT_SCHEMA_DIGEST.to_owned(),
        allowed_input_c_mask: 0,
        output_c_mask: 0,
        endorses_untrusted_integrity: true,
        max_output_bytes: 128,
        max_memory_bytes: MAX_WASM_MEMORY_BYTES,
        max_fuel: MAX_REQUEST_FUEL,
        wasi_import_count: 0,
        dual_lineage_parity: true,
        facts_digest: FACTS_DIGEST.to_owned(),
        intent_seal_id: "seal-123".to_owned(),
        issued_at: ISSUED_AT,
        expires_at: None,
        publisher_id: None,
        sig: String::new(),
    };
    let signed_declass =
        sign_declassifier_manifest(declass_manifest, &receipt, &sk).expect("sign_declassifier");
    verify_declassifier_offline(&signed_declass, MINIMAL_WASM_BYTES, &vk, Some(ISSUED_AT))
        .expect("verify helper declassifier");
}

#[test]
fn mint_frost_quorum_seal_with_explicit_keyset_and_param_validation() {
    use caisson_sign::mint_frost_quorum_seal_with_keyset;
    use intentseal_verify::frost_generate_dealer_keys;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng as _;

    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
    let keyset = frost_generate_dealer_keys(3, 2, &mut rng).expect("dealer keygen");
    let params = sample_quorum_params(&artifact_digest);

    let minted = mint_frost_quorum_seal_with_keyset(&params, &keyset, &mut rng)
        .expect("mint with existing keyset");
    let opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: Some("https://caisson.acme.internal"),
    };
    verify_publication_quorum(&minted.seal, &minted.resolver, &opts, &artifact_digest)
        .expect("verify explicit keyset FROST seal");

    // Duplicate signers rejected.
    let mut dup_params = params.clone();
    dup_params.signers = vec![
        "did:caisson:acme:eng-alice".to_owned(),
        "did:caisson:acme:eng-alice".to_owned(),
    ];
    assert!(matches!(
        mint_frost_2of3_quorum_seal(&dup_params, Some([0x77; 32])),
        Err(SignError::QuorumPolicyViolation(_))
    ));

    // Only 1 signer rejected for 2-of-3 quorum.
    let mut one_signer = params;
    one_signer.signers = vec!["did:caisson:acme:eng-alice".to_owned()];
    assert!(matches!(
        mint_frost_2of3_quorum_seal(&one_signer, Some([0x77; 32])),
        Err(SignError::QuorumPolicyViolation(_))
    ));
}

#[test]
fn bee_rejects_non_flat_envoy_wasm_path_and_oversized_wasm() {
    let publisher = generate_signing_keypair_from_seed([0x66; 32]).expect("publisher");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let artifact_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted =
        mint_frost_2of3_quorum_seal(&sample_quorum_params(&artifact_digest), Some([0x77; 32]))
            .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    // Nested EnvoyWasm path rejected by forge (BULKHEAD v0.4.0 requires flat `*.wasm`).
    let mut nested_req = sample_bee_request();
    nested_req.artifact_path = "nested/shield.wasm".to_owned();
    assert!(forge_signed_bee_capsule(
        &nested_req,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());

    // Non-`.wasm` extension rejected for EnvoyWasm.
    let mut wrong_ext_req = sample_bee_request();
    wrong_ext_req.artifact_path = "shield.bpf.o".to_owned();
    assert!(forge_signed_bee_capsule(
        &wrong_ext_req,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());

    // Oversized > 64 KiB EnvoyWasm artifact rejected.
    let oversized = vec![0u8; MAX_WASM_ARTIFACT_BYTES + 1];
    assert!(forge_signed_bee_capsule(
        &sample_bee_request(),
        &oversized,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .is_err());
}

#[test]
fn verify_declassifier_offline_rejects_expired_manifest_and_mismatched_pin_uri() {
    let publisher = generate_signing_keypair_from_seed([0xC7; 32]).expect("publisher");
    let receipt = sample_receipt(MINIMAL_WASM_BYTES);
    let wasm_digest = blake3_digest(MINIMAL_WASM_BYTES);
    let minted = mint_frost_2of3_quorum_seal(&sample_quorum_params(&wasm_digest), Some([0x77; 32]))
        .expect("mint");
    let seal_opts = VerifyOptions {
        now_unix_sec: Some(ISSUED_AT),
        ..VerifyOptions::default()
    };

    let mut req = sample_declassifier_request();
    req.expires_at = Some(ISSUED_AT + 600);
    let forged = forge_signed_declassifier(
        &req,
        MINIMAL_WASM_BYTES,
        &receipt,
        &minted.seal,
        &minted.resolver,
        &seal_opts,
        &publisher.signing_key,
    )
    .expect("forge expiring declassifier");

    // Valid before expiry.
    verify_declassifier_offline(
        &forged.manifest,
        MINIMAL_WASM_BYTES,
        &publisher.verifying_key,
        Some(ISSUED_AT + 600),
    )
    .expect("valid at exact expiry boundary");

    // Rejected after expiry.
    assert!(verify_declassifier_offline(
        &forged.manifest,
        MINIMAL_WASM_BYTES,
        &publisher.verifying_key,
        Some(ISSUED_AT + 601),
    )
    .is_err());

    // Mismatched pin_uri rejected.
    let mut wrong_pin = forged.manifest;
    wrong_pin.pin_uri = "caisson://declassifier/different-id".to_owned();
    assert!(verify_declassifier_offline(
        &wrong_pin,
        MINIMAL_WASM_BYTES,
        &publisher.verifying_key,
        Some(ISSUED_AT),
    )
    .is_err());
}

fn make_raw_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut builder = Builder::new(&mut out);
        for (name, bytes) in entries {
            let mut h = Header::new_gnu();
            h.set_size(bytes.len() as u64);
            h.set_mode(0o644);
            h.set_mtime(ISSUED_AT);
            h.set_uid(0);
            h.set_gid(0);
            h.set_cksum();
            builder.append_data(&mut h, name, *bytes).expect("append");
        }
        builder.finish().expect("finish");
    }
    out
}
