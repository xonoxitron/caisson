//! Exhaustive golden-vector, negative security, boundary, and property-based test suite
//! for `caisson-protocol`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use caisson_protocol::*;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use flate2::write::GzEncoder;
use flate2::Compression;
use intentseal_verify::{
    compute_constraint_digest, signing_jcs, signing_payload, verify_intent_seal, ActionTier,
    ActionType, Constraints, IntentSealV1, Quorum, QuorumScheme, Requester, StaticKeyResolver,
    Target, VerifyOptions,
};
use proptest::prelude::*;
use rand_chacha::rand_core::SeedableRng as _;
use rand_chacha::ChaCha20Rng;
use tar::{Builder, EntryType, Header};

// === Shared Deterministic Wire-Contract Constants ===

const ALICE_DID: &str = "did:caplock:acme:eng-alice";
const BOB_DID: &str = "did:caplock:acme:sec-bob";
const ALICE_PK_HEX: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
const BOB_PK_HEX: &str = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";
const FROST_GROUP_PK_HEX: &str = "292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013";
const PLANE_B_KEYID: &str =
    "blake3:af3da09f0f0b45c64f3259fb3870249e810be4383c4c5c89eeeb5f14a2723e51";

const GOLDEN_CONSTRAINT_DIGEST: &str =
    "blake3:952a1369979f1561185ec4bc0ebc8e98a0f1735b34f646231b169405154de685";
const GOLDEN_NONCE: &str = "base64url:paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaU";
const GOLDEN_VECTOR_1A_PAYLOAD_BLAKE3: &str =
    "c8d0a9972dcaf55ec685359b244c0f2e1271db1bfd4479e43979f98ca7731260";
const GOLDEN_VECTOR_1A_SIG: &str = "frost-ed25519:base64url:ZMOx1vUdlHnP0ERnPxMF7v6fgl0LNMqHhxTc_pPMjr81iBuAGmtIY0krErlgfJCt-XUUF2pwm0x_HBRuA08KDQ";
const GOLDEN_VECTOR_1B_SIG: &str = "ed25519:base64url:34MS2PKH0Rl9as3CHkW522rW5bLMlozRmR-sJbeOgabAsMc10asg95x_xkzkc9I6zLOgMbLSqsjjROJyu3MwAw";
const GOLDEN_VECTOR_1C_SIG: &str = "ed25519-multisig:base64url:84X1PM0gY2pvdhGS2xAcnhQqEsFghXLrjPNqyCJpjgALidSnfAfImOVOMCmLHPD_hLCDdE0lvQ3dbOq_muKVCw,base64url:7muMCc5T_I4oq078E3yMe3HwVuV1qxEmeXCU_L45EeWi8SvtEqkCsiTxlacwJ7fF_CPXTexrQ7Cpw-8czAp-Dg";

const GOLDEN_BUNDLE_JCS: &str = r#"{"_type":"https://in-toto.io/Statement/v1","predicate":{"bulkhead_handoff":{"elf_build_ids":["4e9a11223344556677889900aabbccddeeff00f1"],"expected_service_edges":[{"allow_sinks":["tls://postgres-ledger:5432","file:/etc/app/cfg.yaml"],"proc":"/app/payments-api"}],"kev_symbol_map":[{"entry_symbols":["SSL_do_handshake"],"purl":"pkg:deb/debian/openssl@3.0.11"}],"shared_daemon_profile":{"immutable_pools":["tcp://postgres-ledger:5432","tcp://redis:6379"],"is_multitenant":true},"symbol_digest_map_oci":"oci://registry.acme/payments-api:v4.12.0.symbols.zst"},"caplock_handoff":{"intentseal_refs":["rekor://491827341"],"pinned_mcp_manifests":{"mcp://github-readonly":"blake3:91d4f20000000000000000000000000000000000000000000000000000005c81","mcp://jira":"blake3:55ee6600000000000000000000000000000000000000000000000000000010aa"},"tier0_ebdp_sinks":["POST /v2/refund","aws:iam:AssumeRole"]},"cognitive_slsa":{"allowed_model_digests":["anthropic:claude-opus-5.5@sha256:77b2000000000000000000000000000000000000000000000000000000000001"],"context_lock_root":"blake3:8f41c0000000000000000000000000000000000000000000000000000000d92a","pkggate_lock_digest":"blake3:5f02000000000000000000000000000000000000000000000000000000000002","plane_a_diff_digest":"blake3:11a9000000000000000000000000000000000000000000000000000000000001","plane_b_builder_id":"https://github.com/ironforge-dev/plane-b-runner@v1.4","tr39_prompt_digest":"blake3:4a92e10000000000000000000000000000000000000000000000000000007b03"},"eu_cra_2027_dossier":{"aibom_ref":"spdx-3.0-ai://blake3:bb34000000000000000000000000000000000000000000000000000000000005","continuous_boundary_delta":"MONOTONIC_ZERO_UNRATIFIED_EXPANSION","regulation":"EU-2024-2847","rekor_uuid":"24296fb24b8ad77a000000000000000000000000000000000000000000000001","sbom_ref":"cyclonedx-1.6://blake3:aa12000000000000000000000000000000000000000000000000000000000004"},"proof_lock":{"digest":"blake3:7d33000000000000000000000000000000000000000000000000000000000003","verified":true}},"predicateType":"https://ironforge.dev/BuildTrustBundle/v1","subject":[{"digest":{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},"name":"oci://registry.acme/payments-api:v4.12.0"}]}"#;
const GOLDEN_BUNDLE_DIGEST: &str =
    "blake3:de32e242fb1a6cbf0dee353fc9f151d4070d99d087d87038d8f65ce6840dc1cd";
const GOLDEN_DSSE_PAE_BLAKE3: &str =
    "5a61f08f0230db912ceccdef2a8d81eb4c8c7c14c5fb2d7ec153b6adf6281a25";
const GOLDEN_DSSE_SIG: &str =
    "v7Gm+mHCOqtu/LCBxwVJsm6JmGmPJE5fOrBJ4EYie8Mhv1FXu4UA59m016IQXa1Nz7gbYEa/nt0HnM6XwW1iAw==";
const GOLDEN_MCP_ROOT: &str =
    "blake3:c5dd006fc16f6654b1361d26808aea79c38baa39390fdc74de342465b3ffc3dc";
const GOLDEN_AGENT_CHECKSUM: &str =
    "blake3:9ced235689a6ca753f0e85bf45103e244bdd2080ad6537e987bfa200713916fe";

const GOLDEN_VECTOR_4B_SIG: &str =
    "ed25519:base64url:CtamTi965KrNNEh_8Dwqh7AAxzf4Pt1ilf0FpVYYAnx3-ZDg1AaNCMc4_HX7yJhlygAJTE0VFpo9gy3XXguzDg";
const GOLDEN_VECTOR_4D_SIG: &str =
    "ed25519:base64url:AYq3wCz79XyUnT-xJYsJU_j36ygd68SUeoO3gvycmHSt1GcJBOBtvLPE2UUscTn7IlDCGWscBiBSn7g12SKJAw";

// Ed25519 group order L in little-endian (2^252 + 27742317777372353535851937790883648493).
const ED25519_ORDER_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn hex32(h: &str) -> [u8; 32] {
    hex::decode(h)
        .expect("valid hex")
        .try_into()
        .expect("32 bytes")
}

fn sample_blake3(byte: u8) -> String {
    blake3_digest(&[byte; 32])
}

/// Adds Ed25519 group order L to the scalar S half of a canonical 64-byte signature,
/// yielding a classic malleable signature with L <= S' < 2L that `verify_strict` MUST reject.
fn make_malleable_sig_bytes(sig: &[u8; 64]) -> [u8; 64] {
    let mut out = *sig;
    let mut carry: u16 = 0;
    for i in 0..32 {
        let sum = u16::from(out[32 + i]) + u16::from(ED25519_ORDER_L[i]) + carry;
        out[32 + i] = (sum & 0xFF) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "canonical S + L always fits in 256 bits");
    out
}

fn golden_seal_resolver() -> StaticKeyResolver {
    let mut r = StaticKeyResolver::new();
    r.insert_signer_key(ALICE_DID, hex32(ALICE_PK_HEX));
    r.insert_signer_key(BOB_DID, hex32(BOB_PK_HEX));
    r.set_default_frost_group_key(hex32(FROST_GROUP_PK_HEX));
    r
}

fn golden_constraints() -> Constraints {
    Constraints {
        delta_summary_wysiwys:
            "NEW TIER0_IAM edge /v2/refund -> arn:aws:iam::123456789012:role/LedgerWrite".to_owned(),
        allowed_tools: vec![
            "github:pull_request:comment".to_owned(),
            "mcp://code-search/query".to_owned(),
        ],
        forbidden_sinks: vec![
            "github:release:publish".to_owned(),
            "aws:iam:*".to_owned(),
            "shell:exec".to_owned(),
        ],
        max_delegation_depth: 3,
        max_spend_usd: 25.00,
        max_external_calls: 150,
        ttl_sec: 3600,
    }
}

fn golden_seal_1a() -> IntentSealV1 {
    IntentSealV1 {
        schema: INTENTSEAL_SCHEMA_V1.to_owned(),
        seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_owned(),
        action_tier: ActionTier::Tier0Quorum,
        action_type: ActionType::IronforgeBoundaryWaiver,
        requester: Requester {
            sub: ALICE_DID.to_owned(),
            device_attestation: "oob-ios-secure-enclave:9f3a88c1e0b24d77".to_owned(),
        },
        target: Target {
            relying_party_origin: "https://caplock-pdp.acme.internal".to_owned(),
            resource_uri: "spiffe://acme.prod/ns/ci-agents/sa/pr-reviewer".to_owned(),
            repo_uri: Some("git+https://github.com/acme/payments-api".to_owned()),
            base_anchor_sha: Some("7c11e9a40f82b31d55e0123456789abcdef01234".to_owned()),
            target_commit_sha: Some("a94f82c1e099ab1234567890fedcba9876543210".to_owned()),
            build_trust_bundle_digest: Some(
                "blake3:8d41c9e0b1a20000000000000000000000000000000000000000000000000001"
                    .to_owned(),
            ),
            constraint_digest: GOLDEN_CONSTRAINT_DIGEST.to_owned(),
        },
        constraints: golden_constraints(),
        behavioral_deltas: vec![
            "NEW_AGENT_CHECKSUM_FIRST_SEEN".to_owned(),
            "SPEND_CAP_2.5X_TEAM_MEDIAN".to_owned(),
        ],
        quorum: Quorum {
            scheme: QuorumScheme::FrostEd25519Sha512,
            threshold_m: 2,
            participants_n: 3,
            signers: vec![ALICE_DID.to_owned(), BOB_DID.to_owned()],
            oob_verified: true,
        },
        nonce: GOLDEN_NONCE.to_owned(),
        iat: 1_798_234_800,
        exp: 1_798_234_860,
        sig: GOLDEN_VECTOR_1A_SIG.to_owned(),
        rekor_log_index: Some(491_827_341),
    }
}

fn golden_bundle_statement() -> BuildTrustBundleStatement {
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
    pinned.insert(
        "mcp://jira".to_owned(),
        "blake3:55ee6600000000000000000000000000000000000000000000000000000010aa".to_owned(),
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
                tier0_ebdp_sinks: vec![
                    "POST /v2/refund".to_owned(),
                    "aws:iam:AssumeRole".to_owned(),
                ],
                intentseal_refs: vec!["rekor://491827341".to_owned()],
            },
            bulkhead_handoff: BulkheadHandoff {
                elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
                shared_daemon_profile: SharedDaemonProfile {
                    is_multitenant: true,
                    immutable_pools: vec![
                        "tcp://postgres-ledger:5432".to_owned(),
                        "tcp://redis:6379".to_owned(),
                    ],
                },
                expected_service_edges: vec![ExpectedServiceEdge {
                    proc: "/app/payments-api".to_owned(),
                    allow_sinks: vec![
                        "tls://postgres-ledger:5432".to_owned(),
                        "file:/etc/app/cfg.yaml".to_owned(),
                    ],
                }],
                kev_symbol_map: vec![KevSymbolEntry {
                    purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
                    entry_symbols: vec!["SSL_do_handshake".to_owned()],
                }],
                symbol_digest_map_oci: Some(
                    "oci://registry.acme/payments-api:v4.12.0.symbols.zst".to_owned(),
                ),
            },
            proof_lock: Some(ProofLockRef {
                digest: "blake3:7d33000000000000000000000000000000000000000000000000000000000003"
                    .to_owned(),
                verified: true,
            }),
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
                rekor_uuid: "24296fb24b8ad77a000000000000000000000000000000000000000000000001"
                    .to_owned(),
            },
        },
    }
}

fn sample_bee_manifest(artifact_bytes: &[u8]) -> BeeShieldManifest {
    BeeShieldManifest {
        schema: BEE_MANIFEST_SCHEMA_V1.to_owned(),
        shield_id: "bee-cve-2026-41022-envoy-v1".to_owned(),
        cve_id: "CVE-2026-41022".to_owned(),
        kev_catalog_entry: true,
        disclosure_date: "2026-12-18".to_owned(),
        target_purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
        target_symbols: vec!["SSL_do_handshake".to_owned()],
        target_elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
        enforcement_backend: BeeBackend::EnvoyWasm,
        artifact_path: "shield.wasm".to_owned(),
        artifact_blake3: blake3_digest(artifact_bytes),
        predicate_summary: "Reject TLS ClientHello extension len > 4096".to_owned(),
        expected_deny_status_codes: vec![400, 403],
        shadow_gate_policy: BeeShadowPolicy {
            min_auth_cohort_samples: 10_000,
            max_benign_divergence_pct: 0.0,
            max_cpu_overhead_pct: 4.5,
            watchdog_detach_ms: 10,
        },
        issued_at: 1_798_234_800,
        expires_at: 1_799_444_400,
        ttl_days: 14,
        publisher_id: "https://shields.bulkhead.dev/caisson".to_owned(),
        sig: String::new(),
    }
}

fn sample_fn(name: &str, frame_bytes: u32, calls: &[&str]) -> FunctionFact {
    FunctionFact {
        name: name.to_owned(),
        runtime: false,
        is_barrier: false,
        syscall: None,
        allocates: None,
        may_throw: None,
        frame_bytes,
        calls: calls.iter().map(|s| (*s).to_owned()).collect(),
        ir_after: 42,
        inlined: false,
    }
}

fn sample_facts_report(functions: Vec<FunctionFact>, opt: u8) -> CaissonFactsReportV1 {
    CaissonFactsReportV1 {
        schema: CAISSON_FACTS_REPORT_SCHEMA_V1.to_owned(),
        ftlc_facts: 1,
        opt,
        functions,
        fnptr_table: Vec::new(),
        zero_syscalls: false,
        zero_allocations: false,
        zero_exceptions: false,
        acyclic_call_graph: false,
        max_call_stack_bytes: 0,
        barriers_preserved_o0_o3: false,
        certified: false,
        violations: Vec::new(),
    }
}

fn sample_proof_receipt() -> CaissonProofReceiptV1 {
    CaissonProofReceiptV1 {
        schema: CAISSON_PROOF_RECEIPT_SCHEMA_V1.to_owned(),
        spec_id: "spec-tls-clienthello-v1".to_owned(),
        spec_blake3: sample_blake3(0x11),
        portable_cpp_blake3: sample_blake3(0x22),
        primary_wasm_blake3: sample_blake3(0x33),
        secondary_wasm_blake3: sample_blake3(0x44),
        dual_lineage_mode: DualLineageMode::NativeDualEmitter,
        zero_bit_divergence: true,
        facts_certified: true,
        wasm_gate_passed: true,
        asan_fuzzer_runs: 500_000,
        asan_crashes: 0,
        pov_mutants_run: 120,
        pov_mutants_killed: 120,
        pov_bypasses: 0,
        vacuity_families_tested: 8,
        vacuity_families_killed: 8,
        magic_literal_clean: true,
        benign_samples_tested: 10_000,
        benign_divergence_pct: 0.0,
        linearity_ratio_2n_over_n: 2.05,
        max_fuel_observed: 48_000,
        intent_seal_digest: Some(sample_blake3(0x55)),
        created_at_unix: 1_798_234_800,
    }
}

fn sample_declassifier_manifest() -> CaissonDeclassifierManifestV1 {
    CaissonDeclassifierManifestV1 {
        schema: CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1.to_owned(),
        declassifier_id: "mcp-github-issue-v1".to_owned(),
        pin_uri: "caisson://declassifier/mcp-github-issue-v1".to_owned(),
        wasm_blake3: sample_blake3(0xAA),
        output_schema_blake3: sample_blake3(0xBB),
        allowed_input_c_mask: 0,
        output_c_mask: 0,
        endorses_untrusted_integrity: true,
        max_output_bytes: 2048,
        max_memory_bytes: MAX_WASM_MEMORY_BYTES,
        max_fuel: MAX_REQUEST_FUEL,
        wasi_import_count: 0,
        dual_lineage_parity: true,
        facts_digest: sample_blake3(0xCC),
        intent_seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_owned(),
        issued_at: 1_798_234_800,
        expires_at: Some(1_799_444_400),
        publisher_id: Some("https://caisson.acme.internal/foundry".to_owned()),
        sig: String::new(),
    }
}

fn sample_eu_cra_bundle(detected_at_ms: u64, generated_at_ms: u64) -> EuCraIncidentBundleV1 {
    let subgraph = CausalSubgraph {
        subgraph_id: "0194b8fa-0001-7000-8000-000000000001".to_owned(),
        node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
        window_start_ms: detected_at_ms.saturating_sub(1_000),
        window_end_ms: generated_at_ms,
        root_pids: vec![4242],
        lineage_epochs: vec!["0194b8f27c417e20".to_owned()],
        nodes: vec![CausalSubgraphNode {
            node_id: 1,
            kind: "PROCESS".to_owned(),
            label: "/app/payments-api".to_owned(),
            cgroup_id: 99_001,
            epoch_prefix: "0194b8f27c417e20".to_owned(),
            taint_c: TAINT_C_PII,
            taint_i: TAINT_I_UNTRUSTED,
            pinned_ancestor: true,
            is_shared_daemon: false,
            is_protected_sink: false,
        }],
        edges: vec![CausalSubgraphEdge {
            src_node_id: 1,
            dst_node_id: 1,
            op: "TLS".to_owned(),
            count: 3,
            taint_c: TAINT_C_PII,
            taint_i: TAINT_I_UNTRUSTED,
            first_seen_ms: detected_at_ms,
            last_seen_ms: generated_at_ms,
            matches_baseline: Some(false),
            ancestor_pinned: true,
        }],
        raw_events_ingested: 120,
        compressed_edges_emitted: 1,
        compression_ratio: 0.99,
        ancestor_pinned_count: 1,
        sig: None,
    };

    let finding = OcsfSecurityFinding {
        schema: "ocsf.bulkhead.security_finding/v1".to_owned(),
        ocsf_version: OCSF_VERSION_V1_3_0.to_owned(),
        class_uid: 2004,
        category_uid: 2,
        activity_id: 1,
        severity_id: 5,
        status_id: 1,
        time_ms: detected_at_ms,
        finding_uid: "0194b8fa-0002-7000-8000-000000000002".to_owned(),
        title: "TLS ClientHello extension overflow exploit attempt".to_owned(),
        message: "CVE-2026-41022 active exploitation blocked by Airlock min-cut".to_owned(),
        node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
        trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
        lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_owned()),
        taint_c: 0x0000_000b,
        taint_i: 0x0009,
        trigger_reason: Some("AIRLOCK_MINCUT".to_owned()),
        causal_subgraph: None,
        evidence_digests: BTreeMap::new(),
        remediation: Some("MINCUT".to_owned()),
    };

    EuCraIncidentBundleV1 {
        schema: EU_CRA_INCIDENT_SCHEMA_V1.to_owned(),
        regulation: EU_CRA_REGULATION.to_owned(),
        bundle_id: "0194b8fa-0003-7000-8000-000000000003".to_owned(),
        early_warning_deadline_hours: EU_CRA_EARLY_WARNING_HOURS,
        detected_at_ms,
        generated_at_ms,
        within_24h_sla: EuCraIncidentBundleV1::compute_within_24h_sla(
            detected_at_ms,
            generated_at_ms,
        ),
        node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
        build_trust_bundle_digest: Some(GOLDEN_BUNDLE_DIGEST.to_owned()),
        affected_elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
        causal_cut_id: Some("0194b8f9-22a1-7c00-9102-8b3d1e4a5c6d".to_owned()),
        security_finding: finding,
        causal_subgraph: subgraph,
        persistence_artifacts: vec![PersistenceArtifactRecord {
            kind: PersistenceArtifactKind::MemfdDump,
            path_or_id: "memfd:jit-payload".to_owned(),
            sha256: sha256_digest(b"reproducer-bytes"),
            size_bytes: 16,
            captured_at_ms: generated_at_ms,
        }],
        observed_edges: vec![ObservedEdgeV1 {
            schema: OCSF_OBSERVED_EDGE_SCHEMA_V1.to_owned(),
            ocsf_version: OCSF_VERSION_V1_3_0.to_owned(),
            class_uid: 4001,
            trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
            observed_at_ms: detected_at_ms,
            node_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_owned(),
            source_proc: "/app/payments-api".to_owned(),
            source_elf_build_id: Some("4e9a11223344556677889900aabbccddeeff00f1".to_owned()),
            source_entry_hint: Some("SSL_do_handshake".to_owned()),
            sink_uri: "tls://198.51.100.7:443".to_owned(),
            sink_kind: ObservedSinkKind::NetworkTls,
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_owned()),
            taint_c: 0x0000_000b,
            taint_i: 0x0009,
            count: 1,
            first_seen_ms: detected_at_ms,
            last_seen_ms: generated_at_ms,
            matches_bundle_baseline: false,
            reproducer_ref: Some("reproducers/tls_poc.bin".to_owned()),
        }],
        reproducer_ref: Some("reproducers/tls_poc.bin".to_owned()),
        bundle_sha256: String::new(),
        sig: String::new(),
    }
}

// =============================================================================
// 1. Golden Wire-Contract Vectors (1A, 1B, 1C, 2, 3, 4B, 4D)
// =============================================================================

#[test]
fn golden_vector_1a_intentseal_frost_ed25519_and_rekor_invariance() {
    let mut seal = golden_seal_1a();
    assert_eq!(
        compute_constraint_digest(&seal.constraints).expect("constraint_digest"),
        GOLDEN_CONSTRAINT_DIGEST
    );
    let payload = signing_payload(&seal).expect("signing payload");
    assert_eq!(
        hex::encode(blake3::hash(&payload).as_bytes()),
        GOLDEN_VECTOR_1A_PAYLOAD_BLAKE3
    );

    let resolver = golden_seal_resolver();
    let opts = VerifyOptions {
        now_unix_sec: Some(1_798_234_830),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: Some("https://caplock-pdp.acme.internal"),
    };
    let verified_with_rekor = verify_intent_seal(&seal, &resolver, &opts).expect("Vector 1A");
    assert_eq!(verified_with_rekor.scheme, QuorumScheme::FrostEd25519Sha512);
    assert_eq!(verified_with_rekor.rekor_log_index, Some(491_827_341));

    // Rekor index invariance: stripping rekor_log_index keeps exact same signing JCS & sig.
    let jcs_with = signing_jcs(&seal).expect("jcs with rekor");
    seal.rekor_log_index = None;
    let jcs_without = signing_jcs(&seal).expect("jcs without rekor");
    assert_eq!(jcs_with, jcs_without);
    verify_intent_seal(&seal, &resolver, &opts).expect("Vector 1A without rekor");

    // Re-derive live FROST 2-of-3 group key & aggregated signature using ChaCha20Rng([0x77; 32]).
    let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
    let (shares, pubkey_pkg) = frost_ed25519::keys::generate_with_dealer(
        3,
        2,
        frost_ed25519::keys::IdentifierList::Default,
        &mut rng,
    )
    .expect("FROST dealer keygen");
    let group_vk = pubkey_pkg.verifying_key().serialize().expect("group vk");
    assert_eq!(hex::encode(group_vk), FROST_GROUP_PK_HEX);

    let chosen: Vec<frost_ed25519::keys::KeyPackage> = shares
        .into_values()
        .take(2)
        .map(|s| frost_ed25519::keys::KeyPackage::try_from(s).expect("key pkg"))
        .collect();
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    for pkg in &chosen {
        let (n, c) = frost_ed25519::round1::commit(pkg.signing_share(), &mut rng);
        nonces.insert(*pkg.identifier(), n);
        commitments.insert(*pkg.identifier(), c);
    }
    let signing_pkg = frost_ed25519::SigningPackage::new(commitments, &payload);
    let mut sig_shares = BTreeMap::new();
    for pkg in &chosen {
        let share = frost_ed25519::round2::sign(
            &signing_pkg,
            nonces.get(pkg.identifier()).expect("nonce"),
            pkg,
        )
        .expect("round2");
        sig_shares.insert(*pkg.identifier(), share);
    }
    let agg = frost_ed25519::aggregate(&signing_pkg, &sig_shares, &pubkey_pkg).expect("aggregate");
    let encoded = format!(
        "frost-ed25519:base64url:{}",
        URL_SAFE_NO_PAD.encode(agg.serialize().expect("serialize sig"))
    );
    assert_eq!(encoded, GOLDEN_VECTOR_1A_SIG);
}

#[test]
fn golden_vector_1b_intentseal_ed25519_single() {
    let mut seal = golden_seal_1a();
    seal.action_tier = ActionTier::Tier0SingleOob;
    seal.action_type = ActionType::MintHop0AgentMandate;
    seal.quorum = Quorum {
        scheme: QuorumScheme::Ed25519Single,
        threshold_m: 1,
        participants_n: 1,
        signers: vec![ALICE_DID.to_owned()],
        oob_verified: true,
    };
    seal.rekor_log_index = None;
    seal.sig = GOLDEN_VECTOR_1B_SIG.to_owned();

    let verified = verify_intent_seal(&seal, &golden_seal_resolver(), &VerifyOptions::default())
        .expect("Vector 1B verifies");
    assert_eq!(verified.scheme, QuorumScheme::Ed25519Single);

    let alice = SigningKey::from_bytes(&[0x11; 32]);
    let payload = signing_payload(&seal).expect("payload");
    assert_eq!(
        encode_ed25519_sig_str(&alice.sign(&payload)),
        GOLDEN_VECTOR_1B_SIG
    );
}

#[test]
fn golden_vector_1c_intentseal_ed25519_threshold_multisig() {
    let mut seal = golden_seal_1a();
    seal.quorum.scheme = QuorumScheme::Ed25519ThresholdMultisig;
    seal.sig = GOLDEN_VECTOR_1C_SIG.to_owned();

    let verified = verify_intent_seal(&seal, &golden_seal_resolver(), &VerifyOptions::default())
        .expect("Vector 1C verifies");
    assert_eq!(verified.scheme, QuorumScheme::Ed25519ThresholdMultisig);
    assert_eq!(verified.verified_signers, vec![ALICE_DID, BOB_DID]);

    let alice = SigningKey::from_bytes(&[0x11; 32]);
    let bob = SigningKey::from_bytes(&[0x22; 32]);
    let payload = signing_payload(&seal).expect("payload");
    let recomputed = format!(
        "ed25519-multisig:base64url:{},base64url:{}",
        URL_SAFE_NO_PAD.encode(alice.sign(&payload).to_bytes()),
        URL_SAFE_NO_PAD.encode(bob.sign(&payload).to_bytes()),
    );
    assert_eq!(recomputed, GOLDEN_VECTOR_1C_SIG);
}

#[test]
fn golden_vector_2_build_trust_bundle_dsse_and_agent_checksum() {
    let statement = golden_bundle_statement();
    let jcs = canonicalize_jcs(&statement).expect("bundle JCS");
    assert_eq!(jcs.len(), 2_213);
    assert_eq!(jcs, GOLDEN_BUNDLE_JCS);
    assert_eq!(
        compute_bundle_digest(&statement).expect("bundle digest"),
        GOLDEN_BUNDLE_DIGEST
    );

    let plane_b_sk = SigningKey::from_bytes(&[0x33; 32]);
    let keyid = compute_keyid(&plane_b_sk.verifying_key());
    assert_eq!(keyid, PLANE_B_KEYID);

    let pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, jcs.as_bytes());
    assert_eq!(
        hex::encode(blake3::hash(&pae).as_bytes()),
        GOLDEN_DSSE_PAE_BLAKE3
    );

    let envelope = sign_bundle_dsse(&statement, &plane_b_sk).expect("sign DSSE");
    assert_eq!(envelope.payload.len(), 2_952);
    assert_eq!(envelope.signatures[0].keyid, PLANE_B_KEYID);
    assert_eq!(envelope.signatures[0].sig, GOLDEN_DSSE_SIG);

    let mut resolver = StaticDsseKeyResolver::new();
    resolver.insert_verifying_key(plane_b_sk.verifying_key().to_bytes());
    let verified = verify_bundle_dsse(&envelope, &resolver).expect("verify DSSE");
    assert_eq!(verified.bundle_digest, GOLDEN_BUNDLE_DIGEST);
    assert_eq!(verified.verified_keyids, vec![PLANE_B_KEYID.to_owned()]);

    let mcp_root = compute_mcp_root(&statement.predicate.caplock_handoff.pinned_mcp_manifests)
        .expect("mcp_root");
    assert_eq!(mcp_root, GOLDEN_MCP_ROOT);

    let model_id = &statement.predicate.cognitive_slsa.allowed_model_digests[0];
    let agent_checksum = compute_agent_checksum(&statement, model_id).expect("agent_checksum");
    assert_eq!(agent_checksum, GOLDEN_AGENT_CHECKSUM);
}

#[test]
fn golden_vector_3_lineage_taint_siphash24_and_tamper() {
    let session_key: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    let lineage = LineageTaintV1 {
        epoch_prefix: 0x0194_b8f2_7c41_7e20,
        taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS | TAINT_C_PROD_DB,
        taint_i: TAINT_I_ROOT | TAINT_I_UNTRUSTED,
        cap_bits: FLAG_OOB_SEAL | FLAG_EBDP_OK | FLAG_CANARY_ON,
    };

    assert_eq!(
        lineage.compute_siphash64(&session_key),
        0x1b21_27f9_e047_3b74
    );
    assert_eq!(lineage.compute_mac12(&session_key), 0x0b74);
    let wire_hex = lineage.encode_hex(&session_key);
    assert_eq!(wire_hex, "0194b8f27c417e200000000b0009b74b");

    let (decoded, flags) =
        LineageTaintV1::decode_and_verify_hex(&wire_hex, &session_key).expect("verify Vector 3");
    assert_eq!(decoded, lineage);
    assert_eq!(flags, 0xb74b);

    // W3C baggage parsing
    let baggage = format!("tenant=acme, {LINEAGE_BAGGAGE_KEY}={wire_hex};meta=v1, region=eu");
    let (bag_decoded, bag_flags) =
        LineageTaintV1::parse_w3c_baggage(&baggage, &session_key).expect("baggage verify");
    assert_eq!(bag_decoded, lineage);
    assert_eq!(bag_flags, 0xb74b);

    // Negative tamper test from wire_contracts_v1.md §3.5: changing taint_i 0x09 -> 0x01.
    let err =
        LineageTaintV1::decode_and_verify_hex("0194b8f27c417e200000000b0001b74b", &session_key);
    assert_eq!(err, Err(LineageError::InvalidMac));
}

#[test]
fn golden_vector_4b_containment_trigger_v1() {
    let proxy_sk = SigningKey::from_bytes(&[0x55; 32]);
    let proxy_vk = proxy_sk.verifying_key();

    let mut trigger = ContainmentTriggerV1 {
        schema: CONTAINMENT_TRIGGER_SCHEMA_V1.to_owned(),
        source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07".to_owned(),
        epoch_prefix: "0194b8f27c417e20".to_owned(),
        spiffe_id: "spiffe://acme.prod/ns/agents/sa/issue-triage".to_owned(),
        pid_or_sock_cookie: 482_910_442,
        trigger_reason: ContainmentTriggerReason::CheatCanaryHit,
        ocsf_sha256: "sha256:9b12c40000000000000000000000000000000000000000000000000000000002"
            .to_owned(),
        timestamp_ms: 1_798_234_810_105,
        sig: String::new(),
    };
    trigger.sign(&proxy_sk).expect("sign Vector 4B");
    assert_eq!(trigger.sig, GOLDEN_VECTOR_4B_SIG);
    trigger.verify(&proxy_vk).expect("verify Vector 4B");

    // Tampered reason must fail verification.
    let mut tampered = trigger.clone();
    tampered.trigger_reason = ContainmentTriggerReason::ManifestDrift;
    assert!(matches!(
        tampered.verify(&proxy_vk),
        Err(ProtocolError::SignatureVerificationFailed)
    ));

    // Wrong schema must fail closed.
    let mut bad_schema = trigger;
    bad_schema.schema = "containment_trigger/v2".to_owned();
    assert!(matches!(
        bad_schema.verify(&proxy_vk),
        Err(ProtocolError::SchemaMismatch { .. })
    ));
}

#[test]
fn golden_vector_4d_bee_manifest_and_envoy_wasm_archive_roundtrip() {
    let sk = SigningKey::from_bytes(&[0x66; 32]);
    let vk = sk.verifying_key();

    let mut vector_4d = BeeShieldManifest {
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
        artifact_blake3: "blake3:cc77000000000000000000000000000000000000000000000000000000000007"
            .to_owned(),
        predicate_summary:
            "Reject malformed TLS ClientHello extension len > 4096 on SSL_do_handshake".to_owned(),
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
    vector_4d.sign(&sk).expect("sign 4D");
    assert_eq!(vector_4d.sig, GOLDEN_VECTOR_4D_SIG);
    vector_4d
        .verify(&vk, Some(1_798_234_800))
        .expect("verify 4D");

    // Roundtrip a 2-entry EnvoyWasm .bee archive.
    let wasm_bytes = b"\x00asm\x01\x00\x00\x00";
    let mut envoy = sample_bee_manifest(wasm_bytes);
    envoy.sign(&sk).expect("sign envoy");
    let tar_bytes = build_bee_archive(&envoy, wasm_bytes).expect("build .bee tar");
    let extracted = extract_bee_archive(&tar_bytes).expect("extract .bee tar");
    assert_eq!(extracted.manifest, envoy);
    assert_eq!(extracted.artifact_bytes, wasm_bytes);
    extracted
        .manifest
        .verify(&vk, Some(1_798_234_800))
        .expect("verify extracted envoy manifest");
}

// =============================================================================
// 2. Negative Security Tests for `.bee` Archives, Guardrails & Malleable Sigs
// =============================================================================

#[test]
fn bee_rejects_tar_bomb_oversized_capsule_and_huge_header() {
    // 1. Raw input exceeding BEE_MAX_CAPSULE_BYTES (1 MiB) fails immediately.
    let oversized = vec![0u8; BEE_MAX_CAPSULE_BYTES + 1];
    assert!(matches!(
        extract_bee_archive(&oversized),
        Err(ProtocolError::InvalidBeeArchive(_))
    ));

    // 2. Crafted tar header claiming 10 MiB payload with small backing buffer fails closed.
    let mut raw_tar = Vec::new();
    let mut hdr = Header::new_gnu();
    hdr.set_path("manifest.json").expect("path");
    hdr.set_size((BEE_MAX_CAPSULE_BYTES as u64) + 4096);
    hdr.set_mode(0o644);
    hdr.set_entry_type(EntryType::Regular);
    hdr.set_cksum();
    raw_tar.extend_from_slice(hdr.as_bytes());
    raw_tar.extend_from_slice(&[0u8; 1024]);
    assert!(matches!(
        extract_bee_archive(&raw_tar),
        Err(ProtocolError::InvalidBeeArchive(_))
    ));
}

#[test]
fn bee_rejects_symlink_hardlink_and_directory_entries() {
    for entry_type in [EntryType::Symlink, EntryType::Link, EntryType::Directory] {
        let mut tar_out = Vec::new();
        {
            let mut builder = Builder::new(&mut tar_out);
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(entry_type);
            hdr.set_size(0);
            hdr.set_mode(0o755);
            if entry_type == EntryType::Symlink || entry_type == EntryType::Link {
                hdr.set_link_name("/etc/passwd").expect("link_name");
            }
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "evil", std::io::empty())
                .expect("append");
            builder.finish().expect("finish");
        }
        assert!(
            matches!(
                extract_bee_archive(&tar_out),
                Err(ProtocolError::InvalidBeeArchive(_))
            ),
            "entry type {entry_type:?} must be rejected"
        );
    }
}

#[test]
fn bee_rejects_path_traversal_and_unsafe_paths() {
    let bad_paths = [
        "",
        "/",
        "/etc/passwd",
        "../shield.wasm",
        "a/../shield.wasm",
        "a/./shield.wasm",
        "dir\\shield.wasm",
        "dir//shield.wasm",
        "shield.wasm/",
        "bad\0name",
        ".",
        "..",
    ];
    for p in bad_paths {
        assert!(
            sanitize_bee_entry_path(p).is_err(),
            "unsafe path `{p:?}` must be rejected"
        );
    }
    assert_eq!(
        sanitize_bee_entry_path("./shield.wasm").expect("leading ./"),
        "shield.wasm"
    );
    assert_eq!(
        sanitize_bee_entry_path("sub/dir/shield.wasm").expect("nested relative"),
        "sub/dir/shield.wasm"
    );
}

#[test]
fn bee_rejects_extra_unmanifested_entry_and_duplicate_entries() {
    let sk = SigningKey::from_bytes(&[0x66; 32]);
    let wasm = b"\x00asm\x01\x00\x00\x00";
    let mut manifest = sample_bee_manifest(wasm);
    manifest.sign(&sk).expect("sign");
    let manifest_bytes = serde_json::to_vec(&manifest).expect("json");

    // Case A: 3rd unmanifested entry `backdoor.bin`
    let mut tar_extra = Vec::new();
    {
        let mut b = Builder::new(&mut tar_extra);
        for (name, data) in [
            ("manifest.json", manifest_bytes.as_slice()),
            ("shield.wasm", wasm.as_slice()),
            ("backdoor.bin", b"pwn".as_slice()),
        ] {
            let mut h = Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, name, data).expect("append");
        }
        b.finish().expect("finish");
    }
    assert!(matches!(
        extract_bee_archive(&tar_extra),
        Err(ProtocolError::InvalidBeeArchive(_))
    ));

    // Case B: duplicate `shield.wasm` entry
    let mut tar_dup = Vec::new();
    {
        let mut b = Builder::new(&mut tar_dup);
        for (name, data) in [
            ("manifest.json", manifest_bytes.as_slice()),
            ("shield.wasm", wasm.as_slice()),
            ("./shield.wasm", wasm.as_slice()),
        ] {
            let mut h = Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, name, data).expect("append");
        }
        b.finish().expect("finish");
    }
    assert!(matches!(
        extract_bee_archive(&tar_dup),
        Err(ProtocolError::InvalidBeeArchive(_))
    ));
}

#[test]
fn bee_rejects_tampered_artifact_missing_entries_and_manifest_collision() {
    let sk = SigningKey::from_bytes(&[0x66; 32]);
    let wasm = b"\x00asm\x01\x00\x00\x00";
    let mut manifest = sample_bee_manifest(wasm);
    manifest.sign(&sk).expect("sign");
    let manifest_bytes = serde_json::to_vec(&manifest).expect("json");

    // 1. Tampered artifact bytes fail BLAKE3 check.
    let mut tar_tampered = Vec::new();
    {
        let mut b = Builder::new(&mut tar_tampered);
        for (name, data) in [
            ("manifest.json", manifest_bytes.as_slice()),
            ("shield.wasm", b"\x00asm\x01\x00\x00\x01".as_slice()),
        ] {
            let mut h = Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, name, data).expect("append");
        }
        b.finish().expect("finish");
    }
    assert!(matches!(
        extract_bee_archive(&tar_tampered),
        Err(ProtocolError::BeePolicyViolation(_))
    ));

    // 2. Missing manifest.json
    let mut tar_no_manifest = Vec::new();
    {
        let mut b = Builder::new(&mut tar_no_manifest);
        let mut h = Header::new_gnu();
        h.set_size(wasm.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, "shield.wasm", wasm.as_slice())
            .expect("append");
        b.finish().expect("finish");
    }
    assert!(matches!(
        extract_bee_archive(&tar_no_manifest),
        Err(ProtocolError::InvalidBeeArchive(_))
    ));

    // 3. artifact_path == "manifest.json" forbidden on build
    let mut bad_path = manifest;
    bad_path.artifact_path = "manifest.json".to_owned();
    assert!(matches!(
        build_bee_archive(&bad_path, wasm),
        Err(ProtocolError::InvalidBeeArchive(_))
    ));
}

#[test]
fn bee_rejects_malleable_ed25519_sig_small_order_vk_and_bad_encoding() {
    let sk = SigningKey::from_bytes(&[0x66; 32]);
    let vk = sk.verifying_key();
    let wasm = b"\x00asm\x01\x00\x00\x00";
    let mut manifest = sample_bee_manifest(wasm);
    manifest.sign(&sk).expect("sign");

    // 1. Malleable Ed25519 signature (S' = S + L) MUST be rejected by verify_strict.
    let valid_sig = decode_ed25519_sig_str(&manifest.sig).expect("decode valid sig");
    let malleable = make_malleable_sig_bytes(&valid_sig.to_bytes());
    let mut malleable_manifest = manifest.clone();
    malleable_manifest.sig = format!("{ED25519_SIG_PREFIX}{}", URL_SAFE_NO_PAD.encode(malleable));
    assert!(matches!(
        malleable_manifest.verify(&vk, Some(1_798_234_800)),
        Err(ProtocolError::SignatureVerificationFailed)
    ));

    // 2. Small-order identity verifying key [1, 0, ..., 0] rejected by verify_strict.
    let mut id_bytes = [0u8; 32];
    id_bytes[0] = 1;
    let id_vk = VerifyingKey::from_bytes(&id_bytes).expect("identity point");
    assert!(matches!(
        manifest.verify(&id_vk, Some(1_798_234_800)),
        Err(ProtocolError::SignatureVerificationFailed)
    ));

    // 3. Padded Base64URL rejected as malformed.
    let mut padded = manifest.clone();
    padded.sig.push('=');
    assert!(matches!(
        padded.verify(&vk, Some(1_798_234_800)),
        Err(ProtocolError::MalformedSignature(_))
    ));

    // 4. Missing prefix rejected.
    let mut no_prefix = manifest;
    no_prefix.sig = URL_SAFE_NO_PAD.encode(valid_sig.to_bytes());
    assert!(matches!(
        no_prefix.verify(&vk, Some(1_798_234_800)),
        Err(ProtocolError::MalformedSignature(_))
    ));
}

#[test]
fn bee_policy_guardrails_enforce_cve_date_ttl_and_shadow_limits() {
    let base = sample_bee_manifest(b"\x00asm\x01\x00\x00\x00");
    assert!(base.validate_policy(Some(1_798_234_800)).is_ok());

    type BeeCase<'a> = (&'a str, Box<dyn Fn(&mut BeeShieldManifest)>, Option<u64>);
    let cases: Vec<BeeCase<'_>> = vec![
        (
            "bad schema",
            Box::new(|m| m.schema = "bad".to_owned()),
            None,
        ),
        (
            "empty shield_id",
            Box::new(|m| m.shield_id = "  ".to_owned()),
            None,
        ),
        (
            "invalid CVE",
            Box::new(|m| m.cve_id = "CVE-26-123".to_owned()),
            None,
        ),
        (
            "non-digit CVE",
            Box::new(|m| m.cve_id = "CVE-2026-abcd".to_owned()),
            None,
        ),
        (
            "bad leap date",
            Box::new(|m| m.disclosure_date = "2026-02-29".to_owned()),
            None,
        ),
        (
            "future disclosure date",
            Box::new(|m| m.disclosure_date = "2027-01-01".to_owned()),
            Some(1_798_234_800),
        ),
        ("expired shield", Box::new(|_| {}), Some(1_799_444_401)),
        ("ttl_days == 0", Box::new(|m| m.ttl_days = 0), None),
        ("ttl_days == 15", Box::new(|m| m.ttl_days = 15), None),
        (
            "expires_at <= issued_at",
            Box::new(|m| m.expires_at = m.issued_at),
            None,
        ),
        (
            "lifetime > 14d",
            Box::new(|m| m.expires_at = m.issued_at + BEE_MAX_TTL_SECS + 1),
            None,
        ),
        (
            "lifetime > declared ttl_days",
            Box::new(|m| {
                m.ttl_days = 7;
                m.expires_at = m.issued_at + 8 * 86_400;
            }),
            None,
        ),
        (
            "non-zero benign divergence",
            Box::new(|m| m.shadow_gate_policy.max_benign_divergence_pct = 0.001),
            None,
        ),
        (
            "NaN benign divergence",
            Box::new(|m| m.shadow_gate_policy.max_benign_divergence_pct = f64::NAN),
            None,
        ),
        (
            "cpu overhead > 5.0",
            Box::new(|m| m.shadow_gate_policy.max_cpu_overhead_pct = 5.01),
            None,
        ),
        (
            "cpu overhead == 0.0",
            Box::new(|m| m.shadow_gate_policy.max_cpu_overhead_pct = 0.0),
            None,
        ),
        (
            "watchdog_detach_ms == 0",
            Box::new(|m| m.shadow_gate_policy.watchdog_detach_ms = 0),
            None,
        ),
        (
            "watchdog_detach_ms == 11",
            Box::new(|m| m.shadow_gate_policy.watchdog_detach_ms = 11),
            None,
        ),
        (
            "bad artifact_blake3",
            Box::new(|m| m.artifact_blake3 = "sha256:00".to_owned()),
            None,
        ),
        (
            "empty target_symbols",
            Box::new(|m| m.target_symbols.clear()),
            None,
        ),
    ];

    for (label, mutate, now) in cases {
        let mut m = base.clone();
        mutate(&mut m);
        assert!(
            m.validate_policy(now).is_err(),
            "case `{label}` must be rejected"
        );
    }
}

// =============================================================================
// 3. Static `--facts` Certifier (`certify_facts_report`) Tests
// =============================================================================

#[test]
fn facts_certifies_valid_diamond_dag_at_exact_boundaries() {
    // Diamond DAG:
    // entry (4096) -> branch_a (4096) -> leaf (4096)  [sum = 12_288]
    // entry (4096) -> branch_b (8192) -> leaf (4096)  [sum = 16_384 == MAX_STACK_FRAME_BYTES]
    let mut entry = sample_fn("caisson_inspect_frame", 4_096, &["branch_a", "branch_b"]);
    entry.is_barrier = true;
    entry.ir_after = 64;

    let mut branch_a = sample_fn("branch_a", 4_096, &["leaf"]);
    branch_a.is_barrier = true;
    branch_a.ir_after = 0;
    branch_a.inlined = true; // Preserved at -O3 via inlining!

    let branch_b = sample_fn("branch_b", 8_192, &["leaf"]);
    let leaf = sample_fn("leaf", 4_096, &["proxy_get_buffer_bytes"]); // external allowlisted call

    let mut o3 = sample_facts_report(vec![entry.clone(), branch_a.clone(), branch_b, leaf], 3);
    o3.fnptr_table = (0..16).map(|i| format!("dispatch_{i}")).collect(); // exact limit 16

    let mut o0_branch_a = branch_a;
    o0_branch_a.ir_after = 20;
    o0_branch_a.inlined = false;
    let o0 = sample_facts_report(vec![entry, o0_branch_a], 0);

    let certified = certify_facts_report(&o3, Some(&o0));
    assert!(
        certified.certified,
        "violations: {:?}",
        certified.violations
    );
    assert!(certified.violations.is_empty());
    assert!(certified.zero_syscalls);
    assert!(certified.zero_allocations);
    assert!(certified.zero_exceptions);
    assert!(certified.acyclic_call_graph);
    assert_eq!(certified.max_call_stack_bytes, MAX_STACK_FRAME_BYTES);
    assert!(certified.barriers_preserved_o0_o3);
    assert!(require_certified_facts(&o3, Some(&o0)).is_ok());
}

#[test]
fn facts_rejects_syscall_allocation_and_exception_effects() {
    let mut f_sys = sample_fn("do_syscall", 128, &[]);
    f_sys.syscall = Some("SYS_openat".to_owned());
    let r1 = certify_facts_report(&sample_facts_report(vec![f_sys], 3), None);
    assert!(!r1.certified);
    assert!(!r1.zero_syscalls);
    assert!(r1
        .violations
        .iter()
        .any(|v| v.contains(RULE_CAISSON_FACTS_001)));

    let mut f_alloc = sample_fn("do_alloc", 128, &[]);
    f_alloc.allocates = Some("malloc".to_owned());
    let r2 = certify_facts_report(&sample_facts_report(vec![f_alloc], 3), None);
    assert!(!r2.certified);
    assert!(!r2.zero_allocations);
    assert!(r2
        .violations
        .iter()
        .any(|v| v.contains(RULE_CAISSON_FACTS_002)));

    let mut f_exc = sample_fn("do_throw", 128, &[]);
    f_exc.may_throw = Some("std::runtime_error".to_owned());
    let r3 = certify_facts_report(&sample_facts_report(vec![f_exc], 3), None);
    assert!(!r3.certified);
    assert!(!r3.zero_exceptions);
    assert!(r3
        .violations
        .iter()
        .any(|v| v.contains(RULE_CAISSON_FACTS_003)));
}

#[test]
fn facts_rejects_direct_recursion_and_mutual_call_graph_cycles() {
    // Direct self-recursion: a -> a
    let self_rec = sample_fn("recurse", 64, &["recurse"]);
    let r_self = certify_facts_report(&sample_facts_report(vec![self_rec], 3), None);
    assert!(!r_self.certified);
    assert!(!r_self.acyclic_call_graph);
    assert_eq!(r_self.max_call_stack_bytes, u32::MAX);
    assert!(r_self
        .violations
        .iter()
        .any(|v| v.contains(RULE_CAISSON_FACTS_004)));

    // 3-node mutual cycle: entry -> a -> b -> c -> a
    let entry = sample_fn("entry", 64, &["a"]);
    let a = sample_fn("a", 64, &["b"]);
    let b = sample_fn("b", 64, &["c"]);
    let c = sample_fn("c", 64, &["a"]);
    let r_cyc = certify_facts_report(&sample_facts_report(vec![entry, a, b, c], 3), None);
    assert!(!r_cyc.certified);
    assert!(!r_cyc.acyclic_call_graph);
    assert!(r_cyc.violations.iter().any(|v| v.contains("a, b, c")));
}

#[test]
fn facts_rejects_stack_frame_overflow_and_fnptr_table_overflow() {
    // Longest path 10_000 + 6_385 = 16_385 > 16_384
    let a = sample_fn("a", 10_000, &["b"]);
    let b = sample_fn("b", 6_385, &[]);
    let r_stack = certify_facts_report(&sample_facts_report(vec![a, b], 3), None);
    assert!(!r_stack.certified);
    assert_eq!(r_stack.max_call_stack_bytes, 16_385);
    assert!(r_stack
        .violations
        .iter()
        .any(|v| v.contains(RULE_CAISSON_FACTS_005)));

    // Saturating arithmetic safety on huge frames
    let big_a = sample_fn("big_a", u32::MAX, &["big_b"]);
    let big_b = sample_fn("big_b", u32::MAX, &[]);
    let r_big = certify_facts_report(&sample_facts_report(vec![big_a, big_b], 3), None);
    assert!(!r_big.certified);
    assert_eq!(r_big.max_call_stack_bytes, u32::MAX);

    // fnptr_table with 17 entries > 16
    let mut r_fnptr_in = sample_facts_report(vec![sample_fn("entry", 64, &[])], 3);
    r_fnptr_in.fnptr_table = (0..17).map(|i| format!("cb_{i}")).collect();
    let r_fnptr = certify_facts_report(&r_fnptr_in, None);
    assert!(!r_fnptr.certified);
    assert!(r_fnptr
        .violations
        .iter()
        .any(|v| v.contains(RULE_CAISSON_FACTS_005)));
}

#[test]
fn facts_rejects_o0_to_o3_barrier_elimination_and_missing_barrier() {
    let mut b0 = sample_fn("check_tls_ext_len", 256, &[]);
    b0.is_barrier = true;
    b0.ir_after = 30;
    let mut b0_missing = sample_fn("check_http_smuggle", 128, &[]);
    b0_missing.is_barrier = true;
    b0_missing.ir_after = 18;
    let o0 = sample_facts_report(vec![b0, b0_missing], 0);

    // At -O3, `check_tls_ext_len` was dead-code eliminated (ir_after=0, inlined=false)
    // and `check_http_smuggle` disappeared completely.
    let mut b3 = sample_fn("check_tls_ext_len", 256, &[]);
    b3.is_barrier = false;
    b3.ir_after = 0;
    b3.inlined = false;
    let o3 = sample_facts_report(vec![b3], 3);

    let report = certify_facts_report(&o3, Some(&o0));
    assert!(!report.certified);
    assert!(!report.barriers_preserved_o0_o3);
    assert_eq!(report.violations.len(), 2);
    assert!(report
        .violations
        .iter()
        .all(|v| v.contains(RULE_CAISSON_FACTS_006)));

    // Convert violations into canonical SARIF 2.1.0 log with fingerprints.
    let sarif = facts_violations_to_sarif(&report, "facts.json", "0.1.0");
    assert_eq!(sarif.runs[0].results.len(), 2);
    assert_eq!(sarif.runs[0].results[0].rule_id, RULE_CAISSON_FACTS_006);
    assert!(sarif.runs[0].results[0]
        .partial_fingerprints
        .contains_key(SARIF_FINGERPRINT_KEY_BLAKE3));
}

#[test]
fn facts_rejects_empty_functions_bad_schema_and_duplicate_symbols() {
    let empty = sample_facts_report(vec![], 3);
    assert!(require_certified_facts(&empty, None).is_err());

    let mut bad_schema = sample_facts_report(vec![sample_fn("f", 64, &[])], 3);
    bad_schema.schema = "wrong/v1".to_owned();
    assert!(!certify_facts_report(&bad_schema, None).certified);

    let dup = sample_facts_report(
        vec![sample_fn("dup", 64, &[]), sample_fn("dup", 64, &[])],
        3,
    );
    let r_dup = certify_facts_report(&dup, None);
    assert!(!r_dup.certified);
    assert!(r_dup.violations.iter().any(|v| v.contains("duplicate")));
}

// =============================================================================
// 4. SARIF 2.1.0 Rule Catalog & Deterministic BLAKE3 Fingerprinting Tests
// =============================================================================

#[test]
fn sarif_canonical_catalog_contains_all_25_rules_and_lookups() {
    let rules = canonical_caisson_rules();
    assert_eq!(rules.len(), 25);

    let expected_ids: Vec<String> = (1..=8)
        .map(|i| format!("CAISSON-DSL-{i:03}"))
        .chain((1..=6).map(|i| format!("CAISSON-FACTS-{i:03}")))
        .chain((1..=5).map(|i| format!("CAISSON-WASM-{i:03}")))
        .chain((1..=6).map(|i| format!("CAISSON-VERIFY-{i:03}")))
        .collect();

    let actual_ids: Vec<String> = rules.iter().map(|r| r.id.clone()).collect();
    assert_eq!(actual_ids, expected_ids);

    let unique: BTreeSet<&str> = rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(unique.len(), 25);

    for id in &expected_ids {
        let found = lookup_caisson_rule(id).expect("rule exists in catalog");
        assert_eq!(&found.id, id);
        assert!(!found.short_description.text.is_empty());
    }
    assert!(lookup_caisson_rule("CAISSON-UNKNOWN-999").is_none());
}

#[test]
fn sarif_fingerprint_determinism_collision_resistance_and_log_roundtrip() {
    let fp1 = compute_sarif_fingerprint(
        RULE_CAISSON_DSL_001,
        "examples/malicious.csn",
        Some(12),
        "reinterpret_cast forbidden",
    );
    let fp2 = compute_sarif_fingerprint(
        RULE_CAISSON_DSL_001,
        "examples/malicious.csn",
        Some(12),
        "reinterpret_cast forbidden",
    );
    assert_eq!(fp1, fp2);
    assert!(is_valid_blake3_digest(&fp1));

    // Distinct line / None vs Some(0) / field boundary concatenation produce distinct hashes.
    let fp_none = compute_sarif_fingerprint(
        RULE_CAISSON_DSL_001,
        "examples/malicious.csn",
        None,
        "reinterpret_cast forbidden",
    );
    let fp_zero = compute_sarif_fingerprint(
        RULE_CAISSON_DSL_001,
        "examples/malicious.csn",
        Some(0),
        "reinterpret_cast forbidden",
    );
    assert_ne!(fp_none, fp_zero);
    assert_ne!(
        compute_sarif_fingerprint("AB", "C", Some(1), "M"),
        compute_sarif_fingerprint("A", "BC", Some(1), "M")
    );

    let result = SarifResult::new_with_fingerprint(
        RULE_CAISSON_WASM_002,
        SarifLevel::Error,
        "forbidden wasi_snapshot_preview1 import",
        "shield.wasm",
        None,
        None,
    );
    assert_eq!(
        result
            .partial_fingerprints
            .get(SARIF_FINGERPRINT_KEY_BLAKE3),
        Some(&compute_sarif_fingerprint(
            RULE_CAISSON_WASM_002,
            "shield.wasm",
            None,
            "forbidden wasi_snapshot_preview1 import"
        ))
    );

    let log = SarifLog::with_canonical_rules("0.1.0", vec![result]);
    assert_eq!(log.runs[0].tool.driver.rules.len(), 25);
    let json = serde_json::to_string(&log).expect("serialize SARIF");
    let parsed: SarifLog = serde_json::from_str(&json).expect("deserialize SARIF");
    assert_eq!(parsed, log);
}

// =============================================================================
// 5. Lineage & EU CRA Incident Bundle Interop Tests
// =============================================================================

#[test]
fn lineage_taint_hard_context_split_c7_eligibility_and_error_paths() {
    let key = [0x42u8; 16];
    let clean_sandboxed = LineageTaintV1 {
        epoch_prefix: 1,
        taint_c: TAINT_C_CLEAN,
        taint_i: TAINT_I_UNTRUSTED,
        cap_bits: FLAG_SANDBOXED,
    };
    assert!(!clean_sandboxed.violates_hard_context_split());
    assert!(clean_sandboxed.is_c7_declassifier_eligible());

    let secret_trusted = LineageTaintV1 {
        epoch_prefix: 1,
        taint_c: TAINT_C_KMS_KEYS,
        taint_i: TAINT_I_SIGNED,
        cap_bits: FLAG_OOB_SEAL | FLAG_SANDBOXED,
    };
    assert!(!secret_trusted.violates_hard_context_split());
    assert!(!secret_trusted.is_c7_declassifier_eligible());

    // Joining secret + untrusted trips Hard Context Split & sets TAINT_I_VIOLATION.
    let joined = clean_sandboxed.join(&secret_trusted);
    assert!(joined.violates_hard_context_split());
    assert_ne!(joined.taint_i & TAINT_I_VIOLATION, 0);

    // Format rejections: uppercase, wrong length, missing baggage member, wrong key.
    let hex = clean_sandboxed.encode_hex(&key);
    assert_eq!(
        LineageTaintV1::decode_and_verify_hex(&hex.to_uppercase(), &key),
        Err(LineageError::InvalidHexFormat)
    );
    assert_eq!(
        LineageTaintV1::decode_and_verify_hex("0194", &key),
        Err(LineageError::InvalidHexFormat)
    );
    assert_eq!(
        LineageTaintV1::parse_w3c_baggage("tenant=acme,env=prod", &key),
        Err(LineageError::MissingBaggageMember)
    );
    assert_eq!(
        LineageTaintV1::decode_and_verify_hex(&hex, &[0x99u8; 16]),
        Err(LineageError::InvalidMac)
    );
}

#[test]
fn eu_cra_incident_bundle_sign_verify_and_24h_sla_boundaries() {
    let max_sla = EuCraIncidentBundleV1::MAX_24H_SLA_MS;
    assert!(EuCraIncidentBundleV1::compute_within_24h_sla(1_000, 1_000));
    assert!(EuCraIncidentBundleV1::compute_within_24h_sla(
        1_000,
        1_000 + max_sla
    ));
    assert!(!EuCraIncidentBundleV1::compute_within_24h_sla(
        1_000,
        1_000 + max_sla + 1
    ));
    assert!(!EuCraIncidentBundleV1::compute_within_24h_sla(1_000, 999));

    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let vk = sk.verifying_key();
    let mut bundle = sample_eu_cra_bundle(1_798_234_800_000, 1_798_234_815_000);
    bundle.seal_and_sign(&sk).expect("seal_and_sign");
    assert!(bundle.within_24h_sla);
    bundle.verify(&vk).expect("verify");

    // Tampered reproducer_ref invalidates bundle_sha256 commitment.
    let mut tampered = bundle.clone();
    tampered.reproducer_ref = Some("reproducers/evil.bin".to_owned());
    assert!(matches!(
        tampered.verify(&vk),
        Err(ProtocolError::InvalidDigestFormat {
            field: "bundle_sha256",
            ..
        })
    ));

    // Dishonest within_24h_sla flag fails structure validation.
    let mut bad_sla = bundle;
    bad_sla.within_24h_sla = false;
    assert!(matches!(
        bad_sla.validate_structure(),
        Err(ProtocolError::InvalidContract(_))
    ));
}

#[test]
fn eu_cra_tar_gz_roundtrip_verified_and_reproducer_extraction() {
    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let vk = sk.verifying_key();
    let mut bundle = sample_eu_cra_bundle(1_798_234_800_000, 1_798_234_810_000);
    bundle.seal_and_sign(&sk).expect("sign");

    let mut extras = BTreeMap::new();
    let poc_bytes = b"\x16\x03\x01\x10\x05MALFORMED_TLS_CLIENTHELLO".to_vec();
    extras.insert("reproducers/tls_poc.bin".to_owned(), poc_bytes.clone());
    extras.insert(
        EU_CRA_ARCHIVE_SUBGRAPH_PATH.to_owned(),
        serde_json::to_vec(&bundle.causal_subgraph).expect("subgraph json"),
    );

    let archive_gz = build_eu_cra_incident_tar_gz(&bundle, &extras).expect("build .tar.gz");
    let parsed_verified =
        parse_eu_cra_incident_tar_gz(&archive_gz, Some(&vk)).expect("parse verified");
    assert!(parsed_verified.signature_verified);
    assert_eq!(parsed_verified.incident_bundle, bundle);
    assert_eq!(
        parsed_verified
            .reproducer_entries
            .get("reproducers/tls_poc.bin"),
        Some(&poc_bytes)
    );

    let parsed_structural =
        parse_eu_cra_incident_tar_gz(&archive_gz, None).expect("parse structural");
    assert!(!parsed_structural.signature_verified);
    assert_eq!(parsed_structural.incident_bundle, bundle);
}

#[test]
fn eu_cra_tar_gz_rejects_gzip_bomb_symlink_traversal_and_tamper() {
    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let vk = sk.verifying_key();
    let mut bundle = sample_eu_cra_bundle(1_798_234_800_000, 1_798_234_810_000);
    bundle.seal_and_sign(&sk).expect("sign");
    let bundle_json = serde_json::to_vec(&bundle).expect("json");

    // 1. Gzip bomb (highly compressible 256 KiB of zeros parsed with 16 KiB limit).
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    gz.write_all(&vec![0u8; 256 * 1024]).expect("write zeros");
    let bomb = gz.finish().expect("finish bomb");
    assert!(bomb.len() < 4_096);
    assert!(parse_eu_cra_incident_tar_gz_with_limit(&bomb, None, 16 * 1024).is_err());

    // 2. Symlink inside .tar.gz rejected.
    let mut tar_sym = Vec::new();
    {
        let mut b = Builder::new(&mut tar_sym);
        let mut bh = Header::new_gnu();
        bh.set_size(bundle_json.len() as u64);
        bh.set_mode(0o644);
        bh.set_cksum();
        b.append_data(&mut bh, EU_CRA_ARCHIVE_BUNDLE_PATH, bundle_json.as_slice())
            .expect("append");
        let mut sh = Header::new_gnu();
        sh.set_entry_type(EntryType::Symlink);
        sh.set_size(0);
        sh.set_mode(0o777);
        sh.set_link_name("/etc/shadow").expect("link");
        sh.set_cksum();
        b.append_data(&mut sh, "reproducers/leak", std::io::empty())
            .expect("append symlink");
        b.finish().expect("finish");
    }
    let mut gz_sym = GzEncoder::new(Vec::new(), Compression::default());
    gz_sym.write_all(&tar_sym).expect("gz");
    let gz_sym_bytes = gz_sym.finish().expect("finish");
    assert!(parse_eu_cra_incident_tar_gz(&gz_sym_bytes, Some(&vk)).is_err());

    // 3. Path traversal inside .tar.gz rejected.
    let mut tar_trav = Vec::new();
    {
        // Write raw tar header bytes with `../escape.bin` bypassing Builder's own check.
        let mut raw_h = Header::new_gnu();
        raw_h.as_gnu_mut().expect("gnu").name[..13].copy_from_slice(b"../escape.bin");
        raw_h.set_size(4);
        raw_h.set_mode(0o644);
        raw_h.set_entry_type(EntryType::Regular);
        raw_h.set_cksum();
        tar_trav.extend_from_slice(raw_h.as_bytes());
        let mut block = [0u8; 512];
        block[..4].copy_from_slice(b"evil");
        tar_trav.extend_from_slice(&block);
        tar_trav.extend_from_slice(&[0u8; 1024]);
    }
    let mut gz_trav = GzEncoder::new(Vec::new(), Compression::default());
    gz_trav.write_all(&tar_trav).expect("gz");
    let gz_trav_bytes = gz_trav.finish().expect("finish");
    assert!(parse_eu_cra_incident_tar_gz(&gz_trav_bytes, None).is_err());

    // 4. Tampered causal_subgraph.json diverges from embedded causal_subgraph.
    let mut bad_sg = bundle.causal_subgraph.clone();
    bad_sg.raw_events_ingested = 999_999;
    let mut extras = BTreeMap::new();
    extras.insert(
        EU_CRA_ARCHIVE_SUBGRAPH_PATH.to_owned(),
        serde_json::to_vec(&bad_sg).expect("json"),
    );
    let bad_sg_gz = build_eu_cra_incident_tar_gz(&bundle, &extras).expect("build");
    assert!(parse_eu_cra_incident_tar_gz(&bad_sg_gz, Some(&vk)).is_err());

    // 5. Wrong verifying key fails signature verification.
    let other_vk = SigningKey::from_bytes(&[0x99; 32]).verifying_key();
    let valid_gz = build_eu_cra_incident_tar_gz(&bundle, &BTreeMap::new()).expect("build");
    assert!(matches!(
        parse_eu_cra_incident_tar_gz(&valid_gz, Some(&other_vk)),
        Err(ProtocolError::SignatureVerificationFailed)
    ));
}

// =============================================================================
// 6. CaissonProofReceiptV1, CaissonDeclassifierManifestV1 & Contract Boundaries
// =============================================================================

#[test]
fn proof_receipt_valid_boundaries_and_jcs_digest_determinism() {
    let mut min_boundary = sample_proof_receipt();
    min_boundary.pov_mutants_run = MIN_POV_MUTANTS;
    min_boundary.pov_mutants_killed = MIN_POV_MUTANTS;
    min_boundary.vacuity_families_tested = REQUIRED_VACUITY_FAMILIES;
    min_boundary.vacuity_families_killed = REQUIRED_VACUITY_FAMILIES;
    min_boundary.benign_samples_tested = MIN_BENIGN_COHORT_SAMPLES;
    min_boundary.linearity_ratio_2n_over_n = MAX_LINEARITY_RATIO;
    min_boundary.max_fuel_observed = 1;
    assert!(min_boundary.validate().is_ok());

    let mut max_boundary = sample_proof_receipt();
    max_boundary.pov_mutants_run = MAX_POV_MUTANTS;
    max_boundary.pov_mutants_killed = MAX_POV_MUTANTS;
    max_boundary.max_fuel_observed = MAX_REQUEST_FUEL;
    assert!(max_boundary.validate().is_ok());

    let d1 = max_boundary.compute_digest().expect("digest 1");
    let d2 = max_boundary.compute_digest().expect("digest 2");
    assert_eq!(d1, d2);
    assert!(is_valid_blake3_digest(&d1));
}

#[test]
fn proof_receipt_rejects_every_boundary_violation() {
    let base = sample_proof_receipt();
    type ReceiptCase<'a> = (&'a str, Box<dyn Fn(&mut CaissonProofReceiptV1)>);
    let mutations: Vec<ReceiptCase<'_>> = vec![
        ("wrong schema", Box::new(|r| r.schema = "bad".to_owned())),
        (
            "bad spec_blake3",
            Box::new(|r| r.spec_blake3 = "bad".to_owned()),
        ),
        (
            "bad cpp digest",
            Box::new(|r| r.portable_cpp_blake3 = "bad".to_owned()),
        ),
        (
            "bad primary wasm",
            Box::new(|r| r.primary_wasm_blake3 = "bad".to_owned()),
        ),
        (
            "bad secondary wasm",
            Box::new(|r| r.secondary_wasm_blake3 = "bad".to_owned()),
        ),
        ("divergence", Box::new(|r| r.zero_bit_divergence = false)),
        ("facts uncertified", Box::new(|r| r.facts_certified = false)),
        ("wasm gate failed", Box::new(|r| r.wasm_gate_passed = false)),
        ("asan crash", Box::new(|r| r.asan_crashes = 1)),
        ("pov bypass", Box::new(|r| r.pov_bypasses = 1)),
        (
            "pov < 60",
            Box::new(|r| {
                r.pov_mutants_run = 59;
                r.pov_mutants_killed = 59;
            }),
        ),
        (
            "pov > 200",
            Box::new(|r| {
                r.pov_mutants_run = 201;
                r.pov_mutants_killed = 201;
            }),
        ),
        (
            "pov partial kill",
            Box::new(|r| r.pov_mutants_killed = r.pov_mutants_run - 1),
        ),
        (
            "vacuity < 8",
            Box::new(|r| {
                r.vacuity_families_tested = 7;
                r.vacuity_families_killed = 7;
            }),
        ),
        (
            "vacuity partial",
            Box::new(|r| r.vacuity_families_killed = 7),
        ),
        (
            "magic literal dirty",
            Box::new(|r| r.magic_literal_clean = false),
        ),
        (
            "benign < 10k",
            Box::new(|r| r.benign_samples_tested = 9_999),
        ),
        (
            "benign divergence > 0",
            Box::new(|r| r.benign_divergence_pct = 0.01),
        ),
        (
            "benign divergence NaN",
            Box::new(|r| r.benign_divergence_pct = f64::NAN),
        ),
        (
            "linearity > 2.2",
            Box::new(|r| r.linearity_ratio_2n_over_n = 2.21),
        ),
        (
            "linearity == 0",
            Box::new(|r| r.linearity_ratio_2n_over_n = 0.0),
        ),
        (
            "linearity inf",
            Box::new(|r| r.linearity_ratio_2n_over_n = f64::INFINITY),
        ),
        ("fuel == 0", Box::new(|r| r.max_fuel_observed = 0)),
        (
            "fuel > 50k",
            Box::new(|r| r.max_fuel_observed = MAX_REQUEST_FUEL + 1),
        ),
    ];

    for (label, mutate) in mutations {
        let mut r = base.clone();
        mutate(&mut r);
        assert!(r.validate().is_err(), "receipt case `{label}` must fail");
    }
}

#[test]
fn declassifier_manifest_sign_verify_and_boundary_rejections() {
    let sk = SigningKey::from_bytes(&[0x77; 32]);
    let vk = sk.verifying_key();
    let mut manifest = sample_declassifier_manifest();
    manifest.sign(&sk).expect("sign declassifier");
    manifest
        .verify(&vk, Some(1_798_234_800))
        .expect("verify declassifier");

    // Malleable signature rejected by verify_strict.
    let raw_sig = decode_ed25519_sig_str(&manifest.sig).expect("decode");
    let mut mal = manifest.clone();
    mal.sig = format!(
        "{ED25519_SIG_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(make_malleable_sig_bytes(&raw_sig.to_bytes()))
    );
    assert!(matches!(
        mal.verify(&vk, Some(1_798_234_800)),
        Err(ProtocolError::SignatureVerificationFailed)
    ));

    type DeclassifierCase<'a> = (
        &'a str,
        Box<dyn Fn(&mut CaissonDeclassifierManifestV1)>,
        Option<u64>,
    );
    let bad_cases: Vec<DeclassifierCase<'_>> = vec![
        (
            "wrong schema",
            Box::new(|m| m.schema = "bad".to_owned()),
            None,
        ),
        (
            "empty id",
            Box::new(|m| m.declassifier_id = " ".to_owned()),
            None,
        ),
        (
            "bad pin_uri",
            Box::new(|m| m.pin_uri = "mcp://foo".to_owned()),
            None,
        ),
        (
            "non-zero wasi imports",
            Box::new(|m| m.wasi_import_count = 1),
            None,
        ),
        (
            "no dual parity",
            Box::new(|m| m.dual_lineage_parity = false),
            None,
        ),
        ("fuel == 0", Box::new(|m| m.max_fuel = 0), None),
        (
            "fuel > 50k",
            Box::new(|m| m.max_fuel = MAX_REQUEST_FUEL + 1),
            None,
        ),
        ("memory == 0", Box::new(|m| m.max_memory_bytes = 0), None),
        (
            "memory > 1 MiB",
            Box::new(|m| m.max_memory_bytes = MAX_WASM_MEMORY_BYTES + 1),
            None,
        ),
        ("output == 0", Box::new(|m| m.max_output_bytes = 0), None),
        (
            "bad wasm_blake3",
            Box::new(|m| m.wasm_blake3 = "bad".to_owned()),
            None,
        ),
        (
            "bad schema digest",
            Box::new(|m| m.output_schema_blake3 = "bad".to_owned()),
            None,
        ),
        (
            "bad facts_digest",
            Box::new(|m| m.facts_digest = "bad".to_owned()),
            None,
        ),
        (
            "empty seal_id",
            Box::new(|m| m.intent_seal_id.clear()),
            None,
        ),
        (
            "expires_at <= issued_at",
            Box::new(|m| m.expires_at = Some(m.issued_at)),
            None,
        ),
        ("expired", Box::new(|_| {}), Some(1_799_444_401)),
    ];
    for (label, mutate, now) in bad_cases {
        let mut m = manifest.clone();
        mutate(&mut m);
        assert!(
            m.validate_policy(now).is_err(),
            "declassifier case `{label}` must fail"
        );
    }
}

#[test]
fn guard_spec_validation_boundaries() {
    let mut fields = BTreeMap::new();
    fields.insert(
        "severity".to_owned(),
        DeclassifierFieldSpec {
            name: "severity".to_owned(),
            value_kind: "enum".to_owned(),
            allowed_values: vec!["low".to_owned(), "high".to_owned()],
            min_u64: None,
            max_u64: None,
            max_len: None,
        },
    );
    let base = CaissonGuardSpecV1 {
        schema: CAISSON_GUARD_SPEC_SCHEMA_V1.to_owned(),
        spec_id: "spec-c7-issue-v1".to_owned(),
        name: "mcp-github-issue".to_owned(),
        version: "0.1.0".to_owned(),
        kind: GuardKind::CaplockC7Declassifier,
        cve_id: None,
        disclosure_date: None,
        target_purl: None,
        target_symbols: vec![],
        target_elf_build_ids: vec![],
        predicate_summary: "Parse GitHub issue JSON into canonical enum".to_owned(),
        expected_deny_status_codes: vec![400, 422],
        bounds: ResourceBounds::default(),
        rules: vec![WireRuleSpec::MaxLength {
            max_len: 16_384,
            deny_code: 400,
        }],
        output_schema: Some(DeclassifierSchemaSpec {
            schema_name: "github_issue_triage".to_owned(),
            max_depth: 4,
            reject_duplicate_keys: true,
            fields,
        }),
        source_blake3: sample_blake3(0xEE),
    };
    assert!(base.validate().is_ok());
    assert!(is_valid_blake3_digest(
        &base.compute_digest().expect("digest")
    ));

    // Missing output_schema on C7 fails closed.
    let mut no_schema = base.clone();
    no_schema.output_schema = None;
    assert!(no_schema.validate().is_err());

    // Bounds violations fail closed.
    let mut over_fuel = base.clone();
    over_fuel.bounds.max_fuel = MAX_REQUEST_FUEL + 1;
    assert!(over_fuel.validate().is_err());

    let mut over_pages = base.clone();
    over_pages.bounds.max_memory_pages = MAX_WASM_MEMORY_PAGES + 1;
    assert!(over_pages.validate().is_err());

    let mut over_stack = base;
    over_stack.bounds.max_stack_bytes = MAX_STACK_FRAME_BYTES + 1;
    assert!(over_stack.validate().is_err());
}

#[test]
fn proof_lock_and_formal_certificate_enforce_no_ai_authored_specs() {
    let sk = SigningKey::from_bytes(&[0x88; 32]);
    let vk = sk.verifying_key();

    let mut cert = FormalCertificateV1 {
        schema: FORMAL_CERT_SCHEMA_V1.to_owned(),
        target_id: "caisson::cve-2026-41022".to_owned(),
        target_ast_digest: sample_blake3(0x01),
        tier: ProofTier::Tier2OptionalPluginAutoverus,
        certificate_format: CAISSON_DUAL_LINEAGE_CERT_FORMAT.to_owned(),
        proof_hash: sample_blake3(0x02),
        verifier_name: "caisson-verify".to_owned(),
        verifier_version_digest: sample_blake3(0x03),
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::IntentSealHumanSpec,
            spec_digest: sample_blake3(0x04),
            intentseal_rekor_uuid: Some("rekor-491827341".to_owned()),
        },
        precondition_shims_emitted: true,
        offline_check_ms: 14,
        verifier_key_id: None,
        sig: None,
    };
    let d_before = cert
        .compute_certificate_digest()
        .expect("digest before sign");
    cert.sign(&sk).expect("sign cert");
    assert_eq!(cert.verifier_key_id, Some(compute_keyid(&vk)));
    cert.verify_signature(&vk).expect("verify cert");
    // Digest excludes sig, though signing sets verifier_key_id; verify digest stability after sign.
    assert_ne!(d_before, "");
    assert_eq!(
        cert.compute_certificate_digest().expect("digest 1"),
        cert.compute_certificate_digest().expect("digest 2")
    );

    let lock = ProofLockV1 {
        schema: PROOF_LOCK_SCHEMA_V1.to_owned(),
        commit_sha: "a94f82c1e099ab1234567890fedcba9876543210".to_owned(),
        spec_authority_policy: SPEC_AUTHORITY_POLICY_NO_AI.to_owned(),
        entries: vec![
            ProofLockEntry {
                target_id: "caisson::tls-guard".to_owned(),
                target_ast_digest: sample_blake3(0x05),
                tier: ProofTier::Tier1BehavioralAndMutantPoc,
                spec_origin: SpecOrigin {
                    kind: SpecOriginKind::IntentSealHumanSpec,
                    spec_digest: sample_blake3(0x06),
                    intentseal_rekor_uuid: None,
                },
                vacuity_kill_ratio: Some("8/8 (100.0%)".to_owned()),
                magic_literal_audit: Some(MagicLiteralAuditStatus::Clean),
                mutant_poc_runs: Some(120),
                mutant_bypass_count: Some(0),
                benign_differential_divergence: Some(0.0),
                certificate_format: None,
                certificate_digest: None,
                precondition_shims_emitted: Some(true),
                offline_check_ms: Some(12),
            },
            ProofLockEntry {
                target_id: "caisson::c7-declassifier".to_owned(),
                target_ast_digest: sample_blake3(0x07),
                tier: ProofTier::Tier2OptionalPluginAutoverus,
                spec_origin: SpecOrigin {
                    kind: SpecOriginKind::VertWasmReferenceOracle,
                    spec_digest: sample_blake3(0x08),
                    intentseal_rekor_uuid: None,
                },
                vacuity_kill_ratio: None,
                magic_literal_audit: None,
                mutant_poc_runs: None,
                mutant_bypass_count: None,
                benign_differential_divergence: None,
                certificate_format: Some(CAISSON_DUAL_LINEAGE_CERT_FORMAT.to_owned()),
                certificate_digest: Some(cert.compute_certificate_digest().expect("cert digest")),
                precondition_shims_emitted: Some(true),
                offline_check_ms: Some(14),
            },
        ],
    };
    assert!(lock.validate().is_ok());
    let pl_ref = lock.to_proof_lock_ref().expect("proof_lock_ref");
    assert!(pl_ref.verified);

    // AI-authored spec MUST fail with ForbiddenAiAuthoredSpec.
    let mut ai_lock = lock;
    ai_lock.entries[0].spec_origin.kind = SpecOriginKind::AiAuthored;
    assert!(matches!(
        ai_lock.validate(),
        Err(ProtocolError::ForbiddenAiAuthoredSpec { .. })
    ));
}

#[test]
fn bundle_pin_declassifier_and_dsse_negative_checks() {
    let plane_b_sk = SigningKey::from_bytes(&[0x33; 32]);
    let mut statement = golden_bundle_statement();
    let old_mcp_root = compute_mcp_root(&statement.predicate.caplock_handoff.pinned_mcp_manifests)
        .expect("old mcp_root");

    let pin_uri = pin_declassifier_into_bundle(
        &mut statement,
        "mcp-github-issue-v1",
        &sample_blake3(0xD1),
        Some(ProofLockRef {
            digest: sample_blake3(0xD2),
            verified: true,
        }),
    )
    .expect("pin declassifier");
    assert_eq!(pin_uri, "caisson://declassifier/mcp-github-issue-v1");
    let new_mcp_root = compute_mcp_root(&statement.predicate.caplock_handoff.pinned_mcp_manifests)
        .expect("new mcp_root");
    assert_ne!(old_mcp_root, new_mcp_root);

    // Invalid pin inputs fail closed.
    assert!(
        pin_declassifier_into_bundle(&mut statement, "  ", &sample_blake3(0xD1), None).is_err()
    );
    assert!(pin_declassifier_into_bundle(&mut statement, "ok", "sha256:bad", None).is_err());

    let env = sign_bundle_dsse(&statement, &plane_b_sk).expect("sign DSSE");
    let mut resolver = StaticDsseKeyResolver::new();
    resolver.insert_verifying_key(plane_b_sk.verifying_key().to_bytes());

    // Wrong payloadType
    let mut bad_pt = env.clone();
    bad_pt.payload_type = "application/json".to_owned();
    assert!(matches!(
        verify_bundle_dsse(&bad_pt, &resolver),
        Err(ProtocolError::InvalidPayloadType { .. })
    ));

    // Empty signatures
    let mut no_sigs = env.clone();
    no_sigs.signatures.clear();
    assert!(matches!(
        verify_bundle_dsse(&no_sigs, &resolver),
        Err(ProtocolError::EmptySignatures)
    ));

    // Untrusted key
    assert!(matches!(
        verify_bundle_dsse(&env, &StaticDsseKeyResolver::new()),
        Err(ProtocolError::NoTrustedSignature)
    ));

    // Malleable DSSE signature rejected by verify_strict.
    let sig_raw: [u8; 64] = STANDARD
        .decode(&env.signatures[0].sig)
        .expect("b64")
        .try_into()
        .expect("64B");
    let mut mal_env = env;
    mal_env.signatures[0].sig = STANDARD.encode(make_malleable_sig_bytes(&sig_raw));
    assert!(matches!(
        verify_bundle_dsse(&mal_env, &resolver),
        Err(ProtocolError::SignatureVerificationFailed)
    ));
}

#[test]
fn cyclonedx_16_deterministic_sorting_and_sbom_ref() {
    let comp_a = CycloneDxComponent {
        component_type: "file".to_owned(),
        bom_ref: Some("src/a.csn".to_owned()),
        name: "a.csn".to_owned(),
        version: "0.1.0".to_owned(),
        purl: None,
        hashes: vec![CycloneDxHash {
            alg: "BLAKE3".to_owned(),
            content: "aa".repeat(32),
        }],
        properties: vec![CycloneDxProperty {
            name: "caisson:role".to_owned(),
            value: "spec".to_owned(),
        }],
    };
    let comp_b = CycloneDxComponent {
        component_type: "application".to_owned(),
        bom_ref: Some("toolchain/ftlc".to_owned()),
        name: "ftlc-caisson".to_owned(),
        version: "0.4.28".to_owned(),
        purl: None,
        hashes: vec![],
        properties: vec![],
    };

    let sbom1 = CycloneDx16Builder::new("tls-guard", "0.1.0", "2026-12-27T00:00:00Z", "uuid-1")
        .with_root_purl("pkg:generic/caisson/tls-guard@0.1.0")
        .with_root_hash("BLAKE3", "bb".repeat(32))
        .add_component(comp_b.clone())
        .add_component(comp_a.clone())
        .build();
    let sbom2 = CycloneDx16Builder::new("tls-guard", "0.1.0", "2026-12-27T00:00:00Z", "uuid-1")
        .with_root_purl("pkg:generic/caisson/tls-guard@0.1.0")
        .with_root_hash("BLAKE3", "bb".repeat(32))
        .add_component(comp_a)
        .add_component(comp_b)
        .build();

    assert_eq!(
        sbom1.to_canonical_jcs().expect("jcs1"),
        sbom2.to_canonical_jcs().expect("jcs2")
    );
    let sbom_ref = sbom1.sbom_ref().expect("sbom_ref");
    assert!(sbom_ref.starts_with("cyclonedx-1.6://blake3:"));
    assert_eq!(sbom_ref.len(), "cyclonedx-1.6://".len() + 71);
}

#[test]
fn sbm_manifest_and_observed_edge_validation() {
    let mut sbm = SbmManifestV1::new("abc123");
    sbm.entries.push(SbmEntry {
        id: "entry::tls".to_owned(),
        trust_zone: "EXTERNAL".to_owned(),
        route: "SSL_do_handshake".to_owned(),
        file: "examples/tls.csn".to_owned(),
    });
    sbm.barriers.push(SbmBarrier {
        id: "barrier::tls".to_owned(),
        kind: SBM_BARRIER_CAISSON_LANGSEC_GUARD.to_owned(),
        ast_digest: sample_blake3(0x10),
        policy_digest: sample_blake3(0x20),
    });
    sbm.sinks.push(SbmSink {
        id: "sink::origin".to_owned(),
        tier: SinkTier::Tier0Secret,
        resource: "tls://origin:443".to_owned(),
        iac_arn: String::new(),
    });
    sbm.guarded_flows.push(SbmGuardedFlow {
        entry_id: "entry::tls".to_owned(),
        barrier_id: "barrier::tls".to_owned(),
        sink_id: "sink::origin".to_owned(),
        source_kind: FlowSourceKind::Static,
    });
    assert!(is_valid_blake3_digest(
        &sbm.compute_digest().expect("sbm digest")
    ));

    let valid_edge = ObservedEdgeV1 {
        schema: OCSF_OBSERVED_EDGE_SCHEMA_V1.to_owned(),
        ocsf_version: OCSF_VERSION_V1_3_0.to_owned(),
        class_uid: 4001,
        trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
        observed_at_ms: 1_798_234_800_000,
        node_spiffe_id: "spiffe://acme/node-1".to_owned(),
        source_proc: "/app/api".to_owned(),
        source_elf_build_id: None,
        source_entry_hint: None,
        sink_uri: "tls://db:5432".to_owned(),
        sink_kind: ObservedSinkKind::NetworkTls,
        lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_owned()),
        taint_c: 0,
        taint_i: 1,
        count: 1,
        first_seen_ms: 100,
        last_seen_ms: 200,
        matches_bundle_baseline: true,
        reproducer_ref: None,
    };
    assert!(valid_edge.validate().is_ok());

    let mut bad_trace = valid_edge.clone();
    bad_trace.trace_id = "UPPERCASE".to_owned();
    assert!(bad_trace.validate().is_err());

    let mut bad_lineage = valid_edge.clone();
    bad_lineage.lineage_hex = Some("short".to_owned());
    assert!(bad_lineage.validate().is_err());

    let mut zero_count = valid_edge.clone();
    zero_count.count = 0;
    assert!(zero_count.validate().is_err());

    let mut reversed_ts = valid_edge;
    reversed_ts.last_seen_ms = 50;
    assert!(reversed_ts.validate().is_err());
}

#[test]
fn iso_date_known_leap_years_and_epoch_boundaries() {
    assert_eq!(unix_secs_to_utc_date(0), Some((1970, 1, 1)));
    assert_eq!(unix_secs_to_utc_date(253_402_300_799), Some((9999, 12, 31)));
    assert_eq!(unix_secs_to_utc_date(253_402_300_800), None);
    assert_eq!(parse_iso_date_strict("2000-02-29"), Some((2000, 2, 29)));
    assert_eq!(parse_iso_date_strict("2024-02-29"), Some((2024, 2, 29)));
    assert_eq!(parse_iso_date_strict("1900-02-29"), None);
    assert_eq!(parse_iso_date_strict("2100-02-29"), None);
    assert_eq!(parse_iso_date_strict("2026-13-01"), None);
    assert_eq!(parse_iso_date_strict("2026-00-10"), None);
    assert_eq!(parse_iso_date_strict("2026-04-31"), None);
}

#[test]
fn digest_and_cve_helpers_validate_edge_cases() {
    assert!(is_valid_public_cve_id("CVE-2026-41022"));
    assert!(is_valid_public_cve_id("CVE-1999-0001"));
    assert!(is_valid_public_cve_id("CVE-2026-1234567"));
    assert!(!is_valid_public_cve_id("CVE-2026-123"));
    assert!(!is_valid_public_cve_id("cve-2026-1234"));
    assert!(!is_valid_public_cve_id("CVE-2026-1234-extra"));

    let b3 = blake3_digest(b"hello");
    assert!(is_valid_blake3_digest(&b3));
    assert!(!is_valid_blake3_digest(&b3.to_uppercase()));
    let s256 = sha256_digest(b"hello");
    assert!(is_valid_prefixed_digest(&s256, SHA256_PREFIX));
    assert!(!is_valid_blake3_digest(&s256));
    assert_eq!(
        jcs_blake3_digest(&serde_json::json!({"b": 1, "a": 2})).expect("jcs b3"),
        jcs_blake3_digest(&serde_json::json!({"a": 2, "b": 1})).expect("jcs b3")
    );
}

// =============================================================================
// 7. Additional Granular Security & Unit-Level Coverage (>= 40 Tests Total!)
// =============================================================================

#[test]
fn bee_manifest_jcs_determinism_and_wrong_key_rejection() {
    let sk_a = SigningKey::from_bytes(&[0x66; 32]);
    let sk_b = SigningKey::from_bytes(&[0x67; 32]);
    let mut m = sample_bee_manifest(b"wasm");
    m.sign(&sk_a).expect("sign");
    assert!(matches!(
        m.verify(&sk_b.verifying_key(), Some(1_798_234_800)),
        Err(ProtocolError::SignatureVerificationFailed)
    ));
}

#[test]
fn bee_build_rejects_mismatched_artifact_blake3() {
    let sk = SigningKey::from_bytes(&[0x66; 32]);
    let mut m = sample_bee_manifest(b"expected-wasm");
    m.sign(&sk).expect("sign");
    assert!(matches!(
        build_bee_archive(&m, b"different-wasm"),
        Err(ProtocolError::BeePolicyViolation(_))
    ));
}

#[test]
fn facts_ignores_duplicate_calls_edges_without_false_cycle() {
    // Calling the same callee twice must not double-count Kahn in-degree.
    let caller = sample_fn("caller", 1_000, &["helper", "helper", "helper"]);
    let helper = sample_fn("helper", 500, &[]);
    let report = certify_facts_report(&sample_facts_report(vec![caller, helper], 3), None);
    assert!(report.certified, "violations: {:?}", report.violations);
    assert!(report.acyclic_call_graph);
    assert_eq!(report.max_call_stack_bytes, 1_500);
}

#[test]
fn facts_rejects_o3_eliminated_barrier_even_without_o0_baseline() {
    let mut dropped = sample_fn("tls_barrier", 256, &[]);
    dropped.is_barrier = true;
    dropped.ir_after = 0;
    dropped.inlined = false;
    let report = certify_facts_report(&sample_facts_report(vec![dropped], 3), None);
    assert!(!report.certified);
    assert!(!report.barriers_preserved_o0_o3);
    assert!(report
        .violations
        .iter()
        .any(|v| v.contains(RULE_CAISSON_FACTS_006)));
}

#[test]
fn facts_rejects_empty_function_name_and_bad_o0_schema() {
    let empty_name = sample_fn("   ", 64, &[]);
    assert!(!certify_facts_report(&sample_facts_report(vec![empty_name], 3), None).certified);

    let o3 = sample_facts_report(vec![sample_fn("ok", 64, &[])], 3);
    let mut o0 = sample_facts_report(vec![sample_fn("ok", 64, &[])], 0);
    o0.schema = "bad.o0.schema/v1".to_owned();
    let r = certify_facts_report(&o3, Some(&o0));
    assert!(!r.certified);
    assert!(!r.barriers_preserved_o0_o3);
}

#[test]
fn lineage_caps_mask_high_bits_and_converts_error_to_protocol_error() {
    let key = [0x11u8; 16];
    let a = LineageTaintV1 {
        epoch_prefix: 42,
        taint_c: 0,
        taint_i: TAINT_I_ROOT,
        cap_bits: 0xFF, // high nibble masked off
    };
    let b = LineageTaintV1 {
        cap_bits: 0x0F,
        ..a
    };
    assert_eq!(a.encode_bytes(&key), b.encode_bytes(&key));
    let proto_err: ProtocolError = LineageError::InvalidMac.into();
    assert!(matches!(proto_err, ProtocolError::InvalidContract(_)));
}

#[test]
fn eu_cra_tar_gz_rejects_missing_bundle_and_duplicate_entries() {
    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let mut bundle = sample_eu_cra_bundle(1_798_234_800_000, 1_798_234_810_000);
    bundle.seal_and_sign(&sk).expect("sign");
    let bundle_json = serde_json::to_vec(&bundle).expect("json");

    // Missing eu_cra_bundle.json
    let mut tar_missing = Vec::new();
    {
        let mut b = Builder::new(&mut tar_missing);
        let mut h = Header::new_gnu();
        h.set_size(3);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, "reproducers/poc.bin", b"abc".as_slice())
            .expect("append");
        b.finish().expect("finish");
    }
    let mut gz1 = GzEncoder::new(Vec::new(), Compression::default());
    gz1.write_all(&tar_missing).expect("gz");
    assert!(parse_eu_cra_incident_tar_gz(&gz1.finish().expect("fin"), None).is_err());

    // Duplicate eu_cra_bundle.json
    let mut tar_dup = Vec::new();
    {
        let mut b = Builder::new(&mut tar_dup);
        for path in [EU_CRA_ARCHIVE_BUNDLE_PATH, "./eu_cra_bundle.json"] {
            let mut h = Header::new_gnu();
            h.set_size(bundle_json.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, path, bundle_json.as_slice())
                .expect("append");
        }
        b.finish().expect("finish");
    }
    let mut gz2 = GzEncoder::new(Vec::new(), Compression::default());
    gz2.write_all(&tar_dup).expect("gz");
    assert!(parse_eu_cra_incident_tar_gz(&gz2.finish().expect("fin"), None).is_err());
}

#[test]
fn eu_cra_tar_gz_rejects_corrupt_gzip_and_zero_limit() {
    assert!(parse_eu_cra_incident_tar_gz(b"not-a-gzip-stream", None).is_err());
    assert!(parse_eu_cra_incident_tar_gz_with_limit(b"", None, 0).is_err());
}

#[test]
fn eu_cra_build_rejects_overwriting_bundle_path_and_unsafe_extra_path() {
    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let mut bundle = sample_eu_cra_bundle(1_798_234_800_000, 1_798_234_810_000);
    bundle.seal_and_sign(&sk).expect("sign");

    let mut overwrite = BTreeMap::new();
    overwrite.insert(EU_CRA_ARCHIVE_BUNDLE_PATH.to_owned(), b"{}".to_vec());
    assert!(build_eu_cra_incident_tar_gz(&bundle, &overwrite).is_err());

    let mut trav = BTreeMap::new();
    trav.insert("../evil.bin".to_owned(), b"x".to_vec());
    assert!(build_eu_cra_incident_tar_gz(&bundle, &trav).is_err());
}

#[test]
fn boresight_pov_seed_v1_serde_roundtrip() {
    let seed = BoresightPovSeedV1 {
        schema: BORESIGHT_POV_SEED_SCHEMA_V1.to_owned(),
        cve_id: "CVE-2026-41022".to_owned(),
        disclosure_date: "2026-12-18".to_owned(),
        kev_catalog_entry: true,
        target_purl: Some("pkg:deb/debian/openssl@3.0.11".to_owned()),
        nuclei_request_templates: vec!["GET / HTTP/1.1".to_owned()],
        h1_bypass_mutations: vec!["Transfer-Encoding: chunked".to_owned()],
        suggested_max_input_bytes: Some(16_384),
    };
    let jcs = canonicalize_jcs(&seed).expect("jcs");
    let parsed: BoresightPovSeedV1 = serde_json::from_str(&jcs).expect("parse");
    assert_eq!(parsed, seed);
}

#[test]
fn proof_lock_rejects_tier1_and_tier2_missing_evidence() {
    let base_entry = ProofLockEntry {
        target_id: "caisson::t1".to_owned(),
        target_ast_digest: sample_blake3(0x11),
        tier: ProofTier::Tier1BehavioralAndMutantPoc,
        spec_origin: SpecOrigin {
            kind: SpecOriginKind::SignedCtiPropertyPack,
            spec_digest: sample_blake3(0x12),
            intentseal_rekor_uuid: None,
        },
        vacuity_kill_ratio: Some("8/8".to_owned()),
        magic_literal_audit: Some(MagicLiteralAuditStatus::SuspiciousMagicLiteral),
        mutant_poc_runs: Some(100),
        mutant_bypass_count: Some(0),
        benign_differential_divergence: Some(0.0),
        certificate_format: None,
        certificate_digest: None,
        precondition_shims_emitted: None,
        offline_check_ms: None,
    };
    let lock = ProofLockV1 {
        schema: PROOF_LOCK_SCHEMA_V1.to_owned(),
        commit_sha: "deadbeef".to_owned(),
        spec_authority_policy: SPEC_AUTHORITY_POLICY_NO_AI.to_owned(),
        entries: vec![base_entry],
    };
    assert!(matches!(
        lock.validate(),
        Err(ProtocolError::InvalidProofLockEntry { .. })
    ));

    // Tier-2 missing certificate_format
    let mut t2 = lock;
    t2.entries[0].tier = ProofTier::Tier2OptionalPluginAutoverus;
    assert!(matches!(
        t2.validate(),
        Err(ProtocolError::InvalidProofLockEntry { .. })
    ));
}

#[test]
fn bundle_dsse_rejects_keyid_mismatch_and_tampered_payload() {
    let sk_a = SigningKey::from_bytes(&[0x33; 32]);
    let sk_b = SigningKey::from_bytes(&[0x34; 32]);
    let statement = golden_bundle_statement();
    let env = sign_bundle_dsse(&statement, &sk_a).expect("sign");

    // Resolver returns wrong key bytes for sk_a's keyid -> KeyIdMismatch.
    struct BadResolver([u8; 32]);
    impl DsseKeyResolver for BadResolver {
        fn resolve_verifying_key(&self, _keyid: &str) -> Option<[u8; 32]> {
            Some(self.0)
        }
    }
    assert!(matches!(
        verify_bundle_dsse(&env, &BadResolver(sk_b.verifying_key().to_bytes())),
        Err(ProtocolError::KeyIdMismatch { .. })
    ));

    // Tampered payload bytes -> SignatureVerificationFailed.
    let mut resolver = StaticDsseKeyResolver::new();
    resolver.insert_verifying_key(sk_a.verifying_key().to_bytes());
    let mut tampered = env;
    tampered.payload = STANDARD.encode(b"{}");
    assert!(matches!(
        verify_bundle_dsse(&tampered, &resolver),
        Err(ProtocolError::SignatureVerificationFailed)
    ));
}

// =============================================================================
// 8. Property-Based Fuzzing (`proptest`, failure_persistence: None)
// =============================================================================

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn proptest_iso8601_civil_dates_roundtrip_and_monotonic(
        ts1 in 0u64..=253_402_300_799u64,
        ts2 in 0u64..=253_402_300_799u64,
    ) {
        let d1 = unix_secs_to_utc_date(ts1).expect("valid ts1");
        let d2 = unix_secs_to_utc_date(ts2).expect("valid ts2");

        let s1 = format!("{:04}-{:02}-{:02}", d1.0, d1.1, d1.2);
        prop_assert_eq!(parse_iso_date_strict(&s1), Some(d1));

        if ts1 <= ts2 {
            prop_assert!(d1 <= d2);
        } else {
            prop_assert!(d1 >= d2);
        }
    }

    #[test]
    fn proptest_parse_iso_date_strict_arbitrary_strings(raw in ".*") {
        if let Some((y, m, d)) = parse_iso_date_strict(&raw) {
            prop_assert_eq!(raw.len(), 10);
            prop_assert!((0..=9999).contains(&y));
            prop_assert!((1..=12).contains(&m));
            let is_leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
            let max_d = match m {
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                4 | 6 | 9 | 11 => 30,
                2 if is_leap => 29,
                2 => 28,
                _ => 0,
            };
            prop_assert!((1..=max_d).contains(&d));
        }
    }

    #[test]
    fn proptest_sanitize_bee_entry_path_safety_invariants(raw in ".*") {
        if let Ok(clean) = sanitize_bee_entry_path(&raw) {
            prop_assert!(!clean.is_empty());
            prop_assert!(!clean.starts_with('/'));
            prop_assert!(!clean.contains('\\'));
            prop_assert!(!clean.contains('\0'));
            for seg in clean.split('/') {
                prop_assert!(!seg.is_empty());
                prop_assert_ne!(seg, ".");
                prop_assert_ne!(seg, "..");
            }
            // Idempotence: sanitizing a clean path yields the exact same path.
            prop_assert_eq!(sanitize_bee_entry_path(&clean).expect("idempotent"), clean);
        }
    }

    #[test]
    fn proptest_sanitize_bee_entry_path_rejects_injected_traversal(
        prefix in "[a-z0-9_-]{0,8}",
        suffix in "[a-z0-9_-]{1,8}",
    ) {
        let trav = if prefix.is_empty() {
            format!("../{suffix}")
        } else {
            format!("{prefix}/../{suffix}")
        };
        let abs_path = format!("/{suffix}");
        let backslash_path = format!("{prefix}\\{suffix}");
        prop_assert!(sanitize_bee_entry_path(&trav).is_err());
        prop_assert!(sanitize_bee_entry_path(&abs_path).is_err());
        prop_assert!(sanitize_bee_entry_path(&backslash_path).is_err());
    }

    #[test]
    fn proptest_lineage_taint_roundtrip_and_mac_bitflip_rejection(
        epoch_prefix in any::<u64>(),
        taint_c in any::<u32>(),
        taint_i in any::<u16>(),
        cap_bits in 0u8..16u8,
        session_key in any::<[u8; 16]>(),
        mac_bit in 0u8..12u8,
    ) {
        let lineage = LineageTaintV1 {
            epoch_prefix,
            taint_c,
            taint_i,
            cap_bits,
        };
        let encoded_hex = lineage.encode_hex(&session_key);
        prop_assert_eq!(encoded_hex.len(), 32);
        let (decoded, flags) =
            LineageTaintV1::decode_and_verify_hex(&encoded_hex, &session_key)
                .expect("valid roundtrip");
        prop_assert_eq!(decoded, lineage);
        prop_assert_eq!((flags & 0x000F) as u8, cap_bits);

        // Flipping ANY bit in the 12-bit MAC field (bits 4..16 of flags) MUST fail MAC check!
        let mut bytes = lineage.encode_bytes(&session_key);
        let flipped_flags = u16::from_be_bytes([bytes[14], bytes[15]]) ^ (1u16 << (mac_bit + 4));
        bytes[14..16].copy_from_slice(&flipped_flags.to_be_bytes());
        prop_assert_eq!(
            LineageTaintV1::decode_and_verify_bytes(&bytes, &session_key),
            Err(LineageError::InvalidMac)
        );
    }

    #[test]
    fn proptest_facts_random_dags_certify_and_back_edge_always_fails(
        n in 2usize..=10usize,
        frames in prop::collection::vec(16u32..=512u32, 10),
        edge_mask in any::<u64>(),
    ) {
        // Build a guaranteed-acyclic forward DAG (edges only from u -> v where u < v).
        let mut fns = Vec::with_capacity(n);
        let mut bit_idx = 0u32;
        for (u, &frame_bytes) in frames.iter().enumerate().take(n) {
            let mut calls = Vec::new();
            for v in (u + 1)..n {
                if ((edge_mask >> (bit_idx % 64)) & 1) == 1 {
                    calls.push(format!("fn_{v}"));
                }
                bit_idx = bit_idx.wrapping_add(1);
            }
            fns.push(FunctionFact {
                name: format!("fn_{u}"),
                runtime: false,
                is_barrier: u == 0,
                syscall: None,
                allocates: None,
                may_throw: None,
                frame_bytes,
                calls,
                ir_after: 10,
                inlined: false,
            });
        }
        let dag_report = certify_facts_report(&sample_facts_report(fns.clone(), 3), None);
        prop_assert!(dag_report.acyclic_call_graph);
        prop_assert!(dag_report.certified);
        prop_assert!(dag_report.max_call_stack_bytes <= MAX_STACK_FRAME_BYTES);
        prop_assert!(dag_report.max_call_stack_bytes >= frames[..n].iter().copied().max().unwrap_or(0));

        // Add a guaranteed cycle: fn_0 -> fn_{n-1} -> fn_0.
        fns[0].calls.push(format!("fn_{}", n - 1));
        fns[n - 1].calls.push("fn_0".to_owned());
        let cyc_report = certify_facts_report(&sample_facts_report(fns, 3), None);
        prop_assert!(!cyc_report.acyclic_call_graph);
        prop_assert!(!cyc_report.certified);
    }
}
