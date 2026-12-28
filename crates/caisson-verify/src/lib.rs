//! # `caisson-verify`
//!
//! Plane-B Dual-Lineage & Formal Verifier for `CAISSON v0.2.0`:
//! - [`wasm_gate`]: Pure-Rust `wasmparser` pure-MVP & import-allowlist bytecode gate
//!   (`CAISSON-WASM-001`..`CAISSON-WASM-005`)
//! - [`runtime`]: Stateless fuel-metered deterministic pure-Rust `wasmi` executor
//!   (`<= 50,000` fuel, `<= 1 MiB` memory, fail-CLOSED `OutOfFuel`, strict pure-Rust C7 RFC 8785
//!   JCS schema re-validation)
//! - [`dual_lineage`]: 0-bit Dual-Lineage equivalence oracle (`primary_wasm` vs `secondary_wasm`)
//! - [`vacuity`]: 8-family vacuity killer & magic-literal decoy auditor
//! - [`pov`]: Deterministic seeded (`ChaCha20Rng`) `60..=200` structural PoV mutation harness
//! - [`cohort`]: Parallel (`rayon`) `>= 10,000`-sample authenticated benign cohort replay (`0.0%`
//!   divergence)
//! - [`linearity`]: Adversarial scaling gate (`1 KiB..=16 KiB`, `Fuel(2N)/Fuel(N) <= 2.2x`,
//!   `Fuel(L_max) <= 50,000`)
//! - [`verify_candidate`]: Unified Plane-B verification pipeline producing ready-to-sign
//!   `CaissonProofReceiptV1`, `FormalCertificateV1` (`"caisson-dual-lineage-v1"`), `ProofLockV1`,
//!   and `SarifLog`.

#![forbid(unsafe_code)]

use std::time::Instant;

use caisson_protocol::{
    blake3_digest, BoresightPovSeedV1, CaissonFactsReportV1, CaissonGuardSpecV1,
    CaissonProofReceiptV1, DualLineageMode, FormalCertificateV1, MagicLiteralAuditStatus,
    ProofLockEntry, ProofLockV1, ProofTier, SarifLog, SarifMessage, SarifReportingDescriptor,
    SarifResult, SpecOrigin, SpecOriginKind, CAISSON_DUAL_LINEAGE_CERT_FORMAT,
    CAISSON_PROOF_RECEIPT_SCHEMA_V1, FORMAL_CERT_SCHEMA_V1, MAX_STACK_FRAME_BYTES,
    MIN_BENIGN_COHORT_SAMPLES, PROOF_LOCK_SCHEMA_V1, SPEC_AUTHORITY_POLICY_NO_AI,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod cohort;
pub mod dual_lineage;
pub mod linearity;
pub mod pov;
pub mod runtime;
pub mod vacuity;
pub mod wasm_gate;

pub use crate::cohort::{
    generate_benign_cohort, replay_benign_cohort, CohortReplayReport, RULE_VERIFY_BENIGN_DIVERGENCE,
};
pub use crate::dual_lineage::{
    check_dual_lineage_equivalence, check_ir_vs_wasm_equivalence, CorpusKind, DualLineageCase,
    DualLineageDivergenceDetail, DualLineageReport, RULE_VERIFY_DUAL_LINEAGE,
};
pub use crate::linearity::{
    build_adversarial_scaling_probe, check_adversarial_linearity, LinearityPoint, LinearityReport,
    LINEARITY_PROBE_SIZES, RULE_VERIFY_LINEARITY,
};
pub use crate::pov::{
    build_valid_c7_json, build_valid_http11_request, build_valid_sample_for_spec,
    build_valid_tls_clienthello, detect_pov_domain, evaluate_pov_corpus, generate_pov_corpus,
    PovDomain, PovMutant, PovReport, RULE_VERIFY_POV_BYPASS,
};
pub use crate::runtime::{
    eval_bee_guard, eval_c7_declassifier, is_valid_ascii_id, validate_and_reemit_jcs,
    CompiledDeclassifier, CompiledGuard, DeclassEvalResult, GuardEvalResult, BEE_GUARD_EXPORT,
    C7_ABI_VERSION_EXPORT, C7_TRANSDUCE_EXPORT,
};
pub use crate::vacuity::{
    audit_magic_literals, run_vacuity_killer, DecoyFinding, MagicLiteralAuditReport, VacuityFamily,
    VacuityFamilyOutcome, VacuityReport, RULE_VERIFY_MAGIC_LITERAL, RULE_VERIFY_VACUITY,
};
pub use crate::wasm_gate::{
    audit_wasm_bytecode, verify_wasm_bytecode, wasm_gate_sarif_rules, WasmGateFinding,
    WasmGateReport, ENVOY_WASM_ALLOWED_IMPORTS, RULE_WASM_MEMORY_GROW, RULE_WASM_NON_MVP,
    RULE_WASM_RESOURCE_CEILING, RULE_WASM_STATEFUL_ENTRY, RULE_WASM_UNAUTHORIZED_IMPORT,
    WASM_GATE_RULES,
};

/// Default deterministic ChaCha20 RNG seed used by [`VerifyConfig::default`].
pub const DEFAULT_VERIFY_SEED: u64 = 0xCA15_504E_0001_0001;

/// Canonical SARIF rule descriptors for Plane-B formal verification (`CAISSON-VERIFY-001..006`).
pub const VERIFY_GATE_RULES: &[(&str, &str)] = &[
    (
        RULE_VERIFY_DUAL_LINEAGE,
        "Primary and secondary Wasm lineages must produce 0-bit identical verdicts and canonical JCS outputs",
    ),
    (
        RULE_VERIFY_VACUITY,
        "PoV and benign verification corpus must kill 8/8 fault-mutant vacuity families",
    ),
    (
        RULE_VERIFY_MAGIC_LITERAL,
        "Guard specifications must be free of hardcoded decoy literals (User-Agent, static IPv4, test sentinels)",
    ),
    (
        RULE_VERIFY_BENIGN_DIVERGENCE,
        "Authenticated benign cohort replay (>=10,000 samples) must achieve 0.0% divergence",
    ),
    (
        RULE_VERIFY_LINEARITY,
        "Adversarial scaling (1..=16 KiB) must satisfy max Fuel(2N)/Fuel(N) <= 2.2x and Fuel(L_max) <= 50,000",
    ),
    (
        RULE_VERIFY_POV_BYPASS,
        "All 60..=200 hostile structural PoV mutants and static --facts certification must pass with zero bypasses",
    ),
];

/// Errors returned by `caisson-verify` static bytecode gating, runtime execution, or formal
/// verification passes.
#[derive(Debug, Error)]
pub enum VerifyError {
    /// Compiled `.wasm` exceeded the hard size limit (`64 KiB`).
    #[error("Wasm artifact size {size} bytes exceeds hard ceiling {limit} bytes")]
    ArtifactTooLarge {
        /// Actual byte length.
        size: usize,
        /// Hard limit.
        limit: usize,
    },

    /// `wasmparser` or `wasmi` bytecode validation/compilation error.
    #[error("invalid Wasm bytecode: {0}")]
    InvalidWasm(String),

    /// Bytecode violated CAISSON's pure-MVP, `memory.grow`, global, start, memory, or import gate.
    #[error("Wasm policy gate violation: {message}")]
    WasmPolicyViolation {
        /// Human-readable summary of all policy findings.
        message: String,
        /// Structured OASIS SARIF 2.1.0 findings (`CAISSON-WASM-001`..`CAISSON-WASM-005`).
        sarif: Box<SarifLog>,
    },

    /// Deterministic `wasmi` runtime configuration or instantiation error.
    #[error("Wasm runtime error: {0}")]
    Runtime(String),

    /// Dual-lineage equivalence check detected one or more bit-level divergences.
    #[error("dual-lineage divergence detected on `{case_id}` ({total_divergences} total)")]
    DualLineageDivergence {
        /// First failing corpus test case identifier.
        case_id: String,
        /// Total number of divergent cases observed.
        total_divergences: usize,
        /// Structured SARIF log containing `CAISSON-VERIFY-001` findings.
        sarif: Box<SarifLog>,
    },

    /// Structural PoV, vacuity, decoy, `--facts`, benign-cohort, or linearity gate failed.
    #[error("formal verification gate failed: {0}")]
    GateFailed(String),

    /// Formal verification rejected candidate with structured SARIF diagnostics.
    #[error("formal verification rejected candidate: {reason}")]
    VerificationRejected {
        /// Summary of failing verification gates.
        reason: String,
        /// Structured OASIS SARIF 2.1.0 findings across all failed checks.
        sarif: Box<SarifLog>,
    },

    /// Protocol error.
    #[error(transparent)]
    Protocol(#[from] caisson_protocol::ProtocolError),
}

impl VerifyError {
    /// Returns the attached structured [`SarifLog`] if this error produced SARIF diagnostics.
    #[must_use]
    pub fn sarif(&self) -> Option<&SarifLog> {
        match self {
            Self::WasmPolicyViolation { sarif, .. }
            | Self::DualLineageDivergence { sarif, .. }
            | Self::VerificationRejected { sarif, .. } => Some(sarif),
            _ => None,
        }
    }
}

/// Returns all canonical SARIF 2.1.0 reporting descriptors (`CAISSON-WASM-001..005` +
/// `CAISSON-VERIFY-001..006`).
#[must_use]
pub fn all_verify_sarif_rules() -> Vec<SarifReportingDescriptor> {
    let mut rules = wasm_gate_sarif_rules();
    for &(id, desc) in VERIFY_GATE_RULES {
        rules.push(SarifReportingDescriptor {
            id: id.to_owned(),
            short_description: SarifMessage {
                text: desc.to_owned(),
            },
        });
    }
    rules
}

/// Configuration controlling Plane-B formal verification in [`verify_candidate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyConfig {
    /// Number of structural PoV mutants to generate and evaluate (`60..=200`).
    pub pov_mutants: u32,
    /// Number of benign samples when auto-generating the authenticated cohort (`>= 10,000`).
    pub benign_samples: u32,
    /// Deterministic `ChaCha20Rng` seed for PoV, benign cohort, and linearity probes.
    pub seed: u64,
    /// Git commit SHA or revision string recorded in `ProofLockV1`.
    pub commit_sha: String,
    /// Specification trust-root class recorded in `ProofLockV1` / `FormalCertificateV1`
    /// (`SpecOriginKind::AiAuthored` is unconditionally rejected under `NO_AI_AUTHORED_SPECS`).
    pub spec_origin_kind: SpecOriginKind,
    /// Optional `"blake3:<64-hex>"` digest of the verifying `IntentSeal/v1` payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_seal_digest: Option<String>,
    /// Optional Rekor transparency log UUID for `SpecOrigin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intentseal_rekor_uuid: Option<String>,
    /// Receipt creation Unix timestamp in seconds.
    pub created_at_unix: u64,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            pov_mutants: 100,
            benign_samples: MIN_BENIGN_COHORT_SAMPLES,
            seed: DEFAULT_VERIFY_SEED,
            commit_sha: "workspace-local".to_owned(),
            spec_origin_kind: SpecOriginKind::IntentSealHumanSpec,
            intent_seal_digest: None,
            intentseal_rekor_uuid: None,
            created_at_unix: 1_798_234_800,
        }
    }
}

/// Input candidate submitted to [`verify_candidate`] for complete Plane-B formal verification.
#[derive(Debug, Clone)]
pub struct VerificationCandidate<'a> {
    /// Canonical `CaissonGuardSpec/v1` normalized specification.
    pub spec: &'a CaissonGuardSpecV1,
    /// Optional raw `.csn` / `.caisson.cpp` source text audited for decoy literals.
    pub source_text: Option<&'a str>,
    /// Emitted portable dependency-free C++23 source (hashed into `portable_cpp_blake3`).
    pub portable_cpp: &'a str,
    /// Primary production pure-Wasm MVP bytecode.
    pub primary_wasm: &'a [u8],
    /// Secondary independent-lineage pure-Wasm MVP bytecode.
    pub secondary_wasm: &'a [u8],
    /// Certified `--facts` report for this candidate.
    pub facts_report: &'a CaissonFactsReportV1,
    /// Dual-lineage compilation mode used.
    pub dual_lineage_mode: DualLineageMode,
    /// Optional `BORESIGHT` PoV seed payload (`xonoxitron.caisson.pov-seed.v1`).
    pub boresight_seed: Option<&'a BoresightPovSeedV1>,
    /// Optional caller-provided authenticated benign cohort (`>= 10,000` samples when provided).
    pub benign_cohort: Option<&'a [Vec<u8>]>,
}

/// Complete Plane-B verification output produced by [`verify_candidate`], containing ready-to-sign
/// `CaissonProofReceiptV1`, `FormalCertificateV1` (`"caisson-dual-lineage-v1"`), `ProofLockV1`,
/// and OASIS `SarifLog`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationBundle {
    /// Static `wasmparser` gate report for `primary_wasm`.
    pub primary_wasm_gate: WasmGateReport,
    /// Static `wasmparser` gate report for `secondary_wasm`.
    pub secondary_wasm_gate: WasmGateReport,
    /// 0-bit dual-lineage equivalence report across PoV + adversarial + sampled benign cases.
    pub dual_lineage: DualLineageReport,
    /// Magic-literal decoy audit report.
    pub magic_literal_audit: MagicLiteralAuditReport,
    /// 8-family vacuity killer report.
    pub vacuity: VacuityReport,
    /// Structural PoV evaluation report (`60..=200` mutants).
    pub pov: PovReport,
    /// Parallel authenticated benign cohort replay report (`>= 10,000` samples, `0.0%` divergence).
    pub cohort: CohortReplayReport,
    /// Adversarial scaling linearity report (`1..=16 KiB`, `<= 2.2x`, `<= 50,000` fuel).
    pub linearity: LinearityReport,
    /// Validated `CaissonProofReceipt/v1` ready for signing and `.bee` / C7 packaging.
    pub proof_receipt: CaissonProofReceiptV1,
    /// Ready-to-sign `ironforge.formal-cert/v1` (`certificate_format: "caisson-dual-lineage-v1"`).
    pub formal_certificate: FormalCertificateV1,
    /// Validated `ironforge.proof.lock/v1` (Tier-1 + Tier-2 `"caisson-dual-lineage-v1"` entries).
    pub proof_lock: ProofLockV1,
    /// Structured OASIS SARIF 2.1.0 diagnostic log across all Plane-B gates.
    pub sarif: SarifLog,
}

fn verify_facts_invariants(
    facts: &CaissonFactsReportV1,
    spec: &CaissonGuardSpecV1,
) -> Result<(), String> {
    let stack_limit = spec.bounds.max_stack_bytes.min(MAX_STACK_FRAME_BYTES);
    if !facts.certified
        || !facts.zero_syscalls
        || !facts.zero_allocations
        || !facts.zero_exceptions
        || !facts.acyclic_call_graph
        || !facts.barriers_preserved_o0_o3
        || facts.max_call_stack_bytes > stack_limit
    {
        return Err(format!(
            "facts report not certified (certified={}, zero_syscalls={}, zero_alloc={}, zero_exc={}, acyclic={}, barriers_o0_o3={}, stack={}B/{}B)",
            facts.certified,
            facts.zero_syscalls,
            facts.zero_allocations,
            facts.zero_exceptions,
            facts.acyclic_call_graph,
            facts.barriers_preserved_o0_o3,
            facts.max_call_stack_bytes,
            stack_limit
        ));
    }
    Ok(())
}

/// Runs the full Plane-B formal verification pipeline on `candidate`:
/// 1. Validates `CaissonGuardSpecV1`, `NO_AI_AUTHORED_SPECS`, and `--facts` invariants
/// 2. Runs `wasmparser` static bytecode gate on BOTH `primary_wasm` and `secondary_wasm`
/// 3. Runs magic-literal decoy auditor on `spec` and optional `source_text`
/// 4. Generates & evaluates `60..=200` deterministic structural PoV mutants (`0` bypasses)
/// 5. Runs the 8-family vacuity killer (`8/8` killed)
/// 6. Replays `>= 10,000` authenticated benign samples in parallel via `rayon` (`0.0%` divergence +
///    0-bit dual-lineage parity)
/// 7. Runs the 0-bit Dual-Lineage Equivalence Oracle across PoV + adversarial + benign inputs
/// 8. Runs the adversarial linearity gate (`1..=16 KiB`, `<= 2.2x`, `<= 50,000` fuel)
/// 9. Emits validated, ready-to-sign [`CaissonProofReceiptV1`], [`FormalCertificateV1`]
///    (`"caisson-dual-lineage-v1"`), [`ProofLockV1`], and [`SarifLog`].
pub fn verify_candidate(
    candidate: &VerificationCandidate<'_>,
    config: &VerifyConfig,
) -> Result<VerificationBundle, VerifyError> {
    let started = Instant::now();
    candidate.spec.validate()?;

    if config.spec_origin_kind == SpecOriginKind::AiAuthored {
        return Err(VerifyError::GateFailed(
            "NO_AI_AUTHORED_SPECS: SpecOriginKind::AiAuthored is unconditionally forbidden"
                .to_owned(),
        ));
    }

    let mut all_sarif_results: Vec<SarifResult> = Vec::new();
    let mut failure_reasons: Vec<String> = Vec::new();

    if let Err(msg) = verify_facts_invariants(candidate.facts_report, candidate.spec) {
        all_sarif_results.push(wasm_gate::make_sarif_result(
            RULE_VERIFY_POV_BYPASS,
            &candidate.spec.spec_id,
            msg.clone(),
        ));
        failure_reasons.push(msg);
    }

    // 1. Static wasmparser bytecode gate on BOTH lineages (fail early on invalid/unsafe bytecode).
    let primary_wasm_gate = verify_wasm_bytecode(
        candidate.primary_wasm,
        candidate.spec.kind,
        &candidate.spec.bounds,
    )?;
    let secondary_wasm_gate = verify_wasm_bytecode(
        candidate.secondary_wasm,
        candidate.spec.kind,
        &candidate.spec.bounds,
    )?;

    // 2. Magic-literal decoy audit
    let magic_literal_audit = audit_magic_literals(candidate.spec, candidate.source_text);
    if magic_literal_audit.status != MagicLiteralAuditStatus::Clean {
        all_sarif_results.extend(magic_literal_audit.sarif_results.clone());
        failure_reasons.push(format!(
            "magic-literal decoy audit flagged {} finding(s)",
            magic_literal_audit.findings.len()
        ));
    }

    // 3. Deterministic structural PoV corpus (60..=200)
    let pov_mutants = generate_pov_corpus(
        candidate.spec,
        config.pov_mutants,
        config.seed,
        candidate.boresight_seed,
    )?;
    let pov = evaluate_pov_corpus(candidate.primary_wasm, candidate.spec, &pov_mutants)?;
    if !pov.passed {
        all_sarif_results.extend(pov.sarif_results.clone());
        failure_reasons.push(format!(
            "PoV corpus had {} bypass(es) out of {} mutants",
            pov.bypasses, pov.mutants_run
        ));
    }

    // 4. Authenticated benign cohort (>= 10,000 samples)
    let benign_cow: std::borrow::Cow<'_, [Vec<u8>]> = match candidate.benign_cohort {
        Some(slice) => std::borrow::Cow::Borrowed(slice),
        None => std::borrow::Cow::Owned(generate_benign_cohort(
            candidate.spec,
            config.benign_samples,
            config.seed,
        )?),
    };
    let benign_slice: &[Vec<u8>] = benign_cow.as_ref();

    // 5. 8-family vacuity killer
    let benign_probe = benign_slice
        .first()
        .cloned()
        .unwrap_or_else(|| build_valid_sample_for_spec(candidate.spec, config.seed));
    let vacuity = run_vacuity_killer(
        candidate.spec,
        candidate.primary_wasm,
        &pov_mutants,
        &benign_probe,
    )?;
    if !vacuity.passed {
        all_sarif_results.extend(vacuity.sarif_results.clone());
        failure_reasons.push(format!(
            "vacuity killer failed: {}",
            vacuity.kill_ratio_summary
        ));
    }

    // 6. Parallel >= 10,000 benign cohort replay (with dual-lineage check on every single sample)
    let cohort = replay_benign_cohort(
        candidate.primary_wasm,
        Some(candidate.secondary_wasm),
        candidate.spec,
        benign_slice,
    )?;
    if !cohort.passed {
        all_sarif_results.extend(cohort.sarif_results.clone());
        failure_reasons.push(format!(
            "benign cohort replay failed: rejected={}, dual_divergences={}, divergence_pct={:.4}%",
            cohort.rejected_count, cohort.dual_lineage_divergences, cohort.divergence_pct
        ));
    }

    // 7. 0-bit Dual-Lineage Equivalence Oracle across PoV + adversarial scaling + benign sample slice
    let mut dl_cases: Vec<DualLineageCase> = Vec::with_capacity(
        pov_mutants.len() + LINEARITY_PROBE_SIZES.len() + benign_slice.len().min(64),
    );
    for m in &pov_mutants {
        dl_cases.push(DualLineageCase {
            case_id: m.id.clone(),
            corpus: CorpusKind::Pov,
            input: m.payload.clone(),
        });
    }
    for (idx, &size) in LINEARITY_PROBE_SIZES.iter().enumerate() {
        dl_cases.push(DualLineageCase {
            case_id: format!("adv-scale-{size}"),
            corpus: CorpusKind::Adversarial,
            input: build_adversarial_scaling_probe(
                candidate.spec,
                size,
                config.seed.wrapping_add(idx as u64),
            ),
        });
    }
    for (idx, sample) in benign_slice.iter().take(64).enumerate() {
        dl_cases.push(DualLineageCase {
            case_id: format!("benign-{:05}", idx + 1),
            corpus: CorpusKind::Benign,
            input: sample.clone(),
        });
    }

    let dual_lineage = if candidate.dual_lineage_mode == DualLineageMode::NativeIrAndWasm {
        check_ir_vs_wasm_equivalence(
            candidate.spec,
            candidate.primary_wasm,
            candidate.secondary_wasm,
            &dl_cases,
        )?
    } else {
        check_dual_lineage_equivalence(
            candidate.primary_wasm,
            candidate.secondary_wasm,
            candidate.spec.kind,
            &candidate.spec.bounds,
            candidate.spec.output_schema.as_ref(),
            &dl_cases,
        )?
    };
    if !dual_lineage.zero_bit_divergence {
        all_sarif_results.extend(dual_lineage.sarif_results.clone());
        let first_id = dual_lineage
            .divergences
            .first()
            .map_or_else(|| "unknown".to_owned(), |d| d.case_id.clone());
        let sarif = SarifLog::from_results(
            env!("CARGO_PKG_VERSION"),
            all_verify_sarif_rules(),
            all_sarif_results,
        );
        return Err(VerifyError::DualLineageDivergence {
            case_id: first_id,
            total_divergences: dual_lineage.divergences.len(),
            sarif: Box::new(sarif),
        });
    }

    // 8. Adversarial algorithmic linearity gate (1..=16 KiB)
    let linearity =
        check_adversarial_linearity(candidate.primary_wasm, candidate.spec, config.seed)?;
    if !linearity.passed {
        all_sarif_results.extend(linearity.sarif_results.clone());
        failure_reasons.push(format!(
            "linearity gate failed: max_ratio={:.3}x, max_fuel={}",
            linearity.max_ratio_2n_over_n, linearity.max_fuel_observed
        ));
    }

    let sarif = SarifLog::from_results(
        env!("CARGO_PKG_VERSION"),
        all_verify_sarif_rules(),
        all_sarif_results,
    );

    if !failure_reasons.is_empty() {
        return Err(VerifyError::VerificationRejected {
            reason: failure_reasons.join("; "),
            sarif: Box::new(sarif),
        });
    }

    // 9. Assemble ready-to-sign CaissonProofReceiptV1, FormalCertificateV1, and ProofLockV1.
    let spec_blake3 = candidate.spec.compute_digest()?;
    let portable_cpp_blake3 = blake3_digest(candidate.portable_cpp.as_bytes());
    let primary_wasm_blake3 = blake3_digest(candidate.primary_wasm);
    let secondary_wasm_blake3 = blake3_digest(candidate.secondary_wasm);

    let max_fuel_observed = linearity
        .max_fuel_observed
        .max(pov.max_fuel_observed)
        .max(cohort.max_fuel_observed)
        .max(dual_lineage.max_primary_fuel)
        .max(1);

    let proof_receipt = CaissonProofReceiptV1 {
        schema: CAISSON_PROOF_RECEIPT_SCHEMA_V1.to_owned(),
        spec_id: candidate.spec.spec_id.clone(),
        spec_blake3: spec_blake3.clone(),
        portable_cpp_blake3,
        primary_wasm_blake3,
        secondary_wasm_blake3,
        dual_lineage_mode: candidate.dual_lineage_mode,
        zero_bit_divergence: dual_lineage.zero_bit_divergence
            && cohort.dual_lineage_divergences == 0,
        facts_certified: candidate.facts_report.certified,
        wasm_gate_passed: primary_wasm_gate.passed && secondary_wasm_gate.passed,
        asan_fuzzer_runs: 0,
        asan_crashes: 0,
        pov_mutants_run: pov.mutants_run,
        pov_mutants_killed: pov.mutants_killed,
        pov_bypasses: pov.bypasses,
        vacuity_families_tested: vacuity.families_tested,
        vacuity_families_killed: vacuity.families_killed,
        magic_literal_clean: magic_literal_audit.status == MagicLiteralAuditStatus::Clean,
        benign_samples_tested: cohort.samples_tested,
        benign_divergence_pct: cohort.divergence_pct,
        linearity_ratio_2n_over_n: linearity.max_ratio_2n_over_n,
        max_fuel_observed,
        intent_seal_digest: config.intent_seal_digest.clone(),
        created_at_unix: config.created_at_unix,
    };
    proof_receipt.validate()?;

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let proof_hash = proof_receipt.compute_digest()?;
    let verifier_version_digest =
        blake3_digest(format!("caisson-verify/{}", env!("CARGO_PKG_VERSION")).as_bytes());

    let spec_origin = SpecOrigin {
        kind: config.spec_origin_kind,
        spec_digest: spec_blake3.clone(),
        intentseal_rekor_uuid: config.intentseal_rekor_uuid.clone(),
    };

    let formal_certificate = FormalCertificateV1 {
        schema: FORMAL_CERT_SCHEMA_V1.to_owned(),
        target_id: candidate.spec.spec_id.clone(),
        target_ast_digest: spec_blake3.clone(),
        tier: ProofTier::Tier2OptionalPluginAutoverus,
        certificate_format: CAISSON_DUAL_LINEAGE_CERT_FORMAT.to_owned(),
        proof_hash,
        verifier_name: "caisson-verify".to_owned(),
        verifier_version_digest,
        spec_origin: spec_origin.clone(),
        precondition_shims_emitted: true,
        offline_check_ms: elapsed_ms,
        verifier_key_id: None,
        sig: None,
    };

    let cert_digest = formal_certificate.compute_certificate_digest()?;

    let proof_lock = ProofLockV1 {
        schema: PROOF_LOCK_SCHEMA_V1.to_owned(),
        commit_sha: config.commit_sha.clone(),
        spec_authority_policy: SPEC_AUTHORITY_POLICY_NO_AI.to_owned(),
        entries: vec![
            ProofLockEntry {
                target_id: candidate.spec.spec_id.clone(),
                target_ast_digest: spec_blake3.clone(),
                tier: ProofTier::Tier1BehavioralAndMutantPoc,
                spec_origin: spec_origin.clone(),
                vacuity_kill_ratio: Some(vacuity.kill_ratio_summary.clone()),
                magic_literal_audit: Some(magic_literal_audit.status),
                mutant_poc_runs: Some(pov.mutants_run),
                mutant_bypass_count: Some(pov.bypasses),
                benign_differential_divergence: Some(cohort.divergence_pct),
                certificate_format: None,
                certificate_digest: None,
                precondition_shims_emitted: Some(true),
                offline_check_ms: Some(elapsed_ms),
            },
            ProofLockEntry {
                target_id: candidate.spec.spec_id.clone(),
                target_ast_digest: spec_blake3,
                tier: ProofTier::Tier2OptionalPluginAutoverus,
                spec_origin,
                vacuity_kill_ratio: Some(vacuity.kill_ratio_summary.clone()),
                magic_literal_audit: Some(magic_literal_audit.status),
                mutant_poc_runs: Some(pov.mutants_run),
                mutant_bypass_count: Some(pov.bypasses),
                benign_differential_divergence: Some(cohort.divergence_pct),
                certificate_format: Some(CAISSON_DUAL_LINEAGE_CERT_FORMAT.to_owned()),
                certificate_digest: Some(cert_digest),
                precondition_shims_emitted: Some(true),
                offline_check_ms: Some(elapsed_ms),
            },
        ],
    };
    proof_lock.validate()?;

    Ok(VerificationBundle {
        primary_wasm_gate,
        secondary_wasm_gate,
        dual_lineage,
        magic_literal_audit,
        vacuity,
        pov,
        cohort,
        linearity,
        proof_receipt,
        formal_certificate,
        proof_lock,
        sarif,
    })
}
