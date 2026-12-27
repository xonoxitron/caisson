//! Parallel (`rayon`) authenticated benign cohort generator & `>= 10,000`-sample replay gate.
//!
//! Asserts `0.0%` benign differential divergence against unshielded origin behavior (zero false
//! positives) and optional 0-bit dual-lineage parity across all `>= 10,000` benign samples.

use caisson_protocol::{CaissonGuardSpecV1, GuardKind, SarifResult, MIN_BENIGN_COHORT_SAMPLES};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::pov::build_valid_sample_for_spec;
use crate::runtime::{CompiledDeclassifier, CompiledGuard};
use crate::wasm_gate::make_sarif_result;
use crate::VerifyError;

/// SARIF rule ID: Authenticated benign cohort replay detected non-zero divergence (`> 0.0%`).
pub const RULE_VERIFY_BENIGN_DIVERGENCE: &str = "CAISSON-VERIFY-004";

/// Summary produced by [`replay_benign_cohort`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CohortReplayReport {
    /// Total authenticated benign samples replayed (`>= 10,000`).
    pub samples_tested: u32,
    /// Number of benign samples allowed by `primary_wasm`.
    pub allowed_count: u32,
    /// Number of benign samples falsely rejected by `primary_wasm` (MUST be `0`).
    pub rejected_count: u32,
    /// Number of benign samples where `secondary_wasm` diverged from `primary_wasm` (MUST be `0`).
    pub dual_lineage_divergences: u32,
    /// Computed benign divergence percentage (`0.0` required).
    pub divergence_pct: f64,
    /// Peak Wasm instruction fuel observed across the benign cohort.
    pub max_fuel_observed: u64,
    /// True iff `samples_tested >= 10_000`, `rejected_count == 0`, and `dual_lineage_divergences == 0`.
    pub passed: bool,
    /// SARIF findings (`CAISSON-VERIFY-004`) if any benign divergence occurred.
    pub sarif_results: Vec<SarifResult>,
}

/// Deterministically generates `sample_count` (`>= 10,000`) diverse authenticated benign samples
/// matching `spec`.
pub fn generate_benign_cohort(
    spec: &CaissonGuardSpecV1,
    sample_count: u32,
    seed: u64,
) -> Result<Vec<Vec<u8>>, VerifyError> {
    if sample_count < MIN_BENIGN_COHORT_SAMPLES {
        return Err(VerifyError::GateFailed(format!(
            "benign cohort sample_count {sample_count} is below hard minimum {MIN_BENIGN_COHORT_SAMPLES}"
        )));
    }
    let samples: Vec<Vec<u8>> = (0..sample_count)
        .into_par_iter()
        .map(|idx| {
            let sample_seed = seed.wrapping_add(u64::from(idx).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            build_valid_sample_for_spec(spec, sample_seed)
        })
        .collect();
    Ok(samples)
}

/// Replays `>= 10,000` authenticated benign samples in parallel (`rayon`) against `primary_wasm`
/// (and optionally `secondary_wasm`), asserting `0.0%` false-positive divergence and `0`
/// dual-lineage mismatches.
pub fn replay_benign_cohort(
    primary_wasm: &[u8],
    secondary_wasm: Option<&[u8]>,
    spec: &CaissonGuardSpecV1,
    samples: &[Vec<u8>],
) -> Result<CohortReplayReport, VerifyError> {
    let samples_tested = u32::try_from(samples.len()).unwrap_or(u32::MAX);
    if samples_tested < MIN_BENIGN_COHORT_SAMPLES {
        return Err(VerifyError::GateFailed(format!(
            "benign cohort has {samples_tested} samples, minimum required is {MIN_BENIGN_COHORT_SAMPLES}"
        )));
    }

    let max_fuel = spec.bounds.max_fuel;

    // Tuple per sample: (allowed, diverged_from_secondary, max_fuel_for_sample)
    let outcomes: Vec<Result<(bool, bool, u64), VerifyError>> = match spec.kind {
        GuardKind::BeeShieldEnvoyWasm => {
            let primary = CompiledGuard::new(primary_wasm, &spec.bounds)?;
            let secondary = match secondary_wasm {
                Some(bytes) => Some(CompiledGuard::new(bytes, &spec.bounds)?),
                None => None,
            };

            samples
                .par_iter()
                .map(|sample| {
                    let p = primary.eval(sample, max_fuel)?;
                    let (div, sec_fuel) = if let Some(sec) = &secondary {
                        let s = sec.eval(sample, max_fuel)?;
                        let d = p.allowed != s.allowed
                            || p.status_code != s.status_code
                            || p.trapped_out_of_fuel != s.trapped_out_of_fuel;
                        (d, s.fuel_consumed)
                    } else {
                        (false, 0)
                    };
                    Ok((p.allowed, div, p.fuel_consumed.max(sec_fuel)))
                })
                .collect()
        }
        GuardKind::CaplockC7Declassifier => {
            let schema = spec.output_schema.as_ref().ok_or_else(|| {
                VerifyError::GateFailed("CaplockC7Declassifier missing output_schema".to_owned())
            })?;
            let primary = CompiledDeclassifier::new(primary_wasm, &spec.bounds)?;
            let secondary = match secondary_wasm {
                Some(bytes) => Some(CompiledDeclassifier::new(bytes, &spec.bounds)?),
                None => None,
            };

            samples
                .par_iter()
                .map(|sample| {
                    let p = primary.eval(sample, schema, max_fuel)?;
                    let (div, sec_fuel) = if let Some(sec) = &secondary {
                        let s = sec.eval(sample, schema, max_fuel)?;
                        let d = p.allowed != s.allowed
                            || p.status_code != s.status_code
                            || p.trapped_out_of_fuel != s.trapped_out_of_fuel
                            || p.canonical_jcs != s.canonical_jcs;
                        (d, s.fuel_consumed)
                    } else {
                        (false, 0)
                    };
                    Ok((p.allowed, div, p.fuel_consumed.max(sec_fuel)))
                })
                .collect()
        }
    };

    let mut allowed_count = 0u32;
    let mut rejected_count = 0u32;
    let mut dual_lineage_divergences = 0u32;
    let mut max_fuel_observed = 0u64;

    for item in outcomes {
        let (allowed, div, fuel) = item?;
        if allowed {
            allowed_count += 1;
        } else {
            rejected_count += 1;
        }
        if div {
            dual_lineage_divergences += 1;
        }
        max_fuel_observed = max_fuel_observed.max(fuel);
    }

    let divergence_pct = if samples_tested == 0 {
        100.0
    } else {
        (f64::from(rejected_count) / f64::from(samples_tested)) * 100.0
    };
    let passed = rejected_count == 0 && dual_lineage_divergences == 0 && divergence_pct == 0.0;

    let mut sarif_results = Vec::new();
    if rejected_count > 0 {
        sarif_results.push(make_sarif_result(
            RULE_VERIFY_BENIGN_DIVERGENCE,
            &spec.spec_id,
            format!(
                "benign cohort replay rejected {rejected_count}/{samples_tested} samples ({divergence_pct:.4}% divergence; 0.0% required)"
            ),
        ));
    }
    if dual_lineage_divergences > 0 {
        sarif_results.push(make_sarif_result(
            RULE_VERIFY_BENIGN_DIVERGENCE,
            &spec.spec_id,
            format!(
                "benign cohort replay observed {dual_lineage_divergences} dual-lineage divergences across {samples_tested} samples"
            ),
        ));
    }

    Ok(CohortReplayReport {
        samples_tested,
        allowed_count,
        rejected_count,
        dual_lineage_divergences,
        divergence_pct,
        max_fuel_observed,
        passed,
        sarif_results,
    })
}
