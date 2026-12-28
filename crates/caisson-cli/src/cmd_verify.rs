//! Implementation of `caisson verify <target> [--mutants 120] [--cohort 10000] [--boresight-seed] [--sarif] [--html] [--json]`.

use std::path::Path;

use anyhow::{bail, Context as _, Result};
use caisson_dsl::{compile_source_with_sarif, format_diagnostic_snippet};
use caisson_protocol::{
    blake3_digest, certify_facts_report, facts_violations_to_sarif, require_certified_facts,
    BoresightPovSeedV1, CaissonProofReceiptV1, DualLineageMode, GuardKind, ResourceBounds,
    BORESIGHT_POV_SEED_SCHEMA_V1,
};
use caisson_verify::{
    audit_wasm_bytecode, verify_candidate, VerificationCandidate, VerifyConfig, WasmGateReport,
    C7_ABI_VERSION_EXPORT, C7_TRANSDUCE_EXPORT,
};
use owo_colors::OwoColorize as _;
use serde::Serialize;

use crate::html_report::{render_full_verification_html, render_wasm_only_html};
use crate::io::{
    current_unix_secs, read_bytes_safe, read_string_safe, write_bytes_safe, write_json_pretty_safe,
    MAX_ARTIFACT_READ_BYTES, MAX_SPEC_READ_BYTES,
};
use crate::SilentExitError;

/// Structured JSON report emitted by `caisson verify --json` (`caisson.verify.report/v1`).
#[derive(Debug, Serialize)]
pub struct VerifyReport {
    /// Canonical schema identifier (`"caisson.verify.report/v1"`).
    pub schema: &'static str,
    /// Verification outcome (`"verified"` or `"rejected"`).
    pub status: &'static str,
    /// Verification mode (`"full_plane_b"` or `"wasm_bytecode_gate"`).
    pub mode: &'static str,
    /// Target path inspected.
    pub target: String,
    /// Spec identifier (for full spec verification).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_id: Option<String>,
    /// Target guard kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_kind: Option<GuardKind>,
    /// Primary Wasm BLAKE3 digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm_blake3: Option<String>,
    /// Static `wasmparser` gate summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm_gate: Option<WasmGateReport>,
    /// Full Plane-B `CaissonProofReceipt/v1` (when verifying a spec).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_receipt: Option<CaissonProofReceiptV1>,
    /// Optional `FormalCertificateV1` digest (`"caisson-dual-lineage-v1"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formal_certificate_digest: Option<String>,
    /// Optional `ProofLockV1` digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_lock_digest: Option<String>,
    /// Optional path where OASIS SARIF 2.1.0 output was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sarif_path: Option<String>,
    /// Optional path where standalone zero-JS Dark/Light HTML+SVG report was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html_path: Option<String>,
    /// Number of SARIF findings emitted.
    pub sarif_findings_count: usize,
    /// Optional rejection diagnostic message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Optional CLI arguments for `caisson verify`.
pub struct VerifyArgs<'a> {
    /// Path to `.csn`, `.caisson.cpp`, or compiled `.wasm`.
    pub target: &'a Path,
    /// Number of deterministic structural PoV mutants (`60..=200`).
    pub mutants: u32,
    /// Number of authenticated benign cohort samples (`>= 10,000`).
    pub cohort: u32,
    /// Optional `BoresightPovSeedV1` JSON file path.
    pub boresight_seed: Option<&'a Path>,
    /// Optional SARIF 2.1.0 output file path.
    pub sarif_out: Option<&'a Path>,
    /// Optional standalone zero-JS Dark/Light HTML+SVG report output file path.
    pub html_out: Option<&'a Path>,
    /// Deterministic RNG seed.
    pub seed: u64,
    /// Optional explicit guard kind override for standalone `.wasm` targets.
    pub explicit_kind: Option<GuardKind>,
}

/// Loads and validates a `BoresightPovSeedV1` JSON file safely.
pub fn load_boresight_seed(path: &Path) -> Result<BoresightPovSeedV1> {
    let raw = read_string_safe(path, MAX_SPEC_READ_BYTES, "BoresightPoVSeed JSON")?;
    let seed: BoresightPovSeedV1 = serde_json::from_str(&raw)
        .with_context(|| format!("invalid BoresightPovSeedV1 JSON in `{}`", path.display()))?;
    if seed.schema != BORESIGHT_POV_SEED_SCHEMA_V1 {
        bail!(
            "invalid BoresightPovSeedV1 schema `{}` (expected `{BORESIGHT_POV_SEED_SCHEMA_V1}`)",
            seed.schema
        );
    }
    Ok(seed)
}

/// Detects whether a `.wasm` binary targets `CaplockC7Declassifier` or `BeeShieldEnvoyWasm`
/// by inspecting its exported symbol names.
fn detect_wasm_kind(wasm_bytes: &[u8]) -> GuardKind {
    let probe = audit_wasm_bytecode(
        wasm_bytes,
        GuardKind::BeeShieldEnvoyWasm,
        &ResourceBounds::default(),
    );
    if probe
        .exports
        .iter()
        .any(|e| e == C7_TRANSDUCE_EXPORT || e == C7_ABI_VERSION_EXPORT)
    {
        GuardKind::CaplockC7Declassifier
    } else {
        GuardKind::BeeShieldEnvoyWasm
    }
}

/// Runs `caisson verify`.
pub fn run(args: VerifyArgs<'_>, json: bool) -> Result<()> {
    let raw_bytes = read_bytes_safe(args.target, MAX_ARTIFACT_READ_BYTES, "verify target")?;
    let is_wasm = args
        .target
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("wasm"))
        || raw_bytes.starts_with(b"\0asm");

    if is_wasm {
        return run_wasm_only(args, &raw_bytes, json);
    }

    let source = String::from_utf8(raw_bytes).with_context(|| {
        format!(
            "target `{}` is neither a `.wasm` binary nor valid UTF-8 LangSec spec",
            args.target.display()
        )
    })?;
    let source_label = args.target.display().to_string();

    let (compile_res, dialect_sarif) = compile_source_with_sarif(&source, &source_label);
    let compiled = match compile_res {
        Ok(c) => c,
        Err(err) => {
            if let Some(sarif_path) = args.sarif_out {
                write_json_pretty_safe(sarif_path, &dialect_sarif, "SARIF report")?;
            }
            let findings_count: usize = dialect_sarif.runs.iter().map(|r| r.results.len()).sum();
            let (diag_rule, diag_line, diag_col, diag_msg) = err.diagnostic_parts();
            let snippet = format_diagnostic_snippet(
                &source_label,
                &source,
                diag_line,
                diag_col,
                diag_rule,
                &diag_msg,
            );
            let report = VerifyReport {
                schema: "caisson.verify.report/v1",
                status: "rejected",
                mode: "full_plane_b",
                target: source_label,
                spec_id: None,
                guard_kind: None,
                wasm_blake3: None,
                wasm_gate: None,
                proof_receipt: None,
                formal_certificate_digest: None,
                proof_lock_digest: None,
                sarif_path: args.sarif_out.map(|p| p.display().to_string()),
                html_path: None,
                sarif_findings_count: findings_count,
                error: Some(err.to_string()),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Err(SilentExitError(err.to_string()).into());
            }
            eprintln!(
                "{} Verification rejected `{}` during LangSec compilation",
                "[REJECTED]".red().bold(),
                report.target
            );
            eprint!("{snippet}");
            return Err(SilentExitError(err.to_string()).into());
        }
    };

    let certified_facts = certify_facts_report(&compiled.facts_report, None);
    if let Err(err) = require_certified_facts(&certified_facts, None) {
        if let Some(sarif_path) = args.sarif_out {
            let facts_sarif = facts_violations_to_sarif(
                &certified_facts,
                &source_label,
                env!("CARGO_PKG_VERSION"),
            );
            write_json_pretty_safe(sarif_path, &facts_sarif, "SARIF report")?;
        }
        return Err(err).context("static --facts certification failed");
    }

    let boresight_seed = match args.boresight_seed {
        Some(p) => Some(load_boresight_seed(p)?),
        None => None,
    };

    let config = VerifyConfig {
        pov_mutants: args.mutants,
        benign_samples: args.cohort,
        seed: args.seed,
        created_at_unix: current_unix_secs(),
        ..VerifyConfig::default()
    };

    let candidate = VerificationCandidate {
        spec: &compiled.spec,
        source_text: Some(&source),
        portable_cpp: &compiled.portable_cpp,
        primary_wasm: &compiled.primary_wasm,
        secondary_wasm: &compiled.secondary_wasm,
        facts_report: &certified_facts,
        dual_lineage_mode: DualLineageMode::NativeIrAndWasm,
        boresight_seed: boresight_seed.as_ref(),
        benign_cohort: None,
    };

    let bundle = match verify_candidate(&candidate, &config) {
        Ok(b) => b,
        Err(err) => {
            let mut findings_count = 0usize;
            if let Some(err_sarif) = err.sarif() {
                findings_count = err_sarif.runs.iter().map(|r| r.results.len()).sum();
                if let Some(sarif_path) = args.sarif_out {
                    write_json_pretty_safe(sarif_path, err_sarif, "SARIF report")?;
                }
            }
            let report = VerifyReport {
                schema: "caisson.verify.report/v1",
                status: "rejected",
                mode: "full_plane_b",
                target: source_label,
                spec_id: Some(compiled.spec.spec_id),
                guard_kind: Some(compiled.spec.kind),
                wasm_blake3: Some(blake3_digest(&compiled.primary_wasm)),
                wasm_gate: None,
                proof_receipt: None,
                formal_certificate_digest: None,
                proof_lock_digest: None,
                sarif_path: args.sarif_out.map(|p| p.display().to_string()),
                html_path: None,
                sarif_findings_count: findings_count,
                error: Some(err.to_string()),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Err(SilentExitError(err.to_string()).into());
            }
            return Err(err).context("Plane-B formal verification failed");
        }
    };

    if let Some(sarif_path) = args.sarif_out {
        write_json_pretty_safe(sarif_path, &bundle.sarif, "SARIF report")?;
    }

    let cert_digest = bundle.formal_certificate.compute_certificate_digest()?;
    let lock_digest = bundle.proof_lock.compute_digest()?;
    let findings_count: usize = bundle.sarif.runs.iter().map(|r| r.results.len()).sum();

    if let Some(html_path) = args.html_out {
        let html = render_full_verification_html(
            &source_label,
            &bundle,
            &cert_digest,
            &lock_digest,
            certified_facts.max_call_stack_bytes,
        );
        write_bytes_safe(html_path, html.as_bytes(), "HTML verification report")?;
    }

    let report = VerifyReport {
        schema: "caisson.verify.report/v1",
        status: "verified",
        mode: "full_plane_b",
        target: source_label,
        spec_id: Some(compiled.spec.spec_id),
        guard_kind: Some(compiled.spec.kind),
        wasm_blake3: Some(bundle.proof_receipt.primary_wasm_blake3.clone()),
        wasm_gate: Some(bundle.primary_wasm_gate),
        proof_receipt: Some(bundle.proof_receipt),
        formal_certificate_digest: Some(cert_digest),
        proof_lock_digest: Some(lock_digest),
        sarif_path: args.sarif_out.map(|p| p.display().to_string()),
        html_path: args.html_out.map(|p| p.display().to_string()),
        sarif_findings_count: findings_count,
        error: None,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if let Some(ref receipt) = report.proof_receipt {
        println!(
            "{} Plane-B verification PASSED for `{}`",
            "[VERIFIED]".green().bold(),
            receipt.spec_id.bold()
        );
        println!(
            "  Wasm MVP gate:  PASS ({} bytes, 0 WASI imports)",
            report.wasm_gate.as_ref().map_or(0, |g| g.size_bytes)
        );
        println!(
            "  Dual-lineage:   0-bit divergence ({:?})",
            receipt.dual_lineage_mode
        );
        println!(
            "  Vacuity & PoV:  {}/{} vacuity killed | {}/{} PoV killed ({} bypasses)",
            receipt.vacuity_families_killed,
            receipt.vacuity_families_tested,
            receipt.pov_mutants_killed,
            receipt.pov_mutants_run,
            receipt.pov_bypasses
        );
        println!(
            "  Benign cohort:  {} samples ({:.2}% divergence)",
            receipt.benign_samples_tested, receipt.benign_divergence_pct
        );
        println!(
            "  Linearity/Fuel: {:.3}x (<= 2.2x) | peak {} fuel (<= 50,000)",
            receipt.linearity_ratio_2n_over_n, receipt.max_fuel_observed
        );
        if let Some(ref sp) = report.sarif_path {
            println!("  SARIF written:  {}", sp.cyan());
        }
        if let Some(ref hp) = report.html_path {
            println!("  HTML written:   {}", hp.cyan());
        }
    }

    Ok(())
}

fn run_wasm_only(args: VerifyArgs<'_>, wasm_bytes: &[u8], json: bool) -> Result<()> {
    let kind = args
        .explicit_kind
        .unwrap_or_else(|| detect_wasm_kind(wasm_bytes));
    let gate = audit_wasm_bytecode(wasm_bytes, kind, &ResourceBounds::default());

    if let Some(sarif_path) = args.sarif_out {
        write_json_pretty_safe(sarif_path, &gate.sarif, "SARIF report")?;
    }

    let target_label = args.target.display().to_string();
    let wasm_blake3 = blake3_digest(wasm_bytes);
    if let Some(html_path) = args.html_out {
        let html = render_wasm_only_html(&target_label, &wasm_blake3, &gate);
        write_bytes_safe(html_path, html.as_bytes(), "HTML verification report")?;
    }

    let findings_count = gate.findings.len();
    let passed = gate.passed;
    let error_msg = if passed {
        None
    } else {
        Some(
            gate.findings
                .iter()
                .map(|f| format!("[{}] {}", f.rule_id, f.message))
                .collect::<Vec<_>>()
                .join("; "),
        )
    };

    let report = VerifyReport {
        schema: "caisson.verify.report/v1",
        status: if passed { "verified" } else { "rejected" },
        mode: "wasm_bytecode_gate",
        target: target_label,
        spec_id: None,
        guard_kind: Some(kind),
        wasm_blake3: Some(wasm_blake3),
        wasm_gate: Some(gate),
        proof_receipt: None,
        formal_certificate_digest: None,
        proof_lock_digest: None,
        sarif_path: args.sarif_out.map(|p| p.display().to_string()),
        html_path: args.html_out.map(|p| p.display().to_string()),
        sarif_findings_count: findings_count,
        error: error_msg.clone(),
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if passed {
        println!(
            "{} Static Wasm MVP gate PASSED for `{}` ({:?})",
            "[VERIFIED]".green().bold(),
            report.target.cyan(),
            kind
        );
        if let Some(ref hp) = report.html_path {
            println!("  HTML written:   {}", hp.cyan());
        }
    } else {
        eprintln!(
            "{} Static Wasm MVP gate REJECTED `{}` ({} finding(s))",
            "[REJECTED]".red().bold(),
            report.target,
            findings_count
        );
    }

    if passed {
        Ok(())
    } else {
        Err(
            SilentExitError(error_msg.unwrap_or_else(|| "Wasm bytecode gate failed".to_owned()))
                .into(),
        )
    }
}
