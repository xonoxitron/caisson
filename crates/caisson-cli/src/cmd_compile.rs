//! Implementation of `caisson compile <spec> [--out-dir] [--lineage native|ftlc|clang] [--jail-mode mock|live] [--pin] [--json]`.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{bail, Context as _, Result};
use caisson_dsl::{compile_source_with_sarif, format_diagnostic_snippet};
use caisson_jail::{
    compile_portable_cpp_with_clang_wasm, run_jailed_compile, FtlcPinManifest, JailCompileRequest,
    JailMode, JailPolicy, MockArtifactBundle,
};
use caisson_protocol::{
    blake3_digest, certify_facts_report, facts_violations_to_sarif, jcs_blake3_digest,
    require_certified_facts, GuardKind,
};
use owo_colors::OwoColorize as _;
use serde::Serialize;

use crate::io::{
    ensure_safe_dir, read_string_safe, write_bytes_safe, write_json_pretty_safe,
    MAX_SPEC_READ_BYTES,
};
use crate::SilentExitError;

/// Compiler lineage selection for `caisson compile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CompileLineage {
    /// Pure-Rust Wasm MVP compiler + independent IR abstract interpreter (default cross-OS mode).
    Native,
    /// External SHA-256-pinned `ftlc-caisson` inside Linux unprivileged namespaces (fail-closed).
    Ftlc,
    /// External `clang++ --target=wasm32` independent C++23 lineage (fail-closed if absent).
    Clang,
}

/// Structured JSON report emitted by `caisson compile --json` (`caisson.compile.report/v1`).
#[derive(Debug, Serialize)]
pub struct CompileReport {
    /// Canonical schema identifier (`"caisson.compile.report/v1"`).
    pub schema: &'static str,
    /// Compilation verdict (`"compiled"` or `"rejected"`).
    pub status: &'static str,
    /// Input specification file path.
    pub spec_path: String,
    /// Output directory path.
    pub out_dir: String,
    /// Plane-A jail execution mode used (`"Mock"` or `"Live"`).
    pub jail_mode: JailMode,
    /// Compiler lineage used (`"native"`, `"ftlc"`, or `"clang"`).
    pub lineage: CompileLineage,
    /// Optional compiled spec identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_id: Option<String>,
    /// Optional transducer kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_kind: Option<GuardKind>,
    /// Optional `"blake3:<64-hex>"` digest of canonical `CaissonGuardSpec/v1`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_blake3: Option<String>,
    /// Optional `"blake3:<64-hex>"` digest of primary pure-Wasm MVP binary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_wasm_blake3: Option<String>,
    /// Optional `"blake3:<64-hex>"` digest of secondary independent-lineage Wasm binary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_wasm_blake3: Option<String>,
    /// Optional `"blake3:<64-hex>"` digest of certified `--facts` report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub facts_digest: Option<String>,
    /// Primary Wasm binary size in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_wasm_bytes: Option<usize>,
    /// Longest-path static stack frame bytes certified by `--facts`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_call_stack_bytes: Option<u32>,
    /// True iff `--facts` static certification passed.
    pub facts_certified: bool,
    /// Paths of artifacts written to `out_dir`.
    pub outputs: CompileOutputs,
    /// Triggered SARIF rule IDs (empty on clean compile).
    pub sarif_rule_ids: Vec<String>,
    /// Total SARIF findings recorded in `check.sarif`.
    pub sarif_findings_count: usize,
    /// Optional rejection diagnostic message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Optional formatted `file:line:col` caret diagnostic snippet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

/// File paths emitted by `caisson compile`.
#[derive(Debug, Default, Serialize)]
pub struct CompileOutputs {
    /// Primary pure-Wasm MVP binary path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wasm: Option<String>,
    /// Secondary independent-lineage Wasm MVP binary path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_wasm: Option<String>,
    /// Portable dependency-free C++23 source path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpp: Option<String>,
    /// Certified `--facts` JSON report path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub facts: Option<String>,
    /// `IRONFORGE` `SBM/v1` JSON manifest path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbm: Option<String>,
    /// OASIS SARIF 2.1.0 report path.
    pub sarif: String,
}

/// Sanitizes a spec name into a flat filename stem (`[a-zA-Z0-9._-]`).
fn sanitize_stem(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "guard".to_owned()
    } else {
        out
    }
}

/// Runs `caisson compile`.
pub fn run(
    spec_path: &Path,
    out_dir: &Path,
    jail_mode: JailMode,
    lineage: CompileLineage,
    pin_path: Option<&Path>,
    json: bool,
) -> Result<()> {
    ensure_safe_dir(out_dir, "compile output directory")?;

    let source = read_string_safe(spec_path, MAX_SPEC_READ_BYTES, "LangSec specification")?;
    let source_label = spec_path.display().to_string();
    let sarif_path = out_dir.join("check.sarif");

    let effective_jail_mode = match lineage {
        CompileLineage::Ftlc => JailMode::Live,
        CompileLineage::Native | CompileLineage::Clang => jail_mode,
    };

    let (compile_res, dialect_sarif) = compile_source_with_sarif(&source, &source_label);
    let compiled = match compile_res {
        Ok(c) => c,
        Err(err) => {
            write_json_pretty_safe(&sarif_path, &dialect_sarif, "check.sarif")?;
            let mut rule_ids: BTreeSet<String> = BTreeSet::new();
            let mut findings_count = 0usize;
            for run in &dialect_sarif.runs {
                findings_count += run.results.len();
                for r in &run.results {
                    rule_ids.insert(r.rule_id.clone());
                }
            }
            let (diag_rule, diag_line, diag_col, diag_msg) = err.diagnostic_parts();
            let snippet = format_diagnostic_snippet(
                &source_label,
                &source,
                diag_line,
                diag_col,
                diag_rule,
                &diag_msg,
            );
            let report = CompileReport {
                schema: "caisson.compile.report/v1",
                status: "rejected",
                spec_path: source_label,
                out_dir: out_dir.display().to_string(),
                jail_mode: effective_jail_mode,
                lineage,
                spec_id: None,
                guard_kind: None,
                spec_blake3: None,
                primary_wasm_blake3: None,
                secondary_wasm_blake3: None,
                facts_digest: None,
                primary_wasm_bytes: None,
                max_call_stack_bytes: None,
                facts_certified: false,
                outputs: CompileOutputs {
                    sarif: sarif_path.display().to_string(),
                    ..CompileOutputs::default()
                },
                sarif_rule_ids: rule_ids.into_iter().collect(),
                sarif_findings_count: findings_count,
                error: Some(err.to_string()),
                diagnostic: Some(snippet.clone()),
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Err(SilentExitError(err.to_string()).into());
            }
            eprintln!(
                "{} Rejected `{}` ({} SARIF finding(s); wrote `{}`)",
                "[REJECTED]".red().bold(),
                report.spec_path,
                report.sarif_findings_count,
                report.outputs.sarif
            );
            eprint!("{snippet}");
            for rule in &report.sarif_rule_ids {
                eprintln!("  {} {rule}", "x".red());
            }
            return Err(SilentExitError(err.to_string()).into());
        }
    };

    // Static --facts certification (Plane B invariant enforced right after compilation).
    let certified_facts = certify_facts_report(&compiled.facts_report, None);
    if let Err(err) = require_certified_facts(&certified_facts, None) {
        let facts_sarif =
            facts_violations_to_sarif(&certified_facts, &source_label, env!("CARGO_PKG_VERSION"));
        write_json_pretty_safe(&sarif_path, &facts_sarif, "check.sarif")?;
        let mut rule_ids: BTreeSet<String> = BTreeSet::new();
        let mut findings_count = 0usize;
        for run in &facts_sarif.runs {
            findings_count += run.results.len();
            for r in &run.results {
                rule_ids.insert(r.rule_id.clone());
            }
        }
        let report = CompileReport {
            schema: "caisson.compile.report/v1",
            status: "rejected",
            spec_path: source_label,
            out_dir: out_dir.display().to_string(),
            jail_mode: effective_jail_mode,
            lineage,
            spec_id: Some(compiled.spec.spec_id.clone()),
            guard_kind: Some(compiled.spec.kind),
            spec_blake3: compiled.spec.compute_digest().ok(),
            primary_wasm_blake3: None,
            secondary_wasm_blake3: None,
            facts_digest: None,
            primary_wasm_bytes: None,
            max_call_stack_bytes: Some(certified_facts.max_call_stack_bytes),
            facts_certified: false,
            outputs: CompileOutputs {
                sarif: sarif_path.display().to_string(),
                ..CompileOutputs::default()
            },
            sarif_rule_ids: rule_ids.into_iter().collect(),
            sarif_findings_count: findings_count,
            error: Some(err.to_string()),
            diagnostic: None,
        };
        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Err(SilentExitError(err.to_string()).into());
        }
        return Err(err).context("static --facts certification failed");
    }

    // Plane-A ephemeral jail staging, directive scanning, and post-run object-file scrubbing.
    let pin_manifest = match pin_path {
        Some(p) => Some(
            FtlcPinManifest::load_from_file(p)
                .with_context(|| format!("failed loading pin manifest `{}`", p.display()))?,
        ),
        None => None,
    };

    let mut jail_req = JailCompileRequest::new(spec_path.to_path_buf());
    jail_req.pin_manifest = pin_manifest.clone();

    let jail_policy = match effective_jail_mode {
        JailMode::Mock => {
            jail_req.mock_artifacts = Some(MockArtifactBundle {
                wasm_bytes: compiled.primary_wasm.clone(),
                facts_report: Some(certified_facts.clone()),
                ..MockArtifactBundle::default()
            });
            JailPolicy {
                mode: JailMode::Mock,
                ..JailPolicy::default()
            }
        }
        JailMode::Live => {
            let host_pin = pin_manifest
                .as_ref()
                .and_then(|m| m.binary_pin.pin_for_current_host())
                .map(str::to_owned);
            JailPolicy::strict_live(host_pin)
        }
    };

    let jail_out = run_jailed_compile(&jail_req, &jail_policy).with_context(|| {
        if effective_jail_mode == JailMode::Live {
            "Plane-A live jailed `ftlc-caisson` compilation failed (fail-closed; no silent fallback). Install SHA-256-pinned `ftlc-caisson` or explicitly pass `--lineage native --jail-mode mock`"
        } else {
            "Plane-A jailed compilation failed"
        }
    })?;

    // Zero silent fallback: jailed compilation MUST emit a non-empty Wasm binary.
    if jail_out.wasm_bytes.is_empty() {
        bail!(
            "Plane-A {:?} compiler produced empty guard.wasm (0 bytes); refusing silent fallback (pass `--lineage native --jail-mode mock` to use CAISSON's pure-Rust compiler)",
            jail_out.mode
        );
    }

    // Optional external `clang++ --target=wasm32` independent C++23 lineage (strictly fail-closed).
    let secondary_wasm_bytes: Vec<u8> = match lineage {
        CompileLineage::Clang => {
            let include_dir = Path::new("include");
            let inc_opt = include_dir.is_dir().then_some(include_dir);
            compile_portable_cpp_with_clang_wasm(&compiled.portable_cpp, inc_opt, &JailPolicy::default())
                .context(
                    "external `clang++ --target=wasm32` lineage failed (fail-closed; install `clang++` + `wasm-ld` or pass `--lineage native`)",
                )?
        }
        CompileLineage::Native | CompileLineage::Ftlc => compiled.secondary_wasm.clone(),
    };

    let effective_wasm = &jail_out.wasm_bytes;

    let stem = sanitize_stem(&compiled.spec.name);
    let wasm_path = out_dir.join(format!("{stem}.wasm"));
    let secondary_wasm_path = out_dir.join(format!("{stem}.secondary.wasm"));
    let cpp_path = out_dir.join(format!("{stem}.cpp"));
    let facts_path = out_dir.join("facts.json");
    let sbm_path = out_dir.join("guard.sbm.json");

    write_bytes_safe(&wasm_path, effective_wasm, "primary Wasm MVP binary")?;
    write_bytes_safe(
        &secondary_wasm_path,
        &secondary_wasm_bytes,
        "secondary Wasm MVP binary",
    )?;
    write_bytes_safe(
        &cpp_path,
        compiled.portable_cpp.as_bytes(),
        "portable C++23 source",
    )?;
    write_json_pretty_safe(&facts_path, &certified_facts, "facts.json")?;
    write_json_pretty_safe(&sbm_path, &compiled.sbm, "guard.sbm.json")?;
    write_json_pretty_safe(&sarif_path, &dialect_sarif, "check.sarif")?;

    let spec_blake3 = compiled.spec.compute_digest()?;
    let primary_wasm_blake3 = blake3_digest(effective_wasm);
    let secondary_wasm_blake3 = blake3_digest(&secondary_wasm_bytes);
    let facts_digest = jcs_blake3_digest(&certified_facts)?;

    let report = CompileReport {
        schema: "caisson.compile.report/v1",
        status: "compiled",
        spec_path: source_label,
        out_dir: out_dir.display().to_string(),
        jail_mode: jail_out.mode,
        lineage,
        spec_id: Some(compiled.spec.spec_id),
        guard_kind: Some(compiled.spec.kind),
        spec_blake3: Some(spec_blake3),
        primary_wasm_blake3: Some(primary_wasm_blake3),
        secondary_wasm_blake3: Some(secondary_wasm_blake3),
        facts_digest: Some(facts_digest),
        primary_wasm_bytes: Some(effective_wasm.len()),
        max_call_stack_bytes: Some(certified_facts.max_call_stack_bytes),
        facts_certified: certified_facts.certified,
        outputs: CompileOutputs {
            wasm: Some(wasm_path.display().to_string()),
            secondary_wasm: Some(secondary_wasm_path.display().to_string()),
            cpp: Some(cpp_path.display().to_string()),
            facts: Some(facts_path.display().to_string()),
            sbm: Some(sbm_path.display().to_string()),
            sarif: sarif_path.display().to_string(),
        },
        sarif_rule_ids: Vec::new(),
        sarif_findings_count: 0,
        error: None,
        diagnostic: None,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} Compiled `{}` ({:?}/{:?}, {} bytes Wasm MVP, stack={}B)",
            "[COMPILED]".green().bold(),
            report.spec_id.as_deref().unwrap_or("guard").bold(),
            report.jail_mode,
            report.lineage,
            report.primary_wasm_bytes.unwrap_or(0),
            report.max_call_stack_bytes.unwrap_or(0)
        );
        if let Some(ref p) = report.outputs.wasm {
            println!("  Wasm MVP:   {}", p.cyan());
        }
        if let Some(ref p) = report.outputs.cpp {
            println!("  C++23:      {}", p.cyan());
        }
        if let Some(ref p) = report.outputs.facts {
            println!("  --facts:    {} (certified)", p.cyan());
        }
        if let Some(ref p) = report.outputs.sbm {
            println!("  SBM/v1:     {}", p.cyan());
        }
        println!("  SARIF:      {} (0 findings)", report.outputs.sarif.cyan());
    }

    Ok(())
}
