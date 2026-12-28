//! # `caisson-dsl`
//!
//! LangSec boundary-guard and `CAPLOCK` C7 declassifier frontend:
//! - Safe-dialect AST & lexical gate enforcing all 8 CAISSON rules (`CAISSON-DSL-001`..=`008`):
//!   zero raw pointer arithmetic / unsafe casts, zero heap/alloca/VLA allocations, zero unions /
//!   raw `memcpy`, zero inline asm / `setjmp` / exceptions / `goto`, zero unchecked fnptrs,
//!   strict `__load`/`#include`/`#embed` path & OS-header bans, call-graph acyclicity, and
//!   decoy magic-literal rejection with structured OASIS SARIF 2.1.0 diagnostics.
//! - Declarative `.csn` and recursive-descent C++23 `.caisson.cpp` parser with exact `line:col`
//!   caret diagnostics (`CAISSON-DSL-000`) producing canonical `CaissonGuardSpec/v1`.
//! - $O(n)$ linear-time regex validator/automaton, strict RFC 8259/8785 JSON/JCS transducer IR,
//!   protocol framers (TLS, HTTP/1.1, JSON-RPC/MCP, MQTT, DNS, Modbus TCP, length-prefixed),
//!   and an independent Direct IR Abstract Interpreter ([`ir_eval`]) for true cross-representation
//!   differential verification against compiled Wasm MVP bytecode.
//! - Portable dependency-free C++23 codegen (`<caisson/guard.hpp>`) for dual-lineage
//!   `ftlc-caisson` & `clang` parity.
//! - Dual independent pure-Rust Wasm MVP bytecode emitters (`primary_wasm` + `secondary_wasm`)
//!   with zero unauthorized imports, zero `memory.grow`, zero `start` section, zero mutable
//!   exported globals, and matching `CaissonFactsReport/v1` + `SBM/v1` outputs.

#![forbid(unsafe_code)]

pub mod cpp_codegen;
pub mod cpp_parser;
pub mod dialect;
pub mod ir;
pub mod ir_eval;
pub mod parser;
pub mod wasm_codegen;

use caisson_protocol::{
    blake3_digest, CaissonFactsReportV1, CaissonGuardSpecV1, SarifLevel, SarifLog, SarifMessage,
    SarifReportingDescriptor, SarifResult, SbmManifestV1, RULE_CAISSON_DSL_000,
};
use thiserror::Error;

pub use crate::cpp_codegen::emit_portable_cpp;
pub use crate::dialect::{
    check_safe_dialect, check_safe_dialect_sarif, check_safe_dialect_with_base_dir,
    dialect_findings_to_sarif, RULE_DECOY_MAGIC_LITERAL, RULE_DYNAMIC_ALLOCATION,
    RULE_FORBIDDEN_PATH_OR_HEADER, RULE_RAW_POINTER_OR_CAST, RULE_RECURSION_CYCLE,
    RULE_UNCHECKED_FNPTR, RULE_UNION_OR_RAW_MEM, RULE_UNSTRUCTURED_OR_ASM,
    SAFE_DIALECT_RULE_CATALOG,
};
pub use crate::ir::{
    compile_ir, compile_pattern, validate_linear_regex, CompiledDeclassifierField,
    CompiledDeclassifierSchema, CompiledDfa, CompiledFieldDomain, CompiledPattern, CompiledRule,
    TransducerIr, WasmMemoryLayout, MAX_DFA_STATES, MAX_REGEX_PATTERN_LEN,
};
pub use crate::ir_eval::{eval_ir_declassifier, eval_ir_guard, IrDeclassEval, IrGuardEval};
pub use crate::parser::{parse_caisson_cpp, parse_csn, parse_spec};
pub use crate::wasm_codegen::{
    emit_primary_wasm, emit_secondary_wasm, synthesize_facts_report, synthesize_sbm_manifest,
};

/// SARIF rule ID emitted when `.csn` / `.caisson.cpp` parsing, regex validation, or IR lowering fails.
pub const RULE_PARSE_SYNTAX: &str = RULE_CAISSON_DSL_000;

/// Errors returned by `caisson-dsl` parsing, safe-dialect checking, or code generation.
#[derive(Debug, Error)]
pub enum DslError {
    /// Source syntax or structural lowering error with exact 1-indexed `line:col`.
    #[error("LangSec DSL parse error at line {line}, column {col}: {message}")]
    Parse {
        /// 1-indexed source line number.
        line: u32,
        /// 1-indexed source column number.
        col: u32,
        /// Diagnostic description.
        message: String,
    },

    /// Safe-dialect AST policy violation (raw pointers, heap, unions, recursion, syscalls, traversal).
    #[error("safe-dialect violation [{rule_id}] at line {line}: {message}")]
    SafeDialectViolation {
        /// Stable SARIF rule ID (e.g., `"CAISSON-DSL-001"`).
        rule_id: &'static str,
        /// 1-indexed source line number.
        line: u32,
        /// Violation detail.
        message: String,
    },

    /// Non-linear or malformed regex pattern rejected (backreferences, lookarounds, etc.).
    #[error("rejected non-linear regex pattern `{pattern}`: {reason}")]
    InvalidRegex {
        /// Rejected pattern string.
        pattern: String,
        /// Rejection explanation.
        reason: String,
    },

    /// Native Wasm MVP bytecode emission error.
    #[error("Wasm MVP codegen failed: {0}")]
    WasmCodegen(String),

    /// Protocol validation error.
    #[error(transparent)]
    Protocol(#[from] caisson_protocol::ProtocolError),
}

impl DslError {
    /// Returns `(rule_id, line, col, message)` suitable for rich caret diagnostics and SARIF.
    #[must_use]
    pub fn diagnostic_parts(&self) -> (&'static str, u32, u32, String) {
        match self {
            Self::Parse { line, col, message } => (
                RULE_PARSE_SYNTAX,
                (*line).max(1),
                (*col).max(1),
                message.clone(),
            ),
            Self::SafeDialectViolation {
                rule_id,
                line,
                message,
            } => (*rule_id, (*line).max(1), 1, message.clone()),
            Self::InvalidRegex { pattern, reason } => (
                RULE_PARSE_SYNTAX,
                1,
                1,
                format!("rejected non-linear regex `{pattern}`: {reason}"),
            ),
            Self::WasmCodegen(msg) => (RULE_PARSE_SYNTAX, 1, 1, msg.clone()),
            Self::Protocol(err) => (RULE_PARSE_SYNTAX, 1, 1, err.to_string()),
        }
    }
}

/// Formats a rich `file:line:col` diagnostic with the offending source line and caret (`^`) pointer.
#[must_use]
pub fn format_diagnostic_snippet(
    source_file: &str,
    source: &str,
    line: u32,
    col: u32,
    rule_id: &str,
    message: &str,
) -> String {
    let line_num = line.max(1);
    let col_num = col.max(1);
    let line_str = line_num.to_string();
    let gutter = " ".repeat(line_str.len());
    let mut out =
        format!("error[{rule_id}]: {message}\n{gutter}--> {source_file}:{line_num}:{col_num}\n");
    if let Some(raw_line) = source.lines().nth((line_num - 1) as usize) {
        let display_line = raw_line.trim_end_matches('\r');
        let line_chars = display_line.chars().count();
        let caret_offset = (col_num as usize).saturating_sub(1).min(line_chars);
        let caret_pad: String = display_line
            .chars()
            .take(caret_offset)
            .map(|c| if c == '\t' { '\t' } else { ' ' })
            .collect();
        out.push_str(&format!(
            "{gutter} |\n{line_str} | {display_line}\n{gutter} | {caret_pad}^\n"
        ));
    }
    out
}

/// Safe-dialect diagnostic finding mapped cleanly to SARIF 2.1.0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialectFinding {
    /// Stable SARIF rule ID (e.g., `"CAISSON-DSL-001"`).
    pub rule_id: &'static str,
    /// 1-indexed line number.
    pub line: u32,
    /// Human-readable message.
    pub message: String,
}

/// Complete compilation output produced by the `caisson-dsl` compilation pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledTransducer {
    /// Normalized canonical `CaissonGuardSpec/v1`.
    pub spec: CaissonGuardSpecV1,
    /// Portable, dependency-free C++23 source for outer `ftlc-caisson` / `clang` lineages.
    pub portable_cpp: String,
    /// Primary pure-Wasm MVP bytecode emitted natively (`wasm-encoder`).
    pub primary_wasm: Vec<u8>,
    /// Independent secondary pure-Wasm MVP bytecode emitted via alternate lowering pass.
    pub secondary_wasm: Vec<u8>,
    /// Static `--facts` effect/stack/DAG certification report derived from the IR.
    pub facts_report: CaissonFactsReportV1,
    /// `IRONFORGE` `SBM/v1` security-boundary manifest for this transducer.
    pub sbm: SbmManifestV1,
}

/// Runs the full `caisson-dsl` compilation pipeline (safe-dialect gate -> parser -> linear IR ->
/// portable C++23 -> dual pure-Wasm MVP binaries -> `--facts` + `SBM/v1`) on raw `.csn` or
/// `.caisson.cpp` source text.
pub fn compile_source(source: &str, source_file: &str) -> Result<CompiledTransducer, DslError> {
    let (res, _sarif) = compile_source_with_sarif(source, source_file);
    res
}

fn attach_parse_error_to_sarif(sarif: &mut SarifLog, err: &DslError, source_file: &str) {
    let (rule_id, line, col, message) = err.diagnostic_parts();
    if let Some(run) = sarif.runs.first_mut() {
        if !run.tool.driver.rules.iter().any(|r| r.id == rule_id) {
            run.tool.driver.rules.insert(
                0,
                SarifReportingDescriptor {
                    id: rule_id.to_owned(),
                    short_description: SarifMessage {
                        text: "LangSec .csn/.caisson.cpp syntax, regex, or IR lowering error"
                            .to_owned(),
                    },
                },
            );
        }
        run.results.push(SarifResult::new_with_fingerprint(
            rule_id,
            SarifLevel::Error,
            message,
            source_file,
            Some(line),
            Some(col),
        ));
    }
}

/// Runs the full `caisson-dsl` compilation pipeline and always returns a structured OASIS
/// SARIF 2.1.0 [`SarifLog`] alongside the compilation result (including `CAISSON-DSL-000`
/// findings with exact `line:col` locations on parse, regex, or IR failures).
pub fn compile_source_with_sarif(
    source: &str,
    source_file: &str,
) -> (Result<CompiledTransducer, DslError>, SarifLog) {
    let findings = check_safe_dialect(source);
    let mut sarif = dialect_findings_to_sarif(&findings, source_file);
    if let Some(first) = findings.first() {
        return (
            Err(DslError::SafeDialectViolation {
                rule_id: first.rule_id,
                line: first.line,
                message: first.message.clone(),
            }),
            sarif,
        );
    }

    let spec = match parse_spec(source, Some(source_file)) {
        Ok(s) => s,
        Err(e) => {
            attach_parse_error_to_sarif(&mut sarif, &e, source_file);
            return (Err(e), sarif);
        }
    };

    match compile_spec(&spec, source_file) {
        Ok(compiled) => (Ok(compiled), sarif),
        Err(e) => {
            attach_parse_error_to_sarif(&mut sarif, &e, source_file);
            (Err(e), sarif)
        }
    }
}

/// Compiles an already-parsed [`CaissonGuardSpecV1`] into portable C++23, dual pure-Wasm MVP
/// binaries, static `--facts` certification, and `IRONFORGE` `SBM/v1`.
pub fn compile_spec(
    spec: &CaissonGuardSpecV1,
    source_file: &str,
) -> Result<CompiledTransducer, DslError> {
    let ir = compile_ir(spec)?;
    let portable_cpp = emit_portable_cpp(&ir);
    let primary_wasm = emit_primary_wasm(&ir)?;
    let secondary_wasm = emit_secondary_wasm(&ir)?;
    let primary_blake3 = blake3_digest(&primary_wasm);
    let facts_report = synthesize_facts_report(&ir);
    let sbm = synthesize_sbm_manifest(&ir, source_file, &primary_blake3);

    Ok(CompiledTransducer {
        spec: ir.spec,
        portable_cpp,
        primary_wasm,
        secondary_wasm,
        facts_report,
        sbm,
    })
}
