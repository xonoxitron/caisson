//! # `caisson-dsl`
//!
//! LangSec boundary-guard and `CAPLOCK` C7 declassifier frontend:
//! - Safe-dialect AST & lexical gate enforcing all 8 CAISSON rules (`CAISSON-DSL-001`..=`008`):
//!   zero raw pointer arithmetic / unsafe casts, zero heap/alloca/VLA allocations, zero unions /
//!   raw `memcpy`, zero inline asm / `setjmp` / exceptions / `goto`, zero unchecked fnptrs,
//!   strict `__load`/`#include`/`#embed` path & OS-header bans, call-graph acyclicity, and
//!   decoy magic-literal rejection with structured OASIS SARIF 2.1.0 diagnostics.
//! - Declarative `.csn` and annotated `.caisson.cpp` parser producing canonical `CaissonGuardSpec/v1`.
//! - $O(n)$ linear-time regex validator/automaton and strict RFC 8259/8785 JSON/JCS transducer IR.
//! - Portable dependency-free C++23 codegen (`<caisson/guard.hpp>`) for dual-lineage
//!   `ftlc-caisson` & `clang` parity.
//! - Dual independent pure-Rust Wasm MVP bytecode emitters (`primary_wasm` + `secondary_wasm`)
//!   with zero unauthorized imports, zero `memory.grow`, zero `start` section, zero mutable
//!   exported globals, and matching `CaissonFactsReport/v1` + `SBM/v1` outputs.

#![forbid(unsafe_code)]

pub mod cpp_codegen;
pub mod dialect;
pub mod ir;
pub mod parser;
pub mod wasm_codegen;

use caisson_protocol::{
    blake3_digest, CaissonFactsReportV1, CaissonGuardSpecV1, SarifLog, SbmManifestV1,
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
pub use crate::parser::{parse_caisson_cpp, parse_csn, parse_spec};
pub use crate::wasm_codegen::{
    emit_primary_wasm, emit_secondary_wasm, synthesize_facts_report, synthesize_sbm_manifest,
};

/// Errors returned by `caisson-dsl` parsing, safe-dialect checking, or code generation.
#[derive(Debug, Error)]
pub enum DslError {
    /// Source syntax error.
    #[error("LangSec DSL parse error at line {line}: {message}")]
    Parse {
        /// 1-indexed source line number.
        line: u32,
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

/// Runs the full `caisson-dsl` compilation pipeline and always returns a structured OASIS
/// SARIF 2.1.0 [`SarifLog`] alongside the compilation result.
pub fn compile_source_with_sarif(
    source: &str,
    source_file: &str,
) -> (Result<CompiledTransducer, DslError>, SarifLog) {
    let findings = check_safe_dialect(source);
    let sarif = dialect_findings_to_sarif(&findings, source_file);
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
        Err(e) => return (Err(e), sarif),
    };

    let compiled = compile_spec(&spec, source_file);
    (compiled, sarif)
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
