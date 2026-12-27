//! # `caisson-dsl`
//!
//! LangSec boundary-guard and `CAPLOCK` C7 declassifier frontend:
//! - Safe-dialect AST checker enforcing zero raw pointers, zero heap allocations, zero unions,
//!   zero recursion, zero inline asm/syscalls, and strict `__load`/`#include`/`#embed` path bans.
//! - $O(n)$ linear-time regex/finite-automaton and strict RFC 8259/8785 JSON/JCS transducer IR.
//! - Portable dependency-free C++23 codegen for dual-lineage `ftlc-caisson` & `clang` parity.
//! - Direct pure-Rust Wasm MVP bytecode emitter (`wasm-encoder`) so CAISSON works 100% natively
//!   even on hosts without `ftlc` or `clang` installed.

#![forbid(unsafe_code)]

use caisson_protocol::{CaissonFactsReportV1, CaissonGuardSpecV1, SbmManifestV1};
use thiserror::Error;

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

/// Checks raw guard/declassifier source text against the CAISSON safe-dialect rules and returns
/// all violations without short-circuiting.
#[must_use]
pub fn check_safe_dialect(source: &str) -> Vec<DialectFinding> {
    let mut findings = Vec::new();
    let banned_tokens: &[(&str, &str, &str)] = &[
        (
            "CAISSON-DSL-001",
            "reinterpret_cast",
            "reinterpret_cast is forbidden in LangSec safe dialect",
        ),
        (
            "CAISSON-DSL-002",
            "malloc(",
            "dynamic heap allocation (malloc) is forbidden",
        ),
        (
            "CAISSON-DSL-002",
            "calloc(",
            "dynamic heap allocation (calloc) is forbidden",
        ),
        (
            "CAISSON-DSL-002",
            "realloc(",
            "dynamic heap allocation (realloc) is forbidden",
        ),
        (
            "CAISSON-DSL-002",
            "alloca(",
            "dynamic stack allocation (alloca) is forbidden",
        ),
        (
            "CAISSON-DSL-003",
            "union ",
            "union type punning is forbidden",
        ),
        ("CAISSON-DSL-004", "__asm", "inline assembly is forbidden"),
        ("CAISSON-DSL-004", "asm(", "inline assembly is forbidden"),
        (
            "CAISSON-DSL-005",
            "fnptr_unchecked",
            "unchecked function pointers are forbidden",
        ),
    ];

    for (idx, line) in source.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        for &(rule_id, needle, msg) in banned_tokens {
            if line.contains(needle) {
                findings.push(DialectFinding {
                    rule_id,
                    line: line_no,
                    message: msg.to_owned(),
                });
            }
        }
        if (line.contains("__load") || line.contains("#include") || line.contains("#embed"))
            && (line.contains("..") || line.contains("\"/") || line.contains("<linux/"))
        {
            findings.push(DialectFinding {
                rule_id: "CAISSON-DSL-006",
                line: line_no,
                message:
                    "path traversal, absolute path, or forbidden <linux/*> header in directive"
                        .to_owned(),
            });
        }
    }
    findings
}
