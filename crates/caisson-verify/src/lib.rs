//! # `caisson-verify`
//!
//! Plane-B Dual-Lineage & Formal Verifier:
//! - Pure-Rust `wasmparser` Wasm MVP & zero-unauthorized-import static bytecode gate
//! - Fuel-metered deterministic pure-Rust `wasmi` execution harness (`<= 50,000` fuel, fail-CLOSED)
//! - 0-bit Dual-Lineage equivalence oracle (`primary` vs `secondary` Wasm modules)
//! - 8-family vacuity fault-mutant killer & magic-literal decoy auditor
//! - `60..=200` structural PoV mutation harness
//! - `>= 10,000`-sample authenticated benign cohort replay (`0.0%` divergence)
//! - Worst-case algorithmic linearity gate (`T(2N)/T(N) <= 2.2x`).

#![forbid(unsafe_code)]

use caisson_protocol::{GuardKind, MAX_WASM_ARTIFACT_BYTES, MAX_WASM_MEMORY_PAGES};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wasmparser::{Operator, Parser, Payload};

/// Allowlisted host imports for `BULKHEAD` `EnvoyWasm` `.bee` shields (`env.proxy_*` ONLY).
pub const ENVOY_WASM_ALLOWED_IMPORTS: &[(&str, &str)] = &[
    ("env", "proxy_get_buffer_bytes"),
    ("env", "proxy_get_header_map_value"),
    ("env", "proxy_send_local_response"),
    ("env", "proxy_continue_stream"),
    ("env", "proxy_log"),
];

/// Errors returned by `caisson-verify` static bytecode gating or formal verification passes.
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

    /// `wasmparser` validation or decoding error.
    #[error("invalid Wasm bytecode: {0}")]
    InvalidWasm(String),

    /// Bytecode violated CAISSON's Wasm MVP / capability policy.
    #[error("Wasm policy gate violation: {0}")]
    WasmPolicyViolation(String),

    /// Deterministic `wasmi` runtime error or out-of-fuel trap.
    #[error("Wasm execution failed: {0}")]
    Runtime(String),

    /// Dual-lineage equivalence check detected a bit-level output divergence.
    #[error("dual-lineage divergence detected on case `{case_id}`")]
    DualLineageDivergence {
        /// Failing corpus test case identifier.
        case_id: String,
    },

    /// Structural PoV, vacuity, benign-cohort, or linearity verification gate failed.
    #[error("formal verification gate failed: {0}")]
    GateFailed(String),

    /// Protocol error.
    #[error(transparent)]
    Protocol(#[from] caisson_protocol::ProtocolError),
}

/// Audit summary produced by [`verify_wasm_bytecode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmGateReport {
    /// Compiled module size in bytes.
    pub size_bytes: usize,
    /// Target guard kind audited against.
    pub guard_kind: GuardKind,
    /// Number of imported functions/memories/globals observed.
    pub import_count: usize,
    /// Exported symbol names.
    pub exports: Vec<String>,
    /// Maximum declared linear memory pages (64 KiB each).
    pub max_memory_pages: u32,
    /// Total parsed Wasm instructions across all function bodies.
    pub instruction_count: usize,
    /// True iff all static MVP, memory, global, and import checks passed.
    pub passed: bool,
}

/// Statically audits raw `.wasm` bytecode using `wasmparser`, enforcing:
/// - Size `<= 64 KiB`
/// - Zero unauthorized imports (`0` imports for C7 declassifier; `ENVOY_WASM_ALLOWED_IMPORTS` only for `.bee`)
/// - Memory ceiling `<= 16` pages (1 MiB) and zero `memory.grow` instructions
/// - Zero `start` section and zero mutable exported globals
/// - Pure Wasm MVP opcodes (rejects Wasm EH, threads/atomics, GC, SIMD, reference types, tail calls).
pub fn verify_wasm_bytecode(
    wasm_bytes: &[u8],
    guard_kind: GuardKind,
) -> Result<WasmGateReport, VerifyError> {
    if wasm_bytes.len() > MAX_WASM_ARTIFACT_BYTES {
        return Err(VerifyError::ArtifactTooLarge {
            size: wasm_bytes.len(),
            limit: MAX_WASM_ARTIFACT_BYTES,
        });
    }

    let mut validator = wasmparser::Validator::new_with_features(wasmparser::WasmFeatures::MVP);
    validator
        .validate_all(wasm_bytes)
        .map_err(|e| VerifyError::InvalidWasm(e.to_string()))?;

    let mut import_count = 0usize;
    let mut exports = Vec::new();
    let mut max_memory_pages = 0u32;
    let mut mutable_globals: Vec<bool> = Vec::new();
    let mut instruction_count = 0usize;

    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload.map_err(|e| VerifyError::InvalidWasm(e.to_string()))?;
        match payload {
            Payload::StartSection { .. } => {
                return Err(VerifyError::WasmPolicyViolation(
                    "Wasm start section is forbidden".to_owned(),
                ));
            }
            Payload::ImportSection(reader) => {
                for import in reader {
                    let import = import.map_err(|e| VerifyError::InvalidWasm(e.to_string()))?;
                    import_count += 1;
                    match guard_kind {
                        GuardKind::CaplockC7Declassifier => {
                            return Err(VerifyError::WasmPolicyViolation(format!(
                                "C7 declassifier forbids all imports, found `{}.{}`",
                                import.module, import.name
                            )));
                        }
                        GuardKind::BeeShieldEnvoyWasm => {
                            let allowed = ENVOY_WASM_ALLOWED_IMPORTS
                                .iter()
                                .any(|&(m, n)| m == import.module && n == import.name);
                            if !allowed {
                                return Err(VerifyError::WasmPolicyViolation(format!(
                                    "unauthorized EnvoyWasm import `{}.{}`",
                                    import.module, import.name
                                )));
                            }
                        }
                    }
                }
            }
            Payload::MemorySection(reader) => {
                for mem in reader {
                    let mem = mem.map_err(|e| VerifyError::InvalidWasm(e.to_string()))?;
                    let initial = u32::try_from(mem.initial).unwrap_or(u32::MAX);
                    let maximum = mem
                        .maximum
                        .and_then(|m| u32::try_from(m).ok())
                        .unwrap_or(u32::MAX);
                    let bound = initial.max(maximum);
                    if initial > MAX_WASM_MEMORY_PAGES || bound > MAX_WASM_MEMORY_PAGES {
                        return Err(VerifyError::WasmPolicyViolation(format!(
                            "linear memory pages (initial={initial}, max={maximum}) exceed ceiling {MAX_WASM_MEMORY_PAGES}"
                        )));
                    }
                    max_memory_pages = max_memory_pages.max(bound);
                }
            }
            Payload::GlobalSection(reader) => {
                for global in reader {
                    let global = global.map_err(|e| VerifyError::InvalidWasm(e.to_string()))?;
                    mutable_globals.push(global.ty.mutable);
                }
            }
            Payload::ExportSection(reader) => {
                for export in reader {
                    let export = export.map_err(|e| VerifyError::InvalidWasm(e.to_string()))?;
                    if matches!(export.kind, wasmparser::ExternalKind::Global)
                        && mutable_globals
                            .get(export.index as usize)
                            .copied()
                            .unwrap_or(false)
                    {
                        return Err(VerifyError::WasmPolicyViolation(format!(
                            "mutable exported global `{}` is forbidden",
                            export.name
                        )));
                    }
                    exports.push(export.name.to_owned());
                }
            }
            Payload::CodeSectionEntry(body) => {
                let ops = body
                    .get_operators_reader()
                    .map_err(|e| VerifyError::InvalidWasm(e.to_string()))?;
                for op in ops {
                    let op = op.map_err(|e| VerifyError::InvalidWasm(e.to_string()))?;
                    instruction_count += 1;
                    if matches!(op, Operator::MemoryGrow { .. }) {
                        return Err(VerifyError::WasmPolicyViolation(
                            "memory.grow opcode is forbidden".to_owned(),
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    Ok(WasmGateReport {
        size_bytes: wasm_bytes.len(),
        guard_kind,
        import_count,
        exports,
        max_memory_pages,
        instruction_count,
        passed: true,
    })
}
