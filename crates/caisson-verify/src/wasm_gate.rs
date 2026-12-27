//! Pure-Rust static Wasm MVP & capability bytecode gate (`wasmparser`).
//!
//! Enforces CAISSON's Plane-B bytecode policy before any Wasm module is executed or signed:
//! - Pure Wasm MVP (`WasmFeatures::MVP`): rejects SIMD, relaxed-SIMD, tail calls, Wasm EH / tag
//!   sections, threads/atomics, GC, reference types, multi-memory, bulk-memory, memory64, and
//!   multi-value extensions.
//! - Rejects `Operator::MemoryGrow` across all function bodies.
//! - Rejects `start` sections and mutable exported globals.
//! - Enforces linear memory ceiling `<= min(bounds.max_memory_pages, 16)` (`1 MiB`) and explicit
//!   upper memory bounds.
//! - Enforces compiled artifact size `<= MAX_WASM_ARTIFACT_BYTES` (`64 KiB`).
//! - Enforces strict import allowlists (`0` imports for `CaplockC7Declassifier`; `0` imports or
//!   `env.proxy_*` function imports ONLY for `BeeShieldEnvoyWasm`; rejects `wasi_snapshot_preview1`).
//! - Emits structured OASIS SARIF 2.1.0 findings (`CAISSON-WASM-001`..`CAISSON-WASM-005`).

use std::collections::BTreeMap;

use caisson_protocol::{
    blake3_digest, GuardKind, ResourceBounds, SarifArtifactLocation, SarifLevel, SarifLocation,
    SarifLog, SarifMessage, SarifPhysicalLocation, SarifReportingDescriptor, SarifResult,
    MAX_FNPTR_TABLE_SIZE, MAX_WASM_ARTIFACT_BYTES, MAX_WASM_MEMORY_PAGES,
};
use serde::{Deserialize, Serialize};
use wasmparser::{DataKind, ExternalKind, Operator, Parser, Payload, TypeRef, WasmFeatures};

use crate::VerifyError;

/// Allowlisted host imports for `BULKHEAD` `EnvoyWasm` `.bee` shields (`env.proxy_*` ONLY).
pub const ENVOY_WASM_ALLOWED_IMPORTS: &[(&str, &str)] = &[
    ("env", "proxy_get_buffer_bytes"),
    ("env", "proxy_get_header_map_value"),
    ("env", "proxy_send_local_response"),
    ("env", "proxy_continue_stream"),
    ("env", "proxy_log"),
];

/// SARIF rule ID: Non-MVP Wasm bytecode or forbidden extension (SIMD, tail calls, EH, threads, GC, multi-memory).
pub const RULE_WASM_NON_MVP: &str = "CAISSON-WASM-001";

/// SARIF rule ID: Unauthorized host or WASI import (`wasi_snapshot_preview1`, non-allowlisted import).
pub const RULE_WASM_UNAUTHORIZED_IMPORT: &str = "CAISSON-WASM-002";

/// SARIF rule ID: Forbidden `memory.grow` operator inside a function body.
pub const RULE_WASM_MEMORY_GROW: &str = "CAISSON-WASM-003";

/// SARIF rule ID: Artifact exceeds `64 KiB` or linear memory exceeds bounded page ceiling (`<= 16`).
pub const RULE_WASM_RESOURCE_CEILING: &str = "CAISSON-WASM-004";

/// SARIF rule ID: Forbidden `start` section or mutable exported global.
pub const RULE_WASM_STATEFUL_ENTRY: &str = "CAISSON-WASM-005";

/// Canonical SARIF rule descriptors for the Plane-B Wasm bytecode gate (`CAISSON-WASM-001..005`).
pub const WASM_GATE_RULES: &[(&str, &str)] = &[
    (
        RULE_WASM_NON_MVP,
        "Wasm bytecode must strictly conform to pure Wasm MVP (no SIMD, relaxed-SIMD, tail calls, EH/tag, threads, GC, reference types, or multi-memory)",
    ),
    (
        RULE_WASM_UNAUTHORIZED_IMPORT,
        "Unauthorized Wasm host or WASI import (C7 declassifiers forbid all imports; EnvoyWasm shields permit only env.proxy_* function imports)",
    ),
    (
        RULE_WASM_MEMORY_GROW,
        "Dynamic linear memory expansion (memory.grow) is forbidden in CAISSON LangSec transducers",
    ),
    (
        RULE_WASM_RESOURCE_CEILING,
        "Wasm artifact exceeds 64 KiB size ceiling or linear memory exceeds bounded page ceiling (<= 16 pages / 1 MiB)",
    ),
    (
        RULE_WASM_STATEFUL_ENTRY,
        "Wasm start sections and mutable exported globals are forbidden to preserve stateless per-request isolation",
    ),
];

/// Structured bytecode violation emitted by [`audit_wasm_bytecode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmGateFinding {
    /// Stable SARIF rule identifier (`CAISSON-WASM-001`..`CAISSON-WASM-005`).
    pub rule_id: String,
    /// Human-readable violation explanation.
    pub message: String,
}

/// Static audit summary produced by [`verify_wasm_bytecode`] and [`audit_wasm_bytecode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmGateReport {
    /// Compiled module size in bytes.
    pub size_bytes: usize,
    /// Target guard kind audited against.
    pub guard_kind: GuardKind,
    /// Number of imported items observed.
    pub import_count: usize,
    /// Fully qualified imported symbol names (`"<module>.<name>"`).
    pub imports: Vec<String>,
    /// Exported symbol names.
    pub exports: Vec<String>,
    /// Maximum declared linear memory pages (`64 KiB` each).
    pub max_memory_pages: u32,
    /// Total parsed Wasm operators across all function bodies.
    pub instruction_count: usize,
    /// Lowest active data-segment byte offset in linear memory, if any active segment exists.
    pub min_data_segment_start: Option<u32>,
    /// Exclusive end byte offset of the highest active data segment in linear memory.
    pub max_data_segment_end: u32,
    /// True iff all static MVP, memory, global, import, and resource checks passed.
    pub passed: bool,
    /// Detailed list of static gate violations (empty when `passed == true`).
    pub findings: Vec<WasmGateFinding>,
    /// Structured OASIS SARIF 2.1.0 log containing all bytecode gate findings.
    pub sarif: SarifLog,
}

/// Returns the canonical SARIF 2.1.0 reporting descriptors for `CAISSON-WASM-001..005`.
#[must_use]
pub fn wasm_gate_sarif_rules() -> Vec<SarifReportingDescriptor> {
    WASM_GATE_RULES
        .iter()
        .map(|&(id, desc)| SarifReportingDescriptor {
            id: id.to_owned(),
            short_description: SarifMessage {
                text: desc.to_owned(),
            },
        })
        .collect()
}

/// Builds a deterministic SARIF 2.1.0 result for a Plane-B verification finding.
#[must_use]
pub(crate) fn make_sarif_result(rule_id: &str, artifact_uri: &str, message: String) -> SarifResult {
    let mut partial_fingerprints = BTreeMap::new();
    let fp_input = format!("{rule_id}:{artifact_uri}:{message}");
    partial_fingerprints.insert("caisson/v1".to_owned(), blake3_digest(fp_input.as_bytes()));

    SarifResult {
        rule_id: rule_id.to_owned(),
        level: SarifLevel::Error,
        message: SarifMessage { text: message },
        locations: vec![SarifLocation {
            physical_location: SarifPhysicalLocation {
                artifact_location: SarifArtifactLocation {
                    uri: artifact_uri.to_owned(),
                },
                region: None,
            },
        }],
        partial_fingerprints,
    }
}

fn push_finding(
    findings: &mut Vec<WasmGateFinding>,
    sarif_results: &mut Vec<SarifResult>,
    rule_id: &str,
    message: String,
) {
    sarif_results.push(make_sarif_result(rule_id, "artifact.wasm", message.clone()));
    findings.push(WasmGateFinding {
        rule_id: rule_id.to_owned(),
        message,
    });
}

/// Audits raw `.wasm` bytecode without short-circuiting, returning a complete [`WasmGateReport`]
/// including structured OASIS SARIF 2.1.0 findings (`CAISSON-WASM-001`..`CAISSON-WASM-005`).
#[must_use]
pub fn audit_wasm_bytecode(
    wasm_bytes: &[u8],
    guard_kind: GuardKind,
    bounds: &ResourceBounds,
) -> WasmGateReport {
    let mut findings = Vec::new();
    let mut sarif_results = Vec::new();

    if wasm_bytes.is_empty() {
        push_finding(
            &mut findings,
            &mut sarif_results,
            RULE_WASM_NON_MVP,
            "empty Wasm bytecode buffer".to_owned(),
        );
    }

    if wasm_bytes.len() > MAX_WASM_ARTIFACT_BYTES {
        push_finding(
            &mut findings,
            &mut sarif_results,
            RULE_WASM_RESOURCE_CEILING,
            format!(
                "Wasm artifact size {} bytes exceeds hard ceiling {} bytes",
                wasm_bytes.len(),
                MAX_WASM_ARTIFACT_BYTES
            ),
        );
    }

    let effective_max_pages = if bounds.max_memory_pages == 0 {
        MAX_WASM_MEMORY_PAGES
    } else {
        bounds.max_memory_pages.min(MAX_WASM_MEMORY_PAGES)
    };

    let mut import_count = 0usize;
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut max_memory_pages = 0u32;
    let mut memory_count = 0u32;
    let mut global_mutability: Vec<bool> = Vec::new();
    let mut instruction_count = 0usize;
    let mut min_data_segment_start: Option<u32> = None;
    let mut max_data_segment_end = 0u32;
    let mut saw_mutable_exported_global = false;
    let mut saw_tag_section = false;
    let mut saw_multi_memory = false;

    for payload_res in Parser::new(0).parse_all(wasm_bytes) {
        let payload = match payload_res {
            Ok(p) => p,
            Err(err) => {
                push_finding(
                    &mut findings,
                    &mut sarif_results,
                    RULE_WASM_NON_MVP,
                    format!("malformed Wasm binary section: {err}"),
                );
                break;
            }
        };

        match payload {
            Payload::StartSection { .. } => {
                push_finding(
                    &mut findings,
                    &mut sarif_results,
                    RULE_WASM_STATEFUL_ENTRY,
                    "Wasm start section is forbidden".to_owned(),
                );
            }
            Payload::TagSection(_) => {
                saw_tag_section = true;
                push_finding(
                    &mut findings,
                    &mut sarif_results,
                    RULE_WASM_NON_MVP,
                    "Wasm exception-handling tag section is forbidden (pure MVP required)"
                        .to_owned(),
                );
            }
            Payload::DataCountSection { .. } => {
                push_finding(
                    &mut findings,
                    &mut sarif_results,
                    RULE_WASM_NON_MVP,
                    "Wasm bulk-memory DataCount section is forbidden (pure MVP required)"
                        .to_owned(),
                );
            }
            Payload::ImportSection(reader) => {
                for import_res in reader {
                    let import = match import_res {
                        Ok(i) => i,
                        Err(err) => {
                            push_finding(
                                &mut findings,
                                &mut sarif_results,
                                RULE_WASM_NON_MVP,
                                format!("invalid import section entry: {err}"),
                            );
                            break;
                        }
                    };
                    import_count += 1;
                    let fq_name = format!("{}.{}", import.module, import.name);
                    imports.push(fq_name.clone());

                    if let TypeRef::Global(g) = import.ty {
                        global_mutability.push(g.mutable);
                    }
                    if matches!(import.ty, TypeRef::Memory(_)) {
                        memory_count = memory_count.saturating_add(1);
                    }

                    match guard_kind {
                        GuardKind::CaplockC7Declassifier => {
                            push_finding(
                                &mut findings,
                                &mut sarif_results,
                                RULE_WASM_UNAUTHORIZED_IMPORT,
                                format!("C7 declassifier forbids all imports, found `{fq_name}`"),
                            );
                        }
                        GuardKind::BeeShieldEnvoyWasm => {
                            let is_allowlisted_name = ENVOY_WASM_ALLOWED_IMPORTS
                                .iter()
                                .any(|&(m, n)| m == import.module && n == import.name);
                            let is_func_import = matches!(import.ty, TypeRef::Func(_));
                            if !is_allowlisted_name || !is_func_import {
                                push_finding(
                                    &mut findings,
                                    &mut sarif_results,
                                    RULE_WASM_UNAUTHORIZED_IMPORT,
                                    format!("unauthorized EnvoyWasm import `{fq_name}`"),
                                );
                            }
                        }
                    }
                }
            }
            Payload::TableSection(reader) => {
                for table_res in reader {
                    let table = match table_res {
                        Ok(t) => t,
                        Err(err) => {
                            push_finding(
                                &mut findings,
                                &mut sarif_results,
                                RULE_WASM_NON_MVP,
                                format!("invalid table section entry: {err}"),
                            );
                            break;
                        }
                    };
                    let max_elems = table.ty.maximum.unwrap_or(table.ty.initial);
                    if table.ty.initial > u64::from(MAX_FNPTR_TABLE_SIZE)
                        || max_elems > u64::from(MAX_FNPTR_TABLE_SIZE)
                    {
                        push_finding(
                            &mut findings,
                            &mut sarif_results,
                            RULE_WASM_RESOURCE_CEILING,
                            format!(
                                "indirect function table size ({}..={}) exceeds ceiling {}",
                                table.ty.initial, max_elems, MAX_FNPTR_TABLE_SIZE
                            ),
                        );
                    }
                }
            }
            Payload::MemorySection(reader) => {
                for mem_res in reader {
                    let mem = match mem_res {
                        Ok(m) => m,
                        Err(err) => {
                            push_finding(
                                &mut findings,
                                &mut sarif_results,
                                RULE_WASM_NON_MVP,
                                format!("invalid memory section entry: {err}"),
                            );
                            break;
                        }
                    };
                    memory_count = memory_count.saturating_add(1);
                    if mem.memory64 {
                        push_finding(
                            &mut findings,
                            &mut sarif_results,
                            RULE_WASM_NON_MVP,
                            "memory64 is forbidden (pure Wasm MVP required)".to_owned(),
                        );
                    }
                    if mem.shared {
                        push_finding(
                            &mut findings,
                            &mut sarif_results,
                            RULE_WASM_NON_MVP,
                            "shared linear memory (threads proposal) is forbidden".to_owned(),
                        );
                    }
                    let initial = u32::try_from(mem.initial).unwrap_or(u32::MAX);
                    let maximum = match mem.maximum {
                        Some(m) => u32::try_from(m).unwrap_or(u32::MAX),
                        None => {
                            push_finding(
                                &mut findings,
                                &mut sarif_results,
                                RULE_WASM_RESOURCE_CEILING,
                                format!(
                                    "linear memory must declare an explicit maximum <= {effective_max_pages} pages"
                                ),
                            );
                            u32::MAX
                        }
                    };
                    let bound = initial.max(maximum);
                    if initial > effective_max_pages
                        || (mem.maximum.is_some() && bound > effective_max_pages)
                    {
                        push_finding(
                            &mut findings,
                            &mut sarif_results,
                            RULE_WASM_RESOURCE_CEILING,
                            format!(
                                "linear memory pages (initial={initial}, max={maximum}) exceed ceiling {effective_max_pages}"
                            ),
                        );
                    }
                    if bound != u32::MAX {
                        max_memory_pages = max_memory_pages.max(bound);
                    } else {
                        max_memory_pages = max_memory_pages.max(initial);
                    }
                }
                if memory_count > 1 {
                    saw_multi_memory = true;
                    push_finding(
                        &mut findings,
                        &mut sarif_results,
                        RULE_WASM_NON_MVP,
                        format!(
                            "multi-memory module defines {memory_count} memories (pure MVP permits at most 1)"
                        ),
                    );
                }
            }
            Payload::GlobalSection(reader) => {
                for global_res in reader {
                    let global = match global_res {
                        Ok(g) => g,
                        Err(err) => {
                            push_finding(
                                &mut findings,
                                &mut sarif_results,
                                RULE_WASM_NON_MVP,
                                format!("invalid global section entry: {err}"),
                            );
                            break;
                        }
                    };
                    global_mutability.push(global.ty.mutable);
                }
            }
            Payload::ExportSection(reader) => {
                for export_res in reader {
                    let export = match export_res {
                        Ok(e) => e,
                        Err(err) => {
                            push_finding(
                                &mut findings,
                                &mut sarif_results,
                                RULE_WASM_NON_MVP,
                                format!("invalid export section entry: {err}"),
                            );
                            break;
                        }
                    };
                    if matches!(export.kind, ExternalKind::Global)
                        && global_mutability
                            .get(export.index as usize)
                            .copied()
                            .unwrap_or(false)
                    {
                        saw_mutable_exported_global = true;
                        push_finding(
                            &mut findings,
                            &mut sarif_results,
                            RULE_WASM_STATEFUL_ENTRY,
                            format!("mutable exported global `{}` is forbidden", export.name),
                        );
                    }
                    if matches!(export.kind, ExternalKind::Tag) {
                        saw_tag_section = true;
                        push_finding(
                            &mut findings,
                            &mut sarif_results,
                            RULE_WASM_NON_MVP,
                            format!(
                                "exported exception tag `{}` is forbidden (pure MVP required)",
                                export.name
                            ),
                        );
                    }
                    exports.push(export.name.to_owned());
                }
            }
            Payload::DataSection(reader) => {
                for data_res in reader {
                    let data = match data_res {
                        Ok(d) => d,
                        Err(err) => {
                            push_finding(
                                &mut findings,
                                &mut sarif_results,
                                RULE_WASM_NON_MVP,
                                format!("invalid data section entry: {err}"),
                            );
                            break;
                        }
                    };
                    match data.kind {
                        DataKind::Active {
                            memory_index,
                            offset_expr,
                        } => {
                            if memory_index != 0 {
                                saw_multi_memory = true;
                                push_finding(
                                    &mut findings,
                                    &mut sarif_results,
                                    RULE_WASM_NON_MVP,
                                    format!(
                                        "data segment targets non-zero memory index {memory_index}"
                                    ),
                                );
                            }
                            if let Ok(mut ops) = offset_expr
                                .get_operators_reader()
                                .into_iter()
                                .collect::<Result<Vec<_>, _>>()
                                .map(Vec::into_iter)
                            {
                                if let Some(Operator::I32Const { value }) = ops.next() {
                                    if let Ok(start) = u32::try_from(value) {
                                        let len =
                                            u32::try_from(data.data.len()).unwrap_or(u32::MAX);
                                        let end = start.saturating_add(len);
                                        min_data_segment_start =
                                            Some(match min_data_segment_start {
                                                Some(cur) => cur.min(start),
                                                None => start,
                                            });
                                        max_data_segment_end = max_data_segment_end.max(end);
                                    }
                                }
                            }
                        }
                        DataKind::Passive => {
                            push_finding(
                                &mut findings,
                                &mut sarif_results,
                                RULE_WASM_NON_MVP,
                                "passive data segment (bulk-memory proposal) is forbidden"
                                    .to_owned(),
                            );
                        }
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                let ops = match body.get_operators_reader() {
                    Ok(r) => r,
                    Err(err) => {
                        push_finding(
                            &mut findings,
                            &mut sarif_results,
                            RULE_WASM_NON_MVP,
                            format!("failed reading function body operators: {err}"),
                        );
                        continue;
                    }
                };
                for op_res in ops {
                    let op = match op_res {
                        Ok(o) => o,
                        Err(err) => {
                            push_finding(
                                &mut findings,
                                &mut sarif_results,
                                RULE_WASM_NON_MVP,
                                format!("invalid Wasm operator encoding: {err}"),
                            );
                            break;
                        }
                    };
                    instruction_count += 1;
                    if matches!(op, Operator::MemoryGrow { .. }) {
                        push_finding(
                            &mut findings,
                            &mut sarif_results,
                            RULE_WASM_MEMORY_GROW,
                            "memory.grow opcode is forbidden".to_owned(),
                        );
                    }
                }
            }
            _ => {}
        }
    }

    // Strict pure-Wasm MVP validator (rejects SIMD, relaxed-SIMD, tail calls, EH, threads, GC,
    // reference types, multi-memory, memory64, bulk memory, mutable exported globals, etc.).
    let mut validator = wasmparser::Validator::new_with_features(WasmFeatures::MVP);
    if let Err(err) = validator.validate_all(wasm_bytes) {
        let msg = err.to_string();
        let already_classified = (saw_mutable_exported_global
            && msg.to_ascii_lowercase().contains("mutable global"))
            || (saw_tag_section && msg.to_ascii_lowercase().contains("exception"))
            || (saw_multi_memory && msg.to_ascii_lowercase().contains("multiple memories"));
        if !already_classified {
            push_finding(
                &mut findings,
                &mut sarif_results,
                RULE_WASM_NON_MVP,
                format!("Wasm MVP validation failed: {msg}"),
            );
        }
    }

    let passed = findings.is_empty();
    let sarif = SarifLog::from_results(
        env!("CARGO_PKG_VERSION"),
        wasm_gate_sarif_rules(),
        sarif_results,
    );

    WasmGateReport {
        size_bytes: wasm_bytes.len(),
        guard_kind,
        import_count,
        imports,
        exports,
        max_memory_pages,
        instruction_count,
        min_data_segment_start,
        max_data_segment_end,
        passed,
        findings,
        sarif,
    }
}

/// Statically verifies raw `.wasm` bytecode using `wasmparser`, enforcing:
/// - Pure Wasm MVP (`WasmFeatures::MVP`): rejects SIMD, relaxed-SIMD, tail calls, Wasm EH/tag,
///   threads, GC, reference types, multi-memory, and bulk memory
/// - Zero `Operator::MemoryGrow` instructions in any function body
/// - Zero `start` section and zero mutable exported globals
/// - Memory ceiling `<= min(bounds.max_memory_pages, 16)` (`1 MiB`) and explicit memory max
/// - Size `<= MAX_WASM_ARTIFACT_BYTES` (`64 KiB`)
/// - Zero unauthorized imports (`0` for `CaplockC7Declassifier`; `0` or `env.proxy_*` only for
///   `BeeShieldEnvoyWasm`; rejects `wasi_snapshot_preview1`)
/// - Emits structured OASIS SARIF 2.1.0 findings (`CAISSON-WASM-001`..`CAISSON-WASM-005`) on failure.
pub fn verify_wasm_bytecode(
    wasm: &[u8],
    kind: GuardKind,
    bounds: &ResourceBounds,
) -> Result<WasmGateReport, VerifyError> {
    let report = audit_wasm_bytecode(wasm, kind, bounds);
    if report.passed {
        return Ok(report);
    }
    if wasm.len() > MAX_WASM_ARTIFACT_BYTES && report.findings.len() == 1 {
        return Err(VerifyError::ArtifactTooLarge {
            size: wasm.len(),
            limit: MAX_WASM_ARTIFACT_BYTES,
        });
    }
    let summary = report
        .findings
        .iter()
        .map(|f| format!("[{}] {}", f.rule_id, f.message))
        .collect::<Vec<_>>()
        .join("; ");
    Err(VerifyError::WasmPolicyViolation {
        message: summary,
        sarif: Box::new(report.sarif),
    })
}
