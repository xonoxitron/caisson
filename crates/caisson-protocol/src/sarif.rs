//! OASIS SARIF 2.1.0 diagnostic report emitter for CAISSON safe-dialect, `--facts`,
//! `wasmparser`, vacuity, and dual-lineage verification findings.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::digest::blake3_digest;

/// Canonical OASIS SARIF 2.1.0 JSON schema URI.
pub const SARIF_SCHEMA_URI_V2_1_0: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Canonical SARIF version string (`"2.1.0"`).
pub const SARIF_VERSION_2_1_0: &str = "2.1.0";

/// CAISSON repository information URI for SARIF tool driver metadata.
pub const CAISSON_INFORMATION_URI: &str = "https://github.com/xonoxitron/caisson";

/// Deterministic BLAKE3 partial fingerprint key recorded in `SarifResult::partial_fingerprints`.
pub const SARIF_FINGERPRINT_KEY_BLAKE3: &str = "caissonBlake3Fingerprint/v1";

/// NUL-terminated domain separator for deterministic CAISSON SARIF BLAKE3 fingerprints.
pub const SARIF_FINGERPRINT_DOMAIN_SEP: &[u8] = b"caisson.sarif.fingerprint/v1\0";

// === Canonical CAISSON SARIF Rule IDs ===

/// Frontend syntax/parse/IR diagnostic rule emitted on `.csn` or `.caisson.cpp` parse failures.
pub const RULE_CAISSON_DSL_000: &str = "CAISSON-DSL-000";
/// Safe-dialect rule: raw pointer arithmetic, `reinterpret_cast`, `const_cast`, or C-style casts.
pub const RULE_CAISSON_DSL_001: &str = "CAISSON-DSL-001";
/// Safe-dialect rule: dynamic heap or unbounded stack allocation (`malloc`/`new`/`alloca`/VLAs).
pub const RULE_CAISSON_DSL_002: &str = "CAISSON-DSL-002";
/// Safe-dialect rule: `union` type punning or raw `memcpy`/`memmove` outside `caisson::Slice`.
pub const RULE_CAISSON_DSL_003: &str = "CAISSON-DSL-003";
/// Safe-dialect rule: inline `asm`/`__asm`, `setjmp`/`longjmp`, exceptions, or `goto`.
pub const RULE_CAISSON_DSL_004: &str = "CAISSON-DSL-004";
/// Safe-dialect rule: `fnptr_unchecked` or function-pointer integer casts.
pub const RULE_CAISSON_DSL_005: &str = "CAISSON-DSL-005";
/// Safe-dialect rule: path traversal, absolute paths, symlinks, or `<linux/*>`/`<sys/*>` headers.
pub const RULE_CAISSON_DSL_006: &str = "CAISSON-DSL-006";
/// Safe-dialect rule: call-graph recursion or cycle in guard/declassifier source.
pub const RULE_CAISSON_DSL_007: &str = "CAISSON-DSL-007";
/// Safe-dialect rule: hardcoded decoy magic literal, User-Agent, or static IP predicate.
pub const RULE_CAISSON_DSL_008: &str = "CAISSON-DSL-008";

/// Facts rule: reachable function exhibits non-null `syscall` effect.
pub const RULE_CAISSON_FACTS_001: &str = "CAISSON-FACTS-001";
/// Facts rule: reachable function exhibits non-null `allocates` effect.
pub const RULE_CAISSON_FACTS_002: &str = "CAISSON-FACTS-002";
/// Facts rule: reachable function exhibits non-null `may_throw` effect.
pub const RULE_CAISSON_FACTS_003: &str = "CAISSON-FACTS-003";
/// Facts rule: call-graph cycle or recursion detected by Kahn's topological sort.
pub const RULE_CAISSON_FACTS_004: &str = "CAISSON-FACTS-004";
/// Facts rule: longest-path stack frame exceeds `16_384` bytes or `fnptr_table.len() > 16`.
pub const RULE_CAISSON_FACTS_005: &str = "CAISSON-FACTS-005";
/// Facts rule: `-O0` security barrier eliminated or dropped at `-O3`.
pub const RULE_CAISSON_FACTS_006: &str = "CAISSON-FACTS-006";

/// Wasm gate rule: non-MVP WebAssembly feature, EH/SIMD/tail-call/GC/threads, or `memory.grow`.
pub const RULE_CAISSON_WASM_001: &str = "CAISSON-WASM-001";
/// Wasm gate rule: unauthorized host or `wasi_snapshot_preview1` import.
pub const RULE_CAISSON_WASM_002: &str = "CAISSON-WASM-002";
/// Wasm gate rule: forbidden `start` section or mutable exported global.
pub const RULE_CAISSON_WASM_003: &str = "CAISSON-WASM-003";
/// Wasm gate rule: linear memory exceeds `16` pages (`1 MiB`) or artifact exceeds `64 KiB`.
pub const RULE_CAISSON_WASM_004: &str = "CAISSON-WASM-004";
/// Wasm gate rule: missing required ABI export (`proxy_abi_version_0_2_1` or `caisson_abi_v1`).
pub const RULE_CAISSON_WASM_005: &str = "CAISSON-WASM-005";

/// Verification rule: primary vs secondary dual-lineage Wasm divergence (`0-bit` parity failed).
pub const RULE_CAISSON_VERIFY_001: &str = "CAISSON-VERIFY-001";
/// Verification rule: structural PoV mutant bypass or mutant count outside `60..=200`.
pub const RULE_CAISSON_VERIFY_002: &str = "CAISSON-VERIFY-002";
/// Verification rule: vacuity fault-mutant family survived (`< 8/8`) or decoy audit failed.
pub const RULE_CAISSON_VERIFY_003: &str = "CAISSON-VERIFY-003";
/// Verification rule: authenticated-cohort benign divergence (`> 0.0%` or `< 10_000` samples).
pub const RULE_CAISSON_VERIFY_004: &str = "CAISSON-VERIFY-004";
/// Verification rule: algorithmic linearity `Fuel(2N)/Fuel(N) > 2.2` or peak fuel `> 50_000`.
pub const RULE_CAISSON_VERIFY_005: &str = "CAISSON-VERIFY-005";
/// Verification rule: runtime trap (`OutOfFuel`/OOB) or pure-Rust JCS schema violation.
pub const RULE_CAISSON_VERIFY_006: &str = "CAISSON-VERIFY-006";

const CANONICAL_RULE_SPECS: &[(&str, &str)] = &[
    (
        RULE_CAISSON_DSL_001,
        "Raw pointer arithmetic, reinterpret_cast, const_cast, or C-style casts are forbidden in the CAISSON LangSec safe dialect.",
    ),
    (
        RULE_CAISSON_DSL_002,
        "Dynamic heap or unbounded stack allocation (malloc, calloc, realloc, free, new, delete, alloca, VLAs) is forbidden.",
    ),
    (
        RULE_CAISSON_DSL_003,
        "Union type punning and raw memcpy/memmove outside audited caisson::Slice primitives are forbidden.",
    ),
    (
        RULE_CAISSON_DSL_004,
        "Inline assembly, setjmp/longjmp, C++ exceptions (throw/try/catch), and goto are forbidden.",
    ),
    (
        RULE_CAISSON_DSL_005,
        "Unchecked indirect function pointers (fnptr_unchecked) and function-pointer integer casts are forbidden.",
    ),
    (
        RULE_CAISSON_DSL_006,
        "Path traversal (..), absolute paths, backslashes, symlinks, and <linux/*> or <sys/*> headers are forbidden in directives.",
    ),
    (
        RULE_CAISSON_DSL_007,
        "Call-graph recursion or cycle detected in LangSec guard or declassifier specification.",
    ),
    (
        RULE_CAISSON_DSL_008,
        "Suspicious hardcoded decoy magic literal, User-Agent, or static IP detected in guard predicate.",
    ),
    (
        RULE_CAISSON_FACTS_001,
        "Reachable function performs a forbidden syscall effect (zero-syscall invariant violated).",
    ),
    (
        RULE_CAISSON_FACTS_002,
        "Reachable function performs a forbidden heap allocation effect (zero-allocation invariant violated).",
    ),
    (
        RULE_CAISSON_FACTS_003,
        "Reachable function may throw an exception (zero-exception invariant violated).",
    ),
    (
        RULE_CAISSON_FACTS_004,
        "Call-graph cycle or recursion detected by Kahn's topological sort.",
    ),
    (
        RULE_CAISSON_FACTS_005,
        "Longest-path cumulative stack frame exceeds 16,384 bytes or closed-world fnptr_table exceeds 16 entries.",
    ),
    (
        RULE_CAISSON_FACTS_006,
        "Security barrier present at -O0 was eliminated or dropped at -O3.",
    ),
    (
        RULE_CAISSON_WASM_001,
        "Non-MVP WebAssembly feature, forbidden section/opcode, or memory.grow instruction detected.",
    ),
    (
        RULE_CAISSON_WASM_002,
        "Unauthorized host or WASI import detected in compiled WebAssembly module.",
    ),
    (
        RULE_CAISSON_WASM_003,
        "Forbidden start section or mutable exported global detected in WebAssembly module.",
    ),
    (
        RULE_CAISSON_WASM_004,
        "WebAssembly linear memory exceeds 16 pages (1 MiB) or module size exceeds 65,536 bytes (64 KiB).",
    ),
    (
        RULE_CAISSON_WASM_005,
        "WebAssembly module is missing a required CAISSON or Proxy-Wasm ABI export.",
    ),
    (
        RULE_CAISSON_VERIFY_001,
        "Dual-lineage equivalence divergence detected between primary and secondary WebAssembly modules.",
    ),
    (
        RULE_CAISSON_VERIFY_002,
        "Structural PoV mutant bypassed the guard or mutant corpus count is outside 60..=200.",
    ),
    (
        RULE_CAISSON_VERIFY_003,
        "Vacuity fault-mutant family survived (< 8/8 killed) or magic-literal decoy audit failed.",
    ),
    (
        RULE_CAISSON_VERIFY_004,
        "Authenticated-cohort benign replay divergence exceeded 0.0% or sample count was below 10,000.",
    ),
    (
        RULE_CAISSON_VERIFY_005,
        "Worst-case linearity ratio Fuel(2N)/Fuel(N) exceeded 2.2x or peak fuel exceeded 50,000.",
    ),
    (
        RULE_CAISSON_VERIFY_006,
        "Runtime WebAssembly trap (OutOfFuel/OOB) or strict pure-Rust RFC 8785 JCS output schema check failed closed.",
    ),
];

/// Returns the complete canonical CAISSON SARIF 2.1.0 rule catalog
/// (`CAISSON-DSL-001..008`, `CAISSON-FACTS-001..006`, `CAISSON-WASM-001..005`,
/// `CAISSON-VERIFY-001..006`) in deterministic order.
#[must_use]
pub fn canonical_caisson_rules() -> Vec<SarifReportingDescriptor> {
    CANONICAL_RULE_SPECS
        .iter()
        .map(|&(id, desc)| SarifReportingDescriptor {
            id: id.to_owned(),
            short_description: SarifMessage {
                text: desc.to_owned(),
            },
        })
        .collect()
}

/// Looks up a single canonical CAISSON SARIF rule descriptor by its stable `rule_id`.
#[must_use]
pub fn lookup_caisson_rule(rule_id: &str) -> Option<SarifReportingDescriptor> {
    CANONICAL_RULE_SPECS
        .iter()
        .find(|&&(id, _)| id == rule_id)
        .map(|&(id, desc)| SarifReportingDescriptor {
            id: id.to_owned(),
            short_description: SarifMessage {
                text: desc.to_owned(),
            },
        })
}

/// Computes a deterministic, collision-resistant `"blake3:<64-lowercase-hex>"` SARIF partial
/// fingerprint over `(rule_id, artifact_uri, start_line, message)` using domain separation and
/// big-endian length prefixes.
#[must_use]
pub fn compute_sarif_fingerprint(
    rule_id: &str,
    artifact_uri: &str,
    start_line: Option<u32>,
    message: &str,
) -> String {
    let mut buf = Vec::with_capacity(
        SARIF_FINGERPRINT_DOMAIN_SEP.len()
            + rule_id.len()
            + artifact_uri.len()
            + message.len()
            + 32,
    );
    buf.extend_from_slice(SARIF_FINGERPRINT_DOMAIN_SEP);
    for field in [rule_id.as_bytes(), artifact_uri.as_bytes()] {
        buf.extend_from_slice(&(field.len() as u64).to_be_bytes());
        buf.extend_from_slice(field);
    }
    match start_line {
        Some(line) => {
            buf.push(1);
            buf.extend_from_slice(&line.to_be_bytes());
        }
        None => {
            buf.push(0);
            buf.extend_from_slice(&0u32.to_be_bytes());
        }
    }
    buf.extend_from_slice(&(message.len() as u64).to_be_bytes());
    buf.extend_from_slice(message.as_bytes());
    blake3_digest(&buf)
}

/// SARIF result severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SarifLevel {
    /// Fatal security or policy violation.
    Error,
    /// Non-fatal security warning.
    Warning,
    /// Informational note.
    Note,
}

/// SARIF message object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifMessage {
    /// Plain-text diagnostic message.
    pub text: String,
}

/// SARIF artifact location reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifArtifactLocation {
    /// Relative source file URI.
    pub uri: String,
}

/// SARIF 1-indexed source code region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRegion {
    /// 1-indexed starting line number.
    pub start_line: u32,
    /// Optional 1-indexed starting column number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_column: Option<u32>,
}

/// SARIF physical file location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    /// Source file artifact location.
    pub artifact_location: SarifArtifactLocation,
    /// Optional region within the source file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
}

/// SARIF location wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    /// Physical source location.
    pub physical_location: SarifPhysicalLocation,
}

/// SARIF rule descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifReportingDescriptor {
    /// Stable rule ID (e.g., `"CAISSON-DSL-001"`).
    pub id: String,
    /// Short rule summary.
    pub short_description: SarifMessage,
}

/// SARIF tool driver metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    /// Tool name (`"caisson"`).
    pub name: String,
    /// Semantic version string.
    pub version: String,
    /// Information URI.
    pub information_uri: String,
    /// Declared SARIF rules.
    #[serde(default)]
    pub rules: Vec<SarifReportingDescriptor>,
}

/// SARIF tool wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifTool {
    /// Primary analysis driver.
    pub driver: SarifDriver,
}

/// Single SARIF finding result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    /// Rule identifier (e.g., `"CAISSON-DSL-001"`).
    pub rule_id: String,
    /// Severity level.
    pub level: SarifLevel,
    /// Human-readable diagnostic message.
    pub message: SarifMessage,
    /// Source locations for this diagnostic.
    #[serde(default)]
    pub locations: Vec<SarifLocation>,
    /// Deterministic partial fingerprints keyed by algorithm name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub partial_fingerprints: BTreeMap<String, String>,
}

/// Single SARIF analysis run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifRun {
    /// Analysis tool descriptor.
    pub tool: SarifTool,
    /// Emitted findings.
    #[serde(default)]
    pub results: Vec<SarifResult>,
}

/// Top-level OASIS SARIF 2.1.0 log envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifLog {
    /// Schema URI ([`SARIF_SCHEMA_URI_V2_1_0`]).
    #[serde(rename = "$schema")]
    pub schema: String,
    /// Version ([`SARIF_VERSION_2_1_0`]).
    pub version: String,
    /// Analysis runs.
    pub runs: Vec<SarifRun>,
}

impl SarifResult {
    /// Constructs a [`SarifResult`] with a physical location and deterministic BLAKE3 partial
    /// fingerprint keyed by [`SARIF_FINGERPRINT_KEY_BLAKE3`].
    #[must_use]
    pub fn new_with_fingerprint(
        rule_id: impl Into<String>,
        level: SarifLevel,
        message: impl Into<String>,
        artifact_uri: impl Into<String>,
        start_line: Option<u32>,
        start_column: Option<u32>,
    ) -> Self {
        let rule_id = rule_id.into();
        let message = message.into();
        let artifact_uri = artifact_uri.into();
        let fingerprint = compute_sarif_fingerprint(&rule_id, &artifact_uri, start_line, &message);
        let mut partial_fingerprints = BTreeMap::new();
        partial_fingerprints.insert(SARIF_FINGERPRINT_KEY_BLAKE3.to_owned(), fingerprint);

        let region = start_line.map(|line| SarifRegion {
            start_line: line,
            start_column,
        });

        Self {
            rule_id,
            level,
            message: SarifMessage { text: message },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri: artifact_uri },
                    region,
                },
            }],
            partial_fingerprints,
        }
    }
}

impl SarifLog {
    /// Constructs a canonical CAISSON SARIF 2.1.0 log from `results` and declared `rules`.
    #[must_use]
    pub fn from_results(
        version: impl Into<String>,
        rules: Vec<SarifReportingDescriptor>,
        results: Vec<SarifResult>,
    ) -> Self {
        Self {
            schema: SARIF_SCHEMA_URI_V2_1_0.to_owned(),
            version: SARIF_VERSION_2_1_0.to_owned(),
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: "caisson".to_owned(),
                        version: version.into(),
                        information_uri: CAISSON_INFORMATION_URI.to_owned(),
                        rules,
                    },
                },
                results,
            }],
        }
    }

    /// Constructs a canonical CAISSON SARIF 2.1.0 log pre-populated with
    /// [`canonical_caisson_rules`].
    #[must_use]
    pub fn with_canonical_rules(version: impl Into<String>, results: Vec<SarifResult>) -> Self {
        Self::from_results(version, canonical_caisson_rules(), results)
    }
}
