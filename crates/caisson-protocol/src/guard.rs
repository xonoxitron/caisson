//! CAISSON-native wire contracts (`CaissonGuardSpec/v1`, `CaissonFactsReport/v1`,
//! `CaissonDeclassifierManifest/v1`, `CaissonProofReceipt/v1`) and hard architectural ceilings.

use std::collections::BTreeMap;

use ed25519_dalek::{SigningKey, VerifyingKey};
use intentseal_verify::canonicalize_jcs;
use serde::{Deserialize, Serialize};

use crate::digest::{blake3_digest, is_valid_blake3_digest, sign_domain_jcs, verify_domain_jcs};
use crate::error::ProtocolError;

/// Canonical schema identifier for `CaissonGuardSpec/v1`.
pub const CAISSON_GUARD_SPEC_SCHEMA_V1: &str = "caisson.guard_spec/v1";

/// NUL-terminated domain separator for `CaissonGuardSpec/v1`.
pub const CAISSON_GUARD_SPEC_DOMAIN_SEP: &[u8] = b"caisson.guard_spec/v1\0";

/// Canonical schema identifier for `CaissonFactsReport/v1`.
pub const CAISSON_FACTS_REPORT_SCHEMA_V1: &str = "caisson.facts_report/v1";

/// Canonical schema identifier for `CaissonDeclassifierManifest/v1`.
pub const CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1: &str = "caisson.declassifier.manifest/v1";

/// NUL-terminated domain separator for `CaissonDeclassifierManifest/v1`.
pub const CAISSON_DECLASSIFIER_DOMAIN_SEP: &[u8] = b"caisson.declassifier.manifest/v1\0";

/// Canonical schema identifier for `CaissonProofReceipt/v1`.
pub const CAISSON_PROOF_RECEIPT_SCHEMA_V1: &str = "caisson.proof_receipt/v1";

/// NUL-terminated domain separator for `CaissonProofReceipt/v1`.
pub const CAISSON_PROOF_RECEIPT_DOMAIN_SEP: &[u8] = b"caisson.proof_receipt/v1\0";

/// Canonical ABI version exported by zero-import `CAPLOCK` C7 declassifier Wasm modules.
pub const CAISSON_DECLASSIFIER_ABI_V1: &str = "caisson_abi_v1";

/// Hard stack-frame ceiling across the longest acyclic call path (`16 KiB`).
pub const MAX_STACK_FRAME_BYTES: u32 = 16_384;

/// Hard maximum closed-world indirect function pointer table entries.
pub const MAX_FNPTR_TABLE_SIZE: u32 = 16;

/// Hard maximum Wasm linear memory pages (`16` pages = `1 MiB`).
pub const MAX_WASM_MEMORY_PAGES: u32 = 16;

/// Hard maximum compiled `.wasm` artifact size (`64 KiB`).
pub const MAX_WASM_ARTIFACT_BYTES: usize = 65_536;

/// Hard maximum per-request Wasm instruction fuel ceiling (`50,000`).
pub const MAX_REQUEST_FUEL: u64 = 50_000;

/// Minimum required structural PoV mutant count (`60`).
pub const MIN_POV_MUTANTS: u32 = 60;

/// Maximum structural PoV mutant count (`200`).
pub const MAX_POV_MUTANTS: u32 = 200;

/// Required vacuity fault-mutant family count (`8`).
pub const REQUIRED_VACUITY_FAMILIES: u32 = 8;

/// Minimum required authenticated-cohort benign replay sample count (`10,000`).
pub const MIN_BENIGN_COHORT_SAMPLES: u32 = 10_000;

/// Maximum permitted worst-case linearity ratio `T(2N)/T(N)` (`2.2x`).
pub const MAX_LINEARITY_RATIO: f64 = 2.2;

/// Transducer class produced by CAISSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GuardKind {
    /// `BULKHEAD` RT-7 post-disclosure `EnvoyWasm` `.bee` boundary guard.
    #[serde(rename = "BEE_SHIELD_ENVOY_WASM")]
    BeeShieldEnvoyWasm,
    /// `CAPLOCK` C7 Hard-Context-Split zero-secret, zero-import WASI/Wasm declassifier.
    #[serde(rename = "CAPLOCK_C7_DECLASSIFIER")]
    CaplockC7Declassifier,
}

/// Hard compile-time and runtime resource ceilings enforced on a LangSec transducer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceBounds {
    /// Hard maximum untrusted input buffer length in bytes.
    pub max_input_bytes: u32,
    /// Hard maximum declassified output buffer length in bytes.
    pub max_output_bytes: u32,
    /// Hard per-request Wasm instruction fuel budget (`<= 50_000`).
    pub max_fuel: u64,
    /// Hard linear memory ceiling in 64 KiB Wasm pages (`<= 16` = 1 MiB).
    pub max_memory_pages: u32,
    /// Hard static call-graph stack ceiling in bytes (`<= 16_384`).
    pub max_stack_bytes: u32,
}

impl Default for ResourceBounds {
    fn default() -> Self {
        Self {
            max_input_bytes: 16_384,
            max_output_bytes: 4_096,
            max_fuel: MAX_REQUEST_FUEL,
            max_memory_pages: MAX_WASM_MEMORY_PAGES,
            max_stack_bytes: MAX_STACK_FRAME_BYTES,
        }
    }
}

/// Typed LangSec wire predicate rule extracted from a guard specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WireRuleSpec {
    /// Reject inputs exceeding `max_len` bytes.
    MaxLength {
        /// Maximum permitted input byte length.
        max_len: u32,
        /// Deny status code (e.g., `400` or `403`).
        deny_code: u16,
    },
    /// Require an exact byte prefix at `offset`.
    RequirePrefix {
        /// Starting byte offset.
        offset: u32,
        /// Hex-encoded expected prefix bytes.
        bytes_hex: String,
        /// Deny status code.
        deny_code: u16,
    },
    /// Bound a big-endian unsigned 16-bit integer field at `offset`.
    U16Range {
        /// Field name for diagnostics and SBM/SARIF attribution.
        field: String,
        /// Starting byte offset.
        offset: u32,
        /// Minimum inclusive value.
        min: u16,
        /// Maximum inclusive value.
        max: u16,
        /// Deny status code.
        deny_code: u16,
    },
    /// Reject inputs matching an $O(n)$ linear-time forbidden byte pattern.
    DenyRegex {
        /// Rule name.
        name: String,
        /// Linear-time regular expression (no backreferences or lookarounds).
        pattern: String,
        /// Deny status code.
        deny_code: u16,
    },
    /// Require inputs to match an $O(n)$ linear-time allowlist pattern.
    RequireRegex {
        /// Rule name.
        name: String,
        /// Linear-time regular expression (no backreferences or lookarounds).
        pattern: String,
        /// Deny status code.
        deny_code: u16,
    },
    /// Reject trailing bytes beyond parsed wire length (anti-smuggling).
    ForbidTrailingBytes {
        /// Deny status code.
        deny_code: u16,
    },
    /// Reject ambiguous HTTP/1.1 framing (dual `Content-Length` + `Transfer-Encoding` or bare CR/LF).
    RejectHttpSmuggling {
        /// Deny status code.
        deny_code: u16,
    },
    /// Validate a TLS ClientHello record & extension length ceiling.
    TlsClientHelloMaxExtLen {
        /// Maximum permitted TLS extensions total length in bytes.
        max_ext_len: u16,
        /// Deny status code.
        deny_code: u16,
    },
    /// Validate strict RFC 8259 JSON / JSON-RPC 2.0 / MCP structural framing (bounded depth,
    /// no unescaped control chars or NULs, optional duplicate-key rejection, exact framing with
    /// `ForbidTrailingBytes`).
    JsonFrame {
        /// Maximum permitted JSON nesting depth (`1..=16`).
        max_depth: u8,
        /// Whether duplicate object keys are strictly rejected.
        reject_duplicate_keys: bool,
        /// Deny status code.
        deny_code: u16,
    },
    /// Validate MQTT v3.1.1 / v5.0 fixed header & 1..=4 byte varint `Remaining Length` framing.
    MqttPacketFrame {
        /// Maximum permitted MQTT remaining length in bytes.
        max_remaining_len: u32,
        /// Deny status code.
        deny_code: u16,
    },
    /// Validate RFC 1035 DNS wire packet framing (12-byte header, bounded QNAME labels and
    /// backward-only compression pointers, and bounded resource record lengths).
    DnsPacketFrame {
        /// Maximum permitted question count (`QDCOUNT`, `1..=64`).
        max_questions: u16,
        /// Deny status code.
        deny_code: u16,
    },
    /// Validate Modbus TCP MBAP 7-byte header (`protocol_id == 0x0000`) & bounded PDU length.
    ModbusTcpFrame {
        /// Maximum permitted Modbus PDU length in bytes (`1..=253`).
        max_pdu_len: u16,
        /// Deny status code.
        deny_code: u16,
    },
    /// Validate a generic big-endian length-prefixed binary protocol frame (`u8`/`u16`/`u32`
    /// length field at `offset`, fixed header size `header_bytes`, bounded `max_payload_len`).
    LengthPrefixedFrame {
        /// Byte offset of the big-endian payload length field.
        offset: u32,
        /// Width of the big-endian length field in bytes (`1`, `2`, or `4`).
        width: u8,
        /// Fixed header size in bytes preceding the variable payload.
        header_bytes: u32,
        /// Maximum permitted payload length in bytes.
        max_payload_len: u32,
        /// Deny status code.
        deny_code: u16,
    },
}

/// Finite output field constraint for `CAPLOCK` C7 parse-and-re-emit JCS declassifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassifierFieldSpec {
    /// Canonical JSON object property name.
    pub name: String,
    /// Value domain kind (`"enum"`, `"u64_range"`, `"bool"`, `"ascii_id"`).
    pub value_kind: String,
    /// Finite allowed enum values (for `"enum"`).
    #[serde(default)]
    pub allowed_values: Vec<String>,
    /// Optional integer bounds (for `"u64_range"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_u64: Option<u64>,
    /// Optional integer upper bound (for `"u64_range"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_u64: Option<u64>,
    /// Optional maximum ASCII string length (for `"ascii_id"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_len: Option<u32>,
}

/// Strict finite RFC 8785 JCS output schema for `CAPLOCK` C7 declassifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassifierSchemaSpec {
    /// Schema name.
    pub schema_name: String,
    /// Maximum JSON nesting depth (`<= 16`).
    pub max_depth: u8,
    /// Whether duplicate JSON keys are strictly rejected (always `true`).
    pub reject_duplicate_keys: bool,
    /// Deterministic ordered map of output fields.
    pub fields: BTreeMap<String, DeclassifierFieldSpec>,
}

/// Canonical `CaissonGuardSpec/v1` normalized LangSec transducer specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaissonGuardSpecV1 {
    /// Must equal [`CAISSON_GUARD_SPEC_SCHEMA_V1`].
    pub schema: String,
    /// Unique identifier for this guard or declassifier specification.
    pub spec_id: String,
    /// Human-friendly slug name (e.g., `"cve-2026-41022-tls-clienthello"`).
    pub name: String,
    /// Semantic version of the specification.
    pub version: String,
    /// Target transducer kind (`.bee` `EnvoyWasm` shield or `CAPLOCK` C7 declassifier).
    pub kind: GuardKind,
    /// Public CVE identifier (mandatory for `BeeShieldEnvoyWasm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cve_id: Option<String>,
    /// Public ISO-8601 `YYYY-MM-DD` disclosure date (mandatory for `BeeShieldEnvoyWasm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure_date: Option<String>,
    /// Target package URL (e.g., `"pkg:deb/debian/openssl@3.0.11"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_purl: Option<String>,
    /// Target guarded symbols.
    #[serde(default)]
    pub target_symbols: Vec<String>,
    /// Optional target ELF `NT_GNU_BUILD_ID` hex strings.
    #[serde(default)]
    pub target_elf_build_ids: Vec<String>,
    /// Deterministic WYSIWYS predicate summary.
    pub predicate_summary: String,
    /// Expected HTTP/RPC deny status codes (e.g., `[400, 403]`).
    #[serde(default)]
    pub expected_deny_status_codes: Vec<u16>,
    /// Resource ceilings enforced at compile time and runtime.
    pub bounds: ResourceBounds,
    /// Ordered LangSec wire rules.
    #[serde(default)]
    pub rules: Vec<WireRuleSpec>,
    /// Finite JCS output schema (mandatory for `CaplockC7Declassifier`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<DeclassifierSchemaSpec>,
    /// Canonical `"blake3:<64-hex>"` digest of the normalized source file.
    pub source_blake3: String,
}

impl CaissonGuardSpecV1 {
    /// Serializes this spec to canonical RFC 8785 JCS JSON.
    pub fn to_canonical_jcs(&self) -> Result<String, ProtocolError> {
        Ok(canonicalize_jcs(self)?)
    }

    /// Computes `"blake3:<64-hex>"` over the canonical JCS bytes of this spec.
    pub fn compute_digest(&self) -> Result<String, ProtocolError> {
        Ok(blake3_digest(self.to_canonical_jcs()?.as_bytes()))
    }

    /// Validates core schema and resource-bound ceilings.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema != CAISSON_GUARD_SPEC_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: CAISSON_GUARD_SPEC_SCHEMA_V1,
                actual: self.schema.clone(),
            });
        }
        if self.spec_id.trim().is_empty() || self.name.trim().is_empty() {
            return Err(ProtocolError::InvalidContract(
                "spec_id and name must be non-empty".to_owned(),
            ));
        }
        if self.bounds.max_fuel == 0 || self.bounds.max_fuel > MAX_REQUEST_FUEL {
            return Err(ProtocolError::InvalidContract(format!(
                "bounds.max_fuel={} must be in 1..={MAX_REQUEST_FUEL}",
                self.bounds.max_fuel
            )));
        }
        if self.bounds.max_memory_pages == 0 || self.bounds.max_memory_pages > MAX_WASM_MEMORY_PAGES
        {
            return Err(ProtocolError::InvalidContract(format!(
                "bounds.max_memory_pages={} must be in 1..={MAX_WASM_MEMORY_PAGES}",
                self.bounds.max_memory_pages
            )));
        }
        if self.bounds.max_stack_bytes == 0 || self.bounds.max_stack_bytes > MAX_STACK_FRAME_BYTES {
            return Err(ProtocolError::InvalidContract(format!(
                "bounds.max_stack_bytes={} must be in 1..={MAX_STACK_FRAME_BYTES}",
                self.bounds.max_stack_bytes
            )));
        }
        if !is_valid_blake3_digest(&self.source_blake3) {
            return Err(ProtocolError::InvalidDigestFormat {
                field: "source_blake3",
                value: self.source_blake3.clone(),
            });
        }
        if self.kind == GuardKind::CaplockC7Declassifier && self.output_schema.is_none() {
            return Err(ProtocolError::InvalidContract(
                "CaplockC7Declassifier requires an explicit finite output_schema".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Per-function static effect & stack witness emitted by FTLC `--facts=facts.json` or native IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionFact {
    /// Function symbol name.
    pub name: String,
    /// Whether this function belongs to runtime/shim support code.
    #[serde(default)]
    pub runtime: bool,
    /// Whether this function is annotated as a mandatory security barrier (`[[caisson::barrier]]`).
    #[serde(default)]
    pub is_barrier: bool,
    /// Observed syscall effect (MUST be `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syscall: Option<String>,
    /// Observed heap allocation effect (MUST be `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocates: Option<String>,
    /// Observed exception-throwing effect (MUST be `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub may_throw: Option<String>,
    /// Static stack frame size in bytes.
    pub frame_bytes: u32,
    /// Direct callees in the closed-world call graph.
    #[serde(default)]
    pub calls: Vec<String>,
    /// Number of IR instructions surviving optimization (`> 0` for barriers).
    #[serde(default)]
    pub ir_after: u32,
    /// Whether this barrier was inlined into its caller at `-O3`.
    #[serde(default)]
    pub inlined: bool,
}

/// Canonical `CaissonFactsReport/v1` static effect, stack, and acyclic-DAG certification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaissonFactsReportV1 {
    /// Must equal [`CAISSON_FACTS_REPORT_SCHEMA_V1`].
    pub schema: String,
    /// FTLC facts format version (`1`).
    pub ftlc_facts: u32,
    /// Compiler optimization level (`0`..=`3`).
    pub opt: u8,
    /// Closed-world function facts.
    pub functions: Vec<FunctionFact>,
    /// Closed-world indirect function pointer table entries.
    #[serde(default)]
    pub fnptr_table: Vec<String>,
    /// True iff every reachable function has `syscall == None`.
    pub zero_syscalls: bool,
    /// True iff every reachable function has `allocates == None`.
    pub zero_allocations: bool,
    /// True iff every reachable function has `may_throw == None`.
    pub zero_exceptions: bool,
    /// True iff topological sort found zero call-graph cycles.
    pub acyclic_call_graph: bool,
    /// Longest-path cumulative stack frame bytes across the call DAG.
    pub max_call_stack_bytes: u32,
    /// True iff all `-O0` `[[caisson::barrier]]` functions survived `-O3`.
    pub barriers_preserved_o0_o3: bool,
    /// Overall static certification verdict.
    pub certified: bool,
    /// Human-readable certification failure list (empty when `certified == true`).
    #[serde(default)]
    pub violations: Vec<String>,
}

/// Dual-lineage execution mode recorded inside [`CaissonProofReceiptV1`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DualLineageMode {
    /// Live jailed `ftlc-caisson` WASI + outer `clang --target=wasm32-wasi` MVP parity.
    #[serde(rename = "LIVE_FTLC_AND_CLANG")]
    LiveFtlcAndClang,
    /// Live jailed `clang --target=wasm32-wasi` MVP + native `caisson-dsl` Wasm MVP parity.
    #[serde(rename = "LIVE_CLANG_AND_NATIVE")]
    LiveClangAndNative,
    /// Pure-Rust native cross-representation parity: Direct IR Abstract Interpreter vs compiled
    /// Wasm MVP bytecode executed in `wasmi` (primary & secondary Wasm lowerings).
    #[serde(rename = "NATIVE_IR_AND_WASM")]
    NativeIrAndWasm,
    /// Legacy pure-Rust native dual-pipeline Wasm MVP emitter parity mode.
    #[serde(rename = "NATIVE_DUAL_EMITTER")]
    NativeDualEmitter,
}

/// Canonical `CaissonProofReceipt/v1` binding dual-lineage Wasm verification evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaissonProofReceiptV1 {
    /// Must equal [`CAISSON_PROOF_RECEIPT_SCHEMA_V1`].
    pub schema: String,
    /// Spec identifier verified by this receipt.
    pub spec_id: String,
    /// `"blake3:<64-hex>"` digest of canonical `CaissonGuardSpec/v1`.
    pub spec_blake3: String,
    /// `"blake3:<64-hex>"` digest of emitted portable C++23 source.
    pub portable_cpp_blake3: String,
    /// `"blake3:<64-hex>"` digest of primary production Wasm MVP binary.
    pub primary_wasm_blake3: String,
    /// `"blake3:<64-hex>"` digest of secondary independent-lineage Wasm binary.
    pub secondary_wasm_blake3: String,
    /// Dual-lineage compilation mode used.
    pub dual_lineage_mode: DualLineageMode,
    /// True iff primary and secondary Wasm modules produced 0-bit divergence across all corpora.
    pub zero_bit_divergence: bool,
    /// True iff `--facts` static certification passed.
    pub facts_certified: bool,
    /// True iff `wasmparser` pure-MVP & import allowlist gate passed.
    pub wasm_gate_passed: bool,
    /// Number of native ASan/UBSan/fuzzing executions (0 when run in pure-Wasm offline mode).
    pub asan_fuzzer_runs: u64,
    /// Number of ASan/UBSan crashes observed (MUST be `0`).
    pub asan_crashes: u32,
    /// Number of structural PoV mutants executed (`60..=200`).
    pub pov_mutants_run: u32,
    /// Number of structural PoV mutants killed (`== pov_mutants_run`).
    pub pov_mutants_killed: u32,
    /// Number of PoV bypasses (MUST be `0`).
    pub pov_bypasses: u32,
    /// Number of vacuity fault-mutant families tested (`8`).
    pub vacuity_families_tested: u32,
    /// Number of vacuity fault-mutant families killed (`8`).
    pub vacuity_families_killed: u32,
    /// True iff magic-literal decoy audit reported clean.
    pub magic_literal_clean: bool,
    /// Number of benign authenticated-cohort samples replayed (`>= 10_000`).
    pub benign_samples_tested: u32,
    /// Benign differential divergence percentage (MUST be `0.0`).
    pub benign_divergence_pct: f64,
    /// Worst-case linearity ratio `T(2N)/T(N)` (MUST be `<= 2.2`).
    pub linearity_ratio_2n_over_n: f64,
    /// Peak observed Wasm instruction fuel at max input size (MUST be `<= 50_000`).
    pub max_fuel_observed: u64,
    /// Optional `"blake3:<64-hex>"` digest of the verifying `IntentSeal/v1` signing payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_seal_digest: Option<String>,
    /// Receipt creation Unix timestamp in seconds.
    pub created_at_unix: u64,
}

impl CaissonProofReceiptV1 {
    /// Serializes this receipt to canonical RFC 8785 JCS JSON.
    pub fn to_canonical_jcs(&self) -> Result<String, ProtocolError> {
        Ok(canonicalize_jcs(self)?)
    }

    /// Computes `"blake3:<64-hex>"` over the canonical JCS representation of this receipt.
    pub fn compute_digest(&self) -> Result<String, ProtocolError> {
        Ok(blake3_digest(self.to_canonical_jcs()?.as_bytes()))
    }

    /// Strictly validates all Plane-B formal verification gates recorded in this receipt.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema != CAISSON_PROOF_RECEIPT_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: CAISSON_PROOF_RECEIPT_SCHEMA_V1,
                actual: self.schema.clone(),
            });
        }
        for (field, val) in [
            ("spec_blake3", &self.spec_blake3),
            ("portable_cpp_blake3", &self.portable_cpp_blake3),
            ("primary_wasm_blake3", &self.primary_wasm_blake3),
            ("secondary_wasm_blake3", &self.secondary_wasm_blake3),
        ] {
            if !is_valid_blake3_digest(val) {
                return Err(ProtocolError::InvalidDigestFormat {
                    field,
                    value: val.clone(),
                });
            }
        }
        if !self.zero_bit_divergence || !self.facts_certified || !self.wasm_gate_passed {
            return Err(ProtocolError::InvalidContract(
                "proof receipt requires zero_bit_divergence, facts_certified, and wasm_gate_passed"
                    .to_owned(),
            ));
        }
        if self.asan_crashes != 0 || self.pov_bypasses != 0 {
            return Err(ProtocolError::InvalidContract(
                "proof receipt requires zero asan_crashes and zero pov_bypasses".to_owned(),
            ));
        }
        if !(MIN_POV_MUTANTS..=MAX_POV_MUTANTS).contains(&self.pov_mutants_run)
            || self.pov_mutants_killed != self.pov_mutants_run
        {
            return Err(ProtocolError::InvalidContract(format!(
                "pov_mutants_run={} must be in {MIN_POV_MUTANTS}..={MAX_POV_MUTANTS} with 100% kill rate",
                self.pov_mutants_run
            )));
        }
        if self.vacuity_families_tested < REQUIRED_VACUITY_FAMILIES
            || self.vacuity_families_killed != self.vacuity_families_tested
            || !self.magic_literal_clean
        {
            return Err(ProtocolError::InvalidContract(
                "proof receipt requires 8/8 vacuity families killed and magic_literal_clean == true"
                    .to_owned(),
            ));
        }
        if self.benign_samples_tested < MIN_BENIGN_COHORT_SAMPLES
            || !self.benign_divergence_pct.is_finite()
            || self.benign_divergence_pct != 0.0
        {
            return Err(ProtocolError::InvalidContract(format!(
                "proof receipt requires >={MIN_BENIGN_COHORT_SAMPLES} benign samples with 0.0% divergence"
            )));
        }
        if !self.linearity_ratio_2n_over_n.is_finite()
            || self.linearity_ratio_2n_over_n <= 0.0
            || self.linearity_ratio_2n_over_n > MAX_LINEARITY_RATIO
        {
            return Err(ProtocolError::InvalidContract(format!(
                "linearity_ratio_2n_over_n={} exceeds hard ceiling {MAX_LINEARITY_RATIO}",
                self.linearity_ratio_2n_over_n
            )));
        }
        if self.max_fuel_observed == 0 || self.max_fuel_observed > MAX_REQUEST_FUEL {
            return Err(ProtocolError::InvalidContract(format!(
                "max_fuel_observed={} must be in 1..={MAX_REQUEST_FUEL}",
                self.max_fuel_observed
            )));
        }
        Ok(())
    }
}

/// Canonical schema identifier for `BORESIGHT` PoV seed inputs (`xonoxitron.caisson.pov-seed.v1`).
pub const BORESIGHT_POV_SEED_SCHEMA_V1: &str = "xonoxitron.caisson.pov-seed.v1";

/// Hard maximum linear memory bytes (`1 MiB` = `16 * 65_536`).
pub const MAX_WASM_MEMORY_BYTES: u32 = MAX_WASM_MEMORY_PAGES * 65_536;

/// Untrusted CVE/PoV seed payload exported offline by `BORESIGHT` (`xonoxitron.caisson.pov-seed.v1`).
///
/// Strictly treated as untrusted PoV test input -- NEVER as an AI-authored security specification!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoresightPovSeedV1 {
    /// Must equal [`BORESIGHT_POV_SEED_SCHEMA_V1`].
    pub schema: String,
    /// Public CVE identifier (`CVE-YYYY-NNNN+`).
    pub cve_id: String,
    /// Public advisory disclosure date (`YYYY-MM-DD`).
    pub disclosure_date: String,
    /// True if listed in CISA KEV.
    #[serde(default)]
    pub kev_catalog_entry: bool,
    /// Optional target Package URL (`purl`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_purl: Option<String>,
    /// Optional Nuclei request pattern templates used to seed PoV mutations.
    #[serde(default)]
    pub nuclei_request_templates: Vec<String>,
    /// Optional historical H1 defense-bypass mutation seeds.
    #[serde(default)]
    pub h1_bypass_mutations: Vec<String>,
    /// Optional suggested max input size ceiling in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_max_input_bytes: Option<u32>,
}

/// Signed `CAPLOCK` C7 Hard-Context-Split zero-secret declassifier manifest
/// (`caisson.declassifier.manifest/v1`).
///
/// Wire-identical to `CAPLOCK v0.4.0`'s `CaissonDeclassifierManifestV1` verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaissonDeclassifierManifestV1 {
    /// Must equal [`CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1`].
    pub schema: String,
    /// Unique declassifier identifier (e.g., `"mcp-github-issue-v1"`).
    pub declassifier_id: String,
    /// `CAPLOCK` pin URI recorded in `BuildTrustBundle/v1` `pinned_mcp_manifests`
    /// (`"caisson://declassifier/<declassifier_id>"`).
    pub pin_uri: String,
    /// Canonical `"blake3:<64-hex>"` digest of the compiled zero-import `.wasm` artifact.
    pub wasm_blake3: String,
    /// Canonical `"blake3:<64-hex>"` digest of the finite JCS output schema.
    pub output_schema_blake3: String,
    /// Permitted input confidentiality bitmask (`0` = zero-secret C7 default).
    pub allowed_input_c_mask: u32,
    /// Output confidentiality bitmask (`0` = clean declassified output).
    pub output_c_mask: u32,
    /// True iff this declassifier endorses untrusted external integrity via parse-and-re-emit JCS.
    pub endorses_untrusted_integrity: bool,
    /// Hard maximum canonical JCS output bytes emitted by `caisson_transduce`.
    pub max_output_bytes: u32,
    /// Hard Wasm linear memory ceiling in bytes (`<= 1_048_576`).
    pub max_memory_bytes: u32,
    /// Hard per-request Wasm fuel ceiling (`<= 50_000`).
    pub max_fuel: u64,
    /// Count of WASI/host imports observed by `wasmparser` (MUST be `0` for C7).
    pub wasi_import_count: u32,
    /// True iff primary and secondary Wasm lineages achieved 0-bit divergence.
    pub dual_lineage_parity: bool,
    /// Canonical `"blake3:<64-hex>"` digest of the certified `--facts` report / proof receipt.
    pub facts_digest: String,
    /// Verified `IntentSeal/v1` `seal_id` authorizing publication.
    pub intent_seal_id: String,
    /// Issuance Unix timestamp in seconds.
    pub issued_at: u64,
    /// Optional expiration Unix timestamp in seconds (`> issued_at` when present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Optional publisher identity URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_id: Option<String>,
    /// `"ed25519:base64url:<86-char>"` over `b"caisson.declassifier.manifest/v1\0" || JCS(without "sig")`.
    pub sig: String,
}

impl CaissonDeclassifierManifestV1 {
    /// Validates all `CAPLOCK` C7 declassifier invariants.
    pub fn validate_policy(&self, now_unix_sec: Option<u64>) -> Result<(), ProtocolError> {
        if self.schema != CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1 {
            return Err(ProtocolError::SchemaMismatch {
                expected: CAISSON_DECLASSIFIER_MANIFEST_SCHEMA_V1,
                actual: self.schema.clone(),
            });
        }
        if self.declassifier_id.trim().is_empty() {
            return Err(ProtocolError::InvalidContract(
                "declassifier_id must be non-empty".to_owned(),
            ));
        }
        if !self.pin_uri.starts_with("caisson://declassifier/") {
            return Err(ProtocolError::InvalidContract(format!(
                "pin_uri `{}` must start with `caisson://declassifier/`",
                self.pin_uri
            )));
        }
        if self.wasi_import_count != 0 {
            return Err(ProtocolError::InvalidContract(format!(
                "C7 declassifier requires wasi_import_count == 0, got {}",
                self.wasi_import_count
            )));
        }
        if !self.dual_lineage_parity {
            return Err(ProtocolError::InvalidContract(
                "C7 declassifier requires dual_lineage_parity == true".to_owned(),
            ));
        }
        if self.max_fuel == 0 || self.max_fuel > MAX_REQUEST_FUEL {
            return Err(ProtocolError::InvalidContract(format!(
                "max_fuel={} must be in 1..={MAX_REQUEST_FUEL}",
                self.max_fuel
            )));
        }
        if self.max_memory_bytes == 0 || self.max_memory_bytes > MAX_WASM_MEMORY_BYTES {
            return Err(ProtocolError::InvalidContract(format!(
                "max_memory_bytes={} must be in 1..={MAX_WASM_MEMORY_BYTES}",
                self.max_memory_bytes
            )));
        }
        if self.max_output_bytes == 0 {
            return Err(ProtocolError::InvalidContract(
                "max_output_bytes must be >= 1".to_owned(),
            ));
        }
        for (field, val) in [
            ("wasm_blake3", &self.wasm_blake3),
            ("output_schema_blake3", &self.output_schema_blake3),
            ("facts_digest", &self.facts_digest),
        ] {
            if !is_valid_blake3_digest(val) {
                return Err(ProtocolError::InvalidDigestFormat {
                    field,
                    value: val.clone(),
                });
            }
        }
        if self.intent_seal_id.trim().is_empty() {
            return Err(ProtocolError::InvalidContract(
                "intent_seal_id must be non-empty".to_owned(),
            ));
        }
        if let Some(exp) = self.expires_at {
            if exp <= self.issued_at {
                return Err(ProtocolError::InvalidContract(
                    "expires_at must be strictly greater than issued_at".to_owned(),
                ));
            }
            if let Some(now) = now_unix_sec {
                if now > exp {
                    return Err(ProtocolError::InvalidContract(format!(
                        "declassifier manifest expired at {exp}, now is {now}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Validates policy invariants and signs this declassifier manifest in-place.
    pub fn sign(&mut self, signing_key: &SigningKey) -> Result<(), ProtocolError> {
        self.validate_policy(None)?;
        self.sig = sign_domain_jcs(CAISSON_DECLASSIFIER_DOMAIN_SEP, self, &["sig"], signing_key)?;
        Ok(())
    }

    /// Validates policy invariants and strictly verifies the Ed25519 signature.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        now_unix_sec: Option<u64>,
    ) -> Result<(), ProtocolError> {
        self.validate_policy(now_unix_sec)?;
        verify_domain_jcs(
            CAISSON_DECLASSIFIER_DOMAIN_SEP,
            self,
            &["sig"],
            &self.sig,
            verifying_key,
        )
    }
}
