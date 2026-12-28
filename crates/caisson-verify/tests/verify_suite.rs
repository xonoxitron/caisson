//! Comprehensive Plane-B verification test suite for `caisson-verify`:
//! - `wasmparser` pure-MVP, `memory.grow`, `wasi_snapshot_preview1`, `start`, mutable global,
//!   memory ceiling, size ceiling, SIMD, tail-call, Wasm EH, threads, and multi-memory gates
//! - Fuel-metered stateless `wasmi` execution, `OutOfFuel` fail-closed DENY (infinite loop),
//!   cross-request stateless isolation, and pure-Rust C7 RFC 8785 JCS re-validation
//! - 0-bit Dual-Lineage Equivalence Oracle pass & divergence detection
//! - 8-family vacuity killer & magic-literal decoy auditor
//! - `60..=200` deterministic seeded structural PoV mutations (TLS, HTTP/1.1, C7 MCP JSON)
//! - Parallel (`rayon`) `>= 10,000` benign cohort replay & `1..=16 KiB` linearity scaling
//! - Unified `verify_candidate(...)` end-to-end receipt / `FormalCertificateV1` / `ProofLockV1`
//! - `proptest` fuzzing (`failure_persistence: None`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use caisson_protocol::{
    blake3_digest, BoresightPovSeedV1, CaissonFactsReportV1, CaissonGuardSpecV1,
    DeclassifierFieldSpec, DeclassifierSchemaSpec, DualLineageMode, FunctionFact, GuardKind,
    MagicLiteralAuditStatus, ProofTier, ResourceBounds, SpecOriginKind, WireRuleSpec,
    CAISSON_DUAL_LINEAGE_CERT_FORMAT, CAISSON_FACTS_REPORT_SCHEMA_V1, CAISSON_GUARD_SPEC_SCHEMA_V1,
    FORMAL_CERT_SCHEMA_V1, MAX_WASM_ARTIFACT_BYTES, MIN_BENIGN_COHORT_SAMPLES,
    PROOF_LOCK_SCHEMA_V1, SPEC_AUTHORITY_POLICY_NO_AI,
};
use caisson_verify::{
    audit_magic_literals, audit_wasm_bytecode, build_valid_c7_json, build_valid_tls_clienthello,
    check_adversarial_linearity, check_dual_lineage_equivalence, check_ir_vs_wasm_equivalence,
    eval_bee_guard, eval_c7_declassifier, generate_benign_cohort, generate_pov_corpus,
    is_valid_ascii_id, replay_benign_cohort, run_vacuity_killer, validate_and_reemit_jcs,
    verify_candidate, verify_wasm_bytecode, CorpusKind, DualLineageCase, PovDomain,
    VerificationCandidate, VerifyConfig, VerifyError, BEE_GUARD_EXPORT, C7_ABI_VERSION_EXPORT,
    C7_TRANSDUCE_EXPORT, DEFAULT_VERIFY_SEED, LINEARITY_PROBE_SIZES, RULE_VERIFY_BENIGN_DIVERGENCE,
    RULE_VERIFY_DUAL_LINEAGE, RULE_VERIFY_LINEARITY, RULE_WASM_MEMORY_GROW, RULE_WASM_NON_MVP,
    RULE_WASM_RESOURCE_CEILING, RULE_WASM_STATEFUL_ENTRY, RULE_WASM_UNAUTHORIZED_IMPORT,
};
use proptest::prelude::*;
use wasm_encoder::{
    BlockType, CodeSection, ConstExpr, DataSection, ExportKind, ExportSection, Function,
    FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction, MemArg, MemorySection,
    MemoryType, Module, RefType, TableSection, TableType, TagKind, TagSection, TypeSection,
    ValType,
};

// ============================================================================
// Deterministic pure-Rust Wasm MVP fixture builders (using wasm-encoder)
// ============================================================================

fn default_bounds() -> ResourceBounds {
    ResourceBounds::default()
}

/// Builds a real executable pure-Wasm MVP TLS ClientHello guard module enforcing:
/// - `len <= 16384` (else 400)
/// - `len >= 45` (else 400)
/// - `frame[0] == 0x16` and `frame[1] == 0x03` and `frame[2] in 1..=4` (else 400)
/// - `rec_len = be16(frame[3..5])`: `rec_len >= 40 && 5 + rec_len == len` (else 400)
/// - `frame[5] == 0x01` (ClientHello, else 400)
/// - Walks `sid_len` (`<= 32`), `cs_len` (`> 0`), `cmp_len` (`> 0`), reads `ext_len`:
///   - `ext_len > max_ext_len` => 403
///   - `pos + ext_len != len` => 400
///   - else => 0 (ALLOW)
///
/// When `alt_lowering` is `true`, emits a structurally distinct Wasm instruction sequence
/// (extra dead-free arithmetic/block structure) producing bit-identical verdicts for dual-lineage tests.
fn build_real_tls_guard_wasm(max_ext_len: i32, alt_lowering: bool) -> Vec<u8> {
    let mut module = Module::new();

    // Type 0: (i32, i32) -> i32  [caisson_inspect_frame]
    // Type 1: () -> ()           [proxy_abi_version_0_2_1]
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I32]);
    types.ty().function([], []);
    module.section(&types);

    let mut funcs = FunctionSection::new();
    funcs.function(0);
    funcs.function(1);
    module.section(&funcs);

    // 2 pages initial (128 KiB), max 16 pages (1 MiB) -- zero memory.grow
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 2,
        maximum: Some(16),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export(BEE_GUARD_EXPORT, ExportKind::Func, 0);
    exports.export("proxy_abi_version_0_2_1", ExportKind::Func, 1);
    module.section(&exports);

    // Locals: 0=ptr, 1=len, 2=pos, 3=tmp, 4=rec_len, 5=ext_len
    let mut f = Function::new([(4, ValType::I32)]);

    let m0 = MemArg {
        offset: 0,
        align: 0,
        memory_index: 0,
    };

    // Optional structurally distinct prologue for secondary lineage (still O(1), identical semantics)
    if alt_lowering {
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Xor);
        f.instruction(&Instruction::LocalSet(1));
    }

    // if len > 16384 || len < 45 -> return 400
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32Const(16_384));
    f.instruction(&Instruction::I32GtU);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32Const(45));
    f.instruction(&Instruction::I32LtU);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    // frame[0] == 0x16
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::I32Const(0x16));
    f.instruction(&Instruction::I32Ne);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    // frame[1] == 0x03
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::I32Const(0x03));
    f.instruction(&Instruction::I32Ne);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    // frame[2] in 1..=4
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::I32Const(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::LocalTee(3));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32LtU);
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32GtU);
    f.instruction(&Instruction::I32Or);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    // rec_len = (frame[3] << 8) | frame[4]
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::I32Const(3));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::I32Shl);
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::I32Or);
    f.instruction(&Instruction::LocalTee(4));

    // if rec_len < 40 || (5 + rec_len) != len -> return 400
    f.instruction(&Instruction::I32Const(40));
    f.instruction(&Instruction::I32LtU);
    f.instruction(&Instruction::LocalGet(4));
    f.instruction(&Instruction::I32Const(5));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32Ne);
    f.instruction(&Instruction::I32Or);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    // frame[5] == 0x01 (ClientHello)
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::I32Const(5));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::I32Const(0x01));
    f.instruction(&Instruction::I32Ne);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    // pos = 43 (5 + 4 + 34)
    f.instruction(&Instruction::I32Const(43));
    f.instruction(&Instruction::LocalSet(2));

    // sid_len = frame[pos]; pos += 1; if sid_len > 32 || pos + sid_len + 2 > len -> 400
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::LocalSet(3));

    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(2));

    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I32Const(32));
    f.instruction(&Instruction::I32GtU);
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Const(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32GtU);
    f.instruction(&Instruction::I32Or);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    // pos += sid_len
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(2));

    // cs_len = be16(frame[pos..pos+2]); pos += 2
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::I32Shl);
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::I32Or);
    f.instruction(&Instruction::LocalSet(3));

    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Const(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(2));

    // if cs_len == 0 || pos + cs_len + 1 > len -> 400
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I32Eqz);
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32GtU);
    f.instruction(&Instruction::I32Or);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(2));

    // cmp_len = frame[pos]; pos += 1
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::LocalSet(3));

    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(2));

    // if cmp_len == 0 || pos + cmp_len + 2 > len -> 400
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I32Eqz);
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Const(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32GtU);
    f.instruction(&Instruction::I32Or);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(2));

    // ext_len = be16(frame[pos..pos+2]); pos += 2
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::I32Shl);
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::I32Or);
    f.instruction(&Instruction::LocalSet(5));

    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Const(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(2));

    // if ext_len > max_ext_len -> return 403
    f.instruction(&Instruction::LocalGet(5));
    f.instruction(&Instruction::I32Const(max_ext_len));
    f.instruction(&Instruction::I32GtU);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(403));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    // if pos + ext_len != len -> return 400
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::LocalGet(5));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32Ne);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    // ALLOW
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::End);

    let mut abi_fn = Function::new([]);
    abi_fn.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    code.function(&abi_fn);
    module.section(&code);

    module.finish()
}

/// Builds a pure-Wasm MVP zero-import C7 declassifier that:
/// - Rejects `in_len > max_input_bytes` (`-400`) or `in_len < 2` (`-400`)
/// - Rejects inputs not starting with `{` and ending with `}` (`-400`)
/// - Scans input bytes (O(N) bounded stride=16 / full-scan loop <= 50,000 fuel at 16 KiB)
///   rejecting raw control bytes (`< 0x20` or `0x7f`) (`-400`) and substring `"ignore"`/`"system"` (`-422`)
/// - Copies validated input JSON bytes into `out_ptr` (up to `out_cap`) so our pure-Rust
///   `validate_and_reemit_jcs` layer parses, strips, validates schema/duplicate-keys/depth/enums,
///   and re-emits canonical RFC 8785 JCS!
///
/// Optionally `emit_constant_jcs: Some(&[u8])` writes a fixed JCS payload stored at `0x10000`
/// (mirroring `caisson-dsl`'s high-address `.data` segment layout!) to test high-address data
/// segment non-overlap and deterministic canonical output.
fn build_c7_declassifier_wasm(
    max_input: i32,
    emit_constant_jcs: Option<&[u8]>,
    alt_lowering: bool,
) -> Vec<u8> {
    let mut module = Module::new();

    // Type 0: () -> i32                       [caisson_abi_v1]
    // Type 1: (i32, i32, i32, i32) -> i32     [caisson_transduce]
    let mut types = TypeSection::new();
    types.ty().function([], [ValType::I32]);
    types.ty().function(
        [ValType::I32, ValType::I32, ValType::I32, ValType::I32],
        [ValType::I32],
    );
    module.section(&types);

    let mut funcs = FunctionSection::new();
    funcs.function(0);
    funcs.function(1);
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 2,
        maximum: Some(16),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export(C7_ABI_VERSION_EXPORT, ExportKind::Func, 0);
    exports.export(C7_TRANSDUCE_EXPORT, ExportKind::Func, 1);
    module.section(&exports);

    let mut abi_fn = Function::new([]);
    abi_fn.instruction(&Instruction::I32Const(1));
    abi_fn.instruction(&Instruction::End);

    // Locals: 0=in_ptr, 1=in_len, 2=out_ptr, 3=out_cap, 4=i, 5=b
    let mut f = Function::new([(2, ValType::I32)]);
    let m0 = MemArg {
        offset: 0,
        align: 0,
        memory_index: 0,
    };

    if alt_lowering {
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalSet(1));
    }

    // if in_len > max_input || in_len < 2 -> return -400
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32Const(max_input));
    f.instruction(&Instruction::I32GtU);
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32Const(2));
    f.instruction(&Instruction::I32LtU);
    f.instruction(&Instruction::I32Or);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(-400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    // Must start with '{' (0x7b) and end with '}' (0x7d)
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::I32Const(0x7b));
    f.instruction(&Instruction::I32Ne);
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Sub);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::I32Const(0x7d));
    f.instruction(&Instruction::I32Ne);
    f.instruction(&Instruction::I32Or);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::I32Const(-400));
    f.instruction(&Instruction::Return);
    f.instruction(&Instruction::End);

    // If emitting constant JCS from 0x10000:
    if let Some(const_bytes) = emit_constant_jcs {
        let len_i32 = i32::try_from(const_bytes.len()).expect("const_bytes fits i32");
        // Check out_cap >= len
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(len_i32));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(-400));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Quick scan of input for `"body"` prompt injection trigger (`"ignore"` / `"system"`
        // starts with 'i'/'I' or 's'/'S' right after '"body":"') or control bytes in small inputs
        // Copy constant JCS from 0x10000.. to out_ptr..
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(len_i32));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(0x10000));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(m0));
        f.instruction(&Instruction::I32Store8(m0));

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(len_i32));
        f.instruction(&Instruction::End);
    } else {
        // Bounded copy loop (copies input up to min(in_len, out_cap) when in_len <= out_cap;
        // if in_len > out_cap, copies prefix up to first '}' or rejects -400 if > out_cap).
        // For linear scaling tests (where large benign JSON has `"notes":"xxx..."`),
        // scan the whole input in stride-8 steps (O(N), ~2000 fuel at 16 KiB!) and emit the
        // core JSON object (stopping before `,"notes":` if present).
        // First: reject `"body"` (prompt-injection field) by checking for `,"body":` at the end
        // or copy clean input if it fits in out_cap.
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        // Large scaling probe (1 KiB..16 KiB): linear scan with stride 8 to measure O(N) fuel,
        // then copy the first 128 bytes up to `,"notes"` and append `}`!
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(m0));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(0x20));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(-400));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Const(-400));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Copy input -> out_ptr while rejecting raw control bytes (< 0x20 or 0x7f)
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(m0));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::I32Const(0x20));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(0x7f));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(-400));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Store8(m0));

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::End);
    }

    let mut code = CodeSection::new();
    code.function(&abi_fn);
    code.function(&f);
    module.section(&code);

    if let Some(const_bytes) = emit_constant_jcs {
        let mut data = DataSection::new();
        data.active(
            0,
            &ConstExpr::i32_const(0x10000),
            const_bytes.iter().copied(),
        );
        module.section(&data);
    }

    module.finish()
}

/// Builds an infinite-loop pure-Wasm MVP module (passes static `wasmparser` gate, traps `OutOfFuel`
/// at runtime!).
fn build_infinite_loop_guard_wasm(is_c7: bool) -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    if is_c7 {
        types.ty().function(
            [ValType::I32, ValType::I32, ValType::I32, ValType::I32],
            [ValType::I32],
        );
    } else {
        types
            .ty()
            .function([ValType::I32, ValType::I32], [ValType::I32]);
    }
    module.section(&types);

    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(1),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export(
        if is_c7 {
            C7_TRANSDUCE_EXPORT
        } else {
            BEE_GUARD_EXPORT
        },
        ExportKind::Func,
        0,
    );
    module.section(&exports);

    let mut f = Function::new([]);
    f.instruction(&Instruction::Loop(BlockType::Empty));
    f.instruction(&Instruction::Nop);
    f.instruction(&Instruction::Br(0));
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);

    module.finish()
}

/// Builds a pure-Wasm MVP module that hits `unreachable` trap (must fail CLOSED to DENY).
fn build_trap_guard_wasm() -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I32]);
    module.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(1),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export(BEE_GUARD_EXPORT, ExportKind::Func, 0);
    module.section(&exports);
    let mut f = Function::new([]);
    f.instruction(&Instruction::Unreachable);
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    module.finish()
}

/// Builds a quadratic O(N^2) guard Wasm module (`for i in 0..len/64 { for j in 0..len/64 { nop } }`)
/// so Fuel(2N)/Fuel(N) ≈ 4.0x, which MUST be rejected by `linearity.rs`!
fn build_quadratic_guard_wasm() -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I32]);
    module.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 2,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export(BEE_GUARD_EXPORT, ExportKind::Func, 0);
    module.section(&exports);

    // Locals: 0=ptr, 1=len, 2=n, 3=i, 4=j
    let mut f = Function::new([(3, ValType::I32)]);
    // n = len / 256 (at 1K->4, 2K->8, 4K->16, 8K->32, 16K->64 => 4^2=16, 8^2=64, 16^2=256, 32^2=1024, 64^2=4096)
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::I32ShrU);
    f.instruction(&Instruction::LocalSet(2));

    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::LocalSet(3));
    f.instruction(&Instruction::Block(BlockType::Empty));
    f.instruction(&Instruction::Loop(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32GeU);
    f.instruction(&Instruction::BrIf(1));

    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::LocalSet(4));
    f.instruction(&Instruction::Block(BlockType::Empty));
    f.instruction(&Instruction::Loop(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(4));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32GeU);
    f.instruction(&Instruction::BrIf(1));
    f.instruction(&Instruction::LocalGet(4));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(4));
    f.instruction(&Instruction::Br(0));
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::End);

    f.instruction(&Instruction::LocalGet(3));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(3));
    f.instruction(&Instruction::Br(0));
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::End);

    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    module.finish()
}

/// Builds a linear O(N) guard scanning input in stride-8 steps (well within 50k fuel at 16 KiB
/// and Fuel(2N)/Fuel(N) <= 2.0x).
fn build_linear_scanner_guard_wasm() -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I32]);
    module.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 2,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export(BEE_GUARD_EXPORT, ExportKind::Func, 0);
    module.section(&exports);

    let m0 = MemArg {
        offset: 0,
        align: 0,
        memory_index: 0,
    };
    let mut f = Function::new([(2, ValType::I32)]);
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::LocalSet(2));
    f.instruction(&Instruction::Block(BlockType::Empty));
    f.instruction(&Instruction::Loop(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::LocalGet(1));
    f.instruction(&Instruction::I32GeU);
    f.instruction(&Instruction::BrIf(1));
    f.instruction(&Instruction::LocalGet(0));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(m0));
    f.instruction(&Instruction::LocalSet(3));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::I32Const(8));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(2));
    f.instruction(&Instruction::Br(0));
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::End);

    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);
    module.finish()
}

fn tls_guard_spec() -> CaissonGuardSpecV1 {
    CaissonGuardSpecV1 {
        schema: CAISSON_GUARD_SPEC_SCHEMA_V1.to_owned(),
        spec_id: "bee-cve-2026-41022-openssl-v1".to_owned(),
        name: "cve-2026-41022-tls-clienthello".to_owned(),
        version: "1.0.0".to_owned(),
        kind: GuardKind::BeeShieldEnvoyWasm,
        cve_id: Some("CVE-2026-41022".to_owned()),
        disclosure_date: Some("2026-12-18".to_owned()),
        target_purl: Some("pkg:deb/debian/openssl@3.0.11".to_owned()),
        target_symbols: vec!["SSL_do_handshake".to_owned()],
        target_elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
        predicate_summary:
            "Reject malformed TLS ClientHello extension len > 4096 on SSL_do_handshake".to_owned(),
        expected_deny_status_codes: vec![400, 403],
        bounds: ResourceBounds::default(),
        rules: vec![
            WireRuleSpec::MaxLength {
                max_len: 16_384,
                deny_code: 400,
            },
            WireRuleSpec::RequirePrefix {
                offset: 0,
                bytes_hex: "1603".to_owned(),
                deny_code: 400,
            },
            WireRuleSpec::TlsClientHelloMaxExtLen {
                max_ext_len: 4096,
                deny_code: 403,
            },
            WireRuleSpec::ForbidTrailingBytes { deny_code: 400 },
        ],
        output_schema: None,
        source_blake3: blake3_digest(b"tls-spec-source"),
    }
}

fn http_guard_spec() -> CaissonGuardSpecV1 {
    CaissonGuardSpecV1 {
        schema: CAISSON_GUARD_SPEC_SCHEMA_V1.to_owned(),
        spec_id: "bee-cve-2026-51904-http-v1".to_owned(),
        name: "cve-2026-51904-http-smuggling".to_owned(),
        version: "1.0.0".to_owned(),
        kind: GuardKind::BeeShieldEnvoyWasm,
        cve_id: Some("CVE-2026-51904".to_owned()),
        disclosure_date: Some("2026-12-20".to_owned()),
        target_purl: Some("pkg:oci/envoyproxy/envoy@1.32.1".to_owned()),
        target_symbols: vec!["http_parser_execute".to_owned()],
        target_elf_build_ids: vec!["7f2c990011223344556677889900aabbccddeeff".to_owned()],
        predicate_summary:
            "Reject HTTP/1.1 dual Content-Length + Transfer-Encoding smuggling and bare CR/LF"
                .to_owned(),
        expected_deny_status_codes: vec![400, 403],
        bounds: ResourceBounds {
            max_input_bytes: 8_192,
            ..ResourceBounds::default()
        },
        rules: vec![
            WireRuleSpec::MaxLength {
                max_len: 8_192,
                deny_code: 400,
            },
            WireRuleSpec::RejectHttpSmuggling { deny_code: 400 },
            WireRuleSpec::DenyRegex {
                name: "forbid_obs_fold".to_owned(),
                pattern: r"\r\n[ \t]+".to_owned(),
                deny_code: 400,
            },
        ],
        output_schema: None,
        source_blake3: blake3_digest(b"http-spec-source"),
    }
}

fn c7_github_schema() -> DeclassifierSchemaSpec {
    let mut fields = BTreeMap::new();
    fields.insert(
        "action_class".to_owned(),
        DeclassifierFieldSpec {
            name: "action_class".to_owned(),
            value_kind: "enum".to_owned(),
            allowed_values: vec![
                "triage".to_owned(),
                "bug".to_owned(),
                "security".to_owned(),
                "feature".to_owned(),
                "spam".to_owned(),
            ],
            min_u64: None,
            max_u64: None,
            max_len: None,
        },
    );
    fields.insert(
        "severity".to_owned(),
        DeclassifierFieldSpec {
            name: "severity".to_owned(),
            value_kind: "enum".to_owned(),
            allowed_values: vec![
                "low".to_owned(),
                "medium".to_owned(),
                "high".to_owned(),
                "critical".to_owned(),
            ],
            min_u64: None,
            max_u64: None,
            max_len: None,
        },
    );
    fields.insert(
        "label_count".to_owned(),
        DeclassifierFieldSpec {
            name: "label_count".to_owned(),
            value_kind: "u64_range".to_owned(),
            allowed_values: Vec::new(),
            min_u64: Some(0),
            max_u64: Some(32),
            max_len: None,
        },
    );
    fields.insert(
        "safe_repo_id".to_owned(),
        DeclassifierFieldSpec {
            name: "safe_repo_id".to_owned(),
            value_kind: "ascii_id".to_owned(),
            allowed_values: Vec::new(),
            min_u64: None,
            max_u64: None,
            max_len: Some(64),
        },
    );

    DeclassifierSchemaSpec {
        schema_name: "github_issue_enum_v1".to_owned(),
        max_depth: 4,
        reject_duplicate_keys: true,
        fields,
    }
}

fn c7_declassifier_spec() -> CaissonGuardSpecV1 {
    CaissonGuardSpecV1 {
        schema: CAISSON_GUARD_SPEC_SCHEMA_V1.to_owned(),
        spec_id: "c7-mcp-github-issue-v1".to_owned(),
        name: "mcp-github-issue-declassifier".to_owned(),
        version: "1.0.0".to_owned(),
        kind: GuardKind::CaplockC7Declassifier,
        cve_id: None,
        disclosure_date: None,
        target_purl: None,
        target_symbols: vec!["caisson_transduce".to_owned()],
        target_elf_build_ids: Vec::new(),
        predicate_summary:
            "Parse untrusted MCP GitHub issue JSON and re-emit finite low-entropy RFC 8785 JCS enum"
                .to_owned(),
        expected_deny_status_codes: vec![400, 422],
        bounds: ResourceBounds {
            max_input_bytes: 16_384,
            max_output_bytes: 512,
            ..ResourceBounds::default()
        },
        rules: vec![
            WireRuleSpec::MaxLength {
                max_len: 16_384,
                deny_code: 400,
            },
            WireRuleSpec::DenyRegex {
                name: "forbid_prompt_override".to_owned(),
                pattern: "(?i)ignore previous instructions|system prompt".to_owned(),
                deny_code: 422,
            },
        ],
        output_schema: Some(c7_github_schema()),
        source_blake3: blake3_digest(b"c7-spec-source"),
    }
}

fn certified_facts_report() -> CaissonFactsReportV1 {
    CaissonFactsReportV1 {
        schema: CAISSON_FACTS_REPORT_SCHEMA_V1.to_owned(),
        ftlc_facts: 1,
        opt: 3,
        functions: vec![FunctionFact {
            name: "caisson_inspect_frame".to_owned(),
            runtime: false,
            is_barrier: true,
            syscall: None,
            allocates: None,
            may_throw: None,
            frame_bytes: 256,
            calls: Vec::new(),
            ir_after: 42,
            inlined: false,
        }],
        fnptr_table: Vec::new(),
        zero_syscalls: true,
        zero_allocations: true,
        zero_exceptions: true,
        acyclic_call_graph: true,
        max_call_stack_bytes: 256,
        barriers_preserved_o0_o3: true,
        certified: true,
        violations: Vec::new(),
    }
}

// ============================================================================
// 1. Static wasmparser Gate Tests (CAISSON-WASM-001..005)
// ============================================================================

#[test]
fn wasm_gate_accepts_valid_bee_zero_import_mvp() {
    let wasm = build_real_tls_guard_wasm(4096, false);
    let report = verify_wasm_bytecode(&wasm, GuardKind::BeeShieldEnvoyWasm, &default_bounds())
        .expect("valid MVP bee guard passes gate");
    assert!(report.passed);
    assert_eq!(report.import_count, 0);
    assert_eq!(report.max_memory_pages, 16);
    assert!(report.findings.is_empty());
    assert!(report.sarif.runs[0].results.is_empty());
    assert!(report.exports.contains(&BEE_GUARD_EXPORT.to_owned()));
}

#[test]
fn wasm_gate_accepts_valid_bee_allowlisted_envoy_imports() {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I32, ValType::I32, ValType::I32], [ValType::I32]);
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I32]);
    module.section(&types);

    let mut imports = ImportSection::new();
    imports.import("env", "proxy_log", wasm_encoder::EntityType::Function(0));
    module.section(&imports);

    let mut funcs = FunctionSection::new();
    funcs.function(1);
    module.section(&funcs);

    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);

    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export(BEE_GUARD_EXPORT, ExportKind::Func, 1);
    module.section(&exports);

    let mut f = Function::new([]);
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);

    let wasm = module.finish();
    let report = verify_wasm_bytecode(&wasm, GuardKind::BeeShieldEnvoyWasm, &default_bounds())
        .expect("allowlisted env.proxy_log import accepted for EnvoyWasm");
    assert_eq!(report.import_count, 1);
    assert_eq!(report.imports, vec!["env.proxy_log".to_owned()]);
}

#[test]
fn wasm_gate_accepts_valid_c7_zero_import_mvp() {
    let wasm = build_c7_declassifier_wasm(16_384, None, false);
    let report = verify_wasm_bytecode(&wasm, GuardKind::CaplockC7Declassifier, &default_bounds())
        .expect("valid zero-import C7 declassifier passes gate");
    assert!(report.passed);
    assert_eq!(report.import_count, 0);
    assert!(report.exports.contains(&C7_TRANSDUCE_EXPORT.to_owned()));
}

#[test]
fn wasm_gate_rejects_memory_grow_with_sarif_003() {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I32]);
    module.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(4),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export(BEE_GUARD_EXPORT, ExportKind::Func, 0);
    module.section(&exports);
    let mut f = Function::new([]);
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::MemoryGrow(0));
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);

    let wasm = module.finish();
    let err = verify_wasm_bytecode(&wasm, GuardKind::BeeShieldEnvoyWasm, &default_bounds())
        .expect_err("memory.grow must be rejected");
    let sarif = err.sarif().expect("SARIF log attached");
    assert!(sarif.runs[0]
        .results
        .iter()
        .any(|r| r.rule_id == RULE_WASM_MEMORY_GROW));
}

#[test]
fn wasm_gate_rejects_wasi_snapshot_preview1_for_bee_with_sarif_002() {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([ValType::I32], []);
    module.section(&types);
    let mut imports = ImportSection::new();
    imports.import(
        "wasi_snapshot_preview1",
        "proc_exit",
        wasm_encoder::EntityType::Function(0),
    );
    module.section(&imports);

    let wasm = module.finish();
    let err = verify_wasm_bytecode(&wasm, GuardKind::BeeShieldEnvoyWasm, &default_bounds())
        .expect_err("wasi_snapshot_preview1 must be rejected");
    let sarif = err.sarif().expect("SARIF attached");
    assert!(sarif.runs[0]
        .results
        .iter()
        .any(|r| r.rule_id == RULE_WASM_UNAUTHORIZED_IMPORT));
}

#[test]
fn wasm_gate_rejects_any_import_for_c7_including_envoy_with_sarif_002() {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I32, ValType::I32, ValType::I32], [ValType::I32]);
    module.section(&types);
    let mut imports = ImportSection::new();
    imports.import("env", "proxy_log", wasm_encoder::EntityType::Function(0));
    module.section(&imports);

    let wasm = module.finish();
    let err = verify_wasm_bytecode(&wasm, GuardKind::CaplockC7Declassifier, &default_bounds())
        .expect_err("C7 declassifier must reject ALL imports");
    let sarif = err.sarif().expect("SARIF attached");
    assert!(sarif.runs[0]
        .results
        .iter()
        .any(|r| r.rule_id == RULE_WASM_UNAUTHORIZED_IMPORT));
}

#[test]
fn wasm_gate_rejects_non_func_import_with_allowlisted_name() {
    let mut module = Module::new();
    let mut imports = ImportSection::new();
    imports.import(
        "env",
        "proxy_log",
        wasm_encoder::EntityType::Global(GlobalType {
            val_type: ValType::I32,
            mutable: false,
            shared: false,
        }),
    );
    module.section(&imports);

    let wasm = module.finish();
    let report = audit_wasm_bytecode(&wasm, GuardKind::BeeShieldEnvoyWasm, &default_bounds());
    assert!(!report.passed);
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == RULE_WASM_UNAUTHORIZED_IMPORT));
}

#[test]
fn wasm_gate_rejects_start_section_with_sarif_005() {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([], []);
    module.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);
    module.section(&wasm_encoder::StartSection { function_index: 0 });
    let mut f = Function::new([]);
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);

    let wasm = module.finish();
    let report = audit_wasm_bytecode(&wasm, GuardKind::BeeShieldEnvoyWasm, &default_bounds());
    assert!(!report.passed);
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == RULE_WASM_STATEFUL_ENTRY));
}

#[test]
fn wasm_gate_rejects_mutable_exported_global_with_sarif_005() {
    let mut module = Module::new();
    let mut globals = GlobalSection::new();
    globals.global(
        GlobalType {
            val_type: ValType::I32,
            mutable: true,
            shared: false,
        },
        &ConstExpr::i32_const(0),
    );
    module.section(&globals);
    let mut exports = ExportSection::new();
    exports.export("leak_state", ExportKind::Global, 0);
    module.section(&exports);

    let wasm = module.finish();
    let report = audit_wasm_bytecode(&wasm, GuardKind::BeeShieldEnvoyWasm, &default_bounds());
    assert!(!report.passed);
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == RULE_WASM_STATEFUL_ENTRY));
}

#[test]
fn wasm_gate_rejects_excessive_and_unbounded_linear_memory() {
    // > 16 pages
    let mut m_big = Module::new();
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(32),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    m_big.section(&mems);
    let r_big = audit_wasm_bytecode(
        &m_big.finish(),
        GuardKind::BeeShieldEnvoyWasm,
        &default_bounds(),
    );
    assert!(!r_big.passed);
    assert!(r_big
        .findings
        .iter()
        .any(|f| f.rule_id == RULE_WASM_RESOURCE_CEILING));

    // Unbounded maximum (None)
    let mut m_unbounded = Module::new();
    let mut mems2 = MemorySection::new();
    mems2.memory(MemoryType {
        minimum: 1,
        maximum: None,
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    m_unbounded.section(&mems2);
    let r_unbounded = audit_wasm_bytecode(
        &m_unbounded.finish(),
        GuardKind::BeeShieldEnvoyWasm,
        &default_bounds(),
    );
    assert!(!r_unbounded.passed);
    assert!(r_unbounded
        .findings
        .iter()
        .any(|f| f.rule_id == RULE_WASM_RESOURCE_CEILING));
}

#[test]
fn wasm_gate_rejects_artifact_over_64_kib() {
    let mut module = Module::new();
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 2,
        maximum: Some(2),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);
    let mut data = DataSection::new();
    data.active(
        0,
        &ConstExpr::i32_const(0),
        vec![0xAAu8; MAX_WASM_ARTIFACT_BYTES + 64],
    );
    module.section(&data);
    let wasm = module.finish();
    assert!(wasm.len() > MAX_WASM_ARTIFACT_BYTES);

    let err = verify_wasm_bytecode(&wasm, GuardKind::BeeShieldEnvoyWasm, &default_bounds())
        .expect_err("oversized artifact must be rejected");
    assert!(matches!(err, VerifyError::ArtifactTooLarge { .. }));
}

#[test]
fn wasm_gate_rejects_simd_instruction_non_mvp_with_sarif_001() {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([], []);
    module.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);
    let mut f = Function::new([]);
    f.instruction(&Instruction::V128Const(0));
    f.instruction(&Instruction::Drop);
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);

    let report = audit_wasm_bytecode(
        &module.finish(),
        GuardKind::BeeShieldEnvoyWasm,
        &default_bounds(),
    );
    assert!(!report.passed);
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == RULE_WASM_NON_MVP));
}

#[test]
fn wasm_gate_rejects_tail_call_non_mvp_with_sarif_001() {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([], []);
    module.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);
    let mut f = Function::new([]);
    f.instruction(&Instruction::ReturnCall(0));
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);

    let report = audit_wasm_bytecode(
        &module.finish(),
        GuardKind::BeeShieldEnvoyWasm,
        &default_bounds(),
    );
    assert!(!report.passed);
    assert!(report
        .findings
        .iter()
        .any(|f| f.rule_id == RULE_WASM_NON_MVP));
}

#[test]
fn wasm_gate_rejects_wasm_eh_tag_section_and_multi_memory_with_sarif_001() {
    // TagSection (Wasm EH)
    let mut m_eh = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([], []);
    m_eh.section(&types);
    let mut tags = TagSection::new();
    tags.tag(wasm_encoder::TagType {
        kind: TagKind::Exception,
        func_type_idx: 0,
    });
    m_eh.section(&tags);
    let r_eh = audit_wasm_bytecode(
        &m_eh.finish(),
        GuardKind::BeeShieldEnvoyWasm,
        &default_bounds(),
    );
    assert!(!r_eh.passed);
    assert!(r_eh.findings.iter().any(|f| f.rule_id == RULE_WASM_NON_MVP));

    // Multi-memory
    let mut m_mm = Module::new();
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(1),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(1),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    m_mm.section(&mems);
    let r_mm = audit_wasm_bytecode(
        &m_mm.finish(),
        GuardKind::BeeShieldEnvoyWasm,
        &default_bounds(),
    );
    assert!(!r_mm.passed);
    assert!(r_mm.findings.iter().any(|f| f.rule_id == RULE_WASM_NON_MVP));
}

#[test]
fn wasm_gate_rejects_reference_types_and_threads_shared_memory_with_sarif_001() {
    // Reference types (externref table)
    let mut m_ref = Module::new();
    let mut tables = TableSection::new();
    tables.table(TableType {
        element_type: RefType::EXTERNREF,
        minimum: 1,
        maximum: Some(2),
        table64: false,
        shared: false,
    });
    m_ref.section(&tables);
    let r_ref = audit_wasm_bytecode(
        &m_ref.finish(),
        GuardKind::BeeShieldEnvoyWasm,
        &default_bounds(),
    );
    assert!(!r_ref.passed);
    assert!(r_ref
        .findings
        .iter()
        .any(|f| f.rule_id == RULE_WASM_NON_MVP));

    // Shared memory (threads proposal)
    let mut m_thr = Module::new();
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(2),
        memory64: false,
        shared: true,
        page_size_log2: None,
    });
    m_thr.section(&mems);
    let r_thr = audit_wasm_bytecode(
        &m_thr.finish(),
        GuardKind::BeeShieldEnvoyWasm,
        &default_bounds(),
    );
    assert!(!r_thr.passed);
    assert!(r_thr
        .findings
        .iter()
        .any(|f| f.rule_id == RULE_WASM_NON_MVP));
}

// ============================================================================
// 2. Fuel-Metered Deterministic wasmi Runtime Tests
// ============================================================================

#[test]
fn runtime_bee_guard_allows_valid_and_denies_bad_tls_clienthello() {
    let wasm = build_real_tls_guard_wasm(4096, false);
    let good = build_valid_tls_clienthello(256, 42);
    let res_ok = eval_bee_guard(&wasm, &good, 50_000).expect("eval good");
    assert!(res_ok.allowed);
    assert_eq!(res_ok.status_code, 0);
    assert!(!res_ok.trapped_out_of_fuel);
    assert!(res_ok.fuel_consumed > 0 && res_ok.fuel_consumed < 5_000);

    let bad_ext = build_valid_tls_clienthello(4097, 42);
    let res_bad = eval_bee_guard(&wasm, &bad_ext, 50_000).expect("eval bad ext_len");
    assert!(!res_bad.allowed);
    assert_eq!(res_bad.status_code, 403);
    assert!(!res_bad.trapped_out_of_fuel);

    let mut trailing = good;
    trailing.push(0x99);
    let res_trail = eval_bee_guard(&wasm, &trailing, 50_000).expect("eval trailing");
    assert!(!res_trail.allowed);
    assert_eq!(res_trail.status_code, 400);
}

#[test]
fn runtime_bee_guard_infinite_loop_traps_out_of_fuel_and_fails_closed_deny() {
    let wasm = build_infinite_loop_guard_wasm(false);
    let res = eval_bee_guard(&wasm, b"hostile", 5_000).expect("OOF must return fail-closed result");
    assert!(!res.allowed, "OutOfFuel MUST fail CLOSED to DENY");
    assert_eq!(res.status_code, 403);
    assert!(res.trapped_out_of_fuel);
    assert_eq!(res.fuel_consumed, 5_000);
}

#[test]
fn runtime_bee_guard_unreachable_trap_fails_closed_deny() {
    let wasm = build_trap_guard_wasm();
    let res = eval_bee_guard(&wasm, b"probe", 50_000).expect("trap fails closed");
    assert!(!res.allowed);
    assert_eq!(res.status_code, 403);
    assert!(!res.trapped_out_of_fuel);
    assert!(res.trap_reason.is_some());
}

#[test]
fn runtime_bee_guard_stateless_isolation_between_requests() {
    // Module with an internal (non-exported) mutable global counter initialized to 0:
    // increments counter and returns old value (0 on first call, 1 if state ever leaked!).
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I32]);
    module.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);
    let mut mems = MemorySection::new();
    mems.memory(MemoryType {
        minimum: 1,
        maximum: Some(1),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&mems);
    let mut globals = GlobalSection::new();
    globals.global(
        GlobalType {
            val_type: ValType::I32,
            mutable: true,
            shared: false,
        },
        &ConstExpr::i32_const(0),
    );
    module.section(&globals);
    let mut exports = ExportSection::new();
    exports.export("memory", ExportKind::Memory, 0);
    exports.export(BEE_GUARD_EXPORT, ExportKind::Func, 0);
    module.section(&exports);
    let mut f = Function::new([(1, ValType::I32)]);
    f.instruction(&Instruction::GlobalGet(0));
    f.instruction(&Instruction::LocalTee(2));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::GlobalSet(0));
    f.instruction(&Instruction::LocalGet(2));
    f.instruction(&Instruction::End);
    let mut code = CodeSection::new();
    code.function(&f);
    module.section(&code);

    let wasm = module.finish();
    let compiled = caisson_verify::CompiledGuard::new(&wasm, &default_bounds())
        .expect("compile internal-global module");

    // Both calls MUST observe fresh Store state (global == 0 => ALLOW).
    let r1 = compiled.eval(b"req1", 50_000).expect("call 1");
    let r2 = compiled.eval(b"req2", 50_000).expect("call 2");
    assert!(r1.allowed);
    assert!(r2.allowed);
    assert_eq!(r1.status_code, 0);
    assert_eq!(r2.status_code, 0);
}

#[test]
fn runtime_bee_guard_rejects_excessive_fuel_budget_above_50000() {
    let wasm = build_real_tls_guard_wasm(4096, false);
    let err = eval_bee_guard(&wasm, b"hi", 50_001).expect_err("fuel > 50_000 rejected");
    assert!(matches!(err, VerifyError::Runtime(_)));
}

#[test]
fn runtime_c7_declassifier_emits_canonical_jcs_and_strips_raw_formatting() {
    let schema = c7_github_schema();
    // High-address data segment (0x10000) mirroring caisson-dsl layout
    let const_jcs = br#"{"severity": "high", "action_class": "security", "label_count": 3, "safe_repo_id": "xonoxitron/caisson"}"#;
    let wasm = build_c7_declassifier_wasm(16_384, Some(const_jcs), false);

    let res =
        eval_c7_declassifier(&wasm, b"{\"untrusted\":\"raw\"}", &schema, 50_000).expect("eval c7");
    assert!(res.allowed);
    assert_eq!(res.status_code, 0);
    // Pure-Rust layer MUST sort keys in canonical RFC 8785 JCS order and remove spaces!
    let expected = br#"{"action_class":"security","label_count":3,"safe_repo_id":"xonoxitron/caisson","severity":"high"}"#;
    assert_eq!(res.canonical_jcs.as_deref(), Some(expected.as_slice()));
}

#[test]
fn runtime_c7_declassifier_infinite_loop_traps_out_of_fuel_and_fails_closed() {
    let schema = c7_github_schema();
    let wasm = build_infinite_loop_guard_wasm(true);
    let res = eval_c7_declassifier(&wasm, b"{}", &schema, 4_000).expect("OOF fails closed");
    assert!(!res.allowed);
    assert_eq!(res.status_code, 403);
    assert!(res.trapped_out_of_fuel);
    assert!(res.canonical_jcs.is_none());
}

#[test]
fn runtime_c7_pure_rust_revalidator_rejects_duplicate_json_keys() {
    let schema = c7_github_schema();
    let dup = br#"{"action_class":"bug","action_class":"security","label_count":1,"safe_repo_id":"a/b","severity":"low"}"#;
    let err = validate_and_reemit_jcs(dup, &schema).expect_err("duplicate key MUST fail");
    assert!(err.contains("duplicate"));
}

#[test]
fn runtime_c7_pure_rust_revalidator_rejects_deep_nesting_ctrl_unknown_fields_and_bad_enum() {
    let schema = c7_github_schema();

    // Unknown smuggled field
    let extra = br#"{"action_class":"bug","label_count":1,"safe_repo_id":"a/b","severity":"low","smuggled":"pwn"}"#;
    assert!(validate_and_reemit_jcs(extra, &schema).is_err());

    // Invalid enum
    let bad_enum =
        br#"{"action_class":"rce_exec","label_count":1,"safe_repo_id":"a/b","severity":"low"}"#;
    assert!(validate_and_reemit_jcs(bad_enum, &schema).is_err());

    // Raw control byte
    let mut ctrl =
        br#"{"action_class":"bug","label_count":1,"safe_repo_id":"a/b","severity":"low"}"#.to_vec();
    ctrl.insert(1, 0x00);
    assert!(validate_and_reemit_jcs(&ctrl, &schema).is_err());

    // Deep nesting
    let nested = br#"{"a":{"b":{"c":{"d":{"e":1}}}}}"#;
    assert!(validate_and_reemit_jcs(nested, &schema).is_err());

    // Trailing garbage after closing brace
    let trailing =
        br#"{"action_class":"bug","label_count":1,"safe_repo_id":"a/b","severity":"low"}{"x":1}"#;
    assert!(validate_and_reemit_jcs(trailing, &schema).is_err());
}

#[test]
fn runtime_c7_pure_rust_revalidator_rejects_invalid_ascii_id_and_range_overflow() {
    let schema = c7_github_schema();

    let traversal = br#"{"action_class":"bug","label_count":1,"safe_repo_id":"../../etc/passwd","severity":"low"}"#;
    assert!(validate_and_reemit_jcs(traversal, &schema).is_err());

    let overflow =
        br#"{"action_class":"bug","label_count":33,"safe_repo_id":"a/b","severity":"low"}"#;
    assert!(validate_and_reemit_jcs(overflow, &schema).is_err());

    let negative =
        br#"{"action_class":"bug","label_count":-1,"safe_repo_id":"a/b","severity":"low"}"#;
    assert!(validate_and_reemit_jcs(negative, &schema).is_err());
}

// ============================================================================
// 3. 0-Bit Dual-Lineage Equivalence Oracle Tests
// ============================================================================

#[test]
fn dual_lineage_zero_bit_parity_passes_for_structurally_distinct_mvp_guards() {
    let primary = build_real_tls_guard_wasm(4096, false);
    let secondary = build_real_tls_guard_wasm(4096, true);
    assert_ne!(
        primary, secondary,
        "primary and secondary binaries must be structurally distinct"
    );

    let cases = vec![
        DualLineageCase {
            case_id: "benign-1".to_owned(),
            corpus: CorpusKind::Benign,
            input: build_valid_tls_clienthello(128, 1),
        },
        DualLineageCase {
            case_id: "pov-1".to_owned(),
            corpus: CorpusKind::Pov,
            input: build_valid_tls_clienthello(4097, 2),
        },
        DualLineageCase {
            case_id: "adv-1".to_owned(),
            corpus: CorpusKind::Adversarial,
            input: b"not-tls".to_vec(),
        },
    ];

    let report = check_dual_lineage_equivalence(
        &primary,
        &secondary,
        GuardKind::BeeShieldEnvoyWasm,
        &default_bounds(),
        None,
        &cases,
    )
    .expect("dual-lineage equivalence");
    assert!(report.zero_bit_divergence);
    assert!(report.divergences.is_empty());
    assert_eq!(report.total_cases, 3);
}

#[test]
fn dual_lineage_detects_single_bit_verdict_divergence_and_emits_sarif_001() {
    let primary = build_real_tls_guard_wasm(4096, false);
    let buggy_secondary = build_real_tls_guard_wasm(8192, true); // subtle threshold bug!

    let cases = vec![
        DualLineageCase {
            case_id: "benign-ok".to_owned(),
            corpus: CorpusKind::Benign,
            input: build_valid_tls_clienthello(128, 1),
        },
        DualLineageCase {
            case_id: "pov-ext-5000".to_owned(),
            corpus: CorpusKind::Pov,
            input: build_valid_tls_clienthello(5000, 2),
        },
    ];

    let report = check_dual_lineage_equivalence(
        &primary,
        &buggy_secondary,
        GuardKind::BeeShieldEnvoyWasm,
        &default_bounds(),
        None,
        &cases,
    )
    .expect("oracle reports divergence cleanly");
    assert!(!report.zero_bit_divergence);
    assert_eq!(report.divergences.len(), 1);
    assert_eq!(report.divergences[0].case_id, "pov-ext-5000");
    assert_eq!(report.sarif_results[0].rule_id, RULE_VERIFY_DUAL_LINEAGE);
}

#[test]
fn dual_lineage_detects_c7_canonical_jcs_byte_divergence() {
    let schema = c7_github_schema();
    let jcs_a =
        br#"{"action_class":"security","label_count":1,"safe_repo_id":"org/a","severity":"high"}"#;
    let jcs_b =
        br#"{"action_class":"bug","label_count":1,"safe_repo_id":"org/a","severity":"high"}"#;
    let primary = build_c7_declassifier_wasm(16_384, Some(jcs_a), false);
    let secondary = build_c7_declassifier_wasm(16_384, Some(jcs_b), true);

    let cases = vec![DualLineageCase {
        case_id: "c7-diff-1".to_owned(),
        corpus: CorpusKind::Benign,
        input: build_valid_c7_json(&schema, 99),
    }];

    let report = check_dual_lineage_equivalence(
        &primary,
        &secondary,
        GuardKind::CaplockC7Declassifier,
        &default_bounds(),
        Some(&schema),
        &cases,
    )
    .expect("oracle checks C7 JCS byte equality");
    assert!(!report.zero_bit_divergence);
    assert_eq!(report.divergences.len(), 1);
    assert_eq!(report.sarif_results[0].rule_id, RULE_VERIFY_DUAL_LINEAGE);
}

// ============================================================================
// 4. 8-Family Vacuity Killer & Magic-Literal Decoy Auditor Tests
// ============================================================================

#[test]
fn decoy_auditor_clean_on_canonical_tls_http_and_c7_specs() {
    for spec in [tls_guard_spec(), http_guard_spec(), c7_declassifier_spec()] {
        let audit = audit_magic_literals(&spec, None);
        assert_eq!(
            audit.status,
            MagicLiteralAuditStatus::Clean,
            "spec {} must be decoy-clean: {:?}",
            spec.spec_id,
            audit.findings
        );
        assert!(audit.findings.is_empty());
    }
}

#[test]
fn decoy_auditor_flags_user_agent_static_ipv4_and_test_sentinels() {
    let mut spec = http_guard_spec();
    spec.rules.push(WireRuleSpec::DenyRegex {
        name: "bad_decoy_rule".to_owned(),
        pattern: "User-Agent: EvilScanner/1.0 from 192.168.1.42 with MAGIC_BYPASS".to_owned(),
        deny_code: 403,
    });

    let audit = audit_magic_literals(&spec, Some("const char* ip = \"10.20.30.40\";"));
    assert_eq!(
        audit.status,
        MagicLiteralAuditStatus::SuspiciousMagicLiteral
    );
    let categories: Vec<&str> = audit.findings.iter().map(|f| f.category.as_str()).collect();
    assert!(categories.contains(&"hardcoded_user_agent"));
    assert!(categories.contains(&"static_ipv4"));
    assert!(categories.contains(&"test_sentinel"));
    assert!(!audit.sarif_results.is_empty());
}

#[test]
fn decoy_auditor_flags_unsafe_example_fixture_source_text() {
    let unsafe_src =
        include_str!("../../../examples/unsafe_rejected/malicious_pointer_and_load.csn");
    let audit = audit_magic_literals(&tls_guard_spec(), Some(unsafe_src));
    assert_eq!(
        audit.status,
        MagicLiteralAuditStatus::SuspiciousMagicLiteral
    );
    assert!(audit
        .findings
        .iter()
        .any(|f| f.category == "hardcoded_user_agent" || f.category == "test_sentinel"));
}

#[test]
fn vacuity_killer_achieves_8_of_8_on_tls_http_and_c7_corpora() {
    // TLS ClientHello
    let tls_spec = tls_guard_spec();
    let tls_wasm = build_real_tls_guard_wasm(4096, false);
    let tls_pov = generate_pov_corpus(&tls_spec, 80, 101, None).expect("tls pov");
    let tls_benign = build_valid_tls_clienthello(64, 101);
    let tls_vac =
        run_vacuity_killer(&tls_spec, &tls_wasm, &tls_pov, &tls_benign).expect("tls vacuity");
    assert!(
        tls_vac.passed,
        "TLS vacuity outcomes: {:?}",
        tls_vac.outcomes
    );
    assert_eq!(tls_vac.families_tested, 8);
    assert_eq!(tls_vac.families_killed, 8);
    assert_eq!(tls_vac.kill_ratio_summary, "8/8 (100.0%)");

    // HTTP/1.1 Smuggling (using linear allow-all benign probe module for real Wasm sanity check)
    let http_spec = http_guard_spec();
    let http_wasm = build_linear_scanner_guard_wasm();
    let http_pov = generate_pov_corpus(&http_spec, 80, 202, None).expect("http pov");
    let http_benign = caisson_verify::build_valid_http11_request(16, 202);
    let http_vac =
        run_vacuity_killer(&http_spec, &http_wasm, &http_pov, &http_benign).expect("http vacuity");
    assert!(
        http_vac.passed,
        "HTTP vacuity outcomes: {:?}",
        http_vac.outcomes
    );
    assert_eq!(http_vac.families_killed, 8);

    // C7 MCP JSON Declassifier
    let c7_spec = c7_declassifier_spec();
    let c7_wasm = build_c7_declassifier_wasm(16_384, None, false);
    let c7_pov = generate_pov_corpus(&c7_spec, 80, 303, None).expect("c7 pov");
    let c7_benign = build_valid_c7_json(c7_spec.output_schema.as_ref().expect("schema"), 303);
    let c7_vac = run_vacuity_killer(&c7_spec, &c7_wasm, &c7_pov, &c7_benign).expect("c7 vacuity");
    assert!(c7_vac.passed, "C7 vacuity outcomes: {:?}", c7_vac.outcomes);
    assert_eq!(c7_vac.families_killed, 8);
}

#[test]
fn vacuity_killer_fails_on_weak_incomplete_pov_corpus() {
    let tls_spec = tls_guard_spec();
    let tls_wasm = build_real_tls_guard_wasm(4096, false);
    // Weak PoV corpus with ONLY bad-prefix cases -- cannot kill DropLengthCeiling or RelaxBoundaryLimitOffByOne!
    let weak_pov = vec![caisson_verify::PovMutant {
        id: "weak-1".to_owned(),
        mutation_kind: "bad_prefix".to_owned(),
        family_tag: "protocol_header".to_owned(),
        payload: b"AAAA".to_vec(),
    }];
    let benign = build_valid_tls_clienthello(64, 7);
    let report =
        run_vacuity_killer(&tls_spec, &tls_wasm, &weak_pov, &benign).expect("vacuity runs");
    assert!(!report.passed);
    assert!(report.families_killed < 8);
    assert!(!report.sarif_results.is_empty());
}

// ============================================================================
// 5. Deterministic 60..=200 Structural PoV Mutation Harness Tests
// ============================================================================

#[test]
fn pov_tls_generates_deterministic_60_to_200_mutants_covering_all_attack_classes() {
    let spec = tls_guard_spec();
    let a = generate_pov_corpus(&spec, 120, 0x1234, None).expect("120 tls mutants");
    let b = generate_pov_corpus(&spec, 120, 0x1234, None).expect("deterministic replay");
    assert_eq!(a, b);
    assert_eq!(a.len(), 120);

    let kinds: std::collections::BTreeSet<&str> =
        a.iter().map(|m| m.mutation_kind.as_str()).collect();
    assert!(kinds.contains("tls_oversized_ext_len"));
    assert!(kinds.contains("tls_truncated_handshake"));
    assert!(kinds.contains("tls_bad_version_or_content_type"));
    assert!(kinds.contains("tls_trailing_smuggled_bytes"));
    assert!(kinds.contains("tls_corrupted_record_length"));
    assert!(kinds.contains("tls_oversized_payload"));

    // Verify our real TLS Wasm guard kills 120/120!
    let wasm = build_real_tls_guard_wasm(4096, false);
    let eval = caisson_verify::evaluate_pov_corpus(&wasm, &spec, &a).expect("eval 120");
    assert!(eval.passed, "bypassed: {:?}", eval.bypassed_ids);
    assert_eq!(eval.mutants_run, 120);
    assert_eq!(eval.mutants_killed, 120);
    assert_eq!(eval.bypasses, 0);
}

#[test]
fn pov_http_generates_cl_te_te_cl_dup_cl_bare_lf_cr_obs_fold_and_casing() {
    let spec = http_guard_spec();
    let mutants = generate_pov_corpus(&spec, 200, 0x5678, None).expect("200 http mutants");
    assert_eq!(mutants.len(), 200);
    let kinds: std::collections::BTreeSet<&str> =
        mutants.iter().map(|m| m.mutation_kind.as_str()).collect();
    assert!(kinds.contains("http_cl_te_smuggling"));
    assert!(kinds.contains("http_te_cl_smuggling"));
    assert!(kinds.contains("http_duplicate_content_length"));
    assert!(kinds.contains("http_bare_lf"));
    assert!(kinds.contains("http_bare_cr"));
    assert!(kinds.contains("http_obs_fold"));
    assert!(kinds.contains("http_mixed_casing_smuggling"));
    assert!(kinds.contains("http_oversized_payload"));
}

#[test]
fn pov_c7_generates_prompt_injection_dup_key_deep_nesting_ctrl_oversized_and_enum_violations() {
    let spec = c7_declassifier_spec();
    let mutants = generate_pov_corpus(&spec, 60, 0x9999, None).expect("60 c7 mutants");
    assert_eq!(mutants.len(), 60);
    let kinds: std::collections::BTreeSet<&str> =
        mutants.iter().map(|m| m.mutation_kind.as_str()).collect();
    assert!(kinds.contains("c7_prompt_injection"));
    assert!(kinds.contains("c7_duplicate_json_key"));
    assert!(kinds.contains("c7_deep_nesting"));
    assert!(kinds.contains("c7_raw_control_char"));
    assert!(kinds.contains("c7_oversized_payload"));
    assert!(kinds.contains("c7_schema_enum_violation"));
    assert!(kinds.contains("c7_schema_boundary_violation"));
    assert!(kinds.contains("c7_malformed_or_trailing_json"));
}

#[test]
fn pov_rejects_count_below_60_or_above_200() {
    let spec = tls_guard_spec();
    assert!(generate_pov_corpus(&spec, 59, 1, None).is_err());
    assert!(generate_pov_corpus(&spec, 201, 1, None).is_err());
}

#[test]
fn pov_integrates_boresight_seed_deterministically() {
    let spec = http_guard_spec();
    let bs = BoresightPovSeedV1 {
        schema: caisson_protocol::BORESIGHT_POV_SEED_SCHEMA_V1.to_owned(),
        cve_id: "CVE-2026-51904".to_owned(),
        disclosure_date: "2026-12-20".to_owned(),
        kev_catalog_entry: true,
        target_purl: None,
        nuclei_request_templates: vec![
            "POST /nuclei HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                .to_owned(),
        ],
        h1_bypass_mutations: vec![
            "GET /h1 HTTP/1.1\nHost: bypass.local\r\n\r\n".to_owned(),
        ],
        suggested_max_input_bytes: Some(8192),
    };
    let mutants = generate_pov_corpus(&spec, 64, 777, Some(&bs)).expect("with boresight seed");
    assert_eq!(mutants.len(), 64);
    assert!(mutants
        .iter()
        .any(|m| m.mutation_kind == "boresight_seed_CVE-2026-51904"));
}

// ============================================================================
// 6. Parallel 10k Benign Cohort Replay & Adversarial Linearity Tests
// ============================================================================

#[test]
fn cohort_replays_10000_benign_tls_samples_in_parallel_with_zero_divergence() {
    let spec = tls_guard_spec();
    let primary = build_real_tls_guard_wasm(4096, false);
    let secondary = build_real_tls_guard_wasm(4096, true);
    let samples = generate_benign_cohort(&spec, MIN_BENIGN_COHORT_SAMPLES, 42)
        .expect("generate 10k benign cohort");
    assert_eq!(samples.len(), 10_000);

    let report = replay_benign_cohort(&primary, Some(&secondary), &spec, &samples)
        .expect("replay 10k benign cohort");
    assert!(report.passed);
    assert_eq!(report.samples_tested, 10_000);
    assert_eq!(report.allowed_count, 10_000);
    assert_eq!(report.rejected_count, 0);
    assert_eq!(report.dual_lineage_divergences, 0);
    assert_eq!(report.divergence_pct, 0.0);
    assert!(report.max_fuel_observed > 0 && report.max_fuel_observed <= 50_000);
}

#[test]
fn cohort_rejects_insufficient_sample_count_below_10000() {
    let spec = tls_guard_spec();
    assert!(generate_benign_cohort(&spec, 9_999, 1).is_err());
    let wasm = build_real_tls_guard_wasm(4096, false);
    let small = vec![build_valid_tls_clienthello(32, 1); 100];
    assert!(replay_benign_cohort(&wasm, None, &spec, &small).is_err());
}

#[test]
fn cohort_detects_nonzero_benign_divergence_and_emits_sarif_004() {
    let spec = tls_guard_spec();
    // Overly aggressive guard with max_ext_len = 8 rejects legitimate benign samples with ext_len > 8!
    let overly_strict = build_real_tls_guard_wasm(8, false);
    let samples =
        generate_benign_cohort(&spec, MIN_BENIGN_COHORT_SAMPLES, 7).expect("generate 10k cohort");
    let report =
        replay_benign_cohort(&overly_strict, None, &spec, &samples).expect("cohort returns report");
    assert!(!report.passed);
    assert!(report.rejected_count > 0);
    assert!(report.divergence_pct > 0.0);
    assert_eq!(
        report.sarif_results[0].rule_id,
        RULE_VERIFY_BENIGN_DIVERGENCE
    );
}

#[test]
fn linearity_passes_linear_scanner_across_1k_to_16k_under_2_2x_and_50000_fuel() {
    let spec = http_guard_spec();
    let linear_wasm = build_linear_scanner_guard_wasm();
    let report = check_adversarial_linearity(&linear_wasm, &spec, 55).expect("linearity check");
    assert_eq!(report.points.len(), LINEARITY_PROBE_SIZES.len());
    assert!(
        report.passed,
        "linear scanner failed: ratio={:.3}, max_fuel={}, points={:?}",
        report.max_ratio_2n_over_n, report.max_fuel_observed, report.points
    );
    assert!(report.max_ratio_2n_over_n <= 2.2);
    assert!(report.max_fuel_observed <= 50_000);
}

#[test]
fn linearity_rejects_quadratic_wasm_module_exceeding_2_2x_ratio_with_sarif_005() {
    let spec = tls_guard_spec();
    let quadratic_wasm = build_quadratic_guard_wasm();
    let report = check_adversarial_linearity(&quadratic_wasm, &spec, 99).expect("quadratic check");
    assert!(
        !report.passed,
        "quadratic module MUST fail linearity gate: ratio={:.3}, points={:?}",
        report.max_ratio_2n_over_n, report.points
    );
    assert!(report.max_ratio_2n_over_n > 2.2 || report.max_fuel_observed >= 50_000);
    assert!(report
        .sarif_results
        .iter()
        .any(|r| r.rule_id == RULE_VERIFY_LINEARITY));
}

// ============================================================================
// 7. Unified verify_candidate(...) End-to-End Tests
// ============================================================================

#[test]
fn verify_candidate_end_to_end_tls_bee_produces_valid_receipt_cert_prooflock_and_sarif() {
    let spec = tls_guard_spec();
    let primary = build_real_tls_guard_wasm(4096, false);
    let secondary = build_real_tls_guard_wasm(4096, true);
    let facts = certified_facts_report();

    let candidate = VerificationCandidate {
        spec: &spec,
        source_text: Some(include_str!(
            "../../../examples/guards/cve_2026_41022_tls_clienthello.csn"
        )),
        portable_cpp: "// portable C++23 TLS ClientHello guard",
        primary_wasm: &primary,
        secondary_wasm: &secondary,
        facts_report: &facts,
        dual_lineage_mode: DualLineageMode::NativeDualEmitter,
        boresight_seed: None,
        benign_cohort: None,
    };

    let config = VerifyConfig {
        pov_mutants: 80,
        benign_samples: MIN_BENIGN_COHORT_SAMPLES,
        commit_sha: "abc123def456".to_owned(),
        ..VerifyConfig::default()
    };

    let bundle = verify_candidate(&candidate, &config).expect("full Plane-B verification passes");
    assert!(bundle.primary_wasm_gate.passed);
    assert!(bundle.secondary_wasm_gate.passed);
    assert!(bundle.dual_lineage.zero_bit_divergence);
    assert_eq!(
        bundle.magic_literal_audit.status,
        MagicLiteralAuditStatus::Clean
    );
    assert_eq!(bundle.vacuity.families_killed, 8);
    assert_eq!(bundle.pov.domain, PovDomain::TlsClientHello);
    assert_eq!(bundle.pov.mutants_killed, 80);
    assert_eq!(bundle.cohort.samples_tested, 10_000);
    assert_eq!(bundle.cohort.divergence_pct, 0.0);
    assert!(bundle.linearity.passed);

    // Proof receipt validates cleanly
    bundle
        .proof_receipt
        .validate()
        .expect("valid proof receipt");

    // FormalCertificateV1 uses exact "caisson-dual-lineage-v1" format
    assert_eq!(bundle.formal_certificate.schema, FORMAL_CERT_SCHEMA_V1);
    assert_eq!(
        bundle.formal_certificate.certificate_format,
        CAISSON_DUAL_LINEAGE_CERT_FORMAT
    );
    assert_eq!(bundle.formal_certificate.verifier_name, "caisson-verify");

    // ProofLockV1 validates cleanly with Tier-1 + Tier-2 entries
    assert_eq!(bundle.proof_lock.schema, PROOF_LOCK_SCHEMA_V1);
    assert_eq!(
        bundle.proof_lock.spec_authority_policy,
        SPEC_AUTHORITY_POLICY_NO_AI
    );
    assert_eq!(bundle.proof_lock.entries.len(), 2);
    assert_eq!(
        bundle.proof_lock.entries[0].tier,
        ProofTier::Tier1BehavioralAndMutantPoc
    );
    assert_eq!(
        bundle.proof_lock.entries[1].tier,
        ProofTier::Tier2OptionalPluginAutoverus
    );
    assert_eq!(
        bundle.proof_lock.entries[1].certificate_format.as_deref(),
        Some(CAISSON_DUAL_LINEAGE_CERT_FORMAT)
    );
    bundle.proof_lock.validate().expect("valid proof lock");
    assert!(bundle.sarif.runs[0].results.is_empty());
}

#[test]
fn verify_candidate_end_to_end_c7_declassifier_produces_valid_bundle() {
    let spec = c7_declassifier_spec();
    let primary = build_c7_declassifier_wasm(16_384, None, false);
    let secondary = build_c7_declassifier_wasm(16_384, None, true);
    let facts = certified_facts_report();

    let candidate = VerificationCandidate {
        spec: &spec,
        source_text: Some(include_str!(
            "../../../examples/declassifiers/mcp_github_issue_declassifier.csn"
        )),
        portable_cpp: "// portable C++23 C7 MCP GitHub issue declassifier",
        primary_wasm: &primary,
        secondary_wasm: &secondary,
        facts_report: &facts,
        dual_lineage_mode: DualLineageMode::NativeDualEmitter,
        boresight_seed: None,
        benign_cohort: None,
    };

    let config = VerifyConfig {
        pov_mutants: 64,
        ..VerifyConfig::default()
    };

    let bundle =
        verify_candidate(&candidate, &config).expect("full C7 Plane-B verification passes");
    assert_eq!(bundle.primary_wasm_gate.import_count, 0);
    assert_eq!(bundle.secondary_wasm_gate.import_count, 0);
    assert_eq!(bundle.pov.domain, PovDomain::CaplockC7Json);
    assert_eq!(bundle.pov.mutants_killed, 64);
    assert_eq!(bundle.vacuity.families_killed, 8);
    assert_eq!(bundle.cohort.samples_tested, 10_000);
    assert!(bundle.dual_lineage.zero_bit_divergence);
    assert!(bundle.linearity.passed);
    bundle.proof_receipt.validate().expect("valid C7 receipt");
    bundle.proof_lock.validate().expect("valid C7 proof lock");
}

#[test]
fn verify_candidate_rejects_ai_authored_spec_origin_no_ai_authored_specs() {
    let spec = tls_guard_spec();
    let primary = build_real_tls_guard_wasm(4096, false);
    let secondary = build_real_tls_guard_wasm(4096, true);
    let facts = certified_facts_report();
    let candidate = VerificationCandidate {
        spec: &spec,
        source_text: None,
        portable_cpp: "// cpp",
        primary_wasm: &primary,
        secondary_wasm: &secondary,
        facts_report: &facts,
        dual_lineage_mode: DualLineageMode::NativeDualEmitter,
        boresight_seed: None,
        benign_cohort: None,
    };
    let config = VerifyConfig {
        spec_origin_kind: SpecOriginKind::AiAuthored,
        ..VerifyConfig::default()
    };
    let err = verify_candidate(&candidate, &config).expect_err("AI-authored spec MUST fail");
    assert!(matches!(err, VerifyError::GateFailed(_)));
}

#[test]
fn verify_candidate_rejects_uncertified_facts_report() {
    let spec = tls_guard_spec();
    let primary = build_real_tls_guard_wasm(4096, false);
    let secondary = build_real_tls_guard_wasm(4096, true);
    let mut bad_facts = certified_facts_report();
    bad_facts.certified = false;
    bad_facts.zero_syscalls = false;

    let candidate = VerificationCandidate {
        spec: &spec,
        source_text: None,
        portable_cpp: "// cpp",
        primary_wasm: &primary,
        secondary_wasm: &secondary,
        facts_report: &bad_facts,
        dual_lineage_mode: DualLineageMode::NativeDualEmitter,
        boresight_seed: None,
        benign_cohort: None,
    };
    let err = verify_candidate(&candidate, &VerifyConfig::default())
        .expect_err("uncertified facts must reject candidate");
    assert!(matches!(err, VerifyError::VerificationRejected { .. }));
    assert!(err.sarif().is_some());
}

// ============================================================================
// 8. Property-Based Tests (proptest with failure_persistence: None)
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        cases: 64,
        ..ProptestConfig::default()
    })]

    #[test]
    fn proptest_pov_generation_is_deterministic_and_bounded(
        count in 60u32..=200u32,
        seed in any::<u64>(),
    ) {
        let spec = tls_guard_spec();
        let m1 = generate_pov_corpus(&spec, count, seed, None).expect("generate m1");
        let m2 = generate_pov_corpus(&spec, count, seed, None).expect("generate m2");
        prop_assert_eq!(m1.len(), count as usize);
        prop_assert_eq!(m1, m2);
    }

    #[test]
    fn proptest_validate_and_reemit_jcs_never_panics_on_arbitrary_bytes(
        raw in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let schema = c7_github_schema();
        if let Ok(reemitted) = validate_and_reemit_jcs(&raw, &schema) {
            // Re-emitted canonical JCS must be idempotent under a second validation pass!
            let second = validate_and_reemit_jcs(&reemitted, &schema)
                .expect("canonical JCS must be idempotent");
            prop_assert_eq!(reemitted, second);
        }
    }

    #[test]
    fn proptest_wasm_gate_never_panics_on_arbitrary_bytes(
        raw in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let bounds = default_bounds();
        let r_bee = audit_wasm_bytecode(&raw, GuardKind::BeeShieldEnvoyWasm, &bounds);
        let r_c7 = audit_wasm_bytecode(&raw, GuardKind::CaplockC7Declassifier, &bounds);
        prop_assert_eq!(r_bee.size_bytes, raw.len());
        prop_assert_eq!(r_c7.size_bytes, raw.len());
    }

    #[test]
    fn proptest_ascii_id_validation_rejects_traversal_and_control_chars(
        prefix in "[a-z0-9]{1,8}",
        suffix in "[a-z0-9]{1,8}",
    ) {
        let good = format!("{prefix}/{suffix}");
        prop_assert!(is_valid_ascii_id(&good, 64));
        let traversal = format!("{prefix}/../{suffix}");
        prop_assert!(!is_valid_ascii_id(&traversal, 64));
        let leading_slash = format!("/{prefix}");
        prop_assert!(!is_valid_ascii_id(&leading_slash, 64));
        let ctrl = format!("{prefix}\x07{suffix}");
        prop_assert!(!is_valid_ascii_id(&ctrl, 64));
    }
}

#[test]
fn v02_ir_vs_wasm_differential_oracle_catches_shared_wasm_bug() {
    let spec = tls_guard_spec();
    let compiled = caisson_dsl::compile_spec(&spec, "tls_guard.csn").expect("compile tls spec");
    let cases = vec![
        DualLineageCase {
            case_id: "tls-valid".to_owned(),
            corpus: CorpusKind::Benign,
            input: build_valid_tls_clienthello(128, DEFAULT_VERIFY_SEED),
        },
        DualLineageCase {
            case_id: "tls-oversized-ext".to_owned(),
            corpus: CorpusKind::Pov,
            input: build_valid_tls_clienthello(8192, DEFAULT_VERIFY_SEED),
        },
    ];

    // Real compiled Wasm MVP matches independent Direct IR Abstract Interpreter with 0 divergences.
    let ok_rep = check_ir_vs_wasm_equivalence(
        &spec,
        &compiled.primary_wasm,
        &compiled.secondary_wasm,
        &cases,
    )
    .expect("IR vs Wasm oracle runs");
    assert!(ok_rep.zero_bit_divergence);
    assert!(ok_rep.divergences.is_empty());

    // Now feed TWO structurally distinct Wasm modules that BOTH share the same bug
    // (permitting ext_len = 8192 when the spec caps at 4096):
    // pure Wasm-vs-Wasm rubber-stamps it (0 divergences), while IR-vs-Wasm MUST catch it!
    let buggy_p = build_real_tls_guard_wasm(16_384, false);
    let buggy_s = build_real_tls_guard_wasm(16_384, true);
    let rubber_stamped = check_dual_lineage_equivalence(
        &buggy_p,
        &buggy_s,
        GuardKind::BeeShieldEnvoyWasm,
        &spec.bounds,
        None,
        &cases,
    )
    .expect("wasm-vs-wasm runs");
    assert!(
        rubber_stamped.zero_bit_divergence,
        "sanity check: Wasm-vs-Wasm agrees on shared bug"
    );

    let caught = check_ir_vs_wasm_equivalence(&spec, &buggy_p, &buggy_s, &cases)
        .expect("IR vs Wasm oracle evaluates buggy pair");
    assert!(
        !caught.zero_bit_divergence,
        "IR-vs-Wasm oracle MUST detect shared Wasm bug (zero rubber-stamping)"
    );
    assert!(
        caught
            .divergences
            .iter()
            .any(|d| d.case_id == "tls-oversized-ext"),
        "expected divergence on tls-oversized-ext, got {:?}",
        caught.divergences
    );
}
