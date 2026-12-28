//! Stateless, fuel-metered, deterministic pure-Rust `wasmi` execution runtime.
//!
//! Enforces CAISSON's Plane-B runtime invariants:
//! - Deterministic `wasmi::Engine` (`consume_fuel(true)`, `CompilationMode::Eager`,
//!   `allow_start_fn(false)`, pure Wasm MVP feature profile, bounded recursion depth).
//! - Fresh `wasmi::Store` per request (stateless copy-on-write isolation with strict `<= 1 MiB`
//!   `StoreLimits` memory cap and `trap_on_grow_failure(true)`).
//! - Hard per-request instruction fuel ceiling (`<= 50_000`): `OutOfFuel` or ANY Wasm trap
//!   unconditionally fails **CLOSED** to `DENY`.
//! - `CAPLOCK` C7 declassifiers execute with **0 host imports**, and every output byte emitted by
//!   `caisson_transduce` is strictly re-parsed (rejecting duplicate keys, depth overflow, control
//!   characters, extra fields, and invalid domains) and re-emitted as canonical RFC 8785 JCS in
//!   pure Rust so zero raw untrusted bytes are ever forwarded.

use std::collections::BTreeMap;
use std::fmt;

use caisson_protocol::{
    canonicalize_jcs, DeclassifierSchemaSpec, GuardKind, ResourceBounds, MAX_FNPTR_TABLE_SIZE,
    MAX_REQUEST_FUEL, MAX_WASM_MEMORY_BYTES, MAX_WASM_MEMORY_PAGES,
};
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use wasmi::{
    CompilationMode, Config, Engine, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, TrapCode,
};

use crate::wasm_gate::{verify_wasm_bytecode, WasmGateReport};
use crate::VerifyError;

/// Canonical export name for `BULKHEAD` `EnvoyWasm` `.bee` frame inspection.
pub const BEE_GUARD_EXPORT: &str = "caisson_inspect_frame";

/// Canonical export name for `CAPLOCK` C7 zero-import declassifier transduction.
pub const C7_TRANSDUCE_EXPORT: &str = "caisson_transduce";

/// Canonical export name for `CAPLOCK` C7 ABI version marker.
pub const C7_ABI_VERSION_EXPORT: &str = "caisson_abi_v1";

/// Result of executing a `BULKHEAD` `EnvoyWasm` `.bee` guard on a single untrusted frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardEvalResult {
    /// True iff the frame passed all guard rules (`0` return code and no traps).
    pub allowed: bool,
    /// `0` on ALLOW; HTTP fail-closed deny status code (e.g., `400` or `403`) on DENY.
    pub status_code: u16,
    /// Deterministic Wasm instruction fuel consumed during this invocation.
    pub fuel_consumed: u64,
    /// True iff execution trapped due to exhausting its per-request fuel budget (fails CLOSED).
    pub trapped_out_of_fuel: bool,
    /// Optional trap or host-rejection diagnostic reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trap_reason: Option<String>,
}

/// Result of executing a `CAPLOCK` C7 zero-import declassifier on a single untrusted input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclassEvalResult {
    /// True iff Wasm transduction succeeded AND pure-Rust schema + RFC 8785 JCS re-validation passed.
    pub allowed: bool,
    /// `0` on ALLOW; HTTP/RPC fail-closed deny status code (e.g., `400`, `403`, `422`) on DENY.
    pub status_code: u16,
    /// Canonical RFC 8785 JCS output bytes re-emitted in pure Rust (strictly `None` on DENY).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonical_jcs: Option<Vec<u8>>,
    /// Deterministic Wasm instruction fuel consumed during this invocation.
    pub fuel_consumed: u64,
    /// True iff execution trapped due to exhausting its per-request fuel budget (fails CLOSED).
    pub trapped_out_of_fuel: bool,
    /// Optional fail-closed rejection reason (trap, OOF, negative return, or schema violation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reject_reason: Option<String>,
}

/// Host state owned by each per-request fresh `wasmi::Store`.
struct RequestHostState {
    limits: StoreLimits,
}

/// Pre-validated, eagerly compiled `BeeShieldEnvoyWasm` guard ready for stateless parallel replay.
///
/// Each call to [`CompiledGuard::eval`] allocates a brand-new `wasmi::Store` and fresh linear
/// memory instance so zero mutable state can persist between requests.
pub struct CompiledGuard {
    engine: Engine,
    module: Module,
    gate_report: WasmGateReport,
    max_memory_bytes: usize,
}

/// Pre-validated, eagerly compiled zero-import `CaplockC7Declassifier` ready for stateless parallel replay.
///
/// Each call to [`CompiledDeclassifier::eval`] allocates a brand-new `wasmi::Store` with zero host
/// imports and re-validates output bytes strictly in pure Rust against [`DeclassifierSchemaSpec`].
pub struct CompiledDeclassifier {
    engine: Engine,
    module: Module,
    gate_report: WasmGateReport,
    max_memory_bytes: usize,
    max_output_bytes: usize,
}

fn build_strict_engine() -> Engine {
    let mut config = Config::default();
    config
        .consume_fuel(true)
        .compilation_mode(CompilationMode::Eager)
        .allow_start_fn(false)
        .set_max_recursion_depth(64)
        .wasm_mutable_global(false)
        .wasm_sign_extension(false)
        .wasm_saturating_float_to_int(false)
        .wasm_multi_value(false)
        .wasm_multi_memory(false)
        .wasm_bulk_memory(false)
        .wasm_reference_types(false)
        .wasm_tail_call(false)
        .wasm_extended_const(false)
        .wasm_custom_page_sizes(false)
        .wasm_wide_arithmetic(false);
    Engine::new(&config)
}

fn effective_memory_limit_bytes(bounds: &ResourceBounds) -> usize {
    let pages = if bounds.max_memory_pages == 0 {
        MAX_WASM_MEMORY_PAGES
    } else {
        bounds.max_memory_pages.min(MAX_WASM_MEMORY_PAGES)
    };
    let bytes = pages.saturating_mul(65_536).min(MAX_WASM_MEMORY_BYTES);
    bytes as usize
}

fn validate_fuel_budget(max_fuel: u64) -> Result<u64, VerifyError> {
    if max_fuel == 0 || max_fuel > MAX_REQUEST_FUEL {
        return Err(VerifyError::Runtime(format!(
            "max_fuel={max_fuel} must be in 1..={MAX_REQUEST_FUEL}"
        )));
    }
    Ok(max_fuel)
}

fn make_request_store(
    engine: &Engine,
    max_memory_bytes: usize,
    max_fuel: u64,
) -> Result<Store<RequestHostState>, VerifyError> {
    let limits = StoreLimitsBuilder::new()
        .memory_size(max_memory_bytes)
        .memories(1)
        .instances(1)
        .tables(1)
        .table_elements(MAX_FNPTR_TABLE_SIZE as usize)
        .trap_on_grow_failure(true)
        .build();
    let mut store = Store::new(engine, RequestHostState { limits });
    store.limiter(|state| &mut state.limits);
    store
        .set_fuel(max_fuel)
        .map_err(|e| VerifyError::Runtime(format!("failed to set store fuel: {e}")))?;
    Ok(store)
}

fn register_envoy_proxy_stubs(linker: &mut Linker<RequestHostState>) -> Result<(), VerifyError> {
    linker
        .func_wrap(
            "env",
            "proxy_get_buffer_bytes",
            |_ty: i32, _start: i32, _len: i32, _ret_ptr: i32, _ret_size: i32| -> i32 { 0 },
        )
        .map_err(|e| VerifyError::Runtime(format!("linker registration failed: {e}")))?;
    linker
        .func_wrap(
            "env",
            "proxy_get_header_map_value",
            |_ty: i32, _k_ptr: i32, _k_len: i32, _v_ptr: i32, _v_len: i32| -> i32 { 0 },
        )
        .map_err(|e| VerifyError::Runtime(format!("linker registration failed: {e}")))?;
    linker
        .func_wrap(
            "env",
            "proxy_send_local_response",
            |_status: i32,
             _det_ptr: i32,
             _det_len: i32,
             _body_ptr: i32,
             _body_len: i32,
             _hdr_ptr: i32,
             _hdr_len: i32,
             _grpc: i32|
             -> i32 { 0 },
        )
        .map_err(|e| VerifyError::Runtime(format!("linker registration failed: {e}")))?;
    linker
        .func_wrap("env", "proxy_continue_stream", |_ty: i32| -> i32 { 0 })
        .map_err(|e| VerifyError::Runtime(format!("linker registration failed: {e}")))?;
    linker
        .func_wrap(
            "env",
            "proxy_log",
            |_level: i32, _msg_ptr: i32, _msg_len: i32| -> i32 { 0 },
        )
        .map_err(|e| VerifyError::Runtime(format!("linker registration failed: {e}")))?;
    Ok(())
}

fn align_up_16(val: usize) -> usize {
    (val.saturating_add(15)) & !15usize
}

/// Computes a non-overlapping linear memory region `[start..end)` that avoids colliding with
/// active Wasm data segments (supporting both `caisson-dsl`'s high-address `.data` layout at
/// `>= 0xC000` and `Clang-WASI`'s low-address `.rodata` layout at `0x0400..`).
fn select_scratch_window(gate: &WasmGateReport, mem_size: usize) -> (usize, usize) {
    match gate.min_data_segment_start {
        None => (0, mem_size),
        Some(min_start) if (min_start as usize) >= 0xC000 => {
            // Active data segments live at >= 48 KiB (caisson-dsl layout): Page 0 low window is free.
            (0, (min_start as usize).min(mem_size))
        }
        Some(_) => {
            // Active data segments live in low memory (e.g., Clang-WASI): place scratch after them.
            let start = align_up_16((gate.max_data_segment_end as usize).max(1024));
            (start.min(mem_size), mem_size)
        }
    }
}

fn is_out_of_fuel_error(err: &wasmi::Error) -> bool {
    matches!(err.as_trap_code(), Some(TrapCode::OutOfFuel))
        || matches!(
            err.kind(),
            wasmi::errors::ErrorKind::Fuel(wasmi::errors::FuelError::OutOfFuel { .. })
                | wasmi::errors::ErrorKind::Memory(wasmi::errors::MemoryError::OutOfFuel { .. })
                | wasmi::errors::ErrorKind::Table(wasmi::errors::TableError::OutOfFuel { .. })
        )
}

fn normalize_deny_status(raw: i32, default_code: u16) -> u16 {
    let abs = raw.unsigned_abs();
    if (100..=599).contains(&abs) {
        u16::try_from(abs).unwrap_or(default_code)
    } else {
        default_code
    }
}

impl CompiledGuard {
    /// Statically gates `wasm` via [`verify_wasm_bytecode`] and eagerly compiles it into a
    /// reusable stateless `wasmi` engine/module pair.
    pub fn new(wasm: &[u8], bounds: &ResourceBounds) -> Result<Self, VerifyError> {
        let gate_report = verify_wasm_bytecode(wasm, GuardKind::BeeShieldEnvoyWasm, bounds)?;
        let engine = build_strict_engine();
        let module = Module::new(&engine, wasm)
            .map_err(|e| VerifyError::InvalidWasm(format!("wasmi module compile failed: {e}")))?;
        Ok(Self {
            engine,
            module,
            gate_report,
            max_memory_bytes: effective_memory_limit_bytes(bounds),
        })
    }

    /// Returns the static `wasmparser` audit report for this compiled guard.
    #[must_use]
    pub fn gate_report(&self) -> &WasmGateReport {
        &self.gate_report
    }

    /// Executes `caisson_inspect_frame(ptr, len) -> i32` on a fresh stateless `Store`.
    ///
    /// Any trap (including `TrapCode::OutOfFuel`) or memory-bound failure fails **CLOSED**
    /// (`allowed == false`).
    pub fn eval(&self, input: &[u8], max_fuel: u64) -> Result<GuardEvalResult, VerifyError> {
        let fuel_budget = validate_fuel_budget(max_fuel)?;
        let mut store = make_request_store(&self.engine, self.max_memory_bytes, fuel_budget)?;
        let mut linker = Linker::new(&self.engine);
        register_envoy_proxy_stubs(&mut linker)?;

        let instance = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| VerifyError::Runtime(format!("guard instantiation failed: {e}")))?;

        let memory: Memory = instance.get_memory(&store, "memory").ok_or_else(|| {
            VerifyError::Runtime("guard module missing `memory` export".to_owned())
        })?;
        let inspect_fn = instance
            .get_typed_func::<(i32, i32), i32>(&store, BEE_GUARD_EXPORT)
            .map_err(|e| {
                VerifyError::Runtime(format!(
                    "guard module missing `{BEE_GUARD_EXPORT}(i32, i32) -> i32`: {e}"
                ))
            })?;

        let mem_size = memory.data_size(&store);
        let (win_start, win_end) = select_scratch_window(&self.gate_report, mem_size);
        let preferred_ptr = if win_start == 0 && win_end >= 1024usize.saturating_add(input.len()) {
            1024usize
        } else {
            win_start
        };

        let in_end = preferred_ptr.saturating_add(input.len());
        if in_end > win_end
            || i32::try_from(preferred_ptr).is_err()
            || i32::try_from(input.len()).is_err()
        {
            return Ok(GuardEvalResult {
                allowed: false,
                status_code: 400,
                fuel_consumed: 0,
                trapped_out_of_fuel: false,
                trap_reason: Some(format!(
                    "input length {} exceeds available linear memory window ({}..{})",
                    input.len(),
                    preferred_ptr,
                    win_end
                )),
            });
        }

        if let Err(err) = memory.write(&mut store, preferred_ptr, input) {
            return Ok(GuardEvalResult {
                allowed: false,
                status_code: 400,
                fuel_consumed: 0,
                trapped_out_of_fuel: false,
                trap_reason: Some(format!("linear memory write failed: {err}")),
            });
        }

        // Reset fuel cleanly right before executing the untrusted guard function.
        store
            .set_fuel(fuel_budget)
            .map_err(|e| VerifyError::Runtime(format!("failed resetting fuel: {e}")))?;

        let ptr_i32 = i32::try_from(preferred_ptr).unwrap_or(0);
        let len_i32 = i32::try_from(input.len()).unwrap_or(0);

        match inspect_fn.call(&mut store, (ptr_i32, len_i32)) {
            Ok(verdict) => {
                let remaining = store.get_fuel().unwrap_or(0);
                let fuel_consumed = fuel_budget.saturating_sub(remaining);
                if verdict == 0 {
                    Ok(GuardEvalResult {
                        allowed: true,
                        status_code: 0,
                        fuel_consumed,
                        trapped_out_of_fuel: false,
                        trap_reason: None,
                    })
                } else {
                    Ok(GuardEvalResult {
                        allowed: false,
                        status_code: normalize_deny_status(verdict, 403),
                        fuel_consumed,
                        trapped_out_of_fuel: false,
                        trap_reason: None,
                    })
                }
            }
            Err(err) => {
                let is_oof = is_out_of_fuel_error(&err);
                let fuel_consumed = if is_oof {
                    fuel_budget
                } else {
                    fuel_budget.saturating_sub(store.get_fuel().unwrap_or(0))
                };
                Ok(GuardEvalResult {
                    allowed: false,
                    status_code: 403,
                    fuel_consumed,
                    trapped_out_of_fuel: is_oof,
                    trap_reason: Some(if is_oof {
                        "OutOfFuel trap: fail-closed DENY".to_owned()
                    } else {
                        format!("Wasm trap (fail-closed DENY): {err}")
                    }),
                })
            }
        }
    }
}

impl CompiledDeclassifier {
    /// Statically gates `wasm` via [`verify_wasm_bytecode`] (requiring **0 imports**) and eagerly
    /// compiles it into a reusable stateless `wasmi` engine/module pair.
    pub fn new(wasm: &[u8], bounds: &ResourceBounds) -> Result<Self, VerifyError> {
        let gate_report = verify_wasm_bytecode(wasm, GuardKind::CaplockC7Declassifier, bounds)?;
        let engine = build_strict_engine();
        let module = Module::new(&engine, wasm)
            .map_err(|e| VerifyError::InvalidWasm(format!("wasmi module compile failed: {e}")))?;
        let max_output_bytes = if bounds.max_output_bytes == 0 {
            4_096usize
        } else {
            bounds.max_output_bytes as usize
        };
        Ok(Self {
            engine,
            module,
            gate_report,
            max_memory_bytes: effective_memory_limit_bytes(bounds),
            max_output_bytes,
        })
    }

    /// Returns the static `wasmparser` audit report for this compiled declassifier.
    #[must_use]
    pub fn gate_report(&self) -> &WasmGateReport {
        &self.gate_report
    }

    /// Executes `caisson_transduce(in_ptr, in_len, out_ptr, out_cap) -> i32` on a fresh stateless
    /// zero-import `Store`, then strictly re-validates and re-emits canonical RFC 8785 JCS in pure
    /// Rust against `schema` (zero raw input bytes forwarded; fails CLOSED on trap/OOF/violation).
    pub fn eval(
        &self,
        input: &[u8],
        schema: &DeclassifierSchemaSpec,
        max_fuel: u64,
    ) -> Result<DeclassEvalResult, VerifyError> {
        let fuel_budget = validate_fuel_budget(max_fuel)?;
        let mut store = make_request_store(&self.engine, self.max_memory_bytes, fuel_budget)?;
        // ZERO host imports registered for C7 declassifiers!
        let linker = Linker::new(&self.engine);

        let instance = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| VerifyError::Runtime(format!("declassifier instantiation failed: {e}")))?;

        if let Ok(abi_fn) = instance.get_typed_func::<(), i32>(&store, C7_ABI_VERSION_EXPORT) {
            match abi_fn.call(&mut store, ()) {
                Ok(1) => {}
                Ok(other) => {
                    return Ok(DeclassEvalResult {
                        allowed: false,
                        status_code: 400,
                        canonical_jcs: None,
                        fuel_consumed: fuel_budget.saturating_sub(store.get_fuel().unwrap_or(0)),
                        trapped_out_of_fuel: false,
                        reject_reason: Some(format!(
                            "unexpected `{C7_ABI_VERSION_EXPORT}` return value {other} (expected 1)"
                        )),
                    });
                }
                Err(err) => {
                    let is_oof = is_out_of_fuel_error(&err);
                    return Ok(DeclassEvalResult {
                        allowed: false,
                        status_code: 403,
                        canonical_jcs: None,
                        fuel_consumed: if is_oof {
                            fuel_budget
                        } else {
                            fuel_budget.saturating_sub(store.get_fuel().unwrap_or(0))
                        },
                        trapped_out_of_fuel: is_oof,
                        reject_reason: Some(format!("`{C7_ABI_VERSION_EXPORT}` trapped: {err}")),
                    });
                }
            }
        }

        let memory: Memory = instance.get_memory(&store, "memory").ok_or_else(|| {
            VerifyError::Runtime("declassifier module missing `memory` export".to_owned())
        })?;
        let transduce_fn = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, C7_TRANSDUCE_EXPORT)
            .map_err(|e| {
                VerifyError::Runtime(format!(
                    "declassifier module missing `{C7_TRANSDUCE_EXPORT}(i32, i32, i32, i32) -> i32`: {e}"
                ))
            })?;

        let mem_size = memory.data_size(&store);
        let (win_start, win_end) = select_scratch_window(&self.gate_report, mem_size);

        let in_ptr = if win_start == 0
            && win_end
                >= 1024usize
                    .saturating_add(input.len())
                    .saturating_add(self.max_output_bytes)
        {
            1024usize
        } else {
            win_start
        };
        let min_out_ptr = align_up_16(in_ptr.saturating_add(input.len()).saturating_add(16));
        let out_ptr = if min_out_ptr <= 32_768
            && 32_768usize.saturating_add(self.max_output_bytes) <= win_end
        {
            32_768usize
        } else {
            min_out_ptr
        };
        let avail_out = win_end.saturating_sub(out_ptr);
        let out_cap = self.max_output_bytes.min(avail_out);

        if out_cap == 0
            || in_ptr.saturating_add(input.len()) > out_ptr
            || out_ptr.saturating_add(out_cap) > win_end
            || i32::try_from(in_ptr).is_err()
            || i32::try_from(input.len()).is_err()
            || i32::try_from(out_ptr).is_err()
            || i32::try_from(out_cap).is_err()
        {
            return Ok(DeclassEvalResult {
                allowed: false,
                status_code: 400,
                canonical_jcs: None,
                fuel_consumed: 0,
                trapped_out_of_fuel: false,
                reject_reason: Some(format!(
                    "input ({}B) + output cap ({}B) exceed linear memory window ({}..{})",
                    input.len(),
                    self.max_output_bytes,
                    win_start,
                    win_end
                )),
            });
        }

        if let Err(err) = memory.write(&mut store, in_ptr, input) {
            return Ok(DeclassEvalResult {
                allowed: false,
                status_code: 400,
                canonical_jcs: None,
                fuel_consumed: 0,
                trapped_out_of_fuel: false,
                reject_reason: Some(format!("linear memory input write failed: {err}")),
            });
        }

        // Reset fuel cleanly right before executing `caisson_transduce`.
        store
            .set_fuel(fuel_budget)
            .map_err(|e| VerifyError::Runtime(format!("failed resetting fuel: {e}")))?;

        let args = (
            i32::try_from(in_ptr).unwrap_or(0),
            i32::try_from(input.len()).unwrap_or(0),
            i32::try_from(out_ptr).unwrap_or(0),
            i32::try_from(out_cap).unwrap_or(0),
        );

        match transduce_fn.call(&mut store, args) {
            Ok(ret) => {
                let remaining = store.get_fuel().unwrap_or(0);
                let fuel_consumed = fuel_budget.saturating_sub(remaining);
                if ret < 0 {
                    return Ok(DeclassEvalResult {
                        allowed: false,
                        status_code: normalize_deny_status(ret, 422),
                        canonical_jcs: None,
                        fuel_consumed,
                        trapped_out_of_fuel: false,
                        reject_reason: Some(format!("caisson_transduce denied input (code {ret})")),
                    });
                }
                let out_len = usize::try_from(ret).unwrap_or(usize::MAX);
                if out_len == 0 || out_len > out_cap {
                    return Ok(DeclassEvalResult {
                        allowed: false,
                        status_code: 422,
                        canonical_jcs: None,
                        fuel_consumed,
                        trapped_out_of_fuel: false,
                        reject_reason: Some(format!(
                            "caisson_transduce returned invalid output length {out_len} (cap={out_cap})"
                        )),
                    });
                }
                let mut raw_out = vec![0u8; out_len];
                if let Err(err) = memory.read(&store, out_ptr, &mut raw_out) {
                    return Ok(DeclassEvalResult {
                        allowed: false,
                        status_code: 422,
                        canonical_jcs: None,
                        fuel_consumed,
                        trapped_out_of_fuel: false,
                        reject_reason: Some(format!("linear memory output read failed: {err}")),
                    });
                }

                // Pure-Rust strict parse-and-re-emit against finite schema + RFC 8785 JCS!
                match validate_and_reemit_jcs(&raw_out, schema) {
                    Ok(canonical) if canonical.len() <= self.max_output_bytes => {
                        Ok(DeclassEvalResult {
                            allowed: true,
                            status_code: 0,
                            canonical_jcs: Some(canonical),
                            fuel_consumed,
                            trapped_out_of_fuel: false,
                            reject_reason: None,
                        })
                    }
                    Ok(canonical) => Ok(DeclassEvalResult {
                        allowed: false,
                        status_code: 422,
                        canonical_jcs: None,
                        fuel_consumed,
                        trapped_out_of_fuel: false,
                        reject_reason: Some(format!(
                            "re-emitted canonical JCS size {} exceeds max_output_bytes {}",
                            canonical.len(),
                            self.max_output_bytes
                        )),
                    }),
                    Err(reason) => Ok(DeclassEvalResult {
                        allowed: false,
                        status_code: 422,
                        canonical_jcs: None,
                        fuel_consumed,
                        trapped_out_of_fuel: false,
                        reject_reason: Some(format!(
                            "pure-Rust JCS schema re-validation rejected output: {reason}"
                        )),
                    }),
                }
            }
            Err(err) => {
                let is_oof = is_out_of_fuel_error(&err);
                let fuel_consumed = if is_oof {
                    fuel_budget
                } else {
                    fuel_budget.saturating_sub(store.get_fuel().unwrap_or(0))
                };
                Ok(DeclassEvalResult {
                    allowed: false,
                    status_code: 403,
                    canonical_jcs: None,
                    fuel_consumed,
                    trapped_out_of_fuel: is_oof,
                    reject_reason: Some(if is_oof {
                        "OutOfFuel trap: fail-closed DENY".to_owned()
                    } else {
                        format!("Wasm trap (fail-closed DENY): {err}")
                    }),
                })
            }
        }
    }
}

/// Evaluates a `BULKHEAD` `EnvoyWasm` `.bee` guard Wasm module on `input` with a fresh stateless
/// `wasmi::Store` and hard instruction fuel ceiling (`<= 50_000`).
///
/// Any `OutOfFuel` trap or runtime fault fails **CLOSED** (`allowed == false`).
pub fn eval_bee_guard(
    wasm: &[u8],
    input: &[u8],
    max_fuel: u64,
) -> Result<GuardEvalResult, VerifyError> {
    let bounds = ResourceBounds {
        max_fuel: max_fuel.min(MAX_REQUEST_FUEL),
        ..ResourceBounds::default()
    };
    let compiled = CompiledGuard::new(wasm, &bounds)?;
    compiled.eval(input, max_fuel)
}

/// Evaluates a `CAPLOCK` C7 zero-import Wasm declassifier on `input` with a fresh stateless
/// `wasmi::Store` and hard fuel ceiling (`<= 50_000`), then strictly re-validates and re-emits
/// canonical RFC 8785 JCS in pure Rust against `schema`.
///
/// Fails **CLOSED** on `OutOfFuel`, Wasm trap, negative return code, or any schema violation.
pub fn eval_c7_declassifier(
    wasm: &[u8],
    input: &[u8],
    schema: &DeclassifierSchemaSpec,
    max_fuel: u64,
) -> Result<DeclassEvalResult, VerifyError> {
    let bounds = ResourceBounds {
        max_fuel: max_fuel.min(MAX_REQUEST_FUEL),
        ..ResourceBounds::default()
    };
    let compiled = CompiledDeclassifier::new(wasm, &bounds)?;
    compiled.eval(input, schema, max_fuel)
}

/// Strict JSON value AST parsed with duplicate-key and nesting-depth enforcement.
#[derive(Debug, Clone)]
enum StrictJsonVal {
    Null,
    Bool(bool),
    U64(u64),
    NegativeInt,
    Float,
    String(String),
    Array,
    Object(BTreeMap<String, StrictJsonVal>),
}

#[derive(Clone, Copy)]
struct StrictJsonSeed {
    depth: usize,
    max_depth: usize,
    reject_duplicate_keys: bool,
}

impl<'de> DeserializeSeed<'de> for StrictJsonSeed {
    type Value = StrictJsonVal;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictJsonSeed {
    type Value = StrictJsonVal;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a strict RFC 8259 JSON value without duplicate keys or deep nesting")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(StrictJsonVal::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        if let Ok(u) = u64::try_from(v) {
            Ok(StrictJsonVal::U64(u))
        } else {
            Ok(StrictJsonVal::NegativeInt)
        }
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(StrictJsonVal::U64(v))
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
        Ok(StrictJsonVal::Float)
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if v.chars().any(char::is_control) {
            return Err(E::custom(
                "ASCII/Unicode control character forbidden in string",
            ));
        }
        Ok(StrictJsonVal::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if v.chars().any(char::is_control) {
            return Err(E::custom(
                "ASCII/Unicode control character forbidden in string",
            ));
        }
        Ok(StrictJsonVal::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(StrictJsonVal::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(StrictJsonVal::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth >= self.max_depth {
            return Err(serde::de::Error::custom(format!(
                "JSON nesting depth exceeds maximum {}",
                self.max_depth
            )));
        }
        let child_seed = StrictJsonSeed {
            depth: self.depth + 1,
            ..self
        };
        while let Some(_elem) = seq.next_element_seed(child_seed)? {}
        Ok(StrictJsonVal::Array)
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth >= self.max_depth {
            return Err(serde::de::Error::custom(format!(
                "JSON nesting depth exceeds maximum {}",
                self.max_depth
            )));
        }
        let child_seed = StrictJsonSeed {
            depth: self.depth + 1,
            ..self
        };
        let mut out = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if key.chars().any(char::is_control) {
                return Err(serde::de::Error::custom(
                    "control character forbidden in JSON object key",
                ));
            }
            if self.reject_duplicate_keys && out.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON key `{key}` is forbidden"
                )));
            }
            let val = map.next_value_seed(child_seed)?;
            out.insert(key, val);
        }
        Ok(StrictJsonVal::Object(out))
    }
}

/// Validates whether `s` is a safe bounded ASCII identifier (`[A-Za-z0-9_./-]`, no `..`, no
/// leading `/`, length in `1..=max_len`).
#[must_use]
pub fn is_valid_ascii_id(s: &str, max_len: usize) -> bool {
    if s.is_empty() || s.len() > max_len || s.starts_with('/') || s.contains("..") {
        return false;
    }
    s.bytes().all(|b| {
        matches!(
            b,
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'/'
        )
    })
}

/// Pure-Rust parse-and-re-emit RFC 8785 JCS validator for `CAPLOCK` C7 declassifier outputs.
///
/// Enforces:
/// - Valid UTF-8 with zero raw ASCII control characters
/// - Strict RFC 8259 JSON with zero trailing bytes, zero duplicate keys, and bounded nesting depth
/// - Top-level JSON object containing **EXACTLY** the declared fields in `schema.fields`
/// - Every value reconstructed cleanly from pinned schema constants or validated primitive domains
///   (`enum`, `u64_range`, `bool`, `ascii_id`) -- zero raw slices forwarded
/// - Deterministic RFC 8785 JCS serialization via `caisson_protocol::canonicalize_jcs`.
pub fn validate_and_reemit_jcs(
    raw_bytes: &[u8],
    schema: &DeclassifierSchemaSpec,
) -> Result<Vec<u8>, String> {
    if raw_bytes.is_empty() {
        return Err("empty declassifier output".to_owned());
    }
    if schema.fields.is_empty() {
        return Err("declassifier schema declares zero output fields".to_owned());
    }
    if raw_bytes
        .iter()
        .any(|&b| b == 0x7f || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')))
    {
        return Err("raw ASCII control byte forbidden in JSON output".to_owned());
    }
    let text = std::str::from_utf8(raw_bytes).map_err(|e| format!("invalid UTF-8 output: {e}"))?;

    let max_depth = usize::from(schema.max_depth.clamp(1, 16));
    let mut de = serde_json::Deserializer::from_str(text);
    let seed = StrictJsonSeed {
        depth: 0,
        max_depth,
        reject_duplicate_keys: true,
    };
    let parsed = seed
        .deserialize(&mut de)
        .map_err(|e| format!("strict JSON parse failed: {e}"))?;
    de.end()
        .map_err(|e| format!("trailing bytes after JSON value: {e}"))?;

    let StrictJsonVal::Object(obj) = parsed else {
        return Err("declassifier output must be a top-level JSON object".to_owned());
    };

    // Forbid ANY undeclared / smuggled output fields.
    for key in obj.keys() {
        if !schema.fields.contains_key(key) {
            return Err(format!(
                "undeclared output field `{key}` forbidden by schema"
            ));
        }
    }

    // Reconstruct every declared field strictly from pinned schema domains.
    let mut rebuilt = BTreeMap::<String, serde_json::Value>::new();
    for (field_name, field_spec) in &schema.fields {
        let Some(raw_val) = obj.get(field_name) else {
            return Err(format!("missing required output field `{field_name}`"));
        };

        let clean_val = match field_spec.value_kind.as_str() {
            "enum" => {
                let StrictJsonVal::String(s) = raw_val else {
                    return Err(format!("field `{field_name}` must be a JSON string enum"));
                };
                let Some(pinned) = field_spec.allowed_values.iter().find(|v| v.as_str() == s)
                else {
                    return Err(format!(
                        "field `{field_name}` value `{s}` not in allowed enum domain"
                    ));
                };
                // Re-emit from pinned schema constant -- zero raw untrusted bytes forwarded.
                serde_json::Value::String(pinned.clone())
            }
            "u64_range" => {
                let StrictJsonVal::U64(n) = *raw_val else {
                    return Err(format!(
                        "field `{field_name}` must be an unsigned integer in range"
                    ));
                };
                let min_v = field_spec.min_u64.unwrap_or(0);
                let max_v = field_spec.max_u64.unwrap_or(u64::MAX);
                if n < min_v || n > max_v {
                    return Err(format!(
                        "field `{field_name}` value {n} outside [{min_v}, {max_v}]"
                    ));
                }
                serde_json::Value::from(n)
            }
            "bool" => {
                let StrictJsonVal::Bool(b) = *raw_val else {
                    return Err(format!("field `{field_name}` must be a JSON boolean"));
                };
                serde_json::Value::Bool(b)
            }
            "ascii_id" => {
                let StrictJsonVal::String(s) = raw_val else {
                    return Err(format!("field `{field_name}` must be an ASCII ID string"));
                };
                let max_len = usize::try_from(field_spec.max_len.unwrap_or(64)).unwrap_or(64);
                if !is_valid_ascii_id(s, max_len) {
                    return Err(format!(
                        "field `{field_name}` failed strict ascii_id validation (max_len={max_len})"
                    ));
                }
                // Reconstruct freshly allocated ASCII string byte-by-byte.
                let rebuilt_id: String = s.chars().collect();
                serde_json::Value::String(rebuilt_id)
            }
            other => {
                return Err(format!(
                    "unsupported schema value_kind `{other}` on field `{field_name}`"
                ));
            }
        };

        rebuilt.insert(field_name.clone(), clean_val);
    }

    let jcs = canonicalize_jcs(&rebuilt).map_err(|e| format!("RFC 8785 JCS error: {e}"))?;
    Ok(jcs.into_bytes())
}
