//! Implementation of `caisson bench [--iterations N] [--json]` -- deterministic foundry
//! microbenchmarks emitting `caisson.bench.report/v1`.

use std::hint::black_box;
use std::time::Instant;

use anyhow::{bail, Context as _, Result};
use caisson_dsl::compile_source;
use caisson_protocol::{certify_facts_report, GuardKind, MAX_LINEARITY_RATIO};
use caisson_verify::{
    build_valid_tls_clienthello, check_adversarial_linearity, verify_wasm_bytecode,
    CompiledDeclassifier, CompiledGuard, DEFAULT_VERIFY_SEED,
};
use owo_colors::OwoColorize as _;
use serde::Serialize;

use crate::templates::{
    load_reference_fixture, DEMO_DECLASSIFIER_SPEC, DEMO_HTTP_SPEC, DEMO_TLS_SPEC,
};

/// Latency and throughput distribution for a single benchmarked workload.
#[derive(Debug, Serialize)]
pub struct LatencyMetrics {
    /// Workload identifier.
    pub workload: &'static str,
    /// Measured iteration count.
    pub iterations: u32,
    /// Median latency in microseconds.
    pub p50_us: f64,
    /// 95th-percentile latency in microseconds.
    pub p95_us: f64,
    /// Mean latency in microseconds.
    pub mean_us: f64,
    /// Sustained throughput in operations per second (`1e6 / mean_us`).
    pub ops_per_sec: f64,
}

/// Adversarial linearity scaling measurement (`1 KiB..=16 KiB`) for a compiled transducer.
#[derive(Debug, Serialize)]
pub struct LinearityBenchEntry {
    /// Spec identifier.
    pub spec_id: String,
    /// Compiled primary Wasm MVP artifact size in bytes.
    pub wasm_bytes: usize,
    /// Worst-case doubling ratio `max Fuel(2N)/Fuel(N)` (`<= 2.2x`).
    pub max_ratio_2n_over_n: f64,
    /// Peak observed Wasm instruction fuel at max scaling size (`<= 50,000`).
    pub max_fuel_observed: u64,
    /// True iff ratio `<= 2.2x` and fuel `<= 50,000`.
    pub passed: bool,
}

/// Structured JSON report emitted by `caisson bench --json` (`caisson.bench.report/v1`).
#[derive(Debug, Serialize)]
pub struct BenchReport {
    /// Canonical schema identifier (`"caisson.bench.report/v1"`).
    pub schema: &'static str,
    /// Binary version.
    pub version: &'static str,
    /// Target operating system & CPU architecture.
    pub platform: String,
    /// Build optimization profile (`"release"` or `"debug"`).
    pub build_profile: &'static str,
    /// Measured iteration count per latency workload.
    pub iterations: u32,
    /// Benchmark status (`"passed"`).
    pub status: &'static str,
    /// LangSec `.csn` compile + safe-dialect + `--facts` + dual Wasm MVP emit latency.
    pub compile_tls_guard: LatencyMetrics,
    /// Static `wasmparser` pure-MVP & import allowlist gate latency.
    pub wasmparser_gate: LatencyMetrics,
    /// Stateless fuel-metered `wasmi` `.bee` guard execution (`CVE-2026-41022`).
    pub wasmi_bee_guard_exec: LatencyMetrics,
    /// Fuel consumed per benign TLS ClientHello guard execution.
    pub wasmi_bee_guard_fuel: u64,
    /// Stateless fuel-metered `wasmi` C7 declassifier parse-and-re-emit JCS execution.
    pub wasmi_c7_declassifier_exec: LatencyMetrics,
    /// Fuel consumed per benign C7 MCP GitHub issue declassifier execution.
    pub wasmi_c7_declassifier_fuel: u64,
    /// Adversarial `1..=16 KiB` linearity measurements across all 3 reference fixtures.
    pub linearity: Vec<LinearityBenchEntry>,
    /// Maximum doubling ratio across all 3 reference fixtures (`<= 2.2x`).
    pub worst_linearity_ratio: f64,
    /// Hard architectural linearity ceiling (`2.2`).
    pub linearity_limit: f64,
}

fn summarize_samples(workload: &'static str, mut samples_ns: Vec<u128>) -> LatencyMetrics {
    samples_ns.sort_unstable();
    let n = samples_ns.len();
    let p50_idx = (n / 2).min(n.saturating_sub(1));
    let p95_idx = ((n.saturating_mul(95)) / 100).min(n.saturating_sub(1));
    let sum_ns: u128 = samples_ns.iter().copied().sum();
    let mean_us = (sum_ns as f64) / (n.max(1) as f64) / 1_000.0;
    let p50_us = (samples_ns.get(p50_idx).copied().unwrap_or(0) as f64) / 1_000.0;
    let p95_us = (samples_ns.get(p95_idx).copied().unwrap_or(0) as f64) / 1_000.0;
    let ops_per_sec = if mean_us > 0.0 {
        1_000_000.0 / mean_us
    } else {
        0.0
    };

    LatencyMetrics {
        workload,
        iterations: u32::try_from(n).unwrap_or(u32::MAX),
        p50_us,
        p95_us,
        mean_us,
        ops_per_sec,
    }
}

fn measure_loop<F>(workload: &'static str, iterations: u32, mut f: F) -> Result<LatencyMetrics>
where
    F: FnMut() -> Result<()>,
{
    let warmup = (iterations / 5).clamp(2, 10);
    for _ in 0..warmup {
        f()?;
    }
    let mut samples_ns = Vec::with_capacity(iterations as usize);
    for _ in 0..iterations {
        let t0 = Instant::now();
        f()?;
        samples_ns.push(t0.elapsed().as_nanos());
    }
    Ok(summarize_samples(workload, samples_ns))
}

/// Runs `caisson bench`.
pub fn run(iterations: u32, json: bool) -> Result<()> {
    if iterations == 0 {
        bail!("`--iterations` must be >= 1");
    }

    let tls_src = load_reference_fixture(
        "examples/guards/cve_2026_41022_tls_clienthello.csn",
        DEMO_TLS_SPEC,
    );
    let http_src = load_reference_fixture(
        "examples/guards/cve_2026_51904_http_smuggling.csn",
        DEMO_HTTP_SPEC,
    );
    let c7_src = load_reference_fixture(
        "examples/declassifiers/mcp_github_issue_declassifier.csn",
        DEMO_DECLASSIFIER_SPEC,
    );

    // 1. Compile latency (safe-dialect + parse + IR + C++23 + dual Wasm MVP + --facts)
    let compile_tls_guard = measure_loop("compile_tls_guard", iterations, || {
        let compiled = compile_source(
            black_box(&tls_src),
            "examples/guards/cve_2026_41022_tls_clienthello.csn",
        )?;
        let facts = certify_facts_report(&compiled.facts_report, None);
        black_box(facts.certified);
        black_box(compiled.primary_wasm.len());
        Ok(())
    })?;

    // Compile all 3 fixtures once for runtime/gate/linearity measurements.
    let tls_compiled = compile_source(
        &tls_src,
        "examples/guards/cve_2026_41022_tls_clienthello.csn",
    )
    .context("bench failed compiling TLS fixture")?;
    let http_compiled = compile_source(
        &http_src,
        "examples/guards/cve_2026_51904_http_smuggling.csn",
    )
    .context("bench failed compiling HTTP fixture")?;
    let c7_compiled = compile_source(
        &c7_src,
        "examples/declassifiers/mcp_github_issue_declassifier.csn",
    )
    .context("bench failed compiling C7 fixture")?;
    let c7_schema = c7_compiled
        .spec
        .output_schema
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("C7 bench fixture missing output_schema"))?;

    // 2. Static wasmparser pure-MVP & import allowlist gate latency
    let wasmparser_gate = measure_loop("wasmparser_gate", iterations, || {
        let report = verify_wasm_bytecode(
            black_box(&tls_compiled.primary_wasm),
            GuardKind::BeeShieldEnvoyWasm,
            &tls_compiled.spec.bounds,
        )?;
        black_box(report.instruction_count);
        Ok(())
    })?;

    // 3. Stateless fuel-metered `wasmi` `.bee` guard execution throughput
    let compiled_guard = CompiledGuard::new(&tls_compiled.primary_wasm, &tls_compiled.spec.bounds)?;
    let valid_hello = build_valid_tls_clienthello(256, DEFAULT_VERIFY_SEED);
    let mut bee_guard_fuel = 0u64;
    let wasmi_bee_guard_exec = measure_loop("wasmi_bee_guard_exec", iterations, || {
        let eval =
            compiled_guard.eval(black_box(&valid_hello), tls_compiled.spec.bounds.max_fuel)?;
        if !eval.allowed {
            bail!("bench TLS guard unexpectedly rejected valid ClientHello");
        }
        bee_guard_fuel = eval.fuel_consumed;
        black_box(eval.fuel_consumed);
        Ok(())
    })?;

    // 4. Stateless fuel-metered `wasmi` C7 declassifier parse-and-re-emit JCS throughput
    let compiled_c7 =
        CompiledDeclassifier::new(&c7_compiled.primary_wasm, &c7_compiled.spec.bounds)?;
    let benign_mcp =
        br#"{"safe_repo_id":"xonoxitron/caisson","label_count":4,"severity":"high","action_class":"security"}"#;
    let mut c7_fuel = 0u64;
    let wasmi_c7_declassifier_exec =
        measure_loop("wasmi_c7_declassifier_exec", iterations, || {
            let eval = compiled_c7.eval(
                black_box(benign_mcp),
                c7_schema,
                c7_compiled.spec.bounds.max_fuel,
            )?;
            if !eval.allowed || eval.canonical_jcs.is_none() {
                bail!("bench C7 declassifier unexpectedly rejected benign JSON");
            }
            c7_fuel = eval.fuel_consumed;
            black_box(eval.fuel_consumed);
            Ok(())
        })?;

    // 5. Adversarial 1..=16 KiB scaling linearity across all 3 reference fixtures
    let mut linearity = Vec::with_capacity(3);
    let mut worst_ratio = 0.0_f64;
    for compiled in [&tls_compiled, &http_compiled, &c7_compiled] {
        let lin = check_adversarial_linearity(
            &compiled.primary_wasm,
            &compiled.spec,
            DEFAULT_VERIFY_SEED,
        )?;
        if !lin.passed {
            bail!(
                "linearity check failed on `{}` (ratio={:.3}x, fuel={}, points={:?})",
                compiled.spec.spec_id,
                lin.max_ratio_2n_over_n,
                lin.max_fuel_observed,
                lin.points
            );
        }
        if lin.max_ratio_2n_over_n > worst_ratio {
            worst_ratio = lin.max_ratio_2n_over_n;
        }
        linearity.push(LinearityBenchEntry {
            spec_id: compiled.spec.spec_id.clone(),
            wasm_bytes: compiled.primary_wasm.len(),
            max_ratio_2n_over_n: lin.max_ratio_2n_over_n,
            max_fuel_observed: lin.max_fuel_observed,
            passed: lin.passed,
        });
    }

    let report = BenchReport {
        schema: "caisson.bench.report/v1",
        version: env!("CARGO_PKG_VERSION"),
        platform: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        build_profile: if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        iterations,
        status: "passed",
        compile_tls_guard,
        wasmparser_gate,
        wasmi_bee_guard_exec,
        wasmi_bee_guard_fuel: bee_guard_fuel,
        wasmi_c7_declassifier_exec,
        wasmi_c7_declassifier_fuel: c7_fuel,
        linearity,
        worst_linearity_ratio: worst_ratio,
        linearity_limit: MAX_LINEARITY_RATIO,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} CAISSON v{} Benchmarks ({}, {}, {} iterations)",
            "[BENCH]".cyan().bold(),
            report.version.bold(),
            report.platform,
            report.build_profile,
            report.iterations
        );
        for m in [
            &report.compile_tls_guard,
            &report.wasmparser_gate,
            &report.wasmi_bee_guard_exec,
            &report.wasmi_c7_declassifier_exec,
        ] {
            println!(
                "  {:<28} p50={:>8.2} us  p95={:>8.2} us  ({:>10.0} ops/s)",
                m.workload.bold(),
                m.p50_us,
                m.p95_us,
                m.ops_per_sec
            );
        }
        println!(
            "  Per-request fuel:            .bee TLS={} fuel | C7 JCS={} fuel (limit 50,000)",
            report.wasmi_bee_guard_fuel, report.wasmi_c7_declassifier_fuel
        );
        for l in &report.linearity {
            println!(
                "  Linearity {:<34} {:>5}B Wasm | {:.3}x (<= 2.2x) | peak {} fuel",
                l.spec_id, l.wasm_bytes, l.max_ratio_2n_over_n, l.max_fuel_observed
            );
        }
    }

    Ok(())
}
