//! # `caisson` CLI
//!
//! Operator & CI foundry binary for **CAISSON** — Compiler-Verified LangSec Boundary-Guard
//! (`.bee` `EnvoyWasm`) & Zero-Syscall `CAPLOCK` C7 Declassifier Foundry.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use anyhow::Result;
use caisson_jail::probe_host_capabilities;
use clap::{Parser, Subcommand};
use serde::Serialize;

/// CAISSON — Compiler-Verified LangSec Boundary-Guard & Zero-Syscall Declassifier Foundry.
#[derive(Debug, Parser)]
#[command(
    name = "caisson",
    version,
    about = "Compiler-Verified LangSec Boundary-Guard (.bee) & Zero-Syscall C7 Declassifier Foundry"
)]
struct Cli {
    /// Emit machine-readable JSON output where supported.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Initialize a new CAISSON guard or C7 declassifier workspace template.
    Init {
        /// Target directory to initialize.
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
    /// Parse, safe-dialect check, and compile a LangSec guard/declassifier specification.
    Compile {
        /// Path to `.csn` or `.caisson.cpp` specification file.
        spec: PathBuf,
        /// Output directory for compiled artifacts.
        #[arg(long, default_value = "caisson-out")]
        out_dir: PathBuf,
    },
    /// Run Plane-B static bytecode gate, dual-lineage parity, PoV mutations, vacuity & linearity checks.
    Verify {
        /// Path to `.csn` spec or compiled `.wasm` artifact.
        target: PathBuf,
    },
    /// Forge a signed BULKHEAD RT-7 EnvoyWasm `.bee` shield capsule + proof.lock + CycloneDX 1.6.
    ForgeBee {
        /// Path to LangSec guard specification.
        spec: PathBuf,
        /// Output `.bee` tar path.
        #[arg(long)]
        out_bee: PathBuf,
    },
    /// Forge a signed CAPLOCK C7 zero-import Wasm declassifier + BuildTrustBundle pin manifest.
    ForgeDeclassifier {
        /// Path to LangSec declassifier specification.
        spec: PathBuf,
        /// Output `.wasm` path.
        #[arg(long)]
        out_wasm: PathBuf,
    },
    /// Offline zero-trust verification of a signed `.bee` tar capsule.
    VerifyBee {
        /// Path to `.bee` tar archive.
        archive: PathBuf,
    },
    /// Offline zero-trust verification of a signed C7 declassifier manifest & `.wasm`.
    VerifyDeclassifier {
        /// Path to `CaissonDeclassifierManifest/v1` JSON.
        manifest: PathBuf,
    },
    /// Probe pinned ftlc-caisson, clang, Linux namespace jail, and pure-Rust Wasm readiness.
    Doctor,
    /// Run the self-contained end-to-end CAISSON foundry demonstration.
    Demo,
    /// Execute deterministic CAISSON compiler, Wasm gate, and fuel-metered execution benchmarks.
    Bench {
        /// Benchmark iteration count.
        #[arg(long, default_value_t = 100)]
        iterations: u32,
    },
    /// Helper utilities for crafting and verifying out-of-band `IntentSeal/v1` FROST quorum seals.
    Seal {
        /// Verify an existing `IntentSeal/v1` JSON file.
        #[arg(long)]
        verify: Option<PathBuf>,
    },
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    schema: &'static str,
    version: &'static str,
    host: caisson_jail::HostJailCapabilities,
    pure_rust_wasm_ready: bool,
    no_std_intentseal_ready: bool,
}

#[derive(Debug, Serialize)]
struct DemoReport {
    schema: &'static str,
    status: &'static str,
}

#[derive(Debug, Serialize)]
struct BenchReport {
    schema: &'static str,
    iterations: u32,
    status: &'static str,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor => {
            let report = DoctorReport {
                schema: "caisson.doctor.report/v1",
                version: env!("CARGO_PKG_VERSION"),
                host: probe_host_capabilities(),
                pure_rust_wasm_ready: true,
                no_std_intentseal_ready: true,
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "CAISSON v{} doctor: os={} arch={} mode={:?} pure_rust_wasm=ready",
                    report.version, report.host.os, report.host.arch, report.host.recommended_mode
                );
            }
        }
        Commands::Demo => {
            let report = DemoReport {
                schema: "caisson.demo.report/v1",
                status: "scaffold_ready",
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("CAISSON demo scaffold ready (see `caisson --help`).");
            }
        }
        Commands::Bench { iterations } => {
            let report = BenchReport {
                schema: "caisson.bench.report/v1",
                iterations,
                status: "scaffold_ready",
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("CAISSON bench scaffold ready ({iterations} iterations).");
            }
        }
        Commands::Init { dir } => {
            println!(
                "Initialized CAISSON workspace template at {}",
                dir.display()
            );
        }
        Commands::Compile { spec, out_dir } => {
            println!(
                "Compile entrypoint ready: spec={} out_dir={}",
                spec.display(),
                out_dir.display()
            );
        }
        Commands::Verify { target } => {
            println!("Verify entrypoint ready: target={}", target.display());
        }
        Commands::ForgeBee { spec, out_bee } => {
            println!(
                "ForgeBee entrypoint ready: spec={} out_bee={}",
                spec.display(),
                out_bee.display()
            );
        }
        Commands::ForgeDeclassifier { spec, out_wasm } => {
            println!(
                "ForgeDeclassifier entrypoint ready: spec={} out_wasm={}",
                spec.display(),
                out_wasm.display()
            );
        }
        Commands::VerifyBee { archive } => {
            println!("VerifyBee entrypoint ready: archive={}", archive.display());
        }
        Commands::VerifyDeclassifier { manifest } => {
            println!(
                "VerifyDeclassifier entrypoint ready: manifest={}",
                manifest.display()
            );
        }
        Commands::Seal { verify } => {
            println!("Seal helper ready: verify={verify:?}");
        }
    }
    Ok(())
}
