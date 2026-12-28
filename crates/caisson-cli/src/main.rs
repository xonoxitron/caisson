//! # `caisson` CLI
//!
//! Unified operator and CI foundry binary for **CAISSON** -- Compiler-Verified LangSec
//! Boundary-Guard (`.bee` `EnvoyWasm`) & Zero-Syscall `CAPLOCK` C7 Declassifier Foundry.

#![forbid(unsafe_code)]

mod cmd_bench;
mod cmd_compile;
mod cmd_demo;
mod cmd_doctor;
mod cmd_forge;
mod cmd_init;
mod cmd_mcp;
mod cmd_seal;
mod cmd_test;
mod cmd_verify;
mod html_report;
mod io;
mod templates;

use std::fmt;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use caisson_jail::JailMode;
use caisson_protocol::GuardKind;
use caisson_verify::DEFAULT_VERIFY_SEED;
use clap::{Parser, Subcommand, ValueEnum};
use owo_colors::OwoColorize as _;

use crate::cmd_compile::CompileLineage;
use crate::cmd_test::ExpectedVerdict;

/// Sentinel error indicating the command already printed its structured JSON or human rejection
/// diagnostic and should exit non-zero without printing a duplicate error banner.
#[derive(Debug)]
pub(crate) struct SilentExitError(pub(crate) String);

impl fmt::Display for SilentExitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SilentExitError {}

/// CLI flag selector for Plane-A compiler jail execution mode.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum JailModeArg {
    /// Execute live SHA-256-pinned `ftlc-caisson` inside Linux unprivileged namespaces (fail-closed).
    Live,
    /// Deterministic cross-OS native/mock sandbox mode (Linux & macOS).
    #[value(alias = "native")]
    Mock,
}

impl From<JailModeArg> for JailMode {
    fn from(value: JailModeArg) -> Self {
        match value {
            JailModeArg::Live => Self::Live,
            JailModeArg::Mock => Self::Mock,
        }
    }
}

/// CLI flag selector for `caisson compile --lineage`.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum LineageArg {
    /// Pure-Rust Wasm MVP compiler + independent IR abstract interpreter.
    Native,
    /// External SHA-256-pinned `ftlc-caisson` inside Linux unprivileged namespaces (fail-closed).
    Ftlc,
    /// External `clang++ --target=wasm32` independent C++23 lineage (fail-closed if absent).
    Clang,
}

impl From<LineageArg> for CompileLineage {
    fn from(value: LineageArg) -> Self {
        match value {
            LineageArg::Native => Self::Native,
            LineageArg::Ftlc => Self::Ftlc,
            LineageArg::Clang => Self::Clang,
        }
    }
}

/// CLI flag selector for standalone `.wasm` guard kind verification.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum WasmKindArg {
    /// `BULKHEAD` RT-7 `EnvoyWasm` `.bee` boundary guard.
    Bee,
    /// `CAPLOCK` C7 zero-import Wasm declassifier.
    C7,
}

impl From<WasmKindArg> for GuardKind {
    fn from(value: WasmKindArg) -> Self {
        match value {
            WasmKindArg::Bee => Self::BeeShieldEnvoyWasm,
            WasmKindArg::C7 => Self::CaplockC7Declassifier,
        }
    }
}

/// CLI flag selector for `caisson test --expect`.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum ExpectVerdictArg {
    /// Require the payload to be allowed (`status == 0`).
    Allow,
    /// Require the payload to be denied (`status != 0`).
    Deny,
}

impl From<ExpectVerdictArg> for ExpectedVerdict {
    fn from(value: ExpectVerdictArg) -> Self {
        match value {
            ExpectVerdictArg::Allow => Self::Allow,
            ExpectVerdictArg::Deny => Self::Deny,
        }
    }
}

/// CAISSON -- Compiler-Verified LangSec Boundary-Guard (.bee) & Zero-Syscall C7 Declassifier Foundry.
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
    /// Initialize a starter CAISSON guard + C7 declassifier workspace or built-in protocol shield template.
    Init {
        /// Target directory to initialize.
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// Optional built-in protocol shield template (`http1-guard`, `jsonrpc-mcp`, `mcu-httpd`, `mqtt`, `dns`, `tls-sni`, `modbus`, `c7-declassifier`).
        #[arg(long, alias = "preset")]
        template: Option<String>,
        /// Overwrite existing regular template files (leaf symlinks remain strictly forbidden).
        #[arg(long)]
        force: bool,
    },
    /// Parse, safe-dialect check, --facts certify, and compile a LangSec guard/declassifier spec.
    Compile {
        /// Path to `.csn` or `.caisson.cpp` specification file.
        spec: PathBuf,
        /// Output directory for `.wasm`, `.cpp`, `facts.json`, `guard.sbm.json`, and `check.sarif`.
        #[arg(long, default_value = "caisson-out")]
        out_dir: PathBuf,
        /// Plane-A sandbox mode (`mock`/`native` or `live`).
        #[arg(long, value_enum, default_value_t = JailModeArg::Mock)]
        jail_mode: JailModeArg,
        /// Compiler lineage (`native`, `ftlc`, or `clang`). External lineages fail closed when absent.
        #[arg(long, value_enum, default_value_t = LineageArg::Native)]
        lineage: LineageArg,
        /// Optional path to `plugins/ftlc.pin.toml` manifest.
        #[arg(long)]
        pin: Option<PathBuf>,
    },
    /// Run Plane-B static bytecode gate, IR-vs-Wasm 0-bit parity, 8/8 vacuity, PoV, 10k benign & linearity checks.
    Verify {
        /// Path to `.csn`/`.caisson.cpp` spec or compiled `.wasm` artifact.
        target: PathBuf,
        /// Number of deterministic structural PoV mutants (`60..=200`).
        #[arg(long, default_value_t = 120)]
        mutants: u32,
        /// Number of authenticated benign cohort samples (`>= 10,000`).
        #[arg(long, default_value_t = 10_000)]
        cohort: u32,
        /// Optional `BoresightPovSeedV1` (`xonoxitron.caisson.pov-seed.v1`) JSON file.
        #[arg(long)]
        boresight_seed: Option<PathBuf>,
        /// Optional output path for OASIS SARIF 2.1.0 report.
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Optional output path for standalone zero-JS Dark/Light HTML+SVG verification report.
        #[arg(long, alias = "html-out")]
        html: Option<PathBuf>,
        /// Optional deterministic ChaCha20 RNG seed.
        #[arg(long, default_value_t = DEFAULT_VERIFY_SEED)]
        seed: u64,
        /// Optional guard kind override when verifying a standalone `.wasm` binary.
        #[arg(long, value_enum)]
        kind: Option<WasmKindArg>,
    },
    /// Evaluate a single live payload across both Direct IR Abstract Interpreter and `wasmi` Wasm MVP.
    Test {
        /// Path to `.csn` or `.caisson.cpp` specification file.
        spec: PathBuf,
        /// Path to raw payload bytes file (or `-` to read stdin).
        #[arg(long)]
        payload: Option<PathBuf>,
        /// Hex-encoded payload bytes (alternative to `--payload`).
        #[arg(long)]
        payload_hex: Option<String>,
        /// Optional expected verdict (`allow` or `deny`); exits non-zero on mismatch.
        #[arg(long, value_enum)]
        expect: Option<ExpectVerdictArg>,
    },
    /// Forge a signed BULKHEAD RT-7 EnvoyWasm `.bee` shield capsule + proof.lock + CycloneDX 1.6.
    ForgeBee {
        /// Path to LangSec `.csn` or `.caisson.cpp` guard specification.
        spec: PathBuf,
        /// Output `.bee` tar path.
        #[arg(long)]
        out_bee: PathBuf,
        /// Shield TTL in days (`1..=14`).
        #[arg(long, default_value_t = 14)]
        ttl_days: u8,
        /// Number of deterministic PoV mutants (`60..=200`).
        #[arg(long, default_value_t = 120)]
        mutants: u32,
        /// Number of authenticated benign cohort samples (`>= 10,000`).
        #[arg(long, default_value_t = 10_000)]
        cohort: u32,
        /// Verified out-of-band `IntentSeal/v1` JSON file (mandatory under `NO_AI_AUTHORED_SPECS`).
        #[arg(long)]
        intent_seal: Option<PathBuf>,
        /// Optional FROST group or signer verifying key (64-hex or file path; defaults to `<seal>.pub`).
        #[arg(long)]
        seal_pubkey: Option<String>,
        /// Strict `0o600` Ed25519 publisher signing key path.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Optional output path for `ironforge.proof.lock/v1`.
        #[arg(long)]
        out_prooflock: Option<PathBuf>,
        /// Optional output path for CycloneDX 1.6 SBOM.
        #[arg(long)]
        out_sbom: Option<PathBuf>,
        /// Optional output path for signed `FormalCertificateV1`.
        #[arg(long)]
        out_cert: Option<PathBuf>,
        /// Optional `BoresightPovSeedV1` JSON file.
        #[arg(long)]
        boresight_seed: Option<PathBuf>,
        /// Publisher URI recorded inside `BeeShieldManifest`.
        #[arg(long, default_value = "https://shields.caisson.local/kev-feed")]
        publisher_id: String,
        /// Git commit SHA recorded in `ProofLockV1`.
        #[arg(long, default_value = "workspace-local")]
        commit_sha: String,
        /// Optional explicit CVE identifier override (`CVE-YYYY-NNNN+`) when the `.csn` omits `cve_id`.
        #[arg(long)]
        cve_id: Option<String>,
        /// Optional explicit disclosure date (`YYYY-MM-DD`) override when the `.csn` omits `disclosure_date`.
        #[arg(long)]
        disclosure_date: Option<String>,
        /// Optional explicit target PURL override (`pkg:...`) when the `.csn` omits `target_purl`.
        #[arg(long)]
        target_purl: Option<String>,
        /// Optional Unix timestamp override (seconds).
        #[arg(long)]
        now: Option<u64>,
    },
    /// Forge a signed CAPLOCK C7 zero-import Wasm declassifier + manifest + optional BuildTrustBundle pin.
    ForgeDeclassifier {
        /// Path to LangSec `.csn` or `.caisson.cpp` C7 declassifier specification.
        spec: PathBuf,
        /// Output `.wasm` binary path.
        #[arg(long)]
        out_wasm: PathBuf,
        /// Optional output path for signed `CaissonDeclassifierManifest/v1` JSON.
        #[arg(long)]
        out_manifest: Option<PathBuf>,
        /// Optional incoming `BuildTrustBundle/v1` DSSE envelope or raw statement JSON to pin into.
        #[arg(long)]
        trust_bundle: Option<PathBuf>,
        /// Optional verifying key (64-hex or path) for verifying an incoming DSSE `--trust-bundle`.
        #[arg(long)]
        trust_bundle_pubkey: Option<String>,
        /// Optional output path for the updated & re-signed `BuildTrustBundle/v1` DSSE envelope.
        #[arg(long)]
        out_trust_bundle: Option<PathBuf>,
        /// Number of deterministic PoV mutants (`60..=200`).
        #[arg(long, default_value_t = 120)]
        mutants: u32,
        /// Number of authenticated benign cohort samples (`>= 10,000`).
        #[arg(long, default_value_t = 10_000)]
        cohort: u32,
        /// Verified out-of-band `IntentSeal/v1` JSON file (mandatory under `NO_AI_AUTHORED_SPECS`).
        #[arg(long)]
        intent_seal: Option<PathBuf>,
        /// Optional FROST group or signer verifying key (64-hex or file path; defaults to `<seal>.pub`).
        #[arg(long)]
        seal_pubkey: Option<String>,
        /// Strict `0o600` Ed25519 publisher signing key path.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Optional output path for `ironforge.proof.lock/v1`.
        #[arg(long)]
        out_prooflock: Option<PathBuf>,
        /// Optional output path for CycloneDX 1.6 SBOM.
        #[arg(long)]
        out_sbom: Option<PathBuf>,
        /// Optional output path for signed `FormalCertificateV1`.
        #[arg(long)]
        out_cert: Option<PathBuf>,
        /// Git commit SHA recorded in `ProofLockV1`.
        #[arg(long, default_value = "workspace-local")]
        commit_sha: String,
        /// Optional Unix timestamp override (seconds).
        #[arg(long)]
        now: Option<u64>,
    },
    /// Offline zero-trust verification of a signed `.bee` tar capsule + wasmparser MVP audit.
    VerifyBee {
        /// Path to `.bee` tar archive.
        archive: PathBuf,
        /// Publisher Ed25519 verifying key (64-hex string or path to `.pub` file).
        #[arg(long)]
        pubkey: String,
        /// Optional Unix timestamp override for expiry & non-future disclosure checks.
        #[arg(long)]
        now: Option<u64>,
    },
    /// Offline zero-trust verification of a signed C7 declassifier manifest & zero-import `.wasm`.
    VerifyDeclassifier {
        /// Path to `CaissonDeclassifierManifest/v1` JSON.
        manifest: PathBuf,
        /// Path to compiled C7 `.wasm` binary.
        #[arg(long)]
        wasm: PathBuf,
        /// Publisher Ed25519 verifying key (64-hex string or path to `.pub` file).
        #[arg(long)]
        pubkey: String,
        /// Optional Unix timestamp override for expiry check.
        #[arg(long)]
        now: Option<u64>,
    },
    /// Start native zero-dependency stdio JSON-RPC 2.0 MCP server (7 tools + `caisson://` resources).
    Mcp {
        /// Workspace root directory confining all MCP file reads and writes (defaults to cwd).
        #[arg(long)]
        workspace_root: Option<PathBuf>,
    },
    /// Probe pinned ftlc-caisson, clang, Linux namespace jail, and pure-Rust Wasm readiness.
    Doctor {
        /// Optional path to `plugins/ftlc.pin.toml` manifest.
        #[arg(long)]
        pin: Option<PathBuf>,
    },
    /// Run the complete self-contained end-to-end CAISSON foundry demonstration.
    Demo,
    /// Execute deterministic CAISSON compiler, Wasm gate, fuel-metered execution & linearity benchmarks.
    Bench {
        /// Benchmark iteration count (`>= 1`).
        #[arg(long, default_value_t = 100)]
        iterations: u32,
    },
    /// Operator helpers for 0600 keys and real RFC 9591 FROST 2-of-3 `IntentSeal/v1` envelopes.
    Seal {
        #[command(subcommand)]
        action: SealCommands,
    },
}

#[derive(Debug, Subcommand)]
enum SealCommands {
    /// Generate a fresh Ed25519 signing keypair with strict atomic `0o600` private key permissions.
    Keygen {
        /// Output path for the `0o600` private signing key (64 lowercase hex).
        #[arg(long)]
        out_key: PathBuf,
        /// Optional output path for the public verifying key (64 lowercase hex).
        #[arg(long)]
        out_pubkey: Option<PathBuf>,
    },
    /// Mint a real RFC 9591 FROST Ed25519-SHA512 2-of-3 `IntentSeal/v1` quorum approval envelope.
    MintFrost {
        /// Output path for the canonical `IntentSeal/v1` JSON file.
        #[arg(long)]
        out: PathBuf,
        /// LangSec `.csn` or `.caisson.cpp` spec to compile and bind into the WYSIWYS summary.
        #[arg(long)]
        spec: Option<PathBuf>,
        /// Explicit `"blake3:<64-hex>"` artifact digest when `--spec` is not supplied.
        #[arg(long)]
        artifact_digest: Option<String>,
        /// Optional explicit output path for the FROST group verifying key (defaults to `<out>.pub`).
        #[arg(long)]
        out_pubkey: Option<PathBuf>,
        /// Requesting human principal DID.
        #[arg(long, default_value = "did:caisson:operator:alice")]
        requester: String,
        /// Participating quorum signer DIDs (2 or 3 unique DIDs; repeat flag or comma-separate).
        #[arg(
            long,
            value_delimiter = ',',
            default_values_t = [
                "did:caisson:operator:alice".to_owned(),
                "did:caisson:operator:bob".to_owned()
            ]
        )]
        signers: Vec<String>,
        /// Relying party origin bound into the seal.
        #[arg(long, default_value = "https://caisson.local")]
        origin: String,
        /// Optional explicit target resource URI.
        #[arg(long)]
        resource: Option<String>,
        /// Seal lifetime in seconds (`>= 1`).
        #[arg(long, default_value_t = 3600)]
        ttl_sec: u64,
        /// Optional 64-hex deterministic seed for reproducible testing.
        #[arg(long)]
        seed_hex: Option<String>,
        /// Optional explicit Unix timestamp override (seconds).
        #[arg(long)]
        now: Option<u64>,
    },
    /// Offline cryptographic and OOB quorum verification of an `IntentSeal/v1` JSON envelope.
    Verify {
        /// Path to `IntentSeal/v1` JSON file.
        seal: PathBuf,
        /// Verifying key (64-hex or file path; defaults to companion `<seal>.pub` when present).
        #[arg(long)]
        pubkey: Option<String>,
        /// Optional expected artifact `"blake3:<64-hex>"` digest required in WYSIWYS summary.
        #[arg(long)]
        expected_artifact: Option<String>,
        /// Optional expected relying party origin.
        #[arg(long)]
        expected_origin: Option<String>,
        /// Optional Unix timestamp override (seconds).
        #[arg(long)]
        now: Option<u64>,
    },
}

fn dispatch(cli: Cli) -> Result<()> {
    let json = cli.json;
    match cli.command {
        Commands::Init {
            dir,
            template,
            force,
        } => cmd_init::run(&dir, template.as_deref(), force, json),
        Commands::Compile {
            spec,
            out_dir,
            jail_mode,
            lineage,
            pin,
        } => cmd_compile::run(
            &spec,
            &out_dir,
            jail_mode.into(),
            lineage.into(),
            pin.as_deref(),
            json,
        ),
        Commands::Verify {
            target,
            mutants,
            cohort,
            boresight_seed,
            sarif,
            html,
            seed,
            kind,
        } => cmd_verify::run(
            cmd_verify::VerifyArgs {
                target: &target,
                mutants,
                cohort,
                boresight_seed: boresight_seed.as_deref(),
                sarif_out: sarif.as_deref(),
                html_out: html.as_deref(),
                seed,
                explicit_kind: kind.map(Into::into),
            },
            json,
        ),
        Commands::Test {
            spec,
            payload,
            payload_hex,
            expect,
        } => cmd_test::run(
            &spec,
            payload.as_deref(),
            payload_hex.as_deref(),
            expect.map(Into::into),
            json,
        ),
        Commands::ForgeBee {
            spec,
            out_bee,
            ttl_days,
            mutants,
            cohort,
            intent_seal,
            seal_pubkey,
            key,
            out_prooflock,
            out_sbom,
            out_cert,
            boresight_seed,
            publisher_id,
            commit_sha,
            cve_id,
            disclosure_date,
            target_purl,
            now,
        } => cmd_forge::run_forge_bee(
            cmd_forge::ForgeBeeArgs {
                spec,
                out_bee,
                ttl_days,
                mutants,
                cohort,
                intent_seal,
                seal_pubkey,
                key,
                out_prooflock,
                out_sbom,
                out_cert,
                boresight_seed,
                publisher_id,
                commit_sha,
                cve_id_override: cve_id,
                disclosure_date_override: disclosure_date,
                target_purl_override: target_purl,
                now,
            },
            json,
        ),
        Commands::ForgeDeclassifier {
            spec,
            out_wasm,
            out_manifest,
            trust_bundle,
            trust_bundle_pubkey,
            out_trust_bundle,
            mutants,
            cohort,
            intent_seal,
            seal_pubkey,
            key,
            out_prooflock,
            out_sbom,
            out_cert,
            commit_sha,
            now,
        } => cmd_forge::run_forge_declassifier(
            cmd_forge::ForgeDeclassifierArgs {
                spec,
                out_wasm,
                out_manifest,
                trust_bundle,
                trust_bundle_pubkey,
                out_trust_bundle,
                mutants,
                cohort,
                intent_seal,
                seal_pubkey,
                key,
                out_prooflock,
                out_sbom,
                out_cert,
                commit_sha,
                now,
            },
            json,
        ),
        Commands::VerifyBee {
            archive,
            pubkey,
            now,
        } => cmd_forge::run_verify_bee(&archive, &pubkey, now, json),
        Commands::VerifyDeclassifier {
            manifest,
            wasm,
            pubkey,
            now,
        } => cmd_forge::run_verify_declassifier(&manifest, &wasm, &pubkey, now, json),
        Commands::Mcp { workspace_root } => cmd_mcp::run(workspace_root.as_deref()),
        Commands::Doctor { pin } => cmd_doctor::run(pin.as_deref(), json),
        Commands::Demo => cmd_demo::run(json),
        Commands::Bench { iterations } => cmd_bench::run(iterations, json),
        Commands::Seal { action } => match action {
            SealCommands::Keygen {
                out_key,
                out_pubkey,
            } => cmd_seal::run_keygen(&out_key, out_pubkey.as_deref(), json),
            SealCommands::MintFrost {
                out,
                spec,
                artifact_digest,
                out_pubkey,
                requester,
                signers,
                origin,
                resource,
                ttl_sec,
                seed_hex,
                now,
            } => cmd_seal::run_mint_frost(
                cmd_seal::MintFrostArgs {
                    out,
                    spec,
                    artifact_digest,
                    out_pubkey,
                    requester,
                    signers,
                    origin,
                    resource,
                    ttl_sec,
                    seed_hex,
                    now,
                },
                json,
            ),
            SealCommands::Verify {
                seal,
                pubkey,
                expected_artifact,
                expected_origin,
                now,
            } => cmd_seal::run_verify(
                &seal,
                pubkey.as_deref(),
                expected_artifact.as_deref(),
                expected_origin.as_deref(),
                now,
                json,
            ),
        },
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if err.downcast_ref::<SilentExitError>().is_none() {
                if json {
                    let obj = serde_json::json!({
                        "schema": "caisson.error/v1",
                        "status": "error",
                        "error": format!("{err:#}"),
                    });
                    if let Ok(text) = serde_json::to_string_pretty(&obj) {
                        eprintln!("{text}");
                    } else {
                        eprintln!("error: {err:#}");
                    }
                } else {
                    eprintln!("{} {err:#}", "[ERROR]".red().bold());
                }
            }
            ExitCode::FAILURE
        }
    }
}
