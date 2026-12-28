//! Implementation of `forge-bee`, `forge-declassifier`, `verify-bee`, and `verify-declassifier`.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};
use caisson_dsl::compile_source;
use caisson_protocol::{
    blake3_digest, certify_facts_report, jcs_blake3_digest, require_certified_facts, BeeBackend,
    BeeShadowPolicy, BuildTrustBundleStatement, CaissonDeclassifierManifestV1, DsseEnvelope,
    DualLineageMode, GuardKind, ResourceBounds, StaticDsseKeyResolver, BEE_MAX_CAPSULE_BYTES,
};
use caisson_sign::{
    forge_signed_bee_capsule, forge_signed_declassifier, load_signing_key_strict,
    load_verifying_key_from_hex_or_path, update_and_resign_trust_bundle_dsse,
    update_and_sign_trust_bundle, verify_bee_archive_offline, verify_declassifier_offline,
    BeeForgeRequest, DeclassifierForgeRequest,
};
use caisson_verify::{
    verify_candidate, verify_wasm_bytecode, VerificationCandidate, VerifyConfig,
    DEFAULT_VERIFY_SEED,
};
use intentseal_verify::{IntentSealV1, VerifyOptions};
use owo_colors::OwoColorize as _;
use serde::Serialize;

use crate::cmd_verify::load_boresight_seed;
use crate::io::{
    current_unix_secs, read_bytes_safe, read_string_safe, resolve_seal_key_resolver,
    write_bytes_safe, write_json_pretty_safe, MAX_ARTIFACT_READ_BYTES, MAX_SPEC_READ_BYTES,
};

/// Arguments for `caisson forge-bee`.
pub struct ForgeBeeArgs {
    /// Path to `.csn` or `.caisson.cpp` boundary-guard spec.
    pub spec: PathBuf,
    /// Output `.bee` tar path.
    pub out_bee: PathBuf,
    /// Shield lifetime in days (`1..=14`).
    pub ttl_days: u8,
    /// Number of deterministic PoV mutants (`60..=200`).
    pub mutants: u32,
    /// Number of authenticated benign cohort samples (`>= 10,000`).
    pub cohort: u32,
    /// Optional `IntentSeal/v1` JSON path (required under `NO_AI_AUTHORED_SPECS`).
    pub intent_seal: Option<PathBuf>,
    /// Optional explicit seal verifying key (64-hex or file path; falls back to `<seal>.pub`).
    pub seal_pubkey: Option<String>,
    /// Optional `0o600` Ed25519 publisher signing key path (required to sign).
    pub key: Option<PathBuf>,
    /// Optional output path for `ironforge.proof.lock/v1`.
    pub out_prooflock: Option<PathBuf>,
    /// Optional output path for CycloneDX 1.6 SBOM.
    pub out_sbom: Option<PathBuf>,
    /// Optional output path for signed `FormalCertificateV1`.
    pub out_cert: Option<PathBuf>,
    /// Optional `BoresightPovSeedV1` JSON file.
    pub boresight_seed: Option<PathBuf>,
    /// Publisher URI recorded in `BeeShieldManifest`.
    pub publisher_id: String,
    /// Git commit SHA recorded in `ProofLockV1`.
    pub commit_sha: String,
    /// Optional explicit CVE identifier override (when generic `.csn` guard omits `cve_id`).
    pub cve_id_override: Option<String>,
    /// Optional explicit disclosure date (`YYYY-MM-DD`) override.
    pub disclosure_date_override: Option<String>,
    /// Optional explicit target PURL override.
    pub target_purl_override: Option<String>,
    /// Optional explicit Unix timestamp override.
    pub now: Option<u64>,
}

/// JSON report emitted by `caisson forge-bee --json`.
#[derive(Debug, Serialize)]
pub struct ForgeBeeReport {
    /// Canonical schema identifier (`"caisson.forge_bee.report/v1"`).
    pub schema: &'static str,
    /// Forge status (`"forged"`).
    pub status: &'static str,
    /// Shield identifier.
    pub shield_id: String,
    /// Public CVE identifier.
    pub cve_id: String,
    /// Output `.bee` tar path.
    pub out_bee: String,
    /// Canonical `"blake3:<64-hex>"` digest of the signed `.bee` tar archive.
    pub tar_blake3: String,
    /// Canonical `"blake3:<64-hex>"` digest of the inner `shield.wasm` artifact.
    pub artifact_blake3: String,
    /// Verified `IntentSeal/v1` identifier.
    pub intent_seal_id: String,
    /// Shield TTL in days (`1..=14`).
    pub ttl_days: u8,
    /// Expiration Unix timestamp in seconds.
    pub expires_at: u64,
    /// Optional written `proof.lock` path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_prooflock: Option<String>,
    /// Optional written CycloneDX 1.6 SBOM path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_sbom: Option<String>,
    /// Optional written `FormalCertificateV1` path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_cert: Option<String>,
    /// Peak fuel observed during verification.
    pub max_fuel_observed: u64,
    /// Worst-case linearity ratio (`<= 2.2x`).
    pub linearity_ratio_2n_over_n: f64,
}

/// Arguments for `caisson forge-declassifier`.
pub struct ForgeDeclassifierArgs {
    /// Path to `.csn` or `.caisson.cpp` C7 declassifier spec.
    pub spec: PathBuf,
    /// Output `.wasm` binary path.
    pub out_wasm: PathBuf,
    /// Optional output path for signed `CaissonDeclassifierManifest/v1` JSON.
    pub out_manifest: Option<PathBuf>,
    /// Optional incoming `BuildTrustBundle/v1` DSSE envelope or raw statement JSON to pin into.
    pub trust_bundle: Option<PathBuf>,
    /// Optional verifying key for incoming DSSE `trust_bundle` (hex or path).
    pub trust_bundle_pubkey: Option<String>,
    /// Optional output path for updated & re-signed `BuildTrustBundle/v1` DSSE envelope.
    pub out_trust_bundle: Option<PathBuf>,
    /// Number of deterministic PoV mutants (`60..=200`).
    pub mutants: u32,
    /// Number of authenticated benign cohort samples (`>= 10,000`).
    pub cohort: u32,
    /// Optional `IntentSeal/v1` JSON path (required under `NO_AI_AUTHORED_SPECS`).
    pub intent_seal: Option<PathBuf>,
    /// Optional explicit seal verifying key (64-hex or path).
    pub seal_pubkey: Option<String>,
    /// Optional `0o600` Ed25519 publisher signing key path.
    pub key: Option<PathBuf>,
    /// Optional output path for `ironforge.proof.lock/v1`.
    pub out_prooflock: Option<PathBuf>,
    /// Optional output path for CycloneDX 1.6 SBOM.
    pub out_sbom: Option<PathBuf>,
    /// Optional output path for signed `FormalCertificateV1`.
    pub out_cert: Option<PathBuf>,
    /// Git commit SHA recorded in `ProofLockV1`.
    pub commit_sha: String,
    /// Optional explicit Unix timestamp override.
    pub now: Option<u64>,
}

/// JSON report emitted by `caisson forge-declassifier --json`.
#[derive(Debug, Serialize)]
pub struct ForgeDeclassifierReport {
    /// Canonical schema identifier (`"caisson.forge_declassifier.report/v1"`).
    pub schema: &'static str,
    /// Forge status (`"forged"`).
    pub status: &'static str,
    /// Declassifier identifier.
    pub declassifier_id: String,
    /// Canonical `CAPLOCK` pin URI (`"caisson://declassifier/<id>"`).
    pub pin_uri: String,
    /// Output `.wasm` path.
    pub out_wasm: String,
    /// Canonical `"blake3:<64-hex>"` digest of the compiled zero-import `.wasm`.
    pub wasm_blake3: String,
    /// Canonical `"blake3:<64-hex>"` digest of the signed manifest.
    pub manifest_digest: String,
    /// Verified `IntentSeal/v1` identifier.
    pub intent_seal_id: String,
    /// WASI/host import count (always `0`).
    pub wasi_import_count: u32,
    /// Optional written manifest path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_manifest: Option<String>,
    /// Optional written `BuildTrustBundle/v1` DSSE path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_trust_bundle: Option<String>,
    /// Optional updated `mcp_root` digest when `--trust-bundle` was pinned.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_mcp_root: Option<String>,
    /// Optional written `proof.lock` path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_prooflock: Option<String>,
    /// Optional written CycloneDX 1.6 SBOM path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_sbom: Option<String>,
    /// Optional written `FormalCertificateV1` path.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_cert: Option<String>,
}

/// JSON report emitted by `caisson verify-bee --json`.
#[derive(Debug, Serialize)]
pub struct VerifyBeeReport {
    /// Canonical schema identifier (`"caisson.verify_bee.report/v1"`).
    pub schema: &'static str,
    /// Verification status (`"verified"`).
    pub status: &'static str,
    /// Archive path verified.
    pub archive: String,
    /// Shield identifier.
    pub shield_id: String,
    /// Public CVE identifier.
    pub cve_id: String,
    /// Enforcement backend.
    pub enforcement_backend: BeeBackend,
    /// Canonical `"blake3:<64-hex>"` digest of the `.bee` tar archive.
    pub tar_blake3: String,
    /// Canonical `"blake3:<64-hex>"` digest of the inner shield artifact.
    pub artifact_blake3: String,
    /// Inner artifact byte size.
    pub artifact_size_bytes: usize,
    /// Verified publisher DSSE keyid.
    pub publisher_keyid: String,
    /// Shield TTL in days.
    pub ttl_days: u8,
    /// Shield expiration Unix timestamp.
    pub expires_at: u64,
    /// True iff `wasmparser` pure-MVP bytecode gate passed (for `EnvoyWasm`).
    pub wasm_gate_passed: bool,
    /// Number of host imports observed by `wasmparser`.
    pub wasm_import_count: usize,
}

/// JSON report emitted by `caisson verify-declassifier --json`.
#[derive(Debug, Serialize)]
pub struct VerifyDeclassifierReport {
    /// Canonical schema identifier (`"caisson.verify_declassifier.report/v1"`).
    pub schema: &'static str,
    /// Verification status (`"verified"`).
    pub status: &'static str,
    /// Manifest path verified.
    pub manifest_path: String,
    /// Wasm artifact path verified.
    pub wasm_path: String,
    /// Declassifier identifier.
    pub declassifier_id: String,
    /// Canonical `CAPLOCK` pin URI.
    pub pin_uri: String,
    /// Canonical `"blake3:<64-hex>"` digest of the `.wasm`.
    pub wasm_blake3: String,
    /// Canonical `"blake3:<64-hex>"` digest of the manifest.
    pub manifest_digest: String,
    /// Verified publisher DSSE keyid.
    pub publisher_keyid: String,
    /// Observed WASI/host import count (strictly `0`).
    pub wasm_import_count: usize,
    /// Wasm binary size in bytes.
    pub wasm_size_bytes: usize,
    /// True iff `wasmparser` zero-import pure-MVP gate passed.
    pub wasm_gate_passed: bool,
}

/// Runs `caisson forge-bee`.
pub fn run_forge_bee(args: ForgeBeeArgs, json: bool) -> Result<()> {
    let seal_path = args.intent_seal.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "NO_AI_AUTHORED_SPECS: `--intent-seal <FILE>` is mandatory to publish a signed `.bee` shield"
        )
    })?;
    let key_path = args.key.as_deref().ok_or_else(|| {
        anyhow::anyhow!("`--key <PATH>` (strict 0600 Ed25519 signing key) is required")
    })?;

    let now = args.now.unwrap_or_else(current_unix_secs);
    let signing_key = load_signing_key_strict(key_path)
        .with_context(|| format!("failed loading 0600 signing key `{}`", key_path.display()))?;

    let seal_raw = read_string_safe(seal_path, MAX_SPEC_READ_BYTES, "IntentSeal/v1 JSON")?;
    let intent_seal: IntentSealV1 = serde_json::from_str(&seal_raw)
        .with_context(|| format!("invalid IntentSeal/v1 JSON in `{}`", seal_path.display()))?;
    let (seal_resolver, _vk_hex) =
        resolve_seal_key_resolver(&intent_seal, seal_path, args.seal_pubkey.as_deref())?;

    let source = read_string_safe(&args.spec, MAX_SPEC_READ_BYTES, "LangSec guard spec")?;
    let source_label = args.spec.display().to_string();
    let compiled = compile_source(&source, &source_label)
        .with_context(|| format!("failed compiling guard spec `{source_label}`"))?;
    if compiled.spec.kind != GuardKind::BeeShieldEnvoyWasm {
        bail!(
            "spec `{}` has kind {:?}; `forge-bee` requires `BEE_SHIELD_ENVOY_WASM`",
            compiled.spec.spec_id,
            compiled.spec.kind
        );
    }

    let cve_id = args
        .cve_id_override
        .or_else(|| compiled.spec.cve_id.clone())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "`.bee` guard spec requires `cve_id` (or pass `--cve-id CVE-YYYY-NNNN`)"
            )
        })?;
    let disclosure_date = args
        .disclosure_date_override
        .or_else(|| compiled.spec.disclosure_date.clone())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "`.bee` guard spec requires `disclosure_date` (or pass `--disclosure-date YYYY-MM-DD`)"
            )
        })?;
    let target_purl = args
        .target_purl_override
        .or_else(|| compiled.spec.target_purl.clone())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "`.bee` guard spec requires `target_purl` (or pass `--target-purl pkg:...`)"
            )
        })?;

    let certified_facts = certify_facts_report(&compiled.facts_report, None);
    require_certified_facts(&certified_facts, None)
        .context("static --facts certification failed")?;

    let boresight_seed = match args.boresight_seed.as_deref() {
        Some(p) => Some(load_boresight_seed(p)?),
        None => None,
    };

    let verify_cfg = VerifyConfig {
        pov_mutants: args.mutants,
        benign_samples: args.cohort,
        seed: DEFAULT_VERIFY_SEED,
        commit_sha: args.commit_sha.clone(),
        created_at_unix: now,
        ..VerifyConfig::default()
    };
    let candidate = VerificationCandidate {
        spec: &compiled.spec,
        source_text: Some(&source),
        portable_cpp: &compiled.portable_cpp,
        primary_wasm: &compiled.primary_wasm,
        secondary_wasm: &compiled.secondary_wasm,
        facts_report: &certified_facts,
        dual_lineage_mode: DualLineageMode::NativeIrAndWasm,
        boresight_seed: boresight_seed.as_ref(),
        benign_cohort: None,
    };
    let verified_bundle = verify_candidate(&candidate, &verify_cfg)
        .context("Plane-B verification failed prior to `.bee` signing")?;

    let forge_req = BeeForgeRequest {
        shield_id: compiled.spec.spec_id.clone(),
        cve_id,
        kev_catalog_entry: true,
        disclosure_date,
        target_purl,
        target_symbols: if compiled.spec.target_symbols.is_empty() {
            vec!["caisson_inspect_frame".to_owned()]
        } else {
            compiled.spec.target_symbols.clone()
        },
        target_elf_build_ids: compiled.spec.target_elf_build_ids.clone(),
        enforcement_backend: BeeBackend::EnvoyWasm,
        artifact_path: "shield.wasm".to_owned(),
        predicate_summary: compiled.spec.predicate_summary.clone(),
        expected_deny_status_codes: if compiled.spec.expected_deny_status_codes.is_empty() {
            vec![400, 403]
        } else {
            compiled.spec.expected_deny_status_codes.clone()
        },
        shadow_gate_policy: BeeShadowPolicy {
            min_auth_cohort_samples: args.cohort,
            max_benign_divergence_pct: 0.0,
            max_cpu_overhead_pct: 2.0,
            watchdog_detach_ms: 10,
        },
        issued_at: now,
        ttl_days: args.ttl_days,
        publisher_id: args.publisher_id,
        commit_sha: args.commit_sha,
        spec_source_name: Some(source_label),
    };

    let seal_opts = VerifyOptions {
        now_unix_sec: Some(now),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: None,
    };

    let forged = forge_signed_bee_capsule(
        &forge_req,
        &compiled.primary_wasm,
        &verified_bundle.proof_receipt,
        &intent_seal,
        &seal_resolver,
        &seal_opts,
        &signing_key,
    )
    .context("failed forging signed `.bee` capsule")?;

    write_bytes_safe(&args.out_bee, &forged.tar_bytes, "signed .bee tar capsule")?;

    if let Some(ref p) = args.out_prooflock {
        write_json_pretty_safe(p, &forged.proof_lock, "ironforge.proof.lock/v1")?;
    }
    if let Some(ref p) = args.out_sbom {
        write_json_pretty_safe(p, &forged.sbom, "CycloneDX 1.6 SBOM")?;
    }
    if let Some(ref p) = args.out_cert {
        write_json_pretty_safe(p, &forged.formal_certificate, "FormalCertificateV1")?;
    }

    let report = ForgeBeeReport {
        schema: "caisson.forge_bee.report/v1",
        status: "forged",
        shield_id: forged.manifest.shield_id,
        cve_id: forged.manifest.cve_id,
        out_bee: args.out_bee.display().to_string(),
        tar_blake3: forged.tar_blake3,
        artifact_blake3: forged.manifest.artifact_blake3,
        intent_seal_id: forged.verified_seal.seal_id,
        ttl_days: forged.manifest.ttl_days,
        expires_at: forged.manifest.expires_at,
        out_prooflock: args.out_prooflock.map(|p| p.display().to_string()),
        out_sbom: args.out_sbom.map(|p| p.display().to_string()),
        out_cert: args.out_cert.map(|p| p.display().to_string()),
        max_fuel_observed: verified_bundle.proof_receipt.max_fuel_observed,
        linearity_ratio_2n_over_n: verified_bundle.proof_receipt.linearity_ratio_2n_over_n,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} Forged signed BULKHEAD EnvoyWasm .bee capsule `{}`",
            "[FORGED]".green().bold(),
            report.shield_id.bold()
        );
        println!(
            "  CVE:         {} (ttl={}d)",
            report.cve_id.yellow(),
            report.ttl_days
        );
        println!(
            "  .bee tar:    {} ({})",
            report.out_bee.cyan(),
            report.tar_blake3
        );
        println!("  IntentSeal:  {}", report.intent_seal_id);
        if let Some(ref p) = report.out_prooflock {
            println!("  proof.lock:  {}", p.cyan());
        }
        if let Some(ref p) = report.out_sbom {
            println!("  CycloneDX:   {}", p.cyan());
        }
    }

    Ok(())
}

/// Runs `caisson forge-declassifier`.
pub fn run_forge_declassifier(args: ForgeDeclassifierArgs, json: bool) -> Result<()> {
    let seal_path = args.intent_seal.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "NO_AI_AUTHORED_SPECS: `--intent-seal <FILE>` is mandatory to publish a signed C7 declassifier"
        )
    })?;
    let key_path = args.key.as_deref().ok_or_else(|| {
        anyhow::anyhow!("`--key <PATH>` (strict 0600 Ed25519 signing key) is required")
    })?;

    let now = args.now.unwrap_or_else(current_unix_secs);
    let signing_key = load_signing_key_strict(key_path)
        .with_context(|| format!("failed loading 0600 signing key `{}`", key_path.display()))?;

    let seal_raw = read_string_safe(seal_path, MAX_SPEC_READ_BYTES, "IntentSeal/v1 JSON")?;
    let intent_seal: IntentSealV1 = serde_json::from_str(&seal_raw)
        .with_context(|| format!("invalid IntentSeal/v1 JSON in `{}`", seal_path.display()))?;
    let (seal_resolver, _vk_hex) =
        resolve_seal_key_resolver(&intent_seal, seal_path, args.seal_pubkey.as_deref())?;

    let source = read_string_safe(&args.spec, MAX_SPEC_READ_BYTES, "C7 declassifier spec")?;
    let source_label = args.spec.display().to_string();
    let compiled = compile_source(&source, &source_label)
        .with_context(|| format!("failed compiling declassifier spec `{source_label}`"))?;
    if compiled.spec.kind != GuardKind::CaplockC7Declassifier {
        bail!(
            "spec `{}` has kind {:?}; `forge-declassifier` requires `CAPLOCK_C7_DECLASSIFIER`",
            compiled.spec.spec_id,
            compiled.spec.kind
        );
    }
    let output_schema = compiled.spec.output_schema.as_ref().ok_or_else(|| {
        anyhow::anyhow!("C7 declassifier spec requires an explicit finite `output_schema`")
    })?;

    let certified_facts = certify_facts_report(&compiled.facts_report, None);
    require_certified_facts(&certified_facts, None)
        .context("static --facts certification failed")?;

    let verify_cfg = VerifyConfig {
        pov_mutants: args.mutants,
        benign_samples: args.cohort,
        seed: DEFAULT_VERIFY_SEED,
        commit_sha: args.commit_sha.clone(),
        created_at_unix: now,
        ..VerifyConfig::default()
    };
    let candidate = VerificationCandidate {
        spec: &compiled.spec,
        source_text: Some(&source),
        portable_cpp: &compiled.portable_cpp,
        primary_wasm: &compiled.primary_wasm,
        secondary_wasm: &compiled.secondary_wasm,
        facts_report: &certified_facts,
        dual_lineage_mode: DualLineageMode::NativeIrAndWasm,
        boresight_seed: None,
        benign_cohort: None,
    };
    let verified_bundle = verify_candidate(&candidate, &verify_cfg)
        .context("Plane-B verification failed prior to C7 declassifier signing")?;

    let import_count =
        u32::try_from(verified_bundle.primary_wasm_gate.import_count).unwrap_or(u32::MAX);
    let output_schema_blake3 = jcs_blake3_digest(output_schema)?;
    let facts_digest = jcs_blake3_digest(&certified_facts)?;

    let forge_req = DeclassifierForgeRequest {
        declassifier_id: compiled.spec.spec_id.clone(),
        output_schema_blake3,
        allowed_input_c_mask: 0,
        output_c_mask: 0,
        endorses_untrusted_integrity: true,
        max_output_bytes: compiled.spec.bounds.max_output_bytes,
        max_memory_bytes: compiled.spec.bounds.max_memory_pages.saturating_mul(65_536),
        max_fuel: compiled.spec.bounds.max_fuel,
        wasi_import_count: import_count,
        facts_digest,
        issued_at: now,
        expires_at: None,
        publisher_id: None,
        commit_sha: args.commit_sha,
        spec_source_name: Some(source_label),
    };

    let seal_opts = VerifyOptions {
        now_unix_sec: Some(now),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: None,
    };

    let forged = forge_signed_declassifier(
        &forge_req,
        &compiled.primary_wasm,
        &verified_bundle.proof_receipt,
        &intent_seal,
        &seal_resolver,
        &seal_opts,
        &signing_key,
    )
    .context("failed forging signed C7 declassifier")?;

    write_bytes_safe(
        &args.out_wasm,
        &compiled.primary_wasm,
        "C7 declassifier .wasm",
    )?;

    if let Some(ref p) = args.out_manifest {
        write_json_pretty_safe(p, &forged.manifest, "CaissonDeclassifierManifest/v1")?;
    }
    if let Some(ref p) = args.out_prooflock {
        write_json_pretty_safe(p, &forged.proof_lock, "ironforge.proof.lock/v1")?;
    }
    if let Some(ref p) = args.out_sbom {
        write_json_pretty_safe(p, &forged.sbom, "CycloneDX 1.6 SBOM")?;
    }
    if let Some(ref p) = args.out_cert {
        write_json_pretty_safe(p, &forged.formal_certificate, "FormalCertificateV1")?;
    }

    let (written_bundle_path, updated_mcp_root) = if let Some(ref tb_path) = args.trust_bundle {
        let tb_raw = read_string_safe(tb_path, MAX_SPEC_READ_BYTES, "BuildTrustBundle/v1")?;
        let updated = if let Ok(dsse) = serde_json::from_str::<DsseEnvelope>(&tb_raw) {
            let mut resolver = StaticDsseKeyResolver::new();
            if let Some(ref pk_spec) = args.trust_bundle_pubkey {
                let vk = load_verifying_key_from_hex_or_path(pk_spec).with_context(|| {
                    format!("failed loading `--trust-bundle-pubkey` `{pk_spec}`")
                })?;
                let _ = resolver.insert_verifying_key(vk.to_bytes());
            } else {
                let _ = resolver.insert_verifying_key(signing_key.verifying_key().to_bytes());
            }
            update_and_resign_trust_bundle_dsse(
                &dsse,
                &resolver,
                &forged.manifest,
                Some(&forged.proof_lock),
                Some(&forged.sbom),
                Some(&forged.verified_seal.seal_id),
                &signing_key,
            )
            .context("failed verifying and re-signing BuildTrustBundle/v1 DSSE envelope")?
        } else {
            let stmt: BuildTrustBundleStatement =
                serde_json::from_str(&tb_raw).with_context(|| {
                    format!(
                        "`{}` is neither a valid DSSE envelope nor BuildTrustBundleStatement JSON",
                        tb_path.display()
                    )
                })?;
            update_and_sign_trust_bundle(
                stmt,
                &forged.manifest,
                Some(&forged.proof_lock),
                Some(&forged.sbom),
                Some(&forged.verified_seal.seal_id),
                &signing_key,
            )
            .context("failed pinning declassifier into BuildTrustBundle/v1 statement")?
        };

        let out_tb = args
            .out_trust_bundle
            .as_deref()
            .unwrap_or(tb_path.as_path());
        write_json_pretty_safe(out_tb, &updated.envelope, "BuildTrustBundle/v1 DSSE")?;
        (Some(out_tb.display().to_string()), Some(updated.mcp_root))
    } else {
        (None, None)
    };

    let report = ForgeDeclassifierReport {
        schema: "caisson.forge_declassifier.report/v1",
        status: "forged",
        declassifier_id: forged.manifest.declassifier_id,
        pin_uri: forged.manifest.pin_uri,
        out_wasm: args.out_wasm.display().to_string(),
        wasm_blake3: forged.manifest.wasm_blake3,
        manifest_digest: forged.manifest_digest,
        intent_seal_id: forged.verified_seal.seal_id,
        wasi_import_count: forged.manifest.wasi_import_count,
        out_manifest: args.out_manifest.map(|p| p.display().to_string()),
        out_trust_bundle: written_bundle_path,
        updated_mcp_root,
        out_prooflock: args.out_prooflock.map(|p| p.display().to_string()),
        out_sbom: args.out_sbom.map(|p| p.display().to_string()),
        out_cert: args.out_cert.map(|p| p.display().to_string()),
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} Forged signed CAPLOCK C7 zero-import Wasm declassifier `{}`",
            "[FORGED]".green().bold(),
            report.declassifier_id.bold()
        );
        println!("  Pin URI:     {} (0 imports)", report.pin_uri.cyan());
        println!(
            "  .wasm:       {} ({})",
            report.out_wasm.cyan(),
            report.wasm_blake3
        );
        if let Some(ref p) = report.out_manifest {
            println!("  Manifest:    {}", p.cyan());
        }
        if let Some(ref p) = report.out_trust_bundle {
            println!("  TrustBundle: {}", p.cyan());
        }
    }

    Ok(())
}

/// Runs `caisson verify-bee`.
pub fn run_verify_bee(archive: &Path, pubkey: &str, now: Option<u64>, json: bool) -> Result<()> {
    let max_bytes = u64::try_from(BEE_MAX_CAPSULE_BYTES).unwrap_or(MAX_ARTIFACT_READ_BYTES);
    let tar_bytes = read_bytes_safe(archive, max_bytes, ".bee tar archive")?;
    let vk = load_verifying_key_from_hex_or_path(pubkey)
        .with_context(|| format!("failed loading publisher verifying key `{pubkey}`"))?;
    let now_ts = now.unwrap_or_else(current_unix_secs);

    let verified = verify_bee_archive_offline(&tar_bytes, &vk, now_ts).with_context(|| {
        format!(
            "offline .bee verification failed for `{}`",
            archive.display()
        )
    })?;

    let (wasm_gate_passed, wasm_import_count) =
        if verified.manifest.enforcement_backend == BeeBackend::EnvoyWasm {
            let gate = verify_wasm_bytecode(
                &verified.artifact_bytes,
                GuardKind::BeeShieldEnvoyWasm,
                &ResourceBounds::default(),
            )
            .context("inner EnvoyWasm artifact failed static wasmparser pure-MVP gate")?;
            (gate.passed, gate.import_count)
        } else {
            (true, 0)
        };

    let report = VerifyBeeReport {
        schema: "caisson.verify_bee.report/v1",
        status: "verified",
        archive: archive.display().to_string(),
        shield_id: verified.manifest.shield_id,
        cve_id: verified.manifest.cve_id,
        enforcement_backend: verified.manifest.enforcement_backend,
        tar_blake3: verified.tar_blake3,
        artifact_blake3: verified.manifest.artifact_blake3,
        artifact_size_bytes: verified.artifact_bytes.len(),
        publisher_keyid: verified.publisher_keyid,
        ttl_days: verified.manifest.ttl_days,
        expires_at: verified.manifest.expires_at,
        wasm_gate_passed,
        wasm_import_count,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} Offline .bee capsule verified (`{}` / {})",
            "[VERIFIED]".green().bold(),
            report.shield_id.bold(),
            report.cve_id.yellow()
        );
        println!(
            "  Backend:   {:?} ({} bytes, {} imports, wasmparser=PASS)",
            report.enforcement_backend, report.artifact_size_bytes, report.wasm_import_count
        );
        println!("  Publisher: {}", report.publisher_keyid);
        println!("  Tar hash:  {}", report.tar_blake3);
    }

    Ok(())
}

/// Runs `caisson verify-declassifier`.
pub fn run_verify_declassifier(
    manifest_path: &Path,
    wasm_path: &Path,
    pubkey: &str,
    now: Option<u64>,
    json: bool,
) -> Result<()> {
    let raw_manifest = read_string_safe(
        manifest_path,
        MAX_SPEC_READ_BYTES,
        "CaissonDeclassifierManifest/v1",
    )?;
    let manifest: CaissonDeclassifierManifestV1 = serde_json::from_str(&raw_manifest)
        .with_context(|| {
            format!(
                "invalid CaissonDeclassifierManifest/v1 JSON in `{}`",
                manifest_path.display()
            )
        })?;
    let wasm_bytes = read_bytes_safe(wasm_path, MAX_ARTIFACT_READ_BYTES, "declassifier .wasm")?;
    let vk = load_verifying_key_from_hex_or_path(pubkey)
        .with_context(|| format!("failed loading publisher verifying key `{pubkey}`"))?;
    let now_ts = now.unwrap_or_else(current_unix_secs);

    let verified = verify_declassifier_offline(&manifest, &wasm_bytes, &vk, Some(now_ts))
        .context("offline C7 declassifier manifest verification failed")?;

    let max_pages = (manifest.max_memory_bytes / 65_536).max(1);
    let bounds = ResourceBounds {
        max_output_bytes: manifest.max_output_bytes,
        max_fuel: manifest.max_fuel,
        max_memory_pages: max_pages,
        ..ResourceBounds::default()
    };
    let gate = verify_wasm_bytecode(&wasm_bytes, GuardKind::CaplockC7Declassifier, &bounds)
        .context("C7 declassifier .wasm failed zero-import pure-MVP wasmparser gate")?;
    if gate.import_count != 0 {
        bail!(
            "C7 declassifier `.wasm` has {} import(s); zero imports required",
            gate.import_count
        );
    }

    let report = VerifyDeclassifierReport {
        schema: "caisson.verify_declassifier.report/v1",
        status: "verified",
        manifest_path: manifest_path.display().to_string(),
        wasm_path: wasm_path.display().to_string(),
        declassifier_id: verified.manifest.declassifier_id,
        pin_uri: verified.manifest.pin_uri,
        wasm_blake3: blake3_digest(&wasm_bytes),
        manifest_digest: verified.manifest_digest,
        publisher_keyid: verified.publisher_keyid,
        wasm_import_count: gate.import_count,
        wasm_size_bytes: wasm_bytes.len(),
        wasm_gate_passed: gate.passed,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} Offline C7 declassifier verified (`{}`)",
            "[VERIFIED]".green().bold(),
            report.declassifier_id.bold()
        );
        println!(
            "  Pin URI:   {} ({} bytes, 0 imports, wasmparser=PASS)",
            report.pin_uri.cyan(),
            report.wasm_size_bytes
        );
        println!("  Wasm hash: {}", report.wasm_blake3);
        println!("  Publisher: {}", report.publisher_keyid);
    }

    Ok(())
}
