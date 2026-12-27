//! Implementation of `caisson seal {keygen, mint-frost, verify}`.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};
use caisson_dsl::compile_source;
use caisson_protocol::{blake3_digest, is_valid_blake3_digest};
use caisson_sign::{
    generate_signing_keypair, mint_frost_2of3_quorum_seal, validate_oob_device_attestation,
    verify_publication_quorum_with_policy, write_signing_key_0600, write_verifying_key_hex,
    FrostQuorumSealParams,
};
use intentseal_verify::{verify_intent_seal_with_origin, ActionTier, ActionType, IntentSealV1};
use owo_colors::OwoColorize as _;
use serde::Serialize;

use crate::io::{
    companion_pubkey_path, current_unix_secs, read_string_safe, resolve_seal_key_resolver,
    write_bytes_safe, write_json_pretty_safe, MAX_SPEC_READ_BYTES,
};

/// JSON report emitted by `caisson seal keygen --json`.
#[derive(Debug, Serialize)]
pub struct SealKeygenReport {
    /// Canonical schema identifier (`"caisson.seal.keygen.report/v1"`).
    pub schema: &'static str,
    /// Path where the `0o600` Ed25519 private signing key was written.
    pub private_key_path: String,
    /// Optional path where the Ed25519 public key hex was written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_path: Option<String>,
    /// 64-character lowercase hexadecimal Ed25519 verifying key.
    pub public_key_hex: String,
    /// Canonical `"blake3:<64-hex>"` DSSE key identifier.
    pub keyid: String,
    /// Unix file permissions enforced on the private key (`"0600"`).
    pub private_key_mode: &'static str,
}

/// JSON report emitted by `caisson seal mint-frost --json`.
#[derive(Debug, Serialize)]
pub struct SealMintFrostReport {
    /// Canonical schema identifier (`"caisson.seal.mint.report/v1"`).
    pub schema: &'static str,
    /// Minted `IntentSeal/v1` UUID identifier.
    pub seal_id: String,
    /// Path where the canonical `IntentSeal/v1` JSON was written.
    pub seal_path: String,
    /// Path where the FROST group verifying key hex was written.
    pub pubkey_path: String,
    /// 64-character lowercase hex RFC 9591 FROST group verifying key.
    pub group_verifying_key_hex: String,
    /// Canonical `"blake3:<64-hex>"` key identifier for the FROST group key.
    pub group_keyid: String,
    /// Canonical off-workstation OOB hardware attestation string.
    pub device_attestation: String,
    /// Artifact `"blake3:<64-hex>"` digest committed in the WYSIWYS summary.
    pub artifact_blake3: String,
    /// Optional spec `"blake3:<64-hex>"` digest committed in the WYSIWYS summary.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_blake3: Option<String>,
    /// Issued-at Unix timestamp in seconds.
    pub iat: u64,
    /// Expiration Unix timestamp in seconds.
    pub exp: u64,
}

/// JSON report emitted by `caisson seal verify --json`.
#[derive(Debug, Serialize)]
pub struct SealVerifyReport {
    /// Canonical schema identifier (`"caisson.seal.verify.report/v1"`).
    pub schema: &'static str,
    /// Verification outcome (`"verified"`).
    pub status: &'static str,
    /// Verified `IntentSeal/v1` identifier.
    pub seal_id: String,
    /// Verified action tier.
    pub action_tier: String,
    /// Verified action type.
    pub action_type: String,
    /// Verified quorum cryptographic scheme.
    pub scheme: String,
    /// Verified signer DIDs.
    pub verified_signers: Vec<String>,
    /// Verified `"blake3:<64-hex>"` constraint digest.
    pub constraint_digest: String,
    /// Verified `"blake3:<64-hex>"` signing payload digest.
    pub signing_payload_digest: String,
    /// Verified relying party origin.
    pub relying_party_origin: String,
    /// Verified resource URI.
    pub resource_uri: String,
    /// Verifying public key hex used.
    pub verifying_key_hex: String,
    /// Issued-at Unix timestamp in seconds.
    pub iat: u64,
    /// Expiration Unix timestamp in seconds.
    pub exp: u64,
}

/// Arguments for `caisson seal mint-frost`.
pub struct MintFrostArgs {
    /// Output path for the canonical `IntentSeal/v1` JSON file.
    pub out: PathBuf,
    /// Optional `.csn` or `.caisson.cpp` spec path to compile and bind in WYSIWYS.
    pub spec: Option<PathBuf>,
    /// Optional explicit `"blake3:<64-hex>"` artifact digest when `--spec` is omitted.
    pub artifact_digest: Option<String>,
    /// Optional explicit output path for the FROST group verifying key hex (defaults to `<out>.pub`).
    pub out_pubkey: Option<PathBuf>,
    /// Requesting human principal DID.
    pub requester: String,
    /// Participating quorum signer DIDs (2 or 3 unique DIDs).
    pub signers: Vec<String>,
    /// Relying party origin bound to the seal.
    pub origin: String,
    /// Optional resource URI override.
    pub resource: Option<String>,
    /// Seal lifetime in seconds (`>= 1`).
    pub ttl_sec: u64,
    /// Optional 64-hex deterministic 32-byte seed for reproducible test/demo seals.
    pub seed_hex: Option<String>,
    /// Optional explicit Unix timestamp override.
    pub now: Option<u64>,
}

/// Runs `caisson seal keygen`.
pub fn run_keygen(out_key: &Path, out_pubkey: Option<&Path>, json: bool) -> Result<()> {
    let kp = generate_signing_keypair();
    write_signing_key_0600(out_key, &kp.signing_key)
        .with_context(|| format!("failed writing 0600 signing key `{}`", out_key.display()))?;

    let pub_path_str = if let Some(pub_path) = out_pubkey {
        write_verifying_key_hex(pub_path, &kp.verifying_key)
            .with_context(|| format!("failed writing verifying key `{}`", pub_path.display()))?;
        Some(pub_path.display().to_string())
    } else {
        None
    };

    let report = SealKeygenReport {
        schema: "caisson.seal.keygen.report/v1",
        private_key_path: out_key.display().to_string(),
        public_key_path: pub_path_str,
        public_key_hex: kp.public_key_hex,
        keyid: kp.keyid,
        private_key_mode: "0600",
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} Generated Ed25519 Plane-B signing keypair",
            "[KEYGEN]".green().bold()
        );
        println!("  Private key (0600): {}", report.private_key_path.yellow());
        if let Some(ref pub_p) = report.public_key_path {
            println!("  Public key file:    {}", pub_p.cyan());
        }
        println!("  Public key hex:     {}", report.public_key_hex);
        println!("  DSSE keyid:         {}", report.keyid);
    }

    Ok(())
}

/// Runs `caisson seal mint-frost`.
pub fn run_mint_frost(args: MintFrostArgs, json: bool) -> Result<()> {
    let issued_at = args.now.unwrap_or_else(current_unix_secs);
    if issued_at == 0 {
        bail!("issued_at timestamp must be > 0");
    }

    let (artifact_blake3, spec_blake3, resource_uri, wysiwys, allowed_tools) = if let Some(
        ref spec_path,
    ) = args.spec
    {
        let source = read_string_safe(spec_path, MAX_SPEC_READ_BYTES, "LangSec specification")?;
        let source_label = spec_path.display().to_string();
        let compiled = compile_source(&source, &source_label)
            .with_context(|| format!("failed compiling spec `{source_label}` for quorum seal"))?;
        let wasm_digest = blake3_digest(&compiled.primary_wasm);
        let spec_digest = compiled.spec.compute_digest()?;
        let res_uri = args
            .resource
            .clone()
            .unwrap_or_else(|| format!("caisson://spec/{}", compiled.spec.spec_id));
        let summary = format!(
            "Approve CAISSON {} ({}): {} | artifact={} | spec={}",
            compiled.spec.spec_id,
            compiled.spec.name,
            compiled.spec.predicate_summary,
            wasm_digest,
            spec_digest
        );
        (
            wasm_digest,
            Some(spec_digest),
            res_uri,
            summary,
            vec![
                "caisson:forge-bee".to_owned(),
                "caisson:forge-declassifier".to_owned(),
            ],
        )
    } else if let Some(ref digest) = args.artifact_digest {
        let trimmed = digest.trim();
        if !is_valid_blake3_digest(trimmed) {
            bail!(
                    "`--artifact-digest` must be canonical `blake3:<64-lowercase-hex>`, got `{trimmed}`"
                );
        }
        let res_uri = args
            .resource
            .clone()
            .unwrap_or_else(|| "caisson://artifact/manual".to_owned());
        let summary = format!("Approve CAISSON artifact {trimmed}");
        (
            trimmed.to_owned(),
            None,
            res_uri,
            summary,
            vec![
                "caisson:forge-bee".to_owned(),
                "caisson:forge-declassifier".to_owned(),
            ],
        )
    } else {
        bail!("must supply either `--spec <PATH>` or `--artifact-digest <blake3:...>`");
    };

    let seed_opt: Option<[u8; 32]> = match args.seed_hex {
        Some(ref hex_str) => {
            let trimmed = hex_str.trim();
            if trimmed.len() != 64 {
                bail!("`--seed-hex` must be exactly 64 hex characters");
            }
            let raw = hex::decode(trimmed).context("invalid `--seed-hex` value")?;
            let arr: [u8; 32] = raw
                .try_into()
                .map_err(|_| anyhow::anyhow!("`--seed-hex` must decode to 32 bytes"))?;
            Some(arr)
        }
        None => None,
    };

    let params = FrostQuorumSealParams {
        seal_id: None,
        action_type: ActionType::IronforgeSpecLock,
        requester_sub: args.requester,
        signers: args.signers,
        device_attestation: None,
        relying_party_origin: args.origin,
        resource_uri,
        repo_uri: None,
        base_anchor_sha: None,
        target_commit_sha: None,
        build_trust_bundle_digest: None,
        delta_summary_wysiwys: wysiwys,
        allowed_tools,
        forbidden_sinks: vec!["ai:spec-authoring".to_owned()],
        behavioral_deltas: vec!["CAISSON_HUMAN_QUORUM_APPROVAL".to_owned()],
        issued_at,
        ttl_sec: args.ttl_sec,
        rekor_log_index: None,
    };

    let minted = mint_frost_2of3_quorum_seal(&params, seed_opt)
        .context("failed minting RFC 9591 FROST 2-of-3 IntentSeal/v1")?;

    write_json_pretty_safe(&args.out, &minted.seal, "IntentSeal/v1 JSON")?;

    let pubkey_path = args
        .out_pubkey
        .unwrap_or_else(|| companion_pubkey_path(&args.out));
    let pubkey_content = format!("{}\n", minted.group_verifying_key_hex);
    write_bytes_safe(
        &pubkey_path,
        pubkey_content.as_bytes(),
        "FROST group verifying key",
    )?;

    let report = SealMintFrostReport {
        schema: "caisson.seal.mint.report/v1",
        seal_id: minted.seal.seal_id.clone(),
        seal_path: args.out.display().to_string(),
        pubkey_path: pubkey_path.display().to_string(),
        group_verifying_key_hex: minted.group_verifying_key_hex,
        group_keyid: minted.group_keyid,
        device_attestation: minted.seal.requester.device_attestation,
        artifact_blake3,
        spec_blake3,
        iat: minted.seal.iat,
        exp: minted.seal.exp,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} Minted RFC 9591 FROST 2-of-3 IntentSeal/v1",
            "[SEAL]".green().bold()
        );
        println!("  Seal ID:       {}", report.seal_id.bold());
        println!("  Seal file:     {}", report.seal_path.cyan());
        println!(
            "  FROST pubkey:  {} ({})",
            report.pubkey_path.cyan(),
            report.group_verifying_key_hex
        );
        println!("  OOB device:    {}", report.device_attestation);
        println!("  Artifact pin:  {}", report.artifact_blake3);
    }

    Ok(())
}

/// Runs `caisson seal verify`.
pub fn run_verify(
    seal_file: &Path,
    pubkey: Option<&str>,
    expected_artifact: Option<&str>,
    expected_origin: Option<&str>,
    now: Option<u64>,
    json: bool,
) -> Result<()> {
    let raw = read_string_safe(seal_file, MAX_SPEC_READ_BYTES, "IntentSeal/v1 JSON")?;
    let seal: IntentSealV1 = serde_json::from_str(&raw)
        .with_context(|| format!("invalid IntentSeal/v1 JSON in `{}`", seal_file.display()))?;

    let (resolver, vk_hex) = resolve_seal_key_resolver(&seal, seal_file, pubkey)?;
    let now_ts = now.unwrap_or_else(current_unix_secs);

    let verified = if let Some(artifact_digest) = expected_artifact {
        verify_publication_quorum_with_policy(
            &seal,
            &resolver,
            Some(now_ts),
            30,
            expected_origin,
            artifact_digest,
            None,
        )
        .context("IntentSeal/v1 publication quorum verification failed")?
    } else {
        if seal.action_tier == ActionTier::Tier0Quorum {
            validate_oob_device_attestation(&seal.requester.device_attestation)
                .context("IntentSeal/v1 off-workstation OOB device attestation failed")?;
        }
        verify_intent_seal_with_origin(&seal, &resolver, Some(now_ts), 30, expected_origin)
            .context("IntentSeal/v1 cryptographic verification failed")?
    };

    let report = SealVerifyReport {
        schema: "caisson.seal.verify.report/v1",
        status: "verified",
        seal_id: verified.seal_id,
        action_tier: format!("{:?}", verified.action_tier),
        action_type: format!("{:?}", verified.action_type),
        scheme: format!("{:?}", verified.scheme),
        verified_signers: verified.verified_signers,
        constraint_digest: verified.constraint_digest,
        signing_payload_digest: verified.signing_payload_digest,
        relying_party_origin: verified.relying_party_origin,
        resource_uri: verified.resource_uri,
        verifying_key_hex: vk_hex,
        iat: verified.iat,
        exp: verified.exp,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{} IntentSeal/v1 verified ({})",
            "[VERIFIED]".green().bold(),
            report.scheme.cyan()
        );
        println!("  Seal ID:    {}", report.seal_id.bold());
        println!("  Signers:    {}", report.verified_signers.join(", "));
        println!("  Origin:     {}", report.relying_party_origin);
        println!("  Resource:   {}", report.resource_uri);
        println!("  Digest:     {}", report.signing_payload_digest);
    }

    Ok(())
}
