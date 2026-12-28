//! End-to-end integration tests for the `caisson` CLI binary across all 11 subcommands,
//! fail-closed error paths, symlink & macOS-style symlinked-parent safety, DSSE pinning,
//! `BoresightPovSeedV1`, `caisson demo --json`, and `caisson bench --json`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use caisson_protocol::{
    blake3_digest, sign_bundle_dsse, verify_bundle_dsse, BuildTrustBundlePredicate,
    BuildTrustBundleStatement, BulkheadHandoff, CaplockHandoff, CognitiveSlsa, DsseEnvelope,
    EuCra2027Dossier, ExpectedServiceEdge, KevSymbolEntry, SharedDaemonProfile,
    StaticDsseKeyResolver, Subject, BORESIGHT_POV_SEED_SCHEMA_V1, BUILD_TRUST_BUNDLE_PREDICATE_V1,
    CAISSON_DUAL_LINEAGE_CERT_FORMAT, IN_TOTO_STATEMENT_V1, SPEC_AUTHORITY_POLICY_NO_AI,
};
use caisson_sign::load_signing_key_strict;
use serde_json::Value;
use tempfile::TempDir;

const CAISSON_BIN: &str = env!("CARGO_BIN_EXE_caisson");
const TEST_NOW_UNIX: u64 = 1_798_405_200; // 2026-12-27T21:00:00Z

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("resolve caisson workspace root")
}

fn example_path(rel: &str) -> PathBuf {
    repo_root().join("examples").join(rel)
}

fn run_caisson(args: &[&str]) -> Output {
    Command::new(CAISSON_BIN)
        .current_dir(repo_root())
        .args(args)
        .output()
        .expect("execute caisson binary")
}

fn run_caisson_in(cwd: &Path, args: &[&str]) -> Output {
    Command::new(CAISSON_BIN)
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("execute caisson binary")
}

fn parse_stdout_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "failed parsing stdout JSON ({e}); status={:?}\nstdout:\n{text}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn assert_ok(out: &Output, label: &str) {
    assert!(
        out.status.success(),
        "{label} failed with {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_version_and_help_list_all_11_subcommands() {
    let ver = run_caisson(&["--version"]);
    assert_ok(&ver, "--version");
    let ver_str = String::from_utf8_lossy(&ver.stdout);
    let expected_ver = format!("caisson {}", env!("CARGO_PKG_VERSION"));
    assert!(ver_str.contains(&expected_ver), "got `{ver_str}`");

    let help = run_caisson(&["--help"]);
    assert_ok(&help, "--help");
    let help_str = String::from_utf8_lossy(&help.stdout);
    for cmd in [
        "init",
        "compile",
        "verify",
        "test",
        "forge-bee",
        "forge-declassifier",
        "verify-bee",
        "verify-declassifier",
        "mcp",
        "doctor",
        "demo",
        "bench",
        "seal",
    ] {
        assert!(help_str.contains(cmd), "missing subcommand `{cmd}` in help");
    }
}

#[test]
fn cli_doctor_json_reports_ready_schema() {
    let out = run_caisson(&["doctor", "--json"]);
    assert_ok(&out, "doctor --json");
    let v = parse_stdout_json(&out);
    assert_eq!(v["schema"], "caisson.doctor.report/v1");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["status"], "ready");
    assert_eq!(v["pure_rust_wasm_ready"], true);
    assert_eq!(v["no_std_intentseal_ready"], true);
    assert_eq!(v["unsafe_code_forbidden"], true);
    assert_eq!(v["runtime_llm_in_tcb"], false);
    assert_eq!(v["jail_readiness"]["mock_mode_ready"], true);
}

#[test]
fn cli_doctor_with_explicit_pin_manifest() {
    let pin = repo_root().join("plugins/ftlc.pin.toml");
    let pin_s = pin.to_string_lossy().into_owned();
    let out = run_caisson(&["doctor", "--pin", &pin_s, "--json"]);
    assert_ok(&out, "doctor --pin");
    let v = parse_stdout_json(&out);
    assert_eq!(v["jail_readiness"]["pin_manifest_valid"], true);
}

#[test]
fn cli_init_scaffolds_compilable_workspace_and_respects_force() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("starter-ws");
    let ws_s = ws.to_string_lossy().into_owned();

    let out = run_caisson(&["init", &ws_s, "--json"]);
    assert_ok(&out, "init");
    let v = parse_stdout_json(&out);
    assert_eq!(v["schema"], "caisson.init.report/v1");
    assert_eq!(v["files_created"].as_array().expect("files").len(), 3);

    let guard_path = ws.join("guards/starter_tls_guard.csn");
    let c7_path = ws.join("declassifiers/starter_c7_declassifier.csn");
    let readme_path = ws.join("README.md");
    assert!(guard_path.is_file());
    assert!(c7_path.is_file());
    assert!(readme_path.is_file());

    // Second init without --force must fail closed.
    let second = run_caisson(&["init", &ws_s, "--json"]);
    assert!(
        !second.status.success(),
        "duplicate init must fail without --force"
    );

    // With --force it overwrites cleanly.
    let forced = run_caisson(&["init", &ws_s, "--force", "--json"]);
    assert_ok(&forced, "init --force");

    // Compile both starter templates immediately to prove they are valid LangSec specs.
    let out_guard = tmp.path().join("out-guard");
    let c1 = run_caisson(&[
        "compile",
        &guard_path.to_string_lossy(),
        "--out-dir",
        &out_guard.to_string_lossy(),
        "--json",
    ]);
    assert_ok(&c1, "compile starter guard");
    assert_eq!(parse_stdout_json(&c1)["status"], "compiled");

    let out_c7 = tmp.path().join("out-c7");
    let c2 = run_caisson(&[
        "compile",
        &c7_path.to_string_lossy(),
        "--out-dir",
        &out_c7.to_string_lossy(),
        "--json",
    ]);
    assert_ok(&c2, "compile starter declassifier");
    assert_eq!(parse_stdout_json(&c2)["status"], "compiled");
}

#[test]
fn cli_compile_tls_guard_emits_all_expected_artifacts() {
    let tmp = TempDir::new().expect("tempdir");
    let out_dir = tmp.path().join("tls-out");
    let spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");

    let out = run_caisson(&[
        "compile",
        &spec.to_string_lossy(),
        "--out-dir",
        &out_dir.to_string_lossy(),
        "--jail-mode",
        "mock",
        "--json",
    ]);
    assert_ok(&out, "compile tls guard");
    let v = parse_stdout_json(&out);
    assert_eq!(v["schema"], "caisson.compile.report/v1");
    assert_eq!(v["status"], "compiled");
    assert_eq!(v["facts_certified"], true);
    assert_eq!(v["sarif_findings_count"], 0);

    let wasm_path = PathBuf::from(v["outputs"]["wasm"].as_str().expect("wasm output"));
    let sec_wasm = PathBuf::from(
        v["outputs"]["secondary_wasm"]
            .as_str()
            .expect("secondary wasm output"),
    );
    let cpp_path = PathBuf::from(v["outputs"]["cpp"].as_str().expect("cpp output"));
    let facts_path = PathBuf::from(v["outputs"]["facts"].as_str().expect("facts output"));
    let sbm_path = PathBuf::from(v["outputs"]["sbm"].as_str().expect("sbm output"));
    let sarif_path = PathBuf::from(v["outputs"]["sarif"].as_str().expect("sarif output"));

    for p in [
        &wasm_path,
        &sec_wasm,
        &cpp_path,
        &facts_path,
        &sbm_path,
        &sarif_path,
    ] {
        assert!(p.is_file(), "missing artifact `{}`", p.display());
    }
    assert_ne!(
        fs::read(&wasm_path).expect("read wasm"),
        fs::read(&sec_wasm).expect("read secondary wasm"),
        "dual lineages must be structurally distinct"
    );

    let facts_json: Value =
        serde_json::from_str(&fs::read_to_string(&facts_path).expect("read facts")).expect("json");
    assert_eq!(facts_json["certified"], true);
    assert_eq!(facts_json["zero_syscalls"], true);
    assert_eq!(facts_json["acyclic_call_graph"], true);
}

#[test]
fn cli_compile_caisson_cpp_and_http_smuggling_examples_succeed() {
    let tmp = TempDir::new().expect("tempdir");

    for (name, rel) in [
        (
            "cpp-tls",
            "guards/cve_2026_41022_tls_clienthello.caisson.cpp",
        ),
        ("http", "guards/cve_2026_51904_http_smuggling.csn"),
    ] {
        let out_dir = tmp.path().join(name);
        let spec = example_path(rel);
        let out = run_caisson(&[
            "compile",
            &spec.to_string_lossy(),
            "--out-dir",
            &out_dir.to_string_lossy(),
            "--json",
        ]);
        assert_ok(&out, name);
        let v = parse_stdout_json(&out);
        assert_eq!(v["status"], "compiled");
        assert_eq!(v["facts_certified"], true);
    }
}

#[test]
fn cli_compile_unsafe_fixture_rejects_with_sarif_rules() {
    let tmp = TempDir::new().expect("tempdir");
    let out_dir = tmp.path().join("unsafe-out");
    let spec = example_path("unsafe_rejected/malicious_pointer_and_load.csn");

    let out = run_caisson(&[
        "compile",
        &spec.to_string_lossy(),
        "--out-dir",
        &out_dir.to_string_lossy(),
        "--json",
    ]);
    assert!(
        !out.status.success(),
        "unsafe fixture MUST fail closed with non-zero exit"
    );
    let v = parse_stdout_json(&out);
    assert_eq!(v["schema"], "caisson.compile.report/v1");
    assert_eq!(v["status"], "rejected");
    let rules: Vec<String> = v["sarif_rule_ids"]
        .as_array()
        .expect("sarif_rule_ids")
        .iter()
        .filter_map(|x| x.as_str().map(str::to_owned))
        .collect();
    for expected in [
        "CAISSON-DSL-001",
        "CAISSON-DSL-002",
        "CAISSON-DSL-003",
        "CAISSON-DSL-004",
        "CAISSON-DSL-005",
        "CAISSON-DSL-006",
        "CAISSON-DSL-008",
    ] {
        assert!(
            rules.iter().any(|r| r == expected),
            "expected `{expected}` in {rules:?}"
        );
    }

    let sarif_path = out_dir.join("check.sarif");
    assert!(
        sarif_path.is_file(),
        "check.sarif must be emitted on rejection"
    );
    let sarif: Value =
        serde_json::from_str(&fs::read_to_string(&sarif_path).expect("read sarif")).expect("json");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .expect("rules")
            .len(),
        8
    );
}

#[test]
fn cli_verify_spec_full_plane_b_and_writes_sarif() {
    let tmp = TempDir::new().expect("tempdir");
    let sarif_path = tmp.path().join("verify.sarif");
    let spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");

    let out = run_caisson(&[
        "verify",
        &spec.to_string_lossy(),
        "--mutants",
        "80",
        "--cohort",
        "10000",
        "--sarif",
        &sarif_path.to_string_lossy(),
        "--json",
    ]);
    assert_ok(&out, "verify spec");
    let v = parse_stdout_json(&out);
    assert_eq!(v["schema"], "caisson.verify.report/v1");
    assert_eq!(v["status"], "verified");
    assert_eq!(v["mode"], "full_plane_b");
    assert_eq!(v["proof_receipt"]["zero_bit_divergence"], true);
    assert_eq!(v["proof_receipt"]["vacuity_families_killed"], 8);
    assert_eq!(v["proof_receipt"]["pov_mutants_run"], 80);
    assert_eq!(v["proof_receipt"]["pov_bypasses"], 0);
    assert_eq!(v["proof_receipt"]["benign_samples_tested"], 10_000);
    assert_eq!(v["proof_receipt"]["benign_divergence_pct"], 0.0);
    assert!(
        v["proof_receipt"]["linearity_ratio_2n_over_n"]
            .as_f64()
            .expect("ratio")
            <= 2.2
    );
    assert!(sarif_path.is_file());
}

#[test]
fn cli_verify_accepts_boresight_pov_seed() {
    let tmp = TempDir::new().expect("tempdir");
    let seed_path = tmp.path().join("boresight_seed.json");
    let seed_json = serde_json::json!({
        "schema": BORESIGHT_POV_SEED_SCHEMA_V1,
        "cve_id": "CVE-2026-41022",
        "disclosure_date": "2026-12-18",
        "kev_catalog_entry": true,
        "target_purl": "pkg:deb/debian/openssl@3.0.11",
        "nuclei_request_templates": ["16030300050100000103"],
        "h1_bypass_mutations": ["oversized-tls-ext-8192"],
        "suggested_max_input_bytes": 16384
    });
    fs::write(
        &seed_path,
        serde_json::to_string_pretty(&seed_json).expect("json"),
    )
    .expect("write seed");

    let spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");
    let out = run_caisson(&[
        "verify",
        &spec.to_string_lossy(),
        "--mutants",
        "80",
        "--boresight-seed",
        &seed_path.to_string_lossy(),
        "--json",
    ]);
    assert_ok(&out, "verify with boresight seed");
    let v = parse_stdout_json(&out);
    assert_eq!(v["status"], "verified");
    assert_eq!(v["proof_receipt"]["pov_mutants_killed"], 80);
}

#[test]
fn cli_verify_standalone_wasm_passes_valid_and_rejects_invalid() {
    let tmp = TempDir::new().expect("tempdir");
    let out_dir = tmp.path().join("compiled");
    let spec = example_path("declassifiers/mcp_github_issue_declassifier.csn");

    let comp = run_caisson(&[
        "compile",
        &spec.to_string_lossy(),
        "--out-dir",
        &out_dir.to_string_lossy(),
        "--json",
    ]);
    assert_ok(&comp, "compile c7");
    let wasm_path = parse_stdout_json(&comp)["outputs"]["wasm"]
        .as_str()
        .expect("wasm path")
        .to_owned();

    let verify_ok = run_caisson(&["verify", &wasm_path, "--json"]);
    assert_ok(&verify_ok, "verify compiled c7 wasm");
    let ok_json = parse_stdout_json(&verify_ok);
    assert_eq!(ok_json["status"], "verified");
    assert_eq!(ok_json["mode"], "wasm_bytecode_gate");
    assert_eq!(ok_json["guard_kind"], "CAPLOCK_C7_DECLASSIFIER");
    assert_eq!(ok_json["wasm_gate"]["import_count"], 0);

    // Corrupt Wasm bytes -> must fail closed and emit SARIF.
    let bad_wasm = tmp.path().join("bad.wasm");
    let bad_sarif = tmp.path().join("bad.sarif");
    fs::write(&bad_wasm, b"\x00asm\x01\x00\x00\x00\xff\xff\xff").expect("write bad wasm");
    let verify_bad = run_caisson(&[
        "verify",
        &bad_wasm.to_string_lossy(),
        "--sarif",
        &bad_sarif.to_string_lossy(),
        "--json",
    ]);
    assert!(
        !verify_bad.status.success(),
        "corrupt wasm must fail closed"
    );
    assert_eq!(parse_stdout_json(&verify_bad)["status"], "rejected");
    assert!(bad_sarif.is_file());
}

#[test]
fn cli_verify_unsafe_fixture_rejects_and_writes_sarif() {
    let tmp = TempDir::new().expect("tempdir");
    let sarif_path = tmp.path().join("unsafe-verify.sarif");
    let spec = example_path("unsafe_rejected/malicious_pointer_and_load.csn");

    let out = run_caisson(&[
        "verify",
        &spec.to_string_lossy(),
        "--sarif",
        &sarif_path.to_string_lossy(),
        "--json",
    ]);
    assert!(!out.status.success(), "verify unsafe fixture must reject");
    let v = parse_stdout_json(&out);
    assert_eq!(v["status"], "rejected");
    assert!(v["sarif_findings_count"].as_u64().expect("count") >= 7);
    assert!(sarif_path.is_file());
}

#[test]
fn cli_seal_keygen_0600_mint_frost_and_verify_roundtrip() {
    let tmp = TempDir::new().expect("tempdir");
    let key_path = tmp.path().join("pub.key");
    let pub_path = tmp.path().join("pub.pub");

    let kg = run_caisson(&[
        "seal",
        "keygen",
        "--out-key",
        &key_path.to_string_lossy(),
        "--out-pubkey",
        &pub_path.to_string_lossy(),
        "--json",
    ]);
    assert_ok(&kg, "seal keygen");
    let kg_v = parse_stdout_json(&kg);
    assert_eq!(kg_v["schema"], "caisson.seal.keygen.report/v1");
    assert_eq!(kg_v["private_key_mode"], "0600");
    assert_eq!(kg_v["public_key_hex"].as_str().expect("pk hex").len(), 64);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&key_path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "private key must have strict 0600 mode");
    }

    let seal_path = tmp.path().join("quorum-seal.json");
    let spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");
    let now_s = TEST_NOW_UNIX.to_string();
    let mint = run_caisson(&[
        "seal",
        "mint-frost",
        "--spec",
        &spec.to_string_lossy(),
        "--out",
        &seal_path.to_string_lossy(),
        "--now",
        &now_s,
        "--seed-hex",
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        "--json",
    ]);
    assert_ok(&mint, "seal mint-frost");
    let mint_v = parse_stdout_json(&mint);
    assert_eq!(mint_v["schema"], "caisson.seal.mint.report/v1");
    assert!(mint_v["device_attestation"]
        .as_str()
        .expect("attestation")
        .starts_with("oob-fido2-screen-token:"));
    let artifact_digest = mint_v["artifact_blake3"].as_str().expect("artifact digest");
    let frost_vk_hex = mint_v["group_verifying_key_hex"]
        .as_str()
        .expect("frost vk");

    // Verify using companion `.pub` sidecar automatically.
    let v1 = run_caisson(&[
        "seal",
        "verify",
        &seal_path.to_string_lossy(),
        "--expected-artifact",
        artifact_digest,
        "--now",
        &now_s,
        "--json",
    ]);
    assert_ok(&v1, "seal verify companion pub");
    assert_eq!(parse_stdout_json(&v1)["status"], "verified");

    // Verify using explicit hex pubkey.
    let v2 = run_caisson(&[
        "seal",
        "verify",
        &seal_path.to_string_lossy(),
        "--pubkey",
        frost_vk_hex,
        "--expected-artifact",
        artifact_digest,
        "--now",
        &now_s,
        "--json",
    ]);
    assert_ok(&v2, "seal verify explicit hex");
    assert_eq!(parse_stdout_json(&v2)["scheme"], "FrostEd25519Sha512");
}

#[test]
fn cli_seal_verify_rejects_wrong_pubkey_and_tampered_seal() {
    let tmp = TempDir::new().expect("tempdir");
    let seal_path = tmp.path().join("seal.json");
    let spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");
    let now_s = TEST_NOW_UNIX.to_string();

    let mint = run_caisson(&[
        "seal",
        "mint-frost",
        "--spec",
        &spec.to_string_lossy(),
        "--out",
        &seal_path.to_string_lossy(),
        "--now",
        &now_s,
        "--json",
    ]);
    assert_ok(&mint, "mint");

    // Wrong pubkey -> must reject.
    let wrong_key_path = tmp.path().join("other.key");
    let wrong_pub_path = tmp.path().join("other.pub");
    assert_ok(
        &run_caisson(&[
            "seal",
            "keygen",
            "--out-key",
            &wrong_key_path.to_string_lossy(),
            "--out-pubkey",
            &wrong_pub_path.to_string_lossy(),
        ]),
        "other keygen",
    );
    let bad_pk = run_caisson(&[
        "seal",
        "verify",
        &seal_path.to_string_lossy(),
        "--pubkey",
        &wrong_pub_path.to_string_lossy(),
        "--now",
        &now_s,
    ]);
    assert!(
        !bad_pk.status.success(),
        "wrong pubkey must fail verification"
    );

    // Tamper with WYSIWYS text -> must reject.
    let mut seal_json: Value =
        serde_json::from_str(&fs::read_to_string(&seal_path).expect("read")).expect("json");
    seal_json["constraints"]["delta_summary_wysiwys"] = Value::String("TAMPERED".to_owned());
    let tampered = tmp.path().join("tampered.json");
    fs::write(
        &tampered,
        serde_json::to_string_pretty(&seal_json).expect("json"),
    )
    .expect("write");
    let bad_tamper = run_caisson(&[
        "seal",
        "verify",
        &tampered.to_string_lossy(),
        "--pubkey",
        &format!("{}.pub", seal_path.display()),
        "--now",
        &now_s,
    ]);
    assert!(
        !bad_tamper.status.success(),
        "tampered seal must fail verification"
    );
}

#[test]
fn cli_forge_bee_and_verify_bee_full_e2e_lifecycle() {
    let tmp = TempDir::new().expect("tempdir");
    let key_path = tmp.path().join("publisher.key");
    let pub_path = tmp.path().join("publisher.pub");
    let seal_path = tmp.path().join("bee-seal.json");
    let bee_path = tmp.path().join("cve-2026-41022.bee.tar");
    let pl_path = tmp.path().join("proof.lock.json");
    let sbom_path = tmp.path().join("sbom.cdx.json");
    let cert_path = tmp.path().join("formal-cert.json");
    let spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");
    let now_s = TEST_NOW_UNIX.to_string();

    assert_ok(
        &run_caisson(&[
            "seal",
            "keygen",
            "--out-key",
            &key_path.to_string_lossy(),
            "--out-pubkey",
            &pub_path.to_string_lossy(),
        ]),
        "keygen",
    );
    assert_ok(
        &run_caisson(&[
            "seal",
            "mint-frost",
            "--spec",
            &spec.to_string_lossy(),
            "--out",
            &seal_path.to_string_lossy(),
            "--now",
            &now_s,
        ]),
        "mint-frost",
    );

    let forge = run_caisson(&[
        "forge-bee",
        &spec.to_string_lossy(),
        "--out-bee",
        &bee_path.to_string_lossy(),
        "--ttl-days",
        "14",
        "--mutants",
        "80",
        "--cohort",
        "10000",
        "--intent-seal",
        &seal_path.to_string_lossy(),
        "--key",
        &key_path.to_string_lossy(),
        "--out-prooflock",
        &pl_path.to_string_lossy(),
        "--out-sbom",
        &sbom_path.to_string_lossy(),
        "--out-cert",
        &cert_path.to_string_lossy(),
        "--now",
        &now_s,
        "--json",
    ]);
    assert_ok(&forge, "forge-bee");
    let fv = parse_stdout_json(&forge);
    assert_eq!(fv["schema"], "caisson.forge_bee.report/v1");
    assert_eq!(fv["status"], "forged");
    assert_eq!(fv["cve_id"], "CVE-2026-41022");
    assert_eq!(fv["ttl_days"], 14);
    assert!(bee_path.is_file());
    assert!(pl_path.is_file());
    assert!(sbom_path.is_file());
    assert!(cert_path.is_file());

    // Validate emitted ProofLockV1, FormalCertificateV1, and CycloneDX 1.6 schemas.
    let pl: Value = serde_json::from_str(&fs::read_to_string(&pl_path).expect("pl")).expect("json");
    assert_eq!(pl["spec_authority_policy"], SPEC_AUTHORITY_POLICY_NO_AI);
    let cert: Value =
        serde_json::from_str(&fs::read_to_string(&cert_path).expect("cert")).expect("json");
    assert_eq!(cert["certificate_format"], CAISSON_DUAL_LINEAGE_CERT_FORMAT);
    let sbom: Value =
        serde_json::from_str(&fs::read_to_string(&sbom_path).expect("sbom")).expect("json");
    assert_eq!(sbom["bomFormat"], "CycloneDX");
    assert_eq!(sbom["specVersion"], "1.6");

    // Offline verify-bee via `.pub` path AND raw 64-hex string.
    let vb1 = run_caisson(&[
        "verify-bee",
        &bee_path.to_string_lossy(),
        "--pubkey",
        &pub_path.to_string_lossy(),
        "--now",
        &now_s,
        "--json",
    ]);
    assert_ok(&vb1, "verify-bee file pubkey");
    let vb1_v = parse_stdout_json(&vb1);
    assert_eq!(vb1_v["schema"], "caisson.verify_bee.report/v1");
    assert_eq!(vb1_v["status"], "verified");
    assert_eq!(vb1_v["wasm_gate_passed"], true);
    assert_eq!(vb1_v["wasm_import_count"], 0);

    let pub_hex = fs::read_to_string(&pub_path)
        .expect("read pub")
        .trim()
        .to_owned();
    let vb2 = run_caisson(&[
        "verify-bee",
        &bee_path.to_string_lossy(),
        "--pubkey",
        &pub_hex,
        "--now",
        &now_s,
        "--json",
    ]);
    assert_ok(&vb2, "verify-bee hex pubkey");
    assert_eq!(parse_stdout_json(&vb2)["status"], "verified");

    // Expired timestamp -> verify-bee MUST fail closed!
    let expired_now = (TEST_NOW_UNIX + 15 * 86_400).to_string();
    let vb_exp = run_caisson(&[
        "verify-bee",
        &bee_path.to_string_lossy(),
        "--pubkey",
        &pub_hex,
        "--now",
        &expired_now,
    ]);
    assert!(
        !vb_exp.status.success(),
        "expired .bee archive MUST fail verification"
    );
}

#[test]
fn cli_forge_bee_fails_closed_without_intent_seal_or_excess_ttl() {
    let tmp = TempDir::new().expect("tempdir");
    let key_path = tmp.path().join("pub.key");
    let seal_path = tmp.path().join("seal.json");
    let bee_path = tmp.path().join("out.bee.tar");
    let spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");
    let now_s = TEST_NOW_UNIX.to_string();

    assert_ok(
        &run_caisson(&["seal", "keygen", "--out-key", &key_path.to_string_lossy()]),
        "keygen",
    );

    // Missing --intent-seal MUST fail closed under NO_AI_AUTHORED_SPECS.
    let no_seal = run_caisson(&[
        "forge-bee",
        &spec.to_string_lossy(),
        "--out-bee",
        &bee_path.to_string_lossy(),
        "--key",
        &key_path.to_string_lossy(),
        "--now",
        &now_s,
    ]);
    assert!(
        !no_seal.status.success(),
        "missing --intent-seal must fail closed"
    );
    assert!(
        String::from_utf8_lossy(&no_seal.stderr).contains("NO_AI_AUTHORED_SPECS"),
        "expected NO_AI_AUTHORED_SPECS error"
    );

    // TTL > 14 days MUST fail closed.
    assert_ok(
        &run_caisson(&[
            "seal",
            "mint-frost",
            "--spec",
            &spec.to_string_lossy(),
            "--out",
            &seal_path.to_string_lossy(),
            "--now",
            &now_s,
        ]),
        "mint-frost",
    );
    let bad_ttl = run_caisson(&[
        "forge-bee",
        &spec.to_string_lossy(),
        "--out-bee",
        &bee_path.to_string_lossy(),
        "--ttl-days",
        "15",
        "--mutants",
        "80",
        "--intent-seal",
        &seal_path.to_string_lossy(),
        "--key",
        &key_path.to_string_lossy(),
        "--now",
        &now_s,
    ]);
    assert!(!bad_ttl.status.success(), "ttl_days > 14 MUST fail closed");
}

#[test]
fn cli_forge_declassifier_pins_trust_bundle_dsse_and_verifies_offline() {
    let tmp = TempDir::new().expect("tempdir");
    let key_path = tmp.path().join("pub.key");
    let pub_path = tmp.path().join("pub.pub");
    let seal_path = tmp.path().join("c7-seal.json");
    let wasm_path = tmp.path().join("c7.wasm");
    let manifest_path = tmp.path().join("c7.manifest.json");
    let in_bundle_path = tmp.path().join("in-bundle.dsse.json");
    let out_bundle_path = tmp.path().join("out-bundle.dsse.json");
    let spec = example_path("declassifiers/mcp_github_issue_declassifier.csn");
    let now_s = TEST_NOW_UNIX.to_string();

    assert_ok(
        &run_caisson(&[
            "seal",
            "keygen",
            "--out-key",
            &key_path.to_string_lossy(),
            "--out-pubkey",
            &pub_path.to_string_lossy(),
        ]),
        "keygen",
    );
    assert_ok(
        &run_caisson(&[
            "seal",
            "mint-frost",
            "--spec",
            &spec.to_string_lossy(),
            "--out",
            &seal_path.to_string_lossy(),
            "--now",
            &now_s,
        ]),
        "mint-frost c7",
    );

    // Create a valid incoming signed BuildTrustBundle/v1 DSSE envelope.
    let sk = load_signing_key_strict(&key_path).expect("load sk");
    let initial_stmt = sample_trust_bundle_statement();
    let initial_dsse = sign_bundle_dsse(&initial_stmt, &sk).expect("sign initial dsse");
    fs::write(
        &in_bundle_path,
        serde_json::to_string_pretty(&initial_dsse).expect("json"),
    )
    .expect("write initial dsse");

    let forge = run_caisson(&[
        "forge-declassifier",
        &spec.to_string_lossy(),
        "--out-wasm",
        &wasm_path.to_string_lossy(),
        "--out-manifest",
        &manifest_path.to_string_lossy(),
        "--trust-bundle",
        &in_bundle_path.to_string_lossy(),
        "--trust-bundle-pubkey",
        &pub_path.to_string_lossy(),
        "--out-trust-bundle",
        &out_bundle_path.to_string_lossy(),
        "--mutants",
        "80",
        "--cohort",
        "10000",
        "--intent-seal",
        &seal_path.to_string_lossy(),
        "--key",
        &key_path.to_string_lossy(),
        "--now",
        &now_s,
        "--json",
    ]);
    assert_ok(&forge, "forge-declassifier");
    let fv = parse_stdout_json(&forge);
    assert_eq!(fv["schema"], "caisson.forge_declassifier.report/v1");
    assert_eq!(fv["status"], "forged");
    assert_eq!(fv["wasi_import_count"], 0);
    assert_eq!(
        fv["pin_uri"],
        "caisson://declassifier/c7-mcp-github-issue-v1"
    );
    assert!(fv["updated_mcp_root"].is_string());

    // Offline verify-declassifier.
    let vd = run_caisson(&[
        "verify-declassifier",
        &manifest_path.to_string_lossy(),
        "--wasm",
        &wasm_path.to_string_lossy(),
        "--pubkey",
        &pub_path.to_string_lossy(),
        "--now",
        &now_s,
        "--json",
    ]);
    assert_ok(&vd, "verify-declassifier");
    let vdv = parse_stdout_json(&vd);
    assert_eq!(vdv["schema"], "caisson.verify_declassifier.report/v1");
    assert_eq!(vdv["status"], "verified");
    assert_eq!(vdv["wasm_import_count"], 0);
    assert_eq!(vdv["wasm_gate_passed"], true);

    // Independently verify the updated BuildTrustBundle/v1 DSSE PAE envelope contains the pin!
    let updated_dsse: DsseEnvelope =
        serde_json::from_str(&fs::read_to_string(&out_bundle_path).expect("read dsse"))
            .expect("parse dsse");
    let mut resolver = StaticDsseKeyResolver::new();
    let _ = resolver.insert_verifying_key(sk.verifying_key().to_bytes());
    let verified_bundle = verify_bundle_dsse(&updated_dsse, &resolver).expect("verify dsse");
    let pinned_digest = verified_bundle
        .statement
        .predicate
        .caplock_handoff
        .pinned_mcp_manifests
        .get("caisson://declassifier/c7-mcp-github-issue-v1")
        .expect("declassifier pin must exist in BuildTrustBundle");
    assert_eq!(pinned_digest, fv["wasm_blake3"].as_str().expect("hash"));

    // Tampered .wasm -> verify-declassifier MUST fail closed!
    let tampered_wasm = tmp.path().join("tampered.wasm");
    let mut bytes = fs::read(&wasm_path).expect("read wasm");
    if let Some(last) = bytes.last_mut() {
        *last ^= 0xFF;
    }
    fs::write(&tampered_wasm, bytes).expect("write tampered");
    let bad = run_caisson(&[
        "verify-declassifier",
        &manifest_path.to_string_lossy(),
        "--wasm",
        &tampered_wasm.to_string_lossy(),
        "--pubkey",
        &pub_path.to_string_lossy(),
        "--now",
        &now_s,
    ]);
    assert!(
        !bad.status.success(),
        "tampered declassifier .wasm MUST fail verification"
    );
}

#[cfg(unix)]
#[test]
fn cli_refuses_leaf_symlinks_and_dangling_parent_symlinks() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let real_file = tmp.path().join("real.txt");
    fs::write(&real_file, "do-not-overwrite").expect("write real");

    // 1. Leaf symlink output refusal on `seal keygen`.
    let leaf_sym = tmp.path().join("key-link.key");
    symlink(&real_file, &leaf_sym).expect("symlink leaf");
    let res = run_caisson(&["seal", "keygen", "--out-key", &leaf_sym.to_string_lossy()]);
    assert!(
        !res.status.success(),
        "seal keygen must refuse leaf symlink"
    );
    assert_eq!(
        fs::read_to_string(&real_file).expect("read"),
        "do-not-overwrite"
    );

    // 2. Leaf symlink directory refusal on `compile --out-dir`.
    let real_dir = tmp.path().join("real-dir");
    fs::create_dir(&real_dir).expect("mkdir");
    let dir_sym = tmp.path().join("out-dir-link");
    symlink(&real_dir, &dir_sym).expect("symlink dir");
    let spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");
    let comp_sym = run_caisson(&[
        "compile",
        &spec.to_string_lossy(),
        "--out-dir",
        &dir_sym.to_string_lossy(),
    ]);
    assert!(
        !comp_sym.status.success(),
        "compile --out-dir must refuse leaf symlink directory"
    );

    // 3. Dangling parent symlink refusal (`<dangling>/sub/out`).
    let dangling = tmp.path().join("dangling-link");
    symlink(tmp.path().join("does-not-exist"), &dangling).expect("dangling symlink");
    let nested_under_dangling = dangling.join("sub").join("out");
    let init_dangling = run_caisson(&["init", &nested_under_dangling.to_string_lossy()]);
    assert!(
        !init_dangling.status.success(),
        "init must refuse dangling parent symlink"
    );

    // 4. Leaf symlink input refusal on `compile`.
    let spec_sym = tmp.path().join("spec-link.csn");
    symlink(&spec, &spec_sym).expect("symlink spec");
    let out_clean = tmp.path().join("clean-out");
    let comp_in_sym = run_caisson(&[
        "compile",
        &spec_sym.to_string_lossy(),
        "--out-dir",
        &out_clean.to_string_lossy(),
    ]);
    assert!(
        !comp_in_sym.status.success(),
        "compile must refuse symlinked input spec"
    );
}

#[cfg(unix)]
#[test]
fn cli_allows_valid_symlinked_parent_dir_like_macos_tmp() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let private_tmp = tmp.path().join("private_tmp");
    fs::create_dir(&private_tmp).expect("mkdir private_tmp");
    let macos_tmp = tmp.path().join("tmp_link");
    symlink(&private_tmp, &macos_tmp).expect("symlink parent dir");

    // Writing into `<symlinked-parent>/sub-workspace` MUST succeed (matching macOS `/tmp -> /private/tmp`).
    let init_dir = macos_tmp.join("my-guards");
    assert_ok(
        &run_caisson(&["init", &init_dir.to_string_lossy(), "--json"]),
        "init under symlinked parent dir",
    );
    assert!(private_tmp
        .join("my-guards/guards/starter_tls_guard.csn")
        .is_file());

    let out_dir = macos_tmp.join("nested/compile-out");
    let spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");
    assert_ok(
        &run_caisson(&[
            "compile",
            &spec.to_string_lossy(),
            "--out-dir",
            &out_dir.to_string_lossy(),
            "--json",
        ]),
        "compile under symlinked parent dir",
    );
    assert!(private_tmp.join("nested/compile-out/facts.json").is_file());

    let key_path = macos_tmp.join("keys/pub.key");
    let seal_path = macos_tmp.join("keys/seal.json");
    assert_ok(
        &run_caisson(&["seal", "keygen", "--out-key", &key_path.to_string_lossy()]),
        "seal keygen under symlinked parent dir",
    );
    assert_ok(
        &run_caisson(&[
            "seal",
            "mint-frost",
            "--spec",
            &spec.to_string_lossy(),
            "--out",
            &seal_path.to_string_lossy(),
        ]),
        "seal mint-frost under symlinked parent dir",
    );
    assert!(private_tmp.join("keys/seal.json").is_file());
}

#[test]
fn cli_demo_json_end_to_end_works_from_isolated_cwd() {
    // Run from a brand-new empty directory outside the repo root to prove distroless / --read-only safety!
    let empty_cwd = TempDir::new().expect("tempdir");
    let out = run_caisson_in(empty_cwd.path(), &["demo", "--json"]);
    assert_ok(&out, "demo --json");
    let v = parse_stdout_json(&out);

    assert_eq!(v["schema"], "caisson.demo.report/v1");
    assert_eq!(v["status"], "passed");

    // Stage A: unsafe rejected + all 8 SARIF rules verified.
    let sa = &v["stage_a_unsafe_rejected"];
    assert_eq!(sa["rejected_fail_closed"], true);
    assert_eq!(
        sa["sarif_catalog_rule_ids"].as_array().expect("cat").len(),
        8
    );
    assert_eq!(
        sa["all_8_rules_triggered"].as_array().expect("all8").len(),
        8
    );

    // Stage B: CVE-2026-41022 .bee EnvoyWasm shield.
    let sb = &v["stage_b_bee_shield"];
    assert_eq!(sb["cve_id"], "CVE-2026-41022");
    assert_eq!(sb["lineages_structurally_distinct"], true);
    assert_eq!(sb["zero_bit_divergence"], true);
    assert_eq!(sb["facts_certified"], true);
    assert_eq!(sb["vacuity_families_killed"], 8);
    assert_eq!(sb["pov_mutants_run"], 100);
    assert_eq!(sb["pov_mutants_killed"], 100);
    assert_eq!(sb["pov_bypasses"], 0);
    assert_eq!(sb["benign_samples_tested"], 10_000);
    assert_eq!(sb["benign_divergence_pct"], 0.0);
    assert!(sb["linearity_ratio_2n_over_n"].as_f64().expect("lin") <= 2.2);
    assert_eq!(sb["offline_verify_passed"], true);
    assert_eq!(sb["live_benign_allowed"], true);
    assert_eq!(sb["live_exploit_deny_code"], 403);

    // Stage C: C7 zero-import MCP GitHub issue declassifier + DSSE pin + live JCS / prompt injection fail-closed.
    let sc = &v["stage_c_c7_declassifier"];
    assert_eq!(
        sc["pin_uri"],
        "caisson://declassifier/c7-mcp-github-issue-v1"
    );
    assert_eq!(sc["wasi_import_count"], 0);
    assert_eq!(sc["zero_bit_divergence"], true);
    assert_eq!(sc["offline_verify_passed"], true);
    assert_eq!(sc["trust_bundle_dsse_verified"], true);
    assert_eq!(
        sc["benign_reemitted_jcs"],
        r#"{"action_class":"security","label_count":3,"safe_repo_id":"xonoxitron/caisson","severity":"high"}"#
    );
    assert_eq!(sc["prompt_injection_failed_closed"], true);
    assert_eq!(sc["prompt_injection_deny_code"], 422);

    // Prove zero files were written into empty_cwd.
    assert!(
        fs::read_dir(empty_cwd.path())
            .expect("readdir")
            .next()
            .is_none(),
        "demo must leave working directory untouched (read-only container safe)"
    );
}

#[test]
fn cli_bench_json_measures_all_workloads_and_linearity() {
    let out = run_caisson(&["bench", "--iterations", "5", "--json"]);
    assert_ok(&out, "bench --json");
    let v = parse_stdout_json(&out);

    assert_eq!(v["schema"], "caisson.bench.report/v1");
    assert_eq!(v["status"], "passed");
    assert_eq!(v["iterations"], 5);
    assert!(v["compile_tls_guard"]["p50_us"].as_f64().expect("p50") > 0.0);
    assert!(v["wasmparser_gate"]["p50_us"].as_f64().expect("p50") > 0.0);
    assert!(v["wasmi_bee_guard_exec"]["p50_us"].as_f64().expect("p50") > 0.0);
    assert!(
        v["wasmi_c7_declassifier_exec"]["p50_us"]
            .as_f64()
            .expect("p50")
            > 0.0
    );
    assert!(v["wasmi_bee_guard_fuel"].as_u64().expect("fuel") > 0);
    assert!(v["wasmi_c7_declassifier_fuel"].as_u64().expect("fuel") > 0);
    assert_eq!(v["linearity"].as_array().expect("linearity").len(), 3);
    assert!(v["worst_linearity_ratio"].as_f64().expect("ratio") <= 2.2);
}

#[test]
fn cli_bench_rejects_zero_iterations() {
    let out = run_caisson(&["bench", "--iterations", "0", "--json"]);
    assert!(
        !out.status.success(),
        "bench --iterations 0 must fail closed"
    );
}

#[test]
fn cli_human_output_smoke_doctor_and_bench() {
    let doc = run_caisson(&["doctor"]);
    assert_ok(&doc, "doctor human");
    let doc_s = String::from_utf8_lossy(&doc.stdout);
    assert!(doc_s.contains("CAISSON"));
    assert!(doc_s.contains("READY"));

    let bench = run_caisson(&["bench", "--iterations", "3"]);
    assert_ok(&bench, "bench human");
    let bench_s = String::from_utf8_lossy(&bench.stdout);
    assert!(bench_s.contains("compile_tls_guard"));
    assert!(bench_s.contains("wasmi_c7_declassifier_exec"));
}

#[test]
fn cli_seal_mint_frost_rejects_missing_spec_and_digest() {
    let tmp = TempDir::new().expect("tempdir");
    let seal = tmp.path().join("missing.json");
    let out = run_caisson(&["seal", "mint-frost", "--out", &seal.to_string_lossy()]);
    assert!(
        !out.status.success(),
        "mint-frost without --spec or --artifact-digest must fail closed"
    );
}

#[test]
fn cli_forge_declassifier_rejects_wrong_spec_kind() {
    let tmp = TempDir::new().expect("tempdir");
    let key_path = tmp.path().join("pub.key");
    let seal_path = tmp.path().join("seal.json");
    let wasm_path = tmp.path().join("out.wasm");
    let tls_spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");
    let now_s = TEST_NOW_UNIX.to_string();

    assert_ok(
        &run_caisson(&["seal", "keygen", "--out-key", &key_path.to_string_lossy()]),
        "keygen",
    );
    assert_ok(
        &run_caisson(&[
            "seal",
            "mint-frost",
            "--spec",
            &tls_spec.to_string_lossy(),
            "--out",
            &seal_path.to_string_lossy(),
            "--now",
            &now_s,
        ]),
        "mint-frost",
    );
    let wrong_kind = run_caisson(&[
        "forge-declassifier",
        &tls_spec.to_string_lossy(),
        "--out-wasm",
        &wasm_path.to_string_lossy(),
        "--intent-seal",
        &seal_path.to_string_lossy(),
        "--key",
        &key_path.to_string_lossy(),
        "--now",
        &now_s,
    ]);
    assert!(
        !wrong_kind.status.success(),
        "forge-declassifier must reject BEE_SHIELD_ENVOY_WASM spec"
    );
}

#[test]
fn cli_verify_http_smuggling_and_caisson_cpp_full_plane_b() {
    for rel in [
        "guards/cve_2026_51904_http_smuggling.csn",
        "guards/cve_2026_41022_tls_clienthello.caisson.cpp",
    ] {
        let spec = example_path(rel);
        let out = run_caisson(&[
            "verify",
            &spec.to_string_lossy(),
            "--mutants",
            "80",
            "--cohort",
            "10000",
            "--json",
        ]);
        assert_ok(&out, rel);
        let v = parse_stdout_json(&out);
        assert_eq!(v["status"], "verified");
        assert_eq!(v["proof_receipt"]["zero_bit_divergence"], true);
        assert_eq!(v["proof_receipt"]["vacuity_families_killed"], 8);
        assert_eq!(v["proof_receipt"]["pov_bypasses"], 0);
        assert_eq!(v["proof_receipt"]["benign_divergence_pct"], 0.0);
        assert!(
            v["proof_receipt"]["linearity_ratio_2n_over_n"]
                .as_f64()
                .expect("ratio")
                <= 2.2
        );
    }
}

#[test]
fn cli_verify_c7_declassifier_full_plane_b_passes_linearity_under_50k_fuel() {
    let spec = example_path("declassifiers/mcp_github_issue_declassifier.csn");
    let out = run_caisson(&[
        "verify",
        &spec.to_string_lossy(),
        "--mutants",
        "80",
        "--cohort",
        "10000",
        "--json",
    ]);
    assert_ok(&out, "verify c7 declassifier");
    let v = parse_stdout_json(&out);
    assert_eq!(v["status"], "verified");
    assert_eq!(v["guard_kind"], "CAPLOCK_C7_DECLASSIFIER");
    assert_eq!(v["wasm_gate"]["import_count"], 0);
    assert_eq!(v["proof_receipt"]["zero_bit_divergence"], true);
    assert_eq!(v["proof_receipt"]["vacuity_families_killed"], 8);
    assert_eq!(v["proof_receipt"]["benign_divergence_pct"], 0.0);
    assert!(
        v["proof_receipt"]["max_fuel_observed"]
            .as_u64()
            .expect("fuel")
            <= 50_000
    );
    assert!(
        v["proof_receipt"]["linearity_ratio_2n_over_n"]
            .as_f64()
            .expect("ratio")
            <= 2.2
    );
}

fn sample_trust_bundle_statement() -> BuildTrustBundleStatement {
    let mut subject_digest = BTreeMap::new();
    subject_digest.insert(
        "sha256".to_owned(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
    );
    let anchor = blake3_digest(b"cli-e2e-bundle-anchor");
    let mut pinned = BTreeMap::new();
    pinned.insert(
        "mcp://github.internal/issues@2025-06-18".to_owned(),
        anchor.clone(),
    );

    BuildTrustBundleStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
        predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_owned(),
        subject: vec![Subject {
            name: "oci://registry.acme/mcp-agent:v0.1.0".to_owned(),
            digest: subject_digest,
        }],
        predicate: BuildTrustBundlePredicate {
            cognitive_slsa: CognitiveSlsa {
                plane_a_diff_digest: anchor.clone(),
                context_lock_root: anchor.clone(),
                tr39_prompt_digest: anchor.clone(),
                pkggate_lock_digest: anchor.clone(),
                allowed_model_digests: vec!["none:zero-llm-tcb".to_owned()],
                plane_b_builder_id: "https://caisson.test/plane-b".to_owned(),
            },
            caplock_handoff: CaplockHandoff {
                pinned_mcp_manifests: pinned,
                tier0_ebdp_sinks: vec!["github:issue_triage".to_owned()],
                intentseal_refs: Vec::new(),
            },
            bulkhead_handoff: BulkheadHandoff {
                elf_build_ids: vec!["4e9a11223344556677889900aabbccddeeff00f1".to_owned()],
                shared_daemon_profile: SharedDaemonProfile {
                    is_multitenant: false,
                    immutable_pools: Vec::new(),
                },
                expected_service_edges: vec![ExpectedServiceEdge {
                    proc: "/usr/local/bin/mcp-agent".to_owned(),
                    allow_sinks: vec!["https://api.github.com".to_owned()],
                }],
                kev_symbol_map: vec![KevSymbolEntry {
                    purl: "pkg:deb/debian/openssl@3.0.11".to_owned(),
                    entry_symbols: vec!["SSL_do_handshake".to_owned()],
                }],
                symbol_digest_map_oci: None,
            },
            proof_lock: None,
            eu_cra_2027_dossier: EuCra2027Dossier {
                regulation: "EU-2024-2847".to_owned(),
                sbom_ref: format!("cyclonedx-1.6://{anchor}"),
                sbom_digest: Some(anchor.clone()),
                aibom_ref: format!("spdx-3.0-ai://{anchor}"),
                continuous_boundary_delta: "PASS".to_owned(),
                rekor_uuid: "test-rekor-uuid".to_owned(),
            },
        },
    }
}

// ---------------------------------------------------------------------------
// v0.2.0 Galactic Quality Bar End-to-End Tests
// ---------------------------------------------------------------------------

#[test]
fn v02_cli_compile_human_mode_shows_exact_parse_error_caret_and_sarif_000() {
    let tmp = TempDir::new().expect("tempdir");
    let bad_spec = tmp.path().join("broken_syntax.csn");
    let out_dir = tmp.path().join("out");
    fs::write(
        &bad_spec,
        "guard \"broken\" {\n    spec_id = \"broken-v1\"\n    unknown_field = 123\n}\n",
    )
    .expect("write broken spec");

    let out = run_caisson(&[
        "compile",
        &bad_spec.to_string_lossy(),
        "--out-dir",
        &out_dir.to_string_lossy(),
    ]);
    assert!(!out.status.success(), "broken syntax must fail closed");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("CAISSON-DSL-000"),
        "human stderr must include CAISSON-DSL-000 rule ID:\n{stderr}"
    );
    assert!(
        stderr.contains("unknown_field"),
        "human stderr must display offending source line/error text:\n{stderr}"
    );
    assert!(
        stderr.contains('^'),
        "human stderr must render source caret diagnostic:\n{stderr}"
    );
    assert!(
        stderr.contains(":3:"),
        "human stderr must render exact file:line:col location:\n{stderr}"
    );

    let sarif: Value = serde_json::from_str(
        &fs::read_to_string(out_dir.join("check.sarif")).expect("read check.sarif"),
    )
    .expect("parse check.sarif");
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "CAISSON-DSL-000");
}

#[test]
fn v02_cli_compile_live_and_external_lineages_fail_closed_without_silent_fallback() {
    let tmp = TempDir::new().expect("tempdir");
    let spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");

    // Unless ftlc-caisson is installed with a valid pin, --jail-mode live and --lineage ftlc MUST fail closed!
    let live_out_dir = tmp.path().join("live-out");
    let live = run_caisson(&[
        "compile",
        &spec.to_string_lossy(),
        "--out-dir",
        &live_out_dir.to_string_lossy(),
        "--jail-mode",
        "live",
    ]);
    assert!(
        !live.status.success(),
        "--jail-mode live must fail closed when pinned ftlc-caisson is absent (zero silent fallback)"
    );
    let live_err = String::from_utf8_lossy(&live.stderr);
    assert!(
        live_err.contains("--lineage native"),
        "fail-closed live diagnostic should explain `--lineage native`:\n{live_err}"
    );
    assert!(
        !live_out_dir
            .join("cve-2026-41022-tls-clienthello.wasm")
            .exists(),
        "no silent fallback .wasm may be emitted when live jail fails"
    );

    let ftlc_out_dir = tmp.path().join("ftlc-out");
    let ftlc = run_caisson(&[
        "compile",
        &spec.to_string_lossy(),
        "--out-dir",
        &ftlc_out_dir.to_string_lossy(),
        "--lineage",
        "ftlc",
    ]);
    assert!(
        !ftlc.status.success(),
        "--lineage ftlc must fail closed without pinned ftlc"
    );
}

#[test]
fn v02_cli_init_all_8_templates_compile_verify_and_mcu_httpd_under_4kib() {
    let tmp = TempDir::new().expect("tempdir");
    let templates = [
        "http1-guard",
        "jsonrpc-mcp",
        "mcu-httpd",
        "mqtt",
        "dns",
        "tls-sni",
        "modbus",
        "c7-declassifier",
    ];

    for slug in templates {
        let dir = tmp.path().join(slug);
        let init = run_caisson(&["init", &dir.to_string_lossy(), "--template", slug, "--json"]);
        assert_ok(&init, &format!("init --template {slug}"));
        let init_v = parse_stdout_json(&init);
        assert_eq!(init_v["template"], slug);
        let created_rel = init_v["files_created"][0]
            .as_str()
            .expect("created template path");
        let created_spec = dir.join(created_rel).to_string_lossy().into_owned();

        // Compile every template
        let out_dir = tmp.path().join(format!("out-{slug}"));
        let comp = run_caisson(&[
            "compile",
            &created_spec,
            "--out-dir",
            &out_dir.to_string_lossy(),
            "--json",
        ]);
        assert_ok(&comp, &format!("compile template {slug}"));
        let comp_v = parse_stdout_json(&comp);
        assert_eq!(comp_v["status"], "compiled");
        assert_eq!(comp_v["facts_certified"], true);
        let wasm_bytes = comp_v["primary_wasm_bytes"].as_u64().expect("wasm bytes");
        if slug == "mcu-httpd" {
            assert!(
                wasm_bytes <= 4096,
                "mcu-httpd Wasm MVP must stay <= 4 KiB Tier 0 ceiling, got {wasm_bytes}B"
            );
        } else {
            assert!(wasm_bytes <= 65_536, "{slug} exceeded 64 KiB Wasm cap");
        }

        // Full Plane-B verification (NativeIrAndWasm 0-bit parity, 8/8 vacuity, PoV, 10k benign, linearity)
        let ver = run_caisson(&[
            "verify",
            &created_spec,
            "--mutants",
            "64",
            "--cohort",
            "10000",
            "--json",
        ]);
        assert_ok(&ver, &format!("verify template {slug}"));
        let ver_v = parse_stdout_json(&ver);
        assert_eq!(ver_v["status"], "verified", "template {slug} verify failed");
        assert_eq!(
            ver_v["wasm_gate"]["import_count"], 0,
            "{slug} must have 0 WASI imports"
        );
        assert_eq!(
            ver_v["proof_receipt"]["dual_lineage_mode"],
            "NATIVE_IR_AND_WASM"
        );
        assert_eq!(ver_v["proof_receipt"]["zero_bit_divergence"], true);
        assert_eq!(ver_v["proof_receipt"]["vacuity_families_killed"], 8);
        assert_eq!(ver_v["proof_receipt"]["pov_bypasses"], 0);
        assert_eq!(ver_v["proof_receipt"]["benign_divergence_pct"], 0.0);
        assert!(
            ver_v["proof_receipt"]["linearity_ratio_2n_over_n"]
                .as_f64()
                .expect("ratio")
                <= 2.2
        );
        if slug == "mcu-httpd" {
            assert!(
                ver_v["wasm_gate"]["max_memory_pages"]
                    .as_u64()
                    .expect("pages")
                    <= 1,
                "mcu-httpd must stay within 1 linear memory page (64 KiB)"
            );
        }
    }
}

#[test]
fn v02_cli_verify_html_emits_zero_js_dark_light_svg_report() {
    let tmp = TempDir::new().expect("tempdir");
    let html_path = tmp.path().join("report.html");
    let spec = example_path("guards/cve_2026_41022_tls_clienthello.csn");

    let out = run_caisson(&[
        "verify",
        &spec.to_string_lossy(),
        "--mutants",
        "64",
        "--cohort",
        "10000",
        "--html",
        &html_path.to_string_lossy(),
        "--json",
    ]);
    assert_ok(&out, "verify --html");
    let v = parse_stdout_json(&out);
    assert_eq!(v["status"], "verified");
    assert!(v["html_path"].as_str().is_some());

    let html = fs::read_to_string(&html_path).expect("read HTML report");
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("<svg "));
    assert!(html.contains("@media (prefers-color-scheme: light)"));
    assert!(html.contains("VERIFIED (PLANE-B CERTIFIED)"));
    // Strict Zero-JS & Zero-External-CDN enforcement!
    let lower = html.to_ascii_lowercase();
    assert!(
        !lower.contains("<script"),
        "HTML report must contain zero <script> tags"
    );
    assert!(
        !lower.contains("javascript:"),
        "HTML report must contain zero javascript: URIs"
    );
    assert!(
        !lower.contains("http://"),
        "HTML report must contain zero external http:// URLs"
    );
    assert!(
        !lower.contains("https://"),
        "HTML report must contain zero external https:// URLs"
    );
}

#[test]
fn v02_cli_test_subcommand_checks_ir_wasm_parity_and_expect() {
    let tmp = TempDir::new().expect("tempdir");
    let init_dir = tmp.path().join("mcu");
    let init = run_caisson(&[
        "init",
        &init_dir.to_string_lossy(),
        "--template",
        "mcu-httpd",
        "--json",
    ]);
    assert_ok(&init, "init mcu-httpd");
    let init_v = parse_stdout_json(&init);
    let spec = init_dir.join(
        init_v["files_created"][0]
            .as_str()
            .expect("created mcu-httpd filename"),
    );

    let benign_hex = hex::encode(b"GET /status HTTP/1.1\r\nHost: mcu.local\r\n\r\n");
    let ok = run_caisson(&[
        "test",
        &spec.to_string_lossy(),
        "--payload-hex",
        &benign_hex,
        "--expect",
        "allow",
        "--json",
    ]);
    assert_ok(&ok, "test benign allow");
    let ok_v = parse_stdout_json(&ok);
    assert_eq!(ok_v["allowed"], true);
    assert_eq!(ok_v["ir_wasm_parity"], true);
    assert_eq!(ok_v["passed"], true);

    let smuggle_hex = hex::encode(
        b"GET /status HTTP/1.1\r\nHost: mcu.local\r\n\r\nPOST /admin HTTP/1.1\r\nHost: mcu.local\r\n\r\n",
    );
    let deny = run_caisson(&[
        "test",
        &spec.to_string_lossy(),
        "--payload-hex",
        &smuggle_hex,
        "--expect",
        "deny",
        "--json",
    ]);
    assert_ok(&deny, "test smuggling deny");
    let deny_v = parse_stdout_json(&deny);
    assert_eq!(deny_v["allowed"], false);
    assert_eq!(deny_v["status_code"], 400);
    assert_eq!(deny_v["ir_wasm_parity"], true);
}

#[test]
fn v02_cli_mcp_server_all_7_tools_resources_and_path_confinement() {
    use std::io::Write as _;
    use std::process::Stdio;

    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path();

    // Prepare confined workspace fixtures + signing key + FROST IntentSeals for forge_bee & forge_declassifier
    let key_path = ws.join("pub.key");
    let pub_path = ws.join("pub.pub");
    assert_ok(
        &run_caisson(&[
            "seal",
            "keygen",
            "--out-key",
            &key_path.to_string_lossy(),
            "--out-pubkey",
            &pub_path.to_string_lossy(),
        ]),
        "keygen for mcp",
    );

    let tls_spec_ws = ws.join("tls.csn");
    let c7_spec_ws = ws.join("c7.csn");
    fs::copy(
        example_path("guards/cve_2026_41022_tls_clienthello.csn"),
        &tls_spec_ws,
    )
    .expect("copy tls spec");
    fs::copy(
        example_path("declassifiers/mcp_github_issue_declassifier.csn"),
        &c7_spec_ws,
    )
    .expect("copy c7 spec");

    let bee_seal = ws.join("bee-seal.json");
    let c7_seal = ws.join("c7-seal.json");
    let now_s = TEST_NOW_UNIX.to_string();
    assert_ok(
        &run_caisson(&[
            "seal",
            "mint-frost",
            "--spec",
            &tls_spec_ws.to_string_lossy(),
            "--out",
            &bee_seal.to_string_lossy(),
            "--now",
            &now_s,
        ]),
        "mint bee seal",
    );
    assert_ok(
        &run_caisson(&[
            "seal",
            "mint-frost",
            "--spec",
            &c7_spec_ws.to_string_lossy(),
            "--out",
            &c7_seal.to_string_lossy(),
            "--now",
            &now_s,
        ]),
        "mint c7 seal",
    );

    let smuggle_hex = hex::encode(
        b"POST /api HTTP/1.1\r\nHost: a.local\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );

    let requests = [
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"e2e","version":"0.2.0"}}}),
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_templates","arguments":{"include_source":false}}}),
        serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"inspect_ftlc_invariants","arguments":{}}}),
        serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"compile_csn","arguments":{"path":"tls.csn","out_dir":"compiled-out"}}}),
        serde_json::json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"fuzz_differential","arguments":{"path":"tls.csn","mutants":60,"benign_samples":16}}}),
        serde_json::json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"verify_wasm_shield","arguments":{"path":"tls.csn","mutants":64,"cohort":10000,"html_out":"verify-report.html"}}}),
        serde_json::json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"forge_bee","arguments":{"spec_path":"tls.csn","out_bee":"out.bee","intent_seal_path":"bee-seal.json","key_path":"pub.key","mutants":64,"cohort":10000,"now":TEST_NOW_UNIX}}}),
        serde_json::json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"forge_declassifier","arguments":{"spec_path":"c7.csn","out_wasm":"c7.wasm","out_manifest":"c7.manifest.json","intent_seal_path":"c7-seal.json","key_path":"pub.key","mutants":64,"cohort":10000,"now":TEST_NOW_UNIX}}}),
        serde_json::json!({"jsonrpc":"2.0","id":10,"method":"resources/list","params":{}}),
        serde_json::json!({"jsonrpc":"2.0","id":11,"method":"resources/read","params":{"uri":"caisson://templates/mcu-httpd"}}),
        // Path confinement escape test (MUST fail closed with isError=true!)
        serde_json::json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"compile_csn","arguments":{"path":"../../etc/passwd"}}}),
        // Inline fuzz_differential on HTTP smuggling payload
        serde_json::json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"fuzz_differential","arguments":{"source":"guard \"g\" { spec_id = \"g-1\" version = \"1.0.0\" kind = \"BEE_SHIELD_ENVOY_WASM\" predicate_summary = \"http\" expected_deny_status_codes = [400] bounds { max_input_bytes = 2048 max_output_bytes = 64 max_fuel = 50000 max_memory_pages = 1 max_stack_bytes = 8192 } rules { max_length(2048, deny = 400) reject_http_smuggling(deny = 400) forbid_trailing_bytes(deny = 400) } }","mutants":60,"benign_samples":8,"payloads_hex":[smuggle_hex]}}}),
    ];

    let mut child = Command::new(CAISSON_BIN)
        .args(["mcp", "--workspace-root", &ws.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn caisson mcp");

    {
        let stdin = child.stdin.as_mut().expect("mcp stdin");
        for req in &requests {
            writeln!(stdin, "{}", serde_json::to_string(req).expect("serialize"))
                .expect("write mcp req");
        }
    }
    let output = child.wait_with_output().expect("wait caisson mcp");
    assert_ok(&output, "caisson mcp");

    let lines: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC response"))
        .collect();
    assert_eq!(
        lines.len(),
        13,
        "expected 13 responses (1 notification omitted)"
    );

    // 1. initialize
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "caisson");
    // 2. tools/list has all 7 tools
    let tools = lines[1]["result"]["tools"].as_array().expect("tools");
    assert_eq!(tools.len(), 7);
    // 3. list_templates returns 8 templates
    assert_eq!(lines[2]["result"]["isError"], false);
    assert_eq!(lines[2]["result"]["structuredContent"]["count"], 8);
    // 4. inspect_ftlc_invariants
    assert_eq!(lines[3]["result"]["isError"], false);
    assert_eq!(
        lines[3]["result"]["structuredContent"]["unsafe_code_forbidden"],
        true
    );
    // 5. compile_csn
    assert_eq!(lines[4]["result"]["isError"], false);
    assert_eq!(
        lines[4]["result"]["structuredContent"]["status"],
        "compiled"
    );
    assert!(ws.join("compiled-out/facts.json").is_file());
    // 6. fuzz_differential
    assert_eq!(lines[5]["result"]["isError"], false);
    assert_eq!(lines[5]["result"]["structuredContent"]["status"], "passed");
    assert_eq!(
        lines[5]["result"]["structuredContent"]["divergences_count"],
        0
    );
    // 7. verify_wasm_shield + zero-JS HTML
    assert_eq!(lines[6]["result"]["isError"], false);
    assert_eq!(
        lines[6]["result"]["structuredContent"]["status"],
        "verified"
    );
    assert!(ws.join("verify-report.html").is_file());
    // 8. forge_bee
    assert_eq!(lines[7]["result"]["isError"], false);
    assert_eq!(lines[7]["result"]["structuredContent"]["status"], "forged");
    assert!(ws.join("out.bee").is_file());
    // 9. forge_declassifier
    assert_eq!(lines[8]["result"]["isError"], false);
    assert_eq!(lines[8]["result"]["structuredContent"]["status"], "forged");
    assert_eq!(
        lines[8]["result"]["structuredContent"]["wasi_import_count"],
        0
    );
    assert!(ws.join("c7.wasm").is_file());
    // 10. resources/list (>= 10 resources: invariants + templates + 8 slugs)
    assert!(
        lines[9]["result"]["resources"]
            .as_array()
            .expect("res")
            .len()
            >= 10
    );
    // 11. resources/read mcu-httpd
    assert!(lines[10]["result"]["contents"][0]["text"]
        .as_str()
        .expect("text")
        .contains("mcu-wifi-httpd-guard"));
    // 12. Path confinement rejected ../../etc/passwd
    assert_eq!(lines[11]["result"]["isError"], true);
    assert!(lines[11]["result"]["structuredContent"]["error"]
        .as_str()
        .expect("err")
        .contains("escapes confined MCP workspace root"));
    // 13. Live custom payload fuzz_differential rejected CL.TE smuggling with 0-bit parity
    assert_eq!(lines[12]["result"]["isError"], false);
    assert_eq!(lines[12]["result"]["structuredContent"]["status"], "passed");
    assert_eq!(
        lines[12]["result"]["structuredContent"]["custom_payload_results"][0]["allowed"],
        false
    );
    assert_eq!(
        lines[12]["result"]["structuredContent"]["custom_payload_results"][0]["parity"],
        true
    );
}

#[test]
fn v02_cli_shearwall_v02_guard_and_declassifier_compile_and_forge_rc0() {
    let tmp = TempDir::new().expect("tempdir");
    let guard_path = tmp.path().join("caisson-guard.csn");
    let c7_path = tmp.path().join("caisson-declassifier.csn");

    fs::write(
        &guard_path,
        r#"# CAISSON LangSec Boundary-Guard Specification (.csn v1)
guard "shearwall-ingress-http-guard" {
    spec_id = "shearwall-ingress-http-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    predicate_summary = "Reject HTTP/1.1 CL.TE request smuggling, obs-fold headers, path traversal, and oversized frames"
    expected_deny_status_codes = [400, 403]

    bounds {
        max_input_bytes = 8192
        max_output_bytes = 256
        max_fuel = 50000
        max_memory_pages = 16
        max_stack_bytes = 16384
    }

    rules {
        max_length(8192, deny = 400)
        reject_http_smuggling(deny = 400)
        deny_regex(name = "forbid_obs_fold", pattern = "\\r\\n[ \\t]+", deny = 400)
        deny_regex(name = "forbid_path_traversal", pattern = "\\.\\./|%2e%2e", deny = 403)
    }
}
"#,
    )
    .expect("write guard");

    fs::write(
        &c7_path,
        r#"# CAISSON LangSec C7 Zero-Secret Declassifier Specification (.csn v1)
declassifier "shearwall-mcp-c7-declassifier" {
    spec_id = "shearwall-mcp-c7-v1"
    version = "1.0.0"
    kind = "CAPLOCK_C7_DECLASSIFIER"
    target_symbols = ["caisson_transduce"]
    predicate_summary = "Parse untrusted MCP tool output JSON and re-emit finite low-entropy RFC 8785 JCS enum"
    expected_deny_status_codes = [400, 422]

    bounds {
        max_input_bytes = 16384
        max_output_bytes = 512
        max_fuel = 50000
        max_memory_pages = 16
        max_stack_bytes = 16384
    }

    rules {
        max_length(16384, deny = 400)
        deny_regex(name = "forbid_prompt_override", pattern = "(?i)ignore previous instructions|system prompt", deny = 422)
    }

    output_schema "shearwall_mcp_enum_v1" {
        max_depth = 4
        reject_duplicate_keys = true
        field "action_class" = enum("read", "search", "triage", "verify", "deny")
        field "risk_level" = enum("low", "medium", "high", "critical")
        field "item_count" = u64_range(0, 64)
        field "safe_target_id" = ascii_id(max_len = 64)
    }
}
"#,
    )
    .expect("write c7");

    let key_path = tmp.path().join("pub.key");
    let pub_path = tmp.path().join("pub.pub");
    assert_ok(
        &run_caisson(&[
            "seal",
            "keygen",
            "--out-key",
            &key_path.to_string_lossy(),
            "--out-pubkey",
            &pub_path.to_string_lossy(),
        ]),
        "keygen",
    );

    let now_s = TEST_NOW_UNIX.to_string();
    let g_seal = tmp.path().join("g-seal.json");
    let c_seal = tmp.path().join("c-seal.json");
    assert_ok(
        &run_caisson(&[
            "seal",
            "mint-frost",
            "--spec",
            &guard_path.to_string_lossy(),
            "--out",
            &g_seal.to_string_lossy(),
            "--now",
            &now_s,
        ]),
        "mint guard seal",
    );
    assert_ok(
        &run_caisson(&[
            "seal",
            "mint-frost",
            "--spec",
            &c7_path.to_string_lossy(),
            "--out",
            &c_seal.to_string_lossy(),
            "--now",
            &now_s,
        ]),
        "mint c7 seal",
    );

    // 1. Compile both with RC=0
    assert_ok(
        &run_caisson(&[
            "compile",
            &guard_path.to_string_lossy(),
            "--out-dir",
            &tmp.path().join("out-g").to_string_lossy(),
            "--json",
        ]),
        "compile shearwall guard",
    );
    assert_ok(
        &run_caisson(&[
            "compile",
            &c7_path.to_string_lossy(),
            "--out-dir",
            &tmp.path().join("out-c7").to_string_lossy(),
            "--json",
        ]),
        "compile shearwall declassifier",
    );

    // 2. Forge signed .bee from generic SHEARWALL guard via CLI overrides (RC=0)
    let out_bee = tmp.path().join("shearwall.bee");
    assert_ok(
        &run_caisson(&[
            "forge-bee",
            &guard_path.to_string_lossy(),
            "--out-bee",
            &out_bee.to_string_lossy(),
            "--mutants",
            "64",
            "--cohort",
            "10000",
            "--cve-id",
            "CVE-2026-51904",
            "--disclosure-date",
            "2026-12-18",
            "--target-purl",
            "pkg:deb/debian/nginx@1.24.0",
            "--intent-seal",
            &g_seal.to_string_lossy(),
            "--key",
            &key_path.to_string_lossy(),
            "--now",
            &now_s,
            "--json",
        ]),
        "forge-bee shearwall guard",
    );
    assert_ok(
        &run_caisson(&[
            "verify-bee",
            &out_bee.to_string_lossy(),
            "--pubkey",
            &pub_path.to_string_lossy(),
            "--now",
            &now_s,
            "--json",
        ]),
        "verify-bee shearwall guard",
    );

    // 3. Forge signed C7 declassifier from SHEARWALL declassifier (RC=0)
    let out_wasm = tmp.path().join("shearwall-c7.wasm");
    let out_manifest = tmp.path().join("shearwall-c7.manifest.json");
    assert_ok(
        &run_caisson(&[
            "forge-declassifier",
            &c7_path.to_string_lossy(),
            "--out-wasm",
            &out_wasm.to_string_lossy(),
            "--out-manifest",
            &out_manifest.to_string_lossy(),
            "--mutants",
            "64",
            "--cohort",
            "10000",
            "--intent-seal",
            &c_seal.to_string_lossy(),
            "--key",
            &key_path.to_string_lossy(),
            "--now",
            &now_s,
            "--json",
        ]),
        "forge-declassifier shearwall c7",
    );
    assert_ok(
        &run_caisson(&[
            "verify-declassifier",
            &out_manifest.to_string_lossy(),
            "--wasm",
            &out_wasm.to_string_lossy(),
            "--pubkey",
            &pub_path.to_string_lossy(),
            "--now",
            &now_s,
            "--json",
        ]),
        "verify-declassifier shearwall c7",
    );
}

#[test]
fn v02_cli_demo_stage_d_mcu_differential_smuggling() {
    let out = run_caisson(&["demo", "--json"]);
    assert_ok(&out, "demo --json stage d");
    let v = parse_stdout_json(&out);
    let d = &v["stage_d_live_differential_smuggling"];
    assert_eq!(d["template"], "mcu-httpd");
    assert!(d["wasm_bytes"].as_u64().expect("wasm_bytes") <= 4096);
    assert_eq!(d["wasi_import_count"], 0);
    assert!(d["max_memory_pages"].as_u64().expect("pages") <= 1);
    assert_eq!(d["differential_divergences"], 0);
    assert_eq!(d["benign_request_allowed"], true);
    assert_eq!(d["cl_te_smuggling_rejected"], true);
    assert_eq!(d["trailing_bytes_smuggling_rejected"], true);
    assert_eq!(d["path_traversal_rejected"], true);
}
