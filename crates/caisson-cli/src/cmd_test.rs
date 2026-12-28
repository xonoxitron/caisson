//! Implementation of `caisson test <SPEC> (--payload <FILE|-> | --payload-hex <HEX>) [--expect allow|deny] [--json]`.
//!
//! Evaluates a single payload against BOTH CAISSON's Direct IR Abstract Interpreter and the
//! compiled Wasm MVP bytecode inside `wasmi`, certifying 0-bit parity between the two independent
//! representations.

use std::io::Read as _;
use std::path::Path;

use anyhow::{bail, Context as _, Result};
use caisson_dsl::{
    compile_ir, compile_source_with_sarif, eval_ir_declassifier, eval_ir_guard,
    format_diagnostic_snippet,
};
use caisson_protocol::GuardKind;
use caisson_verify::{eval_bee_guard, eval_c7_declassifier};
use owo_colors::OwoColorize as _;
use serde::Serialize;

use crate::io::{read_bytes_safe, read_string_safe, MAX_ARTIFACT_READ_BYTES, MAX_SPEC_READ_BYTES};
use crate::SilentExitError;

/// Expected verdict selector for `caisson test --expect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ExpectedVerdict {
    /// Payload must be allowed (`status_code == 0`).
    Allow,
    /// Payload must be denied (`status_code != 0`).
    Deny,
}

/// JSON report emitted by `caisson test --json` (`caisson.test.report/v1`).
#[derive(Debug, Serialize)]
pub struct TestPayloadReport {
    /// Canonical schema identifier (`"caisson.test.report/v1"`).
    pub schema: &'static str,
    /// Spec identifier.
    pub spec_id: String,
    /// Guard kind.
    pub guard_kind: GuardKind,
    /// Input payload byte length.
    pub payload_bytes: usize,
    /// True iff payload was allowed.
    pub allowed: bool,
    /// Numeric verdict status code (`0` for allow, non-zero HTTP/app deny code otherwise).
    pub status_code: u16,
    /// True iff Direct IR Abstract Interpreter and `wasmi` Wasm MVP agreed bit-for-bit.
    pub ir_wasm_parity: bool,
    /// Deterministic `wasmi` instruction fuel consumed.
    pub fuel_consumed: u64,
    /// Re-emitted canonical RFC 8785 JCS (for allowed C7 declassifiers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_jcs: Option<String>,
    /// Optional expectation checked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<ExpectedVerdict>,
    /// True iff expectation (when provided) and IR-vs-Wasm parity both passed.
    pub passed: bool,
}

/// Runs `caisson test`.
pub fn run(
    spec_path: &Path,
    payload_path: Option<&Path>,
    payload_hex: Option<&str>,
    expect: Option<ExpectedVerdict>,
    json: bool,
) -> Result<()> {
    let payload: Vec<u8> = match (payload_path, payload_hex) {
        (Some(p), None) => {
            if p.as_os_str() == "-" {
                let mut buf = Vec::new();
                std::io::stdin()
                    .take(MAX_ARTIFACT_READ_BYTES.saturating_add(1))
                    .read_to_end(&mut buf)
                    .context("failed reading payload from stdin")?;
                if (buf.len() as u64) > MAX_ARTIFACT_READ_BYTES {
                    bail!(
                        "stdin payload exceeds maximum permitted size ({MAX_ARTIFACT_READ_BYTES} bytes)"
                    );
                }
                buf
            } else {
                read_bytes_safe(p, MAX_ARTIFACT_READ_BYTES, "test payload")?
            }
        }
        (None, Some(hex_str)) => {
            let cleaned: String = hex_str
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            hex::decode(&cleaned).context("invalid hex string passed to `--payload-hex`")?
        }
        (Some(_), Some(_)) => {
            bail!("pass either `--payload <FILE|->` or `--payload-hex <HEX>`, not both")
        }
        (None, None) => {
            bail!("missing payload: pass `--payload <FILE|->` or `--payload-hex <HEX>`")
        }
    };

    let source = read_string_safe(spec_path, MAX_SPEC_READ_BYTES, "LangSec specification")?;
    let source_label = spec_path.display().to_string();
    let (compile_res, _) = compile_source_with_sarif(&source, &source_label);
    let compiled = match compile_res {
        Ok(c) => c,
        Err(err) => {
            let (rule, line, col, msg) = err.diagnostic_parts();
            let snippet = format_diagnostic_snippet(&source_label, &source, line, col, rule, &msg);
            if !json {
                eprint!("{snippet}");
                return Err(SilentExitError(err.to_string()).into());
            }
            return Err(err).context("failed compiling spec for `caisson test`");
        }
    };

    let ir = compile_ir(&compiled.spec).context("failed lowering spec to TransducerIr")?;
    let (allowed, status_code, ir_wasm_parity, fuel_consumed, canonical_jcs) =
        match compiled.spec.kind {
            GuardKind::BeeShieldEnvoyWasm => {
                let ir_res = eval_ir_guard(&ir, &payload);
                let wasm_res = eval_bee_guard(
                    &compiled.primary_wasm,
                    &payload,
                    compiled.spec.bounds.max_fuel,
                )?;
                let parity = ir_res.allowed == wasm_res.allowed
                    && ir_res.status_code == wasm_res.status_code;
                (
                    wasm_res.allowed,
                    wasm_res.status_code,
                    parity,
                    wasm_res.fuel_consumed,
                    None,
                )
            }
            GuardKind::CaplockC7Declassifier => {
                let schema =
                    compiled.spec.output_schema.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("C7 declassifier spec missing output_schema")
                    })?;
                let ir_res = eval_ir_declassifier(&ir, &payload);
                let wasm_res = eval_c7_declassifier(
                    &compiled.primary_wasm,
                    &payload,
                    schema,
                    compiled.spec.bounds.max_fuel,
                )?;
                let parity = ir_res.allowed == wasm_res.allowed
                    && ir_res.status_code == wasm_res.status_code
                    && ir_res.canonical_jcs == wasm_res.canonical_jcs;
                let jcs_str = wasm_res
                    .canonical_jcs
                    .map(|b| String::from_utf8_lossy(&b).into_owned());
                (
                    wasm_res.allowed,
                    wasm_res.status_code,
                    parity,
                    wasm_res.fuel_consumed,
                    jcs_str,
                )
            }
        };

    let expect_ok = match expect {
        Some(ExpectedVerdict::Allow) => allowed,
        Some(ExpectedVerdict::Deny) => !allowed,
        None => true,
    };
    let passed = ir_wasm_parity && expect_ok;

    let report = TestPayloadReport {
        schema: "caisson.test.report/v1",
        spec_id: compiled.spec.spec_id,
        guard_kind: compiled.spec.kind,
        payload_bytes: payload.len(),
        allowed,
        status_code,
        ir_wasm_parity,
        fuel_consumed,
        canonical_jcs,
        expected: expect,
        passed,
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let tag = if allowed {
            "[ALLOW]".green().bold().to_string()
        } else {
            format!("[DENY {}]", status_code).red().bold().to_string()
        };
        println!(
            "{tag} `{}` ({} bytes, fuel={}, IR/Wasm parity={})",
            report.spec_id.bold(),
            report.payload_bytes,
            report.fuel_consumed,
            if ir_wasm_parity {
                "0-bit MATCH"
            } else {
                "DIVERGED"
            }
        );
        if let Some(ref jcs) = report.canonical_jcs {
            println!("  JCS: {}", jcs.cyan());
        }
    }

    if !ir_wasm_parity {
        bail!(
            "IR-vs-Wasm differential divergence detected on payload ({} bytes)",
            payload.len()
        );
    }
    if !expect_ok {
        return Err(SilentExitError(format!(
            "expected {:?} but observed allowed={} (status={})",
            expect, allowed, status_code
        ))
        .into());
    }
    Ok(())
}
