//! Native Zero-Dependency Stdio JSON-RPC 2.0 MCP Server (`caisson mcp`).
//!
//! Security & Zero-Trust Guarantees:
//! - `#![forbid(unsafe_code)]` inherited from `caisson-cli`.
//! - Bounded stdin line reads (`MAX_MCP_LINE_BYTES = 1 MiB`) preventing memory-exhaustion DoS.
//! - Rejects NUL bytes in all JSON-RPC frames and file paths.
//! - Strict workspace path confinement: every file read or write path is canonicalized and
//!   verified to reside inside `--workspace-root` (default: current working directory);
//!   symlinks and `..` traversals outside the workspace root are rejected fail-closed.
//! - Zero runtime LLM calls; `forge_bee` and `forge_declassifier` strictly enforce
//!   `NO_AI_AUTHORED_SPECS` (requiring a cryptographically verified out-of-band `IntentSeal/v1`).

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{anyhow, bail, Context as _, Result};
use caisson_dsl::{
    compile_ir, compile_source_with_sarif, eval_ir_declassifier, eval_ir_guard,
    format_diagnostic_snippet, SAFE_DIALECT_RULE_CATALOG,
};
use caisson_jail::probe_jail_readiness;
use caisson_protocol::{
    blake3_digest, canonical_caisson_rules, certify_facts_report, jcs_blake3_digest,
    require_certified_facts, BeeBackend, BeeShadowPolicy, BuildTrustBundleStatement, DsseEnvelope,
    DualLineageMode, GuardKind, ResourceBounds, StaticDsseKeyResolver, MAX_LINEARITY_RATIO,
    MAX_REQUEST_FUEL, MAX_STACK_FRAME_BYTES, MAX_WASM_ARTIFACT_BYTES, MAX_WASM_MEMORY_PAGES,
    MIN_BENIGN_COHORT_SAMPLES, SPEC_AUTHORITY_POLICY_NO_AI,
};
use caisson_sign::{
    forge_signed_bee_capsule, forge_signed_declassifier, load_signing_key_strict,
    load_verifying_key_from_hex_or_path, update_and_resign_trust_bundle_dsse,
    update_and_sign_trust_bundle, BeeForgeRequest, DeclassifierForgeRequest,
};
use caisson_verify::{
    audit_wasm_bytecode, build_valid_sample_for_spec, check_ir_vs_wasm_equivalence, eval_bee_guard,
    eval_c7_declassifier, generate_pov_corpus, verify_candidate, CorpusKind, DualLineageCase,
    VerificationCandidate, VerifyConfig, C7_ABI_VERSION_EXPORT, C7_TRANSDUCE_EXPORT,
    DEFAULT_VERIFY_SEED,
};
use intentseal_verify::{IntentSealV1, VerifyOptions};
use serde_json::{json, Value};

use crate::html_report::{render_full_verification_html, render_wasm_only_html};
use crate::io::{
    current_unix_secs, ensure_safe_dir, read_bytes_safe, read_string_safe,
    resolve_seal_key_resolver, write_bytes_safe, write_json_pretty_safe, MAX_ARTIFACT_READ_BYTES,
    MAX_SPEC_READ_BYTES,
};
use crate::templates::{find_builtin_template, BUILTIN_TEMPLATES};

/// Hard maximum JSON-RPC 2.0 request line size (`1 MiB`).
const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;

/// Supported MCP protocol versions (newest first).
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// JSON-RPC 2.0 standard error codes.
const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;

/// Server execution context bound to a canonical workspace root.
struct McpContext {
    workspace_root: PathBuf,
}

impl McpContext {
    fn new(workspace_root: Option<&Path>) -> Result<Self> {
        let raw_root = match workspace_root {
            Some(p) => p.to_path_buf(),
            None => {
                std::env::current_dir().context("failed resolving current working directory")?
            }
        };
        let canonical = fs::canonicalize(&raw_root).with_context(|| {
            format!(
                "failed canonicalizing MCP workspace root `{}`",
                raw_root.display()
            )
        })?;
        if !canonical.is_dir() {
            bail!(
                "MCP workspace root `{}` is not a directory",
                canonical.display()
            );
        }
        Ok(Self {
            workspace_root: canonical,
        })
    }

    /// Resolves a user-supplied path strictly within `self.workspace_root`.
    ///
    /// Rejects empty strings, NUL bytes, backslashes, symlinks, and any `..` traversal or
    /// absolute path resolving outside `self.workspace_root`.
    fn resolve_confined(&self, raw: &str, must_exist: bool) -> Result<PathBuf> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("empty file path rejected");
        }
        if trimmed.contains('\0') {
            bail!("NUL byte in file path rejected");
        }
        if trimmed.contains('\\') {
            bail!("backslash path separator rejected for cross-platform safety");
        }

        let input = Path::new(trimmed);
        let candidate = if input.is_absolute() {
            input.to_path_buf()
        } else {
            self.workspace_root.join(input)
        };

        // Check every component after workspace_root does not escape via `..`.
        let mut normalized = PathBuf::new();
        for comp in candidate.components() {
            match comp {
                Component::Prefix(p) => normalized.push(p.as_os_str()),
                Component::RootDir => normalized.push(Component::RootDir.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    if !normalized.pop() {
                        bail!("path traversal outside workspace root rejected: `{raw}`");
                    }
                }
                Component::Normal(seg) => normalized.push(seg),
            }
        }

        if !normalized.starts_with(&self.workspace_root) {
            bail!(
                "path `{raw}` escapes confined MCP workspace root `{}`",
                self.workspace_root.display()
            );
        }

        // Refuse any symlink along existing components inside the workspace root.
        let rel = normalized
            .strip_prefix(&self.workspace_root)
            .unwrap_or(Path::new(""));
        let mut walk = self.workspace_root.clone();
        for comp in rel.components() {
            if let Component::Normal(seg) = comp {
                walk.push(seg);
                match fs::symlink_metadata(&walk) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            bail!(
                                "symlink path rejected inside MCP workspace: `{}`",
                                walk.display()
                            );
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e).with_context(|| format!("failed stating `{raw}`")),
                }
            }
        }

        if must_exist {
            let canon = fs::canonicalize(&normalized)
                .with_context(|| format!("path does not exist or cannot be resolved: `{raw}`"))?;
            if !canon.starts_with(&self.workspace_root) {
                bail!(
                    "resolved path `{}` escapes confined MCP workspace root `{}`",
                    canon.display(),
                    self.workspace_root.display()
                );
            }
            return Ok(canon);
        }

        // For non-existing output paths, canonicalize nearest existing ancestor and verify confinement.
        let mut ancestor = normalized.as_path();
        while !ancestor.exists() {
            match ancestor.parent() {
                Some(p) => ancestor = p,
                None => bail!("no existing ancestor directory for `{raw}`"),
            }
        }
        let canon_ancestor = fs::canonicalize(ancestor)
            .with_context(|| format!("failed canonicalizing ancestor for `{raw}`"))?;
        if !canon_ancestor.starts_with(&self.workspace_root) {
            bail!(
                "output path `{raw}` escapes confined MCP workspace root `{}`",
                self.workspace_root.display()
            );
        }

        Ok(normalized)
    }

    fn load_spec_source(&self, args: &Value) -> Result<(String, String)> {
        if let Some(src) = args.get("source").and_then(Value::as_str) {
            if src.len() as u64 > MAX_SPEC_READ_BYTES {
                bail!("inline `source` exceeds maximum size ({MAX_SPEC_READ_BYTES} bytes)");
            }
            if src.contains('\0') {
                bail!("NUL byte in inline `source` rejected");
            }
            let label = args
                .get("label")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .unwrap_or("mcp://inline.csn")
                .to_owned();
            return Ok((src.to_owned(), label));
        }

        let path_str = args
            .get("path")
            .or_else(|| args.get("spec_path"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("missing required `source` or `path` parameter"))?;
        let confined = self.resolve_confined(path_str, true)?;
        let src = read_string_safe(&confined, MAX_SPEC_READ_BYTES, "LangSec specification")?;
        Ok((src, confined.display().to_string()))
    }
}

/// Runs `caisson mcp [--workspace-root <DIR>]` over stdin/stdout.
pub fn run(workspace_root: Option<&Path>) -> Result<()> {
    let ctx = McpContext::new(workspace_root)?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());
    serve_stdio(&ctx, &mut reader, &mut writer)
}

/// Bounded line reader that refuses lines exceeding `max_bytes` without OOMing.
fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Option<String>> {
    let mut raw = Vec::new();
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            if raw.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if raw.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                bail!("MCP JSON-RPC line exceeds hard limit ({max_bytes} bytes)");
            }
            raw.extend_from_slice(&buf[..take]);
            reader.consume(take);
            break;
        }
        let n = buf.len();
        if raw.len().saturating_add(n) > max_bytes {
            // Drain up to next newline or EOF before failing closed so stream stays aligned.
            reader.consume(n);
            drain_to_newline(reader)?;
            bail!("MCP JSON-RPC line exceeds hard limit ({max_bytes} bytes)");
        }
        raw.extend_from_slice(buf);
        reader.consume(n);
    }
    if raw.contains(&0) {
        bail!("MCP JSON-RPC frame contains forbidden NUL byte");
    }
    let line = String::from_utf8(raw).context("MCP JSON-RPC frame is not valid UTF-8")?;
    Ok(Some(line))
}

fn drain_to_newline<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(());
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            return Ok(());
        }
        let n = buf.len();
        reader.consume(n);
    }
}

fn serve_stdio<R: BufRead, W: Write>(
    ctx: &McpContext,
    reader: &mut R,
    writer: &mut W,
) -> Result<()> {
    loop {
        let line = match read_bounded_line(reader, MAX_MCP_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(err) => {
                let resp = jsonrpc_error(Value::Null, ERR_INVALID_REQUEST, &err.to_string());
                write_json_line(writer, &resp)?;
                continue;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = jsonrpc_error(Value::Null, ERR_PARSE, &format!("parse error: {err}"));
                write_json_line(writer, &resp)?;
                continue;
            }
        };

        if let Some(resp) = handle_jsonrpc_message(ctx, &req) {
            write_json_line(writer, &resp)?;
        }
    }
    Ok(())
}

fn write_json_line<W: Write>(writer: &mut W, val: &Value) -> Result<()> {
    let encoded = serde_json::to_string(val)?;
    writer.write_all(encoded.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn handle_jsonrpc_message(ctx: &McpContext, req: &Value) -> Option<Value> {
    let obj = match req.as_object() {
        Some(o) => o,
        None => {
            return Some(jsonrpc_error(
                Value::Null,
                ERR_INVALID_REQUEST,
                "JSON-RPC request must be an object",
            ));
        }
    };

    let id = obj.get("id").cloned();
    let is_notification = id.is_none();

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return (!is_notification).then(|| {
            jsonrpc_error(
                id.unwrap_or(Value::Null),
                ERR_INVALID_REQUEST,
                "jsonrpc field must be \"2.0\"",
            )
        });
    }

    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            return (!is_notification).then(|| {
                jsonrpc_error(
                    id.unwrap_or(Value::Null),
                    ERR_INVALID_REQUEST,
                    "missing string `method`",
                )
            });
        }
    };

    // Notifications require no response per JSON-RPC 2.0 / MCP specification.
    if is_notification {
        return None;
    }

    let req_id = id.unwrap_or(Value::Null);
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    let resp = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[0]);
            let negotiated = if SUPPORTED_PROTOCOL_VERSIONS.contains(&requested) {
                requested
            } else {
                SUPPORTED_PROTOCOL_VERSIONS[0]
            };
            jsonrpc_ok(
                req_id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "caisson",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "CAISSON Split-Plane LangSec Foundry MCP Server (#![forbid(unsafe_code)], zero runtime LLMs, workspace-confined I/O, NO_AI_AUTHORED_SPECS enforced on all signing tools)."
                }),
            )
        }
        "ping" => jsonrpc_ok(req_id, json!({})),
        "tools/list" => jsonrpc_ok(req_id, json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => handle_tools_call(ctx, req_id, &params),
        "resources/list" => jsonrpc_ok(req_id, json!({ "resources": mcp_resource_definitions() })),
        "resources/read" => handle_resources_read(req_id, &params),
        _ => jsonrpc_error(
            req_id,
            ERR_METHOD_NOT_FOUND,
            &format!("unknown MCP method `{method}`"),
        ),
    };

    Some(resp)
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "compile_csn",
            "description": "Compile a CAISSON LangSec `.csn` or `.caisson.cpp` spec into zero-import Wasm MVP bytecode, portable C++23, static --facts report, SBM/v1 manifest, and OASIS SARIF 2.1.0 with file:line:col caret diagnostics.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": { "type": "string", "description": "Inline `.csn` or `.caisson.cpp` specification text." },
                    "path": { "type": "string", "description": "Workspace-confined path to `.csn` or `.caisson.cpp` file." },
                    "label": { "type": "string", "description": "Optional logical filename label for inline `source`." },
                    "out_dir": { "type": "string", "description": "Optional workspace-confined directory to write `.wasm`, `.cpp`, `facts.json`, `guard.sbm.json`, and `check.sarif`." }
                }
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "verify_wasm_shield",
            "description": "Run full Plane-B verification (wasmparser pure-MVP gate, IR-vs-Wasm 0-bit differential oracle, 8/8 vacuity killer, 60..200 structural PoV mutants, >=10k benign cohort, 1..16 KiB linearity) on a spec or static bytecode audit on a `.wasm` binary.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": { "type": "string", "description": "Inline `.csn` or `.caisson.cpp` specification text." },
                    "path": { "type": "string", "description": "Workspace-confined path to `.csn`, `.caisson.cpp`, or `.wasm` target." },
                    "mutants": { "type": "integer", "minimum": 60, "maximum": 200, "default": 100 },
                    "cohort": { "type": "integer", "minimum": 10000, "default": 10000 },
                    "seed": { "type": "integer" },
                    "html_out": { "type": "string", "description": "Optional workspace-confined path to write a standalone zero-JS Dark/Light HTML+SVG verification report." }
                }
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "fuzz_differential",
            "description": "Execute live cross-representation differential fuzzing comparing CAISSON's independent Direct IR Abstract Interpreter against Primary and Secondary compiled Wasm MVP bytecode inside fuel-metered `wasmi`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": { "type": "string", "description": "Inline `.csn` or `.caisson.cpp` specification text." },
                    "path": { "type": "string", "description": "Workspace-confined path to `.csn` or `.caisson.cpp` specification." },
                    "mutants": { "type": "integer", "minimum": 1, "maximum": 200, "default": 100 },
                    "benign_samples": { "type": "integer", "minimum": 1, "maximum": 10000, "default": 256 },
                    "payloads_hex": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of hex-encoded adversarial or benign payloads to evaluate live across IR and Wasm."
                    },
                    "seed": { "type": "integer" }
                }
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "forge_bee",
            "description": "Compile, Plane-B verify, and forge a signed BULKHEAD RT-7 EnvoyWasm `.bee` shield tar capsule. Enforces NO_AI_AUTHORED_SPECS (requires a verified out-of-band IntentSeal/v1 + strict 0o600 Ed25519 key).",
            "inputSchema": {
                "type": "object",
                "required": ["out_bee", "intent_seal_path", "key_path"],
                "properties": {
                    "source": { "type": "string" },
                    "spec_path": { "type": "string" },
                    "out_bee": { "type": "string" },
                    "intent_seal_path": { "type": "string" },
                    "seal_pubkey": { "type": "string" },
                    "key_path": { "type": "string" },
                    "ttl_days": { "type": "integer", "minimum": 1, "maximum": 14, "default": 14 },
                    "mutants": { "type": "integer", "minimum": 60, "maximum": 200, "default": 100 },
                    "cohort": { "type": "integer", "minimum": 10000, "default": 10000 },
                    "cve_id": { "type": "string" },
                    "disclosure_date": { "type": "string" },
                    "target_purl": { "type": "string" },
                    "publisher_id": { "type": "string" },
                    "commit_sha": { "type": "string" },
                    "out_prooflock": { "type": "string" },
                    "out_sbom": { "type": "string" },
                    "out_cert": { "type": "string" },
                    "now": { "type": "integer" }
                }
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false }
        },
        {
            "name": "forge_declassifier",
            "description": "Compile, Plane-B verify, and forge a signed CAPLOCK C7 zero-import Wasm declassifier + manifest + optional BuildTrustBundle/v1 DSSE pin. Enforces NO_AI_AUTHORED_SPECS.",
            "inputSchema": {
                "type": "object",
                "required": ["out_wasm", "intent_seal_path", "key_path"],
                "properties": {
                    "source": { "type": "string" },
                    "spec_path": { "type": "string" },
                    "out_wasm": { "type": "string" },
                    "out_manifest": { "type": "string" },
                    "trust_bundle": { "type": "string" },
                    "trust_bundle_pubkey": { "type": "string" },
                    "out_trust_bundle": { "type": "string" },
                    "intent_seal_path": { "type": "string" },
                    "seal_pubkey": { "type": "string" },
                    "key_path": { "type": "string" },
                    "mutants": { "type": "integer", "minimum": 60, "maximum": 200, "default": 100 },
                    "cohort": { "type": "integer", "minimum": 10000, "default": 10000 },
                    "commit_sha": { "type": "string" },
                    "out_prooflock": { "type": "string" },
                    "out_sbom": { "type": "string" },
                    "out_cert": { "type": "string" },
                    "now": { "type": "integer" }
                }
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false }
        },
        {
            "name": "list_templates",
            "description": "List all built-in CAISSON protocol shield `.csn` templates (http1-guard, jsonrpc-mcp, mcu-httpd, mqtt, dns, tls-sni, modbus, c7-declassifier).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "include_source": { "type": "boolean", "default": false, "description": "Include full `.csn` source text for every template." },
                    "template": { "type": "string", "description": "Optional single template slug to inspect." }
                }
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "inspect_ftlc_invariants",
            "description": "Inspect CAISSON's formal LangSec invariants, --facts static certification ceilings, Wasm MVP bytecode constraints, SARIF rule catalog, and live host Plane-A sandbox readiness.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        }
    ])
}

fn mcp_resource_definitions() -> Value {
    let mut resources = vec![
        json!({
            "uri": "caisson://invariants",
            "name": "CAISSON Formal LangSec & --facts Invariants",
            "description": "Canonical safe-dialect, --facts, Wasm MVP, and Plane-B verification ceilings and SARIF rule catalog.",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "caisson://templates",
            "name": "CAISSON Built-In Protocol Shield Template Index",
            "description": "Index of all built-in LangSec `.csn` protocol shield and C7 declassifier templates.",
            "mimeType": "application/json"
        }),
    ];
    for tpl in BUILTIN_TEMPLATES {
        resources.push(json!({
            "uri": format!("caisson://templates/{}", tpl.slug),
            "name": tpl.protocol,
            "description": tpl.summary,
            "mimeType": "text/plain"
        }));
    }
    Value::Array(resources)
}

fn handle_resources_read(req_id: Value, params: &Value) -> Value {
    let uri = match params.get("uri").and_then(Value::as_str) {
        Some(u) => u,
        None => return jsonrpc_error(req_id, ERR_INVALID_PARAMS, "missing string `uri` parameter"),
    };

    if uri == "caisson://invariants" {
        let body = serde_json::to_string_pretty(&build_invariants_payload()).unwrap_or_default();
        return jsonrpc_ok(
            req_id,
            json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": body
                }]
            }),
        );
    }

    if uri == "caisson://templates" {
        let entries: Vec<Value> = BUILTIN_TEMPLATES
            .iter()
            .map(|t| {
                json!({
                    "slug": t.slug,
                    "protocol": t.protocol,
                    "guard_kind": t.guard_kind,
                    "filename": t.filename,
                    "summary": t.summary,
                    "uri": format!("caisson://templates/{}", t.slug)
                })
            })
            .collect();
        let body = serde_json::to_string_pretty(&json!({
            "schema": "caisson.templates.v1",
            "count": entries.len(),
            "templates": entries
        }))
        .unwrap_or_default();
        return jsonrpc_ok(
            req_id,
            json!({
                "contents": [{
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": body
                }]
            }),
        );
    }

    if let Some(slug) = uri.strip_prefix("caisson://templates/") {
        if let Some(tpl) = find_builtin_template(slug) {
            return jsonrpc_ok(
                req_id,
                json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": "text/plain",
                        "text": tpl.source
                    }]
                }),
            );
        }
    }

    jsonrpc_error(
        req_id,
        ERR_INVALID_PARAMS,
        &format!("unknown CAISSON resource URI `{uri}`"),
    )
}

fn handle_tools_call(ctx: &McpContext, req_id: Value, params: &Value) -> Value {
    let name = match params.get("name").and_then(Value::as_str) {
        Some(n) => n,
        None => return jsonrpc_error(req_id, ERR_INVALID_PARAMS, "missing tool `name`"),
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let outcome: Result<Value> = match name {
        "compile_csn" => tool_compile_csn(ctx, &args),
        "verify_wasm_shield" => tool_verify_wasm_shield(ctx, &args),
        "fuzz_differential" => tool_fuzz_differential(ctx, &args),
        "forge_bee" => tool_forge_bee(ctx, &args),
        "forge_declassifier" => tool_forge_declassifier(ctx, &args),
        "list_templates" => tool_list_templates(&args),
        "inspect_ftlc_invariants" => Ok(build_invariants_payload()),
        _ => {
            return jsonrpc_error(
                req_id,
                ERR_METHOD_NOT_FOUND,
                &format!("unknown MCP tool `{name}`"),
            );
        }
    };

    match outcome {
        Ok(payload) => {
            let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
            jsonrpc_ok(
                req_id,
                json!({
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": payload,
                    "isError": false
                }),
            )
        }
        Err(err) => {
            let err_payload = json!({
                "status": "error",
                "tool": name,
                "error": format!("{err:#}")
            });
            let text =
                serde_json::to_string_pretty(&err_payload).unwrap_or_else(|_| format!("{err:#}"));
            jsonrpc_ok(
                req_id,
                json!({
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": err_payload,
                    "isError": true
                }),
            )
        }
    }
}

fn tool_compile_csn(ctx: &McpContext, args: &Value) -> Result<Value> {
    let (source, label) = ctx.load_spec_source(args)?;
    let (compile_res, dialect_sarif) = compile_source_with_sarif(&source, &label);
    let compiled = match compile_res {
        Ok(c) => c,
        Err(err) => {
            let (rule, line, col, msg) = err.diagnostic_parts();
            let snippet = format_diagnostic_snippet(&label, &source, line, col, rule, &msg);
            let mut rule_ids: BTreeSet<String> = BTreeSet::new();
            let mut findings_count = 0usize;
            for r in &dialect_sarif.runs {
                findings_count += r.results.len();
                for res in &r.results {
                    rule_ids.insert(res.rule_id.clone());
                }
            }
            if let Some(out_dir_str) = args.get("out_dir").and_then(Value::as_str) {
                let out_dir = ctx.resolve_confined(out_dir_str, false)?;
                ensure_safe_dir(&out_dir, "MCP compile output directory")?;
                write_json_pretty_safe(
                    &out_dir.join("check.sarif"),
                    &dialect_sarif,
                    "check.sarif",
                )?;
            }
            bail!(
                "compilation rejected ({findings_count} SARIF finding(s), rules={:?}):\n{snippet}",
                rule_ids
            );
        }
    };

    let certified_facts = certify_facts_report(&compiled.facts_report, None);
    require_certified_facts(&certified_facts, None)
        .context("static --facts certification failed")?;

    let gate = audit_wasm_bytecode(
        &compiled.primary_wasm,
        compiled.spec.kind,
        &compiled.spec.bounds,
    );

    let mut written_files: Option<Value> = None;
    if let Some(out_dir_str) = args.get("out_dir").and_then(Value::as_str) {
        let out_dir = ctx.resolve_confined(out_dir_str, false)?;
        ensure_safe_dir(&out_dir, "MCP compile output directory")?;
        let stem: String = compiled
            .spec
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let stem = if stem.is_empty() { "guard" } else { &stem };
        let wasm_path = out_dir.join(format!("{stem}.wasm"));
        let sec_path = out_dir.join(format!("{stem}.secondary.wasm"));
        let cpp_path = out_dir.join(format!("{stem}.cpp"));
        let facts_path = out_dir.join("facts.json");
        let sbm_path = out_dir.join("guard.sbm.json");
        let sarif_path = out_dir.join("check.sarif");

        write_bytes_safe(&wasm_path, &compiled.primary_wasm, "primary Wasm MVP")?;
        write_bytes_safe(&sec_path, &compiled.secondary_wasm, "secondary Wasm MVP")?;
        write_bytes_safe(
            &cpp_path,
            compiled.portable_cpp.as_bytes(),
            "portable C++23",
        )?;
        write_json_pretty_safe(&facts_path, &certified_facts, "facts.json")?;
        write_json_pretty_safe(&sbm_path, &compiled.sbm, "guard.sbm.json")?;
        write_json_pretty_safe(&sarif_path, &dialect_sarif, "check.sarif")?;
        written_files = Some(json!({
            "wasm": wasm_path.display().to_string(),
            "secondary_wasm": sec_path.display().to_string(),
            "cpp": cpp_path.display().to_string(),
            "facts": facts_path.display().to_string(),
            "sbm": sbm_path.display().to_string(),
            "sarif": sarif_path.display().to_string()
        }));
    }

    Ok(json!({
        "schema": "caisson.mcp.compile/v1",
        "status": "compiled",
        "spec_id": compiled.spec.spec_id,
        "guard_kind": compiled.spec.kind,
        "spec_blake3": compiled.spec.compute_digest()?,
        "primary_wasm_bytes": compiled.primary_wasm.len(),
        "secondary_wasm_bytes": compiled.secondary_wasm.len(),
        "primary_wasm_blake3": blake3_digest(&compiled.primary_wasm),
        "secondary_wasm_blake3": blake3_digest(&compiled.secondary_wasm),
        "facts_certified": certified_facts.certified,
        "facts_digest": jcs_blake3_digest(&certified_facts)?,
        "max_call_stack_bytes": certified_facts.max_call_stack_bytes,
        "wasm_gate_passed": gate.passed,
        "wasi_import_count": gate.import_count,
        "max_memory_pages": gate.max_memory_pages,
        "sarif_findings_count": 0,
        "outputs": written_files
    }))
}

fn tool_verify_wasm_shield(ctx: &McpContext, args: &Value) -> Result<Value> {
    let mutants = args
        .get("mutants")
        .and_then(Value::as_u64)
        .map_or(100, |v| u32::try_from(v).unwrap_or(100));
    let cohort = args
        .get("cohort")
        .and_then(Value::as_u64)
        .map_or(10_000, |v| u32::try_from(v).unwrap_or(10_000));
    let seed = args
        .get("seed")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_VERIFY_SEED);
    let html_out = match args.get("html_out").and_then(Value::as_str) {
        Some(p) => Some(ctx.resolve_confined(p, false)?),
        None => None,
    };

    // Standalone `.wasm` file path check.
    if args.get("source").is_none() {
        if let Some(path_str) = args.get("path").and_then(Value::as_str) {
            let confined = ctx.resolve_confined(path_str, true)?;
            let raw = read_bytes_safe(&confined, MAX_ARTIFACT_READ_BYTES, "verify target")?;
            let is_wasm = confined
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("wasm"))
                || raw.starts_with(b"\0asm");
            if is_wasm {
                let probe = audit_wasm_bytecode(
                    &raw,
                    GuardKind::BeeShieldEnvoyWasm,
                    &ResourceBounds::default(),
                );
                let kind = if probe
                    .exports
                    .iter()
                    .any(|e| e == C7_TRANSDUCE_EXPORT || e == C7_ABI_VERSION_EXPORT)
                {
                    GuardKind::CaplockC7Declassifier
                } else {
                    GuardKind::BeeShieldEnvoyWasm
                };
                let gate = audit_wasm_bytecode(&raw, kind, &ResourceBounds::default());
                let digest = blake3_digest(&raw);
                if let Some(ref hp) = html_out {
                    let html =
                        render_wasm_only_html(&confined.display().to_string(), &digest, &gate);
                    write_bytes_safe(hp, html.as_bytes(), "HTML verification report")?;
                }
                return Ok(json!({
                    "schema": "caisson.mcp.verify/v1",
                    "mode": "wasm_bytecode_gate",
                    "status": if gate.passed { "verified" } else { "rejected" },
                    "guard_kind": kind,
                    "wasm_blake3": digest,
                    "wasm_gate": gate,
                    "html_path": html_out.map(|p| p.display().to_string())
                }));
            }
        }
    }

    let (source, label) = ctx.load_spec_source(args)?;
    let (compile_res, _) = compile_source_with_sarif(&source, &label);
    let compiled = match compile_res {
        Ok(c) => c,
        Err(err) => {
            let (rule, line, col, msg) = err.diagnostic_parts();
            let snippet = format_diagnostic_snippet(&label, &source, line, col, rule, &msg);
            bail!("spec compilation failed:\n{snippet}");
        }
    };

    let certified_facts = certify_facts_report(&compiled.facts_report, None);
    require_certified_facts(&certified_facts, None)
        .context("static --facts certification failed")?;

    let cfg = VerifyConfig {
        pov_mutants: mutants,
        benign_samples: cohort,
        seed,
        created_at_unix: current_unix_secs(),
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
    let bundle = verify_candidate(&candidate, &cfg).context("Plane-B verification failed")?;
    let cert_digest = bundle.formal_certificate.compute_certificate_digest()?;
    let lock_digest = bundle.proof_lock.compute_digest()?;

    if let Some(ref hp) = html_out {
        let html = render_full_verification_html(
            &label,
            &bundle,
            &cert_digest,
            &lock_digest,
            certified_facts.max_call_stack_bytes,
        );
        write_bytes_safe(hp, html.as_bytes(), "HTML verification report")?;
    }

    Ok(json!({
        "schema": "caisson.mcp.verify/v1",
        "mode": "full_plane_b",
        "status": "verified",
        "spec_id": compiled.spec.spec_id,
        "guard_kind": compiled.spec.kind,
        "dual_lineage_mode": bundle.proof_receipt.dual_lineage_mode,
        "wasm_gate": bundle.primary_wasm_gate,
        "proof_receipt": bundle.proof_receipt,
        "formal_certificate_digest": cert_digest,
        "proof_lock_digest": lock_digest,
        "html_path": html_out.map(|p| p.display().to_string())
    }))
}

fn tool_fuzz_differential(ctx: &McpContext, args: &Value) -> Result<Value> {
    let (source, label) = ctx.load_spec_source(args)?;
    let (compile_res, _) = compile_source_with_sarif(&source, &label);
    let compiled = match compile_res {
        Ok(c) => c,
        Err(err) => {
            let (rule, line, col, msg) = err.diagnostic_parts();
            let snippet = format_diagnostic_snippet(&label, &source, line, col, rule, &msg);
            bail!("spec compilation failed:\n{snippet}");
        }
    };

    let mutants = args
        .get("mutants")
        .and_then(Value::as_u64)
        .map_or(100, |v| u32::try_from(v).unwrap_or(100))
        .clamp(60, 200);
    let benign_samples = args
        .get("benign_samples")
        .and_then(Value::as_u64)
        .map_or(256, |v| u32::try_from(v).unwrap_or(256))
        .clamp(1, 10_000);
    let seed = args
        .get("seed")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_VERIFY_SEED);

    let ir = compile_ir(&compiled.spec).context("failed lowering spec to TransducerIr")?;
    let mut cases = Vec::new();
    for m in generate_pov_corpus(&compiled.spec, mutants, seed, None)? {
        cases.push(DualLineageCase {
            case_id: m.id,
            corpus: CorpusKind::Pov,
            input: m.payload,
        });
    }
    for idx in 0..benign_samples {
        let sample = build_valid_sample_for_spec(&compiled.spec, seed.wrapping_add(u64::from(idx)));
        cases.push(DualLineageCase {
            case_id: format!("benign-{idx:05}"),
            corpus: CorpusKind::Benign,
            input: sample,
        });
    }

    let mut custom_results = Vec::new();
    if let Some(arr) = args.get("payloads_hex").and_then(Value::as_array) {
        for (idx, item) in arr.iter().enumerate() {
            let hex_s = item
                .as_str()
                .ok_or_else(|| anyhow!("payloads_hex[{idx}] must be a hex string"))?;
            let cleaned: String = hex_s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let bytes = hex::decode(&cleaned)
                .with_context(|| format!("invalid hex in payloads_hex[{idx}]"))?;
            if bytes.len() > MAX_ARTIFACT_READ_BYTES as usize {
                bail!("payloads_hex[{idx}] exceeds max payload size");
            }
            cases.push(DualLineageCase {
                case_id: format!("custom-{idx:03}"),
                corpus: CorpusKind::Adversarial,
                input: bytes.clone(),
            });

            match compiled.spec.kind {
                GuardKind::BeeShieldEnvoyWasm => {
                    let ir_eval = eval_ir_guard(&ir, &bytes);
                    let wasm = eval_bee_guard(
                        &compiled.primary_wasm,
                        &bytes,
                        compiled.spec.bounds.max_fuel,
                    )?;
                    custom_results.push(json!({
                        "index": idx,
                        "payload_bytes": bytes.len(),
                        "allowed": wasm.allowed,
                        "status_code": wasm.status_code,
                        "fuel_consumed": wasm.fuel_consumed,
                        "ir_allowed": ir_eval.allowed,
                        "ir_status_code": ir_eval.status_code,
                        "parity": ir_eval.allowed == wasm.allowed && ir_eval.status_code == wasm.status_code
                    }));
                }
                GuardKind::CaplockC7Declassifier => {
                    let schema = compiled
                        .spec
                        .output_schema
                        .as_ref()
                        .ok_or_else(|| anyhow!("C7 declassifier missing output_schema"))?;
                    let ir_eval = eval_ir_declassifier(&ir, &bytes);
                    let wasm = eval_c7_declassifier(
                        &compiled.primary_wasm,
                        &bytes,
                        schema,
                        compiled.spec.bounds.max_fuel,
                    )?;
                    custom_results.push(json!({
                        "index": idx,
                        "payload_bytes": bytes.len(),
                        "allowed": wasm.allowed,
                        "status_code": wasm.status_code,
                        "fuel_consumed": wasm.fuel_consumed,
                        "canonical_jcs": wasm.canonical_jcs.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()),
                        "parity": ir_eval.allowed == wasm.allowed
                            && ir_eval.status_code == wasm.status_code
                            && ir_eval.canonical_jcs == wasm.canonical_jcs
                    }));
                }
            }
        }
    }

    let report = check_ir_vs_wasm_equivalence(
        &compiled.spec,
        &compiled.primary_wasm,
        &compiled.secondary_wasm,
        &cases,
    )
    .context("differential IR-vs-Wasm fuzzing execution failed")?;

    Ok(json!({
        "schema": "caisson.mcp.fuzz_differential/v1",
        "status": if report.zero_bit_divergence { "passed" } else { "diverged" },
        "spec_id": compiled.spec.spec_id,
        "dual_lineage_mode": DualLineageMode::NativeIrAndWasm,
        "total_cases": report.total_cases,
        "pov_cases": report.pov_cases,
        "benign_cases": report.benign_cases,
        "adversarial_cases": report.adversarial_cases,
        "divergences_count": report.divergences.len(),
        "divergences": report.divergences,
        "custom_payload_results": custom_results
    }))
}

fn tool_forge_bee(ctx: &McpContext, args: &Value) -> Result<Value> {
    let seal_raw_path = args
        .get("intent_seal_path")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            anyhow!("NO_AI_AUTHORED_SPECS: `intent_seal_path` is mandatory for `forge_bee`")
        })?;
    let key_raw_path = args
        .get("key_path")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("`key_path` (strict 0o600 Ed25519 key) is mandatory"))?;
    let out_bee_raw = args
        .get("out_bee")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("`out_bee` output path is mandatory"))?;

    let seal_path = ctx.resolve_confined(seal_raw_path, true)?;
    let key_path = ctx.resolve_confined(key_raw_path, true)?;
    let out_bee = ctx.resolve_confined(out_bee_raw, false)?;

    let (source, label) = ctx.load_spec_source(args)?;
    let (compile_res, _) = compile_source_with_sarif(&source, &label);
    let compiled = compile_res.map_err(|e| anyhow!("spec compile failed: {e}"))?;
    if compiled.spec.kind != GuardKind::BeeShieldEnvoyWasm {
        bail!(
            "spec `{}` has kind {:?}; `forge_bee` requires `BEE_SHIELD_ENVOY_WASM`",
            compiled.spec.spec_id,
            compiled.spec.kind
        );
    }

    let cve_id = args
        .get("cve_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| compiled.spec.cve_id.clone())
        .ok_or_else(|| anyhow!("`.bee` guard spec requires `cve_id`"))?;
    let disclosure_date = args
        .get("disclosure_date")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| compiled.spec.disclosure_date.clone())
        .ok_or_else(|| anyhow!("`.bee` guard spec requires `disclosure_date`"))?;
    let target_purl = args
        .get("target_purl")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| compiled.spec.target_purl.clone())
        .ok_or_else(|| anyhow!("`.bee` guard spec requires `target_purl`"))?;

    let now = args
        .get("now")
        .and_then(Value::as_u64)
        .unwrap_or_else(current_unix_secs);
    let ttl_days = args
        .get("ttl_days")
        .and_then(Value::as_u64)
        .map_or(14, |v| u8::try_from(v).unwrap_or(14));
    let mutants = args
        .get("mutants")
        .and_then(Value::as_u64)
        .map_or(100, |v| u32::try_from(v).unwrap_or(100));
    let cohort = args
        .get("cohort")
        .and_then(Value::as_u64)
        .map_or(10_000, |v| u32::try_from(v).unwrap_or(10_000));
    let publisher_id = args
        .get("publisher_id")
        .and_then(Value::as_str)
        .unwrap_or("https://shields.caisson.local/kev-feed")
        .to_owned();
    let commit_sha = args
        .get("commit_sha")
        .and_then(Value::as_str)
        .unwrap_or("workspace-local")
        .to_owned();

    let signing_key = load_signing_key_strict(&key_path)?;
    let seal_raw = read_string_safe(&seal_path, MAX_SPEC_READ_BYTES, "IntentSeal/v1 JSON")?;
    let intent_seal: IntentSealV1 = serde_json::from_str(&seal_raw)?;
    let seal_pubkey_arg =
        resolve_optional_pubkey_arg(ctx, args.get("seal_pubkey").and_then(Value::as_str))?;
    let (seal_resolver, _) =
        resolve_seal_key_resolver(&intent_seal, &seal_path, seal_pubkey_arg.as_deref())?;

    let certified_facts = certify_facts_report(&compiled.facts_report, None);
    require_certified_facts(&certified_facts, None)?;

    let verify_cfg = VerifyConfig {
        pov_mutants: mutants,
        benign_samples: cohort,
        seed: DEFAULT_VERIFY_SEED,
        commit_sha: commit_sha.clone(),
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
    let verified_bundle = verify_candidate(&candidate, &verify_cfg)?;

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
            min_auth_cohort_samples: cohort,
            max_benign_divergence_pct: 0.0,
            max_cpu_overhead_pct: 2.0,
            watchdog_detach_ms: 10,
        },
        issued_at: now,
        ttl_days,
        publisher_id,
        commit_sha,
        spec_source_name: Some(label),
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
    )?;

    write_bytes_safe(&out_bee, &forged.tar_bytes, "signed .bee tar capsule")?;

    if let Some(p) = args.get("out_prooflock").and_then(Value::as_str) {
        let dest = ctx.resolve_confined(p, false)?;
        write_json_pretty_safe(&dest, &forged.proof_lock, "ironforge.proof.lock/v1")?;
    }
    if let Some(p) = args.get("out_sbom").and_then(Value::as_str) {
        let dest = ctx.resolve_confined(p, false)?;
        write_json_pretty_safe(&dest, &forged.sbom, "CycloneDX 1.6 SBOM")?;
    }
    if let Some(p) = args.get("out_cert").and_then(Value::as_str) {
        let dest = ctx.resolve_confined(p, false)?;
        write_json_pretty_safe(&dest, &forged.formal_certificate, "FormalCertificateV1")?;
    }

    Ok(json!({
        "schema": "caisson.mcp.forge_bee/v1",
        "status": "forged",
        "shield_id": forged.manifest.shield_id,
        "cve_id": forged.manifest.cve_id,
        "out_bee": out_bee.display().to_string(),
        "tar_blake3": forged.tar_blake3,
        "artifact_blake3": forged.manifest.artifact_blake3,
        "intent_seal_id": forged.verified_seal.seal_id,
        "ttl_days": forged.manifest.ttl_days,
        "expires_at": forged.manifest.expires_at,
        "dual_lineage_mode": verified_bundle.proof_receipt.dual_lineage_mode
    }))
}

fn tool_forge_declassifier(ctx: &McpContext, args: &Value) -> Result<Value> {
    let seal_raw_path = args
        .get("intent_seal_path")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            anyhow!(
                "NO_AI_AUTHORED_SPECS: `intent_seal_path` is mandatory for `forge_declassifier`"
            )
        })?;
    let key_raw_path = args
        .get("key_path")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("`key_path` (strict 0o600 Ed25519 key) is mandatory"))?;
    let out_wasm_raw = args
        .get("out_wasm")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("`out_wasm` output path is mandatory"))?;

    let seal_path = ctx.resolve_confined(seal_raw_path, true)?;
    let key_path = ctx.resolve_confined(key_raw_path, true)?;
    let out_wasm = ctx.resolve_confined(out_wasm_raw, false)?;

    let (source, label) = ctx.load_spec_source(args)?;
    let (compile_res, _) = compile_source_with_sarif(&source, &label);
    let compiled = compile_res.map_err(|e| anyhow!("spec compile failed: {e}"))?;
    if compiled.spec.kind != GuardKind::CaplockC7Declassifier {
        bail!(
            "spec `{}` has kind {:?}; `forge_declassifier` requires `CAPLOCK_C7_DECLASSIFIER`",
            compiled.spec.spec_id,
            compiled.spec.kind
        );
    }
    let output_schema = compiled
        .spec
        .output_schema
        .as_ref()
        .ok_or_else(|| anyhow!("C7 declassifier spec requires finite `output_schema`"))?;

    let now = args
        .get("now")
        .and_then(Value::as_u64)
        .unwrap_or_else(current_unix_secs);
    let mutants = args
        .get("mutants")
        .and_then(Value::as_u64)
        .map_or(100, |v| u32::try_from(v).unwrap_or(100));
    let cohort = args
        .get("cohort")
        .and_then(Value::as_u64)
        .map_or(10_000, |v| u32::try_from(v).unwrap_or(10_000));
    let commit_sha = args
        .get("commit_sha")
        .and_then(Value::as_str)
        .unwrap_or("workspace-local")
        .to_owned();

    let signing_key = load_signing_key_strict(&key_path)?;
    let seal_raw = read_string_safe(&seal_path, MAX_SPEC_READ_BYTES, "IntentSeal/v1 JSON")?;
    let intent_seal: IntentSealV1 = serde_json::from_str(&seal_raw)?;
    let seal_pubkey_arg =
        resolve_optional_pubkey_arg(ctx, args.get("seal_pubkey").and_then(Value::as_str))?;
    let (seal_resolver, _) =
        resolve_seal_key_resolver(&intent_seal, &seal_path, seal_pubkey_arg.as_deref())?;

    let certified_facts = certify_facts_report(&compiled.facts_report, None);
    require_certified_facts(&certified_facts, None)?;

    let verify_cfg = VerifyConfig {
        pov_mutants: mutants,
        benign_samples: cohort,
        seed: DEFAULT_VERIFY_SEED,
        commit_sha: commit_sha.clone(),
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
    let verified_bundle = verify_candidate(&candidate, &verify_cfg)?;

    let import_count =
        u32::try_from(verified_bundle.primary_wasm_gate.import_count).unwrap_or(u32::MAX);
    let forge_req = DeclassifierForgeRequest {
        declassifier_id: compiled.spec.spec_id.clone(),
        output_schema_blake3: jcs_blake3_digest(output_schema)?,
        allowed_input_c_mask: 0,
        output_c_mask: 0,
        endorses_untrusted_integrity: true,
        max_output_bytes: compiled.spec.bounds.max_output_bytes,
        max_memory_bytes: compiled.spec.bounds.max_memory_pages.saturating_mul(65_536),
        max_fuel: compiled.spec.bounds.max_fuel,
        wasi_import_count: import_count,
        facts_digest: jcs_blake3_digest(&certified_facts)?,
        issued_at: now,
        expires_at: None,
        publisher_id: None,
        commit_sha,
        spec_source_name: Some(label),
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
    )?;

    write_bytes_safe(&out_wasm, &compiled.primary_wasm, "C7 declassifier .wasm")?;

    let mut out_manifest_str: Option<String> = None;
    if let Some(p) = args.get("out_manifest").and_then(Value::as_str) {
        let dest = ctx.resolve_confined(p, false)?;
        write_json_pretty_safe(&dest, &forged.manifest, "CaissonDeclassifierManifest/v1")?;
        out_manifest_str = Some(dest.display().to_string());
    }
    if let Some(p) = args.get("out_prooflock").and_then(Value::as_str) {
        let dest = ctx.resolve_confined(p, false)?;
        write_json_pretty_safe(&dest, &forged.proof_lock, "ironforge.proof.lock/v1")?;
    }
    if let Some(p) = args.get("out_sbom").and_then(Value::as_str) {
        let dest = ctx.resolve_confined(p, false)?;
        write_json_pretty_safe(&dest, &forged.sbom, "CycloneDX 1.6 SBOM")?;
    }
    if let Some(p) = args.get("out_cert").and_then(Value::as_str) {
        let dest = ctx.resolve_confined(p, false)?;
        write_json_pretty_safe(&dest, &forged.formal_certificate, "FormalCertificateV1")?;
    }

    let mut updated_mcp_root: Option<String> = None;
    if let Some(tb_raw_path) = args.get("trust_bundle").and_then(Value::as_str) {
        let tb_path = ctx.resolve_confined(tb_raw_path, true)?;
        let tb_raw = read_string_safe(&tb_path, MAX_SPEC_READ_BYTES, "BuildTrustBundle/v1")?;
        let updated = if let Ok(dsse) = serde_json::from_str::<DsseEnvelope>(&tb_raw) {
            let mut resolver = StaticDsseKeyResolver::new();
            if let Some(pk_raw) = args.get("trust_bundle_pubkey").and_then(Value::as_str) {
                let resolved_pk = resolve_optional_pubkey_arg(ctx, Some(pk_raw))?
                    .unwrap_or_else(|| pk_raw.to_owned());
                let vk = load_verifying_key_from_hex_or_path(&resolved_pk)?;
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
            )?
        } else {
            let stmt: BuildTrustBundleStatement = serde_json::from_str(&tb_raw)?;
            update_and_sign_trust_bundle(
                stmt,
                &forged.manifest,
                Some(&forged.proof_lock),
                Some(&forged.sbom),
                Some(&forged.verified_seal.seal_id),
                &signing_key,
            )?
        };
        let out_tb = match args.get("out_trust_bundle").and_then(Value::as_str) {
            Some(p) => ctx.resolve_confined(p, false)?,
            None => tb_path,
        };
        write_json_pretty_safe(&out_tb, &updated.envelope, "BuildTrustBundle/v1 DSSE")?;
        updated_mcp_root = Some(updated.mcp_root);
    }

    Ok(json!({
        "schema": "caisson.mcp.forge_declassifier/v1",
        "status": "forged",
        "declassifier_id": forged.manifest.declassifier_id,
        "pin_uri": forged.manifest.pin_uri,
        "out_wasm": out_wasm.display().to_string(),
        "out_manifest": out_manifest_str,
        "wasm_blake3": forged.manifest.wasm_blake3,
        "manifest_digest": forged.manifest_digest,
        "intent_seal_id": forged.verified_seal.seal_id,
        "wasi_import_count": forged.manifest.wasi_import_count,
        "updated_mcp_root": updated_mcp_root
    }))
}

/// If a pubkey argument looks like a file path (not 64 hex chars), enforce workspace confinement!
fn resolve_optional_pubkey_arg(ctx: &McpContext, raw: Option<&str>) -> Result<Option<String>> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(Some(trimmed.to_owned()));
    }
    let confined = ctx.resolve_confined(trimmed, true)?;
    Ok(Some(confined.display().to_string()))
}

fn tool_list_templates(args: &Value) -> Result<Value> {
    let include_source = args
        .get("include_source")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(slug) = args.get("template").and_then(Value::as_str) {
        let tpl = find_builtin_template(slug).ok_or_else(|| {
            let names: Vec<&str> = BUILTIN_TEMPLATES.iter().map(|t| t.slug).collect();
            anyhow!("unknown template `{slug}`; available: {}", names.join(", "))
        })?;
        return Ok(json!({
            "schema": "caisson.mcp.templates/v1",
            "template": {
                "slug": tpl.slug,
                "protocol": tpl.protocol,
                "guard_kind": tpl.guard_kind,
                "filename": tpl.filename,
                "summary": tpl.summary,
                "resource_uri": format!("caisson://templates/{}", tpl.slug),
                "source": tpl.source
            }
        }));
    }

    let list: Vec<Value> = BUILTIN_TEMPLATES
        .iter()
        .map(|t| {
            let mut obj = json!({
                "slug": t.slug,
                "protocol": t.protocol,
                "guard_kind": t.guard_kind,
                "filename": t.filename,
                "summary": t.summary,
                "resource_uri": format!("caisson://templates/{}", t.slug)
            });
            if include_source {
                if let Some(map) = obj.as_object_mut() {
                    map.insert("source".to_owned(), Value::String(t.source.to_owned()));
                }
            }
            obj
        })
        .collect();

    Ok(json!({
        "schema": "caisson.mcp.templates/v1",
        "count": list.len(),
        "templates": list
    }))
}

fn build_invariants_payload() -> Value {
    let readiness = probe_jail_readiness();
    let canonical_rules: Vec<Value> = canonical_caisson_rules()
        .into_iter()
        .map(|r| json!({ "rule_id": r.id, "description": r.short_description.text }))
        .collect();
    let safe_dialect_rules: Vec<Value> = SAFE_DIALECT_RULE_CATALOG
        .iter()
        .map(|(id, desc)| json!({ "rule_id": id, "description": desc }))
        .collect();

    json!({
        "schema": "caisson.mcp.invariants/v1",
        "version": env!("CARGO_PKG_VERSION"),
        "spec_authority_policy": SPEC_AUTHORITY_POLICY_NO_AI,
        "unsafe_code_forbidden": true,
        "runtime_llm_in_tcb": false,
        "ceilings": {
            "max_wasm_artifact_bytes": MAX_WASM_ARTIFACT_BYTES,
            "mcu_wasm_target_bytes": 4096,
            "max_wasm_memory_pages": MAX_WASM_MEMORY_PAGES,
            "max_stack_frame_bytes": MAX_STACK_FRAME_BYTES,
            "max_request_fuel": MAX_REQUEST_FUEL,
            "max_linearity_ratio_2n_over_n": MAX_LINEARITY_RATIO,
            "min_benign_cohort_samples": MIN_BENIGN_COHORT_SAMPLES,
            "wasi_imports_allowed": 0,
            "dynamic_memory_grow_allowed": false,
            "recursion_allowed": false
        },
        "dual_lineage_default": DualLineageMode::NativeIrAndWasm,
        "safe_dialect_rules": safe_dialect_rules,
        "canonical_sarif_rules": canonical_rules,
        "host_plane_a_readiness": readiness
    })
}
