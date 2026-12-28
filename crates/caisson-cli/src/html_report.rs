//! Standalone zero-JavaScript, zero-CDN Dark/Light HTML + inline SVG LangSec Formal Verification
//! Report generator (`caisson verify <TARGET> --html <PATH>`).
//!
//! Security guarantees:
//! - Strictly zero `<script>` tags and zero inline JS event handlers (`onclick`, etc.).
//! - Strictly zero external network URLs (no CDNs, no Google Fonts, no external stylesheets).
//! - Strict HTML entity escaping on every dynamic string to prevent markup injection.
//! - Automatic Dark/Light theme adaptation via `@media (prefers-color-scheme: light)` using
//!   CAISSON's official WCAG AA/AAA brand palette.

use std::fmt::Write as _;

use caisson_protocol::{
    MAX_LINEARITY_RATIO, MAX_REQUEST_FUEL, MAX_STACK_FRAME_BYTES, MAX_WASM_ARTIFACT_BYTES,
    MAX_WASM_MEMORY_PAGES,
};
use caisson_verify::{VerificationBundle, WasmGateReport};

/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) deterministically.
#[must_use]
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Renders a standalone zero-JS Dark/Light HTML+SVG formal verification report for a full
/// Plane-B [`VerificationBundle`].
#[must_use]
pub fn render_full_verification_html(
    target_label: &str,
    bundle: &VerificationBundle,
    formal_cert_digest: &str,
    proof_lock_digest: &str,
    max_call_stack_bytes: u32,
) -> String {
    let r = &bundle.proof_receipt;
    let gate = &bundle.primary_wasm_gate;
    let passed = r.zero_bit_divergence
        && r.facts_certified
        && r.wasm_gate_passed
        && r.pov_bypasses == 0
        && bundle.vacuity.passed
        && bundle.cohort.passed
        && bundle.linearity.passed;

    let linearity_svg = render_linearity_svg(bundle);
    let vacuity_svg = render_vacuity_svg(bundle);

    let mut html = String::with_capacity(16_384);
    write_html_head(
        &mut html,
        &format!("CAISSON LangSec Verification Report - {}", r.spec_id),
    );

    let status_cls = if passed { "badge-pass" } else { "badge-fail" };
    let status_txt = if passed {
        "VERIFIED (PLANE-B CERTIFIED)"
    } else {
        "REJECTED (FAIL-CLOSED)"
    };

    let _ = writeln!(html, "<div class=\"container\">");
    let _ = writeln!(html, "<header class=\"hero\">");
    let _ = writeln!(html, "  <div class=\"hero-top\">");
    let _ = writeln!(
        html,
        "    <div><span class=\"eyebrow\">CAISSON v{} · Split-Plane LangSec Foundry</span><h1>{}</h1><p class=\"sub\">Target: <code>{}</code> · Kind: <code>{:?}</code> · Dual-Lineage: <code>{:?}</code></p></div>",
        escape_html(env!("CARGO_PKG_VERSION")),
        escape_html(&r.spec_id),
        escape_html(target_label),
        gate.guard_kind,
        r.dual_lineage_mode,
    );
    let _ = writeln!(
        html,
        "    <div class=\"badge {status_cls}\">{status_txt}</div>"
    );
    let _ = writeln!(html, "  </div>");

    // Executive KPI Strip
    let _ = writeln!(html, "  <div class=\"kpi-grid\">");
    write_kpi(
        &mut html,
        "Wasm MVP Size",
        &format!("{} B", gate.size_bytes),
        &format!("Ceiling: {MAX_WASM_ARTIFACT_BYTES} B (64 KiB)"),
        gate.size_bytes <= MAX_WASM_ARTIFACT_BYTES,
    );
    write_kpi(
        &mut html,
        "WASI / Host Imports",
        &format!("{}", gate.import_count),
        "Zero ambient capability",
        gate.import_count == 0,
    );
    write_kpi(
        &mut html,
        "Static Stack DAG",
        &format!("{max_call_stack_bytes} B"),
        &format!("Ceiling: {MAX_STACK_FRAME_BYTES} B (16 KiB)"),
        max_call_stack_bytes <= MAX_STACK_FRAME_BYTES,
    );
    write_kpi(
        &mut html,
        "Peak Request Fuel",
        &format!("{}", r.max_fuel_observed),
        &format!("Ceiling: {MAX_REQUEST_FUEL} fuel"),
        r.max_fuel_observed <= MAX_REQUEST_FUEL,
    );
    write_kpi(
        &mut html,
        "Linearity Ratio",
        &format!("{:.3}x", r.linearity_ratio_2n_over_n),
        &format!("Ceiling: {MAX_LINEARITY_RATIO:.2}x (1..16 KiB)"),
        r.linearity_ratio_2n_over_n <= MAX_LINEARITY_RATIO,
    );
    write_kpi(
        &mut html,
        "Dual-Lineage Parity",
        if r.zero_bit_divergence {
            "0-bit"
        } else {
            "DIVERGED"
        },
        &format!("{} differential cases", bundle.dual_lineage.total_cases),
        r.zero_bit_divergence,
    );
    let _ = writeln!(html, "  </div>");
    let _ = writeln!(html, "</header>");

    // Charts row (Linearity SVG + Vacuity SVG)
    let _ = writeln!(html, "<section class=\"chart-grid\">");
    let _ = writeln!(html, "  <article class=\"card\">");
    let _ = writeln!(
        html,
        "    <h2>Adversarial Algorithmic Linearity (1 KiB..16 KiB)</h2>"
    );
    let _ = writeln!(
        html,
        "    <p class=\"muted\">Deterministic <code>wasmi</code> instruction fuel across doubling payload sizes. Hard cap: <code>{MAX_REQUEST_FUEL}</code> fuel, max doubling ratio <code>{MAX_LINEARITY_RATIO:.2}x</code>.</p>"
    );
    let _ = writeln!(html, "    {linearity_svg}");
    let _ = writeln!(html, "  </article>");

    let _ = writeln!(html, "  <article class=\"card\">");
    let _ = writeln!(
        html,
        "    <h2>8-Family Vacuity Killer Scorecard ({}/{})</h2>",
        bundle.vacuity.families_killed, bundle.vacuity.families_tested
    );
    let _ = writeln!(
        html,
        "    <p class=\"muted\">Every synthetic broken-guard fault family must be killed by the PoV + benign corpus (<code>100%</code> non-vacuity proof).</p>"
    );
    let _ = writeln!(html, "    {vacuity_svg}");
    let _ = writeln!(html, "  </article>");
    let _ = writeln!(html, "</section>");

    // Adversarial & Cohort Summary Table
    let _ = writeln!(html, "<section class=\"card\">");
    let _ = writeln!(html, "  <h2>Plane-B Formal Verification Matrix</h2>");
    let _ = writeln!(html, "  <table><thead><tr><th>Gate</th><th>Observed</th><th>Policy Ceiling</th><th>Verdict</th></tr></thead><tbody>");
    write_gate_row(
        &mut html,
        "Static --facts Certification",
        &format!(
            "0 syscalls, 0 alloc, 0 EH, acyclic DAG, stack={}B",
            max_call_stack_bytes
        ),
        "Zero effects, stack <= 16,384 B",
        r.facts_certified,
    );
    write_gate_row(
        &mut html,
        "wasmparser Pure-MVP Bytecode Gate",
        &format!(
            "{} B, {} imports, max {} pages, {} ops",
            gate.size_bytes, gate.import_count, gate.max_memory_pages, gate.instruction_count
        ),
        &format!("Pure MVP, <= 64 KiB, <= {MAX_WASM_MEMORY_PAGES} pages, 0 memory.grow"),
        r.wasm_gate_passed,
    );
    write_gate_row(
        &mut html,
        "Dual-Lineage Differential Oracle",
        &format!(
            "{:?} ({} cases: {} PoV / {} benign / {} adv, {} divergences)",
            r.dual_lineage_mode,
            bundle.dual_lineage.total_cases,
            bundle.dual_lineage.pov_cases,
            bundle.dual_lineage.benign_cases,
            bundle.dual_lineage.adversarial_cases,
            bundle.dual_lineage.divergences.len()
        ),
        "0-bit divergence (IR vs Wasm MVP)",
        r.zero_bit_divergence,
    );
    write_gate_row(
        &mut html,
        "Structural PoV Mutation Corpus",
        &format!(
            "{}/{} killed ({} bypasses, domain {:?})",
            r.pov_mutants_killed, r.pov_mutants_run, r.pov_bypasses, bundle.pov.domain
        ),
        "60..=200 mutants, 0 bypasses",
        bundle.pov.passed,
    );
    write_gate_row(
        &mut html,
        "Authenticated Benign Cohort Replay",
        &format!(
            "{} samples ({:.4}% divergence, {} dual mismatches)",
            bundle.cohort.samples_tested,
            bundle.cohort.divergence_pct,
            bundle.cohort.dual_lineage_divergences
        ),
        ">= 10,000 samples, 0.0% divergence",
        bundle.cohort.passed,
    );
    write_gate_row(
        &mut html,
        "Magic-Literal Decoy Audit",
        &format!(
            "{:?} ({} finding(s))",
            bundle.magic_literal_audit.status,
            bundle.magic_literal_audit.findings.len()
        ),
        "Clean (0 hardcoded User-Agent/IP/sentinel decoys)",
        r.magic_literal_clean,
    );
    let _ = writeln!(html, "  </tbody></table>");
    let _ = writeln!(html, "</section>");

    // Cryptographic Provenance & Exports Table
    let _ = writeln!(html, "<section class=\"card\">");
    let _ = writeln!(html, "  <h2>Cryptographic Digests &amp; Wasm Exports</h2>");
    let _ = writeln!(html, "  <table><tbody>");
    write_kv_row(&mut html, "Spec BLAKE3", &r.spec_blake3);
    write_kv_row(&mut html, "Primary Wasm BLAKE3", &r.primary_wasm_blake3);
    write_kv_row(&mut html, "Secondary Wasm BLAKE3", &r.secondary_wasm_blake3);
    write_kv_row(&mut html, "Portable C++23 BLAKE3", &r.portable_cpp_blake3);
    write_kv_row(&mut html, "FormalCertificateV1 Digest", formal_cert_digest);
    write_kv_row(&mut html, "ProofLockV1 Digest", proof_lock_digest);
    write_kv_row(&mut html, "Wasm Exports", &gate.exports.join(", "));
    let _ = writeln!(html, "  </tbody></table>");
    let _ = writeln!(html, "</section>");

    let _ = writeln!(
        html,
        "<footer>Generated offline by <strong>CAISSON v{}</strong> (#![forbid(unsafe_code)], zero runtime LLMs, zero JavaScript, zero external network assets).</footer>",
        escape_html(env!("CARGO_PKG_VERSION"))
    );
    let _ = writeln!(html, "</div></body></html>");
    html
}

/// Renders a standalone zero-JS Dark/Light HTML+SVG report for standalone `.wasm` bytecode gating.
#[must_use]
pub fn render_wasm_only_html(
    target_label: &str,
    wasm_blake3: &str,
    gate: &WasmGateReport,
) -> String {
    let mut html = String::with_capacity(8_192);
    write_html_head(
        &mut html,
        &format!("CAISSON Wasm MVP Gate Report - {target_label}"),
    );

    let status_cls = if gate.passed {
        "badge-pass"
    } else {
        "badge-fail"
    };
    let status_txt = if gate.passed {
        "VERIFIED (PURE WASM MVP)"
    } else {
        "REJECTED (POLICY VIOLATION)"
    };

    let _ = writeln!(html, "<div class=\"container\">");
    let _ = writeln!(html, "<header class=\"hero\">");
    let _ = writeln!(html, "  <div class=\"hero-top\">");
    let _ = writeln!(
        html,
        "    <div><span class=\"eyebrow\">CAISSON v{} · Static Wasm MVP Gate</span><h1>{}</h1><p class=\"sub\">Kind: <code>{:?}</code> · Digest: <code>{}</code></p></div>",
        escape_html(env!("CARGO_PKG_VERSION")),
        escape_html(target_label),
        gate.guard_kind,
        escape_html(wasm_blake3),
    );
    let _ = writeln!(
        html,
        "    <div class=\"badge {status_cls}\">{status_txt}</div>"
    );
    let _ = writeln!(html, "  </div>");
    let _ = writeln!(html, "  <div class=\"kpi-grid\">");
    write_kpi(
        &mut html,
        "Wasm Binary Size",
        &format!("{} B", gate.size_bytes),
        &format!("Ceiling: {MAX_WASM_ARTIFACT_BYTES} B"),
        gate.size_bytes <= MAX_WASM_ARTIFACT_BYTES,
    );
    write_kpi(
        &mut html,
        "Imports",
        &format!("{}", gate.import_count),
        "WASI strictly forbidden",
        gate.import_count == 0,
    );
    write_kpi(
        &mut html,
        "Max Memory Pages",
        &format!("{}", gate.max_memory_pages),
        &format!("Ceiling: {MAX_WASM_MEMORY_PAGES} pages (1 MiB)"),
        gate.max_memory_pages <= MAX_WASM_MEMORY_PAGES,
    );
    write_kpi(
        &mut html,
        "MVP Instructions",
        &format!("{}", gate.instruction_count),
        "Zero memory.grow / SIMD / EH",
        gate.passed,
    );
    let _ = writeln!(html, "  </div>");
    let _ = writeln!(html, "</header>");

    let _ = writeln!(html, "<section class=\"card\">");
    let _ = writeln!(
        html,
        "  <h2>Static Gate Findings ({})</h2>",
        gate.findings.len()
    );
    if gate.findings.is_empty() {
        let _ = writeln!(
            html,
            "  <p class=\"ok-text\">0 bytecode policy violations observed across CAISSON-WASM-001..005.</p>"
        );
    } else {
        let _ = writeln!(
            html,
            "  <table><thead><tr><th>Rule</th><th>Diagnostic</th></tr></thead><tbody>"
        );
        for f in &gate.findings {
            let _ = writeln!(
                html,
                "    <tr><td><code>{}</code></td><td>{}</td></tr>",
                escape_html(&f.rule_id),
                escape_html(&f.message)
            );
        }
        let _ = writeln!(html, "  </tbody></table>");
    }
    let _ = writeln!(html, "</section>");
    let _ = writeln!(
        html,
        "<footer>Generated offline by <strong>CAISSON v{}</strong> (zero JavaScript, zero external assets).</footer>",
        escape_html(env!("CARGO_PKG_VERSION"))
    );
    let _ = writeln!(html, "</div></body></html>");
    html
}

fn render_linearity_svg(bundle: &VerificationBundle) -> String {
    let points = &bundle.linearity.points;
    let width = 520.0_f64;
    let height = 220.0_f64;
    let pad_l = 58.0_f64;
    let pad_r = 18.0_f64;
    let pad_t = 22.0_f64;
    let pad_b = 42.0_f64;
    let plot_w = width - pad_l - pad_r;
    let plot_h = height - pad_t - pad_b;
    let y_max = (MAX_REQUEST_FUEL as f64)
        .max(bundle.linearity.max_fuel_observed as f64)
        .max(1000.0);

    let mut svg = String::with_capacity(2048);
    let _ = writeln!(
        svg,
        "<svg viewBox=\"0 0 520 220\" role=\"img\" aria-label=\"Fuel scaling chart across 1 KiB to 16 KiB\" class=\"chart-svg\">"
    );
    // Horizontal gridlines & fuel ceiling line
    for frac in [0.0_f64, 0.25, 0.5, 0.75, 1.0] {
        let y = pad_t + plot_h * (1.0 - frac);
        let val = (y_max * frac).round() as u64;
        let _ = writeln!(
            svg,
            "  <line x1=\"{pad_l:.1}\" y1=\"{y:.1}\" x2=\"{:.1}\" y2=\"{y:.1}\" class=\"grid-line\"/>",
            width - pad_r
        );
        let _ = writeln!(
            svg,
            "  <text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" class=\"axis-lbl\">{val}</text>",
            pad_l - 8.0,
            y + 3.5
        );
    }

    let ceil_y = pad_t + plot_h * (1.0 - (MAX_REQUEST_FUEL as f64 / y_max).min(1.0));
    let _ = writeln!(
        svg,
        "  <line x1=\"{pad_l:.1}\" y1=\"{ceil_y:.1}\" x2=\"{:.1}\" y2=\"{ceil_y:.1}\" class=\"ceiling-line\"/>",
        width - pad_r
    );

    let n = points.len().max(1);
    let bar_slot = plot_w / (n as f64);
    let bar_w = (bar_slot * 0.52).clamp(18.0, 56.0);
    for (idx, pt) in points.iter().enumerate() {
        let cx = pad_l + bar_slot * (idx as f64 + 0.5);
        let h = (pt.fuel_consumed as f64 / y_max).min(1.0) * plot_h;
        let y = pad_t + plot_h - h;
        let x = cx - bar_w / 2.0;
        let bar_cls = if pt.trapped_out_of_fuel || pt.fuel_consumed > MAX_REQUEST_FUEL {
            "bar-fail"
        } else {
            "bar-ok"
        };
        let _ = writeln!(
            svg,
            "  <rect x=\"{x:.1}\" y=\"{y:.1}\" width=\"{bar_w:.1}\" height=\"{:.1}\" rx=\"4\" class=\"{bar_cls}\"/>",
            h.max(2.0)
        );
        let _ = writeln!(
            svg,
            "  <text x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" class=\"bar-val\">{}</text>",
            (y - 5.0).max(12.0),
            pt.fuel_consumed
        );
        let kb_label = if pt.payload_bytes >= 1024 {
            format!("{} KiB", pt.payload_bytes / 1024)
        } else {
            format!("{} B", pt.payload_bytes)
        };
        let _ = writeln!(
            svg,
            "  <text x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" class=\"axis-lbl\">{kb_label}</text>",
            height - 16.0
        );
    }
    let _ = writeln!(svg, "</svg>");
    svg
}

fn render_vacuity_svg(bundle: &VerificationBundle) -> String {
    let rows = bundle.vacuity.outcomes.len().max(1);
    let row_h = 25.0_f64;
    let svg_h = 16.0 + (rows as f64) * row_h;
    let mut svg = String::with_capacity(2048);
    let _ = writeln!(
        svg,
        "<svg viewBox=\"0 0 520 {svg_h:.0}\" role=\"img\" aria-label=\"8-family vacuity killer scorecard\" class=\"chart-svg\">"
    );
    for (idx, item) in bundle.vacuity.outcomes.iter().enumerate() {
        let y = 10.0 + (idx as f64) * row_h;
        let pill_cls = if item.killed { "bar-pass" } else { "bar-fail" };
        let status = if item.killed { "KILLED" } else { "SURVIVED" };
        let killer = item.killer_case_id.as_deref().unwrap_or("none");
        let _ = writeln!(
            svg,
            "  <text x=\"6\" y=\"{:.1}\" class=\"vac-name\">{}</text>",
            y + 13.0,
            escape_html(item.family.as_str())
        );
        let _ = writeln!(
            svg,
            "  <rect x=\"255\" y=\"{y:.1}\" width=\"78\" height=\"18\" rx=\"4\" class=\"{pill_cls}\"/>"
        );
        let _ = writeln!(
            svg,
            "  <text x=\"294\" y=\"{:.1}\" text-anchor=\"middle\" class=\"pill-txt\">{status}</text>",
            y + 12.5
        );
        let _ = writeln!(
            svg,
            "  <text x=\"344\" y=\"{:.1}\" class=\"axis-lbl\">killer: {}</text>",
            y + 13.0,
            escape_html(killer)
        );
    }
    let _ = writeln!(svg, "</svg>");
    svg
}

fn write_kpi(html: &mut String, label: &str, value: &str, hint: &str, ok: bool) {
    let cls = if ok { "kpi-ok" } else { "kpi-fail" };
    let _ = writeln!(
        html,
        "    <div class=\"kpi {cls}\"><span class=\"kpi-lbl\">{}</span><strong class=\"kpi-val\">{}</strong><span class=\"kpi-hint\">{}</span></div>",
        escape_html(label),
        escape_html(value),
        escape_html(hint)
    );
}

fn write_gate_row(html: &mut String, gate: &str, observed: &str, ceiling: &str, ok: bool) {
    let pill = if ok {
        "<span class=\"pill pill-pass\">PASS</span>"
    } else {
        "<span class=\"pill pill-fail\">FAIL</span>"
    };
    let _ = writeln!(
        html,
        "    <tr><td><strong>{}</strong></td><td>{}</td><td>{}</td><td>{pill}</td></tr>",
        escape_html(gate),
        escape_html(observed),
        escape_html(ceiling)
    );
}

fn write_kv_row(html: &mut String, key: &str, val: &str) {
    let _ = writeln!(
        html,
        "    <tr><th class=\"kv-k\">{}</th><td><code>{}</code></td></tr>",
        escape_html(key),
        escape_html(val)
    );
}

fn write_html_head(html: &mut String, title: &str) {
    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(html, "<html lang=\"en\"><head><meta charset=\"utf-8\"/>");
    let _ = writeln!(
        html,
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"/>"
    );
    let _ = writeln!(html, "<title>{}</title>", escape_html(title));
    let _ = writeln!(
        html,
        r#"<style>
:root {{
  --bg: #0B1117;
  --surface: #131C26;
  --border: #1F2D3D;
  --text: #E6EDF3;
  --muted: #8B9BB0;
  --accent: #E05A2B;
  --cyan: #22D3EE;
  --emerald: #10B981;
  --danger: #EF4444;
  --code-bg: #0D1620;
}}
@media (prefers-color-scheme: light) {{
  :root {{
    --bg: #FFFFFF;
    --surface: #F6F8FA;
    --border: #D0D7DE;
    --text: #1F2328;
    --muted: #57606A;
    --accent: #C2410C;
    --cyan: #0E7490;
    --emerald: #047857;
    --danger: #B91C1C;
    --code-bg: #EAEEF2;
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.5;
}}
.container {{ max-width: 1120px; margin: 0 auto; padding: 28px 20px 44px; }}
.hero {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-top: 3px solid var(--accent);
  border-radius: 12px;
  padding: 22px 24px;
  margin-bottom: 20px;
}}
.hero-top {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 16px; }}
.eyebrow {{ font-size: 12px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--cyan); font-weight: 700; }}
h1 {{ margin: 4px 0 6px; font-size: 24px; }}
h2 {{ margin: 0 0 8px; font-size: 17px; }}
.sub, .muted {{ color: var(--muted); font-size: 13px; margin: 0 0 12px; }}
.badge {{ padding: 8px 14px; border-radius: 8px; font-weight: 700; font-size: 13px; letter-spacing: 0.04em; }}
.badge-pass {{ background: color-mix(in srgb, var(--emerald) 18%, transparent); color: var(--emerald); border: 1px solid var(--emerald); }}
.badge-fail {{ background: color-mix(in srgb, var(--danger) 18%, transparent); color: var(--danger); border: 1px solid var(--danger); }}
.kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr)); gap: 12px; margin-top: 18px; }}
.kpi {{ background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; display: flex; flex-direction: column; gap: 2px; }}
.kpi-ok {{ border-left: 3px solid var(--emerald); }}
.kpi-fail {{ border-left: 3px solid var(--danger); }}
.kpi-lbl {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
.kpi-val {{ font-size: 20px; font-weight: 700; }}
.kpi-hint {{ font-size: 11px; color: var(--muted); }}
.chart-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 18px; margin-bottom: 20px; }}
.card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin-bottom: 18px; }}
.chart-svg {{ width: 100%; height: auto; display: block; }}
.grid-line {{ stroke: var(--border); stroke-width: 1; }}
.ceiling-line {{ stroke: var(--accent); stroke-width: 1.5; stroke-dasharray: 5 4; }}
.bar-ok {{ fill: var(--cyan); }}
.bar-pass {{ fill: var(--emerald); }}
.bar-fail {{ fill: var(--danger); }}
.axis-lbl {{ fill: var(--muted); font-size: 11px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
.bar-val {{ fill: var(--text); font-size: 11px; font-weight: 700; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
.vac-name {{ fill: var(--text); font-size: 11.5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
.pill-txt {{ fill: #FFFFFF; font-size: 10px; font-weight: 700; letter-spacing: 0.05em; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
th {{ color: var(--muted); font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.05em; }}
.kv-k {{ width: 220px; }}
code {{ background: var(--code-bg); padding: 2px 5px; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }}
.pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; }}
.pill-pass {{ background: color-mix(in srgb, var(--emerald) 18%, transparent); color: var(--emerald); }}
.pill-fail {{ background: color-mix(in srgb, var(--danger) 18%, transparent); color: var(--danger); }}
.ok-text {{ color: var(--emerald); font-weight: 600; }}
footer {{ margin-top: 24px; text-align: center; color: var(--muted); font-size: 12px; }}
</style></head><body>"#
    );
}
