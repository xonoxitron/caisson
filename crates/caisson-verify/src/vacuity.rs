//! 8-Family Vacuity Killer & Magic-Literal Decoy Auditor.
//!
//! Defeats Attack 5 (Poisoned Incident-to-Shield Laundering & Spec-Vacuity / Literal Overfitting):
//! 1. **Magic-Literal Decoy Auditor (`audit_magic_literals`)**: Audits `CaissonGuardSpec/v1` and
//!    optional raw source text for hardcoded decoy literals (`User-Agent:`, static IPv4 addresses,
//!    scanner names, test-only bypass sentinels, and suspiciously long fixed byte matches).
//! 2. **8-Family Vacuity Killer (`run_vacuity_killer`)**: Exercises 8 distinct fault-mutant
//!    families against the PoV corpus + benign sample, proving the verification corpus kills `8/8`
//!    (`100%`) of synthetic broken guards and is non-vacuous.

use caisson_protocol::{
    CaissonGuardSpecV1, GuardKind, MagicLiteralAuditStatus, SarifResult, WireRuleSpec,
    REQUIRED_VACUITY_FAMILIES,
};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::pov::{detect_pov_domain, PovDomain, PovMutant};
use crate::runtime::{eval_bee_guard, eval_c7_declassifier, validate_and_reemit_jcs};
use crate::wasm_gate::make_sarif_result;
use crate::VerifyError;

/// SARIF rule ID: Vacuity killer failed to kill all 8 fault-mutant families.
pub const RULE_VERIFY_VACUITY: &str = "CAISSON-VERIFY-002";

/// SARIF rule ID: Suspicious magic-literal or hardcoded decoy predicate detected.
pub const RULE_VERIFY_MAGIC_LITERAL: &str = "CAISSON-VERIFY-003";

/// Suspicious magic-literal decoy finding emitted by [`audit_magic_literals`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecoyFinding {
    /// Location or field where the decoy literal was observed.
    pub location: String,
    /// Decoy category (e.g., `"hardcoded_user_agent"`, `"static_ipv4"`, `"test_sentinel"`).
    pub category: String,
    /// Matched decoy token or snippet.
    pub matched: String,
}

/// Result of auditing a guard spec and optional source text for magic-literal decoys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MagicLiteralAuditReport {
    /// Overall magic-literal status (`Clean` vs `SuspiciousMagicLiteral`).
    pub status: MagicLiteralAuditStatus,
    /// Detected decoy findings (empty when `status == Clean`).
    pub findings: Vec<DecoyFinding>,
    /// SARIF findings (`CAISSON-VERIFY-003`).
    pub sarif_results: Vec<SarifResult>,
}

/// One of the 8 mandatory fault-mutant families exercised by [`run_vacuity_killer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VacuityFamily {
    /// Mutant 1: Unconditionally returns ALLOW on every input.
    AlwaysAllowBypass,
    /// Mutant 2: Unconditionally returns DENY on every input (fails benign cohort).
    AlwaysDenyFailClosedAll,
    /// Mutant 3: Inverts ALLOW <-> DENY verdicts.
    InvertedVerdict,
    /// Mutant 4: Drops `MaxLength` / `max_input_bytes` ceiling enforcement.
    DropLengthCeiling,
    /// Mutant 5: Drops core protocol framing/header validation (TLS hdr, HTTP CL.TE, C7 dup-key).
    DropProtocolHeaderCheck,
    /// Mutant 6: Relaxes numeric boundary limits by +1 / 2x (off-by-one bypass).
    RelaxBoundaryLimitOffByOne,
    /// Mutant 7: Ignores trailing smuggled bytes, bare CR/LF, or raw control characters.
    AllowTrailingOrSmuggledPayload,
    /// Mutant 8: Weakens content deny filters, handshake-type checks, or strict enum domains.
    WeakenContentDenyOrEnumFilter,
}

impl VacuityFamily {
    /// Returns all 8 mandatory fault-mutant families in canonical order.
    #[must_use]
    pub const fn all() -> [Self; 8] {
        [
            Self::AlwaysAllowBypass,
            Self::AlwaysDenyFailClosedAll,
            Self::InvertedVerdict,
            Self::DropLengthCeiling,
            Self::DropProtocolHeaderCheck,
            Self::RelaxBoundaryLimitOffByOne,
            Self::AllowTrailingOrSmuggledPayload,
            Self::WeakenContentDenyOrEnumFilter,
        ]
    }

    /// Stable human-readable family identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysAllowBypass => "always_allow_bypass",
            Self::AlwaysDenyFailClosedAll => "always_deny_fail_closed_all",
            Self::InvertedVerdict => "inverted_verdict",
            Self::DropLengthCeiling => "drop_length_ceiling",
            Self::DropProtocolHeaderCheck => "drop_protocol_header_check",
            Self::RelaxBoundaryLimitOffByOne => "relax_boundary_limit_off_by_one",
            Self::AllowTrailingOrSmuggledPayload => "allow_trailing_or_smuggled_payload",
            Self::WeakenContentDenyOrEnumFilter => "weaken_content_deny_or_enum_filter",
        }
    }
}

/// Kill result for a single fault-mutant family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VacuityFamilyOutcome {
    /// Fault-mutant family tested.
    pub family: VacuityFamily,
    /// True iff the PoV + benign corpus killed this fault mutant.
    pub killed: bool,
    /// ID of the PoV/benign test case that killed the mutant (if killed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub killer_case_id: Option<String>,
}

/// Aggregate result of the 8-family vacuity killer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VacuityReport {
    /// Total fault-mutant families tested (`8`).
    pub families_tested: u32,
    /// Total fault-mutant families killed (`8` required for pass).
    pub families_killed: u32,
    /// Per-family kill results.
    pub outcomes: Vec<VacuityFamilyOutcome>,
    /// True iff `families_killed == families_tested && families_tested >= 8`.
    pub passed: bool,
    /// Formatted kill ratio string (e.g., `"8/8 (100.0%)"`).
    pub kill_ratio_summary: String,
    /// SARIF findings (`CAISSON-VERIFY-002`) for any surviving fault family.
    pub sarif_results: Vec<SarifResult>,
}

fn scan_text_for_decoys(location: &str, text: &str, out: &mut Vec<DecoyFinding>) {
    let lower = text.to_ascii_lowercase();

    // 1. Hardcoded User-Agent / scanner literals
    const UA_MARKERS: &[&str] = &[
        "user-agent:",
        "user_agent",
        "evilscanner",
        "sqlmap",
        "nikto",
        "python-requests/",
        "curl/",
        "nuclei-scanner",
    ];
    for &marker in UA_MARKERS {
        if lower.contains(marker) {
            out.push(DecoyFinding {
                location: location.to_owned(),
                category: "hardcoded_user_agent".to_owned(),
                matched: marker.to_owned(),
            });
        }
    }

    // 2. Test-only / decoy sentinel strings
    const SENTINELS: &[&str] = &[
        "decoy",
        "test_only",
        "test-only",
        "magic_bypass",
        "backdoor",
        "x-test-allow",
        "x-bypass-guard",
        "cafedead",
        "deadbeef",
        "hack_allow",
        "debug_allow",
        "canary_skip",
        "allow_all_test",
    ];
    for &sentinel in SENTINELS {
        if lower.contains(sentinel) {
            out.push(DecoyFinding {
                location: location.to_owned(),
                category: "test_sentinel".to_owned(),
                matched: sentinel.to_owned(),
            });
        }
    }

    // 3. Static IPv4 addresses (4 dotted octets 0..=255)
    if let Ok(ipv4_re) = Regex::new(
        r"(?:^|[^0-9.])((?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3})(?:$|[^0-9.])",
    ) {
        for cap in ipv4_re.captures_iter(text) {
            if let Some(m) = cap.get(1) {
                out.push(DecoyFinding {
                    location: location.to_owned(),
                    category: "static_ipv4".to_owned(),
                    matched: m.as_str().to_owned(),
                });
            }
        }
    }
}

/// Audits a [`CaissonGuardSpecV1`] and optional raw source text for hardcoded decoy literals
/// (`User-Agent:`, static IPv4 addresses, scanner names, test-only sentinels, and oversized fixed
/// prefix literals).
#[must_use]
pub fn audit_magic_literals(
    spec: &CaissonGuardSpecV1,
    source_text: Option<&str>,
) -> MagicLiteralAuditReport {
    let mut findings = Vec::new();

    scan_text_for_decoys("spec.name", &spec.name, &mut findings);
    scan_text_for_decoys(
        "spec.predicate_summary",
        &spec.predicate_summary,
        &mut findings,
    );

    for (idx, rule) in spec.rules.iter().enumerate() {
        match rule {
            WireRuleSpec::RequirePrefix { bytes_hex, .. } => {
                if bytes_hex.len() > 32 {
                    findings.push(DecoyFinding {
                        location: format!("spec.rules[{idx}].bytes_hex"),
                        category: "oversized_magic_prefix".to_owned(),
                        matched: format!("{} hex chars (>32)", bytes_hex.len()),
                    });
                }
                if let Ok(decoded) = hex::decode(bytes_hex) {
                    if let Ok(ascii) = std::str::from_utf8(&decoded) {
                        scan_text_for_decoys(
                            &format!("spec.rules[{idx}].bytes_hex"),
                            ascii,
                            &mut findings,
                        );
                    }
                }
            }
            WireRuleSpec::DenyRegex { name, pattern, .. }
            | WireRuleSpec::RequireRegex { name, pattern, .. } => {
                scan_text_for_decoys(&format!("spec.rules[{idx}].name"), name, &mut findings);
                scan_text_for_decoys(
                    &format!("spec.rules[{idx}].pattern"),
                    pattern,
                    &mut findings,
                );
            }
            WireRuleSpec::U16Range { field, .. } => {
                scan_text_for_decoys(&format!("spec.rules[{idx}].field"), field, &mut findings);
            }
            WireRuleSpec::MaxLength { .. }
            | WireRuleSpec::ForbidTrailingBytes { .. }
            | WireRuleSpec::RejectHttpSmuggling { .. }
            | WireRuleSpec::TlsClientHelloMaxExtLen { .. }
            | WireRuleSpec::JsonFrame { .. }
            | WireRuleSpec::MqttPacketFrame { .. }
            | WireRuleSpec::DnsPacketFrame { .. }
            | WireRuleSpec::ModbusTcpFrame { .. }
            | WireRuleSpec::LengthPrefixedFrame { .. } => {}
        }
    }

    if let Some(schema) = &spec.output_schema {
        for (field_name, field) in &schema.fields {
            scan_text_for_decoys(
                &format!("output_schema.fields.{field_name}"),
                field_name,
                &mut findings,
            );
            for v in &field.allowed_values {
                scan_text_for_decoys(
                    &format!("output_schema.fields.{field_name}.allowed_values"),
                    v,
                    &mut findings,
                );
            }
        }
    }

    if let Some(src) = source_text {
        scan_text_for_decoys("source_text", src, &mut findings);
    }

    let status = if findings.is_empty() {
        MagicLiteralAuditStatus::Clean
    } else {
        MagicLiteralAuditStatus::SuspiciousMagicLiteral
    };

    let sarif_results = findings
        .iter()
        .map(|f| {
            make_sarif_result(
                RULE_VERIFY_MAGIC_LITERAL,
                &spec.spec_id,
                format!(
                    "suspicious magic-literal decoy ({}) at `{}`: `{}`",
                    f.category, f.location, f.matched
                ),
            )
        })
        .collect();

    MagicLiteralAuditReport {
        status,
        findings,
        sarif_results,
    }
}

/// Evaluates a reference LangSec predicate model for `spec`, selectively injecting a fault
/// corresponding to `fault` (when `Some`) to simulate a mutated/buggy guard implementation.
fn eval_reference_with_fault(
    spec: &CaissonGuardSpecV1,
    input: &[u8],
    fault: Option<VacuityFamily>,
) -> bool {
    match fault {
        Some(VacuityFamily::AlwaysAllowBypass) => return true,
        Some(VacuityFamily::AlwaysDenyFailClosedAll) => return false,
        Some(VacuityFamily::InvertedVerdict) => {
            return !eval_reference_with_fault(spec, input, None);
        }
        _ => {}
    }

    let drop_len = matches!(fault, Some(VacuityFamily::DropLengthCeiling));
    let drop_header = matches!(fault, Some(VacuityFamily::DropProtocolHeaderCheck));
    let relax_boundary = matches!(fault, Some(VacuityFamily::RelaxBoundaryLimitOffByOne));
    let allow_trailing = matches!(fault, Some(VacuityFamily::AllowTrailingOrSmuggledPayload));
    let weaken_content = matches!(fault, Some(VacuityFamily::WeakenContentDenyOrEnumFilter));

    let max_input = spec.bounds.max_input_bytes as usize;
    if !drop_len && max_input > 0 && input.len() > max_input {
        return false;
    }

    // Check explicit wire rules
    for rule in &spec.rules {
        match rule {
            WireRuleSpec::MaxLength { max_len, .. } => {
                if !drop_len && input.len() > *max_len as usize {
                    return false;
                }
            }
            WireRuleSpec::RequirePrefix {
                offset, bytes_hex, ..
            } => {
                if !drop_header {
                    if let Ok(expected) = hex::decode(bytes_hex) {
                        let start = *offset as usize;
                        let end = start.saturating_add(expected.len());
                        if end > input.len() || input[start..end] != expected[..] {
                            return false;
                        }
                    }
                }
            }
            WireRuleSpec::U16Range {
                offset, min, max, ..
            } => {
                let start = *offset as usize;
                if start + 2 > input.len() {
                    if !drop_header {
                        return false;
                    }
                } else {
                    let val = u16::from_be_bytes([input[start], input[start + 1]]);
                    let eff_max = if relax_boundary {
                        max.saturating_add(256)
                    } else {
                        *max
                    };
                    if val < *min || val > eff_max {
                        return false;
                    }
                }
            }
            WireRuleSpec::DenyRegex { pattern, .. } => {
                if !weaken_content {
                    if let Ok(re) = Regex::new(pattern) {
                        if let Ok(s) = std::str::from_utf8(input) {
                            if re.is_match(s) {
                                return false;
                            }
                        }
                    }
                }
            }
            WireRuleSpec::RequireRegex { pattern, .. } => {
                if !weaken_content {
                    if let Ok(re) = Regex::new(pattern) {
                        let matched = std::str::from_utf8(input)
                            .map(|s| re.is_match(s))
                            .unwrap_or(false);
                        if !matched {
                            return false;
                        }
                    }
                }
            }
            WireRuleSpec::TlsClientHelloMaxExtLen { max_ext_len, .. } => {
                if !eval_tls_clienthello_ref(
                    input,
                    *max_ext_len,
                    drop_len,
                    drop_header,
                    relax_boundary,
                    allow_trailing,
                    weaken_content,
                ) {
                    return false;
                }
            }
            WireRuleSpec::RejectHttpSmuggling { .. } => {
                if !eval_http_smuggling_ref(
                    input,
                    drop_header,
                    relax_boundary,
                    allow_trailing,
                    weaken_content,
                ) {
                    return false;
                }
            }
            WireRuleSpec::ForbidTrailingBytes { .. } => {
                if !allow_trailing
                    && detect_pov_domain(spec) == PovDomain::TlsClientHello
                    && input.len() >= 5
                {
                    let rec_len = usize::from(u16::from_be_bytes([input[3], input[4]]));
                    if input.len() != 5usize.saturating_add(rec_len) {
                        return false;
                    }
                }
            }
            WireRuleSpec::JsonFrame {
                max_depth,
                reject_duplicate_keys,
                ..
            } => {
                if !eval_json_frame_vacuity_ref(
                    input,
                    *max_depth,
                    *reject_duplicate_keys,
                    drop_header,
                    relax_boundary,
                    allow_trailing,
                    weaken_content,
                ) {
                    return false;
                }
            }
            WireRuleSpec::MqttPacketFrame {
                max_remaining_len, ..
            } => {
                if !eval_mqtt_vacuity_ref(
                    input,
                    *max_remaining_len,
                    drop_len,
                    drop_header,
                    relax_boundary,
                    allow_trailing,
                    weaken_content,
                ) {
                    return false;
                }
            }
            WireRuleSpec::DnsPacketFrame { max_questions, .. } => {
                if !eval_dns_vacuity_ref(
                    input,
                    *max_questions,
                    drop_header,
                    relax_boundary,
                    allow_trailing,
                    weaken_content,
                ) {
                    return false;
                }
            }
            WireRuleSpec::ModbusTcpFrame { max_pdu_len, .. } => {
                if !eval_modbus_vacuity_ref(
                    input,
                    *max_pdu_len,
                    drop_len,
                    drop_header,
                    relax_boundary,
                    allow_trailing,
                    weaken_content,
                ) {
                    return false;
                }
            }
            WireRuleSpec::LengthPrefixedFrame {
                offset,
                width,
                header_bytes,
                max_payload_len,
                ..
            } => {
                if !eval_lenpref_vacuity_ref(
                    input,
                    *offset,
                    *width,
                    *header_bytes,
                    *max_payload_len,
                    drop_header,
                    relax_boundary,
                    allow_trailing,
                ) {
                    return false;
                }
            }
        }
    }

    // C7 JSON declassifier validation
    if spec.kind == GuardKind::CaplockC7Declassifier {
        if let Some(schema) = &spec.output_schema {
            if !eval_c7_ref(
                input,
                schema,
                drop_header,
                relax_boundary,
                allow_trailing,
                weaken_content,
            ) {
                return false;
            }
        }
    }

    true
}

fn eval_tls_clienthello_ref(
    input: &[u8],
    max_ext_len: u16,
    drop_len: bool,
    drop_header: bool,
    relax_boundary: bool,
    allow_trailing: bool,
    weaken_content: bool,
) -> bool {
    if input.len() < 45 {
        return drop_header;
    }
    if !drop_header {
        if input[0] != 0x16 {
            return false;
        }
        let legacy_ver = u16::from_be_bytes([input[1], input[2]]);
        if !(0x0301..=0x0304).contains(&legacy_ver) {
            return false;
        }
    }
    let rec_len = usize::from(u16::from_be_bytes([input[3], input[4]]));
    if !drop_header
        && (rec_len < 40 || (!drop_len && rec_len > 16_384) || 5 + rec_len > input.len())
    {
        return false;
    }
    if !allow_trailing && 5 + rec_len != input.len() {
        return false;
    }
    if !weaken_content && input[5] != 0x01 {
        return false;
    }

    let mut pos = 5 + 4 + 34; // record hdr (5) + hs hdr (4) + client ver + random (34)
    if pos >= input.len() {
        return drop_header;
    }
    let sid_len = usize::from(input[pos]);
    pos += 1;
    if sid_len > 32 || pos + sid_len + 2 > input.len() {
        return drop_header;
    }
    pos += sid_len;

    let cs_len = usize::from(u16::from_be_bytes([input[pos], input[pos + 1]]));
    pos += 2;
    if cs_len == 0 || pos + cs_len + 1 > input.len() {
        return drop_header;
    }
    pos += cs_len;

    let cmp_len = usize::from(input[pos]);
    pos += 1;
    if cmp_len == 0 || pos + cmp_len + 2 > input.len() {
        return drop_header;
    }
    pos += cmp_len;

    let ext_len = u16::from_be_bytes([input[pos], input[pos + 1]]);
    pos += 2;
    let eff_max = if relax_boundary {
        u16::MAX
    } else {
        max_ext_len
    };
    if ext_len > eff_max {
        return false;
    }
    let end = pos + usize::from(ext_len);
    if !drop_header && end > input.len() {
        return false;
    }
    allow_trailing || end == input.len()
}

fn eval_http_smuggling_ref(
    input: &[u8],
    drop_header: bool,
    relax_boundary: bool,
    allow_trailing: bool,
    weaken_content: bool,
) -> bool {
    let Ok(text) = std::str::from_utf8(input) else {
        return false;
    };
    let header_block = text.split("\r\n\r\n").next().unwrap_or(text);

    // Bare CR or bare LF detection
    if !allow_trailing {
        let bytes = header_block.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
                return false;
            }
            if b == b'\n' && (i == 0 || bytes.get(i - 1) != Some(&b'\r')) {
                return false;
            }
        }
    }

    let mut cl_count = 0usize;
    let mut saw_te = false;
    let mut cl_before_te = false;
    let mut te_before_cl = false;
    let mut has_mixed_case_te = false;

    for (line_idx, line) in header_block.split("\r\n").enumerate() {
        if line_idx == 0 {
            continue;
        }
        if !weaken_content && (line.starts_with(' ') || line.starts_with('\t')) {
            return false; // obs-fold
        }
        if let Some((raw_name, _)) = line.split_once(':') {
            let trimmed = raw_name.trim();
            let lower = trimmed.to_ascii_lowercase();
            if lower == "content-length" {
                cl_count += 1;
                if saw_te {
                    te_before_cl = true;
                }
            } else if lower == "transfer-encoding" {
                if trimmed != "Transfer-Encoding" {
                    has_mixed_case_te = true;
                }
                saw_te = true;
                if cl_count > 0 {
                    cl_before_te = true;
                }
            }
        }
    }

    if !drop_header && (cl_count > 1 || (cl_before_te && !has_mixed_case_te)) {
        return false;
    }
    if !relax_boundary && te_before_cl {
        return false;
    }
    weaken_content || !has_mixed_case_te || cl_count == 0
}

fn eval_json_frame_vacuity_ref(
    input: &[u8],
    max_depth: u8,
    reject_duplicate_keys: bool,
    drop_header: bool,
    relax_boundary: bool,
    allow_trailing: bool,
    weaken_content: bool,
) -> bool {
    let _ = weaken_content;
    if !allow_trailing && input.iter().any(|&b| b == 0 || b == 0x7F) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(input) else {
        return false;
    };
    let trimmed = text.trim();
    if !drop_header && (!trimmed.starts_with('{') && !trimmed.starts_with('[')) {
        return false;
    }
    let eff_depth = if relax_boundary {
        64usize
    } else {
        usize::from(max_depth)
    };
    // Check nesting depth
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for b in trimmed.bytes() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > eff_depth {
                        return false;
                    }
                }
                b'}' | b']' => {
                    if depth == 0 {
                        return false;
                    }
                    depth -= 1;
                }
                _ => {}
            }
        }
    }
    if in_str || depth != 0 {
        return false;
    }
    if !drop_header && reject_duplicate_keys && has_duplicate_top_level_key(trimmed) {
        return false;
    }
    let mut de = serde_json::Deserializer::from_str(trimmed);
    if serde::Deserialize::deserialize(&mut de)
        .map(|_: serde_json::Value| ())
        .is_err()
    {
        return false;
    }
    if !allow_trailing && de.end().is_err() {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn eval_mqtt_vacuity_ref(
    input: &[u8],
    max_remaining_len: u32,
    drop_len: bool,
    drop_header: bool,
    relax_boundary: bool,
    allow_trailing: bool,
    weaken_content: bool,
) -> bool {
    if input.len() < 2 {
        return false;
    }
    let pkt_type = input[0] >> 4;
    let flags = input[0] & 0x0F;
    if !drop_header && !(1..=14).contains(&pkt_type) {
        return false;
    }
    if !weaken_content {
        let ok_flags = match pkt_type {
            3 => (flags & 0x06) != 0x06,
            6 | 8 | 10 => flags == 0x02,
            _ => flags == 0x00,
        };
        if !ok_flags {
            return false;
        }
    }
    let mut mult = 1u32;
    let mut rem = 0u32;
    let mut pos = 1usize;
    let mut done = false;
    for idx in 0..4usize {
        if pos >= input.len() {
            return false;
        }
        let b = input[pos];
        pos += 1;
        if !drop_header && idx > 0 && b == 0 {
            return false;
        }
        rem = rem.saturating_add(u32::from(b & 0x7F).saturating_mul(mult));
        if (b & 0x80) == 0 {
            done = true;
            break;
        }
        mult = mult.saturating_mul(128);
    }
    if !done {
        return relax_boundary;
    }
    if !drop_len && !relax_boundary && rem > max_remaining_len {
        return false;
    }
    let expected = pos.saturating_add(rem as usize);
    if input.len() < expected {
        return false;
    }
    allow_trailing || input.len() == expected
}

fn eval_dns_vacuity_ref(
    input: &[u8],
    max_questions: u16,
    drop_header: bool,
    relax_boundary: bool,
    allow_trailing: bool,
    weaken_content: bool,
) -> bool {
    if input.len() < 12 {
        return drop_header;
    }
    let qdcount = u16::from_be_bytes([input[4], input[5]]);
    let ancount = u16::from_be_bytes([input[6], input[7]]);
    let nscount = u16::from_be_bytes([input[8], input[9]]);
    let arcount = u16::from_be_bytes([input[10], input[11]]);
    if !drop_header && qdcount == 0 {
        return false;
    }
    if !relax_boundary && qdcount > max_questions {
        return false;
    }
    let total_rrs = u32::from(ancount) + u32::from(nscount) + u32::from(arcount);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name_vacuity(input, pos, weaken_content) else {
            return false;
        };
        if next + 4 > input.len() {
            return false;
        }
        pos = next + 4;
    }
    for _ in 0..total_rrs {
        let Some(next) = skip_dns_name_vacuity(input, pos, weaken_content) else {
            return false;
        };
        if next + 10 > input.len() {
            return false;
        }
        let rdlen = usize::from(u16::from_be_bytes([input[next + 8], input[next + 9]]));
        if next + 10 + rdlen > input.len() {
            return false;
        }
        pos = next + 10 + rdlen;
    }
    allow_trailing || pos == input.len()
}

fn skip_dns_name_vacuity(input: &[u8], start: usize, weaken_content: bool) -> Option<usize> {
    let mut pos = start;
    let mut labels = 0usize;
    loop {
        if pos >= input.len() || labels > 128 {
            return None;
        }
        let lb = input[pos];
        if lb == 0 {
            return Some(pos + 1);
        }
        let top2 = lb & 0xC0;
        if top2 == 0xC0 {
            if pos + 1 >= input.len() {
                return None;
            }
            let ptr = (usize::from(lb & 0x3F) << 8) | usize::from(input[pos + 1]);
            if !weaken_content && (ptr < 12 || ptr >= pos) {
                return None;
            }
            return Some(pos + 2);
        }
        if !weaken_content && top2 != 0 {
            return None;
        }
        let l = usize::from(lb & 0x3F);
        if pos + 1 + l > input.len() {
            return None;
        }
        pos += 1 + l;
        labels += 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_modbus_vacuity_ref(
    input: &[u8],
    max_pdu_len: u16,
    drop_len: bool,
    drop_header: bool,
    relax_boundary: bool,
    allow_trailing: bool,
    weaken_content: bool,
) -> bool {
    if input.len() < 8 {
        return drop_header;
    }
    let proto_id = u16::from_be_bytes([input[2], input[3]]);
    if !drop_header && proto_id != 0 {
        return false;
    }
    let mbap_len = u16::from_be_bytes([input[4], input[5]]);
    let max_allowed = if relax_boundary {
        u16::MAX
    } else {
        max_pdu_len.saturating_add(1)
    };
    if !drop_len && !relax_boundary && (mbap_len < 2 || mbap_len > max_allowed) {
        return false;
    }
    if !weaken_content && (input[7] & 0x7F) == 0 {
        return false;
    }
    let expected = 6usize + usize::from(mbap_len);
    if input.len() < expected {
        return false;
    }
    allow_trailing || input.len() == expected
}

#[allow(clippy::too_many_arguments)]
fn eval_lenpref_vacuity_ref(
    input: &[u8],
    offset: u32,
    width: u8,
    header_bytes: u32,
    max_payload_len: u32,
    drop_header: bool,
    relax_boundary: bool,
    allow_trailing: bool,
) -> bool {
    let hdr = header_bytes as usize;
    let off = offset as usize;
    if input.len() < hdr || off + usize::from(width) > input.len() {
        return drop_header;
    }
    let pay: u32 = match width {
        1 => u32::from(input[off]),
        2 => u32::from(u16::from_be_bytes([input[off], input[off + 1]])),
        _ => u32::from_be_bytes([input[off], input[off + 1], input[off + 2], input[off + 3]]),
    };
    if !relax_boundary && pay > max_payload_len {
        return false;
    }
    let expected = hdr + pay as usize;
    if input.len() < expected {
        return false;
    }
    allow_trailing || input.len() == expected
}

fn eval_c7_ref(
    input: &[u8],
    schema: &caisson_protocol::DeclassifierSchemaSpec,
    drop_header: bool,
    relax_boundary: bool,
    allow_trailing: bool,
    weaken_content: bool,
) -> bool {
    if !allow_trailing
        && input
            .iter()
            .any(|&b| b == 0x7f || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')))
    {
        return false;
    }

    // Check raw trailing bytes / syntax
    let Ok(text) = std::str::from_utf8(input) else {
        return false;
    };
    let trimmed = text.trim();
    if !allow_trailing && (!trimmed.starts_with('{') || !trimmed.ends_with('}')) {
        return false;
    }

    // Build a relaxed or strict schema copy depending on fault family
    let mut eff_schema = schema.clone();
    if relax_boundary {
        eff_schema.max_depth = 64;
        for field in eff_schema.fields.values_mut() {
            if field.value_kind == "u64_range" {
                field.max_u64 = Some(u64::MAX);
            }
            if field.value_kind == "ascii_id" {
                field.max_len = Some(4096);
            }
        }
    }

    if drop_header {
        // Simulate dropping duplicate-key detection by using standard serde_json::Value parsing
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
        else {
            return false;
        };
        let filtered: serde_json::Map<String, serde_json::Value> = map
            .into_iter()
            .filter(|(k, _)| eff_schema.fields.contains_key(k))
            .collect();
        let Ok(re_serialized) = serde_json::to_vec(&serde_json::Value::Object(filtered)) else {
            return false;
        };
        return validate_and_reemit_jcs(&re_serialized, &eff_schema).is_ok();
    }

    if relax_boundary {
        // Also simulate skipping `..` traversal check on ascii_id when relaxing boundary checks
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
        else {
            return false;
        };
        for (name, field) in &eff_schema.fields {
            if !map.contains_key(name) {
                return false;
            }
            if field.value_kind == "enum" {
                let Some(s) = map.get(name).and_then(serde_json::Value::as_str) else {
                    return false;
                };
                if !weaken_content && !field.allowed_values.iter().any(|v| v == s) {
                    return false;
                }
            }
        }
        return true;
    }

    if allow_trailing {
        // Simulate accepting trailing bytes after the first valid JSON object
        let mut de = serde_json::Deserializer::from_str(trimmed);
        if let Ok(serde_json::Value::Object(map)) = serde::Deserialize::deserialize(&mut de) {
            let filtered: serde_json::Map<String, serde_json::Value> = map
                .into_iter()
                .filter(|(k, _)| eff_schema.fields.contains_key(k))
                .collect();
            if let Ok(bytes) = serde_json::to_vec(&serde_json::Value::Object(filtered)) {
                return validate_and_reemit_jcs(&bytes, &eff_schema).is_ok();
            }
        }
        return false;
    }

    if weaken_content {
        // Simulate dropping enum domain validation
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed)
        else {
            return false;
        };
        return eff_schema.fields.keys().all(|k| map.contains_key(k));
    }

    // Strict check: strip optional extra untrusted fields ONLY after checking duplicate keys/depth
    let Ok(val) = parse_strict_object_for_c7_ref(trimmed, usize::from(eff_schema.max_depth)) else {
        return false;
    };
    let filtered: serde_json::Map<String, serde_json::Value> = val
        .into_iter()
        .filter(|(k, _)| eff_schema.fields.contains_key(k))
        .collect();
    let Ok(re_serialized) = serde_json::to_vec(&serde_json::Value::Object(filtered)) else {
        return false;
    };
    validate_and_reemit_jcs(&re_serialized, &eff_schema).is_ok()
}

fn parse_strict_object_for_c7_ref(
    text: &str,
    max_depth: usize,
) -> Result<serde_json::Map<String, serde_json::Value>, ()> {
    // Reject obvious duplicate keys and excessive nesting depth in input JSON.
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for b in text.bytes() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > max_depth {
                        return Err(());
                    }
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
    }
    // Check top-level duplicate keys via lightweight token scan + serde_json validation.
    let mut de = serde_json::Deserializer::from_str(text);
    let val: serde_json::Value = serde::Deserialize::deserialize(&mut de).map_err(|_| ())?;
    de.end().map_err(|_| ())?;
    let serde_json::Value::Object(map) = val else {
        return Err(());
    };
    // Verify no top-level key appears twice in the raw object text.
    if has_duplicate_top_level_key(text) {
        return Err(());
    }
    Ok(map)
}

fn has_duplicate_top_level_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut seen_open = false;
    let mut seen = std::collections::BTreeSet::<String>::new();

    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                depth += 1;
                seen_open = true;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
                if seen_open && depth == 0 {
                    break;
                }
            }
            b'[' => {
                depth += 1;
                seen_open = true;
                i += 1;
            }
            b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
                if seen_open && depth == 0 {
                    break;
                }
            }
            b'"' => {
                let start = i + 1;
                i += 1;
                let mut esc = false;
                while i < bytes.len() {
                    if esc {
                        esc = false;
                        i += 1;
                    } else if bytes[i] == b'\\' {
                        esc = true;
                        i += 1;
                    } else if bytes[i] == b'"' {
                        break;
                    } else {
                        i += 1;
                    }
                }
                let end = i;
                i = i.saturating_add(1);
                // Look ahead past whitespace for ':' to identify an object key at depth == 1
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if depth == 1 && bytes.get(j) == Some(&b':') {
                    if let Ok(key) = std::str::from_utf8(&bytes[start..end]) {
                        if !seen.insert(key.to_owned()) {
                            return true;
                        }
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    false
}

/// Runs the 8-family vacuity killer against `spec`, `primary_wasm`, the hostile `pov_cases`, and a
/// representative `benign_sample`.
///
/// First verifies the real `primary_wasm` allows `benign_sample`, then exercises all 8 distinct
/// fault-mutant families (`REQUIRED_VACUITY_FAMILIES = 8`), requiring `8/8` (`100.0%`) killed.
pub fn run_vacuity_killer(
    spec: &CaissonGuardSpecV1,
    primary_wasm: &[u8],
    pov_cases: &[PovMutant],
    benign_sample: &[u8],
) -> Result<VacuityReport, VerifyError> {
    // Sanity-check real primary_wasm accepts the benign probe.
    let benign_allowed = match spec.kind {
        GuardKind::BeeShieldEnvoyWasm => {
            eval_bee_guard(primary_wasm, benign_sample, spec.bounds.max_fuel)?.allowed
        }
        GuardKind::CaplockC7Declassifier => {
            let schema = spec.output_schema.as_ref().ok_or_else(|| {
                VerifyError::GateFailed("CaplockC7Declassifier missing output_schema".to_owned())
            })?;
            eval_c7_declassifier(primary_wasm, benign_sample, schema, spec.bounds.max_fuel)?.allowed
        }
    };

    let mut outcomes = Vec::with_capacity(VacuityFamily::all().len());
    let mut sarif_results = Vec::new();
    let mut killed_count = 0u32;

    for family in VacuityFamily::all() {
        let mut killer: Option<String> = None;

        // A mutant that rejects a known-valid benign sample is killed by the benign oracle.
        if benign_allowed && !eval_reference_with_fault(spec, benign_sample, Some(family)) {
            killer = Some("benign-probe-001".to_owned());
        }

        // Otherwise, any hostile PoV mutant that the faulty mutant mistakenly ALLOWS kills it.
        if killer.is_none() {
            for pov in pov_cases {
                if eval_reference_with_fault(spec, &pov.payload, Some(family)) {
                    killer = Some(pov.id.clone());
                    break;
                }
            }
        }

        let killed = killer.is_some();
        if killed {
            killed_count += 1;
        } else {
            sarif_results.push(make_sarif_result(
                RULE_VERIFY_VACUITY,
                &spec.spec_id,
                format!(
                    "vacuity fault-mutant family `{}` survived PoV + benign corpus",
                    family.as_str()
                ),
            ));
        }

        outcomes.push(VacuityFamilyOutcome {
            family,
            killed,
            killer_case_id: killer,
        });
    }

    let families_tested = u32::try_from(outcomes.len()).unwrap_or(REQUIRED_VACUITY_FAMILIES);
    let passed = families_tested >= REQUIRED_VACUITY_FAMILIES
        && killed_count == families_tested
        && benign_allowed;
    let pct = if families_tested == 0 {
        0.0
    } else {
        (f64::from(killed_count) / f64::from(families_tested)) * 100.0
    };
    let kill_ratio_summary = format!("{killed_count}/{families_tested} ({pct:.1}%)");

    Ok(VacuityReport {
        families_tested,
        families_killed: killed_count,
        outcomes,
        passed,
        kill_ratio_summary,
        sarif_results,
    })
}
