//! Independent Direct IR Abstract Interpreter for `TransducerIr`.
//!
//! Provides a second, completely independent semantic execution representation of every compiled
//! LangSec transducer directly over [`TransducerIr`] in pure Rust (zero shared code with
//! `wasm_codegen.rs` or `wasmi`). Used by Plane B's native dual-lineage differential verifier
//! (`DualLineageMode::NativeIrAndWasm`) to cross-check compiled Wasm MVP bytecode bit-for-bit
//! against direct IR semantics -- zero rubber-stamping!

use std::collections::{BTreeMap, BTreeSet};

use caisson_protocol::{canonicalize_jcs, GuardKind};

use crate::ir::{CompiledDeclassifierSchema, CompiledFieldDomain, CompiledRule, TransducerIr};

/// Result of evaluating a `BeeShieldEnvoyWasm` guard directly via the IR abstract interpreter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrGuardEval {
    /// True iff all IR rules allowed the frame (`status_code == 0`).
    pub allowed: bool,
    /// `0` on ALLOW; exact deny status code on DENY.
    pub status_code: u16,
}

/// Result of evaluating a `CaplockC7Declassifier` directly via the IR abstract interpreter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrDeclassEval {
    /// True iff all IR rules, strict JSON parsing, duplicate-key/depth/UTF-8 checks, and finite
    /// schema extraction succeeded.
    pub allowed: bool,
    /// `0` on ALLOW; exact deny status code on DENY.
    pub status_code: u16,
    /// Canonical RFC 8785 JCS bytes re-emitted directly from the finite schema (`None` on DENY).
    pub canonical_jcs: Option<Vec<u8>>,
}

/// Evaluates `ir` directly as a `BeeShieldEnvoyWasm` boundary guard over `input`.
#[must_use]
pub fn eval_ir_guard(ir: &TransducerIr, input: &[u8]) -> IrGuardEval {
    let default_deny = ir
        .spec
        .expected_deny_status_codes
        .first()
        .copied()
        .unwrap_or(400);

    // Bounds sanity check matching `build_bounds_checker`.
    if input.is_empty()
        || input.len() > ir.spec.bounds.max_input_bytes as usize
        || input.len() > ir.memory_layout.io_limit as usize
    {
        return IrGuardEval {
            allowed: false,
            status_code: default_deny,
        };
    }

    let forbid_trailing_deny = ir.rules.iter().find_map(|r| match *r {
        CompiledRule::ForbidTrailingBytes { deny_code } => Some(deny_code),
        _ => None,
    });

    for rule in &ir.rules {
        let rc = match rule {
            CompiledRule::MaxLength { max_len, deny_code } => {
                if input.len() > *max_len as usize {
                    *deny_code
                } else {
                    0
                }
            }
            CompiledRule::RequirePrefix {
                offset,
                bytes,
                deny_code,
            } => {
                let start = *offset as usize;
                let end = start.saturating_add(bytes.len());
                if end > input.len() || input[start..end] != bytes[..] {
                    *deny_code
                } else {
                    0
                }
            }
            CompiledRule::U16Range {
                offset,
                min,
                max,
                deny_code,
                ..
            } => {
                let start = *offset as usize;
                if start.saturating_add(2) > input.len() {
                    *deny_code
                } else {
                    let val = u16::from_be_bytes([input[start], input[start + 1]]);
                    if val < *min || val > *max {
                        *deny_code
                    } else {
                        0
                    }
                }
            }
            CompiledRule::DenyPattern {
                matcher, deny_code, ..
            } => {
                if matcher.is_match(input) {
                    *deny_code
                } else {
                    0
                }
            }
            CompiledRule::RequirePattern {
                matcher, deny_code, ..
            } => {
                if matcher.is_match(input) {
                    0
                } else {
                    *deny_code
                }
            }
            CompiledRule::TlsClientHelloMaxExtLen {
                max_ext_len,
                deny_code,
            } => eval_tls_clienthello_ir(
                input,
                *max_ext_len,
                *deny_code,
                ir.spec.bounds.max_input_bytes,
                forbid_trailing_deny,
            ),
            CompiledRule::RejectHttpSmuggling { deny_code } => {
                eval_http_smuggling_ir(input, *deny_code, forbid_trailing_deny)
            }
            CompiledRule::JsonFrame {
                max_depth,
                reject_duplicate_keys,
                deny_code,
            } => eval_json_frame_ir(
                input,
                *max_depth,
                *reject_duplicate_keys,
                *deny_code,
                forbid_trailing_deny,
            ),
            CompiledRule::MqttPacketFrame {
                max_remaining_len,
                deny_code,
            } => eval_mqtt_frame_ir(input, *max_remaining_len, *deny_code, forbid_trailing_deny),
            CompiledRule::DnsPacketFrame {
                max_questions,
                deny_code,
            } => eval_dns_frame_ir(input, *max_questions, *deny_code, forbid_trailing_deny),
            CompiledRule::ModbusTcpFrame {
                max_pdu_len,
                deny_code,
            } => eval_modbus_tcp_ir(input, *max_pdu_len, *deny_code, forbid_trailing_deny),
            CompiledRule::LengthPrefixedFrame {
                offset,
                width,
                header_bytes,
                max_payload_len,
                deny_code,
            } => eval_length_prefixed_ir(
                input,
                *offset,
                *width,
                *header_bytes,
                *max_payload_len,
                *deny_code,
                forbid_trailing_deny,
            ),
            CompiledRule::ExactFixedLength {
                expected_len,
                deny_code,
            } => {
                if input.len() != *expected_len as usize {
                    *deny_code
                } else {
                    0
                }
            }
            CompiledRule::ForbidTrailingBytes { .. } => 0,
        };
        if rc != 0 {
            return IrGuardEval {
                allowed: false,
                status_code: rc,
            };
        }
    }

    IrGuardEval {
        allowed: true,
        status_code: 0,
    }
}

/// Evaluates `ir` directly as a `CaplockC7Declassifier` over `input`.
#[must_use]
pub fn eval_ir_declassifier(ir: &TransducerIr, input: &[u8]) -> IrDeclassEval {
    if ir.spec.kind != GuardKind::CaplockC7Declassifier {
        return IrDeclassEval {
            allowed: false,
            status_code: 400,
            canonical_jcs: None,
        };
    }
    let Some(schema) = ir.declassifier_schema.as_ref() else {
        return IrDeclassEval {
            allowed: false,
            status_code: 400,
            canonical_jcs: None,
        };
    };

    if input.is_empty() || input.len() > ir.spec.bounds.max_input_bytes as usize {
        return IrDeclassEval {
            allowed: false,
            status_code: 400,
            canonical_jcs: None,
        };
    }

    let forbid_trailing_deny = ir.rules.iter().find_map(|r| match *r {
        CompiledRule::ForbidTrailingBytes { deny_code } => Some(deny_code),
        _ => None,
    });

    // Evaluate pre-JSON wire rules (MaxLength, DenyPattern, RequirePattern, etc.).
    for rule in &ir.rules {
        let rc = match rule {
            CompiledRule::MaxLength { max_len, deny_code } => {
                if input.len() > *max_len as usize {
                    *deny_code
                } else {
                    0
                }
            }
            CompiledRule::DenyPattern {
                matcher, deny_code, ..
            } => {
                if matcher.is_match(input) {
                    *deny_code
                } else {
                    0
                }
            }
            CompiledRule::RequirePattern {
                matcher, deny_code, ..
            } => {
                if matcher.is_match(input) {
                    0
                } else {
                    *deny_code
                }
            }
            _ => 0,
        };
        if rc != 0 {
            return IrDeclassEval {
                allowed: false,
                status_code: rc,
                canonical_jcs: None,
            };
        }
    }

    eval_c7_json_ir(
        input,
        schema,
        ir.spec.bounds.max_output_bytes as usize,
        forbid_trailing_deny,
    )
}

// ---------------------------------------------------------------------------
// Protocol Framers (Independent Pure-Rust Semantics)
// ---------------------------------------------------------------------------

fn eval_tls_clienthello_ir(
    input: &[u8],
    max_ext_len: u16,
    ext_deny: u16,
    max_input_bytes: u32,
    forbid_trailing_deny: Option<u16>,
) -> u16 {
    let trailing_deny = forbid_trailing_deny.unwrap_or(400);
    if input.len() < 44 {
        return 400;
    }
    if input[0] != 0x16 {
        return 400;
    }
    let legacy_ver = u16::from_be_bytes([input[1], input[2]]);
    if !(0x0301..=0x0304).contains(&legacy_ver) {
        return 400;
    }
    let rec_len = usize::from(u16::from_be_bytes([input[3], input[4]]));
    if rec_len < 4 || rec_len > max_input_bytes as usize {
        return 400;
    }
    if forbid_trailing_deny.is_some() {
        if rec_len != input.len() - 5 {
            return trailing_deny;
        }
    } else if rec_len > input.len() - 5 {
        return trailing_deny;
    }
    if input[5] != 0x01 {
        return 400;
    }
    let hs_len =
        (usize::from(input[6]) << 16) | (usize::from(input[7]) << 8) | usize::from(input[8]);
    if forbid_trailing_deny.is_some() {
        if hs_len + 4 != rec_len {
            return 400;
        }
    } else if hs_len + 4 > rec_len {
        return 400;
    }

    let end = 5 + rec_len;
    let mut pos = 43usize; // 5 rec + 4 hs + 2 client_ver + 32 random
    if pos + 1 > end {
        return 400;
    }
    let sid_len = usize::from(input[pos]);
    if sid_len > 32 {
        return 400;
    }
    pos += 1 + sid_len;
    if pos + 2 > end {
        return 400;
    }
    let cs_len = usize::from(u16::from_be_bytes([input[pos], input[pos + 1]]));
    if cs_len > 4096 {
        return 400;
    }
    pos += 2 + cs_len;
    if pos + 1 > end {
        return 400;
    }
    let cmp_len = usize::from(input[pos]);
    pos += 1 + cmp_len;
    if pos + 2 > end {
        return 400;
    }
    let ext_total_len = u16::from_be_bytes([input[pos], input[pos + 1]]);
    if ext_total_len > max_ext_len {
        return ext_deny;
    }
    pos += 2 + usize::from(ext_total_len);
    if pos > end {
        return 400;
    }
    if forbid_trailing_deny.is_some() && pos != input.len() {
        return trailing_deny;
    }
    0
}

fn eval_http_smuggling_ir(input: &[u8], deny_code: u16, forbid_trailing_deny: Option<u16>) -> u16 {
    let n = input.len();
    let mut p = 0usize;
    let mut line_num = 0usize;
    let mut cl_count = 0usize;
    let mut te_count = 0usize;
    let mut cl_value: u64 = 0;
    let mut saw_empty_line = false;

    while p < n {
        let line_start = p;
        while p < n {
            let b = input[p];
            if b >= 0x20 {
                p += 1;
                continue;
            }
            if b == b'\r' {
                if p + 1 >= n || input[p + 1] != b'\n' {
                    return deny_code;
                }
                break;
            }
            if b == b'\t' && line_num > 0 && p > line_start {
                p += 1;
                continue;
            }
            return deny_code;
        }
        if p >= n {
            // Reached EOF mid-line without `\r\n` terminator.
            return deny_code;
        }
        let line = &input[line_start..p];
        if line_num == 0 {
            if line.is_empty() {
                return deny_code;
            }
            line_num = 1;
        } else if line.is_empty() {
            saw_empty_line = true;
            p += 2; // advance past terminating `\r\n`
            break;
        } else {
            let first = line[0];
            if !(0x21..=0x7E).contains(&first) {
                return deny_code;
            }
            let first_lo = first | 0x20;
            if first_lo == b'c'
                && line.len() >= 15
                && line[..14].eq_ignore_ascii_case(b"content-length")
            {
                if line[14] != b':' {
                    return deny_code;
                }
                cl_count += 1;
                if cl_count > 1 || te_count > 0 {
                    return deny_code;
                }
                if forbid_trailing_deny.is_some() {
                    let Some(val) = parse_http_content_length_value(&line[15..]) else {
                        return deny_code;
                    };
                    cl_value = val;
                }
            } else if first_lo == b't'
                && line.len() >= 18
                && line[..17].eq_ignore_ascii_case(b"transfer-encoding")
            {
                if line[17] != b':' {
                    return deny_code;
                }
                te_count += 1;
                if te_count > 1 || cl_count > 0 {
                    return deny_code;
                }
            }
        }
        p += 2;
    }

    if line_num == 0 {
        return deny_code;
    }

    if let Some(trailing_deny) = forbid_trailing_deny {
        if !saw_empty_line {
            return deny_code;
        }
        let body = &input[p..];
        if te_count == 1 {
            if !validate_http_chunked_exact(body) {
                return trailing_deny;
            }
        } else {
            let expected = if cl_count == 1 { cl_value } else { 0 };
            if (body.len() as u64) != expected {
                return trailing_deny;
            }
        }
    }

    0
}

fn parse_http_content_length_value(raw: &[u8]) -> Option<u64> {
    let mut i = 0usize;
    while i < raw.len() && (raw[i] == b' ' || raw[i] == b'\t') {
        i += 1;
    }
    let mut end = raw.len();
    while end > i && (raw[end - 1] == b' ' || raw[end - 1] == b'\t') {
        end -= 1;
    }
    if i >= end {
        return None;
    }
    let mut val = 0u64;
    for &b in &raw[i..end] {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        if val > 1_048_576 {
            return None;
        }
    }
    Some(val)
}

fn validate_http_chunked_exact(body: &[u8]) -> bool {
    let mut p = 0usize;
    let n = body.len();
    loop {
        if p >= n {
            return false;
        }
        let mut size: usize = 0;
        let mut digits = 0usize;
        while p < n && body[p].is_ascii_hexdigit() {
            let d = match body[p] {
                b'0'..=b'9' => usize::from(body[p] - b'0'),
                b'a'..=b'f' => usize::from(body[p] - b'a' + 10),
                b'A'..=b'F' => usize::from(body[p] - b'A' + 10),
                _ => return false,
            };
            size = match size.checked_mul(16).and_then(|v| v.checked_add(d)) {
                Some(v) if v <= 65_536 => v,
                _ => return false,
            };
            digits += 1;
            p += 1;
        }
        if digits == 0 || p + 2 > n || body[p] != b'\r' || body[p + 1] != b'\n' {
            return false;
        }
        p += 2;
        if size == 0 {
            // Final CRLF after 0-chunk (no trailing smuggled bytes permitted!).
            return p + 2 == n && body[p] == b'\r' && body[p + 1] == b'\n';
        }
        let next = match p.checked_add(size) {
            Some(v) if v + 2 <= n => v,
            _ => return false,
        };
        if body[next] != b'\r' || body[next + 1] != b'\n' {
            return false;
        }
        p = next + 2;
    }
}

fn eval_mqtt_frame_ir(
    input: &[u8],
    max_remaining_len: u32,
    deny_code: u16,
    forbid_trailing_deny: Option<u16>,
) -> u16 {
    if input.len() < 2 {
        return deny_code;
    }
    let header = input[0];
    let pkt_type = header >> 4;
    let flags = header & 0x0F;
    if !(1..=14).contains(&pkt_type) {
        return deny_code;
    }
    // Validate MQTT fixed header reserved flags per MQTT 3.1.1 / 5.0 spec.
    let valid_flags = match pkt_type {
        3 => (flags & 0x06) != 0x06, // PUBLISH: QoS 3 is forbidden
        6 | 8 | 10 => flags == 0x02, // PUBREL, SUBSCRIBE, UNSUBSCRIBE require 0b0010
        _ => flags == 0x00,
    };
    if !valid_flags {
        return deny_code;
    }

    // Variable-length integer (1..=4 bytes, rejecting overlong encodings).
    let mut mult: u32 = 1;
    let mut rem_len: u32 = 0;
    let mut pos = 1usize;
    let mut done = false;
    for byte_idx in 0..4usize {
        if pos >= input.len() {
            return deny_code;
        }
        let b = input[pos];
        pos += 1;
        // Overlong varint check: final continuation byte cannot be 0x00 when byte_idx > 0.
        if byte_idx > 0 && b == 0 {
            return deny_code;
        }
        rem_len = match rem_len.checked_add(u32::from(b & 0x7F).saturating_mul(mult)) {
            Some(v) => v,
            None => return deny_code,
        };
        if (b & 0x80) == 0 {
            done = true;
            break;
        }
        mult = mult.saturating_mul(128);
    }
    if !done || rem_len > max_remaining_len {
        return deny_code;
    }
    let Some(expected_total) = pos.checked_add(rem_len as usize) else {
        return deny_code;
    };
    if input.len() < expected_total {
        return deny_code;
    }
    if let Some(trailing_deny) = forbid_trailing_deny {
        if input.len() != expected_total {
            return trailing_deny;
        }
    }
    0
}

fn eval_dns_frame_ir(
    input: &[u8],
    max_questions: u16,
    deny_code: u16,
    forbid_trailing_deny: Option<u16>,
) -> u16 {
    if input.len() < 12 {
        return deny_code;
    }
    let qdcount = u16::from_be_bytes([input[4], input[5]]);
    let ancount = u16::from_be_bytes([input[6], input[7]]);
    let nscount = u16::from_be_bytes([input[8], input[9]]);
    let arcount = u16::from_be_bytes([input[10], input[11]]);

    if qdcount == 0 || qdcount > max_questions {
        return deny_code;
    }
    let total_rrs = u32::from(ancount) + u32::from(nscount) + u32::from(arcount);
    if total_rrs > 64 {
        return deny_code;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = parse_dns_name_ir(input, pos) else {
            return deny_code;
        };
        if next + 4 > input.len() {
            return deny_code;
        }
        pos = next + 4; // QTYPE (2) + QCLASS (2)
    }

    for _ in 0..total_rrs {
        let Some(next) = parse_dns_name_ir(input, pos) else {
            return deny_code;
        };
        if next + 10 > input.len() {
            return deny_code;
        }
        let rdlen = usize::from(u16::from_be_bytes([input[next + 8], input[next + 9]]));
        let rr_end = next + 10 + rdlen;
        if rr_end > input.len() {
            return deny_code;
        }
        pos = rr_end;
    }

    if let Some(trailing_deny) = forbid_trailing_deny {
        if pos != input.len() {
            return trailing_deny;
        }
    }
    0
}

fn parse_dns_name_ir(input: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut total_name_len = 0usize;
    let mut labels = 0usize;
    loop {
        if pos >= input.len() || labels > 128 {
            return None;
        }
        let len_byte = input[pos];
        if len_byte == 0 {
            return Some(pos + 1);
        }
        let top2 = len_byte & 0xC0;
        if top2 == 0xC0 {
            // RFC 1035 compression pointer: must point strictly backward and within packet.
            if pos + 1 >= input.len() {
                return None;
            }
            let ptr = (usize::from(len_byte & 0x3F) << 8) | usize::from(input[pos + 1]);
            if ptr < 12 || ptr >= pos {
                return None;
            }
            return Some(pos + 2);
        }
        if top2 != 0 {
            // Reserved 01 / 10 label types forbidden.
            return None;
        }
        let label_len = usize::from(len_byte);
        total_name_len += label_len + 1;
        if total_name_len > 255 || pos + 1 + label_len > input.len() {
            return None;
        }
        pos += 1 + label_len;
        labels += 1;
    }
}

fn eval_modbus_tcp_ir(
    input: &[u8],
    max_pdu_len: u16,
    deny_code: u16,
    forbid_trailing_deny: Option<u16>,
) -> u16 {
    // 7-byte MBAP header + at least 1-byte Function Code = 8 bytes minimum.
    if input.len() < 8 {
        return deny_code;
    }
    let proto_id = u16::from_be_bytes([input[2], input[3]]);
    if proto_id != 0 {
        return deny_code;
    }
    let mbap_len = u16::from_be_bytes([input[4], input[5]]);
    // mbap_len includes Unit ID (1 byte) + PDU (1..=max_pdu_len bytes).
    if mbap_len < 2 || mbap_len > max_pdu_len.saturating_add(1) {
        return deny_code;
    }
    let func_code = input[7];
    if func_code == 0 || (func_code & 0x7F) == 0 {
        return deny_code;
    }
    let expected_total = 6usize + usize::from(mbap_len);
    if input.len() < expected_total {
        return deny_code;
    }
    if let Some(trailing_deny) = forbid_trailing_deny {
        if input.len() != expected_total {
            return trailing_deny;
        }
    }
    0
}

fn eval_length_prefixed_ir(
    input: &[u8],
    offset: u32,
    width: u8,
    header_bytes: u32,
    max_payload_len: u32,
    deny_code: u16,
    forbid_trailing_deny: Option<u16>,
) -> u16 {
    let off = offset as usize;
    let w = usize::from(width);
    let hdr = header_bytes as usize;
    if input.len() < hdr || off.saturating_add(w) > input.len() {
        return deny_code;
    }
    let payload_len: u32 = match width {
        1 => u32::from(input[off]),
        2 => u32::from(u16::from_be_bytes([input[off], input[off + 1]])),
        4 => u32::from_be_bytes([input[off], input[off + 1], input[off + 2], input[off + 3]]),
        _ => return deny_code,
    };
    if payload_len > max_payload_len {
        return deny_code;
    }
    let Some(expected_total) = hdr.checked_add(payload_len as usize) else {
        return deny_code;
    };
    if input.len() < expected_total {
        return deny_code;
    }
    if let Some(trailing_deny) = forbid_trailing_deny {
        if input.len() != expected_total {
            return trailing_deny;
        }
    }
    0
}

// ---------------------------------------------------------------------------
// Strict Iterative RFC 8259 JSON Structural Framer & C7 JCS Transducer
// ---------------------------------------------------------------------------

fn skip_json_ws(input: &[u8], mut p: usize) -> usize {
    while p < input.len() && matches!(input[p], b' ' | b'\t' | b'\r' | b'\n') {
        p += 1;
    }
    p
}

fn parse_json_string_raw(input: &[u8], start: usize) -> Option<(usize, Vec<u8>)> {
    if start >= input.len() || input[start] != b'"' {
        return None;
    }
    let mut p = start + 1;
    let mut raw_inner = Vec::new();
    while p < input.len() {
        let b = input[p];
        if b == b'"' {
            if std::str::from_utf8(&raw_inner).is_err() {
                return None;
            }
            return Some((p + 1, raw_inner));
        }
        if b < 0x20 || b == 0x7F {
            return None;
        }
        if b == b'\\' {
            p += 1;
            if p >= input.len() {
                return None;
            }
            let esc = input[p];
            match esc {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                    raw_inner.push(b'\\');
                    raw_inner.push(esc);
                    p += 1;
                }
                b'u' => {
                    if p + 4 >= input.len() {
                        return None;
                    }
                    let hex_slice = &input[p + 1..p + 5];
                    if !hex_slice.iter().all(u8::is_ascii_hexdigit) {
                        return None;
                    }
                    raw_inner.push(b'\\');
                    raw_inner.push(b'u');
                    raw_inner.extend_from_slice(hex_slice);
                    p += 5;
                }
                _ => return None,
            }
        } else {
            raw_inner.push(b);
            p += 1;
        }
    }
    None
}

fn parse_json_number(input: &[u8], start: usize) -> Option<usize> {
    let mut p = start;
    if p >= input.len() {
        return None;
    }
    if input[p] == b'-' {
        p += 1;
        if p >= input.len() {
            return None;
        }
    }
    if input[p] == b'0' {
        p += 1;
        if p < input.len() && input[p].is_ascii_digit() {
            return None; // leading zero forbidden by RFC 8259
        }
    } else if matches!(input[p], b'1'..=b'9') {
        while p < input.len() && input[p].is_ascii_digit() {
            p += 1;
        }
    } else {
        return None;
    }
    if p < input.len() && input[p] == b'.' {
        p += 1;
        let frac_start = p;
        while p < input.len() && input[p].is_ascii_digit() {
            p += 1;
        }
        if p == frac_start {
            return None;
        }
    }
    if p < input.len() && (input[p] == b'e' || input[p] == b'E') {
        p += 1;
        if p < input.len() && (input[p] == b'+' || input[p] == b'-') {
            p += 1;
        }
        let exp_start = p;
        while p < input.len() && input[p].is_ascii_digit() {
            p += 1;
        }
        if p == exp_start {
            return None;
        }
    }
    Some(p)
}

fn parse_json_value_ir(
    input: &[u8],
    start: usize,
    depth: u8,
    max_depth: u8,
    reject_duplicate_keys: bool,
) -> Option<usize> {
    let p = skip_json_ws(input, start);
    if p >= input.len() {
        return None;
    }
    match input[p] {
        b'"' => parse_json_string_raw(input, p).map(|(next, _)| next),
        b'{' => {
            if depth >= max_depth {
                return None;
            }
            let mut cur = skip_json_ws(input, p + 1);
            if cur >= input.len() {
                return None;
            }
            if input[cur] == b'}' {
                return Some(cur + 1);
            }
            let mut keys: BTreeSet<Vec<u8>> = BTreeSet::new();
            loop {
                let (after_key, key_raw) = parse_json_string_raw(input, cur)?;
                if reject_duplicate_keys && !keys.insert(key_raw) {
                    return None;
                }
                cur = skip_json_ws(input, after_key);
                if cur >= input.len() || input[cur] != b':' {
                    return None;
                }
                cur = parse_json_value_ir(
                    input,
                    cur + 1,
                    depth + 1,
                    max_depth,
                    reject_duplicate_keys,
                )?;
                cur = skip_json_ws(input, cur);
                if cur >= input.len() {
                    return None;
                }
                if input[cur] == b',' {
                    cur = skip_json_ws(input, cur + 1);
                } else if input[cur] == b'}' {
                    return Some(cur + 1);
                } else {
                    return None;
                }
            }
        }
        b'[' => {
            if depth >= max_depth {
                return None;
            }
            let mut cur = skip_json_ws(input, p + 1);
            if cur >= input.len() {
                return None;
            }
            if input[cur] == b']' {
                return Some(cur + 1);
            }
            loop {
                cur = parse_json_value_ir(input, cur, depth + 1, max_depth, reject_duplicate_keys)?;
                cur = skip_json_ws(input, cur);
                if cur >= input.len() {
                    return None;
                }
                if input[cur] == b',' {
                    cur = skip_json_ws(input, cur + 1);
                } else if input[cur] == b']' {
                    return Some(cur + 1);
                } else {
                    return None;
                }
            }
        }
        b't' => {
            if input.get(p..p + 4) == Some(b"true") {
                Some(p + 4)
            } else {
                None
            }
        }
        b'f' => {
            if input.get(p..p + 5) == Some(b"false") {
                Some(p + 5)
            } else {
                None
            }
        }
        b'n' => {
            if input.get(p..p + 4) == Some(b"null") {
                Some(p + 4)
            } else {
                None
            }
        }
        b'-' | b'0'..=b'9' => parse_json_number(input, p),
        _ => None,
    }
}

fn eval_json_frame_ir(
    input: &[u8],
    max_depth: u8,
    reject_duplicate_keys: bool,
    deny_code: u16,
    forbid_trailing_deny: Option<u16>,
) -> u16 {
    let p = skip_json_ws(input, 0);
    if p >= input.len() || (input[p] != b'{' && input[p] != b'[') {
        return deny_code;
    }
    let Some(after) = parse_json_value_ir(input, p, 0, max_depth, reject_duplicate_keys) else {
        return deny_code;
    };
    let end = skip_json_ws(input, after);
    if let Some(trailing_deny) = forbid_trailing_deny {
        if end != input.len() {
            return trailing_deny;
        }
    }
    0
}

fn is_valid_ascii_id_bytes(bytes: &[u8], max_len: u32) -> bool {
    if bytes.is_empty() || bytes.len() > max_len as usize {
        return false;
    }
    if bytes.first() == Some(&b'/') {
        return false;
    }
    if bytes.windows(2).any(|w| w == b"..") {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'))
}

fn eval_c7_json_ir(
    input: &[u8],
    schema: &CompiledDeclassifierSchema,
    max_output_bytes: usize,
    forbid_trailing_deny: Option<u16>,
) -> IrDeclassEval {
    // Must be valid UTF-8 and contain no raw control chars (except JSON whitespace outside strings;
    // inside strings, parse_json_string_raw rejects < 0x20 and 0x7F).
    if std::str::from_utf8(input).is_err() {
        return IrDeclassEval {
            allowed: false,
            status_code: 400,
            canonical_jcs: None,
        };
    }

    let p = skip_json_ws(input, 0);
    if p >= input.len() || input[p] != b'{' {
        return IrDeclassEval {
            allowed: false,
            status_code: 400,
            canonical_jcs: None,
        };
    }

    // Parse top-level object strictly (rejecting duplicate keys & depth overflow at every level).
    let mut cur = skip_json_ws(input, p + 1);
    if cur >= input.len() {
        return IrDeclassEval {
            allowed: false,
            status_code: 400,
            canonical_jcs: None,
        };
    }

    let mut seen_top_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut extracted: BTreeMap<String, serde_json::Value> = BTreeMap::new();

    if input[cur] == b'}' {
        cur += 1;
    } else {
        loop {
            let Some((after_key, key_raw)) = parse_json_string_raw(input, cur) else {
                return IrDeclassEval {
                    allowed: false,
                    status_code: 400,
                    canonical_jcs: None,
                };
            };
            if !seen_top_keys.insert(key_raw.clone()) {
                return IrDeclassEval {
                    allowed: false,
                    status_code: 400,
                    canonical_jcs: None,
                };
            }
            cur = skip_json_ws(input, after_key);
            if cur >= input.len() || input[cur] != b':' {
                return IrDeclassEval {
                    allowed: false,
                    status_code: 400,
                    canonical_jcs: None,
                };
            }
            cur = skip_json_ws(input, cur + 1);

            let key_str = std::str::from_utf8(&key_raw).unwrap_or("");
            if let Some(field) = schema.fields.iter().find(|f| f.name == key_str) {
                match &field.domain {
                    CompiledFieldDomain::Enum(allowed) => {
                        if cur >= input.len() {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 400,
                                canonical_jcs: None,
                            };
                        }
                        if input[cur] != b'"' {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 422,
                                canonical_jcs: None,
                            };
                        }
                        let Some((next, val_raw)) = parse_json_string_raw(input, cur) else {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 400,
                                canonical_jcs: None,
                            };
                        };
                        let Ok(val_str) = std::str::from_utf8(&val_raw) else {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 422,
                                canonical_jcs: None,
                            };
                        };
                        if !allowed.iter().any(|a| a == val_str) {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 422,
                                canonical_jcs: None,
                            };
                        }
                        extracted.insert(
                            field.name.clone(),
                            serde_json::Value::String(val_str.to_owned()),
                        );
                        cur = next;
                    }
                    CompiledFieldDomain::U64Range { min, max } => {
                        let Some(next) = parse_json_number(input, cur) else {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 422,
                                canonical_jcs: None,
                            };
                        };
                        let num_slice = &input[cur..next];
                        let Ok(num_str) = std::str::from_utf8(num_slice) else {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 422,
                                canonical_jcs: None,
                            };
                        };
                        let Ok(v) = num_str.parse::<u64>() else {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 422,
                                canonical_jcs: None,
                            };
                        };
                        if v < *min || v > *max {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 422,
                                canonical_jcs: None,
                            };
                        }
                        extracted.insert(field.name.clone(), serde_json::Value::from(v));
                        cur = next;
                    }
                    CompiledFieldDomain::Bool => {
                        if input.get(cur..cur + 4) == Some(b"true") {
                            extracted.insert(field.name.clone(), serde_json::Value::Bool(true));
                            cur += 4;
                        } else if input.get(cur..cur + 5) == Some(b"false") {
                            extracted.insert(field.name.clone(), serde_json::Value::Bool(false));
                            cur += 5;
                        } else {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 422,
                                canonical_jcs: None,
                            };
                        }
                    }
                    CompiledFieldDomain::AsciiId { max_len } => {
                        if cur >= input.len() {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 400,
                                canonical_jcs: None,
                            };
                        }
                        if input[cur] != b'"' {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 422,
                                canonical_jcs: None,
                            };
                        }
                        let Some((next, val_raw)) = parse_json_string_raw(input, cur) else {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 400,
                                canonical_jcs: None,
                            };
                        };
                        if !is_valid_ascii_id_bytes(&val_raw, *max_len) {
                            return IrDeclassEval {
                                allowed: false,
                                status_code: 422,
                                canonical_jcs: None,
                            };
                        }
                        let val_str = String::from_utf8(val_raw).unwrap_or_default();
                        extracted.insert(field.name.clone(), serde_json::Value::String(val_str));
                        cur = next;
                    }
                }
            } else {
                // Skip unknown untrusted field while still enforcing depth & duplicate keys!
                let Some(next) = parse_json_value_ir(input, cur, 1, schema.max_depth, true) else {
                    return IrDeclassEval {
                        allowed: false,
                        status_code: 400,
                        canonical_jcs: None,
                    };
                };
                cur = next;
            }

            cur = skip_json_ws(input, cur);
            if cur >= input.len() {
                return IrDeclassEval {
                    allowed: false,
                    status_code: 400,
                    canonical_jcs: None,
                };
            }
            if input[cur] == b',' {
                cur = skip_json_ws(input, cur + 1);
            } else if input[cur] == b'}' {
                cur += 1;
                break;
            } else {
                return IrDeclassEval {
                    allowed: false,
                    status_code: 400,
                    canonical_jcs: None,
                };
            }
        }
    }

    let trailing_pos = skip_json_ws(input, cur);
    if trailing_pos != input.len() {
        return IrDeclassEval {
            allowed: false,
            status_code: forbid_trailing_deny.unwrap_or(400),
            canonical_jcs: None,
        };
    }

    // Require every finite output schema field to be present.
    for f in &schema.fields {
        if !extracted.contains_key(&f.name) {
            return IrDeclassEval {
                allowed: false,
                status_code: 400,
                canonical_jcs: None,
            };
        }
    }

    let Ok(jcs) = canonicalize_jcs(&extracted) else {
        return IrDeclassEval {
            allowed: false,
            status_code: 422,
            canonical_jcs: None,
        };
    };
    let bytes = jcs.into_bytes();
    if bytes.len() > max_output_bytes {
        return IrDeclassEval {
            allowed: false,
            status_code: 422,
            canonical_jcs: None,
        };
    }
    IrDeclassEval {
        allowed: true,
        status_code: 0,
        canonical_jcs: Some(bytes),
    }
}
