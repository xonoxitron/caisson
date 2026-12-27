//! LangSec specification parser for both `.csn` declarative guard/declassifier files and
//! `.caisson.cpp` annotated C++23 boundary guards into canonical [`CaissonGuardSpecV1`].

use std::collections::{BTreeMap, BTreeSet};

use caisson_protocol::{
    blake3_digest, is_valid_public_cve_id, parse_iso_date_strict, CaissonGuardSpecV1,
    DeclassifierFieldSpec, DeclassifierSchemaSpec, GuardKind, ResourceBounds, WireRuleSpec,
    CAISSON_GUARD_SPEC_SCHEMA_V1, MAX_REQUEST_FUEL, MAX_STACK_FRAME_BYTES, MAX_WASM_MEMORY_PAGES,
};

use crate::DslError;

/// Hard maximum permitted `max_input_bytes` in a LangSec transducer spec (`64 KiB`).
const MAX_ALLOWED_INPUT_BYTES: u32 = 65_536;

/// Hard maximum permitted `max_output_bytes` in a LangSec transducer spec (`32 KiB`).
const MAX_ALLOWED_OUTPUT_BYTES: u32 = 32_768;

/// Hard maximum permitted `max_depth` for C7 JSON declassifiers (`16`).
const MAX_ALLOWED_JSON_DEPTH: u8 = 16;

/// Hard maximum permitted `ascii_id(max_len = ...)` length (`256`).
const MAX_ALLOWED_ASCII_ID_LEN: u32 = 256;

/// Parses either a `.csn` declarative specification or a `.caisson.cpp` annotated C++23 file
/// into a validated canonical [`CaissonGuardSpecV1`].
pub fn parse_spec(source: &str, filename: Option<&str>) -> Result<CaissonGuardSpecV1, DslError> {
    let is_cpp = filename.is_some_and(|name| {
        let lower = name.to_ascii_lowercase();
        lower.ends_with(".cpp") || lower.ends_with(".cc") || lower.ends_with(".hpp")
    }) || (!looks_like_csn(source)
        && (source.contains("[[caisson::shield") || source.contains("[[caisson::declassifier")));

    if is_cpp {
        parse_caisson_cpp(source)
    } else {
        parse_csn(source)
    }
}

fn looks_like_csn(source: &str) -> bool {
    for raw in source.lines() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        return t.starts_with("guard ") || t.starts_with("declassifier ");
    }
    false
}

/// Parses a declarative `.csn` guard or declassifier specification into [`CaissonGuardSpecV1`].
pub fn parse_csn(source: &str) -> Result<CaissonGuardSpecV1, DslError> {
    let tokens = tokenize_csn(source)?;
    let mut parser = CsnParser::new(&tokens, source);
    let spec = parser.parse_document()?;
    spec.validate()?;
    Ok(spec)
}

/// Parses an annotated `.caisson.cpp` C++23 boundary guard into [`CaissonGuardSpecV1`].
pub fn parse_caisson_cpp(source: &str) -> Result<CaissonGuardSpecV1, DslError> {
    let mut kind: Option<GuardKind> = None;
    let mut attr_line = 1u32;
    let mut attrs: BTreeMap<String, String> = BTreeMap::new();
    let mut has_barrier = false;

    for (idx, line) in source.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        if line.contains("[[caisson::barrier]]") {
            has_barrier = true;
        }
        if let Some(pos) = line.find("[[caisson::shield(") {
            if kind.is_some() {
                return Err(DslError::Parse {
                    line: line_no,
                    message: "duplicate [[caisson::shield]]/[[caisson::declassifier]] annotation"
                        .to_owned(),
                });
            }
            kind = Some(GuardKind::BeeShieldEnvoyWasm);
            attr_line = line_no;
            let body = extract_attr_args(&line[pos + "[[caisson::shield(".len()..], line_no)?;
            attrs = parse_cpp_attr_kv(&body, line_no)?;
        } else if let Some(pos) = line.find("[[caisson::declassifier(") {
            if kind.is_some() {
                return Err(DslError::Parse {
                    line: line_no,
                    message: "duplicate [[caisson::shield]]/[[caisson::declassifier]] annotation"
                        .to_owned(),
                });
            }
            kind = Some(GuardKind::CaplockC7Declassifier);
            attr_line = line_no;
            let body = extract_attr_args(&line[pos + "[[caisson::declassifier(".len()..], line_no)?;
            attrs = parse_cpp_attr_kv(&body, line_no)?;
        }
    }

    let kind = kind.ok_or_else(|| DslError::Parse {
        line: 1,
        message: "missing [[caisson::shield(...)]] or [[caisson::declassifier(...)]] annotation"
            .to_owned(),
    })?;

    if !has_barrier {
        return Err(DslError::Parse {
            line: attr_line,
            message: "missing mandatory [[caisson::barrier]] annotation on guard function"
                .to_owned(),
        });
    }

    let cve_id = attrs.get("cve").or_else(|| attrs.get("cve_id")).cloned();
    if let Some(ref cve) = cve_id {
        if !is_valid_public_cve_id(cve) {
            return Err(DslError::Parse {
                line: attr_line,
                message: format!("invalid CVE identifier `{cve}` in annotation"),
            });
        }
    }

    let disclosure_date = attrs.get("disclosure_date").cloned();
    if let Some(ref d) = disclosure_date {
        if parse_iso_date_strict(d).is_none() {
            return Err(DslError::Parse {
                line: attr_line,
                message: format!("invalid ISO-8601 disclosure_date `{d}`"),
            });
        }
    }

    let target_purl = attrs.get("target_purl").cloned();
    let mut target_symbols = Vec::new();
    if let Some(sym) = attrs.get("target_symbol") {
        if !sym.trim().is_empty() {
            target_symbols.push(sym.clone());
        }
    }
    let mut target_elf_build_ids = Vec::new();
    if let Some(bid) = attrs.get("target_elf_build_id") {
        if !bid.trim().is_empty() {
            target_elf_build_ids.push(bid.clone());
        }
    }

    let mut bounds = ResourceBounds::default();
    if let Some(v) = attrs.get("max_input_bytes") {
        bounds.max_input_bytes =
            parse_bounded_u32(v, 1, MAX_ALLOWED_INPUT_BYTES, attr_line, "max_input_bytes")?;
    }
    if let Some(v) = attrs.get("max_output_bytes") {
        bounds.max_output_bytes = parse_bounded_u32(
            v,
            1,
            MAX_ALLOWED_OUTPUT_BYTES,
            attr_line,
            "max_output_bytes",
        )?;
    }
    if let Some(v) = attrs.get("max_fuel") {
        bounds.max_fuel = parse_bounded_u64(v, 1, MAX_REQUEST_FUEL, attr_line, "max_fuel")?;
    }
    if let Some(v) = attrs.get("max_memory_pages") {
        bounds.max_memory_pages =
            parse_bounded_u32(v, 1, MAX_WASM_MEMORY_PAGES, attr_line, "max_memory_pages")?;
    }
    if let Some(v) = attrs.get("max_stack_bytes") {
        bounds.max_stack_bytes =
            parse_bounded_u32(v, 1, MAX_STACK_FRAME_BYTES, attr_line, "max_stack_bytes")?;
    }

    // Extract structural rules from the annotated C++23 guard body.
    let mut rules = Vec::new();
    let mut deny_codes: BTreeSet<u16> = BTreeSet::new();
    collect_cpp_deny_codes(source, &mut deny_codes);

    let max_len_rule = extract_cpp_max_size(source).unwrap_or(bounds.max_input_bytes);
    let max_len_deny = if deny_codes.contains(&400) { 400 } else { 403 };
    rules.push(WireRuleSpec::MaxLength {
        max_len: max_len_rule.min(bounds.max_input_bytes),
        deny_code: max_len_deny,
    });

    // Detect TLS ClientHello cursor pattern (`content_type != 0x16` + `ext_total_len > N`).
    if source.contains("0x16") && (source.contains("ext_total_len") || source.contains("ext_len")) {
        rules.push(WireRuleSpec::RequirePrefix {
            offset: 0,
            bytes_hex: "1603".to_owned(),
            deny_code: 400,
        });
        let max_ext_len = extract_cpp_ext_len(source).unwrap_or(4096);
        let ext_deny = if deny_codes.contains(&403) { 403 } else { 400 };
        rules.push(WireRuleSpec::TlsClientHelloMaxExtLen {
            max_ext_len,
            deny_code: ext_deny,
        });
    }

    if source.contains("Transfer-Encoding") && source.contains("Content-Length") {
        rules.push(WireRuleSpec::RejectHttpSmuggling { deny_code: 400 });
    }

    if source.contains("remaining() != 0") {
        rules.push(WireRuleSpec::ForbidTrailingBytes { deny_code: 400 });
    }

    let slug = attrs.get("name").cloned().unwrap_or_else(|| {
        if let Some(ref cve) = cve_id {
            format!("{}-guard", cve.to_ascii_lowercase())
        } else {
            "caisson-cpp-guard".to_owned()
        }
    });
    let spec_id = attrs.get("spec_id").cloned().unwrap_or_else(|| {
        if let Some(ref cve) = cve_id {
            format!("bee-{}-v1", cve.to_ascii_lowercase())
        } else {
            format!("{slug}-v1")
        }
    });
    let version = attrs
        .get("version")
        .cloned()
        .unwrap_or_else(|| "1.0.0".to_owned());
    let predicate_summary = attrs.get("predicate_summary").cloned().unwrap_or_else(|| {
        let sym = target_symbols.first().map_or("entry", String::as_str);
        if let Some(ref cve) = cve_id {
            format!("LangSec boundary guard for {cve} on {sym}")
        } else {
            format!("LangSec boundary guard `{slug}` on {sym}")
        }
    });

    if deny_codes.is_empty() {
        deny_codes.insert(400);
        deny_codes.insert(403);
    }

    let spec = CaissonGuardSpecV1 {
        schema: CAISSON_GUARD_SPEC_SCHEMA_V1.to_owned(),
        spec_id,
        name: slug,
        version,
        kind,
        cve_id,
        disclosure_date,
        target_purl,
        target_symbols,
        target_elf_build_ids,
        predicate_summary,
        expected_deny_status_codes: deny_codes.into_iter().collect(),
        bounds,
        rules,
        output_schema: None,
        source_blake3: blake3_digest(source.as_bytes()),
    };
    spec.validate()?;
    Ok(spec)
}

fn extract_attr_args(rest: &str, line: u32) -> Result<String, DslError> {
    let mut in_str = false;
    let mut escaped = false;
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b == b')' && rest[i + 1..].starts_with("]]") {
            return Ok(rest[..i].to_owned());
        }
        i += 1;
    }
    Err(DslError::Parse {
        line,
        message: "unterminated [[caisson::...(...)]] attribute".to_owned(),
    })
}

fn parse_cpp_attr_kv(body: &str, line: u32) -> Result<BTreeMap<String, String>, DslError> {
    let mut map = BTreeMap::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let k_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let key = body[k_start..i].to_owned();
        if key.is_empty() {
            return Err(DslError::Parse {
                line,
                message: "expected attribute key in [[caisson::...]]".to_owned(),
            });
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(DslError::Parse {
                line,
                message: format!("expected `=` after attribute key `{key}`"),
            });
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut s = String::new();
            let mut escaped = false;
            while i < bytes.len() {
                let Some(ch) = body[i..].chars().next() else {
                    break;
                };
                if escaped {
                    s.push(ch);
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    break;
                } else {
                    s.push(ch);
                }
                i += ch.len_utf8();
            }
            if i >= bytes.len() || bytes[i] != b'"' {
                return Err(DslError::Parse {
                    line,
                    message: format!("unterminated string value for attribute `{key}`"),
                });
            }
            i += 1;
            s
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            body[v_start..i].to_owned()
        };
        if map.insert(key.clone(), val).is_some() {
            return Err(DslError::Parse {
                line,
                message: format!("duplicate attribute key `{key}`"),
            });
        }
    }
    Ok(map)
}

fn collect_cpp_deny_codes(source: &str, out: &mut BTreeSet<u16>) {
    let mut rest = source;
    while let Some(pos) = rest.find("Deny(") {
        let after = &rest[pos + 5..];
        if let Some(close) = after.find(')') {
            let digits = after[..close].trim().trim_end_matches(['u', 'U']);
            if let Ok(code) = digits.parse::<u16>() {
                if (100..=599).contains(&code) {
                    out.insert(code);
                }
            }
        }
        rest = after;
    }
}

fn extract_cpp_max_size(source: &str) -> Option<u32> {
    let pos = source.find("frame.size() >")?;
    let after = source[pos + "frame.size() >".len()..].trim_start();
    let num_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
    after[..num_len].parse::<u32>().ok()
}

fn extract_cpp_ext_len(source: &str) -> Option<u16> {
    for needle in ["ext_total_len >", "ext_len >"] {
        if let Some(pos) = source.find(needle) {
            let after = source[pos + needle.len()..].trim_start();
            let num_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
            if let Ok(v) = after[..num_len].parse::<u16>() {
                return Some(v);
            }
        }
    }
    None
}

fn parse_bounded_u32(
    raw: &str,
    min: u32,
    max: u32,
    line: u32,
    field: &str,
) -> Result<u32, DslError> {
    let val = raw.parse::<u32>().map_err(|_| DslError::Parse {
        line,
        message: format!("invalid integer `{raw}` for `{field}`"),
    })?;
    if val < min || val > max {
        return Err(DslError::Parse {
            line,
            message: format!("`{field}` value {val} out of allowed bounds {min}..={max}"),
        });
    }
    Ok(val)
}

fn parse_bounded_u64(
    raw: &str,
    min: u64,
    max: u64,
    line: u32,
    field: &str,
) -> Result<u64, DslError> {
    let val = raw.parse::<u64>().map_err(|_| DslError::Parse {
        line,
        message: format!("invalid integer `{raw}` for `{field}`"),
    })?;
    if val < min || val > max {
        return Err(DslError::Parse {
            line,
            message: format!("`{field}` value {val} out of allowed bounds {min}..={max}"),
        });
    }
    Ok(val)
}

// ---------------------------------------------------------------------------
// Recursive-Descent Tokenizer & Parser for `.csn` Declarative Specifications
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident(String),
    Str(String),
    Int(u64),
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    LParen,
    RParen,
    Eq,
    Comma,
    Eof,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: u32,
}

fn tokenize_csn(source: &str) -> Result<Vec<Token>, DslError> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut line = 1u32;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line = line.saturating_add(1);
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comments: `#` (except forbidden `#include` / `#embed` directives) and `//`.
        if b == b'#' {
            let rest = &source[i..];
            if rest.starts_with("#include") || rest.starts_with("#embed") {
                return Err(DslError::Parse {
                    line,
                    message: "preprocessor directive (#include/#embed) is forbidden in .csn spec"
                        .to_owned(),
                });
            }
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let start_line = line;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'\n' {
                    line = line.saturating_add(1);
                }
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(DslError::Parse {
                    line: start_line,
                    message: "unterminated block comment".to_owned(),
                });
            }
            continue;
        }

        match b {
            b'{' => {
                tokens.push(Token {
                    kind: TokenKind::LBrace,
                    line,
                });
                i += 1;
            }
            b'}' => {
                tokens.push(Token {
                    kind: TokenKind::RBrace,
                    line,
                });
                i += 1;
            }
            b'[' => {
                tokens.push(Token {
                    kind: TokenKind::LBracket,
                    line,
                });
                i += 1;
            }
            b']' => {
                tokens.push(Token {
                    kind: TokenKind::RBracket,
                    line,
                });
                i += 1;
            }
            b'(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    line,
                });
                i += 1;
            }
            b')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    line,
                });
                i += 1;
            }
            b'=' => {
                tokens.push(Token {
                    kind: TokenKind::Eq,
                    line,
                });
                i += 1;
            }
            b',' => {
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    line,
                });
                i += 1;
            }
            b'"' => {
                let start_line = line;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == b'\n' || c == b'\r' {
                        return Err(DslError::Parse {
                            line: start_line,
                            message: "unescaped newline inside string literal".to_owned(),
                        });
                    }
                    if c == b'\\' {
                        i += 1;
                        if i >= bytes.len() {
                            return Err(DslError::Parse {
                                line: start_line,
                                message: "unterminated escape sequence in string literal"
                                    .to_owned(),
                            });
                        }
                        match bytes[i] {
                            b'"' => s.push('"'),
                            b'\\' => s.push('\\'),
                            b'n' => s.push('\n'),
                            b'r' => s.push('\r'),
                            b't' => s.push('\t'),
                            other => {
                                let ch = source[i..].chars().next().unwrap_or(char::from(other));
                                return Err(DslError::Parse {
                                    line: start_line,
                                    message: format!(
                                        "unsupported escape sequence `\\{ch}` in .csn string"
                                    ),
                                });
                            }
                        }
                        i += 1;
                    } else if c == b'"' {
                        i += 1;
                        closed = true;
                        break;
                    } else if c < 0x20 {
                        return Err(DslError::Parse {
                            line: start_line,
                            message: "unescaped control character in string literal".to_owned(),
                        });
                    } else {
                        // Preserve valid UTF-8 characters.
                        let ch = source[i..].chars().next().ok_or_else(|| DslError::Parse {
                            line: start_line,
                            message: "invalid UTF-8 in string literal".to_owned(),
                        })?;
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err(DslError::Parse {
                        line: start_line,
                        message: "unterminated string literal".to_owned(),
                    });
                }
                tokens.push(Token {
                    kind: TokenKind::Str(s),
                    line: start_line,
                });
            }
            b'0'..=b'9' => {
                let start = i;
                let val = if i + 1 < bytes.len()
                    && b == b'0'
                    && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
                {
                    i += 2;
                    let hex_start = i;
                    while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                    if i == hex_start {
                        return Err(DslError::Parse {
                            line,
                            message: "empty hex integer literal".to_owned(),
                        });
                    }
                    u64::from_str_radix(&source[hex_start..i], 16).map_err(|_| DslError::Parse {
                        line,
                        message: format!("hex integer overflow `{}`", &source[start..i]),
                    })?
                } else {
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    source[start..i]
                        .parse::<u64>()
                        .map_err(|_| DslError::Parse {
                            line,
                            message: format!("integer overflow `{}`", &source[start..i]),
                        })?
                };
                if i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                    return Err(DslError::Parse {
                        line,
                        message: "unexpected identifier suffix on integer literal".to_owned(),
                    });
                }
                tokens.push(Token {
                    kind: TokenKind::Int(val),
                    line,
                });
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Ident(source[start..i].to_owned()),
                    line,
                });
            }
            other => {
                let ch = source[i..].chars().next().unwrap_or(char::from(other));
                return Err(DslError::Parse {
                    line,
                    message: format!("unexpected character `{ch}` in .csn specification"),
                });
            }
        }
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        line,
    });
    Ok(tokens)
}

struct CsnParser<'a> {
    tokens: &'a [Token],
    pos: usize,
    raw_source: &'a str,
}

impl<'a> CsnParser<'a> {
    fn new(tokens: &'a [Token], raw_source: &'a str) -> Self {
        Self {
            tokens,
            pos: 0,
            raw_source,
        }
    }

    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| &self.tokens[self.tokens.len() - 1])
    }

    fn next(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect_ident(&mut self) -> Result<(String, u32), DslError> {
        let tok = self.next();
        match tok.kind {
            TokenKind::Ident(s) => Ok((s, tok.line)),
            other => Err(DslError::Parse {
                line: tok.line,
                message: format!("expected identifier, got {other:?}"),
            }),
        }
    }

    fn expect_str(&mut self) -> Result<(String, u32), DslError> {
        let tok = self.next();
        match tok.kind {
            TokenKind::Str(s) => Ok((s, tok.line)),
            other => Err(DslError::Parse {
                line: tok.line,
                message: format!("expected string literal, got {other:?}"),
            }),
        }
    }

    fn expect_int(&mut self) -> Result<(u64, u32), DslError> {
        let tok = self.next();
        match tok.kind {
            TokenKind::Int(v) => Ok((v, tok.line)),
            other => Err(DslError::Parse {
                line: tok.line,
                message: format!("expected integer literal, got {other:?}"),
            }),
        }
    }

    fn expect_bool(&mut self) -> Result<(bool, u32), DslError> {
        let (ident, line) = self.expect_ident()?;
        match ident.as_str() {
            "true" => Ok((true, line)),
            "false" => Ok((false, line)),
            _ => Err(DslError::Parse {
                line,
                message: format!("expected `true` or `false`, got `{ident}`"),
            }),
        }
    }

    fn expect_token(&mut self, expected: TokenKind) -> Result<u32, DslError> {
        let tok = self.next();
        if tok.kind == expected {
            Ok(tok.line)
        } else {
            Err(DslError::Parse {
                line: tok.line,
                message: format!("expected {expected:?}, got {:?}", tok.kind),
            })
        }
    }

    fn parse_str_array(&mut self) -> Result<Vec<String>, DslError> {
        self.expect_token(TokenKind::LBracket)?;
        let mut items = Vec::new();
        while self.peek().kind != TokenKind::RBracket {
            let (s, _) = self.expect_str()?;
            items.push(s);
            if self.peek().kind == TokenKind::Comma {
                self.next();
            } else {
                break;
            }
        }
        self.expect_token(TokenKind::RBracket)?;
        Ok(items)
    }

    fn parse_u16_array(&mut self) -> Result<Vec<u16>, DslError> {
        self.expect_token(TokenKind::LBracket)?;
        let mut items = Vec::new();
        while self.peek().kind != TokenKind::RBracket {
            let (v, line) = self.expect_int()?;
            let code = u16::try_from(v).map_err(|_| DslError::Parse {
                line,
                message: format!("status code {v} exceeds u16"),
            })?;
            if !(100..=599).contains(&code) {
                return Err(DslError::Parse {
                    line,
                    message: format!("deny status code {code} must be in 100..=599"),
                });
            }
            items.push(code);
            if self.peek().kind == TokenKind::Comma {
                self.next();
            } else {
                break;
            }
        }
        self.expect_token(TokenKind::RBracket)?;
        Ok(items)
    }

    fn parse_document(&mut self) -> Result<CaissonGuardSpecV1, DslError> {
        let (decl_kw, decl_line) = self.expect_ident()?;
        let default_kind = match decl_kw.as_str() {
            "guard" => GuardKind::BeeShieldEnvoyWasm,
            "declassifier" => GuardKind::CaplockC7Declassifier,
            _ => {
                return Err(DslError::Parse {
                    line: decl_line,
                    message: format!(
                        "expected top-level `guard` or `declassifier`, got `{decl_kw}`"
                    ),
                });
            }
        };

        let (name, name_line) = self.expect_str()?;
        if name.trim().is_empty() {
            return Err(DslError::Parse {
                line: name_line,
                message: "guard/declassifier name must be non-empty".to_owned(),
            });
        }
        self.expect_token(TokenKind::LBrace)?;

        let mut seen_keys: BTreeSet<String> = BTreeSet::new();
        let mut spec_id: Option<String> = None;
        let mut version: Option<String> = None;
        let mut explicit_kind: Option<GuardKind> = None;
        let mut cve_id: Option<String> = None;
        let mut disclosure_date: Option<String> = None;
        let mut target_purl: Option<String> = None;
        let mut target_symbols: Vec<String> = Vec::new();
        let mut target_elf_build_ids: Vec<String> = Vec::new();
        let mut predicate_summary: Option<String> = None;
        let mut expected_deny_status_codes: Vec<u16> = Vec::new();
        let mut bounds: Option<ResourceBounds> = None;
        let mut rules: Option<Vec<WireRuleSpec>> = None;
        let mut output_schema: Option<DeclassifierSchemaSpec> = None;

        while self.peek().kind != TokenKind::RBrace && self.peek().kind != TokenKind::Eof {
            let (key, line) = self.expect_ident()?;
            if !seen_keys.insert(key.clone()) {
                return Err(DslError::Parse {
                    line,
                    message: format!("duplicate top-level key or block `{key}`"),
                });
            }

            match key.as_str() {
                "bounds" => {
                    bounds = Some(self.parse_bounds_block()?);
                }
                "rules" => {
                    rules = Some(self.parse_rules_block()?);
                }
                "output_schema" => {
                    output_schema = Some(self.parse_output_schema_block()?);
                }
                "spec_id" => {
                    self.expect_token(TokenKind::Eq)?;
                    let (v, _) = self.expect_str()?;
                    spec_id = Some(v);
                }
                "version" => {
                    self.expect_token(TokenKind::Eq)?;
                    let (v, _) = self.expect_str()?;
                    version = Some(v);
                }
                "kind" => {
                    self.expect_token(TokenKind::Eq)?;
                    let (v, vline) = self.expect_str()?;
                    let parsed = match v.as_str() {
                        "BEE_SHIELD_ENVOY_WASM" => GuardKind::BeeShieldEnvoyWasm,
                        "CAPLOCK_C7_DECLASSIFIER" => GuardKind::CaplockC7Declassifier,
                        _ => {
                            return Err(DslError::Parse {
                                line: vline,
                                message: format!("unknown guard kind `{v}`"),
                            });
                        }
                    };
                    if parsed != default_kind {
                        return Err(DslError::Parse {
                            line: vline,
                            message: format!(
                                "declaration `{decl_kw}` conflicts with explicit kind `{v}`"
                            ),
                        });
                    }
                    explicit_kind = Some(parsed);
                }
                "cve_id" => {
                    self.expect_token(TokenKind::Eq)?;
                    let (v, vline) = self.expect_str()?;
                    if !is_valid_public_cve_id(&v) {
                        return Err(DslError::Parse {
                            line: vline,
                            message: format!("invalid CVE identifier `{v}`"),
                        });
                    }
                    cve_id = Some(v);
                }
                "disclosure_date" => {
                    self.expect_token(TokenKind::Eq)?;
                    let (v, vline) = self.expect_str()?;
                    if parse_iso_date_strict(&v).is_none() {
                        return Err(DslError::Parse {
                            line: vline,
                            message: format!("invalid ISO-8601 disclosure_date `{v}`"),
                        });
                    }
                    disclosure_date = Some(v);
                }
                "target_purl" => {
                    self.expect_token(TokenKind::Eq)?;
                    let (v, _) = self.expect_str()?;
                    target_purl = Some(v);
                }
                "target_symbols" => {
                    self.expect_token(TokenKind::Eq)?;
                    target_symbols = self.parse_str_array()?;
                }
                "target_elf_build_ids" => {
                    self.expect_token(TokenKind::Eq)?;
                    target_elf_build_ids = self.parse_str_array()?;
                }
                "predicate_summary" => {
                    self.expect_token(TokenKind::Eq)?;
                    let (v, _) = self.expect_str()?;
                    predicate_summary = Some(v);
                }
                "expected_deny_status_codes" => {
                    self.expect_token(TokenKind::Eq)?;
                    expected_deny_status_codes = self.parse_u16_array()?;
                }
                other => {
                    return Err(DslError::Parse {
                        line,
                        message: format!("unknown field or block `{other}` in .csn specification"),
                    });
                }
            }
        }

        self.expect_token(TokenKind::RBrace)?;
        if self.peek().kind != TokenKind::Eof {
            let extra = self.peek();
            return Err(DslError::Parse {
                line: extra.line,
                message: format!(
                    "unexpected trailing token {:?} after closing brace",
                    extra.kind
                ),
            });
        }

        let spec_id = spec_id.ok_or_else(|| DslError::Parse {
            line: decl_line,
            message: "missing required field `spec_id`".to_owned(),
        })?;
        let version = version.ok_or_else(|| DslError::Parse {
            line: decl_line,
            message: "missing required field `version`".to_owned(),
        })?;
        let predicate_summary = predicate_summary.ok_or_else(|| DslError::Parse {
            line: decl_line,
            message: "missing required field `predicate_summary`".to_owned(),
        })?;
        let kind = explicit_kind.unwrap_or(default_kind);
        let bounds = bounds.unwrap_or_default();
        let rules = rules.unwrap_or_default();

        if kind == GuardKind::BeeShieldEnvoyWasm && rules.is_empty() {
            return Err(DslError::Parse {
                line: decl_line,
                message: "BeeShieldEnvoyWasm guard requires at least one rule in `rules { ... }`"
                    .to_owned(),
            });
        }

        if expected_deny_status_codes.is_empty() {
            expected_deny_status_codes = match kind {
                GuardKind::BeeShieldEnvoyWasm => vec![400, 403],
                GuardKind::CaplockC7Declassifier => vec![400, 422],
            };
        }

        Ok(CaissonGuardSpecV1 {
            schema: CAISSON_GUARD_SPEC_SCHEMA_V1.to_owned(),
            spec_id,
            name,
            version,
            kind,
            cve_id,
            disclosure_date,
            target_purl,
            target_symbols,
            target_elf_build_ids,
            predicate_summary,
            expected_deny_status_codes,
            bounds,
            rules,
            output_schema,
            source_blake3: blake3_digest(self.raw_source.as_bytes()),
        })
    }

    fn parse_bounds_block(&mut self) -> Result<ResourceBounds, DslError> {
        self.expect_token(TokenKind::LBrace)?;
        let mut bounds = ResourceBounds::default();
        let mut seen = BTreeSet::new();

        while self.peek().kind != TokenKind::RBrace && self.peek().kind != TokenKind::Eof {
            let (key, line) = self.expect_ident()?;
            if !seen.insert(key.clone()) {
                return Err(DslError::Parse {
                    line,
                    message: format!("duplicate bound `{key}`"),
                });
            }
            self.expect_token(TokenKind::Eq)?;
            let (val, vline) = self.expect_int()?;
            match key.as_str() {
                "max_input_bytes" => {
                    let v = u32::try_from(val).map_err(|_| DslError::Parse {
                        line: vline,
                        message: "max_input_bytes exceeds u32".to_owned(),
                    })?;
                    if v == 0 || v > MAX_ALLOWED_INPUT_BYTES {
                        return Err(DslError::Parse {
                            line: vline,
                            message: format!(
                                "max_input_bytes={v} must be in 1..={MAX_ALLOWED_INPUT_BYTES}"
                            ),
                        });
                    }
                    bounds.max_input_bytes = v;
                }
                "max_output_bytes" => {
                    let v = u32::try_from(val).map_err(|_| DslError::Parse {
                        line: vline,
                        message: "max_output_bytes exceeds u32".to_owned(),
                    })?;
                    if v == 0 || v > MAX_ALLOWED_OUTPUT_BYTES {
                        return Err(DslError::Parse {
                            line: vline,
                            message: format!(
                                "max_output_bytes={v} must be in 1..={MAX_ALLOWED_OUTPUT_BYTES}"
                            ),
                        });
                    }
                    bounds.max_output_bytes = v;
                }
                "max_fuel" => {
                    if val == 0 || val > MAX_REQUEST_FUEL {
                        return Err(DslError::Parse {
                            line: vline,
                            message: format!("max_fuel={val} must be in 1..={MAX_REQUEST_FUEL}"),
                        });
                    }
                    bounds.max_fuel = val;
                }
                "max_memory_pages" => {
                    let v = u32::try_from(val).map_err(|_| DslError::Parse {
                        line: vline,
                        message: "max_memory_pages exceeds u32".to_owned(),
                    })?;
                    if v == 0 || v > MAX_WASM_MEMORY_PAGES {
                        return Err(DslError::Parse {
                            line: vline,
                            message: format!(
                                "max_memory_pages={v} must be in 1..={MAX_WASM_MEMORY_PAGES}"
                            ),
                        });
                    }
                    bounds.max_memory_pages = v;
                }
                "max_stack_bytes" => {
                    let v = u32::try_from(val).map_err(|_| DslError::Parse {
                        line: vline,
                        message: "max_stack_bytes exceeds u32".to_owned(),
                    })?;
                    if v == 0 || v > MAX_STACK_FRAME_BYTES {
                        return Err(DslError::Parse {
                            line: vline,
                            message: format!(
                                "max_stack_bytes={v} must be in 1..={MAX_STACK_FRAME_BYTES}"
                            ),
                        });
                    }
                    bounds.max_stack_bytes = v;
                }
                other => {
                    return Err(DslError::Parse {
                        line,
                        message: format!("unknown resource bound `{other}`"),
                    });
                }
            }
        }
        self.expect_token(TokenKind::RBrace)?;
        Ok(bounds)
    }

    fn parse_rules_block(&mut self) -> Result<Vec<WireRuleSpec>, DslError> {
        self.expect_token(TokenKind::LBrace)?;
        let mut rules = Vec::new();
        while self.peek().kind != TokenKind::RBrace && self.peek().kind != TokenKind::Eof {
            rules.push(self.parse_single_rule()?);
        }
        self.expect_token(TokenKind::RBrace)?;
        Ok(rules)
    }

    fn parse_single_rule(&mut self) -> Result<WireRuleSpec, DslError> {
        let (rule_name, line) = self.expect_ident()?;
        self.expect_token(TokenKind::LParen)?;
        let args = self.parse_call_args()?;
        self.expect_token(TokenKind::RParen)?;

        match rule_name.as_str() {
            "max_length" => {
                let max_len = args.require_u32_pos_or_named(0, "max_len", line)?;
                let deny_code = args.require_deny_code(line)?;
                if max_len == 0 || max_len > MAX_ALLOWED_INPUT_BYTES {
                    return Err(DslError::Parse {
                        line,
                        message: format!(
                            "max_length({max_len}) must be in 1..={MAX_ALLOWED_INPUT_BYTES}"
                        ),
                    });
                }
                Ok(WireRuleSpec::MaxLength { max_len, deny_code })
            }
            "require_prefix" => {
                let offset = args.require_u32_pos_or_named(0, "offset", line)?;
                let bytes_hex = args.require_str_named("hex", line)?;
                let deny_code = args.require_deny_code(line)?;
                if bytes_hex.is_empty()
                    || bytes_hex.len() % 2 != 0
                    || hex::decode(&bytes_hex).is_err()
                {
                    return Err(DslError::Parse {
                        line,
                        message: format!("invalid hex byte prefix `{bytes_hex}`"),
                    });
                }
                Ok(WireRuleSpec::RequirePrefix {
                    offset,
                    bytes_hex: bytes_hex.to_ascii_lowercase(),
                    deny_code,
                })
            }
            "u16_range" => {
                let field = args.require_str_named("field", line)?;
                let offset = args.require_u32_named("offset", line)?;
                let min = args.require_u16_named("min", line)?;
                let max = args.require_u16_named("max", line)?;
                let deny_code = args.require_deny_code(line)?;
                if min > max {
                    return Err(DslError::Parse {
                        line,
                        message: format!("u16_range min ({min}) > max ({max})"),
                    });
                }
                Ok(WireRuleSpec::U16Range {
                    field,
                    offset,
                    min,
                    max,
                    deny_code,
                })
            }
            "deny_regex" => {
                let name = args.require_str_named("name", line)?;
                let pattern = args.require_str_named("pattern", line)?;
                let deny_code = args.require_deny_code(line)?;
                Ok(WireRuleSpec::DenyRegex {
                    name,
                    pattern,
                    deny_code,
                })
            }
            "require_regex" => {
                let name = args.require_str_named("name", line)?;
                let pattern = args.require_str_named("pattern", line)?;
                let deny_code = args.require_deny_code(line)?;
                Ok(WireRuleSpec::RequireRegex {
                    name,
                    pattern,
                    deny_code,
                })
            }
            "forbid_trailing_bytes" => {
                let deny_code = args.require_deny_code(line)?;
                Ok(WireRuleSpec::ForbidTrailingBytes { deny_code })
            }
            "reject_http_smuggling" => {
                let deny_code = args.require_deny_code(line)?;
                Ok(WireRuleSpec::RejectHttpSmuggling { deny_code })
            }
            "tls_clienthello_max_ext_len" => {
                let max_ext_len = args.require_u16_pos_or_named(0, "max_ext_len", line)?;
                let deny_code = args.require_deny_code(line)?;
                Ok(WireRuleSpec::TlsClientHelloMaxExtLen {
                    max_ext_len,
                    deny_code,
                })
            }
            other => Err(DslError::Parse {
                line,
                message: format!("unknown wire rule `{other}`"),
            }),
        }
    }

    fn parse_call_args(&mut self) -> Result<CallArgs, DslError> {
        let mut positional = Vec::new();
        let mut named = BTreeMap::new();

        while self.peek().kind != TokenKind::RParen && self.peek().kind != TokenKind::Eof {
            let tok = self.peek().clone();
            if let TokenKind::Ident(arg_name) = tok.kind {
                // Look ahead for `=`.
                let is_named = self
                    .tokens
                    .get(self.pos + 1)
                    .is_some_and(|t| t.kind == TokenKind::Eq);
                if is_named {
                    self.next(); // ident
                    self.next(); // `=`
                    let val = self.parse_arg_value()?;
                    if named.insert(arg_name.clone(), val).is_some() {
                        return Err(DslError::Parse {
                            line: tok.line,
                            message: format!("duplicate named argument `{arg_name}`"),
                        });
                    }
                } else {
                    return Err(DslError::Parse {
                        line: tok.line,
                        message: format!(
                            "unexpected bare identifier `{arg_name}` in rule arguments"
                        ),
                    });
                }
            } else {
                positional.push(self.parse_arg_value()?);
            }

            if self.peek().kind == TokenKind::Comma {
                self.next();
            } else {
                break;
            }
        }

        Ok(CallArgs { positional, named })
    }

    fn parse_arg_value(&mut self) -> Result<(ArgVal, u32), DslError> {
        let tok = self.next();
        match tok.kind {
            TokenKind::Int(v) => Ok((ArgVal::Int(v), tok.line)),
            TokenKind::Str(s) => Ok((ArgVal::Str(s), tok.line)),
            other => Err(DslError::Parse {
                line: tok.line,
                message: format!("expected integer or string argument, got {other:?}"),
            }),
        }
    }

    fn parse_output_schema_block(&mut self) -> Result<DeclassifierSchemaSpec, DslError> {
        let (schema_name, name_line) = self.expect_str()?;
        if schema_name.trim().is_empty() {
            return Err(DslError::Parse {
                line: name_line,
                message: "output_schema name must be non-empty".to_owned(),
            });
        }
        self.expect_token(TokenKind::LBrace)?;

        let mut max_depth: Option<u8> = None;
        let mut reject_duplicate_keys: Option<bool> = None;
        let mut fields: BTreeMap<String, DeclassifierFieldSpec> = BTreeMap::new();

        while self.peek().kind != TokenKind::RBrace && self.peek().kind != TokenKind::Eof {
            let (kw, line) = self.expect_ident()?;
            match kw.as_str() {
                "max_depth" => {
                    self.expect_token(TokenKind::Eq)?;
                    let (v, vline) = self.expect_int()?;
                    let d = u8::try_from(v).map_err(|_| DslError::Parse {
                        line: vline,
                        message: format!("max_depth={v} exceeds u8"),
                    })?;
                    if d == 0 || d > MAX_ALLOWED_JSON_DEPTH {
                        return Err(DslError::Parse {
                            line: vline,
                            message: format!(
                                "max_depth={d} must be in 1..={MAX_ALLOWED_JSON_DEPTH}"
                            ),
                        });
                    }
                    max_depth = Some(d);
                }
                "reject_duplicate_keys" => {
                    self.expect_token(TokenKind::Eq)?;
                    let (flag, fline) = self.expect_bool()?;
                    if !flag {
                        return Err(DslError::Parse {
                            line: fline,
                            message:
                                "reject_duplicate_keys must be `true` for C7 fail-closed safety"
                                    .to_owned(),
                        });
                    }
                    reject_duplicate_keys = Some(true);
                }
                "field" => {
                    let (field_name, fname_line) = self.expect_str()?;
                    if field_name.trim().is_empty()
                        || !field_name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    {
                        return Err(DslError::Parse {
                            line: fname_line,
                            message: format!(
                                "invalid output_schema field name `{field_name}` (expected ASCII identifier)"
                            ),
                        });
                    }
                    self.expect_token(TokenKind::Eq)?;
                    let spec = self.parse_field_domain(field_name.clone())?;
                    if fields.insert(field_name.clone(), spec).is_some() {
                        return Err(DslError::Parse {
                            line: fname_line,
                            message: format!("duplicate output_schema field `{field_name}`"),
                        });
                    }
                }
                other => {
                    return Err(DslError::Parse {
                        line,
                        message: format!("unknown directive `{other}` in output_schema"),
                    });
                }
            }
        }
        self.expect_token(TokenKind::RBrace)?;

        if fields.is_empty() {
            return Err(DslError::Parse {
                line: name_line,
                message: "output_schema must declare at least one finite field".to_owned(),
            });
        }

        Ok(DeclassifierSchemaSpec {
            schema_name,
            max_depth: max_depth.unwrap_or(4),
            reject_duplicate_keys: reject_duplicate_keys.unwrap_or(true),
            fields,
        })
    }

    fn parse_field_domain(&mut self, name: String) -> Result<DeclassifierFieldSpec, DslError> {
        let (kind_kw, line) = self.expect_ident()?;
        match kind_kw.as_str() {
            "enum" => {
                self.expect_token(TokenKind::LParen)?;
                let mut values = Vec::new();
                let mut unique = BTreeSet::new();
                while self.peek().kind != TokenKind::RParen && self.peek().kind != TokenKind::Eof {
                    let (v, vline) = self.expect_str()?;
                    if v.is_empty() || v.bytes().any(|b| b < 0x20 || b == b'"' || b == b'\\') {
                        return Err(DslError::Parse {
                            line: vline,
                            message: format!("invalid enum literal `{v}`"),
                        });
                    }
                    if !unique.insert(v.clone()) {
                        return Err(DslError::Parse {
                            line: vline,
                            message: format!("duplicate enum value `{v}` in field `{name}`"),
                        });
                    }
                    values.push(v);
                    if self.peek().kind == TokenKind::Comma {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect_token(TokenKind::RParen)?;
                if values.is_empty() {
                    return Err(DslError::Parse {
                        line,
                        message: format!(
                            "enum field `{name}` must have at least one allowed value"
                        ),
                    });
                }
                Ok(DeclassifierFieldSpec {
                    name,
                    value_kind: "enum".to_owned(),
                    allowed_values: values,
                    min_u64: None,
                    max_u64: None,
                    max_len: None,
                })
            }
            "u64_range" => {
                self.expect_token(TokenKind::LParen)?;
                let args = self.parse_call_args()?;
                self.expect_token(TokenKind::RParen)?;
                let min_v = args.require_u64_pos_or_named(0, "min", line)?;
                let max_v = args.require_u64_pos_or_named(1, "max", line)?;
                if min_v > max_v {
                    return Err(DslError::Parse {
                        line,
                        message: format!("u64_range min ({min_v}) > max ({max_v})"),
                    });
                }
                Ok(DeclassifierFieldSpec {
                    name,
                    value_kind: "u64_range".to_owned(),
                    allowed_values: Vec::new(),
                    min_u64: Some(min_v),
                    max_u64: Some(max_v),
                    max_len: None,
                })
            }
            "bool" => {
                if self.peek().kind == TokenKind::LParen {
                    self.next();
                    self.expect_token(TokenKind::RParen)?;
                }
                Ok(DeclassifierFieldSpec {
                    name,
                    value_kind: "bool".to_owned(),
                    allowed_values: Vec::new(),
                    min_u64: None,
                    max_u64: None,
                    max_len: None,
                })
            }
            "ascii_id" => {
                self.expect_token(TokenKind::LParen)?;
                let args = self.parse_call_args()?;
                self.expect_token(TokenKind::RParen)?;
                let max_len = args.require_u32_pos_or_named(0, "max_len", line)?;
                if max_len == 0 || max_len > MAX_ALLOWED_ASCII_ID_LEN {
                    return Err(DslError::Parse {
                        line,
                        message: format!(
                            "ascii_id max_len={max_len} must be in 1..={MAX_ALLOWED_ASCII_ID_LEN}"
                        ),
                    });
                }
                Ok(DeclassifierFieldSpec {
                    name,
                    value_kind: "ascii_id".to_owned(),
                    allowed_values: Vec::new(),
                    min_u64: None,
                    max_u64: None,
                    max_len: Some(max_len),
                })
            }
            other => Err(DslError::Parse {
                line,
                message: format!("unsupported output_schema field domain `{other}`"),
            }),
        }
    }
}

#[derive(Debug, Clone)]
enum ArgVal {
    Int(u64),
    Str(String),
}

struct CallArgs {
    positional: Vec<(ArgVal, u32)>,
    named: BTreeMap<String, (ArgVal, u32)>,
}

impl CallArgs {
    fn require_deny_code(&self, default_line: u32) -> Result<u16, DslError> {
        let code = self.require_u16_named("deny", default_line)?;
        if !(100..=599).contains(&code) {
            return Err(DslError::Parse {
                line: default_line,
                message: format!("deny status code {code} must be in 100..=599"),
            });
        }
        Ok(code)
    }

    fn require_str_named(&self, key: &str, default_line: u32) -> Result<String, DslError> {
        let Some((val, line)) = self.named.get(key) else {
            return Err(DslError::Parse {
                line: default_line,
                message: format!("missing required named string argument `{key}`"),
            });
        };
        match val {
            ArgVal::Str(s) => Ok(s.clone()),
            ArgVal::Int(_) => Err(DslError::Parse {
                line: *line,
                message: format!("argument `{key}` must be a string"),
            }),
        }
    }

    fn require_u32_named(&self, key: &str, default_line: u32) -> Result<u32, DslError> {
        let Some((val, line)) = self.named.get(key) else {
            return Err(DslError::Parse {
                line: default_line,
                message: format!("missing required named integer argument `{key}`"),
            });
        };
        match val {
            ArgVal::Int(v) => u32::try_from(*v).map_err(|_| DslError::Parse {
                line: *line,
                message: format!("argument `{key}` value {v} exceeds u32"),
            }),
            ArgVal::Str(_) => Err(DslError::Parse {
                line: *line,
                message: format!("argument `{key}` must be an integer"),
            }),
        }
    }

    fn require_u16_named(&self, key: &str, default_line: u32) -> Result<u16, DslError> {
        let v = self.require_u32_named(key, default_line)?;
        u16::try_from(v).map_err(|_| DslError::Parse {
            line: default_line,
            message: format!("argument `{key}` value {v} exceeds u16"),
        })
    }

    fn require_u64_pos_or_named(
        &self,
        idx: usize,
        key: &str,
        default_line: u32,
    ) -> Result<u64, DslError> {
        let entry = self.named.get(key).or_else(|| self.positional.get(idx));
        let Some((val, line)) = entry else {
            return Err(DslError::Parse {
                line: default_line,
                message: format!("missing required integer argument `{key}`"),
            });
        };
        match val {
            ArgVal::Int(v) => Ok(*v),
            ArgVal::Str(_) => Err(DslError::Parse {
                line: *line,
                message: format!("argument `{key}` must be an integer"),
            }),
        }
    }

    fn require_u32_pos_or_named(
        &self,
        idx: usize,
        key: &str,
        default_line: u32,
    ) -> Result<u32, DslError> {
        let v = self.require_u64_pos_or_named(idx, key, default_line)?;
        u32::try_from(v).map_err(|_| DslError::Parse {
            line: default_line,
            message: format!("argument `{key}` value {v} exceeds u32"),
        })
    }

    fn require_u16_pos_or_named(
        &self,
        idx: usize,
        key: &str,
        default_line: u32,
    ) -> Result<u16, DslError> {
        let v = self.require_u32_pos_or_named(idx, key, default_line)?;
        u16::try_from(v).map_err(|_| DslError::Parse {
            line: default_line,
            message: format!("argument `{key}` value {v} exceeds u16"),
        })
    }
}
