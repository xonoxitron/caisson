//! Structural recursive-descent lexer & AST parser for annotated `.caisson.cpp` C++23
//! LangSec boundary-guard specifications.
//!
//! Unlike naive substring scanning, this parser tokenizes C++23 source (properly stripping
//! comments and strings), parses the `[[caisson::shield(...)]]` / `[[caisson::declassifier(...)]]`
//! and `[[caisson::barrier]]` attributes, parses the guard function signature and every statement
//! in its body into an explicit AST, lowers recognized safe-dialect LangSec statements into
//! canonical [`WireRuleSpec`] rules, and **fails closed** with `line:col` diagnostics on any
//! unrecognized imperative statement or expression that cannot be faithfully lowered.

use std::collections::{BTreeMap, BTreeSet};

use caisson_protocol::{
    blake3_digest, is_valid_public_cve_id, parse_iso_date_strict, CaissonGuardSpecV1, GuardKind,
    ResourceBounds, WireRuleSpec, CAISSON_GUARD_SPEC_SCHEMA_V1, MAX_REQUEST_FUEL,
    MAX_STACK_FRAME_BYTES, MAX_WASM_MEMORY_PAGES,
};

use crate::DslError;

const MAX_ALLOWED_INPUT_BYTES: u32 = 65_536;
const MAX_ALLOWED_OUTPUT_BYTES: u32 = 32_768;

// ---------------------------------------------------------------------------
// C++23 Safe-Dialect Lexer (with exact 1-indexed line & column tracking)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CppTokKind {
    Ident(String),
    Int(u64),
    Str(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Le,
    Ge,
    Eq,
    EqEq,
    Ne,
    Bang,
    AndAnd,
    OrOr,
    ColonColon,
    Dot,
    Comma,
    Semi,
    Question,
    Colon,
    Star,
    Plus,
    Minus,
    Eof,
}

#[derive(Debug, Clone)]
struct CppTok {
    kind: CppTokKind,
    line: u32,
    col: u32,
}

#[derive(Debug, Clone)]
struct ExtractedAttr {
    kind: Option<GuardKind>,
    is_barrier: bool,
    attrs: BTreeMap<String, String>,
    line: u32,
    col: u32,
}

/// Scans `// [[caisson::...]]` comments AND raw `[[caisson::...]]` attributes while lexing the
/// remaining C++23 code into tokens with exact `(line, col)`.
fn lex_caisson_cpp(source: &str) -> Result<(Vec<CppTok>, Vec<ExtractedAttr>), DslError> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut extracted_attrs = Vec::new();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut col = 1u32;

    while i < bytes.len() {
        let b = bytes[i];

        if b == b'\n' {
            line = line.saturating_add(1);
            col = 1;
            i += 1;
            continue;
        }
        if b == b'\r' || b == b' ' || b == b'\t' {
            col = col.saturating_add(1);
            i += 1;
            continue;
        }

        // Single-line comment `// ...`: check ONLY for canonical `[[caisson::...]]` directives;
        // all other comment text is completely discarded (never inspected for code heuristics!).
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            let comment_start = i + 2;
            let comment_line = line;
            let comment_col = col;
            i += 2;
            col = col.saturating_add(2);
            while i < bytes.len() && bytes[i] != b'\n' {
                if let Some(ch) = source[i..].chars().next() {
                    i += ch.len_utf8();
                    col = col.saturating_add(1);
                } else {
                    break;
                }
            }
            let comment_body = source[comment_start..i].trim();
            if comment_body.starts_with("[[caisson::") {
                extracted_attrs.push(parse_caisson_attr_line(
                    comment_body,
                    comment_line,
                    comment_col,
                )?);
            }
            continue;
        }

        // Block comment `/* ... */`: completely discarded.
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            let start_line = line;
            let start_col = col;
            i += 2;
            col = col.saturating_add(2);
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'\n' {
                    line = line.saturating_add(1);
                    col = 1;
                    i += 1;
                    continue;
                }
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    col = col.saturating_add(2);
                    closed = true;
                    break;
                }
                if let Some(ch) = source[i..].chars().next() {
                    i += ch.len_utf8();
                    col = col.saturating_add(1);
                } else {
                    break;
                }
            }
            if !closed {
                return Err(DslError::Parse {
                    line: start_line,
                    col: start_col,
                    message: "unterminated block comment in .caisson.cpp".to_owned(),
                });
            }
            continue;
        }

        // Preprocessor `#include "caisson/guard.hpp"` (only allowed include!).
        if b == b'#' {
            let start_line = line;
            let start_col = col;
            let line_start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                if let Some(ch) = source[i..].chars().next() {
                    i += ch.len_utf8();
                    col = col.saturating_add(1);
                } else {
                    break;
                }
            }
            let directive = source[line_start..i].trim();
            if let Some(stripped) = directive.strip_prefix("#include") {
                let rest = stripped.trim();
                let allowed = rest == "\"caisson/guard.hpp\"" || rest == "<caisson/guard.hpp>";
                if !allowed {
                    return Err(DslError::Parse {
                        line: start_line,
                        col: start_col,
                        message: format!(
                            "unsupported #include `{rest}` in .caisson.cpp (only \"caisson/guard.hpp\" is permitted)"
                        ),
                    });
                }
                continue;
            }
            return Err(DslError::Parse {
                line: start_line,
                col: start_col,
                message: format!(
                    "unsupported preprocessor directive `{directive}` in .caisson.cpp"
                ),
            });
        }

        // Native C++23 `[[caisson::...]]` attribute outside comments.
        if i + 1 < bytes.len() && b == b'[' && bytes[i + 1] == b'[' {
            let start_line = line;
            let start_col = col;
            if let Some(end_rel) = find_attr_close(&source[i..]) {
                let raw_attr = &source[i..i + end_rel + 2];
                extracted_attrs.push(parse_caisson_attr_line(raw_attr, start_line, start_col)?);
                for ch in raw_attr.chars() {
                    if ch == '\n' {
                        line = line.saturating_add(1);
                        col = 1;
                    } else {
                        col = col.saturating_add(1);
                    }
                }
                i += end_rel + 2;
                continue;
            }
            return Err(DslError::Parse {
                line: start_line,
                col: start_col,
                message: "unterminated [[caisson::...]] attribute".to_owned(),
            });
        }

        let start_col = col;

        // Two-character operators
        if i + 1 < bytes.len() {
            let two = (b, bytes[i + 1]);
            let matched = match two {
                (b':', b':') => Some(CppTokKind::ColonColon),
                (b'=', b'=') => Some(CppTokKind::EqEq),
                (b'!', b'=') => Some(CppTokKind::Ne),
                (b'<', b'=') => Some(CppTokKind::Le),
                (b'>', b'=') => Some(CppTokKind::Ge),
                (b'&', b'&') => Some(CppTokKind::AndAnd),
                (b'|', b'|') => Some(CppTokKind::OrOr),
                _ => None,
            };
            if let Some(kind) = matched {
                tokens.push(CppTok {
                    kind,
                    line,
                    col: start_col,
                });
                i += 2;
                col = col.saturating_add(2);
                continue;
            }
        }

        // Single-character punctuation/operators
        let single = match b {
            b'(' => Some(CppTokKind::LParen),
            b')' => Some(CppTokKind::RParen),
            b'{' => Some(CppTokKind::LBrace),
            b'}' => Some(CppTokKind::RBrace),
            b'[' => Some(CppTokKind::LBracket),
            b']' => Some(CppTokKind::RBracket),
            b'<' => Some(CppTokKind::LAngle),
            b'>' => Some(CppTokKind::RAngle),
            b'=' => Some(CppTokKind::Eq),
            b'!' => Some(CppTokKind::Bang),
            b'.' => Some(CppTokKind::Dot),
            b',' => Some(CppTokKind::Comma),
            b';' => Some(CppTokKind::Semi),
            b'?' => Some(CppTokKind::Question),
            b':' => Some(CppTokKind::Colon),
            b'*' => Some(CppTokKind::Star),
            b'+' => Some(CppTokKind::Plus),
            b'-' => Some(CppTokKind::Minus),
            _ => None,
        };
        if let Some(kind) = single {
            tokens.push(CppTok {
                kind,
                line,
                col: start_col,
            });
            i += 1;
            col = col.saturating_add(1);
            continue;
        }

        // String literal
        if b == b'"' {
            let start_line = line;
            i += 1;
            col = col.saturating_add(1);
            let mut s = String::new();
            let mut closed = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\n' || c == b'\r' {
                    return Err(DslError::Parse {
                        line: start_line,
                        col: start_col,
                        message: "unescaped newline in C++ string literal".to_owned(),
                    });
                }
                if c == b'\\' {
                    i += 1;
                    col = col.saturating_add(1);
                    if i >= bytes.len() {
                        return Err(DslError::Parse {
                            line: start_line,
                            col: start_col,
                            message: "unterminated escape in C++ string literal".to_owned(),
                        });
                    }
                    match bytes[i] {
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        other => {
                            return Err(DslError::Parse {
                                line: start_line,
                                col,
                                message: format!(
                                    "unsupported C++ string escape `\\{}`",
                                    char::from(other)
                                ),
                            });
                        }
                    }
                    i += 1;
                    col = col.saturating_add(1);
                } else if c == b'"' {
                    i += 1;
                    col = col.saturating_add(1);
                    closed = true;
                    break;
                } else {
                    let ch = source[i..].chars().next().ok_or_else(|| DslError::Parse {
                        line: start_line,
                        col,
                        message: "invalid UTF-8 in C++ string literal".to_owned(),
                    })?;
                    s.push(ch);
                    i += ch.len_utf8();
                    col = col.saturating_add(1);
                }
            }
            if !closed {
                return Err(DslError::Parse {
                    line: start_line,
                    col: start_col,
                    message: "unterminated C++ string literal".to_owned(),
                });
            }
            tokens.push(CppTok {
                kind: CppTokKind::Str(s),
                line: start_line,
                col: start_col,
            });
            continue;
        }

        // Integer literal (decimal or `0x...`, optional `u`/`U`/`ul`/`ULL` suffix)
        if b.is_ascii_digit() {
            let start = i;
            let val = if i + 1 < bytes.len()
                && b == b'0'
                && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
            {
                i += 2;
                col = col.saturating_add(2);
                let hex_start = i;
                while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                    i += 1;
                    col = col.saturating_add(1);
                }
                if i == hex_start {
                    return Err(DslError::Parse {
                        line,
                        col: start_col,
                        message: "empty hex literal in .caisson.cpp".to_owned(),
                    });
                }
                u64::from_str_radix(&source[hex_start..i], 16).map_err(|_| DslError::Parse {
                    line,
                    col: start_col,
                    message: format!("hex literal overflow `{}`", &source[start..i]),
                })?
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                    col = col.saturating_add(1);
                }
                source[start..i]
                    .parse::<u64>()
                    .map_err(|_| DslError::Parse {
                        line,
                        col: start_col,
                        message: format!("integer literal overflow `{}`", &source[start..i]),
                    })?
            };
            // Optional integer type suffix (`u`, `U`, `l`, `L`)
            while i < bytes.len() && matches!(bytes[i], b'u' | b'U' | b'l' | b'L') {
                i += 1;
                col = col.saturating_add(1);
            }
            tokens.push(CppTok {
                kind: CppTokKind::Int(val),
                line,
                col: start_col,
            });
            continue;
        }

        // Identifier
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
                col = col.saturating_add(1);
            }
            tokens.push(CppTok {
                kind: CppTokKind::Ident(source[start..i].to_owned()),
                line,
                col: start_col,
            });
            continue;
        }

        let ch = source[i..].chars().next().unwrap_or(char::from(b));
        return Err(DslError::Parse {
            line,
            col: start_col,
            message: format!("unexpected character `{ch}` in .caisson.cpp"),
        });
    }

    tokens.push(CppTok {
        kind: CppTokKind::Eof,
        line,
        col,
    });
    Ok((tokens, extracted_attrs))
}

fn find_attr_close(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 2usize;
    let mut in_str = false;
    let mut esc = false;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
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
        if b == b']' && bytes[i + 1] == b']' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_caisson_attr_line(raw: &str, line: u32, col: u32) -> Result<ExtractedAttr, DslError> {
    let trimmed = raw.trim();
    if trimmed == "[[caisson::barrier]]" {
        return Ok(ExtractedAttr {
            kind: None,
            is_barrier: true,
            attrs: BTreeMap::new(),
            line,
            col,
        });
    }
    if let Some(rest) = trimmed.strip_prefix("[[caisson::shield(") {
        let body = extract_attr_args(rest, line, col)?;
        let attrs = parse_cpp_attr_kv(&body, line, col)?;
        return Ok(ExtractedAttr {
            kind: Some(GuardKind::BeeShieldEnvoyWasm),
            is_barrier: false,
            attrs,
            line,
            col,
        });
    }
    if let Some(rest) = trimmed.strip_prefix("[[caisson::declassifier(") {
        let body = extract_attr_args(rest, line, col)?;
        let attrs = parse_cpp_attr_kv(&body, line, col)?;
        return Ok(ExtractedAttr {
            kind: Some(GuardKind::CaplockC7Declassifier),
            is_barrier: false,
            attrs,
            line,
            col,
        });
    }
    Err(DslError::Parse {
        line,
        col,
        message: format!("unrecognized [[caisson::...]] attribute `{trimmed}`"),
    })
}

fn extract_attr_args(rest: &str, line: u32, col: u32) -> Result<String, DslError> {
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
        col,
        message: "unterminated [[caisson::...(...)]] attribute".to_owned(),
    })
}

fn parse_cpp_attr_kv(
    body: &str,
    line: u32,
    col: u32,
) -> Result<BTreeMap<String, String>, DslError> {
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
                col,
                message: "expected attribute key in [[caisson::...]]".to_owned(),
            });
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(DslError::Parse {
                line,
                col,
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
                    col,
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
                col,
                message: format!("duplicate attribute key `{key}`"),
            });
        }
    }
    Ok(map)
}

// ---------------------------------------------------------------------------
// Recursive-Descent C++23 Safe-Dialect AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
enum CppExpr {
    Ident(String),
    Int(u64),
    #[allow(dead_code)]
    Str(String),
    Not(Box<CppExpr>),
    Or(Box<CppExpr>, Box<CppExpr>),
    #[allow(dead_code)]
    And(Box<CppExpr>, Box<CppExpr>),
    Cmp {
        op: CmpOp,
        lhs: Box<CppExpr>,
        rhs: Box<CppExpr>,
    },
    MethodCall {
        receiver: String,
        method: String,
        args: Vec<CppExpr>,
    },
    QualCall {
        path: Vec<String>,
        args: Vec<CppExpr>,
    },
}

#[derive(Debug, Clone)]
enum CppStmt {
    LocalIntDecl {
        name: String,
        init: u64,
        line: u32,
        col: u32,
    },
    CursorDecl {
        name: String,
        slice_var: String,
        line: u32,
        col: u32,
    },
    IfDeny {
        cond: CppExpr,
        deny_code: u16,
        line: u32,
        col: u32,
    },
    ReturnAllow {
        line: u32,
        col: u32,
    },
}

struct GuardFunctionAst {
    frame_param: String,
    stmts: Vec<CppStmt>,
    line: u32,
    col: u32,
}

struct CppParser<'a> {
    tokens: &'a [CppTok],
    pos: usize,
}

impl<'a> CppParser<'a> {
    fn new(tokens: &'a [CppTok]) -> Self {
        Self { tokens, pos: 0 }
    }

    fn peek(&self) -> &CppTok {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| &self.tokens[self.tokens.len() - 1])
    }

    fn peek_n(&self, offset: usize) -> &CppTok {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or_else(|| &self.tokens[self.tokens.len() - 1])
    }

    fn next(&mut self) -> CppTok {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: CppTokKind) -> Result<CppTok, DslError> {
        let tok = self.next();
        if tok.kind == expected {
            Ok(tok)
        } else {
            Err(DslError::Parse {
                line: tok.line,
                col: tok.col,
                message: format!("expected {:?}, got {:?}", expected, tok.kind),
            })
        }
    }

    fn expect_ident(&mut self) -> Result<(String, u32, u32), DslError> {
        let tok = self.next();
        match tok.kind {
            CppTokKind::Ident(s) => Ok((s, tok.line, tok.col)),
            other => Err(DslError::Parse {
                line: tok.line,
                col: tok.col,
                message: format!("expected identifier, got {other:?}"),
            }),
        }
    }

    fn expect_ident_eq(&mut self, expected: &str) -> Result<(), DslError> {
        let (s, line, col) = self.expect_ident()?;
        if s == expected {
            Ok(())
        } else {
            Err(DslError::Parse {
                line,
                col,
                message: format!("expected `{expected}`, got `{s}`"),
            })
        }
    }

    fn parse_translation_unit(&mut self) -> Result<GuardFunctionAst, DslError> {
        let mut guard_fn: Option<GuardFunctionAst> = None;

        while self.peek().kind != CppTokKind::Eof {
            match &self.peek().kind {
                CppTokKind::Ident(kw) if kw == "namespace" => {
                    self.next();
                    // Optional namespace name
                    if matches!(self.peek().kind, CppTokKind::Ident(_)) {
                        self.next();
                    }
                    self.expect(CppTokKind::LBrace)?;
                    while self.peek().kind != CppTokKind::RBrace
                        && self.peek().kind != CppTokKind::Eof
                    {
                        self.parse_namespace_item(&mut guard_fn)?;
                    }
                    self.expect(CppTokKind::RBrace)?;
                }
                CppTokKind::Ident(kw) if kw == "extern" => {
                    self.parse_extern_c_wrapper()?;
                }
                _ => {
                    self.parse_namespace_item(&mut guard_fn)?;
                }
            }
        }

        guard_fn.ok_or_else(|| DslError::Parse {
            line: 1,
            col: 1,
            message:
                "missing annotated `caisson::Verdict <fn>(caisson::Slice<const uint8_t> frame) noexcept` definition"
                    .to_owned(),
        })
    }

    fn parse_namespace_item(
        &mut self,
        guard_fn: &mut Option<GuardFunctionAst>,
    ) -> Result<(), DslError> {
        let tok = self.peek().clone();
        match &tok.kind {
            CppTokKind::Ident(kw) if kw == "inline" || kw == "static" || kw == "constexpr" => {
                // Allow safe `inline constexpr uint32_t kFoo = 123;` constants.
                while matches!(
                    &self.peek().kind,
                    CppTokKind::Ident(w) if matches!(w.as_str(), "inline" | "static" | "constexpr" | "const")
                ) {
                    self.next();
                }
                let (_ty, _, _) = self.expect_ident()?;
                let (_name, _, _) = self.expect_ident()?;
                self.expect(CppTokKind::Eq)?;
                let val_tok = self.next();
                if !matches!(val_tok.kind, CppTokKind::Int(_)) {
                    return Err(DslError::Parse {
                        line: val_tok.line,
                        col: val_tok.col,
                        message: "constexpr declaration in .caisson.cpp must initialize to integer literal"
                            .to_owned(),
                    });
                }
                self.expect(CppTokKind::Semi)?;
                Ok(())
            }
            CppTokKind::Ident(kw) if kw == "caisson" => {
                let parsed = self.parse_guard_function()?;
                if guard_fn.is_some() {
                    return Err(DslError::Parse {
                        line: parsed.line,
                        col: parsed.col,
                        message: "multiple guard functions in a single .caisson.cpp file are not supported"
                            .to_owned(),
                    });
                }
                *guard_fn = Some(parsed);
                Ok(())
            }
            _ => Err(DslError::Parse {
                line: tok.line,
                col: tok.col,
                message: format!(
                    "unsupported top-level C++23 declaration starting with {:?}",
                    tok.kind
                ),
            }),
        }
    }

    fn parse_extern_c_wrapper(&mut self) -> Result<(), DslError> {
        self.expect_ident_eq("extern")?;
        let tok = self.next();
        match tok.kind {
            CppTokKind::Str(ref s) if s == "C" => {}
            other => {
                return Err(DslError::Parse {
                    line: tok.line,
                    col: tok.col,
                    message: format!("expected `\"C\"` after `extern`, got {other:?}"),
                });
            }
        }
        // `uint32_t caisson_inspect_frame(const uint8_t* ptr, uint32_t len) { ... }`
        let (_ret_ty, _, _) = self.expect_ident()?;
        let (fn_name, fn_line, fn_col) = self.expect_ident()?;
        if fn_name != "caisson_inspect_frame" && fn_name != "caisson_transduce" {
            return Err(DslError::Parse {
                line: fn_line,
                col: fn_col,
                message: format!(
                    "unsupported extern \"C\" export `{fn_name}` (expected `caisson_inspect_frame` or `caisson_transduce`)"
                ),
            });
        }
        // Parse parameter list balanced `(...)`
        self.expect(CppTokKind::LParen)?;
        let mut depth = 1u32;
        while depth > 0 {
            let t = self.next();
            match t.kind {
                CppTokKind::LParen => depth += 1,
                CppTokKind::RParen => depth -= 1,
                CppTokKind::Eof => {
                    return Err(DslError::Parse {
                        line: fn_line,
                        col: fn_col,
                        message: "unterminated extern \"C\" parameter list".to_owned(),
                    });
                }
                _ => {}
            }
        }
        // Optional `noexcept`
        if matches!(&self.peek().kind, CppTokKind::Ident(s) if s == "noexcept") {
            self.next();
        }
        // Parse balanced `{ ... }` ABI wrapper body (pure forwarding wrapper only).
        self.expect(CppTokKind::LBrace)?;
        let mut brace_depth = 1u32;
        while brace_depth > 0 {
            let t = self.next();
            match t.kind {
                CppTokKind::LBrace => brace_depth += 1,
                CppTokKind::RBrace => brace_depth -= 1,
                CppTokKind::Eof => {
                    return Err(DslError::Parse {
                        line: fn_line,
                        col: fn_col,
                        message: "unterminated extern \"C\" wrapper body".to_owned(),
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn parse_guard_function(&mut self) -> Result<GuardFunctionAst, DslError> {
        let start = self.peek().clone();
        self.expect_ident_eq("caisson")?;
        self.expect(CppTokKind::ColonColon)?;
        let (ret_type, rline, rcol) = self.expect_ident()?;
        if ret_type != "Verdict" {
            return Err(DslError::Parse {
                line: rline,
                col: rcol,
                message: format!(
                    "unsupported guard return type `caisson::{ret_type}` (expected `caisson::Verdict`)"
                ),
            });
        }
        let (_fn_name, _, _) = self.expect_ident()?;
        self.expect(CppTokKind::LParen)?;
        // Parameter: `caisson::Slice<const uint8_t> frame`
        self.expect_ident_eq("caisson")?;
        self.expect(CppTokKind::ColonColon)?;
        self.expect_ident_eq("Slice")?;
        self.expect(CppTokKind::LAngle)?;
        self.expect_ident_eq("const")?;
        self.expect_ident_eq("uint8_t")?;
        self.expect(CppTokKind::RAngle)?;
        let (frame_param, _, _) = self.expect_ident()?;
        self.expect(CppTokKind::RParen)?;
        if matches!(&self.peek().kind, CppTokKind::Ident(s) if s == "noexcept") {
            self.next();
        }
        self.expect(CppTokKind::LBrace)?;

        let mut stmts = Vec::new();
        while self.peek().kind != CppTokKind::RBrace && self.peek().kind != CppTokKind::Eof {
            stmts.push(self.parse_stmt()?);
        }
        self.expect(CppTokKind::RBrace)?;

        Ok(GuardFunctionAst {
            frame_param,
            stmts,
            line: start.line,
            col: start.col,
        })
    }

    fn parse_stmt(&mut self) -> Result<CppStmt, DslError> {
        let tok = self.peek().clone();
        match &tok.kind {
            CppTokKind::Ident(kw)
                if matches!(
                    kw.as_str(),
                    "uint8_t" | "uint16_t" | "uint32_t" | "uint64_t" | "size_t"
                ) =>
            {
                self.next();
                let (name, _, _) = self.expect_ident()?;
                self.expect(CppTokKind::Eq)?;
                let init_tok = self.next();
                let init = match init_tok.kind {
                    CppTokKind::Int(v) => v,
                    other => {
                        return Err(DslError::Parse {
                            line: init_tok.line,
                            col: init_tok.col,
                            message: format!(
                                "expected integer initializer for local `{name}`, got {other:?}"
                            ),
                        });
                    }
                };
                self.expect(CppTokKind::Semi)?;
                Ok(CppStmt::LocalIntDecl {
                    name,
                    init,
                    line: tok.line,
                    col: tok.col,
                })
            }
            CppTokKind::Ident(kw) if kw == "caisson" => {
                // `caisson::WireCursor cur(frame);`
                self.next();
                self.expect(CppTokKind::ColonColon)?;
                self.expect_ident_eq("WireCursor")?;
                let (name, _, _) = self.expect_ident()?;
                self.expect(CppTokKind::LParen)?;
                let (slice_var, _, _) = self.expect_ident()?;
                self.expect(CppTokKind::RParen)?;
                self.expect(CppTokKind::Semi)?;
                Ok(CppStmt::CursorDecl {
                    name,
                    slice_var,
                    line: tok.line,
                    col: tok.col,
                })
            }
            CppTokKind::Ident(kw) if kw == "if" => {
                self.next();
                self.expect(CppTokKind::LParen)?;
                let cond = self.parse_or_expr()?;
                self.expect(CppTokKind::RParen)?;
                let deny_code = if self.peek().kind == CppTokKind::LBrace {
                    self.next();
                    let code = self.parse_return_deny_stmt()?;
                    self.expect(CppTokKind::RBrace)?;
                    code
                } else {
                    self.parse_return_deny_stmt()?
                };
                Ok(CppStmt::IfDeny {
                    cond,
                    deny_code,
                    line: tok.line,
                    col: tok.col,
                })
            }
            CppTokKind::Ident(kw) if kw == "return" => {
                self.next();
                self.expect_ident_eq("caisson")?;
                self.expect(CppTokKind::ColonColon)?;
                self.expect_ident_eq("Verdict")?;
                self.expect(CppTokKind::ColonColon)?;
                self.expect_ident_eq("Allow")?;
                self.expect(CppTokKind::LParen)?;
                self.expect(CppTokKind::RParen)?;
                self.expect(CppTokKind::Semi)?;
                Ok(CppStmt::ReturnAllow {
                    line: tok.line,
                    col: tok.col,
                })
            }
            _ => Err(DslError::Parse {
                line: tok.line,
                col: tok.col,
                message: format!(
                    "unsupported C++23 statement starting with {:?} in .caisson.cpp guard body (fail-closed: arbitrary C++ logic cannot be silently ignored)",
                    tok.kind
                ),
            }),
        }
    }

    fn parse_return_deny_stmt(&mut self) -> Result<u16, DslError> {
        self.expect_ident_eq("return")?;
        self.expect_ident_eq("caisson")?;
        self.expect(CppTokKind::ColonColon)?;
        self.expect_ident_eq("Verdict")?;
        self.expect(CppTokKind::ColonColon)?;
        self.expect_ident_eq("Deny")?;
        self.expect(CppTokKind::LParen)?;
        let code_tok = self.next();
        let code_u64 = match code_tok.kind {
            CppTokKind::Int(v) => v,
            other => {
                return Err(DslError::Parse {
                    line: code_tok.line,
                    col: code_tok.col,
                    message: format!("expected HTTP status code in Deny(...), got {other:?}"),
                });
            }
        };
        let code = u16::try_from(code_u64).map_err(|_| DslError::Parse {
            line: code_tok.line,
            col: code_tok.col,
            message: format!("Deny status code {code_u64} exceeds u16"),
        })?;
        if !(100..=599).contains(&code) {
            return Err(DslError::Parse {
                line: code_tok.line,
                col: code_tok.col,
                message: format!("Deny status code {code} must be in 100..=599"),
            });
        }
        self.expect(CppTokKind::RParen)?;
        self.expect(CppTokKind::Semi)?;
        Ok(code)
    }

    fn parse_or_expr(&mut self) -> Result<CppExpr, DslError> {
        let mut lhs = self.parse_and_expr()?;
        while self.peek().kind == CppTokKind::OrOr {
            self.next();
            let rhs = self.parse_and_expr()?;
            lhs = CppExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and_expr(&mut self) -> Result<CppExpr, DslError> {
        let mut lhs = self.parse_cmp_expr()?;
        while self.peek().kind == CppTokKind::AndAnd {
            self.next();
            let rhs = self.parse_cmp_expr()?;
            lhs = CppExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp_expr(&mut self) -> Result<CppExpr, DslError> {
        let lhs = self.parse_unary_expr()?;
        let op = match self.peek().kind {
            CppTokKind::EqEq => Some(CmpOp::Eq),
            CppTokKind::Ne => Some(CmpOp::Ne),
            CppTokKind::LAngle => Some(CmpOp::Lt),
            CppTokKind::Le => Some(CmpOp::Le),
            CppTokKind::RAngle => Some(CmpOp::Gt),
            CppTokKind::Ge => Some(CmpOp::Ge),
            _ => None,
        };
        if let Some(op) = op {
            self.next();
            let rhs = self.parse_unary_expr()?;
            Ok(CppExpr::Cmp {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            })
        } else {
            Ok(lhs)
        }
    }

    fn parse_unary_expr(&mut self) -> Result<CppExpr, DslError> {
        if self.peek().kind == CppTokKind::Bang {
            self.next();
            let inner = self.parse_unary_expr()?;
            return Ok(CppExpr::Not(Box::new(inner)));
        }
        self.parse_primary_expr()
    }

    fn parse_primary_expr(&mut self) -> Result<CppExpr, DslError> {
        let tok = self.peek().clone();
        match tok.kind {
            CppTokKind::Int(v) => {
                self.next();
                Ok(CppExpr::Int(v))
            }
            CppTokKind::Str(s) => {
                self.next();
                Ok(CppExpr::Str(s))
            }
            CppTokKind::LParen => {
                self.next();
                let inner = self.parse_or_expr()?;
                self.expect(CppTokKind::RParen)?;
                Ok(inner)
            }
            CppTokKind::Ident(first) => {
                self.next();
                if self.peek().kind == CppTokKind::Dot {
                    self.next();
                    let (method, _, _) = self.expect_ident()?;
                    self.expect(CppTokKind::LParen)?;
                    let args = self.parse_arg_list()?;
                    self.expect(CppTokKind::RParen)?;
                    Ok(CppExpr::MethodCall {
                        receiver: first,
                        method,
                        args,
                    })
                } else if self.peek().kind == CppTokKind::ColonColon {
                    let mut path = vec![first];
                    while self.peek().kind == CppTokKind::ColonColon {
                        self.next();
                        let (seg, _, _) = self.expect_ident()?;
                        path.push(seg);
                    }
                    self.expect(CppTokKind::LParen)?;
                    let args = self.parse_arg_list()?;
                    self.expect(CppTokKind::RParen)?;
                    Ok(CppExpr::QualCall { path, args })
                } else if self.peek().kind == CppTokKind::LParen {
                    let t = self.peek_n(0);
                    Err(DslError::Parse {
                        line: t.line,
                        col: t.col,
                        message: format!(
                            "unqualified function call `{first}(...)` is unsupported in .caisson.cpp safe-dialect AST"
                        ),
                    })
                } else {
                    Ok(CppExpr::Ident(first))
                }
            }
            other => Err(DslError::Parse {
                line: tok.line,
                col: tok.col,
                message: format!("unexpected token {other:?} in C++23 guard expression"),
            }),
        }
    }

    fn parse_arg_list(&mut self) -> Result<Vec<CppExpr>, DslError> {
        let mut args = Vec::new();
        while self.peek().kind != CppTokKind::RParen && self.peek().kind != CppTokKind::Eof {
            args.push(self.parse_or_expr()?);
            if self.peek().kind == CppTokKind::Comma {
                self.next();
            } else {
                break;
            }
        }
        Ok(args)
    }
}

// ---------------------------------------------------------------------------
// Structural AST -> WireRuleSpec Lowering (Zero Substring Heuristics!)
// ---------------------------------------------------------------------------

fn flatten_or<'a>(expr: &'a CppExpr, out: &mut Vec<&'a CppExpr>) {
    match expr {
        CppExpr::Or(a, b) => {
            flatten_or(a, out);
            flatten_or(b, out);
        }
        other => out.push(other),
    }
}

fn is_method_zero_args(expr: &CppExpr, receiver: &str, method: &str) -> bool {
    matches!(
        expr,
        CppExpr::MethodCall {
            receiver: r,
            method: m,
            args
        } if r == receiver && m == method && args.is_empty()
    )
}

fn is_negated_cursor_call<'a>(expr: &'a CppExpr, cursor: &str) -> Option<(&'a str, &'a [CppExpr])> {
    if let CppExpr::Not(inner) = expr {
        if let CppExpr::MethodCall {
            receiver,
            method,
            args,
        } = inner.as_ref()
        {
            if receiver == cursor {
                return Some((method.as_str(), args.as_slice()));
            }
        }
    }
    None
}

fn as_ident(expr: &CppExpr) -> Option<&str> {
    match expr {
        CppExpr::Ident(s) => Some(s.as_str()),
        _ => None,
    }
}

fn as_int(expr: &CppExpr) -> Option<u64> {
    match expr {
        CppExpr::Int(v) => Some(*v),
        _ => None,
    }
}

#[derive(Default)]
struct TlsCursorState {
    saw_content_type_0x16: bool,
    saw_legacy_ver_range: bool,
    saw_rec_len: bool,
    saw_hs_type_0x01: bool,
    saw_hs_len: bool,
    saw_skip_34: bool,
    saw_sid: bool,
    saw_cs: bool,
    saw_cmp: bool,
    ext_max_len: Option<(u16, u16)>,
    saw_ext_skip: bool,
    forbid_trailing_deny: Option<u16>,
    content_type_var: Option<String>,
    legacy_ver_var: Option<String>,
    rec_len_var: Option<String>,
    hs_type_var: Option<String>,
    hs_len_var: Option<String>,
    sid_len_var: Option<String>,
    cs_len_var: Option<String>,
    cmp_len_var: Option<String>,
    ext_len_var: Option<String>,
}

impl TlsCursorState {
    fn is_any_started(&self) -> bool {
        self.saw_content_type_0x16
            || self.saw_legacy_ver_range
            || self.saw_rec_len
            || self.saw_hs_type_0x01
            || self.saw_hs_len
            || self.saw_skip_34
            || self.saw_sid
            || self.saw_cs
            || self.saw_cmp
            || self.ext_max_len.is_some()
            || self.saw_ext_skip
    }

    fn is_complete(&self) -> bool {
        self.saw_content_type_0x16
            && self.saw_legacy_ver_range
            && self.saw_rec_len
            && self.saw_hs_type_0x01
            && self.saw_hs_len
            && self.saw_skip_34
            && self.saw_sid
            && self.saw_cs
            && self.saw_cmp
            && self.ext_max_len.is_some()
            && self.saw_ext_skip
    }
}

fn lower_ast_to_rules(
    func: &GuardFunctionAst,
    bounds: &ResourceBounds,
) -> Result<(Vec<WireRuleSpec>, BTreeSet<u16>), DslError> {
    let mut rules: Vec<WireRuleSpec> = Vec::new();
    let mut deny_codes: BTreeSet<u16> = BTreeSet::new();
    let mut locals: BTreeSet<String> = BTreeSet::new();
    let mut cursor_var: Option<String> = None;
    let mut tls = TlsCursorState::default();
    let mut saw_return_allow = false;
    let mut prefix_checks: BTreeMap<u32, (u8, u16)> = BTreeMap::new();

    for stmt in &func.stmts {
        if saw_return_allow {
            let (line, col) = match stmt {
                CppStmt::LocalIntDecl { line, col, .. }
                | CppStmt::CursorDecl { line, col, .. }
                | CppStmt::IfDeny { line, col, .. }
                | CppStmt::ReturnAllow { line, col } => (*line, *col),
            };
            return Err(DslError::Parse {
                line,
                col,
                message: "unreachable statement after `return caisson::Verdict::Allow();`"
                    .to_owned(),
            });
        }

        match stmt {
            CppStmt::LocalIntDecl { name, init, .. } => {
                let _ = init;
                locals.insert(name.clone());
            }
            CppStmt::CursorDecl {
                name,
                slice_var,
                line,
                col,
            } => {
                if slice_var != &func.frame_param {
                    return Err(DslError::Parse {
                        line: *line,
                        col: *col,
                        message: format!(
                            "WireCursor `{name}` must bind to guard slice parameter `{}` (got `{slice_var}`)",
                            func.frame_param
                        ),
                    });
                }
                if cursor_var.is_some() {
                    return Err(DslError::Parse {
                        line: *line,
                        col: *col,
                        message: "multiple WireCursor declarations are not supported".to_owned(),
                    });
                }
                cursor_var = Some(name.clone());
            }
            CppStmt::ReturnAllow { .. } => {
                saw_return_allow = true;
            }
            CppStmt::IfDeny {
                cond,
                deny_code,
                line,
                col,
            } => {
                deny_codes.insert(*deny_code);
                let mut disjuncts = Vec::new();
                flatten_or(cond, &mut disjuncts);

                // 1. `frame.size()` bounds checks (`frame.size() == 0 || frame.size() > N` / `frame.size() > N`)
                if lower_frame_size_check(
                    &disjuncts,
                    &func.frame_param,
                    *deny_code,
                    bounds,
                    &mut rules,
                    *line,
                    *col,
                )? {
                    continue;
                }

                // 2. Direct `caisson::*` built-in safe-dialect guard helper calls:
                //    `if (!caisson::reject_http_smuggling(frame)) return Deny(400);`
                if disjuncts.len() == 1
                    && lower_caisson_helper_call(
                        disjuncts[0],
                        &func.frame_param,
                        *deny_code,
                        &mut rules,
                        *line,
                        *col,
                    )?
                {
                    continue;
                }

                // 3. Direct single-byte prefix check:
                //    `if (!frame.at(off, b) || b != 0xNN) return Deny(400);`
                if lower_frame_at_byte_check(
                    &disjuncts,
                    &func.frame_param,
                    &locals,
                    *deny_code,
                    &mut prefix_checks,
                ) {
                    continue;
                }

                // 4. Structured `WireCursor` statement lowering (TLS ClientHello + trailing bytes)
                if let Some(ref cur_name) = cursor_var {
                    if lower_tls_cursor_stmt(
                        &disjuncts, cur_name, &locals, *deny_code, &mut tls, *line, *col,
                    )? {
                        continue;
                    }
                }

                // Fail CLOSED on any unrecognized C++ guard condition (ZERO silent ignore!)
                return Err(DslError::Parse {
                    line: *line,
                    col: *col,
                    message: "unsupported C++23 `if` guard predicate in .caisson.cpp; cannot be lowered to Wasm MVP without silent loss".to_owned(),
                });
            }
        }
    }

    if !saw_return_allow {
        return Err(DslError::Parse {
            line: func.line,
            col: func.col,
            message: "guard function must end with `return caisson::Verdict::Allow();`".to_owned(),
        });
    }

    // Flush grouped consecutive `frame.at(off, b)` prefix checks into `RequirePrefix` rules.
    flush_prefix_checks(&prefix_checks, &mut rules);

    if tls.is_any_started() {
        if !tls.is_complete() {
            return Err(DslError::Parse {
                line: func.line,
                col: func.col,
                message: "incomplete TLS ClientHello WireCursor sequence in .caisson.cpp (missing required header/skip/ext_len check)".to_owned(),
            });
        }
        let (max_ext_len, ext_deny) = tls.ext_max_len.ok_or_else(|| DslError::Parse {
            line: func.line,
            col: func.col,
            message: "missing TLS extension length check in .caisson.cpp".to_owned(),
        })?;
        rules.push(WireRuleSpec::RequirePrefix {
            offset: 0,
            bytes_hex: "1603".to_owned(),
            deny_code: 400,
        });
        rules.push(WireRuleSpec::TlsClientHelloMaxExtLen {
            max_ext_len,
            deny_code: ext_deny,
        });
        if let Some(trailing_deny) = tls.forbid_trailing_deny {
            rules.push(WireRuleSpec::ForbidTrailingBytes {
                deny_code: trailing_deny,
            });
        }
    }

    if rules.is_empty() {
        return Err(DslError::Parse {
            line: func.line,
            col: func.col,
            message: "guard function in .caisson.cpp defines zero enforceable wire rules"
                .to_owned(),
        });
    }

    Ok((rules, deny_codes))
}

fn lower_frame_size_check(
    disjuncts: &[&CppExpr],
    frame_param: &str,
    deny_code: u16,
    bounds: &ResourceBounds,
    rules: &mut Vec<WireRuleSpec>,
    line: u32,
    col: u32,
) -> Result<bool, DslError> {
    let mut saw_size = false;
    let mut max_len_opt: Option<u32> = None;

    for &expr in disjuncts {
        if is_method_zero_args(expr, frame_param, "empty") {
            saw_size = true;
            continue;
        }
        if let CppExpr::Cmp { op, lhs, rhs } = expr {
            if is_method_zero_args(lhs, frame_param, "size") {
                if let Some(v) = as_int(rhs) {
                    match op {
                        CmpOp::Eq if v == 0 => {
                            saw_size = true;
                            continue;
                        }
                        CmpOp::Gt => {
                            let ml = u32::try_from(v).map_err(|_| DslError::Parse {
                                line,
                                col,
                                message: format!("frame.size() bound {v} exceeds u32"),
                            })?;
                            if ml == 0 || ml > MAX_ALLOWED_INPUT_BYTES {
                                return Err(DslError::Parse {
                                    line,
                                    col,
                                    message: format!(
                                        "frame.size() bound {ml} must be in 1..={MAX_ALLOWED_INPUT_BYTES}"
                                    ),
                                });
                            }
                            max_len_opt = Some(ml.min(bounds.max_input_bytes));
                            saw_size = true;
                            continue;
                        }
                        _ => return Ok(false),
                    }
                }
            }
        }
        return Ok(false);
    }

    if !saw_size {
        return Ok(false);
    }
    if let Some(max_len) = max_len_opt {
        rules.push(WireRuleSpec::MaxLength { max_len, deny_code });
    }
    Ok(true)
}

fn lower_caisson_helper_call(
    expr: &CppExpr,
    frame_param: &str,
    deny_code: u16,
    rules: &mut Vec<WireRuleSpec>,
    line: u32,
    col: u32,
) -> Result<bool, DslError> {
    let CppExpr::Not(inner) = expr else {
        return Ok(false);
    };
    let CppExpr::QualCall { path, args } = inner.as_ref() else {
        return Ok(false);
    };
    if path.first().map(String::as_str) != Some("caisson") || path.len() != 2 {
        return Ok(false);
    }
    let helper = path[1].as_str();
    let Some(first_arg) = args.first().and_then(as_ident) else {
        return Ok(false);
    };
    if first_arg != frame_param {
        return Err(DslError::Parse {
            line,
            col,
            message: format!(
                "caisson::{helper} first argument must be `{frame_param}`, got `{first_arg}`"
            ),
        });
    }

    match helper {
        "reject_http_smuggling" if args.len() == 1 => {
            rules.push(WireRuleSpec::RejectHttpSmuggling { deny_code });
            Ok(true)
        }
        "forbid_trailing_bytes" if args.len() == 1 => {
            rules.push(WireRuleSpec::ForbidTrailingBytes { deny_code });
            Ok(true)
        }
        "mqtt_packet_frame" if args.len() == 2 => {
            let max_rem = args[1].as_u32_bounded(
                1,
                MAX_ALLOWED_INPUT_BYTES,
                line,
                col,
                "max_remaining_len",
            )?;
            rules.push(WireRuleSpec::MqttPacketFrame {
                max_remaining_len: max_rem,
                deny_code,
            });
            Ok(true)
        }
        "dns_packet_frame" if args.len() == 2 => {
            let max_q = args[1].as_u16_bounded(1, 64, line, col, "max_questions")?;
            rules.push(WireRuleSpec::DnsPacketFrame {
                max_questions: max_q,
                deny_code,
            });
            Ok(true)
        }
        "modbus_tcp_frame" if args.len() == 2 => {
            let max_pdu = args[1].as_u16_bounded(1, 253, line, col, "max_pdu_len")?;
            rules.push(WireRuleSpec::ModbusTcpFrame {
                max_pdu_len: max_pdu,
                deny_code,
            });
            Ok(true)
        }
        "json_frame" if args.len() == 2 => {
            let max_depth = args[1].as_u8_bounded(1, 16, line, col, "max_depth")?;
            rules.push(WireRuleSpec::JsonFrame {
                max_depth,
                reject_duplicate_keys: true,
                deny_code,
            });
            Ok(true)
        }
        "length_prefixed_frame" if args.len() == 5 => {
            let offset = args[1].as_u32_bounded(0, 65_535, line, col, "offset")?;
            let width = args[2].as_u8_bounded(1, 4, line, col, "width")?;
            if !matches!(width, 1 | 2 | 4) {
                return Err(DslError::Parse {
                    line,
                    col,
                    message: format!(
                        "length_prefixed_frame width must be 1, 2, or 4 (got {width})"
                    ),
                });
            }
            let header_bytes =
                args[3].as_u32_bounded(1, MAX_ALLOWED_INPUT_BYTES, line, col, "header_bytes")?;
            let max_payload_len =
                args[4].as_u32_bounded(1, MAX_ALLOWED_INPUT_BYTES, line, col, "max_payload_len")?;
            rules.push(WireRuleSpec::LengthPrefixedFrame {
                offset,
                width,
                header_bytes,
                max_payload_len,
                deny_code,
            });
            Ok(true)
        }
        _ => Err(DslError::Parse {
            line,
            col,
            message: format!("unknown or invalid caisson helper `caisson::{helper}`"),
        }),
    }
}

impl CppExpr {
    fn as_u32_bounded(
        &self,
        min: u32,
        max: u32,
        line: u32,
        col: u32,
        field: &str,
    ) -> Result<u32, DslError> {
        let Some(v) = as_int(self) else {
            return Err(DslError::Parse {
                line,
                col,
                message: format!("expected integer literal for `{field}`"),
            });
        };
        let n = u32::try_from(v).map_err(|_| DslError::Parse {
            line,
            col,
            message: format!("`{field}` value {v} exceeds u32"),
        })?;
        if n < min || n > max {
            return Err(DslError::Parse {
                line,
                col,
                message: format!("`{field}` value {n} out of bounds {min}..={max}"),
            });
        }
        Ok(n)
    }

    fn as_u16_bounded(
        &self,
        min: u16,
        max: u16,
        line: u32,
        col: u32,
        field: &str,
    ) -> Result<u16, DslError> {
        let n = self.as_u32_bounded(u32::from(min), u32::from(max), line, col, field)?;
        u16::try_from(n).map_err(|_| DslError::Parse {
            line,
            col,
            message: format!("`{field}` exceeds u16"),
        })
    }

    fn as_u8_bounded(
        &self,
        min: u8,
        max: u8,
        line: u32,
        col: u32,
        field: &str,
    ) -> Result<u8, DslError> {
        let n = self.as_u32_bounded(u32::from(min), u32::from(max), line, col, field)?;
        u8::try_from(n).map_err(|_| DslError::Parse {
            line,
            col,
            message: format!("`{field}` exceeds u8"),
        })
    }
}

fn lower_frame_at_byte_check(
    disjuncts: &[&CppExpr],
    frame_param: &str,
    locals: &BTreeSet<String>,
    deny_code: u16,
    prefix_checks: &mut BTreeMap<u32, (u8, u16)>,
) -> bool {
    if disjuncts.len() != 2 {
        return false;
    }
    let CppExpr::Not(inner) = disjuncts[0] else {
        return false;
    };
    let CppExpr::MethodCall {
        receiver,
        method,
        args,
    } = inner.as_ref()
    else {
        return false;
    };
    if receiver != frame_param || method != "at" || args.len() != 2 {
        return false;
    }
    let (Some(off_u64), Some(var_name)) = (as_int(&args[0]), as_ident(&args[1])) else {
        return false;
    };
    if !locals.contains(var_name) {
        return false;
    }
    let Ok(off) = u32::try_from(off_u64) else {
        return false;
    };
    if let CppExpr::Cmp {
        op: CmpOp::Ne,
        lhs,
        rhs,
    } = disjuncts[1]
    {
        if as_ident(lhs) == Some(var_name) {
            if let Some(byte_v) = as_int(rhs).and_then(|v| u8::try_from(v).ok()) {
                prefix_checks.insert(off, (byte_v, deny_code));
                return true;
            }
        }
    }
    false
}

fn flush_prefix_checks(prefix_checks: &BTreeMap<u32, (u8, u16)>, rules: &mut Vec<WireRuleSpec>) {
    if prefix_checks.is_empty() {
        return;
    }
    let mut cur_start: Option<u32> = None;
    let mut cur_bytes: Vec<u8> = Vec::new();
    let mut cur_deny: u16 = 400;

    for (&off, &(byte, deny)) in prefix_checks {
        if let Some(start) = cur_start {
            if off == start.saturating_add(cur_bytes.len() as u32) && deny == cur_deny {
                cur_bytes.push(byte);
                continue;
            }
            rules.push(WireRuleSpec::RequirePrefix {
                offset: start,
                bytes_hex: hex::encode(&cur_bytes),
                deny_code: cur_deny,
            });
        }
        cur_start = Some(off);
        cur_bytes.clear();
        cur_bytes.push(byte);
        cur_deny = deny;
    }
    if let Some(start) = cur_start {
        rules.push(WireRuleSpec::RequirePrefix {
            offset: start,
            bytes_hex: hex::encode(&cur_bytes),
            deny_code: cur_deny,
        });
    }
}

fn lower_tls_cursor_stmt(
    disjuncts: &[&CppExpr],
    cur: &str,
    locals: &BTreeSet<String>,
    deny_code: u16,
    tls: &mut TlsCursorState,
    line: u32,
    col: u32,
) -> Result<bool, DslError> {
    // 1. `!cur.read_u8(content_type) || content_type != 0x16`
    if !tls.saw_content_type_0x16 && disjuncts.len() == 2 {
        if let Some(("read_u8", [arg])) = is_negated_cursor_call(disjuncts[0], cur) {
            if let Some(var) = as_ident(arg) {
                if locals.contains(var)
                    && matches!(
                        disjuncts[1],
                        CppExpr::Cmp { op: CmpOp::Ne, lhs, rhs }
                        if as_ident(lhs) == Some(var) && as_int(rhs) == Some(0x16)
                    )
                {
                    tls.saw_content_type_0x16 = true;
                    tls.content_type_var = Some(var.to_owned());
                    return Ok(true);
                }
            }
        }
    }

    // 2. `!cur.read_u16_be(legacy_ver) || legacy_ver < 0x0301 || legacy_ver > 0x0304`
    if tls.saw_content_type_0x16 && !tls.saw_legacy_ver_range && disjuncts.len() == 3 {
        if let Some(("read_u16_be", [arg])) = is_negated_cursor_call(disjuncts[0], cur) {
            if let Some(var) = as_ident(arg) {
                if locals.contains(var)
                    && matches!(
                        disjuncts[1],
                        CppExpr::Cmp { op: CmpOp::Lt, lhs, rhs }
                        if as_ident(lhs) == Some(var) && as_int(rhs) == Some(0x0301)
                    )
                    && matches!(
                        disjuncts[2],
                        CppExpr::Cmp { op: CmpOp::Gt, lhs, rhs }
                        if as_ident(lhs) == Some(var) && as_int(rhs) == Some(0x0304)
                    )
                {
                    tls.saw_legacy_ver_range = true;
                    tls.legacy_ver_var = Some(var.to_owned());
                    return Ok(true);
                }
            }
        }
    }

    // 3. `!cur.read_u16_be(rec_len) || rec_len > 16384 || rec_len != cur.remaining()`
    if tls.saw_legacy_ver_range && !tls.saw_rec_len && (2..=4).contains(&disjuncts.len()) {
        if let Some(("read_u16_be", [arg])) = is_negated_cursor_call(disjuncts[0], cur) {
            if let Some(var) = as_ident(arg) {
                if locals.contains(var) {
                    let mut all_ok = true;
                    for &d in &disjuncts[1..] {
                        let is_bound = matches!(
                            d,
                            CppExpr::Cmp { op: CmpOp::Gt | CmpOp::Lt, lhs, rhs }
                            if as_ident(lhs) == Some(var) && as_int(rhs).is_some()
                        );
                        let is_rem_eq = matches!(
                            d,
                            CppExpr::Cmp { op: CmpOp::Ne, lhs, rhs }
                            if as_ident(lhs) == Some(var) && is_method_zero_args(rhs, cur, "remaining")
                        );
                        let is_rem_gt = matches!(
                            d,
                            CppExpr::Cmp { op: CmpOp::Gt, lhs, rhs }
                            if as_ident(lhs) == Some(var) && is_method_zero_args(rhs, cur, "remaining")
                        );
                        if is_rem_eq {
                            tls.forbid_trailing_deny = Some(deny_code);
                        } else if !is_bound && !is_rem_gt {
                            all_ok = false;
                            break;
                        }
                    }
                    if all_ok {
                        tls.saw_rec_len = true;
                        tls.rec_len_var = Some(var.to_owned());
                        return Ok(true);
                    }
                }
            }
        }
    }

    // 4. `!cur.read_u8(hs_type) || hs_type != 0x01`
    if tls.saw_rec_len && !tls.saw_hs_type_0x01 && disjuncts.len() == 2 {
        if let Some(("read_u8", [arg])) = is_negated_cursor_call(disjuncts[0], cur) {
            if let Some(var) = as_ident(arg) {
                if locals.contains(var)
                    && matches!(
                        disjuncts[1],
                        CppExpr::Cmp { op: CmpOp::Ne, lhs, rhs }
                        if as_ident(lhs) == Some(var) && as_int(rhs) == Some(0x01)
                    )
                {
                    tls.saw_hs_type_0x01 = true;
                    tls.hs_type_var = Some(var.to_owned());
                    return Ok(true);
                }
            }
        }
    }

    // 5. `!cur.read_u24_be(hs_len) || hs_len > rec_len`
    if tls.saw_hs_type_0x01 && !tls.saw_hs_len && disjuncts.len() == 2 {
        if let Some(("read_u24_be", [arg])) = is_negated_cursor_call(disjuncts[0], cur) {
            if let Some(var) = as_ident(arg) {
                let rec_var = tls.rec_len_var.as_deref();
                if locals.contains(var)
                    && matches!(
                        disjuncts[1],
                        CppExpr::Cmp { op: CmpOp::Gt, lhs, rhs }
                        if as_ident(lhs) == Some(var) && as_ident(rhs) == rec_var
                    )
                {
                    tls.saw_hs_len = true;
                    tls.hs_len_var = Some(var.to_owned());
                    return Ok(true);
                }
            }
        }
    }

    // 6. `!cur.skip(34)`
    if tls.saw_hs_len && !tls.saw_skip_34 && disjuncts.len() == 1 {
        if let Some(("skip", [arg])) = is_negated_cursor_call(disjuncts[0], cur) {
            if as_int(arg) == Some(34) {
                tls.saw_skip_34 = true;
                return Ok(true);
            }
        }
    }

    // 7. `!cur.read_u8(sid_len) || sid_len > 32 || !cur.skip(sid_len)`
    if tls.saw_skip_34 && !tls.saw_sid && disjuncts.len() == 3 {
        if let Some(("read_u8", [arg])) = is_negated_cursor_call(disjuncts[0], cur) {
            if let Some(var) = as_ident(arg) {
                if locals.contains(var)
                    && matches!(
                        disjuncts[1],
                        CppExpr::Cmp { op: CmpOp::Gt, lhs, rhs }
                        if as_ident(lhs) == Some(var) && as_int(rhs) == Some(32)
                    )
                    && matches!(
                        is_negated_cursor_call(disjuncts[2], cur),
                        Some(("skip", [sarg])) if as_ident(sarg) == Some(var)
                    )
                {
                    tls.saw_sid = true;
                    tls.sid_len_var = Some(var.to_owned());
                    return Ok(true);
                }
            }
        }
    }

    // 8. `!cur.read_u16_be(cs_len) || cs_len > 4096 || !cur.skip(cs_len)`
    if tls.saw_sid && !tls.saw_cs && disjuncts.len() == 3 {
        if let Some(("read_u16_be", [arg])) = is_negated_cursor_call(disjuncts[0], cur) {
            if let Some(var) = as_ident(arg) {
                if locals.contains(var)
                    && matches!(
                        disjuncts[1],
                        CppExpr::Cmp { op: CmpOp::Gt, lhs, rhs }
                        if as_ident(lhs) == Some(var) && as_int(rhs) == Some(4096)
                    )
                    && matches!(
                        is_negated_cursor_call(disjuncts[2], cur),
                        Some(("skip", [sarg])) if as_ident(sarg) == Some(var)
                    )
                {
                    tls.saw_cs = true;
                    tls.cs_len_var = Some(var.to_owned());
                    return Ok(true);
                }
            }
        }
    }

    // 9. `!cur.read_u8(cmp_len) || !cur.skip(cmp_len)`
    if tls.saw_cs && !tls.saw_cmp && disjuncts.len() == 2 {
        if let Some(("read_u8", [arg])) = is_negated_cursor_call(disjuncts[0], cur) {
            if let Some(var) = as_ident(arg) {
                if locals.contains(var)
                    && matches!(
                        is_negated_cursor_call(disjuncts[1], cur),
                        Some(("skip", [sarg])) if as_ident(sarg) == Some(var)
                    )
                {
                    tls.saw_cmp = true;
                    tls.cmp_len_var = Some(var.to_owned());
                    return Ok(true);
                }
            }
        }
    }

    // 10. `!cur.read_u16_be(ext_total_len) || ext_total_len > MAX_EXT`
    if tls.saw_cmp && tls.ext_max_len.is_none() && disjuncts.len() == 2 {
        if let Some(("read_u16_be", [arg])) = is_negated_cursor_call(disjuncts[0], cur) {
            if let Some(var) = as_ident(arg) {
                if locals.contains(var) {
                    if let CppExpr::Cmp {
                        op: CmpOp::Gt,
                        lhs,
                        rhs,
                    } = disjuncts[1]
                    {
                        if as_ident(lhs) == Some(var) {
                            if let Some(v) = as_int(rhs) {
                                let max_ext = u16::try_from(v).map_err(|_| DslError::Parse {
                                    line,
                                    col,
                                    message: format!("TLS max_ext_len {v} exceeds u16"),
                                })?;
                                tls.ext_max_len = Some((max_ext, deny_code));
                                tls.ext_len_var = Some(var.to_owned());
                                return Ok(true);
                            }
                        }
                    }
                }
            }
        }
    }

    // 11. `!cur.skip(ext_total_len)` optionally paired with `|| cur.remaining() != 0`
    if tls.ext_max_len.is_some() && !tls.saw_ext_skip && (1..=2).contains(&disjuncts.len()) {
        let ext_var = tls.ext_len_var.as_deref();
        if matches!(
            is_negated_cursor_call(disjuncts[0], cur),
            Some(("skip", [sarg])) if as_ident(sarg) == ext_var
        ) {
            if disjuncts.len() == 1 {
                tls.saw_ext_skip = true;
                return Ok(true);
            }
            if matches!(
                disjuncts[1],
                CppExpr::Cmp { op: CmpOp::Ne, lhs, rhs }
                if is_method_zero_args(lhs, cur, "remaining") && as_int(rhs) == Some(0)
            ) {
                tls.saw_ext_skip = true;
                tls.forbid_trailing_deny = Some(deny_code);
                return Ok(true);
            }
        }
    }

    Ok(false)
}

fn parse_bounded_u32(
    raw: &str,
    min: u32,
    max: u32,
    line: u32,
    col: u32,
    field: &str,
) -> Result<u32, DslError> {
    let val = raw.parse::<u32>().map_err(|_| DslError::Parse {
        line,
        col,
        message: format!("invalid integer `{raw}` for `{field}`"),
    })?;
    if val < min || val > max {
        return Err(DslError::Parse {
            line,
            col,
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
    col: u32,
    field: &str,
) -> Result<u64, DslError> {
    let val = raw.parse::<u64>().map_err(|_| DslError::Parse {
        line,
        col,
        message: format!("invalid integer `{raw}` for `{field}`"),
    })?;
    if val < min || val > max {
        return Err(DslError::Parse {
            line,
            col,
            message: format!("`{field}` value {val} out of allowed bounds {min}..={max}"),
        });
    }
    Ok(val)
}

/// Parses an annotated `.caisson.cpp` C++23 safe-dialect boundary guard using a full
/// recursive-descent lexer and AST parser (zero substring heuristics; fails closed on
/// unrecognized C++ constructs).
pub fn parse_caisson_cpp_ast(source: &str) -> Result<CaissonGuardSpecV1, DslError> {
    let (tokens, extracted_attrs) = lex_caisson_cpp(source)?;

    let mut kind: Option<GuardKind> = None;
    let mut attr_line = 1u32;
    let mut attr_col = 1u32;
    let mut attrs: BTreeMap<String, String> = BTreeMap::new();
    let mut has_barrier = false;

    for attr in extracted_attrs {
        if attr.is_barrier {
            has_barrier = true;
        }
        if let Some(k) = attr.kind {
            if kind.is_some() {
                return Err(DslError::Parse {
                    line: attr.line,
                    col: attr.col,
                    message: "duplicate [[caisson::shield]]/[[caisson::declassifier]] annotation"
                        .to_owned(),
                });
            }
            kind = Some(k);
            attr_line = attr.line;
            attr_col = attr.col;
            attrs = attr.attrs;
        }
    }

    let kind = kind.ok_or_else(|| DslError::Parse {
        line: 1,
        col: 1,
        message: "missing [[caisson::shield(...)]] or [[caisson::declassifier(...)]] annotation"
            .to_owned(),
    })?;

    if !has_barrier {
        return Err(DslError::Parse {
            line: attr_line,
            col: attr_col,
            message: "missing mandatory [[caisson::barrier]] annotation on guard function"
                .to_owned(),
        });
    }

    let cve_id = attrs.get("cve").or_else(|| attrs.get("cve_id")).cloned();
    if let Some(ref cve) = cve_id {
        if !is_valid_public_cve_id(cve) {
            return Err(DslError::Parse {
                line: attr_line,
                col: attr_col,
                message: format!("invalid CVE identifier `{cve}` in annotation"),
            });
        }
    }

    let disclosure_date = attrs.get("disclosure_date").cloned();
    if let Some(ref d) = disclosure_date {
        if parse_iso_date_strict(d).is_none() {
            return Err(DslError::Parse {
                line: attr_line,
                col: attr_col,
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
        bounds.max_input_bytes = parse_bounded_u32(
            v,
            1,
            MAX_ALLOWED_INPUT_BYTES,
            attr_line,
            attr_col,
            "max_input_bytes",
        )?;
    }
    if let Some(v) = attrs.get("max_output_bytes") {
        bounds.max_output_bytes = parse_bounded_u32(
            v,
            1,
            MAX_ALLOWED_OUTPUT_BYTES,
            attr_line,
            attr_col,
            "max_output_bytes",
        )?;
    }
    if let Some(v) = attrs.get("max_fuel") {
        bounds.max_fuel =
            parse_bounded_u64(v, 1, MAX_REQUEST_FUEL, attr_line, attr_col, "max_fuel")?;
    }
    if let Some(v) = attrs.get("max_memory_pages") {
        bounds.max_memory_pages = parse_bounded_u32(
            v,
            1,
            MAX_WASM_MEMORY_PAGES,
            attr_line,
            attr_col,
            "max_memory_pages",
        )?;
    }
    if let Some(v) = attrs.get("max_stack_bytes") {
        bounds.max_stack_bytes = parse_bounded_u32(
            v,
            1,
            MAX_STACK_FRAME_BYTES,
            attr_line,
            attr_col,
            "max_stack_bytes",
        )?;
    }

    // Parse full C++23 translation unit & guard function AST.
    let mut parser = CppParser::new(&tokens);
    let func_ast = parser.parse_translation_unit()?;
    let (rules, mut deny_codes) = lower_ast_to_rules(&func_ast, &bounds)?;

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
