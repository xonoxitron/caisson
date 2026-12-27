//! Safe-dialect AST & lexical gate enforcing CAISSON's 8 LangSec safety rules
//! (`CAISSON-DSL-001`..=`CAISSON-DSL-008`) and emitting OASIS SARIF 2.1.0 diagnostics.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use caisson_protocol::{
    blake3_digest, SarifArtifactLocation, SarifLevel, SarifLocation, SarifLog, SarifMessage,
    SarifPhysicalLocation, SarifRegion, SarifReportingDescriptor, SarifResult,
};

use crate::DialectFinding;

/// Rule ID for forbidden raw pointer arithmetic or unsafe pointer/const/C-style casts.
pub const RULE_RAW_POINTER_OR_CAST: &str = "CAISSON-DSL-001";
/// Rule ID for forbidden dynamic heap or dynamic stack allocations.
pub const RULE_DYNAMIC_ALLOCATION: &str = "CAISSON-DSL-002";
/// Rule ID for forbidden `union` type punning or unchecked raw memory intrinsics.
pub const RULE_UNION_OR_RAW_MEM: &str = "CAISSON-DSL-003";
/// Rule ID for forbidden inline assembly, `setjmp`/`longjmp`, C++ exceptions, or `goto`.
pub const RULE_UNSTRUCTURED_OR_ASM: &str = "CAISSON-DSL-004";
/// Rule ID for forbidden unchecked function pointers or function-pointer integer casts.
pub const RULE_UNCHECKED_FNPTR: &str = "CAISSON-DSL-005";
/// Rule ID for forbidden path traversal, absolute paths, symlinks, or OS headers in directives.
pub const RULE_FORBIDDEN_PATH_OR_HEADER: &str = "CAISSON-DSL-006";
/// Rule ID for forbidden call-graph recursion or mutual-recursion cycles.
pub const RULE_RECURSION_CYCLE: &str = "CAISSON-DSL-007";
/// Rule ID for forbidden decoy magic literals, hardcoded `User-Agent`, or static IPv4s.
pub const RULE_DECOY_MAGIC_LITERAL: &str = "CAISSON-DSL-008";

/// Canonical catalog of all 8 CAISSON safe-dialect rules for SARIF 2.1.0 reporting.
pub const SAFE_DIALECT_RULE_CATALOG: &[(&str, &str)] = &[
    (
        RULE_RAW_POINTER_OR_CAST,
        "Raw pointer arithmetic, reinterpret_cast, const_cast, and C-style pointer casts are forbidden",
    ),
    (
        RULE_DYNAMIC_ALLOCATION,
        "Dynamic heap or stack allocation (malloc/calloc/realloc/free/new/delete/alloca/VLA) is forbidden",
    ),
    (
        RULE_UNION_OR_RAW_MEM,
        "Union type punning and unchecked raw memory intrinsics (memcpy/memmove/memset) are forbidden",
    ),
    (
        RULE_UNSTRUCTURED_OR_ASM,
        "Inline assembly, setjmp/longjmp, C++ exceptions (throw/try/catch), goto, and raw syscalls are forbidden",
    ),
    (
        RULE_UNCHECKED_FNPTR,
        "Unchecked function pointers (fnptr_unchecked or raw function-pointer declarators) are forbidden",
    ),
    (
        RULE_FORBIDDEN_PATH_OR_HEADER,
        "Path traversal (..), absolute paths, backslashes, symlinks, and OS headers (<linux/*>, <sys/*>, <asm/*>) are forbidden",
    ),
    (
        RULE_RECURSION_CYCLE,
        "Call-graph recursion and mutual-recursion cycles are forbidden in bounded LangSec transducers",
    ),
    (
        RULE_DECOY_MAGIC_LITERAL,
        "Decoy magic literals, hardcoded User-Agent checks, static IPv4 literals, and test-only bypass sentinels are forbidden",
    ),
];

/// Checks raw guard/declassifier source text against all 8 CAISSON safe-dialect rules
/// (`CAISSON-DSL-001`..=`CAISSON-DSL-008`) without short-circuiting.
#[must_use]
pub fn check_safe_dialect(source: &str) -> Vec<DialectFinding> {
    check_safe_dialect_with_base_dir(source, None)
}

/// Checks raw guard/declassifier source text against all 8 CAISSON safe-dialect rules,
/// additionally resolving relative `#include`/`#embed`/`__load` targets under `base_dir`
/// to reject symlinks.
#[must_use]
pub fn check_safe_dialect_with_base_dir(
    source: &str,
    base_dir: Option<&Path>,
) -> Vec<DialectFinding> {
    let mut findings = Vec::new();
    let mut in_block_comment = false;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let stripped = strip_comments_preserving_directives(raw_line, &mut in_block_comment);
        let trimmed = stripped.trim();

        if trimmed.is_empty() {
            continue;
        }

        // Rule 006: path traversal, absolute paths, backslashes, symlinks, OS headers.
        check_directive_paths(trimmed, line_no, base_dir, &mut findings);

        // Rule 008: decoy magic literals, hardcoded User-Agent, static IPv4s in string literals.
        check_decoy_literals(trimmed, line_no, &mut findings);

        // Strip string literal contents before scanning C/C++ code tokens for rules 001..005.
        let code = mask_string_literals(trimmed);

        // Rule 001: raw pointers, pointer arithmetic, reinterpret_cast, const_cast, C-style casts.
        check_raw_pointers_and_casts(&code, line_no, &mut findings);

        // Rule 002: heap allocation, alloca, dynamic STL containers, VLAs.
        check_dynamic_allocations(&code, line_no, &mut findings);

        // Rule 003: union type punning & raw memcpy/memmove/memset/strcpy.
        check_union_and_raw_mem(&code, line_no, &mut findings);

        // Rule 004: inline asm, setjmp/longjmp, exceptions, goto, raw syscall.
        check_asm_and_unstructured_flow(&code, line_no, &mut findings);

        // Rule 005: fnptr_unchecked and raw function-pointer declarators/casts.
        check_unchecked_fnptrs(&code, line_no, &mut findings);
    }

    // Rule 007: whole-file call-graph cycle / recursion detection.
    check_call_graph_cycles(source, &mut findings);

    // Deterministic ordering by (line, rule_id, message) with exact deduplication.
    findings.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then_with(|| a.rule_id.cmp(b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
    });
    findings.dedup();
    findings
}

/// Converts a slice of [`DialectFinding`] items into a canonical OASIS SARIF 2.1.0 [`SarifLog`].
#[must_use]
pub fn dialect_findings_to_sarif(findings: &[DialectFinding], artifact_uri: &str) -> SarifLog {
    let rules = SAFE_DIALECT_RULE_CATALOG
        .iter()
        .map(|&(id, desc)| SarifReportingDescriptor {
            id: id.to_owned(),
            short_description: SarifMessage {
                text: desc.to_owned(),
            },
        })
        .collect();

    let results = findings
        .iter()
        .map(|finding| {
            let mut partial_fingerprints = BTreeMap::new();
            let fp_input = format!(
                "{}:{}:{}:{}",
                finding.rule_id, artifact_uri, finding.line, finding.message
            );
            partial_fingerprints
                .insert("caisson/v1".to_owned(), blake3_digest(fp_input.as_bytes()));

            SarifResult {
                rule_id: finding.rule_id.to_owned(),
                level: SarifLevel::Error,
                message: SarifMessage {
                    text: finding.message.clone(),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: artifact_uri.to_owned(),
                        },
                        region: Some(SarifRegion {
                            start_line: finding.line.max(1),
                            start_column: Some(1),
                        }),
                    },
                }],
                partial_fingerprints,
            }
        })
        .collect();

    SarifLog::from_results(env!("CARGO_PKG_VERSION"), rules, results)
}

/// Runs [`check_safe_dialect`] on `source` and returns a structured OASIS SARIF 2.1.0 [`SarifLog`].
#[must_use]
pub fn check_safe_dialect_sarif(source: &str, artifact_uri: &str) -> SarifLog {
    let findings = check_safe_dialect(source);
    dialect_findings_to_sarif(&findings, artifact_uri)
}

/// Strips `/* ... */`, `// ...`, and `.csn` `# ...` comments while keeping `#include` and
/// `#embed` directives intact so Rule 006 can inspect them.
fn strip_comments_preserving_directives(line: &str, in_block_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        if *in_block_comment {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
            } else if let Some(ch) = line[i..].chars().next() {
                i += ch.len_utf8();
            } else {
                break;
            }
            continue;
        }

        let Some(ch) = line[i..].chars().next() else {
            break;
        };
        let b = bytes[i];
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += ch.len_utf8();
            continue;
        }

        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }

        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            break;
        }

        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            *in_block_comment = true;
            i += 2;
            continue;
        }

        if b == b'#' {
            let rest = &line[i..];
            let is_directive = rest.starts_with("#include")
                || rest.starts_with("#embed")
                || rest.starts_with("#define")
                || rest.starts_with("#pragma")
                || rest.starts_with("#if")
                || rest.starts_with("#endif");
            if !is_directive {
                break;
            }
        }

        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Replaces string literal contents with spaces so identifier/keyword scans do not false-positive
/// on harmless descriptions or metadata strings.
fn mask_string_literals(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_string = false;
    let mut escaped = false;

    for ch in line.chars() {
        if in_string {
            if escaped {
                escaped = false;
                out.push(' ');
            } else if ch == '\\' {
                escaped = true;
                out.push(' ');
            } else if ch == '"' {
                in_string = false;
                out.push('"');
            } else {
                out.push(' ');
            }
        } else if ch == '"' {
            in_string = true;
            out.push('"');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Returns `true` iff `needle` appears in `haystack` bounded on both sides by non-identifier chars.
fn contains_word(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    if nlen == 0 || nlen > bytes.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let right_idx = pos + nlen;
        let right_ok = right_idx >= bytes.len() || !is_ident_byte(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

/// Returns `true` iff `name` appears as a function call `<name>(` (with optional whitespace before `(`).
fn contains_call(haystack: &str, name: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = name.len();
    if nlen == 0 || nlen > bytes.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(name) {
        let pos = start + rel;
        let left_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        if left_ok {
            let mut j = pos + nlen;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' {
                return true;
            }
        }
        start = pos + 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn check_raw_pointers_and_casts(code: &str, line_no: u32, findings: &mut Vec<DialectFinding>) {
    if contains_word(code, "reinterpret_cast") {
        findings.push(DialectFinding {
            rule_id: RULE_RAW_POINTER_OR_CAST,
            line: line_no,
            message: "reinterpret_cast is forbidden in LangSec safe dialect".to_owned(),
        });
    }
    if contains_word(code, "const_cast") {
        findings.push(DialectFinding {
            rule_id: RULE_RAW_POINTER_OR_CAST,
            line: line_no,
            message: "const_cast is forbidden in LangSec safe dialect".to_owned(),
        });
    }

    // C-style pointer or integer-pointer casts like `(uint8_t*)`, `(void *)`, `(const char*)`, `(uintptr_t)`.
    if has_c_style_unsafe_cast(code) {
        findings.push(DialectFinding {
            rule_id: RULE_RAW_POINTER_OR_CAST,
            line: line_no,
            message: "C-style pointer or uintptr_t cast is forbidden in LangSec safe dialect"
                .to_owned(),
        });
    }

    // Raw pointer declarations outside `extern "C"` ABI boundary signatures and `caisson::Slice<...>`.
    let is_extern_c_sig = code.trim_start().starts_with("extern ")
        && (code.contains("caisson_inspect_frame")
            || code.contains("caisson_declassify_impl")
            || code.contains("caisson_transduce"));
    if !is_extern_c_sig && has_raw_pointer_decl(code) {
        findings.push(DialectFinding {
            rule_id: RULE_RAW_POINTER_OR_CAST,
            line: line_no,
            message: "raw pointer declaration is forbidden outside extern \"C\" ABI boundary"
                .to_owned(),
        });
    }

    // Raw pointer arithmetic patterns (`ptr +`, `ptr -`, `++ptr`, `--ptr`, `ptr++`, `ptr--`, `ptr[`, `*ptr`).
    if has_raw_pointer_arithmetic(code) {
        findings.push(DialectFinding {
            rule_id: RULE_RAW_POINTER_OR_CAST,
            line: line_no,
            message: "raw pointer arithmetic or unchecked dereference is forbidden".to_owned(),
        });
    }
}

fn has_c_style_unsafe_cast(code: &str) -> bool {
    let patterns = [
        "(void*)",
        "(void *)",
        "(char*)",
        "(char *)",
        "(const char*)",
        "(const char *)",
        "(uint8_t*)",
        "(uint8_t *)",
        "(const uint8_t*)",
        "(const uint8_t *)",
        "(unsigned char*)",
        "(unsigned char *)",
        "(int*)",
        "(int *)",
        "(uint32_t*)",
        "(uint64_t*)",
        "(uintptr_t)",
        "(intptr_t)",
    ];
    patterns.iter().any(|p| code.contains(p))
}

fn has_raw_pointer_decl(code: &str) -> bool {
    // Exclude `caisson::Slice<const uint8_t>` (no `*` there anyway).
    let type_prefixes = [
        "void*",
        "void *",
        "char*",
        "char *",
        "uint8_t*",
        "uint8_t *",
        "int8_t*",
        "uint16_t*",
        "uint32_t*",
        "uint64_t*",
        "int*",
        "int *",
        "unsigned char*",
        "size_t*",
    ];
    for pat in type_prefixes {
        if let Some(idx) = code.find(pat) {
            let left_ok = idx == 0 || !is_ident_byte(code.as_bytes()[idx - 1]);
            // Avoid matching inside `static_cast<...>` or `reinterpret_cast<...>` (handled separately).
            let inside_angle = code[..idx].ends_with('<') || code[..idx].ends_with("const ");
            let in_reinterpret = code.contains("reinterpret_cast") && inside_angle;
            if left_ok && !in_reinterpret {
                return true;
            }
        }
    }
    false
}

fn has_raw_pointer_arithmetic(code: &str) -> bool {
    let ptr_names = ["ptr", "in_ptr", "out_ptr", "raw_ptr", "buf_ptr"];
    for name in ptr_names {
        if !contains_word(code, name) {
            continue;
        }
        // Check `ptr +`, `ptr -`, `ptr[`, `++ptr`, `--ptr`, `ptr++`, `ptr--`, `*ptr`.
        if code.contains(&format!("{name} +"))
            || code.contains(&format!("{name}+"))
            || code.contains(&format!("{name} -"))
            || code.contains(&format!("{name}-"))
            || code.contains(&format!("{name}["))
            || code.contains(&format!("++{name}"))
            || code.contains(&format!("--{name}"))
            || code.contains(&format!("*{name}"))
            || code.contains(&format!("*({name}"))
        {
            return true;
        }
    }
    false
}

fn check_dynamic_allocations(code: &str, line_no: u32, findings: &mut Vec<DialectFinding>) {
    let call_bans: &[(&str, &str)] = &[
        ("malloc", "dynamic heap allocation (malloc) is forbidden"),
        ("calloc", "dynamic heap allocation (calloc) is forbidden"),
        ("realloc", "dynamic heap allocation (realloc) is forbidden"),
        ("free", "dynamic heap deallocation (free) is forbidden"),
        (
            "aligned_alloc",
            "dynamic heap allocation (aligned_alloc) is forbidden",
        ),
        (
            "posix_memalign",
            "dynamic heap allocation (posix_memalign) is forbidden",
        ),
        ("alloca", "dynamic stack allocation (alloca) is forbidden"),
        (
            "__builtin_alloca",
            "dynamic stack allocation (__builtin_alloca) is forbidden",
        ),
    ];
    for &(func, msg) in call_bans {
        if contains_call(code, func) {
            findings.push(DialectFinding {
                rule_id: RULE_DYNAMIC_ALLOCATION,
                line: line_no,
                message: msg.to_owned(),
            });
        }
    }

    if contains_word(code, "new")
        && (code.contains("new ") || code.contains("new[") || code.contains("new("))
    {
        findings.push(DialectFinding {
            rule_id: RULE_DYNAMIC_ALLOCATION,
            line: line_no,
            message: "C++ dynamic heap operator `new` is forbidden".to_owned(),
        });
    }
    if contains_word(code, "delete")
        && (code.contains("delete ") || code.contains("delete[") || code.contains("delete("))
    {
        findings.push(DialectFinding {
            rule_id: RULE_DYNAMIC_ALLOCATION,
            line: line_no,
            message: "C++ dynamic heap operator `delete` is forbidden".to_owned(),
        });
    }

    for container in [
        "std::vector",
        "std::string",
        "std::make_unique",
        "std::make_shared",
        "std::unique_ptr",
        "std::shared_ptr",
    ] {
        if code.contains(container) {
            findings.push(DialectFinding {
                rule_id: RULE_DYNAMIC_ALLOCATION,
                line: line_no,
                message: format!("heap-allocating container `{container}` is forbidden"),
            });
        }
    }

    // C99 Variable-Length Array (VLA) detection: `<prim_type> <ident>[<non_const_ident>];`
    if has_vla_declaration(code) {
        findings.push(DialectFinding {
            rule_id: RULE_DYNAMIC_ALLOCATION,
            line: line_no,
            message: "variable-length stack array (VLA) is forbidden".to_owned(),
        });
    }
}

fn has_vla_declaration(code: &str) -> bool {
    let trimmed = code.trim();
    let prim_types = [
        "uint8_t ",
        "int8_t ",
        "uint16_t ",
        "uint32_t ",
        "uint64_t ",
        "char ",
        "int ",
        "unsigned char ",
    ];
    let matched_prefix = prim_types
        .iter()
        .find_map(|p| trimmed.strip_prefix(p).map(str::trim_start));
    let Some(rest) = matched_prefix else {
        return false;
    };
    let Some(open) = rest.find('[') else {
        return false;
    };
    let ident = rest[..open].trim();
    if ident.is_empty() || !ident.bytes().all(is_ident_byte) {
        return false;
    }
    let after_open = &rest[open + 1..];
    let Some(close) = after_open.find(']') else {
        return false;
    };
    let dim = after_open[..close].trim();
    if dim.is_empty() {
        return false;
    }
    // Numeric literals (decimal/hex) and `kConstant` / `ALL_CAPS` constexpr sizes are constant arrays.
    if dim.bytes().all(|b| b.is_ascii_digit())
        || dim.starts_with("0x")
        || dim.starts_with("0X")
        || dim.starts_with('k') && dim.as_bytes().get(1).is_some_and(u8::is_ascii_uppercase)
        || dim
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return false;
    }
    // Lowercase identifier or expression like `len` or `n + 1` is a VLA!
    dim.bytes().any(|b| b.is_ascii_lowercase())
}

fn check_union_and_raw_mem(code: &str, line_no: u32, findings: &mut Vec<DialectFinding>) {
    if contains_word(code, "union") {
        findings.push(DialectFinding {
            rule_id: RULE_UNION_OR_RAW_MEM,
            line: line_no,
            message: "union type punning is forbidden in LangSec safe dialect".to_owned(),
        });
    }
    for func in [
        "memcpy", "memmove", "memset", "memcmp", "strcpy", "strncpy", "sprintf", "vsprintf",
    ] {
        if contains_call(code, func) {
            findings.push(DialectFinding {
                rule_id: RULE_UNION_OR_RAW_MEM,
                line: line_no,
                message: format!(
                    "unchecked raw memory intrinsic `{func}` is forbidden outside caisson::Slice"
                ),
            });
        }
    }
}

fn check_asm_and_unstructured_flow(code: &str, line_no: u32, findings: &mut Vec<DialectFinding>) {
    if contains_word(code, "__asm")
        || contains_word(code, "__asm__")
        || contains_call(code, "asm")
        || (contains_word(code, "asm") && (code.contains("asm volatile") || code.contains("asm {")))
    {
        findings.push(DialectFinding {
            rule_id: RULE_UNSTRUCTURED_OR_ASM,
            line: line_no,
            message: "inline assembly (asm/__asm) is forbidden".to_owned(),
        });
    }
    for func in ["setjmp", "longjmp", "sigsetjmp", "siglongjmp", "_setjmp"] {
        if contains_call(code, func) {
            findings.push(DialectFinding {
                rule_id: RULE_UNSTRUCTURED_OR_ASM,
                line: line_no,
                message: format!("non-local jump `{func}` is forbidden"),
            });
        }
    }
    if contains_call(code, "syscall") {
        findings.push(DialectFinding {
            rule_id: RULE_UNSTRUCTURED_OR_ASM,
            line: line_no,
            message: "direct syscall invocation is forbidden".to_owned(),
        });
    }
    if contains_word(code, "throw") {
        findings.push(DialectFinding {
            rule_id: RULE_UNSTRUCTURED_OR_ASM,
            line: line_no,
            message: "C++ exception `throw` is forbidden (no Wasm EH allowed)".to_owned(),
        });
    }
    if (contains_word(code, "try") && code.contains('{'))
        || (contains_word(code, "catch") && code.contains('('))
    {
        findings.push(DialectFinding {
            rule_id: RULE_UNSTRUCTURED_OR_ASM,
            line: line_no,
            message: "C++ exception handling (`try`/`catch`) is forbidden".to_owned(),
        });
    }
    if contains_word(code, "goto") {
        findings.push(DialectFinding {
            rule_id: RULE_UNSTRUCTURED_OR_ASM,
            line: line_no,
            message: "unstructured `goto` control flow is forbidden".to_owned(),
        });
    }
}

fn check_unchecked_fnptrs(code: &str, line_no: u32, findings: &mut Vec<DialectFinding>) {
    if contains_word(code, "fnptr_unchecked") {
        findings.push(DialectFinding {
            rule_id: RULE_UNCHECKED_FNPTR,
            line: line_no,
            message: "unchecked function pointer `fnptr_unchecked` is forbidden".to_owned(),
        });
    }
    // Raw C/C++ function-pointer declarator/cast syntax: `(*name)(` or `(*)(`.
    if has_raw_fnptr_syntax(code) {
        findings.push(DialectFinding {
            rule_id: RULE_UNCHECKED_FNPTR,
            line: line_no,
            message: "raw function-pointer declarator or cast `(*)(...)` is forbidden".to_owned(),
        });
    }
}

fn has_raw_fnptr_syntax(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'(' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'*' {
                j += 1;
                while j < bytes.len() && (bytes[j].is_ascii_whitespace() || is_ident_byte(bytes[j]))
                {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b')' {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'(' {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn check_directive_paths(
    trimmed: &str,
    line_no: u32,
    base_dir: Option<&Path>,
    findings: &mut Vec<DialectFinding>,
) {
    let has_directive = trimmed.starts_with("#include")
        || trimmed.starts_with("#embed")
        || contains_word(trimmed, "__load")
        || contains_word(trimmed, "__import");
    if !has_directive {
        return;
    }

    let paths = extract_directive_paths(trimmed);
    if paths.is_empty() {
        findings.push(DialectFinding {
            rule_id: RULE_FORBIDDEN_PATH_OR_HEADER,
            line: line_no,
            message: "malformed or unquoted path in #include/#embed/__load directive".to_owned(),
        });
        return;
    }

    for path in paths {
        if let Some(reason) = validate_directive_path(&path, base_dir) {
            findings.push(DialectFinding {
                rule_id: RULE_FORBIDDEN_PATH_OR_HEADER,
                line: line_no,
                message: format!("forbidden path `{path}` in directive: {reason}"),
            });
        }
    }
}

fn extract_directive_paths(line: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'<' {
            let close = if bytes[i] == b'"' { b'"' } else { b'>' };
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != close {
                end += 1;
            }
            if end < bytes.len() && end > start {
                paths.push(line[start..end].to_owned());
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    paths
}

fn validate_directive_path(path: &str, base_dir: Option<&Path>) -> Option<&'static str> {
    if path.is_empty() || path.contains('\0') {
        return Some("empty or NUL-containing path");
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Some("absolute path is forbidden");
    }
    // Reject Windows drive paths like `C:\...` or `C:/...`.
    if path.len() >= 2 && path.as_bytes()[0].is_ascii_alphabetic() && path.as_bytes()[1] == b':' {
        return Some("drive-qualified absolute path is forbidden");
    }
    if path.contains('\\') {
        return Some("backslash path separator is forbidden");
    }
    if path.contains("..") {
        return Some("parent-directory traversal (`..`) is forbidden");
    }

    let lower = path.to_ascii_lowercase();
    let forbidden_prefixes = ["linux/", "sys/", "asm/", "arpa/", "netinet/", "bits/"];
    if forbidden_prefixes.iter().any(|p| lower.starts_with(p)) {
        return Some("OS kernel/system header (<linux/*>, <sys/*>, <asm/*>) is forbidden");
    }
    let forbidden_headers = [
        "unistd.h",
        "fcntl.h",
        "dlfcn.h",
        "pthread.h",
        "stdlib.h",
        "stdio.h",
        "cstdlib",
        "cstdio",
        "fstream",
        "iostream",
        "thread",
        "filesystem",
    ];
    if forbidden_headers.iter().any(|h| lower == *h) {
        return Some("ambient-capability or heap/I/O system header is forbidden");
    }

    if let Some(dir) = base_dir {
        let joined = dir.join(path);
        if let Ok(meta) = std::fs::symlink_metadata(&joined) {
            if meta.file_type().is_symlink() {
                return Some("symlink target in #include/#embed/__load is forbidden");
            }
        }
    }

    None
}

fn check_decoy_literals(trimmed: &str, line_no: u32, findings: &mut Vec<DialectFinding>) {
    // Skip benign specification metadata lines that legitimately contain descriptive text or versions.
    let is_metadata_field = [
        "spec_id",
        "version",
        "kind",
        "cve_id",
        "disclosure_date",
        "target_purl",
        "target_symbols",
        "target_elf_build_ids",
        "predicate_summary",
        "guard ",
        "declassifier ",
        "output_schema ",
    ]
    .iter()
    .any(|prefix| trimmed.starts_with(prefix));

    if is_metadata_field {
        return;
    }

    for literal in extract_quoted_strings(trimmed) {
        let lower = literal.to_ascii_lowercase();
        if lower.contains("user-agent:") || lower.contains("user-agent ") {
            findings.push(DialectFinding {
                rule_id: RULE_DECOY_MAGIC_LITERAL,
                line: line_no,
                message: format!(
                    "hardcoded User-Agent decoy match `{literal}` is forbidden (enforce structural invariants)"
                ),
            });
            continue;
        }
        if lower.contains("decoy")
            || lower.contains("evilscanner")
            || lower.contains("magic_bypass")
            || lower.contains("test_only_backdoor")
            || lower.contains("x-test-bypass")
        {
            findings.push(DialectFinding {
                rule_id: RULE_DECOY_MAGIC_LITERAL,
                line: line_no,
                message: format!("decoy/test-only magic literal `{literal}` is forbidden"),
            });
            continue;
        }
        if contains_ipv4_literal(&literal) {
            findings.push(DialectFinding {
                rule_id: RULE_DECOY_MAGIC_LITERAL,
                line: line_no,
                message: format!(
                    "hardcoded static IPv4 literal in `{literal}` is forbidden (enforce structural invariants)"
                ),
            });
        }
    }
}

fn extract_quoted_strings(line: &str) -> Vec<String> {
    let mut result = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(ch) = line[i..].chars().next() else {
            break;
        };
        if bytes[i] == b'"' {
            i += 1;
            let mut cur = String::new();
            let mut escaped = false;
            while i < bytes.len() {
                let Some(inner_ch) = line[i..].chars().next() else {
                    break;
                };
                if escaped {
                    cur.push(inner_ch);
                    escaped = false;
                } else if inner_ch == '\\' {
                    escaped = true;
                } else if inner_ch == '"' {
                    break;
                } else {
                    cur.push(inner_ch);
                }
                i += inner_ch.len_utf8();
            }
            if i < bytes.len() && bytes[i] == b'"' {
                result.push(cur);
                i += 1;
            }
        } else {
            i += ch.len_utf8();
        }
    }
    result
}

/// Returns `true` iff `s` contains a 4-octet IPv4 literal `a.b.c.d` where each octet is `0..=255`.
fn contains_ipv4_literal(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut pos = i;
            let mut octets = 0usize;
            let mut valid = true;
            while octets < 4 {
                let num_start = pos;
                while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                let seg = &s[num_start..pos];
                if seg.is_empty() || seg.len() > 3 || seg.parse::<u8>().is_err() {
                    valid = false;
                    break;
                }
                octets += 1;
                if octets < 4 {
                    if pos < bytes.len() && bytes[pos] == b'.' {
                        pos += 1;
                    } else {
                        valid = false;
                        break;
                    }
                }
            }
            if valid
                && octets == 4
                && (pos >= bytes.len()
                    || (!bytes[pos].is_ascii_alphanumeric() && bytes[pos] != b'.'))
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Extracts C/C++ function definitions and runs Kahn's topological sort on the direct call graph
/// to detect self-recursion and mutual-recursion cycles (`CAISSON-DSL-007`).
fn check_call_graph_cycles(source: &str, findings: &mut Vec<DialectFinding>) {
    let mut in_block_comment = false;
    let mut func_lines: BTreeMap<String, u32> = BTreeMap::new();
    let mut call_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    let mut current_fn: Option<String> = None;
    let mut brace_depth: i32 = 0;
    let mut fn_entry_depth: i32 = 0;

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let stripped = strip_comments_preserving_directives(raw_line, &mut in_block_comment);
        let code = mask_string_literals(&stripped);

        if current_fn.is_none() {
            if let Some(fn_name) = parse_function_def_header(&code) {
                func_lines.entry(fn_name.clone()).or_insert(line_no);
                call_edges.entry(fn_name.clone()).or_default();
                if code.contains('{') {
                    fn_entry_depth = brace_depth;
                    current_fn = Some(fn_name);
                }
            }
        }

        if let Some(ref active_fn) = current_fn {
            for callee in extract_call_targets(&code) {
                // Skip function's own signature line before entering body unless body is on same line.
                let is_header_line = func_lines.get(active_fn).copied() == Some(line_no);
                if is_header_line && callee == *active_fn {
                    // Check if callee appears AFTER `{` on the same line (inline recursive one-liner!).
                    if let Some(brace_pos) = code.find('{') {
                        if !extract_call_targets(&code[brace_pos + 1..]).contains(&callee) {
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
                call_edges
                    .entry(active_fn.clone())
                    .or_default()
                    .insert(callee);
            }
        }

        for ch in code.chars() {
            if ch == '{' {
                brace_depth += 1;
            } else if ch == '}' {
                brace_depth = (brace_depth - 1).max(0);
                if current_fn.is_some() && brace_depth <= fn_entry_depth {
                    current_fn = None;
                }
            }
        }
    }

    if func_lines.is_empty() {
        return;
    }

    // Restrict edges to defined functions in the translation unit.
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for name in func_lines.keys() {
        in_degree.insert(name.clone(), 0);
        adj.insert(name.clone(), Vec::new());
    }

    for (caller, callees) in &call_edges {
        for callee in callees {
            if func_lines.contains_key(callee) {
                if let Some(list) = adj.get_mut(caller) {
                    list.push(callee.clone());
                }
                if let Some(deg) = in_degree.get_mut(callee) {
                    *deg += 1;
                }
            }
        }
    }

    // Kahn's topological sort: any node remaining with in_degree > 0 is on or reachable from a cycle.
    let mut queue: VecDeque<String> = in_degree
        .iter()
        .filter_map(|(k, &deg)| if deg == 0 { Some(k.clone()) } else { None })
        .collect();
    let mut visited = 0usize;

    while let Some(node) = queue.pop_front() {
        visited += 1;
        if let Some(neighbors) = adj.get(&node) {
            for next in neighbors {
                if let Some(deg) = in_degree.get_mut(next) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
    }

    if visited < func_lines.len() {
        for (name, &deg) in &in_degree {
            if deg > 0 {
                let line = func_lines.get(name).copied().unwrap_or(1);
                findings.push(DialectFinding {
                    rule_id: RULE_RECURSION_CYCLE,
                    line,
                    message: format!(
                        "call-graph cycle / recursion detected involving function `{name}`"
                    ),
                });
            }
        }
    }
}

/// Best-effort C/C++ function definition header recognizer (`<ret> <name>(<params>) ... {`).
fn parse_function_def_header(code: &str) -> Option<String> {
    let trimmed = code.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("if")
        || trimmed.starts_with("for")
        || trimmed.starts_with("while")
        || trimmed.starts_with("switch")
        || trimmed.starts_with("return")
        || trimmed.starts_with("namespace")
        || trimmed.starts_with("struct")
        || trimmed.starts_with("class")
        || trimmed.starts_with("guard ")
        || trimmed.starts_with("declassifier ")
        || trimmed.starts_with("bounds")
        || trimmed.starts_with("rules")
        || trimmed.starts_with("output_schema")
    {
        return None;
    }
    let open_paren = trimmed.find('(')?;
    let close_paren = trimmed.rfind(')')?;
    if close_paren <= open_paren || !trimmed[close_paren..].contains('{') {
        return None;
    }
    let before_paren = trimmed[..open_paren].trim_end();
    let name_start = before_paren
        .char_indices()
        .rev()
        .find(|&(_, c)| !c.is_ascii_alphanumeric() && c != '_')
        .map_or(0, |(i, c)| i + c.len_utf8());
    let name = &before_paren[name_start..];
    if name.is_empty() || !name.as_bytes()[0].is_ascii_alphabetic() && name.as_bytes()[0] != b'_' {
        return None;
    }
    // Must have a return type token preceding `name` (excludes calls or control keywords).
    let prefix = before_paren[..name_start].trim();
    if prefix.is_empty() {
        return None;
    }
    let control_keywords = ["if", "for", "while", "switch", "catch", "return", "sizeof"];
    if control_keywords.contains(&name) {
        return None;
    }
    Some(name.to_owned())
}

fn extract_call_targets(code: &str) -> Vec<String> {
    let bytes = code.as_bytes();
    let mut targets = Vec::new();
    let mut i = 0usize;
    let ignored = [
        "if",
        "for",
        "while",
        "switch",
        "return",
        "sizeof",
        "static_cast",
        "catch",
    ];
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let ident = &code[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' && !ignored.contains(&ident) {
                targets.push(ident.to_owned());
            }
        } else {
            i += 1;
        }
    }
    targets
}
