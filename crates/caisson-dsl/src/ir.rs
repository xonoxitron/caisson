//! Linear-time $O(n)$ regex validator/automaton compiler and deterministic LangSec
//! transducer intermediate representation (`TransducerIr`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use caisson_protocol::{
    CaissonGuardSpecV1, DeclassifierFieldSpec, DeclassifierSchemaSpec, GuardKind, WireRuleSpec,
};

use crate::DslError;

/// Hard maximum permitted regex pattern length in bytes (`512`).
pub const MAX_REGEX_PATTERN_LEN: usize = 512;

/// Hard maximum DFA states produced by subset construction (`255`, fitting in `u8`).
pub const MAX_DFA_STATES: usize = 255;

/// Compiled finite-state deterministic automaton over byte equivalence classes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledDfa {
    /// Original validated regex pattern.
    pub pattern: String,
    /// Mapping from input byte `0..256` to equivalence class `0..num_classes`.
    pub byte_classes: [u8; 256],
    /// Number of distinct byte equivalence classes (`1..=64`).
    pub num_classes: u8,
    /// Number of DFA states (`1..=255`). State `0` is the start state.
    pub num_states: u8,
    /// Flat row-major transition table (`num_states * num_classes` bytes).
    pub transitions: Vec<u8>,
    /// Accepting state flags (`num_states` entries; `1` = accept, `0` = non-accept).
    pub accepting: Vec<u8>,
    /// Whether the pattern is anchored to the start of the buffer (`^`).
    pub anchored_start: bool,
    /// Whether the pattern is anchored to the end of the buffer (`$`).
    pub anchored_end: bool,
}

impl CompiledDfa {
    /// Executes the compiled DFA in strict $O(n)$ linear time over `input`.
    #[must_use]
    pub fn is_match(&self, input: &[u8]) -> bool {
        let mut state = 0usize;
        let stride = usize::from(self.num_classes);

        if !self.anchored_end && self.accepting.first().copied() == Some(1) {
            return true;
        }

        for &b in input {
            let cls = usize::from(self.byte_classes[usize::from(b)]);
            let idx = state * stride + cls;
            state = usize::from(self.transitions.get(idx).copied().unwrap_or(0));
            if !self.anchored_end && self.accepting.get(state).copied() == Some(1) {
                return true;
            }
        }

        self.accepting.get(state).copied() == Some(1)
    }
}

/// Compiled linear-time matcher representation lowered into C++23 and Wasm MVP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledPattern {
    /// Specialized CRLF obs-fold pattern (`\r\n[ \t]+`).
    CrlfObsFold {
        /// Original validated regex pattern.
        pattern: String,
    },
    /// Pure alternation of exact literal byte strings (optional ASCII case folding).
    LiteralAlternation {
        /// Original validated regex pattern.
        pattern: String,
        /// Non-empty literal byte sequences.
        literals: Vec<Vec<u8>>,
        /// True iff ASCII letters match case-insensitively (`(?i)`).
        case_insensitive: bool,
        /// Shortest literal length in bytes.
        min_len: usize,
    },
    /// General $O(n)$ byte-equivalence-class DFA.
    Dfa(Box<CompiledDfa>),
}

impl CompiledPattern {
    /// Returns the original regex pattern string.
    #[must_use]
    pub fn pattern(&self) -> &str {
        match self {
            Self::CrlfObsFold { pattern } | Self::LiteralAlternation { pattern, .. } => pattern,
            Self::Dfa(dfa) => &dfa.pattern,
        }
    }

    /// Evaluates this compiled pattern against `input` in strict linear time.
    #[must_use]
    pub fn is_match(&self, input: &[u8]) -> bool {
        match self {
            Self::CrlfObsFold { .. } => {
                if input.len() < 3 {
                    return false;
                }
                for w in input.windows(3) {
                    if w[0] == b'\r' && w[1] == b'\n' && (w[2] == b' ' || w[2] == b'\t') {
                        return true;
                    }
                }
                false
            }
            Self::LiteralAlternation {
                literals,
                case_insensitive,
                ..
            } => {
                for lit in literals {
                    if lit.len() > input.len() {
                        continue;
                    }
                    if input.windows(lit.len()).any(|win| {
                        if *case_insensitive {
                            win.iter()
                                .zip(lit.iter())
                                .all(|(a, b)| a.eq_ignore_ascii_case(b))
                        } else {
                            win == lit.as_slice()
                        }
                    }) {
                        return true;
                    }
                }
                false
            }
            Self::Dfa(dfa) => dfa.is_match(input),
        }
    }
}

/// Validated, compiled LangSec wire rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledRule {
    /// Reject inputs longer than `max_len`.
    MaxLength {
        /// Maximum permitted input byte length.
        max_len: u32,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Require exact bytes at `offset`.
    RequirePrefix {
        /// Starting byte offset.
        offset: u32,
        /// Expected byte sequence.
        bytes: Vec<u8>,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Bound big-endian `u16` at `offset` to `min..=max`.
    U16Range {
        /// Field name.
        field: String,
        /// Starting byte offset.
        offset: u32,
        /// Minimum inclusive value.
        min: u16,
        /// Maximum inclusive value.
        max: u16,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Reject inputs matching `matcher`.
    DenyPattern {
        /// Rule name.
        name: String,
        /// Compiled linear-time matcher.
        matcher: CompiledPattern,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Require inputs to match `matcher`.
    RequirePattern {
        /// Rule name.
        name: String,
        /// Compiled linear-time matcher.
        matcher: CompiledPattern,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Reject trailing bytes after parsed protocol frame.
    ForbidTrailingBytes {
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Reject HTTP/1.1 CL.TE / TE.CL / duplicate CL / bare CR/LF / obs-fold framing ambiguity.
    RejectHttpSmuggling {
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Validate TLS ClientHello framing and extension length `<= max_ext_len`.
    TlsClientHelloMaxExtLen {
        /// Maximum permitted TLS extensions byte length.
        max_ext_len: u16,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Validate RFC 8259 JSON / JSON-RPC 2.0 / MCP structural framing.
    JsonFrame {
        /// Maximum JSON nesting depth (`1..=16`).
        max_depth: u8,
        /// Whether duplicate object keys are strictly rejected.
        reject_duplicate_keys: bool,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Validate MQTT v3.1.1 / v5.0 fixed header & 1..=4 byte varint Remaining Length framing.
    MqttPacketFrame {
        /// Maximum permitted remaining length in bytes.
        max_remaining_len: u32,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Validate RFC 1035 DNS wire packet framing.
    DnsPacketFrame {
        /// Maximum permitted question count (`1..=64`).
        max_questions: u16,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Validate Modbus TCP MBAP 7-byte header and bounded PDU length.
    ModbusTcpFrame {
        /// Maximum permitted PDU length in bytes (`1..=253`).
        max_pdu_len: u16,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Validate generic big-endian length-prefixed binary framing.
    LengthPrefixedFrame {
        /// Byte offset of big-endian payload length field.
        offset: u32,
        /// Field width in bytes (`1`, `2`, or `4`).
        width: u8,
        /// Fixed header size in bytes preceding variable payload.
        header_bytes: u32,
        /// Maximum permitted payload length in bytes.
        max_payload_len: u32,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
    /// Synthesized exact fixed-length enforcement when `ForbidTrailingBytes` is paired with
    /// fixed-offset binary rules (`RequirePrefix` / `U16Range`) and no variable-length framer.
    ExactFixedLength {
        /// Exact required total frame length in bytes.
        expected_len: u32,
        /// HTTP/RPC deny status code.
        deny_code: u16,
    },
}

/// Compiled finite domain for a single `CAPLOCK` C7 declassifier JSON output field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledFieldDomain {
    /// Finite enum string domain.
    Enum(Vec<String>),
    /// Bounded unsigned 64-bit integer range.
    U64Range {
        /// Minimum inclusive value.
        min: u64,
        /// Maximum inclusive value.
        max: u64,
    },
    /// JSON boolean (`true` / `false`).
    Bool,
    /// Safe ASCII identifier string (`[A-Za-z0-9_./-]`, `1..=max_len`).
    AsciiId {
        /// Maximum permitted byte length.
        max_len: u32,
    },
}

/// Compiled `CAPLOCK` C7 declassifier output field in strict RFC 8785 JCS key order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledDeclassifierField {
    /// Canonical JSON object property key.
    pub name: String,
    /// Finite value domain.
    pub domain: CompiledFieldDomain,
}

/// Compiled finite RFC 8785 JCS transducer schema for `CAPLOCK` C7 declassifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledDeclassifierSchema {
    /// Schema name.
    pub schema_name: String,
    /// Maximum JSON nesting depth (`1..=16`).
    pub max_depth: u8,
    /// Always `true`: duplicate JSON keys are strictly rejected.
    pub reject_duplicate_keys: bool,
    /// Fields sorted in strict RFC 8785 lexicographical order.
    pub fields: Vec<CompiledDeclassifierField>,
}

/// Memory layout parameters computed deterministically for Wasm MVP codegen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WasmMemoryLayout {
    /// Initial linear memory pages (`1` or `2`).
    pub initial_pages: u32,
    /// Maximum linear memory pages (`<= 16`).
    pub max_pages: u32,
    /// Exclusive upper byte address reserved for caller I/O buffers (`0..io_limit`).
    pub io_limit: u32,
    /// Base byte address where read-only `.data` tables begin (`>= io_limit`).
    pub data_base: u32,
    /// Base byte address where transient runtime scratch memory begins (`> data_base`).
    pub scratch_base: u32,
}

/// Deterministic, validated intermediate representation consumed by C++23 and dual Wasm emitters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransducerIr {
    /// Canonical normalized specification.
    pub spec: CaissonGuardSpecV1,
    /// Canonical `"blake3:<64-hex>"` digest of `spec`.
    pub spec_digest: String,
    /// Validated & compiled wire rules.
    pub rules: Vec<CompiledRule>,
    /// Compiled finite output schema (always `Some` for `CaplockC7Declassifier`).
    pub declassifier_schema: Option<CompiledDeclassifierSchema>,
    /// Linear memory partitioning ensuring zero overlap between caller I/O and `.data`/scratch.
    pub memory_layout: WasmMemoryLayout,
}

/// Validates that `pattern` is a well-formed, linear-time $O(n)$ regular expression
/// (rejecting backreferences, lookarounds, possessive quantifiers, nested unbounded quantifiers,
/// and invalid syntax via [`regex::Regex::new`]).
pub fn validate_linear_regex(pattern: &str) -> Result<(), DslError> {
    if pattern.is_empty() {
        return Err(DslError::InvalidRegex {
            pattern: pattern.to_owned(),
            reason: "empty regex pattern is forbidden".to_owned(),
        });
    }
    if pattern.len() > MAX_REGEX_PATTERN_LEN {
        return Err(DslError::InvalidRegex {
            pattern: pattern.to_owned(),
            reason: format!("pattern length exceeds {MAX_REGEX_PATTERN_LEN} bytes"),
        });
    }

    let bytes = pattern.as_bytes();
    let mut i = 0usize;
    let mut in_char_class = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if !in_char_class && (next.is_ascii_digit() && next != b'0' || next == b'k') {
                    return Err(DslError::InvalidRegex {
                        pattern: pattern.to_owned(),
                        reason: "backreferences are forbidden (NP-complete matching)".to_owned(),
                    });
                }
                i += 2;
                continue;
            }
        } else if b == b'[' && !in_char_class {
            in_char_class = true;
        } else if b == b']' && in_char_class {
            in_char_class = false;
        } else if !in_char_class && b == b'(' && i + 1 < bytes.len() && bytes[i + 1] == b'?' {
            if i + 2 < bytes.len() {
                match bytes[i + 2] {
                    b'=' | b'!' | b'<' => {
                        return Err(DslError::InvalidRegex {
                            pattern: pattern.to_owned(),
                            reason: "lookahead/lookbehind assertions are forbidden".to_owned(),
                        });
                    }
                    b'>' => {
                        return Err(DslError::InvalidRegex {
                            pattern: pattern.to_owned(),
                            reason: "atomic groups are forbidden".to_owned(),
                        });
                    }
                    _ => {}
                }
            }
        } else if !in_char_class
            && matches!(b, b'*' | b'+' | b'?' | b'}')
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'+'
        {
            return Err(DslError::InvalidRegex {
                pattern: pattern.to_owned(),
                reason: "possessive quantifiers are forbidden".to_owned(),
            });
        }
        i += 1;
    }

    // Reject obvious nested unbounded quantifiers `( ... + )+`, `( ... * )*`, `( ... + )*`
    // as defense-in-depth for C++23 / downstream engines.
    if has_nested_unbounded_quantifier(pattern) {
        return Err(DslError::InvalidRegex {
            pattern: pattern.to_owned(),
            reason: "nested unbounded quantifier rejected (ReDoS defense-in-depth)".to_owned(),
        });
    }

    // Authoritative syntax & linear-time guarantee check via `regex::Regex::new`.
    regex::Regex::new(pattern).map_err(|e| DslError::InvalidRegex {
        pattern: pattern.to_owned(),
        reason: e.to_string(),
    })?;

    Ok(())
}

fn has_nested_unbounded_quantifier(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut group_has_unbounded: Vec<bool> = Vec::new();
    let mut in_class = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if b == b'[' && !in_class {
            in_class = true;
            i += 1;
            continue;
        }
        if b == b']' && in_class {
            in_class = false;
            i += 1;
            continue;
        }
        if in_class {
            i += 1;
            continue;
        }
        match b {
            b'(' => group_has_unbounded.push(false),
            b')' => {
                let inner = group_has_unbounded.pop().unwrap_or(false);
                let followed_by_unbounded =
                    bytes.get(i + 1).is_some_and(|&c| c == b'+' || c == b'*');
                if inner && followed_by_unbounded {
                    return true;
                }
                if inner || followed_by_unbounded {
                    if let Some(parent) = group_has_unbounded.last_mut() {
                        *parent = true;
                    }
                }
            }
            b'+' | b'*' => {
                if let Some(cur) = group_has_unbounded.last_mut() {
                    *cur = true;
                }
            }
            _ => {}
        }
        i += 1;
    }
    false
}

/// Compiles a validated [`CaissonGuardSpecV1`] into deterministic [`TransducerIr`].
pub fn compile_ir(spec: &CaissonGuardSpecV1) -> Result<TransducerIr, DslError> {
    spec.validate()?;
    let spec_digest = spec.compute_digest()?;

    let mut rules = Vec::with_capacity(spec.rules.len());
    for rule in &spec.rules {
        match rule {
            WireRuleSpec::MaxLength { max_len, deny_code } => {
                rules.push(CompiledRule::MaxLength {
                    max_len: *max_len,
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::RequirePrefix {
                offset,
                bytes_hex,
                deny_code,
            } => {
                let bytes = hex::decode(bytes_hex).map_err(|e| DslError::Parse {
                    line: 1,
                    col: 1,
                    message: format!("invalid require_prefix hex `{bytes_hex}`: {e}"),
                })?;
                if bytes.is_empty() {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: "require_prefix bytes_hex must be non-empty".to_owned(),
                    });
                }
                rules.push(CompiledRule::RequirePrefix {
                    offset: *offset,
                    bytes,
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::U16Range {
                field,
                offset,
                min,
                max,
                deny_code,
            } => {
                if min > max {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: format!("u16_range `{field}` has min ({min}) > max ({max})"),
                    });
                }
                rules.push(CompiledRule::U16Range {
                    field: field.clone(),
                    offset: *offset,
                    min: *min,
                    max: *max,
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::DenyRegex {
                name,
                pattern,
                deny_code,
            } => {
                let matcher = compile_pattern(pattern)?;
                rules.push(CompiledRule::DenyPattern {
                    name: name.clone(),
                    matcher,
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::RequireRegex {
                name,
                pattern,
                deny_code,
            } => {
                let matcher = compile_pattern(pattern)?;
                rules.push(CompiledRule::RequirePattern {
                    name: name.clone(),
                    matcher,
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::ForbidTrailingBytes { deny_code } => {
                rules.push(CompiledRule::ForbidTrailingBytes {
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::RejectHttpSmuggling { deny_code } => {
                rules.push(CompiledRule::RejectHttpSmuggling {
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::TlsClientHelloMaxExtLen {
                max_ext_len,
                deny_code,
            } => {
                rules.push(CompiledRule::TlsClientHelloMaxExtLen {
                    max_ext_len: *max_ext_len,
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::JsonFrame {
                max_depth,
                reject_duplicate_keys,
                deny_code,
            } => {
                if *max_depth == 0 || *max_depth > 16 {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: format!("json_frame max_depth={max_depth} must be in 1..=16"),
                    });
                }
                rules.push(CompiledRule::JsonFrame {
                    max_depth: *max_depth,
                    reject_duplicate_keys: *reject_duplicate_keys,
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::MqttPacketFrame {
                max_remaining_len,
                deny_code,
            } => {
                if *max_remaining_len == 0 || *max_remaining_len > 65_536 {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: format!(
                            "mqtt_packet_frame max_remaining_len={max_remaining_len} must be in 1..=65536"
                        ),
                    });
                }
                rules.push(CompiledRule::MqttPacketFrame {
                    max_remaining_len: *max_remaining_len,
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::DnsPacketFrame {
                max_questions,
                deny_code,
            } => {
                if *max_questions == 0 || *max_questions > 64 {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: format!(
                            "dns_packet_frame max_questions={max_questions} must be in 1..=64"
                        ),
                    });
                }
                rules.push(CompiledRule::DnsPacketFrame {
                    max_questions: *max_questions,
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::ModbusTcpFrame {
                max_pdu_len,
                deny_code,
            } => {
                if *max_pdu_len == 0 || *max_pdu_len > 253 {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: format!(
                            "modbus_tcp_frame max_pdu_len={max_pdu_len} must be in 1..=253"
                        ),
                    });
                }
                rules.push(CompiledRule::ModbusTcpFrame {
                    max_pdu_len: *max_pdu_len,
                    deny_code: *deny_code,
                });
            }
            WireRuleSpec::LengthPrefixedFrame {
                offset,
                width,
                header_bytes,
                max_payload_len,
                deny_code,
            } => {
                if !matches!(width, 1 | 2 | 4) {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: format!(
                            "length_prefixed_frame width must be 1, 2, or 4 (got {width})"
                        ),
                    });
                }
                if offset.saturating_add(u32::from(*width)) > *header_bytes {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: format!(
                            "length_prefixed_frame offset ({offset}) + width ({width}) exceeds header_bytes ({header_bytes})"
                        ),
                    });
                }
                if *max_payload_len == 0 || *max_payload_len > 65_536 {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: format!(
                            "length_prefixed_frame max_payload_len={max_payload_len} must be in 1..=65536"
                        ),
                    });
                }
                rules.push(CompiledRule::LengthPrefixedFrame {
                    offset: *offset,
                    width: *width,
                    header_bytes: *header_bytes,
                    max_payload_len: *max_payload_len,
                    deny_code: *deny_code,
                });
            }
        }
    }

    // Enforce zero silent no-ops for `ForbidTrailingBytes`:
    // Must bind to a concrete protocol framer (TLS, HTTP/1.1, JSON, MQTT, DNS, Modbus,
    // length-prefixed, or C7 output_schema) OR synthesize exact fixed-length enforcement over
    // fixed-offset binary rules (`RequirePrefix` / `U16Range`). Otherwise fail CLOSED!
    if let Some(trailing_deny) = rules.iter().find_map(|r| match *r {
        CompiledRule::ForbidTrailingBytes { deny_code } => Some(deny_code),
        _ => None,
    }) {
        let has_variable_framer = spec.kind == GuardKind::CaplockC7Declassifier
            || rules.iter().any(|r| {
                matches!(
                    r,
                    CompiledRule::TlsClientHelloMaxExtLen { .. }
                        | CompiledRule::RejectHttpSmuggling { .. }
                        | CompiledRule::JsonFrame { .. }
                        | CompiledRule::MqttPacketFrame { .. }
                        | CompiledRule::DnsPacketFrame { .. }
                        | CompiledRule::ModbusTcpFrame { .. }
                        | CompiledRule::LengthPrefixedFrame { .. }
                )
            });

        if !has_variable_framer {
            let mut max_fixed_extent = 0u32;
            for r in &rules {
                match r {
                    CompiledRule::RequirePrefix { offset, bytes, .. } => {
                        let end = offset.saturating_add(u32::try_from(bytes.len()).unwrap_or(0));
                        max_fixed_extent = max_fixed_extent.max(end);
                    }
                    CompiledRule::U16Range { offset, .. } => {
                        let end = offset.saturating_add(2);
                        max_fixed_extent = max_fixed_extent.max(end);
                    }
                    _ => {}
                }
            }
            if max_fixed_extent > 0 {
                rules.push(CompiledRule::ExactFixedLength {
                    expected_len: max_fixed_extent,
                    deny_code: trailing_deny,
                });
            } else {
                return Err(DslError::Parse {
                    line: 1,
                    col: 1,
                    message: "forbid_trailing_bytes requires a protocol framing rule (`tls_clienthello_max_ext_len`, `reject_http_smuggling`, `json_frame`, `mqtt_packet_frame`, `dns_packet_frame`, `modbus_tcp_frame`, `length_prefixed_frame`, `output_schema`, or fixed-offset `require_prefix`/`u16_range`); refusing silent no-op".to_owned(),
                });
            }
        }
    }

    let declassifier_schema = match (&spec.kind, &spec.output_schema) {
        (GuardKind::CaplockC7Declassifier, Some(schema)) => Some(compile_schema(schema)?),
        (GuardKind::CaplockC7Declassifier, None) => {
            return Err(DslError::Parse {
                line: 1,
                col: 1,
                message: "CaplockC7Declassifier requires output_schema".to_owned(),
            });
        }
        (GuardKind::BeeShieldEnvoyWasm, Some(schema)) => Some(compile_schema(schema)?),
        (GuardKind::BeeShieldEnvoyWasm, None) => None,
    };

    let max_pages = spec.bounds.max_memory_pages.min(16);
    let memory_layout = if max_pages >= 2 {
        WasmMemoryLayout {
            initial_pages: 2,
            max_pages,
            io_limit: 0x10000, // Full 64 KiB page 0 reserved for caller I/O buffers
            data_base: 0x10000, // Page 1 low half: read-only .data tables (up to 32 KiB)
            scratch_base: 0x18000, // Page 1 upper half: transient runtime scratch (32 KiB)
        }
    } else {
        WasmMemoryLayout {
            initial_pages: 1,
            max_pages: 1,
            io_limit: 0xC000,     // 48 KiB reserved for caller I/O
            data_base: 0xC000,    // 8 KiB .data
            scratch_base: 0xE000, // 8 KiB scratch
        }
    };

    Ok(TransducerIr {
        spec: spec.clone(),
        spec_digest,
        rules,
        declassifier_schema,
        memory_layout,
    })
}

fn compile_schema(schema: &DeclassifierSchemaSpec) -> Result<CompiledDeclassifierSchema, DslError> {
    if schema.max_depth == 0 || schema.max_depth > 16 {
        return Err(DslError::Parse {
            line: 1,
            col: 1,
            message: format!(
                "output_schema max_depth={} must be in 1..=16",
                schema.max_depth
            ),
        });
    }
    if !schema.reject_duplicate_keys {
        return Err(DslError::Parse {
            line: 1,
            col: 1,
            message: "output_schema must enforce reject_duplicate_keys == true".to_owned(),
        });
    }
    if schema.fields.is_empty() {
        return Err(DslError::Parse {
            line: 1,
            col: 1,
            message: "output_schema must declare at least one field".to_owned(),
        });
    }

    // `schema.fields` is a BTreeMap, so iterating emits keys in canonical ASCII/UTF-8 order;
    // sort explicitly by UTF-16 code units for exact RFC 8785 compliance.
    let mut ordered: Vec<&DeclassifierFieldSpec> = schema.fields.values().collect();
    ordered.sort_by(|a, b| a.name.encode_utf16().cmp(b.name.encode_utf16()));

    let mut fields = Vec::with_capacity(ordered.len());
    for f in ordered {
        let domain = match f.value_kind.as_str() {
            "enum" => {
                if f.allowed_values.is_empty() {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: format!("enum field `{}` has empty allowed_values", f.name),
                    });
                }
                CompiledFieldDomain::Enum(f.allowed_values.clone())
            }
            "u64_range" => {
                let min = f.min_u64.unwrap_or(0);
                let max = f.max_u64.ok_or_else(|| DslError::Parse {
                    line: 1,
                    col: 1,
                    message: format!("u64_range field `{}` missing max_u64", f.name),
                })?;
                if min > max {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: format!("u64_range field `{}` has min > max", f.name),
                    });
                }
                CompiledFieldDomain::U64Range { min, max }
            }
            "bool" => CompiledFieldDomain::Bool,
            "ascii_id" => {
                let max_len = f.max_len.unwrap_or(64);
                if max_len == 0 || max_len > 256 {
                    return Err(DslError::Parse {
                        line: 1,
                        col: 1,
                        message: format!(
                            "ascii_id field `{}` max_len={max_len} must be in 1..=256",
                            f.name
                        ),
                    });
                }
                CompiledFieldDomain::AsciiId { max_len }
            }
            other => {
                return Err(DslError::Parse {
                    line: 1,
                    col: 1,
                    message: format!("unsupported value_kind `{other}` on field `{}`", f.name),
                });
            }
        };
        fields.push(CompiledDeclassifierField {
            name: f.name.clone(),
            domain,
        });
    }

    Ok(CompiledDeclassifierSchema {
        schema_name: schema.schema_name.clone(),
        max_depth: schema.max_depth,
        reject_duplicate_keys: true,
        fields,
    })
}

/// Validates and compiles a linear-time regex pattern into a [`CompiledPattern`].
pub fn compile_pattern(pattern: &str) -> Result<CompiledPattern, DslError> {
    validate_linear_regex(pattern)?;

    // Fast path 1: HTTP obs-fold `\r\n[ \t]+` or `\r\n[\t ]+`.
    if pattern == r"\r\n[ \t]+" || pattern == r"\r\n[\t ]+" {
        return Ok(CompiledPattern::CrlfObsFold {
            pattern: pattern.to_owned(),
        });
    }

    // Fast path 2: Pure alternation of non-empty literal strings (optional leading `(?i)`).
    if let Some((literals, case_insensitive)) = try_parse_literal_alternation(pattern) {
        let min_len = literals.iter().map(Vec::len).min().unwrap_or(1);
        return Ok(CompiledPattern::LiteralAlternation {
            pattern: pattern.to_owned(),
            literals,
            case_insensitive,
            min_len,
        });
    }

    // General path: Thompson NFA -> subset-construction byte-class DFA.
    let dfa = compile_regex_to_dfa(pattern)?;
    Ok(CompiledPattern::Dfa(Box::new(dfa)))
}

fn try_parse_literal_alternation(pattern: &str) -> Option<(Vec<Vec<u8>>, bool)> {
    let (case_insensitive, body) = if let Some(rest) = pattern.strip_prefix("(?i)") {
        (true, rest)
    } else {
        (false, pattern)
    };
    if body.is_empty() {
        return None;
    }

    let mut literals: Vec<Vec<u8>> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'|' => {
                if cur.is_empty() {
                    return None;
                }
                literals.push(std::mem::take(&mut cur));
                i += 1;
            }
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    return None;
                }
                match bytes[i] {
                    b'r' => cur.push(b'\r'),
                    b'n' => cur.push(b'\n'),
                    b't' => cur.push(b'\t'),
                    b'\\' | b'.' | b'-' | b'/' | b':' | b'_' | b'+' | b'*' | b'?' | b'(' | b')'
                    | b'[' | b']' | b'{' | b'}' | b'^' | b'$' | b'|' => cur.push(bytes[i]),
                    _ => return None,
                }
                i += 1;
            }
            b'.' | b'*' | b'+' | b'?' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b'^' | b'$' => {
                return None;
            }
            _ => {
                cur.push(b);
                i += 1;
            }
        }
    }
    if cur.is_empty() {
        return None;
    }
    literals.push(cur);
    Some((literals, case_insensitive))
}

// ---------------------------------------------------------------------------
// Bounded Thompson NFA -> Subset-Construction Byte-Equivalence-Class DFA
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum RegexAst {
    Empty,
    ByteSet(Box<[bool; 256]>),
    Concat(Vec<RegexAst>),
    Alt(Vec<RegexAst>),
    Repeat {
        inner: Box<RegexAst>,
        min: usize,
        max: Option<usize>,
    },
}

#[derive(Debug, Clone)]
struct NfaState {
    eps: Vec<usize>,
    edges: Vec<([bool; 256], usize)>,
}

fn compile_regex_to_dfa(pattern: &str) -> Result<CompiledDfa, DslError> {
    let mut src = pattern;
    let mut case_insensitive = false;
    if let Some(rest) = src.strip_prefix("(?i)") {
        case_insensitive = true;
        src = rest;
    }
    let anchored_start = src.starts_with('^');
    if anchored_start {
        src = &src[1..];
    }
    let anchored_end = src.ends_with('$') && !src.ends_with(r"\$");
    if anchored_end {
        src = &src[..src.len() - 1];
    }

    let mut rp = RegexParser {
        bytes: src.as_bytes(),
        pos: 0,
        case_insensitive,
        pattern,
    };
    let ast = rp.parse_alt()?;
    if rp.pos != rp.bytes.len() {
        return Err(DslError::InvalidRegex {
            pattern: pattern.to_owned(),
            reason: "unexpected trailing regex token".to_owned(),
        });
    }

    // Build Thompson NFA. For unanchored start, prepend `.*` so the DFA scans in a single pass.
    let mut states: Vec<NfaState> = Vec::new();
    let full_ast = if anchored_start {
        ast
    } else {
        RegexAst::Concat(vec![
            RegexAst::Repeat {
                inner: Box::new(RegexAst::ByteSet(Box::new([true; 256]))),
                min: 0,
                max: None,
            },
            ast,
        ])
    };
    let (start_nfa, accept_nfa) = build_nfa(&full_ast, &mut states);

    // Partition the 256 byte values into minimal equivalence classes using the NFA edge signatures.
    let mut sig_map: BTreeMap<Vec<bool>, u8> = BTreeMap::new();
    let mut byte_classes = [0u8; 256];
    let mut class_rep: Vec<u8> = Vec::new();
    let mut all_sets: Vec<&[bool; 256]> = Vec::new();
    for st in &states {
        for (set, _) in &st.edges {
            all_sets.push(set);
        }
    }

    for b in 0u16..256 {
        let b_usize = usize::from(b);
        let sig: Vec<bool> = all_sets.iter().map(|s| s[b_usize]).collect();
        let next_id = u8::try_from(class_rep.len()).unwrap_or(255);
        let cid = *sig_map.entry(sig).or_insert_with(|| {
            class_rep.push(b as u8);
            next_id
        });
        byte_classes[b_usize] = cid;
    }

    let num_classes = u8::try_from(class_rep.len()).map_err(|_| DslError::InvalidRegex {
        pattern: pattern.to_owned(),
        reason: "regex exceeds 255 byte equivalence classes".to_owned(),
    })?;
    if num_classes == 0 || num_classes > 64 {
        return Err(DslError::InvalidRegex {
            pattern: pattern.to_owned(),
            reason: format!(
                "regex requires {num_classes} byte equivalence classes (max 64 for bounded Wasm DFA)"
            ),
        });
    }

    // Subset construction (BFS from epsilon-closure of start_nfa).
    let start_set = eps_closure(&states, &[start_nfa]);
    let mut dfa_map: BTreeMap<Vec<usize>, u8> = BTreeMap::new();
    let mut queue: VecDeque<(Vec<usize>, u8)> = VecDeque::new();
    dfa_map.insert(start_set.clone(), 0);
    queue.push_back((start_set, 0));

    let mut transitions: Vec<u8> = Vec::new();
    let mut accepting: Vec<u8> = Vec::new();

    while let Some((nfa_set, dfa_id)) = queue.pop_front() {
        let is_acc = u8::from(nfa_set.contains(&accept_nfa));
        let dfa_idx = usize::from(dfa_id);
        if accepting.len() <= dfa_idx {
            accepting.resize(dfa_idx + 1, 0);
            transitions.resize((dfa_idx + 1) * usize::from(num_classes), 0);
        }
        accepting[dfa_idx] = is_acc;

        for (cid, &rep_byte) in class_rep.iter().enumerate() {
            let mut moved = Vec::new();
            for &s in &nfa_set {
                for (set, target) in &states[s].edges {
                    if set[usize::from(rep_byte)] {
                        moved.push(*target);
                    }
                }
            }
            let next_set = eps_closure(&states, &moved);
            let next_id = if let Some(&existing) = dfa_map.get(&next_set) {
                existing
            } else {
                let assigned = dfa_map.len();
                if assigned >= MAX_DFA_STATES {
                    return Err(DslError::InvalidRegex {
                        pattern: pattern.to_owned(),
                        reason: format!("DFA state explosion (> {MAX_DFA_STATES} states) rejected"),
                    });
                }
                let id = assigned as u8;
                dfa_map.insert(next_set.clone(), id);
                queue.push_back((next_set, id));
                id
            };
            transitions[dfa_idx * usize::from(num_classes) + cid] = next_id;
        }
    }

    let num_states = u8::try_from(accepting.len()).map_err(|_| DslError::InvalidRegex {
        pattern: pattern.to_owned(),
        reason: "DFA state count exceeds 255".to_owned(),
    })?;

    Ok(CompiledDfa {
        pattern: pattern.to_owned(),
        byte_classes,
        num_classes,
        num_states,
        transitions,
        accepting,
        anchored_start,
        anchored_end,
    })
}

fn eps_closure(states: &[NfaState], seeds: &[usize]) -> Vec<usize> {
    let mut visited = BTreeSet::new();
    let mut stack: Vec<usize> = Vec::new();
    for &s in seeds {
        if visited.insert(s) {
            stack.push(s);
        }
    }
    while let Some(cur) = stack.pop() {
        for &next in &states[cur].eps {
            if visited.insert(next) {
                stack.push(next);
            }
        }
    }
    visited.into_iter().collect()
}

fn add_state(states: &mut Vec<NfaState>) -> usize {
    let id = states.len();
    states.push(NfaState {
        eps: Vec::new(),
        edges: Vec::new(),
    });
    id
}

fn build_nfa(ast: &RegexAst, states: &mut Vec<NfaState>) -> (usize, usize) {
    match ast {
        RegexAst::Empty => {
            let s = add_state(states);
            (s, s)
        }
        RegexAst::ByteSet(set) => {
            let s = add_state(states);
            let e = add_state(states);
            states[s].edges.push((**set, e));
            (s, e)
        }
        RegexAst::Concat(items) => {
            if items.is_empty() {
                let s = add_state(states);
                return (s, s);
            }
            let (first_s, mut cur_e) = build_nfa(&items[0], states);
            for item in &items[1..] {
                let (ns, ne) = build_nfa(item, states);
                states[cur_e].eps.push(ns);
                cur_e = ne;
            }
            (first_s, cur_e)
        }
        RegexAst::Alt(branches) => {
            let s = add_state(states);
            let e = add_state(states);
            for b in branches {
                let (bs, be) = build_nfa(b, states);
                states[s].eps.push(bs);
                states[be].eps.push(e);
            }
            (s, e)
        }
        RegexAst::Repeat { inner, min, max } => {
            let mut parts = Vec::new();
            for _ in 0..*min {
                parts.push((**inner).clone());
            }
            match max {
                Some(m) => {
                    for _ in *min..*m {
                        parts.push(RegexAst::Alt(vec![(**inner).clone(), RegexAst::Empty]));
                    }
                    build_nfa(&RegexAst::Concat(parts), states)
                }
                None => {
                    let (prefix_s, prefix_e) = build_nfa(&RegexAst::Concat(parts), states);
                    let loop_s = add_state(states);
                    let loop_e = add_state(states);
                    let (is, ie) = build_nfa(inner, states);
                    states[prefix_e].eps.push(loop_s);
                    states[loop_s].eps.push(is);
                    states[loop_s].eps.push(loop_e);
                    states[ie].eps.push(is);
                    states[ie].eps.push(loop_e);
                    (prefix_s, loop_e)
                }
            }
        }
    }
}

struct RegexParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    case_insensitive: bool,
    pattern: &'a str,
}

impl<'a> RegexParser<'a> {
    fn parse_alt(&mut self) -> Result<RegexAst, DslError> {
        let mut branches = vec![self.parse_concat()?];
        while self.pos < self.bytes.len() && self.bytes[self.pos] == b'|' {
            self.pos += 1;
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().unwrap_or(RegexAst::Empty))
        } else {
            Ok(RegexAst::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<RegexAst, DslError> {
        let mut items = Vec::new();
        while self.pos < self.bytes.len()
            && self.bytes[self.pos] != b'|'
            && self.bytes[self.pos] != b')'
        {
            items.push(self.parse_quantified()?);
        }
        if items.is_empty() {
            Ok(RegexAst::Empty)
        } else if items.len() == 1 {
            Ok(items.pop().unwrap_or(RegexAst::Empty))
        } else {
            Ok(RegexAst::Concat(items))
        }
    }

    fn parse_quantified(&mut self) -> Result<RegexAst, DslError> {
        let atom = self.parse_atom()?;
        if self.pos >= self.bytes.len() {
            return Ok(atom);
        }
        match self.bytes[self.pos] {
            b'*' => {
                self.pos += 1;
                Ok(RegexAst::Repeat {
                    inner: Box::new(atom),
                    min: 0,
                    max: None,
                })
            }
            b'+' => {
                self.pos += 1;
                Ok(RegexAst::Repeat {
                    inner: Box::new(atom),
                    min: 1,
                    max: None,
                })
            }
            b'?' => {
                self.pos += 1;
                Ok(RegexAst::Repeat {
                    inner: Box::new(atom),
                    min: 0,
                    max: Some(1),
                })
            }
            b'{' => {
                let (min, max) = self.parse_brace_quantifier()?;
                Ok(RegexAst::Repeat {
                    inner: Box::new(atom),
                    min,
                    max,
                })
            }
            _ => Ok(atom),
        }
    }

    fn parse_brace_quantifier(&mut self) -> Result<(usize, Option<usize>), DslError> {
        self.pos += 1; // `{`
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let min: usize = std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| DslError::InvalidRegex {
                pattern: self.pattern.to_owned(),
                reason: "invalid brace quantifier minimum".to_owned(),
            })?;
        let max = if self.pos < self.bytes.len() && self.bytes[self.pos] == b',' {
            self.pos += 1;
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                None
            } else {
                let mstart = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let m: usize = std::str::from_utf8(&self.bytes[mstart..self.pos])
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| DslError::InvalidRegex {
                        pattern: self.pattern.to_owned(),
                        reason: "invalid brace quantifier maximum".to_owned(),
                    })?;
                Some(m)
            }
        } else {
            Some(min)
        };
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'}' {
            return Err(DslError::InvalidRegex {
                pattern: self.pattern.to_owned(),
                reason: "unterminated brace quantifier".to_owned(),
            });
        }
        self.pos += 1;
        if min > 32 || max.is_some_and(|m| m > 32 || m < min) {
            return Err(DslError::InvalidRegex {
                pattern: self.pattern.to_owned(),
                reason: "bounded quantifier exceeds 32 repetitions".to_owned(),
            });
        }
        Ok((min, max))
    }

    fn parse_atom(&mut self) -> Result<RegexAst, DslError> {
        let b = self.bytes[self.pos];
        match b {
            b'(' => {
                self.pos += 1;
                let saved_ci = self.case_insensitive;
                if self.pos + 1 < self.bytes.len() && self.bytes[self.pos] == b'?' {
                    self.pos += 1;
                    if self.bytes[self.pos] == b':' {
                        self.pos += 1;
                    } else if self.bytes[self.pos] == b'i'
                        && self.pos + 1 < self.bytes.len()
                        && self.bytes[self.pos + 1] == b':'
                    {
                        self.case_insensitive = true;
                        self.pos += 2;
                    }
                }
                let inner = self.parse_alt()?;
                self.case_insensitive = saved_ci;
                if self.pos >= self.bytes.len() || self.bytes[self.pos] != b')' {
                    return Err(DslError::InvalidRegex {
                        pattern: self.pattern.to_owned(),
                        reason: "unclosed group `(`".to_owned(),
                    });
                }
                self.pos += 1;
                Ok(inner)
            }
            b'[' => self.parse_char_class(),
            b'.' => {
                self.pos += 1;
                let mut set = [true; 256];
                set[usize::from(b'\n')] = false;
                Ok(RegexAst::ByteSet(Box::new(set)))
            }
            b'\\' => {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(DslError::InvalidRegex {
                        pattern: self.pattern.to_owned(),
                        reason: "trailing backslash".to_owned(),
                    });
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                Ok(RegexAst::ByteSet(Box::new(escape_byte_set(
                    esc,
                    self.case_insensitive,
                ))))
            }
            other => {
                self.pos += 1;
                Ok(RegexAst::ByteSet(Box::new(single_byte_set(
                    other,
                    self.case_insensitive,
                ))))
            }
        }
    }

    fn parse_char_class(&mut self) -> Result<RegexAst, DslError> {
        self.pos += 1; // `[`
        let negated = self.pos < self.bytes.len() && self.bytes[self.pos] == b'^';
        if negated {
            self.pos += 1;
        }
        let mut set = [false; 256];
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b']' {
            let b = self.read_class_byte()?;
            if self.pos + 1 < self.bytes.len()
                && self.bytes[self.pos] == b'-'
                && self.bytes[self.pos + 1] != b']'
            {
                self.pos += 1;
                let end_b = self.read_class_byte()?;
                for ch in b..=end_b {
                    mark_byte(&mut set, ch, self.case_insensitive);
                }
            } else {
                mark_byte(&mut set, b, self.case_insensitive);
            }
        }
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b']' {
            return Err(DslError::InvalidRegex {
                pattern: self.pattern.to_owned(),
                reason: "unclosed character class `[`".to_owned(),
            });
        }
        self.pos += 1;
        if negated {
            for slot in &mut set {
                *slot = !*slot;
            }
        }
        Ok(RegexAst::ByteSet(Box::new(set)))
    }

    fn read_class_byte(&mut self) -> Result<u8, DslError> {
        let b = self.bytes[self.pos];
        self.pos += 1;
        if b == b'\\' {
            if self.pos >= self.bytes.len() {
                return Err(DslError::InvalidRegex {
                    pattern: self.pattern.to_owned(),
                    reason: "trailing escape in character class".to_owned(),
                });
            }
            let esc = self.bytes[self.pos];
            self.pos += 1;
            Ok(match esc {
                b'r' => b'\r',
                b'n' => b'\n',
                b't' => b'\t',
                other => other,
            })
        } else {
            Ok(b)
        }
    }
}

fn mark_byte(set: &mut [bool; 256], b: u8, case_insensitive: bool) {
    set[usize::from(b)] = true;
    if case_insensitive && b.is_ascii_alphabetic() {
        set[usize::from(b ^ 0x20)] = true;
    }
}

fn single_byte_set(b: u8, case_insensitive: bool) -> [bool; 256] {
    let mut set = [false; 256];
    mark_byte(&mut set, b, case_insensitive);
    set
}

fn escape_byte_set(esc: u8, case_insensitive: bool) -> [bool; 256] {
    let mut set = [false; 256];
    match esc {
        b'r' => set[usize::from(b'\r')] = true,
        b'n' => set[usize::from(b'\n')] = true,
        b't' => set[usize::from(b'\t')] = true,
        b'd' => {
            for b in b'0'..=b'9' {
                set[usize::from(b)] = true;
            }
        }
        b's' => {
            for &b in b" \t\r\n" {
                set[usize::from(b)] = true;
            }
        }
        b'w' => {
            for b in b'0'..=b'9' {
                set[usize::from(b)] = true;
            }
            for b in b'A'..=b'Z' {
                set[usize::from(b)] = true;
            }
            for b in b'a'..=b'z' {
                set[usize::from(b)] = true;
            }
            set[usize::from(b'_')] = true;
        }
        other => mark_byte(&mut set, other, case_insensitive),
    }
    set
}
