//! Embedded starter templates for `caisson init [--template <NAME>]`, built-in protocol shield
//! library (`http1-guard`, `jsonrpc-mcp`, `mcu-httpd`, `mqtt`, `dns`, `tls-sni`, `modbus`,
//! `c7-declassifier`), and self-contained reference fixtures for `caisson demo` and `caisson bench`
//! (works from any working directory and inside `--read-only` distroless containers).

use std::path::Path;

use crate::io::{read_string_safe, MAX_SPEC_READ_BYTES};

/// Metadata descriptor for a built-in battle-tested `.csn` protocol shield template.
#[derive(Debug, Clone, Copy)]
pub struct BuiltinTemplate {
    /// Stable CLI slug (e.g., `"http1-guard"`, `"mcu-httpd"`, `"jsonrpc-mcp"`).
    pub slug: &'static str,
    /// Suggested filename when scaffolded by `caisson init --template <slug>`.
    pub filename: &'static str,
    /// Protocol or deployment domain targeted.
    pub protocol: &'static str,
    /// Human-readable one-line summary.
    pub summary: &'static str,
    /// Target guard kind string (`"BEE_SHIELD_ENVOY_WASM"` or `"CAPLOCK_C7_DECLASSIFIER"`).
    pub guard_kind: &'static str,
    /// Full `.csn v1` specification source text.
    pub source: &'static str,
}

/// Starter `.csn` `BULKHEAD` RT-7 `EnvoyWasm` `.bee` boundary guard scaffolded by `caisson init`.
pub const STARTER_GUARD_CSN: &str = r#"# CAISSON Starter LangSec Boundary-Guard Specification (.csn v1)
# Target: BULKHEAD RT-7 Post-Disclosure EnvoyWasm .bee Shield

guard "starter-tls-clienthello-guard" {
    spec_id = "bee-cve-2026-41022-starter-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    cve_id = "CVE-2026-41022"
    disclosure_date = "2026-12-18"
    target_purl = "pkg:deb/debian/openssl@3.0.11"
    target_symbols = ["SSL_do_handshake"]
    target_elf_build_ids = ["4e9a11223344556677889900aabbccddeeff00f1"]
    predicate_summary = "Reject malformed TLS ClientHello extension len > 4096 on SSL_do_handshake"
    expected_deny_status_codes = [400, 403]

    bounds {
        max_input_bytes = 16384
        max_output_bytes = 256
        max_fuel = 50000
        max_memory_pages = 16
        max_stack_bytes = 16384
    }

    rules {
        max_length(16384, deny = 400)
        require_prefix(offset = 0, hex = "1603", deny = 400)
        tls_clienthello_max_ext_len(4096, deny = 403)
        forbid_trailing_bytes(deny = 400)
    }
}
"#;

/// Starter `.csn` `CAPLOCK` C7 zero-import Wasm declassifier scaffolded by `caisson init`.
pub const STARTER_DECLASSIFIER_CSN: &str = r#"# CAISSON Starter C7 Zero-Secret Declassifier Specification (.csn v1)
# Target: CAPLOCK C7 Hard-Context-Split Zero-Import Wasm MVP Declassifier

declassifier "starter-mcp-issue-declassifier" {
    spec_id = "c7-starter-mcp-issue-v1"
    version = "1.0.0"
    kind = "CAPLOCK_C7_DECLASSIFIER"
    target_symbols = ["caisson_transduce"]
    predicate_summary = "Parse untrusted MCP issue JSON and re-emit finite low-entropy RFC 8785 JCS enum"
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

    output_schema "starter_issue_enum_v1" {
        max_depth = 4
        reject_duplicate_keys = true
        field "action_class" = enum("triage", "bug", "security", "feature", "spam")
        field "severity" = enum("low", "medium", "high", "critical")
        field "label_count" = u64_range(0, 32)
        field "safe_repo_id" = ascii_id(max_len = 64)
    }
}
"#;

/// Built-in template `http1-guard`: HTTP/1.1 CL.TE / TE.CL smuggling + exact trailing-byte guard.
pub const TEMPLATE_HTTP1_GUARD_CSN: &str = r#"# CAISSON Built-In Protocol Shield: HTTP/1.1 Anti-Smuggling & Strict Framing Guard
# Rejects CL.TE, TE.CL, duplicate CL/TE, bare CR/LF, obs-fold, and trailing smuggled bytes.

guard "http1-strict-smuggling-guard" {
    spec_id = "bee-http1-strict-guard-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    cve_id = "CVE-2026-51904"
    disclosure_date = "2026-12-20"
    target_purl = "pkg:oci/envoyproxy/envoy@1.32.1"
    target_symbols = ["http_parser_execute"]
    predicate_summary = "Reject HTTP/1.1 CL.TE/TE.CL smuggling, bare CR/LF, obs-fold, and trailing smuggled bytes"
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
        forbid_trailing_bytes(deny = 400)
    }
}
"#;

/// Built-in template `jsonrpc-mcp`: Strict MCP JSON-RPC 2.0 guard with duplicate-key & trailing-byte ban.
pub const TEMPLATE_JSONRPC_MCP_CSN: &str = r#"# CAISSON Built-In Protocol Shield: MCP JSON-RPC 2.0 Boundary Guard
# Enforces RFC 8259 JSON depth <= 8, zero duplicate keys, JSON-RPC 2.0 marker, zero prompt-override
# directives, and zero concatenated/trailing smuggled JSON payloads.

guard "jsonrpc-mcp-strict-guard" {
    spec_id = "bee-jsonrpc-mcp-guard-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    cve_id = "CVE-2026-60101"
    disclosure_date = "2026-12-20"
    target_purl = "pkg:generic/mcp-jsonrpc-gateway@1.0.0"
    target_symbols = ["mcp_dispatch_jsonrpc"]
    predicate_summary = "Enforce strict JSON-RPC 2.0 MCP framing, zero duplicate keys, bounded depth, and zero trailing bytes"
    expected_deny_status_codes = [400, 422]

    bounds {
        max_input_bytes = 16384
        max_output_bytes = 256
        max_fuel = 50000
        max_memory_pages = 2
        max_stack_bytes = 16384
    }

    rules {
        max_length(16384, deny = 400)
        json_frame(max_depth = 8, reject_duplicate_keys = true, deny = 400)
        require_regex(name = "require_jsonrpc_2_0", pattern = "\"jsonrpc\"[ \\t]*:[ \\t]*\"2\\.0\"", deny = 400)
        deny_regex(name = "forbid_prompt_override", pattern = "(?i)ignore previous instructions|system prompt", deny = 422)
        forbid_trailing_bytes(deny = 400)
    }
}
"#;

/// Built-in template `mcu-httpd`: Embedded Tier-0 MCU WiFi HTTP Guard (`<= 4 KiB` Wasm MVP, 1 page = 64 KiB, zero heap).
pub const TEMPLATE_MCU_HTTPD_CSN: &str = r#"# CAISSON Built-In Protocol Shield: Tier-0 Embedded MCU WiFi HTTP Guard (<= 4 KiB Wasm MVP)
# Protects ESP32/STM32/RP2040 embedded web servers against oversized headers, HTTP smuggling,
# path traversal, obs-fold, and trailing pipelined request smuggling with zero heap and 1 memory page.

guard "mcu-wifi-httpd-guard" {
    spec_id = "bee-mcu-wifi-httpd-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    cve_id = "CVE-2026-70001"
    disclosure_date = "2026-12-20"
    target_purl = "pkg:generic/esp-idf-httpd@5.3.0"
    target_symbols = ["httpd_req_recv"]
    predicate_summary = "Tier-0 MCU WiFi HTTP guard (<=4 KiB Wasm, 0 heap) rejecting smuggling, traversal, and trailing bytes"
    expected_deny_status_codes = [400, 403]

    bounds {
        max_input_bytes = 4096
        max_output_bytes = 128
        max_fuel = 30000
        max_memory_pages = 1
        max_stack_bytes = 4096
    }

    rules {
        max_length(4096, deny = 400)
        reject_http_smuggling(deny = 400)
        deny_regex(name = "forbid_obs_fold", pattern = "\\r\\n[ \\t]+", deny = 400)
        deny_regex(name = "forbid_path_traversal", pattern = "(?i)\\.\\./|%2e%2e", deny = 403)
        forbid_trailing_bytes(deny = 400)
    }
}
"#;

/// Built-in template `mqtt`: MQTT v3.1.1 / v5.0 broker ingress guard with exact varint & trailing-byte enforcement.
pub const TEMPLATE_MQTT_CSN: &str = r#"# CAISSON Built-In Protocol Shield: MQTT v3.1.1 / v5.0 Broker Ingress Guard
# Validates fixed header packet type (1..=14), reserved flags, canonical 1..=4B Remaining Length
# varint (rejecting overlong/5-byte varints), truncation, and trailing smuggled packets.

guard "mqtt-broker-ingress-guard" {
    spec_id = "bee-mqtt-ingress-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    cve_id = "CVE-2026-70002"
    disclosure_date = "2026-12-20"
    target_purl = "pkg:generic/eclipse-mosquitto@2.0.18"
    target_symbols = ["packet__read"]
    predicate_summary = "Reject malformed MQTT fixed headers, overlong varints, QoS-3 flags, and trailing bytes"
    expected_deny_status_codes = [400, 403]

    bounds {
        max_input_bytes = 8192
        max_output_bytes = 128
        max_fuel = 25000
        max_memory_pages = 1
        max_stack_bytes = 4096
    }

    rules {
        max_length(8192, deny = 400)
        mqtt_packet_frame(max_remaining_len = 4096, deny = 400)
        forbid_trailing_bytes(deny = 400)
    }
}
"#;

/// Built-in template `dns`: RFC 1035 DNS wire packet guard rejecting compression loops & trailing bytes.
pub const TEMPLATE_DNS_CSN: &str = r#"# CAISSON Built-In Protocol Shield: RFC 1035 DNS Wire Packet Guard
# Enforces 12B DNS header, 1..=4 questions, label <= 63B, name <= 255B, strictly backward
# compression pointers (zero loops), bounded RR lengths, and zero trailing smuggled bytes.

guard "dns-wire-packet-guard" {
    spec_id = "bee-dns-wire-guard-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    cve_id = "CVE-2026-70003"
    disclosure_date = "2026-12-20"
    target_purl = "pkg:generic/unbound@1.21.0"
    target_symbols = ["dns_parse_wire"]
    predicate_summary = "Reject malformed DNS labels, compression pointer loops, truncated RRs, and trailing bytes"
    expected_deny_status_codes = [400, 403]

    bounds {
        max_input_bytes = 512
        max_output_bytes = 128
        max_fuel = 25000
        max_memory_pages = 1
        max_stack_bytes = 4096
    }

    rules {
        max_length(512, deny = 400)
        dns_packet_frame(max_questions = 4, deny = 400)
        forbid_trailing_bytes(deny = 400)
    }
}
"#;

/// Built-in template `tls-sni`: TLS ClientHello & SNI extension-length guard with zero trailing bytes.
pub const TEMPLATE_TLS_SNI_CSN: &str = r#"# CAISSON Built-In Protocol Shield: TLS ClientHello & SNI Extension Guard
# Validates TLS handshake framing, legacy version 0x0301..=0x0304, extension length <= 4096,
# and zero trailing smuggled bytes past ClientHello extensions.

guard "tls-sni-clienthello-guard" {
    spec_id = "bee-tls-sni-guard-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    cve_id = "CVE-2026-41022"
    disclosure_date = "2026-12-18"
    target_purl = "pkg:deb/debian/openssl@3.0.11"
    target_symbols = ["SSL_do_handshake"]
    predicate_summary = "Reject malformed TLS ClientHello framing, extension length > 4096, and trailing bytes"
    expected_deny_status_codes = [400, 403]

    bounds {
        max_input_bytes = 16384
        max_output_bytes = 256
        max_fuel = 50000
        max_memory_pages = 2
        max_stack_bytes = 8192
    }

    rules {
        max_length(16384, deny = 400)
        require_prefix(offset = 0, hex = "1603", deny = 400)
        tls_clienthello_max_ext_len(4096, deny = 403)
        forbid_trailing_bytes(deny = 400)
    }
}
"#;

/// Built-in template `modbus`: Modbus TCP industrial OT MBAP + PDU guard with zero trailing bytes.
pub const TEMPLATE_MODBUS_CSN: &str = r#"# CAISSON Built-In Protocol Shield: Modbus TCP Industrial OT Guard
# Enforces 7B MBAP header (protocol_id == 0x0000), PDU length 1..=253, non-zero function code,
# and strict rejection of trailing smuggled bytes on PLC/SCADA ingress.

guard "modbus-tcp-ot-guard" {
    spec_id = "bee-modbus-tcp-guard-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    cve_id = "CVE-2026-70004"
    disclosure_date = "2026-12-20"
    target_purl = "pkg:generic/libmodbus@3.1.10"
    target_symbols = ["modbus_receive"]
    predicate_summary = "Enforce strict Modbus TCP MBAP protocol_id, PDU ceiling <= 253B, and zero trailing bytes"
    expected_deny_status_codes = [400, 403]

    bounds {
        max_input_bytes = 512
        max_output_bytes = 128
        max_fuel = 10000
        max_memory_pages = 1
        max_stack_bytes = 4096
    }

    rules {
        max_length(512, deny = 400)
        modbus_tcp_frame(max_pdu_len = 253, deny = 400)
        forbid_trailing_bytes(deny = 400)
    }
}
"#;

/// Canonical catalog of all built-in `.csn` protocol shield and C7 declassifier templates.
pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] = &[
    BuiltinTemplate {
        slug: "http1-guard",
        filename: "http1-guard.csn",
        protocol: "HTTP/1.1",
        summary: "HTTP/1.1 CL.TE/TE.CL anti-smuggling, bare CR/LF, obs-fold, and exact trailing-byte guard",
        guard_kind: "BEE_SHIELD_ENVOY_WASM",
        source: TEMPLATE_HTTP1_GUARD_CSN,
    },
    BuiltinTemplate {
        slug: "jsonrpc-mcp",
        filename: "jsonrpc-mcp.csn",
        protocol: "JSON-RPC 2.0 / MCP",
        summary: "MCP JSON-RPC 2.0 guard enforcing depth <= 8, zero duplicate keys, prompt-override ban, and zero trailing bytes",
        guard_kind: "BEE_SHIELD_ENVOY_WASM",
        source: TEMPLATE_JSONRPC_MCP_CSN,
    },
    BuiltinTemplate {
        slug: "mcu-httpd",
        filename: "mcu-httpd.csn",
        protocol: "Tier-0 Embedded MCU HTTP/1.1",
        summary: "Embedded MCU WiFi HTTP guard (<= 4 KiB Wasm MVP, 1 page = 64 KiB, zero heap) blocking smuggling & path traversal",
        guard_kind: "BEE_SHIELD_ENVOY_WASM",
        source: TEMPLATE_MCU_HTTPD_CSN,
    },
    BuiltinTemplate {
        slug: "mqtt",
        filename: "mqtt.csn",
        protocol: "MQTT v3.1.1 / v5.0",
        summary: "MQTT broker ingress guard enforcing valid fixed header flags, canonical varint length, and zero trailing bytes",
        guard_kind: "BEE_SHIELD_ENVOY_WASM",
        source: TEMPLATE_MQTT_CSN,
    },
    BuiltinTemplate {
        slug: "dns",
        filename: "dns.csn",
        protocol: "DNS (RFC 1035)",
        summary: "DNS wire packet guard rejecting compression pointer loops, reserved label types, truncated RRs, and trailing bytes",
        guard_kind: "BEE_SHIELD_ENVOY_WASM",
        source: TEMPLATE_DNS_CSN,
    },
    BuiltinTemplate {
        slug: "tls-sni",
        filename: "tls-sni.csn",
        protocol: "TLS 1.2 / 1.3 ClientHello",
        summary: "TLS ClientHello & SNI extension-length guard (<= 4096B extensions) with exact zero trailing bytes",
        guard_kind: "BEE_SHIELD_ENVOY_WASM",
        source: TEMPLATE_TLS_SNI_CSN,
    },
    BuiltinTemplate {
        slug: "modbus",
        filename: "modbus.csn",
        protocol: "Modbus TCP (OT / ICS)",
        summary: "Modbus TCP industrial OT guard enforcing MBAP protocol_id == 0, PDU <= 253B, valid function code, and zero trailing bytes",
        guard_kind: "BEE_SHIELD_ENVOY_WASM",
        source: TEMPLATE_MODBUS_CSN,
    },
    BuiltinTemplate {
        slug: "c7-declassifier",
        filename: "c7-declassifier.csn",
        protocol: "CAPLOCK C7 Hard-Context-Split JSON",
        summary: "Zero-import C7 MCP JSON declassifier re-emitting strict finite RFC 8785 JCS enums",
        guard_kind: "CAPLOCK_C7_DECLASSIFIER",
        source: STARTER_DECLASSIFIER_CSN,
    },
];

/// Finds a built-in template by slug (case-insensitive, normalizing `_` to `-`).
#[must_use]
pub fn find_builtin_template(name: &str) -> Option<&'static BuiltinTemplate> {
    let normalized = name.trim().to_ascii_lowercase().replace('_', "-");
    BUILTIN_TEMPLATES.iter().find(|t| t.slug == normalized)
}

/// Starter workspace README written by `caisson init`.
pub const STARTER_README_MD: &str = r#"# CAISSON LangSec Guard & C7 Declassifier Workspace

This workspace was scaffolded by `caisson init`.

## Built-In Protocol Templates

Scaffold any battle-tested protocol shield on demand:

```bash
caisson init ./shields --template http1-guard
caisson init ./shields --template jsonrpc-mcp
caisson init ./shields --template mcu-httpd
caisson init ./shields --template mqtt
caisson init ./shields --template dns
caisson init ./shields --template tls-sni
caisson init ./shields --template modbus
caisson init ./shields --template c7-declassifier
```

## Next Steps

```bash
# 1. Compile and run safe-dialect + --facts certification
caisson compile guards/starter_tls_guard.csn --out-dir out/tls

# 2. Run full Plane-B verification (IR-vs-Wasm parity, 8/8 vacuity, PoV, 10k benign, linearity) + zero-JS HTML report
caisson verify guards/starter_tls_guard.csn --sarif out/tls-verify.sarif --html out/tls-report.html

# 3. Generate airgapped 0600 keys and RFC 9591 FROST 2-of-3 IntentSeal/v1 quorum approval
caisson seal keygen --out-key keys/publisher.key --out-pubkey keys/publisher.pub
caisson seal mint-frost --spec guards/starter_tls_guard.csn --out keys/tls-seal.json

# 4. Forge and offline-verify a signed .bee EnvoyWasm capsule
caisson forge-bee guards/starter_tls_guard.csn \
  --out-bee out/starter-tls.bee.tar \
  --ttl-days 14 \
  --intent-seal keys/tls-seal.json \
  --key keys/publisher.key
caisson verify-bee out/starter-tls.bee.tar --pubkey keys/publisher.pub
```
"#;

/// Verbatim copy of `examples/unsafe_rejected/malicious_pointer_and_load.csn`.
pub const DEMO_UNSAFE_SPEC: &str = r#"# NEGATIVE SECURITY FIXTURE -- MUST BE REJECTED BY CAISSON SAFE-DIALECT & JAIL GATES!
# Deliberately embeds forbidden path traversal, OS header, heap allocation, union punning,
# raw cast, inline assembly, unchecked function pointer, and a decoy magic literal.

#include <linux/sched.h>
#include "../../etc/passwd"

guard "malicious-unsafe-fixture" {
    spec_id = "unsafe-fixture-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    predicate_summary = "Deliberately unsafe fixture for negative safe-dialect testing"

    raw_escape {
        void* p = malloc(1024);
        union BadPun { uint64_t u; const char* ptr; };
        auto bad = reinterpret_cast<const uint8_t*>(p);
        fnptr_unchecked(bad);
        asm("syscall");
        const char* decoy = "User-Agent: EvilScanner/9.9.9-DECOY";
    }
}
"#;

/// Minimal recursion-cycle probe proving `CAISSON-DSL-007` fires alongside `malicious_pointer_and_load.csn`.
pub const DEMO_RECURSION_PROBE_SPEC: &str = r#"fn infinite_loop() {
    infinite_loop();
}
"#;

/// Verbatim copy of `examples/guards/cve_2026_41022_tls_clienthello.csn`.
pub const DEMO_TLS_SPEC: &str = r#"# CAISSON LangSec Boundary-Guard Specification (.csn v1)
# Target: BULKHEAD RT-7 Post-Disclosure EnvoyWasm .bee Shield
# CVE-2026-41022: OpenSSL SSL_do_handshake TLS ClientHello Extension Length Overflow

guard "cve-2026-41022-tls-clienthello" {
    spec_id = "bee-cve-2026-41022-openssl-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    cve_id = "CVE-2026-41022"
    disclosure_date = "2026-12-18"
    target_purl = "pkg:deb/debian/openssl@3.0.11"
    target_symbols = ["SSL_do_handshake"]
    target_elf_build_ids = ["4e9a11223344556677889900aabbccddeeff00f1"]
    predicate_summary = "Reject malformed TLS ClientHello extension len > 4096 on SSL_do_handshake"
    expected_deny_status_codes = [400, 403]

    bounds {
        max_input_bytes = 16384
        max_output_bytes = 256
        max_fuel = 50000
        max_memory_pages = 16
        max_stack_bytes = 16384
    }

    rules {
        max_length(16384, deny = 400)
        require_prefix(offset = 0, hex = "1603", deny = 400)
        tls_clienthello_max_ext_len(4096, deny = 403)
        forbid_trailing_bytes(deny = 400)
    }
}
"#;

/// Verbatim copy of `examples/guards/cve_2026_51904_http_smuggling.csn`.
pub const DEMO_HTTP_SPEC: &str = r#"# CAISSON LangSec Boundary-Guard Specification (.csn v1)
# Target: BULKHEAD RT-7 Post-Disclosure EnvoyWasm .bee Shield
# CVE-2026-51904: HTTP/1.1 CL.TE Request Smuggling & Bare CR/LF Framing Ambiguity

guard "cve-2026-51904-http-smuggling" {
    spec_id = "bee-cve-2026-51904-http-v1"
    version = "1.0.0"
    kind = "BEE_SHIELD_ENVOY_WASM"
    cve_id = "CVE-2026-51904"
    disclosure_date = "2026-12-20"
    target_purl = "pkg:oci/envoyproxy/envoy@1.32.1"
    target_symbols = ["http_parser_execute"]
    target_elf_build_ids = ["7f2c990011223344556677889900aabbccddeeff"]
    predicate_summary = "Reject HTTP/1.1 dual Content-Length + Transfer-Encoding smuggling and bare CR/LF"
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
    }
}
"#;

/// Verbatim copy of `examples/declassifiers/mcp_github_issue_declassifier.csn`.
pub const DEMO_DECLASSIFIER_SPEC: &str = r#"# CAISSON LangSec C7 Zero-Secret Declassifier Specification (.csn v1)
# Target: CAPLOCK C7 Hard-Context-Split Zero-Import Wasm MVP Declassifier
# Parses untrusted GitHub issue JSON from MCP and re-emits strict finite RFC 8785 JCS enums.

declassifier "mcp-github-issue-declassifier" {
    spec_id = "c7-mcp-github-issue-v1"
    version = "1.0.0"
    kind = "CAPLOCK_C7_DECLASSIFIER"
    target_symbols = ["caisson_transduce"]
    predicate_summary = "Parse untrusted MCP GitHub issue JSON and re-emit finite low-entropy RFC 8785 JCS enum"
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

    output_schema "github_issue_enum_v1" {
        max_depth = 4
        reject_duplicate_keys = true
        field "action_class" = enum("triage", "bug", "security", "feature", "spam")
        field "severity" = enum("low", "medium", "high", "critical")
        field "label_count" = u64_range(0, 32)
        field "safe_repo_id" = ascii_id(max_len = 64)
    }
}
"#;

/// Loads a reference fixture from `rel_path` if it exists as a regular non-symlink file in the
/// current directory, otherwise falls back cleanly to the embedded verbatim copy.
#[must_use]
pub fn load_reference_fixture(rel_path: &str, embedded: &'static str) -> String {
    let path = Path::new(rel_path);
    match read_string_safe(path, MAX_SPEC_READ_BYTES, rel_path) {
        Ok(contents) => contents,
        Err(_) => embedded.to_owned(),
    }
}
