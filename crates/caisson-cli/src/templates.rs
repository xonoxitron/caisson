//! Embedded starter templates for `caisson init` and self-contained reference fixtures for
//! `caisson demo` and `caisson bench` (works from any working directory and inside `--read-only`
//! distroless containers).

use std::path::Path;

use crate::io::{read_string_safe, MAX_SPEC_READ_BYTES};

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

/// Starter workspace README written by `caisson init`.
pub const STARTER_README_MD: &str = r#"# CAISSON LangSec Guard & C7 Declassifier Workspace

This workspace was scaffolded by `caisson init`.

## Files

- `guards/starter_tls_guard.csn`: Post-disclosure `BULKHEAD` RT-7 `EnvoyWasm` `.bee` boundary guard (`CVE-2026-41022`).
- `declassifiers/starter_c7_declassifier.csn`: Zero-import `CAPLOCK` C7 Hard-Context-Split parse-and-re-emit RFC 8785 JCS declassifier.

## Next Steps

```bash
# 1. Compile and run safe-dialect + --facts certification
caisson compile guards/starter_tls_guard.csn --out-dir out/tls

# 2. Run full Plane-B verification (wasmparser, wasmi, 0-bit dual-lineage, 8/8 vacuity, PoV, 10k benign, linearity)
caisson verify guards/starter_tls_guard.csn --sarif out/tls-verify.sarif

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
pub const DEMO_UNSAFE_SPEC: &str = r#"# NEGATIVE SECURITY FIXTURE — MUST BE REJECTED BY CAISSON SAFE-DIALECT & JAIL GATES!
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
