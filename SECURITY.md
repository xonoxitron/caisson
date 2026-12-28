# Security Policy

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `0.2.x` (`main`) | Yes | Active production release security maintenance (`v0.2.0`) |
| `< 0.2.0` | No | Upgrade to `v0.2.0` |

## Scope of the CAISSON Trusted Computing Base (TCB)

Security vulnerabilities in any of the following components are treated as **Critical / High** priority:

- **`intentseal-verify` (`#![no_std]` + `alloc`):** Ed25519 / RFC 9591 FROST signature forgery, malleable `(R, S+L)` or small-order key acceptance, RFC 8785 JCS canonicalization ambiguity, quorum threshold or off-workstation OOB verification bypass, expiry/nonce replay bypass.
- **`caisson-protocol`:** `--facts` static certification bypass (allowing syscalls, heap allocations, exceptions, call-graph cycles, stack frames `> 16 KiB`, or `-O3` barrier elimination), `.bee` tar archive traversal/symlink/tar-bomb/unmanifested-entry bypass, §4.6 guardrail bypass (`ttl_days > 14`, future disclosure date, invalid CVE), DSSE PAE or JCS digest confusion.
- **`caisson-dsl`:** Safe-dialect AST gate (`CAISSON-DSL-001..008`) bypass allowing raw pointer arithmetic, heap/VLA allocation, `union` punning, inline `asm`, unchecked function pointers, directive path traversal/`<linux/*>` headers, recursion, decoy literals, or non-linear catastrophic-backtracking regexes.
- **`caisson-jail`:** SHA-256 toolchain pin bypass, third-party `FTLC_PLUGIN` loading, pre-stage symlink/FIFO/`(dev, ino)` TOCTOU escape, namespace/`prlimit`/timeout bypass, or `.o`/`.a`/`.so` object artifact leakage from Plane A.
- **`caisson-verify`:** `wasmparser` pure-MVP/import/`memory.grow`/`start`/mutable-global gate bypass (`CAISSON-WASM-001..005`), `wasmi` fuel-metering or fail-CLOSED `OutOfFuel` bypass, C7 RFC 8785 JCS schema re-validation bypass, 0-bit dual-lineage parity false pass, vacuity/PoV/benign-cohort/linearity gate evasion.
- **`caisson-sign`:** `NO_AI_AUTHORED_SPECS` publication quorum bypass, `host-tpm:*` / workstation attestation acceptance for Tier-0 quorum seals, weak/non-canonical key acceptance, key-file permission leakage (`!= 0o600`), or symlink-overwrite vulnerabilities.
- **`plugins/shims/` & `plugins/src/`:** Memory safety bugs, buffer over-reads/over-writes, or unauthorized WASI imports in the minimal audited `proxy_wasm_v021_shim.c`, `declassifier_reactor_shim.c`, `<caisson/guard.hpp>`, or first-party `FTLC_PLUGIN` sources.

## Reporting a Vulnerability

**Do NOT open public GitHub issues for suspected security vulnerabilities.**

Please report vulnerabilities privately via:
1. **GitHub Private Vulnerability Reporting** *(preferred)*: [https://github.com/xonoxitron/caisson/security/advisories/new](https://github.com/xonoxitron/caisson/security/advisories/new)
2. **Direct Maintainer Contact:** Contact [`@xonoxitron`](https://github.com/xonoxitron) privately via GitHub.

Please include:
1. Affected crate(s) or plugin/shim file(s), commit SHA or version, and reproduction steps
2. Minimal proof-of-concept input (e.g., crafted `.csn` / `.caisson.cpp` spec, `.wasm` binary, `.bee` tar capsule, `CaissonDeclassifierManifest/v1`, or `IntentSeal/v1` JSON)
3. Assessed impact against [THREAT_MODEL.md](THREAT_MODEL.md) (Attacks 1-5 and FTLC caveat mitigations)

## Response & EU CRA Disclosure SLAs

In alignment with **Regulation (EU) 2024/2847 (EU Cyber Resilience Act, Article 14)**:
- **Acknowledgment:** Within **24 hours** of receipt
- **Initial Triage & Severity Rating:** Within **72 hours**
- **Actively Exploited Vulnerability Early Warning:** Within **24 hours** to affected downstream consumers and applicable CSIRTs/ENISA where required
- **Coordinated Patch & Advisory:** Target **7-14 days** for Critical/High TCB flaws, accompanied by a deterministic regression test in the affected workspace crate
