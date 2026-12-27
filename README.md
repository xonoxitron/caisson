<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/caisson-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/caisson-banner-light.svg" />
  <img alt="CAISSON: Split-Plane Dual-Lineage LangSec Foundry for Envoy Proxy-Wasm .bee Shields and Zero-Import C7 WASI Declassifiers" src="assets/caisson-banner-dark.svg" width="100%" />
</picture>

<br/><br/>

<p>
  <a href="https://github.com/xonoxitron/caisson/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/caisson/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI&labelColor=0B1117" alt="CI Status" /></a>
  <a href="https://github.com/xonoxitron/caisson/actions/workflows/security-audit.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/caisson/security-audit.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=Security%20Audit&labelColor=0B1117" alt="Security Audit Status" /></a>
  <a href="https://github.com/xonoxitron/caisson/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/caisson/release.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=Release&labelColor=0B1117" alt="Release Status" /></a>
  <a href="https://github.com/xonoxitron/caisson/releases/tag/v0.1.1"><img src="https://img.shields.io/badge/Version-v0.1.1-E05A2B?style=flat-square&labelColor=0B1117" alt="Version v0.1.1" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-131C26?style=flat-square&labelColor=0B1117" alt="Apache-2.0 License" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Rust-MSRV%201.86-E05A2B?style=flat-square&logo=rust&logoColor=white&labelColor=0B1117" alt="Rust MSRV 1.86" /></a>
  <a href="crates/intentseal-verify"><img src="https://img.shields.io/badge/Core-%23!%5Bno__std%5D-22D3EE?style=flat-square&labelColor=0B1117" alt="no_std Core Verifier" /></a>
  <a href="Cargo.toml"><img src="https://img.shields.io/badge/Safety-%23!%5Bforbid(unsafe__code)%5D-10B981?style=flat-square&labelColor=0B1117" alt="forbid(unsafe_code)" /></a>
  <a href="#live-verification--measured-benchmarks-v011"><img src="https://img.shields.io/badge/Tests-276%20Passed-10B981?style=flat-square&labelColor=0B1117" alt="276 Tests Passed" /></a>
</p>

<p>
  <strong>Split-Plane Dual-Lineage LangSec Foundry · Post-Disclosure Envoy Proxy-Wasm <code>.bee</code> CVE Shields · Zero-Import C7 WASI AI Agent Declassifiers</strong><br/>
  <em>Compiler-verified Pure-Rust + ephemerally jailed FTLC / Clang-WASI foundry producing deterministic, zero-syscall, fuel-bounded WebAssembly MVP input transducers signed under RFC 9591 FROST 2-of-3 <code>IntentSeal/v1</code> quorum authority with zero runtime LLMs.</em>
</p>

<p>
  <a href="#5-minute-quickstart-zero-saas-zero-llm-keys"><strong>Quickstart</strong></a> ·
  <a href="#split-plane-dual-lineage-architecture"><strong>Architecture</strong></a> ·
  <a href="#cli-reference-all-11-subcommands"><strong>CLI Reference</strong></a> ·
  <a href="#live-verification--measured-benchmarks-v011"><strong>Benchmarks</strong></a> ·
  <a href="#unified-7-tool-xonoxitron-cybersecurity-suite"><strong>7-Tool Suite</strong></a> ·
  <a href="docs/BRAND_AND_SEO.md"><strong>Brand &amp; SEO</strong></a> ·
  <a href="llms.txt"><strong><code>llms.txt</code></strong></a>
</p>

</div>

---

## Why CAISSON Exists

A `BULKHEAD` RT-7 post-disclosure `EnvoyWasm` `.bee` edge virtual patch and a `CAPLOCK` C7 Hard-Context-Split prompt-injection declassifier are **mathematically the same security primitive**: a deterministic, zero-secret, zero-syscall, memory- and complexity-bounded **LangSec Input Transducer**:

```text
T: B in {0,1}^{<= L_max}  -->  DENY(status_code)  U  JCS_finite(B)
```

Production AppSec, edge proxy, and autonomous AI agent pipelines face two structural voids that neither static CI ledgers nor runtime proxies can safely fill on-host:

1. **Out-of-Band `.bee` Post-Disclosure Virtual Patching Void (`BULKHEAD` RT-7 / RT-10):** `BULKHEAD` enforces `.bee` admission verification, authenticated-cohort shadow replay, and `<= 10 ms` autonomous watchdog detachment while permanently forbidding on-host patch synthesis. Nothing previously compiled, 200-mutant PoV-verified, dual-lineage checked, packaged (`application/vnd.bulkhead.bee.v1+tar`), and quorum-signed pure Wasm MVP `EnvoyWasm` `.bee` shields for non-Linux hosts, FaaS, closed-firmware gateways, and L7 Envoy Proxy-Wasm meshes.
2. **Hard-Context-Split Zero-Secret Prompt-Injection Declassifier Void (`CAPLOCK` C1 / C7):** `CAPLOCK` forbids confidential compartments (`taint_c != 0`) and untrusted external data (`taint_i & I_UNTRUSTED != 0`) from ever sharing an LLM context window. Untrusted bytes (HTTP/TLS frames, MCP tool responses, JSON payloads) must traverse zero-import, zero-egress deterministic Wasm transducers that parse hostile input and re-emit finite low-entropy RFC 8785 JCS enums pinned via BLAKE3 inside `in-toto` SLSA `BuildTrustBundle/v1` envelopes.

**CAISSON** is the out-of-band LangSec foundry that compiles, statically certifies, 200-mutant PoV-verifies, 0-bit dual-lineage checks, and human-quorum signs both artifacts in a **100% `#![forbid(unsafe_code)]` Pure-Rust Trusted Computing Base (TCB)** with **zero runtime LLMs** and **zero unhardened native FTLC ELF binaries ever shipped to production**, supporting EU Cyber Resilience Act (EU CRA 2027) provenance, CycloneDX 1.6 SBOMs, and OASIS SARIF 2.1.0 diagnostics out of the box.

### Five Machine-Checked Invariants Before Any Signature

1. **Zero Ambient Capability:** `syscall == null`, zero sockets, zero pipes, zero filesystem handles, zero `wasi_snapshot_preview1` imports (`0` imports total for C7 declassifiers; allowlisted `env.proxy_*` only for `EnvoyWasm` `.bee` shields).
2. **Zero Heap & Bounded Stack:** `allocates == null`, `may_throw == null`, acyclic call-graph stack sum `<= 16,384` bytes (`16 KiB`), closed-world `fnptr_table <= 16`, Wasm linear memory `<= 16` pages (`1 MiB`), zero `memory.grow`, artifact size `<= 64 KiB`.
3. **Guaranteed Linear Termination:** Zero recursion (Kahn topological DAG proof), $O(n)$ linear-time ReDoS-free regexes only (backreferences and lookarounds banned), verified adversarial linearity `Fuel(2N)/Fuel(N) <= 2.20x` across `1..=16 KiB`, and per-request instruction fuel ceiling `<= 50,000` (`OutOfFuel` fails **CLOSED**).
4. **0-Bit Dual-Lineage Parity & Adversarial Clearance:** Two independent Wasm MVP compilation lineages (`FTLC-WASI` vs `Clang-WASI` MVP, or pure-Rust native dual-pipeline emitters offline) must produce **0-bit identical** verdicts and canonical RFC 8785 JCS outputs across `60..=200` structural PoV mutants (`0` bypasses), `8/8` (`100%`) vacuity killer fault-mutant families, clean magic-literal decoy audit, and `>= 10,000` authenticated benign cohort samples (`0.0%` divergence).
5. **Human Quorum Authority (`NO_AI_AUTHORED_SPECS`):** AI agents may draft candidate predicates, but zero `.bee` shields or C7 declassifiers can be signed without an out-of-band **`IntentSeal/v1`** (`FROST_ED25519_SHA512` / `ED25519_THRESHOLD_MULTISIG`, off-workstation hardware attestation rejecting `host-tpm:*`) verified by `#![no_std]` `intentseal-verify`.

---

## Split-Plane Dual-Lineage Architecture

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/caisson-arch-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/caisson-arch-light.svg" />
  <img alt="CAISSON Split-Plane Dual-Lineage Architecture: Plane A Jailed FTLC and 4 Plugins to Plane B wasmparser, wasmi, FROST IntentSeal/v1, and BULKHEAD/CAPLOCK/IRONFORGE Deliverables" src="assets/caisson-arch-dark.svg" width="100%" />
</picture>
</div>

CAISSON isolates untrusted compiler execution from cryptographic verification and airgapped signing across two strict privilege planes:

- **Plane A (Untrusted Compute / Ephemeral Compiler Jail):** Runs SHA-256-pinned `ftlc-caisson` (fusing exclusively 4 audited first-party LangSec `FTLC_PLUGIN`s: `caisson-re`, `caisson-json`, `caisson-wire`, `caisson-guard`; third-party plugins disabled at compile time) and/or native `caisson-dsl` inside an ephemeral unprivileged Linux namespace sandbox (`unshare` user/net/pid/ipc/mount + `prlimit` + pre-stage symlink/TOCTOU hardening + `.o`/`.a`/`.so` output scrubbing) with **zero network access and zero signing keys**.
- **Plane B (Pure-Rust Safe TCB & Airgapped Signer):** Runs strictly inside `#![forbid(unsafe_code)]` Rust: `--facts` static certifier, `wasmparser` pure-MVP bytecode gate (`CAISSON-WASM-001..005`), stateless fuel-metered deterministic `wasmi` executor, 0-bit dual-lineage parity oracle, `8/8` vacuity killer + decoy auditor, `60..=200` PoV mutator, `>= 10,000` parallel benign cohort replay, linearity gate, `#![no_std]` `intentseal-verify` FROST 2-of-3 quorum check, and airgapped Ed25519 signing/packaging.

```mermaid
flowchart LR
    subgraph Inputs["Untrusted and Quorum Inputs"]
        SPEC["LangSec Spec (.csn or .caisson.cpp) - Human or AI-Drafted"]
        INC["BULKHEAD EuCraIncidentBundleV1 + BORESIGHT PoV Seed + 10k Cohort"]
        SEAL["Out-of-Band IntentSeal/v1 (FROST 2-of-3 Hardware Quorum)"]
    end

    subgraph PlaneA["Plane A: Ephemeral Compiler Jail (Zero Keys, Zero Network)"]
        DSL["caisson-dsl Safe-Dialect Gate (CAISSON-DSL-001..008) + Linear IR"]
        FTLC["Jailed ftlc-caisson (4 First-Party FTLC_PLUGINs: re, json, wire, guard)"]
        FACTS["--facts Static Certifier (0 syscall, 0 alloc, 0 EH, DAG <=16KiB)"]
        EMIT["Portable C++23 + Dual Wasm MVP Lineages + SBM/v1 + SARIF 2.1.0"]
    end

    subgraph PlaneB["Plane B: Pure-Rust Safe TCB and Airgapped Signer"]
        WGATE["wasmparser Gate (Pure MVP, 0 WASI, <=16 Pages, <=64KiB, No Grow)"]
        WASMI["Fuel-Metered wasmi Executor (<=50k Fuel, Fail-Closed OutOfFuel, JCS)"]
        DUAL["0-Bit Dual-Lineage + 60..200 PoV + 8/8 Vacuity + 10k Benign + <=2.2x"]
        QUORUM["no_std intentseal-verify (NO_AI_AUTHORED_SPECS, FROST 2-of-3)"]
        SIGN["Airgapped Ed25519 Signer (RFC 8785 JCS + 0600 Keys + DSSE PAE)"]
    end

    subgraph Consumers["Unified Suite Consumers"]
        BH["BULKHEAD (v0.4.0) - Signed EnvoyWasm .bee Capsule (ttl<=14d)"]
        CL["CAPLOCK (v0.4.0) - Signed C7 Zero-Import WASI Declassifier"]
        IF["IRONFORGE (v0.4.0) - proof.lock + FormalCertificateV1 + SBM/v1 + SBOM"]
    end

    SPEC --> DSL --> FTLC --> FACTS --> EMIT
    INC --> DUAL
    EMIT --> WGATE --> WASMI --> DUAL --> QUORUM
    SEAL --> QUORUM
    QUORUM --> SIGN
    SIGN -->|"application/vnd.bulkhead.bee.v1+tar"| BH
    SIGN -->|"CaissonDeclassifierManifest/v1 + pin"| CL
    SIGN -->|"caisson-dual-lineage-v1 + CycloneDX 1.6"| IF
```

> Full design specifications, ABI shim contracts, and exact SARIF rule catalogs live in [ARCHITECTURE.md](ARCHITECTURE.md) and [THREAT_MODEL.md](THREAT_MODEL.md).

---

## `<5-Minute` Quickstart (Zero SaaS, Zero LLM Keys)

CAISSON compiles and runs **100% natively in safe Rust** on Linux and macOS (live jailed `ftlc-caisson`/`clang` mode when installed, plus deterministic pure-Rust dual-emitter mode out of the box with zero external compiler dependencies):

```bash
# Build the optimized static CLI binary (Pure Rust, #![forbid(unsafe_code)])
cargo build --release --locked --bin caisson

# 0. Probe pinned toolchain, Linux namespace jail readiness, and pure-Rust Wasm engine
./target/release/caisson doctor --json

# 1. Run the self-contained end-to-end foundry demonstration
#    (rejects malicious unsafe fixture with SARIF, forges CVE-2026-41022 .bee EnvoyWasm shield,
#     forges C7 zero-import MCP GitHub issue declassifier, pins into BuildTrustBundle/v1 DSSE)
./target/release/caisson demo

# 2. Initialize a starter workspace with guard + C7 declassifier templates
./target/release/caisson init /tmp/my-guards

# 3. Compile a LangSec .csn specification -> .wasm, portable .cpp, facts.json, guard.sbm.json, check.sarif
./target/release/caisson compile examples/guards/cve_2026_41022_tls_clienthello.csn --out-dir /tmp/caisson-out

# 4. Run full Plane-B verification (wasmparser, wasmi, 0-bit dual-lineage, 8/8 vacuity, PoV, 10k benign, linearity)
./target/release/caisson verify examples/guards/cve_2026_41022_tls_clienthello.csn --sarif /tmp/verify.sarif

# 5. Generate airgapped 0600 Ed25519 keys + RFC 9591 FROST 2-of-3 IntentSeal/v1 quorum approval
./target/release/caisson seal keygen --out-key /tmp/publisher.key --out-pubkey /tmp/publisher.pub
./target/release/caisson seal mint-frost --spec examples/guards/cve_2026_41022_tls_clienthello.csn --out /tmp/quorum-seal.json

# 6. Forge & offline-verify a signed BULKHEAD RT-7 EnvoyWasm .bee capsule (ttl <= 14d)
./target/release/caisson forge-bee examples/guards/cve_2026_41022_tls_clienthello.csn \
  --out-bee /tmp/bee-cve-2026-41022.tar \
  --ttl-days 14 \
  --mutants 120 \
  --intent-seal /tmp/quorum-seal.json \
  --key /tmp/publisher.key \
  --out-prooflock /tmp/proof.lock.json \
  --out-sbom /tmp/sbom.cdx.json
./target/release/caisson verify-bee /tmp/bee-cve-2026-41022.tar --pubkey /tmp/publisher.pub

# 7. Forge & offline-verify a signed CAPLOCK C7 zero-import Wasm declassifier
./target/release/caisson seal mint-frost --spec examples/declassifiers/mcp_github_issue_declassifier.csn --out /tmp/declassifier-seal.json
./target/release/caisson forge-declassifier examples/declassifiers/mcp_github_issue_declassifier.csn \
  --out-wasm /tmp/mcp_github_issue.wasm \
  --out-manifest /tmp/mcp_github_issue.manifest.json \
  --intent-seal /tmp/declassifier-seal.json \
  --key /tmp/publisher.key
./target/release/caisson verify-declassifier /tmp/mcp_github_issue.manifest.json \
  --wasm /tmp/mcp_github_issue.wasm \
  --pubkey /tmp/publisher.pub

# 8. Run deterministic foundry benchmarks (compile, wasmparser gate, wasmi fuel throughput, linearity)
./target/release/caisson bench --iterations 100 --json
```

See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) for building the pinned `ftlc-caisson` Stage-2==Stage-3 toolchain, CI integration, Docker execution, and end-to-end `BORESIGHT` / `IRONFORGE` / `CAPLOCK` / `BULKHEAD` wiring.

---

## CLI Reference (All 11 Subcommands)

Every `caisson` subcommand supports the global `--json` flag for deterministic machine-readable CI pipelines and returns fail-closed non-zero exit codes on any security or policy violation:

| # | Subcommand | Synopsis & Key Flags | Primary Outputs |
| :-: | :--- | :--- | :--- |
| **1** | **`init`** | `caisson init [DIR]` | Scaffolds starter `.csn` `.bee` guard, C7 declassifier template, and local README |
| **2** | **`compile`** | `caisson compile <SPEC> [--out-dir DIR]` | Safe-dialect AST check (`CAISSON-DSL-001..008`) + Plane-A jail -> `.wasm`, portable `.cpp`, `facts.json`, `guard.sbm.json`, `check.sarif` |
| **3** | **`verify`** | `caisson verify <TARGET> [--sarif FILE]` | Full Plane-B verification (`wasmparser`, `wasmi`, 0-bit dual-lineage, `8/8` vacuity, `60..=200` PoV, `>=10k` benign, linearity `<=2.20x`) + `SARIF 2.1.0` |
| **4** | **`forge-bee`** | `caisson forge-bee <SPEC> --out-bee <PATH> [--ttl-days 14] [--mutants 120] [--intent-seal FILE] [--key FILE] [--out-prooflock FILE] [--out-sbom FILE]` | Signed 2-entry `BULKHEAD` `EnvoyWasm` `.bee` tar (`application/vnd.bulkhead.bee.v1+tar`), `ironforge.proof.lock/v1`, `FormalCertificateV1`, `CycloneDX 1.6` |
| **5** | **`forge-declassifier`** | `caisson forge-declassifier <SPEC> --out-wasm <PATH> [--out-manifest FILE] [--trust-bundle FILE] [--intent-seal FILE] [--key FILE]` | Zero-import C7 `.wasm`, signed `CaissonDeclassifierManifest/v1`, optional `BuildTrustBundle/v1` DSSE pin update (`caisson://declassifier/<id>`) |
| **6** | **`verify-bee`** | `caisson verify-bee <ARCHIVE> --pubkey <HEX_OR_PATH>` | Zero-trust offline `.bee` tar extraction, Ed25519 `verify_strict`, §4.6 guardrails (`CVE`, `ttl<=14d`), and `wasmparser` MVP/import verification |
| **7** | **`verify-declassifier`** | `caisson verify-declassifier <MANIFEST> --wasm <PATH> --pubkey <HEX_OR_PATH>` | Zero-trust offline `CaissonDeclassifierManifest/v1` Ed25519 verification, BLAKE3 digest match, and 0-import `wasmparser` audit |
| **8** | **`doctor`** | `caisson doctor [--json]` | Emits `caisson.doctor.report/v1` (pinned `ftlc-caisson`/`clang` probe, Linux `unshare` readiness, pure-Rust `wasmi`/`wasmparser`/`intentseal-verify`) |
| **9** | **`demo`** | `caisson demo [--json]` | Emits `caisson.demo.report/v1` exercising unsafe fixture SARIF rejection, `CVE-2026-41022` `.bee` shield forge/verify, and C7 MCP declassifier forge/exec |
| **10** | **`bench`** | `caisson bench [--iterations 100] [--json]` | Emits `caisson.bench.report/v1` (compile latency, `wasmparser` gate latency, fuel-metered `wasmi` guard/declassifier throughput, linearity ratios) |
| **11** | **`seal`** | `caisson seal {keygen \| mint-frost \| verify}` | Operator utilities for generating `0o600` Ed25519 keys, minting RFC 9591 FROST 2-of-3 `IntentSeal/v1` approvals, and verifying seals offline |

---

## Workspace Crate Layout

CAISSON is organized as a strict `#![forbid(unsafe_code)]` Rust workspace of **7 focused crates** plus audited first-party C++23/C plugins and shims (`plugins/`) and ground-truth specification fixtures (`examples/`):

| Crate | Path | `no_std` | Responsibility |
|---|---|:-:|---|
| **`intentseal-verify`** | [`crates/intentseal-verify`](crates/intentseal-verify) | Yes (`alloc`) | Shared Protocol #1 verifier (byte-identical to `IRONFORGE` & `CAPLOCK`): RFC 8785 JCS (`ryu-js`), `IntentSeal/v1` Ed25519 / multisig / RFC 9591 FROST $M$-of-$N$ `verify_strict`. |
| **`caisson-protocol`** | [`crates/caisson-protocol`](crates/caisson-protocol) | No | Canonical schemas & JCS/BLAKE3/Ed25519 codecs for `CaissonGuardSpec/v1`, `CaissonFactsReport/v1` + `--facts` certifier (`facts.rs`), `CaissonDeclassifierManifest/v1`, `CaissonProofReceipt/v1`, `BoresightPovSeedV1`, `BeeShieldManifest`/`.bee` tar, `BuildTrustBundle/v1` DSSE, `SBM/v1`, `ProofLockV1`, `FormalCertificateV1`, `LineageTaintV1`, `EuCraIncidentBundleV1`, `SARIF 2.1.0`, and `CycloneDX 1.6`. |
| **`caisson-dsl`** | [`crates/caisson-dsl`](crates/caisson-dsl) | No | LangSec `.csn` & `.caisson.cpp` parser, 8-rule Safe-Dialect AST gate (`CAISSON-DSL-001..008`) with SARIF output, $O(n)$ regex validator & strict JCS IR, portable C++23 emitter, and dual independent native pure-Rust Wasm MVP bytecode emitters (`wasm-encoder`). |
| **`caisson-jail`** | [`crates/caisson-jail`](crates/caisson-jail) | No | Plane-A ephemeral unprivileged sandbox: `plugins/ftlc.pin.toml` SHA-256 verification (forbidding third-party plugins), pre-stage symlink/FIFO/traversal/OS-header/`(dev, ino)` TOCTOU hardening, Linux `unshare` + `prlimit` + timeout runner, `.o`/`.a`/`.so` artifact scrubbing, and cross-OS mock/native mode. |
| **`caisson-verify`** | [`crates/caisson-verify`](crates/caisson-verify) | No | Plane-B verifier: `wasmparser` pure-MVP/import/memory/global gate (`CAISSON-WASM-001..005`), stateless fuel-metered deterministic `wasmi` runtime (`<=50k` fuel, fail-CLOSED `OutOfFuel`, strict Rust JCS re-validator), 0-bit dual-lineage oracle, 8-family vacuity killer & magic-literal decoy auditor, `60..=200` structural PoV mutator, `>=10,000` parallel benign cohort replay, and `1..=16 KiB` linearity gate (`<=2.20x`). |
| **`caisson-sign`** | [`crates/caisson-sign`](crates/caisson-sign) | No | Plane-B airgapped signer & packager: `Zeroizing` Ed25519 keys with atomic `0o600` writes, `NO_AI_AUTHORED_SPECS` FROST 2-of-3 `IntentSeal/v1` publication gate & minter, `.bee` tar & C7 manifest signers + offline verifiers, `ProofLockV1` / `FormalCertificateV1` / `CycloneDX 1.6` emitters, and `BuildTrustBundle/v1` DSSE pinning. |
| **`caisson-cli`** | [`crates/caisson-cli`](crates/caisson-cli) | No | Single static `caisson` binary exposing all 11 subcommands (`init`, `compile`, `verify`, `forge-bee`, `forge-declassifier`, `verify-bee`, `verify-declassifier`, `doctor`, `demo`, `bench`, `seal`) with `--json` and fail-closed exit codes. |

Supporting directories:
- [`assets/`](assets) - Official CAISSON vector brand suite (`caisson-logo.svg`, adaptive dark/light hero banners, split-plane architecture schematics, `--release` benchmark telemetry charts, and `1280x640` OpenGraph social preview).
- [`plugins/`](plugins) - Pinned `ftlc.pin.toml`, reproducible `stage2 == stage3` `build-ftlc-caisson.sh`, shared safe-dialect header `include/caisson/guard.hpp`, 4 audited first-party `FTLC_PLUGIN`s (`caisson_re.cpp`, `caisson_json.cpp`, `caisson_wire.cpp`, `caisson_guard.cpp`), and minimal C Wasm MVP ABI shims (`proxy_wasm_v021_shim.c`, `declassifier_reactor_shim.c`).
- [`examples/`](examples) - Reference `.csn` & `.caisson.cpp` guards (`CVE-2026-41022` TLS ClientHello, `CVE-2026-51904` HTTP/1.1 smuggling), C7 MCP GitHub issue declassifier + finite JCS schema, and negative red-team fixture (`unsafe_rejected/malicious_pointer_and_load.csn`).

---

## Live Verification & Measured Benchmarks (`v0.1.1`)

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/caisson-benchmarks-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/caisson-benchmarks-light.svg" />
  <img alt="CAISSON Measured Release Telemetry: 6.55 us wasmi guard, 15.48 us wasmparser gate, 15.70 us C7 declassifier, 275.94 us compile, and 1.000x/1.496x/1.985x linearity vs 2.20x ceiling" src="assets/caisson-benchmarks-dark.svg" width="100%" />
</picture>
</div>

### Hard Architectural Performance & Resource SLOs

| Stage / Metric | Target SLO | Enforcement Mechanism |
|---|---|---|
| **Plane-A Single Guard Compile + Safe-Dialect Gate + `--facts`** | `<= 120 ms` cold / `<= 50 ms` warm | `RLIMIT_CPU=5s`, CI regression gate |
| **Compiled `.wasm` Artifact Size** | `<= 64 KiB` (`65,536` bytes) | `caisson-verify` `CAISSON-WASM-004` hard cap |
| **Static Call-Graph Stack Ceiling (`--facts` DAG Sum)** | `<= 16 KiB` (`16,384` bytes) | `caisson-protocol::facts` `CAISSON-FACTS-005` |
| **Wasm Linear Memory Ceiling** | `<= 1 MiB` (`16` pages, zero `memory.grow`) | `caisson-verify` `CAISSON-WASM-003` / `004` |
| **Per-Request Fuel Budget & Worst-Case Linearity** | `<= 50,000` fuel, `Fuel(2N)/Fuel(N) <= 2.20x` | `wasmi` `consume_fuel(true)` (`OutOfFuel` -> fail-CLOSED) |
| **Authenticated Benign Cohort Replay** | `>= 10,000` samples, `0.0%` divergence | Parallel `rayon` replay in `caisson-verify::cohort` |
| **Structural PoV Mutants & Vacuity Killer** | `60..=200` mutants (`0` bypasses), `8/8` (`100%`) vacuity | Deterministic `ChaCha20Rng` in `caisson-verify::{pov,vacuity}` |

### Live Release Benchmarks (`caisson bench --iterations 100 --json`, `linux/x86_64`, `--release`)

Measured directly with `./target/release/caisson bench --iterations 100 --json` and `./target/release/caisson demo --json` (`152 ms` total end-to-end across all 3 foundry stages, 20,000 benign samples, 200 PoV mutants, 2 real RFC 9591 FROST 2-of-3 seals, `.bee` offline verification, and `BuildTrustBundle/v1` DSSE pinning):

| Benchmark Workload (`./target/release/caisson bench --iterations 100 --json`) | Measured p50 (p95) | Measured Throughput / Fuel / Ratio | Status |
|---|---:|---:|---|
| LangSec `.csn` Compile + Safe-Dialect Gate + `--facts` + Dual Wasm MVP Emit (`702 B` `.wasm`) | `275.94 us` (`298.52 us`) | `3,473 ops/sec` (`384 B` static stack) | PASS (`435x` faster than `120 ms` SLO) |
| `wasmparser` Pure-MVP & Import Allowlist Gate (`CAISSON-WASM-001..005`) | `15.48 us` (`27.74 us`) | `60,027 ops/sec` (`0` WASI imports) | PASS |
| Fuel-Metered `wasmi` `.bee` Guard Execution (`CVE-2026-41022`, fresh `Store`) | `6.55 us` (`6.66 us`) | `150,680 ops/sec` (`243` fuel / req) | PASS (`<= 50,000` fuel) |
| Fuel-Metered `wasmi` C7 Declassifier Parse-and-Re-Emit JCS (fresh `Store`) | `15.70 us` (`18.79 us`) | `49,642 ops/sec` (`8,274` fuel / req) | PASS (`<= 50,000` fuel, `0` imports) |
| Adversarial Scaling Linearity (`1 KiB..=16 KiB` across TLS / C7 / HTTP fixtures) | `1.000x` / `1.496x` / `1.985x` | Worst `1.985x` (peak `247` / `38,459` / `48,623` fuel) | PASS (`<= 2.20x` & `<= 50,000` fuel) |

### Workspace Test Suite (`cargo test --workspace --locked`)

| Crate | Tests Passed | Key Verified Properties |
|---|---:|---|
| `intentseal-verify` (`#![no_std]` + `alloc`) | `34 / 34` (`31 / 31` `#![no_std]`) | RFC 8785 JCS (`float_roundtrip`, UTF-16 key order, `MAX_JCS_DEPTH=128`), `IntentSeal/v1` golden vectors `1A-1C` (FROST, Ed25519, multisig), `proptest` fuzzers (`--no-default-features`) |
| `caisson-protocol` | `55 / 55` | Wire-contract golden vectors (`1A-1C`, `2`, `3`, `4B`, `4D`), `--facts` Kahn DAG / stack / barrier certifier, `.bee` tar bomb/symlink/traversal guards, `CaissonDeclassifierManifest/v1`, `FormalCertificateV1`, `SARIF 2.1.0`, `CycloneDX 1.6`, `EuCraIncidentBundleV1` |
| `caisson-dsl` | `40 / 40` | `.csn` & `.caisson.cpp` parsing, 8-rule safe-dialect SARIF rejection (`examples/unsafe_rejected/malicious_pointer_and_load.csn`), UTF-8/delimiter fuzzing, $O(n)$ regex rejection of backreferences/lookarounds, portable C++23 & dual pure-Wasm MVP emitters |
| `caisson-jail` | `38 / 38` | `ftlc.pin.toml` SHA-256 enforcement & third-party plugin ban, symlink/FIFO/`..`/`/etc/passwd`/`<linux/*>`/(dev, ino) TOCTOU rejection, `.o`/`.a`/`.so` artifact scrubbing, timeout & `RLIMIT_*` validation |
| `caisson-verify` | `51 / 51` | `wasmparser` MVP/import/`memory.grow`/`start`/global gate, stateless fuel-metered `wasmi` fail-CLOSED `OutOfFuel`, 0-bit dual-lineage parity, `8/8` vacuity killer + decoy auditor, `60..=200` PoV, `>=10,000` benign replay, `<=2.20x` linearity |
| `caisson-sign` | `32 / 32` | `0o600` Ed25519 key hygiene & small-order key rejection, real RFC 9591 FROST 2-of-3 `IntentSeal/v1` quorum gate (`NO_AI_AUTHORED_SPECS`, off-workstation OOB), `.bee` & C7 offline verifiers, `BuildTrustBundle/v1` DSSE pinning |
| `caisson-cli` | `26 / 26` | End-to-end live binary tests across all 11 subcommands (`init`, `compile`, `verify`, `forge-bee`, `forge-declassifier`, `verify-bee`, `verify-declassifier`, `doctor`, `demo`, `bench`, `seal`), symlink/macOS-`/tmp` hardening, DSSE pinning, and `BoresightPovSeedV1` |
| **Total Workspace** | **`276 / 276` PASS** | **`31 / 31` `#![no_std]` PASS · `#![forbid(unsafe_code)]` (7/7 crates) · `0` warnings across `fmt`, `clippy -D warnings`, `rustdoc`** |

---

## Unified 7-Tool `xonoxitron` Cybersecurity Suite

All seven repositories run **100% standalone** on Day 1 (offline-capable, zero mandatory SaaS) and compose seamlessly across the full AI inference, threat-intelligence, authorized offense, build, LangSec foundry, L7 capability, and Linux eBPF containment lifecycle over open wire contracts (`xonoxitron.metamorph.prior-art.v1`, `xonoxitron.caisson.pov-seed.v1`, `IntentSeal/v1`, `BuildTrustBundle/v1`, 16B `X-Caplock-Lineage`, `KillSignal/v1`, `ContainmentTrigger/v1`, `BeeShieldManifest`/`.bee`, `CaissonDeclassifierManifest/v1`, OCSF `ObservedEdgeV1`, OASIS SARIF 2.1.0, and CycloneDX 1.6). `ASMIE`, `BORESIGHT`, and `METAMORPH` operate strictly **outside** the deterministic zero-LLM Rust security TCB (`IRONFORGE`, `CAISSON`, `CAPLOCK`, `BULKHEAD`), and `METAMORPH` never signs production `IntentSeal/v1` specs (`NO_AI_AUTHORED_SPECS`):

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel & Authorized Offense (Outside Zero-LLM Defense TCB)"]
        AS["ASMIE (v0.4.1, MIT) - Bare-Metal Assembly/C99 LLM Substrate (2.9KB MCU to 671B MoE, :11434 Sidecar)"]
        BS["BORESIGHT (v0.6.0, MIT) - Offline Threat Intel, Recon, Int8 Vectors & SARIF/SBOM/OCSF Enricher"]
        MM["METAMORPH (v3.2.0, Apache-2.0) - Autonomous Zero-Day Research, Variant Hunting & PoV Factory"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Runtime Tax, 0 Runtime LLMs)"]
        IF["IRONFORGE (v0.4.0, Apache-2.0) - TR39/MCP context.lock, N-PR Datalog SBM/v1, ProofLock, BuildTrustBundle/v1"]
        CS["CAISSON (v0.1.1, Apache-2.0) - Dual-Lineage LangSec Foundry (Jailed FTLC + Clang-WASI, .bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["CAPLOCK (v0.4.0, Apache-2.0) - Cross-OS L7 Biscuit, FIDES (C,I) Taint, C7 Declassifiers, <50ms Epoch Kill"]
        BH["BULKHEAD (v0.4.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Airlock Min-Cut, RAM-KEV, .bee Watchdog"]
    end

    OP["Human Quorum (Out-of-Band FIDO2 / RFC 9591 FROST IntentSeal/v1)"]

    AS -->|"Embedded libasmie Submodule (ASPX Prefix, LoRA)"| BS
    AS -->|"Air-Gapped Local Sidecar (:11434)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1"| MM
    BS -->|"Curated CTI Packs & SARIF/SBOM Enrich"| IF
    BS -->|"CVE/KEV & Bypass PoV Seeds"| CS
    BS -->|"Offline KEV Catalog & OCSF Enrich"| BH
    BS -.->|"Offline MCP 2025-06-18 (Pinned behind Proxy)"| CL
    MM -->|"OASIS SARIF 2.1.0 Findings"| IF
    MM -->|"Untrusted PoV Seed (xonoxitron.caisson.pov-seed.v1)"| CS
    CL -.->|"Zero-Trust L7 Broker & FIDES Sandboxing"| AS
    CL -.->|"L7 Broker & FIDES Sandboxing"| MM
    MM -.->|"Authorized Purple-Team Chains & Stage H Detections"| BH

    OP -->|"IntentSeal/v1 (NO_AI_AUTHORED_SPECS)"| IF
    OP -->|"IntentSeal/v1 (FROST 2-of-3 Quorum)"| CS
    OP -->|"IntentSeal/v1 (Hop-0 Mandate & Policy)"| CL

    CS -->|"SBM/v1 + FormalCertificateV1 + CycloneDX 1.6 + SARIF"| IF
    IF -->|"BuildTrustBundle/v1 (Pinned MCP & C7 WASI Roots)"| CL
    IF -->|"BuildTrustBundle/v1 (ELF Build-IDs, Edges, KEV Map)"| BH
    CS -->|"Signed C7 Zero-Import WASI Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules (ttl<=14d)"| BH

    CL -->|"16B X-Caplock-Lineage + ContainmentTrigger/v1"| BH
    BH -->|"KillSignal/v1 (<50ms EpochTree Subtree Revoke)"| CL
    BH -->|"OCSF ObservedEdgeV1 & Sanitized Reproducers"| IF
    BH -->|"Signed EuCraIncidentBundleV1 + Reproducer"| CS
```

| Pillar | Repository | Version & License | Plane | Core Role |
| :-: | :--- | :---: | :--- | :--- |
| **0A** | ⚡ [**`xonoxitron/asmie`**](https://github.com/xonoxitron/asmie) | `v0.4.1` · MIT | Bare-Metal Local AI Inference Substrate | Pure multi-ISA assembly + freestanding ISO C99 LLM engine (`2.9 KB` Nano-MCU to `671B+` MoE, `2.39x` OpenBLAS, TurboQuant KV, MXFP4, DeltaNet, `.asml` LoRA, `ASPX` prefix, OpenAI/Ollama `:11434` sidecar, MCP `2025-06-18`, Linux sandbox, 6 zero-dep SDKs). Strictly outside the zero-LLM defense TCB; powers `BORESIGHT` submodule & air-gapped `METAMORPH`. |
| **0B** | 🎯 [**`xonoxitron/boresight`**](https://github.com/xonoxitron/boresight) | `v0.6.0` · MIT | Offline Threat-Intel, Recon & Enrich Plane | 100% local offline threat-intel, recon, Int8 vector retrieval & SARIF/SBOM/OCSF enricher powered natively by `ASMIE` (`15,316` H1 reports, `11` feeds, `6,354` CVEs, `1,863` KEV, `74,840` Int8 `ARAG v1` vectors, MCP `2025-06-18`, KEV/CTI/PoV seed & `xonoxitron.metamorph.prior-art.v1` exporter). |
| **0C** | 🦋 [**`xonoxitron/metamorph`**](https://github.com/xonoxitron/metamorph) | `v3.2.0` · Apache-2.0 | Autonomous Zero-Day Research & PoV Factory | 9-stage differential vulnerability-research, variant-hunting & authorized red/purple-team PoV factory (`M->H`, 16 fail-closed gates, 33 playbooks + `index.json`, PoC quarantine/lint, CVE 5.1 / CVSS 4.0 dossiers, 47-kind agent-trap bypass, multi-agent swarm) consuming air-gapped `ASMIE` (`:11434`) & `BORESIGHT` prior-art. Strictly outside the zero-LLM defense TCB (`NO_AI_AUTHORED_SPECS`). |
| **1** | 🔥 [**`xonoxitron/ironforge`**](https://github.com/xonoxitron/ironforge) | `v0.4.0` · Apache-2.0 | Pre-Deploy Build, Supply-Chain & Merge Control Plane | Pure Rust (`0` runtime LLMs): hermetic TR39/MCP `context.lock`, cumulative $N$-PR Flat-CSR Datalog `SBM/v1` ledger, Gate 3 `NO_AI_AUTHORED_SPECS` `ProofLock`, RFC 9591 FROST `IntentSeal/v1`, deterministic CycloneDX 1.6 SBOM, and signed EU CRA 2027 `BuildTrustBundle/v1`. |
| **2** | 🧱 [**`xonoxitron/caisson`**](https://github.com/xonoxitron/caisson) *(this repository)* | `v0.1.1` · Apache-2.0 | Out-of-Band LangSec `.bee` & C7 Declassifier Foundry | Out-of-band split-plane dual-lineage foundry (jailed `ftlc-caisson` + `--facts` certifier + 200-mutant PoV + outer Clang ASan/WASI MVP + `wasmparser` + FROST `IntentSeal/v1`) compiling signed `BULKHEAD` `EnvoyWasm` `.bee` shields and `CAPLOCK` C7 zero-import WASI declassifiers. |
| **3** | 🔐 [**`xonoxitron/caplock`**](https://github.com/xonoxitron/caplock) | `v0.4.0` · Apache-2.0 | Cross-OS L7 Capability, `FIDES` `(C,I)` Taint & Broker | Pure Rust (`0` runtime LLMs, `0` kernel drivers): `0.28 us` offline Biscuit tokens, single/batch `EBDP/v1`, `54 ns` `FIDES` `(C,I)` dynamic taint gate + pinned C7 declassifiers, `32 ns` wait-free epoch revocation + gossip sync, `5.67 GB/s` `CHeaT` tripwires, `140 ns` GCRA velocity breaker, hash-chained OCSF audit ledger, and keyless LLM/MCP broker. |
| **4** | ⚓ [**`xonoxitron/bulkhead`**](https://github.com/xonoxitron/bulkhead) | `v0.4.0` · Apache-2.0 | Linux eBPF CO-RE Sensing, Min-Cut, RAM-KEV & Forensics | Pure Rust + static eBPF CO-RE (`0` runtime LLMs, `0` Ring-0 kmods): 64B `CausalEdge` flight recorder (`48B` peak stack), `5-283 us` Airlock Dinic min-cut + Split-Isolation, `22 ms` cached ELF RAM-KEV, JIT-LLM malware sniffer, `.bee` admission/shadow-gate/`<10 ms` watchdog, `10.1M/s` SIEM compression, and `<24h` atomic EU CRA forensics. |

Related companion projects by [`@xonoxitron`](https://github.com/xonoxitron): [`bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio) · [`ebpf-sentinel`](https://github.com/xonoxitron/ebpf-sentinel)

---

## Documentation & Governance

- [llms.txt](llms.txt) - Coding-agent & LLM architecture, API, wire-contract, asset, and CLI index (`llmstxt.org`)
- [docs/BRAND_AND_SEO.md](docs/BRAND_AND_SEO.md) - Official CAISSON visual identity, WCAG AA/AAA Dark/Light palette, 8-SVG asset inventory, adaptive `<picture>` embeds, and GitHub SEO/SEM playbook
- [ARCHITECTURE.md](ARCHITECTURE.md) - Split-Plane Dual-Lineage topology, TCB boundaries, 4 first-party LangSec `FTLC_PLUGIN`s, `--facts` certifier, `wasmparser`/`wasmi` gates, and wire contracts
- [THREAT_MODEL.md](THREAT_MODEL.md) - 2027 autonomous offensive-agent 5-attack hardening matrix, FTLC security-caveat compliance matrix, and honest residual risks
- [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) - Local build, 5-minute workflow, `ftlc-caisson` Stage-2==Stage-3 build, Docker usage, and 7-tool suite composition
- [SECURITY.md](SECURITY.md) - Vulnerability disclosure policy, Private Vulnerability Reporting, TCB security scope, and EU CRA Article 14 SLAs
- [CONTRIBUTING.md](CONTRIBUTING.md) - Non-negotiable TCB rules (`#![forbid(unsafe_code)]`, `#![no_std]`, zero runtime LLMs, determinism) and PR verification gates
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) - Community standards (Contributor Covenant v2.1)
- [CHANGELOG.md](CHANGELOG.md) - Release history (`v0.1.0`, `v0.1.1`)

## Keywords

`LangSec` · `WebAssembly security` · `WASI` · `Proxy-Wasm` · `EnvoyWasm` · `virtual patching` · `CVE shielding` · `hard context split` · `prompt-injection declassifier` · `dual-lineage compilation` · `FTLC` · `wasmparser` · `wasmi` · `fuel metering` · `RFC 8785 JCS` · `RFC 9591 FROST` · `IntentSeal` · `SLSA` · `in-toto DSSE` · `EU CRA 2027` · `CycloneDX 1.6` · `SARIF 2.1.0` · `Rust security` · `AI agent security`

## License

Created by **Matteo Pisani ([@xonoxitron](https://github.com/xonoxitron))** · Licensed under the [Apache License, Version 2.0](LICENSE).
