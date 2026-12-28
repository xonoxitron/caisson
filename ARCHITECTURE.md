# CAISSON Architecture

## 1. Design Philosophy & Core Invariants

**CAISSON** is an out-of-band **Compiler-Verified LangSec Boundary-Guard & Zero-Syscall Declassifier Foundry**. It mathematically unifies two production defense primitives into a single bounded **LangSec Input Transducer** (`Untrusted Bytes -> {DENY(code) | Canonical Low-Entropy JCS}`):

1. **`BULKHEAD` RT-7 Post-Disclosure `EnvoyWasm` `.bee` Shields:** Temporary (`1..=14` day TTL) edge/mesh filters shielding disclosed public CVEs on non-Linux hosts, FaaS, closed-firmware gateways, and Envoy proxies without ever synthesizing dynamic code on production hosts.
2. **`CAPLOCK` C7 Hard-Context-Split Zero-Secret Declassifiers:** Zero-import, zero-egress Wasm MVP transducers that parse untrusted external bytes (HTTP, MCP tool responses, JSON payloads) and re-emit finite low-entropy RFC 8785 JCS enums across `CAPLOCK`'s Hard Context Split (`!(C=SECRET && I=UNTRUSTED)`).

CAISSON obeys five non-negotiable architectural invariants:

- **Zero Runtime LLMs in the TCB:** Every AST check, `--facts` proof, bytecode gate, fuel-metered execution, 0-bit parity check, vacuity kill, and cryptographic signature is 100% deterministic.
- **100% Safe Pure-Rust TCB (`#![forbid(unsafe_code)]`):** All seven workspace crates forbid `unsafe` code; [`crates/intentseal-verify`](crates/intentseal-verify) remains strictly `#![no_std]` + `alloc`.
- **Zero Unhardened Native FTLC ELFs in Production:** FTLC (`ftlc-caisson`) is treated strictly as untrusted high-speed Plane-A compute inside an ephemeral Linux namespace jail. Production deliverables are strictly pure Wasm MVP binaries verified by `wasmparser`, `wasmi`, and dual-lineage 0-bit equivalence.
- **Canonical Determinism (RFC 8785 JCS & `BTreeMap`):** Every hashed or signed artifact uses RFC 8785 JCS (`ryu-js 1.0`, `serde_json/float_roundtrip`), `blake3 1.8`, and `ed25519-dalek 2.2` `verify_strict`.
- **Hard Human Quorum Gate (`NO_AI_AUTHORED_SPECS`):** Publication requires a verified out-of-band `IntentSeal/v1` (`FROST_ED25519_SHA512` / `ED25519_THRESHOLD_MULTISIG`) committing to the WYSIWYS predicate summary and compiled artifact digest.

---

## 2. Split-Plane Dual-Lineage Topology & TCB Boundaries

```mermaid
flowchart LR
    subgraph PA["Plane A: Untrusted Compute (Ephemeral Linux Jail, 0 Keys, 0 Network)"]
        P1["caisson-dsl Safe-Dialect AST Gate (CAISSON-DSL-001..008) + Linear IR"]
        P2["Pinned ftlc-caisson (4 First-Party Plugins: re, json, wire, guard)"]
        P3["Pre-Stage Hardening (No Symlinks/FIFOs/.. or linux/* Headers, (dev,ino) TOCTOU)"]
        P4["Post-Run Scrubbing (Forbid .o, .a, .so, .dylib, .dll) + Dual Wasm Emit"]
        P3 --> P1 --> P2 --> P4
    end

    subgraph PB["Plane B: Pure-Rust Safe TCB (Zero Unsafe, Airgapped Signer)"]
        B1["caisson-protocol::facts (--facts DAG, 0 syscall, 0 alloc, <=16KiB, -O0/-O3)"]
        B2["caisson-verify::wasm_gate (wasmparser Pure MVP, Import Allowlist, <=64KiB)"]
        B3["caisson-verify::runtime (Stateless Fuel-Metered wasmi <=50k, Fail-Closed JCS)"]
        B4["caisson-verify (0-Bit Dual-Lineage, 60..200 PoV, 8/8 Vacuity, 10k Benign, <=2.2x)"]
        B5["intentseal-verify (no_std FROST 2-of-3 OOB Quorum, NO_AI_AUTHORED_SPECS)"]
        B6["caisson-sign (Airgapped Ed25519, 0600 Keys, .bee Tar, C7 Manifest, DSSE)"]
        B1 --> B2 --> B3 --> B4 --> B5 --> B6
    end

    PA -->|"Portable C++23 + Dual Wasm MVP + facts.json + SBM/v1"| B1
```

### Trusted Computing Base (TCB) Isolation Matrix

| Component | Trust Level | Isolation & Memory-Safety Boundary | Signing Key Access |
|---|---|---|---|
| **`intentseal-verify`, `caisson-protocol`, `caisson-dsl`, `caisson-jail`, `caisson-verify`, `caisson-sign`, `caisson-cli`** | **IN TCB** | 100% Pure Safe Rust (`#![forbid(unsafe_code)]`; `#![no_std]` + `alloc` for `intentseal-verify`), `BTreeMap` + RFC 8785 JCS (`ryu-js 1.0`), `ed25519-dalek 2.2` `verify_strict`. | **Plane-B `caisson-sign` ONLY** (`Zeroizing` seeds, `0o600` atomic key files). |
| **`wasmi` 2.0 (Deterministic Fuel-Metered Verifier Runtime)** | **IN TCB (Sandboxed Executor)** | Pure-Rust Wasm interpreter with `deterministic`, `validate`, and `consume_fuel(true)` (`<= 50,000` fuel, `<= 1 MiB` memory, fresh `Store` per request). | None. |
| **`ftlc-caisson` (Pinned FTLC + 4 First-Party `FTLC_PLUGIN`s)** | **OUTSIDE TCB (Untrusted Compute)** | Memory-unsafe non-PIE C++23 compiler -- always executed inside ephemeral Linux `unshare` (`user/net/pid/ipc/mount`) + `prlimit` + kill/reap timeout jail with SHA-256 binary pin verification (`plugins/ftlc.pin.toml`). | **STRICTLY ZERO.** |
| **`clang++` (Outer Native ASan/UBSan/libFuzzer + `wasm32-wasi` MVP)** | **OUTSIDE TCB (Independent 2nd Lineage)** | Executed inside the same ephemeral compiler jail; outputs cross-checked bit-for-bit against the primary lineage and `wasmparser`. | **STRICTLY ZERO.** |
| **Compiled `.wasm` `.bee` Shield / C7 Declassifier** | **UNTRUSTED AT RUNTIME** | Bounded mathematical function inside linear memory; outer Rust host validates every C7 JCS output against a finite schema and fails CLOSED on any trap or `OutOfFuel`. | **STRICTLY ZERO.** |

---

## 3. Workspace Crate Dependency Graph

```mermaid
flowchart TD
    CLI["caisson-cli (bin: caisson - 11 subcommands)"]
    DSL["caisson-dsl (LangSec parser, safe-dialect gate, IR, C++23, dual Wasm MVP)"]
    JAIL["caisson-jail (Plane-A pin, staging, unshare/prlimit sandbox, mock/live)"]
    VFY["caisson-verify (wasmparser gate, wasmi fuel runtime, dual-lineage, PoV, vacuity, cohort, linearity)"]
    SIGN["caisson-sign (0600 keys, FROST IntentSeal/v1 quorum, .bee/C7 packager, DSSE)"]
    PROTO["caisson-protocol (wire schemas, --facts certifier, .bee tar, SBM, ProofLock, SARIF, CycloneDX)"]
    ISV["intentseal-verify (no_std + alloc, RFC 8785 JCS, FROST/Ed25519 verify_strict)"]

    CLI --> DSL
    CLI --> JAIL
    CLI --> VFY
    CLI --> SIGN
    CLI --> PROTO
    CLI --> ISV
    DSL --> PROTO
    JAIL --> PROTO
    VFY --> PROTO
    SIGN --> PROTO
    SIGN --> ISV
    PROTO --> ISV
```

---

## 4. Deep Engine Specifications

### 4.1 Plane-A Frontend, Safe-Dialect Gate & First-Party LangSec `FTLC_PLUGIN`s (`caisson-dsl` + `caisson-jail` + `plugins/`)

1. **Four Audited First-Party `FTLC_PLUGIN`s (`plugins/src/`):** Statically fused via reproducible `stage2 == stage3` build (`plugins/build-ftlc-caisson.sh`) and SHA-256-pinned in `plugins/ftlc.pin.toml` (`allow_third_party_plugins = false`; dynamic or repo-supplied plugins disabled at compile time):
   - `caisson_re.cpp` -- $O(n)$ ReDoS-free byte-regex compiler rejecting backreferences (`\1`..`\9`) and lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`).
   - `caisson_json.cpp` -- Zero-allocation RFC 8259 streaming JSON validator and RFC 8785 JCS serializer (`max_depth <= 16`, rejecting unescaped control chars, duplicate keys, and trailing garbage).
   - `caisson_wire.cpp` -- Zero-copy bounds-checked protocol wire parser (`caisson::Slice<const uint8_t>`, `caisson::WireCursor`) for TLS `ClientHello`, HTTP/1.1 framing, and TLV/varint bounds.
   - `caisson_guard.cpp` -- Whole-program safe-dialect AST `check()`, directive path-escape/OS-header guard, decoy auditor, and portable C++23 + `SBM/v1` `emit()`.
2. **8-Rule Safe-Dialect AST Gate (`crates/caisson-dsl/src/dialect.rs`):** Enforces `CAISSON-DSL-001` through `CAISSON-DSL-008` without short-circuiting and emits OASIS SARIF 2.1.0 diagnostics:
   - `CAISSON-DSL-001`: Raw pointer arithmetic, `reinterpret_cast`, `const_cast`, C-style casts.
   - `CAISSON-DSL-002`: Dynamic heap/stack allocation (`malloc`, `calloc`, `realloc`, `free`, `new`, `delete`, `alloca`, VLAs, `std::vector`/`std::string`).
   - `CAISSON-DSL-003`: `union` type punning and unchecked `memcpy`/`memmove`/`memset`/`strcpy` outside `caisson::Slice`.
   - `CAISSON-DSL-004`: Inline `asm`/`__asm`, `setjmp`/`longjmp`, C++ exceptions (`throw`/`try`/`catch`), `goto`, raw `syscall()`.
   - `CAISSON-DSL-005`: `fnptr_unchecked` and raw function-pointer declarators/casts `(*)(...)`.
   - `CAISSON-DSL-006`: Path traversal (`..`), absolute paths, backslashes, symlinks, NUL bytes, and `<linux/*>`/`<sys/*>`/`<asm/*>` headers in `#include`/`#embed`/`__load`/`__import`.
   - `CAISSON-DSL-007`: Call-graph recursion or mutual-recursion cycles.
   - `CAISSON-DSL-008`: Hardcoded decoy magic literals (`User-Agent:`, static IPv4s, scanner names, test sentinels).
3. **Ephemeral Compiler Jail (`crates/caisson-jail`):**
   - Pre-stage input hardening rejects symlinks, FIFOs/sockets/devices, `..`, absolute paths, forbidden OS headers, files `> 1 MiB`, and Unix `(dev, ino)` TOCTOU swaps.
   - Live Linux sandbox wraps execution in `unshare --user --map-root-user --net --pid --ipc --mount --fork` + `prlimit` (`RLIMIT_AS=1GiB`, `RLIMIT_CPU=5s`, `RLIMIT_FSIZE=32MiB`, `RLIMIT_NPROC=16`, `RLIMIT_NOFILE=64`) + kill/reap wall timeout (`10 s`) + `env_clear()`.
   - Post-run output scrubber (`scrub_output_directory`) hard-rejects `.o`, `.a`, `.so`, `.dylib`, and `.dll` object artifacts (preventing FTLC `-c` source/macro leakage).
   - Cross-OS `JailMode::Mock` preserves every pre-stage, pin, resource-policy, and artifact-scrubbing check cleanly on macOS and hosts without `ftlc`/`clang`.

### 4.2 Static `--facts` Closed-World Certifier (`crates/caisson-protocol/src/facts.rs`)

Evaluates `CaissonFactsReportV1` (`-O3` and optional `-O0` baseline) and fails closed on any violation across six SARIF-mapped invariants (`CAISSON-FACTS-001..006`):

| Rule ID | Static Invariant | Hard Ceiling / Requirement |
|---|---|---|
| `CAISSON-FACTS-001` | Zero syscalls | Every reachable function has `syscall == None` |
| `CAISSON-FACTS-002` | Zero heap allocation | Every reachable function has `allocates == None` |
| `CAISSON-FACTS-003` | Zero exceptions / Wasm EH | Every reachable function has `may_throw == None` |
| `CAISSON-FACTS-004` | Acyclic call graph | Kahn topological sort over `calls[]` visits `100%` of functions (zero cycles) |
| `CAISSON-FACTS-005` | Bounded stack & indirect dispatch | Longest-path DAG stack sum `<= 16,384` bytes; `fnptr_table.len() <= 16` |
| `CAISSON-FACTS-006` | `-O0` vs `-O3` barrier preservation | Every `-O0` `is_barrier == true` function survives `-O3` (`ir_after > 0 || inlined`) |

### 4.3 Plane-B Verification & Bytecode Gate (`crates/caisson-verify`)

1. **Pure-Rust `wasmparser` Bytecode Gate (`wasm_gate.rs`, `CAISSON-WASM-001..005`):**
   - Validates strictly against `WasmFeatures::MVP` -- rejecting SIMD, relaxed-SIMD, tail calls, Wasm EH/tag sections, threads/atomics, GC, reference types, multi-memory, bulk-memory, memory64, and multi-value extensions (`CAISSON-WASM-001`).
   - Enforces import allowlists (`CAISSON-WASM-002`): **0 imports** for `CaplockC7Declassifier`; **0 imports or `env.{proxy_get_buffer_bytes, proxy_get_header_map_value, proxy_send_local_response, proxy_continue_stream, proxy_log}` ONLY** for `BeeShieldEnvoyWasm`. Every `wasi_snapshot_preview1.*` import is rejected.
   - Bans `Operator::MemoryGrow` across all function bodies (`CAISSON-WASM-003`).
   - Enforces module size `<= 65,536` bytes (`64 KiB`) and bounded linear memory `<= 16` pages (`1 MiB`) (`CAISSON-WASM-004`).
   - Bans `start` sections and mutable exported globals (`CAISSON-WASM-005`) to guarantee stateless per-request execution.
2. **Minimal Audited C ABI Shims (`plugins/shims/`):**
   - `proxy_wasm_v021_shim.c` (`BULKHEAD` `EnvoyWasm`): exports `proxy_abi_version_0_2_1` and `proxy_on_downstream_data`, calling only allowlisted `proxy_get_buffer_bytes` + `proxy_send_local_response` around `caisson_inspect_frame(ptr, len) -> u32`.
   - `declassifier_reactor_shim.c` (`CAPLOCK` C7): exports `caisson_abi_v1() -> 1` and `caisson_transduce(in_ptr, in_len, out_ptr, out_cap) -> i32` with **0 imports**.
3. **Stateless Fuel-Metered `wasmi` Executor (`runtime.rs`):**
   - Creates a fresh `wasmi::Store` per request (`consume_fuel(true)`, `store.set_fuel(max_fuel)` with `max_fuel <= 50,000`), guaranteeing zero cross-request state leakage.
   - `Trap::OutOfFuel` and memory OOB traps **always fail CLOSED** to `DENY`.
   - For C7 declassifiers (`eval_c7_declassifier`), the pure-Rust host extracts the output slice and **re-validates every field strictly against `DeclassifierSchemaSpec` + RFC 8785 JCS canonicalization** (`validate_and_reemit_jcs`) -- zero raw untrusted bytes ever cross the Hard Context Split.
4. **Adversarial & Dual-Lineage Gates (`dual_lineage.rs`, `pov.rs`, `vacuity.rs`, `cohort.rs`, `linearity.rs`):**
   - **0-Bit Dual-Lineage Oracle (`CAISSON-VERIFY-001`):** Runs `primary_wasm` and `secondary_wasm` across PoV + adversarial + benign inputs and demands `0` bit divergences.
   - **Structural PoV Mutation Harness (`60..=200` variants, `ChaCha20Rng`):** Domain-aware mutations for TLS ClientHello, HTTP/1.1 smuggling (CL.TE, TE.CL, duplicate CL, bare CR/LF, obs-fold), and C7 MCP JSON (prompt injection, duplicate keys, deep nesting, control chars, enum violations), optionally seeded by `BoresightPovSeedV1` (`xonoxitron.caisson.pov-seed.v1`) -- requires `0` bypasses.
   - **8-Family Vacuity Killer (`vacuity.rs`):** Exercises all 8 synthetic fault-mutant families (`AlwaysAllowBypass`, `AlwaysDenyFailClosedAll`, `InvertedVerdict`, `DropLengthCeiling`, `DropProtocolHeaderCheck`, `RelaxBoundaryLimitOffByOne`, `AllowTrailingOrSmuggledPayload`, `WeakenContentDenyOrEnumFilter`) requiring `8/8` (`100.0%`) killed, paired with the magic-literal decoy auditor.
   - **Parallel Benign Cohort Replay (`cohort.rs`):** `rayon` parallel replay of `>= 10,000` authenticated benign samples requiring `0.0%` divergence and 0-bit dual-lineage parity on every sample.
   - **Adversarial Linearity Proof (`linearity.rs`):** Scaling probes at `1 KiB`, `2 KiB`, `4 KiB`, `8 KiB`, `16 KiB` requiring `max Fuel(2N)/Fuel(N) <= 2.2x` and `Fuel(L_max) <= 50,000`.

### 4.4 Airgapped Signer, Publication Quorum Gate & Packager (`crates/caisson-sign`)

- **Key Hygiene (`keys.rs`):** `Zeroizing` Ed25519 seeds, atomic `0o600` file persistence refusing leaf/dangling symlinks, strict key loader rejecting non-regular files and small-order/non-canonical Edwards curve points.
- **Out-of-Band Publication Quorum (`quorum.rs`):** Enforces `NO_AI_AUTHORED_SPECS` via `#![no_std]` `intentseal-verify` (`TIER_0_QUORUM`, `FROST_ED25519_SHA512` / `ED25519_THRESHOLD_MULTISIG`, `oob_verified == true`, approved off-workstation device attestation prefixes `oob-ios-secure-enclave`, `oob-android-strongbox`, `oob-fido2-screen-token`, `oob-yubikey-bio`; unconditionally rejecting `host-tpm`, `local-touchid`, `workstation`, `browser-webauthn`), and checks `target.constraint_digest == blake3(JCS(constraints))` plus WYSIWYS artifact/spec digest binding.
- **Packaging (`package.rs`):** Produces deterministic 2-entry `.bee` tar archives (`manifest.json` + `<artifact_path>`, enforcing `CVE-YYYY-NNNN+`, non-future `disclosure_date`, `1 <= ttl_days <= 14`, `max_benign_divergence_pct == 0.0`, `max_cpu_overhead_pct <= 5.0`, `watchdog_detach_ms <= 10`), signed `CaissonDeclassifierManifest/v1`, `FormalCertificateV1` (`"caisson-dual-lineage-v1"`), `ProofLockV1`, `CycloneDX 1.6` SBOM, and updated `BuildTrustBundle/v1` DSSE PAE envelopes.

---

## 5. Locked Cross-Suite Wire Contracts

CAISSON introduces zero breaking changes to the shared wire contracts and verifies byte-exact golden vectors across all siblings:

| Contract | Exact Schema / Media Type & Domain Sep | Producer -> Consumer |
|---|---|---|
| **`IntentSeal/v1`** | `"intentseal/v1"` · `b"intentseal/v1\0"` (`#![no_std]` `intentseal-verify`) | Human Quorum -> `CAISSON`, `IRONFORGE`, `CAPLOCK` |
| **`BeeShieldManifest` / `.bee`** | `"bulkhead.bee.manifest/v1"` · `b"bulkhead.bee.manifest/v1\0"` · `application/vnd.bulkhead.bee.v1+tar` | `CAISSON` -> `BULKHEAD v0.4.0` (`bulkhead shield verify --capsule --allow-envoy-wasm`) |
| **`CaissonDeclassifierManifest/v1`** | `"caisson.declassifier.manifest/v1"` · `b"caisson.declassifier.manifest/v1\0"` (`pin_uri: "caisson://declassifier/<id>"`) | `CAISSON` -> `CAPLOCK v0.4.0` & `IRONFORGE v0.4.0` |
| **`BuildTrustBundle/v1`** | `_type: "https://in-toto.io/Statement/v1"` · `predicateType: "https://ironforge.dev/BuildTrustBundle/v1"` · DSSE `application/vnd.in-toto+json` | `CAISSON` <-> `IRONFORGE` -> `CAPLOCK` & `BULKHEAD` |
| **`ProofLockV1` & `FormalCertificateV1`** | `"ironforge.proof.lock/v1"` (`b"ironforge-prooflock/v1\0"`) · `"ironforge.formal-cert/v1"` (`b"ironforge-proof-cert/v1\0"`, `"caisson-dual-lineage-v1"`) | `CAISSON` -> `IRONFORGE v0.4.0` Gate 3 |
| **`SBM/v1`** | `"ironforge.sbm/v1"` (`CAISSON_LANGSEC_GUARD`, `CAISSON_C7_DECLASSIFIER`) | `CAISSON` -> `IRONFORGE v0.4.0` Gate 2 Datalog (`--extra-sbm`) |
| **`BoresightPovSeedV1`** | `"xonoxitron.caisson.pov-seed.v1"` (strictly untrusted PoV seed, never a spec) | `BORESIGHT v0.6.0` / `METAMORPH v3.2.0` -> `CAISSON` |
| **`EuCraIncidentBundleV1`** | `"bulkhead.eu_cra.incident_bundle/v1"` (`b"bulkhead.eu_cra.incident_bundle/v1\0"`) | `BULKHEAD v0.4.0` -> `CAISSON` |
| **`LineageTaintV1` & `ContainmentTriggerV1`** | 16B `X-Caplock-Lineage` (`SipHash-2-4`) · `"containment_trigger/v1"` (`b"containment_trigger/v1\0"`) | `CAPLOCK` <-> `BULKHEAD` (shared codecs in `caisson-protocol`) |
| **`CycloneDX 1.6` & `SARIF 2.1.0`** | `cyclonedx-1.6://blake3:...` · `https://json.schemastore.org/sarif-2.1.0.json` | `CAISSON` -> `IRONFORGE` / `BORESIGHT` / GitHub Code Scanning |

---

## 6. Unified 9-Pillar `xonoxitron` Cybersecurity Suite

**`🏗️ CAISSON`** is Pillar 2 (Watertight LangSec Parser & Wasm Sandbox Foundry) of the Unified 9-Pillar `xonoxitron` Cybersecurity Suite. Every pillar runs 100% standalone on Day 1 with 0% functional overlap; `⚡ ASMIE` (`v0.5.0`), `🎯 BORESIGHT` (`v0.6.0`), `💀 METAMORPH` (`v3.2.0`), and `🛡️ BOUNTY-REPORT-STUDIO` (`v1.3.0`) operate strictly outside the zero-LLM deterministic Rust defense TCB (`🔥 IRONFORGE`, `🏗️ CAISSON`, `🔐 CAPLOCK`, `⚓ BULKHEAD`, `🧱 SHEARWALL`), and `METAMORPH` never signs production `IntentSeal/v1` specs (`NO_AI_AUTHORED_SPECS`). See the [9-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md) for 6 ready-to-run cross-repo architectures:

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel, Authorized Offense & Disclosure (Outside Zero-LLM Defense TCB)"]
        AS["⚡ ASMIE (v0.5.0, MIT) - Bare-Metal Assembly/C99 LLM Inference Engine (2.9 KB MCU to 671B MoE)"]
        BS["🎯 BORESIGHT (v0.6.0, MIT) - Offline Threat Intel, Int8 Vector Search & SARIF/SBOM/OCSF Enricher"]
        MM["💀 METAMORPH (v3.2.0, Apache-2.0) - Autonomous Zero-Day Research & PoV Factory"]
        BRS["🛡️ BOUNTY-REPORT-STUDIO (v1.3.0, MIT) - Zero-Dep Offline Bug Bounty & Disclosure Workbench"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Runtime Tax, 0 Runtime LLMs)"]
        IF["🔥 IRONFORGE (v0.4.0, Apache-2.0) - TR39/MCP context.lock, Datalog SBM/v1 & ProofLock Foundry"]
        CS["🏗️ CAISSON (v0.1.1, Apache-2.0) - Watertight LangSec Parser & Wasm Sandbox Foundry (.bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense & Hardening Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["🔐 CAPLOCK (v0.4.0, Apache-2.0) - Cross-OS L7 Biscuit Proxy, FIDES Taint & Keyless LLM/MCP Broker"]
        BH["⚓ BULKHEAD (v0.4.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Dinic Min-Cut & RAM-KEV"]
        SW["🧱 SHEARWALL (v0.1.0, Apache-2.0) - Silicon-to-Supercluster Dynamic Hardening, Probe & 55-Reg Oracle"]
    end

    OP["Out-of-Band Human Quorum (FIDO2 / RFC 9591 FROST 2-of-3 IntentSeal/v1)"]

    AS -->|"Native Submodule & Air-Gapped Sidecar (:11434)"| BS
    AS -->|"Air-Gapped Local Sidecar (:11434)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1"| MM
    BS -->|"KEV-Enriched SARIF 2.1.0"| BRS
    MM -->|"OASIS SARIF 2.1.0 Findings"| IF
    MM -->|"Untrusted PoV Seed (xonoxitron.caisson.pov-seed.v1)"| CS
    BS -->|"Curated CTI Packs & SARIF/SBOM Enrich"| IF
    BS -->|"CVE/KEV & Bypass PoV Seeds"| CS
    BS -->|"Offline KEV Catalog & OCSF Enrich"| BH
    SW -->|"SARIF 2.1.0 Posture Findings"| BS

    OP -->|"IntentSeal/v1 (NO_AI_AUTHORED_SPECS)"| IF
    OP -->|"IntentSeal/v1 (FROST 2-of-3 Quorum)"| CS
    OP -->|"IntentSeal/v1 (Hop-0 Mandate & Policy)"| CL
    OP -->|"IntentSeal/v1 (Silicon eFuse / SL5 Locks)"| SW

    SW -->|"ironforge.toml / caplock.toml / bulkhead-hardening.toml"| IF
    SW -->|"Starter LangSec .csn Guards"| CS
    SW -->|"caplock.toml & T4 Landlock Profiles"| CL
    SW -->|"eBPF-Safe KSPP & CAP_BPF Scoping"| BH
    CS -->|"SBM/v1 + FormalCertificateV1 + CycloneDX 1.6"| IF
    IF -->|"BuildTrustBundle/v1 (Pinned MCP & C7 WASI Roots)"| CL
    IF -->|"BuildTrustBundle/v1 (ELF Build-IDs, Edges, KEV Map)"| BH
    CS -->|"Signed C7 Zero-Import WASI Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules (ttl<=14d)"| BH
    CL <-->|"16B X-Caplock-Lineage / KillSignal/v1 / ContainmentTrigger/v1"| BH
    BH -->|"OCSF ObservedEdgeV1 & EuCraIncidentBundleV1"| IF
    BH -->|"Signed EuCraIncidentBundleV1 + Reproducer"| CS
```

### Hard Scope Exclusions (Anti-Creep Boundaries)

CAISSON explicitly refuses to expand into:
- An interactive ad-hoc AI agent C++23 runner (compiler-RCE trap; belongs in `CAPLOCK` MCP sandboxes).
- A legacy enterprise native ELF build system for OpenSSL/Envoy/PostgreSQL (compiler-equivalence paradox and unhardened native ELF risk).
- A polymorphic native ELF Moving Target Defense engine (breaks reproducible SLSA single-digest `BuildTrustBundle/v1` and ships non-PIE binaries).
- An on-host runtime patch synthesizer (violates `BULKHEAD` RT-7 / RT-10).
