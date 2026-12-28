# Changelog

All notable changes to **CAISSON** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-28

### Added (P0/P1 Audit Fixes, Genuine IR-vs-Wasm Differential Verifier, Zero-Dep Stdio MCP Server, 8-Template Protocol Shield Library & Zero-JS HTML Reports)

- **Genuine IR-vs-Wasm Dual-Lineage Differential Verifier (`caisson-dsl::ir_eval`, `caisson-verify`, `caisson-protocol`):**
  - Added an independent pure-Rust Direct IR Abstract Interpreter (`crates/caisson-dsl/src/ir_eval.rs`) evaluating `TransducerIr` directly without Wasm codegen.
  - Added `DualLineageMode::NativeIrAndWasm` and `check_ir_vs_wasm_equivalence`: Plane-B native verification now cross-checks the independent Direct IR Interpreter against the compiled Wasm MVP bytecode executed in `wasmi` (zero rubber-stamping; catches shared Wasm codegen or fuel bugs immediately).
  - Upgraded `build_http_smuggling_checker` in `crates/caisson-dsl/src/wasm_codegen.rs` with a zero-overshoot 16-byte word-pair SWAR scanner + single-load `i32.load16_u == 0x0A0D` CRLF validation + loop-fused short-literal traversal matching, cutting 8 KiB HTTP smuggling peak fuel by **26.5%** (`48,623 -> 35,724` fuel, `1.972x <= 2.20x`).
- **Real Recursive-Descent `.caisson.cpp` Parser & Rich Caret Diagnostics (`caisson-dsl`, `caisson-cli`):**
  - Replaced substring heuristics in `.caisson.cpp` parsing with a full structural recursive-descent C++23 parser (`crates/caisson-dsl/src/cpp_parser.rs`) that strips comments/strings properly and fails closed on unrecognized C++ constructs.
  - Added exact `file:line:col` caret diagnostics (`format_diagnostic_snippet`) rendered in human mode on `caisson compile` AND emitted under `CAISSON-DSL-000` in `check.sarif`.
- **Non-Silent `ForbidTrailingBytes` Across All 8 Protocol Domains (`caisson-protocol`, `caisson-dsl`, `caisson-verify`):**
  - Added native framing rules `json_frame`, `mqtt_packet_frame`, `dns_packet_frame`, `modbus_tcp_frame`, and `length_prefixed_frame` across parser, IR, Direct IR Interpreter, Wasm MVP codegen, C++23 codegen, PoV mutators, and 8-family vacuity killer.
  - Enforced `ForbidTrailingBytes` genuinely across ALL protocols (HTTP/1.1 `Content-Length` & chunked, JSON-RPC/MCP, MQTT varint, DNS RFC 1035, Modbus TCP MBAP, TLS ClientHello, length-prefixed, and fixed-offset binary) and rejected orphan `forbid_trailing_bytes` rules with no framing semantics.
- **Fail-Closed Plane-A Jail & Explicit Lineage Selection (`caisson-jail`, `caisson-cli`):**
  - Eliminated silent empty-Wasm fallback in `JailMode::Live`; added `compile_portable_cpp_with_clang_wasm` and `--lineage native|ftlc|clang` on `caisson compile` so missing external toolchains fail closed with clear guidance unless `--lineage native` is explicitly chosen.
- **Full `SHEARWALL v0.2.0` Native Interoperability (`caisson-cli`, `caisson-verify`):**
  - Added `--cve-id`, `--disclosure-date`, and `--target-purl` overrides on `caisson forge-bee` and schema-generic C7 duplicate-key vacuity probes so exact `SHEARWALL v0.2.0` `caisson-guard.csn` and `caisson-declassifier.csn` specs compile, verify, and forge cleanly with `RC=0`.
- **Native Zero-Dep Stdio JSON-RPC 2.0 MCP Server (`caisson mcp`):**
  - Pure-stdlib `#![forbid(unsafe_code)]` stdio MCP server (`2025-11-25` / `2025-06-18`, 1 MiB bounded line reads, NUL rejection, strict `--workspace-root` path confinement) exposing **7 tools** (`compile_csn`, `verify_wasm_shield`, `fuzz_differential`, `forge_bee`, `forge_declassifier`, `list_templates`, `inspect_ftlc_invariants`) and `caisson://` resources (`invariants`, `templates`, `templates/<slug>`).
- **8-Template Built-In Protocol Shield Library, `caisson test`, Stage D `caisson demo` & Zero-JS HTML+SVG Reports:**
  - Added `caisson init --template http1-guard|jsonrpc-mcp|mcu-httpd|mqtt|dns|tls-sni|modbus|c7-declassifier` (`--list-templates`), including **`mcu-httpd`** (`3,550 B <= 4 KiB` Wasm MVP, `1` page = `64 KiB`, `0` WASI imports, zero heap for Tier-0 ESP32/STM32/RP2040 devices) and **`jsonrpc-mcp`**.
  - Added `caisson test <SPEC> --payload/--payload-hex [--expect allow|deny]` for live single-payload IR-vs-Wasm parity checking.
  - Added Stage D to `caisson demo` demonstrating live differential fuzzing (`84` cases, `0` divergences) and CL.TE / trailing-byte / traversal smuggling rejection inside `3,550 B` `mcu-httpd`.
  - Added standalone zero-JS Dark/Light HTML+SVG LangSec Verification Reports (`caisson verify --html <PATH>`).
- **CI/CD & Repo Hygiene Hardening (`scripts/check_repo.py`, `.github/workflows/`):**
  - Added `scripts/check_repo.py --strict-security` and pinned 100% of GitHub Actions workflows to 40-char Node-24 commit SHAs with `persist-credentials: false`, `ubuntu-24.04`, and live CLI+MCP smoke checks.

### Verification & Release Benchmarks (`v0.2.0`)

- **Tests:** **`289 / 289`** workspace tests passing (`intentseal-verify` 34 [`31 / 31` `#![no_std]`], `caisson-protocol` 55, `caisson-dsl` 44, `caisson-jail` 38, `caisson-verify` 52, `caisson-sign` 32, `caisson-cli` 34; `0` failed, `0` warnings across `fmt`, `clippy -D warnings`, `rustdoc`, and `scripts/check_repo.py --strict-security`).
- **Live `--release` Benchmarks (`linux/x86_64`, `caisson bench --iterations 100 --json` & `demo --json`):** `283.58 us` p50 compile + dual Wasm MVP emit (`2,933 ops/sec`), `15.91 us` p50 `wasmparser` gate (`60,070 ops/sec`), `6.83 us` p50 `wasmi` `.bee` TLS guard (`139,843 ops/sec`, `243` fuel), `16.57 us` p50 `wasmi` C7 JCS declassifier (`52,837 ops/sec`, `8,274` fuel), worst-case `1..=16 KiB` linearity `1.972x <= 2.20x` (`1.000x` TLS / `1.496x` C7 / `1.972x` HTTP at `35,724` peak fuel), and `157 ms` full 4-stage `caisson demo --json`.

## [0.1.1] - 2026-12-27

### Added (Enterprise Brand Identity, Adaptive Vector SVG Suite & SEO/SEM Polish)

- **Official `CAISSON` Visual Brand Palette & 8 Bespoke Vector SVGs (`assets/`):**
  - Codified CAISSON's WCAG 2.1 AA/AAA Dark (`#0B1117` Deep Obsidian, `#131C26` Chamber Slate, `#1F2D3D` Grid Hairline) & Light (`#FFFFFF` Crisp Porcelain, `#F6F8FA` Technical Mist, `#D0D7DE` Hairline) color system anchored by Copper-Brick (`#E05A2B` / `#C2410C`), Molten Forge Amber (`#F59E0B` / `#B45309`), LangSec Wasm Cyan (`#22D3EE` / `#0E7490`), and Certified Emerald (`#10B981` / `#047857`) with zero external font fetches.
  - Added 8 regular-file, XML-validated vector SVGs in `assets/`: `caisson-logo.svg` (`512x512` pressurized Caisson chamber + dual-lineage LangSec prism + Wasm hexagon lock), `caisson-banner-{dark,light}.svg` (`1280x360` adaptive GitHub hero banners with 5 measured KPI pills), `caisson-arch-{dark,light}.svg` (`1200x520` Split-Plane Dual-Lineage schematic), `caisson-benchmarks-{dark,light}.svg` (`1200x440` `--release` latency KPIs & `1..16 KiB` linearity bar chart), and `caisson-social-preview.svg` (`1280x640` 2:1 OpenGraph preview).
- **Brand, Visual System & SEO/SEM Playbook (`docs/BRAND_AND_SEO.md`):**
  - Documented official brand thesis, full Dark/Light hex/RGB/WCAG contrast ratio table, `shields.io` badge hex mapping, offline typography rules, 8-SVG asset inventory with `<picture>` snippets, 7 high-intent SEO/SEM keyword clusters (LangSec, WASI/Wasm security, Envoy Proxy-Wasm, FTLC, AI agent prompt-injection declassifiers, EU CRA 2027, FROST quorum, SLSA), exact GitHub description & 20 topics rationale, and verified headline proof points.

### Changed

- **Adaptive `README.md` Hero, Architecture & Benchmarks:**
  - Upgraded `README.md` to `xonoxitron`'s flagship `<picture>` adaptive dark/light hero banner, palette-matched `flat-square` status/safety/version badges (`#E05A2B`, `#22D3EE`, `#10B981`, `#0B1117`), embedded adaptive Split-Plane Architecture and Release Telemetry benchmark SVGs, linked `docs/BRAND_AND_SEO.md` and `llms.txt`, and tightened SEO/SEM phrasing with zero `U+2014` em-dashes.
- **Version Sync (`0.1.0 -> 0.1.1`) & Dynamic CLI Version Assertions:**
  - Bumped all 7 internal workspace crates (`Cargo.toml`, `Cargo.lock` with zero external dependency changes), `Dockerfile` OCI version label, `ARCHITECTURE.md`, and `llms.txt` to `v0.1.1`.
  - Updated `crates/caisson-cli/tests/cli_e2e.rs` `--version` and `doctor --json` version assertions to bind dynamically to `env!("CARGO_PKG_VERSION")`.

## [0.1.0] - 2026-12-27

### Added (Initial Production-Grade Split-Plane Dual-Lineage Foundry Release)

- **Shared `#![no_std]` + `alloc` Cryptographic Root (`crates/intentseal-verify`):**
  - Byte-identical Protocol #1 verifier shared with `IRONFORGE` and `CAPLOCK`: strict RFC 8785 JCS (`ryu-js 1.0`, `serde_json/float_roundtrip`, UTF-16 §3.2.3 key ordering, `MAX_JCS_DEPTH=128`), `ed25519-dalek 2.2` `verify_strict` (rejecting malleable signatures and small-order keys), RFC 9591 `FROST_ED25519_SHA512` $M$-of-$N$ verification, and golden vectors `1A-1C`.
- **Canonical Protocol & Static `--facts` Certifier (`crates/caisson-protocol`):**
  - Implemented `CaissonGuardSpec/v1`, `CaissonFactsReport/v1`, `CaissonDeclassifierManifest/v1`, `CaissonProofReceipt/v1`, `BoresightPovSeedV1` (`xonoxitron.caisson.pov-seed.v1`), `BeeShieldManifest` + strict 2-entry regular-file `.bee` tar codec (`application/vnd.bulkhead.bee.v1+tar`, §4.6 guardrails: `CVE-YYYY-NNNN+`, non-future `disclosure_date`, `1 <= ttl_days <= 14`, `0.0%` benign divergence, `<= 5.0%` CPU, `<= 10 ms` watchdog), `BuildTrustBundle/v1` DSSE PAE + `pin_declassifier_into_bundle`, `SBM/v1` (`CAISSON_LANGSEC_GUARD` / `CAISSON_C7_DECLASSIFIER`), `ProofLockV1` + `FormalCertificateV1` (`"caisson-dual-lineage-v1"`), `LineageTaintV1` (16B SipHash-2-4), `EuCraIncidentBundleV1` `.tar.gz` parser, `CycloneDX 1.6`, and canonical 25-rule `OASIS SARIF 2.1.0` catalog (`CAISSON-DSL-001..008`, `CAISSON-FACTS-001..006`, `CAISSON-WASM-001..005`, `CAISSON-VERIFY-001..006`).
  - Implemented `certify_facts_report` enforcing zero syscalls, zero heap allocations, zero exceptions, Kahn topological acyclicity, longest-path stack `<= 16,384` bytes, `fnptr_table <= 16`, and `-O0` vs `-O3` security-barrier preservation.
- **LangSec Frontend, Safe-Dialect AST Gate & Dual Wasm MVP Emitters (`crates/caisson-dsl`, `plugins/`, `examples/`):**
  - Declarative `.csn` and annotated `.caisson.cpp` parser + 8-rule safe-dialect AST gate (`CAISSON-DSL-001..008`) emitting structured SARIF 2.1.0 diagnostics.
  - Linear-time $O(n)$ regex validator/automaton (rejecting backreferences and lookarounds) and strict RFC 8259/8785 JCS transducer IR.
  - Portable dependency-free C++23 codegen (`<caisson/guard.hpp>`) and two structurally independent pure-Rust Wasm MVP bytecode emitters (`wasm-encoder`).
  - Four audited first-party `FTLC_PLUGIN` sources (`caisson_re.cpp`, `caisson_json.cpp`, `caisson_wire.cpp`, `caisson_guard.cpp`), hermetic `stage2 == stage3` build script (`plugins/build-ftlc-caisson.sh`), `plugins/ftlc.pin.toml` (`allow_third_party_plugins = false`), and minimal C Wasm MVP shims (`proxy_wasm_v021_shim.c`, `declassifier_reactor_shim.c`).
  - Reference examples for `CVE-2026-41022` TLS ClientHello, `CVE-2026-51904` HTTP/1.1 smuggling, C7 MCP GitHub issue declassifier, and negative red-team fixture (`examples/unsafe_rejected/malicious_pointer_and_load.csn`).
- **Plane-A Ephemeral Compiler Sandbox (`crates/caisson-jail`):**
  - SHA-256 binary pinning (`ftlc.pin.toml`), fail-closed third-party plugin ban, pre-stage symlink/FIFO/traversal/OS-header/`(dev, ino)` TOCTOU hardening, Linux `unshare` (`user/net/pid/ipc/mount`) + `prlimit` + kill/reap timeout runner, post-run `.o`/`.a`/`.so`/`.dylib`/`.dll` scrubbing, and deterministic cross-OS mock/native mode.
- **Plane-B Bytecode Gate, Fuel-Metered `wasmi` & Dual-Lineage Verifier (`crates/caisson-verify`):**
  - Pure-Rust `wasmparser` pure-MVP & import-allowlist gate (`CAISSON-WASM-001..005`; `0` imports for C7, `env.proxy_*` only for `EnvoyWasm`, zero `wasi_snapshot_preview1`, zero `memory.grow`, zero `start` section, zero mutable exported globals, `<= 16` pages, `<= 64 KiB`).
  - Stateless fuel-metered deterministic `wasmi 2.0` runtime (`<= 50,000` fuel, fail-CLOSED `OutOfFuel`, strict pure-Rust RFC 8785 JCS schema re-validation).
  - 0-bit dual-lineage equivalence oracle, 8-family vacuity killer + magic-literal decoy auditor, deterministic `ChaCha20Rng` `60..=200` structural PoV mutation harness (with `BoresightPovSeedV1` support), parallel `rayon` `>= 10,000`-sample benign cohort replay (`0.0%` divergence), and `1..=16 KiB` adversarial linearity proof (`<= 2.2x`).
- **Plane-B Airgapped Signer & FROST Quorum Packager (`crates/caisson-sign`):**
  - `Zeroizing` Ed25519 keys with atomic `0o600` persistence, strict small-order/non-canonical key rejection, `NO_AI_AUTHORED_SPECS` out-of-band FROST 2-of-3 `IntentSeal/v1` publication gate & minter (off-workstation hardware attestation required), `.bee` and C7 offline verifiers, and `BuildTrustBundle/v1` DSSE pinning.
- **Unified 11-Subcommand CLI (`crates/caisson-cli`):**
  - Single static `caisson` binary implementing `init`, `compile`, `verify`, `forge-bee`, `forge-declassifier`, `verify-bee`, `verify-declassifier`, `doctor`, `demo`, `bench`, and `seal` with global `--json` output and fail-closed exit codes.
- **Unified 7-Tool Suite Interoperability & Enterprise Documentation:**
  - Full Day-1 wire compatibility with `ASMIE` (`v0.4.1`), `BORESIGHT` (`v0.6.0`), `METAMORPH` (`v3.2.0`), `IRONFORGE` (`v0.4.0`), `CAPLOCK` (`v0.4.0`), and `BULKHEAD` (`v0.4.0`), plus `README.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `llms.txt`, and `docs/GETTING_STARTED.md`.
- **Verification & Release Benchmarks:**
  - Workspace quality gates: `#![forbid(unsafe_code)]` (7/7 crates), `cargo fmt --all -- --check`, `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets --locked -- -D warnings` (default + `--all-features`), `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`, `31 / 31` `#![no_std]` `intentseal-verify` tests (`--no-default-features`), and **`276 / 276`** workspace tests passing (`intentseal-verify` 34, `caisson-protocol` 55, `caisson-dsl` 40, `caisson-jail` 38, `caisson-verify` 51, `caisson-sign` 32, `caisson-cli` 26; `0` failed, `0` ignored).
  - Live `--release` benchmarks (`linux/x86_64`, `./target/release/caisson bench --iterations 100 --json` & `demo --json`): `275.94 us` p50 LangSec compile + `--facts` + dual Wasm MVP emit (`3,473 ops/sec`), `15.48 us` p50 `wasmparser` pure-MVP gate (`60,027 ops/sec`), `6.55 us` p50 fuel-metered `wasmi` `.bee` TLS guard (`150,680 ops/sec`, `243` fuel), `15.70 us` p50 fuel-metered `wasmi` C7 JCS declassifier (`49,642 ops/sec`, `8,274` fuel), worst-case `1..=16 KiB` linearity `1.985x <= 2.2x` (`1.000x` TLS / `1.985x` HTTP / `1.496x` C7), and `152 ms` full end-to-end `caisson demo --json`.
