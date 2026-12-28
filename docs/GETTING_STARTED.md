# Getting Started with CAISSON

**CAISSON** compiles and runs **100% natively in safe Rust** (`#![forbid(unsafe_code)]`) across Linux and macOS with zero mandatory external compilers, zero SaaS dependencies, and zero LLM API keys. When a SHA-256-pinned `ftlc-caisson` and/or `clang` toolchain is present on Linux, Plane A automatically supports live unprivileged namespace jailing (`unshare` + `prlimit`).

---

## 1. Prerequisites

- **Rust toolchain:** Rust 1.86+ (tested on `rustc 1.96.0`, edition 2021)
- **Git:** `git 2.30+`
- *(Optional, Live Plane-A Linux Mode)* Unprivileged Linux `unshare` namespaces, `prlimit`, pinned `rysana-os/ftlc` (`v0.4.28+`), and `clang` (`wasm32-wasi` target)
- *(Optional)* Docker for running the distroless `caisson` container image

---

## 2. Build & Verify Locally

```bash
git clone https://github.com/xonoxitron/caisson.git
cd caisson

# Verify #![no_std] intentseal-verify + full workspace compilation, lints, and tests
make verify-nostd
make all

# Build the optimized static CLI binary
cargo build --release --locked --bin caisson
./target/release/caisson --help
```

---

## 3. Five-Minute Foundry Quickstart

### Step 0 -- Probe Host Capabilities (`caisson doctor`)
Inspect OS/architecture, Linux `unshare` namespace availability, pinned `ftlc-caisson` / `clang` discovery, and pure-Rust `wasmi`/`wasmparser`/`intentseal-verify` readiness:

```bash
./target/release/caisson doctor --json
```

### Step 1 -- Run the Live 4-Stage End-to-End Foundry Demo (`caisson demo`)
Exercises the full split-plane lifecycle offline:
1. **Stage A:** Rejects `examples/unsafe_rejected/malicious_pointer_and_load.csn` with `CAISSON-DSL-001..008` SARIF diagnostics.
2. **Stage B:** Compiles, verifies (`wasmparser`, `wasmi`, genuine IR-vs-Wasm 0-bit dual-lineage, `8/8` vacuity, `100` PoV mutants, `10,000` benign samples, `<= 2.2x` linearity), FROST 2-of-3 signs, and offline-verifies the `CVE-2026-41022` TLS ClientHello `.bee` `EnvoyWasm` shield.
3. **Stage C:** Compiles, verifies, pins into `BuildTrustBundle/v1` DSSE, and executes the `mcp-github-issue-declassifier` C7 zero-import Wasm declassifier (proving strict parse-and-re-emit JCS and fail-CLOSED prompt-injection rejection).
4. **Stage D:** Compiles and differentially fuzzes the Tier-0 `mcu-httpd` shield (`3,550 B <= 4 KiB` Wasm MVP, `1` memory page, `0` WASI imports, `84` IR-vs-Wasm cases with `0` divergences), rejecting CL.TE smuggling (`400`), trailing smuggled bytes (`400`), and path traversal (`403`).

```bash
./target/release/caisson demo
```

### Step 2 -- Scaffold a Protocol Shield, Compile, Verify & Emit HTML+SVG Report
Scaffold from the 8-template built-in library (`http1-guard`, `jsonrpc-mcp`, `mcu-httpd`, `mqtt`, `dns`, `tls-sni`, `modbus`, `c7-declassifier`) and run full verification with a standalone zero-JS Dark/Light HTML+SVG report:

```bash
./target/release/caisson init /tmp/mcu-shield --template mcu-httpd
./target/release/caisson compile /tmp/mcu-shield/mcu-httpd.csn --out-dir /tmp/mcu-out
./target/release/caisson verify /tmp/mcu-shield/mcu-httpd.csn \
  --sarif /tmp/mcu-verify.sarif \
  --html /tmp/mcu-verify-report.html

# Deliberately unsafe fixture (fails closed with file:line:col caret + SARIF diagnostics)
./target/release/caisson compile examples/unsafe_rejected/malicious_pointer_and_load.csn --out-dir /tmp/bad-out
```

### Step 3 -- Mint Airgapped Keys & FROST 2-of-3 `IntentSeal/v1` Quorum (`caisson seal`)
CAISSON enforces `NO_AI_AUTHORED_SPECS`: zero `.bee` shields or C7 declassifiers can be published without an out-of-band human quorum seal:

```bash
./target/release/caisson seal keygen \
  --out-key /tmp/publisher.key \
  --out-pubkey /tmp/publisher.pub

./target/release/caisson seal mint-frost \
  --spec examples/guards/cve_2026_41022_tls_clienthello.csn \
  --out /tmp/quorum-seal.json

./target/release/caisson seal verify /tmp/quorum-seal.json
```

### Step 4 -- Forge & Offline-Verify a `BULKHEAD` `EnvoyWasm` `.bee` Capsule
Produces a strict 2-entry regular-file `.bee` tar (`manifest.json` + `shield.wasm`), `ironforge.proof.lock/v1`, `FormalCertificateV1` (`"caisson-dual-lineage-v1"`), and `CycloneDX 1.6` SBOM:

```bash
./target/release/caisson forge-bee examples/guards/cve_2026_41022_tls_clienthello.csn \
  --out-bee /tmp/bee-cve-2026-41022.tar \
  --ttl-days 14 \
  --mutants 120 \
  --intent-seal /tmp/quorum-seal.json \
  --key /tmp/publisher.key \
  --out-prooflock /tmp/proof.lock.json \
  --out-sbom /tmp/sbom.cdx.json

./target/release/caisson verify-bee /tmp/bee-cve-2026-41022.tar --pubkey /tmp/publisher.pub
```

### Step 5 -- Forge & Offline-Verify a `CAPLOCK` C7 Zero-Import Wasm Declassifier
Compiles a zero-import (`wasi_import_count == 0`) parse-and-re-emit RFC 8785 JCS declassifier and signs `CaissonDeclassifierManifest/v1`:

```bash
./target/release/caisson forge-declassifier examples/declassifiers/mcp_github_issue_declassifier.csn \
  --out-wasm /tmp/mcp_github_issue.wasm \
  --out-manifest /tmp/mcp_github_issue.manifest.json \
  --intent-seal /tmp/quorum-seal.json \
  --key /tmp/publisher.key

./target/release/caisson verify-declassifier /tmp/mcp_github_issue.manifest.json \
  --wasm /tmp/mcp_github_issue.wasm \
  --pubkey /tmp/publisher.pub
```

### Step 6 -- Run Deterministic Foundry Benchmarks (`caisson bench`)

```bash
./target/release/caisson bench --iterations 100 --json
```

---

## 4. Building the Pinned `ftlc-caisson` Plane-A Toolchain (Optional Live FTLC Mode)

To run live jailed `ftlc-caisson` compilation alongside pure-Rust Plane-B verification:

1. Check out a verified commit of `rysana-os/ftlc` (`v0.4.28+`, MIT WITH Runtime-exception).
2. Run the hermetic Stage-2 == Stage-3 reproducible build script, which fuses **exclusively** the four audited first-party plugins (`caisson_re.cpp`, `caisson_json.cpp`, `caisson_wire.cpp`, `caisson_guard.cpp`) and disables dynamic third-party plugin loading at compile time:
   ```bash
   FTLC_SRC=/path/to/pinned/ftlc bash plugins/build-ftlc-caisson.sh
   ```
3. Record the verified `stage2 == stage3` SHA-256 hex digest into `plugins/ftlc.pin.toml` (`sha256_x86_64_linux` or `sha256_aarch64_darwin`), keeping `allow_third_party_plugins = false`.
4. Confirm `caisson doctor --json` detects the pinned `ftlc-caisson` binary and Linux `unshare` namespace readiness.

---

## 5. Running via Minimal Distroless Container

Build and execute the hardened multi-stage non-root container (`gcr.io/distroless/cc-debian12:nonroot`):

```bash
docker build -t caisson:local .
docker run --rm --read-only --network=none caisson:local demo --json
```

---

## 6. Composing the Unified 8-Pillar `xonoxitron` Cybersecurity Suite

**`🏗️ CAISSON`** runs **100% standalone** on Day 1 and plugs seamlessly into the rest of the 8-pillar suite over open wire contracts (see the [8-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md) for full end-to-end recipes):

- **Consuming `⚓ BULKHEAD v0.4.0` Incidents & Shipping `EnvoyWasm` `.bee` Shields:**
  Verify any CAISSON-forged `.bee` capsule directly inside `BULKHEAD` before shadow-gate promotion:
  ```bash
  bulkhead shield verify \
    --capsule /tmp/bee-cve-2026-41022.tar \
    --pubkey "$(cat /tmp/publisher.pub)" \
    --allow-envoy-wasm --json
  ```
- **Pinning C7 Declassifiers into `🔥 IRONFORGE v0.4.0` & Enforcing in `🔐 CAPLOCK v0.4.0`:**
  Fold CAISSON's `SBM/v1` barrier graph into `IRONFORGE` Gate 2 Datalog and pin the signed `CaissonDeclassifierManifest/v1` into `BuildTrustBundle/v1`:
  ```bash
  ironforge scan . --extra-sbm /tmp/tls-out/guard.sbm.json --json
  ironforge bundle create \
    --repo . \
    --subject oci://registry.acme/agent-service:v1.0.0 \
    --subject-sha256 <64-hex> \
    --sign-key /tmp/plane-b.key \
    --caisson-manifest /tmp/mcp_github_issue.manifest.json \
    --out /tmp/build-trust-bundle.dsse.json
  ```
  `CAPLOCK v0.4.0` verifies `X-Caplock-Declassifier-Digest` in constant time against `caplock_handoff.pinned_mcp_manifests["caisson://declassifier/<id>"]` and fails CLOSED (`403 MANIFEST_DRIFT` + `ContainmentTrigger/v1`) on any drift.
- **Hardening & Starter Guard Generation (`🧱 SHEARWALL v0.2.0`):**
  Synthesize starter `caisson-guard.csn` and `caisson-declassifier.csn` specifications directly from Tier 0 MCU / Tier 4 AI-host snapshots with `shearwall export --format suite`, then compile, verify, and FROST-sign them natively in `CAISSON v0.2.0` (`caisson forge-bee ... --cve-id ... --disclosure-date ... --target-purl ...` with `RC=0`).
- **Native Zero-Dep MCP Server (`caisson mcp`):**
  Wire `./target/release/caisson mcp --workspace-root <DIR>` into Claude Desktop, Cursor, VS Code, or Antigravity to expose all 7 sandboxed LangSec tools (`compile_csn`, `verify_wasm_shield`, `fuzz_differential`, `forge_bee`, `forge_declassifier`, `list_templates`, `inspect_ftlc_invariants`) and `caisson://` resources over stdio JSON-RPC 2.0.
- **Offline Enrichment & Untrusted PoV Seeding (`🎯 BORESIGHT v0.6.0` & `💀 METAMORPH v3.2.0`):**
  Enrich CAISSON `SARIF 2.1.0` or `CycloneDX 1.6` outputs offline with `boresight enrich /tmp/verify.sarif --fail-on kev`, and optionally feed `BoresightPovSeedV1` (`xonoxitron.caisson.pov-seed.v1`) payloads as untrusted PoV test seeds (strictly gated by `NO_AI_AUTHORED_SPECS` + human `IntentSeal/v1` quorum).
