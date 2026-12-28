# CAISSON: Brand Identity, Visual System & GitHub SEO/SEM Playbook

This guide codifies the visual identity, Dark/Light WCAG-verified color system, bespoke vector SVG asset suite (`assets/`), GitHub metadata (`gh repo edit`), cross-repo `xonoxitron` suite positioning, and SEO/SEM strategy for **CAISSON** (`v0.2.0`, `https://github.com/xonoxitron/caisson`).

---

## 1. Brand Thesis & Positioning

- **Product Name**: **CAISSON** (`C A I S S O N`)
- **Primary Tagline**: *Compiler-verified Wasm MVP guards & C7 declassifiers.*
- **Category Statement**: An **out-of-band, split-plane dual-lineage LangSec foundry** separating untrusted Plane-A compiler compute (ephemerally jailed SHA-256-pinned `ftlc-caisson` fusing exclusively 4 audited first-party `FTLC_PLUGIN`s + Clang-WASI / native pure-Rust dual emitters) from a **100% `#![forbid(unsafe_code)]`, zero-runtime-LLM Pure-Rust Plane-B verification & airgapped signing TCB** (`--facts` static certifier, `wasmparser` pure-MVP gate, stateless fuel-metered `wasmi`, 0-bit dual-lineage parity, `8/8` vacuity killer, `60..=200` PoV mutator, `>= 10,000` benign cohort replay, `<= 2.20x` linearity proof, and `#![no_std]` RFC 9591 FROST 2-of-3 `IntentSeal/v1` quorum), forging signed **`BULKHEAD` `EnvoyWasm` `.bee` post-disclosure CVE shields** and signed **`CAPLOCK` C7 zero-import WASI declassifiers**.
- **Architectural Metaphor**: A *caisson* is a pressurized, watertight structural chamber sunk into hostile underwater terrain so engineers can build permanent foundations in a dry, verified workspace. **CAISSON** applies the exact same engineering discipline to software boundaries: hostile network/MCP bytes and untrusted C++/Wasm compilers stay sealed inside an unprivileged, zero-key pressure chamber (**Plane A**), while only mathematically bounded, zero-import, dual-lineage-verified WebAssembly MVP transducers pass through the cryptographic airlock (**Plane B**) into production.
- **Sibling Lineage in the `xonoxitron` Suite**: Harmonizes directly with Matteo Pisani's (`@xonoxitron`) flagship precision-instrument aesthetic across the 8-pillar suite (`asmie`, `boresight`, `metamorph`, `ironforge`, `caisson`, `caplock`, `bulkhead`, `shearwall`): crisp obsidian/porcelain architectural grids, `1px` structural hairlines, tabular monospace telemetry, and zero external font fetches, anchored by CAISSON's distinctive **Copper-Brick (`#E05A2B`) + LangSec Wasm Cyan (`#22D3EE`) + Certified Emerald (`#10B981`)** pressurized-foundry triad and canonical **`🏗️`** emblem.
- **Editorial Voice & Punctuation Standard**:
  - **Empirical & Formal-Methods Direct**: Lead with machine-checked invariants (`0` syscalls, `0` heap, `<= 16 KiB` static stack, `<= 1 MiB` memory, `<= 64 KiB` binary, `<= 50,000` fuel), measured microsecond latencies (`6.55 us` p50 `wasmi`), and cryptographic guarantees (`RFC 9591 FROST 2-of-3`, `RFC 8785 JCS`, `BLAKE3`, `Ed25519 verify_strict`). Zero AI hype.
  - **Punctuation Standard**: Use crisp technical punctuation (`·`, `:`, `->`, `<=`, `|`, `-`) and enforce **zero `U+2014` em-dashes** across all SVG assets, docs, metadata, and release notes.

---

## 2. Official Dark & Light Color System (WCAG 2.1 AA/AAA Verified)

All foreground ink and semantic accent tokens are mathematically verified for **WCAG 2.1 AA (`>= 4.50:1`)** or **AAA (`>= 7.00:1`)** contrast on both `surface-0` and `surface-1` in Dark and Light modes.

| Token | Role | Dark Hex (RGB) | Dark WCAG (`bg0` / `bg1`) | Light Hex (RGB) | Light WCAG (`bg0` / `bg1`) | Usage |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `surface-0` | Deep Obsidian / Crisp Porcelain | `#0B1117` `(11, 17, 23)` | Canvas | `#FFFFFF` `(255, 255, 255)` | Canvas | Primary outer card & SVG backdrop |
| `surface-1` | Chamber Slate / Technical Mist | `#131C26` `(19, 28, 38)` | Panel | `#F6F8FA` `(246, 248, 250)` | Panel | Docked KPI rail, header bar, chart panels |
| `surface-2` | Elevated Bay / Pill Fill | `#1A2533` `(26, 37, 51)` | Control | `#EAEFF4` `(234, 239, 244)` | Control | KPI pills, plugin chips, version chip |
| `border-subtle` | Grid Hairline | `#1F2D3D` `(31, 45, 61)` | Frame | `#D0D7DE` `(208, 215, 222)` | Frame | `1px` card borders, chart gridlines, dividers |
| `border-strong` | Emphasized Hairline | `#31455C` `(49, 69, 92)` | Accent frame | `#ABB8C6` `(171, 184, 198)` | Accent frame | Chamber octagon stroke, registration fiducials |
| `text-primary` | Pure Frost / Deep Slate Ink | `#F0F6FC` `(240, 246, 252)` | `17.43:1` / `15.79:1` (AAA) | `#0B1117` `(11, 17, 23)` | `18.97:1` / `17.82:1` (AAA) | Wordmark, headings, primary telemetry values |
| `text-secondary` | Technical Mist / Slate Body | `#9FB1C5` `(159, 177, 197)` | `8.65:1` / `7.83:1` (AAA) | `#425265` `(66, 82, 101)` | `8.00:1` / `7.51:1` (AAA) | Subtitles, technical annotations, descriptions |
| `text-muted` | Telemetry Eyebrow Ink | `#7A8FA6` `(122, 143, 166)` | `5.70:1` / `5.16:1` (AA+) | `#57687B` `(87, 104, 123)` | `5.72:1` / `5.37:1` (AA+) | Eyebrows, axis ticks, column labels |
| `accent-copper` | **Caisson Copper-Brick** *(Primary)* | `#E05A2B` `(224, 90, 43)` | `5.12:1` / `4.64:1` (AA) | `#C2410C` `(194, 65, 12)` | `5.18:1` / `4.86:1` (AA) | Plane A jail, `.bee` shields, SLO ceiling, primary badges |
| `accent-amber` | **Molten Forge Amber** | `#F59E0B` `(245, 158, 11)` | `8.83:1` / `8.00:1` (AAA) | `#B45309` `(180, 83, 9)` | `5.02:1` / `4.72:1` (AA) | Air-gap boundary, `--facts` certifier, compile latency |
| `accent-cyan` | **LangSec Wasm Cyan** *(Secondary)* | `#22D3EE` `(34, 211, 238)` | `10.50:1` / `9.51:1` (AAA) | `#0E7490` `(14, 116, 144)` | `5.36:1` / `5.03:1` (AA+) | Plane B `wasmparser`/`wasmi`, C7 WASI, `0 Imports` |
| `accent-emerald` | **Certified Emerald** *(Signal)* | `#10B981` `(16, 185, 129)` | `7.48:1` / `6.78:1` (AAA/AA+) | `#047857` `(4, 120, 87)` | `5.48:1` / `5.15:1` (AA+) | FROST quorum, 0-bit parity, `PASS` & safe-Rust badges |

### `shields.io` Badge Palette (`style=flat-square`)

| Badge Role | `labelColor` | `color` | Applied Badges in `README.md` |
| :--- | :---: | :---: | :--- |
| **Live Workflow Status** | `0B1117` | Dynamic (`10B981` pass) | `CI`, `Security Audit`, `Release` |
| **Primary Foundry Accent** | `0B1117` | `E05A2B` | `Version v0.2.0`, `Rust MSRV 1.86` |
| **LangSec / Wasm Tech Accent** | `0B1117` | `22D3EE` | `Core #![no_std]` |
| **Verification / Safety Signal** | `0B1117` | `10B981` | `Safety #![forbid(unsafe_code)]`, `Tests 289 Passed` |
| **Neutral Governance** | `0B1117` | `131C26` | `License Apache-2.0` |

---

## 3. Typography & Offline Determinism Rules

Every vector SVG in `assets/` is strictly self-contained with **zero external `@import` or remote font fetches** so GitHub, local Markdown viewers, `cairosvg`, and headless browsers render identically offline:

- **Display / Geometric Sans Stack**:
  `'Inter','SF Pro Display',-apple-system,BlinkMacSystemFont,'Segoe UI','Nimbus Sans','Helvetica Neue','Liberation Sans','Noto Sans',sans-serif`
- **Technical Monospace Stack**:
  `'JetBrains Mono','Noto Sans Mono','SFMono-Regular','Menlo','Consolas','Liberation Mono','DejaVu Sans Mono',monospace`
- **Numeric Discipline**: Always format units with clean ASCII microsecond notation (`6.55 us`, `275.94 us`) or consistent metric precision (`1.000x`, `1.496x`, `1.985x`) to guarantee uniform character width across Linux, macOS, and Windows SVG engines.

---

## 4. Bespoke Vector SVG Asset Inventory (`assets/`)

All 8 vector assets are committed as **regular files** (zero symlinks), XML-validated with Python `xml.etree.ElementTree`, verified to contain **zero external URLs** and **zero `U+2014` em-dashes**:

| Asset File | Dimensions | Format | Primary Usage |
| :--- | :---: | :---: | :--- |
| [`assets/caisson-logo.svg`](../assets/caisson-logo.svg) | `512 x 512` | Vector SVG | Pressurized Caisson chamber + dual-lineage LangSec prism + Wasm hexagon lock emblem |
| [`assets/caisson-banner-dark.svg`](../assets/caisson-banner-dark.svg) | `1280 x 360` | Vector SVG | GitHub README `<picture>` hero banner (`prefers-color-scheme: dark`, 5 measured KPI pills) |
| [`assets/caisson-banner-light.svg`](../assets/caisson-banner-light.svg) | `1280 x 360` | Vector SVG | GitHub README `<picture>` hero banner (`prefers-color-scheme: light`, Crisp Porcelain) |
| [`assets/caisson-arch-dark.svg`](../assets/caisson-arch-dark.svg) | `1200 x 520` | Vector SVG | GitHub README `<picture>` Split-Plane Dual-Lineage Architecture diagram (`dark`) |
| [`assets/caisson-arch-light.svg`](../assets/caisson-arch-light.svg) | `1200 x 520` | Vector SVG | GitHub README `<picture>` Split-Plane Dual-Lineage Architecture diagram (`light`) |
| [`assets/caisson-benchmarks-dark.svg`](../assets/caisson-benchmarks-dark.svg) | `1200 x 440` | Vector SVG | GitHub README `<picture>` `--release` latency KPIs & `1..16 KiB` linearity bar chart (`dark`) |
| [`assets/caisson-benchmarks-light.svg`](../assets/caisson-benchmarks-light.svg) | `1200 x 440` | Vector SVG | GitHub README `<picture>` `--release` latency KPIs & `1..16 KiB` linearity bar chart (`light`) |
| [`assets/caisson-social-preview.svg`](../assets/caisson-social-preview.svg) | `1280 x 640` | Vector SVG | Exact 2:1 GitHub OpenGraph Social Preview master (`Settings -> General -> Social preview`) |

### Adaptive GitHub `<picture>` Embed Snippets

```html
<!-- Hero Banner (1280x360) -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/caisson-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/caisson-banner-light.svg" />
  <img alt="CAISSON: Split-Plane Dual-Lineage LangSec Foundry" src="assets/caisson-banner-dark.svg" width="100%" />
</picture>

<!-- Split-Plane Architecture (1200x520) -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/caisson-arch-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/caisson-arch-light.svg" />
  <img alt="CAISSON Split-Plane Dual-Lineage Architecture" src="assets/caisson-arch-dark.svg" width="100%" />
</picture>

<!-- Release Telemetry & Linearity Chart (1200x440) -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/caisson-benchmarks-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/caisson-benchmarks-light.svg" />
  <img alt="CAISSON Measured Release Benchmarks and 1..16 KiB Linearity" src="assets/caisson-benchmarks-dark.svg" width="100%" />
</picture>
```

---

## 5. GitHub Repository Metadata & 20 High-Intent SEO Topics

### Official GitHub Description (`248` characters, `<= 350` max)

```text
🏗️ Split-plane dual-lineage Rust + jailed FTLC/Clang-WASI LangSec foundry: wasmparser + fuel-metered wasmi, 200-mutant PoV & FROST 2-of-3 IntentSeal signing Envoy Proxy-Wasm .bee CVE shields & zero-import C7 AI agent declassifiers (0 runtime LLMs).
```

### Exact 20 GitHub Topics & Strategic Rationale

| # | Topic | Strategic Discoverability Rationale |
| :-: | :--- | :--- |
| 1 | `langsec` | Canonical Language-Theoretic Security category anchor |
| 2 | `webassembly` | Primary high-volume Wasm ecosystem discovery |
| 3 | `wasi` | Zero-import WASI / C7 declassifier & Clang-WASI lineage search |
| 4 | `proxy-wasm` | Direct Envoy / Istio Proxy-Wasm filter engineering audience |
| 5 | `envoy-wasm` | Exact `BULKHEAD` `.bee` `EnvoyWasm` edge shielding query |
| 6 | `rust` | Primary Pure-Rust `#![forbid(unsafe_code)]` / `#![no_std]` audience |
| 7 | `cybersecurity` | Broad top-of-funnel security engineering discovery |
| 8 | `ai-security` | Fast-growing autonomous AI / MCP security cohort |
| 9 | `prompt-injection` | High-intent defense query for Hard Context Split C7 declassifiers |
| 10 | `virtual-patching` | Exact enterprise category for post-disclosure CVE `.bee` shields |
| 11 | `compiler-security` | Jailed `ftlc-caisson` + Clang-WASI dual-lineage compiler isolation |
| 12 | `formal-verification` | Static `--facts` DAG proof, `8/8` vacuity killer, 0-bit parity |
| 13 | `information-flow-control` | Academic & AppSec `FIDES` `(C,I)` taint & declassifier discovery |
| 14 | `supply-chain-security` | High-intent enterprise DevSecOps / CI provenance discovery |
| 15 | `slsa` | SLSA Build Provenance & hermetic release verification |
| 16 | `in-toto` | `BuildTrustBundle/v1` DSSE PAE attestation interoperability |
| 17 | `sbom` | Deterministic CycloneDX 1.6 SBOM generation |
| 18 | `frost` | RFC 9591 `FROST_ED25519_SHA512` 2-of-3 threshold quorum signing |
| 19 | `eu-cra` | EU Cyber Resilience Act 2027 (Regulation (EU) 2024/2847) compliance |
| 20 | `zero-trust` | Zero ambient capability, zero-syscall boundary architecture |

### One-Command GitHub Sync (`gh repo edit`)

```bash
gh repo edit xonoxitron/caisson \
  --description "🏗️ Split-plane dual-lineage Rust + jailed FTLC/Clang-WASI LangSec foundry: wasmparser + fuel-metered wasmi, 200-mutant PoV & FROST 2-of-3 IntentSeal signing Envoy Proxy-Wasm .bee CVE shields & zero-import C7 AI agent declassifiers (0 runtime LLMs)." \
  --add-topic langsec --add-topic webassembly --add-topic wasi \
  --add-topic proxy-wasm --add-topic envoy-wasm --add-topic rust \
  --add-topic cybersecurity --add-topic ai-security --add-topic prompt-injection \
  --add-topic virtual-patching --add-topic compiler-security --add-topic formal-verification \
  --add-topic information-flow-control --add-topic supply-chain-security --add-topic slsa \
  --add-topic in-toto --add-topic sbom --add-topic frost \
  --add-topic eu-cra --add-topic zero-trust
```

### Social Preview Upload Checklist

1. Convert [`assets/caisson-social-preview.svg`](../assets/caisson-social-preview.svg) (`1280 x 640`) to PNG when uploading via **Settings -> General -> Social preview -> Edit -> Upload an image** (`cairosvg assets/caisson-social-preview.svg -o /tmp/caisson-social-preview.png`).
2. Verify **Private Vulnerability Reporting**, **Secret Scanning**, **Push Protection**, and **SLSA Attestations** remain enabled.

---

## 6. SEO / SEM Keyword Clusters

| Cluster | High-Intent Search Queries | Primary Landing Targets |
| :--- | :--- | :--- |
| **LangSec & Parser Security** | *langsec input transducer rust*, *redos-free parser compiler*, *deterministic protocol boundary guard*, *zero-syscall parser sandbox* | `README.md` Hero & Why CAISSON, `ARCHITECTURE.md` |
| **WASI / Wasm Security** | *pure wasm mvp verifier rust*, *wasmparser zero import gate*, *wasmi fuel metered deterministic sandbox*, *no memory.grow wasm security* | Split-Plane Architecture, `crates/caisson-verify` |
| **Envoy Proxy-Wasm & Virtual Patching** | *envoy proxy-wasm cve shield*, *post-disclosure virtual patch wasm*, *bulkhead bee envoywasm capsule*, *signed wasm edge filter* | Quickstart (`forge-bee`), `plugins/shims/proxy_wasm_v021_shim.c` |
| **FTLC & Dual-Lineage Compilers** | *ftlc jailed compiler sandbox*, *dual-lineage compilation wasm*, *clang-wasi vs ftlc parity*, *static call graph stack ceiling facts* | `crates/caisson-jail`, `crates/caisson-dsl`, `plugins/` |
| **AI Agent Prompt-Injection Declassifiers** | *ai agent prompt injection declassifier*, *hard context split wasm*, *mcp tool response sanitizer jcs*, *caplock c7 declassifier* | Quickstart (`forge-declassifier`), `examples/declassifiers/` |
| **EU CRA 2027 & SLSA Provenance** | *eu cra 2027 cyclonedx sarif rust*, *in-toto dsse buildtrustbundle*, *slsa provenance wasm artifact*, *eu cra incident reproducer shield* | `crates/caisson-protocol`, `THREAT_MODEL.md`, `SECURITY.md` |
| **FROST Quorum & Governance** | *rfc 9591 frost 2-of-3 rust no_std*, *intentseal ed25519 quorum*, *no_ai_authored_specs verification*, *airgapped ed25519 wasm signer* | `crates/intentseal-verify`, `crates/caisson-sign` |

---

## 7. Cross-Repo `xonoxitron` 8-Pillar Suite Visual Harmony

| Pillar | Repository | Emoji | Tag / Release | Accent Signature | Relationship to CAISSON |
| :---: | :--- | :---: | :---: | :--- | :--- |
| `0A` | [`ASMIE`](https://github.com/xonoxitron/asmie) | `⚡` | `v0.5.0` | Silicon Vermilion `#FF541F` | Bare-metal Assembly/C99 LLM inference engine (2.9 KB MCU to 671B MoE); strictly outside CAISSON's zero-LLM TCB |
| `0B` | [`BORESIGHT`](https://github.com/xonoxitron/boresight) | `🎯` | `v0.6.0` | Bore Vermilion `#FF622E` + Emerald `#5EC98B` | Offline threat intelligence, int8 vector search & SARIF enricher; exports untrusted `BoresightPovSeedV1` (`xonoxitron.caisson.pov-seed.v1`) |
| `0C` | [`METAMORPH`](https://github.com/xonoxitron/metamorph) | `💀` | `v3.3.0` | Ice Cyan `#67B7D1` | Autonomous zero-day research & PoV factory; feeds untrusted PoV mutation seeds only (`NO_AI_AUTHORED_SPECS`) |
| `1` | [`IRONFORGE`](https://github.com/xonoxitron/ironforge) | `🔥` | `v0.5.0` | Molten Orange `#FF5722` | Pre-deploy build, TR39/MCP context.lock, Datalog SBM & ProofLock foundry; ingests CAISSON `SBM/v1`, `FormalCertificateV1`, `proof.lock`, `CycloneDX 1.6` |
| `2` | [**`CAISSON`**](https://github.com/xonoxitron/caisson) *(this repository)* | `🏗️` | `v0.2.0` | **Copper-Brick `#E05A2B` + Wasm Cyan `#22D3EE` + Emerald `#10B981`** | Watertight LangSec parser & Wasm sandbox foundry (`.bee` & C7 WASI) |
| `3` | [`CAPLOCK`](https://github.com/xonoxitron/caplock) | `🔐` | `v0.5.0` | Electric Cyan `#00E5FF` + Violet `#7C4DFF` | Cross-OS L7 Biscuit capability proxy, FIDES taint & keyless LLM/MCP broker; enforces CAISSON C7 zero-import WASI declassifiers |
| `4` | [`BULKHEAD`](https://github.com/xonoxitron/bulkhead) | `⚓` | `v0.5.0` | Naval Amber `#FFB300` + Crimson `#FF3D00` | Linux eBPF CO-RE flight recorder, Dinic min-cut containment & RAM-KEV; admits CAISSON `.bee` shields (`ttl <= 14d`) |
| `5` | [`SHEARWALL`](https://github.com/xonoxitron/shearwall) | `🧱` | `v0.2.0` | Structural Teal `#2DD4BF` + Emerald `#34D399` | Silicon-to-Supercluster dynamic hardening engine, live probe & global compliance; emits starter `caisson-guard.csn` specs |

> See the [8-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md) for 6 copy-paste-ready multi-pillar deployment recipes.

---

## 8. Verified Headline Proof Points (`v0.2.0`, `--release`, `linux/x86_64`)

Safe to cite verbatim across GitHub Releases, conference slides, and social announcements:

- **`6.83 us` p50 (`8.01 us` p95, `139,843 ops/sec`, `243` fuel)** fuel-metered `wasmi` `.bee` TLS ClientHello guard execution on a fresh `Store`.
- **`15.91 us` p50 (`60,070 ops/sec`, `0` WASI imports)** `wasmparser` pure-MVP & import-allowlist bytecode verification (`CAISSON-WASM-001..005`).
- **`16.57 us` p50 (`52,837 ops/sec`, `0` imports)** fuel-metered `wasmi` C7 MCP GitHub issue JCS declassifier parse-and-re-emit.
- **`283.58 us` p50 (`2,933 ops/sec`, `423x` faster than the `120 ms` cold SLO)** full `.csn` safe-dialect gate + `--facts` certification + dual Wasm MVP emit (`702 B` `.wasm`, `384 B` static stack).
- **`1.000x` (TLS) / `1.496x` (C7) / `1.972x` (HTTP 16B-SWAR at `35,724` peak fuel)** adversarial scaling linearity across `1..=16 KiB` (strictly below the `<= 2.20x` ReDoS/complexity ceiling).
- **`3,550 B` (`<= 4 KiB`) Tier-0 `mcu-httpd` Wasm MVP shield** (`1` page = `64 KiB`, `0` WASI imports, zero heap) rejecting CL.TE smuggling, trailing smuggled bytes, and path traversal with `0` IR-vs-Wasm differential divergences.
- **`157 ms` total 4-stage `caisson demo --json`** spanning unsafe fixture SARIF rejection, `20,000` benign samples (`0.0%` divergence), `200` structural PoV mutants (`0` bypasses), `8/8` vacuity killer, `2` real RFC 9591 FROST 2-of-3 `IntentSeal/v1` seals, offline `.bee` verification, `BuildTrustBundle/v1` DSSE pinning, and Stage D live differential smuggling rejection.
- **`289 / 289` workspace tests PASS** (`31 / 31` `#![no_std]` `intentseal-verify`), **`#![forbid(unsafe_code)]`** across all `7/7` crates, `0` warnings across `rustfmt`, `clippy -D warnings`, `rustdoc`, and `scripts/check_repo.py --strict-security`, and **0 runtime LLMs in the TCB**.
