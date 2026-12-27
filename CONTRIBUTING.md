# Contributing to CAISSON

Thank you for helping harden LangSec boundary guards and zero-syscall declassifiers. Because **CAISSON** is a **security-critical Plane-B Trusted Computing Base**, every contribution must uphold strict determinism, memory safety, cryptographic hygiene, and split-plane isolation standards.

## Non-Negotiable Engineering Rules

1. **Zero Runtime LLMs in the TCB:** Never introduce probabilistic model calls, LLM judges, or network-dependent inference APIs into `intentseal-verify`, `caisson-protocol`, `caisson-dsl`, `caisson-jail`, `caisson-verify`, `caisson-sign`, or `caisson-cli`.
2. **100% Safe Rust (`#![forbid(unsafe_code)]`):** Unsafe Rust is forbidden workspace-wide via `Cargo.toml`. Do not introduce C/FFI crates that require native C toolchains to build the pure-Rust workspace (avoid `chrono`, `serde_yaml`, `openssl-sys`, and conflicting `rand_core`/`digest` major versions).
3. **No-Std Preservation for `intentseal-verify`:** [`crates/intentseal-verify`](crates/intentseal-verify) must remain strictly `#![no_std]` + `alloc` and byte-compatible with `IRONFORGE` and `CAPLOCK`.
4. **Zero Third-Party `FTLC_PLUGIN`s & Zero Native FTLC ELFs in Production:** Plane A may fuse only the four audited first-party LangSec plugins (`plugins/src/caisson_{re,json,wire,guard}.cpp`) inside `plugins/ftlc.pin.toml` (`allow_third_party_plugins = false`), and Plane A must never emit `.o`/`.a`/`.so` object files or production native ELFs.
5. **Canonical Determinism & Wire Compatibility:** All hashed/signed payloads must use **RFC 8785 JCS** (`ryu-js`, `serde_json/float_roundtrip`) and deterministic ordering (`BTreeMap`/`BTreeSet`). Never break locked schema strings, NUL-terminated ASCII domain separators, or cross-repo golden vectors (`wire_contracts_v1.md`).
6. **Hard Ban on AI-Authored Publication Specs (`NO_AI_AUTHORED_SPECS`):** Never weaken out-of-band `IntentSeal/v1` FROST quorum enforcement, off-workstation device attestation checks, or `.bee` `ttl_days <= 14` guardrails.
7. **Documentation Hygiene:** Keep all Markdown files free of `U+2014` em-dashes (`--` / `-` only), and ensure every Mermaid diagram contains zero HTML tags with double-quoted node labels whenever labels contain parentheses, brackets, colons, or slashes.

## Development Workflow

```bash
# Format code
cargo fmt --all

# Check formatting and strict lints (must pass with zero warnings)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Verify #![no_std] + alloc core verifier
cargo check -p intentseal-verify --no-default-features --locked
cargo test -p intentseal-verify --no-default-features --locked

# Run full workspace test suite
cargo test --workspace --locked

# Verify rustdoc builds cleanly
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

Or run the provided `Makefile` targets:

```bash
make all
make verify-nostd
make audit
```

## Pull Request Process

1. Fork the repository and create a topic branch from `main`.
2. Keep changes scoped cleanly to the relevant crate(s) or `plugins/` file(s); include unit and negative security tests covering both benign cases and adversarial bypass attempts.
3. Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
4. Ensure all CI workflows (`ci.yml`, `security-audit.yml`) pass before requesting review.
5. All contributions are licensed under the [Apache License, Version 2.0](LICENSE).
