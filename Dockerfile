# syntax=docker/dockerfile:1.7
# Multi-stage hermetic Rust build for CAISSON (LangSec Boundary-Guard & C7 Declassifier Foundry)

FROM rust:1.96-slim-bookworm AS builder

WORKDIR /src

# Copy workspace manifests first for deterministic layer caching
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY crates/intentseal-verify/Cargo.toml crates/intentseal-verify/Cargo.toml
COPY crates/caisson-protocol/Cargo.toml crates/caisson-protocol/Cargo.toml
COPY crates/caisson-dsl/Cargo.toml crates/caisson-dsl/Cargo.toml
COPY crates/caisson-jail/Cargo.toml crates/caisson-jail/Cargo.toml
COPY crates/caisson-verify/Cargo.toml crates/caisson-verify/Cargo.toml
COPY crates/caisson-sign/Cargo.toml crates/caisson-sign/Cargo.toml
COPY crates/caisson-cli/Cargo.toml crates/caisson-cli/Cargo.toml

# Copy workspace sources and build statically optimized release binary (stripped via Cargo.toml)
COPY crates ./crates

RUN cargo build --release --locked --bin caisson

# Minimal hardened runtime stage (non-root, zero build tools, zero shells in distroless)
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

LABEL org.opencontainers.image.title="CAISSON" \
      org.opencontainers.image.version="0.1.1" \
      org.opencontainers.image.description="Compiler-Verified LangSec Boundary-Guard (.bee) & Zero-Syscall C7 Declassifier Foundry" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/xonoxitron/caisson"

COPY --from=builder /src/target/release/caisson /usr/local/bin/caisson

USER nonroot:nonroot
WORKDIR /workspace

ENTRYPOINT ["/usr/local/bin/caisson"]
CMD ["--help"]
