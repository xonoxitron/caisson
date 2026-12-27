#!/usr/bin/env bash
# Hermetic reproducible build script for CAISSON's pinned `ftlc-caisson` executable.
# Fuses ONLY the four audited first-party LangSec plugins and enforces stage2 == stage3 identity.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${SCRIPT_DIR}/build"
FTLC_SRC="${FTLC_SRC:-}"

if [[ -z "${FTLC_SRC}" || ! -d "${FTLC_SRC}" ]]; then
    echo "error: set FTLC_SRC=/path/to/pinned/rysana-os/ftlc checkout" >&2
    exit 2
fi

mkdir -p "${BUILD_DIR}"

PLUGINS=(
    "${SCRIPT_DIR}/src/caisson_re.cpp"
    "${SCRIPT_DIR}/src/caisson_json.cpp"
    "${SCRIPT_DIR}/src/caisson_wire.cpp"
    "${SCRIPT_DIR}/src/caisson_guard.cpp"
)

for p in "${PLUGINS[@]}"; do
    if [[ ! -f "${p}" ]]; then
        echo "error: missing first-party plugin source: ${p}" >&2
        exit 2
    fi
done

echo "[caisson] building stage1 ftlc-caisson with 4 first-party plugins (third-party plugins disabled)..."
"${FTLC_SRC}/plugins/build.sh" \
    --disable-external-plugins \
    --out "${BUILD_DIR}/ftlc-caisson.stage1" \
    "${PLUGINS[@]}"

echo "[caisson] bootstrapping stage2 and stage3 reproducibility check..."
"${BUILD_DIR}/ftlc-caisson.stage1" -O3 --reproducible -o "${BUILD_DIR}/ftlc-caisson.stage2" "${PLUGINS[@]}"
"${BUILD_DIR}/ftlc-caisson.stage2" -O3 --reproducible -o "${BUILD_DIR}/ftlc-caisson.stage3" "${PLUGINS[@]}"

SHA2="$(sha256sum "${BUILD_DIR}/ftlc-caisson.stage2" | awk '{print $1}')"
SHA3="$(sha256sum "${BUILD_DIR}/ftlc-caisson.stage3" | awk '{print $1}')"

if [[ "${SHA2}" != "${SHA3}" ]]; then
    echo "FATAL: stage2 (${SHA2}) != stage3 (${SHA3}) reproducibility check failed!" >&2
    exit 1
fi

cp "${BUILD_DIR}/ftlc-caisson.stage3" "${BUILD_DIR}/ftlc-caisson"
chmod 0755 "${BUILD_DIR}/ftlc-caisson"
echo "[caisson] verified stage2 == stage3 ftlc-caisson sha256:${SHA3}"
