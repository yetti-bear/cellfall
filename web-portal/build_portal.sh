#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/web-portal/dist"
mkdir -p "${DIST_DIR}"

"${ROOT_DIR}/scripts/check_trademark.sh"

echo "[1/3] Compiling mesh-wasm (wasm32-unknown-unknown, profile=wasm-release, opt-level=z)..."
cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" \
  -p mesh-wasm \
  --target wasm32-unknown-unknown \
  --profile wasm-release

TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
cp "${TARGET_DIR}/wasm32-unknown-unknown/wasm-release/mesh_wasm.wasm" "${DIST_DIR}/mesh_wasm.wasm"
cp "${ROOT_DIR}/web-portal/index.html" "${DIST_DIR}/index.html"
cp "${ROOT_DIR}/web-portal/styles.css" "${DIST_DIR}/styles.css"
cp "${ROOT_DIR}/web-portal/app.js" "${DIST_DIR}/app.js"

echo "[2/3] Measuring ESP32-S3 LittleFS gzipped Captive-Portal flash footprint..."
TOTAL_GZ_BYTES=0
for f in index.html styles.css app.js mesh_wasm.wasm; do
  gzip -9 -c "${DIST_DIR}/${f}" > "${DIST_DIR}/${f}.gz"
  SZ=$(wc -c < "${DIST_DIR}/${f}.gz")
  RAW=$(wc -c < "${DIST_DIR}/${f}")
  printf "  %-18s raw=%7d B | gzip=%7d B\n" "${f}" "${RAW}" "${SZ}"
  TOTAL_GZ_BYTES=$((TOTAL_GZ_BYTES + SZ))
done

MAX_BUDGET_BYTES=$((200 * 1024))
printf "  --------------------------------------------------\n"
printf "  TOTAL GZIPPED PORTAL BUNDLE: %d bytes (%.1f KB / 200.0 KB budget)\n" \
  "${TOTAL_GZ_BYTES}" "$(awk "BEGIN {printf \"%.1f\", ${TOTAL_GZ_BYTES}/1024}")"

if [ "${TOTAL_GZ_BYTES}" -ge "${MAX_BUDGET_BYTES}" ]; then
  echo "ERROR: Captive-Portal bundle exceeded 200 KB flash budget!"
  exit 1
fi

echo "[3/3] Running Node.js WASM cryptographic E2EE + Micro-PoW interop check..."
node "${ROOT_DIR}/web-portal/verify_wasm.mjs"
