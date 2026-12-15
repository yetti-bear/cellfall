#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"
# Lx-5: the bundle is written outside the source tree, to `$CARGO_TARGET_DIR/portal-dist` (or `<repo>/target/portal-dist`
# when `CARGO_TARGET_DIR` is unset). An explicit `PORTAL_DIST_DIR` overrides it; `scripts/flash_heltec_v3.sh` and the
# Heltec `embed-portal-dist` build (`firmware/node-esp32s3-portal/build.rs`) read the same location.
DIST_DIR="${PORTAL_DIST_DIR:-${TARGET_DIR}/portal-dist}"
mkdir -p "${DIST_DIR}"
DIST_DIR="$(cd "${DIST_DIR}" && pwd)"
export PORTAL_DIST_DIR="${DIST_DIR}"

"${ROOT_DIR}/scripts/check_trademark.sh"

echo "[1/3] Compiling mesh-wasm (wasm32-unknown-unknown, profile=wasm-release, opt-level=z)..."
cargo build --locked --manifest-path "${ROOT_DIR}/Cargo.toml" \
  -p mesh-wasm \
  --target wasm32-unknown-unknown \
  --profile wasm-release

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
# `verify_wasm.mjs` loads `./dist/mesh_wasm.wasm` next to itself, so run an unmodified copy from a temporary
# staging dir whose `dist` points at the out-of-tree bundle (nothing is written under `web-portal/`).
VERIFY_STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cellfall-verify-wasm.XXXXXX")"
trap 'rm -rf "${VERIFY_STAGE_DIR}"' EXIT
cp "${ROOT_DIR}/web-portal/verify_wasm.mjs" "${VERIFY_STAGE_DIR}/verify_wasm.mjs"
ln -s "${DIST_DIR}" "${VERIFY_STAGE_DIR}/dist"
node "${VERIFY_STAGE_DIR}/verify_wasm.mjs"

echo "Captive-Portal bundle written to: ${DIST_DIR}"
