#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FAIL=0

search_q() {
  if command -v rg >/dev/null 2>&1; then
    rg -q "$1" "$2"
  else
    grep -qE "$1" "$2"
  fi
}

search_n() {
  if command -v rg >/dev/null 2>&1; then
    rg -n "$1" "$2"
  else
    grep -nE "$1" "$2"
  fi
}

echo "=== Checking CellFall™ Automatic Trademark & GSM-7 Compliance ==="

# 1. Block premature federal registration marking (CellFall® / CELLFALL®) before USPTO certificate issuance.
if command -v rg >/dev/null 2>&1; then
  if rg -n -i "cellfall[[:space:]]*®" "${ROOT_DIR}" \
    --glob '!**/target/**' \
    --glob '!**/.git/**' \
    --glob '!**/mobile-app/.dart_tool/**' \
    --glob '!**/web-portal/dist/**' \
    --glob '!**/scripts/check_trademark.sh' \
    --glob '!**/GEMINI.md'; then
    echo "ERROR: Premature 'CellFall®' symbol detected! Use 'CellFall™' until USPTO issues registration."
    FAIL=1
  fi
else
  if grep -rnEi "cellfall[[:space:]]*®" "${ROOT_DIR}" \
    --exclude-dir=target \
    --exclude-dir=.git \
    --exclude-dir=.dart_tool \
    --exclude-dir=dist \
    --exclude=check_trademark.sh \
    --exclude=GEMINI.md; then
    echo "ERROR: Premature 'CellFall®' symbol detected! Use 'CellFall™' until USPTO issues registration."
    FAIL=1
  fi
fi

# 2. Verify single-source-of-truth Rust constants in mesh-core.
if ! search_q 'pub const BRAND_NAME: &str = "CellFall™";' "${ROOT_DIR}/crates/mesh-core/src/lib.rs"; then
  echo "ERROR: mesh_core::BRAND_NAME must be \"CellFall™\"."
  FAIL=1
fi
if ! search_q 'pub const BRAND_UPPER: &str = "CELLFALL™";' "${ROOT_DIR}/crates/mesh-core/src/lib.rs"; then
  echo "ERROR: mesh_core::BRAND_UPPER must be \"CELLFALL™\"."
  FAIL=1
fi
if ! search_q 'pub const BRAND_SMS_ASCII: &str = "CellFall\(TM\)";' "${ROOT_DIR}/crates/mesh-core/src/lib.rs"; then
  echo "ERROR: mesh_core::BRAND_SMS_ASCII must be \"CellFall(TM)\" (7-bit GSM-7 safe)."
  FAIL=1
fi

# 3. Verify Web Captive-Portal & Flutter Mobile UI brand constants/headers.
if ! search_q "<title>CellFall™" "${ROOT_DIR}/web-portal/index.html" || \
   ! search_q "<h1>CELLFALL™" "${ROOT_DIR}/web-portal/index.html"; then
  echo "ERROR: web-portal/index.html <title> and <h1> must display CellFall™ / CELLFALL™."
  FAIL=1
fi

if ! search_q "const String kBrandName = 'CellFall™';" "${ROOT_DIR}/mobile-app/lib/mesh_ffi_bridge.dart" || \
   ! search_q "const String kBrandUpper = 'CELLFALL™';" "${ROOT_DIR}/mobile-app/lib/mesh_ffi_bridge.dart"; then
  echo "ERROR: mobile-app/lib/mesh_ffi_bridge.dart must define kBrandName='CellFall™' and kBrandUpper='CELLFALL™'."
  FAIL=1
fi

# 4. Verify every user-facing Markdown doc (README.md + docs/*.md) marks CellFall™ in H1 and has a Trademark Notice.
for md in "${ROOT_DIR}/README.md" "${ROOT_DIR}"/docs/*.md; do
  FIRST_LINE="$(head -n 1 "${md}")"
  if [[ "${FIRST_LINE}" == *"CellFall"* && "${FIRST_LINE}" != *"CellFall™"* ]]; then
    echo "ERROR: ${md} H1 heading mentions CellFall without ™: ${FIRST_LINE}"
    FAIL=1
  fi
  if ! search_q "Trademark Notice" "${md}"; then
    echo "ERROR: ${md} is missing a 'Trademark Notice' attribution footer."
    FAIL=1
  fi
done

# 5. Enforce 7-bit GSM-7 SMS & 802.11 SSID safety (never allow Unicode U+2122 inside SMS relay or Wi-Fi SSID).
if search_n 'formatted_sms:.*™' "${ROOT_DIR}/crates/mesh-gateway/src/sms_relay.rs"; then
  echo "ERROR: Unicode ™ in formatted_sms forces UCS-2 (70-char limit); use BRAND_SMS_ASCII ('CellFall(TM)')."
  FAIL=1
fi
if search_n 'CAPTIVE_PORTAL_SSID:.*™' "${ROOT_DIR}/firmware/node-esp32s3-portal/src/lib.rs"; then
  echo "ERROR: CAPTIVE_PORTAL_SSID must remain strict ASCII."
  FAIL=1
fi

if [ "${FAIL}" -ne 0 ]; then
  echo "FAILED: CellFall™ trademark compliance check failed."
  exit 1
fi

echo "PASS: All CellFall™ UI, CLI, documentation, and GSM-7 SMS trademark checks passed."
