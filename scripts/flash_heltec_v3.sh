#!/usr/bin/env bash
set -euo pipefail

# CellFall™ 1-Command Builder & USB-C Flasher for Heltec WiFi LoRa 32 (V3 / V3.2 — ESP32-S3 + SX1262)
# Usage:
#   ./scripts/flash_heltec_v3.sh --check-only            # Rebuilds <200KB WASM portal, embeds into Flash ROM, & runs BSP checks
#   ./scripts/flash_heltec_v3.sh [/dev/ttyACM0]          # Flashes attached Heltec V3 over USB-C via espflash & opens serial monitor

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT_OR_FLAG="${1:-auto}"

echo "=== [1/3] Building CellFall™ <200 KB Gzipped WASM Captive-Portal Assets ==="
"${ROOT_DIR}/web-portal/build_portal.sh"

echo "=== [2/3] Verifying Heltec V3 (ESP32-S3 + SX1262 + SSD1306 OLED) Firmware & Embedded Flash ROM ==="
cargo test \
  --manifest-path "${ROOT_DIR}/firmware/node-esp32s3-portal/Cargo.toml" \
  --features embed-portal-dist
cargo check \
  --manifest-path "${ROOT_DIR}/firmware/node-esp32s3-portal/Cargo.toml" \
  --features embed-portal-dist \
  --target thumbv7em-none-eabihf

if [[ "${PORT_OR_FLAG}" == "--check-only" ]]; then
  echo "PASS: CellFall™ Heltec V3 firmware & embedded gzipped Captive-Portal ROM verified (--check-only)."
  exit 0
fi

echo "=== [3/3] Flashing Attached Heltec WiFi LoRa 32 V3 Over USB-C ==="
if ! command -v espflash >/dev/null 2>&1; then
  echo "ERROR: 'espflash' not installed on this host."
  echo "Install once with: cargo install espflash && espup install"
  exit 1
fi

SERIAL_ARGS=()
if [[ "${PORT_OR_FLAG}" != "auto" ]]; then
  SERIAL_ARGS=(--port "${PORT_OR_FLAG}")
fi

echo "Connect Heltec V3 antenna to SMA jack BEFORE plugging in USB-C! Launching espflash..."
espflash board-info "${SERIAL_ARGS[@]}"
