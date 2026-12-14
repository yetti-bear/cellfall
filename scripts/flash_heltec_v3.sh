#!/usr/bin/env bash
set -euo pipefail

# CellFall™ 1-Command Builder & USB-C Flasher for Heltec WiFi LoRa 32 (V3 / V3.2 — ESP32-S3 + SX1262)
# Usage:
#   ./scripts/flash_heltec_v3.sh --check-only                  # Rebuilds <200KB WASM portal, embeds into ROM, & runs BSP/no_std checks
#   ./scripts/flash_heltec_v3.sh [/dev/ttyACM0] [ELF_PATH]     # Builds/flashes Xtensa ESP32-S3 ELF via espflash flash --monitor

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT_OR_FLAG="${1:-auto}"
EXPLICIT_ELF="${2:-}"
FW_MANIFEST="${ROOT_DIR}/firmware/node-esp32s3-portal/Cargo.toml"

echo "=== [1/3] Building CellFall™ <200 KB Gzipped WASM Captive-Portal Assets ==="
"${ROOT_DIR}/web-portal/build_portal.sh"

echo "=== [2/3] Verifying Heltec V3 (ESP32-S3 + SX1262 + SSD1306 OLED) Firmware & Embedded Flash ROM ==="
cargo test \
  --manifest-path "${FW_MANIFEST}" \
  --features embed-portal-dist

# Verify freestanding #![no_std] portability: prefer Xtensa ESP32-S3 toolchain (`+esp`) when installed on host,
# falling back to freestanding bare-metal `thumbv7em-none-eabihf` `#![no_std]` verification in standard CI containers.
if rustup toolchain list 2>/dev/null | grep -q '^esp'; then
  cargo +esp check \
    --manifest-path "${FW_MANIFEST}" \
    --features embed-portal-dist \
    --target xtensa-esp32s3-none-elf
else
  cargo check \
    --manifest-path "${FW_MANIFEST}" \
    --features embed-portal-dist \
    --target thumbv7em-none-eabihf
fi

if [[ "${PORT_OR_FLAG}" == "--check-only" ]]; then
  echo "PASS: CellFall™ Heltec V3 firmware, EDNS0 captive DNS, & embedded <200 KB Captive-Portal ROM verified (--check-only)."
  exit 0
fi

echo "=== [3/3] Flashing Attached Heltec WiFi LoRa 32 V3 (Xtensa ESP32-S3) Over USB-C ==="
if ! command -v espflash >/dev/null 2>&1; then
  echo "ERROR: 'espflash' not installed on this host."
  echo "Install once with: cargo install espflash && espup install"
  exit 1
fi

TARGET_ELF="${EXPLICIT_ELF}"
if [[ -z "${TARGET_ELF}" ]]; then
  if ! rustup toolchain list 2>/dev/null | grep -q '^esp'; then
    echo "ERROR: Xtensa ESP32-S3 Rust toolchain ('esp') is required to link a flashable ESP32-S3 ELF."
    echo "Run 'espup install' once (or pass a prebuilt Xtensa ELF as the 2nd argument)."
    exit 1
  fi
  cargo +esp build \
    --manifest-path "${FW_MANIFEST}" \
    --features embed-portal-dist \
    --target xtensa-esp32s3-none-elf \
    --release
  TARGET_ELF="${ROOT_DIR}/firmware/node-esp32s3-portal/target/xtensa-esp32s3-none-elf/release/node-esp32s3-portal"
fi

if [[ ! -f "${TARGET_ELF}" ]]; then
  echo "ERROR: Flashable ESP32-S3 ELF binary not found at: ${TARGET_ELF}"
  exit 1
fi

SERIAL_ARGS=()
if [[ "${PORT_OR_FLAG}" != "auto" ]]; then
  SERIAL_ARGS=(--port "${PORT_OR_FLAG}")
fi

echo "Connect Heltec V3 915 MHz antenna to SMA jack BEFORE plugging in USB-C! Flashing via espflash..."
espflash flash --monitor "${SERIAL_ARGS[@]}" "${TARGET_ELF}"
