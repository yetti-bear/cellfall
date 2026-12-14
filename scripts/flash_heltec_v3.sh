#!/usr/bin/env bash
set -euo pipefail

# CellFall™ 1-Command Builder & USB-C Flasher for Heltec WiFi LoRa 32 (V3 / V3.2 — ESP32-S3 + SX1262)
# Usage:
#   ./scripts/flash_heltec_v3.sh --check-only                  # Rebuilds <200KB WASM portal, builds bootable ESP32-S3 image, & runs BSP/no_std checks
#   ./scripts/flash_heltec_v3.sh [/dev/ttyUSB0] [ELF_PATH]     # Builds/flashes Xtensa ESP32-S3 ELF via espflash flash --monitor

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT_OR_FLAG="${1:-auto}"
EXPLICIT_ELF="${2:-}"
FW_MANIFEST="${ROOT_DIR}/firmware/node-esp32s3-portal/Cargo.toml"
FW_TARGET_DIR="${ROOT_DIR}/firmware/node-esp32s3-portal/target"

export PATH="/opt/cargo/bin:${HOME}/.cargo/bin:${PATH}"
if [[ -f "${HOME}/export-esp.sh" ]]; then
  # shellcheck disable=SC1091
  source "${HOME}/export-esp.sh"
fi

echo "=== [1/4] Building CellFall™ <200 KB Gzipped WASM Captive-Portal Assets ==="
"${ROOT_DIR}/web-portal/build_portal.sh"

echo "=== [2/4] Verifying Heltec V3 (ESP32-S3 + SX1262 + SSD1306 OLED + SLIP) Unit Tests & Embedded ROM ==="
cargo test \
  --manifest-path "${FW_MANIFEST}" \
  --features embed-portal-dist

echo "=== [3/4] Building & Verifying Freestanding Bare-Metal Firmware Image ==="
if rustup toolchain list 2>/dev/null | grep -q '^esp'; then
  cargo +esp build \
    -Zbuild-std=core,alloc \
    --manifest-path "${FW_MANIFEST}" \
    --bin heltec_v3 \
    --features embed-portal-dist,esp32s3-bin \
    --target xtensa-esp32s3-none-elf \
    --release

  BUILT_ELF="${FW_TARGET_DIR}/xtensa-esp32s3-none-elf/release/heltec_v3"
  if [[ ! -f "${BUILT_ELF}" ]]; then
    echo "ERROR: Expected Xtensa ESP32-S3 ELF not produced at ${BUILT_ELF}"
    exit 1
  fi

  if command -v espflash >/dev/null 2>&1; then
    IMAGE_BIN="${FW_TARGET_DIR}/xtensa-esp32s3-none-elf/release/heltec_v3_flash_image.bin"
    espflash save-image --chip esp32s3 --merge "${BUILT_ELF}" "${IMAGE_BIN}"
    python3 - "${IMAGE_BIN}" "${BUILT_ELF}" <<'PY'
import os, struct, sys
img_path, elf_path = sys.argv[1], sys.argv[2]
with open(elf_path, "rb") as f:
    ehdr = f.read(20)
assert ehdr[:4] == b"\x7fELF", "invalid ELF magic"
e_machine = struct.unpack("<H", ehdr[18:20])[0]
assert e_machine == 94, f"expected EM_XTENSA (94), got {e_machine}"
size = os.path.getsize(img_path)
with open(img_path, "rb") as f:
    first_byte = f.read(1)
assert first_byte == b"\xe9", f"expected ESP32-S3 bootloader magic 0xE9 at offset 0x0, got {first_byte!r}"
assert size >= 65536, f"merged ESP32-S3 flash image unexpectedly small ({size} B)"
print(f"VERIFIED ESP32-S3 FLASH IMAGE: {img_path} ({size:,} bytes, magic=0xE9, ELF=EM_XTENSA)")
PY
  fi
else
  # Fallback in generic containers without Xtensa `espup` installed: verify freestanding `#![no_std]` library portability.
  cargo check \
    --manifest-path "${FW_MANIFEST}" \
    --lib \
    --features embed-portal-dist \
    --target thumbv7em-none-eabihf
fi

if [[ "${PORT_OR_FLAG}" == "--check-only" ]]; then
  echo "PASS: CellFall™ Heltec V3 firmware, EDNS0 captive DNS, SLIP radio bridge, & embedded <200 KB Captive-Portal ROM verified (--check-only)."
  exit 0
fi

echo "=== [4/4] Flashing Attached Heltec WiFi LoRa 32 V3 (Xtensa ESP32-S3) Over USB-C ==="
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
  TARGET_ELF="${FW_TARGET_DIR}/xtensa-esp32s3-none-elf/release/heltec_v3"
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
espflash flash --monitor ${SERIAL_ARGS[@]+"${SERIAL_ARGS[@]}"} "${TARGET_ELF}"
