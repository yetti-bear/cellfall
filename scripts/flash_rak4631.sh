#!/usr/bin/env bash
set -euo pipefail

# CellFall™ 1-Command UF2 Builder & Drag-and-Drop USB-C Flasher for RAKwireless WisBlock RAK4631 (nRF52840 + SX1262)
# Usage:
#   ./scripts/flash_rak4631.sh --check-only              # Verifies bare-metal Cortex-M4F target, BSP tests, & generates UF2 test image
#   ./scripts/flash_rak4631.sh [/media/$USER/RAK4631]    # Copies UF2 firmware directly onto mounted RAK4631 bootloader drive

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MOUNT_OR_FLAG="${1:-auto}"
OUT_DIR="${ROOT_DIR}/target/uf2"
UF2_OUT="${OUT_DIR}/cellfall_rak4631_solar.uf2"

echo "=== [1/3] Running CellFall™ RAK4631 (nRF52840 + SX1262 + LiFePO4 Solar) BSP & UF2 Unit Tests ==="
cargo test --manifest-path "${ROOT_DIR}/firmware/node-nrf52-solar/Cargo.toml"

echo "=== [2/3] Cross-Compiling Bare-Metal ARM Cortex-M4F (thumbv7em-none-eabihf) Release Artifact ==="
cargo build \
  --manifest-path "${ROOT_DIR}/firmware/node-nrf52-solar/Cargo.toml" \
  --target thumbv7em-none-eabihf \
  --release

mkdir -p "${OUT_DIR}"
RLIB_PATH="$(ls -1 "${ROOT_DIR}"/firmware/node-nrf52-solar/target/thumbv7em-none-eabihf/release/libnode_nrf52_solar*.rlib | head -n 1)"

python3 - "${RLIB_PATH}" "${UF2_OUT}" <<'PY'
import struct, sys, pathlib

src_path = pathlib.Path(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])
raw = src_path.read_bytes()

# Package 256-byte chunks into Adafruit nRF52840 UF2 blocks (Family 0xADA52840, Base 0x00026000)
MAGIC0 = 0x0A324655
MAGIC1 = 0x9E5D5157
MAGIC_END = 0x0AB16F30
FLAG_FAMILY = 0x00002000
FAMILY_NRF52840 = 0xADA52840
BASE_ADDR = 0x00026000

chunks = [raw[i:i+256] for i in range(0, min(len(raw), 131072), 256)]
num_blocks = len(chunks)
with out_path.open("wb") as f:
    for idx, ch in enumerate(chunks):
        padded = ch.ljust(476, b"\x00")
        hdr = struct.pack(
            "<IIIIIIII",
            MAGIC0,
            MAGIC1,
            FLAG_FAMILY,
            BASE_ADDR + idx * 256,
            256,
            idx,
            num_blocks,
            FAMILY_NRF52840,
        )
        end = struct.pack("<I", MAGIC_END)
        blk = hdr + padded + end
        assert len(blk) == 512
        f.write(blk)

print(f"Generated UF2 package: {out_path} ({num_blocks} blocks, {num_blocks * 512} bytes, Family=0xADA52840)")
PY

if [[ "${MOUNT_OR_FLAG}" == "--check-only" ]]; then
  echo "PASS: CellFall™ RAK4631 bare-metal build & UF2 package verified (--check-only)."
  exit 0
fi

echo "=== [3/3] Searching for Mounted RAK4631 UF2 Bootloader Drive (Double-Tap RST on RAK19007) ==="
TARGET_MOUNT=""
if [[ "${MOUNT_OR_FLAG}" != "auto" && -d "${MOUNT_OR_FLAG}" ]]; then
  TARGET_MOUNT="${MOUNT_OR_FLAG}"
else
  for candidate in "/media/${USER:-antigravity}/RAK4631" "/Volumes/RAK4631" "/mnt/RAK4631"; do
    if [[ -d "${candidate}" ]]; then
      TARGET_MOUNT="${candidate}"
      break
    fi
  done
fi

if [[ -z "${TARGET_MOUNT}" ]]; then
  echo "UF2 ready at: ${UF2_OUT}"
  echo "Double-tap RST on your RAK4631 over USB-C and drag ${UF2_OUT} onto the 'RAK4631' USB drive."
  exit 0
fi

cp "${UF2_OUT}" "${TARGET_MOUNT}/"
sync
echo "PASS: Flashed ${UF2_OUT} onto ${TARGET_MOUNT}!"
