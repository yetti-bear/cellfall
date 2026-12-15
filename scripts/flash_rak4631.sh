#!/usr/bin/env bash
set -euo pipefail

# CellFall™ 1-Command Bare-Metal ELF -> Flat Binary -> UF2 Builder & USB-C Flasher for RAK4631 (nRF52840 + SX1262)
# Usage:
#   ./scripts/flash_rak4631.sh --check-only              # Cross-compiles Cortex-M4F ELF, asserts vector table, & emits UF2
#   ./scripts/flash_rak4631.sh [/media/$USER/RAK4631]    # Copies UF2 firmware directly onto mounted RAK4631 bootloader drive

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MOUNT_OR_FLAG="${1:-auto}"
FW_DIR="${ROOT_DIR}/firmware/node-nrf52-solar"
# Lx-5: UF2/flat-binary output goes to the cargo target dir (`$CARGO_TARGET_DIR/uf2`), never into the source tree.
OUT_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}/uf2"
BIN_OUT="${OUT_DIR}/cellfall_rak4631_solar.bin"
UF2_OUT="${OUT_DIR}/cellfall_rak4631_solar.uf2"

echo "=== [1/3] Running CellFall™ RAK4631 (nRF52840 + SX1262 + Schmitt Solar + QSPI DTN) BSP Unit Tests ==="
cargo test --locked --manifest-path "${FW_DIR}/Cargo.toml"

echo "=== [2/3] Cross-Compiling Bare-Metal ARM Cortex-M4F ELF via build.rs (thumbv7em-none-eabihf, App Base 0x00026000) ==="
cargo build \
  --locked \
  --manifest-path "${FW_DIR}/Cargo.toml" \
  --bin rak4631_solar \
  --target thumbv7em-none-eabihf \
  --release

mkdir -p "${OUT_DIR}"
EFFECTIVE_TARGET_DIR="${CARGO_TARGET_DIR:-${FW_DIR}/target}"
ELF_PATH="${EFFECTIVE_TARGET_DIR}/thumbv7em-none-eabihf/release/rak4631_solar"

python3 - "${ELF_PATH}" "${BIN_OUT}" "${UF2_OUT}" <<'PY'
import pathlib
import struct
import sys

elf_path = pathlib.Path(sys.argv[1])
bin_path = pathlib.Path(sys.argv[2])
uf2_path = pathlib.Path(sys.argv[3])

elf = elf_path.read_bytes()

# 1. Hard-reject archive (.rlib) or non-ARM32 ELF inputs (Red-Team D-01 & C-7 CI gate!)
if elf.startswith(b"!<arch>\n"):
    raise SystemExit("FATAL (D-01): Input is an ar/rlib archive, not a linked Cortex-M4F ELF executable!")
if len(elf) < 52 or elf[:4] != b"\x7fELF":
    raise SystemExit("FATAL (D-01): Input is not a valid ELF32 binary!")

ei_class, ei_data = elf[4], elf[5]
if ei_class != 1 or ei_data != 1:
    raise SystemExit("FATAL (D-01): Expected 32-bit little-endian ARM ELF!")

(
    e_type,
    e_machine,
    _e_version,
    e_entry,
    e_phoff,
    _e_shoff,
    _e_flags,
    _e_ehsize,
    e_phentsize,
    e_phnum,
    _e_shentsize,
    _e_shnum,
    _e_shstrndx,
) = struct.unpack_from("<HHIIIIIHHHHHH", elf, 16)

if e_type != 2 or e_machine != 40:
    raise SystemExit(f"FATAL (D-01): Expected ET_EXEC (2) EM_ARM (40), got type={e_type} machine={e_machine}")

# 2. Extract all loadable PT_LOAD segments by physical flash LMA (p_paddr) — equivalent to `objcopy -O binary`
PT_LOAD = 1
APP_BASE = 0x00026000
APP_FLASH_CEILING = 0x000E2000  # N-7 / NEW-FW-9: preserves 0x000E2000..0x000ED000 for Boot Epoch Page B + NVMC DTN ring + salt page + Boot Epoch Page A

segments = []
saw_sram_relocated_data = False
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
        "<IIIIIIII", elf, off
    )
    if p_type == PT_LOAD and p_filesz > 0:
        if not (APP_BASE <= p_paddr < APP_FLASH_CEILING):
            raise SystemExit(
                f"FATAL (D-01): PT_LOAD segment LMA 0x{p_paddr:08x} outside RAK4631 app flash [0x26000..0xE2000)!"
            )
        if 0x20006000 <= p_vaddr < 0x20040000:
            saw_sram_relocated_data = True
        segments.append((p_paddr, elf[p_offset : p_offset + p_filesz]))

if not segments:
    raise SystemExit("FATAL (C-7): ELF contains zero non-empty PT_LOAD flash segments!")
if not saw_sram_relocated_data:
    raise SystemExit("FATAL (P2-02): Expected initialized SRAM .data PT_LOAD segment (VMA in 0x20006000..0x20040000, LMA in FLASH)!")

segments.sort(key=lambda s: s[0])
min_addr = segments[0][0]
max_addr = max(addr + len(data) for addr, data in segments)
if min_addr != APP_BASE:
    raise SystemExit(f"FATAL (C-7): Vector table must start at 0x{APP_BASE:08x}, got 0x{min_addr:08x}!")
if max_addr > APP_FLASH_CEILING:
    raise SystemExit(f"FATAL (N-7/NEW-FW-9): Firmware end 0x{max_addr:08x} overlaps BOOT_EPOCH_PAGE_B at 0x{APP_FLASH_CEILING:08x}!")

flat = bytearray(b"\xff" * (max_addr - APP_BASE))
for addr, data in segments:
    rel = addr - APP_BASE
    flat[rel : rel + len(data)] = data

# 3. Verify ARM Cortex-M4F Vector Table at 0x00026000 (Initial MSP + Thumb-2 Reset Vector)
if len(flat) < 64 or flat[:4] == b"\x7fELF" or flat[:8] == b"!<arch>\n":
    raise SystemExit("FATAL (D-01): Flat image contains container header instead of raw Cortex-M vector table!")

msp, reset_vec = struct.unpack_from("<II", flat, 0)
if not (0x20006000 < msp <= 0x20040000 and (msp % 8) == 0):
    raise SystemExit(f"FATAL (D-01): Invalid Cortex-M4F Initial MSP 0x{msp:08x} (expected 8B-aligned nRF52840 SRAM)!")
if (reset_vec & 1) != 1 or not (APP_BASE <= (reset_vec & ~1) < max_addr):
    raise SystemExit(
        f"FATAL (D-01): Invalid Thumb-2 Reset vector 0x{reset_vec:08x} (entry=0x{e_entry:08x})!"
    )

bin_path.write_bytes(flat)

# 4. Package complete untruncated flat image into 512-byte Adafruit nRF52840 UF2 blocks (Family 0xADA52840)
MAGIC0 = 0x0A324655
MAGIC1 = 0x9E5D5157
MAGIC_END = 0x0AB16F30
FLAG_FAMILY = 0x00002000
FAMILY_NRF52840 = 0xADA52840

chunks = [bytes(flat[i : i + 256]) for i in range(0, len(flat), 256)]
num_blocks = len(chunks)
with uf2_path.open("wb") as f:
    for idx, ch in enumerate(chunks):
        padded = ch.ljust(256, b"\xff").ljust(476, b"\x00")
        hdr = struct.pack(
            "<IIIIIIII",
            MAGIC0,
            MAGIC1,
            FLAG_FAMILY,
            APP_BASE + idx * 256,
            256,
            idx,
            num_blocks,
            FAMILY_NRF52840,
        )
        blk = hdr + padded + struct.pack("<I", MAGIC_END)
        assert len(blk) == 512
        f.write(blk)

print(
    f"Verified Cortex-M4F Vector Table: MSP=0x{msp:08x}, Reset=0x{reset_vec:08x}, "
    f"FlatBin={len(flat)}B -> UF2={uf2_path} ({num_blocks} blocks, {num_blocks * 512}B, Family=0xADA52840)"
)
PY

if [[ "${MOUNT_OR_FLAG}" == "--check-only" ]]; then
  echo "PASS: CellFall™ RAK4631 bare-metal Cortex-M4F ELF, vector table, & UF2 verified (--check-only)."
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
