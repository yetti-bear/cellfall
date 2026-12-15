/* Nordic nRF52840 (RAKwireless RAK4631) Linker Script:
 * - 0x00000000..0x00026000 (152 KiB): MBR + Nordic S140 SoftDevice v6 (0x26000 app origin; S140 v7 needs 0x27000 and is not used by this layout, NEW-FW-7)
 * - 0x00026000..0x000E2000 (752 KiB): Application FLASH (N-7, NEW-FW-9)
 * - 0x000E2000..0x000E3000 (  4 KiB): Alternating Boot Epoch Page B (CRC-32C 2-word records, brownout-safe A/B ping-pong, NEW-FW-9)
 * - 0x000E3000..0x000EB000 ( 32 KiB): Non-volatile NVMC DTN Custody Ring (128 x 256B CRC-32C slots, M-16; release tombstones N-6)
 * - 0x000EB000..0x000EC000 (  4 KiB): Write-once Hardware TRNG Identity Salt page (magic + CRC-32C, H-11, N-7)
 * - 0x000EC000..0x000ED000 (  4 KiB): Alternating Boot Epoch Page A (CRC-32C 2-word records; legacy salt words 0..10 read once for N-7 migration, NEW-FW-9)
 * - 0x000ED000..0x00100000 ( 76 KiB): Untouched Adafruit LittleFS + UF2 Bootloader
 */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x00026000, LENGTH = 752K
  RAM   (rwx) : ORIGIN = 0x20006000, LENGTH = 232K
}

_stack_start = ORIGIN(RAM) + LENGTH(RAM);

/* N-7 / NEW-FW-9: application FLASH must end at or below Boot Epoch Page B at 0x000E2000 (board_rak4631::flash_map). */
ASSERT(ORIGIN(FLASH) + LENGTH(FLASH) <= 0x000E2000, "N-7/NEW-FW-9 application FLASH overlaps Boot Epoch Page B at 0x000E2000");

ENTRY(Reset);

SECTIONS
{
  .vector_table ORIGIN(FLASH) :
  {
    KEEP(*(.vector_table.sp))
    KEEP(*(.vector_table.exceptions))
    KEEP(*(.vector_table.irqs))
  } > FLASH

  .text :
  {
    . = ALIGN(4);
    *(.text .text.*)
    . = ALIGN(4);
  } > FLASH

  .rodata :
  {
    . = ALIGN(4);
    *(.rodata .rodata.*)
    . = ALIGN(4);
  } > FLASH

  .data : ALIGN(4)
  {
    _sdata = .;
    *(.data .data.*)
    . = ALIGN(4);
    _edata = .;
  } > RAM AT > FLASH

  _sidata = LOADADDR(.data);

  .bss (NOLOAD) : ALIGN(8)
  {
    _sbss = .;
    *(.bss .bss.* COMMON)
    . = ALIGN(8);
    _ebss = .;
  } > RAM

  /DISCARD/ :
  {
    *(.ARM.exidx .ARM.exidx.* .ARM.extab .ARM.extab.*)
  }
}
