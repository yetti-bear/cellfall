/* Nordic nRF52840 (RAKwireless RAK4631) Linker Script:
 * - 0x00000000..0x00026000 (152 KiB): MBR + S140 SoftDevice v6/v7
 * - 0x00026000..0x000E4000 (760 KiB): Application FLASH
 * - 0x000E4000..0x000EC000 ( 32 KiB): Non-volatile NVMC DTN Custody Ring (128 x 256B CRC-32C slots, M-16)
 * - 0x000EC000..0x000ED000 (  4 KiB): Persisted Hardware TRNG Salt + Wear-Leveled Boot Epoch (H-11)
 * - 0x000ED000..0x00100000 ( 76 KiB): Untouched Adafruit LittleFS + UF2 Bootloader
 */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x00026000, LENGTH = 760K
  RAM   (rwx) : ORIGIN = 0x20006000, LENGTH = 232K
}

_stack_start = ORIGIN(RAM) + LENGTH(RAM);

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
