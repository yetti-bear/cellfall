/* Nordic nRF52840 (RAKwireless RAK4631) Linker Script above S140 SoftDevice v6/v7 (0x00026000)
 * and below Adafruit UF2 Bootloader (0x000F4000).
 */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x00026000, LENGTH = 808K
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
