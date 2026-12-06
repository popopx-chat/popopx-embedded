/*
 * PECS v1.0 - STM32H563ZI (2 MB flash / 640 KB SRAM) linker script.
 * Secure-world image: flash is linked through the secure alias
 * 0x0C000000 (TZEN=1, the factory default on H563). SRAM1..SRAM3 are
 * contiguous at 0x20000000 (256K + 64K + 320K).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
ENTRY(Reset_Handler)

MEMORY
{
  FLASH (rx)  : ORIGIN = 0x0C000000, LENGTH = 2048K
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 640K
}

_estack = ORIGIN(RAM) + LENGTH(RAM);

SECTIONS
{
  .isr_vector :
  {
    KEEP(*(.isr_vector))
  } > FLASH

  .text :
  {
    *(.text .text.*)
    *(.rodata .rodata.*)
    . = ALIGN(4);
  } > FLASH

  .ARM.exidx :
  {
    *(.ARM.exidx*)
  } > FLASH

  _sidata = LOADADDR(.data);

  .data :
  {
    . = ALIGN(4);
    _sdata = .;
    *(.data .data.*)
    . = ALIGN(4);
    _edata = .;
  } > RAM AT > FLASH

  .bss (NOLOAD) :
  {
    . = ALIGN(4);
    _sbss = .;
    *(.bss .bss.*)
    *(COMMON)
    . = ALIGN(4);
    _ebss = .;
  } > RAM

  ._user_heap_stack (NOLOAD) :
  {
    . = ALIGN(8);
    end = .;
    _end = .;
    . = . + 0x800;
    . = ALIGN(8);
  } > RAM

  /DISCARD/ :
  {
    *(.eh_frame)
    *(.init)
    *(.fini)
  }
}
