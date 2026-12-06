# STM32 platform

A stand-alone commercial bring-up package for **STM32F407** (Cortex-M4) and
**STM32H563** (Cortex-M33, secure world): `arm-none-eabi-gcc` builds it with
pinned CMSIS headers only — no ST HAL, no CubeMX project, no vendor IDE.

## Port layer

```
ports/stm32/
  include/popopx_stm32.h   board API and PAL vtable
  board.c                  clocks, console UART, RNG (bounded waits), SysTick, LED
  pal_stm32.c              popopx_pal -> board layer
  startup/startup.c        C vector table, .data/.bss init, SystemInit
  linker/*.ld              per-family memory maps
  cmake/arm-none-eabi.cmake
```

## Build

```sh
scripts/fetch-cmsis.sh     # tag + SHA pinned CMSIS_6, device-f4, device-h5

cmake -S examples/stm32 -B build-f407 -DPECS_STM32_BOARD=f407
cmake --build build-f407    # elf/hex/bin + Berkeley size

cmake -S examples/stm32 -B build-h563 -DPECS_STM32_BOARD=h563
cmake --build build-h563
```

Requirements: CMake >= 3.20 and `gcc-arm-none-eabi` with newlib
(`gcc-arm-none-eabi` + `libnewlib-arm-none-eabi` on Debian/Ubuntu).

## Board defaults

| | STM32F407VG | STM32H563ZI |
|---|---|---|
| Core | Cortex-M4 | Cortex-M33 (`-mcmse`) |
| Flash / RAM | 1024K @ 0x08000000 / 128K | 2048K secure @ 0x0C000000 / 640K |
| Clock | HSI 16 MHz (reset default) | HSI 64 MHz (reset default) |
| Console | USART2 PA2/PA3 | USART3 PD8/PD9 |
| LED | PD12 | PB0 |
| RNG clock | AHB2 | HSI48 (enabled at boot) |

**TrustZone:** the H563 image is a secure-world application linked through
the secure flash alias `0x0C000000`, matching a part with TZEN=1 (factory
state). The port uses CMSIS secure peripheral aliases, hence `-mcmse`.

Change pins in `ports/stm32/board.c` for custom hardware.

## What the demo proves

`examples/stm32/main.c` prints over the console UART:

```
PECS v1.0 on STM32F407VG (Cortex-M4)
node_id=...
public=...
self-credential: ok (105 bytes)
session loopback: ok
self-test done; heartbeat on
```

- hardware RNG feeds the PAL entropy hook; a dead RNG fails loudly instead
  of hanging (bounded polls);
- identity generate -> self-issued credential (issue + verify) ->
  Noise XX m1..m3 + bind + one sealed record each way;
- no heap: all state is static or on the stack.

## CI

The `stm32` matrix job installs `gcc-arm-none-eabi`, fetches the pinned
CMSIS trees, cross-builds both boards and publishes
`arm-none-eabi-size -B/-A` to the job summary and the ELF/HEX/BIN as
artifacts.
