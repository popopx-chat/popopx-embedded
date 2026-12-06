# PECS on STM32 - commercial bring-up package

A stand-alone Cortex-M demo for **STM32F407** (Cortex-M4) and **STM32H563**
(Cortex-M33, secure world) that builds with `arm-none-eabi-gcc` alone: no
CubeMX project, no ST HAL, no vendor IDE. Only the pinned CMSIS device
headers are needed.

The firmware runs the complete PECS self-test on target:

```
PECS v1.0 on STM32F407VG (Cortex-M4)
node_id=0f3c1d9a77b0c245
public=877022fa...                       (32-byte Ed25519 key)
self-credential: ok (105 bytes)          (issue + verify)
session loopback: ok                     (XX m1..m3 + bind + sealed records)
self-test done; heartbeat on
```

## Build

```sh
scripts/fetch-cmsis.sh                 # pinned CMSIS_6 + device families

cmake -S examples/stm32 -B build-f407 -DPECS_STM32_BOARD=f407
cmake --build build-f407               # -> pecs_stm32_demo.elf/.hex/.bin + size

cmake -S examples/stm32 -B build-h563 -DPECS_STM32_BOARD=h563
cmake --build build-h563
```

Requirements: `cmake >= 3.20`, `arm-none-eabi-gcc` with newlib
(`gcc-arm-none-eabi` on Debian/Ubuntu; the `xpack-arm-none-eabi-gcc` or
ARM GNU toolchain tarballs on macOS).

The build prints a Berkeley `size` report and writes `.hex`/`.bin` next to
the ELF; CI publishes the same numbers as a Flash/RAM report.

## Target notes

| | STM32F407VG | STM32H563ZI |
|---|---|---|
| Core | Cortex-M4 | Cortex-M33 (`-mcmse`) |
| Flash / RAM | 1024K / 128K @ 0x08000000 | 2048K secure @ 0x0C000000 / 640K |
| Clock | HSI 16 MHz (reset default) | HSI 64 MHz (reset default) |
| Console | USART2 PA2/PA3, 115200 8N1 | USART3 PD8/PD9, 115200 8N1 |
| LED | PD12 | PB0 |
| RNG clock | AHB2 (16 MHz) | HSI48, enabled at boot |
| Linker | `ports/stm32/linker/stm32f407vg.ld` | `ports/stm32/linker/stm32h563zi.ld` |

**H563 / TrustZone:** the image is a secure-world application linked through
the secure flash alias `0x0C000000`, matching a part with TrustZone enabled
(TZEN=1, the factory state of H563). The board layer uses the CMSIS secure
peripheral aliases (`GPIOx_S`, `USART3_S`, `RNG_S`), which is why the build
adds `-mcmse`.

Pins follow the NUCLEO-144 wiring (USART3 VCP on PD8/PD9, user LED PB0).
On a custom board change the four macros in `ports/stm32/board.c`.

## Layout

```
ports/stm32/
  include/popopx_stm32.h     board API + PAL vtable
  board.c                    clocks, UART, RNG (bounded waits), SysTick, LED
  pal_stm32.c                popopx_pal -> board layer
  startup/startup.c          C vector table, data/bss init, SystemInit
  linker/*.ld                per-family memory maps
  cmake/arm-none-eabi.cmake  cross toolchain file
examples/stm32/
  CMakeLists.txt             dual-board build
  main.c                     self-test firmware
scripts/fetch-cmsis.sh       tag+SHA-pinned CMSIS clone
```

## Integration notes

- The core is allocation-free; the demo uses only stack and static storage.
  `popopx_session` is about 700 bytes, a `popopx_router` about 9 KB (RX
  queue dominated). Lower `PECS_RX_QUEUE_BYTES` / `PECS_MAX_FRAME_SIZE`
  with `-D` flags on RAM-constrained parts.
- Identity persistence is the application's job: this demo regenerates the
  seed each boot (it prints only the public key and node id). Production
  images inject a 32-byte seed from the provisioning station into
  read-protected flash and call `popopx_identity_from_seed()`.
- To join traffic, implement `popopx_link_send` over your radio and feed
  received frames into `popopx_router_handle`, exactly as the ESP32 example
  does over UART.
- RNG access is bounded: if the peripheral never reports `DRDY`, the demo
  reports `entropy failure` and fast-blinks instead of hanging.
