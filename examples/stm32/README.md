# PECS on STM32 (CubeHAL reference)

Bare-metal PAL wired to the STM32 hardware RNG and `HAL_GetTick()`, identity
generation, a self-issued credential and a Noise XX + transport loopback
proof over USART2.

`main.c` is written against the STM32F4 HAL and relies on a CubeMX project
for clock/RNG/UART init (`SystemClock_Config`, `MX_RNG_Init`,
`MX_USART2_UART_Init`) - it is a reference skeleton, not a standalone build.

## Integration (STM32CubeIDE)

1. Create an STM32F4 project for your board. Enable:
   - **RNG** peripheral (entropy source),
   - **USART2** at 115200 8N1 (printf console),
   - a GPIO (PA5 by default) for the heartbeat LED.
2. Add the PECS core and bare-metal PAL sources to the project:
   ```
   core/*.c            (13 files)
   pal/baremetal/pal_baremetal.c
   ```
3. Add include paths: `include/` and the folder holding `stm32f4xx_hal.h`
   (CubeMX adds the latter automatically).
4. Replace the generated `main.c` with `examples/stm32/main.c` (keep the
   CubeMX-generated `SystemClock_Config` / `MX_*_Init` definitions in your
   project; the sample calls them).
5. Build and flash. Open the USART2 console at 115200:

```
node_id: 74d54236b5b21299
self-credential: ok (105 bytes)
session loopback: ok (0)
```

## Notes

- No heap is used anywhere in the core; everything lives in caller-provided
  structs and fixed buffers. `popopx_session` is about 700 bytes, a
  `popopx_router` about 9 KB (RX queue dominated).
- `PECS_RX_QUEUE_BYTES` / `PECS_MAX_FRAME_SIZE` can be lowered with
  `-D` flags for RAM-constrained parts (e.g. `-DPECS_RX_QUEUE_BYTES=2048`).
- Identity persistence: store `id.seed` in flash (read-protected) or derive
  it from a secure element; the demo regenerates it every boot.
- To join traffic, implement `popopx_link_send` over your radio and feed
  received bytes into `popopx_router_handle`.
