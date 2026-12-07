# Zephyr platform (nRF52840)

`examples/zephyr_nrf52/` is a Zephyr application for the Nordic nRF52840 DK
that runs the v1.1 high-level API over a UART bench link. It exercises the
Zephyr PAL, the RAM storage backend and a polling transport; it is a bench
bring-up, not a product image.

## What the example is

- Zephyr 3.7.1, board target `nrf52840dk/nrf52840`, west build.
- `popopx_init()` with a generated identity, the RAM credential store and
  a UART transport. No trust anchor and no credential: the demo never
  calls `popopx_connect()`, so no encrypted session is established.
- Subscribes to the topic `demo` and prints `PEER_UP`, `PEER_DOWN` and
  `MESSAGE` events with `printk()` on the board console (UART0).
- The D2D link runs on UART1, so console logging and protocol traffic do
  not share a wire.

## Build

```sh
# inside a Zephyr 3.7.1 workspace (west init / west update already done)
west build -b nrf52840dk/nrf52840 examples/zephyr_nrf52 \
    -d build-nrf52 --pristine

west flash -d build-nrf52
```

The application's `CMakeLists.txt` compiles the whole `core/` library plus
`pal/zephyr/pal_zephyr.c` from this repository; there is no library to
install first and no Kconfig symbol to enable beyond the project config.

## Project files

| file | purpose |
|------|---------|
| `CMakeLists.txt` | `find_package(Zephyr)`, core sources, `pal/zephyr`, `include/` |
| `prj.conf` | `CONFIG_ENTROPY_GENERATOR` (for `sys_rand_get`), `CONFIG_SERIAL`, 8 KB main stack |
| `nrf52840dk_nrf52840.overlay` | enables `uart1` at 115200 with the board's default pin routing |

`CONFIG_ENTROPY_GENERATOR` is not optional: the Zephyr PAL feeds
`sys_rand_get()` into the PAL entropy hook and a missing entropy driver
fails `popopx_identity_generate()` loudly. The 8 KB main stack covers the
`popopx_config` plus local buffers used by the demo loop; the `popopx`
handle itself is static.

## UART bench-link framing

The wire format between two boards is deliberately trivial:

```
[2-byte little-endian length][one complete D2D frame]
```

- The transport's `send()` writes the length prefix and then the frame
  with `uart_poll_out()`, one byte at a time.
- The receive path is a byte pump (`uart_poll_in()` in a loop) with a
  two-state parser: collect the 2-byte header, then collect exactly that
  many bytes, then call
  `popopx_transport_receive(&g_peers, 1, frame, len)`.
- Lengths of 0 or above `PECS_MAX_FRAME_SIZE` (1024) are treated as
  desynchronisation: the parser drops the header and hunts for the next
  one instead of buffering garbage.
- Link index 1 is used on both ends (`cfg.link = 1`), so route entries and
  incoming frames agree.

This framing matches the ESP32 and RP2040 bench links, so a nRF52840 board
can talk to either over the same UART protocol.

## RAM storage and PAL wiring

`popopx_memstore` provides the storage adapter (4 slots, 1024-byte
values). The pairing credential, CRL and CRL epoch therefore live only in
RAM: everything is regenerated on reboot. The Zephyr PAL supplies:

- `k_uptime_get()` as the monotonic millisecond clock,
- `sys_rand_get()` as cryptographic entropy,
- a statically defined `k_mutex` for the optional lock hooks.

Install it with `popopx_pal_set(popopx_pal_zephyr())` before generating
the identity, as `main.c` does.

## What is demo-only

- The identity is generated on every boot; nothing is persisted.
- No trust anchor, no credential, no pairing and no CRL: peers cannot be
  authenticated as-is. Add an anchor and a credential to run a session, as
  in [Quickstart](../quickstart.md).
- The application never calls `popopx_publish()`; it is receive/observe
  only.
- UART1 uses the DK's default pin routing; a custom board needs its own
  overlay.
- BLE is off by default: the example ships a Mobile Profile v0.2 GATT
  bridge (`src/app_ble_mobile.c`) that compiles only with
  `CONFIG_APP_BLE_MOBILE`, and the default demo keeps running on UART1.
  Enabling it also needs the Bluetooth stack in the project
  configuration (`prj_mobile.conf`).

## CI

The `zephyr-nrf52` job runs after the host job in
`zephyrprojectrtos/zephyr-build:v0.26.18` (Zephyr SDK 0.16.9, the 0.16.x
line that Zephyr 3.7.1 requires), clones Zephyr at tag `v3.7.1`
pinned to commit `9f824289b28d7aea2eee74f62787c385a5005453` (failing
loudly if the tag moved), caches the workspace, builds the example with
`west build ... --pristine`, publishes `arm-zephyr-eabi-size` to the job
summary and uploads `zephyr.elf`, `zephyr.hex` and `zephyr.map`.
