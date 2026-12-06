# PECS on RP2040 - Pico UART bench link

A bare-metal demo for the **Raspberry Pi Pico (RP2040)** that runs the v1.1
high-level API (`popopx.h`) on the bare-metal PAL: `get_rand_32()` supplies
entropy, `time_us_64()` supplies the clock, credentials live in a RAM store
and UART1 carries one complete D2D frame per packet. Console output stays on
UART0.

The build uses pico-sdk **2.1.0** pinned by tag **and** commit
(`95ea6acad131124694cda1c162c52cd30e0aece0`) in `scripts/fetch-pico-sdk.sh`,
which CI runs before cross-building this example.

## Build

```sh
sh scripts/fetch-pico-sdk.sh
PICO_SDK_PATH="$PWD/third_party/pico-sdk" cmake -S examples/rp2040 \
    -B build-rp2040 -DPICO_BOARD=pico
cmake --build build-rp2040 -j
```

The build writes `pecs_rp2040.elf` plus `.uf2`/`.bin`/`.hex` next to it.
Flash by holding BOOTSEL while plugging the board in, then copying the
`.uf2` to the mounted drive.

The console prints the node id at boot:

```
pecs rp2040 demo: node 3f81a6d20c4b9e57
```

Once a trust anchor and a peer credential are wired in (see the integration
notes), the same event loop prints `peer up: <node id>`, `msg [demo] N
bytes` and `peer down: <node id>`.

## Wire framing

The bench link uses a 2-byte little-endian length prefix followed by exactly
one D2D frame (at most `PECS_MAX_FRAME_SIZE` = 1024 bytes):

```
len_lo || len_hi || frame[0..len)
```

Received frames are fed to `popopx_transport_receive(&h, 1, frame, len)`;
a zero or oversized length is treated as desync and the receiver falls back
to hunting for the next header. This is a bench framing, not a PECS wire
format — swap in your own `popopx_transport` for production links.

## Target notes

| | Raspberry Pi Pico |
|---|---|
| Board | RP2040, `-DPICO_BOARD=pico` |
| SDK | pico-sdk 2.1.0 (tag + commit pinned) |
| Link UART | `uart1`, 115200 8N1, TX GP4 / RX GP5 |
| Console | UART0 (`pico_enable_stdio_usb` off) |
| Entropy | `get_rand_32()` via `popopx_pal_baremetal_set_entropy()` |
| Time | `time_us_64() / 1000` via `popopx_pal_baremetal_set_time()` |
| Storage | `popopx_memstore` (RAM only, 4 x 1024 bytes) |
| Config | `policy_caps = PECS_CAP_MESSAGE`, `link = 1` |

## Layout

```
examples/rp2040/
  CMakeLists.txt   pico-sdk app: core sources + pal/baremetal
  src/main.c       high-level API bench link
```

## Integration notes

- **Bring-up, not a full peer demo.** The shipped `popopx_config` sets no
  `trust_anchor` and no credential, so inbound peers stop at credential
  verification: v1.1 anchoring is mandatory and `popopx_init()` has no way
  to accept unanchored credentials. Set `cfg.trust_anchor`, provision a
  credential and call `popopx_pair()` or `popopx_connect()` to reach
  `POPOPX_EVENT_PEER_UP`; [Quickstart](../../docs/en/quickstart.md) walks
  through that flow.
- The bare-metal PAL is completely inert until both hooks are set:
  `popopx_pal_baremetal_set_entropy()` and
  `popopx_pal_baremetal_set_time()` must run before
  `popopx_pal_set(popopx_pal_baremetal())`, otherwise identity generation
  reports an entropy failure. The demo does this first, before touching the
  UART.
- The identity is generated at boot and nothing is persisted, so every
  reset produces a new node id; the RAM store keeps only the `pair`, `crl`
  and `crl_epoch` keys for the lifetime of the image.
- The RP2040 has no integrated radio. A real deployment needs an external
  link (UART, SPI radio or a companion part) and a custom
  `popopx_transport`; the GATT mapping sketched in
  `include/popopx/transport.h` does not apply to this chip.
