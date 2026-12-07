# PECS on nRF52840 - Zephyr UART bench link

A Zephyr application for the **nRF52840 DK** that brings up the v1.1
high-level API (`popopx.h`) on the Zephyr PAL: entropy from the Zephyr
entropy driver, a RAM credential store and a polling UART1 transport that
carries one complete D2D frame per packet. The board console stays on UART0
for logging.

The example is built by CI against Zephyr **v3.7.1** (pinned commit
`9f824289b28d7aea2eee74f62787c385a5005453`); `west build` for
`nrf52840dk/nrf52840` is the same command CI runs.

## Build

```sh
# inside a Zephyr v3.7.1 workspace with west on PATH
west build -b nrf52840dk/nrf52840 examples/zephyr_nrf52
west flash
```

The console prints the node id at boot:

```
pecs nrf52 demo: node 1b6f0c4a9e2d7710
```

Once a trust anchor and a peer credential are wired in (see the integration
notes), the same event loop prints:

```
peer up: 0f3c1d9a77b0c245
msg [demo] 4 bytes
peer down: 0f3c1d9a77b0c245
```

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

| | nRF52840 DK |
|---|---|
| Board target | `nrf52840dk/nrf52840` |
| Zephyr | v3.7.1 (tag + commit pinned in CI) |
| Link UART | `uart1`, 115200 8N1 (board default pin routing) |
| Console | UART0 (Zephyr console) |
| Entropy | `CONFIG_ENTROPY_GENERATOR=y` behind the Zephyr PAL |
| Storage | `popopx_memstore` (RAM only, 4 x 1024 bytes) |
| Config | `policy_caps = PECS_CAP_MESSAGE`, `link = 1` |

## Layout

```
examples/zephyr_nrf52/
  CMakeLists.txt               Zephyr app: core sources + pal/zephyr
  prj.conf                     entropy, 8 KB main stack, serial
  nrf52840dk_nrf52840.overlay  enables uart1 at 115200
  src/main.c                   high-level API bench link
```

## Integration notes

- **Bring-up, not a full peer demo.** The shipped `popopx_config` sets no
  `trust_anchor` and no credential, so inbound peers stop at credential
  verification: v1.1 anchoring is mandatory and `popopx_init()` has no way
  to accept unanchored credentials. Set `cfg.trust_anchor`, provision a
  credential and call `popopx_pair()` or `popopx_connect()` to reach
  `POPOPX_EVENT_PEER_UP`; [Quickstart](../../docs/en/quickstart.md) walks
  through that flow.
- The identity is generated at boot and nothing is persisted, so every
  reset produces a new node id; the RAM store keeps only the `pair`, `crl`
  and `crl_epoch` keys for the lifetime of the image.
- BLE is compiled only when enabled: `src/app_ble_mobile.c` is a Mobile
  Profile v0.3 GATT bridge (spec in `docs/en/mobile-profile.md`) that
  builds with `CONFIG_APP_BLE_MOBILE`; the default demo runs on UART1.
  `prj_mobile.conf` enables the bridge plus the Bluetooth stack, and an
  application can also implement `popopx_transport` over its own GATT
  service, keeping the length framing outside the D2D frame.
- All core sources are compiled from `core/` directly; there is no library
  target, so the application controls compiler flags and can trim
  `PECS_*` bounds per board.
