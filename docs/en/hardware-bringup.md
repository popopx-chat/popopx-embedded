# Hardware bring-up: dual-node interop and the phone link

This page walks two development boards from a fresh checkout to a live
PECS link, and then puts a phone on the same device over BLE. The
interop engine is opt-in: the default example images and their size
budgets do not change, and a board only enters interop mode when its
role is set at compile time. The shared handshake/ping engine is
`examples/interop/pecs_interop.h`; the BLE device side is the reference
adapter described in the [Mobile profile](mobile-profile.md).

## What you need

- Two boards of one family: two ESP32-S3 boards, two nRF52840 DKs, or any
  two STM32 boards from the supported F407 / H563 set (mixing the two
  STM32 families works — the wire protocol is identical).
- Three jumper wires per pair: TX, RX and a common ground.
- The matching toolchain: ESP-IDF 5.4 for the ESP32 example, Zephyr 3.7.1
  (`west`) for the nRF52840, and `arm-none-eabi-gcc` plus
  `scripts/fetch-cmsis.sh` for STM32. Firmware builds only through these
  toolchains; the repository's host tests do not produce board images.
- Optional: a USB-UART adapter at 115200 8N1 for watching the STM32 link,
  whose console and D2D wire are the same UART.

## Wiring

All links are 3.3 V logic, 115200 baud, 8 data bits, no parity, one stop
bit, with TX crossed to RX in both directions and a common ground. Never
connect 5 V logic to any of these pins.

| Board pair | Link | Wiring |
|------------|------|--------|
| ESP32-S3 + ESP32-S3 | `UART_NUM_1` | GPIO17 (TX) -> peer GPIO18 (RX); GPIO18 (RX) <- peer GPIO17 (TX); GND to GND. The pins come from `APP_LINK_UART_TX` / `APP_LINK_UART_RX`. The console stays on USB Serial/JTAG. |
| nRF52840 DK + nRF52840 DK | UART1 | P1.02 (TX) -> peer P1.01 (RX); P1.01 (RX) <- peer P1.02 (TX); GND to GND. These are the Zephyr 3.7.1 board default `uart1_default` pins; the overlay only enables UART1 at 115200. The console stays on the DK's USB VCOM (UART0). |
| STM32 + STM32 | console USART | F407: USART2 PA2 (TX) / PA3 (RX), AF7. H563: USART3 PD8 (TX) / PD9 (RX), AF7. Cross TX to RX and share GND. The console is the link: log lines and D2D frames share the same two wires. |

The examples generate a fresh Ed25519 identity on every boot, so two
nodes are different peers without any provisioning step. The wire
protocol is the standard D2D framing: a u16 little-endian length prefix
followed by one complete frame (see [D2D](d2d.md)).

## Build and flash

ESP32-S3 — set the role in menuconfig, everything else can stay at the
defaults:

```
idf.py -B build set-target esp32s3
idf.py -B build menuconfig      # PECS thermostat example -> APP_INTEROP_ROLE
idf.py -B build -p /dev/tty.usbmodemXXXX flash monitor
```

Build node A with `APP_INTEROP_ROLE=1` (initiator) and node B with
`APP_INTEROP_ROLE=2` (responder). The default `0` keeps the board in the
plain thermostat demo.

Zephyr — pass the role as a Kconfig override; the board overlay is
applied automatically:

```
west build -b nrf52840dk/nrf52840 examples/zephyr_nrf52 -d build/a -- -DCONFIG_APP_INTEROP_ROLE=1
west flash -d build/a
west build -b nrf52840dk/nrf52840 examples/zephyr_nrf52 -d build/b -- -DCONFIG_APP_INTEROP_ROLE=2
west flash -d build/b
```

STM32 — populate CMSIS once, then build each role as an ordinary CMake
target (the artifact is `pecs_stm32_demo.elf`):

```
scripts/fetch-cmsis.sh
cmake -S examples/stm32 -B build-a -DPECS_STM32_BOARD=f407 -DPECS_INTEROP_ROLE=1
cmake --build build-a
cmake -S examples/stm32 -B build-b -DPECS_STM32_BOARD=f407 -DPECS_INTEROP_ROLE=2
cmake --build build-b
```

Flash each ELF with your probe (`st-flash`, OpenOCD or pyOCD). Use
`-DPECS_STM32_BOARD=h563` for the H563 target; a F407 board can be node
A against an H563 node B.

## Expected serial output

Both nodes print their role at boot and then the same three milestones:

```
interop role 1
[PECS-INTEROP] HANDSHAKE_OK
[PECS-INTEROP] ROUTE_ADVERTISE_OK
[PECS-INTEROP] D2D_PING_PONG_OK
```

The role line differs per platform: STM32 prints `interop role 1` on the
console UART, ESP32 logs `role initiator` under the `pecs-itp` tag, and
Zephyr prints `pecs nrf52 interop node <id> role 1` before the loop.

- `HANDSHAKE_OK` — the Noise XX handshake plus identity binding
  completed. The initiator starts within the first service tick; on a
  clean wire the responder prints its own line well under a second
  later, because it only becomes established after reading the final
  bind reply.
- `ROUTE_ADVERTISE_OK` — a signed route advertisement from the peer has
  been learned, usually about half a second to one second after the
  handshake. Advertisements repeat every 500 ms.
- `D2D_PING_PONG_OK` — the initiator's sealed ping was answered. Pings
  are sent every 5 s after the route is up; the line is printed once.
- `[PECS-INTEROP] HANDSHAKE_RETRY` — a handshake leg was lost or a peer
  restarted. The engine retransmits the pending leg every second and
  restarts a stalled handshake after 15 s without progress. Occasional
  retries on a marginal wire are normal; a continuous stream is a wiring
  or role problem, not something to retry away.

On the STM32 pair the console UART carries both log lines and frames.
Each log line is wrapped in `\r\n`, so the peer's length parser reads an
out-of-range length (any printable second byte gives a length above
`PECS_MAX_FRAME_SIZE`) and resynchronises on the next real prefix. When
you watch that UART with a USB-UART adapter, expect binary frame bursts
between the readable lines.

## Phone pairing and BLE control

The phone side is an application built against the
[Mobile profile](mobile-profile.md); this repository ships the device
adapters. Client-side status (baseline sync 2026-12-16): Android
`feat/android-parity` @ `23003e3b1` speaks the binary credential, CRL
and Auth-status contract end to end and reads the 0004 value as URI text,
routing it through `popopxPecsOfferValidate` (code-verified); iOS
`feat/ios-dev` @ `6d97c67e2` implements the same binary contract and its
Offer parser accepts the firmware `popopx://pair?v=1&d=` URI and validates
the embedded 121-byte offer (source-verified), though its live UI still
uses the JSON control path. Neither feature branch is released and no
client/board combination has run on hardware yet — see
[Interop evidence](interop-evidence.md) and the
[cross-platform reconciliation report](../reports/MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION.md)
(the earlier reconciliation snapshot `7287f9702` / `6bd192f7f`, measured
2026-12-07, is historical).
Enable one by building with the bundled fragment, which also
enables the Bluetooth stack and sets interop role 1:

```
export SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.mobile.defaults"
export SDKCONFIG="build-mobile/sdkconfig"
idf.py -B build-mobile set-target esp32s3
idf.py -B build-mobile build flash monitor
```

```
west build -b nrf52840dk/nrf52840 examples/zephyr_nrf52 -d build/mobile -- -DEXTRA_CONF_FILE=prj_mobile.conf
west flash -d build/mobile
```

Pin the provisioning authority before trusting any push: set
`APP_MOBILE_AUTHORITY_PUB_HEX` (ESP32 menuconfig) or
`CONFIG_APP_MOBILE_AUTHORITY_PUB_HEX` (Zephyr fragment) to the 64-hex
Ed25519 public key of your mobile authority. With an empty pin the
bridge still advertises and serves the QR offer, but every
Authorization or CRL write is rejected with `POPOPX_ERR_CREDENTIAL` and
the console says so at boot. The reference station tool is
`popopx-provision`: `popopx-provision authority --out authority.seed`
creates the key pair and `popopx-provision issue` mints a device
credential.

1. Read the offer. The console prints the QR content as
   `popopx://pair?v=1&d=...` at boot and after every phone connection;
   the phone scans that QR code or reads characteristic `5ec50004`
   (Offer) for the same URI. The offer is signed by the device identity.
2. Connect the GATT service `5ec50001-706f-4f70-8a2b-706f706f7821`,
   request an ATT MTU of at least 247, and subscribe to the TX
   characteristic `5ec50003` (CCCD notify bit).
3. Run the Noise XX handshake as the initiator over RX `5ec50002` / TX
   `5ec50003`, using one length-prefixed D2D frame per unit. The device
   answers on link 1 and logs `phone up: <id>` once the session is
   ACTIVE.
4. If the device has no credential yet, write one signed credential to
   the Authorization characteristic `5ec50005` (subject = the device
   public key, signed by the pinned authority, carrying
   `PECS_CAP_MESSAGE`). Read the same characteristic for the status —
   `credential stored` means the handle reloaded; `credential rejected
   (<code>)` names the failing `POPOPX_ERR_*` value.
5. Publish to topic `cmd`. The example subscribes to `cmd`, logs
   `cmd [cmd] <n> bytes`, and echoes the payload on topic `ack`, which
   the phone receives as a TX notification.
6. Push a signed CRL by writing it to characteristic `5ec50006`; the
   console logs `crl push: 0` on success. A list that is not strictly
   newer than the stored epoch is rejected by the CRL store.

The UART interop rig and the BLE bridge can run at the same time on one
board: the interop engine owns the router on link 0, the BLE bridge owns
a high-level handle on link 1, and both use the same identity.

## Troubleshooting

- No `[PECS-INTEROP]` lines at all: the role is still 0, or the image was
  built before the interop sources were added. The boot banner prints
  the role line only when interop mode is compiled in.
- One node prints `HANDSHAKE_OK`, the other keeps retrying: check that
  TX is crossed to RX (not TX to TX), that both boards share ground, and
  that both run 3.3 V logic.
- Both nodes print `HANDSHAKE_RETRY` forever: both boards were built
  with the same role. One side must be the initiator (1) and the other
  the responder (2).
- `ROUTE_ADVERTISE_OK` never appears: the wire is working in one
  direction only, or the peer rebooted; recheck the RX side of each
  board.
- Zephyr pinout differs on your carrier board: override `pinctrl-0` /
  `pinctrl-1` for `&uart1` in the application overlay; the example only
  sets the speed to 115200.
- The BLE service is missing on the phone: the fragment was not applied
  (`SDKCONFIG_DEFAULTS` / `EXTRA_CONF_FILE`), or `APP_BLE_MOBILE` was
  silently disabled because `BT_ENABLED` is off — the Kconfig option
  depends on it.
- Authorization writes are rejected: read the Authorization
  characteristic for the status code. `-13` (`POPOPX_ERR_BINDING`) means
  the credential belongs to a different device public key, `-12`
  (`POPOPX_ERR_CREDENTIAL`) means a bad signature, a missing
  `PECS_CAP_MESSAGE` capability or an unset authority pin.
- The phone receives no notifications: the notify bit was never written
  to the TX CCCD, or the phone disconnected and the device is
  re-advertising.
