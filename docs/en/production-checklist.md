# Production checklist and integration paths

This page is the short pre-ship checklist and the three integration paths.
The normative detail stays in the linked pages.

## Production deployment checklist

- **Fail-closed entropy.** The PAL `random` hook must be a hardware CSPRNG.
  `popopx_random()` fails closed with `POPOPX_ERR_CRYPTO` when the hook is
  missing, returns an error or fills the buffer with zeros; handshakes abort
  instead of degrading. Smoke-test a 32-byte draw and an all-zero source
  before shipping. Never substitute a seeded PRNG.
- **CRL A/B atomic commit.** Persist revocation lists through the two-slot
  pair `crl_a` / `crl_b` and the 12-byte `crl_commit` marker. A new epoch
  must be strictly greater than the stored one (`POPOPX_ERR_VERSION`
  otherwise); the write order is erase the inactive slot, write the new
  slot, then write the marker. Storage must acknowledge only durable
  writes/erases. A torn marker or slot is `POPOPX_ERR_CORRUPT`; the inactive
  slot is never trusted. Legacy `crl` / `crl_epoch` are migrated once and
  erased. `popopx_crl_store_clear()` clears the five CRL keys.
- **Issuer Authority Pin.** Pin the 32-byte Ed25519 issuer public key in
  `popopx_config.trust_anchor` (BLE bridge: `APP_MOBILE_AUTHORITY_PUB_HEX`
  or `CONFIG_APP_MOBILE_AUTHORITY_PUB_HEX`, 64 hex characters). With no
  anchor no peer credential and no pairing is accepted. The authority seed
  stays on the provisioning station, mode 0600, backed up offline.
- **OTA multi-publisher signing.** Every image uses the 148-byte PXFW
  envelope signed by a pinned publisher; up to `PECS_OTA_MAX_PUBLISHERS`
  (4) public keys are pinned in firmware for rotation. The publisher seed
  stays on the signing host and never enters an image or device; keep
  anti-rollback enforced and treat a rejected image as not touching the
  boot slot.
- **Pairing replay persistence across reboot.** `popopx_pairing_accept()`
  writes the consumed offer to the CRC-protected `pair_used` ring before it
  reports success; a failed write fails the pairing with `POPOPX_ERR_IO`.
  The ring survives reboots, a damaged record is `POPOPX_ERR_CORRUPT`, and
  `popopx_pair_used_reset()` clears it on a factory re-home.
- **No-RTC time rule.** A credential with any nonzero validity window
  (`not_before` or `not_after`) is denied `POPOPX_ERR_TIME` when `cfg.time`
  is `NULL` or time is untrusted; the window is never extended by reading
  `now` as zero. For RTC-less fleets issue credentials with `not_before = 0`
  and `not_after = 0`; otherwise provide a trusted wall-clock callback.

## Path A — ESP32-S3 flash and expected serial output

1. Build and flash the reference firmware with ESP-IDF 5.4:
   `idf.py -B build set-target esp32s3`, choose `APP_INTEROP_ROLE` (0 plain
   thermostat, 1 initiator, 2 responder; build the two boards with 1 and 2),
   then `idf.py -B build -p /dev/tty.usbmodemXXXX flash monitor`.
2. For the BLE device role, build with
   `SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.mobile.defaults"` and
   `SDKCONFIG="build-mobile/sdkconfig"`, and set
   `APP_MOBILE_AUTHORITY_PUB_HEX` to the 64-hex issuer public key.
3. Expected serial output on the two-board UART rig: the boot role line
   (ESP32 logs `role initiator` under tag `pecs-itp`; STM32 prints
   `interop role 1`; Zephyr prints `pecs nrf52 interop node <id> role 1`),
   then `[PECS-INTEROP] HANDSHAKE_OK`, `[PECS-INTEROP] ROUTE_ADVERTISE_OK`
   and `[PECS-INTEROP] D2D_PING_PONG_OK`. Transient
   `[PECS-INTEROP] HANDSHAKE_RETRY` is normal; a continuous stream is a
   wiring or role problem. On the BLE bridge expect `phone up: <id>`,
   `credential stored` (or `credential rejected (<code>)`), `cmd [cmd] <n>
   bytes` and `crl push: 0`.
4. Error codes to recognise: `-12` `POPOPX_ERR_CREDENTIAL` (bad signature,
   missing capability or unset authority pin), `-13` `POPOPX_ERR_BINDING`
   (credential for a different device key), `POPOPX_ERR_STATE` (connect
   refused at ATT MTU 23), `POPOPX_ERR_TIMEOUT` (handshake deadline
   expired), `POPOPX_ERR_CRYPTO` (entropy failure) and `POPOPX_ERR_TIME`
   (windowed credential without a trusted clock).

See [Hardware bring-up](hardware-bringup.md) for wiring, Zephyr and STM32
build commands and the phone pairing sequence.

## Path B — high-level `popopx_*` API state machine

The handle is a single-owner state machine driven by `popopx_poll()` and fed
by `popopx_transport_receive()`:

| state | call or event | next state |
|-------|---------------|------------|
| uninitialised | `popopx_init(h, &cfg)` — copies identity, loads persisted credential and CRL | ready |
| ready | `popopx_pair(h, bearer, timeout_ms)` on first boot, or `popopx_connect(h, peer_pub, cred, len)` | handshake |
| handshake | `popopx_poll()` advances Noise XX and credential exchange; failure arms `POPOPX_EVENT_PEER_DOWN` | active on `POPOPX_EVENT_PEER_UP` |
| active | `popopx_subscribe(h, topic)`, `popopx_publish(h, topic, payload, len)`, `popopx_rekey(h)`; `popopx_poll()` delivers `POPOPX_EVENT_MESSAGE` | active, or `POPOPX_EVENT_PEER_DOWN` on failure |
| failed/down | reconnect explicitly with `popopx_connect()` (the failed slot stays `POPOPX_PEER_FAILED`) | handshake |
| any | `popopx_deinit(h)` wipes the handle | uninitialised |

Peer lifecycle values are `POPOPX_PEER_FREE`, `POPOPX_PEER_HANDSHAKE`,
`POPOPX_PEER_WAIT_CRED`, `POPOPX_PEER_ACTIVE` and `POPOPX_PEER_FAILED`
(`popopx_peer_state()`). `POPOPX_EVENT_PEER_UP` fires only after the Noise
session is established and the peer credential verified against the anchor
and policy. Payload buffers returned in an event are valid until the next
`popopx_poll()`. See [Quickstart](quickstart.md) for the five calls and the
complete example.

## Path C — PAL port checklist and minimal UART self-test

Checklist for a new RTOS or bare-metal target (see [Porting](porting.md)):

1. Install the `popopx_pal` vtable with `popopx_pal_set()` before any
   crypto, identity, pairing or session call.
2. Implement `random` (hardware CSPRNG, fills the whole buffer, returns 0),
   `time_ms` (monotonic milliseconds without wall-clock input) and optional
   `lock` / `unlock` / `log`; remember the 32-bit tick wrap near 49.7 days.
3. Provide a durable storage adapter with the v1.2.1 keys: `pair`,
   `pair_used`, `crl_a`, `crl_b`, `crl_commit`.
4. Implement the transport seam as a non-blocking `send(ctx, link, frame,
   len)`; on receive, frame exactly the 2-byte little-endian length +
   complete D2D frame and validate the length against `[34, 1024]` before
   `popopx_transport_receive()`, resynchronising on a bad length.
5. Keep the handle static or global (no dynamic allocation); respect the
   single-owner threading contract or serialise access.

Minimal UART self-test:

- Call `popopx_random()` for 32 bytes and require `POPOPX_OK`; an all-zero
  source must fail with `POPOPX_ERR_CRYPTO`.
- Call the installed `time_ms` hook twice and confirm the value is
  non-decreasing and advances with ticks.
- Configure the UART for 115200 8N1 (TX/RX crossed, common ground), inject
  `popopx_init()` with `trust_anchor` set and expect `POPOPX_OK`.
- Send one framed D2D message through the adapter and feed the received
  complete frame back through `popopx_transport_receive()`; on a two-node
  rig or host loopback, `popopx_poll()` must return `POPOPX_EVENT_PEER_UP`
  and `popopx_publish()` / `popopx_subscribe()` must round-trip a message.
