# Architecture

## Layers

```
application
  |  credentials, OTA envelopes, provisioning bundles
  +--------------------------------------------------------
  |  PECS core (pure C11, allocation-free)
  |    identity  credential  session (Noise XX)  d2d router  ota
  +--------------------------------------------------------
  |  PAL vtable: time, entropy, lock, log
  +--------------------------------------------------------
  |  platform: POSIX | FreeRTOS | Zephyr | bare-metal | STM32
```

The core never talks to hardware directly. Everything platform-specific
enters through `popopx_pal`:

```c
typedef struct popopx_pal {
    uint64_t (*time_ms)(void *ctx);
    int      (*random)(void *ctx, uint8_t *buf, size_t len);
    void     (*lock)(void *ctx);
    void     (*unlock)(void *ctx);
    void     (*log)(void *ctx, int level, const char *msg, size_t len);
    void *ctx;
} popopx_pal;
```

Install one with `popopx_pal_set()`; the SDK ships POSIX, FreeRTOS, Zephyr
and bare-metal implementations, plus an STM32 board layer.

## Trust model

1. A device is its Ed25519 key pair. The 32-byte seed is the only secret.
2. A credential is an issuer-signed grant of capabilities (MESSAGE, ROUTE,
   RELAY, PAIR) with a validity window. Self-issued credentials bootstrap a
   device with no authority.
3. First contact is paired out of band: public keys and credentials are
   exchanged through a QR code, provisioning bundle, or cable.
4. Sessions are mutually authenticated (XX + Ed25519 bind over the handshake
   hash); relays only ever see ciphertext and routing metadata.

## Data path of one encrypted frame

1. The application seals a record: `popopx_session_seal()` with the
   34-byte D2D header as AAD (TTL zeroed).
2. The router selects a link with `popopx_router_route_find()` and calls the
   link's `popopx_link_send` callback.
3. Each relay decrements TTL, re-authenticates the header per hop semantics
   and forwards; it cannot read or rewrite the payload.
4. The destination opens the record with `popopx_session_open()`, which
   enforces the anti-replay window before releasing plaintext.

## Resource model

- No `malloc` anywhere in the core.
- Session state ≈ 700 bytes; router ≈ 9 KB (RX ring dominated,
  `PECS_RX_QUEUE_BYTES`).
- All capacities are compile-time macros (see [API](api.md)).

## Repository layout

```
include/popopx/   public API and configuration macros
core/             protocol engine (C11 only)
pal/              posix, freertos, zephyr, baremetal
ports/stm32/      STM32F4/H5 board + PAL layer (CMSIS)
examples/esp32/   ESP-IDF component consumer (thermostat firmware)
examples/stm32/   stand-alone cross-build demo
tools/            popopx-provision, popopx-ota-sign
tests/            unit, integration and CLI suites
docs/             specification + bilingual documentation
```
