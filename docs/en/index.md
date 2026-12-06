# PECS — Popopx Embedded Communication Standard

Self-sovereign, end-to-end encrypted messaging for embedded devices.
Pure C11, no external dependencies, no dynamic allocation, no central cloud.

PECS is the wire and trust standard behind Popopx device-to-device (D2D)
traffic:

- **Ed25519 identities** derived from a 32-byte seed — possession is the
  identity, there is no CA and no registration.
- **Issuer-signed capability credentials** with validity windows and
  self-issued bootstrap grants.
- **Noise XX sessions** (`Noise_XX_25519_ChaChaPoly_SHA256`) implemented
  from scratch, followed by an Ed25519 identity bind.
- **TTL-routed D2D frames** where relays forward ciphertext they cannot
  read, with header-bound AEAD and a sliding anti-replay window.
- **Signed OTA** envelopes with publisher pinning and anti-rollback.
- **Factory provisioning** bundles signed by a provisioning authority.

## Status

| Item | State |
|------|-------|
| Version | 1.0.0 |
| License | MIT |
| Host CI | Release + ASan/UBSan CTest, constants check, packaging |
| ESP32 | ESP-IDF component (`popopx/pecs`) + ESP32-S3 thermostat firmware |
| STM32 | F407 and H563 stand-alone CMSIS cross-builds |
| Site | `https://embedded.popopx.chat` (canonical pages mirrored from `docs/`) |

## Start here

- [Getting started](getting-started.md) — build, test, flash in ten minutes.
- [Architecture](architecture.md) — how the pieces fit together.
- [Security](security.md) — threat model and guarantees.
- [ESP32 platform](platforms/esp32.md) / [STM32 platform](platforms/stm32.md) —
  commercial integration packages.
- The normative specification: [`../PECS-v1.0.md`](../PECS-v1.0.md).

## What PECS is not

- Not a cloud service: no accounts, no telemetry, no service dependency.
- Not a PKI: trust is established by out-of-band pairing and pinned keys.
- Not a radio stack: the transport (UART, ESP-NOW, BLE, LoRa, ...) is yours;
  PECS secures the frames that travel over it.
