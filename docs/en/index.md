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
- **v1.1:** a five-call pub/sub API, dynamic QR pairing, signed
  revocation lists, and secure-element signing boundaries.
- **v1.2:** Phase 3 hardening — handshake/bind stall timeouts with
  fail-closed poison, in-session rekeying, rate-limited route
  advertisements with broadcast storm suppression, multi-publisher OTA
  rotation, fail-closed entropy, and the review-closure set: a unified
  authorization gate with a mandatory CRL consult, CRL epoch
  anti-rollback, and signer-bound initialization.

## What's new in v1.2.1

v1.2.1 is a security-closure release driven by an adversarial code review
of v1.2.0. It keeps every wire format and closes six gaps:

1. **Pairing replay across reboots** — accepted offers are recorded in a
   persisted ring, so a captured offer cannot pair twice on a device
   without an RTC (see [Pairing](pairing.md)).
2. **Noise static-key boundary** — identity-provider ABI 2 adds an X25519
   `dh` hook, so a secure element can run the handshake without the
   static scalar entering RAM (see [Secure storage](secure-storage.md)).
3. **CRL power-loss atomicity** — the revocation list now lives in an A/B
   slot pair with a commit marker and a one-time legacy migration (see
   [Revocation](revocation.md)).
4. **Delegation chains at the decision point** —
   `popopx_authorization_check_chain()` enforces attenuation, windows and
   per-link revocation when authorization happens (see
   [Credentials](credentials.md)).
5. **Route advert anti-forgery** — signed v2 adverts, issuer pinning,
   route aging and per-link rate limiting; unsigned adverts remain
   notice-level for mixed fleets (see [D2D frames and routing](d2d.md)).
6. **Concurrency contract and size tiers** — the threading contract is
   documented normatively, and CI enforces tiered size budgets plus a
   report-only stack-usage census (see [Porting](porting.md)).

## Status

| Item | State |
|------|-------|
| Version | 1.2.1 |
| License | MIT |
| Verification | Protocol & Host Verified (Compile & Host Simulated; Hardware Bring-up Pending) |
| Host CI | Release + ASan/UBSan CTest (21 entries), variant limits, fuzz smoke, gcovr coverage floor, constants check, docs parity, packaging |
| ESP32 | ESP-IDF component (`popopx/pecs`) + ESP32-S3 thermostat firmware |
| STM32 | F407 and H563 stand-alone CMSIS cross-builds |
| Zephyr | nRF52840 DK UART bench example (Zephyr 3.7.1) |
| RP2040 | Pico UART bench example (pico-sdk 2.1.0) |
| Site | `https://embedded.popopx.chat` (canonical pages mirrored from `docs/`) |

## Start here

- [Quickstart](quickstart.md) — the five-call high-level API in one page.
- [Getting started](getting-started.md) — build, test, flash in ten minutes.
- [Trust boundary](trust-boundary.md) — where the trust anchors live and the
  Mobile Profile v0.3 alignment status.
- [Production checklist](production-checklist.md) — pre-ship checklist and
  Path A/B/C integration.
- [Pairing](pairing.md) — the QR-sized offer/credential exchange and its
  trust-anchor rules.
- [Revocation](revocation.md) — signed CRLs with monotonic epochs.
- [Secure storage](secure-storage.md) — the signer vtable and the
  persistence adapter.
- [Mobile profile](mobile-profile.md) — the phone/BLE/UART integration
  contract.
- [Hardware bring-up](hardware-bringup.md) — two boards on one wire and a
  phone on BLE, with expected serial output.
- [Porting](porting.md) — bringing PECS to a new MCU, PAL and transport.
- [Architecture](architecture.md) — how the pieces fit together.
- [Security](security.md) — threat model and guarantees.
- [ESP32 platform](platforms/esp32.md) / [STM32 platform](platforms/stm32.md) /
  [Zephyr platform](platforms/zephyr.md) / [RP2040 platform](platforms/rp2040.md) —
  commercial integration packages and bench examples.
- The normative specification [`../PECS-v1.0.md`](../PECS-v1.0.md), its
  v1.1 delta [`../PECS-v1.1.md`](../PECS-v1.1.md) and the v1.2 addendum
  [`../PECS-v1.2.md`](../PECS-v1.2.md).

## Constants registry

`generated/pecs_constants.json` is the cross-language copy of every frozen
wire number — header sizes, magics, capability bits, CRL and pairing
layouts, limits and the SDK version. `scripts/gen_constants.py` generates
it and cross-checks it against `include/popopx/pecs_config.h`; CI runs
`python3 scripts/gen_constants.py --check` and fails on drift, so the C
headers and the JSON cannot diverge silently.

## What PECS is not

- Not a cloud service: no accounts, no telemetry, no service dependency.
- Not a PKI: trust is established by out-of-band pairing and pinned keys.
- Not a radio stack: reference adapters ship for UART and BLE GATT over
  the Mobile Profile; every other link (ESP-NOW, LoRa, ...) is yours.
  PECS secures the frames that travel over it.
