# Changelog

## 1.0.0

### Core protocol

- Ed25519 identities, node ids, and X25519 static key derivation from the
  same seed.
- Compact credentials with capability bits, validity windows and
  self-issued bootstrap grants.
- `Noise_XX_25519_ChaChaPoly_SHA256` with post-handshake Ed25519 identity
  binding.
- D2D frames with header-bound AEAD (TTL zeroed), explicit sequence
  numbers and a 64-entry sliding anti-replay window.
- TTL routing with split horizon, broadcast delivery and lock-free SPSC
  rings.
- POSIX, FreeRTOS, Zephyr and bare-metal PALs.

### Commercial additions

- **Signed OTA v1** — 148-byte PXFW envelope, publisher pinning,
  anti-rollback, streaming verifier, `POPOPX_ERR_VERSION`.
- **`popopx-provision`** — authority generation, credential issuance, PXPR
  bundle signing/verification, offline selftest.
- **`popopx-ota-sign`** — host signing of firmware envelopes with an
  in-process verification pass.
- **ESP-IDF component** — root `idf_component.yml`, `Kconfig`, dual-mode
  `CMakeLists.txt`; example thermostat firmware for ESP32-S3 (NVS identity,
  credential report, UART D2D bench link, A/B OTA, console).
- **STM32 package** — F407 and H563 stand-alone CMSIS cross-builds with
  linker scripts, startup code and board/PAL layer; no ST HAL required.
- **CI** — host Release + sanitizer, ESP32-S3 real firmware build, STM32
  dual-board cross-builds with size reports.
- **Docs** — bilingual tree (`docs/en`, `docs/zh-Hans`) with a parity gate
  and a route map for `embedded.popopx.chat`.
- **Packaging** — `scripts/package-release.sh` with reproducible manifests.

## Phase history

- Phase 0 — cryptographic core with FIPS/RFC vectors.
- Phase 1 — sessions, identity binding, routing, PALs.
- Phase 2 — OTA, provisioning, ESP32/STM32 commercial packages, CI,
  bilingual documentation.
