# Changelog

## 1.1.0

### High-level API

- New `popopx.h` handle (`popopx_init`, `popopx_pair`, `popopx_connect`,
  `popopx_publish`, `popopx_subscribe`, `popopx_poll`,
  `popopx_transport_receive`, `popopx_deinit`) over the unchanged v1 wire
  protocol: Noise handshakes, credential exchange, the two-layer permission
  model and topic pub/sub with `topic_len(1)||topic||payload` framing.
- `popopx_config` with transport, storage, signer, trust anchor,
  `policy_caps`, `crl_max_age_s` and `fail_closed` settings; a single event
  queue (`PEER_UP`, `PEER_DOWN`, `MESSAGE`).
- `transport.h`: one-function transport adapter. The BLE GATT mapping is a
  documented adapter contract only — no radio code ships.

### Pairing

- `pecs_pairing.h`: 121-byte self-signed offers (magic `0xB8`), base64url
  `popopx://pair` and `popopx://cred` URIs, a five-state pairing machine and
  a bearer vtable. `popopx_pair()` persists the result under storage key
  `pair`; `pecs_pair uri` / `pecs_pair show-uri` drive it from the CLI.

### Revocation

- `pecs_revocation.h`: signed CRLs with the `PR` magic, 56-byte header,
  40-byte entries, up to 16 entries (760 bytes), a monotonic `u32` epoch,
  ttl and local `max_age` checks, and the serial-0 wildcard. Loading fails
  open or closed per `popopx_config.fail_closed`. The high-level handle
  loads the list into `popopx.crl` and leaves the accept/refuse decision to
  the application.

### Secure storage

- `secure_storage.h` signer vtable (`pubkey`, `sign`) with
  `popopx_signer_sign_checked()` and a software reference backend, so a
  private key can stay in an HSM or secure element; `storage.h` persistence
  adapter with the in-RAM `popopx_memstore` (4 x 1024 bytes).

### Platform examples

- `examples/zephyr_nrf52` — nRF52840 DK on Zephyr v3.7.1 with the Zephyr
  PAL and UART framing; `examples/rp2040` — Pico (RP2040) with pico-sdk
  2.1.0, UART1 on GP4/GP5 and the bare-metal PAL wired for entropy and time.
- CI gains real `west build` and pico-sdk cross-build jobs.

### Breaking change: anchored credentials

- `popopx_credential_verify()` now takes a mandatory `trust_anchor`; NULL is
  rejected with `POPOPX_ERR_ARG`. Self-issued credentials verify only when
  issuer, subject and anchor are the same key. Issuance gains
  `popopx_credential_issue_signed()`, `popopx_credential_issue_delegated()`
  (enforced attenuation), `popopx_credential_effective_caps()` and
  `popopx_credential_permits()`.

### Tooling, packaging and docs

- `generated/pecs_constants.json` registry cross-checked by
  `scripts/gen_constants.py --check` in CI; `scripts/package-release.sh`
  ships `generated/` in the SDK staging tree.
- CTest grows to 14 entries (13 unit suites plus `cli_tools`); this
  documentation tree adds pages for each v1.1 subsystem in both languages.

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
