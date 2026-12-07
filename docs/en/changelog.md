# Changelog

## 1.2.1

Security-closure release driven by an adversarial review of 1.2.0. Every
wire format is unchanged.

### Identity eligibility (Strategy 2)

- New `popopx_ed25519_public_key_eligible()`: a device identity must be a
  canonical encoding, decode to a curve point, be non-identity, and lie in
  the prime-order subgroup (`[8]P` prefilter, then `[L]P == identity`).
  Refusals return `POPOPX_ERR_AUTH` with a `popopx_ed25519_key_reason_t`;
  bad pointers/lengths return `POPOPX_ERR_ARG`. Every entry point that
  accepts an identity calls it before signature verification (offer decode
  and pairing accept, credential issuer and subject, CRL trust anchor, D2D
  origin adverts, OTA publisher, secure-storage signer, session connect
  peer, both bind directions, `popopx_init()`). Small-order, identity and
  mixed-torsion keys may verify signatures mathematically; eligibility is
  a separate decision. Verification semantics are unchanged and this is
  not a wire-format change.

### Pairing replay persistence

- `popopx_pairing_accept()` records every accepted offer in a persisted
  `PECS_PAIR_REPLAY_SLOTS` (4) ring under `PECS_STORE_KEY_PAIR_USED`, so a
  captured offer cannot pair twice on a device without an RTC. The ring
  record is CRC-protected (`POPOPX_ERR_CORRUPT` on damage), the store is
  written before the offer is reported accepted (a failed write fails the
  pairing with `POPOPX_ERR_IO`), and `popopx_pair_used_reset()` clears it.
  A pairing without a store keeps the v1 behaviour.

### Identity-provider ABI 2

- `POPOPX_IDENTITY_PROVIDER_ABI` 2 replaces the header-only ABI 1: the
  struct carries `public_key`, `sign` and a new X25519 `dh` hook, so a
  secure element runs the static Noise step without the scalar entering
  RAM (`dh` must reject an all-zero result). `popopx_session_init_provider()`
  produces the same transcript as `popopx_session_init_ex()` and
  self-verifies the identity proof before sending it;
  `popopx_identity_provider_software()` is the reference provider.
  `popopx_init()` rejects a wrong ABI or missing callback with
  `POPOPX_ERR_ARG` and a provider key that differs from the identity with
  `POPOPX_ERR_BINDING`.

### CRL two-slot atomicity

- `popopx_crl_store()` commits through an A/B slot pair plus the
  `PECS_STORE_KEY_CRL_COMMIT` marker: verify, require a strictly newer
  epoch (`POPOPX_ERR_VERSION` otherwise), erase the inactive slot, write
  the new slot, then the marker. Loading trusts only the marker-named slot
  with a matching epoch and never falls back; a torn marker or slot is
  `POPOPX_ERR_CORRUPT`, and a backend I/O error is reported regardless of
  `fail_closed`.
- One-time migration: when both slot keys are absent, the loader imports
  the v1.1 `crl` / `crl_epoch` pair once and never reads it again.
  `popopx_crl_store_clear()` clears all five CRL keys.

### Authorization-time chain gate

- `popopx_authorization_check_chain()` re-runs
  `popopx_credential_verify_chain()` against the pinned anchor at the
  decision point, pins the leaf subject in constant time and consults the
  CRL for every link — revoking an intermediate key denies the whole
  chain. `popopx_authorization_check()` is the depth-1 case; every
  refusal except `POPOPX_ERR_ARG` counts in `authz_denied`.

### Route anti-forgery and aging

- Signed v2 adverts: `popopx_router_set_advert_signer()` makes
  `popopx_router_advertise()` emit the signed form, and
  `popopx_router_set_advert_issuer()` pins the key whose adverts produce
  TRUSTED routes. Unsigned v1 adverts keep working at notice level for
  mixed fleets, and a trusted advert never displaces a STATIC route.
- Rate limiting and aging: `PECS_ADVERT_RATE_MAX` (8) adverts per ingress
  link per `PECS_ADVERT_RATE_WINDOW_MS` (1000 ms, applied by
  `popopx_router_handle_at()`), and `popopx_router_tick()` purges learned
  routes after `PECS_ROUTE_ADVERTISE_LIFETIME_MS` (90 s) without liveness
  evidence.
- New counters: `adverts_rate_limited`, `adverts_sig_rejected`,
  `adverts_trusted`, `routes_expired`.

### Concurrency contract, size tiers and tests

- The threading contract is documented normatively: a thread API that is
  never called from ISRs, an SPSC RX ring fed by the transport, single
  owner-thread calls for handle/tick/advertise, DROP_OLDEST restricted to
  single-threaded use, and link send callbacks in caller context.
- CI enforces three size tiers per board (schema 2; minimal +1% warning,
  recommended +3% gate, full +10% hard cap) and publishes a report-only
  `-fstack-usage` census.
- Fault-injection tests cover torn or corrupt CRL slots and markers,
  epoch rollback, backend I/O failures, pairing persist-before-OK and the
  provider boundary (all-zero `dh`, lying signer/scalar, zeroization).

## 1.2.0

### Session hardening

- Stall timeouts: `popopx_session_set_timeout()` arms a handshake/bind
  deadline and `popopx_session_tick()` enforces it. Every successful
  read/write slides the deadline; expiry poisons the session and returns
  `POPOPX_ERR_TIMEOUT` (-17). The high-level handle wires this from
  `popopx_config.session_timeout_ms` and `time_ms` (`popopx_init` returns
  `POPOPX_ERR_TIME` when a timeout is configured without a clock).
- Fail-closed poison: `popopx_session_poison()` and
  `popopx_session_poisoned()` wipe all key material after an auth, binding
  or crypto failure and refuse further read/write/seal/open with
  `POPOPX_ERR_STATE`; replay errors never poison. FAILED high-level slots
  are re-armable through `popopx_connect()`.
- `popopx_session_get_stats()` exposes cumulative counters: `tx_frames`,
  `rx_frames`, `replay_rejects`, `auth_rejects`, `timeouts`, `poisons`,
  `rekeys` and `rekey_stragglers`.
- Two-way rekey after ESTABLISHED: `popopx_session_rekey_seal_start`,
  `popopx_session_rekey_respond`, `popopx_session_rekey_commit`,
  `popopx_session_rekey_finish` and `popopx_session_rekey_abort`, an
  old-key tombstone of `PECS_REKEY_TOMBSTONE_FRAMES` (16) stragglers and
  the `POPOPX_CTRL_REKEY` (0x03) CONTROL kind. `popopx_rekey()` starts
  rounds with every ACTIVE initiated peer and `popopx_peer_state()` reports
  FREE/HANDSHAKE/WAIT_CRED/ACTIVE/FAILED.

### Router

- Route advertisements: `popopx_router_advertise()` floods a ROUTE_ADVERTISE
  CONTROL payload (kind 82, version 1, `{dst u64 LE, metric u8}` entries,
  self first with metric 0) at most once per `PECS_ROUTE_ADVERTISE_MS`
  (30 s); relays decrement TTL and add one to every metric.
- Broadcast storm suppression: a `PECS_BCAST_DEDUP_SLOTS` (16) `(src, seq)`
  table drops duplicate broadcasts, including locally injected copies that
  loop back; adverts bypass it by design.
- Queue overflow policy: `popopx_router_set_overflow()` selects
  `PECS_QUEUE_DROP_NEWEST` (0, default, lock-free SPSC) or
  `PECS_QUEUE_DROP_OLDEST` (1, single-threaded router contract).
- `popopx_router_get_stats()` reports routes in use, received and forwarded
  frames, drop reasons (TTL, no-route, full, duplicate, malformed) and
  advert counters.

### OTA

- Multi-publisher trust sets: `popopx_ota_begin_multi()` and
  `popopx_ota_verify_multi()` accept an envelope signed by any of up to
  `PECS_OTA_MAX_PUBLISHERS` (4) pinned publisher keys, so a key can be
  rotated with no service window: provision old and new, publish under the
  new key, then drop the old one.
- Streaming progress: `popopx_ota_set_progress()` receives the running byte
  count after every accepted update and a final `(image_len, image_len)` on
  success.
- Fail-safe boundary: finish-stage failures (short stream, hash or
  signature mismatch) wipe the verifier and return the new
  `POPOPX_ERR_ERASED` (-16); the caller must restart from the header.

### PAL entropy

- `popopx_random()` is fail-closed: a missing PAL hook or a hook failure
  returns `POPOPX_ERR_CRYPTO`, an all-zero "success" is wiped and rejected
  the same way, and handshakes, rekeys and pairing offers abort instead of
  falling back to predictable material.

### Review closure

- Unified authorization gate: `popopx_authorization_check()` verifies the
  credential against the pinned anchor, binds the subject in constant time,
  applies the no-RTC rule and consults the CRL on every decision. It backs
  the peer-credential handshake path, the local credential accepted by
  `popopx_connect()` and the persisted credential adopted by
  `popopx_init()`; a revoked `(subject, serial)` pair is refused under
  either `fail_closed` setting, which only chooses the outcome when no
  valid list is available (`POPOPX_ERR_NOTFOUND` when closed, fail-open on
  CRL availability when open).
- Runtime counters: `popopx_stats()` fills a `popopx_stats_snapshot` with
  `events_posted`, `events_dropped`, `authz_denied`, `pending` and
  `peers_active`. A pending-queue overflow drops the newest event and
  increments `events_dropped`; `pending` and `peers_active` are snapshots
  taken at call time.
- Signer identity binding: `popopx_init()` compares the explicit signer's
  `pubkey()` result with `identity.pub` in constant time and returns the
  new `POPOPX_ERR_BINDING` on a mismatch; NULL callbacks are
  `POPOPX_ERR_ARG` and callback errors propagate. The reserved
  `popopx_identity_provider` ABI (`POPOPX_IDENTITY_PROVIDER_ABI` 1) ships
  header-only and is not called by the core.
- CRL persistence hardening: load reports `POPOPX_ERR_NOTFOUND`,
  `POPOPX_ERR_CORRUPT` or `POPOPX_ERR_IO` (backend I/O always propagates,
  even with `fail_closed = 0`; malformed epoch keys and decode/verify
  failures are CORRUPT; freshness stays `POPOPX_ERR_TIME`). Load-time epoch
  anti-rollback rejects a blob older than `PECS_STORE_KEY_CRL_EPOCH`, and
  `popopx_crl_store()` erases the blob when the epoch write fails so the
  pair stays consistent.
- Delegation chains: `popopx_credential_verify_chain()` verifies depth
  1..`PECS_CRED_MAX_CHAIN` (4) root-first, re-checks capability and
  validity-window attenuation at verify time, accepts `SELF_ISSUED` only at
  the root, and takes a `popopx_time_info` so a no-RTC target denies any
  windowed link with `POPOPX_ERR_TIME` while `POPOPX_TIME_WALL` enforces
  the windows.
- New status codes: `POPOPX_ERR_CORRUPT` (-18) for persisted data that
  fails integrity checks and `POPOPX_ERR_IO` (-19) for storage backend
  failures.
- Pairing replay tests: a stale offer is `POPOPX_ERR_TIME` at accept, a
  credential for a foreign subject is `POPOPX_ERR_CREDENTIAL` at complete,
  a replay after ACTIVE is `POPOPX_ERR_STATE`, and every begin draws a
  fresh nonce.

### CI and documentation

- Host CI adds a variant-limits differential build (`-DPECS_MAX_ROUTES=24
  -DPECS_RX_QUEUE_BYTES=4096 -DPECS_MAX_TTL=8`), a 200k-mutation fuzz smoke
  (`PECS_FUZZ_ITERATIONS=200000`) and a gcovr coverage floor (87% over
  `core/`). Every firmware job enforces flash/RAM budgets through
  `scripts/check-size.py` and `scripts/size-budgets.json`.
- CTest grows to 18 entries (17 suites plus `cli_tools`); new suites are
  `test_router`, `test_mesh`, `test_entropy` and `test_fuzz`.
- New bilingual pages for the mobile profile (`mobile-profile.md`) and
  porting (`porting.md`), plus the normative v1.2 addendum
  `docs/PECS-v1.2.md`.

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
