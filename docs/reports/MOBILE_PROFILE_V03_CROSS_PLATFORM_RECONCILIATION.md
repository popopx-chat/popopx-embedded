# Mobile Profile v0.3 — cross-platform reconciliation (Android · iOS · Embedded C core)

- **Date:** 2026-12-07
- **Scope:** reconcile the PECS Mobile Profile v0.3 contract across the Embedded C core (authority),
  the Android client and the iOS client; refresh the evidence ledger and the bilingual evidence
  docs; report every difference and every unverified item without upgrading evidence.
- **Authority:** the Embedded C core is the protocol authority. Both client repositories are
  audited against it; this round changed no wire format, no core code, no test code and no client
  repository.
- **Performed:** repository re-measurement, source audit of all three contract surfaces, fresh
  client-side and embedded-side gate runs, SSOT + generated artifact refresh, bilingual doc update.
- **Not performed (on purpose):** no push, publish, deploy or release; no hardware run; no
  modification of `stable`/`master`, protected branches or release tags.
- **Baseline update:** 2026-12-16 — client baselines synced to Android `23003e3b1` / iOS
  `6d97c67e2`; see the baseline note and the closing addendum.

> **Baseline note (2026-12-16):** This report was measured on 2026-12-07 at embedded
> `d3d5c78`, Android `7287f9702` and iOS `6bd192f7f`. Those three snapshots are **historical**;
> the current aligned baseline is embedded `main` @ `7001fa8` (v1.2.1) with Android
> `feat/android-parity` @ `23003e3b1` and iOS `feat/ios-dev` @ `6d97c67e2`, as recorded in
> `docs/en/interop-evidence.md` and `scripts/hardware-matrix.json`. The measurement sections
> below are not rewritten; see the 2026-12-16 addendum at the end for what changed.

## 0. Evidence vocabulary and mapping rules

Fine-grained statuses used in this report (brief §3), and how each maps into the ledger's fixed
three-level vocabulary (`compile_verified`, `host_simulated`, `hardware_pending`):

| Status | Meaning | Ledger mapping |
|--------|---------|----------------|
| `NOT_RUN` | Not executed at all (e.g. board run, live-UI D2D). | `hardware_pending` when it is a radio path; otherwise recorded here only. |
| `BLOCKED` | Cannot run because a named precondition fails (dialect gap, missing sender). | `hardware_pending` with the blocking note. |
| `REPORT_PROVIDED_UNVERIFIED` | Only a report claims it; no independent check in this round. | Not used in the ledger; listed in this report. |
| `LOCAL_CODE_VERIFIED` | Local uncommitted tree reviewed. | Not applicable this round: every client tree is committed and pushed. |
| `CODE_VERIFIED` | Source reviewed plus unit/vector/fixture tests executed or byte-diffed locally. | Lane keeps its host level or stays `hardware_pending`; never upgrades a hardware row. |
| `HOST_SIMULATED` | Both wire ends execute deterministically on the host (embedded suites). | `host_simulated`. |
| `COMPILE_VERIFIED` | Compiled in CI, nothing executed on the board. | `compile_verified`. |
| `HARDWARE_PENDING` | No radio run, or blocked by a client dialect gap. | `hardware_pending`. |
| `HARDWARE_VERIFIED` | A recorded hardware run proves the lane. | Requires a non-empty `evidence.hardware_runs` entry; none exists. |

Mapping rules applied: (1) source/test evidence never upgrades a lane above its host level;
(2) a client dialect gap that blocks the lane maps to `hardware_pending`; (3) compile proofs are
`compile_verified` and nothing more; (4) `HARDWARE_VERIFIED` appears nowhere in this document or in
the ledger, because no hardware run exists.

## A. Repository baseline (re-measured 2026-12-07, not taken from earlier reports)

| Repo | Branch | HEAD | Remote | Tree | Notes |
|------|--------|------|--------|------|-------|
| `popopx-embedded` | `main` | `d3d5c78362d8c6e15f3b8d80cfb8ebd0b7459e11` | `origin/main` equal (`git ls-remote` matched) | clean | Six-job CI run `47814835219` green, zero failed/skipped steps |
| `popopx-chat-android` (clone of the `popopx-chat` monorepo) | `feat/android-parity` | `7287f9702158b2e2ed546d3e21cf333b4da68286` | `origin/feat/android-parity` equal | clean | Head is the Round G remediation commit; parent `c0898df47` |
| `popopx-chat-ios` (same monorepo) | `feat/ios-dev` | `6bd192f7f1fc3127b0c7a580d71edab82359fd61` | `origin/feat/ios-dev` equal | clean | Contains `6c506ac07` and `b909fe37d`; base `2dea62916` |

Release refs (both client clones): `master` = `stable` =
`7e8ce37260b4f0ff00da8708846fdb76dee58a17`; tag `v1.2.0` object
`36b3a2ee7cfe92b3ca80b51f312d87d2642b7956`, peeled commit
`b0f3202dfc3afa2d52a4c3390803f4a2b16bafc0`. None was touched.

Consequence: every client statement below is **feature-branch, unreleased** evidence. Nothing in
this document may be quoted as "the shipped Android/iOS app does X" unless the sentence says so.

Reconciliation with earlier reports: the Android Round G report's statement that the remediation
was uncommitted is outdated — the work is committed as `7287f9702` and pushed. The iOS audit
report's remote snapshot (`2dea62916`) is outdated — the branch now carries three further commits,
head `6bd192f7f`, all pushed.

## B. Protocol authority (embedded source anchors)

| # | Item | Authority |
|---|------|-----------|
| B1 | Service `5ec50001-706f-4f70-8a2b-706f706f7821`; RX `…0002` Write/Write Without Response; TX `…0003` Notify + CCCD; Offer `…0004` Read; Auth `…0005` Read+Write; CRL `…0006` Write/Write Without Response | `docs/en/mobile-profile.md:35-67`; adapters `examples/esp32/main/app_ble_mobile.c:7`, `examples/zephyr_nrf52/src/app_ble_mobile.c:68-120` |
| B2 | Binary PC credential: header 97 B, label ≤ 32, signature 64 B over header+label, total ≤ `PECS_CRED_MAX_SIZE` 193 B, exact-length decode | `include/popopx/pecs_config.h:37-40`, static asserts `:166-167`; `core/credential.c` (`encoded_prefix_len = header + label`) |
| B3 | No Auth fragmentation: one complete credential per write | `docs/en/mobile-profile.md:79-90` |
| B4 | Binary PR CRL: magic `'P'`, header 56 B, entry 40 B, ≤ 16 entries, 120..760 B | `include/popopx/pecs_revocation.h:46-49` |
| B5 | CRL epoch: strictly increasing; equal/lower rejected with `POPOPX_ERR_VERSION`; two-slot persistence + commit marker + CRC | `core/revocation.c:426` (`if (crl.epoch <= marker.epoch)`) |
| B6 | v0.3 fragments: BEGIN header 3 B + 38 B payload (`total u16 LE | epoch u32 LE | SHA-256[32]`), CHUNK header 6 B (`seq u16 LE | offset u16 LE`), COMPLETE 2 B | `examples/interop/pecs_ble_profile.h:69-74`; `docs/en/mobile-profile.md:132-176` |
| B7 | Write capacity `min(negotiated MTU − 3, 512)`: 23→20, 41→38, 247→244, 517→512 (517−3=514 clamped by the ATT 512 B attribute cap) | `examples/interop/pecs_ble_profile.h:86`, clamp `:376-377`; `docs/en/interop-evidence.md` MTU matrix |
| B8 | Auth status `state (1 B) | reason (signed int8, low 8 bits of the applying error) | UTF-8 text`; states IDLE 0, RECEIVED 1, VERIFYING 2, STORED 3, APPLIED 4, FAILED 5; only APPLIED means live | `examples/interop/pecs_ble_profile.h:113-120,177`; `docs/en/mobile-profile.md:79-90` |
| B9 | Offer: 121 B `0xB8 | peer_pub[32] | nonce[16] | i64le(not_after) | Ed25519 sig[64]` (57 B signed), URI `popopx://pair?v=1&d=<b64url(121)>` | `include/popopx/pecs_pairing.h:46-49`; `core/pairing.c:352-374` (uri builder) |
| B10 | D2D: `Noise_XX_25519_ChaChaPoly_SHA256` rev 34, empty prologue, phone initiator / device responder; header 34 B; u16 LE length prefix; frame ≤ 1024 B; replay window 64 | `core/session.c:2,20`; `include/popopx/pecs_config.h:25,49-50,76-78`, static assert `:164` |
| B11 | Rekey: role-locked, phone-only start; `popopx_session_rekey_seal_start` / `respond` / `commit` / `finish` / `abort`; 16-frame tombstone window | `core/session.c:873-1025`; `include/popopx/pecs_session.h:160+` |
| B12 | Handshake deadline 30000 ms, monotonic clock required, restamped on progress | `docs/en/mobile-profile.md` Security profile; both reference bridges |

## C. Android evidence (branch `feat/android-parity` @ `7287f9702`)

Executed this round, against the embedded tree `d3d5c78`:

| Check | Command | Result |
|-------|---------|--------|
| Desktop unit suite | `cd apps/multiplatform && JAVA_HOME=/opt/homebrew/opt/openjdk@17 PATH=/opt/homebrew/opt/openjdk@17/bin:$PATH ANDROID_HOME=$HOME/Library/Android/sdk ./gradlew :common:desktopTest --console=plain` | 1300 tests, 0 failures, 0 errors, 5 skipped (aggregated from the 125 fresh XML files written 2026-12-07 23:07 local; the confirmation re-invocation ended `BUILD SUCCESSFUL`, `GRADLE_RC=0`, task `UP-TO-DATE` — inputs unchanged) |
| Embedded-package subset | Same XML set, `chat.popopx.app.embedded.*` | 88 tests across 8 classes, all green |
| Negative CRL harness (plain) | `EMBEDDED=<repo> BUILD=build tools/pecs-interop/run-negative-tests.sh` | 56 checks, 0 failures |
| Negative CRL harness (ASan/UBSan) | `EMBEDDED=<repo> BUILD=build-san SANITIZE=1 tools/pecs-interop/run-negative-tests.sh` | 56 checks, 0 failures |
| Committed interop vectors | Compile `tools/pecs-interop/pecs_vectors.c` against `build/libpecs.a`; run to `/tmp`; `diff` against `apps/multiplatform/common/src/desktopTest/resources/pecs-v03-interop-vectors.txt` | Byte-identical: 7 vectors / 91 frames (positive-only) |

Code findings (paths relative to the Android repo):

- Auth reason is read with a sign-extending `value[1].toInt()` (`PecsBleProvisioning.kt`), so
  `0xF4` reads as −12; only `APPLIED` counts as success (`PopopxPecsSettled` semantics).
- `popopxPecsBleWriteCapacity(negotiatedMtu)` = `(mtu ?: 23 − 3).coerceIn(20, 512)` in
  `PopopxPecsBleHost.kt:40-45`; the client tracks `latestMtu` from `onMtuChanged` and derives the
  capacity per write (`PopopxPecsBleClient.kt`), not once per connection.
- Credential: one single binary write; `popopxPecsCredentialWriteError` refuses to fragment
  (`"the profile defines no split for 5ec50005"`, `PopopxPecsBleHost.kt:36-45`).
- CRL: whole `'P'` write when `encoded.size <= capacity`, otherwise `PopopxPecsCrlFragmenter.frames`
  builds BEGIN (38-byte payload, ≤ 3 ordered parts), CHUNK (`seq`/`offset`), COMPLETE
  (`PecsBleProvisioning.kt:39+`). Negative tests cover BEGIN-part skip, duplicate CHUNK and
  stale-tx CHUNK against the real `libpecs.a`.
- Session: `PecsBleSession.kt` ports the initiator — XX handshake, `0xB7` BIND proof over the
  v1.2 label, binary credentials both ways, DATA sealing with `nonce = 4 zero bytes || u64 LE seq`,
  TTL 16, frame ≤ 1024, replay window 64 — and the live device sheet calls `openSession(...)`
  (`PopopxEmbeddedDeviceDetailSheet.kt`); CRL push goes through `link.writeRevocationList(list)`
  and provisioning through `popopxMintEmbeddedBinaryCredential` → `writeAuthorization`.
- Offer: `PecsPairing.kt` parses `popopx://pair?v=1&d=<b64url(121)>` and verifies the self-signature
  (QR/URI path). **Defect found this round:** the raw 0004 characteristic read
  (`PopopxPecsBleClient.kt:416-421`) requires exactly 121 bytes and throws on the firmware's URI
  text (`"offer has N bytes"`), so the characteristic-read route fails against the current
  adapters; the QR route is unaffected.
- Rekey: no client-side rekey initiation exists (grep over the embedded package: zero `rekey`
  APIs; one stale comment in `PecsBleSession.kt:15` claims the device "answers" rekeys).

Not run: Android instrumentation/emulator against a board; no radio.

## D. iOS evidence (branch `feat/ios-dev` @ `6bd192f7f`)

Executed this round, against the embedded tree `d3d5c78`:

| Check | Recipe | Result |
|-------|--------|--------|
| Fixture verification | `scripts/interop/verify-fixtures.sh` | 96/96 fixtures match manifest path, byte count and SHA-256 |
| Byte-identical regeneration | Copy `scripts/interop/` + `tests/interop/` into a `/tmp` skeleton, run `gen-pecs-interop-fixtures.sh <embedded>` there, `diff -r` the regenerated `tests/interop` against the repo | Identical; manifest pins `embedded.commit = d3d5c78362d8c6e15f3b8d80cfb8ebd0b7459e11`, archive `build-local/libpecs.a` |

Fixture composition (manifest): 96 total — binary credential 6 (2 valid + 4 negative), binary CRL 7
(3 valid + 4 negative), B/K/E fragment 52 (8 BEGIN + 41 CHUNK + 3 COMPLETE), auth status 10, Noise
session 10, D2D 11.

Code findings (paths relative to the iOS repo):

- Capacity: `PopopxPECSBLEFraming.chunkSize(mtu:)` = `min(max(mtu, 20) − 3, 512)` — reports
  `20/20/38/244/512/512` for MTU `20/23/41/247/517/1000`. The historical 509 B window at MTU 517
  came from a pre-round expression that subtracted the 3-byte ATT overhead twice
  (`2dea62916`); the current formula is correct.
- Auth status: `signedReason: Int8(bitPattern:)`, `isApplied` = `state == .applied`
  (`PopopxPECSBLEFraming.swift:421-423`); the UI treats APPLIED as the only success
  (`PopopxPECSViews.swift:794`).
- Credential: live UI pushes the binary PC credential — `store.binaryCredential(for:)` →
  `central.sendGrant(credential)` (`PopopxPECSBLECentral.swift:472`), one raw write refused above
  the capacity. CRL: `sendCRL` keeps the whole `'P'` form when it fits
  (`PopopxPECSBLECentral.swift:482-500`), otherwise `crlFragments(...)` builds B/K/E.
- Noise session: `PopopxPECSNoiseSession.swift` implements XX with the `0xB7` bind
  (`POPOPX-PECS-BIND-v1`) and a 64-frame replay window, **but has zero production call sites** —
  the live UI still sends a JSON `POPOPX_CONTROL` command on 0002 (`PopopxPECSBLEFraming.swift`,
  control payload builder). D2D over the app UI is therefore `NOT_RUN`.
- Offer: `handleOffer` reads 0004 as UTF-8 and parses with `PopopxPECSPairRequest(text:)`
  (`PopopxPECSBLECentral.swift:718-733`), whose allowed query keys are
  `v,id,pk,x,n,caps,name,chip,lan,port` and which requires `pk` + `n`
  (`PopopxPECSWire.swift:346-381`). The firmware URI `popopx://pair?v=1&d=…` carries only `v` and
  `d`, so the parser rejects it (`offerInvalid`). **Defect found this round:** iOS cannot consume
  the firmware Offer on either the QR/text route or the characteristic route. The `0xB8` constant in
  `PopopxPECSWire.swift:111` is only the challenge-binding twin (pairing_id domain), not an offer
  decoder.
- Rekey: no Swift implementation (`PopopxPECSNoiseSession.swift` has no rekey API).
- Swift unit suites: **not re-run in this round.** The counts quoted by the client repos
  (`Executed 53 tests` targeted, `346` full bundle, `485` mesh) are historical, taken from
  `docs/reports/IOS_MOBILE_PROFILE_V03_FINAL_AUDIT.md:192-194`.
- Release state: `master` (`7e8ce37`) still writes the JSON grant/CRL dialect the firmware rejects.

Not run: `xcodebuild test` this round; no radio.

## E. Cross-platform conformance matrix (23 items)

Legend: E = embedded authority (B-item above), A = Android `7287f9702`, I = iOS `6bd192f7f`.
"Combined" is the strongest non-exaggerated level across the three surfaces.

| # | Contract item | A | I | Combined | Differences / unverified |
|---|---------------|---|---|----------|--------------------------|
| 1 | Service + characteristic UUIDs and properties | `PopopxPecsBleClient.kt:51-58` (CODE_VERIFIED) | `PopopxPECSBLEFraming.swift:35-45` (CODE_VERIFIED) | CODE_VERIFIED | None found; no radio run |
| 2 | RX 0002 write path, 2-byte LE length prefix | `PecsBleSession.kt` framing (CODE_VERIFIED) | `PopopxPECSBLECentral.send` framed units (CODE_VERIFIED) | CODE_VERIFIED | MTU 23 refusal asserted embedded-side only |
| 3 | TX 0003 notify + CCCD subscribe | GATT bridge + `latestMtu` (CODE_VERIFIED) | `setNotifyValue(true)` (CODE_VERIFIED) | CODE_VERIFIED | No radio run |
| 4 | Offer 0004 = `popopx://pair?v=1&d=` URI | QR/URI parser OK; raw read expects 121 B → fails on URI (DIFFERENCE) | Parser requires `pk`/`n` → rejects firmware URI (DIFFERENCE) | HOST_SIMULATED (embedded) / HARDWARE_PENDING (both clients) | Two client defects; see I-1, I-2 |
| 5 | Auth 0005 Read+Write, no length prefix | `writeAuthorization` (CODE_VERIFIED) | `sendGrant` (CODE_VERIFIED) | CODE_VERIFIED | — |
| 6 | CRL 0006 write, whole or fragments | `writeRevocationList` (CODE_VERIFIED) | `sendCRL` (CODE_VERIFIED) | CODE_VERIFIED | — |
| 7 | PC layout 97+label+64, 120..193, exact decode | Mint/write path (CODE_VERIFIED) | Mint/write path (CODE_VERIFIED) | CODE_VERIFIED | Byte parity via vectors (A) and fixtures (I) |
| 8 | PC signature covers header+label | vector parity (CODE_VERIFIED) | fixture parity + mutual verification (CODE_VERIFIED) | CODE_VERIFIED | Signer is deterministic C vs randomized CryptoKit; parity is prefix + verification, not signature bytes |
| 9 | PC single write, no fragmentation | `popopxPecsCredentialWriteError` (CODE_VERIFIED) | refuses above capacity (CODE_VERIFIED) | CODE_VERIFIED | — |
| 10 | PR legacy layout `'P'`, 56+40n+64, ≤ 760 | legacy-if-fits (CODE_VERIFIED) | legacy-if-fits (CODE_VERIFIED) | CODE_VERIFIED | — |
| 11 | BEGIN hdr 3 + payload 38 (total|epoch|SHA-256) | fragmenter (CODE_VERIFIED) | fragments (CODE_VERIFIED) | CODE_VERIFIED | 8 BEGIN fixtures byte-identical |
| 12 | CHUNK hdr 6, seq/offset u16 LE | fragmenter + negative tests (CODE_VERIFIED) | fragments (CODE_VERIFIED) | CODE_VERIFIED | 41 CHUNK fixtures byte-identical |
| 13 | COMPLETE 2 B | fragmenter (CODE_VERIFIED) | fragments (CODE_VERIFIED) | CODE_VERIFIED | 3 COMPLETE fixtures |
| 14 | Capacity `min(mtu−3, 512)`: 20/38/244/512 | `popopxPecsBleWriteCapacity` (CODE_VERIFIED) | `chunkSize` unit vectors (CODE_VERIFIED, historical vectors) | CODE_VERIFIED | Android applies per-write from `latestMtu`; iOS re-reads per send |
| 15 | ATT 512 cap; 517→514→512; iOS 509 history | 512 cap applied (CODE_VERIFIED) | formula fixed; 509 was a pre-round defect | CODE_VERIFIED | Historical 509 explained (D) |
| 16 | Auth six states | enum port (CODE_VERIFIED) | enum port (CODE_VERIFIED) | CODE_VERIFIED | Unknown future states never APPLIED on either client |
| 17 | Auth reason signed int8 (0x80..0xFF) | `value[1].toInt()` sign-extends; regression-tested (CODE_VERIFIED) | `Int8(bitPattern:)` (CODE_VERIFIED) | CODE_VERIFIED | Android bug fixed in `7287f9702` |
| 18 | APPLIED-only success | Settled semantics (CODE_VERIFIED) | `isApplied` gate (CODE_VERIFIED) | CODE_VERIFIED | — |
| 19 | Epoch strictly monotonic; same-epoch rejected; persistence | passes `list.epoch`, no local rule (CODE_VERIFIED) | passes `epoch`, no local rule (CODE_VERIFIED) | HOST_SIMULATED (embedded) + CODE_VERIFIED (clients) | Clients do not decide epoch — required and confirmed |
| 20 | Noise XX params, roles, empty prologue, rev 34 | `PecsBleSession.kt` port (CODE_VERIFIED) | session file implements, no call site (CODE_VERIFIED code / NOT_RUN UI) | HOST_SIMULATED (embedded) | iOS live D2D not wired |
| 21 | D2D framing 34 B, u16 LE, ≤ 1024, replay 64 | port (CODE_VERIFIED) | 64-frame window (CODE_VERIFIED, tests only) | HOST_SIMULATED (embedded) | No radio run |
| 22 | Rekey role-locked, phone-only start | absent (NOT_RUN) | absent (NOT_RUN) | HOST_SIMULATED (embedded) / NOT_RUN (clients) | No client initiates rekey |
| 23 | Offer 121 B `0xB8` self-signed | decode + verify (CODE_VERIFIED) | no decoder; only pairing_id twin (BLOCKED) | HOST_SIMULATED (embedded) / BLOCKED (iOS) | See I-1 / I-2 |

## F. Software-level conclusions

- **Android:** the binary credential, CRL (legacy + B/K/E), Auth-status and session contracts are
  implemented and byte-aligned with the embedded encoders; the Round G int8 and capacity defects are
  fixed and regression-tested. One new defect (raw 0004 read) and one coverage gap (no rekey
  initiation) remain. Unreleased. Status: `CODE_VERIFIED`.
- **iOS:** the binary provisioning contract (PC, PR, B/K/E, Auth status, capacity formula) is
  implemented and its 96 fixtures regenerate byte-identically; the live D2D path is still JSON and
  the Offer parser cannot consume the firmware URI. Unreleased. Status: `CODE_VERIFIED`
  (provisioning) / `NOT_RUN` (offer path, live D2D, rekey).
- **Embedded:** every lane is proven on the host (456 + 265 checks, Release and ASan/UBSan) and every
  board compiles in CI; nothing ran on a board. Status: `HOST_SIMULATED` + `COMPILE_VERIFIED`.
- **Forbidden anti-patterns — confirmed absent:** no per-client CRL dialect (all binary), no mixed
  JSON/binary acceptance in the firmware, no signed/unsigned reason compatibility (signed int8
  only), ATT capacity never conflated with the 760-byte CRL maximum, clients never decide epoch,
  the Noise transcript never stands in for live-UI D2D, and host simulation is never reported as
  hardware evidence.
- **Differences, classified (brief §12):**
  1. iOS Offer schema mismatch — CLIENT_DEFECT (iOS); optional SPEC clarification of the URI shape.
  2. Android raw 0004 read mismatch — CLIENT_DEFECT (Android).
  3. Released iOS JSON dialect — RELEASE_GAP (the branch fixes it; the build does not ship it).
  4. iOS live-UI D2D not wired — COVERAGE_GAP.
  5. No client initiates rekey — COVERAGE_GAP / SPEC decision required on whether clients must.
  6. Historical iOS 509-byte window — CLIENT_DEFECT, fixed on the branch.
  7. Historical Android unsigned reason — CLIENT_DEFECT, fixed in `7287f9702`.
  8. MTU-23 session refusal — documented SPEC behaviour, not a defect.
  9. Earlier interop docs implied both clients decode the 121-byte offer — STALE_DOC, fixed this
     round.

## G. Hardware evidence (unchanged truth)

| Board | Level | On-device | CI proof |
|-------|-------|-----------|----------|
| ESP32-S3 | `compile_verified` | `hardware_pending` | job "ESP32-S3 firmware (idf.py build)", step "Mobile profile compile proof" |
| nRF52840 | `compile_verified` | `hardware_pending` | job "Nordic nRF52840 (Zephyr)", step "Mobile profile compile proof" |
| STM32F407 | `compile_verified` | `hardware_pending` | job "STM32 cross-build", step "Interop compile proof (role A)" |
| STM32H563 | `compile_verified` | `hardware_pending` | job "STM32 cross-build", step "Interop compile proof (role A)" |
| RP2040 | `compile_verified` | `hardware_pending` | job "RP2040 (pico-sdk)", step "Configure and build" |

`evidence.hardware_runs` remains an empty list. No `HARDWARE_VERIFIED` row exists anywhere. A board
or lane may leave `hardware_pending` only by adding a real run entry (board, phone build, MTU, lane,
artifacts) per the [hardware runbook](../en/hardware-bringup.md).

## H. Generated artifacts and gates

Chain: `scripts/hardware-matrix.json` (SSOT) → `generated/hardware-matrix.json` (byte-exact copy) →
`generated/web-manifest.json` (`hardware_matrix` block). All three are generated; none hand-edited
downstream.

Changes this round (SSOT): bilingual lane notes now carry the measured client state (branch SHAs,
code-verified integration, client defects); both iOS combos' `offer` lane moved
`host_simulated → hardware_pending` because the client parser rejects the firmware URI; one new
`ci_runs` entry (`47814835219` @ `d3d5c78`). Levels, lane set, board set, check counts
(456 / 265) and `sdk_commit` are unchanged.

`sdk_commit` stays `28366e4` on purpose: the web consumer
(`popopx-embedded-web/scripts/sync-from-sdk.mjs`) requires `hardware_matrix.sdk_commit ===
manifest.ci.measured_sdk_commit`, and `28366e4` is the commit the size budgets and coverage floor
were measured at. Re-syncing the web repo is a follow-up for the site owner, not part of this round.

Gate results (executed at the final tree state):

| Gate | Result |
|------|--------|
| `cmake --build build` + `ctest --test-dir build --output-on-failure` | build RC 0; 20/20 suites passed (100%, 1.60 s) |
| `cmake --build build-san` + `ctest --test-dir build-san --output-on-failure` | build RC 0; 20/20 suites passed (100%, 48.87 s, ASan/UBSan) |
| `python3 scripts/export_web_manifest.py --write` / `--check` | OK / OK (generated matrix + manifest fresh, doc check counts 456 / 265 matched) |
| `python3 scripts/gen_constants.py --check` | OK |
| `sh scripts/check-docs.sh` | OK (25 pages × 2 languages, heading parity, relative links) |
| Negative CRL harness, plain build | 56 checks, 0 failures |
| Negative CRL harness, ASan/UBSan build | 56 checks, 0 failures |
| Vector regeneration + diff vs the committed Android resource | byte-identical (7 vectors / 91 frames, 13 028 B, diff empty) |
| Android desktop suite | 1300 tests / 0 failures / 0 errors / 5 skipped (see C) |
| iOS fixture verification + regeneration diff | 96/96 verified, regeneration identical (see D) |

## I. Remaining gaps

| ID | Gap | Owner | Status | Exit criterion |
|----|-----|-------|--------|----------------|
| I-1 | iOS Offer parser rejects `popopx://pair?v=1&d=` | iOS client | CLIENT_DEFECT | Parser accepts the firmware URI (QR and characteristic paths) with self-signature check |
| I-2 | Android raw 0004 read expects bare 121 B | Android client | CLIENT_DEFECT | Characteristic value routed through `PecsPairing.parse` |
| I-3 | iOS live UI D2D is JSON control | iOS client | COVERAGE_GAP | UI drives `PopopxPECSNoiseSession`; JSON path removed from the live flow |
| I-4 | No client initiates rekey | clients / spec | COVERAGE_GAP | Either client implements `rekey_seal_start` equivalent, or the spec states clients need not |
| I-5 | No hardware runs | project | HARDWARE_PENDING | `evidence.hardware_runs` gains a real entry per the runbook; lanes then update |
| I-6 | Released clients lag (iOS JSON, Android pre-Round-G) | release engineering | RELEASE_GAP | Builds cut from `feat/ios-dev` / `feat/android-parity` after I-1..I-3 |
| I-7 | Web site manifest not re-synced with this SSOT revision | site owner | FOLLOW_UP | `sync-from-sdk.mjs` run in the web repo; `sdk_commit`/budget equality preserved |
| I-8 | Swift unit suites not re-run this round | iOS client | NOT_RUN (historical counts quoted) | `xcodebuild test` at `6bd192f7f` re-executed and recorded |

## J. Next stage

1. Fix I-1 (iOS offer parser) and I-2 (Android 0004 read) — both are small, contractual and
   testable without hardware.
2. Wire I-3 and decide I-4, then cut client builds (I-6).
3. Run the hardware bring-up per the runbook on ESP32-S3 and nRF52840 with one Android and one iOS
   build; record each run in `evidence.hardware_runs` before any lane moves to `HARDWARE_VERIFIED`.
4. Re-sync the web site manifest from this SSOT (I-7).
5. Keep the evidence docs' CI list current as new runs land; never delete prior run entries.

## Closing statuses

- `ANDROID_SOFTWARE_CONTRACT_STATUS = CODE_VERIFIED` — head `7287f9702`, fresh desktop suite
  1300/0/0/5 (88 embedded-package tests), negative harness 56 checks ×2 builds, vectors
  byte-identical; open items I-2, I-4; unreleased.
- `IOS_SOFTWARE_CONTRACT_STATUS = CODE_VERIFIED (provisioning/CRL/Auth) / NOT_RUN (offer path, live
  D2D, rekey)` — head `6bd192f7f`, 96 fixtures verified and byte-identical on regeneration; open
  items I-1, I-3, I-4, I-8; unreleased.
- `EMBEDDED_CORE_STATUS = HOST_SIMULATED (CODE_VERIFIED)` — 456 + 265 checks green in Release and
  ASan/UBSan; six-job CI `47814835219` green with zero failed/skipped steps; boards
  `compile_verified` only.
- `CROSS_PLATFORM_CONTRACT_STATUS = HOST_SIMULATED (embedded) + CODE_VERIFIED (client feature
  branches); radio NOT_RUN` — credential/CRL/Auth bytes align across all three surfaces; Offer
  characteristic remains the one active dialect disagreement (I-1, I-2); released clients lag (I-6).
- `HARDWARE_INTEROP_STATUS = HARDWARE_PENDING (NOT_RUN)` — `evidence.hardware_runs` is empty; no
  hardware claim is made anywhere.

Evidence standard note: software may be complete while hardware stays pending; protocol agreement
is only claimed where a byte-level check exists; release state is reported strictly from Git. No
status in this document was raised to make the matrix look greener.

## Addendum 2026-12-08 — Offer contract package delivered

The Embedded Offer contract package this report's items I-1/I-2 were waiting on now exists:
`docs/en/offer-contract-v0.3.md` + `docs/zh-Hans/offer-contract-v0.3.md` (normative grammar,
121-byte binary layout, validation pipeline, client error taxonomy),
`tests/interop/offer/` (47-vector executable corpus, generator, probe, verifier and readiness
gate; manifest pins the embedded commit) and `docs/reports/EMBEDDED_OFFER_CONTRACT_AUDIT.md`.
The readiness gate reports the client fixes unblocked. This addendum does not change any status
line above: the Android 0004 read defect (I-2), the iOS offer parser dialect (I-1), the released
build lag (I-6) and the hardware default (`HARDWARE_PENDING`) all stand until the client repos
land their fixes and a board run exists.

## Addendum 2026-12-16 — client baseline alignment (historical snapshot marked)

The 2026-12-07 measurements above (embedded `d3d5c78`, Android `7287f9702`, iOS `6bd192f7f`)
are kept as a **historical snapshot**; the current baseline, aligned with `v1.2.1` and
`scripts/hardware-matrix.json`, is:

- Android `feat/android-parity` @ `23003e3b1` (contains `7287f9702`, `5e41d8ebe`): reads `0004`
  as the firmware URI text and routes it through `popopxPecsOfferValidate` (code-verified), so
  item I-2's defect is closed on the branch head; binary credential in one write, B/K/E
  fragmenter, signed-int8 Auth reason, Noise XX initiator wired into the live device sheet.
  Not released; no board run.
- iOS `feat/ios-dev` @ `6d97c67e2` (contains `f4cc670`, `6bd192f7f`): the Offer parser accepts
  the firmware `popopx://pair?v=1&d=` URI and validates the embedded 121-byte `0xB8` offer
  (`PopopxPECSOffer.swift`, source-verified), so item I-1's defect is closed on the branch
  head; the live UI still uses the JSON control path (I-3 stands), the Noise session has no
  production call site, not released; no board run.

Hardware stays `HARDWARE_PENDING`: `evidence.hardware_runs` is empty and no lane is raised.
Released builds still lag (I-6). The Offer contract corpus (`tests/interop/offer/`, 47
vectors: 8 positive / 39 negative, 44 core-executable + 3 transport-declared) is a separate
dataset from the Mobile Profile v0.3 lanes corpus (`tests/interop/mobile-profile-v03/`, 42
vectors: 16 positive / 26 negative); the two counts are never interchangeable.
