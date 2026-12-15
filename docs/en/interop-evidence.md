# Interop evidence: four phone/board combinations

This page records what is proven about the four phone/board interop combinations — **ESP32-S3 ↔ Android**, **nRF52840 ↔ Android**, **ESP32-S3 ↔ iOS** and **nRF52840 ↔ iOS** — at which verification level, and what is still open. The normative wire behaviour stays in the [Mobile profile](mobile-profile.md); this page is the evidence ledger. The machine-readable copy is `scripts/hardware-matrix.json`, exported to `generated/hardware-matrix.json` and embedded in `generated/web-manifest.json` by `scripts/export_web_manifest.py`, so the site cannot quote facts this ledger does not contain.

> **Status note (honest):** all four combinations are proven host-side only (`host_simulated`). No combination has run on real hardware yet: `evidence.hardware_runs` in the SSOT is an empty list, every board is `compile_verified` plus an `on_device: hardware_pending` row, and the runbook for closing that gap is [Hardware bring-up](hardware-bringup.md). Both clients now carry v0.3 implementations on unreleased feature branches — Android `23003e3b1` and iOS `6d97c67e2` — tracked under [Client implementation status](#client-implementation-status); released builds still lag behind, and it is the released builds the rejection lanes assert. One client-side gap still blocks a real iOS run: the released iOS app writes JSON credentials and CRLs (asserted **rejections**, never a faked pass). The Offer dialect gap has closed on both feature branches — iOS `6d97c67e2` accepts the firmware's `popopx://pair?v=1&d=` URI with the embedded 121-byte offer, and Android `23003e3b1` reads the `0004` value as that URI text — but both iOS offer lanes stay `hardware_pending` until a board run exists.

## Verification levels

| Level | Meaning |
|-------|---------|
| `compile_verified` | The firmware path compiles in its CI job; nothing runs on the board. |
| `host_simulated` | Both ends of the wire run deterministically on the host; no radio is involved. |
| `hardware_pending` | Not yet verified on hardware, or blocked by a known client dialect gap. |

`host_simulated` is produced by `tests/test_interop.c`, which drives the shared bridge core from `examples/interop/pecs_ble_profile.h` on both sides: the phone side speaks the shipped client's dialect, the device side runs the same profile code the NimBLE and Zephyr bridges compile. The suite currently reports **456 checks, 0 failures**, and the shared-core suite `tests/test_ble_profile.c` reports **265 checks, 0 failures**, in both the Release and the ASan/UBSan host builds.

## Covered combinations

| Combination | Offer | Session | D2D | Credential | CRL legacy | CRL fragments | Receipts |
|-------------|-------|---------|-----|------------|------------|---------------|----------|
| ESP32-S3 ↔ Android | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` |
| nRF52840 ↔ Android | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` | `host_simulated` |
| ESP32-S3 ↔ iOS | `hardware_pending` | `host_simulated` | `host_simulated` | `hardware_pending` | `hardware_pending` | `host_simulated` | `hardware_pending` |
| nRF52840 ↔ iOS | `hardware_pending` | `host_simulated` | `host_simulated` | `hardware_pending` | `hardware_pending` | `host_simulated` | `hardware_pending` |

Both device families run the identical profile core; the combinations differ by the phone dialect only. The iOS session and D2D rows are proven with the **target profile dialect** (binary credential, standard Noise session), because neither released client drives a Noise session yet — the table tracks what the firmware accepts, and the client-side work is named in Known gaps. The offer lane decodes the 121-byte magic-`0xB8` offer carried in the firmware's `popopx://pair?v=1&d=` URI and checks its self-signature. Android's feature branch `23003e3b1` consumes that dialect through its QR/URI parser and through its `0004` characteristic read, which now treats the value as the URI text and routes it through `popopxPecsOfferValidate` (code-verified); iOS `6d97c67e2` accepts the same URI shape (source-verified at `PopopxPECSOffer.swift`). The iOS offer cells stay `hardware_pending` because no board run exists yet, and the released builds still reject or never reach these lanes.

## Client implementation status

Two unreleased client branches now implement the firmware contract, and both were measured against this SDK commit (`d3d5c78`) during the cross-platform reconciliation. The ledger's three levels stay unchanged; client-side evidence maps to them like this: source review plus unit/interop tests is `code_verified` (reported as `CODE_VERIFIED` in the reconciliation report), byte-identical vectors or fixtures regenerated against the real `libpecs.a` keep the lane at its host level, and anything unproven on a radio stays `hardware_pending`. Client evidence never upgrades a hardware row.

| Client | Branch and commits | Code-verified against this SDK | Released state | Open gaps |
|--------|--------------------|-------------------------------|----------------|-----------|
| Android | `feat/android-parity` @ `23003e3b1` (contains `7287f9702`, `5e41d8ebe`) | QR/URI offer decode plus a `0004` characteristic read that accepts the firmware URI and routes it through `popopxPecsOfferValidate`; binary PC credential in one 193-byte write; CRL fragmenter that mirrors B/K/E byte for byte with negative tests linked against the real `libpecs.a`; signed-int8 Auth reason with APPLIED-only success; Noise XX initiator wired into the live device sheet; credential-URI pipeline, offer vector closure and the 512-byte MTU gate covered by desktop tests (as reported by the Android round) | Not released; the branch is pushed to origin, `master` predates the Round G remediation | No rekey initiation; no board run |
| iOS | `feat/ios-dev` @ `6d97c67e2` (contains `f4cc670`, `6bd192f7f`) | Offer parser accepts the firmware `popopx://pair?v=1&d=` URI and validates the 121-byte `0xB8` offer (`PopopxPECSOffer.swift`; 374 unit tests, 0 failures as reported by the iOS round and not re-run here); binary PC credential in one write; whole-`'P'` legacy CRL plus B/K/E fragments with the `min(mtu-3,512)` write window; signed-int8 Auth reason with APPLIED-only success; 96 fixtures regenerate byte-identically | Not released; `master` still speaks the JSON grant/CRL dialect and rejects the firmware URI | Live UI still uses the JSON control path (the Noise session has no production call site); no rekey initiation; no board run |

The full per-item evidence — commands, results, and field-by-field differences — is in the cross-platform reconciliation report (`docs/reports/MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION.md`), an in-flight working-tree artifact of that round that is not yet committed on this branch.

## MTU matrix

The suite runs every combination at ATT MTU **23, 247 and 517**. The honest result is not "all green everywhere" — the shipped clients' write windows decide what is reachable:

| MTU | Session / D2D | Android credential (193 B) | Legacy CRL (120 B) | v0.3 fragments (760 B) | TX chunk |
|-----|---------------|----------------------------|--------------------|------------------------|----------|
| 23 | refused: the first handshake unit exceeds one ATT write, `popopx_connect` reports `POPOPX_ERR_STATE` and the slot latches FAILED | refused: needs a 196-byte window | refused: needs a 123-byte window | works: BEGIN split 17/17/4, CHUNK payload 14 | 20 |
| 247 | works | works | works | works | 244 |
| 517 | works | works | works | works | 512 (clamped from 514) |

The MTU 23 row is why the suite asserts `ph_refused > 0` instead of a completed session: Android writes one length-prefixed unit per GATT write and the stack cannot deliver more than `MTU - 3` bytes, so a phone cannot even submit the first handshake message. The v0.3 fragment path remains usable at MTU 23 because every fragment is its own small write.

The TX clamp is profile-side: a 517-byte MTU yields a 514-byte notification window, but one ATT attribute value is capped at 512 bytes, so `pecs_ble_tx_pump()` clamps chunks to `PECS_BLE_ATT_VALUE_MAX` (512). The clamp test asserts the exact notification sequence `[2, 512, 88]` for a 600-byte frame.

An early iOS build computed its write window as `min(max(mtu, 20), 512) - 3`, which reports 509 bytes at MTU 517; the firmware contract was always 512. The iOS feature branch computes `min(mtu - 3, 512)` and reports 512, matching the table.

## Credential dialects

The two shipped phones write the `0005` Auth characteristic differently, and the difference is load-bearing:

- **Android** writes the whole binary PC credential — 97-byte header plus 64-byte signature, 193 bytes with the label — in **one** write at offset 0. The firmware ceiling is `PECS_CRED_MAX_SIZE` (193 bytes), applied at MTU 247 and 517. The Android feature branch `7287f9702` performs exactly this single binary write and refuses to fragment the credential client-side (code-verified).
- **The released iOS client** (`master` `7e8ce37`) writes its canonical 14-key JSON grant (13 body fields plus signature), roughly 645 bytes, **chunked** at `min(mtu, 512) - 3` bytes per write — 244-byte slices at MTU 247, 509-byte slices at MTU 517, each an independent offset-0 write to the same characteristic. The feature branch `6bd192f7f` instead sends the binary PC credential in one write (`sendGrant(credential:)`) and treats only APPLIED as success; it is not released and has not run on a board.

Current firmware accepts only the binary form. The suite therefore asserts the released-iOS lane as a rejection: slices above the 193-byte ceiling are refused outright, slices that fit enter the mailbox and fail the binary decode, the Auth status reads back `FAILED` with a non-zero reason, and the device emits **zero** D2D frames in response. This is a `hardware_pending` known gap, not a passing lane: until the binary-credential iOS build ships and runs on hardware, the iOS provisioning lanes stay open.

## CRL lanes

Both CRL shapes target the `0006` characteristic and reach the application only after the profile's own checks:

- **Legacy whole-CRL write**: first byte `'P'`, 56-byte header, 40 bytes per entry, 64-byte signature — 120 bytes with zero entries, 760 bytes at the 16-entry maximum. It must fit one ATT write (hence the MTU ≥ 123 row); the Android client refuses lists above 512 bytes client-side and sends the whole form only while it fits its current write capacity, and the iOS feature branch does the same on its `min(mtu-3,512)` window. The application applies it through `popopx_crl_store()`, which enforces a strictly monotonic epoch.
- **v0.3 fragments**: `BEGIN` carries the declared length, epoch and SHA-256 digest in a 38-byte payload (split across ordered parts when the write window is smaller), `CHUNK` carries sequence and offset, `COMPLETE` commits. The reassembler checks order, bounds and the digest before anything reaches the mailbox. Fragments work at every MTU in the matrix and are exercised with a 760-byte, 16-entry list whose epoch (4) is strictly newer than the legacy list's (3).

The fragment protocol was the **target client dialect** when this suite landed: no released client sends fragments. Both feature branches now implement the exact B/K/E layout — Android `7287f9702` and iOS `6bd192f7f` — and their fragment sequences regenerate byte-identically against this SDK, but the lane remains host-side evidence until a board run exercises it.

## Interop vector corpus

The four wire lanes the Offer corpus does not cover are pinned byte for byte by a committed conformance corpus under `tests/interop/mobile-profile-v03/`: the credential URI (`popopx://cred?v=1&c=`), the `0005` Auth characteristic, the `0006` CRL characteristic (legacy whole write and v0.3 fragments) and the ATT-value TX clamp. The deterministic generator links the real `libpecs.a` and the shared profile header, rebuilds credentials and CRLs from fixed seeds (RFC 8032, so signatures are reproducible), and re-asserts every constructed expectation against a live execution before writing `profile-vectors.json`; the manifest records that file's SHA-256, the embedded commit and the trusted device/issuer keys. The verifier replays all 42 vectors (16 positive, 26 negative) through `profile_probe` and compares the full outcome - terminal and per-frame return codes, mailbox kind/length/digest, the Auth `state | reason` bytes, notification sizes and the reassembled stream digest: **42 checks, 0 failures** in the Release and the ASan/UBSan builds. Everything in the corpus is `host_simulated`; no vector is a hardware result. iOS and Android consume the same corpus by implementing the five probe subcommands against their own profile ports and diffing the same fields.

## Session recovery and rekey

The recovery suite pins the behaviour the bridges rely on, all host-simulated:

- a link cut after any handshake stage recovers through a fresh session once the bridge reinitialises the handle;
- a credential torn on the wire (device `WAIT_CRED`, phone credential undelivered) recovers the same way;
- eight rapid connect/disconnect cycles leave RX, TX, mailbox and CRL reassembly empty and the peer slot `FREE` every time;
- a device slot that hit the 30-second handshake deadline goes `FAILED`, drops fresh inbound handshakes until the reconnect reset, and re-enters `ACTIVE` after it — the negative control in the suite proves the dropped-handshake behaviour without the reset;
- an interrupted rekey recovers with a working publish round-trip;
- re-pairing the same phone rejects a replayed offer with `POPOPX_ERR_REPLAY` across a simulated reboot (fresh context, same durable store) and accepts a fresh challenge.

The mandatory 30-second deadline is configured in both reference bridges (`session_timeout_ms = 30000` with a monotonic millisecond clock); the deadline restamps on handshake progress, and the failure test advances the clock past a full deadline after the restamp to force the `FAILED` state.

The client side of recovery is not exercised on hardware yet: the Android feature branch opens a fresh session per connection (code-verified), the iOS feature branch's session has no production call site, and neither client implements the v1.2 role-locked rekey initiation — the device answers a rekey the phone starts, so rekeying stays unreachable from the current clients.

## Hardware-run record schema

`scripts/hardware-matrix.json` carries `sdk_tag: "v1.2.1"` and
`verification_tier: "compile_and_host_simulated"`; its `sdk_commit`
(`28366e4`) stays the measurement baseline recorded in `generated/` and
matches the `ci.measured_sdk_commit` the web portal asserts. The release
commit is pinned by the `v1.2.1` tag and the README source-of-truth line,
not by rewriting the measured baseline.

`evidence.hardware_runs` is an empty list, and `hardware_run_template`
declares the exact record shape the first real ESP32-S3 ↔ Android run must
fill: `id`, `board` (`esp32s3`, `stm32f407`, `stm32h563`, `nrf52840`,
`rp2040`), `board_rev`, `client_platform` (`android`, `ios`), `client_build`,
`sdk_commit` (7–40 hex), `mtu` (23, 247 or 517), `session_flow`, `log_digest`
(64 hex), `date` (`YYYY-MM-DD`) and a bilingual `summary`. Until a filled
record exists in that list, every board and lane stays `compile_verified`,
`host_simulated` or `hardware_pending`; `scripts/export_web_manifest.py`
rejects a manifest that claims `verification_tier: "hardware_verified"` while
`hardware_runs` is empty.

## Known gaps

- **Released iOS provisioning is rejected by current firmware.** The released app's JSON grant and JSON CRL fail the binary decoders; the Auth status reports `FAILED` and nothing is applied. The feature branch `6bd192f7f` sends the binary forms; the lanes stay `hardware_pending` until that build ships and runs on a board.
- **The released iOS build rejects the firmware URI.** The firmware serves `popopx://pair?v=1&d=` with the 121-byte `0xB8` offer inside; the released app's parser accepts only its own `pk`/`n` query schema and fails the read with `offerInvalid`. The feature branch `6d97c67e2` now accepts the firmware shape and validates the embedded offer (source-verified), but with no board run the iOS offer lanes stay `hardware_pending`.
- **The released Android build expects a bare offer on `0004`.** The characteristic carries the URI text; the released read requires exactly 121 bytes. Feature branch `23003e3b1` treats the value as the URI and validates the embedded offer through `popopxPecsOfferValidate` (code-verified); the lane remains host-side evidence until a board run.
- **iOS has no D2D session in the live UI.** The feature branch's Noise implementation has no production call site; the UI still drives the JSON control path. Session and D2D lanes are proven with the target dialect.
- **No client initiates the v1.2 rekey.** The role-locked rekey is implemented and tested in the core (`popopx_session_rekey_*`); the device answers but never starts a rekey, and neither current client starts one.
- **A phone at MTU 23 cannot open a session with the released clients.** The first handshake unit does not fit the ATT write window; the suite asserts the refusal.
- **MTU 517 requests a 514-byte window but ATT caps attribute values at 512.** The profile clamps TX chunks; clients must clamp their write window the same way. An early iOS build reported 509 bytes at MTU 517; the feature branch's `min(mtu-3,512)` reports 512.
- **The firmware adapters are compile-proof only.** The NimBLE and Zephyr bridges are built by their CI jobs ("Mobile profile compile proof") and the STM32 interop role by "Interop compile proof (role A)"; their radio behaviour awaits hardware runs.
- **No hardware runs exist yet.** `evidence.hardware_runs` is empty on purpose; adding a run is the only way a board or lane may leave `hardware_pending`.

## Evidence index

- Host suites: `tests/test_interop.c` (456 checks, 0 failures) and `tests/test_ble_profile.c` (265 checks, 0 failures), green in Release and ASan/UBSan `ctest --output-on-failure` runs.
- Interop vector corpus: `tests/interop/mobile-profile-v03/` (42 checks, 0 failures) - the generator re-asserts every expectation against the live core and the verifier replays all vectors through `profile_probe` in Release and ASan/UBSan builds.
- Client evidence (audit 2026-12-07): Android `feat/android-parity` @ `7287f9702` — desktop test suite 1300 tests, 0 failures, 0 errors, 5 ignored; embedded-package subset 88 tests green; negative CRL harness 56 checks against the real `libpecs.a` in plain and ASan/UBSan builds; committed interop vectors 7 vectors / 91 frames regenerated byte-identically. iOS `feat/ios-dev` @ `6bd192f7f` — 96 fixtures verified and regenerated byte-identically against this SDK; the Swift unit-suite counts (53 targeted / 346 full / 485 mesh tests) are recorded in the iOS repository's audit report and were not re-run for this page.
- Client baseline sync (2026-12-08): iOS `feat/ios-dev` @ `6d97c67e2` adds the firmware Offer URI parser (source-verified; 374 unit tests, 0 failures as reported by the iOS round, not re-run here); Android `feat/android-parity` @ `23003e3b1` adds the credential-URI pipeline, offer vector closure and the 512-byte MTU gate, covered by desktop tests as reported by the Android round. Neither client has a board run; every hardware row is unchanged.
- Cross-platform reconciliation: `docs/reports/MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION.md` (in-flight, not yet committed on this branch) carries the per-item matrix, the evidence vocabulary mapping and the five closing statuses.
- Structured ledger: `scripts/hardware-matrix.json`, exported byte-for-byte to `generated/hardware-matrix.json` and embedded in `generated/web-manifest.json`; the export gate fails on a missing evidence path, an unknown level, a missing lane, or a CI step name that no longer exists in `.github/workflows/ci.yml`.
- Prior CI runs quoted by the ledger: `49493730863` (`2258b42`, the v1.2.1 release commit — six jobs green, zero failed or skipped steps), `48679969081` (`72a915d`, the main merge that closed Round I — six jobs green, zero failed or skipped steps), `47814835219` (`d3d5c78`, the commit that introduced this page — six jobs green, zero failed or skipped steps), `47808177683` (`efa2aa9`), `47800671776` (`bd1390c`), `47721702352` (`28366e4`) — six-architecture CI with the BLE compile proofs green.
- Hardware runbook: [Hardware bring-up](hardware-bringup.md) walks both device families from a fresh checkout to a live phone link.
