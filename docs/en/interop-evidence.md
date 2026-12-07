# Interop evidence: four phone/board combinations

This page records what is proven about the four phone/board interop combinations — **ESP32-S3 ↔ Android**, **nRF52840 ↔ Android**, **ESP32-S3 ↔ iOS** and **nRF52840 ↔ iOS** — at which verification level, and what is still open. The normative wire behaviour stays in the [Mobile profile](mobile-profile.md); this page is the evidence ledger. The machine-readable copy is `scripts/hardware-matrix.json`, exported to `generated/hardware-matrix.json` and embedded in `generated/web-manifest.json` by `scripts/export_web_manifest.py`, so the site cannot quote facts this ledger does not contain.

> **Status note (honest):** all four combinations are proven host-side only (`host_simulated`). No combination has run on real hardware yet: `evidence.hardware_runs` in the SSOT is an empty list, every board is `compile_verified` plus an `on_device: hardware_pending` row, and the runbook for closing that gap is [Hardware bring-up](hardware-bringup.md). The iOS provisioning lanes are asserted **rejections** of the current client dialect, marked `hardware_pending`, never a faked pass.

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
| ESP32-S3 ↔ iOS | `host_simulated` | `host_simulated` | `host_simulated` | `hardware_pending` | `hardware_pending` | `host_simulated` | `hardware_pending` |
| nRF52840 ↔ iOS | `host_simulated` | `host_simulated` | `host_simulated` | `hardware_pending` | `hardware_pending` | `host_simulated` | `hardware_pending` |

Both device families run the identical profile core; the combinations differ by the phone dialect only. The iOS session and D2D rows are proven with the **target profile dialect** (binary credential, standard Noise session), because the shipped iOS client has no D2D session implementation yet — the table tracks what the firmware accepts, and the client-side work is named in Known gaps. The offer lane decodes the 121-byte magic-`0xB8` offer and checks its self-signature exactly as both clients do.

## MTU matrix

The suite runs every combination at ATT MTU **23, 247 and 517**. The honest result is not "all green everywhere" — the shipped clients' write windows decide what is reachable:

| MTU | Session / D2D | Android credential (193 B) | Legacy CRL (120 B) | v0.3 fragments (760 B) | TX chunk |
|-----|---------------|----------------------------|--------------------|------------------------|----------|
| 23 | refused: the first handshake unit exceeds one ATT write, `popopx_connect` reports `POPOPX_ERR_STATE` and the slot latches FAILED | refused: needs a 196-byte window | refused: needs a 123-byte window | works: BEGIN split 17/17/4, CHUNK payload 14 | 20 |
| 247 | works | works | works | works | 244 |
| 517 | works | works | works | works | 512 (clamped from 514) |

The MTU 23 row is why the suite asserts `ph_refused > 0` instead of a completed session: Android writes one length-prefixed unit per GATT write and the stack cannot deliver more than `MTU - 3` bytes, so a phone cannot even submit the first handshake message. The v0.3 fragment path remains usable at MTU 23 because every fragment is its own small write.

The TX clamp is profile-side: a 517-byte MTU yields a 514-byte notification window, but one ATT attribute value is capped at 512 bytes, so `pecs_ble_tx_pump()` clamps chunks to `PECS_BLE_ATT_VALUE_MAX` (512). The clamp test asserts the exact notification sequence `[2, 512, 88]` for a 600-byte frame.

## Credential dialects

The two shipped phones write the `0005` Auth characteristic differently, and the difference is load-bearing:

- **Android** writes the whole binary PC credential — 97-byte header plus 64-byte signature, 193 bytes with the label — in **one** write at offset 0. The firmware ceiling is `PECS_CRED_MAX_SIZE` (193 bytes), applied at MTU 247 and 517.
- **iOS** writes its canonical 14-key JSON grant (13 body fields plus signature), roughly 645 bytes, **chunked** at `min(mtu, 512) - 3` bytes per write — 244-byte slices at MTU 247, 509-byte slices at MTU 517, each an independent offset-0 write to the same characteristic.

Current firmware accepts only the binary form. The suite therefore asserts the iOS lane as a rejection: slices above the 193-byte ceiling are refused outright, slices that fit enter the mailbox and fail the binary decode, the Auth status reads back `FAILED` with a non-zero reason, and the device emits **zero** D2D frames in response. This is a `hardware_pending` known gap, not a passing lane: the iOS app must switch to the binary PC credential (and stop expecting JSON receipts) before provisioning can succeed.

## CRL lanes

Both CRL shapes target the `0006` characteristic and reach the application only after the profile's own checks:

- **Legacy whole-CRL write**: first byte `'P'`, 56-byte header, 40 bytes per entry, 64-byte signature — 120 bytes with zero entries, 760 bytes at the 16-entry maximum. It must fit one ATT write (hence the MTU ≥ 123 row); the Android client additionally refuses lists above 512 bytes client-side. The application applies it through `popopx_crl_store()`, which enforces a strictly monotonic epoch.
- **v0.3 fragments**: `BEGIN` carries the declared length, epoch and SHA-256 digest in a 38-byte payload (split across ordered parts when the write window is smaller), `CHUNK` carries sequence and offset, `COMPLETE` commits. The reassembler checks order, bounds and the digest before anything reaches the mailbox. Fragments work at every MTU in the matrix and are exercised with a 760-byte, 16-entry list whose epoch (4) is strictly newer than the legacy list's (3).

The fragment protocol is the **target client dialect**: no shipped client sends fragments yet, so the lane proves the firmware side exactly as specified in the profile, and the test suite labels it that way.

## Session recovery and rekey

The recovery suite pins the behaviour the bridges rely on, all host-simulated:

- a link cut after any handshake stage recovers through a fresh session once the bridge reinitialises the handle;
- a credential torn on the wire (device `WAIT_CRED`, phone credential undelivered) recovers the same way;
- eight rapid connect/disconnect cycles leave RX, TX, mailbox and CRL reassembly empty and the peer slot `FREE` every time;
- a device slot that hit the 30-second handshake deadline goes `FAILED`, drops fresh inbound handshakes until the reconnect reset, and re-enters `ACTIVE` after it — the negative control in the suite proves the dropped-handshake behaviour without the reset;
- an interrupted rekey recovers with a working publish round-trip;
- re-pairing the same phone rejects a replayed offer with `POPOPX_ERR_REPLAY` across a simulated reboot (fresh context, same durable store) and accepts a fresh challenge.

The mandatory 30-second deadline is configured in both reference bridges (`session_timeout_ms = 30000` with a monotonic millisecond clock); the deadline restamps on handshake progress, and the failure test advances the clock past a full deadline after the restamp to force the `FAILED` state.

## Known gaps

- **iOS provisioning is rejected by current firmware.** The JSON grant and JSON CRL dialects fail the binary decoders; the Auth status reports `FAILED` and nothing is applied. Marked `hardware_pending` in the ledger until the iOS client sends binary credentials.
- **iOS has no D2D session implementation.** Session and D2D lanes are proven with the target dialect; they will be re-run against the iOS app when its Noise session lands.
- **A phone at MTU 23 cannot open a session with the shipped clients.** The first handshake unit does not fit the ATT write window; the suite asserts the refusal.
- **MTU 517 requests a 514-byte window but ATT caps attribute values at 512.** The profile clamps TX chunks; clients must clamp their write window the same way.
- **The firmware adapters are compile-proof only.** The NimBLE and Zephyr bridges are built by their CI jobs ("Mobile profile compile proof") and the STM32 interop role by "Interop compile proof (role A)"; their radio behaviour awaits hardware runs.
- **No hardware runs exist yet.** `evidence.hardware_runs` is empty on purpose; adding a run is the only way a board or lane may leave `hardware_pending`.

## Evidence index

- Host suites: `tests/test_interop.c` (456 checks, 0 failures) and `tests/test_ble_profile.c` (265 checks, 0 failures), green in Release and ASan/UBSan `ctest --output-on-failure` runs.
- Structured ledger: `scripts/hardware-matrix.json`, exported byte-for-byte to `generated/hardware-matrix.json` and embedded in `generated/web-manifest.json`; the export gate fails on a missing evidence path, an unknown level, a missing lane, or a CI step name that no longer exists in `.github/workflows/ci.yml`.
- Prior CI runs quoted by the ledger: `47808177683` (`efa2aa9`), `47800671776` (`bd1390c`), `47721702352` (`28366e4`) — six-architecture CI with the BLE compile proofs green. The run that first executes this suite is the CI run for the commit that introduced this page.
- Hardware runbook: [Hardware bring-up](hardware-bringup.md) walks both device families from a fresh checkout to a live phone link.
