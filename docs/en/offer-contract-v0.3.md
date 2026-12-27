# Offer contract v0.3 (Mobile Profile)

This page is the normative Offer contract for Mobile Profile v0.3. Every
rule below is derived from the production core (`core/pairing.c`,
`include/popopx/pecs_pairing.h`) and the reference BLE adapters
(`examples/esp32/main/app_ble_mobile.c`,
`examples/zephyr_nrf52/src/app_ble_mobile.c`), and is pinned by the
executable corpus in `tests/interop/offer/`. Where this page and the code
disagree, the code wins and this page is a defect.

## A. Scope and normative sources

The Offer is the pairing handshake's bootstrap object: a short-lived,
self-signed record carrying the device public key and a one-time nonce.
The device serves it two ways with byte-identical content: as UTF-8 text
on the BLE Offer characteristic `5ec50004`, and as the QR text printed on
the console. The normative sources, in order:

1. `core/pairing.c` — generator, parser, signature and binding code.
2. `include/popopx/pecs_pairing.h` — constants and struct layout.
3. `tests/interop/offer/offer-vectors.json` + `manifest.json` — the
   conformance corpus every client MUST pass (see O).

## B. Length vocabulary

Four different numbers appear around the Offer; conflating them is the
historic client defect this contract exists to prevent.

| Name | Value | Meaning |
|------|-------|---------|
| Signed Offer binary | 121 bytes | `PECS_PAIR_OFFER_LEN`: 57 signed bytes + 64 signature bytes. What `popopx_pair_offer_create()` writes. |
| Canonical URI | 182 bytes | `PECS_PAIR_URI_PREFIX` (20) + unpadded base64url of the 121-byte binary (162). This is what the characteristic serves, with no terminator. |
| GATT value | = URI length | The exact bytes of the URI text. No NUL, no newline, no padding. |
| Producer buffer bound | 288 bytes | `PECS_PAIR_URI_MAX`, the firmware's URI buffer. A conforming device never emits more than 182; a client MUST reject any value longer than 288 without parsing. |

The GATT value is **not** the 121-byte binary and **not** JSON. A reader
that expects 121 bytes on `5ec50004` fails against every real device.

## C. Wire constants

```
PECS_PAIR_MAGIC        0xB8
PECS_PAIR_VERSION      1          (URI marker only; never serialised)
PECS_PAIR_NONCE_LEN    16
PECS_PAIR_SIGNED_LEN   57
PECS_PAIR_OFFER_LEN    121
PECS_PAIR_URI_MAX      288
PECS_PAIR_URI_PREFIX   "popopx://pair?v=1&d="
pairing label          "POPOPX-PECS-PAIR-v1"  (zero-padded to 32)
nonce label            "POPOPX-PECS-PAIR-NONCE-v1" (zero-padded to 32)
```

## D. Signed Offer binary layout

Little-endian throughout.

| Offset | Size | Field |
|--------|------|-------|
| 0 | 1 | Magic `0xB8` |
| 1 | 32 | `peer_pub` — the Ed25519 public key of the offering device |
| 33 | 16 | `nonce` — the one-time pairing challenge |
| 49 | 8 | `not_after` — signed int64 Unix seconds; `0` = no expiry |
| 57 | 64 | `signature` — Ed25519 over the 89-byte message in E |

There is no serialised version field and no algorithm field. The profile
is identified by the magic byte, the label, and the URI `v=1` marker;
the `version` member of the C struct is never transmitted. A record that
does not decode exactly as above is invalid — there are no reserved
fields, no extension space, and no algorithm agility in v0.3.

## E. Signature domain and verification

The signed message is exactly 89 bytes:

```
layout:  label[32] || payload[57]
label   = "POPOPX-PECS-PAIR-v1" zero-padded to 32 bytes
payload = byte 0..56 of the binary (magic, peer_pub, nonce, not_after)
```

`signature` is a deterministic Ed25519 signature by `peer_pub` over that
message. Verification uses the key transported inside the same record
(self-signature). The signature covers every field including `not_after`,
so extending an offer's expiry invalidates it.

## F. Version semantics

`v=1` is the only accepted URI version. `v=0`, `v=2`, any other value,
or an absent `v` fails the literal prefix comparison and is rejected —
there is no downgrade or negotiation in v0.3. A future profile that
changes the format MUST NOT reuse this prefix.

## G. Offer URI grammar

```
uri        = "popopx://pair?v=1&d=" payload
payload    = base64url-unpadded(121 bytes)          ; exactly 162 chars
base64url  = ALPHA / DIGIT / "-" / "_"              ; no "=", no "%", no "+"
```

Normative rules, all enforced by `popopx_pair_offer_from_uri()`
(`core/pairing.c:382`):

1. The scheme, host and query are a single fixed literal prefix,
   compared case-sensitively (`strncmp`). `POPOPX://`, `popopx://device-pair`,
   `?d=...&v=1`, `v=2`, duplicate `v`, or a missing parameter all fail
   here with `POPOPX_ERR_ARG`.
2. The payload must be unpadded base64url over `A-Za-z0-9-_`. `+`, `/`,
   `=` and `%` are rejected; nothing is ever percent-decoded and `+` is
   never read as space.
3. A payload whose length is `1 mod 4` is rejected (`POPOPX_ERR_ARG`).
4. The decoded length must be exactly 121 bytes. Shorter or longer
   payloads are `POPOPX_ERR_CREDENTIAL` (a longer payload that would
   overflow the 121-byte buffer is `POPOPX_ERR_BUFFER`; the bound check
   fires before the alphabet scan).
5. The first decoded byte must be `0xB8` (`POPOPX_ERR_CREDENTIAL`).
6. The signature must verify (`POPOPX_ERR_CREDENTIAL`).
7. Expiry per K (`POPOPX_ERR_TIME`).

## H. Canonical form

The canonical URI is exactly the bytes `popopx_pair_offer_uri()` emits:
one prefix, one 162-character payload, nothing else. Leading/trailing
whitespace, a UTF-8 BOM, zero-width characters, a trailing newline or NUL,
or any suffix is invalid and MUST be rejected, not trimmed. A client may
not canonicalise an input: validation runs on the exact bytes read.

## I. Validation pipeline

Clients mirror the core pipeline, in this order:

1. **Framing** (client-side, before parsing): raw value length, embedded
   NUL, trailing bytes.
2. **Parse**: literal prefix, base64url syntax and length bounds,
   decoded length 121.
3. **Decode**: magic byte and field slice.
4. **Signature**: Ed25519 verify with the embedded key.
5. **Expiry**: compare `not_after` with the current device clock.
6. **Identity binding** (client-side): the record's `peer_pub` must be
   the key of the device the user is pairing with (see L).

A failure at any step stops the pipeline; later steps MUST NOT run and no
pairing state, session or storage write may exist before step 6 passes.

## J. Error taxonomy

The client-facing categories, and their mapping to the core return codes:

| Client category | Core rc | Fires on |
|-----------------|---------|----------|
| `OFFER_OK` | 0 | accepted |
| `OFFER_URI_INVALID` | `POPOPX_ERR_ARG` (-1) | prefix, alphabet, `1 mod 4` |
| `OFFER_INPUT_TOO_LONG` | `POPOPX_ERR_BUFFER` (-5) | payload decodes past 121 B; value over the client bound |
| `OFFER_PAYLOAD_INVALID` | `POPOPX_ERR_CREDENTIAL` (-12) | decoded length ≠ 121, wrong magic |
| `OFFER_SIGNATURE_INVALID` | `POPOPX_ERR_CREDENTIAL` (-12) | Ed25519 verify failed |
| `OFFER_EXPIRED` | `POPOPX_ERR_TIME` (-7) | `now > not_after` |
| `OFFER_IDENTITY_MISMATCH` | 0 (client stage) | signed by a key that is not the paired device's |
| `OFFER_VALUE_INVALID` | n/a (client stage) | embedded NUL, trailing bytes |
| `OFFER_GATT_READ_FAILED` | n/a (transport) | ATT read status ≠ success |
| `OFFER_GATT_DISCONNECTED` | n/a (transport) | link dropped mid-read |

Two categories share `POPOPX_ERR_CREDENTIAL`; a client reproduces the
distinction by checking magic before invoking signature verification,
which is exactly the core's own order. The taxonomy is
information-for-humans and logs only: no category may be treated as
authorization.

## K. Expiry semantics

- `not_after == 0` means no expiry; the comparison is skipped.
- Expiry fires only on strict `now > not_after`. `now == not_after` is
  still live — the boundary is closed on the accepting side.
- `now_s == 0` disables the check entirely (the clockless host path);
  a phone always has a clock and MUST pass its current time.
- `not_after` is signed material; a modified value fails the signature
  before expiry is ever consulted (except when an attacker re-signs,
  which requires the device key, i.e. a different device identity).

## L. Identity binding and trust model

The offer is self-signed and public by design (it is printed as a QR
code). The self-signature proves possession of the private key that will
run the subsequent Noise handshake; it authorises nothing by itself —
all writes to Authorization and CRL remain gated by the session and the
pinned authority. The binding digests are:

```
pairing_id  = SHA-256( label32 || payload[57] )      ; the signed message
nonce_hash  = SHA-256( "POPOPX-PECS-PAIR-NONCE-v1" padded to 32 || nonce )
```

The device consumes `(pairing_id, nonce_hash)` into a durable 4-entry
ring before adopting an offer (`popopx_pairing_accept`), so a replayed
offer is refused across reboots. Clients must fetch the offer fresh from
`5ec50004` for every pairing attempt — the firmware regenerates the
nonce on each accepted connection, and a stale stored offer can be
refused as replay.

The client-side identity rule: when the platform holds a device identity
for the peripheral the user selected (store, bonding record, or the
session the user is explicitly pairing), `peer_pub` MUST equal that
device's key or the offer is `OFFER_IDENTITY_MISMATCH`. When no prior
identity exists, the Noise handshake in the same session completes the
binding; the offer alone never creates a pairing context without the
user's explicit action.

## M. GATT characteristic contract (0004)

- UUID `5ec50004-706f-4f70-8a2b-706f706f7821`, properties: **Read only**
  (no notify, no write).
- The value is the exact UTF-8 URI bytes of B, with no terminator.
- Before the identity/bridge is initialised the value may be empty (zero
  length). An empty value is `OFFER_URI_INVALID` ("not ready"), never
  "retry with defaults".
- The value is regenerated at boot and on every accepted connection; each
  connection therefore presents a fresh nonce.
- The firmware accepts one phone connection; a second connection is
  rejected before the characteristic is readable.
- A 182-byte value does not fit one default-MTU (23) read. The adapters
  are offset-aware (Zephyr serves Read Blob); the client MUST reassemble
  the exact byte sequence and validate only after the last fragment.
- The read is unauthenticated. Nothing the read returns may change client
  state beyond preparing the pairing UI.

## N. Replay defence and challenge binding

Device side: see L. Client side: `pairing_id`/`nonce_hash` are the
canonical binding values a client shows or logs (classification only,
never key material); a client MUST NOT cache a decoded offer beyond one
pairing attempt, and MUST treat a device-side replay rejection as
"fetch a fresh offer", not as a transport error.

## O. Conformance vector corpus

`tests/interop/offer/` ships the executable corpus. 47 vectors: 8
positive, 39 negative; 44 execute against the production core through
`offer_probe`, 3 are transport declarations a phone must reproduce
without core execution. Each vector carries the input layer
(`GATT_CHARACTERISTIC_BYTES`, `URI_BYTES`, `SIGNED_OFFER_BYTES`), an
explicit `now_s`, per-stage expectations, the expected core return code
and — for accepted vectors — the expected `peer_pub`, `pairing_id` and
`nonce_hash`. `manifest.json` pins the SHA-256 of the vectors file, the
embedded commit and the generator version. Regenerate with
`tests/interop/offer/run_offer_vector_gen.sh`; verify with
`tests/interop/offer/verify-offer-vectors.sh` (add
`BUILD=build-san SANITIZE=1` for the sanitizer build). A client
implementation MUST pass every vector before
`OFFER_CLIENT_IMPLEMENTATION_ALLOWED = YES` can stand.

This Offer corpus is distinct from the 42-vector Mobile Profile v0.3
lanes corpus in `tests/interop/mobile-profile-v03/` (16 positive, 26
negative; credential URI, Auth, CRL and MTU clamp). The 47 and 42 counts
describe different corpora and are never interchangeable.

## P. Client implementation contract (Android / iOS)

1. Read `5ec50004` once per attempt; keep the exact bytes; reject empty,
   embedded NUL, trailing bytes after a NUL, or length > 288 before any
   parsing.
2. Never trim or normalise; validation runs on the bytes as read.
3. Parse and validate on the caller's coroutine/actor, not inside the
   GATT callback; no authorization, session or storage action before the
   full pipeline passes.
4. Reproduce the error taxonomy of J; log categories and byte counts
   only — never the `d` payload, key material or the full URI.
5. Apply the expiry rule with the platform clock; do not re-evaluate
   `not_after == 0` as expired.
6. Apply the identity rule of L before opening the pairing sheet.
7. Fetch fresh per attempt (N); do not persist offers across attempts.

## Q. Security considerations

The offer carries no secret: treat it as public. The security of the
pairing rests on (a) the Ed25519 self-signature proving possession of
the device key, (b) the one-time nonce ring on the device, and (c) the
authority-pinned credential flow that follows. Diagnostic logs may record
the error category, the byte count and the binding digests as
classification values; they must never record the raw offer, the `d`
payload or derived key material.

## R. Out of scope and residuals

Not covered by this contract: the credential URI (`popopx://cred?v=1&c=`),
the Noise session wire format, Authorization/CRL characteristic
semantics, and hardware qualification. No client/board combination has
been verified on hardware for this profile; `hardware_runs` stays empty
and no HOST_SIMULATED result may be reported as HARDWARE_VERIFIED. The
vector corpus proves protocol conformance of the core and gives clients
a pass/fail oracle; it proves nothing about radio behaviour.

## S. Status

- Contract source: `core/pairing.c` at embedded `main` (see the audit
  report's commit line).
- Corpus: 47 vectors, all passing on Release and ASan builds; digest and
  commit pinned in `tests/interop/offer/manifest.json`.
- Readiness gate: `tests/interop/offer/check-offer-contract-ready.sh`
  prints `OFFER_CONTRACT_READY`, `OFFER_VECTOR_CORPUS` and
  `OFFER_CLIENT_IMPLEMENTATION_ALLOWED`.
- Audit: [Embedded Offer contract audit](../reports/EMBEDDED_OFFER_CONTRACT_AUDIT.md).
