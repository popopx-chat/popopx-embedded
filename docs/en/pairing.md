# Pairing

v1.1 adds dynamic pairing: a device with only a pinned trust anchor and a
QR-code-sized channel obtains an issuer-signed credential at first boot,
without a provisioning cable and without trusting the channel.

## The three-message exchange

| step | direction | message | state |
|------|-----------|---------|-------|
| 1 | device → phone | `popopx://pair?v=1&d=<offer>` | `IDLE` → `OFFERED` |
| 2 | phone → device | `popopx://cred?v=1&c=<credential>` | `OFFERED` → `RESPONDED` |
| 3 | device verifies locally | — | `RESPONDED` → `ACTIVE` |

The device creates and signs an offer, publishes its URI through the
bearer, and blocks until the phone returns a credential URI. The phone
decodes the offer, builds a credential whose subject is the offer's device
key, signs it with the issuer key and returns the credential URI. The
device then verifies the credential against its trust anchor, binds it to
the offer (subject must equal the offer key, and hence its own identity)
and persists it under the storage key `pair`.

`popopx_pair(h, bearer, timeout_ms)` runs all three steps on the device
side; see [Quickstart](quickstart.md) for the handle it belongs to. The
phone side is application code built from the primitives below — the SDK
ships no phone app.

## Offer wire format (121 bytes)

The offer is a fixed 121-byte signed blob:

```
off  size  field
0    1     magic 0xb8
1    32    device Ed25519 public key
33   16    nonce (freshness, from PAL entropy when not supplied)
49   8     not_after (i64 LE unix seconds, 0 = no expiry)
57   64    Ed25519 signature
```

The signed message is `label(32) || bytes[0, 57)`, where the label is
`POPOPX-PECS-PAIR-v1` zero-padded to 32 bytes. The self-signature makes
the offer tamper-evident; the nonce makes a captured old offer useless for
binding a new session. Decoding (`popopx_pair_offer_decode()`) checks the
magic, the length (exactly 121 bytes), the signature, and — when a non-zero
`now_s` is supplied — the `not_after` expiry (`POPOPX_ERR_TIME`).

## URIs

Both URI forms are `prefix + unpadded base64url` (alphabet `A-Z a-z 0-9 -
_`, no `=` padding):

| form | prefix | content | length |
|------|--------|---------|--------|
| offer | `popopx://pair?v=1&d=` | 121-byte offer | 182 characters |
| credential | `popopx://cred?v=1&c=` | credential, up to 193 bytes | up to 278 characters |

`PECS_PAIR_URI_MAX` is 288, which covers the largest credential plus the
terminator. The URI API is `popopx_pair_offer_uri()` /
`popopx_pair_offer_from_uri()` and `popopx_pair_cred_uri()` /
`popopx_pair_cred_from_uri()`.

## State machine

```c
typedef enum popopx_pair_state {
    POPOPX_PAIR_IDLE = 0,
    POPOPX_PAIR_OFFERED,
    POPOPX_PAIR_RESPONDED,
    POPOPX_PAIR_ACTIVE,
    POPOPX_PAIR_FAILED
} popopx_pair_state;
```

| transition | call | guard |
|------------|------|-------|
| `IDLE`/`FAILED` → `OFFERED` | `popopx_pairing_begin()` (device) | signs a fresh offer |
| `IDLE`/`FAILED` → `OFFERED` | `popopx_pairing_accept()` (phone) | re-verifies the offer signature and expiry |
| `OFFERED` → `RESPONDED` | `popopx_pairing_respond()` (phone) | credential subject must equal the offer key |
| `OFFERED`/`RESPONDED` → `ACTIVE` | `popopx_pairing_complete()` (device) | anchor, signature, window and subject binding |
| any → `FAILED` | any failed call, or `popopx_pairing_fail()` | — |

Every failure latches `FAILED`; a retry starts with `popopx_pairing_begin()`
or `popopx_pairing_accept()` again. A new pairing run replaces the stored
credential.

## Replay protection

Four properties keep a captured or replayed pairing run from succeeding:

- A stale offer — one whose `not_after` is in the past — is refused at
  accept time with `POPOPX_ERR_TIME`; `popopx_pairing_accept()` re-verifies
  the offer signature and expiry instead of trusting the bearer.
- A credential issued for a different device cannot complete the pairing,
  even when it is validly signed by the anchor: the subject mismatch fails
  with `POPOPX_ERR_CREDENTIAL`.
- Completing a pairing that is already `ACTIVE` again is a state error
  (`POPOPX_ERR_STATE`).
- Every `popopx_pairing_begin()` generates a fresh nonce — drawn from the
  PAL entropy source when the caller does not supply one — so an old offer
  URI cannot be replayed against a new run. With a storage adapter attached
  the accepted challenge is also recorded, which extends this defence
  across reboots (next section).

## Consumed-challenge persistence (v1.2.1)

Without an RTC the `not_after` window cannot stop an offer from being
replayed across a power cycle: the nonce is the one-time part of the
challenge. v1.2.1 therefore records every accepted offer in a small ring
persisted through the storage adapter:

- `popopx_pair_binding_init()` derives the 64-byte binding of an offer:
  `pairing_id` (SHA-256 over the labeled 57-byte signed offer domain, so
  the same nonce re-signed with a new window is still recognised) and
  `offer_nonce_hash` (SHA-256 over the labeled nonce).
- `popopx_pairing_init_store()` / `popopx_pairing_attach_store()` bind a
  pairing context to a `popopx_storage`. A plain `popopx_pairing_init()`
  keeps the v1.1 in-RAM behaviour byte-for-byte.
- `popopx_pairing_accept()` checks the persisted ring, counts a hit as
  `POPOPX_ERR_REPLAY` and fails the run. The updated record is written
  **before** the call returns `POPOPX_OK`, so a backend that cannot write
  (IO/FULL) fails the pairing instead of silently accepting the offer.
- A corrupt record — bad magic, length or CRC — fails closed with
  `POPOPX_ERR_CORRUPT`. `popopx_pair_used_reset()` clears the ring (for a
  factory reset), after which the same offer is accepted again.
- The ring holds `PECS_PAIR_REPLAY_SLOTS` entries (default 4; Kconfig range
  up to 15): an offer older than that many successful pairings can be
  replayed again, which is the documented residual risk on devices without
  a clock.

The record lives under the storage key `pair_used`; the adapter contract is
in [secure-storage](secure-storage.md).

The record CRC is a torn-write detector, not a MAC: it exists so a
half-written ring record fails closed after a power cut, and it can be
recomputed by anyone who can rewrite storage. The offer stays
tamper-evident through its own Ed25519 signature, re-verified by
`popopx_pairing_accept()` before the ring is consulted. The ring's
anti-replay integrity — like the CRL's monotonic `epoch` — rests on the
trusted storage boundary; it has no secure counter, so a whole-image
rollback of the ring is the same documented residual-risk class as the
CRL's.

## Bearer contract

The pairing exchange only moves short text URIs, so the bearer is two
functions — a renderer and a reader:

```c
typedef struct popopx_pair_bearer {
    int (*publish)(void *ctx, const char *uri);      /* emit one URI       */
    int (*receive)(void *ctx, char *uri, size_t cap,
                   uint32_t timeout_ms);             /* block for one URI  */
    void *ctx;
} popopx_pair_bearer;
```

`receive()` may block up to `timeout_ms` and returns `POPOPX_ERR_WAIT` on
timeout. Any transport that can carry a ~182-character string works: a QR
code shown on an e-paper display and scanned by a phone camera, a BLE
characteristic write plus notification, or a chat message. The device
emits exactly one URI per stage.

## Trust anchors

Two rules make the exchange safe even over an untrusted channel:

1. **The credential issuer must equal the device's configured trust
   anchor.** `popopx_pairing_complete()` calls
   `popopx_credential_verify()` with the anchor, which rejects any other
   issuer with `POPOPX_ERR_CREDENTIAL`.
2. **The credential subject must equal the offer's peer key.** The phone
   cannot mint a credential for a third device, and `popopx_pair_respond()`
   refuses to sign a credential whose subject differs from the offer.

A self-issued credential is not a bypass: v1.1 only accepts a self-issued
credential when issuer, subject and anchor are the same key, so a phone
cannot reflect the device's own key back as a "paired" credential. When a
time source is configured, `popopx_pair()` caps the offer at 24 hours
(`not_after = now + 86400`); without one the offer carries `not_after = 0`
and never expires, so keep pairing sessions short-lived by policy.

## Host CLI

The host pairing tool grew two commands for bench work:

```sh
# device side: print a signed offer URI (default not-after: now + 24 h)
pecs_pair uri <seed-hex> [not-after-unix]

# scanner side: decode and verify an offer URI (default now: 0 = no check)
pecs_pair show-uri <offer-uri> [now-unix]
```

`uri` derives the identity from the seed, signs a fresh offer with a PAL
nonce, round-trips it through the URI encoder and prints `peer:` and
`not_after:` on stderr with the URI on stdout. `show-uri` verifies the
offer signature, rejects an expired offer (`offer expired`) and prints the
device public key. `pecs_pair verify <credential> --issuer <hex> [now]`
closes the loop on the returned credential.

## What is shipped and what is adapter-only

Shipped: offer creation/decoding, URI encoding, the pairing state machine,
the device-side `popopx_pair()` flow, credential signing for the phone
side (`popopx_pair_respond()`), the CLI commands, and the BLE Mobile
Profile v0.2 reference adapters that serve the signed offer URI on the
Offer characteristic (`examples/esp32/main/app_ble_mobile.c`,
`examples/zephyr_nrf52/src/app_ble_mobile.c`; spec in
[mobile-profile.md](mobile-profile.md)).

Adapter-only: the bearer hardware. There is no QR renderer and no camera
scanner in this repository, and the phone wallet application that scans
the code and signs the credential is also out of scope —
`popopx_pair_respond()` is the whole SDK-side surface it needs.
