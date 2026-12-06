# PECS v1.1 — Popopx Embedded Communication Standard

Status: **stable**. Normative delta on PECS v1.0.
Reference implementation: this repository (MIT), SDK version `1.1.0`.
`docs/PECS-v1.0.md` stays normative for everything this delta does not
change; where the two disagree, this document wins.

## 1. Scope and compatibility

PECS v1.1 keeps the v1.0 wire contract and adds: a constants registry (§2),
anchored credential verification and delegation (§3), dynamic pairing (§4),
signed revocation lists (§5), a hardware signer boundary (§6) and a
high-level pub/sub API (§7). These elements are frozen from v1.0 and
**unchanged** here:

| item | value |
|------|-------|
| D2D header | 34 bytes, DATA/CONTROL types; AAD = header with the TTL byte (offset 5) zeroed |
| Noise suite | `Noise_XX_25519_ChaChaPoly_SHA256`, rev 34, prologue `""` |
| bind packet | 97 bytes, magic `0xb7`, label `POPOPX-PECS-BIND-v1`, signed 96 |
| replay window | 64 frames, one u64 bitmap |

`PECS_VERSION_STRING` is `"1.1.0"` (major/minor/patch `1/1/0`); CMake declares
`project(pecs VERSION 1.1.0)`. The **D2D wire version remains 1**: no version
byte is bumped and no negotiation exists that could downgrade.

### Compatibility matrix

| surface | v1.0 | v1.1 | compatibility |
|---------|------|------|---------------|
| frames, sessions, bind, replay | present | unchanged | wire compatible |
| credential wire format | present | unchanged | wire compatible |
| `popopx_credential_verify` | issuer-agnostic | gains mandatory `trust_anchor` | **source-breaking**, recompile |
| credential issuance | `issue` | adds `issue_signed`, `issue_delegated` | additive |
| effective-caps / permits | absent | new | additive |
| pairing, CRL, storage, transport, `popopx.h` | absent | new headers | additive |

**Errata-style note.** v1.1 is additive except for one change: the
credential-verify entry point gains a required trust-anchor argument.
`trust_anchor` MUST NOT be NULL — NULL is rejected with `POPOPX_ERR_ARG`, and
no build flag disables anchoring. Code that verified credentials against
whatever issuer the blob named must pass a pinned anchor instead.

## 2. Constants registry

`generated/pecs_constants.json` (schema `"popopx-pecs-constants/1"`,
`sdk_version` `"1.1.0"`, `wire_version` 1) is the **cross-language source of
truth** for wire constants. `python3 scripts/gen_constants.py --check` is a
CI gate (`.github/workflows/ci.yml`) that fails when any generated artifact is
stale: `core/sha256_tables.h`, `core/sha512_tables.h`,
`core/curve_tables.h` (Curve25519/Ed25519 constants) and
`generated/pecs_constants.json`. The same run performs an RFC/FIPS self-check
(Ed25519 RFC 8032, X25519 RFC 7748, ChaCha20-Poly1305 RFC 8439) and a
**header cross-check**: the generator parses `#define PECS_*` values from
`include/popopx/pecs_config.h` and compares them with the JSON for
`PECS_VERSION_STRING`, `PECS_D2D_HEADER_SIZE`, `PECS_BIND_PACKET_LEN`,
`PECS_CRED_HEADER_SIZE`, `PECS_CRED_MAX_LABEL`, `PECS_MAX_PEERS`,
`PECS_TOPIC_MAX`, `PECS_CRL_MAX_ENTRIES`, `PECS_MAX_FRAME_SIZE`,
`PECS_MAX_ROUTES`, `PECS_MAX_LINKS`, `PECS_REPLAY_WINDOW`, `PECS_MAX_TTL`,
plus the arithmetic `97 + 32 + 64 = 193`. `--write` regenerates; `--check`
never writes. Independently, `pecs_config.h` carries `_Static_assert` gates
on the four frozen sizes (D2D header 34, bind 97, credential header 97,
credential max 193), so an accidental edit fails every build.

Locked values, all verified in the headers and the JSON:

| group | value |
|-------|-------|
| frame | header 34, magic `PX`, version 1, DATA 1 / CONTROL 2, ENCRYPTED bit0, broadcast `0xFFFFFFFFFFFFFFFF` |
| bind | 97 bytes, magic `0xb7` (183), signed length 96, label field 32 |
| credential | header 97, max 193, magic `PC`, version 1, label max 32, caps MESSAGE 1 / ROUTE 2 / RELAY 4 / PAIR 8, self-issued flag 1 |
| CRL | header 56 + 40 per entry + 64, max entries 16, magic `PR`, version 1 |
| pairing | offer 121, magic `0xb8` (184), signed 57, label field 32, version 1, schemes `popopx://pair` / `popopx://cred` |
| limits | frame 1024, routes 16, links 4, replay window 64, TTL 16, peers 4, topic 32 (1-byte header) |
| handshake | m1 32, m2 80, m3 48 |

Labels are zero-padded to 32 bytes: `POPOPX-PECS-BIND-v1` and
`POPOPX-PECS-PAIR-v1` (19 ASCII bytes + 13 zero bytes in the reference code).

## 3. Credential trust anchoring (normative change)

The v1.0 §4 layout is unchanged; trust is what changes.
`popopx_credential_verify(cred, buf, len, trust_anchor, now_s)` checks, in order:

1. `trust_anchor` non-NULL, else `POPOPX_ERR_ARG`;
2. strict structural decode, else `POPOPX_ERR_CREDENTIAL`;
3. `issuer == trust_anchor` (constant-time), else `POPOPX_ERR_CREDENTIAL`;
4. self-issued consistency: if `flags & SELF_ISSUED` then `issuer == subject`
   MUST hold; if the flag is clear then `issuer != subject` MUST hold; either
   violation is `POPOPX_ERR_CREDENTIAL`;
5. Ed25519 signature by the anchor over bytes `[0, 97 + label_len)`;
6. validity window: `now_s < not_before`, or `not_after != 0 && now_s >
   not_after`, is `POPOPX_ERR_TIME`.

`now_s` is evaluated literally: unlike the CRL and offer decoders there is no
`0` sentinel, so a caller without a clock passes `0` and accepts only
credentials whose `not_before <= 0`.

### 3.1 Self-issued credentials

A self-issued credential (`issuer == subject`) is legal **only when issuer,
subject and anchor are the same key** — exactly `anchor == issuer ==
subject`. It bootstraps a device that trusts nobody and MUST NOT be read as
evidence that any third party granted a capability.

### 3.2 Delegation

`popopx_credential_issue_delegated(signer, parent, child, out, cap, out_len)`
issues a child signed by the parent's subject key and enforces attenuation
before emitting bytes:

- `child.capabilities & ~parent.capabilities == 0`, else `ERR_CREDENTIAL`;
- `child.not_before >= parent.not_before`, else `ERR_TIME`; and if
  `parent.not_after != 0` then `child.not_after` MUST be non-zero and
  `<= parent.not_after` (a child never widens a finite window to "never");
- the signer's public key MUST equal `parent.subject`, else `ERR_CREDENTIAL`.

(The `ERR_*` names abbreviate `POPOPX_ERR_*`.) The child's issuer is the
signing key — the parent's subject, not the root — and SELF_ISSUED is
recomputed from `issuer == subject`. A chain MUST be walked by the
application: each hop verified against the previous issuer, the first against
the anchor. Verifying a child directly against the anchor fails by design.

### 3.3 Two-layer authorization

```
effective = credential.capabilities & local_policy_mask
permitted = ((effective & required) == required)
```

`popopx_credential_has_cap` tests all bits against the credential alone;
`popopx_credential_effective_caps` returns the intersection;
`popopx_credential_permits` returns 1 iff **every** bit of `required`
survives the mask — implementations MUST gate on `permits(...)`, never on
`has_cap(...)` alone; a NULL credential yields 0 effective capabilities.

## 4. Dynamic pairing

A three-message exchange over any bearer that moves short text URIs.

### 4.1 Offer

| off | size | field |
|-----|------|-------|
| 0 | 1 | magic `0xb8` |
| 1 | 32 | device Ed25519 public key |
| 33 | 16 | nonce |
| 49 | 8 | `not_after` (i64 LE, Unix seconds, 0 = no expiry) |
| 57 | 64 | Ed25519 signature over `label32 \|\| bytes [0, 57)` |

Label: `POPOPX-PECS-PAIR-v1` zero-padded to 32 bytes. No separate version
byte exists on the wire; magic `0xb8` and the `v=1` URI parameter carry it.
`popopx_pair_offer_create` signs through `popopx_signer_sign_checked` (§6)
and fills the nonce from PAL entropy when `nonce == NULL` (caller nonces MUST
come from a CSPRNG). `popopx_pair_offer_decode` requires exactly 121 bytes
and magic `0xb8` (`ERR_CREDENTIAL`), verifies the self-signature under the
embedded `peer_pub`, and enforces expiry only when `now_s != 0`
(`ERR_TIME` when `not_after != 0 && now_s > not_after`).

### 4.2 URIs

| stage | format |
|-------|--------|
| offer | `popopx://pair?v=1&d=` + unpadded base64url(121-byte offer) |
| credential | `popopx://cred?v=1&c=` + unpadded base64url(credential) |

Both prefixes are exactly 20 ASCII characters. Base64url is
`A–Z a–z 0–9 - _`, unpadded; the core decoder rejects `=` and any
non-alphabet byte with `ERR_ARG`. An offer URI is 182 characters
(20 + 162); a credential URI is at most 20 + 258 = 278. `PECS_PAIR_URI_MAX`
(288) bounds both and every producer/consumer MUST honour it. The credential
URI is only structurally decoded; it MUST then pass `popopx_credential_verify`
(§3).

### 4.3 State machine

```
IDLE --begin/accept--> OFFERED --respond--> RESPONDED --complete--> ACTIVE
   any failure in begin/accept/respond/complete  -->  FAILED
```

`IDLE = 0`, `OFFERED = 1`, `RESPONDED = 2`, `ACTIVE = 3`, `FAILED = 4`.
`begin`/`accept` are legal only in IDLE or FAILED, `respond` only in OFFERED,
`complete` only in OFFERED or RESPONDED; anything else is `ERR_STATE`. Any
failure inside those calls moves pairing to FAILED before returning, and
`popopx_pairing_fail` forces FAILED; only `begin`/`accept` leave FAILED. The
device calls `begin` then `complete`; the phone calls `accept` then
`respond`; each side owns its own `popopx_pairing` object.

### 4.4 Bearer contract

`popopx_pair_bearer` holds a `publish(ctx, uri)` hook, a
`receive(ctx, uri, cap, timeout_ms)` hook and an opaque `ctx`.
`publish` MUST accept one NUL-terminated URI and return `POPOPX_OK`; any
non-zero aborts pairing. `receive` MUST fill `uri[0..cap)` with the next
inbound URI and MUST return `ERR_WAIT` on timeout. A QR renderer plus camera,
or a BLE characteristic plus notification reader, are the reference bearers;
the bearer carries text, not D2D frames.

### 4.5 Binding checks

- `popopx_pair_respond` refuses to sign unless `cred.subject` equals
  `offer.peer_pub` (constant-time), else `ERR_CREDENTIAL`: a phone signs only
  for the key that signed the offer it accepted.
- `popopx_pairing_complete` verifies the credential against the caller's
  anchor and then requires `cred.subject == offer.peer_pub`; both failures
  return `ERR_CREDENTIAL` and FAIL the state.
- The credential is bound to the offer by **subject equality only**; the
  credential wire has no nonce field and v1.1 adds none.

### 4.6 High-level pairing and CLI

`popopx_pair(h, bearer, timeout_ms)` runs the device half: it requires a
configured anchor and signer (`ERR_STATE`), creates an offer with
`not_after = now + 86400` when a clock exists (24 h) and 0 otherwise,
publishes it, waits for the reply URI, decodes and re-encodes the credential,
runs `popopx_pairing_complete` against the anchor, copies the result into
`own_cred` and persists it under `PECS_STORE_KEY_PAIR`. Blocking; first boot.

The host tool `pecs_pair` exposes the same primitives:

```
pecs_pair gen | id <seed> | selftest
pecs_pair issue <issuer-seed> <subject-pub> <caps> <not-before> <not-after> [label]
pecs_pair verify <credential-b64url> --issuer <pub-hex> [now-unix]
pecs_pair uri <seed-hex> [not-after-unix] | show-uri <offer-uri> [now-unix]
```

`verify` refuses to run without `--issuer`, mirroring §3; `uri` defaults
`not_after` to `now + 86400` and round-trips the offer before printing.

## 5. Revocation

| off | size | field |
|-----|------|-------|
| 0 | 3 | magic `PR` (0x50, 0x52), version (1), flags (0) |
| 4 | 4 | epoch (u32 LE, strictly monotonic) |
| 8 | 8 | issued_at (i64 LE, Unix seconds) |
| 16 | 8 | ttl_s (u32 LE, 0 = no issuer expiry), count (u32 LE, `<= 16`) |
| 24 | 32 | issuer Ed25519 public key |
| 56 | 40n | entries: subject(32) ‖ serial (u64 LE) |
| 56+40n | 64 | Ed25519 signature over `[0, 56+40n)` |

Length is exactly `56 + 40n + 64`; the maximum list is 760 bytes
(`PECS_CRL_MAX_SIZE`). Decoding is strict on magic, version, `count <= 16`
and exact length, else `ERR_CREDENTIAL`. `flags` is not validated on receive
and MUST be emitted as 0.

`popopx_crl_verify` applies, in order: decode; `issuer == trust_anchor`
(constant-time); Ed25519 under the anchor over the prefix; then, only when
`now_s != 0`, `now_s >= issued_at`, the issuer TTL (`ttl_s != 0` implies
`now_s - issued_at <= ttl_s`) and the local staleness gate (`max_age_s != 0`
implies `now_s - issued_at <= max_age_s`). Time failures return `ERR_TIME`.
With `now_s == 0` **all** time policy is disabled; signature and anchor are
still enforced. An entry with **serial 0 revokes every serial of that
subject**; `popopx_crl_contains` matches when subjects are equal and the
entry serial is 0 or equals `cred.serial`.

### 5.1 Epoch monotonicity and persistence

| key | value |
|-----|-------|
| `PECS_STORE_KEY_CRL` = `"crl"` | the exact verified list bytes |
| `PECS_STORE_KEY_CRL_EPOCH` = `"crl_epoch"` | 4-byte LE u32 epoch |

`popopx_crl_store` verifies first (`max_age_s = 0`; staleness is a read-time
policy), reads the stored epoch, and rejects the update with `ERR_VERSION`
unless `new_epoch > stored_epoch`, so a replayed list cannot overwrite a
newer one, even across reboots. It writes the list then the epoch, erasing
the list if the epoch write fails. A missing or corrupt epoch record reads as
0, which makes **epoch 0 unusable**: issuers MUST start at epoch 1.

`popopx_crl_load` sets `*valid = 1` only for a verified list. With
`fail_closed != 0`, a missing list returns `ERR_NOTFOUND` and a stale or
invalid list returns the verify error; with `fail_closed == 0` both collapse
to `POPOPX_OK` with `*valid = 0` (fail-open). `popopx_init` applies the same
policy at boot (and returns `ERR_NOTFOUND` when `fail_closed` is set without
storage or anchor). Nodes with storage SHOULD run fail-closed with a non-zero
`crl_max_age_s`; clockless nodes accept that time freshness is unenforceable
locally. The CRL signature has **no label prefix**: domain separation relies
on the `PR` magic at offset 0 and the strict parse.

## 6. Secure key storage

```c
typedef struct popopx_signer {
    int (*pubkey)(void *ctx, uint8_t ed_pub[32]);
    int (*sign)(void *ctx, const void *msg, size_t len, uint8_t sig[64]);
    void *ctx;
} popopx_signer;
```

`pubkey` MUST return the key whose private half `sign` uses, and both hooks
MUST be non-NULL wherever a signer is consumed (they are checked).
`popopx_signer_software` is the reference backend over a `popopx_identity`,
which MUST outlive the signer.

`popopx_signer_sign_checked(signer, msg, len, sig)` signs, then verifies
against `signer->pubkey`; a mismatch returns `ERR_CREDENTIAL` and callers
emit nothing. Every signer-backed signature in v1.1 — credential issuance,
CRL signing and pairing offers — goes through it, so an adapter that signs
with the wrong key or digest, or truncates the signature, is rejected before
bad bytes reach the wire. Boundary: the signer is the only path by which the
SDK touches a private key **for credential, CRL and offer signatures**.
Session static keys stay derived from `popopx_config.identity` (v1.0 §6); a
hardware signer does not move the Noise static key in v1.1.

## 7. High-level API

`popopx/popopx.h` drives handshakes, presents and verifies credentials,
enforces the two-layer model and multiplexes topics over the unchanged D2D
frames. Everything is caller-owned and heap-free.

### 7.1 Entry points

Seven functions return a status code; `popopx_deinit` is the void destructor
that wipes the context with `popopx_wipe`.

| function | contract |
|----------|----------|
| `popopx_init(h, cfg)` | `cfg->identity` required; `cfg->link < PECS_MAX_LINKS`; installs the signer (software over the identity when NULL) and transport send hook, reloads the stored pairing credential (decode + anchor verify), loads the CRL under policy, initializes pairing. |
| `popopx_pair(h, bearer, timeout_ms)` | first-boot pairing per §4.6; blocking. |
| `popopx_connect(h, peer_pub, cred_buf, cred_len)` | allocates a peer slot, starts the initiator handshake; `cred_buf` MUST verify against the anchor **and** name the local identity (`ERR_CREDENTIAL`); NULL uses the stored pairing credential; no free slot is `ERR_FULL`. |
| `popopx_publish(h, topic, payload, len)` | seals one topic record per ACTIVE peer, unicast; returns the first per-peer error. |
| `popopx_subscribe(h, topic)` | 1..32-byte exact-match filter; idempotent; `ERR_FULL` beyond `POPOPX_MAX_SUBSCRIPTIONS` (8). |
| `popopx_poll(h, ev)` | drains the router RX ring, drives handshakes, returns the next event; `POPOPX_EVENT_NONE` with `POPOPX_OK` when idle. |
| `popopx_transport_receive(h, link, frame, len)` | ingress hook; injects one complete D2D frame on `link`. |

### 7.2 Configuration and events

`popopx_config`: `identity` (required), `transport` (optional, one
whole-frame `send(ctx, link, frame, len)`), `storage`, `signer` (NULL =
software), `trust_anchor` (32-byte issuer key; NULL turns anchoring off and
no peer can ever be authorized), `policy_caps` (layer-2 mask),
`crl_max_age_s` (0 = no staleness gate), `fail_closed`, `link`, and
`time(ctx)`/`time_ctx` returning Unix seconds (NULL = 0, i.e. no time policy).

`popopx_event`: `type` (`NONE` 0, `PEER_UP`, `PEER_DOWN`, `MESSAGE`), `peer`
node id, `peer_pub` (32), `topic[33]` + `topic_len`, `payload` +
`payload_len` (MESSAGE only, valid until the next `popopx_poll`). The pending
ring holds `POPOPX_MAX_PEERS + 2` entries (6 by default); when full a new
event is dropped silently rather than failing the poll.

### 7.3 Peer slots

`POPOPX_MAX_PEERS` = `PECS_MAX_PEERS` = 4. Each `popopx_peer_slot` holds a
state (`0` free, `1` handshake, `2` wait_cred, `3` active, `4` failed), the
role (`POPOPX_ROLE_INITIATOR` 0 / `POPOPX_ROLE_RESPONDER` 1), node id, peer
Ed25519 key, Noise session, both encoded credentials (`PECS_CRED_MAX_SIZE`
each) and the `cred_sent`/`cred_verified` flags; free and failed slots are
reused. A peer becomes ACTIVE only when the session is ESTABLISHED (identity
binding verified), its credential is anchor-verified with
`subject == session static key`, and `permits(PECS_CAP_MESSAGE, policy_caps)`
holds. Failure of an ACTIVE slot emits PEER_DOWN and wipes the session.

### 7.4 Control payloads

Handshake and credential exchange ride CONTROL frames (`type = 2`, no
ENCRYPTED flag, `ttl = PECS_MAX_TTL`, `src`/`dst` = node ids) with payload
`kind(1) || body`:

| kind | name | body |
|------|------|------|
| `0x01` | handshake | one Noise XX message (32/80/48 bytes) |
| `0x02` | credential | the encoded credential (97 + N + 64 bytes) |

The credential body is public signed data, accepted only on an established
session from that slot's peer and only when its subject equals the session's
static key, so an on-path substitution cannot install a foreign credential.
Handshake bodies are not additionally encrypted — they are the handshake.

### 7.5 Topic envelope

```
plaintext = topic_len(1) || topic(1..32) || payload(0..)
```

The envelope lives **inside** the session ciphertext, so the D2D header and
relays are untouched. Data frames keep the v1 format (`type = 1`, ENCRYPTED,
`ttl = PECS_MAX_TTL`, `seq` from `popopx_session_next_tx_seq` written into the
header before sealing, AAD = header with byte 5 zeroed). Receivers reject
`topic_len == 0`, `topic_len > 32` or `1 + topic_len > plaintext`, then filter
on subscriptions before producing an event. `popopx_publish` enforces
`1 + topic_len + payload_len + 16 <= PECS_MAX_PAYLOAD` (990), else
`ERR_BUFFER`. Topics are opaque bytes compared with `memcmp`.

### 7.6 Storage keys

| key | writer | reader |
|-----|--------|--------|
| `"pair"` | `popopx_pair` | `popopx_init`, `popopx_connect` fallback |
| `"crl"` | `popopx_crl_store` | `popopx_crl_load` |
| `"crl_epoch"` | `popopx_crl_store` | `popopx_crl_store`, `popopx_crl_load` |

The `popopx_storage` adapter is `read`/`write`/`erase`, with `ERR_NOTFOUND`
for missing keys and `ERR_BUFFER` for short buffers. `popopx_memstore` is the
RAM reference backend: `POPOPX_MEMSTORE_SLOTS` (4) slots, key length < 32,
values up to `POPOPX_MEMSTORE_VALUE_MAX` (1024) bytes.

## 8. Security considerations

- **Offer replay.** Freshness comes from the 16-byte nonce plus `not_after`,
  enforced whenever the verifier has a clock. No nonce record exists, so a
  replay is not detected as such; it is harmless because the offer names the
  device key and the returned credential must chain to that device's anchor.
  Defaults are conservative (24 h); deployments SHOULD shorten the window
  when the bearer is physical.
- **Bearer trust.** The QR/BLE/chat channel moves text, not identity: device
  identity is proven by the offer self-signature, the grant by the anchor. A
  man-in-the-middle can relay, delay or drop URIs (DoS) but cannot obtain a
  credential for a key it does not hold.
- **CRL freshness.** Persisted epoch monotonicity blocks rollback across
  reboots; `ttl_s` bounds issuer-side validity; `max_age_s` bounds local
  staleness. Fail-open MUST be a conscious configuration choice.
- **HSM adapters.** `pubkey` and `sign` MUST agree; `sign_checked` catches
  wrong-key, wrong-digest and truncated-signature faults. Session static keys
  still live in the host address space (§6).
- **Anchoring is not optional.** With `trust_anchor` NULL no credential
  verifies and no peer reaches ACTIVE; such a node can route but cannot
  authorize.
- **Out of scope in v1.1:** CRL/credential distribution (the operator carries
  them), confidentiality of credentials and offers (public signed objects),
  topic-level authorization beyond MESSAGE, cross-reboot replay of session
  frames (sequence spaces restart per session), secure-boot coupling, key
  backup/rotation, and cryptographic agility (suite and sizes are fixed).

## 9. Conformance delta

An implementation conforms to PECS v1.1 if it satisfies v1.0 §17 and:

1. reproduces §2 and passes `gen_constants.py --check` against its headers;
2. rejects NULL anchors and non-anchor issuers per §3 and enforces
   `anchor == issuer == subject` for self-issued credentials;
3. enforces delegation attenuation (§3.2) and requires `permits()` (§3.3);
4. round-trips the 121-byte offer, both URI forms and the §4.3 state machine,
   including the subject binding in both directions;
5. parses, verifies, stores and loads CRLs per §5, including strict length,
   the serial-0 wildcard and strictly increasing epochs persisted separately
   from the list;
6. routes every signer-backed signature through a checked signer (§6);
7. if the high-level API exists: uses CONTROL kinds `0x01`/`0x02`, the topic
   envelope of §7.5, the slot gating of §7.3 and the keys of §7.6.

Build with `cmake -S . -B build -DPECS_SANITIZE=ON && cmake --build build`,
run `ctest --output-on-failure` in the build directory, then
`python3 scripts/gen_constants.py --check`.

`test_credential`, `test_secure_storage`, `test_revocation`, `test_pairing`
and `test_highlevel` pin these behaviors; `tests/cli_tools.sh` pins the CLI,
including the 182-character offer URI and the mandatory `--issuer` flag.
