# PECS v1.0 — Popopx Embedded Communication Standard

Status: **stable**. Normative for wire formats and cryptographic behavior.
Reference implementation: this repository (MIT).

## 1. Scope

PECS defines how battery- or mains-powered embedded nodes (MCUs and SoCs):

1. own **self-sovereign Ed25519 identities** — no CA, no registration, no
   central cloud of any kind;
2. carry **issuer-signed authorization credentials** for capabilities;
3. establish **end-to-end encrypted sessions** using the Noise XX pattern
   (`Noise_XX_25519_ChaChaPoly_SHA256`, revision 34) with a post-handshake
   identity binding;
4. exchange **D2D frames** that multi-hop routers can forward without
   access to plaintext;
5. run on POSIX, FreeRTOS, Zephyr or bare metal through a small PAL.

All integers on the wire are little-endian unless stated otherwise.

## 2. Terminology

| Term | Meaning |
|------|---------|
| node | one identity-bearing device |
| identity | Ed25519 keypair derived from a 32-byte seed |
| node id | 64-bit routing handle = first 8 bytes of SHA-256(public key), read LE |
| credential | issuer-signed capability grant bound to a subject key |
| session | pairwise Noise XX context between two identities |
| relay | router that forwards frames without decrypting payloads |
| PAL | platform abstraction layer (time, entropy, locks, log) |

## 3. Identities

An identity is the 32-byte Ed25519 **seed** (secret) plus the derived public
key. There is no certificate, no name string and no central authority. The
**node id** used by the router is derived from the public key:

```
node_id = LE64( SHA-256(public_key)[0..8] )
```

The node id is a routing convenience only. Trust decisions MUST be made
against the full public key (the session identity binding authenticates the
full key). A 64-bit node-id collision is therefore not a security break.

Key derivation and signatures follow RFC 8032. Public keys are canonical
32-byte Ed25519 encodings. Seeds must come from a cryptographically secure
RNG (see §10); the PAL is the only entropy source.

## 4. Credentials

A credential is a fixed-layout signed grant, 97 + N + 64 bytes:

| off | size | field |
|-----|------|-------|
| 0 | 2 | magic `"PC"` (0x50, 0x43) |
| 2 | 1 | version (1) |
| 3 | 1 | flags: bit0 SELF_ISSUED |
| 4 | 2 | capabilities (u16 LE) |
| 6 | 2 | reserved (0) |
| 8 | 8 | serial (u64 LE) |
| 16 | 8 | not_before (i64 LE, unix seconds) |
| 24 | 8 | not_after (i64 LE, unix seconds; 0 = never) |
| 32 | 32 | issuer Ed25519 public key |
| 64 | 32 | subject Ed25519 public key |
| 96 | 1 | label_len (0..32) |
| 97 | N | label (UTF-8, may be empty) |
| 97+N | 64 | Ed25519 signature by the issuer over bytes `[0, 97+N)` |

Capability bits:

| bit | mask | meaning |
|-----|------|---------|
| 0 | 0x01 | MESSAGE — send/receive encrypted messages |
| 1 | 0x02 | ROUTE — act as a forwarding node |
| 2 | 0x04 | RELAY — accept multi-hop traffic |
| 3 | 0x08 | PAIR — issue pairing credentials |

Rules:

- A **self-issued** credential (issuer == subject) bootstraps a device that
  trusts no authority at all. The SELF_ISSUED flag reflects this; it is
  informational, not part of the trust computation.
- Verification = structural parse + Ed25519 signature check + validity
  window (`not_before <= now <= not_after`, with `not_after == 0` never
  expiring). `now` is caller-supplied.
- Decoding is strict: exactly `97 + label_len + 64` bytes, correct magic and
  version, `label_len <= 32`. Trailing bytes are rejected.
- Trust in the issuer key itself is established out of band (pairing). A
  credential proves *capability*, never *trust in the issuer*.

## 5. Cryptographic primitives

| Primitive | Specification | Implementation notes |
|-----------|---------------|----------------------|
| SHA-256 / SHA-512 | FIPS 180-4 | fixed tables in `core/sha*_tables.h` |
| HMAC | RFC 2104 | block sizes 64 / 128 |
| HKDF (Noise form) | Noise spec §4.2 | `HKDF2(ck, ikm) -> (k1, k2)`: temp = HMAC(ck, ikm); k1 = HMAC(temp, 0x01); k2 = HMAC(temp, k1 || 0x02) |
| ChaCha20-Poly1305 | RFC 8439 | 96-bit nonce, 128-bit tag |
| X25519 | RFC 7748 | rejects all-zero shared outputs |
| Ed25519 | RFC 8032 | canonical S (< L) enforced on verify |

No primitive relies on hardware acceleration; an entropy source is the only
platform requirement for the cryptographic core.

## 6. Session protocol

Pattern: **Noise XX** with prologue `""` and protocol name
`Noise_XX_25519_ChaChaPoly_SHA256` (rev 34). Both sides supply a static
Ed25519 identity; the static X25519 keys are the birational maps of the
Ed25519 public keys, and the static secret is the clamped first half of
SHA-512(seed).

### 6.1 Handshake messages

Empty-payload sizes (before any caller payload):

| msg | direction | contents | size |
|-----|-----------|----------|------|
| 1 | I → R | `e` | 32 |
| 2 | R → I | `e, ee, s, es` | 80 |
| 3 | I → R | `s, se` | 48 |

`h = SHA-256(protocol_name)` and `ck = h` at init. Every message hashes its
plaintext parts into `h` and runs the pattern tokens in order:

- `e`: plaintext ephemeral public key, mixed into `h`.
- `ee`, `es`, `se`: X25519 with the listed operands, then `HKDF2(ck, dh)`
  updates `ck` and the cipher key.
- `s`: the static public key, sent with `EncryptAndHash` (AEAD ciphertext +
  tag, `h` advanced with the ciphertext).
- Tags use a 96-bit nonce of 4 zero bytes followed by the LE u64 handshake
  counter `n`, reset to 0 on every MixKey.

### 6.2 Handshake payloads

A caller may attach up to `PECS_NOISE_MAX_HS_PAYLOAD` (256) bytes to each
handshake message:

- m1 payload: sent as plaintext after `e` (it is hashed into `h`,
  EncryptAndHash before the first MixKey), so it is **not** confidential —
  do not put secrets there; authentication comes later via `h`.
- m2 / m3 payloads: appended after the final pattern token as a regular
  EncryptAndHash AEAD chunk (payload + 16-byte tag).

A payload of length 0 appends nothing.

### 6.3 Identity binding (post-handshake)

XX proves possession of *some* static key. PECS additionally proves the
static key belongs to the advertised Ed25519 identity. After the handshake
completes, each side sends one 97-byte binding packet:

```
0xb7 | ed_pub(32) | sig(64)
```

where `sig` is Ed25519 over the 96-byte message

```
label(32) || h_final(32) || ed_pub(32)
label = "POPOPX-PECS-BIND-v1" zero-padded to 32 bytes
```

The receiver MUST check, in order:

1. length is exactly 97 and byte 0 is `0xb7`;
2. the birational Ed25519→X25519 map of `ed_pub` equals the peer static key
   learned from the handshake;
3. the signature verifies under `ed_pub`.

Only then is the session ESTABLISHED and `remote_identity()` returns the
peer key. The label plus `h_final` domain-separate this signature from any
other Ed25519 use of the same key.

Message ordering: the initiator writes its bind first in the reference flow;
either side may send its bind as soon as the handshake completes, and a peer
that has already verified the other side's bind may still send its own
outstanding bind (no deadlock).

### 6.4 Transport records

Once ESTABLISHED, application data is sealed record-by-record:

- Split(ck, "") → (`k1`, `k2`). Initiator: tx = k1, rx = k2. Responder:
  tx = k2, rx = k1. Both sequence spaces start at 0.
- Nonce = 4 zero bytes || LE64(seq). `seq` is carried explicitly in the D2D
  header, not in the ciphertext.
- The caller supplies associated data; for D2D frames it is the 34-byte
  header with the TTL byte zeroed (§8).
- Record on the wire = ciphertext || 16-byte Poly1305 tag.
- Opening: anti-replay check first, AEAD verify second, then replay-window
  commit. A **replay** is rejected with `POPOPX_ERR_REPLAY` and does not
  disturb the session. A **tag failure** returns `POPOPX_ERR_AUTH` and puts
  the session in FAILED, requiring a new handshake.
- Sequence numbers are never reused; the tx counter increments on every
  successful seal.

### 6.5 Anti-replay window

A 64-entry sliding bitmap per receive direction:

- `seq > latest`: fresh; window shifts by `min(delta, 64)`.
- `latest - 63 <= seq <= latest`: fresh iff the bit is clear.
- `seq < latest - 63`: stale.
- Duplicate commits are harmless; checks do not commit.

### 6.6 State machine

```
HANDSHAKE --(m3 written/read)--> BIND --(peer bind verified)--> ESTABLISHED
     \_______________________ tag/signature failure __________________/
                                     |
                                     v
                                  FAILED  (terminal for the session)
```

- `write/read` during HANDSHAKE refuse out-of-turn calls with
  `POPOPX_ERR_WAIT`.
- Handshake-read failures poison the session (FAILED).
- Replay rejection does not poison; tag failure does.
- Session structures are caller-owned and wiped with `popopx_session_wipe`.

## 7. D2D frames

### 7.1 Layout (34-byte header + payload)

| off | size | field |
|-----|------|-------|
| 0 | 1 | magic `'P'` (0x50) |
| 1 | 1 | magic `'X'` (0x58) |
| 2 | 1 | version (1) |
| 3 | 1 | type: 1 = DATA, 2 = CONTROL |
| 4 | 1 | flags: bit0 ENCRYPTED |
| 5 | 1 | TTL |
| 6 | 2 | reserved (0; ignored on receive) |
| 8 | 8 | src node id |
| 16 | 8 | dst node id; all-ones = broadcast |
| 24 | 8 | seq (the session transport sequence when ENCRYPTED) |
| 32 | 2 | payload length (u16 LE) |
| 34 | N | payload; ciphertext || tag when ENCRYPTED |

`PECS_MAX_FRAME_SIZE` (default 1024) bounds a whole frame; the payload limit
is `PECS_MAX_PAYLOAD = PECS_MAX_FRAME_SIZE - 34` = 990 bytes, and an
encrypted frame's plaintext is at most `PECS_MAX_ENCRYPTED_PAYLOAD` = 966
bytes. Parsing rejects wrong magic/version/type, a payload length that does
not match the buffer, and oversize payloads.

### 7.2 Routing

`popopx_router_handle(r, in_link, frame, len)`:

- dst == self or broadcast → queue on the RX ring (delivery does not
  decrement or consume TTL; a frame whose TTL reached 0 on the last hop is
  still delivered);
- otherwise: TTL 0 → `ERR_TTL`; no route, or route pointing back out the
  ingress link (split horizon) → `ERR_NOTFOUND`; no send callback →
  `ERR_NOTFOUND`; the router copies the frame, decrements TTL, and calls the
  link. Link transmit failure surfaces as `ERR_FULL`.
- **Local injection** (`in_link = -1`) starts the hop budget unchanged:
  only forwarding routers consume TTL. A frame injected with TTL 0 is
  refused (it could never cross a hop) but the origin itself does not spend
  a hop.

Route entries carry `(dst, link, metric)`; `route_add` keeps the lowest
metric per destination. The table holds `PECS_MAX_ROUTES` (16) entries.

### 7.3 Encryption and AAD

When `flags & ENCRYPTED`, the payload is a session transport record. The
AEAD associated data is the **34-byte header with the TTL byte (offset 5)
zeroed on both ends**: routers legally decrement TTL in flight, so the live
TTL byte cannot be authenticated, while every other routing field
(src/dst/type/flags/seq/plen/magic/version) is bound to the ciphertext.
An on-path change to any of those fields (or the payload) fails
authentication; relays therefore cannot redirect, rewrite or read payloads.

## 8. Queues

- **Byte ring** (`popopx_ringbuf`): lock-free SPSC, capacity must be a power
  of two, indices are monotonic with mask wraparound. Used for byte streams.
- **Packet ring** (`popopx_pktring`): same SPSC mechanics, u16 LE length
  prefix per record. Push fails with `ERR_FULL` when space is short (unless
  the packet alone exceeds capacity → `ERR_BUFFER`); pop fails with
  `ERR_EMPTY` on a short record and leaves it queued, or `ERR_BUFFER` if the
  caller buffer is too small.
- A `popopx_router` owns one packet ring (`PECS_RX_QUEUE_BYTES`, default
  8192) for frames addressed to it.

## 9. PAL contract

The core is platform-free. The application installs one `popopx_pal`:

| hook | contract |
|------|----------|
| `random(ctx, buf, len)` | MUST fill the whole buffer with CSPRNG output and return 0. Missing/NULL or non-zero → calls needing entropy fail with `ERR_CRYPTO`. |
| `time_ms(ctx)` | monotonic milliseconds; NULL → time helpers fail with `ERR_TIME`. |
| `lock/unlock(ctx)` | optional mutual exclusion for sessions shared across tasks; NULL = no-op. |
| `log(ctx, level, msg, len)` | optional diagnostic sink; message not NUL-terminated. |

Shipped PALs: POSIX (`arc4random_buf` / `getentropy`, CLOCK_MONOTONIC),
FreeRTOS (`xTaskGetTickCount` + app-supplied `pecs_freertos_entropy`),
Zephyr (`k_uptime_get` + `sys_rand_get`), bare metal (entropy and tick
supplied by hooks; e.g. ESP32 `esp_random`, STM32 `HAL_RNG`).

## 10. Security considerations

- **Entropy**: the only platform security dependency. Seeds, ephemerals and
  salts must come from a CSPRNG. On MCUs use the hardware RNG peripheral.
- **Forward secrecy**: XX sessions use fresh ephemerals; compromising a
  static key does not decrypt past sessions.
- **No identity hiding**: XX discloses static keys to an active peer by
  design. PECS authenticates identities rather than hiding them.
- **DoS bounds**: every handshake write/read is length-checked; AEAD or
  signature failure poisons the session instead of retrying, so an attacker
  cannot grind state or force key reuse.
- **Replay**: explicit sequence numbers plus the 64-frame window on every
  receive direction; replays never reach the application and never kill a
  healthy session.
- **Downgrade**: version bytes in frames and credentials are validated;
  there is no negotiation to downgrade.
- **Pairing trust**: credentials and first contact are paired out of band
  (`examples/pair`). A self-issued credential asserts capabilities only; it
  is not evidence of trust by anyone else.
- **Key reuse hygiene**: the bind signature uses a dedicated label domain,
  so an Ed25519 signature gathered elsewhere cannot be replayed as a bind
  proof (it is also bound to the session's `h_final`).

## 11. Resource configuration

Override any macro at build time (`-D` or a project config header):

| macro | default | purpose |
|-------|---------|---------|
| `PECS_MAX_FRAME_SIZE` | 1024 | max complete D2D frame |
| `PECS_MAX_PAYLOAD` | 990 | derived payload cap |
| `PECS_MAX_ENCRYPTED_PAYLOAD` | 966 | derived plaintext cap per encrypted frame |
| `PECS_RX_QUEUE_BYTES` | 8192 | per-router RX ring |
| `PECS_MAX_ROUTES` | 16 | routing table entries |
| `PECS_MAX_LINKS` | 4 | links per router |
| `PECS_REPLAY_WINDOW` | 64 | fixed by the u64 bitmap |
| `PECS_NOISE_MAX_HS_PAYLOAD` | 256 | caller payload per handshake message |
| `PECS_MAX_TTL` | 16 | recommended initial TTL ceiling |

Memory is fully static; the core never calls `malloc`.

## 12. Error codes

| code | value | meaning |
|------|-------|---------|
| `POPOPX_OK` | 0 | success |
| `POPOPX_ERR_ARG` | -1 | NULL / malformed argument |
| `POPOPX_ERR_STATE` | -2 | call invalid in the current state |
| `POPOPX_ERR_AUTH` | -3 | AEAD tag or signature verification failed |
| `POPOPX_ERR_REPLAY` | -4 | anti-replay window rejected the record |
| `POPOPX_ERR_BUFFER` | -5 | output buffer too small |
| `POPOPX_ERR_CRYPTO` | -6 | entropy missing or DH yielded zero |
| `POPOPX_ERR_TIME` | -7 | outside a validity window |
| `POPOPX_ERR_NOTFOUND` | -8 | route/entry missing |
| `POPOPX_ERR_TTL` | -9 | frame TTL exhausted |
| `POPOPX_ERR_FULL` | -10 | ring/table capacity exhausted |
| `POPOPX_ERR_EMPTY` | -11 | queue empty |
| `POPOPX_ERR_CREDENTIAL` | -12 | credential malformed or untrusted |
| `POPOPX_ERR_BINDING` | -13 | identity proof does not match the session |
| `POPOPX_ERR_WAIT` | -14 | peer input needed before the next step |
| `POPOPX_ERR_VERSION` | -15 | anti-rollback policy rejected the image version |

## 13. Test vectors

`tests/test_session.c` pins a complete deterministic transcript so any wire
drift fails the build. Inputs: initiator identity seed `00 01 ... 1f`,
responder seed `20 ... 3f`, initiator ephemeral `40 ... 5f`, responder
ephemeral `60 ... 7f`; empty handshake payloads.

```
m1  = 79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a
m2  = 675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f
      ccede1248f6ef0d862f3a5028b6587f1d54814401e345a7a732c192b6d8c26ec
      ad98cf9836698193f8ad153245512f3b
m3  = f926aeae328fce7068bce767ffe250f3e03cd745a73f97e4e7fea90f7e574b90
      e0ac34bd40b7c0bfbda27b58fe8bab99
h_final = 5502591eaa31d35e1f4166bbd4419bbefe077b71c5117ed0f0b570f3c9d8b06c
```

The binding packets, transport records, credential layout and D2D frames are
pinned in the same suite (`test_credential`, `test_session`,
`test_integration`). The OTA envelope header is pinned byte-for-byte in
`test_ota.c`. Primitive correctness is anchored on FIPS/RFC vectors
in `test_crypto.c` (SHA-2, HMAC RFC 4231, ChaCha20-Poly1305 RFC 8439 §2.8.2,
X25519 RFC 7748, Ed25519 RFC 8032).

## 15. Signed OTA envelopes

Firmware images travel in a fixed **148-byte PXFW header** followed by the
raw image bytes:

| off | size | field |
|-----|------|-------|
| 0 | 4 | magic `"PXFW"` |
| 4 | 2 | format version (`1`, u16 LE) |
| 6 | 2 | header length (`148`, u16 LE) |
| 8 | 4 | image version (u32 LE) |
| 12 | 4 | flags (u32 LE): `0x1` MANDATORY, `0x2` ALLOW_DOWNGRADE |
| 16 | 4 | image length (u32 LE) |
| 20 | 32 | SHA-256 of the image |
| 52 | 32 | publisher Ed25519 public key |
| 84 | 64 | Ed25519 signature |

The signature covers the 32-byte label `"POPOPX-PECS-OTA-v1"`, zero-padded
to 32 bytes, followed by header bytes `[0, 84)`.

Verification policy (all mandatory):

1. parse strictly — magic, format version, header length, exact size;
2. reject `image_version <= current_version` unless `ALLOW_DOWNGRADE` is
   set (`POPOPX_ERR_VERSION`);
3. compare the envelope publisher against the **pinned** publisher key
   supplied out of band (`POPOPX_ERR_AUTH`); the envelope key is never
   trusted on its own;
4. hash exactly `image_len` streamed bytes and compare in constant time;
5. verify the Ed25519 signature over the signed message above.

Streaming verifiers (`popopx_ota_begin/update/finish`) accept the image in
chunks so a device can flash while verifying; the boot slot may only be
switched after `popopx_ota_finish()` succeeds. Any verification failure
leaves the previous image bootable.

Host signing is performed by `popopx-ota-sign` (publisher seed stays in the
factory; devices hold only the public key).

## 16. Factory provisioning bundle (PXPR)

A PXPR bundle packages the data a provisioning station writes into a device:

| off | size | field |
|-----|------|-------|
| 0 | 4 | magic `"PXPR"` |
| 4 | 2 | format version (`1`, u16 LE) |
| 6 | 2 | reserved (0) |
| 8 | 32 | device Ed25519 public key |
| 40 | 32 | hub Ed25519 public key |
| 72 | 2 | credential length (u16 LE) |
| 74 | 2 | SSID length (u16 LE) |
| 76 | 2 | label length (u16 LE) |
| 78 | N | credential, SSID, label (concatenated) |
| 78+N | 64 | authority Ed25519 signature over bytes `[0, 78+N)` |

The bundle is signed by the provisioning **authority**. Verifiers pin the
authority key, require the credential issuer to equal the authority and the
credential subject to equal the device key, and never accept a bundle whose
signature does not cover the exact body.

The bundle carries **no Wi-Fi PSK**: signed data is not confidential. Wi-Fi
secrets are delivered in the field through an encrypted provisioning
session after the device proves possession of its key.

## 17. Conformance

An implementation conforms to PECS v1.0 if it:

1. reproduces every vector in §13 and the credential/D2D layouts above;
2. rejects every malformed input listed in §4, §6 and §7;
3. treats replay and tag-failure paths per §6.4/§6.5;
4. binds the D2D header exactly as in §7.3;
5. if signed OTA or provisioning bundles are implemented: enforces §15 and
   §16 in full, including publisher/authority pinning and the anti-rollback
   policy.

Run the reference suite with:

```sh
cmake -S . -B build -DPECS_SANITIZE=ON
cmake --build build
(cd build && ctest --output-on-failure)
```
