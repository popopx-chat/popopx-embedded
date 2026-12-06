# PECS v1.2 — Popopx Embedded Communication Standard

Status: **stable**. Normative delta on PECS v1.1 (and, transitively, v1.0).
Reference implementation: this repository (MIT), SDK version `1.2.0`.
`docs/PECS-v1.0.md` stays normative for the wire format and
`docs/PECS-v1.1.md` for anchoring, pairing, CRL, signers and the high-level
API; where they disagree with this document, this document wins.

## 1. Scope and compatibility

PECS v1.2 keeps the v1.0 wire contract and every v1.1 surface, and adds:
stall timeouts and fail-closed poison (§3), an in-session rekey protocol
(§4), rate-limited route advertisements with broadcast storm suppression
and router statistics (§5), multi-publisher OTA trust sets with streaming
progress and the `POPOPX_ERR_ERASED` boundary (§6), and a fail-closed
entropy rule for `popopx_random` (§2.1). These elements are frozen from
earlier versions and **unchanged** here:

| item | value |
|------|-------|
| D2D header | 34 bytes, DATA/CONTROL types; AAD = header with the TTL byte (offset 5) zeroed |
| Noise suite | `Noise_XX_25519_ChaChaPoly_SHA256`, rev 34, prologue `""` |
| bind packet | 97 bytes, magic `0xb7`, label `POPOPX-PECS-BIND-v1` |
| replay window | 64 frames, one u64 bitmap |
| PXFW envelope | 148-byte header, signature over `label(32) \|\| header[0..84)` |

`PECS_VERSION_STRING` is `"1.2.0"` (major/minor/patch `1/2/0`);
`CMakeLists.txt` declares `project(pecs VERSION 1.2.0)` and
`idf_component.yml` declares `1.2.0`. The **D2D wire version remains 1**:
v1.2 adds CONTROL payloads, status codes and API, never header bytes, so
v1.0/v1.1 nodes interoperate at the frame layer; the high-level handle
ignores CONTROL kinds it does not know.

### Compatibility matrix

| surface | v1.1 | v1.2 | compatibility |
|---------|------|------|---------------|
| frames, bind, replay, credential, CRL | present | unchanged | wire compatible |
| CONTROL payload kinds | `0x01`, `0x02` | adds `0x03` rekey and payload kind 82 (advert) | additive |
| status codes | `0` .. `-15` | adds `-16`, `-17` | additive |
| session API | handshake, transport, bind | adds timeout, poison, stats, rekey | additive |
| router API | routes, handle, poll | adds advertise, overflow, stats | additive |
| OTA API | single publisher, streaming verifier | adds multi-publisher, progress, `ERR_ERASED` | additive |
| entropy | PAL hook | fail-closed wrapper | behavior change on broken sources |

## 2. Constants frozen for v1.2

| group | value |
|-------|-------|
| advert | kind 82, version 1, header 3 bytes, entry 9 bytes, interval `PECS_ROUTE_ADVERTISE_MS` 30000 ms, dedup table `PECS_BCAST_DEDUP_SLOTS` 16 |
| overflow | `PECS_QUEUE_DROP_NEWEST` 0 (default), `PECS_QUEUE_DROP_OLDEST` 1 |
| OTA | `PECS_OTA_MAX_PUBLISHERS` 4 |
| rekey | `PECS_REKEY_TOMBSTONE_FRAMES` 16, label `POPOPX-PECS-REKEY-v1`, CONTROL kind `POPOPX_CTRL_REKEY` `0x03`, frame flag bit1 (`PECS_FRAME_FLAG_REKEY` `0x02`) |
| status | `POPOPX_ERR_ERASED` -16, `POPOPX_ERR_TIMEOUT` -17 |

`generated/pecs_constants.json` records `router.advertise_interval_ms`
30000, `router.bcast_dedup_slots` 16, the queue policies, `ota.max_publishers`
4, `session.rekey_tombstone_frames` 16, `frame.control_kinds.rekey` 3 and
`sdk_version` `"1.2.0"`, and `python3 scripts/gen_constants.py --check`
cross-checks `PECS_ROUTE_ADVERTISE_MS`, `PECS_BCAST_DEDUP_SLOTS`,
`PECS_QUEUE_DROP_NEWEST`/`PECS_QUEUE_DROP_OLDEST`, `PECS_OTA_MAX_PUBLISHERS`
and `PECS_REKEY_TOMBSTONE_FRAMES` against `include/popopx/pecs_config.h`, so
the two copies cannot drift. The status codes live in
`include/popopx/pecs.h` and are not mirrored in the JSON registry; their
values are frozen by this document.

### 2.1 Fail-closed entropy

`popopx_random(buf, len)` returns `ERR_ARG` for a NULL buffer and
`ERR_CRYPTO` when no PAL is installed, when the `random` hook is absent,
when the hook reports failure, or when a non-empty request comes back
all-zero (the buffer is wiped first). Every caller — identity generation,
handshake ephemerals, rekey salts and pairing-offer nonces — propagates the
error, so a handshake aborts instead of downgrading to predictable
material.

## 3. Stall timeouts and poison

### 3.1 Deadlines and the progress rule

`popopx_session_set_timeout(s, timeout_ms, now_ms)` disables enforcement
for `timeout_ms == 0` and otherwise sets `deadline = now_ms + timeout_ms`,
clearing the progress flag. Every successful session read/write and every
successful seal/open sets the progress flag. `popopx_session_tick(s,
now_ms)` returns `POPOPX_OK` without enforcing when the timeout is
disabled, the session is FAILED, or the identity bind is verified —
**established sessions are not subject to the deadline**; the timer is a
handshake/bind stall guard. When the progress flag is set, tick clears it
and slides the deadline to `now_ms + timeout_ms`. Otherwise, once
`now_ms >= deadline`, it increments `stats.timeouts`, poisons the session
and returns `POPOPX_ERR_TIMEOUT` (-17).

### 3.2 Poison

`popopx_session_poison` wipes all key material, keeps the role and the
cumulative statistics, enters the FAILED phase and marks the session
poisoned; every later read/write/seal/open returns `ERR_STATE`. It is
idempotent and records one `stats.poisons` per session.
`popopx_session_poisoned` reports the flag; `popopx_session_get_stats`
copies the counters `tx_frames`, `rx_frames`, `replay_rejects`,
`auth_rejects`, `timeouts`, `poisons`, `rekeys` and `rekey_stragglers`.

Errors that poison: `ERR_AUTH`, `ERR_BINDING` and `ERR_CRYPTO` returned by
`popopx_session_read`/`popopx_session_write`, and a final `ERR_AUTH` from
`popopx_session_open` after the old-key tombstone retry (§4.4). **Replay
errors never poison**: `ERR_REPLAY` is returned and counted in
`stats.replay_rejects`, but the session keeps running, so an attacker
cannot kill a session by replaying captured frames.

### 3.3 High-level wiring

`popopx_config.session_timeout_ms` (0 = off) arms the deadline on each new
peer slot; `time_ms` (monotonic milliseconds) is mandatory when a timeout
is configured and `popopx_init` returns `ERR_TIME` otherwise.
`popopx_poll` services every non-FREE, non-FAILED slot at entry: a failing
tick moves the slot to FAILED and emits `PEER_DOWN` when it was ACTIVE.
FAILED slots are reused by `popopx_connect`, and `popopx_peer_state`
reports FREE/HANDSHAKE/WAIT_CRED/ACTIVE/FAILED.

## 4. Session rekey protocol

### 4.1 Roles

Only the Noise initiator of a session may start a round.
`popopx_session_rekey_seal_start` requires ESTABLISHED, a verified bind,
the INITIATOR role and no pending round (`ERR_STATE` otherwise); the
responder accepts a start only in the RESPONDER role with no pending
round. The high-level `popopx_rekey` starts one round per ACTIVE slot this
node initiated.

### 4.2 Wire flow

Both records travel as unicast CONTROL frames (`type = 2`, flag bit1
`PECS_FRAME_FLAG_REKEY` set, `ttl = PECS_MAX_TTL`) with payload
`kind(1) || body`, kind `POPOPX_CTRL_REKEY` `0x03`. The AAD is the outer
34-byte header with the TTL byte zeroed, exactly as for data frames.

| step | body | sealed under | sender |
|------|------|--------------|--------|
| start | `salt_A(32)` | old tx key | initiator |
| reply | `salt_B(32) \|\| SHA-256(salt_A)` | old tx key | responder |

1. Initiator: `popopx_session_rekey_seal_start` draws a 32-byte salt_A
   from `popopx_random` and returns `*seq` (the current tx sequence) plus
   the sealed record. The caller writes `*seq` into the outer header,
   sends it, and calls `popopx_session_rekey_abort` if sending fails.
2. Responder: `popopx_session_rekey_respond(seq, start_aad, reply_aad,
   ...)` opens the start under the old rx key with the header sequence
   (length must be exactly 32+16, else `ERR_AUTH`; a replay returns
   `ERR_REPLAY` and does not poison). It draws salt_B, derives the new
   keys, seals `salt_B || SHA-256(salt_A)` and **does not switch yet**.
   `reply_aad` must be built from `popopx_session_next_tx_seq()` because
   the reply header cannot echo the start header.
3. Responder: `popopx_session_rekey_commit` after the reply send succeeds
   — this is the commit point.
4. Initiator: `popopx_session_rekey_finish(seq, aad, ...)` opens the
   64+16-byte reply under the old rx key (a replay returns `ERR_REPLAY`
   and wipes the pending round). It verifies the constant-time
   `SHA-256(salt_A)` echo — a mismatch is `ERR_AUTH` with the pending
   material wiped — then derives the same keys and switches.

### 4.3 Key derivation

`ck = SHA-256("POPOPX-PECS-REKEY-v1")`, `ikm = old_tx(32) || old_rx(32) ||
salt_A || salt_B` with the initiator-to-responder direction first, and two
HKDF-SHA256 outputs `k1`, `k2`. The initiator uses `k1` for tx and `k2`
for rx; the responder uses the reverse. Both sides derive identical
directional keys from material that never crosses the wire except sealed
under the old keys.

### 4.4 Switch, tombstone and failure semantics

A switch installs the new tx/rx keys, resets the tx sequence to 0,
reinitializes the rx replay window, saves the old rx key and its window as
a **tombstone** with a budget of `PECS_REKEY_TOMBSTONE_FRAMES` (16), and
increments `stats.rekeys`. While the tombstone exists,
`popopx_session_open` retries an `ERR_AUTH` record under the old key; each
accepted straggler increments `stats.rekey_stragglers` and spends one
budget unit, and a successful record under the current key wipes the
tombstone immediately. With the budget spent, old-key records fail like
any other bad record.

No key switches before commit/finish. `popopx_session_rekey_abort`
discards all pending material; the session keeps running on the old keys
and is not poisoned (idempotent). A reply that never arrives leaves the
initiator on the old keys until the application aborts the round, and a
committed responder that never sees confirmation keeps its new keys — the
next new-key record at the stale initiator fails `ERR_AUTH` and poisons.
Rekey failure is therefore fail-closed, never a silent downgrade, and
there is no rollback of a committed side.

### 4.5 Sequence numbering

The start and reply records consume old-key sequence numbers supplied by
`popopx_session_next_tx_seq` and carried in the outer header; they are
authenticated by the old keys and pass through the old replay windows.
After the switch, **both directions restart at sequence 0** under the new
keys with fresh replay windows, and the tombstone retains the old window,
so replayed old-key frames are still rejected.

### 4.6 High-level API

`popopx_rekey(h)` returns `POPOPX_OK` when at least one round started and
`POPOPX_ERR_NOTFOUND` when no ACTIVE initiated slot exists; rounds advance
inside subsequent `popopx_poll` calls and the old keys stay valid until
they complete. `ERR_AUTH`/`ERR_CRYPTO` in a rekey frame fails the slot
(emitting `PEER_DOWN` when it was ACTIVE); `popopx_peer_state` reports the
slot lifecycle.

## 5. ROUTE_ADVERTISE (must-understand frame)

### 5.1 Frame format

A single broadcast CONTROL frame (`type = 2`, unencrypted, `dst`
all-ones, `ttl = PECS_MAX_TTL`, `seq` from the advertiser) whose payload
is:

```
[0] kind 82
[1] version 1
[2] count (>= 1)
then count x { dst u64 LE (8) || metric u8 (1) }   -- 9 bytes each
```

Entry 0 is always the sender itself with metric 0 (receivers learn the
first hop); the rest are the sender's used routes with their current
metrics. The payload length must be exactly `3 + 9*count`; a wrong
version, a zero count or a length mismatch is refused with `ERR_ARG` and
counted in `stats.dropped_malformed`.

### 5.2 Origination, learning and relaying

`popopx_router_advertise(r, now_ms)` emits at most one advert per
`PECS_ROUTE_ADVERTISE_MS` (30000 ms) on every configured link, and
returns `ERR_WAIT` when not due or when adverts are disabled (interval 0
or no links). On receipt:

- **Learn:** for each entry whose destination is not the receiver itself,
  not broadcast, and whose metric is not `0xFF` (unreachable), insert or
  update a route via the ingress link with `metric + 1`; the lowest metric
  wins.
- **Relay:** when the TTL is non-zero, decrement it, add one to every
  non-`0xFF` metric and forward on every link except the ingress one; TTL
  zero ends propagation. Adverts are consumed by the router and are never
  queued for the application.
- **Dedup:** adverts **bypass** the broadcast `(src, seq)` dedup table by
  design — copies over different paths carry different metrics and a later
  copy can be strictly better. Loop control is the TTL plus the
  best-metric rule. A locally injected advert is refused (`ERR_ARG`); a
  node originates adverts only through `popopx_router_advertise`, and its
  own advert looping back (`src == self`) is dropped.

### 5.3 Unauthenticated-hint caveat

The advert is a plaintext CONTROL frame with no AEAD and no signature:
any node on a link can forge destinations and metrics and steer receivers
toward a black hole. Adverts are routing **hints**; implementations MUST
NOT treat them as authorization or as proof of reachability beyond
best-effort forwarding. End-to-end data stays protected by the session
keys, so a forged route can at worst drop traffic, never read or rewrite
it.

## 6. OTA multi-publisher, progress and ERR_ERASED

### 6.1 Multi-publisher trust set

`popopx_ota_begin_multi(v, header, len, current_version, publishers,
count)` and `popopx_ota_verify_multi(...)` accept `count` in
`1..PECS_OTA_MAX_PUBLISHERS` (4). The 148-byte envelope must parse (magic
`PXFW`, format version 1, header length 148), pass anti-rollback
(`image_version <= current_version` without `ALLOW_DOWNGRADE` is
`ERR_VERSION`), and name a publisher key equal to **one** of the pinned
keys (constant-time compare); no match is `ERR_AUTH`. The signature is
still verified at finish under the embedded, now pinned-equal key.
Rotation is zero-downtime by construction: provision `{new, old}`, publish
under the new key, then drop the old one. `popopx_ota_begin` /
`popopx_ota_verify` are the single-publisher forms (`count = 1`).

### 6.2 Streaming progress

`popopx_ota_set_progress(v, cb, ctx)` between begin and finish installs a
callback that receives `(ctx, done, total)` after every accepted
`popopx_ota_update` with the running byte count, and exactly once with
`(image_len, image_len)` on a successful finish. Progress is
informational; it never affects the verdict.

### 6.3 The ERR_ERASED fail-safe boundary

`popopx_ota_finish` wipes the verifier on every path. A short stream
(fewer than `image_len` bytes), a SHA-256 mismatch or a signature failure
returns `POPOPX_ERR_ERASED` (-16): the context is destroyed and the caller
MUST restart from the header, so a partially verified image can never be
resumed. `popopx_ota_update` past the declared length is `ERR_BUFFER`; any
call outside the active window is `ERR_STATE`. A failed begin returns
before the verifier becomes active and wipes it as well.

## 7. Mobile and bearer integration

Phone-to-device deployments have a normative profile: the
[Mobile Profile](en/mobile-profile.md) (中文:
[移动端配置](zh-Hans/mobile-profile.md)) pins the Noise roles (phone
initiator, device responder), the BLE GATT service and characteristics,
the UART mapping, flow control, the provisioning/connect/rekey lifecycle
and a conformance checklist for Mobile Profile v0.1. This document stays
authoritative for the frame and crypto rules that profile cites.

## 8. Security considerations

- **Rekey freshness.** Salts come from `popopx_random` (§2.1); the
  `SHA-256(salt_A)` echo binds the responder's salt_B to the initiator's
  salt, so a mixed round cannot silently produce mismatched keys. The
  tombstone is bounded to 16 frames and dies on the first current-key
  record.
- **Rekey failure is visible.** Commit points are per side and there is no
  rollback: a stalled round ends in an explicit auth failure at the peer,
  never in a downgrade.
- **Timeouts are liveness guards, not idle policy.** Only handshake/bind
  stalls are timed; established sessions are exempt. Applications that
  need idle expiry must implement it above the session (for example by
  reconnecting or rekeying on their own schedule).
- **Replay does not poison.** Replaying old ciphertext can make a receiver
  drop frames, but it cannot force key destruction.
- **Adverts are unauthenticated hints.** See §5.3; forged adverts can
  misroute or black-hole traffic, never decrypt it.
- **Multi-publisher widens trust.** Every key in the begin set can
  authorize an image; keep the set at the minimum a rotation needs and
  drop old keys promptly. `ERR_ERASED` prevents continuing with mixed
  fragments.
- **Out of scope in v1.2:** automatic rekey scheduling, ratcheting beyond
  whole-session rekey, authenticated routing/adverts, idle timeouts, and
  reuse of session or rekey state across restarts.

## 9. Conformance delta

An implementation conforms to PECS v1.2 if it satisfies v1.0 §17, the
v1.1 conformance list, and:

1. reproduces §2 and passes `python3 scripts/gen_constants.py --check`
   against its headers;
2. enforces §3 (deadline slide, `ERR_TIMEOUT` poison, non-poisoning
   replay) or refuses timeout configuration;
3. implements §4 (initiator-only start, echo check, tombstone budget,
   abort semantics) or ignores kind `0x03` without disturbing established
   traffic;
4. parses and relays §5 adverts, never queues them to the application and
   never treats them as authorization;
5. supports §6 multi-publisher sets, progress callbacks and the
   `ERR_ERASED` contract;
6. applies §2.1 fail-closed entropy to every random draw.

Build with `cmake -S . -B build -DPECS_SANITIZE=ON && cmake --build
build`, run `ctest --output-on-failure` in the build directory, then
`python3 scripts/gen_constants.py --check`. `test_session`, `test_router`,
`test_mesh`, `test_entropy`, `test_fuzz`, `test_ota` and `test_highlevel`
pin these behaviors.

## 10. Review closure addendum

The v1.2.0 review closure adds no wire bytes; it hardens decisions made
above the frame layer and widens the status space through `-19`. An
implementation that claims v1.2.0 also satisfies this section.

- **Unified authorization gate.** `popopx_authorization_check(h, cred_buf,
  cred_len, expected_subject)` verifies the credential against the pinned
  anchor, binds `subject` to `expected_subject` in constant time, applies
  the no-RTC rule and consults the loaded CRL. A revoked
  `(subject, serial)` pair is `POPOPX_ERR_CREDENTIAL` in every
  configuration; with no verified list `cfg.fail_closed = 1` refuses with
  `POPOPX_ERR_NOTFOUND` while `fail_closed = 0` is fail-open on CRL
  availability only. The call backs the peer-credential handshake path,
  the local credential presented by `popopx_connect()`, and adoption of
  the persisted credential in `popopx_init()`. Denials increment
  `authz_denied` in the `popopx_stats()` snapshot.
- **No-RTC time rule.** A credential with a nonzero `not_before` or
  `not_after` is `POPOPX_ERR_TIME` whenever the handle has no wall clock;
  the window is never silently extended.
- **Stats snapshot.** `popopx_stats(const popopx *h,
  popopx_stats_snapshot *out)` fills `events_posted`, `events_dropped`,
  `authz_denied`, `pending` and `peers_active`. A pending-queue overflow
  drops the newest event and increments `events_dropped`; `pending` and
  `peers_active` are snapshots taken at call time.
- **Signer binding.** `popopx_init()` compares the explicit signer's
  `pubkey()` result with `identity.pub` in constant time; a mismatch is
  `POPOPX_ERR_BINDING`, NULL callbacks are `POPOPX_ERR_ARG`, and callback
  errors propagate. The reserved `popopx_identity_provider` ABI
  (`POPOPX_IDENTITY_PROVIDER_ABI` 1) is header-only and never called.
- **CRL persistence.** Load reports `POPOPX_ERR_NOTFOUND`,
  `POPOPX_ERR_CORRUPT` or `POPOPX_ERR_IO`; backend I/O propagates even
  with `fail_closed = 0`, malformed epoch keys and decode/verify failures
  are CORRUPT, and freshness stays `POPOPX_ERR_TIME`. Load-time epoch
  anti-rollback rejects a blob older than `PECS_STORE_KEY_CRL_EPOCH`.
  `popopx_crl_store()` erases the blob when the epoch write fails so the
  pair stays consistent, and the storage erase contract reports
  `POPOPX_OK` only when the key is absent, `POPOPX_ERR_NOTFOUND` when it
  was already absent.
- **Delegation chains.** `popopx_credential_verify_chain(leaf, chain,
  chain_lens, depth, trust_anchor, time_info)` accepts `depth` in
  1..`PECS_CRED_MAX_CHAIN` (4), anchors the root at the pinned key,
  verifies every link signature and re-checks attenuation at verify time
  (capability subset, validity-window containment, `SELF_ISSUED` only at
  the root). With `popopx_time_info` absent or `POPOPX_TIME_UNTRUSTED`
  any windowed link is `POPOPX_ERR_TIME`; `POPOPX_TIME_WALL` enforces the
  windows.
- **Status space.** `POPOPX_ERR_CORRUPT` (-18) reports persisted data that
  failed integrity checks and `POPOPX_ERR_IO` (-19) reports a storage
  backend failure; the §1 matrix row for status codes predates the
  closure and this section supersedes it.

Operational guidance lives in [Security](en/security.md) (中文:
[安全](zh-Hans/security.md)) and the dated list in the
[changelog](en/changelog.md) (中文: [更新日志](zh-Hans/changelog.md)).
