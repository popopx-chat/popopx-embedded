# Sessions

Sessions implement `Noise_XX_25519_ChaChaPoly_SHA256` (revision 34) from
scratch: SHA-256/512, HMAC, HKDF, ChaCha20-Poly1305, X25519 and Ed25519 all
live in `core/`, anchored on RFC/FIPS vectors.

## Handshake

```
initiator                          responder
  -> m1 (e)
  <- m2 (e, ee, s, es, payload)
  -> m3 (s, se, payload)
  -> bind(ed_pub, sig)             <- bind(ed_pub, sig)
  <== transport records ==>
```

`popopx_session_write()` / `popopx_session_read()` drive the state machine.
Call `popopx_session_remote_identity()` only after the handshake completes.

## Identity binding

After XX finishes, each side signs
`SHA-256(label || handshake_hash || identity_pubkey)` with its Ed25519 key
(the 97-byte bind packet: `0xb7 | ed_pub(32) | sig(64)`). The session enters
ESTABLISHED only when the proof matches the static key used in the
handshake. This prevents key-substitution attacks where an attacker
completes Noise with its own static key.

## Transport records

```c
popopx_session_seal(&s, aad, aad_len, plaintext, pt_len,
                    ct, sizeof(ct), &ct_len);
popopx_session_open(&s, seq_hint, aad, aad_len, ct, ct_len,
                    pt, sizeof(pt), &pt_len);
```

- Explicit 64-bit sequence numbers; the receiver enforces a 64-entry sliding
  anti-replay window before releasing plaintext.
- The AAD is the 34-byte D2D header with its TTL byte zeroed. Routing fields
  are authenticated so relays cannot rewrite them undetected.
- Nonces are derived from the sequence number, never reused.

## Memory and rekeying

- `popopx_session` is roughly 700 bytes; allocate one per peer.
- `popopx_session_wipe()` zeroizes keys and header state.
- For long-lived links, run the online rekey round below or re-handshake at
  an application-chosen threshold; PECS still imposes no automatic rekey
  timer or record-count trigger.

## Timeouts and progress slide

`popopx_session_set_timeout(s, timeout_ms, now_ms)` arms a handshake/bind
deadline at `now_ms + timeout_ms`; `0` disables it. Every successful
`popopx_session_write()` / `read()` and every successful `seal()` / `open()`
marks progress, and the next `popopx_session_tick(s, now_ms)` slides the
deadline to `now_ms + timeout_ms` instead of expiring it, so a peer that
keeps making valid steps is never cut off mid-handshake.

`popopx_session_tick()` returns `POPOPX_OK` when no timeout is configured,
when the session is already FAILED, or once the peer proof is verified. A
stalled session is poisoned and reported as `POPOPX_ERR_TIMEOUT` (-17) on the
first tick at or after the deadline; the expiry is counted in
`stats.timeouts` and is never repeated for the same session. Drive the tick
from a periodic context: the high-level `popopx_poll()` does this for every
busy slot when `cfg.session_timeout_ms` is configured.

## Poison semantics

`popopx_session_poison()` moves the session to a terminal FAILED state: the
key schedule, handshake state and timers are wiped, further
`read` / `write` / `seal` / `open` calls return `POPOPX_ERR_STATE`, and the
call is idempotent — a second poison only re-wipes. Stats counters survive
poisoning and keep accumulating until the session is re-initialised.

Which failures poison:

- `POPOPX_ERR_AUTH` and `POPOPX_ERR_BINDING` from the handshake or identity
  proof, and `POPOPX_ERR_CRYPTO` (entropy or DH failure) — the peer or the
  channel is not what it claims;
- a tick at or past the deadline (`POPOPX_ERR_TIMEOUT`);
- an AEAD authentication failure in `popopx_session_open()` after the rekey
  tombstone fallback has been tried.

`POPOPX_ERR_REPLAY` does **not** poison. A replay is rejected by the window
before the tag check and is only counted (`stats.replay_rejects`), so a
passive replayer cannot kill a healthy session by echoing an old frame.
Recovery from a poisoned session is a fresh `popopx_session_init()` and
handshake; PECS never falls back to unauthenticated operation or shorter
keys. The availability trade-off is analysed in [Security](security.md).

## Rekey walkthrough

Rekey replaces the transport keys without a new handshake. It is role-locked
to the Noise initiator and runs one round at a time; every salt record
travels sealed under the *old* transport keys, so the exchange is
authenticated by the keys it is about to replace. New keys are derived under
the label `POPOPX-PECS-REKEY-v1` from both current directional keys and the
two salts.

1. Initiator: `popopx_session_rekey_seal_start()` generates salt_A and seals
   it under the old tx key. `*seq` is the header sequence the caller must put
   in the outer frame *before* building the AAD.
2. Responder: `popopx_session_rekey_respond()` opens the start record (the
   sequence comes from the outer header and runs through the replay window),
   generates salt_B, derives the new keys and seals the 64-byte reply
   `salt_B || SHA256(salt_A)` under the old tx key. The reply AAD must be
   built from `popopx_session_next_tx_seq()` before the call — the reply
   header cannot echo the start header. Nothing switches yet.
3. Responder: `popopx_session_rekey_commit()` only after the reply send
   actually succeeded. Commit installs the new keys, restarts the tx sequence
   at 0 and moves the old rx key into a tombstone.
4. Initiator: `popopx_session_rekey_finish()` decrypts the reply, compares
   `SHA256(salt_A)` in constant time and, on a match, derives and installs
   the same keys.

Failure handling:

- `popopx_session_rekey_abort()` (or any failed round) discards the pending
  salts and keys; the session stays ESTABLISHED on the old keys and is not
  poisoned. The aborted start record still consumed one tx sequence number.
- After a switch the previous rx key accepts at most
  `PECS_REKEY_TOMBSTONE_FRAMES` (16) old-key stragglers — frames sealed
  before the peer saw the switch. The budget is per switch, the old replay
  window is preserved for those frames, and the old key is wiped when the
  budget reaches 0 or as soon as the first new-key record opens. A 17th
  old-key frame fails `POPOPX_ERR_AUTH` and poisons the session.
- The high-level `popopx_rekey()` (see [API reference](api.md)) drives the
  same round over `POPOPX_CTRL_REKEY` frames and completes it inside
  subsequent `popopx_poll()` calls; rounds start on ACTIVE initiator slots
  only.

Stats counters (`popopx_session_get_stats()`):

| field | counts |
|-------|--------|
| `tx_frames` / `rx_frames` | sealed / successfully opened transport records |
| `replay_rejects` | records rejected by the replay window |
| `auth_rejects` | AEAD and identity-proof failures |
| `timeouts` | deadline expiries |
| `poisons` | transitions into the poisoned state |
| `rekeys` | completed rekey switches |
| `rekey_stragglers` | old-key frames accepted through the tombstone |

## Errors

| code | meaning |
|------|---------|
| `POPOPX_ERR_AUTH` | tag or bind signature failed |
| `POPOPX_ERR_REPLAY` | sequence outside the replay window |
| `POPOPX_ERR_STATE` | message not valid in the current state |
| `POPOPX_ERR_WAIT` | peer input needed before the next step |
| `POPOPX_ERR_BINDING` | proof does not match the handshake static key |
| `POPOPX_ERR_TIMEOUT` | handshake/bind deadline expired (tick poisons) |

## On-device proof

Both examples run the same loopback: two local contexts with the device
identity, m1..m3, bind exchange, and one sealed record each way. On ESP32-S3
it is `main/session_demo.c`; on STM32 it is in `examples/stm32/main.c`.
