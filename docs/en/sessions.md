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
- For long-lived links, re-run the handshake at an application-chosen
  record/byte threshold; PECS does not impose a rekey timer.

## Errors

| code | meaning |
|------|---------|
| `POPOPX_ERR_AUTH` | tag or bind signature failed |
| `POPOPX_ERR_REPLAY` | sequence outside the replay window |
| `POPOPX_ERR_STATE` | message not valid in the current state |
| `POPOPX_ERR_WAIT` | peer input needed before the next step |
| `POPOPX_ERR_BINDING` | proof does not match the handshake static key |

## On-device proof

Both examples run the same loopback: two local contexts with the device
identity, m1..m3, bind exchange, and one sealed record each way. On ESP32-S3
it is `main/session_demo.c`; on STM32 it is in `examples/stm32/main.c`.
