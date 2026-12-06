# Identity

A PECS identity is a 32-byte Ed25519 seed plus its derived public key. No
registration, CA or account exists: **possession of the seed is the
identity**.

```c
popopx_identity id;
popopx_identity_generate(&id);        /* seed + public key */
popopx_identity_from_seed(&id, seed); /* deterministic restore */
popopx_identity_public(&id, pk32);    /* public key */
popopx_node_id(id.pub);               /* u64 routing id */
```

## Node id

`popopx_node_id()` is the first 8 bytes of `SHA-256(public_key)` interpreted
little-endian. It is what routing tables and D2D headers carry; it is not a
secret and collisions are handled by signature checks at the session layer.

## Key derivation

- The Ed25519 signing scalar is the standard SHA-512-based derivation.
- Noise static keys are X25519: `popopx_identity_to_x25519()` clamps
  `SHA-512(seed)[0..31]` and maps the Ed25519 public key birationally.
- Because both derive from the same seed, the session's static key and the
  Ed25519 identity are cryptographically bound — the post-handshake bind
  proves possession of one key pair, not two.

## Persistence

| Platform | Where the seed lives |
|----------|----------------------|
| POSIX host | caller-managed file/keystore (demo tools print it explicitly) |
| ESP32 | NVS namespace `pecs`, key `seed` (enable NVS/flash encryption in production) |
| STM32 | read-protected flash page or secure element (application's job) |

Factory flows inject the seed from the provisioning station instead of
letting the device generate it: `popopx_identity_from_seed()` reproduces the
same public key and node id.

## Wiping

```c
popopx_identity_wipe(&id);   /* best-effort zeroization */
```

All long-lived secrets should be wiped when no longer needed. The core wipes
ephemeral session state in `popopx_session_wipe()`.

## What the seed does not do

- It does not grant capabilities — that is the credential's role.
- It is not a network address — node ids are derived, not assigned.
- It cannot be rotated without changing the node id; plan credentials
  around a device's expected lifetime.
