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

## Identity eligibility (Strategy 2)

Every Ed25519 public key that arrives from outside is an identity intake, and
`popopx_ed25519_public_key_eligible()` is the single authority that decides
whether it may act as a device identity:

- the 32 bytes must be a canonical encoding,
- decode to a point on the curve,
- not be the identity point, and
- be a member of the prime-order subgroup (`[L]P == identity`, prefiltered by
  `[8]P != identity`).

```c
popopx_ed25519_key_reason_t why;
int rc = popopx_ed25519_public_key_eligible(pk, 32, &why);
/* rc == POPOPX_OK        -> eligible
   rc == POPOPX_ERR_ARG   -> bad pointer/length (why INVALID_ARGUMENT / INVALID_LENGTH)
   rc == POPOPX_ERR_AUTH  -> refusal, `why` names the failed test */
```

The check runs **before** signature verification at every entry point that
accepts an identity: offer decode and pairing accept, credential issuer and
subject, CRL trust anchor, D2D origin adverts, OTA publisher, secure-storage
signer, session connect peer, the post-handshake bind in both directions, and
the local identity at `popopx_init()`. Small-order, identity and mixed-torsion
keys can carry mathematically valid signatures; eligibility is a separate
decision and is never implied by a successful verification. The policy is a
validation rule, not a wire-format change.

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
