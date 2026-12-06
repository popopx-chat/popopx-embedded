# Revocation

v1.1 adds issuer-signed certificate revocation lists (CRLs): compact,
monotonic lists of `(subject, serial)` pairs a device persists and checks
before trusting a credential.

## CRL wire format

All integers are little-endian:

```
off     size  field
0       2     magic "PR"
2       1     version (1)
3       1     flags (0)
4       4     epoch (u32, strictly monotonic)
8       8     issued_at (i64 LE, unix seconds)
16      4     ttl_s (u32, 0 = no issuer expiry)
20      4     count (u32, <= PECS_CRL_MAX_ENTRIES)
24      32    issuer Ed25519 public key
56      40n   entries: subject(32) || serial(u64 LE)
56+40n  64    Ed25519 signature over bytes [0, 56+40n)
```

The sender is the issuer itself — the list is anchored to the same key that
signs credentials, so a device only needs the anchor it already pins. With
`PECS_CRL_MAX_ENTRIES` = 16 the largest list is
`56 + 16 * 40 + 64 = 760` bytes (`PECS_CRL_MAX_SIZE`).

An entry with **serial 0 revokes every serial of that subject**: the
wildcard for "this device is banned", not just one grant. A non-zero serial
revokes exactly one credential; the credential's serial is set by the
issuer at issue time, so serial reuse erodes revocation precision — keep
serials unique per subject as `popopx-provision` and `pecs_pair issue` do.

## Monotonic epochs and persistence

Every list carries an `epoch` that must strictly increase. The device
persists two values under fixed storage keys:

| key | contents |
|-----|----------|
| `crl` | the raw signed list |
| `crl_epoch` | the epoch of the stored list, 4 bytes LE |

`popopx_crl_store()` verifies the list first, then reads the stored epoch
and rejects anything that did not increase with `POPOPX_ERR_VERSION` — a
replayed old CRL cannot resurrect a revoked credential. The list is written
before the epoch; if the epoch write fails, the list is erased when an
`erase` callback is available, and the original error is returned either
way. A corrupt or unreadable epoch aborts the store (`POPOPX_ERR_CORRUPT` /
`POPOPX_ERR_IO`) rather than overwriting state whose integrity is unknown.

`popopx_crl_load()` reads `crl`, re-verifies it against the anchor on every
boot, then compares its epoch with the persisted `crl_epoch`. A list older
than the persisted epoch is a rollback and is never adopted. The storage
status codes are distinct: a missing list is `POPOPX_ERR_NOTFOUND`,
malformed bytes or a failed signature is `POPOPX_ERR_CORRUPT`, and a
backend failure is `POPOPX_ERR_IO`. An I/O error is fatal in both fail-open
and fail-closed modes; the other two degrade according to the table below.

## Freshness policy (ttl and issued_at)

`popopx_crl_verify()` takes `now_s` and `max_age_s`:

- `now_s == 0` disables the time policy entirely (targets without an RTC);
  the anchor and the signature are always enforced.
- `now_s < issued_at` is rejected with `POPOPX_ERR_TIME` — a device whose
  clock is behind the issuer's cannot be fed a "future" list.
- A non-zero `ttl_s` rejects the list once `now - issued_at > ttl_s`.
- A non-zero `max_age_s` is a **local** staleness gate: the device refuses
  lists older than it trusts, regardless of the issuer's ttl. This is the
  `crl_max_age_s` field of `popopx_config`; 0 disables the gate.

`popopx_crl_store()` deliberately passes `max_age_s = 0`: accepting a list
into storage should not depend on the local clock, but the next boot's
`popopx_crl_load()` applies the configured gate.

## Loading at startup: fail-open vs fail-closed

`popopx_init()` loads the CRL when both a storage adapter and a trust
anchor are configured, using `crl_max_age_s`, the configured time source
and `fail_closed`:

| condition | `fail_closed == 0` | `fail_closed == 1` |
|-----------|--------------------|--------------------|
| no list stored | init succeeds, `crl_valid = 0` | `POPOPX_ERR_NOTFOUND`, init fails |
| list malformed, tampered or anchor mismatch | init succeeds, `crl_valid = 0` | `POPOPX_ERR_CORRUPT`, init fails |
| list stale (`ttl_s` or `crl_max_age_s`) | init succeeds, `crl_valid = 0` | `POPOPX_ERR_TIME`, init fails |
| persisted epoch corrupt | init succeeds, `crl_valid = 0` | `POPOPX_ERR_CORRUPT`, init fails |
| list older than the persisted epoch | init succeeds, `crl_valid = 0` (rollback ignored) | `POPOPX_ERR_VERSION`, init fails |
| storage I/O error | `POPOPX_ERR_IO`, init fails | `POPOPX_ERR_IO`, init fails |
| valid list | init succeeds, `crl_valid = 1` | same |
| no storage or no anchor | init succeeds | `POPOPX_ERR_NOTFOUND`, init fails |

Fail-open is the migration default: devices that never received a list keep
working. Fail-closed is the fleet-lockdown setting: no valid list means no
start. Pick it per product line; a door lock and a dashboard gauge can
reasonably differ.

## Checking a credential against a CRL

```c
popopx_crl crl;
int valid = 0;

popopx_crl_verify(&crl, buf, len, anchor, now_s, max_age_s);
if (popopx_crl_contains(&crl, &cred))
    /* revoked: refuse the credential */;
```

`popopx_crl_contains()` compares subjects in constant time and honours the
serial-0 wildcard. It is a pure predicate: it does not verify the list, so
verify first (or use a list loaded by `popopx_init()`).

At the high level there is a single entry point that performs every check,
including containment:

```c
popopx_credential authorized;
int rc = popopx_authorization_check(&h, cred_buf, cred_len, peer_pub,
                                    PECS_CAP_MESSAGE, &authorized);
```

The handle verifies the credential against its pinned anchor, binds the
subject to `peer_pub`, applies the local capability policy, and rejects the
credential with `POPOPX_ERR_AUTH` when it appears in the loaded CRL. When
no verified list is available and `fail_closed` is set, the call fails with
`POPOPX_ERR_NOTFOUND` instead of authorizing unchecked. The peer handshake
uses this same gate, so a revoked device cannot reach `PEER_UP`.

## Interaction with the two-layer permission model

Authorization has two layers: the credential's capability bits (layer 1,
anchor-verified) filtered through the local policy mask (layer 2, see
[Credentials](credentials.md)). Revocation is orthogonal to both: a revoked
credential fails regardless of its capabilities and regardless of policy.
The intended order of checks for a peer credential is therefore

1. `popopx_credential_verify()` — anchor, signature, validity window;
2. `popopx_crl_contains()` — not revoked;
3. `popopx_credential_permits()` — required bits survive the local policy.

The high-level handle implements all three steps for the `PECS_CAP_MESSAGE`
bit when it accepts a peer, and exposes the same gate to applications as
`popopx_authorization_check()`. The loaded list remains inspectable on the
public handle as `h.crl` / `h.crl_valid`, but callers no longer have to
remember a separate containment call. Distributing the list (over the air,
at provisioning, or with a management frame) is still application work.

## Shipping status

Shipped: CRL decode/encode, signing through a `popopx_signer` (so the
authority seed can live in a secure element), anchor- and time-policy
verification, constant-time containment checks, and monotonic persistence
through the storage adapter. The RAM reference backend covers bench use;
production persistence is the adapter contract described in
[Secure storage](secure-storage.md). No CRL transport or distribution
protocol ships in this tree.
