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

`popopx_crl_store()` verifies the list first, then reads the stored epoch and
rejects anything that did not increase with `POPOPX_ERR_VERSION` — a
replayed old CRL cannot resurrect a revoked credential. The list is written
before the epoch; if the epoch write fails the list is erased again so the
pair cannot disagree, and an erase failure is reported as `POPOPX_ERR_IO`.
Backend write failures map to `POPOPX_ERR_IO`; `POPOPX_ERR_FULL` is
preserved.

`popopx_crl_load()` re-verifies the stored list against the anchor on every
boot and classifies a failure by where it happened:

| stored state | `fail_closed == 0` | `fail_closed == 1` |
|--------------|--------------------|--------------------|
| `crl` absent | `POPOPX_OK`, `*valid = 0` | `POPOPX_ERR_NOTFOUND` |
| `crl` read fails in the backend | `POPOPX_ERR_IO` | `POPOPX_ERR_IO` |
| decode, anchor or signature failure | `POPOPX_OK`, `*valid = 0` | `POPOPX_ERR_CORRUPT` |
| freshness violation (`ttl_s`, `max_age_s`) | `POPOPX_OK`, `*valid = 0` | `POPOPX_ERR_TIME` |

Load also enforces anti-rollback against the persisted epoch key. The loaded
list's epoch is compared with `crl_epoch`:

- an absent epoch key means epoch 0;
- a malformed epoch key — a length other than 4 bytes, or a backend
  `POPOPX_ERR_BUFFER` — is `POPOPX_ERR_CORRUPT` under fail-closed and an
  invalid list (`*valid = 0`) under fail-open;
- a backend failure while reading the epoch key is `POPOPX_ERR_IO`
  regardless of `fail_closed`;
- a list whose epoch is older than the persisted epoch is rejected as
  `POPOPX_ERR_CORRUPT` under fail-closed (an invalid list under fail-open).

This is what protects a restored flash image whose `crl` blob rolled back
while `crl_epoch` stayed current: the blob is older than the counter and is
not trusted.

The storage erase contract matters here: `erase()` returns `POPOPX_OK` only
when the key is now absent and `POPOPX_ERR_NOTFOUND` when it already was
absent, and callers treat both as success; only `POPOPX_ERR_IO` is a
failure. `read()` keeps `POPOPX_ERR_NOTFOUND`, `POPOPX_ERR_BUFFER` and
`POPOPX_ERR_IO` apart so the loader can tell "never written" from
"corrupted" and "hardware error".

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
| backend read failure (`crl` or `crl_epoch`) | `POPOPX_ERR_IO`, init fails | `POPOPX_ERR_IO`, init fails |
| list invalid (decode, anchor or signature) | init succeeds, `crl_valid = 0` | `POPOPX_ERR_CORRUPT`, init fails |
| list stale, or epoch malformed/rolled back | init succeeds, `crl_valid = 0` | `POPOPX_ERR_TIME` / `POPOPX_ERR_CORRUPT`, init fails |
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

## Interaction with the two-layer permission model

Authorization has two layers: the credential's capability bits (layer 1,
anchor-verified) filtered through the local policy mask (layer 2, see
[Credentials](credentials.md)). Revocation is orthogonal to both: a revoked
credential fails regardless of its capabilities and regardless of policy.
The intended order of checks for a peer credential is therefore

1. `popopx_credential_verify()` — anchor, signature, validity window;
2. `popopx_crl_contains()` — not revoked;
3. `popopx_credential_permits()` — required bits survive the local policy.

The high-level handle runs all three steps through
`popopx_authorization_check()`: the gate verifies the credential, checks it
against the loaded list, and the handle additionally requires
`PECS_CAP_MESSAGE` under `policy_caps` before a slot becomes ACTIVE. The
loaded list stays exposed on the public handle as `h.crl` / `h.crl_valid`
for application-level policy. Distributing the list (over the air, at
provisioning, or with a management frame) is application work.

## Shipping status

Shipped: CRL decode/encode, signing through a `popopx_signer` (so the
authority seed can live in a secure element), anchor- and time-policy
verification, constant-time containment checks, and monotonic persistence
through the storage adapter. The RAM reference backend covers bench use;
production persistence is the adapter contract described in
[Secure storage](secure-storage.md). No CRL transport or distribution
protocol ships in this tree.
