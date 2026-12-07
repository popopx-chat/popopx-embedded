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

Every list carries an `epoch` that must strictly increase. v1.2.1 persists
it through a two-slot transaction so a power cut can never pair a torn list
with a current epoch. The storage keys are:

| key | contents |
|-----|----------|
| `crl_a`, `crl_b` | slot records: magic `"CS"`, version 1, slot id, epoch, payload length, CRC32, then the raw list (16 + N bytes) |
| `crl_commit` | commit marker: magic `"CM"`, version 1, active slot, epoch, CRC32 (12 bytes) |

The `CRC32` fields are torn-write detectors, not authentication: they catch
a slot or marker interrupted by power loss so the loader classifies it
`POPOPX_ERR_CORRUPT` instead of trusting partial bytes, but anyone who can
rewrite flash can recompute them — a valid CRC is not a MAC and proves
nothing about tampering. What resists an active attacker is the Ed25519
signature re-verified against the pinned anchor on every load (a forged
list fails the decode/anchor/signature path), plus the strictly monotonic
`epoch` for rollback. Both mechanisms assume a trusted storage boundary:
an attacker who can roll back the marker and both slots together is out of
scope (see the residual risk below), so read-protect the partition or keep
the state in a secure element when that class matters.

`popopx_crl_store()` verifies the list first, then reads the commit marker
and requires `epoch > marker.epoch` — an equal epoch is
`POPOPX_ERR_VERSION`, so a replayed old CRL cannot resurrect a revoked
credential. It then erases the inactive slot, writes the new record into
it, and only after that writes the marker that makes it active. Every
failure leaves the previous list readable: the target slot is erased first
so stale bytes are never mistaken for data, and a failed marker write
leaves the old marker pointing at the intact old slot. Backend write
failures map to `POPOPX_ERR_IO`; `POPOPX_ERR_FULL` is preserved.

`popopx_crl_load()` reads the marker, then only the active slot it names,
and re-verifies the list against the anchor on every boot:

| stored state | `fail_closed == 0` | `fail_closed == 1` |
|--------------|--------------------|--------------------|
| no marker, no legacy list | `POPOPX_OK`, `*valid = 0` | `POPOPX_ERR_NOTFOUND` |
| backend read failure (marker or slot) | `POPOPX_ERR_IO` | `POPOPX_ERR_IO` |
| marker or active slot corrupt (magic, CRC, version, slot id) | `POPOPX_OK`, `*valid = 0` | `POPOPX_ERR_CORRUPT` |
| slot epoch below the marker epoch (rolled-back blob) | `POPOPX_OK`, `*valid = 0` | `POPOPX_ERR_CORRUPT` |
| slot epoch above the marker epoch (inconsistent pair) | `POPOPX_OK`, `*valid = 0` | `POPOPX_ERR_CORRUPT` |
| decode, anchor or signature failure | `POPOPX_OK`, `*valid = 0` | `POPOPX_ERR_CORRUPT` |
| freshness violation (`ttl_s`, `max_age_s`) | `POPOPX_OK`, `*valid = 0` | `POPOPX_ERR_TIME` |

An active slot that is missing or corrupt never falls back to the inactive
slot: the marker names the truth, and anything else is a torn write. This is
what protects a restored flash image whose slot blob rolled back while the
marker stayed current.

The storage erase contract matters here: `erase()` returns `POPOPX_OK` only
when the key is now absent and `POPOPX_ERR_NOTFOUND` when it already was
absent, and callers treat both as success; only `POPOPX_ERR_IO` is a
failure. `read()` keeps `POPOPX_ERR_NOTFOUND`, `POPOPX_ERR_BUFFER` and
`POPOPX_ERR_IO` apart so the loader can tell "never written" from
"corrupted" and "hardware error". `popopx_crl_store()` requires all three
callbacks (read, write, erase) to be non-NULL and returns `POPOPX_ERR_ARG`
otherwise.

## Legacy migration and power-loss recovery

Devices upgraded from v1.1 keep their list under the old `crl`/`crl_epoch`
keys. When the commit marker is absent, `popopx_crl_load()` reads those
keys once, verifies the list (its epoch must be at least the legacy epoch),
writes it into slot A with a marker and clears the legacy keys. From then
on the legacy keys are never read again; a failed migration returns
`POPOPX_ERR_IO`/`POPOPX_ERR_FULL` and is retried on the next boot with the
old format left untouched. `popopx_crl_store_clear()` erases all five keys
and is the recovery hook for a device stuck in fail-closed.

The transaction is designed so an interruption at any single step keeps a
readable list:

- interrupted after erasing the target slot: the old slot and marker still
  serve the previous list, and a retry erases the dirty slot first;
- interrupted after writing the slot but before the marker: the marker
  still names the old slot, so the previous list is served;
- interrupted while writing the marker: the intact old marker remains and
  points at the intact old slot;
- marker committed: the new slot is complete because it was written first.

Residual risk: an adversary who can roll back the marker **and** both slots
together to an older consistent set cannot be detected — there is no secure
counter in this design (the same class as v1.1). The epoch protects
individual blobs, not whole-image replay.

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
| backend read failure (marker or slot) | `POPOPX_ERR_IO`, init fails | `POPOPX_ERR_IO`, init fails |
| list invalid (decode, anchor or signature) | init succeeds, `crl_valid = 0` | `POPOPX_ERR_CORRUPT`, init fails |
| list stale, or marker/slot corrupt or rolled back | init succeeds, `crl_valid = 0` | `POPOPX_ERR_TIME` / `POPOPX_ERR_CORRUPT`, init fails |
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
