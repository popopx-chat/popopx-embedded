# Credentials

A credential is a compact, fixed-layout, issuer-signed grant:

```
off  size  field
0    2     magic "PC"
2    1     version (1)
3    1     flags (bit0 SELF_ISSUED)
4    2     capabilities (u16 LE)
6    2     reserved (0)
8    8     serial (u64 LE)
16   8     not_before (i64 LE, unix seconds)
24   8     not_after  (i64 LE, unix seconds, 0 = never)
32   32    issuer Ed25519 public key
64   32    subject Ed25519 public key
96   1     label length (0..32)
97   N     label (UTF-8)
97+N 64    Ed25519 signature over bytes [0, 97+N)
```

## Capabilities

| bit | macro | meaning |
|-----|-------|---------|
| 0 | `PECS_CAP_MESSAGE` | send/receive encrypted messages |
| 1 | `PECS_CAP_ROUTE` | act as a forwarding node |
| 2 | `PECS_CAP_RELAY` | accept multi-hop traffic |
| 3 | `PECS_CAP_PAIR` | issue pairing credentials |

## Issuing

```c
popopx_credential cred;
memset(&cred, 0, sizeof(cred));
memcpy(cred.subject, subject_pub, 32);
cred.capabilities = PECS_CAP_MESSAGE | PECS_CAP_ROUTE;
cred.serial = 42;
cred.not_before = 0;      /* RTC-less fleets */
cred.not_after = 0;       /* no expiry */
cred.label_len = 3;
memcpy(cred.label, "hub", 3);

uint8_t buf[PECS_CRED_MAX_SIZE];   /* 193 bytes */
size_t len;
popopx_credential_issue(&issuer_id, &cred, buf, sizeof(buf), &len);
```

`popopx_credential_issue()` fills `issuer` from the signing identity and
signs the encoded prefix. The wire form is at most
`PECS_CRED_MAX_SIZE` = 97 + 32 + 64 = 193 bytes.

## Verifying

```c
popopx_credential parsed;
int rc = popopx_credential_verify(&parsed, buf, len, anchor_pub, now_unix);
```

`popopx_credential_verify()` takes five arguments in v1.1: it decodes,
checks that the issuer equals `trust_anchor`, verifies the Ed25519 signature
and the validity window. The anchor is **mandatory** — a NULL pointer is
rejected with `POPOPX_ERR_ARG`, and an issuer mismatch returns
`POPOPX_ERR_CREDENTIAL`. Anchoring is not optional in v1.1; callers can no
longer defer the trust decision.

## Delegation

`popopx_credential_issue_delegated()` issues a child credential from a
parent while enforcing attenuation at issue time:

- the signer's public key must equal `parent.subject`
  (`POPOPX_ERR_CREDENTIAL` otherwise);
- `child.capabilities` must be a subset of the parent's
  (`POPOPX_ERR_CREDENTIAL`);
- the child window must lie inside the parent's: `not_before` not earlier,
  and when the parent expires the child must too
  (`POPOPX_ERR_TIME`).

The child is then signed through the signer vtable exactly like
`popopx_credential_issue_signed()`, so the parent's private key can live in
a secure element (see [Secure storage](secure-storage.md)). The child is
always a normal credential: the parent's signature is not carried on the
wire, so a verifier that checks a single credential must find the child's
issuer equal to the anchor. Multi-hop delegation is verified with
`popopx_credential_verify_chain()` and enforced at authorization time
with `popopx_authorization_check_chain()` instead.

## Delegation chains

`popopx_credential_verify_chain()` walks a root-first chain in one call:

```c
#define PECS_CRED_MAX_CHAIN 4

int popopx_credential_verify_chain(popopx_credential *leaf,
                                   const uint8_t *const *chain,
                                   const size_t *chain_lens, size_t depth,
                                   const uint8_t trust_anchor[32],
                                   const popopx_time_info *time_info);
```

`chain[0]` is signed by the trust anchor and `chain[i]` by
`chain[i-1].subject`. `depth` must lie in `[1, PECS_CRED_MAX_CHAIN]`;
anything else is `POPOPX_ERR_ARG`. Per link the function decodes, verifies
against the parent key, then re-checks attenuation at verify time — the
issuance-time rules are not taken on trust:

- a `PECS_CRED_FLAG_SELF_ISSUED` credential is accepted only at the root
  (depth index 0), never deeper in the chain (`POPOPX_ERR_CREDENTIAL`);
- child capabilities must be a subset of the parent's
  (`POPOPX_ERR_CREDENTIAL`);
- `child.not_before >= parent.not_before`, and a parent with an expiry
  requires a child that expires no later (`POPOPX_ERR_TIME`).

`leaf` may be `NULL`; otherwise it receives the final credential.

Time trust is explicit rather than implied. `popopx_time_info` carries
`now_s` and a `popopx_time_trust` level, and `now_s` is valid only when
`trust == POPOPX_TIME_WALL`. With `POPOPX_TIME_UNTRUSTED` — or a `NULL`
`time_info` — any link that carries a validity window is rejected with
`POPOPX_ERR_TIME` instead of being silently extended; with
`POPOPX_TIME_WALL` the windows are enforced against `now_s`.

## Authorization-time chain gate (v1.2.1)

`popopx_credential_verify_chain()` proves the chain is valid; it does not
consult revocation. The high-level handle exposes the full decision as
`popopx_authorization_check_chain()`:

```c
int popopx_authorization_check_chain(popopx *h,
                                     const uint8_t *const *creds,
                                     const size_t *lens, size_t count,
                                     const uint8_t expected_subject[32]);
```

`creds[]` is a root-first chain of 1..`PECS_CRED_MAX_CHAIN` credentials.
The gate re-runs the chain verification against the pinned anchor,
requires the leaf subject to equal `expected_subject` in constant time,
and checks every link against the loaded CRL — revoking an intermediate
key denies the whole chain. The same time-trust rule as the single-credential
gate applies, and `cfg.fail_closed` governs CRL availability only.
Refusals are `POPOPX_ERR_CREDENTIAL` (verify, subject mismatch,
revocation), `POPOPX_ERR_TIME` (windowed link without a wall clock) or
`POPOPX_ERR_NOTFOUND` (fail-closed with no valid list), and every refusal
except `POPOPX_ERR_ARG` bumps `authz_denied` in `popopx_stats()`.
`popopx_authorization_check()` is exactly the depth-1 case, so single
credentials keep the v1.2 behaviour.

## Two-layer permission model

Capabilities on a credential are only half of an authorization decision.
The local device holds a policy mask (`popopx_config.policy_caps`, `0` = deny
everything) and the effective set is the intersection:

```c
uint16_t effective = popopx_credential_effective_caps(&cred, policy_caps);
int ok = popopx_credential_permits(&cred, PECS_CAP_MESSAGE, policy_caps);
```

`popopx_credential_has_cap()` tests the credential layer alone;
`popopx_credential_permits()` returns 1 only if every required bit survives
the local mask. The high-level handle uses this second layer: a peer reaches
`POPOPX_EVENT_PEER_UP` only when the credential permits `PECS_CAP_MESSAGE`
under `policy_caps`.

## Self-issued bootstrap

When `issuer == subject` and `PECS_CRED_FLAG_SELF_ISSUED` is set, the
credential asserts the device's own capabilities without any authority. It
is useful for pairing flows and bench tests; it does not make the device
trusted by anyone else. Under anchored verification a self-issued credential
is accepted only when issuer, subject and trust anchor are all the same
key — first-boot bootstrap, nothing more.

## Production issuance

`popopx-provision` is the reference station tool:

```sh
popopx-provision authority --out authority.seed          # 0600
popopx-provision issue --authority authority.seed \
    --device-pub <64-hex> --caps message,route \
    --not-before 1000 --not-after 2000 --serial 42 \
    --label field-unit --out device.pxcred
popopx-provision verify device.pxcred --authority <hex> --now 1500
```
