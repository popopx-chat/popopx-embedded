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
a secure element (see [Secure storage](secure-storage.md)).

A delegated credential can be verified on its own against its immediate
issuer, or as part of a root-first chain:

```c
popopx_credential_ref chain[3] = {
    { root_buf, root_len }, { mid_buf, mid_len }, { leaf_buf, leaf_len }
};
popopx_credential leaf;
int rc = popopx_credential_verify_chain(&leaf, chain, 3, anchor_pub, now_unix);
```

`popopx_credential_verify_chain()` verifies `chain[0]` against the anchor
with the same rules as `popopx_credential_verify()`, then walks every hop:
the next credential must be issued by the previous subject (constant-time
compare, `POPOPX_ERR_CREDENTIAL`), its capabilities must stay a subset
(`POPOPX_ERR_CREDENTIAL`), and its validity window must stay inside the
parent's (`POPOPX_ERR_TIME`). The last element must be the leaf; on success
the decoded leaf is written to `*leaf`. A chain that skips, reorders or
replays a hop fails; attenuation is re-checked at verification time so a
delegate cannot widen what the root granted even if it signs directly.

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
