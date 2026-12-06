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
int rc = popopx_credential_verify(&parsed, buf, len, now_unix);
```

`popopx_credential_verify()` decodes, checks the Ed25519 signature and the
validity window. It does **not** decide whether the issuer is trusted — that
is application policy, usually a pinned authority key compared with
`popopx_ct_compare()`.

## Self-issued bootstrap

When `issuer == subject` and `PECS_CRED_FLAG_SELF_ISSUED` is set, the
credential asserts the device's own capabilities without any authority. It
is useful for pairing flows and bench tests; it does not make the device
trusted by anyone else.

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
