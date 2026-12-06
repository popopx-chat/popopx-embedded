# Secure storage and hardware-boundary signing

v1.1 splits key handling into two adapters: a **signer** that keeps the
private key behind a hardware boundary, and a **storage** interface for
the state that must survive reboot (pairing credential, revocation list,
CRL epoch).

## The popopx_signer vtable

```c
typedef struct popopx_signer {
    int (*pubkey)(void *ctx, uint8_t ed_pub[PECS_ED25519_PUB_LEN]);
    int (*sign)(void *ctx, const void *msg, size_t len,
                uint8_t sig[PECS_ED25519_SIG_LEN]);
    void *ctx;
} popopx_signer;
```

`pubkey()` returns the 32-byte Ed25519 public key the signer holds;
`sign()` returns a 64-byte Ed25519 signature over `msg`. Both return
`POPOPX_OK` on success. Every signing path in the SDK takes a
`const popopx_signer *`: credential issuance
(`popopx_credential_issue_signed()`, `popopx_credential_issue_delegated()`),
pairing (`popopx_pair_offer_create()`, `popopx_pair_respond()`), CRL
signing (`popopx_crl_sign()`) and the device-side `popopx_pair()`. The
v1.0 identity-based `popopx_credential_issue()` still exists for tools that
own the seed directly.

## The hardware-boundary rule

The seed never enters the host address space. A hardware signer (secure
element, TPM, MPU-isolated flash, or a protected partition on the MCU)
stores the private key and performs the signature internally; the SDK sees
only a public key and finished signatures. Nothing in the credential, CRL
or pairing code ever requests the private key — the vtable has no method
that could return it.

Two honest caveats:

- the **session identity** is still a `popopx_identity` copied into the
  `popopx` handle (`popopx_init()` copies `cfg->identity`), because the
  Noise static keys derive from its seed. Protect that memory with
  readout protection / MPU, or derive it from a seed delivered by the
  secure element at boot. `popopx_deinit()` wipes the handle.
- a signer used as the *device's own* key must expose the same public key
  as `cfg->identity`: pairing offers and the credential-subject checks in
  `popopx_connect()` compare against `identity.pub`, and `popopx_init()`
  now enforces the binding up front (see below).

The signer is the right boundary for the **authority** keys: the fleet
issuer, the pairing responder on the phone side, the CRL signer.

## Init-time signer binding

When `popopx_config.signer` is non-NULL, `popopx_init()` calls its
`pubkey()` callback and compares the result with `identity.pub` in constant
time. A mismatch fails initialization with `POPOPX_ERR_BINDING`: the signer
is not the key the device claims to be, so anything it signs cannot bind to
the device's identity. A signer whose `pubkey` or `sign` callback is NULL
is rejected with `POPOPX_ERR_ARG`, and an error returned by the callback
propagates unchanged. A mis-wired secure element therefore fails at boot
instead of producing credentials with the wrong subject.

## popopx_signer_software reference backend

```c
popopx_signer signer;
popopx_signer_software(&signer, &identity);   /* identity must outlive it */
```

`popopx_signer_software()` fills the vtable with `pubkey`/`sign` functions
over a `popopx_identity`. It is the backend used by the host tools and
tests. The `popopx` handle builds one internally when `popopx_config.signer`
is `NULL`, so a device that keeps its seed in RAM needs no extra code.

## popopx_signer_sign_checked

```c
int popopx_signer_sign_checked(const popopx_signer *signer, const void *msg,
                               size_t len, uint8_t sig[64]);
```

Sign, then immediately verify against the signer's **own** public key.
This rejects a broken or lying HSM adapter before a malformed credential
or CRL is emitted: a signature over the wrong bytes comes back as
`POPOPX_ERR_CREDENTIAL`, a hardware failure passes through as
`POPOPX_ERR_CRYPTO`. Every SDK signing path calls it, so an adapter that
silently signs the wrong message cannot produce a valid-looking artifact.

## Reserved identity-provider ABI

`secure_storage.h` also freezes an ABI for hardware that wants to own more
of the identity lifecycle (attestation quotes, on-die key derivation,
SE-backed identity rotation):

```c
#define POPOPX_IDENTITY_PROVIDER_ABI 1

typedef struct popopx_identity_provider {
    uint32_t abi_version;      /* must be POPOPX_IDENTITY_PROVIDER_ABI */
    int (*pubkey)(void *ctx, uint8_t ed_pub[PECS_ED25519_PUB_LEN]);
    int (*sign)(void *ctx, const void *msg, size_t len,
                uint8_t sig[PECS_ED25519_SIG_LEN]);
    void *ctx;
} popopx_identity_provider;
```

This is reserved: the core never calls these hooks in v1.2 and
`popopx_signer` remains the runtime interface. The layout is frozen so an
adapter can be built today without a future header break.

## Plugging in an HSM or secure element

The adapter is a struct with three fields. Sketch:

```c
typedef struct se_ctx {
    se_handle_t dev;          /* vendor handle, owns the private key */
} se_ctx;

static int se_pubkey(void *ctx, uint8_t ed_pub[32])
{
    se_ctx *se = (se_ctx *)ctx;

    /* read the public key from the element, or provision it once */
    return se_get_ed25519_pub(se->dev, ed_pub);
}

static int se_sign(void *ctx, const void *msg, size_t len, uint8_t sig[64])
{
    se_ctx *se = (se_ctx *)ctx;

    /* the seed stays inside the element; only the signature returns */
    return se_ed25519_sign(se->dev, msg, len, sig);
}

popopx_signer signer = { se_pubkey, se_sign, &se };
```

Then pass `&signer` as `popopx_config.signer` or as the issuer argument of
`popopx_credential_issue_signed()` / `popopx_crl_sign()` /
`popopx_pair_respond()`. The adapter owns its context and must outlive
every use of the signer. Keep the vendor calls blocking and on the same
thread that invokes the SDK; the core takes no locks around signing.

## Storage adapter

The storage interface persists the pairing credential and the CRL:

```c
typedef struct popopx_storage {
    int (*read)(void *ctx, const char *key, uint8_t *buf, size_t cap,
                size_t *len);       /* POPOPX_ERR_NOTFOUND if absent     */
    int (*write)(void *ctx, const char *key, const uint8_t *buf, size_t len);
    int (*erase)(void *ctx, const char *key);
    void *ctx;
} popopx_storage;
```

Keys are the short strings `pair`, `crl` and `crl_epoch`; values are at
most 193 bytes (credential) and 760 bytes (CRL). `read()` returns
`POPOPX_ERR_BUFFER` when `cap` is too small and `POPOPX_ERR_NOTFOUND` for
a missing key. Writes must be durable before returning: the CRL epoch
protocol assumes a written list and epoch survive power loss.

`popopx_memstore` is the reference RAM backend:

```c
popopx_memstore store;
popopx_storage storage;

popopx_memstore_init(&store, &storage);   /* 4 slots x 1024 bytes */
```

Four slots cover the three keys with one spare; contents vanish at reboot,
which is right for tests and benches. On real hardware wrap NVS, a
read-protected flash partition or an encrypted key-value store; keep
`write()` atomic enough that a torn write cannot pair a `crl` with the
wrong `crl_epoch`.

## What is shipped

Shipped: the `popopx_signer` interface, `popopx_signer_software()`,
`popopx_signer_sign_checked()`, the `popopx_storage` interface and the
`popopx_memstore` RAM backend.

Adapter-only: every hardware signer and every persistent storage backend.
No secure-element driver, NVS glue or flash wear-levelling code ships in
this tree; those adapters are yours to implement against the two structs
above.
