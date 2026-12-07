# Secure storage and hardware-boundary signing

v1.1 splits key handling into two adapters: a **signer** that keeps the
private key behind a hardware boundary, and a **storage** interface for
the state that must survive reboot (pairing credential, consumed pairing
challenges, revocation list). v1.2.1 adds an identity-provider ABI that
moves the Noise static key behind the same kind of boundary.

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

## Identity-provider ABI 2

`secure_storage.h` freezes an ABI for hardware that owns the whole identity
lifecycle (attestation quotes, on-die key derivation, SE-backed rotation) —
including the X25519 static-key Diffie-Hellman the Noise handshake needs:

```c
#define POPOPX_IDENTITY_PROVIDER_ABI 2

typedef struct popopx_identity_provider {
    uint32_t abi_version;      /* must be POPOPX_IDENTITY_PROVIDER_ABI      */
    int (*public_key)(void *ctx, uint8_t ed_pub[PECS_ED25519_PUB_LEN]);
    int (*sign)(void *ctx, const void *msg, size_t len,
                uint8_t sig[PECS_ED25519_SIG_LEN]);
    /* X25519(static_scalar, peer_u), output must not be all-zero.
     * dh(ctx, out, {9}) must return the Montgomery public key matching the
     * static scalar, i.e. the same value the handshake transmits. */
    int (*dh)(void *ctx, uint8_t out[32],
              const uint8_t peer_x25519_pub[32]);
    void *ctx;
} popopx_identity_provider;
```

The `dh` oracle is what makes the boundary complete: the session runs the
whole Noise handshake while the static scalar never leaves the element.
The callback is invoked with the peer's X25519 public key for the
`es`/`se` steps, and with the base point `{9}` at session init to learn
the Montgomery public key that matches the static scalar. An all-zero
output is rejected as `POPOPX_ERR_CRYPTO`.

ABI 1 (v1.2.0) was header-only and never called by the core, so v1.2.1
**replaces** the layout instead of extending it. An adapter built for
ABI 1 is not silently misread: `popopx_session_init_provider()` and
`popopx_init()` require `abi_version == 2` and return `POPOPX_ERR_ARG`
otherwise. Porting an ABI 1 adapter means renaming `pubkey` to
`public_key` and adding the `dh` hook.

## Provider-backed Noise sessions

`popopx_session_init_provider(s, role, provider, eph_priv)` runs the
handshake against an ABI 2 provider. The transcript is identical to
`popopx_session_init_ex()` — the transcript-constant tests pin both paths
to the same bytes:

- `public_key()` supplies the static Ed25519 key at init; the identity
  proof is signed through `provider->sign()` and immediately re-verified
  against that key, so a provider that signs with a different key returns
  `POPOPX_ERR_CREDENTIAL` instead of emitting an unverifiable proof.
- The static DH steps (`es`/`se`) call `provider->dh()`; a callback error
  or an all-zero shared secret latches the session `FAILED` with
  `POPOPX_ERR_CRYPTO`.
- The seed and static scalar are never copied into the session: the
  provider-mode state holds no private key material beyond the ephemeral
  scalar the caller supplies.

Set `popopx_config.identity_provider` and `popopx_init()` validates it the
way it validates `cfg.signer`: a wrong `abi_version`, a NULL hook or a
`public_key()` error fails initialization, and the public key must equal
`identity.pub` in constant time or initialization fails with
`POPOPX_ERR_BINDING` — a provider cannot stand in for an identity the
device does not claim. Activated slots then run
`popopx_session_init_provider()` instead of the seed path.
`popopx_identity_provider_software()` fills ABI 2 over a
`popopx_identity` for hosts and tests; the identity must outlive the
provider.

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

Keys are the short strings `pair` (credential), `pair_used` (the
consumed-challenge ring), `crl_a`/`crl_b` (payload slots) and `crl_commit`
(marker); devices upgraded from v1.1 also surface the legacy `crl` and
`crl_epoch` keys until the one-time migration clears them. Values are at
most 193 bytes (credential), a few hundred bytes (ring records) and 776
bytes (a slot record holding a 760-byte CRL). `read()` returns
`POPOPX_ERR_BUFFER` when `cap` is too small and `POPOPX_ERR_NOTFOUND` for
a missing key; `erase()` distinguishes `POPOPX_OK` (key now absent) from
`POPOPX_ERR_NOTFOUND` (already absent). Writes and erases must be durable
before returning: the two-slot CRL transaction assumes every step it
observed as complete survives power loss.

`popopx_memstore` is the reference RAM backend:

```c
popopx_memstore store;
popopx_storage storage;

popopx_memstore_init(&store, &storage);   /* 8 slots x 1024 bytes */
```

Eight slots cover the five in-use keys (plus the two legacy keys while a
migration is pending) with room to spare; contents vanish at reboot, which
is right for tests and benches. On real hardware wrap NVS, a
read-protected flash partition or an encrypted key-value store. Per-key
torn writes are caught by the record magic/CRC the loaders check, and
interruptions between keys are the recovery cases documented in
[Revocation](revocation.md), so the adapter does not need cross-key
atomicity — only that a returned success is durable.

## Hardware security integration matrix

The hardware boundary is delivered in layers; each row states what this
tree actually provides:

| Layer | Artifact | Status in this tree |
|-------|----------|---------------------|
| Interface definition | `popopx_signer`, `popopx_identity_provider` (ABI 2) and `popopx_storage` in `include/popopx/secure_storage.h` | Frozen ABI; validated by the host suite and the transcript-constant tests |
| Software reference implementation | `popopx_signer_software()`, `popopx_identity_provider_software()`, `popopx_memstore` | Shipped and exercised by host tests; seeds live in RAM, so these are for hosts, tests and benches |
| External secure-element adapter contract | Vendor driver implementing the vtables, NVS/flash glue honouring the durability rules above, `popopx_signer_sign_checked()` self-verification, init-time `POPOPX_ERR_BINDING` pinning | Contract documented here; the adapter is integrator code — no driver, NVS glue or wear-levelling ships |
| On-device validation status | CI targets: ESP32-S3, STM32F407/H563, nRF52840, RP2040 | Software paths only: no secure element or hardware key store is validated in this repository. A hardware integration must be validated by the integrator; the frozen transcript constants are the cross-check |

Offline caveat: a secure element can seal keys and enforce the local
policy, but no element can learn about a remote revocation without a
delivered CRL — distribution stays application work (see
[Security](security.md)).

## What is shipped

Shipped: the `popopx_signer` interface, `popopx_signer_software()`,
`popopx_signer_sign_checked()`, the ABI 2 `popopx_identity_provider`
interface with its `popopx_identity_provider_software()` reference
backend, provider-backed sessions (`popopx_session_init_provider()`), the
`popopx_storage` interface and the `popopx_memstore` RAM backend.

Adapter-only: every hardware signer, every identity provider and every
persistent storage backend. No secure-element driver, NVS glue or flash
wear-levelling code ships in this tree; those adapters are yours to
implement against the structs above.
