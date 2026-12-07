# Ed25519 Identity Eligibility Implementation — Strategy 2 (v1.2.1 addendum)

Date: 2026-12-07/08. Repository: `popopx-embedded`. Round: Android I-B1
(shared C core is the sole authority; Android and iOS are clients).

Policy: `POPOPX_DEVICE_PUBLIC_KEY_POLICY = STRATEGY_2`. Rule: a key may be
used as a POPOPX device identity only if it is 32 bytes, canonically encoded,
decodes to a curve point, is not the identity point, satisfies `[8]P != identity`
(small-order prefilter) **and** `[L]P == identity` (strict prime-order subgroup
membership). Signature verification success never implies eligibility. This
is a validation-rule change, **not** a wire-format change.

## 1. Public API

`include/popopx/pecs_crypto.h` (+30 lines):

```c
typedef enum {
    POPOPX_ED25519_KEY_OK = 0,
    POPOPX_ED25519_KEY_INVALID_ARGUMENT = 1,
    POPOPX_ED25519_KEY_INVALID_LENGTH = 2,
    POPOPX_ED25519_KEY_NON_CANONICAL_ENCODING = 3,
    POPOPX_ED25519_KEY_INVALID_POINT = 4,
    POPOPX_ED25519_KEY_IDENTITY_POINT = 5,
    POPOPX_ED25519_KEY_SMALL_ORDER_POINT = 6,
    POPOPX_ED25519_KEY_NOT_IN_PRIME_ORDER_SUBGROUP = 7,
    POPOPX_ED25519_KEY_INTERNAL_CRYPTO_ERROR = 8,
} popopx_ed25519_key_reason_t;

popopx_err_t popopx_ed25519_public_key_eligible(
    const uint8_t *public_key, size_t public_key_len,
    popopx_ed25519_key_reason_t *reason);
```

Semantics: `POPOPX_OK` eligible; `POPOPX_ERR_ARG` for NULL pointer or wrong
length (`INVALID_ARGUMENT`/`INVALID_LENGTH` in `reason`); `POPOPX_ERR_AUTH`
for every refusal with the failing check named. `reason` may be NULL. Every
path sets `reason` when it is non-NULL; refusals never downgrade to success;
primitive-level failures are `INTERNAL_CRYPTO_ERROR` (not reachable on
curated input; still a refusal at call sites).

## 2. Implementation

`core/ed25519.c` (+109 lines). Reuses the existing audited primitives — no
second Ed25519 implementation, no new curve arithmetic:

- `pk_y_is_canonical` — y < p (canonical encoding);
- `pk_encodes_identity` — y == 1 with the even-x sign bit as encoded;
- `px_ed_unpackneg` — decompression; failure ⇒ `INVALID_POINT` (covers
  off-curve y values);
- `px_ed_add` ×3 — `[8]P`; identity result ⇒ `SMALL_ORDER_POINT`;
- `px_ed_scalarmult(p, q, px_ed_L)` — `[L]P`; non-identity ⇒
  `NOT_IN_PRIME_ORDER_SUBGROUP`.

Gate order: pointer → length → canonical → identity → decompress → `[8]P` →
`[L]P` → OK. `[8]P` is a prefilter only; membership requires `[L]P`.
No dynamic allocation, no input mutation, stack-only temporaries. The scalar
ladder does not branch on input bits (public input; constant-time claims are
about key material, and this input is public — stated, not implied).

## 3. Entry-point coverage (12 sites / 8 files)

| Category | Site |
|---|---|
| Credential issuer + subject | `credential.c:200,203` |
| D2D origin advert (v2) | `d2d.c:343` |
| OTA publisher | `ota.c:195` |
| Pairing offer decode | `pairing.c:345` |
| Pairing accept peer | `pairing.c:519` |
| Local identity at `popopx_init()` | `popopx.c:514` |
| Peer at `popopx_connect()` | `popopx.c:621` |
| CRL trust anchor | `revocation.c:146` |
| Secure-storage signer | `secure_storage.c:86` |
| Session bind (peer proof / local self-check) | `session.c:169,197` |

The gate runs before signature verification at every site. Signature
functions themselves are SIGNATURE_ONLY and unchanged (`popopx_ed25519_verify`
still accepts mathematically valid signatures over any key — eligibility is a
separate decision made by callers before verifying).

Wire-level observation: offer/credential/CRL public APIs collapse identity and
signature refusals into one status (`POPOPX_ERR_CREDENTIAL`), by design. The
ordering distinction is therefore exercised where the reason is observable:
the predicate tests and the Android production path.

## 4. Test vector corpus

`tests/interop/ed25519-identity-eligibility/`:

- `gen_vectors.py` (105 lines) — deterministic generator (RFC 8032 keys,
  crafted non-canonical encodings, identity point, pure small-order points,
  mixed-torsion points carrying valid ground signatures, argument errors).
- `vectors.tsv` (23 lines; 22 data rows): 6 eligible, 16 rejected across 6
  reasons. Columns separate `sig_result` from `eligible` so a verifier success
  can never be read as eligibility.
- sha256 `09b1ca03a04cc34fa8f71900502a31086c090c9a16aa44cc94a58aeecd4b1418`,
  byte-identical to the copy embedded in the Android repo (verified with
  `shasum -a 256` on both hosts).

## 5. Tests

`tests/test_identity_eligibility.c` (238 lines) — **263 checks, 0 failures**
in Release, Debug and ASan+UBSan builds. Coverage: all 22 vectors; every
reason code reachable; NULL pointer / zero length / 31-byte length / NULL
reason; RFC 8032 control keys eligible; mixed-torsion valid-signature rows
refused as `NOT_IN_PRIME_ORDER_SUBGROUP` while `popopx_ed25519_verify`
succeeds on the same bytes; identity and pure small-order points refused by
their own reasons.

Fixtures note: `examples/pair/pair.c` (+2) previously embedded a fixture key
that fails Strategy 2; replaced with an eligible deterministic key so the
example still demonstrates pairing. No wire bytes changed.

## 6. Build & CI evidence

- CTest: **21/21** entries pass in three configurations — Release (2.03 s),
  Debug (14.12 s), ASan+UBSan (71.98 s); `test_identity_eligibility` is entry
  #19 and passes in all three. Sanitizer logs contain zero runtime-error /
  ASan / LSan lines.
- `CMakeLists.txt` (+3): registers `test_identity_eligibility` and defines
  `PECS_IDENTITY_VECTORS` to the TSV path.
- No compiler warnings added by this round in the touched files.
- MCU cross-builds: **NOT_RUN** — `idf.py`, `arm-none-eabi-gcc` and `west`
  are not installed on this host (only host `cmake`); no MCU resource or
  timing measurements exist. Host timing is not MCU timing.

## 7. Documentation

- `docs/{en,zh-Hans}/identity.md`: new "Identity eligibility (Strategy 2)"
  section (predicate, API sample, gated entry points, signature-≠-eligibility
  warning).
- `docs/{en,zh-Hans}/changelog.md`: 1.2.1 `Identity eligibility` subsection.
- `docs/{en,zh-Hans}/security.md`: authenticity bullet now names the
  Strategy 2 eligibility rule before any signature is verified.

## 8. Limitations (measured, not hidden)

1. C public APIs collapse refusal codes on the wire-facing surface; ordering
   is observable only via the reason parameter / client mapping (by design).
2. MCU compile proof and hardware measurements NOT_RUN (toolchain absent).
3. Performance was not micro-benchmarked on target; cost is dominated by one
   `[L]P` scalar multiplication per candidate key. No caching is performed —
   a verdict cache keyed by attacker-supplied keys is a memory-growth attack
   surface and no measurement justifies it.

## 9. Commit scope (this round only)

Committed: `CMakeLists.txt`, `core/{credential,d2d,ed25519,ota,pairing,
popopx,revocation,secure_storage,session}.c`,
`include/popopx/pecs_crypto.h`, `examples/pair/pair.c`,
`docs/{en,zh-Hans}/{identity,changelog,security}.md`,
`tests/test_identity_eligibility.c`,
`tests/interop/ed25519-identity-eligibility/{gen_vectors.py,vectors.tsv}`,
this report.

Excluded (pre-existing dirty, hash-identical to round start):
`docs/{en,zh-Hans}/offer-contract-v0.3.md`, `tests/interop/offer/**`,
`docs/reports/{EMBEDDED_OFFER_CONTRACT_AUDIT,
MOBILE_PROFILE_V03_CROSS_PLATFORM_RECONCILIATION}.md`,
`docs/DOCS-MAP.md`, `docs/{en,zh-Hans}/{hardware-bringup,interop-evidence,
mobile-profile}.md`.
