/*
 * PECS v1.0 - Ed25519 signatures (RFC 8032).
 *
 * Sign/verify over 32-byte seed keys, TweetNaCl-style group arithmetic.
 * Verification additionally rejects non-canonical S (S >= L) and the
 * all-zero signature.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"
#include "curve_tables.h"

/* x mod L where x is a 64-limb radix-256 product; writes 32-byte r. */
static void modL(uint8_t *r, int64_t x[64])
{
    int64_t carry;
    int i, j;

    for (i = 63; i >= 32; --i) {
        carry = 0;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * (int64_t)px_ed_L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * (int64_t)px_ed_L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; ++j)
        x[j] -= carry * (int64_t)px_ed_L[j];
    for (i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void reduce(uint8_t r[64])
{
    int64_t x[64];
    int i;

    for (i = 0; i < 64; ++i)
        x[i] = (int64_t)r[i];
    for (i = 0; i < 64; ++i)
        r[i] = 0;
    modL(r, x);
    popopx_wipe(x, sizeof(x));
}

/* S must be canonical (S < L); reject malleable signatures. */
static int scalar_is_canonical(const uint8_t s[32])
{
    int i;

    for (i = 31; i >= 0; --i) {
        if (s[i] < px_ed_L[i])
            return 1;
        if (s[i] > px_ed_L[i])
            return 0;
    }
    return 0; /* s == L */
}

void popopx_ed25519_public_key(uint8_t pk[32], const uint8_t seed[32])
{
    uint8_t az[64];
    px_gf p[4];

    popopx_sha512(az, seed, 32);
    az[0] &= 248;
    az[31] &= 127;
    az[31] |= 64;
    px_ed_scalarbase(p, az);
    px_ed_pack(pk, p);
    popopx_wipe(az, sizeof(az));
}

int popopx_ed25519_sign(uint8_t sig[64], const uint8_t seed[32],
                        const uint8_t *msg, size_t len)
{
    uint8_t az[64], r[64], h[64], pub[32];
    int64_t x[64];
    px_gf p[4];
    px_sha512_ctx ctx;
    int i, j;

    if (!sig || !seed || (len && !msg))
        return POPOPX_ERR_ARG;

    popopx_sha512(az, seed, 32);
    az[0] &= 248;
    az[31] &= 127;
    az[31] |= 64;

    px_ed_scalarbase(p, az);
    px_ed_pack(pub, p);

    /* r = SHA-512(prefix || msg) mod L; R = r*B */
    px_sha512_init(&ctx);
    px_sha512_update(&ctx, az + 32, 32);
    px_sha512_update(&ctx, msg, len);
    px_sha512_final(&ctx, r);
    reduce(r);
    px_ed_scalarbase(p, r);
    px_ed_pack(sig, p);

    /* h = SHA-512(R || A || msg) mod L; S = (r + h*a) mod L */
    px_sha512_init(&ctx);
    px_sha512_update(&ctx, sig, 32);
    px_sha512_update(&ctx, pub, 32);
    px_sha512_update(&ctx, msg, len);
    px_sha512_final(&ctx, h);
    reduce(h);

    for (i = 0; i < 64; i++)
        x[i] = 0;
    for (i = 0; i < 32; i++)
        x[i] = (int64_t)r[i];
    for (i = 0; i < 32; i++)
        for (j = 0; j < 32; j++)
            x[i + j] += (int64_t)h[i] * (int64_t)az[j];
    modL(sig + 32, x);

    popopx_wipe(az, sizeof(az));
    popopx_wipe(r, sizeof(r));
    popopx_wipe(h, sizeof(h));
    popopx_wipe(x, sizeof(x));
    return POPOPX_OK;
}

int popopx_ed25519_verify(const uint8_t pk[32], const uint8_t *msg, size_t len,
                          const uint8_t sig[64])
{
    uint8_t t[32], h[64];
    px_gf p[4], q[4];
    px_sha512_ctx ctx;

    if (!pk || !sig || (len && !msg))
        return POPOPX_ERR_ARG;
    if (popopx_ct_is_zero(sig, 64))
        return POPOPX_ERR_AUTH;
    if (!scalar_is_canonical(sig + 32))
        return POPOPX_ERR_AUTH;

    /* q = -A; reject non-canonical encodings that do not decode. */
    if (px_ed_unpackneg(q, pk))
        return POPOPX_ERR_AUTH;

    px_sha512_init(&ctx);
    px_sha512_update(&ctx, sig, 32);
    px_sha512_update(&ctx, pk, 32);
    px_sha512_update(&ctx, msg, len);
    px_sha512_final(&ctx, h);
    reduce(h);

    /* t = encode(h*(-A) + S*B); valid iff t == R */
    px_ed_scalarmult(p, q, h);
    px_ed_scalarbase(q, sig + 32);
    px_ed_add(p, q);
    px_ed_pack(t, p);

    return popopx_ct_compare(t, sig, 32) ? POPOPX_OK : POPOPX_ERR_AUTH;
}

/* ---- Strategy 2 identity eligibility -----------------------------------
 * The checks below classify the raw 32-byte encoding; they never touch the
 * signature. See pecs_crypto.h for the contract. */

/* y (low 255 bits) must be < p = 2^255 - 19. p is 0x7fff..ffed, so an
 * encoding is non-canonical iff bytes 1..30 are all 0xff and byte 0 >= 0xed
 * (with the sign bit ignored). */
static int pk_y_is_canonical(const uint8_t pk[32])
{
    int i;

    if ((pk[31] & 0x7f) != 0x7f)
        return 1;
    for (i = 1; i < 31; ++i)
        if (pk[i] != 0xff)
            return 1;
    return pk[0] < 0xed;
}

/* Canonical encodings of the identity point: y == 1 (x == 0). Both sign-bit
 * values decode to the identity point in TweetNaCl-style unpacking, so both
 * are rejected. Any other encoding of y == 1 mod p is non-canonical and is
 * rejected earlier. */
static int pk_encodes_identity(const uint8_t pk[32])
{
    int i;

    if (pk[0] != 1 || (pk[31] & 0x7f) != 0)
        return 0;
    for (i = 1; i < 31; ++i)
        if (pk[i])
            return 0;
    return 1;
}

/* pack() emits the identity point as 0x01 followed by zeros. */
static int packed_is_identity(const uint8_t p[32])
{
    int i;

    if (p[0] != 1)
        return 0;
    for (i = 1; i < 32; ++i)
        if (p[i])
            return 0;
    return 1;
}

int popopx_ed25519_public_key_eligible(const uint8_t *public_key,
                                       size_t public_key_len,
                                       popopx_ed25519_key_reason_t *reason)
{
    px_gf q[4], q8[4], p[4];
    uint8_t t[32];
    popopx_ed25519_key_reason_t why;

    if (!public_key) {
        if (reason)
            *reason = POPOPX_ED25519_KEY_INVALID_ARGUMENT;
        return POPOPX_ERR_ARG;
    }
    if (public_key_len != PECS_ED25519_PUB_LEN) {
        if (reason)
            *reason = POPOPX_ED25519_KEY_INVALID_LENGTH;
        return POPOPX_ERR_ARG;
    }
    why = POPOPX_ED25519_KEY_INTERNAL;
    if (!pk_y_is_canonical(public_key)) {
        why = POPOPX_ED25519_KEY_NON_CANONICAL;
        goto reject;
    }
    if (pk_encodes_identity(public_key)) {
        why = POPOPX_ED25519_KEY_IDENTITY;
        goto reject;
    }
    /* q = -A (TweetNaCl unpacking negates); reject off-curve encodings. */
    if (px_ed_unpackneg(q, public_key)) {
        why = POPOPX_ED25519_KEY_INVALID_POINT;
        goto reject;
    }
    /* [8](-A) == identity iff the key is pure small-order; three doublings
     * are enough, no scalar ladder needed. */
    memcpy(q8, q, sizeof(q8));
    px_ed_add(q8, q8);
    px_ed_add(q8, q8);
    px_ed_add(q8, q8);
    px_ed_pack(t, q8);
    if (packed_is_identity(t)) {
        why = POPOPX_ED25519_KEY_SMALL_ORDER;
        goto reject;
    }
    /* [L]P == identity iff P lies in the prime-order subgroup. The [8]
     * prefilter above cannot prove this: mixed-torsion keys pass it. */
    px_ed_scalarmult(p, q, px_ed_L);
    px_ed_pack(t, p);
    if (!packed_is_identity(t)) {
        why = POPOPX_ED25519_KEY_NOT_PRIME_ORDER;
        goto reject;
    }
    if (reason)
        *reason = POPOPX_ED25519_KEY_OK;
    return POPOPX_OK;

reject:
    if (reason)
        *reason = why;
    return POPOPX_ERR_AUTH;
}
