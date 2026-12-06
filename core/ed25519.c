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
