/*
 * PECS v1.0 - Curve25519 arithmetic.
 *
 * Field elements are 16 limbs of radix 2^16 in int64 (portable, no 128-bit
 * types). Edwards point operations work in extended coordinates (X:Y:Z:T).
 * The shape follows the well-known TweetNaCl construction; all constants in
 * curve_tables.h were generated and cross-checked by scripts/gen_constants.py.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"
#include "curve_tables.h"

static const px_gf gf0 = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
static const px_gf gf1 = {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

static void set25519(px_gf r, const px_gf a)
{
    int i;

    for (i = 0; i < 16; i++)
        r[i] = a[i];
}

static void car25519(px_gf o)
{
    int i;
    int64_t c;

    for (i = 0; i < 16; i++) {
        o[i] += (int64_t)1 << 16;
        c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536;
    }
}

static void sel25519(px_gf p, px_gf q, int b)
{
    int64_t t, i, c = ~(int64_t)(b - 1);

    for (i = 0; i < 16; i++) {
        t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t *o, const px_gf n)
{
    int i, j, b;
    px_gf m, t;

    for (i = 0; i < 16; i++)
        t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static void unpack25519(px_gf o, const uint8_t *n)
{
    int i;

    for (i = 0; i < 16; i++)
        o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void gf_add(px_gf o, const px_gf a, const px_gf b)
{
    int i;

    for (i = 0; i < 16; i++)
        o[i] = a[i] + b[i];
}

static void gf_sub(px_gf o, const px_gf a, const px_gf b)
{
    int i;

    for (i = 0; i < 16; i++)
        o[i] = a[i] - b[i];
}

static void gf_mul(px_gf o, const px_gf a, const px_gf b)
{
    int64_t t[31];
    int i, j;

    for (i = 0; i < 31; i++)
        t[i] = 0;
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; i++)
        o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void gf_sq(px_gf o, const px_gf a)
{
    gf_mul(o, a, a);
}

static void inv25519(px_gf o, const px_gf i)
{
    px_gf c;
    int a;

    for (a = 0; a < 16; a++)
        c[a] = i[a];
    for (a = 253; a >= 0; a--) {
        gf_sq(c, c);
        if (a != 2 && a != 4)
            gf_mul(c, c, i);
    }
    for (a = 0; a < 16; a++)
        o[a] = c[a];
}

static int neq25519(const px_gf a, const px_gf b)
{
    uint8_t c[32], d[32];

    pack25519(c, a);
    pack25519(d, b);
    return !popopx_ct_compare(c, d, 32);
}

static int par25519(const px_gf a)
{
    uint8_t d[32];

    pack25519(d, a);
    return d[0] & 1;
}

static void pow2523(px_gf o, const px_gf i)
{
    px_gf c;
    int a;

    for (a = 0; a < 16; a++)
        c[a] = i[a];
    for (a = 250; a >= 0; a--) {
        gf_sq(c, c);
        if (a != 1)
            gf_mul(c, c, i);
    }
    for (a = 0; a < 16; a++)
        o[a] = c[a];
}

/* ---- Edwards group operations ----------------------------------------- */

void px_ed_add(px_gf p[4], px_gf q[4])
{
    px_gf a, b, c, d, t, e, f, g, h;

    gf_sub(a, p[1], p[0]);
    gf_sub(t, q[1], q[0]);
    gf_mul(a, a, t);
    gf_add(b, p[0], p[1]);
    gf_add(t, q[0], q[1]);
    gf_mul(b, b, t);
    gf_mul(c, p[3], q[3]);
    gf_mul(c, c, px_gf_d2);
    gf_mul(d, p[2], q[2]);
    gf_add(d, d, d);
    gf_sub(e, b, a);
    gf_sub(f, d, c);
    gf_add(g, d, c);
    gf_add(h, b, a);
    gf_mul(p[0], e, f);
    gf_mul(p[1], h, g);
    gf_mul(p[2], g, f);
    gf_mul(p[3], e, h);
}

static void cswap(px_gf p[4], px_gf q[4], int b)
{
    int i;

    for (i = 0; i < 4; i++)
        sel25519(p[i], q[i], b);
}

void px_ed_pack(uint8_t r[32], px_gf p[4])
{
    px_gf tx, ty, zi;

    inv25519(zi, p[2]);
    gf_mul(tx, p[0], zi);
    gf_mul(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= (uint8_t)(par25519(tx) << 7);
}

void px_ed_scalarmult(px_gf p[4], px_gf q[4], const uint8_t s[32])
{
    int i;

    set25519(p[0], gf0);
    set25519(p[1], gf1);
    set25519(p[2], gf1);
    set25519(p[3], gf0);
    for (i = 255; i >= 0; --i) {
        uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1);
        cswap(p, q, b);
        px_ed_add(q, p);
        px_ed_add(p, p);
        cswap(p, q, b);
    }
}

void px_ed_scalarbase(px_gf p[4], const uint8_t s[32])
{
    px_gf q[4];

    set25519(q[0], px_gf_bx);
    set25519(q[1], px_gf_by);
    set25519(q[2], gf1);
    gf_mul(q[3], px_gf_bx, px_gf_by);
    px_ed_scalarmult(p, q, s);
}

int px_ed_unpackneg(px_gf r[4], const uint8_t p[32])
{
    px_gf t, chk, num, den, den2, den4, den6;

    set25519(r[2], gf1);
    unpack25519(r[1], p);
    gf_sq(num, r[1]);
    gf_mul(den, num, px_gf_d);
    gf_sub(num, num, r[2]);
    gf_add(den, r[2], den);

    gf_sq(den2, den);
    gf_sq(den4, den2);
    gf_mul(den6, den4, den2);
    gf_mul(t, den6, num);
    gf_mul(t, t, den);

    pow2523(t, t);
    gf_mul(t, t, num);
    gf_mul(t, t, den);
    gf_mul(t, t, den);
    gf_mul(r[0], t, den);

    gf_sq(chk, r[0]);
    gf_mul(chk, chk, den);
    if (neq25519(chk, num))
        gf_mul(r[0], r[0], px_gf_sqrtm1);

    gf_sq(chk, r[0]);
    gf_mul(chk, chk, den);
    if (neq25519(chk, num))
        return -1;

    if (par25519(r[0]) == (p[31] >> 7))
        gf_sub(r[0], gf0, r[0]);

    gf_mul(r[3], r[0], r[1]);
    return 0;
}

/* ---- Ed25519 to Montgomery-u birational map ---------------------------- */

int px_ed_to_mont_pub(uint8_t out[32], const uint8_t ed_pk[32])
{
    px_gf y, one, num, den;
    uint8_t canon[32];
    int i;

    unpack25519(y, ed_pk);
    pack25519(canon, y);
    for (i = 0; i < 31; i++)
        if (canon[i] != ed_pk[i])
            return -1;
    if (canon[31] != (uint8_t)(ed_pk[31] & 0x7f))
        return -1;

    set25519(one, gf1);
    gf_sub(den, one, y);
    pack25519(canon, den);
    if (popopx_ct_is_zero(canon, 32))
        return -1; /* y == 1: identity, no Montgomery point */
    gf_add(num, one, y);
    inv25519(den, den);
    gf_mul(num, num, den);
    pack25519(out, num);
    return 0;
}

/* ---- X25519 Montgomery ladder ----------------------------------------- */

void px_x25519_scalarmult(uint8_t q[32], const uint8_t n[32],
                          const uint8_t p[32])
{
    uint8_t z[32];
    int64_t x[80];
    px_gf a, b, c, d, e, f;
    int i, r;

    for (i = 0; i < 31; ++i)
        z[i] = n[i];
    z[31] = (uint8_t)((n[31] & 127) | 64);
    z[0] &= 248;
    unpack25519(x, p);
    for (i = 0; i < 16; ++i) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;
    for (i = 254; i >= 0; --i) {
        r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_add(c, b, d);
        gf_sub(b, b, d);
        gf_sq(d, e);
        gf_sq(f, a);
        gf_mul(a, c, a);
        gf_mul(c, b, e);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_sq(b, a);
        gf_sub(c, d, f);
        gf_mul(a, c, px_gf_121665);
        gf_add(a, a, d);
        gf_mul(c, c, a);
        gf_mul(a, d, f);
        gf_mul(d, b, x);
        gf_sq(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }
    for (i = 0; i < 16; ++i) {
        x[i + 16] = a[i];
        x[i + 32] = c[i];
        x[i + 48] = b[i];
        x[i + 64] = d[i];
    }
    inv25519(x + 32, x + 32);
    gf_mul(x + 16, x + 16, x + 32);
    pack25519(q, x + 16);
    popopx_wipe(x, sizeof(x));
    popopx_wipe(z, sizeof(z));
}

int popopx_x25519(uint8_t out[32], const uint8_t scalar[32],
                  const uint8_t point[32])
{
    if (!out || !scalar || !point)
        return POPOPX_ERR_ARG;
    px_x25519_scalarmult(out, scalar, point);
    if (popopx_ct_is_zero(out, 32))
        return POPOPX_ERR_CRYPTO;
    return POPOPX_OK;
}
