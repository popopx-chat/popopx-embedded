/*
 * PECS v1.0 - ChaCha20-Poly1305 AEAD (RFC 8439).
 *
 * ChaCha20 is the classic 20-round stream cipher; Poly1305 uses five 26-bit
 * limbs (poly1305-donna style) so no 128-bit integer type is required.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

#define CHACHA_ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

#define CHACHA_QR(a, b, c, d)         \
    do {                              \
        a += b; d ^= a; d = CHACHA_ROTL32(d, 16); \
        c += d; b ^= c; b = CHACHA_ROTL32(b, 12); \
        a += b; d ^= a; d = CHACHA_ROTL32(d, 8);  \
        c += d; b ^= c; b = CHACHA_ROTL32(b, 7);  \
    } while (0)

static void chacha20_block(const uint8_t key[32], uint32_t counter,
                           const uint8_t nonce[12], uint8_t out[64])
{
    uint32_t st[16];
    uint32_t w[16];
    int i;

    st[0] = 0x61707865u;
    st[1] = 0x3320646eu;
    st[2] = 0x79622d32u;
    st[3] = 0x6b206574u;
    for (i = 0; i < 8; i++)
        st[4 + i] = px_ld32le(key + 4 * i);
    st[12] = counter;
    for (i = 0; i < 3; i++)
        st[13 + i] = px_ld32le(nonce + 4 * i);

    memcpy(w, st, sizeof(w));
    for (i = 0; i < 10; i++) {
        CHACHA_QR(w[0], w[4], w[8], w[12]);
        CHACHA_QR(w[1], w[5], w[9], w[13]);
        CHACHA_QR(w[2], w[6], w[10], w[14]);
        CHACHA_QR(w[3], w[7], w[11], w[15]);
        CHACHA_QR(w[0], w[5], w[10], w[15]);
        CHACHA_QR(w[1], w[6], w[11], w[12]);
        CHACHA_QR(w[2], w[7], w[8], w[13]);
        CHACHA_QR(w[3], w[4], w[9], w[14]);
    }
    for (i = 0; i < 16; i++)
        px_st32le(out + 4 * i, w[i] + st[i]);
    popopx_wipe(st, sizeof(st));
    popopx_wipe(w, sizeof(w));
}

/* XOR data with the ChaCha20 keystream starting at block counter ctr. */
static void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                         uint32_t ctr, const uint8_t *in, uint8_t *out,
                         size_t len)
{
    uint8_t ks[64];
    size_t i = 0;

    while (i < len) {
        size_t take = len - i;
        size_t j;

        if (take > 64)
            take = 64;
        chacha20_block(key, ctr++, nonce, ks);
        for (j = 0; j < take; j++)
            out[i + j] = (uint8_t)(in[i + j] ^ ks[j]);
        i += take;
    }
    popopx_wipe(ks, sizeof(ks));
}

/* ---- Poly1305 (5x26-bit limbs) ---------------------------------------- */

typedef struct px_poly1305 {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    size_t leftover;
    uint8_t buffer[16];
    int final;
} px_poly1305;

static void poly1305_blocks(px_poly1305 *st, const uint8_t *m, size_t bytes)
{
    const uint32_t hibit = st->final ? 0u : (1u << 24);
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3],
             r4 = st->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3],
             h4 = st->h[4];

    while (bytes >= 16) {
        uint64_t d0, d1, d2, d3, d4;
        uint32_t c;

        h0 += px_ld32le(m + 0) & 0x3ffffff;
        h1 += (px_ld32le(m + 3) >> 2) & 0x3ffffff;
        h2 += (px_ld32le(m + 6) >> 4) & 0x3ffffff;
        h3 += (px_ld32le(m + 9) >> 6) & 0x3ffffff;
        h4 += (px_ld32le(m + 12) >> 8) | hibit;

        d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 +
             (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 +
             (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 +
             (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 +
             (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 +
             (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
        h1 += c;

        m += 16;
        bytes -= 16;
    }

    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly1305_init(px_poly1305 *st, const uint8_t key[32])
{
    memset(st, 0, sizeof(*st));
    st->r[0] = px_ld32le(key + 0) & 0x3ffffff;
    st->r[1] = (px_ld32le(key + 3) >> 2) & 0x3ffff03;
    st->r[2] = (px_ld32le(key + 6) >> 4) & 0x3ffc0ff;
    st->r[3] = (px_ld32le(key + 9) >> 6) & 0x3f03fff;
    st->r[4] = (px_ld32le(key + 12) >> 8) & 0x00fffff;
    st->pad[0] = px_ld32le(key + 16);
    st->pad[1] = px_ld32le(key + 20);
    st->pad[2] = px_ld32le(key + 24);
    st->pad[3] = px_ld32le(key + 28);
}

static void poly1305_update(px_poly1305 *st, const uint8_t *m, size_t bytes)
{
    if (st->leftover) {
        size_t want = 16 - st->leftover;
        if (want > bytes)
            want = bytes;
        memcpy(st->buffer + st->leftover, m, want);
        st->leftover += want;
        m += want;
        bytes -= want;
        if (st->leftover < 16)
            return;
        poly1305_blocks(st, st->buffer, 16);
        st->leftover = 0;
    }
    if (bytes >= 16) {
        size_t want = bytes & ~(size_t)15;
        poly1305_blocks(st, m, want);
        m += want;
        bytes -= want;
    }
    if (bytes) {
        memcpy(st->buffer, m, bytes);
        st->leftover = bytes;
    }
}

static void poly1305_finish(px_poly1305 *st, uint8_t mac[16])
{
    uint32_t h0, h1, h2, h3, h4, c;
    uint32_t g0, g1, g2, g3, g4, mask;
    uint64_t f;

    if (st->leftover) {
        size_t i = st->leftover;
        st->buffer[i] = 1;
        for (i = i + 1; i < 16; i++)
            st->buffer[i] = 0;
        st->final = 1;
        poly1305_blocks(st, st->buffer, 16);
    }

    h0 = st->h[0]; h1 = st->h[1]; h2 = st->h[2]; h3 = st->h[3]; h4 = st->h[4];

    c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;

    g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    g4 = h4 + c - (1u << 26);

    mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0 | (h1 << 26)) & 0xffffffffu;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;

    f = (uint64_t)h0 + st->pad[0]; h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;

    px_st32le(mac + 0, h0);
    px_st32le(mac + 4, h1);
    px_st32le(mac + 8, h2);
    px_st32le(mac + 12, h3);
}

/* ---- AEAD (RFC 8439 section 2.8) -------------------------------------- */

static void aead_mac(px_poly1305 *st, const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct, size_t ct_len)
{
    static const uint8_t zeros[16] = {0};
    uint8_t lens[16];

    if (aad_len) {
        poly1305_update(st, aad, aad_len);
        poly1305_update(st, zeros, (16 - (aad_len % 16)) % 16);
    }
    if (ct_len) {
        poly1305_update(st, ct, ct_len);
        poly1305_update(st, zeros, (16 - (ct_len % 16)) % 16);
    }
    px_st64le(lens, (uint64_t)aad_len);
    px_st64le(lens + 8, (uint64_t)ct_len);
    poly1305_update(st, lens, sizeof(lens));
}

int popopx_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *pt, size_t pt_len, uint8_t *ct,
                        uint8_t tag[16])
{
    uint8_t poly_key[64];
    px_poly1305 st;

    if (!key || !nonce || !ct || !tag || (pt_len && !pt) ||
        (aad_len && !aad))
        return POPOPX_ERR_ARG;

    chacha20_block(key, 0, nonce, poly_key);
    chacha20_xor(key, nonce, 1, pt, ct, pt_len);
    poly1305_init(&st, poly_key);
    aead_mac(&st, aad, aad_len, ct, pt_len);
    poly1305_finish(&st, tag);
    popopx_wipe(poly_key, sizeof(poly_key));
    popopx_wipe(&st, sizeof(st));
    return POPOPX_OK;
}

int popopx_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ct, size_t ct_len,
                        const uint8_t tag[16], uint8_t *pt)
{
    uint8_t poly_key[64];
    uint8_t expect[16];
    px_poly1305 st;
    int ok;

    if (!key || !nonce || !ct || !tag || (ct_len && !pt) ||
        (aad_len && !aad))
        return POPOPX_ERR_ARG;

    chacha20_block(key, 0, nonce, poly_key);
    poly1305_init(&st, poly_key);
    aead_mac(&st, aad, aad_len, ct, ct_len);
    poly1305_finish(&st, expect);
    ok = popopx_ct_compare(expect, tag, 16);
    popopx_wipe(poly_key, sizeof(poly_key));
    popopx_wipe(&st, sizeof(st));
    if (!ok) {
        popopx_wipe(expect, sizeof(expect));
        return POPOPX_ERR_AUTH;
    }
    chacha20_xor(key, nonce, 1, ct, pt, ct_len);
    popopx_wipe(expect, sizeof(expect));
    return POPOPX_OK;
}
