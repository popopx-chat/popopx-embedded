/*
 * PECS v1.0 - SHA-512 (FIPS 180-4).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"
#include "sha512_tables.h"

static void sha512_compress(uint64_t h[8], const uint8_t blk[128])
{
    uint64_t w[80];
    uint64_t a, b, c, d, e, f, g, hh;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = px_ld64be(blk + 8 * i);
    for (i = 16; i < 80; i++) {
        uint64_t s0 = px_rotr64(w[i - 15], 1) ^ px_rotr64(w[i - 15], 8) ^
                      (w[i - 15] >> 7);
        uint64_t s1 = px_rotr64(w[i - 2], 19) ^ px_rotr64(w[i - 2], 61) ^
                      (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; hh = h[7];

    for (i = 0; i < 80; i++) {
        uint64_t s1 = px_rotr64(e, 14) ^ px_rotr64(e, 18) ^ px_rotr64(e, 41);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = hh + s1 + ch + px_sha512_k[i] + w[i];
        uint64_t s0 = px_rotr64(a, 28) ^ px_rotr64(a, 34) ^ px_rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = s0 + maj;

        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    popopx_wipe(w, sizeof(w));
}

void px_sha512_init(px_sha512_ctx *ctx)
{
    memcpy(ctx->h, px_sha512_iv, sizeof(ctx->h));
    ctx->bytes = 0;
    ctx->fill = 0;
}

void px_sha512_update(px_sha512_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;

    while (len > 0) {
        size_t take = sizeof(ctx->block) - ctx->fill;
        if (take > len)
            take = len;
        memcpy(ctx->block + ctx->fill, p, take);
        ctx->fill += take;
        p += take;
        len -= take;
        if (ctx->fill == sizeof(ctx->block)) {
            sha512_compress(ctx->h, ctx->block);
            ctx->bytes += sizeof(ctx->block);
            ctx->fill = 0;
        }
    }
}

void px_sha512_final(px_sha512_ctx *ctx, uint8_t out[64])
{
    uint64_t bits = (ctx->bytes + ctx->fill) * 8;
    size_t i = ctx->fill;

    ctx->block[i++] = 0x80;
    if (i > 112) {
        memset(ctx->block + i, 0, sizeof(ctx->block) - i);
        sha512_compress(ctx->h, ctx->block);
        i = 0;
    }
    memset(ctx->block + i, 0, 112 - i);
    /* 128-bit length; messages above 2^64 bits are out of scope. */
    px_st64be(ctx->block + 112, 0);
    px_st64be(ctx->block + 120, bits);
    sha512_compress(ctx->h, ctx->block);

    for (i = 0; i < 8; i++)
        px_st64be(out + 8 * i, ctx->h[i]);
    popopx_wipe(ctx, sizeof(*ctx));
}

void popopx_sha512(uint8_t out[64], const void *data, size_t len)
{
    px_sha512_ctx ctx;

    px_sha512_init(&ctx);
    px_sha512_update(&ctx, data, len);
    px_sha512_final(&ctx, out);
}
