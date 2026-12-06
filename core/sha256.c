/*
 * PECS v1.0 - SHA-256 (FIPS 180-4).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"
#include "sha256_tables.h"

static void sha256_compress(uint32_t h[8], const uint8_t blk[64])
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, hh;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = px_ld32be(blk + 4 * i);
    for (i = 16; i < 64; i++) {
        uint32_t s0 = px_rotr32(w[i - 15], 7) ^ px_rotr32(w[i - 15], 18) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = px_rotr32(w[i - 2], 17) ^ px_rotr32(w[i - 2], 19) ^
                      (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    a = h[0]; b = h[1]; c = h[2]; d = h[3];
    e = h[4]; f = h[5]; g = h[6]; hh = h[7];

    for (i = 0; i < 64; i++) {
        uint32_t s1 = px_rotr32(e, 6) ^ px_rotr32(e, 11) ^ px_rotr32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = hh + s1 + ch + px_sha256_k[i] + w[i];
        uint32_t s0 = px_rotr32(a, 2) ^ px_rotr32(a, 13) ^ px_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    popopx_wipe(w, sizeof(w));
}

void px_sha256_init(px_sha256_ctx *ctx)
{
    memcpy(ctx->h, px_sha256_iv, sizeof(ctx->h));
    ctx->bytes = 0;
    ctx->fill = 0;
}

void px_sha256_update(px_sha256_ctx *ctx, const void *data, size_t len)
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
            sha256_compress(ctx->h, ctx->block);
            ctx->bytes += sizeof(ctx->block);
            ctx->fill = 0;
        }
    }
}

void px_sha256_final(px_sha256_ctx *ctx, uint8_t out[32])
{
    uint64_t bits = (ctx->bytes + ctx->fill) * 8;
    size_t i = ctx->fill;

    ctx->block[i++] = 0x80;
    if (i > 56) {
        memset(ctx->block + i, 0, sizeof(ctx->block) - i);
        sha256_compress(ctx->h, ctx->block);
        i = 0;
    }
    memset(ctx->block + i, 0, 56 - i);
    px_st64be(ctx->block + 56, bits);
    sha256_compress(ctx->h, ctx->block);

    for (i = 0; i < 8; i++)
        px_st32be(out + 4 * i, ctx->h[i]);
    popopx_wipe(ctx, sizeof(*ctx));
}

void popopx_sha256(uint8_t out[32], const void *data, size_t len)
{
    px_sha256_ctx ctx;

    px_sha256_init(&ctx);
    px_sha256_update(&ctx, data, len);
    px_sha256_final(&ctx, out);
}
