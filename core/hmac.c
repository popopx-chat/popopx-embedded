/*
 * PECS v1.0 - HMAC-SHA256 (RFC 2104), HKDF helper (Noise construction) and
 * the common crypto utilities (constant-time compare, wipe, PAL entropy).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

void popopx_hmac_sha256(uint8_t out[32], const uint8_t *key, size_t key_len,
                        const void *data, size_t len)
{
    uint8_t k[64];
    uint8_t pad[64];
    uint8_t inner[32];
    px_sha256_ctx ctx;
    size_t i;

    memset(k, 0, sizeof(k));
    if (key_len > sizeof(k))
        popopx_sha256(k, key, key_len);
    else
        memcpy(k, key, key_len);

    for (i = 0; i < sizeof(k); i++)
        pad[i] = (uint8_t)(k[i] ^ 0x36);
    px_sha256_init(&ctx);
    px_sha256_update(&ctx, pad, sizeof(pad));
    px_sha256_update(&ctx, data, len);
    px_sha256_final(&ctx, inner);

    for (i = 0; i < sizeof(k); i++)
        pad[i] = (uint8_t)(k[i] ^ 0x5c);
    px_sha256_init(&ctx);
    px_sha256_update(&ctx, pad, sizeof(pad));
    px_sha256_update(&ctx, inner, sizeof(inner));
    px_sha256_final(&ctx, out);

    popopx_wipe(k, sizeof(k));
    popopx_wipe(pad, sizeof(pad));
    popopx_wipe(inner, sizeof(inner));
}

/* Noise HKDF: temp = HMAC(ck, ikm); out1 = HMAC(temp, 0x01);
 * out2 = HMAC(temp, out1 || 0x02). */
void px_hkdf2(uint8_t out1[32], uint8_t out2[32], const uint8_t ck[32],
              const void *ikm, size_t ikm_len)
{
    uint8_t temp[32];
    uint8_t buf[33];

    popopx_hmac_sha256(temp, ck, 32, ikm, ikm_len);
    buf[0] = 0x01;
    popopx_hmac_sha256(out1, temp, 32, buf, 1);
    memcpy(buf, out1, 32);
    buf[32] = 0x02;
    popopx_hmac_sha256(out2, temp, 32, buf, sizeof(buf));
    popopx_wipe(temp, sizeof(temp));
}

int popopx_ct_compare(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    size_t i;

    for (i = 0; i < len; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

int popopx_ct_is_zero(const uint8_t *a, size_t len)
{
    uint8_t acc = 0;
    size_t i;

    for (i = 0; i < len; i++)
        acc |= a[i];
    return acc == 0;
}

void popopx_wipe(void *p, size_t len)
{
    volatile uint8_t *v = (volatile uint8_t *)p;

    while (len--)
        *v++ = 0;
}

int popopx_random(uint8_t *buf, size_t len)
{
    const popopx_pal *pal = popopx_pal_get();

    if (!buf)
        return POPOPX_ERR_ARG;
    if (!pal || !pal->random)
        return POPOPX_ERR_CRYPTO;
    if (pal->random(pal->ctx, buf, len) != 0)
        return POPOPX_ERR_CRYPTO;
    /* Fail closed on a dead entropy source: an all-zero "success" is never a
     * usable key, nonce or ephemeral. */
    if (len && popopx_ct_is_zero(buf, len)) {
        popopx_wipe(buf, len);
        return POPOPX_ERR_CRYPTO;
    }
    return POPOPX_OK;
}
