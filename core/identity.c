/*
 * PECS v1.0 - self-sovereign Ed25519 identity.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

int popopx_identity_generate(popopx_identity *id)
{
    if (!id)
        return POPOPX_ERR_ARG;
    if (popopx_random(id->seed, sizeof(id->seed)) != POPOPX_OK)
        return POPOPX_ERR_CRYPTO;
    popopx_ed25519_public_key(id->pub, id->seed);
    return POPOPX_OK;
}

int popopx_identity_from_seed(popopx_identity *id, const uint8_t seed[32])
{
    if (!id || !seed)
        return POPOPX_ERR_ARG;
    memcpy(id->seed, seed, 32);
    popopx_ed25519_public_key(id->pub, id->seed);
    return POPOPX_OK;
}

int popopx_identity_public(const popopx_identity *id, uint8_t pk[32])
{
    if (!id || !pk)
        return POPOPX_ERR_ARG;
    memcpy(pk, id->pub, 32);
    return POPOPX_OK;
}

int popopx_identity_sign(const popopx_identity *id, const void *msg, size_t len,
                         uint8_t sig[64])
{
    if (!id || !sig || (len && !msg))
        return POPOPX_ERR_ARG;
    return popopx_ed25519_sign(sig, id->seed, msg, len);
}

int popopx_identity_verify(const uint8_t pk[32], const void *msg, size_t len,
                           const uint8_t sig[64])
{
    return popopx_ed25519_verify(pk, msg, len, sig);
}

int popopx_ed25519_to_x25519_pub(const uint8_t ed_pk[32], uint8_t x_pk[32])
{
    if (!ed_pk || !x_pk)
        return POPOPX_ERR_ARG;
    return px_ed_to_mont_pub(x_pk, ed_pk) == 0 ? POPOPX_OK : POPOPX_ERR_CRYPTO;
}

int popopx_identity_to_x25519(const popopx_identity *id,
                              uint8_t x_sk[32], uint8_t x_pk[32])
{
    uint8_t az[64];

    if (!id || !x_sk || !x_pk)
        return POPOPX_ERR_ARG;
    popopx_sha512(az, id->seed, 32);
    memcpy(x_sk, az, 32);
    x_sk[0] &= 248;
    x_sk[31] &= 127;
    x_sk[31] |= 64;
    popopx_wipe(az, sizeof(az));
    return popopx_ed25519_to_x25519_pub(id->pub, x_pk);
}

uint64_t popopx_node_id(const uint8_t ed_pk[32])
{
    uint8_t h[32];

    popopx_sha256(h, ed_pk, 32);
    return px_ld64le(h);
}

void popopx_identity_wipe(popopx_identity *id)
{
    if (id)
        popopx_wipe(id, sizeof(*id));
}
