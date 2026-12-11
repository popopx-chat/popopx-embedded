/*
 * PECS v1.1 - secure key storage and hardware-boundary signing.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

#include "popopx/secure_storage.h"

static int software_pubkey(void *ctx, uint8_t ed_pub[PECS_ED25519_PUB_LEN])
{
    const popopx_identity *id = (const popopx_identity *)ctx;

    if (!id)
        return POPOPX_ERR_ARG;
    memcpy(ed_pub, id->pub, PECS_ED25519_PUB_LEN);
    return POPOPX_OK;
}

static int software_sign(void *ctx, const void *msg, size_t len,
                         uint8_t sig[PECS_ED25519_SIG_LEN])
{
    const popopx_identity *id = (const popopx_identity *)ctx;

    if (!id)
        return POPOPX_ERR_ARG;
    return popopx_ed25519_sign(sig, id->seed, msg, len);
}

void popopx_signer_software(popopx_signer *signer,
                            const popopx_identity *identity)
{
    if (!signer)
        return;
    signer->pubkey = software_pubkey;
    signer->sign = software_sign;
    signer->ctx = (void *)identity;
}

static int software_dh(void *ctx, uint8_t out[32],
                       const uint8_t peer_x25519_pub[32])
{
    const popopx_identity *id = (const popopx_identity *)ctx;
    uint8_t az[64];
    uint8_t sk[32];
    int rc;

    if (!id || !peer_x25519_pub)
        return POPOPX_ERR_ARG;
    popopx_sha512(az, id->seed, 32);
    memcpy(sk, az, 32);
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    popopx_wipe(az, sizeof(az));
    rc = popopx_x25519(out, sk, peer_x25519_pub);
    popopx_wipe(sk, sizeof(sk));
    return rc == POPOPX_OK ? POPOPX_OK : POPOPX_ERR_CRYPTO;
}

void popopx_identity_provider_software(popopx_identity_provider *provider,
                                       const popopx_identity *identity)
{
    if (!provider)
        return;
    provider->abi_version = POPOPX_IDENTITY_PROVIDER_ABI;
    provider->public_key = software_pubkey;
    provider->sign = software_sign;
    provider->dh = software_dh;
    provider->ctx = (void *)identity;
}

int popopx_signer_sign_checked(const popopx_signer *signer, const void *msg,
                               size_t len, uint8_t sig[PECS_ED25519_SIG_LEN])
{
    uint8_t pub[PECS_ED25519_PUB_LEN];
    int rc;

    if (!signer || !signer->pubkey || !signer->sign || !sig)
        return POPOPX_ERR_ARG;
    rc = signer->pubkey(signer->ctx, pub);
    if (rc != POPOPX_OK)
        return rc;
    /* Strategy 2: never emit a signature attributed to an ineligible
     * identity (identity point, small-order or mixed-torsion key). */
    if (popopx_ed25519_public_key_eligible(pub, PECS_ED25519_PUB_LEN,
                                           NULL) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    rc = signer->sign(signer->ctx, msg, len, sig);
    if (rc != POPOPX_OK)
        return rc;
    if (popopx_ed25519_verify(pub, msg, len, sig) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    return POPOPX_OK;
}
