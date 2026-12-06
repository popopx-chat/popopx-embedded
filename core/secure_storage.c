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
    rc = signer->sign(signer->ctx, msg, len, sig);
    if (rc != POPOPX_OK)
        return rc;
    if (popopx_ed25519_verify(pub, msg, len, sig) != POPOPX_OK)
        return POPOPX_ERR_CREDENTIAL;
    return POPOPX_OK;
}
