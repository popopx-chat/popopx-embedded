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

int popopx_identity_provider_load(const popopx_identity_provider *provider,
                                  popopx_identity *identity,
                                  popopx_signer *signer)
{
    popopx_identity loaded;
    popopx_signer loaded_signer;
    uint8_t signer_pub[PECS_ED25519_PUB_LEN];
    int rc;

    if (!provider || !provider->load || !provider->signer || !identity ||
        !signer)
        return POPOPX_ERR_ARG;
    memset(&loaded, 0, sizeof(loaded));
    memset(&loaded_signer, 0, sizeof(loaded_signer));
    memset(signer_pub, 0, sizeof(signer_pub));
    rc = provider->load(provider->ctx, &loaded);
    if (rc != POPOPX_OK)
        goto out;
    rc = provider->signer(provider->ctx, &loaded_signer);
    if (rc != POPOPX_OK)
        goto out;
    if (!loaded_signer.pubkey || !loaded_signer.sign) {
        rc = POPOPX_ERR_ARG;
        goto out;
    }
    rc = loaded_signer.pubkey(loaded_signer.ctx, signer_pub);
    if (rc != POPOPX_OK)
        goto out;
    if (!popopx_ct_compare(signer_pub, loaded.pub, PECS_ED25519_PUB_LEN)) {
        rc = POPOPX_ERR_BINDING;
        goto out;
    }
    *identity = loaded;
    *signer = loaded_signer;
out:
    popopx_wipe(&loaded, sizeof(loaded));
    popopx_wipe(&loaded_signer, sizeof(loaded_signer));
    popopx_wipe(signer_pub, sizeof(signer_pub));
    return rc;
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
