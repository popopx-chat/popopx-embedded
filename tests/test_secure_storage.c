/*
 * PECS v1.1 - secure signer boundary tests.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

static void make_identity(popopx_identity *id, uint8_t base)
{
    uint8_t seed[32];
    int i;

    for (i = 0; i < 32; i++)
        seed[i] = (uint8_t)(base + i);
    CHECK_INT(popopx_identity_from_seed(id, seed), 0);
}

/* Simulated secure element: the seed never leaves the ctx, and a "lying"
 * adapter signs a different message to prove sign_checked catches it. */
typedef struct hsm_ctx {
    popopx_identity id;
    int fail;
    int lie;
} hsm_ctx;

static int hsm_pub(void *ctx, uint8_t ed_pub[32])
{
    hsm_ctx *hsm = (hsm_ctx *)ctx;

    if (!hsm)
        return POPOPX_ERR_ARG;
    memcpy(ed_pub, hsm->id.pub, 32);
    return POPOPX_OK;
}

static int hsm_sign(void *ctx, const void *msg, size_t len, uint8_t sig[64])
{
    hsm_ctx *hsm = (hsm_ctx *)ctx;
    static const uint8_t wrong[] = "not-the-message";

    if (!hsm)
        return POPOPX_ERR_ARG;
    if (hsm->fail)
        return POPOPX_ERR_CRYPTO;
    if (hsm->lie)
        return popopx_ed25519_sign(sig, hsm->id.seed, wrong, sizeof(wrong));
    return popopx_ed25519_sign(sig, hsm->id.seed, msg, len);
}

int main(void)
{
    popopx_identity id;
    popopx_signer signer;
    hsm_ctx hsm;
    uint8_t pub[32];
    uint8_t sig[64];
    static const uint8_t msg[] = "firmware-update-manifest";

    test_pal_install();
    make_identity(&id, 0x10);

    popopx_signer_software(&signer, &id);
    CHECK(signer.pubkey != NULL && signer.sign != NULL);
    CHECK_INT(signer.pubkey(signer.ctx, pub), POPOPX_OK);
    CHECK(memcmp(pub, id.pub, 32) == 0);

    CHECK_INT(popopx_signer_sign_checked(&signer, msg, sizeof(msg), sig),
              POPOPX_OK);
    CHECK_INT(popopx_ed25519_verify(id.pub, msg, sizeof(msg), sig), POPOPX_OK);

    sig[0] ^= 0x01;
    CHECK_INT(popopx_ed25519_verify(id.pub, msg, sizeof(msg), sig),
              POPOPX_ERR_AUTH);

    CHECK_INT(popopx_signer_sign_checked(NULL, msg, sizeof(msg), sig),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_signer_sign_checked(&signer, msg, sizeof(msg), NULL),
              POPOPX_ERR_ARG);
    {
        popopx_signer empty = {0};

        CHECK_INT(popopx_signer_sign_checked(&empty, msg, sizeof(msg), sig),
                  POPOPX_ERR_ARG);
    }

    memset(&hsm, 0, sizeof(hsm));
    hsm.id = id;
    {
        popopx_signer hw = {hsm_pub, hsm_sign, &hsm};

        CHECK_INT(popopx_signer_sign_checked(&hw, msg, sizeof(msg), sig),
                  POPOPX_OK);
        CHECK_INT(popopx_ed25519_verify(id.pub, msg, sizeof(msg), sig),
                  POPOPX_OK);

        hsm.fail = 1;
        CHECK_INT(popopx_signer_sign_checked(&hw, msg, sizeof(msg), sig),
                  POPOPX_ERR_CRYPTO);

        hsm.fail = 0;
        hsm.lie = 1;
        CHECK_INT(popopx_signer_sign_checked(&hw, msg, sizeof(msg), sig),
                  POPOPX_ERR_CREDENTIAL);
    }

    return test_report("test_secure_storage");
}
