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

typedef struct id_provider_ctx {
    popopx_identity id;
    popopx_identity other;
    int use_other;
    int fail_load;
    int no_sign_cb;
} id_provider_ctx;

static int provider_load(void *ctx, popopx_identity *identity)
{
    id_provider_ctx *p = (id_provider_ctx *)ctx;

    if (!p || !identity)
        return POPOPX_ERR_ARG;
    if (p->fail_load)
        return POPOPX_ERR_IO;
    *identity = p->id;
    return POPOPX_OK;
}

static int provider_signer(void *ctx, popopx_signer *signer)
{
    id_provider_ctx *p = (id_provider_ctx *)ctx;

    if (!p || !signer)
        return POPOPX_ERR_ARG;
    if (p->no_sign_cb) {
        memset(signer, 0, sizeof(*signer));
        return POPOPX_OK;
    }
    popopx_signer_software(signer, p->use_other ? &p->other : &p->id);
    return POPOPX_OK;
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

    {
        id_provider_ctx pc;
        popopx_identity got_id;
        popopx_signer got_signer;
        popopx_identity_provider provider;
        static const uint8_t prov_msg[] = "provider-bound";

        memset(&pc, 0, sizeof(pc));
        pc.id = id;
        make_identity(&pc.other, 0x50);
        provider.load = provider_load;
        provider.signer = provider_signer;
        provider.ctx = &pc;

        CHECK_INT(popopx_identity_provider_load(&provider, &got_id,
                                                &got_signer),
                  POPOPX_OK);
        CHECK(memcmp(got_id.pub, id.pub, 32) == 0);
        CHECK_INT(popopx_signer_sign_checked(&got_signer, prov_msg,
                                             sizeof(prov_msg), sig),
                  POPOPX_OK);
        CHECK_INT(popopx_ed25519_verify(id.pub, prov_msg, sizeof(prov_msg),
                                        sig),
                  POPOPX_OK);

        /* A signer that does not belong to the loaded identity must not
         * be handed out: the binding check happens before the copy. */
        pc.use_other = 1;
        memset(&got_signer, 0, sizeof(got_signer));
        CHECK_INT(popopx_identity_provider_load(&provider, &got_id,
                                                &got_signer),
                  POPOPX_ERR_BINDING);
        CHECK(got_signer.pubkey == NULL && got_signer.sign == NULL);

        pc.use_other = 0;
        pc.no_sign_cb = 1;
        CHECK_INT(popopx_identity_provider_load(&provider, &got_id,
                                                &got_signer),
                  POPOPX_ERR_ARG);

        pc.no_sign_cb = 0;
        pc.fail_load = 1;
        CHECK_INT(popopx_identity_provider_load(&provider, &got_id,
                                                &got_signer),
                  POPOPX_ERR_IO);

        pc.fail_load = 0;
        provider.load = NULL;
        CHECK_INT(popopx_identity_provider_load(&provider, &got_id,
                                                &got_signer),
                  POPOPX_ERR_ARG);
        provider.load = provider_load;
        CHECK_INT(popopx_identity_provider_load(&provider, NULL, &got_signer),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_identity_provider_load(&provider, &got_id, NULL),
                  POPOPX_ERR_ARG);
        CHECK_INT(popopx_identity_provider_load(NULL, &got_id, &got_signer),
                  POPOPX_ERR_ARG);
    }

    return test_report("test_secure_storage");
}
