/*
 * PECS v1.1 - secure signer boundary tests.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "popopx/storage.h"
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
    int pub_fail;
} hsm_ctx;

static int hsm_pub(void *ctx, uint8_t ed_pub[32])
{
    hsm_ctx *hsm = (hsm_ctx *)ctx;

    if (!hsm)
        return POPOPX_ERR_ARG;
    if (hsm->pub_fail)
        return POPOPX_ERR_CRYPTO;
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

        /* A failing pubkey hook is reported before any signature is made. */
        hsm.lie = 0;
        hsm.pub_fail = 1;
        CHECK_INT(popopx_signer_sign_checked(&hw, msg, sizeof(msg), sig),
                  POPOPX_ERR_CRYPTO);
        hsm.pub_fail = 0;
    }

    /* Reference backends reject NULL contexts; the constructors ignore NULL
     * outputs instead of dereferencing them. */
    {
        popopx_identity_provider prov;
        uint8_t out[32] = {0};
        uint8_t dst[32];
        uint8_t base[32] = {9};

        memset(dst, 0, sizeof(dst));
        CHECK_INT(signer.pubkey(NULL, dst), POPOPX_ERR_ARG);
        CHECK_INT(signer.sign(NULL, msg, sizeof(msg), sig), POPOPX_ERR_ARG);
        CHECK_INT(popopx_signer_sign_checked(&signer, msg, sizeof(msg), sig),
                  POPOPX_OK);
        popopx_signer_software(NULL, &id);
        popopx_signer_software(&signer, &id);

        popopx_identity_provider_software(&prov, &id);
        CHECK_INT(prov.abi_version, POPOPX_IDENTITY_PROVIDER_ABI);
        CHECK_INT(prov.public_key(NULL, dst), POPOPX_ERR_ARG);
        CHECK_INT(prov.sign(NULL, msg, sizeof(msg), sig), POPOPX_ERR_ARG);
        CHECK_INT(prov.dh(NULL, out, base), POPOPX_ERR_ARG);
        CHECK_INT(prov.dh(prov.ctx, out, NULL), POPOPX_ERR_ARG);
        CHECK_INT(prov.dh(prov.ctx, out, base), POPOPX_OK);
        popopx_identity_provider_software(NULL, &id);
    }

    /* RAM store boundary: NULL contexts, oversized keys/values, a missing
     * buffer and a full slot table. */
    {
        popopx_memstore st;
        popopx_storage s;
        uint8_t buf[8] = {0};
        uint8_t big[POPOPX_MEMSTORE_VALUE_MAX + 1];
        char longkey[sizeof(st.slots[0].key) + 1];
        size_t len = 0;
        int i;

        popopx_memstore_init(&st, &s);
        memset(big, 0x5a, sizeof(big));
        memset(longkey, 'k', sizeof(longkey) - 1);
        longkey[sizeof(longkey) - 1] = '\0';

        CHECK_INT(s.read(NULL, "k", buf, sizeof(buf), &len), POPOPX_ERR_ARG);
        CHECK_INT(s.write(NULL, "k", buf, 1), POPOPX_ERR_ARG);
        CHECK_INT(s.erase(NULL, "k"), POPOPX_ERR_ARG);
        CHECK_INT(s.write(s.ctx, longkey, buf, 1), POPOPX_ERR_ARG);
        CHECK_INT(s.write(s.ctx, "k", big, sizeof(big)), POPOPX_ERR_ARG);
        CHECK_INT(s.write(s.ctx, "k", NULL, 1), POPOPX_ERR_ARG);
        CHECK_INT(s.read(s.ctx, "nope", buf, sizeof(buf), &len),
                  POPOPX_ERR_NOTFOUND);
        CHECK_INT(s.erase(s.ctx, "nope"), POPOPX_ERR_NOTFOUND);

        for (i = 0; i < POPOPX_MEMSTORE_SLOTS; i++) {
            char key[8];

            snprintf(key, sizeof(key), "k%d", i);
            CHECK_INT(s.write(s.ctx, key, buf, sizeof(buf)), POPOPX_OK);
        }
        CHECK_INT(s.write(s.ctx, "overflow", buf, 1), POPOPX_ERR_FULL);
        CHECK_INT(s.erase(s.ctx, "k3"), POPOPX_OK);
        CHECK_INT(s.write(s.ctx, "overflow", buf, 1), POPOPX_OK);

        popopx_memstore_init(NULL, &s);
        popopx_memstore_init(&st, NULL);
        popopx_memstore_init(&st, &s);
        CHECK_INT(s.write(s.ctx, "fresh", buf, 1), POPOPX_OK);
    }

    return test_report("test_secure_storage");
}
