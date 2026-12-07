/*
 * PECS v1.0 - identity tests (derivation, signing, X25519 conversion).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

int main(void)
{
    popopx_identity id, id2;
    uint8_t seed[32];
    uint8_t x_sk[32], x_pk[32], pub[32], sig[64];
    uint8_t base[32] = {9};
    uint8_t dh[32];
    uint8_t h[32];
    uint64_t nid;
    int i;

    test_pal_install();

    for (i = 0; i < 32; i++)
        seed[i] = (uint8_t)i;
    CHECK_INT(popopx_identity_from_seed(&id, seed), 0);
    popopx_identity_public(&id, pub);
    CHECK_HEX("identity pub", pub, 32,
              "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8");

    CHECK_INT(popopx_identity_to_x25519(&id, x_sk, x_pk), 0);
    CHECK_HEX("identity x25519 pub", x_pk, 32,
              "4701d08488451f545a409fb58ae3e58581ca40ac3f7f114698cd71deac73ca01");
    CHECK_INT(popopx_x25519(dh, x_sk, base), 0);
    CHECK(memcmp(dh, x_pk, 32) == 0);

    CHECK_INT(popopx_ed25519_to_x25519_pub(pub, x_pk), 0);
    CHECK_HEX("ed->x map", x_pk, 32,
              "4701d08488451f545a409fb58ae3e58581ca40ac3f7f114698cd71deac73ca01");

    popopx_sha256(h, pub, 32);
    nid = popopx_node_id(pub);
    CHECK_INT((int)(nid & 0xff), h[0]);
    CHECK_INT((int)((nid >> 56) & 0xff), h[7]);

    CHECK_INT(popopx_identity_sign(&id, "auth", 4, sig), 0);
    CHECK_INT(popopx_identity_verify(pub, "auth", 4, sig), 0);
    CHECK_INT(popopx_identity_verify(pub, "autH", 4, sig), POPOPX_ERR_AUTH);

    CHECK_INT(popopx_identity_generate(&id2), 0);
    CHECK(memcmp(id2.seed, id.seed, 32) != 0);
    {
        uint8_t derived[32];
        popopx_ed25519_public_key(derived, id2.seed);
        CHECK(memcmp(derived, id2.pub, 32) == 0);
    }

    /* Identity point (y = 1) has no Montgomery u-coordinate. */
    memset(pub, 0, 32);
    pub[0] = 1;
    CHECK_INT(popopx_ed25519_to_x25519_pub(pub, x_pk), POPOPX_ERR_CRYPTO);

    /* Argument guards on the identity surface. */
    CHECK_INT(popopx_identity_generate(NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_identity_from_seed(NULL, seed), POPOPX_ERR_ARG);
    CHECK_INT(popopx_identity_from_seed(&id, NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_identity_public(NULL, pub), POPOPX_ERR_ARG);
    CHECK_INT(popopx_identity_public(&id, NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_identity_sign(NULL, "x", 1, sig), POPOPX_ERR_ARG);
    CHECK_INT(popopx_identity_sign(&id, NULL, 1, sig), POPOPX_ERR_ARG);
    CHECK_INT(popopx_identity_sign(&id, NULL, 0, sig), POPOPX_OK);
    CHECK_INT(popopx_ed25519_to_x25519_pub(NULL, x_pk), POPOPX_ERR_ARG);
    CHECK_INT(popopx_ed25519_to_x25519_pub(pub, NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_identity_to_x25519(NULL, x_sk, x_pk), POPOPX_ERR_ARG);
    CHECK_INT(popopx_identity_to_x25519(&id, NULL, x_pk), POPOPX_ERR_ARG);
    CHECK_INT(popopx_identity_to_x25519(&id, x_sk, NULL), POPOPX_ERR_ARG);

    popopx_identity_wipe(&id);
    {
        uint8_t zeros[32] = {0};
        CHECK(memcmp(id.seed, zeros, 32) == 0);
        CHECK(memcmp(id.pub, zeros, 32) == 0);
    }

    return test_report("test_identity");
}
