/*
 * PECS v1.2 - PAL entropy fail-closed tests.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

enum { ENT_GOOD = 0, ENT_ZERO, ENT_FAIL };

static int g_mode = ENT_GOOD;

static uint64_t ent_time_ms(void *ctx)
{
    (void)ctx;
    return 1700000000000ull;
}

static int ent_random(void *ctx, uint8_t *buf, size_t len)
{
    size_t i;

    (void)ctx;
    if (g_mode == ENT_FAIL)
        return -1;
    for (i = 0; i < len; i++)
        buf[i] = g_mode == ENT_ZERO ? 0 : (uint8_t)(0xA5 ^ (i * 7));
    return 0;
}

static const popopx_pal g_ent_pal = {
    ent_time_ms, ent_random, NULL, NULL, NULL, NULL
};

static void test_random_hook(void)
{
    uint8_t buf[32];
    size_t i;

    popopx_pal_set(&g_ent_pal);

    g_mode = ENT_GOOD;
    memset(buf, 0, sizeof(buf));
    CHECK_INT(popopx_random(buf, sizeof(buf)), POPOPX_OK);
    CHECK_INT(buf[0], 0xA5); /* hook output reached the caller intact */

    /* An all-zero "success" from a dead source is rejected and wiped. */
    g_mode = ENT_ZERO;
    memset(buf, 0xcc, sizeof(buf));
    CHECK_INT(popopx_random(buf, sizeof(buf)), POPOPX_ERR_CRYPTO);
    for (i = 0; i < sizeof(buf); i++)
        CHECK_INT(buf[i], 0);

    /* A hook that reports failure aborts the call. */
    g_mode = ENT_FAIL;
    CHECK_INT(popopx_random(buf, sizeof(buf)), POPOPX_ERR_CRYPTO);

    /* Zero-length requests never touch the hook output check. */
    g_mode = ENT_ZERO;
    CHECK_INT(popopx_random(buf, 0), POPOPX_OK);

    CHECK_INT(popopx_random(NULL, sizeof(buf)), POPOPX_ERR_ARG);

    /* Without any PAL there is no entropy at all. */
    popopx_pal_set(NULL);
    CHECK_INT(popopx_random(buf, sizeof(buf)), POPOPX_ERR_CRYPTO);
}

static void test_handshake_aborts(void)
{
    popopx_session s;
    popopx_identity id;
    uint8_t seed[32];

    memset(seed, 0x11, sizeof(seed));
    CHECK_INT(popopx_identity_from_seed(&id, seed), POPOPX_OK);

    /* Dead entropy source: the handshake must abort with CRYPTO instead of
     * falling back to anything weaker. */
    popopx_pal_set(&g_ent_pal);
    g_mode = ENT_ZERO;
    CHECK_INT(popopx_session_init(&s, POPOPX_ROLE_RESPONDER, &id),
              POPOPX_ERR_CRYPTO);

    g_mode = ENT_FAIL;
    CHECK_INT(popopx_session_init(&s, POPOPX_ROLE_RESPONDER, &id),
              POPOPX_ERR_CRYPTO);
}

int main(void)
{
    test_pal_install();
    test_random_hook();
    test_handshake_aborts();
    test_pal_install();
    return test_report("test_entropy");
}
