/*
 * PECS v1.0 - deterministic test PAL.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs_pal.h"

#include <string.h>

static uint64_t g_rand_state = 0x9e3779b97f4a7c15ull;
static uint64_t g_time_ms = 1700000000000ull;

static uint64_t pal_time_ms(void *ctx)
{
    (void)ctx;
    return g_time_ms;
}

void test_pal_set_time_ms(uint64_t ms)
{
    g_time_ms = ms;
}

static int pal_random(void *ctx, uint8_t *buf, size_t len)
{
    size_t i;

    (void)ctx;
    for (i = 0; i < len; i++) {
        g_rand_state = g_rand_state * 6364136223846793005ull +
                       1442695040888963407ull;
        buf[i] = (uint8_t)(g_rand_state >> 33);
    }
    return 0;
}

static void pal_lock(void *ctx)
{
    (void)ctx;
}

static void pal_unlock(void *ctx)
{
    (void)ctx;
}

static void pal_log(void *ctx, int level, const char *msg, size_t len)
{
    (void)ctx;
    (void)level;
    (void)msg;
    (void)len;
}

static const popopx_pal g_test_pal = {
    pal_time_ms,
    pal_random,
    pal_lock,
    pal_unlock,
    pal_log,
    NULL
};

const popopx_pal *test_pal(void)
{
    return &g_test_pal;
}

void test_pal_install(void)
{
    popopx_pal_set(&g_test_pal);
}
