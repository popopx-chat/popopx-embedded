/*
 * PECS v1.0 - bare-metal PAL.
 *
 * The integrator supplies a hardware entropy source and a monotonic tick
 * source; the core never blocks and never allocates. Suitable for Cortex-M
 * and any no-OS environment.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs_pal.h"

static int (*g_entropy)(void *ctx, uint8_t *buf, size_t len);
static void *g_entropy_ctx;
static uint64_t (*g_time)(void *ctx);
static void *g_time_ctx;

static uint64_t bm_time_ms(void *ctx)
{
    (void)ctx;
    return g_time ? g_time(g_time_ctx) : 0;
}

static int bm_random(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    if (!g_entropy)
        return -1;
    return g_entropy(g_entropy_ctx, buf, len);
}

static const popopx_pal g_baremetal_pal = {
    bm_time_ms,
    bm_random,
    NULL,
    NULL,
    NULL,
    NULL
};

void popopx_pal_baremetal_set_entropy(int (*fn)(void *ctx, uint8_t *buf,
                                                size_t len),
                                      void *ctx)
{
    g_entropy = fn;
    g_entropy_ctx = ctx;
}

void popopx_pal_baremetal_set_time(uint64_t (*fn)(void *ctx), void *ctx)
{
    g_time = fn;
    g_time_ctx = ctx;
}

const popopx_pal *popopx_pal_baremetal(void)
{
    return &g_baremetal_pal;
}
