/*
 * PECS v1.0 - Zephyr PAL.
 *
 * Build inside a Zephyr application (CONFIG_ENTROPY_GENERATOR required for
 * sys_rand_get). The mutex is statically defined, no heap use.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs_pal.h"

#if defined(__ZEPHYR__)

#include <zephyr/kernel.h>
#include <zephyr/random/random.h>

K_MUTEX_DEFINE(g_pecs_mutex);

static uint64_t zephyr_time_ms(void *ctx)
{
    (void)ctx;
    return (uint64_t)k_uptime_get();
}

static int zephyr_random(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    sys_rand_get(buf, len);
    return 0;
}

static void zephyr_lock(void *ctx)
{
    (void)ctx;
    (void)k_mutex_lock(&g_pecs_mutex, K_FOREVER);
}

static void zephyr_unlock(void *ctx)
{
    (void)ctx;
    (void)k_mutex_unlock(&g_pecs_mutex);
}

static const popopx_pal g_zephyr_pal = {
    zephyr_time_ms,
    zephyr_random,
    zephyr_lock,
    zephyr_unlock,
    NULL,
    NULL
};

const popopx_pal *popopx_pal_zephyr(void)
{
    return &g_zephyr_pal;
}

#else /* host build without Zephyr */

const popopx_pal *popopx_pal_zephyr(void)
{
    return NULL;
}

#endif
