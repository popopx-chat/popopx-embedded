/*
 * PECS v1.0 - FreeRTOS PAL.
 *
 * Build with -DPECS_PAL_FREERTOS in a FreeRTOS project. The application must
 * provide pecs_freertos_entropy() backed by its hardware RNG; the lock is a
 * statically allocated mutex created on first use.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs_pal.h"

#if defined(PECS_PAL_FREERTOS)

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

/* Strongly recommended: feed a TRNG/driver RNG here. */
extern int pecs_freertos_entropy(void *ctx, uint8_t *buf, size_t len);

static StaticSemaphore_t g_mutex_buf;
static SemaphoreHandle_t g_mutex;

static uint64_t freertos_time_ms(void *ctx)
{
    (void)ctx;
    return (uint64_t)xTaskGetTickCount() * portTICK_PERIOD_MS;
}

static int freertos_random(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    return pecs_freertos_entropy(NULL, buf, len);
}

static void freertos_lock(void *ctx)
{
    (void)ctx;
    if (!g_mutex)
        g_mutex = xSemaphoreCreateMutexStatic(&g_mutex_buf);
    if (g_mutex)
        xSemaphoreTake(g_mutex, portMAX_DELAY);
}

static void freertos_unlock(void *ctx)
{
    (void)ctx;
    if (g_mutex)
        xSemaphoreGive(g_mutex);
}

static const popopx_pal g_freertos_pal = {
    freertos_time_ms,
    freertos_random,
    freertos_lock,
    freertos_unlock,
    NULL,
    NULL
};

const popopx_pal *popopx_pal_freertos(void)
{
    return &g_freertos_pal;
}

#else /* host build without FreeRTOS */

const popopx_pal *popopx_pal_freertos(void)
{
    return NULL;
}

#endif
