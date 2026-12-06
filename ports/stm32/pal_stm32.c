/*
 * PECS v1.0 - PAL adapter for the STM32 board layer.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stddef.h>
#include <stdint.h>

#include "popopx/pecs.h"
#include "popopx_stm32.h"

static uint64_t pal_time_ms(void *ctx)
{
    (void)ctx;
    return popopx_stm32_millis();
}

static int pal_random(void *ctx, uint8_t *buf, size_t len)
{
    return popopx_stm32_entropy(ctx, buf, len);
}

static const popopx_pal stm32_pal = {
    .time_ms = pal_time_ms,
    .random = pal_random,
    .lock = NULL,
    .unlock = NULL,
    .log = NULL,
    .ctx = NULL,
};

const popopx_pal *popopx_pal_stm32(void)
{
    return &stm32_pal;
}
