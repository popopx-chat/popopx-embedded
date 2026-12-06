/*
 * PECS v1.0 - PAL registry.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

static const popopx_pal *g_pal;

void popopx_pal_set(const popopx_pal *pal)
{
    g_pal = pal;
}

const popopx_pal *popopx_pal_get(void)
{
    return g_pal;
}
