/*
 * PECS v1.1 - RAM reference storage backend.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

#include "popopx/storage.h"

static int mem_read(void *ctx, const char *key, uint8_t *buf, size_t cap,
                    size_t *len)
{
    popopx_memstore *store = (popopx_memstore *)ctx;
    size_t i;

    if (!store || !key || !buf || !len)
        return POPOPX_ERR_ARG;
    for (i = 0; i < POPOPX_MEMSTORE_SLOTS; i++) {
        if (!store->slots[i].used || strcmp(store->slots[i].key, key) != 0)
            continue;
        if (cap < store->slots[i].len)
            return POPOPX_ERR_BUFFER;
        memcpy(buf, store->slots[i].value, store->slots[i].len);
        *len = store->slots[i].len;
        return POPOPX_OK;
    }
    return POPOPX_ERR_NOTFOUND;
}

static int mem_write(void *ctx, const char *key, const uint8_t *buf,
                     size_t len)
{
    popopx_memstore *store = (popopx_memstore *)ctx;
    size_t i, free_slot = POPOPX_MEMSTORE_SLOTS;

    if (!store || !key || strlen(key) >= sizeof(store->slots[0].key) ||
        (!buf && len != 0) || len > POPOPX_MEMSTORE_VALUE_MAX)
        return POPOPX_ERR_ARG;
    for (i = 0; i < POPOPX_MEMSTORE_SLOTS; i++) {
        if (!store->slots[i].used) {
            if (free_slot == POPOPX_MEMSTORE_SLOTS)
                free_slot = i;
            continue;
        }
        if (strcmp(store->slots[i].key, key) != 0)
            continue;
        memcpy(store->slots[i].value, buf, len);
        store->slots[i].len = len;
        return POPOPX_OK;
    }
    if (free_slot == POPOPX_MEMSTORE_SLOTS)
        return POPOPX_ERR_FULL;
    strcpy(store->slots[free_slot].key, key);
    memcpy(store->slots[free_slot].value, buf, len);
    store->slots[free_slot].len = len;
    store->slots[free_slot].used = 1;
    return POPOPX_OK;
}

static int mem_erase(void *ctx, const char *key)
{
    popopx_memstore *store = (popopx_memstore *)ctx;
    size_t i;

    if (!store || !key)
        return POPOPX_ERR_ARG;
    for (i = 0; i < POPOPX_MEMSTORE_SLOTS; i++) {
        if (!store->slots[i].used || strcmp(store->slots[i].key, key) != 0)
            continue;
        memset(&store->slots[i], 0, sizeof(store->slots[i]));
        return POPOPX_OK;
    }
    return POPOPX_ERR_NOTFOUND;
}

void popopx_memstore_init(popopx_memstore *store, popopx_storage *storage)
{
    if (!store || !storage)
        return;
    memset(store, 0, sizeof(*store));
    storage->read = mem_read;
    storage->write = mem_write;
    storage->erase = mem_erase;
    storage->ctx = store;
}
