/*
 * STM32 portable HAL adapter.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx_hal_stm32.h"

#include <string.h>

#define POPOPX_STM32_STORE_MAGIC 0x50505853u /* "PPXS" */

static uint64_t stub_millis(void *ctx)
{
    (void)ctx;
    return 0;
}

static uint64_t stub_wall_time_ms(void *ctx)
{
    (void)ctx;
    return 0;
}

static int stub_random_bytes(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    (void)out;
    (void)len;
    return POPOPX_HAL_ERR_UNSUPPORTED;
}

static int stub_is_online(void *ctx)
{
    (void)ctx;
    return 0;
}

static int stub_send(void *ctx, const char *recipient_fp, const uint8_t *data,
                     size_t len)
{
    (void)ctx;
    (void)recipient_fp;
    (void)data;
    (void)len;
    return POPOPX_HAL_ERR_UNSUPPORTED;
}

static int stub_ble_ready(void *ctx)
{
    (void)ctx;
    return 0;
}

static int stub_ble_send(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    (void)data;
    (void)len;
    return POPOPX_HAL_ERR_UNSUPPORTED;
}

static int stub_flash_read(void *ctx, uint32_t address, uint8_t *out,
                           size_t len)
{
    (void)ctx;
    (void)address;
    (void)out;
    (void)len;
    return POPOPX_HAL_ERR_UNSUPPORTED;
}

static int stub_flash_write(void *ctx, uint32_t address, const uint8_t *data,
                            size_t len)
{
    (void)ctx;
    (void)address;
    (void)data;
    (void)len;
    return POPOPX_HAL_ERR_UNSUPPORTED;
}

static const popopx_hal_stm32_ops g_stub_ops = {
    stub_millis,
    stub_wall_time_ms,
    stub_random_bytes,
    stub_is_online,
    stub_send,
    stub_ble_ready,
    stub_ble_send,
    stub_flash_read,
    stub_flash_write,
};

const popopx_hal_stm32_ops *popopx_hal_stm32_stub_ops(void)
{
    return &g_stub_ops;
}

static uint64_t bind_millis(void *ctx)
{
    const popopx_hal_stm32_binding *b = (const popopx_hal_stm32_binding *)ctx;

    return b->ops->millis ? b->ops->millis(b->ctx)
                          : stub_millis(b->ctx);
}

static uint64_t bind_wall_time_ms(void *ctx)
{
    const popopx_hal_stm32_binding *b = (const popopx_hal_stm32_binding *)ctx;

    return b->ops->wall_time_ms ? b->ops->wall_time_ms(b->ctx)
                                : stub_wall_time_ms(b->ctx);
}

static int bind_random_bytes(void *ctx, uint8_t *out, size_t len)
{
    const popopx_hal_stm32_binding *b = (const popopx_hal_stm32_binding *)ctx;

    return b->ops->random_bytes ? b->ops->random_bytes(b->ctx, out, len)
                                : stub_random_bytes(b->ctx, out, len);
}

static int bind_is_online(void *ctx)
{
    const popopx_hal_stm32_binding *b = (const popopx_hal_stm32_binding *)ctx;

    return b->ops->modem_is_online ? b->ops->modem_is_online(b->ctx)
                                   : stub_is_online(b->ctx);
}

static int bind_send(void *ctx, const char *recipient_fp, const uint8_t *data,
                     size_t len)
{
    const popopx_hal_stm32_binding *b = (const popopx_hal_stm32_binding *)ctx;

    return b->ops->modem_send
               ? b->ops->modem_send(b->ctx, recipient_fp, data, len)
               : stub_send(b->ctx, recipient_fp, data, len);
}

static int bind_ble_ready(void *ctx)
{
    const popopx_hal_stm32_binding *b = (const popopx_hal_stm32_binding *)ctx;

    return b->ops->ble_ready ? b->ops->ble_ready(b->ctx)
                             : stub_ble_ready(b->ctx);
}

static int bind_ble_send(void *ctx, const uint8_t *data, size_t len)
{
    const popopx_hal_stm32_binding *b = (const popopx_hal_stm32_binding *)ctx;

    return b->ops->ble_send ? b->ops->ble_send(b->ctx, data, len)
                            : stub_ble_send(b->ctx, data, len);
}

static uint32_t fnv1a32(const char *s)
{
    uint32_t h = 2166136261u;

    while (*s) {
        h ^= (uint8_t)*s++;
        h *= 16777619u;
    }
    return h;
}

static void store_put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t store_get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/*
 * Two fixed Flash slots are addressed by key hash. Each record is:
 * magic(4 BE) | key_len(1) | payload_len(4 BE) | key | payload.
 */
static int stm32_store_slot(const popopx_hal_stm32_binding *b, const char *key,
                            uint32_t *out_offset)
{
    size_t key_len;
    size_t slot_bytes;
    uint32_t slot;

    if (!key || !*key)
        return POPOPX_HAL_ERR_ARG;
    key_len = strlen(key);
    if (key_len > 64 || key_len > 255)
        return POPOPX_HAL_ERR_ARG;
    if (b->flash_region_size < POPOPX_HAL_STM32_FLASH_SLOT_BYTES * 2)
        return POPOPX_HAL_ERR_BUFFER;
    slot_bytes = POPOPX_HAL_STM32_FLASH_SLOT_BYTES;
    slot = fnv1a32(key) % POPOPX_HAL_STM32_FLASH_SLOT_COUNT;
    *out_offset = b->flash_base + slot * (uint32_t)slot_bytes;
    return POPOPX_HAL_OK;
}

static int bind_storage_read(void *ctx, const char *key, uint8_t *buf,
                             size_t cap, size_t *out_len)
{
    const popopx_hal_stm32_binding *b = (const popopx_hal_stm32_binding *)ctx;
    uint32_t offset;
    uint8_t hdr[9];
    size_t key_len;
    size_t payload_len;
    size_t total;
    uint8_t kbuf[256];
    int rc;

    if (!buf || !out_len)
        return POPOPX_HAL_ERR_ARG;
    rc = stm32_store_slot(b, key, &offset);
    if (rc != POPOPX_HAL_OK)
        return rc;
    if (!b->ops->flash_read)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    rc = b->ops->flash_read(b->ctx, offset, hdr, sizeof(hdr));
    if (rc != POPOPX_HAL_OK)
        return rc;
    if (store_get_u32(hdr) != POPOPX_STM32_STORE_MAGIC)
        return POPOPX_HAL_ERR_NOT_FOUND;
    key_len = hdr[4];
    payload_len = store_get_u32(hdr + 5);
    total = 9 + key_len + payload_len;
    if (key_len == 0 || total > POPOPX_HAL_STM32_FLASH_SLOT_BYTES)
        return POPOPX_HAL_ERR_NOT_FOUND;
    rc = b->ops->flash_read(b->ctx, offset + 9, kbuf, key_len);
    if (rc != POPOPX_HAL_OK)
        return rc;
    if (key_len != strlen(key) || memcmp(kbuf, key, key_len) != 0)
        return POPOPX_HAL_ERR_NOT_FOUND;
    if (payload_len > cap)
        return POPOPX_HAL_ERR_BUFFER;
    if (payload_len > 0) {
        rc = b->ops->flash_read(b->ctx, offset + 9 + (uint32_t)key_len, buf,
                                payload_len);
        if (rc != POPOPX_HAL_OK)
            return rc;
    }
    *out_len = payload_len;
    return POPOPX_HAL_OK;
}

static int bind_storage_write(void *ctx, const char *key, const uint8_t *data,
                              size_t len)
{
    const popopx_hal_stm32_binding *b = (const popopx_hal_stm32_binding *)ctx;
    uint32_t offset;
    uint8_t hdr[9];
    size_t key_len;
    size_t total;
    int rc;

    if (!key)
        return POPOPX_HAL_ERR_ARG;
    if (len > 0 && !data)
        return POPOPX_HAL_ERR_ARG;
    rc = stm32_store_slot(b, key, &offset);
    if (rc != POPOPX_HAL_OK)
        return rc;
    if (!b->ops->flash_write)
        return POPOPX_HAL_ERR_UNSUPPORTED;
    key_len = strlen(key);
    total = 9 + key_len + len;
    if (total > POPOPX_HAL_STM32_FLASH_SLOT_BYTES)
        return POPOPX_HAL_ERR_BUFFER;
    store_put_u32(hdr, POPOPX_STM32_STORE_MAGIC);
    hdr[4] = (uint8_t)key_len;
    store_put_u32(hdr + 5, (uint32_t)len);
    rc = b->ops->flash_write(b->ctx, offset, hdr, sizeof(hdr));
    if (rc != POPOPX_HAL_OK)
        return rc;
    rc = b->ops->flash_write(b->ctx, offset + 9, (const uint8_t *)key,
                             key_len);
    if (rc != POPOPX_HAL_OK)
        return rc;
    if (len > 0) {
        rc = b->ops->flash_write(b->ctx, offset + 9 + (uint32_t)key_len, data,
                                 len);
        if (rc != POPOPX_HAL_OK)
            return rc;
    }
    return POPOPX_HAL_OK;
}

static const popopx_hal_ops g_bind_ops = {
    bind_millis,
    bind_wall_time_ms,
    bind_random_bytes,
    bind_is_online,
    bind_send,
    bind_ble_ready,
    bind_ble_send,
    bind_storage_read,
    bind_storage_write,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
};

void popopx_hal_stm32_init(popopx_hal_stm32_binding *binding,
                           const popopx_hal_stm32_ops *ops, void *ctx,
                           uint32_t flash_base, uint32_t flash_region_size)
{
    if (!binding)
        return;
    binding->ops = ops ? ops : &g_stub_ops;
    binding->ctx = ctx;
    binding->flash_base = flash_base ? flash_base
                                     : POPOPX_HAL_STM32_DEFAULT_FLASH_BASE;
    binding->flash_region_size =
        flash_region_size ? flash_region_size
                          : POPOPX_HAL_STM32_DEFAULT_FLASH_SIZE;
}

void popopx_hal_stm32_bind(popopx_hal *hal,
                           popopx_hal_stm32_binding *binding)
{
    if (!hal)
        return;
    hal->ops = binding ? &g_bind_ops : NULL;
    hal->ctx = binding;
}
