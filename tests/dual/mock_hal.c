/*
 * Deterministic mock HAL for host-side dual-mode tests.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "mock_hal.h"

#include <stdio.h>
#include <string.h>

#include "popopx/pecs_pal.h"

static uint64_t g_mock_pal_state = 0x9e3779b97f4a7c15ULL;

static int mock_pal_random(void *ctx, uint8_t *buf, size_t len)
{
    size_t i;
    (void)ctx;
    for (i = 0; i < len; i++) {
        g_mock_pal_state += 0x9e3779b97f4a7c15ULL;
        {
            uint64_t z = g_mock_pal_state;
            z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
            z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
            z ^= z >> 31;
            buf[i] = (uint8_t)(z >> 24);
        }
    }
    return 0;
}

static const popopx_pal g_mock_pal = {
    NULL, mock_pal_random, NULL, NULL, NULL, NULL};

void mock_hal_install_pal(void)
{
    popopx_pal_set(&g_mock_pal);
}

static uint64_t mock_time_ms(void *ctx)
{
    mock_hal *m = (mock_hal *)ctx;
    return m ? m->mono_ms : 0;
}

static uint64_t mock_wall_time_ms(void *ctx)
{
    mock_hal *m = (mock_hal *)ctx;
    return m ? m->wall_ms : 0;
}

static uint32_t mock_next_rand(mock_hal *m)
{
    uint32_t x = m->rand_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    m->rand_state = x;
    return x;
}

static int mock_random_bytes(void *ctx, uint8_t *out, size_t len)
{
    mock_hal *m = (mock_hal *)ctx;
    size_t i;
    if (!m || (len > 0 && !out))
        return POPOPX_HAL_ERR_ARG;
    if (m->random_fail)
        return POPOPX_HAL_ERR_IO;
    for (i = 0; i < len; i++)
        out[i] = (uint8_t)(mock_next_rand(m) >> 24);
    return POPOPX_HAL_OK;
}

static int mock_smp_is_online(void *ctx)
{
    mock_hal *m = (mock_hal *)ctx;
    return m ? m->online : 0;
}

static int mock_smp_send(void *ctx, const char *recipient_fp,
                         const uint8_t *data, size_t len)
{
    mock_hal *m = (mock_hal *)ctx;
    if (!m || (!data && len > 0))
        return POPOPX_HAL_ERR_ARG;
    m->smp_calls++;
    if (m->smp_fail)
        return POPOPX_HAL_ERR_IO;
    if (len > MOCK_SMP_FRAME_MAX)
        return POPOPX_HAL_ERR_BUFFER;
    if (m->smp_frame_count < MOCK_MAX_SMP_FRAMES) {
        mock_frame *f = &m->smp_frames[m->smp_frame_count];
        memcpy(f->data, data, len);
        f->len = len;
        if (recipient_fp) {
            size_t n = strlen(recipient_fp);
            if (n > sizeof(f->recipient) - 1u)
                n = sizeof(f->recipient) - 1u;
            memcpy(f->recipient, recipient_fp, n);
            f->recipient[n] = '\0';
        } else {
            f->recipient[0] = '\0';
        }
        m->smp_frame_count++;
    }
    m->smp_ok_count++;
    return POPOPX_HAL_OK;
}

static int mock_smp_send_public(void *ctx, const char *recipient_fp,
                                const char *relay_address,
                                const uint8_t recipient_key[32],
                                const char *queue_id,
                                const uint8_t *data, size_t len)
{
    mock_hal *m = (mock_hal *)ctx;
    if (!m || !relay_address || !recipient_key || (!data && len > 0))
        return POPOPX_HAL_ERR_ARG;
    m->smp_public_calls++;
    if (m->smp_public_queue_full)
        return POPOPX_HAL_ERR_BUFFER;
    if (m->smp_public_fail || m->smp_fail)
        return POPOPX_HAL_ERR_IO;
    if (len > MOCK_SMP_PUBLIC_DATA_MAX)
        return POPOPX_HAL_ERR_BUFFER;
    if (m->public_frame_count < MOCK_MAX_SMP_PUBLIC_FRAMES) {
        mock_public_frame *f = &m->public_frames[m->public_frame_count];
        memcpy(f->data, data, len);
        f->len = len;
        if (recipient_fp) {
            size_t n = strlen(recipient_fp);
            if (n > sizeof(f->recipient) - 1u)
                n = sizeof(f->recipient) - 1u;
            memcpy(f->recipient, recipient_fp, n);
            f->recipient[n] = '\0';
        }
        {
            size_t n = strlen(relay_address);
            if (n > sizeof(f->relay_address) - 1u)
                n = sizeof(f->relay_address) - 1u;
            memcpy(f->relay_address, relay_address, n);
            f->relay_address[n] = '\0';
        }
        memcpy(f->recipient_key, recipient_key, 32);
        if (queue_id) {
            size_t n = strlen(queue_id);
            if (n > sizeof(f->queue_id) - 1u)
                n = sizeof(f->queue_id) - 1u;
            memcpy(f->queue_id, queue_id, n);
            f->queue_id[n] = '\0';
        } else {
            f->queue_id[0] = '\0';
        }
        m->public_frame_count++;
    }
    m->smp_public_ok_count++;
    return POPOPX_HAL_OK;
}

static int mock_smp_send_public_native(void *ctx, const char *recipient_fp,
                                       const char *relay_address,
                                       const uint8_t recipient_key[32],
                                       const char *queue_id,
                                       const char *message_id,
                                       const uint8_t *data, size_t len)
{
    mock_hal *m = (mock_hal *)ctx;
    if (!m || !relay_address || !recipient_key || !message_id ||
        (!data && len > 0))
        return POPOPX_HAL_ERR_ARG;
    m->smp_public_native_calls++;
    if (m->smp_public_queue_full)
        return POPOPX_HAL_ERR_BUFFER;
    if (m->smp_public_native_fail || m->smp_fail)
        return POPOPX_HAL_ERR_IO;
    if (len > MOCK_SMP_PUBLIC_DATA_MAX)
        return POPOPX_HAL_ERR_BUFFER;
    if (m->native_frame_count < MOCK_MAX_SMP_NATIVE_FRAMES) {
        mock_native_frame *f = &m->native_frames[m->native_frame_count];
        memcpy(f->data, data, len);
        f->len = len;
        if (recipient_fp) {
            size_t n = strlen(recipient_fp);
            if (n > sizeof(f->recipient) - 1u)
                n = sizeof(f->recipient) - 1u;
            memcpy(f->recipient, recipient_fp, n);
            f->recipient[n] = '\0';
        } else {
            f->recipient[0] = '\0';
        }
        {
            size_t n = strlen(relay_address);
            if (n > sizeof(f->relay_address) - 1u)
                n = sizeof(f->relay_address) - 1u;
            memcpy(f->relay_address, relay_address, n);
            f->relay_address[n] = '\0';
        }
        memcpy(f->recipient_key, recipient_key, 32);
        if (queue_id) {
            size_t n = strlen(queue_id);
            if (n > sizeof(f->queue_id) - 1u)
                n = sizeof(f->queue_id) - 1u;
            memcpy(f->queue_id, queue_id, n);
            f->queue_id[n] = '\0';
        } else {
            f->queue_id[0] = '\0';
        }
        {
            size_t n = strlen(message_id);
            if (n > sizeof(f->message_id) - 1u)
                n = sizeof(f->message_id) - 1u;
            memcpy(f->message_id, message_id, n);
            f->message_id[n] = '\0';
        }
        m->native_frame_count++;
    }
    m->smp_public_native_ok_count++;
    return POPOPX_HAL_OK;
}

static int mock_ble_ready_fn(void *ctx)
{
    mock_hal *m = (mock_hal *)ctx;
    return m ? m->ble_ready : 0;
}

static int mock_ble_send(void *ctx, const uint8_t *data, size_t len)
{
    mock_hal *m = (mock_hal *)ctx;
    if (!m || (!data && len > 0))
        return POPOPX_HAL_ERR_ARG;
    m->ble_calls++;
    if (m->ble_fail)
        return POPOPX_HAL_ERR_IO;
    if (len > MOCK_BLE_FRAME_MAX)
        return POPOPX_HAL_ERR_BUFFER;
    if (m->ble_frame_count < MOCK_MAX_BLE_FRAMES) {
        mock_ble_frame *f = &m->ble_frames[m->ble_frame_count];
        memcpy(f->data, data, len);
        f->len = len;
        m->ble_frame_count++;
    }
    m->ble_ok_count++;
    return POPOPX_HAL_OK;
}

static int mock_lora_ready_fn(void *ctx)
{
    mock_hal *m = (mock_hal *)ctx;
    return m ? m->lora_ready : 0;
}

static int mock_lora_send(void *ctx, const uint8_t *data, size_t len)
{
    mock_hal *m = (mock_hal *)ctx;
    if (!m || (!data && len > 0))
        return POPOPX_HAL_ERR_ARG;
    m->lora_calls++;
    if (m->lora_fail)
        return POPOPX_HAL_ERR_IO;
    if (len > MOCK_LORA_FRAME_MAX)
        return POPOPX_HAL_ERR_BUFFER;
    if (m->lora_frame_count < MOCK_MAX_LORA_FRAMES) {
        mock_lora_frame *f = &m->lora_frames[m->lora_frame_count];
        memcpy(f->data, data, len);
        f->len = len;
        m->lora_frame_count++;
    }
    m->lora_ok_count++;
    return POPOPX_HAL_OK;
}

static uint8_t mock_is_legacy_key(const char *key)
{
    return strcmp(key, "popopx.outbox") == 0 ? 1u : 0u;
}

mock_storage_slot *mock_hal_find_storage_slot(mock_hal *m, const char *key)
{
    size_t i;
    if (!m || !key)
        return NULL;
    for (i = 0; i < MOCK_MAX_STORAGE_SLOTS; i++) {
        if (m->storage_slots[i].used &&
            strcmp(m->storage_slots[i].key, key) == 0)
            return &m->storage_slots[i];
    }
    return NULL;
}

static int mock_storage_read(void *ctx, const char *key, uint8_t *buf,
                             size_t cap, size_t *out_len)
{
    mock_hal *m = (mock_hal *)ctx;
    if (!m || !key || !*key || !buf || !out_len)
        return POPOPX_HAL_ERR_ARG;
    if (m->storage_fail_read)
        return POPOPX_HAL_ERR_IO;
    if (mock_is_legacy_key(key)) {
        if (!m->storage_present)
            return POPOPX_HAL_ERR_NOT_FOUND;
        if (cap < m->storage_len)
            return POPOPX_HAL_ERR_BUFFER;
        memcpy(buf, m->storage, m->storage_len);
        *out_len = m->storage_len;
        return POPOPX_HAL_OK;
    }
    {
        mock_storage_slot *s = mock_hal_find_storage_slot(m, key);
        if (!s || !s->present)
            return POPOPX_HAL_ERR_NOT_FOUND;
        if (cap < s->len)
            return POPOPX_HAL_ERR_BUFFER;
        if (s->len > 0u)
            memcpy(buf, s->data, s->len);
        *out_len = s->len;
        return POPOPX_HAL_OK;
    }
}

static int mock_storage_write(void *ctx, const char *key, const uint8_t *data,
                              size_t len)
{
    mock_hal *m = (mock_hal *)ctx;
    mock_storage_slot *s;
    size_t i;
    if (!m || !key || !*key || (len > 0 && !data))
        return POPOPX_HAL_ERR_ARG;
    if (m->storage_fail_write)
        return POPOPX_HAL_ERR_IO;
    if (mock_is_legacy_key(key)) {
        if (len > sizeof(m->storage))
            return POPOPX_HAL_ERR_BUFFER;
        if (len > 0)
            memcpy(m->storage, data, len);
        m->storage_len = len;
        m->storage_present = 1;
        m->storage_writes++;
        return POPOPX_HAL_OK;
    }
    if (strlen(key) >= MOCK_STORAGE_SLOT_KEY_MAX || len > MOCK_STORAGE_SLOT_MAX)
        return POPOPX_HAL_ERR_BUFFER;
    s = mock_hal_find_storage_slot(m, key);
    if (!s) {
        for (i = 0; i < MOCK_MAX_STORAGE_SLOTS; i++) {
            if (!m->storage_slots[i].used) {
                s = &m->storage_slots[i];
                s->used = 1u;
                snprintf(s->key, sizeof(s->key), "%s", key);
                break;
            }
        }
    }
    if (!s)
        return POPOPX_HAL_ERR_BUFFER;
    if (len > 0)
        memcpy(s->data, data, len);
    s->len = len;
    s->present = 1u;
    m->storage_writes++;
    return POPOPX_HAL_OK;
}

static void mock_log(void *ctx, int level, const char *msg)
{
    (void)ctx;
    (void)level;
    (void)msg;
}

void mock_hal_init(mock_hal *m, popopx_hal *hal)
{
    memset(m, 0, sizeof(*m));
    m->mono_ms = 1000;
    m->wall_ms = 1795614944000ULL;
    m->online = 1;
    m->ble_ready = 1;
    m->rand_state = 0x12345678u;
    m->ops.time_ms = mock_time_ms;
    m->ops.wall_time_ms = mock_wall_time_ms;
    m->ops.random_bytes = mock_random_bytes;
    m->ops.smp_is_online = mock_smp_is_online;
    m->ops.smp_send = mock_smp_send;
    m->ops.smp_send_public = mock_smp_send_public;
    m->ops.smp_send_public_native = mock_smp_send_public_native;
    m->ops.ble_ready = mock_ble_ready_fn;
    m->ops.ble_send = mock_ble_send;
    m->ops.storage_read = mock_storage_read;
    m->ops.storage_write = mock_storage_write;
    m->ops.log = mock_log;
    m->ops.lora_ready = mock_lora_ready_fn;
    m->ops.lora_send = mock_lora_send;
    m->hal.ops = &m->ops;
    m->hal.ctx = m;
    if (hal)
        *hal = m->hal;
}

void mock_hal_clear_transmissions(mock_hal *m)
{
    m->smp_calls = 0;
    m->ble_calls = 0;
    m->smp_ok_count = 0;
    m->ble_ok_count = 0;
    m->smp_frame_count = 0;
    m->ble_frame_count = 0;
    m->smp_public_calls = 0;
    m->smp_public_ok_count = 0;
    m->public_frame_count = 0;
    m->smp_public_native_calls = 0;
    m->smp_public_native_ok_count = 0;
    m->native_frame_count = 0;
    m->lora_calls = 0;
    m->lora_ok_count = 0;
    m->lora_frame_count = 0;
}

void mock_hal_advance(mock_hal *m, uint64_t delta_ms)
{
    m->mono_ms += delta_ms;
    m->wall_ms += delta_ms;
}

void mock_hal_clear_storage(mock_hal *m)
{
    memset(m->storage, 0, sizeof(m->storage));
    m->storage_len = 0;
    m->storage_present = 0;
    m->storage_writes = 0;
    memset(m->storage_slots, 0, sizeof(m->storage_slots));
}
