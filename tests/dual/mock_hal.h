/*
 * Deterministic mock HAL for host-side dual-mode tests.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef DUAL_MOCK_HAL_H
#define DUAL_MOCK_HAL_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/hal.h"
#include "popopx/popopx_transport_router.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MOCK_MAX_SMP_FRAMES 16u
#define MOCK_MAX_BLE_FRAMES 64u
#define MOCK_SMP_FRAME_MAX 8192u
#define MOCK_BLE_FRAME_MAX 2048u
#define MOCK_STORAGE_MAX POPOPX_ROUTER_STORAGE_MAX
#define MOCK_MAX_SMP_PUBLIC_FRAMES 8u
#define MOCK_SMP_PUBLIC_DATA_MAX 2048u
#define MOCK_MAX_SMP_NATIVE_FRAMES 8u
#define MOCK_MAX_LORA_FRAMES 16u
#define MOCK_LORA_FRAME_MAX 512u
#define MOCK_MAX_STORAGE_SLOTS 4u
#define MOCK_STORAGE_SLOT_KEY_MAX 64u
#define MOCK_STORAGE_SLOT_MAX 4608u

typedef struct mock_frame {
    uint8_t data[MOCK_SMP_FRAME_MAX];
    size_t len;
    char recipient[65];
} mock_frame;

typedef struct mock_ble_frame {
    uint8_t data[MOCK_BLE_FRAME_MAX];
    size_t len;
} mock_ble_frame;

typedef struct mock_public_frame {
    uint8_t data[MOCK_SMP_PUBLIC_DATA_MAX];
    size_t len;
    char recipient[65];
    char relay_address[513];
    uint8_t recipient_key[32];
    char queue_id[513];
} mock_public_frame;

typedef struct mock_native_frame {
    uint8_t data[MOCK_SMP_PUBLIC_DATA_MAX];
    size_t len;
    char recipient[65];
    char relay_address[513];
    uint8_t recipient_key[32];
    char queue_id[513];
    char message_id[129];
} mock_native_frame;

typedef struct mock_lora_frame {
    uint8_t data[MOCK_LORA_FRAME_MAX];
    size_t len;
} mock_lora_frame;

typedef struct mock_storage_slot {
    uint8_t used;
    char key[MOCK_STORAGE_SLOT_KEY_MAX];
    uint8_t data[MOCK_STORAGE_SLOT_MAX];
    size_t len;
    uint8_t present;
} mock_storage_slot;

typedef struct mock_hal {
    popopx_hal hal;
    popopx_hal_ops ops;
    uint64_t mono_ms;
    uint64_t wall_ms;
    int online;
    int ble_ready;
    int smp_fail;
    int ble_fail;
    int smp_calls;
    int ble_calls;
    int smp_ok_count;
    int ble_ok_count;
    int smp_public_fail;
    int smp_public_queue_full;
    int smp_public_calls;
    int smp_public_ok_count;
    int smp_public_native_fail;
    int smp_public_native_calls;
    int smp_public_native_ok_count;
    mock_public_frame public_frames[MOCK_MAX_SMP_PUBLIC_FRAMES];
    size_t public_frame_count;
    mock_native_frame native_frames[MOCK_MAX_SMP_NATIVE_FRAMES];
    size_t native_frame_count;
    mock_frame smp_frames[MOCK_MAX_SMP_FRAMES];
    size_t smp_frame_count;
    mock_ble_frame ble_frames[MOCK_MAX_BLE_FRAMES];
    size_t ble_frame_count;
    int lora_ready;
    int lora_fail;
    int lora_calls;
    int lora_ok_count;
    mock_lora_frame lora_frames[MOCK_MAX_LORA_FRAMES];
    size_t lora_frame_count;
    uint8_t storage[MOCK_STORAGE_MAX];
    size_t storage_len;
    int storage_present;
    int storage_fail_read;
    int storage_fail_write;
    int storage_writes;
    mock_storage_slot storage_slots[MOCK_MAX_STORAGE_SLOTS];
    int random_fail;
    uint32_t rand_state;
} mock_hal;

void mock_hal_install_pal(void);
void mock_hal_init(mock_hal *m, popopx_hal *hal);
void mock_hal_clear_transmissions(mock_hal *m);
void mock_hal_advance(mock_hal *m, uint64_t delta_ms);
void mock_hal_clear_storage(mock_hal *m);
mock_storage_slot *mock_hal_find_storage_slot(mock_hal *m, const char *key);

#ifdef __cplusplus
}
#endif

#endif /* DUAL_MOCK_HAL_H */
