/*
 * STM32 portable HAL adapter: no ST HAL dependency, board code supplies the ops.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_HAL_STM32_H
#define POPOPX_HAL_STM32_H

#include "popopx/hal.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_HAL_STM32_DEFAULT_FLASH_BASE 0x080E0000u
#define POPOPX_HAL_STM32_DEFAULT_FLASH_SIZE 16384u
#define POPOPX_HAL_STM32_FLASH_SLOT_COUNT 2u
#define POPOPX_HAL_STM32_FLASH_SLOT_BYTES 8192u

/*
 * Board bring-up fills this table. Any NULL member degrades to the default
 * stub for that capability (offline, unsupported, or zero clock).
 */
typedef struct popopx_hal_stm32_ops {
    /* Monotonic tick in milliseconds (SysTick/HAL_GetTick wrapper). */
    uint64_t (*millis)(void *ctx);
    /* Wall clock in epoch milliseconds (RTC/SNTP wrapper). */
    uint64_t (*wall_time_ms)(void *ctx);
    /* Hardware RNG/DRBG wrapper. */
    int (*random_bytes)(void *ctx, uint8_t *out, size_t len);
    /* External network module (e.g. Wi-Fi/Ethernet/cellular AT modem) state. */
    int (*modem_is_online)(void *ctx);
    int (*modem_send)(void *ctx, const char *recipient_fp,
                      const uint8_t *data, size_t len);
    /* BLE controller/link (MCU BLE stack or companion module) state. */
    int (*ble_ready)(void *ctx);
    int (*ble_send)(void *ctx, const uint8_t *data, size_t len);
    /* Raw internal/external Flash read/write used by the NVS-like key store. */
    int (*flash_read)(void *ctx, uint32_t address, uint8_t *out, size_t len);
    int (*flash_write)(void *ctx, uint32_t address, const uint8_t *data,
                       size_t len);
} popopx_hal_stm32_ops;

typedef struct popopx_hal_stm32_binding {
    const popopx_hal_stm32_ops *ops;
    void *ctx;
    uint32_t flash_base;
    uint32_t flash_region_size;
} popopx_hal_stm32_binding;

/* Returns the all-stub ops table (useful as a safe default). */
const popopx_hal_stm32_ops *popopx_hal_stm32_stub_ops(void);

/*
 * Bind an ops table. NULL ops selects the stub table. A zero flash_base or
 * flash_region_size selects the defaults. The binding must outlive the hal.
 */
void popopx_hal_stm32_init(popopx_hal_stm32_binding *binding,
                           const popopx_hal_stm32_ops *ops, void *ctx,
                           uint32_t flash_base, uint32_t flash_region_size);

/* Produces the generic HAL view backed by the binding. */
void popopx_hal_stm32_bind(popopx_hal *hal,
                           popopx_hal_stm32_binding *binding);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_HAL_STM32_H */
