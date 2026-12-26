/*
 * ESP32 (ESP-IDF) HAL implementation:
 *   - Wi-Fi / Ethernet netif online state (esp_netif)
 *   - NimBLE GATT peripheral carrying PopopxMeshKit wire frames
 *   - mbedTLS SMP envelope uplink
 *   - NVS persistent outbox storage
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_HAL_ESP32_H
#define POPOPX_HAL_ESP32_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/hal.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_HAL_ESP32_NVS_NAMESPACE_MAX 16u
#define POPOPX_HAL_ESP32_SMP_HOST_MAX 128u
#define POPOPX_HAL_ESP32_MAX_BLE_FRAME 2048u

typedef struct popopx_hal_esp32_config {
    char nvs_namespace[POPOPX_HAL_ESP32_NVS_NAMESPACE_MAX];
    char smp_host[POPOPX_HAL_ESP32_SMP_HOST_MAX];
    uint16_t smp_port; /* 0 -> 443 */
    /* NUL-terminated PEM roots for the SMP TLS relay; required unless
     * smp_allow_insecure is set. */
    const char *smp_ca_pem;
    uint8_t smp_allow_insecure;
    uint8_t enable_ble;
} popopx_hal_esp32_config;

typedef struct popopx_hal_esp32 popopx_hal_esp32;

typedef void (*popopx_hal_esp32_rx_cb)(void *ctx, const uint8_t *frame,
                                       size_t len);

void popopx_hal_esp32_config_default(popopx_hal_esp32_config *cfg);
popopx_hal_esp32 *popopx_hal_esp32_new(const popopx_hal_esp32_config *cfg);
void popopx_hal_esp32_delete(popopx_hal_esp32 *handle);

/* Starts the NimBLE peripheral (when enable_ble is set). */
int popopx_hal_esp32_start(popopx_hal_esp32 *handle);
int popopx_hal_esp32_start_ble(popopx_hal_esp32 *handle);
int popopx_hal_esp32_bind(popopx_hal *hal, popopx_hal_esp32 *handle);

/* Optional station-mode bring-up helper; applications with their own Wi-Fi
 * manager can skip this and simply bring up the default STA netif. */
int popopx_hal_esp32_wifi_connect(popopx_hal_esp32 *handle, const char *ssid,
                                  const char *password);
void popopx_hal_esp32_set_rx_callback(popopx_hal_esp32 *handle,
                                      popopx_hal_esp32_rx_cb cb, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_HAL_ESP32_H */
