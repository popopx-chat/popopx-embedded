/*
 * ESP32 (ESP-IDF) HAL implementation:
 *   - Wi-Fi / Ethernet netif online state (esp_netif)
 *   - NimBLE GATT peripheral carrying PopopxMeshKit wire frames on the
 *     phone-compatible single characteristic B7C1D4E2 (Write, Write Without
 *     Response, Notify) with explicit scan-response/GAP name POPOPX-RELAY
 *   - asynchronous GATT RX: mbuf copied once into a preallocated slot, then
 *     delivered by a dedicated worker task (never on the NimBLE host stack)
 *   - mbedTLS SMP envelope uplink with optional phone-native 61-byte carrier
 *   - SNTP epoch time when the station/ethernet netif is online (0 otherwise,
 *     so the router falls back to its monotonic clock)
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
#define POPOPX_HAL_ESP32_MAX_BLE_LINKS 4u
#define POPOPX_HAL_ESP32_LORA_FRAME_MAX 233u
#define POPOPX_HAL_ESP32_CA_PEM_MAX 16384u

#define POPOPX_HAL_ESP32_LORA_TRANSPORT_NONE 0u
#define POPOPX_HAL_ESP32_LORA_TRANSPORT_UART 1u
#define POPOPX_HAL_ESP32_LORA_TRANSPORT_SPI 2u

#define POPOPX_HAL_ESP32_DEFAULT_SMP_CONNECT_TIMEOUT_MS 1000u
#define POPOPX_HAL_ESP32_DEFAULT_SMP_READ_TIMEOUT_MS 500u
#define POPOPX_HAL_ESP32_DEFAULT_SMP_WRITE_TIMEOUT_MS 1000u

#define POPOPX_HAL_ESP32_SMP_QUEUE_DEPTH 4u
#define POPOPX_HAL_ESP32_SMP_WORKER_STACK 8192u
#define POPOPX_HAL_ESP32_BLE_RX_QUEUE_DEPTH 8u
#define POPOPX_HAL_ESP32_BLE_RX_WORKER_STACK 32768u
#define POPOPX_HAL_ESP32_BRIDGE_KEY_LEN 32u

typedef struct popopx_hal_esp32_config {
    char nvs_namespace[POPOPX_HAL_ESP32_NVS_NAMESPACE_MAX];
    char smp_host[POPOPX_HAL_ESP32_SMP_HOST_MAX];
    uint16_t smp_port; /* 0 -> 443 */
    /* NUL-terminated PEM roots for the SMP TLS relay; required unless
     * smp_allow_insecure is set. The HAL copies the string on creation. */
    const char *smp_ca_pem;
    uint8_t smp_allow_insecure;
    uint8_t enable_ble;
    /* Non-blocking SMP connect/read/write timeouts. 0 selects the defaults
     * (1000 / 500 / 1000 ms). The default single attempt is bounded to
     * 2500 ms, inside the router's 3000 ms BLE fallback window. */
    uint32_t smp_connect_timeout_ms;
    uint32_t smp_read_timeout_ms;
    uint32_t smp_write_timeout_ms;
    /* Optional static X25519 sender private key for the phone-native 61-byte
     * public bridge carrier. All-zero disables smp_send_public_native() with
     * POPOPX_HAL_ERR_UNSUPPORTED; legacy public bridge sends are unaffected. */
    uint8_t bridge_sender_private_key[POPOPX_HAL_ESP32_BRIDGE_KEY_LEN];
    /* Optional external LoRa (Meshtastic) bridge node over UART or SPI.
     * Disabled by default; when enabled, lora_ready/lora_send are wired to
     * popopx_lora_bridge PLB1 frames and received frames are delivered through
     * popopx_hal_esp32_set_lora_rx_cb(). */
    uint8_t lora_enable;
    uint8_t lora_transport; /* 0 none, 1 UART, 2 SPI */
    uint8_t lora_uart_port; /* 0..2, default 1 */
    int lora_uart_tx_gpio;
    int lora_uart_rx_gpio;
    uint32_t lora_uart_baud; /* 0 -> 115200 */
    int lora_spi_mosi_gpio;
    int lora_spi_miso_gpio;
    int lora_spi_sclk_gpio;
    int lora_spi_cs_gpio;
    uint32_t lora_spi_clock_hz; /* 0 -> 1000000 */
} popopx_hal_esp32_config;

typedef struct popopx_hal_esp32 popopx_hal_esp32;

typedef void (*popopx_hal_esp32_rx_cb)(void *ctx, const uint8_t *frame,
                                       size_t len);
typedef void (*popopx_hal_esp32_rx_link_cb)(void *ctx, uint8_t link,
                                            const uint8_t *frame, size_t len);
typedef void (*popopx_hal_esp32_lora_rx_cb)(void *ctx, const uint8_t *frame,
                                            size_t len);
typedef void (*popopx_hal_esp32_smp_ack_cb)(void *ctx, uint16_t status,
                                            const char *shared_msg_id);

void popopx_hal_esp32_config_default(popopx_hal_esp32_config *cfg);
popopx_hal_esp32 *popopx_hal_esp32_new(const popopx_hal_esp32_config *cfg);
void popopx_hal_esp32_delete(popopx_hal_esp32 *handle);

/* NimBLE host-task stack and mbedTLS requirements:
 *   CONFIG_BT_NIMBLE_HOST_TASK_STACK_SIZE >= 16384 (default stack is only
 *   4096; router decode no longer runs there, but NimBLE + logging needs
 *   headroom), and CONFIG_MBEDTLS_CHACHAPOLY_C, CONFIG_MBEDTLS_CHACHA20_C,
 *   CONFIG_MBEDTLS_POLY1305_C, CONFIG_MBEDTLS_HKDF_C = y.
 * The HAL itself includes mbedtls/net_sockets.h explicitly; no -include
 * compiler workaround is required. */
int popopx_hal_esp32_start(popopx_hal_esp32 *handle);
int popopx_hal_esp32_start_ble(popopx_hal_esp32 *handle);
int popopx_hal_esp32_bind(popopx_hal *hal, popopx_hal_esp32 *handle);

/* Optional station-mode bring-up helper; applications with their own Wi-Fi
 * manager can skip this and simply bring up the default STA netif. */
int popopx_hal_esp32_wifi_connect(popopx_hal_esp32 *handle, const char *ssid,
                                  const char *password);
/* Registers the asynchronous GATT RX callback. It runs on the HAL's
 * dedicated BLE RX worker task, never on the NimBLE host task; frame is
 * valid only for the duration of the callback. */
void popopx_hal_esp32_set_rx_callback(popopx_hal_esp32 *handle,
                                      popopx_hal_esp32_rx_cb cb, void *ctx);
/* Link-aware GATT RX callback; runs on the BLE RX worker task and takes
 * precedence over the legacy callback. link is 0..3 (matching the active
 * mask bit) and frame is valid only during the callback. */
void popopx_hal_esp32_set_rx_link_callback(popopx_hal_esp32 *handle,
                                           popopx_hal_esp32_rx_link_cb cb,
                                           void *ctx);
/* Registers the asynchronous LoRa RX callback; frame is one validated PLB1
 * frame and is valid only during the callback. */
void popopx_hal_esp32_set_lora_rx_cb(popopx_hal_esp32 *handle,
                                     popopx_hal_esp32_lora_rx_cb cb,
                                     void *ctx);
/* Active BLE link bitmask (bit N corresponds to link N). */
uint32_t popopx_hal_esp32_ble_link_mask(const popopx_hal_esp32 *handle);
/* Send one opaque notification to a single active BLE link. */
int popopx_hal_esp32_ble_send_link(popopx_hal_esp32 *handle, uint8_t link,
                                   const uint8_t *data, size_t len);
/* Registers the SMP ACK/downlink callback invoked by the background TLS
 * worker after a response frame's header and CRC32 have been validated.
 * Applications typically forward status == 0 ACKs to
 * popopx_transport_router_on_smp_ack() for BRIDGED -> DELIVERED. */
void popopx_hal_esp32_set_smp_ack_cb(popopx_hal_esp32 *handle,
                                     popopx_hal_esp32_smp_ack_cb cb,
                                     void *ctx);

/* Number of GATT writes dropped because the bounded RX slot pool (depth 4)
 * was momentarily full. */
uint32_t popopx_hal_esp32_ble_rx_drops(const popopx_hal_esp32 *handle);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_HAL_ESP32_H */
