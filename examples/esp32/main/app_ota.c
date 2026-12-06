/*
 * PECS thermostat reference - signed OTA integration.
 *
 * Flow: popopx_ota_begin() pins the publisher and checks the anti-rollback
 * version, the image is streamed through popopx_ota_update() into the next
 * OTA partition with esp_ota_write(), and only a successful
 * popopx_ota_finish() allows esp_ota_set_boot_partition(). A tampered image
 * never becomes bootable.
 *
 * The transport that delivers header + image bytes (HTTPS, BLE, UART) is
 * application specific; call app_ota_install() once both are available.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <string.h>

#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "nvs.h"

#include "app_ota.h"
#include "popopx/pecs.h"

static const char *TAG = "pecs-ota";
#define OTA_NVS_NAMESPACE "pecs"
static uint8_t g_publisher[32];
static int g_enabled;

static int hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int parse_hex32(const char *hex, uint8_t out[32])
{
    size_t i;

    if (!hex || strlen(hex) != 64)
        return 0;
    for (i = 0; i < 32; i++) {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);

        if (hi < 0 || lo < 0)
            return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

static uint32_t stored_image_version(void)
{
    nvs_handle_t h;
    uint32_t v = 0;

    if (nvs_open(OTA_NVS_NAMESPACE, NVS_READONLY, &h) == ESP_OK) {
        (void)nvs_get_u32(h, "ota_ver", &v);
        nvs_close(h);
    }
    return v;
}

static void store_image_version(uint32_t v)
{
    nvs_handle_t h;

    if (nvs_open(OTA_NVS_NAMESPACE, NVS_READWRITE, &h) == ESP_OK) {
        if (nvs_set_u32(h, "ota_ver", v) == ESP_OK)
            (void)nvs_commit(h);
        nvs_close(h);
    }
}

esp_err_t app_ota_init(void)
{
    g_enabled = parse_hex32(CONFIG_APP_OTA_PUBLISHER_PUB_HEX, g_publisher);
    if (g_enabled)
        ESP_LOGI(TAG, "publisher pinned; OTA installation enabled");
    else
        ESP_LOGW(TAG, "no OTA publisher pinned (CONFIG_APP_OTA_PUBLISHER_"
                      "PUB_HEX) - installation disabled");
    return ESP_OK;
}

int app_ota_enabled(void)
{
    return g_enabled;
}

esp_err_t app_ota_install(const uint8_t *header, size_t header_len,
                          const uint8_t *image, size_t image_len)
{
    popopx_ota_verifier verifier;
    const esp_partition_t *target;
    esp_ota_handle_t handle = 0;
    uint32_t current_version;
    size_t off = 0;
    int rc;

    if (!g_enabled)
        return ESP_ERR_NOT_SUPPORTED;
    if (!header || header_len != PECS_OTA_HEADER_SIZE || !image)
        return ESP_ERR_INVALID_ARG;

    current_version = stored_image_version();
    rc = popopx_ota_begin(&verifier, header, header_len, current_version,
                          g_publisher);
    if (rc != POPOPX_OK) {
        ESP_LOGE(TAG, "envelope refused (%d)", rc);
        return ESP_ERR_INVALID_VERSION;
    }
    if (image_len != verifier.header.image_len) {
        ESP_LOGE(TAG, "image length %u != declared %u",
                 (unsigned)image_len,
                 (unsigned)verifier.header.image_len);
        return ESP_ERR_INVALID_SIZE;
    }
    target = esp_ota_get_next_update_partition(NULL);
    if (!target) {
        ESP_LOGE(TAG, "no update partition");
        return ESP_ERR_NOT_FOUND;
    }
    if (esp_ota_begin(target, image_len, &handle) != ESP_OK) {
        ESP_LOGE(TAG, "esp_ota_begin failed");
        return ESP_FAIL;
    }
    while (off < image_len) {
        size_t chunk = image_len - off;

        if (chunk > 4096)
            chunk = 4096;
        rc = popopx_ota_update(&verifier, image + off, chunk);
        if (rc != POPOPX_OK) {
            ESP_LOGE(TAG, "stream refused (%d)", rc);
            esp_ota_abort(handle);
            return ESP_FAIL;
        }
        if (esp_ota_write(handle, image + off, chunk) != ESP_OK) {
            ESP_LOGE(TAG, "flash write failed");
            esp_ota_abort(handle);
            return ESP_FAIL;
        }
        off += chunk;
    }
    rc = popopx_ota_finish(&verifier);
    if (rc != POPOPX_OK) {
        ESP_LOGE(TAG, "hash/signature verification failed (%d)", rc);
        esp_ota_abort(handle);
        return ESP_ERR_INVALID_CRC;
    }
    if (esp_ota_end(handle) != ESP_OK) {
        ESP_LOGE(TAG, "esp_ota_end failed");
        return ESP_FAIL;
    }
    if (esp_ota_set_boot_partition(target) != ESP_OK) {
        ESP_LOGE(TAG, "cannot switch boot partition");
        return ESP_FAIL;
    }
    store_image_version(verifier.header.image_version);
    ESP_LOGI(TAG, "image %lu verified into '%s'; reboot to apply",
             (unsigned long)verifier.header.image_version, target->label);
    return ESP_OK;
}

void app_ota_status(void)
{
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *next = esp_ota_get_next_update_partition(NULL);
    const esp_app_desc_t *app = esp_app_get_description();

    ESP_LOGI(TAG, "slot=%s app=%s ota_min_version=%lu publisher=%s",
             running ? running->label : "?",
             app ? app->version : "?",
             (unsigned long)stored_image_version(),
             g_enabled ? "pinned" : "absent");
    ESP_LOGI(TAG, "next update slot: %s", next ? next->label : "none");
}
