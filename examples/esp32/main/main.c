/*
 * PECS thermostat reference - application entry.
 *
 * Boot order: NVS, bare-metal PAL (esp_random + esp_timer), device identity,
 * control loop task, signed-OTA policy, credential report, on-device Noise
 * session proof, D2D router on the UART1 bench link, UART0 console.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdint.h>

#include "sdkconfig.h"

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include "app_ble_mobile.h"
#include "app_console.h"
#include "app_identity.h"
#include "app_interop.h"
#include "app_ota.h"
#include "link_uart.h"
#include "popopx/pecs.h"
#include "popopx/secure_storage.h"
#include "session_demo.h"
#include "thermostat.h"

static const char *TAG = "pecs-app";

/* Kept off the (small) app_main stack: routes + rx queue live inside. */
static popopx_router g_router;

/* The console task and the BLE mobile bridge keep references after
 * app_main returns, so the identity and its signer are file-scope. */
static popopx_identity g_id;
static popopx_signer g_signer;

static int pal_entropy(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    esp_fill_random(buf, len);
    return 0;
}

static uint64_t pal_time_ms(void *ctx)
{
    (void)ctx;
    return (uint64_t)(esp_timer_get_time() / 1000);
}

static void thermostat_task(void *arg)
{
    thermostat *t = (thermostat *)arg;

    for (;;) {
        thermostat_tick(t);
        vTaskDelay(pdMS_TO_TICKS(500));
    }
}

static esp_err_t nvs_bringup(void)
{
    esp_err_t err = nvs_flash_init();

    if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
        err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    return err;
}

void app_main(void)
{
    thermostat *t;
    int rc;

    ESP_LOGI(TAG, "PECS thermostat reference, PECS v1.0");

    ESP_ERROR_CHECK(nvs_bringup());
    popopx_pal_baremetal_set_entropy(pal_entropy, NULL);
    popopx_pal_baremetal_set_time(pal_time_ms, NULL);
    popopx_pal_set(popopx_pal_baremetal());

    if (app_identity_init(&g_id) != ESP_OK) {
        ESP_LOGE(TAG, "identity bring-up failed");
        return;
    }
    popopx_signer_software(&g_signer, &g_id);

    t = thermostat_create();
    if (!t) {
        ESP_LOGE(TAG, "thermostat bring-up failed");
        return;
    }
    if (xTaskCreate(thermostat_task, "thermostat", 4096, t, 5, NULL) != pdPASS)
        ESP_LOGE(TAG, "cannot start control loop");

    ESP_ERROR_CHECK(app_ota_init());
    app_ota_status();
    app_identity_report_credential(&g_id);

    rc = pecs_bench_session(&g_id);
    if (rc == 0)
        ESP_LOGI(TAG, "on-device Noise XX session proof: OK");
    else
        ESP_LOGE(TAG, "on-device Noise XX session proof failed at %d", rc);

    popopx_router_init(&g_router, popopx_node_id(g_id.pub));
#if CONFIG_APP_INTEROP_ROLE
    /* The interop task is the only router owner and pumps UART itself. */
    if (link_uart_start_no_rx(&g_router) != ESP_OK)
#else
    if (link_uart_start(&g_router) != ESP_OK)
#endif
        ESP_LOGW(TAG, "bench link unavailable; console still works");

    if (app_interop_start(&g_router, &g_id) != POPOPX_OK)
        ESP_LOGE(TAG, "interop engine failed to start");
    if (app_ble_mobile_start(&g_id, &g_signer) != POPOPX_OK)
        ESP_LOGE(TAG, "BLE mobile bridge failed to start");

    app_console_start(&g_id, t);
    ESP_LOGI(TAG, "ready");
}
