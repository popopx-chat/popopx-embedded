/*
 * PECS dual-node interop task (ESP32-S3).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "sdkconfig.h"

#include "app_interop.h"

#if CONFIG_APP_INTEROP_ROLE

#include <stdint.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "pecs_interop.h"

#include "link_uart.h"

static const char *TAG = "pecs-itp";
static pecs_itp g_itp;
static popopx_router *g_router;

static void itp_log(void *ctx, const char *line)
{
    (void)ctx;
    ESP_LOGI(TAG, "%s", line);
}

static void itp_task(void *arg)
{
    (void)arg;
    for (;;) {
        link_uart_pump(g_router);
        pecs_itp_service(&g_itp,
                         (uint64_t)(esp_timer_get_time() / 1000));
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}

int app_interop_start(popopx_router *router, const popopx_identity *id)
{
    pecs_itp_cfg cfg;

    if (!router || !id)
        return POPOPX_ERR_ARG;
    g_router = router;
    cfg.router = router;
    cfg.identity = id;
    cfg.role = CONFIG_APP_INTEROP_ROLE;
    cfg.log = itp_log;
    cfg.log_ctx = NULL;
    if (pecs_itp_init(&g_itp, &cfg) != POPOPX_OK)
        return POPOPX_ERR_STATE;
    if (xTaskCreate(itp_task, "pecs-itp", 4096, NULL, 4, NULL) != pdPASS)
        return POPOPX_ERR_FULL;
    ESP_LOGI(TAG, "%s",
             CONFIG_APP_INTEROP_ROLE == PECS_ITP_ROLE_INITIATOR
                 ? "role initiator"
                 : "role responder");
    return POPOPX_OK;
}

#else /* !CONFIG_APP_INTEROP_ROLE */

int app_interop_start(popopx_router *router, const popopx_identity *id)
{
    (void)router;
    (void)id;
    return POPOPX_OK;
}

#endif
