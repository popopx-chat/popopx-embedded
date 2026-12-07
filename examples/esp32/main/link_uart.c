/*
 * PECS thermostat reference - D2D bench link over UART1.
 *
 * Wire format: u16 LE length followed by the complete PECS D2D frame.
 * Frames are forwarded between the router and the UART byte stream
 * unchanged; encrypt/decrypt happens above this link.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <string.h>

#include "driver/uart.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "link_uart.h"

static const char *TAG = "pecs-link";
#define LINK_UART UART_NUM_1

static popopx_router *g_router;

static int uart_link_send(void *ctx, const uint8_t *frame, size_t len)
{
    uint8_t prefix[2];

    (void)ctx;
    if (len > PECS_MAX_FRAME_SIZE)
        return -1;
    prefix[0] = (uint8_t)(len & 0xff);
    prefix[1] = (uint8_t)(len >> 8);
    if (uart_write_bytes(LINK_UART, (const char *)prefix, 2) != 2)
        return -1;
    return uart_write_bytes(LINK_UART, (const char *)frame, len) == (int)len
               ? 0
               : -1;
}

static void link_rx_task(void *arg)
{
    uint8_t prefix[2];
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    popopx_router *router = (popopx_router *)arg;

    for (;;) {
        int n = uart_read_bytes(LINK_UART, prefix, 2, portMAX_DELAY);
        size_t len;
        int rc;

        if (n != 2)
            continue;
        len = (size_t)prefix[0] | ((size_t)prefix[1] << 8);
        if (len < PECS_D2D_HEADER_SIZE || len > sizeof(frame)) {
            ESP_LOGW(TAG, "dropping malformed length %u", (unsigned)len);
            continue;
        }
        n = uart_read_bytes(LINK_UART, frame, len, portMAX_DELAY);
        if (n != (int)len)
            continue;
        rc = popopx_router_handle(router, 0, frame, len);
        if (rc != POPOPX_OK)
            ESP_LOGD(TAG, "router refused frame (%d)", rc);
    }
}

static esp_err_t link_uart_install(popopx_router *router)
{
    const uart_config_t cfg = {
        .baud_rate = 115200,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    esp_err_t err;

    if (!router)
        return ESP_ERR_INVALID_ARG;
    g_router = router;
    err = uart_driver_install(LINK_UART, 2048, 2048, 0, NULL, 0);
    if (err != ESP_OK)
        return err;
    ESP_ERROR_CHECK(uart_param_config(LINK_UART, &cfg));
    ESP_ERROR_CHECK(uart_set_pin(LINK_UART, CONFIG_APP_LINK_UART_TX,
                                 CONFIG_APP_LINK_UART_RX, UART_PIN_NO_CHANGE,
                                 UART_PIN_NO_CHANGE));
    if (popopx_router_link_set(router, 0, uart_link_send, NULL) != POPOPX_OK)
        return ESP_ERR_INVALID_STATE;
    ESP_LOGI(TAG, "D2D bench link on UART1 (tx=%d rx=%d, 115200)",
             CONFIG_APP_LINK_UART_TX, CONFIG_APP_LINK_UART_RX);
    return ESP_OK;
}

esp_err_t link_uart_start(popopx_router *router)
{
    esp_err_t err = link_uart_install(router);

    if (err != ESP_OK)
        return err;
    if (!xTaskCreate(link_rx_task, "pecs_link", 4096, router, 5, NULL))
        return ESP_ERR_NO_MEM;
    return ESP_OK;
}

esp_err_t link_uart_start_no_rx(popopx_router *router)
{
    return link_uart_install(router);
}

void link_uart_pump(popopx_router *router)
{
    static uint8_t hdr[2];
    static size_t hdr_len;
    static size_t need;
    static uint8_t frame[PECS_MAX_FRAME_SIZE];
    static size_t fill;
    uint8_t b;

    while (uart_read_bytes(LINK_UART, &b, 1, 0) == 1) {
        if (hdr_len < 2) {
            hdr[hdr_len++] = b;
            if (hdr_len == 2) {
                need = (size_t)hdr[0] | ((size_t)hdr[1] << 8);
                fill = 0;
                if (need < PECS_D2D_HEADER_SIZE || need > sizeof(frame))
                    hdr_len = 0;
            }
            continue;
        }
        frame[fill++] = b;
        if (fill == need) {
            (void)popopx_router_handle(router, 0, frame, fill);
            hdr_len = 0;
        }
    }
}
