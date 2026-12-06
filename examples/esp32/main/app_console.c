/*
 * PECS thermostat reference - UART0 line console.
 *
 * A minimal read-eval-print loop over the USB-serial port, so the reference
 * firmware can be exercised without any cloud account:
 *
 *   pecs> status       temperature, setpoint, relay, node id, heap
 *   pecs> setpoint 21.5
 *   pecs> mode off
 *   pecs> identity     Ed25519 public key + node id
 *   pecs> credential   verify the provisioned credential
 *   pecs> session      run the Noise XX loopback proof
 *   pecs> ota-status   running / next OTA slot and anti-rollback floor
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "driver/uart.h"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "app_console.h"
#include "app_identity.h"
#include "app_ota.h"
#include "session_demo.h"

#define CONSOLE_UART UART_NUM_0
#define LINE_MAX 96

static const char *TAG = "pecs-con";
static const popopx_identity *g_id;
static thermostat *g_thermostat;

static void prompt(void)
{
    uart_write_bytes(CONSOLE_UART, "\r\npecs> ", 8);
}

static void print_hex(const uint8_t *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++)
        printf("%02x", b[i]);
}

static void cmd_status(void)
{
    printf("temp=%.1f C setpoint=%.1f C mode=%s relay=%s\r\n",
           (double)thermostat_current(g_thermostat),
           (double)thermostat_setpoint(g_thermostat),
           thermostat_mode_name(thermostat_mode_get(g_thermostat)),
           thermostat_relay_on(g_thermostat) ? "on" : "off");
    printf("node_id=%016llx free_heap=%u\r\n",
           (unsigned long long)popopx_node_id(g_id->pub),
           (unsigned)esp_get_free_heap_size());
}

static void cmd_setpoint(char *arg)
{
    char *end = NULL;
    double v;

    if (!arg) {
        printf("usage: setpoint <5..30>\r\n");
        return;
    }
    v = strtod(arg, &end);
    if (end == arg || *end != '\0' || v < 5.0 || v > 30.0) {
        printf("setpoint must be 5..30 C\r\n");
        return;
    }
    thermostat_set_setpoint(g_thermostat, (float)v);
    printf("setpoint=%.1f C\r\n", (double)thermostat_setpoint(g_thermostat));
}

static void cmd_mode(char *arg)
{
    if (arg && !strcmp(arg, "off")) {
        thermostat_set_mode(g_thermostat, THERMOSTAT_MODE_OFF);
    } else if (arg && !strcmp(arg, "auto")) {
        thermostat_set_mode(g_thermostat, THERMOSTAT_MODE_AUTO);
    } else {
        printf("usage: mode off|auto\r\n");
        return;
    }
    printf("mode=%s\r\n", thermostat_mode_name(thermostat_mode_get(g_thermostat)));
}

static void cmd_identity(void)
{
    printf("public=");
    print_hex(g_id->pub, 32);
    printf("\r\nnode_id=%016llx\r\n",
           (unsigned long long)popopx_node_id(g_id->pub));
}

static void cmd_session(void)
{
    int rc = pecs_bench_session(g_id);

    if (rc == 0)
        printf("session: m1..m3 + bind + sealed records OK\r\n");
    else
        printf("session: FAILED at step %d\r\n", -rc);
}

static void cmd_line(char *line)
{
    char *save = NULL;
    char *cmd = strtok_r(line, " \t", &save);
    char *arg = strtok_r(NULL, " \t", &save);

    if (!cmd)
        return;
    if (!strcmp(cmd, "help")) {
        printf("status setpoint <c> mode off|auto identity credential "
               "session ota-status\r\n");
    } else if (!strcmp(cmd, "status")) {
        cmd_status();
    } else if (!strcmp(cmd, "setpoint")) {
        cmd_setpoint(arg);
    } else if (!strcmp(cmd, "mode")) {
        cmd_mode(arg);
    } else if (!strcmp(cmd, "identity")) {
        cmd_identity();
    } else if (!strcmp(cmd, "credential")) {
        app_identity_report_credential(g_id);
    } else if (!strcmp(cmd, "session")) {
        cmd_session();
    } else if (!strcmp(cmd, "ota-status")) {
        app_ota_status();
    } else {
        printf("unknown command: %s (try help)\r\n", cmd);
    }
}

static void console_task(void *arg)
{
    char line[LINE_MAX];
    size_t len = 0;

    (void)arg;
    prompt();
    for (;;) {
        uint8_t c;
        int n = uart_read_bytes(CONSOLE_UART, &c, 1, portMAX_DELAY);

        if (n != 1)
            continue;
        if (c == '\r' || c == '\n') {
            if (len == 0)
                continue;
            line[len] = '\0';
            len = 0;
            cmd_line(line);
            prompt();
        } else if (c == 0x7f || c == 0x08) {
            if (len > 0) {
                len--;
                uart_write_bytes(CONSOLE_UART, "\b \b", 3);
            }
        } else if (c >= 0x20 && c < 0x7f) {
            if (len + 1 < sizeof(line)) {
                line[len++] = (char)c;
                uart_write_bytes(CONSOLE_UART, (const char *)&c, 1);
            }
        }
    }
}

void app_console_start(const popopx_identity *id, thermostat *t)
{
    const uart_config_t cfg = {
        .baud_rate = 115200,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };

    g_id = id;
    g_thermostat = t;
    ESP_ERROR_CHECK(uart_driver_install(CONSOLE_UART, 1024, 0, 0, NULL, 0));
    ESP_ERROR_CHECK(uart_param_config(CONSOLE_UART, &cfg));
    if (xTaskCreate(console_task, "pecs_con", 6144, NULL, 4, NULL) != pdPASS)
        ESP_LOGE(TAG, "cannot start console task");
}
