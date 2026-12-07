/*
 * PECS v1.1 - nRF52840 (Zephyr) UART bench link.
 *
 * Brings up the high-level API with a RAM credential store and a polling
 * UART transport: 2-byte little-endian length prefix + one complete D2D
 * frame per packet. The board console (UART0) stays free for logging.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/drivers/uart.h>
#include <zephyr/kernel.h>

#include "popopx/pecs_pal.h"
#include "popopx/popopx.h"
#include "popopx/secure_storage.h"

#include "app_ble_mobile.h"

#if CONFIG_APP_INTEROP_ROLE
#include "pecs_interop.h"
#endif

#define LINK_UART DEVICE_DT_GET(DT_NODELABEL(uart1))

typedef struct uart_link {
    const struct device *uart;
    uint8_t hdr[2];
    size_t hdr_len;
    size_t need;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    size_t fill;
} uart_link;

static uart_link g_link;
static popopx_transport g_tx;
static popopx_memstore g_memstore;
static popopx_storage g_storage;
static popopx_identity g_identity;
static popopx_signer g_signer;
#if !CONFIG_APP_INTEROP_ROLE
static popopx g_peers;
#endif

static int uart_send(void *ctx, uint8_t link, const uint8_t *frame, size_t len)
{
    uart_link *u = (uart_link *)ctx;

    (void)link;
    if (len == 0 || len > PECS_MAX_FRAME_SIZE)
        return -1;
    uart_poll_out(u->uart, (uint8_t)(len & 0xff));
    uart_poll_out(u->uart, (uint8_t)(len >> 8));
    for (size_t i = 0; i < len; i++)
        uart_poll_out(u->uart, frame[i]);
    return 0;
}

#if CONFIG_APP_INTEROP_ROLE
static popopx_router g_itp_router;
static pecs_itp g_itp;

static int itp_uart_send(void *ctx, const uint8_t *frame, size_t len)
{
    (void)ctx;
    return uart_send(&g_link, 0, frame, len);
}

static void itp_log(void *ctx, const char *line)
{
    (void)ctx;
    printk("%s\n", line);
}
#endif

static void rx_byte(uart_link *u, uint8_t b)
{
    if (u->hdr_len < 2) {
        u->hdr[u->hdr_len++] = b;
        if (u->hdr_len == 2) {
            u->need = (size_t)u->hdr[0] | ((size_t)u->hdr[1] << 8);
            u->fill = 0;
            if (u->need == 0 || u->need > PECS_MAX_FRAME_SIZE)
                u->hdr_len = 0; /* desync: wait for the next header */
        }
        return;
    }
    u->frame[u->fill++] = b;
    if (u->fill == u->need) {
#if CONFIG_APP_INTEROP_ROLE
        (void)popopx_router_handle(&g_itp_router, 0, u->frame, u->fill);
#else
        (void)popopx_transport_receive(&g_peers, 1, u->frame, u->fill);
#endif
        u->hdr_len = 0;
    }
}

static void uart_pump(void)
{
    uint8_t c;

    while (uart_poll_in(g_link.uart, &c) == 0)
        rx_byte(&g_link, c);
}

#if !CONFIG_APP_INTEROP_ROLE
static void drain_events(void)
{
    popopx_event ev;

    while (popopx_poll(&g_peers, &ev) == POPOPX_OK &&
           ev.type != POPOPX_EVENT_NONE) {
        switch (ev.type) {
        case POPOPX_EVENT_PEER_UP:
            printk("peer up: %016llx\n", (unsigned long long)ev.peer);
            break;
        case POPOPX_EVENT_PEER_DOWN:
            printk("peer down: %016llx\n", (unsigned long long)ev.peer);
            break;
        case POPOPX_EVENT_MESSAGE:
            printk("msg [%s] %u bytes\n", ev.topic,
                   (unsigned)ev.payload_len);
            break;
        default:
            break;
        }
    }
}
#endif

int main(void)
{
#if !CONFIG_APP_INTEROP_ROLE
    popopx_config cfg;
#endif

    if (!device_is_ready(LINK_UART)) {
        printk("uart1 not ready\n");
        return 0;
    }
    popopx_pal_set(popopx_pal_zephyr());
    g_link.uart = LINK_UART;
    g_tx.send = uart_send;
    g_tx.ctx = &g_link;
    popopx_memstore_init(&g_memstore, &g_storage);

    if (popopx_identity_generate(&g_identity) != POPOPX_OK) {
        printk("entropy failure\n");
        return 0;
    }
    popopx_signer_software(&g_signer, &g_identity);
#if CONFIG_APP_INTEROP_ROLE
    {
        pecs_itp_cfg itp_cfg;

        popopx_router_init(&g_itp_router,
                           popopx_node_id(g_identity.pub));
        (void)popopx_router_link_set(&g_itp_router, 0, itp_uart_send,
                                     NULL);
        itp_cfg.router = &g_itp_router;
        itp_cfg.identity = &g_identity;
        itp_cfg.role = CONFIG_APP_INTEROP_ROLE;
        itp_cfg.log = itp_log;
        itp_cfg.log_ctx = NULL;
        if (pecs_itp_init(&g_itp, &itp_cfg) != POPOPX_OK) {
            printk("interop init failed\n");
            return 0;
        }
        printk("pecs nrf52 interop node %016llx role %d\n",
               (unsigned long long)popopx_node_id(g_identity.pub),
               CONFIG_APP_INTEROP_ROLE);
    }
#else
    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &g_identity;
    cfg.transport = &g_tx;
    cfg.storage = &g_storage;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    cfg.link = 1;
    if (popopx_init(&g_peers, &cfg) != POPOPX_OK) {
        printk("popopx_init failed\n");
        return 0;
    }
    (void)popopx_subscribe(&g_peers, "demo");
    printk("pecs nrf52 demo: node %016llx\n",
           (unsigned long long)popopx_node_id(g_identity.pub));
#endif

#if defined(CONFIG_APP_BLE_MOBILE)
    if (app_ble_mobile_start(&g_identity, &g_storage, &g_signer) !=
        POPOPX_OK)
        printk("BLE mobile bridge failed\n");
#endif

    for (;;) {
        uart_pump();
#if CONFIG_APP_INTEROP_ROLE
        pecs_itp_service(&g_itp, k_uptime_get());
#else
        drain_events();
#endif
#if defined(CONFIG_APP_BLE_MOBILE)
        app_ble_mobile_service();
#endif
        k_sleep(K_MSEC(10));
    }
}
