/*
 * PECS v1.1 - RP2040 UART bench link.
 *
 * High-level API on the bare-metal PAL: hardware RNG for entropy, the 64-bit
 * microsecond timer for ticks, a RAM credential store, and a UART1 transport
 * (2-byte little-endian length + one complete D2D frame per packet).
 * Console output goes over UART0; the link uses UART1 (GP4/GP5).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <stdio.h>
#include <string.h>

#include "hardware/gpio.h"
#include "hardware/uart.h"
#include "pico/rand.h"
#include "pico/stdlib.h"

#include "popopx/pecs_pal.h"
#include "popopx/popopx.h"

#define LINK_UART uart1
#define LINK_TX_PIN 4
#define LINK_RX_PIN 5

typedef struct uart_link {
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
static popopx g_peers;

static int uart_send(void *ctx, uint8_t link, const uint8_t *frame, size_t len)
{
    (void)ctx;
    (void)link;
    if (len == 0 || len > PECS_MAX_FRAME_SIZE)
        return -1;
    uart_putc_raw(LINK_UART, (char)(len & 0xff));
    uart_putc_raw(LINK_UART, (char)(len >> 8));
    uart_write_blocking(LINK_UART, frame, len);
    return 0;
}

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
        (void)popopx_transport_receive(&g_peers, 1, u->frame, u->fill);
        u->hdr_len = 0;
    }
}

static void uart_pump(void)
{
    while (uart_is_readable(LINK_UART))
        rx_byte(&g_link, (uint8_t)uart_getc(LINK_UART));
}

static int rp_entropy(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    while (len) {
        uint32_t v = get_rand_32();
        size_t n = len < sizeof(v) ? len : sizeof(v);

        memcpy(buf, &v, n);
        buf += n;
        len -= n;
    }
    return 0;
}

static uint64_t rp_time_ms(void *ctx)
{
    (void)ctx;
    return time_us_64() / 1000u;
}

static void drain_events(void)
{
    popopx_event ev;

    while (popopx_poll(&g_peers, &ev) == POPOPX_OK &&
           ev.type != POPOPX_EVENT_NONE) {
        switch (ev.type) {
        case POPOPX_EVENT_PEER_UP:
            printf("peer up: %016llx\n", (unsigned long long)ev.peer);
            break;
        case POPOPX_EVENT_PEER_DOWN:
            printf("peer down: %016llx\n", (unsigned long long)ev.peer);
            break;
        case POPOPX_EVENT_MESSAGE:
            printf("msg [%s] %u bytes\n", ev.topic,
                   (unsigned)ev.payload_len);
            break;
        default:
            break;
        }
    }
}

int main(void)
{
    popopx_config cfg;

    stdio_init_all();
    popopx_pal_baremetal_set_entropy(rp_entropy, NULL);
    popopx_pal_baremetal_set_time(rp_time_ms, NULL);
    popopx_pal_set(popopx_pal_baremetal());

    uart_init(LINK_UART, 115200);
    gpio_set_function(LINK_TX_PIN, GPIO_FUNC_UART);
    gpio_set_function(LINK_RX_PIN, GPIO_FUNC_UART);

    g_tx.send = uart_send;
    g_tx.ctx = &g_link;
    popopx_memstore_init(&g_memstore, &g_storage);

    if (popopx_identity_generate(&g_identity) != POPOPX_OK) {
        printf("entropy failure\n");
        return 0;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &g_identity;
    cfg.transport = &g_tx;
    cfg.storage = &g_storage;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    cfg.link = 1;
    if (popopx_init(&g_peers, &cfg) != POPOPX_OK) {
        printf("popopx_init failed\n");
        return 0;
    }
    (void)popopx_subscribe(&g_peers, "demo");
    printf("pecs rp2040 demo: node %016llx\n",
           (unsigned long long)popopx_node_id(g_identity.pub));

    for (;;) {
        uart_pump();
        drain_events();
        sleep_ms(10);
    }
}
