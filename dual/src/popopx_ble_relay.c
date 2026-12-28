/*
 * popopx_ble_relay implementation.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/popopx_ble_relay.h"

#include <string.h>

void popopx_ble_relay_config_default(popopx_relay_config *cfg)
{
    popopx_relay_config_default(cfg);
}

void popopx_ble_relay_init(popopx_ble_relay *br, const popopx_relay_config *cfg)
{
    if (!br)
        return;
    memset(br, 0, sizeof(*br));
    popopx_relay_init(&br->relay, cfg);
}

void popopx_ble_relay_set_link(popopx_ble_relay *br, uint8_t link, int up)
{
    if (!br || link >= POPOPX_BLE_RELAY_MAX_LINKS)
        return;
    if (up)
        br->active_links |= (1u << link);
    else
        br->active_links &= ~(1u << link);
}

uint32_t popopx_ble_relay_active_links(const popopx_ble_relay *br)
{
    return br ? br->active_links : 0u;
}

size_t popopx_ble_relay_link_count(const popopx_ble_relay *br)
{
    uint32_t mask;
    size_t n = 0;

    if (!br)
        return 0;
    mask = br->active_links & POPOPX_BLE_RELAY_ALL_LINKS;
    while (mask != 0u) {
        n += (size_t)(mask & 1u);
        mask >>= 1;
    }
    return n;
}

void popopx_ble_relay_reset_stats(popopx_ble_relay *br)
{
    if (br)
        memset(&br->stats, 0, sizeof(br->stats));
}

typedef struct relay_forward_ctx {
    popopx_ble_relay *br;
    uint8_t source_link;
    popopx_ble_relay_send_fn send_cb;
    void *send_ctx;
    uint64_t sent;
} relay_forward_ctx;

static int relay_forward_to_links(void *ctx, const uint8_t *frame, size_t len)
{
    relay_forward_ctx *fc = (relay_forward_ctx *)ctx;
    uint8_t i;
    int ok = 0;

    for (i = 0; i < POPOPX_BLE_RELAY_MAX_LINKS; i++) {
        uint32_t bit = 1u << i;
        if ((fc->br->active_links & bit) == 0u)
            continue;
        if (i == fc->source_link)
            continue;
        fc->br->stats.send_attempts++;
        if (fc->send_cb(fc->send_ctx, i, frame, len) == 0) {
            ok = 1;
            fc->sent++;
        } else {
            fc->br->stats.send_failures++;
        }
    }
    return ok ? 0 : -1;
}

popopx_ble_relay_result popopx_ble_relay_ingest(
    popopx_ble_relay *br, uint8_t source_link, const uint8_t *frame,
    size_t len, uint64_t now_ms, popopx_ble_relay_local_fn local_cb,
    void *local_ctx, popopx_ble_relay_send_fn send_cb, void *send_ctx)
{
    relay_forward_ctx fc;
    popopx_relay_result rr;
    uint32_t targets;

    if (!br || !frame || len == 0 || source_link >= POPOPX_BLE_RELAY_MAX_LINKS)
        return POPOPX_BLE_RELAY_DROPPED_MALFORMED;
    if (local_cb) {
        (void)local_cb(local_ctx, source_link, frame, len);
        br->stats.local_delivered++;
    }
    targets = br->active_links & ~(1u << source_link) &
              POPOPX_BLE_RELAY_ALL_LINKS;
    if (targets == 0u) {
        br->stats.no_target++;
        return POPOPX_BLE_RELAY_NO_TARGET;
    }
    if (!send_cb)
        return POPOPX_BLE_RELAY_DROPPED_MALFORMED;
    fc.br = br;
    fc.source_link = source_link;
    fc.send_cb = send_cb;
    fc.send_ctx = send_ctx;
    fc.sent = 0;
    rr = popopx_relay_ingest(&br->relay, frame, len, now_ms,
                             relay_forward_to_links, &fc);
    switch (rr) {
    case POPOPX_RELAY_FORWARDED:
        br->stats.forwarded++;
        return POPOPX_BLE_RELAY_FORWARDED;
    case POPOPX_RELAY_DROPPED_TTL:
        br->stats.dropped_ttl++;
        return POPOPX_BLE_RELAY_DROPPED_TTL;
    case POPOPX_RELAY_DROPPED_DUPLICATE:
        br->stats.dropped_duplicate++;
        return POPOPX_BLE_RELAY_DROPPED_DUPLICATE;
    default:
        br->stats.dropped_malformed++;
        return POPOPX_BLE_RELAY_DROPPED_MALFORMED;
    }
}
