/*
 * popopx_ble_relay: multi-link BLE blind relay built on popopx_relay.
 *
 * Every inbound frame is delivered to an optional local callback (for the
 * router) and then offered to the TTL/dedup blind relay for forwarding to
 * all active links except the source link. Payloads stay opaque.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_BLE_RELAY_H
#define POPOPX_BLE_RELAY_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/popopx_relay.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_BLE_RELAY_MAX_LINKS 4u
#define POPOPX_BLE_RELAY_ALL_LINKS 0x0Fu

typedef enum popopx_ble_relay_result {
    POPOPX_BLE_RELAY_FORWARDED = 0,
    POPOPX_BLE_RELAY_DROPPED_TTL = 1,
    POPOPX_BLE_RELAY_DROPPED_DUPLICATE = 2,
    POPOPX_BLE_RELAY_DROPPED_MALFORMED = 3,
    POPOPX_BLE_RELAY_NO_TARGET = 4
} popopx_ble_relay_result;

typedef struct popopx_ble_relay_stats {
    uint64_t local_delivered;
    uint64_t forwarded;
    uint64_t send_attempts;
    uint64_t send_failures;
    uint64_t dropped_ttl;
    uint64_t dropped_duplicate;
    uint64_t dropped_malformed;
    uint64_t no_target;
} popopx_ble_relay_stats;

typedef struct popopx_ble_relay {
    popopx_relay relay;
    uint32_t active_links;
    popopx_ble_relay_stats stats;
} popopx_ble_relay;

typedef int (*popopx_ble_relay_local_fn)(void *ctx, uint8_t source_link,
                                         const uint8_t *frame, size_t len);
typedef int (*popopx_ble_relay_send_fn)(void *ctx, uint8_t target_link,
                                        const uint8_t *frame, size_t len);

void popopx_ble_relay_config_default(popopx_relay_config *cfg);
void popopx_ble_relay_init(popopx_ble_relay *br, const popopx_relay_config *cfg);
void popopx_ble_relay_set_link(popopx_ble_relay *br, uint8_t link, int up);
uint32_t popopx_ble_relay_active_links(const popopx_ble_relay *br);
size_t popopx_ble_relay_link_count(const popopx_ble_relay *br);
void popopx_ble_relay_reset_stats(popopx_ble_relay *br);

/*
 * Ingest a frame received on source_link (0..POPOPX_BLE_RELAY_MAX_LINKS-1).
 * local_cb (optional) always sees the untouched inbound frame first; the
 * relay forwards a TTL-decremented copy to every other active link through
 * send_cb when TTL > 1 and the packet_id is not a live duplicate.
 */
popopx_ble_relay_result popopx_ble_relay_ingest(
    popopx_ble_relay *br, uint8_t source_link, const uint8_t *frame,
    size_t len, uint64_t now_ms, popopx_ble_relay_local_fn local_cb,
    void *local_ctx, popopx_ble_relay_send_fn send_cb, void *send_ctx);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_BLE_RELAY_H */
