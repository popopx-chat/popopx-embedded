/*
 * popopx_relay implementation (pure blind hardware relay).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/popopx_relay.h"

#include <string.h>

void popopx_relay_config_default(popopx_relay_config *cfg)
{
    if (!cfg)
        return;
    cfg->dedup_window_ms = POPOPX_RELAY_DEFAULT_DEDUP_WINDOW_MS;
    cfg->max_ttl = POPOPX_MESH_HOP_TTL_MAX;
}

void popopx_relay_init(popopx_relay *relay, const popopx_relay_config *cfg)
{
    if (!relay)
        return;
    memset(relay, 0, sizeof(*relay));
    popopx_relay_config_default(&relay->cfg);
    if (cfg) {
        if (cfg->dedup_window_ms)
            relay->cfg.dedup_window_ms = cfg->dedup_window_ms;
        relay->cfg.max_ttl = cfg->max_ttl ? cfg->max_ttl
                                          : POPOPX_MESH_HOP_TTL_MAX;
        if (relay->cfg.max_ttl > POPOPX_MESH_HOP_TTL_MAX)
            relay->cfg.max_ttl = POPOPX_MESH_HOP_TTL_MAX;
    }
}

void popopx_relay_reset(popopx_relay *relay)
{
    popopx_relay_config cfg;
    if (!relay)
        return;
    cfg = relay->cfg;
    popopx_relay_init(relay, &cfg);
}

static int entry_is_live(const popopx_relay *relay,
                         const popopx_relay_entry *e, uint64_t now_ms)
{
    uint64_t age;
    if (!e->used)
        return 0;
    age = now_ms >= e->seen_ms ? now_ms - e->seen_ms : 0;
    return age < relay->cfg.dedup_window_ms;
}

size_t popopx_relay_prune(popopx_relay *relay, uint64_t now_ms)
{
    size_t removed = 0;
    size_t i;
    if (!relay)
        return 0;
    for (i = 0; i < POPOPX_RELAY_DEDUP_CAPACITY; i++) {
        if (relay->entries[i].used &&
            !entry_is_live(relay, &relay->entries[i], now_ms)) {
            relay->entries[i].used = 0;
            removed++;
        }
    }
    return removed;
}

static int seen_before(popopx_relay *relay,
                       const uint8_t id[POPOPX_MESH_PACKET_ID_BYTES],
                       uint64_t now_ms)
{
    size_t i;
    for (i = 0; i < POPOPX_RELAY_DEDUP_CAPACITY; i++) {
        popopx_relay_entry *e = &relay->entries[i];
        if (!entry_is_live(relay, e, now_ms)) {
            if (e->used)
                e->used = 0;
            continue;
        }
        if (memcmp(e->packet_id, id, POPOPX_MESH_PACKET_ID_BYTES) == 0)
            return 1;
    }
    return 0;
}

static void note_seen(popopx_relay *relay,
                      const uint8_t id[POPOPX_MESH_PACKET_ID_BYTES],
                      uint64_t now_ms)
{
    size_t i;
    int free_idx = -1;
    int oldest_idx = -1;
    uint32_t oldest_seq = 0;

    for (i = 0; i < POPOPX_RELAY_DEDUP_CAPACITY; i++) {
        popopx_relay_entry *e = &relay->entries[i];
        if (!e->used) {
            if (free_idx < 0)
                free_idx = (int)i;
            continue;
        }
        if (!entry_is_live(relay, e, now_ms)) {
            e->used = 0;
            if (free_idx < 0)
                free_idx = (int)i;
            continue;
        }
        if (oldest_idx < 0 || e->seq < oldest_seq) {
            oldest_idx = (int)i;
            oldest_seq = e->seq;
        }
    }
    if (free_idx < 0)
        free_idx = oldest_idx;
    if (free_idx < 0)
        return;
    relay->entries[free_idx].used = 1;
    relay->entries[free_idx].seq = ++relay->next_seq;
    relay->entries[free_idx].seen_ms = now_ms;
    memcpy(relay->entries[free_idx].packet_id, id,
           POPOPX_MESH_PACKET_ID_BYTES);
}

popopx_relay_result popopx_relay_ingest(popopx_relay *relay,
                                        const uint8_t *frame, size_t len,
                                        uint64_t now_ms,
                                        popopx_relay_forward_fn forward,
                                        void *ctx)
{
    popopx_mesh_packet pkt;
    popopx_mesh_packet out_pkt;
    uint8_t packet_id[POPOPX_MESH_PACKET_ID_BYTES];
    size_t out_len = 0;
    int rc;

    if (!relay || !frame || len == 0 || !forward) {
        if (relay)
            relay->stats.dropped_malformed++;
        return POPOPX_RELAY_DROPPED_MALFORMED;
    }
    rc = popopx_mesh_packet_decode(frame, len, &pkt);
    if (rc != POPOPX_MESH_OK) {
        relay->stats.dropped_malformed++;
        return POPOPX_RELAY_DROPPED_MALFORMED;
    }
    if (pkt.ttl <= 1u) {
        relay->stats.dropped_ttl++;
        return POPOPX_RELAY_DROPPED_TTL;
    }
    if (pkt.ttl > relay->cfg.max_ttl) {
        relay->stats.dropped_malformed++;
        return POPOPX_RELAY_DROPPED_MALFORMED;
    }
    if (popopx_mesh_packet_id(&pkt, packet_id) != POPOPX_MESH_OK) {
        relay->stats.dropped_malformed++;
        return POPOPX_RELAY_DROPPED_MALFORMED;
    }
    if (seen_before(relay, packet_id, now_ms)) {
        relay->stats.dropped_duplicate++;
        return POPOPX_RELAY_DROPPED_DUPLICATE;
    }
    out_pkt = pkt;
    out_pkt.ttl = (uint8_t)(pkt.ttl - 1u);
    rc = popopx_mesh_packet_encode(&out_pkt, 0, relay->out_scratch,
                                   sizeof(relay->out_scratch), &out_len);
    if (rc != POPOPX_MESH_OK) {
        relay->stats.dropped_malformed++;
        return POPOPX_RELAY_DROPPED_MALFORMED;
    }
    if (forward(ctx, relay->out_scratch, out_len) != 0) {
        relay->stats.dropped_malformed++;
        return POPOPX_RELAY_DROPPED_MALFORMED;
    }
    note_seen(relay, packet_id, now_ms);
    relay->stats.forwarded++;
    return POPOPX_RELAY_FORWARDED;
}

const popopx_relay_stats *popopx_relay_get_stats(const popopx_relay *relay)
{
    return relay ? &relay->stats : NULL;
}
