/*
 * popopx_relay: pure hardware relay for PopopxMeshKit BLE Mesh frames.
 * Forwards opaque payloads (including Noise ciphertext and blind relay
 * beacons) without plaintext parsing, decrements TTL, and keeps a bounded
 * packet_id replay ring to break flooding loops.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_RELAY_H
#define POPOPX_RELAY_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/popopx_mesh_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_RELAY_DEDUP_CAPACITY 256u
#define POPOPX_RELAY_DEFAULT_DEDUP_WINDOW_MS 30000u
#define POPOPX_RELAY_MAX_FRAME_BYTES 4096u

typedef struct popopx_relay_config {
    uint64_t dedup_window_ms; /* 0 -> 30000 ms */
    uint8_t max_ttl;          /* 0 -> 7; packets above are malformed */
} popopx_relay_config;

typedef enum popopx_relay_result {
    POPOPX_RELAY_FORWARDED = 0,
    POPOPX_RELAY_DROPPED_TTL = 1,
    POPOPX_RELAY_DROPPED_DUPLICATE = 2,
    POPOPX_RELAY_DROPPED_MALFORMED = 3
} popopx_relay_result;

typedef struct popopx_relay_entry {
    uint8_t used;
    uint32_t seq;
    uint64_t seen_ms;
    uint8_t packet_id[POPOPX_MESH_PACKET_ID_BYTES];
} popopx_relay_entry;

typedef struct popopx_relay_stats {
    uint64_t forwarded;
    uint64_t dropped_ttl;
    uint64_t dropped_duplicate;
    uint64_t dropped_malformed;
} popopx_relay_stats;

typedef struct popopx_relay {
    popopx_relay_config cfg;
    popopx_relay_entry entries[POPOPX_RELAY_DEDUP_CAPACITY];
    uint32_t next_seq;
    popopx_relay_stats stats;
    uint8_t out_scratch[POPOPX_RELAY_MAX_FRAME_BYTES];
} popopx_relay;

typedef int (*popopx_relay_forward_fn)(void *ctx, const uint8_t *frame,
                                       size_t len);

void popopx_relay_config_default(popopx_relay_config *cfg);
void popopx_relay_init(popopx_relay *relay, const popopx_relay_config *cfg);
void popopx_relay_reset(popopx_relay *relay);

/*
 * Decode one BLE Mesh frame, decrement TTL (1-hop budget), drop if TTL<=1 or
 * duplicate within the replay window, and hand the re-encoded frame to
 * forward(ctx, frame, len). Payload bytes are never interpreted.
 */
popopx_relay_result popopx_relay_ingest(popopx_relay *relay,
                                        const uint8_t *frame, size_t len,
                                        uint64_t now_ms,
                                        popopx_relay_forward_fn forward,
                                        void *ctx);
size_t popopx_relay_prune(popopx_relay *relay, uint64_t now_ms);
const popopx_relay_stats *popopx_relay_get_stats(const popopx_relay *relay);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_RELAY_H */
