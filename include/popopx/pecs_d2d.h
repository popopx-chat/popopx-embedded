/*
 * PECS v1.0 - D2D frame format and multi-hop router.
 *
 * Frame layout (little-endian):
 *   off  size  field
 *   0    1     'P'
 *   1    1     'X'
 *   2    1     version (1)
 *   3    1     type (1 = DATA, 2 = CONTROL)
 *   4    1     flags (bit0 = ENCRYPTED)
 *   5    1     ttl
 *   6    2     reserved (0)
 *   8    8     src node id
 *   16   8     dst node id (all-ones = broadcast)
 *   24   8     seq (session transport sequence when ENCRYPTED)
 *   32   2     payload length
 *   34   N     payload (ciphertext||tag when ENCRYPTED)
 *
 * When a frame is encrypted the 34-byte header is passed to
 * popopx_session_seal/open as AEAD associated data with the TTL field
 * (offset 5) zeroed on both ends: routers decrement TTL in flight, so the
 * live TTL byte cannot be authenticated. Everything else in the header is
 * bound to the ciphertext. Routers only ever read the header; relay nodes
 * cannot decrypt end-to-end payloads.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_D2D_H
#define POPOPX_PECS_D2D_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/pecs_config.h"
#include "popopx/pecs_ringbuf.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PECS_FRAME_DATA 1u
#define PECS_FRAME_CONTROL 2u
#define PECS_FRAME_FLAG_ENCRYPTED 0x01u

typedef struct popopx_d2d_frame {
    uint8_t type;
    uint8_t flags;
    uint8_t ttl;
    uint64_t src;
    uint64_t dst;
    uint64_t seq;
    uint16_t payload_len;
    const uint8_t *payload;
} popopx_d2d_frame;

/* Serialize a 34-byte header. Returns the header size (34) or 0 on error. */
size_t popopx_d2d_header_write(uint8_t hdr[PECS_D2D_HEADER_SIZE],
                               const popopx_d2d_frame *frame);
/* Parse and validate a complete frame. payload points into buf. */
int popopx_d2d_parse(popopx_d2d_frame *frame, const uint8_t *buf, size_t len);

/* Link transmit callback: return 0 on success. */
typedef int (*popopx_link_send)(void *ctx, const uint8_t *frame, size_t len);

typedef struct popopx_route {
    uint64_t dst;
    uint8_t link;
    uint8_t metric;
    uint8_t used;
} popopx_route;

typedef struct popopx_router {
    uint64_t self_id;
    popopx_link_send links[PECS_MAX_LINKS];
    void *link_ctx[PECS_MAX_LINKS];
    popopx_route routes[PECS_MAX_ROUTES];
    uint8_t rx_store[PECS_RX_QUEUE_BYTES];
    popopx_pktring rx;
} popopx_router;

void popopx_router_init(popopx_router *r, uint64_t self_id);
int popopx_router_link_set(popopx_router *r, uint8_t link, popopx_link_send send,
                           void *ctx);
/* Insert/update a route; keeps the lowest metric per destination. */
int popopx_router_route_add(popopx_router *r, uint64_t dst, uint8_t link,
                            uint8_t metric);
int popopx_router_route_del(popopx_router *r, uint64_t dst);
const popopx_route *popopx_router_route_find(const popopx_router *r,
                                             uint64_t dst);

/* Process one received frame from link in_link (-1 = local injection).
 * Frames addressed to us (or broadcast) are queued on the RX ring; others are
 * forwarded with the TTL decremented (local injection starts the hop budget
 * unchanged), never back out of the ingress link. */
int popopx_router_handle(popopx_router *r, int in_link, const uint8_t *frame,
                         size_t len);

/* Pop one complete frame addressed to us. */
int popopx_router_poll(popopx_router *r, uint8_t *out, size_t cap, size_t *len);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_D2D_H */
