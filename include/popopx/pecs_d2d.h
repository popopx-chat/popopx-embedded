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
#include "popopx/secure_storage.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PECS_FRAME_DATA 1u
#define PECS_FRAME_CONTROL 2u
#define PECS_FRAME_FLAG_ENCRYPTED 0x01u
#define PECS_FRAME_FLAG_REKEY 0x02u

/* Route advertisement carried inside a CONTROL payload (wire-compatible
 * extension, v1.2):
 *   [0]=82 ('R') [1]=version(1) [2]=count(>=1)
 *   count x { dst u64 LE, metric u8 }   (9 bytes per entry)
 * Entry 0 is always the sender itself with metric 0 (first-hop learning).
 *
 * v1.2.1 signed adverts (version 2) append a trailer:
 *   [3+9n] origin Ed25519 pubkey (32) || signature (64)
 * The signature covers
 *   label(32, zero padded) || 0x52 || 0x02 || count ||
 *   dst_0(8 LE) .. dst_{n-1} || origin_pub
 * Metrics are excluded so relays can bump them with TTL. Signature
 * verification ties the frame source to the claimed origin; v1 adverts
 * (and v2 adverts from unknown origins) only produce notice-level routes.
 * A signer-equipped router sends the v2 frame first, then a v1 copy for
 * mixed meshes with pre-v1.2.1 nodes. */
#define PECS_CTRL_ROUTE_ADVERTISE 82u
#define PECS_ADVERT_VERSION 1u
#define PECS_ADVERT_VERSION_SIGNED 2u
#define PECS_ADVERT_HEADER_SIZE 3u
#define PECS_ADVERT_ENTRY_SIZE 9u
#define PECS_ADVERT_SIGN_LABEL "POPOPX-PECS-ADVERT-v2"
#define PECS_ADVERT_SIGN_LABEL_SIZE 32u
#define PECS_ADVERT_TRAILER_SIZE 96u /* origin pub (32) || sig (64)      */
#define PECS_ADVERT_MAX_ENTRIES (PECS_MAX_ROUTES + 1)
#define PECS_ADVERT_MAX_PAYLOAD_V2                                    \
    (PECS_ADVERT_HEADER_SIZE +                                        \
     PECS_ADVERT_ENTRY_SIZE * PECS_ADVERT_MAX_ENTRIES +               \
     PECS_ADVERT_TRAILER_SIZE)
#define PECS_ADVERT_SIGNED_MSG_MAX \
    (PECS_ADVERT_SIGN_LABEL_SIZE + 3 + 8 * PECS_ADVERT_MAX_ENTRIES + 32)

/* v2 sending and verification are compiled out when a frame cannot hold
 * the maximum v2 payload. */
#define PECS_ADVERT_V2_ENABLED                                       \
    (PECS_MAX_FRAME_SIZE >=                                          \
     PECS_D2D_HEADER_SIZE + PECS_ADVERT_MAX_PAYLOAD_V2)

/* Route origin classes. STATIC routes come from popopx_router_route_add()
 * and never age; TRUSTED routes are backed by an advert signed by the
 * pinned advert issuer; ADVERT routes are v1 or merely self-signed
 * (notice level) and may be superseded by any TRUSTED advert. */
#define PECS_ROUTE_KIND_STATIC 0u
#define PECS_ROUTE_KIND_ADVERT 1u
#define PECS_ROUTE_KIND_TRUSTED 2u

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
    uint64_t seen_ms; /* last liveness evidence; 0 = warm-up pending      */
    uint8_t link;
    uint8_t metric;
    uint8_t kind; /* PECS_ROUTE_KIND_*                                  */
    uint8_t used;
} popopx_route;

/* v1.2 runtime counters. Cumulative since popopx_router_init. */
typedef struct popopx_router_stats {
    uint32_t routes_used;
    uint32_t rx_frames;
    uint32_t forwarded;
    uint32_t dropped_ttl;
    uint32_t dropped_noroute;
    uint32_t dropped_full;
    uint32_t dropped_dup;
    uint32_t dropped_malformed;
    uint32_t adverts_sent;
    uint32_t adverts_recv;
    uint32_t adverts_relayed;
    /* v1.2.1 */
    uint32_t adverts_rate_limited; /* dropped by the per-link window     */
    uint32_t adverts_sig_rejected; /* source mismatch or bad signature   */
    uint32_t adverts_trusted;      /* signed by the pinned issuer        */
    uint32_t routes_expired;       /* purged by popopx_router_tick()     */
} popopx_router_stats;

typedef struct popopx_router {
    uint64_t self_id;
    popopx_link_send links[PECS_MAX_LINKS];
    void *link_ctx[PECS_MAX_LINKS];
    uint8_t n_links;
    popopx_route routes[PECS_MAX_ROUTES];
    uint8_t overflow_policy;
    uint64_t adv_seq;
    uint64_t last_advert_ms;
    const popopx_signer *adv_signer;
    uint8_t adv_signer_ed[PECS_ED25519_PUB_LEN];
    uint8_t adv_signer_set;
    uint8_t adv_trusted_ed[PECS_ED25519_PUB_LEN];
    uint8_t adv_trusted_set;
    struct {
        uint64_t win_start;
        uint32_t count;
    } adv_rate[PECS_MAX_LINKS];
    uint64_t now_ms;
    struct {
        uint64_t src;
        uint64_t seq;
        uint8_t used;
    } dedup[PECS_BCAST_DEDUP_SLOTS];
    uint8_t dedup_next;
    popopx_router_stats stats;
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

/* popopx_router_handle() with an explicit monotonic clock. The plain
 * variant uses the timestamp recorded by popopx_router_tick(). now_ms == 0
 * disables the per-link advert rate limit. */
int popopx_router_handle_at(popopx_router *r, int in_link,
                            const uint8_t *frame, size_t len, uint64_t now_ms);

/* Age learned routes: non-STATIC routes without liveness evidence within
 * PECS_ROUTE_ADVERTISE_LIFETIME_MS are purged (routes_expired++). Routes
 * seen before the first tick warm up instead of expiring. Also records
 * now_ms for popopx_router_handle(); now_ms == 0 is a no-op. */
int popopx_router_tick(popopx_router *r, uint64_t now_ms);

/* Sign outgoing adverts (v2) with signer; NULL reverts to v1-only adverts.
 * The public key is resolved here, so a broken signer fails at set time. */
int popopx_router_set_advert_signer(popopx_router *r,
                                    const popopx_signer *signer);

/* Pin the Ed25519 key whose signed adverts produce TRUSTED routes.
 * NULL clears the allowlist (every advert stays notice level). */
int popopx_router_set_advert_issuer(popopx_router *r,
                                    const uint8_t ed_pub[PECS_ED25519_PUB_LEN]);

/* Pop one complete frame addressed to us. */
int popopx_router_poll(popopx_router *r, uint8_t *out, size_t cap, size_t *len);

/* Broadcast an advert (self + used routes) on every configured link.
 * Rate-limited by PECS_ROUTE_ADVERTISE_MS against now_ms; returns
 * POPOPX_ERR_WAIT when not due or adverts are disabled (interval 0). */
int popopx_router_advertise(popopx_router *r, uint64_t now_ms);
/* PECS_QUEUE_DROP_NEWEST (default, lock-free SPSC) or PECS_QUEUE_DROP_OLDEST
 * (single-threaded router contract only). */
void popopx_router_set_overflow(popopx_router *r, uint8_t policy);
void popopx_router_get_stats(const popopx_router *r, popopx_router_stats *out);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_D2D_H */
