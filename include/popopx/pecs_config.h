/*
 * PECS v1.0 - Popopx Embedded Communication Standard
 * Resource configuration macros. Every macro can be overridden at build time
 * (compiler -D flags or a project-wide config header included first).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_CONFIG_H
#define POPOPX_PECS_CONFIG_H

/* ---- Version ----------------------------------------------------------- */
#define PECS_VERSION_MAJOR 1
#define PECS_VERSION_MINOR 2
#define PECS_VERSION_PATCH 1
#define PECS_VERSION_STRING "1.2.1"

/* ---- Wire sizes (normative, do not tune) ------------------------------- */
#define PECS_NODE_ID_LEN 8          /* truncated SHA-256 of Ed25519 pubkey   */
#define PECS_HASH_LEN 32            /* SHA-256                               */
#define PECS_AEAD_TAG_LEN 16        /* Poly1305 tag                          */
#define PECS_AEAD_KEY_LEN 32
#define PECS_AEAD_NONCE_LEN 12
#define PECS_SESSION_SEQ_LEN 8      /* explicit transport sequence (LE u64)  */
#define PECS_D2D_HEADER_SIZE 34     /* magic(2) ver(1) type(1) flags(1)      */
                                    /* ttl(1) rsv(2) src(8) dst(8) seq(8)    */
                                    /* plen(2)                               */
#define PECS_ED25519_PUB_LEN 32
#define PECS_ED25519_SIG_LEN 64
#define PECS_BIND_PACKET_LEN 97     /* 0xb7 | ed_pub(32) | sig(64)           */

/* ---- Credential layout ------------------------------------------------- */
#define PECS_CRED_MAGIC0 'P'
#define PECS_CRED_MAGIC1 'C'
#define PECS_CRED_VERSION 1
/* Fixed part 0..96 (label_len byte included), then label, then signature. */
#define PECS_CRED_HEADER_SIZE 97
#define PECS_CRED_MAX_LABEL 32
#define PECS_CRED_MAX_SIZE \
    (PECS_CRED_HEADER_SIZE + PECS_CRED_MAX_LABEL + PECS_ED25519_SIG_LEN)

/* Capability bits carried by a credential. */
#define PECS_CAP_MESSAGE (1u << 0) /* send/receive encrypted messages      */
#define PECS_CAP_ROUTE (1u << 1)   /* act as a forwarding node             */
#define PECS_CAP_RELAY (1u << 2)   /* accept multi-hop traffic             */
#define PECS_CAP_PAIR (1u << 3)    /* issue pairing credentials            */

/* ---- Tunables ---------------------------------------------------------- */
#ifndef PECS_MAX_FRAME_SIZE
#define PECS_MAX_FRAME_SIZE 1024
#endif

#ifndef PECS_MAX_PAYLOAD
#define PECS_MAX_PAYLOAD (PECS_MAX_FRAME_SIZE - PECS_D2D_HEADER_SIZE)
#endif

/* Largest plaintext a D2D encrypted frame can carry:
 * frame = header + seq(8) + ct + tag(16). */
#ifndef PECS_MAX_ENCRYPTED_PAYLOAD
#define PECS_MAX_ENCRYPTED_PAYLOAD \
    (PECS_MAX_PAYLOAD - PECS_SESSION_SEQ_LEN - PECS_AEAD_TAG_LEN)
#endif

#ifndef PECS_RX_QUEUE_BYTES
#define PECS_RX_QUEUE_BYTES 8192
#endif

#ifndef PECS_MAX_ROUTES
#define PECS_MAX_ROUTES 16
#endif

#ifndef PECS_MAX_LINKS
#define PECS_MAX_LINKS 4
#endif

/* Anti-replay sliding window, in frames. Fixed at 64 (one u64 bitmap). */
#ifndef PECS_REPLAY_WINDOW
#define PECS_REPLAY_WINDOW 64
#endif

#ifndef PECS_NOISE_MAX_HS_PAYLOAD
#define PECS_NOISE_MAX_HS_PAYLOAD 256
#endif

#ifndef PECS_MAX_TTL
#define PECS_MAX_TTL 16
#endif

/* High-level API bounds (v1.1). */
#ifndef PECS_MAX_PEERS
#define PECS_MAX_PEERS 4
#endif

#ifndef PECS_TOPIC_MAX
#define PECS_TOPIC_MAX 32
#endif

#ifndef PECS_CRL_MAX_ENTRIES
#define PECS_CRL_MAX_ENTRIES 16
#endif

/* ---- v1.2 hardening tunables ------------------------------------------- */

/* Route advertisement cadence in milliseconds; 0 disables periodic adverts. */
#ifndef PECS_ROUTE_ADVERTISE_MS
#define PECS_ROUTE_ADVERTISE_MS 30000
#endif

/* Learned-route lifetime in milliseconds; popopx_router_tick() purges
 * non-STATIC routes not refreshed within this window. 0 disables aging.
 * Keep at least twice the advert interval so a lost advert does not
 * expire a live path. */
#ifndef PECS_ROUTE_ADVERTISE_LIFETIME_MS
#define PECS_ROUTE_ADVERTISE_LIFETIME_MS 90000
#endif

/* Per-ingress-link advert rate limit: at most PECS_ADVERT_RATE_MAX adverts
 * are accepted from one link per PECS_ADVERT_RATE_WINDOW_MS; the excess is
 * dropped before signature verification. */
#ifndef PECS_ADVERT_RATE_WINDOW_MS
#define PECS_ADVERT_RATE_WINDOW_MS 1000
#endif

#ifndef PECS_ADVERT_RATE_MAX
#define PECS_ADVERT_RATE_MAX 8
#endif

/* Sliding broadcast dedup table size (round-robin, linear scan). */
#ifndef PECS_BCAST_DEDUP_SLOTS
#define PECS_BCAST_DEDUP_SLOTS 16
#endif

/* Queue overflow policy. DROP_OLDEST is only valid on the router's
 * single-threaded contract; the default keeps the lock-free SPSC ring. */
#define PECS_QUEUE_DROP_NEWEST 0
#define PECS_QUEUE_DROP_OLDEST 1
#ifndef PECS_QUEUE_OVERFLOW_POLICY
#define PECS_QUEUE_OVERFLOW_POLICY PECS_QUEUE_DROP_NEWEST
#endif

/* Maximum trusted publisher keys accepted by one OTA begin call. */
#ifndef PECS_OTA_MAX_PUBLISHERS
#define PECS_OTA_MAX_PUBLISHERS 4
#endif

/* Old-key frames tolerated after a rekey switch (both directions). */
#ifndef PECS_REKEY_TOMBSTONE_FRAMES
#define PECS_REKEY_TOMBSTONE_FRAMES 16
#endif

/* Persisted consumed-pairing-challenge ring size (replay defence that
 * survives reboot on devices without an RTC). */
#ifndef PECS_PAIR_REPLAY_SLOTS
#define PECS_PAIR_REPLAY_SLOTS 4
#endif

/* Broadcast destination node id. */
#define PECS_NODE_BROADCAST ((uint64_t)0xFFFFFFFFFFFFFFFFULL)

/* Wire-format lock: the values below are part of the frozen v1 wire contract
 * and mirrored in generated/pecs_constants.json. Compile-time gates make an
 * accidental edit fail every build instead of silently diverging. */
#if defined(__cplusplus)
static_assert(PECS_D2D_HEADER_SIZE == 34, "frozen D2D header size");
static_assert(PECS_BIND_PACKET_LEN == 97, "frozen identity bind size");
static_assert(PECS_CRED_HEADER_SIZE == 97, "frozen credential header size");
static_assert(PECS_CRED_MAX_SIZE == 193, "frozen credential max size");
static_assert((PECS_RX_QUEUE_BYTES & (PECS_RX_QUEUE_BYTES - 1)) == 0,
              "PECS_RX_QUEUE_BYTES must be a power of two");
static_assert(PECS_BCAST_DEDUP_SLOTS >= 1, "dedup table needs a slot");
static_assert(PECS_OTA_MAX_PUBLISHERS >= 1, "need a publisher slot");
#else
_Static_assert(PECS_D2D_HEADER_SIZE == 34, "frozen D2D header size");
_Static_assert(PECS_BIND_PACKET_LEN == 97, "frozen identity bind size");
_Static_assert(PECS_CRED_HEADER_SIZE == 97, "frozen credential header size");
_Static_assert(PECS_CRED_MAX_SIZE == 193, "frozen credential max size");
_Static_assert((PECS_RX_QUEUE_BYTES & (PECS_RX_QUEUE_BYTES - 1)) == 0,
               "PECS_RX_QUEUE_BYTES must be a power of two");
_Static_assert(PECS_BCAST_DEDUP_SLOTS >= 1, "dedup table needs a slot");
_Static_assert(PECS_OTA_MAX_PUBLISHERS >= 1, "need a publisher slot");
#endif

#endif /* POPOPX_PECS_CONFIG_H */
