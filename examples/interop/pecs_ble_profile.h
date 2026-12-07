/*
 * PECS Mobile Profile v0.2 - portable BLE GATT bridge core.
 *
 * Shared by the NimBLE (ESP32-S3) and Zephyr (nRF52840) reference bridges
 * and unit-tested on the host by tests/test_ble_profile.c. The profile in
 * docs/{en,zh-Hans}/mobile-profile.md pins the behaviour modelled here:
 *
 *   - RX: byte-stream reassembly on the u16 LE length prefix with
 *     resynchronisation on an out-of-range prefix and a full reset on
 *     every connect / disconnect;
 *   - TX: a bounded queue of whole units (u16 prefix + one D2D frame)
 *     drained chunk-by-chunk with at most one notification in flight, so
 *     units never interleave and the queue never overflows;
 *   - provisioning mailbox: a bounded FIFO for Auth and CRL pushes, so a
 *     later write can never overwrite a push the application has not
 *     processed yet;
 *   - link: one phone at a time.
 *
 * Threading: the BLE stack delivers GATT writes and notification-complete
 * events on its own threads while send() runs on the application thread.
 * A platform mutex pair (pecs_ble_lock) guards the state shared by those
 * contexts; a profile built with NULL hooks is single-threaded (tests).
 * The TX pump is two-phase: it claims a chunk under the lock, releases it
 * and hands the chunk to the stack outside the lock, because a blocking
 * host call must never run while holding a lock that a stack callback may
 * itself need. A generation counter discards progress and late
 * completions from a previous link.
 */
#ifndef PECS_BLE_PROFILE_H
#define PECS_BLE_PROFILE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "popopx/pecs.h"
#include "popopx/pecs_revocation.h"

#ifdef __cplusplus
extern "C" {
#endif

/* One unit is transmitting while the second queues behind it. */
#define PECS_BLE_TX_SLOTS 2
/* Provisioning pushes: one being applied plus one pending. */
#define PECS_BLE_MAILBOX_SLOTS 2

#define PECS_BLE_MSG_AUTH 1
#define PECS_BLE_MSG_CRL 2

typedef struct pecs_ble_lock {
    void (*enter)(void *ctx);
    void (*exit)(void *ctx);
    void *ctx;
} pecs_ble_lock;

typedef struct pecs_ble_link {
    int active;
    uint16_t conn_id;
} pecs_ble_link;

typedef struct pecs_ble_rx {
    uint8_t hdr[2];
    size_t hdr_len;
    size_t need;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    size_t fill;
} pecs_ble_rx;

typedef struct pecs_ble_tx_unit {
    uint16_t len; /* 2-byte prefix + frame bytes */
    uint8_t data[2 + PECS_MAX_FRAME_SIZE];
} pecs_ble_tx_unit;

typedef struct pecs_ble_tx {
    pecs_ble_tx_unit slot[PECS_BLE_TX_SLOTS];
    size_t head;
    size_t count;
    size_t pos; /* bytes of slot[head] already handed to the stack */
    uint8_t in_flight;
    uint8_t sending; /* a chunk is being handed over outside the lock */
    uint32_t gen;    /* bumped on reset; stale progress is discarded */
} pecs_ble_tx;

typedef struct pecs_ble_mailbox_msg {
    uint8_t kind;
    uint16_t len;
    union {
        uint8_t auth[PECS_CRED_MAX_SIZE];
        uint8_t crl[PECS_CRL_MAX_SIZE];
    } data;
} pecs_ble_mailbox_msg;

typedef struct pecs_ble_mailbox {
    pecs_ble_mailbox_msg slot[PECS_BLE_MAILBOX_SLOTS];
    size_t head;
    size_t count;
} pecs_ble_mailbox;

typedef struct pecs_ble_profile {
    pecs_ble_lock lock;
    pecs_ble_link link;
    pecs_ble_rx rx;
    pecs_ble_tx tx;
    pecs_ble_mailbox mb;
} pecs_ble_profile;

/* Deliver one complete frame; non-zero drops it (the stream stays
 * aligned because the frame was already fully consumed). */
typedef int (*pecs_ble_rx_sink)(void *ctx, const uint8_t *frame, size_t len);
/* Hand one notification to the stack; non-zero aborts the attempt. */
typedef int (*pecs_ble_notify)(void *ctx, const uint8_t *data, size_t len);

static inline void pecs_ble_lock_enter(pecs_ble_profile *p)
{
    if (p->lock.enter)
        p->lock.enter(p->lock.ctx);
}

static inline void pecs_ble_lock_exit(pecs_ble_profile *p)
{
    if (p->lock.exit)
        p->lock.exit(p->lock.ctx);
}

static inline void pecs_ble_profile_init(pecs_ble_profile *p,
                                         void (*lock_enter)(void *ctx),
                                         void (*lock_exit)(void *ctx),
                                         void *lock_ctx)
{
    memset(p, 0, sizeof(*p));
    p->lock.enter = lock_enter;
    p->lock.exit = lock_exit;
    p->lock.ctx = lock_ctx;
}

/* ---- link: one phone at a time ---------------------------------------- */

/* Returns 1 when the connection becomes the active one, 0 when another
 * connection is already active (the caller must terminate the new one). */
static inline int pecs_ble_link_connect(pecs_ble_profile *p, uint16_t conn_id)
{
    int accepted = 0;

    pecs_ble_lock_enter(p);
    if (!p->link.active) {
        p->link.active = 1;
        p->link.conn_id = conn_id;
        accepted = 1;
    }
    pecs_ble_lock_exit(p);
    return accepted;
}

/* Returns 1 when the tracked connection went away, 0 for a stale event
 * (for example a rejected second connection that was terminated). */
static inline int pecs_ble_link_disconnect(pecs_ble_profile *p,
                                           uint16_t conn_id)
{
    int dropped = 0;

    pecs_ble_lock_enter(p);
    if (p->link.active && p->link.conn_id == conn_id) {
        p->link.active = 0;
        p->link.conn_id = 0;
        dropped = 1;
    }
    pecs_ble_lock_exit(p);
    return dropped;
}

static inline int pecs_ble_link_active(pecs_ble_profile *p, uint16_t *conn_id)
{
    int active;

    pecs_ble_lock_enter(p);
    active = p->link.active;
    if (active && conn_id)
        *conn_id = p->link.conn_id;
    pecs_ble_lock_exit(p);
    return active;
}

/* ---- RX: length-prefix reassembly ------------------------------------- */

/* Feed the bytes of one GATT write. Complete frames are delivered to
 * `sink`; an out-of-range prefix discards the accumulated partial unit and
 * the parser resynchronises on the next two bytes. */
static inline void pecs_ble_rx_feed(pecs_ble_profile *p, const uint8_t *buf,
                                    size_t len, pecs_ble_rx_sink sink,
                                    void *sink_ctx)
{
    pecs_ble_rx *rx = &p->rx;
    size_t i;

    if (!buf || len == 0)
        return;
    pecs_ble_lock_enter(p);
    for (i = 0; i < len; i++) {
        uint8_t b = buf[i];

        if (rx->hdr_len < 2) {
            rx->hdr[rx->hdr_len++] = b;
            if (rx->hdr_len == 2) {
                rx->need = (size_t)rx->hdr[0] | ((size_t)rx->hdr[1] << 8);
                rx->fill = 0;
                if (rx->need < PECS_D2D_HEADER_SIZE ||
                    rx->need > PECS_MAX_FRAME_SIZE)
                    rx->hdr_len = 0; /* desync: await the next prefix */
            }
        } else {
            rx->frame[rx->fill++] = b;
            if (rx->fill == rx->need) {
                if (sink)
                    (void)sink(sink_ctx, rx->frame, rx->fill);
                rx->hdr_len = 0;
            }
        }
    }
    pecs_ble_lock_exit(p);
}

/* ---- TX: bounded queue, one unit in flight, completion-driven --------- */

/* Queue one complete D2D frame; the 2-byte prefix is added here. The
 * frame is dropped with POPOPX_ERR_FULL when every slot is occupied. */
static inline int pecs_ble_tx_queue(pecs_ble_profile *p,
                                    const uint8_t *frame, size_t len)
{
    pecs_ble_tx *tx = &p->tx;
    pecs_ble_tx_unit *u;
    int rc = POPOPX_OK;

    if (!frame || len < PECS_D2D_HEADER_SIZE || len > PECS_MAX_FRAME_SIZE)
        return POPOPX_ERR_ARG;
    pecs_ble_lock_enter(p);
    if (tx->count >= PECS_BLE_TX_SLOTS) {
        rc = POPOPX_ERR_FULL;
    } else {
        u = &tx->slot[(tx->head + tx->count) % PECS_BLE_TX_SLOTS];
        u->data[0] = (uint8_t)(len & 0xff);
        u->data[1] = (uint8_t)(len >> 8);
        memcpy(u->data + 2, frame, len);
        u->len = (uint16_t)(len + 2);
        tx->count++;
    }
    pecs_ble_lock_exit(p);
    return rc;
}

/* Hand at most one chunk to `notify`. Safe to call from both the
 * application thread and a notification-complete callback: the chunk is
 * claimed under the lock, sent outside it, and the progress commit is
 * dropped when a reset bumped the generation in the meantime. */
static inline void pecs_ble_tx_pump(pecs_ble_profile *p, size_t chunk_max,
                                    pecs_ble_notify notify, void *ctx)
{
    pecs_ble_tx *tx = &p->tx;
    const uint8_t *data;
    size_t n = 0;
    uint32_t gen;
    int ok;

    if (!notify)
        return;
    if (chunk_max == 0)
        chunk_max = 20;
    pecs_ble_lock_enter(p);
    if (tx->in_flight || tx->sending || tx->count == 0) {
        pecs_ble_lock_exit(p);
        return;
    }
    if (tx->pos < 2) {
        /* The prefix opens every unit in its own notification. */
        data = tx->slot[tx->head].data;
        n = 2;
    } else {
        size_t remain = tx->slot[tx->head].len - tx->pos;

        n = remain < chunk_max ? remain : chunk_max;
        data = tx->slot[tx->head].data + tx->pos;
    }
    gen = tx->gen;
    tx->sending = 1;
    pecs_ble_lock_exit(p);

    ok = notify(ctx, data, n) == 0;

    pecs_ble_lock_enter(p);
    tx->sending = 0;
    if (ok && tx->gen == gen) {
        tx->pos += n;
        tx->in_flight = 1;
    }
    pecs_ble_lock_exit(p);
}

/* Report that the in-flight notification completed; the completed unit is
 * popped once its last chunk is done. A late completion after a reset is
 * ignored (in_flight is already clear). */
static inline void pecs_ble_tx_complete(pecs_ble_profile *p)
{
    pecs_ble_tx *tx = &p->tx;

    pecs_ble_lock_enter(p);
    if (tx->in_flight) {
        tx->in_flight = 0;
        if (tx->count > 0 && tx->pos >= tx->slot[tx->head].len) {
            tx->head = (tx->head + 1) % PECS_BLE_TX_SLOTS;
            tx->count--;
            tx->pos = 0;
        }
    }
    pecs_ble_lock_exit(p);
}

/* ---- provisioning mailbox --------------------------------------------- */

/* Enqueue one Auth or CRL push. POPOPX_ERR_FULL when the application has
 * not drained the previous pushes; the write must then be rejected. */
static inline int pecs_ble_mailbox_push(pecs_ble_profile *p, uint8_t kind,
                                        const uint8_t *data, size_t len)
{
    pecs_ble_mailbox *mb = &p->mb;
    pecs_ble_mailbox_msg *m;
    size_t cap;
    int rc = POPOPX_OK;

    if (!data || len == 0)
        return POPOPX_ERR_ARG;
    if (kind == PECS_BLE_MSG_AUTH)
        cap = PECS_CRED_MAX_SIZE;
    else if (kind == PECS_BLE_MSG_CRL)
        cap = PECS_CRL_MAX_SIZE;
    else
        return POPOPX_ERR_ARG;
    if (len > cap)
        return POPOPX_ERR_ARG;
    pecs_ble_lock_enter(p);
    if (mb->count >= PECS_BLE_MAILBOX_SLOTS) {
        rc = POPOPX_ERR_FULL;
    } else {
        m = &mb->slot[(mb->head + mb->count) % PECS_BLE_MAILBOX_SLOTS];
        m->kind = kind;
        m->len = (uint16_t)len;
        if (kind == PECS_BLE_MSG_AUTH)
            memcpy(m->data.auth, data, len);
        else
            memcpy(m->data.crl, data, len);
        mb->count++;
    }
    pecs_ble_lock_exit(p);
    return rc;
}

/* Oldest push first; POPOPX_ERR_EMPTY when nothing is queued. */
static inline int pecs_ble_mailbox_pop(pecs_ble_profile *p,
                                       pecs_ble_mailbox_msg *out)
{
    pecs_ble_mailbox *mb = &p->mb;
    int rc = POPOPX_OK;

    if (!out)
        return POPOPX_ERR_ARG;
    pecs_ble_lock_enter(p);
    if (mb->count == 0) {
        rc = POPOPX_ERR_EMPTY;
    } else {
        *out = mb->slot[mb->head];
        mb->head = (mb->head + 1) % PECS_BLE_MAILBOX_SLOTS;
        mb->count--;
    }
    pecs_ble_lock_exit(p);
    return rc;
}

/* ---- link-scoped reset ------------------------------------------------ */

/* Drop RX, TX and provisioning state of the old link. The link identity
 * itself is managed by pecs_ble_link_connect/_disconnect. */
static inline void pecs_ble_profile_reset(pecs_ble_profile *p)
{
    pecs_ble_lock_enter(p);
    p->rx.hdr_len = 0;
    p->rx.need = 0;
    p->rx.fill = 0;
    p->mb.head = 0;
    p->mb.count = 0;
    p->tx.head = 0;
    p->tx.count = 0;
    p->tx.pos = 0;
    p->tx.in_flight = 0;
    p->tx.sending = 0;
    p->tx.gen++;
    pecs_ble_lock_exit(p);
}

#ifdef __cplusplus
}
#endif

#endif /* PECS_BLE_PROFILE_H */
