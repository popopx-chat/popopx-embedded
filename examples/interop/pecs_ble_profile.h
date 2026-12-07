/*
 * PECS Mobile Profile v0.3 - portable BLE GATT bridge core.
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
 *     units never interleave and the queue never overflows; an explicit
 *     state machine (pecs_ble_tx_state) and failure codes make submit
 *     failures, notification timeouts and stale completions observable;
 *   - provisioning mailbox: a bounded FIFO for Auth and CRL pushes, so a
 *     later write can never overwrite a push the application has not
 *     processed yet; the Auth slot carries a five-state application
 *     status the phone can read back;
 *   - CRL: one legacy single write (whole CRL, first byte 'P') or the v0.3
 *     fragment protocol (BEGIN / CHUNK / COMPLETE with a SHA-256 digest),
 *     reassembled here and delivered to the mailbox only after the whole
 *     message arrived in order and matched its declared digest;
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
#include "popopx/pecs_crypto.h"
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

/* CRL fragment protocol (v0.3). Every fragment frame starts with an
 * opcode byte that is never PECS_CRL_MAGIC0 ('P'), which is how the
 * legacy whole-CRL write is told apart from this protocol. */
#define PECS_BLE_CRL_OP_BEGIN 'B'
#define PECS_BLE_CRL_OP_CHUNK 'K'
#define PECS_BLE_CRL_OP_COMPLETE 'E'
/* BEGIN: op | tx_id | part, then a slice of the 38-byte logical payload
 * total_len u16 LE | epoch u32 LE | digest 32. A phone whose ATT write
 * capacity is below 41 bytes splits it into ordered parts (MTU 23 ->
 * parts of 17 / 17 / 4 payload bytes). */
#define PECS_BLE_CRL_BEGIN_HDR 3
#define PECS_BLE_CRL_BEGIN_LEN (2 + 4 + 32)
/* CHUNK: op | tx_id | seq u16 LE | offset u16 LE, then CRL bytes. */
#define PECS_BLE_CRL_CHUNK_HDR 6
/* COMPLETE: op | tx_id. */
#define PECS_BLE_CRL_COMPLETE_LEN 2
/* The smallest legal CRL: header plus signature, zero entries. */
#define PECS_BLE_CRL_LEGACY_MIN \
    (PECS_CRL_HEADER_SIZE + PECS_ED25519_SIG_LEN)
/* A CRL reassembly that sees no accepted frame for this long is dropped;
 * a notification whose completion never arrives fails the whole TX queue
 * after PECS_BLE_TX_NOTIFY_TIMEOUT_MS (checked by pecs_ble_tick). */
#define PECS_BLE_CRL_FRAG_TIMEOUT_MS 10000u
#define PECS_BLE_TX_NOTIFY_TIMEOUT_MS 5000u
/* One GATT attribute value is capped at 512 bytes by the ATT spec; an
 * MTU above 515 yields write/notify payloads larger than that, which no
 * characteristic can carry. TX chunks are clamped to this. */
#define PECS_BLE_ATT_VALUE_MAX 512u

/* TX state machine: IDLE -queue-> QUEUED -pump-> SENDING (stack call in
 * progress) -> WAIT_NOTIFY_COMPLETE -complete-> NEXT_CHUNK (same unit) or
 * FRAME_COMPLETE (queue drained) / QUEUED (next unit pending). */
enum {
    PECS_BLE_TX_IDLE = 0,
    PECS_BLE_TX_QUEUED = 1,
    PECS_BLE_TX_SENDING = 2,
    PECS_BLE_TX_WAIT_NOTIFY_COMPLETE = 3,
    PECS_BLE_TX_NEXT_CHUNK = 4,
    PECS_BLE_TX_FRAME_COMPLETE = 5
};

/* Most recent TX failure; NONE after init and after a successful commit. */
enum {
    PECS_BLE_TX_FAIL_NONE = 0,
    PECS_BLE_TX_FAIL_QUEUE_FULL = 1,
    PECS_BLE_TX_FAIL_SUBMIT_FAILED = 2,
    PECS_BLE_TX_FAIL_NOTIFY_TIMEOUT = 3,
    PECS_BLE_TX_FAIL_DISCONNECTED = 4,
    PECS_BLE_TX_FAIL_STALE_GENERATION = 5
};

/* Credential application status; the phone reads it back from the Auth
 * characteristic as state byte | reason byte | UTF-8 text. RECEIVED is
 * set by the profile when an Auth push lands in the mailbox; the
 * application then reports VERIFYING / STORED / APPLIED / FAILED. */
enum {
    PECS_BLE_AUTH_IDLE = 0,
    PECS_BLE_AUTH_RECEIVED = 1,
    PECS_BLE_AUTH_VERIFYING = 2,
    PECS_BLE_AUTH_STORED = 3,
    PECS_BLE_AUTH_APPLIED = 4,
    PECS_BLE_AUTH_FAILED = 5
};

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
    uint8_t state;   /* PECS_BLE_TX_* */
    uint8_t fail;    /* PECS_BLE_TX_FAIL_* */
    uint32_t watch_ms; /* first tick that saw in_flight; 0 = not watching */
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

typedef struct pecs_ble_auth {
    uint8_t state;  /* PECS_BLE_AUTH_* */
    int8_t reason;  /* low 8 bits of the applying POPOPX_ERR_* code */
} pecs_ble_auth;

/* CRL fragment reassembly. Inactive until the BEGIN payload is complete;
 * every accepted frame restamps last_ms for pecs_ble_tick. */
typedef struct pecs_ble_crl_frag {
    uint8_t active;
    uint8_t tx_id;
    uint8_t begin_fill;  /* bytes of the BEGIN payload reassembled */
    uint8_t begin_part;  /* next expected BEGIN part index */
    uint16_t total;      /* declared CRL length */
    uint32_t epoch;      /* declared CRL epoch (for observability) */
    uint8_t digest[32];  /* declared SHA-256 over the whole CRL */
    uint8_t begin[PECS_BLE_CRL_BEGIN_LEN];
    uint16_t fill;       /* CRL bytes received */
    uint16_t next_seq;   /* next expected CHUNK sequence number */
    uint32_t last_ms;
    uint8_t buf[PECS_CRL_MAX_SIZE];
} pecs_ble_crl_frag;

typedef struct pecs_ble_profile {
    pecs_ble_lock lock;
    pecs_ble_link link;
    pecs_ble_rx rx;
    pecs_ble_tx tx;
    pecs_ble_mailbox mb;
    pecs_ble_auth auth;
    pecs_ble_crl_frag frag;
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
 * `sink` while the profile lock is held, so the sink MUST: not block,
 * not re-enter this profile, and not call any popopx_* function (those
 * take their own locks and may call back into the transport). Hand the
 * frame to an application-owned queue (the bridges use a fixed-size
 * message queue drained by the application thread) and return. An
 * out-of-range prefix discards the accumulated partial unit and the
 * parser resynchronises on the next two bytes. */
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
 * frame is dropped with POPOPX_ERR_FULL when every slot is occupied and
 * with PECS_BLE_TX_FAIL_QUEUE_FULL latched for observability. */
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
        tx->fail = PECS_BLE_TX_FAIL_QUEUE_FULL;
        rc = POPOPX_ERR_FULL;
    } else {
        u = &tx->slot[(tx->head + tx->count) % PECS_BLE_TX_SLOTS];
        u->data[0] = (uint8_t)(len & 0xff);
        u->data[1] = (uint8_t)(len >> 8);
        memcpy(u->data + 2, frame, len);
        u->len = (uint16_t)(len + 2);
        tx->count++;
        if (!tx->in_flight && !tx->sending)
            tx->state = PECS_BLE_TX_QUEUED;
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
    if (chunk_max > PECS_BLE_ATT_VALUE_MAX)
        chunk_max = PECS_BLE_ATT_VALUE_MAX;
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
    tx->state = PECS_BLE_TX_SENDING;
    pecs_ble_lock_exit(p);

    ok = notify(ctx, data, n) == 0;

    pecs_ble_lock_enter(p);
    tx->sending = 0;
    if (tx->gen != gen) {
        /* A reset (disconnect or timeout) superseded this attempt. */
        tx->fail = PECS_BLE_TX_FAIL_STALE_GENERATION;
    } else if (ok) {
        tx->pos += n;
        tx->in_flight = 1;
        tx->state = PECS_BLE_TX_WAIT_NOTIFY_COMPLETE;
    } else {
        tx->fail = PECS_BLE_TX_FAIL_SUBMIT_FAILED;
        tx->state = PECS_BLE_TX_QUEUED; /* the next pump retries */
    }
    pecs_ble_lock_exit(p);
}

/* Report that the in-flight notification completed; the completed unit is
 * popped once its last chunk is done. A completion nobody awaited (for
 * example after a reset) latches PECS_BLE_TX_FAIL_STALE_GENERATION. */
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
            tx->state = tx->count == 0 ? PECS_BLE_TX_FRAME_COMPLETE
                                       : PECS_BLE_TX_QUEUED;
        } else {
            tx->state = PECS_BLE_TX_NEXT_CHUNK;
        }
    } else {
        tx->fail = PECS_BLE_TX_FAIL_STALE_GENERATION;
    }
    pecs_ble_lock_exit(p);
}

/* Snapshot the TX state machine and the most recent failure code. */
static inline void pecs_ble_tx_state_get(pecs_ble_profile *p, uint8_t *state,
                                         uint8_t *fail)
{
    pecs_ble_lock_enter(p);
    if (state)
        *state = p->tx.state;
    if (fail)
        *fail = p->tx.fail;
    pecs_ble_lock_exit(p);
}

/* ---- Auth application status ------------------------------------------ */

/* Called from the application thread after it pops an Auth push. The
 * profile itself only sets PECS_BLE_AUTH_RECEIVED on enqueue; everything
 * after that is the application reporting its progress. */
static inline void pecs_ble_auth_set(pecs_ble_profile *p, uint8_t state,
                                     int reason)
{
    pecs_ble_lock_enter(p);
    p->auth.state = state;
    p->auth.reason = (int8_t)reason;
    pecs_ble_lock_exit(p);
}

/* Snapshot for the Auth characteristic read (state | reason | text). */
static inline void pecs_ble_auth_get(pecs_ble_profile *p, uint8_t *state,
                                     int *reason)
{
    pecs_ble_lock_enter(p);
    if (state)
        *state = p->auth.state;
    if (reason)
        *reason = p->auth.reason;
    pecs_ble_lock_exit(p);
}

/* ---- provisioning mailbox --------------------------------------------- */

/* Caller holds the lock. Enqueue one Auth or CRL push; POPOPX_ERR_FULL
 * when the application has not drained the previous pushes. */
static inline int pecs_ble_mailbox_push_locked(pecs_ble_profile *p,
                                               uint8_t kind,
                                               const uint8_t *data, size_t len)
{
    pecs_ble_mailbox *mb = &p->mb;
    pecs_ble_mailbox_msg *m;
    size_t cap;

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
    if (mb->count >= PECS_BLE_MAILBOX_SLOTS)
        return POPOPX_ERR_FULL;
    m = &mb->slot[(mb->head + mb->count) % PECS_BLE_MAILBOX_SLOTS];
    m->kind = kind;
    m->len = (uint16_t)len;
    if (kind == PECS_BLE_MSG_AUTH)
        memcpy(m->data.auth, data, len);
    else
        memcpy(m->data.crl, data, len);
    mb->count++;
    if (kind == PECS_BLE_MSG_AUTH) {
        p->auth.state = PECS_BLE_AUTH_RECEIVED;
        p->auth.reason = 0;
    }
    return POPOPX_OK;
}

/* Enqueue one Auth or CRL push. POPOPX_ERR_FULL when the application has
 * not drained the previous pushes; the write must then be rejected. An
 * Auth push moves the observable status to PECS_BLE_AUTH_RECEIVED. */
static inline int pecs_ble_mailbox_push(pecs_ble_profile *p, uint8_t kind,
                                        const uint8_t *data, size_t len)
{
    int rc;

    pecs_ble_lock_enter(p);
    rc = pecs_ble_mailbox_push_locked(p, kind, data, len);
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

/* ---- CRL: legacy single write or BEGIN / CHUNK / COMPLETE ------------- */

static inline void pecs_ble_frag_clear(pecs_ble_crl_frag *f)
{
    f->active = 0;
    f->tx_id = 0;
    f->begin_fill = 0;
    f->begin_part = 0;
    f->total = 0;
    f->epoch = 0;
    f->fill = 0;
    f->next_seq = 0;
    f->last_ms = 0;
}

/* Caller holds the lock. Drop a reassembly that went idle. */
static inline void pecs_ble_frag_expire(pecs_ble_profile *p, uint32_t now_ms)
{
    if (p->frag.active &&
        (uint32_t)(now_ms - p->frag.last_ms) > PECS_BLE_CRL_FRAG_TIMEOUT_MS)
        pecs_ble_frag_clear(&p->frag);
}

/* The unlocked core of the CRL characteristic write: classify a legacy
 * whole-CRL write (first byte PECS_CRL_MAGIC0, nothing else) against the
 * v0.3 fragment protocol and reassemble fragments here. A reassembled CRL
 * reaches the mailbox only after every byte arrived in order and the
 * SHA-256 digest declared in BEGIN matches; any protocol violation,
 * duplication or timeout drops the whole reassembly without touching the
 * mailbox, so a failed push can never overwrite the stored CRL. The
 * application still runs Ed25519 verification and the atomic two-slot
 * persistence after the pop.
 *
 * Returns POPOPX_OK for a consumed frame, POPOPX_ERR_ARG for a malformed
 * legacy write or fragment frame, POPOPX_ERR_STATE for an out-of-order
 * fragment (the reassembly is dropped), POPOPX_ERR_AUTH for a digest
 * mismatch (dropped) and POPOPX_ERR_FULL when the mailbox is full (the
 * reassembly is kept so a retried COMPLETE can drain it). */
static inline int pecs_ble_crl_write(pecs_ble_profile *p, const uint8_t *msg,
                                     size_t len, uint32_t now_ms)
{
    pecs_ble_crl_frag *f = &p->frag;
    int rc;

    if (!msg || len == 0)
        return POPOPX_ERR_ARG;
    if (msg[0] == PECS_CRL_MAGIC0) {
        /* Legacy: the whole signed CRL in one write. Reject obvious
         * garbage early instead of parking it in the mailbox. */
        if (len < PECS_BLE_CRL_LEGACY_MIN || len > PECS_CRL_MAX_SIZE)
            return POPOPX_ERR_ARG;
        return pecs_ble_mailbox_push(p, PECS_BLE_MSG_CRL, msg, len);
    }

    pecs_ble_lock_enter(p);
    pecs_ble_frag_expire(p, now_ms);
    switch (msg[0]) {
    case PECS_BLE_CRL_OP_BEGIN: {
        uint8_t tx;
        uint8_t part;
        size_t n;

        if (len < PECS_BLE_CRL_BEGIN_HDR + 1) {
            rc = POPOPX_ERR_ARG;
            break;
        }
        tx = msg[1];
        part = msg[2];
        n = len - PECS_BLE_CRL_BEGIN_HDR;
        if (part == 0) {
            if (f->active && f->tx_id == tx) {
                /* A duplicate BEGIN of the active transaction. */
                pecs_ble_frag_clear(f);
                rc = POPOPX_ERR_STATE;
                break;
            }
            /* A new transaction supersedes any stale reassembly. */
            pecs_ble_frag_clear(f);
            f->tx_id = tx;
        } else if (!f->active || part != f->begin_part) {
            if (f->active)
                pecs_ble_frag_clear(f);
            rc = POPOPX_ERR_STATE;
            break;
        }
        if ((size_t)f->begin_fill + n > PECS_BLE_CRL_BEGIN_LEN) {
            pecs_ble_frag_clear(f);
            rc = POPOPX_ERR_ARG;
            break;
        }
        memcpy(f->begin + f->begin_fill, msg + PECS_BLE_CRL_BEGIN_HDR, n);
        f->begin_fill = (uint8_t)(f->begin_fill + n);
        f->begin_part = (uint8_t)(part + 1);
        f->active = 1;
        f->last_ms = now_ms;
        rc = POPOPX_OK;
        if (f->begin_fill == PECS_BLE_CRL_BEGIN_LEN) {
            uint16_t total =
                (uint16_t)(f->begin[0] | ((uint16_t)f->begin[1] << 8));

            f->epoch = (uint32_t)f->begin[2] |
                       ((uint32_t)f->begin[3] << 8) |
                       ((uint32_t)f->begin[4] << 16) |
                       ((uint32_t)f->begin[5] << 24);
            memcpy(f->digest, f->begin + 6, 32);
            if (total < PECS_BLE_CRL_LEGACY_MIN ||
                total > PECS_CRL_MAX_SIZE) {
                pecs_ble_frag_clear(f);
                rc = POPOPX_ERR_ARG;
            } else {
                f->total = total;
                f->fill = 0;
                f->next_seq = 0;
            }
        }
        break;
    }
    case PECS_BLE_CRL_OP_CHUNK: {
        uint16_t seq;
        uint16_t off;
        size_t n;

        if (!f->active || f->begin_fill != PECS_BLE_CRL_BEGIN_LEN ||
            len < PECS_BLE_CRL_CHUNK_HDR + 1) {
            rc = POPOPX_ERR_ARG;
            break;
        }
        if (msg[1] != f->tx_id) {
            pecs_ble_frag_clear(f);
            rc = POPOPX_ERR_STATE;
            break;
        }
        seq = (uint16_t)(msg[2] | ((uint16_t)msg[3] << 8));
        off = (uint16_t)(msg[4] | ((uint16_t)msg[5] << 8));
        n = len - PECS_BLE_CRL_CHUNK_HDR;
        if (seq != f->next_seq || off != f->fill) {
            pecs_ble_frag_clear(f);
            rc = POPOPX_ERR_STATE;
            break;
        }
        if ((size_t)f->fill + n > f->total) {
            pecs_ble_frag_clear(f);
            rc = POPOPX_ERR_ARG;
            break;
        }
        memcpy(f->buf + f->fill, msg + PECS_BLE_CRL_CHUNK_HDR, n);
        f->fill = (uint16_t)(f->fill + n);
        f->next_seq++;
        f->last_ms = now_ms;
        rc = POPOPX_OK;
        break;
    }
    case PECS_BLE_CRL_OP_COMPLETE: {
        uint8_t sum[32];

        if (len != PECS_BLE_CRL_COMPLETE_LEN) {
            if (f->active)
                pecs_ble_frag_clear(f);
            rc = POPOPX_ERR_ARG;
            break;
        }
        if (!f->active || f->begin_fill != PECS_BLE_CRL_BEGIN_LEN) {
            rc = POPOPX_ERR_ARG;
            break;
        }
        if (msg[1] != f->tx_id) {
            pecs_ble_frag_clear(f);
            rc = POPOPX_ERR_STATE;
            break;
        }
        if (f->fill != f->total) {
            pecs_ble_frag_clear(f);
            rc = POPOPX_ERR_STATE;
            break;
        }
        popopx_sha256(sum, f->buf, f->total);
        if (memcmp(sum, f->digest, sizeof(sum)) != 0) {
            pecs_ble_frag_clear(f);
            rc = POPOPX_ERR_AUTH;
            break;
        }
        rc = pecs_ble_mailbox_push_locked(p, PECS_BLE_MSG_CRL, f->buf,
                                          f->total);
        if (rc == POPOPX_OK)
            pecs_ble_frag_clear(f); /* FULL keeps it for a retried COMPLETE */
        break;
    }
    default:
        /* Not a fragment opcode and not a legacy CRL. */
        rc = POPOPX_ERR_ARG;
        break;
    }
    pecs_ble_lock_exit(p);
    return rc;
}

/* ---- periodic housekeeping -------------------------------------------- */

/* Drive the timeouts. Call from the application loop with a millisecond
 * clock that wraps at 2^32 (k_uptime_get, esp_timer_get_time / 1000, a
 * fake clock in tests). Drops a CRL reassembly that went idle and fails
 * the whole TX queue when a notification completion never arrives; the
 * timeout discard bumps the generation so late completions cannot revive
 * the dropped queue. */
static inline void pecs_ble_tick(pecs_ble_profile *p, uint32_t now_ms)
{
    pecs_ble_lock_enter(p);
    pecs_ble_frag_expire(p, now_ms);
    if (p->tx.in_flight) {
        if (p->tx.watch_ms == 0) {
            p->tx.watch_ms = now_ms ? now_ms : 1;
        } else if ((uint32_t)(now_ms - p->tx.watch_ms) >
                   PECS_BLE_TX_NOTIFY_TIMEOUT_MS) {
            p->tx.head = 0;
            p->tx.count = 0;
            p->tx.pos = 0;
            p->tx.in_flight = 0;
            p->tx.gen++;
            p->tx.state = PECS_BLE_TX_IDLE;
            p->tx.fail = PECS_BLE_TX_FAIL_NOTIFY_TIMEOUT;
            p->tx.watch_ms = 0;
        }
    } else {
        p->tx.watch_ms = 0;
    }
    pecs_ble_lock_exit(p);
}

/* ---- link-scoped reset ------------------------------------------------ */

/* Drop RX, TX and CRL reassembly state of the old link. The link identity
 * itself is managed by pecs_ble_link_connect/_disconnect. The Auth
 * application status survives on purpose: after a brief disconnect the
 * phone reconnects and still reads whether its last credential verified,
 * stored and became live. */
static inline void pecs_ble_profile_reset(pecs_ble_profile *p)
{
    pecs_ble_lock_enter(p);
    p->rx.hdr_len = 0;
    p->rx.need = 0;
    p->rx.fill = 0;
    p->mb.head = 0;
    p->mb.count = 0;
    if (p->tx.count || p->tx.in_flight || p->tx.sending)
        p->tx.fail = PECS_BLE_TX_FAIL_DISCONNECTED;
    p->tx.head = 0;
    p->tx.count = 0;
    p->tx.pos = 0;
    p->tx.in_flight = 0;
    p->tx.sending = 0;
    p->tx.watch_ms = 0;
    p->tx.state = PECS_BLE_TX_IDLE;
    p->tx.gen++;
    pecs_ble_frag_clear(&p->frag);
    pecs_ble_lock_exit(p);
}

#ifdef __cplusplus
}
#endif

#endif /* PECS_BLE_PROFILE_H */
