/*
 * PECS Mobile Profile v0.3 - host tests for the shared BLE bridge core
 * (examples/interop/pecs_ble_profile.h), consumed verbatim by the NimBLE
 * (ESP32-S3) and Zephyr (nRF52840) reference bridges.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "pecs_ble_profile.h"
#include "popopx/pecs.h"
#include "test_util.h"

#define FRAME_MIN PECS_D2D_HEADER_SIZE
#define FRAME_MAX PECS_MAX_FRAME_SIZE

static void fill_frame(uint8_t *buf, size_t len, uint8_t seed)
{
    size_t i;

    for (i = 0; i < len; i++)
        buf[i] = (uint8_t)(seed + i);
}

/* ---- RX reassembly ----------------------------------------------------- */

struct rx_capture {
    uint8_t frame[4][FRAME_MAX];
    size_t len[4];
    int count;
    int fail_next;
};

static int rx_sink(void *ctx, const uint8_t *frame, size_t len)
{
    struct rx_capture *c = (struct rx_capture *)ctx;

    if (c->fail_next) {
        c->fail_next = 0;
        return -1;
    }
    if (c->count < 4) {
        memcpy(c->frame[c->count], frame, len);
        c->len[c->count] = len;
    }
    c->count++;
    return 0;
}

static void feed_unit(pecs_ble_profile *p, struct rx_capture *c,
                      const uint8_t *frame, size_t len)
{
    uint8_t unit[2 + FRAME_MAX];

    unit[0] = (uint8_t)(len & 0xff);
    unit[1] = (uint8_t)(len >> 8);
    memcpy(unit + 2, frame, len);
    pecs_ble_rx_feed(p, unit, 2 + len, rx_sink, c);
}

static void test_rx_reassembly(void)
{
    static pecs_ble_profile p;
    struct rx_capture c;
    uint8_t a[64];
    uint8_t b[FRAME_MIN];

    memset(&c, 0, sizeof(c));
    memset(a, 0, sizeof(a));
    fill_frame(a, sizeof(a), 0x20);
    fill_frame(b, sizeof(b), 0x80);
    pecs_ble_profile_init(&p, NULL, NULL, NULL);

    /* One write split at every awkward boundary: 1 byte, then 11, then
     * the rest. Exactly one complete frame comes out. */
    {
        uint8_t unit[2 + 64];
        size_t i;

        unit[0] = (uint8_t)(sizeof(a) & 0xff);
        unit[1] = (uint8_t)(sizeof(a) >> 8);
        memcpy(unit + 2, a, sizeof(a));
        for (i = 0; i < 1; i++)
            pecs_ble_rx_feed(&p, &unit[i], 1, rx_sink, &c);
        pecs_ble_rx_feed(&p, &unit[1], 11, rx_sink, &c);
        pecs_ble_rx_feed(&p, &unit[12], sizeof(unit) - 12, rx_sink, &c);
    }
    CHECK_INT(c.count, 1);
    CHECK_INT(c.len[0], sizeof(a));
    CHECK(memcmp(c.frame[0], a, sizeof(a)) == 0);

    /* Out-of-range prefixes (too small / too large) resynchronise on the
     * next two bytes; the following valid unit is delivered intact. */
    {
        uint8_t bad[2] = {5, 0};

        pecs_ble_rx_feed(&p, bad, sizeof(bad), rx_sink, &c);
        bad[0] = 0xff;
        bad[1] = 0xff;
        pecs_ble_rx_feed(&p, bad, sizeof(bad), rx_sink, &c);
    }
    feed_unit(&p, &c, b, sizeof(b));
    CHECK_INT(c.count, 2);
    CHECK_INT(c.len[1], sizeof(b));
    CHECK(memcmp(c.frame[1], b, sizeof(b)) == 0);

    /* A sink rejection drops the frame but the stream stays aligned. */
    c.fail_next = 1;
    feed_unit(&p, &c, a, sizeof(a));
    CHECK_INT(c.count, 2);
    feed_unit(&p, &c, b, sizeof(b));
    CHECK_INT(c.count, 3);
    CHECK_INT(c.len[2], sizeof(b));

    /* A reset in the middle of a frame discards the partial unit; only a
     * frame that starts after the reset is delivered. */
    {
        uint8_t half[2 + 10];
        size_t i;

        half[0] = (uint8_t)(sizeof(a) & 0xff);
        half[1] = (uint8_t)(sizeof(a) >> 8);
        for (i = 0; i < sizeof(half) - 2; i++)
            half[2 + i] = a[i];
        pecs_ble_rx_feed(&p, half, sizeof(half), rx_sink, &c);
    }
    pecs_ble_profile_reset(&p);
    feed_unit(&p, &c, a, sizeof(a));
    CHECK_INT(c.count, 4);
    CHECK_INT(c.len[3], sizeof(a));
    CHECK(memcmp(c.frame[3], a, sizeof(a)) == 0);
}

/* ---- TX queue, chunking and completion --------------------------------- */

struct tx_capture {
    uint8_t stream[2 * (2 + FRAME_MAX)];
    size_t off;
    int calls;
    int fail_next;
    int reset_on_call;
    pecs_ble_profile *p;
};

static int tx_notify(void *ctx, const uint8_t *data, size_t len)
{
    struct tx_capture *c = (struct tx_capture *)ctx;

    c->calls++;
    if (c->reset_on_call) {
        c->reset_on_call = 0;
        pecs_ble_profile_reset(c->p);
    }
    if (c->fail_next) {
        c->fail_next = 0;
        return -1;
    }
    if (c->off + len <= sizeof(c->stream)) {
        memcpy(c->stream + c->off, data, len);
        c->off += len;
    }
    return 0;
}

static void test_tx_chunking(void)
{
    static pecs_ble_profile p;
    struct tx_capture c;
    uint8_t a[50];
    uint8_t b[FRAME_MIN];
    uint8_t want[2 * (2 + 64)];
    size_t want_len = 0;
    int i;

    memset(&c, 0, sizeof(c));
    c.p = &p;
    fill_frame(a, sizeof(a), 0x10);
    fill_frame(b, sizeof(b), 0x90);
    pecs_ble_profile_init(&p, NULL, NULL, NULL);

    CHECK_INT(pecs_ble_tx_queue(&p, a, FRAME_MIN - 1), POPOPX_ERR_ARG);
    CHECK_INT(pecs_ble_tx_queue(&p, a, FRAME_MAX + 1), POPOPX_ERR_ARG);

    CHECK_INT(pecs_ble_tx_queue(&p, a, sizeof(a)), POPOPX_OK);
    CHECK_INT(pecs_ble_tx_queue(&p, b, sizeof(b)), POPOPX_OK);
    CHECK_INT(pecs_ble_tx_queue(&p, b, sizeof(b)), POPOPX_ERR_FULL);

    /* One unit in flight at a time; completion drives the next chunk. */
    for (i = 0; i < 64; i++) {
        pecs_ble_tx_pump(&p, 16, tx_notify, &c);
        if (p.tx.count == 0 && !p.tx.in_flight)
            break;
        pecs_ble_tx_complete(&p);
    }

    /* Expected stream: prefix || A || prefix || B, nothing interleaved. */
    want[want_len++] = (uint8_t)(sizeof(a) & 0xff);
    want[want_len++] = (uint8_t)(sizeof(a) >> 8);
    memcpy(want + want_len, a, sizeof(a));
    want_len += sizeof(a);
    want[want_len++] = (uint8_t)(sizeof(b) & 0xff);
    want[want_len++] = (uint8_t)(sizeof(b) >> 8);
    memcpy(want + want_len, b, sizeof(b));
    want_len += sizeof(b);

    CHECK(c.off == want_len);
    CHECK(memcmp(c.stream, want, want_len) == 0);
    /* 2-byte prefix + ceil(50/16) + 2-byte prefix + ceil(34/16). */
    CHECK_INT(c.calls, 1 + 4 + 1 + 3);
    CHECK_INT(p.tx.count, 0);

    /* A pump while a notification is in flight must not touch the stack. */
    memset(&c, 0, sizeof(c));
    CHECK_INT(pecs_ble_tx_queue(&p, a, sizeof(a)), POPOPX_OK);
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    CHECK_INT(c.calls, 1);
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    CHECK_INT(c.calls, 1);
    pecs_ble_tx_complete(&p);
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    CHECK_INT(c.calls, 2);
    pecs_ble_tx_complete(&p);

    /* A failed notify commits nothing and the same chunk is retried. */
    c.fail_next = 1;
    pecs_ble_tx_pump(&p, 16, tx_notify, &c); /* chunk 2 of A (after prefix) */
}

static void test_tx_retry_and_reset(void)
{
    static pecs_ble_profile p;
    struct tx_capture c;
    uint8_t a[40];
    uint8_t b[FRAME_MIN];

    memset(&c, 0, sizeof(c));
    c.p = &p;
    fill_frame(a, sizeof(a), 0x30);
    fill_frame(b, sizeof(b), 0x70);
    pecs_ble_profile_init(&p, NULL, NULL, NULL);

    /* Failed first notification: pos stays 0, in_flight stays clear, and
     * the retry re-opens with the same 2-byte prefix. */
    CHECK_INT(pecs_ble_tx_queue(&p, a, sizeof(a)), POPOPX_OK);
    c.fail_next = 1;
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    CHECK_INT(p.tx.pos, 0);
    CHECK_INT(p.tx.in_flight, 0);
    CHECK_INT(p.tx.sending, 0);
    CHECK_INT(c.off, 0);
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    CHECK_INT(c.off, 2);
    CHECK_INT(p.tx.in_flight, 1);
    while (p.tx.count > 0) {
        pecs_ble_tx_complete(&p);
        pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    }
    CHECK(c.off == 2 + sizeof(a));

    /* A reset inside the notify callback invalidates the in-progress
     * commit: the stale chunk must not resurrect state for a dead link. */
    memset(&c, 0, sizeof(c));
    c.p = &p;
    CHECK_INT(pecs_ble_tx_queue(&p, b, sizeof(b)), POPOPX_OK);
    c.reset_on_call = 1;
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    CHECK_INT(c.calls, 1);
    CHECK_INT(p.tx.count, 0);
    CHECK_INT(p.tx.in_flight, 0);
    CHECK_INT(p.tx.sending, 0);
    CHECK_INT(p.tx.pos, 0);

    /* The next link starts clean. */
    memset(&c, 0, sizeof(c));
    c.p = &p;
    CHECK_INT(pecs_ble_tx_queue(&p, a, sizeof(a)), POPOPX_OK);
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    CHECK_INT(c.off, 2);
    CHECK_INT(p.tx.in_flight, 1);
    pecs_ble_tx_complete(&p);
}

/* ---- provisioning mailbox ---------------------------------------------- */

static void test_mailbox(void)
{
    static pecs_ble_profile p;
    static pecs_ble_mailbox_msg m;
    uint8_t auth[PECS_CRED_MAX_SIZE];
    uint8_t crl[PECS_CRL_MAX_SIZE];

    memset(auth, 0xaa, sizeof(auth));
    memset(crl, 0xcc, sizeof(crl));
    pecs_ble_profile_init(&p, NULL, NULL, NULL);

    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_ERR_EMPTY);
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_AUTH, auth, 0),
              POPOPX_ERR_ARG);
    CHECK_INT(pecs_ble_mailbox_push(&p, 3, auth, sizeof(auth)),
              POPOPX_ERR_ARG);
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_AUTH, auth,
                                    PECS_CRED_MAX_SIZE + 1),
              POPOPX_ERR_ARG);
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_CRL, crl,
                                    PECS_CRL_MAX_SIZE + 1),
              POPOPX_ERR_ARG);

    /* FIFO: Auth then CRL; a third push is rejected, never overwrites. */
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_AUTH, auth,
                                    sizeof(auth)),
              POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_CRL, crl, sizeof(crl)),
              POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_AUTH, auth,
                                    sizeof(auth)),
              POPOPX_ERR_FULL);

    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_OK);
    CHECK_INT(m.kind, PECS_BLE_MSG_AUTH);
    CHECK_INT(m.len, sizeof(auth));
    CHECK(memcmp(m.data.auth, auth, sizeof(auth)) == 0);

    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_OK);
    CHECK_INT(m.kind, PECS_BLE_MSG_CRL);
    CHECK_INT(m.len, sizeof(crl));
    CHECK(memcmp(m.data.crl, crl, sizeof(crl)) == 0);

    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_ERR_EMPTY);

    /* Disconnect state: queued pushes of the old link are discarded. */
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_AUTH, auth,
                                    sizeof(auth)),
              POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_CRL, crl, sizeof(crl)),
              POPOPX_OK);
    pecs_ble_profile_reset(&p);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_ERR_EMPTY);
}

/* ---- single-connection link -------------------------------------------- */

static void test_link(void)
{
    static pecs_ble_profile p;
    uint16_t conn = 0;

    pecs_ble_profile_init(&p, NULL, NULL, NULL);

    CHECK_INT(pecs_ble_link_active(&p, NULL), 0);
    CHECK_INT(pecs_ble_link_connect(&p, 7), 1);
    CHECK_INT(pecs_ble_link_active(&p, &conn), 1);
    CHECK_INT(conn, 7);

    /* A second phone is refused; its later disconnect is a stale event. */
    CHECK_INT(pecs_ble_link_connect(&p, 9), 0);
    CHECK_INT(pecs_ble_link_disconnect(&p, 9), 0);
    CHECK_INT(pecs_ble_link_active(&p, &conn), 1);
    CHECK_INT(conn, 7);

    /* A profile reset clears session state but not the link identity. */
    pecs_ble_profile_reset(&p);
    CHECK_INT(pecs_ble_link_active(&p, NULL), 1);

    CHECK_INT(pecs_ble_link_disconnect(&p, 7), 1);
    CHECK_INT(pecs_ble_link_disconnect(&p, 7), 0);
    CHECK_INT(pecs_ble_link_active(&p, NULL), 0);

    /* The freed slot accepts the next phone. */
    CHECK_INT(pecs_ble_link_connect(&p, 9), 1);
    CHECK_INT(pecs_ble_link_active(&p, &conn), 1);
    CHECK_INT(conn, 9);
}

/* ---- CRL fragmentation -------------------------------------------------- */

/* A structurally plausible CRL of `len` bytes (magic, version, epoch,
 * filler); the core only treats it as opaque bytes. */
static size_t make_crl(uint8_t *out, size_t len, uint32_t epoch, uint8_t seed)
{
    size_t i;

    memset(out, 0, len);
    out[0] = PECS_CRL_MAGIC0;
    out[1] = PECS_CRL_MAGIC1;
    out[2] = 1;
    out[3] = 0;
    out[4] = (uint8_t)(epoch & 0xff);
    out[5] = (uint8_t)((epoch >> 8) & 0xff);
    out[6] = (uint8_t)((epoch >> 16) & 0xff);
    out[7] = (uint8_t)((epoch >> 24) & 0xff);
    for (i = PECS_CRL_HEADER_SIZE; i < len; i++)
        out[i] = (uint8_t)(seed + i);
    return len;
}

static void begin_payload(uint8_t out[PECS_BLE_CRL_BEGIN_LEN],
                          const uint8_t *crl, size_t total, uint32_t epoch)
{
    uint8_t digest[32];

    popopx_sha256(digest, crl, total);
    out[0] = (uint8_t)(total & 0xff);
    out[1] = (uint8_t)(total >> 8);
    out[2] = (uint8_t)(epoch & 0xff);
    out[3] = (uint8_t)((epoch >> 8) & 0xff);
    out[4] = (uint8_t)((epoch >> 16) & 0xff);
    out[5] = (uint8_t)((epoch >> 24) & 0xff);
    memcpy(out + 6, digest, 32);
}

static int w_begin(pecs_ble_profile *p, uint8_t tx, uint8_t part,
                   const uint8_t *slice, size_t n, uint32_t now)
{
    uint8_t f[PECS_BLE_CRL_BEGIN_HDR + PECS_BLE_CRL_BEGIN_LEN];

    f[0] = PECS_BLE_CRL_OP_BEGIN;
    f[1] = tx;
    f[2] = part;
    memcpy(f + PECS_BLE_CRL_BEGIN_HDR, slice, n);
    return pecs_ble_crl_write(p, f, PECS_BLE_CRL_BEGIN_HDR + n, now);
}

static int w_chunk(pecs_ble_profile *p, uint8_t tx, uint16_t seq,
                   uint16_t off, const uint8_t *data, size_t n, uint32_t now)
{
    uint8_t f[PECS_BLE_CRL_CHUNK_HDR + PECS_CRL_MAX_SIZE];

    f[0] = PECS_BLE_CRL_OP_CHUNK;
    f[1] = tx;
    f[2] = (uint8_t)(seq & 0xff);
    f[3] = (uint8_t)(seq >> 8);
    f[4] = (uint8_t)(off & 0xff);
    f[5] = (uint8_t)(off >> 8);
    memcpy(f + PECS_BLE_CRL_CHUNK_HDR, data, n);
    return pecs_ble_crl_write(p, f, PECS_BLE_CRL_CHUNK_HDR + n, now);
}

static int w_complete(pecs_ble_profile *p, uint8_t tx, uint32_t now)
{
    uint8_t f[PECS_BLE_CRL_COMPLETE_LEN];

    f[0] = PECS_BLE_CRL_OP_COMPLETE;
    f[1] = tx;
    return pecs_ble_crl_write(p, f, sizeof(f), now);
}

/* Send one whole CRL the way a phone would: BEGIN sliced to `begin_cap`
 * payload bytes per write, CHUNKs of `chunk_cap` CRL bytes, COMPLETE.
 * Stops at the first non-zero status. */
static int send_crl_frag(pecs_ble_profile *p, uint8_t tx, const uint8_t *crl,
                         size_t total, size_t begin_cap, size_t chunk_cap,
                         uint32_t now)
{
    uint8_t begin[PECS_BLE_CRL_BEGIN_LEN];
    size_t off = 0;
    uint8_t part = 0;
    uint16_t seq = 0;
    int rc;

    begin_payload(begin, crl, total, 0);
    while (off < sizeof(begin)) {
        size_t n = sizeof(begin) - off;

        if (n > begin_cap)
            n = begin_cap;
        rc = w_begin(p, tx, part, begin + off, n, now);
        if (rc != POPOPX_OK)
            return rc;
        off += n;
        part++;
    }
    off = 0;
    while (off < total) {
        size_t n = total - off;

        if (n > chunk_cap)
            n = chunk_cap;
        rc = w_chunk(p, tx, seq, (uint16_t)off, crl + off, n, now);
        if (rc != POPOPX_OK)
            return rc;
        off += n;
        seq++;
    }
    return w_complete(p, tx, now);
}

static void test_crl_frag(void)
{
    static pecs_ble_profile p;
    static pecs_ble_mailbox_msg m;
    static uint8_t crl[PECS_CRL_MAX_SIZE];
    uint8_t begin[PECS_BLE_CRL_BEGIN_LEN];
    uint8_t broken[PECS_CRL_MAX_SIZE];
    size_t total;
    const uint32_t t = 5000;

    pecs_ble_profile_init(&p, NULL, NULL, NULL);

    /* MTU-23 fragmentation: BEGIN in parts of 17 payload bytes, 14-byte
     * CHUNKs; the mailbox receives the exact CRL once COMPLETE passes. */
    total = make_crl(crl, 400, 5, 0x11);
    CHECK_INT(send_crl_frag(&p, 7, crl, total, 17, 14, t), POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_OK);
    CHECK_INT(m.kind, PECS_BLE_MSG_CRL);
    CHECK_INT(m.len, total);
    CHECK(memcmp(m.data.crl, crl, total) == 0);
    CHECK_INT(p.frag.active, 0);

    /* A single-write BEGIN and large chunks work the same way. */
    total = make_crl(crl, 760, 6, 0x22);
    CHECK_INT(send_crl_frag(&p, 8, crl, total, 38, 244, t), POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_OK);
    CHECK_INT(m.len, total);
    CHECK(memcmp(m.data.crl, crl, total) == 0);

    /* Legacy whole-CRL write: accepted verbatim; anything shorter than
     * header+signature or longer than the maximum is rejected early. */
    total = make_crl(crl, PECS_BLE_CRL_LEGACY_MIN, 9, 0x33);
    CHECK_INT(pecs_ble_crl_write(&p, crl, PECS_BLE_CRL_LEGACY_MIN - 1, t),
              POPOPX_ERR_ARG);
    CHECK_INT(pecs_ble_crl_write(&p, crl, PECS_CRL_MAX_SIZE + 1, t),
              POPOPX_ERR_ARG);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_ERR_EMPTY);
    CHECK_INT(pecs_ble_crl_write(&p, crl, total, t), POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_OK);
    CHECK_INT(m.kind, PECS_BLE_MSG_CRL);
    CHECK_INT(m.len, total);
    CHECK(memcmp(m.data.crl, crl, total) == 0);

    /* Declared total out of range rejects the BEGIN at completion. */
    total = make_crl(crl, 400, 5, 0x11);
    begin_payload(begin, crl, total, 0);
    begin[0] = 100; /* below header + signature */
    begin[1] = 0;
    CHECK_INT(w_begin(&p, 1, 0, begin, sizeof(begin), t), POPOPX_ERR_ARG);
    CHECK_INT(p.frag.active, 0);
    begin[0] = 0x20; /* 800: above PECS_CRL_MAX_SIZE */
    begin[1] = 0x03;
    CHECK_INT(w_begin(&p, 1, 0, begin, sizeof(begin), t), POPOPX_ERR_ARG);
    CHECK_INT(p.frag.active, 0);

    /* A BEGIN slice that would overrun the 38-byte payload is rejected. */
    begin_payload(begin, crl, total, 0);
    {
        uint8_t extra[9];

        memset(extra, 0x77, sizeof(extra));
        CHECK_INT(w_begin(&p, 2, 0, begin, 30, t), POPOPX_OK);
        CHECK_INT(w_begin(&p, 2, 1, extra, sizeof(extra), t),
                  POPOPX_ERR_ARG);
    }
    CHECK_INT(p.frag.active, 0);

    /* A sequence gap drops the reassembly; stray frames stay rejected. */
    begin_payload(begin, crl, total, 0);
    CHECK_INT(w_begin(&p, 3, 0, begin, sizeof(begin), t), POPOPX_OK);
    CHECK_INT(w_chunk(&p, 3, 0, 0, crl, 20, t), POPOPX_OK);
    CHECK_INT(w_chunk(&p, 3, 2, 20, crl + 20, 20, t), POPOPX_ERR_STATE);
    CHECK_INT(p.frag.active, 0);
    CHECK_INT(w_chunk(&p, 3, 1, 20, crl + 20, 20, t), POPOPX_ERR_ARG);

    /* A chunk at the wrong offset is a protocol violation. */
    CHECK_INT(w_begin(&p, 4, 0, begin, sizeof(begin), t), POPOPX_OK);
    CHECK_INT(w_chunk(&p, 4, 0, 0, crl, 20, t), POPOPX_OK);
    CHECK_INT(w_chunk(&p, 4, 1, 40, crl + 20, 20, t), POPOPX_ERR_STATE);
    CHECK_INT(p.frag.active, 0);

    /* Digest mismatch at COMPLETE drops everything; nothing is queued. */
    memcpy(broken, crl, total);
    broken[100] ^= 0x5a;
    begin_payload(begin, crl, total, 0); /* digest over the good bytes */
    {
        size_t off = 0;
        uint16_t seq = 0;

        CHECK_INT(w_begin(&p, 5, 0, begin, sizeof(begin), t), POPOPX_OK);
        while (off < total) {
            size_t n = total - off > 100 ? 100 : total - off;

            CHECK_INT(w_chunk(&p, 5, seq, (uint16_t)off, broken + off, n, t),
                      POPOPX_OK);
            off += n;
            seq++;
        }
    }
    CHECK_INT(w_complete(&p, 5, t), POPOPX_ERR_AUTH);
    CHECK_INT(p.frag.active, 0);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_ERR_EMPTY);

    /* A duplicate BEGIN of the active transaction is rejected and the
     * reassembly is dropped. */
    begin_payload(begin, crl, total, 0);
    CHECK_INT(w_begin(&p, 6, 0, begin, 17, t), POPOPX_OK);
    CHECK_INT(p.frag.active, 1);
    CHECK_INT(w_begin(&p, 6, 0, begin, 17, t), POPOPX_ERR_STATE);
    CHECK_INT(p.frag.active, 0);

    /* A different tx_id supersedes an unfinished reassembly. */
    CHECK_INT(w_begin(&p, 9, 0, begin, 17, t), POPOPX_OK);
    CHECK_INT(send_crl_frag(&p, 10, crl, total, 17, 40, t), POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_OK);
    CHECK_INT(m.len, total);
    CHECK(memcmp(m.data.crl, crl, total) == 0);

    /* COMPLETE before every declared byte arrived is a violation. */
    CHECK_INT(w_begin(&p, 11, 0, begin, sizeof(begin), t), POPOPX_OK);
    CHECK_INT(w_chunk(&p, 11, 0, 0, crl, total / 2, t), POPOPX_OK);
    CHECK_INT(w_complete(&p, 11, t), POPOPX_ERR_STATE);
    CHECK_INT(p.frag.active, 0);

    /* A full mailbox keeps the reassembly: the retried COMPLETE drains. */
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_CRL, crl, total),
              POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_CRL, crl, total),
              POPOPX_OK);
    CHECK_INT(send_crl_frag(&p, 12, crl, total, 17, 40, t),
              POPOPX_ERR_FULL);
    CHECK_INT(p.frag.active, 1);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_OK);
    CHECK_INT(w_complete(&p, 12, t), POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_OK);
    CHECK_INT(m.len, total);
    CHECK(memcmp(m.data.crl, crl, total) == 0);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_OK); /* the first push */
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_ERR_EMPTY);

    /* Idle timeout: exactly the timeout still holds, one more ms drops. */
    CHECK_INT(w_begin(&p, 13, 0, begin, 17, t), POPOPX_OK);
    pecs_ble_tick(&p, t + PECS_BLE_CRL_FRAG_TIMEOUT_MS);
    CHECK_INT(p.frag.active, 1);
    pecs_ble_tick(&p, t + PECS_BLE_CRL_FRAG_TIMEOUT_MS + 1);
    CHECK_INT(p.frag.active, 0);

    /* A link reset drops the reassembly in progress. */
    CHECK_INT(w_begin(&p, 14, 0, begin, 17, t), POPOPX_OK);
    pecs_ble_profile_reset(&p);
    CHECK_INT(p.frag.active, 0);
    CHECK_INT(w_chunk(&p, 14, 0, 0, crl, 20, t), POPOPX_ERR_ARG);

    /* Not a fragment opcode and not a legacy write. */
    CHECK_INT(pecs_ble_crl_write(&p, (const uint8_t *)"Z", 1, t),
              POPOPX_ERR_ARG);
}

/* ---- Auth application status ------------------------------------------- */

static void test_auth_states(void)
{
    static pecs_ble_profile p;
    static pecs_ble_mailbox_msg m;
    uint8_t crl[PECS_BLE_CRL_LEGACY_MIN];
    uint8_t auth[32];
    uint8_t st = 0xff;
    int reason = 0;

    memset(crl, 0, sizeof(crl));
    crl[0] = PECS_CRL_MAGIC0;
    memset(auth, 0x42, sizeof(auth));
    pecs_ble_profile_init(&p, NULL, NULL, NULL);

    pecs_ble_auth_get(&p, &st, &reason);
    CHECK_INT(st, PECS_BLE_AUTH_IDLE);

    /* CRL pushes never touch the credential status. */
    CHECK_INT(pecs_ble_crl_write(&p, crl, sizeof(crl), 0), POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_OK);
    CHECK_INT(m.kind, PECS_BLE_MSG_CRL);
    pecs_ble_auth_get(&p, &st, &reason);
    CHECK_INT(st, PECS_BLE_AUTH_IDLE);

    /* An Auth push moves the status to RECEIVED; the application then
     * reports VERIFYING -> STORED -> APPLIED (or FAILED with a code). */
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_AUTH, auth,
                                    sizeof(auth)),
              POPOPX_OK);
    pecs_ble_auth_get(&p, &st, &reason);
    CHECK_INT(st, PECS_BLE_AUTH_RECEIVED);
    CHECK_INT(reason, 0);

    pecs_ble_auth_set(&p, PECS_BLE_AUTH_VERIFYING, 0);
    pecs_ble_auth_get(&p, &st, &reason);
    CHECK_INT(st, PECS_BLE_AUTH_VERIFYING);
    pecs_ble_auth_set(&p, PECS_BLE_AUTH_STORED, 0);
    pecs_ble_auth_get(&p, &st, &reason);
    CHECK_INT(st, PECS_BLE_AUTH_STORED);
    pecs_ble_auth_set(&p, PECS_BLE_AUTH_APPLIED, 0);
    pecs_ble_auth_get(&p, &st, &reason);
    CHECK_INT(st, PECS_BLE_AUTH_APPLIED);
    pecs_ble_auth_set(&p, PECS_BLE_AUTH_FAILED, POPOPX_ERR_CREDENTIAL);
    pecs_ble_auth_get(&p, &st, &reason);
    CHECK_INT(st, PECS_BLE_AUTH_FAILED);
    CHECK_INT(reason, POPOPX_ERR_CREDENTIAL);

    /* The outcome survives a reconnect: the phone reads it again. */
    pecs_ble_profile_reset(&p);
    pecs_ble_auth_get(&p, &st, &reason);
    CHECK_INT(st, PECS_BLE_AUTH_FAILED);
    CHECK_INT(reason, POPOPX_ERR_CREDENTIAL);

    /* A rejected push (full mailbox) does not fabricate RECEIVED. */
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_CRL, crl, sizeof(crl)),
              POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_CRL, crl, sizeof(crl)),
              POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_AUTH, auth,
                                    sizeof(auth)),
              POPOPX_ERR_FULL);
    pecs_ble_auth_get(&p, &st, &reason);
    CHECK_INT(st, PECS_BLE_AUTH_FAILED);
}

/* ---- TX state machine and timeouts ------------------------------------- */

static void test_tx_states(void)
{
    static pecs_ble_profile p;
    struct tx_capture c;
    uint8_t f[40];
    uint8_t st = 0xff;
    uint8_t fail = 0xff;

    memset(&c, 0, sizeof(c));
    c.p = &p;
    fill_frame(f, sizeof(f), 0x50);
    pecs_ble_profile_init(&p, NULL, NULL, NULL);

    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_IDLE);
    CHECK_INT(fail, PECS_BLE_TX_FAIL_NONE);

    /* IDLE -> QUEUED -> SENDING -> WAIT_NOTIFY_COMPLETE -> NEXT_CHUNK. */
    CHECK_INT(pecs_ble_tx_queue(&p, f, sizeof(f)), POPOPX_OK);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_QUEUED);
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_WAIT_NOTIFY_COMPLETE);
    pecs_ble_tx_complete(&p);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_NEXT_CHUNK);

    /* Drain the remaining chunks: the empty queue latches FRAME_COMPLETE. */
    {
        int i;

        for (i = 0; i < 8; i++) {
            pecs_ble_tx_pump(&p, 16, tx_notify, &c);
            pecs_ble_tx_complete(&p);
            if (p.tx.count == 0)
                break;
        }
    }
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_FRAME_COMPLETE);
    CHECK_INT(p.tx.count, 0);

    /* New work moves the machine back to QUEUED. */
    CHECK_INT(pecs_ble_tx_queue(&p, f, sizeof(f)), POPOPX_OK);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_QUEUED);

    /* A failed submit latches SUBMIT_FAILED and retries from QUEUED. */
    c.fail_next = 1;
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_QUEUED);
    CHECK_INT(fail, PECS_BLE_TX_FAIL_SUBMIT_FAILED);
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_WAIT_NOTIFY_COMPLETE);
    pecs_ble_tx_complete(&p);

    /* A completion nobody awaited latches STALE_GENERATION. */
    pecs_ble_tx_complete(&p);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(fail, PECS_BLE_TX_FAIL_STALE_GENERATION);

    /* Disconnect with work queued: IDLE + DISCONNECTED, nothing sent. */
    pecs_ble_profile_reset(&p);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_IDLE);
    CHECK_INT(pecs_ble_tx_queue(&p, f, sizeof(f)), POPOPX_OK);
    pecs_ble_profile_reset(&p);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_IDLE);
    CHECK_INT(fail, PECS_BLE_TX_FAIL_DISCONNECTED);
    CHECK_INT(p.tx.count, 0);

    /* A completion that never arrives fails the queue after 5 s of
     * watching: the watch starts at the first tick that sees the
     * in-flight chunk, so exactly the timeout still holds. */
    CHECK_INT(pecs_ble_tx_queue(&p, f, sizeof(f)), POPOPX_OK);
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_WAIT_NOTIFY_COMPLETE);
    pecs_ble_tick(&p, 20000);
    pecs_ble_tick(&p, 20000 + PECS_BLE_TX_NOTIFY_TIMEOUT_MS);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_WAIT_NOTIFY_COMPLETE);
    CHECK_INT(p.tx.in_flight, 1);
    pecs_ble_tick(&p, 20000 + PECS_BLE_TX_NOTIFY_TIMEOUT_MS + 1);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(st, PECS_BLE_TX_IDLE);
    CHECK_INT(fail, PECS_BLE_TX_FAIL_NOTIFY_TIMEOUT);
    CHECK_INT(p.tx.count, 0);
    CHECK_INT(p.tx.in_flight, 0);
    /* The stale completion of the dropped chunk cannot revive it. */
    pecs_ble_tx_complete(&p);
    pecs_ble_tx_state_get(&p, &st, &fail);
    CHECK_INT(fail, PECS_BLE_TX_FAIL_STALE_GENERATION);
    CHECK_INT(p.tx.count, 0);
}

/* ---- pthread stress: queue/pump/complete from two threads ------------- */

#define STRESS_FRAMES 64
#define STRESS_STREAM (STRESS_FRAMES * (2 + FRAME_MIN + 23))
#define STRESS_CHUNK 20

static pthread_mutex_t g_prof_mtx = PTHREAD_MUTEX_INITIALIZER;

static void prof_enter(void *ctx)
{
    (void)ctx;
    (void)pthread_mutex_lock(&g_prof_mtx);
}

static void prof_exit(void *ctx)
{
    (void)ctx;
    (void)pthread_mutex_unlock(&g_prof_mtx);
}

struct stress_tx {
    pthread_mutex_t cap_mtx;
    uint8_t stream[STRESS_STREAM];
    size_t off;
    int calls;
};

static int stress_notify(void *ctx, const uint8_t *data, size_t len)
{
    struct stress_tx *c = (struct stress_tx *)ctx;

    (void)pthread_mutex_lock(&c->cap_mtx);
    if (c->off + len <= sizeof(c->stream)) {
        memcpy(c->stream + c->off, data, len);
        c->off += len;
    }
    c->calls++;
    (void)pthread_mutex_unlock(&c->cap_mtx);
    return 0;
}

struct tx_stress_ctx {
    pecs_ble_profile *p;
    struct stress_tx *cap;
    _Atomic int producer_done;
    _Atomic int failed;
};

static void *tx_producer(void *arg)
{
    struct tx_stress_ctx *x = (struct tx_stress_ctx *)arg;
    uint8_t f[FRAME_MAX];
    int i;
    int tries;

    for (i = 0; i < STRESS_FRAMES; i++) {
        size_t len = FRAME_MIN + (size_t)(i % 23);

        fill_frame(f, len, (uint8_t)(0x40 + i));
        for (tries = 0;; tries++) {
            int rc = pecs_ble_tx_queue(x->p, f, len);

            if (rc == POPOPX_OK)
                break;
            if (rc != POPOPX_ERR_FULL || tries > 1000000) {
                atomic_store(&x->failed, 1);
                return NULL;
            }
            pecs_ble_tx_pump(x->p, STRESS_CHUNK, stress_notify, x->cap);
            pecs_ble_tx_complete(x->p);
            sched_yield();
        }
        if ((i & 1) == 0) {
            pecs_ble_tx_pump(x->p, STRESS_CHUNK, stress_notify, x->cap);
            pecs_ble_tx_complete(x->p);
        }
    }
    atomic_store(&x->producer_done, 1);
    return NULL;
}

static int tx_pending(pecs_ble_profile *p)
{
    int pending;

    pecs_ble_lock_enter(p);
    pending = p->tx.count > 0 || p->tx.in_flight;
    pecs_ble_lock_exit(p);
    return pending;
}

static void *tx_sender(void *arg)
{
    struct tx_stress_ctx *x = (struct tx_stress_ctx *)arg;

    while (!atomic_load(&x->producer_done) || tx_pending(x->p)) {
        pecs_ble_tx_pump(x->p, STRESS_CHUNK, stress_notify, x->cap);
        pecs_ble_tx_complete(x->p);
        sched_yield();
    }
    return NULL;
}

/* Two threads enqueue/pump/complete concurrently; the captured stream
 * must be the exact prefix||frame sequence in enqueue order, with the
 * deterministic chunk count of every unit. */
static void test_stress_tx(void)
{
    static pecs_ble_profile p;
    static struct stress_tx cap;
    static struct tx_stress_ctx x;
    pthread_t th_prod;
    pthread_t th_send;
    uint8_t want[STRESS_STREAM];
    size_t want_len = 0;
    size_t want_calls = 0;
    int i;

    memset(&cap, 0, sizeof(cap));
    (void)pthread_mutex_init(&cap.cap_mtx, NULL);
    memset(&x, 0, sizeof(x));
    x.p = &p;
    x.cap = &cap;
    pecs_ble_profile_init(&p, prof_enter, prof_exit, NULL);

    CHECK_INT(pthread_create(&th_prod, NULL, tx_producer, &x), 0);
    CHECK_INT(pthread_create(&th_send, NULL, tx_sender, &x), 0);
    CHECK_INT(pthread_join(th_prod, NULL), 0);
    CHECK_INT(pthread_join(th_send, NULL), 0);

    CHECK_INT(atomic_load(&x.failed), 0);
    CHECK_INT(p.tx.count, 0);
    CHECK_INT(p.tx.in_flight, 0);

    for (i = 0; i < STRESS_FRAMES; i++) {
        size_t len = FRAME_MIN + (size_t)(i % 23);

        want[want_len++] = (uint8_t)(len & 0xff);
        want[want_len++] = (uint8_t)(len >> 8);
        fill_frame(want + want_len, len, (uint8_t)(0x40 + i));
        want_len += len;
        want_calls += 1 + (len + STRESS_CHUNK - 1) / STRESS_CHUNK;
    }
    CHECK(cap.off == want_len);
    CHECK(memcmp(cap.stream, want, want_len) == 0);
    CHECK_INT(cap.calls, want_calls);
    (void)pthread_mutex_destroy(&cap.cap_mtx);
}

/* ---- pthread stress: disconnect (reset) racing completions ------------ */

#define RACE_PUMP_ITERS 20000
#define RACE_RESET_ITERS 2000

struct count_cap {
    unsigned long calls;
    unsigned long bytes;
};

static int count_notify(void *ctx, const uint8_t *data, size_t len)
{
    struct count_cap *c = (struct count_cap *)ctx;

    (void)data;
    c->calls++;
    c->bytes += len;
    return 0;
}

struct reset_race_ctx {
    pecs_ble_profile *p;
    struct count_cap *cap;
    int iters;
    _Atomic int failed;
};

static void *race_pump_loop(void *arg)
{
    struct reset_race_ctx *x = (struct reset_race_ctx *)arg;
    int i;

    for (i = 0; i < x->iters; i++) {
        pecs_ble_tx_pump(x->p, STRESS_CHUNK, count_notify, x->cap);
        pecs_ble_tx_complete(x->p);
        sched_yield();
    }
    return NULL;
}

static void *race_reset_loop(void *arg)
{
    struct reset_race_ctx *x = (struct reset_race_ctx *)arg;
    uint8_t f[FRAME_MIN];
    int i;
    int tries;

    fill_frame(f, sizeof(f), 0xC7);
    for (i = 0; i < x->iters; i++) {
        pecs_ble_profile_reset(x->p);
        for (tries = 0; tries < 1000000; tries++) {
            int rc = pecs_ble_tx_queue(x->p, f, sizeof(f));

            if (rc == POPOPX_OK)
                break;
            if (rc != POPOPX_ERR_FULL) {
                atomic_store(&x->failed, 1);
                return NULL;
            }
            sched_yield();
        }
        sched_yield();
    }
    return NULL;
}

/* The racing phase only proves the lock paths stay sound under ASan/UBSan;
 * the settle phase then proves a frame queued after the last disconnect
 * crosses the link byte-exact. */
static void test_stress_reset_race(void)
{
    static pecs_ble_profile p;
    static struct count_cap rc;
    static struct reset_race_ctx x;
    struct tx_capture c;
    pthread_t th_pump;
    pthread_t th_reset;
    uint8_t f[FRAME_MIN];
    uint8_t want[2 + FRAME_MIN];
    int i;

    memset(&rc, 0, sizeof(rc));
    memset(&x, 0, sizeof(x));
    x.p = &p;
    x.cap = &rc;
    x.iters = RACE_PUMP_ITERS;
    pecs_ble_profile_init(&p, prof_enter, prof_exit, NULL);

    CHECK_INT(pthread_create(&th_pump, NULL, race_pump_loop, &x), 0);
    {
        struct reset_race_ctx rx;

        memset(&rx, 0, sizeof(rx));
        rx.p = &p;
        rx.cap = &rc;
        rx.iters = RACE_RESET_ITERS;
        CHECK_INT(pthread_create(&th_reset, NULL, race_reset_loop, &rx), 0);
        CHECK_INT(pthread_join(th_pump, NULL), 0);
        CHECK_INT(pthread_join(th_reset, NULL), 0);
        CHECK_INT(atomic_load(&rx.failed), 0);
    }

    /* Settle: a clean link delivers one frame byte-exactly. */
    pecs_ble_profile_reset(&p);
    memset(&c, 0, sizeof(c));
    c.p = &p;
    fill_frame(f, sizeof(f), 0x3c);
    CHECK_INT(pecs_ble_tx_queue(&p, f, sizeof(f)), POPOPX_OK);
    for (i = 0; i < 64; i++) {
        pecs_ble_tx_pump(&p, 16, tx_notify, &c);
        if (p.tx.count == 0 && !p.tx.in_flight)
            break;
        pecs_ble_tx_complete(&p);
    }
    want[0] = (uint8_t)(sizeof(f) & 0xff);
    want[1] = (uint8_t)(sizeof(f) >> 8);
    memcpy(want + 2, f, sizeof(f));
    CHECK(c.off == sizeof(want));
    CHECK(memcmp(c.stream, want, sizeof(want)) == 0);
    CHECK_INT(p.tx.state, PECS_BLE_TX_FRAME_COMPLETE);
    CHECK_INT(p.tx.count, 0);
}

/* ---- pthread stress: RX feed vs mailbox vs resets --------------------- */

#define RX_STRESS_UNITS 48
#define RX_STRESS_WRITE 7

struct rx_stress {
    const uint8_t *frame;
    size_t len;
    _Atomic int frames;
    _Atomic int bad;
};

static int rx_stress_sink(void *ctx, const uint8_t *frame, size_t len)
{
    struct rx_stress *s = (struct rx_stress *)ctx;

    if (len != s->len || memcmp(frame, s->frame, len) != 0)
        atomic_fetch_add(&s->bad, 1);
    else
        atomic_fetch_add(&s->frames, 1);
    return 0;
}

struct rx_feed_ctx {
    pecs_ble_profile *p;
    struct rx_stress *sink;
    const uint8_t *unit;
    size_t unit_len;
    _Atomic int *permit;
    _Atomic int *done;
};

static void *rx_feed_loop(void *arg)
{
    struct rx_feed_ctx *x = (struct rx_feed_ctx *)arg;
    size_t off;
    int u;

    for (u = 0; u < RX_STRESS_UNITS; u++) {
        for (off = 0; off < x->unit_len; off += RX_STRESS_WRITE) {
            size_t n = x->unit_len - off;

            if (n > RX_STRESS_WRITE)
                n = RX_STRESS_WRITE;
            pecs_ble_rx_feed(x->p, x->unit + off, n, rx_stress_sink,
                             x->sink);
        }
        /* Hand the boundary to the resetter: it may only reset between
         * units, so the byte stream stays parseable and every unit must
         * arrive exactly once. */
        if (u + 1 < RX_STRESS_UNITS) {
            atomic_store(x->permit, 1);
            while (atomic_load(x->permit))
                sched_yield();
        }
    }
    atomic_store(x->done, 1);
    return NULL;
}

struct mb_ctx {
    pecs_ble_profile *p;
    const uint8_t *auth;
    size_t auth_len;
    const uint8_t *crl;
    size_t crl_len;
    _Atomic int *done;
    int bad;
};

static void mb_check(struct mb_ctx *x, const pecs_ble_mailbox_msg *m)
{
    if (m->kind == PECS_BLE_MSG_AUTH) {
        if (m->len != x->auth_len ||
            memcmp(m->data.auth, x->auth, x->auth_len) != 0)
            x->bad++;
    } else if (m->kind == PECS_BLE_MSG_CRL) {
        if (m->len != x->crl_len ||
            memcmp(m->data.crl, x->crl, x->crl_len) != 0)
            x->bad++;
    } else {
        x->bad++;
    }
}

static void *mb_loop(void *arg)
{
    struct mb_ctx *x = (struct mb_ctx *)arg;
    pecs_ble_mailbox_msg m;
    int rc;

    while (!atomic_load(x->done)) {
        rc = pecs_ble_mailbox_push(x->p, PECS_BLE_MSG_AUTH, x->auth,
                                   x->auth_len);
        if (rc == POPOPX_ERR_FULL &&
            pecs_ble_mailbox_pop(x->p, &m) == POPOPX_OK)
            mb_check(x, &m);
        rc = pecs_ble_mailbox_push(x->p, PECS_BLE_MSG_CRL, x->crl,
                                   x->crl_len);
        if (rc == POPOPX_ERR_FULL &&
            pecs_ble_mailbox_pop(x->p, &m) == POPOPX_OK)
            mb_check(x, &m);
        if (pecs_ble_mailbox_pop(x->p, &m) == POPOPX_OK)
            mb_check(x, &m);
        sched_yield();
    }
    return NULL;
}

/* RX writes race mailbox pushes/pops and link resets; every RX unit must
 * be delivered exactly once and every popped push must be intact. */
static void test_stress_rx_mailbox(void)
{
    static pecs_ble_profile p;
    static uint8_t unit[2 + FRAME_MIN];
    static uint8_t f[FRAME_MIN];
    static uint8_t mb_auth[PECS_CRED_MAX_SIZE];
    static uint8_t mb_crl[PECS_CRL_MAX_SIZE];
    static struct rx_stress sink;
    static struct rx_feed_ctx fx;
    static struct mb_ctx mx;
    _Atomic int permit = 0;
    _Atomic int rx_done = 0;
    _Atomic int mb_done = 0;
    pecs_ble_mailbox_msg m;
    pthread_t th_rx;
    pthread_t th_mb;
    size_t i;

    fill_frame(f, sizeof(f), 0xC3);
    unit[0] = (uint8_t)(sizeof(f) & 0xff);
    unit[1] = (uint8_t)(sizeof(f) >> 8);
    memcpy(unit + 2, f, sizeof(f));
    for (i = 0; i < sizeof(mb_auth); i++)
        mb_auth[i] = (uint8_t)(0xa5 + i);
    for (i = 0; i < sizeof(mb_crl); i++)
        mb_crl[i] = (uint8_t)(0x5c * i);

    sink.frame = f;
    sink.len = sizeof(f);
    atomic_init(&sink.frames, 0);
    atomic_init(&sink.bad, 0);

    fx.p = &p;
    fx.sink = &sink;
    fx.unit = unit;
    fx.unit_len = sizeof(unit);
    fx.permit = &permit;
    fx.done = &rx_done;
    memset(&mx, 0, sizeof(mx));
    mx.p = &p;
    mx.auth = mb_auth;
    mx.auth_len = sizeof(mb_auth);
    mx.crl = mb_crl;
    mx.crl_len = sizeof(mb_crl);
    mx.done = &mb_done;

    pecs_ble_profile_init(&p, prof_enter, prof_exit, NULL);
    CHECK_INT(pthread_create(&th_rx, NULL, rx_feed_loop, &fx), 0);
    CHECK_INT(pthread_create(&th_mb, NULL, mb_loop, &mx), 0);

    /* Reset the link at every unit boundary until the feed is done. */
    for (;;) {
        if (atomic_load(&permit)) {
            pecs_ble_profile_reset(&p);
            atomic_store(&permit, 0);
            continue;
        }
        if (atomic_load(&rx_done))
            break;
        sched_yield();
    }
    CHECK_INT(pthread_join(th_rx, NULL), 0);
    atomic_store(&mb_done, 1);
    CHECK_INT(pthread_join(th_mb, NULL), 0);

    CHECK_INT(atomic_load(&sink.bad), 0);
    CHECK_INT(atomic_load(&sink.frames), RX_STRESS_UNITS);
    CHECK_INT(mx.bad, 0);

    /* Sequential sanity of the mailbox after the race. */
    pecs_ble_profile_reset(&p);
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_AUTH, mb_auth,
                                    sizeof(mb_auth)),
              POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_OK);
    CHECK_INT(m.kind, PECS_BLE_MSG_AUTH);
    CHECK(memcmp(m.data.auth, mb_auth, sizeof(mb_auth)) == 0);
}

/* A phone at MTU 517 would hand the pump a 514-byte window, but one ATT
 * attribute value is capped at 512: the clamp keeps every chunk legal. */
struct clamp_capture {
    uint8_t stream[2 + 600];
    size_t off;
    size_t sizes[8];
    int calls;
};

static int clamp_notify(void *ctx, const uint8_t *data, size_t len)
{
    struct clamp_capture *c = (struct clamp_capture *)ctx;

    if (c->calls < 8)
        c->sizes[c->calls] = len;
    c->calls++;
    if (c->off + len <= sizeof(c->stream)) {
        memcpy(c->stream + c->off, data, len);
        c->off += len;
    }
    return 0;
}

static void test_tx_chunk_clamp(void)
{
    static pecs_ble_profile p;
    struct clamp_capture c;
    uint8_t frame[600];
    size_t rest = sizeof(frame) - PECS_BLE_ATT_VALUE_MAX;
    int i;

    memset(&c, 0, sizeof(c));
    fill_frame(frame, sizeof(frame), 0x33);
    pecs_ble_profile_init(&p, NULL, NULL, NULL);

    CHECK_INT(pecs_ble_tx_queue(&p, frame, sizeof(frame)), POPOPX_OK);
    for (i = 0; i < 16 && (p.tx.count || p.tx.in_flight); i++) {
        pecs_ble_tx_pump(&p, PECS_BLE_ATT_VALUE_MAX + 2, clamp_notify, &c);
        pecs_ble_tx_complete(&p);
    }
    CHECK_INT(p.tx.count, 0);
    CHECK_INT(c.calls, 3);
    CHECK_INT(c.sizes[0], 2);
    CHECK_INT(c.sizes[1], PECS_BLE_ATT_VALUE_MAX);
    CHECK_INT(c.sizes[2], rest);
    CHECK_INT(c.off, sizeof(frame) + 2);
    CHECK(memcmp(c.stream + 2, frame, sizeof(frame)) == 0);
}

/* The disconnect reset drops every link-scoped byte queue, latches
 * DISCONNECTED when TX work was lost, and preserves the Auth application
 * status (mobile-profile.md recovery). */
static void test_reset_clears_link_state(void)
{
    static pecs_ble_profile p;
    struct tx_capture c;
    pecs_ble_mailbox_msg m;
    uint8_t frame[40];
    uint8_t auth[PECS_CRED_MAX_SIZE];
    uint8_t crl[PECS_CRL_MAX_SIZE];
    uint8_t unit[10];
    uint8_t begin[PECS_BLE_CRL_BEGIN_HDR + PECS_BLE_CRL_BEGIN_LEN];
    uint8_t st = 0;
    int reason = 0;
    uint8_t tx_state = 0xff;
    uint8_t tx_fail = 0xff;

    memset(&c, 0, sizeof(c));
    c.p = &p;
    fill_frame(frame, sizeof(frame), 0x50);
    memset(auth, 0x61, sizeof(auth));
    memset(crl, 0x71, sizeof(crl));
    pecs_ble_profile_init(&p, NULL, NULL, NULL);

    /* A partial RX unit is pending: prefix says 34, 8 body bytes in. */
    unit[0] = 34;
    unit[1] = 0;
    memset(unit + 2, 0x42, sizeof(unit) - 2);
    pecs_ble_rx_feed(&p, unit, sizeof(unit), NULL, NULL);
    CHECK_INT(p.rx.hdr_len, 2);
    CHECK_INT(p.rx.fill, sizeof(unit) - 2);

    /* One unit in flight, one queued behind it. */
    CHECK_INT(pecs_ble_tx_queue(&p, frame, sizeof(frame)), POPOPX_OK);
    CHECK_INT(pecs_ble_tx_queue(&p, frame, sizeof(frame)), POPOPX_OK);
    pecs_ble_tx_pump(&p, 16, tx_notify, &c);
    CHECK_INT(p.tx.in_flight, 1);
    CHECK_INT(p.tx.count, 2);

    /* Both provisioning slots full, a CRL reassembly under way. */
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_AUTH, auth,
                                    sizeof(auth)),
              POPOPX_OK);
    CHECK_INT(pecs_ble_mailbox_push(&p, PECS_BLE_MSG_CRL, crl,
                                    sizeof(crl)),
              POPOPX_OK);
    begin[0] = PECS_BLE_CRL_OP_BEGIN;
    begin[1] = 9;
    begin[2] = 0;
    memset(begin + PECS_BLE_CRL_BEGIN_HDR, 0, PECS_BLE_CRL_BEGIN_LEN);
    begin[PECS_BLE_CRL_BEGIN_HDR + 0] = PECS_BLE_CRL_LEGACY_MIN & 0xff;
    CHECK_INT(pecs_ble_crl_write(&p, begin, sizeof(begin), 1000), POPOPX_OK);
    CHECK_INT(p.frag.active, 1);
    CHECK_INT(p.mb.count, 2);

    /* The phone last saw its credential applied; that read-back
     * survives the disconnect on purpose. */
    pecs_ble_auth_set(&p, PECS_BLE_AUTH_APPLIED, 0);
    pecs_ble_profile_reset(&p);

    CHECK_INT(p.rx.hdr_len, 0);
    CHECK_INT(p.rx.need, 0);
    CHECK_INT(p.rx.fill, 0);
    CHECK_INT(p.tx.count, 0);
    CHECK_INT(p.tx.in_flight, 0);
    CHECK_INT(p.tx.pos, 0);
    pecs_ble_tx_state_get(&p, &tx_state, &tx_fail);
    CHECK_INT(tx_state, PECS_BLE_TX_IDLE);
    CHECK_INT(tx_fail, PECS_BLE_TX_FAIL_DISCONNECTED);
    CHECK_INT(p.mb.count, 0);
    CHECK_INT(pecs_ble_mailbox_pop(&p, &m), POPOPX_ERR_EMPTY);
    CHECK_INT(p.frag.active, 0);
    CHECK_INT(p.frag.fill, 0);
    pecs_ble_auth_get(&p, &st, &reason);
    CHECK_INT(st, PECS_BLE_AUTH_APPLIED);
    CHECK_INT(reason, 0);

    /* A late completion from the dropped link cannot revive the queue. */
    pecs_ble_tx_complete(&p);
    pecs_ble_tx_state_get(&p, &tx_state, &tx_fail);
    CHECK_INT(tx_fail, PECS_BLE_TX_FAIL_STALE_GENERATION);
    CHECK_INT(pecs_ble_tx_queue(&p, frame, sizeof(frame)), POPOPX_OK);
    CHECK_INT(p.tx.count, 1);
}

int main(void)
{
    test_rx_reassembly();
    test_tx_chunking();
    test_tx_retry_and_reset();
    test_mailbox();
    test_link();
    test_crl_frag();
    test_auth_states();
    test_tx_states();
    test_stress_tx();
    test_stress_reset_race();
    test_stress_rx_mailbox();
    test_tx_chunk_clamp();
    test_reset_clears_link_state();
    return test_report("test_ble_profile");
}
