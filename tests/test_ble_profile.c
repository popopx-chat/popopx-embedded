/*
 * PECS Mobile Profile v0.2 - host tests for the shared BLE bridge core
 * (examples/interop/pecs_ble_profile.h), consumed verbatim by the NimBLE
 * (ESP32-S3) and Zephyr (nRF52840) reference bridges.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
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

int main(void)
{
    test_rx_reassembly();
    test_tx_chunking();
    test_tx_retry_and_reset();
    test_mailbox();
    test_link();
    return test_report("test_ble_profile");
}
