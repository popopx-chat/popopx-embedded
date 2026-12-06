/*
 * PECS v1.0 - D2D frame and router tests (parse, routes, forwarding, TTL).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

#define SELF 0x1111111111111111ULL
#define NODE_B 0x2222222222222222ULL
#define NODE_C 0x3333333333333333ULL
#define NODE_D 0x4444444444444444ULL

typedef struct capture {
    uint8_t buf[PECS_MAX_FRAME_SIZE];
    size_t len;
    int calls;
    int fail;
} capture;

static int cap_send(void *ctx, const uint8_t *frame, size_t len)
{
    capture *c = ctx;

    if (c->fail || len > sizeof(c->buf))
        return -1;
    memcpy(c->buf, frame, len);
    c->len = len;
    c->calls++;
    return 0;
}

static size_t mkframe(uint8_t *buf, uint8_t type, uint8_t flags, uint8_t ttl,
                      uint64_t src, uint64_t dst, uint64_t seq,
                      const uint8_t *payload, size_t plen)
{
    popopx_d2d_frame f;
    size_t h;

    memset(&f, 0, sizeof(f));
    f.type = type;
    f.flags = flags;
    f.ttl = ttl;
    f.src = src;
    f.dst = dst;
    f.seq = seq;
    f.payload_len = (uint16_t)plen;
    h = popopx_d2d_header_write(buf, &f);
    if (h == 0)
        return 0;
    if (plen)
        memcpy(buf + h, payload, plen);
    return h + plen;
}

static void test_header(void)
{
    uint8_t buf[PECS_MAX_FRAME_SIZE];
    uint8_t payload[5] = {1, 2, 3, 4, 5};
    popopx_d2d_frame f;
    size_t len;

    len = mkframe(buf, PECS_FRAME_DATA, PECS_FRAME_FLAG_ENCRYPTED, 7, SELF,
                  NODE_B, 0x0102030405060708ULL, payload, 5);
    CHECK_INT((int)len, PECS_D2D_HEADER_SIZE + 5);
    CHECK_INT(popopx_d2d_parse(&f, buf, len), 0);
    CHECK_INT(f.type, PECS_FRAME_DATA);
    CHECK_INT(f.flags, PECS_FRAME_FLAG_ENCRYPTED);
    CHECK_INT(f.ttl, 7);
    CHECK_INT((int)(f.src == SELF), 1);
    CHECK_INT((int)(f.dst == NODE_B), 1);
    CHECK_INT((int)(f.seq == 0x0102030405060708ULL), 1);
    CHECK_INT(f.payload_len, 5);
    CHECK(memcmp(f.payload, payload, 5) == 0);
    CHECK(buf[6] == 0 && buf[7] == 0);

    /* Header-only (empty payload) roundtrip. */
    len = mkframe(buf, PECS_FRAME_CONTROL, 0, 1, SELF, NODE_C, 9, NULL, 0);
    CHECK_INT((int)len, PECS_D2D_HEADER_SIZE);
    CHECK_INT(popopx_d2d_parse(&f, buf, len), 0);
    CHECK_INT(f.payload_len, 0);

    /* Oversized payload is refused by the writer. */
    f.payload_len = PECS_MAX_PAYLOAD + 1;
    CHECK_INT((int)popopx_d2d_header_write(buf, &f), 0);

    /* Structural rejections. */
    len = mkframe(buf, PECS_FRAME_DATA, 0, 4, SELF, NODE_B, 0, payload, 5);
    CHECK_INT(popopx_d2d_parse(&f, buf, len - 1), POPOPX_ERR_ARG);
    CHECK_INT(popopx_d2d_parse(&f, buf, PECS_D2D_HEADER_SIZE - 1),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_d2d_parse(&f, NULL, len), POPOPX_ERR_ARG);
    CHECK_INT(popopx_d2d_parse(NULL, buf, len), POPOPX_ERR_ARG);

    {
        uint8_t bad[sizeof(buf)];

        memcpy(bad, buf, len);
        bad[0] = 'Q';
        CHECK_INT(popopx_d2d_parse(&f, bad, len), POPOPX_ERR_ARG);
        memcpy(bad, buf, len);
        bad[1] = 'X' ^ 0x01;
        CHECK_INT(popopx_d2d_parse(&f, bad, len), POPOPX_ERR_ARG);
        memcpy(bad, buf, len);
        bad[2] = 2; /* wrong version */
        CHECK_INT(popopx_d2d_parse(&f, bad, len), POPOPX_ERR_ARG);
        memcpy(bad, buf, len);
        bad[3] = 3; /* unknown type */
        CHECK_INT(popopx_d2d_parse(&f, bad, len), POPOPX_ERR_ARG);
        memcpy(bad, buf, len);
        bad[32] += 1; /* payload length mismatch */
        CHECK_INT(popopx_d2d_parse(&f, bad, len), POPOPX_ERR_ARG);
    }

    /* A frame claiming a payload above PECS_MAX_PAYLOAD is refused. */
    {
        uint8_t big[PECS_D2D_HEADER_SIZE + PECS_MAX_PAYLOAD + 1];

        memset(big, 0, sizeof(big));
        big[0] = 'P';
        big[1] = 'X';
        big[2] = PECS_VERSION_MAJOR;
        big[3] = PECS_FRAME_DATA;
        big[32] = (uint8_t)((PECS_MAX_PAYLOAD + 1) & 0xff);
        big[33] = (uint8_t)((PECS_MAX_PAYLOAD + 1) >> 8);
        CHECK_INT(popopx_d2d_parse(&f, big, sizeof(big)), POPOPX_ERR_ARG);
    }
}

static void test_routes(void)
{
    popopx_router r;
    const popopx_route *rt;
    uint64_t dst;
    int i;

    popopx_router_init(&r, SELF);
    CHECK(popopx_router_route_find(&r, NODE_B) == NULL);

    CHECK_INT(popopx_router_route_add(&r, NODE_B, 0, 5), 0);
    rt = popopx_router_route_find(&r, NODE_B);
    CHECK(rt != NULL && rt->link == 0 && rt->metric == 5);

    /* A worse metric does not displace the current route. */
    CHECK_INT(popopx_router_route_add(&r, NODE_B, 1, 7), 0);
    rt = popopx_router_route_find(&r, NODE_B);
    CHECK(rt != NULL && rt->link == 0 && rt->metric == 5);

    /* A better metric does. */
    CHECK_INT(popopx_router_route_add(&r, NODE_B, 1, 3), 0);
    rt = popopx_router_route_find(&r, NODE_B);
    CHECK(rt != NULL && rt->link == 1 && rt->metric == 3);

    CHECK_INT(popopx_router_route_add(&r, PECS_NODE_BROADCAST, 0, 1),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_router_route_add(&r, NODE_C, PECS_MAX_LINKS, 1),
              POPOPX_ERR_ARG);

    CHECK_INT(popopx_router_route_del(&r, NODE_D), POPOPX_ERR_NOTFOUND);
    CHECK_INT(popopx_router_route_del(&r, NODE_B), 0);
    CHECK(popopx_router_route_find(&r, NODE_B) == NULL);
    CHECK_INT(popopx_router_route_del(&r, NODE_B), POPOPX_ERR_NOTFOUND);

    /* Route table capacity. */
    popopx_router_init(&r, SELF);
    for (i = 0; i < PECS_MAX_ROUTES; i++) {
        dst = 0x1000 + (uint64_t)i;
        CHECK_INT(popopx_router_route_add(&r, dst, 0, 1), 0);
    }
    CHECK_INT(popopx_router_route_add(&r, 0x2000, 0, 1), POPOPX_ERR_FULL);

    /* Refreshing an existing route still works when the table is full. */
    CHECK_INT(popopx_router_route_add(&r, 0x1000, 1, 0), 0);
    rt = popopx_router_route_find(&r, 0x1000);
    CHECK(rt != NULL && rt->link == 1 && rt->metric == 0);

    CHECK_INT(popopx_router_link_set(&r, PECS_MAX_LINKS, cap_send, NULL),
              POPOPX_ERR_ARG);
}

static void test_delivery_and_forwarding(void)
{
    popopx_router r;
    capture c0, c1, c3;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t out[PECS_MAX_FRAME_SIZE];
    uint8_t payload[4] = {0xde, 0xad, 0xbe, 0xef};
    popopx_d2d_frame f;
    size_t len, out_len;

    memset(&c0, 0, sizeof(c0));
    memset(&c1, 0, sizeof(c1));
    memset(&c3, 0, sizeof(c3));
    c3.fail = 1;

    popopx_router_init(&r, SELF);
    CHECK_INT(popopx_router_link_set(&r, 0, cap_send, &c0), 0);
    CHECK_INT(popopx_router_link_set(&r, 1, cap_send, &c1), 0);
    CHECK_INT(popopx_router_link_set(&r, 3, cap_send, &c3), 0);
    CHECK_INT(popopx_router_route_add(&r, NODE_B, 0, 1), 0);
    CHECK_INT(popopx_router_route_add(&r, NODE_C, 1, 1), 0);
    CHECK_INT(popopx_router_route_add(&r, NODE_D, 3, 1), 0);
    CHECK_INT(popopx_router_route_add(&r, 0x5555, 2, 1), 0); /* no link */

    /* Local delivery: queued, not forwarded. */
    len = mkframe(frame, PECS_FRAME_DATA, 0, 4, NODE_B, SELF, 0, payload, 4);
    CHECK_INT(popopx_router_handle(&r, 0, frame, len), 0);
    CHECK_INT(c0.calls + c1.calls, 0);
    CHECK_INT(popopx_router_poll(&r, out, sizeof(out), &out_len), 0);
    CHECK_INT((int)out_len, (int)len);
    CHECK(memcmp(out, frame, len) == 0);
    CHECK_INT(popopx_router_poll(&r, out, sizeof(out), &out_len),
              POPOPX_ERR_EMPTY);

    /* Broadcast is delivered locally and flooded to the other links. */
    len = mkframe(frame, PECS_FRAME_CONTROL, 0, 4, NODE_B,
                  PECS_NODE_BROADCAST, 0, payload, 4);
    CHECK_INT(popopx_router_handle(&r, 1, frame, len), 0);
    CHECK_INT(popopx_router_poll(&r, out, sizeof(out), &out_len), 0);
    CHECK_INT((int)out_len, (int)len);
    CHECK_INT(c0.calls, 1); /* egress on link 0, not the ingress link 1 */
    CHECK_INT(c1.calls, 0);

    /* Forwarding: TTL decremented, payload untouched, out the other link. */
    len = mkframe(frame, PECS_FRAME_DATA, 0, 3, SELF, NODE_B, 0, payload, 4);
    CHECK_INT(popopx_router_handle(&r, 1, frame, len), 0);
    CHECK_INT(c0.calls, 2);
    CHECK_INT(c1.calls, 0);
    CHECK_INT((int)c0.len, (int)len);
    CHECK_INT(popopx_d2d_parse(&f, c0.buf, c0.len), 0);
    CHECK_INT(f.ttl, 2);
    CHECK_INT((int)(f.dst == NODE_B), 1);
    CHECK_INT(f.payload_len, 4);
    CHECK(memcmp(f.payload, payload, 4) == 0);

    /* The last TTL step still leaves the node (receiver will deliver). */
    len = mkframe(frame, PECS_FRAME_DATA, 0, 1, SELF, NODE_B, 0, payload, 4);
    CHECK_INT(popopx_router_handle(&r, 1, frame, len), 0);
    CHECK_INT(c0.calls, 3);
    CHECK_INT(popopx_d2d_parse(&f, c0.buf, c0.len), 0);
    CHECK_INT(f.ttl, 0);

    /* Locally injected traffic is not split-horizon limited and does not
     * spend a hop on the way out. */
    len = mkframe(frame, PECS_FRAME_DATA, 0, 4, SELF, NODE_C, 0, payload, 4);
    CHECK_INT(popopx_router_handle(&r, -1, frame, len), 0);
    CHECK_INT(c1.calls, 1);
    CHECK_INT(popopx_d2d_parse(&f, c1.buf, c1.len), 0);
    CHECK_INT(f.ttl, 4);

    /* Split horizon: a frame for NODE_B arriving on link 0 (the very link
     * NODE_B is reached through) is dropped instead of bounced back. */
    len = mkframe(frame, PECS_FRAME_DATA, 0, 4, SELF, NODE_B, 0, payload, 4);
    CHECK_INT(popopx_router_handle(&r, 0, frame, len), POPOPX_ERR_NOTFOUND);
    CHECK_INT(c0.calls, 3);

    /* TTL exhausted before any hop. */
    len = mkframe(frame, PECS_FRAME_DATA, 0, 0, SELF, NODE_B, 0, payload, 4);
    CHECK_INT(popopx_router_handle(&r, -1, frame, len), POPOPX_ERR_TTL);
    CHECK_INT(c0.calls, 3);

    /* Unknown destination. */
    len = mkframe(frame, PECS_FRAME_DATA, 0, 4, SELF, 0x9999, 0, payload, 4);
    CHECK_INT(popopx_router_handle(&r, -1, frame, len), POPOPX_ERR_NOTFOUND);

    /* Route exists but the link has no handler. */
    len = mkframe(frame, PECS_FRAME_DATA, 0, 4, SELF, 0x5555, 0, payload, 4);
    CHECK_INT(popopx_router_handle(&r, -1, frame, len), POPOPX_ERR_NOTFOUND);

    /* Link transmit failure is reported as FULL. */
    len = mkframe(frame, PECS_FRAME_DATA, 0, 4, SELF, NODE_D, 0, payload, 4);
    CHECK_INT(popopx_router_handle(&r, -1, frame, len), POPOPX_ERR_FULL);

    /* Malformed frame. */
    CHECK_INT(popopx_router_handle(&r, -1, frame, 10), POPOPX_ERR_ARG);
    CHECK_INT(popopx_router_handle(NULL, -1, frame, len), POPOPX_ERR_ARG);
    CHECK_INT(popopx_router_handle(&r, -1, NULL, len), POPOPX_ERR_ARG);
}

static void test_rx_full(void)
{
    popopx_router r;
    uint8_t frame[PECS_D2D_HEADER_SIZE];
    int accepted = 0;
    int rc = POPOPX_OK;
    uint8_t out[PECS_D2D_HEADER_SIZE];
    size_t out_len;

    popopx_router_init(&r, SELF);
    mkframe(frame, PECS_FRAME_DATA, 0, 4, NODE_B, SELF, 0, NULL, 0);
    while (rc == POPOPX_OK && accepted < 10000) {
        rc = popopx_router_handle(&r, -1, frame, sizeof(frame));
        if (rc == POPOPX_OK)
            accepted++;
    }
    CHECK_INT(rc, POPOPX_ERR_FULL);
    CHECK(accepted > 0 && accepted < 10000);
    /* Draining one slot unblocks the queue. */
    CHECK_INT(popopx_router_poll(&r, out, sizeof(out), &out_len), 0);
    CHECK_INT(popopx_router_handle(&r, -1, frame, sizeof(frame)), 0);
}

int main(void)
{
    test_header();
    test_routes();
    test_delivery_and_forwarding();
    test_rx_full();
    return test_report("test_d2d");
}
