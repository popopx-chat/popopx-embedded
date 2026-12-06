/*
 * PECS v1.2 - router extension tests: link bookkeeping, overflow policies,
 * broadcast dedup, route advertisements and runtime statistics.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

#define SELF 0x1000000000000001ULL
#define NODE_B 0x2000000000000002ULL
#define NODE_C 0x3000000000000003ULL

typedef struct capture {
    uint8_t buf[PECS_MAX_FRAME_SIZE];
    size_t len;
    int calls;
} capture;

static int cap_send(void *ctx, const uint8_t *frame, size_t len)
{
    capture *c = ctx;

    if (len > sizeof(c->buf))
        return -1;
    memcpy(c->buf, frame, len);
    c->len = len;
    c->calls++;
    return 0;
}

typedef struct wire {
    popopx_router *dst;
    int in_link;
} wire;

static int wire_send(void *ctx, const uint8_t *frame, size_t len)
{
    wire *w = ctx;

    (void)popopx_router_handle(w->dst, w->in_link, frame, len);
    return 0;
}

static size_t mkframe(uint8_t *buf, uint8_t type, uint8_t ttl, uint64_t src,
                      uint64_t dst, uint64_t seq, const uint8_t *payload,
                      size_t plen)
{
    popopx_d2d_frame f;
    size_t h;

    memset(&f, 0, sizeof(f));
    f.type = type;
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

static int queue_count(popopx_router *r)
{
    uint8_t out[PECS_MAX_FRAME_SIZE];
    uint8_t tmp[PECS_MAX_FRAME_SIZE];
    size_t len = 0;
    int n = 0;

    /* pktring has no peek; count via the ring internals is avoided, so
     * drain-and-restore would reorder. count() is available instead. */
    (void)out;
    (void)tmp;
    (void)len;
    n = (int)popopx_pktring_count(&r->rx);
    return n;
}

static void test_link_bookkeeping(void)
{
    popopx_router r;
    capture c;

    popopx_router_init(&r, SELF);
    CHECK_INT(r.n_links, 0);
    CHECK_INT(popopx_router_link_set(&r, 0, cap_send, &c), 0);
    CHECK_INT(r.n_links, 1);
    /* Replacing an installed link does not double count. */
    CHECK_INT(popopx_router_link_set(&r, 0, cap_send, &c), 0);
    CHECK_INT(r.n_links, 1);
    CHECK_INT(popopx_router_link_set(&r, 1, cap_send, &c), 0);
    CHECK_INT(r.n_links, 2);
    CHECK_INT(popopx_router_link_set(&r, 0, NULL, NULL), 0);
    CHECK_INT(r.n_links, 1);
    /* Clearing an empty slot cannot underflow. */
    CHECK_INT(popopx_router_link_set(&r, 0, NULL, NULL), 0);
    CHECK_INT(r.n_links, 1);
}

static void test_overflow_policies(void)
{
    popopx_router r;
    popopx_router_stats st;
    uint8_t frame[PECS_D2D_HEADER_SIZE];
    uint8_t out[PECS_D2D_HEADER_SIZE];
    size_t out_len;
    int accepted = 0;

    popopx_router_init(&r, SELF);
    CHECK_INT(r.overflow_policy, PECS_QUEUE_DROP_NEWEST);
    mkframe(frame, PECS_FRAME_DATA, 4, NODE_B, SELF, 1, NULL, 0);
    while (popopx_router_handle(&r, -1, frame, sizeof(frame)) == POPOPX_OK)
        accepted++;
    CHECK(accepted > 0);
    popopx_router_get_stats(&r, &st);
    CHECK(st.dropped_full > 0);

    /* DROP_OLDEST keeps accepting by evicting the oldest frame. */
    popopx_router_set_overflow(&r, PECS_QUEUE_DROP_OLDEST);
    CHECK_INT(popopx_router_handle(&r, -1, frame, sizeof(frame)), 0);
    CHECK_INT(popopx_router_handle(&r, -1, frame, sizeof(frame)), 0);
    CHECK(queue_count(&r) < accepted + 2);

    /* Unknown policy values fall back to DROP_NEWEST. */
    popopx_router_set_overflow(&r, 0x7f);
    CHECK_INT(r.overflow_policy, PECS_QUEUE_DROP_NEWEST);
    while (popopx_router_handle(&r, -1, frame, sizeof(frame)) == POPOPX_OK)
        ;
    CHECK_INT(popopx_router_handle(&r, -1, frame, sizeof(frame)),
              POPOPX_ERR_FULL);

    /* The queue is still drained normally. */
    CHECK_INT(popopx_router_poll(&r, out, sizeof(out), &out_len), 0);
}

static void test_broadcast_dedup(void)
{
    popopx_router r;
    popopx_router_stats st;
    capture c;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t out[PECS_MAX_FRAME_SIZE];
    size_t len, out_len;
    uint8_t payload[2] = {7, 8};

    memset(&c, 0, sizeof(c));
    popopx_router_init(&r, SELF);
    CHECK_INT(popopx_router_link_set(&r, 0, cap_send, &c), 0);
    CHECK_INT(popopx_router_link_set(&r, 1, cap_send, &c), 0);

    len = mkframe(frame, PECS_FRAME_CONTROL, 4, NODE_B, PECS_NODE_BROADCAST, 9,
                  payload, sizeof(payload));
    CHECK_INT(popopx_router_handle(&r, 1, frame, len), 0);
    CHECK_INT(c.calls, 1); /* flooded out of link 0 only */
    CHECK_INT(popopx_router_handle(&r, 1, frame, len), 0); /* duplicate */
    CHECK_INT(c.calls, 1);
    CHECK_INT(queue_count(&r), 1);
    popopx_router_get_stats(&r, &st);
    CHECK_INT(st.dropped_dup, 1);
    CHECK_INT(st.forwarded, 1);

    /* A new sequence number from the same source is new traffic. */
    len = mkframe(frame, PECS_FRAME_CONTROL, 4, NODE_B, PECS_NODE_BROADCAST,
                  10, payload, sizeof(payload));
    CHECK_INT(popopx_router_handle(&r, 1, frame, len), 0);
    CHECK_INT(c.calls, 2);
    CHECK_INT(queue_count(&r), 2);

    /* The origin inserts too, so its own flood returning later is dropped. */
    CHECK_INT(popopx_router_handle(&r, -1, frame, len), 0);
    CHECK_INT(queue_count(&r), 2);
    popopx_router_get_stats(&r, &st);
    CHECK_INT(st.dropped_dup, 2);

    /* A fresh locally injected broadcast floods every link. */
    len = mkframe(frame, PECS_FRAME_CONTROL, 4, NODE_C, PECS_NODE_BROADCAST,
                  55, payload, sizeof(payload));
    CHECK_INT(popopx_router_handle(&r, -1, frame, len), 0);
    CHECK_INT(c.calls, 4);
    CHECK_INT(queue_count(&r), 3);

    /* Unicast frames are not deduplicated. */
    len = mkframe(frame, PECS_FRAME_DATA, 4, NODE_B, SELF, 10, payload, 2);
    CHECK_INT(popopx_router_handle(&r, 1, frame, len), 0);
    CHECK_INT(popopx_router_handle(&r, 1, frame, len), 0);
    CHECK_INT(queue_count(&r), 5);

    /* Drain. */
    while (popopx_router_poll(&r, out, sizeof(out), &out_len) == POPOPX_OK)
        ;
}

static void test_advertise(void)
{
    popopx_router a, b;
    popopx_router_stats sa, sb;
    wire ab, ba;
    capture c;
    uint8_t out[PECS_MAX_FRAME_SIZE];
    size_t out_len;
    const popopx_route *rt;

    memset(&c, 0, sizeof(c));
    popopx_router_init(&a, SELF);
    popopx_router_init(&b, NODE_B);
    ab.dst = &b;
    ab.in_link = 0;
    ba.dst = &a;
    ba.in_link = 0;
    CHECK_INT(popopx_router_link_set(&a, 0, wire_send, &ab), 0);
    CHECK_INT(popopx_router_link_set(&b, 0, wire_send, &ba), 0);

    /* Nothing to advertise without links. */
    {
        popopx_router lone;

        popopx_router_init(&lone, SELF);
        CHECK_INT(popopx_router_advertise(&lone, 1000), POPOPX_ERR_WAIT);
    }

    CHECK_INT(popopx_router_advertise(&a, 1000), POPOPX_OK);
    popopx_router_get_stats(&a, &sa);
    CHECK_INT(sa.adverts_sent, 1);
    /* b consumed the advert instead of queueing it and learned a's route. */
    CHECK_INT(popopx_router_poll(&b, out, sizeof(out), &out_len),
              POPOPX_ERR_EMPTY);
    rt = popopx_router_route_find(&b, SELF);
    CHECK(rt != NULL && rt->link == 0 && rt->metric == 1);

    /* Rate limit. */
    CHECK_INT(popopx_router_advertise(&a, 1001), POPOPX_ERR_WAIT);
    CHECK_INT(popopx_router_advertise(
                  &a, 1000 + (uint64_t)PECS_ROUTE_ADVERTISE_MS),
              POPOPX_OK);

    /* Replies teach a in turn. */
    CHECK_INT(popopx_router_advertise(&b, 2000), POPOPX_OK);
    rt = popopx_router_route_find(&a, NODE_B);
    CHECK(rt != NULL && rt->link == 0 && rt->metric == 1);

    popopx_router_get_stats(&b, &sb);
    CHECK_INT(sb.adverts_recv, 2);

    /* Locally injected adverts are meaningless and refused. */
    {
        uint8_t frame[64];
        uint8_t payload[12] = {PECS_CTRL_ROUTE_ADVERTISE, PECS_ADVERT_VERSION,
                               1, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        size_t len = mkframe(frame, PECS_FRAME_CONTROL, 4, SELF,
                             PECS_NODE_BROADCAST, 0, payload, sizeof(payload));

        CHECK_INT(popopx_router_handle(&a, -1, frame, len), POPOPX_ERR_ARG);
    }

    /* Malformed advert: entry count does not match the payload length. */
    {
        uint8_t frame[64];
        uint8_t payload[12] = {PECS_CTRL_ROUTE_ADVERTISE, PECS_ADVERT_VERSION,
                               2, 0, 0, 0, 0, 0, 0, 0, 0, 0};
        size_t len = mkframe(frame, PECS_FRAME_CONTROL, 4, NODE_B,
                             PECS_NODE_BROADCAST, 1, payload, sizeof(payload));

        CHECK_INT(popopx_router_handle(&a, 0, frame, len), POPOPX_ERR_ARG);
        popopx_router_get_stats(&a, &sa);
        CHECK_INT(sa.dropped_malformed, 1);
    }

    /* Wrong advert version is refused the same way. */
    {
        uint8_t frame[64];
        uint8_t payload[12] = {PECS_CTRL_ROUTE_ADVERTISE, 9, 1, 0, 0,
                               0,                       0, 0, 0, 0,
                               0,                       0};
        size_t len = mkframe(frame, PECS_FRAME_CONTROL, 4, NODE_B,
                             PECS_NODE_BROADCAST, 2, payload, sizeof(payload));

        CHECK_INT(popopx_router_handle(&a, 0, frame, len), POPOPX_ERR_ARG);
    }
}

static void test_advert_relay_and_forwarding(void)
{
    popopx_router a, b, c;
    popopx_router_stats sb, sc;
    wire ab, bc, cb, ba;
    popopx_route rt;
    const popopx_route *found;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t out[PECS_MAX_FRAME_SIZE];
    uint8_t payload[3] = {1, 2, 3};
    size_t len, out_len, i;

    (void)rt;
    popopx_router_init(&a, SELF);
    popopx_router_init(&b, NODE_B);
    popopx_router_init(&c, NODE_C);
    ab.dst = &b;
    ab.in_link = 0;
    ba.dst = &a;
    ba.in_link = 0;
    bc.dst = &c;
    bc.in_link = 0;
    cb.dst = &b;
    cb.in_link = 1;
    CHECK_INT(popopx_router_link_set(&a, 0, wire_send, &ab), 0);
    CHECK_INT(popopx_router_link_set(&b, 0, wire_send, &ba), 0);
    CHECK_INT(popopx_router_link_set(&b, 1, wire_send, &bc), 0);
    CHECK_INT(popopx_router_link_set(&c, 0, wire_send, &cb), 0);

    /* A's advert reaches C through B with the metric bumped per hop. */
    CHECK_INT(popopx_router_advertise(&a, 1000), POPOPX_OK);
    found = popopx_router_route_find(&c, SELF);
    CHECK(found != NULL && found->link == 0 && found->metric == 2);
    popopx_router_get_stats(&b, &sb);
    CHECK_INT(sb.adverts_relayed, 1);
    CHECK_INT(popopx_router_poll(&c, out, sizeof(out), &out_len),
              POPOPX_ERR_EMPTY);

    /* C's advert comes back the same way. */
    CHECK_INT(popopx_router_advertise(&c, 1000), POPOPX_OK);
    found = popopx_router_route_find(&a, NODE_C);
    CHECK(found != NULL && found->link == 0 && found->metric == 2);

    /* Data forwarding across the middle node. C's ingress count already
     * saw its own advert loop back through A and B. */
    popopx_router_get_stats(&c, &sc);
    {
        int rx_before = sc.rx_frames;

        len = mkframe(frame, PECS_FRAME_DATA, PECS_MAX_TTL, SELF, NODE_C, 0,
                      payload, sizeof(payload));
        CHECK_INT(popopx_router_handle(&a, -1, frame, len), 0);
        CHECK_INT(popopx_router_poll(&c, out, sizeof(out), &out_len), 0);
        CHECK((int)out_len == (int)len);
        popopx_router_get_stats(&b, &sb);
        CHECK_INT(sb.forwarded, 1);
        popopx_router_get_stats(&c, &sc);
        CHECK_INT(sc.rx_frames, rx_before + 1);
    }

    /* A frame injected with TTL 0 cannot leave the origin. */
    len = mkframe(frame, PECS_FRAME_DATA, 0, SELF, NODE_C, 1, payload,
                  sizeof(payload));
    CHECK_INT(popopx_router_handle(&a, -1, frame, len), POPOPX_ERR_TTL);

    /* Pressure: every message arrives in order. */
    for (i = 0; i < 100; i++) {
        len = mkframe(frame, PECS_FRAME_DATA, PECS_MAX_TTL, SELF, NODE_C,
                      (uint64_t)(10 + i), payload, sizeof(payload));
        CHECK_INT(popopx_router_handle(&a, -1, frame, len), 0);
        CHECK_INT(popopx_router_poll(&c, out, sizeof(out), &out_len), 0);
        CHECK_INT((int)out_len, (int)len);
    }
}

static void test_stats_snapshot(void)
{
    popopx_router r;
    popopx_router_stats st;

    popopx_router_get_stats(NULL, &st);
    CHECK_INT(st.rx_frames, 0);

    popopx_router_init(&r, SELF);
    CHECK_INT(popopx_router_route_add(&r, NODE_B, 0, 1), 0);
    CHECK_INT(popopx_router_route_add(&r, NODE_C, 1, 2), 0);
    popopx_router_get_stats(&r, &st);
    CHECK_INT(st.routes_used, 2);
    CHECK_INT(st.forwarded, 0);
    CHECK_INT(st.dropped_dup, 0);
}

int main(void)
{
    test_pal_install();
    test_link_bookkeeping();
    test_overflow_policies();
    test_broadcast_dedup();
    test_advertise();
    test_advert_relay_and_forwarding();
    test_stats_snapshot();
    return test_report("test_router");
}
