/*
 * PECS v1.2 - router extension tests: link bookkeeping, overflow policies,
 * broadcast dedup, route advertisements (v1, signed v2), advert aging and
 * rate limiting, and runtime statistics.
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

/* Capture every frame a link carries (advertise may emit v2 + v1). */
#if PECS_ADVERT_V2_ENABLED
typedef struct capture2 {
    uint8_t frames[4][PECS_MAX_FRAME_SIZE];
    size_t lens[4];
    int calls;
} capture2;

static int cap2_send(void *ctx, const uint8_t *frame, size_t len)
{
    capture2 *c = ctx;

    if (c->calls >= 4 || len > sizeof(c->frames[0]))
        return -1;
    memcpy(c->frames[c->calls], frame, len);
    c->lens[c->calls] = len;
    c->calls++;
    return 0;
}

static void make_id(popopx_identity *id, uint8_t tag)
{
    uint8_t seed[32];

    memset(seed, tag, sizeof(seed));
    CHECK_INT(popopx_identity_from_seed(id, seed), 0);
}
#endif /* PECS_ADVERT_V2_ENABLED */

static void put64le(uint8_t *p, uint64_t v)
{
    int i;

    for (i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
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

#if PECS_ADVERT_V2_ENABLED
static void test_advert_v2_tiers(void)
{
    popopx_identity id_a;
    popopx_signer sa;
    popopx_router a, b, m, n;
    popopx_router_stats st;
    capture2 c;
    const popopx_route *rt;
    uint64_t a_id;

    make_id(&id_a, 0x11);
    popopx_signer_software(&sa, &id_a);
    a_id = popopx_node_id(id_a.pub);

    memset(&c, 0, sizeof(c));
    popopx_router_init(&a, a_id);
    CHECK_INT(popopx_router_set_advert_signer(&a, &sa), 0);
    CHECK_INT(popopx_router_link_set(&a, 0, cap2_send, &c), 0);
    CHECK_INT(popopx_router_advertise(&a, 1000), 0);
    CHECK_INT(c.calls, 2); /* signed v2 first, then the v1 copy */
    CHECK_INT(c.frames[0][PECS_D2D_HEADER_SIZE + 1],
              PECS_ADVERT_VERSION_SIGNED);
    CHECK_INT(c.frames[1][PECS_D2D_HEADER_SIZE + 1], PECS_ADVERT_VERSION);

    /* A receiver that pins a's key promotes the routes to TRUSTED. */
    popopx_router_init(&b, NODE_B);
    CHECK_INT(popopx_router_set_advert_issuer(&b, id_a.pub), 0);
    CHECK_INT(popopx_router_handle(&b, 0, c.frames[0], c.lens[0]), 0);
    rt = popopx_router_route_find(&b, a_id);
    CHECK(rt != NULL && rt->kind == PECS_ROUTE_KIND_TRUSTED);
    CHECK(rt != NULL && rt->link == 0 && rt->metric == 1);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.adverts_trusted, 1);

    /* The v1 copy must not downgrade the TRUSTED route. */
    CHECK_INT(popopx_router_handle(&b, 0, c.frames[1], c.lens[1]), 0);
    rt = popopx_router_route_find(&b, a_id);
    CHECK(rt != NULL && rt->kind == PECS_ROUTE_KIND_TRUSTED);

    /* Same signed frame without the pin: valid, but notice level only. */
    popopx_router_init(&m, NODE_C);
    CHECK_INT(popopx_router_handle(&m, 0, c.frames[0], c.lens[0]), 0);
    rt = popopx_router_route_find(&m, a_id);
    CHECK(rt != NULL && rt->kind == PECS_ROUTE_KIND_ADVERT);
    popopx_router_get_stats(&m, &st);
    CHECK_INT(st.adverts_trusted, 0);

    /* An old (v1-only) sender still teaches routes at notice level. */
    popopx_router_init(&n, NODE_C);
    CHECK_INT(popopx_router_handle(&n, 0, c.frames[1], c.lens[1]), 0);
    rt = popopx_router_route_find(&n, a_id);
    CHECK(rt != NULL && rt->kind == PECS_ROUTE_KIND_ADVERT);

    /* Without the pin a later advert cannot promote, and historic TRUSTED
     * routes are not re-promoted either. */
    CHECK_INT(popopx_router_set_advert_issuer(&b, NULL), 0);
    CHECK_INT(b.adv_trusted_set, 0);
    CHECK_INT(popopx_router_advertise(
                  &a, 1000 + (uint64_t)PECS_ROUTE_ADVERTISE_MS), 0);
    CHECK_INT(popopx_router_handle(&b, 0, c.frames[0], c.lens[0]), 0);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.adverts_trusted, 1); /* no new promotion happened */
    rt = popopx_router_route_find(&b, a_id);
    CHECK(rt != NULL && rt->kind == PECS_ROUTE_KIND_TRUSTED);
}

static void test_advert_v2_relay(void)
{
    popopx_identity id_a;
    popopx_signer sa;
    popopx_router a, b, c;
    popopx_router_stats sb, sc;
    wire ab, ba, bc, cb;
    const popopx_route *rt;
    uint64_t a_id;

    make_id(&id_a, 0x22);
    popopx_signer_software(&sa, &id_a);
    a_id = popopx_node_id(id_a.pub);

    popopx_router_init(&a, a_id);
    CHECK_INT(popopx_router_set_advert_signer(&a, &sa), 0);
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
    CHECK_INT(popopx_router_set_advert_issuer(&c, id_a.pub), 0);

    /* B relays both copies; at C the v2 copy still verifies after the
     * per-hop metric bump, and the route is two hops away. */
    CHECK_INT(popopx_router_advertise(&a, 1000), 0);
    rt = popopx_router_route_find(&c, a_id);
    CHECK(rt != NULL && rt->link == 0 && rt->metric == 2);
    CHECK(rt != NULL && rt->kind == PECS_ROUTE_KIND_TRUSTED);
    popopx_router_get_stats(&b, &sb);
    CHECK_INT(sb.adverts_relayed, 2);
    popopx_router_get_stats(&c, &sc);
    CHECK_INT(sc.adverts_trusted, 1);

    /* The relayed frame kept its signature: C can re-verify it as v2. */
    CHECK_INT(sc.adverts_sig_rejected, 0);
}

static void test_advert_v2_rejects(void)
{
    popopx_identity id_a;
    popopx_signer sa;
    popopx_router a, b;
    popopx_router_stats st;
    capture2 c;
    capture drop;
    uint8_t bad[PECS_MAX_FRAME_SIZE];
    size_t bad_len;
    uint64_t a_id;

    make_id(&id_a, 0x33);
    popopx_signer_software(&sa, &id_a);
    a_id = popopx_node_id(id_a.pub);

    memset(&c, 0, sizeof(c));
    popopx_router_init(&a, a_id);
    CHECK_INT(popopx_router_set_advert_signer(&a, &sa), 0);
    CHECK_INT(popopx_router_route_add(&a, NODE_C, 0, 1), 0);
    CHECK_INT(popopx_router_link_set(&a, 0, cap2_send, &c), 0);
    CHECK_INT(popopx_router_advertise(&a, 1000), 0);
    CHECK_INT(c.calls, 2);

    memset(&drop, 0, sizeof(drop));
    popopx_router_init(&b, NODE_B);
    CHECK_INT(popopx_router_link_set(&b, 1, cap_send, &drop), 0);

    /* Tampered dst inside the signed list. */
    memcpy(bad, c.frames[0], c.lens[0]);
    bad_len = c.lens[0];
    bad[PECS_D2D_HEADER_SIZE + PECS_ADVERT_HEADER_SIZE] ^= 0x01;
    CHECK_INT(popopx_router_handle_at(&b, 0, bad, bad_len, 1000),
              POPOPX_ERR_CREDENTIAL);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.adverts_sig_rejected, 1);
    CHECK(popopx_router_route_find(&b, a_id) == NULL);
    CHECK_INT(drop.calls, 0); /* rejected adverts are never relayed */

    /* Forged source: the frame claims a different origin than its signer. */
    memcpy(bad, c.frames[0], c.lens[0]);
    put64le(bad + 8, a_id ^ 0x5a5aULL);
    CHECK_INT(popopx_router_handle_at(&b, 0, bad, bad_len, 1000),
              POPOPX_ERR_CREDENTIAL);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.adverts_sig_rejected, 2);
    CHECK(popopx_router_route_find(&b, a_id) == NULL);

    /* Broken signature byte. */
    memcpy(bad, c.frames[0], c.lens[0]);
    bad[bad_len - 1] ^= 0x80;
    CHECK_INT(popopx_router_handle_at(&b, 0, bad, bad_len, 1000),
              POPOPX_ERR_CREDENTIAL);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.adverts_sig_rejected, 3);
    CHECK_INT(drop.calls, 0);

    /* Entry count beyond the table bound is malformed, not verified. */
    memcpy(bad, c.frames[0], c.lens[0]);
    bad[PECS_D2D_HEADER_SIZE + 2] = PECS_ADVERT_MAX_ENTRIES + 1;
    CHECK_INT(popopx_router_handle_at(&b, 0, bad, bad_len, 1000),
              POPOPX_ERR_ARG);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.dropped_malformed, 1);
    CHECK_INT(st.adverts_sig_rejected, 3);

    /* A v2 header with a v1-sized payload is malformed as well. */
    bad_len = PECS_D2D_HEADER_SIZE + PECS_ADVERT_HEADER_SIZE +
              PECS_ADVERT_ENTRY_SIZE * 2;
    memcpy(bad, c.frames[0], bad_len);
    bad[PECS_D2D_HEADER_SIZE + 2] = 2;
    CHECK_INT(popopx_router_handle_at(&b, 0, bad, bad_len, 1000),
              POPOPX_ERR_ARG);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.dropped_malformed, 2);
}
#endif /* PECS_ADVERT_V2_ENABLED */

static void test_advert_rate_limit(void)
{
    popopx_router b, z;
    popopx_router_stats st;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t payload[PECS_ADVERT_HEADER_SIZE + PECS_ADVERT_ENTRY_SIZE];
    size_t len;
    int i;

    memset(payload, 0, sizeof(payload));
    payload[0] = PECS_CTRL_ROUTE_ADVERTISE;
    payload[1] = PECS_ADVERT_VERSION;
    payload[2] = 1;
    put64le(payload + PECS_ADVERT_HEADER_SIZE, NODE_C);
    len = mkframe(frame, PECS_FRAME_CONTROL, 4, NODE_C, PECS_NODE_BROADCAST, 1,
                  payload, sizeof(payload));
    CHECK(len > 0);

    popopx_router_init(&b, NODE_B);
    for (i = 0; i < PECS_ADVERT_RATE_MAX; i++)
        CHECK_INT(popopx_router_handle_at(&b, 0, frame, len, 1000), 0);
    CHECK_INT(popopx_router_handle_at(&b, 0, frame, len, 1000),
              POPOPX_ERR_WAIT);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.adverts_rate_limited, 1);
    /* The learned route is still there: the limit only drops excess. */
    CHECK(popopx_router_route_find(&b, NODE_C) != NULL);

    /* Window is still closed one millisecond early. */
    CHECK_INT(popopx_router_handle_at(
                  &b, 0, frame, len,
                  1000 + (uint64_t)PECS_ADVERT_RATE_WINDOW_MS - 1),
              POPOPX_ERR_WAIT);
    /* A different ingress link has its own window. */
    CHECK_INT(popopx_router_handle_at(&b, 1, frame, len, 1000), 0);
    /* A full window later the link accepts again. */
    for (i = 0; i < PECS_ADVERT_RATE_MAX; i++)
        CHECK_INT(popopx_router_handle_at(
                      &b, 0, frame, len,
                      1000 + (uint64_t)PECS_ADVERT_RATE_WINDOW_MS),
                  0);
    CHECK_INT(popopx_router_handle_at(
                  &b, 0, frame, len,
                  1000 + (uint64_t)PECS_ADVERT_RATE_WINDOW_MS),
              POPOPX_ERR_WAIT);
    popopx_router_get_stats(&b, &st);
    /* Three refusals so far: first overflow, the last millisecond of the
     * window, and the overflow of the second window. */
    CHECK_INT(st.adverts_rate_limited, 3);

    /* No clock: the limiter is disabled. */
    popopx_router_init(&z, NODE_B);
    for (i = 0; i < 2 * PECS_ADVERT_RATE_MAX + 4; i++)
        CHECK_INT(popopx_router_handle_at(&z, 0, frame, len, 0), 0);
    popopx_router_get_stats(&z, &st);
    CHECK_INT(st.adverts_rate_limited, 0);

    /* An out-of-range ingress link index never enters the route table. */
    popopx_router_init(&z, NODE_B);
    CHECK_INT(popopx_router_handle_at(&z, (int)PECS_MAX_LINKS + 3, frame, len,
                                      1000),
              0);
    CHECK(popopx_router_route_find(&z, NODE_C) == NULL);
}

static void test_advert_aging(void)
{
    popopx_router b;
    popopx_router_stats st;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t payload[PECS_ADVERT_HEADER_SIZE + PECS_ADVERT_ENTRY_SIZE];
    const uint64_t lifetime = (uint64_t)PECS_ROUTE_ADVERTISE_LIFETIME_MS;
    const uint64_t t0 = 5000;
    const popopx_route *rt;
    size_t len;

    memset(payload, 0, sizeof(payload));
    payload[0] = PECS_CTRL_ROUTE_ADVERTISE;
    payload[1] = PECS_ADVERT_VERSION;
    payload[2] = 1;
    put64le(payload + PECS_ADVERT_HEADER_SIZE, NODE_C);
    len = mkframe(frame, PECS_FRAME_CONTROL, 4, NODE_C, PECS_NODE_BROADCAST, 1,
                  payload, sizeof(payload));
    CHECK(len > 0);

    popopx_router_init(&b, NODE_B);
    /* Learned before any tick ever ran: the first tick warms it up. */
    CHECK_INT(popopx_router_handle(&b, 0, frame, len), 0);
    CHECK_INT(popopx_router_tick(&b, t0), 0);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.routes_expired, 0);
    CHECK(popopx_router_route_find(&b, NODE_C) != NULL);

    /* One millisecond short of the lifetime the route is still fresh. */
    CHECK_INT(popopx_router_tick(&b, t0 + lifetime - 1), 0);
    CHECK(popopx_router_route_find(&b, NODE_C) != NULL);

    /* A refresh through handle() (which uses the ticked clock) extends it. */
    CHECK_INT(popopx_router_handle(&b, 0, frame, len), 0);
    CHECK_INT(popopx_router_tick(&b, t0 + 2 * lifetime - 2), 0);
    CHECK(popopx_router_route_find(&b, NODE_C) != NULL);

    /* Without new evidence the route expires exactly at the boundary. */
    CHECK_INT(popopx_router_tick(&b, t0 + 2 * lifetime - 1), 0);
    CHECK(popopx_router_route_find(&b, NODE_C) == NULL);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.routes_expired, 1);

    /* Static (operator-pinned) routes never age out. */
    CHECK_INT(popopx_router_route_add(&b, NODE_C, 0, 1), 0);
    CHECK_INT(popopx_router_tick(&b, t0 + 10 * lifetime), 0);
    rt = popopx_router_route_find(&b, NODE_C);
    CHECK(rt != NULL && rt->kind == PECS_ROUTE_KIND_STATIC);

    /* tick(0) is a no-op: no clock, no aging, timestamp unchanged.
     * The STATIC route also proves adverts cannot age it away. */
    CHECK_INT(popopx_router_handle(&b, 0, frame, len), 0);
    CHECK(popopx_router_route_find(&b, NODE_C) != NULL);
    {
        uint64_t keep = b.now_ms;

        CHECK_INT(popopx_router_tick(&b, 0), 0);
        CHECK_INT(b.now_ms, keep);
        CHECK(popopx_router_route_find(&b, NODE_C) != NULL);
    }

    CHECK_INT(popopx_router_tick(NULL, 5), POPOPX_ERR_ARG);
}

#if PECS_ADVERT_V2_ENABLED
static int failing_sign(void *ctx, const void *msg, size_t len,
                        uint8_t sig[PECS_ED25519_SIG_LEN])
{
    (void)ctx;
    (void)msg;
    (void)len;
    (void)sig;
    return POPOPX_ERR_CRYPTO;
}

static int fixed_pub(void *ctx, uint8_t ed_pub[PECS_ED25519_PUB_LEN])
{
    memcpy(ed_pub, ctx, PECS_ED25519_PUB_LEN);
    return POPOPX_OK;
}

static int broken_pub(void *ctx, uint8_t ed_pub[PECS_ED25519_PUB_LEN])
{
    (void)ctx;
    (void)ed_pub;
    return POPOPX_ERR_IO;
}

static void test_advert_max_payload(void)
{
    popopx_identity id_a;
    popopx_signer sa;
    popopx_router a, b;
    popopx_router_stats st;
    capture2 c;
    const popopx_route *rt;
    uint64_t a_id;
    uint8_t i;

    make_id(&id_a, 0x44);
    popopx_signer_software(&sa, &id_a);
    a_id = popopx_node_id(id_a.pub);

    memset(&c, 0, sizeof(c));
    popopx_router_init(&a, a_id);
    CHECK_INT(popopx_router_set_advert_signer(&a, &sa), 0);
    CHECK_INT(popopx_router_link_set(&a, 0, cap2_send, &c), 0);
    for (i = 0; i < PECS_MAX_ROUTES; i++)
        CHECK_INT(popopx_router_route_add(&a, 0x9000000000000000ULL + i, 0,
                                          1),
                  0);
    CHECK_INT(popopx_router_advertise(&a, 1000), 0);
    CHECK_INT(c.calls, 2);
    /* 17 entries at the default table: v2 = 34+3+9*17+96 = 286 B,
     * v1 = 34+3+9*17 = 190 B. */
#if PECS_MAX_ROUTES == 16
    CHECK_INT(c.lens[0], 286);
    CHECK_INT(c.lens[1], 190);
    CHECK_INT(c.frames[0][PECS_D2D_HEADER_SIZE + 2], 17);
    CHECK_INT(c.frames[1][PECS_D2D_HEADER_SIZE + 2], 17);
#endif
    CHECK_INT(c.lens[0], PECS_D2D_HEADER_SIZE + PECS_ADVERT_MAX_PAYLOAD_V2);
    CHECK_INT(c.lens[1],
              PECS_D2D_HEADER_SIZE + PECS_ADVERT_HEADER_SIZE +
                  PECS_ADVERT_ENTRY_SIZE * PECS_ADVERT_MAX_ENTRIES);
    CHECK_INT(c.frames[0][PECS_D2D_HEADER_SIZE + 2], PECS_ADVERT_MAX_ENTRIES);
    CHECK_INT(c.frames[1][PECS_D2D_HEADER_SIZE + 2], PECS_ADVERT_MAX_ENTRIES);
    CHECK_INT(c.frames[0][PECS_D2D_HEADER_SIZE + 1],
              PECS_ADVERT_VERSION_SIGNED);
    CHECK_INT(c.frames[1][PECS_D2D_HEADER_SIZE + 1], PECS_ADVERT_VERSION);

    /* The maximum-size signed frame still verifies end to end. */
    popopx_router_init(&b, NODE_B);
    CHECK_INT(popopx_router_set_advert_issuer(&b, id_a.pub), 0);
    CHECK_INT(popopx_router_handle(&b, 0, c.frames[0], c.lens[0]), 0);
    rt = popopx_router_route_find(&b, a_id);
    CHECK(rt != NULL && rt->kind == PECS_ROUTE_KIND_TRUSTED);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.adverts_trusted, 1);
    CHECK_INT(st.dropped_malformed, 0);
}

static void test_advert_signer_failure(void)
{
    popopx_identity id_a;
    popopx_signer good, bad, nopub;
    popopx_router a;
    popopx_router_stats st;
    capture2 c;
    uint64_t a_id;

    make_id(&id_a, 0x55);
    popopx_signer_software(&good, &id_a);
    a_id = popopx_node_id(id_a.pub);

    memset(&c, 0, sizeof(c));
    popopx_router_init(&a, a_id);
    CHECK_INT(popopx_router_link_set(&a, 0, cap2_send, &c), 0);

    /* pubkey() failing at set time is reported and leaves no signer. */
    memset(&nopub, 0, sizeof(nopub));
    nopub.pubkey = broken_pub;
    nopub.sign = failing_sign;
    CHECK_INT(popopx_router_set_advert_signer(&a, &nopub), POPOPX_ERR_IO);
    CHECK_INT(a.adv_signer_set, 0);

    /* A failed signature must not leak an unsigned frame. */
    bad.pubkey = fixed_pub;
    bad.sign = failing_sign;
    bad.ctx = id_a.pub;
    CHECK_INT(popopx_router_set_advert_signer(&a, &bad), 0);
    CHECK_INT(popopx_router_advertise(&a, 1000), POPOPX_ERR_CRYPTO);
    CHECK_INT(c.calls, 0);
    popopx_router_get_stats(&a, &st);
    CHECK_INT(st.adverts_sent, 0);

    /* Swapping in a healthy signer recovers the dual send. */
    CHECK_INT(popopx_router_set_advert_signer(&a, &good), 0);
    CHECK_INT(popopx_router_advertise(&a, 1000), 0);
    CHECK_INT(c.calls, 2);
    popopx_router_get_stats(&a, &st);
    CHECK_INT(st.adverts_sent, 1);

    /* Clearing the signer returns to v1-only adverts. */
    CHECK_INT(popopx_router_set_advert_signer(&a, NULL), 0);
    CHECK_INT(a.adv_signer_set, 0);
    memset(&c, 0, sizeof(c));
    CHECK_INT(popopx_router_advertise(
                  &a, 1000 + (uint64_t)PECS_ROUTE_ADVERTISE_MS),
              0);
    CHECK_INT(c.calls, 1);
    CHECK_INT(c.frames[0][PECS_D2D_HEADER_SIZE + 1], PECS_ADVERT_VERSION);
}
#endif /* PECS_ADVERT_V2_ENABLED */

static void test_broadcast_dedup_eviction(void)
{
    popopx_router r;
    popopx_router_stats st;
    capture c;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t out[PECS_MAX_FRAME_SIZE];
    uint8_t payload[2] = {1, 2};
    size_t len, out_len;
    int i;

    memset(&c, 0, sizeof(c));
    popopx_router_init(&r, SELF);
    CHECK_INT(popopx_router_link_set(&r, 0, cap_send, &c), 0);

    len = mkframe(frame, PECS_FRAME_CONTROL, 4, NODE_B, PECS_NODE_BROADCAST, 1,
                  payload, sizeof(payload));
    CHECK_INT(popopx_router_handle(&r, 1, frame, len), 0);
    CHECK_INT(c.calls, 1);

    /* More distinct broadcasts than dedup slots: the table wraps. */
    for (i = 0; i < PECS_BCAST_DEDUP_SLOTS; i++) {
        len = mkframe(frame, PECS_FRAME_CONTROL, 4, NODE_C,
                      PECS_NODE_BROADCAST, 100 + (uint64_t)i, payload,
                      sizeof(payload));
        CHECK_INT(popopx_router_handle(&r, 1, frame, len), 0);
    }
    CHECK_INT(c.calls, 1 + PECS_BCAST_DEDUP_SLOTS);

    /* The oldest entry was evicted, so its replay is new traffic again. */
    len = mkframe(frame, PECS_FRAME_CONTROL, 4, NODE_B, PECS_NODE_BROADCAST, 1,
                  payload, sizeof(payload));
    CHECK_INT(popopx_router_handle(&r, 1, frame, len), 0);
    CHECK_INT(c.calls, 2 + PECS_BCAST_DEDUP_SLOTS);
    popopx_router_get_stats(&r, &st);
    CHECK_INT(st.dropped_dup, 0);
    CHECK_INT(st.forwarded, 2 + PECS_BCAST_DEDUP_SLOTS);

    while (popopx_router_poll(&r, out, sizeof(out), &out_len) == POPOPX_OK)
        ;
}

#if PECS_ADVERT_V2_ENABLED
static void test_advert_tiers_upgrade(void)
{
    popopx_identity id_a;
    popopx_signer sa;
    popopx_router a, b, t, f;
    popopx_router_stats st;
    capture2 c;
    const popopx_route *rt;
    uint8_t payload[PECS_ADVERT_HEADER_SIZE + PECS_ADVERT_ENTRY_SIZE];
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    size_t len;
    uint64_t a_id;
    int i;

    make_id(&id_a, 0x66);
    popopx_signer_software(&sa, &id_a);
    a_id = popopx_node_id(id_a.pub);

    /* A hand-built v1 advert that claims a is 5 hops from the receiver, so
     * the receiver records metric 6. */
    memset(payload, 0, sizeof(payload));
    payload[0] = PECS_CTRL_ROUTE_ADVERTISE;
    payload[1] = PECS_ADVERT_VERSION;
    payload[2] = 1;
    put64le(payload + PECS_ADVERT_HEADER_SIZE, a_id);
    payload[PECS_ADVERT_HEADER_SIZE + 8] = 5;
    len = mkframe(frame, PECS_FRAME_CONTROL, 4, a_id, PECS_NODE_BROADCAST, 1,
                  payload, sizeof(payload));
    CHECK(len > 0);

    /* Learn at notice level first, then pin the issuer: the signed v2 copy
     * upgrades the route and rewrites link and metric. */
    popopx_router_init(&b, NODE_B);
    CHECK_INT(popopx_router_handle_at(&b, 0, frame, len, 1000), 0);
    rt = popopx_router_route_find(&b, a_id);
    CHECK(rt != NULL && rt->kind == PECS_ROUTE_KIND_ADVERT);
    CHECK(rt != NULL && rt->link == 0 && rt->metric == 6);

    memset(&c, 0, sizeof(c));
    popopx_router_init(&a, a_id);
    CHECK_INT(popopx_router_set_advert_signer(&a, &sa), 0);
    CHECK_INT(popopx_router_link_set(&a, 0, cap2_send, &c), 0);
    CHECK_INT(popopx_router_advertise(&a, 1000), 0);
    CHECK_INT(c.calls, 2); /* signed v2, then the v1 copy */

    CHECK_INT(popopx_router_set_advert_issuer(&b, id_a.pub), 0);
    CHECK_INT(popopx_router_handle_at(&b, 1, c.frames[0], c.lens[0], 1500), 0);
    rt = popopx_router_route_find(&b, a_id);
    CHECK(rt != NULL && rt->kind == PECS_ROUTE_KIND_TRUSTED);
    CHECK(rt != NULL && rt->link == 1 && rt->metric == 1);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.adverts_trusted, 1);

    /* Same-tier repeat refreshes seen_ms without changing the route. */
    popopx_router_init(&t, NODE_C);
    CHECK_INT(popopx_router_handle_at(&t, 1, frame, len, 1000), 0);
    rt = popopx_router_route_find(&t, a_id);
    CHECK(rt != NULL && rt->seen_ms == 1000 && rt->metric == 6);
    CHECK_INT(popopx_router_handle_at(&t, 1, frame, len, 1500), 0);
    rt = popopx_router_route_find(&t, a_id);
    CHECK(rt != NULL && rt->seen_ms == 1500 && rt->metric == 6);
    CHECK_INT(rt->kind, PECS_ROUTE_KIND_ADVERT);

    /* A full table silently drops the advert instead of evicting a route. */
    popopx_router_init(&f, NODE_C);
    for (i = 0; i < PECS_MAX_ROUTES; i++)
        CHECK_INT(popopx_router_route_add(&f, 0xa000000000000000ULL + (uint64_t)i,
                                          0, 1),
                  0);
    CHECK_INT(popopx_router_handle_at(&f, 1, frame, len, 1000), 0);
    CHECK(popopx_router_route_find(&f, a_id) == NULL);
    popopx_router_get_stats(&f, &st);
    CHECK_INT(st.routes_used, PECS_MAX_ROUTES);
}
#endif /* PECS_ADVERT_V2_ENABLED */

static int fail_send(void *ctx, const uint8_t *frame, size_t len)
{
    (void)ctx;
    (void)frame;
    (void)len;
    return -1;
}

static void test_advert_relay_failure(void)
{
    popopx_router a, b;
    popopx_router_stats st;
    wire ab;
    capture c;
    uint8_t payload[PECS_ADVERT_HEADER_SIZE + PECS_ADVERT_ENTRY_SIZE];
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    size_t len;

    memset(payload, 0, sizeof(payload));
    payload[0] = PECS_CTRL_ROUTE_ADVERTISE;
    payload[1] = PECS_ADVERT_VERSION;
    payload[2] = 1;
    put64le(payload + PECS_ADVERT_HEADER_SIZE, NODE_C);
    len = mkframe(frame, PECS_FRAME_CONTROL, 4, NODE_C, PECS_NODE_BROADCAST, 1,
                  payload, sizeof(payload));
    CHECK(len > 0);

    memset(&c, 0, sizeof(c));
    popopx_router_init(&a, SELF);
    popopx_router_init(&b, NODE_B);
    ab.dst = &b;
    ab.in_link = 0;
    CHECK_INT(popopx_router_link_set(&a, 0, wire_send, &ab), 0);
    CHECK_INT(popopx_router_link_set(&b, 0, cap_send, &c), 0);
    CHECK_INT(popopx_router_link_set(&b, 1, fail_send, NULL), 0);

    /* b consumes the advert and tries to relay it out of link 1 only; the
     * transmit failure is counted, the route still lands locally. */
    CHECK_INT(popopx_router_handle(&b, 0, frame, len), 0);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.adverts_relayed, 0);
    CHECK_INT(st.dropped_full, 1);
    CHECK_INT(st.dropped_malformed, 0);
    CHECK(popopx_router_route_find(&b, NODE_C) != NULL);
}

static void test_router_guards(void)
{
    popopx_router r;
    popopx_signer empty;
    uint8_t out[8];
    size_t len = 0;

    memset(&empty, 0, sizeof(empty));
    popopx_router_init(NULL, SELF);
    CHECK(popopx_router_route_find(NULL, SELF) == NULL);
    CHECK_INT(popopx_router_route_del(NULL, SELF), POPOPX_ERR_ARG);
    popopx_router_init(&r, SELF);
    CHECK_INT(popopx_router_route_del(&r, SELF), POPOPX_ERR_NOTFOUND);
    CHECK_INT(popopx_router_set_advert_signer(NULL, NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_router_set_advert_signer(&r, &empty), POPOPX_ERR_ARG);
    CHECK_INT(popopx_router_set_advert_issuer(NULL, NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_router_advertise(NULL, 1000), POPOPX_ERR_ARG);
    popopx_router_set_overflow(NULL, PECS_QUEUE_DROP_OLDEST);
    popopx_router_get_stats(&r, NULL);
    CHECK_INT(popopx_router_poll(NULL, out, sizeof(out), &len),
              POPOPX_ERR_ARG);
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
#if PECS_ADVERT_V2_ENABLED
    test_advert_v2_tiers();
    test_advert_v2_relay();
    test_advert_v2_rejects();
#endif
    test_advert_rate_limit();
    test_advert_aging();
#if PECS_ADVERT_V2_ENABLED
    test_advert_max_payload();
    test_advert_signer_failure();
    test_advert_tiers_upgrade();
#endif
    test_broadcast_dedup_eviction();
    test_advert_relay_failure();
    test_router_guards();
    return test_report("test_router");
}
