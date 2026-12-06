/*
 * PECS v1.2 - multi-hop mesh tests: advert convergence, flood dedup,
 * multi-hop unicast and TTL-fenced broadcasts.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

#define ID_A 0xA000000000000001ULL
#define ID_B 0xB000000000000002ULL
#define ID_C 0xC000000000000003ULL
#define ID_D 0xD000000000000004ULL

typedef struct wire {
    popopx_router *dest;
    int ingress;
} wire;

static int wire_send(void *ctx, const uint8_t *frame, size_t len)
{
    wire *w = ctx;

    (void)popopx_router_handle(w->dest, w->ingress, frame, len);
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

static int poll_router(popopx_router *r, uint8_t *out, size_t cap,
                       size_t *out_len)
{
    return popopx_router_poll(r, out, cap, out_len);
}

static void test_triangle_adverts(void)
{
    popopx_router a, b, c, d;
    wire ab, ac, ba, bc, bd, ca, cb, dd;
    const popopx_route *rt;
    popopx_router_stats st;
    uint8_t out[PECS_MAX_FRAME_SIZE];
    size_t out_len;

    popopx_router_init(&a, ID_A);
    popopx_router_init(&b, ID_B);
    popopx_router_init(&c, ID_C);
    popopx_router_init(&d, ID_D);
    ab.dest = &b;
    ab.ingress = 0;
    ac.dest = &c;
    ac.ingress = 0;
    ba.dest = &a;
    ba.ingress = 0;
    bc.dest = &c;
    bc.ingress = 1;
    bd.dest = &d;
    bd.ingress = 0;
    ca.dest = &a;
    ca.ingress = 1;
    cb.dest = &b;
    cb.ingress = 1;
    dd.dest = &b;
    dd.ingress = 2;
    CHECK_INT(popopx_router_link_set(&a, 0, wire_send, &ab), 0);
    CHECK_INT(popopx_router_link_set(&a, 1, wire_send, &ac), 0);
    CHECK_INT(popopx_router_link_set(&b, 0, wire_send, &ba), 0);
    CHECK_INT(popopx_router_link_set(&b, 1, wire_send, &bc), 0);
    CHECK_INT(popopx_router_link_set(&b, 2, wire_send, &bd), 0);
    CHECK_INT(popopx_router_link_set(&c, 0, wire_send, &ca), 0);
    CHECK_INT(popopx_router_link_set(&c, 1, wire_send, &cb), 0);
    CHECK_INT(popopx_router_link_set(&d, 0, wire_send, &dd), 0);

    /* One advert round converges the triangle plus the D leaf. */
    CHECK_INT(popopx_router_advertise(&d, 1000), POPOPX_OK);
    CHECK_INT(popopx_router_advertise(&c, 1000), POPOPX_OK);
    CHECK_INT(popopx_router_advertise(&b, 1000), POPOPX_OK);
    CHECK_INT(popopx_router_advertise(&a, 1000), POPOPX_OK);

    rt = popopx_router_route_find(&a, ID_B);
    CHECK(rt != NULL && rt->link == 0 && rt->metric == 1);
    rt = popopx_router_route_find(&a, ID_C);
    CHECK(rt != NULL && rt->link == 1 && rt->metric == 1);
    rt = popopx_router_route_find(&a, ID_D);
    CHECK(rt != NULL && rt->link == 0 && rt->metric == 2);
    rt = popopx_router_route_find(&d, ID_A);
    CHECK(rt != NULL && rt->link == 0 && rt->metric == 2);
    rt = popopx_router_route_find(&d, ID_C);
    CHECK(rt != NULL && rt->metric == 2);

    popopx_router_get_stats(&a, &st);
    CHECK_INT(st.routes_used, 3);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.adverts_relayed >= 3, 1);

    /* Adverts are consumed, never surfaced to the application. */
    CHECK_INT(poll_router(&a, out, sizeof(out), &out_len), POPOPX_ERR_EMPTY);
    CHECK_INT(poll_router(&b, out, sizeof(out), &out_len), POPOPX_ERR_EMPTY);
    CHECK_INT(poll_router(&c, out, sizeof(out), &out_len), POPOPX_ERR_EMPTY);
    CHECK_INT(poll_router(&d, out, sizeof(out), &out_len), POPOPX_ERR_EMPTY);
}

static void test_flood_dedup(void)
{
    popopx_router a, b, c, d;
    wire ab, ac, ba, bc, bd, ca, cb, dd;
    popopx_router_stats st;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t out[PECS_MAX_FRAME_SIZE];
    uint8_t payload[8] = {'s', 't', 'o', 'r', 'm', 0, 0, 0};
    size_t len, out_len;
    int i;
    popopx_router *nodes[4];

    nodes[0] = &a;
    nodes[1] = &b;
    nodes[2] = &c;
    nodes[3] = &d;
    popopx_router_init(&a, ID_A);
    popopx_router_init(&b, ID_B);
    popopx_router_init(&c, ID_C);
    popopx_router_init(&d, ID_D);
    ab.dest = &b;
    ab.ingress = 0;
    ac.dest = &c;
    ac.ingress = 0;
    ba.dest = &a;
    ba.ingress = 0;
    bc.dest = &c;
    bc.ingress = 1;
    bd.dest = &d;
    bd.ingress = 0;
    ca.dest = &a;
    ca.ingress = 1;
    cb.dest = &b;
    cb.ingress = 1;
    dd.dest = &b;
    dd.ingress = 2;
    CHECK_INT(popopx_router_link_set(&a, 0, wire_send, &ab), 0);
    CHECK_INT(popopx_router_link_set(&a, 1, wire_send, &ac), 0);
    CHECK_INT(popopx_router_link_set(&b, 0, wire_send, &ba), 0);
    CHECK_INT(popopx_router_link_set(&b, 1, wire_send, &bc), 0);
    CHECK_INT(popopx_router_link_set(&b, 2, wire_send, &bd), 0);
    CHECK_INT(popopx_router_link_set(&c, 0, wire_send, &ca), 0);
    CHECK_INT(popopx_router_link_set(&c, 1, wire_send, &cb), 0);
    CHECK_INT(popopx_router_link_set(&d, 0, wire_send, &dd), 0);

    /* A flood injected at A visits every node exactly once even though the
     * triangle offers two paths. */
    len = mkframe(frame, PECS_FRAME_DATA, PECS_MAX_TTL, ID_A,
                  PECS_NODE_BROADCAST, 500, payload, sizeof(payload));
    CHECK_INT(popopx_router_handle(&a, -1, frame, len), 0);
    for (i = 0; i < 4; i++) {
        popopx_d2d_frame f;

        CHECK_INT(poll_router(nodes[i], out, sizeof(out), &out_len), 0);
        CHECK_INT(popopx_d2d_parse(&f, out, out_len), 0);
        CHECK_INT((int)(f.src == ID_A), 1);
        CHECK_INT((int)(f.seq == 500), 1);
        CHECK_INT(poll_router(nodes[i], out, sizeof(out), &out_len),
                  POPOPX_ERR_EMPTY);
    }
    popopx_router_get_stats(&a, &st);
    CHECK_INT(st.dropped_dup >= 1, 1);
    popopx_router_get_stats(&c, &st);
    CHECK_INT(st.dropped_dup >= 1, 1);
    popopx_router_get_stats(&b, &st);
    CHECK_INT(st.forwarded >= 2, 1);
}

static void test_multihop_unicast(void)
{
    popopx_router a, b, d;
    wire ab, ba, bd, dd;
    const popopx_route *rt;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t out[PECS_MAX_FRAME_SIZE];
    uint8_t payload[32];
    size_t len, out_len, i;
    popopx_d2d_frame f;

    popopx_router_init(&a, ID_A);
    popopx_router_init(&b, ID_B);
    popopx_router_init(&d, ID_D);
    ab.dest = &b;
    ab.ingress = 0;
    ba.dest = &a;
    ba.ingress = 0;
    bd.dest = &d;
    bd.ingress = 0;
    dd.dest = &b;
    dd.ingress = 1;
    CHECK_INT(popopx_router_link_set(&a, 0, wire_send, &ab), 0);
    CHECK_INT(popopx_router_link_set(&b, 0, wire_send, &ba), 0);
    CHECK_INT(popopx_router_link_set(&b, 1, wire_send, &bd), 0);
    CHECK_INT(popopx_router_link_set(&d, 0, wire_send, &dd), 0);
    CHECK_INT(popopx_router_advertise(&d, 1000), POPOPX_OK);
    CHECK_INT(popopx_router_advertise(&b, 1000), POPOPX_OK);

    rt = popopx_router_route_find(&a, ID_D);
    CHECK(rt != NULL && rt->metric == 2 && rt->link == 0);

    memset(payload, 0x5a, sizeof(payload));
    for (i = 0; i < 100; i++) {
        len = mkframe(frame, PECS_FRAME_DATA, PECS_MAX_TTL, ID_A, ID_D,
                      (uint64_t)i, payload, sizeof(payload));
        CHECK_INT(popopx_router_handle(&a, -1, frame, len), 0);
        CHECK_INT(poll_router(&d, out, sizeof(out), &out_len), 0);
        CHECK_INT(popopx_d2d_parse(&f, out, out_len), 0);
        CHECK_INT((int)(f.seq == i), 1);
        CHECK_INT(f.ttl, PECS_MAX_TTL - 1);
        CHECK(memcmp(f.payload, payload, sizeof(payload)) == 0);
    }
}

static void test_ttl_fence(void)
{
    popopx_router a, b, c, d;
    wire ab, bc, cd, ba, cb, dc;
    popopx_router_stats sc, sd;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t out[PECS_MAX_FRAME_SIZE];
    uint8_t payload[2] = {1, 2};
    size_t len, out_len;

    popopx_router_init(&a, ID_A);
    popopx_router_init(&b, ID_B);
    popopx_router_init(&c, ID_C);
    popopx_router_init(&d, ID_D);
    ab.dest = &b;
    ab.ingress = 0;
    ba.dest = &a;
    ba.ingress = 0;
    bc.dest = &c;
    bc.ingress = 0;
    cb.dest = &b;
    cb.ingress = 1;
    cd.dest = &d;
    cd.ingress = 0;
    dc.dest = &c;
    dc.ingress = 1;
    CHECK_INT(popopx_router_link_set(&a, 0, wire_send, &ab), 0);
    CHECK_INT(popopx_router_link_set(&b, 0, wire_send, &ba), 0);
    CHECK_INT(popopx_router_link_set(&b, 1, wire_send, &bc), 0);
    CHECK_INT(popopx_router_link_set(&c, 0, wire_send, &cb), 0);
    CHECK_INT(popopx_router_link_set(&c, 1, wire_send, &cd), 0);
    CHECK_INT(popopx_router_link_set(&d, 0, wire_send, &dc), 0);

    /* TTL 1 dies one hop after the ingress: C still delivers, D never
     * sees the frame. */
    len = mkframe(frame, PECS_FRAME_DATA, 1, ID_A, PECS_NODE_BROADCAST, 77,
                  payload, sizeof(payload));
    CHECK_INT(popopx_router_handle(&a, -1, frame, len), 0);
    CHECK_INT(poll_router(&a, out, sizeof(out), &out_len), 0);
    CHECK_INT(poll_router(&b, out, sizeof(out), &out_len), 0);
    CHECK_INT(poll_router(&c, out, sizeof(out), &out_len), 0);
    CHECK_INT(poll_router(&d, out, sizeof(out), &out_len), POPOPX_ERR_EMPTY);
    popopx_router_get_stats(&c, &sc);
    CHECK_INT(sc.dropped_ttl >= 1, 1);
    popopx_router_get_stats(&d, &sd);
    CHECK_INT(sd.rx_frames, 0);
}

int main(void)
{
    test_pal_install();
    test_triangle_adverts();
    test_flood_dedup();
    test_multihop_unicast();
    test_ttl_fence();
    return test_report("test_mesh");
}
