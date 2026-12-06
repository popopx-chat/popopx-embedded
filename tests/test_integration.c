/*
 * PECS v1.0 - integration: A <-> B encrypted session routed through relay R.
 *
 * A and B run a Noise XX handshake end-to-end; every handshake and transport
 * message travels as a D2D frame over the relay. The relay forwards frames
 * without access to plaintext, and the E2E ciphertext is bound to the routing
 * header via AEAD associated data (TTL byte zeroed: routers decrement it).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "test_util.h"

typedef struct node {
    popopx_router router;
    popopx_session sess;
} node;

typedef struct wire {
    popopx_router *peer;
    int peer_in_link;
} wire;

static int wire_send(void *ctx, const uint8_t *frame, size_t len)
{
    wire *w = ctx;

    return popopx_router_handle(w->peer, w->peer_in_link, frame, len);
}

typedef struct net3 {
    node a, b, relay;
    wire a_out, b_out, r_to_a, r_to_b;
    uint64_t ida, idb, idr;
} net3;

static void net_up(net3 *n, const popopx_identity *ida,
                   const popopx_identity *idb, const popopx_identity *idr)
{
    n->ida = popopx_node_id(ida->pub);
    n->idb = popopx_node_id(idb->pub);
    n->idr = popopx_node_id(idr->pub);

    popopx_router_init(&n->a.router, n->ida);
    popopx_router_init(&n->b.router, n->idb);
    popopx_router_init(&n->relay.router, n->idr);

    n->a_out.peer = &n->relay.router;
    n->a_out.peer_in_link = 0;
    CHECK_INT(popopx_router_link_set(&n->a.router, 0, wire_send, &n->a_out),
              0);
    n->b_out.peer = &n->relay.router;
    n->b_out.peer_in_link = 1;
    CHECK_INT(popopx_router_link_set(&n->b.router, 0, wire_send, &n->b_out),
              0);
    n->r_to_a.peer = &n->a.router;
    n->r_to_a.peer_in_link = 0;
    CHECK_INT(popopx_router_link_set(&n->relay.router, 0, wire_send,
                                     &n->r_to_a),
              0);
    n->r_to_b.peer = &n->b.router;
    n->r_to_b.peer_in_link = 1;
    CHECK_INT(popopx_router_link_set(&n->relay.router, 1, wire_send,
                                     &n->r_to_b),
              0);

    CHECK_INT(popopx_router_route_add(&n->relay.router, n->ida, 0, 1), 0);
    CHECK_INT(popopx_router_route_add(&n->relay.router, n->idb, 1, 1), 0);
    CHECK_INT(popopx_router_route_add(&n->a.router, n->idb, 0, 1), 0);
    CHECK_INT(popopx_router_route_add(&n->b.router, n->ida, 0, 1), 0);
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

static int relay_poll_empty(net3 *n)
{
    uint8_t out[PECS_MAX_FRAME_SIZE];
    size_t len;

    return popopx_router_poll(&n->relay.router, out, sizeof(out), &len) ==
           POPOPX_ERR_EMPTY;
}

/* Sender-side seal over a header whose TTL byte is zeroed for the AAD. */
static size_t build_encrypted(popopx_session *s, uint8_t *frame, uint8_t ttl,
                              uint64_t src, uint64_t dst, const uint8_t *pt,
                              size_t pt_len)
{
    popopx_d2d_frame f;
    uint8_t aad[PECS_D2D_HEADER_SIZE];
    size_t h, cl;

    memset(&f, 0, sizeof(f));
    f.type = PECS_FRAME_DATA;
    f.flags = PECS_FRAME_FLAG_ENCRYPTED;
    f.ttl = ttl;
    f.src = src;
    f.dst = dst;
    f.seq = popopx_session_next_tx_seq(s);
    f.payload_len = (uint16_t)(pt_len + PECS_AEAD_TAG_LEN);
    h = popopx_d2d_header_write(frame, &f);
    if (h == 0)
        return 0;
    memcpy(aad, frame, h);
    aad[5] = 0;
    if (popopx_session_seal(s, aad, sizeof(aad), pt, pt_len, frame + h,
                            PECS_MAX_FRAME_SIZE - h, &cl) != POPOPX_OK)
        return 0;
    return h + cl;
}

static int open_encrypted(popopx_session *s, const uint8_t *frame, size_t len,
                          uint8_t *pt, size_t cap, size_t *pt_len)
{
    popopx_d2d_frame f;
    uint8_t aad[PECS_D2D_HEADER_SIZE];

    if (popopx_d2d_parse(&f, frame, len) != POPOPX_OK)
        return POPOPX_ERR_ARG;
    if (!(f.flags & PECS_FRAME_FLAG_ENCRYPTED) ||
        f.type != PECS_FRAME_DATA)
        return POPOPX_ERR_ARG;
    memcpy(aad, frame, sizeof(aad));
    aad[5] = 0;
    return popopx_session_open(s, f.seq, aad, sizeof(aad), f.payload,
                               f.payload_len, pt, cap, pt_len);
}

static void handshake(net3 *n)
{
    uint8_t msg[300], m1[300], m2[300];
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t p[64];
    popopx_d2d_frame df;
    size_t l, fl, pl;

    CHECK_INT(popopx_session_write(&n->a.sess, msg, sizeof(msg), NULL, 0, &l),
              0);
    memcpy(m1, msg, l);

    /* m1: A -> B (two hops). */
    CHECK_INT(mkframe(frame, PECS_FRAME_CONTROL, 0, 2, n->ida, n->idb, 0, m1,
                      l) != 0,
              1);
    CHECK_INT(popopx_router_handle(&n->a.router, -1, frame,
                                   PECS_D2D_HEADER_SIZE + l),
              0);
    CHECK_INT((int)relay_poll_empty(n), 1);
    CHECK_INT(popopx_router_poll(&n->b.router, frame, sizeof(frame), &fl), 0);
    CHECK_INT(popopx_d2d_parse(&df, frame, fl), 0);
    CHECK_INT(df.ttl, 1); /* the relay decremented 2 -> 1 */
    CHECK_INT((int)(df.dst == n->idb && df.src == n->ida), 1);
    CHECK_INT((int)df.payload_len, (int)l);
    CHECK(memcmp(df.payload, m1, l) == 0);
    CHECK_INT(popopx_session_read(&n->b.sess, df.payload, df.payload_len, p,
                                  sizeof(p), &pl),
              0);

    /* m2: B -> A. */
    CHECK_INT(popopx_session_write(&n->b.sess, msg, sizeof(msg), NULL, 0, &l),
              0);
    memcpy(m2, msg, l);
    CHECK_INT(mkframe(frame, PECS_FRAME_CONTROL, 0, 2, n->idb, n->ida, 0, m2,
                      l) != 0,
              1);
    CHECK_INT(popopx_router_handle(&n->b.router, -1, frame,
                                   PECS_D2D_HEADER_SIZE + l),
              0);
    CHECK_INT((int)relay_poll_empty(n), 1);
    CHECK_INT(popopx_router_poll(&n->a.router, frame, sizeof(frame), &fl), 0);
    CHECK_INT(popopx_d2d_parse(&df, frame, fl), 0);
    CHECK_INT(popopx_session_read(&n->a.sess, df.payload, df.payload_len, p,
                                  sizeof(p), &pl),
              0);

    /* m3: A -> B; both sides split transport keys. */
    CHECK_INT(popopx_session_write(&n->a.sess, msg, sizeof(msg), NULL, 0, &l),
              0);
    CHECK_INT(mkframe(frame, PECS_FRAME_CONTROL, 0, 2, n->ida, n->idb, 0, msg,
                      l) != 0,
              1);
    CHECK_INT(popopx_router_handle(&n->a.router, -1, frame,
                                   PECS_D2D_HEADER_SIZE + l),
              0);
    CHECK_INT(popopx_router_poll(&n->b.router, frame, sizeof(frame), &fl), 0);
    CHECK_INT(popopx_d2d_parse(&df, frame, fl), 0);
    CHECK_INT(popopx_session_read(&n->b.sess, df.payload, df.payload_len, p,
                                  sizeof(p), &pl),
              0);
    CHECK_INT(popopx_session_established(&n->a.sess), 0);
    CHECK_INT(popopx_session_established(&n->b.sess), 0);
}

static void bind_identities(net3 *n, const popopx_identity *ida,
                            const popopx_identity *idb)
{
    uint8_t bind[PECS_BIND_PACKET_LEN];
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t p[8];
    uint8_t remote[32];
    popopx_d2d_frame df;
    size_t l, fl, pl;

    CHECK_INT(popopx_session_write(&n->a.sess, bind, sizeof(bind), NULL, 0,
                                   &l),
              0);
    CHECK_INT((int)l, PECS_BIND_PACKET_LEN);
    CHECK_INT(mkframe(frame, PECS_FRAME_CONTROL, 0, 2, n->ida, n->idb, 0, bind,
                      l) != 0,
              1);
    CHECK_INT(popopx_router_handle(&n->a.router, -1, frame,
                                   PECS_D2D_HEADER_SIZE + l),
              0);
    CHECK_INT(popopx_router_poll(&n->b.router, frame, sizeof(frame), &fl), 0);
    CHECK_INT(popopx_d2d_parse(&df, frame, fl), 0);
    CHECK_INT(popopx_session_read(&n->b.sess, df.payload, df.payload_len, p,
                                  sizeof(p), &pl),
              0);
    CHECK_INT(popopx_session_established(&n->b.sess), 1);
    CHECK_INT(popopx_session_remote_identity(&n->b.sess, remote), 0);
    CHECK(memcmp(remote, ida->pub, 32) == 0);

    CHECK_INT(popopx_session_write(&n->b.sess, bind, sizeof(bind), NULL, 0,
                                   &l),
              0);
    CHECK_INT(mkframe(frame, PECS_FRAME_CONTROL, 0, 2, n->idb, n->ida, 0, bind,
                      l) != 0,
              1);
    CHECK_INT(popopx_router_handle(&n->b.router, -1, frame,
                                   PECS_D2D_HEADER_SIZE + l),
              0);
    CHECK_INT(popopx_router_poll(&n->a.router, frame, sizeof(frame), &fl), 0);
    CHECK_INT(popopx_d2d_parse(&df, frame, fl), 0);
    CHECK_INT(popopx_session_read(&n->a.sess, df.payload, df.payload_len, p,
                                  sizeof(p), &pl),
              0);
    CHECK_INT(popopx_session_established(&n->a.sess), 1);
    CHECK_INT(popopx_session_remote_identity(&n->a.sess, remote), 0);
    CHECK(memcmp(remote, idb->pub, 32) == 0);
}

static void test_route_encrypted(void)
{
    popopx_identity ida, idb, idr;
    net3 n;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t inner[PECS_MAX_FRAME_SIZE];
    uint8_t back[PECS_MAX_FRAME_SIZE];
    uint8_t pt[64];
    popopx_d2d_frame df;
    size_t fl, len, pl;
    int i, differs;

    memset(&n, 0, sizeof(n));
    CHECK_INT(popopx_identity_generate(&ida), 0);
    CHECK_INT(popopx_identity_generate(&idb), 0);
    CHECK_INT(popopx_identity_generate(&idr), 0);
    net_up(&n, &ida, &idb, &idr);

    CHECK_INT(popopx_session_init(&n.a.sess, POPOPX_ROLE_INITIATOR, &ida), 0);
    CHECK_INT(popopx_session_init(&n.b.sess, POPOPX_ROLE_RESPONDER, &idb), 0);

    handshake(&n);
    bind_identities(&n, &ida, &idb);

    /* A -> B encrypted, two hops: ttl 2 arrives as 1 and still opens. */
    len = build_encrypted(&n.a.sess, frame, 2, n.ida, n.idb,
                          (const uint8_t *)"temp=21.5", 9);
    CHECK(len != 0);
    CHECK_INT((int)popopx_session_next_tx_seq(&n.a.sess), 1);
    CHECK_INT(popopx_router_handle(&n.a.router, -1, frame, len), 0);
    CHECK_INT((int)relay_poll_empty(&n), 1);
    CHECK_INT(popopx_router_poll(&n.b.router, back, sizeof(back), &fl), 0);
    CHECK_INT(popopx_d2d_parse(&df, back, fl), 0);
    CHECK_INT(df.ttl, 1);
    CHECK_INT(df.flags, PECS_FRAME_FLAG_ENCRYPTED);
    CHECK_INT(df.seq, 0);

    /* The relay only ever saw ciphertext: no plaintext slice crosses it. */
    differs = 0;
    for (i = 0; i < 9; i++)
        if (df.payload[i] != "temp=21.5"[i])
            differs = 1;
    CHECK_INT(differs, 1);

    CHECK_INT(open_encrypted(&n.b.sess, back, fl, pt, sizeof(pt), &pl), 0);
    CHECK_INT((int)pl, 9);
    CHECK(memcmp(pt, "temp=21.5", 9) == 0);
    CHECK_INT(popopx_session_established(&n.b.sess), 1);

    /* Reply B -> A. */
    len = build_encrypted(&n.b.sess, frame, 4, n.idb, n.ida,
                          (const uint8_t *)"ack", 3);
    CHECK(len != 0);
    CHECK_INT(popopx_router_handle(&n.b.router, -1, frame, len), 0);
    CHECK_INT((int)relay_poll_empty(&n), 1);
    CHECK_INT(popopx_router_poll(&n.a.router, back, sizeof(back), &fl), 0);
    CHECK_INT(open_encrypted(&n.a.sess, back, fl, pt, sizeof(pt), &pl), 0);
    CHECK_INT((int)pl, 3);
    CHECK(memcmp(pt, "ack", 3) == 0);

    /* Replay of a previously delivered encrypted frame is rejected. */
    len = build_encrypted(&n.a.sess, frame, 2, n.ida, n.idb,
                          (const uint8_t *)"replay me", 9);
    CHECK(len != 0);
    memcpy(inner, frame, len);
    CHECK_INT(popopx_router_handle(&n.a.router, -1, inner, len), 0);
    CHECK_INT(popopx_router_poll(&n.b.router, back, sizeof(back), &fl), 0);
    CHECK_INT(open_encrypted(&n.b.sess, back, fl, pt, sizeof(pt), &pl), 0);
    CHECK_INT((int)pl, 9);

    memcpy(inner, frame, len);
    CHECK_INT(popopx_router_handle(&n.a.router, -1, inner, len), 0);
    CHECK_INT(popopx_router_poll(&n.b.router, back, sizeof(back), &fl), 0);
    CHECK_INT(open_encrypted(&n.b.sess, back, fl, pt, sizeof(pt), &pl),
              POPOPX_ERR_REPLAY);
    CHECK_INT(popopx_session_established(&n.b.sess), 1);

    /* In-flight header tampering breaks authentication: the routing header
     * is AEAD associated data. */
    len = build_encrypted(&n.a.sess, frame, 2, n.ida, n.idb,
                          (const uint8_t *)"tamper", 6);
    CHECK(len != 0);
    frame[8] ^= 0x01; /* src field altered after sealing */
    CHECK_INT(popopx_router_handle(&n.a.router, -1, frame, len), 0);
    CHECK_INT(popopx_router_poll(&n.b.router, back, sizeof(back), &fl), 0);
    CHECK_INT(open_encrypted(&n.b.sess, back, fl, pt, sizeof(pt), &pl),
              POPOPX_ERR_AUTH);
    CHECK_INT(popopx_session_established(&n.b.sess), 0);
}

int main(void)
{
    test_pal_install();
    test_route_encrypted();
    return test_report("test_integration");
}
