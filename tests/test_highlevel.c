/*
 * PECS v1.1 - high-level API tests: pairing, connect, pub/sub, fan-out,
 * replay recovery and authorization failures.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/pecs.h"
#include "popopx/popopx.h"
#include "test_util.h"

#define QCAP 64
#define LOG_CAP 24

typedef struct frame_q {
    uint8_t frame[QCAP][PECS_MAX_FRAME_SIZE];
    size_t len[QCAP];
    size_t head;
    size_t count;
} frame_q;

static void q_reset(frame_q *q)
{
    memset(q, 0, sizeof(*q));
}

static int q_send(void *ctx, uint8_t link, const uint8_t *frame, size_t len)
{
    frame_q *q = (frame_q *)ctx;
    size_t tail;

    (void)link;
    if (q->count == QCAP || len > PECS_MAX_FRAME_SIZE)
        return -1;
    tail = (q->head + q->count) % QCAP;
    memcpy(q->frame[tail], frame, len);
    q->len[tail] = len;
    q->count++;
    return 0;
}

static int q_pop(frame_q *q, uint8_t *out, size_t *len)
{
    if (q->count == 0)
        return -1;
    memcpy(out, q->frame[q->head], q->len[q->head]);
    *len = q->len[q->head];
    q->head = (q->head + 1) % QCAP;
    q->count--;
    return 0;
}

static void deliver_all(frame_q *q, popopx *h)
{
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    size_t len;

    while (q_pop(q, frame, &len) == 0)
        (void)popopx_transport_receive(h, 0, frame, len);
}

typedef struct captured {
    popopx_event_type type;
    uint64_t peer;
    char topic[PECS_TOPIC_MAX + 1];
    uint8_t payload[64];
    size_t payload_len;
} captured;

typedef struct evlog {
    captured items[LOG_CAP];
    int count;
} evlog;

static void log_reset(evlog *log)
{
    memset(log, 0, sizeof(*log));
}

static void log_drain(popopx *h, evlog *log)
{
    int i;

    for (i = 0; i < LOG_CAP; i++) {
        popopx_event ev;
        captured *c;

        if (popopx_poll(h, &ev) != POPOPX_OK || ev.type == POPOPX_EVENT_NONE)
            return;
        if (log->count == LOG_CAP)
            return;
        c = &log->items[log->count++];
        c->type = ev.type;
        c->peer = ev.peer;
        memcpy(c->topic, ev.topic, sizeof(c->topic));
        c->payload_len = ev.payload_len < sizeof(c->payload)
                             ? ev.payload_len
                             : sizeof(c->payload);
        if (ev.payload && c->payload_len)
            memcpy(c->payload, ev.payload, c->payload_len);
    }
}

static int log_count(const evlog *log, popopx_event_type type)
{
    int i, n = 0;

    for (i = 0; i < log->count; i++)
        if (log->items[i].type == type)
            n++;
    return n;
}

static int log_has_message(const evlog *log, const char *topic,
                           const void *payload, size_t payload_len)
{
    int i;

    for (i = 0; i < log->count; i++) {
        const captured *c = &log->items[i];

        if (c->type != POPOPX_EVENT_MESSAGE ||
            strcmp(c->topic, topic) != 0 || c->payload_len != payload_len)
            continue;
        if (payload_len == 0 || memcmp(c->payload, payload, payload_len) == 0)
            return 1;
    }
    return 0;
}

typedef struct node_fix {
    popopx h;
    popopx_identity id;
    popopx_memstore store;
    popopx_storage storage;
    popopx_transport tx;
} node_fix;

static void make_identity(popopx_identity *id, uint8_t base)
{
    uint8_t seed[32];
    int i;

    for (i = 0; i < 32; i++)
        seed[i] = (uint8_t)(base + i);
    CHECK_INT(popopx_identity_from_seed(id, seed), 0);
}

static void make_cred(const popopx_identity *issuer,
                      const popopx_identity *subject, uint16_t caps,
                      uint64_t serial, uint8_t *buf, size_t cap, size_t *len)
{
    popopx_credential cred;

    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, subject->pub, 32);
    cred.capabilities = caps;
    cred.serial = serial;
    cred.label_len = 4;
    memcpy(cred.label, "node", 4);
    CHECK_INT(popopx_credential_issue(issuer, &cred, buf, cap, len),
              POPOPX_OK);
}

static void node_prepare(node_fix *n, uint8_t base, frame_q *out_q)
{
    memset(n, 0, sizeof(*n));
    make_identity(&n->id, base);
    popopx_memstore_init(&n->store, &n->storage);
    n->tx.send = q_send;
    n->tx.ctx = out_q;
}

static void node_start(node_fix *n, const popopx_identity *anchor)
{
    popopx_config cfg;

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &n->id;
    cfg.transport = &n->tx;
    cfg.storage = &n->storage;
    cfg.trust_anchor = anchor->pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    CHECK_INT(popopx_init(&n->h, &cfg), POPOPX_OK);
}

static void settle2(popopx *a, frame_q *qa, evlog *la, popopx *b, frame_q *qb,
                    evlog *lb, int rounds)
{
    int r;

    for (r = 0; r < rounds; r++) {
        deliver_all(qa, a);
        deliver_all(qb, b);
        log_drain(a, la);
        log_drain(b, lb);
    }
}

static void test_pubsub(const popopx_identity *phone)
{
    static frame_q qa, qb;
    static evlog la, lb;
    node_fix a, b;
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_b[PECS_CRED_MAX_SIZE];
    size_t cred_a_len = 0, cred_b_len = 0;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    size_t frame_len = 0;

    q_reset(&qa);
    q_reset(&qb);
    log_reset(&la);
    log_reset(&lb);
    node_prepare(&a, 0x00, &qb); /* a sends into b's inbox */
    node_prepare(&b, 0x40, &qa); /* b sends into a's inbox */
    make_cred(phone, &a.id, PECS_CAP_MESSAGE, 1, cred_a, sizeof(cred_a),
              &cred_a_len);
    make_cred(phone, &b.id, PECS_CAP_MESSAGE, 2, cred_b, sizeof(cred_b),
              &cred_b_len);
    CHECK_INT(b.storage.write(b.storage.ctx, PECS_STORE_KEY_PAIR, cred_b,
                              cred_b_len),
              POPOPX_OK);
    node_start(&a, phone);
    node_start(&b, phone);

    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 8);
    CHECK_INT(log_count(&la, POPOPX_EVENT_PEER_UP), 1);
    CHECK_INT(log_count(&lb, POPOPX_EVENT_PEER_UP), 1);

    CHECK_INT(popopx_subscribe(&b.h, "lamp"), POPOPX_OK);
    CHECK_INT(popopx_subscribe(&b.h, "lamp"), POPOPX_OK); /* idempotent */
    log_reset(&la);
    log_reset(&lb);
    CHECK_INT(popopx_publish(&a.h, "lamp", "on", 2), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 2);
    CHECK_INT(log_has_message(&lb, "lamp", "on", 2), 1);
    CHECK_INT(log_count(&la, POPOPX_EVENT_MESSAGE), 0);

    /* Topic isolation. */
    log_reset(&lb);
    CHECK_INT(popopx_publish(&a.h, "door", "open", 4), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 2);
    CHECK_INT(log_has_message(&lb, "door", "open", 4), 0);

    /* Replay: the same ciphertext twice yields exactly one message. */
    log_reset(&lb);
    CHECK_INT(popopx_publish(&a.h, "lamp", "1", 1), POPOPX_OK);
    CHECK_INT(q_pop(&qb, frame, &frame_len), 0);
    CHECK_INT(popopx_transport_receive(&b.h, 0, frame, frame_len), POPOPX_OK);
    log_drain(&b.h, &lb);
    CHECK_INT(popopx_transport_receive(&b.h, 0, frame, frame_len), POPOPX_OK);
    log_drain(&b.h, &lb);
    CHECK_INT(log_has_message(&lb, "lamp", "1", 1), 1);
    CHECK_INT(log_count(&lb, POPOPX_EVENT_MESSAGE), 1);

    /* A tampered ciphertext kills the session with PEER_DOWN. */
    log_reset(&lb);
    CHECK_INT(popopx_publish(&a.h, "lamp", "2", 1), POPOPX_OK);
    CHECK_INT(q_pop(&qb, frame, &frame_len), 0);
    frame[frame_len - 1] ^= 0x01;
    CHECK_INT(popopx_transport_receive(&b.h, 0, frame, frame_len), POPOPX_OK);
    log_drain(&b.h, &lb);
    CHECK_INT(log_count(&lb, POPOPX_EVENT_PEER_DOWN), 1);

    popopx_deinit(&a.h);
    popopx_deinit(&b.h);
}

/* Fan-out hub: routes A's frames by destination node id. */
typedef struct hub {
    frame_q to_b;
    frame_q to_c;
    uint64_t b_node;
    uint64_t c_node;
} hub;

static int hub_send(void *ctx, uint8_t link, const uint8_t *frame, size_t len)
{
    hub *hp = (hub *)ctx;
    popopx_d2d_frame f;

    if (popopx_d2d_parse(&f, frame, len) != POPOPX_OK)
        return -1;
    if (f.dst == hp->b_node)
        return q_send(&hp->to_b, link, frame, len);
    if (f.dst == hp->c_node)
        return q_send(&hp->to_c, link, frame, len);
    return -1;
}

static void test_fanout(const popopx_identity *phone)
{
    static frame_q qa, qb, qc;
    static hub hb;
    static evlog la, lb, lc;
    node_fix a, b, c;
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_b[PECS_CRED_MAX_SIZE];
    uint8_t cred_c[PECS_CRED_MAX_SIZE];
    size_t cred_a_len = 0, cred_b_len = 0, cred_c_len = 0;
    int r;

    q_reset(&qa);
    q_reset(&qb);
    q_reset(&qc);
    memset(&hb, 0, sizeof(hb));
    q_reset(&hb.to_b);
    q_reset(&hb.to_c);
    log_reset(&la);
    log_reset(&lb);
    log_reset(&lc);

    node_prepare(&a, 0x00, &qb);
    node_prepare(&b, 0x40, &qa);
    node_prepare(&c, 0x80, &qa);
    hb.b_node = popopx_node_id(b.id.pub);
    hb.c_node = popopx_node_id(c.id.pub);
    a.tx.send = hub_send;
    a.tx.ctx = &hb;

    make_cred(phone, &a.id, PECS_CAP_MESSAGE, 1, cred_a, sizeof(cred_a),
              &cred_a_len);
    make_cred(phone, &b.id, PECS_CAP_MESSAGE, 2, cred_b, sizeof(cred_b),
              &cred_b_len);
    make_cred(phone, &c.id, PECS_CAP_MESSAGE, 3, cred_c, sizeof(cred_c),
              &cred_c_len);
    CHECK_INT(b.storage.write(b.storage.ctx, PECS_STORE_KEY_PAIR, cred_b,
                              cred_b_len),
              POPOPX_OK);
    CHECK_INT(c.storage.write(c.storage.ctx, PECS_STORE_KEY_PAIR, cred_c,
                              cred_c_len),
              POPOPX_OK);
    node_start(&a, phone);
    node_start(&b, phone);
    node_start(&c, phone);

    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    CHECK_INT(popopx_connect(&a.h, c.id.pub, cred_a, cred_a_len), POPOPX_OK);
    for (r = 0; r < 10; r++) {
        deliver_all(&qa, &a.h);
        deliver_all(&hb.to_b, &b.h);
        deliver_all(&hb.to_c, &c.h);
        log_drain(&a.h, &la);
        log_drain(&b.h, &lb);
        log_drain(&c.h, &lc);
    }
    CHECK_INT(log_count(&la, POPOPX_EVENT_PEER_UP), 2);
    CHECK_INT(log_count(&lb, POPOPX_EVENT_PEER_UP), 1);
    CHECK_INT(log_count(&lc, POPOPX_EVENT_PEER_UP), 1);

    CHECK_INT(popopx_subscribe(&b.h, "temp"), POPOPX_OK);
    CHECK_INT(popopx_subscribe(&c.h, "temp"), POPOPX_OK);
    log_reset(&la);
    log_reset(&lb);
    log_reset(&lc);
    CHECK_INT(popopx_publish(&a.h, "temp", "21", 2), POPOPX_OK);
    deliver_all(&hb.to_b, &b.h);
    deliver_all(&hb.to_c, &c.h);
    log_drain(&b.h, &lb);
    log_drain(&c.h, &lc);
    CHECK_INT(log_has_message(&lb, "temp", "21", 2), 1);
    CHECK_INT(log_has_message(&lc, "temp", "21", 2), 1);

    popopx_deinit(&a.h);
    popopx_deinit(&b.h);
    popopx_deinit(&c.h);
}

static void test_authorization(const popopx_identity *phone)
{
    static frame_q qa, qb;
    static evlog la, lb;
    node_fix a, b;
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_b[PECS_CRED_MAX_SIZE];
    size_t cred_a_len = 0, cred_b_len = 0;

    q_reset(&qa);
    q_reset(&qb);
    log_reset(&la);
    log_reset(&lb);
    node_prepare(&a, 0x00, &qb);
    node_prepare(&b, 0x40, &qa);

    /* b may route but not exchange messages: A refuses to activate it. */
    make_cred(phone, &a.id, PECS_CAP_MESSAGE, 1, cred_a, sizeof(cred_a),
              &cred_a_len);
    make_cred(phone, &b.id, PECS_CAP_ROUTE, 2, cred_b, sizeof(cred_b),
              &cred_b_len);
    CHECK_INT(b.storage.write(b.storage.ctx, PECS_STORE_KEY_PAIR, cred_b,
                              cred_b_len),
              POPOPX_OK);
    node_start(&a, phone);
    node_start(&b, phone);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 8);
    CHECK_INT(log_count(&la, POPOPX_EVENT_PEER_UP), 0);
    /* A has no active peer, so publish goes nowhere and still succeeds. */
    CHECK_INT(popopx_publish(&a.h, "lamp", "x", 1), POPOPX_OK);
    CHECK_INT(qb.count, 0);

    /* A credential signed by a different anchor is refused at connect. */
    {
        node_fix rogue;
        popopx_identity mallory;

        make_identity(&mallory, 0xe0);
        node_prepare(&rogue, 0xc0, &qb);
        node_start(&rogue, phone);
        make_cred(&mallory, &rogue.id, PECS_CAP_MESSAGE, 4, cred_a,
                  sizeof(cred_a), &cred_a_len);
        CHECK_INT(popopx_connect(&rogue.h, b.id.pub, cred_a, cred_a_len),
                  POPOPX_ERR_CREDENTIAL);
        popopx_deinit(&rogue.h);
    }

    popopx_deinit(&a.h);
    popopx_deinit(&b.h);
}

typedef struct pair_stub {
    popopx_identity phone;
    char reply[PECS_PAIR_URI_MAX];
    int have_reply;
} pair_stub;

static int stub_publish(void *ctx, const char *uri)
{
    pair_stub *s = (pair_stub *)ctx;
    popopx_pair_offer offer;
    popopx_credential cred;
    uint8_t buf[PECS_CRED_MAX_SIZE];
    size_t len = 0;

    if (popopx_pair_offer_from_uri(&offer, uri, 0) != POPOPX_OK)
        return -1;
    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, offer.peer_pub, 32);
    cred.capabilities = PECS_CAP_MESSAGE;
    cred.serial = 9;
    cred.label_len = 5;
    memcpy(cred.label, "phone", 5);
    if (popopx_credential_issue(&s->phone, &cred, buf, sizeof(buf), &len) !=
        POPOPX_OK)
        return -1;
    if (popopx_pair_cred_uri(buf, len, s->reply, sizeof(s->reply)) !=
        POPOPX_OK)
        return -1;
    s->have_reply = 1;
    return 0;
}

static int stub_receive(void *ctx, char *uri, size_t cap, uint32_t timeout_ms)
{
    pair_stub *s = (pair_stub *)ctx;
    size_t len;

    (void)timeout_ms;
    if (!s->have_reply)
        return POPOPX_ERR_WAIT;
    len = strlen(s->reply);
    if (len + 1 > cap)
        return POPOPX_ERR_BUFFER;
    memcpy(uri, s->reply, len + 1);
    s->have_reply = 0;
    return POPOPX_OK;
}

static void test_pair_api(const popopx_identity *phone)
{
    static frame_q qa;
    node_fix device;
    pair_stub stub;
    popopx_pair_bearer bearer;
    uint8_t stored[PECS_CRED_MAX_SIZE];
    size_t stored_len = 0;

    q_reset(&qa);
    node_prepare(&device, 0x00, &qa);
    node_start(&device, phone);
    memset(&stub, 0, sizeof(stub));
    stub.phone = *phone;
    bearer.publish = stub_publish;
    bearer.receive = stub_receive;
    bearer.ctx = &stub;

    CHECK_INT(popopx_pair(&device.h, &bearer, 0), POPOPX_OK);
    CHECK_INT(device.h.pairing.state, POPOPX_PAIR_ACTIVE);
    CHECK(device.h.own_cred_len > 0);
    CHECK_INT(device.storage.read(device.storage.ctx, PECS_STORE_KEY_PAIR,
                                  stored, sizeof(stored), &stored_len),
              POPOPX_OK);
    CHECK_INT((int)stored_len, (int)device.h.own_cred_len);
    CHECK(memcmp(stored, device.h.own_cred, stored_len) == 0);

    /* A second pairing run replaces the credential cleanly. */
    CHECK_INT(popopx_pair(&device.h, &bearer, 0), POPOPX_OK);
    CHECK_INT(device.h.pairing.state, POPOPX_PAIR_ACTIVE);

    popopx_deinit(&device.h);
}

static uint32_t hl_clock_now(void *ctx)
{
    return (uint32_t)(*(uint64_t *)ctx);
}

static void test_timeout_highlevel(const popopx_identity *phone)
{
    static frame_q qa, qb;
    static evlog la;
    node_fix a, b;
    uint8_t cred_a[PECS_CRED_MAX_SIZE];
    size_t cred_a_len = 0;
    popopx_config cfg;
    popopx_event ev;
    uint64_t clock = 0;

    q_reset(&qa);
    q_reset(&qb);
    log_reset(&la);
    node_prepare(&a, 0x00, &qb);
    node_prepare(&b, 0x40, &qa);
    make_cred(phone, &a.id, PECS_CAP_MESSAGE, 1, cred_a, sizeof(cred_a),
              &cred_a_len);
    node_start(&b, phone);

    /* A configured deadline without a clock is refused outright. */
    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &a.id;
    cfg.transport = &a.tx;
    cfg.storage = &a.storage;
    cfg.trust_anchor = phone->pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    cfg.session_timeout_ms = 1000;
    CHECK_INT(popopx_init(&a.h, &cfg), POPOPX_ERR_TIME);

    /* With a clock the handshake may stall for at most one window. */
    cfg.time_ms = hl_clock_now;
    cfg.time_ms_ctx = &clock;
    CHECK_INT(popopx_init(&a.h, &cfg), POPOPX_OK);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_FREE);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_HANDSHAKE);
    /* The handshake write counts as progress: the first tick slides the
     * deadline to now + timeout instead of expiring. */
    clock = 900;
    CHECK_INT(popopx_poll(&a.h, &ev), POPOPX_OK);
    clock = 1800;
    CHECK_INT(popopx_poll(&a.h, &ev), POPOPX_OK);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_HANDSHAKE);
    /* Stalled past the slid deadline: the slot dies. A handshake-stage
     * death is silent (PEER_DOWN is reserved for active peers). */
    clock = 1900;
    log_drain(&a.h, &la);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_FAILED);
    CHECK_INT(log_count(&la, POPOPX_EVENT_PEER_DOWN), 0);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_HANDSHAKE);

    popopx_deinit(&a.h);
    popopx_deinit(&b.h);
}

static void test_rekey_highlevel(const popopx_identity *phone)
{
    static frame_q qa, qb;
    static evlog la, lb;
    node_fix a, b;
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_b[PECS_CRED_MAX_SIZE];
    size_t cred_a_len = 0, cred_b_len = 0;

    q_reset(&qa);
    q_reset(&qb);
    log_reset(&la);
    log_reset(&lb);
    node_prepare(&a, 0x00, &qb);
    node_prepare(&b, 0x40, &qa);
    make_cred(phone, &a.id, PECS_CAP_MESSAGE, 1, cred_a, sizeof(cred_a),
              &cred_a_len);
    make_cred(phone, &b.id, PECS_CAP_MESSAGE, 2, cred_b, sizeof(cred_b),
              &cred_b_len);
    CHECK_INT(b.storage.write(b.storage.ctx, PECS_STORE_KEY_PAIR, cred_b,
                              cred_b_len),
              POPOPX_OK);
    node_start(&a, phone);
    node_start(&b, phone);

    /* Nothing to rotate before a session exists. */
    CHECK_INT(popopx_rekey(&a.h), POPOPX_ERR_NOTFOUND);

    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 8);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_ACTIVE);
    CHECK_INT(popopx_peer_state(&b.h, a.id.pub), POPOPX_PEER_ACTIVE);

    CHECK_INT(popopx_subscribe(&b.h, "lamp"), POPOPX_OK);
    CHECK_INT(popopx_publish(&a.h, "lamp", "pre", 3), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 2);
    CHECK_INT(log_has_message(&lb, "lamp", "pre", 3), 1);

    /* Rotate the live session: both sides converge on fresh keys without
     * dropping the peer. */
    log_reset(&la);
    log_reset(&lb);
    CHECK_INT(popopx_rekey(&a.h), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 4);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_ACTIVE);
    CHECK_INT(popopx_peer_state(&b.h, a.id.pub), POPOPX_PEER_ACTIVE);
    CHECK_INT(log_count(&la, POPOPX_EVENT_PEER_DOWN), 0);
    CHECK_INT(log_count(&lb, POPOPX_EVENT_PEER_DOWN), 0);

    /* The new keys carry real traffic. */
    log_reset(&lb);
    CHECK_INT(popopx_publish(&a.h, "lamp", "post", 4), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 2);
    CHECK_INT(log_has_message(&lb, "lamp", "post", 4), 1);

    /* The responder side has no initiator role to start a round from. */
    CHECK_INT(popopx_rekey(&b.h), POPOPX_ERR_NOTFOUND);

    popopx_deinit(&a.h);
    popopx_deinit(&b.h);
}

static int64_t hl_time_now(void *ctx)
{
    return (int64_t)(*(uint64_t *)ctx);
}

static void make_windowed_cred(const popopx_identity *issuer,
                               const popopx_identity *subject, uint64_t serial,
                               int64_t not_before, int64_t not_after,
                               uint8_t *buf, size_t cap, size_t *len)
{
    popopx_credential cred;

    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, subject->pub, 32);
    cred.capabilities = PECS_CAP_MESSAGE;
    cred.serial = serial;
    cred.not_before = not_before;
    cred.not_after = not_after;
    cred.label_len = 3;
    memcpy(cred.label, "win", 3);
    CHECK_INT(popopx_credential_issue(issuer, &cred, buf, cap, len),
              POPOPX_OK);
}

static void test_gate_and_stats(const popopx_identity *phone)
{
    static frame_q qa, qb;
    static evlog la, lb, lc;
    node_fix a, b, c;
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_a2[PECS_CRED_MAX_SIZE];
    uint8_t cred_b[PECS_CRED_MAX_SIZE], cred_c[PECS_CRED_MAX_SIZE];
    size_t cred_a_len = 0, cred_a2_len = 0, cred_b_len = 0, cred_c_len = 0;
    popopx_crl crl;
    uint8_t crl_buf[PECS_CRL_MAX_SIZE];
    size_t crl_len = 0;
    popopx_signer signer;
    popopx_stats_snapshot st;
    int r;

    q_reset(&qa);
    q_reset(&qb);
    log_reset(&la);
    log_reset(&lb);
    node_prepare(&a, 0x00, &qb);
    node_prepare(&b, 0x40, &qa);
    make_cred(phone, &a.id, PECS_CAP_MESSAGE, 1, cred_a, sizeof(cred_a),
              &cred_a_len);
    make_cred(phone, &a.id, PECS_CAP_MESSAGE, 9, cred_a2, sizeof(cred_a2),
              &cred_a2_len);
    make_cred(phone, &b.id, PECS_CAP_MESSAGE, 2, cred_b, sizeof(cred_b),
              &cred_b_len);

    /* b bans a's serial 1 before boot. */
    popopx_signer_software(&signer, phone);
    memset(&crl, 0, sizeof(crl));
    crl.epoch = 5;
    crl.count = 1;
    memcpy(crl.entries[0].subject, a.id.pub, 32);
    crl.entries[0].serial = 1;
    CHECK_INT(popopx_crl_sign(&crl, &signer, crl_buf, sizeof(crl_buf),
                              &crl_len),
              POPOPX_OK);
    CHECK_INT(popopx_crl_store(&b.storage, phone->pub, crl_buf, crl_len, 0),
              POPOPX_OK);
    CHECK_INT(b.storage.write(b.storage.ctx, PECS_STORE_KEY_PAIR, cred_b,
                              cred_b_len),
              POPOPX_OK);
    node_start(&a, phone);
    node_start(&b, phone);
    CHECK_INT(b.h.crl_valid, 1);
    CHECK(b.h.own_cred_len == cred_b_len); /* adoption passed the gate */

    /* Revoked serial, subject mismatch, then the unrevoked serial. */
    CHECK_INT(popopx_authorization_check(&b.h, cred_a, cred_a_len,
                                         a.id.pub),
              POPOPX_ERR_CREDENTIAL);
    CHECK_INT(popopx_authorization_check(&b.h, cred_a2, cred_a2_len,
                                         b.id.pub),
              POPOPX_ERR_CREDENTIAL);
    CHECK_INT(popopx_authorization_check(&b.h, cred_a2, cred_a2_len,
                                         a.id.pub),
              POPOPX_OK);
    CHECK_INT(popopx_stats(&b.h, &st), POPOPX_OK);
    CHECK_INT(st.authz_denied, 2);
    CHECK_INT(st.events_posted, 0);
    CHECK_INT(st.events_dropped, 0);
    CHECK_INT(st.pending, 0);
    CHECK_INT(st.peers_active, 0);

    /* End to end: a's revoked credential is refused inside the handshake. */
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 8);
    CHECK_INT(log_count(&lb, POPOPX_EVENT_PEER_UP), 0);
    CHECK_INT(popopx_stats(&b.h, &st), POPOPX_OK);
    CHECK(st.authz_denied >= 3);
    CHECK_INT(st.peers_active, 0);

    /* c presents an unrevoked credential and activates. */
    node_prepare(&c, 0x80, &qb);
    make_cred(phone, &c.id, PECS_CAP_MESSAGE, 9, cred_c, sizeof(cred_c),
              &cred_c_len);
    node_start(&c, phone);
    q_reset(&qb);
    log_reset(&lb);
    log_reset(&lc);
    CHECK_INT(popopx_connect(&c.h, b.id.pub, cred_c, cred_c_len), POPOPX_OK);
    for (r = 0; r < 8; r++) {
        deliver_all(&qb, &b.h);
        deliver_all(&qa, &c.h);
        log_drain(&b.h, &lb);
        log_drain(&c.h, &lc);
    }
    CHECK_INT(log_count(&lb, POPOPX_EVENT_PEER_UP), 1);
    CHECK_INT(popopx_stats(&b.h, &st), POPOPX_OK);
    CHECK_INT(st.peers_active, 1);
    CHECK(st.events_posted >= 1);
    CHECK_INT(st.events_dropped, 0);
    CHECK_INT(st.pending, 0);

    popopx_deinit(&a.h);
    popopx_deinit(&b.h);
    popopx_deinit(&c.h);

    /* A revoked stored credential is not adopted at init. */
    {
        node_fix f;
        uint8_t cred_f[PECS_CRED_MAX_SIZE];
        size_t cred_f_len = 0;
        popopx_crl crl_f;
        uint8_t crl_f_buf[PECS_CRL_MAX_SIZE];
        size_t crl_f_len = 0;

        node_prepare(&f, 0xa0, &qa);
        make_cred(phone, &f.id, PECS_CAP_MESSAGE, 4, cred_f, sizeof(cred_f),
                  &cred_f_len);
        memset(&crl_f, 0, sizeof(crl_f));
        crl_f.epoch = 3;
        crl_f.count = 1;
        memcpy(crl_f.entries[0].subject, f.id.pub, 32);
        crl_f.entries[0].serial = 0; /* every serial of f */
        CHECK_INT(popopx_crl_sign(&crl_f, &signer, crl_f_buf,
                                  sizeof(crl_f_buf), &crl_f_len),
                  POPOPX_OK);
        CHECK_INT(popopx_crl_store(&f.storage, phone->pub, crl_f_buf,
                                   crl_f_len, 0),
                  POPOPX_OK);
        CHECK_INT(f.storage.write(f.storage.ctx, PECS_STORE_KEY_PAIR, cred_f,
                                  cred_f_len),
                  POPOPX_OK);
        node_start(&f, phone);
        CHECK_INT((int)f.h.own_cred_len, 0);
        CHECK_INT(popopx_stats(&f.h, &st), POPOPX_OK);
        CHECK_INT(st.authz_denied, 1); /* the adoption probe was refused */
        popopx_deinit(&f.h);
    }
}

static void test_signer_binding(const popopx_identity *phone)
{
    static frame_q qa;
    node_fix n;
    popopx_identity mallory;
    popopx_signer bad_signer, good_signer, broken;
    popopx_config cfg;

    q_reset(&qa);
    make_identity(&mallory, 0xe0);
    node_prepare(&n, 0x60, &qa);
    popopx_signer_software(&bad_signer, &mallory);
    popopx_signer_software(&good_signer, &n.id);
    memset(&broken, 0, sizeof(broken));

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &n.id;
    cfg.transport = &n.tx;
    cfg.storage = &n.storage;
    cfg.trust_anchor = phone->pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;

    cfg.signer = &bad_signer;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_BINDING);
    cfg.signer = &broken;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_ARG);
    cfg.signer = &good_signer;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_OK);
    popopx_deinit(&n.h);
}

static void test_time_trust(const popopx_identity *phone)
{
    static frame_q qq;
    node_fix w;
    uint8_t cred_w[PECS_CRED_MAX_SIZE], cred_w2[PECS_CRED_MAX_SIZE];
    size_t cred_w_len = 0, cred_w2_len = 0;
    popopx_config cfg;
    uint64_t wall = 1000;

    q_reset(&qq);
    node_prepare(&w, 0x20, &qq);
    node_start(&w, phone);

    make_windowed_cred(phone, &w.id, 3, 500, 2000, cred_w, sizeof(cred_w),
                       &cred_w_len);
    make_windowed_cred(phone, &w.id, 4, 0, 2000, cred_w2, sizeof(cred_w2),
                       &cred_w2_len);

    /* Without a wall clock a windowed credential is denied outright; in
     * particular not_after alone must not read as "never expires". */
    CHECK_INT(popopx_authorization_check(&w.h, cred_w, cred_w_len, w.id.pub),
              POPOPX_ERR_TIME);
    CHECK_INT(popopx_authorization_check(&w.h, cred_w2, cred_w2_len,
                                         w.id.pub),
              POPOPX_ERR_TIME);

    /* With a trusted clock the window is enforced normally. */
    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &w.id;
    cfg.transport = &w.tx;
    cfg.storage = &w.storage;
    cfg.trust_anchor = phone->pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    cfg.time = hl_time_now;
    cfg.time_ctx = &wall;
    CHECK_INT(popopx_init(&w.h, &cfg), POPOPX_OK);
    CHECK_INT(popopx_authorization_check(&w.h, cred_w, cred_w_len, w.id.pub),
              POPOPX_OK);
    CHECK_INT(popopx_authorization_check(&w.h, cred_w2, cred_w2_len,
                                         w.id.pub),
              POPOPX_OK);
    wall = 3000;
    CHECK_INT(popopx_authorization_check(&w.h, cred_w, cred_w_len, w.id.pub),
              POPOPX_ERR_TIME);
    wall = 100;
    CHECK_INT(popopx_authorization_check(&w.h, cred_w, cred_w_len, w.id.pub),
              POPOPX_ERR_TIME);

    popopx_deinit(&w.h);
}

/* Issue a delegation link through the raw issue path (no attenuation
 * enforcement), so the gate itself is exercised with overreaching
 * credentials as well as well-formed ones. */
static void make_link(const popopx_identity *issuer,
                      const popopx_identity *subject, uint16_t caps,
                      int64_t not_before, int64_t not_after, uint64_t serial,
                      uint8_t *buf, size_t cap, size_t *len)
{
    popopx_credential cred;

    memset(&cred, 0, sizeof(cred));
    memcpy(cred.subject, subject->pub, 32);
    cred.capabilities = caps;
    cred.serial = serial;
    cred.not_before = not_before;
    cred.not_after = not_after;
    cred.label_len = 4;
    memcpy(cred.label, "link", 4);
    CHECK_INT(popopx_credential_issue(issuer, &cred, buf, cap, len),
              POPOPX_OK);
}

static void test_authz_chain(const popopx_identity *phone)
{
    static frame_q qa;
    node_fix n, f;
    popopx_identity mid, mid2, leaf, other;
    popopx_signer mid_signer, phone_signer;
    uint8_t c0[PECS_CRED_MAX_SIZE], c0b[PECS_CRED_MAX_SIZE];
    uint8_t c1[PECS_CRED_MAX_SIZE], c1b[PECS_CRED_MAX_SIZE];
    uint8_t c1x[PECS_CRED_MAX_SIZE], c2[PECS_CRED_MAX_SIZE];
    uint8_t w0[PECS_CRED_MAX_SIZE], w1[PECS_CRED_MAX_SIZE];
    uint8_t w1nb[PECS_CRED_MAX_SIZE], w1wide[PECS_CRED_MAX_SIZE];
    size_t c0_len = 0, c0b_len = 0, c1_len = 0, c1b_len = 0, c1x_len = 0;
    size_t c2_len = 0, w0_len = 0, w1_len = 0, w1nb_len = 0;
    size_t w1wide_len = 0;
    const uint8_t *chain1[1], *chain2[2], *chain3[3], *swap[2], *skip[2];
    size_t lens1[1], lens2[2], lens3[3], swap_len[2], skip_len[2];
    popopx_config cfg;
    popopx_stats_snapshot st0, st1;
    popopx_crl crl;
    uint8_t crl_buf[PECS_CRL_MAX_SIZE];
    size_t crl_len = 0;
    uint64_t wall = 1000;

    q_reset(&qa);
    node_prepare(&n, 0x20, &qa);
    node_start(&n, phone);
    make_identity(&mid, 0x80);
    make_identity(&mid2, 0xa0);
    make_identity(&leaf, 0xc0);
    make_identity(&other, 0xe0);
    popopx_signer_software(&mid_signer, &mid);
    popopx_signer_software(&phone_signer, phone);

    /* phone -> mid (M|R) -> mid2 (M|R) -> leaf (M). */
    make_link(phone, &mid, PECS_CAP_MESSAGE | PECS_CAP_ROUTE, 0, 0, 1, c0,
              sizeof(c0), &c0_len);
    make_link(&mid, &mid2, PECS_CAP_MESSAGE | PECS_CAP_ROUTE, 0, 0, 2, c1,
              sizeof(c1), &c1_len);
    make_link(&mid2, &leaf, PECS_CAP_MESSAGE, 0, 0, 3, c2, sizeof(c2),
              &c2_len);

    chain1[0] = c0;
    lens1[0] = c0_len;
    chain2[0] = c0;
    chain2[1] = c1;
    lens2[0] = c0_len;
    lens2[1] = c1_len;
    chain3[0] = c0;
    chain3[1] = c1;
    chain3[2] = c2;
    lens3[0] = c0_len;
    lens3[1] = c1_len;
    lens3[2] = c2_len;

    /* Depth 1, 2 and 3 all authorize; the single-credential result matches
     * the classic gate. */
    CHECK_INT(popopx_authorization_check_chain(&n.h, chain1, lens1, 1,
                                               mid.pub),
              POPOPX_OK);
    CHECK_INT(popopx_authorization_check_chain(&n.h, chain2, lens2, 2,
                                               mid2.pub),
              POPOPX_OK);
    CHECK_INT(popopx_authorization_check_chain(&n.h, chain3, lens3, 3,
                                               leaf.pub),
              POPOPX_OK);
    CHECK_INT(popopx_authorization_check(&n.h, c0, c0_len, mid.pub),
              POPOPX_OK);

    /* Leaf binding, link order and skipped links are all refusals. */
    CHECK_INT(popopx_authorization_check_chain(&n.h, chain3, lens3, 3,
                                               other.pub),
              POPOPX_ERR_CREDENTIAL);
    swap[0] = c1;
    swap[1] = c0;
    swap_len[0] = c1_len;
    swap_len[1] = c0_len;
    CHECK_INT(popopx_authorization_check_chain(&n.h, swap, swap_len, 2,
                                               mid.pub),
              POPOPX_ERR_CREDENTIAL);
    skip[0] = c0;
    skip[1] = c2;
    skip_len[0] = c0_len;
    skip_len[1] = c2_len;
    CHECK_INT(popopx_authorization_check_chain(&n.h, skip, skip_len, 2,
                                               leaf.pub),
              POPOPX_ERR_CREDENTIAL);

    /* Capability escalation is refused even with a valid signature. */
    make_link(&mid, &mid2, PECS_CAP_MESSAGE | PECS_CAP_ROUTE | PECS_CAP_PAIR,
              0, 0, 4, c1b, sizeof(c1b), &c1b_len);
    skip[1] = c1b;
    skip_len[1] = c1b_len;
    CHECK_INT(popopx_authorization_check_chain(&n.h, skip, skip_len, 2,
                                               mid2.pub),
              POPOPX_ERR_CREDENTIAL);

    /* Argument guards never count as denials. */
    CHECK_INT(popopx_stats(&n.h, &st0), POPOPX_OK);
    CHECK_INT(popopx_authorization_check_chain(&n.h, chain2, lens2, 0,
                                               mid2.pub),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_authorization_check_chain(&n.h, chain2, lens2,
                                               PECS_CRED_MAX_CHAIN + 1,
                                               mid2.pub),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_authorization_check_chain(&n.h, NULL, lens2, 1,
                                               mid2.pub),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_authorization_check_chain(&n.h, chain2, NULL, 1,
                                               mid2.pub),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_authorization_check_chain(&n.h, chain2, lens2, 1,
                                               NULL),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_authorization_check_chain(NULL, chain2, lens2, 1,
                                               mid2.pub),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_stats(&n.h, &st1), POPOPX_OK);
    CHECK_INT(st1.authz_denied, st0.authz_denied);

    /* Every refusal bumps the counter exactly once. */
    CHECK_INT(popopx_stats(&n.h, &st0), POPOPX_OK);
    CHECK_INT(popopx_authorization_check_chain(&n.h, chain3, lens3, 3,
                                               other.pub),
              POPOPX_ERR_CREDENTIAL);
    CHECK_INT(popopx_stats(&n.h, &st1), POPOPX_OK);
    CHECK_INT(st1.authz_denied, st0.authz_denied + 1);

    /* A node without an anchor refuses every chain. */
    node_prepare(&f, 0x70, &qa);
    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &f.id;
    cfg.transport = &f.tx;
    cfg.storage = &f.storage;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    CHECK_INT(popopx_init(&f.h, &cfg), POPOPX_OK);
    CHECK_INT(popopx_authorization_check_chain(&f.h, chain2, lens2, 2,
                                               mid2.pub),
              POPOPX_ERR_CREDENTIAL);

    /* fail_closed without a loaded CRL is NOTFOUND, for chains and for the
     * single-credential wrapper alike. */
    node_prepare(&f, 0xb0, &qa);
    node_start(&f, phone);
    f.h.fail_closed = 1;
    CHECK_INT(popopx_authorization_check_chain(&f.h, chain2, lens2, 2,
                                               mid2.pub),
              POPOPX_ERR_NOTFOUND);
    CHECK_INT(popopx_authorization_check(&f.h, c0, c0_len, mid.pub),
              POPOPX_ERR_NOTFOUND);
    popopx_deinit(&f.h);

    /* Revoking the intermediate key denies the chain even though the leaf
     * is clean; a clean chain through another issuer still passes. */
    node_prepare(&f, 0x60, &qa);
    memset(&crl, 0, sizeof(crl));
    crl.epoch = 7;
    crl.count = 1;
    memcpy(crl.entries[0].subject, mid.pub, 32);
    crl.entries[0].serial = 0;
    CHECK_INT(popopx_crl_sign(&crl, &phone_signer, crl_buf, sizeof(crl_buf),
                              &crl_len),
              POPOPX_OK);
    CHECK_INT(popopx_crl_store(&f.storage, phone->pub, crl_buf, crl_len, 0),
              POPOPX_OK);
    node_start(&f, phone);
    CHECK_INT(f.h.crl_valid, 1);
    CHECK_INT(popopx_authorization_check_chain(&f.h, chain2, lens2, 2,
                                               mid2.pub),
              POPOPX_ERR_CREDENTIAL);
    make_link(phone, &other, PECS_CAP_MESSAGE, 0, 0, 20, c0b, sizeof(c0b),
              &c0b_len);
    make_link(&other, &mid2, PECS_CAP_MESSAGE, 0, 0, 21, c1x, sizeof(c1x),
              &c1x_len);
    swap[0] = c0b;
    swap[1] = c1x;
    swap_len[0] = c0b_len;
    swap_len[1] = c1x_len;
    CHECK_INT(popopx_authorization_check_chain(&f.h, swap, swap_len, 2,
                                               mid2.pub),
              POPOPX_OK);
    popopx_deinit(&f.h);

    /* Window nesting on a wall-clock node: narrower passes, expanded or
     * shifted windows and an expired parent are TIME denials. */
    node_prepare(&n, 0x20, &qa);
    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &n.id;
    cfg.transport = &n.tx;
    cfg.storage = &n.storage;
    cfg.trust_anchor = phone->pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    cfg.time = hl_time_now;
    cfg.time_ctx = &wall;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_OK);
    make_link(phone, &mid, PECS_CAP_MESSAGE, 500, 2000, 30, w0, sizeof(w0),
              &w0_len);
    make_link(&mid, &leaf, PECS_CAP_MESSAGE, 600, 1900, 31, w1, sizeof(w1),
              &w1_len);
    make_link(&mid, &leaf, PECS_CAP_MESSAGE, 400, 1900, 32, w1nb,
              sizeof(w1nb), &w1nb_len);
    make_link(&mid, &leaf, PECS_CAP_MESSAGE, 600, 2500, 33, w1wide,
              sizeof(w1wide), &w1wide_len);
    swap[0] = w0;
    swap[1] = w1;
    swap_len[0] = w0_len;
    swap_len[1] = w1_len;
    CHECK_INT(popopx_authorization_check_chain(&n.h, swap, swap_len, 2,
                                               leaf.pub),
              POPOPX_OK);
    skip[0] = w0;
    skip[1] = w1nb;
    skip_len[0] = w0_len;
    skip_len[1] = w1nb_len;
    CHECK_INT(popopx_authorization_check_chain(&n.h, skip, skip_len, 2,
                                               leaf.pub),
              POPOPX_ERR_TIME);
    skip[1] = w1wide;
    skip_len[1] = w1wide_len;
    CHECK_INT(popopx_authorization_check_chain(&n.h, skip, skip_len, 2,
                                               leaf.pub),
              POPOPX_ERR_TIME);
    wall = 3000;
    CHECK_INT(popopx_authorization_check_chain(&n.h, swap, swap_len, 2,
                                               leaf.pub),
              POPOPX_ERR_TIME);
    wall = 400;
    CHECK_INT(popopx_authorization_check_chain(&n.h, swap, swap_len, 2,
                                               leaf.pub),
              POPOPX_ERR_TIME);
    popopx_deinit(&n.h);

    /* Without a wall clock any windowed link (root included) is TIME. */
    node_prepare(&n, 0x20, &qa);
    node_start(&n, phone);
    CHECK_INT(popopx_authorization_check_chain(&n.h, swap, swap_len, 2,
                                               leaf.pub),
              POPOPX_ERR_TIME);
    CHECK_INT(popopx_authorization_check(&n.h, w0, w0_len, mid.pub),
              POPOPX_ERR_TIME);
    popopx_deinit(&n.h);
}

static void test_provider_binding(const popopx_identity *phone)
{
    static frame_q qa;
    node_fix n;
    popopx_identity mallory;
    popopx_identity_provider prov;
    popopx_config cfg;

    q_reset(&qa);
    make_identity(&mallory, 0xe0);
    node_prepare(&n, 0x60, &qa);

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &n.id;
    cfg.transport = &n.tx;
    cfg.storage = &n.storage;
    cfg.trust_anchor = phone->pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;

    /* The provider must describe the configured identity. */
    popopx_identity_provider_software(&prov, &mallory);
    cfg.identity_provider = &prov;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_BINDING);

    /* ABI version and callback completeness are enforced. */
    popopx_identity_provider_software(&prov, &n.id);
    prov.abi_version = 1;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_ARG);
    popopx_identity_provider_software(&prov, &n.id);
    prov.public_key = NULL;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_ARG);
    popopx_identity_provider_software(&prov, &n.id);
    prov.sign = NULL;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_ARG);
    popopx_identity_provider_software(&prov, &n.id);
    prov.dh = NULL;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_ARG);

    popopx_identity_provider_software(&prov, &n.id);
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_OK);
    popopx_deinit(&n.h);
}

static void test_provider_peer_up(const popopx_identity *phone)
{
    static frame_q qa, qb;
    static evlog la, lb;
    node_fix a, b;
    popopx_identity_provider prov;
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_b[PECS_CRED_MAX_SIZE];
    size_t cred_a_len = 0, cred_b_len = 0;
    popopx_config cfg;

    q_reset(&qa);
    q_reset(&qb);
    log_reset(&la);
    log_reset(&lb);
    node_prepare(&a, 0x00, &qb);
    node_prepare(&b, 0x40, &qa);
    make_cred(phone, &a.id, PECS_CAP_MESSAGE, 1, cred_a, sizeof(cred_a),
              &cred_a_len);
    make_cred(phone, &b.id, PECS_CAP_MESSAGE, 2, cred_b, sizeof(cred_b),
              &cred_b_len);
    CHECK_INT(b.storage.write(b.storage.ctx, PECS_STORE_KEY_PAIR, cred_b,
                              cred_b_len),
              POPOPX_OK);
    node_start(&b, phone);

    /* a runs behind the hardware-style boundary, b stays on the seed path:
     * the two modes must interoperate on the same transcript. */
    popopx_identity_provider_software(&prov, &a.id);
    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &a.id;
    cfg.transport = &a.tx;
    cfg.storage = &a.storage;
    cfg.trust_anchor = phone->pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    cfg.identity_provider = &prov;
    CHECK_INT(popopx_init(&a.h, &cfg), POPOPX_OK);

    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 8);
    CHECK_INT(log_count(&la, POPOPX_EVENT_PEER_UP), 1);
    CHECK_INT(log_count(&lb, POPOPX_EVENT_PEER_UP), 1);

    CHECK_INT(popopx_subscribe(&b.h, "lamp"), POPOPX_OK);
    log_reset(&lb);
    CHECK_INT(popopx_publish(&a.h, "lamp", "on", 2), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 2);
    CHECK_INT(log_has_message(&lb, "lamp", "on", 2), 1);

    popopx_deinit(&a.h);
    popopx_deinit(&b.h);
}

/* ---- Exception paths -------------------------------------------------- */

static size_t hl_mkframe(uint8_t *buf, uint8_t type, uint8_t flags,
                         uint64_t src, uint64_t dst, uint64_t seq,
                         const uint8_t *payload, size_t plen)
{
    popopx_d2d_frame f;
    size_t h;

    memset(&f, 0, sizeof(f));
    f.type = type;
    f.flags = flags;
    f.ttl = PECS_MAX_TTL;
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

static int hl_pub_io(void *ctx, uint8_t ed[32])
{
    (void)ctx;
    (void)ed;
    return POPOPX_ERR_IO;
}

static int hl_sign_dummy(void *ctx, const void *msg, size_t len, uint8_t sig[64])
{
    (void)ctx;
    (void)msg;
    (void)len;
    (void)sig;
    return POPOPX_ERR_CRYPTO;
}

static int hl_dh_dummy(void *ctx, uint8_t out[32], const uint8_t peer[32])
{
    (void)ctx;
    (void)out;
    (void)peer;
    return POPOPX_ERR_CRYPTO;
}

static int hl_tx_fail(void *ctx, uint8_t link, const uint8_t *frame,
                      size_t len)
{
    (void)ctx;
    (void)link;
    (void)frame;
    (void)len;
    return -1;
}

static int hl_raw_sink(void *ctx, const uint8_t *frame, size_t len)
{
    (void)frame;
    (void)len;
    (*(int *)ctx)++;
    return 0;
}

static uint32_t hl_fixed_ms(void *ctx)
{
    return *(uint32_t *)ctx;
}

static int bearer_pub_fail(void *ctx, const char *uri)
{
    (void)ctx;
    (void)uri;
    return POPOPX_ERR_IO;
}

static int bearer_recv_fail(void *ctx, char *uri, size_t cap,
                            uint32_t timeout_ms)
{
    (void)ctx;
    (void)uri;
    (void)cap;
    (void)timeout_ms;
    return POPOPX_ERR_WAIT;
}

static int bearer_recv_garbage(void *ctx, char *uri, size_t cap,
                               uint32_t timeout_ms)
{
    (void)ctx;
    (void)timeout_ms;
    if (cap < 26)
        return POPOPX_ERR_BUFFER;
    strcpy(uri, "popopx://pair?v=1&d=AAAA");
    return POPOPX_OK;
}

static void test_hl_init_guards(const popopx_identity *phone)
{
    static frame_q qa;
    node_fix n;
    popopx_config cfg;
    popopx_signer bad;
    popopx_identity_provider prov;
    uint8_t junk[5];
    uint8_t epoch[8] = {1, 0, 0, 0, 0, 0, 0, 0};

    q_reset(&qa);
    node_prepare(&n, 0x00, &qa);

    memset(&cfg, 0, sizeof(cfg));
    CHECK_INT(popopx_init(NULL, &cfg), POPOPX_ERR_ARG);
    CHECK_INT(popopx_init(&n.h, NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_ARG);
    cfg.identity = &n.id;
    cfg.link = (uint8_t)PECS_MAX_LINKS;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_ARG);
    cfg.link = 0;
    cfg.session_timeout_ms = 1000;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_TIME);

    /* A signer whose pubkey() fails aborts init with that error. */
    bad.pubkey = hl_pub_io;
    bad.sign = hl_sign_dummy;
    bad.ctx = NULL;
    cfg.session_timeout_ms = 0;
    cfg.signer = &bad;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_IO);
    cfg.signer = NULL;

    /* Same for a provider whose public_key() fails. */
    memset(&prov, 0, sizeof(prov));
    prov.abi_version = POPOPX_IDENTITY_PROVIDER_ABI;
    prov.public_key = hl_pub_io;
    prov.sign = hl_sign_dummy;
    prov.dh = hl_dh_dummy;
    cfg.identity_provider = &prov;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_IO);
    cfg.identity_provider = NULL;

    /* fail_closed without any storage refuses to start. */
    cfg.fail_closed = 1;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_NOTFOUND);

    /* A stored CRL that does not decode is CORRUPT, not silently absent. */
    memset(junk, 0xff, sizeof(junk));
    CHECK_INT(n.storage.write(n.storage.ctx, PECS_STORE_KEY_CRL, junk,
                              sizeof(junk)),
              POPOPX_OK);
    CHECK_INT(n.storage.write(n.storage.ctx, PECS_STORE_KEY_CRL_EPOCH, epoch,
                              sizeof(epoch)),
              POPOPX_OK);
    cfg.storage = &n.storage;
    cfg.trust_anchor = phone->pub;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_CORRUPT);
}

static void test_hl_connect_exceptions(const popopx_identity *phone)
{
    static frame_q qa, qb;
    static evlog la, lb;
    node_fix a, b;
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_b[PECS_CRED_MAX_SIZE];
    size_t cred_a_len = 0, cred_b_len = 0;
    popopx_config cfg;
    int i;

    q_reset(&qa);
    q_reset(&qb);
    log_reset(&la);
    log_reset(&lb);
    node_prepare(&a, 0x00, &qb);
    node_prepare(&b, 0x40, &qa);
    make_cred(phone, &a.id, PECS_CAP_MESSAGE, 1, cred_a, sizeof(cred_a),
              &cred_a_len);
    make_cred(phone, &b.id, PECS_CAP_MESSAGE, 2, cred_b, sizeof(cred_b),
              &cred_b_len);

    CHECK_INT(popopx_connect(NULL, b.id.pub, NULL, 0), POPOPX_ERR_ARG);
    CHECK_INT(popopx_connect(&a.h, NULL, NULL, 0), POPOPX_ERR_ARG);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, NULL, 1), POPOPX_ERR_ARG);

    /* No transport at all: the handshake cannot leave, the slot dies and
     * connect reports the state instead of an unfailable OK. */
    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &a.id;
    cfg.storage = &a.storage;
    cfg.trust_anchor = phone->pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    CHECK_INT(popopx_init(&a.h, &cfg), POPOPX_OK);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len),
              POPOPX_ERR_STATE);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_FAILED);

    /* Transport present but send==NULL hits the same wall via the link. */
    a.tx.send = NULL;
    cfg.transport = &a.tx;
    CHECK_INT(popopx_init(&a.h, &cfg), POPOPX_OK);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len),
              POPOPX_ERR_STATE);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_FAILED);

    /* A send() that rejects the frame fails the slot the same way. */
    a.tx.send = hl_tx_fail;
    CHECK_INT(popopx_init(&a.h, &cfg), POPOPX_OK);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len),
              POPOPX_ERR_STATE);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_FAILED);

    /* A full route table refuses the slot before the handshake starts. */
    a.tx.send = q_send;
    cfg.transport = &a.tx;
    CHECK_INT(popopx_init(&a.h, &cfg), POPOPX_OK);
    for (i = 0; i < PECS_MAX_ROUTES; i++)
        CHECK_INT(popopx_router_route_add(&a.h.router,
                                          0x9000000000000000ULL + (uint64_t)i,
                                          0, 1),
                  0);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len),
              POPOPX_ERR_FULL);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_FREE);

    /* Four half-open slots exhaust the peer table. */
    CHECK_INT(popopx_init(&a.h, &cfg), POPOPX_OK);
    for (i = 0; i < POPOPX_MAX_PEERS; i++) {
        popopx_identity peer;

        make_identity(&peer, (uint8_t)(0x80 + i));
        CHECK_INT(popopx_connect(&a.h, peer.pub, cred_a, cred_a_len),
                  POPOPX_OK);
    }
    {
        popopx_identity fifth;

        make_identity(&fifth, 0x9a);
        CHECK_INT(popopx_connect(&a.h, fifth.pub, cred_a, cred_a_len),
                  POPOPX_ERR_FULL);
    }

    /* A peer that is mid-handshake as responder cannot be dialled. */
    q_reset(&qa);
    q_reset(&qb);
    node_prepare(&a, 0x00, &qb);
    node_prepare(&b, 0x40, &qa);
    node_start(&a, phone);
    node_start(&b, phone);
    CHECK_INT(popopx_connect(&b.h, a.id.pub, cred_b, cred_b_len), POPOPX_OK);
    deliver_all(&qa, &a.h); /* a adopts the responder role and stays in HS */
    log_drain(&a.h, &la);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_HANDSHAKE);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, NULL, 0), POPOPX_ERR_STATE);

    /* A persisted credential is adopted when connect passes none. */
    {
        node_fix g;
        popopx_identity peer;
        uint8_t cred_g[PECS_CRED_MAX_SIZE];
        size_t cred_g_len = 0;

        q_reset(&qa);
        node_prepare(&g, 0x60, &qa);
        make_cred(phone, &g.id, PECS_CAP_MESSAGE, 3, cred_g, sizeof(cred_g),
                  &cred_g_len);
        CHECK_INT(g.storage.write(g.storage.ctx, PECS_STORE_KEY_PAIR, cred_g,
                                  cred_g_len),
                  POPOPX_OK);
        node_start(&g, phone);
        CHECK_INT((int)g.h.own_cred_len, (int)cred_g_len);
        make_identity(&peer, 0xb0);
        CHECK_INT(popopx_connect(&g.h, peer.pub, NULL, 0), POPOPX_OK);
        CHECK_INT(popopx_peer_state(&g.h, peer.pub), POPOPX_PEER_HANDSHAKE);
    }

    /* A responder that owns no credential never sends one, so the
     * initiator waits for it while the responder activates on the
     * initiator's credential. */
    q_reset(&qa);
    q_reset(&qb);
    log_reset(&la);
    log_reset(&lb);
    node_prepare(&a, 0x00, &qb);
    node_prepare(&b, 0x40, &qa);
    node_start(&a, phone);
    node_start(&b, phone);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 8);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_WAIT_CRED);
    CHECK_INT(popopx_peer_state(&b.h, a.id.pub), POPOPX_PEER_ACTIVE);

    /* With both credentials in place the pair completes, and a second
     * connect on an active slot is a harmless no-op. */
    q_reset(&qa);
    q_reset(&qb);
    log_reset(&la);
    log_reset(&lb);
    node_prepare(&a, 0x00, &qb);
    node_prepare(&b, 0x40, &qa);
    CHECK_INT(b.storage.write(b.storage.ctx, PECS_STORE_KEY_PAIR, cred_b,
                              cred_b_len),
              POPOPX_OK);
    node_start(&a, phone);
    node_start(&b, phone);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 8);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_ACTIVE);
    CHECK_INT(popopx_peer_state(&b.h, a.id.pub), POPOPX_PEER_ACTIVE);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, NULL, 0), POPOPX_OK);
}

static void test_hl_frame_exceptions(const popopx_identity *phone)
{
    static frame_q qa, qb;
    static evlog la, lb;
    node_fix a, b;
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_b[PECS_CRED_MAX_SIZE];
    size_t cred_a_len = 0, cred_b_len = 0;
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    uint8_t body[64];
    size_t len;
    popopx_event ev;

    q_reset(&qa);
    q_reset(&qb);
    log_reset(&la);
    log_reset(&lb);
    node_prepare(&a, 0x00, &qb);
    node_prepare(&b, 0x40, &qa);
    make_cred(phone, &a.id, PECS_CAP_MESSAGE, 1, cred_a, sizeof(cred_a),
              &cred_a_len);
    make_cred(phone, &b.id, PECS_CAP_MESSAGE, 2, cred_b, sizeof(cred_b),
              &cred_b_len);
    CHECK_INT(b.storage.write(b.storage.ctx, PECS_STORE_KEY_PAIR, cred_b,
                              cred_b_len),
              POPOPX_OK);
    node_start(&a, phone);
    node_start(&b, phone);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 8);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_ACTIVE);
    CHECK_INT(popopx_peer_state(&b.h, a.id.pub), POPOPX_PEER_ACTIVE);

    /* Plaintext DATA for an active peer is ignored, not processed. */
    len = hl_mkframe(frame, PECS_FRAME_DATA, 0, popopx_node_id(b.id.pub),
                     a.h.router.self_id, 5000, (const uint8_t *)"x", 1);
    CHECK_INT(popopx_transport_receive(&a.h, 0, frame, len), POPOPX_OK);
    log_reset(&la);
    CHECK_INT(popopx_poll(&a.h, &ev), POPOPX_OK);
    CHECK_INT(log_count(&la, POPOPX_EVENT_MESSAGE), 0);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_ACTIVE);

    /* DATA from an unknown source has no slot and is dropped. */
    {
        popopx_identity ghost;

        make_identity(&ghost, 0xde);
        len = hl_mkframe(frame, PECS_FRAME_DATA,
                         PECS_FRAME_FLAG_ENCRYPTED, popopx_node_id(ghost.pub),
                         a.h.router.self_id, 1, (const uint8_t *)"nope", 4);
        CHECK_INT(popopx_transport_receive(&a.h, 0, frame, len), POPOPX_OK);
        CHECK_INT(popopx_poll(&a.h, &ev), POPOPX_OK);
        CHECK_INT(popopx_peer_state(&a.h, ghost.pub), POPOPX_PEER_FREE);

        /* CONTROL without a body is ignored. */
        len = hl_mkframe(frame, PECS_FRAME_CONTROL, 0,
                         popopx_node_id(ghost.pub), a.h.router.self_id, 2,
                         NULL, 0);
        CHECK_INT(popopx_transport_receive(&a.h, 0, frame, len), POPOPX_OK);
        CHECK_INT(popopx_poll(&a.h, &ev), POPOPX_OK);

        /* A garbage handshake from a new peer kills its half-open slot. */
        body[0] = POPOPX_CTRL_HANDSHAKE;
        memset(body + 1, 0x5a, 8);
        len = hl_mkframe(frame, PECS_FRAME_CONTROL, 0,
                         popopx_node_id(ghost.pub), a.h.router.self_id, 3,
                         body, 9);
        CHECK_INT(popopx_transport_receive(&a.h, 0, frame, len), POPOPX_OK);
        CHECK_INT(popopx_poll(&a.h, &ev), POPOPX_OK);
        CHECK_INT(popopx_peer_state(&a.h, ghost.pub), POPOPX_PEER_FAILED);
    }

    /* A duplicate credential for an already-verified peer is ignored. */
    body[0] = POPOPX_CTRL_CREDENTIAL;
    len = hl_mkframe(frame, PECS_FRAME_CONTROL, 0, popopx_node_id(b.id.pub),
                     a.h.router.self_id, 4, body, 1);
    CHECK_INT(popopx_transport_receive(&a.h, 0, frame, len), POPOPX_OK);
    CHECK_INT(popopx_poll(&a.h, &ev), POPOPX_OK);
    CHECK_INT(popopx_peer_state(&a.h, b.id.pub), POPOPX_PEER_ACTIVE);

    /* REKEY for a peer without a slot is ignored as well. */
    body[0] = POPOPX_CTRL_REKEY;
    len = hl_mkframe(frame, PECS_FRAME_CONTROL, 0, 0xcafe000000000000ULL,
                     b.h.router.self_id, 5, body, 1);
    CHECK_INT(popopx_transport_receive(&b.h, 0, frame, len), POPOPX_OK);
    CHECK_INT(popopx_poll(&b.h, &ev), POPOPX_OK);

    /* Garbage rekey material at the responder poisons the slot: the peer
     * is reported down instead of silently staying active. */
    memset(body, 0x77, 1 + 32 + PECS_AEAD_TAG_LEN);
    body[0] = POPOPX_CTRL_REKEY;
    len = hl_mkframe(frame, PECS_FRAME_CONTROL, PECS_FRAME_FLAG_REKEY,
                     popopx_node_id(a.id.pub), b.h.router.self_id, 6, body,
                     1 + 32 + PECS_AEAD_TAG_LEN);
    CHECK_INT(popopx_transport_receive(&b.h, 0, frame, len), POPOPX_OK);
    log_reset(&lb);
    log_drain(&b.h, &lb);
    CHECK_INT(popopx_peer_state(&b.h, a.id.pub), POPOPX_PEER_FAILED);
    CHECK_INT(log_count(&lb, POPOPX_EVENT_PEER_DOWN), 1);
}

static void test_hl_api_guards(const popopx_identity *phone)
{
    static frame_q qa;
    static evlog la;
    node_fix n;
    popopx_config cfg;
    popopx_pair_bearer bearer;
    pair_stub stub;
    popopx_event ev;
    uint32_t clock_ms = 1000;
    char long_topic[PECS_TOPIC_MAX + 2];
    uint8_t big[2048];
    int sink = 0;
    int i;

    q_reset(&qa);
    log_reset(&la);
    node_prepare(&n, 0x00, &qa);
    node_start(&n, phone);

    /* Publish and subscribe argument surfaces. */
    CHECK_INT(popopx_publish(NULL, "t", "x", 1), POPOPX_ERR_ARG);
    CHECK_INT(popopx_publish(&n.h, NULL, "x", 1), POPOPX_ERR_ARG);
    CHECK_INT(popopx_publish(&n.h, "t", NULL, 1), POPOPX_ERR_ARG);
    CHECK_INT(popopx_publish(&n.h, "", "x", 1), POPOPX_ERR_ARG);
    memset(long_topic, 'a', sizeof(long_topic) - 1);
    long_topic[sizeof(long_topic) - 1] = '\0';
    CHECK_INT(popopx_publish(&n.h, long_topic, "x", 1), POPOPX_ERR_ARG);
    memset(big, 0x11, sizeof(big));
    CHECK_INT(popopx_publish(&n.h, "t", big, sizeof(big)),
              POPOPX_ERR_BUFFER);
    CHECK_INT(popopx_subscribe(NULL, "t"), POPOPX_ERR_ARG);
    CHECK_INT(popopx_subscribe(&n.h, NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_subscribe(&n.h, ""), POPOPX_ERR_ARG);
    CHECK_INT(popopx_subscribe(&n.h, long_topic), POPOPX_ERR_ARG);
    CHECK_INT(popopx_subscribe(&n.h, "lamp"), POPOPX_OK);
    CHECK_INT(popopx_subscribe(&n.h, "door"), POPOPX_OK); /* scans past lamp */
    for (i = 0; i < POPOPX_MAX_SUBSCRIPTIONS - 2; i++) {
        char topic[8];

        snprintf(topic, sizeof(topic), "t%d", i);
        CHECK_INT(popopx_subscribe(&n.h, topic), POPOPX_OK);
    }
    CHECK_INT(popopx_subscribe(&n.h, "more"), POPOPX_ERR_FULL);

    /* Remaining entry-point guards. */
    CHECK_INT(popopx_poll(NULL, &ev), POPOPX_ERR_ARG);
    CHECK_INT(popopx_poll(&n.h, NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_transport_receive(NULL, 0, (const uint8_t *)"x", 1),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_transport_receive(&n.h, 0, NULL, 1), POPOPX_ERR_ARG);
    CHECK_INT(popopx_peer_state(NULL, phone->pub), POPOPX_ERR_ARG);
    CHECK_INT(popopx_peer_state(&n.h, NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_rekey(NULL), POPOPX_ERR_ARG);
    CHECK_INT(popopx_rekey(&n.h), POPOPX_ERR_NOTFOUND);
    {
        popopx_stats_snapshot snap;

        CHECK_INT(popopx_stats(NULL, &snap), POPOPX_ERR_ARG);
    }
    CHECK_INT(popopx_stats(&n.h, NULL), POPOPX_ERR_ARG);

    /* Pairing guards: missing bearer, missing hooks, no trust anchor. */
    CHECK_INT(popopx_pair(NULL, NULL, 0), POPOPX_ERR_ARG);
    CHECK_INT(popopx_pair(&n.h, NULL, 0), POPOPX_ERR_ARG);
    memset(&bearer, 0, sizeof(bearer));
    CHECK_INT(popopx_pair(&n.h, &bearer, 0), POPOPX_ERR_ARG);
    {
        node_fix no_anchor;

        q_reset(&qa);
        node_prepare(&no_anchor, 0x20, &qa);
        memset(&cfg, 0, sizeof(cfg));
        cfg.identity = &no_anchor.id;
        cfg.transport = &no_anchor.tx;
        cfg.storage = &no_anchor.storage;
        CHECK_INT(popopx_init(&no_anchor.h, &cfg), POPOPX_OK);
        memset(&stub, 0, sizeof(stub));
        stub.phone = *phone;
        bearer.publish = stub_publish;
        bearer.receive = stub_receive;
        bearer.ctx = &stub;
        CHECK_INT(popopx_pair(&no_anchor.h, &bearer, 0), POPOPX_ERR_STATE);
    }

    /* Bearer failures abort pairing with the bearer's error. */
    memset(&stub, 0, sizeof(stub));
    stub.phone = *phone;
    bearer.publish = bearer_pub_fail;
    bearer.receive = bearer_recv_fail;
    bearer.ctx = NULL;
    CHECK_INT(popopx_pair(&n.h, &bearer, 0), POPOPX_ERR_IO);
    bearer.publish = stub_publish;
    bearer.ctx = &stub;
    CHECK_INT(popopx_pair(&n.h, &bearer, 0), POPOPX_ERR_WAIT);
    bearer.receive = bearer_recv_garbage;
    CHECK(popopx_pair(&n.h, &bearer, 0) != POPOPX_OK);

    /* A successful pairing into a node without storage still activates. */
    {
        node_fix dev;

        q_reset(&qa);
        node_prepare(&dev, 0x30, &qa);
        memset(&cfg, 0, sizeof(cfg));
        cfg.identity = &dev.id;
        cfg.trust_anchor = phone->pub;
        cfg.policy_caps = PECS_CAP_MESSAGE;
        CHECK_INT(popopx_init(&dev.h, &cfg), POPOPX_OK);
        memset(&stub, 0, sizeof(stub));
        stub.phone = *phone;
        bearer.publish = stub_publish;
        bearer.receive = stub_receive;
        bearer.ctx = &stub;
        CHECK_INT(popopx_pair(&dev.h, &bearer, 0), POPOPX_OK);
        CHECK_INT(dev.h.pairing.state, POPOPX_PAIR_ACTIVE);
        CHECK(dev.h.own_cred_len > 0);
    }

    /* Housekeeping advertises once a second link exists. */
    q_reset(&qa);
    node_prepare(&n, 0x00, &qa);
    cfg = (popopx_config){0};
    cfg.identity = &n.id;
    cfg.transport = &n.tx;
    cfg.storage = &n.storage;
    cfg.trust_anchor = phone->pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    cfg.time_ms = hl_fixed_ms;
    cfg.time_ms_ctx = &clock_ms;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_OK);
    CHECK_INT(popopx_router_link_set(&n.h.router, 1, hl_raw_sink, &sink), 0);
    CHECK_INT(popopx_poll(&n.h, &ev), POPOPX_OK);
    CHECK(sink > 0);
}

int main(void)
{
    popopx_identity phone;

    test_pal_install();
    make_identity(&phone, 0x40);

    test_pubsub(&phone);
    test_fanout(&phone);
    test_authorization(&phone);
    test_pair_api(&phone);
    test_timeout_highlevel(&phone);
    test_rekey_highlevel(&phone);
    test_gate_and_stats(&phone);
    test_signer_binding(&phone);
    test_time_trust(&phone);
    test_authz_chain(&phone);
    test_provider_binding(&phone);
    test_provider_peer_up(&phone);
    test_hl_init_guards(&phone);
    test_hl_connect_exceptions(&phone);
    test_hl_frame_exceptions(&phone);
    test_hl_api_guards(&phone);

    return test_report("test_highlevel");
}
