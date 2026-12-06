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

static void make_window_cred(const popopx_identity *issuer,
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
    cred.label_len = 4;
    memcpy(cred.label, "node", 4);
    CHECK_INT(popopx_credential_issue(issuer, &cred, buf, cap, len),
              POPOPX_OK);
}

typedef struct test_clock {
    int64_t now;
    uint32_t source;
    int fail;
} test_clock;

static int clock_get(void *ctx, popopx_time_info *info)
{
    test_clock *c = (test_clock *)ctx;

    if (!c || !info)
        return POPOPX_ERR_ARG;
    if (c->fail)
        return c->fail;
    memset(info, 0, sizeof(*info));
    info->unix_s = c->now;
    info->source = c->source;
    return POPOPX_OK;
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

static void test_init_binding(void)
{
    static frame_q q;
    node_fix n;
    popopx_identity other;
    popopx_signer other_signer;
    popopx_config cfg;

    q_reset(&q);
    node_prepare(&n, 0x00, &q);
    make_identity(&other, 0x60);
    popopx_signer_software(&other_signer, &other);

    /* The signer must control the identity the handle presents. */
    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &n.id;
    cfg.transport = &n.tx;
    cfg.signer = &other_signer;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_BINDING);

    {
        popopx_signer empty = {0};

        memset(&cfg, 0, sizeof(cfg));
        cfg.identity = &n.id;
        cfg.transport = &n.tx;
        cfg.signer = &empty;
        CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_ERR_ARG);
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &n.id;
    cfg.transport = &n.tx;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_OK);
    popopx_deinit(&n.h);
}

static void test_time_trust(const popopx_identity *phone)
{
    static frame_q q;
    node_fix n;
    popopx_identity peer, other;
    popopx_config cfg;
    test_clock clock;
    uint8_t cred[PECS_CRED_MAX_SIZE];
    size_t cred_len = 0;
    popopx_credential out;

    q_reset(&q);
    node_prepare(&n, 0x00, &q);
    make_identity(&peer, 0x60);
    make_identity(&other, 0x80);
    make_window_cred(phone, &peer, 5, 1000, 2000, cred, sizeof(cred),
                     &cred_len);

    memset(&clock, 0, sizeof(clock));
    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &n.id;
    cfg.transport = &n.tx;
    cfg.storage = &n.storage;
    cfg.trust_anchor = phone->pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    cfg.time_info = clock_get;
    cfg.time_info_ctx = &clock;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_OK);

    clock.now = 1500;
    clock.source = POPOPX_TIME_RTC;
    CHECK_INT(popopx_authorization_check(&n.h, cred, cred_len, peer.pub,
                                         PECS_CAP_MESSAGE, &out),
              POPOPX_OK);
    CHECK_INT(out.serial, 5);

    clock.now = 5000;
    CHECK_INT(popopx_authorization_check(&n.h, cred, cred_len, peer.pub,
                                         PECS_CAP_MESSAGE, &out),
              POPOPX_ERR_TIME);

    /* Uptime is not wall time: a future-valid credential is rejected. */
    clock.now = 1500;
    clock.source = POPOPX_TIME_UPTIME;
    CHECK_INT(popopx_authorization_check(&n.h, cred, cred_len, peer.pub,
                                         PECS_CAP_MESSAGE, &out),
              POPOPX_ERR_TIME);

    clock.source = POPOPX_TIME_TRUSTED;
    CHECK_INT(popopx_authorization_check(&n.h, cred, cred_len, peer.pub,
                                         PECS_CAP_MESSAGE, &out),
              POPOPX_OK);

    /* A clock callback failure means "no time", not "clock zero". */
    clock.source = POPOPX_TIME_RTC;
    clock.fail = POPOPX_ERR_IO;
    CHECK_INT(popopx_authorization_check(&n.h, cred, cred_len, peer.pub,
                                         PECS_CAP_MESSAGE, &out),
              POPOPX_ERR_TIME);

    clock.fail = 0;
    CHECK_INT(popopx_authorization_check(&n.h, cred, cred_len, peer.pub,
                                         PECS_CAP_ROUTE, &out),
              POPOPX_ERR_AUTH);
    CHECK_INT(popopx_authorization_check(&n.h, cred, cred_len, other.pub,
                                         PECS_CAP_MESSAGE, &out),
              POPOPX_ERR_CREDENTIAL);

    CHECK_INT(popopx_authorization_check(&n.h, cred, cred_len, peer.pub,
                                         PECS_CAP_MESSAGE, NULL),
              POPOPX_OK);
    CHECK_INT(popopx_authorization_check(NULL, cred, cred_len, peer.pub,
                                         PECS_CAP_MESSAGE, NULL),
              POPOPX_ERR_ARG);
    popopx_deinit(&n.h);
}

static void test_authorization_gate(const popopx_identity *phone)
{
    static frame_q q;
    node_fix n;
    popopx_identity peer, bystander;
    popopx_config cfg;
    popopx_signer phone_signer;
    popopx_crl crl;
    uint8_t cred[PECS_CRED_MAX_SIZE], cred2[PECS_CRED_MAX_SIZE];
    uint8_t crl_buf[PECS_CRL_MAX_SIZE];
    size_t cred_len = 0, cred2_len = 0, crl_len = 0;
    popopx_credential out;

    q_reset(&q);
    node_prepare(&n, 0x00, &q);
    make_identity(&peer, 0x60);
    make_identity(&bystander, 0x80);
    make_cred(phone, &peer, PECS_CAP_MESSAGE, 7, cred, sizeof(cred),
              &cred_len);
    make_cred(phone, &bystander, PECS_CAP_MESSAGE, 8, cred2, sizeof(cred2),
              &cred2_len);

    popopx_signer_software(&phone_signer, phone);
    memset(&crl, 0, sizeof(crl));
    crl.epoch = 1;
    crl.issued_at = 1000;
    crl.count = 1;
    memcpy(crl.entries[0].subject, peer.pub, 32);
    crl.entries[0].serial = 7;
    CHECK_INT(popopx_crl_sign(&crl, &phone_signer, crl_buf, sizeof(crl_buf),
                              &crl_len),
              POPOPX_OK);
    CHECK_INT(popopx_crl_store(&n.storage, phone->pub, crl_buf, crl_len, 0),
              POPOPX_OK);

    memset(&cfg, 0, sizeof(cfg));
    cfg.identity = &n.id;
    cfg.transport = &n.tx;
    cfg.storage = &n.storage;
    cfg.trust_anchor = phone->pub;
    cfg.policy_caps = PECS_CAP_MESSAGE;
    CHECK_INT(popopx_init(&n.h, &cfg), POPOPX_OK);
    CHECK_INT(n.h.crl_valid, 1);

    /* The revoked subject is refused; an unrelated peer still passes. */
    CHECK_INT(popopx_authorization_check(&n.h, cred, cred_len, peer.pub,
                                         PECS_CAP_MESSAGE, &out),
              POPOPX_ERR_AUTH);
    CHECK_INT(popopx_authorization_check(&n.h, cred2, cred2_len,
                                         bystander.pub, PECS_CAP_MESSAGE,
                                         &out),
              POPOPX_OK);
    CHECK_INT(out.serial, 8);

    /* fail_closed without a verified CRL refuses everything. */
    n.h.crl_valid = 0;
    n.h.fail_closed = 1;
    CHECK_INT(popopx_authorization_check(&n.h, cred2, cred2_len,
                                         bystander.pub, PECS_CAP_MESSAGE,
                                         &out),
              POPOPX_ERR_NOTFOUND);
    popopx_deinit(&n.h);

    /* A fail-closed handle cannot start without any stored CRL. */
    {
        node_fix d;

        node_prepare(&d, 0x20, &q);
        memset(&cfg, 0, sizeof(cfg));
        cfg.identity = &d.id;
        cfg.transport = &d.tx;
        cfg.storage = &d.storage;
        cfg.trust_anchor = phone->pub;
        cfg.policy_caps = PECS_CAP_MESSAGE;
        cfg.fail_closed = 1;
        CHECK_INT(popopx_init(&d.h, &cfg), POPOPX_ERR_NOTFOUND);
    }

    /* Without a trust anchor the gate refuses before verification. */
    {
        node_fix e;

        node_prepare(&e, 0x30, &q);
        memset(&cfg, 0, sizeof(cfg));
        cfg.identity = &e.id;
        cfg.transport = &e.tx;
        cfg.storage = &e.storage;
        cfg.policy_caps = PECS_CAP_MESSAGE;
        CHECK_INT(popopx_init(&e.h, &cfg), POPOPX_OK);
        CHECK_INT(popopx_authorization_check(&e.h, cred2, cred2_len,
                                             bystander.pub,
                                             PECS_CAP_MESSAGE, NULL),
                  POPOPX_ERR_CREDENTIAL);
        popopx_deinit(&e.h);
    }
}

static void test_revoked_peer(const popopx_identity *phone)
{
    static frame_q qa, qb;
    static evlog la, lb;
    node_fix a, b;
    popopx_signer phone_signer;
    popopx_crl crl;
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_b[PECS_CRED_MAX_SIZE];
    uint8_t crl_buf[PECS_CRL_MAX_SIZE];
    size_t cred_a_len = 0, cred_b_len = 0, crl_len = 0;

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

    /* A preloads a signed CRL revoking b's serial. */
    popopx_signer_software(&phone_signer, phone);
    memset(&crl, 0, sizeof(crl));
    crl.epoch = 1;
    crl.count = 1;
    memcpy(crl.entries[0].subject, b.id.pub, 32);
    crl.entries[0].serial = 2;
    CHECK_INT(popopx_crl_sign(&crl, &phone_signer, crl_buf, sizeof(crl_buf),
                              &crl_len),
              POPOPX_OK);
    CHECK_INT(popopx_crl_store(&a.storage, phone->pub, crl_buf, crl_len, 0),
              POPOPX_OK);

    node_start(&a, phone);
    node_start(&b, phone);
    CHECK_INT(a.h.crl_valid, 1);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 8);
    CHECK_INT(log_count(&la, POPOPX_EVENT_PEER_UP), 0);
    CHECK_INT(log_count(&lb, POPOPX_EVENT_PEER_UP), 1);
    {
        popopx_stats_info st;

        CHECK_INT(popopx_stats(&a.h, &st), POPOPX_OK);
        CHECK_INT((int)st.peers_active, 0);
    }

    popopx_deinit(&a.h);
    popopx_deinit(&b.h);
}

static void test_stats_overflow(const popopx_identity *phone)
{
    static frame_q qa, qb;
    static evlog la, lb;
    node_fix a, b;
    uint8_t cred_a[PECS_CRED_MAX_SIZE], cred_b[PECS_CRED_MAX_SIZE];
    uint8_t frame[PECS_MAX_FRAME_SIZE];
    size_t cred_a_len = 0, cred_b_len = 0;
    size_t frame_len = 0;
    popopx_stats_info st;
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
    CHECK_INT(b.storage.write(b.storage.ctx, PECS_STORE_KEY_PAIR, cred_b,
                              cred_b_len),
              POPOPX_OK);
    node_start(&a, phone);
    node_start(&b, phone);
    CHECK_INT(popopx_connect(&a.h, b.id.pub, cred_a, cred_a_len), POPOPX_OK);
    settle2(&a.h, &qa, &la, &b.h, &qb, &lb, 8);
    CHECK_INT(log_count(&lb, POPOPX_EVENT_PEER_UP), 1);
    CHECK_INT(popopx_subscribe(&b.h, "lamp"), POPOPX_OK);

    CHECK_INT(popopx_stats(&b.h, &st), POPOPX_OK);
    CHECK_INT((int)st.pending_depth, 0);
    CHECK_INT((int)st.pending_dropped, 0);
    CHECK_INT((int)st.peers_active, 1);

    /* The pending queue holds PECS_MAX_PEERS + 2 events; the oldest are
     * dropped and counted instead of silently vanishing. */
    for (i = 0; i < 8; i++) {
        uint8_t v = (uint8_t)i;

        CHECK_INT(popopx_publish(&a.h, "lamp", &v, 1), POPOPX_OK);
        CHECK_INT(q_pop(&qb, frame, &frame_len), 0);
        CHECK_INT(popopx_transport_receive(&b.h, 0, frame, frame_len),
                  POPOPX_OK);
    }
    CHECK_INT(popopx_stats(&b.h, &st), POPOPX_OK);
    CHECK_INT((int)st.pending_depth, 6);
    CHECK_INT((int)st.pending_dropped, 2);
    CHECK_INT((int)st.peers_active, 1);

    log_drain(&b.h, &lb);
    CHECK_INT(log_count(&lb, POPOPX_EVENT_MESSAGE), 6);
    CHECK_INT(popopx_stats(&b.h, &st), POPOPX_OK);
    CHECK_INT((int)st.pending_depth, 0);
    CHECK_INT((int)st.pending_dropped, 2);
    CHECK_INT(popopx_stats(NULL, &st), POPOPX_ERR_ARG);
    CHECK_INT(popopx_stats(&b.h, NULL), POPOPX_ERR_ARG);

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

int main(void)
{
    popopx_identity phone;

    test_pal_install();
    make_identity(&phone, 0x40);

    test_pubsub(&phone);
    test_fanout(&phone);
    test_authorization(&phone);
    test_init_binding();
    test_time_trust(&phone);
    test_authorization_gate(&phone);
    test_revoked_peer(&phone);
    test_stats_overflow(&phone);
    test_pair_api(&phone);

    return test_report("test_highlevel");
}
