/*
 * PECS v1.0 - ring buffer tests (wraparound, boundaries, SPSC stress).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>

#include "popopx/pecs.h"
#include "test_util.h"

static void test_byte_ring(void)
{
    uint8_t storage[64];
    uint8_t out[64];
    uint8_t in[64];
    popopx_ringbuf rb;
    int i;

    for (i = 0; i < 64; i++)
        in[i] = (uint8_t)(i + 1);

    popopx_ringbuf_init(&rb, storage, sizeof(storage));
    CHECK_INT((int)popopx_ringbuf_space(&rb), 64);
    CHECK_INT((int)popopx_ringbuf_size(&rb), 0);

    CHECK_INT((int)popopx_ringbuf_write(&rb, in, 10), 10);
    CHECK_INT((int)popopx_ringbuf_space(&rb), 54);
    CHECK_INT((int)popopx_ringbuf_read(&rb, out, 4), 4);
    CHECK(memcmp(out, in, 4) == 0);
    CHECK_INT((int)popopx_ringbuf_size(&rb), 6);

    /* Only 58 bytes of room left: a 60-byte write is partial. */
    CHECK_INT((int)popopx_ringbuf_write(&rb, in, 60), 58);
    CHECK_INT((int)popopx_ringbuf_space(&rb), 0);
    CHECK_INT((int)popopx_ringbuf_read(&rb, out, 64), 64);

    /* Content check across the wraparound: 6 old + 58 new. */
    CHECK(memcmp(out, in + 4, 6) == 0);
    CHECK(memcmp(out + 6, in, 58) == 0);

    /* Fill, drain, refill to force the index wrap. */
    CHECK_INT((int)popopx_ringbuf_write(&rb, in, 50), 50);
    CHECK_INT((int)popopx_ringbuf_read(&rb, out, 50), 50);
    CHECK_INT((int)popopx_ringbuf_write(&rb, in, 64), 64);
    CHECK_INT((int)popopx_ringbuf_read(&rb, out, 64), 64);
    CHECK(memcmp(out, in, 64) == 0);

    /* Bad capacity disables the ring. */
    popopx_ringbuf_init(&rb, storage, 60);
    CHECK_INT((int)popopx_ringbuf_space(&rb), 0);
    CHECK_INT((int)popopx_ringbuf_write(&rb, in, 1), 0);
    CHECK_INT((int)popopx_ringbuf_read(&rb, out, 1), 0);

    /* NULL guards. */
    CHECK_INT((int)popopx_ringbuf_write(NULL, in, 1), 0);
    CHECK_INT((int)popopx_ringbuf_read(&rb, NULL, 1), 0);
}

static void test_packet_ring(void)
{
    uint8_t storage[256];
    uint8_t out[300];
    uint8_t p1[10], p2[100], p3[5];
    popopx_pktring q;
    size_t len;
    int i;

    for (i = 0; i < 10; i++)
        p1[i] = (uint8_t)i;
    for (i = 0; i < 100; i++)
        p2[i] = (uint8_t)(0xa0 + i);
    for (i = 0; i < 5; i++)
        p3[i] = (uint8_t)(0x50 + i);

    popopx_pktring_init(&q, storage, sizeof(storage));
    CHECK_INT((int)popopx_pktring_count(&q), 0);
    CHECK_INT(popopx_pktring_pop(&q, out, sizeof(out), &len),
              POPOPX_ERR_EMPTY);

    CHECK_INT(popopx_pktring_push(&q, p1, 10), 0);
    CHECK_INT(popopx_pktring_push(&q, p2, 100), 0);
    CHECK_INT(popopx_pktring_push(&q, p3, 5), 0);
    CHECK_INT((int)popopx_pktring_count(&q), 3);

    CHECK_INT(popopx_pktring_pop(&q, out, sizeof(out), &len), 0);
    CHECK_INT((int)len, 10);
    CHECK(memcmp(out, p1, 10) == 0);

    /* Undersized output buffer: packet stays queued. */
    CHECK_INT(popopx_pktring_pop(&q, out, 50, &len), POPOPX_ERR_BUFFER);
    CHECK_INT((int)popopx_pktring_count(&q), 2);

    CHECK_INT(popopx_pktring_pop(&q, out, sizeof(out), &len), 0);
    CHECK_INT((int)len, 100);
    CHECK(memcmp(out, p2, 100) == 0);
    CHECK_INT(popopx_pktring_pop(&q, out, sizeof(out), &len), 0);
    CHECK_INT((int)len, 5);
    CHECK(memcmp(out, p3, 5) == 0);
    CHECK_INT(popopx_pktring_pop(&q, out, sizeof(out), &len),
              POPOPX_ERR_EMPTY);

    /* Oversized packet. */
    CHECK_INT(popopx_pktring_push(&q, p2, 255), POPOPX_ERR_BUFFER);

    /* Fill until full, then free one and push again. */
    {
        uint8_t small[16] = {0};
        int pushed = 0;

        while (popopx_pktring_push(&q, small, sizeof(small)) == POPOPX_OK)
            pushed++;
        CHECK(pushed > 0);
        CHECK_INT((int)popopx_pktring_count(&q), pushed);
        CHECK_INT(popopx_pktring_pop(&q, out, sizeof(out), &len), 0);
        CHECK_INT(popopx_pktring_push(&q, small, sizeof(small)), 0);
    }
}

static void test_guard_paths(void)
{
    uint8_t storage[64];
    uint8_t out[64];
    popopx_ringbuf rb;
    popopx_pktring q;
    size_t len = 0;
    uint8_t pkt[5] = {1, 2, 3, 4, 5};

    /* Uninitialized and disabled rings degrade to empty/no-ops. */
    popopx_ringbuf_init(NULL, storage, sizeof(storage));
    CHECK_INT((int)popopx_ringbuf_size(NULL), 0);
    popopx_ringbuf_init(&rb, storage, sizeof(storage));
    CHECK_INT((int)popopx_ringbuf_space(NULL), 0);
    CHECK_INT((int)popopx_ringbuf_write(&rb, pkt, 0), 0);
    CHECK_INT((int)popopx_ringbuf_read(&rb, out, 0), 0);

    popopx_pktring_init(NULL, storage, sizeof(storage));
    CHECK_INT((int)popopx_pktring_count(NULL), 0);
    popopx_pktring_init(&q, storage, sizeof(storage));
    CHECK_INT(popopx_pktring_push(NULL, pkt, sizeof(pkt)), POPOPX_ERR_ARG);
    CHECK_INT(popopx_pktring_push(&q, NULL, sizeof(pkt)), POPOPX_ERR_ARG);
    CHECK_INT(popopx_pktring_pop(NULL, out, sizeof(out), &len),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_pktring_pop(&q, NULL, sizeof(out), &len),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_pktring_pop(&q, out, sizeof(out), NULL),
              POPOPX_ERR_ARG);
    CHECK_INT(popopx_pktring_drop_oldest(NULL), 0);
    CHECK_INT(popopx_pktring_drop_oldest(&q), 0); /* empty */

    /* A length prefix larger than the committed bytes is a torn packet:
     * both the popper and the drop helper refuse to touch it. */
    CHECK_INT(popopx_pktring_push(&q, pkt, sizeof(pkt)), POPOPX_OK);
    {
        size_t tail = atomic_load(&q.tail);

        q.buf[tail & (q.cap - 1)] = 0xff; /* claim 255 bytes, have 5 */
    }
    CHECK_INT(popopx_pktring_pop(&q, out, sizeof(out), &len),
              POPOPX_ERR_EMPTY);
    CHECK_INT(popopx_pktring_count(&q), 1); /* torn packet stays queued */
    CHECK_INT(popopx_pktring_drop_oldest(&q), 0);

    /* Restoring the real length frees the packet again. */
    {
        size_t tail = atomic_load(&q.tail);

        q.buf[tail & (q.cap - 1)] = (uint8_t)sizeof(pkt);
    }
    CHECK_INT(popopx_pktring_pop(&q, out, sizeof(out), &len), POPOPX_OK);
    CHECK_INT((int)len, (int)sizeof(pkt));

    /* A zero-capacity packet ring is inert. */
    popopx_pktring_init(&q, storage, 60);
    CHECK_INT((int)popopx_pktring_count(&q), 0);
    CHECK_INT(popopx_pktring_push(&q, pkt, sizeof(pkt)), POPOPX_ERR_BUFFER);
    CHECK_INT(popopx_pktring_drop_oldest(&q), 0);
}

/* ---- SPSC stress ------------------------------------------------------- */

#define STRESS_BYTES (1u << 20)
#define STRESS_CAP 1024u

typedef struct stream_ctx {
    popopx_ringbuf rb;
    uint32_t seed;
} stream_ctx;

static uint32_t lcg(uint32_t *s)
{
    *s = *s * 1664525u + 1013904223u;
    return *s;
}

static void *producer_thread(void *arg)
{
    stream_ctx *ctx = arg;
    uint32_t produced = 0;
    uint8_t chunk[64];

    while (produced < STRESS_BYTES) {
        size_t n = 1 + lcg(&ctx->seed) % sizeof(chunk);
        size_t i, w;

        if (n > STRESS_BYTES - produced)
            n = STRESS_BYTES - produced;
        for (i = 0; i < n; i++)
            chunk[i] = (uint8_t)(produced + i);
        w = popopx_ringbuf_write(&ctx->rb, chunk, n);
        produced += (uint32_t)w;
    }
    return NULL;
}

static void *consumer_thread(void *arg)
{
    stream_ctx *ctx = arg;
    uint32_t consumed = 0;
    uint8_t chunk[64];
    int bad = 0;

    while (consumed < STRESS_BYTES) {
        size_t n = 1 + lcg(&ctx->seed) % sizeof(chunk);
        size_t i, r;

        if (n > STRESS_BYTES - consumed)
            n = STRESS_BYTES - consumed;
        r = popopx_ringbuf_read(&ctx->rb, chunk, n);
        for (i = 0; i < r; i++)
            if (chunk[i] != (uint8_t)(consumed + i))
                bad = 1;
        consumed += (uint32_t)r;
    }
    return bad ? (void *)1 : NULL;
}

typedef struct pkt_ctx {
    popopx_pktring q;
    atomic_int done;
} pkt_ctx;

static void *pkt_producer(void *arg)
{
    pkt_ctx *ctx = arg;
    uint8_t pkt[8];
    uint32_t i;

    for (i = 0; i < 5000; i++) {
        memcpy(pkt, &i, 4);
        while (popopx_pktring_push(&ctx->q, pkt, sizeof(pkt)) != POPOPX_OK)
            ; /* spin until the consumer drains */
    }
    atomic_store(&ctx->done, 1);
    return NULL;
}

static void *pkt_consumer(void *arg)
{
    pkt_ctx *ctx = arg;
    uint8_t out[32];
    size_t len, i;
    uint32_t expect = 0;
    int bad = 0;

    while (1) {
        int rc = popopx_pktring_pop(&ctx->q, out, sizeof(out), &len);

        if (rc == POPOPX_ERR_EMPTY) {
            if (atomic_load(&ctx->done))
                break;
            continue;
        }
        if (rc != POPOPX_OK || len != 8) {
            bad = 1;
            break;
        }
        for (i = 0; i < 4; i++)
            if (out[i] != (uint8_t)(expect >> (8 * i)))
                bad = 1;
        expect++;
        if (expect == 5000)
            break;
    }
    if (expect != 5000)
        bad = 1;
    return bad ? (void *)1 : NULL;
}

static void test_threads(void)
{
    stream_ctx sctx;
    uint8_t storage[STRESS_CAP];
    pthread_t prod, cons;
    void *ret;

    sctx.seed = 12345;
    popopx_ringbuf_init(&sctx.rb, storage, sizeof(storage));
    CHECK_INT(pthread_create(&prod, NULL, producer_thread, &sctx), 0);
    CHECK_INT(pthread_create(&cons, NULL, consumer_thread, &sctx), 0);
    pthread_join(prod, NULL);
    pthread_join(cons, &ret);
    CHECK(ret == NULL);

    {
        pkt_ctx pctx;
        static uint8_t pkt_storage[512];
        void *ret2;

        popopx_pktring_init(&pctx.q, pkt_storage, sizeof(pkt_storage));
        atomic_init(&pctx.done, 0);
        CHECK_INT(pthread_create(&prod, NULL, pkt_producer, &pctx), 0);
        CHECK_INT(pthread_create(&cons, NULL, pkt_consumer, &pctx), 0);
        pthread_join(prod, NULL);
        pthread_join(cons, &ret2);
        CHECK(ret2 == NULL);
    }
}

int main(void)
{
    test_byte_ring();
    test_packet_ring();
    test_guard_paths();
    test_threads();
    return test_report("test_ringbuf");
}
