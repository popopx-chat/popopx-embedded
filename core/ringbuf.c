/*
 * PECS v1.0 - lock-free SPSC ring buffers.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "internal.h"

static int is_pow2(size_t v)
{
    return v != 0 && (v & (v - 1)) == 0;
}

void popopx_ringbuf_init(popopx_ringbuf *rb, uint8_t *buf, size_t cap)
{
    if (!rb)
        return;
    rb->buf = buf;
    rb->cap = is_pow2(cap) ? cap : 0;
    atomic_store_explicit(&rb->head, 0, memory_order_relaxed);
    atomic_store_explicit(&rb->tail, 0, memory_order_relaxed);
}

size_t popopx_ringbuf_space(const popopx_ringbuf *rb)
{
    size_t head, tail;

    if (!rb || !rb->cap)
        return 0;
    head = atomic_load_explicit(&rb->head, memory_order_acquire);
    tail = atomic_load_explicit(&rb->tail, memory_order_acquire);
    return rb->cap - (head - tail);
}

size_t popopx_ringbuf_size(const popopx_ringbuf *rb)
{
    size_t head, tail;

    if (!rb || !rb->cap)
        return 0;
    head = atomic_load_explicit(&rb->head, memory_order_acquire);
    tail = atomic_load_explicit(&rb->tail, memory_order_acquire);
    return head - tail;
}

size_t popopx_ringbuf_write(popopx_ringbuf *rb, const void *data, size_t len)
{
    size_t head, tail, free, n, first;
    const uint8_t *src = (const uint8_t *)data;

    if (!rb || !rb->cap || !len)
        return 0;
    head = atomic_load_explicit(&rb->head, memory_order_relaxed);
    tail = atomic_load_explicit(&rb->tail, memory_order_acquire);
    free = rb->cap - (head - tail);
    n = len < free ? len : free;
    if (n == 0)
        return 0;
    first = rb->cap - (head & (rb->cap - 1));
    if (first > n)
        first = n;
    memcpy(rb->buf + (head & (rb->cap - 1)), src, first);
    memcpy(rb->buf, src + first, n - first);
    atomic_store_explicit(&rb->head, head + n, memory_order_release);
    return n;
}

size_t popopx_ringbuf_read(popopx_ringbuf *rb, void *out, size_t len)
{
    size_t head, tail, avail, n, first;
    uint8_t *dst = (uint8_t *)out;

    if (!rb || !rb->cap || !len)
        return 0;
    tail = atomic_load_explicit(&rb->tail, memory_order_relaxed);
    head = atomic_load_explicit(&rb->head, memory_order_acquire);
    avail = head - tail;
    n = len < avail ? len : avail;
    if (n == 0)
        return 0;
    first = rb->cap - (tail & (rb->cap - 1));
    if (first > n)
        first = n;
    memcpy(dst, rb->buf + (tail & (rb->cap - 1)), first);
    memcpy(dst + first, rb->buf, n - first);
    atomic_store_explicit(&rb->tail, tail + n, memory_order_release);
    return n;
}

/* ---- Packet ring ------------------------------------------------------- */

void popopx_pktring_init(popopx_pktring *q, uint8_t *buf, size_t cap)
{
    if (!q)
        return;
    q->buf = buf;
    q->cap = is_pow2(cap) ? cap : 0;
    atomic_store_explicit(&q->head, 0, memory_order_relaxed);
    atomic_store_explicit(&q->tail, 0, memory_order_relaxed);
}

static uint8_t pkt_at(const uint8_t *buf, size_t cap, size_t pos)
{
    return buf[pos & (cap - 1)];
}

static void pkt_put(uint8_t *buf, size_t cap, size_t pos, uint8_t v)
{
    buf[pos & (cap - 1)] = v;
}

size_t popopx_pktring_count(const popopx_pktring *q)
{
    size_t head, tail, pos, n = 0;

    if (!q || !q->cap)
        return 0;
    tail = atomic_load_explicit(&q->tail, memory_order_acquire);
    head = atomic_load_explicit(&q->head, memory_order_acquire);
    for (pos = tail; pos + 2 <= head;) {
        size_t plen = (size_t)pkt_at(q->buf, q->cap, pos) |
                      ((size_t)pkt_at(q->buf, q->cap, pos + 1) << 8);
        pos += 2 + plen;
        n++;
    }
    return n;
}

int popopx_pktring_push(popopx_pktring *q, const void *data, size_t len)
{
    size_t head, tail, free, need, i;
    const uint8_t *src = (const uint8_t *)data;

    if (!q || !data)
        return POPOPX_ERR_ARG;
    if (len > 0xFFFFu || len + 2 > q->cap)
        return POPOPX_ERR_BUFFER;
    need = len + 2;
    head = atomic_load_explicit(&q->head, memory_order_relaxed);
    tail = atomic_load_explicit(&q->tail, memory_order_acquire);
    free = q->cap - (head - tail);
    if (free < need)
        return POPOPX_ERR_FULL;
    pkt_put(q->buf, q->cap, head, (uint8_t)(len & 0xff));
    pkt_put(q->buf, q->cap, head + 1, (uint8_t)(len >> 8));
    for (i = 0; i < len; i++)
        pkt_put(q->buf, q->cap, head + 2 + i, src[i]);
    atomic_store_explicit(&q->head, head + need, memory_order_release);
    return POPOPX_OK;
}

int popopx_pktring_pop(popopx_pktring *q, void *out, size_t cap, size_t *len)
{
    size_t head, tail, avail, plen, i;
    uint8_t *dst = (uint8_t *)out;

    if (!q || !out || !len)
        return POPOPX_ERR_ARG;
    tail = atomic_load_explicit(&q->tail, memory_order_relaxed);
    head = atomic_load_explicit(&q->head, memory_order_acquire);
    avail = head - tail;
    if (avail < 2)
        return POPOPX_ERR_EMPTY;
    plen = (size_t)pkt_at(q->buf, q->cap, tail) |
           ((size_t)pkt_at(q->buf, q->cap, tail + 1) << 8);
    if (avail < 2 + plen)
        return POPOPX_ERR_EMPTY;
    if (cap < plen)
        return POPOPX_ERR_BUFFER;
    for (i = 0; i < plen; i++)
        dst[i] = pkt_at(q->buf, q->cap, tail + 2 + i);
    atomic_store_explicit(&q->tail, tail + 2 + plen, memory_order_release);
    *len = plen;
    return POPOPX_OK;
}

int popopx_pktring_drop_oldest(popopx_pktring *q)
{
    size_t head, tail, plen;

    if (!q || !q->cap)
        return 0;
    head = atomic_load_explicit(&q->head, memory_order_relaxed);
    tail = atomic_load_explicit(&q->tail, memory_order_acquire);
    if (head - tail < 2)
        return 0;
    plen = (size_t)pkt_at(q->buf, q->cap, tail) |
           ((size_t)pkt_at(q->buf, q->cap, tail + 1) << 8);
    if (head - tail < 2 + plen)
        return 0;
    atomic_store_explicit(&q->tail, tail + 2 + plen, memory_order_release);
    return 1;
}
