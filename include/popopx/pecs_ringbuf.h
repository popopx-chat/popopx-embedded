/*
 * PECS v1.0 - lock-free SPSC ring buffers.
 *
 * popopx_ringbuf is a byte stream; popopx_pktring frames whole packets with a
 * u16 length prefix and publishes them atomically to the consumer. Both are
 * single-producer / single-consumer lock-free; capacity must be a power of
 * two. No dynamic allocation.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_RINGBUF_H
#define POPOPX_PECS_RINGBUF_H

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct popopx_ringbuf {
    uint8_t *buf;
    size_t cap; /* power of two, or 0 when uninitialized */
    _Atomic size_t head;
    _Atomic size_t tail;
} popopx_ringbuf;

void popopx_ringbuf_init(popopx_ringbuf *rb, uint8_t *buf, size_t cap);
size_t popopx_ringbuf_space(const popopx_ringbuf *rb);
size_t popopx_ringbuf_size(const popopx_ringbuf *rb);
/* Copies as much as fits; returns the number of bytes written. */
size_t popopx_ringbuf_write(popopx_ringbuf *rb, const void *data, size_t len);
/* Copies at most len bytes; returns the number of bytes read. */
size_t popopx_ringbuf_read(popopx_ringbuf *rb, void *out, size_t len);

typedef struct popopx_pktring {
    uint8_t *buf;
    size_t cap; /* power of two */
    _Atomic size_t head;
    _Atomic size_t tail;
} popopx_pktring;

void popopx_pktring_init(popopx_pktring *q, uint8_t *buf, size_t cap);
size_t popopx_pktring_count(const popopx_pktring *q);
/* POPOPX_OK or POPOPX_ERR_FULL (packet larger than capacity reports
 * POPOPX_ERR_BUFFER). len must be <= 0xFFFF. */
int popopx_pktring_push(popopx_pktring *q, const void *data, size_t len);
/* POPOPX_OK, POPOPX_ERR_EMPTY, or POPOPX_ERR_BUFFER (caller buffer small). */
int popopx_pktring_pop(popopx_pktring *q, void *out, size_t cap, size_t *len);
/* Discard the oldest packet. Producer-side helper: only valid while producer
 * and consumer are the same context (single-threaded contract); violates
 * SPSC when used concurrently. Returns 1 when a packet was dropped. */
int popopx_pktring_drop_oldest(popopx_pktring *q);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_RINGBUF_H */
