/*
 * Fixed 256-entry shared_msg_id ring deduplicator (zero dynamic memory).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_DEDUPLICATOR_H
#define POPOPX_DEDUPLICATOR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_DEDUP_CAPACITY 256u
#define POPOPX_DEDUP_MAX_ID_BYTES 128u
#define POPOPX_DEDUP_DEFAULT_MAX_AGE_MS (7u * 24u * 3600u * 1000u)

typedef struct popopx_dedup_entry {
    uint8_t used;
    uint32_t seq;
    uint64_t seen_at_ms;
    char id[POPOPX_DEDUP_MAX_ID_BYTES + 1];
} popopx_dedup_entry;

typedef struct popopx_dedup {
    popopx_dedup_entry entries[POPOPX_DEDUP_CAPACITY];
    uint32_t next_seq;
    uint16_t count;
    uint64_t max_age_ms;
    uint64_t hits;
} popopx_dedup;

/* max_age_ms == 0 selects the 7-day default. */
void popopx_dedup_init(popopx_dedup *d, uint64_t max_age_ms);
void popopx_dedup_reset(popopx_dedup *d);

/*
 * Trim ASCII whitespace, reject empty or >128-byte ids, and lowercase.
 * Returns 1 and writes a NUL-terminated string into out (cap >= 129) when
 * valid; returns 0 otherwise.
 */
int popopx_dedup_normalize(const char *id, char *out, size_t out_cap);

/* Returns 1 when the id is valid and not silently suppressed; 0 when it is a
 * duplicate. Invalid ids return 1 without being recorded (claimable/fail-open
 * semantics matching PopopxSharedMessageDeduplicator). */
int popopx_dedup_claim(popopx_dedup *d, const char *id, uint64_t now_ms);

/* Returns 1 when id is currently recorded; does not insert or bump hits. */
int popopx_dedup_contains(popopx_dedup *d, const char *id, uint64_t now_ms);

/* Removes id if present; returns 1 when removed. */
int popopx_dedup_release(popopx_dedup *d, const char *id);

/* Drops entries older than max_age_ms; returns how many were removed. */
size_t popopx_dedup_prune(popopx_dedup *d, uint64_t now_ms);

/* Prunes expired entries and returns the number still live. */
size_t popopx_dedup_count(popopx_dedup *d, uint64_t now_ms);

/* Current live slots without pruning. */
size_t popopx_dedup_size(const popopx_dedup *d);
uint64_t popopx_dedup_hits(const popopx_dedup *d);
uint64_t popopx_dedup_max_age_ms(const popopx_dedup *d);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_DEDUPLICATOR_H */
