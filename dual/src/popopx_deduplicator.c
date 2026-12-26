/*
 * Fixed 256-entry shared_msg_id ring deduplicator.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#include "popopx/popopx_deduplicator.h"

#include <string.h>

static int is_ascii_space(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' ||
           c == '\f';
}

static int is_ascii_upper(unsigned char c)
{
    return c >= 'A' && c <= 'Z';
}

static unsigned char ascii_lower(unsigned char c)
{
    if (is_ascii_upper(c))
        return (unsigned char)(c - 'A' + 'a');
    return c;
}

int popopx_dedup_normalize(const char *id, char *out, size_t out_cap)
{
    size_t len;
    size_t start = 0;
    size_t end;
    size_t i;

    if (!id || !out || out_cap == 0)
        return 0;
    len = strlen(id);
    while (start < len && is_ascii_space((unsigned char)id[start]))
        start++;
    end = len;
    while (end > start && is_ascii_space((unsigned char)id[end - 1]))
        end--;
    if (end == start)
        return 0;
    if (end - start > POPOPX_DEDUP_MAX_ID_BYTES)
        return 0;
    if (end - start + 1 > out_cap)
        return 0;
    for (i = start; i < end; i++)
        out[i - start] = (char)ascii_lower((unsigned char)id[i]);
    out[end - start] = '\0';
    return 1;
}

void popopx_dedup_reset(popopx_dedup *d)
{
    uint64_t max_age;

    if (!d)
        return;
    max_age = d->max_age_ms;
    if (max_age == 0)
        max_age = POPOPX_DEDUP_DEFAULT_MAX_AGE_MS;
    memset(d, 0, sizeof(*d));
    d->max_age_ms = max_age;
}

void popopx_dedup_init(popopx_dedup *d, uint64_t max_age_ms)
{
    if (!d)
        return;
    memset(d, 0, sizeof(*d));
    d->max_age_ms = max_age_ms ? max_age_ms : POPOPX_DEDUP_DEFAULT_MAX_AGE_MS;
}

static uint64_t cutoff_for(const popopx_dedup *d, uint64_t now_ms)
{
    if (now_ms >= d->max_age_ms)
        return now_ms - d->max_age_ms;
    return 0;
}

size_t popopx_dedup_prune(popopx_dedup *d, uint64_t now_ms)
{
    uint64_t cutoff;
    size_t removed = 0;
    size_t i;

    if (!d)
        return 0;
    cutoff = cutoff_for(d, now_ms);
    for (i = 0; i < POPOPX_DEDUP_CAPACITY; i++) {
        if (d->entries[i].used && d->entries[i].seen_at_ms < cutoff) {
            d->entries[i].used = 0;
            d->entries[i].id[0] = '\0';
            d->count--;
            removed++;
        }
    }
    return removed;
}

static int find_entry(const popopx_dedup *d, const char *normalized)
{
    size_t i;

    for (i = 0; i < POPOPX_DEDUP_CAPACITY; i++) {
        if (d->entries[i].used &&
            strcmp(d->entries[i].id, normalized) == 0)
            return (int)i;
    }
    return -1;
}

int popopx_dedup_contains(popopx_dedup *d, const char *id, uint64_t now_ms)
{
    char norm[POPOPX_DEDUP_MAX_ID_BYTES + 1];

    if (!d)
        return 0;
    (void)popopx_dedup_prune(d, now_ms);
    if (!popopx_dedup_normalize(id, norm, sizeof(norm)))
        return 0;
    return find_entry(d, norm) >= 0;
}

static int evict_oldest(popopx_dedup *d)
{
    size_t i;
    int oldest = -1;
    uint32_t oldest_seq = 0;

    for (i = 0; i < POPOPX_DEDUP_CAPACITY; i++) {
        if (!d->entries[i].used)
            continue;
        if (oldest < 0 || d->entries[i].seq < oldest_seq) {
            oldest = (int)i;
            oldest_seq = d->entries[i].seq;
        }
    }
    if (oldest < 0)
        return 0;
    d->entries[oldest].used = 0;
    d->entries[oldest].id[0] = '\0';
    d->count--;
    return 1;
}

int popopx_dedup_claim(popopx_dedup *d, const char *id, uint64_t now_ms)
{
    char norm[POPOPX_DEDUP_MAX_ID_BYTES + 1];
    int idx;
    size_t i;

    if (!d)
        return 1;
    if (!popopx_dedup_normalize(id, norm, sizeof(norm)))
        return 1;
    (void)popopx_dedup_prune(d, now_ms);
    idx = find_entry(d, norm);
    if (idx >= 0) {
        d->hits++;
        return 0;
    }
    if (d->count >= POPOPX_DEDUP_CAPACITY) {
        if (!evict_oldest(d))
            return 1;
    }
    for (i = 0; i < POPOPX_DEDUP_CAPACITY; i++) {
        if (!d->entries[i].used) {
            d->entries[i].used = 1;
            d->entries[i].seq = ++d->next_seq;
            d->entries[i].seen_at_ms = now_ms;
            memcpy(d->entries[i].id, norm, strlen(norm) + 1);
            d->count++;
            return 1;
        }
    }
    return 1;
}

int popopx_dedup_release(popopx_dedup *d, const char *id)
{
    char norm[POPOPX_DEDUP_MAX_ID_BYTES + 1];
    int idx;

    if (!d || !popopx_dedup_normalize(id, norm, sizeof(norm)))
        return 0;
    idx = find_entry(d, norm);
    if (idx < 0)
        return 0;
    d->entries[idx].used = 0;
    d->entries[idx].id[0] = '\0';
    d->count--;
    return 1;
}

size_t popopx_dedup_count(popopx_dedup *d, uint64_t now_ms)
{
    if (!d)
        return 0;
    (void)popopx_dedup_prune(d, now_ms);
    return d->count;
}

size_t popopx_dedup_size(const popopx_dedup *d)
{
    return d ? d->count : 0;
}

uint64_t popopx_dedup_hits(const popopx_dedup *d)
{
    return d ? d->hits : 0;
}

uint64_t popopx_dedup_max_age_ms(const popopx_dedup *d)
{
    return d ? d->max_age_ms : 0;
}
