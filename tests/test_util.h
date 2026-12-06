/*
 * PECS v1.0 - tiny test harness (no external framework).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef PECS_TEST_UTIL_H
#define PECS_TEST_UTIL_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "popopx/pecs_pal.h"

/* Deterministic PAL from test_pal.c. */
const popopx_pal *test_pal(void);
void test_pal_install(void);
/* Move the deterministic clock (milliseconds). */
void test_pal_set_time_ms(uint64_t ms);

static int g_checks;
static int g_failures;

#define CHECK(cond)                                                          \
    do {                                                                     \
        g_checks++;                                                          \
        if (!(cond)) {                                                       \
            g_failures++;                                                    \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
        }                                                                    \
    } while (0)

#define CHECK_INT(got, want)                                                 \
    do {                                                                     \
        long long g_ = (long long)(got), w_ = (long long)(want);             \
        g_checks++;                                                          \
        if (g_ != w_) {                                                      \
            g_failures++;                                                    \
            fprintf(stderr, "FAIL %s:%d: got %lld want %lld\n", __FILE__,    \
                    __LINE__, g_, w_);                                       \
        }                                                                    \
    } while (0)

static inline int hex2bin(uint8_t *out, size_t cap, const char *hex)
{
    size_t n = strlen(hex);
    size_t i;

    if (n % 2 || n / 2 > cap)
        return -1;
    for (i = 0; i < n / 2; i++) {
        int hi, lo;
        char a = hex[2 * i], b = hex[2 * i + 1];

        if (a >= '0' && a <= '9') hi = a - '0';
        else if (a >= 'a' && a <= 'f') hi = a - 'a' + 10;
        else if (a >= 'A' && a <= 'F') hi = a - 'A' + 10;
        else return -1;
        if (b >= '0' && b <= '9') lo = b - '0';
        else if (b >= 'a' && b <= 'f') lo = b - 'a' + 10;
        else if (b >= 'A' && b <= 'F') lo = b - 'A' + 10;
        else return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(n / 2);
}

static inline void hexstr(char *dst, size_t cap, const uint8_t *src,
                          size_t len)
{
    size_t i;

    if (cap < 2 * len + 1) {
        if (cap)
            dst[0] = '\0';
        return;
    }
    for (i = 0; i < len; i++)
        snprintf(dst + 2 * i, 3, "%02x", src[i]);
    dst[2 * len] = '\0';
}

/* Compare a byte buffer against an expected lowercase hex string. */
static inline void check_bytes(const char *what, const uint8_t *got,
                               size_t got_len, const char *want_hex,
                               const char *file, int line)
{
    uint8_t want[256];
    char got_hex[513];

    g_checks++;
    if (hex2bin(want, sizeof(want), want_hex) != (int)got_len ||
        memcmp(got, want, got_len) != 0) {
        g_failures++;
        hexstr(got_hex, sizeof(got_hex), got, got_len);
        fprintf(stderr, "FAIL %s:%d: %s\n  got  %s\n  want %s\n", file, line,
                what, got_hex, want_hex);
    }
}

#define CHECK_HEX(what, got, got_len, want_hex) \
    check_bytes(what, got, got_len, want_hex, __FILE__, __LINE__)

static int test_report(const char *suite)
{
    fprintf(stderr, "%s: %d checks, %d failures\n", suite, g_checks,
            g_failures);
    return g_failures ? 1 : 0;
}

#endif /* PECS_TEST_UTIL_H */
