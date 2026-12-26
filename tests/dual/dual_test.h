/*
 * Minimal assertion and hex helpers shared by host dual-mode tests.
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef DUAL_TEST_H
#define DUAL_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_dual_failures = 0;
static int g_dual_checks = 0;

#define CHECK_EQ_INT(actual, expected)                                       \
    do {                                                                     \
        long long _a = (long long)(actual);                                  \
        long long _e = (long long)(expected);                                \
        g_dual_checks++;                                                     \
        if (_a != _e) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s=%lld expected %lld\n", __FILE__, \
                    __LINE__, #actual, _a, _e);                              \
            g_dual_failures++;                                               \
        }                                                                    \
    } while (0)

#define CHECK_EQ_U64(actual, expected)                                       \
    do {                                                                     \
        unsigned long long _a = (unsigned long long)(actual);                \
        unsigned long long _e = (unsigned long long)(expected);              \
        g_dual_checks++;                                                     \
        if (_a != _e) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s=%llu expected %llu\n", __FILE__, \
                    __LINE__, #actual, _a, _e);                              \
            g_dual_failures++;                                               \
        }                                                                    \
    } while (0)

#define CHECK_TRUE(cond)                                                     \
    do {                                                                     \
        g_dual_checks++;                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            g_dual_failures++;                                               \
        }                                                                    \
    } while (0)

#define CHECK_BYTES(actual, expected, len)                                   \
    do {                                                                     \
        g_dual_checks++;                                                     \
        if (memcmp((actual), (expected), (len)) != 0) {                      \
            fprintf(stderr, "FAIL %s:%d: bytes differ: %s\n", __FILE__,      \
                    __LINE__, #actual);                                      \
            g_dual_failures++;                                               \
        }                                                                    \
    } while (0)

static inline int dual_hex_nibble(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Decodes hex into out; returns byte count, or (size_t)-1 on bad input. */
static inline size_t dual_unhex(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = strlen(hex);
    size_t i;
    if (n % 2u != 0 || n / 2u > cap)
        return (size_t)-1;
    for (i = 0; i < n / 2u; i++) {
        int hi = dual_hex_nibble((unsigned char)hex[2u * i]);
        int lo = dual_hex_nibble((unsigned char)hex[2u * i + 1u]);
        if (hi < 0 || lo < 0)
            return (size_t)-1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n / 2u;
}

static inline void dual_tohex(const uint8_t *data, size_t len, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        out[2u * i] = digits[data[i] >> 4];
        out[2u * i + 1u] = digits[data[i] & 0x0Fu];
    }
    out[2u * len] = '\0';
}

static inline int dual_hex_case_equal(const char *a, const char *b)
{
    size_t n = strlen(a);
    size_t i;
    if (n != strlen(b))
        return 0;
    for (i = 0; i < n; i++) {
        int ca = (unsigned char)a[i];
        int cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'F')
            ca = ca - 'A' + 'a';
        if (cb >= 'A' && cb <= 'F')
            cb = cb - 'A' + 'a';
        if (ca != cb)
            return 0;
    }
    return 1;
}

#define DUAL_TEST_SUMMARY()                                                  \
    do {                                                                     \
        if (g_dual_failures) {                                               \
            fprintf(stderr, "%s: %d/%d checks FAILED\n", __FILE__,          \
                    g_dual_failures, g_dual_checks);                         \
            return 1;                                                        \
        }                                                                    \
        printf("%s: %d checks passed\n", __FILE__, g_dual_checks);          \
        return 0;                                                            \
    } while (0)

#endif /* DUAL_TEST_H */
