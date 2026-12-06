/*
 * PECS v1.0 - POSIX PAL (Linux, macOS, BSD).
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#if defined(__linux__)
#define _DEFAULT_SOURCE 1
#endif

#include "popopx/pecs_pal.h"

#include <pthread.h>
#include <stdio.h>
#include <time.h>

#if defined(__APPLE__)
#include <stdlib.h>
#elif defined(__linux__)
#include <sys/random.h>
#else
#include <unistd.h>
#endif

static uint64_t posix_time_ms(void *ctx)
{
    struct timespec ts;

    (void)ctx;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int posix_random(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
#if defined(__APPLE__)
    arc4random_buf(buf, len);
    return 0;
#elif defined(__linux__)
    while (len > 0) {
        size_t chunk = len > 256 ? 256 : len;
        if (getentropy(buf, chunk) != 0)
            return -1;
        buf += chunk;
        len -= chunk;
    }
    return 0;
#else
    return -1;
#endif
}

static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;

static void posix_lock(void *ctx)
{
    (void)ctx;
    pthread_mutex_lock(&g_mutex);
}

static void posix_unlock(void *ctx)
{
    (void)ctx;
    pthread_mutex_unlock(&g_mutex);
}

static void posix_log(void *ctx, int level, const char *msg, size_t len)
{
    static const char *names[] = {"DEBUG", "INFO", "WARN", "ERROR"};

    (void)ctx;
    if (level < 0 || level > 3)
        level = 3;
    fputs("[pecs][", stderr);
    fputs(names[level], stderr);
    fputs("] ", stderr);
    fwrite(msg, 1, len, stderr);
    fputc('\n', stderr);
}

static const popopx_pal g_posix_pal = {
    posix_time_ms,
    posix_random,
    posix_lock,
    posix_unlock,
    posix_log,
    NULL
};

const popopx_pal *popopx_pal_posix(void)
{
    return &g_posix_pal;
}
