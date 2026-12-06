/*
 * PECS v1.0 - Platform Abstraction Layer (PAL) interface.
 *
 * The core is platform-free: time, entropy, locks and logging enter through
 * one popopx_pal vtable installed by the application. PECS ships ready-made
 * PALs for POSIX, FreeRTOS, Zephyr and bare-metal targets (see pal/).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_PAL_H
#define POPOPX_PECS_PAL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct popopx_pal {
    /* Monotonic milliseconds. May be NULL; time-dependent helpers then fail
     * with POPOPX_ERR_TIME. */
    uint64_t (*time_ms)(void *ctx);
    /* Cryptographic entropy. MUST return 0 on success and fill the whole
     * buffer; any other value is treated as severe failure. May be NULL. */
    int (*random)(void *ctx, uint8_t *buf, size_t len);
    /* Optional mutual exclusion for shared sessions. NULL = no-op. */
    void (*lock)(void *ctx);
    void (*unlock)(void *ctx);
    /* Optional log sink; msg is not NUL-terminated. */
    void (*log)(void *ctx, int level, const char *msg, size_t len);
    void *ctx;
} popopx_pal;

/* Install/replace the process-wide PAL. Passing NULL detaches. */
void popopx_pal_set(const popopx_pal *pal);
/* Current PAL or NULL. */
const popopx_pal *popopx_pal_get(void);

/* Built-in PALs. Availability depends on which pal/ source is linked. */
const popopx_pal *popopx_pal_posix(void);      /* pal/posix      */
const popopx_pal *popopx_pal_baremetal(void);  /* pal/baremetal  */
const popopx_pal *popopx_pal_freertos(void);   /* pal/freertos   */
const popopx_pal *popopx_pal_zephyr(void);     /* pal/zephyr     */

/* Bare-metal PAL configuration: hook a hardware RNG and the tick source.
 * Both are required for crypto and time-dependent calls respectively. */
void popopx_pal_baremetal_set_entropy(int (*fn)(void *ctx, uint8_t *buf, size_t len),
                                      void *ctx);
void popopx_pal_baremetal_set_time(uint64_t (*fn)(void *ctx), void *ctx);

/* Log levels for the log hook. */
#define POPOPX_LOG_DEBUG 0
#define POPOPX_LOG_INFO 1
#define POPOPX_LOG_WARN 2
#define POPOPX_LOG_ERROR 3

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_PAL_H */
