/*
 * PECS v1.2 - unified C API for the Popopx Embedded Communication Standard.
 *
 * A dependency-free (no libc beyond freestanding basics, no heap, no OS)
 * implementation of self-sovereign device identity, authorization
 * credentials, Noise XX encrypted sessions and D2D frame routing.
 * No central cloud service is required or contacted by this library.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_H
#define POPOPX_PECS_H

#include <stdint.h>

#include "popopx/pecs_config.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Status codes. All functions returning int use these. -------------- */
enum {
    POPOPX_OK = 0,
    POPOPX_ERR_ARG = -1,        /* NULL pointer / malformed argument       */
    POPOPX_ERR_STATE = -2,      /* call not valid in current state         */
    POPOPX_ERR_AUTH = -3,       /* AEAD tag / signature verification failed*/
    POPOPX_ERR_REPLAY = -4,     /* anti-replay window rejected the frame   */
    POPOPX_ERR_BUFFER = -5,     /* output buffer too small                 */
    POPOPX_ERR_CRYPTO = -6,     /* entropy missing or DH yielded zero      */
    POPOPX_ERR_TIME = -7,       /* credential outside validity window      */
    POPOPX_ERR_NOTFOUND = -8,   /* route / entry missing                   */
    POPOPX_ERR_TTL = -9,        /* frame TTL exhausted                     */
    POPOPX_ERR_FULL = -10,      /* ring/table capacity exhausted           */
    POPOPX_ERR_EMPTY = -11,     /* queue empty                             */
    POPOPX_ERR_CREDENTIAL = -12,/* credential malformed or untrusted       */
    POPOPX_ERR_BINDING = -13,   /* identity proof does not match session   */
    POPOPX_ERR_WAIT = -14,      /* peer input needed before next step      */
    POPOPX_ERR_VERSION = -15,   /* image/version policy rejected the input */
    POPOPX_ERR_ERASED = -16,    /* context destroyed after integrity failure*/
    POPOPX_ERR_TIMEOUT = -17,   /* handshake/bind deadline expired          */
    POPOPX_ERR_CORRUPT = -18,   /* persisted data failed integrity checks  */
    POPOPX_ERR_IO = -19         /* storage backend I/O failure             */
};

/* ---- Time trust. ------------------------------------------------
 * Devices without an RTC can only prove monotonic uptime. Time-windowed
 * credentials and CRL freshness checks need a wall clock, so callers state
 * the trust level explicitly instead of letting now_s == 0 silently mean
 * "no time policy". UNTRUSTED with a time-windowed credential is a denial
 * (POPOPX_ERR_TIME), never a bypass. */
typedef enum popopx_time_trust {
    POPOPX_TIME_UNTRUSTED = 0,  /* no wall clock; uptime only               */
    POPOPX_TIME_WALL = 1        /* RTC / network-anchored wall clock        */
} popopx_time_trust;

typedef struct popopx_time_info {
    int64_t now_s;              /* valid only when trust == WALL            */
    uint8_t trust;              /* popopx_time_trust                        */
} popopx_time_info;

#ifdef __cplusplus
}
#endif

#include "popopx/pecs_pal.h"
#include "popopx/pecs_crypto.h"
#include "popopx/pecs_identity.h"
#include "popopx/pecs_credential.h"
#include "popopx/pecs_replay.h"
#include "popopx/pecs_session.h"
#include "popopx/pecs_ringbuf.h"
#include "popopx/pecs_d2d.h"
#include "popopx/pecs_ota.h"

#endif /* POPOPX_PECS_H */
