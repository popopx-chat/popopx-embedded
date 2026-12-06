/*
 * PECS v1.1 - key/value storage adapter interface.
 *
 * Used for persistent state that must survive reboot: the revocation list,
 * its monotonic epoch, and the pairing credential. A RAM reference backend
 * (popopx_memstore) is provided for tests and for targets without flash.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_STORAGE_H
#define POPOPX_STORAGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct popopx_storage {
    /* Read a value. Returns:
     *   POPOPX_OK            value copied, *len set;
     *   POPOPX_ERR_NOTFOUND  key never written or already erased;
     *   POPOPX_ERR_BUFFER    cap is too small for the stored value;
     *   POPOPX_ERR_IO        backend read failure (bus/flash error).
     * Anything else is a backend bug and is treated as IO by the SDK. */
    int (*read)(void *ctx, const char *key, uint8_t *buf, size_t cap,
                size_t *len);
    /* Write/replace a value. Returns POPOPX_OK only when the new bytes are
     * durable; POPOPX_ERR_FULL when the backend has no room; POPOPX_ERR_IO
     * on a backend failure (the previous value may or may not survive). */
    int (*write)(void *ctx, const char *key, const uint8_t *buf, size_t len);
    /* Erase a key. Returns POPOPX_OK only when the key is now absent,
     * POPOPX_ERR_NOTFOUND when it was already absent (callers treat both as
     * success) and POPOPX_ERR_IO on a backend failure. */
    int (*erase)(void *ctx, const char *key);
    void *ctx;
} popopx_storage;

/* v1.2.1 CRL persistence: two payload slots plus a commit marker that names
 * the active one. The legacy crl/crl_epoch keys are only read for the
 * one-time migration of devices upgrading from v1.1. */
#define PECS_STORE_KEY_CRL "crl"
#define PECS_STORE_KEY_CRL_EPOCH "crl_epoch"
#define PECS_STORE_KEY_CRL_A "crl_a"
#define PECS_STORE_KEY_CRL_B "crl_b"
#define PECS_STORE_KEY_CRL_COMMIT "crl_commit"
#define PECS_STORE_KEY_PAIR "pair"
#define PECS_STORE_KEY_PAIR_USED "pair_used"

/* Reference RAM backend. The slot table lives in the caller-owned
 * popopx_memstore so several independent nodes can exist in one process. */
#define POPOPX_MEMSTORE_SLOTS 8
#define POPOPX_MEMSTORE_VALUE_MAX 1024

typedef struct popopx_memstore {
    struct {
        char key[32];
        uint8_t value[POPOPX_MEMSTORE_VALUE_MAX];
        size_t len;
        uint8_t used;
    } slots[POPOPX_MEMSTORE_SLOTS];
} popopx_memstore;

void popopx_memstore_init(popopx_memstore *store, popopx_storage *storage);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_STORAGE_H */
