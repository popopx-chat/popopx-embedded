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
    /* Read a value. Returns POPOPX_OK and sets *len; POPOPX_ERR_NOTFOUND
     * when the key does not exist; POPOPX_ERR_BUFFER when cap is too small. */
    int (*read)(void *ctx, const char *key, uint8_t *buf, size_t cap,
                size_t *len);
    /* Write/replace a value. Returns POPOPX_OK on success. */
    int (*write)(void *ctx, const char *key, const uint8_t *buf, size_t len);
    int (*erase)(void *ctx, const char *key);
    void *ctx;
} popopx_storage;

#define PECS_STORE_KEY_CRL "crl"
#define PECS_STORE_KEY_CRL_EPOCH "crl_epoch"
#define PECS_STORE_KEY_PAIR "pair"

/* Reference RAM backend. The slot table lives in the caller-owned
 * popopx_memstore so several independent nodes can exist in one process. */
#define POPOPX_MEMSTORE_SLOTS 4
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
