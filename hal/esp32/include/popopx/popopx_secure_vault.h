/*
 * popopx_secure_vault: hardware/software encrypted configuration vault.
 *
 * Stores SMP server/queue/receive-key data, XFTP relay configuration and the
 * node X25519 private key in an AEAD-protected record (ChaCha20-Poly1305).
 * Platform backends provide the persistent blob store and a device-bound
 * 32-byte master key (on ESP32: NVS encryption with eFuse HMAC-derived
 * AES-XTS when available, otherwise a software-encrypted NVS partition).
 *
 * The vault never logs its contents. Callers must wipe record copies with
 * popopx_vault_record_wipe() / mbedtls_platform_zeroize() when done.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_SECURE_VAULT_H
#define POPOPX_SECURE_VAULT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_VAULT_MAGIC0 'P'
#define POPOPX_VAULT_MAGIC1 'P'
#define POPOPX_VAULT_MAGIC2 'X'
#define POPOPX_VAULT_MAGIC3 'V'
#define POPOPX_VAULT_VERSION 0x01u
#define POPOPX_VAULT_HEADER_LEN 8u
#define POPOPX_VAULT_NONCE_LEN 12u
#define POPOPX_VAULT_TAG_LEN 16u
#define POPOPX_VAULT_KEY_LEN 32u
#define POPOPX_VAULT_SMP_HOST_MAX 128u
#define POPOPX_VAULT_RELAY_MAX 512u
#define POPOPX_VAULT_QUEUE_MAX 512u
#define POPOPX_VAULT_RECIPIENT_FP_MAX 64u
#define POPOPX_VAULT_PLAIN_MAX 4096u
#define POPOPX_VAULT_BLOB_MAX (POPOPX_VAULT_HEADER_LEN + POPOPX_VAULT_NONCE_LEN + POPOPX_VAULT_PLAIN_MAX + POPOPX_VAULT_TAG_LEN)

#define POPOPX_VAULT_OK 0
#define POPOPX_VAULT_ERR_ARG (-1)
#define POPOPX_VAULT_ERR_NOT_FOUND (-2)
#define POPOPX_VAULT_ERR_FORMAT (-3)
#define POPOPX_VAULT_ERR_AUTH (-4)
#define POPOPX_VAULT_ERR_IO (-5)
#define POPOPX_VAULT_ERR_BUFFER (-6)
#define POPOPX_VAULT_ERR_CRYPTO (-7)
#define POPOPX_VAULT_ERR_UNAVAILABLE (-8)

typedef struct popopx_vault_smp_config {
    uint8_t present;
    char host[POPOPX_VAULT_SMP_HOST_MAX + 1u];
    uint16_t port;
    char relay_address[POPOPX_VAULT_RELAY_MAX + 1u];
    char queue_id[POPOPX_VAULT_QUEUE_MAX + 1u];
    char recipient_fp[POPOPX_VAULT_RECIPIENT_FP_MAX + 1u];
    uint8_t recipient_key[32];
} popopx_vault_smp_config;

typedef struct popopx_vault_xftp_config {
    uint8_t present;
    char relay_address[POPOPX_VAULT_RELAY_MAX + 1u];
    char queue_id[POPOPX_VAULT_QUEUE_MAX + 1u];
    uint8_t recipient_key[32];
} popopx_vault_xftp_config;

typedef struct popopx_vault_record {
    uint8_t has_smp;
    popopx_vault_smp_config smp;
    uint8_t has_xftp;
    popopx_vault_xftp_config xftp;
    uint8_t has_node_key;
    uint8_t node_private_key[32];
} popopx_vault_record;

/* Platform storage/key callbacks. All may be NULL except load/store/key. */
typedef struct popopx_vault_backend {
    void *ctx;
    int (*load)(void *ctx, uint8_t *buf, size_t cap, size_t *out_len);
    int (*store)(void *ctx, const uint8_t *data, size_t len);
    int (*erase)(void *ctx);
    int (*device_key)(void *ctx, uint8_t key[POPOPX_VAULT_KEY_LEN]);
} popopx_vault_backend;

typedef struct popopx_vault {
    popopx_vault_backend backend;
    int has_record;
    popopx_vault_record record;
} popopx_vault;

void popopx_vault_record_init(popopx_vault_record *rec);
void popopx_vault_record_wipe(popopx_vault_record *rec);

/* Validates and copies configuration blocks into a record. */
int popopx_vault_set_smp(popopx_vault_record *rec,
                         const popopx_vault_smp_config *smp);
int popopx_vault_set_xftp(popopx_vault_record *rec,
                          const popopx_vault_xftp_config *xftp);
int popopx_vault_set_node_key(popopx_vault_record *rec,
                              const uint8_t private_key[32]);

/* Serializes/encrypts a record. blob must hold POPOPX_VAULT_BLOB_MAX. */
int popopx_vault_encode_record(const popopx_vault_record *rec,
                               const uint8_t master_key[POPOPX_VAULT_KEY_LEN],
                               uint8_t *blob, size_t cap, size_t *out_len);
/* Decrypts/validates a blob. On any error rec is wiped. */
int popopx_vault_decode_record(const uint8_t master_key[POPOPX_VAULT_KEY_LEN],
                               const uint8_t *blob, size_t len,
                               popopx_vault_record *rec);

int popopx_vault_init(popopx_vault *vault,
                      const popopx_vault_backend *backend);
/* Loads and decrypts the stored record. Missing storage -> NOT_FOUND with an
 * empty in-memory record. Tampering/authentication -> AUTH. */
int popopx_vault_load(popopx_vault *vault);
/* Encrypts and persists the current record. */
int popopx_vault_save(popopx_vault *vault);
int popopx_vault_erase(popopx_vault *vault);
void popopx_vault_deinit(popopx_vault *vault);

/* Convenience atomic update that only persists after a successful encode. */
int popopx_vault_update_smp(popopx_vault *vault,
                            const popopx_vault_smp_config *smp);
int popopx_vault_update_xftp(popopx_vault *vault,
                             const popopx_vault_xftp_config *xftp);
int popopx_vault_update_node_key(popopx_vault *vault,
                                 const uint8_t private_key[32]);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_SECURE_VAULT_H */
