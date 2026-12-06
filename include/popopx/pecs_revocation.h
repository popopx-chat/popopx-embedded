/*
 * PECS v1.1 - signed certificate revocation lists.
 *
 * A CRL is a compact issuer-signed list of revoked (subject, serial) pairs
 * with a strictly monotonic epoch. Devices persist the newest verified list
 * and reject any update with an epoch that did not increase, which keeps a
 * replayed old CRL from resurrecting a revoked credential.
 *
 * Wire layout (little-endian):
 *
 *   off  size  field
 *   0    2     magic "PR"
 *   2    1     version (1)
 *   3    1     flags (0)
 *   4    4     epoch (u32, strictly monotonic)
 *   8    8     issued_at (i64 LE, unix seconds)
 *   16   4     ttl_s (u32, 0 = no issuer expiry)
 *   20   4     count (u32, <= PECS_CRL_MAX_ENTRIES)
 *   24   32    issuer Ed25519 public key
 *   56   40n   entries: subject(32) || serial(u64 LE)
 *   56+40n 64  Ed25519 signature over bytes [0, 56+40n)
 *
 * An entry with serial 0 revokes every serial of that subject.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_REVOCATION_H
#define POPOPX_PECS_REVOCATION_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/pecs_config.h"
#include "popopx/pecs_credential.h"
#include "popopx/secure_storage.h"
#include "popopx/storage.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PECS_CRL_MAGIC0 'P'
#define PECS_CRL_MAGIC1 'R'
#define PECS_CRL_VERSION 1
#define PECS_CRL_HEADER_SIZE 56
#define PECS_CRL_ENTRY_SIZE 40
#define PECS_CRL_MAX_SIZE \
    (PECS_CRL_HEADER_SIZE + PECS_CRL_MAX_ENTRIES * PECS_CRL_ENTRY_SIZE + \
     PECS_ED25519_SIG_LEN)

typedef struct popopx_crl_entry {
    uint8_t subject[PECS_ED25519_PUB_LEN];
    uint64_t serial;
} popopx_crl_entry;

typedef struct popopx_crl {
    uint8_t version;
    uint8_t flags;
    uint32_t epoch;
    int64_t issued_at;
    uint32_t ttl_s;
    uint32_t count;
    uint8_t issuer[PECS_ED25519_PUB_LEN];
    popopx_crl_entry entries[PECS_CRL_MAX_ENTRIES];
    uint8_t signature[PECS_ED25519_SIG_LEN];
} popopx_crl;

/* Structural parse only; does not verify the signature. */
int popopx_crl_decode(popopx_crl *crl, const uint8_t *buf, size_t len);

/* Serialize including the signature field. */
int popopx_crl_encode(const popopx_crl *crl, uint8_t *out, size_t cap,
                      size_t *out_len);

/* Fill issuer from the signer, sign the encoded prefix and emit the list. */
int popopx_crl_sign(popopx_crl *crl, const popopx_signer *issuer, uint8_t *out,
                    size_t cap, size_t *out_len);

/* Decode + anchor check + signature + freshness policy.
 * now_s == 0 disables the time policy (targets without an RTC); the
 * signature and anchor are still enforced. max_age_s == 0 disables the
 * local staleness gate. */
int popopx_crl_verify(popopx_crl *crl, const uint8_t *buf, size_t len,
                      const uint8_t trust_anchor[32], int64_t now_s,
                      uint32_t max_age_s);

/* 1 when the credential's subject/serial is revoked by this list. */
int popopx_crl_contains(const popopx_crl *crl,
                        const popopx_credential *cred);

/* Verify and persist a CRL. The stored epoch is read first and the update is
 * rejected unless the new epoch is strictly greater. */
int popopx_crl_store(const popopx_storage *storage,
                     const uint8_t trust_anchor[32], const uint8_t *buf,
                     size_t len, int64_t now_s);

/* Load and verify the stored CRL. *valid is set to 1 only when a verified
 * list was returned. Missing or stale lists return POPOPX_ERR_NOTFOUND /
 * POPOPX_ERR_TIME when fail_closed is non-zero, otherwise POPOPX_OK with
 * *valid = 0 (fail-open). */
int popopx_crl_load(const popopx_storage *storage,
                    const uint8_t trust_anchor[32], uint32_t max_age_s,
                    int64_t now_s, int fail_closed, popopx_crl *crl,
                    int *valid);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_REVOCATION_H */
