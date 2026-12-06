/*
 * PECS v1.0 - authorization credentials.
 *
 * A compact fixed-layout, issuer-signed grant:
 *
 *   off  size  field
 *   0    2     magic "PC"
 *   2    1     version (1)
 *   3    1     flags (bit0 SELF_ISSUED)
 *   4    2     capabilities (u16 LE)
 *   6    2     reserved (0)
 *   8    8     serial (u64 LE)
 *   16   8     not_before (i64 LE, unix seconds)
 *   24   8     not_after  (i64 LE, unix seconds, 0 = never)
 *   32   32    issuer Ed25519 public key
 *   64   32    subject Ed25519 public key
 *   96   1     label_len
 *   97   N     label (0..32 bytes, UTF-8)
 *   97+N 64    Ed25519 signature by issuer over bytes [0, 97+N)
 *
 * Self-issued credentials (issuer == subject) bootstrap a device with no
 * authority at all; pairing exchanges credentials out of band.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_CREDENTIAL_H
#define POPOPX_PECS_CREDENTIAL_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/pecs_config.h"
#include "popopx/pecs_identity.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PECS_CRED_FLAG_SELF_ISSUED 0x01u

typedef struct popopx_credential {
    uint8_t version;
    uint8_t flags;
    uint16_t capabilities;
    uint64_t serial;
    int64_t not_before;
    int64_t not_after; /* 0 = no expiry */
    uint8_t issuer[32];
    uint8_t subject[32];
    uint8_t label_len;
    uint8_t label[PECS_CRED_MAX_LABEL];
    uint8_t signature[64];
} popopx_credential;

/* Serialize the credential (recomputing nothing). */
int popopx_credential_encode(const popopx_credential *cred, uint8_t *out,
                             size_t cap, size_t *out_len);

/* Structural parse only - does NOT verify the signature. */
int popopx_credential_decode(popopx_credential *cred, const uint8_t *buf,
                             size_t len);

/* Fill issuer from the signing identity and sign the encoded prefix.
 * subject/times/caps/label/serial must be set by the caller first. */
int popopx_credential_issue(const popopx_identity *issuer,
                            popopx_credential *cred, uint8_t *out, size_t cap,
                            size_t *out_len);

/* Decode + Ed25519 verify + validity window check (now_s, unix seconds). */
int popopx_credential_verify(popopx_credential *cred, const uint8_t *buf,
                             size_t len, int64_t now_s);

/* Capability test: returns 1 if all bits in cap are granted. */
int popopx_credential_has_cap(const popopx_credential *cred, uint16_t cap);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_CREDENTIAL_H */
