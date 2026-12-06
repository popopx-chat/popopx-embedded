/*
 * PECS v1.1 - authorization credentials.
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
 * v1.1 trust model: verification is anchored. The pinned anchor key must
 * equal the credential issuer; a SELF_ISSUED credential is accepted only
 * when issuer == subject == anchor (first-boot bootstrap). Authorization is
 * a second layer: effective capabilities are the credential bits filtered
 * through the local policy mask, and callers test requirements against the
 * effective set with popopx_credential_permits().
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_CREDENTIAL_H
#define POPOPX_PECS_CREDENTIAL_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/pecs.h"
#include "popopx/pecs_config.h"
#include "popopx/pecs_identity.h"
#include "popopx/secure_storage.h"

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

/* As above, but the private key stays behind a signer (secure element). */
int popopx_credential_issue_signed(const popopx_signer *signer,
                                   popopx_credential *cred, uint8_t *out,
                                   size_t cap, size_t *out_len);

/* Issue a child credential with enforced attenuation: the signer must be
 * the parent subject, the child capabilities must be a subset of the
 * parent's, and the child validity window must lie inside the parent's. */
int popopx_credential_issue_delegated(const popopx_signer *signer,
                                      const popopx_credential *parent,
                                      popopx_credential *child, uint8_t *out,
                                      size_t cap, size_t *out_len);

/* Decode + anchor check + Ed25519 verify + validity window check.
 * trust_anchor MUST be non-NULL; NULL is rejected (enforcement is not
 * optional in v1.1). Self-issued credentials are accepted only when the
 * issuer, subject and anchor are all the same key. */
int popopx_credential_verify(popopx_credential *cred, const uint8_t *buf,
                             size_t len, const uint8_t trust_anchor[32],
                             int64_t now_s);

/* Maximum delegation depth accepted by popopx_credential_verify_chain(). */
#define PECS_CRED_MAX_CHAIN 4

/* Verify a full delegation chain, root-first: chain[0] is signed by the
 * pinned trust anchor, chain[i] by chain[i-1].subject. Every link must
 * attenuate exactly as popopx_credential_issue_delegated() enforces at
 * issuance: capabilities are a subset of the parent's and the validity
 * window lies inside the parent's. Self-issued credentials are accepted
 * only at the root. time_info distinguishes wall-clock targets from no-RTC
 * targets: with UNTRUSTED time a credential that carries a validity window
 * is rejected (POPOPX_ERR_TIME) instead of being silently accepted.
 * `leaf` (optional, may be NULL) receives the final credential.
 * Returns POPOPX_ERR_ARG when depth is outside [1, PECS_CRED_MAX_CHAIN]
 * or the pointer arrays are NULL. */
int popopx_credential_verify_chain(popopx_credential *leaf,
                                   const uint8_t *const *chain,
                                   const size_t *chain_lens, size_t depth,
                                   const uint8_t trust_anchor[32],
                                   const popopx_time_info *time_info);

/* Capability test at the credential layer: returns 1 if all bits in cap are
 * granted. */
int popopx_credential_has_cap(const popopx_credential *cred, uint16_t cap);

/* Layer 2 of the permission model: credential capabilities filtered through
 * the local policy mask. */
uint16_t popopx_credential_effective_caps(const popopx_credential *cred,
                                          uint16_t local_policy);

/* Returns 1 iff every required bit survives the local policy mask. */
int popopx_credential_permits(const popopx_credential *cred,
                              uint16_t required, uint16_t local_policy);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_CREDENTIAL_H */
