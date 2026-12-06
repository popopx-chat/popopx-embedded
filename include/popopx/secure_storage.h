/*
 * PECS v1.1 - secure key storage and hardware-boundary signing.
 *
 * A popopx_signer is the only way the SDK touches a private key for
 * credential issuance. Hardware implementations (secure element, TPM,
 * MPU-isolated flash) expose just pubkey() and sign(); the seed never
 * enters the host address space. popopx_signer_software() is the reference
 * backend used by tests and host tools.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_SECURE_STORAGE_H
#define POPOPX_SECURE_STORAGE_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/pecs_config.h"
#include "popopx/pecs_identity.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct popopx_signer {
    /* Ed25519 public key handled by this signer (never secret). */
    int (*pubkey)(void *ctx, uint8_t ed_pub[PECS_ED25519_PUB_LEN]);
    /* Ed25519 signature over msg. Must return POPOPX_OK on success. */
    int (*sign)(void *ctx, const void *msg, size_t len,
                uint8_t sig[PECS_ED25519_SIG_LEN]);
    void *ctx;
} popopx_signer;

/* Fill `signer` with the software reference backend for `identity`.
 * The identity storage must outlive the signer. */
void popopx_signer_software(popopx_signer *signer,
                            const popopx_identity *identity);

/* Sign and immediately verify against the signer's own public key.
 * Rejects broken HSM adapters before a malformed credential is emitted. */
int popopx_signer_sign_checked(const popopx_signer *signer, const void *msg,
                               size_t len, uint8_t sig[PECS_ED25519_SIG_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_SECURE_STORAGE_H */
