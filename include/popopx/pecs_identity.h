/*
 * PECS v1.0 - self-sovereign Ed25519 device identity.
 *
 * An identity is a 32-byte seed plus its derived public key. No registration,
 * CA or cloud account is involved: possession of the seed IS the identity.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_IDENTITY_H
#define POPOPX_PECS_IDENTITY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct popopx_identity {
    uint8_t seed[32]; /* private Ed25519 seed */
    uint8_t pub[32];  /* cached Ed25519 public key */
} popopx_identity;

/* Generate a fresh identity from PAL entropy. */
int popopx_identity_generate(popopx_identity *id);
/* Derive an identity deterministically from a seed. */
int popopx_identity_from_seed(popopx_identity *id, const uint8_t seed[32]);
int popopx_identity_public(const popopx_identity *id, uint8_t pk[32]);
int popopx_identity_sign(const popopx_identity *id, const void *msg, size_t len,
                         uint8_t sig[64]);
/* Stateless verification against a raw public key. */
int popopx_identity_verify(const uint8_t pk[32], const void *msg, size_t len,
                           const uint8_t sig[64]);

/* Ed25519 -> X25519 birational map of the public key (y-coordinate). */
int popopx_ed25519_to_x25519_pub(const uint8_t ed_pk[32], uint8_t x_pk[32]);
/* Derive the X25519 static keypair used by Noise from the identity seed.
 * x_sk is the clamped Ed25519 signing scalar (SHA-512(seed)[0..31]). */
int popopx_identity_to_x25519(const popopx_identity *id,
                              uint8_t x_sk[32], uint8_t x_pk[32]);

/* PECS node id: first 8 bytes of SHA-256(pubkey), little-endian u64. */
uint64_t popopx_node_id(const uint8_t ed_pk[32]);

void popopx_identity_wipe(popopx_identity *id);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_IDENTITY_H */
