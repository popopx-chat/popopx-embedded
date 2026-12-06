/*
 * PECS v1.0 - cryptographic primitives.
 *
 * Minimal, audited-shape implementations of exactly what the protocol needs:
 * SHA-256, SHA-512, HMAC-SHA256, ChaCha20-Poly1305 (RFC 8439), X25519 and
 * Ed25519 (RFC 8032). No dynamic allocation, no libc dependency beyond
 * memcpy/memset.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_CRYPTO_H
#define POPOPX_PECS_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_SHA256_LEN 32
#define POPOPX_SHA512_LEN 64
#define POPOPX_HMAC256_LEN 32

void popopx_sha256(uint8_t out[32], const void *data, size_t len);
void popopx_sha512(uint8_t out[64], const void *data, size_t len);
void popopx_hmac_sha256(uint8_t out[32], const uint8_t *key, size_t key_len,
                        const void *data, size_t len);

/* Constant-time comparison: returns 1 if equal, 0 otherwise. */
int popopx_ct_compare(const uint8_t *a, const uint8_t *b, size_t len);
/* Constant-time all-zero test: returns 1 if every byte is zero. */
int popopx_ct_is_zero(const uint8_t *a, size_t len);
/* Best-effort secret wipe that the compiler may not elide. */
void popopx_wipe(void *p, size_t len);

/* ChaCha20-Poly1305 AEAD (RFC 8439). ciphertext may alias plaintext. */
int popopx_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *ct, uint8_t tag[16]);
int popopx_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                        const uint8_t *aad, size_t aad_len,
                        const uint8_t *ct, size_t ct_len,
                        const uint8_t tag[16], uint8_t *pt);

/* X25519 scalar multiplication. Returns POPOPX_ERR_CRYPTO if the shared
 * secret is all-zero (low-order point) - callers must treat that as an
 * authentication failure. */
int popopx_x25519(uint8_t out[32], const uint8_t scalar[32],
                  const uint8_t point[32]);

/* Ed25519 (RFC 8032). */
void popopx_ed25519_public_key(uint8_t pk[32], const uint8_t seed[32]);
int popopx_ed25519_sign(uint8_t sig[64], const uint8_t seed[32],
                        const uint8_t *msg, size_t len);
int popopx_ed25519_verify(const uint8_t pk[32], const uint8_t *msg, size_t len,
                          const uint8_t sig[64]);

/* Fill from the installed PAL entropy source. */
int popopx_random(uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_CRYPTO_H */
