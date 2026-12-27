/*
 * Pure C X25519 + HKDF-SHA256 + ChaCha20-Poly1305 sealing for public SMP
 * bridge frames (MsgType 0x02).
 *
 * Wire carrier layout (all fields concatenated, no padding):
 *   ephemeral_pk[32] || nonce[12] || ciphertext[N] || tag[16]
 *
 * Key derivation matches the mobile bridge domain string
 * "popopx.mesh.bridge.v1": HKDF-SHA256 with an all-zero salt, the X25519
 * shared secret as IKM, the domain string as info, and ChaCha20-Poly1305 AAD
 * equal to the same domain bytes. Unlike the mobile v1 carrier, this carrier
 * uses an ephemeral sender key and omits the leading version byte, so its
 * fixed overhead is 60 bytes instead of 61.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_SMP_BRIDGE_CRYPTO_H
#define POPOPX_SMP_BRIDGE_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_SMP_BRIDGE_KEY_LEN 32u
#define POPOPX_SMP_BRIDGE_NONCE_LEN 12u
#define POPOPX_SMP_BRIDGE_TAG_LEN 16u
#define POPOPX_SMP_BRIDGE_EPHEMERAL_LEN 32u
#define POPOPX_SMP_BRIDGE_OVERHEAD                                      \
    (POPOPX_SMP_BRIDGE_EPHEMERAL_LEN + POPOPX_SMP_BRIDGE_NONCE_LEN +    \
     POPOPX_SMP_BRIDGE_TAG_LEN) /* 60 */
#define POPOPX_SMP_BRIDGE_MAX_PLAINTEXT 16384u
#define POPOPX_SMP_BRIDGE_DOMAIN "popopx.mesh.bridge.v1"

#define POPOPX_SMP_BRIDGE_OK 0
#define POPOPX_SMP_BRIDGE_ERR_ARG (-1)
#define POPOPX_SMP_BRIDGE_ERR_BUFFER (-2)
#define POPOPX_SMP_BRIDGE_ERR_CRYPTO (-3)
#define POPOPX_SMP_BRIDGE_ERR_AUTH (-4)
#define POPOPX_SMP_BRIDGE_ERR_FORMAT (-5)
#define POPOPX_SMP_BRIDGE_ERR_TOO_LARGE (-6)

/*
 * Seals plaintext to recipient_key (32-byte X25519 public key).
 * out must hold POPOPX_SMP_BRIDGE_OVERHEAD + plaintext_len bytes.
 * plaintext_len must be 1..POPOPX_SMP_BRIDGE_MAX_PLAINTEXT.
 */
int popopx_smp_bridge_seal(const uint8_t recipient_key[POPOPX_SMP_BRIDGE_KEY_LEN],
                           const uint8_t *plaintext, size_t plaintext_len,
                           uint8_t *out, size_t out_cap, size_t *out_len);

/*
 * Opens a carrier produced by popopx_smp_bridge_seal() using the recipient's
 * 32-byte X25519 private key. Rejects malformed carriers, all-zero keys,
 * low-order shared secrets, and any ciphertext/nonce/tag/AAD tampering with
 * POPOPX_SMP_BRIDGE_ERR_AUTH (or ERR_FORMAT for structurally invalid input).
 */
int popopx_smp_bridge_open(const uint8_t recipient_private_key[POPOPX_SMP_BRIDGE_KEY_LEN],
                           const uint8_t *blob, size_t blob_len,
                           uint8_t *out, size_t out_cap, size_t *out_len);

/* Derives the RFC 7748 X25519 public key from a 32-byte private key. */
int popopx_smp_bridge_public_from_private(const uint8_t private_key[POPOPX_SMP_BRIDGE_KEY_LEN],
                                          uint8_t out_public_key[POPOPX_SMP_BRIDGE_KEY_LEN]);

/* Generates a fresh X25519 keypair (used by host tests and peer setup). */
int popopx_smp_bridge_generate_keypair(uint8_t out_private_key[POPOPX_SMP_BRIDGE_KEY_LEN],
                                       uint8_t out_public_key[POPOPX_SMP_BRIDGE_KEY_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_SMP_BRIDGE_CRYPTO_H */
