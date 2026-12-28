/*
 * Pure C X25519 + HKDF-SHA256 + ChaCha20-Poly1305 sealing for public SMP
 * bridge frames (MsgType 0x02).
 *
 * Legacy carrier (popopx_smp_bridge_seal/open):
 *   ephemeral_pk[32] || nonce[12] || ciphertext[N] || tag[16]
 * It uses an ephemeral sender key, an all-zero HKDF salt, the domain string
 * as HKDF info and ChaCha20-Poly1305 AAD, and omits the version byte
 * (fixed overhead 60 bytes).
 *
 * Phone-native v1 carrier adapter (popopx_smp_bridge_native_seal/open):
 *   version(0x01) || sender_static_pub[32] || nonce[12] ||
 *   ciphertext[N] || tag[16]
 * This is byte-compatible with PopopxMeshBridgeCrypto.seal/open:
 *   X25519(static sender key, recipient key); HKDF-SHA256 with empty salt
 *   (32 zero bytes) over IKM = shared secret and info = AAD;
 *   AAD = "popopx.mesh.bridge.v1" || 0x00 || trimmed message_id ||
 *         0x00 || sender_pub[32] || recipient_pub[32];
 *   ChaCha20-Poly1305 with that AAD; fixed overhead 61 bytes and a
 *   2048-byte total carrier cap (plaintext max 1987 bytes).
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

#define POPOPX_SMP_BRIDGE_NATIVE_VERSION 0x01u
#define POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD 61u
#define POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT 2048u
#define POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT                              \
    (POPOPX_SMP_BRIDGE_NATIVE_MAX_CIPHERTEXT - POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD)
#define POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID 128u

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

/*
 * Normalizes a phone bridge message id: trims leading/trailing ASCII
 * whitespace (space, \t, \n, \r, \v, \f), rejects empty or >128 bytes.
 * out must hold 129 bytes; *out_len receives the trimmed byte count.
 */
int popopx_smp_bridge_native_normalize_message_id(
    const char *message_id, char out[POPOPX_SMP_BRIDGE_NATIVE_MAX_MESSAGE_ID + 1u],
    size_t *out_len);

/*
 * Seals plaintext with the phone-native 61-byte carrier using the sender's
 * static X25519 private key and the recipient's static public key.
 * message_id is trimmed/validated as above and bound into the AAD.
 * plaintext_len may be 0..POPOPX_SMP_BRIDGE_NATIVE_MAX_PLAINTEXT.
 * out must hold POPOPX_SMP_BRIDGE_NATIVE_OVERHEAD + plaintext_len bytes.
 */
int popopx_smp_bridge_native_seal(
    const uint8_t sender_private_key[POPOPX_SMP_BRIDGE_KEY_LEN],
    const uint8_t recipient_public_key[POPOPX_SMP_BRIDGE_KEY_LEN],
    const char *message_id,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

/*
 * Opens a phone-native 61-byte carrier with the recipient's static private
 * key. Rejects >2048 bytes, <61 bytes, wrong version, zero/invalid keys,
 * wrong message id, or any ciphertext/nonce/header/tag/AAD tampering.
 * If sender_public_key_out is non-NULL it receives the authenticated sender
 * key from the carrier header. Concatenated plaintext bytes are returned
 * (UTF-8 validation, if desired, is the caller's responsibility).
 */
int popopx_smp_bridge_native_open(
    const uint8_t recipient_private_key[POPOPX_SMP_BRIDGE_KEY_LEN],
    const uint8_t *blob, size_t blob_len,
    const char *message_id,
    uint8_t sender_public_key_out[POPOPX_SMP_BRIDGE_KEY_LEN],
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
