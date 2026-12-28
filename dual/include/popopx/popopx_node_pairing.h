/*
 * popopx_node_pairing: authorized QR friend pairing, persistent friend store,
 * friend-to-friend encrypted channel and SMP/XFTP credential provisioning.
 *
 * QR authorization packet ("PXQ1"):
 *   magic[4] "PXQ1" || version(0x01) || caps || reserved(2, BE, 0) ||
 *   node_id_len(1) || code(4, BE, 000000..999999) || issued_ms(8, BE) ||
 *   expires_ms(8, BE) || node_x25519_pub[32] || node_ed25519_pub[32] ||
 *   nonce[16] || node_id || ed25519_signature[64]
 * Signature covers "popopx.pair.qr.v1" || 0x00 || all bytes before the
 * signature. The QR text is:
 *   popopx://pair?v=1&p=<base64url(packet)>
 *
 * Phone hello ("PXH1"), node ack ("PXA1") and the encrypted channel carrier
 * are documented in docs/en + docs/zh-Hans alongside this header. The 6-digit
 * code is one-time: accepting a valid hello consumes the pending QR state and
 * persists the friend record.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_NODE_PAIRING_H
#define POPOPX_NODE_PAIRING_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/hal.h"
#include "popopx/popopx_secure_vault.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POPOPX_PAIR_MAX_ID 64u
#define POPOPX_PAIR_ID_MAX POPOPX_PAIR_MAX_ID
#define POPOPX_PAIR_MAX_FRIENDS 8u
#define POPOPX_PAIR_NONCE_LEN 16u
#define POPOPX_PAIR_CODE_MOD 1000000u
#define POPOPX_PAIR_CODE_LEN 6u
#define POPOPX_PAIR_CAP_BLE 0x01u
#define POPOPX_PAIR_CAP_SMP 0x02u
#define POPOPX_PAIR_CAP_LORA 0x04u
#define POPOPX_PAIR_CAP_ALL                                             \
    (POPOPX_PAIR_CAP_BLE | POPOPX_PAIR_CAP_SMP | POPOPX_PAIR_CAP_LORA)
#define POPOPX_PAIR_URI_PREFIX "popopx://pair?v=1&p="
#define POPOPX_PAIR_URI_MAX 512u
#define POPOPX_PAIR_PACKET_MAX 320u
#define POPOPX_PAIR_STORE_KEY "popopx.pairs"
#define POPOPX_PAIR_STORE_MAX 2048u
#define POPOPX_PAIR_CHANNEL_VERSION 0x01u
#define POPOPX_PAIR_CHANNEL_OVERHEAD 61u
#define POPOPX_PAIR_CHANNEL_MAX_PLAINTEXT 4096u
#define POPOPX_PAIR_CHANNEL_KEY_LEN 32u
#define POPOPX_PAIR_PROVISION_MAX 2400u

#define POPOPX_PAIR_OK 0
#define POPOPX_PAIR_ERR_ARG (-1)
#define POPOPX_PAIR_ERR_BUFFER (-2)
#define POPOPX_PAIR_ERR_FORMAT (-3)
#define POPOPX_PAIR_ERR_AUTH (-4)
#define POPOPX_PAIR_ERR_EXPIRED (-5)
#define POPOPX_PAIR_ERR_CODE (-6)
#define POPOPX_PAIR_ERR_NOT_FOUND (-7)
#define POPOPX_PAIR_ERR_FULL (-8)
#define POPOPX_PAIR_ERR_STORAGE (-9)
#define POPOPX_PAIR_ERR_CRYPTO (-10)
#define POPOPX_PAIR_ERR_STATE (-11)
#define POPOPX_PAIR_ERR_UNPAIRED (-12)

typedef struct popopx_pair_identity {
    char id[POPOPX_PAIR_MAX_ID + 1u];
    size_t id_len;
    uint8_t x25519_private[32];
    uint8_t x25519_public[32];
    uint8_t ed25519_seed[32];
    uint8_t ed25519_public[32];
} popopx_pair_identity;

typedef struct popopx_pair_qr {
    uint8_t version;
    uint8_t caps;
    char node_id[POPOPX_PAIR_MAX_ID + 1u];
    size_t node_id_len;
    uint64_t issued_ms;
    uint64_t expires_ms;
    uint32_t code;
    uint8_t node_x25519[32];
    uint8_t node_ed25519[32];
    uint8_t nonce[POPOPX_PAIR_NONCE_LEN];
    uint8_t signature[64];
} popopx_pair_qr;

typedef struct popopx_pair_hello {
    uint8_t version;
    char phone_id[POPOPX_PAIR_MAX_ID + 1u];
    size_t phone_id_len;
    uint32_t code;
    uint64_t timestamp_ms;
    uint8_t node_nonce[POPOPX_PAIR_NONCE_LEN];
    uint8_t phone_nonce[POPOPX_PAIR_NONCE_LEN];
    uint8_t phone_x25519[32];
    uint8_t phone_ed25519[32];
    uint8_t signature[64];
} popopx_pair_hello;

typedef struct popopx_pair_friend {
    uint8_t used;
    char friend_id[POPOPX_PAIR_MAX_ID + 1u];
    size_t friend_id_len;
    uint8_t x25519_pub[32];
    uint8_t ed25519_pub[32];
    uint8_t caps;
    uint64_t paired_at_ms;
} popopx_pair_friend;

typedef struct popopx_pair_store {
    popopx_pair_identity identity;
    int has_pending;
    popopx_pair_qr pending_qr;
    popopx_pair_friend friends[POPOPX_PAIR_MAX_FRIENDS];
} popopx_pair_store;

typedef enum popopx_pair_channel_kind {
    POPOPX_PAIR_CHANNEL_MESSAGE = 1,
    POPOPX_PAIR_CHANNEL_PROVISION = 2
} popopx_pair_channel_kind;

typedef struct popopx_pair_provision {
    uint8_t has_smp;
    popopx_vault_smp_config smp;
    uint8_t has_xftp;
    popopx_vault_xftp_config xftp;
} popopx_pair_provision;

/* ---- Identities and 6-digit confirmation codes ------------------------- */

/* Derives the X25519 public key, Ed25519 signing seed (domain-separated from
 * the node X25519 private key) and Ed25519 public key. */
int popopx_pair_identity_init(popopx_pair_identity *identity, const char *id,
                              const uint8_t x25519_private[32]);
/* Generates a fresh X25519 private key and initializes the identity. */
int popopx_pair_identity_generate(popopx_pair_identity *identity,
                                  const char *id);
void popopx_pair_identity_wipe(popopx_pair_identity *identity);

int popopx_pair_code_generate(uint32_t *out_code);
int popopx_pair_format_code(uint32_t code,
                            char out[POPOPX_PAIR_CODE_LEN + 1u]);

/* ---- QR authorization payload ------------------------------------------ */

/* Generates a fresh nonce, signs a QR payload valid for ttl_ms from
 * issued_ms, and authorizes the node capabilities in caps. */
int popopx_pair_qr_create(const popopx_pair_identity *node_identity,
                          uint8_t caps, uint32_t code, uint64_t issued_ms,
                          uint64_t ttl_ms, popopx_pair_qr *out);
int popopx_pair_qr_uri(const popopx_pair_qr *qr, char *out, size_t cap,
                       size_t *out_len);
int popopx_pair_qr_parse(const char *uri, popopx_pair_qr *out);
/* Verifies signature, node Ed25519 eligibility, code range and that now_ms is
 * inside [issued_ms, expires_ms]. */
int popopx_pair_qr_verify(const popopx_pair_qr *qr, uint64_t now_ms);

/* ---- Phone hello / node ack -------------------------------------------- */

/* A phone scans the QR, confirms the 6-digit code, and signs a hello bound to
 * the QR node nonce and supplied code. */
int popopx_pair_hello_create(const popopx_pair_identity *phone_identity,
                             const popopx_pair_qr *qr, uint32_t code,
                             uint64_t timestamp_ms, uint8_t *packet,
                             size_t cap, size_t *out_len);
int popopx_pair_hello_parse(const uint8_t *packet, size_t len,
                            popopx_pair_hello *out);
int popopx_pair_hello_verify(const popopx_pair_hello *hello,
                             const popopx_pair_qr *qr, uint64_t now_ms);
/* Verifies a node ack ("PXA1") against the QR and hello. */
int popopx_pair_ack_verify(const uint8_t *packet, size_t len,
                           const popopx_pair_qr *qr,
                           const popopx_pair_hello *hello, uint64_t now_ms);

/* ---- Persistent friend store ------------------------------------------- */

void popopx_pair_store_init(popopx_pair_store *store,
                            const popopx_pair_identity *identity);
/* Loads the friend list via HAL storage key "popopx.pairs". Missing storage
 * leaves the friend list empty and returns POPOPX_PAIR_ERR_NOT_FOUND. */
int popopx_pair_store_load(popopx_pair_store *store, const popopx_hal *hal);
int popopx_pair_store_save(const popopx_pair_store *store,
                           const popopx_hal *hal);
/* Generates a one-time QR payload into pending_qr (replacing any prior one)
 * and optionally returns the QR and URI. */
int popopx_pair_store_begin(popopx_pair_store *store, uint8_t caps,
                            uint32_t code, uint64_t now_ms, uint64_t ttl_ms,
                            popopx_pair_qr *out_qr, char *out_uri,
                            size_t uri_cap, size_t *out_uri_len);
/* Verifies a phone hello against the pending QR, adds/updates the friend,
 * consumes the one-time pending state, persists the store and emits a signed
 * node ack. On storage failure the pending state and friend list are rolled
 * back. */
int popopx_pair_store_accept_hello(popopx_pair_store *store,
                                   const popopx_hal *hal,
                                   const uint8_t *packet, size_t packet_len,
                                   uint64_t now_ms, uint8_t *out_ack,
                                   size_t ack_cap, size_t *out_ack_len,
                                   char out_friend_id[POPOPX_PAIR_MAX_ID + 1u]);
const popopx_pair_friend *popopx_pair_store_find_friend(
    const popopx_pair_store *store, const char *friend_id);
const popopx_pair_friend *popopx_pair_store_find_friend_by_x25519(
    const popopx_pair_store *store, const uint8_t x25519_pub[32]);
int popopx_pair_store_remove_friend(popopx_pair_store *store,
                                    const popopx_hal *hal,
                                    const char *friend_id);

/* ---- Encrypted friend channel ------------------------------------------ */

/* Carrier: version(0x01) || sender_x25519_pub[32] || nonce[12] ||
 * ciphertext[N] || tag[16]. X25519(sender static private, recipient public),
 * HKDF-SHA256(zeros salt, info = AAD), ChaCha20-Poly1305 with
 * AAD = "popopx.pair.channel.v1" || 0x00 || kind || sender_pub ||
 * recipient_pub. */
int popopx_pair_channel_seal(const uint8_t sender_private[32],
                             const uint8_t recipient_public[32],
                             uint8_t kind, const uint8_t *plaintext,
                             size_t plaintext_len, uint8_t *out, size_t cap,
                             size_t *out_len);
int popopx_pair_channel_open(const uint8_t recipient_private[32], uint8_t kind,
                             const uint8_t *blob, size_t blob_len,
                             uint8_t sender_public_out[32], uint8_t *out,
                             size_t cap, size_t *out_len);
/* Node wrappers: reject any sender X25519 key that is not a persisted friend.
 * open_for_node returns the authorized friend id. */
int popopx_pair_channel_open_for_node(
    const popopx_pair_store *store, uint8_t kind, const uint8_t *blob,
    size_t blob_len, char out_friend_id[POPOPX_PAIR_MAX_ID + 1u], uint8_t *out,
    size_t cap, size_t *out_len);
int popopx_pair_channel_seal_node(const popopx_pair_store *store,
                                  const char *friend_id, uint8_t kind,
                                  const uint8_t *plaintext,
                                  size_t plaintext_len, uint8_t *out,
                                  size_t cap, size_t *out_len);

/* ---- Encrypted SMP/XFTP provisioning ----------------------------------- */

int popopx_pair_provision_encode(const popopx_pair_provision *prov,
                                 uint8_t *out, size_t cap, size_t *out_len);
int popopx_pair_provision_decode(const uint8_t *in, size_t len,
                                 popopx_pair_provision *out);
void popopx_pair_provision_wipe(popopx_pair_provision *prov);
/* Applies present SMP/XFTP blocks to the encrypted vault and persists. On
 * save failure the previous vault record is restored. */
int popopx_pair_provision_apply(const popopx_pair_provision *prov,
                                popopx_vault *vault);
/* Opens a PROVISION frame from an authorized friend, decodes it, applies it to
 * the vault and wipes all temporary buffers (large buffers are heap-backed). */
int popopx_pair_receive_provision(const popopx_pair_store *store,
                                  const uint8_t *blob, size_t blob_len,
                                  popopx_vault *vault,
                                  char out_friend_id[POPOPX_PAIR_MAX_ID + 1u]);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_NODE_PAIRING_H */
