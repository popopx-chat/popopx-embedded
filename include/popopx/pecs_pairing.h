/*
 * PECS v1.1 - dynamic pairing.
 *
 * Pairing is a three-message exchange carried out over any bearer that can
 * move short text URIs (QR code, BLE characteristic, chat message):
 *
 *   1. device  -> popopx://pair?v=1&d=<b64url offer>   (IDLE -> OFFERED)
 *   2. phone   -> popopx://cred?v=1&c=<b64url credential> (OFFERED -> RESPONDED)
 *   3. device verifies the credential against its trust anchor (-> ACTIVE)
 *
 * The 121-byte signed offer binds the device identity key and a fresh nonce
 * so a captured old offer cannot be replayed onto a new pairing session:
 *
 *   off size field
 *   0   1    magic 0xb8
 *   1   32   device Ed25519 public key
 *   33  16   nonce
 *   49  8    not_after (i64 LE unix seconds, 0 = no expiry)
 *   57  64   Ed25519 signature over label32 || bytes [0, 57)
 *
 * The label is "POPOPX-PECS-PAIR-v1" zero-padded to 32 bytes. The phone signs
 * the returned credential with its own key; the device accepts it only when
 * the issuer equals its configured trust anchor.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_PAIRING_H
#define POPOPX_PECS_PAIRING_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/pecs_config.h"
#include "popopx/pecs_credential.h"
#include "popopx/secure_storage.h"
#include "popopx/storage.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PECS_PAIR_MAGIC 0xB8u
#define PECS_PAIR_VERSION 1
#define PECS_PAIR_NONCE_LEN 16
#define PECS_PAIR_SIGNED_LEN 57
#define PECS_PAIR_OFFER_LEN 121
#define PECS_PAIR_URI_MAX 288
#define PECS_PAIR_URI_PREFIX "popopx://pair?v=1&d="
#define PECS_PAIR_CRED_PREFIX "popopx://cred?v=1&c="

/* ---- Consumed-challenge replay defence ---------------------------------
 * The offer nonce is the one-time challenge of a pairing run. The responder
 * persists a ring of consumed (pairing_id, nonce_hash) pairs so a captured
 * offer cannot be paired twice, including across a reboot on devices
 * without an RTC.
 *
 * pair_used record (LE): "PBR1" ver1 count1 head1 rsv1,
 *   PECS_PAIR_REPLAY_SLOTS x (pairing_id[32] || nonce_hash[32]),
 *   CRC32 over everything before it. */
#define PECS_PAIR_NONCE_LABEL "POPOPX-PECS-PAIR-NONCE-v1"
#define PECS_PAIR_USED_VERSION 1
#define PECS_PAIR_USED_HEADER_LEN 8
#define PECS_PAIR_USED_ENTRY_LEN 64
#define PECS_PAIR_USED_CRC_LEN 4
#define PECS_PAIR_USED_RECORD_LEN                                   \
    (PECS_PAIR_USED_HEADER_LEN +                                    \
     PECS_PAIR_USED_ENTRY_LEN * PECS_PAIR_REPLAY_SLOTS +            \
     PECS_PAIR_USED_CRC_LEN)

typedef struct popopx_pair_offer {
    uint8_t version;
    uint8_t peer_pub[PECS_ED25519_PUB_LEN];
    uint8_t nonce[PECS_PAIR_NONCE_LEN];
    int64_t not_after;
    uint8_t signature[PECS_ED25519_SIG_LEN];
} popopx_pair_offer;

typedef struct popopx_pair_binding {
    /* SHA-256(label32("POPOPX-PECS-PAIR-v1") || 57B offer domain) */
    uint8_t pairing_id[32];
    /* SHA-256(label32(PECS_PAIR_NONCE_LABEL) || nonce[16]) */
    uint8_t offer_nonce_hash[32];
} popopx_pair_binding;

int popopx_pair_binding_init(popopx_pair_binding *out,
                             const popopx_pair_offer *offer);

/* Ring queries. check() never writes; consume() appends and returns
 * POPOPX_ERR_REPLAY when either field of the binding is already present.
 * consume() reports success only after the record is durable. */
int popopx_pair_used_check(const popopx_storage *store,
                           const popopx_pair_offer *offer);
int popopx_pair_used_consume(const popopx_storage *store,
                             const popopx_pair_offer *offer);
/* Erase the ring; POPOPX_ERR_NOTFOUND counts as success. */
int popopx_pair_used_reset(const popopx_storage *store);

/* Create and sign an offer. nonce NULL fills from PAL entropy. not_after 0
 * means no expiry. out must hold PECS_PAIR_OFFER_LEN bytes. */
int popopx_pair_offer_create(popopx_pair_offer *offer,
                             const popopx_signer *signer,
                             const uint8_t nonce[PECS_PAIR_NONCE_LEN],
                             int64_t not_after,
                             uint8_t out[PECS_PAIR_OFFER_LEN]);

/* Decode and verify the self-signature; enforce not_after when now_s != 0. */
int popopx_pair_offer_decode(popopx_pair_offer *offer, const uint8_t *buf,
                             size_t len, int64_t now_s);

/* Encode / decode the QR (or BLE) URI form of an offer. */
int popopx_pair_offer_uri(const popopx_pair_offer *offer, char *uri,
                          size_t cap);
int popopx_pair_offer_from_uri(popopx_pair_offer *offer, const char *uri,
                               int64_t now_s);

/* Phone side: sign a credential for the device that produced `offer`.
 * cred->subject must already equal offer->peer_pub. */
int popopx_pair_respond(const popopx_signer *signer,
                        const popopx_pair_offer *offer,
                        popopx_credential *cred, uint8_t *out, size_t cap,
                        size_t *out_len);

/* Encode / decode the credential URI form. */
int popopx_pair_cred_uri(const uint8_t *cred, size_t cred_len, char *uri,
                         size_t cap);
int popopx_pair_cred_from_uri(popopx_credential *cred, const char *uri);

/* Pluggable bearer: a QR renderer plus a camera/scanner reader, or a BLE
 * characteristic writer plus notification reader. The SDK emits one URI per
 * stage through publish() and blocks in receive() until the peer's URI
 * arrives. */
typedef struct popopx_pair_bearer {
    int (*publish)(void *ctx, const char *uri);
    /* Fill uri[0..cap) with the next inbound URI. May block up to
     * timeout_ms; return POPOPX_ERR_WAIT on timeout. */
    int (*receive)(void *ctx, char *uri, size_t cap, uint32_t timeout_ms);
    void *ctx;
} popopx_pair_bearer;

typedef enum popopx_pair_state {
    POPOPX_PAIR_IDLE = 0,
    POPOPX_PAIR_OFFERED,
    POPOPX_PAIR_RESPONDED,
    POPOPX_PAIR_ACTIVE,
    POPOPX_PAIR_FAILED
} popopx_pair_state;

typedef struct popopx_pairing {
    popopx_pair_state state;
    popopx_pair_offer offer;
    popopx_credential credential;
    int64_t started_at;
    /* NULL keeps the v1 in-memory behaviour (no replay persistence). */
    const popopx_storage *store;
} popopx_pairing;

void popopx_pairing_init(popopx_pairing *pairing);
/* Same as popopx_pairing_init() with a persistence backend attached; the
 * store may be NULL. attach_store() only swaps the backend. */
int popopx_pairing_init_store(popopx_pairing *pairing,
                              const popopx_storage *store);
int popopx_pairing_attach_store(popopx_pairing *pairing,
                                const popopx_storage *store);

/* Initiator: generate an offer and emit its URI. IDLE/FAILED -> OFFERED. */
int popopx_pairing_begin(popopx_pairing *pairing, const popopx_signer *signer,
                         const uint8_t nonce[PECS_PAIR_NONCE_LEN],
                         int64_t now_s, int64_t not_after, char *uri,
                         size_t cap);

/* Responder: adopt an already verified offer. IDLE/FAILED -> OFFERED. */
int popopx_pairing_accept(popopx_pairing *pairing,
                          const popopx_pair_offer *offer, int64_t now_s);

/* Responder: sign the credential and emit its URI. OFFERED -> RESPONDED. */
int popopx_pairing_respond(popopx_pairing *pairing,
                           const popopx_signer *signer,
                           popopx_credential *cred, char *uri, size_t cap);

/* Initiator: verify the returned credential with the trust anchor and bind
 * it to this session's offer. OFFERED/RESPONDED -> ACTIVE. */
int popopx_pairing_complete(popopx_pairing *pairing,
                            const uint8_t trust_anchor[32],
                            const uint8_t *cred_buf, size_t cred_len,
                            int64_t now_s);

void popopx_pairing_fail(popopx_pairing *pairing);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_PAIRING_H */
