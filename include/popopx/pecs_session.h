/*
 * PECS v1.0 - encrypted sessions.
 *
 * Handshake: Noise_XX_25519_ChaChaPoly_SHA256 (rev. 34) with an empty
 * prologue. Static X25519 keys are derived from the Ed25519 identities; after
 * the third handshake message each side proves possession of its Ed25519 seed
 * with a signature over (label || handshake_hash || identity_pubkey) and the
 * peer verifies that the claimed Ed25519 key maps (birational) onto the static
 * X25519 key used in the Noise DH. Only then is the session ESTABLISHED.
 *
 * Transport: every record is authenticated by ChaCha20-Poly1305 with the
 * explicit 64-bit sequence number as the nonce (4 zero bytes || LE u64), and
 * an anti-replay window on receipt. Callers that embed the sequence in an
 * outer header (e.g. the D2D frame) pass that header as AEAD associated data
 * so the routing header is cryptographically bound to the ciphertext.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_PECS_SESSION_H
#define POPOPX_PECS_SESSION_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/pecs_config.h"
#include "popopx/pecs_identity.h"
#include "popopx/pecs_replay.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum popopx_role {
    POPOPX_ROLE_INITIATOR = 0,
    POPOPX_ROLE_RESPONDER = 1
} popopx_role;

#define POPOPX_SESSION_PHASE_HANDSHAKE 0
#define POPOPX_SESSION_PHASE_BIND 1
#define POPOPX_SESSION_PHASE_ESTABLISHED 2
#define POPOPX_SESSION_PHASE_FAILED 3

/* Treat all fields as opaque; use the API below. */
typedef struct popopx_session {
    int phase;
    int role;
    /* Noise handshake state */
    uint8_t px_h[32];
    uint8_t px_ck[32];
    uint8_t px_k[32];
    uint64_t px_n;
    int px_k_set;
    int px_step; /* 0..3 processed handshake messages */
    uint8_t px_e_priv[32];
    uint8_t px_e_pub[32];
    uint8_t px_re[32];
    uint8_t px_s_priv[32];
    uint8_t px_s_pub[32];
    uint8_t px_rs[32];
    int px_have_rs;
    /* transport */
    uint8_t px_tx_key[32];
    uint8_t px_rx_key[32];
    uint64_t px_tx_seq;
    popopx_replay_window px_rx_window;
    /* identity binding */
    uint8_t px_local_seed[32];
    uint8_t px_local_ed[32];
    uint8_t px_remote_ed[32];
    int px_bind_sent;
    int px_bind_verified;
} popopx_session;

int popopx_session_init(popopx_session *s, popopx_role role,
                        const popopx_identity *local);
/* As above but with a caller-supplied handshake ephemeral scalar. Intended
 * for deterministic tests and platforms that prefer to source the ephemeral
 * from a hardware RNG themselves. Pass NULL for PAL entropy. */
int popopx_session_init_ex(popopx_session *s, popopx_role role,
                           const popopx_identity *local,
                           const uint8_t eph_priv[32]);

/* Emit the next handshake message or the identity proof. Returns
 * POPOPX_ERR_WAIT when it is the peer's turn. payload may be NULL/0. */
int popopx_session_write(popopx_session *s, uint8_t *out, size_t cap,
                         const uint8_t *payload, size_t payload_len,
                         size_t *out_len);
/* Consume one handshake message or identity proof. Decrypted handshake
 * payload (if the peer sent one) is copied to payload. */
int popopx_session_read(popopx_session *s, const uint8_t *in, size_t len,
                        uint8_t *payload, size_t payload_cap,
                        size_t *payload_len);

int popopx_session_established(const popopx_session *s);
/* Verified Ed25519 identity of the peer (only after ESTABLISHED). */
int popopx_session_remote_identity(const popopx_session *s, uint8_t ed_pk[32]);
int popopx_session_handshake_hash(const popopx_session *s, uint8_t h[32]);

/* Next transport sequence number. Fill it into any outer header BEFORE
 * calling popopx_session_seal so that the header (as AAD) and the nonce
 * agree. */
uint64_t popopx_session_next_tx_seq(const popopx_session *s);

/* Seal plaintext: out receives ciphertext || 16-byte tag (no sequence
 * prefix; the caller stores the sequence itself). */
int popopx_session_seal(popopx_session *s, const uint8_t *aad, size_t aad_len,
                        const uint8_t *pt, size_t pt_len, uint8_t *out,
                        size_t cap, size_t *out_len);

/* Open a sealed record. seq is the sender's sequence number (from the outer
 * header). Replays are rejected before authentication work is wasted and
 * committed only after the tag verifies. */
int popopx_session_open(popopx_session *s, uint64_t seq, const uint8_t *aad,
                        size_t aad_len, const uint8_t *in, size_t len,
                        uint8_t *pt, size_t cap, size_t *pt_len);

void popopx_session_wipe(popopx_session *s);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_PECS_SESSION_H */
