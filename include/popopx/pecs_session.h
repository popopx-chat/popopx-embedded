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
#include "popopx/secure_storage.h"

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

/* v1.2 observability. Counters are cumulative for the session lifetime. */
typedef struct popopx_session_stats {
    uint32_t tx_frames;
    uint32_t rx_frames;
    uint32_t replay_rejects;
    uint32_t auth_rejects;
    uint32_t timeouts;
    uint32_t poisons;
    uint32_t rekeys;
    uint32_t rekey_stragglers;
} popopx_session_stats;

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
    /* ABI-2 identity provider; NULL = seed-based software path. In provider
     * mode the seed and the static scalar are never stored here. */
    const popopx_identity_provider *px_provider;
    int px_bind_sent;
    int px_bind_verified;
    /* v1.2 hardening state */
    uint32_t timeout_ms;
    uint64_t deadline_ms;
    uint8_t timeout_progress;
    uint8_t poisoned;
    uint8_t rekey_pending;
    uint8_t rekey_is_starter;
    uint8_t rekey_has_old;
    uint8_t rekey_old_budget;
    uint8_t rekey_salt_own[32];
    uint8_t rekey_salt_peer[32];
    uint8_t rekey_new_tx[32];
    uint8_t rekey_new_rx[32];
    uint8_t rekey_old_rx_key[32];
    popopx_replay_window rekey_old_window;
    popopx_session_stats stats;
} popopx_session;

int popopx_session_init(popopx_session *s, popopx_role role,
                        const popopx_identity *local);
/* As above but with a caller-supplied handshake ephemeral scalar. Intended
 * for deterministic tests and platforms that prefer to source the ephemeral
 * from a hardware RNG themselves. Pass NULL for PAL entropy. */
int popopx_session_init_ex(popopx_session *s, popopx_role role,
                           const popopx_identity *local,
                           const uint8_t eph_priv[32]);
/* Provider-backed init (ABI 2). The static Ed25519 key, the identity-proof
 * signature and the Noise static DH all run inside the provider; the seed
 * is never copied into the session. Identical transcript to init_ex(). */
int popopx_session_init_provider(popopx_session *s, popopx_role role,
                                 const popopx_identity_provider *provider,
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

/* Arm a handshake/bind deadline. Progress refreshes it: every successful
 * read/write while the peer proof is unverified extends the deadline.
 * 0 disables the timeout. */
void popopx_session_set_timeout(popopx_session *s, uint32_t timeout_ms,
                                uint64_t now_ms);
/* Enforce the deadline (call from a periodic context). Expiry poisons the
 * session and returns POPOPX_ERR_TIMEOUT; otherwise POPOPX_OK. */
int popopx_session_tick(popopx_session *s, uint64_t now_ms);

/* Terminal state: all key material is wiped, the session refuses further
 * read/write/seal/open with POPOPX_ERR_STATE. Idempotent. */
void popopx_session_poison(popopx_session *s);
int popopx_session_poisoned(const popopx_session *s);
void popopx_session_get_stats(const popopx_session *s,
                              popopx_session_stats *out);

/* ---- Rekey (role-locked: the Noise initiator starts the round) ---------
 * The initiator seals its salt under the OLD tx key and sends it; the
 * responder seals (its salt || SHA256(initiator salt)) under the OLD tx key
 * and switches only after the reply send succeeds (commit). The initiator
 * verifies the echo, then switches. The AEAD sequence comes from the caller
 * header (as AAD, TTL byte zeroed) and runs through the replay window.
 * Old-rx-key stragglers are accepted for at most PECS_REKEY_TOMBSTONE_FRAMES
 * frames after a switch, then the session fails closed. */

/* Initiator: generate salt_A and seal it. *seq is the header sequence the
 * caller must place in the outer header BEFORE building the AAD. On send
 * failure call popopx_session_rekey_abort. */
int popopx_session_rekey_seal_start(popopx_session *s, const uint8_t *aad,
                                    size_t aad_len, uint8_t *out, size_t cap,
                                    size_t *out_len, uint64_t *seq);
/* Responder: open the start record (seq from the outer header), derive new
 * keys, seal the reply (salt_B || SHA256(salt_A)) under the old tx key.
 * start_aad authenticates the received frame; reply_aad must be the header
 * the caller will put on the wire, built with popopx_session_next_tx_seq()
 * before this call (the reply header cannot echo the start header).
 * Nothing switches until popopx_session_rekey_commit. */
int popopx_session_rekey_respond(popopx_session *s, uint64_t seq,
                                 const uint8_t *start_aad, size_t start_aad_len,
                                 const uint8_t *reply_aad, size_t reply_aad_len,
                                 const uint8_t *in, size_t in_len,
                                 uint8_t *out, size_t cap, size_t *out_len,
                                 uint64_t *reply_seq);
int popopx_session_rekey_commit(popopx_session *s);
int popopx_session_rekey_finish(popopx_session *s, uint64_t seq,
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *in, size_t in_len);
/* Discard pending rekey material; the session stays on the old keys and is
 * not poisoned. Idempotent. */
int popopx_session_rekey_abort(popopx_session *s);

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
