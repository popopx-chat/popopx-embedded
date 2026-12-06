/*
 * PECS v1.2 - high-level developer API.
 *
 * Five calls from reset to an encrypted, credential-authorized pub/sub link:
 *
 *   popopx_config cfg = { .identity = &id, .trust_anchor = phone_pk,
 *                         .transport = &uart, .policy_caps = PECS_CAP_MESSAGE };
 *   popopx h;
 *   popopx_init(&h, &cfg);
 *   popopx_pair(&h, &qr_bearer, 60000);          // once, at first boot
 *   popopx_connect(&h, friend_pub, NULL, 0);
 *   popopx_subscribe(&h, "lamp");
 *   popopx_publish(&h, "lamp", "on", 2);
 *   popopx_event ev;
 *   popopx_poll(&h, &ev);
 *
 * The layer drives Noise_XX handshakes, presents and verifies credentials,
 * enforces the two-layer permission model (credential caps AND local policy)
 * and multiplexes topic messages over the same 34-byte D2D frames.
 *
 * Application payloads are wrapped in a one-byte topic header inside the
 * Noise session:
 *
 *   plaintext = topic_len(1) || topic(1..32) || payload(0..)
 *
 * Data frames keep the frozen v1 wire format; the topic header lives inside
 * the ciphertext, so relays and the 34-byte D2D header are unchanged.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 POPOPX
 */
#ifndef POPOPX_H
#define POPOPX_H

#include <stddef.h>
#include <stdint.h>

#include "popopx/pecs.h"
#include "popopx/pecs_pairing.h"
#include "popopx/pecs_revocation.h"
#include "popopx/secure_storage.h"
#include "popopx/storage.h"
#include "popopx/transport.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef POPOPX_MAX_SUBSCRIPTIONS
#define POPOPX_MAX_SUBSCRIPTIONS 8
#endif

typedef struct popopx_config {
    const popopx_identity *identity;   /* local Ed25519 identity (required)  */
    const popopx_transport *transport; /* whole-frame link adapter, optional */
    popopx_storage *storage;           /* CRL + pairing persistence          */
    const popopx_signer *signer;       /* secure-element signer, NULL = seed */
    const uint8_t *trust_anchor;       /* issuer key, 32 bytes, NULL = off   */
    uint16_t policy_caps;              /* second-layer mask, e.g. MESSAGE    */
    uint32_t crl_max_age_s;            /* 0 = no local staleness gate        */
    int fail_closed;                   /* refuse start without a valid CRL   */
    uint8_t link;                      /* D2D link index this node uses      */
    int64_t (*time)(void *ctx);        /* unix seconds, NULL = no time policy*/
    void *time_ctx;
    uint32_t session_timeout_ms;       /* handshake/bind deadline, 0 = off   */
    uint32_t (*time_ms)(void *ctx);    /* monotonic ms; required if timeout  */
    void *time_ms_ctx;
    /* ABI-2 hardware identity provider; NULL = seed-based software path.
     * When set, sessions keep the Noise static scalar behind the boundary. */
    const popopx_identity_provider *identity_provider;
} popopx_config;

/* Internal CONTROL payload kinds carried in D2D CONTROL frames. */
#define POPOPX_CTRL_HANDSHAKE 0x01u
#define POPOPX_CTRL_CREDENTIAL 0x02u
#define POPOPX_CTRL_REKEY 0x03u

typedef enum popopx_event_type {
    POPOPX_EVENT_NONE = 0,
    POPOPX_EVENT_PEER_UP,
    POPOPX_EVENT_PEER_DOWN,
    POPOPX_EVENT_MESSAGE
} popopx_event_type;

typedef struct popopx_event {
    popopx_event_type type;
    uint64_t peer;                 /* peer node id                       */
    uint8_t peer_pub[32];          /* peer Ed25519 identity              */
    char topic[PECS_TOPIC_MAX + 1];
    size_t topic_len;
    const uint8_t *payload;        /* MESSAGE only; valid until next poll */
    size_t payload_len;
} popopx_event;

#define POPOPX_MAX_PEERS PECS_MAX_PEERS

typedef struct popopx_peer_slot {
    uint8_t state;   /* 0 free, 1 handshake, 2 wait_cred, 3 active, 4 failed */
    uint8_t role;
    uint64_t node_id;
    uint8_t ed_pub[32];
    popopx_session session;
    uint8_t own_cred[PECS_CRED_MAX_SIZE];
    size_t own_cred_len;
    uint8_t peer_cred[PECS_CRED_MAX_SIZE];
    size_t peer_cred_len;
    int cred_sent;
    int cred_verified;
} popopx_peer_slot;

typedef struct popopx_subscription {
    uint8_t used;
    uint8_t len;
    char topic[PECS_TOPIC_MAX];
} popopx_subscription;

/* Treat as opaque; the layout is public only to keep the SDK heap-free. */
typedef struct popopx {
    popopx_identity identity;
    popopx_signer soft_signer;
    const popopx_signer *signer;
    const popopx_identity_provider *identity_provider;
    const popopx_transport *transport;
    popopx_storage *storage;
    uint8_t anchor[32];
    int have_anchor;
    uint16_t policy_caps;
    uint32_t crl_max_age_s;
    int fail_closed;
    uint8_t link;
    int64_t (*time)(void *ctx);
    void *time_ctx;
    uint32_t session_timeout_ms;
    uint32_t (*time_ms)(void *ctx);
    void *time_ms_ctx;
    uint8_t own_cred[PECS_CRED_MAX_SIZE];
    size_t own_cred_len;
    popopx_router router;
    popopx_peer_slot peers[POPOPX_MAX_PEERS];
    popopx_subscription subs[POPOPX_MAX_SUBSCRIPTIONS];
    popopx_pairing pairing;
    popopx_crl crl;
    int crl_valid;
    uint32_t stat_posted;
    uint32_t stat_dropped;
    uint32_t stat_authz_denied;
    uint8_t frame_buf[PECS_MAX_FRAME_SIZE];
    uint8_t rx_plain[PECS_MAX_FRAME_SIZE];
    uint8_t tx_scratch[PECS_MAX_FRAME_SIZE];
    uint8_t msg_buf[PECS_MAX_FRAME_SIZE];
    size_t msg_len;
    struct {
        uint8_t type;
        uint8_t slot;
    } pending[POPOPX_MAX_PEERS + 2];
    size_t pending_head;
    size_t pending_count;
} popopx;

/* Initialize from a static configuration. When storage and trust_anchor are
 * present the persisted CRL is loaded under the configured policy. */
int popopx_init(popopx *h, const popopx_config *cfg);

/* First-boot pairing: offer via the bearer, wait for the signed credential,
 * verify it against the trust anchor, then persist it. Blocking. */
int popopx_pair(popopx *h, const popopx_pair_bearer *bearer,
                uint32_t timeout_ms);

/* Start an encrypted session with peer_pub. cred_buf/cred_len present the
 * local credential; NULL uses the credential learned by popopx_pair(). */
int popopx_connect(popopx *h, const uint8_t peer_pub[32],
                   const uint8_t *cred_buf, size_t cred_len);

/* Publish to every active peer. */
int popopx_publish(popopx *h, const char *topic, const void *payload,
                   size_t payload_len);

/* Register a topic filter (1..32 bytes). Messages on other topics are
 * dropped before an event is produced. */
int popopx_subscribe(popopx *h, const char *topic);

/* Drive handshakes and return the next queued event. Returns POPOPX_OK with
 * ev->type == POPOPX_EVENT_NONE when idle; payload pointers stay valid until
 * the next call. Also services session deadlines (cfg.session_timeout_ms)
 * and route advertisements. */
int popopx_poll(popopx *h, popopx_event *ev);

/* Lifecycle of the slot tracking one peer identity. */
typedef enum popopx_peer_lifecycle {
    POPOPX_PEER_FREE = 0,
    POPOPX_PEER_HANDSHAKE = 1,
    POPOPX_PEER_WAIT_CRED = 2,
    POPOPX_PEER_ACTIVE = 3,
    POPOPX_PEER_FAILED = 4
} popopx_peer_lifecycle;

int popopx_peer_state(popopx *h, const uint8_t peer_pub[32]);

/* Rotate the session keys with every ACTIVE peer we initiated to. The round
 * completes asynchronously inside subsequent popopx_poll() calls; until then
 * the old keys stay valid. Returns POPOPX_OK if at least one round started,
 * POPOPX_ERR_NOTFOUND when no ACTIVE initiator slot exists. */
int popopx_rekey(popopx *h);

/* Unified authorization gate. Verifies cred_buf against the pinned trust
 * anchor, binds it to expected_subject, applies the time-trust rule
 * (a validity-windowed credential without a wall clock is denied), and
 * consults the loaded CRL. With fail_closed=1 a missing or invalid list
 * is a hard denial (POPOPX_ERR_NOTFOUND); with fail_closed=0 the gate is
 * fail-open on CRL availability only — revocation of a known subject is
 * always denied. Returns POPOPX_OK, POPOPX_ERR_CREDENTIAL (verify,
 * subject mismatch or revoked serial), POPOPX_ERR_TIME, or
 * POPOPX_ERR_NOTFOUND. Equivalent to popopx_authorization_check_chain()
 * with depth 1. */
int popopx_authorization_check(popopx *h, const uint8_t *cred_buf,
                               size_t cred_len,
                               const uint8_t expected_subject[32]);

/* Delegation-aware authorization gate. creds[] is a root-first chain of
 * 1..PECS_CRED_MAX_CHAIN credentials: creds[0] is signed by the pinned
 * anchor and creds[i>0] by creds[i-1].subject. Every link must attenuate
 * (capability subset, validity window nesting) exactly as issuance
 * enforces, the leaf must bind to expected_subject, and every link is
 * checked against the loaded CRL - revocation of an intermediate key
 * denies the whole chain. Same time-trust and CRL fail-open/fail-closed
 * rules as popopx_authorization_check(); every refusal except
 * POPOPX_ERR_ARG bumps authz_denied. */
int popopx_authorization_check_chain(popopx *h, const uint8_t *const *creds,
                                     const size_t *lens, size_t count,
                                     const uint8_t expected_subject[32]);

/* Runtime counters. events_dropped counts pending-queue overflows (the
 * newest event is dropped); authz_denied counts authorization_check
 * refusals; pending/peers_active are snapshots taken at call time. */
typedef struct popopx_stats_snapshot {
    uint32_t events_posted;
    uint32_t events_dropped;
    uint32_t authz_denied;
    uint32_t pending;
    uint32_t peers_active;
} popopx_stats_snapshot;

int popopx_stats(const popopx *h, popopx_stats_snapshot *out);

/* Ingress hook for transport adapters: inject one complete D2D frame. */
int popopx_transport_receive(popopx *h, uint8_t link, const uint8_t *frame,
                             size_t len);

void popopx_deinit(popopx *h);

#ifdef __cplusplus
}
#endif

#endif /* POPOPX_H */
