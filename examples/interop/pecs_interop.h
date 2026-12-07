/*
 * PECS dual-node interop engine (shared by every board example).
 *
 * Two boards -- one configured as INITIATOR, one as RESPONDER -- run a
 * Noise XX handshake, discover each other through signed ROUTE_ADVERTISE
 * frames and then exchange a sealed ping/pong control frame through the
 * router. Every milestone is printed on the serial console with an exact
 * `[PECS-INTEROP]` prefix so a test rig can grep it:
 *
 *   [PECS-INTEROP] HANDSHAKE_OK
 *   [PECS-INTEROP] ROUTE_ADVERTISE_OK
 *   [PECS-INTEROP] D2D_PING_PONG_OK
 *
 * The engine is a single header of static functions: drop it into an
 * example, hand it a router whose link send callback is already wired and
 * call pecs_itp_service() from the main loop / a periodic task.
 */
#ifndef PECS_INTEROP_H
#define PECS_INTEROP_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "popopx/pecs.h"
#include "popopx/pecs_d2d.h"
#include "popopx/pecs_identity.h"
#include "popopx/pecs_session.h"
#include "popopx/secure_storage.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PECS_ITP_ROLE_OFF 0
#define PECS_ITP_ROLE_INITIATOR 1
#define PECS_ITP_ROLE_RESPONDER 2

/* CONTROL payload tag for every handshake leg (plaintext, pre-bind). */
#define PECS_ITP_TAG_HS 0x11u
/* Sealed plaintext tags (inside the AEAD envelope). */
#define PECS_ITP_TAG_PING 0x21u
#define PECS_ITP_TAG_PONG 0x22u

#define PECS_ITP_ADVERT_MS 500u
#define PECS_ITP_RETRY_MS 1000u
#define PECS_ITP_RESTART_MS 15000u
#define PECS_ITP_PING_MS 5000u

#define PECS_ITP_TAG(a) "[PECS-INTEROP] " a

typedef struct pecs_itp_cfg {
    popopx_router *router;         /* owned by the platform, links wired */
    const popopx_identity *identity;
    int role;                      /* PECS_ITP_ROLE_*                   */
    void (*log)(void *ctx, const char *line); /* one line, no newline  */
    void *log_ctx;
} pecs_itp_cfg;

typedef struct pecs_itp {
    popopx_router *router;
    popopx_identity id;
    popopx_signer signer;
    popopx_session session;
    uint64_t self_id;

    int role;
    int session_active;
    int hs_done;
    int route_ok;
    int pong_logged;
    int failed_logged;

    uint64_t peer_id;
    uint64_t last_adv_ms;
    uint64_t last_progress_ms;
    uint64_t pending_at_ms;
    uint64_t last_ping_ms;
    uint64_t restart_at_ms;

    uint8_t pending[PECS_MAX_FRAME_SIZE]; /* last handshake leg sent    */
    size_t pending_len;
    uint64_t ctl_seq;                     /* per-leg broadcast seq      */
    uint64_t pending_seq;
    uint8_t last_rx[PECS_MAX_FRAME_SIZE]; /* duplicate suppression      */
    size_t last_rx_len;
    uint8_t scratch[PECS_MAX_FRAME_SIZE]; /* seal/open scratch          */
    uint8_t plain[64];

    void (*log)(void *ctx, const char *line);
    void *log_ctx;
} pecs_itp;

static void pecs_itp_log(pecs_itp *e, const char *line)
{
    if (e->log)
        e->log(e->log_ctx, line);
}

static void pecs_itp_reset_session(pecs_itp *e)
{
    popopx_session_wipe(&e->session);
    e->session_active = 0;
    e->pending_len = 0;
    e->last_rx_len = 0;
}

/* Build a CONTROL frame in scratch and inject it with dst as the target.
 * Plaintext legs carry tag||body; sealed legs carry ciphertext only. */
static int pecs_itp_emit(pecs_itp *e, uint8_t type, uint8_t flags, uint64_t dst,
                         uint64_t seq, const uint8_t *body, size_t len)
{
    popopx_d2d_frame f;
    uint8_t hdr[PECS_D2D_HEADER_SIZE];
    size_t hlen;

    if (len > PECS_MAX_PAYLOAD)
        return POPOPX_ERR_BUFFER;
    memset(&f, 0, sizeof(f));
    f.type = type;
    f.flags = flags;
    f.ttl = PECS_MAX_TTL;
    f.src = e->self_id;
    f.dst = dst;
    f.seq = seq;
    f.payload_len = (uint16_t)len;
    hlen = popopx_d2d_header_write(hdr, &f);
    if (hlen != PECS_D2D_HEADER_SIZE)
        return POPOPX_ERR_ARG;
    memcpy(e->scratch, hdr, hlen);
    if (len)
        memcpy(e->scratch + hlen, body, len);
    return popopx_router_handle(e->router, -1, e->scratch, hlen + len);
}

static void pecs_itp_send_hs(pecs_itp *e, const uint8_t *body, size_t len)
{
    size_t total = 1 + len;

    if (total > sizeof(e->pending))
        return;
    e->pending[0] = PECS_ITP_TAG_HS;
    memcpy(e->pending + 1, body, len);
    e->pending_len = total;
    /* Every distinct leg needs a fresh (src, seq) pair: the router drops a
     * second broadcast with an already-seen pair. Retransmissions reuse the
     * pair so a duplicate copy is discarded for free. */
    e->pending_seq = ++e->ctl_seq;
    e->pending_at_ms = 0; /* force the first send through the retry path */
    if (pecs_itp_emit(e, PECS_FRAME_CONTROL, 0, PECS_NODE_BROADCAST,
                      e->pending_seq, e->pending, e->pending_len) == POPOPX_OK)
        e->pending_at_ms = e->last_progress_ms;
}

static void pecs_itp_send_sealed(pecs_itp *e, uint8_t tag, uint64_t dst,
                                 const char *body)
{
    popopx_d2d_frame f;
    uint8_t aad[PECS_D2D_HEADER_SIZE];
    size_t pt_len = 1 + strlen(body);
    size_t ct_len = 0;
    uint64_t seq;

    if (!popopx_session_established(&e->session) || pt_len > sizeof(e->plain))
        return;
    e->plain[0] = tag;
    memcpy(e->plain + 1, body, pt_len - 1);
    memset(&f, 0, sizeof(f));
    f.type = PECS_FRAME_CONTROL;
    f.flags = PECS_FRAME_FLAG_ENCRYPTED;
    f.ttl = PECS_MAX_TTL;
    f.src = e->self_id;
    f.dst = dst;
    seq = popopx_session_next_tx_seq(&e->session);
    f.seq = seq;
    f.payload_len = (uint16_t)(pt_len + PECS_AEAD_TAG_LEN);
    if (popopx_d2d_header_write(aad, &f) != PECS_D2D_HEADER_SIZE)
        return;
    aad[5] = 0; /* header flags byte is the AEAD AAD, as in core publish */
    if (popopx_session_seal(&e->session, aad, sizeof(aad), e->plain, pt_len,
                            e->scratch + PECS_D2D_HEADER_SIZE,
                            sizeof(e->scratch) - PECS_D2D_HEADER_SIZE,
                            &ct_len) != POPOPX_OK)
        return;
    f.payload_len = (uint16_t)ct_len;
    popopx_d2d_header_write(e->scratch, &f);
    (void)pecs_itp_emit(e, PECS_FRAME_CONTROL, PECS_FRAME_FLAG_ENCRYPTED, dst,
                        seq, e->scratch + PECS_D2D_HEADER_SIZE, ct_len);
}

static void pecs_itp_hs_complete(pecs_itp *e, uint64_t now_ms)
{
    uint8_t pk[32];

    if (popopx_session_remote_identity(&e->session, pk) != POPOPX_OK)
        return;
    e->peer_id = popopx_node_id(pk);
    e->hs_done = 1;
    e->pending_len = 0;
    e->last_rx_len = 0;
    e->last_progress_ms = now_ms;
    pecs_itp_log(e, PECS_ITP_TAG("HANDSHAKE_OK"));
}

/* Advance the local side of the handshake after a successful read.
 * The final Noise leg must go out even when the local session already
 * reports established (the initiator learns that on reading the bind
 * request but the responder only on reading the bind reply). */
static void pecs_itp_hs_advance(pecs_itp *e, uint64_t now_ms)
{
    uint8_t msg[PECS_NOISE_MAX_HS_PAYLOAD + 64];
    size_t len = 0;

    if (popopx_session_write(&e->session, msg, sizeof(msg), NULL, 0, &len) ==
        POPOPX_OK)
        pecs_itp_send_hs(e, msg, len);
    if (popopx_session_established(&e->session))
        pecs_itp_hs_complete(e, now_ms);
}

static void pecs_itp_hs_rx(pecs_itp *e, const uint8_t *body, size_t len,
                           uint64_t now_ms)
{
    uint8_t msg[PECS_NOISE_MAX_HS_PAYLOAD + 64];
    size_t out_len = 0;
    int rc;

    if (e->hs_done || len == 0 || len > sizeof(msg))
        return;
    if (len == e->last_rx_len && memcmp(body, e->last_rx, len) == 0)
        return; /* retransmission of a leg we already consumed */
    if (e->role == PECS_ITP_ROLE_RESPONDER) {
        if (!e->session_active) {
            if (popopx_session_init(&e->session, POPOPX_ROLE_RESPONDER,
                                    &e->id) != POPOPX_OK)
                return;
            e->session_active = 1;
        }
    } else if (e->role != PECS_ITP_ROLE_INITIATOR) {
        return;
    }
    memcpy(e->last_rx, body, len);
    e->last_rx_len = len;
    rc = popopx_session_read(&e->session, body, len, msg, sizeof(msg),
                             &out_len);
    if (rc != POPOPX_OK) {
        /* A fresh initiator ephemeral (peer restart) resets the responder
         * side; anything else restarts our own initiator attempt. */
        if (!e->failed_logged) {
            pecs_itp_log(e, PECS_ITP_TAG("HANDSHAKE_RETRY"));
            e->failed_logged = 1;
        }
        pecs_itp_reset_session(e);
        if (e->role == PECS_ITP_ROLE_INITIATOR)
            e->restart_at_ms = now_ms + 2000u;
        return;
    }
    e->last_progress_ms = now_ms;
    pecs_itp_hs_advance(e, now_ms);
}

static void pecs_itp_sealed_rx(pecs_itp *e, const popopx_d2d_frame *f,
                               uint64_t now_ms)
{
    uint8_t aad[PECS_D2D_HEADER_SIZE];
    uint8_t hdr_copy[PECS_D2D_HEADER_SIZE];
    size_t pt_len = 0;
    int rc;

    (void)now_ms;
    if (f->payload_len < PECS_AEAD_TAG_LEN ||
        f->payload_len > sizeof(e->plain) + PECS_AEAD_TAG_LEN)
        return;
    memcpy(hdr_copy, f->payload - PECS_D2D_HEADER_SIZE, sizeof(hdr_copy));
    memcpy(aad, hdr_copy, sizeof(aad));
    aad[5] = 0;
    rc = popopx_session_open(&e->session, f->seq, aad, sizeof(aad), f->payload,
                             f->payload_len, e->plain, sizeof(e->plain),
                             &pt_len);
    if (rc != POPOPX_OK || pt_len < 1)
        return;
    if (e->plain[0] == PECS_ITP_TAG_PING) {
        pecs_itp_send_sealed(e, PECS_ITP_TAG_PONG, f->src, "popopx-itp-pong");
        if (!e->pong_logged) {
            pecs_itp_log(e, PECS_ITP_TAG("D2D_PING_PONG_OK"));
            e->pong_logged = 1;
        }
    } else if (e->plain[0] == PECS_ITP_TAG_PONG) {
        if (!e->pong_logged) {
            pecs_itp_log(e, PECS_ITP_TAG("D2D_PING_PONG_OK"));
            e->pong_logged = 1;
        }
    }
}

static void pecs_itp_rx(pecs_itp *e, const uint8_t *buf, size_t len,
                        uint64_t now_ms)
{
    popopx_d2d_frame f;

    if (popopx_d2d_parse(&f, buf, len) != POPOPX_OK)
        return;
    /* Locally injected broadcasts are queued back to us and the peer's
     * single-wire flood echoes our own frames back; both carry src=self. */
    if (f.src == e->self_id)
        return;
    if (f.type != PECS_FRAME_CONTROL || f.payload_len == 0)
        return;
    if (f.payload[0] == PECS_ITP_TAG_HS && !e->hs_done)
        pecs_itp_hs_rx(e, f.payload + 1, f.payload_len - 1, now_ms);
    else if (e->hs_done)
        pecs_itp_sealed_rx(e, &f, now_ms);
}

static void pecs_itp_service(pecs_itp *e, uint64_t now_ms)
{
    uint8_t buf[PECS_MAX_FRAME_SIZE];
    size_t len = 0;

    if (!e->router || e->role == PECS_ITP_ROLE_OFF)
        return;
    popopx_router_tick(e->router, now_ms);
    if (now_ms - e->last_adv_ms >= PECS_ITP_ADVERT_MS) {
        (void)popopx_router_advertise(e->router, now_ms);
        e->last_adv_ms = now_ms;
    }
    while (popopx_router_poll(e->router, buf, sizeof(buf), &len) == POPOPX_OK)
        pecs_itp_rx(e, buf, len, now_ms);

    if (!e->session_active && !e->hs_done &&
        e->role == PECS_ITP_ROLE_INITIATOR && now_ms >= e->restart_at_ms) {
        uint8_t msg[PECS_NOISE_MAX_HS_PAYLOAD + 64];
        size_t wlen = 0;

        if (popopx_session_init(&e->session, POPOPX_ROLE_INITIATOR, &e->id) ==
                POPOPX_OK &&
            popopx_session_write(&e->session, msg, sizeof(msg), NULL, 0,
                                 &wlen) == POPOPX_OK) {
            e->session_active = 1;
            e->last_progress_ms = now_ms;
            e->failed_logged = 0;
            pecs_itp_send_hs(e, msg, wlen);
        }
    }

    if (e->session_active && !e->hs_done) {
        if (e->pending_len && now_ms - e->pending_at_ms >= PECS_ITP_RETRY_MS) {
            (void)pecs_itp_emit(e, PECS_FRAME_CONTROL, 0, PECS_NODE_BROADCAST,
                                e->pending_seq, e->pending, e->pending_len);
            e->pending_at_ms = now_ms;
        }
        if (now_ms - e->last_progress_ms >= PECS_ITP_RESTART_MS) {
            pecs_itp_reset_session(e);
            if (e->role == PECS_ITP_ROLE_INITIATOR)
                e->restart_at_ms = now_ms;
        }
    }

    if (e->hs_done && !e->route_ok &&
        popopx_router_route_find(e->router, e->peer_id)) {
        e->route_ok = 1;
        e->last_ping_ms = 0;
        pecs_itp_log(e, PECS_ITP_TAG("ROUTE_ADVERTISE_OK"));
    }
    if (e->route_ok && e->role == PECS_ITP_ROLE_INITIATOR &&
        (e->last_ping_ms == 0 || now_ms - e->last_ping_ms >= PECS_ITP_PING_MS)) {
        e->last_ping_ms = now_ms;
        pecs_itp_send_sealed(e, PECS_ITP_TAG_PING, e->peer_id, "popopx-itp-ping");
    }
}

static int pecs_itp_init(pecs_itp *e, const pecs_itp_cfg *cfg)
{
    if (!e || !cfg || !cfg->router || !cfg->identity)
        return POPOPX_ERR_ARG;
    memset(e, 0, sizeof(*e));
    e->router = cfg->router;
    e->id = *cfg->identity;
    e->role = cfg->role;
    e->log = cfg->log;
    e->log_ctx = cfg->log_ctx;
    e->self_id = popopx_node_id(e->id.pub);
    popopx_signer_software(&e->signer, &e->id);
    if (cfg->role != PECS_ITP_ROLE_OFF)
        (void)popopx_router_set_advert_signer(e->router, &e->signer);
    return POPOPX_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* PECS_INTEROP_H */
